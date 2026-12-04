package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"proton_vpn_tui/internal/helper"
	"proton_vpn_tui/internal/protection"
)

func runProtection(args []string, out io.Writer) int {
	if len(args) == 0 || len(args) > 2 {
		fmt.Fprintln(out, "usage: pvpn protection <enable|disable|status|restore> [--offline]")
		return 2
	}
	action := args[0]
	if action != "enable" && action != "disable" && action != "status" && action != "restore" {
		fmt.Fprintln(out, "unknown protection action")
		return 2
	}
	offline := len(args) == 2 && args[1] == "--offline"
	if len(args) == 2 && (!offline || action != "disable") {
		fmt.Fprintln(out, "--offline is supported only for emergency disable")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if offline || action == "restore" {
		if os.Geteuid() != 0 {
			fmt.Fprintln(out, "this operation requires root; run with sudo")
			return 1
		}
		if err := os.MkdirAll(filepath.Dir(helper.EngineLockPath), 0o755); err != nil {
			fmt.Fprintln(out, err)
			return 1
		}
		lock, err := acquireHelperLock(helper.EngineLockPath)
		if err != nil {
			fmt.Fprintln(out, "helper owns network state; use pvpn protection disable without --offline:", err)
			return 1
		}
		defer lock.Close()
		manager := protection.New()
		if offline {
			err = manager.Disable(ctx)
		} else {
			err = manager.Restore(ctx)
		}
		if err != nil {
			fmt.Fprintln(out, err)
			return 1
		}
		return printProtectionStatus(ctx, out, manager)
	}
	if action == "status" {
		h, err := helper.Dial(ctx)
		if err != nil {
			fmt.Fprintln(out, "helper unavailable; inspect with sudo pvpn protection status or start pvpn tui")
			if os.Geteuid() == 0 {
				return printProtectionStatus(ctx, out, protection.New())
			}
			return 1
		}
		status, err := h.Protection(ctx, action)
		err = errors.Join(err, h.Close())
		if err != nil {
			fmt.Fprintln(out, err)
			return 1
		}
		return encodeProtectionStatus(out, status)
	}
	h, err := helper.Ensure(ctx)
	if err != nil {
		fmt.Fprintln(out, err)
		fmt.Fprintln(out, "if helper startup is broken, recover with sudo pvpn protection disable --offline")
		return 1
	}
	status, err := h.Protection(ctx, action)
	err = errors.Join(err, h.Close())
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	if action == "enable" {
		fmt.Fprintln(out, "Persistent protection enabled. Disconnected traffic is blocked; restart protection remains unverified. See docs/wsl2.md.")
	}
	return encodeProtectionStatus(out, status)
}

func printProtectionStatus(ctx context.Context, out io.Writer, manager *protection.Manager) int {
	status, err := manager.Status(ctx)
	if err != nil {
		_ = encodeProtectionStatus(out, status)
		fmt.Fprintln(out, err)
		return 1
	}
	return encodeProtectionStatus(out, status)
}

func encodeProtectionStatus(out io.Writer, status protection.Status) int {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(status); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	return 0
}
