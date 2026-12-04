package main

import (
	"encoding/json"
	"fmt"
	"io"

	"proton_vpn_tui/internal/store"
)

func runStorage(args []string, out io.Writer) int {
	if len(args) != 1 || (args[0] != "status" && args[0] != "migrate") {
		fmt.Fprintln(out, "usage: pvpn storage <status|migrate>; set PVPN_SECRET_STORE=auto|keyring|file")
		return 2
	}
	st := store.Open()
	if args[0] == "migrate" {
		if err := store.Migrate(st); err != nil {
			fmt.Fprintln(out, err)
			return 1
		}
		fmt.Fprintln(out, "Credential migration verified. Legacy credential files removed.")
	}
	if err := json.NewEncoder(out).Encode(store.BackendInfo(st)); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	if err := store.Check(st); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	return 0
}
