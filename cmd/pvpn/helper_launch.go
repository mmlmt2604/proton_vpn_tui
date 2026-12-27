package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	helperLaunchTimeout   = 60 * time.Second
	maxStartupReportBytes = 1 << 20
)

var errHelperLaunchTimeout = errors.New("helper startup timed out")

type startupReport struct {
	Ready  bool   `json:"ready"`
	Output string `json:"output"`
}

type helperLaunchConfig struct {
	exe     string
	args    []string
	env     []string
	timeout time.Duration
}

// launchHelperDaemon starts the helper daemon in its own session with no
// controlling terminal attached, waits for one JSON readiness report over an
// inherited pipe (fd 3 in the daemon), forwards any startup output to out, and
// exits. A slow daemon is left running rather than killed so it cannot be
// interrupted mid-mutation while holding the engine lock.
func launchHelperDaemon(cfg helperLaunchConfig, out io.Writer) int {
	timeout := cfg.timeout
	if timeout <= 0 {
		timeout = helperLaunchTimeout
	}

	r, w, err := os.Pipe()
	if err != nil {
		fmt.Fprintf(out, "create helper readiness pipe: %v\n", err)
		return 1
	}
	defer r.Close()

	cmd := exec.Command(cfg.exe, cfg.args...)
	// Leave Stdin, Stdout, and Stderr nil so Go connects them to /dev/null
	// instead of inheriting the caller's terminal file descriptors.
	cmd.ExtraFiles = []*os.File{w}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if len(cfg.env) > 0 {
		cmd.Env = cfg.env
	}

	startErr := cmd.Start()
	_ = w.Close()
	if startErr != nil {
		fmt.Fprintf(out, "start helper daemon: %v\n", startErr)
		return 1
	}

	deadline := time.Now().Add(timeout)
	report, err := readStartupReport(r, deadline)
	if err == nil {
		writeStartupOutput(out, report.Output)
		_ = cmd.Process.Release()
		if report.Ready {
			return 0
		}
		if strings.TrimSpace(report.Output) == "" {
			fmt.Fprintln(out, "helper startup failed")
		}
		return 1
	}

	if errors.Is(err, errHelperLaunchTimeout) {
		_ = cmd.Process.Release()
		fmt.Fprintf(out, "timed out after %s waiting for helper startup; daemon left running\n", timeout)
		return 1
	}

	if errors.Is(err, io.EOF) {
		waitCh := make(chan error, 1)
		go func() {
			waitCh <- cmd.Wait()
		}()
		waitTimeout := time.Until(deadline)
		if waitTimeout < 2*time.Second {
			waitTimeout = 2 * time.Second
		}
		select {
		case waitErr := <-waitCh:
			if waitErr != nil {
				fmt.Fprintf(out, "helper daemon exited before reporting readiness: %v\n", waitErr)
			} else {
				fmt.Fprintln(out, "helper daemon exited before reporting readiness (exit status 0)")
			}
		case <-time.After(waitTimeout):
			fmt.Fprintln(out, "helper daemon closed readiness pipe without reporting")
		}
		return 1
	}

	_ = cmd.Process.Release()
	fmt.Fprintf(out, "read helper startup report: %v\n", err)
	return 1
}

func readStartupReport(r *os.File, deadline time.Time) (startupReport, error) {
	if err := r.SetReadDeadline(deadline); err != nil {
		return startupReport{}, err
	}
	line, err := bufio.NewReader(io.LimitReader(r, maxStartupReportBytes)).ReadBytes('\n')
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return startupReport{}, errHelperLaunchTimeout
		}
		if errors.Is(err, io.EOF) {
			if len(bytes.TrimSpace(line)) > 0 {
				var report startupReport
				if unmarshalErr := json.Unmarshal(line, &report); unmarshalErr == nil {
					return report, nil
				}
			}
			return startupReport{}, io.EOF
		}
		return startupReport{}, err
	}
	var report startupReport
	if err := json.Unmarshal(line, &report); err != nil {
		return startupReport{}, fmt.Errorf("decode startup report: %w", err)
	}
	return report, nil
}

func openReadyPipe(fd int) (*os.File, error) {
	if fd < 3 {
		return nil, fmt.Errorf("invalid ready fd %d", fd)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		return nil, fmt.Errorf("mark ready fd %d close-on-exec: %w", fd, err)
	}
	return os.NewFile(uintptr(fd), "helper-ready-pipe"), nil
}

func writeStartupReport(w io.Writer, report startupReport) error {
	return json.NewEncoder(w).Encode(report)
}

func writeStartupOutput(out io.Writer, output string) {
	if output == "" {
		return
	}
	_, _ = io.WriteString(out, output)
	if !strings.HasSuffix(output, "\n") {
		_, _ = io.WriteString(out, "\n")
	}
}
