package netcfg

import (
	"net"
	"os/exec"
	"strings"
)

// Run executes an external network configuration command and returns its
// combined output. Tests replace it to observe commands without root.
var Run = func(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// RunStdin executes an external command with stdin supplied and returns its
// combined output. Tests replace it to observe batched commands without root.
var RunStdin = func(stdin string, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd.CombinedOutput()
}

// LookPath resolves a binary on PATH. Tests replace it to simulate missing tools.
var LookPath = exec.LookPath

// LookupInterfaceIndex returns the kernel interface index for name. Tests
// replace it to verify interface binding without creating real links.
var LookupInterfaceIndex = func(name string) (int, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return iface.Index, nil
}
