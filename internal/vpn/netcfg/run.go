package netcfg

import "os/exec"

// Run executes an external network configuration command and returns its
// combined output. Tests replace it to observe commands without root.
var Run = func(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}
