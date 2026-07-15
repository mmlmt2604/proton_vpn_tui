package platform

import "fmt"

func OpenBrowser(env Env, url string, run func(string, ...string) error) error {
	var name string
	var args []string
	switch env.Kind {
	case EnvWSL2:
		name = "cmd.exe"
		args = []string{"/C", "start", "", url}
	case EnvLinux:
		name = "xdg-open"
		args = []string{url}
	default:
		return fmt.Errorf("open browser: unsupported environment %q", env.Kind)
	}

	if run == nil {
		return fmt.Errorf("open browser with %s: runner is nil", name)
	}
	if err := run(name, args...); err != nil {
		return fmt.Errorf("open browser with %s: %w", name, err)
	}
	return nil
}
