package sandbox

import "os/exec"

// Options controls OS-level child sandboxing.
type Options struct {
	ProxyPort  int
	DenyPaths  []string // extra credential files (e.g., --env-file, vault path) to block from child reads
	StrictLock bool
}

// Result describes the sandboxed exec.Cmd and cleanup hook.
type Result struct {
	Cmd     *exec.Cmd
	Cleanup func()
	Mode    string // human-readable enforcement description
}

// WrapCommand wraps name+args in an OS-enforced egress and secret-file sandbox when StrictLock is true.
func WrapCommand(name string, args []string, opts Options) (*Result, error) {
	if !opts.StrictLock {
		return &Result{
			Cmd:     exec.Command(name, args...),
			Cleanup: func() {},
			Mode:    "proxy-env (no OS sandbox; pass --lock for kernel egress/file isolation)",
		}, nil
	}
	return wrapPlatform(name, args, opts)
}
