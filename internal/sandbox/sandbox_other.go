//go:build !darwin && !linux

package sandbox

import (
	"fmt"
	"os/exec"
)

func wrapPlatform(name string, args []string, opts Options) (*Result, error) {
	return &Result{
		Cmd:     exec.Command(name, args...),
		Cleanup: func() {},
		Mode:    fmt.Sprintf("proxy-env (OS sandbox unsupported on this platform; loopback:%d)", opts.ProxyPort),
	}, nil
}
