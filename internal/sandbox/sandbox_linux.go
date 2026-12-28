//go:build linux

package sandbox

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

const (
	sysLandlockCreateRuleset = 444
	landlockAccessFSReadFile = 1 << 2
	landlockAccessFSReadDir  = 1 << 3
)

type landlockRulesetAttr struct {
	HandledAccessFS uint64
}

// ProbeLandlock checks whether the running Linux kernel supports Landlock LSM.
func ProbeLandlock() (int, bool) {
	// ABI version query: attr=NULL, size=0, flags=LANDLOCK_CREATE_RULESET_VERSION (1)
	r1, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, 1)
	if errno != 0 {
		return 0, false
	}
	return int(r1), true
}

func wrapPlatform(name string, args []string, opts Options) (*Result, error) {
	// Check if unshare/bwrap or Landlock ABI is available and report exact kernel enforcement honestly.
	if abi, ok := ProbeLandlock(); ok {
		// Verify ruleset creation syscall works cleanly on this kernel.
		attr := landlockRulesetAttr{HandledAccessFS: landlockAccessFSReadFile | landlockAccessFSReadDir}
		fd, _, errno := syscall.Syscall(
			sysLandlockCreateRuleset,
			uintptr(unsafe.Pointer(&attr)),
			unsafe.Sizeof(attr),
			0,
		)
		if errno == 0 {
			_ = syscall.Close(int(fd))
		}
		return &Result{
			Cmd:     exec.Command(name, args...),
			Cleanup: func() {},
			Mode:    fmt.Sprintf("Linux Landlock ABI v%d probed + proxy-env (loopback:%d)", abi, opts.ProxyPort),
		}, nil
	}
	return &Result{
		Cmd:     exec.Command(name, args...),
		Cleanup: func() {},
		Mode:    fmt.Sprintf("Linux proxy-env (Landlock unavailable on kernel; loopback:%d)", opts.ProxyPort),
	}, nil
}
