//go:build darwin

package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// BuildSeatbeltProfile generates a macOS Seatbelt (SBPL) profile that:
//  1. Denies direct outbound IP connections except to localhost:<proxyPort>
//  2. Denies reading host credential directories (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, ~/.config/gh, ~/.config/keycage)
//     and sensitive dotfiles (~/.netrc, ~/.npmrc, ~/.pypirc) plus any extra DenyPaths.
func BuildSeatbeltProfile(opts Options) string {
	home, _ := os.UserHomeDir()
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(allow default)\n")

	// 1. Block reading sensitive credential stores from disk.
	var denySubpaths []string
	var denyLiterals []string
	if home != "" {
		denySubpaths = append(denySubpaths,
			filepath.Join(home, ".ssh"),
			filepath.Join(home, ".aws"),
			filepath.Join(home, ".gnupg"),
			filepath.Join(home, ".kube"),
			filepath.Join(home, ".config", "gh"),
			filepath.Join(home, ".config", "keycage"),
			filepath.Join(home, ".docker"),
		)
		denyLiterals = append(denyLiterals,
			filepath.Join(home, ".netrc"),
			filepath.Join(home, ".npmrc"),
			filepath.Join(home, ".pypirc"),
		)
	}
	for _, p := range opts.DenyPaths {
		if p == "" {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		// macOS Seatbelt evaluates canonical real paths (/private/var, /private/tmp),
		// so resolve symlinks AND block both paths to prevent symlink bypasses.
		candidates := []string{p}
		if realP, err := filepath.EvalSymlinks(p); err == nil && realP != p {
			candidates = append(candidates, realP)
		}
		for _, cand := range candidates {
			if fi, err := os.Stat(cand); err == nil && fi.IsDir() {
				denySubpaths = append(denySubpaths, cand)
			} else {
				denyLiterals = append(denyLiterals, cand)
			}
		}
	}

	if len(denySubpaths) > 0 || len(denyLiterals) > 0 {
		b.WriteString("(deny file-read*\n")
		for _, sp := range denySubpaths {
			fmt.Fprintf(&b, "  (subpath %q)\n", sp)
		}
		for _, lit := range denyLiterals {
			fmt.Fprintf(&b, "  (literal %q)\n", lit)
		}
		b.WriteString(")\n")
	}

	// 2. Pin outbound IP egress strictly to the local keycage loopback proxy port.
	// Allow local unix domain sockets (mDNSResponder, IPC) and inbound localhost binds for dev servers.
	if opts.ProxyPort > 0 {
		b.WriteString("(deny network-outbound (remote ip))\n")
		fmt.Fprintf(&b, "(allow network-outbound (remote ip \"localhost:%d\"))\n", opts.ProxyPort)
	}
	return b.String()
}

func wrapPlatform(name string, args []string, opts Options) (*Result, error) {
	sbExec, err := exec.LookPath("sandbox-exec")
	if err != nil {
		sbExec = "/usr/bin/sandbox-exec"
	}
	profile := BuildSeatbeltProfile(opts)
	f, err := os.CreateTemp("", "keycage-seatbelt-*.sb")
	if err != nil {
		return nil, fmt.Errorf("create seatbelt profile: %w", err)
	}
	profilePath := f.Name()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(profilePath)
		return nil, err
	}
	if _, err := f.WriteString(profile); err != nil {
		f.Close()
		os.Remove(profilePath)
		return nil, err
	}
	if err := f.Close(); err != nil {
		os.Remove(profilePath)
		return nil, err
	}

	sbArgs := make([]string, 0, len(args)+3)
	sbArgs = append(sbArgs, "-f", profilePath, name)
	sbArgs = append(sbArgs, args...)
	return &Result{
		Cmd:     exec.Command(sbExec, sbArgs...),
		Cleanup: func() { _ = os.Remove(profilePath) },
		Mode:    fmt.Sprintf("macOS Seatbelt (loopback:%d only + credential files denied)", opts.ProxyPort),
	}, nil
}
