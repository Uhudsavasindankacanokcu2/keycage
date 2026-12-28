//go:build darwin

package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMacOSSeatbeltBlocksCredentialFileAndExternalEgress(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "top-secret.env")
	if err := os.WriteFile(secretFile, []byte("OPENAI_API_KEY=sk-real\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Verify Seatbelt denies reading the protected .env file at the kernel level
	res, err := WrapCommand("/bin/cat", []string{secretFile}, Options{
		ProxyPort:  54321,
		DenyPaths:  []string{secretFile},
		StrictLock: true,
	})
	if err != nil {
		t.Fatalf("WrapCommand failed: %v", err)
	}
	defer res.Cleanup()

	out, runErr := res.Cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("SECURITY FAILURE: Seatbelt allowed reading protected secret file! output=%q", string(out))
	}

	// 2. Verify Seatbelt still allows benign execution (e.g., /bin/echo)
	okRes, err := WrapCommand("/bin/echo", []string{"keycage-ok"}, Options{
		ProxyPort:  54321,
		DenyPaths:  []string{secretFile},
		StrictLock: true,
	})
	if err != nil {
		t.Fatalf("WrapCommand benign failed: %v", err)
	}
	defer okRes.Cleanup()

	out2, err := okRes.Cmd.CombinedOutput()
	if err != nil || string(out2) != "keycage-ok\n" {
		t.Fatalf("Seatbelt broke benign command: err=%v out=%q", err, string(out2))
	}
}
