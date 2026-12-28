package vault

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestEncryptDecryptAndTamperDetection(t *testing.T) {
	v := New()
	v.Entries["OPENAI_API_KEY"] = SecretEntry{Value: "sk-proj-" + "test-1234567890", Hosts: []string{"api.openai.com"}}
	v.Entries["GITHUB_TOKEN"] = SecretEntry{Value: "ghp_test_abcdef123456"}

	pass := []byte("correct-horse-battery-staple")
	blob, err := Encrypt(v, pass)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	got, err := Decrypt(blob, pass)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if got.Entries["OPENAI_API_KEY"].Value != "sk-proj-"+"test-1234567890" {
		t.Fatalf("unexpected decrypted value: %+v", got.Entries["OPENAI_API_KEY"])
	}

	// Wrong passphrase must fail
	if _, err := Decrypt(blob, []byte("wrong-passphrase")); err == nil {
		t.Fatal("expected wrong passphrase to fail GCM auth")
	}

	// Single bit flip in ciphertext must fail
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := Decrypt(tampered, pass); err == nil {
		t.Fatal("expected bit-flipped ciphertext to fail GCM auth")
	}

	// Header AAD tampering (e.g., iteration count byte) must fail
	hdrTampered := append([]byte(nil), blob...)
	hdrTampered[7] ^= 0x01
	if _, err := Decrypt(hdrTampered, pass); err == nil {
		t.Fatal("expected tampered header AAD to fail GCM auth")
	}
}

func TestSaveLoadFileAndEnvParser(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.kcv")
	v := New()
	v.Entries["STRIPE_SECRET_KEY"] = SecretEntry{Value: "sk_live_abc123"}
	if err := SaveFile(path, v, []byte("pw123")); err != nil {
		t.Fatalf("SaveFile: %v", err)
	}
	loaded, err := LoadFile(path, []byte("pw123"))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if loaded.Entries["STRIPE_SECRET_KEY"].Value != "sk_live_abc123" {
		t.Fatalf("mismatch after LoadFile")
	}

	envSrc := `
# comment
export OPENAI_API_KEY="sk-proj-abc"
GITHUB_TOKEN='ghp_xyz123'
PLAIN_KEY=hello_world # inline comment
`
	m, err := ParseEnv(strings.NewReader(envSrc))
	if err != nil {
		t.Fatalf("ParseEnv: %v", err)
	}
	if m["OPENAI_API_KEY"] != "sk-proj-abc" || m["GITHUB_TOKEN"] != "ghp_xyz123" || m["PLAIN_KEY"] != "hello_world" {
		t.Fatalf("unexpected parsed env: %+v", m)
	}
}
