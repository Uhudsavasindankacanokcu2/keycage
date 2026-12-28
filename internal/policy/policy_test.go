package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHostNormalizationAndAntiBypass(t *testing.T) {
	p := NewDefault()

	// Canonical allowed hosts (including uppercase and single trailing dot)
	if !p.Allow("OPENAI_API_KEY", "api.openai.com", "POST", "/v1/chat/completions") {
		t.Fatal("expected api.openai.com allowed")
	}
	if !p.Allow("OPENAI_API_KEY", "API.OPENAI.COM.:443", "POST", "/v1/responses") {
		t.Fatal("expected uppercase+trailing-dot+port to normalize cleanly")
	}
	if !p.Allow("AWS_ACCESS_KEY_ID", "s3.us-east-1.amazonaws.com", "GET", "/bucket") {
		t.Fatal("expected *.amazonaws.com wildcard match")
	}

	// Security bypass attempts MUST be denied
	denied := []string{
		"api.openai.com.evil.com",
		"evil-api.openai.com",
		"api.openai.com@evil.com",
		"api.openai.com..",
		"127.0.0.1",
		"[::ffff:127.0.0.1]",
		"evilamazonaws.com",
		"amazonaws.com.attacker.tld",
		"api.github.com", // cross-provider exfil!
	}
	for _, host := range denied {
		if p.Allow("OPENAI_API_KEY", host, "POST", "/") {
			t.Fatalf("SECURITY FAILURE: host %q was unexpectedly allowed for OPENAI_API_KEY", host)
		}
		if p.Allow("AWS_ACCESS_KEY_ID", host, "GET", "/") {
			t.Fatalf("SECURITY FAILURE: host %q was unexpectedly allowed for AWS_ACCESS_KEY_ID", host)
		}
	}

	// Unknown secret MUST fail closed
	if p.Allow("UNKNOWN_CUSTOM_SECRET", "api.openai.com", "GET", "/") {
		t.Fatal("unknown secret must fail closed")
	}
}

func TestCustomTOMLPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keycage.toml")
	src := `
[global]
deny_hosts = ["webhook.site", "*.evil.example"]

[secrets.INTERNAL_API_KEY]
hosts = ["api.corp.internal"]
methods = ["GET", "POST"]
paths = ["/v1/"]
`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	p := NewDefault()
	if err := p.LoadTOML(path); err != nil {
		t.Fatalf("LoadTOML: %v", err)
	}
	if !p.Allow("INTERNAL_API_KEY", "api.corp.internal", "POST", "/v1/items") {
		t.Fatal("expected custom policy rule to allow /v1/items")
	}
	if p.Allow("INTERNAL_API_KEY", "api.corp.internal", "DELETE", "/v1/items") {
		t.Fatal("expected DELETE to be denied by methods allowlist")
	}
	if p.Allow("INTERNAL_API_KEY", "api.corp.internal", "GET", "/admin/secrets") {
		t.Fatal("expected /admin/secrets to be denied by paths allowlist")
	}
}
