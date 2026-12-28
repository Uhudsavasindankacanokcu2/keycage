package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/keycage/internal/proxy"
)

func TestHashChainedAuditVerifyAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	l, err := NewLogger(logPath)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(proxy.Event{Timestamp: "2026-12-28T10:00:00Z", Action: "INJECT", Method: "POST", Host: "api.openai.com", Path: "/v1/responses", Status: 200, Secrets: []string{"OPENAI_API_KEY"}})
	l.Record(proxy.Event{Timestamp: "2026-12-28T10:00:01Z", Action: "BLOCK_EXFIL", Method: "POST", Host: "evil.com", Path: "/steal", Status: 403, Secrets: []string{"OPENAI_API_KEY"}})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	n, err := VerifyFile(logPath)
	if err != nil || n != 2 {
		t.Fatalf("VerifyFile failed: n=%d err=%v", n, err)
	}

	// Tamper with an entry in the file -> VerifyFile MUST fail!
	raw, _ := os.ReadFile(logPath)
	tampered := strings.Replace(string(raw), "BLOCK_EXFIL", "ALLOW", 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(logPath); err == nil {
		t.Fatal("SECURITY FAILURE: VerifyFile failed to catch tampered audit log")
	}
}
