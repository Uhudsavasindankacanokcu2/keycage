package demo

import (
	"bytes"
	"strings"
	"testing"
)

func TestEndToEndLiveDemo(t *testing.T) {
	var buf bytes.Buffer
	if err := Run(&buf); err != nil {
		t.Fatalf("demo.Run failed: %v\noutput:\n%s", err, buf.String())
	}
	out := buf.String()
	if !strings.Contains(out, "5/5 scenarios verified") || !strings.Contains(out, "attacker_hits=0") {
		t.Fatalf("unexpected demo output:\n%s", out)
	}
}
