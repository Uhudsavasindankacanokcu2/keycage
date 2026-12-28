package phantom

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
)

func TestMultiEncodingExfilDetectionAndScrubChunk(t *testing.T) {
	realKey := "sk-proj-" + "SUPER_SECRET_REAL_KEY_9876543210"
	reg, err := NewRegistry(map[string]string{
		"OPENAI_API_KEY": realKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Zero()

	tok := reg.PhantomEnv()["OPENAI_API_KEY"]
	if !strings.HasPrefix(tok, "sk-proj-kcg_") {
		t.Fatalf("expected format-preserving prefix, got %q", tok)
	}

	// Authorized raw replacement
	out, inj, blk := reg.Materialize([]byte("Bearer "+tok), func(string) bool { return true })
	if len(blk) != 0 || len(inj) != 1 || string(out) != "Bearer "+realKey {
		t.Fatalf("authorized materialize failed: out=%q inj=%v blk=%v", out, inj, blk)
	}

	// Unauthorized exfiltration in ALL encodings must be caught!
	variants := map[string][]byte{
		"raw":        []byte("key=" + tok),
		"url":        []byte("k=" + url.QueryEscape(tok)),
		"base64":     []byte(base64.StdEncoding.EncodeToString([]byte(tok))),
		"base64-raw": []byte(base64.RawStdEncoding.EncodeToString([]byte(tok))),
		"base64url":  []byte(base64.URLEncoding.EncodeToString([]byte(tok))),
		"hex-lower":  []byte(hex.EncodeToString([]byte(tok))),
		"hex-upper":  []byte(strings.ToUpper(hex.EncodeToString([]byte(tok)))),
	}
	for label, payload := range variants {
		_, _, blocked := reg.Materialize(payload, func(string) bool { return false })
		if len(blocked) == 0 {
			t.Fatalf("SECURITY FAILURE: failed to detect %s exfiltration", label)
		}
	}

	// Basic Auth header exfiltration detection
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:"+tok))
	_, _, blkBasic := reg.MaterializeBasicAuth(basic, func(string) bool { return false })
	if len(blkBasic) == 0 {
		t.Fatal("SECURITY FAILURE: failed to detect Basic Auth phantom exfil")
	}

	// Streaming response scrubbing across a chunk boundary right in the middle of the real secret!
	fullResp := []byte(`data: {"echo":"` + realKey + `","ok":true}` + "\n")
	cut := bytes.Index(fullResp, []byte("REAL_KEY"))
	var rebuilt []byte
	e1, tail := reg.ScrubChunk(nil, fullResp[:cut], false)
	rebuilt = append(rebuilt, e1...)
	e2, tail := reg.ScrubChunk(tail, fullResp[cut:], false)
	rebuilt = append(rebuilt, e2...)
	e3, _ := reg.ScrubChunk(tail, nil, true)
	rebuilt = append(rebuilt, e3...)

	if bytes.Contains(rebuilt, []byte(realKey)) {
		t.Fatalf("SECURITY FAILURE: real key survived chunk-boundary scrubbing: %q", rebuilt)
	}
	if !bytes.Contains(rebuilt, []byte(tok)) {
		t.Fatalf("expected scrubbed response to contain phantom token, got %q", rebuilt)
	}
}
