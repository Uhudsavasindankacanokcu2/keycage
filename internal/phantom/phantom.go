package phantom

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
)

// SecretPair binds an environment variable name to its real secret and ephemeral phantom token.
type SecretPair struct {
	Name    string
	Real    string
	Phantom string
	needles []encodedNeedle
}

type encodedNeedle struct {
	encoding string
	raw      []byte
}

// BlockHit describes a detected attempt to transmit a phantom token to an unauthorized destination.
type BlockHit struct {
	SecretName string
	Encoding   string
}

// Registry holds all active phantom<->real mappings for a single keycage session.
type Registry struct {
	pairs      []*SecretPair
	byName     map[string]*SecretPair
	byPhantom  map[string]*SecretPair
	maxRealLen int
	scrubPairs []scrubEntry
}

type scrubEntry struct {
	realNeedle []byte
	replace    []byte
}

// NewRegistry creates format-preserving cryptographic phantom tokens for every secret.
func NewRegistry(secrets map[string]string) (*Registry, error) {
	reg := &Registry{
		byName:    make(map[string]*SecretPair, len(secrets)),
		byPhantom: make(map[string]*SecretPair, len(secrets)),
	}
	names := make([]string, 0, len(secrets))
	for k := range secrets {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		realVal := secrets[name]
		if realVal == "" {
			continue
		}
		tok, err := generateFormatPreserving(name)
		if err != nil {
			return nil, err
		}
		sp := &SecretPair{
			Name:    name,
			Real:    realVal,
			Phantom: tok,
			needles: buildNeedles(tok),
		}
		reg.pairs = append(reg.pairs, sp)
		reg.byName[name] = sp
		reg.byPhantom[tok] = sp

		// Register scrubbing needles for real secret (raw + URL-encoded + JSON-escaped)
		if len(realVal) >= 6 {
			repl := []byte(tok)
			reg.addScrub([]byte(realVal), repl)
			ue := url.QueryEscape(realVal)
			if ue != realVal {
				reg.addScrub([]byte(ue), repl)
			}
			b64 := base64.StdEncoding.EncodeToString([]byte(realVal))
			reg.addScrub([]byte(b64), repl)
		}
	}
	// Longest needles first to avoid partial-prefix shadowing
	sort.Slice(reg.scrubPairs, func(i, j int) bool {
		return len(reg.scrubPairs[i].realNeedle) > len(reg.scrubPairs[j].realNeedle)
	})
	return reg, nil
}

func (r *Registry) addScrub(needle, repl []byte) {
	if len(needle) > r.maxRealLen {
		r.maxRealLen = len(needle)
	}
	r.scrubPairs = append(r.scrubPairs, scrubEntry{realNeedle: needle, replace: repl})
}

func generateFormatPreserving(name string) (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	h := hex.EncodeToString(raw)                     // 48 hex chars
	b64 := base64.RawStdEncoding.EncodeToString(raw) // 32 base64 chars
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "OPENAI"):
		return "sk-proj-kcg_" + h[:36], nil
	case strings.Contains(upper, "ANTHROPIC"):
		return "sk-ant-api03-kcg_" + h[:32], nil
	case upper == "GITHUB_TOKEN" || upper == "GH_TOKEN":
		return "ghp_kcg" + h[:33], nil
	case strings.Contains(upper, "STRIPE"):
		return "sk_live_kcg_" + h[:32], nil
	case upper == "AWS_ACCESS_KEY_ID":
		return "AKIAKCG" + strings.ToUpper(h[:13]), nil
	case upper == "AWS_SECRET_ACCESS_KEY":
		return "kcgAwsSec/" + b64[:30], nil
	case strings.Contains(upper, "SLACK"):
		return "xoxb-kcg-" + h[:32], nil
	case strings.Contains(upper, "NPM"):
		return "npm_kcg" + h[:32], nil
	case strings.Contains(upper, "PYPI"):
		return "pypi-kcg_" + h[:32], nil
	case strings.Contains(upper, "GITLAB"):
		return "glpat-kcg_" + h[:24], nil
	case strings.Contains(upper, "HF_") || strings.Contains(upper, "HUGGINGFACE"):
		return "hf_kcg" + h[:31], nil
	default:
		return "kcg_" + h[:36], nil
	}
}

func buildNeedles(tok string) []encodedNeedle {
	raw := []byte(tok)
	seen := make(map[string]bool)
	var out []encodedNeedle
	add := func(enc string, b []byte) {
		s := string(b)
		if len(b) == 0 || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, encodedNeedle{encoding: enc, raw: b})
	}
	add("raw", raw)
	add("url", []byte(url.QueryEscape(tok)))
	add("base64", []byte(base64.StdEncoding.EncodeToString(raw)))
	add("base64-raw", []byte(base64.RawStdEncoding.EncodeToString(raw)))
	add("base64url", []byte(base64.URLEncoding.EncodeToString(raw)))
	add("base64url-raw", []byte(base64.RawURLEncoding.EncodeToString(raw)))
	add("hex-lower", []byte(hex.EncodeToString(raw)))
	add("hex-upper", []byte(strings.ToUpper(hex.EncodeToString(raw))))
	return out
}

// PhantomEnv returns the map of env var -> phantom token for the child process.
func (r *Registry) PhantomEnv() map[string]string {
	out := make(map[string]string, len(r.pairs))
	for _, p := range r.pairs {
		out[p.Name] = p.Phantom
	}
	return out
}

// ByName returns the SecretPair for an env var name.
func (r *Registry) ByName(name string) (*SecretPair, bool) {
	sp, ok := r.byName[name]
	return sp, ok
}

// ByPhantom returns the SecretPair matching a phantom token.
func (r *Registry) ByPhantom(tok string) (*SecretPair, bool) {
	sp, ok := r.byPhantom[tok]
	return sp, ok
}

// Zero wipes all real secret references from the registry.
func (r *Registry) Zero() {
	for _, p := range r.pairs {
		p.Real = ""
	}
	for i := range r.scrubPairs {
		for j := range r.scrubPairs[i].realNeedle {
			r.scrubPairs[i].realNeedle[j] = 0
		}
	}
}

// Materialize scans data for any phantom token (raw or encoded).
//   - If a phantom token appears and allowed(name) is true (raw or URL-encoded), it is swapped for the real secret.
//   - If a phantom token appears (in ANY encoding: raw, URL, Base64, Base64URL, Hex) and allowed(name) is false,
//     it is returned in blocked so the proxy immediately kills the request with 403.
func (r *Registry) Materialize(data []byte, allowed func(name string) bool) (out []byte, injected []string, blocked []BlockHit) {
	if len(data) == 0 || len(r.pairs) == 0 {
		return data, nil, nil
	}
	out = data
	copied := false
	injectedSet := make(map[string]bool)

	for _, sp := range r.pairs {
		for _, n := range sp.needles {
			if !bytes.Contains(out, n.raw) {
				continue
			}
			if !allowed(sp.Name) {
				blocked = append(blocked, BlockHit{SecretName: sp.Name, Encoding: n.encoding})
				continue
			}
			// Authorized destination: materialize raw or URL-encoded tokens cleanly.
			var repl []byte
			switch n.encoding {
			case "raw":
				repl = []byte(sp.Real)
			case "url":
				repl = []byte(url.QueryEscape(sp.Real))
			case "base64":
				repl = []byte(base64.StdEncoding.EncodeToString([]byte(sp.Real)))
			case "base64-raw":
				repl = []byte(base64.RawStdEncoding.EncodeToString([]byte(sp.Real)))
			default:
				// Unusual encodings (hex, etc.) even to allowed host are left unswapped unless raw/url/b64
				continue
			}
			if !copied {
				out = append([]byte(nil), data...)
				copied = true
			}
			out = bytes.ReplaceAll(out, n.raw, repl)
			if !injectedSet[sp.Name] {
				injectedSet[sp.Name] = true
				injected = append(injected, sp.Name)
			}
		}
	}
	return out, injected, blocked
}

// MaterializeBasicAuth inspects and optionally materializes an HTTP "Basic <b64>" Authorization header.
func (r *Registry) MaterializeBasicAuth(authHeader string, allowed func(name string) bool) (newHeader string, injected []string, blocked []BlockHit) {
	if !strings.HasPrefix(authHeader, "Basic ") && !strings.HasPrefix(authHeader, "basic ") {
		return authHeader, nil, nil
	}
	b64 := strings.TrimSpace(authHeader[6:])
	dec, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return authHeader, nil, nil
	}
	out, inj, blk := r.Materialize(dec, allowed)
	if len(blk) > 0 || len(inj) == 0 {
		return authHeader, inj, blk
	}
	return "Basic " + base64.StdEncoding.EncodeToString(out), inj, nil
}

// ScrubChunk performs streaming overlap response scrubbing so an echoed real secret
// split across two SSE/TCP chunks is still replaced with its phantom token without buffering
// the entire response body.
func (r *Registry) ScrubChunk(prevTail, chunk []byte, eof bool) (emit []byte, nextTail []byte) {
	if len(r.scrubPairs) == 0 {
		return append(prevTail, chunk...), nil
	}
	buf := make([]byte, 0, len(prevTail)+len(chunk))
	buf = append(buf, prevTail...)
	buf = append(buf, chunk...)
	for _, se := range r.scrubPairs {
		if bytes.Contains(buf, se.realNeedle) {
			buf = bytes.ReplaceAll(buf, se.realNeedle, se.replace)
		}
	}
	if eof || r.maxRealLen <= 1 {
		return buf, nil
	}
	keep := r.maxRealLen - 1
	if len(buf) <= keep {
		return nil, buf
	}
	split := len(buf) - keep
	return buf[:split], append([]byte(nil), buf[split:]...)
}
