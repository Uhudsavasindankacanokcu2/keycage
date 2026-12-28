package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// ErrExfilBlocked is returned when a phantom AWS SigV4 credential is sent to an unauthorized host.
var ErrExfilBlocked = errors.New("aws sigv4 exfiltration blocked")

// ParsedHeader represents an AWS4-HMAC-SHA256 Authorization header.
type ParsedHeader struct {
	AccessKey     string
	DateStamp     string // YYYYMMDD
	Region        string
	Service       string
	SignedHeaders []string
	Signature     string
}

// ParseAuthorization parses an "AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=..." header.
func ParseAuthorization(raw string) (*ParsedHeader, bool) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "AWS4-HMAC-SHA256 ") {
		return nil, false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(raw, "AWS4-HMAC-SHA256 "))
	var cred, signed, sig string
	for _, part := range strings.Split(rest, ",") {
		p := strings.TrimSpace(part)
		switch {
		case strings.HasPrefix(p, "Credential="):
			cred = strings.TrimPrefix(p, "Credential=")
		case strings.HasPrefix(p, "SignedHeaders="):
			signed = strings.TrimPrefix(p, "SignedHeaders=")
		case strings.HasPrefix(p, "Signature="):
			sig = strings.TrimPrefix(p, "Signature=")
		}
	}
	if cred == "" || signed == "" || sig == "" {
		return nil, false
	}
	scope := strings.Split(cred, "/")
	if len(scope) != 5 || scope[4] != "aws4_request" {
		return nil, false
	}
	return &ParsedHeader{
		AccessKey:     scope[0],
		DateStamp:     scope[1],
		Region:        scope[2],
		Service:       scope[3],
		SignedHeaders: strings.Split(strings.ToLower(signed), ";"),
		Signature:     strings.ToLower(sig),
	}, true
}

// Sign computes a standard AWS Signature Version 4 Authorization header value for req and body.
func Sign(req *http.Request, body []byte, accessKey, secretKey, dateStamp, amzDate, region, service string, signedHeaders []string) string {
	// Ensure signedHeaders are unique, lowercase, sorted.
	seen := make(map[string]bool, len(signedHeaders))
	hdrs := make([]string, 0, len(signedHeaders))
	for _, h := range signedHeaders {
		lh := strings.ToLower(strings.TrimSpace(h))
		if lh != "" && !seen[lh] {
			seen[lh] = true
			hdrs = append(hdrs, lh)
		}
	}
	sort.Strings(hdrs)

	payloadHash := req.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
	}

	canonicalURI := canonicalizeURI(req.URL)
	canonicalQuery := canonicalizeQuery(req.URL.Query())

	var canonicalHeaders strings.Builder
	for _, h := range hdrs {
		var vals []string
		if h == "host" {
			hostVal := req.Host
			if hostVal == "" {
				hostVal = req.URL.Host
			}
			vals = []string{strings.TrimSpace(hostVal)}
		} else {
			rawVals := req.Header.Values(h)
			for _, v := range rawVals {
				vals = append(vals, collapseSpaces(strings.TrimSpace(v)))
			}
		}
		canonicalHeaders.WriteString(h)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(strings.Join(vals, ","))
		canonicalHeaders.WriteByte('\n')
	}

	signedList := strings.Join(hdrs, ";")
	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedList,
		payloadHash,
	}, "\n")

	crHash := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crHash[:]),
	}, "\n")

	signingKey := deriveSigningKey(secretKey, dateStamp, region, service)
	sigBytes := hmacSHA256(signingKey, stringToSign)
	sigHex := hex.EncodeToString(sigBytes)

	return fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedList, sigHex)
}

// ResignInFlight checks whether req carries a phantom AWS SigV4 Authorization header.
// If it matches phantomAccessKey:
//   - If allowed is false, returns (false, ErrExfilBlocked).
//   - If allowed is true, re-signs the request using realAccessKey/realSecretKey and returns (true, nil).
func ResignInFlight(
	req *http.Request,
	body []byte,
	phantomAccessKey, realAccessKey, realSecretKey string,
	allowed bool,
) (resigned bool, err error) {
	auth := req.Header.Get("Authorization")
	if auth == "" || phantomAccessKey == "" {
		return false, nil
	}
	parsed, ok := ParseAuthorization(auth)
	if !ok || parsed.AccessKey != phantomAccessKey {
		return false, nil
	}
	if !allowed {
		return false, ErrExfilBlocked
	}
	amzDate := req.Header.Get("X-Amz-Date")
	if amzDate == "" {
		amzDate = parsed.DateStamp + "T000000Z"
	}
	newAuth := Sign(
		req,
		body,
		realAccessKey,
		realSecretKey,
		parsed.DateStamp,
		amzDate,
		parsed.Region,
		parsed.Service,
		parsed.SignedHeaders,
	)
	req.Header.Set("Authorization", newAuth)
	return true, nil
}

func deriveSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func canonicalizeURI(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	return p
}

func canonicalizeQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		ek := awsURIEscape(k)
		for _, v := range vals {
			parts = append(parts, ek+"="+awsURIEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsURIEscape(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

func collapseSpaces(s string) string {
	var b strings.Builder
	inSpace := false
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
		} else {
			b.WriteByte(s[i])
			inSpace = false
		}
	}
	return b.String()
}
