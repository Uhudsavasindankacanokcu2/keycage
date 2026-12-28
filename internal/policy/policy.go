package policy

import (
	"bufio"
	"errors"
	"net"
	"os"
	"strings"
)

// SecretRule defines which hosts, HTTP methods, and path prefixes may receive a given secret.
type SecretRule struct {
	Hosts   []string
	Methods []string // empty means any HTTP method
	Paths   []string // empty means any path prefix
}

// Policy governs secret-to-destination authorization and global host denylists.
type Policy struct {
	Secrets   map[string]SecretRule
	DenyHosts []string
}

// DefaultCatalog returns built-in strict host allowlists for 25+ widely-used APIs.
func DefaultCatalog() map[string][]string {
	return map[string][]string{
		"OPENAI_API_KEY":            {"api.openai.com"},
		"ANTHROPIC_API_KEY":         {"api.anthropic.com"},
		"GEMINI_API_KEY":            {"generativelanguage.googleapis.com"},
		"GOOGLE_API_KEY":            {"generativelanguage.googleapis.com", "*.googleapis.com"},
		"GITHUB_TOKEN":              {"api.github.com", "github.com", "uploads.github.com"},
		"GH_TOKEN":                  {"api.github.com", "github.com", "uploads.github.com"},
		"STRIPE_SECRET_KEY":         {"api.stripe.com"},
		"STRIPE_API_KEY":            {"api.stripe.com"},
		"AWS_ACCESS_KEY_ID":         {"*.amazonaws.com"},
		"AWS_SECRET_ACCESS_KEY":     {"*.amazonaws.com"},
		"AWS_SESSION_TOKEN":         {"*.amazonaws.com"},
		"CLOUDFLARE_API_TOKEN":      {"api.cloudflare.com"},
		"VERCEL_TOKEN":              {"api.vercel.com"},
		"SLACK_BOT_TOKEN":           {"slack.com", "*.slack.com"},
		"SLACK_TOKEN":               {"slack.com", "*.slack.com"},
		"DISCORD_TOKEN":             {"discord.com", "discordapp.com"},
		"NPM_TOKEN":                 {"registry.npmjs.org"},
		"PYPI_API_TOKEN":            {"upload.pypi.org", "pypi.org"},
		"GITLAB_TOKEN":              {"gitlab.com"},
		"HF_TOKEN":                  {"huggingface.co", "api-inference.huggingface.co", "router.huggingface.co"},
		"HUGGINGFACE_TOKEN":         {"huggingface.co", "api-inference.huggingface.co", "router.huggingface.co"},
		"RESEND_API_KEY":            {"api.resend.com"},
		"SENDGRID_API_KEY":          {"api.sendgrid.com"},
		"TWILIO_AUTH_TOKEN":         {"api.twilio.com"},
		"LINEAR_API_KEY":            {"api.linear.app"},
		"DATADOG_API_KEY":           {"*.datadoghq.com", "*.datadoghq.eu"},
		"SENTRY_AUTH_TOKEN":         {"sentry.io", "*.ingest.sentry.io"},
		"GROQ_API_KEY":              {"api.groq.com"},
		"PERPLEXITY_API_KEY":        {"api.perplexity.ai"},
		"DIGITALOCEAN_TOKEN":        {"api.digitalocean.com"},
		"FLY_API_TOKEN":             {"api.machines.dev", "api.fly.io"},
		"SUPABASE_SERVICE_ROLE_KEY": {"*.supabase.co"},
		"OPENROUTER_API_KEY":        {"openrouter.ai"},
	}
}

// NewDefault creates a Policy pre-populated with DefaultCatalog.
func NewDefault() *Policy {
	p := &Policy{Secrets: make(map[string]SecretRule)}
	for k, hosts := range DefaultCatalog() {
		p.Secrets[k] = SecretRule{Hosts: hosts}
	}
	return p
}

// SetSecretHosts overrides or registers the allowed hosts for a secret name.
func (p *Policy) SetSecretHosts(name string, hosts []string) {
	if len(hosts) == 0 {
		return
	}
	r := p.Secrets[name]
	r.Hosts = append([]string(nil), hosts...)
	p.Secrets[name] = r
}

// LoadTOML merges a minimal keycage.toml policy file into p (zero external deps).
// Supports:
//
//	[global]
//	deny_hosts = ["webhook.site", "*.ngrok-free.app"]
//
//	[secrets.MY_CUSTOM_API_KEY]
//	hosts = ["api.example.com"]
//	methods = ["GET", "POST"]
//	paths = ["/v1/"]
func (p *Policy) LoadTOML(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	section := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if idx := strings.Index(val, " #"); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		}
		list := parseTOMLStringList(val)
		if section == "global" && key == "deny_hosts" {
			p.DenyHosts = append(p.DenyHosts, list...)
		} else if strings.HasPrefix(section, "secrets.") {
			secName := strings.TrimPrefix(section, "secrets.")
			secName = strings.Trim(secName, `"'`)
			r := p.Secrets[secName]
			switch key {
			case "hosts":
				r.Hosts = list
			case "methods":
				for i := range list {
					list[i] = strings.ToUpper(list[i])
				}
				r.Methods = list
			case "paths":
				r.Paths = list
			}
			p.Secrets[secName] = r
		}
	}
	return sc.Err()
}

func parseTOMLStringList(raw string) []string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "[")
	raw = strings.TrimSuffix(raw, "]")
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	var out []string
	for _, part := range parts {
		s := strings.TrimSpace(part)
		s = strings.Trim(s, `"'`)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// NormalizeHost canonicalizes a hostname or host:port authority safely.
// Rejects userinfo (@), whitespace, control characters, empty hosts, and IPv4-mapped IPv6 tricks.
func NormalizeHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty host")
	}
	if strings.ContainsAny(s, " \t\r\n/@\\") {
		return "", errors.New("invalid characters in host")
	}
	host := s
	if strings.HasPrefix(s, "[") {
		if h, _, err := net.SplitHostPort(s); err == nil {
			host = h
		} else {
			host = strings.Trim(s, "[]")
		}
	} else if strings.Count(s, ":") == 1 {
		if h, _, err := net.SplitHostPort(s); err == nil {
			host = h
		}
	}
	host = strings.ToLower(host)
	// Reject trailing-dot chaining like "api.openai.com.." BEFORE stripping a single FQDN dot.
	if strings.Contains(host, "..") {
		return "", errors.New("malformed hostname with consecutive dots")
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", errors.New("empty normalized host")
	}
	// Normalize IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 -> 127.0.0.1) so they cannot bypass checks.
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String(), nil
		}
		return ip.String(), nil
	}
	return host, nil
}

// MatchHost checks whether normalized host matches pattern.
// Strict wildcard semantics: "*.amazonaws.com" matches "s3.amazonaws.com" and
// "a.b.amazonaws.com", never "evilamazonaws.com" and never "amazonaws.com.evil.com".
func MatchHost(pattern, host string) bool {
	pat, err := NormalizeHost(strings.TrimPrefix(pattern, "*."))
	if err != nil {
		return false
	}
	h, err := NormalizeHost(host)
	if err != nil {
		return false
	}
	if strings.HasPrefix(strings.TrimSpace(pattern), "*.") {
		return strings.HasSuffix(h, "."+pat) && len(h) > len(pat)+1
	}
	return h == pat
}

// Allow checks whether secretName may be materialized for the given host, method, and URL path.
func (p *Policy) Allow(secretName, rawHost, method, urlPath string) bool {
	h, err := NormalizeHost(rawHost)
	if err != nil {
		return false
	}
	for _, deny := range p.DenyHosts {
		if MatchHost(deny, h) {
			return false
		}
	}
	rule, ok := p.Secrets[secretName]
	if !ok || len(rule.Hosts) == 0 {
		// Fail closed: unknown secrets without an explicit host rule are NEVER sent anywhere.
		return false
	}
	hostOK := false
	for _, pat := range rule.Hosts {
		if MatchHost(pat, h) {
			hostOK = true
			break
		}
	}
	if !hostOK {
		return false
	}
	if len(rule.Methods) > 0 {
		m := strings.ToUpper(method)
		methodOK := false
		for _, allowedM := range rule.Methods {
			if m == allowedM {
				methodOK = true
				break
			}
		}
		if !methodOK {
			return false
		}
	}
	if len(rule.Paths) > 0 {
		pathOK := false
		for _, pfx := range rule.Paths {
			if strings.HasPrefix(urlPath, pfx) {
				pathOK = true
				break
			}
		}
		if !pathOK {
			return false
		}
	}
	return true
}
