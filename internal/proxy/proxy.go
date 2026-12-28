package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Uhudsavasindankacanokcu2/keycage/internal/ca"
	"github.com/Uhudsavasindankacanokcu2/keycage/internal/phantom"
	"github.com/Uhudsavasindankacanokcu2/keycage/internal/policy"
	"github.com/Uhudsavasindankacanokcu2/keycage/internal/sigv4"
)

const maxInspectBodyBytes = 16 << 20 // 16 MiB

// Event represents a single audited proxy decision.
type Event struct {
	Timestamp string   `json:"ts"`
	Action    string   `json:"action"` // ALLOW, INJECT, SIGV4_RESIGN, BLOCK_EXFIL, BLOCK_HOST_MISMATCH
	Method    string   `json:"method"`
	Host      string   `json:"host"`
	Path      string   `json:"path"`
	Status    int      `json:"status"`
	Secrets   []string `json:"secrets,omitempty"`
	Encoding  string   `json:"encoding,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	LatencyMs float64  `json:"latency_ms"`
}

// EventSink receives real-time audit events from the proxy.
type EventSink interface {
	Record(ev Event)
}

// Config configures a local keycage credential proxy.
type Config struct {
	CA                *ca.EphemeralCA
	Registry          *phantom.Registry
	Policy            *policy.Policy
	Sink              EventSink
	UpstreamTransport http.RoundTripper // optional; defaults to verified TLS transport
	Quiet             bool
	AlertWriter       io.Writer // optional stderr writer for live block alerts
}

// Server is the loopback HTTP + HTTPS CONNECT MITM credential proxy.
type Server struct {
	cfg      Config
	ln       net.Listener
	httpSrv  *http.Server
	upstream http.RoundTripper
	wg       sync.WaitGroup
}

// Start binds 127.0.0.1:0 and starts serving proxy requests immediately.
func Start(cfg Config) (*Server, error) {
	if cfg.CA == nil || cfg.Registry == nil || cfg.Policy == nil {
		return nil, errors.New("proxy requires CA, Registry, and Policy")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bind loopback proxy: %w", err)
	}
	tr := cfg.UpstreamTransport
	if tr == nil {
		tr = &http.Transport{
			Proxy:               nil, // NEVER recurse through HTTP_PROXY
			DialContext:         (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			DisableCompression:  false,
		}
	}
	s := &Server{
		cfg:      cfg,
		ln:       ln,
		upstream: tr,
	}
	s.httpSrv = &http.Server{
		Handler:           http.HandlerFunc(s.handleHTTP),
		ReadHeaderTimeout: 30 * time.Second,
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_ = s.httpSrv.Serve(ln)
	}()
	return s, nil
}

// Addr returns the host:port address (127.0.0.1:<port>).
func (s *Server) Addr() string {
	return s.ln.Addr().String()
}

// Port returns the ephemeral TCP port bound on 127.0.0.1.
func (s *Server) Port() int {
	return s.ln.Addr().(*net.TCPAddr).Port
}

// URL returns "http://127.0.0.1:<port>".
func (s *Server) URL() string {
	return "http://" + s.Addr()
}

// Close shuts down the proxy cleanly.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := s.httpSrv.Shutdown(ctx)
	_ = s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.processAndForward(w, r, "http", r.Host)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	connectAuthority := r.Host
	connectHost, err := policy.NormalizeHost(connectAuthority)
	if err != nil {
		http.Error(w, "invalid CONNECT host", http.StatusBadRequest)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	rawConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer rawConn.Close()

	if _, err := io.WriteString(rawConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			target := connectHost
			if hello != nil && hello.ServerName != "" {
				if nh, err := policy.NormalizeHost(hello.ServerName); err == nil {
					target = nh
				}
			}
			return s.cfg.CA.GetCertificate(target)
		},
	}

	tlsConn := tls.Server(rawConn, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	sniHost := connectHost
	if sn := tlsConn.ConnectionState().ServerName; sn != "" {
		if nh, err := policy.NormalizeHost(sn); err == nil {
			sniHost = nh
		}
	}
	// Anti-domain-fronting check: TLS SNI (when sent) MUST match CONNECT authority.
	if sniHost != connectHost {
		s.emitEvent(Event{
			Action: "BLOCK_HOST_MISMATCH",
			Method: "CONNECT",
			Host:   connectHost,
			Status: http.StatusForbidden,
			Reason: fmt.Sprintf("TLS SNI %q does not match CONNECT authority %q", sniHost, connectHost),
		})
		return
	}

	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		bw := &connResponseWriter{conn: tlsConn, header: make(http.Header)}
		s.processAndForward(bw, req, "https", connectAuthority)
		_ = bw.finish()
		if req.Close || strings.EqualFold(req.Header.Get("Connection"), "close") {
			return
		}
	}
}

func (s *Server) processAndForward(w http.ResponseWriter, r *http.Request, scheme, tunnelAuthority string) {
	t0 := time.Now()
	targetAuthority := r.Host
	if targetAuthority == "" {
		targetAuthority = tunnelAuthority
	}
	reqHost, err := policy.NormalizeHost(targetAuthority)
	if err != nil {
		s.writeBlockJSON(w, http.StatusBadRequest, "keycage_invalid_host", "", targetAuthority, "malformed Host header")
		return
	}

	// Anti-domain-fronting check inside HTTPS CONNECT tunnels:
	// HTTP Host header MUST match the CONNECT/SNI authority.
	if scheme == "https" && tunnelAuthority != "" {
		tunHost, terr := policy.NormalizeHost(tunnelAuthority)
		if terr != nil || tunHost != reqHost {
			reason := fmt.Sprintf("Host header %q does not match TLS tunnel %q (domain fronting blocked)", reqHost, tunHost)
			s.recordAndAlert(Event{
				Action:    "BLOCK_HOST_MISMATCH",
				Method:    r.Method,
				Host:      reqHost,
				Path:      r.URL.Path,
				Status:    http.StatusForbidden,
				Reason:    reason,
				LatencyMs: msSince(t0),
			})
			s.writeBlockJSON(w, http.StatusForbidden, "keycage_host_mismatch", "", reqHost, reason)
			return
		}
	}

	// Read request body up to maxInspectBodyBytes for scanning & materialization.
	var bodyBytes []byte
	if r.Body != nil {
		limited := io.LimitReader(r.Body, maxInspectBodyBytes+1)
		b, err := io.ReadAll(limited)
		_ = r.Body.Close()
		if err != nil {
			http.Error(w, "failed reading request body", http.StatusBadGateway)
			return
		}
		if len(b) > maxInspectBodyBytes {
			http.Error(w, "request body exceeds keycage inspection limit", http.StatusRequestEntityTooLarge)
			return
		}
		bodyBytes = b
	}

	urlPath := r.URL.Path
	if urlPath == "" {
		urlPath = "/"
	}
	allowFn := func(secretName string) bool {
		return s.cfg.Policy.Allow(secretName, reqHost, r.Method, urlPath)
	}

	// Clone request for upstream forwarding.
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL.Scheme = scheme
	outReq.URL.Host = targetAuthority
	outReq.Host = targetAuthority
	stripHopHeaders(outReq.Header)

	var injectedAll []string
	injectedSeen := make(map[string]bool)
	addInjected := func(names []string) {
		for _, n := range names {
			if !injectedSeen[n] {
				injectedSeen[n] = true
				injectedAll = append(injectedAll, n)
			}
		}
	}

	// 1. Check & materialize URL path + query string.
	if outReq.URL.RawQuery != "" {
		qOut, inj, blk := s.cfg.Registry.Materialize([]byte(outReq.URL.RawQuery), allowFn)
		if len(blk) > 0 {
			s.handleBlock(w, r, reqHost, urlPath, blk[0], "query string", t0)
			return
		}
		outReq.URL.RawQuery = string(qOut)
		addInjected(inj)
	}
	if outReq.URL.Path != "" {
		pOut, inj, blk := s.cfg.Registry.Materialize([]byte(outReq.URL.Path), allowFn)
		if len(blk) > 0 {
			s.handleBlock(w, r, reqHost, urlPath, blk[0], "URL path", t0)
			return
		}
		outReq.URL.Path = string(pOut)
		addInjected(inj)
	}

	// 2. Check for AWS SigV4 in-flight HMAC-SHA256 re-signing BEFORE generic header scan.
	sigv4Resigned := false
	if akPair, okAK := s.cfg.Registry.ByName("AWS_ACCESS_KEY_ID"); okAK {
		if skPair, okSK := s.cfg.Registry.ByName("AWS_SECRET_ACCESS_KEY"); okSK {
			awsAllowed := allowFn("AWS_ACCESS_KEY_ID") && allowFn("AWS_SECRET_ACCESS_KEY")
			resigned, err := sigv4.ResignInFlight(outReq, bodyBytes, akPair.Phantom, akPair.Real, skPair.Real, awsAllowed)
			if errors.Is(err, sigv4.ErrExfilBlocked) {
				s.handleBlock(w, r, reqHost, urlPath, phantom.BlockHit{
					SecretName: "AWS_ACCESS_KEY_ID",
					Encoding:   "aws-sigv4",
				}, "Authorization header", t0)
				return
			}
			if resigned {
				sigv4Resigned = true
				addInjected([]string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"})
			}
		}
	}

	// 3. Scan & materialize all HTTP headers (including decoded Basic Auth).
	for k, vals := range outReq.Header {
		for i, v := range vals {
			if strings.EqualFold(k, "Authorization") && (strings.HasPrefix(v, "Basic ") || strings.HasPrefix(v, "basic ")) {
				newHdr, inj, blk := s.cfg.Registry.MaterializeBasicAuth(v, allowFn)
				if len(blk) > 0 {
					s.handleBlock(w, r, reqHost, urlPath, blk[0], "Authorization Basic header", t0)
					return
				}
				vals[i] = newHdr
				addInjected(inj)
				continue
			}
			hOut, inj, blk := s.cfg.Registry.Materialize([]byte(v), allowFn)
			if len(blk) > 0 {
				s.handleBlock(w, r, reqHost, urlPath, blk[0], fmt.Sprintf("header %s", k), t0)
				return
			}
			vals[i] = string(hOut)
			addInjected(inj)
		}
	}

	// 4. Scan & materialize request body.
	if len(bodyBytes) > 0 {
		bOut, inj, blk := s.cfg.Registry.Materialize(bodyBytes, allowFn)
		if len(blk) > 0 {
			s.handleBlock(w, r, reqHost, urlPath, blk[0], "request body", t0)
			return
		}
		bodyBytes = bOut
		addInjected(inj)
		outReq.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		outReq.ContentLength = int64(len(bodyBytes))
		outReq.Header.Set("Content-Length", strconv.Itoa(len(bodyBytes)))
	} else {
		outReq.Body = http.NoBody
		outReq.ContentLength = 0
	}

	// 5. Forward upstream over verified TLS.
	resp, err := s.upstream.RoundTrip(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("keycage upstream error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Copy response headers, scrubbing any echoed real secrets in header values too.
	dstHdr := w.Header()
	for k, vals := range resp.Header {
		if isHopHeader(k) || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			scrubbed, _ := s.cfg.Registry.ScrubChunk(nil, []byte(v), true)
			dstHdr.Add(k, string(scrubbed))
		}
	}
	w.WriteHeader(resp.StatusCode)

	// Stream response body through sliding-window overlap scrubber (SSE-safe!).
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 16*1024)
	var tail []byte
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			emit, nextTail := s.cfg.Registry.ScrubChunk(tail, buf[:n], false)
			tail = nextTail
			if len(emit) > 0 {
				if _, werr := w.Write(emit); werr != nil {
					break
				}
				if canFlush {
					flusher.Flush()
				}
			}
		}
		if rerr != nil {
			emit, _ := s.cfg.Registry.ScrubChunk(tail, nil, true)
			if len(emit) > 0 {
				_, _ = w.Write(emit)
				if canFlush {
					flusher.Flush()
				}
			}
			break
		}
	}

	action := "ALLOW"
	if sigv4Resigned {
		action = "SIGV4_RESIGN"
	} else if len(injectedAll) > 0 {
		action = "INJECT"
	}
	s.emitEvent(Event{
		Action:    action,
		Method:    r.Method,
		Host:      reqHost,
		Path:      urlPath,
		Status:    resp.StatusCode,
		Secrets:   injectedAll,
		LatencyMs: msSince(t0),
	})
}

func (s *Server) handleBlock(w http.ResponseWriter, r *http.Request, host, urlPath string, hit phantom.BlockHit, where string, t0 time.Time) {
	reason := fmt.Sprintf("secret %s (%s) in %s is not authorized for host %q", hit.SecretName, hit.Encoding, where, host)
	s.recordAndAlert(Event{
		Action:    "BLOCK_EXFIL",
		Method:    r.Method,
		Host:      host,
		Path:      urlPath,
		Status:    http.StatusForbidden,
		Secrets:   []string{hit.SecretName},
		Encoding:  hit.Encoding,
		Reason:    reason,
		LatencyMs: msSince(t0),
	})
	s.writeBlockJSON(w, http.StatusForbidden, "keycage_exfiltration_blocked", hit.SecretName, host, reason)
}

func (s *Server) writeBlockJSON(w http.ResponseWriter, code int, errCode, secret, host, reason string) {
	payload, _ := json.Marshal(map[string]string{
		"error":  errCode,
		"secret": secret,
		"host":   host,
		"reason": reason,
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Keycage-Blocked", "true")
	w.WriteHeader(code)
	_, _ = w.Write(payload)
}

func (s *Server) emitEvent(ev Event) {
	ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	if s.cfg.Sink != nil {
		s.cfg.Sink.Record(ev)
	}
}

func (s *Server) recordAndAlert(ev Event) {
	s.emitEvent(ev)
	if !s.cfg.Quiet && s.cfg.AlertWriter != nil {
		fmt.Fprintf(s.cfg.AlertWriter, "\x1b[1;31m[keycage BLOCKED]\x1b[0m %s %s%s  %s\n", ev.Method, ev.Host, ev.Path, ev.Reason)
	}
}

func msSince(t time.Time) float64 {
	return float64(time.Since(t).Microseconds()) / 1000.0
}

func stripHopHeaders(h http.Header) {
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailers", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}

func isHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

// connResponseWriter writes chunked HTTP/1.1 responses directly onto a hijacked TLS tunnel connection
// with immediate Flush() support for SSE streaming.
type connResponseWriter struct {
	conn        net.Conn
	header      http.Header
	wroteHeader bool
	chunked     bool
}

func (w *connResponseWriter) Header() http.Header {
	return w.header
}

func (w *connResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.chunked = true
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", code, http.StatusText(code))
	w.header.Del("Content-Length")
	w.header.Set("Transfer-Encoding", "chunked")
	for k, vals := range w.header {
		for _, v := range vals {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	_, _ = io.WriteString(w.conn, b.String())
}

func (w *connResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if _, err := fmt.Fprintf(w.conn, "%x\r\n", len(p)); err != nil {
		return 0, err
	}
	n, err := w.conn.Write(p)
	if err != nil {
		return n, err
	}
	if _, err := io.WriteString(w.conn, "\r\n"); err != nil {
		return n, err
	}
	return n, nil
}

func (w *connResponseWriter) Flush() {}

func (w *connResponseWriter) finish() error {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.chunked {
		_, err := io.WriteString(w.conn, "0\r\n\r\n")
		return err
	}
	return nil
}
