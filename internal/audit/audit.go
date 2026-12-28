package audit

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Uhudsavasindankacanokcu2/keycage/internal/proxy"
)

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// ChainedEntry wraps a proxy.Event with a tamper-evident SHA-256 hash chain.
type ChainedEntry struct {
	Seq       int         `json:"seq"`
	PrevHash  string      `json:"prev_hash"`
	Event     proxy.Event `json:"event"`
	EntryHash string      `json:"entry_hash"`
}

// Logger writes hash-chained JSONL entries and broadcasts live events to SSE subscribers.
type Logger struct {
	mu       sync.Mutex
	file     *os.File
	seq      int
	prevHash string
	history  []ChainedEntry
	subs     map[chan ChainedEntry]struct{}
}

// NewLogger creates an audit Logger. If logPath is non-empty, events are appended atomically to disk.
func NewLogger(logPath string) (*Logger, error) {
	l := &Logger{
		prevHash: genesisHash,
		subs:     make(map[chan ChainedEntry]struct{}),
	}
	if logPath != "" {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		l.file = f
	}
	return l, nil
}

// Close closes the underlying log file if open.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

// Record implements proxy.EventSink.
func (l *Logger) Record(ev proxy.Event) {
	l.mu.Lock()
	l.seq++
	entry := ChainedEntry{
		Seq:      l.seq,
		PrevHash: l.prevHash,
		Event:    ev,
	}
	entry.EntryHash = computeEntryHash(entry.Seq, entry.PrevHash, entry.Event)
	l.prevHash = entry.EntryHash
	if len(l.history) < 500 {
		l.history = append(l.history, entry)
	}
	if l.file != nil {
		if line, err := json.Marshal(entry); err == nil {
			_, _ = l.file.Write(append(line, '\n'))
		}
	}
	for ch := range l.subs {
		select {
		case ch <- entry:
		default:
		}
	}
	l.mu.Unlock()
}

// Stats returns counts of total, injected, and blocked events recorded.
func (l *Logger) Stats() (total, injected, blocked int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.history {
		total++
		switch e.Event.Action {
		case "INJECT", "SIGV4_RESIGN":
			injected++
		case "BLOCK_EXFIL", "BLOCK_HOST_MISMATCH":
			blocked++
		}
	}
	return total, injected, blocked
}

func computeEntryHash(seq int, prev string, ev proxy.Event) string {
	raw, _ := json.Marshal(ev)
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|", seq, prev)
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyFile verifies every line's sequence number, prev_hash link, and SHA-256 entry_hash.
func VerifyFile(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	expectedPrev := genesisHash
	expectedSeq := 1
	count := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e ChainedEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return count, fmt.Errorf("line %d: corrupt JSON: %w", expectedSeq, err)
		}
		if e.Seq != expectedSeq {
			return count, fmt.Errorf("line %d: sequence gap (got seq=%d)", expectedSeq, e.Seq)
		}
		if e.PrevHash != expectedPrev {
			return count, fmt.Errorf("line %d: broken chain link (prev_hash mismatch)", expectedSeq)
		}
		want := computeEntryHash(e.Seq, e.PrevHash, e.Event)
		if e.EntryHash != want {
			return count, fmt.Errorf("line %d: tampered entry (hash mismatch)", expectedSeq)
		}
		expectedPrev = e.EntryHash
		expectedSeq++
		count++
	}
	if err := sc.Err(); err != nil {
		return count, err
	}
	if count == 0 {
		return 0, errors.New("audit log is empty")
	}
	return count, nil
}

// Dashboard serves a zero-dependency live local web inspector over SSE on 127.0.0.1:0.
type Dashboard struct {
	ln  net.Listener
	srv *http.Server
}

// StartDashboard starts the live SSE web UI bound strictly to 127.0.0.1.
func (l *Logger) StartDashboard() (*Dashboard, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dashboardHTML))
	})
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ch := make(chan ChainedEntry, 64)
		l.mu.Lock()
		snap := append([]ChainedEntry(nil), l.history...)
		l.subs[ch] = struct{}{}
		l.mu.Unlock()
		defer func() {
			l.mu.Lock()
			delete(l.subs, ch)
			l.mu.Unlock()
		}()

		for _, e := range snap {
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "data: %s\n\n", b)
		}
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case e := <-ch:
				b, _ := json.Marshal(e)
				fmt.Fprintf(w, "data: %s\n\n", b)
				flusher.Flush()
			}
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return &Dashboard{ln: ln, srv: srv}, nil
}

// URL returns http://127.0.0.1:<port>.
func (d *Dashboard) URL() string {
	return "http://" + d.ln.Addr().String()
}

// Close stops the local web dashboard.
func (d *Dashboard) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return d.srv.Shutdown(ctx)
}

const dashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>keycage live inspector</title>
<style>
  :root { --bg:#090d14; --panel:#0f1622; --border:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --green:#22c55e; --red:#ef4444; --cyan:#38bdf8; --amber:#f59e0b; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--text); font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace; }
  header { display:flex; align-items:center; justify-content:space-between; padding:12px 18px; border-bottom:1px solid var(--border); background:#0c121c; }
  h1 { margin:0; font-size:15px; letter-spacing:0.3px; }
  .stats { display:flex; gap:14px; font-size:12px; color:var(--muted); }
  .stats strong { color:var(--text); }
  .stats .blk { color:var(--red); }
  main { padding:14px 18px; }
  table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:6px; overflow:hidden; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { font-size:11px; text-transform:uppercase; color:var(--muted); background:#111a28; }
  .badge { display:inline-block; padding:2px 7px; border-radius:4px; font-size:11px; font-weight:600; }
  .INJECT, .SIGV4_RESIGN { background:rgba(56,189,248,0.16); color:var(--cyan); }
  .ALLOW { background:rgba(34,197,94,0.16); color:var(--green); }
  .BLOCK_EXFIL, .BLOCK_HOST_MISMATCH { background:rgba(239,68,68,0.2); color:#fca5a5; }
  .hash { color:var(--muted); font-size:11px; }
</style>
</head>
<body>
<header>
  <h1>keycage live credential firewall</h1>
  <div class="stats">
    <span>events: <strong id="c-total">0</strong></span>
    <span>injected: <strong id="c-inj">0</strong></span>
    <span>blocked: <strong id="c-blk" class="blk">0</strong></span>
  </div>
</header>
<main>
  <table>
    <thead><tr><th>#</th><th>Action</th><th>Method</th><th>Destination</th><th>Secrets / Reason</th><th>Status</th><th>Latency</th><th>Chain</th></tr></thead>
    <tbody id="rows"></tbody>
  </table>
</main>
<script>
const rows = document.getElementById("rows");
let total = 0, inj = 0, blk = 0;
function esc(s){ return String(s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;"); }
const es = new EventSource("/events");
es.onmessage = (m) => {
  const e = JSON.parse(m.data);
  const ev = e.event;
  total++;
  if (ev.action === "INJECT" || ev.action === "SIGV4_RESIGN") inj++;
  if (ev.action.startsWith("BLOCK")) blk++;
  document.getElementById("c-total").textContent = total;
  document.getElementById("c-inj").textContent = inj;
  document.getElementById("c-blk").textContent = blk;
  const tr = document.createElement("tr");
  const detail = ev.reason ? esc(ev.reason) : esc((ev.secrets||[]).join(", "));
  tr.innerHTML =
    "<td>" + e.seq + "</td>" +
    '<td><span class="badge ' + esc(ev.action) + '">' + esc(ev.action) + "</span></td>" +
    "<td>" + esc(ev.method) + "</td>" +
    "<td>" + esc(ev.host + ev.path) + "</td>" +
    "<td>" + detail + "</td>" +
    "<td>" + ev.status + "</td>" +
    "<td>" + Number(ev.latency_ms||0).toFixed(2) + " ms</td>" +
    '<td class="hash">' + esc((e.entry_hash||"").slice(0,12)) + "</td>";
  rows.prepend(tr);
};
</script>
</body>
</html>`
