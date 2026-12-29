// Package logs keeps a copy of the lines the server writes into its own log
// until the monitoring module has sent them to a log service such as Loki.
package logs

import (
	"context"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/novusgate/novusgate/internal/controlplane/metrics"
	"github.com/novusgate/novusgate/internal/controlplane/otlp"
	"github.com/novusgate/novusgate/internal/shared/logging"
)

const (
	// Lines wait in memory while the service does not take them: a weekend,
	// some ten thousand of them. Loki refuses lines older than a week.
	maxWaiting = 4 << 20
	maxAge     = 3 * 24 * time.Hour
	// maxText is for a line, and for one value in it.
	maxText = 8 << 10
	// maxMessage is what one message holds; New Relic takes up to 1 MB.
	maxMessage = 400 << 10
)

// Queue holds the lines that were not sent yet, the oldest first.
type Queue struct {
	mu    sync.Mutex
	on    bool
	lines []otlp.Line
	size  int
	lost  int
}

// New returns a queue that is on: whether the module is, is known only once
// the settings are read, and the lines of the start should not be missing.
func New() *Queue { return &Queue{on: true} }

// Keep switches the queue on or off, and forgets what was lost. Off drops
// what waits, so a module that is switched on later sends no old lines.
func (q *Queue) Keep(on bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.on, q.lost = on, 0
	if !on {
		q.lines, q.size = nil, 0
	}
}

// Add puts lines at the end.
func (q *Queue) Add(lines ...otlp.Line) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.on {
		q.put(append(q.lines, lines...), size(lines...))
	}
}

// Take removes the oldest lines, as many as fit into one message; all says
// that none is left.
func (q *Queue) Take(now time.Time) (batch []otlp.Line, all bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.lines) > 0 && now.Sub(q.lines[0].Time) > maxAge {
		q.drop(1)
		q.lost++
	}
	n := 0
	for bytes := 0; n < len(q.lines); n++ {
		if bytes += size(q.lines[n]); n > 0 && bytes > maxMessage {
			break
		}
	}
	batch = slices.Clone(q.lines[:n])
	q.drop(n)
	return batch, len(q.lines) == 0
}

// Return puts back lines that were taken and could not be sent.
func (q *Queue) Return(batch []otlp.Line) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.on {
		q.put(append(batch, q.lines...), size(batch...))
	}
}

// Lose counts lines the service will never take.
func (q *Queue) Lose(n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.lost += n
}

// Waiting reports how many lines wait, and how many were lost since Keep.
func (q *Queue) Waiting() (lines, lost int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.lines), q.lost
}

// put stores the lines, more bytes of them than before, and lets the oldest
// go when they are too many.
func (q *Queue) put(lines []otlp.Line, more int) {
	q.lines = lines
	q.size += more
	for q.size > maxWaiting {
		q.drop(1)
		q.lost++
	}
}

func (q *Queue) drop(n int) {
	q.size -= size(q.lines[:n]...)
	clear(q.lines[:n]) // or their text would stay in memory
	q.lines = q.lines[n:]
}

// size is about what the lines take in a message.
func size(lines ...otlp.Line) (n int) {
	for _, l := range lines {
		n += 40 + len(l.Text)
		for _, a := range l.Attrs {
			n += 10 + len(a.Name) + len(a.Value)
		}
	}
	return n
}

// Handler passes every record on to next, the server's own log, and puts a
// copy into the queue: from level info on, also when next is quieter.
func (q *Queue) Handler(next slog.Handler) slog.Handler { return &handler{next: next, q: q} }

type handler struct {
	next  slog.Handler
	q     *Queue
	attrs []slog.Attr
}

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= slog.LevelInfo || h.next.Enabled(ctx, l)
}

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	// The line per request is left out unless the request failed: the panel
	// alone asks every few seconds, and changes have a line of their own.
	if r.Level >= slog.LevelInfo && (r.Message != logging.Request || r.Level >= slog.LevelError) {
		h.q.Add(Line(r, h.attrs...))
	}
	if !h.next.Enabled(ctx, r.Level) {
		return nil
	}
	return h.next.Handle(ctx, r)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &handler{h.next.WithAttrs(attrs), h.q, append(slices.Clip(h.attrs), attrs...)}
}

// WithGroup: the copy has no groups, nothing in the server uses them.
func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{h.next.WithGroup(name), h.q, h.attrs}
}

// Line is the record as text, "message key=value ...", and its attributes
// apart so that a log service can filter by them. The logger's own ones,
// with, come first.
func Line(r slog.Record, with ...slog.Attr) otlp.Line {
	l := otlp.Line{Time: r.Time, Level: r.Level}
	var text strings.Builder
	text.WriteString(hideKeys(strings.TrimSpace(r.Message)))
	add := func(a slog.Attr) bool {
		if r.Message == logging.Request && a.Key == "remote" {
			return true // may be the internet address of a device
		}
		v := hideKeys(a.Value.Resolve().String())
		l.Attrs = append(l.Attrs, metrics.Label{Name: a.Key, Value: cut(v)})
		text.WriteString(" " + a.Key + "=" + quote(v))
		return true
	}
	for _, a := range with {
		add(a)
	}
	r.Attrs(add)
	l.Text = cut(text.String())
	return l
}

// wireguardKey is a private, public or preshared key.
var wireguardKey = regexp.MustCompile(`[A-Za-z0-9+/]{43}=`)

// hideKeys: no key leaves the server, whatever text it got into.
func hideKeys(s string) string { return wireguardKey.ReplaceAllString(s, "[key]") }

func cut(s string) string {
	if len(s) > maxText {
		return strings.ToValidUTF8(s[:maxText], "") + "…"
	}
	return s
}

func quote(v string) string {
	if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r == ' ' || r == '"' || r == '=' || !unicode.IsPrint(r) }) {
		return strconv.Quote(v)
	}
	return v
}
