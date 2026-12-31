package logs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/novusgate/novusgate/internal/controlplane/otlp"
	"github.com/novusgate/novusgate/internal/shared/logging"
)

func texts(lines []otlp.Line) string {
	var out []string
	for _, l := range lines {
		out = append(out, l.Text)
	}
	return strings.Join(out, "|")
}

func take(q *Queue, now time.Time) []otlp.Line {
	batch, _ := q.Take(now)
	return batch
}

func TestHandlerCopiesTheLog(t *testing.T) {
	var own bytes.Buffer
	q := New()
	log := slog.New(q.Handler(slog.NewTextHandler(&own, &slog.HandlerOptions{Level: slog.LevelWarn})))
	key := strings.Repeat("k", 42) + "8="
	log.Debug("too much")
	log.Info("\n  login ", "user", "admin", "ip", "10.20.0.3")
	log.Warn("peer "+key+" refused", "error", errors.New(`wg: "x" = `+key), "wait", 2*time.Second, "empty", "", "peers", 3)
	log.With("network", "Office Ə").WithGroup("g").Error("down")
	log.Info(logging.Request, "path", "/api/v1/nodes", "remote", "203.0.113.7:5000")
	log.Error(logging.Request, "path", "/api/v1/nodes", "status", 500, "remote", "203.0.113.7:5000")

	got := take(q, time.Now())
	want := []string{
		`login user=admin ip=10.20.0.3`,
		`peer [key] refused error="wg: \"x\" = [key]" wait=2s empty="" peers=3`,
		`down network="Office Ə"`,
		`http request path=/api/v1/nodes status=500`,
	}
	if texts(got) != strings.Join(want, "|") {
		t.Fatalf("got  %s\nwant %s", texts(got), strings.Join(want, "|"))
	}
	if l := got[0]; l.Level != slog.LevelInfo || time.Since(l.Time) > time.Minute || len(l.Attrs) != 2 || l.Attrs[1].Name != "ip" || l.Attrs[1].Value != "10.20.0.3" {
		t.Errorf("line = %+v", l)
	}
	if fmt.Sprint(got) == "" || strings.Contains(fmt.Sprint(got), "kkk") || strings.Contains(fmt.Sprint(got), "203.0.113.7") {
		t.Errorf("a key or a device's address left the server: %v", got)
	}
	// The server's own log stays as quiet as it was set, and complete.
	if s := own.String(); strings.Contains(s, "login") || !strings.Contains(s, key) || !strings.Contains(s, "203.0.113.7") || strings.Count(s, "\n") != 3 {
		t.Errorf("own log: %s", s)
	}

	// Debug lines are for the server's own log only.
	slog.New(q.Handler(slog.NewTextHandler(&own, &slog.HandlerOptions{Level: slog.LevelDebug}))).Debug("details")
	if n, _ := q.Waiting(); n != 0 || !strings.Contains(own.String(), "details") {
		t.Errorf("debug: %d lines copied, own log: %s", n, &own)
	}

	log.Info("long", "stack", strings.Repeat("Ə", maxText))
	if l := take(q, time.Now())[0]; len(l.Text) > maxText+3 || len(l.Attrs[0].Value) > maxText+3 || !strings.HasSuffix(l.Text, "Ə…") {
		t.Errorf("a long line: %d and %d bytes, ends with %q", len(l.Text), len(l.Attrs[0].Value), l.Text[len(l.Text)-6:])
	}
}

func TestQueueKeepsTheOrder(t *testing.T) {
	q, now := New(), time.Now()
	add := func(text string, at time.Time) { q.Add(otlp.Line{Time: at, Text: text}) }
	if batch, all := q.Take(now); len(batch) != 0 || !all {
		t.Error("an empty queue gives nothing")
	}
	add("a", now)
	add("b", now)
	batch := take(q, now)
	add("c", now) // while a and b are on their way
	q.Return(batch)
	if got := texts(take(q, now)); got != "a|b|c" {
		t.Errorf("lines not sent come back in front: %s", got)
	}

	// After an outage: several messages, none of them too large.
	big := strings.Repeat("x", 100<<10)
	for i := range 9 {
		add(fmt.Sprint(i, big), now)
	}
	if batch, all := q.Take(now); len(batch) != 3 || all {
		t.Errorf("one message holds %d lines of 100 KB, all: %v", len(batch), all)
	}
	if n, lost := q.Waiting(); n != 6 || lost != 0 {
		t.Errorf("%d wait, %d lost", n, lost)
	}
	add(strings.Repeat("y", maxMessage+1), now)
	for range 2 {
		take(q, now)
	}
	if got, all := q.Take(now); len(got) != 1 || got[0].Text[0] != 'y' || !all {
		t.Error("a line larger than a message must still go")
	}
}

func TestQueueIsBounded(t *testing.T) {
	q, now := New(), time.Now()
	line := func(i int) otlp.Line {
		return otlp.Line{Time: now, Text: fmt.Sprintf("%06d%s", i, strings.Repeat("x", 954))}
	} // 1000 bytes with its frame
	for i := range 5000 {
		q.Add(line(i))
	}
	n, lost := q.Waiting()
	if n != maxWaiting/1000 || lost != 5000-n {
		t.Errorf("%d wait, %d lost", n, lost)
	}
	batch := take(q, now)
	if want := fmt.Sprintf("%06d", 5000-n); batch[0].Text[:6] != want {
		t.Errorf("the oldest line left is %s, want %s: the newest matter", batch[0].Text[:6], want)
	}
	for i := range len(batch) {
		q.Add(line(i))
	}
	q.Return(batch) // full again meanwhile
	if after, _ := q.Waiting(); after != n {
		t.Errorf("%d wait after the return, want %d", after, n)
	}
	q.Lose(7)
	if _, l := q.Waiting(); l != lost+len(batch)+7 {
		t.Errorf("%d lost, want %d", l, lost+len(batch)+7)
	}

	// A line the service would find too old does not hold up the others.
	q.Keep(false)
	q.Keep(true)
	q.Add(otlp.Line{Time: now.Add(-maxAge - time.Second), Text: "old"})
	q.Add(otlp.Line{Time: now.Add(-maxAge + time.Second), Text: "new"})
	if got := texts(take(q, now)); got != "new" {
		t.Errorf("took %s", got)
	}
	if n, lost := q.Waiting(); n != 0 || lost != 1 {
		t.Errorf("%d wait, %d lost", n, lost)
	}
}

func TestQueueOff(t *testing.T) {
	q, now := New(), time.Now()
	q.Add(otlp.Line{Time: now, Text: "a"})
	batch := take(q, now)
	q.Add(otlp.Line{Time: now, Text: "b"})
	q.Lose(1)
	q.Keep(false)
	q.Add(otlp.Line{Time: now, Text: "c"})
	q.Return(batch)
	q.Keep(true)
	if n, lost := q.Waiting(); n != 0 || lost != 0 {
		t.Errorf("switched off and on: %d lines wait, %d lost", n, lost)
	}
	for range 10 { // the size is right again too
		q.Add(otlp.Line{Time: now, Text: "d"})
	}
	if take(q, now); q.size != 0 {
		t.Errorf("an empty queue holds %d bytes", q.size)
	}
}

func TestQueueFromManySides(t *testing.T) {
	q := New()
	log := slog.New(q.Handler(slog.NewTextHandler(io.Discard, nil)))
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				log.Info("line", "i", i)
				if i%50 == 0 {
					q.Return(take(q, time.Now()))
				}
			}
		}()
	}
	wg.Wait()
	if n, lost := q.Waiting(); n != 1600 || lost != 0 {
		t.Errorf("%d wait, %d lost", n, lost)
	}
}
