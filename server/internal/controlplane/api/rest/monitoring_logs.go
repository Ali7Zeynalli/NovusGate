package rest

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/novusgate/novusgate/internal/controlplane/logs"
	"github.com/novusgate/novusgate/internal/controlplane/otlp"
	"github.com/novusgate/novusgate/internal/controlplane/store"
)

// The third monitoring module (2026-12-29) sends the server's own log to a
// log service that takes OpenTelemetry, such as Loki: logins, changes, bans,
// devices that come and go, problems. Package logs keeps the copy.

const (
	logsEvery = 5 * time.Second
	// logsTimeout is for one message. A test may have to wait for one that
	// is under way: both must end before the API's write timeout (15 s).
	logsTimeout = 6 * time.Second
	// A failure is followed by a pause, a longer one if the service asks.
	logsPause    = time.Minute
	logsMaxPause = 15 * time.Minute
)

func pauseAfter(err error) time.Duration {
	if refused := (*otlp.Refused)(nil); errors.As(err, &refused) {
		return min(max(logsPause, refused.After), logsMaxPause)
	}
	return logsPause
}

// SetLogs passes the queue that has copied the server's log since its start.
func (s *Server) SetLogs(q *logs.Queue) { s.logs = q }

// sendLines sends one message with the oldest lines that wait. test is a line
// more, behind all of them: Loki refuses lines that are an hour older than
// the newest it has.
func (s *Server) sendLines(ctx context.Context, to store.MonitoringService, test ...otlp.Line) error {
	batch, all := s.logs.Take(metricsNow())
	if all {
		batch = append(batch, test...)
	} else {
		s.logs.Add(test...) // goes with one of the next messages, in seconds
	}
	if len(batch) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, logsTimeout)
	defer cancel()
	err := s.logPushes.send(ctx, otlp.Logs, to, func(context.Context) ([]byte, error) {
		return otlp.EncodeLogs(thisServer(), batch), nil
	})
	var refused *otlp.Refused
	switch {
	case err == nil:
	case errors.As(err, &refused) && refused.Left > 0:
		s.logs.Lose(refused.Left)
	case refused != nil && refused.Final:
		s.logs.Lose(len(batch)) // at most: Loki takes the good ones of them
	default:
		s.logs.Return(batch)
	}
	return err
}

// logTick sends one message if the module is on and lines wait. It reports
// whether the next one can follow at once.
func (s *Server) logTick(ctx context.Context) bool {
	s.logSend.Lock()
	defer s.logSend.Unlock()
	if n, _ := s.logs.Waiting(); n == 0 || !s.logPushes.due() {
		return false
	}
	to, on := s.logService(ctx)
	return on && s.sendLines(ctx, to) == nil
}

// logService is where the lines go. When the module is off, the queue is
// switched off as well: after the start it is on until this is known.
func (s *Server) logService(ctx context.Context) (to store.MonitoringService, on bool) {
	s.monitoringMu.Lock() // a change of the settings switches the queue too
	defer s.monitoringMu.Unlock()
	m, err := s.store.MonitoringSettings(ctx)
	if err != nil {
		return to, false // asked again soon, and the numbers' module logs it
	}
	if on = m.Logs.Enabled && m.Logs.URL != ""; !on {
		s.logs.Keep(false)
	}
	return m.Logs, on
}

// RunLogPush sends what waits every few seconds until ctx ends, and then
// once more: the last lines say how the server stopped.
func (s *Server) RunLogPush(ctx context.Context) {
	t := time.NewTicker(logsEvery)
	defer t.Stop()
	whole := context.WithoutCancel(ctx) // a message that is under way is not cut off
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-t.C:
		}
		for ctx.Err() == nil && s.logTick(whole) {
		}
	}
	s.logTick(whole)
}

// handleTestLogs sends a line with the saved settings, on or off.
func (s *Server) handleTestLogs(w http.ResponseWriter, r *http.Request) {
	s.testService(w, r, "logs", func(m store.MonitoringSettings) store.MonitoringService { return m.Logs },
		func(ctx context.Context, m store.MonitoringSettings) error {
			s.logSend.Lock()
			defer s.logSend.Unlock()
			s.logService(ctx) // right after the start lines may wait although the module is off
			test := slog.NewRecord(metricsNow(), slog.LevelInfo, "test line from the NovusGate panel", 0)
			test.Add("user", actor(r))
			return s.sendLines(ctx, m.Logs, logs.Line(test))
		})
}
