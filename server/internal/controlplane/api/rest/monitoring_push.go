package rest

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/novusgate/novusgate/internal/controlplane/otlp"
	"github.com/novusgate/novusgate/internal/controlplane/store"
	"github.com/novusgate/novusgate/internal/shared/version"
)

// The second monitoring module (2026-12-29) sends the numbers every minute
// to a service that speaks OpenTelemetry, for systems that cannot come and
// read them the way Prometheus does.

const (
	pushEvery = time.Minute
	// sendTimeout is below the API's write timeout (15 s): otherwise the
	// panel would never hear why a test of a silent address failed.
	sendTimeout = 12 * time.Second
)

var errHeadersLost = errors.New("the stored headers cannot be opened with this server's master key: enter them again")

// pushLog remembers how a module's last sendings with the present settings
// went, since the control plane started.
type pushLog struct {
	mu               sync.Mutex
	changes          int // of the settings
	sentAt, failedAt time.Time
	failedWhy        string
	next             time.Time // the log is not sent before, after a failure
}

// forget is called when the settings change: how the old address answered
// says nothing about a new one.
func (l *pushLog) forget() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.changes++
	l.sentAt, l.failedAt, l.failedWhy, l.next = time.Time{}, time.Time{}, "", time.Time{}
}

// due reports whether a pause after a failure is over.
func (l *pushLog) due() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !metricsNow().Before(l.next)
}

// status is what the panel shows: a failure only while it is newer than the
// last sending that worked.
func (l *pushLog) status() (sentAt, failedAt *time.Time, why string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.sentAt.IsZero() {
		sentAt = utc(l.sentAt)
	}
	if l.failedAt.After(l.sentAt) {
		failedAt, why = utc(l.failedAt), l.failedWhy
	}
	return
}

func utc(t time.Time) *time.Time { t = t.UTC(); return &t }

// sendOTLP carries a message (replaced in tests).
var sendOTLP = (&otlp.Exporter{}).Send

// serverName tells this server apart from others in the monitoring system:
// the host's name, as in the notifications.
var serverName = func() string {
	name, err := os.Hostname()
	if err != nil || name == "" {
		return "novusgate"
	}
	return name
}

func thisServer() otlp.Resource {
	return otlp.Resource{Instance: serverName(), Version: version.Version}
}

// send carries one message to a module's service and remembers how it went.
func (l *pushLog) send(ctx context.Context, signal otlp.Signal, to store.MonitoringService, message func(context.Context) ([]byte, error)) error {
	l.mu.Lock()
	changes := l.changes
	l.mu.Unlock()
	headers, err := otlp.ParseHeaders(to.Headers)
	if to.HeadersLost {
		err = errHeadersLost
	}
	if err == nil {
		var m []byte
		if m, err = message(ctx); err == nil {
			err = sendOTLP(ctx, signal, to.URL, headers, m)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.changes != changes {
		return err // the answer to settings that are no longer valid
	}
	failing := l.failedAt.After(l.sentAt)
	if err != nil {
		l.failedAt, l.failedWhy, l.next = metricsNow(), err.Error(), metricsNow().Add(pauseAfter(err))
		if !failing { // one line when it starts to fail, not one per try
			slog.Warn(signal.String()+" not sent to the monitoring service", "error", err)
		}
		return err
	}
	l.sentAt, l.next = metricsNow(), time.Time{}
	if failing {
		slog.Info(signal.String() + " are sent to the monitoring service again")
	}
	return nil
}

// PushMetrics sends the numbers once with the stored settings.
func (s *Server) PushMetrics(ctx context.Context, m store.MonitoringSettings) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	return s.pushes.send(ctx, otlp.Metrics, m.OTLP, func(ctx context.Context) ([]byte, error) {
		families, err := s.Metrics(ctx, m.DeviceMetrics)
		return otlp.Encode(thisServer(), families, metricsNow()), err
	})
}

// pushTick sends if the module is on.
func (s *Server) pushTick(ctx context.Context) {
	m, err := s.store.MonitoringSettings(ctx)
	if err != nil {
		slog.Warn("numbers not sent to the monitoring service: settings not read", "error", err)
		return
	}
	if m.OTLP.Enabled && m.OTLP.URL != "" {
		_ = s.PushMetrics(ctx, m) // logged and shown in the panel
	}
}

// RunMetricsPush sends every minute until ctx ends. The first time is after
// a minute: right after the start the interfaces are still coming up and
// would be reported as down.
func (s *Server) RunMetricsPush(ctx context.Context) {
	t := time.NewTicker(pushEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pushTick(ctx)
		}
	}
}

// monitoringChange checks a request. bad is nil when it can be stored.
func monitoringChange(req MonitoringRequest, current store.MonitoringSettings) (change store.MonitoringChange, bad *badSetting) {
	change = store.MonitoringChange{PrometheusEnabled: req.PrometheusEnabled, DeviceMetrics: req.DeviceMetrics}
	change.OTLP, bad = serviceChange("otlp", otlp.Metrics, store.ServiceChange{Enabled: req.OTLPEnabled, URL: req.OTLPURL, Headers: req.OTLPHeaders}, current.OTLP)
	if bad == nil {
		change.Logs, bad = serviceChange("logs", otlp.Logs, store.ServiceChange{Enabled: req.LogsEnabled, URL: req.LogsURL, Headers: req.LogsHeaders}, current.Logs)
	}
	return change, bad
}

// serviceChange checks the part of one module that sends, and completes its
// address. module is in the names of its error codes.
func serviceChange(module string, signal otlp.Signal, want store.ServiceChange, current store.MonitoringService) (store.ServiceChange, *badSetting) {
	if want.URL = strings.TrimSpace(want.URL); want.URL != "" {
		u, err := signal.Endpoint(want.URL)
		if err != nil {
			return want, &badSetting{"invalid_" + module + "_url", err.Error()}
		}
		want.URL = u
	} else if want.Enabled {
		return want, &badSetting{module + "_url_required", "enter the address of the service before the module is switched on"}
	}
	if want.Headers != nil {
		text := strings.TrimSpace(*want.Headers)
		want.Headers = &text
		if _, err := otlp.ParseHeaders(text); err != nil {
			return want, &badSetting{"invalid_" + module + "_headers", err.Error()}
		}
	} else if (current.Headers != "" || current.HeadersLost) && want.URL != "" && origin(want.URL) != origin(current.URL) {
		// Whoever holds a session must not send the stored key to a server
		// of their own.
		return want, &badSetting{module + "_headers_required", "enter the headers again: the service changed"}
	}
	return want, nil
}

func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// handleTestOTLP sends the numbers once with the saved settings, on or off.
func (s *Server) handleTestOTLP(w http.ResponseWriter, r *http.Request) {
	s.testService(w, r, "otlp", func(m store.MonitoringSettings) store.MonitoringService { return m.OTLP }, s.PushMetrics)
}

func (s *Server) testService(w http.ResponseWriter, r *http.Request, module string,
	service func(store.MonitoringSettings) store.MonitoringService, send func(context.Context, store.MonitoringSettings) error) {
	m, err := s.store.MonitoringSettings(r.Context())
	if err != nil {
		slog.Error("monitoring settings not read", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to read the monitoring settings")
		return
	}
	if service(m).URL == "" {
		errorWithCode(w, http.StatusBadRequest, module+"_url_required", "save the address of the service first")
		return
	}
	// It runs to its end also when the browser is closed meanwhile: a test
	// that was cut off would stand in the panel as a failure of the service.
	if err := send(context.WithoutCancel(r.Context()), m); err != nil {
		errorWithCode(w, http.StatusBadGateway, module+"_failed", err.Error())
		return
	}
	jsonResponse(w, http.StatusOK, StatusMessageResponse{Status: "sent"})
}
