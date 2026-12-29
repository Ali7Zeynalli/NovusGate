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
	// pushTimeout is below the API's write timeout (15 s): otherwise the
	// panel would never hear why a test of a silent address failed.
	pushTimeout = 12 * time.Second
)

var errHeadersLost = errors.New("the stored headers cannot be opened with this server's master key: enter them again")

// pushLog remembers how the last sendings with the present settings went,
// since the control plane started.
type pushLog struct {
	mu               sync.Mutex
	changes          int // of the settings
	sentAt, failedAt time.Time
	failedWhy        string
}

// forget is called when the settings change: how the old address answered
// says nothing about a new one.
func (l *pushLog) forget() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.changes++
	l.sentAt, l.failedAt, l.failedWhy = time.Time{}, time.Time{}, ""
}

// sendMetrics carries the message (replaced in tests).
var sendMetrics = (&otlp.Exporter{}).Send

// serverName tells this server apart from others in the monitoring system:
// the host's name, as in the notifications.
var serverName = func() string {
	name, err := os.Hostname()
	if err != nil || name == "" {
		return "novusgate"
	}
	return name
}

// PushMetrics sends the numbers once with the stored settings.
func (s *Server) PushMetrics(ctx context.Context, m store.MonitoringSettings) error {
	ctx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	l := &s.pushes
	l.mu.Lock()
	changes := l.changes
	l.mu.Unlock()
	headers, err := otlp.ParseHeaders(m.OTLPHeaders)
	if m.OTLPHeadersLost {
		err = errHeadersLost
	}
	if err == nil {
		families, collectErr := s.Metrics(ctx, m.DeviceMetrics)
		if err = collectErr; err == nil {
			err = sendMetrics(ctx, m.OTLPURL, headers,
				otlp.Encode(otlp.Resource{Instance: serverName(), Version: version.Version}, families, metricsNow()))
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.changes != changes {
		return err // the answer to settings that are no longer valid
	}
	failing := l.failedAt.After(l.sentAt)
	if err != nil {
		l.failedAt, l.failedWhy = metricsNow(), err.Error()
		if !failing { // one line when it starts to fail, not one per minute
			slog.Warn("numbers not sent to the monitoring service", "error", err)
		}
		return err
	}
	l.sentAt = metricsNow()
	if failing {
		slog.Info("numbers are sent to the monitoring service again")
	}
	return nil
}

// pushTick sends if the module is on.
func (s *Server) pushTick(ctx context.Context) {
	m, err := s.store.MonitoringSettings(ctx)
	if err != nil {
		slog.Warn("numbers not sent to the monitoring service: settings not read", "error", err)
		return
	}
	if m.OTLPEnabled && m.OTLPURL != "" {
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

// otlpChange checks the module's part of the request. bad is nil when it can
// be stored.
func otlpChange(req MonitoringRequest, current store.MonitoringSettings) (change store.MonitoringChange, bad *badSetting) {
	change = store.MonitoringChange{PrometheusEnabled: req.PrometheusEnabled, DeviceMetrics: req.DeviceMetrics,
		OTLPEnabled: req.OTLPEnabled, OTLPHeaders: req.OTLPHeaders}
	if strings.TrimSpace(req.OTLPURL) != "" {
		u, err := otlp.Endpoint(req.OTLPURL)
		if err != nil {
			return change, &badSetting{"invalid_otlp_url", err.Error()}
		}
		change.OTLPURL = u
	} else if req.OTLPEnabled {
		return change, &badSetting{"otlp_url_required", "enter the address of the service before the module is switched on"}
	}
	if req.OTLPHeaders != nil {
		text := strings.TrimSpace(*req.OTLPHeaders)
		change.OTLPHeaders = &text
		if _, err := otlp.ParseHeaders(text); err != nil {
			return change, &badSetting{"invalid_otlp_headers", err.Error()}
		}
	} else if (current.OTLPHeaders != "" || current.OTLPHeadersLost) && change.OTLPURL != "" && origin(change.OTLPURL) != origin(current.OTLPURL) {
		// Whoever holds a session must not send the stored key to a server
		// of their own.
		return change, &badSetting{"otlp_headers_required", "enter the headers again: the service changed"}
	}
	return change, nil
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
	m, err := s.store.MonitoringSettings(r.Context())
	if err != nil {
		slog.Error("monitoring settings not read", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to read the monitoring settings")
		return
	}
	if m.OTLPURL == "" {
		errorWithCode(w, http.StatusBadRequest, "otlp_url_required", "save the address of the service first")
		return
	}
	// It runs to its end also when the browser is closed meanwhile: a test
	// that was cut off would stand in the panel as a failure of the service.
	if err := s.PushMetrics(context.WithoutCancel(r.Context()), m); err != nil {
		errorWithCode(w, http.StatusBadGateway, "otlp_failed", err.Error())
		return
	}
	jsonResponse(w, http.StatusOK, StatusMessageResponse{Status: "sent"})
}
