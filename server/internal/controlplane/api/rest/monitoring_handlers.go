package rest

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	"github.com/novusgate/novusgate/internal/controlplane/metrics"
	"github.com/novusgate/novusgate/internal/controlplane/otlp"
	"github.com/novusgate/novusgate/internal/controlplane/store"
)

// Monitoring modules (2026-12-29): each passes the server's numbers
// (metrics_collect.go) on to one kind of tool. Prometheus comes and reads
// them from metricsPath with a token of its own, from the VPN only; to an
// OpenTelemetry service the server sends them itself (monitoring_push.go).
// The third one sends the server's log (monitoring_logs.go).

// metricsPath is public for the API key and the panel session: its handler
// checks the module's own token.
const metricsPath = "/api/v1/metrics"

// Why a read was refused.
const (
	refusedNotVPN = "not_vpn" // the reader is not in the VPN
	refusedToken  = "token"   // no token, or not the current one
)

// readerLog remembers how the last reads went, since the control plane
// started; the panel shows it, so a wrong setup is found without a log.
type readerLog struct {
	mu                       sync.Mutex
	readAt, refusedAt        time.Time
	readFrom, refusedFrom    string
	refusedReason, failedWhy string
	failedAt                 time.Time
}

// MonitoringResponse is the monitoring settings and how the last reads went.
type MonitoringResponse struct {
	PrometheusEnabled  bool       `json:"prometheus_enabled"`
	PrometheusTokenSet bool       `json:"prometheus_token_set"`
	PrometheusTokenAt  *time.Time `json:"prometheus_token_at,omitempty"` // when the token was created
	DeviceMetrics      bool       `json:"device_metrics"`                // numbers of every device, with its name

	LastReadAt    *time.Time `json:"last_read_at,omitempty"`
	LastReadFrom  string     `json:"last_read_from,omitempty"`
	LastRefusedAt *time.Time `json:"last_refused_at,omitempty"` // newer than the last read
	LastRefused   string     `json:"last_refused,omitempty"`    // not_vpn or token
	RefusedFrom   string     `json:"refused_from,omitempty"`
	LastFailedAt  *time.Time `json:"last_failed_at,omitempty"` // newer than the last read
	LastFailure   string     `json:"last_failure,omitempty"`

	OTLPEnabled      bool       `json:"otlp_enabled"`
	OTLPURL          string     `json:"otlp_url"`
	OTLPHeadersSet   bool       `json:"otlp_headers_set"`
	OTLPHeaderNames  []string   `json:"otlp_header_names"` // the stored headers without their values
	OTLPLastSentAt   *time.Time `json:"otlp_last_sent_at,omitempty"`
	OTLPLastFailedAt *time.Time `json:"otlp_last_failed_at,omitempty"` // newer than the last sending that worked
	OTLPLastFailure  string     `json:"otlp_last_failure,omitempty"`

	LogsEnabled      bool       `json:"logs_enabled"`
	LogsURL          string     `json:"logs_url"`
	LogsHeadersSet   bool       `json:"logs_headers_set"`
	LogsHeaderNames  []string   `json:"logs_header_names"` // the stored headers without their values
	LogsLastSentAt   *time.Time `json:"logs_last_sent_at,omitempty"`
	LogsLastFailedAt *time.Time `json:"logs_last_failed_at,omitempty"` // newer than the last sending that worked
	LogsLastFailure  string     `json:"logs_last_failure,omitempty"`
	LogsWaiting      int        `json:"logs_waiting"` // lines that were not sent yet
	LogsLost         int        `json:"logs_lost"`    // at most so many did not get through since the start or the last change

	ServerName string `json:"server_name"` // the server's name in the monitoring service
}

// MonitoringRequest replaces the switches; the token has its own endpoint.
type MonitoringRequest struct {
	PrometheusEnabled bool `json:"prometheus_enabled"`
	DeviceMetrics     bool `json:"device_metrics"`

	OTLPEnabled bool   `json:"otlp_enabled"`
	OTLPURL     string `json:"otlp_url"`
	// OTLPHeaders: one "Name: value" per line. Missing keeps the stored
	// ones, an empty string removes them. LogsHeaders is the same.
	OTLPHeaders *string `json:"otlp_headers,omitempty"`

	LogsEnabled bool    `json:"logs_enabled"`
	LogsURL     string  `json:"logs_url"`
	LogsHeaders *string `json:"logs_headers,omitempty"`
}

// PrometheusTokenResponse carries a new token, once.
type PrometheusTokenResponse struct {
	Token string `json:"token"`
}

func (s *Server) registerMonitoringRoutes(api *mux.Router) {
	api.HandleFunc("/monitoring/settings", s.handleGetMonitoring).Methods("GET")
	api.HandleFunc("/monitoring/settings", s.handleUpdateMonitoring).Methods("PUT")
	api.HandleFunc("/monitoring/prometheus/token", s.handleNewPrometheusToken).Methods("POST")
	api.HandleFunc("/monitoring/otlp/test", s.handleTestOTLP).Methods("POST")
	api.HandleFunc("/monitoring/logs/test", s.handleTestLogs).Methods("POST")
	api.HandleFunc("/metrics", s.handleMetrics).Methods("GET")
}

func (s *Server) monitoringResponse(m store.MonitoringSettings) MonitoringResponse {
	out := MonitoringResponse{
		PrometheusEnabled: m.PrometheusEnabled, PrometheusTokenSet: m.PrometheusTokenHash != "",
		PrometheusTokenAt: m.PrometheusTokenAt, DeviceMetrics: m.DeviceMetrics,
		OTLPEnabled: m.OTLP.Enabled, OTLPURL: m.OTLP.URL, LogsEnabled: m.Logs.Enabled, LogsURL: m.Logs.URL,
		ServerName: serverName(),
	}
	out.OTLPHeadersSet, out.OTLPHeaderNames = headerNames(m.OTLP)
	out.LogsHeadersSet, out.LogsHeaderNames = headerNames(m.Logs)
	out.OTLPLastSentAt, out.OTLPLastFailedAt, out.OTLPLastFailure = s.pushes.status()
	out.LogsLastSentAt, out.LogsLastFailedAt, out.LogsLastFailure = s.logPushes.status()
	out.LogsWaiting, out.LogsLost = s.logs.Waiting()
	l := &s.reads
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.readAt.IsZero() {
		out.LastReadAt, out.LastReadFrom = utc(l.readAt), l.readFrom
	}
	if l.refusedAt.After(l.readAt) {
		out.LastRefusedAt, out.LastRefused, out.RefusedFrom = utc(l.refusedAt), l.refusedReason, l.refusedFrom
	}
	if l.failedAt.After(l.readAt) {
		out.LastFailedAt, out.LastFailure = utc(l.failedAt), l.failedWhy
	}
	return out
}

// headerNames tells what is stored without the values.
func headerNames(m store.MonitoringService) (set bool, names []string) {
	names = []string{}
	headers, _ := otlp.ParseHeaders(m.Headers) // checked when it was stored
	for _, h := range headers {
		names = append(names, h.Name)
	}
	return m.Headers != "" || m.HeadersLost, names
}

func (s *Server) handleGetMonitoring(w http.ResponseWriter, r *http.Request) {
	m, err := s.store.MonitoringSettings(r.Context())
	if err != nil {
		slog.Error("monitoring settings not read", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to read the monitoring settings")
		return
	}
	jsonResponse(w, http.StatusOK, s.monitoringResponse(m))
}

func (s *Server) handleUpdateMonitoring(w http.ResponseWriter, r *http.Request) {
	var req MonitoringRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		errorWithCode(w, http.StatusBadRequest, "invalid_request_body", "invalid request body")
		return
	}
	s.monitoringMu.Lock()
	defer s.monitoringMu.Unlock()
	current, err := s.store.MonitoringSettings(r.Context())
	if err != nil {
		slog.Error("monitoring settings not read", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to read the monitoring settings")
		return
	}
	change, bad := monitoringChange(req, current)
	if bad != nil {
		errorWithCode(w, http.StatusBadRequest, bad.code, bad.message)
		return
	}
	err = s.store.SaveMonitoringSettings(r.Context(), change)
	if errors.Is(err, store.ErrNoMonitoringToken) {
		errorWithCode(w, http.StatusBadRequest, "monitoring_token_required", "create a token before the module is switched on")
		return
	}
	if err != nil {
		slog.Error("monitoring settings not saved", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to save the monitoring settings")
		return
	}
	if serviceChanged(change.OTLP, current.OTLP) {
		s.pushes.forget()
	}
	if serviceChanged(change.Logs, current.Logs) {
		s.logPushes.forget()
		s.logs.Keep(change.Logs.Enabled)
	}
	s.handleGetMonitoring(w, r)
}

func serviceChanged(c store.ServiceChange, current store.MonitoringService) bool {
	return c.Enabled != current.Enabled || c.URL != current.URL || c.Headers != nil
}

// handleNewPrometheusToken creates the module's token or replaces it; the
// old one stops working at once. Only its hash is stored.
func (s *Server) handleNewPrometheusToken(w http.ResponseWriter, r *http.Request) {
	token, err := newSessionToken()
	if err == nil {
		token = "ngm_" + token
		err = s.store.SetPrometheusToken(r.Context(), hashToken(token))
	}
	if err != nil {
		slog.Error("prometheus token not created", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to create the token")
		return
	}
	jsonResponse(w, http.StatusOK, PrometheusTokenResponse{Token: token})
}

// fromVPN reports whether ip belongs to one of the networks, or is the
// server itself (an agent that runs on it). The host firewall already keeps
// the API ports closed to the internet; this holds without it too.
func (s *Server) fromVPN(ctx context.Context, ip net.IP) (bool, error) {
	if ip == nil {
		return false, nil
	}
	if ip.IsLoopback() {
		return true, nil
	}
	networks, err := s.store.ListNetworks(ctx)
	if err != nil {
		return false, err
	}
	for _, n := range networks {
		if _, cidr, err := net.ParseCIDR(n.CIDR); err == nil && cidr.Contains(ip) {
			return true, nil
		}
	}
	return false, nil
}

// handleMetrics answers Prometheus.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	m, err := s.store.MonitoringSettings(r.Context())
	if err != nil {
		slog.Error("monitoring settings not read", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to read the monitoring settings")
		return
	}
	if !m.PrometheusEnabled || m.PrometheusTokenHash == "" {
		errorWithCode(w, http.StatusNotFound, "monitoring_disabled", "the Prometheus module is off (Settings, System, Monitoring)")
		return
	}
	from := clientIP(r)
	refuse := func(status int, reason, message string) {
		s.reads.mu.Lock()
		s.reads.refusedAt, s.reads.refusedFrom, s.reads.refusedReason = metricsNow(), from, reason
		s.reads.mu.Unlock()
		errorResponse(w, status, message)
	}
	inside, err := s.fromVPN(r.Context(), net.ParseIP(from))
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, "failed to list networks")
		return
	}
	if !inside {
		refuse(http.StatusForbidden, refusedNotVPN, "the metrics are read from the VPN only")
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(hashToken(token)), []byte(m.PrometheusTokenHash)) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		refuse(http.StatusUnauthorized, refusedToken, "missing or wrong token")
		return
	}
	families, err := s.Metrics(r.Context(), m.DeviceMetrics)
	var body bytes.Buffer
	if err == nil {
		err = metrics.WriteText(&body, families)
	}
	if err != nil {
		slog.Error("metrics not collected", "error", err)
		s.reads.mu.Lock()
		s.reads.failedAt, s.reads.failedWhy = metricsNow(), err.Error()
		s.reads.mu.Unlock()
		errorResponse(w, http.StatusInternalServerError, "failed to collect the metrics")
		return
	}
	s.reads.mu.Lock()
	s.reads.readAt, s.reads.readFrom = metricsNow(), from
	s.reads.mu.Unlock()
	w.Header().Set("Content-Type", metrics.ContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Write(body.Bytes())
}
