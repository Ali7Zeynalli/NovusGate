package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/novusgate/novusgate/internal/shared/secretbox"
)

// MonitoringSettings are the monitoring modules (2026-12-29). With no row
// yet everything is off.
type MonitoringSettings struct {
	PrometheusEnabled   bool
	PrometheusTokenHash string     // "" without a token
	PrometheusTokenAt   *time.Time // when the token was created
	DeviceMetrics       bool       // numbers of every device, with its name

	OTLP MonitoringService // takes the numbers
	Logs MonitoringService // takes the server's log
}

// MonitoringService is a service this server sends to.
type MonitoringService struct {
	Enabled bool
	URL     string // complete, without a secret
	Headers string // secret: one header per line, as entered
	// HeadersLost: headers are stored, but not for this master key (a backup
	// of another server). The other settings work without them.
	HeadersLost bool
}

// MonitoringChange replaces the switches.
type MonitoringChange struct {
	PrometheusEnabled, DeviceMetrics bool
	OTLP, Logs                       ServiceChange
}

// ServiceChange replaces a module's settings. Headers nil keeps the stored
// ones, an empty string removes them.
type ServiceChange struct {
	Enabled bool
	URL     string
	Headers *string
}

const (
	otlpHeadersContext = "monitoring_settings.otlp_headers"
	logsHeadersContext = "monitoring_settings.logs_headers"
)

// ErrNoMonitoringToken refuses to switch the Prometheus module on before it
// has a token.
var ErrNoMonitoringToken = errors.New("the prometheus module has no token")

// MonitoringSettings returns the stored settings.
func (s *Store) MonitoringSettings(ctx context.Context) (MonitoringSettings, error) {
	var out MonitoringSettings
	var otlpHeaders, logsHeaders sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT prometheus_enabled, prometheus_token_hash, prometheus_token_at, device_metrics,
			otlp_enabled, otlp_url, otlp_headers_enc, logs_enabled, logs_url, logs_headers_enc
		FROM monitoring_settings WHERE id = 1`).Scan(
		&out.PrometheusEnabled, &out.PrometheusTokenHash, &out.PrometheusTokenAt, &out.DeviceMetrics,
		&out.OTLP.Enabled, &out.OTLP.URL, &otlpHeaders, &out.Logs.Enabled, &out.Logs.URL, &logsHeaders)
	if err == sql.ErrNoRows {
		return MonitoringSettings{}, nil
	}
	if err != nil {
		return out, err
	}
	s.openHeaders(&out.OTLP, otlpHeaders.String, otlpHeadersContext)
	s.openHeaders(&out.Logs, logsHeaders.String, logsHeadersContext)
	return out, nil
}

func (s *Store) openHeaders(m *MonitoringService, sealed, purpose string) {
	if sealed == "" {
		return
	}
	var err error
	m.Headers, err = secretbox.Open(s.box, sealed, purpose)
	m.HeadersLost = err != nil
}

func (s *Store) sealHeaders(c ServiceChange, purpose string) (sealed sql.NullString, err error) {
	if c.Headers == nil || *c.Headers == "" {
		return sealed, nil
	}
	sealed.String, err = secretbox.Seal(s.box, *c.Headers, purpose)
	sealed.Valid = err == nil
	return sealed, err
}

// SaveMonitoringSettings stores the switches; the Prometheus token stays as
// it is.
func (s *Store) SaveMonitoringSettings(ctx context.Context, c MonitoringChange) error {
	otlpHeaders, err := s.sealHeaders(c.OTLP, otlpHeadersContext)
	if err != nil {
		return err
	}
	logsHeaders, err := s.sealHeaders(c.Logs, logsHeadersContext)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO monitoring_settings (id, prometheus_enabled, device_metrics, otlp_enabled, otlp_url, otlp_headers_enc,
			logs_enabled, logs_url, logs_headers_enc, updated_at)
		SELECT 1, $1::boolean, $2::boolean, $3::boolean, $4::text, $5::text, $7::boolean, $8::text, $9::text, NOW()
		WHERE NOT $1::boolean OR EXISTS (SELECT 1 FROM monitoring_settings WHERE id = 1 AND prometheus_token_hash <> '')
		ON CONFLICT (id) DO UPDATE SET prometheus_enabled = EXCLUDED.prometheus_enabled,
			device_metrics = EXCLUDED.device_metrics, otlp_enabled = EXCLUDED.otlp_enabled, otlp_url = EXCLUDED.otlp_url,
			otlp_headers_enc = CASE WHEN $6::boolean THEN EXCLUDED.otlp_headers_enc ELSE monitoring_settings.otlp_headers_enc END,
			logs_enabled = EXCLUDED.logs_enabled, logs_url = EXCLUDED.logs_url,
			logs_headers_enc = CASE WHEN $10::boolean THEN EXCLUDED.logs_headers_enc ELSE monitoring_settings.logs_headers_enc END,
			updated_at = NOW()`,
		c.PrometheusEnabled, c.DeviceMetrics, c.OTLP.Enabled, c.OTLP.URL, otlpHeaders, c.OTLP.Headers != nil,
		c.Logs.Enabled, c.Logs.URL, logsHeaders, c.Logs.Headers != nil)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoMonitoringToken
	}
	return nil
}

// SetPrometheusToken replaces the token of the Prometheus module; the old
// one stops working at once.
func (s *Store) SetPrometheusToken(ctx context.Context, hash string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO monitoring_settings (id, prometheus_token_hash, prometheus_token_at, updated_at)
		VALUES (1, $1, NOW(), NOW())
		ON CONFLICT (id) DO UPDATE SET prometheus_token_hash = EXCLUDED.prometheus_token_hash,
			prometheus_token_at = NOW(), updated_at = NOW()`, hash)
	return err
}
