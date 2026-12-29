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

	OTLPEnabled bool
	OTLPURL     string // complete, without a secret
	OTLPHeaders string // secret: one header per line, as entered
	// OTLPHeadersLost: headers are stored, but not for this master key (a
	// backup of another server). The other settings work without them.
	OTLPHeadersLost bool
}

// MonitoringChange replaces the switches. OTLPHeaders nil keeps the stored
// ones, an empty string removes them.
type MonitoringChange struct {
	PrometheusEnabled, DeviceMetrics, OTLPEnabled bool
	OTLPURL                                       string
	OTLPHeaders                                   *string
}

const otlpHeadersContext = "monitoring_settings.otlp_headers"

// ErrNoMonitoringToken refuses to switch the Prometheus module on before it
// has a token.
var ErrNoMonitoringToken = errors.New("the prometheus module has no token")

// MonitoringSettings returns the stored settings.
func (s *Store) MonitoringSettings(ctx context.Context) (MonitoringSettings, error) {
	var out MonitoringSettings
	var headers sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT prometheus_enabled, prometheus_token_hash, prometheus_token_at, device_metrics,
			otlp_enabled, otlp_url, otlp_headers_enc
		FROM monitoring_settings WHERE id = 1`).Scan(
		&out.PrometheusEnabled, &out.PrometheusTokenHash, &out.PrometheusTokenAt, &out.DeviceMetrics,
		&out.OTLPEnabled, &out.OTLPURL, &headers)
	if err == sql.ErrNoRows {
		return MonitoringSettings{}, nil
	}
	if err == nil && headers.String != "" {
		var openErr error
		out.OTLPHeaders, openErr = secretbox.Open(s.box, headers.String, otlpHeadersContext)
		out.OTLPHeadersLost = openErr != nil
	}
	return out, err
}

// SaveMonitoringSettings stores the switches; the Prometheus token stays as
// it is.
func (s *Store) SaveMonitoringSettings(ctx context.Context, c MonitoringChange) error {
	var headers sql.NullString
	if c.OTLPHeaders != nil && *c.OTLPHeaders != "" {
		sealed, err := secretbox.Seal(s.box, *c.OTLPHeaders, otlpHeadersContext)
		if err != nil {
			return err
		}
		headers = sql.NullString{String: sealed, Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO monitoring_settings (id, prometheus_enabled, device_metrics, otlp_enabled, otlp_url, otlp_headers_enc, updated_at)
		SELECT 1, $1::boolean, $2::boolean, $3::boolean, $4::text, $5::text, NOW()
		WHERE NOT $1::boolean OR EXISTS (SELECT 1 FROM monitoring_settings WHERE id = 1 AND prometheus_token_hash <> '')
		ON CONFLICT (id) DO UPDATE SET prometheus_enabled = EXCLUDED.prometheus_enabled,
			device_metrics = EXCLUDED.device_metrics, otlp_enabled = EXCLUDED.otlp_enabled, otlp_url = EXCLUDED.otlp_url,
			otlp_headers_enc = CASE WHEN $6::boolean THEN EXCLUDED.otlp_headers_enc ELSE monitoring_settings.otlp_headers_enc END,
			updated_at = NOW()`,
		c.PrometheusEnabled, c.DeviceMetrics, c.OTLPEnabled, c.OTLPURL, headers, c.OTLPHeaders != nil)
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
