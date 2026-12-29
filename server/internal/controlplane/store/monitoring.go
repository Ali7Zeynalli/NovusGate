package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// MonitoringSettings are the monitoring modules (2026-12-29). With no row
// yet everything is off.
type MonitoringSettings struct {
	PrometheusEnabled   bool
	PrometheusTokenHash string     // "" without a token
	PrometheusTokenAt   *time.Time // when the token was created
	DeviceMetrics       bool       // numbers of every device, with its name
}

// ErrNoMonitoringToken refuses to switch the Prometheus module on before it
// has a token.
var ErrNoMonitoringToken = errors.New("the prometheus module has no token")

// MonitoringSettings returns the stored settings.
func (s *Store) MonitoringSettings(ctx context.Context) (MonitoringSettings, error) {
	var out MonitoringSettings
	err := s.db.QueryRowContext(ctx, `
		SELECT prometheus_enabled, prometheus_token_hash, prometheus_token_at, device_metrics
		FROM monitoring_settings WHERE id = 1`).Scan(
		&out.PrometheusEnabled, &out.PrometheusTokenHash, &out.PrometheusTokenAt, &out.DeviceMetrics)
	if err == sql.ErrNoRows {
		return MonitoringSettings{}, nil
	}
	return out, err
}

// SaveMonitoringSettings stores the switches; the token stays as it is.
func (s *Store) SaveMonitoringSettings(ctx context.Context, enabled, deviceMetrics bool) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO monitoring_settings (id, prometheus_enabled, device_metrics, updated_at)
		SELECT 1, $1::boolean, $2::boolean, NOW()
		WHERE NOT $1::boolean OR EXISTS (SELECT 1 FROM monitoring_settings WHERE id = 1 AND prometheus_token_hash <> '')
		ON CONFLICT (id) DO UPDATE SET prometheus_enabled = EXCLUDED.prometheus_enabled,
			device_metrics = EXCLUDED.device_metrics, updated_at = NOW()`, enabled, deviceMetrics)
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
