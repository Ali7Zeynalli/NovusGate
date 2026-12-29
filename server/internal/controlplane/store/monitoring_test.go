package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/novusgate/novusgate/internal/shared/secretbox"
)

func TestMonitoringSettings(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.db.ExecContext(ctx, "DELETE FROM monitoring_settings"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.MonitoringSettings(ctx); err != nil || got != (MonitoringSettings{}) {
		t.Fatalf("defaults = %+v, %v", got, err)
	}
	if err := s.SaveMonitoringSettings(ctx, MonitoringChange{PrometheusEnabled: true, DeviceMetrics: true}); !errors.Is(err, ErrNoMonitoringToken) {
		t.Fatalf("on without a token: %v", err)
	}
	if err := s.SaveMonitoringSettings(ctx, MonitoringChange{DeviceMetrics: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMonitoringSettings(ctx, MonitoringChange{PrometheusEnabled: true, DeviceMetrics: true}); !errors.Is(err, ErrNoMonitoringToken) {
		t.Fatalf("on without a token, with a row: %v", err)
	}
	if err := s.SetPrometheusToken(ctx, "hash-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMonitoringSettings(ctx, MonitoringChange{PrometheusEnabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPrometheusToken(ctx, "hash-2"); err != nil {
		t.Fatal(err)
	}
	got, err := s.MonitoringSettings(ctx)
	if err != nil || !got.PrometheusEnabled || got.DeviceMetrics || got.PrometheusTokenHash != "hash-2" || got.PrometheusTokenAt == nil {
		t.Fatalf("saved = %+v, %v", got, err)
	}

	// The headers of the OpenTelemetry service are stored sealed; without a
	// new value they stay, an empty one removes them.
	box, err := secretbox.New(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	s.box = box
	secret := "Authorization: Bearer key-12345"
	for _, c := range []struct {
		headers *string
		want    string
	}{{&secret, secret}, {nil, secret}, {new(string), ""}, {nil, ""}, {&secret, secret}} {
		if err := s.SaveMonitoringSettings(ctx, MonitoringChange{PrometheusEnabled: true, OTLPEnabled: true, OTLPURL: "https://o.example/v1/metrics", OTLPHeaders: c.headers}); err != nil {
			t.Fatal(err)
		}
		got, err := s.MonitoringSettings(ctx)
		if err != nil || got.OTLPHeaders != c.want || !got.OTLPEnabled || got.OTLPURL != "https://o.example/v1/metrics" || !got.PrometheusEnabled || got.PrometheusTokenHash != "hash-2" {
			t.Fatalf("otlp = %+v, %v; want headers %q", got, err, c.want)
		}
	}
	var stored string
	if err := s.db.QueryRowContext(ctx, "SELECT otlp_headers_enc FROM monitoring_settings").Scan(&stored); err != nil || strings.Contains(stored, "key-12345") {
		t.Fatalf("headers stored as %q, %v", stored, err)
	}

	// With another master key only the headers are lost, not the settings.
	if s.box, err = secretbox.New(strings.Repeat("cd", 32)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.MonitoringSettings(ctx); err != nil || !got.OTLPHeadersLost || got.OTLPHeaders != "" || !got.PrometheusEnabled || got.OTLPURL == "" {
		t.Fatalf("with another master key = %+v, %v", got, err)
	}
	s.box = box

	// The second module's rollback keeps the first one.
	run := func(files ...string) {
		t.Helper()
		for _, file := range files {
			q, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctx, string(q)); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
		}
	}
	run("migrations_rollback/033_monitoring_otlp.down.sql", "migrations_sql/033_monitoring_otlp.sql", "migrations_sql/033_monitoring_otlp.sql")
	if got, err := s.MonitoringSettings(ctx); err != nil || got.OTLPEnabled || got.OTLPURL != "" || got.OTLPHeaders != "" || !got.PrometheusEnabled || got.PrometheusTokenHash != "hash-2" {
		t.Fatalf("after the rollback of 033 = %+v, %v", got, err)
	}

	// Rollback, and the migration again over the table it leaves.
	run("migrations_rollback/032_monitoring.down.sql", "migrations_sql/032_monitoring.sql")
	s.db.ExecContext(ctx, `INSERT INTO schema_migrations (version) VALUES ('032_monitoring.sql'), ('033_monitoring_otlp.sql') ON CONFLICT DO NOTHING`)
	if got, err := s.MonitoringSettings(ctx); err != nil || got != (MonitoringSettings{}) {
		t.Fatalf("after the rollback = %+v, %v", got, err)
	}
}
