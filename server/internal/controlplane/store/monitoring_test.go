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

	// The headers of a service are stored sealed; without a new value they
	// stay, an empty one removes them. The two services do not mix.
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
		numbers := ServiceChange{Enabled: true, URL: "https://o.example/v1/metrics", Headers: c.headers}
		lines := ServiceChange{URL: "https://l.example/v1/logs"}
		for swapped, change := range map[bool]MonitoringChange{
			false: {PrometheusEnabled: true, OTLP: numbers, Logs: lines},
			true:  {PrometheusEnabled: true, OTLP: lines, Logs: numbers},
		} {
			if err := s.SaveMonitoringSettings(ctx, change); err != nil {
				t.Fatal(err)
			}
			got, err := s.MonitoringSettings(ctx)
			one, other := got.OTLP, got.Logs
			if swapped {
				one, other = other, one
			}
			if err != nil || one != (MonitoringService{Enabled: true, URL: numbers.URL, Headers: c.want}) || other.Enabled || other.URL != lines.URL ||
				!got.PrometheusEnabled || got.PrometheusTokenHash != "hash-2" {
				t.Fatalf("swapped %v: %+v, %v; want headers %q", swapped, got, err, c.want)
			}
		}
	}
	var stored [2]string
	if err := s.db.QueryRowContext(ctx, "SELECT otlp_headers_enc, logs_headers_enc FROM monitoring_settings").Scan(&stored[0], &stored[1]); err != nil || strings.Contains(stored[0]+stored[1], "key-12345") {
		t.Fatalf("headers stored as %q, %v", stored, err)
	}
	// A sealed value opens only in the column it was stored in.
	for _, lost := range []bool{true, false} {
		if _, err := s.db.ExecContext(ctx, "UPDATE monitoring_settings SET otlp_headers_enc = logs_headers_enc, logs_headers_enc = otlp_headers_enc"); err != nil {
			t.Fatal(err)
		}
		if got, err := s.MonitoringSettings(ctx); err != nil || got.OTLP.HeadersLost != lost || got.Logs.HeadersLost != lost {
			t.Fatalf("headers in the other column, lost %v: %+v, %v", lost, got, err)
		}
	}

	// With another master key only the headers are lost, not the settings.
	if s.box, err = secretbox.New(strings.Repeat("cd", 32)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.MonitoringSettings(ctx); err != nil || !got.OTLP.HeadersLost || got.OTLP.Headers != "" || !got.Logs.HeadersLost || got.Logs.Headers != "" ||
		!got.PrometheusEnabled || got.OTLP.URL == "" || got.Logs.URL == "" {
		t.Fatalf("with another master key = %+v, %v", got, err)
	}
	s.box = box

	// A module's rollback keeps the others.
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
	run("migrations_rollback/034_monitoring_logs.down.sql", "migrations_sql/034_monitoring_logs.sql", "migrations_sql/034_monitoring_logs.sql")
	if got, err := s.MonitoringSettings(ctx); err != nil || got.Logs != (MonitoringService{}) || got.OTLP.Headers != secret || !got.PrometheusEnabled {
		t.Fatalf("after the rollback of 034 = %+v, %v", got, err)
	}
	run("migrations_rollback/033_monitoring_otlp.down.sql", "migrations_sql/033_monitoring_otlp.sql", "migrations_sql/033_monitoring_otlp.sql")
	if got, err := s.MonitoringSettings(ctx); err != nil || got.OTLP != (MonitoringService{}) || !got.PrometheusEnabled || got.PrometheusTokenHash != "hash-2" {
		t.Fatalf("after the rollback of 033 = %+v, %v", got, err)
	}

	// Rollback, and the migration again over the table it leaves.
	run("migrations_rollback/032_monitoring.down.sql", "migrations_sql/032_monitoring.sql")
	s.db.ExecContext(ctx, `INSERT INTO schema_migrations (version) VALUES ('032_monitoring.sql'), ('033_monitoring_otlp.sql'), ('034_monitoring_logs.sql') ON CONFLICT DO NOTHING`)
	if got, err := s.MonitoringSettings(ctx); err != nil || got != (MonitoringSettings{}) {
		t.Fatalf("after the rollback = %+v, %v", got, err)
	}
}
