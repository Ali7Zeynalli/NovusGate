package store

import (
	"context"
	"errors"
	"os"
	"testing"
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
	if err := s.SaveMonitoringSettings(ctx, true, true); !errors.Is(err, ErrNoMonitoringToken) {
		t.Fatalf("on without a token: %v", err)
	}
	if err := s.SaveMonitoringSettings(ctx, false, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMonitoringSettings(ctx, true, true); !errors.Is(err, ErrNoMonitoringToken) {
		t.Fatalf("on without a token, with a row: %v", err)
	}
	if err := s.SetPrometheusToken(ctx, "hash-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMonitoringSettings(ctx, true, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPrometheusToken(ctx, "hash-2"); err != nil {
		t.Fatal(err)
	}
	got, err := s.MonitoringSettings(ctx)
	if err != nil || !got.PrometheusEnabled || got.DeviceMetrics || got.PrometheusTokenHash != "hash-2" || got.PrometheusTokenAt == nil {
		t.Fatalf("saved = %+v, %v", got, err)
	}

	// Rollback, and the migration again over the table it leaves.
	for _, file := range []string{"migrations_rollback/032_monitoring.down.sql", "migrations_sql/032_monitoring.sql"} {
		q, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, string(q)); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
	}
	s.db.ExecContext(ctx, `INSERT INTO schema_migrations (version) VALUES ('032_monitoring.sql') ON CONFLICT DO NOTHING`)
	if got, err := s.MonitoringSettings(ctx); err != nil || got != (MonitoringSettings{}) {
		t.Fatalf("after the rollback = %+v, %v", got, err)
	}
}
