package store

import (
	"context"
	"os"
	"testing"
)

// Migration 035: only an installation without networks gets the new pool. One
// that has networks keeps the pool its configs route, and a pool somebody
// chose is never touched.
func TestPoolOfNewInstallations(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	up, err := os.ReadFile("migrations_sql/035_pool_new_installs.sql")
	if err != nil {
		t.Fatal(err)
	}
	const addNetwork = `INSERT INTO networks (name, cidr, server_private_key, server_public_key) VALUES ('pool-net', '10.99.0.0/24', 'k', 'K')`
	for name, c := range map[string]struct {
		setup []string
		want  string
	}{
		"new installation":    {[]string{`UPDATE vpn_settings SET pool = '10.0.0.0/8'`}, "100.64.0.0/10"},
		"installation in use": {[]string{`UPDATE vpn_settings SET pool = '10.0.0.0/8'`, addNetwork}, "10.0.0.0/8"},
		"in use, settings row lost": {[]string{`ALTER TABLE vpn_settings ALTER COLUMN pool SET DEFAULT '10.0.0.0/8'`,
			`DELETE FROM vpn_settings`, addNetwork}, "10.0.0.0/8"},
		"chosen pool": {[]string{`UPDATE vpn_settings SET pool = '172.16.0.0/12'`}, "172.16.0.0/12"},
	} {
		tx, err := s.db.BeginTx(ctx, nil) // never committed: the other tests keep their rows
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range append(append([]string{`DELETE FROM networks`}, c.setup...), string(up)) {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		var pool, def string
		if err := tx.QueryRowContext(ctx, `SELECT pool FROM vpn_settings WHERE id = 1`).Scan(&pool); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT column_default FROM information_schema.columns
			WHERE table_name = 'vpn_settings' AND column_name = 'pool'`).Scan(&def); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		tx.Rollback()
		if pool != c.want {
			t.Errorf("%s: pool = %s, want %s", name, pool, c.want)
		}
		if def != "'"+DefaultVPNPool+"'::text" {
			t.Errorf("%s: column default %s, code default %s", name, def, DefaultVPNPool)
		}
	}

	// The way back changes the default only, and the migration runs again.
	before, err := s.VPNPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	down, err := os.ReadFile("migrations_rollback/035_pool_new_installs.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, string(down)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.VPNPool(ctx); err != nil || got != before {
		t.Fatalf("after the rollback the pool is %q, %v; want %q", got, err, before)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
}
