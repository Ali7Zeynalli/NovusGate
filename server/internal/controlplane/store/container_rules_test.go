package store

import (
	"context"
	"os"
	"testing"

	"github.com/novusgate/novusgate/internal/shared/models"
)

// Migration 036: a rule can name the containers as a side. The rollback
// deletes such rules, keeps the others and closes the column again.
func TestContainerRulesMigration(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	add := func(name, source, dest string) error {
		return s.CreateVPNFirewallRule(ctx, &models.VPNFirewallRule{Name: name, SourceType: source, DestType: dest,
			Protocol: "all", Action: "accept", Priority: 100})
	}
	t.Cleanup(func() { s.db.ExecContext(ctx, "DELETE FROM firewall_rules WHERE name LIKE 'mig36-%'") })
	for _, r := range [][3]string{{"mig36-to", "any", "containers"}, {"mig36-from", "containers", "any"}, {"mig36-other", "any", "any"}} {
		if err := add(r[0], r[1], r[2]); err != nil {
			t.Fatalf("%s: %v", r[0], err)
		}
	}
	names := func() (out []string) {
		rules, err := s.ListVPNFirewallRules(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			if len(r.Name) > 6 && r.Name[:6] == "mig36-" {
				out = append(out, r.Name)
			}
		}
		return out
	}
	if got := names(); len(got) != 3 {
		t.Fatalf("stored rules = %v", got)
	}
	down, err := os.ReadFile("migrations_rollback/036_container_rules.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, string(down)); err != nil {
		t.Fatal(err)
	}
	if got := names(); len(got) != 1 || got[0] != "mig36-other" {
		t.Errorf("after the rollback = %v", got)
	}
	if err := add("mig36-late", "any", "containers"); err == nil {
		t.Error("after the rollback the column still takes containers")
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := add("mig36-again", "any", "containers"); err != nil {
		t.Errorf("after migrating again: %v", err)
	}
}
