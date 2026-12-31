package f2b_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	. "github.com/novusgate/novusgate/internal/controlplane/f2b"
)

// These tests talk to a real fail2ban. They run only with
// NOVUSGATE_REAL_FAIL2BAN=1, on a machine set up like a NovusGate server
// (docs/dev.md): the unit tests in f2b_test.go use a fake that behaves as
// the real one was measured to behave, and this file is where that is
// measured. They change fail2ban's files and bans on the machine they run
// on: never set the variable on a server in use.

type execRunner struct{}

func (execRunner) Run(stdin string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(errOut.String()))
	}
	return out.String(), nil
}

const realAdminNet = "10.99.0.0/24"

func realHost(t *testing.T) execRunner {
	t.Helper()
	if os.Getenv("NOVUSGATE_REAL_FAIL2BAN") != "1" {
		t.Skip("set NOVUSGATE_REAL_FAIL2BAN=1 on a test machine with fail2ban")
	}
	r := execRunner{}
	if !Running(r) {
		t.Fatal("fail2ban is not running on this machine")
	}
	// Start from a server NovusGate has not written its file on yet.
	r.Run("", "rm", "-f", SettingsFile)
	if _, err := client(r, "reload"); err != nil {
		t.Fatalf("reload: %v", err)
	}
	client(r, "unban", "--all")
	return r
}

// client runs fail2ban-client.
func client(r Runner, args ...string) (string, error) {
	return r.Run("", "fail2ban-client", args...)
}

func bannedIn(r Runner, jail, ip string) bool {
	out, _ := client(r, "get", jail, "banip")
	for _, f := range strings.Fields(out) {
		if f == ip {
			return true
		}
	}
	return false
}

func TestRealDefaultsTurnProtectionOnAndFindNoProblem(t *testing.T) {
	r := realHost(t)
	before, _ := ReadLive(r, "sshd")
	wrote, err := EnsureDefaults(r, realAdminNet)
	if err != nil || !wrote {
		t.Fatalf("wrote=%v err=%v", wrote, err)
	}
	sshd, ok := ReadLive(r, "sshd")
	if !ok {
		t.Fatal("the sshd jail does not run")
	}
	if sshd.MaxRetry != before.MaxRetry || sshd.FindTime != before.FindTime || sshd.BanTime != before.BanTime {
		t.Errorf("the server's own sshd values changed: %+v -> %+v", before, sshd)
	}
	if !sshd.Increment || sshd.MaxTime != 7*24*3600 {
		t.Errorf("bans do not grow: %+v", sshd)
	}
	if !Covered(realAdminNet, sshd.IgnoreIP) {
		t.Errorf("the admin network can be banned: %v", sshd.IgnoreIP)
	}
	rec, ok := ReadLive(r, "recidive")
	if !ok || rec.MaxRetry != 3 || rec.FindTime != 24*3600 || rec.BanTime != 7*24*3600 {
		t.Errorf("recidive: %+v running=%v", rec, ok)
	}
	if got := Check(r, realAdminNet); len(got) != 0 {
		t.Errorf("problems on a server with the defaults: %+v", got)
	}
	if wrote, err := EnsureDefaults(r, realAdminNet); wrote || err != nil {
		t.Errorf("a second start wrote again: wrote=%v err=%v", wrote, err)
	}
}

func TestRealApplyChangesRunningValuesAndKeepsBans(t *testing.T) {
	r := realHost(t)
	const banned = "198.51.100.31"
	if _, err := client(r, "set", "sshd", "banip", banned); err != nil {
		t.Fatal(err)
	}
	yes := true
	s := Settings{IgnoreIP: []string{realAdminNet, "203.0.113.7"}, Jails: map[string]Jail{
		"sshd": {Enabled: &yes, MaxRetry: 4, FindTime: 900, BanTime: 7200, Increment: &yes, MaxTime: 86400},
	}}
	if err := Apply(r, s); err != nil {
		t.Fatal(err)
	}
	live, _ := ReadLive(r, "sshd")
	if live.MaxRetry != 4 || live.FindTime != 900 || live.BanTime != 7200 || !live.Increment || live.MaxTime != 86400 {
		t.Errorf("running values: %+v", live)
	}
	if !Covered("203.0.113.7", live.IgnoreIP) || !Covered(realAdminNet, live.IgnoreIP) {
		t.Errorf("whitelist: %v", live.IgnoreIP)
	}
	if !bannedIn(r, "sshd", banned) {
		t.Errorf("the reload dropped a ban")
	}
	// What is in the file is what a restart would load: read it back.
	saved, exists := Load(r)
	if !exists || saved.Jails["sshd"].BanTime != 7200 || len(saved.IgnoreIP) != 2 {
		t.Errorf("file: %+v exists=%v", saved, exists)
	}
}

// fail2ban refuses a jail whose log file does not exist; the previous file
// must be back and the previous values must still run.
func TestRealRefusedSettingsAreRolledBack(t *testing.T) {
	r := realHost(t)
	yes := true
	good := Settings{IgnoreIP: []string{realAdminNet}, Jails: map[string]Jail{"sshd": {Enabled: &yes, MaxRetry: 4, FindTime: 900, BanTime: 7200}}}
	if err := Apply(r, good); err != nil {
		t.Fatal(err)
	}
	bad := Settings{IgnoreIP: []string{realAdminNet}, Jails: map[string]Jail{
		"sshd":     {Enabled: &yes, MaxRetry: 9, FindTime: 900, BanTime: 7200},
		"recidive": {Enabled: &yes, LogPath: "/var/log/novusgate/no-such-file.log", MaxRetry: 3, FindTime: 86400, BanTime: 604800},
	}}
	// novusgate.local also names recidive's log; take that away so the
	// missing file is the only one.
	const dropIn = "/etc/fail2ban/jail.d/novusgate.local"
	orig, _ := r.Run("", "cat", dropIn)
	head, _, _ := strings.Cut(orig, "[recidive]")
	r.Run(head, "tee", dropIn)
	defer func() {
		r.Run(orig, "tee", dropIn)
		client(r, "reload")
	}()

	err := Apply(r, bad)
	if !errors.Is(err, ErrRejected) {
		t.Fatalf("fail2ban must refuse a missing log file, got %v", err)
	}
	if text, _ := r.Run("", "cat", SettingsFile); text != Render(good) {
		t.Errorf("the previous file is not back:\n%s", text)
	}
	live, ok := ReadLive(r, "sshd")
	if !ok || live.MaxRetry != 4 {
		t.Errorf("sshd runs with %+v (ok=%v), want the previous 4 failures", live, ok)
	}
	if !Running(r) {
		t.Errorf("fail2ban is down after a refused change")
	}
}

func TestRealChecksSeeOtherFilesAndTheWrongPort(t *testing.T) {
	r := realHost(t)
	if _, err := EnsureDefaults(r, realAdminNet); err != nil {
		t.Fatal(err)
	}
	yes := true
	saved, _ := Load(r)
	saved.Jails["sshd"] = Jail{Enabled: &yes, MaxRetry: 4, FindTime: 900, BanTime: 7200, Increment: &yes, MaxTime: 604800}
	if err := Apply(r, saved); err != nil {
		t.Fatal(err)
	}
	if got := Check(r, realAdminNet); len(got) != 0 {
		t.Fatalf("problems before anything was broken: %+v", got)
	}

	// A file read after NovusGate's: its values win, its whitelist replaces ours.
	const later = "/etc/fail2ban/jail.d/zz-admin.local"
	r.Run("[DEFAULT]\nignoreip = 192.0.2.1\n\n[sshd]\nmaxretry = 10\n", "tee", later)
	client(r, "reload")
	got := Check(r, realAdminNet)
	if p := find(got, "overridden"); p == nil || p.Params["jail"] != "sshd" || p.Params["settings"] != "maxretry" {
		t.Errorf("overridden: %+v in %+v", p, got)
	}
	if p := find(got, "whitelist_off"); p == nil || !strings.Contains(p.Params["addresses"], realAdminNet) {
		t.Errorf("whitelist_off: %+v in %+v", p, got)
	}
	if find(got, "admin_not_whitelisted") == nil {
		t.Errorf("admin_not_whitelisted missing in %+v", got)
	}
	r.Run("", "rm", "-f", later)
	client(r, "reload")

	// The jail bans on another port than the one SSH listens on.
	const dropIn = "/etc/fail2ban/jail.d/novusgate.local"
	orig, _ := r.Run("", "cat", dropIn)
	r.Run(strings.Replace(orig, "port = 22", "port = 2200", 1), "tee", dropIn)
	client(r, "reload")
	p := find(Check(r, realAdminNet), "port_mismatch")
	if p == nil || p.Params["ssh_ports"] != "22" || p.Params["jail_ports"] != "2200" {
		t.Errorf("port_mismatch: %+v", p)
	}
	r.Run(orig, "tee", dropIn)
	client(r, "reload")
	if got := Check(r, realAdminNet); len(got) != 0 {
		t.Errorf("problems after everything was put back: %+v", got)
	}
}

// A plain reload after the ban action changed leaves the jail with no
// action: it runs and bans nobody. Check must say so, and restarting the
// jails (what setup-firewall.sh does now) must repair it and keep the bans.
func TestRealReloadAfterAChangedBanActionLeavesNoAction(t *testing.T) {
	r := realHost(t)
	if _, err := EnsureDefaults(r, realAdminNet); err != nil {
		t.Fatal(err)
	}
	const banned = "198.51.100.41"
	client(r, "set", "sshd", "banip", banned)
	const later = "/etc/fail2ban/jail.d/zz-action.local"
	defer func() {
		r.Run("", "rm", "-f", later)
		client(r, "reload", "--restart", "--all")
		client(r, "unban", "--all")
	}()
	r.Run("[sshd]\nbanaction = iptables-allports\n", "tee", later)
	if _, err := client(r, "reload"); err != nil {
		t.Fatal(err)
	}
	live, _ := ReadLive(r, "sshd")
	if len(live.Actions) != 0 {
		t.Skipf("this fail2ban keeps an action over a plain reload (%v): nothing to guard against here", live.Actions)
	}
	p := find(Check(r, realAdminNet), "no_action")
	if p == nil || p.Params["jail"] != "sshd" || p.Level != LevelCritical {
		t.Fatalf("a jail without a ban action is not reported: %+v", Check(r, realAdminNet))
	}
	if _, err := client(r, "reload", "--restart", "--all"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	live, _ = ReadLive(r, "sshd")
	if len(live.Actions) != 1 || live.Actions[0] != "iptables-allports" {
		t.Errorf("after restarting the jails: actions %v", live.Actions)
	}
	if !bannedIn(r, "sshd", banned) {
		t.Errorf("restarting the jails dropped a ban")
	}
	if find(Check(r, realAdminNet), "no_action") != nil {
		t.Errorf("still reported after the repair")
	}
}

// An address banned three times by sshd is banned by recidive, on every port.
func TestRealRecidiveBansARepeatOffender(t *testing.T) {
	r := realHost(t)
	if _, err := EnsureDefaults(r, realAdminNet); err != nil {
		t.Fatal(err)
	}
	const ip = "198.51.100.32"
	for i := 0; i < 3; i++ {
		client(r, "set", "sshd", "banip", ip)
		time.Sleep(700 * time.Millisecond)
		client(r, "set", "sshd", "unbanip", ip)
		time.Sleep(300 * time.Millisecond)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !bannedIn(r, "recidive", ip) {
		if time.Now().After(deadline) {
			t.Fatalf("recidive did not ban %s after three sshd bans", ip)
		}
		time.Sleep(300 * time.Millisecond)
	}
	// Measured: its action (…-allports) reports the whole range.
	live, _ := ReadLive(r, "recidive")
	if len(live.Ports) != 1 || live.Ports[0] != "0:65535" {
		t.Errorf("recidive bans on %v, want every port (0:65535)", live.Ports)
	}
}
