package f2b_test

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	. "github.com/novusgate/novusgate/internal/controlplane/f2b"
	"github.com/novusgate/novusgate/internal/controlplane/f2b/f2btest"
)

func ptr(b bool) *bool { return &b }

func codes(problems []Problem) []string {
	out := []string{}
	for _, p := range problems {
		out = append(out, p.Code)
	}
	return out
}

func find(problems []Problem, code string) *Problem {
	for i := range problems {
		if problems[i].Code == code {
			return &problems[i]
		}
	}
	return nil
}

// ---- values

func TestParseSeconds(t *testing.T) {
	for text, want := range map[string]int{"3600": 3600, " 600 ": 600, "10m": 600, "1h": 3600, "1d": 86400, "1w": 604800, "1d12h": 129600, "1H": 3600, "-1": Permanent} {
		got, err := ParseSeconds(text)
		if err != nil || got != want {
			t.Errorf("ParseSeconds(%q) = %d, %v; want %d", text, got, err, want)
		}
	}
	for _, bad := range []string{"", "banana", "1x", "1.5h", "-5", "h", "1h; reboot", "99999999999999999999", "400d"} {
		if _, err := ParseSeconds(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseSeconds(%q) must be refused, got %v", bad, err)
		}
	}
}

func TestValidJail(t *testing.T) {
	for _, ok := range []string{"sshd", "recidive", "nginx-http-auth", "my_jail1"} {
		if !ValidJail(ok) {
			t.Errorf("%q must be a jail name", ok)
		}
	}
	for _, bad := range []string{"", "DEFAULT", "Definition", "-x", "a b", "sshd]\n[x", "../x", "a;b", strings.Repeat("a", 65)} {
		if ValidJail(bad) {
			t.Errorf("%q must not be a jail name", bad)
		}
	}
}

// fail2ban-client -t accepts wrong values with a warning, so the panel's
// own check is the only one.
func TestValidateRefusesWhatFail2banWouldSwallow(t *testing.T) {
	good := Settings{IgnoreIP: []string{"10.99.0.0/24", "203.0.113.7"}, Jails: map[string]Jail{
		"sshd":     {Enabled: ptr(true), MaxRetry: 3, FindTime: 600, BanTime: 3600, Increment: ptr(true), MaxTime: 604800},
		"recidive": {Enabled: ptr(true), MaxRetry: 3, FindTime: 86400, BanTime: 604800, LogPath: "/var/log/novusgate/fail2ban.log"},
		"nginx":    {BanTime: Permanent},
	}}
	if err := good.Validate(); err != nil {
		t.Fatalf("good settings refused: %v", err)
	}
	bad := map[string]Settings{
		"no retries":         {Jails: map[string]Jail{"sshd": {MaxRetry: -1}}},
		"too many retries":   {Jails: map[string]Jail{"sshd": {MaxRetry: 101}}},
		"window too short":   {Jails: map[string]Jail{"sshd": {FindTime: 5}}},
		"ban too short":      {Jails: map[string]Jail{"sshd": {BanTime: 10}}},
		"ban too long":       {Jails: map[string]Jail{"sshd": {BanTime: MaxSeconds + 1}}},
		"negative ban":       {Jails: map[string]Jail{"sshd": {BanTime: -2}}},
		"max below first":    {Jails: map[string]Jail{"sshd": {BanTime: 7200, MaxTime: 3600}}},
		"jail name":          {Jails: map[string]Jail{"sshd]\n[DEFAULT": {MaxRetry: 3}}},
		"reserved section":   {Jails: map[string]Jail{"DEFAULT": {MaxRetry: 3}}},
		"enable other jail":  {Jails: map[string]Jail{"nginx": {Enabled: ptr(true)}}},
		"log path injection": {Jails: map[string]Jail{"recidive": {LogPath: "/var/log/x\nenabled = false"}}},
		"relative log path":  {Jails: map[string]Jail{"recidive": {LogPath: "fail2ban.log"}}},
		"not an address":     {IgnoreIP: []string{"10.0.0.0/8 0.0.0.0/0"}},
		"host name":          {IgnoreIP: []string{"example.com"}},
	}
	for name, s := range bad {
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: must be refused, got %v", name, err)
		}
	}
	tooMany := Settings{}
	for i := 0; i <= MaxIgnoreIPs; i++ {
		tooMany.IgnoreIP = append(tooMany.IgnoreIP, fmt.Sprintf("10.0.%d.%d", i/250, i%250+1))
	}
	if err := tooMany.Validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("a whitelist over the limit must be refused, got %v", err)
	}
}

func TestRenderAndParseAgree(t *testing.T) {
	s := Settings{IgnoreIP: []string{"10.99.0.0/24", "203.0.113.7", "10.99.0.5/24", "127.0.0.1", "203.0.113.7"}, Jails: map[string]Jail{
		"zeta":     {BanTime: Permanent},
		"recidive": {Enabled: ptr(true), MaxRetry: 3, FindTime: 86400, BanTime: 604800, Increment: ptr(false), LogPath: "/var/log/novusgate/fail2ban.log"},
		"sshd":     {Enabled: ptr(true), MaxRetry: 4, FindTime: 900, BanTime: 7200, Increment: ptr(true), MaxTime: 604800},
	}}
	text := Render(s)
	want := `# Managed by NovusGate (panel > Fail2Ban). Changes made by hand are
# replaced by the next change in the panel.

[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 10.99.0.0/24 203.0.113.7

[sshd]
enabled = true
maxretry = 4
findtime = 900
bantime = 7200
bantime.increment = true
bantime.maxtime = 604800

[recidive]
enabled = true
backend = auto
logpath = /var/log/novusgate/fail2ban.log
maxretry = 3
findtime = 86400
bantime = 604800
bantime.increment = false

[zeta]
bantime = -1
`
	if text != want {
		t.Fatalf("Render:\n%s\nwant:\n%s", text, want)
	}
	back := Parse(text)
	if !reflect.DeepEqual(back.IgnoreIP, []string{"10.99.0.0/24", "203.0.113.7"}) {
		t.Errorf("whitelist read back as %v", back.IgnoreIP)
	}
	if Render(back) != text {
		t.Errorf("Parse lost something:\n%s", Render(back))
	}
}

func TestBanSequence(t *testing.T) {
	grow := Jail{BanTime: 3600, Increment: ptr(true), MaxTime: 20000}
	if got := BanSequence(grow, 5); !reflect.DeepEqual(got, []int{3600, 7200, 14400, 20000, 20000}) {
		t.Errorf("growing bans: %v", got)
	}
	if got := BanSequence(Jail{BanTime: 3600}, 3); !reflect.DeepEqual(got, []int{3600, 3600, 3600}) {
		t.Errorf("fixed bans: %v", got)
	}
	if got := BanSequence(Jail{BanTime: Permanent}, 3); got != nil {
		t.Errorf("a permanent ban has no sequence: %v", got)
	}
}

// ---- apply

func TestApplyWritesTestsAndReloads(t *testing.T) {
	h := f2btest.NewHost()
	s := Settings{IgnoreIP: []string{"10.99.0.0/24"}, Jails: map[string]Jail{"sshd": {Enabled: ptr(true), MaxRetry: 4, FindTime: 900, BanTime: 7200}}}
	before := h.Reloads
	if err := Apply(h, s); err != nil {
		t.Fatal(err)
	}
	if h.Files[SettingsFile] != Render(s) {
		t.Errorf("file:\n%s", h.Files[SettingsFile])
	}
	if h.Reloads != before+1 {
		t.Errorf("fail2ban was reloaded %d times, want once", h.Reloads-before)
	}
	live, ok := ReadLive(h, "sshd")
	if !ok || live.MaxRetry != 4 || live.FindTime != 900 || live.BanTime != 7200 {
		t.Errorf("running values: %+v", live)
	}
	// The order matters: the file is tested before fail2ban loads it.
	joined := strings.Join(h.Calls, "\n")
	if strings.Index(joined, "fail2ban-client -t") > strings.Index(joined, "fail2ban-client reload") {
		t.Errorf("the test must come before the reload:\n%s", joined)
	}
}

func TestApplyRefusesInvalidValuesBeforeTouchingTheHost(t *testing.T) {
	h := f2btest.NewHost()
	err := Apply(h, Settings{Jails: map[string]Jail{"sshd": {BanTime: 5}}})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
	if len(h.Calls) != 0 {
		t.Errorf("the host was touched: %v", h.Calls)
	}
}

func TestApplyPutsTheOldFileBackWhenTheTestFails(t *testing.T) {
	h := f2btest.NewHost()
	old := Render(Settings{Jails: map[string]Jail{"sshd": {Enabled: ptr(true), MaxRetry: 3}}})
	h.Files[SettingsFile] = old
	h.Reload()
	before := h.Reloads
	// A jail name that passes validation but that the fake's test refuses.
	err := Apply(h, Settings{Jails: map[string]Jail{"broken": {MaxRetry: 2}}})
	if !errors.Is(err, ErrRejected) {
		t.Fatalf("got %v", err)
	}
	if h.Files[SettingsFile] != old {
		t.Errorf("the old file is not back:\n%s", h.Files[SettingsFile])
	}
	if h.Reloads != before {
		t.Errorf("fail2ban was reloaded with a refused file")
	}
}

func TestApplyRemovesANewFileWhenTheTestFails(t *testing.T) {
	h := f2btest.NewHost()
	if err := Apply(h, Settings{Jails: map[string]Jail{"broken": {MaxRetry: 2}}}); !errors.Is(err, ErrRejected) {
		t.Fatalf("got %v", err)
	}
	if _, ok := h.Files[SettingsFile]; ok {
		t.Errorf("a refused first file stayed on the server")
	}
}

func TestApplyPutsTheOldFileBackWhenTheReloadFails(t *testing.T) {
	h := f2btest.NewHost()
	old := Render(Settings{Jails: map[string]Jail{"sshd": {Enabled: ptr(true), MaxRetry: 3}}})
	h.Files[SettingsFile] = old
	h.FailReload = true
	err := Apply(h, Settings{Jails: map[string]Jail{"sshd": {Enabled: ptr(true), MaxRetry: 9}}})
	if !errors.Is(err, ErrRejected) {
		t.Fatalf("got %v", err)
	}
	if h.Files[SettingsFile] != old {
		t.Errorf("the old file is not back:\n%s", h.Files[SettingsFile])
	}
}

func TestApplyOnAStoppedFail2banOnlyWritesTheFile(t *testing.T) {
	h := f2btest.NewHost()
	h.Running = false
	s := Settings{Jails: map[string]Jail{"sshd": {Enabled: ptr(true), MaxRetry: 4}}}
	if err := Apply(h, s); err != nil {
		t.Fatal(err)
	}
	if h.Files[SettingsFile] != Render(s) {
		t.Errorf("the file was not written")
	}
}

func TestApplyWithoutFail2ban(t *testing.T) {
	h := f2btest.NewHost()
	h.Installed = false
	if err := Apply(h, Settings{}); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("got %v", err)
	}
	if _, ok := h.Files[SettingsFile]; ok {
		t.Errorf("a file was written on a server without fail2ban")
	}
}

// ---- defaults

func TestEnsureDefaultsWritesOnceAndTurnsProtectionOn(t *testing.T) {
	h := f2btest.NewHost()
	wrote, err := EnsureDefaults(h, "10.99.0.0/24")
	if err != nil || !wrote {
		t.Fatalf("wrote=%v err=%v", wrote, err)
	}
	sshd, _ := ReadLive(h, "sshd")
	// The server's own first ban, failures and window stay.
	if sshd.MaxRetry != 3 || sshd.FindTime != 600 || sshd.BanTime != 3600 {
		t.Errorf("sshd values changed: %+v", sshd)
	}
	if !sshd.Increment || sshd.MaxTime != 604800 {
		t.Errorf("bans do not grow: %+v", sshd)
	}
	if !Covered("10.99.0.0/24", sshd.IgnoreIP) {
		t.Errorf("the admin network can be banned: %v", sshd.IgnoreIP)
	}
	rec, ok := ReadLive(h, "recidive")
	if !ok || rec.MaxRetry != 3 || rec.FindTime != 86400 || rec.BanTime != 604800 {
		t.Errorf("recidive: %+v ok=%v", rec, ok)
	}
	if got := Check(h, "10.99.0.0/24"); len(got) != 0 {
		t.Errorf("a fresh server has problems: %v", codes(got))
	}
	// A second start changes nothing: the admin's settings are kept.
	h.Files[SettingsFile] = Render(Settings{Jails: map[string]Jail{"sshd": {Enabled: ptr(true), MaxRetry: 9}}})
	wrote, err = EnsureDefaults(h, "10.99.0.0/24")
	if err != nil || wrote {
		t.Fatalf("second run: wrote=%v err=%v", wrote, err)
	}
}

func TestDefaultsLeaveRecidiveOffWithoutALogFile(t *testing.T) {
	h := f2btest.NewHost()
	h.LogTarget = "SYSTEMD-JOURNAL"
	if _, ok := Defaults(h, "10.99.0.0/24").Jails["recidive"]; ok {
		t.Errorf("recidive was switched on although fail2ban writes no log file")
	}
	h.LogTarget = "/var/log/missing.log"
	if _, ok := Defaults(h, "10.99.0.0/24").Jails["recidive"]; ok {
		t.Errorf("recidive was switched on with a log file that does not exist (fail2ban would not start)")
	}
}

func TestEnsureDefaultsWithoutFail2ban(t *testing.T) {
	h := f2btest.NewHost()
	h.Installed = false
	if wrote, err := EnsureDefaults(h, "10.99.0.0/24"); wrote || err != nil {
		t.Fatalf("wrote=%v err=%v", wrote, err)
	}
}

// ---- checks

func TestCheckNotInstalledAndNotRunning(t *testing.T) {
	h := f2btest.NewHost()
	h.Installed = false
	if got := codes(Check(h, "")); !reflect.DeepEqual(got, []string{"not_installed"}) {
		t.Errorf("%v", got)
	}
	h.Installed, h.Running = true, false
	if got := codes(Check(h, "")); !reflect.DeepEqual(got, []string{"not_running"}) {
		t.Errorf("%v", got)
	}
}

func TestCheckSshdJailOff(t *testing.T) {
	h := f2btest.NewHost()
	h.Base["sshd"] = Jail{Enabled: ptr(false)}
	h.Reload()
	if p := find(Check(h, ""), "sshd_off"); p == nil || p.Level != LevelCritical {
		t.Errorf("a server without the sshd jail must be reported: %v", codes(Check(h, "")))
	}
}

// Measured on fail2ban 1.0.2: after the ban action changed, a plain reload
// leaves the jail running with no action. It counts failures and bans nobody.
func TestCheckJailWithoutABanAction(t *testing.T) {
	h := f2btest.NewHost()
	if _, err := EnsureDefaults(h, "10.99.0.0/24"); err != nil {
		t.Fatal(err)
	}
	h.NoActions = true
	got := Check(h, "10.99.0.0/24")
	if !reflect.DeepEqual(codes(got), []string{"no_action", "no_action"}) {
		t.Fatalf("%v", codes(got))
	}
	if got[0].Level != LevelCritical || got[0].Params["jail"] != "sshd" || got[1].Params["jail"] != "recidive" {
		t.Errorf("%+v", got)
	}
}

// The jail bans on port 22 while SSH listens on 2222: banned addresses
// still reach SSH.
func TestCheckPortMismatch(t *testing.T) {
	h := f2btest.NewHost()
	h.SSHPorts = []string{"2222", "22"}
	p := find(Check(h, ""), "port_mismatch")
	if p == nil || p.Params["ssh_ports"] != "2222" || p.Params["jail_ports"] != "22" {
		t.Fatalf("%+v", p)
	}
	for _, covers := range []string{"22,2222", "0:65535", "2222,ssh"} {
		h.JailPort = covers
		if find(Check(h, ""), "port_mismatch") != nil {
			t.Errorf("jail port %q covers both SSH ports", covers)
		}
	}
	h.SSHPorts, h.JailPort = []string{"22"}, "ssh"
	if find(Check(h, ""), "port_mismatch") != nil {
		t.Errorf(`"ssh" is port 22`)
	}
}

func TestCheckWhitelistReplacedByAnotherFile(t *testing.T) {
	h := f2btest.NewHost()
	if err := Apply(h, Settings{IgnoreIP: []string{"10.99.0.0/24", "203.0.113.7"}, Jails: map[string]Jail{}}); err != nil {
		t.Fatal(err)
	}
	if got := Check(h, "10.99.0.0/24"); len(got) != 0 {
		t.Fatalf("%v", codes(got))
	}
	// A wider entry covers a narrower one.
	h.OverIgnore = []string{"10.0.0.0/8", "203.0.113.0/24"}
	h.Reload()
	if got := Check(h, "10.99.0.0/24"); len(got) != 0 {
		t.Fatalf("covered by wider networks, but reported: %v", codes(got))
	}
	h.OverIgnore = []string{"192.0.2.1"}
	h.Reload()
	got := Check(h, "10.99.0.0/24")
	if p := find(got, "whitelist_off"); p == nil || p.Params["addresses"] != "10.99.0.0/24, 203.0.113.7" {
		t.Errorf("%+v", p)
	}
	if find(got, "admin_not_whitelisted") == nil {
		t.Errorf("the admin network can be banned and nothing says so: %v", codes(got))
	}
}

func TestCheckValuesOverriddenByAnotherFile(t *testing.T) {
	h := f2btest.NewHost()
	if err := Apply(h, Settings{Jails: map[string]Jail{"sshd": {Enabled: ptr(true), MaxRetry: 4, FindTime: 900, BanTime: 7200, Increment: ptr(true), MaxTime: 604800}}}); err != nil {
		t.Fatal(err)
	}
	if got := Check(h, ""); len(got) != 0 {
		t.Fatalf("%v", codes(got))
	}
	h.Override["sshd"] = Jail{MaxRetry: 10, BanTime: 60}
	h.Reload()
	p := find(Check(h, ""), "overridden")
	if p == nil || p.Params["jail"] != "sshd" || p.Params["settings"] != "maxretry, bantime" {
		t.Errorf("%+v", p)
	}
}

func TestCheckRecidive(t *testing.T) {
	recidive := Jail{Enabled: ptr(true), MaxRetry: 3, FindTime: 86400, BanTime: 604800, Increment: ptr(false), LogPath: "/var/log/novusgate/fail2ban.log"}
	apply := func(h *f2btest.Host, sshd, rec Jail) {
		t.Helper()
		if err := Apply(h, Settings{Jails: map[string]Jail{"sshd": sshd, "recidive": rec}}); err != nil {
			t.Fatal(err)
		}
	}
	// Works: two 1 h bans fit well into a day.
	h := f2btest.NewHost()
	apply(h, Jail{Enabled: ptr(true)}, recidive)
	if got := Check(h, ""); len(got) != 0 {
		t.Fatalf("%v", codes(got))
	}
	// On in the file, but another file switches it off.
	h.Override["recidive"] = Jail{Enabled: ptr(false)}
	h.Reload()
	if find(Check(h, ""), "recidive_off") == nil {
		t.Errorf("recidive is off and nothing says so: %v", codes(Check(h, "")))
	}
	// It reads another file than the one fail2ban logs to: it never sees a ban.
	h = f2btest.NewHost()
	apply(h, Jail{Enabled: ptr(true)}, recidive)
	h.Override["recidive"] = Jail{LogPath: "/var/log/fail2ban.log"}
	h.Reload()
	if p := find(Check(h, ""), "recidive_blind"); p == nil || p.Level != LevelCritical {
		t.Errorf("recidive reads the wrong log and nothing says so: %v", codes(Check(h, "")))
	}
	// Three sshd bans of a day each can never happen within one day.
	h = f2btest.NewHost()
	apply(h, Jail{Enabled: ptr(true), BanTime: 86400}, recidive)
	p := find(Check(h, ""), "recidive_never")
	if p == nil || p.Params["bans"] != "3" || p.Params["needed"] != "172800" || p.Params["window"] != "86400" {
		t.Errorf("%+v", p)
	}
	// Growing bans count: 1 h + 2 h is fine, 10 h + 20 h is not.
	h = f2btest.NewHost()
	apply(h, Jail{Enabled: ptr(true), BanTime: 36000, Increment: ptr(true), MaxTime: 604800}, recidive)
	if find(Check(h, ""), "recidive_never") == nil {
		t.Errorf("growing bans of 10 h and 20 h do not fit into a day: %v", codes(Check(h, "")))
	}
	// A permanent sshd ban: there is never a second one.
	h = f2btest.NewHost()
	apply(h, Jail{Enabled: ptr(true), BanTime: Permanent}, recidive)
	if find(Check(h, ""), "recidive_never") == nil {
		t.Errorf("with permanent sshd bans recidive can never trigger: %v", codes(Check(h, "")))
	}
}

func TestCovered(t *testing.T) {
	list := []string{"127.0.0.0/8", "10.99.0.0/24", "203.0.113.7", "::1"}
	for _, in := range []string{"10.99.0.0/24", "10.99.0.5", "10.99.0.128/25", "203.0.113.7", "203.0.113.7/32", "127.0.0.1"} {
		if !Covered(in, list) {
			t.Errorf("%s is covered by %v", in, list)
		}
	}
	for _, out := range []string{"10.99.0.0/16", "10.99.1.1", "203.0.113.8", "nonsense", ""} {
		if Covered(out, list) {
			t.Errorf("%s is not covered by %v", out, list)
		}
	}
}

type sshHost map[string]string

func (h sshHost) Run(_ string, name string, args ...string) (string, error) {
	if out, ok := h[strings.Join(append([]string{name}, args...), " ")]; ok {
		return out, nil
	}
	return "", errors.New(name + ": exit status 255")
}

// Before the first SSH login after a boot of Ubuntu 24.04 only systemd knows
// the port; the check "the jail bans on SSH's port" must still see it.
func TestSSHPortsBeforeTheFirstLogin(t *testing.T) {
	const show = "systemctl show -p ActiveState -p Listen ssh.socket"
	for name, c := range map[string]struct {
		host sshHost
		want string
	}{
		"sshd answers":  {sshHost{"sshd -T": "port 2222\nport 22\npermitrootlogin no\n"}, "22 2222"},
		"only socket":   {sshHost{show: "Listen=0.0.0.0:2222 (Stream)\nListen=[::]:2222 (Stream)\nActiveState=active\n"}, "2222"},
		"socket unused": {sshHost{show: "Listen=[::]:22 (Stream)\nActiveState=inactive\n"}, ""},
		"nothing":       {sshHost{}, ""},
	} {
		if got := strings.Join(SSHPorts(c.host), " "); got != c.want {
			t.Errorf("%s: SSHPorts = %q, want %q", name, got, c.want)
		}
	}
}
