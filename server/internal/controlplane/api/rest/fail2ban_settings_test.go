package rest

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/novusgate/novusgate/internal/controlplane/f2b"
	"github.com/novusgate/novusgate/internal/controlplane/f2b/f2btest"
)

// The panel changed the running jail only, so a fail2ban reload or a reboot
// brought the old values back. Settings are now saved (f2b), and these
// tests go through the routes with a fake fail2ban host.

const f2bSettingsPath = "/api/v1/system/fail2ban/jail/settings"

func newF2bServer(t *testing.T) (*Server, *f2btest.Host, *hostStub) {
	t.Helper()
	t.Setenv("ADMIN_CIDR", "10.99.0.0/24")
	s, _, stub := newContractServer(t)
	h := f2btest.NewHost()
	s.host = h
	return s, h, stub
}

func jailSettings(t *testing.T, s *Server, jail string) Fail2BanJailSettingsResponse {
	t.Helper()
	rec := callAs(t, s, "GET", f2bSettingsPath+"?jail="+jail, "", true)
	if rec.Code != 200 {
		t.Fatalf("GET settings %s = %d %s", jail, rec.Code, rec.Body)
	}
	var out Fail2BanJailSettingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func str(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func TestFail2banSettingsSurviveAReload(t *testing.T) {
	s, h, _ := newF2bServer(t)
	before := jailSettings(t, s, "sshd")
	if before.Saved || str(before.Bantime) != "3600" || str(before.Maxretry) != "3" || str(before.Findtime) != "600" {
		t.Fatalf("before: %+v", before)
	}
	rec := callAs(t, s, "PUT", f2bSettingsPath, `{"jail":"sshd","bantime":"2h","maxretry":"4","findtime":"900","increment":true}`, true)
	if rec.Code != 200 {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	file := h.Files[f2b.SettingsFile]
	for _, want := range []string{"[sshd]", "enabled = true", "maxretry = 4", "findtime = 900", "bantime = 7200", "bantime.increment = true", "bantime.maxtime = 604800", "ignoreip = 127.0.0.1/8 ::1 10.99.0.0/24"} {
		if !strings.Contains(file, want) {
			t.Errorf("the file lacks %q:\n%s", want, file)
		}
	}
	// What a reboot does: fail2ban reads its files again.
	h.Reload()
	after := jailSettings(t, s, "sshd")
	if !after.Saved || str(after.Bantime) != "7200" || str(after.Maxretry) != "4" || str(after.Findtime) != "900" ||
		after.Increment == nil || !*after.Increment || str(after.Maxtime) != "604800" {
		t.Errorf("after a reload: %+v", after)
	}
	if len(after.BanSequence) != 5 || after.BanSequence[0] != 7200 || after.BanSequence[1] != 14400 {
		t.Errorf("ban sequence: %v", after.BanSequence)
	}
	// One value changed later: the others stay.
	if rec := callAs(t, s, "PUT", f2bSettingsPath, `{"jail":"sshd","maxretry":"5"}`, true); rec.Code != 200 {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	if got := jailSettings(t, s, "sshd"); str(got.Maxretry) != "5" || str(got.Bantime) != "7200" || !*got.Increment {
		t.Errorf("after a second change: %+v", got)
	}
}

func TestFail2banSettingsRefuseBadValuesAndJailNames(t *testing.T) {
	s, h, stub := newF2bServer(t)
	for name, body := range map[string]string{
		"not a time":        `{"jail":"sshd","bantime":"banana"}`,
		"too short":         `{"jail":"sshd","bantime":"5"}`,
		"injection":         `{"jail":"sshd","bantime":"3600\nenabled = false"}`,
		"no retries":        `{"jail":"sshd","maxretry":"0"}`,
		"too many retries":  `{"jail":"sshd","maxretry":"1000"}`,
		"max below first":   `{"jail":"sshd","bantime":"1d","increment":true,"maxtime":"1h"}`,
		"sshd switched off": `{"jail":"sshd","enabled":false}`,
		"other jail on":     `{"jail":"nginx","enabled":true}`,
	} {
		rec := callAs(t, s, "PUT", f2bSettingsPath, body, true)
		if rec.Code != 400 || errorCode(t, rec.Body.Bytes()) != "invalid_value" {
			t.Errorf("%s = %d %s", name, rec.Code, rec.Body)
		}
	}
	if _, wrote := h.Files[f2b.SettingsFile]; wrote {
		t.Errorf("a refused change wrote the file:\n%s", h.Files[f2b.SettingsFile])
	}
	// A jail name is part of a command line and of a file section.
	ran := len(stub.calls)
	for _, c := range []struct{ method, path, body string }{
		{"GET", f2bSettingsPath + "?jail=..%2Fx", ""},
		{"GET", "/api/v1/system/fail2ban/whitelist?jail=-x", ""},
		{"GET", "/api/v1/system/fail2ban/ban-history?jail=a%20b", ""},
		{"PUT", f2bSettingsPath, `{"jail":"sshd]\n[DEFAULT","bantime":"3600"}`},
		{"PUT", "/api/v1/system/fail2ban/whitelist", `{"jail":"DEFAULT","action":"add","ip":"192.0.2.1"}`},
		{"POST", "/api/v1/system/fail2ban/unban", `{"jail":"-x","ip":"192.0.2.1"}`},
		{"POST", "/api/v1/system/fail2ban/ban", `{"jail":"a;b","ip":"192.0.2.1"}`},
		{"POST", "/api/v1/system/fail2ban/jail/control", `{"jail":"--help","action":"stop"}`},
		{"POST", "/api/v1/system/fail2ban/reload?jail=--unban", ""},
	} {
		rec := callAs(t, s, c.method, c.path, c.body, true)
		if rec.Code != 400 || errorCode(t, rec.Body.Bytes()) != "invalid_jail" {
			t.Errorf("%s %s %s = %d %s", c.method, c.path, c.body, rec.Code, rec.Body)
		}
	}
	if len(stub.calls) != ran {
		t.Errorf("a bad jail name reached a command: %v", stub.calls[ran:])
	}
}

func TestFail2banRefusedByFail2banIsRolledBack(t *testing.T) {
	s, h, _ := newF2bServer(t)
	if rec := callAs(t, s, "PUT", f2bSettingsPath, `{"jail":"sshd","maxretry":"4"}`, true); rec.Code != 200 {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	good := h.Files[f2b.SettingsFile]
	// The fake's "fail2ban-client -t" refuses a file with a jail named broken.
	rec := callAs(t, s, "PUT", f2bSettingsPath, `{"jail":"broken","maxretry":"2","bantime":"3600","findtime":"600"}`, true)
	if rec.Code != 409 || errorCode(t, rec.Body.Bytes()) != "fail2ban_rejected" {
		t.Fatalf("refused change = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "exit status") {
		t.Errorf("the answer shows the tool's output: %s", rec.Body)
	}
	if h.Files[f2b.SettingsFile] != good {
		t.Errorf("the previous file is not back:\n%s", h.Files[f2b.SettingsFile])
	}
	if got := jailSettings(t, s, "sshd"); str(got.Maxretry) != "4" {
		t.Errorf("sshd runs with %s failures, want the previous 4", str(got.Maxretry))
	}
}

func TestFail2banRecidiveOnAndOff(t *testing.T) {
	s, h, _ := newF2bServer(t)
	off := jailSettings(t, s, "recidive")
	if off.Enabled == nil || *off.Enabled || off.Saved || str(off.Maxretry) != "3" || str(off.Findtime) != "86400" || str(off.Bantime) != "604800" {
		t.Fatalf("recidive before: %+v", off)
	}
	if rec := callAs(t, s, "PUT", f2bSettingsPath, `{"jail":"recidive","enabled":true}`, true); rec.Code != 200 {
		t.Fatalf("switch on = %d %s", rec.Code, rec.Body)
	}
	on := jailSettings(t, s, "recidive")
	if !*on.Enabled || !on.Saved || str(on.Maxretry) != "3" || str(on.Findtime) != "86400" || str(on.Bantime) != "604800" {
		t.Errorf("recidive on: %+v", on)
	}
	if file := h.Files[f2b.SettingsFile]; !strings.Contains(file, "backend = auto\nlogpath = /var/log/novusgate/fail2ban.log") {
		t.Errorf("recidive does not read fail2ban's log:\n%s", file)
	}
	if rec := callAs(t, s, "PUT", f2bSettingsPath, `{"jail":"recidive","enabled":false}`, true); rec.Code != 200 {
		t.Fatalf("switch off = %d %s", rec.Code, rec.Body)
	}
	if got := jailSettings(t, s, "recidive"); *got.Enabled || !got.Saved {
		t.Errorf("recidive off: %+v", got)
	}
	// Without a log file recidive would count nothing: say so, do not switch on.
	h.LogTarget = "SYSTEMD-JOURNAL"
	rec := callAs(t, s, "PUT", f2bSettingsPath, `{"jail":"recidive","enabled":true}`, true)
	if rec.Code != 409 || errorCode(t, rec.Body.Bytes()) != "recidive_no_log" {
		t.Errorf("without a log file = %d %s", rec.Code, rec.Body)
	}
}

func TestFail2banWhitelistIsSaved(t *testing.T) {
	s, h, _ := newF2bServer(t)
	path := "/api/v1/system/fail2ban/whitelist"
	if rec := callAs(t, s, "PUT", path, `{"jail":"sshd","action":"add","ip":"203.0.113.7"}`, true); rec.Code != 200 {
		t.Fatalf("add = %d %s", rec.Code, rec.Body)
	}
	if rec := callAs(t, s, "PUT", path, `{"jail":"sshd","action":"add","ip":"192.0.2.77/24"}`, true); rec.Code != 200 {
		t.Fatalf("add a network = %d %s", rec.Code, rec.Body)
	}
	h.Reload() // a reboot
	if file := h.Files[f2b.SettingsFile]; !strings.Contains(file, "ignoreip = 127.0.0.1/8 ::1 10.99.0.0/24 203.0.113.7 192.0.2.0/24\n") {
		t.Errorf("file:\n%s", file)
	}
	if live := strings.Join(h.Live.IgnoreIP, " "); live != "10.99.0.0/24 203.0.113.7 192.0.2.0/24" {
		t.Errorf("fail2ban runs with %q", live)
	}
	if rec := callAs(t, s, "PUT", path, `{"jail":"sshd","action":"remove","ip":"203.0.113.7"}`, true); rec.Code != 200 {
		t.Fatalf("remove = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(h.Files[f2b.SettingsFile], "203.0.113.7") {
		t.Errorf("a removed address is still in the file")
	}
	// An address another fail2ban file sets cannot be taken out here.
	rec := callAs(t, s, "PUT", path, `{"jail":"sshd","action":"remove","ip":"198.51.100.1"}`, true)
	if rec.Code != 409 || errorCode(t, rec.Body.Bytes()) != "whitelist_not_managed" {
		t.Errorf("remove an unmanaged address = %d %s", rec.Code, rec.Body)
	}
	if rec := callAs(t, s, "PUT", path, `{"jail":"sshd","action":"add","ip":"not-an-ip"}`, true); rec.Code != 400 {
		t.Errorf("add nonsense = %d %s", rec.Code, rec.Body)
	}
}

func TestFail2banChecksRoute(t *testing.T) {
	s, h, _ := newF2bServer(t)
	s.StartFail2ban()
	rec := callAs(t, s, "GET", "/api/v1/system/fail2ban/checks", "", true)
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"problems":[]}` {
		t.Fatalf("a server with the defaults = %d %s", rec.Code, rec.Body)
	}
	h.SSHPorts = []string{"2222"}
	rec = callAs(t, s, "GET", "/api/v1/system/fail2ban/checks", "", true)
	var out Fail2BanChecksResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Problems) != 1 || out.Problems[0].Code != "port_mismatch" || out.Problems[0].Level != "critical" ||
		out.Problems[0].Params["ssh_ports"] != "2222" || out.Problems[0].Params["jail_ports"] != "22" {
		t.Errorf("problems: %+v", out.Problems)
	}
	if rec := callAs(t, s, "GET", "/api/v1/system/fail2ban/checks", "", false); rec.Code != 401 {
		t.Errorf("without a login = %d", rec.Code)
	}
}

func TestStartFail2banWritesDefaultsOnce(t *testing.T) {
	s, h, _ := newF2bServer(t)
	s.StartFail2ban()
	file := h.Files[f2b.SettingsFile]
	for _, want := range []string{"ignoreip = 127.0.0.1/8 ::1 10.99.0.0/24", "[sshd]\nenabled = true\nbantime.increment = true\nbantime.maxtime = 604800", "[recidive]\nenabled = true"} {
		if !strings.Contains(file, want) {
			t.Errorf("the defaults lack %q:\n%s", want, file)
		}
	}
	// The admin's later settings are not replaced at the next start.
	if rec := callAs(t, s, "PUT", f2bSettingsPath, `{"jail":"recidive","enabled":false}`, true); rec.Code != 200 {
		t.Fatalf("PUT = %d %s", rec.Code, rec.Body)
	}
	changed := h.Files[f2b.SettingsFile]
	s.StartFail2ban()
	if h.Files[f2b.SettingsFile] != changed {
		t.Errorf("a restart replaced the admin's settings")
	}
}

// A ban by hand must not cut off the server, the admin VPN or the admin.
func TestFail2banBanRefusesToLockTheAdminOut(t *testing.T) {
	s, _, stub := newF2bServer(t)
	stub.out["fail2ban-client set sshd banip 203.0.113.50"] = "1"
	ran := len(stub.calls)
	for name, ip := range map[string]string{
		"own address":   "198.51.100.200", // callAs connects from it
		"admin network": "10.99.0.2",
		"loopback":      "127.0.0.1",
		"loopback v6":   "::1",
	} {
		for _, permanent := range []string{"false", "true"} {
			rec := callAs(t, s, "POST", "/api/v1/system/fail2ban/ban", `{"jail":"sshd","ip":"`+ip+`","permanent":`+permanent+`}`, true)
			if rec.Code != 409 || errorCode(t, rec.Body.Bytes()) != "ban_refused" {
				t.Errorf("%s (permanent=%s) = %d %s", name, permanent, rec.Code, rec.Body)
			}
		}
	}
	if len(stub.calls) != ran {
		t.Errorf("a refused ban ran a command: %v", stub.calls[ran:])
	}
	if rec := callAs(t, s, "POST", "/api/v1/system/fail2ban/ban", `{"jail":"sshd","ip":"203.0.113.50"}`, true); rec.Code != 200 {
		t.Errorf("an ordinary ban = %d %s", rec.Code, rec.Body)
	}
}
