package f2b

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/novusgate/novusgate/internal/netctl/nft"
)

// Problem is something that keeps fail2ban from protecting the server as
// the panel shows. Code names it for the panel's own wording; Params are
// the values that wording needs.
type Problem struct {
	Code   string            `json:"code"`
	Level  string            `json:"level"` // critical | warning
	Params map[string]string `json:"params,omitempty"`
}

const (
	LevelCritical = "critical"
	LevelWarning  = "warning"
)

// Covered reports whether addr (an address or a network) lies inside one of
// the entries of list.
func Covered(addr string, list []string) bool {
	want, err := netip.ParsePrefix(addr)
	if err != nil {
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return false
		}
		want = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
	}
	for _, item := range list {
		have, err := netip.ParsePrefix(item)
		if err != nil {
			a, err := netip.ParseAddr(item)
			if err != nil {
				continue
			}
			have = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		if have.Bits() <= want.Bits() && have.Contains(want.Addr()) {
			return true
		}
	}
	return false
}

// SSHPorts returns the ports sshd listens on (sshd -T), sorted. Before the
// first SSH login after a boot of Ubuntu 24.04 sshd cannot answer; systemd's
// socket has the ports then.
func SSHPorts(r Runner) []string {
	out, err := r.Run("", "sshd", "-T")
	if err != nil {
		out, err = r.Run("", "/usr/sbin/sshd", "-T")
	}
	ports := []string{}
	if err == nil {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && strings.EqualFold(f[0], "port") {
				if n, err := strconv.Atoi(f[1]); err == nil && n >= 1 && n <= 65535 {
					ports = append(ports, f[1])
				}
			}
		}
	} else if out, err = r.Run("", "systemctl", nft.SSHSocketArgs...); err == nil {
		for _, p := range nft.ParseSSHSocketPorts(out) {
			ports = append(ports, strconv.Itoa(int(p)))
		}
	}
	sort.Strings(ports)
	return ports
}

// portCovered reports whether a jail that bans on ports bans this port.
func portCovered(port string, ports []string) bool {
	n, _ := strconv.Atoi(port)
	for _, p := range ports {
		switch {
		case p == port:
			return true
		case p == "ssh" && port == "22":
			return true
		}
		// A range: "0:65535" or "1000:2000".
		if lo, hi, ok := strings.Cut(p, ":"); ok {
			a, errA := strconv.Atoi(lo)
			b, errB := strconv.Atoi(hi)
			if errA == nil && errB == nil && n >= a && n <= b {
				return true
			}
		}
	}
	return false
}

// timeToBans is the shortest time in which one address can be banned n
// times by a jail: every ban but the last must run out first.
func timeToBans(j Jail, n int) int {
	total := 0
	for _, length := range BanSequence(j, n-1) {
		total += length
	}
	return total
}

func seconds(n int) string { return strconv.Itoa(n) }

// Check compares what fail2ban runs with what the server needs and what
// NovusGate's file says. adminCIDR is the admin VPN network.
func Check(r Runner, adminCIDR string) []Problem {
	problems := []Problem{}
	add := func(level, code string, params map[string]string) {
		problems = append(problems, Problem{Code: code, Level: level, Params: params})
	}
	if !Installed(r) {
		add(LevelCritical, "not_installed", nil)
		return problems
	}
	if !Running(r) {
		add(LevelCritical, "not_running", nil)
		return problems
	}
	saved, exists := Load(r)
	running := map[string]bool{}
	for _, j := range Jails(r) {
		running[j] = true
	}

	// A jail that runs without a ban action counts failures and bans nobody.
	// A plain reload after the ban action changed leaves it so (measured on
	// fail2ban 1.0.2; "fail2ban-client reload --restart <jail>" repairs it).
	for _, name := range Jails(r) {
		if live, ok := ReadLive(r, name); ok && len(live.Actions) == 0 {
			add(LevelCritical, "no_action", map[string]string{"jail": name})
		}
	}

	sshd, sshdRuns := ReadLive(r, "sshd")
	if !sshdRuns {
		add(LevelCritical, "sshd_off", nil)
	} else {
		// A jail that bans on port 22 while SSH listens on 2222 bans nothing.
		// (A jail without an action is reported above.)
		missing := []string{}
		for _, p := range SSHPorts(r) {
			if len(sshd.Actions) > 0 && !portCovered(p, sshd.Ports) {
				missing = append(missing, p)
			}
		}
		if len(missing) > 0 {
			add(LevelCritical, "port_mismatch", map[string]string{
				"ssh_ports": strings.Join(missing, ", "), "jail_ports": strings.Join(sshd.Ports, ", ")})
		}
		// The whitelist fail2ban really uses: another file can replace it.
		lost := []string{}
		for _, ip := range saved.IgnoreIP {
			if !Covered(ip, sshd.IgnoreIP) {
				lost = append(lost, ip)
			}
		}
		if len(lost) > 0 {
			add(LevelCritical, "whitelist_off", map[string]string{"addresses": strings.Join(lost, ", ")})
		}
		if adminCIDR != "" && !Covered(adminCIDR, sshd.IgnoreIP) {
			add(LevelWarning, "admin_not_whitelisted", map[string]string{"network": adminCIDR})
		}
	}

	// Values that differ from NovusGate's file: another file wins, or
	// fail2ban was not reloaded.
	for _, name := range jailOrder(saved.Jails) {
		want := saved.Jails[name]
		live, ok := ReadLive(r, name)
		if !ok {
			continue
		}
		differ := []string{}
		if want.MaxRetry != 0 && want.MaxRetry != live.MaxRetry {
			differ = append(differ, "maxretry")
		}
		if want.FindTime != 0 && want.FindTime != live.FindTime {
			differ = append(differ, "findtime")
		}
		if want.BanTime != 0 && want.BanTime != live.BanTime {
			differ = append(differ, "bantime")
		}
		if want.Increment != nil && *want.Increment != live.Increment {
			differ = append(differ, "increment")
		}
		if len(differ) > 0 {
			add(LevelWarning, "overridden", map[string]string{"jail": name, "settings": strings.Join(differ, ", ")})
		}
	}

	// recidive: on in the file, and able to do its work.
	rec, wanted := saved.Jails["recidive"]
	recOn := wanted && rec.Enabled != nil && *rec.Enabled
	if exists && recOn && !running["recidive"] {
		add(LevelWarning, "recidive_off", nil)
	}
	if running["recidive"] {
		live, _ := ReadLive(r, "recidive")
		target := LogTarget(r)
		reads := false
		for _, p := range live.LogPaths {
			if target != "" && p == target {
				reads = true
			}
		}
		if !reads {
			add(LevelCritical, "recidive_blind", map[string]string{"log": target})
		}
		if sshdRuns && live.MaxRetry > 0 && live.FindTime > 0 {
			yes := sshd.Increment
			need := timeToBans(Jail{BanTime: sshd.BanTime, Increment: &yes, MaxTime: sshd.MaxTime}, live.MaxRetry)
			if sshd.BanTime == Permanent || need >= live.FindTime {
				add(LevelCritical, "recidive_never", map[string]string{
					"bans": strconv.Itoa(live.MaxRetry), "needed": seconds(need), "window": seconds(live.FindTime)})
			}
		}
	}
	return problems
}
