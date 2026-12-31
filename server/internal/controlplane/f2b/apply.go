package f2b

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Runner runs a command on the host, feeding stdin; it returns stdout.
type Runner interface {
	Run(stdin string, name string, args ...string) (string, error)
}

var (
	// ErrNotInstalled: there is no fail2ban-client on the host.
	ErrNotInstalled = errors.New("fail2ban is not installed")
	// ErrRejected: fail2ban did not take the new file; the old one is back.
	ErrRejected = errors.New("fail2ban refused the settings; the previous ones are back")
)

func client(r Runner, args ...string) (string, error) {
	return r.Run("", "fail2ban-client", args...)
}

// Installed reports whether the host has fail2ban.
func Installed(r Runner) bool {
	_, err := client(r, "--version")
	return err == nil
}

// Running reports whether the fail2ban server answers.
func Running(r Runner) bool {
	_, err := client(r, "ping")
	return err == nil
}

// Load reads NovusGate's file; exists is false when there is none yet.
func Load(r Runner) (s Settings, exists bool) {
	text, err := r.Run("", "cat", SettingsFile)
	if err != nil {
		return Settings{IgnoreIP: []string{}, Jails: map[string]Jail{}}, false
	}
	return Parse(text), true
}

// Apply writes the settings, lets fail2ban test them and reload. When the
// test or the reload fails the previous file is put back (and loaded
// again), so a bad change never leaves the server without its jails.
// Current bans are kept by the reload.
func Apply(r Runner, s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if !Installed(r) {
		return ErrNotInstalled
	}
	old, readErr := r.Run("", "cat", SettingsFile)
	existed := readErr == nil
	restore := func() {
		if existed {
			r.Run(old, "tee", SettingsFile)
		} else {
			r.Run("", "rm", "-f", SettingsFile)
		}
	}
	if _, err := r.Run(Render(s), "tee", SettingsFile); err != nil {
		restore() // tee may have written part of it
		return fmt.Errorf("write %s: %w", SettingsFile, err)
	}
	if _, err := client(r, "-t"); err != nil {
		restore()
		return fmt.Errorf("%w (test: %v)", ErrRejected, err)
	}
	if !Running(r) {
		// Nothing to reload: the file is read when fail2ban starts.
		return nil
	}
	if _, err := client(r, "reload"); err != nil {
		restore()
		client(r, "reload")
		return fmt.Errorf("%w (reload: %v)", ErrRejected, err)
	}
	return nil
}

// lastLine returns the last line of a fail2ban-client answer that is not
// empty, without the tree marks ("`- ", "|- ").
func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return treeItem(lines[len(lines)-1])
}

func treeItem(line string) string {
	line = strings.TrimSpace(line)
	for _, mark := range []string{"`- ", "|- ", "`-", "|-"} {
		line = strings.TrimPrefix(line, mark)
	}
	return strings.TrimSpace(line)
}

// treeItems returns the items of a "header:\n|- a\n`- b" answer.
func treeItems(out string) []string {
	items := []string{}
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "|-") || strings.HasPrefix(t, "`-") {
			if item := treeItem(t); item != "" {
				items = append(items, item)
			}
		}
	}
	return items
}

// Live is what a running jail really uses, whichever file set it.
type Live struct {
	MaxRetry  int
	FindTime  int
	BanTime   int
	Increment bool
	MaxTime   int      // 0: none
	IgnoreIP  []string // as fail2ban lists them
	Actions   []string // the jail's ban actions; none: the jail bans nobody
	Ports     []string // of the jail's ban actions: "22", "ssh", or a range such as "0:65535"
	LogPaths  []string // files the jail reads
}

func liveNumber(r Runner, jail, key string) int {
	out, err := client(r, "get", jail, key)
	if err != nil {
		return 0
	}
	// "604800", "3600", and for bantime.maxtime "None" when not set.
	n, err := strconv.Atoi(strings.TrimSuffix(lastLine(out), "seconds"))
	if err != nil {
		return 0
	}
	return n
}

// ReadLive asks fail2ban for a jail's running values; ok is false when the
// jail does not run.
func ReadLive(r Runner, jail string) (Live, bool) {
	if !ValidJail(jail) {
		return Live{}, false
	}
	if _, err := client(r, "status", jail); err != nil {
		return Live{}, false
	}
	l := Live{
		MaxRetry: liveNumber(r, jail, "maxretry"),
		FindTime: liveNumber(r, jail, "findtime"),
		BanTime:  liveNumber(r, jail, "bantime"),
		MaxTime:  liveNumber(r, jail, "bantime.maxtime"),
		IgnoreIP: []string{},
		Actions:  []string{},
		Ports:    []string{},
		LogPaths: []string{},
	}
	if out, err := client(r, "get", jail, "bantime.increment"); err == nil {
		l.Increment = strings.EqualFold(lastLine(out), "true")
	}
	if out, err := client(r, "get", jail, "ignoreip"); err == nil {
		l.IgnoreIP = treeItems(out)
	}
	if out, err := client(r, "get", jail, "logpath"); err == nil {
		l.LogPaths = treeItems(out)
	}
	// Measured: a jail without actions answers "No actions for jail <name>".
	if out, err := client(r, "get", jail, "actions"); err == nil && !strings.Contains(strings.ToLower(out), "no actions") {
		lines := strings.Split(strings.TrimSpace(out), "\n")
		// The first line is a sentence, the rest are comma separated names.
		for _, line := range lines[1:] {
			for _, action := range strings.Split(line, ",") {
				action = strings.TrimSpace(action)
				if action == "" {
					continue
				}
				l.Actions = append(l.Actions, action)
				// Measured on 1.0.2: a multiport action answers "22" or
				// "22,2222", an allports action "0:65535".
				port, err := client(r, "get", jail, "action", action, "port")
				if err != nil {
					continue // an action that bans nothing by port (mail, dummy)
				}
				for _, p := range strings.Split(lastLine(port), ",") {
					if p = strings.TrimSpace(p); p != "" {
						l.Ports = append(l.Ports, p)
					}
				}
			}
		}
	}
	return l, true
}

// Jails lists the running jails.
func Jails(r Runner) []string {
	out, err := client(r, "status")
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(out, "\n") {
		if _, list, ok := strings.Cut(line, "Jail list:"); ok {
			names := []string{}
			for _, n := range strings.Split(list, ",") {
				if n = strings.TrimSpace(n); n != "" {
					names = append(names, n)
				}
			}
			return names
		}
	}
	return nil
}

// LogTarget returns the file fail2ban logs to, or "" when it logs elsewhere
// (the journal, syslog, the console).
func LogTarget(r Runner) string {
	out, err := client(r, "get", "logtarget")
	if err != nil {
		return ""
	}
	target := lastLine(out)
	if !strings.HasPrefix(target, "/") {
		return ""
	}
	return target
}

// Defaults are the settings a server gets when NovusGate has not written
// its file yet: the admin network is never banned, each further ban of an
// address is longer (up to a week), and an address banned three times in a
// day is banned for a week on every port. The first ban, the number of
// failures and the window stay as the server has them.
func Defaults(r Runner, adminCIDR string) Settings {
	yes, no := true, false
	s := Settings{IgnoreIP: []string{}, Jails: map[string]Jail{
		"sshd": {Enabled: &yes, Increment: &yes, MaxTime: 7 * 24 * 3600},
	}}
	if c, err := CanonicalIP(adminCIDR); err == nil {
		s.IgnoreIP = append(s.IgnoreIP, c)
	}
	// recidive reads fail2ban's own log: only when that is a file that exists.
	if target := LogTarget(r); target != "" {
		if _, err := r.Run("", "test", "-f", target); err == nil {
			s.Jails["recidive"] = Jail{Enabled: &yes, LogPath: target, MaxRetry: 3, FindTime: 24 * 3600, BanTime: 7 * 24 * 3600, Increment: &no}
		}
	}
	return s
}

// EnsureDefaults writes the file with Defaults when the host has fail2ban
// and no file of NovusGate yet. It returns whether it wrote one.
func EnsureDefaults(r Runner, adminCIDR string) (bool, error) {
	if !Installed(r) {
		return false, nil
	}
	if _, exists := Load(r); exists {
		return false, nil
	}
	if err := Apply(r, Defaults(r, adminCIDR)); err != nil {
		return false, err
	}
	return true, nil
}
