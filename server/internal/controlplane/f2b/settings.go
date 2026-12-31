// Package f2b keeps fail2ban's settings on the VPN server. The panel used to
// change the running jail only (fail2ban-client set ...), so a reload or a
// reboot brought the old values back. Settings now live in one file that
// NovusGate owns, are tested before fail2ban reloads them, and the file is
// put back when fail2ban refuses them. Current bans stay: a reload keeps
// them (checked against fail2ban 1.0.2).
//
// fail2ban reads jail.d/*.local after jail.local, in name order, and a later
// file wins. setup-firewall.sh writes jail.d/novusgate.local (SSH ports, the
// ban action, the log recidive reads); this file sorts before it, and the
// two set different options.
package f2b

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// SettingsFile is the file NovusGate owns.
const SettingsFile = "/etc/fail2ban/jail.d/novusgate-settings.local"

// Limits of the values the panel may write.
const (
	MinSeconds   = 60
	MaxSeconds   = 365 * 24 * 3600
	MaxRetries   = 100
	MaxIgnoreIPs = 200
	Permanent    = -1 // a ban that never ends
)

// Jail is what NovusGate sets for one jail. A zero number means "not set
// here": the value of the other fail2ban files applies.
type Jail struct {
	Enabled   *bool  // sshd: always true; recidive: on or off; other jails: not set
	MaxRetry  int    // failures before a ban
	FindTime  int    // seconds in which they are counted
	BanTime   int    // seconds; Permanent for a ban that never ends
	Increment *bool  // each further ban of the same address is longer
	MaxTime   int    // seconds: the longest ban with Increment
	LogPath   string // recidive: fail2ban's own log file, which it reads
}

// Settings is the whole file.
type Settings struct {
	IgnoreIP []string        // addresses and networks never banned (loopback is always added)
	Jails    map[string]Jail // by jail name
}

// ErrInvalid marks a value the panel must not write.
var ErrInvalid = errors.New("invalid fail2ban setting")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

var (
	jailNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	durationRe = regexp.MustCompile(`^(\d+[smhdw])+$`)
	partRe     = regexp.MustCompile(`(\d+)([smhdw])`)
	// Section names of fail2ban itself: not jails.
	reservedSections = map[string]bool{"DEFAULT": true, "INCLUDES": true, "Definition": true, "Init": true}
)

// ValidJail reports whether name can be a jail name in a command or a file.
func ValidJail(name string) bool {
	return jailNameRe.MatchString(name) && !reservedSections[name]
}

// ParseSeconds reads a time as the panel and fail2ban write it: seconds
// ("3600"), units ("10m", "1h", "1d12h", "1w") or -1 for a permanent ban.
func ParseSeconds(text string) (int, error) {
	s := strings.ToLower(strings.TrimSpace(text))
	if s == "-1" {
		return Permanent, nil
	}
	if n, err := strconv.Atoi(s); err == nil && n >= 0 {
		return n, nil
	}
	if !durationRe.MatchString(s) {
		return 0, invalid("%q is not a time: use seconds or units such as 10m, 1h, 1d, 1w", text)
	}
	unit := map[string]int{"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
	total := 0
	for _, m := range partRe.FindAllStringSubmatch(s, -1) {
		n, err := strconv.Atoi(m[1])
		if err != nil || n > MaxSeconds {
			return 0, invalid("%q is too long", text)
		}
		total += n * unit[m[2]]
		if total > MaxSeconds {
			return 0, invalid("%q is longer than a year", text)
		}
	}
	return total, nil
}

func inRange(n int) bool { return n >= MinSeconds && n <= MaxSeconds }

// Validate checks every value against what fail2ban accepts and what makes
// sense. fail2ban-client -t does not: it takes "bantime = banana" with a
// warning and falls back to a default.
func (s Settings) Validate() error {
	if len(s.IgnoreIP) > MaxIgnoreIPs {
		return invalid("at most %d addresses can be on the whitelist", MaxIgnoreIPs)
	}
	for _, ip := range s.IgnoreIP {
		if _, err := CanonicalIP(ip); err != nil {
			return err
		}
	}
	for name, j := range s.Jails {
		if !ValidJail(name) {
			return invalid("%q is not a jail name", name)
		}
		if j.MaxRetry != 0 && (j.MaxRetry < 1 || j.MaxRetry > MaxRetries) {
			return invalid("%s: failed attempts must be 1 to %d", name, MaxRetries)
		}
		if j.FindTime != 0 && !inRange(j.FindTime) {
			return invalid("%s: the counting window must be one minute to one year", name)
		}
		if j.BanTime != 0 && j.BanTime != Permanent && !inRange(j.BanTime) {
			return invalid("%s: the ban must be one minute to one year, or -1 for permanent", name)
		}
		if j.MaxTime != 0 {
			if !inRange(j.MaxTime) {
				return invalid("%s: the longest ban must be one minute to one year", name)
			}
			if j.BanTime > 0 && j.MaxTime < j.BanTime {
				return invalid("%s: the longest ban cannot be shorter than the first ban", name)
			}
		}
		if j.Enabled != nil && name != "sshd" && name != "recidive" {
			return invalid("%s: only sshd and recidive are switched on or off here", name)
		}
		if j.LogPath != "" && (!strings.HasPrefix(j.LogPath, "/") || strings.ContainsAny(j.LogPath, "\n\r\t ;#%")) {
			return invalid("%s: %q is not a log file path", name, j.LogPath)
		}
	}
	return nil
}

// CanonicalIP returns an address or a network as it is written to the file.
func CanonicalIP(text string) (string, error) {
	t := strings.TrimSpace(text)
	if p, err := netip.ParsePrefix(t); err == nil {
		return p.Masked().String(), nil
	}
	if a, err := netip.ParseAddr(t); err == nil {
		return a.Unmap().String(), nil
	}
	return "", invalid("%q is not an address or a network", text)
}

// alwaysIgnored is never banned, whatever the list says.
var alwaysIgnored = []string{"127.0.0.1/8", "::1"}

// normalIgnoreIP returns the list without doubles and without loopback, in
// the order given.
func normalIgnoreIP(list []string) []string {
	seen := map[string]bool{"127.0.0.0/8": true, "127.0.0.1": true, "::1": true, "::1/128": true}
	out := []string{}
	for _, ip := range list {
		c, err := CanonicalIP(ip)
		if err != nil || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// jailOrder puts sshd first, recidive second, then the rest by name.
func jailOrder(jails map[string]Jail) []string {
	names := make([]string, 0, len(jails))
	for n := range jails {
		names = append(names, n)
	}
	rank := func(n string) int {
		switch n {
		case "sshd":
			return 0
		case "recidive":
			return 1
		}
		return 2
	}
	sort.Slice(names, func(i, k int) bool {
		if rank(names[i]) != rank(names[k]) {
			return rank(names[i]) < rank(names[k])
		}
		return names[i] < names[k]
	})
	return names
}

// Render returns the file for the settings.
func Render(s Settings) string {
	var b strings.Builder
	b.WriteString("# Managed by NovusGate (panel > Fail2Ban). Changes made by hand are\n")
	b.WriteString("# replaced by the next change in the panel.\n\n")
	b.WriteString("[DEFAULT]\n")
	b.WriteString("ignoreip = " + strings.Join(append(append([]string{}, alwaysIgnored...), normalIgnoreIP(s.IgnoreIP)...), " ") + "\n")
	for _, name := range jailOrder(s.Jails) {
		j := s.Jails[name]
		b.WriteString("\n[" + name + "]\n")
		if j.Enabled != nil {
			b.WriteString("enabled = " + boolText(*j.Enabled) + "\n")
		}
		if j.LogPath != "" {
			// recidive counts the "Ban" lines of fail2ban's own log. Without
			// these two lines Debian and Ubuntu make it read the journal,
			// where fail2ban never writes them.
			b.WriteString("backend = auto\n")
			b.WriteString("logpath = " + j.LogPath + "\n")
		}
		if j.MaxRetry != 0 {
			b.WriteString("maxretry = " + strconv.Itoa(j.MaxRetry) + "\n")
		}
		if j.FindTime != 0 {
			b.WriteString("findtime = " + strconv.Itoa(j.FindTime) + "\n")
		}
		if j.BanTime != 0 {
			b.WriteString("bantime = " + strconv.Itoa(j.BanTime) + "\n")
		}
		if j.Increment != nil {
			b.WriteString("bantime.increment = " + boolText(*j.Increment) + "\n")
			if *j.Increment && j.MaxTime != 0 {
				b.WriteString("bantime.maxtime = " + strconv.Itoa(j.MaxTime) + "\n")
			}
		}
	}
	return b.String()
}

// Parse reads the file back. Lines it does not know are skipped: the file
// is NovusGate's own.
func Parse(text string) Settings {
	s := Settings{IgnoreIP: []string{}, Jails: map[string]Jail{}}
	section := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			if ValidJail(section) {
				if _, ok := s.Jails[section]; !ok {
					s.Jails[section] = Jail{}
				}
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if section == "DEFAULT" {
			if key == "ignoreip" {
				s.IgnoreIP = normalIgnoreIP(strings.Fields(value))
			}
			continue
		}
		j, ok := s.Jails[section]
		if !ok {
			continue
		}
		number := func() int {
			n, err := strconv.Atoi(value)
			if err != nil {
				return 0
			}
			return n
		}
		flag := func() *bool {
			v := value == "true"
			return &v
		}
		switch key {
		case "enabled":
			j.Enabled = flag()
		case "logpath":
			j.LogPath = value
		case "maxretry":
			j.MaxRetry = number()
		case "findtime":
			j.FindTime = number()
		case "bantime":
			j.BanTime = number()
		case "bantime.increment":
			j.Increment = flag()
		case "bantime.maxtime":
			j.MaxTime = number()
		}
		s.Jails[section] = j
	}
	return s
}

// BanSequence returns the length of the first n bans of one address in
// seconds, as fail2ban counts them with bantime.increment and its default
// formula: bantime * 2^(bans before), at most maxtime. A permanent ban has
// no sequence.
func BanSequence(j Jail, n int) []int {
	if j.BanTime <= 0 {
		return nil
	}
	out := make([]int, 0, n)
	for i := 0; i < n; i++ {
		length := j.BanTime
		if j.Increment != nil && *j.Increment {
			for k := 0; k < i && length < MaxSeconds; k++ {
				length *= 2
			}
			if j.MaxTime > 0 && length > j.MaxTime {
				length = j.MaxTime
			}
		}
		out = append(out, length)
	}
	return out
}
