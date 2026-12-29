package wireguard

import (
	"regexp"
	"strings"
)

var (
	// What systemctl says about every failure; the journal says why.
	systemctlHint = regexp.MustCompile(`(?s)Job for \S+ failed because .*? for details\.`)
	// What the journal says about every failure of wg-quick@.
	journalFrame = regexp.MustCompile(`^(?:Failed to start |\S+: Main process exited, code=exited|\S+: Failed with result 'exit-code')`)
)

// cause leaves of a failed start what tells why: the command wg-quick
// stopped at and what it said, of the last try only. The panel and the
// notifications have room for little more. Without a cause in the journal
// it returns everything.
func cause(said, journal string) string {
	var kept []string
	step := "" // the command wg-quick ran last
	keepStep := func() {
		if step != "" {
			kept, step = append(kept, step), ""
		}
	}
	for _, line := range strings.Split(journal, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || journalFrame.MatchString(line):
		case strings.HasPrefix(line, "Starting "):
			kept, step = nil, ""
		case strings.HasPrefix(line, "[#] ip link delete dev "): // wg-quick gives up
			keepStep()
		case strings.HasPrefix(line, "[#] "):
			step = line
		default:
			keepStep()
			kept = append(kept, line)
		}
	}
	keepStep()
	if len(kept) == 0 {
		return said + "\n" + journal
	}
	said = strings.TrimSpace(systemctlHint.ReplaceAllString(said, ""))
	return strings.TrimSpace(said + "\n" + strings.Join(kept, "\n"))
}
