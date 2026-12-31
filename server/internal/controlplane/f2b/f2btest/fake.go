// Package f2btest has a fake server with fail2ban for tests: files, and a
// fail2ban whose running values come from the files when it reloads. It
// behaves as fail2ban 1.0.2 was measured to behave (f2b/real_test.go).
package f2btest

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/novusgate/novusgate/internal/controlplane/f2b"
)

// Host is the fake server. Base is what the other fail2ban files say;
// Override is a file read after NovusGate's (it wins).
type Host struct {
	Files      map[string]string
	Base       map[string]f2b.Jail
	Override   map[string]f2b.Jail
	BaseIgnore []string
	OverIgnore []string     // non-nil: a later file replaces the whitelist
	NoActions  bool         // the jails have lost their ban actions (a reload after a changed banaction)
	Live       f2b.Settings // what fail2ban runs now
	Banned     map[string][]string
	SSHPorts   []string
	JailPort   string
	LogTarget  string
	Installed  bool
	Running    bool
	FailReload bool
	Reloads    int
	Calls      []string
}

func on() *bool { v := true; return &v }

// NewHost is a server as the installer leaves it: an sshd jail with 3
// failures in 10 minutes and a ban of one hour, SSH on port 22.
func NewHost() *Host {
	h := &Host{
		Files:      map[string]string{"/var/log/novusgate/fail2ban.log": ""},
		Base:       map[string]f2b.Jail{"sshd": {Enabled: on(), MaxRetry: 3, FindTime: 600, BanTime: 3600}},
		Override:   map[string]f2b.Jail{},
		BaseIgnore: []string{},
		Banned:     map[string][]string{},
		SSHPorts:   []string{"22"},
		JailPort:   "22",
		LogTarget:  "/var/log/novusgate/fail2ban.log",
		Installed:  true,
		Running:    true,
	}
	h.Reload()
	return h
}

// names lists jails with sshd first, then by name.
func names(jails map[string]f2b.Jail) []string {
	out := make([]string, 0, len(jails))
	for n := range jails {
		out = append(out, n)
	}
	sort.Slice(out, func(i, k int) bool {
		if (out[i] == "sshd") != (out[k] == "sshd") {
			return out[i] == "sshd"
		}
		return out[i] < out[k]
	})
	return out
}

// Reload builds the running values: Base, then NovusGate's file, then
// Override. Bans stay, as with the real reload.
func (h *Host) Reload() {
	own := f2b.Parse(h.Files[f2b.SettingsFile])
	live := f2b.Settings{IgnoreIP: append([]string{}, h.BaseIgnore...), Jails: map[string]f2b.Jail{}}
	if _, ok := h.Files[f2b.SettingsFile]; ok {
		live.IgnoreIP = own.IgnoreIP
	}
	if h.OverIgnore != nil {
		live.IgnoreIP = h.OverIgnore
	}
	merge := func(layer map[string]f2b.Jail) {
		for name, j := range layer {
			cur := live.Jails[name]
			if j.Enabled != nil {
				cur.Enabled = j.Enabled
			}
			if j.MaxRetry != 0 {
				cur.MaxRetry = j.MaxRetry
			}
			if j.FindTime != 0 {
				cur.FindTime = j.FindTime
			}
			if j.BanTime != 0 {
				cur.BanTime = j.BanTime
			}
			if j.Increment != nil {
				cur.Increment = j.Increment
			}
			if j.MaxTime != 0 {
				cur.MaxTime = j.MaxTime
			}
			if j.LogPath != "" {
				cur.LogPath = j.LogPath
			}
			live.Jails[name] = cur
		}
	}
	merge(h.Base)
	merge(own.Jails)
	merge(h.Override)
	for name, j := range live.Jails {
		if j.Enabled == nil || !*j.Enabled {
			delete(live.Jails, name)
		}
	}
	h.Live = live
	h.Reloads++
}

// Run implements f2b.Runner (and hostadmin.Runner).
func (h *Host) Run(stdin string, name string, args ...string) (string, error) {
	h.Calls = append(h.Calls, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	fail := errors.New("exit status 1")
	switch name {
	case "cat":
		if text, ok := h.Files[args[0]]; ok {
			return text, nil
		}
		return "", fail
	case "tee":
		h.Files[args[0]] = stdin
		return stdin, nil
	case "rm":
		delete(h.Files, args[len(args)-1])
		return "", nil
	case "test":
		if _, ok := h.Files[args[1]]; ok {
			return "", nil
		}
		return "", fail
	case "sshd", "/usr/sbin/sshd":
		out := ""
		for _, p := range h.SSHPorts {
			out += "port " + p + "\n"
		}
		return out + "addressfamily any\n", nil
	case "fail2ban-client":
		return h.client(args)
	}
	return "", fmt.Errorf("f2btest: unexpected command %s %v", name, args)
}

func (h *Host) client(args []string) (string, error) {
	fail := errors.New("exit status 255")
	if !h.Installed {
		return "", errors.New("executable file not found")
	}
	switch args[0] {
	case "--version":
		return "Fail2Ban v1.0.2\n", nil
	case "-t":
		// The real one refuses a file it cannot parse and a jail whose log
		// file is missing; a wrong value only gets a warning.
		if strings.Contains(h.Files[f2b.SettingsFile], "[broken") {
			return "", fail
		}
		return "OK: configuration test is successful\n", nil
	}
	if !h.Running {
		return "", fail
	}
	switch args[0] {
	case "ping":
		return "Server replied: pong\n", nil
	case "reload":
		if h.FailReload {
			return "", fail
		}
		h.Reload()
		return "OK\n", nil
	case "status":
		if len(args) == 1 {
			list := names(h.Live.Jails)
			return fmt.Sprintf("Status\n|- Number of jail:\t%d\n`- Jail list:\t%s\n", len(list), strings.Join(list, ", ")), nil
		}
		if _, ok := h.Live.Jails[args[1]]; !ok {
			return "", fail
		}
		banned := h.Banned[args[1]]
		return fmt.Sprintf("Status for the jail: %s\n|- Filter\n|  |- Currently failed:\t0\n|  |- Total failed:\t0\n|  `- File list:\t/var/log/auth.log\n`- Actions\n   |- Currently banned:\t%d\n   |- Total banned:\t%d\n   `- Banned IP list:\t%s\n",
			args[1], len(banned), len(banned), strings.Join(banned, " ")), nil
	case "set":
		// set <jail> banip|unbanip <ip>
		if _, ok := h.Live.Jails[args[1]]; !ok || len(args) < 4 {
			return "", fail
		}
		switch args[2] {
		case "banip":
			h.Banned[args[1]] = append(h.Banned[args[1]], args[3])
			return "1\n", nil
		case "unbanip":
			kept := []string{}
			for _, ip := range h.Banned[args[1]] {
				if ip != args[3] {
					kept = append(kept, ip)
				}
			}
			h.Banned[args[1]] = kept
			return "1\n", nil
		}
		return "", fail
	case "start", "stop":
		return "Jail " + args[0] + "ped\n", nil
	case "get":
		return h.get(args[1:])
	}
	return "", fmt.Errorf("f2btest: unexpected fail2ban-client %v", args)
}

func (h *Host) get(args []string) (string, error) {
	fail := errors.New("exit status 255")
	if args[0] == "logtarget" {
		return "Current logging target is:\n`- " + h.LogTarget + "\n", nil
	}
	j, ok := h.Live.Jails[args[0]]
	if !ok {
		return "", fail
	}
	switch args[1] {
	case "maxretry":
		return strconv.Itoa(j.MaxRetry) + "\n", nil
	case "findtime":
		return strconv.Itoa(j.FindTime) + "\n", nil
	case "bantime":
		return strconv.Itoa(j.BanTime) + "\n", nil
	case "bantime.maxtime":
		if j.MaxTime == 0 {
			return "None\n", nil
		}
		return strconv.Itoa(j.MaxTime) + "\n", nil
	case "bantime.increment":
		if j.Increment != nil && *j.Increment {
			return "True\n", nil
		}
		return "None\n", nil
	case "ignoreip":
		out := "These IP addresses/networks are ignored:\n|- 127.0.0.0/8\n"
		for _, ip := range h.Live.IgnoreIP {
			out += "|- " + ip + "\n"
		}
		return out + "`- ::1\n", nil
	case "logpath":
		path := j.LogPath
		if args[0] == "sshd" {
			path = "/var/log/auth.log"
		}
		if path == "" {
			return "No file is currently monitored\n", nil
		}
		return "Current monitored log file(s):\n`- " + path + "\n", nil
	case "actions":
		if h.NoActions {
			return "No actions for jail " + args[0] + "\n", nil
		}
		if args[0] == "recidive" {
			return "The jail recidive has the following actions:\niptables-allports\n", nil
		}
		return "The jail " + args[0] + " has the following actions:\niptables-multiport\n", nil
	case "action":
		if args[0] == "recidive" {
			return "0:65535\n", nil // measured: an allports action reports every port
		}
		return h.JailPort + "\n", nil
	}
	return "", fmt.Errorf("f2btest: unexpected fail2ban-client get %v", args)
}
