package rest

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strconv"

	"github.com/novusgate/novusgate/internal/controlplane/f2b"
)

// fail2ban settings that last (internal/controlplane/f2b): the panel's
// changes go to a file NovusGate owns, fail2ban tests and reloads it, and
// the previous file comes back when it is refused. Before, they changed the
// running jail only and were gone after a reload or a reboot.

// adminNetwork is the admin VPN network (ADMIN_CIDR): never banned.
func adminNetwork() string { return os.Getenv("ADMIN_CIDR") }

// validJailName answers 400 for a jail name that must not reach a command.
func validJailName(w http.ResponseWriter, jail string) bool {
	if f2b.ValidJail(jail) {
		return true
	}
	errorWithCode(w, http.StatusBadRequest, "invalid_jail", "not a jail name")
	return false
}

// StartFail2ban gives a server its protection defaults once (when NovusGate
// has not written its fail2ban file yet) and logs what keeps fail2ban from
// protecting the server.
func (s *Server) StartFail2ban() {
	r := s.hostRunner()
	wrote, err := f2b.EnsureDefaults(r, adminNetwork())
	switch {
	case err != nil:
		slog.Warn(fmt.Sprintf("[Fail2ban] default settings not written: %v", err))
	case wrote:
		slog.Info("[Fail2ban] default settings written to " + f2b.SettingsFile)
	}
	for _, p := range f2b.Check(r, adminNetwork()) {
		slog.Warn(fmt.Sprintf("[Fail2ban] %s (%s) %v", p.Code, p.Level, p.Params))
	}
}

// f2bApplyError answers for a failed f2b.Apply. fail2ban's own output goes
// to the log only.
func f2bApplyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, f2b.ErrInvalid):
		errorWithCode(w, http.StatusBadRequest, "invalid_value", err.Error())
	case errors.Is(err, f2b.ErrNotInstalled):
		errorWithCode(w, http.StatusConflict, "fail2ban_not_installed", "fail2ban is not installed on the server")
	case errors.Is(err, f2b.ErrRejected):
		slog.Warn(fmt.Sprintf("[Fail2ban] settings refused: %v", err))
		errorWithCode(w, http.StatusConflict, "fail2ban_rejected", "fail2ban refused the settings; the previous ones are back")
	default:
		slog.Error(fmt.Sprintf("[Fail2ban] settings not saved: %v", err))
		errorWithCode(w, http.StatusInternalServerError, "fail2ban_failed", "the settings could not be saved")
	}
}

// loadF2bSettings reads NovusGate's file, or the defaults when there is none.
func (s *Server) loadF2bSettings() f2b.Settings {
	r := s.hostRunner()
	if saved, exists := f2b.Load(r); exists {
		return saved
	}
	return f2b.Defaults(r, adminNetwork())
}

// Proposed values for recidive while it is off and was never saved.
var recidiveProposal = f2b.Jail{MaxRetry: 3, FindTime: 24 * 3600, BanTime: 7 * 24 * 3600}

const defaultMaxTime = 7 * 24 * 3600

// Fail2Ban Get Jail Settings: what the jail runs with, and whether
// NovusGate's file keeps it.
func (s *Server) handleFail2BanGetJailSettings(w http.ResponseWriter, r *http.Request) {
	jail := r.URL.Query().Get("jail")
	if jail == "" {
		jail = "sshd"
	}
	if !validJailName(w, jail) {
		return
	}
	run := s.hostRunner()
	saved, _ := f2b.Load(run)
	own, isSaved := saved.Jails[jail]
	live, running := f2b.ReadLive(run, jail)

	resp := Fail2BanJailSettingsResponse{Jail: jail, Saved: isSaved}
	text := func(n int) *string {
		v := strconv.Itoa(n)
		return &v
	}
	shown := own
	if running {
		// The running values, whichever file set them.
		shown = f2b.Jail{MaxRetry: live.MaxRetry, FindTime: live.FindTime, BanTime: live.BanTime, MaxTime: live.MaxTime, Increment: &live.Increment}
		ignore := ""
		for i, ip := range live.IgnoreIP {
			if i > 0 {
				ignore += " "
			}
			ignore += ip
		}
		resp.IgnoreIP = &ignore
	} else if !isSaved && jail == "recidive" {
		shown = recidiveProposal
	}
	if running || isSaved || jail == "recidive" {
		resp.Bantime, resp.Maxretry, resp.Findtime = text(shown.BanTime), text(shown.MaxRetry), text(shown.FindTime)
		increment := shown.Increment != nil && *shown.Increment
		resp.Increment = &increment
		if shown.MaxTime != 0 {
			resp.Maxtime = text(shown.MaxTime)
		}
		resp.BanSequence = f2b.BanSequence(shown, 5)
	}
	if jail == "sshd" || jail == "recidive" {
		resp.Enabled = &running
	}
	jsonResponse(w, http.StatusOK, resp)
}

// Fail2Ban Update Jail Settings: saved, tested by fail2ban, reloaded.
func (s *Server) handleFail2BanUpdateJailSettings(w http.ResponseWriter, r *http.Request) {
	var req Fail2BanJailSettingsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errorWithCode(w, http.StatusBadRequest, "invalid_request_body", "invalid request body")
		return
	}
	if req.Jail == "" {
		req.Jail = "sshd"
	}
	if !validJailName(w, req.Jail) {
		return
	}
	run := s.hostRunner()
	if !f2b.Installed(run) {
		f2bApplyError(w, f2b.ErrNotInstalled)
		return
	}
	settings := s.loadF2bSettings()
	j := settings.Jails[req.Jail]
	// The file holds the whole picture of a jail it manages: what is not
	// sent and not saved yet is taken from what runs now.
	if live, running := f2b.ReadLive(run, req.Jail); running {
		if j.MaxRetry == 0 {
			j.MaxRetry = live.MaxRetry
		}
		if j.FindTime == 0 {
			j.FindTime = live.FindTime
		}
		if j.BanTime == 0 {
			j.BanTime = live.BanTime
		}
		if j.Increment == nil {
			v := live.Increment
			j.Increment = &v
		}
		if j.MaxTime == 0 {
			j.MaxTime = live.MaxTime
		}
	}

	updated := []string{}
	number := func(field, value string, into *int) bool {
		if value == "" {
			return true
		}
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 {
			errorWithCode(w, http.StatusBadRequest, "invalid_value", field+" must be a whole number")
			return false
		}
		*into = n
		updated = append(updated, field)
		return true
	}
	duration := func(field, value string, into *int) bool {
		if value == "" {
			return true
		}
		n, err := f2b.ParseSeconds(value)
		if err != nil {
			errorWithCode(w, http.StatusBadRequest, "invalid_value", field+": "+err.Error())
			return false
		}
		*into = n
		updated = append(updated, field)
		return true
	}
	if !duration("bantime", req.Bantime, &j.BanTime) || !number("maxretry", req.Maxretry, &j.MaxRetry) ||
		!duration("findtime", req.Findtime, &j.FindTime) || !duration("maxtime", req.Maxtime, &j.MaxTime) {
		return
	}
	if req.Increment != nil {
		j.Increment = req.Increment
		updated = append(updated, "increment")
	}

	yes := true
	switch req.Jail {
	case "sshd":
		j.Enabled = &yes // the server is never left without its SSH jail
		if req.Enabled != nil && !*req.Enabled {
			errorWithCode(w, http.StatusBadRequest, "invalid_value", "the sshd jail cannot be switched off here")
			return
		}
	case "recidive":
		if req.Enabled != nil {
			j.Enabled = req.Enabled
			updated = append(updated, "enabled")
		}
		if j.Enabled != nil && *j.Enabled {
			// recidive counts the bans in fail2ban's own log file.
			target := f2b.LogTarget(run)
			if _, err := run.Run("", "test", "-f", target); target == "" || err != nil {
				errorWithCode(w, http.StatusConflict, "recidive_no_log", "fail2ban writes no log file here, so repeat offenders cannot be counted")
				return
			}
			j.LogPath = target
			if j.MaxRetry == 0 {
				j.MaxRetry = recidiveProposal.MaxRetry
			}
			if j.FindTime == 0 {
				j.FindTime = recidiveProposal.FindTime
			}
			if j.BanTime == 0 {
				j.BanTime = recidiveProposal.BanTime
			}
		}
	default:
		if req.Enabled != nil {
			errorWithCode(w, http.StatusBadRequest, "invalid_value", "only recidive is switched on or off here")
			return
		}
	}
	// The longest ban only means something while bans grow.
	if j.Increment == nil || !*j.Increment || j.BanTime == f2b.Permanent {
		j.MaxTime = 0
	} else if j.MaxTime == 0 {
		j.MaxTime = defaultMaxTime
		if j.BanTime > j.MaxTime {
			j.MaxTime = j.BanTime
		}
	}
	settings.Jails[req.Jail] = j
	if err := f2b.Apply(run, settings); err != nil {
		f2bApplyError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, Fail2BanUpdateSettingsResponse{Status: "success", Updated: updated})
}

// Fail2Ban Update Whitelist: the addresses never banned, in every jail.
func (s *Server) handleFail2BanUpdateWhitelist(w http.ResponseWriter, r *http.Request) {
	var req Fail2BanWhitelistRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errorWithCode(w, http.StatusBadRequest, "invalid_request_body", "invalid request body")
		return
	}
	if req.Jail == "" {
		req.Jail = "sshd"
	}
	if !validJailName(w, req.Jail) {
		return
	}
	if req.Action == "" || req.IP == "" {
		errorResponse(w, http.StatusBadRequest, "action and ip are required")
		return
	}
	ip, err := f2b.CanonicalIP(req.IP)
	if err != nil {
		errorResponse(w, http.StatusBadRequest, "invalid IP address or CIDR")
		return
	}
	settings := s.loadF2bSettings()
	at := -1
	for i, have := range settings.IgnoreIP {
		if have == ip {
			at = i
		}
	}
	switch req.Action {
	case "add":
		if at < 0 {
			settings.IgnoreIP = append(settings.IgnoreIP, ip)
		}
	case "remove":
		if at < 0 {
			// It comes from another fail2ban file: NovusGate's file cannot take it out.
			errorWithCode(w, http.StatusConflict, "whitelist_not_managed", "this address is set in another fail2ban file on the server")
			return
		}
		settings.IgnoreIP = append(settings.IgnoreIP[:at], settings.IgnoreIP[at+1:]...)
	default:
		errorResponse(w, http.StatusBadRequest, "action must be 'add' or 'remove'")
		return
	}
	if err := f2b.Apply(s.hostRunner(), settings); err != nil {
		f2bApplyError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, StatusMessageResponse{Status: "success",
		Message: fmt.Sprintf("IP %s %sed in the whitelist", ip, req.Action)})
}

// Fail2Ban Checks: what keeps fail2ban from protecting the server.
func (s *Server) handleFail2BanChecks(w http.ResponseWriter, r *http.Request) {
	resp := Fail2BanChecksResponse{Problems: []Fail2BanProblem{}}
	for _, p := range f2b.Check(s.hostRunner(), adminNetwork()) {
		resp.Problems = append(resp.Problems, Fail2BanProblem{Code: p.Code, Level: p.Level, Params: p.Params})
	}
	jsonResponse(w, http.StatusOK, resp)
}

// banRefused says why an address must not be banned by hand: the ban would
// cut off the server itself, the admin VPN or the admin who asks. "" when
// the ban is fine.
func (s *Server) banRefused(r *http.Request, ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() {
		return "this is the server's own address"
	}
	if admin, err := netip.ParsePrefix(adminNetwork()); err == nil && admin.Contains(addr) {
		return "this address is in the admin VPN network: the ban would lock the panel's admins out"
	}
	for _, own := range s.protectAddrs(r) {
		if own == addr {
			return "this is the address you are connected from"
		}
	}
	return ""
}
