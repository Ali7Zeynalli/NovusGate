package rest

import (
	"context"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/novusgate/novusgate/internal/shared/models"
)

// AuditLogResponse lists audit entries, newest first.
type AuditLogResponse struct {
	Entries []*models.AuditEntry `json:"entries"`
}

// SessionsResponse lists the login sessions that have not expired.
type SessionsResponse struct {
	Sessions []*models.SessionInfo `json:"sessions"`
}

const loginRoute = "/api/v1/auth/login"

// auditSkipped are routes the audit middleware leaves alone: node check-ins
// run every few minutes from every node, and the legacy VPN rule endpoints
// write their own audit entries (with the rule name).
func auditSkipped(route string) bool {
	return route == "/api/v1/nodes/{id}/checkin" || strings.HasPrefix(route, "/api/v1/firewall/vpn/")
}

// loginNote is what the login handler tells the audit middleware.
type loginNote struct {
	username  string // as it was given, at most 64 characters: it is caller input
	known     bool   // such a user exists
	codeAsked bool   // the password was right, the code comes with the next request
}

type loginNoteKey struct{}

// noteLogin returns the note of the request.
func noteLogin(r *http.Request) *loginNote {
	if n, ok := r.Context().Value(loginNoteKey{}).(*loginNote); ok {
		return n
	}
	return &loginNote{}
}

// log says in the server's log how the login went. A name no user has is
// left out: people type their password there, and the log may be sent on.
func (n *loginNote) log(status int, ip string) {
	name := n.username
	if !n.known {
		name = "unknown"
	}
	switch {
	case n.codeAsked: // neither: the login goes on
	case status < 300:
		slog.Info("login", "user", name, "ip", ip)
	default:
		slog.Warn("login failed", "user", name, "ip", ip, "status", status)
	}
}

// actor is who made the request.
func actor(r *http.Request) string {
	if user, _ := sessionFrom(r); user != nil {
		return user.Username
	}
	return "API key"
}

// audit records a change: for the panel's audit log, and as a line of the
// server's own log.
func (s *Server) audit(r *http.Request, action, what string, details map[string]any) {
	attrs := []any{"what", what, "user", actor(r), "ip", clientIP(r), "action", action}
	for _, k := range slices.Sorted(maps.Keys(details)) {
		if k != "action" { // of "vpn_rules_applied"; the line has one
			attrs = append(attrs, k, details[k])
		}
	}
	slog.Info("change", attrs...)
	s.writeAudit(r, action, details)
}

func (s *Server) writeAudit(r *http.Request, action string, details map[string]any) {
	if len(action) > 50 { // firewall_audit_log.action is VARCHAR(50)
		action = action[:50]
	}
	if err := s.store.CreateFirewallAuditLog(context.WithoutCancel(r.Context()), action, details, clientIP(r), sessionUserID(r)); err != nil {
		slog.Warn("audit entry not written", "action", action, "error", err)
	}
}

// auditMiddleware records every successful change made through the API
// (POST, PUT, PATCH, DELETE answered 2xx) and every login attempt, with the
// route template (no IDs in the action), status, user and address. The first
// request of a two-step login has an entry of its own ("code_asked"): when no
// login follows it, somebody has the password without the code.
func (s *Server) auditMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w}
		login := &loginNote{} // filled in by the login handler
		r = r.WithContext(context.WithValue(r.Context(), loginNoteKey{}, login))
		next.ServeHTTP(rec, r)
		route := r.URL.Path
		if cur := mux.CurrentRoute(r); cur != nil {
			if tpl, err := cur.GetPathTemplate(); err == nil {
				route = tpl
			}
		}
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		if auditSkipped(route) || (route != loginRoute && (status < 200 || status > 299)) {
			return
		}
		// A rate-limited login costs the caller nothing (no password check):
		// recording it would let anyone grow the table.
		if route == loginRoute && status == http.StatusTooManyRequests {
			return
		}
		action := r.Method + " " + route
		details := map[string]any{"status": status, "path": r.URL.Path}
		if route != loginRoute {
			s.audit(r, action, routeSummary(r.Method, route), details)
			return
		}
		if login.username != "" {
			details["username"] = login.username
		}
		if login.codeAsked { // the status alone reads as a failed login
			details["code_asked"] = true
		}
		login.log(status, clientIP(r))
		s.writeAudit(r, action, details)
	})
}

func (s *Server) registerAuditRoutes(api *mux.Router) {
	api.HandleFunc("/audit", s.handleAuditLog).Methods("GET")
	api.HandleFunc("/auth/sessions", s.handleListSessions).Methods("GET")
	api.HandleFunc("/auth/sessions/{id}", s.handleDeleteSession).Methods("DELETE")
}

func (s *Server) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 500 {
		limit = v
	}
	var before *time.Time
	if v := r.URL.Query().Get("before"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			errorResponse(w, http.StatusBadRequest, "before must be an RFC 3339 time")
			return
		}
		before = &t
	}
	// before_id (the last entry shown) keeps entries with the same time apart.
	beforeID := r.URL.Query().Get("before_id")
	if beforeID != "" {
		if _, err := uuid.Parse(beforeID); err != nil || before == nil {
			errorResponse(w, http.StatusBadRequest, "before_id must be an entry id, given with before")
			return
		}
	}
	entries, err := s.store.ListAuditLog(r.Context(), limit, before, beforeID)
	if err != nil {
		slog.Error("audit log not read", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to read the audit log")
		return
	}
	jsonResponse(w, http.StatusOK, AuditLogResponse{Entries: entries})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.store.ListSessions(r.Context(), time.Now())
	if err != nil {
		slog.Error("sessions not read", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to read the sessions")
		return
	}
	user, hash := sessionFrom(r)
	visible := sessions[:0]
	for _, si := range sessions {
		if !canSeeSession(user, si) {
			continue
		}
		si.Current = hash != "" && si.TokenHash == hash
		visible = append(visible, si)
	}
	jsonResponse(w, http.StatusOK, SessionsResponse{Sessions: visible})
}

// canSeeSession: an admin sees every session, other roles their own.
func canSeeSession(user *models.User, si *models.SessionInfo) bool {
	return user == nil || user.Role == "admin" || si.Username == user.Username
}

// handleDeleteSession ends a session (it may be the caller's own: that is a
// logout).
func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if _, err := uuid.Parse(id); err != nil {
		errorResponse(w, http.StatusNotFound, "session not found")
		return
	}
	// A non-admin may end only its own sessions; another user's is 404.
	if user, _ := sessionFrom(r); user != nil && user.Role != "admin" {
		sessions, err := s.store.ListSessions(r.Context(), time.Now())
		if err != nil {
			slog.Error("sessions not read", "error", err)
			errorResponse(w, http.StatusInternalServerError, "failed to end the session")
			return
		}
		own := false
		for _, si := range sessions {
			if si.ID == id && canSeeSession(user, si) {
				own = true
			}
		}
		if !own {
			errorResponse(w, http.StatusNotFound, "session not found")
			return
		}
	}
	ok, err := s.store.DeleteSessionByID(r.Context(), id)
	if err != nil {
		slog.Error("session not deleted", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to end the session")
		return
	}
	if !ok {
		errorResponse(w, http.StatusNotFound, "session not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
