package rest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	"github.com/novusgate/novusgate/internal/controlplane/store"
	"github.com/novusgate/novusgate/internal/shared/models"
	"github.com/novusgate/novusgate/internal/shared/totp"
	"github.com/skip2/go-qrcode"
)

// Two-step login for panel users (2026-12-23): after the password, a code
// from an authenticator app (TOTP, RFC 6238) or one of ten recovery codes.
// A user turns it on for the own account; an admin can turn it off for
// someone who lost the phone, and can require it of everyone.

const (
	twoFactorIssuer   = "NovusGate"
	recoveryCodeCount = 10
	// Letters and digits that are not mistaken for each other (no 0/O, 1/l/I).
	recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
)

// twoFactorLimit counts wrong codes per user (replaced in tests): someone
// who knows the password must not guess the six digits.
var twoFactorLimit = newLoginLimiter(5, 15*time.Minute)

// TwoFactorSetupRequest starts the setup; the password shows it is the
// account's owner, not someone at an unlocked screen.
type TwoFactorSetupRequest struct {
	Password string `json:"password"`
}

// TwoFactorSetupResponse is what the authenticator app needs: the QR code
// (a PNG, base64) or, typed by hand, the secret.
type TwoFactorSetupResponse struct {
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauth_url"`
	QRPNG      string `json:"qr_png"`
}

// TwoFactorEnableRequest confirms the setup with a code from the app.
type TwoFactorEnableRequest struct {
	Code string `json:"code"`
}

// TwoFactorEnableResponse carries the recovery codes; they are shown once.
type TwoFactorEnableResponse struct {
	RecoveryCodes []string `json:"recovery_codes"`
}

// TwoFactorDisableRequest turns the second step off: the password and a
// code (or a recovery code).
type TwoFactorDisableRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

// SecuritySettings: whether every user must set up two-step login.
type SecuritySettings struct {
	RequireTwoFactor bool `json:"require_two_factor"`
}

func (s *Server) registerTwoFactorRoutes(api *mux.Router) {
	api.HandleFunc("/auth/2fa/setup", s.handleTwoFactorSetup).Methods("POST")
	api.HandleFunc("/auth/2fa/enable", s.handleTwoFactorEnable).Methods("POST")
	api.HandleFunc("/auth/2fa/disable", s.handleTwoFactorDisable).Methods("POST")
	api.HandleFunc("/users/{id}/2fa", s.handleResetUserTwoFactor).Methods("DELETE")
	api.HandleFunc("/settings/security", s.handleSetSecuritySettings).Methods("PUT")
}

// twoFactorSetupRoutes stay open to a user who must set up the second step
// before anything else (requireTwoFactorMiddleware).
var twoFactorSetupRoutes = map[string]bool{
	"GET /api/v1/auth/me":               true,
	"POST /api/v1/auth/logout":          true,
	"PUT /api/v1/auth/password":         true,
	"POST /api/v1/auth/2fa/setup":       true,
	"POST /api/v1/auth/2fa/enable":      true,
	"GET /api/v1/openapi.json":          true,
	"GET /api/v1/auth/sessions":         true,
	"DELETE /api/v1/auth/sessions/{id}": true,
}

// requirement caches the "every user needs two-step login" setting: it is
// asked on every request and changes rarely.
type requirement struct {
	mu      sync.Mutex
	value   bool
	readAt  time.Time
	hasRead bool
}

const requirementTTL = 15 * time.Second

func (s *Server) twoFactorRequired(ctx context.Context) bool {
	s.twoFactor.mu.Lock()
	defer s.twoFactor.mu.Unlock()
	if s.twoFactor.hasRead && authNow().Sub(s.twoFactor.readAt) < requirementTTL {
		return s.twoFactor.value
	}
	required, err := s.store.RequireTwoFactor(ctx)
	if err != nil {
		// Keep the last known answer; without one, do not lock everyone out.
		slog.Error("two-step login requirement not read", "error", err)
		return s.twoFactor.value
	}
	s.twoFactor.value, s.twoFactor.readAt, s.twoFactor.hasRead = required, authNow(), true
	return required
}

// requireTwoFactorMiddleware: when every user must have two-step login, a
// session of a user without it may only set it up (and sign out).
func (s *Server) requireTwoFactorMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := sessionFrom(r)
		if user == nil || user.TwoFactor || !s.twoFactorRequired(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		route := r.URL.Path
		if cur := mux.CurrentRoute(r); cur != nil {
			if tpl, err := cur.GetPathTemplate(); err == nil {
				route = tpl
			}
		}
		if twoFactorSetupRoutes[r.Method+" "+route] {
			next.ServeHTTP(w, r)
			return
		}
		errorWithCode(w, http.StatusForbidden, "two_factor_setup_required",
			"two-step login is required: set it up under Settings before using the panel")
	})
}

// normalizeRecoveryCode makes a typed recovery code comparable: lower case,
// without spaces and dashes.
func normalizeRecoveryCode(code string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(code)))
}

// newRecoveryCodes returns fresh codes as shown to the user ("abcde-fghjk").
func newRecoveryCodes() ([]string, error) {
	codes := make([]string, 0, recoveryCodeCount)
	for len(codes) < recoveryCodeCount {
		raw := make([]byte, 10)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		var b strings.Builder
		for i, x := range raw {
			if i == 5 {
				b.WriteByte('-')
			}
			// 31 letters: values over 247 would favour the first eight.
			if x >= 248 {
				b.Reset()
				break
			}
			b.WriteByte(recoveryAlphabet[int(x)%len(recoveryAlphabet)])
		}
		if b.Len() == 11 {
			codes = append(codes, b.String())
		}
	}
	return codes, nil
}

// looksLikeTOTP: six digits (spaces allowed) are a code from the app,
// anything else is tried as a recovery code.
func looksLikeTOTP(code string) bool {
	c := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(c) != totp.Digits {
		return false
	}
	for _, r := range c {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// checkSecondStep verifies a code from the app (once per period) or spends
// a recovery code.
func (s *Server) checkSecondStep(ctx context.Context, userID string, tf store.TwoFactor, code string, now time.Time) (bool, error) {
	if looksLikeTOTP(code) {
		step, ok := totp.Verify(tf.Secret, code, now)
		if !ok {
			return false, nil
		}
		return s.store.UseTwoFactorStep(ctx, userID, step)
	}
	normalized := normalizeRecoveryCode(code)
	if len(normalized) != 10 {
		return false, nil
	}
	return s.store.UseRecoveryCode(ctx, userID, hashToken(normalized), now)
}

// secondStepOK runs checkSecondStep under the per-user limit and writes the
// error answer itself; wrongStatus is the status of a wrong code (401 at
// login, 400 inside the panel, where a 401 would sign the user out).
func (s *Server) secondStepOK(w http.ResponseWriter, r *http.Request, user *models.User, tf store.TwoFactor, code string, wrongStatus int) bool {
	key := "user:" + user.ID
	if wait, ok := twoFactorLimit.begin(key, authNow()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		errorWithCode(w, http.StatusTooManyRequests, "too_many_attempts", "too many wrong codes, try again later")
		return false
	}
	ok, err := s.checkSecondStep(r.Context(), user.ID, tf, code, authNow())
	if err != nil {
		slog.Error("second login step not checked", "user", user.Username, "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to check the code")
		return false
	}
	if !ok {
		errorWithCode(w, wrongStatus, "invalid_two_factor_code", "the code is not correct or was used already")
		return false
	}
	twoFactorLimit.succeed(key)
	return true
}

// ownPasswordOK checks the session user's password under the step-up limit
// (a stolen session must not guess it) and writes the error answer itself.
func (s *Server) ownPasswordOK(w http.ResponseWriter, r *http.Request, user *models.User, password string) bool {
	key := "user:" + user.Username
	if wait, ok := stepUpLimit.begin(key, authNow()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		errorWithCode(w, http.StatusTooManyRequests, "too_many_attempts", "too many wrong passwords, try again later")
		return false
	}
	u, err := s.store.GetUserByUsername(r.Context(), user.Username)
	if err != nil || u == nil || comparePassword([]byte(u.PasswordHash), []byte(password)) != nil {
		errorWithCode(w, http.StatusBadRequest, "invalid_password", "the password is not correct") // 400: a 401 logs the panel out
		return false
	}
	stepUpLimit.succeed(key)
	return true
}

func (s *Server) handleTwoFactorSetup(w http.ResponseWriter, r *http.Request) {
	user, _ := sessionFrom(r)
	if user == nil {
		errorWithCode(w, http.StatusUnauthorized, "invalid_token", "invalid token")
		return
	}
	var req TwoFactorSetupRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		errorWithCode(w, http.StatusBadRequest, "invalid_request_body", "invalid request body")
		return
	}
	if user.TwoFactor {
		errorWithCode(w, http.StatusConflict, "two_factor_already_enabled", store.ErrTwoFactorEnabled.Error())
		return
	}
	if !s.ownPasswordOK(w, r, user, req.Password) {
		return
	}
	secret, err := totp.NewSecret()
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, "failed to create a secret")
		return
	}
	if err := s.store.SetTwoFactorPending(r.Context(), user.ID, secret); err != nil {
		if errors.Is(err, store.ErrTwoFactorEnabled) {
			errorWithCode(w, http.StatusConflict, "two_factor_already_enabled", err.Error())
			return
		}
		slog.Error("two-step login setup not stored", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to start the setup")
		return
	}
	url := totp.URL(twoFactorIssuer, user.Username, secret)
	png, err := qrcode.Encode(url, qrcode.Medium, 256)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, "failed to generate QR code")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonResponse(w, http.StatusOK, TwoFactorSetupResponse{
		Secret: secret, OTPAuthURL: url, QRPNG: base64.StdEncoding.EncodeToString(png),
	})
}

func (s *Server) handleTwoFactorEnable(w http.ResponseWriter, r *http.Request) {
	user, hash := sessionFrom(r)
	if user == nil {
		errorWithCode(w, http.StatusUnauthorized, "invalid_token", "invalid token")
		return
	}
	var req TwoFactorEnableRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		errorWithCode(w, http.StatusBadRequest, "invalid_request_body", "invalid request body")
		return
	}
	secret, err := s.store.TwoFactorPending(r.Context(), user.ID)
	switch {
	case errors.Is(err, store.ErrTwoFactorEnabled):
		errorWithCode(w, http.StatusConflict, "two_factor_already_enabled", err.Error())
		return
	case errors.Is(err, store.ErrNoPendingTwoFactor):
		errorWithCode(w, http.StatusConflict, "two_factor_not_started", err.Error())
		return
	case err != nil:
		slog.Error("two-step login setup not read", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to read the setup")
		return
	}
	key := "user:" + user.ID
	if wait, ok := twoFactorLimit.begin(key, authNow()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		errorWithCode(w, http.StatusTooManyRequests, "too_many_attempts", "too many wrong codes, try again later")
		return
	}
	step, ok := totp.Verify(secret, req.Code, authNow())
	if !ok {
		errorWithCode(w, http.StatusBadRequest, "invalid_two_factor_code", "the code is not correct: check the time on the phone and try the next code")
		return
	}
	twoFactorLimit.succeed(key)
	codes, err := newRecoveryCodes()
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, "failed to create recovery codes")
		return
	}
	hashes := make([]string, len(codes))
	for i, c := range codes {
		hashes[i] = hashToken(normalizeRecoveryCode(c))
	}
	if err := s.store.EnableTwoFactor(r.Context(), user.ID, step, hashes, authNow(), hash); err != nil {
		if errors.Is(err, store.ErrNoPendingTwoFactor) {
			errorWithCode(w, http.StatusConflict, "two_factor_not_started", err.Error())
			return
		}
		slog.Error("two-step login not enabled", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to turn two-step login on")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonResponse(w, http.StatusOK, TwoFactorEnableResponse{RecoveryCodes: codes})
}

func (s *Server) handleTwoFactorDisable(w http.ResponseWriter, r *http.Request) {
	user, _ := sessionFrom(r)
	if user == nil {
		errorWithCode(w, http.StatusUnauthorized, "invalid_token", "invalid token")
		return
	}
	var req TwoFactorDisableRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		errorWithCode(w, http.StatusBadRequest, "invalid_request_body", "invalid request body")
		return
	}
	tf, err := s.store.TwoFactorOf(r.Context(), user.ID)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, "failed to read two-step login")
		return
	}
	if !tf.Enabled {
		errorWithCode(w, http.StatusConflict, "two_factor_not_enabled", "two-step login is not on")
		return
	}
	if s.twoFactorRequired(r.Context()) {
		errorWithCode(w, http.StatusConflict, "two_factor_is_required", "two-step login is required of every user: an admin turns the requirement off first")
		return
	}
	if !s.ownPasswordOK(w, r, user, req.Password) || !s.secondStepOK(w, r, user, tf, req.Code, http.StatusBadRequest) {
		return
	}
	if err := s.store.DisableTwoFactor(r.Context(), user.ID); err != nil {
		errorResponse(w, http.StatusInternalServerError, "failed to turn two-step login off")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleResetUserTwoFactor: an admin turns the second step off for a user
// who lost the phone and the recovery codes. The user's sessions end, and
// the next login needs only the password (and a new setup when required).
func (s *Server) handleResetUserTwoFactor(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	if err := s.store.DisableTwoFactor(r.Context(), id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			errorResponse(w, http.StatusNotFound, "user not found")
			return
		}
		errorResponse(w, http.StatusInternalServerError, "failed to reset two-step login")
		return
	}
	_, hash := sessionFrom(r)
	if err := s.store.DeleteUserSessions(r.Context(), id, hash); err != nil {
		slog.Error("sessions not ended after a two-step login reset", "error", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleSetSecuritySettings: an admin requires two-step login of every
// user, or lifts that. The admin must have it first, so that the setting is
// not turned on by someone who then cannot get in.
func (s *Server) handleSetSecuritySettings(w http.ResponseWriter, r *http.Request) {
	user, _ := sessionFrom(r)
	var req SecuritySettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		errorWithCode(w, http.StatusBadRequest, "invalid_request_body", "invalid request body")
		return
	}
	if req.RequireTwoFactor && (user == nil || !user.TwoFactor) {
		errorWithCode(w, http.StatusConflict, "two_factor_needed_first", "turn two-step login on for your own account first")
		return
	}
	if err := s.store.SetRequireTwoFactor(r.Context(), req.RequireTwoFactor); err != nil {
		errorResponse(w, http.StatusInternalServerError, "failed to save the setting")
		return
	}
	s.twoFactor.mu.Lock()
	s.twoFactor.value, s.twoFactor.readAt, s.twoFactor.hasRead = req.RequireTwoFactor, authNow(), true
	s.twoFactor.mu.Unlock()
	jsonResponse(w, http.StatusOK, req)
}
