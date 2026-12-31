package rest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/novusgate/novusgate/internal/shared/totp"
)

// twoFactorClock replaces the auth clock with one the test moves, and gives
// the code limits a fresh start.
func twoFactorClock(t *testing.T) *time.Time {
	t.Helper()
	now := time.Now()
	origNow, origTF, origStep := authNow, twoFactorLimit, stepUpLimit
	authNow = func() time.Time { return now }
	twoFactorLimit = newLoginLimiter(5, 15*time.Minute)
	stepUpLimit = newLoginLimiter(5, 15*time.Minute)
	t.Cleanup(func() { authNow, twoFactorLimit, stepUpLimit = origNow, origTF, origStep })
	return &now
}

func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.Code(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// wantCode fails unless the answer has the status and the error code.
func wantCode(t *testing.T, what string, status int, code string, gotStatus int, body string) {
	t.Helper()
	if gotStatus != status || (code != "" && !strings.Contains(body, `"code":"`+code+`"`)) {
		t.Fatalf("%s: %d %s, want %d %s", what, gotStatus, body, status, code)
	}
}

// enableTwoFactor runs setup and enable for the session of token and
// returns the secret and the recovery codes.
func enableTwoFactor(t *testing.T, s *Server, token, password string, now time.Time) (string, []string) {
	t.Helper()
	rec := callWith(t, s, token, "POST", "/api/v1/auth/2fa/setup", `{"password":"`+password+`"}`)
	var setup TwoFactorSetupResponse
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &setup) != nil || setup.Secret == "" {
		t.Fatalf("setup = %d %s", rec.Code, rec.Body)
	}
	rec = callWith(t, s, token, "POST", "/api/v1/auth/2fa/enable", `{"code":"`+codeAt(t, setup.Secret, now)+`"}`)
	var enabled TwoFactorEnableResponse
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &enabled) != nil {
		t.Fatalf("enable = %d %s", rec.Code, rec.Body)
	}
	return setup.Secret, enabled.RecoveryCodes
}

func login(t *testing.T, s *Server, username, password, code string) (int, string) {
	t.Helper()
	body := fmt.Sprintf(`{"username":%q,"password":%q,"code":%q}`, username, password, code)
	rec := callAs(t, s, "POST", "/api/v1/auth/login", body, false)
	return rec.Code, rec.Body.String()
}

func TestTwoFactorSetupLoginAndDisable(t *testing.T) {
	s, _, _ := newContractServer(t)
	now := twoFactorClock(t)
	const user, pw = "contract-user", "contract-pw-1"

	// Setup needs the password, and a second setup replaces the first secret.
	rec := callAs(t, s, "POST", "/api/v1/auth/2fa/setup", `{"password":"wrong"}`, true)
	wantCode(t, "setup with a wrong password", 400, "invalid_password", rec.Code, rec.Body.String())
	rec = callAs(t, s, "POST", "/api/v1/auth/2fa/enable", `{"code":"123456"}`, true)
	wantCode(t, "enable before setup", 409, "two_factor_not_started", rec.Code, rec.Body.String())
	rec = callAs(t, s, "POST", "/api/v1/auth/2fa/setup", `{"password":"`+pw+`"}`, true)
	var setup TwoFactorSetupResponse
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &setup) != nil {
		t.Fatalf("setup = %d %s", rec.Code, rec.Body)
	}
	png, err := base64.StdEncoding.DecodeString(setup.QRPNG)
	if err != nil || len(png) < 100 || string(png[1:4]) != "PNG" {
		t.Fatalf("the QR code must be a PNG: %v, %d bytes", err, len(png))
	}
	if !strings.Contains(setup.OTPAuthURL, "secret="+setup.Secret) || !strings.Contains(setup.OTPAuthURL, "NovusGate:"+user) {
		t.Fatalf("otpauth url = %s", setup.OTPAuthURL)
	}
	if code, _ := login(t, s, user, pw, ""); code != 200 {
		t.Fatalf("an unconfirmed setup must not change the login: %d", code)
	}

	// A wrong code does not turn it on; the right one does and gives ten
	// recovery codes.
	rec = callAs(t, s, "POST", "/api/v1/auth/2fa/enable", `{"code":"000000"}`, true)
	wantCode(t, "enable with a wrong code", 400, "invalid_two_factor_code", rec.Code, rec.Body.String())
	rec = callAs(t, s, "POST", "/api/v1/auth/2fa/enable", `{"code":"`+codeAt(t, setup.Secret, *now)+`"}`, true)
	var enabled TwoFactorEnableResponse
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &enabled) != nil || len(enabled.RecoveryCodes) != 10 {
		t.Fatalf("enable = %d %s", rec.Code, rec.Body)
	}
	seen := map[string]bool{}
	for _, c := range enabled.RecoveryCodes {
		if len(c) != 11 || c[5] != '-' || seen[c] {
			t.Fatalf("recovery code %q: want distinct xxxxx-xxxxx", c)
		}
		seen[c] = true
	}
	rec = callAs(t, s, "GET", "/api/v1/auth/me", "", true)
	if !strings.Contains(rec.Body.String(), `"two_factor_enabled":true`) || !strings.Contains(rec.Body.String(), `"recovery_codes_left":10`) {
		t.Fatalf("me = %s", rec.Body)
	}
	rec = callAs(t, s, "POST", "/api/v1/auth/2fa/setup", `{"password":"`+pw+`"}`, true)
	wantCode(t, "setup when it is on", 409, "two_factor_already_enabled", rec.Code, rec.Body.String())

	// Login: the password alone is not enough any more.
	status, body := login(t, s, user, pw, "")
	wantCode(t, "login without a code", 401, "two_factor_required", status, body)
	status, body = login(t, s, user, "wrong", "")
	wantCode(t, "a wrong password does not reveal the second step", 401, "invalid_credentials", status, body)
	status, body = login(t, s, user, pw, "000000")
	wantCode(t, "login with a wrong code", 401, "invalid_two_factor_code", status, body)
	// The code that confirmed the setup was used: it opens no login.
	status, body = login(t, s, user, pw, codeAt(t, setup.Secret, *now))
	wantCode(t, "the setup code again", 401, "invalid_two_factor_code", status, body)
	*now = now.Add(30 * time.Second)
	fresh := codeAt(t, setup.Secret, *now)
	if status, body = login(t, s, user, pw, fresh); status != 200 || !strings.Contains(body, `"token"`) {
		t.Fatalf("login with the next code = %d %s", status, body)
	}
	status, body = login(t, s, user, pw, fresh)
	wantCode(t, "the same code a second time", 401, "invalid_two_factor_code", status, body)

	// A recovery code works once, typed in any case and without the dash.
	typed := strings.ToUpper(strings.ReplaceAll(enabled.RecoveryCodes[0], "-", " "))
	if status, body = login(t, s, user, pw, typed); status != 200 {
		t.Fatalf("login with a recovery code = %d %s", status, body)
	}
	status, body = login(t, s, user, pw, enabled.RecoveryCodes[0])
	wantCode(t, "a recovery code a second time", 401, "invalid_two_factor_code", status, body)

	// The sessions of the logins above ended when it was turned on? No: they
	// were made afterwards. The admin token of the test is the kept one.
	rec = callAs(t, s, "GET", "/api/v1/auth/me", "", true)
	if !strings.Contains(rec.Body.String(), `"recovery_codes_left":9`) {
		t.Fatalf("me after one recovery code = %s", rec.Body)
	}

	// Turning it off needs the password and a code. (The wrong codes above
	// have used up this user's five tries; the limit has its own test.)
	twoFactorLimit = newLoginLimiter(5, 15*time.Minute)
	*now = now.Add(30 * time.Second)
	rec = callAs(t, s, "POST", "/api/v1/auth/2fa/disable", `{"password":"wrong","code":"`+codeAt(t, setup.Secret, *now)+`"}`, true)
	wantCode(t, "disable with a wrong password", 400, "invalid_password", rec.Code, rec.Body.String())
	rec = callAs(t, s, "POST", "/api/v1/auth/2fa/disable", `{"password":"`+pw+`","code":"000000"}`, true)
	wantCode(t, "disable with a wrong code", 400, "invalid_two_factor_code", rec.Code, rec.Body.String())
	rec = callAs(t, s, "POST", "/api/v1/auth/2fa/disable", `{"password":"`+pw+`","code":"`+codeAt(t, setup.Secret, *now)+`"}`, true)
	if rec.Code != 204 {
		t.Fatalf("disable = %d %s", rec.Code, rec.Body)
	}
	if status, body = login(t, s, user, pw, ""); status != 200 {
		t.Fatalf("login after turning it off = %d %s", status, body)
	}
	rec = callAs(t, s, "POST", "/api/v1/auth/2fa/disable", `{"password":"`+pw+`","code":"123456"}`, true)
	wantCode(t, "disable when it is off", 409, "two_factor_not_enabled", rec.Code, rec.Body.String())
}

func TestTwoFactorWrongCodesAreLimited(t *testing.T) {
	s, _, _ := newContractServer(t)
	now := twoFactorClock(t)
	secret, _ := enableTwoFactor(t, s, adminToken, "contract-pw-1", *now)
	for i := 0; i < 5; i++ {
		status, body := login(t, s, "contract-user", "contract-pw-1", "000000")
		wantCode(t, fmt.Sprintf("wrong code %d", i+1), 401, "invalid_two_factor_code", status, body)
	}
	*now = now.Add(30 * time.Second)
	status, body := login(t, s, "contract-user", "contract-pw-1", codeAt(t, secret, *now))
	wantCode(t, "the right code after five wrong ones", 429, "too_many_attempts", status, body)
	*now = now.Add(16 * time.Minute)
	if status, body = login(t, s, "contract-user", "contract-pw-1", codeAt(t, secret, *now)); status != 200 {
		t.Fatalf("login after the limit passed = %d %s", status, body)
	}
}

func TestTwoFactorTurnsOffOtherSessions(t *testing.T) {
	s, st, _ := newContractServer(t)
	now := twoFactorClock(t)
	other := testSession(t, st, "contract-user") // a second login of the same user
	enableTwoFactor(t, s, adminToken, "contract-pw-1", *now)
	if rec := callWith(t, s, other, "GET", "/api/v1/auth/me", ""); rec.Code != 401 {
		t.Fatalf("another session of the user must end when two-step login is turned on: %d", rec.Code)
	}
	if rec := callAs(t, s, "GET", "/api/v1/auth/me", "", true); rec.Code != 200 {
		t.Fatalf("the session that turned it on stays: %d", rec.Code)
	}
}

func TestAdminResetsAUsersTwoFactor(t *testing.T) {
	s, st, _ := newContractServer(t)
	now := twoFactorClock(t)
	viewer := roleSession(t, st, "contract-viewer-2fa", "viewer")
	enableTwoFactor(t, s, viewer, "role-pw-1", *now)
	u, err := st.GetUserByUsername(context.Background(), "contract-viewer-2fa")
	if err != nil || u == nil || !u.TwoFactor {
		t.Fatalf("the viewer must have two-step login: %+v %v", u, err)
	}
	if rec := callWith(t, s, viewer, "DELETE", "/api/v1/users/"+u.ID+"/2fa", ""); rec.Code != 403 {
		t.Fatalf("a viewer resets nobody's second step: %d %s", rec.Code, rec.Body)
	}
	if rec := callAs(t, s, "DELETE", "/api/v1/users/"+u.ID+"/2fa", "", true); rec.Code != 204 {
		t.Fatalf("admin reset = %d %s", rec.Code, rec.Body)
	}
	if rec := callWith(t, s, viewer, "GET", "/api/v1/auth/me", ""); rec.Code != 401 {
		t.Fatalf("the user's sessions end with the reset: %d", rec.Code)
	}
	if status, body := login(t, s, "contract-viewer-2fa", "role-pw-1", ""); status != 200 {
		t.Fatalf("login after the reset needs the password only: %d %s", status, body)
	}
	if rec := callAs(t, s, "GET", "/api/v1/users", "", true); !strings.Contains(rec.Body.String(), `"two_factor_enabled":false`) {
		t.Fatalf("the user list shows the second step: %s", rec.Body)
	}
	for _, id := range []string{"00000000-0000-0000-0000-00000000dead", "not-a-uuid"} {
		if rec := callAs(t, s, "DELETE", "/api/v1/users/"+id+"/2fa", "", true); rec.Code != 404 {
			t.Fatalf("reset for user %q = %d, want 404", id, rec.Code)
		}
	}
}

func TestTwoFactorRequiredOfEveryone(t *testing.T) {
	s, st, _ := newContractServer(t)
	now := twoFactorClock(t)
	t.Cleanup(func() { st.SetRequireTwoFactor(context.Background(), false) })

	rec := callAs(t, s, "PUT", "/api/v1/settings/security", `{"require_two_factor":true}`, true)
	wantCode(t, "an admin without it cannot require it", 409, "two_factor_needed_first", rec.Code, rec.Body.String())
	enableTwoFactor(t, s, adminToken, "contract-pw-1", *now)
	operator := roleSession(t, st, "contract-operator-2fa", "operator")
	if rec := callWith(t, s, operator, "PUT", "/api/v1/settings/security", `{"require_two_factor":true}`); rec.Code != 403 {
		t.Fatalf("only an admin changes the requirement: %d", rec.Code)
	}
	if rec := callAs(t, s, "PUT", "/api/v1/settings/security", `{"require_two_factor":true}`, true); rec.Code != 200 {
		t.Fatalf("require = %d %s", rec.Code, rec.Body)
	}

	// A user without it may only set it up.
	rec = callWith(t, s, operator, "GET", "/api/v1/networks", "")
	wantCode(t, "a page before the setup", 403, "two_factor_setup_required", rec.Code, rec.Body.String())
	rec = callWith(t, s, operator, "POST", "/api/v1/groups", `{"name":"contract-blocked"}`)
	wantCode(t, "a change before the setup", 403, "two_factor_setup_required", rec.Code, rec.Body.String())
	rec = callWith(t, s, operator, "GET", "/api/v1/auth/me", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"two_factor_required":true`) || !strings.Contains(rec.Body.String(), `"two_factor_enabled":false`) {
		t.Fatalf("me must say why: %d %s", rec.Code, rec.Body)
	}
	enableTwoFactor(t, s, operator, "role-pw-1", *now)
	if rec := callWith(t, s, operator, "GET", "/api/v1/networks", ""); rec.Code != 200 {
		t.Fatalf("after the setup the panel works: %d %s", rec.Code, rec.Body)
	}

	// While it is required nobody turns the own second step off.
	*now = now.Add(30 * time.Second)
	rec = callWith(t, s, operator, "POST", "/api/v1/auth/2fa/disable", `{"password":"role-pw-1","code":"123456"}`)
	wantCode(t, "disable while it is required", 409, "two_factor_is_required", rec.Code, rec.Body.String())
	if rec := callAs(t, s, "PUT", "/api/v1/settings/security", `{"require_two_factor":false}`, true); rec.Code != 200 {
		t.Fatalf("lift the requirement = %d %s", rec.Code, rec.Body)
	}
	viewer := roleSession(t, st, "contract-viewer-free", "viewer")
	if rec := callWith(t, s, viewer, "GET", "/api/v1/networks", ""); rec.Code != 200 {
		t.Fatalf("without the requirement a user without it works: %d", rec.Code)
	}
}
