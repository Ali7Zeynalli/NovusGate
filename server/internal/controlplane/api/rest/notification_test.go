package rest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/novusgate/novusgate/internal/controlplane/notify"
	"github.com/novusgate/novusgate/internal/controlplane/store"
	"github.com/novusgate/novusgate/internal/shared/models"
)

type recordingSender struct {
	mu   sync.Mutex
	sent []string
	err  error
}

func (r *recordingSender) Send(_ context.Context, t notify.Target, m notify.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.sent = append(r.sent, t.Secrets.BotToken+"|"+t.ChatID+"|"+m.Text)
	return nil
}

func (r *recordingSender) messages() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.sent...)
}

func newNotifyServer(t *testing.T) (*Server, *recordingSender) {
	t.Helper()
	s, st, _ := newContractServer(t)
	if err := st.SaveNotificationSettings(context.Background(), store.DefaultNotificationSettings(), store.NotificationSecretChange{
		BotToken: new(string), SMTPPassword: new(string), WebhookURL: new(string), WebhookSecret: new(string), HeartbeatURL: new(string)}); err != nil {
		t.Fatal(err)
	}
	rs := &recordingSender{}
	s.SetNotifier(&notify.Notifier{Settings: st.NotificationSettings, Now: time.Now, Repeat: time.Minute, Channels: map[string]notify.Sender{
		notify.ChannelTelegram: rs, notify.ChannelEmail: rs, notify.ChannelWebhook: rs, notify.ChannelHeartbeat: rs}})
	return s, rs
}

const goodToken = "123456789:AAEexampleexampleexampleexample123"

func TestNotificationSettingsKeepTheTokenSecret(t *testing.T) {
	s, _ := newNotifyServer(t)

	put := callAs(t, s, "PUT", "/api/v1/notifications/settings",
		`{"enabled":true,"chat_id":"-1001234","bot_token":"`+goodToken+`","node_offline":true,"node_expired":false,"fail2ban_ban":true,"firewall_change":true}`, true)
	if put.Code != 200 || strings.Contains(put.Body.String(), goodToken) {
		t.Fatalf("put = %d %s", put.Code, put.Body)
	}
	assertMatchesSpec(t, s, "PUT", "/api/v1/notifications/settings", put)

	get := callAs(t, s, "GET", "/api/v1/notifications/settings", "", true)
	var got models.NotificationSettings
	json.Unmarshal(get.Body.Bytes(), &got)
	if get.Code != 200 || !got.Enabled || !got.TokenSet || got.ChatID != "-1001234" || got.NodeExpired ||
		strings.Contains(get.Body.String(), goodToken) {
		t.Fatalf("get = %d %s", get.Code, get.Body)
	}
	assertMatchesSpec(t, s, "GET", "/api/v1/notifications/settings", get)

	// An empty token keeps the stored one.
	put = callAs(t, s, "PUT", "/api/v1/notifications/settings",
		`{"enabled":true,"chat_id":"@novus_alerts","bot_token":"","node_offline":true}`, true)
	_, secrets, _ := s.store.NotificationSettings(context.Background())
	if put.Code != 200 || secrets.BotToken != goodToken {
		t.Fatalf("keep token: %d %s token kept=%v", put.Code, put.Body, secrets.BotToken == goodToken)
	}

	if rec := callAs(t, s, "GET", "/api/v1/notifications/settings", "", false); rec.Code != 401 {
		t.Fatalf("unauthenticated = %d", rec.Code)
	}
}

func TestNotificationSettingsValidation(t *testing.T) {
	s, _ := newNotifyServer(t)
	for _, body := range []string{
		`{"enabled":true,"chat_id":"","bot_token":"` + goodToken + `"}`, // enabled without a chat
		`{"enabled":true,"chat_id":"42"}`,                               // enabled without any token
		`{"enabled":false,"chat_id":"not a chat","bot_token":""}`,       // bad chat ID
		`{"enabled":false,"chat_id":"42","bot_token":"nocolon"}`,        // bad token
		`{"enabled":false,"chat_id":"42","bot_token":"1:short"}`,        // bad token
	} {
		if rec := callAs(t, s, "PUT", "/api/v1/notifications/settings", body, true); rec.Code != 400 {
			t.Fatalf("%s = %d %s", body, rec.Code, rec.Body)
		}
	}
}

func TestNotificationTestMessage(t *testing.T) {
	s, rs := newNotifyServer(t)
	if rec := callAs(t, s, "POST", "/api/v1/notifications/test", "", true); rec.Code != 400 {
		t.Fatalf("unconfigured test = %d %s", rec.Code, rec.Body)
	}
	callAs(t, s, "PUT", "/api/v1/notifications/settings", `{"enabled":false,"chat_id":"42","bot_token":"`+goodToken+`"}`, true)
	rec := callAs(t, s, "POST", "/api/v1/notifications/test", "", true)
	if rec.Code != 200 || len(rs.messages()) != 1 || !strings.HasPrefix(rs.messages()[0], goodToken+"|42|") {
		t.Fatalf("test = %d %s sent %v", rec.Code, rec.Body, rs.messages())
	}
	assertMatchesSpec(t, s, "POST", "/api/v1/notifications/test", rec)

	rs.err = errors.New("telegram: Unauthorized")
	rec = callAs(t, s, "POST", "/api/v1/notifications/test", "", true)
	if rec.Code != 502 || !strings.Contains(rec.Body.String(), "Unauthorized") {
		t.Fatalf("failed test = %d %s", rec.Code, rec.Body)
	}
}

// A successful firewall change notifies; reads and failed changes do not.
func TestFirewallChangeNotifies(t *testing.T) {
	s, rs := newNotifyServer(t)
	callAs(t, s, "PUT", "/api/v1/notifications/settings",
		`{"enabled":true,"chat_id":"42","bot_token":"`+goodToken+`","firewall_change":true}`, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.notifier.Run(ctx)

	callAs(t, s, "GET", "/api/v1/firewall/vpn/rules", "", true)
	callAs(t, s, "POST", "/api/v1/firewall/vpn/rules", `{"name":""}`, true) // 400
	// A disabled rule is stored without touching the host.
	rec := callAs(t, s, "POST", "/api/v1/firewall/vpn/rules",
		`{"name":"notify-test","source_type":"any","dest_type":"any","protocol":"all","action":"accept","enabled":false}`, true)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(rs.messages()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := rs.messages()
	if len(got) != 1 || !strings.Contains(got[0], "POST /api/v1/firewall/vpn/rules") {
		t.Fatalf("sent = %v", got)
	}
}

const channelsBody = `{"email_enabled":true,"smtp_host":"mail.example.com","smtp_port":465,"smtp_security":"tls","smtp_username":"bot",
	"smtp_password":"p4ss-word","email_from":"vpn@example.com","email_to":[" a@example.com ","b@example.com",""],
	"webhook_enabled":true,"webhook_url":"https://hooks.example.com/services/T0PSECRET","webhook_secret":"s1gn","webhook_format":"slack",
	"wireguard_down":true,"web_down":true,"heartbeat_enabled":true,"heartbeat_url":"https://hc.example.com/ping/B3ATSECRET",
	"disk_full":true,"disk_threshold":70}`

func TestEmailAndWebhookSettings(t *testing.T) {
	s, rs := newNotifyServer(t)
	secrets := func() models.NotificationSecrets {
		_, sec, err := s.store.NotificationSettings(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return sec
	}
	put := callAs(t, s, "PUT", "/api/v1/notifications/settings", channelsBody, true)
	if put.Code != 200 {
		t.Fatalf("put = %d %s", put.Code, put.Body)
	}
	assertMatchesSpec(t, s, "PUT", "/api/v1/notifications/settings", put)
	get := callAs(t, s, "GET", "/api/v1/notifications/settings", "", true)
	if get.Body.String() != put.Body.String() {
		t.Fatalf("get = %s\nput = %s", get.Body, put.Body)
	}
	for _, secret := range []string{"p4ss-word", "T0PSECRET", "s1gn", "B3ATSECRET"} {
		if strings.Contains(get.Body.String(), secret) {
			t.Errorf("%s is in the answer", secret)
		}
	}
	var got models.NotificationSettings
	json.Unmarshal(get.Body.Bytes(), &got)
	if got.WebhookHost != "hooks.example.com" || got.HeartbeatHost != "hc.example.com" || !got.HeartbeatEnabled || !got.WireGuardDown || !got.WebDown || !got.SMTPPasswordSet || !got.WebhookSecretSet || len(got.EmailTo) != 2 || got.EmailTo[0] != "a@example.com" ||
		got.DiskThreshold != 70 || got.CPUThreshold != 90 || got.CPUHigh {
		t.Fatalf("settings = %+v", got)
	}

	// Left out: kept. Another mail server: the password is asked again.
	keep := `{"email_enabled":true,"smtp_host":"%s","smtp_username":"bot","email_from":"vpn@example.com","email_to":["a@example.com"],"webhook_enabled":true%s}`
	if rec := callAs(t, s, "PUT", "/api/v1/notifications/settings", fmt.Sprintf(keep, "mail.example.com", ""), true); rec.Code != 200 {
		t.Fatalf("keep = %d %s", rec.Code, rec.Body)
	}
	if sec := secrets(); sec.SMTPPassword != "p4ss-word" || sec.WebhookURL != "https://hooks.example.com/services/T0PSECRET" || sec.WebhookSecret != "s1gn" ||
		sec.HeartbeatURL != "https://hc.example.com/ping/B3ATSECRET" {
		t.Fatalf("kept = %+v", sec)
	}
	rec := callAs(t, s, "PUT", "/api/v1/notifications/settings", fmt.Sprintf(keep, "evil.example.net", ""), true)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "smtp_password_required") {
		t.Fatalf("new server with the stored password = %d %s", rec.Code, rec.Body)
	}
	if rec := callAs(t, s, "PUT", "/api/v1/notifications/settings", fmt.Sprintf(keep, "new.example.net", `,"smtp_password":"other"`), true); rec.Code != 200 {
		t.Fatalf("new server and password = %d %s", rec.Code, rec.Body)
	}

	// Test messages: every channel by itself.
	for _, channel := range []string{"email", "webhook", "heartbeat"} {
		if rec := callAs(t, s, "POST", "/api/v1/notifications/test", `{"channel":"`+channel+`"}`, true); rec.Code != 200 {
			t.Fatalf("test %s = %d %s", channel, rec.Code, rec.Body)
		}
	}
	rs.err = errors.New("email: login refused")
	if rec := callAs(t, s, "POST", "/api/v1/notifications/test", `{"channel":"email"}`, true); rec.Code != 502 || !strings.Contains(rec.Body.String(), "email_failed") {
		t.Fatalf("failed test = %d %s", rec.Code, rec.Body)
	}
	if rec := callAs(t, s, "POST", "/api/v1/notifications/test", `{"channel":"sms"}`, true); rec.Code != 400 {
		t.Fatalf("unknown channel = %d", rec.Code)
	}
	st := callAs(t, s, "GET", "/api/v1/notifications/status", "", true)
	assertMatchesSpec(t, s, "GET", "/api/v1/notifications/status", st)
	var status []notify.ChannelStatus
	json.Unmarshal(st.Body.Bytes(), &status)
	if len(status) != 4 || status[1].LastError != "email: login refused" || status[1].LastSentAt == nil || status[2].LastErrorAt != nil || status[0].LastSentAt != nil {
		t.Fatalf("status = %s", st.Body)
	}

	// Empty removes a secret; no user name drops the password.
	off := `{"smtp_host":"new.example.net","webhook_url":"","webhook_secret":"","heartbeat_url":""}`
	if rec := callAs(t, s, "PUT", "/api/v1/notifications/settings", off, true); rec.Code != 200 {
		t.Fatalf("off = %d %s", rec.Code, rec.Body)
	}
	if sec := secrets(); sec != (models.NotificationSecrets{}) {
		t.Fatalf("after removing = %+v", sec)
	}
}

func TestEmailAndWebhookValidation(t *testing.T) {
	s, _ := newNotifyServer(t)
	mail := `"smtp_host":"mail.example.com","email_from":"vpn@example.com","email_to":["a@example.com"]`
	for body, code := range map[string]string{
		`{"email_enabled":true}`: "notifications_incomplete",
		`{"email_enabled":true,"smtp_host":"mail.example.com","email_from":"vpn@example.com"}`: "notifications_incomplete",
		`{"email_enabled":true,"smtp_username":"bot",` + mail + `}`:                            "notifications_incomplete", // no password
		`{"webhook_enabled":true}`:                                                     "notifications_incomplete",
		`{"smtp_host":"mail example"}`:                                                 "invalid_smtp_server",
		`{"smtp_host":"mail.example.com\\r\\nQUIT"}`:                                   "invalid_smtp_server",
		`{"smtp_port":70000}`:                                                          "invalid_smtp_server",
		`{"smtp_security":"ssl3"}`:                                                     "invalid_smtp_server",
		`{"smtp_username":"bot","smtp_security":"none"}`:                               "smtp_login_unencrypted",
		`{"smtp_password":"x"}`:                                                        "smtp_username_required",
		`{"email_from":"NovusGate <vpn@example.com>"}`:                                 "invalid_email_address",
		`{"email_to":["a@example.com,b@example.com"]}`:                                 "invalid_email_address",
		`{"email_to":["a@example.com\\r\\nBcc: x@example.com"]}`:                       "invalid_email_address",
		`{"email_to":[` + strings.Repeat(`"a@example.com",`, 10) + `"a@example.com"]}`: "invalid_email_address",
		`{"heartbeat_enabled":true}`:                                                   "notifications_incomplete",
		`{"heartbeat_url":"https://127.0.0.1/x"}`:                                      "invalid_heartbeat_url",
		`{"webhook_url":"ftp://x/y"}`:                                                  "invalid_webhook_url",
		`{"webhook_url":"https://127.0.0.1/x"}`:                                        "invalid_webhook_url",
		`{"webhook_secret":"` + strings.Repeat("x", 257) + `"}`:                        "invalid_webhook_secret",
		`{"webhook_format":"teams"}`:                                                   "invalid_webhook_format",
		`{"disk_threshold":100}`:                                                       "invalid_threshold",
		`{"cpu_threshold":10}`:                                                         "invalid_threshold",
	} {
		body = strings.ReplaceAll(body, `\\`, `\`)
		rec := callAs(t, s, "PUT", "/api/v1/notifications/settings", body, true)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"`+code+`"`) {
			t.Errorf("%s = %d %s, want %s", body, rec.Code, rec.Body, code)
		}
	}
	for _, channel := range []string{"telegram", "email", "webhook", "heartbeat"} {
		if rec := callAs(t, s, "POST", "/api/v1/notifications/test", `{"channel":"`+channel+`"}`, true); rec.Code != 400 {
			t.Errorf("test of an empty %s = %d", channel, rec.Code)
		}
	}
}
