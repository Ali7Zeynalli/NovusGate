package rest

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/novusgate/novusgate/internal/controlplane/hostadmin"
	"github.com/novusgate/novusgate/internal/controlplane/notify"
	"github.com/novusgate/novusgate/internal/controlplane/store"
	"github.com/novusgate/novusgate/internal/shared/models"
)

// SetNotifier enables notifications (P8).
func (s *Server) SetNotifier(n *notify.Notifier) {
	s.notifier = n
}

// NotificationSettingsRequest replaces the notification settings. Secrets:
// an empty or missing bot_token keeps the stored token; for smtp_password,
// webhook_url, webhook_secret and heartbeat_url a missing value keeps the
// stored one and an empty one removes it.
type NotificationSettingsRequest struct {
	Enabled  bool   `json:"enabled"` // Telegram
	ChatID   string `json:"chat_id"`
	BotToken string `json:"bot_token,omitempty"`

	EmailEnabled bool     `json:"email_enabled"`
	SMTPHost     string   `json:"smtp_host"`
	SMTPPort     int      `json:"smtp_port"`     // 0: 587
	SMTPSecurity string   `json:"smtp_security"` // starttls (default), tls or none
	SMTPUsername string   `json:"smtp_username"` // empty: no login, the stored password is removed
	SMTPPassword *string  `json:"smtp_password,omitempty" openapi:"notnull"`
	EmailFrom    string   `json:"email_from"`
	EmailTo      []string `json:"email_to" openapi:"notnull"`

	WebhookEnabled bool    `json:"webhook_enabled"`
	WebhookURL     *string `json:"webhook_url,omitempty" openapi:"notnull"`
	WebhookSecret  *string `json:"webhook_secret,omitempty" openapi:"notnull"`
	WebhookFormat  string  `json:"webhook_format"` // json (default), slack or discord

	HeartbeatEnabled bool    `json:"heartbeat_enabled"` // a sign of life every minute to an outside monitor
	HeartbeatURL     *string `json:"heartbeat_url,omitempty" openapi:"notnull"`

	NodeOffline     bool `json:"node_offline"`
	NodeExpired     bool `json:"node_expired"`
	Fail2BanBan     bool `json:"fail2ban_ban"`
	FirewallChange  bool `json:"firewall_change"`
	QuotaExceeded   bool `json:"quota_exceeded"`
	DiskFull        bool `json:"disk_full"`
	MemoryHigh      bool `json:"memory_high"`
	CPUHigh         bool `json:"cpu_high"`
	RebootRequired  bool `json:"reboot_required"`
	SecurityUpdates bool `json:"security_updates"`
	WireGuardDown   bool `json:"wireguard_down"`
	WebDown         bool `json:"web_down"`

	DiskThreshold   int `json:"disk_threshold"` // percent, 50-99; 0: the default
	MemoryThreshold int `json:"memory_threshold"`
	CPUThreshold    int `json:"cpu_threshold"`
}

// NotificationTestRequest names the channel to test: telegram (default),
// email, webhook or heartbeat (one sign of life).
type NotificationTestRequest struct {
	Channel string `json:"channel"`
}

var (
	// A numeric chat/group ID or a public @channel name.
	chatIDRe = regexp.MustCompile(`^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
	// BotFather tokens: <bot id>:<35-character secret>.
	botTokenRe = regexp.MustCompile(`^\d{3,15}:[A-Za-z0-9_-]{30,64}$`)
	// Plain ASCII addresses: no display names, quotes or lists.
	emailRe = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@[A-Za-z0-9.-]{1,189}$`)
)

const maxRecipients = 10

func (s *Server) registerNotificationRoutes(api *mux.Router) {
	api.HandleFunc("/notifications/settings", s.handleGetNotificationSettings).Methods("GET")
	api.HandleFunc("/notifications/settings", s.handleUpdateNotificationSettings).Methods("PUT")
	api.HandleFunc("/notifications/status", s.handleNotificationStatus).Methods("GET")
	api.HandleFunc("/notifications/test", s.handleTestNotification).Methods("POST")
}

func (s *Server) handleGetNotificationSettings(w http.ResponseWriter, r *http.Request) {
	settings, _, err := s.store.NotificationSettings(r.Context())
	if err != nil {
		slog.Error("notification settings not read", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to read the notification settings")
		return
	}
	jsonResponse(w, http.StatusOK, settings)
}

func (s *Server) handleNotificationStatus(w http.ResponseWriter, r *http.Request) {
	if s.notifier == nil {
		errorWithCode(w, http.StatusServiceUnavailable, "notifications_disabled", "notifications are not configured on this server")
		return
	}
	jsonResponse(w, http.StatusOK, s.notifier.Status())
}

// badSetting is a refused value with its error code.
type badSetting struct{ code, message string }

// normalize trims the request and fills in what an older client leaves out.
func (req *NotificationSettingsRequest) normalize() {
	for _, v := range []*string{&req.ChatID, &req.BotToken, &req.SMTPHost, &req.SMTPUsername, &req.EmailFrom, req.WebhookURL, req.HeartbeatURL} {
		if v != nil {
			*v = strings.TrimSpace(*v)
		}
	}
	to := []string{}
	for _, a := range req.EmailTo {
		if a = strings.TrimSpace(a); a != "" {
			to = append(to, a)
		}
	}
	req.EmailTo = to
	def := store.DefaultNotificationSettings()
	if req.SMTPPort == 0 {
		req.SMTPPort = def.SMTPPort
	}
	if req.SMTPSecurity == "" {
		req.SMTPSecurity = def.SMTPSecurity
	}
	if req.WebhookFormat == "" {
		req.WebhookFormat = def.WebhookFormat
	}
	for _, t := range []struct {
		v   *int
		def int
	}{{&req.DiskThreshold, def.DiskThreshold}, {&req.MemoryThreshold, def.MemoryThreshold}, {&req.CPUThreshold, def.CPUThreshold}} {
		if *t.v == 0 {
			*t.v = t.def
		}
	}
}

func validEmail(a string) bool {
	p, err := mail.ParseAddress(a)
	return err == nil && p.Address == a && emailRe.MatchString(a)
}

// check refuses values that could not work or are not safe to use.
func (req *NotificationSettingsRequest) check() *badSetting {
	if req.ChatID != "" && !chatIDRe.MatchString(req.ChatID) {
		return &badSetting{"invalid_chat_id", "chat_id must be a numeric chat ID or an @channel name"}
	}
	if req.BotToken != "" && !botTokenRe.MatchString(req.BotToken) {
		return &badSetting{"invalid_bot_token", "bot_token does not look like a BotFather token (123456:ABC...)"}
	}
	if req.SMTPHost != "" && net.ParseIP(req.SMTPHost) == nil && hostadmin.ValidHostname(req.SMTPHost) != nil {
		return &badSetting{"invalid_smtp_server", "smtp_host must be a host name or an IP address"}
	}
	if req.SMTPPort < 1 || req.SMTPPort > 65535 {
		return &badSetting{"invalid_smtp_server", "smtp_port must be 1-65535"}
	}
	switch req.SMTPSecurity {
	case "starttls", "tls", "none":
	default:
		return &badSetting{"invalid_smtp_server", "smtp_security must be starttls, tls or none"}
	}
	if len(req.SMTPUsername) > 256 || (req.SMTPPassword != nil && len(*req.SMTPPassword) > 1024) {
		return &badSetting{"invalid_smtp_server", "smtp_username or smtp_password is too long"}
	}
	if req.SMTPUsername == "" && req.SMTPPassword != nil && *req.SMTPPassword != "" {
		return &badSetting{"smtp_username_required", "a password needs a user name"}
	}
	if req.SMTPUsername != "" && req.SMTPSecurity == "none" {
		return &badSetting{"smtp_login_unencrypted", "a login is not sent over an unencrypted connection; use starttls or tls, or no user name"}
	}
	if len(req.EmailTo) > maxRecipients {
		return &badSetting{"invalid_email_address", fmt.Sprintf("at most %d recipients", maxRecipients)}
	}
	for _, a := range req.EmailTo {
		if !validEmail(a) {
			return &badSetting{"invalid_email_address", "every recipient must be an address like name@example.com"}
		}
	}
	if req.EmailFrom != "" && !validEmail(req.EmailFrom) {
		return &badSetting{"invalid_email_address", "email_from must be an address like name@example.com"}
	}
	if req.WebhookURL != nil && *req.WebhookURL != "" {
		if err := notify.ValidateURL(*req.WebhookURL); err != nil {
			return &badSetting{"invalid_webhook_url", err.Error()}
		}
	}
	if req.HeartbeatURL != nil && *req.HeartbeatURL != "" {
		if err := notify.ValidateURL(*req.HeartbeatURL); err != nil {
			return &badSetting{"invalid_heartbeat_url", err.Error()}
		}
	}
	if req.WebhookSecret != nil && len(*req.WebhookSecret) > 256 {
		return &badSetting{"invalid_webhook_secret", "webhook_secret is at most 256 characters"}
	}
	switch req.WebhookFormat {
	case "json", "slack", "discord":
	default:
		return &badSetting{"invalid_webhook_format", "webhook_format must be json, slack or discord"}
	}
	for _, v := range []int{req.DiskThreshold, req.MemoryThreshold, req.CPUThreshold} {
		if v < 50 || v > 99 {
			return &badSetting{"invalid_threshold", "a threshold must be 50-99 percent"}
		}
	}
	return nil
}

func (s *Server) handleUpdateNotificationSettings(w http.ResponseWriter, r *http.Request) {
	var req NotificationSettingsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		errorWithCode(w, http.StatusBadRequest, "invalid_request_body", "invalid request body")
		return
	}
	req.normalize()
	if bad := req.check(); bad != nil {
		errorWithCode(w, http.StatusBadRequest, bad.code, bad.message)
		return
	}
	current, secrets, err := s.store.NotificationSettings(r.Context())
	if err != nil {
		slog.Error("notification settings not read", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to read the notification settings")
		return
	}
	change := store.NotificationSecretChange{SMTPPassword: req.SMTPPassword, WebhookURL: req.WebhookURL, WebhookSecret: req.WebhookSecret,
		HeartbeatURL: req.HeartbeatURL}
	if req.BotToken != "" {
		change.BotToken = &req.BotToken
	}
	if req.SMTPUsername == "" {
		change.SMTPPassword = new(string)
	} else if change.SMTPPassword == nil && secrets.SMTPPassword != "" && !strings.EqualFold(req.SMTPHost, current.SMTPHost) {
		// Whoever holds a session must not send the stored password to a
		// server of their own.
		errorWithCode(w, http.StatusBadRequest, "smtp_password_required", "enter the mail password again: the mail server changed")
		return
	}
	changed := []string{}
	for _, item := range []struct {
		name   string
		change *string
		value  *string
	}{
		{"bot_token", change.BotToken, &secrets.BotToken},
		{"smtp_password", change.SMTPPassword, &secrets.SMTPPassword},
		{"webhook_url", change.WebhookURL, &secrets.WebhookURL},
		{"webhook_secret", change.WebhookSecret, &secrets.WebhookSecret},
		{"heartbeat_url", change.HeartbeatURL, &secrets.HeartbeatURL},
	} {
		if item.change != nil && *item.change != *item.value {
			*item.value = *item.change
			changed = append(changed, item.name)
		}
	}
	in := models.NotificationSettings{
		Enabled: req.Enabled, ChatID: req.ChatID,
		EmailEnabled: req.EmailEnabled, SMTPHost: req.SMTPHost, SMTPPort: req.SMTPPort, SMTPSecurity: req.SMTPSecurity,
		SMTPUsername: req.SMTPUsername, EmailFrom: req.EmailFrom, EmailTo: req.EmailTo,
		WebhookEnabled: req.WebhookEnabled, WebhookFormat: req.WebhookFormat,
		HeartbeatEnabled: req.HeartbeatEnabled,
		NodeOffline:      req.NodeOffline, NodeExpired: req.NodeExpired, Fail2BanBan: req.Fail2BanBan,
		FirewallChange: req.FirewallChange, QuotaExceeded: req.QuotaExceeded,
		DiskFull: req.DiskFull, MemoryHigh: req.MemoryHigh, CPUHigh: req.CPUHigh,
		RebootRequired: req.RebootRequired, SecurityUpdates: req.SecurityUpdates, WireGuardDown: req.WireGuardDown, WebDown: req.WebDown,
		DiskThreshold: req.DiskThreshold, MemoryThreshold: req.MemoryThreshold, CPUThreshold: req.CPUThreshold,
	}
	store.DescribeNotificationSecrets(&in, secrets)
	target := notify.Target{NotificationSettings: in, Secrets: secrets}
	for _, c := range []struct {
		name  string
		on    bool
		needs string
	}{
		{notify.ChannelTelegram, in.Enabled, "Telegram needs a chat_id and a bot token"},
		{notify.ChannelEmail, in.EmailEnabled, "email needs a mail server, a sender and a recipient, and a password when there is a user name"},
		{notify.ChannelWebhook, in.WebhookEnabled, "the webhook needs a URL"},
		{notify.ChannelHeartbeat, in.HeartbeatEnabled, "the sign of life needs the address of an outside monitor"},
	} {
		if c.on && !target.Complete(c.name) {
			errorWithCode(w, http.StatusBadRequest, "notifications_incomplete", c.needs)
			return
		}
	}
	if err := s.store.SaveNotificationSettings(r.Context(), in, change); err != nil {
		slog.Error("notification settings not saved", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to save the notification settings")
		return
	}
	slog.Info("notification settings changed", "telegram", in.Enabled, "email", in.EmailEnabled, "webhook", in.WebhookEnabled, "heartbeat", in.HeartbeatEnabled,
		"secrets_changed", strings.Join(changed, ","), "user", sessionUserID(r))
	jsonResponse(w, http.StatusOK, in)
}

func (s *Server) handleTestNotification(w http.ResponseWriter, r *http.Request) {
	if s.notifier == nil {
		errorWithCode(w, http.StatusServiceUnavailable, "notifications_disabled", "notifications are not configured on this server")
		return
	}
	var req NotificationTestRequest
	// No body: Telegram, as before there were other channels.
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		errorWithCode(w, http.StatusBadRequest, "invalid_request_body", "invalid request body")
		return
	}
	switch req.Channel {
	case "":
		req.Channel = notify.ChannelTelegram
	case notify.ChannelTelegram, notify.ChannelEmail, notify.ChannelWebhook, notify.ChannelHeartbeat:
	default:
		errorWithCode(w, http.StatusBadRequest, "invalid_channel", "channel must be telegram, email, webhook or heartbeat")
		return
	}
	settings, secrets, err := s.store.NotificationSettings(r.Context())
	if err != nil {
		slog.Error("notification settings not read", "error", err)
		errorResponse(w, http.StatusInternalServerError, "failed to read the notification settings")
		return
	}
	target := notify.Target{NotificationSettings: settings, Secrets: secrets}
	if !target.Complete(req.Channel) {
		errorWithCode(w, http.StatusBadRequest, "notifications_incomplete", "fill in and save this channel first")
		return
	}
	if err := s.notifier.SendTest(r.Context(), req.Channel, target); err != nil {
		// A channel's errors never contain its secret.
		errorWithCode(w, http.StatusBadGateway, req.Channel+"_failed", err.Error())
		return
	}
	jsonResponse(w, http.StatusOK, StatusMessageResponse{Status: "sent", Message: "test message sent"})
}

// firewallChangeMiddleware reports successful firewall changes (any
// non-GET request under /api/v1/firewall/ that answers 2xx).
func (s *Server) firewallChangeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.notifier == nil || r.Method == http.MethodGet || r.Method == http.MethodHead ||
			!strings.HasPrefix(r.URL.Path, "/api/v1/firewall/") {
			next.ServeHTTP(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		if rec.status < 200 || rec.status > 299 {
			return
		}
		who := "API key"
		if user, _ := sessionFrom(r); user != nil {
			who = user.Username
		}
		// Every change is news: the key is unique, so none is deduplicated.
		s.notifier.Notify(notify.Event{Kind: notify.FirewallChange, Key: strconv.FormatInt(time.Now().UnixNano(), 10),
			Text: fmt.Sprintf("🛡️ NovusGate: firewall changed by %s — %s %s", who, r.Method, r.URL.Path)})
	})
}
