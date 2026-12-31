package store

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/novusgate/novusgate/internal/shared/models"
	"github.com/novusgate/novusgate/internal/shared/secretbox"
)

func TestNotificationSettingsRoundTrip(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.db.ExecContext(ctx, "DELETE FROM notification_settings"); err != nil {
		t.Fatal(err)
	}

	// No row yet: disabled, every event switched on, no token.
	got, secrets, err := s.NotificationSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Enabled || got.TokenSet || secrets != (models.NotificationSecrets{}) || !got.NodeOffline || !got.FirewallChange {
		t.Fatalf("defaults = %+v", got)
	}

	tok := "123456:SECRET-TOKEN"
	in := DefaultNotificationSettings()
	in.Enabled, in.ChatID, in.NodeExpired = true, "-100200", false
	if err := s.SaveNotificationSettings(ctx, in, NotificationSecretChange{BotToken: &tok}); err != nil {
		t.Fatal(err)
	}
	got, secrets, err = s.NotificationSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || got.ChatID != "-100200" || !got.TokenSet || secrets.BotToken != tok || got.NodeExpired || !got.Fail2BanBan {
		t.Fatalf("saved = %+v", got)
	}

	// The token is stored sealed (with a box) or prefixed, never as given.
	var stored string
	if err := s.db.QueryRowContext(ctx, "SELECT bot_token_enc FROM notification_settings").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == tok || !strings.Contains(stored, ":") {
		t.Fatalf("stored token = %q", stored)
	}

	// nil keeps the token; other fields change.
	in.ChatID = "777"
	if err := s.SaveNotificationSettings(ctx, in, NotificationSecretChange{}); err != nil {
		t.Fatal(err)
	}
	got, secrets, _ = s.NotificationSettings(ctx)
	if got.ChatID != "777" || secrets.BotToken != tok {
		t.Fatalf("after keep = %+v", got)
	}
}

// The quota switch (P9c) defaults to on and round-trips.
func TestNotificationQuotaSwitch(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	s.db.ExecContext(ctx, "DELETE FROM notification_settings")
	got, _, err := s.NotificationSettings(ctx)
	if err != nil || !got.QuotaExceeded {
		t.Fatalf("default = %+v %v, want quota_exceeded on", got, err)
	}
	got.QuotaExceeded = false
	if err := s.SaveNotificationSettings(ctx, got, NotificationSecretChange{}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ = s.NotificationSettings(ctx); got.QuotaExceeded {
		t.Fatal("quota_exceeded must stay off")
	}
}

// Email, webhook and the server's own events (028).
func TestNotificationChannelsRoundTrip(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	box, err := secretbox.New(testMasterKey)
	if err != nil {
		t.Fatal(err)
	}
	old := s.box
	s.SetKeyBox(box)
	defer func() { // a sealed row cannot be read without this key
		s.SetKeyBox(old)
		s.db.ExecContext(ctx, "DELETE FROM notification_settings")
	}()
	s.db.ExecContext(ctx, "DELETE FROM notification_settings")
	got, _, err := s.NotificationSettings(ctx)
	if err != nil || got.EmailEnabled || got.WebhookEnabled || got.SMTPPort != 587 || got.SMTPSecurity != "starttls" ||
		got.DiskThreshold != 85 || !got.DiskFull || !got.SecurityUpdates || !got.WireGuardDown || !got.WebDown || got.EmailTo == nil {
		t.Fatalf("defaults = %+v %v", got, err)
	}
	password, hook, secret, beat := "p4ss", "https://hooks.example.com:8443/services/SECRET", "sign", "https://hc.example.com/ping/SECRET"
	in := got
	in.EmailEnabled, in.SMTPHost, in.SMTPPort, in.SMTPSecurity, in.SMTPUsername = true, "mail.example.com", 465, "tls", "bot"
	in.EmailFrom, in.EmailTo = "vpn@example.com", []string{"a@example.com", "b@example.com"}
	in.WebhookEnabled, in.WebhookFormat = true, "slack"
	in.HeartbeatEnabled = true
	in.DiskFull, in.MemoryHigh, in.CPUHigh, in.RebootRequired, in.SecurityUpdates = false, false, false, false, false
	in.WireGuardDown, in.WebDown = false, false
	in.DiskThreshold, in.MemoryThreshold, in.CPUThreshold = 70, 71, 72
	if err := s.SaveNotificationSettings(ctx, in, NotificationSecretChange{SMTPPassword: &password, WebhookURL: &hook, WebhookSecret: &secret, HeartbeatURL: &beat}); err != nil {
		t.Fatal(err)
	}
	got, secrets, err := s.NotificationSettings(ctx)
	if err != nil || secrets != (models.NotificationSecrets{SMTPPassword: password, WebhookURL: hook, WebhookSecret: secret, HeartbeatURL: beat}) {
		t.Fatalf("secrets = %+v %v", secrets, err)
	}
	in.SMTPPasswordSet, in.WebhookSecretSet, in.WebhookHost = true, true, "hooks.example.com:8443"
	in.HeartbeatHost = "hc.example.com"
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("saved = %+v\nwant    %+v", got, in)
	}
	var stored string
	s.db.QueryRowContext(ctx, "SELECT concat(smtp_password_enc, webhook_url_enc, webhook_secret_enc, heartbeat_url_enc) FROM notification_settings").Scan(&stored)
	if strings.Contains(stored, password) || strings.Contains(stored, "SECRET") {
		t.Fatalf("stored in the clear: %s", stored)
	}

	// Saving again changes the row. nil keeps a secret, an empty string removes it.
	in.WireGuardDown, in.WebDown, in.HeartbeatEnabled = true, true, false
	if err := s.SaveNotificationSettings(ctx, in, NotificationSecretChange{WebhookSecret: new(string)}); err != nil {
		t.Fatal(err)
	}
	if got, secrets, _ = s.NotificationSettings(ctx); !got.WireGuardDown || !got.WebDown || got.HeartbeatEnabled {
		t.Fatalf("saved again = %+v", got)
	}
	if secrets.WebhookSecret != "" || secrets.WebhookURL != hook || secrets.SMTPPassword != password || secrets.HeartbeatURL != beat {
		t.Fatalf("after removing one = %+v", secrets)
	}
}

// Each secret opens only from its own column.
func TestNotificationSecretsAreBoundToTheirColumn(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	box, err := secretbox.New(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	old := s.box
	s.SetKeyBox(box)
	defer func() {
		s.SetKeyBox(old)
		s.db.ExecContext(ctx, "DELETE FROM notification_settings")
	}()
	s.db.ExecContext(ctx, "DELETE FROM notification_settings")
	secret := "p4ss"
	if err := s.SaveNotificationSettings(ctx, DefaultNotificationSettings(), NotificationSecretChange{SMTPPassword: &secret}); err != nil {
		t.Fatal(err)
	}
	var stored string
	s.db.QueryRowContext(ctx, "SELECT smtp_password_enc FROM notification_settings").Scan(&stored)
	if !strings.HasPrefix(stored, "v2:") || strings.Contains(stored, secret) {
		t.Fatalf("stored = %q", stored)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE notification_settings SET webhook_url_enc = smtp_password_enc"); err != nil {
		t.Fatal(err)
	}
	if _, secrets, err := s.NotificationSettings(ctx); err == nil {
		t.Fatalf("a password opened as a webhook URL: %+v", secrets)
	}
}
