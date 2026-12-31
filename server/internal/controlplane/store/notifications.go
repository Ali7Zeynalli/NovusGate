package store

import (
	"context"
	"database/sql"
	"net/url"
	"strings"

	"github.com/novusgate/novusgate/internal/shared/models"
	"github.com/novusgate/novusgate/internal/shared/secretbox"
)

// Each sealed secret is bound to its column, so a node key (or another
// secret of this row) copied there does not open.
const (
	notificationTokenContext         = "notification_settings.bot_token"
	notificationSMTPPasswordContext  = "notification_settings.smtp_password"
	notificationWebhookURLContext    = "notification_settings.webhook_url"
	notificationWebhookSecretContext = "notification_settings.webhook_secret"
	notificationHeartbeatURLContext  = "notification_settings.heartbeat_url"
)

// NotificationSecretChange says what to do with each stored secret: nil
// keeps it, an empty string removes it, anything else replaces it.
type NotificationSecretChange struct {
	BotToken, SMTPPassword, WebhookURL, WebhookSecret, HeartbeatURL *string
}

// DefaultNotificationSettings: every channel off, every event on.
func DefaultNotificationSettings() models.NotificationSettings {
	return models.NotificationSettings{
		SMTPPort: 587, SMTPSecurity: "starttls", EmailTo: []string{}, WebhookFormat: "json",
		NodeOffline: true, NodeExpired: true, Fail2BanBan: true, FirewallChange: true, QuotaExceeded: true,
		DiskFull: true, MemoryHigh: true, CPUHigh: true, RebootRequired: true, SecurityUpdates: true, WireGuardDown: true, WebDown: true,
		DiskThreshold: 85, MemoryThreshold: 90, CPUThreshold: 90,
	}
}

// NotificationSettings returns the settings and the opened secrets. With no
// row yet it returns the defaults and no secrets.
func (s *Store) NotificationSettings(ctx context.Context) (models.NotificationSettings, models.NotificationSecrets, error) {
	out := DefaultNotificationSettings()
	var secrets models.NotificationSecrets
	var token, password, hookURL, hookSecret, beatURL sql.NullString
	var to string
	err := s.db.QueryRowContext(ctx, `
		SELECT enabled, chat_id, bot_token_enc,
			email_enabled, smtp_host, smtp_port, smtp_security, smtp_username, smtp_password_enc, email_from, email_to,
			webhook_enabled, webhook_url_enc, webhook_secret_enc, webhook_format,
			node_offline, node_expired, fail2ban_ban, firewall_change, quota_exceeded,
			disk_full, memory_high, cpu_high, reboot_required, security_updates,
			disk_threshold, memory_threshold, cpu_threshold, heartbeat_enabled, heartbeat_url_enc, wireguard_down, web_down
		FROM notification_settings WHERE id = 1`).Scan(
		&out.Enabled, &out.ChatID, &token,
		&out.EmailEnabled, &out.SMTPHost, &out.SMTPPort, &out.SMTPSecurity, &out.SMTPUsername, &password, &out.EmailFrom, &to,
		&out.WebhookEnabled, &hookURL, &hookSecret, &out.WebhookFormat,
		&out.NodeOffline, &out.NodeExpired, &out.Fail2BanBan, &out.FirewallChange, &out.QuotaExceeded,
		&out.DiskFull, &out.MemoryHigh, &out.CPUHigh, &out.RebootRequired, &out.SecurityUpdates,
		&out.DiskThreshold, &out.MemoryThreshold, &out.CPUThreshold, &out.HeartbeatEnabled, &beatURL, &out.WireGuardDown, &out.WebDown)
	if err == sql.ErrNoRows {
		return out, secrets, nil
	}
	if err != nil {
		return out, secrets, err
	}
	if to != "" {
		out.EmailTo = strings.Split(to, ",")
	}
	for _, item := range []struct {
		sealed  sql.NullString
		context string
		dst     *string
	}{
		{token, notificationTokenContext, &secrets.BotToken},
		{password, notificationSMTPPasswordContext, &secrets.SMTPPassword},
		{hookURL, notificationWebhookURLContext, &secrets.WebhookURL},
		{hookSecret, notificationWebhookSecretContext, &secrets.WebhookSecret},
		{beatURL, notificationHeartbeatURLContext, &secrets.HeartbeatURL},
	} {
		if !item.sealed.Valid || item.sealed.String == "" {
			continue
		}
		if *item.dst, err = secretbox.Open(s.box, item.sealed.String, item.context); err != nil {
			return out, models.NotificationSecrets{}, err
		}
	}
	DescribeNotificationSecrets(&out, secrets)
	return out, secrets, nil
}

// DescribeNotificationSecrets fills in what the settings say about the
// stored secrets: that there is one, and the host of the webhook and of the
// outside monitor.
func DescribeNotificationSecrets(out *models.NotificationSettings, secrets models.NotificationSecrets) {
	out.TokenSet = secrets.BotToken != ""
	out.SMTPPasswordSet = secrets.SMTPPassword != ""
	out.WebhookSecretSet = secrets.WebhookSecret != ""
	out.WebhookHost, out.HeartbeatHost = "", ""
	if u, err := url.Parse(secrets.WebhookURL); err == nil {
		out.WebhookHost = u.Host
	}
	if u, err := url.Parse(secrets.HeartbeatURL); err == nil {
		out.HeartbeatHost = u.Host
	}
}

// SaveNotificationSettings stores the settings and the changed secrets.
func (s *Store) SaveNotificationSettings(ctx context.Context, in models.NotificationSettings, change NotificationSecretChange) error {
	seal := func(v *string, context string) (sql.NullString, error) {
		if v == nil || *v == "" {
			return sql.NullString{}, nil
		}
		sealed, err := secretbox.Seal(s.box, *v, context)
		return sql.NullString{String: sealed, Valid: err == nil}, err
	}
	token, err := seal(change.BotToken, notificationTokenContext)
	if err != nil {
		return err
	}
	password, err := seal(change.SMTPPassword, notificationSMTPPasswordContext)
	if err != nil {
		return err
	}
	hookURL, err := seal(change.WebhookURL, notificationWebhookURLContext)
	if err != nil {
		return err
	}
	hookSecret, err := seal(change.WebhookSecret, notificationWebhookSecretContext)
	if err != nil {
		return err
	}
	beatURL, err := seal(change.HeartbeatURL, notificationHeartbeatURLContext)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO notification_settings
			(id, enabled, chat_id, bot_token_enc,
			email_enabled, smtp_host, smtp_port, smtp_security, smtp_username, smtp_password_enc, email_from, email_to,
			webhook_enabled, webhook_url_enc, webhook_secret_enc, webhook_format,
			node_offline, node_expired, fail2ban_ban, firewall_change, quota_exceeded,
			disk_full, memory_high, cpu_high, reboot_required, security_updates,
			disk_threshold, memory_threshold, cpu_threshold, heartbeat_enabled, heartbeat_url_enc, wireguard_down, web_down, updated_at)
		VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
			$16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $33, $34, $36, $37, NOW())
		ON CONFLICT (id) DO UPDATE SET
			enabled = EXCLUDED.enabled, chat_id = EXCLUDED.chat_id,
			bot_token_enc = CASE WHEN $29 THEN EXCLUDED.bot_token_enc ELSE notification_settings.bot_token_enc END,
			email_enabled = EXCLUDED.email_enabled, smtp_host = EXCLUDED.smtp_host, smtp_port = EXCLUDED.smtp_port,
			smtp_security = EXCLUDED.smtp_security, smtp_username = EXCLUDED.smtp_username,
			smtp_password_enc = CASE WHEN $30 THEN EXCLUDED.smtp_password_enc ELSE notification_settings.smtp_password_enc END,
			email_from = EXCLUDED.email_from, email_to = EXCLUDED.email_to,
			webhook_enabled = EXCLUDED.webhook_enabled,
			webhook_url_enc = CASE WHEN $31 THEN EXCLUDED.webhook_url_enc ELSE notification_settings.webhook_url_enc END,
			webhook_secret_enc = CASE WHEN $32 THEN EXCLUDED.webhook_secret_enc ELSE notification_settings.webhook_secret_enc END,
			webhook_format = EXCLUDED.webhook_format,
			node_offline = EXCLUDED.node_offline, node_expired = EXCLUDED.node_expired,
			fail2ban_ban = EXCLUDED.fail2ban_ban, firewall_change = EXCLUDED.firewall_change,
			quota_exceeded = EXCLUDED.quota_exceeded, disk_full = EXCLUDED.disk_full,
			memory_high = EXCLUDED.memory_high, cpu_high = EXCLUDED.cpu_high,
			reboot_required = EXCLUDED.reboot_required, security_updates = EXCLUDED.security_updates,
			disk_threshold = EXCLUDED.disk_threshold, memory_threshold = EXCLUDED.memory_threshold,
			cpu_threshold = EXCLUDED.cpu_threshold,
			heartbeat_enabled = EXCLUDED.heartbeat_enabled,
			heartbeat_url_enc = CASE WHEN $35 THEN EXCLUDED.heartbeat_url_enc ELSE notification_settings.heartbeat_url_enc END,
			wireguard_down = EXCLUDED.wireguard_down, web_down = EXCLUDED.web_down,
			updated_at = NOW()`,
		in.Enabled, in.ChatID, token,
		in.EmailEnabled, in.SMTPHost, in.SMTPPort, in.SMTPSecurity, in.SMTPUsername, password, in.EmailFrom, strings.Join(in.EmailTo, ","),
		in.WebhookEnabled, hookURL, hookSecret, in.WebhookFormat,
		in.NodeOffline, in.NodeExpired, in.Fail2BanBan, in.FirewallChange, in.QuotaExceeded,
		in.DiskFull, in.MemoryHigh, in.CPUHigh, in.RebootRequired, in.SecurityUpdates,
		in.DiskThreshold, in.MemoryThreshold, in.CPUThreshold,
		change.BotToken != nil, change.SMTPPassword != nil, change.WebhookURL != nil, change.WebhookSecret != nil,
		in.HeartbeatEnabled, beatURL, change.HeartbeatURL != nil, in.WireGuardDown, in.WebDown)
	return err
}
