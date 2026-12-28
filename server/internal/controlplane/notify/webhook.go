package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"
)

// Webhook posts messages to a URL of the user.
type Webhook struct {
	loopback bool // tests listen on 127.0.0.1
}

// webhookAddr: not the server itself (its internal services listen there)
// and, without TLS, only a private address: the message names devices.
func webhookAddr(scheme string, a netip.Addr, loopback bool) error {
	if err := refuseAddr(a); err != nil {
		return err
	}
	if a.IsLoopback() && !loopback {
		return errors.New("a webhook to the server itself is not allowed; use its VPN address")
	}
	if scheme == "http" && !privateAddr(a) {
		return errors.New("http:// is allowed only for a private address; use https://")
	}
	return nil
}

// ValidateWebhookURL checks a webhook URL before it is stored. A name is
// checked again, by the address it leads to, whenever a message is sent.
func ValidateWebhookURL(raw string) error {
	_, err := parseWebhookURL(raw, false)
	return err
}

func parseWebhookURL(raw string, loopback bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || len(raw) > 2048 {
		return nil, errors.New("the webhook URL must be https://host/path (http:// only for a private address), without a user name")
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		if err := webhookAddr(u.Scheme, a.WithZone("").Unmap(), loopback); err != nil {
			return nil, err
		}
	}
	return u, nil
}

// webhookBody is the body in the chosen format. Slack's is also understood
// by Mattermost and other chats with "incoming webhooks".
func webhookBody(format string, m Message) []byte {
	var v any
	switch format {
	case "slack":
		v = map[string]string{"text": m.Text}
	case "discord":
		v = map[string]string{"content": m.Text}
	default:
		v = struct {
			Event  Kind   `json:"event"`
			Text   string `json:"text"`
			Server string `json:"server"`
			Time   string `json:"time"`
		}{m.Kind, m.Text, m.Host, m.Time.UTC().Format(time.RFC3339)}
	}
	b, _ := json.Marshal(v)
	return b
}

// Sign is the signature of a body: the receiver computes the same over
// "<timestamp>.<body>" and compares.
func Sign(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Send posts the message. A redirect is an error: it would carry the
// message to an address nobody checked. The answer's body is not repeated.
func (w *Webhook) Send(ctx context.Context, to Target, m Message) error {
	u, err := parseWebhookURL(to.Secrets.WebhookURL, w.loopback)
	if err != nil {
		return fmt.Errorf("webhook: %w", err)
	}
	body := webhookBody(to.WebhookFormat, m)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("webhook: invalid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "NovusGate")
	if to.Secrets.WebhookSecret != "" {
		ts := strconv.FormatInt(m.Time.Unix(), 10)
		req.Header.Set("X-NovusGate-Timestamp", ts)
		req.Header.Set("X-NovusGate-Signature", Sign(to.Secrets.WebhookSecret, ts, body))
	}
	client := &http.Client{
		// No proxy from the environment and no kept connections: a message is rare.
		Transport: &http.Transport{
			DialContext:         dialer(func(a netip.Addr) error { return webhookAddr(u.Scheme, a, w.loopback) }).DialContext,
			TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook unreachable: %s", withoutURL(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook answered %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	return nil
}
