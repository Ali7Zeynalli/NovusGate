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

// outboundAddr says why a request must not go to an address: not to the
// server itself (its internal services listen there) and, without TLS, only
// to a private address: the message names devices.
func outboundAddr(scheme string, a netip.Addr, loopback bool) error {
	if err := refuseAddr(a); err != nil {
		return err
	}
	if a.IsLoopback() && !loopback {
		return errors.New("an address of the server itself (localhost) is not allowed")
	}
	if scheme == "http" && !privateAddr(a) {
		return errors.New("http:// is allowed only for a private address; use https://")
	}
	return nil
}

// ValidateURL checks the URL of a webhook or an outside monitor before it is
// stored. A name is checked again, by the address it leads to, whenever a
// request is made.
func ValidateURL(raw string) error {
	_, err := parseOutboundURL(raw, false)
	return err
}

func parseOutboundURL(raw string, loopback bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || len(raw) > 2048 {
		return nil, errors.New("the URL must be https://host/path (http:// only for a private address), without a user name")
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		if err := outboundAddr(u.Scheme, a.WithZone("").Unmap(), loopback); err != nil {
			return nil, err
		}
	}
	return u, nil
}

// Outbound checks an address of the user and returns the client that may ask
// for it, under the rules of a webhook: not the server itself, http:// only
// to a private address, no redirects. loopback is for tests.
func Outbound(raw string, loopback bool) (*url.URL, *http.Client, error) {
	u, err := parseOutboundURL(raw, loopback)
	if err != nil {
		return nil, nil, err
	}
	return u, outboundClient(u.Scheme, loopback), nil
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
	u, err := parseOutboundURL(to.Secrets.WebhookURL, w.loopback)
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
	resp, err := outboundClient(u.Scheme, w.loopback).Do(req)
	if err != nil {
		return fmt.Errorf("webhook unreachable: %s", WithoutURL(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook answered %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	return nil
}

// outboundClient makes requests to an address of the user: no proxy from
// the environment, no kept connections (a request is rare), no redirects.
func outboundClient(scheme string, loopback bool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext:         dialer(func(a netip.Addr) error { return outboundAddr(scheme, a, loopback) }).DialContext,
			TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
