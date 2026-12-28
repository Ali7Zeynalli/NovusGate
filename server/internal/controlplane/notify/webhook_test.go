package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/novusgate/novusgate/internal/shared/models"
)

type gotRequest struct {
	method string
	header http.Header
	body   string
}

func hookServer(t *testing.T, answer func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *[]gotRequest) {
	t.Helper()
	var got []gotRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, gotRequest{r.Method, r.Header, string(b)})
		if answer != nil {
			answer(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func hookTarget(url, format, secret string) Target {
	return Target{NotificationSettings: models.NotificationSettings{WebhookFormat: format},
		Secrets: models.NotificationSecrets{WebhookURL: url, WebhookSecret: secret}}
}

var hookMessage = Message{Kind: DiskFull, Text: "disk \"/\" is full", Host: "vpn1", Time: time.Unix(1700000000, 0)}

func TestWebhookFormatsAndSignature(t *testing.T) {
	srv, got := hookServer(t, nil)
	hook := &Webhook{loopback: true}
	for _, f := range []string{"json", "slack", "discord"} {
		if err := hook.Send(context.Background(), hookTarget(srv.URL+"/x", f, "s3cret"), hookMessage); err != nil {
			t.Fatal(f, err)
		}
	}
	var generic map[string]string
	if err := json.Unmarshal([]byte((*got)[0].body), &generic); err != nil {
		t.Fatal(err)
	}
	if generic["event"] != "disk_full" || generic["text"] != hookMessage.Text || generic["server"] != "vpn1" || generic["time"] != "2023-11-14T22:13:20Z" {
		t.Fatalf("json = %v", generic)
	}
	if (*got)[1].body != `{"text":"disk \"/\" is full"}` || (*got)[2].body != `{"content":"disk \"/\" is full"}` {
		t.Fatalf("slack = %s, discord = %s", (*got)[1].body, (*got)[2].body)
	}
	h := (*got)[0].header
	if (*got)[0].method != "POST" || h.Get("X-NovusGate-Timestamp") != "1700000000" ||
		h.Get("X-NovusGate-Signature") != Sign("s3cret", "1700000000", []byte((*got)[0].body)) {
		t.Fatalf("headers = %v", h)
	}
	// The documented recipe, computed with Python's hmac over "1.{}".
	if s := Sign("key", "1", []byte("{}")); s != "sha256=1ba6b8171186efc613e8bcc0cbdab2748f24984d7c5a84faa2637afa0e40d224" {
		t.Fatalf("signature = %s", s)
	}
	hook.Send(context.Background(), hookTarget(srv.URL, "json", ""), hookMessage)
	if (*got)[3].header.Get("X-NovusGate-Signature") != "" {
		t.Fatal("no secret, no signature")
	}
}

func TestWebhookErrors(t *testing.T) {
	hook := &Webhook{loopback: true}
	other, reached := hookServer(t, nil)
	srv, _ := hookServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(404)
		io.WriteString(w, "internal details")
	})
	err := hook.Send(context.Background(), hookTarget(srv.URL+"/services/TOPSECRET", "json", ""), hookMessage)
	if err == nil || !strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "TOPSECRET") || strings.Contains(err.Error(), "internal") {
		t.Fatalf("404 = %v", err)
	}
	if err := hook.Send(context.Background(), hookTarget(srv.URL+"/redirect", "json", ""), hookMessage); err == nil || len(*reached) != 0 {
		t.Fatalf("redirect = %v, followed %d", err, len(*reached))
	}
	err = hook.Send(context.Background(), hookTarget("http://127.0.0.1:1/TOPSECRET", "json", ""), hookMessage)
	if err == nil || strings.Contains(err.Error(), "TOPSECRET") {
		t.Fatalf("unreachable = %v", err)
	}
}

func TestWebhookURLRules(t *testing.T) {
	for _, ok := range []string{"https://hooks.example.com/a/b", "https://203.0.113.5/x", "http://10.20.0.5:9000/x", "http://192.168.1.4/", "http://100.64.1.1/", "http://n8n.lan/x"} {
		if err := ValidateWebhookURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ftp://x/y", "hooks.example.com", "https://", "https://user:pw@example.com/", "http://203.0.113.5/x",
		"https://127.0.0.1/", "http://[::1]:8080/", "https://169.254.169.254/latest", "http://[fe80::1]/", "https://0.0.0.0/", "http://[::ffff:127.0.0.1]/"} {
		if err := ValidateWebhookURL(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

// A name is judged by the address it leads to when the message is sent.
func TestWebhookNameLeadingToTheServerIsRefused(t *testing.T) {
	srv, got := hookServer(t, nil)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	if err := ValidateWebhookURL(url); err != nil {
		t.Fatal(err) // only the address decides
	}
	err := (&Webhook{}).Send(context.Background(), hookTarget(url, "json", ""), hookMessage)
	if err == nil || !strings.Contains(err.Error(), "server itself") || len(*got) != 0 {
		t.Fatalf("err = %v, requests %d", err, len(*got))
	}
}
