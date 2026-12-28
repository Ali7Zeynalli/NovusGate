package notify

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/novusgate/novusgate/internal/shared/models"
)

func beatTarget(url string) Target {
	return Target{NotificationSettings: models.NotificationSettings{HeartbeatEnabled: true}, Secrets: models.NotificationSecrets{HeartbeatURL: url}}
}

func TestHeartbeatRequest(t *testing.T) {
	srv, got := hookServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			w.WriteHeader(http.StatusInternalServerError)
		} else if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/ping/TOPSECRET?status=up&msg=OK&ping=", http.StatusFound)
		} else if r.URL.Path != "/ping/TOPSECRET" || r.URL.RawQuery != "status=up&msg=OK&ping=" {
			w.WriteHeader(http.StatusNotFound)
		}
	})
	h := &Heartbeat{loopback: true}
	if err := h.Send(context.Background(), beatTarget(srv.URL+"/ping/TOPSECRET?status=up&msg=OK&ping="), Message{Host: "vpn1.example.com"}); err != nil {
		t.Fatal(err)
	}
	r := (*got)[0]
	if r.method != "GET" || r.body != "" || strings.Contains(strings.Join(r.header["User-Agent"], ""), "vpn1") {
		t.Fatalf("request = %+v", r)
	}
	// An address the monitor does not know is an error, without the address.
	err := h.Send(context.Background(), beatTarget(srv.URL+"/ping/WRONGSECRET"), Message{})
	if err == nil || !strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("unknown = %v", err)
	}
	for path, code := range map[string]string{"/broken": "500", "/moved": "302"} {
		if err := h.Send(context.Background(), beatTarget(srv.URL+path), Message{}); err == nil || !strings.Contains(err.Error(), code) {
			t.Fatalf("%s = %v", path, err)
		}
	}
	err = h.Send(context.Background(), beatTarget("http://127.0.0.1:1/TOPSECRET"), Message{})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("unreachable = %v", err)
	}
	// A monitor on the server itself would go down with it.
	if err := (&Heartbeat{}).Send(context.Background(), beatTarget(srv.URL), Message{}); err == nil || !strings.Contains(err.Error(), "server itself") {
		t.Fatalf("itself = %v", err)
	}
}

func TestBeatFollowsItsSwitchAndTheDatabase(t *testing.T) {
	ctx := context.Background()
	settings := models.NotificationSettings{HeartbeatEnabled: true}
	secrets := models.NotificationSecrets{HeartbeatURL: "https://hc.example.com/x"}
	var dbErr error
	n, telegram, _ := newNotifier(settings)
	monitor := &fakeSender{}
	n.Channels[ChannelHeartbeat] = monitor
	n.Settings = func(context.Context) (models.NotificationSettings, models.NotificationSecrets, error) {
		return settings, secrets, dbErr
	}
	beats := func(want int, why string) {
		t.Helper()
		n.Beat(ctx)
		if got := len(monitor.messages()); got != want {
			t.Fatalf("%s: %d beats, want %d", why, got, want)
		}
	}
	beats(1, "on") // also when no channel for messages is on
	beats(2, "again: no beat is dropped as a repeat")
	dbErr = errors.New("db down")
	beats(2, "database gone: silence is the alarm")
	dbErr = nil
	settings.HeartbeatEnabled = false
	beats(2, "off")
	settings.HeartbeatEnabled, secrets.HeartbeatURL = true, ""
	beats(2, "no address")

	secrets.HeartbeatURL = "https://hc.example.com/x"
	monitor.fail(errors.New("outside monitor answered 404 Not Found"))
	beats(2, "refused")
	if st := n.Status()[3]; st.Channel != ChannelHeartbeat || st.LastErrorAt == nil || st.LastSentAt == nil {
		t.Fatalf("status = %+v", st)
	}
	monitor.fail(nil)
	beats(3, "works again")
	if st := n.Status()[3]; st.LastErrorAt != nil {
		t.Fatalf("status = %+v", st)
	}

	// It is no channel for messages.
	settings.NodeOffline = true
	if got := n.Deliver(ctx, Event{Kind: NodeOffline, Key: "a", Text: "x"}); got != Off || len(monitor.messages()) != 3 || len(telegram.messages()) != 0 {
		t.Fatalf("a message went to the monitor: %v %v", got, monitor.messages())
	}
}

// A VPN server whose WireGuard does not run at all counts as down; one broken
// network among others does not blind the monitor.
func TestBeatStopsWithWireGuard(t *testing.T) {
	ctx := context.Background()
	n, _, _ := newNotifier(models.NotificationSettings{HeartbeatEnabled: true})
	monitor := &fakeSender{}
	n.Channels[ChannelHeartbeat] = monitor
	n.Settings = func(context.Context) (models.NotificationSettings, models.NotificationSecrets, error) {
		return models.NotificationSettings{HeartbeatEnabled: true}, models.NotificationSecrets{HeartbeatURL: "https://hc.example.com/x"}, nil
	}
	var hubs []Hub
	var dbErr error
	n.Hubs = func(context.Context) ([]Hub, error) { return hubs, dbErr }
	for i, c := range []struct {
		hubs  []Hub
		err   error
		beats int
		says  string
	}{
		{nil, nil, 1, ""}, // no network yet
		{[]Hub{{Up: true}, {Up: false}}, nil, 2, ""},
		{[]Hub{{Up: false}, {Up: false}}, nil, 2, "WireGuard does not run"},
		{[]Hub{{Up: true}}, errors.New("db down"), 2, "networks not read"},
		{[]Hub{{Up: false}, {Up: true}}, nil, 3, ""},
	} {
		hubs, dbErr = c.hubs, c.err
		n.Beat(ctx)
		st := n.Status()[3]
		if len(monitor.messages()) != c.beats || !strings.Contains(st.LastError, c.says) || (c.says == "") != (st.LastErrorAt == nil) {
			t.Fatalf("%d: %d beats, status %+v", i, len(monitor.messages()), st)
		}
	}
}
