package rest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/novusgate/novusgate/internal/controlplane/otlp"
	"github.com/novusgate/novusgate/internal/controlplane/store"
	"github.com/novusgate/novusgate/internal/shared/models"
	"github.com/novusgate/novusgate/internal/wireguard"
)

// newMonitoringServer is a server with two networks: wg66 runs with one
// device online, wg68 is down.
func newMonitoringServer(t *testing.T) (*Server, contractSeed, *hostStub) {
	t.Helper()
	s, st, host := newContractServer(t)
	seed := seedContract(t, st)
	ctx := context.Background()
	reset := func() {
		st.SetPrometheusToken(ctx, "")
		st.SaveMonitoringSettings(ctx, store.MonitoringChange{OTLP: store.ServiceChange{Headers: new(string)}, Logs: store.ServiceChange{Headers: new(string)}})
	}
	reset()
	// The stored status is online although its interface is down.
	if err := st.CreateNode(ctx, &models.Node{NetworkID: seed.empty.ID, Name: "contract-stale", VirtualIP: []byte{10, 68, 0, 3},
		PublicKey: strings.Repeat("Z", 43) + "=", Labels: map[string]string{}, Status: models.NodeStatusOnline}); err != nil {
		t.Fatal(err)
	}
	interfaceUp = func(name string) bool { return name == "wg66" }
	origDev, origPeers, origNow := readNetDev, livePeers, metricsNow
	readNetDev = func() (string, error) {
		return "  wg66: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n eth0: 9 1 0 0 0 0 0 0 9 1 0 0 0 0 0 0\n", nil
	}
	livePeers = func(_ *Server, id string) (map[string]wireguard.PeerStatus, error) {
		if id != seed.network.ID {
			t.Errorf("peers of an interface that is down were asked for")
		}
		return map[string]wireguard.PeerStatus{seed.node.PublicKey: {PublicKey: seed.node.PublicKey, Endpoint: "203.0.113.77:4444",
			LatestHandshakeTime: time.Now().Unix(), TransferRx: 300, TransferTx: 400}}, nil
	}
	t.Cleanup(func() { readNetDev, livePeers, metricsNow = origDev, origPeers, origNow; reset() })
	host.out["fail2ban-client --version"] = "Fail2Ban v1.0.2"
	host.out["fail2ban-client status"] = "Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n"
	host.out["fail2ban-client status sshd"] = "Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t1\n|  `- Total failed:\t9\n`- Actions\n   |- Currently banned:\t2\n   |- Total banned:\t7\n   `- Banned IP list:\t192.0.2.1 192.0.2.2\n"
	return s, seed, host
}

func scrape(s *Server, token, remote string, header ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", metricsPath, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

func monitoring(t *testing.T, rec *httptest.ResponseRecorder) MonitoringResponse {
	t.Helper()
	var out MonitoringResponse
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func newPrometheusToken(t *testing.T, s *Server) string {
	t.Helper()
	var out PrometheusTokenResponse
	rec := callAs(t, s, "POST", "/api/v1/monitoring/prometheus/token", "", true)
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !strings.HasPrefix(out.Token, "ngm_") || len(out.Token) < 40 {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
	return out.Token
}

const (
	inVPN    = "10.66.0.3:40000"
	settings = "/api/v1/monitoring/settings"
)

func TestMetricsAccess(t *testing.T) {
	s, _, _ := newMonitoringServer(t)
	origKey := apiKey
	apiKey = "the-panel-key" // Prometheus does not have it
	t.Cleanup(func() { apiKey = origKey })
	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, req)
		return rec
	}

	if rec := scrape(s, "anything", inVPN); rec.Code != 404 {
		t.Fatalf("off by default: %d", rec.Code)
	}
	if rec := call("PUT", settings, `{"prometheus_enabled":true}`); rec.Code != 400 || !strings.Contains(rec.Body.String(), "monitoring_token_required") {
		t.Fatalf("switched on without a token: %d %s", rec.Code, rec.Body)
	}
	var made PrometheusTokenResponse
	json.Unmarshal(call("POST", "/api/v1/monitoring/prometheus/token", "").Body.Bytes(), &made)
	if rec := scrape(s, made.Token, inVPN); rec.Code != 404 {
		t.Fatalf("a token alone must not open it: %d", rec.Code)
	}
	if got := monitoring(t, call("PUT", settings, `{"prometheus_enabled":true}`)); !got.PrometheusEnabled || !got.PrometheusTokenSet || got.PrometheusTokenAt == nil || got.DeviceMetrics {
		t.Fatalf("settings = %+v", got)
	}

	for _, c := range []struct {
		name, token, remote string
		header              []string
		want                int
		reason              string
	}{
		{"wrong token", made.Token + "x", inVPN, nil, 401, refusedToken},
		{"no token", "", inVPN, nil, 401, refusedToken},
		{"a panel session", adminToken, inVPN, nil, 401, refusedToken},
		{"from the internet", made.Token, "198.51.100.9:1", nil, 403, refusedNotVPN},
		{"the internet claims a VPN address", made.Token, "198.51.100.9:1", []string{"X-Real-IP", "10.66.0.3"}, 403, refusedNotVPN},
		{"the internet through nginx", made.Token, "127.0.0.1:1", []string{"X-Real-IP", "198.51.100.9"}, 403, refusedNotVPN},
	} {
		rec := scrape(s, c.token, c.remote, c.header...)
		if rec.Code != c.want || strings.Contains(rec.Body.String(), "novusgate_") {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
		if got := monitoring(t, call("GET", settings, "")); got.LastRefused != c.reason || got.LastRefusedAt == nil || got.LastReadAt != nil {
			t.Errorf("%s: panel shows %+v", c.name, got)
		}
	}
	for name, remote := range map[string]string{"a device": inVPN, "the other network": "10.68.0.9:1", "an agent on the server": "127.0.0.1:1"} {
		if rec := scrape(s, made.Token, remote); rec.Code != 200 || rec.Header().Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	scrape(s, made.Token, inVPN)
	if got := monitoring(t, call("GET", settings, "")); got.LastReadFrom != "10.66.0.3" || got.LastReadAt == nil || got.LastRefused != "" {
		t.Errorf("after a read the panel shows %+v", got)
	}

	// The token counts as a Bearer token only.
	req := httptest.NewRequest("GET", metricsPath, nil)
	req.Header.Set("Authorization", made.Token)
	req.RemoteAddr = inVPN
	bare := httptest.NewRecorder()
	if s.router.ServeHTTP(bare, req); bare.Code != 401 {
		t.Errorf("a token without Bearer: %d", bare.Code)
	}

	// The token opens nothing else, and a new one ends it.
	req = httptest.NewRequest("GET", "/api/v1/networks", nil)
	req.Header.Set("Authorization", "Bearer "+made.Token)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	if s.router.ServeHTTP(rec, req); rec.Code != 401 {
		t.Errorf("the token read the networks: %d", rec.Code)
	}
	call("POST", "/api/v1/monitoring/prometheus/token", "")
	if rec := scrape(s, made.Token, inVPN); rec.Code != 401 {
		t.Errorf("the old token still works: %d", rec.Code)
	}
	if rec := call("GET", settings, ""); strings.Contains(rec.Body.String(), "ngm_") || strings.Contains(rec.Body.String(), hashToken(made.Token)) {
		t.Errorf("the settings tell the token: %s", rec.Body)
	}
}

func TestMonitoringIsForAdmins(t *testing.T) {
	s, st, _ := newContractServer(t)
	operator := roleSession(t, st, "contract-mon-op", "operator")
	for _, c := range [][3]string{{"GET", settings, ""}, {"PUT", settings, `{}`}, {"POST", "/api/v1/monitoring/prometheus/token", ""}, {"POST", "/api/v1/monitoring/otlp/test", ""}, {"POST", "/api/v1/monitoring/logs/test", ""}} {
		if rec := callWith(t, s, operator, c[0], c[1], c[2]); rec.Code != http.StatusForbidden {
			t.Errorf("operator %s %s: %d", c[0], c[1], rec.Code)
		}
	}
}

func TestMetricsTellTheNumbers(t *testing.T) {
	s, seed, _ := newMonitoringServer(t)
	token := newPrometheusToken(t, s)
	monitoring(t, callAs(t, s, "PUT", settings, `{"prometheus_enabled":true}`, true))
	body := scrape(s, token, inVPN).Body.String()
	for _, want := range []string{
		`novusgate_network_up{network="contract-net",interface="wg66"} 1`,
		`novusgate_network_up{network="contract-zempty",interface="wg68"} 0`,
		`novusgate_network_devices{network="contract-net",interface="wg66",status="online"} 1`,
		`novusgate_network_devices{network="contract-net",interface="wg66",status="expired"} 0`,
		`novusgate_network_devices{network="contract-zempty",interface="wg68",status="online"} 0`,
		`novusgate_network_devices{network="contract-zempty",interface="wg68",status="offline"} 1`,
		`novusgate_network_receive_bytes_total{network="contract-net",interface="wg66"} 1000`,
		`novusgate_network_transmit_bytes_total{network="contract-net",interface="wg66"} 2000`,
		"novusgate_fail2ban_up 1", `novusgate_fail2ban_banned{jail="sshd"} 2`, `novusgate_fail2ban_bans_total{jail="sshd"} 7`,
		`novusgate_build_info{version="`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(body, "novusgate_device_") || strings.Contains(body, seed.node.Name) || strings.Contains(body, "eth0") {
		t.Errorf("device numbers without the switch:\n%s", body)
	}

	// Switched on it applies at once, also to a reading that is still fresh.
	monitoring(t, callAs(t, s, "PUT", settings, `{"prometheus_enabled":true,"device_metrics":true}`, true))
	body = scrape(s, token, inVPN).Body.String()
	for _, want := range []string{
		`novusgate_device_up{network="contract-net",interface="wg66",device="contract-node"} 1`,
		`novusgate_device_up{network="contract-zempty",interface="wg68",device="contract-stale"} 0`,
		`novusgate_device_receive_bytes_total{network="contract-net",interface="wg66",device="contract-node"} 300`,
		`novusgate_device_transmit_bytes_total{network="contract-net",interface="wg66",device="contract-node"} 400`,
		`novusgate_device_last_seen_timestamp_seconds{network="contract-net",interface="wg66",device="contract-node"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	// No key, no address: not of a device, not of a banned one.
	for _, secret := range []string{seed.node.PublicKey, seed.network.ServerPublicKey, "203.0.113", "192.0.2", "10.66.0"} {
		if strings.Contains(body, secret) {
			t.Errorf("the metrics tell %s", secret)
		}
	}
}

func TestMetricsAreSharedAndFailHonestly(t *testing.T) {
	s, _, _ := newMonitoringServer(t)
	now := time.Now()
	metricsNow = func() time.Time { return now }
	token := newPrometheusToken(t, s)
	monitoring(t, callAs(t, s, "PUT", settings, `{"prometheus_enabled":true}`, true))
	asked := 0
	peers := livePeers
	livePeers = func(s *Server, id string) (map[string]wireguard.PeerStatus, error) { asked++; return peers(s, id) }
	scrape(s, token, inVPN)
	now = now.Add(4 * time.Second)
	scrape(s, token, inVPN)
	if asked != 1 {
		t.Errorf("two reads within 5 s asked the host %d times", asked)
	}
	now = now.Add(2 * time.Second)
	scrape(s, token, inVPN)
	if asked != 2 {
		t.Errorf("an old reading was given again (asked %d times)", asked)
	}

	// Numbers that cannot be read are not replaced by old or empty ones.
	livePeers = func(*Server, string) (map[string]wireguard.PeerStatus, error) { return nil, errors.New("wg: timeout") }
	now = now.Add(time.Minute)
	if rec := scrape(s, token, inVPN); rec.Code != 500 || strings.Contains(rec.Body.String(), "wg: timeout") || strings.Contains(rec.Body.String(), "novusgate_") {
		t.Errorf("failed reading: %d %s", rec.Code, rec.Body)
	}
	if got := monitoring(t, callAs(t, s, "GET", settings, "", true)); !strings.Contains(got.LastFailure, "wg: timeout") || got.LastFailedAt == nil {
		t.Errorf("the panel shows %+v", got)
	}
	livePeers = peers
	counters := readNetDev
	readNetDev = func() (string, error) { return "", errors.New("no counters") }
	now = now.Add(time.Second)
	if rec := scrape(s, token, inVPN); rec.Code != 500 {
		t.Errorf("without the interface counters: %d %s", rec.Code, rec.Body)
	}
	readNetDev = counters
	now = now.Add(time.Second)
	scrape(s, token, inVPN)
	if got := monitoring(t, callAs(t, s, "GET", settings, "", true)); got.LastFailure != "" {
		t.Errorf("a good read must clear the failure: %+v", got)
	}
}

func TestOTLPSettings(t *testing.T) {
	s, _, _ := newMonitoringServer(t)
	put := func(body string) *httptest.ResponseRecorder { return callAs(t, s, "PUT", settings, body, true) }
	for body, code := range map[string]string{
		`{"otlp_enabled":true}`:                       "otlp_url_required",
		`{"otlp_enabled":true,"otlp_url":"  "}`:       "otlp_url_required",
		`{"otlp_url":"http://203.0.113.9:4318"}`:      "invalid_otlp_url",
		`{"otlp_url":"https://127.0.0.1"}`:            "invalid_otlp_url",
		`{"otlp_headers":"just-a-key"}`:               "invalid_otlp_headers",
		`{"otlp_headers":"Content-Type: just-a-key"}`: "invalid_otlp_headers",
	} {
		if rec := put(body); rec.Code != 400 || !strings.Contains(rec.Body.String(), code) || strings.Contains(rec.Body.String(), "just-a-key") {
			t.Errorf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := callAs(t, s, "POST", "/api/v1/monitoring/otlp/test", "", true); rec.Code != 400 {
		t.Errorf("a test without an address: %d", rec.Code)
	}

	// No token is needed for sending; the values are never returned.
	rec := put(`{"otlp_enabled":true,"otlp_url":"https://otlp.example.com/otlp","otlp_headers":"Authorization: Basic key-12345\nX-Scope: vpn"}`)
	got := monitoring(t, rec)
	if !got.OTLPEnabled || got.PrometheusEnabled || got.OTLPURL != "https://otlp.example.com/otlp/v1/metrics" || strings.Join(got.OTLPHeaderNames, ",") != "Authorization,X-Scope" || got.ServerName == "" || !got.OTLPHeadersSet {
		t.Errorf("saved = %+v", got)
	}
	if strings.Contains(rec.Body.String(), "key-12345") {
		t.Errorf("the key was returned: %s", rec.Body)
	}
	assertMatchesSpec(t, s, "PUT", settings, rec)

	// The stored key goes to the service it was entered for, no other.
	if rec := put(`{"otlp_enabled":true,"otlp_url":"https://evil.example"}`); rec.Code != 400 || !strings.Contains(rec.Body.String(), "otlp_headers_required") {
		t.Errorf("another service gets the key: %d %s", rec.Code, rec.Body)
	}
	if got := monitoring(t, put(`{"otlp_enabled":true,"otlp_url":"https://OTLP.example.com/v2"}`)); len(got.OTLPHeaderNames) != 2 {
		t.Errorf("another path of the same service lost the headers: %+v", got)
	}
	if got := monitoring(t, put(`{"otlp_enabled":true,"otlp_url":"https://other.example","otlp_headers":""}`)); len(got.OTLPHeaderNames) != 0 || got.OTLPHeadersSet {
		t.Errorf("headers not removed: %+v", got)
	}
}

func TestMetricsPush(t *testing.T) {
	s, seed, _ := newMonitoringServer(t)
	ctx := context.Background()
	now := time.Now()
	metricsNow = func() time.Time { return now }
	origSend, origName := sendOTLP, serverName
	t.Cleanup(func() { sendOTLP, serverName = origSend, origName })
	serverName = func() string { return "vpn1" }
	var fail error
	sent, to, message := 0, "", ""
	var with []otlp.Header
	sendOTLP = func(_ context.Context, signal otlp.Signal, url string, h []otlp.Header, m []byte) error {
		if signal != otlp.Metrics {
			t.Errorf("the numbers go out as %+v", signal)
		}
		sent, to, with, message = sent+1, url, h, string(m)
		return fail
	}
	tick := func() { now = now.Add(time.Minute); s.pushTick(ctx) }

	if tick(); sent != 0 {
		t.Fatal("sent although it is off")
	}
	monitoring(t, callAs(t, s, "PUT", settings, `{"otlp_url":"https://otlp.example.com","otlp_headers":"api-key: k"}`, true))
	if tick(); sent != 0 {
		t.Fatal("sent although only the address is saved")
	}
	if rec := callAs(t, s, "POST", "/api/v1/monitoring/otlp/test", "", true); rec.Code != 200 || sent != 1 {
		t.Errorf("test of a module that is off: %d %s", rec.Code, rec.Body)
	}
	monitoring(t, callAs(t, s, "PUT", settings, `{"otlp_enabled":true,"otlp_url":"https://otlp.example.com"}`, true))
	tick()
	if sent != 2 || to != "https://otlp.example.com/v1/metrics" || len(with) != 1 || with[0] != (otlp.Header{Name: "api-key", Value: "k"}) {
		t.Errorf("sent %d times to %q with %q", sent, to, with)
	}
	if !strings.Contains(message, "novusgate_network_up") || !strings.Contains(message, "vpn1") || strings.Contains(message, seed.node.Name) {
		t.Errorf("message = %q", message)
	}
	monitoring(t, callAs(t, s, "PUT", settings, `{"otlp_enabled":true,"device_metrics":true,"otlp_url":"https://otlp.example.com"}`, true))
	if tick(); !strings.Contains(message, seed.node.Name) || strings.Contains(message, seed.node.PublicKey) {
		t.Errorf("device numbers: %q", message)
	}

	show := func() MonitoringResponse { return monitoring(t, callAs(t, s, "GET", settings, "", true)) }
	if got := show(); got.OTLPLastSentAt == nil || !got.OTLPLastSentAt.Equal(now.UTC().Truncate(0)) || got.OTLPLastFailure != "" {
		t.Errorf("after sending: %+v", got)
	}
	fail = errors.New("refused (401)")
	tick()
	if got := show(); got.OTLPLastFailure != "refused (401)" || got.OTLPLastFailedAt == nil || got.OTLPLastSentAt == nil {
		t.Errorf("after a failure: %+v", got)
	}
	if rec := callAs(t, s, "POST", "/api/v1/monitoring/otlp/test", "", true); rec.Code != 502 || !strings.Contains(rec.Body.String(), "refused (401)") {
		t.Errorf("failed test: %d %s", rec.Code, rec.Body)
	}
	fail = nil
	if tick(); show().OTLPLastFailure != "" {
		t.Error("a sending that worked must clear the failure")
	}

	// How the old address answered says nothing about a new one, not even
	// when its answer comes after the change.
	change := func(body string) { monitoring(t, callAs(t, s, "PUT", settings, body, true)) }
	fail = errors.New("refused (401)")
	tick()
	change(`{"otlp_enabled":true,"otlp_url":"https://otlp.example.com"}`) // only the device numbers
	if show().OTLPLastFailure == "" {
		t.Error("the failure vanished although the service is the same")
	}
	change(`{"otlp_enabled":true,"otlp_url":"https://new.example","otlp_headers":"api-key: k2"}`)
	if got := show(); got.OTLPLastFailure != "" || got.OTLPLastSentAt != nil {
		t.Errorf("a new address shows how the old one answered: %+v", got)
	}
	send := sendOTLP
	sendOTLP = func(context.Context, otlp.Signal, string, []otlp.Header, []byte) error {
		change(`{"otlp_enabled":true,"otlp_url":"https://new.example","otlp_headers":"api-key: k3"}`)
		return fail
	}
	if tick(); show().OTLPLastFailure != "" {
		t.Error("the new key shows the answer to the old one")
	}
	sendOTLP = send
	if tick(); show().OTLPLastFailure == "" {
		t.Error("the next failure is not shown")
	}
	change(`{"otlp_url":"https://new.example"}`)
	if got := show(); got.OTLPLastFailure != "" {
		t.Errorf("switched off and still failing: %+v", got)
	}
	change(`{"otlp_enabled":true,"otlp_url":"https://new.example"}`)
	fail = nil

	// A closed browser does not cut a test off, and a silent service is told
	// before the API's own write timeout.
	var cut error
	var left time.Duration
	gone, closeBrowser := context.WithCancel(ctx)
	sendOTLP = func(ctx context.Context, _ otlp.Signal, _ string, _ []otlp.Header, _ []byte) error {
		closeBrowser()
		until, _ := ctx.Deadline()
		cut, left = ctx.Err(), time.Until(until)
		return nil
	}
	req := httptest.NewRequest("POST", "/api/v1/monitoring/otlp/test", nil).WithContext(gone)
	s.handleTestOTLP(httptest.NewRecorder(), req)
	if cut != nil || left <= 0 || left >= 15*time.Second {
		t.Errorf("test with a closed browser: %v, %v left", cut, left)
	}
	sendOTLP = func(context.Context, otlp.Signal, string, []otlp.Header, []byte) error { sent++; return nil }

	// Headers sealed with another master key: nothing is sent without them.
	before := sent
	if err := s.PushMetrics(ctx, store.MonitoringSettings{OTLP: store.MonitoringService{URL: "https://otlp.example.com", HeadersLost: true}}); !errors.Is(err, errHeadersLost) || sent != before {
		t.Errorf("sent without the headers that were lost: %v", err)
	}
	if got := s.monitoringResponse(store.MonitoringSettings{OTLP: store.MonitoringService{HeadersLost: true}}); !got.OTLPHeadersSet || len(got.OTLPHeaderNames) != 0 {
		t.Errorf("lost headers: %+v", got)
	}

	if _, bad := monitoringChange(MonitoringRequest{OTLPURL: "https://other.example"},
		store.MonitoringSettings{OTLP: store.MonitoringService{URL: "https://otlp.example.com/v1/metrics", HeadersLost: true}}); bad == nil || bad.code != "otlp_headers_required" {
		t.Errorf("another service gets the lost headers once they can be opened again: %+v", bad)
	}

	// Numbers that cannot be read are not sent.
	before = sent
	livePeers = func(*Server, string) (map[string]wireguard.PeerStatus, error) { return nil, errors.New("wg: timeout") }
	if tick(); sent != before || !strings.Contains(show().OTLPLastFailure, "wg: timeout") {
		t.Errorf("sent %d, panel %+v", sent-before, show())
	}
}
