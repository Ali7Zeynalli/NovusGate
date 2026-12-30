package rest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/novusgate/novusgate/internal/controlplane/firewall"
	"github.com/novusgate/novusgate/internal/controlplane/store"
	"github.com/novusgate/novusgate/internal/netctl/nft"
	"github.com/novusgate/novusgate/internal/shared/models"
	"github.com/novusgate/novusgate/internal/wireguard"
)

// recRunner is a fake host: it records nft scripts instead of loading them.
type recRunner struct {
	mu      sync.Mutex
	applied []string
}

func (r *recRunner) Run(stdin, name string, args ...string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cmd := strings.Join(append([]string{name}, args...), " ")
	switch cmd {
	case "nft -f -":
		r.applied = append(r.applied, stdin)
	case "nft list table inet novusgate":
		return "table inet novusgate {\n}\n", nil
	case "nft -a list table inet novusgate":
		return "table inet novusgate { # handle 1\n\tchain input { # handle 2\n" +
			"\t\tcounter packets 9 bytes 540 comment \"default drop\" # handle 3\n\t}\n}\n", nil
	case "nft -j list table inet novusgate":
		return `{"nftables":[{"set":{"name":"dropped_v4","timeout":3600,"elem":[{"elem":{"val":"203.0.113.50","expires":3540}}]}}]}`, nil
	}
	return "", nil
}

func (r *recRunner) last() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.applied) == 0 {
		return ""
	}
	return r.applied[len(r.applied)-1]
}

type recTimer struct{ active bool }

func (t *recTimer) Arm(string, time.Duration) error { t.active = true; return nil }
func (t *recTimer) Disarm() error                   { t.active = false; return nil }
func (t *recTimer) Active() (bool, error)           { return t.active, nil }

// newEngineServer builds a Server on TEST_DATABASE_URL with an engine whose
// host is faked. The firewall tables are emptied first.
func newEngineServer(t *testing.T, mode firewall.Mode) (*Server, *recRunner) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set TEST_DATABASE_URL to run database tests (scripts/test-with-postgres.sh)")
	}
	st, err := store.New(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.SetVPNPool(ctx, "10.0.0.0/8"); err != nil { // like newContractServer
		t.Fatal(err)
	}
	if err := st.ResetFirewallHostRules(ctx); err != nil {
		t.Fatal(err)
	}
	forwards, _ := st.ListFirewallForwards(ctx)
	for _, f := range forwards {
		st.DeleteFirewallForward(ctx, f.ID)
	}

	// Never touch the machine running the tests.
	origClear, origPeers := clearLegacyVPNRules, adminPeers
	clearLegacyVPNRules = func(*Server) error { return nil }
	adminPeers = func() (map[string]wireguard.PeerStatus, error) { return nil, nil }
	t.Cleanup(func() { clearLegacyVPNRules, adminPeers = origClear, origPeers })
	origCheck, origCutover := checkFirewallHost, cutoverIptables
	checkFirewallHost = func() error { return nil }
	cutoverIptables = func() (int, error) { return 0, nil }
	t.Cleanup(func() { checkFirewallHost, cutoverIptables = origCheck, origCutover })

	r := &recRunner{}
	applier := &nft.SafeApplier{
		Exec: nft.Executor{Runner: r}, Timer: &recTimer{}, Timeout: time.Minute, Grace: 15 * time.Second,
		Now:       time.Now,
		AfterFunc: func(time.Duration, func()) func() bool { return func() bool { return true } },
	}
	s := &Server{store: st, router: mux.NewRouter(), managers: map[string]*wireguard.Manager{},
		peerActivity: map[string]*PeerActivity{}}
	s.setupRoutes()
	e := &firewall.Engine{
		Mode: mode, Store: st, Applier: applier, Now: time.Now,
		Detect: func() (firewall.HostInfo, error) {
			return firewall.HostInfo{SSHPorts: []uint16{22}, Egress: "eth0"}, nil
		},
		Persist: func(string) error { return nil },
	}
	e.MarkReady()
	s.SetFirewall(e)
	adminToken = testSession(t, st, "engine-admin")
	t.Cleanup(func() {
		if u, _ := st.GetUserByUsername(context.Background(), "engine-admin"); u != nil {
			st.DeleteUser(context.Background(), u.ID)
		}
	})
	return s, r
}

func call(t *testing.T, s *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.200:5555" // the operator
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

func inputRules(t *testing.T, s *Server) FirewallStatus {
	t.Helper()
	rec := call(t, s, "GET", "/api/v1/firewall/host/rules", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET rules = %d %s", rec.Code, rec.Body)
	}
	var st FirewallStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func findRule(st FirewallStatus, proto, port string) (FirewallRule, bool) {
	for _, c := range st.Chains {
		for _, r := range c.Rules {
			if r.Protocol == proto && r.Port == port {
				return r, true
			}
		}
	}
	return FirewallRule{}, false
}

func TestLegacyPortEndpointsInNftMode(t *testing.T) {
	s, r := newEngineServer(t, firewall.ModeNft)

	if rec := call(t, s, "POST", "/api/v1/firewall/host/port/open", `{"port":443,"protocol":"both"}`); rec.Code != 200 {
		t.Fatalf("open = %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(r.last(), "tcp dport 443 accept") || !strings.Contains(r.last(), "udp dport 443 accept") {
		t.Fatalf("both protocols must be applied:\n%s", r.last())
	}
	st := inputRules(t, s)
	if _, ok := findRule(st, "tcp", "443"); !ok {
		t.Fatal("the legacy view must list the opened port")
	}
	if ssh, ok := findRule(st, "tcp", "22"); !ok || !ssh.Protected || ssh.Number != 1 {
		t.Fatalf("SSH must be listed first and protected: %+v", ssh)
	}

	rec := call(t, s, "POST", "/api/v1/firewall/host/port/close", `{"port":443,"protocol":"tcp"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"rules_deleted":1`) {
		t.Fatalf("close = %d %s", rec.Code, rec.Body)
	}
	udp, _ := findRule(inputRules(t, s), "udp", "443")
	body := `{"chain":"INPUT","line_number":` + itoa(udp.Number) + `}`
	if rec := call(t, s, "POST", "/api/v1/firewall/host/rules/delete", body); rec.Code != 200 {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body)
	}
	if _, ok := findRule(inputRules(t, s), "udp", "443"); ok {
		t.Fatal("the deleted rule must be gone")
	}

	if rec := call(t, s, "POST", "/api/v1/firewall/host/rules/delete", `{"chain":"INPUT","line_number":1,"force":true}`); rec.Code != http.StatusForbidden {
		t.Fatalf("deleting the SSH rule must be forbidden even with force, got %d", rec.Code)
	}
	if rec := call(t, s, "POST", "/api/v1/firewall/host/port/close", `{"port":22,"protocol":"tcp"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("closing SSH without force must be forbidden, got %d", rec.Code)
	}
	if rec := call(t, s, "POST", "/api/v1/firewall/host/import", `{"rules":"*filter\nCOMMIT\n"}`); rec.Code != http.StatusConflict {
		t.Fatalf("iptables import must be refused in nft mode, got %d", rec.Code)
	}
	if rec := call(t, s, "GET", "/api/v1/firewall/host/export", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "table inet novusgate") {
		t.Fatalf("export = %d %s", rec.Code, rec.Body)
	}
}

func TestLegacyIPEndpointsAndPermanentBansInNftMode(t *testing.T) {
	s, r := newEngineServer(t, firewall.ModeNft)

	for _, body := range []string{`{"ip":"203.0.113.7","ports":"80,443"}`, `{"ip":"198.51.100.9"}`} {
		if rec := call(t, s, "POST", "/api/v1/firewall/host/ip/block", body); rec.Code != 200 {
			t.Fatalf("block %s = %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := call(t, s, "POST", "/api/v1/firewall/host/ip/allow", `{"ip":"192.0.2.0/24"}`); rec.Code != 200 {
		t.Fatalf("allow = %d %s", rec.Code, rec.Body)
	}
	script := r.last()
	for _, want := range []string{"ip saddr 203.0.113.7 tcp dport { 80, 443 } counter drop", "elements = { 198.51.100.9 }", "ip saddr 192.0.2.0/24 accept"} {
		if !strings.Contains(script, want) {
			t.Fatalf("missing %q in\n%s", want, script)
		}
	}
	if st := inputRules(t, s); st.BlockedIPs != 2 {
		t.Fatalf("blocked_ips = %d, want 2", st.BlockedIPs)
	}

	// Blocking the network the operator comes from must be refused.
	if rec := call(t, s, "POST", "/api/v1/firewall/host/ip/block", `{"ip":"198.51.100.0/24"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("self-block = %d %s", rec.Code, rec.Body)
	}

	if rec := call(t, s, "POST", "/api/v1/system/fail2ban/ban", `{"jail":"sshd","ip":"203.0.113.99","permanent":true}`); rec.Code != 200 {
		t.Fatalf("permanent ban = %d %s", rec.Code, rec.Body)
	}
	rec := call(t, s, "GET", "/api/v1/system/fail2ban/permanent-bans", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"count":2`) || !strings.Contains(rec.Body.String(), `"ip":"203.0.113.99"`) {
		t.Fatalf("permanent bans = %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, s, "DELETE", "/api/v1/system/fail2ban/permanent-bans", `{"ip":"203.0.113.99"}`); rec.Code != 200 {
		t.Fatalf("unban = %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, s, "GET", "/api/v1/system/fail2ban/permanent-bans", ""); !strings.Contains(rec.Body.String(), `"count":1`) {
		t.Fatalf("after unban: %s", rec.Body)
	}

	if rec := call(t, s, "POST", "/api/v1/firewall/host/reset", ""); rec.Code != 200 {
		t.Fatalf("reset = %d %s", rec.Code, rec.Body)
	}
	if st := inputRules(t, s); st.BlockedIPs != 0 {
		t.Fatal("reset must remove panel blocks")
	}
}

func TestV2ChangesWaitForConfirmation(t *testing.T) {
	s, r := newEngineServer(t, firewall.ModeNft)
	ctx := context.Background()
	net := &models.Network{Name: "fw-rest-test", CIDR: "10.20.0.0/24", InterfaceName: "wg91", ListenPort: 51991}
	if err := s.store.CreateNetwork(ctx, net); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.DeleteNetwork(context.Background(), net.ID) })

	rec := call(t, s, "POST", "/api/v1/firewall/v2/services", `{"protocol":"tcp","port_from":9443}`)
	var resp struct {
		Pending *struct{ ID string } `json:"pending"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &resp) != nil || resp.Pending == nil {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(r.last(), "tcp dport 9443 accept") {
		t.Fatal("the change must be live while it waits for confirmation")
	}
	if rec := call(t, s, "GET", "/api/v1/firewall/v2/state", ""); !strings.Contains(rec.Body.String(), `"services":[]`) {
		t.Fatalf("nothing may be stored before confirmation: %s", rec.Body)
	}
	if rec := call(t, s, "POST", "/api/v1/firewall/host/port/open", `{"port":80,"protocol":"tcp"}`); rec.Code != http.StatusConflict {
		t.Fatalf("other changes must wait while one is pending, got %d", rec.Code)
	}
	if rec := call(t, s, "POST", "/api/v1/firewall/v2/confirm/"+resp.Pending.ID, ""); rec.Code != 200 {
		t.Fatalf("confirm = %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, s, "GET", "/api/v1/firewall/v2/state", ""); !strings.Contains(rec.Body.String(), `"port_from":9443`) {
		t.Fatalf("confirmed change must be stored: %s", rec.Body)
	}

	rec = call(t, s, "POST", "/api/v1/firewall/v2/forwards?confirm=false",
		`{"protocol":"tcp","public_port":8081,"target_ip":"10.20.0.5","target_port":80}`)
	if rec.Code != 200 || !strings.Contains(r.last(), "dnat ip to 10.20.0.5:80") {
		t.Fatalf("forward = %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, s, "POST", "/api/v1/firewall/v2/forwards?confirm=false",
		`{"protocol":"tcp","public_port":22,"target_ip":"10.20.0.5","target_port":22}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("a forward on the SSH port must be rejected, got %d", rec.Code)
	}
	if rec := call(t, s, "POST", "/api/v1/firewall/v2/services", `{"protocol":"sctp","port_from":1}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid input must be 400, got %d", rec.Code)
	}
}

func TestV2DisabledOutsideNftMode(t *testing.T) {
	s, r := newEngineServer(t, firewall.ModeShadow)
	if rec := call(t, s, "POST", "/api/v1/firewall/v2/services", `{"protocol":"tcp","port_from":9443}`); rec.Code != http.StatusConflict {
		t.Fatalf("v2 changes in shadow mode = %d, want 409", rec.Code)
	}
	if rec := call(t, s, "GET", "/api/v1/firewall/v2/preview", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "table inet novusgate") {
		t.Fatalf("preview works in every mode: %d %s", rec.Code, rec.Body)
	}
	if len(r.applied) != 0 {
		t.Fatal("nothing may be applied outside nft mode")
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// The legacy iptables VPN rules may only be removed once nftables enforces
// the VPN policy; otherwise a failed startup apply would leave the FORWARD
// chain without isolation.
func TestLegacyVPNRulesStayUntilTheEngineApplies(t *testing.T) {
	s, r := newEngineServer(t, firewall.ModeNft)
	ctx := context.Background()
	if err := s.store.SetFirewallMeta(ctx, firewall.ImportedKey, "test"); err != nil {
		t.Fatal(err)
	}
	cleared := 0
	orig := clearLegacyVPNRules
	clearLegacyVPNRules = func(*Server) error { cleared++; return nil }
	t.Cleanup(func() { clearLegacyVPNRules = orig })
	handed := 0
	cutoverIptables = func() (int, error) { handed++; return 2, nil }

	timer := s.firewall.Applier.Timer.(*recTimer)
	timer.active = true // a rollback armed before the restart
	if err := s.StartFirewall(ctx); err == nil {
		t.Fatal("startup apply must fail while a rollback timer is armed")
	}
	if cleared != 0 || handed != 0 || r.last() != "" {
		t.Fatalf("nothing may change while the engine could not apply (cleared=%d)", cleared)
	}

	timer.active = false
	s.reconcileFirewall(ctx)
	s.reconcileFirewall(ctx)
	if cleared != 1 || handed != 1 || r.last() == "" {
		t.Fatalf("the legacy rules must be removed once, after the first apply (cleared=%d)", cleared)
	}
}

// The panel asks the legacy endpoints for the confirm step, so opening a
// port on the Server protection tab behaves like opening a service on the
// Advanced tab: applied, pending, stored only after confirmation. Without
// the parameter a legacy call still applies at once.
func TestLegacyEndpointsWaitForConfirmationWhenAsked(t *testing.T) {
	s, r := newEngineServer(t, firewall.ModeNft)
	pendingID := func() string {
		var st struct {
			Pending *struct{ ID string } `json:"pending"`
		}
		rec := call(t, s, "GET", "/api/v1/firewall/v2/state", "")
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if st.Pending == nil {
			return ""
		}
		return st.Pending.ID
	}

	if rec := call(t, s, "POST", "/api/v1/firewall/host/port/open", `{"port":8081,"protocol":"tcp"}`); rec.Code != 200 {
		t.Fatalf("open = %d %s", rec.Code, rec.Body)
	}
	if id := pendingID(); id != "" {
		t.Fatalf("a legacy call without the parameter applies at once, pending %s", id)
	}

	if rec := call(t, s, "POST", "/api/v1/firewall/host/port/open?confirm=true", `{"port":9443,"protocol":"tcp"}`); rec.Code != 200 {
		t.Fatalf("open with confirm = %d %s", rec.Code, rec.Body)
	}
	id := pendingID()
	if id == "" {
		t.Fatal("with ?confirm=true the change must wait for confirmation")
	}
	if !strings.Contains(r.last(), "tcp dport 9443 accept") {
		t.Fatal("the change must be live while it waits")
	}
	if rec := call(t, s, "GET", "/api/v1/firewall/v2/state", ""); strings.Contains(rec.Body.String(), `"port_from":9443`) {
		t.Fatalf("nothing may be stored before confirmation: %s", rec.Body)
	}
	if rec := call(t, s, "POST", "/api/v1/firewall/v2/confirm/"+id, ""); rec.Code != 200 {
		t.Fatalf("confirm = %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, s, "GET", "/api/v1/firewall/v2/state", ""); !strings.Contains(rec.Body.String(), `"port_from":9443`) {
		t.Fatalf("the confirmed port must be stored: %s", rec.Body)
	}

	for _, c := range []struct{ path, body string }{
		{"/api/v1/firewall/host/ip/block?confirm=true", `{"ip":"203.0.113.9"}`},
		{"/api/v1/firewall/host/port/close?confirm=true", `{"port":9443,"protocol":"tcp"}`},
	} {
		if rec := call(t, s, "POST", c.path, c.body); rec.Code != 200 {
			t.Fatalf("%s = %d %s", c.path, rec.Code, rec.Body)
		}
		id := pendingID()
		if id == "" {
			t.Fatalf("%s must wait for confirmation", c.path)
		}
		if rec := call(t, s, "POST", "/api/v1/firewall/v2/confirm/"+id, ""); rec.Code != 200 {
			t.Fatalf("confirm after %s = %d %s", c.path, rec.Code, rec.Body)
		}
	}
}

func TestStartFirewallRefusesUnreadyHost(t *testing.T) {
	s, r := newEngineServer(t, firewall.ModeNft)
	old := s.firewall
	s.SetFirewall(&firewall.Engine{Mode: firewall.ModeNft, Store: old.Store, Applier: old.Applier, Now: old.Now, Detect: old.Detect})
	checkFirewallHost = func() error { return errors.New("host nftables v0.9.3 is older than 1.0.2") }
	if err := s.StartFirewall(context.Background()); err == nil {
		t.Fatal("startup must refuse an unready host")
	}
	if rec := call(t, s, "POST", "/api/v1/firewall/host/port/open", `{"port":443,"protocol":"tcp"}`); rec.Code != http.StatusConflict {
		t.Fatalf("changes must wait for a ready engine, got %d", rec.Code)
	}
	if r.last() != "" {
		t.Fatal("nothing may be applied on an unready host")
	}
}

// An Ubuntu 24.04 hub that booted before anybody had logged in over SSH had no
// sshd to find the port of: the start failed once and was never tried again,
// so a network made later stayed closed until the control plane restarted.
func TestFirewallStartIsTriedUntilItWorks(t *testing.T) {
	s, r := newEngineServer(t, firewall.ModeNft)
	origDelay := firewallStartDelay
	firewallStartDelay = time.Millisecond
	t.Cleanup(func() { firewallStartDelay = origDelay })
	old, tries := s.firewall, 0
	s.SetFirewall(&firewall.Engine{Mode: firewall.ModeNft, Store: old.Store, Applier: old.Applier, Now: old.Now, Persist: old.Persist,
		Detect: func() (firewall.HostInfo, error) {
			if tries++; tries < 4 {
				return firewall.HostInfo{}, errors.New("cannot detect SSH ports")
			}
			return firewall.HostInfo{SSHPorts: []uint16{22}, Egress: "eth0"}, nil
		}})
	done := make(chan struct{})
	go func() { s.RunFirewallStart(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the start was not finished")
	}
	if !s.firewall.Ready() || !strings.Contains(r.last(), "table inet novusgate") {
		t.Fatalf("ready = %v after %d tries, last applied: %.60q", s.firewall.Ready(), tries, r.last())
	}

	// A server that shuts down does not wait for the next try.
	s.SetFirewall(&firewall.Engine{Mode: firewall.ModeNft, Store: old.Store, Applier: old.Applier, Now: old.Now,
		Detect: func() (firewall.HostInfo, error) { return firewall.HostInfo{}, errors.New("no sshd") }})
	firewallStartDelay = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { s.RunFirewallStart(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("a cancelled start still waits")
	}
}

func TestDuplicateForwardIsConflict(t *testing.T) {
	s, r := newEngineServer(t, firewall.ModeNft)
	ctx := context.Background()
	net := &models.Network{Name: "fw-dup-test", CIDR: "10.21.0.0/24", InterfaceName: "wg92", ListenPort: 51992}
	if err := s.store.CreateNetwork(ctx, net); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.DeleteNetwork(context.Background(), net.ID) })
	body := `{"protocol":"tcp","public_port":8082,"target_ip":"10.21.0.5","target_port":80}`
	if rec := call(t, s, "POST", "/api/v1/firewall/v2/forwards?confirm=false", body); rec.Code != 200 {
		t.Fatalf("first forward = %d %s", rec.Code, rec.Body)
	}
	applied := len(r.applied)
	if rec := call(t, s, "POST", "/api/v1/firewall/v2/forwards?confirm=false", body); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate forward = %d, want 409", rec.Code)
	}
	if len(r.applied) != applied {
		t.Fatal("a duplicate must be refused before anything is applied")
	}
}

func TestEndpointForAddrPrefersLongestPrefix(t *testing.T) {
	peers := []wireguard.PeerStatus{
		{AllowedIPs: "0.0.0.0/0", Endpoint: "198.51.100.1:51820"},                          // site gateway
		{AllowedIPs: "10.99.0.2/32, 10.99.1.0/24", Endpoint: "[::ffff:203.0.113.7]:40000"}, // operator
		{AllowedIPs: "10.99.0.0/24", Endpoint: "(none)"},
	}
	for i := 0; i < 3; i++ {
		ep, ok := endpointForAddr(peers, netip.MustParseAddr("10.99.0.2"))
		if !ok || ep != netip.MustParseAddr("203.0.113.7") {
			t.Fatalf("got %v %v, want the operator's own endpoint", ep, ok)
		}
		peers[0], peers[1] = peers[1], peers[0] // order must not matter
	}
	if _, ok := endpointForAddr(peers, netip.MustParseAddr("192.0.2.1")); !ok {
		t.Fatal("the gateway's 0.0.0.0/0 still matches unknown addresses")
	}
}

func TestV1ListShowsNetworkPortsAndShortIPv6(t *testing.T) {
	s, _ := newEngineServer(t, firewall.ModeNft)
	ctx := context.Background()
	net := &models.Network{Name: "fw-port-test", CIDR: "10.22.0.0/24", InterfaceName: "wg93", ListenPort: 51993}
	if err := s.store.CreateNetwork(ctx, net); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.DeleteNetwork(context.Background(), net.ID) })
	if rec := call(t, s, "POST", "/api/v1/firewall/host/ip/block", `{"ip":"2001:db8::9"}`); rec.Code != 200 {
		t.Fatalf("block = %d %s", rec.Code, rec.Body)
	}
	st := inputRules(t, s)
	var wg, v6 bool
	for _, c := range st.Chains {
		for _, rule := range c.Rules {
			wg = wg || (rule.Port == "51993" && rule.Protected)
			v6 = v6 || rule.Source == "2001:db8::9"
		}
	}
	if !wg || !v6 {
		t.Fatalf("network port shown=%v, IPv6 shown without /128=%v", wg, v6)
	}
}

// Behind the panel's nginx every request comes from 127.0.0.1; the lockout
// protection must still see the operator's real address.
func TestProtectionSeesOperatorBehindProxy(t *testing.T) {
	s, _ := newEngineServer(t, firewall.ModeNft)
	req := httptest.NewRequest("POST", "/api/v1/firewall/host/ip/block", strings.NewReader(`{"ip":"198.51.100.0/24"}`))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", "198.51.100.200")
	req.RemoteAddr = "127.0.0.1:41000"
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("blocking the operator's network through the proxy = %d %s, want 400", rec.Code, rec.Body)
	}
}
