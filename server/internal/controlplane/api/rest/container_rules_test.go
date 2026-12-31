package rest

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/novusgate/novusgate/internal/shared/models"
)

// containerStub answers the iptables commands of a sync in iptables mode.
func containerStub(stub *hostStub, forward string) {
	stub.out["iptables -S FORWARD"] = "-P FORWARD DROP\n" + forward
	stub.out["iptables -L FORWARD -n -v --line-numbers"] = "Chain FORWARD (policy DROP)\n"
	for _, chain := range []string{"NOVUSGATE-VPN", "NOVUSGATE-DOCKER"} {
		stub.out["iptables -F "+chain] = ""
		stub.out["iptables -A "+chain+" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"] = ""
	}
	for _, jump := range []string{"-i wg+ -j NOVUSGATE-VPN", "-i docker0 -o wg+ -j NOVUSGATE-DOCKER", "-i br-+ -o wg+ -j NOVUSGATE-DOCKER"} {
		stub.out["iptables -I FORWARD 1 "+jump] = ""
		stub.out["iptables -D FORWARD "+jump] = ""
	}
}

func contains(t *testing.T, calls []string, want ...string) {
	t.Helper()
	all := strings.Join(calls, "\n")
	for _, w := range want {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in\n%s", w, all)
		}
	}
}

// A rule about the containers on this server works in iptables mode too:
// towards them on the published ports, from them in a chain of its own.
func TestContainerRulesInIptablesMode(t *testing.T) {
	s, st, stub := newContractServer(t)
	a := &models.Network{Name: "contract-ct", CIDR: "10.76.0.0/24", ListenPort: 51876, InterfaceName: "wg76"}
	if err := st.CreateNetwork(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	containerStub(stub, "")
	save := func(method, id, body string) string {
		t.Helper()
		stub.calls = nil
		rec := callAs(t, s, method, "/api/v1/firewall/vpn/rules"+id, `{"name":"ct","source_network_id":"`+a.ID+`","dest_network_id":"`+a.ID+
			`","priority":100,"enabled":true,`+body+`}`, true)
		if rec.Code != 200 && rec.Code != 201 {
			t.Fatalf("save = %d %s", rec.Code, rec.Body)
		}
		var r models.VPNFirewallRule
		json.Unmarshal(rec.Body.Bytes(), &r)
		return r.ID
	}
	id := save("POST", "", `"source_type":"network","dest_type":"containers","protocol":"tcp","port":"8080, 9000-9100","action":"accept"`)
	comment := " -m comment --comment novusgate-vpn-" + id
	contains(t, stub.calls,
		"iptables -A NOVUSGATE-VPN -s 10.76.0.0/24 ! -o wg+ -p tcp -m conntrack --ctstate DNAT --ctorigdstport 8080 -j ACCEPT"+comment,
		"iptables -A NOVUSGATE-VPN -s 10.76.0.0/24 ! -o wg+ -p tcp -m conntrack --ctstate DNAT --ctorigdstport 9000:9100 -j ACCEPT"+comment)
	if all := strings.Join(stub.calls, "\n"); strings.Contains(all, "NOVUSGATE-DOCKER") {
		t.Errorf("no rule about connections from containers, but their chain is made:\n%s", all)
	}

	save("PUT", "/"+id, `"source_type":"containers","dest_type":"network","protocol":"tcp","port":"5432","action":"drop"`)
	contains(t, stub.calls,
		"iptables -N NOVUSGATE-DOCKER", "iptables -F NOVUSGATE-DOCKER",
		"iptables -I FORWARD 1 -i docker0 -o wg+ -j NOVUSGATE-DOCKER", "iptables -I FORWARD 1 -i br-+ -o wg+ -j NOVUSGATE-DOCKER",
		"iptables -A NOVUSGATE-DOCKER -d 10.76.0.0/24 -p tcp --dport 5432 -j DROP"+comment)

	save("PUT", "/"+id, `"source_type":"network","dest_type":"containers","protocol":"all","action":"accept","bidirectional":true`)
	contains(t, stub.calls,
		"iptables -A NOVUSGATE-VPN -s 10.76.0.0/24 ! -o wg+ -m conntrack --ctstate DNAT -j ACCEPT"+comment,
		"iptables -A NOVUSGATE-DOCKER -d 10.76.0.0/24 -j ACCEPT"+comment)
}

// Docker puts its jumps on top of FORWARD each time it starts, and they
// accept traffic to published ports: ours must go above them again, or a rule
// that blocks a container is never asked.
func TestJumpsGoBackAboveDockers(t *testing.T) {
	s, _, stub := newContractServer(t)
	const docker = "-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n"
	sync := func(forward string) string {
		t.Helper()
		containerStub(stub, forward)
		stub.calls = nil
		s.syncVPNFirewallRules(context.Background())
		return strings.Join(stub.calls, "\n")
	}
	calls := sync(docker + "-A FORWARD -i wg+ -j NOVUSGATE-VPN\n")
	del, ins := strings.Index(calls, "iptables -D FORWARD -i wg+ -j NOVUSGATE-VPN"), strings.Index(calls, "iptables -I FORWARD 1 -i wg+ -j NOVUSGATE-VPN")
	if del < 0 || ins < del {
		t.Errorf("the jump was not moved up:\n%s", calls)
	}
	if calls = sync("-A FORWARD -i wg+ -j NOVUSGATE-VPN\n" + docker); strings.Contains(calls, "FORWARD 1 ") || strings.Contains(calls, "-D FORWARD") {
		t.Errorf("the jump was in its place and must stay:\n%s", calls)
	}
	// The last rule about connections from containers is gone.
	calls = sync("-A FORWARD -i wg+ -j NOVUSGATE-VPN\n-A FORWARD -i docker0 -o wg+ -j NOVUSGATE-DOCKER\n-A FORWARD -i br-+ -o wg+ -j NOVUSGATE-DOCKER\n" + docker)
	contains(t, strings.Split(calls, "\n"), "iptables -D FORWARD -i docker0 -o wg+ -j NOVUSGATE-DOCKER",
		"iptables -D FORWARD -i br-+ -o wg+ -j NOVUSGATE-DOCKER", "iptables -X NOVUSGATE-DOCKER")
}

func TestContainerRuleRefusals(t *testing.T) {
	s, _, _ := newContractServer(t)
	for name, c := range map[string][2]string{
		"both sides":          {`"source_type":"containers","dest_type":"containers","protocol":"all"`, "one side of a rule only"},
		"ping to containers":  {`"source_type":"any","dest_type":"containers","protocol":"ICMP"`, "not with ping"},
		"mutual ping":         {`"source_type":"containers","dest_type":"any","protocol":"icmp","bidirectional":true`, "not with ping"},
		"another kind of end": {`"source_type":"docker","dest_type":"any","protocol":"all"`, "group or containers"},
	} {
		rec := callAs(t, s, "POST", "/api/v1/firewall/vpn/rules", `{"name":"contract-ct","action":"accept","enabled":false,`+c[0]+`}`, true)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c[1]) {
			t.Errorf("%s = %d %s", name, rec.Code, rec.Body)
		}
	}
}

// The reason for this kind of end: it opens a container without a new route
// in the configs of the devices. A range such as 172.17.0.0/16 would take a
// device's own Docker network away from it.
func TestContainerRuleAddsNoRoute(t *testing.T) {
	s, st, _ := newContractServer(t)
	seed := seedContract(t, st)
	before := configOf(t, s, seed.node.ID)
	rec := callAs(t, s, "POST", "/api/v1/firewall/vpn/rules", `{"name":"contract-ct","source_type":"network","source_network_id":"`+seed.network.ID+
		`","dest_type":"containers","protocol":"all","action":"accept","bidirectional":true,"enabled":true}`, true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("rule = %d %s", rec.Code, rec.Body)
	}
	if after := configOf(t, s, seed.node.ID); after != before {
		t.Errorf("the config changed:\n%s\nbefore:\n%s", after, before)
	}
}
