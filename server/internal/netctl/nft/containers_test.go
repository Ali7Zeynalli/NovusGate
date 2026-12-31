package nft

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func containersRuleset() Ruleset { return edgeRulesets()["containers"] }

// A rule names the containers on this server without naming their addresses:
// towards them it matches what Docker redirected to a bridge, on the published
// port; from them it stands in its own chain.
func TestCompileContainerRules(t *testing.T) {
	got, err := Compile(containersRuleset(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	const to = `oifname != "br0" meta oifkind "bridge" ct status dnat `
	for _, want := range []string{
		`ip saddr 10.20.0.0/24 ` + to + `meta l4proto tcp ct original proto-dst { 443, 8000-8100 } counter accept comment "rule:web"`,
		"\t\t" + to + `meta l4proto udp counter drop comment "rule:no-dns"`,
		`ip saddr @grp_1 ` + to + `counter accept comment "rule:staff"`,
		`iifname != "br0" meta iifkind "bridge" oifname "wg*" jump container_policy`,
		"\t\t" + `ip daddr 10.30.0.7/32 tcp dport { 5432 } counter accept comment "rule:backup"`,
		"\t\t" + `meta l4proto icmp counter reject comment "rule:ping"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	// NovusGate's own database stays closed whatever the rules open, and what
	// no rule names is dropped after the containers' chain.
	order := []string{`comment "docker-published postgres"`, "jump vpn_policy", "jump container_policy", `oifname "wg*" counter drop`,
		"chain vpn_policy", "rule:no-dns", "rule:web", "vpn default drop", "chain container_policy", "rule:backup", "rule:ping"}
	at := -1
	for _, s := range order {
		i := strings.Index(got, s)
		if i <= at {
			t.Fatalf("%q is at %d, not after the one before it (%d):\n%s", s, i, at, got)
		}
		at = i
	}
	// Without such a rule the ruleset is what it always was.
	rs := containersRuleset()
	rs.VPNRules = rs.VPNRules[:3]
	if got, err = Compile(rs, testNow); err != nil || strings.Contains(got, "container_policy") {
		t.Errorf("no rule from containers, but their chain is there (%v):\n%s", err, got)
	}
}

func TestValidateContainerRules(t *testing.T) {
	any := netip.MustParsePrefix("0.0.0.0/0")
	for name, r := range map[string]VPNRule{
		"both sides":        {SrcContainers: true, DstContainers: true, Proto: All},
		"ping to container": {Src: any, DstContainers: true, Proto: ICMP},
		"no other side":     {DstContainers: true, Proto: All},
	} {
		rs := containersRuleset()
		r.ID, r.Action = "x", "accept"
		rs.VPNRules = []VPNRule{r}
		if _, err := Compile(rs, testNow); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
}

// Real packets: a device (nsA, network wg1) and a server (nsB, network wg2)
// behind this namespace, which plays the hub, and a container (nsC) on a
// bridge whose port 8000 is published as 9300 the way Docker does it. Needs
// what TestLimitsWithRealTraffic needs.
func TestContainersWithRealTraffic(t *testing.T) {
	if os.Getenv("NFT_FUNC") != "1" {
		t.Skip("set NFT_FUNC=1 (server/scripts/limits-functional-check.sh)")
	}
	sh := func(cmd string) {
		t.Helper()
		if out, err := exec.Command("sh", "-ec", cmd).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
	}
	link := func(ns, dev, addr, gw string) {
		sh(fmt.Sprintf(`ip netns add %[1]s
ip link add %[2]s type veth peer name p%[1]s
ip link set p%[1]s netns %[1]s
ip link set %[2]s up
ip netns exec %[1]s ip addr add %[3]s/24 dev p%[1]s
ip netns exec %[1]s ip link set p%[1]s up
ip netns exec %[1]s ip link set lo up
ip netns exec %[1]s ip route add default via %[4]s
ip netns exec %[1]s ncat -lk 8000 -e /bin/true > /dev/null 2>&1 &
ip netns exec %[1]s ncat -lk 8001 -e /bin/true > /dev/null 2>&1 &`, ns, dev, addr, gw))
	}
	t.Cleanup(func() {
		exec.Command("sh", "-c", `pkill ncat; nft delete table inet novusgate; nft delete table ip likedocker
for dev in wg1 wg2 vethc br-app; do ip link del $dev; done
for ns in nsA nsB nsC; do ip netns del $ns; done`).Run()
	})
	link("nsA", "wg1", "10.61.0.2", "10.61.0.1")
	link("nsB", "wg2", "10.62.0.2", "10.62.0.1")
	link("nsC", "vethc", "172.30.0.2", "172.30.0.1")
	sh(`ip addr add 10.61.0.1/24 dev wg1
ip addr add 10.62.0.1/24 dev wg2
ip link add br-app type bridge
ip addr add 172.30.0.1/24 dev br-app
ip link set br-app up
ip link set vethc master br-app
nft -f - <<'NFT'
table ip likedocker {
	chain prerouting {
		type nat hook prerouting priority dstnat;
		fib daddr type local tcp dport 9300 dnat to 172.30.0.2:8000
	}
	chain postrouting {
		type nat hook postrouting priority srcnat;
		ip saddr 172.30.0.0/24 oifname != "br-app" masquerade
	}
}
NFT`)
	time.Sleep(500 * time.Millisecond)
	netA, netB := netip.MustParsePrefix("10.61.0.0/24"), netip.MustParsePrefix("10.62.0.0/24")
	apply := func(rules ...VPNRule) {
		t.Helper()
		for i := range rules {
			rules[i].ID = fmt.Sprintf("r%d", i)
			if rules[i].Action == "" {
				rules[i].Action = "accept"
			}
			if rules[i].Proto == "" {
				rules[i].Proto = All
			}
		}
		script, err := Compile(Ruleset{SSHPorts: []uint16{22}, EgressInterface: "eth0", VPNRules: rules, Networks: []VPNNetwork{
			{Interface: "wg1", CIDR: netA, ListenPort: 51821}, {Interface: "wg2", CIDR: netB, ListenPort: 51822}}}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := (Executor{Runner: HostRunner{}}).Apply(script); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(what, ns, addr, port string, open bool) {
		t.Helper()
		got := exec.Command("ip", "netns", "exec", ns, "ncat", "-z", "-w", "1", addr, port).Run() == nil
		if got != open {
			t.Errorf("%s: %s -> %s:%s open = %v, want %v", what, ns, addr, port, got, open)
		}
	}
	published := []PortRange{{9300, 9300}}

	apply()
	expect("no rule", "nsA", "10.61.0.1", "9300", false)
	expect("no rule", "nsC", "10.61.0.2", "8000", false)

	apply(VPNRule{Src: netA, DstContainers: true, Proto: TCP, Ports: published})
	expect("to containers", "nsA", "10.61.0.1", "9300", true)
	expect("another VPN address of the hub", "nsA", "10.62.0.1", "9300", true)
	expect("a network the rule does not name", "nsB", "10.62.0.1", "9300", false)
	expect("the container's own address", "nsA", "172.30.0.2", "8000", false)
	expect("a port that is not published", "nsA", "172.30.0.2", "8001", false)
	expect("the other direction", "nsC", "10.61.0.2", "8000", false)

	apply(VPNRule{Src: netA, DstContainers: true, Proto: TCP, Ports: []PortRange{{8000, 8000}}})
	expect("the port inside the container is not the published one", "nsA", "10.61.0.1", "9300", false)

	apply(VPNRule{Src: netA, DstContainers: true})
	expect("every published port", "nsA", "10.61.0.1", "9300", true)
	expect("every published port, not every port", "nsA", "172.30.0.2", "8001", false)

	apply(VPNRule{Src: netip.MustParsePrefix("10.61.0.2/32"), DstContainers: true, Action: "drop"}, VPNRule{Src: netA, DstContainers: true})
	expect("a block that comes first", "nsA", "10.61.0.1", "9300", false)

	apply(VPNRule{SrcContainers: true, Dst: netB, Proto: TCP, Ports: []PortRange{{8000, 8000}}})
	expect("from containers", "nsC", "10.62.0.2", "8000", true)
	expect("from containers, another port", "nsC", "10.62.0.2", "8001", false)
	expect("from containers, another network", "nsC", "10.61.0.2", "8000", false)
	expect("from containers, the other direction", "nsB", "10.62.0.1", "9300", false)
}
