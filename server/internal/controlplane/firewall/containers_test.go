package firewall

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/novusgate/novusgate/internal/netctl/nft"
	"github.com/novusgate/novusgate/internal/shared/models"
)

func TestContainerRulesFromModels(t *testing.T) {
	networks := map[string]*models.Network{"a": {ID: "a", Name: "A", CIDR: "10.1.0.0/24", InterfaceName: "wg1"}}
	to := vpnRule("to", func(r *models.VPNFirewallRule) {
		r.SourceNetworkID, r.DestType, r.Protocol, r.Port = ptr("a"), ContainersEnd, "tcp", "8080"
	})
	from := vpnRule("from", func(r *models.VPNFirewallRule) {
		r.SourceType, r.DestNetworkID, r.Protocol = ContainersEnd, ptr("a"), "icmp"
	})
	both := vpnRule("both", func(r *models.VPNFirewallRule) {
		r.SourceNetworkID, r.DestType, r.Bidirectional = ptr("a"), ContainersEnd, true
	})
	got, errs := VPNRulesFromModels([]*models.VPNFirewallRule{to, from, both}, networks, nil)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	ports := []nft.PortRange{{From: 8080, To: 8080}}
	net := got[0].Src
	want := []nft.VPNRule{
		{ID: "to", Src: net, DstContainers: true, Proto: nft.TCP, Ports: ports, Action: "accept"},
		{ID: "from", SrcContainers: true, Dst: net, Proto: nft.ICMP, Action: "accept"},
		{ID: "both", Src: net, DstContainers: true, Proto: nft.All, Action: "accept"},
		{ID: "both", SrcContainers: true, Dst: net, Proto: nft.All, Action: "accept"},
	}
	if net.String() != "10.1.0.0/24" || !reflect.DeepEqual(got, want) {
		t.Fatalf("rules = %+v\nwant %+v", got, want)
	}
}

// What a rule about containers cannot mean is reported and skipped; the rest
// of the rules still reach the firewall.
func TestContainerRulesThatMeanNothing(t *testing.T) {
	networks := map[string]*models.Network{"a": {ID: "a", Name: "A", CIDR: "10.1.0.0/24", InterfaceName: "wg1"}}
	end := func(source, dest, proto string, mutual bool) *models.VPNFirewallRule {
		return vpnRule(source+" "+dest+" "+proto, func(r *models.VPNFirewallRule) {
			r.SourceType, r.DestType, r.Protocol, r.Bidirectional = source, dest, proto, mutual
			r.SourceNetworkID, r.DestNetworkID = ptr("a"), ptr("a")
		})
	}
	rules := []*models.VPNFirewallRule{
		end(ContainersEnd, ContainersEnd, "all", false),
		end("network", ContainersEnd, "icmp", false),
		end(ContainersEnd, "network", "icmp", true),
		end("network", ContainersEnd, "tcp", false),
	}
	got, errs := VPNRulesFromModels(rules, networks, nil)
	if len(got) != 1 || got[0].ID != "network containers tcp" || len(errs) != 3 {
		t.Fatalf("rules = %+v, errors = %v", got, errs)
	}
	if !strings.Contains(errs[0].Error(), "one side of a rule only") || !strings.Contains(errs[1].Error(), "not with ping") {
		t.Fatalf("errors = %v", errs)
	}
}

// A rule about containers says nothing about two networks or devices: it must
// not count as "any" in the matrix or in the access check.
func TestContainerRulesStayOutOfTheMatrix(t *testing.T) {
	rules := []*models.VPNFirewallRule{
		vpnRule("to", func(r *models.VPNFirewallRule) { r.SourceType, r.DestType = "any", ContainersEnd }),
		vpnRule("from", func(r *models.VPNFirewallRule) { r.SourceType, r.DestType, r.Action = ContainersEnd, "any", "drop" }),
	}
	if got, want := buildMatrix(t, rules, nil, true), buildMatrix(t, nil, nil, true); !reflect.DeepEqual(got, want) {
		t.Errorf("the matrix changed: %+v", got)
	}
	res, warnings, err := AccessCheck(context.Background(), checkSource(rules...), Endpoint{"node", "pc1"}, Endpoint{"node", "srv"})
	if err != nil || len(warnings) != 0 {
		t.Fatal(err, warnings)
	}
	if res.Forward.Verdict != "deny" || res.Forward.ReasonKey != "isolated" || len(res.Forward.Rules) != 0 || len(res.Reverse.Rules) != 0 {
		t.Errorf("access check = %+v", res)
	}
}
