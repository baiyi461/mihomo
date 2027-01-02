//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"slices"
	"testing"

	MEBPF "github.com/metacubex/mihomo-ebpf"
	ECommon "github.com/metacubex/mihomo/common/ebpf"
	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"
)

func TestStaticBypassStopsAtMappedIPv6(t *testing.T) {
	var rules []C.Rule
	for _, cidr := range []string{"192.0.2.0/24", "::ffff:198.51.100.0/120", "203.0.113.0/24"} {
		rule, err := RC.NewIPCIDR(cidr, "DIRECT")
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, rule)
	}
	prefixes, _, _ := compileStaticBypassPolicy(rules, nil, nil, dnsModeOff, dnsModeOff, true, true)
	if want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}; !slices.Equal(prefixes, want) {
		t.Fatalf("got %v, want %v", prefixes, want)
	}
}

func TestStaticBypassCompilesOrderedPortDrop(t *testing.T) {
	cidr, err := RC.NewIPCIDR("192.0.2.0/24", "DIRECT")
	if err != nil {
		t.Fatal(err)
	}
	drop, err := RC.NewPort("443", "REJECT-DROP", C.DstPort)
	if err != nil {
		t.Fatal(err)
	}
	laterBypass, err := RC.NewPort("80", "DIRECT", C.DstPort)
	if err != nil {
		t.Fatal(err)
	}
	lateCIDR, err := RC.NewIPCIDR("198.51.100.0/24", "DIRECT")
	if err != nil {
		t.Fatal(err)
	}
	prefixes, _, ports := compileStaticBypassPolicy([]C.Rule{cidr, drop, laterBypass, lateCIDR}, nil, nil,
		dnsModeOff, dnsModeOff, true, true)
	if want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}; !slices.Equal(prefixes, want) {
		t.Fatalf("prefixes = %v, want %v", prefixes, want)
	}
	wantPorts := []ECommon.PortRange{
		{Start: 443, End: 443, Action: ECommon.PortPolicyDropIfSelected},
		{Start: 80, End: 80, Action: ECommon.PortPolicyBypass},
	}
	if !slices.Equal(ports, wantPorts) {
		t.Fatalf("ports = %#v, want %#v", ports, wantPorts)
	}
}

func TestCgroupAndTCPortDecisionPrecedence(t *testing.T) {
	ranges := []ECommon.PortRange{
		{Start: 80, End: 80, Action: ECommon.PortPolicyDropIfSelected},
		{Start: 53, End: 81, Action: ECommon.PortPolicyBypass},
	}
	for _, tc := range []struct {
		mode   string
		action MEBPF.Decision
		after  bool
	}{
		{dnsModeHijack, MEBPF.DecisionIntercept, false},
		{dnsModeRespectPolicy, MEBPF.DecisionIntercept, true},
		{dnsModeRespectBypass, MEBPF.DecisionIntercept, true},
		{dnsModeOff, MEBPF.DecisionPass, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			i := Inbound{enableTCP: true, enableUDP: true, localDNSMode: tc.mode, sharedDNSMode: tc.mode}
			effective := effectiveBypassPortRanges(ranges, nil, tc.mode)
			decisions := i.cgroupPortDecisions(effective)
			tcLocal, tcShared := i.tcPortDecisions(effective, false), i.tcPortDecisions(effective, true)
			rewrite := i.sharedRewritePortDecisions(effective)
			for _, protocol := range []uint8{MEBPF.ProtocolTCP, MEBPF.ProtocolUDP} {
				wantDNS := MEBPF.PortDecision{Protocol: protocol, Port: 53, Action: tc.action, AfterSelectors: tc.after}
				wantPass := MEBPF.PortDecision{Protocol: protocol, Port: 81, Action: MEBPF.DecisionPass}
				if !slices.Contains(decisions, wantDNS) || !slices.Contains(decisions, wantPass) {
					t.Errorf("cgroup missing DNS or bypass decision for protocol %d", protocol)
				}
				wantDrop := MEBPF.PortDecision{Protocol: protocol, Port: 80, Action: MEBPF.DecisionIntercept, DropIfSelected: true}
				rewritePass := wantPass
				rewritePass.AfterSelectors = true
				if !slices.Contains(rewrite, wantDNS) || !slices.Contains(rewrite, rewritePass) || !slices.Contains(rewrite, wantDrop) {
					t.Errorf("packet rewrite lost DNS or established-flow priority for protocol %d", protocol)
				}
				for _, scope := range [][]MEBPF.PortDecision{tcLocal, tcShared} {
					if !slices.Contains(scope, wantDNS) || !slices.Contains(scope, wantPass) || !slices.Contains(scope, wantDrop) ||
						slices.Contains(scope, MEBPF.PortDecision{Protocol: protocol, Port: 80, Action: MEBPF.DecisionPass}) {
						t.Errorf("TC did not retain DNS or first-match order for protocol %d", protocol)
					}
				}
			}
			for _, decision := range decisions {
				if decision.Port == 80 || decision.DropIfSelected {
					t.Errorf("TC-only drop must shadow a later bypass without producing a cgroup decision: %+v", decision)
				}
			}
		})
	}
}

func TestKeepExactBypassPrefixesDoesNotBroadenMappedIPv6(t *testing.T) {
	got := keepExactBypassPrefixes([]netip.Prefix{
		netip.MustParsePrefix("::ffff:192.0.2.0/120"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	})
	want := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
