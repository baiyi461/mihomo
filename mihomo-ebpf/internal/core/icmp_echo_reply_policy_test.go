//go:build with_ebpf && (linux || android)

package core

import (
	"net/netip"
	"slices"
	"testing"
)

// The listener opts into explicit selection so an ordinary bypass exclusion
// does not become an ICMP responder address, even in a family with no Fake IP.
func TestExplicitICMPEchoReplyUsesOnlyMarkedDestinations(t *testing.T) {
	fakeIP := netip.MustParsePrefix("198.18.0.0/15")
	localForce := netip.MustParsePrefix("192.0.2.0/24")
	sharedForce := netip.MustParsePrefix("2001:db8::/32")
	policy, err := CompileActionPolicy(ActionPolicy{
		Local: ActionScope{DestinationCIDR: []CIDRDecision{
			{Prefix: fakeIP, Action: DecisionIntercept, EchoReply: true},
			{Prefix: localForce, Action: DecisionIntercept},
		}},
		Shared: ActionScope{DestinationCIDR: []CIDRDecision{
			{Prefix: sharedForce, Action: DecisionIntercept},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	explicit := policy.echoReplyPolicySelection(true)
	if !slices.Equal(explicit.localForce.ipv4, []netip.Prefix{fakeIP}) ||
		len(explicit.localForce.ipv6)+len(explicit.sharedForce.ipv4)+len(explicit.sharedForce.ipv6) != 0 {
		t.Fatalf("explicit responder included unmarked force destinations: %+v %+v", explicit.localForce, explicit.sharedForce)
	}
	implicit := policy.echoReplyPolicySelection(false)
	if !slices.Equal(implicit.sharedForce.ipv6, []netip.Prefix{sharedForce}) {
		t.Fatal("implicit responder lost its force-prefix fallback")
	}
}
