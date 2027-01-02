//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"testing"

	ECommon "github.com/metacubex/mihomo/common/ebpf"
	"github.com/metacubex/mihomo/component/resolver"
)

func testInbound(t *testing.T, inbound *Inbound) *Inbound {
	t.Helper()
	inbound.bypassPublisher = resolver.NewEBPFBypassPublisher()
	inbound.tunOverlapWarnings.interval = tunOverlapWarningInterval
	claim := resolver.TunRouteClaimed.Load()
	t.Cleanup(func() {
		inbound.bypassPublisher.Close()
		resolver.TunRouteClaimed.Store(claim)
	})
	return inbound
}

func localPrivateBypass(tunDirect bool) *Inbound {
	return &Inbound{
		localEnabled:    true,
		localPolicy:     ECommon.LocalPolicy{BypassPrivateAddress: true},
		bypassTUNDirect: tunDirect,
	}
}

func TestPublishBypassPolicyPrivateAddress(t *testing.T) {
	for _, test := range []struct {
		name    string
		inbound *Inbound
	}{
		{name: "local", inbound: localPrivateBypass(true)},
		{name: "shared", inbound: &Inbound{
			sharedEnabled: true, sharedBypassPrivate: true, bypassTUNDirect: true,
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolver.TunRouteClaimed.Store(nil)
			inbound := testInbound(t, test.inbound)
			inbound.publishBypassPolicyLocked()

			excludes := resolver.EBPFRouteExcludePrefixes.Load()
			if excludes == nil || len(*excludes) != len(ECommon.PrivateAddressPrefixes()) {
				t.Fatalf("expected the private set to be excluded, got %v", excludes)
			}
			published := resolver.EBPFBypassPolicyValue.Load()
			if published == nil || len(published.Prefixes) != len(ECommon.PrivateAddressPrefixes()) {
				t.Fatalf("expected the private set in the published policy, got %v", published)
			}
			if published.DirectSet == nil || !published.DirectSet.Contains(netip.MustParseAddr("192.168.1.1")) {
				t.Fatal("expected a usable membership set")
			}
		})
	}
}

func TestPublishBypassPolicyIgnoresDisabledRole(t *testing.T) {
	resolver.TunRouteClaimed.Store(nil)
	inbound := testInbound(t, &Inbound{
		localEnabled:        true,
		sharedEnabled:       false,
		sharedBypassPrivate: true,
	})
	inbound.publishBypassPolicyLocked()
	if excludes := resolver.EBPFRouteExcludePrefixes.Load(); excludes != nil {
		t.Fatalf("expected no route exclusion from a disabled shared role, got %v", *excludes)
	}
}

func TestPublishBypassPolicyRuleSetIsNotRouteExcluded(t *testing.T) {
	resolver.TunRouteClaimed.Store(nil)
	ruleSetPrefix := netip.MustParsePrefix("203.0.113.0/24")
	inbound := testInbound(t, &Inbound{bypassCIDR: []netip.Prefix{ruleSetPrefix}})
	inbound.publishBypassPolicyLocked()

	if excludes := resolver.EBPFRouteExcludePrefixes.Load(); excludes != nil {
		t.Fatalf("expected no route exclusion without private bypass, got %v", *excludes)
	}
	published := resolver.EBPFBypassPolicyValue.Load()
	if published == nil || len(published.Prefixes) != 1 || published.Prefixes[0] != ruleSetPrefix {
		t.Fatalf("expected the rule-set prefix to be published, got %v", published)
	}
}

func TestPublishBypassPolicyClearsStale(t *testing.T) {
	inbound := testInbound(t, localPrivateBypass(true))
	inbound.publishBypassPolicyLocked()
	if resolver.EBPFBypassPolicyValue.Load() == nil {
		t.Fatal("expected a policy to be published first")
	}

	inbound.localPolicy.BypassPrivateAddress = false
	inbound.publishBypassPolicyLocked()
	if published := resolver.EBPFBypassPolicyValue.Load(); published != nil {
		t.Fatalf("expected a stale policy to be cleared, got %v", published)
	}
	if excludes := resolver.EBPFRouteExcludePrefixes.Load(); excludes != nil {
		t.Fatalf("expected stale route exclusions to be cleared, got %v", *excludes)
	}
}
