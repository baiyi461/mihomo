//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"testing"

	ECommon "github.com/metacubex/mihomo/common/ebpf"
)

func TestPolicyConvergenceTracksPortOnlyRefreshes(t *testing.T) {
	state := policyConvergenceState{}
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	previous := policyScopeSnapshot{prefixes: prefixes}
	state.expect(previous, previous)
	state.commit([]string{"cgroup"}, []string{"shared_packet_rewrite"})
	before := state.snapshot()

	next := policyScopeSnapshot{prefixes: prefixes, ports: []ECommon.PortRange{{Start: 443, End: 443}}}
	state.expect(next, previous)
	state.fail(false)
	failed := state.snapshot()
	if !failed.Local.Dirty || !failed.Local.NeedsRetry || failed.Local.RetryCount != 1 {
		t.Fatalf("failed port-only refresh was not reported: %+v", failed.Local)
	}
	if failed.Local.ExpectedVersion <= before.Local.AppliedVersion {
		t.Fatalf("failed port-only refresh did not advance the expected version: before=%+v after=%+v", before.Local, failed.Local)
	}
	if failed.Local.ExpectedPortRanges != 1 || failed.Local.AppliedPortRanges != 0 {
		t.Fatalf("failed port-only refresh changed applied state: %+v", failed.Local)
	}
	state.expect(next, previous)
	state.commit([]string{"cgroup"}, []string{"shared_packet_rewrite"})
	after := state.snapshot()
	if after.Local.AppliedVersion != failed.Local.ExpectedVersion || after.Local.AppliedPortRanges != 1 || after.Local.Dirty {
		t.Fatalf("retry did not converge without bumping the policy version: %+v", after.Local)
	}
}

func TestPolicyConvergenceRefreshesLateBackendSet(t *testing.T) {
	state := policyConvergenceState{}
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	state.expect(policyScopeSnapshot{prefixes: prefixes}, policyScopeSnapshot{prefixes: prefixes})
	state.commit([]string{"cgroup"}, nil)
	state.refreshBackends([]string{"cgroup"}, []string{"shared_packet_rewrite"})

	diagnostics := state.snapshot()
	backend, ok := diagnostics.Shared.Backends["shared_packet_rewrite"]
	if !ok || !backend.Known {
		t.Fatalf("late shared backend was not recorded as known: %+v", diagnostics.Shared.Backends)
	}
}
