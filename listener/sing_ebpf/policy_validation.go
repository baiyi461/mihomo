//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"slices"

	MEBPF "github.com/metacubex/mihomo-ebpf"
	E "github.com/metacubex/sing/common/exceptions"
)

type localPolicyConfig struct {
	BypassPrivateAddress bool
	IncludeUIDConfigured bool
	IncludeUID           []MEBPF.UIDRange
	ExcludeUID           []MEBPF.UIDRange
}

type portPolicyAction uint8

const (
	portPolicyBypass portPolicyAction = iota
	portPolicyDropIfSelected
)

type portRange struct {
	Start  uint16
	End    uint16
	Action portPolicyAction
}

// These are configurable routing exceptions, not the kernel's unconditional
// safety exemptions (e.g. loopback or multicast).
var privateBypassPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func privateAddressPrefixes() []netip.Prefix { return slices.Clone(privateBypassPrefixes) }

// Keep the adapter's admission limit for rule offload even though the backend
// can allocate larger maps. First match wins; an unsupported cgroup drop
// still shadows subsequent bypass ranges for that port.
func validatePortPolicy(ranges []portRange, tcp, udp, allowDrop bool) error {
	protocols := 0
	if tcp {
		protocols++
	}
	if udp {
		protocols++
	}
	const maxPortEntries = 4096
	seen := make(map[uint16]struct{})
	for _, r := range ranges {
		if r.Start == 0 || r.Start > r.End {
			return E.New("invalid eBPF port policy range")
		}
		if r.Action != portPolicyBypass && r.Action != portPolicyDropIfSelected {
			return E.New("invalid eBPF port policy action")
		}
		if protocols == 0 {
			continue
		}
		for port := uint32(r.Start); port <= uint32(r.End); port++ {
			p := uint16(port)
			if _, exists := seen[p]; exists {
				continue
			}
			seen[p] = struct{}{}
			if (allowDrop || r.Action != portPolicyDropIfSelected) && len(seen)*protocols > maxPortEntries {
				return E.New("eBPF port policy exceeds map capacity")
			}
		}
	}
	return nil
}

// validatePolicyLocked expects policyAccess to be held for writing.
func (i *Inbound) validatePolicyLocked() error {
	if _, _, err := normalizeFakeIPPrefixPair(i.fakeIPIPv4Prefix, i.fakeIPIPv6Prefix); err != nil {
		return err
	}
	localPorts := effectiveBypassPortRanges(i.localBypassPort, i.staticBypassPorts, i.localDNSMode)
	sharedPorts := effectiveBypassPortRanges(i.sharedBypassPort, i.staticBypassPorts, i.sharedDNSMode)
	for _, scope := range []struct {
		name       string
		ports      []portRange
		allowDrop  bool
		exclusions []netip.Prefix
	}{
		{"local", localPorts, i.localTCEnabled(), i.localBypassExclude},
		{"shared", sharedPorts, i.sharedEnabled, i.sharedBypassExclude},
	} {
		if err := validatePortPolicy(scope.ports, i.enableTCP, i.enableUDP, scope.allowDrop); err != nil {
			return E.Cause(err, "compile ", scope.name, " eBPF port bypass policy")
		}
		for _, prefix := range scope.exclusions {
			if !prefix.IsValid() || prefix.Addr().Is4In6() && prefix.Bits() < 96 {
				return E.New("invalid ", scope.name, " bypass-exclude prefix: ", prefix)
			}
		}
		policy, err := MEBPF.CompileBypassCIDRPolicy(scope.exclusions)
		if err != nil {
			return E.Cause(err, scope.name, " bypass-exclude")
		}
		v4, v6 := policy.Counts()
		if max(v4, v6) > 4096 {
			return E.New(scope.name, " bypass-exclude exceeds map capacity")
		}
	}
	if max(len(i.sharedIncludeMAC), len(i.sharedExcludeMAC)) > 1024 {
		return E.New("eBPF source MAC policy exceeds map capacity")
	}
	defaultAction, uid := cgroupUIDDecisions(i.localPolicy)
	_, err := MEBPF.CompileActionPolicy(MEBPF.ActionPolicy{
		Local:  MEBPF.ActionScope{Default: defaultAction, UID: uid},
		Shared: i.sharedSourceScope(),
	})
	if err != nil {
		return E.Cause(err, "compile eBPF policy")
	}
	return nil
}
