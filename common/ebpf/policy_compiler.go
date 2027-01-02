//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"
	"slices"

	E "github.com/metacubex/sing/common/exceptions"
)

type PolicyConfig struct {
	LocalBypassExclude  []netip.Prefix
	SharedBypassExclude []netip.Prefix
	EnableTCP           bool
	EnableUDP           bool
	Local               LocalPolicy
	SharedDNSMode       DNSMode
	SharedBypassPrivate bool
	FakeIPIPv4          netip.Prefix
	FakeIPIPv6          netip.Prefix
	IncludeSourceCIDR   []netip.Prefix
	ExcludeSourceCIDR   []netip.Prefix
	IncludeSourceMAC    []MACAddress
	ExcludeSourceMAC    []MACAddress
	LocalBypassPort     []PortRange
	SharedBypassPort    []PortRange
	LocalAllowPortDrop  bool
	SharedAllowPortDrop bool
}

// CompiledPolicy is an immutable policy snapshot shared by all eBPF data
// planes created for one inbound.
type CompiledPolicy struct {
	localBypassExclude      dualStackCIDRPrefixes
	sharedBypassExclude     dualStackCIDRPrefixes
	local                   LocalPolicy
	uidEntries              []uidLPMKey
	uidDefaultBypass        bool
	sharedDNSMode           DNSMode
	sharedBypassPrivate     bool
	fakeIPIPv4              netip.Prefix
	fakeIPIPv6              netip.Prefix
	includeSource           dualStackCIDRPrefixes
	excludeSource           dualStackCIDRPrefixes
	includeSourceMAC        []MACAddress
	excludeSourceMAC        []MACAddress
	localBypassPortEntries  []tcPortPolicyEntry
	sharedBypassPortEntries []tcPortPolicyEntry
}

func CompilePolicy(config PolicyConfig) (CompiledPolicy, error) {
	uidEntries, uidDefaultBypass, err := compileUIDPolicy(config.Local)
	if err != nil {
		return CompiledPolicy{}, err
	}
	fakeIPIPv4, err := normalizeAddressPrefix("IPv4 FakeIP range", config.FakeIPIPv4, true)
	if err != nil {
		return CompiledPolicy{}, err
	}
	fakeIPIPv6, err := normalizeAddressPrefix("IPv6 FakeIP range", config.FakeIPIPv6, false)
	if err != nil {
		return CompiledPolicy{}, err
	}
	includeIPv4, includeIPv6, err := compileBypassCIDRPolicy(config.IncludeSourceCIDR)
	if err != nil {
		return CompiledPolicy{}, E.Cause(err, "compile eBPF include source CIDR policy")
	}
	excludeIPv4, excludeIPv6, err := compileBypassCIDRPolicy(config.ExcludeSourceCIDR)
	if err != nil {
		return CompiledPolicy{}, E.Cause(err, "compile eBPF exclude source CIDR policy")
	}
	if len(includeIPv4) > maxSharedSourceCIDRPolicyEntries || len(includeIPv6) > maxSharedSourceCIDRPolicyEntries ||
		len(excludeIPv4) > maxSharedSourceCIDRPolicyEntries || len(excludeIPv6) > maxSharedSourceCIDRPolicyEntries {
		return CompiledPolicy{}, E.New("eBPF source CIDR policy exceeds map capacity")
	}
	if len(config.IncludeSourceMAC) > maxSharedSourceMACPolicyEntries ||
		len(config.ExcludeSourceMAC) > maxSharedSourceMACPolicyEntries {
		return CompiledPolicy{}, E.New("eBPF source MAC policy exceeds map capacity")
	}
	localBypassPorts := config.LocalBypassPort
	if config.Local.DNSMode != DNSModeOff {
		localBypassPorts = excludeDNSPortRange(localBypassPorts)
	}
	sharedBypassPorts := config.SharedBypassPort
	if config.SharedDNSMode != DNSModeOff {
		sharedBypassPorts = excludeDNSPortRange(sharedBypassPorts)
	}
	localBypassPortEntries, err := compilePortPolicy(localBypassPorts, config.EnableTCP, config.EnableUDP, config.LocalAllowPortDrop)
	if err != nil {
		return CompiledPolicy{}, E.Cause(err, "compile local eBPF port bypass policy")
	}
	sharedBypassPortEntries, err := compilePortPolicy(sharedBypassPorts, config.EnableTCP, config.EnableUDP, config.SharedAllowPortDrop)
	if err != nil {
		return CompiledPolicy{}, E.Cause(err, "compile shared eBPF port bypass policy")
	}
	localForce, err := compileBypassExclude(config.LocalBypassExclude)
	if err != nil {
		return CompiledPolicy{}, E.Cause(err, "local bypass-exclude")
	}
	sharedForce, err := compileBypassExclude(config.SharedBypassExclude)
	if err != nil {
		return CompiledPolicy{}, E.Cause(err, "shared bypass-exclude")
	}
	local := config.Local
	local.IncludeUID = slices.Clone(local.IncludeUID)
	local.ExcludeUID = slices.Clone(local.ExcludeUID)
	return CompiledPolicy{
		localBypassExclude:      localForce,
		sharedBypassExclude:     sharedForce,
		local:                   local,
		uidEntries:              uidEntries,
		uidDefaultBypass:        uidDefaultBypass,
		sharedDNSMode:           config.SharedDNSMode,
		sharedBypassPrivate:     config.SharedBypassPrivate,
		fakeIPIPv4:              fakeIPIPv4,
		fakeIPIPv6:              fakeIPIPv6,
		includeSource:           dualStackCIDRPrefixes{ipv4: includeIPv4, ipv6: includeIPv6},
		excludeSource:           dualStackCIDRPrefixes{ipv4: excludeIPv4, ipv6: excludeIPv6},
		includeSourceMAC:        slices.Clone(config.IncludeSourceMAC),
		excludeSourceMAC:        slices.Clone(config.ExcludeSourceMAC),
		localBypassPortEntries:  localBypassPortEntries,
		sharedBypassPortEntries: sharedBypassPortEntries,
	}, nil
}

func compilePortPolicy(ranges []PortRange, enableTCP, enableUDP, allowDrop bool) ([]tcPortPolicyEntry, error) {
	var entries []tcPortPolicyEntry
	seen := make(map[tcPortKey]struct{})
	protocols := enabledPortProtocols(enableTCP, enableUDP)
	for _, portRange := range ranges {
		if portRange.Start == 0 || portRange.Start > portRange.End {
			return nil, E.New("invalid eBPF port policy range")
		}
		if portRange.Action != PortPolicyBypass && portRange.Action != PortPolicyDropIfSelected {
			return nil, E.New("invalid eBPF port policy action")
		}
		for port := uint32(portRange.Start); port <= uint32(portRange.End); port++ {
			for _, protocol := range protocols {
				key := tcPortKey{Protocol: protocol, Port: uint16(port)}
				if _, exists := seen[key]; exists {
					continue
				}
				seen[key] = struct{}{}
				if portRange.Action == PortPolicyDropIfSelected && !allowDrop {
					continue
				}
				value := uint8(1)
				if portRange.Action == PortPolicyDropIfSelected {
					value = 3
				}
				entries = append(entries, tcPortPolicyEntry{key: key, value: value})
				if len(seen) > tcPortPolicyCapacity {
					return nil, E.New("eBPF port policy exceeds map capacity")
				}
			}
		}
	}
	return entries, nil
}

func enabledPortProtocols(enableTCP, enableUDP bool) []uint8 {
	var protocols []uint8
	if enableTCP {
		protocols = append(protocols, ProtocolTCP)
	}
	if enableUDP {
		protocols = append(protocols, ProtocolUDP)
	}
	return protocols
}

func excludeDNSPortRange(ranges []PortRange) []PortRange {
	filtered := make([]PortRange, 0, len(ranges)+1)
	for _, portRange := range ranges {
		switch {
		case portRange.Start < 53 && portRange.End > 53:
			filtered = append(filtered,
				PortRange{Start: portRange.Start, End: 52, Action: portRange.Action},
				PortRange{Start: 54, End: portRange.End, Action: portRange.Action},
			)
		case portRange.Start < 53 && portRange.End == 53:
			filtered = append(filtered, PortRange{Start: portRange.Start, End: 52, Action: portRange.Action})
		case portRange.Start == 53 && portRange.End > 53:
			filtered = append(filtered, PortRange{Start: 54, End: portRange.End, Action: portRange.Action})
		case portRange.Start == 53:
			continue
		default:
			filtered = append(filtered, portRange)
		}
	}
	return filtered
}

func ValidatePortPolicy(ranges []PortRange, enableTCP, enableUDP bool) error {
	_, err := compilePortPolicy(ranges, enableTCP, enableUDP, true)
	return err
}
