//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"sync"
	"time"

	MEBPF "github.com/metacubex/mihomo-ebpf"
	ECommon "github.com/metacubex/mihomo/common/ebpf"
	"github.com/metacubex/mihomo/log"

	E "github.com/metacubex/sing/common/exceptions"
)

type cgroupBackend struct {
	*MEBPF.CgroupBackend
	maintenanceMu sync.Mutex
	maintenance   ECommon.MapMaintenance
}

func (b *cgroupBackend) RequiresRebuild() bool {
	return b != nil && b.CgroupBackend.RequiresRebuild()
}

func cgroupDestinationDecisions(prefixes []netip.Prefix, action MEBPF.Decision) []MEBPF.CIDRDecision {
	var decisions []MEBPF.CIDRDecision
	for _, prefix := range prefixes {
		decisions = append(decisions, MEBPF.CIDRDecision{Prefix: prefix, Action: action})
	}
	return decisions
}

func cgroupPassDecisions(policy ECommon.BypassCIDRPolicy, bypassPrivate bool) []MEBPF.CIDRDecision {
	prefixes := policy.Prefixes()
	if bypassPrivate {
		prefixes = append(prefixes, ECommon.PrivateAddressPrefixes()...)
	}
	return cgroupDestinationDecisions(prefixes, MEBPF.DecisionPass)
}

func cgroupUIDDecisions(policy ECommon.LocalPolicy) (MEBPF.Decision, []MEBPF.UIDDecision) {
	defaultAction := MEBPF.DecisionIntercept
	var decisions []MEBPF.UIDDecision
	if policy.IncludeUIDConfigured || len(policy.IncludeUID) > 0 {
		defaultAction = MEBPF.DecisionPass
		for _, r := range policy.IncludeUID {
			decisions = append(decisions, MEBPF.UIDDecision{Start: r.Start, End: r.End, Action: MEBPF.DecisionIntercept})
		}
	}
	for _, r := range policy.ExcludeUID {
		decisions = append(decisions, MEBPF.UIDDecision{Start: r.Start, End: r.End, Action: MEBPF.DecisionPass})
	}
	return defaultAction, decisions
}

func (i *Inbound) cgroupPortDecisions(ranges []ECommon.PortRange) []MEBPF.PortDecision {
	return i.destinationPortDecisions(ranges, i.localDNSMode, false)
}

func (i *Inbound) destinationPortDecisions(ranges []ECommon.PortRange, mode string, allowDrop bool) []MEBPF.PortDecision {
	var protocols []uint8
	if i.enableTCP {
		protocols = append(protocols, MEBPF.ProtocolTCP)
	}
	if i.enableUDP {
		protocols = append(protocols, MEBPF.ProtocolUDP)
	}
	dns := MEBPF.PortDecision{Port: 53, Action: MEBPF.DecisionIntercept}
	switch toCommonDNSMode(mode) {
	case ECommon.DNSModeOff:
		dns.Action = MEBPF.DecisionPass
	case ECommon.DNSModeRespectPolicy:
		dns.AfterSelectors = true
	}
	seen := make(map[uint16]struct{})
	var decisions []MEBPF.PortDecision
	for _, protocol := range protocols {
		dns.Protocol = protocol
		decisions = append(decisions, dns)
	}
	for _, r := range ranges {
		for port := uint32(r.Start); port <= uint32(r.End); port++ {
			p := uint16(port)
			if _, exists := seen[p]; exists || p == dns.Port {
				continue
			}
			seen[p] = struct{}{}
			decision := MEBPF.PortDecision{Port: p, Action: MEBPF.DecisionPass}
			if r.Action != ECommon.PortPolicyBypass {
				// The drop still shadows any later overlapping bypass on cgroup.
				if !allowDrop || r.Action != ECommon.PortPolicyDropIfSelected {
					continue
				}
				decision.Action = MEBPF.DecisionIntercept
				decision.DropIfSelected = true
			}
			for _, protocol := range protocols {
				decision.Protocol = protocol
				decisions = append(decisions, decision)
			}
		}
	}
	return decisions
}

func (i *Inbound) startCgroupSelfBypass() error {
	bypass, err := MEBPF.NewSelfBypass()
	if err != nil {
		return err
	}
	i.cgroupSelfBypass = bypass
	if err := bypass.Prepare(); err != nil {
		return E.Cause(err, "prepare cgroup eBPF self-bypass sockets")
	}
	if err := bypass.AttachCgroup(MEBPF.SelfBypassCgroupConfig{
		EnableTCP: i.enableTCP, EnableUDP: i.enableUDP, EnableIPv6: i.cgroupIPv6Enabled(), Direct: true,
	}); err != nil {
		log.Debugln("[EBPF] cgroup socket tracking unavailable; using socket-cookie registration: %s", err)
	}
	return nil
}

func (i *Inbound) prepareCgroupBackend() error {
	// Startup has not published the inbound and policy callbacks are not live.
	defaultAction, uid := cgroupUIDDecisions(i.localPolicy)
	local := MEBPF.ActionScope{
		Default:         defaultAction,
		UID:             uid,
		DestinationCIDR: cgroupPassDecisions(i.bypassRuleSetPolicy, i.localPolicy.BypassPrivateAddress),
		DestinationPort: i.cgroupPortDecisions(effectiveBypassPortRanges(i.localBypassPort, i.staticBypassPorts, i.localDNSMode)),
	}
	local.DestinationCIDR = append(local.DestinationCIDR, cgroupDestinationDecisions(i.localBypassExclude, MEBPF.DecisionIntercept)...)
	policy, err := MEBPF.CompileActionPolicy(MEBPF.ActionPolicy{Local: local})
	if err != nil {
		return err
	}
	backend, err := MEBPF.PrepareCgroup(MEBPF.CgroupConfig{
		Path:                          i.cgroupPath,
		EnableTCP:                     i.enableTCP,
		EnableUDP:                     i.enableUDP,
		EnableIPv6:                    i.cgroupIPv6Enabled(),
		RedirectIPv4:                  i.redirectIPv4Prefix,
		RedirectIPv6:                  i.redirectIPv6Prefix,
		MandatoryIPv4:                 i.fakeIPIPv4Prefix,
		MandatoryIPv6:                 i.fakeIPIPv6Prefix,
		PortInterceptSpecialAddresses: true,
		MapCapacity:                   i.cgroupMapCapacity(),
		UDPTimeout:                    i.udpTimeoutValue(),
		Policy:                        policy,
		SelfBypass:                    i.cgroupSelfBypass,
	})
	if err != nil {
		return err
	}
	i.setCgroupBackend(&cgroupBackend{CgroupBackend: backend})
	return nil
}

func (b *cgroupBackend) sweepUDPRecovery(idle time.Duration, budget uint32) (bool, error) {
	result, err := b.SweepUDPRecovery(idle, budget)
	b.maintenanceMu.Lock()
	defer b.maintenanceMu.Unlock()
	m := &b.maintenance
	m.Name, m.UpdatedAt = "cgroup_udp_recovery", time.Now()
	m.Passes++
	m.Scanned += uint64(result.Scanned)
	m.Removed += uint64(result.Removed)
	m.Complete, m.UsageKnown = result.Complete && err == nil, result.Complete && err == nil
	if err != nil {
		m.Failures++
		m.LastError = err.Error()
	} else {
		m.LastError = ""
		m.Capacity = result.Usage.Capacity
		if m.UsageKnown {
			m.Entries = result.Usage.Entries
		}
	}
	return result.Complete, err
}

func (b *cgroupBackend) MapMaintenance() []ECommon.MapMaintenance {
	b.maintenanceMu.Lock()
	defer b.maintenanceMu.Unlock()
	if b.maintenance.Passes == 0 {
		return nil
	}
	return []ECommon.MapMaintenance{b.maintenance}
}

func backendRuntimeResources(resources MEBPF.RuntimeResources) ECommon.RuntimeResources {
	result := ECommon.RuntimeResources{Error: resources.Error}
	for _, program := range resources.Programs {
		result.Programs = append(result.Programs, program.ID)
	}
	for _, m := range resources.Maps {
		result.Maps = append(result.Maps, m.ID)
	}
	return result
}
