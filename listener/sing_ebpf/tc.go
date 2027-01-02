//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"time"

	MEBPF "github.com/metacubex/mihomo-ebpf"
)

func (i *Inbound) requestTCFlowSweep() {
	select {
	case i.tcFlowWake <- struct{}{}:
	default:
	}
}

func (i *Inbound) sweepTCFlows() (MEBPF.TCFlowSweepResult, error) {
	backend := i.tcBackend()
	if backend == nil {
		return MEBPF.TCFlowSweepResult{Complete: true}, nil
	}
	result, err := backend.SweepFlows(i.udpTimeoutValue(), udpIdleSweepBudget)
	if err != nil {
		i.udpWarnings.cleanup.warn(i.logWarn, "sweep TC eBPF ", result.FailureMap, ": ", err)
	}
	i.tcMaintenanceMu.Lock()
	defer i.tcMaintenanceMu.Unlock()
	for index, sample := range []struct {
		name             string
		usage            MEBPF.MapUsage
		scanned, removed uint32
		known            bool
	}{
		{"tc_assignment", result.Usage, result.Scanned, result.Removed, result.UsageKnown},
		{"tc_return", result.ReturnUsage, result.ReturnScanned, result.ReturnRemoved, result.ReturnUsageKnown},
	} {
		m := &i.tcMaintenance[index]
		m.Name, m.UpdatedAt = sample.name, time.Now()
		m.Passes++
		m.Scanned += uint64(sample.scanned)
		m.Removed += uint64(sample.removed)
		m.Complete, m.UsageKnown = result.Complete && err == nil, sample.known && err == nil
		if sample.usage.Capacity != 0 {
			m.Capacity = sample.usage.Capacity
		}
		if m.UsageKnown {
			m.Entries = sample.usage.Entries
		}
		m.LastError = ""
		if err != nil {
			m.Failures++
			m.LastError = err.Error()
		}
	}
	return result, err
}

func (i *Inbound) tcMapMaintenance() []mapMaintenance {
	i.tcMaintenanceMu.Lock()
	defer i.tcMaintenanceMu.Unlock()
	if i.tcMaintenance[0].Passes == 0 {
		return nil
	}
	return []mapMaintenance{i.tcMaintenance[0], i.tcMaintenance[1]}
}

func (i *Inbound) tcPortDecisions(ranges []portRange, shared bool) []MEBPF.PortDecision {
	mode := i.localDNSMode
	if shared {
		mode = i.sharedDNSMode
	}
	return i.destinationPortDecisions(ranges, mode, true)
}

func tcForcedDecisions(exclusions []netip.Prefix, ipv4, ipv6 netip.Prefix, echo bool) []MEBPF.CIDRDecision {
	decisions := cgroupDestinationDecisions(exclusions, MEBPF.DecisionIntercept)
	for _, prefix := range []netip.Prefix{ipv4, ipv6} {
		if prefix.IsValid() {
			decisions = append(decisions, MEBPF.CIDRDecision{Prefix: prefix, Action: MEBPF.DecisionIntercept, EchoReply: echo})
		}
	}
	return decisions
}

func (i *Inbound) tcForcedDestinations(ipv4, ipv6 netip.Prefix) (local, shared []MEBPF.CIDRDecision) {
	if i.localTCEnabled() {
		local = tcForcedDecisions(i.localBypassExclude, ipv4, ipv6, i.fakeIPICMPReply)
	}
	if i.sharedSocketAssignEnabled() {
		shared = tcForcedDecisions(i.sharedBypassExclude, ipv4, ipv6, i.fakeIPICMPReply)
	}
	return
}

func (i *Inbound) compileTCPolicy() (MEBPF.CompiledPolicy, error) {
	localForce, sharedForce := i.tcForcedDestinations(i.fakeIPIPv4Prefix, i.fakeIPIPv6Prefix)
	var policy MEBPF.ActionPolicy
	if i.localTCEnabled() {
		defaultAction, uid := cgroupUIDDecisions(i.localPolicy)
		policy.Local = MEBPF.ActionScope{
			Default:         defaultAction,
			UID:             uid,
			DestinationCIDR: append(localForce, cgroupPassDecisions(i.bypassRuleSetPolicy, i.localPolicy.BypassPrivateAddress)...),
			DestinationPort: i.tcPortDecisions(effectiveBypassPortRanges(i.localBypassPort, i.staticBypassPorts, i.localDNSMode), false),
		}
	}
	if i.sharedSocketAssignEnabled() {
		policy.Shared = i.sharedActionScope(sharedForce)
	}
	return MEBPF.CompileActionPolicy(policy)
}

// sharedActionScope keeps both shared backends on the same ordered policy.
func (i *Inbound) sharedActionScope(force []MEBPF.CIDRDecision) MEBPF.ActionScope {
	scope := i.sharedSourceScope()
	scope.DestinationCIDR = append(force, cgroupPassDecisions(i.sharedBypassRuleSetPolicy, i.sharedBypassPrivate)...)
	scope.DestinationPort = i.tcPortDecisions(effectiveBypassPortRanges(i.sharedBypassPort, i.staticBypassPorts, i.sharedDNSMode), true)
	return scope
}

func (i *Inbound) sharedSourceScope() MEBPF.ActionScope {
	scope := MEBPF.ActionScope{Default: MEBPF.DecisionIntercept}
	if len(i.sharedOptions.IncludeSourceCIDR)+len(i.sharedIncludeMAC) > 0 {
		scope.Default = MEBPF.DecisionPass
	}
	for _, rule := range []struct {
		cidrs  []netip.Prefix
		macs   []MEBPF.MACAddress
		action MEBPF.Decision
	}{
		{i.sharedOptions.IncludeSourceCIDR, i.sharedIncludeMAC, MEBPF.DecisionIntercept},
		{i.sharedOptions.ExcludeSourceCIDR, i.sharedExcludeMAC, MEBPF.DecisionPass},
	} {
		scope.SourceCIDR = append(scope.SourceCIDR, cgroupDestinationDecisions(rule.cidrs, rule.action)...)
		for _, mac := range rule.macs {
			scope.SourceMAC = append(scope.SourceMAC, MEBPF.MACDecision{Address: MEBPF.MACAddress(mac), Action: rule.action})
		}
	}
	return scope
}

// The caller holds bypassRuleSetAccess, which also guards Fake-IP and port
// changes made by policy refresh.
func (i *Inbound) compileSharedRewritePolicy() (MEBPF.CompiledPolicy, error) {
	scope := i.sharedActionScope(i.sharedRewriteForcedDestinations(i.fakeIPIPv4Prefix, i.fakeIPIPv6Prefix))
	scope.DestinationPort = i.sharedRewritePortDecisions(effectiveBypassPortRanges(i.sharedBypassPort, i.staticBypassPorts, i.sharedDNSMode))
	return MEBPF.CompileActionPolicy(MEBPF.ActionPolicy{
		Shared: scope,
	})
}

func (i *Inbound) sharedRewriteForcedDestinations(ipv4, ipv6 netip.Prefix) []MEBPF.CIDRDecision {
	if !i.sharedRewriteIPv6Enabled() {
		ipv6 = netip.Prefix{}
	}
	return tcForcedDecisions(i.sharedBypassExclude, ipv4, ipv6, i.fakeIPICMPReply)
}

func (i *Inbound) sharedRewritePortDecisions(ranges []portRange) []MEBPF.PortDecision {
	decisions := i.tcPortDecisions(ranges, true)
	for index := range decisions {
		decision := &decisions[index]
		// DNS off is unconditional. Ordinary bypass lets an established
		// rewrite continue to restore its token and only affects new flows.
		if decision.Port != 53 && decision.Action == MEBPF.DecisionPass {
			decision.AfterSelectors = true
		}
	}
	return decisions
}
