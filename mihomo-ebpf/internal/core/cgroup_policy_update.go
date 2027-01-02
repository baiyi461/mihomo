//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"net/netip"
	"slices"
	"time"

	CiliumEBPF "github.com/cilium/ebpf"
)

// Leave room for a consumer's explicit TCP and UDP infrastructure-port actions.
const mutablePortPolicyCapacity = 4098

// SetMandatoryDestinations updates the two optional destination prefixes that
// take precedence over regular port, UID and special-address bypass policy.
func (b *CgroupBackend) SetMandatoryDestinations(ipv4, ipv6 netip.Prefix) (bool, error) {
	if b == nil {
		return false, errBackendClosed
	}
	ipv4, err := normalizeAddressPrefix("mandatory IPv4 destination", ipv4, true)
	if err != nil {
		return false, err
	}
	ipv6, err = normalizeAddressPrefix("mandatory IPv6 destination", ipv6, false)
	if err != nil {
		return false, err
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.health.requireUsable(b.runtime != nil); err != nil {
		return false, err
	}
	old4, old6 := b.mandatoryIPv4, b.mandatoryIPv6
	if ipv4 == old4 && ipv6 == old6 {
		return false, nil
	}
	b.mandatoryIPv4, b.mandatoryIPv6 = ipv4, ipv6
	if err := b.publishPolicyChangeLocked(); err != nil {
		b.mandatoryIPv4, b.mandatoryIPv6 = old4, old6
		return false, err
	}
	return true, nil
}

// SetUDPTimeout changes the timeout used by existing and future UDP flows.
func (b *CgroupBackend) SetUDPTimeout(timeout time.Duration) error {
	if b == nil {
		return errBackendClosed
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.health.requireUsable(b.runtime != nil); err != nil {
		return err
	}
	if !b.runtime.enable_udp {
		return nil
	}
	seconds, err := cgroupUDPTimeoutSeconds(timeout)
	if err != nil || seconds == b.udpTimeoutSeconds {
		return err
	}
	previous := b.udpTimeoutSeconds
	b.udpTimeoutSeconds = seconds
	if b.listenerPort != 0 {
		if err := b.updateCgroupControl(b.listenerPort); err != nil {
			b.udpTimeoutSeconds = previous
			return err
		}
	}
	return nil
}

// UpdateForcedDestinations replaces the destination intercept set without
// changing the independently managed destination pass set.
func (b *CgroupBackend) UpdateForcedDestinations(decisions []CIDRDecision) (bool, error) {
	if b == nil {
		return false, errBackendClosed
	}
	for _, decision := range decisions {
		if !decision.Prefix.IsValid() || decision.Action != DecisionIntercept || decision.EchoReply {
			return false, errors.New("invalid cgroup forced destination decision")
		}
	}
	next, err := compileCIDRDecisions(decisions, DecisionIntercept, false)
	if err != nil {
		return false, err
	}
	if err := checkLPMTriePolicyCompatibility("eBPF cgroup forced destinations", len(next.ipv4)+len(next.ipv6)); err != nil {
		return false, err
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.health.requireUsable(b.runtime != nil); err != nil {
		return false, err
	}
	previous := b.forceCIDRs
	replace := func(from, to dualStackCIDRPrefixes) (bool, error) {
		return replaceDualStackCIDRPolicy(b.runtime.maps["cgroup_force4"], b.runtime.maps["cgroup_force6"], from, to, "eBPF cgroup ", "forced destination")
	}
	changed, err := replace(previous, next)
	if policyRollbackFailed(err) {
		return false, b.invalidateLocked("forced destination policy", err)
	}
	if err != nil || !changed {
		return false, err
	}
	b.forceCIDRs = next
	if err := b.publishPolicyChangeLocked(); err != nil {
		b.forceCIDRs = previous
		if _, rollbackErr := replace(next, previous); rollbackErr != nil {
			return false, b.invalidateLocked("forced destination policy", policyUpdateError(err, rollbackErr))
		}
		return false, err
	}
	return true, nil
}

// UpdatePortDecisions replaces the complete set of destination-port actions.
func (b *CgroupBackend) UpdatePortDecisions(decisions []PortDecision) (bool, error) {
	if b == nil {
		return false, errBackendClosed
	}
	next, err := compilePortDecisions(decisions, "cgroup")
	if err != nil {
		return false, err
	}
	if err := validateCgroupPorts(next); err != nil {
		return false, err
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.health.requireUsable(b.runtime != nil); err != nil {
		return false, err
	}
	previous := b.portDecisions
	changed, err := replacePortDecisions(b.runtime.maps["cgroup_bypass_port"], previous, next)
	if policyRollbackFailed(err) {
		return false, b.invalidateLocked("port policy", err)
	}
	if err != nil || !changed {
		return false, err
	}
	b.runtime.bypass_port_policy = len(next) > 0
	if err := b.publishPolicyChangeLocked(); err != nil {
		b.runtime.bypass_port_policy = len(previous) > 0
		if _, rollbackErr := replacePortDecisions(b.runtime.maps["cgroup_bypass_port"], next, previous); rollbackErr != nil {
			return false, b.invalidateLocked("port policy", policyUpdateError(err, rollbackErr))
		}
		return false, err
	}
	b.portDecisions = next
	return true, nil
}

func validateCgroupPorts(entries []compiledPortDecision) error {
	for _, entry := range entries {
		if entry.action == portActionDropSelected {
			return errors.New("selected port drop requires a TC local data plane")
		}
	}
	return nil
}

func (b *CgroupBackend) publishPolicyChangeLocked() error {
	if b.listenerPort == 0 {
		return nil
	}
	previous := b.networkGeneration
	b.networkGeneration = nextNetworkGeneration(previous)
	if err := b.updateCgroupControl(b.listenerPort); err != nil {
		b.networkGeneration = previous
		return err
	}
	return nil
}

func replacePortDecisions(target *CiliumEBPF.Map, previous, next []compiledPortDecision) (bool, error) {
	if slices.Equal(previous, next) {
		return false, nil
	}
	if target == nil {
		return false, errBackendClosed
	}
	if uint32(len(next)) > target.MaxEntries() {
		return false, ErrPolicyCapacity
	}
	return replacePortDecisionEntries(previous, next, int(target.MaxEntries()),
		func(entry compiledPortDecision) error { return target.Put(&entry.key, &entry.action) },
		func(key tcPortKey) error { return target.Delete(&key) },
	)
}

func replacePortDecisionEntries(previous, next []compiledPortDecision, capacity int, put func(compiledPortDecision) error, remove func(tcPortKey) error) (bool, error) {
	before := make(map[tcPortKey]compiledPortDecision, len(previous))
	after := make(map[tcPortKey]compiledPortDecision, len(next))
	for _, entry := range previous {
		before[entry.key] = entry
	}
	for _, entry := range next {
		after[entry.key] = entry
	}
	var removed, written []compiledPortDecision
	rollback := func(err error) error {
		var rollbackErr error
		for _, entry := range written {
			if old, ok := before[entry.key]; ok {
				rollbackErr = errors.Join(rollbackErr, put(old))
			} else {
				rollbackErr = errors.Join(rollbackErr, remove(entry.key))
			}
		}
		for _, entry := range removed {
			rollbackErr = errors.Join(rollbackErr, put(entry))
		}
		return policyUpdateError(err, rollbackErr)
	}
	var obsolete []compiledPortDecision
	for _, entry := range previous {
		if _, ok := after[entry.key]; !ok {
			obsolete = append(obsolete, entry)
		}
	}
	// Retain old decisions until replacements are installed, except where we
	// must free entries to stay within the map's capacity.
	toFree := max(0, len(next)+len(obsolete)-capacity)
	drop := func(entries []compiledPortDecision) error {
		for _, entry := range entries {
			if err := remove(entry.key); err != nil {
				return err
			}
			removed = append(removed, entry)
		}
		return nil
	}
	if err := drop(obsolete[:toFree]); err != nil {
		return false, rollback(err)
	}
	for _, entry := range next {
		if old, ok := before[entry.key]; ok && old == entry {
			continue
		}
		if err := put(entry); err != nil {
			return false, rollback(err)
		}
		written = append(written, entry)
	}
	if err := drop(obsolete[toFree:]); err != nil {
		return false, rollback(err)
	}
	return len(removed)+len(written) != 0, nil
}
