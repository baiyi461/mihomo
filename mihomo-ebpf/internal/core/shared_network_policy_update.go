//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"net/netip"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// SetUDPTimeout changes the timeout used by existing and future UDP flows.
func (b *SharedPacketRewriteBackend) SetUDPTimeout(timeout time.Duration) error {
	if b == nil {
		return errBackendClosed
	}
	seconds, err := sharedNetworkUDPTimeoutSeconds(timeout)
	if err != nil {
		return err
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err = b.requireUsableLocked(); err != nil {
		return err
	}
	if seconds == b.control.UDPTimeoutSeconds {
		return nil
	}
	previous := b.control.UDPTimeoutSeconds
	b.control.UDPTimeoutSeconds = seconds
	if err = b.updateControl(); err != nil {
		b.control.UDPTimeoutSeconds = previous
		return E.Cause(err, "update shared packet-rewrite UDP timeout control")
	}
	return nil
}

// UpdatePortDecisions replaces the complete set of destination-port actions.
func (b *SharedPacketRewriteBackend) UpdatePortDecisions(decisions []PortDecision) (bool, error) {
	if b == nil {
		return false, errBackendClosed
	}
	next, err := compilePortDecisions(decisions, "shared-network")
	if err != nil {
		return false, err
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err = b.requireUsableLocked(); err != nil {
		return false, err
	}
	changed, err := replacePortDecisions(
		b.runtime.maps["shared_bypass_port"],
		b.sharedPortDecisions,
		next,
	)
	if policyRollbackFailed(err) {
		return false, b.invalidateLocked("bypass port policy", err)
	}
	if err != nil || !changed {
		return false, err
	}
	b.sharedPortDecisions = next
	return true, nil
}

// UpdateForcedDestinationDecisions replaces the shared force-intercept
// destinations. Each decision must be a valid intercept decision; EchoReply
// marks the subset the ICMP echo responder answers.
func (b *SharedPacketRewriteBackend) UpdateForcedDestinationDecisions(decisions []CIDRDecision, mandatoryIPv4 netip.Prefix) (bool, error) {
	if b == nil {
		return false, errBackendClosed
	}
	mandatoryIPv4, err := normalizeAddressPrefix("shared mandatory IPv4 destination", mandatoryIPv4, true)
	if err != nil {
		return false, err
	}
	force, echoReply, err := compileForcedDestinationDecisions(decisions, "shared-network")
	if err != nil {
		return false, err
	}
	entries := len(force.ipv4) + len(force.ipv6) + len(echoReply.ipv4) + len(echoReply.ipv6)
	if err = checkLPMTriePolicyCompatibility("shared-network eBPF forced destinations", entries); err != nil {
		return false, err
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err = b.requireUsableLocked(); err != nil {
		return false, err
	}

	previousForce, previousEchoReply := b.sharedForce, b.sharedEchoReply
	previousControl := b.control
	forceChanged := !equalDualStackCIDRPrefixes(previousForce, force)
	echoChanged := !equalDualStackCIDRPrefixes(previousEchoReply, echoReply)

	var forceFlags uint32
	if len(force.ipv4) > 0 {
		forceFlags |= sharedPacketRewriteFlagForceInterceptIPv4
	}
	if len(force.ipv6) > 0 {
		forceFlags |= sharedPacketRewriteFlagForceInterceptIPv6
	}
	forceFlagMask := uint32(sharedPacketRewriteFlagForceInterceptIPv4 | sharedPacketRewriteFlagForceInterceptIPv6)
	nextControl := previousControl
	nextControl.Flags = (nextControl.Flags &^ forceFlagMask) | forceFlags
	nextControl.setMandatoryIPv4(mandatoryIPv4)
	controlChanged := nextControl != previousControl

	icmpBackend := b.icmpEchoReply
	previousICMP := echoReplyForceSet(previousForce, previousEchoReply, b.icmpEchoReplyExplicit)
	nextICMP := echoReplyForceSet(force, echoReply, b.icmpEchoReplyExplicit)
	icmpChanged := icmpBackend != nil && !equalDualStackCIDRPrefixes(previousICMP, nextICMP)
	if !forceChanged && !controlChanged && !icmpChanged && !echoChanged {
		return false, nil
	}

	forceApplied := false
	if forceChanged {
		if _, err = replaceDualStackCIDRPolicy(
			b.runtime.maps["shared_force4"], b.runtime.maps["shared_force6"],
			previousForce, force, "shared-network ", "shared forced destination",
		); err != nil {
			if policyRollbackFailed(err) {
				return false, b.invalidateLocked("forced destination policy", err)
			}
			return false, err
		}
		forceApplied = true
	}
	rollbackForce := func() error {
		if !forceApplied {
			return nil
		}
		_, rollbackErr := replaceDualStackCIDRPolicy(
			b.runtime.maps["shared_force4"], b.runtime.maps["shared_force6"],
			force, previousForce, "shared-network ", "shared forced destination",
		)
		return rollbackErr
	}

	icmpApplied := false
	if icmpChanged {
		if _, err = icmpBackend.replaceForceCIDRs(dualStackCIDRPrefixes{}, nextICMP); err != nil {
			if rollbackErr := rollbackForce(); rollbackErr != nil {
				err = policyUpdateError(err, rollbackErr)
			}
			if policyRollbackFailed(err) {
				return false, b.invalidateLocked("forced destination policy", err)
			}
			return false, err
		}
		icmpApplied = true
	}

	if forceChanged || controlChanged {
		b.control = nextControl
		if err = b.updateControl(); err != nil {
			b.control = previousControl
			var rollbackErrs []error
			if icmpApplied {
				if _, rollbackErr := icmpBackend.replaceForceCIDRs(dualStackCIDRPrefixes{}, previousICMP); rollbackErr != nil {
					rollbackErrs = append(rollbackErrs, rollbackErr)
				}
			}
			if rollbackErr := rollbackForce(); rollbackErr != nil {
				rollbackErrs = append(rollbackErrs, rollbackErr)
			}
			if len(rollbackErrs) > 0 {
				return false, b.invalidateLocked("forced destination policy", policyUpdateError(err, errors.Join(rollbackErrs...)))
			}
			return false, err
		}
	}

	b.sharedForce = cloneDualStackCIDRPrefixes(force)
	b.sharedEchoReply = cloneDualStackCIDRPrefixes(echoReply)
	return true, nil
}

func (c *sharedPacketRewriteControl) setMandatoryIPv4(prefix netip.Prefix) {
	if prefix.IsValid() {
		c.Flags |= sharedPacketRewriteFlagMandatoryIPv4
		c.MandatoryIPv4 = prefix.Addr().As4()
		c.MandatoryMask4 = prefixMask4(prefix.Bits())
	} else {
		c.Flags &^= sharedPacketRewriteFlagMandatoryIPv4
		c.MandatoryIPv4, c.MandatoryMask4 = [4]byte{}, [4]byte{}
	}
}
