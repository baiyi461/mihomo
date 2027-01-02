//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"net/netip"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"
)

// UpdateLocalDestinationDecisions applies final local pass decisions. The
// backend does not interpret the reason for a pass action.
func (b *TCBackend) UpdateLocalDestinationDecisions(decisions []CIDRDecision) (bool, error) {
	policy, err := compileDestinationPassDecisions(decisions)
	if err != nil {
		return false, err
	}
	return b.updateDestinationCIDRPolicy(policy, false)
}

// UpdateSharedDestinationDecisions applies final shared pass decisions. The
// backend does not interpret the reason for a pass action.
func (b *TCBackend) UpdateSharedDestinationDecisions(decisions []CIDRDecision) (bool, error) {
	policy, err := compileDestinationPassDecisions(decisions)
	if err != nil {
		return false, err
	}
	return b.updateDestinationCIDRPolicy(policy, true)
}

func (b *TCBackend) updateDestinationCIDRPolicy(policy dualStackCIDRPrefixes, shared bool) (bool, error) {
	if len(policy.ipv4) > maxDestinationCIDRPolicyEntries || len(policy.ipv6) > maxDestinationCIDRPolicyEntries {
		return false, E.Cause(ErrPolicyCapacity, "TC eBPF bypass CIDR")
	}
	if err := checkLPMTriePolicyCompatibility("TC eBPF bypass CIDR", len(policy.ipv4)+len(policy.ipv6)); err != nil {
		return false, err
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return false, err
	}
	ipv4MapName, ipv6MapName := "tc_local_bypass_ipv4", "tc_local_bypass_ipv6"
	previousIPv4, previousIPv6 := b.bypassIPv4, b.bypassIPv6
	flagIPv4, flagIPv6 := uint32(1<<8), uint32(1<<9)
	if shared {
		ipv4MapName, ipv6MapName = "tc_shared_bypass_ipv4", "tc_shared_bypass_ipv6"
		previousIPv4, previousIPv6 = b.sharedBypassIPv4, b.sharedBypassIPv6
		flagIPv4, flagIPv6 = tcFlagSharedBypassIPv4, tcFlagSharedBypassIPv6
	}
	changed, err := replaceDualStackCIDRPolicy(
		b.runtime.maps[ipv4MapName],
		b.runtime.maps[ipv6MapName],
		dualStackCIDRPrefixes{previousIPv4, previousIPv6},
		policy,
		"TC ",
		"bypass CIDR",
	)
	if err != nil {
		// The replace helper rolls its own partial work back. When that rollback
		// fails too the maps hold neither policy and there is no state left to
		// compute the next incremental update from, so the backend has to be
		// marked unusable here rather than waiting for the control update below.
		if policyRollbackFailed(err) {
			return false, b.invalidateLocked("bypass CIDR policy", err)
		}
		return false, err
	}
	if !changed && (b.control.Flags&flagIPv4 != 0) == (len(policy.ipv4) > 0) &&
		(b.control.Flags&flagIPv6 != 0) == (len(policy.ipv6) > 0) {
		return false, nil
	}
	previousFlags := b.control.Flags
	if shared {
		b.sharedBypassIPv4 = policy.ipv4
		b.sharedBypassIPv6 = policy.ipv6
	} else {
		b.bypassIPv4 = policy.ipv4
		b.bypassIPv6 = policy.ipv6
	}
	if len(policy.ipv4) > 0 {
		b.control.Flags |= flagIPv4
	} else {
		b.control.Flags &^= flagIPv4
	}
	if len(policy.ipv6) > 0 {
		b.control.Flags |= flagIPv6
	} else {
		b.control.Flags &^= flagIPv6
	}
	if err = b.updateControlLocked(); err != nil {
		// The policy maps are already live while the control flags that gate them
		// are not, and the programs read the flag before the map, so leaving this
		// half-applied changes what the data plane matches. Put the maps back.
		_, restoreErr := replaceDualStackCIDRPolicy(
			b.runtime.maps[ipv4MapName],
			b.runtime.maps[ipv6MapName],
			dualStackCIDRPrefixes(policy),
			dualStackCIDRPrefixes{previousIPv4, previousIPv6},
			"TC ",
			"bypass CIDR",
		)
		if restoreErr != nil {
			// The maps hold neither the old nor the new policy now. Restoring the
			// in-memory fields would make the next incremental update diff against
			// a state the kernel is not in and skip the entries that need
			// repairing, so leave them and refuse further use instead.
			return false, b.invalidateLocked(
				"bypass CIDR policy",
				policyUpdateError(err, restoreErr),
			)
		}
		if shared {
			b.sharedBypassIPv4, b.sharedBypassIPv6 = previousIPv4, previousIPv6
		} else {
			b.bypassIPv4, b.bypassIPv6 = previousIPv4, previousIPv6
		}
		b.control.Flags = previousFlags
		return false, err
	}
	return changed, nil
}

func (b *TCBackend) UpdateHostAddresses(addresses []netip.Addr) error {
	if b == nil {
		return errBackendClosed
	}
	ipv4, ipv6 := compileHostAddresses(addresses)
	if len(ipv4) > maxHostAddressPolicyEntries || len(ipv6) > maxHostAddressPolicyEntries {
		return E.New("TC eBPF host address policy exceeds map capacity")
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err := b.requireUsableLocked(); err != nil {
		return err
	}
	err := replaceHostAddressPolicy(
		b.runtime.maps["tc_host_ipv4"],
		b.runtime.maps["tc_host_ipv6"],
		b.hostIPv4,
		b.hostIPv6,
		ipv4,
		ipv6,
	)
	if err != nil {
		// The replace helper rolls its own partial work back. When that rollback
		// fails too the maps hold neither policy and there is no state left to
		// compute the next incremental update from, so the backend has to be
		// marked unusable here rather than waiting for the control update below.
		if policyRollbackFailed(err) {
			return b.invalidateLocked("host address policy", err)
		}
		return err
	}
	previousIPv4, previousIPv6 := b.hostIPv4, b.hostIPv6
	previousFlags := b.control.Flags
	b.hostIPv4 = slices.Clone(ipv4)
	b.hostIPv6 = slices.Clone(ipv6)
	if len(b.hostIPv4) > 0 {
		b.control.Flags |= 1 << 16
	} else {
		b.control.Flags &^= 1 << 16
	}
	if len(b.hostIPv6) > 0 {
		b.control.Flags |= 1 << 17
	} else {
		b.control.Flags &^= 1 << 17
	}
	if err = b.updateControlLocked(); err != nil {
		// host_selected() checks SB_TC_FLAG_HOST_IPV4/IPV6 before it looks the
		// address up, so a populated map behind a stale flag is not a bookkeeping
		// mismatch: the host-address check is skipped entirely. Roll the maps back
		// to the state the flags still describe.
		restoreErr := replaceHostAddressPolicy(
			b.runtime.maps["tc_host_ipv4"],
			b.runtime.maps["tc_host_ipv6"],
			ipv4,
			ipv6,
			previousIPv4,
			previousIPv6,
		)
		if restoreErr != nil {
			return b.invalidateLocked(
				"host address policy",
				policyUpdateError(err, restoreErr),
			)
		}
		b.hostIPv4, b.hostIPv6 = previousIPv4, previousIPv6
		b.control.Flags = previousFlags
		return err
	}
	return nil
}

// UpdateLocalPortDecisions replaces the complete local destination-port action
// set. The backend does not interpret the originating rules.
func (b *TCBackend) UpdateLocalPortDecisions(decisions []PortDecision) (bool, error) {
	return b.updatePortDecisions(decisions, false)
}

// UpdateSharedPortDecisions replaces the complete shared destination-port
// action set. The backend does not interpret the originating rules.
func (b *TCBackend) UpdateSharedPortDecisions(decisions []PortDecision) (bool, error) {
	return b.updatePortDecisions(decisions, true)
}

func (b *TCBackend) updatePortDecisions(decisions []PortDecision, shared bool) (bool, error) {
	if b == nil {
		return false, errBackendClosed
	}
	name, operation := "TC local", "local port policy"
	mapName, flag := "tc_local_bypass_port", uint32(tcFlagLocalBypassPort)
	if shared {
		name, operation = "TC shared", "shared port policy"
		mapName, flag = "tc_shared_bypass_port", uint32(tcFlagSharedBypassPort)
	}
	next, err := compilePortDecisions(decisions, name)
	if err != nil {
		return false, err
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err = b.requireUsableLocked(); err != nil {
		return false, err
	}
	mapInstance := b.runtime.maps[mapName]
	previous := b.localPortDecisions
	if shared {
		previous = b.sharedPortDecisions
	}
	previousFlags := b.control.Flags
	previousFlagSet := previousFlags&flag != 0
	nextFlagSet := len(next) > 0
	changed, err := replacePortDecisions(mapInstance, previous, next)
	if policyRollbackFailed(err) {
		return false, b.invalidateLocked(operation, err)
	}
	if err != nil {
		return false, err
	}
	if !changed && previousFlagSet == nextFlagSet {
		return false, nil
	}
	if nextFlagSet {
		b.control.Flags |= flag
	} else {
		b.control.Flags &^= flag
	}
	if err = b.updateControlLocked(); err != nil {
		b.control.Flags = previousFlags
		if changed {
			if _, rollbackErr := replacePortDecisions(mapInstance, next, previous); rollbackErr != nil {
				return false, b.invalidateLocked(operation, policyUpdateError(err, rollbackErr))
			}
		}
		return false, err
	}
	if shared {
		b.sharedPortDecisions = next
	} else {
		b.localPortDecisions = next
	}
	return true, nil
}

// UpdateForcedDestinationDecisions replaces the independent local and shared
// intercept destination sets. Each decision must be a valid intercept
// decision; EchoReply marks the subset the ICMP echo responder answers.
func (b *TCBackend) UpdateForcedDestinationDecisions(local, shared []CIDRDecision) (bool, error) {
	if b == nil {
		return false, errBackendClosed
	}
	localForce, localEchoReply, err := compileForcedDestinationDecisions(local, "TC local")
	if err != nil {
		return false, err
	}
	sharedForce, sharedEchoReply, err := compileForcedDestinationDecisions(shared, "TC shared")
	if err != nil {
		return false, err
	}
	entries := len(localForce.ipv4) + len(localForce.ipv6) + len(sharedForce.ipv4) + len(sharedForce.ipv6) +
		len(localEchoReply.ipv4) + len(localEchoReply.ipv6) + len(sharedEchoReply.ipv4) + len(sharedEchoReply.ipv6)
	if err = checkLPMTriePolicyCompatibility("TC eBPF forced destinations", entries); err != nil {
		return false, err
	}
	b.access.Lock()
	defer b.access.Unlock()
	if err = b.requireUsableLocked(); err != nil {
		return false, err
	}
	previousLocalForce, previousSharedForce := b.localForce, b.sharedForce
	previousLocalEchoReply, previousSharedEchoReply := b.localEchoReply, b.sharedEchoReply
	previousFlags := b.control.Flags

	localForceChanged := !equalDualStackCIDRPrefixes(previousLocalForce, localForce)
	sharedForceChanged := !equalDualStackCIDRPrefixes(previousSharedForce, sharedForce)
	echoChanged := !equalDualStackCIDRPrefixes(previousLocalEchoReply, localEchoReply) ||
		!equalDualStackCIDRPrefixes(previousSharedEchoReply, sharedEchoReply)
	tcChanged := localForceChanged || sharedForceChanged

	var forceFlags uint32
	if len(localForce.ipv4)+len(sharedForce.ipv4) > 0 {
		forceFlags |= 1 << 10
	}
	if len(localForce.ipv6)+len(sharedForce.ipv6) > 0 {
		forceFlags |= 1 << 11
	}
	nextFlags := (previousFlags &^ uint32(1<<10|1<<11)) | forceFlags
	flagsChanged := nextFlags != previousFlags

	icmpBackend := b.icmpEchoReply
	previousICMPLocal := echoReplyForceSet(previousLocalForce, previousLocalEchoReply, b.icmpEchoReplyExplicit)
	previousICMPShared := echoReplyForceSet(previousSharedForce, previousSharedEchoReply, b.icmpEchoReplyExplicit)
	nextICMPLocal := echoReplyForceSet(localForce, localEchoReply, b.icmpEchoReplyExplicit)
	nextICMPShared := echoReplyForceSet(sharedForce, sharedEchoReply, b.icmpEchoReplyExplicit)
	icmpChanged := icmpBackend != nil &&
		(!equalDualStackCIDRPrefixes(previousICMPLocal, nextICMPLocal) ||
			!equalDualStackCIDRPrefixes(previousICMPShared, nextICMPShared))
	if !tcChanged && !flagsChanged && !icmpChanged && !echoChanged {
		return false, nil
	}

	localApplied := false
	if localForceChanged {
		if _, err = replaceDualStackCIDRPolicy(
			b.runtime.maps["tc_local_force4"], b.runtime.maps["tc_local_force6"],
			previousLocalForce, localForce, "TC ", "local forced destination",
		); err != nil {
			if policyRollbackFailed(err) {
				return false, b.invalidateLocked("forced destination policy", err)
			}
			return false, err
		}
		localApplied = true
	}
	sharedApplied := false
	if sharedForceChanged {
		if _, err = replaceDualStackCIDRPolicy(
			b.runtime.maps["tc_shared_force4"], b.runtime.maps["tc_shared_force6"],
			previousSharedForce, sharedForce, "TC ", "shared forced destination",
		); err != nil {
			var rollbackErr error
			if localApplied {
				_, rollbackErr = replaceDualStackCIDRPolicy(
					b.runtime.maps["tc_local_force4"], b.runtime.maps["tc_local_force6"],
					localForce, previousLocalForce, "TC ", "local forced destination",
				)
			}
			if rollbackErr != nil {
				return false, b.invalidateLocked("forced destination policy", policyUpdateError(err, rollbackErr))
			}
			if policyRollbackFailed(err) {
				return false, b.invalidateLocked("forced destination policy", err)
			}
			return false, err
		}
		sharedApplied = true
	}
	rollbackTC := func() error {
		var rollbackErrs []error
		if sharedApplied {
			if _, rollbackErr := replaceDualStackCIDRPolicy(
				b.runtime.maps["tc_shared_force4"], b.runtime.maps["tc_shared_force6"],
				sharedForce, previousSharedForce, "TC ", "shared forced destination",
			); rollbackErr != nil {
				rollbackErrs = append(rollbackErrs, rollbackErr)
			}
		}
		if localApplied {
			if _, rollbackErr := replaceDualStackCIDRPolicy(
				b.runtime.maps["tc_local_force4"], b.runtime.maps["tc_local_force6"],
				localForce, previousLocalForce, "TC ", "local forced destination",
			); rollbackErr != nil {
				rollbackErrs = append(rollbackErrs, rollbackErr)
			}
		}
		return errors.Join(rollbackErrs...)
	}

	icmpApplied := false
	if icmpChanged {
		if _, err = icmpBackend.replaceForceCIDRs(nextICMPLocal, nextICMPShared); err != nil {
			if rollbackErr := rollbackTC(); rollbackErr != nil {
				err = policyUpdateError(err, rollbackErr)
			}
			if policyRollbackFailed(err) {
				return false, b.invalidateLocked("forced destination policy", err)
			}
			return false, err
		}
		icmpApplied = true
	}

	if tcChanged || flagsChanged {
		b.control.Flags = nextFlags
		if err = b.updateControlLocked(); err != nil {
			b.control.Flags = previousFlags
			var rollbackErrs []error
			if icmpApplied {
				if _, rollbackErr := icmpBackend.replaceForceCIDRs(previousICMPLocal, previousICMPShared); rollbackErr != nil {
					rollbackErrs = append(rollbackErrs, rollbackErr)
				}
			}
			if rollbackErr := rollbackTC(); rollbackErr != nil {
				rollbackErrs = append(rollbackErrs, rollbackErr)
			}
			if len(rollbackErrs) > 0 {
				return false, b.invalidateLocked("forced destination policy", policyUpdateError(err, errors.Join(rollbackErrs...)))
			}
			return false, err
		}
	}

	b.localForce = cloneDualStackCIDRPrefixes(localForce)
	b.sharedForce = cloneDualStackCIDRPrefixes(sharedForce)
	b.localEchoReply = cloneDualStackCIDRPrefixes(localEchoReply)
	b.sharedEchoReply = cloneDualStackCIDRPrefixes(sharedEchoReply)
	return true, nil
}

func compileForcedDestinationDecisions(decisions []CIDRDecision, name string) (force, echoReply dualStackCIDRPrefixes, err error) {
	for _, decision := range decisions {
		if !decision.Prefix.IsValid() || !decision.Action.Valid() || decision.Action != DecisionIntercept {
			return dualStackCIDRPrefixes{}, dualStackCIDRPrefixes{}, E.New("invalid ", name, " forced destination decision")
		}
	}
	force, err = compileCIDRDecisions(decisions, DecisionIntercept, false)
	if err != nil {
		return dualStackCIDRPrefixes{}, dualStackCIDRPrefixes{}, E.Cause(err, name, " forced destinations")
	}
	echoReply, err = compileCIDRDecisions(decisions, DecisionIntercept, true)
	if err != nil {
		return dualStackCIDRPrefixes{}, dualStackCIDRPrefixes{}, E.Cause(err, name, " echo reply destinations")
	}
	return force, echoReply, nil
}
