//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"slices"

	ECommon "github.com/metacubex/mihomo/common/ebpf"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	E "github.com/metacubex/sing/common/exceptions"

	"go4.org/netipx"
)

type toIpCidr interface {
	ToIpCidr() *netipx.IPSet
}

// The kernel compiler normalizes these prefixes to IPv4, unlike a route
// rule whose prefix only matches IPv4-mapped IPv6 addresses.
func widensMappedBypassPrefix(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix.Addr().Is4In6() && prefix.Bits() >= 96
}

func keepExactBypassPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	result := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if widensMappedBypassPrefix(prefix) {
			continue
		}
		result = append(result, prefix)
	}
	return result
}

func (i *Inbound) startBypassRuleSets() error {
	i.bypassRuleSetAccess.Lock()
	defer i.bypassRuleSetAccess.Unlock()
	if i.bypassRuleSetStarted {
		return nil
	}
	if i.providerTunnel == nil {
		return E.New("tunnel does not expose rule providers")
	}
	i.bypassRuleSetCallback = i.providerTunnel.RuleUpdateCallback().Register(i.updateBypassRuleSet)
	i.bypassRuleSetStarted = true
	err := i.refreshBypassCIDRsLocked()
	if err != nil {
		i.stopBypassRuleSetsLocked()
		return err
	}
	return nil
}

func (i *Inbound) stopBypassRuleSets() {
	i.bypassRuleSetAccess.Lock()
	defer i.bypassRuleSetAccess.Unlock()
	i.stopBypassRuleSetsLocked()
}

func (i *Inbound) stopBypassRuleSetsLocked() {
	if !i.bypassRuleSetStarted {
		return
	}
	if i.bypassRuleSetCallback != nil {
		_ = i.bypassRuleSetCallback.Close()
		i.bypassRuleSetCallback = nil
	}
	i.bypassRuleSetStarted = false
}

func (i *Inbound) ruleSetRefreshTags() []string {
	return mergeRuleSetTags(i.bypassRuleSetTags, i.staticBypassRuleSetTags)
}

func (i *Inbound) updateBypassRuleSet(ruleProvider P.RuleProvider) {
	i.bypassRuleSetAccess.Lock()
	defer i.bypassRuleSetAccess.Unlock()
	if !i.bypassRuleSetStarted {
		return
	}
	// The callback is registered on the tunnel, so it fires for every rule
	// provider in the config -- not only the ones this listener bypasses. A
	// config with forty providers recompiled the whole policy forty times to
	// reach the same answer thirty-eight of them: every tag's prefixes
	// re-collected (tens of thousands for a CN list), two IPSets rebuilt, the
	// coexistence union recomputed for every publisher, all under this lock.
	// Worst at startup, where every provider's first fetch lands at once and
	// each callback queues here. sing_tun's equivalent filters by name the same
	// way. A nil provider is not something Emit produces, but refreshing is the
	// safe answer if it ever did.
	if ruleProvider != nil && !slices.Contains(i.ruleSetRefreshTags(), ruleProvider.Name()) {
		return
	}
	if err := i.refreshBypassCIDRsLocked(); err != nil {
		// Logged regardless of which data planes are running: a cgroup-only or
		// shared-only inbound used to fail here in complete silence.
		log.Errorln("[EBPF] refresh eBPF bypass_rule_set; keeping previous policy: %s", err.Error())
		// A rule-provider update is the only thing that would otherwise ever
		// ask for this refresh again: nothing about this rule set is
		// guaranteed to change a second time, so a transient failure here
		// sticks until a restart. Hand it to the interface-update scheduler,
		// which owns the backoff, and wake it now -- setting the flag alone
		// would leave the first retry waiting on a netlink event or the drift
		// check (tcDriftCheckInterval, ten minutes) instead of the seconds
		// every other TC failure gets.
		i.bypassRuleSetNeedsRetry = true
		i.notifyTCInterfaceUpdate()
		return
	}
	i.bypassRuleSetNeedsRetry = false
}

// retryBypassRuleSetIfNeeded is updateTCInterfaces' hook into the
// bypass_rule_set half of this file: it does nothing, and reports settled,
// unless a previous refresh actually failed, so a healthy bypass_rule_set
// costs a round nothing beyond the lock and a boolean check.
func (i *Inbound) retryBypassRuleSetIfNeeded() tcSharedRewriteOutcome {
	i.bypassRuleSetAccess.Lock()
	defer i.bypassRuleSetAccess.Unlock()
	if !i.bypassRuleSetStarted {
		return tcSharedRewriteSettled
	}
	if i.bypassRuleSetBackendRequiresRebuildLocked() {
		i.bypassRuleSetNeedsRetry = false
		return tcSharedRewriteUnrecoverable
	}
	if !i.bypassRuleSetNeedsRetry {
		return tcSharedRewriteSettled
	}
	if err := i.refreshBypassCIDRsLocked(); err != nil {
		i.interfaceWarnings.bypassRuleSet.warn(i.logWarn, "retry TC eBPF bypass_rule_set refresh: ", err)
		if i.bypassRuleSetBackendRequiresRebuildLocked() {
			i.bypassRuleSetNeedsRetry = false
			return tcSharedRewriteUnrecoverable
		}
		return tcSharedRewriteRecoverable
	}
	i.bypassRuleSetNeedsRetry = false
	return tcSharedRewriteSettled
}

// bypassRuleSetBackendRequiresRebuildLocked reports whether any backend a
// refresh would have to write the compiled policy into has already been
// invalidated by a failed rollback of its own. Every write to such a backend is
// refused from then on, so repeating the refresh cannot succeed.
func (i *Inbound) bypassRuleSetBackendRequiresRebuildLocked() bool {
	if i.tcBackend().RequiresRebuild() {
		return true
	}
	if i.cgroupBackendInstance().RequiresRebuild() {
		return true
	}
	if i.sharedRewrite != nil && i.sharedRewrite.sharedBackendInstance().RequiresRebuild() {
		return true
	}
	return false
}

// sharedRewriteBackend is the shared packet-rewrite backend, or nil when that
// data plane is not running.
func (i *Inbound) sharedRewriteBackend() *ECommon.SharedNetworkBackend {
	if i.sharedRewrite == nil {
		return nil
	}
	return i.sharedRewrite.sharedBackendInstance()
}

// bypassRuleSetPrefixesLocked combines the current provider CIDRs with the
// compiled ordered static route prefix. Missing provider tags are omitted: a
// provider removed from the running config must stop contributing kernel policy.
func (i *Inbound) bypassRuleSetPrefixesLocked() (prefixes, dnsPrefixes []netip.Prefix) {
	resolved := i.resolveBypassRuleSetsLocked()
	dnsPrefixes = collectBypassPrefixes(resolved, mergeRuleSetTags(i.bypassRuleSetTags, i.staticBypassRuleSetTags))
	dnsPrefixes = append(dnsPrefixes, i.staticBypassCIDR...)
	prefixes = append(collectBypassPrefixes(resolved, i.ruleSetRefreshTags()), i.staticBypassCIDR...)
	return keepExactBypassPrefixes(prefixes), keepExactBypassPrefixes(dnsPrefixes)
}

// resolveBypassRuleSetsLocked resolves each configured tag once and warns when
// a provider has disappeared from the active registry.
func (i *Inbound) resolveBypassRuleSetsLocked() map[string][]netip.Prefix {
	tags := i.ruleSetRefreshTags()
	if len(tags) == 0 {
		return nil
	}
	var providers map[string]P.RuleProvider
	if i.providerTunnel != nil {
		providers = i.providerTunnel.RuleProviders()
	}
	resolved := make(map[string][]netip.Prefix, len(tags))
	var missing []string
	for _, ruleSetTag := range tags {
		ruleSet, loaded := providers[ruleSetTag]
		if !loaded {
			missing = append(missing, ruleSetTag)
			continue
		}
		strategy := ruleSet.Strategy()
		ipCidrStrategy, ok := strategy.(toIpCidr)
		if !ok {
			continue
		}
		ipSet := ipCidrStrategy.ToIpCidr()
		if ipSet == nil {
			continue
		}
		resolved[ruleSetTag] = ipSet.Prefixes()
	}
	if len(missing) > 0 {
		i.bypassRuleSetMissing.warn(i.logWarn,
			"[EBPF] bypass policy references missing rule-sets; their CIDRs are not installed:",
			joinStringList(missing))
	}
	return resolved
}

func collectBypassPrefixes(resolved map[string][]netip.Prefix, tags []string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, tag := range tags {
		prefixes = append(prefixes, resolved[tag]...)
	}
	return prefixes
}

func (i *Inbound) appendBypassPortPolicySteps(steps []reversibleStep) []reversibleStep {
	localNext := effectiveBypassPortRanges(i.localBypassPort, i.staticBypassPorts, i.localDNSMode)
	localPrevious := effectiveBypassPortRanges(i.localBypassPort, i.appliedStaticBypassPorts, i.localDNSMode)
	sharedNext := effectiveBypassPortRanges(i.sharedBypassPort, i.staticBypassPorts, i.sharedDNSMode)
	sharedPrevious := effectiveBypassPortRanges(i.sharedBypassPort, i.appliedStaticBypassPorts, i.sharedDNSMode)

	if backend := i.tcBackend(); backend != nil {
		if i.localTCEnabled() {
			steps = append(steps, reversibleStep{
				name:   "TC local bypass port policy",
				apply:  func() error { _, applyErr := backend.UpdateCompiledLocalBypassPortPolicy(localNext); return applyErr },
				revert: func() error { _, undoErr := backend.UpdateCompiledLocalBypassPortPolicy(localPrevious); return undoErr },
			})
		}
		if i.sharedSocketAssignEnabled() {
			steps = append(steps, reversibleStep{
				name:  "TC shared bypass port policy",
				apply: func() error { _, applyErr := backend.UpdateCompiledSharedBypassPortPolicy(sharedNext); return applyErr },
				revert: func() error {
					_, undoErr := backend.UpdateCompiledSharedBypassPortPolicy(sharedPrevious)
					return undoErr
				},
			})
		}
	}
	if i.localCgroupEnabled() {
		if backend := i.cgroupBackendInstance(); backend != nil {
			steps = append(steps, reversibleStep{
				name:   "cgroup bypass port policy",
				apply:  func() error { _, applyErr := backend.UpdateCompiledBypassPortPolicy(localNext); return applyErr },
				revert: func() error { _, undoErr := backend.UpdateCompiledBypassPortPolicy(localPrevious); return undoErr },
			})
		}
	}
	if backend := i.sharedRewriteBackend(); backend != nil {
		steps = append(steps, reversibleStep{
			name:   "shared packet-rewrite bypass port policy",
			apply:  func() error { _, applyErr := backend.UpdateCompiledBypassPortPolicy(sharedNext); return applyErr },
			revert: func() error { _, undoErr := backend.UpdateCompiledBypassPortPolicy(sharedPrevious); return undoErr },
		})
	}
	return steps
}

func (i *Inbound) refreshBypassCIDRsLocked() error {
	if i.bypassSplit {
		return i.refreshSplitBypassCIDRsLocked()
	}
	prefixes, dnsPrefixes := i.bypassRuleSetPrefixesLocked()
	if conflicts := i.fakeIPBypassConflictCount(prefixes); conflicts > 0 {
		log.Warnln("[EBPF] FakeIP force interception overrides bypass_rule_set CIDRs: overlaps=%d", conflicts)
	}
	policy, err := ECommon.CompileBypassCIDRPolicy(prefixes)
	if err != nil {
		return err
	}
	i.expectBypassPolicy(policy, policy)
	// One policy has to reach every data plane or none of them. Applying in
	// sequence and returning on the first error leaves the planes disagreeing
	// about what to bypass -- TC proxying a CIDR cgroup lets past, or the
	// reverse -- silently and permanently, since nothing revisits a rule set
	// that did not change again. So each write records how to undo itself, and
	// a failure puts the previous policy back before reporting.
	previousPolicy := i.bypassRuleSetPolicy
	var steps []reversibleStep
	if backend := i.tcBackend(); backend != nil {
		steps = append(steps, reversibleStep{
			name:   "TC bypass policy",
			apply:  func() error { _, applyErr := backend.UpdateCompiledBypassCIDR(policy); return applyErr },
			revert: func() error { _, undoErr := backend.UpdateCompiledBypassCIDR(previousPolicy); return undoErr },
		})
	}
	if backend := i.cgroupBackendInstance(); backend != nil {
		previousIPv4, previousIPv6 := backend.BypassCIDRCount()
		steps = append(steps, reversibleStep{
			name:   "cgroup bypass policy",
			apply:  func() error { _, applyErr := backend.UpdateCompiledBypassCIDR(policy); return applyErr },
			revert: func() error { _, undoErr := backend.UpdateCompiledBypassCIDR(previousPolicy); return undoErr },
		})
		if shared := i.sharedRewriteBackend(); shared != nil {
			steps = append(steps, reversibleStep{
				name: "shared packet-rewrite bypass policy",
				// The shared plane mirrors the cgroup's counts rather than
				// compiling its own copy, so this reads them after the cgroup
				// step has installed the new policy.
				apply: func() error {
					ipv4Count, ipv6Count := backend.BypassCIDRCount()
					return shared.SetBypassCIDRState(ipv4Count, ipv6Count)
				},
				revert: func() error { return shared.SetBypassCIDRState(previousIPv4, previousIPv6) },
			})
		}
	} else if shared := i.sharedRewriteBackend(); shared != nil {
		steps = append(steps, reversibleStep{
			name:   "shared packet-rewrite bypass policy",
			apply:  func() error { _, applyErr := shared.UpdateCompiledBypassCIDR(policy); return applyErr },
			revert: func() error { _, undoErr := shared.UpdateCompiledBypassCIDR(previousPolicy); return undoErr },
		})
	}

	// Committed only once every plane has it. No step reads these fields -- the
	// revert closures captured previousPolicy above -- and every reader holds
	// the lock this function is called with, so there is nothing to restore on
	// failure if nothing was published in the first place.
	steps = i.appendBypassPortPolicySteps(steps)
	if err, rollbackFailed := applyReversibleStepsTracked(steps); err != nil {
		i.bypassRuleSetNeedsRetry = true
		i.bypassPolicyState.fail(rollbackFailed || i.bypassRuleSetBackendRequiresRebuildLocked())
		return err
	}
	i.commitBypassPolicyLocked(policy, policy, policy, dnsPrefixes)
	return nil
}

// refreshSplitBypassCIDRsLocked is refreshBypassCIDRsLocked for scopes that
// bypass different rule sets: the local data planes get the local policy and
// the shared ones the shared policy, still as one transaction.
func (i *Inbound) refreshSplitBypassCIDRsLocked() error {
	resolved := i.resolveBypassRuleSetsLocked()
	staticRuleSetPrefixes := collectBypassPrefixes(resolved, i.staticBypassRuleSetTags)
	dnsPrefixes := append(collectBypassPrefixes(resolved, i.bypassRuleSetTags), staticRuleSetPrefixes...)
	dnsPrefixes = append(dnsPrefixes, i.staticBypassCIDR...)
	localPrefixes := append(collectBypassPrefixes(resolved, i.localBypassTags), staticRuleSetPrefixes...)
	localPrefixes = append(localPrefixes, i.staticBypassCIDR...)
	sharedPrefixes := append(collectBypassPrefixes(resolved, i.sharedBypassTags), staticRuleSetPrefixes...)
	sharedPrefixes = append(sharedPrefixes, i.staticBypassCIDR...)
	dnsPrefixes = keepExactBypassPrefixes(dnsPrefixes)
	localPrefixes = keepExactBypassPrefixes(localPrefixes)
	sharedPrefixes = keepExactBypassPrefixes(sharedPrefixes)
	allPrefixes := append(slices.Clip(localPrefixes), sharedPrefixes...)
	localPolicy, err := ECommon.CompileBypassCIDRPolicy(localPrefixes)
	if err != nil {
		return err
	}
	sharedPolicy, err := ECommon.CompileBypassCIDRPolicy(sharedPrefixes)
	if err != nil {
		return err
	}
	unionPolicy, err := ECommon.CompileBypassCIDRPolicy(allPrefixes)
	if err != nil {
		return err
	}
	i.expectBypassPolicy(localPolicy, sharedPolicy)
	// Counted on the union, so a rule set both roles list is not counted twice.
	if conflicts := i.fakeIPBypassConflictCount(unionPolicy.Prefixes()); conflicts > 0 {
		log.Warnln("[EBPF] FakeIP force interception overrides bypass_rule_set CIDRs: overlaps=%d", conflicts)
	}
	previousLocal, previousShared := i.bypassRuleSetPolicy, i.sharedBypassRuleSetPolicy
	var steps []reversibleStep
	if backend := i.tcBackend(); backend != nil {
		// One TC backend carries whichever TC paths are enabled. Its common
		// table belongs to the local path when that path runs on TC and to the
		// shared path otherwise; with both on TC the shared path is given a
		// table of its own.
		commonPolicy, previousCommon := sharedPolicy, previousShared
		if i.localTCEnabled() {
			commonPolicy, previousCommon = localPolicy, previousLocal
		}
		steps = append(steps, reversibleStep{
			name:   "TC bypass policy",
			apply:  func() error { _, applyErr := backend.UpdateCompiledBypassCIDR(commonPolicy); return applyErr },
			revert: func() error { _, undoErr := backend.UpdateCompiledBypassCIDR(previousCommon); return undoErr },
		})
		if i.localTCEnabled() && i.sharedSocketAssignEnabled() {
			steps = append(steps, reversibleStep{
				name:   "TC shared bypass policy",
				apply:  func() error { _, applyErr := backend.UpdateCompiledSharedBypassCIDR(sharedPolicy); return applyErr },
				revert: func() error { _, undoErr := backend.UpdateCompiledSharedBypassCIDR(previousShared); return undoErr },
			})
		}
	}
	if backend := i.cgroupBackendInstance(); backend != nil {
		steps = append(steps, reversibleStep{
			name:   "cgroup bypass policy",
			apply:  func() error { _, applyErr := backend.UpdateCompiledBypassCIDR(localPolicy); return applyErr },
			revert: func() error { _, undoErr := backend.UpdateCompiledBypassCIDR(previousLocal); return undoErr },
		})
	}
	// Split, the shared packet-rewrite plane keeps a table of its own instead of
	// borrowing the cgroup's; see sharedRewrite.prepareBackend.
	if shared := i.sharedRewriteBackend(); shared != nil {
		steps = append(steps, reversibleStep{
			name:   "shared packet-rewrite bypass policy",
			apply:  func() error { _, applyErr := shared.UpdateCompiledBypassCIDR(sharedPolicy); return applyErr },
			revert: func() error { _, undoErr := shared.UpdateCompiledBypassCIDR(previousShared); return undoErr },
		})
	}
	steps = i.appendBypassPortPolicySteps(steps)
	if err, rollbackFailed := applyReversibleStepsTracked(steps); err != nil {
		i.bypassRuleSetNeedsRetry = true
		i.bypassPolicyState.fail(rollbackFailed || i.bypassRuleSetBackendRequiresRebuildLocked())
		return err
	}
	i.commitBypassPolicyLocked(localPolicy, sharedPolicy, unionPolicy, dnsPrefixes)
	return nil
}

func (i *Inbound) expectBypassPolicy(local, shared ECommon.BypassCIDRPolicy) {
	i.bypassPolicyState.expect(
		policyScopeSnapshot{prefixes: local.Prefixes(), ports: effectiveBypassPortRanges(i.localBypassPort, i.staticBypassPorts, i.localDNSMode)},
		policyScopeSnapshot{prefixes: shared.Prefixes(), ports: effectiveBypassPortRanges(i.sharedBypassPort, i.staticBypassPorts, i.sharedDNSMode)},
	)
}

func (i *Inbound) bypassPolicyBackendNames() (local, shared []string) {
	if i.tcBackend() != nil {
		if i.localTCEnabled() {
			local = append(local, "tc")
		}
		if i.sharedSocketAssignEnabled() {
			shared = append(shared, "tc")
		}
	}
	if i.cgroupBackendInstance() != nil {
		local = append(local, "cgroup")
	}
	if i.sharedRewriteBackend() != nil {
		shared = append(shared, "shared_packet_rewrite")
	}
	return
}

// commitBypassPolicyLocked records the policies the data planes now hold and
// republishes what is derived from every scope at once: the DNS fake-ip set and
// the TUN coexistence policy, both built from the union.
func (i *Inbound) commitBypassPolicyLocked(local, shared, union ECommon.BypassCIDRPolicy, dnsPrefixes []netip.Prefix) {
	i.appliedStaticBypassPorts = slices.Clone(i.staticBypassPorts)
	i.bypassRuleSetPolicy = local
	i.sharedBypassRuleSetPolicy = shared
	localBackends, sharedBackends := i.bypassPolicyBackendNames()
	i.bypassPolicyState.commit(localBackends, sharedBackends)
	i.bypassRuleSetNeedsRetry = false
	i.bypassCIDR = i.excludeForcedPrefixes(union.Prefixes())
	// Publish the explicit real-address bypass subset without automatic
	// private ranges. The registry unions it across active inbounds; DNS
	// does not pre-resolve Fake-IP queries against this set.
	i.dnsBypassSet = nil
	if len(dnsPrefixes) > 0 {
		var builder netipx.IPSetBuilder
		for _, prefix := range i.excludeForcedPrefixes(dnsPrefixes) {
			builder.AddPrefix(prefix)
		}
		if bypassSet, buildErr := builder.IPSet(); buildErr == nil {
			i.dnsBypassSet = bypassSet
		}
	}
	i.publishBypassPolicyLocked()
}
