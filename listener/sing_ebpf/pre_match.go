//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"slices"

	ECommon "github.com/metacubex/mihomo/common/ebpf"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

type staticRuleSource interface {
	Rules() []C.Rule
	RuleModeEnabled() bool
}

type staticDestinationIPSetRule interface {
	StaticDestinationIPCIDR() bool
}

// compileStaticBypassPolicy compiles a leading, unconditional DIRECT prefix.
// Unsupported conditions/actions are barriers because they may need core metadata.
func compileStaticBypassPolicy(
	rules []C.Rule,
	localBasePorts, sharedBasePorts []ECommon.PortRange,
	localDNSMode, sharedDNSMode string,
	enableTCP, enableUDP bool,
) ([]netip.Prefix, []string, []ECommon.PortRange) {
	var prefixes []netip.Prefix
	var ruleSetTags []string
	var portRanges []ECommon.PortRange
	hasDrop := false

ruleLoop:
	for _, rule := range rules {
		if rule == nil {
			break
		}
		for {
			wrapper, ok := rule.(C.RuleWrapper)
			if !ok {
				break
			}
			if wrapper.IsDisabled() {
				continue ruleLoop
			}
			rule = wrapper.Unwrap()
			if rule == nil {
				break ruleLoop
			}
		}
		action := ECommon.PortPolicyBypass
		switch rule.Adapter() {
		case "DIRECT":
		case "REJECT-DROP":
			action = ECommon.PortPolicyDropIfSelected
		default:
			break ruleLoop
		}
		switch rule.RuleType() {
		case C.IPCIDR:
			if action != ECommon.PortPolicyBypass || hasDrop {
				break ruleLoop
			}
			prefix, err := netip.ParsePrefix(rule.Payload())
			if err != nil || !prefix.IsValid() || widensMappedBypassPrefix(prefix) {
				break ruleLoop
			}
			prefixes = append(prefixes, prefix.Masked())
		case C.DstPort:
			ranges, err := utils.NewUnsignedRanges[uint16](rule.Payload())
			if err != nil || len(ranges) == 0 {
				break ruleLoop
			}
			var nextRanges []ECommon.PortRange
			for _, portRange := range ranges {
				start, end := portRange.Start(), portRange.End()
				if start == 0 || start > end {
					break ruleLoop
				}
				switch {
				case start < 53 && end > 53:
					nextRanges = append(nextRanges,
						ECommon.PortRange{Start: start, End: 52, Action: action},
						ECommon.PortRange{Start: 54, End: end, Action: action},
					)
				case start < 53 && end == 53:
					nextRanges = append(nextRanges, ECommon.PortRange{Start: start, End: 52, Action: action})
				case start == 53 && end > 53:
					nextRanges = append(nextRanges, ECommon.PortRange{Start: 54, End: end, Action: action})
				case start == 53 && end == 53:
					// DNS remains in the core so its local/remote resolution policy runs.
				default:
					nextRanges = append(nextRanges, ECommon.PortRange{Start: start, End: end, Action: action})
				}
			}
			candidate := append(slices.Clone(portRanges), nextRanges...)
			localCandidate := effectiveBypassPortRanges(localBasePorts, candidate, localDNSMode)
			sharedCandidate := effectiveBypassPortRanges(sharedBasePorts, candidate, sharedDNSMode)
			if ECommon.ValidatePortPolicy(localCandidate, enableTCP, enableUDP) != nil ||
				ECommon.ValidatePortPolicy(sharedCandidate, enableTCP, enableUDP) != nil {
				break ruleLoop
			}
			portRanges = candidate
			hasDrop = hasDrop || action == ECommon.PortPolicyDropIfSelected
		case C.RuleSet:
			if action != ECommon.PortPolicyBypass || hasDrop {
				break ruleLoop
			}
			staticRuleSet, ok := rule.(staticDestinationIPSetRule)
			if !ok || !staticRuleSet.StaticDestinationIPCIDR() {
				break ruleLoop
			}
			tags := rule.ProviderNames()
			if len(tags) == 0 {
				break ruleLoop
			}
			ruleSetTags = append(ruleSetTags, tags...)
		default:
			break ruleLoop
		}
	}
	return prefixes, mergeRuleSetTags(ruleSetTags), portRanges
}

func combinePortRanges(base, additional []ECommon.PortRange) []ECommon.PortRange {
	combined := slices.Clone(base)
	return append(combined, additional...)
}

func effectiveBypassPortRanges(base, additional []ECommon.PortRange, dnsMode string) []ECommon.PortRange {
	ranges := combinePortRanges(base, additional)
	if dnsMode == dnsModeOff {
		return ranges
	}
	filtered := make([]ECommon.PortRange, 0, len(ranges)+1)
	for _, portRange := range ranges {
		switch {
		case portRange.Start < 53 && portRange.End > 53:
			filtered = append(filtered,
				ECommon.PortRange{Start: portRange.Start, End: 52, Action: portRange.Action},
				ECommon.PortRange{Start: 54, End: portRange.End, Action: portRange.Action},
			)
		case portRange.Start < 53 && portRange.End == 53:
			filtered = append(filtered, ECommon.PortRange{Start: portRange.Start, End: 52, Action: portRange.Action})
		case portRange.Start == 53 && portRange.End > 53:
			filtered = append(filtered, ECommon.PortRange{Start: 54, End: portRange.End, Action: portRange.Action})
		case portRange.Start == 53 && portRange.End == 53:
			continue
		default:
			filtered = append(filtered, portRange)
		}
	}
	return filtered
}

func (i *Inbound) hasSpecialRuleSet() bool {
	for _, addition := range i.additions {
		if addition == nil {
			continue
		}
		metadata := new(C.Metadata)
		addition(metadata)
		if metadata.SpecialRules != "" {
			return true
		}
	}
	return false
}

func (i *Inbound) RefreshRulePolicy(ruleMode bool) error {
	if i.ruleSource == nil {
		return nil
	}
	i.fakeIPRangeAccess.Lock()
	defer i.fakeIPRangeAccess.Unlock()
	i.bypassRuleSetAccess.Lock()
	defer i.bypassRuleSetAccess.Unlock()
	i.policyAccess.Lock()
	var next []netip.Prefix
	var nextRuleSetTags []string
	var nextPorts []ECommon.PortRange
	if ruleMode && !i.hasSpecialRuleSet() {
		next, nextRuleSetTags, nextPorts = compileStaticBypassPolicy(
			i.ruleSource.Rules(), i.localBypassPort, i.sharedBypassPort,
			i.localDNSMode, i.sharedDNSMode, i.enableTCP, i.enableUDP,
		)
	}
	if slices.Equal(next, i.staticBypassCIDR) && slices.Equal(nextRuleSetTags, i.staticBypassRuleSetTags) &&
		slices.Equal(nextPorts, i.staticBypassPorts) && !i.bypassRuleSetNeedsRetry {
		i.policyAccess.Unlock()
		return nil
	}
	previousCIDR := i.staticBypassCIDR
	previousRuleSetTags := i.staticBypassRuleSetTags
	previousPorts := i.staticBypassPorts
	i.staticBypassCIDR = next
	i.staticBypassRuleSetTags = nextRuleSetTags
	i.staticBypassPorts = nextPorts
	if err := i.validatePolicyLocked(); err != nil {
		i.staticBypassCIDR = previousCIDR
		i.staticBypassRuleSetTags = previousRuleSetTags
		i.staticBypassPorts = previousPorts
		i.policyAccess.Unlock()
		return err
	}
	i.policyAccess.Unlock()
	if err := i.refreshBypassCIDRsLocked(); err != nil {
		i.bypassRuleSetNeedsRetry = true
		i.notifyTCInterfaceUpdate()
		return err
	}
	return nil
}
