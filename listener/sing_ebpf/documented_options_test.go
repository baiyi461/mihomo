//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"testing"

	LC "github.com/metacubex/mihomo/listener/config"
)

func TestFakeIPICMPValidationRequirements(t *testing.T) {
	fakeIPv4 := netip.MustParsePrefix("198.18.0.0/16")
	none := netip.Prefix{}
	if err := validateFakeIPICMP(false, none, none, true, localDataPlaneCgroup, false, ""); err != nil {
		t.Errorf("fakeip-icmp off should not restrict: %v", err)
	}
	if err := validateFakeIPICMP(true, none, none, true, localDataPlaneTC, false, ""); err == nil {
		t.Error("reply without a fake-ip range must be rejected")
	}
	if err := validateFakeIPICMP(true, fakeIPv4, none, true, localDataPlaneTC, false, ""); err != nil {
		t.Errorf("local.data-plane=tc should accept reply: %v", err)
	}
	for _, plane := range []string{sharedDataPlanePacketRewrite, sharedDataPlaneSocketAssign} {
		if err := validateFakeIPICMP(true, fakeIPv4, none, false, "", true, plane); err != nil {
			t.Errorf("shared.data-plane=%s should accept reply: %v", plane, err)
		}
	}
	if err := validateFakeIPICMP(true, fakeIPv4, none, true, localDataPlaneCgroup, false, ""); err == nil {
		t.Error("cgroup-only reply must be rejected")
	}
	if err := validateFakeIPICMP(true, fakeIPv4, none, true, localDataPlaneCgroup, true, sharedDataPlanePacketRewrite); err != nil {
		t.Errorf("cgroup plus shared should accept reply: %v", err)
	}
}

func TestLegacyOptionsFoldAndValidate(t *testing.T) {
	no := false
	legacy := LC.EBPF{
		Mode:                 "hybrid",
		DNSMode:              "hijack",
		BypassPrivateAddress: &no,
		TCPSplice:            true,
		Local: LC.EBPFLocal{
			IPv6Mode:      "auto",
			StateCapacity: 32768,
		},
		Shared: LC.EBPFShared{
			Interface:     []string{"br0"},
			IPv6Mode:      "always",
			StateCapacity: 65536,
			Advanced:      LC.EBPFSharedAdvanced{TCPriority: 7, RoutingMark: 0x2333},
		},
	}
	options, _, err := applyLegacyOptions(legacy)
	if err != nil {
		t.Fatalf("legacy config rejected: %v", err)
	}
	if options.Local.DNSMode != "hijack" || options.Shared.DNSMode != "hijack" {
		t.Errorf("top-level dns-mode was not folded into both roles: local=%q shared=%q", options.Local.DNSMode, options.Shared.DNSMode)
	}
	if options.Local.BypassPrivateAddress == nil || *options.Local.BypassPrivateAddress ||
		options.Shared.BypassPrivateAddress == nil || *options.Shared.BypassPrivateAddress {
		t.Error("top-level bypass-private-address: false was not folded into both roles")
	}
	if options.Local.IPv6 == nil || !*options.Local.IPv6 || options.Shared.IPv6 == nil || !*options.Shared.IPv6 {
		t.Error("legacy ipv6-mode values did not enable IPv6 interception")
	}
	if options.TCPriority != 7 ||
		options.Local.StateCapacity != 32768 || options.Shared.StateCapacity != 65536 {
		t.Errorf("legacy shared/local options were not preserved: %+v", options)
	}
	if _, err := normalizeDataPlanes(options); err != nil {
		t.Errorf("folded config rejected by the data-plane normaliser: %v", err)
	}
	if err := validateLocalOptions(true, options.Local); err != nil {
		t.Errorf("folded local options rejected: %v", err)
	}
	if err := validateSharedOptions(true, options.Shared); err != nil {
		t.Errorf("folded shared options rejected: %v", err)
	}
}

func TestLegacyOptionsPrecedenceAndValidation(t *testing.T) {
	yes := true
	options, _, err := applyLegacyOptions(LC.EBPF{
		Mode:    "local",
		DNSMode: "hijack",
		Local:   LC.EBPFLocal{DNSMode: "off", IPv6Mode: "off", IPv6: &yes},
		Shared:  LC.EBPFShared{IPv6Mode: "always"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if options.Local.DNSMode != "off" || options.Local.IPv6 == nil || !*options.Local.IPv6 {
		t.Errorf("legacy keys overrode new local options: %+v", options.Local)
	}
	if options.Shared.DNSMode != "" || options.Shared.IPv6 != nil {
		t.Errorf("legacy shared keys were folded into a disabled shared role: %+v", options.Shared)
	}
	if err := validateSharedOptions(false, options.Shared); err != nil {
		t.Errorf("mode=local with legacy shared keys must still validate: %v", err)
	}

	for _, invalid := range []LC.EBPF{
		{Local: LC.EBPFLocal{IPv6Mode: "maybe"}},
		{Mode: "shared", Shared: LC.EBPFShared{Interface: []string{"br0"}, IPv6Mode: "auto"}},
		{Local: LC.EBPFLocal{StateCapacity: maximumStateCapacity + 1}},
	} {
		if _, _, err := applyLegacyOptions(invalid); err == nil {
			t.Errorf("invalid legacy options accepted: %+v", invalid)
		}
	}
}
