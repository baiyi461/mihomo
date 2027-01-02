//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"reflect"
	"testing"

	LC "github.com/metacubex/mihomo/listener/config"
)

func boolPtr(v bool) *bool { return &v }

func TestSharedIgnoresDisabledLocalTemplate(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		options := LC.EBPF{Mode: "shared", Local: LC.EBPFLocal{
			DNSMode: "invalid", DataPlane: "invalid", CgroupPath: "relative",
			IPv6Mode: "invalid", StateCapacity: maximumStateCapacity + 1,
			BypassPortRange: []string{"invalid"}, IncludeUIDRange: []string{"invalid"},
			IncludePackage: []string{"android-only"}, BypassRuleSet: []string{"missing"},
		}}
		if explicit {
			options.Mode = ""
			options.Local.Enable = boolPtr(false)
			options.Shared.Enable = boolPtr(true)
		}
		normalized, notes, err := applyLegacyOptions(options)
		if err != nil || len(notes) != 0 {
			t.Fatalf("disabled template validated: %v, %v", err, notes)
		}
		if !reflect.DeepEqual(normalized.Local, LC.EBPFLocal{Enabled: normalized.Local.Enabled}) {
			t.Fatalf("disabled local retained: %+v", normalized.Local)
		}
		selection, err := normalizeDataPlanes(normalized)
		if err != nil || selection.localEnabled || !selection.sharedEnabled {
			t.Fatalf("selection=%+v, %v", selection, err)
		}
	}
	if _, _, err := applyLegacyOptions(LC.EBPF{Mode: "local", Local: LC.EBPFLocal{IPv6Mode: "invalid"}}); err == nil {
		t.Fatal("enabled local scope stopped validating legacy options")
	}
}

func TestEnablementSelection(t *testing.T) {
	for _, test := range []struct {
		name          string
		options       LC.EBPF
		local, shared bool
	}{
		{name: "mode local", options: LC.EBPF{Mode: "local"}, local: true},
		{name: "local.enabled", options: LC.EBPF{Local: LC.EBPFLocal{Enabled: boolPtr(true)}}, local: true},
		{
			name: "shared.enabled",
			options: LC.EBPF{Shared: LC.EBPFShared{
				Enabled: boolPtr(true), Interface: []string{"wlan2"},
			}},
			shared: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			sel, err := normalizeDataPlanes(test.options)
			if err != nil {
				t.Fatal(err)
			}
			if sel.localEnabled != test.local || sel.sharedEnabled != test.shared {
				t.Fatalf("local=%v shared=%v, want local=%v shared=%v",
					sel.localEnabled, sel.sharedEnabled, test.local, test.shared)
			}
			if test.local && sel.localDataPlane != localDataPlaneCgroup {
				t.Fatalf("default local data plane = %q", sel.localDataPlane)
			}
			if test.shared && sel.sharedDataPlane != sharedDataPlanePacketRewrite {
				t.Fatalf("default shared data plane = %q", sel.sharedDataPlane)
			}
		})
	}
	if err := validateSharedOptions(false, LC.EBPFShared{}); err != nil {
		t.Fatalf("empty shared config with shared disabled should pass: %v", err)
	}
}

// Box may inject shared options even when only local interception is selected.
func TestLocalIgnoresSharedOptions(t *testing.T) {
	for _, mode := range []string{"local", "", "enabled"} {
		t.Run(mode, func(t *testing.T) {
			options := LC.EBPF{Mode: mode, Shared: LC.EBPFShared{
				IPv6: boolPtr(true), DNSMode: "invalid", Interface: []string{"lo"},
				DataPlane: "invalid", IPv6Mode: "invalid", StateCapacity: maximumStateCapacity + 1,
				BypassPortRange: []string{"invalid"}, IncludeMACAddress: []string{"invalid"},
				Advanced: LC.EBPFSharedAdvanced{TCPriority: 99, DataPlane: "invalid"},
			}}
			if mode == "enabled" {
				options.Mode = ""
				options.Local.Enabled = boolPtr(true)
				options.Shared.Enabled = boolPtr(false)
			}
			normalized, notes, err := applyLegacyOptions(options)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(normalized.Shared, LC.EBPFShared{Enabled: options.Shared.Enabled}) {
				t.Fatalf("disabled shared options retained: %+v", normalized.Shared)
			}
			if normalized.TCPriority != 0 || len(notes) != 0 {
				t.Fatalf("disabled shared options affected legacy conversion: %+v %v", normalized, notes)
			}
			selection, err := normalizeDataPlanes(normalized)
			if err != nil {
				t.Fatal(err)
			}
			if !selection.localEnabled || selection.sharedEnabled {
				t.Fatalf("unexpected selection: %+v", selection)
			}
			if err := validateSharedOptions(false, normalized.Shared); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestActiveSharedOptionsRemainValidated(t *testing.T) {
	for _, mode := range []string{"shared", "hybrid"} {
		t.Run(mode, func(t *testing.T) {
			options, _, err := applyLegacyOptions(LC.EBPF{Mode: mode, Shared: LC.EBPFShared{IPv6: boolPtr(true)}})
			if err != nil {
				t.Fatal(err)
			}
			if options.Shared.IPv6 == nil {
				t.Fatal("active shared options were discarded")
			}
			if _, err := normalizeSharedOptions(options.Shared); err == nil {
				t.Fatal("missing shared.interface accepted")
			}
			options.Shared.IPv6Mode = "invalid"
			if _, _, err := applyLegacyOptions(options); err == nil {
				t.Fatal("invalid active shared legacy option accepted")
			}
		})
	}
}
