//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	MEBPF "github.com/metacubex/mihomo-ebpf"
)

func TestPortPolicyAdmissionPreservesCapacityAndShadowing(t *testing.T) {
	twoProtocols := []portRange{{Start: 1, End: 2048}}
	if err := validatePortPolicy(twoProtocols, true, true, true); err != nil {
		t.Fatal(err)
	}
	if err := validatePortPolicy(append(twoProtocols, portRange{Start: 2049, End: 2049}), true, true, true); err == nil {
		t.Fatal("offloaded port policy exceeded the legacy two-protocol limit")
	}
	shadowed := []portRange{{Start: 1, End: 4097, Action: portPolicyDropIfSelected}, {Start: 1, End: 4097}}
	if err := validatePortPolicy(shadowed, true, false, false); err != nil {
		t.Fatalf("cgroup drop should shadow the overlapping bypass: %v", err)
	}
	if err := validatePortPolicy(append(shadowed, portRange{Start: 4098, End: 4098}), true, false, false); err == nil {
		t.Fatal("new unshadowed bypass exceeded the legacy limit")
	}
}

func TestPolicyAdmissionRejectsInvalidBypassExclusion(t *testing.T) {
	inbound := &Inbound{localBypassExclude: []netip.Prefix{{}}}
	if err := inbound.validatePolicy(); err == nil {
		t.Fatal("accepted an invalid exclusion")
	}
}

func TestRuntimeDiagnosticsKeepJSONFields(t *testing.T) {
	state := MEBPF.RuntimeState{
		Programs:      []MEBPF.RuntimeProgram{{Name: "test", MapCount: 1}},
		ProgramsError: errors.New("not serialized"),
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["programs"] == nil || got["maps"] == nil {
		t.Fatalf("unexpected runtime state JSON: %s", data)
	}
	var programs []map[string]json.RawMessage
	if err := json.Unmarshal(got["programs"], &programs); err != nil || len(programs) != 1 || programs[0]["map_count"] == nil || programs[0]["map_ids"] == nil {
		t.Fatalf("unexpected runtime program JSON: %s, %v", got["programs"], err)
	}
}
