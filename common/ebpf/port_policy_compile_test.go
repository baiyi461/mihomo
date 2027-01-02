//go:build with_ebpf && (linux || android)

package ebpf

import (
	"reflect"
	"testing"
)

func TestCompilePortPolicyFirstActionWins(t *testing.T) {
	ranges := []PortRange{
		{Start: 80, End: 81, Action: PortPolicyDropIfSelected},
		{Start: 81, End: 82, Action: PortPolicyBypass},
	}
	entries, err := compilePortPolicy(ranges, true, true, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []tcPortPolicyEntry{
		{key: tcPortKey{Protocol: ProtocolTCP, Port: 80}, value: 3},
		{key: tcPortKey{Protocol: ProtocolUDP, Port: 80}, value: 3},
		{key: tcPortKey{Protocol: ProtocolTCP, Port: 81}, value: 3},
		{key: tcPortKey{Protocol: ProtocolUDP, Port: 81}, value: 3},
		{key: tcPortKey{Protocol: ProtocolTCP, Port: 82}, value: 1},
		{key: tcPortKey{Protocol: ProtocolUDP, Port: 82}, value: 1},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("compiled port actions = %#v, want %#v", entries, want)
	}
}

func TestCompilePortPolicyFiltersDropForCgroup(t *testing.T) {
	ranges := []PortRange{
		{Start: 80, End: 81, Action: PortPolicyDropIfSelected},
		{Start: 81, End: 82, Action: PortPolicyBypass},
	}
	entries, err := compilePortPolicy(ranges, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []tcPortPolicyEntry{
		{key: tcPortKey{Protocol: ProtocolTCP, Port: 82}, value: 1},
		{key: tcPortKey{Protocol: ProtocolUDP, Port: 82}, value: 1},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("cgroup port actions = %#v, want %#v", entries, want)
	}
}

func TestCompilePortPolicyPassBeforeDropWins(t *testing.T) {
	entries, err := compilePortPolicy([]PortRange{
		{Start: 443, End: 443, Action: PortPolicyBypass},
		{Start: 443, End: 443, Action: PortPolicyDropIfSelected},
	}, true, false, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []tcPortPolicyEntry{{key: tcPortKey{Protocol: ProtocolTCP, Port: 443}, value: 1}}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("compiled port actions = %#v, want %#v", entries, want)
	}
}
