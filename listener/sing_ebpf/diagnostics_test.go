//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"testing"

	MEBPF "github.com/metacubex/mihomo-ebpf"
	EBPFRuntime "github.com/metacubex/mihomo-ebpf/runtime"
)

type diagnosticTC struct {
	EBPFRuntime.TCRuntime
	inspections int
}

func (d *diagnosticTC) RuntimeResources() MEBPF.RuntimeResources {
	d.inspections++
	return MEBPF.RuntimeResources{}
}

func TestDiagnosticsOnlyInspectTCResourcesOnDetailedRequest(t *testing.T) {
	dp := &diagnosticTC{}
	inbound := &Inbound{tcDataPlane: dp}
	inbound.registerDiagnostics()
	t.Cleanup(inbound.unregisterDiagnostics)
	if len(DiagnosticsSummary()) == 0 || dp.inspections != 0 {
		t.Fatalf("summary dropped the inbound or inspected its resources: %d", dp.inspections)
	}
	collectDiagnostics(true)
	if dp.inspections != 1 {
		t.Fatalf("detailed inspection count = %d, want 1", dp.inspections)
	}
}
