//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"errors"
	"testing"

	EBPFRuntime "github.com/metacubex/mihomo-ebpf/runtime"
)

type tcRuntimeCloseFixture struct {
	EBPFRuntime.TCRuntime
	closed   bool
	closeErr error
}

func (f *tcRuntimeCloseFixture) Close() error {
	if f.closeErr != nil {
		return f.closeErr
	}
	f.closed = true
	return nil
}

func (f *tcRuntimeCloseFixture) IsClosed() bool { return f.closed }

func TestInboundRetainsTCRuntimeOnFailedClose(t *testing.T) {
	detachErr := errors.New("device busy")
	plane := &tcRuntimeCloseFixture{
		TCRuntime: EBPFRuntime.NewUnstartedTCRuntime(nil),
		closeErr:  detachErr,
	}
	inbound := &Inbound{}
	inbound.setTCDataPlane(plane)
	if err := inbound.Close(); !errors.Is(err, detachErr) {
		t.Fatalf("Close: %v, want %v", err, detachErr)
	}
	if inbound.tcDataPlane != plane || plane.IsClosed() {
		t.Fatal("failed Close dropped ownership")
	}
	plane.closeErr = nil
	if err := inbound.Close(); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if inbound.tcDataPlane != nil || !plane.IsClosed() {
		t.Fatal("successful retry retained resources")
	}
}
