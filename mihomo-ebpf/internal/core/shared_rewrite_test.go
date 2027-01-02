//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"net/netip"
	"testing"
	"unsafe"

	"github.com/metacubex/mihomo-ebpf/internal/bpfgen"
	"golang.org/x/sys/unix"
)

func TestSharedRewriteObjectMatchesControlABI(t *testing.T) {
	spec, err := bpfgen.LoadSharedNetwork()
	if err != nil {
		t.Fatal(err)
	}
	control := spec.Maps[bpfgen.SharedNetworkMapSharedControl]
	if control == nil || control.ValueSize != uint32(unsafe.Sizeof(sharedPacketRewriteControl{})) {
		t.Fatalf("control map does not match Go ABI: %+v", control)
	}
	for _, name := range []string{bpfgen.SharedNetworkProgSingEbpfSharedIngress, bpfgen.SharedNetworkProgSingEbpfSharedEgress} {
		if spec.Programs[name] == nil {
			t.Errorf("missing program %s", name)
		}
	}
}

func TestSharedRewriteMandatoryIPv4Control(t *testing.T) {
	control := sharedPacketRewriteControl{Flags: sharedPacketRewriteFlagForceInterceptIPv4}
	control.setMandatoryIPv4(netip.MustParsePrefix("240.0.0.0/24"))
	if control.Flags&sharedPacketRewriteFlagMandatoryIPv4 == 0 || control.MandatoryIPv4 != [4]byte{240, 0, 0, 0} || control.MandatoryMask4 != [4]byte{255, 255, 255, 0} {
		t.Fatalf("invalid mandatory IPv4 control: %+v", control)
	}
	control.setMandatoryIPv4(netip.Prefix{})
	if control != (sharedPacketRewriteControl{Flags: sharedPacketRewriteFlagForceInterceptIPv4}) {
		t.Fatalf("clearing mandatory IPv4 changed ordinary force policy: %+v", control)
	}
}

func TestSharedRewriteReplyRejectsUnretainedFlow(t *testing.T) {
	base := &SharedPacketRewriteFlowHandle{originalKey: sharedNetworkOriginalKey{Family: addressFamilyIPv4, Protocol: ProtocolUDP}}
	backend := &SharedPacketRewriteBackend{runtime: &sharedPacketRewriteRuntime{}}
	_, _, err := backend.ReserveUDPReplyFlow(base, netip.MustParseAddrPort("192.0.2.10:53"), nil)
	if !errors.Is(err, unix.ENOENT) {
		t.Fatalf("expected unretained flow rejection before accessing maps, got %v", err)
	}
}
