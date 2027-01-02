//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Compile-time ABI checks against native/tc_isolation.h: the fake return
// records below must land on the same bytes the kernel programs read.
var (
	_ [40 - unsafe.Sizeof(tcReturnValue{})]byte
	_ [unsafe.Sizeof(tcReturnValue{}) - 40]byte
	_ [44 - unsafe.Sizeof(tcAssignKey{})]byte
	_ [unsafe.Sizeof(tcAssignKey{}) - 44]byte
	_ [16 - unsafe.Offsetof(tcReturnValue{}.InterfaceIndex)]byte
	_ [unsafe.Offsetof(tcReturnValue{}.InterfaceIndex) - 16]byte
	_ [36 - unsafe.Offsetof(tcReturnValue{}.NetworkGeneration)]byte
	_ [unsafe.Offsetof(tcReturnValue{}.NetworkGeneration) - 36]byte
)

// migratedSweepNoIdle disables idle expiry for a sweep that only exercises
// the release-queue grace window.
const migratedSweepNoIdle = time.Duration(1<<63 - 1)

func migratedNewTestReturnBackend(t *testing.T, capacity uint32) *TCBackend {
	t.Helper()
	returnMap, err := CiliumEBPF.NewMap(&CiliumEBPF.MapSpec{
		Type:       CiliumEBPF.Hash,
		KeySize:    uint32(unsafe.Sizeof(tcAssignKey{})),
		ValueSize:  uint32(unsafe.Sizeof(tcReturnValue{})),
		MaxEntries: capacity,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = returnMap.Close() })
	backend := &TCBackend{}
	backend.runtime = &tcRuntime{maps: map[string]*CiliumEBPF.Map{"tc_return": returnMap}}
	backend.flowStore.assignment.capacity = capacity
	return backend
}

func migratedSetReleasedReturnTimes(backend *TCBackend, releasedNS uint64) {
	backend.flowStore.returns.access.Lock()
	defer backend.flowStore.returns.access.Unlock()
	for index := range backend.flowStore.returns.tcReleaseQueue.released {
		backend.flowStore.returns.tcReleaseQueue.released[index].releasedNS = releasedNS
	}
}

// migratedExpireReturnEntries sets every return entry's kernel timestamp to 1
// so the release queue, not a live packet timestamp, decides reclamation.
func migratedExpireReturnEntries(t *testing.T, returnMap *CiliumEBPF.Map, keys ...tcAssignKey) {
	t.Helper()
	for _, key := range keys {
		var value tcReturnValue
		if err := lookupMap(returnMap.FD(), unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
			t.Fatal(err)
		}
		value.LastSeenNS = 1
		if err := updateMap(returnMap.FD(), unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMigratedTCReturnRouteLifetimeIntegration(t *testing.T) {
	migratedRequireEBPFIntegration(t, "verify TC return-route pinning and idle cleanup")
	backend := migratedNewTestReturnBackend(t, 2)
	returnMap := backend.runtime.maps["tc_return"]
	source, destination := netip.MustParseAddrPort("192.0.2.2:41000"), netip.MustParseAddrPort("203.0.113.10:9681")
	key, err := makeTCAssignKey(ProtocolUDP, destination, source, 0)
	if err != nil {
		t.Fatal(err)
	}
	value := tcReturnValue{LastSeenNS: 1, Generation: 42, InterfaceIndex: 7, Flags: 1}
	if err = updateMap(returnMap.FD(), unsafe.Pointer(&key), unsafe.Pointer(&value)); err != nil {
		t.Fatal(err)
	}
	first, err := backend.AcquireUDPReturnRoute(source, destination, 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := backend.AcquireUDPReturnRoute(source, destination, 0)
	if err != nil {
		t.Fatal(err)
	}
	aliasSource := netip.MustParseAddrPort("203.0.113.20:8567")
	alias, err := backend.AcquireReplyRoute(first, aliasSource)
	if err != nil {
		t.Fatal(err)
	}
	foreign := &TCBackend{}
	foreign.releaseReturnRoute(first)
	first.Release()
	if backend.flowStore.returns.references[second.reference] != 1 {
		t.Fatal("wrong reference ownership/count")
	}
	// A full map rejects new flows without evicting either retained route.
	thirdKey := key
	thirdKey.SourcePort++
	if err = updateMap(returnMap.FD(), unsafe.Pointer(&thirdKey), unsafe.Pointer(&value)); err == nil {
		t.Fatal("full HASH admitted an extra route")
	}
	result := TCFlowSweepResult{Complete: true, UsageKnown: true}
	if err = backend.sweepReturnRoutesLocked(time.Nanosecond, time.Nanosecond, 16, &result); err != nil {
		t.Fatal(err)
	}
	if result.ReturnRemoved != 0 || result.ReturnUsage.Entries != 2 || !result.Pressure {
		t.Fatalf("pinned sweep: %+v", result)
	}
	second.Release()
	alias.Release()
	grace := TCFlowSweepResult{Complete: true}
	if err = backend.sweepReturnRoutesLocked(migratedSweepNoIdle, time.Hour, 16, &grace); err != nil || grace.ReturnRemoved != 0 {
		t.Fatalf("last release skipped FIN/reply grace: %+v %v", grace, err)
	}
	migratedSetReleasedReturnTimes(backend, 1)
	aliasKey, err := makeTCAssignKey(ProtocolUDP, aliasSource, source, 0)
	if err != nil {
		t.Fatal(err)
	}
	migratedExpireReturnEntries(t, returnMap, key, aliasKey)

	result = TCFlowSweepResult{Complete: true, UsageKnown: true}
	if err = backend.sweepReturnRoutesLocked(time.Nanosecond, time.Nanosecond, 16, &result); err != nil {
		t.Fatal(err)
	}
	if result.ReturnRemoved != 2 {
		t.Fatalf("released sweep: %+v", result)
	}
	if err = lookupMap(returnMap.FD(), unsafe.Pointer(&key), unsafe.Pointer(&value)); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("released route retained: %v", err)
	}
	// Reusing a tuple creates a new generation; releasing a stale handle must
	// not decrement the new consumer's reference.
	reused := tcReturnValue{LastSeenNS: 1, Generation: 43, InterfaceIndex: 7, Flags: 1}
	if err = updateMap(returnMap.FD(), unsafe.Pointer(&key), unsafe.Pointer(&reused)); err != nil {
		t.Fatal(err)
	}
	current, err := backend.AcquireUDPReturnRoute(source, destination, 0)
	if err != nil {
		t.Fatal(err)
	}
	second.Release()
	if backend.flowStore.returns.references[current.reference] != 1 {
		t.Fatal("stale generation released current owner")
	}
	current.Release()
}
