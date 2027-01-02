//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	CiliumEBPF "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	commonEBPF "github.com/metacubex/mihomo-ebpf"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
	"os"
	goRuntime "runtime"
	"slices"
	"testing"
)

// newPassThroughTCProgram loads a classifier that hands every packet to the
// next program or filter.
func newPassThroughTCProgram(t *testing.T, name string) *CiliumEBPF.Program {
	t.Helper()
	program, err := CiliumEBPF.NewProgram(&CiliumEBPF.ProgramSpec{
		Name:         name,
		Type:         CiliumEBPF.SchedCLS,
		License:      "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, -1), asm.Return()},
	})
	if err != nil {
		t.Skipf("cannot load a classifier program in this environment: %v", err)
	}
	t.Cleanup(func() { _ = program.Close() })
	return program
}

func tcProgramID(t *testing.T, program *CiliumEBPF.Program) CiliumEBPF.ProgramID {
	t.Helper()
	info, err := program.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	return id
}

// TestTCXOrderedAttachFollowsPriority covers the order several runtimes share
// on one TCX hook: lower priorities run first, equal priorities keep their
// attach order, and a program without a priority marker is left where it is.
func TestTCXOrderedAttachFollowsPriority(t *testing.T) {
	enterTCTestNamespace(t)
	self, _ := createTCTestVethPair(t, "sbtcxo0", "sbtcxo1")
	index := self.Attrs().Index
	attach := func(name string, priority uint16) CiliumEBPF.ProgramID {
		program := newPassThroughTCProgram(t, name)
		attached, err := coreAttachTCXOrdered(index, CiliumEBPF.AttachTCXIngress, program, priority)
		if err != nil {
			if tcxUnsupportedError(err) {
				t.Skipf("TCX unavailable: %v", err)
			}
			t.Fatalf("attach %s: %v", name, err)
		}
		t.Cleanup(func() { _ = attached.Close() })
		return tcProgramID(t, program)
	}
	priority5 := attach("sb_test_p5", 5)
	foreignProgram := newPassThroughTCProgram(t, "foreign_tail")
	foreign, err := link.AttachTCX(link.TCXOptions{Interface: index, Program: foreignProgram, Attach: CiliumEBPF.AttachTCXIngress})
	if err != nil {
		t.Fatalf("attach a foreign program: %v", err)
	}
	t.Cleanup(func() { _ = foreign.Close() })
	priority1 := attach("sb_test_p1a", 1)
	priority3 := attach("sb_test_p3", 3)
	priority1Later := attach("sb_test_p1b", 1)

	result, err := link.QueryPrograms(link.QueryOptions{Target: index, Attach: CiliumEBPF.AttachTCXIngress})
	if err != nil {
		t.Fatal(err)
	}
	var order []CiliumEBPF.ProgramID
	for _, attached := range result.Programs {
		order = append(order, attached.ID)
	}
	want := []CiliumEBPF.ProgramID{priority1, priority1Later, priority3, priority5, tcProgramID(t, foreignProgram)}
	if !slices.Equal(order, want) {
		t.Fatalf("TCX order = %v, want %v (p1, p1 attached later, p3, p5, unmarked foreign program)", order, want)
	}
}

func TestTCInstancesKeepLiveFiltersDuringReclaimIntegration(t *testing.T) {
	enterTCTestNamespace(t)
	old := tcxSupport.Swap(tcxSupportUnavailable)
	defer tcxSupport.Store(old)
	device, _ := createTCTestVethPair(t, "sbmulti0", "sbmulti1")
	policy, err := commonEBPF.CompileActionPolicy(commonEBPF.ActionPolicy{
		Local:  commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept},
		Shared: commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept},
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := commonEBPF.PrepareTC(commonEBPF.TCConfig{ListenerPort: 65530, EnableLocal: true, EnableShared: true, EnableIPv4: true, EnableTCP: true, Policy: policy, AssignmentCapacity: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	attach := func(priority uint16) *tcInterfaceAttachment {
		a, err := attachMultiInstanceTestTC(device, backend, tcInterfaceRole{local: true, shared: true}, priority)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close() })
		return a
	}
	first, second := attach(5), attach(1)
	if tcLockSlot(first.lock) == tcLockSlot(second.lock) {
		t.Fatal("instances share an interface slot")
	}
	check := func(a *tcInterfaceAttachment, priority uint16) {
		if ok, err := a.filtersAttached(priority, backend); err != nil || !ok {
			t.Fatalf("live instance lost filters: %v %v", ok, err)
		}
	}
	check(first, 5)
	check(second, 1)
	stale, err := acquireTCInterfaceLock(device.Attrs().Name, device.Attrs().Index)
	if err != nil {
		t.Fatal(err)
	}
	identity := tcSlotFilter(stale.Index(), 0, tcFilterRoleLocal)
	orphan, err := attachTCFilter(device, identity.parent, rawTCBackend(backend).LocalEgressProgramFD(commonEBPF.TCLinkFramingEthernet), identity.name, identity.handle, 9)
	if err != nil {
		t.Fatal(err)
	}
	defer detachTCFilter(orphan)
	if err = stale.Close(); err != nil {
		t.Fatal(err)
	}
	if err := PurgeStaleTCFilters(); err != nil {
		t.Fatal(err)
	}
	check(first, 5)
	check(second, 1)
	if found, err := tcFilterAttached(device, orphan.Parent, orphan.Name, uint16(orphan.Handle), 9); err != nil || found {
		t.Fatalf("orphan not reclaimed: %v %v", found, err)
	}
	firstSlot := tcLockSlot(first.lock)
	if err = first.Close(); err != nil {
		t.Fatal(err)
	}
	check(second, 1)
	third := attach(3)
	if tcLockSlot(third.lock) != firstSlot {
		t.Fatal("released interface slot was not reused")
	}
}

func TestTCInterfaceRecreationKeepsPeerSlotIntegration(t *testing.T) {
	enterTCTestNamespace(t)
	oldSupport := tcxSupport.Swap(tcxSupportUnavailable)
	defer tcxSupport.Store(oldSupport)
	device, _ := createTCTestVethPair(t, "sbrecreate0", "sbrecreate1")
	oldIndex := device.Attrs().Index
	policy, err := commonEBPF.CompileActionPolicy(commonEBPF.ActionPolicy{
		Local:  commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept},
		Shared: commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept},
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := commonEBPF.PrepareTC(commonEBPF.TCConfig{ListenerPort: 65530, EnableLocal: true, EnableIPv4: true, EnableTCP: true, Policy: policy, AssignmentCapacity: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	first, err := attachMultiInstanceTestTC(device, backend, tcInterfaceRole{local: true}, 5)
	if err != nil {
		t.Fatal(err)
	}
	plane := &tcDataPlane{backend: backend, attachments: []*tcInterfaceAttachment{first}, localInterface: device.Attrs().Name, priority: 5}
	defer plane.Close()
	if err = netlink.LinkDel(device); err != nil {
		t.Fatal(err)
	}
	replacement, _ := createTCTestVethPair(t, "sbrecreate0", "sbrecreate1")
	if replacement.Attrs().Index == oldIndex {
		t.Fatal("fixture reused the old ifindex")
	}
	peer, err := attachMultiInstanceTestTC(replacement, backend, tcInterfaceRole{local: true}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err = plane.reconcile(replacement.Attrs().Name, nil, nil); err != nil {
		t.Fatal(err)
	}
	if ok, err := peer.filtersAttached(1, backend); err != nil || !ok {
		t.Fatalf("recreation removed peer filters: %v %v", ok, err)
	}
	if len(plane.attachments) != 1 || plane.attachments[0].interfaceIndex != replacement.Attrs().Index {
		t.Fatalf("replacement not installed: %+v", plane.attachments)
	}
	if tcLockSlot(plane.attachments[0].lock) == tcLockSlot(peer.lock) {
		t.Fatal("replacement reused the live peer's slot")
	}
	if !first.IsClosed() {
		t.Fatal("old interface slot was retained after successful detach")
	}
}

func enterTCTestNamespace(t *testing.T) {
	t.Helper()
	goRuntime.LockOSThread()
	original, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		goRuntime.UnlockOSThread()
		t.Fatalf("hold the thread's network namespace open: %v", err)
	}
	if err = unix.Unshare(unix.CLONE_NEWNET); err != nil {
		_ = original.Close()
		goRuntime.UnlockOSThread()
		t.Fatalf("create a private network namespace: %v", err)
	}
	t.Cleanup(func() {
		defer original.Close()
		if err := unix.Setns(int(original.Fd()), unix.CLONE_NEWNET); err != nil {
			t.Errorf("restore the thread's network namespace, leaving the thread locked so the runtime discards it: %v", err)
			return
		}
		goRuntime.UnlockOSThread()
	})
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("find the loopback interface: %v", err)
	}
	if err = netlink.LinkSetUp(loopback); err != nil {
		t.Fatalf("bring up the loopback interface: %v", err)
	}
}

func createTCTestVethPair(t *testing.T, selfName, peerName string) (netlink.Link, netlink.Link) {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: selfName}, PeerName: peerName}); err != nil {
		t.Fatal(err)
	}
	self, err := netlink.LinkByName(selfName)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range []netlink.Link{self, peer} {
		if err := netlink.LinkSetUp(device); err != nil {
			t.Fatal(err)
		}
	}
	return self, peer
}

func attachMultiInstanceTestTC(device netlink.Link, backend *commonEBPF.TCBackend, role tcInterfaceRole, priority uint16) (*tcInterfaceAttachment, error) {
	attrs := device.Attrs()
	lock, err := acquireTCInterfaceLock(attrs.Name, attrs.Index)
	if err != nil {
		return nil, err
	}
	state := tcAttachmentState{index: attrs.Index, framing: commonEBPF.TCLinkFramingEthernet, role: role}
	return attachTCInterfaceWithLock(netlink.LinkByName, backend, attrs.Name, state, false, priority, lock, true)
}
