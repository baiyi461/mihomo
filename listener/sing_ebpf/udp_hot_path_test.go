//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"encoding/binary"
	"net/netip"
	"testing"

	MEBPF "github.com/metacubex/mihomo-ebpf"
	ECommon "github.com/metacubex/mihomo/common/ebpf"
	"github.com/metacubex/mihomo/common/pool"
	C "github.com/metacubex/mihomo/constant"

	"golang.org/x/sys/unix"
)

func TestPacketDestinationsFromOOB(t *testing.T) {
	var pktinfo [unix.SizeofInet4Pktinfo]byte
	copy(pktinfo[8:], []byte{127, 128, 0, 9})
	var original [unix.SizeofSockaddrInet4]byte
	binary.BigEndian.PutUint16(original[2:4], 443)
	copy(original[4:], []byte{198, 51, 100, 10})
	oob := appendCmsg(make([]byte, 0, 128), unix.IPPROTO_IP, unix.IP_PKTINFO, pktinfo[:])
	oob = appendCmsg(oob, unix.SOL_IP, unix.IP_RECVORIGDSTADDR, original[:])

	packet, destination, err := packetDestinationsFromOOB(oob)
	if err != nil || packet != netip.MustParseAddr("127.128.0.9") || destination != netip.MustParseAddrPort("198.51.100.10:443") {
		t.Fatalf("packet=%v destination=%v err=%v", packet, destination, err)
	}
	for _, truncated := range [][]byte{oob[:unix.SizeofCmsghdr-1], oob[:len(oob)-1]} {
		if _, _, err = packetDestinationsFromOOB(truncated); err == nil {
			t.Fatal("truncated control message was accepted")
		}
	}
}

// The tunnel keys its NAT table on LocalAddr().String(), so the address has to
// be stable per client -- and building it once per client rather than per
// packet is the whole point of caching it.
func TestLocalAddrIsBuiltOncePerClient(t *testing.T) {
	var table udpClientTable
	client := netip.MustParseAddrPort("192.0.2.10:40000")
	state := table.loadOrCreate(client)

	first := state.localAddr()
	second := state.localAddr()
	if first != second {
		t.Fatalf("expected the cached address to be reused, got %p and %p", first, second)
	}
	if first.String() != client.String() {
		t.Fatalf("NAT key changed: %q != %q", first.String(), client.String())
	}
	if first.Network() != C.EBPF.String() {
		t.Fatalf("unexpected network %q", first.Network())
	}
	if allocs := testing.AllocsPerRun(100, func() { state.localAddr() }); allocs != 0 {
		t.Fatalf("cached localAddr allocates %v per call", allocs)
	}

	var shared sharedUDPClientTable
	sharedState := shared.loadOrCreate(client)
	if sharedState.localAddr() != sharedState.localAddr() {
		t.Fatal("expected the shared client address to be reused")
	}
	if sharedState.localAddr().String() != client.String() {
		t.Fatal("shared NAT key changed")
	}
}

// The TC data plane validates a flow against the kernel assignment map once;
// packets that follow reuse the binding. A reply alias -- installed because a
// remote answered from a new address -- is not such a validation and must not
// short-circuit the lookup.
func TestHasDirectBindingTracksValidatedFlowsOnly(t *testing.T) {
	var table udpClientTable
	client := netip.MustParseAddrPort("192.0.2.10:40000")
	destination := netip.MustParseAddrPort("198.51.100.10:443")
	alias := netip.MustParseAddrPort("198.51.100.11:443")

	if _, bound, _ := table.directBinding(client, destination); bound {
		t.Fatal("unknown client must not have a binding")
	}
	table.setDirectBindingState(client, destination, true, nil, MEBPF.TCReturnHandle{})
	if _, bound, shared := table.directBinding(client, destination); !bound || !shared {
		t.Fatalf("expected the validated flow and its selecting role to be cached: bound=%v shared=%v", bound, shared)
	}
	if _, bound, _ := table.directBinding(client, alias); bound {
		t.Fatal("a destination that was never validated must not be cached")
	}

	state, _ := table.load(client)
	if !table.setDirectReplyBinding(client, state, alias, MEBPF.TCReturnHandle{}) {
		t.Fatal("reply alias was rejected")
	}
	if _, bound, _ := table.directBinding(client, alias); bound {
		t.Fatal("a reply alias must not count as a validated flow")
	}
	table.setDirectBindingState(client, alias, false, nil, MEBPF.TCReturnHandle{})
	if _, bound, shared := table.directBinding(client, alias); !bound || shared {
		t.Fatalf("expected the validated local flow to replace the alias: bound=%v shared=%v", bound, shared)
	}

	binding, loaded, cgroup := state.replyBinding(destination)
	if !loaded || cgroup || binding.replyAlias {
		t.Fatalf("unexpected reply binding state: loaded=%v cgroup=%v alias=%v", loaded, cgroup, binding.replyAlias)
	}

	table.delete(client, state)
	if _, bound, _ := table.directBinding(client, destination); bound {
		t.Fatal("a deleted client must not keep its bindings")
	}
}

// The read loop hands each datagram to the packet in a pooled buffer and the
// tunnel calls Drop when the outbound has written it. Drop has to give the
// buffer back exactly once -- the tunnel drops a packet on several paths -- and
// must not leave the caller a buffer it can still read through Data().
type droppablePacket interface {
	Data() []byte
	Drop()
}

func TestUDPPacketDropReturnsBufferOnce(t *testing.T) {
	for name, newPacket := range map[string]func([]byte) droppablePacket{
		"local":  func(data []byte) droppablePacket { return &udpPacket{data: data} },
		"shared": func(data []byte) droppablePacket { return &sharedRewritePacket{data: data} },
	} {
		t.Run(name, func(t *testing.T) {
			data := pool.Get(1200)
			packet := newPacket(data)
			if len(packet.Data()) != 1200 {
				t.Fatalf("unexpected payload length %d", len(packet.Data()))
			}
			packet.Drop()
			if packet.Data() != nil {
				t.Fatal("Drop must detach the buffer from the packet")
			}
			// A second Drop must be harmless: the buffer is already back in the
			// pool and handing it back again would let two owners share it.
			packet.Drop()
		})
	}
}

// A client on the cgroup data plane reports so through the same read as the
// binding, and never matches the TC fast path.
func TestReplyBindingReportsCgroupDataPlane(t *testing.T) {
	var table udpClientTable
	client := netip.MustParseAddrPort("192.0.2.10:40000")
	destination := netip.MustParseAddrPort("198.51.100.10:443")
	redirect := netip.MustParseAddr("127.128.0.10")
	table.setCgroupBindingState(client, ECommon.OriginalDestination{Destination: destination}, redirect)

	state, _ := table.load(client)
	binding, loaded, cgroup := state.replyBinding(destination)
	if !loaded || !cgroup || binding.redirectAddress != redirect || len(binding.packetInfo) == 0 {
		t.Fatalf("unexpected cgroup reply binding: loaded=%v cgroup=%v binding=%+v", loaded, cgroup, binding)
	}
	if _, bound, _ := table.directBinding(client, destination); bound {
		t.Fatal("a cgroup client must not take the TC fast path")
	}
}

// The kernel honours local.dns-mode and shared.dns-mode separately, and the TC
// data plane carries both roles on one listener, so the Go side has to judge a
// port-53 flow by the role that actually selected it. Reading local.dns-mode
// for a shared flow makes shared.dns-mode silently inoperative whenever the two
// differ: the flow is forwarded to the client's own DNS server instead of being
// relayed, or relayed when it should have been left alone.
func TestDNSHijackFollowsTheRoleThatSelectedTheFlow(t *testing.T) {
	dns := netip.MustParseAddrPort("10.0.0.1:53")
	other := netip.MustParseAddrPort("10.0.0.1:443")

	for _, test := range []struct {
		name                  string
		localMode, sharedMode string
		wantLocal, wantShared bool
	}{
		{name: "local off, shared hijack", localMode: dnsModeOff, sharedMode: dnsModeHijack, wantLocal: false, wantShared: true},
		{name: "local hijack, shared off", localMode: dnsModeHijack, sharedMode: dnsModeOff, wantLocal: true, wantShared: false},
		{name: "both hijack", localMode: dnsModeHijack, sharedMode: dnsModeHijack, wantLocal: true, wantShared: true},
		{name: "both off", localMode: dnsModeOff, sharedMode: dnsModeOff, wantLocal: false, wantShared: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			i := &Inbound{localDNSMode: test.localMode, sharedDNSMode: test.sharedMode}
			if got := i.hijackTCDNS(dns, false); got != test.wantLocal {
				t.Fatalf("local-selected flow hijacked=%v, want %v", got, test.wantLocal)
			}
			if got := i.hijackTCDNS(dns, true); got != test.wantShared {
				t.Fatalf("shared-selected flow hijacked=%v, want %v", got, test.wantShared)
			}
			if i.hijackTCDNS(other, false) || i.hijackTCDNS(other, true) {
				t.Fatal("a non-DNS port was hijacked")
			}
		})
	}
}
