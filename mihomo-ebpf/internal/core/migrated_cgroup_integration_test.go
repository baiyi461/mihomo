//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
	"unsafe"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// migratedUDPFlowValue mirrors native/abi.h struct sb_ebpf_udp_flow_value.
// The new backend has no Go type for the cache value because only the kernel
// reads it, so the integration test spells out the ABI it verifies.
type migratedUDPFlowValue struct {
	Action            uint8
	Reserved          [3]byte
	LastSeenSeconds   uint32
	Listener          listenerLookupKey
	NetworkGeneration uint32
}

// Compile-time checks against native/abi.h. The kernel map ABI is fixed; a
// layout drift in these userspace mirrors would make the fake records below
// target the wrong bytes.
var (
	_ [32 - unsafe.Sizeof(migratedUDPFlowValue{})]byte
	_ [unsafe.Sizeof(migratedUDPFlowValue{}) - 32]byte
	_ [32 - unsafe.Sizeof(udpFlowKey{})]byte
	_ [unsafe.Sizeof(udpFlowKey{}) - 32]byte
	_ [20 - unsafe.Sizeof(listenerLookupKey{})]byte
	_ [unsafe.Sizeof(listenerLookupKey{}) - 20]byte
	_ [40 - unsafe.Sizeof(originalDestinationValue{})]byte
	_ [unsafe.Sizeof(originalDestinationValue{}) - 40]byte
)

func migratedAssertMapSizes(t *testing.T, mapInstance *CiliumEBPF.Map, name string, keySize, valueSize uint32) {
	t.Helper()
	if mapInstance == nil {
		t.Fatalf("%s map was not loaded", name)
	}
	info, err := mapInstance.Info()
	if err != nil {
		t.Fatal(err)
	}
	if info.KeySize != keySize || info.ValueSize != valueSize {
		t.Fatalf("%s map ABI: key=%d value=%d, want key=%d value=%d", name, info.KeySize, info.ValueSize, keySize, valueSize)
	}
}

func TestMigratedCgroupProgramMatrixIntegration(t *testing.T) {
	migratedRequireEBPFIntegration(t, "test cgroup eBPF program matrix")
	cgroupPath, err := DetectCgroup2Root()
	if err != nil {
		t.Skipf("cgroup v2 is unavailable: %v", err)
	}

	tests := []struct {
		name       string
		tcp        bool
		udp        bool
		enableIPv6 bool
	}{
		{name: "tcp4", tcp: true},
		{name: "udp4", udp: true},
		{name: "tcp6", tcp: true, enableIPv6: true},
		{name: "udp6", udp: true, enableIPv6: true},
		{name: "tcp_udp_dual_stack", tcp: true, udp: true, enableIPv6: true},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path, dedicated := migratedCreateIntegrationCgroup(t, cgroupPath, index)
			backend, err := migratedPrepareCgroupIntegrationBackend(path, test.tcp, test.udp, test.enableIPv6)
			if err != nil {
				if migratedCgroupIntegrationUnavailable(err) {
					t.Skipf("cgroup eBPF is unavailable: %v", err)
				}
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = backend.Close() })

			if err = backend.LoadPrograms(uint16(41000 + index)); err != nil {
				if migratedCgroupIntegrationUnavailable(err) {
					t.Skipf("cgroup program loading is unavailable: %v", err)
				}
				t.Fatal(err)
			}
			if dedicated {
				if err = backend.Attach(); err != nil {
					if migratedCgroupIntegrationUnavailable(err) {
						t.Skipf("cgroup program attach is unavailable: %v", err)
					}
					t.Fatal(err)
				}
			}
			migratedAssertCgroupProgramSet(t, backend)
			migratedAssertCgroupMapABI(t, backend)
			if test.tcp {
				migratedAssertCgroupTCPMapHandoff(t, backend)
			}
			if test.udp {
				migratedAssertCgroupUDPMapHandoff(t, backend)
			}
		})
	}
}

func migratedPrepareCgroupIntegrationBackend(path string, enableTCP, enableUDP, enableIPv6 bool) (*CgroupBackend, error) {
	bypass, err := migratedPrepareSelfBypass(8)
	if err != nil {
		return nil, err
	}
	policy, err := migratedInterceptPolicy()
	if err != nil {
		_ = bypass.Close()
		return nil, err
	}
	backend, err := PrepareCgroupWithSelfBypass(CgroupConfig{
		Path:         path,
		EnableTCP:    enableTCP,
		EnableUDP:    enableUDP,
		EnableIPv6:   enableIPv6,
		RedirectIPv4: netip.MustParsePrefix("127.128.0.0/9"),
		RedirectIPv6: netip.MustParsePrefix("fd53:696e:672d:626f::/64"),
		MapCapacity:  CgroupMapCapacity{TCPRedirect: 64, UDPRedirect: 64, UDPPeer: 64, UDPFlow: 64, SocketBypass: 8},
		UDPTimeout:   time.Minute,
		Policy:       policy,
	}, NewSelfBypassHandle(bypass))
	_ = bypass.Close()
	return backend, err
}

func migratedAssertCgroupProgramSet(t *testing.T, backend *CgroupBackend) {
	t.Helper()
	for slot := range cgroupProgramDefinitions {
		loaded := backend.runtime.programs[slot] != nil
		if loaded != backend.cgroupProgramEnabled(slot) {
			t.Fatalf("program slot %d loaded=%v, enabled=%v, section=%s", slot, loaded, backend.cgroupProgramEnabled(slot), backend.cgroupProgramSection(slot))
		}
	}
	if backend.listenerPort == 0 {
		t.Fatal("cgroup listener port was not published to runtime")
	}
}

func migratedAssertCgroupMapABI(t *testing.T, backend *CgroupBackend) {
	t.Helper()
	info, err := backend.runtime.maps["cgroup_socket_bypass"].Info()
	if err != nil {
		t.Fatal(err)
	}
	if info.KeySize != 8 || info.ValueSize != 4 {
		t.Fatalf("unexpected cgroup self-bypass map ABI: key=%d value=%d", info.KeySize, info.ValueSize)
	}
}

func migratedAssertCgroupUDPMapHandoff(t *testing.T, backend *CgroupBackend) {
	t.Helper()
	migratedAssertMapSizes(t, backend.runtime.maps["cgroup_udp_redirect"], "cgroup_udp_redirect",
		uint32(unsafe.Sizeof(listenerLookupKey{})), uint32(unsafe.Sizeof(originalDestinationValue{})))
	original := netip.MustParseAddrPort("192.0.2.10:5353")
	token, err := backend.ReserveUDPReplyRedirect(original, backend.listenerPort)
	if err != nil {
		t.Fatal(err)
	}
	listener := netip.AddrPortFrom(token, backend.listenerPort)
	recovered, err := backend.LookupOriginal(ProtocolUDP, listener)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Destination != original {
		t.Fatalf("unexpected UDP original destination: got %s want %s", recovered.Destination, original)
	}
	if _, err = backend.TakeOriginal(ProtocolUDP, listener); err != nil {
		t.Fatal(err)
	}
	if _, err = backend.LookupOriginal(ProtocolUDP, listener); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("UDP redirect remained after take: %v", err)
	}
}

func migratedAssertCgroupTCPMapHandoff(t *testing.T, backend *CgroupBackend) {
	t.Helper()
	migratedAssertMapSizes(t, backend.runtime.maps["cgroup_tcp_redirect"], "cgroup_tcp_redirect",
		uint32(unsafe.Sizeof(listenerLookupKey{})), uint32(unsafe.Sizeof(originalDestinationValue{})))
	listener := netip.MustParseAddrPort("127.128.0.1:" + fmt.Sprint(backend.listenerPort))
	key, err := makeListenerLookupKey(ProtocolTCP, listener)
	if err != nil {
		t.Fatal(err)
	}
	original := originalDestinationValue{
		Family:       addressFamilyIPv4,
		Protocol:     ProtocolTCP,
		Port:         443,
		SocketCookie: 101,
	}
	originalAddress := netip.MustParseAddr("192.0.2.20").As4()
	copy(original.Addr[:4], originalAddress[:])
	if err = updateMap(backend.tcpRedirectMapFD, unsafe.Pointer(&key), unsafe.Pointer(&original)); err != nil {
		t.Fatal(err)
	}
	recovered, err := backend.TakeOriginal(ProtocolTCP, listener)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Destination != netip.MustParseAddrPort("192.0.2.20:443") {
		t.Fatalf("unexpected TCP original destination: got %s", recovered.Destination)
	}
	if _, err = backend.LookupOriginal(ProtocolTCP, listener); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("TCP redirect remained after take: %v", err)
	}
}

// TestMigratedCgroupUDPFlowCacheRevalidatesRedirectIntegration covers a cached
// proxy decision whose redirect entry is gone, as after an LRU eviction, or
// now records another flow, as when that flow claimed the freed token. The
// cache must not send the datagram to a token userspace cannot map back to
// this destination.
func TestMigratedCgroupUDPFlowCacheRevalidatesRedirectIntegration(t *testing.T) {
	const listenerPort = 41010
	backend := migratedStartCgroupUDPIntegrationBackend(t, 101, listenerPort)
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: listenerPort})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	cookie, err := migratedUDPSocketCookie(sender)
	if err != nil {
		t.Fatal(err)
	}
	destination := netip.MustParseAddrPort("198.51.100.7:9")
	flowKey := udpFlowKey{SocketCookie: cookie, Family: addressFamilyIPv4, Protocol: ProtocolUDP, Port: destination.Port()}
	destination4 := destination.Addr().As4()
	copy(flowKey.Addr[:4], destination4[:])
	flows := backend.runtime.maps["cgroup_udp_flow"]
	redirects := backend.runtime.maps["cgroup_udp_redirect"]
	migratedAssertMapSizes(t, flows, "cgroup_udp_flow",
		uint32(unsafe.Sizeof(udpFlowKey{})), uint32(unsafe.Sizeof(migratedUDPFlowValue{})))
	migratedAssertMapSizes(t, redirects, "cgroup_udp_redirect",
		uint32(unsafe.Sizeof(listenerLookupKey{})), uint32(unsafe.Sizeof(originalDestinationValue{})))

	// send returns the token the flow cache holds after one datagram, and
	// requires the redirect entry for it to record this socket's destination.
	send := func(payload string) listenerLookupKey {
		t.Helper()
		if _, err := sender.WriteToUDPAddrPort([]byte(payload), destination); err != nil {
			t.Fatal(err)
		}
		migratedAssertUDPReceived(t, listener, payload)
		var flow migratedUDPFlowValue
		if err := flows.Lookup(&flowKey, &flow); err != nil {
			t.Fatalf("look up the UDP flow cache after %q: %v", payload, err)
		}
		if flow.Action != udpFlowActionProxy {
			t.Fatalf("UDP flow action after %q = %d, want proxy", payload, flow.Action)
		}
		var original originalDestinationValue
		if err := redirects.Lookup(&flow.Listener, &original); err != nil {
			t.Fatalf("after %q the UDP flow cache names token %v without a redirect entry: %v",
				payload, flow.Listener.TokenAddr[:4], err)
		}
		if original.SocketCookie != cookie || original.Port != destination.Port() ||
			[4]byte(original.Addr[:4]) != destination4 {
			t.Fatalf("after %q the UDP flow cache names a token recording %+v, want this socket's destination",
				payload, original)
		}
		return flow.Listener
	}

	token := send("first")
	if err = redirects.Delete(&token); err != nil {
		t.Fatal(err)
	}
	token = send("after eviction")

	claimed := originalDestinationValue{
		Family:       addressFamilyIPv4,
		Protocol:     ProtocolUDP,
		Port:         53,
		SocketCookie: cookie + 1,
	}
	copy(claimed.Addr[:4], netip.MustParseAddr("192.0.2.53").AsSlice())
	if err = redirects.Update(&token, &claimed, CiliumEBPF.UpdateExist); err != nil {
		t.Fatal(err)
	}
	if replacement := send("after reuse"); replacement == token {
		t.Fatal("the UDP flow cache kept a token another flow claimed")
	}
	var current originalDestinationValue
	if err = redirects.Lookup(&token, &current); err != nil || current != claimed {
		t.Fatalf("the other flow's redirect entry = %+v, %v; want it left alone", current, err)
	}
}

// migratedStartCgroupUDPIntegrationBackend attaches an IPv4 UDP backend that
// intercepts every destination to a dedicated cgroup and moves this process
// into it.
func migratedStartCgroupUDPIntegrationBackend(t *testing.T, index int, listenerPort uint16) *CgroupBackend {
	t.Helper()
	migratedRequireEBPFIntegration(t, "attach cgroup UDP interception")
	cgroupRoot, err := DetectCgroup2Root()
	if err != nil {
		t.Skipf("cgroup v2 is unavailable: %v", err)
	}
	path, dedicated := migratedCreateIntegrationCgroup(t, cgroupRoot, index)
	if !dedicated {
		t.Skip("cannot create a dedicated cgroup")
	}
	backend, err := migratedPrepareCgroupIntegrationBackend(path, false, true, false)
	if err != nil {
		if migratedCgroupIntegrationUnavailable(err) {
			t.Skipf("cgroup eBPF is unavailable: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	if err = backend.LoadPrograms(listenerPort); err != nil {
		if migratedCgroupIntegrationUnavailable(err) {
			t.Skipf("cgroup program loading is unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if err = backend.Attach(); err != nil {
		if migratedCgroupIntegrationUnavailable(err) {
			t.Skipf("cgroup program attach is unavailable: %v", err)
		}
		t.Fatal(err)
	}
	migratedMoveCurrentProcessToCgroup(t, path)
	return backend
}

func migratedMoveCurrentProcessToCgroup(t *testing.T, path string) {
	t.Helper()
	previous, err := DetectProcessCgroup2Path()
	if err != nil {
		t.Fatal(err)
	}
	pid := []byte(strconv.Itoa(os.Getpid()))
	if err := os.WriteFile(filepath.Join(path, "cgroup.procs"), pid, 0o644); err != nil {
		t.Skipf("cannot move integration process into cgroup: %v", err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(filepath.Join(previous, "cgroup.procs"), pid, 0o644); err != nil {
			t.Errorf("restore test process cgroup: %v", err)
		}
	})
}

func migratedUDPSocketCookie(conn *net.UDPConn) (uint64, error) {
	var cookie uint64
	var controlErr error
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	err = rawConn.Control(func(fd uintptr) {
		cookie, controlErr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
	})
	if err != nil {
		return 0, err
	}
	return cookie, controlErr
}

func migratedAssertUDPReceived(t *testing.T, conn *net.UDPConn, want string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buffer := make([]byte, 64)
	n, _, err := conn.ReadFromUDP(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if string(buffer[:n]) != want {
		t.Fatalf("received %q, want %q", buffer[:n], want)
	}
}
