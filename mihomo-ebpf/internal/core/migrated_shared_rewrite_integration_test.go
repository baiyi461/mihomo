//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	CiliumEBPF "github.com/cilium/ebpf"
)

const (
	migratedSharedRewriteTestEthernetHeaderLength = 14
	migratedSharedRewriteTestIPv4HeaderLength     = 20
	migratedSharedRewriteTestIPv6HeaderLength     = 40
	migratedSharedRewriteTestTCPHeaderLength      = 20
	migratedSharedRewriteTestUDPHeaderLength      = 8
	migratedSharedRewriteTestTCActOK              = uint32(0)
)

func TestMigratedSharedRewriteProgramRoundTripIntegration(t *testing.T) {
	migratedRequireEBPFIntegration(t, "run shared packet-rewrite eBPF programs in the kernel")
	policy, err := migratedInterceptPolicy()
	if err != nil {
		migratedSharedRewriteVerifierFatal(t, err)
	}
	redirectIPv4 := netip.MustParsePrefix("127.128.0.0/9")
	redirectIPv6 := netip.MustParsePrefix("fd53:696e:672d:626f::/64")
	backend, err := PrepareSharedPacketRewrite(SharedPacketRewriteConfig{
		ListenerPort: 65531,
		EnableTCP:    true,
		EnableUDP:    true,
		RedirectIPv4: redirectIPv4,
		RedirectIPv6: redirectIPv6,
		Policy:       policy,
		MapCapacity:  SharedPacketRewriteMapCapacity{Proxy: 64, Bypass: 64},
		UDPTimeout:   time.Minute,
	})
	if err != nil {
		migratedSharedRewriteVerifierFatal(t, err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	if err = backend.Enable(); err != nil {
		migratedSharedRewriteVerifierFatal(t, err)
	}

	tests := []struct {
		name            string
		protocol        uint8
		client          netip.AddrPort
		original        netip.AddrPort
		payload         []byte
		zeroUDPChecksum bool
	}{
		{
			name:            "udp4_zero_checksum",
			protocol:        ProtocolUDP,
			client:          netip.MustParseAddrPort("192.0.2.10:53000"),
			original:        netip.MustParseAddrPort("1.1.1.1:8443"),
			payload:         []byte("udp4-zero"),
			zeroUDPChecksum: true,
		},
		{
			name:     "udp4_checksum",
			protocol: ProtocolUDP,
			client:   netip.MustParseAddrPort("192.0.2.11:53001"),
			original: netip.MustParseAddrPort("8.8.8.8:8443"),
			payload:  []byte("udp4-checksum"),
		},
		{
			name:     "tcp4_checksum",
			protocol: ProtocolTCP,
			client:   netip.MustParseAddrPort("192.0.2.12:53002"),
			original: netip.MustParseAddrPort("9.9.9.9:443"),
			payload:  []byte("tcp4-checksum"),
		},
		{
			name:     "udp6_checksum",
			protocol: ProtocolUDP,
			client:   netip.MustParseAddrPort("[2001:db8::10]:53003"),
			original: netip.MustParseAddrPort("[2001:4860:4860::8888]:8443"),
			payload:  []byte("udp6-checksum"),
		},
		{
			name:     "tcp6_checksum",
			protocol: ProtocolTCP,
			client:   netip.MustParseAddrPort("[2001:db8::11]:53004"),
			original: netip.MustParseAddrPort("[2606:4700:4700::1111]:443"),
			payload:  []byte("tcp6-checksum"),
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			ingressPacket := migratedSharedRewriteTestPacket(
				testCase.protocol,
				testCase.client,
				testCase.original,
				testCase.payload,
				testCase.zeroUDPChecksum,
			)
			action, rewrittenIngress := migratedRunTCProgram(t, backend.IngressProgram(), ingressPacket)
			if action != migratedSharedRewriteTestTCActOK {
				t.Fatalf("ingress returned action %d, want TC_ACT_OK", action)
			}

			token := migratedSharedRewriteTestDestination(rewrittenIngress, testCase.client.Addr().Is6())
			redirectPrefix := redirectIPv4
			if token.Is6() {
				redirectPrefix = redirectIPv6
			}
			if !redirectPrefix.Contains(token) {
				t.Errorf("ingress token %s is outside redirect prefix %s", token, redirectPrefix)
			}
			tokenDestination := netip.AddrPortFrom(token, backend.control.ListenerPort)
			wantIngress := migratedSharedRewriteTestPacket(
				testCase.protocol,
				testCase.client,
				tokenDestination,
				testCase.payload,
				testCase.zeroUDPChecksum,
			)
			migratedSharedRewriteTestAssertPacket(t, "ingress", rewrittenIngress, wantIngress, testCase.protocol, testCase.zeroUDPChecksum)

			egressPacket := migratedSharedRewriteTestPacket(
				testCase.protocol,
				tokenDestination,
				testCase.client,
				testCase.payload,
				testCase.zeroUDPChecksum,
			)
			action, rewrittenEgress := migratedRunTCProgram(t, backend.EgressProgram(), egressPacket)
			if action != migratedSharedRewriteTestTCActOK {
				t.Fatalf("egress returned action %d, want TC_ACT_OK", action)
			}
			wantEgress := migratedSharedRewriteTestPacket(
				testCase.protocol,
				testCase.original,
				testCase.client,
				testCase.payload,
				testCase.zeroUDPChecksum,
			)
			migratedSharedRewriteTestAssertPacket(t, "egress", rewrittenEgress, wantEgress, testCase.protocol, testCase.zeroUDPChecksum)
		})
	}
}

// A client may open a new connection from the tuple of one that just closed.
// The flow it reuses is waiting for its delayed release, which must then leave
// it alone, but still delete a flow that only saw the old connection's tail.
func TestMigratedSharedRewriteReleaseKeepsFlowReusedBySYNIntegration(t *testing.T) {
	migratedRequireEBPFIntegration(t, "reuse a released shared packet-rewrite flow")
	policy, err := migratedInterceptPolicy()
	if err != nil {
		t.Fatal(err)
	}
	backend, err := PrepareSharedPacketRewrite(SharedPacketRewriteConfig{
		ListenerPort: 65531,
		EnableTCP:    true,
		RedirectIPv4: netip.MustParsePrefix("127.128.0.0/9"),
		RedirectIPv6: netip.MustParsePrefix("fd53:696e:672d:626f::/64"),
		Policy:       policy,
		MapCapacity:  SharedPacketRewriteMapCapacity{Proxy: 64, Bypass: 64},
		UDPTimeout:   time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	if err = backend.Enable(); err != nil {
		t.Fatal(err)
	}
	for index, client := range []string{"192.0.2.20:53100", "[2001:db8::20]:53100"} {
		clientAddress, original := netip.MustParseAddrPort(client), netip.MustParseAddrPort("9.9.9.9:443")
		if index == 1 {
			original = netip.MustParseAddrPort("[2606:4700:4700::1111]:443")
		}
		send := func(syn bool) netip.AddrPort {
			t.Helper()
			packet := migratedSharedRewriteTestPacket(ProtocolTCP, clientAddress, original, nil, false)
			if syn {
				packet[len(packet)-migratedSharedRewriteTestTCPHeaderLength+13] = 0x02
			}
			action, rewritten := migratedRunTCProgram(t, backend.IngressProgram(), packet)
			if action != migratedSharedRewriteTestTCActOK {
				t.Fatalf("ingress returned action %d", action)
			}
			return netip.AddrPortFrom(migratedSharedRewriteTestDestination(rewritten, clientAddress.Addr().Is6()), backend.control.ListenerPort)
		}
		for _, reused := range []bool{true, false} {
			token := send(true)
			_, flow, err := backend.LookupFlow(ProtocolTCP, clientAddress, token)
			if err != nil {
				t.Fatal(err)
			}
			if err = backend.ReleaseFlow(flow); err != nil {
				t.Fatal(err)
			}
			if again := send(reused); again != token {
				t.Fatalf("tuple moved from %s to %s within the grace", token, again)
			}
			removed, err := backend.FlushReleasedFlows(time.Now().Add(2*sharedNetworkFlowReleaseGrace), 16)
			if err != nil {
				t.Fatal(err)
			}
			if kept := removed == 0; kept != reused {
				t.Fatalf("%s: flow kept=%v after its release, want %v", client, kept, reused)
			}
			if _, _, err = backend.LookupFlow(ProtocolTCP, clientAddress, token); (err == nil) != reused {
				t.Fatalf("%s: lookup after the release: %v", client, err)
			}
			if reused {
				// Leave the next round a flow of its own.
				if err = backend.ReleaseFlow(flow); err != nil {
					t.Fatal(err)
				}
				if _, err = backend.FlushReleasedFlows(time.Now().Add(2*sharedNetworkFlowReleaseGrace), 16); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

func migratedSharedRewriteVerifierFatal(t *testing.T, err error) {
	t.Helper()
	var verifier *CiliumEBPF.VerifierError
	if errors.As(err, &verifier) {
		t.Fatalf("%+v", verifier)
	}
	t.Fatal(err)
}

func migratedSharedRewriteTestPacket(
	protocol uint8,
	source netip.AddrPort,
	destination netip.AddrPort,
	payload []byte,
	zeroUDPChecksum bool,
) []byte {
	transportHeaderLength := migratedSharedRewriteTestTCPHeaderLength
	if protocol == ProtocolUDP {
		transportHeaderLength = migratedSharedRewriteTestUDPHeaderLength
	}
	transportLength := transportHeaderLength + len(payload)
	ipHeaderLength := migratedSharedRewriteTestIPv4HeaderLength
	if source.Addr().Is6() {
		ipHeaderLength = migratedSharedRewriteTestIPv6HeaderLength
	}
	packet := make([]byte, migratedSharedRewriteTestEthernetHeaderLength+ipHeaderLength+transportLength)
	copy(packet[0:6], []byte{0x02, 0, 0, 0, 0, 2})
	copy(packet[6:12], []byte{0x02, 0, 0, 0, 0, 1})

	ip := packet[migratedSharedRewriteTestEthernetHeaderLength:]
	if source.Addr().Is4() {
		binary.BigEndian.PutUint16(packet[12:14], 0x0800)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(ipHeaderLength+transportLength))
		binary.BigEndian.PutUint16(ip[4:6], 0x4242)
		binary.BigEndian.PutUint16(ip[6:8], 0x4000)
		ip[8] = 64
		ip[9] = protocol
		sourceAddress := source.Addr().As4()
		destinationAddress := destination.Addr().As4()
		copy(ip[12:16], sourceAddress[:])
		copy(ip[16:20], destinationAddress[:])
		binary.BigEndian.PutUint16(ip[10:12], migratedSharedRewriteTestChecksum(ip[:ipHeaderLength]))
	} else {
		binary.BigEndian.PutUint16(packet[12:14], 0x86dd)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:6], uint16(transportLength))
		ip[6] = protocol
		ip[7] = 64
		sourceAddress := source.Addr().As16()
		destinationAddress := destination.Addr().As16()
		copy(ip[8:24], sourceAddress[:])
		copy(ip[24:40], destinationAddress[:])
	}

	transport := ip[ipHeaderLength:]
	binary.BigEndian.PutUint16(transport[0:2], source.Port())
	binary.BigEndian.PutUint16(transport[2:4], destination.Port())
	checksumOffset := 16
	if protocol == ProtocolTCP {
		binary.BigEndian.PutUint32(transport[4:8], 0x12345678)
		binary.BigEndian.PutUint32(transport[8:12], 0x87654321)
		transport[12] = 5 << 4
		transport[13] = 0x18
		binary.BigEndian.PutUint16(transport[14:16], 65535)
	} else {
		binary.BigEndian.PutUint16(transport[4:6], uint16(transportLength))
		checksumOffset = 6
	}
	copy(transport[transportHeaderLength:], payload)
	if protocol != ProtocolUDP || !zeroUDPChecksum {
		checksum := migratedSharedRewriteTestTransportChecksum(source.Addr(), destination.Addr(), protocol, transport)
		if protocol == ProtocolUDP && checksum == 0 {
			checksum = 0xffff
		}
		binary.BigEndian.PutUint16(transport[checksumOffset:checksumOffset+2], checksum)
	}
	return packet
}

func migratedSharedRewriteTestDestination(packet []byte, ipv6 bool) netip.Addr {
	ip := packet[migratedSharedRewriteTestEthernetHeaderLength:]
	if ipv6 {
		return netip.AddrFrom16([16]byte(ip[24:40]))
	}
	return netip.AddrFrom4([4]byte(ip[16:20]))
}

func migratedSharedRewriteTestAssertPacket(
	t *testing.T,
	direction string,
	got []byte,
	want []byte,
	protocol uint8,
	zeroUDPChecksum bool,
) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("%s rewrite mismatch:\n got %x\nwant %x", direction, got, want)
	}
	migratedSharedRewriteTestAssertChecksums(t, direction, got, protocol, zeroUDPChecksum)
}

func migratedSharedRewriteTestAssertChecksums(
	t *testing.T,
	direction string,
	packet []byte,
	protocol uint8,
	zeroUDPChecksum bool,
) {
	t.Helper()
	ip := packet[migratedSharedRewriteTestEthernetHeaderLength:]
	ipHeaderLength := migratedSharedRewriteTestIPv4HeaderLength
	var source, destination netip.Addr
	if ip[0]>>4 == 4 {
		if migratedSharedRewriteTestChecksum(ip[:ipHeaderLength]) != 0 {
			t.Errorf("%s rewrite produced an invalid IPv4 header checksum", direction)
		}
		source = netip.AddrFrom4([4]byte(ip[12:16]))
		destination = netip.AddrFrom4([4]byte(ip[16:20]))
	} else {
		ipHeaderLength = migratedSharedRewriteTestIPv6HeaderLength
		source = netip.AddrFrom16([16]byte(ip[8:24]))
		destination = netip.AddrFrom16([16]byte(ip[24:40]))
	}
	transport := ip[ipHeaderLength:]
	checksumOffset := 16
	if protocol == ProtocolUDP {
		checksumOffset = 6
	}
	checksum := binary.BigEndian.Uint16(transport[checksumOffset : checksumOffset+2])
	if zeroUDPChecksum {
		if checksum != 0 {
			t.Errorf("%s rewrite changed disabled IPv4 UDP checksum to %#04x", direction, checksum)
		}
		return
	}
	if checksum == 0 {
		t.Errorf("%s rewrite produced a zero transport checksum", direction)
		return
	}
	if migratedSharedRewriteTestTransportChecksum(source, destination, protocol, transport) != 0 {
		t.Errorf("%s rewrite produced an invalid transport checksum", direction)
	}
}

func migratedSharedRewriteTestTransportChecksum(source, destination netip.Addr, protocol uint8, transport []byte) uint16 {
	pseudoHeaderLength := 12
	if source.Is6() {
		pseudoHeaderLength = 40
	}
	data := make([]byte, pseudoHeaderLength+len(transport))
	if source.Is4() {
		sourceAddress := source.As4()
		destinationAddress := destination.As4()
		copy(data[0:4], sourceAddress[:])
		copy(data[4:8], destinationAddress[:])
		data[9] = protocol
		binary.BigEndian.PutUint16(data[10:12], uint16(len(transport)))
	} else {
		sourceAddress := source.As16()
		destinationAddress := destination.As16()
		copy(data[0:16], sourceAddress[:])
		copy(data[16:32], destinationAddress[:])
		binary.BigEndian.PutUint32(data[32:36], uint32(len(transport)))
		data[39] = protocol
	}
	copy(data[pseudoHeaderLength:], transport)
	return migratedSharedRewriteTestChecksum(data)
}

func migratedSharedRewriteTestChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = uint32(uint16(sum)) + sum>>16
	}
	return ^uint16(sum)
}
