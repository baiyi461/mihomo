//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// TestICMPEchoReplyPassThroughIntegration executes the native classifier with
// BPF_PROG_TEST_RUN. Every case is deliberately outside the responder's safe
// subset and must return TC_ACT_UNSPEC without changing a byte.
func TestICMPEchoReplyPassThroughIntegration(t *testing.T) {
	migratedRequireEBPFIntegration(t, "verify native ICMP echo-reply pass-through")
	policy, err := CompileActionPolicy(ActionPolicy{Local: ActionScope{
		DestinationCIDR: []CIDRDecision{
			{Prefix: netip.MustParsePrefix("198.18.0.0/15"), Action: DecisionIntercept, EchoReply: true},
			{Prefix: netip.MustParsePrefix("fc00::/18"), Action: DecisionIntercept, EchoReply: true},
			{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Action: DecisionIntercept},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := prepareICMPEchoReply(true, true, false, policy, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	program := backend.LocalReplyProgram(TCLinkFramingEthernet)
	if program == nil {
		t.Fatal("ICMP echo reply local Ethernet program is unavailable")
	}

	validIPv4 := testEchoPacket4(netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.18.0.1"))
	validIPv6 := testEchoPacket6(netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("fc00::1"))
	ipv4Options := testEchoPacket4(netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.18.0.1"))
	ipv4Options = append(ipv4Options, 0, 0, 0, 0)
	copy(ipv4Options[14+24:], validIPv4[14+20:])
	ipv4Options[14] = 0x46
	binary.BigEndian.PutUint16(ipv4Options[16:18], uint16(len(ipv4Options)-14))
	ipv6Extension := testEchoPacket6(netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("fc00::1"))
	ipv6Extension = append(ipv6Extension, make([]byte, 8)...)
	copy(ipv6Extension[14+48:], validIPv6[14+40:])
	ipv6Extension[14+6] = 0 // Hop-by-Hop Options
	ipv6Extension[14+40] = unix.IPPROTO_ICMPV6
	binary.BigEndian.PutUint16(ipv6Extension[14+4:14+6], 16)

	testCases := []struct {
		name   string
		packet []byte
	}{
		{"unmarked force-intercept destination", testEchoPacket4(netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.1"))},
		{"non-Echo ICMP", mutateEchoPacket(validIPv4, func(packet []byte) { packet[14+20] = 3 })},
		{"Echo code is nonzero", mutateEchoPacket(validIPv4, func(packet []byte) { packet[14+21] = 1 })},
		{"IPv4 options", ipv4Options},
		{"IPv4 fragment", mutateEchoPacket(validIPv4, func(packet []byte) { binary.BigEndian.PutUint16(packet[14+6:14+8], 0x2000) })},
		{"IPv6 extension header", ipv6Extension},
		{"truncated IPv4 payload", validIPv4[:len(validIPv4)-1]},
		{"truncated IPv6 payload", validIPv6[:len(validIPv6)-1]},
		{"IPv4 declared length below Echo header", mutateEchoPacket(validIPv4, func(packet []byte) { binary.BigEndian.PutUint16(packet[14+2:14+4], 27) })},
		{"IPv6 declared length below Echo header", mutateEchoPacket(validIPv6, func(packet []byte) { binary.BigEndian.PutUint16(packet[14+4:14+6], 7) })},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			action, output := migratedRunTCProgram(t, program, testCase.packet)
			if action != ^uint32(0) {
				t.Fatalf("packet was claimed: action=%d", action)
			}
			if !bytes.Equal(output, testCase.packet) {
				t.Fatal("pass-through packet was modified")
			}
		})
	}

	if passed, err := backend.PassThroughCount(); err != nil || passed == 0 {
		t.Fatalf("responder did not record any pass-through packets: count=%d err=%v", passed, err)
	}

	controlMap := backend.runtime.maps["icmp_echo_reply_control"]
	zero := uint32(0)
	disabled := icmpEchoReplyControl{}
	if err = controlMap.Update(&zero, &disabled, 0); err != nil {
		t.Fatalf("disable ICMP echo reply: %v", err)
	}
	action, output := migratedRunTCProgram(t, program, validIPv4)
	if action != ^uint32(0) {
		t.Fatalf("feature-off packet was claimed: action=%d", action)
	}
	if !bytes.Equal(output, validIPv4) {
		t.Fatal("feature-off packet was modified")
	}
}

func testEchoPacket4(source, destination netip.Addr) []byte {
	const ethernetLength = 14
	const ipv4Length = 20
	const icmpLength = 8
	packet := make([]byte, ethernetLength+ipv4Length+icmpLength)
	copy(packet[0:6], []byte{0x02, 0, 0, 0, 0, 2})
	copy(packet[6:12], []byte{0x02, 0, 0, 0, 0, 1})
	binary.BigEndian.PutUint16(packet[12:14], unix.ETH_P_IP)
	ip := packet[ethernetLength:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], ipv4Length+icmpLength)
	ip[8] = 64
	ip[9] = unix.IPPROTO_ICMP
	source4 := source.As4()
	destination4 := destination.As4()
	copy(ip[12:16], source4[:])
	copy(ip[16:20], destination4[:])
	ip[ipv4Length] = 8
	return packet
}

func testEchoPacket6(source, destination netip.Addr) []byte {
	const ethernetLength = 14
	const ipv6Length = 40
	const icmpLength = 8
	packet := make([]byte, ethernetLength+ipv6Length+icmpLength)
	copy(packet[0:6], []byte{0x02, 0, 0, 0, 0, 2})
	copy(packet[6:12], []byte{0x02, 0, 0, 0, 0, 1})
	binary.BigEndian.PutUint16(packet[12:14], unix.ETH_P_IPV6)
	ip := packet[ethernetLength:]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], icmpLength)
	ip[6] = unix.IPPROTO_ICMPV6
	ip[7] = 64
	source6 := source.As16()
	destination6 := destination.As16()
	copy(ip[8:24], source6[:])
	copy(ip[24:40], destination6[:])
	ip[ipv6Length] = 128
	return packet
}

func mutateEchoPacket(packet []byte, mutate func([]byte)) []byte {
	clone := append([]byte(nil), packet...)
	mutate(clone)
	return clone
}
