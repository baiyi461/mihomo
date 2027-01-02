//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	MEBPF "github.com/metacubex/mihomo-ebpf"
	"github.com/metacubex/mihomo/adapter/inbound"
	ECommon "github.com/metacubex/mihomo/common/ebpf"
	"github.com/metacubex/mihomo/common/pool"
	C "github.com/metacubex/mihomo/constant"

	E "github.com/metacubex/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

func (s *sharedRewrite) NewConnection(conn net.Conn) {
	client, ok := addrPortOf(conn.RemoteAddr())
	if !ok {
		_ = conn.Close()
		return
	}
	tokenDestination, ok := addrPortOf(conn.LocalAddr())
	if !ok {
		_ = conn.Close()
		return
	}
	// Wait for the new backend to be published if this was accepted just
	// after reconciliation enabled its filters. Do not hold the lock while
	// handling the connection or passing it to the tunnel.
	s.lifecycleAccess.RLock()
	backend := s.sharedBackendInstance()
	if backend == nil {
		s.lifecycleAccess.RUnlock()
		_ = conn.Close()
		return
	}
	original, flow, err := backend.LookupFlow(ECommon.ProtocolTCP, client, tokenDestination)
	s.lifecycleAccess.RUnlock()
	if errors.Is(err, unix.ENOENT) {
		s.tcpWarnings.warn(s.inbound.logWarn, "missing shared-network TCP redirect state: client=", client)
		_ = conn.Close()
		return
	}
	if err != nil {
		s.tcpWarnings.warn(s.inbound.logWarn, "lookup shared-network TCP original destination: ", err)
		_ = conn.Close()
		return
	}
	if s.inbound.hijackSharedDNS(original.Destination) {
		s.inbound.startTCPDNSRelay(&sharedRewriteConn{Conn: conn, shared: s, backend: backend, flow: flow})
		return
	}
	wrapped := &sharedRewriteConn{Conn: conn, shared: s, backend: backend, flow: flow}
	metadata := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.EBPF,
		DstIP:   original.Destination.Addr().Unmap(),
		DstPort: original.Destination.Port(),
		SrcIP:   client.Addr().Unmap(),
		SrcPort: client.Port(),
	}
	inbound.ApplyAdditions(metadata, s.inbound.additions...)
	s.inbound.tunnel.HandleTCPConn(wrapped, metadata)
}

type sharedRewriteConn struct {
	net.Conn
	shared  *sharedRewrite
	backend *MEBPF.SharedPacketRewriteBackend
	flow    *MEBPF.SharedPacketRewriteFlowHandle
	once    sync.Once
}

func (c *sharedRewriteConn) Close() error {
	c.once.Do(func() {
		c.shared.releaseFlow(c.backend, c.flow)
	})
	return c.Conn.Close()
}

// The wrapper exists only to release the kernel flow on Close; it adds
// nothing to reads or writes. Saying so lets the relay unwrap it down to the
// accepted TCP socket, where sing can hand the copy to the kernel (splice)
// when the other side is a plain socket too, instead of pumping bytes through
// userspace buffers.
func (c *sharedRewriteConn) Upstream() any {
	return c.Conn
}

func (c *sharedRewriteConn) ReaderReplaceable() bool {
	return true
}

func (c *sharedRewriteConn) WriterReplaceable() bool {
	return true
}

func (s *sharedRewrite) NewPacket(data []byte, oob []byte, source netip.AddrPort) {
	s.lifecycleAccess.RLock()
	defer s.lifecycleAccess.RUnlock()
	backend := s.sharedBackendInstance()
	if backend == nil {
		_ = pool.Put(data)
		return
	}
	tokenAddress, _, err := packetDestinationsFromOOB(oob)
	if err != nil {
		s.udpWarnings.packetInfo.warn(s.inbound.logWarn, "read shared-network UDP token address: ", err)
		_ = pool.Put(data)
		return
	}
	client := source
	destination, clientState := s.sharedUDPClientTable.cachedPacketState(client, tokenAddress)
	if !destination.IsValid() {
		tokenDestination := netip.AddrPortFrom(tokenAddress, s.listeners.selectedPort())
		original, flow, err := backend.LookupFlow(ECommon.ProtocolUDP, client, tokenDestination)
		if err != nil {
			s.udpWarnings.originalDestination.warn(s.inbound.logWarn, "lookup shared-network UDP original destination: ", err)
			_ = pool.Put(data)
			return
		}
		var release *MEBPF.SharedPacketRewriteFlowHandle
		clientState, release = s.sharedUDPClientTable.setSharedBinding(client, original, tokenAddress, flow)
		s.releaseFlow(backend, release)
		destination = original.Destination
	}
	if s.inbound.hijackSharedDNS(destination) {
		// Resolving may take a network round trip; never do that on the read loop.
		s.startUDPDNSRelay(data, client, clientState, destination)
		return
	}
	s.forwardSharedUDP(data, client, destination, clientState)
}

// forwardSharedUDP builds the packet and metadata in one allocation using
// the client state the caller already resolved.
func (s *sharedRewrite) forwardSharedUDP(data []byte, client netip.AddrPort, destination netip.AddrPort, clientState *sharedUDPClientState) {
	packet := &sharedRewritePacket{
		shared:      s,
		client:      client,
		clientState: clientState,
		data:        data,
		lAddr:       clientState.localAddr(),
	}
	packet.metadata = C.Metadata{
		NetWork: C.UDP,
		Type:    C.EBPF,
		DstIP:   destination.Addr().Unmap(),
		DstPort: destination.Port(),
		SrcIP:   client.Addr().Unmap(),
		SrcPort: client.Port(),
	}
	inbound.ApplyAdditions(&packet.metadata, s.inbound.additions...)
	clientState.activity.retain()
	s.inbound.tunnel.HandleUDPPacket(packet, &packet.metadata)
}

// UDP bindings are purged under lifecycleAccess and never outlive this
// runtime's backend. Accepted TCP connections instead pin their issuing owner.
func (s *sharedRewrite) releaseFlows(releases []*MEBPF.SharedPacketRewriteFlowHandle) {
	backend := s.sharedBackendInstance()
	for _, release := range releases {
		s.releaseFlow(backend, release)
	}
}

func (s *sharedRewrite) releaseFlow(backend *MEBPF.SharedPacketRewriteBackend, flow *MEBPF.SharedPacketRewriteFlowHandle) {
	if flow == nil || backend == nil {
		return
	}
	if err := backend.ReleaseFlow(flow); err != nil {
		s.udpWarnings.cleanup.warn(s.inbound.logWarn, "release shared-network flow: ", err)
	}
}

type sharedRewritePacket struct {
	metadata    C.Metadata
	shared      *sharedRewrite
	client      netip.AddrPort
	clientState *sharedUDPClientState
	data        []byte
	lAddr       net.Addr
}

func (p *sharedRewritePacket) Data() []byte {
	return p.data
}

func (p *sharedRewritePacket) WriteBack(b []byte, addr net.Addr) (int, error) {
	destination, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, E.New("invalid UDP reply address")
	}
	p.shared.lifecycleAccess.RLock()
	defer p.shared.lifecycleAccess.RUnlock()
	if err := p.writeBackLocked(b, destination.AddrPort()); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *sharedRewritePacket) writeBackLocked(b []byte, destination netip.AddrPort) error {
	if p.clientState == nil {
		return E.New("missing shared-network UDP state for ", p.client)
	}
	p.clientState.activity.touch()
	binding, loaded := p.clientState.redirectBinding(destination)
	if !loaded {
		var err error
		binding, err = p.reserveReplyBinding(destination)
		if err != nil {
			return E.Cause(err, "recover missing shared-network UDP token for ", destination)
		}
	}
	return p.shared.listeners.writeUDP(b, binding.packetInfo, p.client, binding.address)
}

func (p *sharedRewritePacket) reserveReplyBinding(destination netip.AddrPort) (sharedUDPRedirectBinding, error) {
	template, loaded := p.clientState.replyTemplate(destination)
	if !loaded {
		return sharedUDPRedirectBinding{}, E.New("shared-network UDP reply alias limit reached or base flow unavailable")
	}
	backend := p.shared.sharedBackendInstance()
	if backend == nil {
		return sharedUDPRedirectBinding{}, E.New("shared-network eBPF backend is closed")
	}
	sourceMAC := p.clientState.sourceMACAddress()
	redirectAddress, flow, err := backend.ReserveUDPReplyFlow(template.sharedFlow, destination, sourceMAC)
	if err != nil {
		return sharedUDPRedirectBinding{}, err
	}
	release := p.shared.sharedUDPClientTable.setSharedReplyBinding(
		p.client,
		p.clientState,
		MEBPF.OriginalDestination{Destination: destination, SourceMAC: sourceMAC},
		redirectAddress,
		flow,
	)
	p.shared.releaseFlow(backend, release)
	if binding, loaded := p.clientState.redirectBinding(destination); loaded {
		return binding, nil
	}
	return sharedUDPRedirectBinding{}, E.New("shared-network UDP session closed or reply alias was rejected")
}

// Drop returns the payload to the pool once the tunnel is done with it; see
// udpPacket.Drop.
func (p *sharedRewritePacket) Drop() {
	if p.data != nil && p.clientState != nil {
		p.clientState.activity.release()
	}
	data := p.data
	if data == nil {
		return
	}
	p.data = nil
	_ = pool.Put(data)
}

func (p *sharedRewritePacket) LocalAddr() net.Addr {
	return p.lAddr
}

var _ C.UDPPacket = (*sharedRewritePacket)(nil)
