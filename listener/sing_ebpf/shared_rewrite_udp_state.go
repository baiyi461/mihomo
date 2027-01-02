//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net"
	"net/netip"
	"sync"

	MEBPF "github.com/metacubex/mihomo-ebpf"
)

type sharedUDPClientTable struct {
	clientShards [sharedUDPClientShardCount]udpClientShard[sharedUDPClientState]
}

const sharedUDPClientShardCount = 16

type sharedUDPClientState struct {
	sweep           udpSweepEntry
	activity        udpActivity
	access          sync.RWMutex
	sourceMAC       net.HardwareAddr
	bindings        map[netip.AddrPort]sharedUDPRedirectBinding
	originals       map[netip.Addr]netip.AddrPort
	replyAliasCount uint16
	// lAddr is the address the tunnel keys its NAT table on, built once per
	// client instead of formatted for every packet.
	lAddr net.Addr
}

type sharedUDPRedirectBinding struct {
	address    netip.Addr
	packetInfo []byte
	sharedFlow *MEBPF.SharedPacketRewriteFlowHandle
	replyAlias bool
}

const sharedUDPReplyAliasLimit = 64

func (t *sharedUDPClientTable) load(client netip.AddrPort) (*sharedUDPClientState, bool) {
	shard := t.clientShard(client)
	shard.access.RLock()
	clientState, loaded := shard.clients[client]
	shard.access.RUnlock()
	return clientState, loaded
}

func (t *sharedUDPClientTable) loadOrCreate(client netip.AddrPort) *sharedUDPClientState {
	if clientState, loaded := t.load(client); loaded {
		return clientState
	}
	shard := t.clientShard(client)
	shard.access.Lock()
	defer shard.access.Unlock()
	return sharedLoadOrCreateLocked(shard, client)
}

// sharedLoadOrCreateLocked is a function rather than a method because the shard
// type is generic and Go has no method specialisation. Callers hold s.access.
func sharedLoadOrCreateLocked(s *udpClientShard[sharedUDPClientState], client netip.AddrPort) *sharedUDPClientState {
	if clientState, loaded := s.clients[client]; loaded {
		return clientState
	}
	if s.clients == nil {
		s.clients = make(map[netip.AddrPort]*sharedUDPClientState)
	}
	clientState := &sharedUDPClientState{
		bindings:  make(map[netip.AddrPort]sharedUDPRedirectBinding),
		originals: make(map[netip.Addr]netip.AddrPort),
		lAddr:     newUDPClientAddr(client),
	}
	clientState.activity.touch()
	s.clients[client] = clientState
	s.sweep.add(&clientState.sweep, client)
	return clientState
}

// localAddr is fixed at construction from the client key, so reading it on the
// packet path needs no lock. See newUDPClientAddr.
func (s *sharedUDPClientState) localAddr() net.Addr { return s.lAddr }

func (t *sharedUDPClientTable) clientShard(client netip.AddrPort) *udpClientShard[sharedUDPClientState] {
	return &t.clientShards[shardIndexForAddrPort(client, sharedUDPClientShardCount)]
}

// cachedPacketState returns the destination and its owning client in one shard lookup.
func (t *sharedUDPClientTable) cachedPacketState(client netip.AddrPort, token netip.Addr) (netip.AddrPort, *sharedUDPClientState) {
	state, ok := t.load(client)
	if !ok {
		return netip.AddrPort{}, nil
	}
	state.access.RLock()
	destination := state.originals[token]
	state.access.RUnlock()
	return destination, state
}

func (t *sharedUDPClientTable) setSharedBinding(client netip.AddrPort, original MEBPF.OriginalDestination, token netip.Addr, flow *MEBPF.SharedPacketRewriteFlowHandle) (*sharedUDPClientState, *MEBPF.SharedPacketRewriteFlowHandle) {
	state := t.loadOrCreate(client)
	return state, state.installBinding(original, token, flow, false)
}

func (t *sharedUDPClientTable) setSharedReplyBinding(client netip.AddrPort, state *sharedUDPClientState, original MEBPF.OriginalDestination, token netip.Addr, flow *MEBPF.SharedPacketRewriteFlowHandle) *MEBPF.SharedPacketRewriteFlowHandle {
	shard := t.clientShard(client)
	shard.access.RLock()
	defer shard.access.RUnlock()
	if shard.clients[client] != state {
		return flow
	}
	return state.installBinding(original, token, flow, true)
}

// installBinding takes ownership of one acquired handle or returns it for
// release. A replacement returns the displaced handle. The backend already
// counts references by generation, so no token-address refcount is needed here.
func (s *sharedUDPClientState) installBinding(original MEBPF.OriginalDestination, token netip.Addr, flow *MEBPF.SharedPacketRewriteFlowHandle, alias bool) *MEBPF.SharedPacketRewriteFlowHandle {
	s.access.Lock()
	defer s.access.Unlock()
	destination := original.Destination
	current, exists := s.bindings[destination]
	if (exists && (alias || (current.address == token && !current.replyAlias))) || (alias && s.replyAliasCount >= sharedUDPReplyAliasLimit) {
		return flow
	}
	if exists {
		delete(s.originals, current.address)
		if current.replyAlias {
			s.replyAliasCount--
		}
	}
	if alias {
		s.replyAliasCount++
	}
	s.originals[token] = destination
	if len(original.SourceMAC) != 0 {
		s.sourceMAC = append(s.sourceMAC[:0], original.SourceMAC...)
	}
	s.bindings[destination] = sharedUDPRedirectBinding{
		address: token, packetInfo: sourcePacketInfo(token), sharedFlow: flow, replyAlias: alias,
	}
	return current.sharedFlow
}

func (t *sharedUDPClientTable) deleteShared(client netip.AddrPort, state *sharedUDPClientState) []*MEBPF.SharedPacketRewriteFlowHandle {
	shard := t.clientShard(client)
	shard.access.Lock()
	defer shard.access.Unlock()
	if shard.clients[client] != state {
		return nil
	}
	delete(shard.clients, client)
	shard.sweep.remove(&state.sweep)

	state.access.Lock()
	defer state.access.Unlock()
	released := make([]*MEBPF.SharedPacketRewriteFlowHandle, 0, len(state.bindings))
	for _, binding := range state.bindings {
		released = append(released, binding.sharedFlow)
	}
	clear(state.bindings)
	clear(state.originals)
	state.replyAliasCount = 0
	return released
}

func (s *sharedUDPClientState) redirectBinding(destination netip.AddrPort) (sharedUDPRedirectBinding, bool) {
	s.access.RLock()
	binding, loaded := s.bindings[destination]
	s.access.RUnlock()
	return binding, loaded
}

func (s *sharedUDPClientState) replyTemplate(destination netip.AddrPort) (sharedUDPRedirectBinding, bool) {
	s.access.RLock()
	defer s.access.RUnlock()
	if s.replyAliasCount >= sharedUDPReplyAliasLimit {
		return sharedUDPRedirectBinding{}, false
	}
	for _, binding := range s.bindings {
		if binding.address.Is4() == destination.Addr().Is4() && binding.sharedFlow != nil {
			return binding, true
		}
	}
	return sharedUDPRedirectBinding{}, false
}

func (s *sharedUDPClientState) sourceMACAddress() net.HardwareAddr {
	s.access.RLock()
	defer s.access.RUnlock()
	return append(net.HardwareAddr(nil), s.sourceMAC...)
}
