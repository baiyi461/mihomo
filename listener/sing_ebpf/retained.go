//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"fmt"
	"sync"

	E "github.com/metacubex/sing/common/exceptions"
)

var retainedInbounds = struct {
	sync.Mutex
	inbounds map[*Inbound]struct{}
}{inbounds: make(map[*Inbound]struct{})}

func retainInbound(inbound *Inbound) {
	retainedInbounds.Lock()
	retainedInbounds.inbounds[inbound] = struct{}{}
	retainedInbounds.Unlock()
}

func releaseInbound(inbound *Inbound) {
	retainedInbounds.Lock()
	delete(retainedInbounds.inbounds, inbound)
	retainedInbounds.Unlock()
}

func retryRetainedInbounds() error {
	retainedInbounds.Lock()
	pending := make([]*Inbound, 0, len(retainedInbounds.inbounds))
	for inbound := range retainedInbounds.inbounds {
		pending = append(pending, inbound)
	}
	retainedInbounds.Unlock()

	for _, inbound := range pending {
		_ = inbound.Close()
	}

	retainedInbounds.Lock()
	remaining := len(retainedInbounds.inbounds)
	retainedInbounds.Unlock()
	if remaining != 0 {
		return E.New(fmt.Sprintf("%d previous eBPF inbound cleanup(s) still retain kernel resources", remaining))
	}
	return nil
}

func (i *Inbound) hasDataPlaneOwners() bool {
	i.tcDataPlaneAccess.RLock()
	tcPending := i.tcDataPlane != nil
	i.tcDataPlaneAccess.RUnlock()
	return tcPending || i.cgroupBackendInstance() != nil || i.sharedRewrite != nil || i.tcNamespace != nil
}

func (i *Inbound) hasOwnedInterfaceMonitors() bool {
	state := &i.interfaceMonitor
	state.access.Lock()
	defer state.access.Unlock()
	return (state.networkOwned && state.network != nil) ||
		(state.defaultInterfaceOwned && state.defaultInterface != nil)
}

func (i *Inbound) retainsResources() bool {
	if i.hasDataPlaneOwners() || i.processTracker != nil || i.tcSelfBypass != nil || i.cgroupSelfBypass != nil || i.hasOwnedInterfaceMonitors() {
		return true
	}
	if i.localRoutes != nil && !i.localRoutes.IsClosed() {
		return true
	}
	return i.listeners.hasResources() || i.tcListeners.hasResources()
}
