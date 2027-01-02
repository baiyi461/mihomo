//go:build with_ebpf && (linux || android)

package runtime

import (
	public "github.com/metacubex/mihomo-ebpf"
	core "github.com/metacubex/mihomo-ebpf/internal/core"
)

func rawTCBackend(backend *public.TCBackend) *core.TCBackend {
	return core.UnwrapTCBackend(backend)
}

func rawSharedPacketRewriteBackend(backend *public.SharedPacketRewriteBackend) *core.SharedPacketRewriteBackend {
	return core.UnwrapSharedPacketRewriteBackend(backend)
}

// coreAttachTCXOrdered is a variable so tests can observe the priority each
// TCX attach requests without a TCX kernel.
var coreAttachTCXOrdered = core.AttachTCXOrdered
