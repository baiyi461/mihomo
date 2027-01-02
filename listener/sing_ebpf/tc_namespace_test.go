//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"testing"

	"github.com/vishvananda/netns"
)

func TestTCNamespaceCloseDoesNotRetryAStaleDescriptor(t *testing.T) {
	namespace := &TCNamespace{handle: netns.NsHandle(-1), open: true}
	if err := namespace.Close(); err == nil {
		t.Fatal("closing an invalid namespace descriptor unexpectedly succeeded")
	}
	if namespace.Path() != "" {
		t.Fatal("closed namespace still exposes a descriptor path")
	}
	if err := namespace.Close(); err != nil {
		t.Fatalf("second Close retried the stale descriptor: %v", err)
	}
}
