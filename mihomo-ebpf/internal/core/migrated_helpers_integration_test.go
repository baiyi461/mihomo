//go:build with_ebpf && linux && ebpf_integration

package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const migratedIntegrationTestEnv = "SING_BOX_EBPF_INTEGRATION"

// migratedRequireEBPFIntegration preserves the legacy integration gate: opt in
// with the environment variable, then require root.
func migratedRequireEBPFIntegration(t testing.TB, action string) {
	t.Helper()
	if os.Getenv(migratedIntegrationTestEnv) != "1" {
		t.Skip("set " + migratedIntegrationTestEnv + "=1 to " + action)
	}
	if os.Geteuid() != 0 {
		t.Fatal("eBPF integration test requires root")
	}
}

func migratedCgroupIntegrationUnavailable(err error) bool {
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) ||
		errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOMEM) || errors.Is(err, linuxErrnoNotSupported)
}

func migratedRunTCProgram(t *testing.T, program *CiliumEBPF.Program, packet []byte) (uint32, []byte) {
	t.Helper()
	if program == nil {
		t.Fatal("requested TC program was not loaded by the test configuration")
	}
	output := make([]byte, len(packet)+256)
	options := &CiliumEBPF.RunOptions{Data: packet, DataOut: output, Repeat: 1}
	action, err := program.Run(options)
	if err != nil {
		t.Fatal(err)
	}
	if len(options.DataOut) < len(packet) {
		t.Fatalf("short program output: %d < %d", len(options.DataOut), len(packet))
	}
	return action, options.DataOut[:len(packet)]
}

func migratedCreateIntegrationCgroup(t *testing.T, root string, index int) (string, bool) {
	t.Helper()
	path := filepath.Join(root, fmt.Sprintf("sing-box-ebpf-migrated-%d-%d", os.Getpid(), index))
	if err := os.Mkdir(path, 0o755); err != nil {
		return root, false
	}
	t.Cleanup(func() { _ = os.Remove(path) })
	return path, true
}

// migratedPrepareSelfBypass creates the shared socket-bypass map through the
// new SelfBypass owner instead of constructing a raw map.
func migratedPrepareSelfBypass(capacity uint32) (*SelfBypass, error) {
	bypass, err := NewSelfBypassWithCapacity(capacity)
	if err != nil {
		return nil, err
	}
	if err = bypass.Prepare(); err != nil {
		_ = bypass.Close()
		return nil, err
	}
	return bypass, nil
}

// migratedInterceptPolicy is the new action-policy equivalent of the legacy
// default intercept policy: every destination is proxied unless a rule says
// otherwise.
func migratedInterceptPolicy() (CompiledPolicy, error) {
	return CompileActionPolicy(ActionPolicy{
		Local:  ActionScope{Default: DecisionIntercept},
		Shared: ActionScope{Default: DecisionIntercept},
	})
}
