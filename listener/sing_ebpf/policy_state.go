//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"slices"
	"sync"

	ECommon "github.com/metacubex/mihomo/common/ebpf"
)

type PolicyBackendDiagnostics struct {
	Version uint64 `json:"version"`
	Known   bool   `json:"known"`
}

type PolicyScopeDiagnostics struct {
	ExpectedVersion     uint64                              `json:"expected_version"`
	AppliedVersion      uint64                              `json:"applied_version"`
	Generation          uint64                              `json:"generation"`
	AppliedGeneration   uint64                              `json:"applied_generation"`
	RetryCount          uint64                              `json:"retry_count"`
	ExpectedPrefixCount int                                 `json:"expected_prefix_count"`
	AppliedPrefixCount  int                                 `json:"applied_prefix_count"`
	ExpectedPortRanges  int                                 `json:"expected_port_range_count"`
	AppliedPortRanges   int                                 `json:"applied_port_range_count"`
	Dirty               bool                                `json:"dirty"`
	NeedsRetry          bool                                `json:"needs_retry"`
	Inconsistent        bool                                `json:"inconsistent"`
	Backends            map[string]PolicyBackendDiagnostics `json:"backends,omitempty"`
}

type PolicyConvergenceDiagnostics struct {
	Local  PolicyScopeDiagnostics `json:"local"`
	Shared PolicyScopeDiagnostics `json:"shared"`
}

type policyScopeSnapshot struct {
	prefixes []netip.Prefix
	ports    []ECommon.PortRange
}

func (s policyScopeSnapshot) clone() policyScopeSnapshot {
	return policyScopeSnapshot{prefixes: slices.Clone(s.prefixes), ports: slices.Clone(s.ports)}
}

type policyScopeConvergence struct {
	expected          policyScopeSnapshot
	applied           policyScopeSnapshot
	expectedVersion   uint64
	appliedVersion    uint64
	generation        uint64
	appliedGeneration uint64
	retryCount        uint64
	dirty             bool
	needsRetry        bool
	inconsistent      bool
	backends          map[string]PolicyBackendDiagnostics
}

type policyConvergenceState struct {
	access sync.RWMutex
	local  policyScopeConvergence
	shared policyScopeConvergence
}

func (s *policyScopeConvergence) expect(next policyScopeSnapshot) {
	if s.expectedVersion == 0 || !slices.Equal(s.expected.prefixes, next.prefixes) || !slices.Equal(s.expected.ports, next.ports) {
		s.expected = next.clone()
		s.expectedVersion++
	}
	s.generation++
	s.dirty = true
	s.needsRetry = true
}

func (s *policyScopeConvergence) fail(rollbackFailed bool) {
	s.retryCount++
	s.needsRetry = true
	s.dirty = true
	if rollbackFailed {
		s.inconsistent = true
		for name, backend := range s.backends {
			backend.Known = false
			s.backends[name] = backend
		}
	}
}

func (s *policyScopeConvergence) commit(backendNames []string) {
	s.applied = s.expected
	s.appliedVersion = s.expectedVersion
	s.appliedGeneration = s.generation
	s.dirty = false
	s.needsRetry = false
	s.inconsistent = false
	s.backends = make(map[string]PolicyBackendDiagnostics, len(backendNames))
	for _, name := range backendNames {
		s.backends[name] = PolicyBackendDiagnostics{Version: s.appliedVersion, Known: true}
	}
}

func (s *policyScopeConvergence) snapshot() PolicyScopeDiagnostics {
	backends := make(map[string]PolicyBackendDiagnostics, len(s.backends))
	for name, backend := range s.backends {
		backends[name] = backend
	}
	return PolicyScopeDiagnostics{
		ExpectedVersion:     s.expectedVersion,
		AppliedVersion:      s.appliedVersion,
		Generation:          s.generation,
		AppliedGeneration:   s.appliedGeneration,
		RetryCount:          s.retryCount,
		ExpectedPrefixCount: len(s.expected.prefixes),
		AppliedPrefixCount:  len(s.applied.prefixes),
		ExpectedPortRanges:  len(s.expected.ports),
		AppliedPortRanges:   len(s.applied.ports),
		Dirty:               s.dirty,
		NeedsRetry:          s.needsRetry,
		Inconsistent:        s.inconsistent,
		Backends:            backends,
	}
}

func (s *policyConvergenceState) expect(local, shared policyScopeSnapshot) {
	s.access.Lock()
	defer s.access.Unlock()
	s.local.expect(local)
	s.shared.expect(shared)
}

func (s *policyConvergenceState) fail(rollbackFailed bool) {
	s.access.Lock()
	defer s.access.Unlock()
	s.local.fail(rollbackFailed)
	s.shared.fail(rollbackFailed)
}

func (s *policyConvergenceState) commit(localBackends, sharedBackends []string) {
	s.access.Lock()
	defer s.access.Unlock()
	s.local.commit(localBackends)
	s.shared.commit(sharedBackends)
}

func (s *policyConvergenceState) refreshBackends(localBackends, sharedBackends []string) {
	s.access.Lock()
	defer s.access.Unlock()
	s.local.setBackends(localBackends)
	s.shared.setBackends(sharedBackends)
}

func (s *policyScopeConvergence) setBackends(names []string) {
	backends := make(map[string]PolicyBackendDiagnostics, len(names))
	for _, name := range names {
		backends[name] = PolicyBackendDiagnostics{Version: s.appliedVersion, Known: !s.inconsistent && !s.needsRetry}
	}
	s.backends = backends
}

func (s *policyConvergenceState) snapshot() PolicyConvergenceDiagnostics {
	s.access.RLock()
	defer s.access.RUnlock()
	return PolicyConvergenceDiagnostics{Local: s.local.snapshot(), Shared: s.shared.snapshot()}
}
