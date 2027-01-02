//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"
	"maps"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReplacePortPolicyEntries(t *testing.T) {
	a := tcPortKey{Protocol: unix.IPPROTO_TCP, Port: 80}
	b := tcPortKey{Protocol: unix.IPPROTO_TCP, Port: 443}
	c := tcPortKey{Protocol: unix.IPPROTO_UDP, Port: 80}
	d := tcPortKey{Protocol: unix.IPPROTO_UDP, Port: 443}
	injected := errors.New("injected map update error")
	for _, tc := range []struct {
		name     string
		capacity int
		failAt   int
	}{
		{name: "full disjoint replacement", capacity: 2},
		{name: "first delete fails", capacity: 2, failAt: 1},
		{name: "later delete fails", capacity: 2, failAt: 2},
		{name: "first insert fails after freeing slots", capacity: 2, failAt: 3},
		{name: "second insert fails and rolls back", capacity: 2, failAt: 4},
		{name: "late delete fails and rolls back", capacity: 3, failAt: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := []tcPortPolicyEntry{{key: a, value: 1}, {key: b, value: 3}}
			next := []tcPortPolicyEntry{{key: c, value: 3}, {key: d, value: 1}}
			active := map[tcPortKey]uint8{a: 1, b: 3}
			operations := 0
			nextOp := func() error {
				operations++
				if operations == tc.failAt {
					return injected
				}
				return nil
			}
			changed, err := replacePortPolicyEntries(previous, next, tc.capacity,
				func(entry tcPortPolicyEntry) error {
					if err := nextOp(); err != nil {
						return err
					}
					if _, exists := active[entry.key]; !exists && len(active) == tc.capacity {
						return unix.ENOSPC
					}
					active[entry.key] = entry.value
					return nil
				},
				func(key tcPortKey) error {
					if err := nextOp(); err != nil {
						return err
					}
					if _, exists := active[key]; !exists {
						return unix.ENOENT
					}
					delete(active, key)
					return nil
				},
			)
			want := map[tcPortKey]uint8{c: 3, d: 1}
			if tc.failAt != 0 {
				want = map[tcPortKey]uint8{a: 1, b: 3}
				if changed || err != injected {
					t.Fatalf("changed = %t, err = %v; want false and original error", changed, err)
				}
			} else if !changed || err != nil {
				t.Fatalf("changed = %t, err = %v; want true and no error", changed, err)
			}
			if !maps.Equal(active, want) {
				t.Fatalf("active policy = %v, want %v", active, want)
			}
		})
	}
}

func TestReplacePortPolicyEntryRestoresChangedAction(t *testing.T) {
	oldKey := tcPortKey{Protocol: ProtocolTCP, Port: 443}
	removedKey := tcPortKey{Protocol: ProtocolTCP, Port: 80}
	newKey := tcPortKey{Protocol: ProtocolUDP, Port: 443}
	previous := []tcPortPolicyEntry{{key: oldKey, value: 1}, {key: removedKey, value: 3}}
	next := []tcPortPolicyEntry{{key: oldKey, value: 3}, {key: newKey, value: 1}}
	active := map[tcPortKey]uint8{oldKey: 1, removedKey: 3}
	operations := 0
	injected := errors.New("injected update error")
	changed, err := replacePortPolicyEntries(previous, next, 2,
		func(entry tcPortPolicyEntry) error {
			operations++
			if operations == 3 {
				return injected
			}
			if _, exists := active[entry.key]; !exists && len(active) == 2 {
				return unix.ENOSPC
			}
			active[entry.key] = entry.value
			return nil
		},
		func(key tcPortKey) error {
			operations++
			if operations == 3 {
				return injected
			}
			if _, exists := active[key]; !exists {
				return unix.ENOENT
			}
			delete(active, key)
			return nil
		},
	)
	if changed || err != injected {
		t.Fatalf("changed = %t, err = %v; want false and original error", changed, err)
	}
	want := map[tcPortKey]uint8{oldKey: 1, removedKey: 3}
	if !maps.Equal(active, want) {
		t.Fatalf("active policy = %v, want old action restored: %v", active, want)
	}
}
