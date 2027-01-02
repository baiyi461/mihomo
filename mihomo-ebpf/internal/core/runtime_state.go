//go:build with_ebpf && (linux || android)

package core

import CiliumEBPF "github.com/cilium/ebpf"

// RuntimeProgram describes one active program owned by sing-ebpf.
type RuntimeProgram struct {
	ID       CiliumEBPF.ProgramID   `json:"id"`
	Name     string                 `json:"name"`
	Type     CiliumEBPF.ProgramType `json:"type"`
	MapCount int                    `json:"map_count"`
	MapIDs   []CiliumEBPF.MapID     `json:"map_ids"`
}

// RuntimeState is collected only for an explicit diagnostic request.
type RuntimeState struct {
	Programs      []RuntimeProgram   `json:"programs"`
	ProgramsError error              `json:"-"`
	MapOccupancy  MapOccupancyReport `json:"maps"`
}
