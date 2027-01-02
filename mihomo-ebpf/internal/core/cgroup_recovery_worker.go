//go:build with_ebpf && (linux || android)

package core

import (
	"container/heap"
	"context"
	"errors"
	"os"
	"time"
)

// RunUDPRecoveryCleanup consumes release events without closing the ring reader
// on cancellation. Each expiry uses the current timeout, including after reload.
// The caller must also schedule bounded sweeps for missed events.
func (b *CgroupBackend) RunUDPRecoveryCleanup(ctx context.Context) error {
	queue := make(cgroupReleaseQueue, 0, 64)
	for ctx.Err() == nil {
		b.access.RLock()
		idle := uint64(time.Duration(b.udpTimeoutSeconds) * time.Second)
		b.access.RUnlock()
		now := monotonicNowNS()
		for len(queue) > 0 && queue[0].ReleasedAtNS <= now && now-queue[0].ReleasedAtNS >= idle {
			event := heap.Pop(&queue).(UDPReleaseEvent)
			if _, err := b.DeleteUDPRecovery(event.Listener, event.SocketCookie, event.NetworkGeneration, event.ReleasedAtNS); err != nil {
				return err
			}
		}
		event, err := b.readUDPRelease(time.Now().Add(time.Second))
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			continue
		case errors.Is(err, os.ErrClosed):
			return nil
		case err != nil:
			return err
		}
		if len(queue) < UDPRecoveryMapCapacity {
			heap.Push(&queue, event)
		} else {
			b.udpReleaseQueueDrops.Add(1)
		}
	}
	return nil
}

type cgroupReleaseQueue []UDPReleaseEvent

func (q cgroupReleaseQueue) Len() int           { return len(q) }
func (q cgroupReleaseQueue) Less(i, j int) bool { return q[i].ReleasedAtNS < q[j].ReleasedAtNS }
func (q cgroupReleaseQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *cgroupReleaseQueue) Push(event any)    { *q = append(*q, event.(UDPReleaseEvent)) }
func (q *cgroupReleaseQueue) Pop() any {
	last := len(*q) - 1
	event := (*q)[last]
	*q = (*q)[:last]
	return event
}
