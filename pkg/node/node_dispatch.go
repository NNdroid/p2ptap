package node

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	"p2ptap/pkg/maddrutil"
	"p2ptap/pkg/obfuscate"
	"p2ptap/pkg/routing"
)

// dispatchWorkerCount is the size of the bounded dispatch worker pool that drains
// the normal egress queue. It is package-level so dispatchNonblocking can report
// the real worker count in its backpressure warnings (instead of a hard-coded 4).
// It scales with the host's logical CPU count so egress throughput tracks the
// available cores instead of being pinned at a fixed 16 on large hosts (or
// over-provisioned on tiny ones). Clamped to a sane [4, 64] range.
var dispatchWorkerCount = defaultDispatchWorkerCount()

func defaultDispatchWorkerCount() int {
	c := runtime.NumCPU()
	switch {
	case c < 4:
		return 4
	case c > 64:
		return 64
	default:
		return c
	}
}

// dispatchDropWarnThreshold throttles backpressure warnings: we only log once the
// drop counter crosses this many NEW drops since the last report, so a flooded
// link does not spam the log. A nonzero count is the operator-visible signal that
// the egress queue is saturated and ping/Iperf frames are being silently dropped.
const dispatchDropWarnThreshold = 10

// Absorb short scheduler/GC stalls before dropping a bounded queue's payload.
// 200ms covers typical GC stop-the-world pauses (up to 100ms for large heaps)
// plus the epoll wake latency on a loaded system. The previous 5ms lost frames
// during otherwise healthy bulk flows; 100ms still dropped under heavy GC.
// Sustained congestion still has a finite wait and cannot grow queue memory.
const dispatchBurstGrace = 200 * time.Millisecond

// Peer-egress stall circuit-breaker.
//
// A stream write to a wedged/slow peer blocks for the full 2.5s write deadline
// (see writeFragsToStreams). dispatchWorkerCount == NumCPU, so a handful of
// wedged peers can pin EVERY worker and stall egress for perfectly healthy
// peers — the failure looks like "the whole mesh went slow" when only one link
// is broken.
//
// Once a peer's write times out we short-circuit its remaining queued tasks for
// peerStallCooldown instead of blocking a worker on it. The peer is still
// reconnected by triggerThrottledReconnect, so this only decides WHERE the
// frames are dropped: in the queue (cheap, worker stays free) rather than after
// a 5s block (expensive, starves everyone else).
const peerStallCooldown = 3 * time.Second

// notePeerSendError sees through framing, retry and batch error wrappers.
// A send timeout means the peer's link is wedged: arm the stall breaker so
// subsequent sends for this peer skip the expensive write deadline.
func (n *Node) notePeerSendError(pid peer.ID, err error) {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		n.markPeerStalled(pid)
		return
	}
	// libp2p stream writes can return context.DeadlineExceeded directly
	// (not wrapped in net.Error). Without this check the dominant timeout
	// path never trips the breaker.
	if errors.Is(err, context.DeadlineExceeded) {
		n.markPeerStalled(pid)
	}
}

// markPeerStalled records that pid's egress just timed out. Logging is
// edge-triggered: a peer already inside its cooldown window is ignored
// silently so a persistently wedged link cannot spam the log once per frame.
//
// The cooldown MUST NOT be re-armed on repeat timeouts. dispatchWorkerCount is
// NumCPU, so several workers can pass the peerStalled check in the same instant,
// all time out, and all land here. Re-arming (the old behaviour) let each such
// wave push the deadline out again — under sustained traffic the breaker then
// never expired, dropped EVERY frame for the peer, and no send ever reached the
// stream-repair / reconnect path again. That is the "peer stays online but ping
// never comes back" blackhole. Keeping the FIRST timestamp gives a hard bound:
// the window always expires peerStallCooldown after the first timeout, so at
// least one probe write (and, if it fails, a fresh window) is guaranteed.
func (n *Node) markPeerStalled(pid peer.ID) {
	if v, ok := n.peerStall.Load(pid); ok {
		if t, _ := v.(time.Time); time.Since(t) < peerStallCooldown {
			return // inside the window: stay quiet, do NOT extend it
		}
	}
	n.peerStall.Store(pid, time.Now())
	log.Warn("peer %s egress stalled (write timeout): short-circuiting its queued sends for %v so dispatch workers stay free",
		n.peerIDString(pid), peerStallCooldown)
}

// peerStalled reports whether pid is inside its post-stall cooldown, i.e.
// whether a dispatch worker should skip sending to it right now.
func (n *Node) peerStalled(pid peer.ID) bool {
	v, ok := n.peerStall.Load(pid)
	if !ok {
		return false
	}
	t, _ := v.(time.Time)
	if time.Since(t) >= peerStallCooldown {
		n.peerStall.Delete(pid)
		return false
	}
	return true
}

func (n *Node) dispatchNonblocking(task dispatchTask) {
	// Urgent frames skip the normal backlog and go straight to the priority
	// SEND queue (symmetric to the receive-side urgentWriteCh). This puts
	// time-critical real TAP frames at the front of the send path instead of
	// waiting behind ordinary TAP egress.
	if task.urgent {
		n.dispatchUrgent(task)
		return
	}
	select {
	case n.dispatchCh <- task:
		// delivered immediately
	default:
		// Channel full — try with a short timeout to avoid dropping under brief bursts
		timer := time.NewTimer(dispatchBurstGrace)
		defer timer.Stop()
		if !n.enqueueDispatchWithin(task, timer.C) {
			// The task is dropped: return a pooled payload buffer now so it
			// does not leak. Caller-owned buffers (owned=false) are plain heap
			// allocations and need no action. A pooled relayData (kind=2) never
			// reaches a worker here, so release it too.
			if task.owned {
				releaseFrameBuf(task.data)
			}
			if task.relayRelease != nil {
				task.relayRelease()
			}
			dropped := atomic.AddUint64(&n.dispatchDropCount, 1)
			// Throttled warning: report only when enough NEW drops have
			// accumulated, and include the live queue fill ratio so an operator
			// can tell whether the egress path is genuinely saturated (a cause
			// of intermittent "ping stutter" under load).
			if dropped == 1 || dropped%dispatchDropWarnThreshold == 0 {
				fill := 0
				if cap(n.dispatchCh) > 0 {
					fill = (len(n.dispatchCh) * 100) / cap(n.dispatchCh)
				}
				log.Warn("Dispatch channel full after %s: dropped %d frames total (P2P send backpressure, %d active workers, queue %d%% full)",
					dispatchBurstGrace, dropped, dispatchWorkerCount, fill)
			}
		}
	}
}

// An elapsed timer and a free queue slot can be ready simultaneously after a
// scheduler pause. Give the slot a final non-blocking chance before dropping.
func (n *Node) enqueueDispatchWithin(task dispatchTask, expired <-chan time.Time) bool {
	select {
	case n.dispatchCh <- task:
		return true
	case <-expired:
		select {
		case n.dispatchCh <- task:
			return true
		default:
			return false
		}
	}
}

// dispatchWorker consumes tasks from the bounded dispatch channel and sends
// them to the appropriate P2P stream.  A fixed pool of these replaces the
// previous unbounded go-func-per-frame pattern that caused 75% ICMP loss
// under load.
// batchTasksKey groups dispatch tasks by (kind, target) for batched transmission.
type batchTasksKey struct {
	kind   uint8
	target peer.ID // empty for broadcast
}

// startDispatchWorker launches one dispatch worker and registers its WaitGroup
// credit up-front, in the calling (supervisor) goroutine. Centralising the
// wg.Add here guarantees two invariants:
//   - The replacement credit is always added by a goroutine that is itself still
//     counted in the WaitGroup, so wg.Wait() can never observe a transient zero
//     across a panic-respawn boundary (the dying worker's deferred wg.Done() runs
//     only AFTER the replacement's wg.Add, so the count is preserved).
//   - wg.Wait() is only ever called after ctx is cancelled, and dispatchWorker
//     only respawns while ctx.Err() == nil, so the respawn's wg.Add can never
//     race with wg.Wait() (the Add-after-zero rule).
func (n *Node) startDispatchWorker(id int) {
	n.wg.Add(1)
	go n.dispatchWorker(id)
}

func (n *Node) dispatchWorker(id int) {
	defer n.wg.Done()
	// A panic here (e.g. a malformed frame slipping past parsing) would kill the
	// whole daemon and permanently remove a worker from the pool. Recover,
	// log, and respawn so the pool does not silently shrink on each panic.
	defer func() {
		if r := recover(); r != nil {
			log.Error("dispatch worker %d panicked: %v\n%s", id, r, debug.Stack())
			// Respawn only while we are still supposed to run. The WaitGroup
			// accounting for the replacement is handled by startDispatchWorker
			// (see its doc comment for why this can never race w/ the shutdown
			// wg.Wait()).
			if n.ctx.Err() == nil {
				n.startDispatchWorker(id)
			}
		}
	}()
	// Batch-drain grouping is REUSED across wake-ups. A busy worker wakes up
	// thousands of times per second, and the old code allocated a fresh map
	// (plus one slice per key) on every single one — steady, pointless GC
	// pressure on the egress hot path. Keys are bounded by (peer count × kind),
	// so keeping them and truncating their slices costs nothing.
	batches := make(map[batchTasksKey][]dispatchTask, 4)
	// Reuse one worker-local view for the at-most-64 drained tasks.
	// This removes per-group [][]byte allocations from the hot path.
	var batchScratch [64][]byte
	for {
		select {
		case <-n.ctx.Done():
			return
		case task := <-n.dispatchCh:
			// Batch drain: collect up to 64 pending tasks grouped by target.
			for k, v := range batches {
				batches[k] = v[:0] // keep capacity, drop the previous contents
			}
			batches[batchTasksKey{kind: task.kind, target: task.target}] =
				append(batches[batchTasksKey{kind: task.kind, target: task.target}], task)

		drainLoop:
			for i := 0; i < 63; i++ {
				select {
				case t := <-n.dispatchCh:
					key := batchTasksKey{kind: t.kind, target: t.target}
					batches[key] = append(batches[key], t)
				default:
					break drainLoop
				}
			}

			for key, tasks := range batches {
				// Empty groups are leftovers from an earlier wake-up whose key
				// has no tasks this round — skip them (tasks[0] below assumes
				// a non-empty group).
				if len(tasks) == 0 {
					continue
				}
				switch key.kind {
				case 0: // unicast — executed synchronously by the worker goroutine
					batch := batchScratch[:len(tasks)]
					for i, t := range tasks {
						batch[i] = t.data
					}
					target := key.target
					dstMAC := tasks[0].dstMAC
					// Stall circuit-breaker: this peer's write already timed out
					// recently, so a send would only block this worker for the
					// full write deadline. Drop here instead — the buffers are
					// returned to the pool and the worker stays available for
					// healthy peers. Recovery is driven by the reconnect that
					// triggerThrottledReconnect already fires on send failure.
					if n.peerStalled(target) {
						for i, t := range tasks {
							if t.owned {
								releaseFrameBuf(batch[i])
							}
							batch[i] = nil
						}
						continue
					}
					if len(batch) == 1 {
						data := batch[0]
						origLen := tasks[0].origLen
						owned := tasks[0].owned
						uctx, ucancel := context.WithTimeout(n.ctx, 3*time.Second)
						if err := n.Dispatcher.SendToPeer(uctx, target, data); err != nil {
							ucancel()
							// A write deadline hit means the link is wedged:
							// arm the stall breaker so the NEXT queued frame for
							// this peer does not cost another worker the full
							// deadline. Other error kinds (no addresses, stream
							// reset) are fast failures and must not trip it.
							n.notePeerSendError(target, err)
							log.Debug("Tx unicast send error to peer %s: %v", target.String(), err)
							n.handleUnicastFailure(target, dstMAC, err)
						} else {
							n.Collector.RecordSent(origLen)
						}
						ucancel()
						if owned {
							releaseFrameBuf(data)
						}
						batch[0] = nil
					} else {
						uctx, ucancel := context.WithTimeout(n.ctx, 3*time.Second)
						if err := n.Dispatcher.SendBatchToPeer(uctx, target, batch); err != nil {
							n.notePeerSendError(target, err)
							log.Debug("Tx batched unicast send error to peer %s (n=%d): %v",
								target.String(), len(batch), err)
							n.handleUnicastFailure(target, dstMAC, err)
						} else {
							for _, t := range tasks {
								n.Collector.RecordSent(t.origLen)
							}
						}
						ucancel()
						for i, t := range tasks {
							if t.owned {
								releaseFrameBuf(batch[i])
							}
							batch[i] = nil
						}
					}
				case 1: // broadcast — executed directly by worker
					// Broadcast fans out one L2 frame to N peers; count TX once per task.
					if len(tasks) == 1 {
						data := tasks[0].data
						origLen := tasks[0].origLen
						owned := tasks[0].owned
						n.Dispatcher.BroadcastToAllPeers(n.ctx, data)
						n.Collector.RecordSent(origLen)
						if owned {
							releaseFrameBuf(data)
						}
					} else {
						batch := batchScratch[:len(tasks)]
						for i, t := range tasks {
							batch[i] = t.data
						}
						n.Dispatcher.BroadcastBatchToAllPeers(n.ctx, batch)
						for _, t := range tasks {
							n.Collector.RecordSent(t.origLen)
						}
						for i, t := range tasks {
							if t.owned {
								releaseFrameBuf(batch[i])
							}
							batch[i] = nil
						}
					}
				case 2: // relay — persistent pool per relayHop (eliminates per-frame stream open)
					for _, t := range tasks {
						n.submitRelayTask(t)
					}
				}
			}
		}
	}
}

// DispatchUrgentFrame sends a real Ethernet frame to a specific peer on the
// PRIORITY SEND path (front of the send queue), symmetric to the receive-side
// tapWriteUrgent.  Used by diagnostics (e.g. the TAP probe) that must not be
// starved behind a backlog of ordinary TAP egress frames.  Returns false if
// the urgent queue is full and the frame fell back to the normal queue.
func (n *Node) DispatchUrgentFrame(peerID peer.ID, frame []byte, dstMAC net.HardwareAddr, origLen int) bool {
	task := dispatchTask{
		kind:    0,
		target:  peerID,
		dstMAC:  dstMAC,
		data:    frame,
		origLen: origLen,
		urgent:  true,
	}
	select {
	case n.urgentDispatchCh <- task:
		return true
	default:
		// Urgent queue full — fall back to normal queue so the frame is still sent.
		// Clear the urgent flag first: leaving it set sends the task back through
		// dispatchUrgent, which bounces it here again (unbounded recursion → fatal
		// stack overflow). See dispatchUrgent for the full rationale.
		task.urgent = false
		n.dispatchNonblocking(task)
		return false
	}
}

// dispatchUrgent enqueues a time-critical send task onto the priority queue.
// It is the SEND-side counterpart to tapWriteUrgent: frames queued here are
// drained ahead of the normal dispatchCh so they reach the overlay before any
// backlog of ordinary TAP egress frames.  Non-blocking; if the urgent queue is
// full the frame falls back to the normal dispatch path.
func (n *Node) dispatchUrgent(task dispatchTask) {
	select {
	case n.urgentDispatchCh <- task:
		// delivered to priority queue
	default:
		// Urgent queue full — fall back to normal queue (still sent, just not ahead).
		//
		// CRITICAL: the urgent flag MUST be cleared before demoting. dispatchNonblocking
		// routes every task with urgent==true straight back into dispatchUrgent, so
		// keeping the flag set makes the two functions call each other without bound
		// the moment urgentDispatchCh is full. A Go stack overflow is a FATAL,
		// unrecoverable runtime error (no deferred recover can catch it), so that
		// recursion killed the entire daemon under urgent-queue pressure — the TAP
		// data path died instantly and no ping could get through afterwards.
		// task is a by-value parameter, so clearing the flag is local to this demote.
		task.urgent = false
		n.dispatchNonblocking(task)
	}
}

// urgentDispatchLoop drains the priority SEND queue and transmits each task
// immediately (no batching delay), giving urgent real-TAP frames first access
// to the overlay.  This is symmetric to the receive-side urgentWriteLoop.
func (n *Node) urgentDispatchLoop() {
	defer n.wg.Done()
	for {
		select {
		case <-n.ctx.Done():
			return
		case task := <-n.urgentDispatchCh:
			n.sendDispatchTask(task)
		}
	}
}

// sendDispatchTask transmits a single dispatch task immediately on its own
// goroutine.  Shared by the urgent dispatch loop (priority path) and could be
// reused by the batched dispatch worker.  Mirrors the per-kind branches in
// dispatchWorker but without batching overhead.
func (n *Node) sendDispatchTask(task dispatchTask) {
	switch task.kind {
	case 0: // unicast
		target := task.target
		dstMAC := task.dstMAC
		data := task.data
		origLen := task.origLen
		owned := task.owned
		// Bounded per-send timeout: the node's lifetime context would let a
		// wedged peer (stream open succeeds but never reads) pin this goroutine
		// indefinitely, exhausting urgent-send slots and starving time-critical
		// frames.
		ctx, cancel := context.WithTimeout(n.ctx, 3*time.Second)
		defer cancel()
		if err := n.Dispatcher.SendToPeer(ctx, target, data); err != nil {
			log.Debug("Tx urgent unicast send error to peer %s: %v", target.String(), err)
			n.handleUnicastFailure(target, dstMAC, err)
		} else {
			n.Collector.RecordSent(origLen)
		}
		if owned {
			releaseFrameBuf(data)
		}
	case 1: // broadcast
		data := task.data
		origLen := task.origLen
		owned := task.owned
		n.Dispatcher.BroadcastToAllPeers(n.ctx, data)
		n.Collector.RecordSent(origLen)
		if owned {
			releaseFrameBuf(data)
		}
	case 2: // relay
		n.submitRelayTask(task)
	}
}

// submitRelayTask submits one kind:2 dispatch task to the persistent relay
// pool with the shared onSent/onFail contract. Both the batched dispatch
// worker and the urgent send path used to carry their own copies of these
// closures, and the urgent copy forgot to release task.relayRelease on the
// success path — a pooled relay envelope leaked per relay frame sent through
// that path (latent: no urgent caller sets kind 2 today, but two copies of an
// ownership contract is exactly how they drift apart).
//
// Ownership: relayData may be a pooled buffer (relayRelease != nil) that the
// pool hands out as job.data. Exactly one of onSent / onFail fires per job, so
// releasing it in both (whichever runs) frees the pooled buffer exactly once.
// task.data is owned when task.owned is set and is released by whichever
// callback runs after its last possible use.
func (n *Node) submitRelayTask(task dispatchTask) {
	owned := task.owned
	releaseRelayOnce := func() {
		if task.relayRelease != nil {
			task.relayRelease()
		}
	}
	n.relayPool.Submit(task.relayHop, task.relayData,
		// onSent: track one logical TAP payload at the origin. Relay envelope
		// and encryption bytes stay in protocol telemetry rather than the
		// topology payload rate.
		func() {
			n.recordPeerTxBytes(task.target, task.origLen)
			n.Collector.RecordSent(task.origLen)
			if owned {
				releaseFrameBuf(task.data)
			}
			releaseRelayOnce()
		},
		// onFail: non-blocking fallback to direct unicast, rate-limited by
		// relayFallbackSem so a single drainAll (up to 128 jobs) cannot spawn
		// 128 concurrent SendToPeer goroutines.
		func() {
			defer releaseRelayOnce()
			if n.peerStalled(task.target) {
				if owned {
					releaseFrameBuf(task.data)
				}
				return
			}
			select {
			case n.relayFallbackSem <- struct{}{}:
				go func() {
					defer func() { <-n.relayFallbackSem }()
					ctx, cancel := context.WithTimeout(n.ctx, 1500*time.Millisecond)
					defer cancel()
					if derr := n.Dispatcher.SendToPeer(ctx, task.target, task.data); derr == nil {
						n.Collector.RecordSent(task.origLen)
					}
					if owned {
						releaseFrameBuf(task.data)
					}
				}()
			default:
				if owned {
					releaseFrameBuf(task.data)
				}
			}
		},
	)
}

func (n *Node) macCleanLoop() {
	defer n.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
			n.MACTable.CleanStale(300 * time.Second)
			n.Router.CleanStaleNodes(60 * time.Second)
			n.invalidateRouteCache()
			n.updateWebCollectorState()
		}
	}
}

// getCachedRoutes returns the current routing table, reusing a cached copy
// when available (<2s stale).  This avoids redundant per-frame Dijkstra
// computations in tapReadLoop when topology changes are infrequent.
type nodeRouteSnapshot struct {
	routes   map[peer.ID]routing.RouteInfo
	revision uint64
	at       time.Time
}

func (n *Node) getCachedRoutes() map[peer.ID]routing.RouteInfo {
	if n.Router == nil {
		return nil
	}
	revision := n.Router.Revision()
	if snap := n.cachedRouteSnapshot.Load(); snap != nil && snap.revision == revision && time.Since(snap.at) < 2*time.Second {
		return snap.routes
	}
	n.cachedRoutesMu.Lock()
	defer n.cachedRoutesMu.Unlock()
	if snap := n.cachedRouteSnapshot.Load(); snap != nil && snap.revision == n.Router.Revision() && time.Since(snap.at) < 2*time.Second {
		return snap.routes
	}
	n.cachedRoutes, n.cachedRoutesRevision = n.Router.ComputeRoutesSnapshot(n.cachedRoutes)
	n.cachedRoutesAt = time.Now()
	n.cachedRouteSnapshot.Store(&nodeRouteSnapshot{routes: n.cachedRoutes, revision: n.cachedRoutesRevision, at: n.cachedRoutesAt})
	return n.cachedRoutes
}

// Explicit invalidation is reserved for maintenance; graph changes advance
// Router.Revision and are visible on the next packet without periodic polling.
func (n *Node) invalidateRouteCache() {
	n.cachedRoutesMu.Lock()
	n.cachedRoutesAt = time.Time{}
	n.cachedRouteSnapshot.Store(nil)
	n.cachedRoutesMu.Unlock()
}

// relayHopForTarget resolves the overlay-relay next hop for a peer that has no
// direct transport connection (a "circuit-only" peer). Circuit-relay peers are
// reached through the same PackRelayFrame overlay wrapper used for normal relay
// routing, so we need the relay hop's peer ID to (a) seal the outer envelope
// hop-by-hop and (b) open the OverlayRelayProtocolID stream via relayPool.
//
// Resolution order:
//  1. Route table NextHop (the natural overlay-relay hop).
//  2. A currently-connected bootstrap/circuit-relay node.
//
// CRITICAL: a candidate hop is only usable if it actually speaks the
// application-level OverlayRelayProtocolID. A pure Circuit Relay v2 node
// (the common bootstrap deployment) transits /p2p-circuit at the libp2p layer
// but never registers /p2ptap/relay/1.0.0. Returning such a peer made
// relayPool.ensureStream spin forever on "protocols not supported", the write
// queue filled to relayPoolMaxQueue, and every frame was silently dropped —
// which is exactly how the TAP data path died while plain echo still worked.
// We therefore probe protocol support and skip hops that cannot serve us, so
// the caller transparently falls back to the libp2p /p2p-circuit stream path.
//
// Returns "" when no usable relay hop exists (caller should fall back to the
// direct/circuit stream path).
// isDirectlyConnected reports whether targetPeer is connected to us at the
// libp2p transport layer (a direct connection, not via circuit relay). Used as
// a fast, transport-level guard so the dispatch layer never wraps a directly
// reachable peer in an overlay-relay envelope just because the application
// peerMap has not been populated yet (SeqSync handshake window).
func (n *Node) isDirectlyConnected(targetPeer peer.ID) bool {
	if n == nil || n.Host == nil || targetPeer == n.Host.ID() {
		return false
	}
	if n.hasActiveWebRTCSignalConn(targetPeer) {
		return true
	}
	if n.Host.Network().Connectedness(targetPeer) == network.NotConnected {
		return false
	}
	n.directConnectedMu.Lock()
	direct, recorded := n.directConnected[targetPeer]
	n.directConnectedMu.Unlock()
	if recorded {
		return direct
	}
	// Fallback check on live conns if not yet recorded in directConnected map
	for _, conn := range n.Host.Network().ConnsToPeer(targetPeer) {
		if !maddrutil.IsCircuitRelay(conn.RemoteMultiaddr()) {
			return true
		}
	}
	return false
}

// sealRelayEnvelopeForHop wraps an overlay-relay envelope in a p2ptap obfuscate
// frame and seals that frame with the cipher negotiated for the IMMEDIATE relay
// hop. It is the single source of truth for building hop-by-hop relay traffic,
// shared by the TAP egress path and the dispatcher's relay fallback so the two
// can never drift apart again.
//
// WHY THE Pack STEP IS MANDATORY: an envelope produced by routing.PackRelayFrame
// has its OWN wire layout —
//
//	[ver:0x02][ttl:1][dstLen:2][dstPeerID:dstLen][srcLen:2][srcPeerID:srcLen][payload]
//
// — and is NOT an obfuscate frame. EncryptPayloadRegion nevertheless parses its
// input AS one: it reads the payload length from frame[11:13], which for a relay
// envelope lands inside the base58 destination PeerID string (e.g. 'o','W' =>
// 0x6F57 = 28503). The declared length therefore always exceeded the real frame
// and the seal failed with ErrFrameCorrupted for EVERY relayed frame. Both former
// call sites ignored that error, so the envelope went out in PLAINTEXT; the
// receiving hop then tried to AEAD-open it, failed the identical structural
// check, classified the frame as undecryptable ciphertext and DROPPED it — while
// also tripping maybeResyncOnDecryptFail into a pointless rekey storm that
// destabilised the healthy direct links as collateral damage. Net effect: the
// overlay relay path silently blackholed 100% of traffic, which is exactly how a
// peer becomes unpingable the moment its direct stream stalls.
//
// Wrapping the envelope in a real obfuscate frame makes the seal structurally
// valid AND matches what handleRelayStream already expects (it Unpacks the
// received frame before parsing the relay header).
func (n *Node) sealRelayEnvelopeForHop(hop peer.ID, envelope []byte) ([]byte, error) {
	if n.Packer == nil {
		return nil, fmt.Errorf("seal relay envelope for hop %s: packer not initialised", hop.String())
	}
	seqID := n.nextTxSeqID(hop)
	// Size the buffer to the exact upper bound Pack can emit for this envelope
	// instead of a blanket +4096 slack — eliminates a 4KB heap alloc per relayed
	// frame on the hot path (MaxPackedLen mirrors Pack's own size guards, so it
	// is safe by construction).
	maxPacked := n.Packer.MaxPackedLen(len(envelope))

	cipher := n.obfCipherForPeer(hop)
	if cipher == nil {
		// No cipher negotiated for this hop yet (encryption disabled, or the
		// SeqSync handshake is still in flight). The envelope travels as a
		// plaintext obfuscate frame, which the hop accepts because
		// decryptPeerFrame deliberately skips decryption for a nil cipher.
		// The frame is handed straight out to the caller, which owns it and
		// writes it, so this buffer cannot come from the pool.
		outBuf := make([]byte, maxPacked)
		totalLen, err := n.Packer.Pack(seqID, envelope, outBuf)
		if err != nil {
			return nil, fmt.Errorf("pack relay envelope for hop %s: %w", hop.String(), err)
		}
		return outBuf[:totalLen], nil
	}

	// outBuf is Pack scratch only: EncryptPayloadRegionInto allocates the sealed
	// result into its own buffer, so outBuf is never handed out and can go back
	// to the pool. Previously it was a fresh ~1.5KB allocation per hop that was
	// discarded immediately after the seal, the second of the two heap allocs a
	// forwarded frame paid per hop.
	outBuf := acquireFrameBuf(maxPacked)
	defer releaseFrameBuf(outBuf)
	totalLen, err := n.Packer.Pack(seqID, envelope, outBuf)
	if err != nil {
		return nil, fmt.Errorf("pack relay envelope for hop %s: %w", hop.String(), err)
	}
	sealed, err := n.sealPeerFrame(hop, cipher, outBuf[:totalLen])
	if err != nil {
		// Unlike before, this is now a hard error: sending the envelope
		// unencrypted would guarantee a drop at the hop and leak the relay
		// header, so the caller must handle the failure instead.
		return nil, fmt.Errorf("seal relay envelope for hop %s: %w", hop.String(), err)
	}
	return sealed, nil
}

// sealRelayEnvelopeMaxLen is a strict upper bound on the sealed envelope size
// sealRelayEnvelopeForHopInto will emit for an envelope of the given length, so
// a caller can size a pooled destination buffer exactly. It is Pack's upper
// bound plus the AEAD tag the seal appends.
func (n *Node) sealRelayEnvelopeMaxLen(envelopeLen int) int {
	return n.Packer.MaxPackedLen(envelopeLen) + obfuscate.AEADTagSize
}

// sealRelayEnvelopeForHopInto is sealRelayEnvelopeForHop with a caller-owned
// destination for the FINAL sealed output. dst must have
// cap >= sealRelayEnvelopeMaxLen(len(envelope)); the returned slice aliases dst
// so the relay hot path allocates nothing beyond the caller's pooled buffer.
// If dst is too small it falls back to an internal allocation rather than
// failing, so a mis-sized caller degrades to the old behavior, not a drop.
func (n *Node) sealRelayEnvelopeForHopInto(hop peer.ID, envelope []byte, dst []byte) ([]byte, error) {
	if n.Packer == nil {
		return nil, fmt.Errorf("seal relay envelope for hop %s: packer not initialised", hop.String())
	}
	seqID := n.nextTxSeqID(hop)
	maxPacked := n.Packer.MaxPackedLen(len(envelope))

	cipher := n.obfCipherForPeer(hop)
	if cipher == nil {
		// No cipher for this hop yet: the envelope travels as a plaintext
		// obfuscate frame, which the hop accepts (decryptPeerFrame skips a nil
		// cipher). Pack writes straight into dst — no allocation.
		if cap(dst) < maxPacked {
			dst = make([]byte, maxPacked)
		}
		totalLen, err := n.Packer.Pack(seqID, envelope, dst)
		if err != nil {
			return nil, fmt.Errorf("pack relay envelope for hop %s: %w", hop.String(), err)
		}
		return dst[:totalLen], nil
	}

	// FUSED fast path: Pack straight into dst, then seal the packed frame IN
	// PLACE. The contract sizes dst to sealRelayEnvelopeMaxLen
	// (= MaxPackedLen + AEADTagSize), so the tag always fits and the old
	// outBuf pack-scratch round trip — one full-frame copy plus one pool cycle
	// per relayed frame — disappears. A mis-sized dst or an unexpected
	// Pack/overflow failure falls through to the original two-buffer path
	// below, so the degraded behaviour is byte-identical to the pre-fusion one.
	if need := maxPacked + cipher.Overhead(); cap(dst) >= need {
		buf := dst[:cap(dst)]
		if totalLen, perr := n.Packer.Pack(seqID, envelope, buf); perr == nil {
			if sealed, inplace := n.sealPeerFrameInPlace(hop, cipher, buf[:totalLen]); inplace {
				return sealed, nil
			}
		}
	}

	// outBuf is Pack scratch only: EncryptPayloadRegionInto allocates the sealed
	// result into dst, so outBuf is never handed out and can go back to the pool. Previously it was a fresh ~1.5KB allocation per hop that was
	// discarded immediately after the seal, the second of the two heap allocs a
	// forwarded frame paid per hop.
	outBuf := acquireFrameBuf(maxPacked)
	defer releaseFrameBuf(outBuf)
	totalLen, err := n.Packer.Pack(seqID, envelope, outBuf)
	if err != nil {
		return nil, fmt.Errorf("pack relay envelope for hop %s: %w", hop.String(), err)
	}
	sealed, err := n.sealPeerFrameInto(hop, cipher, outBuf[:totalLen], dst)
	if err != nil {
		return nil, fmt.Errorf("seal relay envelope for hop %s: %w", hop.String(), err)
	}
	return sealed, nil
}

// relayHopsForTarget returns EVERY eligible relay hop for targetPeer, ordered by
// descending preference, so the multi-relay path can round-robin frames across
// all of them (see sendToPeerViaRelayHops) instead of pinning them on one hop.
//
// Ordering preserves the exact precedence of the single-hop relayHopForTarget
// (which now delegates here and returns hops[0]):
//
//  1. Provenance-aware: the Peek-Map origin / frame-origin boot or overlay hop
//     that the target was actually discovered through.
//  2. The route-table next hop (hop-bounded overlay route).
//  3. All connected overlay-relay peers with a graph edge to the target, then
//     all connected boot peers with a live boot-relay uplink.
//
// Returns nil (no usable hop) when the target is directly connected, and nudges
// a boot uplink to re-open exactly when the single-hop path would have. The
// returned slice is freshly allocated each call and safe for the caller to own.
// relayHopsCacheTTL bounds the relayHopsForTarget memo: the hop-set computation
// walks every libp2p connection and the peerstore, and for a relay-only peer it
// ran per frame. Consumers tolerate the staleness (sendToPeerViaRelayHops
// fast-fails a dead hop via Submit gating and moves to the next one), and the
// ensureRelayAuth nudges inside the computation self-throttle to once per TTL.
const relayHopsCacheTTL = 2 * time.Second

type relayHopsEntry struct {
	hops []peer.ID
	at   time.Time
}

// relayHopsForTarget returns the memoized eligible relay-hop set for target.
// The returned slice is SHARED between callers — treat it as read-only; the
// only consumer (sendToPeerViaRelayHops) iterates without mutating.
func (n *Node) relayHopsForTarget(targetPeer peer.ID) []peer.ID {
	now := time.Now()
	n.relayHopsMu.Lock()
	if e, ok := n.relayHopsCache[targetPeer]; ok && now.Sub(e.at) < relayHopsCacheTTL {
		n.relayHopsMu.Unlock()
		return e.hops
	}
	n.relayHopsMu.Unlock()

	hops := n.relayHopsForTargetUncached(targetPeer)

	n.relayHopsMu.Lock()
	if n.relayHopsCache == nil {
		n.relayHopsCache = make(map[peer.ID]relayHopsEntry)
	}
	if len(n.relayHopsCache) > 512 {
		for k, e := range n.relayHopsCache {
			if now.Sub(e.at) >= relayHopsCacheTTL {
				delete(n.relayHopsCache, k)
			}
		}
	}
	n.relayHopsCache[targetPeer] = relayHopsEntry{hops: hops, at: now}
	n.relayHopsMu.Unlock()
	return hops
}

func (n *Node) relayHopsForTargetUncached(targetPeer peer.ID) []peer.ID {
	// A directly-connected target is routed directly; never return it (or self)
	// as a relay hop, which would wrap its own frames in a relay envelope.
	if n.isDirectlyConnected(targetPeer) {
		return nil
	}

	var hops []peer.ID
	seen := make(map[peer.ID]struct{})
	add := func(h peer.ID) {
		if h == "" || h == targetPeer || (n.Host != nil && h == n.Host.ID()) {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		hops = append(hops, h)
	}

	// 1. Provenance-aware routing: if the target peer was discovered via Peek-Map or
	// delivered frames from a specific bootstrap/relay node that we are connected to with an active
	// boot-relay uplink or overlay relay capability, route directly through THAT hop node
	// instead of picking an arbitrary one! This is essential in multi-boot topologies
	// to prevent sending return frames to a boot node where the target peer is NOT registered.
	if orig, ok := n.lookupPeekMapOrigin(targetPeer); ok && orig.Via != "" && orig.Via != targetPeer && (n.Host == nil || orig.Via != n.Host.ID()) {
		if n.isBootstrapPeer(orig.Via) {
			if n.hasBootRelayUplink(orig.Via) && !n.isBootRelayBlacklisted(orig.Via) {
				add(orig.Via)
			}
		} else if n.routeHopUsable(orig.Via, targetPeer) {
			add(orig.Via)
		}
	}

	// 2. The same eligible, hop-bounded route used by TAP and relay transit.
	if route, ok := n.overlayRoute(targetPeer, routing.MaxRelayTTL, ""); ok && route.NextHop != targetPeer {
		// A boot next hop is a relay-over-backbone bridge, not an overlay-relay
		// peer: it is only usable while its uplink is alive. The Peek-Map branch
		// above checks that, but a route-table hop must be held to the same
		// standard — canEgressToPeer gates boot hops on hasBootRelayUplink, so
		// adding a dead boot would just get the frame rejected, and without a
		// retry nudge the dead uplink would never be re-established. Only nudge
		// when the hop is NOT usable, so a healthy sibling can win instead of a
		// dead boot.
		if n.isBootstrapPeer(route.NextHop) {
			if n.hasBootRelayUplink(route.NextHop) && !n.isBootRelayBlacklisted(route.NextHop) {
				add(route.NextHop)
			} else if !n.isBootRelayBlacklisted(route.NextHop) {
				go n.ensureRelayAuth(peer.AddrInfo{ID: route.NextHop})
			}
		} else {
			add(route.NextHop)
		}
	}

	// 3. Fallback when the route table has no entry for the target yet:
	// collect EVERY connected peer that supports overlay relay (with a graph
	// edge) or has a live boot-relay uplink. Overlay peers are preferred over
	// boots (a boot is relay-over-backbone; overlay is a true mesh hop), but all
	// of them are returned so multi-relay can spread frames across the set.
	var overlayFallback []peer.ID
	var bootFallback []peer.ID
	var bootHopNoUplink peer.ID

	if n.Host != nil {
		for _, c := range n.Host.Network().Conns() {
			pID := c.RemotePeer()
			if pID == targetPeer || (n.Host != nil && pID == n.Host.ID()) {
				continue
			}
			if n.Host.Network().Connectedness(pID) == network.NotConnected {
				continue
			}
			if n.isBootstrapPeer(pID) {
				if n.isBootRelayBlacklisted(pID) {
					continue
				}
				if n.hasBootRelayUplink(pID) {
					bootFallback = append(bootFallback, pID)
				} else if bootHopNoUplink == "" {
					bootHopNoUplink = pID
				}
				continue
			}
			if !n.supportsOverlayRelay(pID) || n.isOverlayRelayBlacklisted(pID) {
				continue
			}
			if _, ok := n.Router.GetEdge(pID, targetPeer); !ok {
				continue
			}
			overlayFallback = append(overlayFallback, pID)
		}
	}
	for _, h := range overlayFallback {
		add(h)
	}
	for _, h := range bootFallback {
		add(h)
	}

	// Last resort: a connected boot exists but its boot-relay uplink was never
	// opened. Do NOT return it: canEgressToPeer gates boot hops on
	// hasBootRelayUplink, so returning a boot without an uplink only rejects the
	// frame and, worse, sends it down the send path (sendToPeerViaBootRelay)
	// only to fail at bootRelaySubmit with an uplinkGone error. Nudge the uplink
	// open and report no usable relay hop; the caller drops and retries once the
	// uplink comes up.
	if len(hops) == 0 && bootHopNoUplink != "" && !n.isBootRelayBlacklisted(bootHopNoUplink) {
		go n.ensureRelayAuth(peer.AddrInfo{ID: bootHopNoUplink})
	}
	return hops
}

func (n *Node) relayHopForTarget(targetPeer peer.ID) peer.ID {
	hops := n.relayHopsForTarget(targetPeer)
	if len(hops) == 0 {
		return ""
	}
	return hops[0]
}

// supportsOverlayRelay reports whether the peer advertises the application-level
// overlay relay protocol in the peerstore.
//
// Semantics of the peerstore lookup:
//   - non-empty result  -> confirmed support, hop is usable.
//   - empty result      -> confirmed NOT supported, hop must be skipped.
//   - lookup error      -> identify has not completed yet; we optimistically
//     allow the hop rather than permanently blackholing a peer whose protocol
//     set is merely unknown at this instant. The relay pool's own reconnect
//     backoff bounds the cost of a wrong guess, and the next call will have the
//     real answer.
//
// The negative result is cached by the peerstore itself, so this stays cheap
// enough for the per-frame dispatch path.
func (n *Node) supportsOverlayRelay(p peer.ID) bool {
	if n.Host == nil {
		return false
	}
	// CONFIRMED answers are cached: SupportsProtocols took the peerstore lock
	// and allocated a protocol slice per call, and this sits on the per-frame
	// hop scan. Unconfirmed (identify still in flight) results are NOT cached
	// — a hop whose protocol set is merely unknown re-asks on the next frame.
	// Entries are dropped in removePeerObf, so a reconnected peer re-identifies.
	if v, ok := n.overlayRelayCapable.Load(p); ok {
		return v.(*atomic.Bool).Load()
	}
	supported, err := n.Host.Peerstore().SupportsProtocols(p, OverlayRelayProtocolID)
	if err != nil {
		return true // unknown yet — let the relay pool try, it backs off on failure
	}
	flag := new(atomic.Bool)
	flag.Store(len(supported) > 0)
	n.overlayRelayCapable.Store(p, flag)
	return len(supported) > 0
}
