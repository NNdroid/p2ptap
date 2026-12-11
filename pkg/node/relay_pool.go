package node

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"p2ptap/pkg/logger"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

var errStreamNotReady = errors.New("relay stream not ready")

var relayLog = logger.New("RelayPool")

// relayPoolMaxQueue is the per-relay-hop write buffer depth.
// When full, Submit returns false and the caller should fall back.
const relayPoolMaxQueue = 128

// relayPoolReconnectBackoff is the base interval between reconnect attempts.
const relayPoolReconnectBackoff = 200 * time.Millisecond

// relayPoolUnsupportedRetry is the (long) re-probe interval used once a hop has
// been proven not to speak OverlayRelayProtocolID. It keeps recovery possible
// without spamming stream negotiations at the reconnect-backoff rate.
const relayPoolUnsupportedRetry = 60 * time.Second

// relayPoolDropWarnInterval throttles the "write queue full, dropping frame"
// WARN. A stalled hop otherwise emits hundreds of identical lines per second,
// burying real signal; we log at most one per interval per hop.
const relayPoolDropWarnInterval = 5 * time.Second

// relayPoolHealthyRxWindow is how recently we must have RECEIVED a frame back
// from a relay hop to treat a successful local write as proof the hop is alive.
// A local write only deposits the frame in the send buffer; in the
// "peer accepts the stream but never reads" failure class the write still
// succeeds while the hop is black-holed, so without this independent return-path
// signal the failure streak would be cleared on every buffered write and the
// circuit-breaker would never trip.
const relayPoolHealthyRxWindow = 10 * time.Second

// overlayRelayBlacklistTTL / overlayRelayBlacklistMaxFailures mirror the
// boot-relay equivalents but for overlay-relay HOPS (mesh peers used as relay
// next-hops). A shorter TTL lets a transiently-stalled mesh hop be retried
// sooner, since mesh relay membership is more dynamic than boot server
// membership. When the relay pool's write loop fails to open or keep a hop's
// relay stream alive for overlayRelayBlacklistMaxFailures consecutive attempts,
// the hop is circuit-broken (blacklisted) so relayHopForTarget stops selecting
// it and frames fall through to a different hop instead of being blackholed.
const overlayRelayBlacklistTTL = 2 * time.Minute
const overlayRelayBlacklistMaxFailures = 5

// relayJob represents a single frame to be written on a relay stream.
type relayJob struct {
	data   []byte // relay-wrapped payload
	onFail func() // called when this frame permanently fails to deliver
	onSent func() // called when this frame is successfully written (nil for forwarding)
}

// relayConn maintains a persistent OverlayRelayProtocolID stream to one relay peer.
type relayConn struct {
	peer   peer.ID
	host   host.Host
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	stream  network.Stream
	writeCh chan relayJob

	// everStreamed latches true once this conn's writeLoop has established its
	// stream at least once. It distinguishes a brand-new conn whose first
	// stream is still being opened (queueing frames is fine — they will be
	// written once the open completes) from a conn that HAD a healthy stream
	// and is now stuck in reconnect backoff (queueing is futile: the frames
	// would rot in the queue for the whole backoff). streamLive() uses it so
	// Submit and route selection fail fast only on the doomed-reconnect case,
	// not on the first-open window.
	everStreamed atomic.Bool

	// unsupported latches true once the hop is proven to not speak
	// OverlayRelayProtocolID, making Submit reject immediately instead of
	// queueing frames that can never be delivered.
	unsupported atomic.Bool

	// node is the owning Node, used to circuit-break (blacklist) the hop when
	// its relay stream is found to be persistently un-openable or stalled.
	node *Node

	// unhealthy is invoked when the hop's relay stream fails to open / keep
	// alive for overlayRelayBlacklistMaxFailures consecutive attempts, so the
	// Node blacklists it and relayHopForTarget picks a different hop. Set by the
	// pool at creation.
	unhealthy func()

	// failCount counts consecutive stream-open / write failures in the single
	// writeLoop goroutine; reaching overlayRelayBlacklistMaxFailures trips
	// unhealthy. Reset to 0 on any successful open/write.
	failCount int

	// lastDropWarn throttles the "queue full, dropping frame" WARN to at most
	// one per relayPoolDropWarnInterval per hop (atomic unix-nano timestamp).
	lastDropWarn int64
}

// isProtocolUnsupported reports whether err is libp2p's permanent
// "protocols not supported" multistream negotiation failure. Matched on the
// message because the concrete error type is a generic instantiation that
// varies across libp2p versions.
func isProtocolUnsupported(err error) bool {
	return err != nil && strings.Contains(err.Error(), "protocols not supported")
}

// isP2ptapBootPeer reports whether hop is a p2ptap-boot server (which serves
// VPN relay through its dedicated /p2ptap/boot-relay/1.0.0 uplink — see
// openBootRelayUplink — and deliberately does NOT register our application-level
// /p2ptap/relay/1.0.0 overlay relay protocol). Such peers must never be probed
// by the overlay relay pool: the probe would always fail with "protocols not
// supported", and worse, on first contact the warn log would mislead operators
// into thinking the hop is misconfigured when it is actually the correct
// p2ptap-boot design. A real p2ptap-boot always registers BootRelayProtocolID,
// which no ordinary node does, so that is the most reliable discriminator;
// IsBootstrapPeer handles the brief identify race window before the peerstore
// knows about supported protocols.
func isP2ptapBootPeer(h host.Host, n *Node, hop peer.ID) bool {
	if h != nil {
		if supported, err := h.Peerstore().SupportsProtocols(hop, BootRelayProtocolID); err == nil && len(supported) > 0 {
			return true
		}
	}
	if n != nil && n.isBootstrapPeer(hop) {
		return true
	}
	return false
}

// bootSkippedLogOnce emits one debug log per boot peer the first time the
// relay pool short-circuits on it, so the optimisation is observable without
// spamming on every Submit. Subsequent Submits stay silent.
var bootSkippedOnce sync.Map // peer.ID → *atomic.Bool

// relayPoolReapInterval is how often the pool's idle reaper scans for conns that
// have been permanently orphaned (a hop that is no longer connected). Reaping is
// lazy: it only tears down a conn that has stayed orphaned for a full
// overlayRelayBlacklistTTL, so a hop that is transiently broken and about to
// recover is never needlessly dropped. The scan itself is a map walk over the
// number of relay hops, so it stays on a slow tick while the candidate window
// keeps the churn tolerance.
const relayPoolReapInterval = 30 * time.Second

// relayStreamPool manages persistent relay streams per relay hop.
// One background write goroutine per active relay peer.
type relayStreamPool struct {
	mu           sync.Mutex
	conns        map[peer.ID]*relayConn
	host         host.Host
	ctx          context.Context
	cancel       context.CancelFunc
	node         *Node // back-reference for overlay-relay-hop circuit breaking
	wg           sync.WaitGroup
	admissionWG  sync.WaitGroup // Add is serialized with closed under mu
	closed       bool // guarded by mu; prevents new relay conns once shutdown begins
	shutdownOnce sync.Once

	// candidateSince records, per hop, the first time the pool's reaper observed
	// the hop's conn in the "orphaned" (disconnected) state. A conn whose
	// orphaned state persists for a full overlayRelayBlacklistTTL is reaped
	// (goroutine stopped, map entry removed) so a permanently-dead hop cannot
	// leak a goroutine + 128-slot queue forever. Guarded by mu.
	candidateSince map[peer.ID]time.Time
}

func newRelayStreamPool(ctx context.Context, h host.Host, n *Node) *relayStreamPool {
	// Tolerate a nil ctx (some unit tests build a pool without a live node). The
	// pool always owns a derived context so shutdown() can stop the reaper and
	// all conns regardless of the caller's context lifecycle.
	if ctx == nil {
		ctx = context.Background()
	}
	rctx, cancel := context.WithCancel(ctx)
	p := &relayStreamPool{
		conns:          make(map[peer.ID]*relayConn),
		host:           h,
		ctx:            rctx,
		cancel:         cancel,
		node:           n,
		candidateSince: make(map[peer.ID]time.Time),
	}
	// Reaper runs until shutdown cancels rctx. It reaps permanently-orphaned
	// conns so the pool does not grow without bound when hops go away for good.
	p.wg.Add(1)
	go p.reapLoop()
	return p
}

// reapLoop periodically removes relay conns whose hop is permanently orphaned
// (no longer connected). Such a conn's write goroutine is only re-dialing a hop
// that cannot serve frames; keeping it alive forever leaks one goroutine + a
// 128-slot queue per dead hop. getOrCreate lazily rebuilds a conn the moment the
// hop becomes reachable and is re-selected, so reaping is lossless.
func (p *relayStreamPool) reapLoop() {
	defer p.wg.Done()
	ticker := time.NewTicker(relayPoolReapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
			p.reapOrphaned()
		}
	}
}

// reapOrphaned removes conns whose hop has been disconnected for a full
// overlayRelayBlacklistTTL. It cancels the conn's context (which exits its
// writeLoop), closes any live stream, and drops the map entry. getOrCreate will
// recreate the conn lazily if the hop ever returns.
//
// The blacklist bit is deliberately NOT part of the predicate. Requiring it
// leaked a conn for every peer that disconnected cleanly: a clean disconnect
// never produces the write failures that accumulate to
// overlayRelayBlacklistMaxFailures, so the hop never got blacklisted, this scan
// never matched it, and the peer kept one parked writeLoop goroutine (re-dialing
// an absent peer every few seconds) plus a 128-slot queue for the rest of the
// node's lifetime. A disconnected hop cannot serve relay frames at all, so the
// blacklist added nothing beyond delay.
func (p *relayStreamPool) reapOrphaned() {
	now := time.Now()
	var toReap []*relayConn

	// The same scan bounds the relayHopRx liveness map, which is otherwise
	// never evicted and grows one entry per distinct hop ever seen.
	if p.node != nil {
		p.node.reapRelayHopRx()
	}

	p.mu.Lock()
	for hop, rc := range p.conns {
		orphaned := p.node != nil && !p.relayHopConnected(hop)
		if !orphaned {
			// Hop connected again — clear any pending candidate so a later drop
			// starts a fresh window.
			delete(p.candidateSince, hop)
			continue
		}
		start, seen := p.candidateSince[hop]
		if !seen {
			p.candidateSince[hop] = now
			continue
		}
		if now.Sub(start) >= overlayRelayBlacklistTTL {
			toReap = append(toReap, rc)
			delete(p.candidateSince, hop)
		}
	}
	// Remove reaped conns from the map first so concurrent Submits to the same
	// hop lazily recreate a fresh conn instead of racing to use a dying one.
	for _, rc := range toReap {
		delete(p.conns, rc.peer)
	}
	p.mu.Unlock()

	// Cancel every reaped writer before waiting for any one of them. A
	// sequential cancel-and-wait loop could spend one stream write deadline
	// per peer, making a large orphan sweep delay Node.Close's Host teardown.
	teardownRelayConns(toReap)
	for _, rc := range toReap {
		relayLog.Warn("[relay-pool] reaped orphaned relay conn for %s: hop disconnected for %s; will lazily rebuild if it returns",
			rc.peer.ShortString(), overlayRelayBlacklistTTL)
	}
}

// relayHopConnected reports whether hop currently has any live libp2p connection
// (direct or via circuit relay). A disconnected hop cannot serve as a relay
// next-hop: its relay stream would have to be re-dialed from scratch every time,
// which is exactly the doomed reconnect loop an orphaned conn is stuck in.
func (p *relayStreamPool) relayHopConnected(hop peer.ID) bool {
	if p.host == nil {
		return false
	}
	return p.host.Network().Connectedness(hop) != network.NotConnected
}

// streamLive reports whether THIS conn can carry a relay frame right now. It is
// false only when the conn is being torn down, or when it previously had a
// stream and has lost it (writeLoop stuck in reconnect backoff). A brand-new
// conn whose first stream is still being opened reports true, because queueing
// there is productive — the frames are written as soon as the open completes.
func (rc *relayConn) streamLive() bool {
	if rc.ctx.Err() != nil {
		return false
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.stream != nil || !rc.everStreamed.Load()
}

// hopStreamLive reports whether hop can accept a relay frame right now. It
// gates route selection: a hop that is libp2p-Connected but whose pool stream is
// in reconnect backoff (streamLive()==false) would only queue frames into a dead
// conn — the multi-second blackhole — so the route must pick a different hop
// until the stream is re-established. A hop with no pool conn yet is live (a
// fresh Submit opens it).
func (p *relayStreamPool) hopStreamLive(hop peer.ID) bool {
	p.mu.Lock()
	rc, ok := p.conns[hop]
	p.mu.Unlock()
	if !ok {
		return true
	}
	return rc.streamLive()
}

// teardownConn stops a relayConn's background writeLoop and releases its
// resources. It is safe to call on a conn that is no longer in p.conns (the map
// entry is removed by the caller first). Idempotent via the conn's cancel.
func (p *relayStreamPool) teardownConn(rc *relayConn) {
	teardownRelayConns([]*relayConn{rc})
}

// teardownRelayConns cancels every writer before waiting for any of them. A
// writer can be inside NewStream or a stream write with a deadline; waiting
// after each individual cancel would serialize those deadlines across peers.
// The second pass waits for exit, drains jobs queued by racing Submit calls,
// and closes any remaining stream.
func teardownRelayConns(conns []*relayConn) {
	for _, rc := range conns {
		rc.cancel() // unblocks context-aware NewStream and wait paths
	}
	for _, rc := range conns {
		rc.wg.Wait()
		// writeLoop drains once on exit, but writeCh is buffered and never
		// closed, so a Submit that already held this rc can enqueue afterward.
		// drainAll is safe to race — each job is received exactly once.
		rc.drainAll()
		rc.closeStream() // best-effort final stream close (idempotent)
	}
}

// relaySubmitFail is the reason a relayPool.SubmitReason call rejected a frame.
type relaySubmitFail int

const (
	relaySubmitOK relaySubmitFail = iota
	relaySubmitNoConn             // boot peer (no overlay-relay conn) or pool shutting down
	relaySubmitUnsupported        // hop proven not to speak OverlayRelayProtocolID
	relaySubmitBlacklisted        // hop circuit-broken by the overlay-relay health monitor
	relaySubmitStreamDead         // conn exists but its stream is stuck in reconnect backoff
	relaySubmitQueueFull          // writeCh full
	relaySubmitTeardown           // conn torn down concurrently with the enqueue
)

// Submit queues a relay frame for delivery via the persistent relay stream to
// hop. onSent is called when the frame is successfully written (may be nil for
// relay forwarding where the origin already counted the send).
// onFail is called exactly once if this frame cannot be delivered after reconnect
// attempts (or if the queue is full).
// Returns true if the job was queued (and may yet be delivered), false if it
// failed fast and onFail was already called. Use SubmitReason when the cause
// matters for diagnostics.
func (p *relayStreamPool) Submit(hop peer.ID, data []byte, onSent, onFail func()) bool {
	return p.SubmitReason(hop, data, onSent, onFail) == relaySubmitOK
}

// SubmitReason is Submit with the failure CAUSE returned instead of a bool, so
// the transit path can attribute a drop to queue saturation vs an
// unsupported/blacklisted/boot hop vs a conn stuck in reconnect backoff — the
// "which stage is dropping" signal the relay-diag card exists to answer. The
// onFail/onSent contract is identical to Submit.
func (p *relayStreamPool) SubmitReason(hop peer.ID, data []byte, onSent, onFail func()) relaySubmitFail {
	rc := p.getOrCreate(hop)
	if rc == nil {
		// Either the peer is a known p2ptap-boot (we deliberately do not
		// create an overlay-relay conn for it — the boot serves VPN relay
		// through /p2ptap/boot-relay/1.0.0 instead) or the pool is shutting
		// down. The caller should fall back to the dedicated boot-relay path
		// (or circuit path) rather than re-queueing here.
		onFail()
		return relaySubmitNoConn
	}

	// Hop already proven to lack OverlayRelayProtocolID — reject without
	// queueing so the caller can immediately use the circuit fallback.
	if rc.unsupported.Load() {
		onFail()
		return relaySubmitUnsupported
	}

	// Hop circuit-broken by the overlay-relay health monitor (its relay stream
	// could not be opened / kept stalling). Fast-fail so the caller falls back
	// to a different path instead of piling frames onto a dead queue that would
	// otherwise pin full and drop every frame routed through this hop.
	if p.node != nil && p.node.isOverlayRelayBlacklisted(hop) {
		onFail()
		return relaySubmitBlacklisted
	}

	// Conn exists but its stream is stuck in reconnect backoff (it previously
	// had a stream that was lost). Queueing here would hold the frame for the
	// whole 200ms→5s backoff (plus 3s NewStream each attempt) and then either
	// deliver it stale or drain it on blacklist — a multi-second blackhole the
	// caller cannot distinguish from a dropped frame. Fail fast so the caller
	// routes to a different hop instead. A brand-new conn whose first stream is
	// still opening is NOT failed: queueing there is productive.
	if !rc.streamLive() {
		onFail()
		return relaySubmitStreamDead
	}

	job := relayJob{
		data:   data,
		onSent: onSent,
		onFail: onFail,
	}

	select {
	case rc.writeCh <- job:
		// writeCh is buffered and never closed, so a successful send is not
		// proof that anyone will consume the job. A teardown racing us has
		// already drained-and-exited by the time this send wins: rc.ctx is done
		// but the write goroutine is gone, and the job would sit here forever
		// with onFail never called and the caller believing it was delivered.
		// Re-check, and if the conn is dead drain (failing everything still
		// queued, including ours) and report failure so the caller falls back.
		if rc.ctx.Err() != nil {
			rc.drainAll()
			return relaySubmitTeardown
		}
		return relaySubmitOK
	case <-rc.ctx.Done():
		// The conn is being torn down (reaper or shutdown). The write goroutine
		// has already exited or is about to, so nothing will drain this job.
		// Fail fast so the caller falls back to another path.
		onFail()
		return relaySubmitTeardown
	default:
		// Queue full: drop the frame (onFail already called) but throttle the
		// WARN — a stalled hop otherwise floods hundreds of identical lines per
		// second and buries the real signal. One WARN per interval per hop.
		rc.throttledDropWarn(hop)
		onFail()
		return relaySubmitQueueFull
	}
}

// throttledDropWarn emits the "queue full, dropping frame" WARN at most once per
// relayPoolDropWarnInterval for this hop, using an atomic timestamp so no mutex
// is needed on the hot Submit path.
func (rc *relayConn) throttledDropWarn(hop peer.ID) {
	now := time.Now().UnixNano()
	prev := atomic.LoadInt64(&rc.lastDropWarn)
	if now-prev > int64(relayPoolDropWarnInterval) &&
		atomic.CompareAndSwapInt64(&rc.lastDropWarn, prev, now) {
		relayLog.Warn("Relay pool write queue full for %s, dropping frame", hop.String())
	}
}

// getOrCreate returns or lazily creates a relayConn for the given hop.
// Returns nil (caller must fast-fail) when hop is a known p2ptap-boot peer:
// those nodes intentionally do not register our overlay-relay protocol and
// instead serve VPN relay through /p2ptap/boot-relay/1.0.0. Probing them here
// would only burn NewStream attempts and emit a misleading WARN.
func (p *relayStreamPool) getOrCreate(hop peer.ID) *relayConn {
	// Admission and WaitGroup.Add share mu with shutdown's closed transition.
	// This also keeps an in-flight Host.Peerstore lookup from overlapping
	// Host.Close: shutdown waits for every admitted lookup before returning.
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.admissionWG.Add(1)
	p.mu.Unlock()
	defer p.admissionWG.Done()

	if isP2ptapBootPeer(p.host, p.node, hop) {
		bootSkippedLogOnce(hop)
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	rc, ok := p.conns[hop]
	if !ok {
		rc = p.startRelayConn(hop)
		p.conns[hop] = rc
	}
	return rc
}

// bootSkippedLogOnce emits at most one debug line per peer when the relay
// pool short-circuits on a p2ptap-boot (the event is otherwise invisible
// because Submit returns silently). The latch uses a sync.Map of atomic
// bools so concurrent first-touch Submits only log once.
func bootSkippedLogOnce(hop peer.ID) {
	v, _ := bootSkippedOnce.LoadOrStore(hop, &atomic.Bool{})
	if v.(*atomic.Bool).CompareAndSwap(false, true) {
		relayLog.Debug("Skipping overlay-relay probe for p2ptap-boot peer %s (it serves VPN relay via /p2ptap/boot-relay/1.0.0; the '/p2ptap/relay/1.0.0 not supported' warn is therefore suppressed)", hop.ShortString())
	}
}

// startRelayConn initializes a relayConn and launches its background write loop.
func (p *relayStreamPool) startRelayConn(hop peer.ID) *relayConn {
	ctx, cancel := context.WithCancel(p.ctx)
	rc := &relayConn{
		peer:    hop,
		host:    p.host,
		ctx:     ctx,
		cancel:  cancel,
		writeCh: make(chan relayJob, relayPoolMaxQueue),
		node:    p.node,
	}
	rc.unhealthy = func() {
		if rc.node != nil {
			rc.node.blacklistOverlayRelay(hop)
		}
	}
	rc.wg.Add(1)
	go rc.writeLoop()
	return rc
}

// shutdown stops the idle reaper and all relay connections. Must be called
// before the host closes.
func (p *relayStreamPool) shutdown() {
	p.shutdownOnce.Do(func() {
		// Close admission under the same mutex used by getOrCreate before
		// cancelling workers or taking the conn snapshot. A Submit racing this
		// point either publishes its conn before the snapshot or is rejected;
		// no writeLoop can be orphaned after shutdown has drained the map.
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		// No Add can happen after closed is set under mu. Drain lookups already
		// admitted before touching the Host or snapshotting the connection map.
		p.admissionWG.Wait()

		// Stop the reaper first so it cannot race a conn teardown while we drain.
		if p.cancel != nil {
			p.cancel()
		}
		p.wg.Wait()

		p.mu.Lock()
		dead := make([]*relayConn, 0, len(p.conns))
		for _, rc := range p.conns {
			dead = append(dead, rc)
		}
		p.conns = make(map[peer.ID]*relayConn)
		p.mu.Unlock()

		// Teardown OUTSIDE the lock: draining queued jobs invokes onFail
		// callbacks that may call back into Submit (getOrCreate takes p.mu).
		// Cancel all writers first so shutdown latency is bounded by the slowest
		// in-flight stream operation, not the sum across every relay peer.
		teardownRelayConns(dead)
	})
}

// closeStream closes the current stream (if any) under the lock.
func (rc *relayConn) closeStream() {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.stream != nil {
		rc.stream.Close()
		rc.stream = nil
	}
}

// writeLoop is the single goroutine that maintains a persistent relay stream.
// It opens the stream, pumps frames from writeCh, and reconnects on failure.
func (rc *relayConn) writeLoop() {
	defer rc.wg.Done()
	defer rc.closeStream()

	backoff := relayPoolReconnectBackoff

	for {
		// Ensure we have a stream open.
		if !rc.ensureStream(&backoff) {
			// Context cancelled, drain remaining jobs.
			rc.drainAll()
			return
		}

		// Pump frames.
		if !rc.pumpFrames(&backoff) {
			// PumpFrames returns false on shutdown. Drain remaining jobs so
			// their onFail callbacks fire (delivering the direct-unicast
			// fallback) and pooled buffers are released.
			rc.drainAll()
			return
		}
		// Stream broke; backoff will grow, reconnect loop continues.
	}
}

// ensureStream opens (or reopens) the relay stream with exponential-ish backoff.
// Returns false only when the context is cancelled.
func (rc *relayConn) ensureStream(backoff *time.Duration) bool {
	for {
		select {
		case <-rc.ctx.Done():
			return false
		default:
		}

		// Circuit-broken by the overlay-relay health monitor (relay stream could
		// not be opened / kept alive). Throttle reconnect attempts to one per TTL
		// instead of hammering NewStream; the blacklist auto-expires and we retry.
		if rc.node != nil && rc.node.isOverlayRelayBlacklisted(rc.peer) {
			rc.drainAll() // hop is circuit-broken: drop queued frames now so they
			// fail fast instead of rotting for the whole TTL and being
			// retried on every (doomed) reconnect attempt.
			select {
			case <-rc.ctx.Done():
				return false
			case <-time.After(overlayRelayBlacklistTTL):
			}
			continue
		}

		// Cap the NewStream call at 3s. Without a deadline, libp2p falls
		// back to its default of 15s, which blocks this writeLoop goroutine
		// (and every queued frame for this hop) for the full dial timeout
		// on each reconnect attempt.
		nsCtx, nsCancel := context.WithTimeout(rc.ctx, 3*time.Second)
		s, err := rc.host.NewStream(nsCtx, rc.peer, OverlayRelayProtocolID)
		nsCancel()
		if err == nil {
			rc.mu.Lock()
			rc.stream = s
			rc.mu.Unlock()
			rc.everStreamed.Store(true)
			*backoff = relayPoolReconnectBackoff // reset backoff on success
			rc.unsupported.Store(false)
			// NOTE: do NOT reset failCount here. A *successful open* only means
			// the stream handshake completed — it says nothing about whether
			// frames can actually be written. In the "peer accepts the stream
			// but never reads" failure mode (the 12D3KooWM9cR... class), NewStream
			// keeps succeeding while every write times out; resetting failCount
			// here would pin the streak at 0 forever and the circuit-breaker
			// would never trip, leaving the hop black-holed and flooding the
			// "write queue full" WARN. failCount is cleared only on a *successful
			// write* (see pumpFrames), the only event proving the hop delivers.
			relayLog.Debug("Relay pool stream established to %s", rc.peer.String())
			return true
		}

		// A "protocols not supported" error is PERMANENT for this peer: it is a
		// pure Circuit Relay v2 node that transits /p2p-circuit but never
		// registers our application-level relay protocol. Retrying it forever
		// only burns the write queue until frames get dropped. Mark the hop so
		// Submit fails fast and the caller falls back to the circuit path.
		// Latch the hop as unsupported so Submit fast-fails, release everything
		// already queued (those frames can never be delivered here), then park
		// on a long retry interval. We deliberately do NOT kill the goroutine:
		// identify may still be in flight, or the peer may be upgraded later,
		// and the periodic re-probe lets the hop recover automatically.
		wait := *backoff
		if isProtocolUnsupported(err) {
			if !rc.unsupported.Swap(true) {
				relayLog.Warn("Relay hop %s does not support %s (circuit-relay-only node); "+
					"falling back to direct/circuit path", rc.peer.String(), OverlayRelayProtocolID)
			}
			rc.drainAll()
			wait = relayPoolUnsupportedRetry
		} else {
			rc.failCount++
			if rc.failCount >= overlayRelayBlacklistMaxFailures && rc.unhealthy != nil {
				// Hop's relay stream could not be opened after repeated attempts
				// — circuit-break it so relayHopForTarget routes around it.
				rc.unhealthy()
			}
			relayLog.Debug("Relay pool stream open to %s failed (backoff=%dms, fails=%d): %v",
				rc.peer.String(), backoff.Milliseconds(), rc.failCount, err)
		}

		timer := time.NewTimer(wait)
		if rc.unsupported.Load() {
			// Parked: keep failing jobs that raced past the latch instead of
			// letting them rot in the queue for the whole re-probe interval.
			if !rc.waitUnsupported(timer) {
				return false
			}
		} else {
			select {
			case <-rc.ctx.Done():
				timer.Stop()
				return false
			case <-timer.C:
			}
		}

		if !rc.unsupported.Load() {
			*backoff *= 2
			if *backoff > 5*time.Second {
				*backoff = 5 * time.Second
			}
		}
	}
}

// waitUnsupported blocks until the re-probe timer fires, immediately failing any
// job that was queued in the window between the last Submit check and the
// unsupported latch. Returns false when the context is cancelled.
func (rc *relayConn) waitUnsupported(timer *time.Timer) bool {
	for {
		select {
		case <-rc.ctx.Done():
			timer.Stop()
			return false
		case job := <-rc.writeCh:
			job.onFail()
		case <-timer.C:
			return true
		}
	}
}

// pumpFrames reads from writeCh and writes to the current stream.
// Returns false on context cancellation, true on stream error (reconnect needed).
func (rc *relayConn) pumpFrames(backoff *time.Duration) bool {
	for {
		select {
		case <-rc.ctx.Done():
			return false
		case job, ok := <-rc.writeCh:
			if !ok {
				return false
			}

			if err := rc.writeFrame(job); err != nil {
				rc.bumpFailure()
				// Stream write failed — mark failed, retry after reconnect.
				rc.mu.Lock()
				if rc.stream != nil {
					rc.stream.Close()
					rc.stream = nil
				}
				rc.mu.Unlock()

				// Reconnect.
				if !rc.ensureStream(backoff) {
					job.onFail()
					continue
				}

				// Retry once after reconnect.
				if err := rc.writeFrame(job); err != nil {
					rc.bumpFailure()
					rc.mu.Lock()
					if rc.stream != nil {
						rc.stream.Close()
						rc.stream = nil
					}
					rc.mu.Unlock()
					job.onFail()
				}
			} else {
				// A successful local write only proves the frame entered the send
				// buffer, NOT that the hop consumed it — in the "peer accepts the
				// stream but never reads" class writes keep succeeding into a full
				// flow-control window then stall, so clearing the streak here would
				// let the circuit-breaker never trip. Only clear when we have
				// independent return-path proof: we recently received a frame back
				// CARRIED BY this hop. Note this must check relayHopRx (hop-as-carrier),
				// not peerRxWithin (hop-as-origin): a pure-forwarding hop that relays
				// remote-cluster traffic back to us never appears as a frame origin,
				// so its peerLastRx stays stale and a peerRxWithin check here would
				// mis-clear (or worse, fail to clear for a genuinely healthy hop).
				if rc.node != nil && rc.node.relayHopRxWithin(rc.peer, relayPoolHealthyRxWindow) {
					rc.failCount = 0
				}
			}
		}
	}
}

// bumpFailure records one consecutive relay-stream failure and trips the hop's
// circuit-breaker once the streak reaches overlayRelayBlacklistMaxFailures. The
// streak is reset to 0 on any successful open/write, so only a PERSISTENTLY dead
// hop is blacklisted — a single transient stall never is.
func (rc *relayConn) bumpFailure() {
	rc.failCount++
	if rc.failCount >= overlayRelayBlacklistMaxFailures && rc.unhealthy != nil {
		rc.unhealthy()
	}
}

// writeFrame writes a single relay job to the current stream.
func (rc *relayConn) writeFrame(job relayJob) error {
	rc.mu.Lock()
	s := rc.stream
	rc.mu.Unlock()

	if s == nil {
		return errStreamNotReady
	}

	_ = s.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err := WriteFrame(s, job.data); err != nil {
		return err
	}
	if job.onSent != nil {
		job.onSent()
	}
	return nil
}

// drainAll drains all pending jobs from the writeCh during shutdown, calling onFail for each.
func (rc *relayConn) drainAll() {
	for {
		select {
		case job := <-rc.writeCh:
			job.onFail()
		default:
			return
		}
	}
}
