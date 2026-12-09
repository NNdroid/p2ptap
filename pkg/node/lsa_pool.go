package node

import (
	"context"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// lsaStreamPool keeps ONE long-lived stream per peer for periodic, low-rate
// control traffic (LSA / Metadata / Echo). Previously broadcastLSA /
// broadcastMetadata / ping-pong opened a brand-new stream for EVERY peer on
// EVERY tick — O(N) NewStream calls per round, which thrashes the transport
// (TCP/QUIC handshake per cycle, libp2p muxed substream churn) and scales
// badly with peer count.
//
// We instead lazily open a persistent stream on first use and reuse it. If the
// peer disconnects or the stream breaks, the holder transparently re-opens on
// the next use. This collapses the periodic storm into zero new streams for
// steady-state peers.
//
// Concurrency model:
//   - The pool is shared by several goroutines that may target the SAME peer
//     stream concurrently (e.g. the LSA broadcast ticker vs. the LSA forwarding
//     path in handleLSAStream; the ping-pong ticker vs. a manual WebUI echo
//     probe). network.Stream.Write/Read is NOT safe for concurrent use, so two
//     goroutines must never touch the same stream at once.
//   - Each peer gets its OWN mutex (writeMu map), so unrelated peers never
//     serialize against each other — only same-peer operations serialize.
//   - Callers that only SEND use Submit; callers that must WRITE-then-READ a
//     response on the same stream use WithStream, which runs the callback while
//     holding that peer's lock so nothing else can interleave on the stream.
type lsaStreamPool struct {
	node *Node

	// mu guards the stream/lock maps and closed state (never held across a blocking NewStream).
	mu       sync.Mutex
	streams  map[peer.ID]network.Stream
	writeMu  map[peer.ID]*lsaPeerLock
	closed   bool // guards stream admission after InvalidateAll begins
	protocol protocol.ID // which control protocol this pool serves
	// openTimeout bounds a cold stream open. Zero falls back to
	// lsaPoolDefaultOpenTimeout; the echo pool overrides it with the probe's
	// own pingPongStreamTimeout so a black-holed peer cannot pin a keepalive
	// probe slot for the full default budget.
	openTimeout time.Duration
}

// lsaPoolDefaultOpenTimeout is the cold-open budget for control streams. It
// used to be a hardcoded 15s inside openLocked; naming it makes the per-pool
// override contract explicit.
const lsaPoolDefaultOpenTimeout = 15 * time.Second

func newLSAStreamPool(n *Node, proto protocol.ID) *lsaStreamPool {
	return &lsaStreamPool{
		node:     n,
		streams:  make(map[peer.ID]network.Stream),
		writeMu:  make(map[peer.ID]*lsaPeerLock),
		protocol: proto,
	}
}

// lsaPeerLock is a reference-counted per-peer lock. refs includes holders,
// waiters, and lifecycle callbacks that have pinned the entry. Idle entries
// are removed so churn through transient peers cannot grow writeMu forever.
type lsaPeerLock struct {
	mu   sync.Mutex
	refs int
}

// pinPeerLockLocked returns a pinned lock entry. Caller must hold p.mu.
func (p *lsaStreamPool) pinPeerLockLocked(target peer.ID) *lsaPeerLock {
	m := p.writeMu[target]
	if m == nil {
		m = &lsaPeerLock{}
		p.writeMu[target] = m
	}
	m.refs++
	return m
}

func (p *lsaStreamPool) acquirePeerLock(target peer.ID) *lsaPeerLock {
	p.mu.Lock()
	m := p.pinPeerLockLocked(target)
	p.mu.Unlock()
	m.mu.Lock()
	return m
}

// releasePeerLockRef drops a pin without unlocking the peer mutex.
func (p *lsaStreamPool) releasePeerLockRef(target peer.ID, m *lsaPeerLock) {
	p.mu.Lock()
	m.refs--
	if m.refs == 0 && p.writeMu[target] == m {
		delete(p.writeMu, target)
	}
	p.mu.Unlock()
}

// releasePeerLock releases a held mutex and then drops its map reference.
func (p *lsaStreamPool) releasePeerLock(target peer.ID, m *lsaPeerLock) {
	m.mu.Unlock()
	p.releasePeerLockRef(target, m)
}

// Submit sends data to the given peer over its persistent stream. It returns
// true if the data was sent, false if the peer is unreachable after a reconnect
// attempt. The peer's lock is held for the whole send so no other goroutine can
// interleave on the same stream.
func (p *lsaStreamPool) Submit(target peer.ID, data []byte) bool {
	if p == nil {
		return false
	}
	m := p.acquirePeerLock(target)
	defer p.releasePeerLock(target, m)

	s := p.getOrOpenLocked(target)
	if s == nil {
		return false
	}
	if err := WriteFrame(s, data); err != nil {
		// Stream died mid-flight — drop it and try one reconnect.
		p.closeLocked(target)
		s = p.openLocked(target)
		if s == nil {
			return false
		}
		if err := WriteFrame(s, data); err != nil {
			p.closeLocked(target)
			return false
		}
	}
	return true
}

// WithStream obtains the peer's persistent stream and invokes fn while holding
// that peer's lock, so fn can safely WriteFrame AND ReadFrame a response on the
// same stream without another goroutine interleaving. fn must NOT call back into
// Submit/Invalidate/WithStream for the same peer (would deadlock). It should
// return a non-nil error to signal the stream is broken; WithStream then drops
// the cached stream so the next use re-opens.
func (p *lsaStreamPool) WithStream(target peer.ID, fn func(s network.Stream) error) bool {
	if p == nil {
		return false
	}
	m := p.acquirePeerLock(target)
	defer p.releasePeerLock(target, m)

	s := p.getOrOpenLocked(target)
	if s == nil {
		return false
	}
	if err := fn(s); err != nil {
		p.closeLocked(target)
		return false
	}
	return true
}

// getOrOpenLocked returns the cached stream or opens a new one. Caller MUST hold
// the peer's per-peer lock (via Submit/WithStream) — never called unlocked.
//
// The per-peer lock serializes operations on ONE peer's stream, but the streams
// map is shared across ALL peers, so every map access must additionally take mu
// (otherwise two different peers racing here = concurrent map write panic).
func (p *lsaStreamPool) getOrOpenLocked(target peer.ID) network.Stream {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	s, ok := p.streams[target]
	p.mu.Unlock()
	if ok {
		return s
	}
	return p.openLocked(target)
}

func (p *lsaStreamPool) openLocked(target peer.ID) network.Stream {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return nil
	}
	// Unified control-stream opener: prefer a direct connection, then an
	// overlay-relay hop (relay-ctrl tunnel), then the boot circuit relay. This
	// replaces the previous direct-then-circuit split so an LSA/Meta sync with a
	// peer reachable ONLY through another peer (e.g. A ↔ C via relay B) converges
	// instead of being abandoned. The relay-only fast-path's "skip the doomed
	// 10s direct dial" property is preserved: openControlStream only attempts a
	// direct NewStream when the peer IS directly connected, and otherwise goes
	// straight to the relay hop / circuit.
	// Use n.ctx so the stream open is cancelled when the node shuts down.
	// context.Background() kept streams open long after Node.Close() returned,
	// leaking goroutines and racing with Invalidate on the dead stream.
	openTimeout := p.openTimeout
	if openTimeout <= 0 {
		openTimeout = lsaPoolDefaultOpenTimeout
	}
	ctx, cancel := context.WithTimeout(p.node.ctx, openTimeout)
	defer cancel()
	s, err := p.node.openControlStream(ctx, target, p.protocol)
	if err != nil {
		log.Debug("stream open to %s (%s) failed: %v", target.ShortString(), p.protocol, err)
		return nil
	}
	if !p.cacheLocked(target, s) {
		return nil
	}
	return s
}

// cacheLocked stores a freshly opened stream unless shutdown has closed
// admission. A stream that loses this race is reset so it cannot outlive the
// pool after InvalidateAll has taken its final snapshot. Caller must NOT hold mu.
func (p *lsaStreamPool) cacheLocked(target peer.ID, s network.Stream) bool {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = s.Reset()
		return false
	}
	p.streams[target] = s
	p.mu.Unlock()
	return true
}

func (p *lsaStreamPool) closeLocked(target peer.ID) {
	p.mu.Lock()
	s, ok := p.streams[target]
	if ok {
		delete(p.streams, target)
	}
	p.mu.Unlock()
	if ok {
		s.Close()
	}
}

// closeStreamIfCurrent removes a cached stream only if it is still the stream
// observed by the caller. A connection-disconnect callback may wait for the
// peer lock while another operation replaces the stream; closing by peer ID
// alone would then tear down the healthy replacement.
func (p *lsaStreamPool) closeStreamIfCurrent(target peer.ID, expected network.Stream) {
	p.mu.Lock()
	current := p.streams[target]
	if current == expected {
		delete(p.streams, target)
	}
	p.mu.Unlock()
	if current == expected {
		_ = expected.Close()
	}
}

// Invalidate drops any cached stream for a peer (e.g. on disconnect) so the next
// use re-opens cleanly. Serialized with the peer's own lock.
func (p *lsaStreamPool) Invalidate(target peer.ID) {
	if p == nil {
		return
	}
	p.mu.Lock()
	m := p.writeMu[target]
	s := p.streams[target]
	if m == nil && s != nil {
		m = &lsaPeerLock{}
		p.writeMu[target] = m
	}
	if m != nil {
		m.refs++
	}
	p.mu.Unlock()
	if m == nil {
		return
	}
	if !tryLockTimeout(&m.mu, peerInvalidateWaitTimeout) {
		// The lock owner is parked inside a stream operation (WriteFrame /
		// WithStream fn → ReadFrame) that never returns — on shutdown this is
		// the documented case where host.Close timed out and left the cached
		// stream (often a relay-ctrl tunnel) alive. Taking m.Lock() would
		// block InvalidateAll — and thus Node.Close — FOREVER (Android's stop
		// button hanging on "STOPPING" was this exact deadlock). Close the
		// cached stream from under the owner instead: stream Close is safe
		// cross-goroutine and turns the parked read/write into an error, so
		// the owner returns and releases m on its own.
		//
		// Remove only the stream observed when this invalidation began. A
		// replacement installed while waiting belongs to a later operation and
		// must remain open.
		if s != nil {
			p.closeStreamIfCurrent(target, s)
		}
		p.releasePeerLockRef(target, m)
		return
	}
	if s != nil {
		p.closeStreamIfCurrent(target, s)
	}
	p.releasePeerLock(target, m)
}

// DropConnStreams drops the peer's cached control stream only if it is pinned to
// the transport that just closed, and reports whether anything was dropped.
// DisconnectedF uses it instead of Invalidate: Invalidate would force-close a
// control stream that is still riding a surviving connection, and the pooled
// streams self-heal only when a send fails, so a quiet control plane would
// otherwise keep a stream on a dead transport indefinitely. The peer-mutex
// timeout path mirrors Invalidate.
func (p *lsaStreamPool) DropConnStreams(target peer.ID, deadConn network.Conn) bool {
	if p == nil || deadConn == nil {
		return false
	}
	p.mu.Lock()
	m := p.writeMu[target]
	s := p.streams[target]
	if s != nil {
		if m == nil {
			m = &lsaPeerLock{}
			p.writeMu[target] = m
		}
		m.refs++
	}
	p.mu.Unlock()
	if s == nil {
		return false
	}
	sc := s.Conn()
	if sc == nil || sc.RemotePeer() != target {
		p.releasePeerLockRef(target, m)
		return false
	}
	// Logical boot-relay streams have no physical remote multiaddr and must
	// survive unrelated transport disconnect notifications.
	streamAddr := sc.RemoteMultiaddr()
	deadAddr := deadConn.RemoteMultiaddr()
	if streamAddr == nil || deadAddr == nil || streamAddr.String() != deadAddr.String() {
		p.releasePeerLockRef(target, m)
		return false
	}
	if !tryLockTimeout(&m.mu, peerInvalidateWaitTimeout) {
		p.closeStreamIfCurrent(target, s)
		p.releasePeerLockRef(target, m)
		return true
	}
	p.closeStreamIfCurrent(target, s)
	p.releasePeerLock(target, m)
	return true
}

const (
	// peerInvalidateWaitTimeout bounds how long Invalidate waits for a busy
	// peer mutex before force-closing the stream underneath its owner. It
	// only elapses on the pathological parked-stream path.
	peerInvalidateWaitTimeout = 2 * time.Second
)

// tryLockTimeout spins (20ms) acquiring m with an upper bound.
func tryLockTimeout(m *sync.Mutex, d time.Duration) bool {
	if m.TryLock() {
		return true
	}
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		if m.TryLock() {
			return true
		}
	}
	return false
}

// InvalidateAll closes every cached stream (used on node shutdown).
func (p *lsaStreamPool) InvalidateAll() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	targets := make([]peer.ID, 0, len(p.streams))
	for id := range p.streams {
		targets = append(targets, id)
	}
	p.mu.Unlock()
	for _, id := range targets {
		p.Invalidate(id)
	}
}
