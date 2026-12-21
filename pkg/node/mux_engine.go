package node

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	mux "p2ptap/pkg/mux"
)

// muxEngine is the unified multiplexer for the control channel. It replaces
// the three separate lsaStreamPool instances (lsaPool, metaPool, echoPool)
// with a single engine that multiplexes all control protocols onto one stream
// per peer. Fire-and-forget protocols (LSA, TapProbeAck) use Send; request/
// response protocols (Meta, Echo, SeqSync) use SendRecv.
type muxEngine struct {
	node *Node

	mu      sync.Mutex
	streams map[peer.ID]network.Stream
	writeMu map[peer.ID]*peerWriteLock
	closed  bool // guards outbound stream admission after InvalidateAll begins

	sessionsMu sync.Mutex
	sessions   map[uint32]*muxSession

	nextReqID atomic.Uint32

	// inflightStreams counts concurrently-handled inbound mux streams (control
	// and data together). Both handlers are registered as libp2p stream
	// handlers and this node runs a NullResourceManager, so there is no
	// stream-count backstop anywhere else: a peer can open as many streams as
	// it likes, and each one pins a goroutine plus a watchdog goroutine plus a
	// 1 MiB (control) or 66 KiB (data) read buffer until the peer closes. The
	// cap is resource discipline, not an authentication control — it follows
	// the relayCtrlInflight pattern.
	inflightStreams atomic.Int64

	// inflightDataFrames bounds the number of accepted-but-unfinished data
	// frames (queued + running). Each forked handler runs the full
	// decrypt → dedup → ACL → MAC learn → TAP pipeline, so an unbounded fork
	// rate is an unbounded CPU budget handed to any connected peer.
	inflightDataFrames atomic.Int64

	// inflightControlHandlers bounds request-handler goroutines spawned by
	// inbound control frames. A single long-lived control stream can carry an
	// arbitrary number of requests, so the stream cap alone is not a bound on
	// goroutine growth.
	inflightControlHandlers atomic.Int64

	// handlerMu serializes handler admission with shutdown. It ensures no
	// WaitGroup Add can race with the shutdown Wait after admission is closed.
	handlerMu     sync.Mutex
	handlersClosed bool
	handlerWG     sync.WaitGroup

	// Control stream readers (both inbound and outbound) are tracked so
	// shutdown can wait for their read loops after resetting their streams.
	// Admission and WaitGroup.Add are serialized with shutdown.
	controlStreamMu      sync.Mutex
	controlStreamsClosed bool
	controlStreamWG      sync.WaitGroup

	// Data frames are processed synchronously by each stream reader to
	// preserve wire order. Independent streams run concurrently.
	//
	// dataStreamMu serializes inbound data-stream admission with shutdown.
	// Once dataStreamsClosed is set, no further WaitGroup.Add is possible.
	dataStreamMu     sync.Mutex
	dataStreamsClosed bool
	dataStreamWG     sync.WaitGroup
}

// muxInflightStreamsMax caps concurrent inbound mux streams per node. Well
// above any plausible mesh size (streams are per connection, not per frame);
// a refusal above it costs an attacker a reset rather than a pinned buffer.
const muxInflightStreamsMax = 1024

// muxInflightDataFramesMax caps concurrent data-channel frame handlers
// across independent streams. Frames within each stream are processed in
// order; this limit bounds aggregate work across peers.
const muxInflightDataFramesMax = 1024

// muxInflightControlHandlersMax caps concurrent control protocol handlers
// across all peers. Excess requests are dropped; request/response callers
// observe their normal timeout and can retry without unbounded goroutine growth.
const muxInflightControlHandlersMax = 1024

func newMuxEngine(n *Node) *muxEngine {
	return &muxEngine{
		node:     n,
		streams:  make(map[peer.ID]network.Stream),
		writeMu:  make(map[peer.ID]*peerWriteLock),
		sessions: make(map[uint32]*muxSession),
	}
}

// peerWriteLock serializes operations for one peer. refs includes callers
// that hold or wait for mu; idle entries are removed to bound memory under
// repeated peer churn.
const muxCleanupLockTimeout = 100 * time.Millisecond

type peerWriteLock struct {
	mu   sync.Mutex
	refs int
}

// acquirePeerLock pins an entry before waiting for its mutex. A waiter therefore
// prevents the entry from being deleted and replaced by a second mutex.
func (e *muxEngine) pinPeerLock(target peer.ID) *peerWriteLock {
	e.mu.Lock()
	m := e.writeMu[target]
	if m == nil {
		m = &peerWriteLock{}
		e.writeMu[target] = m
	}
	m.refs++
	e.mu.Unlock()
	return m
}

func (e *muxEngine) acquirePeerLock(target peer.ID) *peerWriteLock {
	m := e.pinPeerLock(target)
	m.mu.Lock()
	return m
}

// acquirePeerLockContext pins the per-peer lock before waiting, preserving the
// single-lock-per-peer invariant while allowing request deadlines and node
// shutdown to cancel lock contention.
func (e *muxEngine) acquirePeerLockContext(ctx context.Context, target peer.ID) (*peerWriteLock, error) {
	m := e.pinPeerLock(target)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			e.releasePeerLockRef(target, m)
			return nil, err
		}
		if m.mu.TryLock() {
			return m, nil
		}
		select {
		case <-ctx.Done():
			e.releasePeerLockRef(target, m)
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

// releasePeerLock releases a held mutex and drops its map reference.
func (e *muxEngine) releasePeerLock(target peer.ID, m *peerWriteLock) {
	m.mu.Unlock()
	e.releasePeerLockRef(target, m)
}

// releasePeerLockRef drops a reference for a caller that did not acquire mu,
// such as invalidation whose bounded lock attempt timed out.
func (e *muxEngine) releasePeerLockRef(target peer.ID, m *peerWriteLock) {
	e.mu.Lock()
	m.refs--
	if m.refs == 0 && e.writeMu[target] == m {
		delete(e.writeMu, target)
	}
	e.mu.Unlock()
}

func (e *muxEngine) getOrOpenLocked(ctx context.Context, target peer.ID) network.Stream {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	s, ok := e.streams[target]
	e.mu.Unlock()
	if ok {
		return s
	}

	s, err := e.node.openControlStream(ctx, target, mux.ControlProtocolID)
	if err != nil {
		log.Debug("mux stream open to %s failed: %v", target.ShortString(), err)
		return nil
	}

	if !e.cacheStream(target, s) {
		return nil
	}
	return s
}

// cacheStream publishes an outbound stream only while the engine is accepting
// new streams. If shutdown wins the race with an in-flight open, reset the
// unpublishable stream instead of letting it escape InvalidateAll's snapshot.
func (e *muxEngine) cacheStream(target peer.ID, s network.Stream) bool {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		_ = s.Reset()
		return false
	}
	e.streams[target] = s
	e.mu.Unlock()
	go e.handleStream(s, target)
	return true
}

// handleControlStream is the stream handler for /p2ptap/ctrl/1.0.0.
// It reads mux frames and dispatches them to protocol handlers.
func (e *muxEngine) handleControlStream(s network.Stream) {
	from := s.Conn().RemotePeer()
	e.handleStream(s, from)
}

// admitControlStream reserves one control-stream lifecycle slot. The
// admission mutex prevents WaitGroup.Add from racing with shutdown Wait.
func (e *muxEngine) admitControlStream() bool {
	e.controlStreamMu.Lock()
	defer e.controlStreamMu.Unlock()
	if e.controlStreamsClosed {
		return false
	}
	e.controlStreamWG.Add(1)
	return true
}

// stopControlStreams permanently closes control-stream admission.
func (e *muxEngine) stopControlStreams() {
	e.controlStreamMu.Lock()
	e.controlStreamsClosed = true
	e.controlStreamMu.Unlock()
}

// waitControlStreams waits for all control stream readers admitted before shutdown.
func (e *muxEngine) waitControlStreams() {
	e.controlStreamWG.Wait()
}

// handleStream reads mux frames from a mux stream and dispatches them to
// protocol handlers. It serves both directions: streams the node dialed
// (getOrOpenLocked) and streams a peer opened at us (handleControlStream).
func (e *muxEngine) handleStream(s network.Stream, from peer.ID) {
	if !e.admitControlStream() {
		_ = s.Reset()
		_ = s.Close()
		return
	}
	defer e.controlStreamWG.Done()
	defer s.Close()
	if e.inflightStreams.Add(1) > muxInflightStreamsMax {
		e.inflightStreams.Add(-1)
		log.Debug("mux: inflight stream cap (%d) reached; refusing stream from %s", muxInflightStreamsMax, from.ShortString())
		_ = s.Reset()
		return
	}
	defer e.inflightStreams.Add(-1)

	defer func() {
		if r := recover(); r != nil {
			log.Error("mux handleStream panic (from %s): %v", from.ShortString(), r)
		}
		// A stream reader is the only producer for its sessions. When the
		// stream ends, retire every request waiting on it and close its
		// response channel so callers fail immediately instead of waiting for
		// their individual request deadlines.
		e.sessionsMu.Lock()
		for reqID, sess := range e.sessions {
			if sess.stream == s {
				delete(e.sessions, reqID)
				close(sess.respCh)
			}
		}
		e.sessionsMu.Unlock()

		e.mu.Lock()
		if cur := e.streams[from]; cur == s {
			delete(e.streams, from)
		}
		e.mu.Unlock()
	}()
	// Reset on node shutdown, matching handleDataStream. The control channel is
	// idle between events by design (LSA/Meta updates arrive on their own
	// cadence, with no heartbeat), so no read deadline is set here — one would
	// tear down healthy idle streams. Without the ctx.Done reset, however, a
	// stream whose peer vanished silently pins this goroutine and its reusable
	// read scratch until the node's own shutdown tears the host down.
	if n := e.node; n.ctx != nil {
		streamDone := make(chan struct{})
		defer close(streamDone)
		go func() {
			select {
			case <-n.ctx.Done():
				_ = s.Reset()
			case <-streamDone:
			}
		}()
	}
	// Most control frames fit in a small scratch buffer. mux.ReadFrameGrow enforces
	// the full 1 MiB protocol limit and uses a temporary allocation for a jumbo
	// frame, without retaining that allocation for the lifetime of this stream.
	const muxControlReadBufferLen = 16 << 10
	buf := make([]byte, muxControlReadBufferLen)

	for {
		tag, dir, reqID, payload, err := mux.ReadFrameGrow(s, buf)
		if err != nil {
			return
		}

		switch dir {
		case mux.DirRequest, mux.DirBroadcast:
			// Resolve the tag and reserve a handler slot before copying payload.
			// Unknown tags and requests rejected by the global fanout cap should
			// not allocate a second copy of an attacker-controlled frame.
			e.dispatch(from, tag, s, reqID, payload)

		case mux.DirResponse:
			e.sessionsMu.Lock()
			sess := e.sessions[reqID]
			if sess != nil {
				if sess.stream != s || sess.tag != tag {
					// A DirResponse is routed by reqID alone otherwise. reqID is a
					// single global atomic counter starting at 1, so an inbound
					// peer can open one stream and spray low reqIDs; unknown ones
					// are dropped silently, and a hit delivers its payload as our
					// own answer to a live SendRecv. Meta responses are not
					// authenticated downstream (meta.go checks only an embedded
					// length) and feed learnMACFromMeta / RegisterIPMAC /
					// processSubnetRoutes plus a GARP straight into the local LAN.
					// A legitimate reply always arrives on the stream the request
					// went out on, carrying the request's tag. Do not retire the
					// legitimate session when rejecting a forged response: the
					// peer that sent this frame does not own that session.
					log.Warn("mux: dropping forged response reqID=%d tag=%d on stream %s from %s",
						reqID, tag, sess.stream.ID(), from.ShortString())
				} else {
					// Retire and deliver under the same lock. Otherwise a timeout
					// can observe the missing map entry in the gap between delete
					// and channel send, misclassify a completed response as lost,
					// and close a healthy shared stream.
					delete(e.sessions, reqID)
					select {
					case sess.respCh <- append([]byte(nil), payload...):
					default:
					}
				}
			}
			e.sessionsMu.Unlock()
		}
	}
}

// dispatch calls the protocol handler for a mux tag. Each handler runs in
// its own goroutine with a recover() guard so a panic in one handler does
// not kill the process.
func (e *muxEngine) admitControlHandler(from peer.ID, tag uint8) bool {
	// Admission and WaitGroup.Add share the shutdown mutex. Once stopHandlers
	// closes admission, waitHandlers can safely Wait without an Add-after-zero
	// race from a stream reader that was already dispatching.
	e.handlerMu.Lock()
	defer e.handlerMu.Unlock()
	if e.handlersClosed {
		return false
	}
	if e.inflightControlHandlers.Add(1) > muxInflightControlHandlersMax {
		e.inflightControlHandlers.Add(-1)
		log.Warn("mux: control handler cap (%d) reached; dropping tag=%d from %s",
			muxInflightControlHandlersMax, tag, from.ShortString())
		return false
	}
	e.handlerWG.Add(1)
	return true
}

// runAdmittedControlHandler starts a handler whose slot and WaitGroup entry
// have already been reserved by admitControlHandler.
func (e *muxEngine) runAdmittedControlHandler(from peer.ID, tag uint8, handler func()) {
	go func() {
		defer e.handlerWG.Done()
		defer e.inflightControlHandlers.Add(-1)
		defer func() {
			if r := recover(); r != nil {
				log.Error("mux dispatch panic (tag=%d, from=%s): %v", tag, from.ShortString(), r)
			}
		}()
		handler()
	}()
}

func (e *muxEngine) launchControlHandler(from peer.ID, tag uint8, handler func()) bool {
	if !e.admitControlHandler(from, tag) {
		return false
	}
	e.runAdmittedControlHandler(from, tag, handler)
	return true
}

// stopHandlers prevents new control handlers from being admitted. Call it
// immediately after cancelling the node context, before shutdown begins waiting.
func (e *muxEngine) stopHandlers() {
	e.handlerMu.Lock()
	e.handlersClosed = true
	e.handlerMu.Unlock()
}

// waitHandlers waits for every handler admitted before stopHandlers.
func (e *muxEngine) waitHandlers() {
	e.handlerWG.Wait()
}

// dispatch calls the protocol handler for a mux tag. Handler goroutines are
// globally bounded because a peer can send unlimited requests over one stream;
// the inbound stream cap alone does not constrain per-stream request fan-out.
func (e *muxEngine) dispatch(from peer.ID, tag uint8, stream network.Stream, reqID uint32, payload []byte) {
	var handler func(network.Stream)
	switch tag {
	case mux.TagSeqSync:
		handler = e.node.handleSeqSync
	case mux.TagLSA:
		handler = e.node.handleLSAStream
	case mux.TagMeta:
		handler = e.node.handleMetaStream
	case mux.TagEcho:
		handler = e.node.handleEcho
	case mux.TagTapProbeAck:
		handler = e.node.handleTapProbeAck
	case mux.TagRelayCtrl:
		handler = e.node.handleRelayCtrl
	default:
		log.Warn("mux: no handler for tag %d (from %s)", tag, from.ShortString())
		return
	}

	// Reserve capacity before copying payload. A peer can send frames up to
	// MaxPayloadLen; when the global handler cap is full, rejecting the frame
	// without a second 1 MiB allocation keeps memory pressure bounded.
	if !e.admitControlHandler(from, tag) {
		return
	}
	sess := &muxSession{
		tag:     tag,
		reqID:   reqID,
		stream:  stream,
		request: append([]byte(nil), payload...),
		respCh:  make(chan []byte, 1),
	}
	ms := &muxStream{sess: sess}
	wrapped := &logicalPeerStream{Stream: ms, logical: from}
	e.runAdmittedControlHandler(from, tag, func() { handler(wrapped) })
}

// Send sends a fire-and-forget mux frame (no response expected).
func (e *muxEngine) Send(target peer.ID, tag uint8, payload []byte) bool {
	if e == nil {
		return false
	}
	m := e.acquirePeerLock(target)
	defer e.releasePeerLock(target, m)

	ctx, cancel := context.WithTimeout(e.node.ctx, 15*time.Second)
	defer cancel()
	s := e.getOrOpenLocked(ctx, target)
	if s == nil {
		return false
	}
	if _, err := mux.WriteFrame(s, tag, mux.DirBroadcast, 0, payload); err != nil {
		// closeLocked removed the stale entry, so getOrOpenLocked opens a fresh
		// stream — and starts its reader, which is the whole point of using it
		// here rather than dialling the stream directly.
		e.closeLocked(target)
		s = e.getOrOpenLocked(ctx, target)
		if s == nil {
			return false
		}
		if _, err := mux.WriteFrame(s, tag, mux.DirBroadcast, 0, payload); err != nil {
			e.closeLocked(target)
			return false
		}
	}
	return true
}

// SendRecv sends a request mux frame and waits for a matching response.
func (e *muxEngine) SendRecv(target peer.ID, tag uint8, payload []byte, timeout time.Duration) ([]byte, error) {
	resp, _, err := e.SendRecvWithPath(target, tag, payload, timeout)
	return resp, err
}

// SendRecvWithPath performs SendRecv and returns the physical transport path
// used by the exact stream that carried the request and response. The path is
// intentionally the stream's RemoteMultiaddr: callers must not infer liveness
// for sibling connections or synthetic overlay paths from a peer-level echo.
func (e *muxEngine) SendRecvWithPath(target peer.ID, tag uint8, payload []byte, timeout time.Duration) ([]byte, string, error) {
	if e == nil {
		return nil, "", fmt.Errorf("mux engine is nil")
	}
	// Serialize only stream acquisition and the frame write. Waiting for a
	// response while holding this mutex blocks every other control request to
	// this peer (including SeqSync and LSA) behind one slow Echo/Meta request.
	ctx, cancel := context.WithTimeout(e.node.ctx, timeout)
	defer cancel()
	m, lockErr := e.acquirePeerLockContext(ctx, target)
	if lockErr != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, "", fmt.Errorf("mux: request timeout (tag=%d, target=%s): %w", tag, target.ShortString(), ctx.Err())
		}
		return nil, "", lockErr
	}
	s := e.getOrOpenLocked(ctx, target)
	if s == nil {
		e.releasePeerLock(target, m)
		return nil, "", fmt.Errorf("mux: cannot open stream to %s", target.ShortString())
	}

	reqID := e.nextReqID.Add(1)
	sess := &muxSession{
		tag:    tag,
		reqID:  reqID,
		stream: s,
		respCh: make(chan []byte, 1),
	}
	e.sessionsMu.Lock()
	e.sessions[reqID] = sess
	e.sessionsMu.Unlock()

	removeSession := func() {
		e.sessionsMu.Lock()
		delete(e.sessions, reqID)
		e.sessionsMu.Unlock()
	}
	if _, err := mux.WriteFrame(s, tag, mux.DirRequest, reqID, payload); err != nil {
		removeSession()
		// A failed write means this cached stream cannot be trusted. Use an
		// identity check so a concurrently replaced stream is never removed.
		e.closeStreamIfCurrent(target, s)
		e.releasePeerLock(target, m)
		return nil, "", fmt.Errorf("mux: write request (tag=%d, target=%s): %w", tag, target.ShortString(), err)
	}
	e.releasePeerLock(target, m)

	select {
	case resp, ok := <-sess.respCh:
		if !ok {
			return nil, "", fmt.Errorf("mux: stream closed while waiting for response (tag=%d, target=%s)", tag, target.ShortString())
		}
		removeSession()
		return resp, muxStreamPath(s), nil
	case <-ctx.Done():
		// Linearize timeout cleanup against response delivery. A valid response
		// is removed from the map and placed on respCh while holding sessionsMu;
		// taking this lock before removing the session therefore tells us
		// whether the response won the race. Preserve it even if select chose
		// ctx.Done while both cases became ready together. Cleanup lock
		// acquisition is separately bounded: the request deadline has already
		// expired, so reusing ctx here would fail immediately, while an
		// unconditional Lock could make timeout handling block forever.
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), muxCleanupLockTimeout)
		m, cleanupLockErr := e.acquirePeerLockContext(cleanupCtx, target)
		cleanupCancel()
		e.sessionsMu.Lock()
		delete(e.sessions, reqID)
		var lateResp []byte
		gotLateResp := false
		streamClosed := false
		select {
		case resp, respOK := <-sess.respCh:
			lateResp = resp
			gotLateResp = respOK
			streamClosed = !respOK
		default:
		}
		pending := false
		if cleanupLockErr == nil {
			for _, other := range e.sessions {
				if other.stream == s {
					pending = true
					break
				}
			}
		}
		e.sessionsMu.Unlock()
		if gotLateResp {
			if cleanupLockErr == nil {
				e.releasePeerLock(target, m)
			}
			return lateResp, muxStreamPath(s), nil
		}
		if streamClosed {
			if cleanupLockErr == nil {
				e.releasePeerLock(target, m)
			}
			return nil, "", fmt.Errorf("mux: stream closed while waiting for response (tag=%d, target=%s)", tag, target.ShortString())
		}
		// Only invalidate the cached stream when we acquired the peer lock;
		// otherwise a concurrent request may be using it. Session removal is
		// still completed under sessionsMu even when lock cleanup times out.
		if cleanupLockErr == nil {
			if !pending {
				e.closeStreamIfCurrent(target, s)
			}
			e.releasePeerLock(target, m)
		}

		if ctx.Err() == context.DeadlineExceeded {
			return nil, "", fmt.Errorf("mux: request timeout (tag=%d, target=%s): %w", tag, target.ShortString(), ctx.Err())
		}
		return nil, "", ctx.Err()
	}
}


// muxStreamPath returns the remote transport address for a stream, or an
// empty key when the stream has no usable connection metadata.
func muxStreamPath(s network.Stream) string {
	if s == nil || s.Conn() == nil || s.Conn().RemoteMultiaddr() == nil {
		return ""
	}
	return s.Conn().RemoteMultiaddr().String()
}

func (e *muxEngine) closeLocked(target peer.ID) {
	e.mu.Lock()
	s, ok := e.streams[target]
	if ok {
		delete(e.streams, target)
	}
	e.mu.Unlock()
	if ok {
		s.Close()
	}
}

// closeStreamIfCurrent removes a cached stream only when it is still the
// stream whose operation failed. A replacement installed by another lifecycle
// path must not be closed by a late timeout from the old stream.
func (e *muxEngine) closeStreamIfCurrent(target peer.ID, expected network.Stream) {
	e.mu.Lock()
	current := e.streams[target]
	if current == expected {
		delete(e.streams, target)
	}
	e.mu.Unlock()
	if current == expected {
		_ = expected.Close()
	}
}

func (e *muxEngine) Invalidate(target peer.ID) {
	if e == nil {
		return
	}
	e.mu.Lock()
	m := e.writeMu[target]
	if m == nil {
		m = &peerWriteLock{}
		e.writeMu[target] = m
	}
	// Capture the stream associated with this invalidation event. If the
	// peer-lock wait expires while its owner is recovering and installs a
	// replacement, cleanup must not close that newer stream.
	s := e.streams[target]
	m.refs++
	e.mu.Unlock()

	if !tryLockTimeout(&m.mu, peerInvalidateWaitTimeout) {
		if s != nil {
			e.closeStreamIfCurrent(target, s)
		}
		e.releasePeerLockRef(target, m)
		return
	}
	if s != nil {
		e.closeStreamIfCurrent(target, s)
	}
	e.releasePeerLock(target, m)
}

func (e *muxEngine) DropConnStreams(target peer.ID, deadConn network.Conn) bool {
	if e == nil || deadConn == nil {
		return false
	}
	e.mu.Lock()
	s := e.streams[target]
	m := e.writeMu[target]
	if s != nil {
		if m == nil {
			m = &peerWriteLock{}
			e.writeMu[target] = m
		}
		m.refs++
	}
	e.mu.Unlock()
	if s == nil {
		return false
	}
	sc := s.Conn()
	if sc == nil || sc.RemotePeer() != target {
		e.releasePeerLockRef(target, m)
		return false
	}
	// Logical boot-relay streams intentionally expose no physical multiaddr.
	streamAddr := sc.RemoteMultiaddr()
	deadAddr := deadConn.RemoteMultiaddr()
	if streamAddr == nil || deadAddr == nil || streamAddr.String() != deadAddr.String() {
		e.releasePeerLockRef(target, m)
		return false
	}
	if !tryLockTimeout(&m.mu, peerInvalidateWaitTimeout) {
		// The stream may have been replaced while we waited for the peer lock.
		// Only drop the exact stream whose connection was reported closed.
		e.closeStreamIfCurrent(target, s)
		e.releasePeerLockRef(target, m)
		return true
	}
	defer e.releasePeerLock(target, m)
	e.closeStreamIfCurrent(target, s)
	return true
}

// admitDataStream reserves one data-stream lifecycle slot. The admission
// mutex makes WaitGroup.Add mutually exclusive with stopDataStreams.
func (e *muxEngine) admitDataStream() bool {
	e.dataStreamMu.Lock()
	defer e.dataStreamMu.Unlock()
	if e.dataStreamsClosed {
		return false
	}
	e.dataStreamWG.Add(1)
	return true
}

// stopDataStreams permanently closes inbound data-stream admission. Call it
// immediately after cancelling the node context, before shutdown waits begin.
func (e *muxEngine) stopDataStreams() {
	e.dataStreamMu.Lock()
	e.dataStreamsClosed = true
	e.dataStreamMu.Unlock()
}

// waitDataStreams waits for every data stream admitted before stopDataStreams.
func (e *muxEngine) waitDataStreams() {
	e.dataStreamWG.Wait()
}

// handleDataStream is the stream handler for /p2ptap/data/1.0.0.
// It reads data mux frames and dispatches them by kind.
func (e *muxEngine) handleDataStream(s network.Stream) {
	if !e.admitDataStream() {
		_ = s.Reset()
		_ = s.Close()
		return
	}
	defer e.dataStreamWG.Done()
	defer s.Close()
	from := s.Conn().RemotePeer()
	if e.inflightStreams.Add(1) > muxInflightStreamsMax {
		e.inflightStreams.Add(-1)
		log.Debug("mux data: inflight stream cap (%d) reached; refusing stream from %s", muxInflightStreamsMax, from.ShortString())
		_ = s.Reset()
		return
	}
	defer e.inflightStreams.Add(-1)
	defer func() {
		if r := recover(); r != nil {
			log.Error("mux handleDataStream panic (from %s): %v", from.ShortString(), r)
		}
	}()
	// Reset on node shutdown, matching handleStream/handleRelayStream. An idle
	// data channel (peer connected but sending nothing) would otherwise pin this
	// goroutine and its 65 KiB read buffer for the node's entire lifetime.
	if n := e.node; n.ctx != nil {
		streamDone := make(chan struct{})
		defer close(streamDone)
		go func() {
			select {
			case <-n.ctx.Done():
				_ = s.Reset()
			case <-streamDone:
			}
		}()
	}
	// Sized to MaxDataFramePayload, NOT maxFrameLen: every data-channel kind
	// carries an obfuscate frame (VTP), a relay envelope (Relay) or a boot-relay
	// envelope (BootRelay), all of which are capped at ~65670 bytes by the
	// obfuscate frame limit. The control channel keeps maxFrameLen because LSA
	// snapshots carry up to maxLSANeighbors neighbours per origin and genuinely
	// approach the full budget — the data channel never does. This was 1 MiB,
	// 16x the largest frame it can ever see. Sizing it from the mux constant
	// rather than a node-local one is what keeps this bound and the
	// WriteDataFrame bound on the other side of the link from drifting apart.
	buf := make([]byte, mux.MaxDataFramePayload+mux.DataHeaderLen)

	// Immutable per connection, used by every frame this stream yields: render
	// once here (reader goroutine) instead of once per frame on the worker pool.
	connLabel := transportLabelForConn(s.Conn())
	connPath := ""
	if c := s.Conn(); c != nil && c.RemoteMultiaddr() != nil {
		connPath = c.RemoteMultiaddr().String()
	}

	for {
		kind, payload, err := mux.ReadDataFrame(s, buf)
		if err != nil {
			return
		}

		// A data stream is an ordered byte stream. VTP fragments must reach
		// the reassembler in the exact order they were written; dispatching
		// successive frames to independent workers can reorder them before
		// rxReorder/fragRX sees them. Process synchronously on this reader
		// goroutine. Independent streams already have independent readers, so
		// peers retain parallelism without per-frame goroutine fan-out.
		if e.inflightDataFrames.Add(1) > muxInflightDataFramesMax {
			e.inflightDataFrames.Add(-1)
			if log.IsDebug() {
				log.Debug("mux data: active frame cap (%d) reached; dropping frame from %s", muxInflightDataFramesMax, from.ShortString())
			}
			continue
		}
		// The reader does not reuse buf until this synchronous handler
		// returns, so payload can be consumed without a per-frame copy.
		switch kind {
		case mux.KindVTP:
			e.node.handleDataMuxVTP(s, from, payload, connLabel, connPath, &e.inflightDataFrames)
		case mux.KindRelay:
			e.node.handleDataMuxRelay(s, from, payload, &e.inflightDataFrames)
		case mux.KindBootRelay:
			e.node.handleDataMuxBootRelay(s, from, payload, &e.inflightDataFrames)
		default:
			e.inflightDataFrames.Add(-1)
			log.Warn("mux data: unknown kind %d from %s", kind, from.ShortString())
		}
	}
}

func (e *muxEngine) InvalidateAll() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.closed = true
	targets := make([]peer.ID, 0, len(e.streams))
	for id := range e.streams {
		targets = append(targets, id)
	}
	e.mu.Unlock()
	for _, id := range targets {
		e.Invalidate(id)
	}
}
