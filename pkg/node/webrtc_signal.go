package node

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	tpt "github.com/libp2p/go-libp2p/core/transport"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	webrtc "github.com/libp2p/go-libp2p/p2p/transport/webrtc"
	ma "github.com/multiformats/go-multiaddr"

	"p2ptap/pkg/maddrutil"
)

// webrtcSignalTimeout bounds one SDP exchange phase (send or recv) and the whole
// signaled dial/accept. ICE gathering of a TURN relay can take seconds; the
// Noise handshake runs on top of SCTP. 30s mirrors the WebRTC Direct dial budget.
const webrtcSignalTimeout = 30 * time.Second

// webrtcSignalBackoff is how long a failed signaling attempt is parked before
// the relay-upgrade loop may try that peer again.
const webrtcSignalBackoff = 60 * time.Second

// webrtcSignalMsg is the JSON payload carried on a /p2ptap/webrtc-signal/1.0.0
// stream. A complete exchange is exactly one offer and one answer (non-trickle:
// each SDP already carries every gathered candidate).
type webrtcSignalMsg struct {
	Type string `json:"type"` // "offer" | "answer"
	SDP  string `json:"sdp"`
}

// nodeSignalTransport adapts a /p2ptap/webrtc-signal/1.0.0 stream to the
// transport.SignalTransport interface (JSON over WriteFrame/ReadFrame).
type nodeSignalTransport struct {
	s network.Stream
}

func (st *nodeSignalTransport) SendSDP(ctx context.Context, sdp string, isOffer bool) error {
	kind := "answer"
	if isOffer {
		kind = "offer"
	}
	payload, err := json.Marshal(webrtcSignalMsg{Type: kind, SDP: sdp})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_ = st.s.SetWriteDeadline(time.Now().Add(webrtcSignalTimeout))
	return WriteFrame(st.s, payload)
}

func (st *nodeSignalTransport) RecvSDP(ctx context.Context) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	_ = st.s.SetReadDeadline(time.Now().Add(webrtcSignalTimeout))
	buf := make([]byte, maxFrameLen)
	rn, err := ReadFrame(st.s, buf)
	if err != nil {
		return "", false, err
	}
	var msg webrtcSignalMsg
	if err := json.Unmarshal(buf[:rn], &msg); err != nil {
		return "", false, fmt.Errorf("bad webrtc signal message: %w", err)
	}
	if msg.Type != "offer" && msg.Type != "answer" {
		return "", false, fmt.Errorf("unknown webrtc signal type %q", msg.Type)
	}
	return msg.SDP, msg.Type == "offer", nil
}

func (st *nodeSignalTransport) close() { _ = st.s.Close() }

// webrtcTransportFor returns the node's WebRTC transport instance, or nil if
// the transport was not registered (config disabled it) or the host has none.
func (n *Node) webrtcTransportFor() *webrtc.WebRTCTransport {
	sw, ok := n.Host.Network().(*swarm.Swarm)
	if !ok {
		return nil
	}
	for _, tr := range sw.Transports() {
		if wt, ok := tr.(*webrtc.WebRTCTransport); ok {
			return wt
		}
	}
	return nil
}

// webrtcSignalEligible reports whether a WebRTC signaling upgrade may be
// attempted for pid: config enabled, not a bootstrap peer, no in-flight attempt
// already running, and outside the failure backoff window.
func (n *Node) webrtcSignalEligible(pid peer.ID) bool {
	if !n.config().Transports.EnableWebRTCSignaling {
		return false
	}
	if n.isBootstrapPeer(pid) {
		return false
	}
	if n.hasActiveWebRTCSignalConn(pid) {
		return false
	}
	if _, inflight := n.webRTCSignalInFlight.Load(pid); inflight {
		return false
	}
	if at, ok := n.webRTCSignalFailAt.Load(pid); ok {
		if t, ok := at.(time.Time); ok && time.Now().Before(t) {
			return false
		}
	}
	return true
}

// webrtcSignalOfferer reports whether myID is the SDP offerer for peerID. The
// HIGHER peer.ID offers and the lower answers, so two nodes racing the upgrade
// never both offer (no ICE glare). Deterministic and asymmetric.
func webrtcSignalOfferer(myID, peerID peer.ID) bool {
	return myID > peerID
}

// webrtcSignalUpgrade is the INITIATOR path: a relay-only peer whose direct
// QUIC/TCP dial failed. The higher peer.ID offers (deterministic role), the
// lower one accepts, so two nodes racing the upgrade never glare.
func (n *Node) webrtcSignalUpgrade(pid peer.ID) {
	if !n.webrtcSignalEligible(pid) {
		return
	}
	if !webrtcSignalOfferer(n.Host.ID(), pid) {
		// The peer is the offerer; wait for its offer on our handler.
		return
	}
	if _, loaded := n.webRTCSignalInFlight.LoadOrStore(pid, struct{}{}); loaded {
		return
	}
	defer n.webRTCSignalInFlight.Delete(pid)

	t := n.webrtcTransportFor()
	if t == nil {
		n.setWebRTCSignalStatus(pid, "failed")
		return
	}

	ctx, cancel := context.WithTimeout(n.ctx, webrtcSignalTimeout)
	defer cancel()

	sig, err := n.dialSignalTransport(ctx, pid)
	if err != nil {
		log.Debug("webrtc-signal: open signal stream to %s failed: %v", pid.ShortString(), err)
		n.noteWebRTCSignalFailure(pid)
		return
	}
	defer sig.close()

	conn, err := t.DialSignal(ctx, pid, sig)
	if err != nil {
		log.Debug("webrtc-signal: dial to %s failed: %v", pid.ShortString(), err)
		n.noteWebRTCSignalFailure(pid)
		return
	}
	n.registerWebRTCSignalConn(pid, conn, network.DirOutbound)
}

// handleWebRTCSignal is the RESPONDER path: an inbound offer arrived on a
// /p2ptap/webrtc-signal/1.0.0 stream. We answer it and register the resulting
// data-channel stream.
func (n *Node) handleWebRTCSignal(s network.Stream) {
	defer s.Close()
	remote := s.Conn().RemotePeer()

	if !n.webrtcSignalEligible(remote) {
		log.Debug("webrtc-signal: ignoring offer from %s (ineligible)", remote.ShortString())
		return
	}
	// The offerer is the higher peer.ID. If we are also higher, we must be the
	// offerer, so an offer from a lower peer is a role violation — drop it.
	if webrtcSignalOfferer(n.Host.ID(), remote) {
		log.Debug("webrtc-signal: unexpected offer from %s (we are the offerer)", remote.ShortString())
		return
	}
	if _, loaded := n.webRTCSignalInFlight.LoadOrStore(remote, struct{}{}); loaded {
		return
	}
	defer n.webRTCSignalInFlight.Delete(remote)

	t := n.webrtcTransportFor()
	if t == nil {
		n.setWebRTCSignalStatus(remote, "failed")
		return
	}

	ctx, cancel := context.WithTimeout(n.ctx, webrtcSignalTimeout)
	defer cancel()

	conn, err := t.AcceptSignal(ctx, remote, &nodeSignalTransport{s: s})
	if err != nil {
		log.Debug("webrtc-signal: accept from %s failed: %v", remote.ShortString(), err)
		n.noteWebRTCSignalFailure(remote)
		return
	}
	n.registerWebRTCSignalConn(remote, conn, network.DirInbound)
}

// dialSignalTransport opens the signaling stream to target over whatever path
// is currently live (direct / overlay-relay / boot circuit).
func (n *Node) dialSignalTransport(ctx context.Context, target peer.ID) (*nodeSignalTransport, error) {
	s, err := n.openControlStream(ctx, target, WebRTCSignalProtocolID)
	if err != nil {
		return nil, err
	}
	return &nodeSignalTransport{s: s}, nil
}

// registerWebRTCSignalConn surfaces a negotiated WebRTC connection as a full
// bidirectional direct data path:
//  1. Assigns a unique connection ID and direction so streamRegistryKey never
//     collides between inbound and outbound streams or across reconnects.
//  2. Registers the active connection on Node so isDirectlyConnected,
//     clearRelayOnlyPeer, topology reporting, and shutdown handle it cleanly.
//  3. Runs an AcceptStream loop to receive DataChannels opened by the remote
//     side (critical: OpenStream alone creates a one-way write channel that the
//     peer only sees via AcceptStream).
//  4. Opens one outbound application stream and hands both inbound and outbound
//     streams to StrategyDispatcher and handleStream.
func (n *Node) registerWebRTCSignalConn(pid peer.ID, conn tpt.CapableConn, dir network.Direction) {
	connID := fmt.Sprintf("webrtc-signal-%d", n.webrtcSignalSeq.Add(1))
	localPubKey := n.Host.Peerstore().PubKey(n.Host.ID())
	sc := &webrtcSignalConn{
		id:          connID,
		conn:        conn,
		localPubKey: localPubKey,
		dir:         dir,
		openedAt:    time.Now(),
	}

	n.webrtcSignalConnsMu.Lock()
	if n.webrtcSignalClosing {
		n.webrtcSignalConnsMu.Unlock()
		_ = sc.Close()
		return
	}
	// Add while holding the same mutex used to close registration. Once
	// closeAllWebRTCSignalConns sets webrtcSignalClosing, no Add can race Wait.
	n.webrtcSignalAcceptWG.Add(1)
	if n.webrtcSignalConns == nil {
		n.webrtcSignalConns = make(map[peer.ID]*webrtcSignalConn)
	}
	prev := n.webrtcSignalConns[pid]
	n.webrtcSignalConns[pid] = sc
	n.webrtcSignalConnsMu.Unlock()
	if prev != nil && prev != sc {
		_ = prev.Close()
	}

	// Clear relay-only status and purge any old circuit streams so traffic flips
	// off relays onto this direct WebRTC link immediately.
	n.clearRelayOnlyPeer(pid)
	n.directConnectedMu.Lock()
	if n.directConnected == nil {
		n.directConnected = make(map[peer.ID]bool)
	}
	n.directConnected[pid] = true
	n.directConnectedMu.Unlock()
	if n.Dispatcher != nil && n.Dispatcher.PurgeCircuitStreams(pid) > 0 {
		if n.lsaPool != nil {
			n.lsaPool.Invalidate(pid)
		}
		if n.metaPool != nil {
			n.metaPool.Invalidate(pid)
		}
		if n.echoPool != nil {
			n.echoPool.Invalidate(pid)
		}
		if n.muxEngine != nil {
			n.muxEngine.Invalidate(pid)
		}
	}
	n.setWebRTCSignalStatus(pid, "up")

	// Accept inbound DataChannel streams opened by the remote peer.
	go n.acceptWebRTCSignalStreams(pid, sc)

	ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
	defer cancel()
	muxed, err := conn.OpenStream(ctx)
	if err != nil {
		log.Warn("webrtc-signal: open data stream to %s failed: %v", pid.ShortString(), err)
		n.unregisterWebRTCSignalConn(pid, sc, "failed")
		_ = sc.Close()
		n.noteWebRTCSignalFailure(pid)
		return
	}

	// RemoteMultiaddr is the selected ICE candidate pair's remote address; it
	// identifies the path in the per-path table and scores its priority.
	transportName := conn.RemoteMultiaddr().String()
	if transportName == "" {
		transportName = "/webrtc-signal/" + pid.String()
	}
	stream := sc.wrapStream(muxed, network.DirOutbound)
	// Reserve the data-stream admission before registering or launching the
	// handler. This closes the scheduling gap where Node.Close could finish
	// draining before the new goroutine reaches gateStream and registers itself.
	if !n.streamGateData.acquire(pid) {
		_ = stream.Reset()
		n.unregisterWebRTCSignalConn(pid, sc, "failed")
		_ = sc.Close()
		n.noteWebRTCSignalFailure(pid)
		return
	}
	n.Dispatcher.RegisterStream(pid, streamRegistryKey(stream), stream)
	go func() {
		defer n.streamGateData.release(pid)
		n.handleStream(stream)
	}()

	log.Info("WebRTC signaling link to %s established via %s", pid.ShortString(), transportName)
}

// acceptWebRTCSignalStreams reads inbound DataChannel streams opened by pid on
// sc until sc closes or the node shuts down, then clears the active entry so
// future upgrade ticks can re-establish a dropped WebRTC link.
func (n *Node) acceptWebRTCSignalStreams(pid peer.ID, sc *webrtcSignalConn) {
	defer n.webrtcSignalAcceptWG.Done()
	defer n.unregisterWebRTCSignalConn(pid, sc, "down")
	for {
		if n.ctx.Err() != nil || sc.IsClosed() {
			return
		}
		muxed, err := sc.conn.AcceptStream()
		if err != nil {
			if n.ctx.Err() == nil && !sc.IsClosed() {
				log.Debug("webrtc-signal: accept stream loop for %s ended: %v", pid.ShortString(), err)
			}
			_ = sc.Close()
			return
		}
		stream := sc.wrapStream(muxed, network.DirInbound)
		if !n.streamGateData.acquire(pid) {
			_ = stream.Reset()
			continue
		}
		n.Dispatcher.RegisterStream(pid, streamRegistryKey(stream), stream)
		go func() {
			defer n.streamGateData.release(pid)
			n.handleStream(stream)
		}()
	}
}

func (n *Node) unregisterWebRTCSignalConn(pid peer.ID, sc *webrtcSignalConn, status string) {
	n.webrtcSignalConnsMu.Lock()
	cur := n.webrtcSignalConns[pid]
	if cur == sc {
		delete(n.webrtcSignalConns, pid)
	}
	n.webrtcSignalConnsMu.Unlock()
	if cur == sc {
		hasLibp2pDirect := n.hasActiveLibp2pDirectConn(pid)
		n.directConnectedMu.Lock()
		if hasLibp2pDirect {
			if n.directConnected == nil {
				n.directConnected = make(map[peer.ID]bool)
			}
			n.directConnected[pid] = true
		} else {
			delete(n.directConnected, pid)
		}
		n.directConnectedMu.Unlock()
		if curStatus, ok := n.webRTCSignalStatus.Load(pid); !ok || curStatus == "up" {
			n.setWebRTCSignalStatus(pid, status)
		}
		// If the host also has no libp2p direct conn to pid, re-mark relay-only
		// if relay/circuit paths remain so the upgrade loop can re-dial later.
		if n.Host != nil && !hasLibp2pDirect &&
			(n.Host.Network().Connectedness(pid) != network.NotConnected || n.relayHopForTarget(pid) != "") {
			n.markRelayOnlyPeer(pid)
		}
	}
}

func (n *Node) hasActiveLibp2pDirectConn(pid peer.ID) bool {
	if n.Host == nil {
		return false
	}
	for _, conn := range n.Host.Network().ConnsToPeer(pid) {
		if conn != nil && !conn.IsClosed() && conn.RemoteMultiaddr() != nil && !maddrutil.IsCircuitRelay(conn.RemoteMultiaddr()) {
			return true
		}
	}
	return false
}

func (n *Node) hasActiveWebRTCSignalConn(pid peer.ID) bool {
	n.webrtcSignalConnsMu.Lock()
	sc := n.webrtcSignalConns[pid]
	n.webrtcSignalConnsMu.Unlock()
	return sc != nil && !sc.IsClosed()
}

func (n *Node) closeAllWebRTCSignalConns() {
	n.webrtcSignalConnsMu.Lock()
	// Permanently close the registration gate before taking the snapshot. A
	// handshake that finishes concurrently must close its new conn instead of
	// publishing it after this shutdown pass.
	n.webrtcSignalClosing = true
	conns := make(map[peer.ID]*webrtcSignalConn, len(n.webrtcSignalConns))
	for pid, sc := range n.webrtcSignalConns {
		conns[pid] = sc
		delete(n.webrtcSignalConns, pid)
	}
	n.webrtcSignalConnsMu.Unlock()
	for pid, sc := range conns {
		if sc != nil {
			_ = sc.Close()
		}
		if curStatus, ok := n.webRTCSignalStatus.Load(pid); !ok || curStatus == "up" {
			n.setWebRTCSignalStatus(pid, "down")
		}
		hasLibp2pDirect := n.hasActiveLibp2pDirectConn(pid)
		n.directConnectedMu.Lock()
		if hasLibp2pDirect {
			if n.directConnected == nil {
				n.directConnected = make(map[peer.ID]bool)
			}
			n.directConnected[pid] = true
		} else {
			delete(n.directConnected, pid)
		}
		n.directConnectedMu.Unlock()
	}
}

// wrapWebRTCStream adapts the bare muxed stream returned by a signaled WebRTC
// connection into the full network.Stream the dispatcher/handleStream consume.
func (n *Node) wrapWebRTCStream(pid peer.ID, conn tpt.CapableConn, muxed network.MuxedStream) network.Stream {
	localPubKey := n.Host.Peerstore().PubKey(n.Host.ID())
	sc := &webrtcSignalConn{
		id:          fmt.Sprintf("webrtc-signal-%d", n.webrtcSignalSeq.Add(1)),
		conn:        conn,
		localPubKey: localPubKey,
		dir:         network.DirUnknown,
		openedAt:    time.Now(),
	}
	return sc.wrapStream(muxed, network.DirUnknown)
}

// noteWebRTCSignalFailure records a failed attempt and parks the peer in the
// backoff window.
func (n *Node) noteWebRTCSignalFailure(pid peer.ID) {
	n.webRTCSignalFailAt.Store(pid, time.Now().Add(webrtcSignalBackoff))
	n.setWebRTCSignalStatus(pid, "failed")
}

// setWebRTCSignalStatus updates the per-peer signaling outcome for telemetry.
func (n *Node) setWebRTCSignalStatus(pid peer.ID, status string) {
	n.webRTCSignalStatus.Store(pid, status)
}

// webRTCSignalStatusFor reads the per-peer signaling status for the WebUI.
func (n *Node) webRTCSignalStatusFor(pid peer.ID) string {
	if cfg := n.config(); cfg != nil && !cfg.Transports.EnableWebRTCSignaling {
		return "disabled"
	}
	if v, ok := n.webRTCSignalStatus.Load(pid); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// webrtcSignalConn adapts a signaled webrtc connection (tpt.CapableConn) to the
// network.Conn surface the data path reads (RemotePeer / RemoteMultiaddr / ID / Stat).
type webrtcSignalConn struct {
	id          string
	conn        tpt.CapableConn
	localPubKey ic.PubKey
	dir         network.Direction
	openedAt    time.Time
	streamSeq   atomic.Uint64
}

var _ network.Conn = (*webrtcSignalConn)(nil)

func (c *webrtcSignalConn) wrapStream(muxed network.MuxedStream, dir network.Direction) *webrtcSignalStream {
	return &webrtcSignalStream{
		MuxedStream: muxed,
		conn:        c,
		id:          fmt.Sprintf("%s-s%d", c.id, c.streamSeq.Add(1)),
		proto:       ProtocolID,
		dir:         dir,
		openedAt:    time.Now(),
	}
}

func (c *webrtcSignalConn) Close() error                                  { return c.conn.Close() }
func (c *webrtcSignalConn) CloseWithError(code network.ConnErrorCode) error { return c.conn.CloseWithError(code) }
func (c *webrtcSignalConn) ID() string                                    { return c.id }
func (c *webrtcSignalConn) IsClosed() bool                                { return c.conn.IsClosed() }
func (c *webrtcSignalConn) As(target any) bool                            { return c.conn.As(target) }
func (c *webrtcSignalConn) LocalPeer() peer.ID                            { return c.conn.LocalPeer() }
func (c *webrtcSignalConn) RemotePeer() peer.ID                           { return c.conn.RemotePeer() }
func (c *webrtcSignalConn) LocalMultiaddr() ma.Multiaddr                  { return c.conn.LocalMultiaddr() }
func (c *webrtcSignalConn) RemoteMultiaddr() ma.Multiaddr                 { return c.conn.RemoteMultiaddr() }
func (c *webrtcSignalConn) LocalPublicKey() ic.PubKey                     { return c.localPubKey }
func (c *webrtcSignalConn) RemotePublicKey() ic.PubKey                    { return c.conn.RemotePublicKey() }
func (c *webrtcSignalConn) ConnState() network.ConnectionState            { return c.conn.ConnState() }
func (c *webrtcSignalConn) Stat() network.ConnStats {
	return network.ConnStats{
		Stats: network.Stats{
			Direction: c.dir,
			Opened:    c.openedAt,
		},
	}
}
func (c *webrtcSignalConn) Scope() network.ConnScope { return &network.NullScope{} }
func (c *webrtcSignalConn) NewStream(ctx context.Context) (network.Stream, error) {
	muxed, err := c.conn.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	return c.wrapStream(muxed, network.DirOutbound), nil
}
func (c *webrtcSignalConn) GetStreams() []network.Stream { return nil }

// webrtcSignalStream decorates the webrtc MuxedStream with the methods
// network.Stream requires (Conn / ID / Protocol / Stat / Scope / ResetWithError).
type webrtcSignalStream struct {
	network.MuxedStream
	conn     *webrtcSignalConn
	id       string
	proto    protocol.ID
	dir      network.Direction
	openedAt time.Time
}

var _ network.Stream = (*webrtcSignalStream)(nil)

func (s *webrtcSignalStream) ID() string            { return s.id }
func (s *webrtcSignalStream) Protocol() protocol.ID { return s.proto }
func (s *webrtcSignalStream) SetProtocol(id protocol.ID) error {
	s.proto = id
	return nil
}
func (s *webrtcSignalStream) Stat() network.Stats {
	return network.Stats{
		Direction: s.dir,
		Opened:    s.openedAt,
	}
}
func (s *webrtcSignalStream) Conn() network.Conn         { return s.conn }
func (s *webrtcSignalStream) Scope() network.StreamScope { return &network.NullScope{} }
func (s *webrtcSignalStream) ResetWithError(code network.StreamErrorCode) error {
	return s.MuxedStream.Reset()
}
