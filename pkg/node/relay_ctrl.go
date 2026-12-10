package node

import (
	"context"
	"encoding/json"\n\t"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"

	"p2ptap/pkg/meta"
)

// relayCtrlMaxHops bounds how many relay hops a single control stream may
// traverse. Each intermediate hop increments RelayCtrlHeader.Hops; once it
// reaches this ceiling the frame is dropped instead of being forwarded again.
// This is the control-plane analogue of the data-plane MaxRelayTTL and guards
// against a routing loop wedging a handshake stream open forever.
const relayCtrlMaxHops = 8

// relayCtrlHeaderReadDeadline bounds the time we wait for a peer's relay-ctrl
// header. A peer that opens a stream and never writes the header would otherwise
// pin a handler goroutine and a stack frame of ~4 KiB forever. 30s is long
// enough to absorb a slow handshake over a bad NAT path and short enough that
// the failure is visible in an operator session.
const relayCtrlHeaderReadDeadline = 30 * time.Second

// relayCtrlInflightMax caps the number of concurrently-handled relay-ctrl
// streams. Each handler holds a goroutine plus a 4 KiB header buffer, and each
// transit tunnel spawns two extra goroutines for proxyStreams. Without a cap a
// peer could open hundreds of streams to force unbounded goroutine growth; the
// cap is a resource-discipline measure, not an authentication control (the
// anti-spoof gate below the header read still applies to every admitted stream).
const relayCtrlInflightMax = 64

// relayTunnelIdleTimeout is the per-direction idle bound on a transit tunnel's
// byte copy. A half-open peer (accepts the tunnel but never sends, never closes)
// would otherwise pin the two streams and two goroutines forever — and, once
// relayCtrlInflightMax such tunnels accumulate, every new tunnel is refused.
// Copying with a refreshed read deadline recovers the slot after the idle bound
// without killing a genuinely active tunnel, whose reads keep resetting it.
const relayTunnelIdleTimeout = 5 * time.Minute

// RelayCtrlHeader is the self-delimiting (length-prefixed) header carried on
// every RelayCtrlProtocolID stream. The initiator writes it once; each transit
// hop re-writes it (bumping Hops) before proxying the inner control bytes.
//
//	Origin  — the TRUE source peer (A). Preserved unchanged across every hop so
//	          the final destination can key the cipher / identity on A, not on
//	          the relay that happened to carry the bytes.
//	Target  — the final destination peer (C). When a hop sees Target == itself
//	          it stops forwarding and dispatches the inner protocol locally.
//	Proto   — the inner control protocol ID (SeqSync / LSA / Meta) to run once
//	          the tunnel reaches the final peer.
//	Hops    — relay-hop counter, incremented per transit hop (loop guard).
//	Stamp   — OPTIONAL PSK-keyed origin endorsement (see relay_ctrl_attest.go).
//	          Minted by the first relay that verified Origin == transport peer
//	          and required thereafter whenever Origin != the presenting peer.
//	          Empty in PSK-less meshes and from legacy (pre-attestation) nodes.
//	OriginSig — OPTIONAL signature by the origin's identity key over
//	          domain-separated (Origin, Target, Proto), see relay_ctrl_attest.go.
//	          Signed by the true origin and preserved across every hop. In a
//	          PSK-less mesh this is the ONLY thing that authenticates an
//	          Origin != transport peer claim; in a PSK mesh it is accepted
//	          directly and the stamp remains the legacy fallback.
type RelayCtrlHeader struct {
	Origin    peer.ID `json:"o"`
	Target    peer.ID `json:"t"`
	Proto     string  `json:"p"`
	Hops      uint8   `json:"h"`
	Stamp     string  `json:"s,omitempty"`
	OriginSig string  `json:"os,omitempty"`
}

// openControlStream is the unified control-stream opener used by EVERY control
// protocol (SeqSync, LSA, Meta). It prefers, in order:
//  1. a direct libp2p connection to target;
//  2. an overlay-relay hop (relay-ctrl tunnel through a peer we can reach that
//     can in turn reach target);
//  3. the boot Circuit-Relay-v2 fall-back (openStreamViaRelay).
//
// The caller is agnostic to which path was taken: it simply writes/reads the
// inner control protocol on the returned stream. For path (2) the returned
// stream is the tunnel endpoint at the FIRST hop; the inner bytes are proxied
// transparently to target, which runs the inner protocol with its logical peer
// set to Origin. See handleRelayCtrl.
func (n *Node) openControlStream(ctx context.Context, target peer.ID, proto protocol.ID) (network.Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if n.isDirectlyConnected(target) {
		return n.Host.NewStream(ctx, target, proto)
	}
	// A live circuit already reaches the true endpoint. Prefer it over a
	// speculative boot/overlay hop, and allow its Limited transport explicitly.
	if n.hasPeerConnection(target) {
		return n.openStreamViaRelayContext(ctx, target, proto)
	}
	if hop := n.relayHopForTarget(target); hop != "" {
		if n.isBootstrapPeer(hop) {
			// Boot-relay control tunnel: multiplex the inner control protocol
			// onto the persistent boot-relay uplink as kind=Control frames
			// rather than dialing RelayCtrlProtocolID at the boot.
			//
			// The custom boot is a relay-over-backbone bridge and NOT a mesh
			// member, so it is never chosen as a relay-ctrl Target. It does
			// register a /p2ptap/relay-ctrl/1.0.0 handler (cmd/p2ptap-boot
			// makeRelayCtrlHandler) and can be dialed as a first hop — the two
			// ends now speak one header dialect — but that is the wrong
			// transport for the node's own control plane: the uplink is one
			// stream per connected boot and every conversation is already
			// multiplexed over it with its own convID, so nothing is set up
			// per handshake. A relay-ctrl tunnel instead pins an inbound and
			// an outbound stream plus a goroutine pair on the boot for the
			// whole handshake and counts against the boot's maxRelayTunnels.
			return n.openBootRelayControlStream(hop, target, proto)
		}
		return n.openRelayCtrlStream(ctx, hop, n.Host.ID(), target, proto, 1, "", "")
	}
	// No overlay hop available: fall back to the boot circuit relay (Circuit
	// Relay v2). This is the classic path for a peer reachable only through a
	// bootstrap node that does not speak the application-level overlay relay.
	return n.openStreamViaRelayContext(ctx, target, proto)
}

// openRelayCtrlStream opens a RelayCtrlProtocolID stream to hop and writes the
// tunnel header. The caller then writes the inner control-protocol bytes on the
// returned stream; hop proxies them toward Target. hops is the relay-hop count
// to stamp into the header (initiator passes 1; a transit hop passes its own
// Hops+1 so the loop guard stays accurate across multi-hop tunnels). stamp is
// the carried origin endorsement ("" from the initiator and in PSK-less
// meshes; see relay_ctrl_attest.go). originSig is the carried origin signature:
// "" when the caller has none to carry (a transit hop passes the header's own
// OriginSig; the initiator leaves it empty and the function signs as origin if
// origin == self).
func (n *Node) openRelayCtrlStream(ctx context.Context, hop, origin, target peer.ID, proto protocol.ID, hops uint8, stamp, originSig string) (network.Stream, error) {
	s, err := n.Host.NewStream(ctx, hop, RelayCtrlProtocolID)
	if err != nil {
		return nil, fmt.Errorf("relay-ctrl: open stream to hop %s: %w", hop, err)
	}
	// A transit hop carries the signature it received; the initiator (origin ==
	// self) mints one here so the final hop can verify the claim without a PSK.
	if originSig == "" && origin == n.Host.ID() {
		originSig = n.signRelayCtrlOriginSig(origin, target, proto)
	}
	hdr := RelayCtrlHeader{Origin: origin, Target: target, Proto: string(proto), Hops: hops, Stamp: stamp, OriginSig: originSig}
	hb, err := json.Marshal(hdr)
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("relay-ctrl: marshal header: %w", err)
	}
	if err := WriteFrame(s, hb); err != nil {
		s.Close()
		return nil, fmt.Errorf("relay-ctrl: write header to hop %s: %w", hop, err)
	}
	return s, nil
}

// handleRelayCtrl is the RelayCtrlProtocolID stream handler. It runs on EVERY
// node that receives a relay-ctrl stream and serves two roles:
//
//   - FINAL HOP (hdr.Target == self): the tunnel has arrived. Dispatch the inner
//     control protocol with the stream's logical peer rewritten to hdr.Origin,
//     so the cipher / identity negotiated here is anchored on the TRUE origin
//     (A), not on the relay that carried the bytes.
//
//   - TRANSIT HOP (hdr.Target != self): forward the inner bytes toward Target,
//     either by opening a direct relay-ctrl stream to Target (when we are
//     directly connected to it) or by recursing through the next overlay hop
//     (relayHopForTarget). Bytes are proxied verbatim in both directions and the
//     transit hop never interprets the inner control protocol, so it cannot
//     PASSIVELY derive the A<->C shared secret: DeriveKeysPSK needs one side's
//     ECDH private key, and the hop holds neither.
//
//     Passive safety is not MITM safety. SeqSync authenticates neither side's
//     ObfPub against the origin's identity, and the transport here authenticates
//     the RELAY, not the origin — so an ACTIVE hop can substitute its own ObfPub
//     for each peer's and land on two separate sessions it can both decrypt. A
//     PSK-keyed MAC over ObfPub cannot close this: the PSK is shared with every
//     mesh member including relays, so a PSK-holding hop forges it. Origin
//     SPOOFING is a different claim and IS closed, by the stamp in
//     relay_ctrl_attest.go. Closing the key-exchange MITM needs authenticated DH
//     over the tunnel, which is a protocol change rather than a patch.
func (n *Node) handleRelayCtrl(s network.Stream) {
	defer s.Close()
	remotePeer := s.Conn().RemotePeer()

	// Cap concurrent handlers: a peer that never writes the header would
	// otherwise pin one goroutine per stream indefinitely, and every transit
	// tunnel spawns two more proxyStreams goroutines. The anti-spoof gate
	// below still applies to every admitted stream — this cap is not a
	// substitute for it, just a resource-discipline measure.
	if n.relayCtrlInflight.Add(1) > relayCtrlInflightMax {
		n.relayCtrlInflight.Add(-1)
		log.Debug("RelayCtrl: inflight cap (%d) reached; refusing new tunnel from %s", relayCtrlInflightMax, remotePeer)
		return
	}
	defer n.relayCtrlInflight.Add(-1)

	hdrBuf := make([]byte, 4096)
	if err := s.SetReadDeadline(time.Now().Add(relayCtrlHeaderReadDeadline)); err != nil {
		log.Debug("RelayCtrl: SetReadDeadline failed from %s: %v", remotePeer, err)
		return
	}
	n0, err := ReadFrame(s, hdrBuf)
	if err != nil || n0 == 0 {
		log.Debug("RelayCtrl: header read error from %s: %v", remotePeer, err)
		return
	}
	var hdr RelayCtrlHeader
	if err := json.Unmarshal(hdrBuf[:n0], &hdr); err != nil {
		log.Warn("RelayCtrl: bad header from %s: %v", remotePeer, err)
		return
	}
	if hdr.Origin == "" || hdr.Target == "" {
		log.Warn("RelayCtrl: header missing origin/target from %s", remotePeer)
		return
	}

	// Clear the header read deadline. libp2p deadlines are absolute and
	// nothing downstream re-arms them. Without this, every multi-hop
	// relay-ctrl tunnel is force-torn ~30s after the header is read:
	// proxyStreams' io.Copy on the inbound side hits the deadline and
	// closes the tunnel, and dispatchRelayCtrlInner caps any handler
	// that doesn't set its own deadline.
	if err := s.SetReadDeadline(time.Time{}); err != nil {
		log.Debug("RelayCtrl: failed to clear read deadline: %v", err)
		return
	}

	// The relay-ctrl tunnel is what the WebUI "DCUtR 自动打洞与中继" card counts
	// (its stream total folds in RelayCtrlProtocolID). Record the header RX and a
	// sync event per established tunnel so the card is not stuck at 0.
	if n.protoTracker != nil {
		n.protoTracker.DCUtR.RecordRx(1, uint64(n0))
		n.protoTracker.DCUtR.RecordSyncEvent()
	}

	// ---- FINAL HOP: deliver the inner control protocol locally ----
	if hdr.Target == n.Host.ID() {
		origPID := peer.ID(hdr.Origin)
		// ANTI-SPOOF GATE: the retarget below binds per-peer state of (a)
		// origin (cipher slot, dedup anchor, meta, MAC learning) — that may
		// only happen for a claim made directly (origin == transport peer,
		// authenticated by libp2p), a claim endorsed by the origin's identity
		// signature (see relay_ctrl_attest.go), or — in a PSK mesh only — a
		// claim endorsed by a PSK-holding first relay via a valid stamp. In a
		// PSK-less mesh there is no stamp to check, so the identity signature
		// is the sole guard: without it an attacker could mint an arbitrary
		// Origin claim and bind per-peer state to a victim.
		if hdr.Origin != remotePeer && !n.originClaimTrusted(hdr, remotePeer) {
			log.Warn("RelayCtrl: unverified origin claim %s from %s (proto %s) — dropping tunnel",
				hdr.Origin, remotePeer, protocol.ID(hdr.Proto))
			return
		}
		// The control tunnel arrived over the overlay envelope carried by
		// remotePeer, so that hop is what origPID's return side used — even when
		// origPID holds a live direct connection to us we do not use.
		n.notePeerRxTransport(origPID, "overlay-relay", remotePeer)
		if remotePeer != "" && remotePeer != origPID {
			n.recordPeekMapOrigin(origPID, remotePeer, int(hdr.Hops), false)
		}
		log.Debug("RelayCtrl: final hop for target %s (origin %s, proto %s)",
			hdr.Target, hdr.Origin, protocol.ID(hdr.Proto))
		n.dispatchRelayCtrlInner(s, hdr.Origin, protocol.ID(hdr.Proto))
		return
	}

	// ---- TRANSIT HOP: forward toward Target ----
	if hdr.Hops >= relayCtrlMaxHops {
		log.Warn("RelayCtrl: hop limit (%d) exceeded for target %s; dropping tunnel from %s",
			relayCtrlMaxHops, hdr.Target, hdr.Origin)
		return
	}

	// Transit anti-spoof: forward only a directly-made claim (which we can
	// endorse) or an already-endorsed tunnel — otherwise this node is an open
	// relay for origin-forgery against downstream victims. The endorsement is
	// the origin identity signature (always required for a foreign claim) or,
	// in a PSK mesh, a valid PSK stamp as the legacy fallback. This node still
	// re-stamps a directly-made claim so a PSK-holding hop further down can
	// verify it.
	if hdr.Origin != remotePeer && !n.originClaimTrusted(hdr, remotePeer) {
		log.Warn("RelayCtrl: transit refused — unverified origin claim %s from %s (target %s)",
			hdr.Origin, remotePeer, hdr.Target)
		return
	}

	// Endorsement point: a claim made directly by its origin (verified via
	// the libp2p-authenticated transport peer) gets stamped so downstream
	// hops need not re-trust us. PSK-less nodes mint empty stamps, which
	// verification treats as "not applicable" (see relay_ctrl_attest.go).
	forward := hdr
	if forward.Origin == remotePeer {
		forward.Stamp = n.stampRelayCtrlOrigin(forward.Origin, forward.Target, protocol.ID(forward.Proto))
	}

	sub, ferr := n.openRelayCtrlNextHop(forward, remotePeer, "")
	if ferr != nil || sub == nil {
		// Do NOT record this against hdr.Target: openRelayCtrlNextHop can
		// fail because the relay hop is unreachable (not the target).
		// Recording it against the target poisons its circuit-breaker state
		// and can cascade into auth refresh / rediscovery for a healthy peer.
		// openRelayCtrlNextHop already retried once with the failed hop
		// excluded (falling through to the boot-circuit alternate), so by the
		// time we are here every resolution path is genuinely exhausted.
		log.Warn("RelayCtrl: cannot forward tunnel to %s (origin %s): %v",
			hdr.Target, hdr.Origin, ferr)
		return
	}
	defer sub.Close()

	// Bidirectional raw-byte proxy between the incoming tunnel stream and the
	// outgoing hop. The inner control protocol is NOT length-framed (SeqSync
	// uses newline-delimited JSON), so we copy bytes verbatim rather than
	// frame-by-frame. CloseWrite on each side signals EOF to the peer once the
	// opposite direction hits EOF, letting both ends tear the tunnel down.
	var ctr *ChannelTrafficCounter
	if n.protoTracker != nil {
		ctr = &n.protoTracker.DCUtR
	}
	// Shutdown watchdog: on node teardown close both legs so a tunnel parked in
	// copyStreamWithIdle's read deadline returns promptly instead of pinning the
	// two streams (and two goroutines) until the transport gives up. The done
	// channel releases the watchdog as soon as the tunnel itself finishes.
	tunnelDone := make(chan struct{})
	go func() {
		select {
		case <-n.ctx.Done():
			_ = s.Close()
			_ = sub.Close()
		case <-tunnelDone:
		}
	}()
	proxyStreams(s, sub, ctr)
	close(tunnelDone)
}

// openRelayCtrlNextHop resolves the next leg of a transit tunnel and returns an
// open stream ready to receive the inner control bytes. Resolution order:
//  1. directly connected to Target → open a relay-ctrl stream and write the
//     FINAL header (Target == self on the far end dispatches locally);
//  2. an overlay-relay hop exists for Target → recurse (openRelayCtrlStream
//     re-writes the header with Hops+1). If that hop's stream cannot be opened,
//     retry once with the failed hop EXCLUDED, so a dead hop does not tear the
//     whole tunnel down: the retry falls through to the boot-circuit fall-back
//     (or a different hop) and the inner protocol keeps its handshake alive;
//  3. boot circuit relay fall-back → circuit-dial Target on relay-ctrl and
//     write the final header.
//
// exclude is "" on the initial call and the failed hop on the retry.
func (n *Node) openRelayCtrlNextHop(hdr RelayCtrlHeader, fromPeer, exclude peer.ID) (network.Stream, error) {
	nextHops := hdr.Hops + 1

	if n.isDirectlyConnected(hdr.Target) {
		ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
		defer cancel()
		sub, err := n.Host.NewStream(ctx, hdr.Target, RelayCtrlProtocolID)
		if err != nil {
			return nil, err
		}
		final := RelayCtrlHeader{Origin: hdr.Origin, Target: hdr.Target, Proto: hdr.Proto, Hops: nextHops, Stamp: hdr.Stamp, OriginSig: hdr.OriginSig}
		fb, err := json.Marshal(final)
		if err != nil {
			sub.Close()
			return nil, fmt.Errorf("marshal relay-ctrl header for hop: %w", err)
		}
		if werr := WriteFrame(sub, fb); werr != nil {
			sub.Close()
			return nil, werr
		}
		return sub, nil
	}

	if hop := n.relayHopForTarget(hdr.Target); hop != "" && hop != fromPeer && hop != exclude {
		ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
		defer cancel()
		if n.isBootstrapPeer(hop) {
			if sub, err := n.openRelayCtrlStream(ctx, hop, hdr.Origin, hdr.Target, protocol.ID(hdr.Proto), nextHops, hdr.Stamp, hdr.OriginSig); err == nil {
				return sub, nil
			}
			return n.openBootRelayControlStream(hop, hdr.Target, protocol.ID(hdr.Proto))
		}
		if sub, err := n.openRelayCtrlStream(ctx, hop, hdr.Origin, hdr.Target, protocol.ID(hdr.Proto), nextHops, hdr.Stamp, hdr.OriginSig); err == nil {
			return sub, nil
		} else {
			// The chosen relay hop is unreachable (dead stream / reconnecting).
			// Retry once with it excluded: relayHopForTarget is deterministic,
			// so the retry either picks a different hop or (as it will here for
			// a single-route target) falls through to the boot-circuit
			// fall-back below, keeping the tunnel alive instead of forcing the
			// inner protocol to restart from scratch.
			if exclude == "" {
				if sub2, err2 := n.openRelayCtrlNextHop(hdr, fromPeer, hop); err2 == nil {
					return sub2, nil
				}
			}
			return nil, fmt.Errorf("relay hop %s unreachable: %w", hop, err)
		}
	}

	// Boot circuit relay fall-back: dial Target through the circuit on the
	// relay-ctrl protocol; the far end dispatches it as a final hop.
	//
	// OriginSig travels with the header exactly like Stamp does: on this leg
	// Origin != the transport peer (we dialed Target directly through the
	// circuit), so the far end can only trust a foreign origin claim via the
	// signature. Dropping it here made every relayed-through-a-circuit control
	// tunnel fail the anti-spoof gate at the final hop — SeqSync/LSA/Meta could
	// not converge for peers reachable only that way.
	sub, err := n.openStreamViaRelay(hdr.Target, RelayCtrlProtocolID)
	if err != nil {
		return nil, err
	}
	final := RelayCtrlHeader{Origin: hdr.Origin, Target: hdr.Target, Proto: hdr.Proto, Hops: nextHops, Stamp: hdr.Stamp, OriginSig: hdr.OriginSig}
	fb, err := json.Marshal(final)
	if err != nil {
		sub.Close()
		return nil, fmt.Errorf("marshal relay-ctrl header: %w", err)
	}
	if werr := WriteFrame(sub, fb); werr != nil {
		sub.Close()
		return nil, werr
	}
	return sub, nil
}

// dispatchRelayCtrlInner runs the inner control protocol on the tunnel's final
// hop. The stream's logical peer is rewritten to origin so every consumer that
// keys state on s.Conn().RemotePeer() (cipher slot, dedup window, ready flag,
// meta identity) binds to the TRUE origin rather than the relay.
func (n *Node) dispatchRelayCtrlInner(s network.Stream, origin peer.ID, proto protocol.ID) {
	wrapped := &logicalPeerStream{Stream: s, logical: origin}
	switch proto {
	case SeqSyncProtocolID:
		n.handleSeqSync(wrapped)
	case LSAProtocolID:
		n.handleLSAStream(wrapped)
	case meta.MetaProtocolID:
		n.handleMetaStream(wrapped)
	case EchoProtocolID:
		// echoPool is built on newLSAStreamPool, so it opens through
		// openControlStream and therefore gets tunnelled for relay-only peers
		// too. Without this case the final hop would fall into default: and
		// close the stream, permanently breaking RTT measurement / keepalive
		// for exactly the peers that depend on the tunnel.
		n.handleEcho(wrapped)
	case TapProbeAckProtocolID:
		// Tunnelled peer-side probe acks (方案 B) so relay-only peers — whose
		// ack must traverse the relay-ctrl tunnel — still reach the prober.
		n.handleTapProbeAck(wrapped)
	case WebRTCSignalProtocolID:
		// The WebRTC upgrade offerer opens this through openControlStream, i.e.
		// over the relay-ctrl tunnel whenever the peer is relay-only — which is
		// exactly the situation the upgrade exists for. Without this case the
		// final hop fell into default:, warned "no inner handler", and closed the
		// stream, so a relay-reachable peer could NEVER upgrade to a direct
		// WebRTC path and stayed on the slow relay leg for the whole session.
		// handleWebRTCSignal resolves the counterpart through
		// s.Conn().RemotePeer(), which logicalPeerStream rewrites to the true
		// origin, so the offer/answer is attributed to the right peer.
		n.handleWebRTCSignal(wrapped)
	case MuxControlProtocolID:
		// A peer reachable only through an OVERLAY relay hop carries its
		// metadata (TAP IP) over the unified mux control channel
		// /p2ptap/ctrl/1.0.0, which muxEngine opens through openControlStream
		// (see getOrOpenLocked) and therefore tunnels through this very
		// relay-ctrl handler when the peer is overlay-relayed. Without this
		// case the final hop fell into default: and closed the stream before
		// the peer's metadata arrived, so a selected Exit Node could never
		// activate for an overlay-relayed peer and the app black-holed all
		// egress (0.0.0.0/0 captured by the VPN but nothing forwarded).
		//
		// This is the exact symmetric hole that the boot-relay dispatcher
		// (dispatchBootRelayControlStream) closed in 99a02cd; the overlay
		// path was left behind. logicalPeerStream rewrites
		// s.Conn().RemotePeer() to the true origin, so the mux engine keys its
		// per-peer stream and metadata on the right peer rather than on the
		// relay hop.
		n.muxEngine.handleControlStream(wrapped)
	default:
		log.Warn("RelayCtrl: no inner handler for proto %s (origin %s); closing", proto, origin)
	}
}

// proxyStreams copies bytes bidirectionally between two libp2p streams until
// both hit EOF (or error). It is intentionally agnostic to any framing on the
// inner protocol: bytes are moved verbatim. CloseWrite on each direction lets
// the peer learn the tunnel is half-closed so it can tear down cleanly.
//
// When ctr is non-nil it tallies bytes moved in each direction onto the given
// channel counter (the DCUtR card) so the WebUI reflects real relay-tunnel
// traffic instead of a hardcoded 0.
func proxyStreams(a, b network.Stream, ctr *ChannelTrafficCounter) {
	proxyStreamsWithIdle(a, b, ctr, relayTunnelIdleTimeout, time.Second)
}

// proxyStreamsWithIdle keeps one shared activity clock for both directions.
// A quiet reverse path is normal for request/response and one-way control
// streams; only a tunnel that is quiet in BOTH directions is considered idle.
func proxyStreamsWithIdle(a, b network.Stream, ctr *ChannelTrafficCounter, idle, check time.Duration) {
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	done := make(chan struct{})
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = a.Close()
			_ = b.Close()
		})
	}

	watchDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(check)
		defer ticker.Stop()
		for {
			select {
			case <-watchDone:
				return
			case now := <-ticker.C:
				last := time.Unix(0, lastActivity.Load())
				if now.Sub(last) >= idle {
					closeBoth()
					return
				}
			}
		}
	}()

	copyDirection := func(dst, src network.Stream, record func(uint64)) {
		n, err := io.Copy(activityWriter{dst: dst, lastActivity: &lastActivity}, src)
		if record != nil {
			record(uint64(n))
		}
		if err != nil && !errors.Is(err, io.EOF) {
			closeBoth()
			return
		}
		// Preserve stream half-close: EOF in one direction must not prevent
		// the peer from sending its final response in the opposite direction.
		if err := dst.CloseWrite(); err != nil {
			closeBoth()
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var record func(uint64)
		if ctr != nil {
			record = func(n uint64) { ctr.RecordTx(1, n) }
		}
		copyDirection(b, a, record)
	}()
	go func() {
		defer wg.Done()
		var record func(uint64)
		if ctr != nil {
			record = func(n uint64) { ctr.RecordRx(1, n) }
		}
		copyDirection(a, b, record)
	}()
	wg.Wait()
	close(watchDone)
	close(done)
	closeBoth()
}

type activityWriter struct {
	dst          io.Writer
	lastActivity *atomic.Int64
}

func (w activityWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 {
		w.lastActivity.Store(time.Now().UnixNano())
	}
	return n, err
}

// logicalPeerStream wraps a network.Stream so that RemotePeer() (and
// Conn().RemotePeer()) report a LOGICAL peer instead of the physical transport
// peer. This is what lets a relayed control handshake bind its cipher / identity
// to the true origin peer rather than to the relay hop that carried the bytes.
// All other stream methods (Read/Write/Close/SetDeadline/Conn().RemoteMultiaddr)
// are delegated unchanged to the underlying stream.
type logicalPeerStream struct {
	network.Stream
	logical peer.ID
}

// RemotePeer reports the logical (true origin) peer.
func (l *logicalPeerStream) RemotePeer() peer.ID { return l.logical }

// Conn returns a connection view whose RemotePeer() is the logical peer. Every
// control handler resolves the counterpart via s.Conn().RemotePeer(), so this
// single override is enough to retarget all per-peer state.
func (l *logicalPeerStream) Conn() network.Conn {
	return &logicalPeerConn{Conn: l.Stream.Conn(), logical: l.logical}
}

// logicalPeerConn wraps network.Conn, overriding only RemotePeer().
type logicalPeerConn struct {
	network.Conn
	logical peer.ID
}

// RemotePeer reports the logical (true origin) peer.
func (c *logicalPeerConn) RemotePeer() peer.ID { return c.logical }

// relayControlReconciler periodically ensures that every peer which is reachable
// ONLY via a relay hop (not directly connected) has had its control plane
// brought up: an end-to-end SeqSync cipher and an identity (Meta) exchange.
// Without this, A and C (connected only through relay B) would learn each
// other's existence via flooded LSA but never establish the A↔C cipher, so
// every A→C frame would be dropped at C's AEAD gate — the exact "cannot connect
// to other peers" failure. We drive SyncSeqToPeer/Meta through the relay-ctrl
// tunnel (openControlStream) exactly as a directly-connected peer would.
func (n *Node) relayControlReconciler() {
	defer n.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
			n.reconcileRelayControl()
			n.reconcileRelayControlOverBackbone()
		}
	}
}

// reconcileRelayControl scans the current route table for peers that are
// reachable only via a relay hop and brings their control plane up. A per-peer
// cooldown prevents re-triggering the (already self-rate-limited) SyncSeqToPeer
// every 5s tick while a handshake is still converging.
func (n *Node) reconcileRelayControl() {
	routes := n.getCachedRoutes()
	for pid, r := range routes {
		if pid == n.Host.ID() {
			continue
		}
		// Directly-connected peers bring their control plane up through the
		// normal connection-established path; skip them.
		if n.isDirectlyConnected(pid) {
			continue
		}
		// Only peers that have a relay next-hop (and are not us) need tunnelling.
		if r.NextHop == "" || r.NextHop == n.Host.ID() {
			continue
		}
		if n.isBootstrapPeer(pid) {
			continue
		}
		// Already converged (cipher + ready) → nothing to do.
		if n.isPeerReady(pid) && n.peerObf(pid) != nil {
			continue
		}
		// Cooldown: don't re-kick more often than every 20s per peer.
		if v, ok := n.relayCtrlSyncAt.Load(pid); ok {
			if time.Since(v.(time.Time)) < 20*time.Second {
				continue
			}
		}
		n.relayCtrlSyncAt.Store(pid, time.Now())

		target := pid
		go func() {
			// Cipher first; identity piggybacks on the same tunnel afterwards.
			// Respect the single-initiator (resync-leader) rule: only the LEADER
			// opens the handshake stream, the FOLLOWER nudges via rekeyReq (which
			// arrives over the relay-ctrl tunnel and makes the leader drive). This
			// is what stops BOTH relay-only peers from running SyncSeqToPeer at
			// once and deadlocking on the per-peer handshake mutex — each node
			// would be simultaneously the initiator (holding the lock for the
			// whole retry round) and the responder (blocked acquiring the same
			// lock), so the relayed "sync" is never answered and the A↔C cipher
			// never converges.
			n.triggerPeerRekey(target)
			// Meta exchange rides the same relay-ctrl tunnel; only attempt it once
			// the cipher is up so the session is authenticated. If not ready yet
			// the next reconciler tick will drive it.
			if n.isPeerReady(target) {
				n.syncMetadataToPeer(target)
			}
		}()
	}
}

// reconcileRelayControlOverBackbone scans the known-VPN-peer set (peerMeta) for
// peers that are reachable ONLY through a boot-relay uplink (relay-over-backbone)
// and brings their control plane up. These peers are learned via the boot's
// peek-map federation / meta, so they never appear in the LSA route table (the
// boot does not speak LSA) and the first loop above would never touch them — yet
// without a SeqSync cipher every frame to them dies at the AEAD gate. This is the
// exact gap that left two NAT'd nodes in the same PSK network (both behind a NAT,
// both connected to the same boot) unable to exchange a single ARP reply.
//
// The reconciliation reuses the SAME openControlStream path as a directly-
// connected peer: for a boot hop it opens the boot-relay control tunnel, which
// multiplexes the SeqSync handshake onto the persistent boot-relay uplink. The
// resync-leader rule still guarantees exactly one side initiates, so the
// simulator's (remote, proto) keying never collides on a simultaneous open.
func (n *Node) reconcileRelayControlOverBackbone() {
	n.peerMeta.Range(func(k, _ any) bool {
		pid, ok := k.(peer.ID)
		if !ok || pid == n.Host.ID() {
			return true
		}
		// Directly-connected peers bring their control plane up through the normal
		// connection-established path; bootstrap nodes are relays, not mesh peers.
		if n.isDirectlyConnected(pid) || n.isBootstrapPeer(pid) {
			return true
		}
		// No boot-relay path yet (uplink not established / peer on another PSK
		// network) → unreachable; skip until the uplink converges.
		if n.relayHopForTarget(pid) == "" {
			return true
		}
		// Already converged (cipher + ready) → nothing to do.
		if n.isPeerReady(pid) && n.peerObf(pid) != nil {
			return true
		}
		// Cooldown: don't re-kick more often than every 20s per peer.
		if v, ok := n.relayCtrlSyncAt.Load(pid); ok {
			if time.Since(v.(time.Time)) < 20*time.Second {
				return true
			}
		}
		n.relayCtrlSyncAt.Store(pid, time.Now())

		target := pid
		go func() {
			n.triggerPeerRekey(target)
			if n.isPeerReady(target) {
				n.syncMetadataToPeer(target)
			}
		}()
		return true
	})
}
