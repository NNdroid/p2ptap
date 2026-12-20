package node

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	tpt "github.com/libp2p/go-libp2p/core/transport"
	ma "github.com/multiformats/go-multiaddr"

	"p2ptap/pkg/config"
)

// ---------------------------------------------------------------------------
// Test doubles
// ---------------------------------------------------------------------------

// signalTestStream is a network.Stream whose reads come from a fixed byte slice
// and whose writes are captured into a buffer, so nodeSignalTransport can be
// exercised without a live libp2p connection.
type signalTestStream struct {
	mockWriteStream
	r *bytes.Reader
}

func (s *signalTestStream) Read(p []byte) (int, error) { return s.r.Read(p) }

func newSignalTestStream(wire []byte) *signalTestStream {
	return &signalTestStream{r: bytes.NewReader(wire)}
}

// framePayload produces the on-wire framing ReadFrame expects:
// [4-byte big-endian length][payload].
func framePayload(payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(out[:4], uint32(len(payload)))
	copy(out[4:], payload)
	return out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// TestWebRTCSignalMsgRoundTrip pins the JSON contract carried on a
// /p2ptap/webrtc-signal/1.0.0 stream: a "type" discriminator plus the raw SDP.
func TestWebRTCSignalMsgRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		msg webrtcSignalMsg
	}{
		{webrtcSignalMsg{Type: "offer", SDP: "v=0\r\na=offer\r\n"}},
		{webrtcSignalMsg{Type: "answer", SDP: "v=0\r\na=answer\r\n"}},
	} {
		wire, err := json.Marshal(tc.msg)
		if err != nil {
			t.Fatalf("marshal %+v: %v", tc.msg, err)
		}
		var got webrtcSignalMsg
		if err := json.Unmarshal(wire, &got); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if got != tc.msg {
			t.Errorf("round-trip = %+v, want %+v", got, tc.msg)
		}
	}
}

// TestWebRTCSignalRecvSDP validates the type discriminator and error paths of
// nodeSignalTransport.RecvSDP.
func TestWebRTCSignalRecvSDP(t *testing.T) {
	ctx := context.Background()

	t.Run("answer is not an offer", func(t *testing.T) {
		wire, _ := json.Marshal(webrtcSignalMsg{Type: "answer", SDP: "v=0"})
		st := &nodeSignalTransport{s: newSignalTestStream(framePayload(wire))}
		sdp, isOffer, err := st.RecvSDP(ctx)
		if err != nil {
			t.Fatalf("RecvSDP: %v", err)
		}
		if sdp != "v=0" || isOffer {
			t.Errorf("got sdp=%q isOffer=%v, want v=0 false", sdp, isOffer)
		}
	})

	t.Run("offer is an offer", func(t *testing.T) {
		wire, _ := json.Marshal(webrtcSignalMsg{Type: "offer", SDP: "v=0"})
		st := &nodeSignalTransport{s: newSignalTestStream(framePayload(wire))}
		sdp, isOffer, err := st.RecvSDP(ctx)
		if err != nil {
			t.Fatalf("RecvSDP: %v", err)
		}
		if !isOffer {
			t.Errorf("got isOffer=false, want true")
		}
		if sdp != "v=0" {
			t.Errorf("got sdp=%q, want v=0", sdp)
		}
	})

	t.Run("unknown type is rejected", func(t *testing.T) {
		wire, _ := json.Marshal(webrtcSignalMsg{Type: "pranswer", SDP: "v=0"})
		st := &nodeSignalTransport{s: newSignalTestStream(framePayload(wire))}
		if _, _, err := st.RecvSDP(ctx); err == nil {
			t.Fatal("RecvSDP accepted unknown type")
		}
	})

	t.Run("malformed JSON is rejected", func(t *testing.T) {
		st := &nodeSignalTransport{s: newSignalTestStream(framePayload([]byte("not-json")))}
		if _, _, err := st.RecvSDP(ctx); err == nil {
			t.Fatal("RecvSDP accepted malformed JSON")
		}
	})

	t.Run("truncated frame is an error", func(t *testing.T) {
		// Frame announces 100 bytes but only delivers 4.
		st := &nodeSignalTransport{s: newSignalTestStream([]byte{0, 0, 0, 100, 'x', 'y', 'z', 'w'})}
		if _, _, err := st.RecvSDP(ctx); err == nil {
			t.Fatal("RecvSDP accepted a truncated frame")
		}
	})

	t.Run("cancelled context short-circuits", func(t *testing.T) {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		st := &nodeSignalTransport{s: newSignalTestStream(nil)}
		if _, _, err := st.RecvSDP(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("RecvSDP err = %v, want context.Canceled", err)
		}
	})
}

// TestWebRTCSignalSendSDP verifies the offer/answer type written onto the wire
// and the framing itself.
func TestWebRTCSignalSendSDP(t *testing.T) {
	ctx := context.Background()

	t.Run("offer", func(t *testing.T) {
		stream := &signalTestStream{}
		st := &nodeSignalTransport{s: stream}
		if err := st.SendSDP(ctx, "v=0", true); err != nil {
			t.Fatalf("SendSDP: %v", err)
		}
		// The buffer holds the full framed record: [4-byte length][payload].
		wire := stream.buf.Bytes()
		if len(wire) < 4 {
			t.Fatalf("written %d bytes, want framed payload", len(wire))
		}
		var msg webrtcSignalMsg
		if err := json.Unmarshal(wire[4:], &msg); err != nil {
			t.Fatalf("unmarshal written payload: %v", err)
		}
		if msg.Type != "offer" || msg.SDP != "v=0" {
			t.Errorf("written = %+v, want offer/v=0", msg)
		}
	})

	t.Run("answer", func(t *testing.T) {
		stream := &signalTestStream{}
		st := &nodeSignalTransport{s: stream}
		if err := st.SendSDP(ctx, "v=0", false); err != nil {
			t.Fatalf("SendSDP: %v", err)
		}
		wire := stream.buf.Bytes()
		if len(wire) < 4 {
			t.Fatalf("written %d bytes, want framed payload", len(wire))
		}
		var msg webrtcSignalMsg
		if err := json.Unmarshal(wire[4:], &msg); err != nil {
			t.Fatalf("unmarshal written payload: %v", err)
		}
		if msg.Type != "answer" {
			t.Errorf("written type = %q, want answer", msg.Type)
		}
	})

	t.Run("cancelled context short-circuits", func(t *testing.T) {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		st := &nodeSignalTransport{s: &signalTestStream{}}
		if err := st.SendSDP(ctx, "v=0", true); !errors.Is(err, context.Canceled) {
			t.Fatalf("SendSDP err = %v, want context.Canceled", err)
		}
	})
}

// TestWebRTCSignalOfferer pins the glare-avoidance role rule: the HIGHER
// peer.ID offers, the lower answers. It must be deterministic and asymmetric
// (one side always offers, never both).
func TestWebRTCSignalOfferer(t *testing.T) {
	mkID := func(t *testing.T) peer.ID {
		t.Helper()
		sk, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		id, err := peer.IDFromPrivateKey(sk)
		if err != nil {
			t.Fatalf("id from key: %v", err)
		}
		return id
	}

	high := mkID(t)
	low := mkID(t)
	if high == low {
		t.Fatal("generated identical peer IDs")
	}
	// Order by actual byte comparison to keep the assertion independent of the
	// specific values generated.
	highIsGreater := high > low
	if highIsGreater {
		if !webrtcSignalOfferer(high, low) || webrtcSignalOfferer(low, high) {
			t.Errorf("offerer(high,low)=%v offerer(low,high)=%v, want true false", webrtcSignalOfferer(high, low), webrtcSignalOfferer(low, high))
		}
	} else {
		if !webrtcSignalOfferer(low, high) || webrtcSignalOfferer(high, low) {
			t.Errorf("offerer(low,high)=%v offerer(high,low)=%v, want true false", webrtcSignalOfferer(low, high), webrtcSignalOfferer(high, low))
		}
	}
	// Exactly one side offers — never a tie.
	if webrtcSignalOfferer(high, low) == webrtcSignalOfferer(low, high) {
		t.Errorf("both sides report the same role: high=%v low=%v", webrtcSignalOfferer(high, low), webrtcSignalOfferer(low, high))
	}
}

// TestWebRTCSignalRecvSDPEOF documents the idle-signal behavior: a peer that
// closes the stream without sending an SDP surfaces as an EOF, which the caller
// treats as a failed upgrade (not a hang).
func TestWebRTCSignalRecvSDPEOF(t *testing.T) {
	st := &nodeSignalTransport{s: newSignalTestStream(nil)}
	if _, _, err := st.RecvSDP(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("RecvSDP on empty stream err = %v, want io.EOF", err)
	}
}

// pipeMuxedStream adapts net.Conn to network.MuxedStream for deterministic tests.
type pipeMuxedStream struct {
	net.Conn
}

func (p pipeMuxedStream) CloseRead() error {
	if tcp, ok := p.Conn.(interface{ CloseRead() error }); ok {
		return tcp.CloseRead()
	}
	return p.Conn.Close()
}

func (p pipeMuxedStream) CloseWrite() error {
	if tcp, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return tcp.CloseWrite()
	}
	return p.Conn.Close()
}

func (p pipeMuxedStream) Reset() error                                       { return p.Conn.Close() }
func (p pipeMuxedStream) ResetWithError(network.StreamErrorCode) error   { return p.Conn.Close() }

// mockCapableConn simulates a negotiated WebRTC tpt.CapableConn between two
// peers where OpenStream creates a pipe paired with the remote AcceptStream.
type mockCapableConn struct {
	localPeer  peer.ID
	remotePeer peer.ID
	remotePub  crypto.PubKey
	localMA    ma.Multiaddr
	remoteMA   ma.Multiaddr

	peer     *mockCapableConn
	acceptCh chan network.MuxedStream
	closedCh chan struct{}
	once     sync.Once
}

func newMockCapableConnPair(t *testing.T, idA, idB peer.ID, pubA, pubB crypto.PubKey) (*mockCapableConn, *mockCapableConn) {
	t.Helper()
	maA := ma.StringCast("/ip4/203.0.113.10/udp/50001/webrtc-direct")
	maB := ma.StringCast("/ip4/198.51.100.20/udp/50002/webrtc-direct")
	a := &mockCapableConn{
		localPeer:  idA,
		remotePeer: idB,
		remotePub:  pubB,
		localMA:    maA,
		remoteMA:   maB,
		acceptCh:   make(chan network.MuxedStream, 8),
		closedCh:   make(chan struct{}),
	}
	b := &mockCapableConn{
		localPeer:  idB,
		remotePeer: idA,
		remotePub:  pubA,
		localMA:    maB,
		remoteMA:   maA,
		acceptCh:   make(chan network.MuxedStream, 8),
		closedCh:   make(chan struct{}),
	}
	a.peer = b
	b.peer = a
	return a, b
}

func (c *mockCapableConn) OpenStream(ctx context.Context) (network.MuxedStream, error) {
	if c.IsClosed() {
		return nil, errors.New("conn closed")
	}
	left, right := net.Pipe()
	select {
	case c.peer.acceptCh <- pipeMuxedStream{Conn: right}:
		return pipeMuxedStream{Conn: left}, nil
	case <-c.peer.closedCh:
		_ = left.Close()
		_ = right.Close()
		return nil, errors.New("remote conn closed")
	case <-ctx.Done():
		_ = left.Close()
		_ = right.Close()
		return nil, ctx.Err()
	}
}

func (c *mockCapableConn) AcceptStream() (network.MuxedStream, error) {
	select {
	case s := <-c.acceptCh:
		return s, nil
	case <-c.closedCh:
		return nil, errors.New("conn closed")
	}
}

func (c *mockCapableConn) Close() error {
	c.once.Do(func() { close(c.closedCh) })
	return nil
}

func (c *mockCapableConn) CloseWithError(network.ConnErrorCode) error { return c.Close() }
func (c *mockCapableConn) IsClosed() bool {
	select {
	case <-c.closedCh:
		return true
	default:
		return false
	}
}
func (c *mockCapableConn) As(any) bool                           { return false }
func (c *mockCapableConn) LocalPeer() peer.ID                    { return c.localPeer }
func (c *mockCapableConn) RemotePeer() peer.ID                   { return c.remotePeer }
func (c *mockCapableConn) RemotePublicKey() crypto.PubKey        { return c.remotePub }
func (c *mockCapableConn) LocalMultiaddr() ma.Multiaddr          { return c.localMA }
func (c *mockCapableConn) RemoteMultiaddr() ma.Multiaddr         { return c.remoteMA }
func (c *mockCapableConn) ConnState() network.ConnectionState    { return network.ConnectionState{Transport: "webrtc-direct"} }
func (c *mockCapableConn) Scope() network.ConnScope              { return &network.NullScope{} }
func (c *mockCapableConn) Transport() tpt.Transport              { return nil }

func newMinimalTestNodeForSignal(t *testing.T) *Node {
	t.Helper()
	h, err := libp2p.New(libp2p.NoListenAddrs, libp2p.NoTransports)
	if err != nil {
		t.Fatalf("new libp2p host: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := config.DefaultConfig()
	n := &Node{
		Host:           h,
		Config:         cfg,
		ctx:            ctx,
		cancel:         cancel,
		streamGateData: newStreamGate(maxStreamsPerPeerData),
		Dispatcher:     NewStrategyDispatcher(h, "best_path"),
	}
	n.Dispatcher.node = n
	return n
}

// TestRegisterWebRTCSignalConnAcceptsAndSeparatesStreams verifies the full
// signaled WebRTC connection lifecycle:
//   - AcceptStream loop runs and receives the remote side's outbound OpenStream
//   - Outbound and inbound streams receive distinct streamRegistryKeys (no collision)
//   - isDirectlyConnected and hasPeerConnection return true while active
//   - Close cleans up active state and marks WebRTCSignaling status "down"
func TestRegisterWebRTCSignalConnAcceptsAndSeparatesStreams(t *testing.T) {
	nA := newMinimalTestNodeForSignal(t)
	nB := newMinimalTestNodeForSignal(t)
	idA, idB := nA.Host.ID(), nB.Host.ID()

	var mu sync.Mutex
	var streamsA, streamsB []network.Stream
	_ = nA.Dispatcher
	// Capture streams registered for each peer by wrapping handleStream behavior
	// via Dispatcher inspection, then drive bidirectional writes.
	connA, connB := newMockCapableConnPair(t, idA, idB, nA.Host.Peerstore().PubKey(idA), nB.Host.Peerstore().PubKey(idB))

	nA.registerWebRTCSignalConn(idB, connA, network.DirOutbound)
	nB.registerWebRTCSignalConn(idA, connB, network.DirInbound)

	if !nA.isDirectlyConnected(idB) || !nB.isDirectlyConnected(idA) {
		t.Fatalf("expected both peers to be reported isDirectlyConnected; A->B=%v B->A=%v",
			nA.isDirectlyConnected(idB), nB.isDirectlyConnected(idA))
	}
	if !nA.hasPeerConnection(idB) || !nB.hasPeerConnection(idA) {
		t.Fatalf("expected hasPeerConnection=true on both peers")
	}
	if st := nA.webRTCSignalStatusFor(idB); st != "up" {
		t.Fatalf("webRTCSignalStatusFor(B) = %q, want %q", st, "up")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if psA := nA.Dispatcher.GetPeerStreams(idB); psA != nil {
			streamsA = psA.GetAllStreams()
		}
		if psB := nB.Dispatcher.GetPeerStreams(idA); psB != nil {
			streamsB = psB.GetAllStreams()
		}
		if len(streamsA) == 2 && len(streamsB) == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(streamsA) != 2 || len(streamsB) != 2 {
		t.Fatalf("expected 2 non-colliding streams (out+in) per peer, got A=%d B=%d", len(streamsA), len(streamsB))
	}
	keysA := map[string]bool{}
	for _, s := range streamsA {
		keysA[streamRegistryKey(s)] = true
		if s.Protocol() != ProtocolID {
			t.Fatalf("stream protocol = %q, want %q", s.Protocol(), ProtocolID)
		}
	}
	if len(keysA) != 2 {
		t.Fatalf("expected 2 distinct streamRegistryKeys on A, got %v", keysA)
	}

	_ = mu
	nA.closeAllWebRTCSignalConns()
	nB.closeAllWebRTCSignalConns()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !nA.isDirectlyConnected(idB) && nA.webRTCSignalStatusFor(idB) == "down" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if nA.isDirectlyConnected(idB) {
		t.Fatal("expected isDirectlyConnected(B) == false after closeAllWebRTCSignalConns")
	}
	if got := nA.webRTCSignalStatusFor(idB); got != "down" {
		t.Fatalf("expected status 'down' after close, got %q", got)
	}

	// Registration racing after shutdown has closed its gate must not publish
	// a new connection or start another AcceptStream loop.
	lateConn, _ := newMockCapableConnPair(t, idA, idB, nA.Host.Peerstore().PubKey(idA), nB.Host.Peerstore().PubKey(idB))
	nA.registerWebRTCSignalConn(idB, lateConn, network.DirOutbound)
	if !lateConn.IsClosed() {
		t.Fatal("late WebRTC connection was not closed after shutdown")
	}
	if nA.hasActiveWebRTCSignalConn(idB) {
		t.Fatal("late WebRTC connection was registered after shutdown")
	}
}
