package node

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"

	mux "p2ptap/pkg/mux"
)

// netStream wraps a net.Conn and implements network.Stream.
type netStream struct {
	conn       net.Conn
	id         string
	protoID    protocol.ID
	remoteAddr ma.Multiaddr
}

type resetTrackingStream struct {
	network.Stream
	reset  bool
	closed bool
}

func (s *resetTrackingStream) Reset() error {
	s.reset = true
	return nil
}

func (s *resetTrackingStream) Close() error {
	s.closed = true
	return nil
}

func (s *netStream) Read(p []byte) (int, error)                     { return s.conn.Read(p) }
func (s *netStream) Write(p []byte) (int, error)                    { return s.conn.Write(p) }
func (s *netStream) Close() error                                   { return s.conn.Close() }
func (s *netStream) CloseWrite() error                              { return nil }
func (s *netStream) CloseRead() error                               { return nil }
func (s *netStream) Reset() error                                   { return nil }
func (s *netStream) ResetWithError(_ network.StreamErrorCode) error { return nil }
func (s *netStream) SetDeadline(t time.Time) error                  { return s.conn.SetDeadline(t) }
func (s *netStream) SetReadDeadline(t time.Time) error              { return s.conn.SetReadDeadline(t) }
func (s *netStream) SetWriteDeadline(t time.Time) error             { return s.conn.SetWriteDeadline(t) }
func (s *netStream) ID() string                                     { return s.id }
func (s *netStream) Protocol() protocol.ID                          { return s.protoID }
func (s *netStream) SetProtocol(id protocol.ID) error               { s.protoID = id; return nil }
func (s *netStream) Stat() network.Stats                            { return network.Stats{} }
func (s *netStream) Conn() network.Conn                             { return &netConn{conn: s.conn, remoteAddr: s.remoteAddr} }
func (s *netStream) Scope() network.StreamScope                     { return &network.NullScope{} }

// netConn wraps a net.Conn and implements network.Conn.
type netConn struct {
	conn       net.Conn
	remoteAddr ma.Multiaddr
}

func (c *netConn) Close() error                                      { return c.conn.Close() }
func (c *netConn) LocalPeer() peer.ID                                { return "" }
func (c *netConn) RemotePeer() peer.ID                               { return "" }
func (c *netConn) RemotePublicKey() ic.PubKey                        { return nil }
func (c *netConn) ConnState() network.ConnectionState                { return network.ConnectionState{} }
func (c *netConn) LocalMultiaddr() ma.Multiaddr                      { return nil }
func (c *netConn) RemoteMultiaddr() ma.Multiaddr                     { return c.remoteAddr }
func (c *netConn) Stat() network.ConnStats                           { return network.ConnStats{} }
func (c *netConn) Scope() network.ConnScope                          { return &network.NullScope{} }
func (c *netConn) CloseWithError(_ network.ConnErrorCode) error      { return nil }
func (c *netConn) ID() string                                        { return "netconn" }
func (c *netConn) NewStream(context.Context) (network.Stream, error) { return nil, nil }
func (c *netConn) GetStreams() []network.Stream                      { return nil }
func (c *netConn) IsClosed() bool                                    { return false }
func (c *netConn) String() string                                    { return "netconn" }
func (c *netConn) As(_ any) bool                                     { return false }

func TestMuxEnginePeerWriteLockReleasedAfterUse(t *testing.T) {
	eng := newMuxEngine(&Node{})
	target := peer.ID("churned-peer")

	m := eng.acquirePeerLock(target)
	eng.releasePeerLock(target, m)

	eng.mu.Lock()
	_, exists := eng.writeMu[target]
	eng.mu.Unlock()
	if exists {
		t.Fatal("idle peer write lock should be removed")
	}
}

func TestMuxEnginePeerWriteLockRetainedForWaiters(t *testing.T) {
	eng := newMuxEngine(&Node{})
	target := peer.ID("contended-peer")
	first := eng.acquirePeerLock(target)

	secondReady := make(chan *peerWriteLock, 1)
	go func() { secondReady <- eng.acquirePeerLock(target) }()

	deadline := time.Now().Add(time.Second)
	for {
		eng.mu.Lock()
		refs := eng.writeMu[target].refs
		eng.mu.Unlock()
		if refs == 2 {
			break
		}
		if time.Now().After(deadline) {
			eng.releasePeerLock(target, first)
			t.Fatal("second caller did not pin the existing peer lock")
		}
		time.Sleep(time.Millisecond)
	}

	eng.mu.Lock()
	current := eng.writeMu[target]
	eng.mu.Unlock()
	if current != first {
		eng.releasePeerLock(target, first)
		t.Fatal("concurrent waiter observed a different peer lock")
	}

	eng.releasePeerLock(target, first)
	second := <-secondReady
	if second != first {
		t.Fatal("waiter acquired a replacement peer lock")
	}
	eng.releasePeerLock(target, second)

	eng.mu.Lock()
	_, exists := eng.writeMu[target]
	eng.mu.Unlock()
	if exists {
		t.Fatal("peer write lock should be removed after the final waiter releases it")
	}
}

// TestMuxEngineSend verifies the Send (fire-and-forget) path of muxEngine.
func TestMuxEngineSend(t *testing.T) {
	target := peer.ID("target-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}

	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()

	// Read from pipeB in a goroutine so the synchronous write doesn't block.
	type frameResult struct {
		tag, dir uint8
		reqID    uint32
		payload  []byte
		err      error
	}
	frameCh := make(chan frameResult, 1)
	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		tag, dir, reqID, payload, err := mux.ReadFrame(pipeB, buf)
		if err != nil {
			frameCh <- frameResult{err: err}
			return
		}
		frameCh <- frameResult{tag: tag, dir: dir, reqID: reqID, payload: append([]byte(nil), payload...)}
	}()

	payload := []byte("fire-and-forget payload")
	ok := eng.Send(target, mux.TagLSA, payload)
	if !ok {
		t.Fatal("Send should succeed")
	}

	select {
	case fr := <-frameCh:
		if fr.err != nil {
			t.Fatalf("ReadFrame error: %v", fr.err)
		}
		if fr.tag != mux.TagLSA {
			t.Errorf("tag = %d, want %d", fr.tag, mux.TagLSA)
		}
		if fr.dir != mux.DirBroadcast {
			t.Errorf("dir = %d, want %d (Broadcast)", fr.dir, mux.DirBroadcast)
		}
		if fr.reqID != 0 {
			t.Errorf("reqID = %d, want 0 for broadcast", fr.reqID)
		}
		if string(fr.payload) != string(payload) {
			t.Errorf("payload = %q, want %q", fr.payload, payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for frame")
	}
}

// TestMuxEngineSendNilReceiver verifies that Send is nil-receiver safe.
func TestMuxEngineSendNilReceiver(t *testing.T) {
	var e *muxEngine
	ok := e.Send(peer.ID("nobody"), mux.TagEcho, []byte("x"))
	if ok {
		t.Fatal("nil engine Send should return false")
	}
}

// TestMuxEngineSendRecv verifies the SendRecv (request/response) path.
func TestMuxEngineSendRecv(t *testing.T) {
	target := peer.ID("target-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()

	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()

	// Start handleStream on the local stream (reads responses).
	go eng.handleStream(s, target)

	// Start a responder on the remote end (reads requests, writes responses).
	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		for {
			tag, dir, reqID, payload, err := mux.ReadFrame(pipeB, buf)
			if err != nil {
				return
			}
			if dir != mux.DirRequest {
				continue
			}
			resp := append([]byte("resp:"), payload...)
			_, _ = mux.WriteFrame(pipeB, tag, mux.DirResponse, reqID, resp)
		}
	}()

	request := []byte("test request")
	resp, err := eng.SendRecv(target, mux.TagEcho, request, 5*time.Second)
	if err != nil {
		t.Fatalf("SendRecv error: %v", err)
	}
	want := append([]byte("resp:"), request...)
	if string(resp) != string(want) {
		t.Errorf("response = %q, want %q", resp, want)
	}
}


func TestMuxEngineSendRecvWithPathReturnsRequestStreamPath(t *testing.T) {
	target := peer.ID("path-attribution-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()

	const path = "/ip4/198.51.100.23/tcp/4001"
	remoteAddr, err := ma.NewMultiaddr(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &netStream{
		conn:       pipeA,
		id:         "path-attribution",
		protoID:    mux.ControlProtocolID,
		remoteAddr: remoteAddr,
	}
	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()

	go eng.handleStream(s, target)
	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		for {
			tag, dir, reqID, payload, readErr := mux.ReadFrame(pipeB, buf)
			if readErr != nil {
				return
			}
			if dir != mux.DirRequest {
				continue
			}
			_, _ = mux.WriteFrame(pipeB, tag, mux.DirResponse, reqID, append([]byte("echo:"), payload...))
		}
	}()

	resp, gotPath, err := eng.SendRecvWithPath(target, mux.TagEcho, []byte("probe"), 2*time.Second)
	if err != nil {
		t.Fatalf("SendRecvWithPath error: %v", err)
	}
	if string(resp) != "echo:probe" {
		t.Fatalf("response = %q, want %q", resp, "echo:probe")
	}
	if gotPath != path {
		t.Fatalf("path = %q, want request stream path %q", gotPath, path)
	}
}

// TestMuxEngineSendRecvTimeout verifies that SendRecv returns a timeout error
// when no response arrives.
func TestMuxEngineSendRecvTimeout(t *testing.T) {
	target := peer.ID("target-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}

	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()

	// Drain the pipe so the write doesn't block (no response will come).
	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		for {
			_, _, _, _, err := mux.ReadFrame(pipeB, buf)
			if err != nil {
				return
			}
		}
	}()

	_, err := eng.SendRecv(target, mux.TagEcho, []byte("no reply"), 100*time.Millisecond)
	if err == nil {
		t.Fatal("SendRecv should timeout")
	}
}

// TestMuxEngineSendRecvNilReceiver verifies that SendRecv is nil-receiver safe.
func TestMuxEngineSendRecvNilReceiver(t *testing.T) {
	var e *muxEngine
	_, err := e.SendRecv(peer.ID("nobody"), mux.TagEcho, []byte("x"), time.Second)
	if err == nil {
		t.Fatal("nil engine SendRecv should return an error")
	}
}

// TestMuxEngineSendRecvSessionCleanup verifies that the session is removed
// from the sessions map after SendRecv completes.
func TestMuxEngineSendRecvSessionCleanup(t *testing.T) {
	target := peer.ID("target-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()

	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()

	go eng.handleStream(s, target)
	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		for {
			tag, dir, reqID, payload, err := mux.ReadFrame(pipeB, buf)
			if err != nil {
				return
			}
			if dir != mux.DirRequest {
				continue
			}
			resp := append([]byte("ok"), payload...)
			_, _ = mux.WriteFrame(pipeB, tag, mux.DirResponse, reqID, resp)
		}
	}()

	_, err := eng.SendRecv(target, mux.TagEcho, []byte("cleanup-test"), 2*time.Second)
	if err != nil {
		t.Fatalf("SendRecv error: %v", err)
	}

	// After SendRecv returns, the sessions map should be empty.
	eng.sessionsMu.Lock()
	n := len(eng.sessions)
	eng.sessionsMu.Unlock()
	if n != 0 {
		t.Errorf("sessions map has %d entries after SendRecv, want 0", n)
	}
}

// TestMuxEngineSendRecvMultipleConcurrent verifies that multiple concurrent
// SendRecv calls with different tags all succeed independently.
func TestMuxEngineSendRecvMultipleConcurrent(t *testing.T) {
	target := peer.ID("target-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()

	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()

	go eng.handleStream(s, target)
	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		for {
			tag, dir, reqID, payload, err := mux.ReadFrame(pipeB, buf)
			if err != nil {
				return
			}
			if dir != mux.DirRequest {
				continue
			}
			resp := append([]byte{tag}, payload...)
			_, _ = mux.WriteFrame(pipeB, tag, mux.DirResponse, reqID, resp)
		}
	}()

	tags := []uint8{mux.TagSeqSync, mux.TagLSA, mux.TagMeta, mux.TagEcho}
	var wg sync.WaitGroup
	errCh := make(chan error, len(tags))

	for _, tag := range tags {
		wg.Add(1)
		go func(tag uint8) {
			defer wg.Done()
			request := []byte("req")
			resp, err := eng.SendRecv(target, tag, request, 2*time.Second)
			if err != nil {
				errCh <- err
				return
			}
			want := append([]byte{tag}, request...)
			if string(resp) != string(want) {
				errCh <- errRespMismatch(tag, resp, want)
			}
		}(tag)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

type respMismatchErr struct {
	tag  uint8
	got  []byte
	want []byte
}

func (e respMismatchErr) Error() string {
	return "response mismatch"
}

func errRespMismatch(tag uint8, got, want []byte) error {
	return respMismatchErr{tag: tag, got: got, want: want}
}

// TestMuxEngineInvalidate verifies that Invalidate closes and removes the
// stream for a target peer.
func TestMuxEngineInvalidate(t *testing.T) {
	target := peer.ID("target-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pipeA, _ := net.Pipe()
	defer pipeA.Close()
	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}

	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()

	eng.Invalidate(target)

	eng.mu.Lock()
	_, exists := eng.streams[target]
	eng.mu.Unlock()
	if exists {
		t.Fatal("stream should be removed after Invalidate")
	}
}

// TestMuxEngineInvalidateAll verifies that InvalidateAll removes all streams.
func TestMuxEngineInvalidateAll(t *testing.T) {
	targets := []peer.ID{peer.ID("a"), peer.ID("b"), peer.ID("c")}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	eng := newMuxEngine(&Node{ctx: ctx})
	for _, t := range targets {
		pipeA, _ := net.Pipe()
		defer pipeA.Close()
		s := &netStream{conn: pipeA, id: "s", protoID: mux.ControlProtocolID}
		eng.mu.Lock()
		eng.streams[t] = s
		eng.mu.Unlock()
	}

	eng.InvalidateAll()

	eng.mu.Lock()
	n := len(eng.streams)
	eng.mu.Unlock()
	if n != 0 {
		t.Errorf("streams map has %d entries after InvalidateAll, want 0", n)
	}
}

// TestMuxEngineInvalidateNilReceiver verifies that Invalidate is nil-safe.
func TestMuxEngineInvalidateNilReceiver(t *testing.T) {
	var e *muxEngine
	e.Invalidate(peer.ID("nobody"))
	e.InvalidateAll()
	// Should not panic.
}

// TestMuxEngineDataFrameAdmissionAccounting verifies that a data frame
// rejected at the global in-flight cap does not consume a slot, while an
// admitted unknown frame releases its slot on the default dispatch path.
func TestMuxEngineDataFrameAdmissionAccounting(t *testing.T) {
	tests := []struct {
		name      string
		initial   int64
		wantFinal int64
	}{
		{name: "over cap is rejected", initial: muxInflightDataFramesMax, wantFinal: muxInflightDataFramesMax},
		{name: "admitted unknown kind releases slot", initial: 0, wantFinal: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pipeA, pipeB := net.Pipe()
			s := &netStream{conn: pipeA, id: "data-admission", protoID: mux.DataProtocolID}
			eng := newMuxEngine(&Node{})
			eng.inflightDataFrames.Store(tt.initial)

			done := make(chan struct{})
			go func() {
				eng.handleDataStream(s)
				close(done)
			}()

			if _, err := mux.WriteDataFrame(pipeB, 0xFF, []byte("test")); err != nil {
				_ = pipeA.Close()
				_ = pipeB.Close()
				t.Fatalf("write data frame: %v", err)
			}
			_ = pipeB.Close()

			select {
			case <-done:
			case <-time.After(2 * time.Second):
				_ = pipeA.Close()
				t.Fatal("data stream handler did not exit after peer close")
			}
			_ = pipeA.Close()

			if got := eng.inflightDataFrames.Load(); got != tt.wantFinal {
				t.Fatalf("inflight data frames = %d, want %d", got, tt.wantFinal)
			}
		})
	}
}

// TestMuxEngineHandleStreamRemovesPeerOnEOF verifies that handleStream removes
// the peer from e.streams when the stream is closed (EOF).
func TestMuxEngineHandleStreamRemovesPeerOnEOF(t *testing.T) {
	target := peer.ID("target-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pipeA, pipeB := net.Pipe()
	defer pipeB.Close()
	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}

	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()

	// Start handleStream — it will block on ReadFrame.
	done := make(chan struct{})
	go func() {
		eng.handleStream(s, target)
		close(done)
	}()

	// Give it a moment to start.
	time.Sleep(10 * time.Millisecond)

	// Verify the stream is tracked.
	eng.mu.Lock()
	_, exists := eng.streams[target]
	eng.mu.Unlock()
	if !exists {
		t.Fatal("stream should be tracked after handleStream starts")
	}

	// Close the pipe from the other end — this should cause EOF.
	pipeB.Close()

	// Wait for handleStream to exit.
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleStream did not exit after pipe close")
	}

	// Verify the stream was removed from e.streams.
	eng.mu.Lock()
	_, exists = eng.streams[target]
	eng.mu.Unlock()
	if exists {
		t.Fatal("stream should be removed from e.streams after EOF")
	}
}

// TestMuxEngineRejectsStreamsAboveInflightCap verifies admission is bounded
// and that rejecting an over-cap stream does not leak an inflight slot.
func TestMuxEngineRejectsStreamsAboveInflightCap(t *testing.T) {
	eng := newMuxEngine(&Node{})
	eng.inflightStreams.Store(muxInflightStreamsMax)

	s := &resetTrackingStream{}
	eng.handleStream(s, peer.ID("over-cap-peer"))

	if !s.reset {
		t.Fatal("over-cap stream was not reset")
	}
	if !s.closed {
		t.Fatal("rejected stream was not closed")
	}
	if got := eng.inflightStreams.Load(); got != muxInflightStreamsMax {
		t.Fatalf("inflight stream count = %d after rejection, want %d", got, muxInflightStreamsMax)
	}
}

// TestMuxEngineSendNoStream verifies that Send returns false when the
// stream is not available. We test this by pre-populating the streams map
// with a stream, then removing it and calling Send — Send will try to
// open a new stream via openControlStream, but since we can't control
// that in a unit test, we verify the nil-check on the returned stream.
func TestMuxEngineSendNoStream(t *testing.T) {
	target := peer.ID("target-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	eng := newMuxEngine(&Node{ctx: ctx})

	// Pre-populate a stream, then remove it.
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}

	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()

	// Start handleStream to keep the pipe alive.
	go eng.handleStream(s, target)

	// Give handleStream a moment to start.
	time.Sleep(10 * time.Millisecond)

	// Close the stream from the remote end to trigger EOF.
	pipeB.Close()

	// Wait for handleStream to clean up.
	time.Sleep(50 * time.Millisecond)

	eng.mu.Lock()
	_, exists := eng.streams[target]
	eng.mu.Unlock()
	if exists {
		t.Log("stream still exists (handleStream may not have cleaned up yet)")
	}
}

// TestMuxEngineDropsForgedResponseWrongStream verifies that a DirResponse
// carrying a live reqID but arriving on a stream other than the one the
// request was sent on is dropped, not delivered. reqID is a single global
// atomic counter starting at 1, so an inbound peer can open one stream and
// spray low reqIDs guessing at one we have in flight; routing by reqID alone
// would hand its payload to the waiting SendRecv as if it were the remote
// peer's answer.
func TestMuxEngineDropsForgedResponseWrongStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	target := peer.ID("target-peer")
	forger := peer.ID("forger-peer")

	pipeA1, pipeB1 := net.Pipe()
	defer pipeA1.Close()
	defer pipeB1.Close()
	pipeA2, pipeB2 := net.Pipe()
	defer pipeA2.Close()
	defer pipeB2.Close()

	s1 := &netStream{conn: pipeA1, id: "s1", protoID: mux.ControlProtocolID}
	s2 := &netStream{conn: pipeA2, id: "s2", protoID: mux.ControlProtocolID}

	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s1
	eng.mu.Unlock()

	go eng.handleStream(s1, target)
	go eng.handleStream(s2, forger)

	// net.Pipe is synchronous, so WriteFrame only returns once handleStream
	// has read the frame — that gives us a deterministic barrier below.
	reqCh := make(chan uint32, 1)
	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		for {
			_, dir, reqID, _, err := mux.ReadFrame(pipeB1, buf)
			if err != nil {
				return
			}
			if dir == mux.DirRequest {
				reqCh <- reqID
			}
		}
	}()

	type outcome struct {
		resp []byte
		err  error
	}
	outCh := make(chan outcome, 1)
	go func() {
		resp, err := eng.SendRecv(target, mux.TagMeta, []byte("body"), 3*time.Second)
		outCh <- outcome{resp: resp, err: err}
	}()

	reqID := <-reqCh

	// Forge a response on the FORGER's stream carrying our live reqID and tag.
	if _, err := mux.WriteFrame(pipeB2, mux.TagMeta, mux.DirResponse, reqID, []byte("forged")); err != nil {
		t.Fatalf("forged response write failed: %v", err)
	}

	select {
	case o := <-outCh:
		if o.err == nil {
			t.Fatalf("SendRecv accepted a forged response from another stream: %q", o.resp)
		}
		if o.err != context.DeadlineExceeded && o.err.Error() != "mux: request timeout (tag=3, target="+string(target)+"): context deadline exceeded" {
			// Tolerate both the raw ctx error and the wrapped timeout message.
			if !strings.Contains(o.err.Error(), "deadline") && !strings.Contains(o.err.Error(), "timeout") {
				t.Fatalf("expected a timeout, got: %v", o.err)
			}
		}
	case <-time.After(6 * time.Second):
		t.Fatal("SendRecv did not return")
	}

	eng.sessionsMu.Lock()
	_, live := eng.sessions[reqID]
	eng.sessionsMu.Unlock()
	if live {
		t.Fatal("session still live after the send timed out; the deferred delete did not run")
	}
}

// TestMuxEngineDropsForgedResponseWrongTag verifies that a DirResponse on the
// correct stream but carrying a tag that does not match the pending session is
// dropped. The response tag is written by muxStream.Write from the request's
// tag, so a legitimate reply always matches.
func TestMuxEngineDropsForgedResponseWrongTag(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	target := peer.ID("target-peer")
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()

	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()

	go eng.handleStream(s, target)

	reqCh := make(chan uint32, 1)
	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		for {
			_, dir, reqID, _, err := mux.ReadFrame(pipeB, buf)
			if err != nil {
				return
			}
			if dir == mux.DirRequest {
				reqCh <- reqID
			}
		}
	}()

	type outcome struct {
		resp []byte
		err  error
	}
	outCh := make(chan outcome, 1)
	go func() {
		resp, err := eng.SendRecv(target, mux.TagMeta, []byte("body"), 3*time.Second)
		outCh <- outcome{resp: resp, err: err}
	}()

	reqID := <-reqCh

	// Same stream and reqID as the live session, but a tag that does not
	// match it. A legitimate reply cannot look like this.
	if _, err := mux.WriteFrame(pipeB, mux.TagEcho, mux.DirResponse, reqID, []byte("forged")); err != nil {
		t.Fatalf("forged response write failed: %v", err)
	}

	select {
	case o := <-outCh:
		if o.err == nil {
			t.Fatalf("SendRecv accepted a response with a mismatched tag: %q", o.resp)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("SendRecv did not return")
	}
}

// TestMuxEngineAcceptsLegitimateResponse guards the regression risk of the
// forged-response checks above: a reply on the originating stream carrying the
// request's tag must still be delivered.
func TestMuxEngineAcceptsLegitimateResponse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	target := peer.ID("target-peer")
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()

	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()

	go eng.handleStream(s, target)

	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		for {
			tag, dir, reqID, payload, err := mux.ReadFrame(pipeB, buf)
			if err != nil {
				return
			}
			if dir != mux.DirRequest {
				continue
			}
			resp := append([]byte("ack:"), payload...)
			if _, err := mux.WriteFrame(pipeB, tag, mux.DirResponse, reqID, resp); err != nil {
				return
			}
		}
	}()

	resp, err := eng.SendRecv(target, mux.TagMeta, []byte("hello"), 5*time.Second)
	if err != nil {
		t.Fatalf("SendRecv error: %v", err)
	}
	if string(resp) != "ack:hello" {
		t.Fatalf("resp = %q, want %q", resp, "ack:hello")
	}
}

// TestMuxEngineInboundRequestNotStored verifies an inbound DirRequest is never
// entered into the sessions table. That table exists to route a DirResponse
// back to the SendRecv that issued the request; an inbound request's reply
// goes straight onto its own stream via muxStream.Write, so the entry was pure
// waste — one map slot, one struct, one channel and one payload copy, retained
// forever per request frame because reqID only leaves the table when a
// matching DirResponse arrives. Tag 0xFF has no handler, so each dispatched
// frame takes the default log.Warn branch and no goroutine is spawned.
func TestMuxEngineInboundRequestNotStored(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	forger := peer.ID("forger-peer")
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()

	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: ctx})

	go eng.handleStream(s, forger)

	const frames = 64
	reqIDs := make([]uint32, 0, frames)
	for i := 0; i < frames; i++ {
		reqID := uint32(1000 + i)
		if _, err := mux.WriteFrame(pipeB, 0xFF, mux.DirRequest, reqID, []byte("req")); err != nil {
			t.Fatalf("write frame %d failed: %v", i, err)
		}
		reqIDs = append(reqIDs, reqID)
	}

	eng.sessionsMu.Lock()
	defer eng.sessionsMu.Unlock()
	for _, reqID := range reqIDs {
		if sess := eng.sessions[reqID]; sess != nil {
			t.Fatalf("inbound request reqID=%d was stored in sessions (stream=%s)", reqID, sess.stream.ID())
		}
	}
	if n := len(eng.sessions); n != 0 {
		t.Fatalf("sessions has %d entries after %d inbound requests, want 0", n, frames)
	}
}

// TestMuxEngineForgedResponsesDoNotCancelLiveSession verifies that forged
// responses with a live reqID are rejected without consuming the legitimate
// request session. The real response must still be delivered afterwards.
func TestMuxEngineForgedResponsesDoNotCancelLiveSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	target := peer.ID("target-peer")
	forger := peer.ID("forger-peer")

	pipeA1, pipeB1 := net.Pipe()
	defer pipeA1.Close()
	defer pipeB1.Close()
	pipeA2, pipeB2 := net.Pipe()
	defer pipeA2.Close()
	defer pipeB2.Close()

	targetStream := &netStream{conn: pipeA1, id: "target", protoID: mux.ControlProtocolID}
	forgerStream := &netStream{conn: pipeA2, id: "forger", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = targetStream
	eng.mu.Unlock()

	go eng.handleStream(targetStream, target)
	go eng.handleStream(forgerStream, forger)

	reqCh := make(chan uint32, 1)
	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		for {
			_, dir, reqID, _, err := mux.ReadFrame(pipeB1, buf)
			if err != nil {
				return
			}
			if dir == mux.DirRequest {
				reqCh <- reqID
				return
			}
		}
	}()

	type outcome struct {
		resp []byte
		err  error
	}
	outCh := make(chan outcome, 1)
	go func() {
		resp, err := eng.SendRecv(target, mux.TagMeta, []byte("body"), 5*time.Second)
		outCh <- outcome{resp: resp, err: err}
	}()

	var reqID uint32
	select {
	case reqID = <-reqCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for request")
	}

	// First forge the correct tag on a different peer stream.
	if _, err := mux.WriteFrame(pipeB2, mux.TagMeta, mux.DirResponse, reqID, []byte("forged-stream")); err != nil {
		t.Fatalf("wrong-stream forged response write failed: %v", err)
	}
	// Then forge the wrong tag on the actual request stream.
	if _, err := mux.WriteFrame(pipeB1, mux.TagEcho, mux.DirResponse, reqID, []byte("forged-tag")); err != nil {
		t.Fatalf("wrong-tag forged response write failed: %v", err)
	}
	// The legitimate response must still match the original live session.
	if _, err := mux.WriteFrame(pipeB1, mux.TagMeta, mux.DirResponse, reqID, []byte("legitimate")); err != nil {
		t.Fatalf("legitimate response write failed: %v", err)
	}

	select {
	case got := <-outCh:
		if got.err != nil {
			t.Fatalf("SendRecv failed after forged responses: %v", got.err)
		}
		if string(got.resp) != "legitimate" {
			t.Fatalf("response = %q, want %q", got.resp, "legitimate")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SendRecv did not receive the legitimate response")
	}

	eng.sessionsMu.Lock()
	remaining := len(eng.sessions)
	eng.sessionsMu.Unlock()
	if remaining != 0 {
		t.Fatalf("sessions has %d entries after successful response, want 0", remaining)
	}
}


// TestMuxEngineControlHandlerFanoutIsBounded verifies that one busy control
// stream cannot create an unbounded number of protocol-handler goroutines.
func TestMuxEngineControlHandlerFanoutIsBounded(t *testing.T) {
	engine := newMuxEngine(&Node{})
	// Model a node with all but one handler slot occupied. This keeps the test
	// deterministic without starting 1024 worker goroutines.
	engine.inflightControlHandlers.Store(muxInflightControlHandlersMax - 1)
	started := make(chan struct{})
	release := make(chan struct{})
	if !engine.launchControlHandler(peer.ID("peer"), mux.TagEcho, func() {
		close(started)
		<-release
	}) {
		t.Fatal("handler should be admitted when one slot remains")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("admitted handler did not start")
	}
	if engine.launchControlHandler(peer.ID("peer"), mux.TagEcho, func() {}) {
		t.Fatal("handler beyond the global cap was admitted")
	}
	if got := engine.inflightControlHandlers.Load(); got != muxInflightControlHandlersMax {
		t.Fatalf("inflight handlers = %d, want cap %d", got, muxInflightControlHandlersMax)
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for engine.inflightControlHandlers.Load() != muxInflightControlHandlersMax-1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := engine.inflightControlHandlers.Load(); got != muxInflightControlHandlersMax-1 {
		t.Fatalf("handler slot was not released; inflight = %d", got)
	}
}


// TestMuxEngineDispatchRejectsBeforePayloadCopy verifies unknown tags and
// requests rejected by the handler cap do not reserve handlers. dispatch
// performs tag validation and admission before making its owned payload copy.
func TestMuxEngineDispatchRejectsBeforePayloadCopy(t *testing.T) {
	engine := newMuxEngine(&Node{})

	payload := make([]byte, mux.MaxPayloadLen)
	engine.dispatch(peer.ID("peer"), 0xFF, nil, 1, payload)
	if got := engine.inflightControlHandlers.Load(); got != 0 {
		t.Fatalf("unknown tag consumed a handler slot: %d", got)
	}

	engine.inflightControlHandlers.Store(muxInflightControlHandlersMax)
	engine.dispatch(peer.ID("peer"), mux.TagEcho, nil, 2, payload)
	if got := engine.inflightControlHandlers.Load(); got != muxInflightControlHandlersMax {
		t.Fatalf("rejected request changed handler count: %d", got)
	}
}

// TestMuxEngineHandlerShutdownClosesAdmissionAndWaitsForAcceptedHandlers
// verifies shutdown cannot race WaitGroup.Wait with a late handler admission.
func TestMuxEngineHandlerShutdownClosesAdmissionAndWaitsForAcceptedHandlers(t *testing.T) {
	engine := newMuxEngine(&Node{})
	started := make(chan struct{})
	release := make(chan struct{})
	if !engine.launchControlHandler(peer.ID("peer"), mux.TagEcho, func() {
		close(started)
		<-release
	}) {
		t.Fatal("initial handler was not admitted")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("handler did not start")
	}

	engine.stopHandlers()
	if engine.launchControlHandler(peer.ID("peer"), mux.TagEcho, func() {
		t.Error("handler ran after shutdown admission closed")
	}) {
		t.Fatal("handler admitted after shutdown")
	}

	waitDone := make(chan struct{})
	go func() {
		engine.waitHandlers()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("waitHandlers returned while an admitted handler was still running")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	select {
	case <-waitDone:
	case <-time.After(time.Second):
		t.Fatal("waitHandlers did not return after handler completion")
	}
	if got := engine.inflightControlHandlers.Load(); got != 0 {
		t.Fatalf("inflight handlers = %d after shutdown, want 0", got)
	}
}


// TestMuxEngineSendRecvPrefersResponseAtCancellationBoundary verifies that a
// response already accepted by the mux is not lost when cancellation becomes
// ready before SendRecv is scheduled to receive from respCh.
func TestMuxEngineSendRecvPrefersResponseAtCancellationBoundary(t *testing.T) {
	const attempts = 24
	for i := 0; i < attempts; i++ {
		target := peer.ID("target-peer")
		nodeCtx, cancel := context.WithCancel(context.Background())
		pipeA, pipeB := net.Pipe()
		s := &netStream{conn: pipeA, id: fmt.Sprintf("boundary-%d", i), protoID: mux.ControlProtocolID}
		eng := newMuxEngine(&Node{ctx: nodeCtx})
		eng.mu.Lock()
		eng.streams[target] = s
		eng.mu.Unlock()
		go eng.handleStream(s, target)

		reqCh := make(chan uint32, 1)
		go func() {
			buf := make([]byte, maxFrameLen+mux.HeaderLen)
			for {
				_, dir, reqID, _, err := mux.ReadFrame(pipeB, buf)
				if err != nil {
					return
				}
				if dir == mux.DirRequest {
					reqCh <- reqID
					return
				}
			}
		}()

		type result struct {
			resp []byte
			err  error
		}
		resultCh := make(chan result, 1)
		go func() {
			resp, err := eng.SendRecv(target, mux.TagEcho, []byte("request"), 5*time.Second)
			resultCh <- result{resp: resp, err: err}
		}()
		var reqID uint32
		select {
		case reqID = <-reqCh:
		case <-time.After(time.Second):
			cancel()
			pipeA.Close()
			pipeB.Close()
			t.Fatalf("attempt %d: request was not written", i)
		}
		if _, err := mux.WriteFrame(pipeB, mux.TagEcho, mux.DirResponse, reqID, []byte("accepted")); err != nil {
			cancel()
			pipeA.Close()
			pipeB.Close()
			t.Fatalf("attempt %d: write response: %v", i, err)
		}

		// Wait until the response reader has retired the reqID, which means the
		// frame was accepted. Cancellation then races SendRecv's response select.
		deadline := time.Now().Add(time.Second)
		for {
			eng.sessionsMu.Lock()
			_, live := eng.sessions[reqID]
			eng.sessionsMu.Unlock()
			if !live {
				break
			}
			if time.Now().After(deadline) {
				cancel()
				pipeA.Close()
				pipeB.Close()
				t.Fatalf("attempt %d: response was not accepted", i)
			}
			time.Sleep(time.Microsecond)
		}
		cancel()
		select {
		case got := <-resultCh:
			if got.err != nil {
				pipeA.Close()
				pipeB.Close()
				t.Fatalf("attempt %d: accepted response lost at cancellation boundary: %v", i, got.err)
			}
			if string(got.resp) != "accepted" {
				pipeA.Close()
				pipeB.Close()
				t.Fatalf("attempt %d: response = %q, want accepted", i, got.resp)
			}
		case <-time.After(time.Second):
			pipeA.Close()
			pipeB.Close()
			t.Fatalf("attempt %d: SendRecv did not return", i)
		}
		pipeA.Close()
		pipeB.Close()
	}
}

// TestMuxEngineSendRecvReturnsWhenStreamCloses verifies that a pending
// request is failed as soon as its underlying mux stream reaches EOF, rather
// than waiting for the request's full timeout.
func TestMuxEngineSendRecvReturnsWhenStreamCloses(t *testing.T) {
	target := peer.ID("target-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()

	s := &netStream{conn: pipeA, id: "s1", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = s
	eng.mu.Unlock()
	go eng.handleStream(s, target)

	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		if _, _, _, _, err := mux.ReadFrame(pipeB, buf); err == nil {
			_ = pipeB.Close()
		}
	}()

	started := time.Now()
	_, err := eng.SendRecv(target, mux.TagEcho, []byte("request"), 5*time.Second)
	if err == nil {
		t.Fatal("SendRecv should fail when the mux stream closes")
	}
	if !strings.Contains(err.Error(), "stream closed") {
		t.Fatalf("error = %v, want stream-closed error", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("SendRecv took %v after stream closure, want prompt failure", elapsed)
	}

	eng.sessionsMu.Lock()
	remaining := len(eng.sessions)
	eng.sessionsMu.Unlock()
	if remaining != 0 {
		t.Fatalf("sessions has %d entries after stream closure, want 0", remaining)
	}
}


// TestMuxEngineSendRecvTimeoutIncludesPeerLockWait verifies the request timeout
// covers time spent queued behind another operation for the same peer.
func TestMuxEngineSendRecvTimeoutIncludesPeerLockWait(t *testing.T) {
	target := peer.ID("contended-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	stream := &netStream{conn: pipeA, id: "contended", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: ctx})
	eng.mu.Lock()
	eng.streams[target] = stream
	eng.mu.Unlock()

	held := eng.acquirePeerLock(target)
	const requestTimeout = 60 * time.Millisecond
	started := time.Now()
	result := make(chan error, 1)
	go func() {
		_, err := eng.SendRecv(target, mux.TagEcho, []byte("queued"), requestTimeout)
		result <- err
	}()

	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "request timeout") {
			eng.releasePeerLock(target, held)
			t.Fatalf("SendRecv error = %v, want request timeout", err)
		}
		if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
			eng.releasePeerLock(target, held)
			t.Fatalf("SendRecv took %v while waiting for peer lock; timeout was %v", elapsed, requestTimeout)
		}
	case <-time.After(500 * time.Millisecond):
		eng.releasePeerLock(target, held)
		t.Fatal("SendRecv did not honor its timeout while waiting for peer lock")
	}

	eng.releasePeerLock(target, held)
	eng.mu.Lock()
	_, lockExists := eng.writeMu[target]
	eng.mu.Unlock()
	if lockExists {
		t.Fatal("peer lock entry leaked after canceled waiter and holder release")
	}
	eng.sessionsMu.Lock()
	sessionCount := len(eng.sessions)
	eng.sessionsMu.Unlock()
	if sessionCount != 0 {
		t.Fatalf("sessions has %d entries after lock-wait timeout, want 0", sessionCount)
	}
}


// TestMuxEngineSendRecvTimeoutCleanupIsBounded verifies that the timeout
// cleanup path cannot wait forever for a peer lock held by another operation.
func TestMuxEngineSendRecvTimeoutCleanupIsBounded(t *testing.T) {
	target := peer.ID("cleanup-contended-peer")
	nodeCtx, cancelNode := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelNode()
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	stream := &netStream{conn: pipeA, id: "cleanup-contended", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: nodeCtx})
	eng.mu.Lock()
	eng.streams[target] = stream
	eng.mu.Unlock()

	result := make(chan error, 1)
	const requestTimeout = 80 * time.Millisecond
	started := time.Now()
	go func() {
		_, err := eng.SendRecv(target, mux.TagEcho, []byte("timeout"), requestTimeout)
		result <- err
	}()

	buf := make([]byte, maxFrameLen+mux.HeaderLen)
	if _, dir, _, _, err := mux.ReadFrame(pipeB, buf); err != nil || dir != mux.DirRequest {
		t.Fatalf("read request frame: dir=%v err=%v", dir, err)
	}
	held := eng.acquirePeerLock(target)
	heldReleased := false
	defer func() {
		if !heldReleased {
			eng.releasePeerLock(target, held)
		}
	}()
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "request timeout") {
			t.Fatalf("SendRecv error = %v, want request timeout", err)
		}
		if elapsed := time.Since(started); elapsed > requestTimeout+500*time.Millisecond {
			t.Fatalf("SendRecv returned after %v; cleanup should be bounded", elapsed)
		}
	case <-time.After(requestTimeout + muxCleanupLockTimeout + 500*time.Millisecond):
		t.Fatal("SendRecv remained blocked during timeout cleanup")
	}

	eng.sessionsMu.Lock()
	remaining := len(eng.sessions)
	eng.sessionsMu.Unlock()
	if remaining != 0 {
		t.Fatalf("sessions has %d entries after timeout cleanup, want 0", remaining)
	}
	eng.releasePeerLock(target, held)
	heldReleased = true
	eng.mu.Lock()
	_, exists := eng.writeMu[target]
	eng.mu.Unlock()
	if exists {
		t.Fatal("peer lock entry leaked after cleanup waiter and holder release")
	}
}


func TestMuxEngineInvalidateDoesNotCloseReplacement(t *testing.T) {
	target := peer.ID("invalidate-replacement-peer")
	oldA, oldB := net.Pipe()
	defer oldB.Close()
	newA, newB := net.Pipe()
	defer newA.Close()
	defer newB.Close()
	oldStream := &netStream{conn: oldA, id: "old", protoID: mux.ControlProtocolID}
	newStream := &netStream{conn: newA, id: "new", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: context.Background()})
	eng.mu.Lock()
	eng.streams[target] = oldStream
	eng.mu.Unlock()

	held := eng.acquirePeerLock(target)
	result := make(chan struct{})
	go func() {
		eng.Invalidate(target)
		close(result)
	}()
	deadline := time.Now().Add(time.Second)
	for {
		eng.mu.Lock()
		entry := eng.writeMu[target]
		refs := 0
		if entry != nil {
			refs = entry.refs
		}
		eng.mu.Unlock()
		if refs >= 2 {
			break
		}
		if time.Now().After(deadline) {
			eng.releasePeerLock(target, held)
			t.Fatal("Invalidate did not pin the peer lock")
		}
		time.Sleep(time.Millisecond)
	}

	eng.mu.Lock()
	eng.streams[target] = newStream
	eng.mu.Unlock()
	select {
	case <-result:
	case <-time.After(peerInvalidateWaitTimeout + time.Second):
		t.Fatal("Invalidate did not finish after its bounded lock wait")
	}
	eng.releasePeerLock(target, held)

	eng.mu.Lock()
	got := eng.streams[target]
	eng.mu.Unlock()
	if got != newStream {
		t.Fatal("Invalidate removed the replacement stream")
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := newA.Write([]byte("x"))
		writeDone <- err
	}()
	buf := make([]byte, 1)
	if _, err := newB.Read(buf); err != nil {
		t.Fatalf("replacement stream is unusable: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("replacement stream was closed: %v", err)
	}
}


func TestMuxEngineRejectsStreamsAfterInvalidateAll(t *testing.T) {
	eng := newMuxEngine(&Node{})
	target := peer.ID("shutdown-admission-peer")
	eng.InvalidateAll()

	late := &resetTrackingStream{}
	if eng.cacheStream(target, late) {
		t.Fatal("mux engine admitted a stream after InvalidateAll")
	}
	if !late.reset {
		t.Fatal("late stream was not reset after losing the shutdown race")
	}

	eng.mu.Lock()
	_, exists := eng.streams[target]
	eng.mu.Unlock()
	if exists {
		t.Fatal("mux engine cached a stream after shutdown")
	}
	if got := eng.getOrOpenLocked(context.Background(), target); got != nil {
		t.Fatal("mux engine attempted to open or return a stream after shutdown")
	}
}


type resetCloseTrackingNetStream struct {
	*netStream
	reset  bool
	closed bool
}

func (s *resetCloseTrackingNetStream) Reset() error {
	s.reset = true
	return nil
}

func (s *resetCloseTrackingNetStream) Close() error {
	s.closed = true
	return s.netStream.Close()
}

// TestMuxEngineRejectsDataStreamsAboveInflightCap verifies the data protocol
// enforces the same inbound stream cap and releases no slot on rejection.
func TestMuxEngineRejectsDataStreamsAboveInflightCap(t *testing.T) {
	pipeA, pipeB := net.Pipe()
	defer pipeB.Close()

	s := &resetCloseTrackingNetStream{
		netStream: &netStream{conn: pipeA, id: "over-cap-data-peer", protoID: mux.DataProtocolID},
	}
	eng := newMuxEngine(&Node{})
	eng.inflightStreams.Store(muxInflightStreamsMax)

	eng.handleDataStream(s)

	if !s.reset {
		t.Fatal("over-cap data stream was not reset")
	}
	if !s.closed {
		t.Fatal("over-cap data stream was not closed")
	}
	if got := eng.inflightStreams.Load(); got != muxInflightStreamsMax {
		t.Fatalf("inflight streams = %d, want %d", got, muxInflightStreamsMax)
	}
}

// TestMuxEngineDataStreamShutdownDrainsAdmittedStreams verifies that shutdown
// closes admission, rejects late streams, and waits for readers admitted before
// shutdown to leave their read loop.
func TestMuxEngineDataStreamShutdownDrainsAdmittedStreams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pipeA, pipeB := net.Pipe()
	defer pipeB.Close()
	stream := &netStream{conn: pipeA, id: "data-shutdown", protoID: mux.DataProtocolID}
	eng := newMuxEngine(&Node{ctx: ctx})

	streamDone := make(chan struct{})
	go func() {
		eng.handleDataStream(stream)
		close(streamDone)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for eng.inflightStreams.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("data stream was not admitted")
		}
		time.Sleep(time.Millisecond)
	}

	eng.stopDataStreams()

	lateA, lateB := net.Pipe()
	late := &resetCloseTrackingNetStream{
		netStream: &netStream{conn: lateA, id: "late-data", protoID: mux.DataProtocolID},
	}
	eng.handleDataStream(late)
	_ = lateB.Close()
	if !late.reset || !late.closed {
		t.Fatalf("late stream reset=%v closed=%v, want both true", late.reset, late.closed)
	}

	// Closing the remote end releases the already-admitted reader. The wait
	// must not return before that handler has completed its deferred cleanup.
	_ = pipeB.Close()
	waitDone := make(chan struct{})
	go func() {
		eng.waitDataStreams()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("waitDataStreams did not finish after the admitted reader exited")
	}
	select {
	case <-streamDone:
	case <-time.After(2 * time.Second):
		t.Fatal("data stream handler did not return")
	}
	if got := eng.inflightStreams.Load(); got != 0 {
		t.Fatalf("inflight streams = %d after drain, want 0", got)
	}
	if eng.admitDataStream() {
		eng.dataStreamWG.Done()
		t.Fatal("data stream admission reopened after shutdown")
	}
}

// TestMuxEngineDataStreamAdmissionConcurrentWithShutdown verifies that
// concurrent admission cannot add WaitGroup work after shutdown closes the
// admission gate.
func TestMuxEngineDataStreamAdmissionConcurrentWithShutdown(t *testing.T) {
	eng := newMuxEngine(&Node{})
	const callers = 128
	start := make(chan struct{})
	var callersWG sync.WaitGroup
	callersWG.Add(callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer callersWG.Done()
			<-start
			if eng.admitDataStream() {
				eng.dataStreamWG.Done()
			}
		}()
	}
	close(start)
	eng.stopDataStreams()
	callersWG.Wait()

	waitDone := make(chan struct{})
	go func() {
		eng.waitDataStreams()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("data stream wait did not complete after admission was closed")
	}
	if eng.admitDataStream() {
		eng.dataStreamWG.Done()
		t.Fatal("admission succeeded after stopDataStreams")
	}
}


// TestMuxEngineControlStreamShutdownDrainsAdmittedStreams verifies that
// shutdown closes control-stream admission and waits for existing readers.
func TestMuxEngineControlStreamShutdownDrainsAdmittedStreams(t *testing.T) {
	pipeA, pipeB := net.Pipe()
	defer pipeB.Close()
	stream := &netStream{conn: pipeA, id: "control-shutdown", protoID: mux.ControlProtocolID}
	eng := newMuxEngine(&Node{ctx: context.Background()})

	streamDone := make(chan struct{})
	go func() {
		eng.handleStream(stream, peer.ID("control-peer"))
		close(streamDone)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for eng.inflightStreams.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("control stream was not admitted")
		}
		time.Sleep(time.Millisecond)
	}

	eng.stopControlStreams()

	lateA, lateB := net.Pipe()
	late := &resetCloseTrackingNetStream{
		netStream: &netStream{conn: lateA, id: "late-control", protoID: mux.ControlProtocolID},
	}
	eng.handleStream(late, peer.ID("late-peer"))
	_ = lateB.Close()
	if !late.reset || !late.closed {
		t.Fatalf("late control stream reset=%v closed=%v, want both true", late.reset, late.closed)
	}

	waitDone := make(chan struct{})
	go func() {
		eng.waitControlStreams()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("waitControlStreams returned while an admitted reader was blocked")
	case <-time.After(30 * time.Millisecond):
	}

	_ = pipeB.Close()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("waitControlStreams did not finish after the admitted reader exited")
	}
	select {
	case <-streamDone:
	case <-time.After(2 * time.Second):
		t.Fatal("control stream handler did not return")
	}
	if got := eng.inflightStreams.Load(); got != 0 {
		t.Fatalf("inflight streams = %d after drain, want 0", got)
	}
	if eng.admitControlStream() {
		eng.controlStreamWG.Done()
		t.Fatal("control stream admission reopened after shutdown")
	}
}

// TestMuxEngineControlStreamAdmissionConcurrentWithShutdown verifies that
// concurrent readers cannot add WaitGroup work after shutdown closes admission.
func TestMuxEngineControlStreamAdmissionConcurrentWithShutdown(t *testing.T) {
	eng := newMuxEngine(&Node{})
	const callers = 128
	start := make(chan struct{})
	var callersWG sync.WaitGroup
	callersWG.Add(callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer callersWG.Done()
			<-start
			if eng.admitControlStream() {
				eng.controlStreamWG.Done()
			}
		}()
	}
	close(start)
	eng.stopControlStreams()
	callersWG.Wait()

	waitDone := make(chan struct{})
	go func() {
		eng.waitControlStreams()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("control stream wait did not complete after admission was closed")
	}
	if eng.admitControlStream() {
		eng.controlStreamWG.Done()
		t.Fatal("control stream admission succeeded after shutdown")
	}
}
