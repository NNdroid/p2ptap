package node

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"

	mux "p2ptap/pkg/mux"
)

type lifecycleLogicalStream struct {
	network.Stream
	conn       network.Conn
	connCalled chan struct{}
	connOnce   sync.Once
}

func (s *lifecycleLogicalStream) Conn() network.Conn {
	if s.connCalled != nil {
		s.connOnce.Do(func() { close(s.connCalled) })
	}
	return s.conn
}

type lifecycleLogicalConn struct {
	*netConn
	remote peer.ID
	addr   ma.Multiaddr
}

func (c *lifecycleLogicalConn) RemotePeer() peer.ID { return c.remote }
func (c *lifecycleLogicalConn) RemoteMultiaddr() ma.Multiaddr { return c.addr }

func TestMuxEngineDropConnStreamsNilRemoteMultiaddr(t *testing.T) {
	target := peer.ID("boot-relay-peer")
	pipeA, _ := net.Pipe()
	defer pipeA.Close()
	base := &netStream{conn: pipeA, id: "logical", protoID: mux.ControlProtocolID}
	st := &lifecycleLogicalStream{
		Stream: base,
		conn:   &lifecycleLogicalConn{netConn: &netConn{}, remote: target},
	}
	engine := newMuxEngine(&Node{ctx: context.Background()})
	engine.mu.Lock()
	engine.streams[target] = st
	engine.writeMu[target] = &peerWriteLock{}
	engine.mu.Unlock()

	if engine.DropConnStreams(target, &netConn{}) {
		t.Fatal("logical stream with nil multiaddr must not be dropped")
	}
	engine.mu.Lock()
	got := engine.streams[target]
	engine.mu.Unlock()
	if got != st {
		t.Fatal("logical stream was removed")
	}
}

func TestLSAPoolDropConnStreamsNilRemoteMultiaddr(t *testing.T) {
	pool := newTestStreamPool()
	target := peer.ID("boot-relay-peer")
	pipeA, _ := net.Pipe()
	defer pipeA.Close()
	base := &netStream{conn: pipeA, id: "logical", protoID: protocol.ID("/p2ptap/test/1.0.0")}
	st := &lifecycleLogicalStream{
		Stream: base,
		conn:   &lifecycleLogicalConn{netConn: &netConn{}, remote: target},
	}
	pool.mu.Lock()
	pool.streams[target] = st
	pool.writeMu[target] = &sync.Mutex{}
	pool.mu.Unlock()

	if pool.DropConnStreams(target, &netConn{}) {
		t.Fatal("logical stream with nil multiaddr must not be dropped")
	}
	pool.mu.Lock()
	got := pool.streams[target]
	pool.mu.Unlock()
	if got != st {
		t.Fatal("logical stream was removed")
	}
}

func TestMuxEngineSendRecvDoesNotHoldPeerLockWhileAwaitingResponse(t *testing.T) {
	target := peer.ID("target-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	st := &netStream{conn: pipeA, id: "concurrent", protoID: mux.ControlProtocolID}
	engine := newMuxEngine(&Node{ctx: ctx})
	engine.mu.Lock()
	engine.streams[target] = st
	engine.mu.Unlock()
	go engine.handleStream(st, target)

	echoSeen := make(chan struct{})
	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		_, dir, _, _, err := mux.ReadFrame(pipeB, buf)
		if err != nil || dir != mux.DirRequest {
			return
		}
		close(echoSeen)
		tag, dir, reqID, payload, err := mux.ReadFrame(pipeB, buf)
		if err != nil || dir != mux.DirRequest || tag != mux.TagLSA {
			return
		}
		_, _ = mux.WriteFrame(pipeB, tag, mux.DirResponse, reqID, append([]byte("ok:"), payload...))
	}()

	echoDone := make(chan error, 1)
	go func() {
		_, err := engine.SendRecv(target, mux.TagEcho, []byte("slow"), 3*time.Second)
		echoDone <- err
	}()
	select {
	case <-echoSeen:
	case <-time.After(time.Second):
		t.Fatal("Echo request was not written")
	}

	resp, err := engine.SendRecv(target, mux.TagLSA, []byte("independent"), time.Second)
	if err != nil {
		t.Fatalf("LSA request blocked behind outstanding Echo request: %v", err)
	}
	if string(resp) != "ok:independent" {
		t.Fatalf("LSA response = %q, want %q", resp, "ok:independent")
	}
	select {
	case err := <-echoDone:
		if err == nil {
			t.Fatal("unanswered Echo request unexpectedly succeeded")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Echo request did not finish")
	}
}

func TestMuxEngineSendRecvTimeoutEvictsUnsharedStream(t *testing.T) {
	target := peer.ID("timeout-peer")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pipeA, pipeB := net.Pipe()
	defer pipeB.Close()
	st := &netStream{conn: pipeA, id: "timeout", protoID: mux.ControlProtocolID}
	engine := newMuxEngine(&Node{ctx: ctx})
	engine.mu.Lock()
	engine.streams[target] = st
	engine.mu.Unlock()
	go engine.handleStream(st, target)

	readRequest := make(chan error, 1)
	go func() {
		buf := make([]byte, maxFrameLen+mux.HeaderLen)
		_, _, _, _, err := mux.ReadFrame(pipeB, buf)
		readRequest <- err
	}()
	_, err := engine.SendRecv(target, mux.TagEcho, []byte("no-reply"), 75*time.Millisecond)
	if err == nil {
		t.Fatal("unanswered request unexpectedly succeeded")
	}
	select {
	case readErr := <-readRequest:
		if readErr != nil {
			t.Fatalf("peer failed to receive the request: %v", readErr)
		}
	case <-time.After(time.Second):
		t.Fatal("peer did not receive the request")
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		engine.mu.Lock()
		_, exists := engine.streams[target]
		engine.mu.Unlock()
		if !exists {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timed-out unshared mux stream remained in the cache")
}


func TestMuxEngineDropConnStreamsDoesNotCloseReplacement(t *testing.T) {
	target := peer.ID("replaced-peer")
	addr, err := ma.NewMultiaddr("/ip4/192.0.2.10/tcp/4001")
	if err != nil { t.Fatal(err) }
	oldA, oldB := net.Pipe()
	defer oldB.Close()
	newA, newB := net.Pipe()
	defer newA.Close()
	defer newB.Close()
	oldStream := &lifecycleLogicalStream{
		Stream: &netStream{conn: oldA, id: "old", protoID: mux.ControlProtocolID},
		conn: &lifecycleLogicalConn{netConn: &netConn{}, remote: target, addr: addr},
		connCalled: make(chan struct{}),
	}
	newStream := &lifecycleLogicalStream{
		Stream: &netStream{conn: newA, id: "new", protoID: mux.ControlProtocolID},
		conn: &lifecycleLogicalConn{netConn: &netConn{}, remote: target, addr: addr},
	}
	engine := newMuxEngine(&Node{ctx: context.Background()})
	engine.mu.Lock()
	engine.streams[target] = oldStream
	engine.mu.Unlock()
	held := engine.acquirePeerLock(target)
	heldReleased := false
	defer func() {
		if !heldReleased {
			engine.releasePeerLock(target, held)
		}
	}()
	result := make(chan bool, 1)
	go func() { result <- engine.DropConnStreams(target, &lifecycleLogicalConn{netConn: &netConn{}, remote: target, addr: addr}) }()
	deadline := time.Now().Add(time.Second)
	for {
		engine.mu.Lock()
		entry := engine.writeMu[target]
		refs := 0
		if entry != nil { refs = entry.refs }
		engine.mu.Unlock()
		if refs >= 2 { break }
		if time.Now().After(deadline) {
			engine.releasePeerLock(target, held)
			t.Fatal("DropConnStreams did not pin the peer lock")
		}
		time.Sleep(time.Millisecond)
	}
	engine.mu.Lock()
	engine.streams[target] = newStream
	engine.mu.Unlock()
	select {
	case dropped := <-result:
		if !dropped { t.Fatal("DropConnStreams did not report the matching dead connection") }
	case <-time.After(peerInvalidateWaitTimeout + time.Second):
		t.Fatal("DropConnStreams did not finish after its bounded lock wait")
	}
	engine.releasePeerLock(target, held)
	heldReleased = true
	engine.mu.Lock()
	got := engine.streams[target]
	engine.mu.Unlock()
	if got != newStream { t.Fatal("DropConnStreams removed the replacement stream") }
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

func TestLSAPoolDropConnStreamsDoesNotCloseReplacement(t *testing.T) {
	target := peer.ID("replaced-peer")
	addr, err := ma.NewMultiaddr("/ip4/192.0.2.11/tcp/4001")
	if err != nil { t.Fatal(err) }
	oldA, oldB := net.Pipe()
	defer oldB.Close()
	newA, newB := net.Pipe()
	defer newA.Close()
	defer newB.Close()
	oldStream := &lifecycleLogicalStream{
		Stream: &netStream{conn: oldA, id: "old", protoID: protocol.ID("/p2ptap/test/1.0.0")},
		conn: &lifecycleLogicalConn{netConn: &netConn{}, remote: target, addr: addr},
		connCalled: make(chan struct{}),
	}
	newStream := &lifecycleLogicalStream{
		Stream: &netStream{conn: newA, id: "new", protoID: protocol.ID("/p2ptap/test/1.0.0")},
		conn: &lifecycleLogicalConn{netConn: &netConn{}, remote: target, addr: addr},
	}
	pool := newTestStreamPool()
	pool.mu.Lock()
	pool.streams[target] = oldStream
	pool.writeMu[target] = &sync.Mutex{}
	lock := pool.writeMu[target]
	pool.mu.Unlock()
	lock.Lock()
	result := make(chan bool, 1)
	go func() { result <- pool.DropConnStreams(target, &lifecycleLogicalConn{netConn: &netConn{}, remote: target, addr: addr}) }()
	select {
	case <-oldStream.connCalled:
	case <-time.After(time.Second):
		lock.Unlock()
		t.Fatal("LSA DropConnStreams did not inspect the original stream")
	}
	pool.mu.Lock()
	pool.streams[target] = newStream
	pool.mu.Unlock()
	select {
	case dropped := <-result:
		if !dropped { t.Fatal("DropConnStreams did not report the matching dead connection") }
	case <-time.After(peerInvalidateWaitTimeout + time.Second):
		lock.Unlock()
		t.Fatal("LSA DropConnStreams did not finish after its bounded lock wait")
	}
	lock.Unlock()
	pool.mu.Lock()
	got := pool.streams[target]
	pool.mu.Unlock()
	if got != newStream { t.Fatal("LSA DropConnStreams removed the replacement stream") }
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
