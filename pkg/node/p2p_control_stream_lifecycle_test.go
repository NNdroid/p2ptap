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

	mux "p2ptap/pkg/mux"
)

type lifecycleLogicalStream struct {
	network.Stream
	conn network.Conn
}

func (s *lifecycleLogicalStream) Conn() network.Conn { return s.conn }

type lifecycleLogicalConn struct {
	*netConn
	remote peer.ID
}

func (c *lifecycleLogicalConn) RemotePeer() peer.ID { return c.remote }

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
