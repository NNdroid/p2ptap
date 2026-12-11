package node

import (
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

func TestStreamGateWaitsForAdmittedHandlers(t *testing.T) {
	g := newStreamGate(2)
	p := peer.ID("peer-a")
	if !g.acquire(p) {
		t.Fatal("initial admission rejected")
	}
	g.stop()

	waitDone := make(chan struct{})
	go func() {
		g.wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("wait returned while an admitted handler was still active")
	case <-time.After(20 * time.Millisecond):
	}

	if g.acquire(p) {
		t.Fatal("admission succeeded after stop")
	}
	g.release(p)
	select {
	case <-waitDone:
	case <-time.After(time.Second):
		t.Fatal("wait did not finish after handler release")
	}
}

func TestStreamGateAdmissionConcurrentWithStop(t *testing.T) {
	g := newStreamGate(256)
	const callers = 128
	start := make(chan struct{})
	var callersWG sync.WaitGroup
	callersWG.Add(callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer callersWG.Done()
			<-start
			if g.acquire(peer.ID("peer-a")) {
				g.release(peer.ID("peer-a"))
			}
		}()
	}
	close(start)
	g.stop()
	callersWG.Wait()

	done := make(chan struct{})
	go func() {
		g.wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("wait did not finish after concurrent admission closed")
	}
	if g.acquire(peer.ID("peer-a")) {
		t.Fatal("admission succeeded after stop")
	}
}
