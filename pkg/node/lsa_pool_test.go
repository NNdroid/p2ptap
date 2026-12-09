package node

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// parkedStream mimics the real deadlock trigger: an owner goroutine parked in
// a stream operation holding the per-peer mutex, for which ONLY a cross-goroutine
// Close wakes it (the libp2p stream contract). Invalidate must not sit on
// m.mu.Lock() forever — that exact hang wedged Android's P2PTap.stop() (holding
// the package mutex) inside Node.Close's InvalidateAll whenever host.Close
// timed out leaving a relay-ctrl tunnel stream alive, and the UI froze on
// "Stopping…" permanently.

type parkedStream struct {
	network.Stream // only Close is exercised; other methods would nil-panic on purpose
	closeCh        chan struct{}
	closeOnce      sync.Once
}

func (s *parkedStream) Close() error {
	s.closeOnce.Do(func() { close(s.closeCh) })
	return nil
}

func (s *parkedStream) Reset() error { return s.Close() }

func newTestStreamPool() *lsaStreamPool {
	return &lsaStreamPool{
		streams:  make(map[peer.ID]network.Stream),
		writeMu:  make(map[peer.ID]*lsaPeerLock),
		protocol: protocol.ID("/p2ptap/test/1.0.0"),
	}
}

func TestInvalidateSelfHealsParkedStreamOwner(t *testing.T) {
	pool := newTestStreamPool()
	target := peer.ID("parked-owner-peer")
	st := &parkedStream{closeCh: make(chan struct{})}
	pool.streams[target] = st

	m := pool.acquirePeerLock(target)
	ownerDone := make(chan struct{})
	go func() {
		defer func() { pool.releasePeerLock(target, m); close(ownerDone) }()
		<-st.closeCh // parked "inside ReadFrame", woken only by Close
	}()
	time.Sleep(50 * time.Millisecond) // owner is settled into its park

	start := time.Now()
	pool.Invalidate(target)
	elapsed := time.Since(start)

	if elapsed > peerInvalidateWaitTimeout+time.Second {
		t.Fatalf("Invalidate blocked %v — force-close did not self-heal the parked owner", elapsed)
	}
	select {
	case <-ownerDone:
	case <-time.After(3 * time.Second):
		t.Fatal("forced Close never woke the parked owner — stream Close contract violated")
	}

	pool.mu.Lock()
	_, still := pool.streams[target]
	pool.mu.Unlock()
	if still {
		t.Fatal("parked stream must be removed from the pool")
	}
}

func TestInvalidateBoundedAgainstStuckOwner(t *testing.T) {
	// Adversarial worst case: an owner that never releases m even after the
	// forced Close. Invalidate MUST still return in bounded time — that is the
	// guarantee Stop()/Node.Close can never hang again.
	pool := newTestStreamPool()
	target := peer.ID("stuck-owner-peer")
	m := pool.acquirePeerLock(target)
	st := &parkedStream{closeCh: make(chan struct{})}
	pool.streams[target] = st

	stop := make(chan struct{})
	ownerDone := make(chan struct{})
	go func() {
		<-stop
		pool.releasePeerLock(target, m)
		close(ownerDone)
	}()

	done := make(chan time.Duration, 1)
	go func() {
		s := time.Now()
		pool.Invalidate(target)
		done <- time.Since(s)
	}()
	maxWait := peerInvalidateWaitTimeout + 3*time.Second
	select {
	case d := <-done:
		if d > peerInvalidateWaitTimeout+time.Second {
			t.Fatalf("Invalidate exceeded its documented bound: %v", d)
		}
	case <-time.After(maxWait):
		close(stop)
		<-ownerDone
		t.Fatal("Invalidate never returned against a stuck owner — Stop() would hang forever")
	}
	close(stop)
	<-ownerDone
}


func TestLSAPoolInvalidateDoesNotCloseReplacement(t *testing.T) {
	pool := newTestStreamPool()
	target := peer.ID("invalidate-replacement-peer")
	old := &parkedStream{closeCh: make(chan struct{})}
	replacement := &parkedStream{closeCh: make(chan struct{})}
	m := pool.acquirePeerLock(target)
	pool.mu.Lock()
	pool.streams[target] = old
	pool.writeMu[target] = m
	pool.mu.Unlock()
	done := make(chan struct{})
	go func() {
		pool.Invalidate(target)
		close(done)
	}()
	// Wait until Invalidate has pinned the existing lock entry. This is a
	// deterministic barrier proving it captured old before we publish new.
	deadline := time.Now().Add(time.Second)
	for {
		pool.mu.Lock()
		refs := pool.writeMu[target].refs
		pool.mu.Unlock()
		if refs == 2 {
			break
		}
		if time.Now().After(deadline) {
			pool.releasePeerLock(target, m)
			t.Fatal("Invalidate did not pin the existing peer lock")
		}
		time.Sleep(time.Millisecond)
	}
	pool.mu.Lock()
	pool.streams[target] = replacement
	pool.mu.Unlock()

	select {
	case <-done:
	case <-time.After(peerInvalidateWaitTimeout + time.Second):
		t.Fatal("Invalidate did not finish after its bounded lock wait")
	}
	pool.releasePeerLock(target, m)

	pool.mu.Lock()
	got := pool.streams[target]
	pool.mu.Unlock()
	if got != replacement {
		t.Fatal("Invalidate removed the replacement stream")
	}
	select {
	case <-replacement.closeCh:
		t.Fatal("Invalidate closed the replacement stream")
	default:
	}
}


func TestLSAPeerLockEntriesAreReclaimed(t *testing.T) {
	pool := newTestStreamPool()
	for i := 0; i < 1000; i++ {
		target := peer.ID(fmt.Sprintf("churn-peer-%d", i))
		m := pool.acquirePeerLock(target)
		pool.releasePeerLock(target, m)
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if len(pool.writeMu) != 0 {
		t.Fatalf("writeMu retained %d idle peer locks after churn; want 0", len(pool.writeMu))
	}
}

func TestLSAPeerLockRetainedForWaiters(t *testing.T) {
	pool := newTestStreamPool()
	target := peer.ID("contended-peer")
	first := pool.acquirePeerLock(target)
	secondReady := make(chan *lsaPeerLock, 1)
	go func() { secondReady <- pool.acquirePeerLock(target) }()

	deadline := time.Now().Add(time.Second)
	for {
		pool.mu.Lock()
		refs := pool.writeMu[target].refs
		pool.mu.Unlock()
		if refs == 2 {
			break
		}
		if time.Now().After(deadline) {
			pool.releasePeerLock(target, first)
			t.Fatal("second caller did not pin the existing peer lock")
		}
		time.Sleep(time.Millisecond)
	}

	pool.releasePeerLock(target, first)
	second := <-secondReady
	if second != first {
		t.Fatal("waiter acquired a replacement peer lock")
	}
	pool.releasePeerLock(target, second)

	pool.mu.Lock()
	_, exists := pool.writeMu[target]
	pool.mu.Unlock()
	if exists {
		t.Fatal("peer lock should be removed after the final waiter releases it")
	}
}


func TestLSAPoolRejectsStreamsAfterInvalidateAll(t *testing.T) {
	pool := newTestStreamPool()
	target := peer.ID("shutdown-admission-peer")
	first := &parkedStream{closeCh: make(chan struct{})}
	if !pool.cacheLocked(target, first) {
		t.Fatal("pool rejected stream before shutdown")
	}

	pool.InvalidateAll()
	select {
	case <-first.closeCh:
	default:
		t.Fatal("InvalidateAll did not close the cached stream")
	}

	late := &parkedStream{closeCh: make(chan struct{})}
	if pool.cacheLocked(target, late) {
		t.Fatal("pool admitted a stream after InvalidateAll")
	}
	select {
	case <-late.closeCh:
	default:
		t.Fatal("late stream was not reset after losing the shutdown race")
	}

	lock := pool.acquirePeerLock(target)
	if got := pool.getOrOpenLocked(target); got != nil {
		pool.releasePeerLock(target, lock)
		t.Fatal("pool returned a cached/opened stream after shutdown")
	}
	pool.releasePeerLock(target, lock)
}
