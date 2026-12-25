package node

import (
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// Tests for the connectivity-recovery fixes:
//
//   - ClearPathBreaker: an echo round trip re-admits only the physical path
//     carrying that probe; sibling paths retain independent cooldowns.
//   - pathReturnStale: the return-side blackhole signal that feeds the DWRR
//     weight demotion.
//   - filterRecentlyFailedAddrs: direct addresses of a fully-failed dial are
//     skipped for dialAddrFailTTL, never leaving a peer undialable.
//   - peerUnicastRxWithin / resetPingPongFailCountForPeer: broadcast floods no
//     longer keep a broken unicast return path immune to reconnect.
//   - scheduleStreamRepair: single-flight repair is skipped for bare
//     dispatchers (no node back-reference) instead of dereferencing a stub host.

const recoveryTestWANMA = "/ip4/203.0.113.7/tcp/4001" // TEST-NET-3, WAN tier

func TestClearPathBreakerOnlyReadmitsProbedPath(t *testing.T) {
	ps := NewPeerStreams(peer.ID("breaker-clear"))
	probed := &pathTestStream{ma: mustMA(recoveryTestWANMA), remotePeer: peer.ID("breaker-clear")}
	sibling := &pathTestStream{ma: mustMA("/ip4/203.0.113.8/tcp/4001"), remotePeer: peer.ID("breaker-clear")}

	ps.writeMu.Lock()
	ps.notePathFailureUnderLock(probed, time.Now())
	ps.notePathFailureUnderLock(probed, time.Now().Add(3*time.Second))
	ps.notePathFailureUnderLock(sibling, time.Now())
	ps.writeMu.Unlock()

	ps.ClearPathBreaker(recoveryTestWANMA)
	ps.writeMu.Lock()
	probedCooling := ps.pathCoolingLocked(probed, time.Now().Add(time.Second))
	siblingCooling := ps.pathCoolingLocked(sibling, time.Now().Add(time.Second))
	ps.writeMu.Unlock()
	if probedCooling {
		t.Fatal("the path that carried the successful probe must be re-admitted")
	}
	if !siblingCooling {
		t.Fatal("a sibling path must retain its independent cooldown")
	}
}

func TestClearPathBreakerNilAndEmptySafe(t *testing.T) {
	var ps *PeerStreams
	ps.ClearPathBreaker(recoveryTestWANMA)
	ps = NewPeerStreams(peer.ID("breaker-empty"))
	ps.ClearPathBreaker("")
	ps.ClearPathBreaker(recoveryTestWANMA) // no breaker armed; must be a no-op
}

func TestPathReturnStaleBlackholeDetection(t *testing.T) {
	n := &Node{}
	p := peer.ID("blackhole")
	path := recoveryTestWANMA

	// Never written: no verdict, weight untouched.
	if n.pathReturnStale(p, path, time.Now()) {
		t.Fatal("a path with no recorded traffic must not be judged stale")
	}

	// Actively written, nothing back: stale (the blackhole case).
	n.recordPeerTxBytesOnPath(p, path, 100, 1)
	if !n.pathReturnStale(p, path, time.Now()) {
		t.Fatal("actively written path with zero return traffic must be stale")
	}

	// A successful path-attributed echo is also return-path evidence, even
	// when the application has sent no TAP payload in the reverse direction.
	n.notePathProbeRx(p, path, time.Now())
	if n.pathReturnStale(p, path, time.Now()) {
		t.Fatal("successful echo probe must keep a one-way TAP path healthy")
	}
	if b, f, ok := n.pathRxStats(p, path); ok || b != 0 || f != 0 {
		t.Fatalf("control probe must not inflate TAP RX stats: bytes=%d frames=%d ok=%v", b, f, ok)
	}

	// A probe-only path is liveness state, not a traffic-attributed path row.
	probeOnlyPath := "/ip4/198.51.100.99/tcp/4001"
	n.notePathProbeRx(p, probeOnlyPath, time.Now())
	for _, got := range n.attributedPathsIndex()[p] {
		if got == probeOnlyPath {
			t.Fatal("probe-only path must not appear in traffic attribution index")
		}
	}

	// Return TAP traffic arrives: not stale.
	n.recordPeerRxBytesOnPath(p, path, 100)
	if n.pathReturnStale(p, path, time.Now()) {
		t.Fatal("path with fresh return traffic must not be stale")
	}

	// Return goes quiet while writes continue: stale again (synthetic times —
	// the counters are in-package state, so age them directly).
	tv, _ := n.pathTx.Load(pathKey{peer: p, path: path})
	tv.(*pathTxCounters).last.Store(time.Now().UnixNano())
	rv, _ := n.pathRx.Load(pathKey{peer: p, path: path})
	rv.(*pathRxCounters).last.Store(time.Now().Add(-2 * pathReturnStaleFor).UnixNano())
	probeStateValue, ok := n.pathProbeRx.Load(pathKey{peer: p, path: path})
	if !ok {
		t.Fatal("successful probe must have separate liveness state")
	}
	probeState := probeStateValue.(*pathProbeState)
	probeState.mu.Lock()
	probeState.last = time.Now().Add(-2 * pathReturnStaleFor).UnixNano()
	probeState.mu.Unlock()
	if !n.pathReturnStale(p, path, time.Now()) {
		t.Fatal("actively written path whose return went quiet must be stale")
	}

	// Writes stop: dormant, no verdict.
	tv.(*pathTxCounters).last.Store(time.Now().Add(-2 * pathReturnStaleFor).UnixNano())
	if n.pathReturnStale(p, path, time.Now()) {
		t.Fatal("dormant path must keep its weight (no verdict)")
	}
}

func TestMultipathWeightDemotesBlackholePath(t *testing.T) {
	n := &Node{}
	p := peer.ID("weight-demote")
	ps := NewPeerStreams(p)
	ps.node = n

	fast := &pathTestStream{ma: mustMA("/ip4/198.51.100.5/tcp/4001"), remotePeer: p} // TEST-NET-2 WAN
	bad := &pathTestStream{ma: mustMA(recoveryTestWANMA), remotePeer: p}

	now := time.Now()
	// Both paths measured at the same capacity: equal shares before the signal.
	for i := 0; i < 4; i++ {
		ps.recordStreamWrite(fast, 32*1024, 32*1024*time.Nanosecond, now)
		ps.recordStreamWrite(bad, 32*1024, 32*1024*time.Nanosecond, now)
	}
	// Only the healthy path carries return traffic; the bad path is actively
	// written but silent on the return side.
	n.recordPeerRxBytesOnPath(p, fast.Conn().RemoteMultiaddr().String(), 100)
	n.recordPeerTxBytesOnPath(p, bad.Conn().RemoteMultiaddr().String(), 100, 1)

	ps.writeMu.Lock()
	wFast := ps.mpWeightFor(fast, now)
	wBad := ps.mpWeightFor(bad, now)
	ps.writeMu.Unlock()

	if wBad*wFast <= 0 {
		t.Fatalf("weights must stay positive: fast=%v bad=%v", wFast, wBad)
	}
	if wBad >= wFast {
		t.Fatalf("blackhole path must be demoted below its sibling: fast=%v bad=%v", wFast, wBad)
	}
	if got := wBad * pathReturnDemotion; got < wFast*0.99 || got > wFast*1.01 {
		t.Fatalf("demotion must be the configured divisor: fast=%v bad=%v", wFast, wBad)
	}
}

func TestPathProbeStateIsSeparateAndExpiresSafely(t *testing.T) {
	n := &Node{}
	p := peer.ID("probe-lifecycle")
	path := recoveryTestWANMA
	now := time.Now()

	n.notePathProbeRx(p, path, now)
	if _, ok := n.pathRx.Load(pathKey{peer: p, path: path}); ok {
		t.Fatal("probe-only state must not allocate a TAP RX counter entry")
	}
	if got := len(n.attributedPathsIndex()[p]); got != 0 {
		t.Fatalf("probe-only path must not be attributed, got %d paths", got)
	}

	// Expired probe-only state is reclaimable.
	n.pruneStalePathProbeRx(now.Add(pathProbeStateTTL + time.Second))
	if _, ok := n.pathProbeRx.Load(pathKey{peer: p, path: path}); ok {
		t.Fatal("expired probe-only state must be removed")
	}

	// Refresh and cleanup may race. A successful refresh must either remain
	// published with its fresh timestamp or be retried onto a new entry.
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			for j := 0; j < 500; j++ {
				n.notePathProbeRx(p, path, now.Add(time.Duration(i*500+j)*time.Millisecond))
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for j := 0; j < 500; j++ {
			n.pruneStalePathProbeRx(now.Add(pathProbeStateTTL - time.Second))
		}
	}()
	close(start)
	wg.Wait()
	if _, ok := n.pathProbeRx.Load(pathKey{peer: p, path: path}); !ok {
		t.Fatal("concurrent refresh must not be lost to stale cleanup")
	}

	// Peer retirement owns all telemetry lifetimes, including probe-only state.
	n.forgetPeerTelemetry(p)
	if _, ok := n.pathProbeRx.Load(pathKey{peer: p, path: path}); ok {
		t.Fatal("peer telemetry cleanup must remove probe-only state")
	}
}

func TestLateEchoCannotRepublishRetiredPeerTelemetry(t *testing.T) {
	n := &Node{}
	p := peer.ID("late-echo-retirement")
	path := recoveryTestWANMA
	oldTime := time.Now()
	newTime := oldTime.Add(time.Second)

	oldLifetime, oldGeneration := n.capturePeerTelemetryGeneration(p)
	// Simulate reconnect/retirement while the old echo is still outstanding.
	n.forgetPeerTelemetry(p)
	newLifetime, newGeneration := n.capturePeerTelemetryGeneration(p)
	defer n.releasePeerTelemetryGeneration(p, oldLifetime)
	defer n.releasePeerTelemetryGeneration(p, newLifetime)

	if n.notePathProbeRxForGeneration(p, path, oldTime, oldLifetime, oldGeneration) {
		t.Fatal("late echo from retired lifetime must be rejected")
	}
	if _, ok := n.pathProbeRx.Load(pathKey{peer: p, path: path}); ok {
		t.Fatal("late retired echo must not recreate probe-only state")
	}
	if !n.notePathProbeRxForGeneration(p, path, newTime, newLifetime, newGeneration) {
		t.Fatal("echo from current lifetime must be accepted")
	}
	v, ok := n.pathProbeRx.Load(pathKey{peer: p, path: path})
	if !ok {
		t.Fatal("current echo must publish probe state")
	}
	state := v.(*pathProbeState)
	state.mu.Lock()
	got := state.last
	state.mu.Unlock()
	if got != newTime.UnixNano() {
		t.Fatalf("stale echo changed current probe timestamp: got %d want %d", got, newTime.UnixNano())
	}
}

func TestConcurrentLateEchoesCannotCrossPeerRetirement(t *testing.T) {
	n := &Node{}
	p := peer.ID("concurrent-late-echo")
	path := recoveryTestWANMA
	oldLifetime, oldGeneration := n.capturePeerTelemetryGeneration(p)
	n.forgetPeerTelemetry(p)
	newLifetime, newGeneration := n.capturePeerTelemetryGeneration(p)

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			for j := 0; j < 100; j++ {
				if n.notePathProbeRxForGeneration(p, path, time.Now().Add(time.Duration(i*100+j)*time.Nanosecond), oldLifetime, oldGeneration) {
					t.Errorf("retired echo unexpectedly published (worker=%d iteration=%d)", i, j)
					return
				}
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if !n.notePathProbeRxForGeneration(p, path, time.Now(), newLifetime, newGeneration) {
		t.Fatal("current lifetime must remain writable while stale echoes are rejected")
	}
	n.releasePeerTelemetryGeneration(p, oldLifetime)
	n.releasePeerTelemetryGeneration(p, newLifetime)
	if n.peerTelemetry != nil && len(n.peerTelemetry) != 0 {
		t.Fatalf("completed probe lifetimes must be reclaimed, retained=%d", len(n.peerTelemetry))
	}
}

func TestPathProbeCleanupPreservesPayloadCounters(t *testing.T) {
	n := &Node{}
	p := peer.ID("probe-preserve-payload")
	path := recoveryTestWANMA
	n.recordPeerRxBytesOnPathAt(p, path, 1234, time.Now().Add(-24*time.Hour))
	n.notePathProbeRx(p, path, time.Now().Add(-24*time.Hour))

	n.pruneStalePathProbeRx(time.Now())
	if _, ok := n.pathProbeRx.Load(pathKey{peer: p, path: path}); ok {
		t.Fatal("expired probe evidence should be removed")
	}
	if bytes, frames, ok := n.pathRxStats(p, path); !ok || bytes != 1234 || frames != 1 {
		t.Fatalf("payload counters must survive probe cleanup: bytes=%d frames=%d ok=%v", bytes, frames, ok)
	}
}

func TestFilterRecentlyFailedAddrs(t *testing.T) {
	n := &Node{}
	p := peer.ID("dialfail")
	direct := mustMA("/ip4/203.0.113.8/tcp/4001")
	// Built from components: a synthetic peer.ID string is not a parseable
	// /p2p component, and the filter only needs the /p2p-circuit marker.
	circuit := ma.Join(ma.StringCast("/ip4/203.0.113.9/tcp/4002"), ma.StringCast("/p2p-circuit"))
	other := mustMA("/ip4/203.0.113.10/tcp/4003")

	// Nothing marked: everything passes.
	if got := n.filterRecentlyFailedAddrs(p, []ma.Multiaddr{direct, circuit}); len(got) != 2 {
		t.Fatalf("unmarked addrs must pass: got %d, want 2", len(got))
	}

	// Marking skips circuit addrs entirely: only the direct one is marked.
	n.markDialFailedAddrs(p, []ma.Multiaddr{direct, circuit})
	got := n.filterRecentlyFailedAddrs(p, []ma.Multiaddr{direct, circuit, other})
	if len(got) != 2 {
		t.Fatalf("marked direct addr must be filtered, circuit and fresh kept: got %d", len(got))
	}
	for _, a := range got {
		if a.String() == direct.String() {
			t.Fatal("marked direct addr must not survive the filter")
		}
	}

	// The filter must never leave a peer with zero dialable addresses.
	if got := n.filterRecentlyFailedAddrs(p, []ma.Multiaddr{direct}); len(got) != 1 {
		t.Fatalf("all-marked set must fall back to the full set: got %d", len(got))
	}

	// A circuit address must not hide the fact that every direct candidate
	// was filtered: otherwise ForceDirectDial receives only /p2p-circuit and
	// the peer is locked out of direct retries for the entire failure TTL.
	got = n.filterRecentlyFailedAddrs(p, []ma.Multiaddr{direct, circuit})
	if len(got) != 2 || got[0].String() != direct.String() {
		t.Fatalf("when every direct address is recently failed, restore direct+circuit candidates; got %v", got)
	}

	// Clearing (success, rediscovery) re-admits everything.
	n.clearDialFailedAddrs(p)
	if got := n.filterRecentlyFailedAddrs(p, []ma.Multiaddr{direct, circuit}); len(got) != 2 {
		t.Fatalf("cleared marks must pass everything: got %d", len(got))
	}

	// Aged-out marks expire on their own.
	n.markDialFailedAddrs(p, []ma.Multiaddr{direct})
	n.dialFailAddrsMu.Lock()
	n.dialFailAddrs[p][direct.String()] = time.Now().Add(-2 * dialAddrFailTTL)
	n.dialFailAddrsMu.Unlock()
	if got := n.filterRecentlyFailedAddrs(p, []ma.Multiaddr{direct}); len(got) != 1 {
		t.Fatalf("aged-out mark must expire: got %d", len(got))
	}
}

func TestPeerUnicastRxWithinFallback(t *testing.T) {
	n := &Node{}
	p := peer.ID("unicast")

	// No unicast ever seen: fall back to the any-frame tracker.
	n.notePeerRx(p)
	if !n.peerUnicastRxWithin(p, time.Minute) {
		t.Fatal("peer without any unicast history must fall back to any-frame liveness")
	}

	// Fresh unicast counts.
	n.notePeerUnicastRx(p)
	if !n.peerUnicastRxWithin(p, time.Minute) {
		t.Fatal("fresh unicast frame must count as return-path liveness")
	}

	// Once unicast history exists, only unicast counts: a stale unicast
	// timestamp must not be rescued by fresh broadcast traffic (notePeerRx).
	m := n.peerLastUnicastRx.Load()
	(*m)[p].Store(time.Now().Add(-2 * time.Minute).UnixNano())
	n.notePeerRx(p) // simulates a broadcast flood keeping peerLastRx fresh
	if n.peerUnicastRxWithin(p, time.Minute) {
		t.Fatal("stale unicast must not count once unicast history exists")
	}
}

func TestResetPingPongFailCountUnicastOnly(t *testing.T) {
	n := &Node{}
	p := peer.ID("reset")
	c := n.pingPongFailCounterFor(p)
	c.Store(1)

	n.resetPingPongFailCountForPeer(p, false)
	if c.Load() != 1 {
		t.Fatal("broadcast frame must not reset the echo-failure counter")
	}
	n.resetPingPongFailCountForPeer(p, true)
	if c.Load() != 0 {
		t.Fatal("unicast frame must reset the echo-failure counter")
	}
}

// repairTestNet is the minimal network view a repair goroutine can probe:
// ConnsToPeer reports no connections, so EnsureStreamsOnAllConns exits
// immediately. Other methods stay unimplemented (the embedded nil interface
// panics if one is ever reached — that is the signal, not silent success).
type repairTestNet struct {
	network.Network
}

func (n *repairTestNet) ConnsToPeer(peer.ID) []network.Conn { return nil }

// repairTestHost is a stub host whose Network() is usable by the repair path,
// unlike strategyReplacementHost whose embedded nil host.Host panics on it.
type repairTestHost struct {
	host.Host
}

func (h *repairTestHost) Network() network.Network { return &repairTestNet{} }

func TestScheduleStreamRepairSkipsBareDispatcher(t *testing.T) {
	// armed reads the single-flight set the way production does — under
	// repairMu. The repair goroutine concurrently deletes its entry after the
	// coalescing delay, so an unlocked len() would be a data race the detector
	// flags (it did, in CI) even though the map access itself is tiny.
	armed := func(sd *StrategyDispatcher) int {
		sd.repairMu.Lock()
		defer sd.repairMu.Unlock()
		return len(sd.repairInFlight)
	}

	// A bare dispatcher (no node back-reference) — strategy-layer unit tests
	// build these against stub hosts whose embedded nil host.Host panics on
	// Network(). The repair trigger must opt out instead of dereferencing it.
	sd := NewStrategyDispatcher(&strategyReplacementHost{}, "fallback")
	sd.scheduleStreamRepair(peer.ID("bare"))
	if armed(sd) != 0 {
		t.Fatal("bare dispatcher must not arm a repair")
	}

	// A dispatcher WITH a node arms the repair even on a nil-ctx node fake; the
	// eventual EnsureStreamsOnAllConns must survive a minimal host. Wait past
	// the coalescing delay so the repair goroutine actually runs here — a panic
	// inside it would fail this test via the deferred goexit, not silently.
	sd = NewStrategyDispatcher(&repairTestHost{}, "fallback")
	sd.SetNode(&Node{})
	sd.scheduleStreamRepair(peer.ID("nilctx"))
	if armed(sd) == 0 {
		t.Fatal("dispatcher with a node must arm the repair")
	}
	sd.ClearPathBreaker(peer.ID("nilctx"), recoveryTestWANMA) // nil-safe read path while armed
	time.Sleep(3 * streamRepairDelay)
}
