package node

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	ma "github.com/multiformats/go-multiaddr"

	"p2ptap/pkg/config"
)

// TestClaimMpRepairIsSingleflightPerPeer verifies concurrent repair triggers
// cannot claim the same peer while a repair attempt is already reserved.
func TestClaimMpRepairIsSingleflightPerPeer(t *testing.T) {
	n := &Node{}
	pid := peer.ID("12D3KooWMultipathRepairSingleflight1")
	now := time.Now()

	const callers = 64
	var wg sync.WaitGroup
	var claims atomic.Int32
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if n.claimMpRepair(pid, now) {
				claims.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := claims.Load(); got != 1 {
		t.Fatalf("concurrent repair claims = %d, want exactly 1", got)
	}

	if n.claimMpRepair(pid, now.Add(time.Second)) {
		t.Fatal("repair claim succeeded inside the reservation window")
	}
	if !n.claimMpRepair(pid, now.Add(mpRepairRetryInterval+time.Second)) {
		t.Fatal("repair claim did not reopen after the reservation expired")
	}
}

// Regression test for a shipped crash: "panic: assignment to entry in nil map"
// in noteRelayUpgradeResult, taken from a live Android build. relayUpgradeFails
// and relayUpgradeNext are never allocated by NewNode, so the first failed
// direct-upgrade of a relay-only peer wrote into a nil map and killed the whole
// engine. Every path in this file must therefore survive a bare &Node{}, which
// is also how the in-package tests construct a Node.
func TestNoteRelayUpgradeResultOnBareNode(t *testing.T) {
	n := &Node{}
	pid := peer.ID("12D3KooWRelayOnlyPeerRegression01")

	for fails := 1; fails <= 7; fails++ {
		n.noteRelayUpgradeResult(pid, false, relayUpgradeMaxBackoff)

		if got := n.relayUpgradeFails[pid]; got != fails {
			t.Fatalf("failure %d: count = %d, want %d", fails, got, fails)
		}
		if fails < 2 {
			// A single failure is retried on the next tick: no backoff yet.
			if _, ok := n.relayUpgradeNext[pid]; ok {
				t.Fatalf("failure %d: expected no backoff entry", fails)
			}
			continue
		}
		want := relayUpgradeBaseBackoff << uint(fails-2)
		if want > relayUpgradeMaxBackoff {
			want = relayUpgradeMaxBackoff
		}
		deadline := time.Until(n.relayUpgradeNext[pid])
		if deadline < want-time.Second || deadline > want+time.Second {
			t.Fatalf("failure %d: backoff deadline %v, want within 1s of %v", fails, deadline, want)
		}
	}

	// Steady state: an unreachable peer costs one attempt per cap, not per tick.
	n.noteRelayUpgradeResult(pid, false, relayUpgradeMaxBackoff)
	if deadline := time.Until(n.relayUpgradeNext[pid]); deadline > relayUpgradeMaxBackoff+time.Second {
		t.Fatalf("backoff deadline %v exceeds the %v cap", deadline, relayUpgradeMaxBackoff)
	}

	// A successful upgrade clears both the count and the backoff, so a peer that
	// later becomes reachable is not throttled by its old failures.
	n.noteRelayUpgradeResult(pid, true, relayUpgradeMaxBackoff)
	if got := n.relayUpgradeFails[pid]; got != 0 {
		t.Fatalf("upgrade cleared, but failure count is still %d", got)
	}
	if _, ok := n.relayUpgradeNext[pid]; ok {
		t.Fatal("upgrade cleared, but a backoff entry is still present")
	}
}

// Regression test: time.Duration is int64 nanoseconds, so the old shift form
// relayUpgradeBaseBackoff << (fails-2) overflows at fails=30 and wraps to a
// negative value. A negative backoff stored as the next allowed attempt lands in
// the past, so relayUpgradeCandidates stops throttling the peer — after ~11h of
// consecutive failures (the cap holds from fails=7) a permanently unreachable
// peer would be dialed on every tick for the rest of the node's life.
func TestRelayUpgradeBackoffCannotOverflow(t *testing.T) {
	n := &Node{}
	pid := peer.ID("12D3KooWRelayOnlyPeerOverflow1")

	for call := 1; call <= 100; call++ {
		n.noteRelayUpgradeResult(pid, false, relayUpgradeMaxBackoff)
		if got := n.relayUpgradeFails[pid]; got != call {
			t.Fatalf("call %d: count = %d", call, got)
		}
		if call < 2 {
			// The first failure is retried immediately: no backoff yet.
			continue
		}
		deadline := time.Until(n.relayUpgradeNext[pid])
		if deadline <= 0 {
			t.Fatalf("call %d: non-positive backoff %v (overflow)", call, deadline)
		}
		if deadline > relayUpgradeMaxBackoff+time.Second {
			t.Fatalf("call %d: backoff %v exceeds the %v cap", call, deadline, relayUpgradeMaxBackoff)
		}
	}
}

// resolveRelayUpgradeMaxBackoff keeps a configured cap inside the range the
// backoff can honour: below the base step no cap is ever reached, which would
// silently disable the throttle; past a few hours a peer that regained a direct
// path would wait that long to be upgraded.
func TestResolveRelayUpgradeMaxBackoffClamps(t *testing.T) {
	for _, v := range []time.Duration{
		0,
		-time.Minute,
		time.Second,
		config.RelayUpgradeMaxBackoffMin - 1,
		config.RelayUpgradeMaxBackoffMax + 1,
		24 * time.Hour,
	} {
		if got := resolveRelayUpgradeMaxBackoff(v); got != relayUpgradeMaxBackoff {
			t.Fatalf("clamp(%v) = %v, want the %v default", v, got, relayUpgradeMaxBackoff)
		}
	}
	for _, v := range []time.Duration{
		config.RelayUpgradeMaxBackoffMin,
		5 * time.Minute,
		relayUpgradeMaxBackoff,
		config.RelayUpgradeMaxBackoffMax,
	} {
		if got := resolveRelayUpgradeMaxBackoff(v); got != v {
			t.Fatalf("clamp(%v) = %v, want unchanged", v, got)
		}
	}
}

// The cap is a live value, not a compile-time constant: a 2-minute cap must be
// honoured for the whole failure streak, not only until the 30-minute default
// would have kicked in.
func TestRelayUpgradeBackoffHonoursConfiguredCap(t *testing.T) {
	const limit = 2 * time.Minute
	n := &Node{}
	pid := peer.ID("12D3KooWRelayOnlyPeerCapLimit1")

	for call := 1; call <= 10; call++ {
		n.noteRelayUpgradeResult(pid, false, limit)
		if call < 2 {
			continue
		}
		deadline := time.Until(n.relayUpgradeNext[pid])
		if deadline <= 0 {
			t.Fatalf("call %d: non-positive backoff %v", call, deadline)
		}
		if deadline > limit+time.Second {
			t.Fatalf("call %d: backoff %v exceeds the configured %v cap", call, deadline, limit)
		}
	}
}

// A success must not allocate the backoff maps: they exist to throttle
// failures, and a peer that upgraded needs no throttle until it fails again.
// It does record the direct epoch it just entered, so the loop can tell a flap
// apart from a genuinely new candidate.
func TestNoteRelayUpgradeSuccessOnlyRecordsTheDirectEpoch(t *testing.T) {
	n := &Node{}
	pid := peer.ID("12D3KooWRelayOnlyPeerSuccess0001")

	before := time.Now()
	n.noteRelayUpgradeResult(pid, true, relayUpgradeMaxBackoff)

	if n.relayUpgradeFails != nil || n.relayUpgradeNext != nil {
		t.Fatal("successful upgrade on an unrecorded peer must not allocate the backoff maps")
	}
	last, ok := n.relayUpgradeLastDirect[pid]
	if !ok {
		t.Fatal("successful upgrade did not record the direct epoch")
	}
	if last.Before(before) || last.After(time.Now()) {
		t.Fatalf("direct epoch %v is outside the call window starting %v", last, before)
	}
}

// clearRelayOnlyPeer and isRelayOnlyPeer delete from nil maps, which is legal;
// the whole relay-only bookkeeping must stay usable on a bare &Node{}.
func TestRelayOnlyBookkeepingOnBareNode(t *testing.T) {
	n := &Node{}
	pid := peer.ID("12D3KooWRelayOnlyPeerBookkeep1")

	n.clearRelayOnlyPeer(pid) // no-op before marking
	n.markRelayOnlyPeer(pid)
	if !n.isRelayOnlyPeer(pid) {
		t.Fatal("peer marked relay-only but isRelayOnlyPeer reports false")
	}
	n.noteRelayUpgradeResult(pid, false, relayUpgradeMaxBackoff)
	n.clearRelayOnlyPeer(pid)

	if n.isRelayOnlyPeer(pid) {
		t.Fatal("clearRelayOnlyPeer did not clear the classification")
	}
	if got := n.relayUpgradeFails[pid]; got != 0 {
		t.Fatalf("clearRelayOnlyPeer did not reset the failure count: %d", got)
	}
}

// Backoff gates candidacy: a single failure is retried immediately, the second
// one starts the window, and the window expiring admits the peer back.
func TestRelayUpgradeCandidatesHonourBackoff(t *testing.T) {
	n := &Node{}
	throttled := peer.ID("12D3KooWRelayOnlyPeerThrott01")
	free := peer.ID("12D3KooWRelayOnlyPeerFree00001")

	n.markRelayOnlyPeer(throttled)
	n.markRelayOnlyPeer(free)

	now := time.Now()
	assertCandidates(t, n, relayUpgradeFlapWindow, now, []peer.ID{throttled, free}, "with no failures recorded")

	n.noteRelayUpgradeResult(throttled, false, relayUpgradeMaxBackoff) // fails=1: still eligible
	assertCandidates(t, n, relayUpgradeFlapWindow, now, []peer.ID{throttled, free}, "after one failure (no backoff yet)")

	n.noteRelayUpgradeResult(throttled, false, relayUpgradeMaxBackoff) // fails=2: 1m backoff starts
	assertCandidates(t, n, relayUpgradeFlapWindow, now, []peer.ID{free}, "inside the backoff window")

	assertCandidates(t, n, relayUpgradeFlapWindow, now.Add(relayUpgradeBaseBackoff+time.Minute),
		[]peer.ID{throttled, free}, "after the backoff window elapsed")
}

// Regression test: a success cleared the backoff outright, so a peer whose
// direct path only sometimes survives a hole punch was redialled on every tick
// for the node's whole life. Each of those successes runs PurgeCircuitStreams
// plus three pool invalidations, so the upgrade loop churned the peer's streams
// forever instead of converging. The flap window holds such a peer back until
// it elapses, and it does expire, so a genuinely restored direct path is still
// picked up.
func TestRelayUpgradeFlapWindow(t *testing.T) {
	n := &Node{}
	flapping := peer.ID("12D3KooWRelayOnlyPeerFlap001")
	stable := peer.ID("12D3KooWRelayOnlyPeerStable01")

	n.markRelayOnlyPeer(flapping)
	n.markRelayOnlyPeer(stable)

	now := time.Now()

	// A peer never upgraded through this loop is not suppressed: the first
	// attempt of a genuine relay-only peer must not be delayed.
	assertCandidates(t, n, relayUpgradeFlapWindow, now, []peer.ID{flapping, stable}, "with no direct epoch recorded")

	// A successful upgrade clears the relay-only mark, so the peer stops being a
	// candidate at all until it drops back to relay. The direct epoch survives
	// the clear — that is what starts the window later.
	n.noteRelayUpgradeResult(flapping, true, relayUpgradeMaxBackoff)
	n.clearRelayOnlyPeer(flapping)
	assertCandidates(t, n, relayUpgradeFlapWindow, time.Now(), []peer.ID{stable}, "while directly connected")

	// Observed back on the relay: the flap window starts, and the peer rides the
	// circuit relay for its length.
	n.markRelayOnlyPeer(flapping)
	assertCandidates(t, n, relayUpgradeFlapWindow, time.Now(), []peer.ID{stable}, "inside the flap window")
	assertCandidates(t, n, relayUpgradeFlapWindow, now.Add(relayUpgradeFlapWindow-time.Second), []peer.ID{stable}, "just before it expires")
	assertCandidates(t, n, relayUpgradeFlapWindow, now.Add(relayUpgradeFlapWindow+time.Second), []peer.ID{flapping, stable}, "after it expired")

	// A second flap starts a fresh window, so a marginal path cannot churn every
	// tick.
	n.noteRelayUpgradeResult(flapping, true, relayUpgradeMaxBackoff)
	n.clearRelayOnlyPeer(flapping)
	n.markRelayOnlyPeer(flapping)
	assertCandidates(t, n, relayUpgradeFlapWindow, time.Now(), []peer.ID{stable}, "inside a second flap window")
}

// The flap window is a live config value, so it must be honoured for a
// configured value too: each peer is held back by its own window, measured
// from when it held direct, not by the compile-time default. Epochs are
// stamped directly so no assertion depends on wall-clock timing.
func TestRelayUpgradeFlapWindowHonoursConfiguredWindow(t *testing.T) {
	n := &Node{}
	// Held back until now+30s with a 1m window.
	recent := peer.ID("12D3KooWRelayOnlyPeerRecent001")
	// Held back until now+10s with a 1m window.
	older := peer.ID("12D3KooWRelayOnlyPeerOlder00001")
	now := time.Now()

	n.relayOnlyMu.Lock()
	if n.relayOnlyPeers == nil {
		n.relayOnlyPeers = make(map[peer.ID]bool)
	}
	n.relayOnlyPeers[recent] = true
	n.relayOnlyPeers[older] = true
	if n.relayUpgradeLastDirect == nil {
		n.relayUpgradeLastDirect = make(map[peer.ID]time.Time)
	}
	n.relayUpgradeLastDirect[recent] = now.Add(-30 * time.Second)
	n.relayUpgradeLastDirect[older] = now.Add(-50 * time.Second)
	n.relayOnlyMu.Unlock()

	assertCandidates(t, n, time.Minute, now, []peer.ID{}, "both inside their own windows")
	assertCandidates(t, n, time.Minute, now.Add(11*time.Second), []peer.ID{older}, "one window elapsed, the other not")
	assertCandidates(t, n, time.Minute, now.Add(31*time.Second), []peer.ID{recent, older}, "both windows elapsed")
	assertCandidates(t, n, 2*time.Minute, now.Add(11*time.Second), []peer.ID{}, "a longer window holds both back")
	assertCandidates(t, n, 2*time.Minute, now.Add(121*time.Second), []peer.ID{recent, older}, "the longer window expired too")
}

// resolveRelayUpgradeFlapWindow keeps a configured window inside the range the
// upgrade loop can honour: below the smallest tick interval a window could
// never suppress an attempt, so it would silently disable the throttle, and
// past an hour a peer that regained a direct path would wait that long.
func TestResolveRelayUpgradeFlapWindowClamps(t *testing.T) {
	for _, v := range []time.Duration{
		0,
		-time.Minute,
		time.Second,
		config.RelayUpgradeFlapWindowMin - 1,
		config.RelayUpgradeFlapWindowMax + 1,
		24 * time.Hour,
	} {
		if got := resolveRelayUpgradeFlapWindow(v); got != relayUpgradeFlapWindow {
			t.Fatalf("clamp(%v) = %v, want the %v default", v, got, relayUpgradeFlapWindow)
		}
	}
	for _, v := range []time.Duration{
		config.RelayUpgradeFlapWindowMin,
		5 * time.Minute,
		relayUpgradeFlapWindow,
		config.RelayUpgradeFlapWindowMax,
	} {
		if got := resolveRelayUpgradeFlapWindow(v); got != v {
			t.Fatalf("clamp(%v) = %v, want unchanged", v, got)
		}
	}
}

func assertCandidates(t *testing.T, n *Node, flapWindow time.Duration, now time.Time, want []peer.ID, ctx string) {
	t.Helper()
	out := n.relayUpgradeCandidates(now, flapWindow)
	if len(out) != len(want) {
		t.Fatalf("%s: got %d candidate(s), want %d: %v", ctx, len(out), len(want), out)
	}
	for _, p := range want {
		got := false
		for _, q := range out {
			if q.String() == p.String() {
				got = true
				break
			}
		}
		if !got {
			t.Fatalf("%s: %s missing from candidates %v", ctx, p, out)
		}
	}
}

// TestRelayOnlyPeerIDsIncludesPeersInDirectDialBackoff verifies that ICE
// signaling can continue for relay-only peers even while ordinary direct dials
// are suppressed by their independent retry backoff.
func TestRelayOnlyPeerIDsIncludesPeersInDirectDialBackoff(t *testing.T) {
	pid := peer.ID("relay-only-backoff")
	n := &Node{
		relayOnlyPeers:  map[peer.ID]bool{pid: true},
		relayUpgradeNext: map[peer.ID]time.Time{pid: time.Now().Add(time.Hour)},
	}
	got := n.relayOnlyPeerIDs()
	if len(got) != 1 || got[0] != pid {
		t.Fatalf("relayOnlyPeerIDs() = %v, want [%s] despite direct-dial backoff", got, pid)
	}
}

func TestAllDirectUpgradePeersIncludesBootRelayedPeers(t *testing.T) {
	bootHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatalf("bootHost: %v", err)
	}
	t.Cleanup(func() { _ = bootHost.Close() })

	nodeHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatalf("nodeHost: %v", err)
	}
	t.Cleanup(func() { _ = nodeHost.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	if err := nodeHost.Connect(ctx, peer.AddrInfo{ID: bootHost.ID(), Addrs: bootHost.Addrs()}); err != nil {
		t.Fatalf("connect boot: %v", err)
	}

	bootMA := fmt.Sprintf("%s/p2p/%s", bootHost.Addrs()[0].String(), bootHost.ID().String())
	targetID := peer.ID("12D3KooWBootRelayedTarget00001")
	n := &Node{
		Host:           nodeHost,
		Config:         &config.Config{BootstrapPeers: []string{bootMA}},
		bootRelayConns: map[peer.ID]*bootRelayConn{bootHost.ID(): {}},
		ctx:            ctx,
		cancel:         cancel,
	}
	n.peerMeta.Store(targetID, PeerMeta{NodeName: "peerB"})

	peers := n.allDirectUpgradePeers()
	if len(peers) != 1 || peers[0] != targetID {
		t.Fatalf("allDirectUpgradePeers() = %v, want [%s]", peers, targetID)
	}
	cands := n.allDirectUpgradeCandidates(time.Now(), relayUpgradeFlapWindow)
	if len(cands) != 1 || cands[0] != targetID {
		t.Fatalf("allDirectUpgradeCandidates() = %v, want [%s]", cands, targetID)
	}

	// Exponential backoff must also gate boot-relayed peers after consecutive failures.
	n.noteRelayUpgradeResult(targetID, false, relayUpgradeMaxBackoff)
	n.noteRelayUpgradeResult(targetID, false, relayUpgradeMaxBackoff)
	if after := n.allDirectUpgradeCandidates(time.Now(), relayUpgradeFlapWindow); len(after) != 0 {
		t.Fatalf("expected backoff to suppress %s, got %v", targetID, after)
	}
}

func TestEnsureBootQUICConnectionDialsAdvertisedQUIC(t *testing.T) {
	bootHost, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"),
	)
	if err != nil {
		t.Fatalf("boot host: %v", err)
	}
	t.Cleanup(func() { _ = bootHost.Close() })

	clientHost, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"),
	)
	if err != nil {
		t.Fatalf("client host: %v", err)
	}
	t.Cleanup(func() { _ = clientHost.Close() })

	var tcpAddr, quicAddr ma.Multiaddr
	for _, a := range bootHost.Addrs() {
		switch TransportOf(a) {
		case "tcp":
			tcpAddr = a
		case "quic":
			quicAddr = a
		}
	}
	if tcpAddr == nil || quicAddr == nil {
		t.Fatalf("expected both tcp and quic addrs on bootHost, got %v", bootHost.Addrs())
	}

	// Connect over TCP ONLY first (simulating TCP-only bootstrap config or TCP winning the race).
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	if err := clientHost.Connect(ctx, peer.AddrInfo{ID: bootHost.ID(), Addrs: []ma.Multiaddr{tcpAddr}}); err != nil {
		t.Fatalf("initial TCP connect: %v", err)
	}
	hasQUIC := func() bool {
		for _, c := range clientHost.Network().ConnsToPeer(bootHost.ID()) {
			if c != nil && !c.IsClosed() && TransportOfConn(c) == "quic" {
				return true
			}
		}
		return false
	}
	if hasQUIC() {
		t.Fatal("expected only TCP connection initially")
	}

	// Simulate Identify revealing the boot's QUIC address in Peerstore.
	clientHost.Peerstore().AddAddr(bootHost.ID(), quicAddr, peerstore.PermanentAddrTTL)
	cfg := config.DefaultConfig()
	cfg.Transports.EnableQUICReuse = true
	n := &Node{
		Host:   clientHost,
		Config: cfg,
		ctx:    ctx,
		cancel: cancel,
	}
	n.ensureBootQUICConnection(bootHost.ID())

	if !hasQUIC() {
		t.Fatalf("expected ensureBootQUICConnection to establish a QUIC connection; conns=%d",
			len(clientHost.Network().ConnsToPeer(bootHost.ID())))
	}
	// Verify client retains TCP and added QUIC (not Connectedness NotConnected).
	if clientHost.Network().Connectedness(bootHost.ID()) != network.Connected {
		t.Fatal("expected Connected state to bootHost")
	}
}
