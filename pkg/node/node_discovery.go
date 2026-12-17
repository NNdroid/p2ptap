package node

import (
	"fmt"
	"net"
	"sort"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	drouting "github.com/libp2p/go-libp2p/p2p/discovery/routing"
	"github.com/libp2p/go-libp2p/p2p/discovery/util"
	"github.com/multiformats/go-multiaddr"

	"p2ptap/pkg/routing"
)

func (n *Node) discoveryLoop() {
	defer n.wg.Done()

	// Domain-separated PSK derivation for the DHT rendezvous key. Using the
	// routing package's canonical PSKKeyBytes (hex-lowercased) + domain
	// separator ensures a mixed-case hex PSK resolves to the same rendezvous
	// key on both sides, and the hash cannot collide with another protocol's
	// raw-PSK hash.
	rendezvousString := "p2ptap-" + routing.DiscoRendezvousKey(n.Config.PSK)
	log.Debug("Generated secure rendezvous string for DHT discovery")

	// Initialize routing discovery
	routingDiscovery := drouting.NewRoutingDiscovery(n.DHT)

	// Advertise the hashed string as the rendezvous point
	util.Advertise(n.ctx, routingDiscovery, rendezvousString)

	// Helper for single discovery round
	runFind := func() {
		peerChan, err := routingDiscovery.FindPeers(n.ctx, rendezvousString)
		if err != nil {
			log.Debug("Error finding peers in DHT: %v", err)
			return
		}
		for p := range peerChan {
			if p.ID == n.Host.ID() || len(p.Addrs) == 0 {
				continue
			}

			// Feed newly discovered addresses to Peerstore for DCUtR hole punching
			n.Host.Peerstore().AddAddrs(p.ID, p.Addrs, 10*time.Minute)

			// Check if already connected; if not, initiate CONCURRENT connection with parallel race
			if n.Host.Network().Connectedness(p.ID) == network.NotConnected {
				log.Debug("DHT discovered new peer %s with addrs %v, connecting...", p.ID.String(), p.Addrs)
				go n.dialDiscoveredWithRetry(p, "discovered")
			}
		}
	}

	// Initial fast discovery burst on startup (1s, 4s, 10s)
	burstIntervals := []time.Duration{1 * time.Second, 4 * time.Second, 10 * time.Second}
	for _, delay := range burstIntervals {
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(delay):
			runFind()
		}
	}

	// Regular background discovery loop (every ~20s, jittered so the DHT/mDNS
	// re-query cadence does not present a fixed timing signature — jitter.go).
	const period = 20 * time.Second
	timer := newJitterTimer(period)
	defer timer.Stop()

	for {
		select {
		case <-n.ctx.Done():
			return
		case <-timer.C:
			runFind()
			timer.Reset(jitterInterval(period))
		}
	}
}

func (n *Node) isBootstrapPeer(pID peer.ID) bool {
	// Nil-safe: a partially-initialised Node (e.g. test fakes, or code paths
	// reached before Config is populated) must not panic here — just report
	// "not a bootstrap peer" rather than dereferencing a nil *Config.
	if n == nil || n.Config == nil {
		return false
	}
	if _, ok := n.discoveredBoots.Load(pID); ok {
		return true
	}
	return n.isConfiguredBootstrapPeer(pID)
}

// isConfiguredBootstrapPeer reports whether pID is a bootstrap peer the
// operator pinned in config, as opposed to one we discovered over the network.
//
// This is the trust boundary: a configured boot is trusted by the operator's
// own decision and so may be believed before we have a meta stream to it,
// whereas a discovered boot is a claim that arrived over the wire and must
// earn trust through a connection first.
func (n *Node) isConfiguredBootstrapPeer(pID peer.ID) bool {
	if n == nil || n.Config == nil {
		return false
	}
	for _, bStr := range n.Config.BootstrapPeers {
		ma, err := multiaddr.NewMultiaddr(bStr)
		if err != nil {
			continue
		}
		info, err := peer.AddrInfoFromP2pAddr(ma)
		if err != nil {
			continue
		}
		if info.ID == pID {
			return true
		}
	}
	return false
}

// markRelayOnlyPeer records that pID is only reachable through a circuit relay
// (its direct addresses are private/unreachable). Used to force relay-priority
// dialing and keepalive for that peer.
func (n *Node) markRelayOnlyPeer(pID peer.ID) {
	n.relayOnlyMu.Lock()
	if n.relayOnlyPeers == nil {
		n.relayOnlyPeers = make(map[peer.ID]bool)
	}
	n.relayOnlyPeers[pID] = true
	n.relayOnlyMu.Unlock()
}

// clearRelayOnlyPeer removes the relay-only classification (e.g. once a direct
// transport to the peer is established) and resets the upgrade backoff, so a
// peer that later becomes reachable is not throttled by an old failure count.
func (n *Node) clearRelayOnlyPeer(pID peer.ID) {
	n.relayOnlyMu.Lock()
	delete(n.relayOnlyPeers, pID)
	delete(n.relayUpgradeFails, pID)
	delete(n.relayUpgradeNext, pID)
	n.relayOnlyMu.Unlock()
}

// isRelayOnlyPeer reports whether pID is known to be only reachable via relay.
func (n *Node) isRelayOnlyPeer(pID peer.ID) bool {
	n.relayOnlyMu.RLock()
	defer n.relayOnlyMu.RUnlock()
	return n.relayOnlyPeers[pID]
}

// relayOnlyPeerIDs returns a snapshot of every peer currently marked
// relay-only, including peers whose ordinary direct-dial retry is in backoff.
// WebRTC signaling has an independent backoff and must continue to be retried
// even when the direct multiaddr dialer is cooling down.
func (n *Node) relayOnlyPeerIDs() []peer.ID {
	n.relayOnlyMu.RLock()
	defer n.relayOnlyMu.RUnlock()
	out := make([]peer.ID, 0, len(n.relayOnlyPeers))
	for pid := range n.relayOnlyPeers {
		out = append(out, pid)
	}
	return out
}

// relayUpgradeCandidates returns the relay-only peers that should be tried for a
// direct upgrade now, skipping peers still inside their exponential backoff or
// their post-upgrade flap window. Without these gates a peer that can never be
// reached directly is dialed on every tick — one 15s dial plus an 8s DHT lookup
// each time, forever.
func (n *Node) relayUpgradeCandidates(now time.Time, flapWindow time.Duration) []peer.ID {
	n.relayOnlyMu.RLock()
	defer n.relayOnlyMu.RUnlock()
	if len(n.relayOnlyPeers) == 0 {
		return nil
	}
	var out []peer.ID
	for pid := range n.relayOnlyPeers {
		if n.shouldSkipUpgradeLocked(pid, now, flapWindow) {
			continue
		}
		out = append(out, pid)
	}
	return out
}

func (n *Node) shouldSkipUpgradeLocked(pid peer.ID, now time.Time, flapWindow time.Duration) bool {
	if next, ok := n.relayUpgradeNext[pid]; ok && now.Before(next) {
		return true
	}
	if last, ok := n.relayUpgradeLastDirect[pid]; ok && now.Sub(last) < flapWindow {
		return true
	}
	return false
}

// allDirectUpgradePeers returns every non-direct mesh peer eligible for
// WebRTC signaling (circuit relay, boot relay, or overlay relay peers).
func (n *Node) allDirectUpgradePeers() []peer.ID {
	seen := make(map[peer.ID]struct{})
	n.relayOnlyMu.RLock()
	for pid := range n.relayOnlyPeers {
		seen[pid] = struct{}{}
	}
	n.relayOnlyMu.RUnlock()

	n.peerMeta.Range(func(k, _ any) bool {
		pid, ok := k.(peer.ID)
		if !ok || pid == "" || (n.Host != nil && pid == n.Host.ID()) || n.isBootstrapPeer(pid) {
			return true
		}
		if !n.isDirectlyConnected(pid) && (n.relayHopForTarget(pid) != "" || n.hasPeerConnection(pid)) {
			seen[pid] = struct{}{}
		}
		return true
	})

	out := make([]peer.ID, 0, len(seen))
	for pid := range seen {
		out = append(out, pid)
	}
	return out
}

// allDirectUpgradeCandidates returns relay-only AND boot/overlay-relayed peers
// that are due for a direct-upgrade attempt (respecting backoff and flap windows).
func (n *Node) allDirectUpgradeCandidates(now time.Time, flapWindow time.Duration) []peer.ID {
	peers := n.allDirectUpgradePeers()
	if len(peers) == 0 {
		return nil
	}
	n.relayOnlyMu.RLock()
	defer n.relayOnlyMu.RUnlock()
	out := make([]peer.ID, 0, len(peers))
	for _, pid := range peers {
		if n.shouldSkipUpgradeLocked(pid, now, flapWindow) {
			continue
		}
		out = append(out, pid)
	}
	return out
}

// noteRelayUpgradeResult updates the per-peer backoff. A single failure is
// retried on the next tick; from the second consecutive failure onward the
// interval doubles, capped at maxBackoff, so an unreachable peer costs one
// attempt per cap instead of one per tick.
func (n *Node) noteRelayUpgradeResult(pid peer.ID, upgraded bool, maxBackoff time.Duration) {
	n.relayOnlyMu.Lock()
	defer n.relayOnlyMu.Unlock()
	if upgraded {
		delete(n.relayUpgradeFails, pid)
		delete(n.relayUpgradeNext, pid)
		// Record the direct epoch instead: relayUpgradeCandidates holds the peer
		// back relayUpgradeFlapWindow after it drops, so a path that keeps falling
		// back is not redialled every tick. Only peers that went through this loop
		// get an entry, which bounds the map and keeps clearRelayOnlyPeer
		// allocation-free.
		if n.relayUpgradeLastDirect == nil {
			n.relayUpgradeLastDirect = make(map[peer.ID]time.Time)
		}
		n.relayUpgradeLastDirect[pid] = time.Now()
		return
	}
	// Neither backoff map is allocated by NewNode (tests build bare &Node{}), so
	// the first failed upgrade would write into a nil map and panic the engine.
	if n.relayUpgradeFails == nil {
		n.relayUpgradeFails = make(map[peer.ID]int)
	}
	if n.relayUpgradeNext == nil {
		n.relayUpgradeNext = make(map[peer.ID]time.Time)
	}
	fails := n.relayUpgradeFails[pid] + 1
	n.relayUpgradeFails[pid] = fails
	if fails < 2 {
		return
	}
	// Double from the second consecutive failure onward, capping at the max.
	// This cannot overflow: a value already below the cap stays below it after
	// one doubling step that we cut short. The shift form
	// (relayUpgradeBaseBackoff << fails) does overflow — time.Duration is int64
	// nanoseconds and time.Minute<<28 already wraps, so a peer that failed for
	// ~11h would get a *negative* backoff and be dialled on every tick forever.
	backoffCap := resolveRelayUpgradeMaxBackoff(maxBackoff)
	backoff := relayUpgradeBaseBackoff
	for i := fails - 2; i > 0; i-- {
		backoff *= 2
		if backoff > backoffCap {
			backoff = backoffCap
			break
		}
	}
	n.relayUpgradeNext[pid] = time.Now().Add(backoff)
}

func (n *Node) getPeerLatency(pID peer.ID) int64 {
	if n == nil || n.Host == nil || n.Host.Peerstore() == nil {
		return 0
	}
	ewma := n.Host.Peerstore().LatencyEWMA(pID)
	if ewma > 0 {
		// Routing weights are integral milliseconds. Preserve a real sub-ms
		// measurement as 1ms rather than turning it back into the "unknown" zero.
		if ms := ewma.Milliseconds(); ms > 0 {
			return ms
		}
		return 1
	}
	return 0
}

// realPeerLatencyMs returns the cached EWMA latency for pID in milliseconds,
// or -1 when no measurement is available. Unlike getPeerLatency this never
// fabricates a placeholder value, so callers in the multiaddr probe path can
// distinguish "we don't actually know" from "we measured X ms" — the UI then
// renders -1 as "unverified / —" instead of misleadingly claiming a 0 ms RTT.
func (n *Node) realPeerLatencyMs(pID peer.ID) int64 {
	if ewma := n.Host.Peerstore().LatencyEWMA(pID); ewma > 0 {
		return ewma.Milliseconds()
	}
	return -1
}

// SynthesizeRelayCircuitAddrs returns the circuit-relay multiaddrs that can be
// used to reach targetPeer through every bootstrap relay we are currently
// Connected to.
//
// This is the SINGLE SOURCE OF TRUTH for circuit-addr composition. Both the
// initial parallel dial race (dialInParallel) and the relay-priority control
// path (openStreamViaRelay / reconnectPeer / LSA-meta sync / reachability
// probe) call it, so the old "dialInParallel can establish a circuit link but
// SynthesizeRelayCircuitAddrs returns empty / a different shape" divergence can
// never recur.
//
// For each connected relay it emits the peer-ID-only form
// "/p2p/<relay>/p2p-circuit/p2p/<target>". This is the most robust shape:
// because the relay peer is already in the peerstore as Connected, libp2p
// resolves the relay's live transport address from the existing connection, so
// no loopback/transport filter is needed and a same-host (loopback) relay works
// exactly like a public one. The returned slice is ordered by ascending relay
// RTT (unknown RTT sorted last) so callers that try addrs in order prefer the
// fastest bridge.
func (n *Node) SynthesizeRelayCircuitAddrs(targetPeer peer.ID) []multiaddr.Multiaddr {
	// Circuit relay client is not registered in this build/run, so no circuit
	// addr could ever be dialled. Returning nil here is the single guard that
	// keeps every consumer honest: ProbePeerConnectivity stops spending 3s per
	// addr on connections that can only fail, dialInParallel's relay leg has
	// nothing to try, and the 1h-TTL peerstore pollution from dead addrs stops.
	if !n.Config.Transports.CircuitRelayEnabled() {
		return nil
	}
	type relayEntry struct {
		addr    multiaddr.Multiaddr
		latency time.Duration // 0 means unknown
	}

	n.relayLatencyMu.RLock()
	defer n.relayLatencyMu.RUnlock()

	var entries []relayEntry
	seenRelays := make(map[peer.ID]bool)
	for _, bStr := range n.Config.BootstrapPeers {
		bMa, err := multiaddr.NewMultiaddr(bStr)
		if err != nil {
			continue
		}
		bInfo, err := peer.AddrInfoFromP2pAddr(bMa)
		if err != nil {
			continue
		}
		if bInfo.ID == targetPeer || seenRelays[bInfo.ID] {
			continue
		}
		seenRelays[bInfo.ID] = true
		if n.Host.Network().Connectedness(bInfo.ID) == network.NotConnected {
			continue
		}
		circuitMA, cerr := multiaddr.NewMultiaddr(
			fmt.Sprintf("/p2p/%s/p2p-circuit/p2p/%s", bInfo.ID.String(), targetPeer.String()))
		if cerr != nil {
			continue
		}
		entries = append(entries, relayEntry{addr: circuitMA, latency: n.relayLatency[bInfo.ID]})
	}

	// Also include dynamically discovered bootstrap relays
	n.discoveredBoots.Range(func(key, _ any) bool {
		bootPID, ok := key.(peer.ID)
		if !ok || bootPID == targetPeer || seenRelays[bootPID] {
			return true
		}
		seenRelays[bootPID] = true
		if n.Host.Network().Connectedness(bootPID) == network.NotConnected {
			return true
		}
		circuitMA, cerr := multiaddr.NewMultiaddr(
			fmt.Sprintf("/p2p/%s/p2p-circuit/p2p/%s", bootPID.String(), targetPeer.String()))
		if cerr == nil {
			entries = append(entries, relayEntry{addr: circuitMA, latency: n.relayLatency[bootPID]})
		}
		return true
	})

	// Sort: prefer lower-latency relay paths; unknown latency at end.
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].latency == 0 && entries[j].latency == 0 {
			return false
		}
		if entries[i].latency == 0 {
			return false
		}
		if entries[j].latency == 0 {
			return true
		}
		return entries[i].latency < entries[j].latency
	})

	result := make([]multiaddr.Multiaddr, len(entries))
	for i, e := range entries {
		result[i] = e.addr
	}
	return result
}

// recordRelayLatency records the RTT to a relay bootstrap peer for path quality tracking.
func (n *Node) recordRelayLatency(relayID peer.ID, rtt time.Duration) {
	n.relayLatencyMu.Lock()
	if n.relayLatency == nil {
		n.relayLatency = make(map[peer.ID]time.Duration)
	}
	if existing, ok := n.relayLatency[relayID]; ok {
		// EWMA smoothing: 70% existing + 30% new
		n.relayLatency[relayID] = (existing*7 + rtt*3) / 10
	} else {
		n.relayLatency[relayID] = rtt
	}
	n.relayLatencyMu.Unlock()
}

func PrintBanner(n *Node) {
	log.Info("=========================================================")
	log.Info("             P2P TAP VPN (go-libp2p) Started             ")
	log.Info("=========================================================")
	log.Info(" Node Name     : %s", n.nodeName)
	log.Info(" Local Peer ID : %s", n.Host.ID())
	log.Info(" TAP Interface : %s (IPv4: %s | IPv6: %s)", n.TAP.Name(), n.Config.TapIP, n.Config.TapIPv6)
	log.Info(" P2P Strategy  : %s (Obfuscation: %s)", n.Config.TransportStrategy, obfLabel(n.Config.Obfuscation))
	log.Info(" Log Level     : %s", n.Config.LogLevel)
	if n.Config.WebUI.Enable {
		webIP := n.Config.WebUI.ListenIP
		if webIP == "0.0.0.0" || webIP == "" || webIP == "auto" {
			if tapIPv4, _, err := net.ParseCIDR(n.Config.TapIP); err == nil && tapIPv4 != nil {
				log.Info(" Web UI        : http://%s:%d (or http://127.0.0.1:%d)", tapIPv4.String(), n.Config.WebUI.Port, n.Config.WebUI.Port)
			} else {
				log.Info(" Web UI        : http://127.0.0.1:%d", n.Config.WebUI.Port)
			}
		} else {
			log.Info(" Web UI        : http://%s:%d", webIP, n.Config.WebUI.Port)
		}
	}
	log.Info(" Listen Addrs  :")
	for _, a := range n.Host.Addrs() {
		log.Info("   - %s/p2p/%s", a, n.Host.ID())
	}
	log.Info("=========================================================")
}
