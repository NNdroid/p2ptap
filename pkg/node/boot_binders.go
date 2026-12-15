package node

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"github.com/pion/turn/v4"
)

// ── Exported Getters ─────────────────────────────────────────────────────────

// GetSTUNReflexiveAddrs returns the current UDP STUN reflexive addresses.
// These are discovered by the STUN binder and represent the node's public IP
// as seen by external STUN servers.
func GetSTUNReflexiveAddrs() []multiaddr.Multiaddr {
	return getSTUNReflexiveAddrs()
}

// GetTCPStunReflexiveAddrs returns the current TCP STUN reflexive addresses.
func GetTCPStunReflexiveAddrs() []multiaddr.Multiaddr {
	return getTCPStunReflexiveAddrs()
}

// GetTURNRelayAddrs returns the current TURN relay addresses.
func GetTURNRelayAddrs() []multiaddr.Multiaddr {
	return getTURNRelayAddrs()
}

// ── Standalone Binder Functions ──────────────────────────────────────────────

// StartBootSTUNBinder starts a standalone STUN binder that periodically
// queries the given STUN servers to discover the node's server-reflexive
// addresses. This is designed for use by standalone relay servers (like
// p2ptap-boot) that don't have a Node instance but need NAT traversal.
//
// The binder queries all servers concurrently (max 10 concurrent), with a
// 5-second timeout per query and a 90-second global cycle timeout.
//
// Rebind interval is adaptive: 30s after a change, 2min after 1 stable
// cycle, 10min after 3+ stable cycles.
func StartBootSTUNBinder(ctx context.Context, servers []string) {
	if len(servers) == 0 {
		log.Debug("Boot STUN binder: no servers configured, skipping")
		return
	}

	log.Info("Boot STUN binder starting with %d server(s)", len(servers))

	go func() {
		defer log.Debug("Boot STUN binder stopped")

		if err := bootSTUNBindOnce(ctx, servers); err != nil {
			log.Debug("Boot STUN initial bind failed: %v", err)
		}

		stableCycles := 0
		for {
			interval := adaptiveRebindInterval(stableCycles)
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
			}

			prevUDP := getSTUNReflexiveAddrs()
			prevTCP := getTCPStunReflexiveAddrs()

			if err := bootSTUNBindOnce(ctx, servers); err != nil {
				log.Debug("Boot STUN periodic bind failed: %v", err)
			}

			newUDP := getSTUNReflexiveAddrs()
			newTCP := getTCPStunReflexiveAddrs()
			if !equalAddrs(prevUDP, newUDP) || !equalAddrs(prevTCP, newTCP) {
				stableCycles = 0
			} else {
				stableCycles++
			}
		}
	}()
}

// StartBootTURNBinder starts a standalone TURN binder that periodically
// allocates TURN relay ports. The relay addresses are published via the
// host's peerstore and available through GetTURNRelayAddrs().
//
// NAT-type-aware: if the STUN binder detected an open or cone NAT, TURN is
// skipped entirely — hole punching works without relay. TURN is only
// allocated for symmetric NAT or unknown type.
func StartBootTURNBinder(ctx context.Context, h host.Host, servers []string) {
	if len(servers) == 0 {
		log.Debug("Boot TURN binder: no servers configured, skipping")
		return
	}

	log.Info("Boot TURN binder starting with %d server(s)", len(servers))

	go func() {
		defer func() {
			closeBootTURNResources(h)
			log.Debug("Boot TURN binder stopped")
		}()

		// Delay initial allocation to let the STUN binder finish its first
		// cycle (which sets the NAT type).
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}

		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()

		permTicker := time.NewTicker(60 * time.Second)
		defer permTicker.Stop()

		bind := func() {
			// Same rule as the client TURN binder: the NAT verdict is advisory.
			// A boot server that configures TURN is explicitly asking for relay
			// endpoints, so a single server-reflexive classification must neither
			// deny them nor withdraw them.
			if !needsTURN() {
				log.Debug("Boot NAT type is %s — relay not strictly required, but TurnServers was configured so allocating anyway", natTypeName(detectedNATType.Load()))
			}

			if err := bootTURNBindOnce(ctx, h, servers); err != nil {
				log.Warn("Boot TURN bind cycle failed: %v", err)
			}
		}
		bind()

		for {
			select {
			case <-ctx.Done():
				return
			case <-permTicker.C:
				if ctx.Err() != nil {
					return
				}
				if bootRefreshTURNPermissions(h) {
					if ctx.Err() != nil {
						return
					}
					bind()
				}
			case <-ticker.C:
				bind()
			}
		}
	}()
}

// closeBootTURNResources unregisters relay listeners before closing their shared
// PacketConns. RelayConn.Close then sends Refresh(LIFETIME=0) while the owning
// TURN client and control socket are still available.
func closeBootTURNResources(h host.Host) {
	closeBootTURNListeners(h, getTURNRelayAddrs())
	removeAllTURNRelayConns()
	removeAllTURNClients()
	turnRelayAddrs.Store(nil)
}

// ── Standalone Bind Cycle Implementations ────────────────────────────────────

func bootSTUNBindOnce(ctx context.Context, servers []string) error {
	if len(servers) == 0 {
		return nil
	}

	startTime := time.Now()
	cycleCtx, cycleCancel := context.WithTimeout(ctx, 90*time.Second)
	defer cycleCancel()

	const maxConcurrent = 10
	sem := make(chan struct{}, maxConcurrent)
	var wg sync.WaitGroup
	var mu sync.Mutex

	var udpDiscovered []multiaddr.Multiaddr
	var udpSuccesses, tcpSuccesses, udpFailures, tcpFailures int

	for _, server := range servers {
		if cycleCtx.Err() != nil {
			break
		}

		// Early termination: stop dispatching once we have enough successes
		// on EITHER transport (some deployments have no TCP STUN).
		mu.Lock()
		earlyStop := udpSuccesses >= udpSuccessThreshold || tcpSuccesses >= tcpSuccessThreshold
		udpN, tcpN := udpSuccesses, tcpSuccesses
		mu.Unlock()
		if earlyStop {
			log.Debug("Boot STUN early termination: sufficient successes (udp=%d, tcp=%d)", udpN, tcpN)
			break
		}

		select {
		case sem <- struct{}{}:
		case <-cycleCtx.Done():
			wg.Wait()
			return cycleCtx.Err()
		}
		wg.Add(1)
		go func(server string) {
			defer wg.Done()
			defer func() { <-sem }()

			if cycleCtx.Err() != nil {
				return
			}

			serverAddrs, isTCP, err := normalizeSTUNServer(cycleCtx, server)
			if err != nil {
				mu.Lock()
				if isTCP {
					tcpFailures++
				} else {
					udpFailures++
				}
				mu.Unlock()
				return
			}

			for _, serverAddr := range serverAddrs {
				if cycleCtx.Err() != nil {
					return
				}

				addr, err := stunQuery(cycleCtx, server, serverAddr, isTCP)
				if err != nil {
					mu.Lock()
					if isTCP {
						tcpFailures++
					} else {
						udpFailures++
					}
					mu.Unlock()
					continue
				}

				ipPrefix := "/ip4/"
				if addr.IP.To4() == nil {
					ipPrefix = "/ip6/"
				}

				if isTCP {
					// TCP STUN proves TCP NAT reachability but yields no address
					// to advertise: the mapped port is the query's own ephemeral
					// source port, and /tcp/0 is undialable (multiaddr turns it
					// into "tcp4 ip:0", which fails EINVAL; only quicreuse has
					// special port-0 handling). See stunBindOnce for the detail.
					mu.Lock()
					tcpSuccesses++
					mu.Unlock()
					continue
				}

				ma, _ := multiaddr.NewMultiaddr(fmt.Sprintf("%s%s/udp/%d/quic-v1", ipPrefix, addr.IP.String(), addr.Port))
				if ma == nil {
					continue
				}

				mu.Lock()
				udpDiscovered = append(udpDiscovered, ma)
				udpSuccesses++
				mu.Unlock()
			}
		}(server)
	}

	wg.Wait()

	elapsed := time.Since(startTime)
	if udpSuccesses > 0 || tcpSuccesses > 0 {
		log.Info("Boot STUN bind cycle: %v (UDP: %d addr(s), TCP: %d server(s) reachable)",
			elapsed, len(udpDiscovered), tcpSuccesses)
	}

	// TCP STUN confirms reachability but advertises nothing: there is no usable
	// mapped address to publish (the mapped port is the query's ephemeral source
	// port, and /tcp/0 is undialable). Report it to the binder as an empty set,
	// gated on success rather than on the (always empty) discovery list.
	udpFailCount := 0
	if udpFailures > 0 && udpSuccesses == 0 {
		udpFailCount = udpFailures
	}
	tcpFailCount := 0
	if tcpFailures > 0 && tcpSuccesses == 0 {
		tcpFailCount = tcpFailures
	}
	mergeAndStoreSTUNHelper("UDP STUN (boot)", udpDiscovered, getSTUNReflexiveAddrs(), udpFailCount, setSTUNReflexiveAddrs)
	mergeAndStoreSTUNHelper("TCP STUN (boot)", nil, getTCPStunReflexiveAddrs(), tcpFailCount, setTCPStunReflexiveAddrs)
	return nil
}

// bootTURNRelayKeepConnKeys converts advertised relay multiaddrs to the same
// host:port key used by addTURNRelayConn. TURN relay addresses include the
// /quic-v1 transport suffix, which manet.ToNetAddr rejects.
func bootTURNRelayKeepConnKeys(addrs []multiaddr.Multiaddr) map[string]bool {
	keep := make(map[string]bool, len(addrs))
	for _, ma := range addrs {
		if key, ok := turnRelayAddrKey(ma); ok {
			keep[key] = true
		}
	}
	return keep
}

func bootTURNBindOnce(ctx context.Context, h host.Host, servers []string) error {
	if len(servers) == 0 {
		return nil
	}

	usable, dropped := usableTURNServers(servers)
	warnUnusableTURNServers(dropped)
	if len(usable) == 0 {
		return nil
	}

	startTime := time.Now()
	const maxConcurrent = 5
	sem := make(chan struct{}, maxConcurrent)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var discovered []multiaddr.Multiaddr
	var successes, failures int
	successServers := make(map[string]bool)
	configuredServers := make(map[string]bool, len(usable))
	for _, server := range usable {
		configuredServers[server] = true
	}

	for _, server := range usable {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Add(1)
		go func(server string) {
			defer wg.Done()
			defer func() { <-sem }()

			select {
			case <-ctx.Done():
				return
			default:
			}

			// Keep a healthy allocation instead of replacing its client/control
			// socket every cycle. RelayConn.Close needs the old client alive to
			// send Refresh(LIFETIME=0), so replacement must be a deliberate
			// retire-then-allocate operation, never an incidental map overwrite.
			if bootHasTURNAllocation(server) {
				mu.Lock()
				successes++
				discovered = append(discovered, bootTURNRelayAddrsForServer(server)...)
				successServers[server] = true
				mu.Unlock()
				return
			}

			// Remove an incomplete/stale allocation as a unit before trying
			// to replace it. A RelayConn must be closed while its own client
			// and control socket are still alive.
			retireBootTURNServer(h, server)

			allocationCtx, allocCancel := context.WithTimeout(ctx, 30*time.Second)
			defer allocCancel()

			relayAddrs, err := bootAllocateTURNRelay(allocationCtx, server)
			if err != nil {
				mu.Lock()
				failures++
				mu.Unlock()
				return
			}
			mu.Lock()
			successes++
			discovered = append(discovered, relayAddrs...)
			successServers[server] = true
			mu.Unlock()
		}(server)
	}

	wg.Wait()

	elapsed := time.Since(startTime)
	oldAddrs := getTURNRelayAddrs()

	// A transient failure on one TURN server must not retire its still-live
	// allocation merely because another configured server succeeded. Retain
	// only allocations whose client, control socket and relay are all present.
	owners := make(map[string]string)
	liveOwners := make(map[string]bool)
	for _, ma := range oldAddrs {
		if key, ok := turnRelayAddrKey(ma); ok {
			if owner, owned := getTURNRelayOwner(key); owned {
				owners[key] = owner
				if bootHasTURNAllocation(owner) {
					liveOwners[owner] = true
				}
			}
		}
	}
	var staleListeners []multiaddr.Multiaddr
	reconciledAddrs, staleListeners := bootTURNMergeRetainedAddrs(discovered, oldAddrs, owners, configuredServers, successServers, liveOwners)

	// Register newly discovered listeners before retiring stale ones, so a
	// successful reallocation does not introduce an avoidable reachability gap.
	for _, ma := range discovered {
		if err := h.Network().Listen(ma); err != nil {
			log.Warn("Boot TURN: failed to listen on relay addr %s: %v", ma, err)
		} else {
			log.Debug("Boot TURN: listening on relay addr %s", ma)
		}
	}

	keepConnKeys := bootTURNRelayKeepConnKeys(reconciledAddrs)
	// Unregister stale listeners before closing their shared relay PacketConns.
	// RelayConn.Close must then run while its owning client/control socket is
	// still available so the allocation deallocation request can be sent.
	closeBootTURNListeners(h, staleListeners)
	removeTURNRelayConnsNotIn(keepConnKeys)
	removeTURNClientsNotIn(configuredServers)

	if len(reconciledAddrs) > 0 {
		log.Info("Boot TURN relay addresses UPDATED: %v", reconciledAddrs)
		setTURNRelayAddrs(reconciledAddrs)
	} else if failures > 0 {
		log.Debug("Boot TURN bind cycle: all %d server(s) failed", failures)
		setTURNRelayAddrs(nil)
	}

	log.Debug("Boot TURN bind cycle completed in %v: %d success, %d failure(s)", elapsed, successes, failures)
	if failures == len(usable) {
		return fmt.Errorf("all %d TURN server(s) failed", len(usable))
	}
	return nil
}

// bootTURNMergeRetainedAddrs preserves a previous relay only when its owner is
// still configured, did not succeed this cycle, and still has a complete live
// allocation. All other previous addresses are returned for listener removal.
func bootTURNMergeRetainedAddrs(discovered, previous []multiaddr.Multiaddr, owners map[string]string, configured, succeeded, live map[string]bool) (kept, stale []multiaddr.Multiaddr) {
	kept = append(kept, discovered...)
	seen := make(map[string]bool, len(discovered)+len(previous))
	for _, ma := range discovered {
		seen[ma.String()] = true
	}
	for _, ma := range previous {
		if seen[ma.String()] {
			continue
		}
		key, ok := turnRelayAddrKey(ma)
		owner := owners[key]
		if ok && owner != "" && configured[owner] && !succeeded[owner] && live[owner] {
			kept = append(kept, ma)
			seen[ma.String()] = true
			continue
		}
		stale = append(stale, ma)
	}
	return kept, stale
}

// closeBootTURNListeners unregisters stale TURN listeners without touching
// already accepted connections. The boot host uses the same swarm listener
// lifecycle as regular Nodes.
func closeBootTURNListeners(h host.Host, addrs []multiaddr.Multiaddr) {
	if h == nil || len(addrs) == 0 {
		return
	}
	s, ok := h.Network().(*swarm.Swarm)
	if !ok {
		log.Warn("Boot TURN: host network is not *swarm.Swarm; cannot close stale relay listeners")
		return
	}
	s.ListenClose(addrs...)
}

// bootAllocateTURNRelay allocates a single TURN relay port, matching the
// logic in Node.allocateTURNRelay but without requiring a Node instance.
func bootAllocateTURNRelay(ctx context.Context, serverURL string) ([]multiaddr.Multiaddr, error) {
	cfg, err := parseTurnURL(serverURL)
	if err != nil {
		return nil, fmt.Errorf("parse TURN URL: %w", err)
	}
	allocation, err := allocateTURNRelayWithFallback(ctx, cfg.ServerAddr, cfg, listenerProtectControl)
	if err != nil {
		return nil, err
	}
	addTURNClient(serverURL, allocation.client, allocation.controlConn)
	addTURNRelayConn(allocation.relayAddr, serverURL, allocation.relay)
	clearBootTURNPermissionFailures(serverURL)
	return []multiaddr.Multiaddr{allocation.multiaddr}, nil
}

// bootTURNPermissionFailures tracks consecutive permission refresh failures per server.
var bootTURNPermissionFailures = struct {
	sync.Mutex
	m map[string]int
}{m: make(map[string]int)}

const bootTURNPermissionFailureThreshold = 3

// recordBootTURNPermissionRefresh tracks consecutive permission failures per
// server. A successful refresh resets that server's failure streak.
func recordBootTURNPermissionRefresh(serverURL string, refreshErr error) bool {
	if serverURL == "" {
		return false
	}
	bootTURNPermissionFailures.Lock()
	defer bootTURNPermissionFailures.Unlock()
	if refreshErr == nil {
		delete(bootTURNPermissionFailures.m, serverURL)
		return false
	}
	bootTURNPermissionFailures.m[serverURL]++
	return bootTURNPermissionFailures.m[serverURL] >= bootTURNPermissionFailureThreshold
}

func clearBootTURNPermissionFailures(serverURL string) {
	bootTURNPermissionFailures.Lock()
	delete(bootTURNPermissionFailures.m, serverURL)
	bootTURNPermissionFailures.Unlock()
}

// bootRefreshTURNPermissions creates TURN permissions for all connected peers.
// Three consecutive failures retire only the affected server, after which the
// caller immediately runs a bind cycle to replace its allocation.
func bootRefreshTURNPermissions(h host.Host) bool {
	if h == nil {
		return false
	}
	var peerAddrs []net.Addr
	for _, pid := range h.Network().Peers() {
		for _, ma := range h.Peerstore().Addrs(pid) {
			if addr, err := manet.ToNetAddr(ma); err == nil {
				if udpAddr, ok := addr.(*net.UDPAddr); ok {
					peerAddrs = append(peerAddrs, udpAddr)
				}
			}
		}
	}

	if len(peerAddrs) == 0 {
		return false
	}

	type clientEntry struct {
		serverURL string
		client    *turn.Client
	}
	turnClients.RLock()
	clients := make([]clientEntry, 0, len(turnClients.m))
	for serverURL, client := range turnClients.m {
		if client != nil {
			clients = append(clients, clientEntry{serverURL: serverURL, client: client})
		}
	}
	turnClients.RUnlock()

	var retireServers []string
	for _, entry := range clients {
		err := entry.client.CreatePermission(peerAddrs...)
		if err != nil {
			log.Warn("Boot TURN: permission refresh failed for %s: %v", entry.serverURL, err)
			if recordBootTURNPermissionRefresh(entry.serverURL, err) {
				retireServers = append(retireServers, entry.serverURL)
			}
		} else {
			log.Debug("Boot TURN: permissions refreshed for %s (%d peer address(es))", entry.serverURL, len(peerAddrs))
			recordBootTURNPermissionRefresh(entry.serverURL, nil)
		}
	}

	for _, serverURL := range retireServers {
		log.Warn("Boot TURN: server %s failed %d consecutive permission refreshes; retiring its allocation", serverURL, bootTURNPermissionFailureThreshold)
		retireBootTURNServer(h, serverURL)
	}
	return len(retireServers) > 0
}
