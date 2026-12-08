package node

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"github.com/pion/logging"
	turn "github.com/pion/turn/v4"
)


type turnPacketConnMap struct {
	sync.RWMutex
	m map[string]net.PacketConn
}
type turnClientMap struct {
	sync.RWMutex
	m map[string]*turn.Client
}

type nodeTURNState struct {
	relayAddrs atomic.Pointer[[]multiaddr.Multiaddr]
	relayConns turnPacketConnMap
	clients turnClientMap
	clientConns turnPacketConnMap
}

func newNodeTURNState() *nodeTURNState {
	return &nodeTURNState{
		relayConns: turnPacketConnMap{m: make(map[string]net.PacketConn)},
		clients: turnClientMap{m: make(map[string]*turn.Client)},
		clientConns: turnPacketConnMap{m: make(map[string]net.PacketConn)},
	}
}
func (s *nodeTURNState) setRelayAddrs(addrs []multiaddr.Multiaddr) {
	if s == nil || len(addrs) == 0 {
		if s != nil { s.relayAddrs.Store(nil) }
		return
	}
	copyAddrs := append([]multiaddr.Multiaddr(nil), addrs...)
	s.relayAddrs.Store(&copyAddrs)
}
func (s *nodeTURNState) getRelayAddrs() []multiaddr.Multiaddr {
	if s == nil { return nil }
	p := s.relayAddrs.Load()
	if p == nil { return nil }
	return append([]multiaddr.Multiaddr(nil), (*p)...)
}
func (s *nodeTURNState) addRelayConn(key string, conn net.PacketConn) {
	if s == nil { return }
	s.relayConns.Lock()
	old := s.relayConns.m[key]
	s.relayConns.m[key] = conn
	s.relayConns.Unlock()
	if old != nil && old != conn { _ = old.Close() }
}
func (s *nodeTURNState) getRelayConn(key string) (net.PacketConn, bool) {
	if s == nil { return nil, false }
	s.relayConns.RLock()
	c, ok := s.relayConns.m[key]
	s.relayConns.RUnlock()
	return c, ok
}
func (s *nodeTURNState) removeRelayConnsNotIn(keep map[string]bool) {
	if s == nil { return }
	s.relayConns.Lock()
	var closeList []net.PacketConn
	for k, c := range s.relayConns.m {
		if !keep[k] { delete(s.relayConns.m, k); closeList = append(closeList, c) }
	}
	s.relayConns.Unlock()
	for _, c := range closeList { _ = c.Close() }
}
func (s *nodeTURNState) removeAllRelayConns() {
	if s == nil { return }
	s.relayConns.Lock()
	var closeList []net.PacketConn
	for k, c := range s.relayConns.m { delete(s.relayConns.m, k); closeList = append(closeList, c) }
	s.relayConns.Unlock()
	for _, c := range closeList { _ = c.Close() }
}
func (s *nodeTURNState) addClient(key string, client *turn.Client, conn net.PacketConn) {
	if s == nil { return }
	s.clients.Lock()
	oldClient := s.clients.m[key]
	s.clients.m[key] = client
	s.clients.Unlock()
	s.clientConns.Lock()
	oldConn := s.clientConns.m[key]
	s.clientConns.m[key] = conn
	s.clientConns.Unlock()
	if oldClient != nil && oldClient != client { _ = oldClient.Close() }
	if oldConn != nil && oldConn != conn { _ = oldConn.Close() }
}
func (s *nodeTURNState) clientsSnapshot() map[string]*turn.Client {
	out := make(map[string]*turn.Client)
	if s == nil { return out }
	s.clients.RLock()
	for k, v := range s.clients.m { out[k] = v }
	s.clients.RUnlock()
	return out
}
func (s *nodeTURNState) removeClientsNotIn(keep map[string]bool) {
	if s == nil { return }
	s.clients.Lock()
	var clients []*turn.Client
	for k, c := range s.clients.m { if !keep[k] { delete(s.clients.m, k); clients = append(clients, c) } }
	s.clients.Unlock()
	s.clientConns.Lock()
	var conns []net.PacketConn
	for k, c := range s.clientConns.m { if !keep[k] { delete(s.clientConns.m, k); conns = append(conns, c) } }
	s.clientConns.Unlock()
	for _, c := range clients { if c != nil { _ = c.Close() } }
	for _, c := range conns { if c != nil { _ = c.Close() } }
}
func (s *nodeTURNState) removeAllClients() {
	if s == nil { return }
	s.clients.Lock()
	var clients []*turn.Client
	for k, c := range s.clients.m { delete(s.clients.m, k); clients = append(clients, c) }
	s.clients.Unlock()
	s.clientConns.Lock()
	var conns []net.PacketConn
	for k, c := range s.clientConns.m { delete(s.clientConns.m, k); conns = append(conns, c) }
	s.clientConns.Unlock()
	for _, c := range clients { if c != nil { _ = c.Close() } }
	for _, c := range conns { if c != nil { _ = c.Close() } }
}

// turnRelayAddrs holds the TURN relay multiaddrs discovered via allocation.
var turnRelayAddrs atomic.Pointer[[]multiaddr.Multiaddr]

func setTURNRelayAddrs(addrs []multiaddr.Multiaddr) {
	if len(addrs) == 0 {
		turnRelayAddrs.Store(nil)
		return
	}
	turnRelayAddrs.Store(&addrs)
}

func getTURNRelayAddrs() []multiaddr.Multiaddr {
	ptr := turnRelayAddrs.Load()
	if ptr == nil {
		return nil
	}
	return *ptr
}

// turnRelayConns maps relay address strings to their PacketConn.
var turnRelayConns = struct {
	sync.RWMutex
	m map[string]net.PacketConn
}{m: make(map[string]net.PacketConn)}

func addTURNRelayConn(key string, conn net.PacketConn) {
	turnRelayConns.Lock()
	old := turnRelayConns.m[key]
	turnRelayConns.m[key] = conn
	turnRelayConns.Unlock()
	if old != nil && old != conn {
		_ = old.Close()
	}
}

func getTURNRelayConn(key string) (net.PacketConn, bool) {
	turnRelayConns.RLock()
	conn, ok := turnRelayConns.m[key]
	turnRelayConns.RUnlock()
	return conn, ok
}

// GetTURNRelayConn returns the TURN relay PacketConn for a relay address string.
// Used by the boot server's QUIC transport to listen on TURN relay addresses.
func GetTURNRelayConn(key string) (net.PacketConn, bool) {
	return getTURNRelayConn(key)
}

func removeTURNRelayConn(key string) {
	turnRelayConns.Lock()
	delete(turnRelayConns.m, key)
	turnRelayConns.Unlock()
}

func removeAllTURNRelayConns() {
	turnRelayConns.Lock()
	for k, conn := range turnRelayConns.m {
		conn.Close()
		delete(turnRelayConns.m, k)
	}
	turnRelayConns.Unlock()
}

// turnClients maps server URL strings to their TURN client.
var turnClients = struct {
	sync.RWMutex
	m map[string]*turn.Client
}{m: make(map[string]*turn.Client)}

// turnClientConns maps server URL strings to their underlying PacketConn.
// Pion v4's Client.Close() does not close the conn, so we track it separately.
var turnClientConns = struct {
	sync.RWMutex
	m map[string]net.PacketConn
}{m: make(map[string]net.PacketConn)}

func addTURNClientConn(key string, conn net.PacketConn) {
	turnClientConns.Lock()
	turnClientConns.m[key] = conn
	turnClientConns.Unlock()
}

func removeTURNClientConn(key string) {
	turnClientConns.Lock()
	if conn, ok := turnClientConns.m[key]; ok {
		conn.Close()
		delete(turnClientConns.m, key)
	}
	turnClientConns.Unlock()
}

func removeAllTURNClientConns() {
	turnClientConns.Lock()
	for k, conn := range turnClientConns.m {
		conn.Close()
		delete(turnClientConns.m, k)
	}
	turnClientConns.Unlock()
}

func removeTURNClientConnsNotIn(keepKeys map[string]bool) {
	turnClientConns.Lock()
	for k, conn := range turnClientConns.m {
		if !keepKeys[k] {
			conn.Close()
			delete(turnClientConns.m, k)
		}
	}
	turnClientConns.Unlock()
}

func addTURNClient(key string, client *turn.Client, conn net.PacketConn) {
	turnClients.Lock()
	oldClient := turnClients.m[key]
	turnClients.m[key] = client
	turnClients.Unlock()

	turnClientConns.Lock()
	oldConn := turnClientConns.m[key]
	turnClientConns.m[key] = conn
	turnClientConns.Unlock()

	// A refresh uses the same server URL key. Replacing the map entry without
	// closing the previous Pion client and its separately-owned UDP socket
	// leaked one allocation, socket and receive goroutine every cycle.
	if oldClient != nil && oldClient != client {
		_ = oldClient.Close()
	}
	if oldConn != nil && oldConn != conn {
		_ = oldConn.Close()
	}
}

func getTURNClient(key string) (*turn.Client, bool) {
	turnClients.RLock()
	client, ok := turnClients.m[key]
	turnClients.RUnlock()
	return client, ok
}

func removeTURNClient(key string) {
	turnClients.Lock()
	client, ok := turnClients.m[key]
	if ok {
		client.Close()
		delete(turnClients.m, key)
	}
	turnClients.Unlock()
	removeTURNClientConn(key)
}

func removeAllTURNClients() {
	turnClients.Lock()
	for k, client := range turnClients.m {
		client.Close()
		delete(turnClients.m, k)
	}
	turnClients.Unlock()
	removeAllTURNClientConns()
}

// removeTURNClientsNotIn removes TURN clients for servers not in the keep set.
// Used to clean up old clients after a successful allocation cycle.
func removeTURNClientsNotIn(keepServers map[string]bool) {
	turnClients.Lock()
	for key, client := range turnClients.m {
		if !keepServers[key] {
			client.Close()
			delete(turnClients.m, key)
		}
	}
	turnClients.Unlock()
	removeTURNClientConnsNotIn(keepServers)
}

// removeTURNRelayConnsNotIn removes relay connections not in the keep set.
func removeTURNRelayConnsNotIn(keepKeys map[string]bool) {
	turnRelayConns.Lock()
	for key, conn := range turnRelayConns.m {
		if !keepKeys[key] {
			conn.Close()
			delete(turnRelayConns.m, key)
		}
	}
	turnRelayConns.Unlock()
}

// turnConfig holds parsed TURN server configuration.
type turnConfig struct {
	ServerAddr string
	Username   string
	Credential string
}

func parseTurnURL(s string) (*turnConfig, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "turn:") {
		return nil, fmt.Errorf("invalid TURN URL %q: must start with 'turn:'", s)
	}

	rest := strings.TrimPrefix(s, "turn:")

	// "turn://host:port[?query]" is a real URL, so let net/url own it.
	if strings.HasPrefix(rest, "//") {
		u, err := url.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("parse TURN URL %q: %w", s, err)
		}
		if u.Host == "" {
			return nil, fmt.Errorf("TURN URL %q: missing server address", s)
		}
		cfg := &turnConfig{ServerAddr: u.Host}
		if u.User != nil {
			cfg.Username = u.User.Username()
			if pwd, ok := u.User.Password(); ok {
				cfg.Credential = pwd
			}
		}
		applyTurnQuery(cfg, u.Query())
		return cfg, nil
	}

	// "turn:host:port[?query]" and "turn:user:pass@host:port[?query]" are the
	// colon forms. Without "//" net/url treats them as opaque URLs and silently
	// drops BOTH the userinfo and the query, so they must be split by hand —
	// otherwise a correctly configured credential set is read as absent.
	var cfg turnConfig
	if at := strings.Index(rest, "@"); at >= 0 {
		userinfo, afterAt := rest[:at], rest[at+1:]
		rest = afterAt
		if user, pass, ok := strings.Cut(userinfo, ":"); ok {
			cfg.Username, cfg.Credential = user, pass
		} else {
			cfg.Username = userinfo
		}
	}
	if q := strings.Index(rest, "?"); q >= 0 {
		applyTurnQuery(&cfg, parseSimpleQuery(rest[q+1:]))
		rest = rest[:q]
	}
	if rest == "" {
		return nil, fmt.Errorf("TURN URL %q: missing server address", s)
	}
	cfg.ServerAddr = rest
	return &cfg, nil
}

// applyTurnQuery fills in credentials from an ICE server query string. The
// query wins over any userinfo, matching RFC 7861 precedence for the // form.
func applyTurnQuery(cfg *turnConfig, q url.Values) {
	if v := q.Get("username"); v != "" {
		cfg.Username = v
	}
	if v := q.Get("credential"); v != "" {
		cfg.Credential = v
	} else if v := q.Get("password"); v != "" {
		cfg.Credential = v
	}
}

// parseSimpleQuery is url.Values.Parse without its error return: malformed
// entries are skipped, which matches the forgiving parsing a config file
// deserves.
func parseSimpleQuery(raw string) url.Values {
	values := url.Values{}
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		key, val, _ := strings.Cut(pair, "=")
		if key == "" {
			continue
		}
		values.Add(key, val)
	}
	return values
}

// startTURNBinder periodically allocates TURN relay addresses.
//
// This only runs when TurnServers was configured, so an allocation here is
// something the user asked for. The NAT verdict is logged for diagnosis but
// never gates the allocation and never removes existing relays — see the
// comment in the loop below for why treating it as a veto lost connectivity.
func (n *Node) startTURNBinder(ctx context.Context) {
	go func() {
		defer n.wg.Done()
		defer func() {
			n.closeTURNRelayListeners()
			n.turnState.removeAllClients()
			n.turnState.removeAllRelayConns()
			log.Debug("TURN binder stopped")
		}()

		// Delay the first cycle so the STUN binder has finished its first pass and
		// the reflexive addrs exist before relay endpoints are registered on top of
		// them — the relay address is only useful once the AddrsFactory has
		// published anything at all.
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
			// The NAT verdict is advisory only. TURN was explicitly configured,
			// so retain it as a fallback even when the current STUN observation
			// says that hole punching may work.
			if !needsTURN() {
				log.Debug("NAT type is %s — relay not strictly required, but TurnServers was configured so allocating anyway", natTypeName(detectedNATType.Load()))
			}
			if err := n.turnBindOnce(ctx); err != nil {
				log.Warn("TURN bind cycle failed: %v", err)
			}
		}
		// Allocate once after the STUN warm-up. Permission refreshes below must
		// never create a new TURN allocation or replace its UDP sockets.
		bind()

		for {
			select {
			case <-ctx.Done():
				return
			case <-permTicker.C:
				n.refreshTURNPermissions()
			case <-ticker.C:
				bind()
			}
		}
	}()
}

// natTypeName returns a human-readable NAT type name for logging.
func natTypeName(t int32) string {
	switch t {
	case natOpen:
		return "open-internet"
	case natCone:
		return "cone"
	case natSymmetric:
		return "symmetric"
	default:
		return "unknown"
	}
}

func (n *Node) turnBindOnce(ctx context.Context) error {
	servers := n.config().TurnServers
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

			log.Debug("TURN allocating from %s", server)

			// Per-server timeout so one slow server cannot stall the cycle.
			allocationCtx, allocCancel := context.WithTimeout(ctx, 30*time.Second)
			defer allocCancel()

			relayAddrs, err := n.allocateTURNRelay(allocationCtx, server)
			if err != nil {
				mu.Lock()
				failures++
				mu.Unlock()
				log.Debug("TURN allocation failed for %s: %v", server, err)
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
	log.Debug("TURN bind cycle completed in %v: %d success, %d failure(s)", elapsed, successes, failures)

	if len(discovered) > 0 {
		// Register new listeners before retiring old ones so a successful
		// reallocation does not create an avoidable inbound-reachability gap.
		oldAddrs := n.turnState.getRelayAddrs()
		newSet := make(map[string]bool, len(discovered))
		for _, ma := range discovered {
			newSet[ma.String()] = true
			// allocateTURNRelay closes an old listener first when the same
			// relay endpoint is reallocated onto a replacement PacketConn.
			if err := n.Host.Network().Listen(ma); err != nil {
				log.Debug("Failed to add TURN relay listener %s: %v", ma.String(), err)
			} else {
				log.Info("TURN relay listener registered: %s", ma.String())
			}
		}

		// A listener is a resource too: explicitly unregister relay addresses
		// that disappeared in this successful allocation generation.
		for _, ma := range oldAddrs {
			if !newSet[ma.String()] {
				if err := n.Host.Network().ListenClose(ma); err != nil {
					log.Debug("Failed to close stale TURN relay listener %s: %v", ma.String(), err)
				}
			}
		}

		keepConnKeys := make(map[string]bool, len(discovered))
		for _, ma := range discovered {
			if addr, err := manet.ToNetAddr(ma); err == nil {
				keepConnKeys[addr.String()] = true
			}
		}
		n.turnState.removeClientsNotIn(successServers)
		n.turnState.removeRelayConnsNotIn(keepConnKeys)

		log.Info("TURN relay addresses UPDATED: %v", discovered)
		n.turnState.setRelayAddrs(discovered)
		// Authorize already-discovered peers immediately after allocation;
		// waiting for the first 60-second refresh leaves the fresh relay unable
		// to accept inbound QUIC packets during its initial lifetime.
		n.refreshTURNPermissions()
	} else {
		prevAddrs := n.turnState.getRelayAddrs()
		if len(prevAddrs) > 0 {
			log.Warn("TURN bind cycle produced no results — keeping %d previous relay address(es)", len(prevAddrs))
		} else {
			log.Debug("TURN bind cycle produced no results")
		}
	}

	if failures == len(usable) {
		return fmt.Errorf("all %d TURN server(s) failed", len(usable))
	}
	return nil
}

// usableTURNServers filters a configured TURN list down to servers that carry
// the credentials an allocation requires, and reports the entries it dropped
// along with them.
//
// TURN authenticates every allocation, so a bare "turn:host:port" is not a
// degraded TURN entry — it is one that can never allocate. Left in the list it
// burns a full cycle for nothing: a concurrency slot, a 30s timeout, and a new
// UDP socket per attempt, every relay-upgrade interval. WebRTC ICE is worse off
// with them (see IceTURNConfig), so they have to be dropped there too.
func usableTURNServers(servers []string) (usable []string, dropped []string) {
	for _, s := range servers {
		if hasTURNCredentials(s) {
			usable = append(usable, s)
			continue
		}
		dropped = append(dropped, s)
	}
	return usable, dropped
}

// warnUnusableTURNServers emits one warning for every credential-less TURN entry,
// so a misconfigured list is obvious in the log instead of showing up as a
// binder that silently does nothing.
func warnUnusableTURNServers(dropped []string) {
	if len(dropped) == 0 {
		return
	}
	log.Warn("%d TURN server(s) skipped for missing ?username=...&credential=...: "+
		"%v. TURN always authenticates, so they can never allocate a relay port. "+
		"Add credentials to turn_servers, or leave turn_servers empty to disable "+
		"relay fallback", len(dropped), strings.Join(dropped, ", "))
}

// turnCredentialsUsable reports whether a parsed TURN server carries both the
// username and credential that an allocation requires.
//
// Every code path that decides whether to use a TURN entry must go through
// this (directly, or via hasTURNCredentials). IceTURNConfig and the TURN
// binders have to agree, or WebRTC ICE and the QUIC relay binder would
// silently disagree about which servers exist — one of them would spend a full
// allocation cycle on a server the other already refused.
func turnCredentialsUsable(tc *turnConfig) bool {
	return tc.Username != "" && tc.Credential != ""
}

// hasTURNCredentials reports whether a TURN URL carries both the username and
// credential that an allocation requires. parseTurnURL already understands all
// the accepted forms (query string, userinfo, both), so this reuses it instead
// of re-parsing the URL.
func hasTURNCredentials(serverURL string) bool {
	cfg, err := parseTurnURL(serverURL)
	if err != nil {
		return false
	}
	return turnCredentialsUsable(cfg)
}

// newTURNControlConn creates the UDP socket a TURN client uses for both its
// control plane (Allocate/Refresh/CreatePermission) and its relayed data plane.
//
// The socket is pinned to the physical NIC. Without that, once the TAP is the
// default gateway the Allocate request would be routed into the tunnel and
// relayed back out through this node's own relay, so the TURN server answered
// from the wrong NAT and the allocation returned a port nobody could reach.
// listenerProtectControl is the same hook the transport listeners use, so the
// socket's protection policy stays consistent with the rest of the node.
func newTURNControlConn(ctx context.Context) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: listenerProtectControl}
	conn, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		return nil, fmt.Errorf("create TURN control conn: %w", err)
	}
	return conn, nil
}

func (n *Node) allocateTURNRelay(ctx context.Context, serverURL string) ([]multiaddr.Multiaddr, error) {
	cfg, err := parseTurnURL(serverURL)
	if err != nil {
		return nil, fmt.Errorf("parse TURN URL: %w", err)
	}

	// Build pion/turn config. Pion v4 requires a pre-created PacketConn.
	conn, err := newTURNControlConn(ctx)
	if err != nil {
		return nil, err
	}

	turnCfg := turn.ClientConfig{
		Conn:           conn,
		LoggerFactory:  logging.NewDefaultLoggerFactory(),
		STUNServerAddr: cfg.ServerAddr,
		TURNServerAddr: cfg.ServerAddr,
		Username:       cfg.Username,
		Password:       cfg.Credential,
	}

	client, err := turn.NewClient(&turnCfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("create TURN client: %w", err)
	}

	if err := client.Listen(); err != nil {
		client.Close()
		conn.Close()
		return nil, fmt.Errorf("TURN listener: %w", err)
	}

	relay, err := client.Allocate()
	if err != nil {
		client.Close()
		conn.Close()
		return nil, fmt.Errorf("TURN allocation: %w", err)
	}

	relayAddr := relay.LocalAddr()
	relayAddrStr := relayAddr.String()

	// Extract IP and port from net.Addr
	var relayIP string
	var relayPort string
	if udpAddr, ok := relayAddr.(*net.UDPAddr); ok {
		relayIP = udpAddr.IP.String()
		relayPort = strconv.Itoa(udpAddr.Port)
	}

	if relayIP == "" || relayPort == "" {
		client.Close()
		conn.Close()
		return nil, fmt.Errorf("failed to extract relay IP:port from %s", relayAddrStr)
	}

	// Build multiaddr with correct IP family prefix and /quic-v1 suffix
	udpRelay, ok := relayAddr.(*net.UDPAddr)
	if !ok {
		client.Close()
		conn.Close()
		return nil, fmt.Errorf("unexpected relay address type %T (expected *net.UDPAddr)", relayAddr)
	}
	ipPrefix := "/ip4/"
	if udpRelay.IP.To4() == nil {
		ipPrefix = "/ip6/"
	}
	ma, err := multiaddr.NewMultiaddr(fmt.Sprintf("%s%s/udp/%s/quic-v1", ipPrefix, relayIP, relayPort))
	if err != nil {
		client.Close()
		conn.Close()
		return nil, fmt.Errorf("build multiaddr: %w", err)
	}

	log.Info("TURN relay allocated: %s (relay=%s)", ma.String(), relayAddrStr)

	// If this allocation reuses the previous relayed endpoint, detach its
	// listener before replacing the PacketConn stored behind that endpoint.
	// Otherwise libp2p could retain a listener bound to the old closed socket.
	if _, exists := n.turnState.getRelayConn(relayAddrStr); exists {
		if err := n.Host.Network().ListenClose(ma); err != nil {
			log.Debug("Failed to rotate existing TURN listener %s: %v", ma.String(), err)
		}
	}

	// Store connection for OverrideListenUDP using "ip:port" key format
	// matching laddr.String() in the OverrideListenUDP callback
	n.turnState.addRelayConn(relayAddrStr, relay)

	// Store client and its control conn for permission refresh (keyed by server URL)
	n.turnState.addClient(serverURL, client, conn)

	return []multiaddr.Multiaddr{ma}, nil
}

// refreshTURNPermissions creates TURN permissions for known peer addresses.
func (n *Node) refreshTURNPermissions() {
	addrs := n.collectPeerAddresses()
	if len(addrs) == 0 {
		log.Debug("TURN permissions: no peer addresses to authorize")
		return
	}

	log.Debug("TURN permissions: creating permissions for %d peer address(es)", len(addrs))

	clients := n.turnState.clientsSnapshot()

	for serverURL, client := range clients {
		log.Debug("TURN permissions: refreshing for server %s", serverURL)
		if err := client.CreatePermission(addrs...); err != nil {
			log.Warn("TURN permission refresh failed for %s: %v", serverURL, err)
		} else {
			log.Debug("TURN permissions: success for %s (%d addresses)", serverURL, len(addrs))
		}
	}
}

// collectPeerAddresses gathers public endpoint IPs for every known peer, not
// just currently connected peers. An inbound peer cannot be connected yet by
// definition; without its advertised public endpoint the TURN server drops
// its first QUIC packets before the peer can establish a session.
func (n *Node) collectPeerAddresses() []net.Addr {
	if n == nil || n.Host == nil {
		return nil
	}
	addrs := make([]net.Addr, 0, 32)
	seen := make(map[string]bool)
	peers := make(map[peer.ID]struct{})
	for _, pid := range n.Host.Network().Peers() {
		peers[pid] = struct{}{}
	}
	for _, pid := range n.Host.Peerstore().Peers() {
		peers[pid] = struct{}{}
	}

	for pid := range peers {
		for _, ma := range n.Host.Peerstore().Addrs(pid) {
			addr := extractIPFromMultiaddr(ma)
			if addr == nil {
				continue
			}
			// The QUIC relay data plane is UDP; TCP endpoints cannot be
			// used to authorize an inbound TURN/QUIC packet.
			udpAddr, ok := addr.(*net.UDPAddr)
			if !ok {
				continue
			}
			ip := udpAddr.IP
			// TURN permissions are IP-scoped. Avoid wasting permission
			// transactions on loopback, link-local and private LAN endpoints;
			// the peer's public/reflexive endpoint is the useful candidate.
			if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			key := ip.String()
			if !seen[key] {
				seen[key] = true
				addrs = append(addrs, addr)
			}
		}
	}

	return addrs
}

// closeTURNRelayListeners unregisters every relay multiaddr owned by this
// binder before its PacketConns are closed during node shutdown.
func (n *Node) closeTURNRelayListeners() {
	if n == nil || n.Host == nil {
		return
	}
	for _, ma := range n.turnState.getRelayAddrs() {
		if err := n.Host.Network().ListenClose(ma); err != nil {
			log.Debug("Failed to close TURN relay listener %s during shutdown: %v", ma.String(), err)
		}
	}
	n.turnState.setRelayAddrs(nil)
}

// extractIPFromMultiaddr extracts a net.Addr from a multiaddr.
func extractIPFromMultiaddr(ma multiaddr.Multiaddr) net.Addr {
	addr, err := manet.ToNetAddr(ma)
	if err != nil {
		return nil
	}
	return addr
}
