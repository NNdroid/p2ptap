package node

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"github.com/pion/logging"
	turn "github.com/pion/turn/v4"
)

// turnRelayAddrs is retained for the standalone p2ptap-boot binder and its
// legacy exported accessors. Regular Node instances use nodeTURNState.relayAddrs.
var turnRelayAddrs atomic.Pointer[[]multiaddr.Multiaddr]

// nodeTURNState owns TURN clients, control sockets, relay sockets and
// advertised relay endpoints for one Node. The package-level registries below
// remain only for the standalone p2ptap-boot binder.
type nodeTURNState struct {
	mu         sync.RWMutex
	clients        map[string]*turn.Client
	clientConns    map[string]net.PacketConn
	clientFailures map[string]int
	relayConns  map[string]net.PacketConn
	relayOwners map[string]string
	relayAddrs  atomic.Pointer[[]multiaddr.Multiaddr]
}

func newNodeTURNState() *nodeTURNState {
	return &nodeTURNState{
		clients:        make(map[string]*turn.Client),
		clientConns:    make(map[string]net.PacketConn),
		clientFailures: make(map[string]int),
		relayConns:  make(map[string]net.PacketConn),
		relayOwners: make(map[string]string),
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

// turnRelayAddrKey extracts the UDP endpoint from a relay multiaddr. TURN
// relay addresses commonly append /quic-v1; manet.ToNetAddr rejects that
// transport suffix even though the underlying IP/UDP endpoint is valid.
func turnRelayAddrKey(ma multiaddr.Multiaddr) (string, bool) {
	if ma == nil {
		return "", false
	}
	ip, err := ma.ValueForProtocol(multiaddr.P_IP4)
	if err != nil {
		ip, err = ma.ValueForProtocol(multiaddr.P_IP6)
	}
	if err != nil {
		return "", false
	}
	port, err := ma.ValueForProtocol(multiaddr.P_UDP)
	if err != nil {
		return "", false
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", false
	}
	return net.JoinHostPort(ip, port), true
}

func (s *nodeTURNState) addClient(key string, client *turn.Client, conn net.PacketConn) {
	if s == nil {
		if client != nil { client.Close() }
		if conn != nil { _ = conn.Close() }
		return
	}
	s.mu.Lock()
	oldClient, oldConn := s.clients[key], s.clientConns[key]
	s.clients[key], s.clientConns[key] = client, conn
	delete(s.clientFailures, key)
	s.mu.Unlock()
	if oldClient != nil && oldClient != client { oldClient.Close() }
	if oldConn != nil && oldConn != conn { _ = oldConn.Close() }
}

// withClients holds the resource read lock for the full callback. Callers may
// use the clients concurrently inside fn, while replacement/retirement waits.
func (s *nodeTURNState) withClients(fn func(map[string]*turn.Client)) {
	if s == nil || fn == nil {
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	clients := make(map[string]*turn.Client, len(s.clients))
	for key, client := range s.clients {
		clients[key] = client
	}
	fn(clients)
}

// interruptClientTransactions aborts pending Pion STUN/TURN transactions
// without closing the control PacketConn. Client.Close drains its transaction
// map and unblocks PerformTransaction waiters; unlike a PacketConn deadline,
// it leaves Client.Listen running and permits RelayConn.Close to send the
// allocation deallocation request afterwards.
func (s *nodeTURNState) interruptClientTransactions() {
	if s == nil {
		return
	}
	s.withClients(func(clients map[string]*turn.Client) {
		for _, client := range clients {
			if client != nil {
				client.Close()
			}
		}
	})
}

func (s *nodeTURNState) hasAllocation(serverURL string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.clients[serverURL] == nil || s.clientConns[serverURL] == nil {
		return false
	}
	for key, owner := range s.relayOwners {
		if owner == serverURL && s.relayConns[key] != nil {
			return true
		}
	}
	return false
}

func (s *nodeTURNState) recordClientRefresh(serverURL string, refreshErr error) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if refreshErr == nil {
		delete(s.clientFailures, serverURL)
		return false
	}
	s.clientFailures[serverURL]++
	return s.clientFailures[serverURL] >= 3
}

func (s *nodeTURNState) relayAddrsForServer(serverURL string) []multiaddr.Multiaddr {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []multiaddr.Multiaddr
	p := s.relayAddrs.Load()
	if p == nil {
		return nil
	}
	for _, ma := range *p {
		key, ok := turnRelayAddrKey(ma)
		if !ok {
			continue
		}
		if s.relayOwners[key] == serverURL {
			out = append(out, ma)
		}
	}
	return out
}

func (s *nodeTURNState) retireServer(serverURL string) {
	if s == nil {
		return
	}
	var clients []*turn.Client
	var clientConns []net.PacketConn
	var relayConns []net.PacketConn
	s.mu.Lock()
	if client := s.clients[serverURL]; client != nil {
		clients = append(clients, client)
		delete(s.clients, serverURL)
	}
	if conn := s.clientConns[serverURL]; conn != nil {
		clientConns = append(clientConns, conn)
		delete(s.clientConns, serverURL)
	}
	delete(s.clientFailures, serverURL)
	removed := make(map[string]bool)
	for key, owner := range s.relayOwners {
		if owner == serverURL {
			removed[key] = true
			if conn := s.relayConns[key]; conn != nil {
				relayConns = append(relayConns, conn)
			}
			delete(s.relayConns, key)
			delete(s.relayOwners, key)
		}
	}
	if p := s.relayAddrs.Load(); p != nil {
		kept := make([]multiaddr.Multiaddr, 0, len(*p))
		for _, ma := range *p {
			key, ok := turnRelayAddrKey(ma)
			if ok && removed[key] {
				continue
			}
			kept = append(kept, ma)
		}
		if len(kept) == 0 {
			s.relayAddrs.Store(nil)
		} else {
			s.relayAddrs.Store(&kept)
		}
	}
	s.mu.Unlock()
	// RelayConn.Close deallocates the TURN allocation. Keep its owning
	// client and control socket alive until that request has been sent.
	for _, conn := range relayConns {
		_ = conn.Close()
	}
	for _, client := range clients {
		client.Close()
	}
	for _, conn := range clientConns {
		_ = conn.Close()
	}
}
func (s *nodeTURNState) removeClientsNotIn(keep map[string]bool) {
	if s == nil { return }
	var clients []*turn.Client
	var conns []net.PacketConn
	s.mu.Lock()
	for key, client := range s.clients {
		if !keep[key] {
			if client != nil {
				clients = append(clients, client)
			}
			delete(s.clients, key)
			delete(s.clientFailures, key)
			if conn := s.clientConns[key]; conn != nil {
				conns = append(conns, conn)
				delete(s.clientConns, key)
			}
		}
	}
	s.mu.Unlock()
	for _, client := range clients { client.Close() }
	for _, conn := range conns { _ = conn.Close() }
}

func (s *nodeTURNState) addRelayConn(key, serverURL string, conn net.PacketConn) {
	if s == nil {
		if conn != nil { _ = conn.Close() }
		return
	}
	s.mu.Lock()
	old := s.relayConns[key]
	s.relayConns[key] = conn
	s.relayOwners[key] = serverURL
	s.mu.Unlock()
	if old != nil && old != conn { _ = old.Close() }
}

func (s *nodeTURNState) getRelayConn(key string) (net.PacketConn, bool) {
	if s == nil { return nil, false }
	s.mu.RLock()
	conn, ok := s.relayConns[key]
	s.mu.RUnlock()
	return conn, ok
}

func (s *nodeTURNState) removeRelayConnsNotIn(keep map[string]bool) {
	if s == nil { return }
	var conns []net.PacketConn
	s.mu.Lock()
	for key, conn := range s.relayConns {
		if !keep[key] {
			conns = append(conns, conn)
			delete(s.relayConns, key)
			delete(s.relayOwners, key)
		}
	}
	s.mu.Unlock()
	for _, conn := range conns { _ = conn.Close() }
}

func (s *nodeTURNState) relayOwner(key string) (string, bool) {
	if s == nil {
		return "", false
	}
	s.mu.RLock()
	owner, ok := s.relayOwners[key]
	s.mu.RUnlock()
	return owner, ok
}

func (s *nodeTURNState) closeAll() {
	if s == nil {
		return
	}
	var clients []*turn.Client
	var clientConns []net.PacketConn
	var relayConns []net.PacketConn
	s.mu.Lock()
	for _, client := range s.clients {
		if client != nil {
			clients = append(clients, client)
		}
	}
	for _, conn := range s.clientConns {
		clientConns = append(clientConns, conn)
	}
	for _, conn := range s.relayConns {
		relayConns = append(relayConns, conn)
	}
	s.clients = make(map[string]*turn.Client)
	s.clientConns = make(map[string]net.PacketConn)
	s.clientFailures = make(map[string]int)
	s.relayConns = make(map[string]net.PacketConn)
	s.relayOwners = make(map[string]string)
	s.relayAddrs.Store(nil)
	s.mu.Unlock()
	for _, conn := range relayConns {
		_ = conn.Close()
	}
	for _, client := range clients {
		client.Close()
	}
	for _, conn := range clientConns {
		_ = conn.Close()
	}
}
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
	m      map[string]net.PacketConn
	owners map[string]string
}{m: make(map[string]net.PacketConn), owners: make(map[string]string)}

func addTURNRelayConn(key, owner string, conn net.PacketConn) {
	turnRelayConns.Lock()
	old := turnRelayConns.m[key]
	turnRelayConns.m[key] = conn
	turnRelayConns.owners[key] = owner
	turnRelayConns.Unlock()
	if old != nil && old != conn {
		_ = old.Close()
	}
}

func getTURNRelayOwner(key string) (string, bool) {
	turnRelayConns.RLock()
	owner, ok := turnRelayConns.owners[key]
	turnRelayConns.RUnlock()
	return owner, ok
}

func bootHasTURNAllocation(serverURL string) bool {
	if _, ok := getTURNClient(serverURL); !ok {
		return false
	}
	turnClientConns.RLock()
	conn := turnClientConns.m[serverURL]
	turnClientConns.RUnlock()
	if conn == nil {
		return false
	}
	turnRelayConns.RLock()
	defer turnRelayConns.RUnlock()
	for key, owner := range turnRelayConns.owners {
		if owner == serverURL && turnRelayConns.m[key] != nil {
			return true
		}
	}
	return false
}

func bootTURNRelayAddrsForServer(serverURL string) []multiaddr.Multiaddr {
	var addrs []multiaddr.Multiaddr
	for _, ma := range getTURNRelayAddrs() {
		key, ok := turnRelayAddrKey(ma)
		if !ok {
			continue
		}
		if owner, owned := getTURNRelayOwner(key); owned && owner == serverURL {
			addrs = append(addrs, ma)
		}
	}
	return addrs
}

// retireBootTURNServer closes this server's relay sockets before its TURN
// client/control socket, preserving the deallocation ordering on recovery.
func retireBootTURNServer(h host.Host, serverURL string) {
	// Stop QUIC accept loops before closing their shared relay PacketConns.
	closeBootTURNListeners(h, bootTURNRelayAddrsForServer(serverURL))
	clearBootTURNPermissionFailures(serverURL)
	var relays []net.PacketConn
	turnRelayConns.Lock()
	for key, owner := range turnRelayConns.owners {
		if owner == serverURL {
			if conn := turnRelayConns.m[key]; conn != nil {
				relays = append(relays, conn)
			}
			delete(turnRelayConns.m, key)
			delete(turnRelayConns.owners, key)
		}
	}
	turnRelayConns.Unlock()
	for _, relay := range relays {
		_ = relay.Close()
	}
	removeTURNClient(serverURL)

	// Keep the published address snapshot until the binder reconciliation
	// phase unregisters the corresponding stale listeners. Removing addresses
	// here would hide those listeners from that cleanup pass.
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
	delete(turnRelayConns.owners, key)
	turnRelayConns.Unlock()
}

func removeAllTURNRelayConns() {
	turnRelayConns.Lock()
	for k, conn := range turnRelayConns.m {
		conn.Close()
		delete(turnRelayConns.m, k)
		delete(turnRelayConns.owners, k)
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
		oldClient.Close()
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
			delete(turnRelayConns.owners, key)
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
	done := make(chan struct{})
	n.turnBinderDone = done
	go func() {
		defer n.wg.Done()
		defer close(done)
		defer func() {
			n.closeTURNResources()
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

		// Pion's RelayConn refreshes its TURN allocation for the server-
		// granted lifetime. This slower ticker is only a recovery sweep for
		// servers whose allocation is missing or was retired after repeated
		// permission-refresh failures; turnBindOnce skips healthy allocations.
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()

		// Reconcile peer permissions more frequently so newly discovered
		// peers are authorized without replacing the underlying allocation.
		permTicker := time.NewTicker(60 * time.Second)
		defer permTicker.Stop()

		bind := func() {
			// TURN is explicitly configured, so it remains available as a
			// fallback regardless of the current STUN observation. Do not read
			// package-global NAT state here: it may belong to another Node.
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
				if ctx.Err() != nil {
					return
				}
				if n.refreshTURNPermissions(ctx) {
					if ctx.Err() != nil {
						return
					}
					// A sustained permission-refresh failure retires only the
					// affected server allocation; immediately recreate that one.
					bind()
				}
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
	return n.turnBindOnceAttempt(ctx, true)
}

// turnBindOnceAttempt bounds the immediate recovery path. A permission failure
// retires the affected allocation; allowImmediateRetry permits one replacement
// allocation in the same cycle, but a second failure is left for the periodic
// recovery ticker instead of recursively allocating forever.
func (n *Node) turnBindOnceAttempt(ctx context.Context, allowImmediateRetry bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	servers := n.config().TurnServers
	if len(servers) == 0 {
		// Hot reload may remove TURN configuration after a previous
		// allocation. Do not leave its listener, client, or relay socket alive.
		n.closeTURNResources()
		return nil
	}

	usable, dropped := usableTURNServers(servers)
	warnUnusableTURNServers(dropped)
	if len(usable) == 0 {
		n.closeTURNResources()
		return nil
	}

	startTime := time.Now()

	const maxConcurrent = 5
	sem := make(chan struct{}, maxConcurrent)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var discovered []multiaddr.Multiaddr
	var successes, failures int
	configuredServers := make(map[string]bool, len(usable))
	successfulServers := make(map[string]bool, len(usable))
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

			if n.turnState.hasAllocation(server) {
				log.Debug("TURN server %s already has a live allocation; keeping its existing relay socket", server)
				return
			}
			// A partial/stale allocation must be retired as a unit before a
			// replacement is created, otherwise its relay conn could outlive
			// the control client that owns it.
			n.retireTURNServer(server)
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
			successfulServers[server] = true
			mu.Unlock()
		}(server)
	}

	wg.Wait()
	// A successful allocation may race node cancellation. Do not register
	// listeners or reconcile stale addresses on a Host entering shutdown.
	if err := ctx.Err(); err != nil {
		return err
	}

	elapsed := time.Since(startTime)
	log.Debug("TURN bind cycle completed in %v: %d success, %d failure(s)", elapsed, successes, failures)

	if len(discovered) > 0 {
		// Register new listeners before retiring old ones so a successful
		// reallocation does not create an avoidable inbound-reachability gap.
		oldAddrs := n.turnState.getRelayAddrs()
		newAddrs := make([]multiaddr.Multiaddr, 0, len(discovered)+len(oldAddrs))
		newSet := make(map[string]bool, len(discovered)+len(oldAddrs))
		for _, ma := range discovered {
			if err := ctx.Err(); err != nil {
				return err
			}
			// allocateTURNRelay closes an old listener first when the same
			// relay endpoint is reallocated onto a replacement PacketConn.
			if err := n.Host.Network().Listen(ma); err != nil {
				log.Debug("Failed to add TURN relay listener %s: %v", ma.String(), err)
				continue
			}
			newAddrs = append(newAddrs, ma)
			newSet[ma.String()] = true
			log.Info("TURN relay listener registered: %s", ma.String())
		}

		// Keep a previous allocation for a configured server when that
		// server's refresh failed this cycle. Retiring its listener/socket
		// would turn a transient control-plane outage into a data-plane outage.
		keepConnKeys := make(map[string]bool, len(discovered)+len(oldAddrs))
		for _, ma := range newAddrs {
			if key, ok := turnRelayAddrKey(ma); ok {
				keepConnKeys[key] = true
			}
		}
		staleListeners := make([]multiaddr.Multiaddr, 0)
		for _, ma := range oldAddrs {
			if newSet[ma.String()] {
				continue
			}
			if key, ok := turnRelayAddrKey(ma); ok {
				owner, owned := n.turnState.relayOwner(key)
				if owned && configuredServers[owner] && !successfulServers[owner] {
					newAddrs = append(newAddrs, ma)
					newSet[ma.String()] = true
					keepConnKeys[key] = true
					continue
				}
			}
			staleListeners = append(staleListeners, ma)
		}

		// Stop stale QUIC accept loops before closing their shared relay
		// PacketConns. Keep clients for every still-configured server, even if
		// a transient allocation failure prevented this cycle from replacing
		// its client. RelayConn.Close must run before its owning client and
		// control socket are closed so it can send the deallocation request.
		for _, ma := range staleListeners {
			n.CloseListenAddrs(ma)
		}
		n.turnState.removeRelayConnsNotIn(keepConnKeys)
		n.turnState.removeClientsNotIn(configuredServers)

		log.Info("TURN relay addresses UPDATED: %v", newAddrs)
		n.turnState.setRelayAddrs(newAddrs)
		// Authorize already-discovered peers immediately after publishing the
		// relay addresses. The first periodic refresh is otherwise 60s away.
		if n.refreshTURNPermissions(ctx) {
			// Refresh failures may have retired an existing allocation. Allow
			// one immediate replacement, then defer further recovery to the
			// periodic ticker to avoid an unbounded recursive allocation loop.
			if allowImmediateRetry {
				return n.turnBindOnceAttempt(ctx, false)
			}
			return fmt.Errorf("TURN permissions still failing after one immediate reallocation; retry deferred")
		}

	} else {
		prevAddrs := n.turnState.getRelayAddrs()
		// Even when every new allocation fails, prune resources for servers
		// removed from configuration while preserving still-configured relays.
		retainedAddrs := make([]multiaddr.Multiaddr, 0, len(prevAddrs))
		keepConnKeys := make(map[string]bool, len(prevAddrs))
		staleListeners := make([]multiaddr.Multiaddr, 0)
		for _, ma := range prevAddrs {
			if key, ok := turnRelayAddrKey(ma); ok {
				owner, owned := n.turnState.relayOwner(key)
				if owned && configuredServers[owner] {
					retainedAddrs = append(retainedAddrs, ma)
					keepConnKeys[key] = true
					continue
				}
			}
			staleListeners = append(staleListeners, ma)
		}
		// Stop stale QUIC accept loops before closing their shared relay
		// PacketConns. RelayConn.Close must run before its owning client and
		// control socket are closed so it can send the deallocation request.
		for _, ma := range staleListeners {
			n.CloseListenAddrs(ma)
		}
		n.turnState.removeRelayConnsNotIn(keepConnKeys)
		n.turnState.removeClientsNotIn(configuredServers)
		n.turnState.setRelayAddrs(retainedAddrs)
		if len(retainedAddrs) > 0 {
			log.Warn("TURN bind cycle produced no results — keeping %d configured relay address(es)", len(retainedAddrs))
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
	seen := make(map[string]bool, len(servers))
	for _, s := range servers {
		if !hasTURNCredentials(s) {
			dropped = append(dropped, s)
			continue
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		usable = append(usable, s)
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
// resolveTURNServerAddr resolves a TURN endpoint before creating its control
// socket. Resolving up front is important because Pion receives a pre-created
// PacketConn and otherwise cannot choose the correct local address family.
func resolveTURNServerAddrs(ctx context.Context, serverAddr string, control func(network, address string, c syscall.RawConn) error) ([]*net.UDPAddr, error) {
	host, portText, err := net.SplitHostPort(serverAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid TURN server address %q: %w", serverAddr, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid TURN server port %q", portText)
	}
	ipHost, zone, _ := strings.Cut(host, "%")
	if ip := net.ParseIP(ipHost); ip != nil {
		// IPv4-mapped IPv6 literals are normalized by the socket layer to
		// IPv4. An IPv6 interface zone is invalid for that address family.
		if ip.To4() != nil {
			zone = ""
		}
		return []*net.UDPAddr{{IP: ip, Port: port, Zone: zone}}, nil
	}

	resolver := &net.Resolver{PreferGo: true}
	if control != nil {
		resolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{Control: control}).DialContext(ctx, network, address)
		}
	}
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve TURN server %q: %w", host, err)
	}
	addrs := turnUDPAddrsFromIPAddrs(ips, port)
	if len(addrs) == 0 {
		return nil, fmt.Errorf("resolve TURN server %q: no IP addresses", host)
	}
	return addrs, nil
}

// turnUDPAddrsFromIPAddrs preserves resolver order while normalizing and
// deduplicating IPv4, IPv6, and IPv4-mapped IPv6 answers.
func turnUDPAddrsFromIPAddrs(ips []net.IPAddr, port int) []*net.UDPAddr {
	addrs := make([]*net.UDPAddr, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, resolved := range ips {
		if resolved.IP == nil {
			continue
		}
		ip := resolved.IP
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		} else if ip.To16() == nil {
			continue
		}
		addr := &net.UDPAddr{IP: ip, Port: port, Zone: resolved.Zone}
		key := addr.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		addrs = append(addrs, addr)
	}
	return addrs
}

// resolveTURNServerAddr preserves the original single-address helper for
// callers that only need the resolver's preferred endpoint.
func resolveTURNServerAddr(ctx context.Context, serverAddr string, control func(network, address string, c syscall.RawConn) error) (*net.UDPAddr, error) {
	addrs, err := resolveTURNServerAddrs(ctx, serverAddr, control)
	if err != nil {
		return nil, err
	}
	return addrs[0], nil
}

func turnControlNetwork(ip net.IP) (network, localAddress string, err error) {
	if ip == nil {
		return "", "", fmt.Errorf("TURN server IP is nil")
	}
	if ip.To4() != nil {
		return "udp4", "0.0.0.0:0", nil
	}
	if ip.To16() != nil {
		return "udp6", "[::]:0", nil
	}
	return "", "", fmt.Errorf("invalid TURN server IP %q", ip)
}

// newTURNControlConnForServer resolves the remote endpoint and binds a local
// UDP socket with the matching address family. The returned server address is
// numeric so Pion does not perform an unprotected second DNS lookup.
func listenTURNControlConnForCandidates(ctx context.Context, candidates []*net.UDPAddr, listen func(context.Context, string, string) (net.PacketConn, error)) (net.PacketConn, string, error) {
	if len(candidates) == 0 {
		return nil, "", fmt.Errorf("no TURN server address candidates")
	}
	var failures []string
	for _, remote := range candidates {
		if remote == nil || remote.IP == nil {
			failures = append(failures, "invalid TURN address candidate")
			continue
		}
		network, localAddress, err := turnControlNetwork(remote.IP)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		conn, err := listen(ctx, network, localAddress)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s %s: %v", network, remote, err))
			continue
		}
		return conn, remote.String(), nil
	}
	return nil, "", fmt.Errorf("create TURN control conn: all %d address candidate(s) failed: %s", len(candidates), strings.Join(failures, "; "))
}

func newTURNControlConnForServer(ctx context.Context, serverAddr string, control func(network, address string, c syscall.RawConn) error) (net.PacketConn, string, error) {
	candidates, err := resolveTURNServerAddrs(ctx, serverAddr, control)
	if err != nil {
		return nil, "", err
	}
	lc := net.ListenConfig{Control: control}
	return listenTURNControlConnForCandidates(ctx, candidates, func(ctx context.Context, network, localAddress string) (net.PacketConn, error) {
		return lc.ListenPacket(ctx, network, localAddress)
	})
}

// interruptPacketConnOnContext closes conn when ctx is cancelled. The
// returned function reports whether cancellation was prevented; if the callback
// already started, it waits until the close has completed.
func interruptPacketConnOnContext(ctx context.Context, conn net.PacketConn) func() bool {
	callbackDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		close(callbackDone)
	})
	return func() bool {
		if stop() {
			return true
		}
		<-callbackDone
		return false
	}
}

// turnRelayAllocation owns one successful Pion allocation and all sockets
// required to keep it alive. Failed address attempts close their own resources.
type turnRelayAllocation struct {
	client     *turn.Client
	controlConn net.PacketConn
	relay      net.PacketConn
	relayAddr  string
	multiaddr  multiaddr.Multiaddr
}

// tryTURNAddressCandidates retries the complete TURN transaction for each
// resolved endpoint. A successful local bind is not proof that the remote
// family/path can complete STUN/TURN Allocate.
func tryTURNAddressCandidates(ctx context.Context, candidates []*net.UDPAddr, attempt func(*net.UDPAddr) error) (*net.UDPAddr, error) {
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no TURN server address candidates")
	}
	var failures []string
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if candidate == nil || candidate.IP == nil {
			failures = append(failures, "invalid TURN address candidate")
			continue
		}
		if err := attempt(candidate); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			failures = append(failures, fmt.Sprintf("%s: %v", candidate, err))
			continue
		}
		return candidate, nil
	}
	return nil, fmt.Errorf("TURN allocation failed for all %d address candidate(s): %s", len(candidates), strings.Join(failures, "; "))
}

func allocateTURNRelayAt(ctx context.Context, remote *net.UDPAddr, cfg *turnConfig, control func(network, address string, c syscall.RawConn) error) (*turnRelayAllocation, error) {
	network, localAddress, err := turnControlNetwork(remote.IP)
	if err != nil {
		return nil, err
	}
	conn, err := (&net.ListenConfig{Control: control}).ListenPacket(ctx, network, localAddress)
	if err != nil {
		return nil, fmt.Errorf("bind %s control socket: %w", network, err)
	}
	var client *turn.Client
	var relay net.PacketConn
	cleanup := func() {
		if relay != nil {
			_ = relay.Close()
		}
		if client != nil {
			client.Close()
		}
		_ = conn.Close()
	}
	if err := ctx.Err(); err != nil {
		cleanup()
		return nil, err
	}
	turnCfg := turn.ClientConfig{
		Conn: conn, LoggerFactory: logging.NewDefaultLoggerFactory(),
		STUNServerAddr: remote.String(), TURNServerAddr: remote.String(),
		Username: cfg.Username, Password: cfg.Credential,
	}
	client, err = turn.NewClient(&turnCfg)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("create TURN client: %w", err)
	}

	// Pion's Listen/Allocate API has no context parameter. Closing the
	// attempt-local control socket on cancellation interrupts its pending
	// transaction; wait for the callback before deciding whether ownership
	// of a successful allocation can be returned to the caller.
	stopCancellation := interruptPacketConnOnContext(ctx, conn)
	if err = client.Listen(); err != nil {
		cancelStopped := stopCancellation()
		cleanup()
		if !cancelStopped && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("TURN listener: %w", err)
	}
	relay, err = client.Allocate()
	cancelStopped := stopCancellation()
	if !cancelStopped {
		cleanup()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("TURN allocation interrupted by context cancellation")
	}
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("TURN allocation: %w", err)
	}
	udpRelay, ok := relay.LocalAddr().(*net.UDPAddr)
	if !ok || udpRelay.IP == nil || udpRelay.Port < 1 {
		addr := relay.LocalAddr()
		cleanup()
		return nil, fmt.Errorf("unexpected TURN relay address %T (%v)", addr, addr)
	}
	ipPrefix := "/ip4/"
	if udpRelay.IP.To4() == nil { ipPrefix = "/ip6/" }
	ma, err := multiaddr.NewMultiaddr(fmt.Sprintf("%s%s/udp/%d/quic-v1", ipPrefix, udpRelay.IP.String(), udpRelay.Port))
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("build relay multiaddr: %w", err)
	}
	return &turnRelayAllocation{client: client, controlConn: conn, relay: relay, relayAddr: udpRelay.String(), multiaddr: ma}, nil
}

func allocateTURNRelayWithFallback(ctx context.Context, serverAddr string, cfg *turnConfig, control func(network, address string, c syscall.RawConn) error) (*turnRelayAllocation, error) {
	candidates, err := resolveTURNServerAddrs(ctx, serverAddr, control)
	if err != nil { return nil, err }
	var allocation *turnRelayAllocation
	_, err = tryTURNAddressCandidates(ctx, candidates, func(candidate *net.UDPAddr) error {
		current, attemptErr := allocateTURNRelayAt(ctx, candidate, cfg, control)
		if attemptErr != nil { return attemptErr }
		allocation = current
		return nil
	})
	if err != nil { return nil, err }
	return allocation, nil
}


func (n *Node) allocateTURNRelay(ctx context.Context, serverURL string) ([]multiaddr.Multiaddr, error) {
	cfg, err := parseTurnURL(serverURL)
	if err != nil { return nil, fmt.Errorf("parse TURN URL: %w", err) }

	// Resolve and bind using this Node's immutable socket policy. This also
	// pins DNS lookups to the same physical-network protection policy.
	nodeCfg := n.config()
	control := GetSocketControlHookForOverlay("", nodeCfg.TapIP, nodeCfg.TapIPv6)
	allocation, err := allocateTURNRelayWithFallback(ctx, cfg.ServerAddr, cfg, control)
	if err != nil { return nil, err }

	ma, relayAddrStr := allocation.multiaddr, allocation.relayAddr
	log.Info("TURN relay allocated: %s (relay=%s)", ma.String(), relayAddrStr)
	if oldRelay, exists := n.turnState.getRelayConn(relayAddrStr); exists {
		// Stop the QUIC accept loop before closing the shared PacketConn.
		n.CloseListenAddrs(ma)
		_ = oldRelay.Close()
	}
	n.turnState.addRelayConn(relayAddrStr, serverURL, allocation.relay)
	n.turnState.addClient(serverURL, allocation.client, allocation.controlConn)
	return []multiaddr.Multiaddr{ma}, nil
}

// refreshTURNPermissions creates TURN permissions for known peer addresses.
func (n *Node) refreshTURNPermissions(ctx context.Context) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	// Pion's CreatePermission API has no context parameter. Closing its
	// control sockets interrupts pending transactions on node cancellation.
	interruptDone := make(chan struct{})
	stopInterrupt := context.AfterFunc(ctx, func() {
		n.turnState.interruptClientTransactions()
		close(interruptDone)
	})
	defer func() {
		if !stopInterrupt() {
			<-interruptDone
		}
	}()
	if ctx.Err() != nil {
		return false
	}
	addrs := n.collectPeerAddresses()
	if len(addrs) == 0 {
		log.Debug("TURN permissions: no peer addresses to authorize")
		return false
	}

	log.Debug("TURN permissions: creating permissions for %d peer address(es)", len(addrs))
	type refreshResult struct {
		serverURL string
		err       error
	}
	results := make([]refreshResult, 0)
	n.turnState.withClients(func(clients map[string]*turn.Client) {
		var wg sync.WaitGroup
		var resultsMu sync.Mutex
		for serverURL, client := range clients {
			if client == nil {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				log.Debug("TURN permissions: refreshing for server %s", serverURL)
				err := client.CreatePermission(addrs...)
				resultsMu.Lock()
				results = append(results, refreshResult{serverURL: serverURL, err: err})
				resultsMu.Unlock()
				if err != nil {
					log.Warn("TURN permission refresh failed for %s: %v", serverURL, err)
				} else {
					log.Debug("TURN permissions: success for %s (%d addresses)", serverURL, len(addrs))
				}
			}()
		}
		wg.Wait()
	})

	if ctx.Err() != nil {
		return false
	}
	rebind := false
	for _, result := range results {
		if ctx.Err() != nil {
			return false
		}
		if n.turnState.recordClientRefresh(result.serverURL, result.err) {
			log.Warn("TURN server %s failed three consecutive permission refreshes; retiring its allocation", result.serverURL)
			n.retireTURNServer(result.serverURL)
			rebind = true
		}
	}
	return rebind
}

func (n *Node) retireTURNServer(serverURL string) {
	addrs := n.turnState.relayAddrsForServer(serverURL)
	// Stop the QUIC accept loops before retireServer closes their shared
	// RelayConns. The TURN clients remain alive until those closes send their
	// allocation deallocation requests.
	for _, ma := range addrs {
		n.CloseListenAddrs(ma)
	}
	n.turnState.retireServer(serverURL)
}

// isTURNPeerPublicIP excludes private and shared-carrier address space.
// RFC 6598 (100.64.0.0/10) is not a globally reachable peer endpoint; p2ptap
// also commonly uses this range for its overlay addresses.
var turnSharedCarrierRange = &net.IPNet{
	IP:   net.IPv4(100, 64, 0, 0).To4(),
	Mask: net.CIDRMask(10, 32),
}

func isTURNPeerPublicIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
		ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.To4() != nil && turnSharedCarrierRange.Contains(ip) {
		return false
	}
	return true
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
			if !isTURNPeerPublicIP(ip) {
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

// closeTURNResources unregisters relay listeners before closing their
// PacketConns. The QUIC listener owns the shared PacketConn through
// quicreuse; closing the PacketConn first makes its Accept loop observe an
// unexpected socket error and report an unintentionally closed listener.
// Listener.Close stops the QUIC accept loop first. closeAll then closes the
// RelayConn, which sends Refresh(LIFETIME=0) while its owning TURN client and
// control socket are still alive, before closing those remaining resources.
func (n *Node) closeTURNResources() {
	if n == nil {
		return
	}
	addrs := n.turnState.getRelayAddrs()
	if n.Host != nil {
		for _, ma := range addrs {
			n.CloseListenAddrs(ma)
		}
	}
	n.turnState.closeAll()
}

// extractIPFromMultiaddr extracts a net.Addr from a multiaddr.
func extractIPFromMultiaddr(ma multiaddr.Multiaddr) net.Addr {
	addr, err := manet.ToNetAddr(ma)
	if err != nil {
		return nil
	}
	return addr
}
