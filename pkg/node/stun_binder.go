package node

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/multiformats/go-multiaddr"
	"github.com/pion/stun/v3"
)

// stunAttrNames formats the attribute list for debug logging.
func stunAttrNames(msg *stun.Message) string {
	parts := make([]string, 0, len(msg.Attributes))
	for _, a := range msg.Attributes {
		parts = append(parts, a.Type.String())
	}
	return strings.Join(parts, ", ")
}

// ── NAT Type Detection ───────────────────────────────────────────────────────

// NAT types inferred from STUN responses. Used to decide whether TURN relay
// is needed: open/cone NATs can hole-punch directly, symmetric NATs cannot.
const (
	natOpen      int32 = iota // Public endpoint with no address/port translation
	natCone                   // Endpoint-independent mapping; port preservation is tracked separately
	natSymmetric              // Destination-dependent mapping; direct hole punching is unreliable
	natUnknown                // Unknown — need TURN as fallback
)

// stunFailedCycles counts consecutive STUN bind cycles in which EVERY query
// failed. A total wipeout leaves the node with no server-reflexive address, so
// hole punching has nothing to punch from and NAT traversal silently degrades.
// It has to be visible at the shipped default log level (info): it used to live
// only in the per-cycle Debug line, so an operator saw nothing and the node
// simply stopped connecting to peers behind NAT.
var stunFailedCycles atomic.Int64

// detectedNATType stores the last detected NAT type from STUN responses.
// Default is natUnknown, which means TURN is always attempted (safe fallback).
var detectedNATType atomic.Int32

func init() {
	detectedNATType.Store(natUnknown)
}

// getNATType returns the currently detected NAT type.
func getNATType() int32 {
	return detectedNATType.Load()
}

// setNATType stores a detected NAT type. Plain atomic store, not CAS: every
// STUN goroutine observes the same local endpoint, so they agree on the verdict
// and re-detection must be able to move the value in either direction (roaming
// to a symmetric NAT must not be blocked by an earlier "open" result).
func setNATType(t int32) {
	detectedNATType.Store(t)
}

// needsTURN returns true if the detected NAT type requires TURN relay.
func needsTURN() bool {
	t := detectedNATType.Load()
	return t == natSymmetric || t == natUnknown
}


// nodeSTUNState contains observations owned by one Node. The package-level
// STUN state remains only for the standalone boot binder; ordinary Node
// instances must never publish or consume one another's NAT observations.
type nodeSTUNState struct {
	failedCycles  atomic.Int64
	natType       atomic.Int32
	portPreserving atomic.Bool
	udpAddrs      atomic.Pointer[[]multiaddr.Multiaddr]
	tcpAddrs      atomic.Pointer[[]multiaddr.Multiaddr]
}

func newNodeSTUNState() *nodeSTUNState {
	s := &nodeSTUNState{}
	s.natType.Store(natUnknown)
	return s
}

func (s *nodeSTUNState) getNATType() int32 {
	if s == nil {
		return natUnknown
	}
	return s.natType.Load()
}
func (s *nodeSTUNState) setNATType(t int32) {
	if s == nil {
		return
	}
	// Publish an inconclusive state first so readers never combine a new
	// port-preservation bit with a stale confident NAT verdict.
	s.natType.Store(natUnknown)
	s.portPreserving.Store(t == natOpen)
	s.natType.Store(t)
}

func (s *nodeSTUNState) setNATObservation(t int32, portPreserving bool) {
	if s == nil {
		return
	}
	s.natType.Store(natUnknown)
	s.portPreserving.Store(portPreserving)
	s.natType.Store(t)
}

func (s *nodeSTUNState) needsTURN() bool {
	t := s.getNATType()
	return t == natSymmetric || t == natUnknown ||
		((t == natOpen || t == natCone) && !s.portPreserving.Load())
}

// canAdvertiseReflexiveUDP is deliberately stricter than the NAT mapping
// classification: a cone mapping with a translated source port may be
// endpoint-independent, but it does not prove that the libp2p listener port
// is reachable at the advertised public IP.
func (s *nodeSTUNState) canAdvertiseReflexiveUDP() bool {
	t := s.getNATType()
	return (t == natOpen || t == natCone) && s.portPreserving.Load()
}

// classifyNATMappings compares mappings observed from one local UDP socket
// when sending to distinct STUN server IPs. Different external mappings prove
// destination-dependent mapping; identical mappings prove endpoint-independent
// mapping for the tested destinations. Port preservation is tracked separately.
func classifyNATMappings(local, first, second *net.UDPAddr) (int32, bool) {
	if local == nil || first == nil || second == nil || first.IP == nil || second.IP == nil {
		return natUnknown, false
	}
	if !first.IP.Equal(second.IP) || first.Port != second.Port {
		return natSymmetric, false
	}
	portPreserving := first.Port == local.Port
	if local.IP != nil && local.IP.Equal(first.IP) && portPreserving {
		return natOpen, true
	}
	return natCone, portPreserving
}

// classifySingleServerNAT is intentionally conservative: one mapping sample
// cannot distinguish endpoint-independent from destination-dependent mapping.
func classifySingleServerNAT(local, mapped *net.UDPAddr) int32 {
	if local == nil || mapped == nil {
		return natUnknown
	}
	if local.IP != nil && local.IP.Equal(mapped.IP) && local.Port == mapped.Port {
		return natOpen
	}
	return natUnknown
}

// querySTUNOnSocket sends a Binding Request to one destination using an
// unconnected UDP socket. Reusing the same socket for multiple destinations is
// essential: otherwise source-port differences between temporary sockets can
// be mistaken for destination-dependent NAT mapping.
func querySTUNOnSocket(ctx context.Context, conn *net.UDPConn, server *net.UDPAddr) (net.UDPAddr, error) {
	msg := stun.New()
	msg.Type = stun.BindingRequest
	if err := msg.NewTransactionID(); err != nil {
		return net.UDPAddr{}, fmt.Errorf("generate transaction ID: %w", err)
	}
	msg.Encode()

	if err := conn.SetDeadline(stunDeadline(ctx)); err != nil {
		return net.UDPAddr{}, err
	}
	if _, err := conn.WriteToUDP(msg.Raw, server); err != nil {
		return net.UDPAddr{}, fmt.Errorf("send STUN request to %s: %w", server, err)
	}

	buf := make([]byte, 512)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			return net.UDPAddr{}, fmt.Errorf("read STUN response from %s: %w", server, err)
		}
		if from == nil || !from.IP.Equal(server.IP) || from.Port != server.Port {
			continue
		}
		resp := &stun.Message{Raw: buf[:n]}
		if err := resp.Decode(); err != nil {
			return net.UDPAddr{}, fmt.Errorf("decode STUN response from %s: %w", server, err)
		}
		if !bytes.Equal(resp.TransactionID[:], msg.TransactionID[:]) {
			continue
		}
		if resp.Type != stun.BindingSuccess {
			return net.UDPAddr{}, fmt.Errorf("unexpected STUN response type %s from %s", resp.Type, server)
		}
		var mapped stun.XORMappedAddress
		if err := mapped.GetFrom(resp); err != nil {
			return net.UDPAddr{}, fmt.Errorf("missing XOR-MAPPED-ADDRESS from %s: %w", server, err)
		}
		return net.UDPAddr{IP: mapped.IP, Port: mapped.Port}, nil
	}
}

// detectNATMappingBehavior probes at least two distinct STUN server IPs from
// one UDP socket. It deliberately does not infer NAT behavior from the
// independent temporary sockets used by the address-discovery fan-out.
func detectNATMappingBehavior(ctx context.Context, candidates []*net.UDPAddr) (int32, bool, error) {
	return detectNATMappingBehaviorWithDialer(ctx, candidates, controlPlaneDialer())
}

func detectNATMappingBehaviorWithDialer(ctx context.Context, candidates []*net.UDPAddr, dialer *net.Dialer) (int32, bool, error) {
	groups := make(map[string][]*net.UDPAddr)
	seenServers := make(map[string]bool)
	for _, addr := range candidates {
		if addr == nil || addr.IP == nil {
			continue
		}
		family := "udp6"
		if addr.IP.To4() != nil {
			family = "udp4"
		}
		key := family + "/" + addr.IP.String()
		if !seenServers[key] {
			seenServers[key] = true
			groups[family] = append(groups[family], addr)
		}
	}
	var servers []*net.UDPAddr
	network := ""
	for _, family := range []string{"udp4", "udp6"} {
		if len(groups[family]) >= 2 {
			network = family
			servers = groups[family]
			break
		}
	}
	if len(servers) < 2 {
		return natUnknown, false, fmt.Errorf("need at least two distinct STUN server IPs in one address family")
	}
	// Two successful mappings are sufficient; allow two additional candidates
	// so an unavailable STUN endpoint does not force an inconclusive result.
	if len(servers) > 4 {
		servers = servers[:4]
	}

	// Ask the kernel which local address routes to the first STUN server, then
	// bind one unconnected socket to that address. All subsequent destinations
	// use this exact local IP:port tuple.
	routeConn, err := dialer.DialContext(ctx, "udp", servers[0].String())
	if err != nil {
		return natUnknown, false, fmt.Errorf("select local route for STUN mapping probe: %w", err)
	}
	localRoute, ok := routeConn.LocalAddr().(*net.UDPAddr)
	_ = routeConn.Close()
	if !ok || localRoute == nil || localRoute.IP == nil {
		return natUnknown, false, fmt.Errorf("STUN route probe returned an invalid local UDP address")
	}
	listenLocal := (&net.UDPAddr{IP: localRoute.IP, Zone: localRoute.Zone}).String()
	lc := net.ListenConfig{Control: dialer.Control}
	pc, err := lc.ListenPacket(ctx, network, listenLocal)
	if err != nil {
		return natUnknown, false, fmt.Errorf("open shared STUN mapping socket on %s: %w", listenLocal, err)
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return natUnknown, false, fmt.Errorf("shared STUN mapping socket has unexpected type %T", pc)
	}
	defer conn.Close()
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || local == nil {
		return natUnknown, false, fmt.Errorf("shared STUN socket returned invalid local address")
	}

	var firstMapping *net.UDPAddr
	successes := 0
	for _, server := range servers {
		if ctx.Err() != nil {
			return natUnknown, false, ctx.Err()
		}
		mapped, queryErr := querySTUNOnSocket(ctx, conn, server)
		if queryErr != nil {
			log.Debug("STUN shared-socket mapping probe failed for %s: %v", server, queryErr)
			continue
		}
		if firstMapping == nil {
			copyMapped := mapped
			firstMapping = &copyMapped
			successes = 1
			continue
		}
		if !firstMapping.IP.Equal(mapped.IP) || firstMapping.Port != mapped.Port {
			return natSymmetric, false, nil
		}
		successes++
		if successes >= 2 {
			natType, portPreserving := classifyNATMappings(local, firstMapping, &mapped)
			return natType, portPreserving, nil
		}
	}
	return natUnknown, false, fmt.Errorf("fewer than two STUN servers answered the shared-socket mapping probe")
}
func (s *nodeSTUNState) setUDPAddrs(addrs []multiaddr.Multiaddr) {
	if s == nil || len(addrs) == 0 {
		if s != nil { s.udpAddrs.Store(nil) }
		return
	}
	copyAddrs := append([]multiaddr.Multiaddr(nil), addrs...)
	s.udpAddrs.Store(&copyAddrs)
}
func (s *nodeSTUNState) getUDPAddrs() []multiaddr.Multiaddr {
	if s == nil { return nil }
	p := s.udpAddrs.Load()
	if p == nil { return nil }
	return append([]multiaddr.Multiaddr(nil), (*p)...)
}
func (s *nodeSTUNState) setTCPAddrs(addrs []multiaddr.Multiaddr) {
	if s == nil || len(addrs) == 0 {
		if s != nil { s.tcpAddrs.Store(nil) }
		return
	}
	copyAddrs := append([]multiaddr.Multiaddr(nil), addrs...)
	s.tcpAddrs.Store(&copyAddrs)
}
func (s *nodeSTUNState) getTCPAddrs() []multiaddr.Multiaddr {
	if s == nil { return nil }
	p := s.tcpAddrs.Load()
	if p == nil { return nil }
	return append([]multiaddr.Multiaddr(nil), (*p)...)
}

// stunSuccessThreshold defines how many UDP/TCP successes per cycle are
// sufficient to stop dispatching further STUN queries.
const (
	udpSuccessThreshold = 3
	tcpSuccessThreshold = 2
)

// stunReflexiveAddrs holds the UDP server-reflexive addresses discovered via STUN.
var stunReflexiveAddrs atomic.Pointer[[]multiaddr.Multiaddr]

func setSTUNReflexiveAddrs(addrs []multiaddr.Multiaddr) {
	if len(addrs) == 0 {
		stunReflexiveAddrs.Store(nil)
		return
	}
	stunReflexiveAddrs.Store(&addrs)
}

func getSTUNReflexiveAddrs() []multiaddr.Multiaddr {
	ptr := stunReflexiveAddrs.Load()
	if ptr == nil {
		return nil
	}
	return *ptr
}

// tcpStunReflexiveAddrs holds the TCP server-reflexive addresses discovered via TCP STUN.
var tcpStunReflexiveAddrs atomic.Pointer[[]multiaddr.Multiaddr]

func setTCPStunReflexiveAddrs(addrs []multiaddr.Multiaddr) {
	if len(addrs) == 0 {
		tcpStunReflexiveAddrs.Store(nil)
		return
	}
	tcpStunReflexiveAddrs.Store(&addrs)
}

func getTCPStunReflexiveAddrs() []multiaddr.Multiaddr {
	ptr := tcpStunReflexiveAddrs.Load()
	if ptr == nil {
		return nil
	}
	return *ptr
}

// startSTUNBinder periodically binds to configured STUN servers to discover the
// node's server-reflexive addresses via UDP and TCP STUN (RFC 7675).
//
// Rebind interval is adaptive: when addresses change, the interval shrinks to
// 30s to converge quickly. When addresses are stable for 3+ consecutive cycles,
// the interval expands to 10 minutes to save resources.
func (n *Node) startSTUNBinder(ctx context.Context) {
	servers := n.config().StunServers
	if len(servers) == 0 {
		log.Debug("STUN binder: no STUN servers configured, skipping")
		n.wg.Done()
		return
	}

	log.Info("STUN binder starting with %d server(s): %v", len(servers), servers)

	go func() {
		defer n.wg.Done()
		bindCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		log.Info("STUN binder: performing initial bind")
		prevUDP, prevTCP, prevNAT := n.stunUDPAddrs(), n.stunTCPAddrs(), n.stunNATType()
		prevCanAdvertise := n.stunCanAdvertiseReflexiveUDP()
		if err := n.stunBindOnce(bindCtx); err != nil {
			// A failed FIRST bind means the node has no server-reflexive address at
			// all, so hole punching and relay selection are both degraded for
			// however long STUN stays unreachable. That is not recoverable by the
			// node itself, so it must reach an operator at LogLevel "info".
			log.Warn("STUN initial bind failed (NAT type stays %s): %v", natTypeName(n.stunNATType()), err)
		}
		n.publishSTUNAddressChanges(prevUDP, prevTCP, prevNAT, prevCanAdvertise)

		// Adaptive rebind: track consecutive stable cycles to decide interval.
		stableCycles := 0
		for {
			interval := adaptiveRebindInterval(stableCycles)
			log.Debug("STUN binder: next rebind in %v (stable cycles: %d)", interval, stableCycles)

			select {
			case <-bindCtx.Done():
				log.Debug("STUN binder stopped")
				return
			case <-time.After(interval):
			}

			log.Debug("STUN binder: periodic rebind triggered")
			changed := n.stunBindOnceChecked(bindCtx)
			if changed {
				stableCycles = 0
			} else {
				stableCycles++
			}
		}
	}()
}


func (n *Node) stunStateOrGlobal() *nodeSTUNState {
	if n != nil && n.stunState != nil {
		return n.stunState
	}
	return nil
}
func (n *Node) stunFailedCyclesCounter() *atomic.Int64 {
	if state := n.stunStateOrGlobal(); state != nil {
		return &state.failedCycles
	}
	return &stunFailedCycles
}

func (n *Node) stunNATType() int32 {
	if s := n.stunStateOrGlobal(); s != nil { return s.getNATType() }
	return getNATType()
}
func (n *Node) stunCanAdvertiseReflexiveUDP() bool {
	if s := n.stunStateOrGlobal(); s != nil {
		return s.canAdvertiseReflexiveUDP()
	}
	// The standalone one-server binder cannot prove NAT port preservation.
	return getNATType() == natOpen
}
func (n *Node) setSTUNNATType(t int32) {
	if s := n.stunStateOrGlobal(); s != nil { s.setNATType(t); return }
	setNATType(t)
}
func (n *Node) setSTUNNATObservation(t int32, portPreserving bool) {
	if s := n.stunStateOrGlobal(); s != nil {
		s.setNATObservation(t, portPreserving)
		return
	}
	setNATType(t)
}
func (n *Node) stunNeedsTURN() bool {
	if s := n.stunStateOrGlobal(); s != nil { return s.needsTURN() }
	return needsTURN()
}
func (n *Node) stunUDPAddrs() []multiaddr.Multiaddr {
	if s := n.stunStateOrGlobal(); s != nil { return s.getUDPAddrs() }
	return getSTUNReflexiveAddrs()
}
func (n *Node) stunTCPAddrs() []multiaddr.Multiaddr {
	if s := n.stunStateOrGlobal(); s != nil { return s.getTCPAddrs() }
	return getTCPStunReflexiveAddrs()
}
func (n *Node) setSTUNUDPAddrs(a []multiaddr.Multiaddr) {
	if s := n.stunStateOrGlobal(); s != nil { s.setUDPAddrs(a); return }
	setSTUNReflexiveAddrs(a)
}
func (n *Node) setSTUNTCPAddrs(a []multiaddr.Multiaddr) {
	if s := n.stunStateOrGlobal(); s != nil { s.setTCPAddrs(a); return }
	setTCPStunReflexiveAddrs(a)
}

// adaptiveRebindInterval returns the rebind delay based on consecutive stable cycles.
func adaptiveRebindInterval(stableCycles int) time.Duration {
	switch {
	case stableCycles == 0:
		// Addresses just changed — converge quickly.
		return 30 * time.Second
	case stableCycles >= 3:
		// Stable for 3+ cycles — minimize overhead.
		return 10 * time.Minute
	case stableCycles >= 1:
		return 2 * time.Minute
	default:
		return 3 * time.Minute
	}
}

// stunBindOnceChecked runs a STUN bind cycle and reports whether addresses changed.
func (n *Node) stunBindOnceChecked(ctx context.Context) bool {
	prevUDP, prevTCP, prevNAT := n.stunUDPAddrs(), n.stunTCPAddrs(), n.stunNATType()
	prevCanAdvertise := n.stunCanAdvertiseReflexiveUDP()
	if err := n.stunBindOnce(ctx); err != nil {
		log.Debug("STUN binder periodic bind failed: %v", err)
		return false
	}
	return n.publishSTUNAddressChanges(prevUDP, prevTCP, prevNAT, prevCanAdvertise)
}

// publishSTUNAddressChanges republishes the current dialable endpoint set
// through peek-map whenever the per-Node STUN addresses, NAT mapping verdict,
// or listener-port preservation capability changes. AddrsFactory reads the
// same Node-owned state dynamically.
func (n *Node) publishSTUNAddressChanges(prevUDP, prevTCP []multiaddr.Multiaddr, prevNAT int32, prevCanAdvertise bool) bool {
	changed := !equalAddrs(prevUDP, n.stunUDPAddrs()) ||
		!equalAddrs(prevTCP, n.stunTCPAddrs()) || prevNAT != n.stunNATType() ||
		prevCanAdvertise != n.stunCanAdvertiseReflexiveUDP()
	if changed {
		log.Info("STUN endpoint state changed — republishing peer addresses")
		go n.publishPeekMapSelf()
	}
	return changed
}

// equalAddrs checks if two multiaddr slices contain the same addresses.
func equalAddrs(a, b []multiaddr.Multiaddr) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	seen := make(map[string]bool, len(a))
	for _, addr := range a {
		seen[addr.String()] = true
	}
	for _, addr := range b {
		if !seen[addr.String()] {
			return false
		}
	}
	return true
}

func (n *Node) stunBindOnce(ctx context.Context) error {
	cfg := n.config()
	servers := cfg.StunServers
	// Capture one immutable per-Node socket policy for the entire bind cycle.
	// A concurrent config reload or another Node's construction must not mix
	// physical-interface decisions across DNS, STUN, and NAT-mapping probes.
	controlDialer := nodeControlPlaneDialer(n)
	if len(servers) == 0 {
		return nil
	}

	log.Debug("STUN bind cycle started (%d server(s) to query, max concurrency=10)", len(servers))
	startTime := time.Now()

	// Bound the total cycle time so a large server list with slow/failing
	// servers does not hold the binder for minutes. Individual queries already
	// have a 5 s timeout; this adds a global cap.
	cycleCtx, cycleCancel := context.WithTimeout(ctx, 90*time.Second)
	defer cycleCancel()

	const maxConcurrent = 10
	sem := make(chan struct{}, maxConcurrent)
	var wg sync.WaitGroup
	var mu sync.Mutex

	var udpDiscovered []multiaddr.Multiaddr
	var udpSuccesses, udpFailures int
	var natMu sync.Mutex
	var natProbeServers []*net.UDPAddr
	natProbeSeen := make(map[string]bool)
	var tcpSuccesses, tcpFailures int

	for _, server := range servers {
		if cycleCtx.Err() != nil {
			log.Debug("STUN bind cycle aborted: cycle timeout reached")
			break
		}

		// Early termination: once we have enough successes on EITHER transport,
		// stop dispatching further servers. Some deployments have no TCP STUN
		// servers, so requiring both would prevent early termination.
		mu.Lock()
		if udpSuccesses >= udpSuccessThreshold || tcpSuccesses >= tcpSuccessThreshold {
			mu.Unlock()
			log.Debug("STUN early termination: %d UDP + %d TCP successes, skipping remaining %d server(s)",
				udpSuccesses, tcpSuccesses, len(servers))
			break
		}
		mu.Unlock()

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

			serverAddrs, isTCP, err := normalizeSTUNServerWithDialer(cycleCtx, server, controlDialer)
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
				if udpAddr, ok := serverAddr.(*net.UDPAddr); ok && udpAddr.IP != nil {
					natMu.Lock()
					key := udpAddr.IP.String()
					if !natProbeSeen[key] {
						natProbeSeen[key] = true
						copyAddr := *udpAddr
						natProbeServers = append(natProbeServers, &copyAddr)
					}
					natMu.Unlock()
				}

				addr, err := stunQueryWithNATAndDialer(cycleCtx, server, serverAddr, isTCP, nil, controlDialer)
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
					// TCP STUN proves TCP NAT reachability, which is what the
					// counters feed (early termination below plus the cycle
					// summary log). It produces NO advertised address, because
					// nothing it reveals is dialable:
					//
					//   - The mapped port is the ephemeral SOURCE port of this
					//     query, not one of our listener ports, so
					//     /tcp/<that port> points nowhere.
					//   - /tcp/0 is also not dialable. multiaddr turns it into
					//     "tcp4 ip:0" for net.Dial, which fails EINVAL. QUIC has
					//     explicit port-0 handling in quicreuse for this exact
					//     case; the TCP transport has no such path and libp2p's
					//     DCUtR relies on simultaneous open, which Go's
					//     stdlib cannot express.
					//
					// The only way to learn a real reachable TCP port is
					// PCP/UPnP, which NATPortMap already handles and advertises.
					mu.Lock()
					tcpSuccesses++
					mu.Unlock()
					log.Debug("TCP STUN reached %s via %s — TCP NAT reachable, no address advertised (no dialable port)",
						addr.IP.String(), server)
					continue
				}

				// UDP STUN gives us the exact IP:port our NAT maps to — peers
				// can send UDP packets there directly.
				ma, err := multiaddr.NewMultiaddr(fmt.Sprintf("%s%s/udp/%d/quic-v1", ipPrefix, addr.IP.String(), addr.Port))
				if err != nil {
					mu.Lock()
					udpFailures++
					mu.Unlock()
					continue
				}
				mu.Lock()
				udpSuccesses++
				udpDiscovered = append(udpDiscovered, ma)
				mu.Unlock()
				log.Debug("STUN discovered server-reflexive address: %s (via %s, tcp=%v)", ma.String(), server, isTCP)
			}
		}(server)
	}

	wg.Wait()

	// NAT mapping behavior must be measured from one local UDP socket
	// against multiple distinct destinations. The parallel address-discovery
	// queries above each use temporary sockets and cannot safely classify
	// endpoint-dependent mapping.
	natMu.Lock()
	probeServers := append([]*net.UDPAddr(nil), natProbeServers...)
	natMu.Unlock()
	natVerdict, portPreserving, natErr := detectNATMappingBehaviorWithDialer(cycleCtx, probeServers, controlDialer)
	if natErr != nil {
		if cycleCtx.Err() == nil {
			n.setSTUNNATObservation(natUnknown, false)
			log.Debug("STUN NAT mapping probe inconclusive: %v", natErr)
		}
	} else {
		n.setSTUNNATObservation(natVerdict, portPreserving)
		log.Debug("STUN NAT mapping result: %s (port-preserving=%v)", natTypeName(natVerdict), portPreserving)
	}

	elapsed := time.Since(startTime)
	log.Debug("STUN bind cycle completed in %v: UDP %d/%d, TCP %d/%d",
		elapsed, udpSuccesses, udpSuccesses+udpFailures, tcpSuccesses, tcpSuccesses+tcpFailures)

	// Zero successes out of every server is a different failure from "a few
	// servers are down" — the node then has no server-reflexive address at all,
	// so hole punching has nothing to punch from. Count consecutive wipeouts so
	// the operator can tell transient from permanent, and reset on recovery.
	attempted := udpSuccesses + udpFailures + tcpSuccesses + tcpFailures
	if udpSuccesses == 0 && tcpSuccesses == 0 && attempted > 0 {
		wipeouts := n.stunFailedCyclesCounter().Add(1)
		log.Warn("STUN wipeout (cycle %d in a row): 0/%d UDP and 0/%d TCP servers answered — no server-reflexive address, NAT type is %s",
			wipeouts, udpSuccesses+udpFailures, tcpSuccesses+tcpFailures, natTypeName(n.stunNATType()))
	} else if udpSuccesses > 0 || tcpSuccesses > 0 {
		n.stunFailedCyclesCounter().Store(0)
	}

	// Merge and store UDP addresses
	mergeAndStoreSTUNHelper("UDP STUN", udpDiscovered, n.stunUDPAddrs(), udpFailures, n.setSTUNUDPAddrs)
	// TCP STUN yields no address to store (see the TCP branch of the query
	// loop), so nil keeps the previous set unchanged — and the previous set is
	// always empty, so this is a no-op that also keeps the failure counter
	// flowing into the same reporting path as UDP.
	mergeAndStoreSTUNHelper("TCP STUN", nil, n.stunTCPAddrs(), tcpFailures, n.setSTUNTCPAddrs)

	return nil
}

// mergeAndStoreSTUNAddrs merges newly discovered addresses with previous ones,
// deduplicates, and stores the result. If all queries failed and there are
// previous addresses, the old set is kept unchanged.
func mergeAndStoreSTUNAddrs(newAddrs, prevAddrs []multiaddr.Multiaddr, failures int) {
	mergeAndStoreSTUNHelper("UDP STUN", newAddrs, prevAddrs, failures, setSTUNReflexiveAddrs)
}

// mergeAndStoreTCPSTUNAddrs merges TCP STUN addresses with previous ones.
func mergeAndStoreTCPSTUNAddrs(newAddrs, prevAddrs []multiaddr.Multiaddr, failures int) {
	mergeAndStoreSTUNHelper("TCP STUN", newAddrs, prevAddrs, failures, setTCPStunReflexiveAddrs)
}

// mergeAndStoreSTUNHelper is the shared merge/dedup/store logic for both UDP
// and TCP STUN address sets.
func mergeAndStoreSTUNHelper(label string, newAddrs, prevAddrs []multiaddr.Multiaddr, failures int, set func([]multiaddr.Multiaddr)) {
	var merged []multiaddr.Multiaddr
	seen := make(map[string]bool)

	if failures > 0 && len(prevAddrs) > 0 {
		for _, a := range prevAddrs {
			if !seen[a.String()] {
				merged = append(merged, a)
				seen[a.String()] = true
			}
		}
		for _, a := range newAddrs {
			if !seen[a.String()] {
				merged = append(merged, a)
				seen[a.String()] = true
			}
		}
		log.Debug("%s partial failure (%d failures): keeping %d prev + %d new = %d total",
			label, failures, len(prevAddrs), len(newAddrs), len(merged))
	} else {
		for _, a := range newAddrs {
			if !seen[a.String()] {
				merged = append(merged, a)
				seen[a.String()] = true
			}
		}
	}

	if len(merged) == 0 {
		if len(prevAddrs) > 0 {
			log.Warn("%s bind cycle produced no results — keeping %d previous address(es)", label, len(prevAddrs))
		} else {
			log.Debug("%s bind cycle produced no results", label)
		}
		return
	}

	addrsChanged := len(prevAddrs) != len(merged)
	if !addrsChanged {
		prevSet := make(map[string]struct{}, len(prevAddrs))
		for _, a := range prevAddrs {
			prevSet[a.String()] = struct{}{}
		}
		for _, a := range merged {
			if _, ok := prevSet[a.String()]; !ok {
				addrsChanged = true
				break
			}
		}
	}
	if addrsChanged {
		log.Info("%s server-reflexive addresses UPDATED: %v", label, merged)
	} else {
		log.Debug("%s server-reflexive addresses unchanged: %v", label, merged)
	}
	set(merged)
}

// normalizeSTUNServer parses a STUN server string and returns resolved addresses
// for all IP versions (IPv4 + IPv6). Returns (addrs, isTCP, error).
func normalizeSTUNServer(ctx context.Context, s string) ([]net.Addr, bool, error) {
	return normalizeSTUNServerWithDialer(ctx, s, controlPlaneDialer())
}

// normalizeSTUNServerWithDialer resolves a server using the owning Node's
// protected control-plane dialer, including DNS resolver traffic.
func normalizeSTUNServerWithDialer(ctx context.Context, s string, dialer *net.Dialer) ([]net.Addr, bool, error) {
	original := s
	s = strings.TrimSpace(s)

	isTCP := false
	if strings.HasPrefix(s, "/tcp/") {
		isTCP = true
		s = strings.TrimPrefix(s, "/tcp/")
	} else if strings.HasPrefix(s, "/udp/") {
		s = strings.TrimPrefix(s, "/udp/")
	} else if strings.HasPrefix(s, "stun:") {
		s = strings.TrimPrefix(s, "stun:")
	} else if strings.HasPrefix(s, "turn:") {
		s = strings.TrimPrefix(s, "turn:")
	} else if strings.HasPrefix(s, "tcp:") {
		isTCP = true
		s = strings.TrimPrefix(s, "tcp:")
	}

	// Parse host:port
	if idx := strings.LastIndex(s, ":"); idx >= 0 {
		host := strings.TrimSuffix(strings.TrimPrefix(s[:idx], "["), "]")
		portStr := s[idx+1:]
		portNum, err := strconv.Atoi(portStr)
		if err != nil {
			portNum = 3478
		}
		if portNum == 0 {
			portNum = 3478
		}
		ips, err := resolveSTUNHostWithDialer(ctx, host, dialer)
		if err != nil {
			return nil, isTCP, fmt.Errorf("cannot resolve STUN host %q: %w", host, err)
		}
		addrs := make([]net.Addr, len(ips))
		for i, ip := range ips {
			log.Debug("STUN server normalized: %q -> %s:%d (tcp=%v)", original, ip.String(), portNum, isTCP)
			if isTCP {
				addrs[i] = &net.TCPAddr{IP: ip, Port: portNum}
			} else {
				addrs[i] = &net.UDPAddr{IP: ip, Port: portNum}
			}
		}
		return addrs, isTCP, nil
	}

	// No port specified, use default
	port := 3478
	ips, err := resolveSTUNHostWithDialer(ctx, s, dialer)
	if err != nil {
		return nil, isTCP, fmt.Errorf("cannot resolve STUN host %q: %w", s, err)
	}
	addrs := make([]net.Addr, len(ips))
	for i, ip := range ips {
		log.Debug("STUN server normalized: %q -> %s:%d (tcp=%v)", original, ip.String(), port, isTCP)
		if isTCP {
			addrs[i] = &net.TCPAddr{IP: ip, Port: port}
		} else {
			addrs[i] = &net.UDPAddr{IP: ip, Port: port}
		}
	}
	return addrs, isTCP, nil
}

// stunQuery sends a STUN Binding Request and returns the server-reflexive address.
// Supports both UDP and TCP (RFC 7675) based on the isTCP parameter.
func stunQuery(ctx context.Context, server string, serverAddr net.Addr, isTCP bool) (net.UDPAddr, error) {
	return stunQueryWithNAT(ctx, server, serverAddr, isTCP, setNATType)
}

func stunQueryWithNAT(ctx context.Context, server string, serverAddr net.Addr, isTCP bool, setNAT func(int32)) (net.UDPAddr, error) {
	return stunQueryWithNATAndDialer(ctx, server, serverAddr, isTCP, setNAT, controlPlaneDialer())
}

func stunQueryWithNATAndDialer(ctx context.Context, server string, serverAddr net.Addr, isTCP bool, setNAT func(int32), dialer *net.Dialer) (net.UDPAddr, error) {
	if isTCP {
		return stunQueryTCPWithDialer(ctx, server, serverAddr, dialer)
	}
	return stunQueryUDPWithNATAndDialer(ctx, server, serverAddr, setNAT, dialer)
}

// stunQueryUDP performs a UDP STUN query using the standalone boot binder's
// NAT state. Node binders call stunQueryUDPWithNAT with their own state setter.
func stunQueryUDP(ctx context.Context, server string, serverAddr net.Addr) (net.UDPAddr, error) {
	return stunQueryUDPWithNAT(ctx, server, serverAddr, setNATType)
}

func stunQueryUDPWithNAT(ctx context.Context, server string, serverAddr net.Addr, setNAT func(int32)) (net.UDPAddr, error) {
	return stunQueryUDPWithNATAndDialer(ctx, server, serverAddr, setNAT, controlPlaneDialer())
}

func stunQueryUDPWithNATAndDialer(ctx context.Context, server string, serverAddr net.Addr, setNAT func(int32), dialer *net.Dialer) (net.UDPAddr, error) {
	startTime := time.Now()

	sa := serverAddr.(*net.UDPAddr)
	log.Debug("UDP STUN query: connecting to %s:%d", sa.IP.String(), sa.Port)

	conn, err := dialer.DialContext(ctx, "udp", sa.String())
	if err != nil {
		return net.UDPAddr{}, fmt.Errorf("dial %s: %w", sa.String(), err)
	}
	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		conn.Close()
		return net.UDPAddr{}, fmt.Errorf("UDP STUN dial returned %T", conn)
	}
	defer udpConn.Close()

	localAddr := udpConn.LocalAddr().(*net.UDPAddr)
	log.Debug("UDP STUN query: connected to %s via local socket %s", sa.String(), localAddr.String())

	addr, err := sendSTUNBindingRequestWithNAT(ctx, udpConn, localAddr, setNAT)
	if err != nil {
		return net.UDPAddr{}, fmt.Errorf("UDP STUN query to %s: %w", sa.String(), err)
	}

	latency := time.Since(startTime)
	log.Debug("UDP STUN query result: %s (via %s, local=%s, latency=%v)",
		addr.String(), sa.String(), localAddr.String(), latency)

	return addr, nil
}

// stunQueryTCP performs a TCP STUN query (RFC 7675).
func stunQueryTCP(ctx context.Context, server string, serverAddr net.Addr) (net.UDPAddr, error) {
	return stunQueryTCPWithDialer(ctx, server, serverAddr, controlPlaneDialer())
}

func stunQueryTCPWithDialer(ctx context.Context, server string, serverAddr net.Addr, dialer *net.Dialer) (net.UDPAddr, error) {
	startTime := time.Now()

	sa := serverAddr.(*net.TCPAddr)
	log.Debug("TCP STUN query: connecting to %s:%d", sa.IP.String(), sa.Port)

	conn, err := dialer.DialContext(ctx, "tcp", sa.String())
	if err != nil {
		return net.UDPAddr{}, fmt.Errorf("dial TCP %s: %w", sa.String(), err)
	}
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return net.UDPAddr{}, fmt.Errorf("TCP STUN dial returned %T", conn)
	}
	defer tcpConn.Close()

	localAddr := tcpConn.LocalAddr().(*net.TCPAddr)
	log.Debug("TCP STUN query: connected to %s via local socket %s", sa.String(), localAddr.String())

	addr, err := sendSTUNBindingRequestTCP(ctx, tcpConn, localAddr)
	if err != nil {
		return net.UDPAddr{}, fmt.Errorf("TCP STUN query to %s: %w", sa.String(), err)
	}

	latency := time.Since(startTime)
	log.Debug("TCP STUN query result: %s (via %s, local=%s, latency=%v)",
		addr.String(), sa.String(), localAddr.String(), latency)

	return addr, nil
}

// stunDeadline returns the effective deadline for a STUN operation, respecting
// the caller's context deadline (if earlier than 5s).
func stunDeadline(ctx context.Context) time.Time {
	fallback := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(fallback) {
		return d
	}
	return fallback
}

// sendSTUNBindingRequest sends a UDP STUN Binding Request and parses the response.
func sendSTUNBindingRequest(ctx context.Context, conn *net.UDPConn, localAddr *net.UDPAddr) (net.UDPAddr, error) {
	return sendSTUNBindingRequestWithNAT(ctx, conn, localAddr, setNATType)
}

func sendSTUNBindingRequestWithNAT(ctx context.Context, conn *net.UDPConn, localAddr *net.UDPAddr, setNAT func(int32)) (net.UDPAddr, error) {
	msg := stun.New()
	msg.Type = stun.BindingRequest
	if err := msg.NewTransactionID(); err != nil {
		return net.UDPAddr{}, fmt.Errorf("generate transaction ID: %w", err)
	}
	log.Debug("STUN query: sending Binding Request (txID=%x)", msg.TransactionID[:4])
	msg.Encode()

	if err := conn.SetWriteDeadline(stunDeadline(ctx)); err != nil {
		return net.UDPAddr{}, err
	}
	if _, err := conn.Write(msg.Raw); err != nil {
		return net.UDPAddr{}, fmt.Errorf("send STUN request: %w", err)
	}

	if err := conn.SetReadDeadline(stunDeadline(ctx)); err != nil {
		return net.UDPAddr{}, err
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return net.UDPAddr{}, fmt.Errorf("read STUN response: %w", err)
	}

	log.Debug("STUN query: received %d bytes response", n)

	resp := &stun.Message{Raw: buf[:n]}
	if err := resp.Decode(); err != nil {
		return net.UDPAddr{}, fmt.Errorf("decode STUN response: %w", err)
	}

	log.Debug("STUN response: type=%s, txID=%x, attrs=[%s]", resp.Type, resp.TransactionID[:4], stunAttrNames(resp))

	if resp.Type != stun.BindingSuccess {
		errMsg := "unknown"
		if ecBytes, err := resp.Get(stun.AttrErrorCode); err == nil {
			errMsg = string(ecBytes)
		}
		return net.UDPAddr{}, fmt.Errorf("unexpected STUN response type %s: %s", resp.Type, errMsg)
	}

	// Validate transaction ID to reject spoofed or stale responses.
	if !bytes.Equal(resp.TransactionID[:], msg.TransactionID[:]) {
		return net.UDPAddr{}, fmt.Errorf("STUN transaction ID mismatch: expected %x, got %x",
			msg.TransactionID[:4], resp.TransactionID[:4])
	}

	var xa stun.XORMappedAddress
	if err := xa.GetFrom(resp); err != nil {
		return net.UDPAddr{}, fmt.Errorf("missing XOR-MAPPED-ADDRESS: %w", err)
	}

	result := net.UDPAddr{IP: xa.IP, Port: xa.Port}

	// A single STUN response is only one mapping sample. A changed mapped
	// port does not prove symmetric NAT: port-randomizing cone NATs can produce
	// the same observation. Return natUnknown for that sample and let the Node
	// binder aggregate all successful UDP observations conservatively.
	//
	// NAT topology can change while roaming between Wi-Fi, cellular and VPN
	// networks, so a later complete bind cycle may replace an earlier verdict
	// in either direction. The callback lets the Node binder collect samples
	// without allowing response completion order to decide the final verdict.
	verdict := classifySingleServerNAT(localAddr, &result)
	switch verdict {
	case natOpen:
		log.Debug("STUN NAT type: open internet (no NAT) — server-reflexive == local address")
	case natCone:
		log.Debug("STUN NAT type: port-preserving mapping (IP changed)")
	default:
		log.Debug("STUN NAT mapping is inconclusive from one server (local port=%d, reflexive port=%d); retaining TURN fallback",
			localAddr.Port, result.Port)
	}
	if setNAT != nil {
		setNAT(verdict)
	}

	return result, nil
}

// sendSTUNBindingRequestTCP sends a TCP STUN Binding Request with RFC 7675 framing.
// TCP STUN uses a 2-byte big-endian length prefix before each message.
func sendSTUNBindingRequestTCP(ctx context.Context, conn *net.TCPConn, localAddr *net.TCPAddr) (net.UDPAddr, error) {
	msg := stun.New()
	msg.Type = stun.BindingRequest
	if err := msg.NewTransactionID(); err != nil {
		return net.UDPAddr{}, fmt.Errorf("generate transaction ID: %w", err)
	}
	log.Debug("TCP STUN query: sending Binding Request (txID=%x)", msg.TransactionID[:4])
	msg.Encode()

	// Write 2-byte length prefix (RFC 7675)
	lenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(lenBuf, uint16(len(msg.Raw)))

	if err := conn.SetWriteDeadline(stunDeadline(ctx)); err != nil {
		return net.UDPAddr{}, err
	}
	if _, err := conn.Write(lenBuf); err != nil {
		return net.UDPAddr{}, fmt.Errorf("write length prefix: %w", err)
	}
	if _, err := conn.Write(msg.Raw); err != nil {
		return net.UDPAddr{}, fmt.Errorf("write STUN request: %w", err)
	}

	if err := conn.SetReadDeadline(stunDeadline(ctx)); err != nil {
		return net.UDPAddr{}, err
	}

	// Read 2-byte length prefix
	var respLen uint16
	if err := readFull(conn, lenBuf); err != nil {
		return net.UDPAddr{}, fmt.Errorf("read length prefix: %w", err)
	}
	respLen = binary.BigEndian.Uint16(lenBuf)

	// Read STUN message body
	respBuf := make([]byte, respLen)
	if err := readFull(conn, respBuf); err != nil {
		return net.UDPAddr{}, fmt.Errorf("read STUN message (%d bytes): %w", respLen, err)
	}

	log.Debug("TCP STUN query: received %d bytes response", respLen)

	resp := &stun.Message{Raw: respBuf}
	if err := resp.Decode(); err != nil {
		return net.UDPAddr{}, fmt.Errorf("decode STUN response: %w", err)
	}

	log.Debug("TCP STUN response: type=%s, txID=%x, attrs=[%s]",
		resp.Type, resp.TransactionID[:4], stunAttrNames(resp))

	if !bytes.Equal(resp.TransactionID[:], msg.TransactionID[:]) {
		return net.UDPAddr{}, fmt.Errorf("STUN transaction ID mismatch: expected %x, got %x",
			msg.TransactionID[:4], resp.TransactionID[:4])
	}

	if resp.Type != stun.BindingSuccess {
		errMsg := "unknown"
		if ecBytes, err := resp.Get(stun.AttrErrorCode); err == nil {
			errMsg = string(ecBytes)
		}
		return net.UDPAddr{}, fmt.Errorf("unexpected STUN response type %s: %s", resp.Type, errMsg)
	}

	var xa stun.XORMappedAddress
	if err := xa.GetFrom(resp); err != nil {
		return net.UDPAddr{}, fmt.Errorf("missing XOR-MAPPED-ADDRESS: %w", err)
	}

	result := net.UDPAddr{IP: xa.IP, Port: xa.Port}

	// NAT type inference (for TCP, this is about the TCP NAT behavior)
	if localAddr.IP.Equal(result.IP) {
		log.Debug("TCP STUN NAT type: open internet (no NAT) — server-reflexive == local address")
	} else {
		log.Debug("TCP STUN NAT type: behind NAT (local=%s, reflexive=%s)", localAddr.String(), result.String())
	}

	return result, nil
}

// readFull reads exactly len(buf) bytes from the connection.
func readFull(conn *net.TCPConn, buf []byte) error {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			if err == io.EOF && total > 0 {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// resolveIP returns the IP address for a host string, using DNS resolution if
// the host is not already an IP literal.
// resolveIPs returns all resolved IP addresses for a host (IPv4 + IPv6).
func resolveIPs(ctx context.Context, host string) ([]net.IP, error) {
	return resolveIPsWithDialer(ctx, host, controlPlaneDialer())
}

func resolveIPsWithDialer(ctx context.Context, host string, dialer *net.Dialer) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) { return dialer.DialContext(ctx, network, address) }}
	addrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("no IP addresses for %q: %v", host, err)
	}
	seen := make(map[string]bool)
	var ips []net.IP
	for _, a := range addrs {
		if !seen[a.IP.String()] {
			seen[a.IP.String()] = true
			ips = append(ips, a.IP)
		}
	}
	return ips, nil
}

// nodeControlPlaneDialer pins STUN control-plane sockets to this Node's
// configured physical-network policy. Its overlay matcher is immutable and
// cannot be overwritten when another Node is constructed.
func nodeControlPlaneDialer(n *Node) *net.Dialer {
	cfg := n.config()
	return &net.Dialer{
		Control: GetSocketControlHookForOverlay("", cfg.TapIP, cfg.TapIPv6),
		Timeout: stunControlTimeout,
	}
}

// controlPlaneSocketControl is the socket-control hook for STUN and TURN
// control-plane sockets. It binds each socket to the physical NIC, so a
// control-plane lookup cannot loop into the TAP tunnel once the relay or boot
// server is configured as the default gateway — at which point the traffic
// would be relayed back to whoever is behind this box and the NAT type would be
// reported from the wrong interface.
var controlPlaneSocketControl = GetSocketControlHook("")

// stunControlTimeout bounds a single STUN/TURN control-plane connect or DNS
// lookup. A blackholed server or a stuck resolver must not be able to eat the
// whole cycle context that the parallel batch shares.
const stunControlTimeout = 5 * time.Second

// controlPlaneDialer returns a dialer for control-plane traffic with a connect
// timeout.
func controlPlaneDialer() *net.Dialer {
	return &net.Dialer{
		Control: controlPlaneSocketControl,
		Timeout: stunControlTimeout,
	}
}

// resolveSTUNHost resolves a single STUN/TURN host under its own timeout, so
// one slow or unresolvable name cannot consume the cycle context of the whole
// batch.
func resolveSTUNHost(ctx context.Context, host string) ([]net.IP, error) {
	return resolveSTUNHostWithDialer(ctx, host, controlPlaneDialer())
}

func resolveSTUNHostWithDialer(ctx context.Context, host string, dialer *net.Dialer) ([]net.IP, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, stunControlTimeout)
	defer cancel()
	return resolveIPsWithDialer(lookupCtx, host, dialer)
}
