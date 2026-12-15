package node

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	quictransport "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/multiformats/go-multiaddr"
	"github.com/pion/stun/v3"
	turn "github.com/pion/turn/v4"
)

// TestUsableTURNServersSplitsOnCredentials is the regression test for
// credential-less TURN defaults. The old TurnServers list was entirely
// anonymous, so the QUIC relay binder spent a full allocation cycle — a
// concurrency slot, a 30s timeout and a fresh UDP socket per server, every
// relay-upgrade interval — against servers that can never allocate.
func TestUsableTURNServersSplitsOnCredentials(t *testing.T) {
	servers := []string{
		"turn:public.example.com:3478",                        // anonymous: must be dropped
		"turn:ok1.example.com:3478?username=u1&credential=c1", // query form: kept
		"turn:u2:p2@ok2.example.com:3478",                     // userinfo form: kept
		"",                                                    // unparseable: dropped
		"turn:ok3.example.com:3478?username=u3&credential=c3", // kept
		"turn:ok1.example.com:3478?username=u1&credential=c1", // duplicate: allocate once
	}
	usable, dropped := usableTURNServers(servers)

	wantUsable := []string{
		"turn:ok1.example.com:3478?username=u1&credential=c1",
		"turn:u2:p2@ok2.example.com:3478",
		"turn:ok3.example.com:3478?username=u3&credential=c3",
	}
	if len(usable) != len(wantUsable) {
		t.Fatalf("usable = %v, want %v", usable, wantUsable)
	}
	for i, want := range wantUsable {
		if usable[i] != want {
			t.Fatalf("usable[%d] = %q, want %q (order must be preserved)", i, usable[i], want)
		}
	}
	if len(dropped) != 2 {
		t.Fatalf("dropped = %v, want the anonymous and the unparseable entry", dropped)
	}
}

// TestUsableTURNServersRejectsPartialCredentials makes sure a credential set
// that is only half present counts as missing. TURN authenticates with both,
// so one alone is as useless as neither and must not be sent to the wire.
func TestUsableTURNServersRejectsPartialCredentials(t *testing.T) {
	servers := []string{
		"turn:a.example.com:3478?username=u",
		"turn:b.example.com:3478?credential=c",
		"turn:u@example.com:3478",
	}
	usable, dropped := usableTURNServers(servers)
	if len(usable) != 0 {
		t.Fatalf("usable = %v, want none", usable)
	}
	if len(dropped) != len(servers) {
		t.Fatalf("dropped = %v, want every entry", dropped)
	}
}

// TestUsableTURNServersKeepsCleanLists confirms the filter is a no-op for a
// correctly configured list, so users with real credentials lose nothing.
func TestUsableTURNServersKeepsCleanLists(t *testing.T) {
	servers := []string{
		"turn://ok.example.com:3478?username=u&credential=c",
		"turn://ok2.example.com:3478?username=u&credential=c",
	}
	usable, dropped := usableTURNServers(servers)
	if len(usable) != len(servers) || len(dropped) != 0 {
		t.Fatalf("usable = %v, dropped = %v", usable, dropped)
	}
	for i := range servers {
		if usable[i] != servers[i] {
			t.Fatalf("usable[%d] = %q, want %q", i, usable[i], servers[i])
		}
	}
}

// TestHasTURNCredentials pins the accepted credential forms. Both this and
// IceTURNConfig decide through turnCredentialsUsable, so the QUIC relay binder
// and WebRTC ICE cannot disagree about which servers exist.
func TestHasTURNCredentials(t *testing.T) {
	for input, want := range map[string]bool{
		"":                                     false,
		"turn:public.example.com:3478":         false,
		"turn:a.example.com:3478?username=u":   false,
		"turn:b.example.com:3478?credential=c": false,
		"turn:u@example.com:3478":              false,
		"turn://ok.example.com:3478?username=u&credential=c": true,
		"turn://u:p@ok.example.com:3478":                     true,
		"turn:u:p@ok.example.com:3478":                       true,
		"stun:public.example.com:3478":                       false,
	} {
		if got := hasTURNCredentials(input); got != want {
			t.Errorf("hasTURNCredentials(%q) = %v, want %v", input, got, want)
		}
	}
}


type turnStateTestPacketConn struct {
	closed       atomic.Bool
	lastDeadline atomic.Int64
	onClose      func()
	writes       chan []byte
}

func (c *turnStateTestPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, net.ErrClosed
}
func (c *turnStateTestPacketConn) WriteTo(payload []byte, _ net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.writes != nil {
		c.writes <- append([]byte(nil), payload...)
	}
	return len(payload), nil
}
func (c *turnStateTestPacketConn) Close() error {
	if c.onClose != nil {
		c.onClose()
	}
	c.closed.Store(true)
	return nil
}
func (c *turnStateTestPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 40000}
}
func (c *turnStateTestPacketConn) SetDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		c.lastDeadline.Store(0)
	} else {
		c.lastDeadline.Store(deadline.UnixNano())
	}
	return nil
}
func (c *turnStateTestPacketConn) SetReadDeadline(time.Time) error { return nil }
func (c *turnStateTestPacketConn) SetWriteDeadline(time.Time) error { return nil }

type turnListenerPacket struct {
	payload []byte
	from    net.Addr
}

type turnListenerTestPacketConn struct {
	writes     chan []byte
	reads      chan turnListenerPacket
	readCalls  chan struct{}
	closed     chan struct{}
	closeOnce  sync.Once
	closedFlag atomic.Bool
}

func newTurnListenerTestPacketConn() *turnListenerTestPacketConn {
	return &turnListenerTestPacketConn{
		writes:    make(chan []byte, 4),
		reads:     make(chan turnListenerPacket, 4),
		readCalls: make(chan struct{}, 4),
		closed:    make(chan struct{}),
	}
}

func (c *turnListenerTestPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	select {
	case c.readCalls <- struct{}{}:
	default:
	}
	select {
	case packet := <-c.reads:
		return copy(buf, packet.payload), packet.from, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *turnListenerTestPacketConn) WriteTo(payload []byte, _ net.Addr) (int, error) {
	if c.closedFlag.Load() {
		return 0, net.ErrClosed
	}
	c.writes <- append([]byte(nil), payload...)
	return len(payload), nil
}

func (c *turnListenerTestPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.closedFlag.Store(true)
		close(c.closed)
	})
	return nil
}

func (c *turnListenerTestPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 40000}
}
func (c *turnListenerTestPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *turnListenerTestPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *turnListenerTestPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestTURNTransactionInterruptPreservesClientListener(t *testing.T) {
	state := newNodeTURNState()
	conn := newTurnListenerTestPacketConn()
	client, err := turn.NewClient(&turn.ClientConfig{
		Conn:           conn,
		TURNServerAddr: "192.0.2.10:3478",
	})
	if err != nil {
		t.Fatal(err)
	}
	state.addClient("turn:relay.example:3478", client, conn)

	if err := client.Listen(); err != nil {
		t.Fatalf("start TURN listener: %v", err)
	}
	select {
	case <-conn.readCalls:
	case <-time.After(time.Second):
		t.Fatal("TURN listener did not enter ReadFrom")
	}

	runTransaction := func() (<-chan error, []byte) {
		t.Helper()
		msg, buildErr := stun.Build(stun.TransactionID, stun.BindingRequest)
		if buildErr != nil {
			t.Fatal(buildErr)
		}
		done := make(chan error, 1)
		go func() {
			_, txErr := client.PerformTransaction(msg, &net.UDPAddr{
				IP: net.IPv4(192, 0, 2, 10), Port: 3478,
			}, false)
			done <- txErr
		}()
		select {
		case raw := <-conn.writes:
			return done, raw
		case <-time.After(time.Second):
			t.Fatal("TURN transaction did not write its request")
			return nil, nil
		}
	}

	// Interrupt a pending transaction while the real Client.Listen read loop
	// remains blocked in ReadFrom on the same control PacketConn.
	firstDone, _ := runTransaction()
	state.interruptClientTransactions()
	select {
	case err := <-firstDone:
		if err == nil {
			t.Fatal("interrupted TURN transaction unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("interruptClientTransactions did not unblock pending transaction")
	}
	if conn.closedFlag.Load() {
		t.Fatal("interruptClientTransactions closed the TURN control socket")
	}

	secondDone, request := runTransaction()
	conn.reads <- turnListenerPacket{
		payload: append([]byte{0x01, 0x01}, request[2:]...), // Binding Success Response.
		from: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 3478},
	}
	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatalf("transaction after interruption failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("transaction after interruption did not complete through Client.Listen")
	}

	// A successful second transaction is not enough if the listener exited
	// immediately afterwards; observe the next ReadFrom call before teardown.
	select {
	case <-conn.readCalls:
	case <-time.After(time.Second):
		t.Fatal("TURN listener did not continue after handling the second response")
	}

	state.closeAll()
	select {
	case <-conn.closed:
	case <-time.After(time.Second):
		t.Fatal("TURN control PacketConn was not closed during cleanup")
	}
}
func TestNodeTURNStateIsIsolated(t *testing.T) {
	a, b := newNodeTURNState(), newNodeTURNState()

	// Replacing an allocation for the same server URL must release its old
	// control socket instead of leaking one UDP socket per refresh cycle.
	oldControl, newControl := &turnStateTestPacketConn{}, &turnStateTestPacketConn{}
	a.addClient("turn:relay.example:3478", nil, oldControl)
	a.addClient("turn:relay.example:3478", nil, newControl)
	if !oldControl.closed.Load() {
		t.Fatal("replacing a TURN client did not close its previous control socket")
	}
	addr, err := multiaddr.NewMultiaddr("/ip4/198.51.100.10/udp/50000/quic-v1")
	if err != nil { t.Fatal(err) }
	connA := &turnStateTestPacketConn{}
	connB := &turnStateTestPacketConn{}
	keyA, keyB := "198.51.100.10:50000", "198.51.100.11:50001"

	a.setRelayAddrs([]multiaddr.Multiaddr{addr})
	a.addRelayConn(keyA, "turn:relay-a.example:3478", connA)
	b.addRelayConn(keyB, "turn:relay-b.example:3478", connB)

	if got := b.getRelayAddrs(); len(got) != 0 {
		t.Fatalf("node B inherited node A relay addresses: %v", got)
	}
	if _, ok := b.getRelayConn(keyA); ok {
		t.Fatal("node B can see node A relay PacketConn")
	}
	if got, ok := a.getRelayConn(keyA); !ok || got != connA {
		t.Fatal("node A lost its own relay PacketConn")
	}
	if owner, ok := a.relayOwner(keyA); !ok || owner != "turn:relay-a.example:3478" {
		t.Fatalf("relay owner = %q, %v; want node A's configured TURN server", owner, ok)
	}

	a.closeAll()
	if !newControl.closed.Load() {
		t.Fatal("closing node A did not close its current TURN control socket")
	}
	if !connA.closed.Load() {
		t.Fatal("closing node A did not close its relay PacketConn")
	}
	if connB.closed.Load() {
		t.Fatal("closing node A closed node B relay PacketConn")
	}
	if _, ok := b.getRelayConn(keyB); !ok {
		t.Fatal("node B lost its relay PacketConn after node A shutdown")
	}
	b.closeAll()
}


func TestNodeTURNStateDoesNotRetireClientDuringUse(t *testing.T) {
	state := newNodeTURNState()
	conn := &turnStateTestPacketConn{}
	state.addClient("turn:relay.example:3478", nil, conn)

	entered := make(chan struct{})
	release := make(chan struct{})
	used := make(chan struct{})
	go func() {
		state.withClients(func(clients map[string]*turn.Client) {
			if _, ok := clients["turn:relay.example:3478"]; !ok {
				t.Error("TURN client disappeared before permission refresh")
			}
			close(entered)
			<-release
		})
		close(used)
	}()
	<-entered

	removed := make(chan struct{})
	go func() {
		state.removeClientsNotIn(nil)
		close(removed)
	}()
	select {
	case <-removed:
		t.Fatal("TURN client resource was retired while a caller still held it")
	case <-time.After(25 * time.Millisecond):
	}

	close(release)
	<-used
	<-removed
	if !conn.closed.Load() {
		t.Fatal("retired TURN control socket was not closed after its user released the read lock")
	}
}


func TestNodeTURNStateRefreshFailureThreshold(t *testing.T) {
	state := newNodeTURNState()
	refreshErr := errors.New("temporary TURN control failure")
	for i := 0; i < 2; i++ {
		if state.recordClientRefresh("turn:relay.example:3478", refreshErr) {
			t.Fatalf("refresh failure %d retired the allocation too early", i+1)
		}
	}
	if !state.recordClientRefresh("turn:relay.example:3478", refreshErr) {
		t.Fatal("third consecutive refresh failure did not retire the allocation")
	}
	if state.recordClientRefresh("turn:relay.example:3478", nil) {
		t.Fatal("successful refresh unexpectedly requested retirement")
	}
	if state.recordClientRefresh("turn:relay.example:3478", refreshErr) {
		t.Fatal("successful refresh did not reset the consecutive failure count")
	}
}

func TestNodeTURNStateRetireServerClosesOnlyOwnedResources(t *testing.T) {
	state := newNodeTURNState()
	controlA := &turnStateTestPacketConn{}
	controlB := &turnStateTestPacketConn{}
	relayA := &turnStateTestPacketConn{}
	relayB := &turnStateTestPacketConn{}
	state.clientConns["turn:a.example:3478"] = controlA
	state.clientConns["turn:b.example:3478"] = controlB
	state.addRelayConn("198.51.100.10:50000", "turn:a.example:3478", relayA)
	state.addRelayConn("198.51.100.11:50001", "turn:b.example:3478", relayB)
	maA, _ := multiaddr.NewMultiaddr("/ip4/198.51.100.10/udp/50000/quic-v1")
	maB, _ := multiaddr.NewMultiaddr("/ip4/198.51.100.11/udp/50001/quic-v1")
	state.setRelayAddrs([]multiaddr.Multiaddr{maA, maB})

	state.retireServer("turn:a.example:3478")
	if !controlA.closed.Load() || !relayA.closed.Load() {
		t.Fatal("retiring server A did not close its control and relay sockets")
	}
	if controlB.closed.Load() || relayB.closed.Load() {
		t.Fatal("retiring server A closed server B's resources")
	}
	addrs := state.getRelayAddrs()
	if len(addrs) != 1 || addrs[0].String() != maB.String() {
		t.Fatalf("remaining relay addresses = %v, want only %s", addrs, maB)
	}
}


func TestNodeTURNStateHasAllocationRequiresClientAndRelay(t *testing.T) {
	state := newNodeTURNState()
	server := "turn:relay.example:3478"
	key := "198.51.100.10:50000"
	relay := &turnStateTestPacketConn{}
	control := &turnStateTestPacketConn{}
	state.addRelayConn(key, server, relay)
	if state.hasAllocation(server) {
		t.Fatal("relay PacketConn without a TURN client was considered a live allocation")
	}
	state.mu.Lock()
	state.clients[server] = &turn.Client{}
	state.clientConns[server] = control
	state.mu.Unlock()
	if !state.hasAllocation(server) {
		t.Fatal("TURN client plus relay PacketConn was not recognized as a live allocation")
	}
	state.mu.Lock()
	delete(state.clients, server)
	delete(state.clientConns, server)
	state.mu.Unlock()
	_ = relay.Close()
	_ = control.Close()
}


func TestNodeTURNStateClosesRelayBeforeControlSocket(t *testing.T) {
	state := newNodeTURNState()
	control := &turnStateTestPacketConn{}
	relay := &turnStateTestPacketConn{
		onClose: func() {
			if control.closed.Load() {
				t.Error("TURN control socket closed before relay deallocation")
			}
		},
	}
	state.clientConns["turn:relay.example:3478"] = control
	state.addRelayConn("198.51.100.10:50000", "turn:relay.example:3478", relay)
	state.closeAll()
	if !relay.closed.Load() || !control.closed.Load() {
		t.Fatal("TURN relay and control sockets were not both closed")
	}
}


func TestIsTURNPeerPublicIPFiltersOverlayAndPrivateRanges(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{ip: "8.8.8.8", want: true},
		{ip: "2606:4700:4700::1111", want: true},
		{ip: "192.168.1.10", want: false},
		{ip: "10.0.0.10", want: false},
		{ip: "100.64.1.10", want: false},
		{ip: "100.127.255.254", want: false},
		{ip: "127.0.0.1", want: false},
		{ip: "169.254.1.1", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			if got := isTURNPeerPublicIP(net.ParseIP(tc.ip)); got != tc.want {
				t.Fatalf("isTURNPeerPublicIP(%s) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
}

func TestTurnRelayAddrKeyAcceptsQUICMultiaddrs(t *testing.T) {
	for _, input := range []string{
		"/ip4/198.51.100.10/udp/50000/quic-v1",
		"/ip6/2001:db8::10/udp/50001/quic-v1",
	} {
		ma, err := multiaddr.NewMultiaddr(input)
		if err != nil {
			t.Fatalf("NewMultiaddr(%q): %v", input, err)
		}
		key, ok := turnRelayAddrKey(ma)
		if !ok {
			t.Fatalf("turnRelayAddrKey(%q) rejected a valid UDP relay address", input)
		}
		if key == "" {
			t.Fatalf("turnRelayAddrKey(%q) returned an empty key", input)
		}
	}
	invalid, err := multiaddr.NewMultiaddr("/ip4/198.51.100.10/tcp/50000")
	if err != nil {
		t.Fatal(err)
	}
	if key, ok := turnRelayAddrKey(invalid); ok {
		t.Fatalf("turnRelayAddrKey(%q) = %q, true; want unsupported", invalid, key)
	}
}


func TestResolveTURNServerAddrPreservesIPFamily(t *testing.T) {
	tests := []struct {
		name string
		address string
		wantIP string
		wantNetwork string
	}{
		{name: "IPv4 literal", address: "192.0.2.10:3478", wantIP: "192.0.2.10", wantNetwork: "udp4"},
		{name: "IPv6 literal", address: "[2001:db8::10]:3478", wantIP: "2001:db8::10", wantNetwork: "udp6"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := resolveTURNServerAddr(context.Background(), tc.address, nil)
			if err != nil {
				t.Fatalf("resolveTURNServerAddr() error = %v", err)
			}
			if got := addr.IP.String(); got != tc.wantIP {
				t.Fatalf("resolved IP = %q, want %q", got, tc.wantIP)
			}
			network, _, err := turnControlNetwork(addr.IP)
			if err != nil {
				t.Fatalf("turnControlNetwork() error = %v", err)
			}
			if network != tc.wantNetwork {
				t.Fatalf("network = %q, want %q", network, tc.wantNetwork)
			}
		})
	}
}

func TestResolveTURNServerAddrRejectsInvalidEndpoint(t *testing.T) {
	for _, address := range []string{"turn.example.com", "192.0.2.1:0", "192.0.2.1:70000", "[2001:db8::1]:notaport"} {
		t.Run(address, func(t *testing.T) {
			if _, err := resolveTURNServerAddr(context.Background(), address, nil); err == nil {
				t.Fatalf("resolveTURNServerAddr(%q) unexpectedly succeeded", address)
			}
		})
	}
}

func TestTurnUDPAddrsFromIPAddrsRetainsDualStackCandidates(t *testing.T) {
	ips := []net.IPAddr{
		{IP: net.ParseIP("2001:db8::10")},
		{IP: net.ParseIP("192.0.2.10")},
		{IP: net.ParseIP("::ffff:192.0.2.10")},
		{IP: nil},
	}
	got := turnUDPAddrsFromIPAddrs(ips, 3478)
	if len(got) != 2 {
		t.Fatalf("got %d candidates, want 2: %v", len(got), got)
	}
	if got[0].IP.String() != "2001:db8::10" || got[1].IP.String() != "192.0.2.10" {
		t.Fatalf("candidate order/normalization = %v, want IPv6 then IPv4", got)
	}
	for _, addr := range got {
		if addr.Port != 3478 { t.Fatalf("candidate port = %d, want 3478", addr.Port) }
	}
}

func TestResolveTURNServerAddrsPreservesIPFamilyAndDeduplicatesLiterals(t *testing.T) {
	for _, tc := range []struct {
		name, address, wantIP string
		wantNetwork string
	}{
		{name: "IPv4 literal", address: "192.0.2.10:3478", wantIP: "192.0.2.10", wantNetwork: "udp4"},
		{name: "IPv6 literal", address: "[2001:db8::10]:3478", wantIP: "2001:db8::10", wantNetwork: "udp6"},
		{name: "IPv4 mapped literal", address: "[::ffff:192.0.2.10]:3478", wantIP: "192.0.2.10", wantNetwork: "udp4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addrs, err := resolveTURNServerAddrs(context.Background(), tc.address, nil)
			if err != nil { t.Fatalf("resolveTURNServerAddrs() error = %v", err) }
			if len(addrs) != 1 { t.Fatalf("got %d candidates, want 1", len(addrs)) }
			if got := addrs[0].IP.String(); got != tc.wantIP { t.Fatalf("IP = %q, want %q", got, tc.wantIP) }
			network, _, err := turnControlNetwork(addrs[0].IP)
			if err != nil { t.Fatal(err) }
			if network != tc.wantNetwork { t.Fatalf("network = %q, want %q", network, tc.wantNetwork) }
		})
	}
}

func TestListenTURNControlConnFallsBackAcrossAddressFamilies(t *testing.T) {
	candidates := []*net.UDPAddr{
		{IP: net.ParseIP("2001:db8::10"), Port: 3478},
		{IP: net.ParseIP("192.0.2.10"), Port: 3478},
	}
	wantErr := errors.New("IPv6 unavailable")
	conn := &turnStateTestPacketConn{}
	var attempted []string
	gotConn, gotRemote, err := listenTURNControlConnForCandidates(context.Background(), candidates,
		func(_ context.Context, network, localAddress string) (net.PacketConn, error) {
			attempted = append(attempted, network+" "+localAddress)
			if network == "udp6" { return nil, wantErr }
			return conn, nil
		})
	if err != nil { t.Fatalf("listenTURNControlConnForCandidates() error = %v", err) }
	if gotConn != conn { t.Fatal("returned unexpected PacketConn") }
	if gotRemote != "192.0.2.10:3478" { t.Fatalf("remote = %q, want IPv4 candidate", gotRemote) }
	if len(attempted) != 2 || !strings.HasPrefix(attempted[0], "udp6 ") || !strings.HasPrefix(attempted[1], "udp4 ") {
		t.Fatalf("attempt order = %v, want udp6 then udp4", attempted)
	}
}

func TestListenTURNControlConnReportsAllCandidateFailures(t *testing.T) {
	candidates := []*net.UDPAddr{
		{IP: net.ParseIP("2001:db8::10"), Port: 3478},
		{IP: net.ParseIP("192.0.2.10"), Port: 3478},
	}
	attempts := 0
	_, _, err := listenTURNControlConnForCandidates(context.Background(), candidates,
		func(_ context.Context, network, _ string) (net.PacketConn, error) {
			attempts++
			return nil, errors.New(network + " unavailable")
		})
	if err == nil { t.Fatal("expected all-candidates-failed error") }
	if attempts != 2 { t.Fatalf("attempts = %d, want 2", attempts) }
	if !strings.Contains(err.Error(), "udp6") || !strings.Contains(err.Error(), "udp4") {
		t.Fatalf("error does not describe both failures: %v", err)
	}
}

func TestTryTURNAddressCandidatesRetriesAllocateAcrossFamilies(t *testing.T) {
	candidates := []*net.UDPAddr{
		{IP: net.ParseIP("2001:db8::10"), Port: 3478},
		{IP: net.ParseIP("192.0.2.10"), Port: 3478},
	}
	var attempted []string
	selected, err := tryTURNAddressCandidates(context.Background(), candidates, func(candidate *net.UDPAddr) error {
		attempted = append(attempted, candidate.String())
		if candidate.IP.To4() == nil {
			return errors.New("IPv6 Allocate timed out")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("tryTURNAddressCandidates() error = %v", err)
	}
	if selected == nil || selected.IP.String() != "192.0.2.10" {
		t.Fatalf("selected = %v, want IPv4 candidate", selected)
	}
	if len(attempted) != 2 || attempted[0] != "[2001:db8::10]:3478" || attempted[1] != "192.0.2.10:3478" {
		t.Fatalf("attempt order = %v, want IPv6 then IPv4", attempted)
	}
}

func TestTryTURNAddressCandidatesAggregatesAllocateFailures(t *testing.T) {
	candidates := []*net.UDPAddr{
		{IP: net.ParseIP("2001:db8::10"), Port: 3478},
		{IP: net.ParseIP("192.0.2.10"), Port: 3478},
	}
	attempts := 0
	_, err := tryTURNAddressCandidates(context.Background(), candidates, func(candidate *net.UDPAddr) error {
		attempts++
		return errors.New(candidate.IP.String() + " Allocate failed")
	})
	if err == nil {
		t.Fatal("expected all-candidates-failed error")
	}
	if attempts != len(candidates) {
		t.Fatalf("attempts = %d, want %d", attempts, len(candidates))
	}
	for _, fragment := range []string{"2001:db8::10", "192.0.2.10", "Allocate failed"} {
		if !strings.Contains(err.Error(), fragment) {
			t.Fatalf("error %q does not contain %q", err, fragment)
		}
	}
}

func TestTryTURNAddressCandidatesReturnsCancellationAfterFinalAttempt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attempts := 0
	_, err := tryTURNAddressCandidates(ctx, []*net.UDPAddr{
		{IP: net.ParseIP("192.0.2.10"), Port: 3478},
	}, func(*net.UDPAddr) error {
		attempts++
		cancel()
		return errors.New("allocation interrupted")
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
}

func TestTryTURNAddressCandidatesStopsWhenContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	attempts := 0
	_, err := tryTURNAddressCandidates(ctx, []*net.UDPAddr{{IP: net.ParseIP("192.0.2.10"), Port: 3478}}, func(*net.UDPAddr) error {
		attempts++
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if attempts != 0 {
		t.Fatalf("attempts = %d, want 0 after cancellation", attempts)
	}
}


func TestResolveTURNServerAddrsDropsZoneFromIPv4MappedLiteral(t *testing.T) {
	addrs, err := resolveTURNServerAddrs(context.Background(), "[::ffff:192.0.2.10%eth0]:3478", nil)
	if err != nil {
		t.Fatalf("resolveTURNServerAddrs() error = %v", err)
	}
	if len(addrs) != 1 {
		t.Fatalf("got %d candidates, want 1", len(addrs))
	}
	if got := addrs[0].IP.String(); got != "192.0.2.10" {
		t.Fatalf("IP = %q, want normalized IPv4", got)
	}
	if addrs[0].Zone != "" {
		t.Fatalf("IPv4-mapped candidate retained invalid zone %q", addrs[0].Zone)
	}
}


func TestInterruptPacketConnOnContextClosesSocketAndWaits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	callbackStarted := make(chan struct{})
	conn := &turnStateTestPacketConn{onClose: func() { close(callbackStarted) }}
	stop := interruptPacketConnOnContext(ctx, conn)

	cancel()
	select {
	case <-callbackStarted:
	case <-time.After(time.Second):
		t.Fatal("cancellation callback did not start")
	}
	if stop() {
		t.Fatal("stop() = true after cancellation callback started")
	}
	if !conn.closed.Load() {
		t.Fatal("control socket was not closed by cancellation callback")
	}
}

func TestInterruptPacketConnOnContextCanBeStopped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	conn := &turnStateTestPacketConn{}
	stop := interruptPacketConnOnContext(ctx, conn)

	if !stop() {
		t.Fatal("stop() = false before cancellation")
	}
	cancel()
	if conn.closed.Load() {
		t.Fatal("control socket closed after cancellation callback was stopped")
	}
}


// Boot binder cleanup must keep the TURN control socket alive until the relay
// connection has sent its allocation deallocation request.
func TestBootTURNCleanupClosesRelaysBeforeControlSockets(t *testing.T) {
	const server = "turn:cleanup.example:3478"

	control := &turnStateTestPacketConn{}
	client, err := turn.NewClient(&turn.ClientConfig{Conn: control})
	if err != nil {
		t.Fatalf("create TURN client: %v", err)
	}

	turnClients.Lock()
	oldClients := turnClients.m
	turnClients.m = map[string]*turn.Client{server: client}
	turnClients.Unlock()

	turnClientConns.Lock()
	oldClientConns := turnClientConns.m
	turnClientConns.m = map[string]net.PacketConn{server: control}
	turnClientConns.Unlock()

	turnRelayConns.Lock()
	oldRelayConns := turnRelayConns.m
	oldRelayOwners := turnRelayConns.owners
	turnRelayConns.owners = make(map[string]string)
	relay := &turnStateTestPacketConn{
		onClose: func() {
			if control.closed.Load() {
				t.Error("TURN control socket closed before relay deallocation")
			}
		},
	}
	turnRelayConns.m = map[string]net.PacketConn{"198.51.100.20:50020": relay}
	turnRelayConns.Unlock()

	defer func() {
		turnClients.Lock()
		turnClients.m = oldClients
		turnClients.Unlock()
		turnClientConns.Lock()
		turnClientConns.m = oldClientConns
		turnClientConns.Unlock()
		turnRelayConns.Lock()
		turnRelayConns.m = oldRelayConns
		turnRelayConns.owners = oldRelayOwners
		turnRelayConns.Unlock()
	}()

	closeBootTURNResources(nil)

	if !relay.closed.Load() {
		t.Fatal("boot cleanup did not close the TURN relay connection")
	}
	if !control.closed.Load() {
		t.Fatal("boot cleanup did not close the TURN control socket")
	}
}

func TestBootTURNRelayKeepConnKeysMatchRegisteredRelayKeys(t *testing.T) {
	addrs := []multiaddr.Multiaddr{}
	for _, raw := range []string{
		"/ip4/198.51.100.10/udp/50000/quic-v1",
		"/ip6/2001:db8::10/udp/50001/quic-v1",
	} {
		ma, err := multiaddr.NewMultiaddr(raw)
		if err != nil {
			t.Fatal(err)
		}
		addrs = append(addrs, ma)
	}

	got := bootTURNRelayKeepConnKeys(addrs)
	want := []string{"198.51.100.10:50000", "[2001:db8::10]:50001"}
	if len(got) != len(want) {
		t.Fatalf("keep keys = %v, want %v", got, want)
	}
	for _, key := range want {
		if !got[key] {
			t.Errorf("keep keys %v missing registered relay key %q", got, key)
		}
	}
}

func TestRetireBootTURNServerClosesRelayBeforeControlSocket(t *testing.T) {
	const server = "turn:retire.example:3478"
	const relayKey = "198.51.100.40:50040"
	control := &turnStateTestPacketConn{}
	client, err := turn.NewClient(&turn.ClientConfig{Conn: control})
	if err != nil {
		t.Fatalf("create TURN client: %v", err)
	}
	relay := &turnStateTestPacketConn{
		onClose: func() {
			if control.closed.Load() {
				t.Error("control socket closed before relay deallocation")
			}
		},
	}
	ma, err := multiaddr.NewMultiaddr("/ip4/198.51.100.40/udp/50040/quic-v1")
	if err != nil {
		t.Fatal(err)
	}

	turnClients.Lock()
	oldClients := turnClients.m
	turnClients.m = map[string]*turn.Client{server: client}
	turnClients.Unlock()
	turnClientConns.Lock()
	oldClientConns := turnClientConns.m
	turnClientConns.m = map[string]net.PacketConn{server: control}
	turnClientConns.Unlock()
	turnRelayConns.Lock()
	oldRelays, oldOwners := turnRelayConns.m, turnRelayConns.owners
	turnRelayConns.m = map[string]net.PacketConn{relayKey: relay}
	turnRelayConns.owners = map[string]string{relayKey: server}
	turnRelayConns.Unlock()
	oldAddrs := getTURNRelayAddrs()
	setTURNRelayAddrs([]multiaddr.Multiaddr{ma})

	defer func() {
		turnClients.Lock()
		turnClients.m = oldClients
		turnClients.Unlock()
		turnClientConns.Lock()
		turnClientConns.m = oldClientConns
		turnClientConns.Unlock()
		turnRelayConns.Lock()
		turnRelayConns.m, turnRelayConns.owners = oldRelays, oldOwners
		turnRelayConns.Unlock()
		setTURNRelayAddrs(oldAddrs)
	}()

	retireBootTURNServer(nil, server)
	if !relay.closed.Load() {
		t.Fatal("relay connection was not closed")
	}
	if !control.closed.Load() {
		t.Fatal("control socket was not closed")
	}
	if addrs := getTURNRelayAddrs(); len(addrs) != 1 || addrs[0].String() != ma.String() {
		t.Fatalf("relay addresses after retirement = %v, want stale address retained for listener reconciliation", addrs)
	}
	if _, ok := getTURNRelayConn(relayKey); ok {
		t.Fatal("retired relay remained registered")
	}
}

func TestBootTURNPermissionRefreshFailureThreshold(t *testing.T) {
	const server = "turn:permission.example:3478"
	clearBootTURNPermissionFailures(server)
	defer clearBootTURNPermissionFailures(server)

	refreshErr := errors.New("CreatePermission failed")
	for attempt := 1; attempt < bootTURNPermissionFailureThreshold; attempt++ {
		if recordBootTURNPermissionRefresh(server, refreshErr) {
			t.Fatalf("attempt %d unexpectedly reached the retirement threshold", attempt)
		}
	}
	if !recordBootTURNPermissionRefresh(server, refreshErr) {
		t.Fatal("third consecutive failure did not reach the retirement threshold")
	}
	if recordBootTURNPermissionRefresh(server, nil) {
		t.Fatal("successful refresh unexpectedly requested retirement")
	}
	for attempt := 1; attempt < bootTURNPermissionFailureThreshold; attempt++ {
		if recordBootTURNPermissionRefresh(server, refreshErr) {
			t.Fatalf("failure streak was not reset by success (attempt %d)", attempt)
		}
	}
	if !recordBootTURNPermissionRefresh(server, refreshErr) {
		t.Fatal("third failure after reset did not reach the retirement threshold")
	}
}

func TestRetireBootTURNServerUnregistersListenerBeforeClosingRelayConn(t *testing.T) {
	const server = "turn:listener-order.example:3478"
	const relayKey = "127.0.0.1:50041"

	port := freeUDPPort(t)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	listenAddr, err := multiaddr.NewMultiaddr(fmt.Sprintf("/ip4/127.0.0.1/udp/%d/quic-v1", port))
	if err != nil {
		t.Fatal(err)
	}
	relay := &turnListenerOrderPacketConn{addr: addr, closed: make(chan struct{})}
	var h host.Host
	closeSawListenerRemoved := make(chan bool, 1)
	relay.onClose = func() {
		for _, current := range h.Network().ListenAddresses() {
			if current.Equal(listenAddr) {
				closeSawListenerRemoved <- false
				return
			}
		}
		closeSawListenerRemoved <- true
	}
	h, err = libp2p.New(
		QUICReuseOption(func(string, *net.UDPAddr) (net.PacketConn, error) {
			return relay, nil
		}),
		libp2p.Transport(quictransport.NewTransport),
		libp2p.ListenAddrs(listenAddr),
	)
	if err != nil {
		t.Fatalf("create QUIC host: %v", err)
	}
	defer h.Close()

	control := &turnStateTestPacketConn{}
	client, err := turn.NewClient(&turn.ClientConfig{Conn: control})
	if err != nil {
		t.Fatalf("create TURN client: %v", err)
	}

	turnClients.Lock()
	oldClients := turnClients.m
	turnClients.m = map[string]*turn.Client{server: client}
	turnClients.Unlock()
	turnClientConns.Lock()
	oldClientConns := turnClientConns.m
	turnClientConns.m = map[string]net.PacketConn{server: control}
	turnClientConns.Unlock()
	turnRelayConns.Lock()
	oldRelays, oldOwners := turnRelayConns.m, turnRelayConns.owners
	turnRelayConns.m = map[string]net.PacketConn{relayKey: relay}
	turnRelayConns.owners = map[string]string{relayKey: server}
	turnRelayConns.Unlock()
	oldAddrs := getTURNRelayAddrs()
	setTURNRelayAddrs([]multiaddr.Multiaddr{listenAddr})

	defer func() {
		turnClients.Lock()
		turnClients.m = oldClients
		turnClients.Unlock()
		turnClientConns.Lock()
		turnClientConns.m = oldClientConns
		turnClientConns.Unlock()
		turnRelayConns.Lock()
		turnRelayConns.m, turnRelayConns.owners = oldRelays, oldOwners
		turnRelayConns.Unlock()
		setTURNRelayAddrs(oldAddrs)
	}()

	retireBootTURNServer(h, server)
	select {
	case removed := <-closeSawListenerRemoved:
		if !removed {
			t.Fatal("TURN relay PacketConn closed while its QUIC listener was still registered")
		}
	case <-time.After(time.Second):
		t.Fatal("TURN relay PacketConn was not closed")
	}
	if !control.closed.Load() {
		t.Fatal("TURN control socket was not closed after relay deallocation")
	}
}

func TestBootTURNMergeRetainedAddrsKeepsOnlyLiveConfiguredFailedOwners(t *testing.T) {
	parse := func(raw string) multiaddr.Multiaddr {
		t.Helper()
		ma, err := multiaddr.NewMultiaddr(raw)
		if err != nil {
			t.Fatal(err)
		}
		return ma
	}
	healthyFailed := parse("/ip4/198.51.100.20/udp/50020/quic-v1")
	removedServer := parse("/ip4/198.51.100.21/udp/50021/quic-v1")
	failedWithoutClient := parse("/ip4/198.51.100.22/udp/50022/quic-v1")
	newRelay := parse("/ip4/198.51.100.30/udp/50030/quic-v1")
	previous := []multiaddr.Multiaddr{healthyFailed, removedServer, failedWithoutClient}
	owners := map[string]string{
		"198.51.100.20:50020": "turn:healthy-failed.example:3478",
		"198.51.100.21:50021": "turn:removed.example:3478",
		"198.51.100.22:50022": "turn:incomplete.example:3478",
	}
	configured := map[string]bool{
		"turn:healthy-failed.example:3478": true,
		"turn:incomplete.example:3478": true,
		"turn:new.example:3478": true,
	}
	succeeded := map[string]bool{"turn:new.example:3478": true}
	live := map[string]bool{"turn:healthy-failed.example:3478": true}

	kept, stale := bootTURNMergeRetainedAddrs([]multiaddr.Multiaddr{newRelay}, previous, owners, configured, succeeded, live)
	if len(kept) != 2 || kept[0].String() != newRelay.String() || kept[1].String() != healthyFailed.String() {
		t.Fatalf("kept = %v, want new relay plus healthy failed owner's previous relay", kept)
	}
	if len(stale) != 2 {
		t.Fatalf("stale = %v, want removed-owner and incomplete-allocation relays", stale)
	}
	staleSet := map[string]bool{}
	for _, ma := range stale {
		staleSet[ma.String()] = true
	}
	if !staleSet[removedServer.String()] || !staleSet[failedWithoutClient.String()] {
		t.Fatalf("stale = %v, missing obsolete relays", stale)
	}
}


type turnListenerOrderPacketConn struct {
	addr      *net.UDPAddr
	closed    chan struct{}
	closeOnce sync.Once
	onClose   func()
}

func (c *turnListenerOrderPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}
func (c *turnListenerOrderPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
		return len(p), nil
	}
}
func (c *turnListenerOrderPacketConn) Close() error {
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
		close(c.closed)
	})
	return nil
}
func (c *turnListenerOrderPacketConn) LocalAddr() net.Addr { return c.addr }
func (c *turnListenerOrderPacketConn) SetDeadline(time.Time) error { return nil }
func (c *turnListenerOrderPacketConn) SetReadDeadline(time.Time) error { return nil }
func (c *turnListenerOrderPacketConn) SetWriteDeadline(time.Time) error { return nil }

// TestCloseTURNResourcesUnregistersListenerBeforeClosingRelayConn verifies
// that shutdown removes the QUIC listener before its shared TURN PacketConn is
// closed. Otherwise the swarm Accept loop observes an unexpected socket close
// and reports an unintentional listener failure.
func TestCloseTURNResourcesUnregistersListenerBeforeClosingRelayConn(t *testing.T) {
	port := freeUDPPort(t)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	listenAddr, err := multiaddr.NewMultiaddr(fmt.Sprintf("/ip4/127.0.0.1/udp/%d/quic-v1", port))
	if err != nil {
		t.Fatal(err)
	}
	conn := &turnListenerOrderPacketConn{addr: addr, closed: make(chan struct{})}
	var h host.Host
	closeSawListenerRemoved := make(chan bool, 1)
	conn.onClose = func() {
		for _, current := range h.Network().ListenAddresses() {
			if current.Equal(listenAddr) {
				closeSawListenerRemoved <- false
				return
			}
		}
		closeSawListenerRemoved <- true
	}
	h, err = libp2p.New(
		QUICReuseOption(func(string, *net.UDPAddr) (net.PacketConn, error) {
			return conn, nil
		}),
		libp2p.Transport(quictransport.NewTransport),
		libp2p.ListenAddrs(listenAddr),
	)
	if err != nil {
		t.Fatalf("create QUIC host: %v", err)
	}
	defer h.Close()

	state := newNodeTURNState()
	state.addRelayConn(addr.String(), "turn:relay.example:3478", conn)
	state.setRelayAddrs([]multiaddr.Multiaddr{listenAddr})
	n := &Node{Host: h, turnState: state}
	n.closeTURNResources()

	select {
	case removed := <-closeSawListenerRemoved:
		if !removed {
			t.Fatal("TURN relay PacketConn closed while its QUIC listener was still registered")
		}
	case <-time.After(time.Second):
		t.Fatal("TURN relay PacketConn was not closed")
	}
	for _, current := range h.Network().ListenAddresses() {
		if current.Equal(listenAddr) {
			t.Fatalf("relay listener %s remained registered after closeTURNResources", listenAddr)
		}
	}
}
