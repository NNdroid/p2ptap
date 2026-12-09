package node

import (
	"context"
	"net"
	"syscall"
	"testing"

	"p2ptap/pkg/config"

	"github.com/multiformats/go-multiaddr"
)

func TestNodeSTUNStateIsIsolated(t *testing.T) {
	a := newNodeSTUNState()
	b := newNodeSTUNState()

	addr, err := multiaddr.NewMultiaddr("/ip4/203.0.113.10/udp/40000")
	if err != nil {
		t.Fatal(err)
	}
	a.setNATObservation(natCone, true)
	a.setUDPAddrs([]multiaddr.Multiaddr{addr})
	a.failedCycles.Add(2)

	if got := b.getNATType(); got != natUnknown {
		t.Fatalf("second node NAT type = %d, want natUnknown (%d)", got, natUnknown)
	}
	if b.canAdvertiseReflexiveUDP() {
		t.Fatal("second node inherited first node's port-preserving NAT capability")
	}
	if !a.canAdvertiseReflexiveUDP() {
		t.Fatal("first node lost its own port-preserving NAT capability")
	}
	if got := b.getUDPAddrs(); len(got) != 0 {
		t.Fatalf("second node inherited UDP STUN addresses: %v", got)
	}
	if got := b.failedCycles.Load(); got != 0 {
		t.Fatalf("second node inherited STUN failure count %d, want 0", got)
	}
	if got := a.getNATType(); got != natCone {
		t.Fatalf("first node NAT type = %d, want natCone", got)
	}
}


// TestClassifySingleServerNATDoesNotGuessSymmetric verifies that a changed
// mapped port is treated as inconclusive rather than proof of symmetric NAT.
func TestClassifySingleServerNATDoesNotGuessSymmetric(t *testing.T) {
	local := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 40000}
	mapped := &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 51000}
	if got := classifySingleServerNAT(local, mapped); got != natUnknown {
		t.Fatalf("changed-port single-server verdict = %d, want natUnknown", got)
	}
	state := newNodeSTUNState()
	state.setNATType(natUnknown)
	if state.canAdvertiseReflexiveUDP() {
		t.Fatal("inconclusive NAT mapping must not be advertised as listener-port-preserving")
	}
}



func TestClassifySingleServerNAT(t *testing.T) {
	cases := []struct {
		name   string
		local  *net.UDPAddr
		mapped *net.UDPAddr
		want   int32
	}{
		{
			name:   "public address unchanged",
			local:  &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 40000},
			mapped: &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 40000},
			want:   natOpen,
		},
		{
			name:   "one port-preserving NAT sample is inconclusive",
			local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 40000},
			mapped: &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 40000},
			want:   natUnknown,
		},
		{
			name:   "changed port is inconclusive",
			local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 40000},
			mapped: &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 51000},
			want:   natUnknown,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifySingleServerNAT(tc.local, tc.mapped); got != tc.want {
				t.Fatalf("classifySingleServerNAT() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestClassifyNATMappingsUsesSameSocketObservations(t *testing.T) {
	cases := []struct {
		name          string
		local         *net.UDPAddr
		first         *net.UDPAddr
		second        *net.UDPAddr
		wantNAT       int32
		wantPreserved bool
	}{
		{
			name:          "public endpoint",
			local:         &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 40000},
			first:         &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 40000},
			second:        &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 40000},
			wantNAT:       natOpen,
			wantPreserved: true,
		},
		{
			name:          "endpoint independent and port preserving",
			local:         &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 40000},
			first:         &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 40000},
			second:        &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 40000},
			wantNAT:       natCone,
			wantPreserved: true,
		},
		{
			name:          "endpoint independent but translated port",
			local:         &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 40000},
			first:         &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 51000},
			second:        &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 51000},
			wantNAT:       natCone,
			wantPreserved: false,
		},
		{
			name:          "destination dependent mapping",
			local:         &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 40000},
			first:         &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 51000},
			second:        &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 51001},
			wantNAT:       natSymmetric,
			wantPreserved: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotNAT, gotPreserved := classifyNATMappings(tc.local, tc.first, tc.second)
			if gotNAT != tc.wantNAT || gotPreserved != tc.wantPreserved {
				t.Fatalf("classifyNATMappings() = (%d, %v), want (%d, %v)", gotNAT, gotPreserved, tc.wantNAT, tc.wantPreserved)
			}
		})
	}
}

func TestNodeSTUNStateRequiresPortPreservationForDirectAdvertisement(t *testing.T) {
	state := newNodeSTUNState()
	state.setNATObservation(natCone, false)
	if !state.needsTURN() {
		t.Fatal("cone mapping with translated port must retain TURN fallback")
	}
	if state.canAdvertiseReflexiveUDP() {
		t.Fatal("translated-port mapping must not synthesize listener-port candidates")
	}
	state.setNATObservation(natCone, true)
	if state.needsTURN() {
		t.Fatal("port-preserving cone mapping should not require TURN")
	}
	if !state.canAdvertiseReflexiveUDP() {
		t.Fatal("port-preserving cone mapping should permit listener-port candidates")
	}
}

func TestDetectNATMappingBehaviorRequiresDistinctServerIPs(t *testing.T) {
	servers := []*net.UDPAddr{
		{IP: net.ParseIP("192.0.2.1"), Port: 3478},
		{IP: net.ParseIP("192.0.2.1"), Port: 3479},
	}
	if got, preserved, err := detectNATMappingBehavior(context.Background(), servers); err == nil || got != natUnknown || preserved {
		t.Fatalf("same-IP probe = (%d, %v, %v), want (natUnknown, false, error)", got, preserved, err)
	}
}



type stunPolicyRawConn struct {
	called bool
}
func (c *stunPolicyRawConn) Control(func(uintptr)) error { c.called = true; return nil }
func (*stunPolicyRawConn) Read(func(uintptr) bool) error { return nil }
func (*stunPolicyRawConn) Write(func(uintptr) bool) error { return nil }

func TestNodeControlPlaneDialersKeepOverlayPolicyIsolated(t *testing.T) {
	previous := overlayCIDRs.Load()
	defer overlayCIDRs.Store(previous)

	nodeA := &Node{Config: &config.Config{TapIP: "10.77.0.1/24", TapIPv6: "fd42:77::1/64"}}
	nodeB := &Node{Config: &config.Config{TapIP: "10.88.0.1/24", TapIPv6: "fd42:88::1/64"}}
	dialerA := nodeControlPlaneDialer(nodeA)
	dialerB := nodeControlPlaneDialer(nodeB)

	// Simulate a later Node changing the legacy process-wide snapshot.
	setOverlayCIDRs("10.88.0.0/24", "fd42:88::/64")

	cases := []struct {
		name string
		dialer *net.Dialer
		address string
		wantControl bool
	}{
		{name: "A IPv4 overlay is skipped", dialer: dialerA, address: "10.77.0.9:3478", wantControl: false},
		{name: "A does not inherit B IPv4 overlay", dialer: dialerA, address: "10.88.0.9:3478", wantControl: true},
		{name: "B IPv4 overlay is skipped", dialer: dialerB, address: "10.88.0.9:3478", wantControl: false},
		{name: "B does not inherit A IPv4 overlay", dialer: dialerB, address: "10.77.0.9:3478", wantControl: true},
		{name: "A IPv6 overlay is skipped", dialer: dialerA, address: "[fd42:77::9]:3478", wantControl: false},
		{name: "A does not inherit B IPv6 overlay", dialer: dialerA, address: "[fd42:88::9]:3478", wantControl: true},
		{name: "B IPv6 overlay is skipped", dialer: dialerB, address: "[fd42:88::9]:3478", wantControl: false},
		{name: "B does not inherit A IPv6 overlay", dialer: dialerB, address: "[fd42:77::9]:3478", wantControl: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := &stunPolicyRawConn{}
			if err := tc.dialer.Control("udp", tc.address, raw); err != nil {
				t.Fatalf("socket control returned error: %v", err)
			}
			if raw.called != tc.wantControl {
				t.Fatalf("raw socket Control called = %v, want %v", raw.called, tc.wantControl)
			}
		})
	}
}
