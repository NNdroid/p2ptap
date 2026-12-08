package node

import (
	"net"
	"testing"

	"github.com/multiformats/go-multiaddr"
)

func TestNodeSTUNStateIsIsolated(t *testing.T) {
	a := newNodeSTUNState()
	b := newNodeSTUNState()

	addr, err := multiaddr.NewMultiaddr("/ip4/203.0.113.10/udp/40000")
	if err != nil {
		t.Fatal(err)
	}
	a.setNATType(natCone)
	a.setUDPAddrs([]multiaddr.Multiaddr{addr})
	a.failedCycles.Add(2)

	if got := b.getNATType(); got != natUnknown {
		t.Fatalf("second node NAT type = %d, want natUnknown (%d)", got, natUnknown)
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


func TestAggregateNATTypeIsConservative(t *testing.T) {
	for _, tc := range []struct {
		name    string
		samples []natSample
		want    int32
		present bool
	}{
		{name: "no observations", samples: nil, want: natUnknown, present: false},
		{name: "single open observation", samples: []natSample{{serverIP: "192.0.2.1", verdict: natOpen}}, want: natOpen, present: true},
		{name: "single port-preserving observation", samples: []natSample{{serverIP: "192.0.2.1", verdict: natCone}}, want: natUnknown, present: true},
		{name: "two independent port-preserving observations", samples: []natSample{{serverIP: "192.0.2.1", verdict: natCone}, {serverIP: "198.51.100.1", verdict: natCone}}, want: natCone, present: true},
		{name: "same server IP twice", samples: []natSample{{serverIP: "192.0.2.1", verdict: natCone}, {serverIP: "192.0.2.1", verdict: natCone}}, want: natUnknown, present: true},
		{name: "mixed mapping", samples: []natSample{{serverIP: "192.0.2.1", verdict: natCone}, {serverIP: "198.51.100.1", verdict: natUnknown}}, want: natUnknown, present: true},
		{name: "conflicting classifications", samples: []natSample{{serverIP: "192.0.2.1", verdict: natOpen}, {serverIP: "198.51.100.1", verdict: natCone}}, want: natUnknown, present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, present := aggregateNATType(tc.samples)
			if got != tc.want || present != tc.present {
				t.Fatalf("aggregateNATType(%v) = (%d, %v), want (%d, %v)", tc.samples, got, present, tc.want, tc.present)
			}
		})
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
			name:   "port preserving mapping",
			local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 40000},
			mapped: &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 40000},
			want:   natCone,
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
