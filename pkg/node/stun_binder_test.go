package node

import (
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
