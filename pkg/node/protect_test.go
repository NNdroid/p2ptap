package node

import (
	"net"
	"testing"
)

// TestShouldProtectSkipsOverlayAndLoopback pins the socket-protection gate:
// only addresses inside the configured TAP CIDRs bypass physical socket
// protection. Other RFC1918, CGNAT and ULA addresses may belong to real LANs
// and must remain protected. Loopback and link-local addresses are also never
// pinned to a physical NIC.
func TestShouldProtectSkipsOverlayAndLoopback(t *testing.T) {
	previous := overlayCIDRs.Load()
	setOverlayCIDRs("10.77.0.0/24", "fd42:1234::/64")
	defer overlayCIDRs.Store(previous)

	protected := []string{
		"1.2.3.4:443",
		"192.168.1.100:80",
		"10.78.0.1:80",   // RFC1918, but outside this node's overlay
		"172.16.0.1:80",  // private LAN, not implicitly overlay
		"100.64.1.1:80",  // CGNAT, not implicitly overlay
		"[fd00::254]:80", // ULA outside the configured /64
		"8.8.8.8:53",
		"[2606:4700:4700::1111]:443",
		"example.com:443",
	}
	for _, a := range protected {
		if !shouldProtect(a) {
			t.Errorf("shouldProtect(%q) = false, want true (not in configured overlay)", a)
		}
	}

	skipped := []string{
		"127.0.0.1:8080",
		"[::1]:8080",
		"169.254.1.1:80",
		"10.77.0.254:80",    // inside configured TAP /24
		"[fd42:1234::254]:80", // inside configured TAP /64
	}
	for _, a := range skipped {
		if shouldProtect(a) {
			t.Errorf("shouldProtect(%q) = true, want false (configured overlay/loopback)", a)
		}
	}
}

func TestSetOverlayCIDRsClearsPreviousSnapshot(t *testing.T) {
	previous := overlayCIDRs.Load()
	defer overlayCIDRs.Store(previous)

	setOverlayCIDRs("10.88.0.0/24", "fd42:88::/64")
	if ptr := overlayCIDRs.Load(); ptr == nil || len(*ptr) != 2 {
		t.Fatalf("configured overlay snapshot = %v, want two prefixes", ptr)
	}
	setOverlayCIDRs("", "")
	if ptr := overlayCIDRs.Load(); ptr == nil || len(*ptr) != 0 {
		t.Fatalf("empty configuration must clear prior overlay prefixes, got %v", ptr)
	}
}

func TestDialInterfaceForAddressUsesRouteSelectedNIC(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("net.Interfaces: %v", err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || isVirtualInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			want := iface.Name
			got := dialInterfaceForAddress(net.JoinHostPort(ipNet.IP.String(), "9"))
			if got == want {
				return
			}
		}
	}
	t.Skip("no route-probeable address on a physical interface")
}

// TestListenerInterfaceForAddressSkipsLoopback pins the listener-side analogue of
// TestShouldProtectSkipsOverlayAndLoopback: a loopback / link-local listen
// address must resolve to "" (no NIC pin) so the socket binds normally and
// stays reachable from loopback. Without this, a 127.0.0.1 listener falls back
// to the default egress interface (eth0) via SO_BINDTODEVICE / IP_BOUND_IF and
// every in-process peer (the E2E test mesh dials 127.0.0.1) times out on
// connect — a failure that only reproduces on Linux/macOS where NIC pinning is
// supported (Windows has no SO_BINDTODEVICE, so the bug is invisible there).
func TestListenerInterfaceForAddressSkipsLoopback(t *testing.T) {
	noBind := []string{
		"127.0.0.1:49183",  // IPv4 loopback
		"[::1]:49183",      // IPv6 loopback
		"169.254.1.1:1234", // IPv4 link-local
		"[fe80::1]:1234",   // IPv6 link-local
	}
	for _, a := range noBind {
		if got := listenerInterfaceForAddress(a); got != "" {
			t.Errorf("listenerInterfaceForAddress(%q) = %q, want \"\" (loopback/link-local must not be NIC-pinned)", a, got)
		}
	}
}


// TestSocketProtectionOverlayMatcherIsNodeScoped verifies that two Nodes with
// different TAP prefixes keep independent socket-protection decisions even
// when the legacy package-global overlay snapshot is changed.
func TestSocketProtectionOverlayMatcherIsNodeScoped(t *testing.T) {
	previous := overlayCIDRs.Load()
	defer overlayCIDRs.Store(previous)

	nodeA := overlayCIDRMatcher("10.77.0.0/24", "fd42:77::/64")
	nodeB := overlayCIDRMatcher("10.88.0.0/24", "fd42:88::/64")

	// Simulate constructing Node B after Node A. The compatibility snapshot
	// now describes B, but A's already-created socket hook must stay scoped
	// to A's immutable configuration.
	setOverlayCIDRs("10.88.0.0/24", "fd42:88::/64")

	cases := []struct {
		name string
		match func(string) bool
		addr string
		wantProtect bool
	}{
		{name: "A IPv4 overlay", match: nodeA, addr: "10.77.0.9:4001", wantProtect: false},
		{name: "A does not inherit B IPv4 overlay", match: nodeA, addr: "10.88.0.9:4001", wantProtect: true},
		{name: "B IPv4 overlay", match: nodeB, addr: "10.88.0.9:4001", wantProtect: false},
		{name: "B does not inherit A IPv4 overlay", match: nodeB, addr: "10.77.0.9:4001", wantProtect: true},
		{name: "A IPv6 overlay", match: nodeA, addr: "[fd42:77::9]:4001", wantProtect: false},
		{name: "A does not inherit B IPv6 overlay", match: nodeA, addr: "[fd42:88::9]:4001", wantProtect: true},
		{name: "B IPv6 overlay", match: nodeB, addr: "[fd42:88::9]:4001", wantProtect: false},
		{name: "B does not inherit A IPv6 overlay", match: nodeB, addr: "[fd42:77::9]:4001", wantProtect: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldProtectWithOverlay(tc.addr, tc.match); got != tc.wantProtect {
				t.Fatalf("shouldProtectWithOverlay(%q) = %v, want %v", tc.addr, got, tc.wantProtect)
			}
		})
	}
}
