package node

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/pion/transport/v3"
)

func TestProtectNetDialTCPHonorsLocalAddress(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil { t.Fatalf("ListenTCP: %v", err) }
	defer listener.Close()

	nt, err := NewProtectNet()
	if err != nil { t.Fatalf("NewProtectNet: %v", err) }

	localIP := net.IPv4(127, 0, 0, 1)
	conn, err := nt.DialTCP("tcp4", &net.TCPAddr{IP: localIP}, listener.Addr().(*net.TCPAddr))
	if err != nil { t.Fatalf("DialTCP: %v", err) }
	defer conn.Close()

	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || !local.IP.Equal(localIP) {
		t.Fatalf("DialTCP local address = %v, want source IP %v", conn.LocalAddr(), localIP)
	}

	accepted, err := listener.AcceptTCP()
	if err != nil { t.Fatalf("AcceptTCP: %v", err) }
	defer accepted.Close()
	if _, err := conn.Write([]byte("tcp-local-bind")); err != nil { t.Fatalf("write: %v", err) }
	buf := make([]byte, len("tcp-local-bind"))
	if _, err := io.ReadFull(accepted, buf); err != nil { t.Fatalf("read: %v", err) }
}

func TestProtectNetDialUDPHonorsLocalAddress(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil { t.Fatalf("ListenUDP: %v", err) }
	defer listener.Close()

	nt, err := NewProtectNet()
	if err != nil { t.Fatalf("NewProtectNet: %v", err) }

	localIP := net.IPv4(127, 0, 0, 1)
	remote := listener.LocalAddr().(*net.UDPAddr)
	conn, err := nt.DialUDP("udp4", &net.UDPAddr{IP: localIP}, remote)
	if err != nil { t.Fatalf("DialUDP: %v", err) }
	defer conn.Close()

	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || !local.IP.Equal(localIP) {
		t.Fatalf("DialUDP local address = %v, want source IP %v", conn.LocalAddr(), localIP)
	}
	if _, err := conn.Write([]byte("udp-local-bind")); err != nil { t.Fatalf("write: %v", err) }

	buf := make([]byte, len("udp-local-bind"))
	if err := listener.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil { t.Fatalf("SetReadDeadline: %v", err) }
	n, _, err := listener.ReadFromUDP(buf)
	if err != nil { t.Fatalf("ReadFromUDP: %v", err) }
	if string(buf[:n]) != "udp-local-bind" { t.Fatalf("received %q, want %q", buf[:n], "udp-local-bind") }
}


type testRawConn struct {
	called bool
	err error
}

func (c *testRawConn) Control(fn func(uintptr)) error {
	c.called = true
	if c.err != nil {
		return c.err
	}
	fn(0)
	return nil
}
func (*testRawConn) Read(fn func(uintptr) bool) error  { return nil }
func (*testRawConn) Write(fn func(uintptr) bool) error { return nil }

func TestProtectNetSocketHooksAreNodeScoped(t *testing.T) {
	previous := overlayCIDRs.Load()
	defer overlayCIDRs.Store(previous)

	nodeA, err := NewProtectNetForOverlay("10.77.0.0/24", "fd42:77::/64")
	if err != nil { t.Fatalf("NewProtectNetForOverlay A: %v", err) }
	nodeB, err := NewProtectNetForOverlay("10.88.0.0/24", "fd42:88::/64")
	if err != nil { t.Fatalf("NewProtectNetForOverlay B: %v", err) }

	// A later Node must not change the already-created ICE dial hooks.
	setOverlayCIDRs("10.88.0.0/24", "fd42:88::/64")

	tests := []struct {
		name string
		net transport.Net
		address string
		wantControl bool
	}{
		{name: "A IPv4 overlay", net: nodeA, address: "10.77.0.9:3478", wantControl: false},
		{name: "A does not inherit B IPv4 overlay", net: nodeA, address: "10.88.0.9:3478", wantControl: true},
		{name: "B IPv4 overlay", net: nodeB, address: "10.88.0.9:3478", wantControl: false},
		{name: "B does not inherit A IPv4 overlay", net: nodeB, address: "10.77.0.9:3478", wantControl: true},
		{name: "A IPv6 overlay", net: nodeA, address: "[fd42:77::9]:3478", wantControl: false},
		{name: "B IPv6 overlay", net: nodeB, address: "[fd42:88::9]:3478", wantControl: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pn := tc.net.(*protectNet)
			sentinel := errors.New("control reached")
			raw := &testRawConn{err: sentinel}
			err := pn.socketControl("udp", tc.address, raw)
			if raw.called != tc.wantControl {
				t.Fatalf("socket Control called = %v, want %v (err=%v)", raw.called, tc.wantControl, err)
			}
			if tc.wantControl && !errors.Is(err, sentinel) {
				t.Fatalf("socket hook error = %v, want sentinel %v", err, sentinel)
			}
			if !tc.wantControl && err != nil {
				t.Fatalf("overlay socket hook error = %v, want nil", err)
			}
		})
	}
}
