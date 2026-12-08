package node

import (
	"io"
	"net"
	"testing"
	"time"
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
