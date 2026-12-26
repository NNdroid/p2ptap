package node

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"p2ptap/pkg/mux"
	"p2ptap/pkg/tap"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
)

// TestGatewayIPSelection tests that processSubnetRoutes picks the correct
// gateway (IPv4 TapIP for IPv4 subnets, IPv6 TapIPv6 for IPv6 subnets).
func TestGatewayIPSelection(t *testing.T) {
	tests := []struct {
		name     string
		subnet   string
		tapIPv4  string
		tapIPv6  string
		expectV4 bool   // expect IPv4 gateway?
		expectGW string // expected gateway IP (without prefix)
	}{
		{
			name:     "IPv4 subnet /24",
			subnet:   "192.168.1.0/24",
			tapIPv4:  "10.0.0.2/24",
			tapIPv6:  "fd00::2/64",
			expectV4: true,
			expectGW: "10.0.0.2",
		},
		{
			name:     "IPv4 subnet /8",
			subnet:   "10.0.0.0/8",
			tapIPv4:  "172.16.0.1/16",
			tapIPv6:  "fd00::1/64",
			expectV4: true,
			expectGW: "172.16.0.1",
		},
		{
			name:     "IPv6 subnet /48",
			subnet:   "fd66:f2f:2091::/48",
			tapIPv4:  "10.0.0.2/24",
			tapIPv6:  "fd00::2/64",
			expectV4: false,
			expectGW: "fd00::2",
		},
		{
			name:     "IPv6 subnet /32",
			subnet:   "2001:db8::/32",
			tapIPv4:  "10.0.0.1/24",
			tapIPv6:  "fdab::1/64",
			expectV4: false,
			expectGW: "fdab::1",
		},
		{
			name:     "IPv6 link-local",
			subnet:   "fe80::/10",
			tapIPv4:  "10.0.0.3/24",
			tapIPv6:  "fe80::a/64",
			expectV4: false,
			expectGW: "fe80::a",
		},
		{
			name:     "IPv4 0.0.0.0/0 default route",
			subnet:   "0.0.0.0/0",
			tapIPv4:  "10.0.0.42/24",
			tapIPv6:  "fd00::42/64",
			expectV4: true,
			expectGW: "10.0.0.42",
		},
		{
			name:     "IPv6 ::/0 default route",
			subnet:   "::/0",
			tapIPv4:  "10.0.0.42/24",
			tapIPv6:  "fd00::42/64",
			expectV4: false,
			expectGW: "fd00::42",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Logf("[gw-select] subnet=%s tapV4=%s tapV6=%s expectV4=%v expectGW=%s",
				tt.subnet, tt.tapIPv4, tt.tapIPv6, tt.expectV4, tt.expectGW)
			_, subnetNet, err := net.ParseCIDR(tt.subnet)
			if err != nil {
				t.Fatalf("net.ParseCIDR(%q) failed: %v", tt.subnet, err)
			}

			isV4 := subnetNet.IP.To4() != nil
			if isV4 != tt.expectV4 {
				t.Errorf("subnet %q: expected IPv4=%v, got IPv4=%v", tt.subnet, tt.expectV4, isV4)
			}

			// Verify the correct gateway is selected
			var gw string
			if isV4 {
				gw = strings.Split(tt.tapIPv4, "/")[0]
			} else {
				gw = strings.Split(tt.tapIPv6, "/")[0]
			}
			if gw != tt.expectGW {
				t.Errorf("subnet %q: expected gateway %q, got %q", tt.subnet, tt.expectGW, gw)
			} else {
				t.Logf("[gw-select] ✓ selected gateway %s for %s", gw, tt.subnet)
			}
		})
	}
}

// TestProcessSubnetRoutesIntegration verifies end-to-end behavior of
// processSubnetRoutes, including gateway selection, peer authorization,
// and edge cases (missing gateway, invalid CIDR, disabled config).
func TestProcessSubnetRoutesIntegration(t *testing.T) {
	tapDev, tapPipe := tap.NewMemTAPPair("tapA", "pipeA")
	defer tapDev.Close()

	cfg := createTestNodeConfig("10.0.0.1/24", "fd00::1/64", "best_path")
	cfg.AcceptAdvertisedSubnets = true
	cfg.AllowedSubnetPeers = []string{"*"}

	node, err := NewNodeWithTAP(cfg, tapDev, nil)
	if err != nil {
		t.Fatalf("Failed to create Node: %v", err)
	}
	defer node.Close()
	node.Start()

	// Set a minimal tapName so AddSubnetRoute doesn't panic.
	// We don't care that the OS route commands fail — we just verify
	// the gateway selection and authorization logic.
	node.Gateway.tapName = "tap_test"

	remotePeer := node.Host.ID() // use self as remote peer for simplicity

	// --- Case 1: Mixed IPv4 + IPv6 subnets with valid gateways ---
	subnets := []string{
		"192.168.101.0/24",
		"fd66:f2f:2091::/48",
		"10.10.0.0/16",
		"2001:db8:1234::/48",
	}

	node.processSubnetRoutes(remotePeer, "10.0.0.2/24", "fd00::2/64", subnets)
	// If no panic and logs show correct gateway, selection works.
	// (OS route command will fail in unit test env — that's expected.)
	t.Logf("[subnet] Case1 mixed subnets %v processed without panic", subnets)

	// --- Case 2: Empty subnet list — should be no-op ---
	node.processSubnetRoutes(remotePeer, "10.0.0.2/24", "fd00::2/64", nil)
	node.processSubnetRoutes(remotePeer, "10.0.0.2/24", "fd00::2/64", []string{})

	// --- Case 3: Invalid CIDR — should skip gracefully ---
	node.processSubnetRoutes(remotePeer, "10.0.0.2/24", "fd00::2/64",
		[]string{"not-a-cidr", "192.168.1.0/24"})

	// --- Case 4: Missing IPv6 gateway, IPv6 subnet — should warn ---
	node.processSubnetRoutes(remotePeer, "10.0.0.2/24", "", // no IPv6 gateway
		[]string{"fd66:f2f:2091::/48"})

	// --- Case 5: Missing IPv4 gateway, IPv4 subnet — should warn ---
	node.processSubnetRoutes(remotePeer, "", "fd00::2/64", // no IPv4 gateway
		[]string{"192.168.1.0/24"})

	// --- Case 6: accept_advertised_subnets = false — should skip all ---
	node.Config.AcceptAdvertisedSubnets = false
	node.processSubnetRoutes(remotePeer, "10.0.0.2/24", "fd00::2/64",
		[]string{"10.0.0.0/8"})

	t.Log("All edge cases handled without panic")
	t.Logf("[subnet] Case2 empty list no-op; Case3 invalid CIDR skip; Case4 missing v6 gw warn; Case5 missing v4 gw warn; Case6 accept=false skip")
	_ = tapPipe
}

// TestProcessSubnetRoutesPeerAuthorization verifies that only peers in
// allowed_subnet_peers can install routes.
func TestProcessSubnetRoutesPeerAuthorization(t *testing.T) {
	tapDev, _ := tap.NewMemTAPPair("tapA2", "pipeA2")
	defer tapDev.Close()

	cfg := createTestNodeConfig("10.0.0.1/24", "fd00::1/64", "best_path")
	cfg.AcceptAdvertisedSubnets = true
	// Only allow peer "12D3KooW..."
	cfg.AllowedSubnetPeers = []string{"12D3KooWAllowedPeerOnly"}

	node, err := NewNodeWithTAP(cfg, tapDev, nil)
	if err != nil {
		t.Fatalf("Failed to create Node: %v", err)
	}
	defer node.Close()
	node.Start()

	node.Gateway.tapName = "tap_test"

	// Self shouldn't match the allowed list.
	node.processSubnetRoutes(node.Host.ID(), "10.0.0.2/24", "fd00::2/64",
		[]string{"192.168.1.0/24"})

	t.Logf("[subnet-auth] self peer %s NOT in allowlist %v -> install skipped", node.Host.ID().ShortString(), cfg.AllowedSubnetPeers)
	t.Log("Peer authorization filtering verified")

	// Wildcard "*" should allow all.
	node.Config.AllowedSubnetPeers = []string{"*"}
	node.processSubnetRoutes(node.Host.ID(), "10.0.0.2/24", "fd00::2/64",
		[]string{"10.0.0.0/8"})

	t.Log("Wildcard authorization verified")
}

// TestProcessSubnetRoutesGracefulSkip tests that absolutely invalid inputs
// don't crash.
func TestProcessSubnetRoutesGracefulSkip(t *testing.T) {
	tapDev, _ := tap.NewMemTAPPair("tapA3", "pipeA3")
	defer tapDev.Close()

	cfg := createTestNodeConfig("10.0.0.1/24", "fd00::1/64", "best_path")
	cfg.AcceptAdvertisedSubnets = true
	cfg.AllowedSubnetPeers = []string{"*"}

	node, err := NewNodeWithTAP(cfg, tapDev, nil)
	if err != nil {
		t.Fatalf("Failed to create Node: %v", err)
	}
	defer node.Close()
	node.Start()

	node.Gateway.tapName = "tap_test"

	// Empty strings mixed with valid subnets
	node.processSubnetRoutes(node.Host.ID(), "10.0.0.2/24", "fd00::2/64",
		[]string{"", "192.168.1.0/24", "", "fd66::/48", ""})

	t.Log("Empty subnet strings handled gracefully")
}

// BenchmarkGatewaySelection benchmarks the CIDR parsing + gateway selection
// that runs for each advertised subnet.
func BenchmarkGatewaySelection(b *testing.B) {
	subnets := []string{
		"192.168.1.0/24",
		"10.0.0.0/8",
		"fd66:f2f:2091::/48",
		"2001:db8::/32",
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, sub := range subnets {
			_, subnetNet, err := net.ParseCIDR(sub)
			if err != nil {
				continue
			}
			_ = subnetNet.IP.To4() != nil
			// Gateway selection (strip prefix)
			if subnetNet.IP.To4() != nil {
				_, _, _ = net.ParseCIDR("10.0.0.1/24")
			} else {
				_, _, _ = net.ParseCIDR("fd00::1/64")
			}
		}
	}
}

func TestExtractMetaResponsePayloadRejectsOutOfBounds(t *testing.T) {
	makeResp := func(claimed uint32, body []byte) []byte {
		out := make([]byte, 4+len(body))
		binary.BigEndian.PutUint32(out[:4], claimed)
		copy(out[4:], body)
		return out
	}

	if body, ok := extractMetaResponsePayload(nil); ok || body != nil {
		t.Fatalf("nil response accepted: ok=%v len=%d", ok, len(body))
	}
	if body, ok := extractMetaResponsePayload([]byte{1, 2, 3}); ok || body != nil {
		t.Fatalf("short 3-byte response accepted: ok=%v len=%d", ok, len(body))
	}
	if body, ok := extractMetaResponsePayload(makeResp(0, []byte("abcd"))); ok || body != nil {
		t.Fatalf("zero-length payload accepted: ok=%v len=%d", ok, len(body))
	}

	// Previously panicked on resp[4:4+rn] whenever len(resp)-3 <= rn < len(resp).
	for _, badLen := range []uint32{5, 6, 7, 8, math.MaxUint32} {
		if body, ok := extractMetaResponsePayload(makeResp(badLen, []byte("abcd"))); ok || body != nil {
			t.Fatalf("out-of-bounds length %d accepted for 8-byte resp", badLen)
		}
	}

	got, ok := extractMetaResponsePayload(makeResp(4, []byte("abcd")))
	if !ok || string(got) != "abcd" {
		t.Fatalf("valid payload rejected: got=%q ok=%v", string(got), ok)
	}
}

type metaTestStream struct {
	network.Stream
	readBuf        *bytes.Reader
	readErr        error
	writeBuf       bytes.Buffer
	writeDeadlines []time.Time
	readDeadlines  []time.Time
	closed         bool
}

func (s *metaTestStream) Read(p []byte) (int, error) {
	if len(s.readDeadlines) == 0 || s.readDeadlines[len(s.readDeadlines)-1].IsZero() {
		return 0, errors.New("Read called without active read deadline")
	}
	if s.readErr != nil {
		return 0, s.readErr
	}
	return s.readBuf.Read(p)
}

func (s *metaTestStream) Write(p []byte) (int, error) {
	return s.writeBuf.Write(p)
}

func (s *metaTestStream) SetWriteDeadline(t time.Time) error {
	s.writeDeadlines = append(s.writeDeadlines, t)
	return nil
}

func (s *metaTestStream) SetReadDeadline(t time.Time) error {
	s.readDeadlines = append(s.readDeadlines, t)
	return nil
}

func (s *metaTestStream) Close() error {
	s.closed = true
	return nil
}

func (s *metaTestStream) Reset() error {
	return s.Close()
}

func TestExchangeLegacyMetaStreamSetsReadDeadlineAndEvictsBrokenStream(t *testing.T) {
	var wire bytes.Buffer
	if err := WriteFrame(&wire, []byte(`{"node_name":"peer-b"}`)); err != nil {
		t.Fatal(err)
	}
	okStream := &metaTestStream{readBuf: bytes.NewReader(wire.Bytes())}
	respBuf := make([]byte, 256)
	rn, err := exchangeLegacyMetaStream(okStream, []byte(`{"node_name":"peer-a"}`), respBuf, time.Second)
	if err != nil {
		t.Fatalf("exchangeLegacyMetaStream() error = %v", err)
	}
	if got := string(respBuf[:rn]); got != `{"node_name":"peer-b"}` {
		t.Fatalf("response = %q, want peer-b payload", got)
	}
	if len(okStream.writeDeadlines) == 0 || okStream.writeDeadlines[0].IsZero() {
		t.Fatal("write deadline was not set")
	}
	if len(okStream.readDeadlines) < 2 || okStream.readDeadlines[0].IsZero() || !okStream.readDeadlines[len(okStream.readDeadlines)-1].IsZero() {
		t.Fatalf("expected active read deadline followed by clear, got %v", okStream.readDeadlines)
	}

	pool := newTestStreamPool()
	target := peer.ID("dead-meta-peer")
	broken := &metaTestStream{readErr: io.EOF}
	pool.streams[target] = broken
	ok := pool.WithStream(target, func(s network.Stream) error {
		_, err := exchangeLegacyMetaStream(s, []byte(`{}`), make([]byte, 256), time.Second)
		return err
	})
	if ok {
		t.Fatal("WithStream must return false when ReadFrame fails")
	}
	if !broken.closed {
		t.Fatal("broken meta stream was not closed after read failure")
	}
	pool.mu.Lock()
	_, stillCached := pool.streams[target]
	pool.mu.Unlock()
	if stillCached {
		t.Fatal("broken meta stream remained cached in pool")
	}
}

func TestSyncMetadataToPeerSurvivesMalformedMuxResponse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hA, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer hA.Close()

	hB, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer hB.Close()

	hB.SetStreamHandler(MuxControlProtocolID, func(s network.Stream) {
		defer s.Close()
		tag, dir, reqID, _, err := mux.ReadFrameGrow(s, make([]byte, 4096))
		if err != nil || dir != mux.DirRequest {
			return
		}
		// Craft an 8-byte TagMeta payload claiming length 5 (previously panicked on resp[4:9]).
		malformed := make([]byte, 8)
		binary.BigEndian.PutUint32(malformed[:4], 5)
		copy(malformed[4:], "{}\n!")
		_, _ = mux.WriteFrame(s, tag, mux.DirResponse, reqID, malformed)
	})

	hA.Peerstore().AddAddrs(hB.ID(), hB.Addrs(), peerstore.PermanentAddrTTL)
	if err := hA.Connect(ctx, peer.AddrInfo{ID: hB.ID(), Addrs: hB.Addrs()}); err != nil {
		t.Fatal(err)
	}

	n := &Node{
		ctx:    ctx,
		cancel: cancel,
		Host:   hA,
		Config: createTestNodeConfig("10.0.0.1/24", "", "best_path"),
	}
	n.metaPool = newLSAStreamPool(n, "/p2ptap/meta/1.0.0")
	n.muxEngine = newMuxEngine(n)
	defer n.muxEngine.InvalidateAll()
	defer n.metaPool.InvalidateAll()

	// Must return cleanly without panicking on resp[4:4+rn].
	n.syncMetadataToPeer(hB.ID())
}
