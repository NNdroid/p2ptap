package node

import (
	"context"
	"net"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"p2ptap/pkg/logger"
)

var protectLog = logger.New("Protect")

// defaultEgress holds the physical interface that carries the system's default
// route (0.0.0.0/0). It is detected ONCE at process startup — before any Exit
// Node default route hijacks the TAP device — and then cached for the lifetime
// of the process. Every P2P socket is bound to this interface, so that even
// after an Exit Node installs a /1 default route pointing at the TAP tunnel,
// the P2P control plane still egresses via the real physical NIC and never
// loops back into the tunnel.
//
// Detecting it at startup (rather than lazily on every protect call) is
// important: once the Exit Node route is up, "pick a physical adapter" queries
// can no longer trust the routing table, and recomputing it per-socket is both
// wasteful and racy.
var (
	defaultEgressMu       sync.RWMutex
	defaultEgressDetectMu sync.Mutex
	defaultEgressIndex    uint32
	defaultEgressName     string
	defaultEgressErr      error
	defaultEgressDone     bool
	defaultEgress6Index   uint32
	defaultEgress6Name    string
	defaultEgress6Err     error
)

type defaultEgressSnapshot struct {
	index4 uint32
	name4  string
	err4   error
	index6 uint32
	name6  string
	err6   error
}

// detectAndCacheDefaultEgress serializes detection and refresh. The separate
// detection mutex prevents a slow startup probe from publishing after a newer
// network-change refresh. Marking the cache incomplete before a forced probe
// also makes concurrent readers wait for that refresh instead of observing the
// old interface while the new one is being detected.
func detectAndCacheDefaultEgress(force bool, detect func() defaultEgressSnapshot) (defaultEgressSnapshot, bool) {
	defaultEgressDetectMu.Lock()
	defer defaultEgressDetectMu.Unlock()

	defaultEgressMu.Lock()
	if defaultEgressDone && !force {
		snapshot := currentDefaultEgressSnapshotLocked()
		defaultEgressMu.Unlock()
		return snapshot, false
	}
	if force {
		defaultEgressDone = false
	}
	defaultEgressMu.Unlock()

	snapshot := detect()
	defaultEgressMu.Lock()
	defaultEgressIndex = snapshot.index4
	defaultEgressName = snapshot.name4
	defaultEgressErr = snapshot.err4
	defaultEgress6Index = snapshot.index6
	defaultEgress6Name = snapshot.name6
	defaultEgress6Err = snapshot.err6
	defaultEgressDone = true
	defaultEgressMu.Unlock()
	return snapshot, true
}

// currentDefaultEgressSnapshotLocked copies the cache. The caller must hold
// defaultEgressMu for reading or writing.
func currentDefaultEgressSnapshotLocked() defaultEgressSnapshot {
	return defaultEgressSnapshot{
		index4: defaultEgressIndex, name4: defaultEgressName, err4: defaultEgressErr,
		index6: defaultEgress6Index, name6: defaultEgress6Name, err6: defaultEgress6Err,
	}
}

func probeDefaultEgressSnapshot() defaultEgressSnapshot {
	idx, name, err := detectDefaultEgressLocked()
	idx6, name6, err6 := detectDefaultRouteInterface6()
	if err6 != nil || idx6 == 0 {
		idx6, name6, err6 = getPrimaryPhysicalInterface6()
	}
	return defaultEgressSnapshot{index4: idx, name4: name, err4: err, index6: idx6, name6: name6, err6: err6}
}

// logDefaultEgressSnapshot reports the result of a completed detection.
func logDefaultEgressSnapshot(snapshot defaultEgressSnapshot) {
	if snapshot.err4 != nil {
		if runtime.GOOS == "android" {
			protectLog.Debug("default egress interface detection skipped on Android (sockets protected via VpnService): %v", snapshot.err4)
		} else {
			protectLog.Warn("failed to detect default egress interface: %v (P2P sockets may loop into the TAP tunnel under Exit Node)", snapshot.err4)
		}
	} else {
		protectLog.Info("default IPv4 egress interface detected: %s (ifIndex %d)", snapshot.name4, snapshot.index4)
	}
	if snapshot.err6 != nil {
		protectLog.Warn("failed to detect IPv6 egress interface: %v", snapshot.err6)
	} else {
		protectLog.Info("default IPv6 egress interface detected: %s (ifIndex %d)", snapshot.name6, snapshot.index6)
	}
}

// DetectDefaultEgressInterface probes and caches the physical interface that
// owns the system default route. It must be called once during node startup,
// after the TAP device is created (so the virtual tunnel is excluded) but
// before any Exit Node default route is installed. Subsequent calls are cheap
// no-ops once detection has completed.
func DetectDefaultEgressInterface() {
	snapshot, detected := detectAndCacheDefaultEgress(false, probeDefaultEgressSnapshot)
	if detected {
		logDefaultEgressSnapshot(snapshot)
	}
}

// getDefaultEgressInterfaceForAddress selects the cached physical egress
// interface matching the destination address family. It never substitutes an
// IPv4 interface for an IPv6 destination.
func getDefaultEgressInterfaceForAddress(address string) (index uint32, name string, err error) {
	host, _, splitErr := net.SplitHostPort(address)
	if splitErr != nil { host = address }
	// net.ParseIP does not accept an RFC 4007 zone identifier. Remove it
	// only for address-family classification; preserve the dial address.
	if zone := strings.LastIndexByte(host, '%'); zone >= 0 { host = host[:zone] }
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil { return GetDefaultEgressInterface() }
	defaultEgressMu.RLock()
	if defaultEgressDone {
		idx, n, e := defaultEgress6Index, defaultEgress6Name, defaultEgress6Err
		defaultEgressMu.RUnlock()
		return idx, n, e
	}
	defaultEgressMu.RUnlock()
	DetectDefaultEgressInterface()
	defaultEgressMu.RLock()
	defer defaultEgressMu.RUnlock()
	return defaultEgress6Index, defaultEgress6Name, defaultEgress6Err
}

// GetDefaultEgressInterface returns the cached IPv4 default egress interface.
// If startup detection has not run, it triggers best-effort detection.
func GetDefaultEgressInterface() (index uint32, name string, err error) {
	defaultEgressMu.RLock()
	if defaultEgressDone {
		idx, n, e := defaultEgressIndex, defaultEgressName, defaultEgressErr
		defaultEgressMu.RUnlock()
		return idx, n, e
	}
	defaultEgressMu.RUnlock()
	DetectDefaultEgressInterface()
	defaultEgressMu.RLock()
	defer defaultEgressMu.RUnlock()
	return defaultEgressIndex, defaultEgressName, defaultEgressErr
}

// RefreshDefaultEgressInterface re-detects the cached default egress interface.
// Call it when the physical network environment changes (e.g. Wi-Fi <-> Ethernet)
// so that P2P sockets created afterwards bind to the new NIC. Existing sockets keep
// their original binding until libp2p reconnects them; this is the inherent trade-off
// of IP_UNICAST_IF (socket-level, not route-level like the /32 host route it replaces).
func RefreshDefaultEgressInterface() {
	snapshot, _ := detectAndCacheDefaultEgress(true, probeDefaultEgressSnapshot)
	logDefaultEgressSnapshot(snapshot)
}

// detectDefaultEgressLocked picks the interface that carries the default route.
// It asks the platform for the default-route interface first; if that fails (or
// the platform has no route-table access) it falls back to "first up physical
// adapter with a global IPv4 address" so we always have *some* sane NIC to bind.
func detectDefaultEgressLocked() (uint32, string, error) {
	if idx, name, err := detectDefaultRouteInterface(); err == nil && idx != 0 {
		return idx, name, nil
	}
	return getPrimaryPhysicalInterface()
}

// protectedExcludeIfaces holds the lower-cased names of interfaces that must
// never be selected as the "physical" egress interface for socket protection
// (e.g. the local TAP/Wintun virtual tunnel device). Binding P2P sockets to a
// virtual tunnel interface would route all outbound traffic into the tunnel
// itself and cause "unreachable network" dial errors.
var (
	protectedExcludeMu     sync.RWMutex
	protectedExcludeIfaces = map[string]bool{}
)

// virtualIfacePrefixes are weak hints used to skip virtual/tunnel adapters when
// no interface has been explicitly registered via RegisterProtectedExcludeInterface.
var virtualIfacePrefixes = []string{"p2ptap", "wintun", "tap", "vethernet", "loopback pseudo"}

// RegisterProtectedExcludeInterface excludes a named interface (e.g. the TAP
// device) from being selected as the physical egress interface by the socket
// protection logic. The node must call this right after creating its TAP device.
func RegisterProtectedExcludeInterface(name string) {
	if name != "" {
		protectedExcludeMu.Lock()
		protectedExcludeIfaces[strings.ToLower(name)] = true
		protectedExcludeMu.Unlock()
	}
}

// isVirtualInterface reports whether an interface name looks like a virtual or
// tunnel adapter that should not be used as the physical egress interface.
func isVirtualInterface(name string) bool {
	lower := strings.ToLower(name)
	protectedExcludeMu.RLock()
	excluded := protectedExcludeIfaces[lower]
	protectedExcludeMu.RUnlock()
	if excluded {
		return true
	}
	for _, p := range virtualIfacePrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

// shouldProtect reports whether a socket dialing/ listening on the given
// address must be bound to the physical interface. Loopback and link-local
// addresses are local-segment and must NOT be bound to a physical NIC via
// IP_UNICAST_IF / SO_BINDTODEVICE, otherwise the binding would force even
// 127.0.0.1 traffic out the physical adapter and fail with "address not valid
// in its context" (or "unreachable network").
func shouldProtect(address string) bool {
	return shouldProtectWithOverlay(address, isOverlayIPAddress)
}

// shouldProtectWithOverlay applies the socket-protection policy using the
// overlay matcher owned by the caller. A Node must not consult package-global
// overlay CIDRs: multiple Nodes can have different TAP prefixes in one process.
func shouldProtectWithOverlay(address string, isOverlay func(string) bool) bool {
	host := address
	if h, _, err := net.SplitHostPort(address); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return true // DNS name: not loopback/link-local, protect it
	}
	if ip.IsLoopback() {
		return false
	}
	// TAP/mesh overlay addresses must NOT be pinned to the physical NIC, even
	// on Android. A socket dialing a mesh peer must be captured by the TAP,
	// not forced onto the physical adapter. Without this check before the
	// Android return, overlay IPs on Android would be incorrectly pinned.
	if isOverlay != nil && isOverlay(address) {
		return false
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if runtime.GOOS == "android" {
		// On Android, all physical P2P transport sockets (including dials to
		// 10.x.x.x LAN peers) MUST be protected via VpnService.protect(fd)
		// so they never loop into the TUN interface.
		return true
	}
	return true
}

// GetSocketControlHook returns a Control hook for net.Dialer / net.ListenConfig
// that binds outbound P2P transport sockets to the physical network interface,
// preventing routing loops when TAP interface is configured as default gateway.
func GetSocketControlHook(wanIfName string) func(network, address string, c syscall.RawConn) error {
	return getSocketControlHook(wanIfName, isOverlayIPAddress)
}

// GetSocketControlHookForOverlay creates a socket-protection hook scoped to
// one Node's configured TAP prefixes. The returned closure owns an immutable
// prefix snapshot, so constructing another Node cannot change this Node's
// overlay-vs-physical routing decision.
func GetSocketControlHookForOverlay(wanIfName, tapIPv4, tapIPv6 string) func(network, address string, c syscall.RawConn) error {
	matcher := overlayCIDRMatcher(tapIPv4, tapIPv6)
	return getSocketControlHook(wanIfName, matcher)
}

func getSocketControlHook(wanIfName string, isOverlay func(string) bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if !shouldProtectWithOverlay(address, isOverlay) {
			return nil
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = protectSocketOS(fd, resolveProtectIfName(wanIfName, address), network, address)
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

// isOverlayIPAddress reports whether an IP belongs to the configured TAP
// overlay CIDRs. RFC1918 and CGNAT are not overlay ranges by definition:
// they are routinely used by physical LANs and carrier networks, so only the
// actual configured prefixes may bypass physical socket protection.
func isOverlayIPAddress(address string) bool {
	ptr := overlayCIDRs.Load()
	if ptr == nil {
		return false
	}
	return isOverlayAddressInCIDRs(address, *ptr)
}

func overlayCIDRMatcher(tapIPv4, tapIPv6 string) func(string) bool {
	cidrs := make([]*net.IPNet, 0, 2)
	for _, raw := range []string{tapIPv4, tapIPv6} {
		if raw == "" {
			continue
		}
		if _, cidr, err := net.ParseCIDR(raw); err == nil {
			cidrs = append(cidrs, cidr)
		}
	}
	return func(address string) bool {
		return isOverlayAddressInCIDRs(address, cidrs)
	}
}

func isOverlayAddressInCIDRs(address string, cidrs []*net.IPNet) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, cidr := range cidrs {
		if cidr != nil && cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// isOverlayIPAddress (Node method) checks the address against the node's
// actual configured TAP networks. This is more accurate than the standalone
// version because it catches any user-configured CIDR, not just the well-known
// ranges.
func (n *Node) isOverlayIPAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if n.localV4Net != nil && n.localV4Net.Contains(ip) {
		return true
	}
	if n.localV6Net != nil && n.localV6Net.Contains(ip) {
		return true
	}
	return false
}

// GetPrimaryPhysicalInterfaceIndex / GetPrimaryPhysicalInterfaceName /
// getPrimaryPhysicalInterface are provided per-platform: the generic
// implementation lives in protect_index_generic.go (non-Windows) and the
// Windows-specific one in protect_windows.go. On Windows the BSD-style
// FlagBroadcast flag is not exposed by the OS, so a winipcfg-based lookup is
// required to identify the physical NIC.

// listenerProtectControl is a net.ListenConfig Control hook that pins a listen
// socket (TCP via tcpt.WithListenControl, or QUIC via ProtectedListenUDP) to a
// specific network interface. It is "address-driven": if the listen address is
// a concrete IP it binds to the interface that owns that IP; if it is
// 0.0.0.0/:: (unspecified) it falls back to the cached default egress
// interface. This yields true multi-NIC inbound (one listener per physical NIC,
// each bound to its own NIC) while keeping every listener off the TAP tunnel
// under Exit Node. Failures are logged and ignored so a listener always comes
// up (best-effort protection, matching the WebUI listener hook semantics).
func listenerProtectControl(network, address string, c syscall.RawConn) error {
	ifName := listenerInterfaceForAddress(address)
	if ifName == "" && runtime.GOOS != "android" {
		return nil
	}
	var sockErr error
	err := c.Control(func(fd uintptr) {
		sockErr = protectSocketOS(fd, ifName, network, address)
	})
	if err != nil {
		return err
	}
	if sockErr != nil {
		protectLog.Warn("listener socket protect for %s failed (continuing without bind): %v", address, sockErr)
	}
	return nil
}

// resolveProtectIfName returns the interface name a socket should be pinned to
// via SO_BINDTODEVICE / IP_UNICAST_IF. An explicit NIC override wins; otherwise
// outbound dials use the interface selected by the kernel's route lookup, with
// the cached default physical egress as a fallback.
//
// This exists because the dial/tolerant control hooks receive the peer address
// (e.g. "192.168.100.226:34995" or "0.0.0.0:5857"), and passing that string
// straight into SO_BINDTODEVICE makes the kernel treat the IP as a device name,
// which fails with "no such device" and (for the strict dial hook) aborts the
// entire connection attempt. Always resolve to a real NIC name first.
func resolveProtectIfName(wanIfName, address string) string {
	if wanIfName != "" && wanIfName != "auto" {
		return wanIfName
	}
	return dialInterfaceForAddress(address)
}

// dialInterfaceForAddress asks the kernel which local address it would use
// for a route to the remote endpoint, then maps that address back to its NIC.
// A UDP connect performs route selection without sending a packet. This keeps
// LAN traffic on a secondary interface instead of forcing it through the
// cached default egress interface. If route lookup fails or resolves through a
// virtual/TAP interface (e.g. after an Exit Node installs a /1 route), fall
// back to the startup-cached physical default egress.
func dialInterfaceForAddress(address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		host = address
		port = "9"
	}
	if port == "" {
		port = "9"
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.Dial("udp", net.JoinHostPort(host, port))
	if err == nil {
		local, ok := conn.LocalAddr().(*net.UDPAddr)
		_ = conn.Close()
		if ok && local.IP != nil {
			if name, found := interfaceNameByIP(local.IP); found && !isVirtualInterface(name) {
				return name
			}
		}
	}
	if _, name, err := getDefaultEgressInterfaceForAddress(net.JoinHostPort(host, port)); err == nil {
		return name
	}
	return ""
}

// listenerInterfaceForAddress resolves the interface a listen address should be
// pinned to. A concrete IP is pinned to the interface that owns it; an
// unspecified address (0.0.0.0 / ::) falls back to the cached default egress
// interface. Returns "" when no binding is needed or possible.
//
// Loopback / link-local listen addresses are deliberately NOT pinned to a
// physical NIC. Binding a 127.0.0.1 (or ::1 / 169.254.x) listener with
// SO_BINDTODEVICE / IP_BOUND_IF to the default egress interface would force the
// socket onto that NIC and make it unreachable from loopback — breaking every
// in-process peer (the E2E test mesh dials 127.0.0.1) and any local client.
// This mirrors the dialer-side shouldProtect() exclusion for loopback and must
// stay in sync with it.
func listenerInterfaceForAddress(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip := net.ParseIP(host)
	if ip != nil && !ip.IsUnspecified() {
		// Never pin loopback / link-local listeners to a physical NIC.
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return ""
		}
		if name, ok := interfaceNameByIP(ip); ok {
			return name
		}
		// Concrete IP but not owned by any local interface: fall through.
	}
	if _, name, err := getDefaultEgressInterfaceForAddress(address); err == nil && name != "" {
		return name
	}
	return ""
}

// interfaceNameByIP returns the name of the first up interface that owns the
// given IP. (net has no InterfaceByAddr, so we match against each interface's
// address list ourselves.) Equal() normalizes the 4-byte/16-byte IP forms.
func interfaceNameByIP(target net.IP) (string, bool) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", false
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ipNet.IP.Equal(target) {
				return ifc.Name, true
			}
		}
	}
	return "", false
}

// ProtectedListenUDP creates a UDP PacketConn bound to the physical interface
// via the socket-control hook. It is used as a drop-in replacement for
// net.ListenUDP inside libp2p's QUIC ConnManager (OverrideListenUDP), so that
// every QUIC socket — both listening and dialing — is bound to the physical
// interface and never loops back into the TAP tunnel. The listener hook is
// address-driven so that per-NIC listen addrs each bind to their own NIC.
func ProtectedListenUDP(network string, laddr *net.UDPAddr) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: listenerProtectControl}
	return lc.ListenPacket(context.Background(), network, laddr.String())
}
