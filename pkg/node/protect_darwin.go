//go:build darwin

package node

import (
	"fmt"
	"net"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

// detectDefaultRouteInterface returns the interface owning the IPv4 default
// route by querying the routing table ("route get default"). The interface name
// appears on the "interface: " line of the output.
func detectDefaultRouteInterface() (uint32, string, error) {
	out, err := exec.Command("route", "get", "default").CombinedOutput()
	if err != nil {
		return 0, "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface: ") {
			ifaceName := strings.TrimSpace(strings.TrimPrefix(line, "interface: "))
			iface, err := net.InterfaceByName(ifaceName)
			if err != nil {
				return 0, "", err
			}
			return uint32(iface.Index), ifaceName, nil
		}
	}
	return 0, "", net.InvalidAddrError("no IPv4 default route interface found")
}

func protectSocketOS(fd uintptr, wanIfName, network, address string) error {
	var ifIndex uint32
	if wanIfName != "" && wanIfName != "auto" {
		if iface, err := net.InterfaceByName(wanIfName); err == nil {
			ifIndex = uint32(iface.Index)
		}
	}
	if ifIndex == 0 {
		ifIndex, _, _ = GetDefaultEgressInterfaceForAddress(address)
	}
	if ifIndex == 0 {
		return nil
	}

	// Bind the socket to the route-selected adapter for BOTH address families.
	// On macOS, IP_BOUND_IF (0x19) applies only to IPv4 sockets and
	// IPV6_BOUND_IF (0x7d) only to IPv6 sockets; setting the wrong one returns
	// EINVAL, which we ignore. Route-selected binding preserves secondary-LAN
	// paths while the default-egress fallback avoids Exit Node routing loops.
	_ = bindBoundIf(fd, ifIndex, false)
	_ = bindBoundIf(fd, ifIndex, true)
	return nil
}

// bindBoundIf binds the socket's outbound interface to the physical adapter via
// IP_BOUND_IF (IPv4) or IPV6_BOUND_IF (IPv6). Applying the v4 option to a v6
// socket (or vice-versa) returns EINVAL, which is expected and ignored.
func bindBoundIf(fd uintptr, ifIndex uint32, ipv6 bool) error {
	var proto, opt int
	if ipv6 {
		proto = unix.IPPROTO_IPV6
		opt = unix.IPV6_BOUND_IF
	} else {
		proto = unix.IPPROTO_IP
		opt = unix.IP_BOUND_IF
	}
	if err := unix.SetsockoptInt(int(fd), proto, opt, int(ifIndex)); err != nil {
		if errno, ok := err.(unix.Errno); ok && errno == unix.EINVAL {
			return nil
		}
		return fmt.Errorf("setsockopt %s failed on ifIndex %d: %w",
			map[bool]string{true: "IPV6_BOUND_IF", false: "IP_BOUND_IF"}[ipv6], ifIndex, err)
	}
	return nil
}

// detectDefaultRouteInterface6 asks the kernel for the IPv6 default route.
// Keeping this separate from the IPv4 query matters on multi-homed hosts.
func detectDefaultRouteInterface6() (uint32, string, error) {
	out, err := exec.Command("route", "-n", "get", "-inet6", "default").CombinedOutput()
	if err != nil { return 0, "", fmt.Errorf("route get IPv6 default: %w: %s", err, strings.TrimSpace(string(out))) }
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface: ") {
			name := strings.TrimSpace(strings.TrimPrefix(line, "interface: "))
			if isVirtualInterface(name) { return 0, "", net.InvalidAddrError("IPv6 default route uses a virtual interface") }
			iface, lookupErr := net.InterfaceByName(name)
			if lookupErr != nil { return 0, "", lookupErr }
			return uint32(iface.Index), name, nil
		}
	}
	return 0, "", net.InvalidAddrError("no IPv6 default route interface found")
}
