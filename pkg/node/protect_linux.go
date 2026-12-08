//go:build linux && !android

package node

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// detectDefaultRouteInterface returns the interface that owns the IPv4 default
// route (destination 00000000, mask 00000000) by parsing /proc/net/route. This
// is the true egress NIC, which is exactly what we want to bind P2P sockets to
// once an Exit Node hijacks the default gateway.
func detectDefaultRouteInterface() (uint32, string, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return 0, "", err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	// Skip header line.
	if sc.Scan() {
	}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		ifaceName := fields[0]
		dst := fields[1]
		mask := fields[2]
		if dst == "00000000" && mask == "00000000" {
			iface, err := net.InterfaceByName(ifaceName)
			if err != nil {
				continue
			}
			return uint32(iface.Index), ifaceName, nil
		}
	}
	return 0, "", net.InvalidAddrError("no IPv4 default route found")
}

func protectSocketOS(fd uintptr, wanIfName, network, address string) error {
	if wanIfName == "" || wanIfName == "auto" {
		// No interface name configured: use the cached default egress interface
		// detected at process startup (before any Exit Node default route
		// hijacked the TAP device), so P2P sockets still bind away from the
		// tunnel even after the TAP becomes the default gateway.
		_, name, err := getDefaultEgressInterfaceForAddress(address)
		if err != nil || name == "" {
			return nil
		}
		wanIfName = name
	}
	err := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, wanIfName)
	if err != nil {
		return fmt.Errorf("SO_BINDTODEVICE %s failed: %w", wanIfName, err)
	}
	return nil
}

// detectDefaultRouteInterface6 resolves the IPv6 default route independently
// from IPv4. Linux exposes it in /proc/net/ipv6_route; fields are hexadecimal.
func detectDefaultRouteInterface6() (uint32, string, error) {
	file, err := os.Open("/proc/net/ipv6_route")
	if err != nil {
		return 0, "", err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	var bestMetric uint64
	var bestName string
	found := false
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 || fields[0] != strings.Repeat("0", 32) || fields[1] != "00" {
			continue
		}

		// /proc/net/ipv6_route flags use the Linux RTF_UP bit. Ignore stale
		// or otherwise inactive ::/0 entries before comparing route metrics.
		flags, parseErr := strconv.ParseUint(fields[8], 16, 32)
		if parseErr != nil || flags&1 == 0 {
			continue
		}
		metric, parseErr := strconv.ParseUint(fields[5], 16, 64)
		if parseErr != nil {
			continue
		}
		name := fields[9]
		if isVirtualInterface(name) {
			continue
		}
		iface, lookupErr := net.InterfaceByName(name)
		if lookupErr != nil || iface.Flags&net.FlagUp == 0 {
			continue
		}
		if !found || metric < bestMetric {
			found, bestMetric, bestName = true, metric, name
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, "", err
	}
	if !found {
		return 0, "", net.InvalidAddrError("no active physical IPv6 default route found")
	}
	iface, err := net.InterfaceByName(bestName)
	if err != nil {
		return 0, "", err
	}
	return uint32(iface.Index), bestName, nil
}
