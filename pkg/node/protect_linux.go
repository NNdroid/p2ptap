//go:build linux && !android

package node

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"sort"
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

	var routes []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		routes = append(routes, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return 0, "", fmt.Errorf("scan /proc/net/route: %w", err)
	}
	for _, route := range parseIPv4DefaultRoutes(routes) {
		iface, err := net.InterfaceByName(route.name)
		if err != nil || iface.Flags&net.FlagUp == 0 {
			continue
		}
		return uint32(iface.Index), route.name, nil
	}
	return 0, "", net.InvalidAddrError("no active physical IPv4 default route found")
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


type ipv4DefaultRoute struct {
	name string
	metric uint64
}

// parseIPv4DefaultRoutes parses /proc/net/route rows and orders usable physical
// default routes by metric. The kernel route flags' RTF_UP bit is required;
// fields are: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
func parseIPv4DefaultRoutes(lines []string) []ipv4DefaultRoute {
	var routes []ipv4DefaultRoute
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&1 == 0 {
			continue
		}
		metric, err := strconv.ParseUint(fields[6], 10, 64)
		if err != nil || isVirtualInterface(fields[0]) {
			continue
		}
		routes = append(routes, ipv4DefaultRoute{name: fields[0], metric: metric})
	}
	sort.SliceStable(routes, func(i, j int) bool { return routes[i].metric < routes[j].metric })
	return routes
}
