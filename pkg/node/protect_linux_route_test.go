//go:build linux && !android

package node

import "testing"

func TestParseIPv4DefaultRoutesOrdersActiveRoutesByMetric(t *testing.T) {
	lines := []string{
		"Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT",
		"eth9 00000000 0100000A 0003 0 0 90 00000000 0 0 0",
		"eth2 00000000 0100000A 0003 0 0 10 00000000 0 0 0",
		"eth1 00000000 0100000A 0002 0 0 1 00000000 0 0 0", // not RTF_UP
		"eth3 00000000 0100000A 0003 0 0 invalid 00000000 0 0 0",
		"eth4 00000000 0100000A 0003 0 0 2 00000001 0 0 0", // not default mask
	}
	got := parseIPv4DefaultRoutes(lines)
	if len(got) != 2 {
		t.Fatalf("got %d routes, want 2: %#v", len(got), got)
	}
	if got[0].name != "eth2" || got[0].metric != 10 {
		t.Fatalf("best route = %#v, want eth2 metric 10", got[0])
	}
	if got[1].name != "eth9" || got[1].metric != 90 {
		t.Fatalf("second route = %#v, want eth9 metric 90", got[1])
	}
}
