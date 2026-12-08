package node

import "testing"

func TestCanAdvertiseReflexiveUDP(t *testing.T) {
	for _, tc := range []struct {
		name string
		nat  int32
		want bool
	}{
		{name: "open", nat: natOpen, want: true},
		{name: "port-preserving cone", nat: natCone, want: true},
		{name: "symmetric", nat: natSymmetric, want: false},
		{name: "unknown", nat: natUnknown, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := canAdvertiseReflexiveUDP(tc.nat); got != tc.want {
				t.Fatalf("canAdvertiseReflexiveUDP(%d) = %v, want %v", tc.nat, got, tc.want)
			}
		})
	}
}
