package node

import (
	"errors"
	"testing"
)

func TestDefaultEgressInterfaceForAddressSelectsFamily(t *testing.T) {
	defaultEgressMu.Lock()
	old4Index, old4Name, old4Err := defaultEgressIndex, defaultEgressName, defaultEgressErr
	old6Index, old6Name, old6Err := defaultEgress6Index, defaultEgress6Name, defaultEgress6Err
	oldDone := defaultEgressDone
	defaultEgressIndex, defaultEgressName, defaultEgressErr = 4, "eth4", nil
	defaultEgress6Index, defaultEgress6Name, defaultEgress6Err = 6, "eth6", nil
	defaultEgressDone = true
	defaultEgressMu.Unlock()
	t.Cleanup(func() {
		defaultEgressMu.Lock()
		defaultEgressIndex, defaultEgressName, defaultEgressErr = old4Index, old4Name, old4Err
		defaultEgress6Index, defaultEgress6Name, defaultEgress6Err = old6Index, old6Name, old6Err
		defaultEgressDone = oldDone
		defaultEgressMu.Unlock()
	})

	index, name, err := getDefaultEgressInterfaceForAddress("192.0.2.10:443")
	if err != nil || index != 4 || name != "eth4" {
		t.Fatalf("IPv4 egress = (%d, %q, %v), want (4, eth4, nil)", index, name, err)
	}
	index, name, err = getDefaultEgressInterfaceForAddress("[2001:db8::10]:443")
	if err != nil || index != 6 || name != "eth6" {
		t.Fatalf("IPv6 egress = (%d, %q, %v), want (6, eth6, nil)", index, name, err)
	}
	index, name, err = getDefaultEgressInterfaceForAddress("[fe80::1%eth6]:443")
	if err != nil || index != 6 || name != "eth6" {
		t.Fatalf("scoped IPv6 egress = (%d, %q, %v), want (6, eth6, nil)", index, name, err)
	}
}

func TestDefaultEgressInterfaceForAddressDoesNotUseIPv4ForIPv6(t *testing.T) {
	defaultEgressMu.Lock()
	old4Index, old4Name, old4Err := defaultEgressIndex, defaultEgressName, defaultEgressErr
	old6Index, old6Name, old6Err := defaultEgress6Index, defaultEgress6Name, defaultEgress6Err
	oldDone := defaultEgressDone
	defaultEgressIndex, defaultEgressName, defaultEgressErr = 4, "eth4", nil
	defaultEgress6Index, defaultEgress6Name, defaultEgress6Err = 0, "", errNoIPv6EgressForTest
	defaultEgressDone = true
	defaultEgressMu.Unlock()
	t.Cleanup(func() {
		defaultEgressMu.Lock()
		defaultEgressIndex, defaultEgressName, defaultEgressErr = old4Index, old4Name, old4Err
		defaultEgress6Index, defaultEgress6Name, defaultEgress6Err = old6Index, old6Name, old6Err
		defaultEgressDone = oldDone
		defaultEgressMu.Unlock()
	})

	index, name, err := getDefaultEgressInterfaceForAddress("[2001:db8::10]:443")
	if err != errNoIPv6EgressForTest || index != 0 || name != "" {
		t.Fatalf("IPv6 egress = (%d, %q, %v), want no IPv6 egress and its error", index, name, err)
	}
}

var errNoIPv6EgressForTest = errors.New("no IPv6 egress")
