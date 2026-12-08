package node

import (
	"testing"
)

// TestDefaultEgressRefreshCannotBeOverwrittenByAnOlderProbe reproduces the
// startup-detection/network-roam overlap: the startup probe is deliberately
// held while a refresh is requested. The refresh must run after the startup
// probe and its newer interface snapshot must remain in the cache.
func TestDefaultEgressRefreshCannotBeOverwrittenByAnOlderProbe(t *testing.T) {
	defaultEgressDetectMu.Lock()
	defaultEgressMu.Lock()
	previous := currentDefaultEgressSnapshotLocked()
	previousDone := defaultEgressDone
	defaultEgressIndex, defaultEgressName, defaultEgressErr = 0, "", nil
	defaultEgress6Index, defaultEgress6Name, defaultEgress6Err = 0, "", nil
	defaultEgressDone = false
	defaultEgressMu.Unlock()
	defaultEgressDetectMu.Unlock()
	defer func() {
		defaultEgressDetectMu.Lock()
		defaultEgressMu.Lock()
		defaultEgressIndex, defaultEgressName, defaultEgressErr = previous.index4, previous.name4, previous.err4
		defaultEgress6Index, defaultEgress6Name, defaultEgress6Err = previous.index6, previous.name6, previous.err6
		defaultEgressDone = previousDone
		defaultEgressMu.Unlock()
		defaultEgressDetectMu.Unlock()
	}()

	startupProbeEntered := make(chan struct{})
	releaseStartupProbe := make(chan struct{})
	refreshCallStarted := make(chan struct{})
	refreshProbeEntered := make(chan struct{})
	startupDone := make(chan struct{})
	refreshDone := make(chan struct{})

	go func() {
		defer close(startupDone)
		detectAndCacheDefaultEgress(false, func() defaultEgressSnapshot {
			close(startupProbeEntered)
			<-releaseStartupProbe
			return defaultEgressSnapshot{index4: 1, name4: "old-wifi", index6: 11, name6: "old-wifi"}
		})
	}()
	<-startupProbeEntered

	go func() {
		defer close(refreshDone)
		close(refreshCallStarted)
		detectAndCacheDefaultEgress(true, func() defaultEgressSnapshot {
			close(refreshProbeEntered)
			return defaultEgressSnapshot{index4: 2, name4: "new-ethernet", index6: 22, name6: "new-ethernet"}
		})
	}()
	<-refreshCallStarted
	close(releaseStartupProbe)
	<-startupDone
	<-refreshDone
	<-refreshProbeEntered

	defaultEgressMu.RLock()
	got := currentDefaultEgressSnapshotLocked()
	done := defaultEgressDone
	defaultEgressMu.RUnlock()
	if !done {
		t.Fatal("egress cache is not marked complete after refresh")
	}
	if got.index4 != 2 || got.name4 != "new-ethernet" || got.index6 != 22 || got.name6 != "new-ethernet" {
		t.Fatalf("egress cache = %+v, want refreshed interface snapshot", got)
	}
}
