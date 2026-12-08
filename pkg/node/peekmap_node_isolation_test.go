package node

import (
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
)

func TestPeekMapListenerStateIsPerNode(t *testing.T) {
	a, b := &Node{}, &Node{}
	id := peer.ID("shared-peer")
	marker := &peekMapStreamWrapper{}

	a.peekMapListeners.Store(id, marker)
	if _, ok := b.peekMapListeners.Load(id); ok {
		t.Fatal("node B inherited node A's peek-map listener")
	}
	if _, loaded := a.peekMapOpening.LoadOrStore(id, struct{}{}); loaded {
		t.Fatal("node A unexpectedly had an in-flight peek-map open")
	}
	if _, loaded := b.peekMapOpening.LoadOrStore(id, struct{}{}); loaded {
		t.Fatal("node B inherited node A's in-flight peek-map open marker")
	}
	if got, ok := a.peekMapListeners.Load(id); !ok || got != marker {
		t.Fatal("node A lost its own peek-map listener")
	}
}
