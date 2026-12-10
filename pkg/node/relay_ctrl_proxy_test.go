package node

import (
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
)

// proxyTestStream is one endpoint of an in-memory full-duplex stream pair.
type proxyTestStream struct {
	network.Stream
	reader *io.PipeReader
	writer *io.PipeWriter
	once   sync.Once
}

func (s *proxyTestStream) Read(p []byte) (int, error)  { return s.reader.Read(p) }
func (s *proxyTestStream) Write(p []byte) (int, error) { return s.writer.Write(p) }
func (s *proxyTestStream) CloseWrite() error           { return s.writer.Close() }
func (s *proxyTestStream) CloseRead() error            { return s.reader.Close() }
func (s *proxyTestStream) Close() error {
	var err error
	s.once.Do(func() {
		_ = s.reader.Close()
		err = s.writer.Close()
	})
	return err
}

func newProxyTestStreamPair() (*proxyTestStream, *proxyTestStream) {
	aToBReader, aToBWriter := io.Pipe()
	bToAReader, bToAWriter := io.Pipe()
	a := &proxyTestStream{reader: bToAReader, writer: aToBWriter}
	b := &proxyTestStream{reader: aToBReader, writer: bToAWriter}
	return a, b
}

func TestProxyStreamsSharedIdleAndHalfClose(t *testing.T) {
	a, b := newProxyTestStreamPair()
	done := make(chan struct{})
	go func() {
		proxyStreamsWithIdle(a, b, nil, 180*time.Millisecond, 5*time.Millisecond)
		close(done)
	}()

	// Keep only A→B active for longer than the idle threshold. The silent
	// reverse direction must not independently expire the shared tunnel.
	for i := 0; i < 6; i++ {
		payload := []byte(fmt.Sprintf("chunk-%d", i))
		writeDone := make(chan error, 1)
		go func() {
			_, err := a.Write(payload)
			writeDone <- err
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(b, got); err != nil {
			t.Fatalf("read chunk %d: %v", i, err)
		}
		if string(got) != string(payload) {
			t.Fatalf("chunk %d = %q, want %q", i, got, payload)
		}
		if err := <-writeDone; err != nil {
			t.Fatalf("write chunk %d: %v", i, err)
		}
		time.Sleep(45 * time.Millisecond)
	}

	// EOF in A→B is a half-close, not a full tunnel teardown. B can still
	// deliver the final response over B→A.
	if err := a.CloseWrite(); err != nil {
		t.Fatalf("half-close A: %v", err)
	}
	if _, err := io.ReadFull(b, make([]byte, 1)); err != io.EOF {
		t.Fatalf("B read after A half-close = %v, want EOF", err)
	}
	responseDone := make(chan error, 1)
	go func() {
		_, err := b.Write([]byte("final-response"))
		responseDone <- err
	}()
	response := make([]byte, len("final-response"))
	if _, err := io.ReadFull(a, response); err != nil {
		t.Fatalf("read final response: %v", err)
	}
	if string(response) != "final-response" {
		t.Fatalf("response = %q, want final-response", response)
	}
	if err := <-responseDone; err != nil {
		t.Fatalf("write final response: %v", err)
	}
	_ = b.CloseWrite()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("proxy did not exit after both directions reached EOF")
	}
}

func TestProxyStreamsClosesBothLegsAfterGlobalIdle(t *testing.T) {
	a, b := newProxyTestStreamPair()
	done := make(chan struct{})
	go func() {
		proxyStreamsWithIdle(a, b, nil, 60*time.Millisecond, 5*time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle relay tunnel was not closed")
	}
	if _, err := a.Write([]byte("after-close")); err == nil {
		t.Fatal("write succeeded after idle watchdog closed the tunnel")
	}
}
