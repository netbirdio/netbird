//go:build !android && !ios && !freebsd && !js

package main

import (
	"sync"
	"testing"
)

// fakeResolver returns a configurable address so tests can simulate the daemon
// socket appearing or moving after the UI has started.
type fakeResolver struct {
	mu   sync.Mutex
	addr string
}

func (f *fakeResolver) set(addr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addr = addr
}

func (f *fakeResolver) resolve(string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addr
}

func newTestConn(r *fakeResolver) *Conn {
	c := NewConn("unix:///var/run/netbird.sock")
	c.resolve = r.resolve
	return c
}

func TestConnClient_ReusesClientWhileAddrUnchanged(t *testing.T) {
	r := &fakeResolver{addr: "unix:///tmp/nb-test/main.sock"}
	c := newTestConn(r)

	first, err := c.Client()
	if err != nil {
		t.Fatalf("first Client: %v", err)
	}
	second, err := c.Client()
	if err != nil {
		t.Fatalf("second Client: %v", err)
	}
	if first != second {
		t.Error("expected the cached client when the resolved address is unchanged")
	}
}

func TestConnClient_RedialsWhenResolvedAddrChanges(t *testing.T) {
	// At login the daemon socket may not exist yet, so discovery returns the default.
	r := &fakeResolver{addr: "unix:///var/run/netbird.sock"}
	c := newTestConn(r)

	before, err := c.Client()
	if err != nil {
		t.Fatalf("Client before socket appears: %v", err)
	}
	oldCC := c.cc

	// The daemon starts and discovery now finds its instance socket.
	r.set("unix:///var/run/netbird/main.sock")

	after, err := c.Client()
	if err != nil {
		t.Fatalf("Client after socket appears: %v", err)
	}
	if before == after {
		t.Error("expected a new client after the resolved address changed")
	}
	if c.dialedAddr != "unix:///var/run/netbird/main.sock" {
		t.Errorf("dialedAddr = %q, want the discovered socket", c.dialedAddr)
	}
	if got := oldCC.GetState().String(); got != "SHUTDOWN" {
		t.Errorf("old connection state = %s, want SHUTDOWN", got)
	}
}
