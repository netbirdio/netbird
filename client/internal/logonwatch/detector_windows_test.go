//go:build windows

package logonwatch

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeConsole lets a test drive consoleUserPresent and wait for a value to
// be observed, instead of racing a background poll goroutine on a timer.
type fakeConsole struct {
	mu      sync.Mutex
	present bool
}

func (f *fakeConsole) set(present bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.present = present
}

func (f *fakeConsole) get() (bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.present, true
}

func withFakeConsole(t *testing.T, initial bool) *fakeConsole {
	t.Helper()
	f := &fakeConsole{present: initial}

	origPresent := consoleUserPresent
	origInterval := pollInterval
	consoleUserPresent = f.get
	pollInterval = 5 * time.Millisecond
	t.Cleanup(func() {
		consoleUserPresent = origPresent
		pollInterval = origInterval
	})

	return f
}

func waitForEvent(t *testing.T, events chan EventType) EventType {
	t.Helper()
	select {
	case e := <-events:
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for logon detection event")
		return EventTypeUnknown
	}
}

func assertNoEvent(t *testing.T, events chan EventType) {
	t.Helper()
	select {
	case e := <-events:
		t.Fatalf("unexpected event fired: %v", e)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestDetector_NoBaselineEvent(t *testing.T) {
	withFakeConsole(t, true)

	d, err := NewDetector()
	require.NoError(t, err)

	events := make(chan EventType, 1)
	require.NoError(t, d.Register(func(e EventType) { events <- e }))
	t.Cleanup(func() { _ = d.Deregister() })

	// Starting already-logged-on must not report a logon that never happened.
	assertNoEvent(t, events)
}

func TestDetector_FiresLogonThenLogoff(t *testing.T) {
	f := withFakeConsole(t, false)

	d, err := NewDetector()
	require.NoError(t, err)

	events := make(chan EventType, 4)
	require.NoError(t, d.Register(func(e EventType) { events <- e }))
	t.Cleanup(func() { _ = d.Deregister() })

	f.set(true)
	assert.Equal(t, EventTypeLogon, waitForEvent(t, events))

	f.set(false)
	assert.Equal(t, EventTypeLogoff, waitForEvent(t, events))
}

func TestDetector_DeregisterStopsEvents(t *testing.T) {
	f := withFakeConsole(t, false)

	d, err := NewDetector()
	require.NoError(t, err)

	events := make(chan EventType, 4)
	require.NoError(t, d.Register(func(e EventType) { events <- e }))
	require.NoError(t, d.Deregister())

	f.set(true)
	assertNoEvent(t, events)
}

func TestDetector_InconclusiveReadIsNotALogoff(t *testing.T) {
	withFakeConsole(t, true)

	d, err := NewDetector()
	require.NoError(t, err)

	events := make(chan EventType, 4)
	require.NoError(t, d.Register(func(e EventType) { events <- e }))
	t.Cleanup(func() { _ = d.Deregister() })

	orig := consoleUserPresent
	consoleUserPresent = func() (bool, bool) { return false, false }
	t.Cleanup(func() { consoleUserPresent = orig })

	// A signed-in user stays signed in; a query failure here must not be
	// read as them having signed off.
	assertNoEvent(t, events)
}

func TestDetector_PanicInCallbackIsContained(t *testing.T) {
	f := withFakeConsole(t, false)

	d, err := NewDetector()
	require.NoError(t, err)

	done := make(chan struct{})
	require.NoError(t, d.Register(func(EventType) {
		close(done)
		panic("boom")
	}))
	t.Cleanup(func() { _ = d.Deregister() })

	f.set(true)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("callback never ran")
	}
}
