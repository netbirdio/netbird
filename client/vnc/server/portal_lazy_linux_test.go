//go:build linux && !android

package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Building the backend must not open the portal: opening can wait on a
// consent dialog, and the server is built while the engine applies its
// configuration. Each connection that finds no session tries again.
func TestLazyPortalOpensOnlyWhenAConnectionIsPrepared(t *testing.T) {
	var opens atomic.Int32
	l := newLazyPortal(func(context.Context) (*PortalCapturer, *PortalInjector, error) {
		opens.Add(1)
		return nil, nil, errors.New("user refused")
	})
	c, i := &LazyPortalCapturer{portal: l}, &LazyPortalInjector{portal: l}
	t.Cleanup(c.Close)

	assert.Zero(t, c.Width(), "no session means no frame size")
	_, err := c.Capture()
	assert.ErrorIs(t, err, errNoPortalSession, "capture without a session must fail")
	i.InjectKey(0x61, true)
	viewer := i.ForSession()
	assert.NotPanics(t, func() { viewer.InjectKey(0x61, true) }, "input without a session is dropped")
	assert.False(t, i.InputAllowed(), "no session grants no input")
	assert.False(t, viewer.(inputGate).InputAllowed(), "no session grants a viewer no input")
	assert.Zero(t, opens.Load(), "nothing but a prepared connection may open the portal")

	assert.Error(t, c.PrepareCapture(), "a refused portal fails the connection")
	assert.Error(t, c.PrepareCapture(), "the next connection asks again")
	assert.Equal(t, int32(2), opens.Load(), "each connection opens once")
}

// Closing the backend ends an open still waiting on the user, so a server
// stop is not held up by an unanswered consent dialog.
func TestLazyPortalCloseCancelsAPendingOpen(t *testing.T) {
	started := make(chan struct{})
	l := newLazyPortal(func(ctx context.Context) (*PortalCapturer, *PortalInjector, error) {
		close(started)
		<-ctx.Done()
		return nil, nil, ctx.Err()
	})
	c := &LazyPortalCapturer{portal: l}

	errc := make(chan error, 1)
	go func() { errc <- c.PrepareCapture() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the portal open did not start")
	}

	closed := make(chan struct{})
	go func() {
		c.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not cancel the pending open")
	}
	assert.ErrorIs(t, <-errc, context.Canceled, "the pending open must end with the cancellation")
	require.Error(t, c.PrepareCapture(), "a closed backend must not open again")
}

// Display selection goes to the open session; without one it fails rather
// than offering a picker for a desktop nobody can see yet.
func TestLazyPortalDisplaySelectionNeedsASession(t *testing.T) {
	l := newLazyPortal(func(context.Context) (*PortalCapturer, *PortalInjector, error) {
		return nil, nil, errors.New("not opened in this test")
	})
	c, i := &LazyPortalCapturer{portal: l}, &LazyPortalInjector{portal: l}
	t.Cleanup(c.Close)

	_, _, err := c.Displays()
	assert.ErrorIs(t, err, errNoPortalSession, "no display list before a session opens")
	_, err = c.ViewDisplay(1)
	assert.ErrorIs(t, err, errNoPortalSession, "no view before a session opens")
	assert.NotPanics(t, func() { i.InjectPointerOnDisplay(1, 10, 10, 100, 100, Display{ID: 1}) },
		"pointer input without a session is dropped")
	per, ok := i.ForSession().(displayPointerInjector)
	require.True(t, ok, "a viewer's injector must take pointer events for a display")
	assert.NotPanics(t, func() { per.InjectPointerOnDisplay(1, 10, 10, 100, 100, Display{ID: 1}) },
		"a viewer's pointer input without a session is dropped")
}

// blockingOpen returns an opener that blocks until release is closed and then
// fails, and counts its calls.
func blockingOpen(opens *atomic.Int32, started, release chan struct{}) func(context.Context) (*PortalCapturer, *PortalInjector, error) {
	return func(context.Context) (*PortalCapturer, *PortalInjector, error) {
		if opens.Add(1) == 1 {
			close(started)
		}
		<-release
		return nil, nil, errors.New("user refused")
	}
}

// An open waiting on the consent dialog must not block the calls that capture
// and inject for connections already being served.
func TestLazyPortalOpenDoesNotBlockOtherCalls(t *testing.T) {
	var opens atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	l := newLazyPortal(blockingOpen(&opens, started, release))
	c, i := &LazyPortalCapturer{portal: l}, &LazyPortalInjector{portal: l}
	t.Cleanup(c.Close)
	t.Cleanup(func() { close(release) })

	go func() { _ = c.PrepareCapture() }()
	<-started

	done := make(chan struct{})
	go func() {
		_ = c.Width()
		_, _ = c.Capture()
		i.ForSession().InjectKey(0x61, true)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("capture and input calls blocked behind a pending open")
	}
}

// Connections that queue behind an open share its result: one refused dialog
// fails them all instead of each showing its own.
func TestLazyPortalWaitersShareAFailedOpen(t *testing.T) {
	var opens atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	l := newLazyPortal(blockingOpen(&opens, started, release))
	c := &LazyPortalCapturer{portal: l}
	t.Cleanup(c.Close)

	first := make(chan error, 1)
	go func() { first <- c.PrepareCapture() }()
	<-started

	second := make(chan error, 1)
	go func() { second <- c.PrepareCapture() }()
	// Release the open only once the second caller is waiting on it. Had it
	// started an open of its own, the count below would show it.
	require.Eventually(t, func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.pending != nil && l.pending.waiters == 1
	}, 5*time.Second, 5*time.Millisecond, "the second caller must queue behind the open")
	close(release)

	for _, ch := range []chan error{first, second} {
		select {
		case err := <-ch:
			assert.EqualError(t, err, "user refused", "every waiter gets the attempt's error")
		case <-time.After(5 * time.Second):
			t.Fatal("PrepareCapture did not return")
		}
	}
	assert.Equal(t, int32(1), opens.Load(), "one attempt serves every queued connection")
}

// A viewer's input follows the open session the way its capture does: after a
// replacement session opens, events go to the new session, not the ended one.
func TestLazySessionInjectorFollowsTheOpenSession(t *testing.T) {
	l := newLazyPortal(nil)
	t.Cleanup(l.cancel)
	old, replacement := &fakePortal{}, &fakePortal{}

	l.injector, l.gen = newPortalInjector(old), 1
	viewer := (&LazyPortalInjector{portal: l}).ForSession()
	viewer.InjectKeyScancode(0x1e, 'a', true)
	require.Len(t, old.codes, 1, "input goes to the open session")

	l.injector, l.gen = newPortalInjector(replacement), 2
	viewer.InjectKeyScancode(0x1e, 'a', false)
	viewer.InjectKeyScancode(0x30, 'b', true)
	assert.Len(t, old.codes, 1, "nothing more may reach the ended session")
	assert.Equal(t, [][2]int32{{48, 1}}, replacement.codes,
		"the replacement session gets new presses, and no release of a key it never saw pressed")
}

// Stop ends an open still waiting on the user, without closing the backend the
// draining handlers still release input through.
func TestLazyPortalCancelPrepareEndsAPendingOpen(t *testing.T) {
	started := make(chan struct{})
	l := newLazyPortal(func(ctx context.Context) (*PortalCapturer, *PortalInjector, error) {
		close(started)
		<-ctx.Done()
		return nil, nil, ctx.Err()
	})
	c := &LazyPortalCapturer{portal: l}
	t.Cleanup(c.Close)

	errc := make(chan error, 1)
	go func() { errc <- c.PrepareCapture() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the portal open did not start")
	}
	c.CancelPrepare()
	select {
	case err := <-errc:
		assert.ErrorIs(t, err, context.Canceled, "the pending open must end with the cancellation")
	case <-time.After(5 * time.Second):
		t.Fatal("CancelPrepare did not end the pending open")
	}
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	assert.False(t, closed, "cancelling a pending open must not close the backend")
}

// Connections watch the open session's capture, so they end with it.
func TestLazyPortalCaptureEndedFollowsTheSession(t *testing.T) {
	l := newLazyPortal(nil)
	t.Cleanup(l.cancel)
	c := &LazyPortalCapturer{portal: l}
	assert.Nil(t, c.CaptureEnded(), "no session, nothing to end")

	ended := make(chan struct{})
	pc := &PortalCapturer{}
	pc.doneOnce.Do(func() { pc.done = ended })
	l.capturer = pc
	assert.Equal(t, (<-chan struct{})(ended), c.CaptureEnded())
}
