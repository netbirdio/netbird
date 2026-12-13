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
	assert.IsType(t, &StubInputInjector{}, i.ForSession(), "input without a session is dropped")
	assert.False(t, i.InputAllowed(), "no session grants no input")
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
	<-started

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
}
