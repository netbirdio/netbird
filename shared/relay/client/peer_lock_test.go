package client

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func trackedPeerLocks(p *peerLocks) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.locks)
}

func TestPeerLocks_SecondLockWaitsForUnlock(t *testing.T) {
	locks := newPeerLocks()
	ctx := context.Background()

	require.NoError(t, locks.Lock(ctx, "bob"))

	acquired := make(chan error, 1)
	go func() {
		acquired <- locks.Lock(ctx, "bob")
	}()

	select {
	case err := <-acquired:
		t.Fatalf("the second lock must wait while the first is held, got: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	locks.Unlock("bob")

	select {
	case err := <-acquired:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the second lock must be taken after the unlock")
	}

	locks.Unlock("bob")
	assert.Equal(t, 0, trackedPeerLocks(locks), "a released lock must not stay tracked")
}

func TestPeerLocks_OtherPeerDoesNotWait(t *testing.T) {
	locks := newPeerLocks()

	require.NoError(t, locks.Lock(context.Background(), "bob"))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	require.NoError(t, locks.Lock(ctx, "carol"), "the lock of another peer must be free")

	locks.Unlock("carol")
	locks.Unlock("bob")
	assert.Equal(t, 0, trackedPeerLocks(locks), "released locks must not stay tracked")
}

func TestPeerLocks_CancelledWaiterGivesUp(t *testing.T) {
	locks := newPeerLocks()

	require.NoError(t, locks.Lock(context.Background(), "bob"))

	waitCtx, waitCancel := context.WithCancel(context.Background())
	t.Cleanup(waitCancel)
	waited := make(chan error, 1)
	go func() {
		waited <- locks.Lock(waitCtx, "bob")
	}()
	waitCancel()

	select {
	case err := <-waited:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled waiter must return")
	}

	// The cancelled waiter must not have released the lock of the holder.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	t.Cleanup(shortCancel)
	require.ErrorIs(t, locks.Lock(shortCtx, "bob"), context.DeadlineExceeded)

	locks.Unlock("bob")
	assert.Equal(t, 0, trackedPeerLocks(locks), "a released lock must not stay tracked")
}

func TestPeerLocks_DoneContextDoesNotLock(t *testing.T) {
	locks := newPeerLocks()

	doneCtx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, locks.Lock(doneCtx, "bob"), context.Canceled)
	assert.Equal(t, 0, trackedPeerLocks(locks), "a refused lock must not stay tracked")

	ctx, ctxCancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(ctxCancel)
	require.NoError(t, locks.Lock(ctx, "bob"), "a refused lock must leave the lock free")
	locks.Unlock("bob")
}
