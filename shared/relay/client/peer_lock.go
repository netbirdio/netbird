package client

import (
	"context"
	"sync"
)

type peerLock struct {
	held chan struct{}
	refs int
}

type peerLocks struct {
	mu    sync.Mutex
	locks map[string]*peerLock
}

func newPeerLocks() *peerLocks {
	return &peerLocks{
		locks: make(map[string]*peerLock),
	}
}

// Lock blocks until the caller holds the lock of peerKey or ctx is done.
func (p *peerLocks) Lock(ctx context.Context, peerKey string) error {
	l := p.acquire(peerKey)

	select {
	case l.held <- struct{}{}:
	case <-ctx.Done():
		p.release(peerKey, l)
		return ctx.Err()
	}

	if err := ctx.Err(); err != nil {
		<-l.held
		p.release(peerKey, l)
		return err
	}
	return nil
}

// Unlock releases the lock of peerKey taken by a successful Lock.
func (p *peerLocks) Unlock(peerKey string) {
	p.mu.Lock()
	l, ok := p.locks[peerKey]
	p.mu.Unlock()
	if !ok {
		return
	}

	<-l.held
	p.release(peerKey, l)
}

func (p *peerLocks) acquire(peerKey string) *peerLock {
	p.mu.Lock()
	defer p.mu.Unlock()

	l, ok := p.locks[peerKey]
	if !ok {
		l = &peerLock{held: make(chan struct{}, 1)}
		p.locks[peerKey] = l
	}
	l.refs++
	return l
}

func (p *peerLocks) release(peerKey string, l *peerLock) {
	p.mu.Lock()
	defer p.mu.Unlock()

	l.refs--
	if l.refs == 0 {
		delete(p.locks, peerKey)
	}
}
