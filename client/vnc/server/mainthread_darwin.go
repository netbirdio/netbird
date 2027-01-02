//go:build darwin && !ios

package server

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ebitengine/purego"
	log "github.com/sirupsen/logrus"
)

// mainThreadCallTimeout bounds how long runOnMainThread waits for the main
// thread to pick a call up, so a loop that is shutting down cannot stall input.
const mainThreadCallTimeout = time.Second

var (
	mainThreadCalls   = make(chan func())
	mainThreadServing atomic.Bool

	pthreadMainOnce sync.Once
	pthreadMainNP   func() int32
)

// ServeMainThread runs the functions handed to runOnMainThread on the calling
// goroutine until ctx ends. The caller must be the process's main thread, which
// needs runtime.LockOSThread in an init function; otherwise it only waits for
// ctx and every runOnMainThread call reports false. Text Input Source calls,
// which the keyboard layout lookup needs, must run on the main thread.
func ServeMainThread(ctx context.Context) {
	if !isMainThread() {
		log.Warn("vnc-agent is not on the main thread, or cannot tell: typed characters follow a US keyboard layout")
		<-ctx.Done()
		return
	}
	mainThreadServing.Store(true)
	defer mainThreadServing.Store(false)
	for {
		select {
		case <-ctx.Done():
			return
		case fn := <-mainThreadCalls:
			fn()
		}
	}
}

// runOnMainThread runs fn on the main thread and waits for it to return. It
// reports false, without running fn, when no ServeMainThread loop is running
// or the loop did not take the call within mainThreadCallTimeout.
func runOnMainThread(fn func()) bool {
	if !mainThreadServing.Load() {
		return false
	}
	done := make(chan struct{})
	call := func() {
		defer close(done)
		fn()
	}
	timer := time.NewTimer(mainThreadCallTimeout)
	defer timer.Stop()
	select {
	case mainThreadCalls <- call:
	case <-timer.C:
		return false
	}
	<-done
	return true
}

// isMainThread reports whether the calling OS thread is the process's main
// thread, and false when that cannot be determined.
func isMainThread() bool {
	pthreadMainOnce.Do(func() {
		lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			log.Debugf("load libSystem: %v", err)
			return
		}
		sym, err := purego.Dlsym(lib, "pthread_main_np")
		if err != nil {
			log.Debugf("look up pthread_main_np: %v", err)
			return
		}
		purego.RegisterFunc(&pthreadMainNP, sym)
	})
	return pthreadMainNP != nil && pthreadMainNP() == 1
}
