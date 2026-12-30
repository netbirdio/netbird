//go:build windows

package logonwatch

import (
	"errors"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

// pollInterval is how often the detector checks for a console logon or
// logoff. A service has no way to register for SERVICE_ACCEPT_SESSIONCHANGE
// through this process's service wrapper (kardianos/service only accepts
// Stop and Shutdown), so this polls the same two calls ipcauth.IsConsoleUser
// uses rather than receiving a native session-change notification.
//
// A variable so a test can shrink it instead of waiting out the real interval.
var pollInterval = 2 * time.Second

// Detector polls for a Windows console logon and logoff and forwards
// transitions to a registered callback.
type Detector struct {
	mu       sync.Mutex
	callback func(event EventType)
	done     chan struct{}
	stopped  chan struct{}
}

// NewDetector returns a Detector. The polling loop starts on Register.
func NewDetector() (detector, error) {
	return &Detector{}, nil
}

// Register installs callback and starts the polling loop. Only one callback
// is supported at a time; a second Register without an intervening
// Deregister replaces the first, waiting for its polling goroutine to fully
// stop first so the two never run at once.
//
// The baseline read happens here, synchronously, before the polling
// goroutine starts — not as that goroutine's own first act. Reading it
// afterward would let a logon or logoff that lands in between go unseen:
// poll would record it as the baseline itself rather than a transition.
func (d *Detector) Register(callback func(event EventType)) error {
	d.mu.Lock()
	oldDone, oldStopped := d.done, d.stopped
	d.mu.Unlock()

	// Never wait on a channel while holding the lock dispatch needs to read
	// d.callback; see Deregister for the same rule.
	if oldDone != nil {
		close(oldDone)
		<-oldStopped
	}

	last, _ := consoleUserPresent()

	d.mu.Lock()
	d.callback = callback
	d.done = make(chan struct{})
	d.stopped = make(chan struct{})
	done, stopped := d.done, d.stopped
	d.mu.Unlock()

	go d.poll(last, done, stopped)

	log.Info("logon detection service started")
	return nil
}

// Deregister stops the polling loop and waits for it to actually exit.
func (d *Detector) Deregister() error {
	d.mu.Lock()
	done, stopped := d.done, d.stopped
	d.done = nil
	d.stopped = nil
	d.callback = nil
	d.mu.Unlock()

	if done == nil {
		return nil
	}

	// Release the lock before waiting: dispatch takes it too, briefly, to
	// read d.callback, and waiting here with it held would deadlock against
	// a dispatch call already in flight.
	close(done)
	<-stopped
	return nil
}

// poll watches consoleUserPresent for a transition and reports it on
// callback. last is the baseline Register already read before starting this
// goroutine, so a daemon that starts after a user already logged on does
// not fire a spurious logon event for a transition that never happened.
// Every inconclusive read (see consoleUserPresent) is skipped rather than
// treated as a transition, since it says nothing about whether one occurred.
func (d *Detector) poll(last bool, done, stopped chan struct{}) {
	defer close(stopped)

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			present, ok := consoleUserPresent()
			if !ok || present == last {
				continue
			}
			last = present
			d.dispatch(present, done)
		}
	}
}

func (d *Detector) dispatch(present bool, done chan struct{}) {
	d.mu.Lock()
	cb := d.callback
	d.mu.Unlock()
	if cb == nil {
		return
	}

	event := EventTypeLogoff
	if present {
		event = EventTypeLogon
	}

	defer func() {
		if r := recover(); r != nil {
			log.Errorf("panic in logon detection callback: %v", r)
		}
	}()

	select {
	case <-done:
	default:
		log.Infof("logon detection event fired: %v", event)
		cb(event)
	}
}

// consoleUserPresent reports whether a user is currently signed into the
// active console session, and whether the read was conclusive. ok is false
// when WTSQueryUserToken failed for a reason other than "no token for this
// session" — a transient failure during a session state change, say — so
// poll can skip the read instead of treating "could not tell" as a confirmed
// logoff. It is a variable so a test can simulate logon and logoff without a
// real console session.
var consoleUserPresent = defaultConsoleUserPresent

// defaultConsoleUserPresent mirrors the two-call check in
// ipcauth.IsConsoleUser: the active console session ID alone does not tell
// logon-screen-with-nobody-signed-in apart from a signed-in user, since both
// have a valid session ID. WTSQueryUserToken only succeeds once a user has
// authenticated into that session, and fails with ERROR_NO_TOKEN when nobody
// has — the one failure this treats as a conclusive "absent" rather than an
// inconclusive read. Any other failure (session attach/detach in progress, a
// transient access error) is reported as inconclusive rather than absent: a
// momentary query failure must not read as the console user having signed
// off while they are, in fact, still signed in.
func defaultConsoleUserPresent() (present, ok bool) {
	sessionID := windows.WTSGetActiveConsoleSessionId()
	if sessionID == 0xFFFFFFFF {
		return false, true
	}

	var token windows.Token
	err := windows.WTSQueryUserToken(sessionID, &token)
	if err == nil {
		token.Close()
		return true, true
	}
	if errors.Is(err, windows.ERROR_NO_TOKEN) {
		return false, true
	}

	log.Debugf("console user token query failed, treating as inconclusive: %v", err)
	return false, false
}
