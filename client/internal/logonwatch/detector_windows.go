//go:build windows

package logonwatch

import (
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
}

// NewDetector returns a Detector. The polling loop starts on Register.
func NewDetector() (detector, error) {
	return &Detector{}, nil
}

// Register installs callback and starts the polling loop. Only one callback
// is supported at a time; a second Register without an intervening
// Deregister replaces the first.
func (d *Detector) Register(callback func(event EventType)) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.done != nil {
		close(d.done)
	}

	d.callback = callback
	d.done = make(chan struct{})
	go d.poll(d.done)

	log.Info("logon detection service started")
	return nil
}

// Deregister stops the polling loop.
func (d *Detector) Deregister() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.done == nil {
		return nil
	}
	close(d.done)
	d.done = nil
	d.callback = nil
	return nil
}

// poll watches consoleUserPresent for a transition and reports it on
// callback. The first read establishes a baseline silently: a daemon that
// starts after a user already logged on must not fire a spurious logon
// event for a transition that never happened.
func (d *Detector) poll(done chan struct{}) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	last := consoleUserPresent()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			present := consoleUserPresent()
			if present == last {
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
// active console session. It is a variable so a test can simulate logon and
// logoff without a real console session.
var consoleUserPresent = defaultConsoleUserPresent

// defaultConsoleUserPresent mirrors the two-call check in
// ipcauth.IsConsoleUser: the active console session ID alone does not tell
// logon-screen-with-nobody-signed-in apart from a signed-in user, since both
// have a valid session ID. WTSQueryUserToken only succeeds once a user has
// authenticated into that session.
func defaultConsoleUserPresent() bool {
	sessionID := windows.WTSGetActiveConsoleSessionId()
	if sessionID == 0xFFFFFFFF {
		return false
	}

	var token windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &token); err != nil {
		return false
	}
	token.Close()
	return true
}
