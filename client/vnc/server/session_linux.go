//go:build linux && !android

package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/godbus/dbus/v5"
	log "github.com/sirupsen/logrus"
)

const (
	logindName        = "org.freedesktop.login1"
	logindManagerPath = "/org/freedesktop/login1"
	logindSessionIfc  = "org.freedesktop.login1.Session"
	logindSeat0       = "seat0"
	logindQueryWindow = 3 * time.Second
)

// graphicalSessionTypes are the logind session types that have a display the
// agent could capture.
var graphicalSessionTypes = []string{"x11", "wayland", "mir"}

// logindSession is one login session as logind reports it.
type logindSession struct {
	ID     string
	UID    uint32
	Seat   string
	Type   string
	Class  string
	Active bool
	Remote bool
}

// sameSession reports whether two lookups describe the same login session.
func (s logindSession) sameSession(o logindSession) bool {
	return s.ID == o.ID && s.UID == o.UID && s.Type == o.Type
}

// pickGraphicalSession returns the active local graphical user session on
// seat0. Greeter and lock-screen sessions belong to the display manager rather
// than to a person, and remote sessions have no screen here, so neither is
// eligible. It returns errNoConsoleUser when nothing qualifies.
func pickGraphicalSession(sessions []logindSession) (logindSession, error) {
	for _, s := range sessions {
		if s.Seat != logindSeat0 || !s.Active || s.Remote || s.UID == 0 {
			continue
		}
		if s.Class != "user" || !slices.Contains(graphicalSessionTypes, s.Type) {
			continue
		}
		return s, nil
	}
	return logindSession{}, errNoConsoleUser
}

// systemBus returns the process-wide system bus connection, which must not be
// closed. Setting it up has no deadline of its own, and a bus that accepts the
// socket but never answers authentication would hold the caller forever, so
// the wait ends with ctx. The setup keeps running in the background then and
// later calls reuse its result once it finishes.
func systemBus(ctx context.Context) (*dbus.Conn, error) {
	type result struct {
		conn *dbus.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := dbus.SystemBus()
		ch <- result{conn, err}
	}()
	select {
	case r := <-ch:
		return r.conn, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// activeGraphicalSession asks logind for the session currently at the local
// console.
func activeGraphicalSession(ctx context.Context) (logindSession, error) {
	ctx, cancel := context.WithTimeout(ctx, logindQueryWindow)
	defer cancel()

	conn, err := systemBus(ctx)
	if err != nil {
		return logindSession{}, fmt.Errorf("connect to system bus: %w", err)
	}

	var listed []struct {
		ID   string
		UID  uint32
		User string
		Seat string
		Path dbus.ObjectPath
	}
	manager := conn.Object(logindName, logindManagerPath)
	if err := manager.CallWithContext(ctx, logindName+".Manager.ListSessions", 0).Store(&listed); err != nil {
		return logindSession{}, fmt.Errorf("list logind sessions: %w", err)
	}

	var sessions []logindSession
	for _, l := range listed {
		if l.Seat != logindSeat0 {
			continue
		}
		s, err := readLogindSession(ctx, conn, l.Path)
		if err != nil {
			// A session can end between the listing and the read. Skipping it
			// can only make the console look empty, which refuses the connection.
			log.Debugf("skip logind session %s: %v", l.ID, err)
			continue
		}
		s.ID, s.UID, s.Seat = l.ID, l.UID, l.Seat
		sessions = append(sessions, s)
	}
	return pickGraphicalSession(sessions)
}

func readLogindSession(ctx context.Context, conn *dbus.Conn, path dbus.ObjectPath) (logindSession, error) {
	var props map[string]dbus.Variant
	call := conn.Object(logindName, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", 0, logindSessionIfc)
	if err := call.Store(&props); err != nil {
		return logindSession{}, err
	}
	return parseLogindSessionProps(props)
}

// parseLogindSessionProps reads the session properties logind reported. A
// missing or mistyped property is an error, so a session is never judged on a
// zero value.
func parseLogindSessionProps(props map[string]dbus.Variant) (logindSession, error) {
	var s logindSession
	var ok1, ok2, ok3, ok4 bool
	s.Type, ok1 = props["Type"].Value().(string)
	s.Class, ok2 = props["Class"].Value().(string)
	s.Active, ok3 = props["Active"].Value().(bool)
	s.Remote, ok4 = props["Remote"].Value().(bool)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return logindSession{}, errors.New("session properties missing or of unexpected type")
	}
	return s, nil
}
