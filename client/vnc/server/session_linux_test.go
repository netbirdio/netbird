//go:build linux && !android

package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPickGraphicalSession(t *testing.T) {
	user := logindSession{ID: "2", UID: 1000, Seat: "seat0", Type: "wayland", Class: "user", Active: true}

	tests := []struct {
		name     string
		sessions []logindSession
		wantID   string
		wantErr  error
	}{
		{name: "active wayland user session", sessions: []logindSession{user}, wantID: "2"},
		{name: "x11 session", sessions: []logindSession{withType(user, "x11")}, wantID: "2"},
		{name: "mir session", sessions: []logindSession{withType(user, "mir")}, wantID: "2"},
		{name: "inactive session is another user's", sessions: []logindSession{withActive(user, false)}, wantErr: errNoConsoleUser},
		{name: "greeter is the display manager's", sessions: []logindSession{withClass(user, "greeter")}, wantErr: errNoConsoleUser},
		{name: "lock screen is not a person", sessions: []logindSession{withClass(user, "lock-screen")}, wantErr: errNoConsoleUser},
		{name: "text console has no display", sessions: []logindSession{withType(user, "tty")}, wantErr: errNoConsoleUser},
		{name: "remote session has no screen here", sessions: []logindSession{withRemote(user)}, wantErr: errNoConsoleUser},
		{name: "other seat", sessions: []logindSession{withSeat(user, "seat1")}, wantErr: errNoConsoleUser},
		{name: "root session is refused", sessions: []logindSession{withUID(user, 0)}, wantErr: errNoConsoleUser},
		{name: "no sessions", wantErr: errNoConsoleUser},
		{
			name: "picks the active one among several",
			sessions: []logindSession{
				withActive(withID(user, "1"), false),
				withID(withUID(user, 1001), "3"),
			},
			wantID: "3",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := pickGraphicalSession(tt.sessions)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantID, got.ID)
		})
	}
}

func TestSameSession(t *testing.T) {
	a := logindSession{ID: "2", UID: 1000, Type: "wayland"}
	assert.True(t, a.sameSession(a))
	assert.False(t, a.sameSession(withID(a, "3")), "a new session id is a new login")
	assert.False(t, a.sameSession(withUID(a, 1001)), "another user is another session")
	assert.False(t, a.sameSession(withType(a, "x11")), "a changed session type needs a new agent")
}

func withType(s logindSession, v string) logindSession  { s.Type = v; return s }
func withClass(s logindSession, v string) logindSession { s.Class = v; return s }
func withSeat(s logindSession, v string) logindSession  { s.Seat = v; return s }
func withID(s logindSession, v string) logindSession    { s.ID = v; return s }
func withUID(s logindSession, v uint32) logindSession   { s.UID = v; return s }
func withActive(s logindSession, v bool) logindSession  { s.Active = v; return s }
func withRemote(s logindSession) logindSession          { s.Remote = true; return s }

func TestParseLogindSessionProps(t *testing.T) {
	valid := func() map[string]dbus.Variant {
		return map[string]dbus.Variant{
			"Type":   dbus.MakeVariant("wayland"),
			"Class":  dbus.MakeVariant("user"),
			"Active": dbus.MakeVariant(true),
			"Remote": dbus.MakeVariant(false),
		}
	}
	s, err := parseLogindSessionProps(valid())
	require.NoError(t, err)
	assert.Equal(t, logindSession{Type: "wayland", Class: "user", Active: true}, s)

	for _, key := range []string{"Type", "Class", "Active", "Remote"} {
		missing := valid()
		delete(missing, key)
		_, err := parseLogindSessionProps(missing)
		assert.Error(t, err, "missing %s must be rejected", key)

		mistyped := valid()
		mistyped[key] = dbus.MakeVariant(uint32(1))
		_, err = parseLogindSessionProps(mistyped)
		assert.Error(t, err, "mistyped %s must be rejected", key)
	}
}

func TestSelectConsoleSessionKeepsAnUnreadSessionInconclusive(t *testing.T) {
	user := logindSession{ID: "2", UID: 1000, Seat: "seat0", Type: "wayland", Class: "user", Active: true}
	readErr := errors.New("timeout")

	_, err := selectConsoleSession(nil, readErr)
	require.Error(t, err)
	assert.NotErrorIs(t, err, errNoConsoleUser, "an unread session is not a logout")
	assert.ErrorIs(t, err, readErr)

	_, err = selectConsoleSession(nil, nil)
	assert.ErrorIs(t, err, errNoConsoleUser, "with every session read, an empty console is a logout")

	got, err := selectConsoleSession([]logindSession{user}, readErr)
	require.NoError(t, err)
	assert.Equal(t, user, got, "a session that was read still wins")
}

func TestLogindSessionGone(t *testing.T) {
	assert.True(t, logindSessionGone(dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownObject"}))
	assert.True(t, logindSessionGone(dbus.Error{Name: "org.freedesktop.login1.NoSuchSession"}))
	assert.True(t, logindSessionGone(&dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownObject"}))
	assert.False(t, logindSessionGone(dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"}))
	assert.False(t, logindSessionGone(context.DeadlineExceeded))
}

// A system bus whose setup hangs must not gain one stuck goroutine per probe:
// probes that time out share the one setup already in flight.
func TestSystemBusSharesOneSetup(t *testing.T) {
	release := make(chan struct{})
	var calls atomic.Int32
	prev := connectSystemBus
	connectSystemBus = func() (*dbus.Conn, error) {
		calls.Add(1)
		<-release
		return nil, errors.New("no bus")
	}
	t.Cleanup(func() { connectSystemBus = prev })

	for range 5 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		_, err := systemBus(ctx)
		cancel()
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	}
	assert.Equal(t, int32(1), calls.Load(), "timed out probes wait on the same setup")

	close(release)
	require.Eventually(t, func() bool {
		_, err := systemBus(context.Background())
		return err != nil && err.Error() == "no bus"
	}, 5*time.Second, 10*time.Millisecond, "the setup's result reaches later probes")
}
