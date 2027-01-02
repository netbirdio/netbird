//go:build linux && !android

package portal

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChooseCursorMode(t *testing.T) {
	tests := []struct {
		name  string
		avail uint32
		want  uint32
	}{
		{"all modes", 1 | 2 | 4, cursorMetadata},
		{"embedded and hidden", 1 | 2, cursorEmbedded},
		{"metadata only", 4, cursorMetadata},
		{"hidden only", 1, cursorHidden},
		{"none reported", 0, cursorHidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, chooseCursorMode(tt.avail))
		})
	}
}

// A Request.Response with a short or mistyped body comes back as an error,
// never a panic: the signal comes over the session bus.
func TestParseResponseRejectsMalformedBodies(t *testing.T) {
	_, err := parseResponse("M", nil)
	assert.Error(t, err, "an empty body must be rejected")
	_, err = parseResponse("M", []any{uint32(0)})
	assert.Error(t, err, "a body without results must be rejected")
	_, err = parseResponse("M", []any{"x", map[string]dbus.Variant{}})
	assert.Error(t, err, "a non-numeric code must be rejected")
	_, err = parseResponse("M", []any{uint32(1), map[string]dbus.Variant{}})
	assert.ErrorContains(t, err, "cancelled", "code 1 means the user cancelled")
	_, err = parseResponse("M", []any{uint32(2), map[string]dbus.Variant{}})
	assert.ErrorContains(t, err, "locked", "code 2 must point at a locked screen or a closing session")
	_, err = parseResponse("M", []any{uint32(0), "bad"})
	assert.Error(t, err, "results that are not a{sv} must be rejected")

	res, err := parseResponse("M", []any{uint32(0), map[string]dbus.Variant{"k": dbus.MakeVariant(1)}})
	require.NoError(t, err)
	assert.Contains(t, res, "k", "results must be returned")
}

// The session handle is set while dispatch already runs, and a Closed signal
// for it must close the session.
func TestDispatchClosesOnSessionClosedWhilePathIsSet(t *testing.T) {
	s := &Session{closed: make(chan struct{}), waiters: make(map[dbus.ObjectPath]chan *dbus.Signal)}
	// Unbuffered, so each send completes only once dispatch has taken it:
	// dispatch is running when the path is set.
	sigs := make(chan *dbus.Signal)
	go s.dispatch(sigs)
	t.Cleanup(func() { close(sigs) })

	sigs <- &dbus.Signal{Name: ifaceSession + ".Closed", Path: "/other"}
	s.setPath("/s/1")
	sigs <- &dbus.Signal{Name: ifaceSession + ".Closed", Path: "/s/1"}

	select {
	case <-s.Closed():
	case <-time.After(5 * time.Second):
		t.Fatal("session not closed by its Closed signal")
	}
}

func TestWithRestoreToken(t *testing.T) {
	o := map[string]dbus.Variant{}
	withRestoreToken(o, "")
	assert.Equal(t, persistUntilRevoked, o["persist_mode"].Value(), "the grant must be kept until revoked")
	assert.NotContains(t, o, "restore_token", "no saved token means none is offered")

	withRestoreToken(o, "tok")
	assert.Equal(t, "tok", o["restore_token"].Value(), "a saved token must be offered")
}

// Each desktop clipboard change is read on its own goroutine. A read that
// finishes after a newer change was announced must not replace its text.
func TestRemoteClipboardKeepsTheNewestChange(t *testing.T) {
	s := &Session{}
	older := s.nextClipGen()
	newer := s.nextClipGen()

	assert.True(t, s.storeRemoteClipboard(newer, "new"))
	assert.False(t, s.storeRemoteClipboard(older, "old"), "an overtaken read is dropped")
	assert.Equal(t, "new", s.Clipboard())
}

// Only an answer that the interface or property does not exist selects the
// screen-cast-only fallback. Any other failure must not quietly turn a remote
// desktop session view-only.
func TestRemoteDesktopMissing(t *testing.T) {
	for _, name := range []string{
		"org.freedesktop.DBus.Error.UnknownInterface",
		"org.freedesktop.DBus.Error.UnknownProperty",
		"org.freedesktop.DBus.Error.InvalidArgs",
	} {
		assert.True(t, remoteDesktopMissing(dbus.Error{Name: name}), name)
		assert.True(t, remoteDesktopMissing(&dbus.Error{Name: name}), name)
	}
	assert.False(t, remoteDesktopMissing(dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"}))
	assert.False(t, remoteDesktopMissing(context.DeadlineExceeded))
}

// stalledBus answers no method call until the caller gives up on it, and
// counts the calls that reached it.
type stalledBus struct {
	dbus.BusObject
	calls *atomic.Int32
}

func (b stalledBus) CallWithContext(ctx context.Context, method string, _ dbus.Flags, _ ...any) *dbus.Call {
	if b.calls != nil {
		b.calls.Add(1)
	}
	<-ctx.Done()
	return &dbus.Call{Method: method, Err: ctx.Err()}
}

// recoveringBus stalls while stalled is set and otherwise answers at once,
// recording the method and arguments of every answered call.
type recoveringBus struct {
	dbus.BusObject
	stalled atomic.Bool
	mu      sync.Mutex
	calls   []string
}

func (b *recoveringBus) CallWithContext(ctx context.Context, method string, _ dbus.Flags, args ...any) *dbus.Call {
	if b.stalled.Load() {
		<-ctx.Done()
		return &dbus.Call{Method: method, Err: ctx.Err()}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	// The first two arguments are the session path and the options.
	b.calls = append(b.calls, fmt.Sprint(method, args[2:]))
	return &dbus.Call{Method: method}
}

func (b *recoveringBus) answered() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.calls)
}

// An input event to a portal that never answers must fail after a bounded
// wait instead of blocking its caller.
func TestNotifyGivesUpOnAStalledPortal(t *testing.T) {
	s := &Session{obj: stalledBus{}, devices: DeviceKeyboard, closed: make(chan struct{})}
	t.Cleanup(func() { close(s.closed) })

	errc := make(chan error, 1)
	go func() { errc <- s.KeyCode(30, false) }()
	select {
	case err := <-errc:
		assert.ErrorIs(t, err, context.DeadlineExceeded, "a stalled call ends on its deadline")
	case <-time.After(notifyWait + 5*time.Second):
		t.Fatal("input event to a stalled portal did not return")
	}
}

// Once one input event ran out its wait, the events right after it fail at
// once, so releasing several held keys on a stalled portal waits once rather
// than once per key.
func TestNotifyFailsFastWhileThePortalIsStalled(t *testing.T) {
	var calls atomic.Int32
	s := &Session{obj: stalledBus{calls: &calls}, devices: DeviceKeyboard | DevicePointer, closed: make(chan struct{})}
	t.Cleanup(func() { close(s.closed) })

	require.ErrorIs(t, s.KeyCode(30, false), context.DeadlineExceeded, "the first event waits out its deadline")

	assert.ErrorIs(t, s.KeyCode(31, false), ErrPortalStalled, "an event right after a stall must fail at once")
	assert.ErrorIs(t, s.PointerButton(272, false), ErrPortalStalled, "every input device shares the stall")
	assert.Equal(t, int32(1), calls.Load(), "events during a stall must not reach the portal")
}

// A release refused during a stall is sent again once the stall is over, so
// the key does not stay down on the desktop.
func TestReleaseRefusedDuringAStallIsResent(t *testing.T) {
	bus := &recoveringBus{}
	bus.stalled.Store(true)
	s := &Session{obj: bus, devices: DeviceKeyboard | DevicePointer, closed: make(chan struct{})}
	t.Cleanup(func() { close(s.closed) })

	require.ErrorIs(t, s.PointerMotionAbsolute(1, 1), context.DeadlineExceeded, "the stall starts")
	bus.stalled.Store(false)
	require.ErrorIs(t, s.KeyCode(30, false), ErrPortalStalled, "a release during the stall fails at once")
	require.ErrorIs(t, s.PointerButton(272, false), ErrPortalStalled)

	require.Eventually(t, func() bool { return len(bus.answered()) == 2 }, notifyWait+5*time.Second, 50*time.Millisecond,
		"both releases must be resent after the stall")
	assert.ElementsMatch(t, []string{ifaceRemote + "NotifyKeyboardKeycode[30 0]", ifaceRemote + "NotifyPointerButton[272 0]"}, bus.answered(),
		"the resent events must be the releases")
}

// A press after a refused release supersedes it: resending the release would
// let go of a key the viewer is holding again.
func TestPressSupersedesAPendingRelease(t *testing.T) {
	bus := &recoveringBus{}
	bus.stalled.Store(true)
	s := &Session{obj: bus, devices: DeviceKeyboard, closed: make(chan struct{})}
	t.Cleanup(func() { close(s.closed) })

	require.ErrorIs(t, s.KeyCode(29, true), context.DeadlineExceeded, "the stall starts")
	bus.stalled.Store(false)
	require.ErrorIs(t, s.KeyCode(30, false), ErrPortalStalled)
	require.ErrorIs(t, s.KeyCode(30, true), ErrPortalStalled)

	time.Sleep(notifyWait + 500*time.Millisecond)
	assert.Empty(t, bus.answered(), "the superseded release must not be resent")
}

// A press that comes in while kept releases are being resent still supersedes
// its release: the resend picks the release up only after the press is done,
// and by then the press has dropped it.
func TestPressDuringResendSupersedesTheRelease(t *testing.T) {
	bus := &recoveringBus{}
	s := &Session{obj: bus, devices: DeviceKeyboard, closed: make(chan struct{})}
	t.Cleanup(func() { close(s.closed) })
	key := pendingRelease{method: "NotifyKeyboardKeycode", code: 30}
	s.pendingReleases = map[pendingRelease]uint32{key: DeviceKeyboard}
	s.flushScheduled = true

	// Hold the press lock as a press in progress would, start the resend, and
	// let the press drop the release before it lets go.
	s.pressMu.Lock()
	flushed := make(chan struct{})
	go func() {
		s.flushReleases()
		close(flushed)
	}()
	require.Eventually(t, func() bool {
		s.stallMu.Lock()
		defer s.stallMu.Unlock()
		return !s.flushScheduled
	}, time.Second, time.Millisecond, "the resend must have taken its snapshot")
	s.dropPendingRelease(key)
	s.pressMu.Unlock()

	select {
	case <-flushed:
	case <-time.After(5 * time.Second):
		t.Fatal("resend did not finish")
	}
	assert.Empty(t, bus.answered(), "a release superseded during the resend must not be sent")
}

// refusingBus fails every method call, as a portal lacking the interface does.
type refusingBus struct{ dbus.BusObject }

func (refusingBus) CallWithContext(ctx context.Context, method string, _ dbus.Flags, _ ...any) *dbus.Call {
	if err := ctx.Err(); err != nil {
		return &dbus.Call{Method: method, Err: err}
	}
	return &dbus.Call{Method: method, Err: dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownMethod"}}
}

// A portal without the clipboard interface still shares screen and input. Only
// an ended context stops the session setup.
func TestRequestClipboardRefusalIsNotFatal(t *testing.T) {
	s := &Session{obj: refusingBus{}}
	assert.NoError(t, s.requestClipboard(context.Background()), "no clipboard portal must not end the session")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.ErrorIs(t, s.requestClipboard(ctx), context.Canceled)
}

// The pre-authorization is removed again, also when the context that set it up
// has ended by then.
func TestPreAuthorizationIsRevoked(t *testing.T) {
	store := &recordingStore{}
	ctx, cancel := context.WithCancel(context.Background())
	revoke := preAuthorize(ctx, store, "app", true)
	cancel()
	revoke()
	assert.Equal(t, []string{ifacePermissionStore + "SetPermission", ifacePermissionStore + "DeletePermission"}, store.calls)
}

// recordingStore records the calls made with a live context.
type recordingStore struct {
	dbus.BusObject
	calls []string
}

func (r *recordingStore) CallWithContext(ctx context.Context, method string, _ dbus.Flags, _ ...any) *dbus.Call {
	if err := ctx.Err(); err != nil {
		return &dbus.Call{Method: method, Err: err}
	}
	r.calls = append(r.calls, method)
	return &dbus.Call{Method: method}
}

// Text offered to the desktop is what a later viewer reads, not the text the
// desktop held before.
func TestSetClipboardReplacesTheCachedText(t *testing.T) {
	bus := &recoveringBus{}
	s := &Session{obj: bus, clipboard: true}
	require.True(t, s.storeRemoteClipboard(s.nextClipGen(), "old"))

	require.NoError(t, s.SetClipboard("new"))
	assert.Equal(t, "new", s.Clipboard())
}

// The portal's signal for our own offer must not count as a desktop change, or
// it would discard the offered text when it arrives before the reply.
func TestOwnSelectionSignalKeepsTheOfferedText(t *testing.T) {
	sig := func(owner bool) *dbus.Signal {
		return &dbus.Signal{Body: []any{dbus.ObjectPath("/s/1"), map[string]dbus.Variant{"session_is_owner": dbus.MakeVariant(owner)}}}
	}
	assert.True(t, ownSelection(sig(true)))
	assert.False(t, ownSelection(sig(false)))
	assert.False(t, ownSelection(&dbus.Signal{}))
}

// Offering text to a portal that never answers must fail after a bounded wait.
func TestSetClipboardGivesUpOnAStalledPortal(t *testing.T) {
	s := &Session{obj: stalledBus{}, clipboard: true}
	errc := make(chan error, 1)
	go func() { errc <- s.SetClipboard("text") }()
	select {
	case err := <-errc:
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(notifyWait + 5*time.Second):
		t.Fatal("SetClipboard on a stalled portal did not return")
	}
	assert.Empty(t, s.Clipboard(), "text the portal never took must not be cached")
}

func TestPickCursorModeHonoursTheContext(t *testing.T) {
	s := &Session{obj: stalledBus{}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.Equal(t, cursorEmbedded, s.pickCursorMode(ctx))
}

// hookBus runs a hook while a method call is in flight.
type hookBus struct {
	dbus.BusObject
	during func()
}

func (h *hookBus) CallWithContext(_ context.Context, method string, _ dbus.Flags, _ ...any) *dbus.Call {
	h.during()
	return &dbus.Call{Method: method}
}

// A desktop change announced while our offer is in flight, followed by the
// signal for our own offer, leaves the offer as the clipboard: it took over last.
func TestOwnSelectionAfterAnInFlightChangeKeepsTheOffer(t *testing.T) {
	changed := func(owner bool) *dbus.Signal {
		return &dbus.Signal{
			Name: ifaceClipboard + "SelectionOwnerChanged",
			Body: []any{dbus.ObjectPath("/s/1"), map[string]dbus.Variant{"session_is_owner": dbus.MakeVariant(owner)}},
		}
	}
	bus := &hookBus{}
	s := &Session{obj: bus, clipboard: true, path: "/s/1"}
	require.True(t, s.storeRemoteClipboard(s.nextClipGen(), "old"))
	bus.during = func() {
		sigs := make(chan *dbus.Signal, 2)
		sigs <- changed(false)
		sigs <- changed(true)
		close(sigs)
		s.dispatch(sigs)
	}

	require.NoError(t, s.SetClipboard("new"))
	assert.Equal(t, "new", s.Clipboard())
}
