//go:build linux && !android

package portal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	log "github.com/sirupsen/logrus"
)

const (
	portalName = "org.freedesktop.portal.Desktop"
	portalPath = "/org/freedesktop/portal/desktop"

	ifaceRemote    = "org.freedesktop.portal.RemoteDesktop."
	ifaceScreen    = "org.freedesktop.portal.ScreenCast."
	ifaceClipboard = "org.freedesktop.portal.Clipboard."
	ifaceRegistry  = "org.freedesktop.host.portal.Registry."

	permissionStoreName  = "org.freedesktop.impl.portal.PermissionStore"
	permissionStorePath  = "/org/freedesktop/impl/portal/PermissionStore"
	ifacePermissionStore = "org.freedesktop.impl.portal.PermissionStore."
	// kdeAuthorizedTable and kdeRemoteDesktopID are where KDE's portal looks
	// up apps allowed remote desktop access without asking.
	kdeAuthorizedTable = "kde-authorized"
	kdeRemoteDesktopID = "remote-desktop"
	ifaceRequest       = "org.freedesktop.portal.Request"
	ifaceSession       = "org.freedesktop.portal.Session"

	// Request.Response codes.
	responseSuccess   = uint32(0)
	responseCancelled = uint32(1)

	persistUntilRevoked = uint32(2)
	sourceMonitor       = uint32(1)
	cursorHidden        = uint32(1)
	cursorEmbedded      = uint32(2)
	cursorMetadata      = uint32(4)

	// closeWait bounds the portal's answer to Session.Close, so local cleanup
	// still runs when the portal stopped responding.
	closeWait = 2 * time.Second
	// notifyWait bounds the portal's answer to one input event. A call that
	// runs it out marks the portal stalled for as long again, during which
	// further input events fail at once, so a sequence of them, such as the
	// release of held input when a viewer disconnects, waits it out once
	// rather than once per event.
	notifyWait = 2 * time.Second

	// responseWait bounds how long the user has to answer the consent dialog.
	responseWait = 5 * time.Minute
	clipboardMax = 1 << 20
	clipboardIO  = 3 * time.Second
	textMime     = "text/plain;charset=utf-8"
	signalBuffer = 64
)

// Options configures a Session.
type Options struct {
	// TokenPath is where the restore token is kept, so a later start does not
	// show the consent dialog again. Empty disables persistence.
	TokenPath string
	// Clipboard asks for clipboard access together with the session.
	Clipboard bool
	// AppID, when set, is registered with the portal as the caller's
	// application ID before the session is created, so the portal and its
	// dialogs name the caller. It needs a matching <AppID>.desktop file in an
	// applications directory, or the portal rejects it.
	AppID string
	// PreAuthorize records AppID in KDE's remote desktop pre-authorization
	// for the duration of Start, so KDE skips its consent dialog. The entry
	// is removed before Start returns. When false, one left by an earlier run
	// is removed. Other desktops do not read the entry.
	PreAuthorize bool
}

// Session is one live RemoteDesktop portal session.
type Session struct {
	conn *dbus.Conn
	obj  dbus.BusObject

	// path is written once the portal created the session, while dispatch
	// and the clipboard handlers may already be reading it.
	pathMu sync.Mutex
	path   dbus.ObjectPath

	// stream is the first granted monitor and streams every granted one.
	// Both are set once during Start.
	stream         Stream
	streams        []Stream
	cursorMetadata bool
	devices        uint32
	clipboard      bool

	fdMu sync.Mutex
	fd   int

	closed    chan struct{}
	closeOnce sync.Once

	waitMu  sync.Mutex
	waiters map[dbus.ObjectPath]chan *dbus.Signal

	clipMu     sync.Mutex
	clipOffer  string
	clipRemote string
	// clipGen counts desktop clipboard changes, so a read started for an
	// older change cannot replace the text of a newer one.
	clipGen uint64

	// stalledUntil is when the stall marked by the last input event that ran
	// out notifyWait ends. pendingReleases holds the key and button releases
	// that got no answer during a stall, resent once it is over, so nothing
	// the viewer let go of stays down on the desktop.
	stallMu         sync.Mutex
	stalledUntil    time.Time
	pendingReleases map[pendingRelease]uint32
	flushScheduled  bool
	// pressMu orders presses and releases against the resend of kept
	// releases, so a release kept from before a press cannot reach the
	// desktop after it.
	pressMu sync.Mutex
}

// pendingRelease names a key or button release by its portal method and code.
type pendingRelease struct {
	method string
	code   int32
}

// Start creates a RemoteDesktop session on the caller's session bus, or a
// ScreenCast session without input devices when the desktop offers no remote
// desktop portal, shows the consent dialog unless a saved token is accepted,
// and returns once the user has answered. Cancelling ctx abandons the wait.
func Start(ctx context.Context, opts Options) (*Session, error) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, fmt.Errorf("connect to session bus: %w", err)
	}
	s := &Session{
		conn:    conn,
		obj:     conn.Object(portalName, portalPath),
		fd:      -1,
		closed:  make(chan struct{}),
		waiters: make(map[dbus.ObjectPath]chan *dbus.Signal),
	}
	if err := s.negotiate(ctx, opts); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Session) negotiate(ctx context.Context, opts Options) error {
	sigs := make(chan *dbus.Signal, signalBuffer)
	s.conn.Signal(sigs)
	for _, m := range []string{ifaceRequest, ifaceSession, strings.TrimSuffix(ifaceClipboard, ".")} {
		// Only the portal's own signals: any client on the session bus can
		// emit these interfaces on the predictable request paths.
		if err := s.conn.AddMatchSignal(dbus.WithMatchInterface(m), dbus.WithMatchSender(portalName)); err != nil {
			return fmt.Errorf("subscribe to %s: %w", m, err)
		}
	}
	go s.dispatch(sigs)
	s.registerAppID(ctx, opts.AppID)
	store := s.conn.Object(permissionStoreName, permissionStorePath)
	defer preAuthorize(ctx, store, opts.AppID, opts.PreAuthorize)()

	remote, err := s.remoteDesktopAvailable(ctx)
	if err != nil {
		return err
	}
	sessionIface := ifaceRemote
	if !remote {
		log.Infof("portal: the desktop offers no remote input portal, sharing the screen view-only")
		sessionIface = ifaceScreen
	}

	res, err := s.request(ctx, sessionIface+"CreateSession", func(o map[string]dbus.Variant) []any {
		o["session_handle_token"] = dbus.MakeVariant(token("session"))
		return []any{o}
	})
	if err != nil {
		return err
	}
	handle, ok := res["session_handle"].Value().(string)
	if !ok {
		return errors.New("portal returned no session handle")
	}
	s.setPath(dbus.ObjectPath(handle))

	saved := loadToken(opts.TokenPath)
	if remote {
		if err := s.selectInput(ctx, opts.Clipboard, saved); err != nil {
			return err
		}
	}
	if err := s.selectScreen(ctx, !remote, saved); err != nil {
		return err
	}

	log.Infof("portal: starting session (saved token: %v), waiting for the user if a dialog is shown", saved != "")
	res, err = s.request(ctx, sessionIface+"Start", func(o map[string]dbus.Variant) []any {
		return []any{s.sessionPath(), "", o}
	})
	if err != nil {
		return err
	}
	start, err := parseStartResults(res)
	if err != nil {
		return fmt.Errorf("portal start response: %w", err)
	}
	s.streams, s.devices, s.clipboard = start.streams, start.devices, start.clipboardEnabled
	s.stream = start.streams[0]
	if err := saveToken(opts.TokenPath, start.restoreToken); err != nil {
		log.Warnf("portal: could not save the restore token, the next start will ask again: %v", err)
	}

	fd, err := s.OpenPipeWireFD(ctx)
	if err != nil {
		return err
	}
	s.fd = fd
	log.Infof("portal: session ready, %d stream(s), node %d, devices %#x, clipboard %v",
		len(s.streams), s.stream.NodeID, s.devices, s.clipboard)
	return nil
}

// remoteDesktopAvailable reports whether the desktop's portal offers remote
// input. Portals such as those of wlroots compositors and Hyprland offer screen
// sharing only. A failure other than the interface being absent is returned,
// so it ends the start instead of making the session view-only.
func (s *Session) remoteDesktopAvailable(ctx context.Context) (bool, error) {
	var v dbus.Variant
	err := s.obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0,
		strings.TrimSuffix(ifaceRemote, "."), "version").Store(&v)
	if err == nil {
		return true, nil
	}
	if remoteDesktopMissing(err) {
		log.Debugf("portal: remote desktop interface unavailable: %v", err)
		return false, nil
	}
	return false, fmt.Errorf("query remote desktop portal: %w", err)
}

// remoteDesktopMissing reports whether err is the bus saying the portal has no
// such interface or property.
func remoteDesktopMissing(err error) bool {
	var name string
	var dbusErr dbus.Error
	var dbusErrPtr *dbus.Error
	switch {
	case errors.As(err, &dbusErr):
		name = dbusErr.Name
	case errors.As(err, &dbusErrPtr):
		name = dbusErrPtr.Name
	default:
		return false
	}
	switch name {
	case "org.freedesktop.DBus.Error.UnknownInterface",
		"org.freedesktop.DBus.Error.UnknownProperty",
		"org.freedesktop.DBus.Error.InvalidArgs":
		return true
	default:
		return false
	}
}

// selectInput asks for keyboard, pointer and optionally clipboard access on a
// remote desktop session, offering the saved restore token.
func (s *Session) selectInput(ctx context.Context, clipboard bool, saved string) error {
	if clipboard {
		if err := s.requestClipboard(ctx); err != nil {
			return err
		}
	}
	_, err := s.request(ctx, ifaceRemote+"SelectDevices", func(o map[string]dbus.Variant) []any {
		o["types"] = dbus.MakeVariant(DeviceKeyboard | DevicePointer)
		withRestoreToken(o, saved)
		return []any{s.sessionPath(), o}
	})
	return err
}

// requestClipboard asks for clipboard access. Portals without the clipboard
// interface still share screen and input, so only an ended ctx is an error.
func (s *Session) requestClipboard(ctx context.Context) error {
	err := s.obj.CallWithContext(ctx, ifaceClipboard+"RequestClipboard", 0, s.sessionPath(), map[string]dbus.Variant{}).Err
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("request clipboard: %w", ctx.Err())
	}
	log.Infof("portal: clipboard unavailable, continuing without it: %v", err)
	return nil
}

// selectScreen picks the monitor to share. A screen cast session carries the
// restore token here, since it has no device selection to carry it.
func (s *Session) selectScreen(ctx context.Context, screenOnly bool, saved string) error {
	mode := s.pickCursorMode(ctx)
	s.cursorMetadata = mode == cursorMetadata
	log.Debugf("portal: cursor mode %d", mode)
	_, err := s.request(ctx, ifaceScreen+"SelectSources", func(o map[string]dbus.Variant) []any {
		o["types"] = dbus.MakeVariant(sourceMonitor)
		// Every monitor under one consent, so the viewer can switch between
		// them without another dialog.
		o["multiple"] = dbus.MakeVariant(true)
		o["cursor_mode"] = dbus.MakeVariant(mode)
		if screenOnly {
			withRestoreToken(o, saved)
		}
		return []any{s.sessionPath(), o}
	})
	return err
}

// withRestoreToken asks the portal to keep the grant until revoked and offers
// the saved token, if any.
func withRestoreToken(o map[string]dbus.Variant, saved string) {
	o["persist_mode"] = dbus.MakeVariant(persistUntilRevoked)
	if saved != "" {
		o["restore_token"] = dbus.MakeVariant(saved)
	}
}

// pickCursorMode asks for the cursor delivered as stream metadata, so the
// picture carries no pointer and the server decides whether to draw it. A
// portal that cannot do that gets the embedded cursor instead.
func (s *Session) pickCursorMode(ctx context.Context) uint32 {
	ctx, cancel := context.WithTimeout(ctx, notifyWait)
	defer cancel()
	var v dbus.Variant
	err := s.obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0,
		strings.TrimSuffix(ifaceScreen, "."), "AvailableCursorModes").Store(&v)
	if err != nil {
		log.Debugf("portal: read available cursor modes: %v", err)
		return cursorEmbedded
	}
	avail, _ := v.Value().(uint32)
	return chooseCursorMode(avail)
}

// chooseCursorMode picks from the portal's AvailableCursorModes bitmask.
func chooseCursorMode(avail uint32) uint32 {
	switch {
	case avail&cursorMetadata != 0:
		return cursorMetadata
	case avail&cursorEmbedded != 0:
		return cursorEmbedded
	default:
		return cursorHidden
	}
}

// CursorMetadata reports whether the portal delivers the cursor as stream
// metadata rather than drawn into the picture.
func (s *Session) CursorMetadata() bool { return s.cursorMetadata }

// request calls a portal method that answers through a Request object and
// waits for that answer. The response path is predictable from the caller's
// unique name and the handle token, so the waiter is registered before the
// call to rule out losing a fast answer.
func (s *Session) request(ctx context.Context, method string, args func(map[string]dbus.Variant) []any) (map[string]dbus.Variant, error) {
	tok := token("req")
	sender := strings.ReplaceAll(strings.TrimPrefix(s.conn.Names()[0], ":"), ".", "_")
	path := dbus.ObjectPath("/org/freedesktop/portal/desktop/request/" + sender + "/" + tok)

	wait := make(chan *dbus.Signal, 1)
	s.waitMu.Lock()
	s.waiters[path] = wait
	s.waitMu.Unlock()
	defer func() {
		s.waitMu.Lock()
		delete(s.waiters, path)
		s.waitMu.Unlock()
	}()

	opts := map[string]dbus.Variant{"handle_token": dbus.MakeVariant(tok)}
	if err := s.obj.CallWithContext(ctx, method, 0, args(opts)...).Err; err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}

	select {
	case sig := <-wait:
		return parseResponse(method, sig.Body)
	case <-s.closed:
		return nil, fmt.Errorf("%s: session closed", method)
	case <-time.After(responseWait):
		return nil, fmt.Errorf("%s: no answer from the user in %s", method, responseWait)
	case <-ctx.Done():
		return nil, fmt.Errorf("%s: %w", method, ctx.Err())
	}
}

// parseResponse reads the (code, results) body of a Request.Response signal.
func parseResponse(method string, body []any) (map[string]dbus.Variant, error) {
	if len(body) < 2 {
		return nil, fmt.Errorf("%s: malformed response with %d values", method, len(body))
	}
	code, ok := body[0].(uint32)
	if !ok {
		return nil, fmt.Errorf("%s: malformed response", method)
	}
	switch code {
	case responseSuccess:
	case responseCancelled:
		return nil, fmt.Errorf("%s: the user cancelled the request", method)
	default:
		// GNOME answers this way when Mutter refuses new sessions, which it
		// does while the screen is locked or a previous session is closing.
		return nil, fmt.Errorf("%s: the desktop refused the request (code %d); the screen may be locked or a previous session still closing", method, code)
	}
	res, ok := body[1].(map[string]dbus.Variant)
	if !ok {
		return nil, fmt.Errorf("%s: malformed results of type %T", method, body[1])
	}
	return res, nil
}

func (s *Session) dispatch(sigs <-chan *dbus.Signal) {
	for sig := range sigs {
		switch sig.Name {
		case ifaceRequest + ".Response":
			s.waitMu.Lock()
			w := s.waiters[sig.Path]
			s.waitMu.Unlock()
			if w != nil {
				select {
				case w <- sig:
				default:
				}
			}
		case ifaceSession + ".Closed":
			if sig.Path == s.sessionPath() {
				s.markClosed()
			}
		case ifaceClipboard + "SelectionTransfer":
			go s.serveClipboard(sig)
		case ifaceClipboard + "SelectionOwnerChanged":
			if ownSelection(sig) {
				s.keepOwnSelection(sig)
				continue
			}
			go s.readRemoteClipboard(sig, s.nextClipGen())
		}
	}
}

// ownSelection reports whether a SelectionOwnerChanged signal announces the
// session's own offer.
func ownSelection(sig *dbus.Signal) bool {
	if len(sig.Body) < 2 {
		return false
	}
	opts, _ := sig.Body[1].(map[string]dbus.Variant)
	owner, _ := opts["session_is_owner"].Value().(bool)
	return owner
}

// keepOwnSelection makes the offered text the clipboard once the portal reports
// the session as owner, overtaking any change announced before that.
func (s *Session) keepOwnSelection(sig *dbus.Signal) {
	if session, _ := sig.Body[0].(dbus.ObjectPath); session != s.sessionPath() {
		return
	}
	s.clipMu.Lock()
	defer s.clipMu.Unlock()
	s.clipGen++
	s.clipRemote = s.clipOffer
}

// registerAppID tells the portal which application this connection belongs
// to. Host processes are otherwise anonymous to xdg-desktop-portal 1.19 and
// later, and dialogs call them an unidentifiable application. Older portals
// lack the registry, and a failure only loses the name, so neither is fatal.
func (s *Session) registerAppID(ctx context.Context, appID string) {
	if appID == "" {
		return
	}
	err := s.obj.CallWithContext(ctx, ifaceRegistry+"Register", 0, appID, map[string]dbus.Variant{}).Err
	if err != nil {
		log.Infof("portal: could not register app ID %s, dialogs will not name it: %v", appID, err)
		return
	}
	log.Debugf("portal: registered app ID %s", appID)
}

// preAuthorize adds or removes AppID in the permission store table KDE's portal
// consults before it shows the remote desktop dialog, and returns a function
// that removes an added entry again.
func preAuthorize(ctx context.Context, store dbus.BusObject, appID string, allow bool) (revoke func()) {
	if appID == "" {
		return func() {}
	}
	setPreAuthorization(ctx, store, appID, allow)
	if !allow {
		return func() {}
	}
	return func() {
		// Not ctx: the entry has to go also when the start was cancelled.
		ctx, cancel := context.WithTimeout(context.Background(), closeWait)
		defer cancel()
		setPreAuthorization(ctx, store, appID, false)
	}
}

// setPreAuthorization writes or deletes the entry. A failure only affects the
// dialog, so it is logged and not returned.
func setPreAuthorization(ctx context.Context, store dbus.BusObject, appID string, allow bool) {
	var err error
	if allow {
		err = store.CallWithContext(ctx, ifacePermissionStore+"SetPermission", 0,
			kdeAuthorizedTable, true, kdeRemoteDesktopID, appID, []string{"yes"}).Err
	} else {
		err = store.CallWithContext(ctx, ifacePermissionStore+"DeletePermission", 0,
			kdeAuthorizedTable, kdeRemoteDesktopID, appID).Err
	}
	if err != nil {
		log.Debugf("portal: update remote desktop pre-authorization for %s (allow %v): %v", appID, allow, err)
		return
	}
	log.Debugf("portal: remote desktop pre-authorization for %s set to %v", appID, allow)
}

func (s *Session) setPath(p dbus.ObjectPath) {
	s.pathMu.Lock()
	s.path = p
	s.pathMu.Unlock()
}

// sessionPath returns the portal's session handle, empty before it exists.
func (s *Session) sessionPath() dbus.ObjectPath {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()
	return s.path
}

func (s *Session) markClosed() {
	s.closeOnce.Do(func() { close(s.closed) })
}

// Stream returns the first monitor stream the session grants.
func (s *Session) Stream() Stream { return s.stream }

// Streams returns every monitor stream the session grants.
func (s *Session) Streams() []Stream { return slices.Clone(s.streams) }

// OpenPipeWireFD asks the portal for a new PipeWire socket scoped to the
// session's streams. The caller owns the descriptor.
func (s *Session) OpenPipeWireFD(ctx context.Context) (int, error) {
	var fd dbus.UnixFD
	if err := s.obj.CallWithContext(ctx, ifaceScreen+"OpenPipeWireRemote", 0, s.sessionPath(), map[string]dbus.Variant{}).Store(&fd); err != nil {
		return -1, fmt.Errorf("open pipewire remote: %w", err)
	}
	return int(fd), nil
}

// Devices returns the device types the user allowed.
func (s *Session) Devices() uint32 { return s.devices }

// ClipboardEnabled reports whether the user allowed clipboard access.
func (s *Session) ClipboardEnabled() bool { return s.clipboard }

// Closed is closed when the portal ends the session, for instance because the
// screen was locked or the user revoked it.
func (s *Session) Closed() <-chan struct{} { return s.closed }

// TakePipeWireFD hands over the descriptor of the PipeWire socket scoped to the
// session's stream. The caller owns it. It returns -1 after the first call.
func (s *Session) TakePipeWireFD() int {
	s.fdMu.Lock()
	defer s.fdMu.Unlock()
	fd := s.fd
	s.fd = -1
	return fd
}

// Close ends the session and releases the bus connection. Safe to call twice.
func (s *Session) Close() {
	s.markClosed()
	if p := s.sessionPath(); p != "" {
		ctx, cancel := context.WithTimeout(context.Background(), closeWait)
		if err := s.conn.Object(portalName, p).CallWithContext(ctx, ifaceSession+".Close", 0).Err; err != nil {
			log.Debugf("portal: close session: %v", err)
		}
		cancel()
	}
	if fd := s.TakePipeWireFD(); fd >= 0 {
		_ = os.NewFile(uintptr(fd), "pipewire-remote").Close()
	}
	_ = s.conn.Close()
}

func (s *Session) notify(device uint32, method string, args ...any) error {
	if s.devices&device == 0 {
		return ErrDeviceNotGranted
	}
	select {
	case <-s.closed:
		return errors.New("portal: session closed")
	default:
	}
	if s.stalled() {
		return fmt.Errorf("%s: %w", method, ErrPortalStalled)
	}
	all := append([]any{s.sessionPath(), map[string]dbus.Variant{}}, args...)
	ctx, cancel := context.WithTimeout(context.Background(), notifyWait)
	defer cancel()
	if err := s.obj.CallWithContext(ctx, ifaceRemote+method, 0, all...).Err; err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			log.Debugf("portal: no answer to %s within %s, failing input events for as long", method, notifyWait)
			s.markStalled()
		}
		return fmt.Errorf("%s: %w", method, err)
	}
	return nil
}

// stalled reports whether an input event ran out notifyWait less than
// notifyWait ago.
func (s *Session) stalled() bool {
	s.stallMu.Lock()
	defer s.stallMu.Unlock()
	return time.Now().Before(s.stalledUntil)
}

func (s *Session) markStalled() {
	s.stallMu.Lock()
	defer s.stallMu.Unlock()
	s.stalledUntil = time.Now().Add(notifyWait)
}

// PointerMotionAbsolute moves the pointer to x, y in the first stream's
// coordinates.
func (s *Session) PointerMotionAbsolute(x, y float64) error {
	return s.PointerMotionAbsoluteOn(s.stream.NodeID, x, y)
}

// PointerMotionAbsoluteOn moves the pointer to x, y in the coordinates of the
// stream with the given node.
func (s *Session) PointerMotionAbsoluteOn(node uint32, x, y float64) error {
	return s.notify(DevicePointer, "NotifyPointerMotionAbsolute", node, x, y)
}

// PointerButton presses or releases a Linux input event button code.
func (s *Session) PointerButton(button int32, down bool) error {
	return s.notifyPress(DevicePointer, "NotifyPointerButton", button, down)
}

// PointerScroll scrolls by whole wheel steps, positive down.
func (s *Session) PointerScroll(steps int32) error {
	const axisVertical = uint32(0)
	return s.notify(DevicePointer, "NotifyPointerAxisDiscrete", axisVertical, steps)
}

// KeyCode presses or releases a Linux input event key code.
func (s *Session) KeyCode(code int32, down bool) error {
	return s.notifyPress(DeviceKeyboard, "NotifyKeyboardKeycode", code, down)
}

// KeySym presses or releases an X11 keysym.
func (s *Session) KeySym(sym int32, down bool) error {
	return s.notifyPress(DeviceKeyboard, "NotifyKeyboardKeysym", sym, down)
}

// notifyPress sends a key or button press or release. A release that gets no
// answer because the portal is stalled is kept and sent again once the stall
// is over; a later press of the same key supersedes it.
func (s *Session) notifyPress(device uint32, method string, code int32, down bool) error {
	s.pressMu.Lock()
	defer s.pressMu.Unlock()
	return s.notifyPressLocked(device, method, code, down)
}

// notifyPressLocked is notifyPress for a caller that holds pressMu.
func (s *Session) notifyPressLocked(device uint32, method string, code int32, down bool) error {
	key := pendingRelease{method: method, code: code}
	if down {
		s.dropPendingRelease(key)
	}
	err := s.notify(device, method, code, state(down))
	if !down && (errors.Is(err, ErrPortalStalled) || errors.Is(err, context.DeadlineExceeded)) {
		s.queueRelease(key, device)
	}
	return err
}

func (s *Session) dropPendingRelease(key pendingRelease) {
	s.stallMu.Lock()
	defer s.stallMu.Unlock()
	delete(s.pendingReleases, key)
}

// queueRelease keeps a release for resending and schedules the resend for the
// end of the stall.
func (s *Session) queueRelease(key pendingRelease, device uint32) {
	s.stallMu.Lock()
	defer s.stallMu.Unlock()
	if s.pendingReleases == nil {
		s.pendingReleases = make(map[pendingRelease]uint32)
	}
	s.pendingReleases[key] = device
	if s.flushScheduled {
		return
	}
	s.flushScheduled = true
	time.AfterFunc(time.Until(s.stalledUntil), s.flushReleases)
}

// flushReleases resends the releases kept during a stall. One that meets a new
// stall is kept again by notifyPressLocked. Each release is taken from the
// pending set only while pressMu is held, so a press that came in meanwhile
// has already dropped it.
func (s *Session) flushReleases() {
	s.stallMu.Lock()
	keys := make([]pendingRelease, 0, len(s.pendingReleases))
	for key := range s.pendingReleases {
		keys = append(keys, key)
	}
	s.flushScheduled = false
	s.stallMu.Unlock()

	for _, key := range keys {
		select {
		case <-s.closed:
			return
		default:
		}
		s.resendRelease(key)
	}
}

// resendRelease sends one kept release, unless a press has superseded it.
func (s *Session) resendRelease(key pendingRelease) {
	s.pressMu.Lock()
	defer s.pressMu.Unlock()

	s.stallMu.Lock()
	device, ok := s.pendingReleases[key]
	delete(s.pendingReleases, key)
	s.stallMu.Unlock()
	if !ok {
		return
	}
	if err := s.notifyPressLocked(device, key.method, key.code, false); err != nil {
		log.Debugf("portal: resend %s release of %d: %v", key.method, key.code, err)
	}
}

func state(down bool) uint32 {
	if down {
		return 1
	}
	return 0
}

// SetClipboard offers text to the desktop. The text is delivered when an
// application pastes it.
func (s *Session) SetClipboard(text string) error {
	if !s.clipboard {
		return errors.New("portal: clipboard access was not granted")
	}
	s.clipMu.Lock()
	s.clipOffer = text
	s.clipMu.Unlock()
	// Numbered before the call, so a desktop change during it still wins.
	gen := s.nextClipGen()
	offer := map[string]dbus.Variant{"mime_types": dbus.MakeVariant([]string{textMime})}
	ctx, cancel := context.WithTimeout(context.Background(), notifyWait)
	defer cancel()
	if err := s.obj.CallWithContext(ctx, ifaceClipboard+"SetSelection", 0, s.sessionPath(), offer).Err; err != nil {
		return fmt.Errorf("set selection: %w", err)
	}
	s.storeRemoteClipboard(gen, text)
	log.Debugf("portal: offered %d bytes of text to the desktop clipboard", len(text))
	return nil
}

// Clipboard returns the desktop clipboard's text as last read or set with
// SetClipboard, or "".
func (s *Session) Clipboard() string {
	s.clipMu.Lock()
	defer s.clipMu.Unlock()
	return s.clipRemote
}

func (s *Session) serveClipboard(sig *dbus.Signal) {
	if len(sig.Body) < 3 {
		return
	}
	session, _ := sig.Body[0].(dbus.ObjectPath)
	mime, _ := sig.Body[1].(string)
	serial, ok := sig.Body[2].(uint32)
	if !ok || session != s.sessionPath() {
		return
	}
	log.Debugf("portal: desktop asked for the offered clipboard as %q (serial %d)", mime, serial)
	s.clipMu.Lock()
	text := s.clipOffer
	s.clipMu.Unlock()

	var fd dbus.UnixFD
	if err := s.obj.Call(ifaceClipboard+"SelectionWrite", 0, s.sessionPath(), serial).Store(&fd); err != nil {
		log.Debugf("portal: clipboard write: %v", err)
		return
	}
	f, err := pipeFile(int(fd), "clipboard-write")
	if err != nil {
		log.Debugf("portal: clipboard write: %v", err)
		return
	}
	_ = f.SetWriteDeadline(time.Now().Add(clipboardIO))
	_, werr := f.WriteString(text)
	_ = f.Close()
	if werr != nil {
		log.Debugf("portal: clipboard write: %v", werr)
	}
	if err := s.obj.Call(ifaceClipboard+"SelectionWriteDone", 0, s.sessionPath(), serial, werr == nil).Err; err != nil {
		log.Debugf("portal: clipboard write done: %v", err)
	}
}

// nextClipGen records a desktop clipboard change and returns its number.
func (s *Session) nextClipGen() uint64 {
	s.clipMu.Lock()
	defer s.clipMu.Unlock()
	s.clipGen++
	return s.clipGen
}

// storeRemoteClipboard keeps text read for change gen unless a newer change
// has arrived since, and reports whether it did.
func (s *Session) storeRemoteClipboard(gen uint64, text string) bool {
	s.clipMu.Lock()
	defer s.clipMu.Unlock()
	if gen != s.clipGen {
		return false
	}
	s.clipRemote = text
	return true
}

func (s *Session) readRemoteClipboard(sig *dbus.Signal, gen uint64) {
	if len(sig.Body) < 2 {
		return
	}
	session, _ := sig.Body[0].(dbus.ObjectPath)
	opts, _ := sig.Body[1].(map[string]dbus.Variant)
	if session != s.sessionPath() {
		return
	}
	mimes, _ := opts["mime_types"].Value().([]string)
	log.Debugf("portal: desktop clipboard changed (types %v)", mimes)
	mime := pickTextMime(mimes)
	if mime == "" {
		return
	}

	var fd dbus.UnixFD
	if err := s.obj.Call(ifaceClipboard+"SelectionRead", 0, s.sessionPath(), mime).Store(&fd); err != nil {
		log.Debugf("portal: clipboard read: %v", err)
		return
	}
	f, err := pipeFile(int(fd), "clipboard-read")
	if err != nil {
		log.Debugf("portal: clipboard read: %v", err)
		return
	}
	defer f.Close()
	_ = f.SetReadDeadline(time.Now().Add(clipboardIO))
	b, err := io.ReadAll(io.LimitReader(f, clipboardMax))
	if err != nil {
		log.Debugf("portal: clipboard read: %v", err)
		return
	}
	if !s.storeRemoteClipboard(gen, string(b)) {
		log.Debugf("portal: dropped a desktop clipboard read overtaken by a newer change")
		return
	}
	log.Debugf("portal: read %d bytes of %s from the desktop clipboard", len(b), mime)
}

// pickTextMime chooses the plain-text type to read, preferring UTF-8.
func pickTextMime(mimes []string) string {
	for _, want := range []string{textMime, "text/plain"} {
		for _, m := range mimes {
			if m == want {
				return m
			}
		}
	}
	return ""
}

var tokenSeq struct {
	sync.Mutex
	n int
}

// token returns a handle token unique within this process.
func token(kind string) string {
	tokenSeq.Lock()
	defer tokenSeq.Unlock()
	tokenSeq.n++
	return fmt.Sprintf("netbird_%s_%d", kind, tokenSeq.n)
}
