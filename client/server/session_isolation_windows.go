package server

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"

	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

const (
	wtsNoActiveSession = 0xFFFFFFFF
	wtsServicesSession = 0
	// wtsCurrentServer is WTS_CURRENT_SERVER_HANDLE, which x/sys/windows does not export.
	wtsCurrentServer = windows.Handle(0)

	wmWTSSessionChange   = 0x02B1
	wmQuit               = 0x0012
	notifyForAllSessions = 1
	// hwndMessage is HWND_MESSAGE, the parent of a message-only window.
	hwndMessage = ^uintptr(2)
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	wtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")
	advapi32 = windows.NewLazySystemDLL("advapi32.dll")

	procAdjustTokenPrivileges = advapi32.NewProc("AdjustTokenPrivileges")

	procRegisterClassExW                   = user32.NewProc("RegisterClassExW")
	procCreateWindowExW                    = user32.NewProc("CreateWindowExW")
	procDestroyWindow                      = user32.NewProc("DestroyWindow")
	procDefWindowProcW                     = user32.NewProc("DefWindowProcW")
	procGetMessageW                        = user32.NewProc("GetMessageW")
	procDispatchMessageW                   = user32.NewProc("DispatchMessageW")
	procPostThreadMessageW                 = user32.NewProc("PostThreadMessageW")
	procWTSRegisterSessionNotificationEx   = wtsapi32.NewProc("WTSRegisterSessionNotificationEx")
	procWTSUnRegisterSessionNotificationEx = wtsapi32.NewProc("WTSUnRegisterSessionNotificationEx")
)

var errTCBUnavailable = errors.New("SeTcbPrivilege could not be enabled")

// wtsObserver reads the interactive sessions through the WTS API. Reading a
// session's user token needs SeTcbPrivilege, which only the LocalSystem
// service holds; it is enabled once when the observer is created.
type wtsObserver struct {
	tcbErr error
}

func newConsoleObserver() consoleObserver {
	if !runningAsService() {
		log.Warnf("session isolation needs the LocalSystem service, not running it")
		return nil
	}
	o := &wtsObserver{}
	if err := enableTCB(); err != nil {
		log.Errorf("session isolation: enable SeTcbPrivilege, owned profiles will not stay connected: %v", err)
		o.tcbErr = fmt.Errorf("%w: %v", errTCBUnavailable, err)
	}
	return o
}

func (o *wtsObserver) observe() (consoleState, error) {
	if o.tcbErr != nil {
		return consoleState{}, o.tcbErr
	}
	console := windows.WTSGetActiveConsoleSessionId()

	var info *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(wtsCurrentServer, 0, 1, &info, &count); err != nil {
		return consoleState{}, fmt.Errorf("enumerate sessions: %w", err)
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))

	var st consoleState
	for _, session := range unsafe.Slice(info, count) {
		if session.SessionID == wtsServicesSession {
			continue
		}
		if session.State != windows.WTSActive && session.State != windows.WTSDisconnected {
			continue
		}
		p, err := sessionPrincipal(session.SessionID)
		if errors.Is(err, windows.ERROR_NO_TOKEN) {
			// Logon screen: nobody signed in to this session.
			continue
		}
		if err != nil {
			return consoleState{}, fmt.Errorf("session %d user: %w", session.SessionID, err)
		}
		st.SignedIn = append(st.SignedIn, p)
		if session.State == windows.WTSActive {
			st.Active = append(st.Active, p)
		}
		if session.SessionID == console && console != wtsNoActiveSession {
			st.Console = p
		}
	}
	return st, nil
}

// sessionPrincipal returns the user signed in to a session.
func sessionPrincipal(session uint32) (ipcauth.Principal, error) {
	var token windows.Token
	if err := windows.WTSQueryUserToken(session, &token); err != nil {
		return ipcauth.Principal{}, err
	}
	defer func() {
		if err := token.Close(); err != nil {
			log.Debugf("failed closing session token: %v", err)
		}
	}()

	user, err := token.GetTokenUser()
	if err != nil {
		return ipcauth.Principal{}, fmt.Errorf("token user: %w", err)
	}
	p, ok := ipcauth.ParsePrincipal(ipcauth.SIDPrincipal(user.User.Sid.String()))
	if !ok {
		return ipcauth.Principal{}, fmt.Errorf("unusable SID %s", user.User.Sid)
	}
	return p, nil
}

func runningAsService() bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		log.Debugf("failed reading own token user: %v", err)
		return false
	}
	return user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

// enableTCB enables SeTcbPrivilege on the process token for the life of the
// process, so it does not depend on the service's default privilege state.
func enableTCB() error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return fmt.Errorf("open process token: %w", err)
	}
	defer func() {
		if err := token.Close(); err != nil {
			log.Debugf("failed closing process token: %v", err)
		}
	}()

	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeTcbPrivilege"), &luid); err != nil {
		return fmt.Errorf("look up privilege: %w", err)
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	// AdjustTokenPrivileges succeeds without assigning a privilege the token
	// does not hold and reports that only through the last error, so the call
	// is made directly to read that error.
	r, _, lastErr := procAdjustTokenPrivileges.Call(uintptr(token), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
	if r == 0 {
		return fmt.Errorf("adjust token privileges: %w", lastErr)
	}
	if errors.Is(lastErr, windows.ERROR_NOT_ALL_ASSIGNED) {
		return fmt.Errorf("token does not hold the privilege: %w", lastErr)
	}
	return nil
}

type wndClassEx struct {
	size       uint32
	style      uint32
	wndProc    uintptr
	clsExtra   int32
	wndExtra   int32
	instance   windows.Handle
	icon       windows.Handle
	cursor     windows.Handle
	background windows.Handle
	menuName   *uint16
	className  *uint16
	iconSm     windows.Handle
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	ptX     int32
	ptY     int32
}

// newSessionNotifier delivers a signal on every session change (logon,
// logoff, lock, console connect and disconnect, remote connect) through a
// message-only window registered for all sessions. It returns nil when the
// window cannot be set up; the poll then carries isolation alone.
func newSessionNotifier(ctx context.Context) <-chan struct{} {
	ch := make(chan struct{}, 1)
	ready := make(chan error, 1)
	go runSessionWindow(ctx, ch, ready)
	if err := <-ready; err != nil {
		log.Warnf("session isolation: session notifications unavailable, polling only: %v", err)
		return nil
	}
	return ch
}

func runSessionWindow(ctx context.Context, ch chan<- struct{}, ready chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	wndProc := windows.NewCallback(func(hwnd, msg, wParam, lParam uintptr) uintptr {
		if msg == wmWTSSessionChange {
			log.Debugf("session isolation: session change event %d for session %d", wParam, lParam)
			select {
			case ch <- struct{}{}:
			default:
			}
			return 0
		}
		r, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
		return r
	})

	className := windows.StringToUTF16Ptr("NetBirdSessionIsolation")
	wc := wndClassEx{wndProc: wndProc, className: className}
	wc.size = uint32(unsafe.Sizeof(wc))
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		ready <- fmt.Errorf("register window class: %w", err)
		return
	}

	hwnd, _, err := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(className)), 0, 0, 0, 0, 0, 0, hwndMessage, 0, 0, 0)
	if hwnd == 0 {
		ready <- fmt.Errorf("create message window: %w", err)
		return
	}
	defer procDestroyWindow.Call(hwnd) //nolint:errcheck

	if r, _, err := procWTSRegisterSessionNotificationEx.Call(uintptr(wtsCurrentServer), hwnd, notifyForAllSessions); r == 0 {
		ready <- fmt.Errorf("register session notification: %w", err)
		return
	}
	defer procWTSUnRegisterSessionNotificationEx.Call(uintptr(wtsCurrentServer), hwnd) //nolint:errcheck

	threadID := windows.GetCurrentThreadId()
	loopDone := make(chan struct{})
	defer close(loopDone)
	go func() {
		select {
		case <-ctx.Done():
			procPostThreadMessageW.Call(uintptr(threadID), wmQuit, 0, 0) //nolint:errcheck
		case <-loopDone:
		}
	}()

	ready <- nil
	var m winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m))) //nolint:errcheck
	}
}
