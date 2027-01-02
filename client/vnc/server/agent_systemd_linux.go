//go:build linux && !android

package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/godbus/dbus/v5"
)

const (
	systemdBusName      = "org.freedesktop.systemd1"
	systemdObjectPath   = dbus.ObjectPath("/org/freedesktop/systemd1")
	systemdManagerIface = systemdBusName + ".Manager"
	systemdUnitIface    = systemdBusName + ".Unit"
	systemdNoSuchUnit   = systemdBusName + ".NoSuchUnit"
)

// errNoSuchUnit is returned for a unit the manager has not loaded, which for a
// transient unit with CollectMode=inactive-or-failed means it has stopped and
// been collected.
var errNoSuchUnit = errors.New("unit not loaded")

// dialUserManager connects to uid's systemd manager. Tests replace it.
var dialUserManager = dialUserManagerSocket

// unitProperty is one property of a transient unit, in the a(sv) form
// StartTransientUnit takes.
type unitProperty struct {
	Name  string
	Value dbus.Variant
}

// unitAux is one auxiliary unit of StartTransientUnit, in its a(sa(sv)) form.
// None are used, but the argument has to be sent.
type unitAux struct {
	Name       string
	Properties []unitProperty
}

// listedUnit is one entry of ListUnitsByPatterns, a(ssssssouso).
type listedUnit struct {
	Name        string
	Description string
	LoadState   string
	ActiveState string
	SubState    string
	Following   string
	Path        dbus.ObjectPath
	JobID       uint32
	JobType     string
	JobPath     dbus.ObjectPath
}

// userManager is the part of a user's systemd manager API the agent code uses.
// Every call is bounded by its context.
type userManager interface {
	// StartTransientUnit starts a transient unit with props. It fails when a
	// conflicting job for the same unit is already queued.
	StartTransientUnit(ctx context.Context, name string, props []unitProperty) error
	// StopUnit queues a stop job for the unit. A unit that is not loaded
	// reports errNoSuchUnit.
	StopUnit(ctx context.Context, name string) error
	// ActiveState returns the unit's ActiveState. A unit that is not loaded
	// reports errNoSuchUnit.
	ActiveState(ctx context.Context, name string) (string, error)
	// ListUnitsByPatterns returns the names of the loaded units, in any state,
	// that match one of patterns.
	ListUnitsByPatterns(ctx context.Context, patterns []string) ([]string, error)
	// Close ends the connection.
	Close() error
}

// dbusUserManager talks to a user's systemd manager over its private socket.
// That is a peer-to-peer connection without a bus daemon, so it needs no Hello
// and ignores destinations; the user's session bus refuses root.
type dbusUserManager struct {
	conn *dbus.Conn
	obj  dbus.BusObject
}

// dialUserManagerSocket connects to uid's systemd manager on its private
// socket, authenticating as this process's user. ctx bounds the connection's
// whole life: once it is done the connection is closed.
func dialUserManagerSocket(ctx context.Context, uid uint32) (userManager, error) {
	conn, err := dbus.Dial("unix:path="+userManagerSocket(uid), dbus.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("dial user manager: %w", err)
	}
	if err := conn.Auth([]dbus.Auth{dbus.AuthExternal(strconv.Itoa(os.Geteuid()))}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("authenticate to user manager: %w", err)
	}
	return &dbusUserManager{conn: conn, obj: conn.Object(systemdBusName, systemdObjectPath)}, nil
}

// userManagerSocket is the private socket of uid's systemd manager.
func userManagerSocket(uid uint32) string {
	return runtimeDirFor(uid) + "/systemd/private"
}

func (m *dbusUserManager) StartTransientUnit(ctx context.Context, name string, props []unitProperty) error {
	var job dbus.ObjectPath
	call := m.obj.CallWithContext(ctx, systemdManagerIface+".StartTransientUnit", 0, name, "fail", props, []unitAux{})
	if err := call.Store(&job); err != nil {
		return fmt.Errorf("start transient unit %s: %w", name, err)
	}
	return nil
}

func (m *dbusUserManager) StopUnit(ctx context.Context, name string) error {
	var job dbus.ObjectPath
	if err := m.obj.CallWithContext(ctx, systemdManagerIface+".StopUnit", 0, name, "replace").Store(&job); err != nil {
		return systemdError("stop unit "+name, err)
	}
	return nil
}

func (m *dbusUserManager) ActiveState(ctx context.Context, name string) (string, error) {
	var path dbus.ObjectPath
	if err := m.obj.CallWithContext(ctx, systemdManagerIface+".GetUnit", 0, name).Store(&path); err != nil {
		return "", systemdError("get unit "+name, err)
	}
	var state dbus.Variant
	call := m.conn.Object(systemdBusName, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, systemdUnitIface, "ActiveState")
	if err := call.Store(&state); err != nil {
		return "", systemdError("read state of unit "+name, err)
	}
	s, ok := state.Value().(string)
	if !ok {
		return "", fmt.Errorf("unit %s reports ActiveState of type %s", name, state.Signature())
	}
	return s, nil
}

func (m *dbusUserManager) ListUnitsByPatterns(ctx context.Context, patterns []string) ([]string, error) {
	var units []listedUnit
	call := m.obj.CallWithContext(ctx, systemdManagerIface+".ListUnitsByPatterns", 0, []string{}, patterns)
	if err := call.Store(&units); err != nil {
		return nil, fmt.Errorf("list units: %w", err)
	}
	names := make([]string, 0, len(units))
	for _, u := range units {
		names = append(names, u.Name)
	}
	return names, nil
}

func (m *dbusUserManager) Close() error {
	return m.conn.Close()
}

// systemdError wraps err with what, as errNoSuchUnit when systemd reported the
// unit is not loaded. A unit that vanished between GetUnit and reading it
// reports an unknown object, which means the same.
func systemdError(what string, err error) error {
	switch dbusErrorName(err) {
	case systemdNoSuchUnit, "org.freedesktop.DBus.Error.UnknownObject":
		return fmt.Errorf("%s: %w", what, errNoSuchUnit)
	default:
		return fmt.Errorf("%s: %w", what, err)
	}
}

// dbusErrorName returns the D-Bus error name err carries, or "".
func dbusErrorName(err error) string {
	var dbusErr dbus.Error
	var dbusErrPtr *dbus.Error
	switch {
	case errors.As(err, &dbusErr):
		return dbusErr.Name
	case errors.As(err, &dbusErrPtr):
		return dbusErrPtr.Name
	default:
		return ""
	}
}
