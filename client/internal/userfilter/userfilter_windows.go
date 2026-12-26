package userfilter

import (
	"fmt"
	"net"
	"sync"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const profileListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`

type windowsManager struct {
	mu sync.Mutex
	// session is the WFP engine handle holding the filters; zero when none.
	session uintptr
	luid    uint64
	owner   string
	// stale holds sessions that failed to close; their filters stay in force
	// until a later call closes them.
	stale []uintptr
}

// New returns a manager backed by WFP.
func New() Manager {
	return &windowsManager{}
}

func (m *windowsManager) Apply(ifaceName, ownerSID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	luid, err := interfaceLUID(ifaceName)
	if err != nil {
		return err
	}
	if m.session != 0 && m.luid == luid && m.owner == ownerSID {
		return m.closeStale()
	}

	sd, err := accountsDescriptor(ownerSID)
	if err != nil {
		return err
	}
	if err := requireLocalProfile(ownerSID); err != nil {
		return err
	}
	session, err := install(luid, sd)
	if err != nil {
		return fmt.Errorf("install filters on %s: %w", ifaceName, err)
	}

	old := m.session
	m.session, m.luid, m.owner = session, luid, ownerSID
	log.Infof("NetBird interface %s restricted to account %s and the service accounts", ifaceName, ownerSID)
	if old != 0 {
		m.stale = append(m.stale, old)
	}
	return m.closeStale()
}

// requireLocalProfile refuses an owner that has no user profile on this
// machine. Groups and computer accounts share the SID authorities of users and
// would admit their members, but only a user who signed in here has a profile.
// The check needs no domain controller.
func requireLocalProfile(sid string) error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, profileListKey+sid, registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("owner %s has no user profile on this machine: %w", sid, err)
	}
	if err := key.Close(); err != nil {
		log.Debugf("failed closing profile list key: %v", err)
	}
	return nil
}

// closeStale closes the sessions that were replaced or removed, and keeps the
// ones that fail to close for the next call. Their filters stay in force until
// the handle closes, so the failure is returned.
func (m *windowsManager) closeStale() error {
	var failed []uintptr
	var firstErr error
	for _, h := range m.stale {
		if err := fwpmEngineClose0(h); err != nil {
			failed = append(failed, h)
			if firstErr == nil {
				firstErr = fmt.Errorf("close previous account filter session: %w", wrapErr(err))
			}
		}
	}
	m.stale = failed
	return firstErr
}

func (m *windowsManager) Remove() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.session != 0 {
		m.stale = append(m.stale, m.session)
		m.session, m.luid, m.owner = 0, 0, ""
	}
	if len(m.stale) == 0 {
		return nil
	}
	if err := m.closeStale(); err != nil {
		return err
	}
	log.Infof("NetBird interface account filter removed")
	return nil
}

// interfaceLUID resolves the current LUID of the named interface. A
// recreated interface can get a new LUID, so it is resolved on every call.
func interfaceLUID(name string) (uint64, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, fmt.Errorf("list interfaces: %w", err)
	}
	for _, iface := range ifaces {
		if iface.Name != name {
			continue
		}
		luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
		if err != nil {
			return 0, fmt.Errorf("resolve LUID of %s: %w", name, err)
		}
		return uint64(luid), nil
	}
	return 0, fmt.Errorf("%s: %w", name, ErrInterfaceNotFound)
}
