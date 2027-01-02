//go:build darwin && !ios

package server

import "sync"

// macSessionInjector is one viewer's view of a MacInputInjector. Viewers that
// share an agent share the injector's event source and layout, but each keeps
// its own record of the keys it holds, so a viewer that disconnects releases
// those and not the keys another viewer is still holding.
type macSessionInjector struct {
	*MacInputInjector

	mu sync.Mutex
	// keys holds the keysyms this viewer has down, and scancodes maps the
	// scancodes it has down to the keysym that came with them.
	keys      map[uint32]bool
	scancodes map[uint32]uint32
}

// ForSession returns an injector for one viewer that shares m's resources and
// keeps that viewer's held keys to itself. The view must not close m.
func (m *MacInputInjector) ForSession() InputInjector {
	return &macSessionInjector{
		MacInputInjector: m,
		keys:             make(map[uint32]bool),
		scancodes:        make(map[uint32]uint32),
	}
}

// InjectKey posts a key event and records whether this viewer holds the key.
func (s *macSessionInjector) InjectKey(keysym uint32, down bool) {
	s.mu.Lock()
	if down {
		s.keys[keysym] = true
	} else {
		delete(s.keys, keysym)
	}
	s.mu.Unlock()
	s.MacInputInjector.InjectKey(keysym, down)
}

// InjectKeyScancode posts a scancode key event and records whether this
// viewer holds the key.
func (s *macSessionInjector) InjectKeyScancode(scancode, keysym uint32, down bool) {
	s.mu.Lock()
	if down {
		s.scancodes[scancode] = keysym
	} else {
		delete(s.scancodes, scancode)
	}
	s.mu.Unlock()
	s.MacInputInjector.InjectKeyScancode(scancode, keysym, down)
}

// ReleaseAllInput releases the keys and modifiers this viewer holds.
func (s *macSessionInjector) ReleaseAllInput() {
	s.mu.Lock()
	keys := make([]uint32, 0, len(s.keys))
	for ks := range s.keys {
		keys = append(keys, ks)
	}
	scancodes := make(map[uint32]uint32, len(s.scancodes))
	for sc, ks := range s.scancodes {
		scancodes[sc] = ks
	}
	clear(s.keys)
	clear(s.scancodes)
	s.mu.Unlock()

	for _, ks := range keys {
		s.MacInputInjector.InjectKey(ks, false)
	}
	for sc, ks := range scancodes {
		s.MacInputInjector.InjectKeyScancode(sc, ks, false)
	}
}

var (
	_ sessionInputFactory = (*MacInputInjector)(nil)
	_ heldInputReleaser   = (*macSessionInjector)(nil)
)
