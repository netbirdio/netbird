package pqkem

// Mode is an ML-KEM mode. Modes are ordered so the stricter of two is the larger.
type Mode int

const (
	// ModeOff runs no ML-KEM exchange.
	ModeOff Mode = iota
	// ModePermissive runs ML-KEM with peers that support it and connects classically to
	// the others.
	ModePermissive
	// ModeStrict runs ML-KEM and blocks traffic to a peer until its ML-KEM key exists.
	ModeStrict
)

// ModeOf is the mode an enabled and a strict setting describe. Strict without enabled
// is off.
func ModeOf(enabled, strict bool) Mode {
	if !enabled {
		return ModeOff
	}
	if strict {
		return ModeStrict
	}
	return ModePermissive
}

// EffectiveMode is the mode the client runs: the stricter of its local mode and the floor
// Management sets. Management can raise the local mode but never lower or disable it.
func EffectiveMode(local, floor Mode) Mode {
	return max(local, floor)
}

// Enabled reports whether the mode runs the ML-KEM exchange.
func (m Mode) Enabled() bool {
	return m >= ModePermissive
}

// Strict reports whether the mode blocks traffic until the ML-KEM key exists.
func (m Mode) Strict() bool {
	return m >= ModeStrict
}

// String returns the mode's name.
func (m Mode) String() string {
	switch m {
	case ModeOff:
		return "off"
	case ModePermissive:
		return "permissive"
	case ModeStrict:
		return "strict"
	default:
		return "unknown"
	}
}
