package server

// modSet is a set of the modifiers that select a level of a key: Shift and
// the third level (AltGr).
type modSet uint8

const (
	modShift modSet = 1 << iota
	modLevel3
)

// planKeyMods returns the modifiers to release and to press so that exactly
// need is in effect. The viewer chose the modifiers it holds for its own
// layout, so they are replaced by the ones the host layout needs.
func planKeyMods(need, held modSet) (lift, press modSet) {
	return held &^ need, need &^ held
}

// capsInvertsShift reports whether a host with Caps Lock on types the keysym
// with the opposite Shift state from the one its layout table lists: a cased
// ASCII letter. Other keys are left alone, as Caps Lock does not touch them on
// the layouts that matter here.
func capsInvertsShift(keysym uint32, capsLockOn bool) bool {
	if !capsLockOn {
		return false
	}
	return keysym >= 'a' && keysym <= 'z' || keysym >= 'A' && keysym <= 'Z'
}
