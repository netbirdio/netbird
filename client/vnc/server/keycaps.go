package server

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
