package server

import "unicode"

// casePaired reports whether the host layout types lower and upper with one
// key, on levels that differ by Shift.
type casePaired func(lower, upper rune) bool

// capsInvertsShift reports whether a host with Caps Lock on types the keysym
// with the opposite Shift state from the one its layout table lists. That holds
// for ASCII letters, and for another cased letter when paired confirms that its
// two cases share a key: a key such as the French é has no upper case on it and
// Caps Lock does not turn it into one.
func capsInvertsShift(keysym uint32, capsLockOn bool, paired casePaired) bool {
	if !capsLockOn {
		return false
	}
	if keysym >= 'a' && keysym <= 'z' || keysym >= 'A' && keysym <= 'Z' {
		return true
	}
	r, ok := keysymRune(keysym)
	if !ok || paired == nil {
		return false
	}
	switch {
	case unicode.IsLower(r) && unicode.ToUpper(r) != r:
		return paired(r, unicode.ToUpper(r))
	case unicode.IsUpper(r) && unicode.ToLower(r) != r:
		return paired(unicode.ToLower(r), r)
	}
	return false
}
