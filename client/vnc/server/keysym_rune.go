package server

import "sync"

var legacyKeysymRunes = sync.OnceValue(func() map[uint32]rune {
	m := make(map[uint32]rune, len(legacyKeysyms))
	for _, k := range legacyKeysyms {
		m[k.sym] = k.r
	}
	return m
})

// isTypeableRune reports whether r is a character to put in the layout table:
// not a control character and not one of the private-use code points macOS
// layouts give function and navigation keys.
func isTypeableRune(r rune) bool {
	return isValidRune(r) && (r < 0xe000 || r > 0xf8ff)
}

// isValidRune reports whether r is a character that can be typed: not a
// control character, not a surrogate half and inside the Unicode range.
func isValidRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
		return false
	}
	return (r < 0xd800 || r > 0xdfff) && r <= 0x10ffff
}

// keysymRune returns the character an X11 keysym types, for the Latin-1
// keysyms, which equal their code point, the legacy keysyms of other scripts
// and the Unicode keysyms (0x01000000 plus the code point). Other keysyms
// report false.
func keysymRune(keysym uint32) (rune, bool) {
	switch {
	case keysym >= 0x20 && keysym <= 0x7e, keysym >= 0xa0 && keysym <= 0xff:
		return rune(keysym), true
	case keysym == 0x20ac:
		// EuroSign, whose keysym happens to equal its code point.
		return rune(keysym), true
	case keysym >= 0x01000100 && keysym <= 0x0110ffff:
		r := rune(keysym - 0x01000000)
		return r, isValidRune(r)
	}
	r, ok := legacyKeysymRunes()[keysym]
	return r, ok
}
