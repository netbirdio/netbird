package server

import (
	"strings"
	"sync"
)

const asciiKeysymNames = "space exclam quotedbl numbersign dollar percent ampersand apostrophe " +
	"parenleft parenright asterisk plus comma minus period slash " +
	"0 1 2 3 4 5 6 7 8 9 colon semicolon less equal greater question at " +
	"A B C D E F G H I J K L M N O P Q R S T U V W X Y Z " +
	"bracketleft backslash bracketright asciicircum underscore grave " +
	"a b c d e f g h i j k l m n o p q r s t u v w x y z " +
	"braceleft bar braceright asciitilde"

const latin1KeysymNames = "nobreakspace exclamdown cent sterling currency yen brokenbar section " +
	"diaeresis copyright ordfeminine guillemotleft notsign hyphen registered macron " +
	"degree plusminus twosuperior threesuperior acute mu paragraph periodcentered " +
	"cedilla onesuperior masculine guillemotright onequarter onehalf threequarters questiondown " +
	"Agrave Aacute Acircumflex Atilde Adiaeresis Aring AE Ccedilla " +
	"Egrave Eacute Ecircumflex Ediaeresis Igrave Iacute Icircumflex Idiaeresis " +
	"ETH Ntilde Ograve Oacute Ocircumflex Otilde Odiaeresis multiply " +
	"Ooblique Ugrave Uacute Ucircumflex Udiaeresis Yacute THORN ssharp " +
	"agrave aacute acircumflex atilde adiaeresis aring ae ccedilla " +
	"egrave eacute ecircumflex ediaeresis igrave iacute icircumflex idiaeresis " +
	"eth ntilde ograve oacute ocircumflex otilde odiaeresis division " +
	"oslash ugrave uacute ucircumflex udiaeresis yacute thorn ydiaeresis"

// deadKey is a dead keysym and the character it produces when followed by
// Space.
type deadKey struct {
	sym     uint32
	spacing uint32
}

// deadKeys lists the dead keysyms with a spacing character, by xkb name. The
// acute and diaeresis keys also stand for the ASCII apostrophe and quote on
// layouts such as US international, where Space after them gives those.
var deadKeys = map[string]deadKey{
	"dead_grave":      {0xfe50, '`'},
	"dead_acute":      {0xfe51, 0xb4},
	"dead_circumflex": {0xfe52, '^'},
	"dead_tilde":      {0xfe53, '~'},
	"dead_macron":     {0xfe54, 0xaf},
	"dead_diaeresis":  {0xfe57, 0xa8},
	"dead_abovering":  {0xfe58, 0xb0},
	"dead_cedilla":    {0xfe5b, 0xb8},
}

// deadAlternates are characters a dead key can also produce with Space,
// depending on the layout's compose table.
var deadAlternates = map[uint32]uint32{
	0xfe51: '\'', // dead_acute
	0xfe57: '"',  // dead_diaeresis
}

var deadBySym = sync.OnceValue(func() map[uint32]deadKey {
	m := make(map[uint32]deadKey, len(deadKeys))
	for _, d := range deadKeys {
		m[d.sym] = d
	}
	return m
})

var xkbNames = sync.OnceValue(func() map[string]uint32 {
	m := make(map[string]uint32, 256)
	for i, n := range strings.Fields(asciiKeysymNames) {
		m[n] = 0x20 + uint32(i)
	}
	for i, n := range strings.Fields(latin1KeysymNames) {
		m[n] = 0xa0 + uint32(i)
	}
	for _, k := range legacyKeysyms {
		m[k.name] = k.sym
	}
	m["guillemetleft"] = 0xab
	m["guillemetright"] = 0xbb
	m["Oslash"] = 0xd8
	m["EuroSign"] = 0x20ac
	return m
})
