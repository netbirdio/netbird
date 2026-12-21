package server

import (
	"fmt"
	"math/bits"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Real modifier bits of an xkb modifier mask.
const (
	xkbShift   uint8 = 1 << iota // Shift
	xkbLock                      // Lock
	xkbControl                   // Control
	xkbMod1                      // Mod1
	xkbMod2                      // Mod2
	xkbMod3                      // Mod3
	xkbMod4                      // Mod4
	xkbMod5                      // Mod5
)

// xkbEvdevOffset is the distance between an xkb key code and the Linux input
// event code of the same key.
const xkbEvdevOffset = 8

// keyChord is how to type a character on the host: the key to press and the
// modifiers to hold for it. A dead chord produces the character by pressing
// the dead key and then Space, which composes the dead key's accent with a
// space into the accent character itself.
type keyChord struct {
	// code is the Linux key code of the key.
	code int32
	// mods are the real modifier bits held while it is pressed.
	mods uint8
	// dead marks code as a dead key.
	dead bool
	// spaceCode and spaceMods are the Space chord that follows a dead key.
	spaceCode int32
	spaceMods uint8
}

// xkbKeymap answers which key presses type a character on a host whose
// keyboard layout is given as an xkb text keymap.
type xkbKeymap struct {
	keys map[uint32]keyChord
	// dead maps the character a dead key produces with Space to that key.
	dead map[uint32]keyChord
	// modKey is the key to press for each single real modifier bit.
	modKey map[uint8]int32
	// keyMod is the modifier bit of each key that a character can need
	// held: Shift and the level-select modifiers such as AltGr.
	keyMod map[int32]uint8
}

// lookup returns the key presses that type keysym, or false when the layout
// has no way to type it. A character on a key is preferred to one behind a
// dead key.
func (k *xkbKeymap) lookup(keysym uint32) (keyChord, bool) {
	keysym = normalizeKeysym(keysym)
	if c, ok := k.keys[keysym]; ok {
		return c, true
	}
	c, ok := k.dead[keysym]
	return c, ok
}

// modKeyFor returns the key to press for the real modifier bit, or 0.
func (k *xkbKeymap) modKeyFor(bit uint8) int32 { return k.modKey[bit] }

// modOfKey returns the modifier bit a key code sets when it is a modifier a
// character can need held, or 0.
func (k *xkbKeymap) modOfKey(code int32) uint8 { return k.keyMod[code] }

// normalizeKeysym maps the Unicode and legacy forms of a character's keysym to
// one: the Latin-1 and Euro keysyms where they exist, else the Unicode keysym.
func normalizeKeysym(keysym uint32) uint32 {
	r, ok := legacyKeysymRunes()[keysym]
	if !ok {
		if keysym < 0x01000000 {
			return keysym
		}
		r = rune(keysym - 0x01000000)
	}
	if (r >= 0x20 && r <= 0x7e) || (r >= 0xa0 && r <= 0xff) || r == 0x20ac {
		return uint32(r)
	}
	return 0x01000000 + uint32(r)
}

type xkbToken struct {
	kind byte // 'w' word, 's' string, 'k' key name, 'p' punctuation
	text string
}

func lexXKB(src string) []xkbToken {
	var toks []xkbToken
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '#' || (c == '/' && i+1 < len(src) && src[i+1] == '/'):
			i = skipXKBComment(src, i)
		case c == '"':
			var tok xkbToken
			tok, i = lexXKBString(src, i)
			toks = append(toks, tok)
		case c == '<':
			tok, next, ok := lexXKBKeyName(src, i)
			if !ok {
				return toks
			}
			toks = append(toks, tok)
			i = next
		case isXKBWordByte(c):
			j := i
			for j < len(src) && isXKBWordByte(src[j]) {
				j++
			}
			toks = append(toks, xkbToken{'w', src[i:j]})
			i = j
		default:
			toks = append(toks, xkbToken{'p', string(c)})
			i++
		}
	}
	return toks
}

// skipXKBComment returns the index of the line end that closes the comment
// starting at src[i].
func skipXKBComment(src string, i int) int {
	for i < len(src) && src[i] != '\n' {
		i++
	}
	return i
}

// lexXKBString reads the quoted string starting at src[i] and returns it with
// the index after the closing quote. An unterminated string runs to the end.
func lexXKBString(src string, i int) (xkbToken, int) {
	j := i + 1
	for j < len(src) && src[j] != '"' {
		if src[j] == '\\' {
			j++
		}
		j++
	}
	j = min(j, len(src))
	return xkbToken{'s', src[i+1 : j]}, j + 1
}

// lexXKBKeyName reads the <name> starting at src[i] and returns it with the
// index after the closing bracket. ok is false when the bracket never closes.
func lexXKBKeyName(src string, i int) (tok xkbToken, next int, ok bool) {
	j := strings.IndexByte(src[i:], '>')
	if j < 0 {
		return xkbToken{}, 0, false
	}
	return xkbToken{'k', src[i+1 : i+j]}, i + j + 1, true
}

func isXKBWordByte(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func (t xkbToken) is(kind byte, text string) bool { return t.kind == kind && t.text == text }

// matchClose returns the index of the token that closes the bracket opened at
// toks[open], or len(toks) when there is none.
func matchClose(toks []xkbToken, open int) int {
	depth := 0
	for i := open; i < len(toks); i++ {
		if toks[i].kind != 'p' {
			continue
		}
		switch toks[i].text {
		case "{", "[", "(":
			depth++
		case "}", "]", ")":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(toks)
}

// splitTop splits toks at the separator punctuation outside any brackets.
func splitTop(toks []xkbToken, sep string) [][]xkbToken {
	var out [][]xkbToken
	depth, start := 0, 0
	for i, t := range toks {
		if t.kind != 'p' {
			continue
		}
		switch t.text {
		case "{", "[", "(":
			depth++
		case "}", "]", ")":
			depth--
		case sep:
			if depth == 0 {
				out = append(out, toks[start:i])
				start = i + 1
			}
		}
	}
	if start < len(toks) {
		out = append(out, toks[start:])
	}
	return out
}

type xkbType struct {
	mods []string
	maps []xkbMapEntry
}

type xkbMapEntry struct {
	mods  []string
	level int
}

type xkbKeyDef struct {
	name     string
	typeName string
	syms     []string
}

// xkbRaw is what the sections of a keymap say before names are resolved.
type xkbRaw struct {
	codes     map[string]int
	aliases   map[string]string
	vmods     map[string]uint8
	types     map[string]*xkbType
	interps   map[string]string
	keys      []*xkbKeyDef
	keyByName map[string]*xkbKeyDef
	modmap    map[string][]string
	keyVmods  map[string][]string
}

// parseXKBKeymap reads an xkb text keymap, as xkb_keymap_get_as_string and
// xkbcomp write it, and builds the table of key presses for group 1.
func parseXKBKeymap(text string) (*xkbKeymap, error) {
	toks := lexXKB(text)
	raw := &xkbRaw{
		codes:     make(map[string]int),
		aliases:   make(map[string]string),
		vmods:     make(map[string]uint8),
		types:     make(map[string]*xkbType),
		interps:   make(map[string]string),
		keyByName: make(map[string]*xkbKeyDef),
		modmap:    make(map[string][]string),
		keyVmods:  make(map[string][]string),
	}
	for i := 0; i < len(toks); i++ {
		if toks[i].kind != 'w' {
			continue
		}
		section := toks[i].text
		switch section {
		case "xkb_keycodes", "xkb_types", "xkb_compatibility", "xkb_compat", "xkb_symbols":
		default:
			continue
		}
		open := i + 1
		for open < len(toks) && !toks[open].is('p', "{") {
			open++
		}
		end := matchClose(toks, open)
		if end >= len(toks) {
			return nil, fmt.Errorf("section %s is not closed", section)
		}
		body := toks[open+1 : end]
		switch section {
		case "xkb_keycodes":
			raw.parseKeycodes(body)
		case "xkb_types":
			raw.parseTypes(body)
		case "xkb_symbols":
			raw.parseSymbols(body)
		default:
			raw.parseCompat(body)
		}
		i = end
	}
	if len(raw.codes) == 0 || len(raw.keys) == 0 {
		return nil, fmt.Errorf("keymap has no keys")
	}
	return raw.build()
}

func (r *xkbRaw) parseKeycodes(body []xkbToken) {
	for _, st := range splitTop(body, ";") {
		switch {
		case len(st) >= 3 && st[0].kind == 'k' && st[1].is('p', "="):
			if n, err := strconv.Atoi(st[2].text); err == nil {
				r.codes[st[0].text] = n
			}
		case len(st) >= 4 && st[0].is('w', "alias") && st[1].kind == 'k' && st[3].kind == 'k':
			r.aliases[st[1].text] = st[3].text
		}
	}
}

// modNames reads a modifier expression such as Shift+LevelThree.
func modNames(toks []xkbToken) []string {
	var out []string
	for _, t := range toks {
		if t.kind == 'w' {
			out = append(out, t.text)
		}
	}
	return out
}

func (r *xkbRaw) parseTypes(body []xkbToken) {
	for _, st := range splitTop(body, ";") {
		switch {
		case len(st) > 0 && st[0].is('w', "virtual_modifiers"):
			r.parseVirtualModifiers(st[1:])
		case len(st) > 3 && st[0].is('w', "type") && st[1].kind == 's':
			open := 2
			if !st[open].is('p', "{") {
				continue
			}
			end := matchClose(st, open)
			r.types[st[1].text] = parseTypeBody(st[open+1 : end])
		}
	}
}

// parseVirtualModifiers reads a virtual_modifiers list, whose entries can
// carry the real modifiers they stand for.
func (r *xkbRaw) parseVirtualModifiers(toks []xkbToken) {
	for _, ent := range splitTop(toks, ",") {
		if len(ent) == 0 || ent[0].kind != 'w' {
			continue
		}
		name := ent[0].text
		if len(ent) > 2 && ent[1].is('p', "=") {
			if mask, ok := resolveRealMask(modNames(ent[2:])); ok && mask != 0 {
				r.vmods[name] = mask
			}
			continue
		}
		if _, ok := r.vmods[name]; !ok {
			r.vmods[name] = 0
		}
	}
}

func parseTypeBody(body []xkbToken) *xkbType {
	t := &xkbType{}
	for _, st := range splitTop(body, ";") {
		if len(st) < 3 || st[0].kind != 'w' {
			continue
		}
		switch strings.ToLower(st[0].text) {
		case "modifiers":
			if st[1].is('p', "=") {
				t.mods = modNames(st[2:])
			}
		case "map":
			if !st[1].is('p', "[") {
				continue
			}
			end := matchClose(st, 1)
			if end+2 >= len(st) || !st[end+1].is('p', "=") {
				continue
			}
			lvl, ok := parseLevel(st[end+2].text)
			if !ok {
				continue
			}
			t.maps = append(t.maps, xkbMapEntry{mods: modNames(st[2:end]), level: lvl})
		}
	}
	return t
}

func parseLevel(s string) (int, bool) {
	s = strings.TrimPrefix(strings.ToLower(s), "level")
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 1
}

func (r *xkbRaw) parseCompat(body []xkbToken) {
	for _, st := range splitTop(body, ";") {
		if len(st) > 0 && st[0].is('w', "virtual_modifiers") {
			r.parseVirtualModifiers(st[1:])
			continue
		}
		if len(st) < 4 || !st[0].is('w', "interpret") || st[1].kind != 'w' {
			continue
		}
		open := 2
		for open < len(st) && !st[open].is('p', "{") {
			open++
		}
		if open >= len(st) {
			continue
		}
		end := matchClose(st, open)
		for _, inner := range splitTop(st[open+1:end], ";") {
			if len(inner) >= 3 && inner[0].is('w', "virtualModifier") && inner[1].is('p', "=") {
				r.interps[st[1].text] = inner[2].text
			}
		}
	}
}

func (r *xkbRaw) parseSymbols(body []xkbToken) {
	for _, st := range splitTop(body, ";") {
		switch {
		case len(st) > 4 && st[0].is('w', "key") && st[1].kind == 'k' && st[2].is('p', "{"):
			r.parseKey(st[1].text, st[3:matchClose(st, 2)])
		case len(st) > 3 && st[0].is('w', "modifier_map") && st[1].kind == 'w' && st[2].is('p', "{"):
			for _, k := range splitTop(st[3:matchClose(st, 2)], ",") {
				if len(k) == 1 && k[0].kind == 'k' {
					r.modmap[st[1].text] = append(r.modmap[st[1].text], k[0].text)
				}
			}
		}
	}
}

// parseKey reads one key block. Only group 1 is kept.
func (r *xkbRaw) parseKey(name string, body []xkbToken) {
	def := r.keyByName[name]
	if def == nil {
		def = &xkbKeyDef{name: name}
		r.keyByName[name] = def
		r.keys = append(r.keys, def)
	}
	groups := 0
	for _, attr := range splitTop(body, ",") {
		if len(attr) == 0 {
			continue
		}
		if attr[0].is('p', "[") {
			// Shorthand: each bare list is the next group.
			groups++
			if groups == 1 {
				def.syms = parseSymList(attr[1:matchClose(attr, 0)])
			}
			continue
		}
		if attr[0].kind != 'w' {
			continue
		}
		lhs := strings.ToLower(attr[0].text)
		group, rest := attrGroup(attr[1:])
		if len(rest) < 2 || !rest[0].is('p', "=") {
			continue
		}
		val := rest[1:]
		switch lhs {
		case "type":
			if group <= 1 && len(val) == 1 && val[0].kind == 's' {
				def.typeName = val[0].text
			}
		case "symbols":
			if group == 1 && len(val) > 0 && val[0].is('p', "[") {
				def.syms = parseSymList(val[1:matchClose(val, 0)])
			}
		case "vmods", "virtualmods", "virtualmodifiers":
			r.keyVmods[name] = append(r.keyVmods[name], modNames(val)...)
		}
	}
}

// attrGroup reads an optional [GroupN] after an attribute name. It returns 0
// for an attribute that applies to every group.
func attrGroup(toks []xkbToken) (int, []xkbToken) {
	if len(toks) < 3 || !toks[0].is('p', "[") {
		return 0, toks
	}
	end := matchClose(toks, 0)
	if end >= len(toks) {
		return 0, toks
	}
	n, err := strconv.Atoi(strings.TrimPrefix(strings.ToLower(toks[1].text), "group"))
	if err != nil {
		n = -1
	}
	return n, toks[end+1:]
}

// parseSymList reads the levels of a symbols list. A level that holds several
// keysyms is not used and reads as no symbol.
func parseSymList(toks []xkbToken) []string {
	var out []string
	for _, ent := range splitTop(toks, ",") {
		if len(ent) == 1 && ent[0].kind == 'w' {
			out = append(out, ent[0].text)
			continue
		}
		out = append(out, "NoSymbol")
	}
	return out
}

var xkbRealMods = map[string]uint8{
	"shift": xkbShift, "lock": xkbLock, "control": xkbControl, "ctrl": xkbControl,
	"mod1": xkbMod1, "mod2": xkbMod2, "mod3": xkbMod3, "mod4": xkbMod4, "mod5": xkbMod5,
	"none": 0,
}

func resolveRealMask(names []string) (uint8, bool) {
	var mask uint8
	for _, n := range names {
		bit, ok := xkbRealMods[strings.ToLower(n)]
		if !ok {
			return 0, false
		}
		mask |= bit
	}
	return mask, true
}

// resolver turns modifier names, real or virtual, into real modifier masks.
type resolver struct {
	vmods map[string]uint8
}

func (rs resolver) mask(names []string) (uint8, bool) {
	var mask uint8
	for _, n := range names {
		if bit, ok := xkbRealMods[strings.ToLower(n)]; ok {
			mask |= bit
			continue
		}
		m, ok := rs.vmods[n]
		if !ok || m == 0 {
			return 0, false
		}
		mask |= m
	}
	return mask, true
}

func (r *xkbRaw) build() (*xkbKeymap, error) {
	codeOf := func(name string) (int32, bool) {
		if a, ok := r.aliases[name]; ok {
			name = a
		}
		n, ok := r.codes[name]
		return int32(n - xkbEvdevOffset), ok && n >= xkbEvdevOffset
	}

	keyReal, keyVmod := r.bindModifiers()
	rs := resolver{vmods: r.resolveVmods(keyReal, keyVmod)}

	km := &xkbKeymap{
		keys:   make(map[uint32]keyChord),
		dead:   make(map[uint32]keyChord),
		modKey: r.pickModKeys(rs, keyReal, keyVmod, codeOf),
		keyMod: make(map[int32]uint8),
	}

	picker := newChordPicker()
	for _, key := range r.keys {
		r.offerKeyChords(picker, km, rs, key, codeOf)
	}
	for sym, c := range picker.best {
		km.keys[sym] = c.chord
	}
	space, ok := km.keys[' ']
	if ok {
		for sym, c := range picker.dead {
			if _, direct := km.keys[sym]; direct {
				continue
			}
			c.chord.spaceCode, c.chord.spaceMods = space.code, space.mods
			km.dead[sym] = c.chord
		}
	}
	km.finishModifiers(r, keyReal, keyVmod, rs, codeOf)
	if len(km.keys) == 0 {
		return nil, fmt.Errorf("keymap has no typeable characters")
	}
	return km, nil
}

// chordCand is a way to type a character and how much it costs.
type chordCand struct {
	chord keyChord
	rank  [4]int
}

// chordPicker keeps the cheapest way to type each character, apart from the
// characters only a dead key gives.
type chordPicker struct {
	best map[uint32]chordCand
	dead map[uint32]chordCand
}

func newChordPicker() *chordPicker {
	return &chordPicker{best: make(map[uint32]chordCand), dead: make(map[uint32]chordCand)}
}

func (p *chordPicker) offer(dead bool, ch uint32, c chordCand) {
	if ch == 0 {
		return
	}
	target := p.best
	if dead {
		target = p.dead
	}
	if old, ok := target[ch]; !ok || lessRank(c.rank, old.rank) {
		target[ch] = c
	}
}

// offerKeyChords offers every character of key to picker, on each level the
// key's type reaches it. Keys past the main block (media, vendor and
// mouse-button codes) are a last resort, so a viewer character is typed on a
// regular key when one carries it, even behind AltGr.
func (r *xkbRaw) offerKeyChords(picker *chordPicker, km *xkbKeymap, rs resolver, key *xkbKeyDef, codeOf func(string) (int32, bool)) {
	code, ok := codeOf(key.name)
	if !ok || len(key.syms) == 0 {
		return
	}
	typ := r.types[key.typeName]
	if typ == nil {
		typ = r.types[autoTypeName(key.syms)]
	}
	if typ == nil {
		return
	}
	exotic, keypad := 0, 0
	if code > 255 || isNumberedKeyName(key.name) {
		exotic = 1
	}
	if strings.HasPrefix(key.name, "KP") {
		keypad = 1
	}
	for lvl, symName := range key.syms {
		sym, spacing, dead := keysymFromName(symName)
		if sym == 0 || (!dead && !isTextKeysym(sym)) {
			continue
		}
		for _, mask := range r.levelMasks(typ, lvl+1, rs, km) {
			c := chordCand{
				chord: keyChord{code: code, mods: mask, dead: dead},
				rank:  [4]int{exotic, bits.OnesCount8(mask), keypad, int(code)},
			}
			if !dead {
				picker.offer(false, sym, c)
				continue
			}
			for _, ch := range deadChars(sym, spacing) {
				picker.offer(true, ch, c)
			}
		}
	}
}

// isTextKeysym reports whether keysym names a printable character. Other keys,
// such as the arrows, keep the viewer's modifiers and are not looked up.
func isTextKeysym(keysym uint32) bool {
	r, ok := keysymRune(keysym)
	return ok && !unicode.IsControl(r)
}

// isNumberedKeyName reports whether name is one of the <I123> names that xkb
// gives the media and vendor keys outside the main block.
func isNumberedKeyName(name string) bool {
	n, ok := strings.CutPrefix(name, "I")
	if !ok {
		return false
	}
	_, err := strconv.Atoi(n)
	return err == nil
}

// deadChars lists the characters a dead key produces when followed by Space.
func deadChars(sym, spacing uint32) []uint32 {
	out := []uint32{spacing}
	if alt, ok := deadAlternates[sym]; ok {
		out = append(out, alt)
	}
	return out
}

func lessRank(a, b [4]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// bindModifiers returns, per key name, the real modifier bits its modifier_map
// gives it and the virtual modifiers it carries.
func (r *xkbRaw) bindModifiers() (map[string]uint8, map[string][]string) {
	keyReal := make(map[string]uint8)
	keyVmod := make(map[string][]string)
	for mod, keys := range r.modmap {
		bit, isReal := xkbRealMods[strings.ToLower(mod)]
		for _, k := range keys {
			if isReal {
				keyReal[k] |= bit
			} else {
				keyVmod[k] = append(keyVmod[k], mod)
			}
		}
	}
	for k, vs := range r.keyVmods {
		keyVmod[k] = append(keyVmod[k], vs...)
	}
	// A key whose first symbol the compat section ties to a virtual
	// modifier carries that modifier.
	for _, key := range r.keys {
		if len(key.syms) == 0 {
			continue
		}
		if v, ok := r.interps[key.syms[0]]; ok {
			keyVmod[key.name] = append(keyVmod[key.name], v)
		}
	}
	return keyReal, keyVmod
}

// resolveVmods gives each virtual modifier the real modifiers of the keys
// that carry it, unless the keymap already states them.
func (r *xkbRaw) resolveVmods(keyReal map[string]uint8, keyVmod map[string][]string) map[string]uint8 {
	out := make(map[string]uint8, len(r.vmods))
	for name, mask := range r.vmods {
		out[name] = mask
	}
	derived := make(map[string]uint8)
	for k, vs := range keyVmod {
		for _, v := range vs {
			derived[v] |= keyReal[k]
		}
	}
	for v, mask := range derived {
		if out[v] == 0 {
			out[v] = mask
		}
	}
	return out
}

// modKeyOrder ranks the keys to press for a modifier: physical keys first.
var modKeyOrder = []string{"RALT", "LFSH", "LCTL", "LALT", "LWIN", "RTSH", "RCTL", "RWIN"}

func modKeyRank(name string) int {
	for i, n := range modKeyOrder {
		if n == name {
			return i
		}
	}
	return len(modKeyOrder)
}

// modifierKeys lists the key names that set each real modifier bit.
func (r *xkbRaw) modifierKeys(rs resolver, keyReal map[string]uint8, keyVmod map[string][]string) map[uint8][]string {
	out := make(map[uint8][]string)
	seen := make(map[string]bool)
	for _, key := range r.keys {
		bitsOfKey := keyReal[key.name]
		if m, ok := rs.mask(keyVmod[key.name]); ok && len(keyVmod[key.name]) > 0 {
			bitsOfKey |= m
		}
		for b := uint8(1); b != 0; b <<= 1 {
			if bitsOfKey&b != 0 && !seen[fmt.Sprint(key.name, b)] {
				seen[fmt.Sprint(key.name, b)] = true
				out[b] = append(out[b], key.name)
			}
		}
	}
	return out
}

func (r *xkbRaw) pickModKeys(rs resolver, keyReal map[string]uint8, keyVmod map[string][]string, codeOf func(string) (int32, bool)) map[uint8]int32 {
	out := make(map[uint8]int32)
	for bit, names := range r.modifierKeys(rs, keyReal, keyVmod) {
		sort.SliceStable(names, func(i, j int) bool { return modKeyRank(names[i]) < modKeyRank(names[j]) })
		for _, n := range names {
			if code, ok := codeOf(n); ok {
				out[bit] = code
				break
			}
		}
	}
	return out
}

// finishModifiers records which keys count as modifiers a character can need
// held: Shift plus whatever the chosen chords use apart from Control.
func (k *xkbKeymap) finishModifiers(r *xkbRaw, keyReal map[string]uint8, keyVmod map[string][]string, rs resolver, codeOf func(string) (int32, bool)) {
	lift := xkbShift
	for _, c := range k.keys {
		lift |= c.mods
	}
	for _, c := range k.dead {
		lift |= c.mods | c.spaceMods
	}
	for bit, names := range r.modifierKeys(rs, keyReal, keyVmod) {
		if bit&lift == 0 {
			continue
		}
		for _, n := range names {
			if code, ok := codeOf(n); ok {
				k.keyMod[code] |= bit
			}
		}
	}
}

// levelMasks returns the modifier masks that select level lvl of a key type
// and that can be held with keys: no Lock, no Control, and every bit has a
// key. Level 1 needs no modifier.
func (r *xkbRaw) levelMasks(t *xkbType, lvl int, rs resolver, km *xkbKeymap) []uint8 {
	if lvl == 1 {
		return []uint8{0}
	}
	var out []uint8
	for _, e := range t.maps {
		if e.level != lvl {
			continue
		}
		mask, ok := rs.mask(e.mods)
		if !ok || mask == 0 || mask&(xkbLock|xkbControl) != 0 {
			continue
		}
		if numLock, ok := rs.vmods["NumLock"]; ok && mask&numLock != 0 {
			continue
		}
		usable := true
		for b := uint8(1); b != 0; b <<= 1 {
			if mask&b != 0 && km.modKey[b] == 0 {
				usable = false
			}
		}
		if usable {
			out = append(out, mask)
		}
	}
	return out
}

// autoTypeName names the type a key gets when its block gives none.
func autoTypeName(syms []string) string {
	isKeypad := slices.ContainsFunc(syms, isKeypadKeysymName)
	switch len(syms) {
	case 0, 1:
		return "ONE_LEVEL"
	case 2:
		return pickTypeName(lowerUpperPair(syms[0], syms[1]), isKeypad, "ALPHABETIC", "KEYPAD", "TWO_LEVEL")
	}
	if len(syms) == 4 && lowerUpperPair(syms[0], syms[1]) && lowerUpperPair(syms[2], syms[3]) {
		return "FOUR_LEVEL_ALPHABETIC"
	}
	return pickTypeName(lowerUpperPair(syms[0], syms[1]), isKeypad, "FOUR_LEVEL_SEMIALPHABETIC", "FOUR_LEVEL_KEYPAD", "FOUR_LEVEL")
}

// pickTypeName returns alpha when the first two symbols are a lower and upper
// case pair, else keypad for a keypad key, else other.
func pickTypeName(isAlpha, isKeypad bool, alpha, keypad, other string) string {
	switch {
	case isAlpha:
		return alpha
	case isKeypad:
		return keypad
	}
	return other
}

func isKeypadKeysymName(name string) bool {
	sym, ok := parseKeysymName(name)
	return strings.HasPrefix(name, "KP_") || (ok && sym >= 0xff80 && sym <= 0xffbd)
}

// lowerUpperPair reports whether a and b name a lower case and an upper case
// letter.
func lowerUpperPair(a, b string) bool {
	ra, _ := keysymRune2(a)
	rb, _ := keysymRune2(b)
	return unicode.IsLower(ra) && unicode.IsUpper(rb)
}

func keysymRune2(name string) (rune, bool) {
	sym, _, dead := keysymFromName(name)
	if dead || sym == 0 {
		return 0, false
	}
	return keysymRune(sym)
}

// keysymFromName resolves an xkb keysym name, a U+ form or a 0x number. For a
// dead key it returns the dead keysym and the character the key produces with
// Space. Names this does not know give 0.
func keysymFromName(name string) (sym, spacing uint32, dead bool) {
	sym, ok := parseKeysymName(name)
	if !ok {
		return 0, 0, false
	}
	if d, ok := deadBySym()[sym]; ok {
		return sym, d.spacing, true
	}
	return normalizeKeysym(sym), 0, false
}

func parseKeysymName(name string) (uint32, bool) {
	if s, ok := xkbNames()[name]; ok {
		return s, true
	}
	if d, ok := deadKeys[name]; ok {
		return d.sym, true
	}
	if hex, ok := strings.CutPrefix(name, "0x"); ok {
		v, err := strconv.ParseUint(hex, 16, 32)
		return uint32(v), err == nil
	}
	if len(name) >= 2 && (name[0] == 'U' || name[0] == 'u') {
		if cp, err := strconv.ParseUint(name[1:], 16, 32); err == nil && cp >= 0x20 && cp <= 0x10ffff {
			return 0x01000000 + uint32(cp), true
		}
	}
	return 0, false
}
