//go:build linux

package server

import (
	"errors"
	"fmt"
	"unsafe"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// consoleTTY is the console device whose keymap uinput events are decoded
// with: /dev/tty0 always names the foreground virtual terminal.
const consoleTTY = "/dev/tty0"

// kdgkbled is KDGKBLED from linux/kd.h, which reads the keyboard lock flags,
// and ledCap the Caps Lock one.
const (
	kdgkbled = 0x4B64
	ledCap   = 0x04
)

// Debian and Ubuntu consoles bind Caps Lock to CtrlL_Lock, whose keymap tables
// (lockTab added to a table index) hold the letters with their case swapped.
const (
	kCtrlLLock = 0x0a06
	lockTab    = 1 << 6
)

// kdgkbent is KDGKBENT from linux/kd.h, which reads one keymap entry.
const kdgkbent = 0x4B46

// Keymap tables (linux/keyboard.h), indexed by the modifier bits held: the
// character a key produces unmodified, with Shift (KG_SHIFT), with AltGr
// (KG_ALTGR), and with both.
const (
	kNormTab       = 0
	kShiftTab      = 1
	kAltGrTab      = 2
	kShiftAltGrTab = 3
)

// Key types (linux/keyboard.h). KT_LATIN and KT_LETTER carry a Latin-1
// character in the low byte; ktNrTypes is NR_TYPES, one past the last real
// type, which is how Unicode entries are told apart.
const (
	ktLatin   = 0
	ktLetter  = 11
	ktNrTypes = 15
)

// kbEntry mirrors struct kbentry.
type kbEntry struct {
	table uint8
	index uint8
	value uint16
}

// consoleKey is the key that types a character on the console's active layout,
// and the modifier that has to be held for it.
type consoleKey struct {
	code  uint16
	shift bool
	altGr bool
	// dead is set for a character only a dead key gives: the key is tapped
	// and then Space, which turns the accent into its own character.
	dead bool
	// letter is set for an entry Caps Lock applies to.
	letter bool
}

// consoleCapsLockOn reports whether the foreground console has Caps Lock on.
func consoleCapsLockOn() bool {
	fd, err := unix.Open(consoleTTY, unix.O_RDONLY|unix.O_NOCTTY, 0)
	if err != nil {
		log.Tracef("open %s: %v", consoleTTY, err)
		return false
	}
	defer unix.Close(fd)

	var flags uint8
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), kdgkbled, uintptr(unsafe.Pointer(&flags))); errno != 0 {
		log.Tracef("KDGKBLED on %s: %v", consoleTTY, errno)
		return false
	}
	return flags&ledCap != 0
}

// readConsoleKeymap reads the active console keymap and returns, for every
// printable character it can type, the key that types it. Tables are read from
// fewest modifiers to most (plain, Shift, AltGr, Shift+AltGr), and the first
// one to produce a character wins, so a character reachable more than one way
// gets the simplest. A key that gives a character directly beats a dead key for
// it, whichever table each is in.
//
// The kernel decodes uinput key codes with this same keymap, which is what makes
// it the right source. A fixed US table types the wrong characters on any other
// layout, including into a password prompt on the console.
func readConsoleKeymap(tty string) (map[rune]consoleKey, bool, error) {
	fd, err := unix.Open(tty, unix.O_RDONLY|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, false, fmt.Errorf("open %s: %w", tty, err)
	}
	defer unix.Close(fd)

	lockEntry, err := consoleEntry(fd, kNormTab, keyCapsLock)
	ctrlLock := err == nil && lockEntry == kCtrlLLock

	tables := []struct {
		table uint8
		key   consoleKey
	}{
		{kNormTab, consoleKey{}},
		{kShiftTab, consoleKey{shift: true}},
		{kAltGrTab, consoleKey{altGr: true}},
		{kShiftAltGrTab, consoleKey{shift: true, altGr: true}},
	}

	out := make(map[rune]consoleKey)
	dead := make(map[rune]consoleKey)
	for _, tab := range tables {
		if err := addConsoleTable(fd, tty, tab.table, tab.key, ctrlLock, out, dead); err != nil {
			return nil, false, err
		}
	}
	// A character a key gives directly beats one behind a dead key.
	for r, key := range dead {
		if _, direct := out[r]; !direct {
			out[r] = key
		}
	}
	if len(out) == 0 {
		return nil, false, errors.New("console keymap has no printable entries")
	}
	return out, ctrlLock, nil
}

// addConsoleTable reads one keymap table and records, in out and dead, the
// characters it adds that an earlier table did not already give. base carries
// the modifiers the table stands for.
func addConsoleTable(fd int, tty string, table uint8, base consoleKey, ctrlLock bool, out, dead map[rune]consoleKey) error {
	for code := 1; code < 256; code++ {
		value, err := consoleEntry(fd, table, uint8(code))
		if err != nil {
			if table == kNormTab && code == 1 {
				return fmt.Errorf("KDGKBENT on %s: %w", tty, err)
			}
			continue
		}
		key := base
		key.code = uint16(code)
		if r, ok := consoleDeadRune(value); ok {
			key.dead = true
			if _, taken := dead[r]; !taken {
				dead[r] = key
			}
			continue
		}
		r, ok := consoleKeymapRune(value)
		if !ok {
			continue
		}
		key.letter = value>>8 == ktLetter
		if ctrlLock {
			key.letter = consoleLockSwaps(fd, table, uint8(code), value)
		}
		if _, taken := out[r]; !taken {
			out[r] = key
		}
	}
	return nil
}

// consoleEntry reads one keymap entry.
func consoleEntry(fd int, table, code uint8) (uint16, error) {
	e := kbEntry{table: table, index: code}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), kdgkbent, uintptr(unsafe.Pointer(&e))); errno != 0 {
		return 0, errno
	}
	return e.value, nil
}

// consoleLockSwaps reports whether CtrlL_Lock swaps the case of an entry.
func consoleLockSwaps(fd int, table, code uint8, value uint16) bool {
	locked, err := consoleEntry(fd, table|lockTab, code)
	if err != nil {
		return false
	}
	shifted, err := consoleEntry(fd, table^kShiftTab, code)
	return err == nil && lockSwapsCase(value, locked, shifted)
}

// lockSwapsCase reports whether an entry turns into its Shift counterpart under
// the lock.
func lockSwapsCase(value, locked, shifted uint16) bool {
	return locked != value && locked == shifted
}

// consoleKeymapRune decodes a KDGKBENT value into the character it types.
// Unicode entries come back as the code point XOR 0xf000, which leaves their
// type byte at NR_TYPES or above, the same test dumpkeys applies; Latin-1 ones
// carry a real type and the character in the low byte. Everything else
// (function keys, modifiers, dead keys, holes) types no character of its own.
func consoleKeymapRune(v uint16) (rune, bool) {
	var r rune
	switch t := v >> 8; {
	case t >= ktNrTypes:
		r = rune(v ^ 0xf000)
	case t == ktLatin || t == ktLetter:
		r = rune(v & 0xff)
	default:
		return 0, false
	}
	return r, r >= 0x20 && r != 0x7f
}

// ktDead is KT_DEAD (linux/keyboard.h). Its values 0 to 5 are the grave,
// acute, circumflex, tilde, diaeresis and cedilla accents.
const ktDead = 4

// consoleDeadRune decodes a dead key entry into the character the accent
// gives when Space follows it, as the kernel's compose table has it.
func consoleDeadRune(v uint16) (rune, bool) {
	if v>>8 != ktDead {
		return 0, false
	}
	spacing := map[uint16]rune{0: '`', 1: '\'', 2: '^', 3: '~', 4: '"', 5: ','}
	r, ok := spacing[v&0xff]
	return r, ok
}

// keymapCodes returns the key codes a console keymap uses, so the uinput device
// can advertise every one of them.
func keymapCodes(km map[rune]consoleKey) []uint16 {
	codes := make([]uint16, 0, len(km))
	for _, k := range km {
		codes = append(codes, k.code)
	}
	return codes
}
