package server

import "time"

const (
	keysymControlL = 0xffe3
	keysymAltR     = 0xffea
	keysymAltGr    = 0xfe03

	// fakeCtrlWindow is how soon after Control_L the Alt_R press must follow
	// for the pair to be a Windows AltGr rather than a deliberate shortcut.
	fakeCtrlWindow = 50 * time.Millisecond
)

type keyEvent struct {
	keysym uint32
	down   bool
}

// altGrFilter turns the Control_L and Alt_R pair that a Windows viewer sends
// for the AltGr key into a single ISO_Level3_Shift. Windows reports AltGr as
// a left Control press followed within a few milliseconds by a right Alt, so
// the host would otherwise see a Ctrl+Alt shortcut instead of the AltGr
// layer. A Ctrl+Alt_R that a user presses on purpose arrives further apart
// and passes through unchanged. The zero value is ready to use and is not
// safe for concurrent use.
type altGrFilter struct {
	ctrlDown bool
	ctrlAt   time.Time
	// fakeCtrl is set while the viewer's Control_L is the AltGr half and
	// has been withdrawn from the host.
	fakeCtrl bool
	altGr    bool
}

// filter returns the key events to apply for one received key event.
func (f *altGrFilter) filter(now time.Time, keysym uint32, down bool) []keyEvent {
	switch keysym {
	case keysymControlL:
		return f.filterControl(now, down)
	case keysymAltR:
		return f.filterAltR(now, down)
	}
	return []keyEvent{{keysym, down}}
}

func (f *altGrFilter) filterControl(now time.Time, down bool) []keyEvent {
	ev := keyEvent{keysymControlL, down}
	if down {
		if f.fakeCtrl {
			// A repeat of the Control_L that is already withdrawn.
			return nil
		}
		f.ctrlDown, f.ctrlAt = true, now
		return []keyEvent{ev}
	}
	f.ctrlDown = false
	if f.fakeCtrl {
		f.fakeCtrl = false
		return nil
	}
	return []keyEvent{ev}
}

func (f *altGrFilter) filterAltR(now time.Time, down bool) []keyEvent {
	switch {
	case down && (f.altGr || f.fakeCtrl):
		// A repeat, or a second AltGr press while the viewer still holds the
		// Control_L of the first.
		f.altGr = true
		return []keyEvent{{keysymAltGr, true}}
	case down && f.ctrlDown && now.Sub(f.ctrlAt) <= fakeCtrlWindow:
		f.fakeCtrl, f.altGr = true, true
		return []keyEvent{{keysymControlL, false}, {keysymAltGr, true}}
	case !down && f.altGr:
		f.altGr = false
		return []keyEvent{{keysymAltGr, false}}
	}
	return []keyEvent{{keysymAltR, down}}
}
