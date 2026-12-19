//go:build (linux && !android) || freebsd

package server

import (
	"errors"
	"fmt"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

const (
	// clipboardReplyTimeout bounds each wait on another client: the selection
	// owner's SelectionNotify, and every chunk of an incremental transfer.
	clipboardReplyTimeout = time.Second
	// clipboardReadTimeout bounds a whole read, so an owner that keeps
	// feeding incremental chunks cannot hold the reader forever.
	clipboardReadTimeout = 5 * time.Second
	// clipboardMaxBytes caps the clipboard text read from another client.
	clipboardMaxBytes = maxCutTextBytes
	// incrSendTimeout is how long an outgoing incremental transfer may wait
	// for the requester to take the next chunk before it is dropped.
	incrSendTimeout = 10 * time.Second
	// maxIncrSends caps concurrent outgoing incremental transfers, each of
	// which pins a copy of the clipboard text.
	maxIncrSends = 8
	// clipboardEventBuffer is how many events for our window are queued for
	// a read in progress before further ones are dropped.
	clipboardEventBuffer = 64
	// changePropertyHeaderBytes is the fixed part of a ChangeProperty request.
	changePropertyHeaderBytes = 24
	// maxPropertyChunk bounds a single property write, well inside what any
	// server accepts without the BIG-REQUESTS extension.
	maxPropertyChunk = 64 * 1024

	clipboardPropertyName = "NETBIRD_SELECTION"
)

var (
	errClipboardTimeout = errors.New("timed out waiting for the selection owner")
	errClipboardClosed  = errors.New("clipboard connection closed")
)

// clipAtoms holds the interned atoms the selection protocol needs beyond the
// predefined STRING, ATOM and INTEGER.
type clipAtoms struct {
	clipboard  xproto.Atom
	targets    xproto.Atom
	utf8String xproto.Atom
	text       xproto.Atom
	incr       xproto.Atom
	// property is the property on our window that owners write converted
	// selections into.
	property xproto.Atom
}

// selectionReply is the property contents that answer a SelectionRequest.
type selectionReply struct {
	typ    xproto.Atom
	format byte
	data   []byte
}

// incrKey identifies an outgoing incremental transfer by the requester's
// window and the property it asked the data to be written to.
type incrKey struct {
	win  xproto.Window
	prop xproto.Atom
}

// incrSend is an outgoing incremental (INCR) transfer: the data still to be
// written, handed out one chunk each time the requester deletes the property.
type incrSend struct {
	typ          xproto.Atom
	data         []byte
	chunk        int
	lastActivity time.Time
}

// next returns the next chunk to write. Once the data is exhausted it returns
// an empty chunk and done, which is the zero-length write that ends the
// transfer.
func (s *incrSend) next() (chunk []byte, done bool) {
	if len(s.data) == 0 {
		return nil, true
	}
	n := min(s.chunk, len(s.data))
	chunk, s.data = s.data[:n], s.data[n:]
	return chunk, false
}

// x11Clipboard implements the CLIPBOARD selection over its own X connection.
// The connection is separate from the injector's XTest connection because
// owning a selection means answering other clients' SelectionRequests from an
// event loop, and those events must not mix with input injection. The
// connection is dialled on first use and redialled after the server goes
// away.
type x11Clipboard struct {
	dial func() (*xgb.Conn, error)

	// getMu serialises reads: a read consumes the events for our window
	// while it waits on the owner.
	getMu sync.Mutex

	// mu guards every field below.
	mu       sync.Mutex
	closed   bool
	conn     *xgb.Conn
	win      xproto.Window
	atoms    clipAtoms
	chunk    int
	loopDone chan struct{}
	lastDial time.Time
	// owned reports whether we hold CLIPBOARD, serving ownedText.
	owned     bool
	ownedText string
	// ownGen counts the times Set took ownership, so a check started before
	// a later Set cannot clear the ownership that Set took.
	ownGen uint64
	sends  map[incrKey]*incrSend
	// waiter receives SelectionNotify and PropertyNotify events for our
	// window while a read is in progress.
	waiter chan xgb.Event
}

// newX11Clipboard returns a clipboard that connects with dial on first use.
func newX11Clipboard(dial func() (*xgb.Conn, error)) *x11Clipboard {
	return &x11Clipboard{dial: dial}
}

// Set takes ownership of CLIPBOARD and serves text to clients that paste.
func (c *x11Clipboard) Set(text string) {
	c.mu.Lock()
	if !c.connectLocked() {
		c.mu.Unlock()
		return
	}
	conn, win, sel := c.conn, c.win, c.atoms.clipboard
	c.owned, c.ownedText = true, text
	c.ownGen++
	gen := c.ownGen
	// ICCCM asks for the timestamp of the triggering event rather than
	// CurrentTime, but the text arrives from the VNC client with no X event
	// behind it. Ownership is confirmed below instead. The request is queued
	// under mu together with the new generation, so a SelectionClear check that
	// reads this generation asks the server after the request, on the same
	// connection, and sees it.
	xproto.SetSelectionOwner(conn, win, sel, xproto.TimeCurrentTime)
	c.mu.Unlock()

	reply, err := xproto.GetSelectionOwner(conn, sel).Reply()
	if err == nil && reply.Owner == win {
		return
	}
	c.mu.Lock()
	if c.conn == conn && c.ownGen == gen {
		c.owned, c.ownedText = false, ""
	}
	c.mu.Unlock()
	if err != nil {
		log.Debugf("X11 clipboard: confirm ownership: %v", err)
		return
	}
	log.Debugf("X11 clipboard: ownership not acquired, owner is window %d", reply.Owner)
}

// Get returns the current CLIPBOARD text, or "" when there is none, the owner
// does not answer in time or offers no text.
func (c *x11Clipboard) Get() string {
	c.getMu.Lock()
	defer c.getMu.Unlock()

	c.mu.Lock()
	if !c.connectLocked() {
		c.mu.Unlock()
		return ""
	}
	if c.owned {
		text := c.ownedText
		c.mu.Unlock()
		return text
	}
	events := make(chan xgb.Event, clipboardEventBuffer)
	c.waiter = events
	r := selectionReader{
		conn:     c.conn,
		win:      c.win,
		atoms:    c.atoms,
		events:   events,
		done:     c.loopDone,
		deadline: time.Now().Add(clipboardReadTimeout),
	}
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		if c.waiter == events {
			c.waiter = nil
		}
		c.mu.Unlock()
	}()

	text, err := r.read()
	if err != nil {
		// Runs every clipboard poll, so an owner that never answers would
		// repeat this line every two seconds.
		log.Tracef("X11 clipboard read: %v", err)
		return ""
	}
	return text
}

// Close closes the connection and waits for the event loop to exit.
// It is safe to call more than once.
func (c *x11Clipboard) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	conn, done := c.conn, c.loopDone
	c.mu.Unlock()

	if conn == nil {
		return
	}
	conn.Close()
	<-done
}

// connectLocked makes sure a connection with a running event loop exists,
// dialling at most once per x11InjectorLiveCheck so a missing X server is not
// hammered from the clipboard poll. Caller must hold mu.
func (c *x11Clipboard) connectLocked() bool {
	if c.conn != nil {
		return true
	}
	if c.closed || time.Since(c.lastDial) < x11InjectorLiveCheck {
		return false
	}
	c.lastDial = time.Now()

	conn, err := c.dial()
	if err != nil {
		log.Debugf("X11 clipboard connect: %v", err)
		return false
	}
	win, atoms, err := setupClipboardWindow(conn)
	if err != nil {
		conn.Close()
		log.Debugf("X11 clipboard setup: %v", err)
		return false
	}

	c.conn = conn
	c.win = win
	c.atoms = atoms
	c.chunk = propertyChunkSize(xproto.Setup(conn).MaximumRequestLength)
	c.sends = make(map[incrKey]*incrSend)
	done := make(chan struct{})
	c.loopDone = done
	go c.eventLoop(conn, win, done)
	log.Debugf("X11 clipboard connected (window %d, chunk %d bytes)", win, c.chunk)
	return true
}

// eventLoop dispatches events from conn until it closes.
func (c *x11Clipboard) eventLoop(conn *xgb.Conn, win xproto.Window, done chan struct{}) {
	defer close(done)
	for {
		ev, xerr := conn.WaitForEvent()
		if ev == nil && xerr == nil {
			c.connLost(conn)
			return
		}
		if xerr != nil {
			// Typically BadWindow from a requester that went away
			// mid-transfer.
			log.Tracef("X11 clipboard: %v", xerr)
			continue
		}
		c.handleEvent(conn, win, ev)
	}
}

// connLost forgets conn once its event loop has seen it close. Ownership goes
// with it: a restarted server has no record of us owning anything.
func (c *x11Clipboard) connLost(conn *xgb.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != conn {
		return
	}
	c.conn = nil
	c.owned, c.ownedText = false, ""
	c.sends = nil
	if !c.closed {
		log.Debugf("X11 clipboard connection closed, reconnecting on next use")
	}
}

func (c *x11Clipboard) handleEvent(conn *xgb.Conn, win xproto.Window, ev xgb.Event) {
	switch e := ev.(type) {
	case xproto.SelectionRequestEvent:
		c.handleSelectionRequest(conn, win, e)
	case xproto.SelectionClearEvent:
		c.handleSelectionClear(conn, win, e)
	case xproto.SelectionNotifyEvent:
		if e.Requestor == win { // codespell:ignore requestor
			c.forward(ev)
		}
	case xproto.PropertyNotifyEvent:
		if e.Window == win {
			c.forward(ev)
			return
		}
		c.continueIncrSend(conn, e)
	}
}

// forward hands an event for our window to the read in progress, if any.
func (c *x11Clipboard) forward(ev xgb.Event) {
	c.mu.Lock()
	w := c.waiter
	c.mu.Unlock()
	if w == nil {
		return
	}
	select {
	case w <- ev:
	default:
		log.Tracef("X11 clipboard: read queue full, dropping %T", ev)
	}
}

// handleSelectionRequest answers another client asking for our selection.
// Anything we cannot serve is refused with a SelectionNotify carrying property
// None, as ICCCM 2.2 requires.
func (c *x11Clipboard) handleSelectionRequest(conn *xgb.Conn, win xproto.Window, e xproto.SelectionRequestEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Obsolete requesters leave the property None and expect the target
	// atom to be used as the property name.
	property := e.Property
	if property == xproto.AtomNone {
		property = e.Target
	}

	answered := xproto.Atom(xproto.AtomNone)
	if e.Owner == win && e.Selection == c.atoms.clipboard && c.owned &&
		c.serveTargetLocked(conn, e.Requestor, e.Target, property) { // codespell:ignore requestor
		answered = property
	} else {
		log.Debugf("X11 clipboard: refused request for target atom %d (owned: %v)", e.Target, c.owned)
	}

	notify := xproto.SelectionNotifyEvent{
		Time:      e.Time,
		Requestor: e.Requestor, // codespell:ignore requestor
		Selection: e.Selection,
		Target:    e.Target,
		Property:  answered,
	}
	xproto.SendEvent(conn, false, e.Requestor, xproto.EventMaskNoEvent, string(notify.Bytes())) // codespell:ignore requestor
}

// serveTargetLocked writes the reply for target into the requester's
// property, starting an incremental transfer when the data does not fit in
// one request. Caller must hold mu.
func (c *x11Clipboard) serveTargetLocked(conn *xgb.Conn, requester xproto.Window, target, property xproto.Atom) bool {
	r, ok := replyForTarget(target, c.atoms, c.ownedText)
	if !ok {
		return false
	}
	if len(r.data) <= c.chunk {
		units := uint32(len(r.data)) / (uint32(r.format) / 8)
		xproto.ChangeProperty(conn, xproto.PropModeReplace, requester, property, r.typ, r.format, units, r.data)
		return true
	}

	c.pruneSendsLocked()
	if len(c.sends) >= maxIncrSends {
		log.Debugf("X11 clipboard: %d incremental transfers in flight, refusing another", len(c.sends))
		return false
	}
	// The requester deleting the property is what asks for the next chunk,
	// so watch its window before announcing the transfer.
	xproto.ChangeWindowAttributes(conn, requester, xproto.CwEventMask, []uint32{xproto.EventMaskPropertyChange})
	size := make([]byte, 4)
	xgb.Put32(size, uint32(len(r.data)))
	xproto.ChangeProperty(conn, xproto.PropModeReplace, requester, property, c.atoms.incr, 32, 1, size)
	c.sends[incrKey{win: requester, prop: property}] = &incrSend{
		typ:          r.typ,
		data:         r.data,
		chunk:        c.chunk,
		lastActivity: time.Now(),
	}
	log.Debugf("X11 clipboard: serving %d bytes to window %d incrementally", len(r.data), requester)
	return true
}

// continueIncrSend writes the next chunk of an outgoing incremental transfer
// once the requester has deleted the previous one.
func (c *x11Clipboard) continueIncrSend(conn *xgb.Conn, e xproto.PropertyNotifyEvent) {
	if e.State != xproto.PropertyDelete {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	key := incrKey{win: e.Window, prop: e.Atom}
	s, ok := c.sends[key]
	if !ok {
		return
	}
	chunk, done := s.next()
	xproto.ChangeProperty(conn, xproto.PropModeReplace, e.Window, e.Atom, s.typ, 8, uint32(len(chunk)), chunk)
	s.lastActivity = time.Now()
	if !done {
		return
	}
	delete(c.sends, key)
	if !c.sendingToLocked(e.Window) {
		xproto.ChangeWindowAttributes(conn, e.Window, xproto.CwEventMask, []uint32{xproto.EventMaskNoEvent})
	}
}

// sendingToLocked reports whether an incremental transfer to win is still in
// flight. Caller must hold mu.
func (c *x11Clipboard) sendingToLocked(win xproto.Window) bool {
	for k := range c.sends {
		if k.win == win {
			return true
		}
	}
	return false
}

// pruneSendsLocked drops incremental transfers whose requester stopped taking
// chunks, typically because it exited. Caller must hold mu.
func (c *x11Clipboard) pruneSendsLocked() {
	for k, s := range c.sends {
		if time.Since(s.lastActivity) > incrSendTimeout {
			log.Debugf("X11 clipboard: dropping stalled incremental transfer to window %d", k.win)
			delete(c.sends, k)
		}
	}
}

// handleSelectionClear records that another client took CLIPBOARD. Events
// are processed after the fact, so a SelectionClear from an earlier loss can
// arrive after Set has taken ownership again; the server is asked who owns the
// selection now rather than trusting the event.
func (c *x11Clipboard) handleSelectionClear(conn *xgb.Conn, win xproto.Window, e xproto.SelectionClearEvent) {
	c.mu.Lock()
	sel, gen := c.atoms.clipboard, c.ownGen
	c.mu.Unlock()
	if e.Owner != win || e.Selection != sel {
		return
	}
	reply, err := xproto.GetSelectionOwner(conn, sel).Reply()
	if err == nil && reply.Owner == win {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != conn || !c.owned || c.ownGen != gen {
		return
	}
	c.owned, c.ownedText = false, ""
	log.Debugf("X11 clipboard: another client took ownership")
}

// selectionReader reads CLIPBOARD from its current owner into our window's
// property, following ICCCM 2.4 and the INCR protocol of ICCCM 2.7.2.
type selectionReader struct {
	conn     *xgb.Conn
	win      xproto.Window
	atoms    clipAtoms
	events   <-chan xgb.Event
	done     <-chan struct{}
	deadline time.Time
}

func (r *selectionReader) read() (string, error) {
	owner, err := xproto.GetSelectionOwner(r.conn, r.atoms.clipboard).Reply()
	if err != nil {
		return "", fmt.Errorf("query clipboard owner: %w", err)
	}
	if owner.Owner == xproto.WindowNone {
		return "", nil
	}
	for _, target := range []xproto.Atom{r.atoms.utf8String, xproto.AtomString} {
		text, ok, err := r.convert(target)
		if err != nil {
			return "", err
		}
		if ok {
			return text, nil
		}
	}
	return "", nil
}

// convert asks the owner for target and reports false when it refuses.
func (r *selectionReader) convert(target xproto.Atom) (string, bool, error) {
	xproto.DeleteProperty(r.conn, r.win, r.atoms.property)
	xproto.ConvertSelection(r.conn, r.win, r.atoms.clipboard, target, r.atoms.property, xproto.TimeCurrentTime)

	ev, err := r.wait(func(ev xgb.Event) bool {
		n, ok := ev.(xproto.SelectionNotifyEvent)
		return ok && n.Selection == r.atoms.clipboard && n.Target == target
	})
	if err != nil {
		return "", false, fmt.Errorf("convert to atom %d: %w", target, err)
	}
	if ev.(xproto.SelectionNotifyEvent).Property == xproto.AtomNone {
		return "", false, nil
	}
	return r.readProperty()
}

// readProperty reads and deletes the converted selection, following an INCR
// transfer when the owner announces one.
func (r *selectionReader) readProperty() (string, bool, error) {
	p, err := r.getProperty()
	if err != nil {
		return "", false, err
	}
	if p.Type == r.atoms.incr {
		// getProperty deleted the INCR property, which tells the owner to
		// start sending chunks.
		return r.readIncr()
	}
	text, ok := decodeSelection(p.Type, p.Value, r.atoms)
	return text, ok, nil
}

// readIncr collects the chunks of an incremental transfer. Each chunk is
// announced by the owner writing the property, and taken by deleting it; a
// zero-length write ends the transfer. Data past clipboardMaxBytes is read
// and discarded so the owner can finish.
func (r *selectionReader) readIncr() (string, bool, error) {
	var buf []byte
	var typ xproto.Atom
	for {
		if _, err := r.wait(r.isNewValue); err != nil {
			return "", false, fmt.Errorf("incremental transfer: %w", err)
		}
		p, err := r.getProperty()
		if err != nil {
			return "", false, err
		}
		// A notification left over from before the transfer started finds
		// no property at all, while the real end is an existing property
		// of zero length.
		if p.Type == xproto.AtomNone {
			continue
		}
		if len(p.Value) == 0 {
			break
		}
		typ = p.Type
		buf = appendCapped(buf, p.Value, clipboardMaxBytes)
	}
	text, ok := decodeSelection(typ, buf, r.atoms)
	return text, ok, nil
}

func (r *selectionReader) isNewValue(ev xgb.Event) bool {
	n, ok := ev.(xproto.PropertyNotifyEvent)
	return ok && n.Window == r.win && n.Atom == r.atoms.property && n.State == xproto.PropertyNewValue
}

// getProperty reads our property, up to clipboardMaxBytes, and deletes it.
func (r *selectionReader) getProperty() (*xproto.GetPropertyReply, error) {
	p, err := xproto.GetProperty(r.conn, true, r.win, r.atoms.property,
		xproto.GetPropertyTypeAny, 0, clipboardMaxBytes/4+1).Reply()
	if err != nil {
		return nil, fmt.Errorf("read selection property: %w", err)
	}
	// The server only honours delete when the whole value was returned.
	if p.BytesAfter > 0 {
		xproto.DeleteProperty(r.conn, r.win, r.atoms.property)
	}
	return p, nil
}

// wait returns the first event matching match, discarding others, or an error
// on timeout or when the connection closes.
func (r *selectionReader) wait(match func(xgb.Event) bool) (xgb.Event, error) {
	timeout := min(clipboardReplyTimeout, time.Until(r.deadline))
	if timeout <= 0 {
		return nil, errClipboardTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case ev := <-r.events:
			if match(ev) {
				return ev, nil
			}
		case <-timer.C:
			return nil, errClipboardTimeout
		case <-r.done:
			return nil, errClipboardClosed
		}
	}
}

// setupClipboardWindow creates the unmapped window that owns the selection
// and receives converted selections, and interns the atoms.
func setupClipboardWindow(conn *xgb.Conn) (xproto.Window, clipAtoms, error) {
	setup := xproto.Setup(conn)
	if len(setup.Roots) == 0 {
		return 0, clipAtoms{}, fmt.Errorf("no X11 screens")
	}
	atoms, err := internClipAtoms(conn)
	if err != nil {
		return 0, clipAtoms{}, err
	}
	win, err := xproto.NewWindowId(conn)
	if err != nil {
		return 0, clipAtoms{}, fmt.Errorf("allocate window id: %w", err)
	}
	if err := xproto.CreateWindowChecked(conn, 0, win, setup.Roots[0].Root, 0, 0, 1, 1, 0,
		xproto.WindowClassInputOnly, 0, xproto.CwEventMask,
		[]uint32{xproto.EventMaskPropertyChange}).Check(); err != nil {
		return 0, clipAtoms{}, fmt.Errorf("create clipboard window: %w", err)
	}
	return win, atoms, nil
}

func internClipAtoms(conn *xgb.Conn) (clipAtoms, error) {
	names := []string{"CLIPBOARD", "TARGETS", "UTF8_STRING", "TEXT", "INCR", clipboardPropertyName}
	cookies := make([]xproto.InternAtomCookie, len(names))
	for i, name := range names {
		cookies[i] = xproto.InternAtom(conn, false, uint16(len(name)), name)
	}
	ids := make([]xproto.Atom, len(names))
	for i, cookie := range cookies {
		reply, err := cookie.Reply()
		if err != nil {
			return clipAtoms{}, fmt.Errorf("intern atom %s: %w", names[i], err)
		}
		ids[i] = reply.Atom
	}
	return clipAtoms{
		clipboard:  ids[0],
		targets:    ids[1],
		utf8String: ids[2],
		text:       ids[3],
		incr:       ids[4],
		property:   ids[5],
	}, nil
}

// replyForTarget returns what to write for a request for target while owning
// text, and false for a target we do not serve. TEXT is answered as
// UTF8_STRING, which ICCCM allows since the reply type names the encoding;
// STRING is Latin-1 by definition.
func replyForTarget(target xproto.Atom, atoms clipAtoms, text string) (selectionReply, bool) {
	switch target {
	case xproto.AtomNone:
		return selectionReply{}, false
	case atoms.targets:
		list := []xproto.Atom{atoms.targets, atoms.utf8String, xproto.AtomString, atoms.text}
		data := make([]byte, 4*len(list))
		for i, a := range list {
			xgb.Put32(data[4*i:], uint32(a))
		}
		return selectionReply{typ: xproto.AtomAtom, format: 32, data: data}, true
	case atoms.utf8String, atoms.text:
		return selectionReply{typ: atoms.utf8String, format: 8, data: []byte(text)}, true
	case xproto.AtomString:
		return selectionReply{typ: xproto.AtomString, format: 8, data: utf8ToLatin1(text)}, true
	default:
		return selectionReply{}, false
	}
}

// decodeSelection turns a converted selection into UTF-8 text, reporting
// false for a type that is not text we asked for.
func decodeSelection(typ xproto.Atom, data []byte, atoms clipAtoms) (string, bool) {
	switch typ {
	case atoms.utf8String:
		return string(data), true
	case xproto.AtomString:
		return latin1ToUTF8(data), true
	default:
		return "", false
	}
}

// propertyChunkSize is the largest property value one ChangeProperty request
// carries, given the server's maximum request length in 4-byte units. Larger
// clipboard contents go out incrementally.
func propertyChunkSize(maxRequestUnits uint16) int {
	n := int(maxRequestUnits)*4 - changePropertyHeaderBytes
	return max(min(n, maxPropertyChunk), 1)
}

// appendCapped appends chunk to buf without letting buf grow past limit.
func appendCapped(buf, chunk []byte, limit int) []byte {
	room := limit - len(buf)
	if room <= 0 {
		return buf
	}
	if len(chunk) > room {
		chunk = chunk[:room]
	}
	return append(buf, chunk...)
}
