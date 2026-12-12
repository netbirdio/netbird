//go:build linux && !android

package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/vnc/pipewire"
	"github.com/netbirdio/netbird/client/vnc/portal"
)

// portalSwitchTimeout bounds the portal call that hands out a new PipeWire
// socket on a display switch.
const portalSwitchTimeout = 10 * time.Second

// streamToken marks the frames of one PipeWire stream. It has a field so
// every allocation has a distinct address.
type streamToken struct{ _ byte }

// Displays reports the monitors the portal session grants, each identified
// by its PipeWire node, and the one being captured.
func (c *PortalCapturer) Displays() ([]Display, DisplayID, error) {
	return portalDisplays(c.session.Streams()), DisplayID(c.session.Stream().NodeID), nil
}

// SelectDisplay switches capture and pointer input to the monitor stream
// with the given node. The portal hands out a fresh PipeWire socket for the
// new stream, since the previous one belongs to the stream it opened.
func (c *PortalCapturer) SelectDisplay(id DisplayID) error {
	c.switchMu.Lock()
	defer c.switchMu.Unlock()

	node := uint32(id)
	if !portalHasStream(c.session.Streams(), node) {
		return errUnknownDisplay
	}
	if c.session.Stream().NodeID == node {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), portalSwitchTimeout)
	defer cancel()
	fd, err := c.session.OpenPipeWireFD(ctx)
	if err != nil {
		return err
	}

	tok := &streamToken{}
	c.mu.Lock()
	prevTok := c.active
	c.active = tok
	c.mu.Unlock()

	stream, err := pipewire.Open(fd, node, c.frameHandler(tok))
	if err != nil {
		c.mu.Lock()
		c.active = prevTok
		c.mu.Unlock()
		return fmt.Errorf("open pipewire stream for node %d: %w", node, err)
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		stream.Close()
		return errors.New("portal capturer closed")
	}
	old := c.stream
	c.stream = stream
	c.mu.Unlock()
	go c.watchStream(stream)
	old.Close()

	if err := c.session.SelectStream(node); err != nil {
		// The stream was checked above and the list never changes.
		log.Warnf("portal: select stream %d for input: %v", node, err)
	}
	log.Infof("portal: capturing node %d", node)
	return nil
}

func portalHasStream(streams []portal.Stream, node uint32) bool {
	for _, st := range streams {
		if st.NodeID == node {
			return true
		}
	}
	return false
}

// portalDisplays turns the granted streams into the display list. The
// portal reports no monitor names, so they are numbered in its order.
func portalDisplays(streams []portal.Stream) []Display {
	out := make([]Display, 0, len(streams))
	for i, st := range streams {
		out = append(out, Display{
			ID:     DisplayID(st.NodeID),
			Name:   fmt.Sprintf("Monitor %d", i+1),
			X:      st.X,
			Y:      st.Y,
			Width:  st.Width,
			Height: st.Height,
		})
	}
	return out
}
