//go:build !js

package ws

import (
	"context"
	"fmt"
	"os"

	"github.com/netbirdio/websocket"
	log "github.com/sirupsen/logrus"
)

// WriteBatch writes every message as its own binary message and flushes them together.
func (c *Conn) WriteBatch(bufs [][]byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.writeTimer.Reset(c.writeTimeout)
	n, err := c.writeBatch(bufs)
	if !c.writeTimer.Stop() && err != nil {
		return 0, fmt.Errorf("write timed out after %s: %w", c.writeTimeout, os.ErrDeadlineExceeded)
	}
	return n, err
}

func (c *Conn) writeBatch(bufs [][]byte) (int, error) {
	bw, err := c.BulkWriter(context.Background())
	if err != nil {
		return 0, err
	}
	closed := false
	defer func() {
		if closed {
			return
		}
		if closeErr := bw.Close(); closeErr != nil {
			log.Debugf("failed to close the bulk writer after a write error: %v", closeErr)
		}
	}()

	n := 0
	for _, b := range bufs {
		if err := bw.Write(websocket.MessageBinary, b); err != nil {
			return 0, err
		}
		n += len(b)
	}

	closed = true
	if err := bw.Close(); err != nil {
		return 0, err
	}
	return n, nil
}
