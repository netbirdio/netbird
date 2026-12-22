//go:build js

package ws

// WriteBatch writes every message as its own binary message.
func (c *Conn) WriteBatch(bufs [][]byte) error {
	for _, b := range bufs {
		if _, err := c.Write(b); err != nil {
			return err
		}
	}
	return nil
}
