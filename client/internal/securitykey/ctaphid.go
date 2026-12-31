package securitykey

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	reportSize = 64

	cmdInit      = 0x86
	cmdCBOR      = 0x90
	cmdCancel    = 0x91
	cmdKeepalive = 0xbb
	cmdError     = 0xbf

	broadcastChannel = 0xffffffff
	capabilityCBOR   = 0x04
	errChannelBusy   = 0x06

	initHeaderSize = 7
	contHeaderSize = 5
	nonceSize      = 8
	initSize       = 17
	maxMessageSize = reportSize - initHeaderSize + 128*(reportSize-contHeaderSize)

	transactionTimeout = 10 * time.Second
	readSlice          = 100 * time.Millisecond
)

// channel is a CTAPHID channel allocated on a device.
type channel struct {
	dev hidDevice
	id  uint32
	// cbor is whether the device implements CTAPHID_CBOR.
	cbor bool
}

// openChannel allocates a channel on the device.
func openChannel(ctx context.Context, dev hidDevice) (*channel, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate channel nonce: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, transactionTimeout)
	defer cancel()

	ch := &channel{dev: dev, id: broadcastChannel}
	if err := ch.send(cmdInit, nonce); err != nil {
		return nil, err
	}
	for {
		resp, err := ch.receive(ctx, cmdInit)
		if err != nil {
			return nil, fmt.Errorf("open channel: %w", err)
		}
		// Every program waiting on the broadcast channel sees every answer.
		if len(resp) < initSize || !bytes.Equal(resp[:nonceSize], nonce) {
			continue
		}
		ch.id = binary.BigEndian.Uint32(resp[nonceSize:])
		ch.cbor = resp[initSize-1]&capabilityCBOR != 0
		return ch, nil
	}
}

// transact sends a message and returns the answer to it.
func (c *channel) transact(ctx context.Context, cmd byte, payload []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, transactionTimeout)
	defer cancel()
	if err := c.send(cmd, payload); err != nil {
		return nil, err
	}
	return c.receive(ctx, cmd)
}

func (c *channel) send(cmd byte, payload []byte) error {
	if len(payload) > maxMessageSize {
		return fmt.Errorf("message of %d bytes is too long", len(payload))
	}
	report := make([]byte, reportSize)
	binary.BigEndian.PutUint32(report, c.id)
	report[4] = cmd
	binary.BigEndian.PutUint16(report[5:], uint16(len(payload)))
	payload = payload[copy(report[initHeaderSize:], payload):]
	if err := c.dev.write(report); err != nil {
		return fmt.Errorf("write report: %w", err)
	}

	for seq := byte(0); len(payload) > 0; seq++ {
		clear(report[4:])
		report[4] = seq
		payload = payload[copy(report[contHeaderSize:], payload):]
		if err := c.dev.write(report); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
	}
	return nil
}

// receive assembles the answer to cmd on the channel. When ctx ends it cancels the
// pending request on the device.
func (c *channel) receive(ctx context.Context, cmd byte) ([]byte, error) {
	var msg []byte
	total := -1
	seq := byte(0)
	for {
		if err := ctx.Err(); err != nil {
			_ = c.send(cmdCancel, nil)
			return nil, fmt.Errorf("wait for the security key: %w", err)
		}
		report, err := c.dev.read(readSlice)
		if err != nil {
			return nil, fmt.Errorf("read report: %w", err)
		}
		if len(report) < reportSize || binary.BigEndian.Uint32(report) != c.id {
			continue
		}

		switch {
		case total >= 0:
			if report[4] != seq {
				return nil, errors.New("security key answered out of sequence")
			}
			seq++
			msg = append(msg, report[contHeaderSize:reportSize]...)
		case report[4] == cmd:
			total = int(binary.BigEndian.Uint16(report[5:]))
			msg = append(msg, report[initHeaderSize:reportSize]...)
		case report[4] == cmdError:
			return nil, hidError(report[initHeaderSize])
		default:
			continue
		}
		if len(msg) >= total {
			return msg[:total], nil
		}
	}
}

func hidError(code byte) error {
	if code == errChannelBusy {
		return fmt.Errorf("CTAPHID channel busy: %w", ErrBusy)
	}
	return fmt.Errorf("CTAPHID error 0x%02x", code)
}
