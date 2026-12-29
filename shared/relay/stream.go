package relay

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

const StreamMsgHeaderSize = 2

var ErrInvalidStreamMsgLength = errors.New("invalid stream message length")

// MarshalStreamMsg returns msg with its length prefix.
func MarshalStreamMsg(msg []byte, maxSize int) ([]byte, error) {
	if err := validateStreamMsgLength(len(msg), maxSize); err != nil {
		return nil, err
	}

	out := make([]byte, StreamMsgHeaderSize, StreamMsgHeaderSize+len(msg))
	binary.BigEndian.PutUint16(out, uint16(len(msg)))
	out = append(out, msg...)
	return out, nil
}

// UnmarshalStreamMsgHeader returns the length of the message that follows the header.
func UnmarshalStreamMsgHeader(header []byte, maxSize int) (int, error) {
	if len(header) < StreamMsgHeaderSize {
		return 0, fmt.Errorf("header of %d bytes: %w", len(header), ErrInvalidStreamMsgLength)
	}

	length := int(binary.BigEndian.Uint16(header))
	if err := validateStreamMsgLength(length, maxSize); err != nil {
		return 0, err
	}
	return length, nil
}

func validateStreamMsgLength(length, maxSize int) error {
	if length == 0 || length > maxSize || length > math.MaxUint16 {
		return fmt.Errorf("%d: %w", length, ErrInvalidStreamMsgLength)
	}
	return nil
}
