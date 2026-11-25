package messages

import (
	"encoding/binary"
	"fmt"
	"math"
)

const (
	ExtTypeRawPath byte = 2

	SessionPeerIDSize = 8
	RawProbeIDSize    = 16
	RawNonceSize      = 8

	RawTransportHeaderSize = sizeOfProtoHeader + SessionPeerIDSize
	RawHeadroom            = headerTotalSizeTransport - RawTransportHeaderSize
	RawProbeMinSize        = offsetRawProbeFlags + sizeOfRawFlags

	sizeOfRawFlags       = 1
	sizeOfExtEntryHeader = 3

	offsetRawProbeEcho  = sizeOfProtoHeader + RawProbeIDSize
	offsetRawProbeFlags = offsetRawProbeEcho + RawNonceSize

	offsetRawReplyEcho   = sizeOfProtoHeader + sizeOfRawFlags
	offsetRawReplyNonce  = offsetRawReplyEcho + RawNonceSize
	rawProbeReplyMinSize = offsetRawReplyNonce + RawNonceSize

	rawProbeAckSize = sizeOfProtoHeader + RawNonceSize

	rawProbeFlagUp    byte = 1
	rawReplyFlagBound byte = 1
)

type SessionPeerID [SessionPeerIDSize]byte

type RawProbeID [RawProbeIDSize]byte

type RawNonce [RawNonceSize]byte

type RawProbe struct {
	ID   RawProbeID
	Echo RawNonce
	Up   bool
}

type RawProbeReply struct {
	Bound bool
	Echo  RawNonce
	Nonce RawNonce
}

func AppendExtEntry(ext []byte, typ byte, value []byte) ([]byte, error) {
	if len(value) > math.MaxUint16 {
		return nil, fmt.Errorf("extension entry of %d bytes: %w", len(value), ErrInvalidMessageLength)
	}
	ext = append(ext, typ)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(value)))
	return append(ext, value...), nil
}

func HasExtEntry(ext []byte, typ byte) bool {
	for len(ext) >= sizeOfExtEntryHeader {
		n := int(binary.BigEndian.Uint16(ext[1:sizeOfExtEntryHeader]))
		if len(ext) < sizeOfExtEntryHeader+n {
			return false
		}
		if ext[0] == typ {
			return true
		}
		ext = ext[sizeOfExtEntryHeader+n:]
	}
	return false
}

func DetermineRawMessageType(msg []byte) (MsgType, error) {
	if len(msg) < sizeOfProtoHeader {
		return MsgTypeUnknown, ErrInvalidMessageLength
	}

	msgType := MsgType(msg[1])
	switch msgType {
	case MsgTypeRawTransport, MsgTypeRawProbe, MsgTypeRawProbeReply:
		return msgType, nil
	default:
		return MsgTypeUnknown, fmt.Errorf("%d: %w", msgType, ErrUnknownMsgType)
	}
}

func MarshalRawTransport(version ProtocolVersion, sessionID SessionPeerID, payload []byte) []byte {
	msg := make([]byte, RawTransportHeaderSize+len(payload))
	msg[0] = byte(version)
	msg[1] = byte(MsgTypeRawTransport)
	copy(msg[sizeOfProtoHeader:], sessionID[:])
	copy(msg[RawTransportHeaderSize:], payload)
	return msg
}

func UnmarshalRawTransport(msg []byte) (SessionPeerID, []byte, error) {
	if len(msg) < RawTransportHeaderSize {
		return SessionPeerID{}, nil, ErrInvalidMessageLength
	}
	return SessionPeerID(msg[sizeOfProtoHeader:RawTransportHeaderSize]), msg[RawTransportHeaderSize:], nil
}

func UpdateRawTransport(msg []byte, version ProtocolVersion, sessionID SessionPeerID) error {
	if len(msg) < RawTransportHeaderSize {
		return ErrInvalidMessageLength
	}
	msg[0] = byte(version)
	copy(msg[sizeOfProtoHeader:], sessionID[:])
	return nil
}

func RawToTransport(buf []byte, n int, version ProtocolVersion, peerID PeerID) ([]byte, error) {
	if n < RawTransportHeaderSize || len(buf) < n+RawHeadroom {
		return nil, ErrInvalidMessageLength
	}
	copy(buf[headerTotalSizeTransport:], buf[RawTransportHeaderSize:n])
	buf[0] = byte(version)
	buf[1] = byte(MsgTypeTransport)
	copy(buf[offsetTransportID:], peerID[:])
	return buf[:n+RawHeadroom], nil
}

func TransportToRaw(msg []byte, version ProtocolVersion, sessionID SessionPeerID) ([]byte, error) {
	if len(msg) < headerTotalSizeTransport {
		return nil, ErrInvalidMessageLength
	}
	raw := msg[RawHeadroom:]
	raw[0] = byte(version)
	raw[1] = byte(MsgTypeRawTransport)
	copy(raw[sizeOfProtoHeader:], sessionID[:])
	return raw, nil
}

func MarshalRawProbe(version ProtocolVersion, probe RawProbe, size int) []byte {
	msg := make([]byte, max(size, RawProbeMinSize))
	msg[0] = byte(version)
	msg[1] = byte(MsgTypeRawProbe)
	copy(msg[sizeOfProtoHeader:], probe.ID[:])
	copy(msg[offsetRawProbeEcho:], probe.Echo[:])
	if probe.Up {
		msg[offsetRawProbeFlags] = rawProbeFlagUp
	}
	return msg
}

func UnmarshalRawProbe(msg []byte) (RawProbe, error) {
	if len(msg) < RawProbeMinSize {
		return RawProbe{}, ErrInvalidMessageLength
	}
	return RawProbe{
		ID:   RawProbeID(msg[sizeOfProtoHeader:offsetRawProbeEcho]),
		Echo: RawNonce(msg[offsetRawProbeEcho:offsetRawProbeFlags]),
		Up:   msg[offsetRawProbeFlags]&rawProbeFlagUp != 0,
	}, nil
}

func MarshalRawProbeReply(version ProtocolVersion, reply RawProbeReply, size int) []byte {
	msg := make([]byte, max(size, rawProbeReplyMinSize))
	msg[0] = byte(version)
	msg[1] = byte(MsgTypeRawProbeReply)
	if reply.Bound {
		msg[sizeOfProtoHeader] = rawReplyFlagBound
	}
	copy(msg[offsetRawReplyEcho:], reply.Echo[:])
	copy(msg[offsetRawReplyNonce:], reply.Nonce[:])
	return msg
}

func UnmarshalRawProbeReply(msg []byte) (RawProbeReply, error) {
	if len(msg) < rawProbeReplyMinSize {
		return RawProbeReply{}, ErrInvalidMessageLength
	}
	return RawProbeReply{
		Bound: msg[sizeOfProtoHeader]&rawReplyFlagBound != 0,
		Echo:  RawNonce(msg[offsetRawReplyEcho:offsetRawReplyNonce]),
		Nonce: RawNonce(msg[offsetRawReplyNonce:rawProbeReplyMinSize]),
	}, nil
}

func MarshalRawProbeAck(version ProtocolVersion, nonce RawNonce) []byte {
	msg := make([]byte, rawProbeAckSize)
	msg[0] = byte(version)
	msg[1] = byte(MsgTypeRawProbeAck)
	copy(msg[sizeOfProtoHeader:], nonce[:])
	return msg
}

func UnmarshalRawProbeAck(msg []byte) (RawNonce, error) {
	if len(msg) < rawProbeAckSize {
		return RawNonce{}, ErrInvalidMessageLength
	}
	return RawNonce(msg[sizeOfProtoHeader:rawProbeAckSize]), nil
}
