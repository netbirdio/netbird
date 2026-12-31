// Package stunutil holds helpers for decoding STUN messages received from the network.
package stunutil

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/pion/stun/v3"
)

const (
	xorMappedHeaderLen  = 4
	xorMappedFamilyIPv4 = 0x01
	xorMappedFamilyIPv6 = 0x02
)

// ParseXORMappedAddress decodes the XOR-MAPPED-ADDRESS attribute of msg.
//
// The attribute value is checked against the length its address family requires
// (RFC 8489 section 14.2) before decoding, so a truncated attribute is rejected
// with an error instead of being read past its end. A message without the attribute
// returns the error from stun.Message.Get.
func ParseXORMappedAddress(msg *stun.Message) (*stun.XORMappedAddress, error) {
	value, err := msg.Get(stun.AttrXORMappedAddress)
	if err != nil {
		return nil, err
	}

	if len(value) < xorMappedHeaderLen {
		return nil, fmt.Errorf("XOR-MAPPED-ADDRESS too short: %d bytes", len(value))
	}

	var wantLen int
	switch family := binary.BigEndian.Uint16(value[:2]); family {
	case xorMappedFamilyIPv4:
		wantLen = xorMappedHeaderLen + net.IPv4len
	case xorMappedFamilyIPv6:
		wantLen = xorMappedHeaderLen + net.IPv6len
	default:
		return nil, fmt.Errorf("XOR-MAPPED-ADDRESS has unknown family %d", family)
	}
	if len(value) < wantLen {
		return nil, fmt.Errorf("XOR-MAPPED-ADDRESS truncated: %d of %d bytes", len(value), wantLen)
	}

	var addr stun.XORMappedAddress
	if err := addr.GetFrom(msg); err != nil {
		return nil, err
	}
	return &addr, nil
}
