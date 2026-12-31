package securitykey

import "encoding/binary"

const (
	fidoUsagePage = 0xf1d0
	fidoUsage     = 0x01

	longItemPrefix = 0xfe
	itemUsagePage  = 0x04
	itemUsage      = 0x08
	itemCollection = 0xa0
	itemTypeMask   = 0x0c
)

// isFIDODescriptor reports whether a HID report descriptor declares a collection with the
// FIDO authenticator usage.
func isFIDODescriptor(desc []byte) bool {
	var page, usage uint32
	haveUsage := false
	for i := 0; i < len(desc); {
		prefix := desc[i]
		if prefix == longItemPrefix {
			if i+1 >= len(desc) {
				return false
			}
			i += 3 + int(desc[i+1])
			continue
		}

		size := int(prefix & 0x03)
		if size == 3 {
			size = 4
		}
		if i+1+size > len(desc) {
			return false
		}
		var data [4]byte
		copy(data[:], desc[i+1:i+1+size])
		value := binary.LittleEndian.Uint32(data[:])
		i += 1 + size

		switch prefix &^ 0x03 {
		case itemUsagePage:
			page = value
		case itemUsage:
			if !haveUsage {
				usage, haveUsage = value, true
				if size < 4 {
					usage |= page << 16
				}
			}
		case itemCollection:
			if haveUsage && usage == fidoUsagePage<<16|fidoUsage {
				return true
			}
		}
		// Local items such as the usage end with the next main item.
		if prefix&itemTypeMask == 0 {
			haveUsage = false
		}
	}
	return false
}
