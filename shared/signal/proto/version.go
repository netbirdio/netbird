package proto

// MessageVersion is the version of the peer-to-peer Body a client sends through Signal
// and enforces on the bodies it receives. Clients report it to Management, which
// forwards it to the other peers. Each version includes the previous ones.
type MessageVersion int32

const (
	// MessageVersionLegacy is the original Body: the senderKey may be absent.
	MessageVersionLegacy MessageVersion = 0
	// MessageVersion1 requires every Body to carry the senderKey.
	MessageVersion1 MessageVersion = 1
	// MessageVersion2 sends every Body inside a session the two peers agree with a
	// HELLO exchange: the body carries both session nonces and a sequence number, so
	// a replayed or reflected body is dropped before it is processed.
	MessageVersion2 MessageVersion = 2

	// SupportedMessageVersion is the version this client reports to Management and
	// speaks to its peers.
	SupportedMessageVersion = MessageVersion2
)
