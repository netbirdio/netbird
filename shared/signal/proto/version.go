package proto

// MessageVersion is the version of the peer-to-peer Body a client sends through Signal
// and enforces on the bodies it receives. Clients report it to Management, which
// forwards it to the other peers. Each version includes the previous ones.
type MessageVersion int32

const (
	// MessageVersionLegacy is the original Body: senderKey, boot and seq may be absent.
	MessageVersionLegacy MessageVersion = 0
	// MessageVersion1 requires every Body to carry the senderKey and (boot, seq).
	MessageVersion1 MessageVersion = 1
)
