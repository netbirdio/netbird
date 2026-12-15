package client

// GroupID labels a group of Relay instances that accept the same token. It appears in logs
// only and never drives a decision.
type GroupID string

// Endpoint is one Relay URL with the settings it inherits from its group.
type Endpoint struct {
	URL string
	// Home marks the URL as a home candidate. Without it the URL is only dialed to meet a
	// peer whose home it is.
	Home bool
	// Priority orders home candidates, lower first. Meaningless when Home is false.
	Priority uint32
	Token    []byte
	// StunPort, when non-zero, makes the instance behind URL also a STUN server on that port.
	StunPort uint16
	Group    GroupID
}
