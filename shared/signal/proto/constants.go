package proto

// protocol constants, field names that can be used by both client and server
const HeaderId = "x-wiretrustee-peer-id"
const HeaderRegistered = "x-wiretrustee-peer-registered"

// HeaderStreamVersion, sent by a client on ConnectStream, carries the highest
// StreamVersion it speaks. Signal ignores it when absent or unparseable.
const HeaderStreamVersion = "x-netbird-stream-version"

// StreamVersion is the version of what a client writes on ConnectStream. Signal
// answers in its registration header with the version both sides speak, and an
// older Signal leaves it out. Version 1: Signal echoes every self-addressed probe
// the client writes on the stream, the one written at registration (proxies such as
// AWS ALB hold the registration header until the first message) and the receive
// watchdog probes.
const StreamVersion = 1
