package proto

// protocol constants, field names that can be used by both client and server
const HeaderId = "x-wiretrustee-peer-id"
const HeaderRegistered = "x-wiretrustee-peer-registered"

// HeaderStreamVersion, sent by a client on ConnectStream, carries the highest
// StreamVersion it speaks. Signal ignores it when absent or unparseable.
const HeaderStreamVersion = "x-netbird-stream-version"

// StreamVersion is the version of what a client writes on ConnectStream. Version 1:
// the client writes a self-addressed probe on the stream at registration and Signal
// echoes it, because proxies such as AWS ALB hold the registration header until
// that first message.
const StreamVersion = 1
