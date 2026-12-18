package proto

// protocol constants, field names that can be used by both client and server
const HeaderId = "x-wiretrustee-peer-id"
const HeaderRegistered = "x-wiretrustee-peer-registered"

// HeaderStreamVersion, sent by a client on ConnectStream, carries the highest
// StreamVersion it speaks. Signal ignores it when absent or unparseable.
const HeaderStreamVersion = "x-netbird-stream-version"

// StreamVersion is the version of what a client writes on ConnectStream. Signal
// answers in its registration header with the version both sides speak, and an
// older Signal leaves it out. Version 1: the client writes every message on the
// stream, and falls back to Send when a write fails or times out. Signal echoes the
// self-addressed probes, the one written at registration (proxies such as AWS ALB
// hold the registration header until the first message) and the receive watchdog
// probes. It queues the rest for delivery, and may drop a message it cannot accept.
const StreamVersion = 1
