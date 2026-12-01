package proto

// protocol constants, field names that can be used by both client and server
const HeaderId = "x-wiretrustee-peer-id"
const HeaderRegistered = "x-wiretrustee-peer-registered"

// HeaderRegistrationProbe, sent by a client on ConnectStream, tells Signal that the
// client writes one self-addressed probe on the stream and asks Signal to echo it.
// Proxies such as AWS ALB hold the registration header until that first message.
const HeaderRegistrationProbe = "x-netbird-registration-probe"

// HeaderStreamEcho, sent by a client on ConnectStream, asks Signal to echo every
// self-addressed probe the client writes on that stream, not only the first. Signal
// confirms with the same header in its registration response; an older Signal
// leaves it out.
const HeaderStreamEcho = "x-netbird-stream-echo"
