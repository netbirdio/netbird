package wgbackend

import "github.com/amnezia-vpn/amneziawg-go/v3/device"

type (
	Device            = device.Device
	NoisePresharedKey = device.NoisePresharedKey
	NoisePrivateKey   = device.NoisePrivateKey
	NoisePublicKey    = device.NoisePublicKey
	Peer              = device.Peer
	PeerConfig        = device.PeerConfig
)

const (
	LogLevelSilent             = device.LogLevelSilent
	LogLevelVerbose            = device.LogLevelVerbose
	MaxMessageSize             = device.MaxMessageSize
	MessageTransportHeaderSize = device.MessageTransportHeaderSize
	MessageTransportSize       = device.MessageTransportSize
)

var (
	NewDevice                     = device.NewDevice
	NewLogger                     = device.NewLogger
	SetMaxBatchSizeOverride       = device.SetMaxBatchSizeOverride
	SetPreallocatedBuffersPerPool = device.SetPreallocatedBuffersPerPool
)
