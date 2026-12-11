package configurer

// AmneziaConfig describes AmneziaWG 3.1 obfuscation parameters.
// If nil or empty, standard WireGuard is used.
type AmneziaConfig interface {
	IsEmpty() bool
	GetJc() int32
	GetJmin() int32
	GetJmax() int32
	GetS1() int32
	GetS2() int32
	GetS3() uint32
	GetS4() uint32
	GetH1() (uint32, uint32)
	GetH2() (uint32, uint32)
	GetH3() (uint32, uint32)
	GetH4() (uint32, uint32)
	GetI1() string
	GetI2() string
	GetI3() string
	GetI4() string
	GetI5() string
	GetRekeyAfterTime() (uint32, uint32)
	GetRekeyTimeout() (uint32, uint32)
	GetRejectAfterTime() (uint32, uint32)
	GetKeepaliveTimeout() (uint32, uint32)
	GetMaxHandshakeAttempts() (uint32, uint32)
	GetContentPaddingAddition() (uint32, uint32)
	GetHeaderProtectionKey() [32]byte
	GetRandomTrailers() bool
	GetDisableCookies() bool
}
