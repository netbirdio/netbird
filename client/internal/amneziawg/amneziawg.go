package amneziawg

import (
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

// AmneziaConfig describes AmneziaWG 3.1 obfuscation parameters.
// When all fields are zero, standard WireGuard is used.
type AmneziaConfig struct {
	Jc                        int32
	Jmin                      int32
	Jmax                      int32
	S1                        int32
	S2                        int32
	S3                        uint32
	S4                        uint32
	H1Min                     uint32
	H1Max                     uint32
	H2Min                     uint32
	H2Max                     uint32
	H3Min                     uint32
	H3Max                     uint32
	H4Min                     uint32
	H4Max                     uint32
	I1                        string
	I2                        string
	I3                        string
	I4                        string
	I5                        string
	RekeyAfterTimeMin         uint32
	RekeyAfterTimeMax         uint32
	RekeyTimeoutMin           uint32
	RekeyTimeoutMax           uint32
	RejectAfterTimeMin        uint32
	RejectAfterTimeMax        uint32
	KeepaliveTimeoutMin       uint32
	KeepaliveTimeoutMax       uint32
	MaxHandshakeAttemptsMin   uint32
	MaxHandshakeAttemptsMax   uint32
	ContentPaddingAdditionMin uint32
	ContentPaddingAdditionMax uint32
	HeaderProtectionKey       [32]byte
	RandomTrailers            bool
	DisableCookies            bool
}

// IsEmpty reports whether all AmneziaWG parameters are zero.
func (cfg AmneziaConfig) IsEmpty() bool {
	return cfg == AmneziaConfig{}
}

// Equal reports whether cfg and other have identical AmneziaWG parameters.
func (cfg AmneziaConfig) Equal(other AmneziaConfig) bool {
	return cfg == other
}

func (cfg AmneziaConfig) GetJc() int32            { return cfg.Jc }
func (cfg AmneziaConfig) GetJmin() int32          { return cfg.Jmin }
func (cfg AmneziaConfig) GetJmax() int32          { return cfg.Jmax }
func (cfg AmneziaConfig) GetS1() int32            { return cfg.S1 }
func (cfg AmneziaConfig) GetS2() int32            { return cfg.S2 }
func (cfg AmneziaConfig) GetS3() uint32           { return cfg.S3 }
func (cfg AmneziaConfig) GetS4() uint32           { return cfg.S4 }
func (cfg AmneziaConfig) GetH1() (uint32, uint32) { return cfg.H1Min, cfg.H1Max }
func (cfg AmneziaConfig) GetH2() (uint32, uint32) { return cfg.H2Min, cfg.H2Max }
func (cfg AmneziaConfig) GetH3() (uint32, uint32) { return cfg.H3Min, cfg.H3Max }
func (cfg AmneziaConfig) GetH4() (uint32, uint32) { return cfg.H4Min, cfg.H4Max }
func (cfg AmneziaConfig) GetI1() string           { return cfg.I1 }
func (cfg AmneziaConfig) GetI2() string           { return cfg.I2 }
func (cfg AmneziaConfig) GetI3() string           { return cfg.I3 }
func (cfg AmneziaConfig) GetI4() string           { return cfg.I4 }
func (cfg AmneziaConfig) GetI5() string           { return cfg.I5 }
func (cfg AmneziaConfig) GetRekeyAfterTime() (uint32, uint32) {
	return cfg.RekeyAfterTimeMin, cfg.RekeyAfterTimeMax
}
func (cfg AmneziaConfig) GetRekeyTimeout() (uint32, uint32) {
	return cfg.RekeyTimeoutMin, cfg.RekeyTimeoutMax
}
func (cfg AmneziaConfig) GetRejectAfterTime() (uint32, uint32) {
	return cfg.RejectAfterTimeMin, cfg.RejectAfterTimeMax
}
func (cfg AmneziaConfig) GetKeepaliveTimeout() (uint32, uint32) {
	return cfg.KeepaliveTimeoutMin, cfg.KeepaliveTimeoutMax
}
func (cfg AmneziaConfig) GetMaxHandshakeAttempts() (uint32, uint32) {
	return cfg.MaxHandshakeAttemptsMin, cfg.MaxHandshakeAttemptsMax
}
func (cfg AmneziaConfig) GetContentPaddingAddition() (uint32, uint32) {
	return cfg.ContentPaddingAdditionMin, cfg.ContentPaddingAdditionMax
}
func (cfg AmneziaConfig) GetHeaderProtectionKey() [32]byte {
	return cfg.HeaderProtectionKey
}
func (cfg AmneziaConfig) GetRandomTrailers() bool {
	return cfg.RandomTrailers
}
func (cfg AmneziaConfig) GetDisableCookies() bool {
	return cfg.DisableCookies
}

// FromProtobuf converts a protobuf AmneziaConfig into a client AmneziaConfig.
func FromProtobuf(config *mgmProto.AmneziaConfig) AmneziaConfig {
	if config == nil {
		return AmneziaConfig{}
	}

	return AmneziaConfig{
		Jc:                        config.GetJc(),
		Jmin:                      config.GetJmin(),
		Jmax:                      config.GetJmax(),
		S1:                        config.GetS1(),
		S2:                        config.GetS2(),
		S3:                        config.GetS3(),
		S4:                        config.GetS4(),
		H1Min:                     config.GetH1Min(),
		H1Max:                     config.GetH1Max(),
		H2Min:                     config.GetH2Min(),
		H2Max:                     config.GetH2Max(),
		H3Min:                     config.GetH3Min(),
		H3Max:                     config.GetH3Max(),
		H4Min:                     config.GetH4Min(),
		H4Max:                     config.GetH4Max(),
		I1:                        config.GetI1(),
		I2:                        config.GetI2(),
		I3:                        config.GetI3(),
		I4:                        config.GetI4(),
		I5:                        config.GetI5(),
		RekeyAfterTimeMin:         config.GetRekeyAfterTimeMin(),
		RekeyAfterTimeMax:         config.GetRekeyAfterTimeMax(),
		RekeyTimeoutMin:           config.GetRekeyTimeoutMin(),
		RekeyTimeoutMax:           config.GetRekeyTimeoutMax(),
		RejectAfterTimeMin:        config.GetRejectAfterTimeMin(),
		RejectAfterTimeMax:        config.GetRejectAfterTimeMax(),
		KeepaliveTimeoutMin:       config.GetKeepaliveTimeoutMin(),
		KeepaliveTimeoutMax:       config.GetKeepaliveTimeoutMax(),
		MaxHandshakeAttemptsMin:   config.GetMaxHandshakeAttemptsMin(),
		MaxHandshakeAttemptsMax:   config.GetMaxHandshakeAttemptsMax(),
		ContentPaddingAdditionMin: config.GetContentPaddingAdditionMin(),
		ContentPaddingAdditionMax: config.GetContentPaddingAdditionMax(),
		HeaderProtectionKey:       parseHeaderProtectionKey(config.GetHeaderProtectionKey()),
		RandomTrailers:            config.GetRandomTrailers(),
		DisableCookies:            config.GetDisableCookies(),
	}
}

func parseHeaderProtectionKey(raw []byte) [32]byte {
	if len(raw) != 32 {
		return [32]byte{}
	}
	return ([32]byte)(raw)
}
