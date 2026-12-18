package amneziawg

import (
	"encoding/base64"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"
)

const (
	// Backend protocol constants matching amneziawg-go/v3/device.
	defaultHeaderInit      uint32 = 1
	defaultHeaderResponse  uint32 = 2
	defaultHeaderCookie    uint32 = 3
	defaultHeaderTransport uint32 = 4

	headerCipherNonceSize = 12

	messageInitiationSize  = 148
	messageResponseSize    = 92
	messageCookieReplySize = 64
	messageTransportSize   = 32

	maxPaddingInit      = math.MaxUint16 - messageInitiationSize
	maxPaddingResponse  = math.MaxUint16 - messageResponseSize
	maxPaddingCookie    = math.MaxUint16 - messageCookieReplySize
	maxPaddingTransport = math.MaxUint16 - messageTransportSize - 1
)

const (
	envAmneziaJc                     = "NETBIRD_AMNEZIA_JC"
	envAmneziaJmin                   = "NETBIRD_AMNEZIA_JMIN"
	envAmneziaJmax                   = "NETBIRD_AMNEZIA_JMAX"
	envAmneziaS1                     = "NETBIRD_AMNEZIA_S1"
	envAmneziaS2                     = "NETBIRD_AMNEZIA_S2"
	envAmneziaS3                     = "NETBIRD_AMNEZIA_S3"
	envAmneziaS4                     = "NETBIRD_AMNEZIA_S4"
	envAmneziaH1                     = "NETBIRD_AMNEZIA_H1"
	envAmneziaH2                     = "NETBIRD_AMNEZIA_H2"
	envAmneziaH3                     = "NETBIRD_AMNEZIA_H3"
	envAmneziaH4                     = "NETBIRD_AMNEZIA_H4"
	envAmneziaI1                     = "NETBIRD_AMNEZIA_I1"
	envAmneziaI2                     = "NETBIRD_AMNEZIA_I2"
	envAmneziaI3                     = "NETBIRD_AMNEZIA_I3"
	envAmneziaI4                     = "NETBIRD_AMNEZIA_I4"
	envAmneziaI5                     = "NETBIRD_AMNEZIA_I5"
	envAmneziaRekeyAfterTime         = "NETBIRD_AMNEZIA_REKEY_AFTER_TIME"
	envAmneziaRekeyTimeout           = "NETBIRD_AMNEZIA_REKEY_TIMEOUT"
	envAmneziaRejectAfterTime        = "NETBIRD_AMNEZIA_REJECT_AFTER_TIME"
	envAmneziaKeepaliveTimeout       = "NETBIRD_AMNEZIA_KEEPALIVE_TIMEOUT"
	envAmneziaMaxHandshakeAttempts   = "NETBIRD_AMNEZIA_MAX_HANDSHAKE_ATTEMPTS"
	envAmneziaContentPaddingAddition = "NETBIRD_AMNEZIA_CONTENT_PADDING_ADDITION"
	envAmneziaHeaderProtectionKey    = "NETBIRD_AMNEZIA_HEADER_PROTECTION_KEY"
	envAmneziaRandomTrailers         = "NETBIRD_AMNEZIA_RANDOM_TRAILERS"
	envAmneziaDisableCookies         = "NETBIRD_AMNEZIA_DISABLE_COOKIES"
)

// StoreStruct holds AmneziaWG 3.1 obfuscation parameters loaded from environment variables.
type StoreStruct struct {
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
	HeaderProtectionKey       []byte
	RandomTrailers            bool
	DisableCookies            bool
}

// Store holds the process-wide AmneziaWG configuration initialized from the environment.
var Store StoreStruct

func init() {
	Store = LoadFromEnv()
}

// LoadFromEnv reads and validates AmneziaWG 3.1 parameters from the process environment.
// If validation fails, it logs an explicit error and falls back to an empty configuration.
func LoadFromEnv() StoreStruct {
	cfg := ParseEnv(os.LookupEnv)
	if err := cfg.Validate(); err != nil {
		log.Errorf("invalid AmneziaWG configuration; disabling AmneziaWG: %v", err)
		return StoreStruct{}
	}
	return cfg
}

// ParseEnv parses AmneziaWG 3.1 parameters using the provided environment lookup function.
func ParseEnv(lookup func(string) (string, bool)) StoreStruct {
	get := func(name string) string {
		val, _ := lookup(name)
		return val
	}

	s := StoreStruct{
		Jc:                  parseNonNegativeI32(get(envAmneziaJc)),
		Jmin:                parseNonNegativeI32(get(envAmneziaJmin)),
		Jmax:                parseNonNegativeI32(get(envAmneziaJmax)),
		S1:                  parseNonNegativeI32(get(envAmneziaS1)),
		S2:                  parseNonNegativeI32(get(envAmneziaS2)),
		S3:                  parseU32(get(envAmneziaS3)),
		S4:                  parseU32(get(envAmneziaS4)),
		I1:                  get(envAmneziaI1),
		I2:                  get(envAmneziaI2),
		I3:                  get(envAmneziaI3),
		I4:                  get(envAmneziaI4),
		I5:                  get(envAmneziaI5),
		HeaderProtectionKey: parseKey(get(envAmneziaHeaderProtectionKey)),
		RandomTrailers:      parseBool(get(envAmneziaRandomTrailers)),
		DisableCookies:      parseBool(get(envAmneziaDisableCookies)),
	}

	s.H1Min, s.H1Max = parseU32Range(get(envAmneziaH1))
	s.H2Min, s.H2Max = parseU32Range(get(envAmneziaH2))
	s.H3Min, s.H3Max = parseU32Range(get(envAmneziaH3))
	s.H4Min, s.H4Max = parseU32Range(get(envAmneziaH4))
	s.RekeyAfterTimeMin, s.RekeyAfterTimeMax = parseU32Range(get(envAmneziaRekeyAfterTime))
	s.RekeyTimeoutMin, s.RekeyTimeoutMax = parseU32Range(get(envAmneziaRekeyTimeout))
	s.RejectAfterTimeMin, s.RejectAfterTimeMax = parseU32Range(get(envAmneziaRejectAfterTime))
	s.KeepaliveTimeoutMin, s.KeepaliveTimeoutMax = parseU32Range(get(envAmneziaKeepaliveTimeout))
	s.MaxHandshakeAttemptsMin, s.MaxHandshakeAttemptsMax = parseU32Range(get(envAmneziaMaxHandshakeAttempts))
	s.ContentPaddingAdditionMin, s.ContentPaddingAdditionMax = parseU32Range(get(envAmneziaContentPaddingAddition))

	return s
}

// IsEmpty reports whether all AmneziaWG parameters are unset or zero.
func (s StoreStruct) IsEmpty() bool {
	return s.Jc == 0 &&
		s.Jmin == 0 &&
		s.Jmax == 0 &&
		s.S1 == 0 &&
		s.S2 == 0 &&
		s.S3 == 0 &&
		s.S4 == 0 &&
		s.H1Min == 0 &&
		s.H1Max == 0 &&
		s.H2Min == 0 &&
		s.H2Max == 0 &&
		s.H3Min == 0 &&
		s.H3Max == 0 &&
		s.H4Min == 0 &&
		s.H4Max == 0 &&
		s.I1 == "" &&
		s.I2 == "" &&
		s.I3 == "" &&
		s.I4 == "" &&
		s.I5 == "" &&
		s.RekeyAfterTimeMin == 0 &&
		s.RekeyAfterTimeMax == 0 &&
		s.RekeyTimeoutMin == 0 &&
		s.RekeyTimeoutMax == 0 &&
		s.RejectAfterTimeMin == 0 &&
		s.RejectAfterTimeMax == 0 &&
		s.KeepaliveTimeoutMin == 0 &&
		s.KeepaliveTimeoutMax == 0 &&
		s.MaxHandshakeAttemptsMin == 0 &&
		s.MaxHandshakeAttemptsMax == 0 &&
		s.ContentPaddingAdditionMin == 0 &&
		s.ContentPaddingAdditionMax == 0 &&
		isZeroKey(s.HeaderProtectionKey) &&
		!s.RandomTrailers &&
		!s.DisableCookies
}

type resolvedRange struct {
	name     string
	min, max uint32
}

// Validate checks s against amneziawg-go backend constraints so invalid configurations
// are rejected before being distributed to clients.
func (s StoreStruct) Validate() error {
	if s.IsEmpty() {
		return nil
	}

	validators := []func() error{
		s.validateJunk,
		s.validatePaddings,
		s.validateHeaders,
		s.validateRanges,
		s.validateHeaderProtection,
	}
	for _, validate := range validators {
		if err := validate(); err != nil {
			return err
		}
	}
	return nil
}

func (s StoreStruct) validateJunk() error {
	if s.Jc < 0 {
		return fmt.Errorf("%s (%d) must not be negative", envAmneziaJc, s.Jc)
	}
	if s.Jmin < 0 {
		return fmt.Errorf("%s (%d) must not be negative", envAmneziaJmin, s.Jmin)
	}
	if s.Jmax < 0 {
		return fmt.Errorf("%s (%d) must not be negative", envAmneziaJmax, s.Jmax)
	}
	if s.Jc > 0 && s.Jmin > s.Jmax {
		return fmt.Errorf("%s (%d) must not be greater than %s (%d)", envAmneziaJmin, s.Jmin, envAmneziaJmax, s.Jmax)
	}
	return nil
}

func (s StoreStruct) validatePaddings() error {
	if s.S1 < 0 {
		return fmt.Errorf("%s (%d) must not be negative", envAmneziaS1, s.S1)
	}
	if s.S2 < 0 {
		return fmt.Errorf("%s (%d) must not be negative", envAmneziaS2, s.S2)
	}
	checks := []struct {
		name string
		val  uint32
		max  uint32
	}{
		{envAmneziaS1, uint32(s.S1), maxPaddingInit},
		{envAmneziaS2, uint32(s.S2), maxPaddingResponse},
		{envAmneziaS3, s.S3, maxPaddingCookie},
		{envAmneziaS4, s.S4, maxPaddingTransport},
	}
	for _, c := range checks {
		if c.val > c.max {
			return fmt.Errorf("%s (%d) exceeds maximum safe padding (%d)", c.name, c.val, c.max)
		}
	}
	return nil
}

func (s StoreStruct) validateHeaders() error {
	headerSpecs := []struct {
		name       string
		min, max   uint32
		defaultVal uint32
	}{
		{envAmneziaH1, s.H1Min, s.H1Max, defaultHeaderInit},
		{envAmneziaH2, s.H2Min, s.H2Max, defaultHeaderResponse},
		{envAmneziaH3, s.H3Min, s.H3Max, defaultHeaderCookie},
		{envAmneziaH4, s.H4Min, s.H4Max, defaultHeaderTransport},
	}

	headers := make([]resolvedRange, len(headerSpecs))
	for i, h := range headerSpecs {
		r, err := resolveHeaderRange(h.name, h.min, h.max, h.defaultVal)
		if err != nil {
			return err
		}
		headers[i] = r
	}
	return checkHeaderOverlap(headers)
}

func resolveHeaderRange(name string, minVal, maxVal, defaultVal uint32) (resolvedRange, error) {
	if maxVal > 0 && minVal > maxVal {
		return resolvedRange{}, fmt.Errorf("%s range min (%d) must not be greater than max (%d)", name, minVal, maxVal)
	}
	if minVal == 0 && maxVal == 0 {
		return resolvedRange{name: name, min: defaultVal, max: defaultVal}, nil
	}
	if maxVal == 0 {
		return resolvedRange{name: name, min: minVal, max: minVal}, nil
	}
	return resolvedRange{name: name, min: minVal, max: maxVal}, nil
}

func checkHeaderOverlap(headers []resolvedRange) error {
	for i := 0; i < len(headers); i++ {
		for j := i + 1; j < len(headers); j++ {
			a, b := headers[i], headers[j]
			if a.min <= b.max && b.min <= a.max {
				return fmt.Errorf("header ranges %s (%d-%d) and %s (%d-%d) must not overlap", a.name, a.min, a.max, b.name, b.min, b.max)
			}
		}
	}
	return nil
}

func (s StoreStruct) validateRanges() error {
	ranges := []resolvedRange{
		{envAmneziaRekeyAfterTime, s.RekeyAfterTimeMin, s.RekeyAfterTimeMax},
		{envAmneziaRekeyTimeout, s.RekeyTimeoutMin, s.RekeyTimeoutMax},
		{envAmneziaRejectAfterTime, s.RejectAfterTimeMin, s.RejectAfterTimeMax},
		{envAmneziaKeepaliveTimeout, s.KeepaliveTimeoutMin, s.KeepaliveTimeoutMax},
		{envAmneziaMaxHandshakeAttempts, s.MaxHandshakeAttemptsMin, s.MaxHandshakeAttemptsMax},
		{envAmneziaContentPaddingAddition, s.ContentPaddingAdditionMin, s.ContentPaddingAdditionMax},
	}
	for _, r := range ranges {
		if r.max > 0 && r.min > r.max {
			return fmt.Errorf("%s range min (%d) must not be greater than max (%d)", r.name, r.min, r.max)
		}
	}
	return nil
}

func (s StoreStruct) validateHeaderProtection() error {
	if len(s.HeaderProtectionKey) != 0 && len(s.HeaderProtectionKey) != 32 {
		return fmt.Errorf("%s must be 32 bytes, got %d", envAmneziaHeaderProtectionKey, len(s.HeaderProtectionKey))
	}
	if isZeroKey(s.HeaderProtectionKey) {
		return nil
	}
	paddings := []struct {
		name string
		val  uint32
	}{
		{envAmneziaS1, uint32(s.S1)},
		{envAmneziaS2, uint32(s.S2)},
		{envAmneziaS3, s.S3},
		{envAmneziaS4, s.S4},
	}
	for _, p := range paddings {
		if p.val < headerCipherNonceSize {
			return fmt.Errorf("%s (%d) must be at least %d when %s is set", p.name, p.val, headerCipherNonceSize, envAmneziaHeaderProtectionKey)
		}
	}
	return nil
}

func isZeroKey(key []byte) bool {
	for _, b := range key {
		if b != 0 {
			return false
		}
	}
	return true
}

func parseNonNegativeI32(val string) int32 {
	if val == "" {
		return 0
	}
	n, err := strconv.ParseInt(val, 10, 32)
	if err != nil || n < 0 {
		return 0
	}
	return int32(n)
}

func parseU32(val string) uint32 {
	if val == "" {
		return 0
	}
	n, err := strconv.ParseUint(val, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

func parseU32Range(val string) (uint32, uint32) {
	if val == "" {
		return 0, 0
	}
	leftStr, rightStr, found := strings.Cut(val, "-")
	left, err := strconv.ParseUint(leftStr, 10, 32)
	if err != nil {
		return 0, 0
	}
	if !found {
		return uint32(left), uint32(left)
	}
	right, err := strconv.ParseUint(rightStr, 10, 32)
	if err != nil || right < left {
		return 0, 0
	}
	return uint32(left), uint32(right)
}

func parseKey(b64 string) []byte {
	if b64 == "" {
		return nil
	}
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(decoded) != 32 || isZeroKey(decoded) {
		return nil
	}
	return decoded
}

func parseBool(val string) bool {
	if val == "" {
		return false
	}
	b, err := strconv.ParseBool(val)
	if err != nil {
		return false
	}
	return b
}
