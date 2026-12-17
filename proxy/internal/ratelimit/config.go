package ratelimit

import (
	"fmt"
	"math"
	"time"
)

// Mode selects whether the limiter enforces its decisions.
type Mode string

const (
	// ModeOff disables the limiter.
	ModeOff Mode = "off"
	// ModeObserve tracks sources and reports what would be refused, but
	// refuses nothing.
	ModeObserve Mode = "observe"
	// ModeEnforce refuses connections and requests over the limits.
	ModeEnforce Mode = "enforce"
)

// ParseMode parses a mode name. An empty string means ModeOff.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case "", ModeOff:
		return ModeOff, nil
	case ModeObserve, ModeEnforce:
		return Mode(s), nil
	default:
		return "", fmt.Errorf("unknown rate limit mode %q: must be off, observe or enforce", s)
	}
}

// Config bounds what one source may do across every service on a proxy
// instance. A zero rate, count or host limit disables that check; start from
// DefaultConfig rather than a zero value.
type Config struct {
	// Mode selects off, observe or enforce. Empty means off.
	Mode Mode
	// ConnRate is how many new connections per second a source may open.
	ConnRate float64
	// ConnBurst is how many new connections a source may open at once.
	ConnBurst int
	// MaxConnsPerSource caps a source's concurrent connections.
	MaxConnsPerSource int
	// RequestRate is how many HTTP requests per second a source may send.
	RequestRate float64
	// RequestBurst is how many HTTP requests a source may send at once.
	RequestBurst int
	// MissLimit is how many misses (unknown hosts, refused access checks,
	// failed credentials) within MissWindow block a source.
	MissLimit int
	// MissWindow is the rolling window misses and distinct hosts are
	// counted in.
	MissWindow time.Duration
	// BlockDuration is how long a source that reached MissLimit is refused.
	BlockDuration time.Duration
	// MaxHostsPerWindow caps the distinct hostnames a source may request
	// within MissWindow. Each further hostname is refused and counts a miss.
	MaxHostsPerWindow int
	// MaxSources bounds how many sources are tracked at once.
	MaxSources int
}

// DefaultConfig returns the limits applied when the limiter is turned on
// without overrides. They are sized so a browser loading a page, or an
// office behind one NAT address, stays well below them.
func DefaultConfig() Config {
	return Config{
		Mode:              ModeOff,
		ConnRate:          20,
		ConnBurst:         40,
		MaxConnsPerSource: 256,
		RequestRate:       50,
		RequestBurst:      100,
		MissLimit:         30,
		MissWindow:        time.Minute,
		BlockDuration:     10 * time.Minute,
		MaxHostsPerWindow: 20,
		MaxSources:        65536,
	}
}

// Enabled reports whether the limiter should run.
func (c Config) Enabled() bool {
	return c.Mode == ModeObserve || c.Mode == ModeEnforce
}

// Validate reports whether the configuration is usable.
func (c Config) Validate() error {
	if _, err := ParseMode(string(c.Mode)); err != nil {
		return err
	}
	if !c.Enabled() {
		return nil
	}
	if err := validateRate("connection", c.ConnRate, c.ConnBurst); err != nil {
		return err
	}
	if err := validateRate("request", c.RequestRate, c.RequestBurst); err != nil {
		return err
	}
	switch {
	case c.MaxConnsPerSource < 0:
		return fmt.Errorf("max connections per source must not be negative, got %d", c.MaxConnsPerSource)
	case c.MissLimit < 0:
		return fmt.Errorf("miss limit must not be negative, got %d", c.MissLimit)
	case c.MaxHostsPerWindow < 0:
		return fmt.Errorf("max hosts per window must not be negative, got %d", c.MaxHostsPerWindow)
	case (c.MissLimit > 0 || c.MaxHostsPerWindow > 0) && c.MissWindow <= 0:
		return fmt.Errorf("miss window must be positive, got %s", c.MissWindow)
	case c.MissLimit > 0 && c.BlockDuration <= 0:
		return fmt.Errorf("block duration must be positive, got %s", c.BlockDuration)
	case c.MaxSources <= 0:
		return fmt.Errorf("max sources must be positive, got %d", c.MaxSources)
	}
	return nil
}

func validateRate(name string, rate float64, burst int) error {
	switch {
	case math.IsNaN(rate) || math.IsInf(rate, 0):
		return fmt.Errorf("%s rate must be a finite number, got %v", name, rate)
	case rate < 0:
		return fmt.Errorf("%s rate must not be negative, got %v", name, rate)
	case rate > 0 && burst <= 0:
		return fmt.Errorf("%s burst must be positive when its rate is set, got %d", name, burst)
	}
	return nil
}
