package peer

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/internal/peer/worker"
	signal "github.com/netbirdio/netbird/shared/signal/client"
)

// fakePQ is a minimal PQHandshaker: only PSK is exercised by presharedKey, the rest
// are no-op stubs to satisfy the interface.
type fakePQ struct {
	psk wgtypes.Key
	ok  bool
}

func (f fakePQ) OfferPayload(string) ([]byte, uint16)                  { return nil, 0 }
func (f fakePQ) ShouldSendBootstrapOffer(string) bool                  { return false }
func (f fakePQ) SignalOfferInFlight(string) bool                       { return false }
func (f fakePQ) AnswerPayload(string, []byte, uint16) ([]byte, uint16) { return nil, 0 }
func (f fakePQ) OnAnswer(string, []byte, uint16)                       {}
func (f fakePQ) PSK(string) (wgtypes.Key, bool)                        { return f.psk, f.ok }
func (f fakePQ) ReapplyPSK(string, *wgtypes.Key)                       {}
func (f fakePQ) SetRemoteAddr(string, netip.AddrPort)                  {}
func (f fakePQ) OnDataPathRekeyed(string, time.Duration, time.Time)    {}
func (f fakePQ) OnDataPathDown(string)                                 {}

// TestConn_presharedKey_PQ covers the post-quantum branch of presharedKey across the
// three states that matter: a derived PSK is programmed, and — before one exists —
// strict mode blocks with a sentinel while non-strict falls open to the ordinary key.
func TestConn_presharedKey_PQ(t *testing.T) {
	derivedPSK, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	nbPSK, err := wgtypes.GenerateKey()
	require.NoError(t, err)

	newConn := func() *Conn {
		return &Conn{
			Log: log.WithField("peer", "pq-test"),
			config: ConnConfig{
				Key:             "LLHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
				LocalKey:        "RRHf3Ma6z6mdLbriAJbqhX7+nM/B71lgw2+91q3LfhU=",
				WgConfig:        WgConfig{PreSharedKey: &nbPSK},
				RosenpassConfig: RosenpassConfig{},
			},
		}
	}

	t.Run("derived PSK is programmed", func(t *testing.T) {
		for _, strict := range []bool{false, true} {
			c := newConn()
			c.config.PQ = fakePQ{psk: derivedPSK, ok: true}
			c.config.PQStrict = strict
			if strict {
				sentinel, err := wgtypes.GenerateKey()
				require.NoError(t, err)
				c.pqStrictSentinelKey = &sentinel
			}
			pqPSK, _ := c.pqPSK()
			got := c.presharedKey(nil, pqPSK)
			require.NotNil(t, got)
			require.Equal(t, derivedPSK, *got, "the derived PQ PSK must win (strict=%v)", strict)
		}
	})

	t.Run("non-strict falls open to the ordinary key before a PSK exists", func(t *testing.T) {
		c := newConn()
		c.config.PQ = fakePQ{ok: false}
		c.config.PQStrict = false
		pqPSK, _ := c.pqPSK()
		got := c.presharedKey(nil, pqPSK)
		require.NotNil(t, got, "non-strict must not block")
		require.Equal(t, nbPSK, *got, "non-strict falls through to the NetBird PSK, not a sentinel")
	})

	t.Run("non-strict with no NetBird PSK programs the zero key", func(t *testing.T) {
		// A nil key leaves WireGuard's current one in place, so after a downgrade the stale
		// PQ PSK would stay programmed and the classical handshake would never complete.
		c := newConn()
		c.config.WgConfig.PreSharedKey = nil
		c.config.PQ = fakePQ{ok: false}
		pqPSK, _ := c.pqPSK()
		got := c.presharedKey(nil, pqPSK)
		require.NotNil(t, got, "a nil key would keep a dropped PQ PSK programmed")
		assert.Equal(t, wgtypes.Key{}, *got, "non-strict without a NetBird PSK must program the zero key")
	})

	t.Run("strict blocks with the per-conn sentinel before a PSK exists", func(t *testing.T) {
		sentinel, err := wgtypes.GenerateKey()
		require.NoError(t, err)
		c := newConn()
		c.config.PQ = fakePQ{ok: false}
		c.config.PQStrict = true
		c.pqStrictSentinelKey = &sentinel
		pqPSK, _ := c.pqPSK()
		got := c.presharedKey(nil, pqPSK)
		require.NotNil(t, got)
		require.Equal(t, sentinel, *got, "strict must return the blocking sentinel")
		require.NotEqual(t, nbPSK, *got, "the sentinel must not be the ordinary key")
	})
}

// TestConn_IdlePresharedKey covers the key an idle (lazy) peer is installed with. The idle
// peer is created fresh and the remote can complete a handshake with it directly, so it
// must carry the key an active connection would use rather than no key at all.
func TestConn_IdlePresharedKey(t *testing.T) {
	derivedPSK, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	sentinel, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	staticPSK, err := wgtypes.GenerateKey()
	require.NoError(t, err)

	newConn := func(pq PQHandshaker, strict bool, psk *wgtypes.Key) *Conn {
		c := &Conn{Log: log.WithField("peer", "pq-idle-test")}
		c.config.PQ = pq
		c.config.PQStrict = strict
		c.config.WgConfig.PreSharedKey = psk
		if strict {
			c.pqStrictSentinelKey = &sentinel
		}
		return c
	}

	tests := []struct {
		name string
		conn *Conn
		want *wgtypes.Key
	}{
		{"strict before a PQ PSK installs the sentinel", newConn(fakePQ{ok: false}, true, nil), &sentinel},
		{"strict ignores the static key until a PQ PSK exists", newConn(fakePQ{ok: false}, true, &staticPSK), &sentinel},
		{"strict installs the derived PQ PSK", newConn(fakePQ{psk: derivedPSK, ok: true}, true, &staticPSK), &derivedPSK},
		{"permissive installs the derived PQ PSK", newConn(fakePQ{psk: derivedPSK, ok: true}, false, &staticPSK), &derivedPSK},
		{"permissive before a PQ PSK installs the static key", newConn(fakePQ{ok: false}, false, &staticPSK), &staticPSK},
		{"without ML-KEM installs the static key", newConn(nil, false, &staticPSK), &staticPSK},
		{"permissive without any key installs the zero key", newConn(fakePQ{ok: false}, false, nil), &wgtypes.Key{}},
		{"without ML-KEM or a static key installs none", newConn(nil, false, nil), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.conn.IdlePresharedKey()
			if tc.want == nil {
				assert.Nil(t, got, "no key should be installed on the idle peer")
				return
			}
			require.NotNil(t, got, "a key should be installed on the idle peer")
			assert.Equal(t, *tc.want, *got, "the idle peer should carry the key an active connection would use")
		})
	}
}

// TestConn_RecoverPQKeyOverSignalOnlyWhenConnected covers the PQ recovery path. A failed KEM
// exchange makes the manager ask for a fresh signalling offer. For a peer with no
// transport (offline) that offer cannot be answered: with lazy connections off it was
// repeated at every exchange timeout, a fixed-rate stream on top of the reconnect guard's
// own backed-off offers. The recovery offer must only be sent while the peer is connected.
func TestConn_RecoverPQKeyOverSignalOnlyWhenConnected(t *testing.T) {
	newConn := func() (*Conn, *logtest.Hook) {
		logger, hook := logtest.NewNullLogger()
		logger.SetLevel(log.DebugLevel)
		entry := logger.WithField("peer", "pq-recovery-test")
		// The signal client is never ready, so an attempted offer fails fast and is logged.
		signaler := NewSignaler(&signal.MockClient{}, wgtypes.Key{})
		c := &Conn{
			Log:         entry,
			statusRelay: worker.NewAtomicStatus(),
			statusICE:   worker.NewAtomicStatus(),
		}
		c.handshaker = NewHandshaker(entry, ConnConfig{}, signaler, nil, nil, nil)
		return c, hook
	}
	offerAttempted := func(hook *logtest.Hook) bool {
		for _, e := range hook.AllEntries() {
			if strings.Contains(e.Message, "PQ key recovery over signal failed") {
				return true
			}
		}
		return false
	}

	warned := func(hook *logtest.Hook) bool {
		for _, e := range hook.AllEntries() {
			if e.Level <= log.WarnLevel {
				return true
			}
		}
		return false
	}

	// An offline peer's bootstrap can only time out; with lazy connections off that
	// happens at every reconnect offer, so it must stay out of the warnings.
	c, hook := newConn()
	c.RecoverPQKeyOverSignal()
	assert.False(t, offerAttempted(hook), "a disconnected peer must be left to the reconnect guard")
	assert.False(t, warned(hook), "a disconnected peer's failed exchange must not be warned about")

	c, hook = newConn()
	c.statusRelay.SetConnected()
	c.RecoverPQKeyOverSignal()
	assert.True(t, offerAttempted(hook), "a connected peer must get a recovery offer")
	assert.True(t, warned(hook), "a failed exchange with a connected peer must be warned about")
}

// TestConn_QuantumResistant covers the Rosenpass part of the status flag: it counts only
// when both sides run it. The ML-KEM part is set from the handshake, not from here.
func TestConn_QuantumResistant(t *testing.T) {
	localRP := []byte("local-rosenpass-key")
	remoteRP := []byte("remote-rosenpass-key")

	cases := []struct {
		name     string
		localRP  []byte
		remoteRP []byte
		want     bool
	}{
		{"nothing", nil, nil, false},
		{"rosenpass on both sides", localRP, remoteRP, true},
		{"rosenpass only locally", localRP, nil, false},
		{"rosenpass only remotely", nil, remoteRP, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn := &Conn{config: ConnConfig{RosenpassConfig: RosenpassConfig{PubKey: c.localRP}}}
			assert.Equal(t, c.want, conn.quantumResistant(c.remoteRP),
				"local rosenpass %t, remote rosenpass %t", c.localRP != nil, c.remoteRP != nil)
		})
	}
}

// TestConn_resetPresharedKey covers the key a peer gets when clearing its endpoint makes the
// kernel backend recreate it. The kernel gives a recreated peer without a key the zero
// PSK, so in strict mode the remote could complete a classical handshake until the
// connection is configured again: strict must hand over the sentinel instead.
func TestConn_resetPresharedKey(t *testing.T) {
	sentinel, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	derivedPSK, err := wgtypes.GenerateKey()
	require.NoError(t, err)

	newConn := func(pq PQHandshaker, strict bool) *Conn {
		c := &Conn{Log: log.WithField("peer", "pq-reset-test")}
		c.config.PQ = pq
		c.config.PQStrict = strict
		c.pqStrictSentinelKey = &sentinel
		return c
	}

	got := newConn(fakePQ{psk: derivedPSK, ok: true}, true).resetPresharedKey()
	require.NotNil(t, got, "strict mode must not let a recreated peer fall back to the zero PSK")
	assert.Equal(t, sentinel, *got, "strict mode recreates the peer with the sentinel")

	got = newConn(fakePQ{ok: false}, true).resetPresharedKey()
	require.NotNil(t, got, "strict mode must not let a recreated peer fall back to the zero PSK")
	assert.Equal(t, sentinel, *got, "strict mode recreates the peer with the sentinel")

	assert.Nil(t, newConn(fakePQ{ok: false}, false).resetPresharedKey(), "non-strict mode keeps the previous behavior")
	assert.Nil(t, newConn(nil, true).resetPresharedKey(), "without ML-KEM there is no sentinel to install")
}
