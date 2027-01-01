package device

import (
	"bytes"
	"os"
	"runtime"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPersistInterfaceEnabled(t *testing.T) {
	t.Run("unset defaults to false", func(t *testing.T) {
		t.Setenv(EnvPersistInterface, "")
		require.NoError(t, os.Unsetenv(EnvPersistInterface))
		assert.False(t, PersistInterfaceEnabled(), "unset env var must default to false")
	})

	cases := []struct {
		name string
		val  string
		want bool
	}{
		{name: "empty", val: "", want: false},
		{name: "true lowercase", val: "true", want: true},
		{name: "true uppercase", val: "TRUE", want: true},
		{name: "numeric one", val: "1", want: true},
		{name: "false lowercase", val: "false", want: false},
		{name: "numeric zero", val: "0", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvPersistInterface, tc.val)
			assert.Equal(t, tc.want, PersistInterfaceEnabled(), "unexpected result for %q", tc.val)
		})
	}

	t.Run("invalid boolean logs name without value", func(t *testing.T) {
		const secretInvalid = "secret-invalid-val"
		t.Setenv(EnvPersistInterface, secretInvalid)

		var buf bytes.Buffer
		origOut := log.StandardLogger().Out
		origLevel := log.GetLevel()
		log.SetOutput(&buf)
		log.SetLevel(log.WarnLevel)
		t.Cleanup(func() {
			log.SetOutput(origOut)
			log.SetLevel(origLevel)
		})

		assert.False(t, PersistInterfaceEnabled(), "invalid boolean must default to false")
		logged := buf.String()
		assert.Contains(t, logged, EnvPersistInterface, "warning must name the environment variable")
		assert.NotContains(t, logged, secretInvalid, "warning must not log the raw environment value")
	})
}

func TestUsePersistentTUN(t *testing.T) {
	t.Setenv(EnvPersistInterface, "true")
	assert.Equal(t, runtime.GOOS == "freebsd", UsePersistentTUN(), "persistent TUN is only active on FreeBSD")

	t.Setenv(EnvPersistInterface, "false")
	assert.False(t, UsePersistentTUN(), "persistent TUN must be inactive when env var is false")
}
