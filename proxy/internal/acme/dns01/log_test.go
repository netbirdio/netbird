package dns01

import (
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLegoLogger_Levels(t *testing.T) {
	logger, hook := logtest.NewNullLogger()
	logger.SetLevel(log.DebugLevel)
	l := &legoLogger{entry: logger.WithField("component", "lego")}

	// These are the formats lego's log.Warnf and log.Infof hand to Printf.
	l.Printf("[WARN] "+"[%s] acme: cleaning up failed: %v", "app.example.com", "timeout")
	l.Printf("[INFO] "+"[%s] acme: Obtaining bundled SAN certificate", "app.example.com")
	l.Print("plain")
	l.Println("plain", "line")

	entries := hook.AllEntries()
	require.Len(t, entries, 4, "every call must produce one entry")
	assert.Equal(t, log.WarnLevel, entries[0].Level, "lego warnings must be logged at warn level")
	assert.Equal(t, "[WARN] [app.example.com] acme: cleaning up failed: timeout", entries[0].Message, "the warning text must be kept")
	for _, e := range entries[1:] {
		assert.Equal(t, log.DebugLevel, e.Level, "non-warning output %q must stay at debug level", e.Message)
	}
	assert.Equal(t, "lego", entries[0].Data["component"], "entries must carry the lego component field")
}
