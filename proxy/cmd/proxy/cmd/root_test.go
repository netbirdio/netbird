package cmd

import (
	"bytes"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

func TestEnvDurationOrDefaultTreatsEmptyAsUnset(t *testing.T) {
	const key = "NB_PROXY_TEST_DURATION"
	var buf bytes.Buffer
	out := log.StandardLogger().Out
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(out) })

	t.Setenv(key, "")
	assert.Equal(t, time.Minute, envDurationOrDefault(key, time.Minute), "an empty value must fall back to the default")
	assert.Empty(t, buf.String(), "an empty value must not be logged as a parse failure")

	t.Setenv(key, "30s")
	assert.Equal(t, 30*time.Second, envDurationOrDefault(key, time.Minute), "a set value must be parsed")
}

func TestEnvBoolOrDefaultTreatsEmptyAsUnset(t *testing.T) {
	const key = "NB_PROXY_TEST_BOOL"
	var buf bytes.Buffer
	out := log.StandardLogger().Out
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(out) })

	t.Setenv(key, "")
	assert.True(t, envBoolOrDefault(key, true), "an empty value must fall back to the default")
	assert.Empty(t, buf.String(), "an empty value must not be logged as a parse failure")

	t.Setenv(key, "false")
	assert.False(t, envBoolOrDefault(key, true), "a set value must be parsed")

	t.Setenv(key, "maybe")
	assert.True(t, envBoolOrDefault(key, true), "an unparseable value must fall back to the default")
	assert.Contains(t, buf.String(), "NB_PROXY_TEST_BOOL", "an unparseable value must be logged")
}
