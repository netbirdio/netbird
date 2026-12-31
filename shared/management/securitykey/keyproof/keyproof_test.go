package keyproof

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestResolveProofTTL(t *testing.T) {
	tests := []struct {
		value string
		want  time.Duration
	}{
		{value: "", want: DefaultProofTTL},
		{value: "10m", want: 10 * time.Minute},
		{value: "1m", want: DefaultProofTTL},
		{value: "48h", want: DefaultProofTTL},
		{value: "soon", want: DefaultProofTTL},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			t.Setenv(EnvProofTTL, tt.value)
			assert.Equal(t, tt.want, resolveProofTTL())
		})
	}
}

func TestSatisfied(t *testing.T) {
	provenAt := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)

	assert.True(t, Satisfied("user", &provenAt, provenAt.Add(ProofTTL())), "a proof is valid up to and including the TTL")
	assert.False(t, Satisfied("user", &provenAt, provenAt.Add(ProofTTL()+time.Nanosecond)), "a proof older than the TTL is not valid")
	assert.False(t, Satisfied("", &provenAt, provenAt), "a peer without a user never passes")
	assert.False(t, Satisfied("user", nil, provenAt), "a peer without a proof never passes")
}
