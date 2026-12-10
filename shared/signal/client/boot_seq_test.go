package client

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/signal/proto"
)

func sealAndOpen(t *testing.T, from, to *GrpcClient) *proto.Body {
	t.Helper()
	msg := offerFrom(from, to)
	sealed, err := from.encryptMessage(msg)
	require.NoError(t, err)
	assert.Nil(t, msg.Body.Seq, "the caller's body must not be mutated")
	got, err := to.decryptMessage(sealed)
	require.NoError(t, err)
	return got.GetBody()
}

func TestBootSeq_NotStampedWithoutBoot(t *testing.T) {
	a, b := newBindingClient(t), newBindingClient(t)

	body := sealAndOpen(t, a, b)
	assert.Nil(t, body.Boot, "a client without boot must not stamp one")
	assert.Nil(t, body.Seq, "a client without boot must not stamp a seq")
}

// Each receiver keeps its own window, so the sequence numbers a sender stamps
// must be contiguous per receiver, not shared across all of them.
func TestBootSeq_SeqCountsPerPeer(t *testing.T) {
	a, b, c := newBindingClient(t), newBindingClient(t), newBindingClient(t)
	WithBoot(7)(a)

	first := sealAndOpen(t, a, b)
	toC := sealAndOpen(t, a, c)
	second := sealAndOpen(t, a, b)

	assert.Equal(t, uint64(7), first.GetBoot(), "the body must carry the sender's boot")
	assert.Equal(t, uint64(1), first.GetSeq(), "the first body to a peer starts at seq 1")
	assert.Equal(t, uint64(2), second.GetSeq(), "seq must grow by one per body to the same peer")
	assert.Equal(t, uint64(1), toC.GetSeq(), "another peer must have its own sequence")
}
