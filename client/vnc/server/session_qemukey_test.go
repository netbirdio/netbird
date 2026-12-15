//go:build !js && !ios && !android

package server

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type scancodeStubInjector struct {
	StubInputInjector
}

func (*scancodeStubInjector) PrefersScancodes() bool { return true }

// sendSetEncodings feeds one SetEncodings message advertising the given
// encodings to the session and returns what the session wrote back.
func sendSetEncodings(t *testing.T, s *session, encs ...int32) []byte {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})
	s.conn = server
	s.log = log.WithField("test", t.Name())

	msg := make([]byte, 3+4*len(encs))
	binary.BigEndian.PutUint16(msg[1:3], uint16(len(encs)))
	for i, e := range encs {
		binary.BigEndian.PutUint32(msg[3+4*i:], uint32(e))
	}

	done := make(chan error, 1)
	go func() { done <- s.handleSetEncodings() }()
	_, err := client.Write(msg)
	require.NoError(t, err, "write SetEncodings")

	// The server writes nothing unless it acknowledges a pseudo-encoding.
	require.NoError(t, client.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
	got, _ := io.ReadAll(client)
	require.NoError(t, <-done, "handleSetEncodings")
	return got
}

// A viewer that offers the QEMU Extended Key Event encoding only starts
// sending scancodes once the server acknowledges it, and that is wanted only
// where the injector cannot follow the viewer's layout by keysym.
func TestSetEncodingsAcknowledgesQEMUKeyForScancodeInjectors(t *testing.T) {
	s := &session{injector: &scancodeStubInjector{}}
	got := sendSetEncodings(t, s, int32(pseudoEncQEMUExtendedKeyEvent))

	require.Len(t, got, 16, "one FramebufferUpdate with one rectangle")
	assert.Equal(t, byte(serverFramebufferUpdate), got[0], "message type")
	assert.Equal(t, uint16(1), binary.BigEndian.Uint16(got[2:4]), "rectangle count")
	assert.Equal(t, int32(pseudoEncQEMUExtendedKeyEvent), int32(binary.BigEndian.Uint32(got[12:16])), "rectangle encoding")

	got = sendSetEncodings(t, s, int32(pseudoEncQEMUExtendedKeyEvent))
	assert.Empty(t, got, "the acknowledgement is sent once per session")
}

func TestSetEncodingsLeavesKeysymInputAloneForOtherInjectors(t *testing.T) {
	s := &session{injector: &StubInputInjector{}}
	got := sendSetEncodings(t, s, int32(pseudoEncQEMUExtendedKeyEvent))
	assert.Empty(t, got, "an injector that follows the layout by keysym keeps the keysym path")
}

func TestSetEncodingsWithoutQEMUKeyOfferSendsNoAck(t *testing.T) {
	s := &session{injector: &scancodeStubInjector{}}
	got := sendSetEncodings(t, s, int32(encCopyRect))
	assert.Empty(t, got, "no acknowledgement without the client's offer")
}
