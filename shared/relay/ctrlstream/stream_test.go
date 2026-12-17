package ctrlstream

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbRelay "github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

const (
	testWait       = 5 * time.Second
	testMaxMsgSize = nbRelay.QUICMaxStreamMsgSize
	testALPN       = "ctrlstream-test"
)

type readResult struct {
	msg []byte
	err error
}

// A client and a relay as they use the stream: the client opens it and sends
// the auth message, the relay accepts it and answers with the auth response.
func TestStream_OpenAndAcceptExchangeMessages(t *testing.T) {
	clientSession, serverSession := testSessions(t, 1)

	client, err := Open(clientSession, testMaxMsgSize, messages.MsgTypeAuthResponse)
	require.NoError(t, err)
	go client.Run()
	server := Accept(serverSession, testMaxMsgSize, messages.MsgTypeAuth)
	go server.Run()

	auth := testAuthMsg(t)
	_, err = client.Write(auth, testWait)
	require.NoError(t, err)
	assert.Equal(t, auth, readStream(t, server), "the auth message must reach the relay")

	// The relay can forward a transport message as soon as it has authenticated
	// the client. That datagram can overtake the auth response on the stream.
	transport := testTransportMsg(t)
	require.NoError(t, serverSession.SendDatagram(transport))
	authResp := testAuthResponse(t)
	_, err = server.Write(authResp, testWait)
	require.NoError(t, err)
	assert.Equal(t, authResp, readStream(t, client), "the auth response must be read before the datagram")
	assert.Equal(t, transport, readStream(t, client), "the datagram sent earlier must follow")

	// The client leaves: the close message, then the end of the stream.
	closeMsg := messages.MarshalCloseMsg()
	_, err = client.Write(closeMsg, testWait)
	require.NoError(t, err)
	finished := make(chan struct{})
	start := time.Now()
	go func() {
		client.Finish(context.Background())
		close(finished)
	}()

	assert.Equal(t, closeMsg, readStream(t, server), "the close message must arrive before the stream ends")
	_, err = tryReadStream(server)
	assert.ErrorIs(t, err, io.EOF, "the relay must see the clean end of the stream")

	select {
	case <-finished:
		assert.Less(t, time.Since(start), nbRelay.GracefulCloseTimeout, "Finish must return when the relay has closed the connection")
	case <-time.After(testWait):
		t.Fatal("Finish did not return")
	}
}

// An auth message can be several times the size of a datagram. The stream must
// carry every auth message the relay accepts, and the relay reads it with a
// buffer of the handshake size.
func TestStream_CarriesTheLargestAuthMessage(t *testing.T) {
	clientSession, serverSession := testSessions(t, 1)

	client, err := Open(clientSession, testMaxMsgSize, messages.MsgTypeAuthResponse)
	require.NoError(t, err)
	go client.Run()
	server := Accept(serverSession, testMaxMsgSize, messages.MsgTypeAuth)
	go server.Run()

	id := messages.HashID("alice")
	empty, err := messages.MarshalAuthMsg(id, nil)
	require.NoError(t, err)
	payload := make([]byte, messages.MaxHandshakeSize-len(empty))
	for i := range payload {
		payload[i] = byte(i)
	}
	auth, err := messages.MarshalAuthMsg(id, payload)
	require.NoError(t, err)
	require.Len(t, auth, messages.MaxHandshakeSize, "the auth message must be as large as the relay accepts")

	_, err = client.Write(auth, testWait)
	require.NoError(t, err, "the largest auth message must fit the stream")

	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	buf := make([]byte, messages.MaxHandshakeSize)
	n, err := server.Read(ctx, buf)
	require.NoError(t, err)
	assert.Equal(t, auth, buf[:n], "the auth message must arrive whole")
}

func TestStream_HoldsDatagramsUntilFirstMessage(t *testing.T) {
	s, peer := acceptTestStream(t)

	transport := testTransportMsg(t)
	require.NoError(t, peer.SendDatagram(transport))

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := s.Read(ctx, make([]byte, messages.MaxMessageSize))
	require.ErrorIs(t, err, context.DeadlineExceeded, "a datagram must not be returned before the first stream message")

	auth := testAuthMsg(t)
	openPeerStream(t, peer, auth)
	assert.Equal(t, auth, readStream(t, s), "the first stream message must be returned first")
	assert.Equal(t, transport, readStream(t, s), "the datagram sent earlier must follow")
}

func TestStream_MessageInterruptsDatagramRead(t *testing.T) {
	s, peer, peerStream := startedTestStream(t)

	transport := testTransportMsg(t)
	subscribe, err := messages.MarshalSubPeerStateMsg([]messages.PeerID{messages.HashID("bob")}, testMaxMsgSize)
	require.NoError(t, err)

	// Every round takes one message from each source, so the datagram read has
	// to be interrupted again after it was resumed.
	for round := range 3 {
		got := make(chan readResult, 1)
		go func() {
			msg, err := tryReadStream(s)
			got <- readResult{msg: msg, err: err}
		}()

		// Let Read block waiting for a datagram before the stream message is sent.
		time.Sleep(50 * time.Millisecond)
		writePeerStreamMsg(t, peerStream, subscribe[0])

		select {
		case res := <-got:
			require.NoError(t, res.err, "round %d", round)
			assert.Equal(t, subscribe[0], res.msg, "round %d: the stream message must end the datagram read", round)
		case <-time.After(testWait):
			t.Fatalf("round %d: Read did not return the stream message", round)
		}

		require.NoError(t, peer.SendDatagram(transport))
		assert.Equal(t, transport, readStream(t, s), "round %d: datagrams must be read again afterwards", round)
	}
}

func TestStream_ReadReturnsWhenItsContextIsCancelled(t *testing.T) {
	s, peer, _ := startedTestStream(t)

	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan error, 1)
	go func() {
		_, err := s.Read(ctx, make([]byte, messages.MaxMessageSize))
		got <- err
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-got:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(testWait):
		t.Fatal("Read did not return after its context was cancelled")
	}

	// The stream stays usable with another context.
	transport := testTransportMsg(t)
	require.NoError(t, peer.SendDatagram(transport))
	assert.Equal(t, transport, readStream(t, s))
}

func TestStream_PeerOpensNoStream(t *testing.T) {
	s, peer := acceptTestStream(t)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := s.Read(ctx, make([]byte, messages.MaxMessageSize))
	require.ErrorIs(t, err, context.DeadlineExceeded, "Read must give up with its context")

	_, err = s.Write(testAuthResponse(t), testWait)
	assert.ErrorIs(t, err, ErrNotOpen, "a message cannot be sent without the stream")

	start := time.Now()
	s.Finish(context.Background())
	assert.Less(t, time.Since(start), nbRelay.GracefulCloseTimeout, "without a stream there is nothing to wait for")

	require.NoError(t, peer.CloseWithError(0, "bye"))
	select {
	case <-s.Done():
	case <-time.After(testWait):
		t.Fatal("Run must return when the connection is closed")
	}
	_, err = tryReadStream(s)
	var appErr *quic.ApplicationError
	assert.ErrorAs(t, err, &appErr, "Read must report why the connection ended")
}

func TestStream_OpenFailsWhenPeerAllowsNoStream(t *testing.T) {
	clientSession, _ := testSessions(t, -1)

	_, err := Open(clientSession, testMaxMsgSize, messages.MsgTypeAuthResponse)
	assert.Error(t, err, "the stream cannot be opened when the peer allows none")
}

func TestStream_InvalidInputClosesConnection(t *testing.T) {
	tooLong := make([]byte, 2)
	binary.BigEndian.PutUint16(tooLong, uint16(testMaxMsgSize+1))

	cases := []struct {
		name    string
		input   []byte
		finish  bool
		wantErr error
	}{
		{name: "zero length", input: []byte{0, 0}, wantErr: nbRelay.ErrInvalidStreamMsgLength},
		{name: "length above the limit", input: tooLong, wantErr: nbRelay.ErrInvalidStreamMsgLength},
		{name: "stream ends inside the length prefix", input: []byte{0}, finish: true, wantErr: io.ErrUnexpectedEOF},
		{name: "stream ends before the message", input: []byte{0, 10}, finish: true, wantErr: io.ErrUnexpectedEOF},
		{name: "stream ends inside a message", input: []byte{0, 10, 1, 2, 3}, finish: true, wantErr: io.ErrUnexpectedEOF},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, peer := acceptTestStream(t)

			peerStream, err := peer.OpenStream()
			require.NoError(t, err)
			_, err = peerStream.Write(tc.input)
			require.NoError(t, err)
			if tc.finish {
				require.NoError(t, peerStream.Close())
			}

			_, err = tryReadStream(s)
			assert.ErrorIs(t, err, tc.wantErr)
			requireSessionClosed(t, peer)
		})
	}
}

// Transport and health check messages belong on datagrams. One of them on the
// stream ends the connection.
func TestStream_DatagramMessageOnStreamClosesConnection(t *testing.T) {
	cases := []struct {
		name string
		msg  []byte
	}{
		{"transport", testTransportMsg(t)},
		{"health check", messages.MarshalHealthcheck()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("as the first message", func(t *testing.T) {
				s, peer := acceptTestStream(t)
				openPeerStream(t, peer, tc.msg)

				_, err := tryReadStream(s)
				assert.ErrorIs(t, err, ErrDatagramMsgOnStream, "the message must not be returned by Read")
				requireSessionClosed(t, peer)
			})

			t.Run("after the first message", func(t *testing.T) {
				s, peer, peerStream := startedTestStream(t)
				writePeerStreamMsg(t, peerStream, tc.msg)

				_, err := tryReadStream(s)
				assert.ErrorIs(t, err, ErrDatagramMsgOnStream, "the message must not be returned by Read")
				requireSessionClosed(t, peer)
			})
		})
	}
}

// The stream must start with the expected message. Any other first message ends
// the connection, and the expected message after it is not accepted.
func TestStream_FirstMessageMustHaveTheExpectedType(t *testing.T) {
	version := byte(messages.CurrentProtocolVersion)
	subscribe, err := messages.MarshalSubPeerStateMsg([]messages.PeerID{messages.HashID("bob")}, testMaxMsgSize)
	require.NoError(t, err)
	peersOnline, err := messages.MarshalPeersOnline([]messages.PeerID{messages.HashID("bob")}, testMaxMsgSize)
	require.NoError(t, err)
	auth := testAuthMsg(t)
	authResp := testAuthResponse(t)

	cases := []struct {
		name     string
		expected messages.MsgType
		first    []byte
		late     []byte
	}{
		{"relay gets subscribe", messages.MsgTypeAuth, subscribe[0], auth},
		{"relay gets close", messages.MsgTypeAuth, messages.MarshalCloseMsg(), auth},
		{"relay gets an auth response", messages.MsgTypeAuth, authResp, auth},
		{"relay gets an unknown type", messages.MsgTypeAuth, []byte{version, 200}, auth},
		{"relay gets a message without a type", messages.MsgTypeAuth, []byte{version}, auth},
		{"client gets peers online", messages.MsgTypeAuthResponse, peersOnline[0], authResp},
		{"client gets an auth message", messages.MsgTypeAuthResponse, auth, authResp},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			peer, session := testSessions(t, 1)
			s := Accept(session, testMaxMsgSize, tc.expected)
			go s.Run()

			first, err := nbRelay.MarshalStreamMsg(tc.first, testMaxMsgSize)
			require.NoError(t, err)
			late, err := nbRelay.MarshalStreamMsg(tc.late, testMaxMsgSize)
			require.NoError(t, err)
			peerStream, err := peer.OpenStream()
			require.NoError(t, err)
			// Both messages go out in one write, so the expected message is on its
			// way before the first one is judged.
			_, err = peerStream.Write(append(first, late...))
			require.NoError(t, err)

			_, err = tryReadStream(s)
			assert.ErrorIs(t, err, ErrUnexpectedFirstMsg, "the message must not be returned by Read")
			requireSessionClosed(t, peer)

			_, err = tryReadStream(s)
			assert.ErrorIs(t, err, ErrUnexpectedFirstMsg, "the expected message after it must not be returned either")
		})
	}
}

// The stream does not judge any other message type. The caller decides what to
// do with a type it does not accept, as it does for datagrams.
func TestStream_OtherMessagesReachTheCaller(t *testing.T) {
	s, _, peerStream := startedTestStream(t)

	version := byte(messages.CurrentProtocolVersion)
	peers := []messages.PeerID{messages.HashID("bob")}
	subscribe, err := messages.MarshalSubPeerStateMsg(peers, testMaxMsgSize)
	require.NoError(t, err)
	unsubscribe, err := messages.MarshalUnsubPeerStateMsg(peers, testMaxMsgSize)
	require.NoError(t, err)

	msgs := []struct {
		name string
		msg  []byte
	}{
		{"subscribe", subscribe[0]},
		{"unsubscribe", unsubscribe[0]},
		{"close", messages.MarshalCloseMsg()},
		{"a type only the relay sends", testAuthResponse(t)},
		{"an unknown type", []byte{version, 200}},
		{"a message without a type", []byte{version}},
	}
	for _, m := range msgs {
		writePeerStreamMsg(t, peerStream, m.msg)
		assert.Equal(t, m.msg, readStream(t, s), "%s must arrive from the stream", m.name)
	}
}

func TestStream_PeerClosingStreamEndsWithEOF(t *testing.T) {
	s, peer, peerStream := startedTestStream(t)

	closeMsg := messages.MarshalCloseMsg()
	writePeerStreamMsg(t, peerStream, closeMsg)
	require.NoError(t, peerStream.Close())

	assert.Equal(t, closeMsg, readStream(t, s), "a message sent before the end of the stream must still be read")
	_, err := tryReadStream(s)
	assert.ErrorIs(t, err, io.EOF, "a stream closed between two messages ends cleanly")
	requireSessionClosed(t, peer)
}

func TestStream_ReadFailsOnShortBuffer(t *testing.T) {
	s, peer := acceptTestStream(t)
	openPeerStream(t, peer, testAuthMsg(t))

	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	_, err := s.Read(ctx, make([]byte, 4))
	assert.ErrorIs(t, err, io.ErrShortBuffer, "a message must not be cut to fit the buffer")
}

func TestStream_RejectedWriteKeepsStreamUsable(t *testing.T) {
	s, _, peerStream := startedTestStream(t)

	tooLong := make([]byte, testMaxMsgSize+1)
	tooLong[0] = byte(messages.CurrentProtocolVersion)
	tooLong[1] = byte(messages.MsgTypePeersOnline)
	_, err := s.Write(tooLong, testWait)
	assert.ErrorIs(t, err, nbRelay.ErrInvalidStreamMsgLength, "a message above the limit must be refused")

	authResp := testAuthResponse(t)
	_, err = s.Write(authResp, testWait)
	require.NoError(t, err)
	assert.Equal(t, authResp, readPeerStreamMsg(t, peerStream), "a refused write must leave nothing on the stream")
}

func TestStream_FailedWriteClosesConnection(t *testing.T) {
	s, peer, peerStream := startedTestStream(t)

	// The peer refuses to read the stream any further. Its side for sending
	// stays open, so only the writes to it fail.
	peerStream.CancelRead(1)

	authResp := testAuthResponse(t)
	require.Eventually(t, func() bool {
		_, err := s.Write(authResp, testWait)
		return err != nil
	}, testWait, 10*time.Millisecond, "a write must fail once the peer stopped reading the stream")
	requireSessionClosed(t, peer)
}

// A write blocks once the peer stops reading. The write timeout must then end
// it with an error, also when quic-go reports the write as done after the
// timeout has closed the connection.
func TestStream_BlockedWriteTimesOut(t *testing.T) {
	// The peer never reads the stream, so its receive window fills up.
	s, peer, _ := startedTestStream(t)

	msg := make([]byte, 1000)
	msg[0] = byte(messages.CurrentProtocolVersion)
	msg[1] = byte(messages.MsgTypePeersOnline)

	var err error
	for i := 0; i < 10000 && err == nil; i++ {
		_, err = s.Write(msg, 200*time.Millisecond)
	}
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded, "a blocked write must end with the write timeout")
	requireSessionClosed(t, peer)
}

func TestStream_FinishWaitsForPeer(t *testing.T) {
	s, peer, peerStream := startedTestStream(t)

	closeMsg := messages.MarshalCloseMsg()
	_, err := s.Write(closeMsg, testWait)
	require.NoError(t, err)

	finished := make(chan struct{})
	start := time.Now()
	go func() {
		s.Finish(context.Background())
		close(finished)
	}()

	assert.Equal(t, closeMsg, readPeerStreamMsg(t, peerStream), "the close message must reach the peer")
	require.NoError(t, peerStream.SetReadDeadline(time.Now().Add(testWait)))
	_, err = peerStream.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the write side of the stream must be closed after the close message")
	require.NoError(t, peer.Context().Err(), "the connection must stay open until the peer closed its side")

	require.NoError(t, peerStream.Close())
	select {
	case <-finished:
		assert.Less(t, time.Since(start), nbRelay.GracefulCloseTimeout, "Finish must not wait for the timeout")
	case <-time.After(testWait):
		t.Fatal("Finish did not return after the peer closed its side")
	}
}

func TestStream_FinishGivesUpOnSilentPeer(t *testing.T) {
	s, _, peerStream := startedTestStream(t)

	closeMsg := messages.MarshalCloseMsg()
	_, err := s.Write(closeMsg, testWait)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), nbRelay.GracefulCloseTimeout)
	defer cancel()

	finished := make(chan struct{})
	start := time.Now()
	go func() {
		s.Finish(ctx)
		close(finished)
	}()

	// The peer reads the close message and never closes its side.
	assert.Equal(t, closeMsg, readPeerStreamMsg(t, peerStream))

	select {
	case <-finished:
		assert.GreaterOrEqual(t, time.Since(start), nbRelay.GracefulCloseTimeout, "Finish must wait for the peer until its context ends")
	case <-time.After(testWait):
		t.Fatal("Finish did not give up on a silent peer")
	}
}

func TestStream_FinishStopsWaitingWithItsContext(t *testing.T) {
	s, _, _ := startedTestStream(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	s.Finish(ctx)
	assert.Less(t, time.Since(start), nbRelay.GracefulCloseTimeout, "a cancelled context must end the wait")
}

// A write that arrives while Finish waits for the peer is refused. The wait goes
// on, so the peer can still read what was sent before.
func TestStream_WriteAfterFinishKeepsConnectionOpen(t *testing.T) {
	s, _, peerStream := startedTestStream(t)

	closeMsg := messages.MarshalCloseMsg()
	_, err := s.Write(closeMsg, testWait)
	require.NoError(t, err)

	finished := make(chan struct{})
	go func() {
		s.Finish(context.Background())
		close(finished)
	}()

	// The peer sees the end of the stream once Finish has closed the write side.
	require.Equal(t, closeMsg, readPeerStreamMsg(t, peerStream), "the close message must reach the peer")
	require.NoError(t, peerStream.SetReadDeadline(time.Now().Add(testWait)))
	_, err = peerStream.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the write side of the stream must be closed")

	late := []byte{byte(messages.CurrentProtocolVersion), byte(messages.MsgTypeSubscribePeerState)}
	_, err = s.Write(late, testWait)
	assert.ErrorIs(t, err, net.ErrClosed, "a write after Finish must be refused")
	assert.NoError(t, s.session.Context().Err(), "a refused write must not close the connection")

	select {
	case <-finished:
		t.Fatal("Finish must keep waiting for the peer after a refused write")
	case <-time.After(100 * time.Millisecond):
	}

	require.NoError(t, peerStream.Close())
	select {
	case <-finished:
	case <-time.After(testWait):
		t.Fatal("Finish did not return after the peer closed its side")
	}
}

// Finish before the peer has opened the stream refuses the writes after it, also
// once the peer opens the stream.
func TestStream_WriteAfterFinishOnStreamOpenedLater(t *testing.T) {
	s, peer := acceptTestStream(t)
	s.Finish(context.Background())

	auth := testAuthMsg(t)
	openPeerStream(t, peer, auth)
	require.Equal(t, auth, readStream(t, s), "the auth message must arrive from the stream")

	_, err := s.Write(testAuthResponse(t), testWait)
	assert.ErrorIs(t, err, net.ErrClosed, "a write after Finish must be refused")
}

// testSessions returns the client and the server end of a QUIC connection. The
// client may open maxStreams streams.
func testSessions(t *testing.T, maxStreams int64) (*quic.Conn, *quic.Conn) {
	t.Helper()

	ln, err := quic.ListenAddr("127.0.0.1:0", testTLSConfig(t), &quic.Config{
		EnableDatagrams:       true,
		MaxIncomingStreams:    maxStreams,
		MaxIncomingUniStreams: -1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()

	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{testALPN}}
	client, err := quic.DialAddr(ctx, ln.Addr().String(), clientTLS, &quic.Config{
		EnableDatagrams:       true,
		MaxIncomingStreams:    -1,
		MaxIncomingUniStreams: -1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.CloseWithError(0, "test done") })

	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.CloseWithError(0, "test done") })
	return client, server
}

// acceptTestStream returns a stream that waits for its peer to open it and
// expects the auth message first, with the peer's end of the connection.
func acceptTestStream(t *testing.T) (*Stream, *quic.Conn) {
	t.Helper()
	peer, session := testSessions(t, 1)
	s := Accept(session, testMaxMsgSize, messages.MsgTypeAuth)
	go s.Run()
	return s, peer
}

// startedTestStream returns a stream that has read the auth message, with the
// peer's end of the connection and of the stream.
func startedTestStream(t *testing.T) (*Stream, *quic.Conn, *quic.Stream) {
	t.Helper()
	s, peer := acceptTestStream(t)
	auth := testAuthMsg(t)
	peerStream := openPeerStream(t, peer, auth)
	require.Equal(t, auth, readStream(t, s), "the auth message must arrive from the stream")
	return s, peer, peerStream
}

// openPeerStream opens the stream from the peer's end. The other end only sees
// the stream once the first message is written to it.
func openPeerStream(t *testing.T, peer *quic.Conn, first []byte) *quic.Stream {
	t.Helper()
	peerStream, err := peer.OpenStream()
	require.NoError(t, err)
	writePeerStreamMsg(t, peerStream, first)
	return peerStream
}

func writePeerStreamMsg(t *testing.T, peerStream *quic.Stream, msg []byte) {
	t.Helper()
	out, err := nbRelay.MarshalStreamMsg(msg, testMaxMsgSize)
	require.NoError(t, err)
	_, err = peerStream.Write(out)
	require.NoError(t, err)
}

// readPeerStreamMsg reads one message from the peer's end of the stream.
func readPeerStreamMsg(t *testing.T, peerStream *quic.Stream) []byte {
	t.Helper()
	require.NoError(t, peerStream.SetReadDeadline(time.Now().Add(testWait)))

	header := make([]byte, nbRelay.StreamMsgHeaderSize)
	_, err := io.ReadFull(peerStream, header)
	require.NoError(t, err)
	length, err := nbRelay.UnmarshalStreamMsgHeader(header, testMaxMsgSize)
	require.NoError(t, err)

	msg := make([]byte, length)
	_, err = io.ReadFull(peerStream, msg)
	require.NoError(t, err)
	return msg
}

func readStream(t *testing.T, s *Stream) []byte {
	t.Helper()
	msg, err := tryReadStream(s)
	require.NoError(t, err)
	return msg
}

func tryReadStream(s *Stream) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()

	buf := make([]byte, messages.MaxMessageSize)
	n, err := s.Read(ctx, buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func requireSessionClosed(t *testing.T, session *quic.Conn) {
	t.Helper()
	select {
	case <-session.Context().Done():
	case <-time.After(testWait):
		t.Fatal("the connection was not closed")
	}
}

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key}},
		NextProtos:   []string{testALPN},
	}
}

func testAuthMsg(t *testing.T) []byte {
	t.Helper()
	auth, err := messages.MarshalAuthMsg(messages.HashID("alice"), []byte("token"))
	require.NoError(t, err)
	return auth
}

func testAuthResponse(t *testing.T) []byte {
	t.Helper()
	resp, err := messages.MarshalAuthResponse("rel://127.0.0.1:1234")
	require.NoError(t, err)
	return resp
}

func testTransportMsg(t *testing.T) []byte {
	t.Helper()
	transport, err := messages.MarshalTransportMsg(messages.CurrentProtocolVersion, messages.HashID("bob"), []byte("payload"))
	require.NoError(t, err)
	return transport
}
