package quic

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	relaylistener "github.com/netbirdio/netbird/relay/server/listener"
	nbRelay "github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/messages"
	quictls "github.com/netbirdio/netbird/shared/relay/tls"
)

const testWait = 5 * time.Second

type readResult struct {
	msg []byte
	err error
}

func TestConn_LegacyClientUsesDatagramsOnly(t *testing.T) {
	// The server offers both protocols and the client only the old one.
	conn, session := acceptTestConn(t, quictls.NBalpn)
	require.Nil(t, conn.ctrl, "a client without the new protocol must not get a control stream")

	auth := testAuthMsg(t)
	require.NoError(t, session.SendDatagram(auth))
	assert.Equal(t, auth, readConn(t, conn), "the auth message must arrive as a datagram")

	authResp := testAuthResponse(t)
	_, err := conn.Write(context.Background(), authResp)
	require.NoError(t, err)
	assert.Equal(t, authResp, receiveDatagram(t, session), "the auth response must be sent as a datagram")

	closed := make(chan error, 1)
	start := time.Now()
	go func() { closed <- conn.CloseGracefully(context.Background()) }()
	select {
	case err := <-closed:
		assert.NoError(t, err)
		assert.Less(t, time.Since(start), gracefulCloseTimeout, "without a stream there is nothing to wait for")
	case <-time.After(testWait):
		t.Fatal("CloseGracefully did not return")
	}
}

func TestConn_RoutesMessagesBetweenStreamAndDatagrams(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	require.NotNil(t, conn.ctrl, "the server must prefer the control stream protocol")

	auth := testAuthMsg(t)
	stream := openCtrlStream(t, session, auth)
	assert.Equal(t, auth, readConn(t, conn), "the auth message must arrive on the stream")

	ctx := context.Background()
	transport := testTransportMsg(t)
	peersOnline, err := messages.MarshalPeersOnline([]messages.PeerID{messages.HashID("bob")}, conn.MaxMessageSize())
	require.NoError(t, err)

	onStream := map[string][]byte{
		"auth response":      testAuthResponse(t),
		"peers online":       peersOnline[0],
		"peers went offline": {byte(messages.CurrentProtocolVersion), byte(messages.MsgTypePeersWentOffline), 1, 2, 3},
	}
	for name, msg := range onStream {
		_, err := conn.Write(ctx, msg)
		require.NoError(t, err, name)
		assert.Equal(t, msg, readClientStreamMsg(t, stream), "%s must be sent on the stream", name)
	}

	onDatagram := map[string][]byte{
		"transport":    transport,
		"health check": messages.MarshalHealthcheck(),
	}
	for name, msg := range onDatagram {
		_, err := conn.Write(ctx, msg)
		require.NoError(t, err, name)
		assert.Equal(t, msg, receiveDatagram(t, session), "%s must be sent as a datagram", name)
	}

	require.NoError(t, session.SendDatagram(transport))
	assert.Equal(t, transport, readConn(t, conn), "a client datagram must reach Read")
}

func TestConn_HoldsDatagramsUntilFirstStreamMessage(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)

	transport := testTransportMsg(t)
	require.NoError(t, session.SendDatagram(transport))

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := conn.Read(ctx, make([]byte, messages.MaxMessageSize))
	require.ErrorIs(t, err, context.DeadlineExceeded, "a datagram must not be returned before the first stream message")

	auth := testAuthMsg(t)
	openCtrlStream(t, session, auth)
	assert.Equal(t, auth, readConn(t, conn), "the first stream message must be returned first")
	assert.Equal(t, transport, readConn(t, conn), "the datagram sent earlier must follow")
}

func TestConn_StreamMessageInterruptsDatagramRead(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)

	auth := testAuthMsg(t)
	stream := openCtrlStream(t, session, auth)
	require.Equal(t, auth, readConn(t, conn))

	transport := testTransportMsg(t)
	subscribe, err := messages.MarshalSubPeerStateMsg([]messages.PeerID{messages.HashID("bob")}, conn.MaxMessageSize())
	require.NoError(t, err)

	// Every round takes one message from each source, so the datagram read has
	// to be interrupted again after it was resumed.
	for round := range 3 {
		got := make(chan readResult, 1)
		go func() {
			msg, err := tryReadConn(conn)
			got <- readResult{msg: msg, err: err}
		}()

		// Let Read block waiting for a datagram before the stream message is sent.
		time.Sleep(50 * time.Millisecond)
		writeStreamMsg(t, stream, subscribe[0])

		select {
		case res := <-got:
			require.NoError(t, res.err, "round %d", round)
			assert.Equal(t, subscribe[0], res.msg, "round %d: the stream message must end the datagram read", round)
		case <-time.After(testWait):
			t.Fatalf("round %d: Read did not return the stream message", round)
		}

		require.NoError(t, session.SendDatagram(transport))
		assert.Equal(t, transport, readConn(t, conn), "round %d: datagrams must be read again afterwards", round)
	}
}

func TestConn_ReadReturnsWhenItsContextIsCancelled(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	auth := testAuthMsg(t)
	openCtrlStream(t, session, auth)
	require.Equal(t, auth, readConn(t, conn))

	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan error, 1)
	go func() {
		_, err := conn.Read(ctx, make([]byte, messages.MaxMessageSize))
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

	// The connection stays usable with another context.
	transport := testTransportMsg(t)
	require.NoError(t, session.SendDatagram(transport))
	assert.Equal(t, transport, readConn(t, conn))
}

func TestConn_ClientOpensNoStream(t *testing.T) {
	conn, _ := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := conn.Read(ctx, make([]byte, messages.MaxMessageSize))
	require.ErrorIs(t, err, context.DeadlineExceeded, "Read must give up with its context")

	_, err = conn.Write(context.Background(), testAuthResponse(t))
	assert.ErrorIs(t, err, errStreamNotOpen, "a control message cannot be sent without the stream")

	require.NoError(t, conn.Close())
	select {
	case <-conn.ctrl.done:
	default:
		t.Fatal("the stream reader must have exited when Close returns")
	}

	_, err = conn.Read(context.Background(), make([]byte, messages.MaxMessageSize))
	assert.ErrorIs(t, err, net.ErrClosed)
}

func TestConn_InvalidStreamInputClosesConnection(t *testing.T) {
	tooLong := make([]byte, 2)
	binary.BigEndian.PutUint16(tooLong, uint16(nbRelay.QUICMaxDatagramSize+1))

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
			conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)

			stream, err := session.OpenStream()
			require.NoError(t, err)
			_, err = stream.Write(tc.input)
			require.NoError(t, err)
			if tc.finish {
				require.NoError(t, stream.Close())
			}

			_, err = tryReadConn(conn)
			assert.ErrorIs(t, err, tc.wantErr)
			requireSessionClosed(t, session)
		})
	}
}

// Transport and health check messages belong on datagrams. One of them on the
// stream ends the connection.
func TestConn_DatagramMessageOnStreamClosesConnection(t *testing.T) {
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
				conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
				openCtrlStream(t, session, tc.msg)

				_, err := tryReadConn(conn)
				assert.ErrorIs(t, err, errDatagramMsgOnStream, "the message must not be returned by Read")
				requireSessionClosed(t, session)
			})

			t.Run("after the auth message", func(t *testing.T) {
				conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
				auth := testAuthMsg(t)
				stream := openCtrlStream(t, session, auth)
				require.Equal(t, auth, readConn(t, conn))

				writeStreamMsg(t, stream, tc.msg)

				_, err := tryReadConn(conn)
				assert.ErrorIs(t, err, errDatagramMsgOnStream, "the message must not be returned by Read")
				requireSessionClosed(t, session)
			})
		})
	}
}

// The stream must start with the auth message. Any other first message ends the
// connection, and an auth message that follows it is not accepted.
func TestConn_FirstStreamMessageMustBeAuth(t *testing.T) {
	version := byte(messages.CurrentProtocolVersion)
	subscribe, err := messages.MarshalSubPeerStateMsg([]messages.PeerID{messages.HashID("bob")}, nbRelay.QUICMaxDatagramSize)
	require.NoError(t, err)
	lateAuth, err := nbRelay.MarshalStreamMsg(testAuthMsg(t), nbRelay.QUICMaxDatagramSize)
	require.NoError(t, err)

	cases := []struct {
		name string
		msg  []byte
	}{
		{"subscribe", subscribe[0]},
		{"close", messages.MarshalCloseMsg()},
		{"auth response", testAuthResponse(t)},
		{"an unknown type", []byte{version, 200}},
		{"a message without a type", []byte{version}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)

			first, err := nbRelay.MarshalStreamMsg(tc.msg, nbRelay.QUICMaxDatagramSize)
			require.NoError(t, err)
			stream, err := session.OpenStream()
			require.NoError(t, err)
			// Both messages go out in one write, so the auth message is on its way
			// before the server reacts to the first one.
			_, err = stream.Write(append(first, lateAuth...))
			require.NoError(t, err)

			_, err = tryReadConn(conn)
			assert.ErrorIs(t, err, errUnexpectedFirstMsg, "the message must not be returned by Read")
			requireSessionClosed(t, session)

			_, err = tryReadConn(conn)
			assert.ErrorIs(t, err, errUnexpectedFirstMsg, "the auth message after it must not be returned either")
		})
	}
}

// The connection does not judge any other message type. The relay decides what
// to do with a type it does not accept, as it does for datagrams.
func TestConn_OtherStreamMessagesReachTheCaller(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)

	version := byte(messages.CurrentProtocolVersion)
	peers := []messages.PeerID{messages.HashID("bob")}
	subscribe, err := messages.MarshalSubPeerStateMsg(peers, nbRelay.QUICMaxDatagramSize)
	require.NoError(t, err)
	unsubscribe, err := messages.MarshalUnsubPeerStateMsg(peers, nbRelay.QUICMaxDatagramSize)
	require.NoError(t, err)

	auth := testAuthMsg(t)
	stream := openCtrlStream(t, session, auth)
	assert.Equal(t, auth, readConn(t, conn), "auth must arrive from the stream")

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
		writeStreamMsg(t, stream, m.msg)
		assert.Equal(t, m.msg, readConn(t, conn), "%s must arrive from the stream", m.name)
	}
}

func TestConn_ClientClosingStreamEndsConnection(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	auth := testAuthMsg(t)
	stream := openCtrlStream(t, session, auth)
	require.Equal(t, auth, readConn(t, conn))

	require.NoError(t, stream.Close())

	_, err := tryReadConn(conn)
	assert.ErrorIs(t, err, net.ErrClosed, "a cleanly closed stream is a closed connection")
	requireSessionClosed(t, session)
}

func TestConn_RejectedStreamWriteKeepsStreamUsable(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	auth := testAuthMsg(t)
	stream := openCtrlStream(t, session, auth)
	require.Equal(t, auth, readConn(t, conn))

	ctx := context.Background()
	tooLong := make([]byte, conn.MaxMessageSize()+1)
	tooLong[0] = byte(messages.CurrentProtocolVersion)
	tooLong[1] = byte(messages.MsgTypePeersOnline)
	_, err := conn.Write(ctx, tooLong)
	assert.ErrorIs(t, err, nbRelay.ErrInvalidStreamMsgLength, "a message above the limit must be refused")

	authResp := testAuthResponse(t)
	_, err = conn.Write(ctx, authResp)
	require.NoError(t, err)
	assert.Equal(t, authResp, readClientStreamMsg(t, stream), "a refused write must leave nothing on the stream")
}

func TestConn_FailedStreamWriteClosesConnection(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	auth := testAuthMsg(t)
	stream := openCtrlStream(t, session, auth)
	require.Equal(t, auth, readConn(t, conn))

	// The client refuses to read the stream any further. Its side for sending
	// stays open, so only the server's writes fail.
	stream.CancelRead(1)

	authResp := testAuthResponse(t)
	require.Eventually(t, func() bool {
		_, err := conn.Write(context.Background(), authResp)
		return err != nil
	}, testWait, 10*time.Millisecond, "a write must fail once the client stopped reading the stream")
	requireSessionClosed(t, session)
}

func TestConn_CloseGracefullyWaitsForClient(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	auth := testAuthMsg(t)
	stream := openCtrlStream(t, session, auth)
	require.Equal(t, auth, readConn(t, conn))

	closeMsg := messages.MarshalCloseMsg()
	_, err := conn.Write(context.Background(), closeMsg)
	require.NoError(t, err)

	closed := make(chan error, 1)
	start := time.Now()
	go func() { closed <- conn.CloseGracefully(context.Background()) }()

	assert.Equal(t, closeMsg, readClientStreamMsg(t, stream), "the close message must reach the client")
	require.NoError(t, stream.SetReadDeadline(time.Now().Add(testWait)))
	_, err = readStreamMsg(stream, nbRelay.QUICMaxDatagramSize)
	require.ErrorIs(t, err, io.EOF, "the server must close its side of the stream after the close message")
	require.NoError(t, session.Context().Err(), "the connection must stay open until the client closed its side")

	require.NoError(t, stream.Close())
	select {
	case err := <-closed:
		assert.NoError(t, err)
		assert.Less(t, time.Since(start), gracefulCloseTimeout, "the close must not wait for the timeout")
	case <-time.After(testWait):
		t.Fatal("CloseGracefully did not return after the client closed its side")
	}
	requireSessionClosed(t, session)
}

func TestConn_CloseGracefullyGivesUpOnSilentClient(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	auth := testAuthMsg(t)
	stream := openCtrlStream(t, session, auth)
	require.Equal(t, auth, readConn(t, conn))

	closeMsg := messages.MarshalCloseMsg()
	_, err := conn.Write(context.Background(), closeMsg)
	require.NoError(t, err)

	closed := make(chan error, 1)
	start := time.Now()
	go func() { closed <- conn.CloseGracefully(context.Background()) }()

	// The client reads the close message and never closes its side.
	assert.Equal(t, closeMsg, readClientStreamMsg(t, stream))

	select {
	case err := <-closed:
		assert.NoError(t, err)
		assert.GreaterOrEqual(t, time.Since(start), gracefulCloseTimeout, "the server must wait for the client up to the timeout")
	case <-time.After(testWait):
		t.Fatal("CloseGracefully did not give up on a silent client")
	}
	requireSessionClosed(t, session)
}

func TestConn_CloseGracefullyStopsWaitingWithItsContext(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	auth := testAuthMsg(t)
	openCtrlStream(t, session, auth)
	require.Equal(t, auth, readConn(t, conn))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	require.NoError(t, conn.CloseGracefully(ctx))
	assert.Less(t, time.Since(start), gracefulCloseTimeout, "a cancelled context must end the wait")
	requireSessionClosed(t, session)
}

// BenchmarkConn_ReadDatagram compares the transport read path of a connection
// without and with a control stream.
func BenchmarkConn_ReadDatagram(b *testing.B) {
	modes := []struct {
		name  string
		alpns []string
	}{
		{"datagram only", []string{quictls.NBalpn}},
		{"with control stream", []string{quictls.NBalpnCtrl, quictls.NBalpn}},
	}
	for _, mode := range modes {
		b.Run(mode.name, func(b *testing.B) {
			conn, session := acceptTestConn(b, mode.alpns...)
			if conn.ctrl != nil {
				auth := testAuthMsg(b)
				openCtrlStream(b, session, auth)
				require.Equal(b, auth, readConn(b, conn))
			}

			transport, err := messages.MarshalTransportMsg(messages.CurrentProtocolVersion, messages.HashID("bob"), make([]byte, 1000))
			require.NoError(b, err)

			// SendDatagram blocks while the send queue is full, which paces the sender.
			go func() {
				for session.SendDatagram(transport) == nil {
				}
			}()

			// The relay reads with the context of the peer, which can be cancelled.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			buf := make([]byte, messages.MaxMessageSize)
			b.ReportAllocs()
			b.SetBytes(int64(len(transport)))
			for b.Loop() {
				if _, err := conn.Read(ctx, buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// acceptTestConn returns both ends of a connection whose client offers the given protocols.
func acceptTestConn(t testing.TB, alpns ...string) (*Conn, *quic.Conn) {
	t.Helper()
	l := &Listener{Address: "127.0.0.1:0", TLSConfig: testTLSConfig(t)}
	require.NoError(t, l.Bind())
	t.Cleanup(func() { _ = l.Shutdown(context.Background()) })

	accepted := make(chan relaylistener.Conn, 1)
	go func() {
		_ = l.Serve(func(conn relaylistener.Conn) { accepted <- conn })
	}()

	session := dialTestSessionALPN(t, l.listener.Addr().String(), alpns...)
	select {
	case conn := <-accepted:
		t.Cleanup(func() { _ = conn.Close() })
		return conn.(*Conn), session
	case <-time.After(testWait):
		t.Fatal("listener did not accept the test session")
		return nil, nil
	}
}

// openCtrlStream opens the control stream. The server only sees the stream once
// the first message is written to it.
func openCtrlStream(t testing.TB, session *quic.Conn, first []byte) *quic.Stream {
	t.Helper()
	stream, err := session.OpenStream()
	require.NoError(t, err)
	writeStreamMsg(t, stream, first)
	return stream
}

func writeStreamMsg(t testing.TB, stream *quic.Stream, msg []byte) {
	t.Helper()
	out, err := nbRelay.MarshalStreamMsg(msg, nbRelay.QUICMaxDatagramSize)
	require.NoError(t, err)
	_, err = stream.Write(out)
	require.NoError(t, err)
}

// readClientStreamMsg reads one message the server sent on the stream.
func readClientStreamMsg(t *testing.T, stream *quic.Stream) []byte {
	t.Helper()
	require.NoError(t, stream.SetReadDeadline(time.Now().Add(testWait)))

	header := make([]byte, nbRelay.StreamMsgHeaderSize)
	_, err := io.ReadFull(stream, header)
	require.NoError(t, err)
	length, err := nbRelay.UnmarshalStreamMsgHeader(header, nbRelay.QUICMaxDatagramSize)
	require.NoError(t, err)

	msg := make([]byte, length)
	_, err = io.ReadFull(stream, msg)
	require.NoError(t, err)
	return msg
}

func receiveDatagram(t *testing.T, session *quic.Conn) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	dgram, err := session.ReceiveDatagram(ctx)
	require.NoError(t, err)
	return dgram
}

func readConn(t testing.TB, conn *Conn) []byte {
	t.Helper()
	msg, err := tryReadConn(conn)
	require.NoError(t, err)
	return msg
}

func tryReadConn(conn *Conn) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()

	buf := make([]byte, messages.MaxMessageSize)
	n, err := conn.Read(ctx, buf)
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
		t.Fatal("the server did not close the connection")
	}
}

func testAuthMsg(t testing.TB) []byte {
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
