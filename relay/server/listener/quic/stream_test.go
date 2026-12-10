package quic

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	relaylistener "github.com/netbirdio/netbird/relay/server/listener"
	nbRelay "github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/ctrlstream"
	"github.com/netbirdio/netbird/shared/relay/messages"
	quictls "github.com/netbirdio/netbird/shared/relay/tls"
)

const testWait = 5 * time.Second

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
		assert.Less(t, time.Since(start), ctrlstream.GracefulCloseTimeout, "without a stream there is nothing to wait for")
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

// A control message can be larger than a datagram, up to the stream limit.
func TestConn_StreamCarriesMessagesLargerThanADatagram(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)

	auth, err := messages.MarshalAuthMsg(messages.HashID("alice"), make([]byte, 6400))
	require.NoError(t, err)
	require.Greater(t, len(auth), conn.MaxMessageSize(), "the auth message must not fit a datagram")
	stream := openCtrlStream(t, session, auth)
	assert.Equal(t, auth, readConn(t, conn), "the auth message must arrive whole")

	authResp := make([]byte, nbRelay.QUICMaxStreamMsgSize)
	authResp[0] = byte(messages.CurrentProtocolVersion)
	authResp[1] = byte(messages.MsgTypeAuthResponse)
	_, err = conn.Write(context.Background(), authResp)
	require.NoError(t, err, "a message of the stream limit must be sent")
	assert.Equal(t, authResp, readClientStreamMsg(t, stream), "the message must arrive whole")
}

func TestConn_ClientOpensNoStream(t *testing.T) {
	conn, _ := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := conn.Read(ctx, make([]byte, messages.MaxMessageSize))
	require.ErrorIs(t, err, context.DeadlineExceeded, "Read must give up with its context")

	_, err = conn.Write(context.Background(), testAuthResponse(t))
	assert.ErrorIs(t, err, ctrlstream.ErrNotOpen, "a control message cannot be sent without the stream")

	require.NoError(t, conn.Close())
	select {
	case <-conn.ctrl.Done():
	default:
		t.Fatal("the stream reader must have exited when Close returns")
	}

	_, err = conn.Read(context.Background(), make([]byte, messages.MaxMessageSize))
	assert.ErrorIs(t, err, net.ErrClosed)
}

// The stream must start with the auth message. Any other first message ends the
// connection, and an auth message that follows it is not accepted.
func TestConn_FirstStreamMessageMustBeAuth(t *testing.T) {
	version := byte(messages.CurrentProtocolVersion)
	subscribe, err := messages.MarshalSubPeerStateMsg([]messages.PeerID{messages.HashID("bob")}, nbRelay.QUICMaxDatagramSize)
	require.NoError(t, err)
	lateAuth, err := nbRelay.MarshalStreamMsg(testAuthMsg(t), nbRelay.QUICMaxStreamMsgSize)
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

			first, err := nbRelay.MarshalStreamMsg(tc.msg, nbRelay.QUICMaxStreamMsgSize)
			require.NoError(t, err)
			stream, err := session.OpenStream()
			require.NoError(t, err)
			// Both messages go out in one write, so the auth message is on its way
			// before the server reacts to the first one.
			_, err = stream.Write(append(first, lateAuth...))
			require.NoError(t, err)

			_, err = tryReadConn(conn)
			assert.ErrorIs(t, err, ctrlstream.ErrUnexpectedFirstMsg, "the message must not be returned by Read")
			requireSessionClosed(t, session)

			_, err = tryReadConn(conn)
			assert.ErrorIs(t, err, ctrlstream.ErrUnexpectedFirstMsg, "the auth message after it must not be returned either")
		})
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

// A stream write blocks once the client stops reading. The write timeout must
// then end it with an error, also when quic-go reports the write as done after
// the timeout has closed the connection.
func TestConn_BlockedStreamWriteTimesOut(t *testing.T) {
	conn, session := acceptTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	auth := testAuthMsg(t)
	// The client never reads the stream, so its receive window fills up.
	openCtrlStream(t, session, auth)
	require.Equal(t, auth, readConn(t, conn))

	msg := make([]byte, 1000)
	msg[0] = byte(messages.CurrentProtocolVersion)
	msg[1] = byte(messages.MsgTypePeersOnline)

	var err error
	for i := 0; i < 10000 && err == nil; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, err = conn.Write(ctx, msg)
		cancel()
	}
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded, "a blocked write must end with the write timeout")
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
	_, err = stream.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the server must close its side of the stream after the close message")
	require.NoError(t, session.Context().Err(), "the connection must stay open until the client closed its side")

	require.NoError(t, stream.Close())
	select {
	case err := <-closed:
		assert.NoError(t, err)
		assert.Less(t, time.Since(start), ctrlstream.GracefulCloseTimeout, "the close must not wait for the timeout")
	case <-time.After(testWait):
		t.Fatal("CloseGracefully did not return after the client closed its side")
	}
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
	out, err := nbRelay.MarshalStreamMsg(msg, nbRelay.QUICMaxStreamMsgSize)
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
	length, err := nbRelay.UnmarshalStreamMsgHeader(header, nbRelay.QUICMaxStreamMsgSize)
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
