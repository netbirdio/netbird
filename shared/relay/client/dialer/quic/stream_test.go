//go:build devcert

package quic

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbRelay "github.com/netbirdio/netbird/shared/relay"
	netErr "github.com/netbirdio/netbird/shared/relay/client/dialer/net"
	"github.com/netbirdio/netbird/shared/relay/ctrlstream"
	"github.com/netbirdio/netbird/shared/relay/messages"
	quictls "github.com/netbirdio/netbird/shared/relay/tls"
)

const testWait = 5 * time.Second

var errReadTimedOut = errors.New("test read timed out")

type readResult struct {
	msg []byte
	err error
}

func TestConn_LegacyServerUsesDatagramsOnly(t *testing.T) {
	// The client offers both protocols and the server only the old one.
	conn, session := dialTestConn(t, quictls.NBalpn)
	require.Nil(t, conn.ctrl, "a server without the new protocol must not get a control stream")

	auth := testAuthMsg(t)
	_, err := conn.Write(auth)
	require.NoError(t, err)
	assert.Equal(t, auth, receiveDatagram(t, session), "the auth message must be sent as a datagram")

	authResp := testAuthResponse(t)
	require.NoError(t, session.SendDatagram(authResp))
	assert.Equal(t, authResp, readConn(t, conn), "the auth response must arrive as a datagram")

	start := time.Now()
	require.NoError(t, conn.CloseGracefully(context.Background()))
	assert.Less(t, time.Since(start), nbRelay.GracefulCloseTimeout, "without a stream there is nothing to wait for")
}

func TestConn_WriteBatchSkipsDatagramsTooLargeForThePath(t *testing.T) {
	conn, session := dialTestConn(t, quictls.NBalpn)

	first := testTransportMsg(t)
	tooLarge, err := messages.MarshalTransportMsg(messages.CurrentProtocolVersion, messages.HashID("bob"), make([]byte, 4000))
	require.NoError(t, err)
	last, err := messages.MarshalTransportMsg(messages.CurrentProtocolVersion, messages.HashID("carol"), []byte("last"))
	require.NoError(t, err)

	err = conn.WriteBatch([][]byte{first, tooLarge, last})

	assert.ErrorIs(t, err, netErr.ErrDatagramTooLarge, "the batch must report the datagram it could not send")
	assert.Equal(t, first, receiveDatagram(t, session), "the datagram before the too large one must arrive")
	assert.Equal(t, last, receiveDatagram(t, session), "the datagram after the too large one must arrive")
}

func TestConn_RoutesMessagesBetweenStreamAndDatagrams(t *testing.T) {
	conn, session := dialTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	require.NotNil(t, conn.ctrl, "the control stream protocol must be used when the server offers it")
	stream := handshake(t, conn, session)

	peers := []messages.PeerID{messages.HashID("bob")}
	subscribe, err := messages.MarshalSubPeerStateMsg(peers, conn.MaxMessageSize())
	require.NoError(t, err)
	unsubscribe, err := messages.MarshalUnsubPeerStateMsg(peers, conn.MaxMessageSize())
	require.NoError(t, err)
	peersOnline, err := messages.MarshalPeersOnline(peers, conn.MaxMessageSize())
	require.NoError(t, err)
	peersOffline, err := messages.MarshalPeersWentOffline(peers, conn.MaxMessageSize())
	require.NoError(t, err)
	transport := testTransportMsg(t)

	toServerOnStream := []struct {
		name string
		msg  []byte
	}{
		{"subscribe", subscribe[0]},
		{"unsubscribe", unsubscribe[0]},
		{"close", messages.MarshalCloseMsg()},
	}
	for _, m := range toServerOnStream {
		_, err := conn.Write(m.msg)
		require.NoError(t, err, m.name)
		assert.Equal(t, m.msg, readStreamFrame(t, stream), "%s must be sent on the stream", m.name)
	}

	toServerAsDatagram := []struct {
		name string
		msg  []byte
	}{
		{"transport", transport},
		{"health check", messages.MarshalHealthcheck()},
	}
	for _, m := range toServerAsDatagram {
		_, err := conn.Write(m.msg)
		require.NoError(t, err, m.name)
		assert.Equal(t, m.msg, receiveDatagram(t, session), "%s must be sent as a datagram", m.name)
	}

	fromServerOnStream := []struct {
		name string
		msg  []byte
	}{
		{"peers online", peersOnline[0]},
		{"peers went offline", peersOffline[0]},
	}
	for _, m := range fromServerOnStream {
		writeStreamFrame(t, stream, m.msg)
		assert.Equal(t, m.msg, readConn(t, conn), "%s must arrive from the stream", m.name)
	}

	require.NoError(t, session.SendDatagram(transport))
	assert.Equal(t, transport, readConn(t, conn), "transport must arrive from a datagram")
}

// A control message can be larger than a datagram, up to the stream limit.
func TestConn_StreamCarriesMessagesLargerThanADatagram(t *testing.T) {
	conn, session := dialTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)

	auth, err := messages.MarshalAuthMsg(messages.HashID("alice"), make([]byte, 6400))
	require.NoError(t, err)
	require.Greater(t, len(auth), conn.MaxMessageSize(), "the auth message must not fit a datagram")
	_, err = conn.Write(auth)
	require.NoError(t, err, "the auth message must be sent on the stream")
	stream := acceptStream(t, session)
	assert.Equal(t, auth, readStreamFrame(t, stream), "the auth message must arrive whole")

	authResp := make([]byte, nbRelay.QUICMaxStreamMsgSize)
	authResp[0] = byte(messages.CurrentProtocolVersion)
	authResp[1] = byte(messages.MsgTypeAuthResponse)
	writeStreamFrame(t, stream, authResp)
	assert.Equal(t, authResp, readConn(t, conn), "a message of the stream limit must arrive whole")
}

// The relay can forward a transport message as soon as it has authenticated the
// client. That datagram can overtake the auth response on the stream, and the
// handshake must still see the auth response first.
func TestConn_HoldsDatagramsUntilAuthResponse(t *testing.T) {
	conn, session := dialTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)

	auth := testAuthMsg(t)
	_, err := conn.Write(auth)
	require.NoError(t, err)
	stream := acceptStream(t, session)
	require.Equal(t, auth, readStreamFrame(t, stream))

	transport := testTransportMsg(t)
	require.NoError(t, session.SendDatagram(transport))

	read := make(chan readResult, 1)
	go func() {
		msg, err := tryReadConn(conn)
		read <- readResult{msg, err}
	}()
	select {
	case res := <-read:
		t.Fatalf("Read returned before the auth response: %v, %v", res.msg, res.err)
	case <-time.After(300 * time.Millisecond):
	}

	authResp := testAuthResponse(t)
	writeStreamFrame(t, stream, authResp)
	res := <-read
	require.NoError(t, res.err)
	assert.Equal(t, authResp, res.msg, "the auth response must be the first message")
	assert.Equal(t, transport, readConn(t, conn), "the held datagram must follow")
}

// The stream must start with the auth response. Any other first message ends
// the connection, and an auth response that follows it is not accepted.
func TestConn_FirstStreamMessageMustBeAuthResponse(t *testing.T) {
	version := byte(messages.CurrentProtocolVersion)
	peersOnline, err := messages.MarshalPeersOnline([]messages.PeerID{messages.HashID("bob")}, nbRelay.QUICMaxDatagramSize)
	require.NoError(t, err)
	lateAuthResp, err := nbRelay.MarshalStreamMsg(testAuthResponse(t), nbRelay.QUICMaxStreamMsgSize)
	require.NoError(t, err)

	cases := []struct {
		name string
		msg  []byte
	}{
		{"peers online", peersOnline[0]},
		{"close", messages.MarshalCloseMsg()},
		{"auth", testAuthMsg(t)},
		{"an unknown type", []byte{version, 200}},
		{"a message without a type", []byte{version}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, session := dialTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
			stream := openStream(t, conn, session)

			first, err := nbRelay.MarshalStreamMsg(tc.msg, nbRelay.QUICMaxStreamMsgSize)
			require.NoError(t, err)
			// Both messages go out in one write, so the auth response is on its way
			// before the client reacts to the first one.
			_, err = stream.Write(append(first, lateAuthResp...))
			require.NoError(t, err)

			_, err = tryReadConn(conn)
			assert.ErrorIs(t, err, ctrlstream.ErrUnexpectedFirstMsg, "the message must not be returned by Read")
			requireSessionClosed(t, session)

			_, err = tryReadConn(conn)
			assert.ErrorIs(t, err, ctrlstream.ErrUnexpectedFirstMsg, "the auth response after it must not be returned either")
		})
	}
}

func TestConn_ServerClosingStreamEndsConnection(t *testing.T) {
	conn, session := dialTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	stream := handshake(t, conn, session)

	// The relay shuts down gracefully: the close message, then the end of the stream.
	closeMsg := messages.MarshalCloseMsg()
	writeStreamFrame(t, stream, closeMsg)
	require.NoError(t, stream.Close())

	assert.Equal(t, closeMsg, readConn(t, conn), "the close message must be read before the stream ends")
	_, err := tryReadConn(conn)
	assert.ErrorIs(t, err, netErr.ErrClosedByServer, "a cleanly closed stream is a connection closed by the server")
	requireSessionClosed(t, session)
}

// A server that negotiates the control stream but lets the client open no
// stream fails the dial, so another transport can be used instead.
func TestConn_ServerAllowsNoStream(t *testing.T) {
	ln := listenTestServer(t, -1, quictls.NBalpnCtrl, quictls.NBalpn)

	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()

	accepted := make(chan *quic.Conn, 1)
	go func() {
		session, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		accepted <- session
	}()

	conn, err := (Dialer{}).Dial(ctx, "rel://"+ln.Addr().String(), "")
	require.Error(t, err, "a connection without the control stream must not be returned")
	assert.Nil(t, conn, "no connection may be returned with the error")

	select {
	case session := <-accepted:
		t.Cleanup(func() { _ = session.CloseWithError(0, "test done") })
		requireSessionClosed(t, session)
	case <-ctx.Done():
		t.Fatal("the test server did not accept the connection")
	}
}

// The network drops every packet for a moment while both sides send a control
// message. On the control stream both messages arrive once the network is back.
// As datagrams they are lost.
func TestConn_ControlMessageSurvivesPacketLoss(t *testing.T) {
	const outage = 200 * time.Millisecond

	peers := []messages.PeerID{messages.HashID("bob")}
	subscribe, err := messages.MarshalSubPeerStateMsg(peers, nbRelay.QUICMaxDatagramSize)
	require.NoError(t, err)
	wentOffline, err := messages.MarshalPeersWentOffline(peers, nbRelay.QUICMaxDatagramSize)
	require.NoError(t, err)

	t.Run("control stream", func(t *testing.T) {
		conn, session, network := dialTestConnThroughProxy(t, quictls.NBalpnCtrl, quictls.NBalpn)
		stream := handshake(t, conn, session)

		network.drop.Store(true)
		_, err := conn.Write(subscribe[0])
		require.NoError(t, err)
		writeStreamFrame(t, stream, wentOffline[0])
		time.Sleep(outage)
		network.drop.Store(false)

		assert.Equal(t, subscribe[0], readStreamFrame(t, stream), "the relay must still get the subscription")
		assert.Equal(t, wentOffline[0], readConn(t, conn), "the client must still learn that the peer went offline")
	})

	t.Run("datagrams only", func(t *testing.T) {
		conn, session, network := dialTestConnThroughProxy(t, quictls.NBalpn)

		network.drop.Store(true)
		_, err := conn.Write(subscribe[0])
		require.NoError(t, err)
		require.NoError(t, session.SendDatagram(wentOffline[0]))
		time.Sleep(outage)
		network.drop.Store(false)

		// A message sent after the outage arrives, and it is the first one:
		// nothing sends the lost messages again.
		transport := testTransportMsg(t)
		_, err = conn.Write(transport)
		require.NoError(t, err)
		assert.Equal(t, transport, receiveDatagram(t, session), "the subscription sent during the outage must be lost")
		require.NoError(t, session.SendDatagram(transport))
		assert.Equal(t, transport, readConn(t, conn), "the peer state sent during the outage must be lost")
	})
}

// Only the client opens a stream. The relay has no way to open one towards it.
func TestConn_ServerCannotOpenStreams(t *testing.T) {
	_, session := dialTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)

	_, err := session.OpenStream()
	assert.Error(t, err, "the client must not accept a stream opened by the server")
	_, err = session.OpenUniStream()
	assert.Error(t, err, "the client must not accept a one-way stream opened by the server")
}

// The server gets to read the close message and the end of the stream before
// the connection goes away.
func TestConn_CloseGracefullyWaitsForServer(t *testing.T) {
	conn, session := dialTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	stream := handshake(t, conn, session)

	closeMsg := messages.MarshalCloseMsg()
	_, err := conn.Write(closeMsg)
	require.NoError(t, err)

	closed := make(chan error, 1)
	start := time.Now()
	go func() { closed <- conn.CloseGracefully(context.Background()) }()

	// A slow server: the connection must still be open when it gets to read.
	time.Sleep(200 * time.Millisecond)
	select {
	case err := <-closed:
		t.Fatalf("CloseGracefully returned before the server read the stream: %v", err)
	default:
	}
	assert.Equal(t, closeMsg, readStreamFrame(t, stream), "the close message must arrive")
	_, err = stream.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the client must close its side of the stream after the close message")

	// The relay closes the connection once it has read the close message.
	require.NoError(t, session.CloseWithError(0, "bye"))
	select {
	case err := <-closed:
		assert.NoError(t, err)
		assert.Less(t, time.Since(start), nbRelay.GracefulCloseTimeout, "the close must not wait for the timeout")
	case <-time.After(testWait):
		t.Fatal("CloseGracefully did not return")
	}
}

func TestConn_CloseIsImmediateAndStopsTheStreamReader(t *testing.T) {
	conn, session := dialTestConn(t, quictls.NBalpnCtrl, quictls.NBalpn)
	handshake(t, conn, session)

	start := time.Now()
	require.NoError(t, conn.Close())
	assert.Less(t, time.Since(start), nbRelay.GracefulCloseTimeout, "a plain close must not wait for the server")
	select {
	case <-conn.ctrl.Done():
	default:
		t.Fatal("the stream reader must have exited when Close returns")
	}
	require.NoError(t, conn.Close(), "a second close must be harmless")
	requireSessionClosed(t, session)
}

// dialTestConn returns both ends of a connection to a server that offers the given protocols.
func dialTestConn(t *testing.T, alpns ...string) (*Conn, *quic.Conn) {
	t.Helper()
	ln := listenTestServer(t, 1, alpns...)
	return dialTestServer(t, ln, ln.Addr())
}

// dialTestConnThroughProxy returns both ends of a connection whose packets
// pass a proxy that can drop them.
func dialTestConnThroughProxy(t *testing.T, alpns ...string) (*Conn, *quic.Conn, *udpBlackhole) {
	t.Helper()
	ln := listenTestServer(t, 1, alpns...)
	proxy := startUDPBlackhole(t, ln.Addr())
	conn, session := dialTestServer(t, ln, proxy.front.LocalAddr())
	return conn, session, proxy
}

func listenTestServer(t *testing.T, maxStreams int64, alpns ...string) *quic.Listener {
	t.Helper()

	tlsConf, err := quictls.ServerQUICTLSConfig(nil)
	require.NoError(t, err)
	tlsConf.NextProtos = alpns
	ln, err := quic.ListenAddr("127.0.0.1:0", tlsConf, &quic.Config{
		EnableDatagrams:       true,
		InitialPacketSize:     nbRelay.QUICInitialPacketSize,
		MaxIncomingStreams:    maxStreams,
		MaxIncomingUniStreams: -1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// dialTestServer dials the server at addr, which is the server itself or a
// proxy in front of it.
func dialTestServer(t *testing.T, ln *quic.Listener, addr net.Addr) (*Conn, *quic.Conn) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()

	accepted := make(chan *quic.Conn, 1)
	go func() {
		session, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		accepted <- session
	}()

	conn, err := (Dialer{}).Dial(ctx, "rel://"+addr.String(), "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	select {
	case session := <-accepted:
		t.Cleanup(func() { _ = session.CloseWithError(0, "test done") })
		return conn.(*Conn), session
	case <-ctx.Done():
		t.Fatal("the test server did not accept the connection")
		return nil, nil
	}
}

// handshake exchanges the auth message and the auth response and returns the
// server end of the control stream.
func handshake(t *testing.T, conn *Conn, session *quic.Conn) *quic.Stream {
	t.Helper()
	stream := openStream(t, conn, session)

	authResp := testAuthResponse(t)
	writeStreamFrame(t, stream, authResp)
	require.Equal(t, authResp, readConn(t, conn), "the auth response must arrive from the stream")
	return stream
}

// openStream sends the auth message and returns the server end of the control
// stream. The server only sees the stream once the client has written to it.
func openStream(t *testing.T, conn *Conn, session *quic.Conn) *quic.Stream {
	t.Helper()
	auth := testAuthMsg(t)
	_, err := conn.Write(auth)
	require.NoError(t, err)

	stream := acceptStream(t, session)
	require.Equal(t, auth, readStreamFrame(t, stream), "the auth message must be the first message on the stream")
	return stream
}

func acceptStream(t *testing.T, session *quic.Conn) *quic.Stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	stream, err := session.AcceptStream(ctx)
	require.NoError(t, err)
	return stream
}

func writeStreamFrame(t *testing.T, stream *quic.Stream, msg []byte) {
	t.Helper()
	out, err := nbRelay.MarshalStreamMsg(msg, nbRelay.QUICMaxStreamMsgSize)
	require.NoError(t, err)
	_, err = stream.Write(out)
	require.NoError(t, err)
}

// readStreamFrame reads one message the client sent on the stream.
func readStreamFrame(t *testing.T, stream *quic.Stream) []byte {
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

func readConn(t *testing.T, conn *Conn) []byte {
	t.Helper()
	msg, err := tryReadConn(conn)
	require.NoError(t, err)
	return msg
}

// tryReadConn reads one message and gives up after testWait.
func tryReadConn(conn *Conn) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()

	buf := make([]byte, messages.MaxMessageSize)
	n, err := conn.Read(ctx, buf)
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, errReadTimedOut
	}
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
		t.Fatal("the client did not close the connection")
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
