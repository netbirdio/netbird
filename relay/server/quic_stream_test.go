package server

import (
	"context"
	"crypto/tls"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/messages"
	quictls "github.com/netbirdio/netbird/shared/relay/tls"
)

// A client that negotiated the control stream and one that did not share a relay:
// control messages reach the first on its stream, transport stays on datagrams
// for both, and a shutdown delivers the close message before the connection ends.
func TestServer_ControlStreamOverQUIC(t *testing.T) {
	t.Setenv(quictls.EnvDisableQUICCtrlStream, "false")
	addr := freeAddress(t)
	srv := newTestServer(t, addr)
	tlsCfg := testTLSConfig(t)
	errChan := make(chan error, 1)
	go func() {
		errChan <- srv.Listen(ListenerConfig{Address: addr, TLSConfig: tlsCfg})
	}()
	waitForListeners(t, srv, errChan)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	instanceURL := srv.InstanceURL()
	wantResp, err := messages.MarshalAuthResponse(instanceURL.String())
	require.NoError(t, err)

	modern := dialRelayQUIC(t, ctx, addr, quictls.NBalpnCtrl, quictls.NBalpn)
	require.Equal(t, quictls.NBalpnCtrl, modern.ConnectionState().TLS.NegotiatedProtocol, "the relay must prefer the control stream")
	modernID := messages.HashID("modern-client")
	modernAuth, err := messages.MarshalAuthMsg(modernID, []byte("modern-token"))
	require.NoError(t, err)
	stream, err := modern.OpenStream()
	require.NoError(t, err)
	writeStreamFrame(t, stream, modernAuth)
	assert.Equal(t, wantResp, readStreamFrame(t, stream), "the auth response must arrive on the stream")

	legacy := dialRelayQUIC(t, ctx, addr, quictls.NBalpn)
	require.Equal(t, quictls.NBalpn, legacy.ConnectionState().TLS.NegotiatedProtocol, "an old client must keep its protocol")
	legacyID := messages.HashID("legacy-client")
	legacyAuth, err := messages.MarshalAuthMsg(legacyID, []byte("legacy-token"))
	require.NoError(t, err)
	require.NoError(t, legacy.SendDatagram(legacyAuth))
	assert.Equal(t, wantResp, receiveDatagram(t, ctx, legacy), "an old client must get its auth response as a datagram")

	// The relay drops a message type it does not know and keeps the connection,
	// so the subscription after it is still answered.
	writeStreamFrame(t, stream, []byte{byte(messages.CurrentProtocolVersion), 200})

	subscribe, err := messages.MarshalSubPeerStateMsg([]messages.PeerID{legacyID}, relay.QUICMaxDatagramSize)
	require.NoError(t, err)
	writeStreamFrame(t, stream, subscribe[0])
	online, err := messages.UnmarshalPeersOnlineMsg(readStreamFrame(t, stream))
	require.NoError(t, err)
	assert.Equal(t, []messages.PeerID{legacyID}, online, "the subscription must be answered on the stream")

	toLegacy, err := messages.MarshalTransportMsg(messages.CurrentProtocolVersion, legacyID, []byte("from modern"))
	require.NoError(t, err)
	require.NoError(t, modern.SendDatagram(toLegacy))
	assertTransportFrame(t, receiveDatagram(t, ctx, legacy), messages.CurrentProtocolVersion, modernID, "from modern")

	toModern, err := messages.MarshalTransportMsg(messages.CurrentProtocolVersion, modernID, []byte("from legacy"))
	require.NoError(t, err)
	require.NoError(t, legacy.SendDatagram(toModern))
	assertTransportFrame(t, receiveDatagram(t, ctx, modern), messages.CurrentProtocolVersion, legacyID, "from legacy")

	require.NoError(t, legacy.CloseWithError(0, ""))
	offlineFrame := readStreamFrame(t, stream)
	require.Equal(t, byte(messages.MsgTypePeersWentOffline), offlineFrame[1], "the offline notification must arrive on the stream")
	offline, err := messages.UnMarshalPeersWentOffline(offlineFrame)
	require.NoError(t, err)
	assert.Equal(t, []messages.PeerID{legacyID}, offline, "the offline notification must identify the disconnected peer")

	shutdownErr := make(chan error, 1)
	go func() {
		shutdownErr <- srv.Shutdown(ctx)
	}()

	assert.Equal(t, messages.MarshalCloseMsg(), readStreamFrame(t, stream), "a shutdown must deliver the close message")
	_, err = stream.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the relay must close its side of the stream after the close message")
	require.NoError(t, stream.Close())

	assert.NoError(t, waitForReturn(t, "Shutdown", shutdownErr))
	select {
	case <-modern.Context().Done():
	case <-ctx.Done():
		t.Fatal("the relay did not close the connection")
	}
}

func dialRelayQUIC(t *testing.T, ctx context.Context, addr string, alpns ...string) *quic.Conn {
	t.Helper()
	tlsCfg := &tls.Config{InsecureSkipVerify: true, NextProtos: alpns} //nolint:gosec
	session, err := quic.DialAddr(ctx, addr, tlsCfg, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.CloseWithError(0, "") })
	return session
}

func writeStreamFrame(t *testing.T, stream *quic.Stream, msg []byte) {
	t.Helper()
	out, err := relay.MarshalStreamMsg(msg, relay.QUICMaxStreamMsgSize)
	require.NoError(t, err)
	_, err = stream.Write(out)
	require.NoError(t, err)
}

func readStreamFrame(t *testing.T, stream *quic.Stream) []byte {
	t.Helper()
	require.NoError(t, stream.SetReadDeadline(time.Now().Add(testWaitTimeout)))

	header := make([]byte, relay.StreamMsgHeaderSize)
	_, err := io.ReadFull(stream, header)
	require.NoError(t, err)
	length, err := relay.UnmarshalStreamMsgHeader(header, relay.QUICMaxStreamMsgSize)
	require.NoError(t, err)

	msg := make([]byte, length)
	_, err = io.ReadFull(stream, msg)
	require.NoError(t, err)
	return msg
}

func receiveDatagram(t *testing.T, ctx context.Context, session *quic.Conn) []byte {
	t.Helper()
	dgram, err := session.ReceiveDatagram(ctx)
	require.NoError(t, err)
	return dgram
}
