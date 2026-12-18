//go:build !js

package ws

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/netbirdio/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteBatchDeliversSeparateMessagesInOrder(t *testing.T) {
	// The second payload is larger than the write buffer on every platform, so the batch
	// cannot go out in a single flush.
	payloads := [][]byte{
		[]byte("first"),
		bytes.Repeat([]byte{0xAB}, batchWriteBufferSize+4096),
		[]byte("last"),
	}
	want := 0
	for _, payload := range payloads {
		want += len(payload)
	}

	received := make(chan []byte, len(payloads))
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		readCtx, cancelRead := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelRead()
		for range payloads {
			msgType, msg, err := c.Read(readCtx)
			if err != nil || msgType != websocket.MessageBinary {
				break
			}
			received <- msg
		}
		<-release
		_ = c.CloseNow()
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := (Dialer{}).Dial(dialCtx, "rel://"+srv.Listener.Addr().String(), "")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.Close()
	})
	wsConn, ok := conn.(*Conn)
	require.True(t, ok, "the dialer must return a ws connection")

	n, err := wsConn.WriteBatch(payloads)
	require.NoError(t, err)
	assert.Equal(t, want, n, "the byte count must cover every payload")

	for i, payload := range payloads {
		select {
		case got := <-received:
			assert.Equal(t, payload, got, "message %d must arrive unchanged and in order", i)
		case <-time.After(5 * time.Second):
			require.FailNow(t, "the server must receive every message of the batch")
		}
	}
}

func TestWriteBatchOnClosedConnection(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		<-release
		_ = c.CloseNow()
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := (Dialer{}).Dial(dialCtx, "rel://"+srv.Listener.Addr().String(), "")
	require.NoError(t, err)
	wsConn, ok := conn.(*Conn)
	require.True(t, ok, "the dialer must return a ws connection")
	require.NoError(t, conn.Close())

	n, err := wsConn.WriteBatch([][]byte{[]byte("payload")})
	assert.ErrorIs(t, err, net.ErrClosed, "a batch on a closed connection must report it")
	assert.Zero(t, n, "a failed batch must not report written bytes")
}
