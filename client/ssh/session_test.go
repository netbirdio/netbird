package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestPTYSession_ConcurrentWritesStayIntact(t *testing.T) {
	client, received := dialRecordingServer(t)

	pty, err := StartPTYSession(client, 80, 24)
	require.NoError(t, err)

	// Different lengths, so that a packet mixed from two writes is malformed.
	inputs := []string{"<a>", "<" + strings.Repeat("b", 40) + ">"}
	const writesPerInput = 500

	var wg sync.WaitGroup
	for range writesPerInput {
		for _, input := range inputs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = pty.Stdin.Write([]byte(input))
			}()
		}
	}
	wg.Wait()
	require.NoError(t, pty.Stdin.Close())

	select {
	case got := <-received:
		total := 0
		for _, input := range inputs {
			require.Equal(t, writesPerInput, strings.Count(got, input), "writes of %q that arrived intact", input)
			total += writesPerInput * len(input)
		}
		require.Len(t, got, total, "nothing besides the writes arrives")
	case <-time.After(10 * time.Second):
		t.Fatal("server did not see the end of the input")
	}
}

// dialRecordingServer returns a client of a server that accepts one shell session, and the
// input that session received once it has ended.
func dialRecordingServer(t *testing.T) (*ssh.Client, <-chan string) {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	received := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, channels, requests, err := ssh.NewServerConn(conn, config)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(requests)

		channel, sessionRequests, err := (<-channels).Accept()
		if err != nil {
			return
		}
		go func() {
			for request := range sessionRequests {
				_ = request.Reply(true, nil)
			}
		}()
		input, _ := io.ReadAll(channel)
		received <- string(input)
	}()

	conn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	client, err := Handshake(context.Background(), conn, conn.RemoteAddr().String(), testClientConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	return client, received
}
