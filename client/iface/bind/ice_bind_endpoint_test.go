package bind

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestICEBind_RemoveEndpointKeepsEntryOfOtherConn(t *testing.T) {
	iceBind := NewICEBind(nil, testAddress(), 1280)
	fakeIP := netip.MustParseAddr("127.1.79.126")
	ownerLocal, ownerRemote := newTestPipe(t)
	otherLocal, _ := newTestPipe(t)

	iceBind.SetEndpoint(fakeIP, ownerLocal)
	iceBind.RemoveEndpoint(fakeIP, otherLocal)

	assert.True(t, sendReachesConn(t, iceBind, fakeIP, ownerRemote), "removing with another conn should keep the owner's entry")
}

func TestICEBind_RemoveEndpointDropsOwnEntry(t *testing.T) {
	iceBind := NewICEBind(nil, testAddress(), 1280)
	fakeIP := netip.MustParseAddr("127.1.79.126")
	ownerLocal, ownerRemote := newTestPipe(t)

	iceBind.SetEndpoint(fakeIP, ownerLocal)
	iceBind.RemoveEndpoint(fakeIP, ownerLocal)

	assert.False(t, sendReachesConn(t, iceBind, fakeIP, ownerRemote), "removing with the owner conn should drop the entry")
}

func newTestPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()

	local, remote := net.Pipe()
	t.Cleanup(func() {
		if err := local.Close(); err != nil {
			t.Logf("close local pipe: %v", err)
		}
		if err := remote.Close(); err != nil {
			t.Logf("close remote pipe: %v", err)
		}
	})
	return local, remote
}

func sendReachesConn(t *testing.T, iceBind *ICEBind, fakeIP netip.Addr, remote net.Conn) bool {
	t.Helper()

	payload := []byte("wireguard packet")
	received := make(chan []byte, 1)
	require.NoError(t, remote.SetReadDeadline(time.Time{}))
	go func() {
		buf := make([]byte, 64)
		n, err := remote.Read(buf)
		if err != nil {
			close(received)
			return
		}
		received <- buf[:n]
	}()

	dst := &Endpoint{AddrPort: netip.AddrPortFrom(fakeIP, 51820)}
	if err := iceBind.Send([][]byte{payload}, dst); err != nil {
		t.Logf("send: %v", err)
		require.NoError(t, remote.SetReadDeadline(time.Now()))
		<-received
		return false
	}

	select {
	case got, ok := <-received:
		return ok && string(got) == string(payload)
	case <-time.After(5 * time.Second):
		return false
	}
}
