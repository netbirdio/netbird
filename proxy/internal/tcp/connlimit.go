package tcp

import (
	"net"
	"net/netip"
	"sync"
)

// ConnLimiter admits new connections by client address. When AcquireConn
// returns true, release must be called once the connection closes.
type ConnLimiter interface {
	AcquireConn(addr netip.Addr) (release func(), allowed bool)
}

// SetConnLimiter gates every accepted connection through limiter before the
// TLS ClientHello is read. Must be called before Serve. Connections fed in
// through HandleConn are not gated.
func (r *Router) SetConnLimiter(limiter ConnLimiter) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.connLimiter = limiter
}

// admit runs conn through the connection limiter, returning the connection to
// serve or false after closing a refused one. It must run off the accept loop:
// with PROXY protocol, RemoteAddr blocks until the header arrives.
func (r *Router) admit(conn net.Conn) (net.Conn, bool) {
	r.mu.RLock()
	limiter := r.connLimiter
	r.mu.RUnlock()
	if limiter == nil {
		return conn, true
	}
	release, ok := limiter.AcquireConn(remoteAddr(conn))
	if !ok {
		r.logger.Debugf("connection from %s refused by rate limit", conn.RemoteAddr())
		_ = conn.Close()
		return nil, false
	}
	rc := &releasingConn{Conn: conn, release: release}
	if _, ok := conn.(halfCloser); ok {
		return &releasingHalfConn{rc}, true
	}
	return rc, true
}

func remoteAddr(conn net.Conn) netip.Addr {
	if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return tcp.AddrPort().Addr().Unmap()
	}
	addrPort, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	return addrPort.Addr().Unmap()
}

// releasingConn returns its connection slot to the limiter when closed.
type releasingConn struct {
	net.Conn
	once    sync.Once
	release func()
}

// Close closes the connection and releases its limiter slot once.
func (c *releasingConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// releasingHalfConn is a releasingConn over a connection that can half-close.
// It is a separate type so the relay only sees CloseWrite where it works.
type releasingHalfConn struct {
	*releasingConn
}

// CloseWrite half-closes the underlying connection.
func (c *releasingHalfConn) CloseWrite() error {
	return c.Conn.(halfCloser).CloseWrite()
}

var _ halfCloser = (*releasingHalfConn)(nil)
