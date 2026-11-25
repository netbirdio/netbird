package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"

	"github.com/quic-go/quic-go"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/relay/protocol"
	relaylistener "github.com/netbirdio/netbird/relay/server/listener"
	nbRelay "github.com/netbirdio/netbird/shared/relay"
)

const Proto protocol.Protocol = "quic"

type Listener struct {
	// Address is the address to listen on
	Address string
	// TLSConfig is the TLS configuration for the server
	TLSConfig *tls.Config

	udpConn   *net.UDPConn
	transport *quic.Transport
	rawMux    *rawMux
	listener  *quic.Listener
}

func (l *Listener) Bind() error {
	quicCfg := &quic.Config{
		EnableDatagrams:   true,
		InitialPacketSize: nbRelay.QUICInitialPacketSize,
	}

	udpAddr, err := net.ResolveUDPAddr("udp", l.Address)
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}

	transport := &quic.Transport{Conn: udpConn}
	listener, err := transport.Listen(l.TLSConfig, quicCfg)
	if err != nil {
		closeTransport(transport, udpConn)
		return err
	}

	l.udpConn = udpConn
	l.transport = transport
	l.rawMux = newRawMux(transport)
	l.listener = listener
	log.Infof("QUIC server listening on address: %s", l.Address)
	return nil
}

func (l *Listener) Serve(acceptFn func(conn relaylistener.Conn)) error {
	if l.listener == nil {
		return errors.New("listener is not bound")
	}

	go l.rawMux.Serve(context.Background())

	for {
		session, err := l.listener.Accept(context.Background())
		if err != nil {
			if errors.Is(err, quic.ErrServerClosed) {
				return nil
			}

			log.Errorf("Failed to accept QUIC session: %v", err)
			continue
		}

		log.Infof("QUIC client connected from: %s", session.RemoteAddr())
		conn := NewConn(session, l.rawMux)
		// Run the accept handler (which performs the pre-auth handshake) in its
		// own goroutine so a slow or stalled handshake cannot block accepting
		// further connections.
		go acceptFn(conn)
	}
}

func (l *Listener) Protocol() protocol.Protocol {
	return Proto
}

func (l *Listener) Shutdown(ctx context.Context) error {
	if l.listener == nil {
		return nil
	}

	log.Infof("stopping QUIC listener")
	err := l.listener.Close()
	closeTransport(l.transport, l.udpConn)
	if err != nil {
		return fmt.Errorf("listener shutdown failed: %v", err)
	}
	log.Infof("QUIC listener stopped")
	return nil
}

func closeTransport(transport *quic.Transport, udpConn *net.UDPConn) {
	if err := transport.Close(); err != nil {
		log.Debugf("failed to close QUIC transport: %v", err)
	}
	if err := udpConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Debugf("failed to close QUIC socket: %v", err)
	}
}
