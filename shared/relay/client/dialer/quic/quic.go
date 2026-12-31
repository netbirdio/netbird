package quic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	log "github.com/sirupsen/logrus"

	nbnet "github.com/netbirdio/netbird/client/net"
	nbRelay "github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/client/dialer"
	quictls "github.com/netbirdio/netbird/shared/relay/tls"
)

type Dialer struct {
	// CtrlStreamOnly offers only NBalpnCtrl.
	CtrlStreamOnly bool
}

func (d Dialer) Protocol() string {
	return Network
}

// DatagramSized marks QUIC as a datagram-sized transport: relay traffic is
// carried in QUIC DATAGRAM frames, which must fit a single packet.
func (d Dialer) DatagramSized() {
	// Intentional marker method; presence is the capability signal.
}

func (d Dialer) Dial(ctx context.Context, address, serverName string) (dialer.Conn, error) {
	quicURL, err := prepareURL(address)
	if err != nil {
		return nil, err
	}

	// Get the base TLS config
	tlsClientConfig := quictls.ClientQUICTLSConfig()
	if d.CtrlStreamOnly {
		tlsClientConfig.NextProtos = []string{quictls.NBalpnCtrl}
	}

	switch {
	case serverName != "" && net.ParseIP(serverName) == nil:
		tlsClientConfig.ServerName = serverName
	default:
		host, _, splitErr := net.SplitHostPort(quicURL)
		if splitErr == nil && net.ParseIP(host) == nil {
			tlsClientConfig.ServerName = host
		}
	}

	quicConfig := &quic.Config{
		KeepAlivePeriod:   30 * time.Second,
		MaxIdleTimeout:    4 * time.Minute,
		EnableDatagrams:   true,
		InitialPacketSize: nbRelay.QUICInitialPacketSize,
		Tracer:            connectionTracer(quicURL),
		// Only the client opens a stream.
		MaxIncomingStreams:    -1,
		MaxIncomingUniStreams: -1,
	}

	udpConn, err := nbnet.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		return nil, fmt.Errorf("listen udp: %w", err)
	}

	udpAddr, err := net.ResolveUDPAddr("udp", quicURL)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", quicURL, err)
	}

	session, err := quic.Dial(ctx, udpConn, udpAddr, tlsClientConfig, quicConfig)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, err
		}
		log.Debugf("failed to dial to Relay server via QUIC '%s': %s", quicURL, err)
		return nil, err
	}

	conn, err := NewConn(session)
	if err != nil {
		if closeErr := session.CloseWithError(0, "no control stream"); closeErr != nil {
			log.Debugf("failed to close relay quic connection without a control stream: %v", closeErr)
		}
		return nil, err
	}
	return conn, nil
}

func prepareURL(address string) (string, error) {
	var host string
	var defaultPort string

	switch {
	case strings.HasPrefix(address, "rels://"):
		host = address[7:]
		defaultPort = "443"
	case strings.HasPrefix(address, "rel://"):
		host = address[6:]
		defaultPort = "80"
	default:
		return "", fmt.Errorf("unsupported scheme: %s", address)
	}

	finalHost, finalPort, err := net.SplitHostPort(host)
	if err != nil {
		if strings.Contains(err.Error(), "missing port") {
			return net.JoinHostPort(strings.Trim(host, "[]"), defaultPort), nil
		}

		// return any other split error as is
		return "", err
	}

	return net.JoinHostPort(finalHost, finalPort), nil
}
