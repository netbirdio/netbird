package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	nbgrpc "github.com/netbirdio/netbird/client/grpc"
	"github.com/netbirdio/netbird/client/iface"
	mgmclient "github.com/netbirdio/netbird/shared/management/client"
	"github.com/netbirdio/netbird/shared/relay/auth/hmac"
	relayclient "github.com/netbirdio/netbird/shared/relay/client"
	signalclient "github.com/netbirdio/netbird/shared/signal/client"
)

const (
	relayURL    = "rel://server:8080"
	plainTarget = "server:50051"
	tlsTarget   = "server:50052"
	timeout     = 8 * time.Second
)

type probeCase struct {
	name string
	run  func(ctx context.Context) error
}

func main() {
	fmt.Fprintf(os.Stdout, "uid=%d HTTP_PROXY=%q HTTPS_PROXY=%q NO_PROXY=%q\n",
		os.Geteuid(), os.Getenv("HTTP_PROXY"), os.Getenv("HTTPS_PROXY"), os.Getenv("NO_PROXY"))

	cases := []probeCase{
		{"control: grpc.DialContext plaintext (no custom dialer)", func(ctx context.Context) error {
			return vanilla(ctx, plainTarget, insecure.NewCredentials())
		}},
		{"control: grpc.DialContext TLS (no custom dialer)", func(ctx context.Context) error {
			return vanilla(ctx, tlsTarget, tlsCreds())
		}},
		{"control: grpc.DialContext plaintext + plain net.Dialer custom dialer", func(ctx context.Context) error {
			d := &net.Dialer{}
			return vanilla(ctx, plainTarget, insecure.NewCredentials(), grpc.WithContextDialer(func(ctx context.Context, a string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp", a)
			}))
		}},
		{"netbird: client/grpc.CreateConnection plaintext", func(ctx context.Context) error {
			return netbirdConn(ctx, plainTarget, false)
		}},
		{"netbird: client/grpc.CreateConnection TLS", func(ctx context.Context) error {
			return netbirdConn(ctx, tlsTarget, true)
		}},
		{"netbird: shared/management/client.NewClient TLS", func(ctx context.Context) error {
			key, _ := wgtypes.GeneratePrivateKey()
			c, err := mgmclient.NewClient(ctx, tlsTarget, key, true)
			if err != nil {
				return err
			}
			return c.Close()
		}},
		{"netbird: shared/signal/client.NewClient TLS", func(ctx context.Context) error {
			key, _ := wgtypes.GeneratePrivateKey()
			c, err := signalclient.NewClient(ctx, tlsTarget, key, true)
			if err != nil {
				return err
			}
			return c.Close()
		}},
		{"netbird: relay client alice<->bob over rel://server:8080", relayExchange},
	}

	for _, c := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		start := time.Now()
		err := c.run(ctx)
		cancel()
		verdict := "CONNECTED"
		detail := ""
		if err != nil {
			verdict = "FAILED   "
			detail = " :: " + oneLine(err)
		}
		fmt.Fprintf(os.Stdout, "[%s] %-70s (%s)%s\n", verdict, c.name, time.Since(start).Round(time.Millisecond), detail)
	}
}

func vanilla(ctx context.Context, target string, creds credentials.TransportCredentials, extra ...grpc.DialOption) error {
	opts := append([]grpc.DialOption{grpc.WithTransportCredentials(creds), grpc.WithBlock()}, extra...)
	//nolint:staticcheck // DialContext matches the call style of client/grpc.CreateConnection.
	conn, err := grpc.DialContext(ctx, target, opts...)
	if err != nil {
		return err
	}
	defer conn.Close()
	return healthCheck(ctx, conn)
}

func netbirdConn(ctx context.Context, target string, tlsEnabled bool) error {
	conn, err := nbgrpc.CreateConnection(ctx, target, tlsEnabled, "/management")
	if err != nil {
		return err
	}
	defer conn.Close()
	return healthCheck(ctx, conn)
}

func healthCheck(ctx context.Context, conn *grpc.ClientConn) error {
	_, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if s, ok := status.FromError(err); ok && err != nil {
		return fmt.Errorf("health check: %s", s.Message())
	}
	return err
}

func tlsCreds() credentials.TransportCredentials {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	return credentials.NewTLS(&tls.Config{RootCAs: pool})
}

func oneLine(err error) string {
	s := strings.ReplaceAll(err.Error(), "\n", " ")
	if len(s) > 220 {
		s = s[:220] + "..."
	}
	return s
}

func relayExchange(ctx context.Context) error {
	store := &hmac.TokenStore{}
	alice := relayclient.NewClient(relayURL, store, "alice", iface.DefaultMTU)
	bob := relayclient.NewClient(relayURL, store, "bob", iface.DefaultMTU)
	if err := alice.Connect(ctx); err != nil {
		return fmt.Errorf("alice connect: %w", err)
	}
	defer alice.Close()
	if err := bob.Connect(ctx); err != nil {
		return fmt.Errorf("bob connect: %w", err)
	}
	defer bob.Close()

	aToB, err := alice.OpenConn(ctx, "bob")
	if err != nil {
		return fmt.Errorf("alice open: %w", err)
	}
	bToA, err := bob.OpenConn(ctx, "alice")
	if err != nil {
		return fmt.Errorf("bob open: %w", err)
	}

	payload := []byte("hello through the proxy")
	if _, err := aToB.Write(payload); err != nil {
		return fmt.Errorf("alice write: %w", err)
	}
	buf := make([]byte, 1500)
	n, err := bToA.Read(buf)
	if err != nil {
		return fmt.Errorf("bob read: %w", err)
	}
	if string(buf[:n]) != string(payload) {
		return fmt.Errorf("payload mismatch: %q", buf[:n])
	}
	fmt.Fprintf(os.Stdout, "    relay payload received by bob: %q\n", buf[:n])
	return nil
}
