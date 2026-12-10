package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"

	"go.opentelemetry.io/otel"

	"github.com/netbirdio/netbird/relay/server"
	"github.com/netbirdio/netbird/shared/relay/auth/allow"
)

func main() {
	certDir := flag.String("cert-dir", "/certs", "directory to write ca.pem into")
	plainAddr := flag.String("plain", ":50051", "plaintext gRPC listen address")
	tlsAddr := flag.String("tls", ":50052", "TLS gRPC listen address")
	relayAddr := flag.String("relay", ":8080", "relay (WebSocket) listen address")
	flag.Parse()

	go serveRelay(*relayAddr)

	cert, err := generateCerts(*certDir)
	if err != nil {
		log.Fatalf("generate certs: %v", err)
	}

	go serve(*plainAddr, grpc.NewServer(grpc.UnaryInterceptor(logPeer)))
	creds := credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}})
	serve(*tlsAddr, grpc.NewServer(grpc.Creds(creds), grpc.UnaryInterceptor(logPeer)))
}

// serveRelay runs a plaintext relay that accepts any peer, for the lab only.
func serveRelay(addr string) {
	srv, err := server.NewServer(server.Config{
		Meter:          otel.Meter(""),
		ExposedAddress: "rel://server" + addr,
		AuthValidator:  &allow.Auth{},
	})
	if err != nil {
		log.Fatalf("create relay: %v", err)
	}
	log.Infof("relay listening on %s", addr)
	if err := srv.Listen(server.ListenerConfig{Address: addr}); err != nil {
		log.Fatalf("relay listen: %v", err)
	}
}

func serve(addr string, s *grpc.Server) {
	healthpb.RegisterHealthServer(s, health.NewServer())
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen on %s: %v", addr, err)
	}
	log.Infof("gRPC listening on %s", addr)
	if err := s.Serve(lis); err != nil {
		log.Fatalf("serve %s: %v", addr, err)
	}
}

// logPeer logs the source address of every RPC so the lab can show whether
// the request arrived from the proxy or from the client directly.
func logPeer(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if p, ok := peer.FromContext(ctx); ok {
		log.Infof("RPC %s from %s", info.FullMethod, p.Addr)
	}
	return handler(ctx, req)
}

func generateCerts(dir string) (tls.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "httpproxy-lab CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "server"},
		DNSNames:     []string{"server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), caPEM, 0o644); err != nil { //nolint:gosec // public CA cert, read by the non-root lab client
		return tls.Certificate{}, err
	}

	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
}
