package client

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/system"
	"github.com/netbirdio/netbird/shared/management/certposture"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
)

func TestMaxRecvMsgSize(t *testing.T) {
	tests := []struct {
		name     string
		envValue string
		expected int
	}{
		{name: "unset returns default", envValue: "", expected: defaultMaxRecvMsgSize},
		{name: "valid value", envValue: "10485760", expected: 10485760},
		{name: "non-numeric returns default", envValue: "abc", expected: defaultMaxRecvMsgSize},
		{name: "negative returns default", envValue: "-1", expected: defaultMaxRecvMsgSize},
		{name: "zero returns default", envValue: "0", expected: defaultMaxRecvMsgSize},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvMaxRecvMsgSize, tt.envValue)
			if tt.envValue == "" {
				os.Unsetenv(EnvMaxRecvMsgSize)
			}
			assert.Equal(t, tt.expected, MaxRecvMsgSize())
		})
	}
}

// largeSyncServer implements just the Sync RPC, returning a response larger than the default 4MB limit.
type largeSyncServer struct {
	mgmtProto.UnimplementedManagementServiceServer
	responseSize int
}

func (s *largeSyncServer) GetServerKey(_ context.Context, _ *mgmtProto.Empty) (*mgmtProto.ServerKeyResponse, error) {
	// Return a response with a large WiretrusteeConfig to exceed the default limit.
	padding := strings.Repeat("x", s.responseSize)
	return &mgmtProto.ServerKeyResponse{
		Key: padding,
	}, nil
}

func TestMaxRecvMsgSizeIntegration(t *testing.T) {
	const payloadSize = 5 * 1024 * 1024 // 5MB, exceeds 4MB default

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	srv := grpc.NewServer()
	mgmtProto.RegisterManagementServiceServer(srv, &largeSyncServer{responseSize: payloadSize})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	t.Run("default limit rejects large message", func(t *testing.T) {
		conn, err := grpc.NewClient(
			lis.Addr().String(),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		)
		require.NoError(t, err)
		defer conn.Close()

		client := mgmtProto.NewManagementServiceClient(conn)
		_, err = client.GetServerKey(context.Background(), &mgmtProto.Empty{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "received message larger than max")
	})

	t.Run("increased limit accepts large message", func(t *testing.T) {
		conn, err := grpc.NewClient(
			lis.Addr().String(),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(10*1024*1024)),
		)
		require.NoError(t, err)
		defer conn.Close()

		client := mgmtProto.NewManagementServiceClient(conn)
		resp, err := client.GetServerKey(context.Background(), &mgmtProto.Empty{})
		require.NoError(t, err)
		assert.Len(t, resp.Key, payloadSize)
	})
}

// A connection can leave Ready after dialing but before a login attempt.
// The auth layer must see a retryable transport status rather than Unknown.
func TestLoginDisconnectedTransport(t *testing.T) {
	conn, err := grpc.NewClient("passthrough:///127.0.0.1:1", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	client := &GrpcClient{conn: conn}
	_, err = client.login(&mgmtProto.LoginRequest{})
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err), "disconnected login must be retryable")
}

// TestInfoToMetaData_CarriesCertificateProofs: management verifies the proofs it receives
// in the peer meta, so a field dropped by the mapping fails the certificate check without
// any error on either side.
func TestInfoToMetaData_CarriesCertificateProofs(t *testing.T) {
	info := &system.Info{CertificateProofs: []certposture.Proof{
		{Nonce: []byte("nonce-1"), Chain: [][]byte{[]byte("leaf"), []byte("intermediate")}, SigAlg: "ecdsa-sha256", Signature: []byte("sig-1")},
		{Nonce: []byte("nonce-2"), Chain: [][]byte{[]byte("other")}, SigAlg: "rsa-pss-sha256", Signature: []byte("sig-2")},
	}}

	meta := infoToMetaData(info)

	require.Len(t, meta.GetCertificateProofs(), 2, "every proof reaches the meta")
	first := meta.GetCertificateProofs()[0]
	assert.Equal(t, []byte("nonce-1"), first.GetNonce())
	assert.Equal(t, [][]byte{[]byte("leaf"), []byte("intermediate")}, first.GetChain(), "the whole chain is carried, in order")
	assert.Equal(t, "ecdsa-sha256", first.GetSigAlg())
	assert.Equal(t, []byte("sig-1"), first.GetSignature())
	assert.Equal(t, "rsa-pss-sha256", meta.GetCertificateProofs()[1].GetSigAlg())

	assert.Empty(t, infoToMetaData(&system.Info{}).GetCertificateProofs(), "a device without proofs sends none")
}

func TestToProtoExposeServiceRequest_TargetHost(t *testing.T) {
	protoReq, err := toProtoExposeServiceRequest(ExposeRequest{
		Port:       8080,
		Protocol:   int(mgmtProto.ExposeProtocol_EXPOSE_HTTP),
		TargetHost: "other-service",
		ListenPort: 15432,
	})
	require.NoError(t, err)
	assert.Equal(t, "other-service", protoReq.GetTargetHost(), "target host should reach the management proto")
	assert.Equal(t, uint32(8080), protoReq.GetPort(), "port should reach the management proto")
	assert.Equal(t, uint32(15432), protoReq.GetListenPort(), "listen port should reach the management proto")
}

func TestToProtoExposeServiceRequest_EmptyTargetHost(t *testing.T) {
	protoReq, err := toProtoExposeServiceRequest(ExposeRequest{
		Port:     8080,
		Protocol: int(mgmtProto.ExposeProtocol_EXPOSE_HTTP),
	})
	require.NoError(t, err)
	assert.Empty(t, protoReq.GetTargetHost(), "omitted target host should stay empty")
}

func TestFromProtoExposeResponse_TargetHost(t *testing.T) {
	resp := fromProtoExposeResponse(&mgmtProto.ExposeServiceResponse{
		ServiceName: "svc",
		ServiceUrl:  "https://svc.example.com",
		Domain:      "svc.example.com",
		TargetHost:  "other-service",
	})
	assert.Equal(t, "other-service", resp.TargetHost, "applied target host should reach the client")
}

// Management reads the ML-KEM mode a peer runs from its Flags and the capability to decide
// whether to send it a floor, so both must reach the meta.
func TestInfoToMetaData_CarriesPQMLKEM(t *testing.T) {
	info := &system.Info{}
	info.SetPQMLKEM(true, true)

	meta := infoToMetaData(info)

	assert.True(t, meta.GetFlags().GetPqMlkemEnabled(), "running ML-KEM must be reported")
	assert.True(t, meta.GetFlags().GetPqMlkemStrict(), "running strict must be reported")
	assert.Contains(t, meta.GetCapabilities(), mgmtProto.PeerCapability_PeerCapabilityPQMLKEM,
		"the capability is advertised so Management sends the floor")

	off := infoToMetaData(&system.Info{})
	assert.False(t, off.GetFlags().GetPqMlkemEnabled(), "a client not running ML-KEM reports it off")
	assert.Contains(t, off.GetCapabilities(), mgmtProto.PeerCapability_PeerCapabilityPQMLKEM,
		"the capability is advertised whether or not ML-KEM runs locally")
}

// Strict without enabled is not a mode a client can run, so it is never reported.
func TestSetPQMLKEM_StrictOnlyWithEnabled(t *testing.T) {
	info := &system.Info{}
	info.SetPQMLKEM(false, true)

	assert.False(t, infoToMetaData(info).GetFlags().GetPqMlkemStrict(), "strict must not be reported without enabled")
}
