package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/proxy/internal/acme"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// selfSigningIssuer stands in for a CA reached through DNS-01.
type selfSigningIssuer struct {
	notBefore time.Time
}

func (selfSigningIssuer) Authority() string { return "https://ca.test/directory" }

func (i selfSigningIssuer) Obtain(_ context.Context, names []string) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     names,
		NotBefore:    i.notBefore,
		NotAfter:     i.notBefore.Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	var keyPEM, certPEM bytes.Buffer
	if err := pem.Encode(&keyPEM, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}); err != nil {
		return nil, nil, err
	}
	if err := pem.Encode(&certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		return nil, nil, err
	}
	return keyPEM.Bytes(), certPEM.Bytes(), nil
}

// statusRecordingClient records the status updates sent to management.
type statusRecordingClient struct {
	proto.ProxyServiceClient
	mu      sync.Mutex
	updates []*proto.SendStatusUpdateRequest
}

func (c *statusRecordingClient) SendStatusUpdate(_ context.Context, req *proto.SendStatusUpdateRequest, _ ...grpc.CallOption) (*proto.SendStatusUpdateResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.updates = append(c.updates, req)
	return &proto.SendStatusUpdateResponse{}, nil
}

func (c *statusRecordingClient) certificateReports(serviceID string) []*proto.SendStatusUpdateRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(c.updates), func(req *proto.SendStatusUpdateRequest) bool {
		return req.GetServiceId() != serviceID || !req.GetCertificateIssued()
	})
}

func TestIssuedCertificateIsReportedAfterMappingIsCommitted(t *testing.T) {
	runtime, _ := newTargetAccessRuntime(t)
	client := &statusRecordingClient{}
	runtime.mgmtClient = client
	notBefore := time.Now().Add(-time.Hour).Truncate(time.Second)
	manager, err := acme.NewManager(acme.ManagerConfig{
		CertDir:        t.TempDir(),
		ACMEURL:        "https://acme.invalid/directory",
		LockMethod:     acme.CertLockFlock,
		Issuer:         selfSigningIssuer{notBefore: notBefore},
		IssuerWildcard: true,
	}, runtime, runtime.Logger, nil)
	require.NoError(t, err)
	runtime.acme = manager

	mapping := func(id, target string) *proto.ProxyMapping {
		return &proto.ProxyMapping{
			Id:        id,
			AccountId: targetAccessAccountID,
			Domain:    id + ".test.proxy.io",
			Path:      []*proto.PathMapping{{Path: "/", Target: target}},
		}
	}

	// The first service brings the shared wildcard into memory.
	require.NoError(t, runtime.modifyMapping(t.Context(), mapping("first", "http://127.0.0.1:1")))
	require.Eventually(t, func() bool { return len(client.certificateReports("first")) == 1 },
		10*time.Second, 10*time.Millisecond, "the first service must be reported once its certificate is issued")

	require.Error(t, runtime.modifyMapping(t.Context(), mapping("second", "ftp://backend")),
		"an invalid target must fail the mapping update")
	assert.Never(t, func() bool { return len(client.certificateReports("second")) > 0 },
		500*time.Millisecond, 20*time.Millisecond, "a mapping that was not committed must not be reported active")

	require.NoError(t, runtime.modifyMapping(t.Context(), mapping("second", "http://127.0.0.1:1")))
	reports := client.certificateReports("second")
	require.Len(t, reports, 1, "a committed mapping must be reported before the update returns")
	assert.Equal(t, proto.ProxyStatus_PROXY_STATUS_ACTIVE, reports[0].GetStatus(), "the service must be reported active")
	assert.True(t, notBefore.Equal(reports[0].GetCertificateIssuedAt().AsTime()),
		"the report must carry the issue time of the shared certificate")
}
