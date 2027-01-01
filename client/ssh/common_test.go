package ssh

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/client/proto"
)

type fakeJWTClient struct {
	proto.DaemonServiceClient
	expiresIn    int64
	cachedToken  string
	waitToken    string
	waitDeadline time.Time
	waitCalled   bool
}

func (f *fakeJWTClient) RequestJWTAuth(context.Context, *proto.RequestJWTAuthRequest, ...grpc.CallOption) (*proto.RequestJWTAuthResponse, error) {
	return &proto.RequestJWTAuthResponse{
		DeviceCode:  "device-code",
		UserCode:    "user-code",
		ExpiresIn:   f.expiresIn,
		CachedToken: f.cachedToken,
	}, nil
}

func (f *fakeJWTClient) WaitJWTToken(ctx context.Context, _ *proto.WaitJWTTokenRequest, _ ...grpc.CallOption) (*proto.WaitJWTTokenResponse, error) {
	f.waitCalled = true
	if deadline, ok := ctx.Deadline(); ok {
		f.waitDeadline = deadline
	}
	return &proto.WaitJWTTokenResponse{Token: f.waitToken}, nil
}

func TestRequestJWTToken_WaitsForDeviceCodeLifetime(t *testing.T) {
	client := &fakeJWTClient{expiresIn: 600, waitToken: "token"}

	token, err := RequestJWTToken(context.Background(), client, nil, nil, false, "", nil)
	require.NoError(t, err)
	assert.Equal(t, "token", token)
	require.True(t, client.waitCalled, "WaitJWTToken must be called")
	require.False(t, client.waitDeadline.IsZero(), "WaitJWTToken must run with a deadline")

	remaining := time.Until(client.waitDeadline)
	assert.Greater(t, remaining, 590*time.Second, "wait deadline should follow the device code lifetime")
	assert.LessOrEqual(t, remaining, 601*time.Second, "wait deadline should follow the device code lifetime")
}

func TestRequestJWTToken_DefaultWaitTimeout(t *testing.T) {
	client := &fakeJWTClient{expiresIn: 0, waitToken: "token"}

	_, err := RequestJWTToken(context.Background(), client, nil, nil, false, "", nil)
	require.NoError(t, err)
	require.False(t, client.waitDeadline.IsZero(), "WaitJWTToken must run with a deadline")

	remaining := time.Until(client.waitDeadline)
	assert.Greater(t, remaining, 4*time.Minute)
	assert.LessOrEqual(t, remaining, 5*time.Minute)
}

func TestRequestJWTToken_RespectsShorterParentDeadline(t *testing.T) {
	client := &fakeJWTClient{expiresIn: 600, waitToken: "token"}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := RequestJWTToken(ctx, client, nil, nil, false, "", nil)
	require.NoError(t, err)
	require.False(t, client.waitDeadline.IsZero(), "WaitJWTToken must run with a deadline")
	assert.LessOrEqual(t, time.Until(client.waitDeadline), time.Second)
}

func TestRequestJWTToken_ReturnsCachedTokenWithoutWaiting(t *testing.T) {
	client := &fakeJWTClient{expiresIn: 600, cachedToken: "cached", waitToken: "fresh"}

	token, err := RequestJWTToken(context.Background(), client, nil, nil, true, "", nil)
	require.NoError(t, err)
	assert.Equal(t, "cached", token)
	assert.False(t, client.waitCalled, "a cached token must not start a wait")
}
