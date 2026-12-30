//go:build !android && !ios && !freebsd && !js

package services

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/proto"
)

// Each case sets one of the two flags, so a getter wired to the other field shows
// up as a mismatch.
func TestGetConfigReportsMLKEM(t *testing.T) {
	tests := []struct {
		name   string
		stored *proto.GetConfigResponse
		want   Config
	}{
		{"enabled", &proto.GetConfigResponse{PqMlkemEnabled: true}, Config{MLKEMEnabled: true}},
		{"strict", &proto.GetConfigResponse{PqMlkemStrict: true}, Config{MLKEMStrict: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSettings(stubConn{client: &stubDaemon{stored: tc.stored}}, nil, nil, testDaemonAddr, nil)

			got, err := s.GetConfig(context.Background(), ConfigParams{ProfileName: "default"})

			require.NoError(t, err)
			assert.Equal(t, tc.want.MLKEMEnabled, got.MLKEMEnabled, "ML-KEM enabled should come from pqMlkemEnabled")
			assert.Equal(t, tc.want.MLKEMStrict, got.MLKEMStrict, "ML-KEM strict should come from pqMlkemStrict")
		})
	}
}

func TestSetConfigSendsMLKEM(t *testing.T) {
	daemon := &stubDaemon{
		setConfig: func(*proto.SetConfigRequest) error { return nil },
		stored:    &proto.GetConfigResponse{},
	}
	s := NewSettings(stubConn{client: daemon}, nil, nil, testDaemonAddr, nil)

	on, off := true, false
	_, err := s.SetConfig(context.Background(), SetConfigParams{
		ProfileName:  "default",
		MLKEMEnabled: &on,
		MLKEMStrict:  &off,
	})

	require.NoError(t, err)
	require.Len(t, daemon.requests, 1, "one request should reach the daemon")
	req := daemon.requests[0]
	require.NotNil(t, req.PqMlkemEnabled, "the enable flag should be sent")
	require.NotNil(t, req.PqMlkemStrict, "the strict flag should be sent")
	assert.True(t, req.GetPqMlkemEnabled(), "ML-KEM should be turned on")
	assert.False(t, req.GetPqMlkemStrict(), "strict mode should be turned off")
}

// The form hands back an MDM-enforced value it never let the user touch; the
// daemon must not receive it as the user's choice.
func TestSetConfigLeavesOutMDMManagedMLKEM(t *testing.T) {
	daemon := &stubDaemon{
		setConfig: func(*proto.SetConfigRequest) error { return nil },
		stored:    &proto.GetConfigResponse{MDMManagedFields: []string{mdm.KeyMLKEMStrict}},
	}
	s := NewSettings(stubConn{client: daemon}, nil, nil, testDaemonAddr, nil)

	on := true
	_, err := s.SetConfig(context.Background(), SetConfigParams{
		ProfileName:  "default",
		MLKEMEnabled: &on,
		MLKEMStrict:  &on,
	})

	require.NoError(t, err)
	require.Len(t, daemon.requests, 1, "one request should reach the daemon")
	assert.NotNil(t, daemon.requests[0].PqMlkemEnabled, "the unmanaged enable flag should still be sent")
	assert.Nil(t, daemon.requests[0].PqMlkemStrict, "the MDM-managed strict flag should be left out")
}
