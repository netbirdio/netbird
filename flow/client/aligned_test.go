package client

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/shared/alignedhb"
)

var testPublicKey = bytes.Repeat([]byte{7}, 32)

// askingFor is the request of a mobile build that asks for period.
func askingFor(period time.Duration) func() (time.Duration, bool) {
	return func() (time.Duration, bool) { return period, true }
}

// notAsking is the request of a build that does not ask.
func notAsking() (time.Duration, bool) { return 0, false }

func TestAlignedHeartbeat_Initiator(t *testing.T) {
	tests := []struct {
		name       string
		publicKey  []byte
		request    func() (time.Duration, bool)
		wantPeriod uint32
	}{
		{name: "build that asks, with a key", publicKey: testPublicKey, request: askingFor(alignedhb.DefaultPeriod), wantPeriod: 60},
		{name: "build that does not ask", publicKey: testPublicKey, request: notAsking},
		{name: "no public key", request: askingFor(alignedhb.DefaultPeriod)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			aligned := newAlignedHeartbeat(tc.publicKey)
			aligned.request = tc.request

			initiator := aligned.initiator()

			assert.True(t, initiator.GetIsInitiator())
			assert.Nil(t, initiator.GetHeartbeat())
			assert.Empty(t, initiator.GetEventId())
			if tc.wantPeriod == 0 {
				assert.Nil(t, initiator.GetAlignedHeartbeat(), "no request: the initiator stays stock")
				assert.Empty(t, initiator.GetPublicKey(), "no request: the initiator stays stock")
				return
			}
			assert.Equal(t, tc.wantPeriod, initiator.GetAlignedHeartbeat().GetPeriodSeconds())
			assert.Equal(t, tc.publicKey, initiator.GetPublicKey(), "the receiver derives the phase from the key")
		})
	}
}

func TestAlignedHeartbeat_ApplyAnswer(t *testing.T) {
	tests := []struct {
		name       string
		request    func() (time.Duration, bool)
		ack        *proto.FlowEventAck
		wantPeriod time.Duration
	}{
		{
			name:       "aligned answer",
			request:    askingFor(alignedhb.DefaultPeriod),
			ack:        &proto.FlowEventAck{IsInitiator: true, AlignedHeartbeat: &proto.AlignedHeartbeatConfig{PeriodSeconds: 60}},
			wantPeriod: time.Minute,
		},
		{
			name:    "stock answer",
			request: askingFor(alignedhb.DefaultPeriod),
			ack:     &proto.FlowEventAck{IsInitiator: true},
		},
		{
			name:    "zero period answer",
			request: askingFor(alignedhb.DefaultPeriod),
			ack:     &proto.FlowEventAck{IsInitiator: true, AlignedHeartbeat: &proto.AlignedHeartbeatConfig{}},
		},
		{
			name:       "short answer is clamped",
			request:    askingFor(alignedhb.DefaultPeriod),
			ack:        &proto.FlowEventAck{IsInitiator: true, AlignedHeartbeat: &proto.AlignedHeartbeatConfig{PeriodSeconds: 10}},
			wantPeriod: alignedhb.MinPeriod,
		},
		{
			name:       "long answer is clamped",
			request:    askingFor(alignedhb.DefaultPeriod),
			ack:        &proto.FlowEventAck{IsInitiator: true, AlignedHeartbeat: &proto.AlignedHeartbeatConfig{PeriodSeconds: 900}},
			wantPeriod: alignedhb.MaxPeriod,
		},
		{
			name:    "answer to a client that did not ask",
			request: notAsking,
			ack:     &proto.FlowEventAck{IsInitiator: true, AlignedHeartbeat: &proto.AlignedHeartbeatConfig{PeriodSeconds: 60}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			aligned := newAlignedHeartbeat(testPublicKey)
			aligned.request = tc.request

			aligned.applyAnswer(tc.ack)

			assert.Equal(t, tc.wantPeriod, aligned.confirmedPeriod())
		})
	}
}
