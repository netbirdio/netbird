package stdnet

import (
	"context"
	"errors"
	"testing"
)

func TestNetV4DialUsesContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := NewNetV4(ctx).Dial("tcp", "netbird.invalid:3478")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
