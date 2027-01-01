package peer

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
)

func Test_newOfferListener(t *testing.T) {
	dummyOfferAnswer := &OfferAnswer{}
	runChan := make(chan struct{}, 10)

	longRunningFn := func(remoteOfferAnswer *OfferAnswer) {
		time.Sleep(1 * time.Second)
		runChan <- struct{}{}
	}

	hl := NewAsyncOfferListener(longRunningFn)

	hl.Notify(dummyOfferAnswer)
	hl.Notify(dummyOfferAnswer)
	hl.Notify(dummyOfferAnswer)

	// Wait for exactly 2 callbacks
	for i := 0; i < 2; i++ {
		select {
		case <-runChan:
		case <-time.After(3 * time.Second):
			t.Fatal("Timeout waiting for callback")
		}
	}

	// Verify no additional callbacks happen
	select {
	case <-runChan:
		t.Fatal("Unexpected additional callback")
	case <-time.After(100 * time.Millisecond):
		t.Log("Correctly received exactly 2 callbacks")
	}
}

func TestAsyncOfferListener_SingleNotifyRunsCallbackOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		listener := NewAsyncOfferListener(func(*OfferAnswer) { calls++ })

		listener.Notify(&OfferAnswer{})
		synctest.Wait()

		assert.Equal(t, 1, calls, "one notification on an idle listener should run the callback once")
	})
}

func TestAsyncOfferListener_MessageAfterBurstDeliveredOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := &OfferAnswer{RosenpassAddr: "first"}
		dropped := &OfferAnswer{RosenpassAddr: "dropped"}
		latest := &OfferAnswer{RosenpassAddr: "latest"}
		afterIdle := &OfferAnswer{RosenpassAddr: "after-idle"}

		release := make(chan struct{})
		var delivered []string
		listener := NewAsyncOfferListener(func(msg *OfferAnswer) {
			delivered = append(delivered, msg.RosenpassAddr)
			if msg == first {
				<-release
			}
		})

		listener.Notify(first)
		synctest.Wait()
		listener.Notify(dropped)
		listener.Notify(latest)
		close(release)
		synctest.Wait()
		listener.Notify(afterIdle)
		synctest.Wait()

		assert.Equal(t, []string{"first", "latest", "after-idle"}, delivered, "each kept message should be delivered exactly once")
	})
}
