package healthcheck

import (
	"context"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	defaultHeartbeatTimeout = defaultHealthCheckInterval + 10*time.Second
)

type ReceiverOptions struct {
	HeartbeatTimeout time.Duration
	AttemptThreshold int
}

// Receiver is a healthcheck receiver
// It will check if a message is received from the sender's side in a certain time
// Any message proves the connection alive for the current timeout window, the heartbeat included
// If no message is received in a window, it will send a timeout signal and stop to work
// The heartbeat timeout is a bit longer than the sender's healthcheck interval
type Receiver struct {
	OnTimeout        chan struct{}
	log              *log.Entry
	ctx              context.Context
	ctxCancel        context.CancelFunc
	seen             atomic.Bool
	attemptThreshold int
}

// NewReceiver creates a new healthcheck receiver and start the timer in the background
func NewReceiver(log *log.Entry) *Receiver {
	opts := ReceiverOptions{
		HeartbeatTimeout: defaultHeartbeatTimeout,
		AttemptThreshold: getAttemptThresholdFromEnv(),
	}
	return NewReceiverWithOpts(log, opts)
}

// NewReceiverWithTimeout creates a healthcheck receiver that waits heartbeatTimeout for each
// heartbeat, with the attempt threshold of NewReceiver.
func NewReceiverWithTimeout(log *log.Entry, heartbeatTimeout time.Duration) *Receiver {
	opts := ReceiverOptions{
		HeartbeatTimeout: heartbeatTimeout,
		AttemptThreshold: getAttemptThresholdFromEnv(),
	}
	return NewReceiverWithOpts(log, opts)
}

func NewReceiverWithOpts(log *log.Entry, opts ReceiverOptions) *Receiver {
	heartbeatTimeout := opts.HeartbeatTimeout
	if heartbeatTimeout <= 0 {
		heartbeatTimeout = defaultHeartbeatTimeout
	}
	attemptThreshold := opts.AttemptThreshold
	if attemptThreshold <= 0 {
		attemptThreshold = defaultAttemptThreshold
	}

	ctx, ctxCancel := context.WithCancel(context.Background())

	r := &Receiver{
		OnTimeout:        make(chan struct{}, 1),
		log:              log,
		ctx:              ctx,
		ctxCancel:        ctxCancel,
		attemptThreshold: attemptThreshold,
	}

	go r.waitForHealthcheck(heartbeatTimeout)
	return r
}

// MarkAlive records that a message arrived from the sender's side.
func (r *Receiver) MarkAlive() {
	r.seen.Store(true)
}

// Stop check the timeout and do not send new notifications
func (r *Receiver) Stop() {
	r.ctxCancel()
}

func (r *Receiver) waitForHealthcheck(heartbeatTimeout time.Duration) {
	ticker := time.NewTicker(heartbeatTimeout)
	defer ticker.Stop()
	defer r.ctxCancel()
	defer close(r.OnTimeout)

	failureCounter := 0
	for {
		select {
		case <-ticker.C:
			if r.seen.Swap(false) {
				failureCounter = 0
				continue
			}

			failureCounter++
			if failureCounter < r.attemptThreshold {
				r.log.Warnf("healthcheck failed, attempt %d", failureCounter)
				continue
			}
			r.notifyTimeout()
			return
		case <-r.ctx.Done():
			return
		}
	}
}

func (r *Receiver) notifyTimeout() {
	select {
	case r.OnTimeout <- struct{}{}:
	default:
	}
}
