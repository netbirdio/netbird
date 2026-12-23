package server

import (
	"context"
	"sync"
	"time"

	"github.com/netbirdio/netbird/shared/signal/proto"
)

// streamQueueLength bounds the messages from one stream waiting for one destination.
// It is well above a burst of candidates, and a stuck destination is deregistered
// after one send timeout. Past it messages are dropped rather than held: holding
// them would stall the reader and the sender's other destinations.
const streamQueueLength = 64

// streamMaxQueued bounds the messages one stream has accepted and not yet delivered,
// across all its destinations. A routing peer offering to thousands of peers at once
// fits, while each queued message keeps its destination's worker alive, so this also
// bounds the workers. Past it messages are dropped for the same reason as above.
const streamMaxQueued = 8192

// streamDeliveries delivers the messages one stream writes, in the order they were
// written for each destination. Each destination with queued messages has one
// worker, which exits once its queue is empty.
type streamDeliveries struct {
	ctx     context.Context
	timeout time.Duration
	deliver func(context.Context, *proto.EncryptedMessage)

	mu     sync.Mutex
	queues map[string]chan *proto.EncryptedMessage
	// pending counts the messages accepted and not yet delivered, up to streamMaxQueued.
	pending int
	wg      sync.WaitGroup
}

// newStreamDeliveries returns deliveries that outlive ctx's cancellation: a message
// the client already wrote is still delivered after its stream ends, within timeout.
func newStreamDeliveries(ctx context.Context, timeout time.Duration, deliver func(context.Context, *proto.EncryptedMessage)) *streamDeliveries {
	return &streamDeliveries{
		ctx:     context.WithoutCancel(ctx),
		timeout: timeout,
		deliver: deliver,
		queues:  make(map[string]chan *proto.EncryptedMessage),
	}
}

// enqueue queues msg for its destination and reports false when the stream already
// has streamMaxQueued messages pending, or the destination's queue is full. It never
// blocks, so the reader keeps echoing probes. Only the stream reader calls it.
func (d *streamDeliveries) enqueue(msg *proto.EncryptedMessage) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending >= streamMaxQueued {
		return false
	}
	queue, ok := d.queues[msg.RemoteKey]
	if !ok {
		// The worker takes mu before reading, so it sees msg once this returns.
		queue = make(chan *proto.EncryptedMessage, streamQueueLength)
		d.queues[msg.RemoteKey] = queue
		d.wg.Add(1)
		go d.run(msg.RemoteKey, queue)
	}
	select {
	case queue <- msg:
		d.pending++
		return true
	default:
		return false
	}
}

// run delivers queue in order and retires it once empty. Retiring under mu means
// enqueue either reaches this worker or starts a new one, never an orphaned queue.
func (d *streamDeliveries) run(destination string, queue chan *proto.EncryptedMessage) {
	defer d.wg.Done()
	for {
		d.mu.Lock()
		select {
		case msg := <-queue:
			d.mu.Unlock()
			d.deliverOne(msg)
			d.mu.Lock()
			d.pending--
			d.mu.Unlock()
		default:
			delete(d.queues, destination)
			d.mu.Unlock()
			return
		}
	}
}

func (d *streamDeliveries) deliverOne(msg *proto.EncryptedMessage) {
	ctx, cancel := context.WithTimeout(d.ctx, d.timeout)
	defer cancel()
	d.deliver(ctx, msg)
}

// wait blocks until every queued message was delivered or dropped.
func (d *streamDeliveries) wait() {
	d.wg.Wait()
}
