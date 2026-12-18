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
const streamQueueLength = 256

// streamMaxDestinations bounds the destinations one stream delivers to at once, so a
// client writing to many peers cannot start a worker for each. Past it a message to a
// new destination is dropped: waiting would stall the reader past the client's write
// timeout, and the client would then reconnect the whole stream.
const streamMaxDestinations = 128

// streamDeliveries delivers the messages one stream writes, in the order they were
// written for each destination. Each destination with queued messages has one
// worker, which exits once its queue is empty.
type streamDeliveries struct {
	ctx     context.Context
	timeout time.Duration
	deliver func(context.Context, *proto.EncryptedMessage)

	// slots holds one token per running worker, up to streamMaxDestinations.
	slots chan struct{}

	mu     sync.Mutex
	queues map[string]chan *proto.EncryptedMessage
	wg     sync.WaitGroup
}

// newStreamDeliveries returns deliveries that outlive ctx's cancellation: a message
// the client already wrote is still delivered after its stream ends, within timeout.
func newStreamDeliveries(ctx context.Context, timeout time.Duration, deliver func(context.Context, *proto.EncryptedMessage)) *streamDeliveries {
	return &streamDeliveries{
		ctx:     context.WithoutCancel(ctx),
		timeout: timeout,
		deliver: deliver,
		slots:   make(chan struct{}, streamMaxDestinations),
		queues:  make(map[string]chan *proto.EncryptedMessage),
	}
}

// enqueue queues msg for its destination and reports false when that destination's
// queue is full, or when it is a new destination and every worker slot is taken.
// It never blocks, so the reader keeps echoing probes. Only the stream reader calls it.
func (d *streamDeliveries) enqueue(msg *proto.EncryptedMessage) bool {
	if queued, accepted := d.enqueueExisting(msg); queued {
		return accepted
	}

	select {
	case d.slots <- struct{}{}:
	default:
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	queue := make(chan *proto.EncryptedMessage, streamQueueLength)
	queue <- msg
	d.queues[msg.RemoteKey] = queue
	d.wg.Add(1)
	go d.run(msg.RemoteKey, queue)
	return true
}

// enqueueExisting queues msg when its destination already has a worker. It reports
// whether it did, and whether the queue had room.
func (d *streamDeliveries) enqueueExisting(msg *proto.EncryptedMessage) (queued, accepted bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	queue, ok := d.queues[msg.RemoteKey]
	if !ok {
		return false, false
	}
	select {
	case queue <- msg:
		return true, true
	default:
		return true, false
	}
}

// run delivers queue in order and retires it once empty. Retiring under mu means
// enqueue either reaches this worker or starts a new one, never an orphaned queue.
func (d *streamDeliveries) run(destination string, queue chan *proto.EncryptedMessage) {
	defer d.wg.Done()
	defer func() { <-d.slots }()
	for {
		d.mu.Lock()
		select {
		case msg := <-queue:
			d.mu.Unlock()
			d.deliverOne(msg)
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
