package server

import (
	"context"
	"os"
	"strconv"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/signal/proto"
)

// streamQueueLength bounds the messages from one stream waiting for one destination.
// It is well above a burst of candidates, and a stuck destination is deregistered
// after one send timeout. Past it messages are dropped rather than held: holding
// them would stall the reader and the sender's other destinations.
const streamQueueLength = 64

// streamMaxQueued bounds by default the messages one stream has accepted and not yet
// delivered, across all its destinations. A routing peer offering to thousands of
// peers at once fits, while each queued message keeps its destination's worker alive,
// so this also bounds the workers. Past it messages are dropped as above.
const streamMaxQueued = 8192

// envStreamMaxQueued replaces streamMaxQueued for a deployment with larger bursts.
const envStreamMaxQueued = "NB_SIGNAL_STREAM_MAX_QUEUED"

// streamMaxQueuedFromEnv returns the stream budget set in envStreamMaxQueued, or
// streamMaxQueued when it is unset or not a positive integer.
func streamMaxQueuedFromEnv() int {
	val := os.Getenv(envStreamMaxQueued)
	if val == "" {
		return streamMaxQueued
	}
	maxQueued, err := strconv.Atoi(val)
	if err != nil || maxQueued <= 0 {
		log.Warnf("ignoring %s=%q, not a positive integer: using %d", envStreamMaxQueued, val, streamMaxQueued)
		return streamMaxQueued
	}
	log.Infof("stream budget set to %d messages by %s", maxQueued, envStreamMaxQueued)
	return maxQueued
}

// streamDeliveries delivers the messages one stream writes, in the order they were
// written for each destination. Each destination with queued messages has one
// worker, which exits once its queue is empty.
type streamDeliveries struct {
	ctx     context.Context
	timeout time.Duration
	deliver func(context.Context, *proto.EncryptedMessage)
	peerID  string
	// maxQueued bounds pending.
	maxQueued int

	mu     sync.Mutex
	queues map[string]*destinationQueue
	// pending counts the messages accepted and not yet delivered, up to maxQueued.
	pending int
	// budgetLogged keeps a stream that stays at its budget to one log line until it
	// drains.
	budgetLogged bool
	wg           sync.WaitGroup
}

// destinationQueue holds the messages waiting for one destination.
type destinationQueue struct {
	messages chan *proto.EncryptedMessage
	// fullLogged keeps a destination that stays full to one log line until its
	// worker takes the last queued message.
	fullLogged bool
}

// newStreamDeliveries returns deliveries that outlive ctx's cancellation: a message
// the client already wrote is still delivered after its stream ends, within timeout.
func newStreamDeliveries(ctx context.Context, peerID string, maxQueued int, timeout time.Duration, deliver func(context.Context, *proto.EncryptedMessage)) *streamDeliveries {
	return &streamDeliveries{
		ctx:       context.WithoutCancel(ctx),
		timeout:   timeout,
		deliver:   deliver,
		peerID:    peerID,
		maxQueued: maxQueued,
		queues:    make(map[string]*destinationQueue),
	}
}

// enqueue queues msg for its destination and returns "" or, when it drops msg, the
// drop reason: the stream already has maxQueued messages pending, or the
// destination's queue is full. It never blocks, so the reader keeps echoing probes.
// Only the stream reader calls it.
func (d *streamDeliveries) enqueue(msg *proto.EncryptedMessage) string {
	reason, firstDrop := d.tryEnqueue(msg)
	if firstDrop {
		d.logExhausted(reason, msg.GetRemoteKey())
	}
	return reason
}

// tryEnqueue is enqueue under mu. firstDrop reports a drop the limit has not logged
// since it was last reached.
func (d *streamDeliveries) tryEnqueue(msg *proto.EncryptedMessage) (reason string, firstDrop bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending >= d.maxQueued {
		firstDrop = !d.budgetLogged
		d.budgetLogged = true
		return labelDropStreamBudget, firstDrop
	}
	queue, ok := d.queues[msg.RemoteKey]
	if !ok {
		// The worker takes mu before reading, so it sees msg once this returns.
		queue = &destinationQueue{messages: make(chan *proto.EncryptedMessage, streamQueueLength)}
		d.queues[msg.RemoteKey] = queue
		d.wg.Add(1)
		go d.run(msg.RemoteKey, queue)
	}
	select {
	case queue.messages <- msg:
		d.pending++
		return "", false
	default:
		firstDrop = !queue.fullLogged
		queue.fullLogged = true
		return labelDropQueueFull, firstDrop
	}
}

func (d *streamDeliveries) logExhausted(reason, destination string) {
	if reason == labelDropStreamBudget {
		log.Warnf("stream of peer [%s] has %d messages pending, its limit: dropping its messages until they are delivered",
			d.peerID, d.maxQueued)
		return
	}
	log.Warnf("stream of peer [%s] has %d messages pending for peer [%s], the limit per destination: dropping the messages to that peer until they are delivered",
		d.peerID, streamQueueLength, destination)
}

// run delivers queue in order and retires it once empty. Retiring under mu means
// enqueue either reaches this worker or starts a new one, never an orphaned queue.
func (d *streamDeliveries) run(destination string, queue *destinationQueue) {
	defer d.wg.Done()
	for {
		d.mu.Lock()
		select {
		case msg := <-queue.messages:
			if len(queue.messages) == 0 {
				queue.fullLogged = false
			}
			d.mu.Unlock()
			d.deliverOne(msg)
			d.mu.Lock()
			d.pending--
			if d.pending == 0 {
				d.budgetLogged = false
			}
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
