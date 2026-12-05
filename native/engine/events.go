package main

import (
	"sync"
	"sync/atomic"
	"time"
)

// outbox queues what the native side reads with next_event: network
// settings to apply, the newest status, and problems. An engine alone has
// one; a tunnel has one for all its networks.
type outbox struct {
	done     chan struct{}
	settings chan []byte
	statuses chan []byte
	errors   chan []byte
	eventMu  sync.Mutex
	// eventHold is an event the reader's buffer was too small for.
	eventHold []byte
	// Final native deliveries/status publication cannot cross a fatal latch.
	// Never hold this lock while calling the backend or waiting for a packet.
	deliveryMu     sync.RWMutex
	fatal          atomic.Bool
	fatalDelivered bool // eventMu
}

func newOutbox() outbox {
	return outbox{done: make(chan struct{}), settings: make(chan []byte, 8), statuses: make(chan []byte, 1), errors: make(chan []byte, 8)}
}

func (o *outbox) nextEvent(capacity int) ([]byte, int) {
	o.eventMu.Lock()
	defer o.eventMu.Unlock()
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	for {
		o.deliveryMu.RLock()
		if o.fatal.Load() {
			// A previously short-buffered network/Running event is obsolete.
			o.eventHold = nil
			if o.fatalDelivered {
				o.deliveryMu.RUnlock()
				return nil, codeClosed
			}
			if len(persistenceEvent)+1 > capacity {
				o.deliveryMu.RUnlock()
				return nil, codeSmall
			}
			o.fatalDelivered = true
			o.deliveryMu.RUnlock()
			return persistenceEvent, len(persistenceEvent)
		}
		select {
		case <-o.done:
			o.deliveryMu.RUnlock()
			return nil, codeClosed
		default:
		}
		if o.eventHold != nil {
			if len(o.eventHold)+1 > capacity {
				o.deliveryMu.RUnlock()
				return nil, codeSmall
			}
			out := o.eventHold
			o.eventHold = nil
			o.deliveryMu.RUnlock()
			return out, len(out)
		}
		o.deliveryMu.RUnlock()
		select {
		case o.eventHold = <-o.settings:
		default:
		}
		if o.eventHold == nil {
			select {
			case <-o.done:
				// Recheck the sticky fatal event before reporting CLOSED.
			case o.eventHold = <-o.settings:
			case o.eventHold = <-o.errors:
			case o.eventHold = <-o.statuses:
			case <-timer.C:
				return nil, 0
			}
		}
	}
}

// putStatus queues the newest status. Only the newest snapshot matters; a
// paused reader never blocks coordination or grows memory without bound.
func (o *outbox) putStatus(raw []byte) {
	o.deliveryMu.RLock()
	defer o.deliveryMu.RUnlock()
	if o.fatal.Load() {
		return
	}
	select {
	case <-o.statuses:
	default:
	}
	select {
	case <-o.done:
	case o.statuses <- raw:
	default:
	}
}
