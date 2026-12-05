//go:build linux

package main

import (
	"fmt"
	"os"
	"sync/atomic"
	"time"
)

const (
	// flushQueueSize bounds the number of captured profiles waiting for
	// delivery. A container stop only enqueues; delivery (file write, waiting
	// for the start-time workload lookup, POST) runs on the workers. When the
	// queue is full the profile is dropped and logged rather than blocking the
	// runtime's plugin hook.
	flushQueueSize = 1024
	// flushWorkers is the number of concurrent deliveries. One delivery can take
	// ~35s in the worst case (15s waiting for the start-time lookup, a 10s live
	// lookup, a 10s POST), so a handful of workers keeps a burst of stops during
	// an API server slowdown from backing up into the queue limit.
	flushWorkers = 8
	// shutdownDrainTimeout bounds how long SIGTERM (or a lost runtime
	// connection) waits for queued deliveries. It fits inside the default 30s
	// pod termination grace period.
	shutdownDrainTimeout = 20 * time.Second
)

// flushQueue delivers captured profiles off the caller's goroutine. Jobs for
// different containers run concurrently; each container produces at most one
// job (the container is claimed from the router maps before it is captured), and
// the job serialises with that container's interim POSTs through postTarget.postMu,
// so per-container ordering is kept.
type flushQueue struct {
	jobs    chan func()
	dropped atomic.Uint64
	n       atomic.Int64 // jobs enqueued and not yet finished
}

func newFlushQueue(size, workers int) *flushQueue {
	q := &flushQueue{jobs: make(chan func(), size)}
	for i := 0; i < workers; i++ {
		go q.worker()
	}
	return q
}

func (q *flushQueue) worker() {
	for job := range q.jobs {
		job()
		q.n.Add(-1)
	}
}

// tryEnqueue queues job without blocking. It returns false (and counts a drop)
// when the queue is full; the caller logs what was lost.
func (q *flushQueue) tryEnqueue(job func()) bool {
	q.n.Add(1)
	select {
	case q.jobs <- job:
		return true
	default:
		q.n.Add(-1)
		q.dropped.Add(1)
		return false
	}
}

// enqueue queues job, blocking until there is room or the deadline passes. It
// is used by the shutdown flush, which has no plugin-hook deadline to meet but
// must not hang forever.
func (q *flushQueue) enqueue(job func(), deadline time.Time) bool {
	q.n.Add(1)
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case q.jobs <- job:
		return true
	case <-t.C:
		q.n.Add(-1)
		q.dropped.Add(1)
		return false
	}
}

// waitIdle waits until every queued job has finished or timeout passes. It
// reports whether the queue drained and how many jobs were still unfinished.
func (q *flushQueue) waitIdle(timeout time.Duration) (drained bool, left int64) {
	// Polling keeps this free of WaitGroup reuse rules: hooks may enqueue
	// while a drain is waiting.
	deadline := time.Now().Add(timeout)
	for {
		left = q.n.Load()
		if left == 0 {
			return true, 0
		}
		if !time.Now().Before(deadline) {
			return false, left
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// drain is waitIdle with the shutdown log lines.
func (q *flushQueue) drain(timeout time.Duration) bool {
	if n := q.n.Load(); n > 0 {
		fmt.Fprintf(os.Stderr, "sensor: waiting up to %s for %d queued profile flush(es)\n", timeout, n)
	}
	ok, left := q.waitIdle(timeout)
	if !ok {
		fmt.Fprintf(os.Stderr, "sensor: WARNING: %d profile flush(es) not delivered within %s — those profiles are lost\n", left, timeout)
	}
	return ok
}
