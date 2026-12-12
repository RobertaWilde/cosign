// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package signqueue

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultQueueCapacity is the default upper bound on pending requests.
	DefaultQueueCapacity = 4096
)

// Handler processes one queued request. It must respect ctx cancellation and
// is safe to call concurrently from multiple worker goroutines.
type Handler[Req any, Res any] func(ctx context.Context, req Req) (Res, error)

// Config configures a Queue.
type Config struct {
	// Workers is the number of concurrent handler goroutines. Zero defaults
	// to runtime.GOMAXPROCS(0).
	Workers int
	// QueueCapacity is the maximum number of pending requests. Zero defaults
	// to DefaultQueueCapacity; negative values are rejected.
	QueueCapacity int
	// EnqueueTimeout bounds how long Submit waits for a free queue slot when
	// the queue is full. Zero means immediate rejection with ErrQueueFull.
	EnqueueTimeout time.Duration
	// RequestTimeout bounds the whole lifetime of a request (queue wait plus
	// handling). Zero leaves the caller context as the only deadline.
	RequestTimeout time.Duration
	// SLO is the end-to-end latency target; slower requests increment the
	// SLO breach counter. Zero disables SLO accounting.
	SLO time.Duration
	// Metrics receives all queue observations. Nil uses NopMetrics.
	Metrics Metrics
	// Logger receives rejection, timeout, and panic diagnostics. Nil uses
	// slog.Default.
	Logger *slog.Logger
	// Now is injectable for tests; defaults to time.Now.
	Now func() time.Time
}

func (c *Config) normalize() {
	if c.Workers <= 0 {
		c.Workers = runtime.GOMAXPROCS(0)
	}
	if c.QueueCapacity == 0 {
		c.QueueCapacity = DefaultQueueCapacity
	}
	if c.Metrics == nil {
		c.Metrics = NopMetrics{}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// Stats is a point-in-time snapshot of queue counters and gauges.
type Stats struct {
	// Workers is the configured worker pool size.
	Workers int `json:"workers"`
	// QueueCapacity is the configured pending queue bound.
	QueueCapacity int `json:"queue_capacity"`
	// Submitted is the number of requests accepted into the queue.
	Submitted int64 `json:"submitted"`
	// Rejected is the number of admission rejections.
	Rejected int64 `json:"rejected"`
	// Completed is the number of requests that reached a terminal outcome.
	Completed int64 `json:"completed"`
	// Success is the number of successful handler outcomes.
	Success int64 `json:"success"`
	// Errors is the number of non-timeout handler errors.
	Errors int64 `json:"errors"`
	// Timeouts is the number of deadline/timeout outcomes.
	Timeouts int64 `json:"timeouts"`
	// Panics is the number of recovered handler panics.
	Panics int64 `json:"panics"`
	// SLOBreaches is the number of requests slower than Config.SLO.
	SLOBreaches int64 `json:"slo_breaches"`
	// QueueDepth is the current number of pending requests.
	QueueDepth int `json:"queue_depth"`
	// InFlight is the current number of executing handlers.
	InFlight int `json:"in_flight"`
}

type job[Req any, Res any] struct {
	req        Req
	ctx        context.Context
	enqueuedAt time.Time
	done       chan outcome[Res]
}

type outcome[Res any] struct {
	res Res
	err error
}

// Queue is a bounded, worker-pool-governed request queue.
//
// A Queue is safe for concurrent use. Workers start when NewQueue returns and
// run until Close drains the queue and stops the pool.
type Queue[Req any, Res any] struct {
	cfg     Config
	handler Handler[Req, Res]

	jobs chan *job[Req, Res]

	workerWG      sync.WaitGroup
	admitMu       sync.RWMutex
	closed        atomic.Bool
	closeCh       chan struct{}
	closeOnce     sync.Once
	jobsCloseOnce sync.Once

	submitted   atomic.Int64
	rejected    atomic.Int64
	completed   atomic.Int64
	success     atomic.Int64
	failed      atomic.Int64
	timeouts    atomic.Int64
	panics      atomic.Int64
	sloBreaches atomic.Int64
	inFlight    atomic.Int64
}

// NewQueue creates a Queue with the given handler and starts its workers.
func NewQueue[Req any, Res any](cfg Config, handler Handler[Req, Res]) (*Queue[Req, Res], error) {
	if handler == nil {
		return nil, fmt.Errorf("signqueue: handler must not be nil")
	}
	if cfg.QueueCapacity < 0 {
		return nil, fmt.Errorf("signqueue: QueueCapacity must be non-negative, got %d", cfg.QueueCapacity)
	}
	cfg.normalize()

	q := &Queue[Req, Res]{
		cfg:     cfg,
		handler: handler,
		jobs:    make(chan *job[Req, Res], cfg.QueueCapacity),
		closeCh: make(chan struct{}),
	}
	if capacityMetrics, ok := cfg.Metrics.(queueCapacityMetrics); ok {
		capacityMetrics.SetQueueCapacity(cfg.QueueCapacity)
	}

	q.workerWG.Add(cfg.Workers)
	for i := 0; i < cfg.Workers; i++ {
		go q.runWorker(i)
	}
	return q, nil
}

// Submit enqueues req and waits for its result. Admission honors the queue
// capacity and EnqueueTimeout; the returned error is one of the package
// sentinels (or the caller context error).
func (q *Queue[Req, Res]) Submit(parent context.Context, req Req) (Res, error) {
	var zero Res
	if parent == nil {
		parent = context.Background()
	}

	// The read lock is held across the channel send so Close cannot close the
	// jobs channel while a Submit is sending.
	q.admitMu.RLock()
	defer q.admitMu.RUnlock()

	if q.closed.Load() {
		q.recordReject(RejectClosed)
		return zero, ErrQueueClosed
	}

	var ctx context.Context
	var cancel context.CancelFunc
	if q.cfg.RequestTimeout > 0 {
		ctx, cancel = context.WithTimeout(parent, q.cfg.RequestTimeout)
	} else {
		ctx, cancel = context.WithCancel(parent)
	}
	defer cancel()

	j := &job[Req, Res]{
		req:        req,
		ctx:        ctx,
		enqueuedAt: q.cfg.Now(),
		done:       make(chan outcome[Res], 1),
	}

	if err := q.enqueue(ctx, j); err != nil {
		return zero, err
	}

	q.submitted.Add(1)
	q.cfg.Metrics.IncSubmitted()
	q.reportDepth()

	out := <-j.done

	if q.cfg.SLO > 0 {
		elapsed := q.cfg.Now().Sub(j.enqueuedAt)
		q.cfg.Metrics.ObserveRequestLatency(elapsed)
		if elapsed > q.cfg.SLO {
			q.sloBreaches.Add(1)
			q.cfg.Metrics.IncSLOBreach()
		}
	}
	return out.res, out.err
}

// enqueue performs the bounded admission send. A nil error means the job is
// queued; a non-nil error is a classified admission rejection.
func (q *Queue[Req, Res]) enqueue(ctx context.Context, j *job[Req, Res]) error {
	if q.cfg.EnqueueTimeout <= 0 {
		select {
		case q.jobs <- j:
			return nil
		default:
			q.recordReject(RejectQueueFull)
			return ErrQueueFull
		}
	}

	timer := time.NewTimer(q.cfg.EnqueueTimeout)
	defer timer.Stop()
	select {
	case q.jobs <- j:
		return nil
	case <-q.closeCh:
		q.recordReject(RejectClosed)
		return ErrQueueClosed
	case <-ctx.Done():
		q.recordReject(RejectEnqueueTimeout)
		if IsTimeout(ctx.Err()) {
			return fmt.Errorf("%w: %w", ErrEnqueueTimeout, ctx.Err())
		}
		return ctx.Err()
	case <-timer.C:
		q.recordReject(RejectEnqueueTimeout)
		return ErrEnqueueTimeout
	}
}

func (q *Queue[Req, Res]) recordReject(reason string) {
	q.rejected.Add(1)
	q.cfg.Metrics.IncRejected(reason)
}

func (q *Queue[Req, Res]) reportDepth() {
	q.cfg.Metrics.SetQueueDepth(len(q.jobs))
}

func (q *Queue[Req, Res]) runWorker(id int) {
	defer q.workerWG.Done()

	for j := range q.jobs {
		q.inFlight.Add(1)
		q.cfg.Metrics.SetInFlight(int(q.inFlight.Load()))
		startedAt := q.cfg.Now()
		q.cfg.Metrics.ObserveQueueWait(startedAt.Sub(j.enqueuedAt))

		var res Res
		var err error
		if ctxErr := j.ctx.Err(); ctxErr != nil {
			err = q.wrapContextError(ctxErr)
			q.classify(j.ctx, err)
		} else {
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						q.panics.Add(1)
						q.cfg.Metrics.IncOutcome(OutcomePanic)
						q.cfg.Logger.ErrorContext(j.ctx, "signqueue: handler panic recovered",
							"worker", id, "panic", recovered, "stack", string(debug.Stack()))
						err = fmt.Errorf("%w: %v", ErrHandlerPanic, recovered)
					}
				}()
				res, err = q.handler(j.ctx, j.req)
			}()
			q.cfg.Metrics.ObserveHandlerLatency(q.cfg.Now().Sub(startedAt))
			err = normalizeTimeoutError(err)
			q.classify(j.ctx, err)
		}

		q.completed.Add(1)
		q.inFlight.Add(-1)
		q.cfg.Metrics.SetInFlight(int(q.inFlight.Load()))
		q.reportDepth()

		// done has capacity one, so the worker never blocks on delivery.
		j.done <- outcome[Res]{res: res, err: err}
	}

	q.cfg.Logger.Debug("signqueue: worker stopped", "worker", id)
}

func (q *Queue[Req, Res]) classify(ctx context.Context, err error) {
	switch {
	case err == nil:
		q.success.Add(1)
		q.cfg.Metrics.IncOutcome(OutcomeSuccess)
	case IsTimeout(err) || IsTimeout(ctx.Err()):
		q.timeouts.Add(1)
		q.cfg.Metrics.IncOutcome(OutcomeTimeout)
	default:
		q.failed.Add(1)
		q.cfg.Metrics.IncOutcome(OutcomeError)
	}
}

func (q *Queue[Req, Res]) wrapContextError(err error) error {
	if IsTimeout(err) {
		return fmt.Errorf("%w: %w", ErrRequestTimeout, err)
	}
	return err
}

// normalizeTimeoutError ensures every timeout-class outcome carries
// ErrRequestTimeout in its error chain while preserving the underlying cause
// (for example ErrDownstreamTimeout) for callers and HTTP mapping.
func normalizeTimeoutError(err error) error {
	if err == nil || !IsTimeout(err) || errors.Is(err, ErrRequestTimeout) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrRequestTimeout, err)
}

// Stats returns a consistent-enough point-in-time snapshot. Counter reads are
// atomic; depth and in-flight are gauges sampled at call time.
func (q *Queue[Req, Res]) Stats() Stats {
	return Stats{
		Workers:       q.cfg.Workers,
		QueueCapacity: q.cfg.QueueCapacity,
		Submitted:     q.submitted.Load(),
		Rejected:      q.rejected.Load(),
		Completed:     q.completed.Load(),
		Success:       q.success.Load(),
		Errors:        q.failed.Load(),
		Timeouts:      q.timeouts.Load(),
		Panics:        q.panics.Load(),
		SLOBreaches:   q.sloBreaches.Load(),
		QueueDepth:    len(q.jobs),
		InFlight:      int(q.inFlight.Load()),
	}
}

// Close stops new admissions, closes the queue channel, and waits for all
// already-queued requests to be processed. It returns once the pool drains or
// ctx expires; on ctx expiry some workers may still be running.
func (q *Queue[Req, Res]) Close(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	q.closeOnce.Do(func() { close(q.closeCh) })

	admitted := make(chan struct{})
	go func() {
		q.admitMu.Lock()
		q.closed.Store(true)
		q.admitMu.Unlock()
		close(admitted)
	}()
	select {
	case <-admitted:
	case <-ctx.Done():
		return ctx.Err()
	}

	q.jobsCloseOnce.Do(func() { close(q.jobs) })

	drained := make(chan struct{})
	go func() {
		q.workerWG.Wait()
		close(drained)
	}()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
