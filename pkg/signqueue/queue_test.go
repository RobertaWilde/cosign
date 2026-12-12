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
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestQueue_RejectsWhenFull(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	var handlerCalls atomic.Int32

	handler := func(ctx context.Context, value int) (int, error) {
		handlerCalls.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			return value * 10, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}

	registry := NewRegistry()
	q, err := NewQueue(Config{
		Workers:        1,
		QueueCapacity:  1,
		EnqueueTimeout: 0,
		Metrics:        registry,
		Logger:         discardLogger(),
	}, handler)
	if err != nil {
		t.Fatalf("NewQueue: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q.Close(ctx)
	})
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })

	first := submitAsync(q, context.Background(), 1)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("worker did not start first request")
	}

	second := submitAsync(q, context.Background(), 2)
	waitForCondition(t, func() bool {
		return q.Stats().QueueDepth == 1
	}, "second request to occupy the single queue slot")

	_, err = q.Submit(context.Background(), 3)
	if !errors.Is(err, ErrQueueFull) {
		t.Fatalf("full queue Submit error = %v, want ErrQueueFull", err)
	}

	releaseOnce.Do(func() { close(release) })

	firstResult := <-first
	if firstResult.err != nil || firstResult.result != 10 {
		t.Fatalf("first result = (%d, %v), want (10, nil)", firstResult.result, firstResult.err)
	}
	secondResult := <-second
	if secondResult.err != nil || secondResult.result != 20 {
		t.Fatalf("second result = (%d, %v), want (20, nil)", secondResult.result, secondResult.err)
	}

	stats := q.Stats()
	if stats.Submitted != 2 || stats.Completed != 2 || stats.Success != 2 {
		t.Fatalf("stats = %+v, want 2 submitted/completed/success", stats)
	}
	if stats.Rejected != 1 {
		t.Fatalf("rejected = %d, want 1", stats.Rejected)
	}
	if got := registry.rejected.snapshot()[RejectQueueFull]; got != 1 {
		t.Fatalf("prometheus rejection counter = %d, want 1", got)
	}
	if handlerCalls.Load() != 2 {
		t.Fatalf("handler calls = %d, want 2", handlerCalls.Load())
	}
}

func TestQueue_EnqueueTimeout(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	handler := func(_ context.Context, value int) (int, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return value, nil
	}

	registry := NewRegistry()
	q, err := NewQueue(Config{
		Workers:        1,
		QueueCapacity:  1,
		EnqueueTimeout: 80 * time.Millisecond,
		Metrics:        registry,
		Logger:         discardLogger(),
	}, handler)
	if err != nil {
		t.Fatalf("NewQueue: %v", err)
	}
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(release) })
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q.Close(ctx)
	})

	first := submitAsync(q, context.Background(), 1)
	<-started
	second := submitAsync(q, context.Background(), 2)
	waitForCondition(t, func() bool {
		return q.Stats().QueueDepth == 1
	}, "queue slot occupied")

	start := time.Now()
	_, err = q.Submit(context.Background(), 3)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrEnqueueTimeout) {
		t.Fatalf("Submit error = %v, want ErrEnqueueTimeout", err)
	}
	if elapsed < 60*time.Millisecond || elapsed > time.Second {
		t.Fatalf("enqueue wait = %s, want roughly 80ms", elapsed)
	}
	if got := registry.rejected.snapshot()[RejectEnqueueTimeout]; got != 1 {
		t.Fatalf("enqueue_timeout counter = %d, want 1", got)
	}

	releaseOnce.Do(func() { close(release) })
	<-first
	<-second
}

func TestQueue_QueuedRequestTimesOut(t *testing.T) {
	var handlerCalls atomic.Int32
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	handler := func(ctx context.Context, value int) (int, error) {
		handlerCalls.Add(1)
		if value == 1 {
			select {
			case <-releaseFirst:
				return value, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		<-ctx.Done()
		return 0, ctx.Err()
	}

	q, err := NewQueue(Config{
		Workers:       1,
		QueueCapacity: 10,
		Metrics:       NewRegistry(),
		Logger:        discardLogger(),
	}, handler)
	if err != nil {
		t.Fatalf("NewQueue: %v", err)
	}
	t.Cleanup(func() { releaseOnce.Do(func() { close(releaseFirst) }) })
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q.Close(ctx)
	}()

	first := submitAsync(q, context.Background(), 1)
	waitForCondition(t, func() bool {
		return handlerCalls.Load() == 1
	}, "first handler entered")

	queuedCtx, cancelQueued := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelQueued()
	second := submitAsync(q, queuedCtx, 2)
	// Let the second request's deadline expire while it is queued behind the
	// blocked first worker.
	time.Sleep(150 * time.Millisecond)

	releaseOnce.Do(func() { close(releaseFirst) })

	firstResult := <-first
	secondResult := <-second
	if firstResult.err != nil || firstResult.result != 1 {
		t.Fatalf("first result = (%d, %v), want (1, nil)", firstResult.result, firstResult.err)
	}
	if !errors.Is(secondResult.err, ErrRequestTimeout) {
		t.Fatalf("second error = %v, want ErrRequestTimeout for expired queued job", secondResult.err)
	}
	if handlerCalls.Load() != 1 {
		t.Fatalf("handler calls = %d, want 1 (expired queued job must be skipped)", handlerCalls.Load())
	}
	stats := q.Stats()
	if stats.Timeouts != 1 || stats.Success != 1 {
		t.Fatalf("stats = %+v, want 1 timeout and 1 success", stats)
	}
}

func TestQueue_HandlerPanicIsolated(t *testing.T) {
	handler := func(_ context.Context, value string) (string, error) {
		if value == "boom" {
			panic("intentional test panic")
		}
		return "ok:" + value, nil
	}
	q, err := NewQueue(Config{Workers: 2, QueueCapacity: 8, Metrics: NewRegistry(), Logger: discardLogger()}, handler)
	if err != nil {
		t.Fatalf("NewQueue: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q.Close(ctx)
	}()

	_, err = q.Submit(context.Background(), "boom")
	if !errors.Is(err, ErrHandlerPanic) {
		t.Fatalf("panic Submit error = %v, want ErrHandlerPanic", err)
	}
	result, err := q.Submit(context.Background(), "after-panic")
	if err != nil {
		t.Fatalf("request after panic failed: %v", err)
	}
	if result != "ok:after-panic" {
		t.Fatalf("result = %q", result)
	}
	if q.Stats().Panics != 1 {
		t.Fatalf("panic count = %d, want 1", q.Stats().Panics)
	}
}

func TestQueue_CloseDrainsAndRejectsNew(t *testing.T) {
	var processed atomic.Int32
	handler := func(_ context.Context, value int) (int, error) {
		time.Sleep(time.Millisecond)
		processed.Add(1)
		return value, nil
	}
	q, err := NewQueue(Config{Workers: 8, QueueCapacity: 256, Metrics: NewRegistry(), Logger: discardLogger()}, handler)
	if err != nil {
		t.Fatalf("NewQueue: %v", err)
	}

	const total = 200
	var wg sync.WaitGroup
	errs := make([]error, total)
	for i := range total {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			_, errs[index] = q.Submit(context.Background(), index)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("request %d failed before close: %v", i, err)
		}
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := q.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := q.Close(closeCtx); err != nil {
		t.Fatalf("second Close must be idempotent: %v", err)
	}
	if processed.Load() != total {
		t.Fatalf("processed = %d, want %d", processed.Load(), total)
	}
	if stats := q.Stats(); stats.Completed != total || stats.Success != total {
		t.Fatalf("stats = %+v, want %d completed/success", stats, total)
	}
	_, err = q.Submit(context.Background(), 1)
	if !errors.Is(err, ErrQueueClosed) {
		t.Fatalf("Submit after Close error = %v, want ErrQueueClosed", err)
	}
}

func TestQueue_ParentContextCancel(t *testing.T) {
	q, err := NewQueue(Config{Workers: 1, QueueCapacity: 4, Metrics: NopMetrics{}, Logger: discardLogger()},
		func(ctx context.Context, _ int) (int, error) { <-ctx.Done(); return 0, ctx.Err() })
	if err != nil {
		t.Fatalf("NewQueue: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q.Close(ctx)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = q.Submit(ctx, 1)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Submit error = %v, want context.Canceled", err)
	}
}
