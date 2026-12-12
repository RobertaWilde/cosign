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
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
)

// TestAcceptance_Concurrent500_P99Under200ms is the acceptance check for the
// production SLO: 500 simultaneous signing requests through the bounded queue
// backed by a real ECDSA signer must complete with P99 end-to-end latency at or
// below 200 ms, with no failures, rejections, or invalid signatures.
//
// The threshold can be overridden with SIGNQUEUE_P99_LIMIT_MS for constrained
// CI hosts; the default is the required 200 ms.
func TestAcceptance_Concurrent500_P99Under200ms(t *testing.T) {
	if testing.Short() {
		t.Skip("acceptance latency test skipped in -short mode")
	}

	key := newTestECDSAKey(t)
	registry := NewRegistry()
	cfg := Config{
		Workers:        runtime.GOMAXPROCS(0),
		QueueCapacity:  1024,
		EnqueueTimeout: 5 * time.Second,
		RequestTimeout: 10 * time.Second,
		SLO:            200 * time.Millisecond,
		Metrics:        registry,
		Logger:         discardLogger(),
	}
	svc, err := NewService(ServiceConfig{Queue: cfg}, ecdsaSignFunc(key))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = svc.Close(ctx)
	})

	const concurrency = 500
	requests := make([]SignRequest, concurrency)
	payloads := make([][]byte, concurrency)
	for i := range concurrency {
		payloads[i] = []byte(fmt.Sprintf("acceptance-payload-%04d", i))
		requests[i] = SignRequest{ID: fmt.Sprintf("accept-%04d", i), Payload: payloads[i]}
	}

	// Warm up key/signature paths and worker scheduling before measurement.
	if _, err := svc.SignPayload(context.Background(), []byte("warmup")); err != nil {
		t.Fatalf("warmup sign: %v", err)
	}

	latencies := make([]time.Duration, concurrency)
	results := make([]SignResult, concurrency)
	errs := make([]error, concurrency)

	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(concurrency)
	for i := range concurrency {
		go func(index int) {
			defer wg.Done()
			<-start
			begin := time.Now()
			result, signErr := svc.Sign(context.Background(), requests[index])
			latencies[index] = time.Since(begin)
			results[index] = result
			errs[index] = signErr
		}(i)
	}
	close(start)
	wg.Wait()

	for i, signErr := range errs {
		if signErr != nil {
			t.Fatalf("request %d failed: %v", i, signErr)
		}
	}
	for i := range concurrency {
		verifyECDSASignature(t, &key.PublicKey, payloads[i], results[i].Signature)
	}

	sorted := append([]time.Duration(nil), latencies...)
	p50 := percentile(sorted, 0.50)
	p95 := percentile(sorted, 0.95)
	p99 := percentile(sorted, 0.99)
	maxLatency := percentile(sorted, 1.0)
	t.Logf("ACCEPTANCE concurrency=%d workers=%d p50=%s p95=%s p99=%s max=%s",
		concurrency, cfg.Workers, p50, p95, p99, maxLatency)

	limit := 200 * time.Millisecond
	if raw := os.Getenv("SIGNQUEUE_P99_LIMIT_MS"); raw != "" {
		if millis, parseErr := strconv.Atoi(raw); parseErr == nil && millis > 0 {
			limit = time.Duration(millis) * time.Millisecond
		} else {
			t.Fatalf("invalid SIGNQUEUE_P99_LIMIT_MS %q", raw)
		}
	}
	if p99 > limit {
		t.Fatalf("P99 latency %s exceeds SLO limit %s at concurrency %d (p95=%s max=%s)",
			p99, limit, concurrency, p95, maxLatency)
	}

	stats := svc.Stats()
	if stats.Queue.Rejected != 0 {
		t.Errorf("unexpected queue rejections: %d", stats.Queue.Rejected)
	}
	// When the P99 gate passes, at most the top 1%% of samples can exceed the
	// strict 200 ms SLO bucket; the queue's internal measurement is a subset of
	// the caller-side timing above.
	if stats.Queue.SLOBreaches > concurrency/100 {
		t.Errorf("SLO breaches = %d, more than the P99 tail allowance of %d",
			stats.Queue.SLOBreaches, concurrency/100)
	}
}
