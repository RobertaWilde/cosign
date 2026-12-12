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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"
)

func newBenchService(b *testing.B) *Service {
	b.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatalf("generate key: %v", err)
	}
	cfg := Config{
		Workers:        runtime.GOMAXPROCS(0),
		QueueCapacity:  1024,
		EnqueueTimeout: time.Second,
		RequestTimeout: 10 * time.Second,
		Metrics:        NewRegistry(),
		Logger:         discardLogger(),
	}
	svc, err := NewService(ServiceConfig{Queue: cfg}, ecdsaSignFunc(key))
	if err != nil {
		b.Fatalf("NewService: %v", err)
	}
	b.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = svc.Close(ctx)
	})
	return svc
}

// BenchmarkService_Sign measures single-request governed signing overhead.
func BenchmarkService_Sign(b *testing.B) {
	svc := newBenchService(b)
	payload := []byte("benchmark-single-payload")
	ctx := context.Background()
	b.ResetTimer()
	for range b.N {
		if _, err := svc.SignPayload(ctx, payload); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkService_Concurrent500 measures one batch of 500 simultaneous
// requests per iteration and reports the batch P99 latency in milliseconds.
// Run with:
//
//	go test -run=^$ -bench=BenchmarkService_Concurrent500 -benchtime=1x ./pkg/signqueue/
func BenchmarkService_Concurrent500(b *testing.B) {
	svc := newBenchService(b)
	const concurrency = 500
	requests := make([]SignRequest, concurrency)
	for i := range concurrency {
		requests[i] = SignRequest{Payload: []byte(fmt.Sprintf("bench-%04d", i))}
	}
	ctx := context.Background()

	b.ResetTimer()
	for range b.N {
		latencies := make([]time.Duration, concurrency)
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(concurrency)
		for i := range concurrency {
			go func(index int) {
				defer wg.Done()
				<-start
				begin := time.Now()
				if _, err := svc.Sign(ctx, requests[index]); err != nil {
					b.Errorf("request %d: %v", index, err)
				}
				latencies[index] = time.Since(begin)
			}(i)
		}
		close(start)
		wg.Wait()

		sorted := append([]time.Duration(nil), latencies...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		p99 := percentile(sorted, 0.99)
		b.ReportMetric(float64(p99)/float64(time.Millisecond), "p99_ms")
	}
}
