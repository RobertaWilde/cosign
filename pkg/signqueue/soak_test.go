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
	"crypto/sha256"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSoak_SustainedLoad runs sustained concurrent signing for the configured
// duration and requires zero failures, timeouts, or panics. The default is a
// short CI-friendly run. To exercise the "no timeout failures for a week"
// operational criterion, run:
//
//	SIGNQUEUE_SOAK_DURATION=168h go test -run TestSoak_SustainedLoad -count=1 ./pkg/signqueue/
func TestSoak_SustainedLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("soak test skipped in -short mode")
	}

	duration := 2 * time.Second
	if raw := os.Getenv("SIGNQUEUE_SOAK_DURATION"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			t.Fatalf("invalid SIGNQUEUE_SOAK_DURATION %q: %v", raw, err)
		}
		duration = parsed
	}

	key := newTestECDSAKey(t)
	cfg := Config{
		Workers:        runtime.GOMAXPROCS(0),
		QueueCapacity:  4096,
		EnqueueTimeout: time.Second,
		RequestTimeout: 10 * time.Second,
		Metrics:        NewRegistry(),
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const loadWorkers = 32
	var success, failed, timeouts, verificationFailures atomic.Int64
	deadline := time.Now().Add(duration)

	var wg sync.WaitGroup
	for worker := range loadWorkers {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			sequence := 0
			for time.Now().Before(deadline) {
				payload := []byte(fmt.Sprintf("soak-worker-%d-seq-%d", workerID, sequence))
				sequence++
				result, signErr := svc.SignPayload(ctx, payload)
				if signErr != nil {
					failed.Add(1)
					if IsTimeout(signErr) {
						timeouts.Add(1)
					}
					continue
				}
				digest := sha256.Sum256(payload)
				if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], result.Signature) {
					verificationFailures.Add(1)
					failed.Add(1)
					continue
				}
				success.Add(1)
			}
		}(worker)
	}
	wg.Wait()

	t.Logf("soak duration=%s workers=%d success=%d failed=%d timeouts=%d verification_failures=%d",
		duration, loadWorkers, success.Load(), failed.Load(), timeouts.Load(), verificationFailures.Load())
	if failed.Load() != 0 {
		t.Fatalf("soak observed %d failures (timeouts=%d)", failed.Load(), timeouts.Load())
	}
	if stats := svc.Stats(); stats.Queue.Panics != 0 {
		t.Fatalf("soak observed %d handler panics", stats.Queue.Panics)
	}
}
