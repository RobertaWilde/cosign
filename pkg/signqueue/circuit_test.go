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
	"sync"
	"testing"
	"time"
)

func TestCircuitBreakerTransitions(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }
	breaker := NewCircuitBreaker(CircuitConfig{
		FailureThreshold: 3,
		OpenTTL:          10 * time.Second,
		Now:              clock,
	})

	if got := breaker.State(); got != CircuitClosed {
		t.Fatalf("initial state = %s, want closed", got)
	}
	if !breaker.Allow() {
		t.Fatal("closed breaker must allow requests")
	}

	breaker.OnFailure()
	breaker.OnFailure()
	if got := breaker.State(); got != CircuitClosed {
		t.Fatalf("after 2 failures state = %s, want closed", got)
	}

	breaker.OnFailure()
	if got := breaker.State(); got != CircuitOpen {
		t.Fatalf("after threshold failures state = %s, want open", got)
	}
	if breaker.Allow() {
		t.Fatal("open breaker must reject requests before OpenTTL elapses")
	}

	now = now.Add(11 * time.Second)
	if !breaker.Allow() {
		t.Fatal("breaker must admit one half-open probe after OpenTTL")
	}
	if got := breaker.State(); got != CircuitHalfOpen {
		t.Fatalf("probe state = %s, want half_open", got)
	}
	if breaker.Allow() {
		t.Fatal("half-open breaker must admit only one probe")
	}

	breaker.OnFailure()
	if got := breaker.State(); got != CircuitOpen {
		t.Fatalf("failed probe state = %s, want open", got)
	}

	now = now.Add(11 * time.Second)
	if !breaker.Allow() {
		t.Fatal("breaker must allow a second probe after reopening")
	}
	breaker.OnSuccess()
	if got := breaker.State(); got != CircuitClosed {
		t.Fatalf("successful probe state = %s, want closed", got)
	}
	if !breaker.Allow() {
		t.Fatal("closed breaker must allow requests after recovery")
	}
}

func TestCircuitBreakerDefaults(t *testing.T) {
	breaker := NewCircuitBreaker(CircuitConfig{})
	if breaker.cfg.FailureThreshold != 5 {
		t.Fatalf("default threshold = %d, want 5", breaker.cfg.FailureThreshold)
	}
	if breaker.cfg.OpenTTL != 5*time.Second {
		t.Fatalf("default open TTL = %s, want 5s", breaker.cfg.OpenTTL)
	}
	if breaker.State() != CircuitClosed {
		t.Fatalf("default state = %s, want closed", breaker.State())
	}
}

func TestCircuitBreakerConcurrent(_ *testing.T) {
	breaker := NewCircuitBreaker(CircuitConfig{FailureThreshold: 1000, OpenTTL: time.Hour})
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				_ = breaker.Allow()
				breaker.OnFailure()
				breaker.OnSuccess()
				_ = breaker.State()
			}
		}()
	}
	wg.Wait()
}
