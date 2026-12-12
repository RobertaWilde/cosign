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
	"fmt"
	"sync"
	"time"
)

// CircuitState is the state of a CircuitBreaker.
type CircuitState int

const (
	// CircuitClosed allows requests through to the downstream signer.
	CircuitClosed CircuitState = iota
	// CircuitOpen rejects (or reroutes to fallback) requests without calling
	// the downstream signer.
	CircuitOpen
	// CircuitHalfOpen allows a single probe request through after OpenTTL.
	CircuitHalfOpen
)

// String returns the stable textual state name used in logs and JSON.
func (s CircuitState) String() string {
	switch s {
	case CircuitClosed:
		return "closed"
	case CircuitOpen:
		return "open"
	case CircuitHalfOpen:
		return "half_open"
	default:
		return "unknown"
	}
}

// MarshalText implements encoding.TextMarshaler for JSON output.
func (s CircuitState) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler so JSON stats round-trip.
func (s *CircuitState) UnmarshalText(text []byte) error {
	switch string(text) {
	case CircuitClosed.String():
		*s = CircuitClosed
	case CircuitOpen.String():
		*s = CircuitOpen
	case CircuitHalfOpen.String():
		*s = CircuitHalfOpen
	default:
		return fmt.Errorf("signqueue: unknown circuit state %q", string(text))
	}
	return nil
}

// CircuitConfig configures a CircuitBreaker.
type CircuitConfig struct {
	// FailureThreshold is the number of consecutive failures that opens the
	// breaker. Zero defaults to 5.
	FailureThreshold int
	// OpenTTL is how long the breaker stays open before allowing one probe.
	// Zero defaults to 5 seconds.
	OpenTTL time.Duration
	// Now is injectable for tests; defaults to time.Now.
	Now func() time.Time
}

// CircuitBreaker is a concurrency-safe three-state circuit breaker.
//
// While open, Allow returns false. After OpenTTL it transitions to half-open
// and grants exactly one probe; a successful probe closes the breaker and a
// failed probe reopens it.
type CircuitBreaker struct {
	cfg CircuitConfig

	mu         sync.Mutex
	state      CircuitState
	failures   int
	openedAt   time.Time
	probeTaken bool
}

// NewCircuitBreaker constructs a closed CircuitBreaker with normalized defaults.
func NewCircuitBreaker(cfg CircuitConfig) *CircuitBreaker {
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 5
	}
	if cfg.OpenTTL <= 0 {
		cfg.OpenTTL = 5 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &CircuitBreaker{cfg: cfg, state: CircuitClosed}
}

// Allow reports whether a request may call the downstream signer. In the
// half-open state only one concurrent probe is admitted.
func (b *CircuitBreaker) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.cfg.Now()
	switch b.state {
	case CircuitClosed:
		return true
	case CircuitOpen:
		if now.Sub(b.openedAt) < b.cfg.OpenTTL {
			return false
		}
		b.state = CircuitHalfOpen
		b.probeTaken = true
		return true
	case CircuitHalfOpen:
		return !b.probeTaken
	default:
		return false
	}
}

// OnSuccess records a successful downstream call and closes the breaker.
func (b *CircuitBreaker) OnSuccess() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.state = CircuitClosed
	b.failures = 0
	b.probeTaken = false
}

// OnFailure records a failed downstream call, opening the breaker once the
// consecutive-failure threshold is reached and reopening it after a failed
// half-open probe.
func (b *CircuitBreaker) OnFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.cfg.Now()
	switch b.state {
	case CircuitClosed:
		b.failures++
		if b.failures >= b.cfg.FailureThreshold {
			b.state = CircuitOpen
			b.openedAt = now
		}
	case CircuitHalfOpen:
		b.state = CircuitOpen
		b.openedAt = now
		b.probeTaken = false
	case CircuitOpen:
		// Keep the original opening time so OpenTTL is measured from the
		// first open transition; repeated failures do not extend it.
	}
}

// State returns the current breaker state.
func (b *CircuitBreaker) State() CircuitState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// Failures returns the current consecutive failure count.
func (b *CircuitBreaker) Failures() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.failures
}
