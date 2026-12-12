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
)

// Rejection reasons reported to Metrics.IncRejected.
const (
	// RejectQueueFull means the bounded queue had no free slot and admission
	// was configured to reject immediately.
	RejectQueueFull = "queue_full"
	// RejectEnqueueTimeout means no queue slot became available before the
	// enqueue deadline.
	RejectEnqueueTimeout = "enqueue_timeout"
	// RejectClosed means Submit raced with queue shutdown.
	RejectClosed = "closed"
)

// Outcome labels reported to Metrics.IncOutcome.
const (
	// OutcomeSuccess is a completed request with a nil handler error.
	OutcomeSuccess = "success"
	// OutcomeError is a completed request that failed for a non-timeout reason.
	OutcomeError = "error"
	// OutcomeTimeout is a request whose deadline expired or whose handler
	// returned a timeout-class error.
	OutcomeTimeout = "timeout"
	// OutcomePanic is a request whose handler panicked and was recovered.
	OutcomePanic = "panic"
)

var (
	// ErrQueueFull is returned when the bounded queue has no free slot and
	// EnqueueTimeout is zero.
	ErrQueueFull = errors.New("signqueue: queue is full")
	// ErrEnqueueTimeout is returned when no queue slot becomes available
	// before EnqueueTimeout elapses.
	ErrEnqueueTimeout = errors.New("signqueue: timed out waiting for a queue slot")
	// ErrQueueClosed is returned by Submit after the queue has started closing.
	ErrQueueClosed = errors.New("signqueue: queue is closed")
	// ErrRequestTimeout wraps a request whose deadline expired before the
	// handler produced a result.
	ErrRequestTimeout = errors.New("signqueue: request deadline exceeded")
	// ErrHandlerPanic wraps a panic recovered from a queue handler.
	ErrHandlerPanic = errors.New("signqueue: handler panicked")
	// ErrDownstreamTimeout is returned when the downstream signing operation
	// times out and no degradation fallback produced a result.
	ErrDownstreamTimeout = errors.New("signqueue: downstream signing timed out")
	// ErrCircuitOpen is returned (and routed to the fallback when configured)
	// while the circuit breaker is open.
	ErrCircuitOpen = errors.New("signqueue: circuit breaker open")
)

// timeoutError is implemented by errors that classify themselves as timeouts
// (for example net.Error implementations).
type timeoutError interface {
	Timeout() bool
}

// IsTimeout reports whether err is a timeout or deadline error, including
// errors wrapped with fmt.Errorf("...: %w", ...).
func IsTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, ErrRequestTimeout) ||
		errors.Is(err, ErrEnqueueTimeout) ||
		errors.Is(err, ErrDownstreamTimeout) {
		return true
	}
	var classified timeoutError
	if errors.As(err, &classified) && classified.Timeout() {
		return true
	}
	return false
}
