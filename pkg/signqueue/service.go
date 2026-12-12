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
	"sync"
	"sync/atomic"
	"time"
)

// SignRequest is one signing operation admitted to a Service.
type SignRequest struct {
	// ID is an optional correlation identifier used in logs and metrics.
	ID string
	// Payload is the exact bytes to sign.
	Payload []byte
	// Metadata carries optional labels (for example pipeline or artifact id);
	// it is not interpreted by the queue.
	Metadata map[string]string
}

// SignResult is the outcome of a signing operation.
type SignResult struct {
	// Signature is the raw signature bytes.
	Signature []byte
	// KeyID identifies the key or signer that produced the signature.
	KeyID string
	// Degraded is true when the result was produced by the fallback path
	// after the primary downstream signer timed out or the breaker was open.
	Degraded bool
	// DegradeReason is a stable machine-readable degradation reason.
	DegradeReason string
	// Took is the handler execution time, excluding queue wait.
	Took time.Duration
}

// SignFunc performs the primary downstream signing operation. It must respect
// ctx cancellation and be safe for concurrent use.
type SignFunc func(ctx context.Context, payload []byte) (signature []byte, keyID string, err error)

// DegradeFunc produces an alternative result when the primary signer is
// unavailable due to a timeout or an open circuit. A typical implementation
// uses a local key, a cached signature, or a clearly-marked degraded response.
type DegradeFunc func(ctx context.Context, req SignRequest, cause error) (SignResult, error)

// ServiceConfig configures a signing Service.
type ServiceConfig struct {
	// Queue is the bounded-queue configuration. The RequestTimeout field is
	// the per-request deadline covering queue wait and primary signing.
	Queue Config
	// Fallback is invoked for timeout-class primary failures and while the
	// circuit breaker is open. When nil, timeout errors are returned.
	Fallback DegradeFunc
	// FallbackTimeout bounds the detached context used for the fallback call
	// after the original request deadline has expired. Zero defaults to 100ms.
	FallbackTimeout time.Duration
	// Circuit optionally enables the circuit breaker. Nil disables it.
	Circuit *CircuitConfig
}

// Service is the signing-specific facade over a generic Queue. It applies
// timeout classification, degradation, and circuit breaking.
type Service struct {
	q *Queue[SignRequest, SignResult]

	sign     SignFunc
	fallback DegradeFunc

	fallbackTimeout time.Duration
	breaker         *CircuitBreaker
	logger          *slog.Logger
	now             func() time.Time

	downstreamTimeouts atomic.Int64
	degraded           atomic.Int64
}

// NewService constructs a Service and starts its queue workers.
func NewService(cfg ServiceConfig, sign SignFunc) (*Service, error) {
	if sign == nil {
		return nil, errors.New("signqueue: signing function is required")
	}
	if cfg.FallbackTimeout <= 0 {
		cfg.FallbackTimeout = 100 * time.Millisecond
	}
	now := cfg.Queue.Now
	if now == nil {
		now = time.Now
	}
	logger := cfg.Queue.Logger
	if logger == nil {
		logger = slog.Default()
	}

	s := &Service{
		sign:            sign,
		fallback:        cfg.Fallback,
		fallbackTimeout: cfg.FallbackTimeout,
		logger:          logger,
		now:             now,
	}
	if cfg.Circuit != nil {
		s.breaker = NewCircuitBreaker(*cfg.Circuit)
	}

	q, err := NewQueue(cfg.Queue, s.handle)
	if err != nil {
		return nil, err
	}
	s.q = q
	return s, nil
}

// Sign admits req to the bounded queue and returns its result.
func (s *Service) Sign(ctx context.Context, req SignRequest) (SignResult, error) {
	return s.q.Submit(ctx, req)
}

// SignPayload is a convenience wrapper around Sign for callers that only have
// a payload.
func (s *Service) SignPayload(ctx context.Context, payload []byte) (SignResult, error) {
	return s.Sign(ctx, SignRequest{Payload: payload})
}

// Close drains the queue and stops the worker pool.
func (s *Service) Close(ctx context.Context) error {
	return s.q.Close(ctx)
}

// BatchResult is one entry of SignBatch.
type BatchResult struct {
	Index   int
	Request SignRequest
	Result  SignResult
	Err     error
}

// SignBatch submits all requests concurrently and returns results in input
// order. The queue itself bounds handler concurrency and queue depth; the
// fan-out goroutines only wait on admissions.
func (s *Service) SignBatch(ctx context.Context, requests []SignRequest) []BatchResult {
	results := make([]BatchResult, len(requests))
	var wg sync.WaitGroup
	for i := range requests {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			result, err := s.Sign(ctx, requests[index])
			results[index] = BatchResult{Index: index, Request: requests[index], Result: result, Err: err}
		}(i)
	}
	wg.Wait()
	return results
}

// ServiceStats combines queue counters with service-level degradation and
// circuit state.
type ServiceStats struct {
	Queue              Stats        `json:"queue"`
	DownstreamTimeouts int64        `json:"downstream_timeouts"`
	Degraded           int64        `json:"degraded"`
	Circuit            CircuitState `json:"circuit"`
}

// Stats returns a point-in-time snapshot of service observability counters.
func (s *Service) Stats() ServiceStats {
	state := CircuitClosed
	if s.breaker != nil {
		state = s.breaker.State()
	}
	return ServiceStats{
		Queue:              s.q.Stats(),
		DownstreamTimeouts: s.downstreamTimeouts.Load(),
		Degraded:           s.degraded.Load(),
		Circuit:            state,
	}
}

// handle is the Queue Handler. It contains the timeout/degradation/circuit
// policy and is invoked by worker goroutines.
func (s *Service) handle(ctx context.Context, req SignRequest) (result SignResult, err error) {
	start := s.now()
	defer func() {
		if recovered := recover(); recovered != nil {
			if s.breaker != nil {
				s.breaker.OnFailure()
				s.pushCircuitMetric()
			}
			err = fmt.Errorf("%w: %v", ErrHandlerPanic, recovered)
		}
	}()

	if s.breaker != nil && !s.breaker.Allow() {
		s.pushCircuitMetric()
		return s.degrade(ctx, req, ErrCircuitOpen)
	}

	signature, keyID, signErr := s.sign(ctx, req.Payload)
	if signErr == nil {
		if s.breaker != nil {
			s.breaker.OnSuccess()
			s.pushCircuitMetric()
		}
		return SignResult{Signature: signature, KeyID: keyID, Took: s.now().Sub(start)}, nil
	}

	timeout := IsTimeout(signErr) || IsTimeout(ctx.Err())
	if timeout {
		s.downstreamTimeouts.Add(1)
		s.q.cfg.Metrics.IncDownstreamTimeout()
	}
	if s.breaker != nil {
		s.breaker.OnFailure()
		s.pushCircuitMetric()
	}

	if s.fallback != nil && timeout {
		return s.degrade(ctx, req, signErr)
	}
	if timeout {
		return SignResult{}, fmt.Errorf("%w: %w", ErrDownstreamTimeout, signErr)
	}
	return SignResult{}, signErr
}

func (s *Service) pushCircuitMetric() {
	if s.breaker == nil {
		return
	}
	s.q.cfg.Metrics.SetCircuitOpen(s.breaker.State() == CircuitOpen)
}

// degrade invokes the fallback with a detached, bounded context so that a
// degraded result can still be produced after the primary request deadline
// has expired.
func (s *Service) degrade(jobCtx context.Context, req SignRequest, cause error) (SignResult, error) {
	if s.fallback == nil {
		return SignResult{}, cause
	}

	degradeCtx, cancel := context.WithTimeout(context.WithoutCancel(jobCtx), s.fallbackTimeout)
	defer cancel()

	result, err := s.fallback(degradeCtx, req, cause)
	if err != nil {
		return SignResult{}, fmt.Errorf("signqueue: degradation fallback failed: %w (downstream cause: %w)", err, cause)
	}

	result.Degraded = true
	if result.DegradeReason == "" {
		result.DegradeReason = DegradeReason(cause)
	}
	s.degraded.Add(1)
	s.q.cfg.Metrics.IncDegraded()
	s.logger.WarnContext(jobCtx, "signqueue: request served by degradation fallback",
		"request_id", req.ID, "degrade_reason", result.DegradeReason, "cause", cause.Error())
	return result, nil
}

// DegradeReason maps a failure cause to a stable metric/log reason.
func DegradeReason(cause error) string {
	switch {
	case errors.Is(cause, ErrCircuitOpen):
		return "circuit_open"
	case errors.Is(cause, ErrDownstreamTimeout), errors.Is(cause, context.DeadlineExceeded):
		return "downstream_timeout"
	case IsTimeout(cause):
		return "timeout"
	default:
		return "downstream_error"
	}
}
