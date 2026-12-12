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
	"sync/atomic"
	"testing"
	"time"
)

func testServiceConfig(registry Metrics) ServiceConfig {
	return ServiceConfig{
		Queue: Config{
			Workers:        2,
			QueueCapacity:  64,
			EnqueueTimeout: time.Second,
			RequestTimeout: time.Second,
			Metrics:        registry,
			Logger:         discardLogger(),
		},
		FallbackTimeout: time.Second,
	}
}

func TestService_Success(t *testing.T) {
	registry := NewRegistry()
	svc, err := NewService(testServiceConfig(registry), func(_ context.Context, payload []byte) ([]byte, string, error) {
		return append([]byte("sig:"), payload...), "key-1", nil
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	result, err := svc.SignPayload(context.Background(), []byte("artifact"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if string(result.Signature) != "sig:artifact" {
		t.Fatalf("signature = %q", result.Signature)
	}
	if result.KeyID != "key-1" || result.Degraded {
		t.Fatalf("unexpected result metadata: %+v", result)
	}
	if stats := svc.Stats(); stats.Queue.Success != 1 {
		t.Fatalf("success count = %d, want 1", stats.Queue.Success)
	}
}

func TestService_DownstreamTimeout_FallbackDegrades(t *testing.T) {
	registry := NewRegistry()
	cfg := testServiceConfig(registry)
	cfg.Queue.RequestTimeout = 40 * time.Millisecond
	cfg.Fallback = func(_ context.Context, _ SignRequest, _ error) (SignResult, error) {
		return SignResult{Signature: []byte("local-fallback-signature"), KeyID: "local-key"}, nil
	}
	svc, err := NewService(cfg, func(ctx context.Context, _ []byte) ([]byte, string, error) {
		<-ctx.Done()
		return nil, "", ctx.Err()
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	start := time.Now()
	result, err := svc.SignPayload(context.Background(), []byte("pipeline-artifact"))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("degraded Sign must not return error: %v", err)
	}
	if !result.Degraded || result.DegradeReason != DegradeReason(ErrDownstreamTimeout) {
		t.Fatalf("result = %+v, want degraded downstream_timeout", result)
	}
	if string(result.Signature) != "local-fallback-signature" || result.KeyID != "local-key" {
		t.Fatalf("fallback result not used: %+v", result)
	}
	if elapsed > time.Second {
		t.Fatalf("degraded request took %s, expected fast timeout+fallback", elapsed)
	}
	stats := svc.Stats()
	if stats.DownstreamTimeouts != 1 || stats.Degraded != 1 {
		t.Fatalf("stats = %+v, want 1 timeout and 1 degraded", stats)
	}
	rendered := registry.Render()
	if !contains(rendered, "signqueue_downstream_timeouts_total 1") {
		t.Errorf("metrics missing downstream timeout counter:\n%s", rendered)
	}
	if !contains(rendered, "signqueue_degraded_total 1") {
		t.Errorf("metrics missing degraded counter:\n%s", rendered)
	}
}

func TestService_DownstreamTimeout_NoFallback(t *testing.T) {
	cfg := testServiceConfig(NewRegistry())
	cfg.Queue.RequestTimeout = 40 * time.Millisecond
	svc, err := NewService(cfg, func(ctx context.Context, _ []byte) ([]byte, string, error) {
		<-ctx.Done()
		return nil, "", ctx.Err()
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	_, err = svc.SignPayload(context.Background(), []byte("p"))
	if !errors.Is(err, ErrDownstreamTimeout) {
		t.Fatalf("Sign error = %v, want ErrDownstreamTimeout", err)
	}
	if stats := svc.Stats(); stats.DownstreamTimeouts != 1 {
		t.Fatalf("downstream timeouts = %d, want 1", stats.DownstreamTimeouts)
	}
}

func TestService_CircuitOpensAndRecoversWithFallback(t *testing.T) {
	var primaryCalls atomic.Int32
	var healthy atomic.Bool
	healthy.Store(false)

	registry := NewRegistry()
	cfg := testServiceConfig(registry)
	cfg.Queue.Workers = 1
	cfg.Queue.RequestTimeout = time.Second
	cfg.Circuit = &CircuitConfig{FailureThreshold: 3, OpenTTL: 20 * time.Millisecond}
	cfg.Fallback = func(_ context.Context, req SignRequest, _ error) (SignResult, error) {
		return SignResult{Signature: []byte("fallback:" + req.ID), KeyID: "fallback"}, nil
	}

	svc, err := NewService(cfg, func(_ context.Context, payload []byte) ([]byte, string, error) {
		primaryCalls.Add(1)
		if !healthy.Load() {
			return nil, "", ErrDownstreamTimeout
		}
		return append([]byte("primary:"), payload...), "primary", nil
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	for i := range 3 {
		result, err := svc.Sign(context.Background(), SignRequest{ID: fmt.Sprintf("req-%d", i), Payload: []byte("p")})
		if err != nil {
			t.Fatalf("request %d should degrade: %v", i, err)
		}
		if !result.Degraded || string(result.Signature) != fmt.Sprintf("fallback:req-%d", i) {
			t.Fatalf("request %d result = %+v", i, result)
		}
	}
	if primaryCalls.Load() != 3 {
		t.Fatalf("primary calls = %d, want 3 before open", primaryCalls.Load())
	}
	if stats := svc.Stats(); stats.Circuit != CircuitOpen {
		t.Fatalf("circuit = %s, want open", stats.Circuit)
	}

	// While open, the fourth request must be served by the fallback without
	// touching the downstream signer.
	result, err := svc.Sign(context.Background(), SignRequest{ID: "req-open", Payload: []byte("p")})
	if err != nil || !result.Degraded || result.DegradeReason != "circuit_open" {
		t.Fatalf("open-circuit result = %+v, err=%v", result, err)
	}
	if primaryCalls.Load() != 3 {
		t.Fatalf("primary calls = %d, want still 3 while open", primaryCalls.Load())
	}

	time.Sleep(35 * time.Millisecond) // exceed OpenTTL
	healthy.Store(true)

	// The half-open probe reaches the recovered primary and closes the breaker.
	result, err = svc.Sign(context.Background(), SignRequest{ID: "req-probe", Payload: []byte("probe")})
	if err != nil {
		t.Fatalf("probe request failed: %v", err)
	}
	if result.Degraded || string(result.Signature) != "primary:probe" || result.KeyID != "primary" {
		t.Fatalf("probe result = %+v, want primary success", result)
	}
	if stats := svc.Stats(); stats.Circuit != CircuitClosed {
		t.Fatalf("circuit = %s, want closed after successful probe", stats.Circuit)
	}

	result, err = svc.SignPayload(context.Background(), []byte("after"))
	if err != nil || result.Degraded || string(result.Signature) != "primary:after" {
		t.Fatalf("post-recovery result = %+v, err=%v", result, err)
	}
}

func TestService_FallbackFailureReturned(t *testing.T) {
	cfg := testServiceConfig(NewRegistry())
	cfg.Queue.RequestTimeout = 40 * time.Millisecond
	cfg.Fallback = func(context.Context, SignRequest, error) (SignResult, error) {
		return SignResult{}, errors.New("local cache unavailable")
	}
	svc, err := NewService(cfg, func(ctx context.Context, _ []byte) ([]byte, string, error) {
		<-ctx.Done()
		return nil, "", ctx.Err()
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	_, err = svc.SignPayload(context.Background(), []byte("p"))
	if err == nil || !contains(err.Error(), "degradation fallback failed") {
		t.Fatalf("error = %v, want fallback failure wrapped", err)
	}
}

func TestService_SignBatchPreservesOrder(t *testing.T) {
	svc, err := NewService(testServiceConfig(NewRegistry()), func(_ context.Context, payload []byte) ([]byte, string, error) {
		return append([]byte("sig:"), payload...), "k", nil
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	const n = 64
	requests := make([]SignRequest, n)
	for i := range n {
		requests[i] = SignRequest{ID: fmt.Sprintf("r-%d", i), Payload: []byte(fmt.Sprintf("payload-%d", i))}
	}
	batch := svc.SignBatch(context.Background(), requests)
	if len(batch) != n {
		t.Fatalf("batch length = %d, want %d", len(batch), n)
	}
	for i, entry := range batch {
		if entry.Err != nil {
			t.Fatalf("entry %d error: %v", i, entry.Err)
		}
		want := append([]byte("sig:"), requests[i].Payload...)
		if string(entry.Result.Signature) != string(want) {
			t.Fatalf("entry %d out of order: got %q want %q", i, entry.Result.Signature, want)
		}
		if entry.Index != i {
			t.Fatalf("entry index = %d, want %d", entry.Index, i)
		}
	}
}

func TestService_PanicInSignerIsRecovered(t *testing.T) {
	var calls atomic.Int32
	svc, err := NewService(testServiceConfig(NewRegistry()), func(_ context.Context, payload []byte) ([]byte, string, error) {
		calls.Add(1)
		if string(payload) == "boom" {
			panic("downstream signer exploded")
		}
		return payload, "k", nil
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer func() { _ = svc.Close(context.Background()) }()

	_, err = svc.SignPayload(context.Background(), []byte("boom"))
	if !errors.Is(err, ErrHandlerPanic) {
		t.Fatalf("panic error = %v, want ErrHandlerPanic", err)
	}
	result, err := svc.SignPayload(context.Background(), []byte("healthy"))
	if err != nil {
		t.Fatalf("service must survive signer panic: %v", err)
	}
	if string(result.Signature) != "healthy" {
		t.Fatalf("unexpected result %q", result.Signature)
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (indexOf(haystack, needle) >= 0)
}

func indexOf(s, substr string) int {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}
