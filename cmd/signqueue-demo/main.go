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

// Command signqueue-demo runs a bounded, observable signing service backed by
// in-process ECDSA signers. It exposes /sign, /stats, /metrics and /healthz
// and can execute the 500-concurrency P99 acceptance load in-process with
// -load-test.
//
// It is a reference wiring of github.com/sigstore/cosign/v4/pkg/signqueue;
// production deployments replace the in-process signer with the real cosign
// signer adapter (signqueue.NewCosignSignFunc) and the fallback with a local
// key or cached-signature path.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sigstore/cosign/v4/pkg/signqueue"
)

type serverConfig struct {
	Addr            string
	Workers         int
	Capacity        int
	EnqueueTimeout  time.Duration
	RequestTimeout  time.Duration
	SLO             time.Duration
	Circuit         bool
	DownstreamDelay time.Duration
	FailureRate     float64
}

type loadConfig struct {
	Concurrency    int
	Workers        int
	Capacity       int
	EnqueueTimeout time.Duration
	RequestTimeout time.Duration
	SLO            time.Duration
}

type loadReport struct {
	Concurrency int
	Success     int64
	Failed      int64
	P50         time.Duration
	P95         time.Duration
	P99         time.Duration
	Max         time.Duration
}

func main() {
	cfg := serverConfig{}
	flag.StringVar(&cfg.Addr, "addr", ":18099", "HTTP listen address")
	flag.IntVar(&cfg.Workers, "workers", 32, "number of concurrent signing workers")
	flag.IntVar(&cfg.Capacity, "queue-capacity", 4096, "maximum number of pending queued requests")
	flag.DurationVar(&cfg.EnqueueTimeout, "enqueue-timeout", 100*time.Millisecond, "maximum wait for a queue slot when the queue is full")
	flag.DurationVar(&cfg.RequestTimeout, "request-timeout", 200*time.Millisecond, "per-request deadline covering queue wait and signing")
	flag.DurationVar(&cfg.SLO, "slo", 200*time.Millisecond, "P99 SLO used for breach accounting and -load-test gating")
	flag.BoolVar(&cfg.Circuit, "circuit", true, "enable the circuit breaker")
	flag.DurationVar(&cfg.DownstreamDelay, "downstream-delay", 0, "simulated primary downstream signing latency")
	flag.Float64Var(&cfg.FailureRate, "downstream-failure-rate", 0, "probability the simulated primary signer times out")

	loadTest := flag.Bool("load-test", false, "run the concurrency acceptance load and exit")
	concurrency := flag.Int("concurrency", 500, "number of concurrent requests for -load-test")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if *loadTest {
		code := runLoadTest(loadConfig{
			Concurrency:    *concurrency,
			Workers:        cfg.Workers,
			Capacity:       cfg.Capacity,
			EnqueueTimeout: cfg.EnqueueTimeout,
			RequestTimeout: 30 * time.Second,
			SLO:            cfg.SLO,
		}, logger)
		os.Exit(code)
	}

	if err := runServer(cfg, logger); err != nil {
		logger.Error("signqueue-demo terminated with error", "error", err)
		os.Exit(1)
	}
}

func generateKey() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		panic(fmt.Sprintf("generate ecdsa key: %v", err))
	}
	return key
}

func signECDSA(key *ecdsa.PrivateKey, payload []byte) ([]byte, error) {
	digest := sha256.Sum256(payload)
	return ecdsa.SignASN1(cryptorand.Reader, key, digest[:])
}

// primarySigner simulates the downstream signing service (for example the
// Fulcio + Rekor + local key path). The delay and failure injection let
// operators exercise timeout degradation and the circuit breaker.
func primarySigner(key *ecdsa.PrivateKey, delay time.Duration, failureRate float64) signqueue.SignFunc {
	return func(ctx context.Context, payload []byte) ([]byte, string, error) {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return nil, "", ctx.Err()
			}
			timer.Stop()
		}
		//nolint:gosec // math/rand/v2 is only used for deterministic-free fault injection in the demo.
		if failureRate > 0 && rand.Float64() < failureRate {
			return nil, "", signqueue.ErrDownstreamTimeout
		}
		signature, err := signECDSA(key, payload)
		if err != nil {
			return nil, "", err
		}
		return signature, "primary-ecdsa-p256", nil
	}
}

// fallbackSigner models a local-key degradation path that remains available
// when the primary downstream signing service times out.
func fallbackSigner(key *ecdsa.PrivateKey) signqueue.DegradeFunc {
	return func(_ context.Context, request signqueue.SignRequest, _ error) (signqueue.SignResult, error) {
		signature, err := signECDSA(key, request.Payload)
		if err != nil {
			return signqueue.SignResult{}, err
		}
		return signqueue.SignResult{Signature: signature, KeyID: "local-fallback-ecdsa-p256"}, nil
	}
}

func buildService(workers, capacity int, enqueueTimeout, requestTimeout, slo time.Duration,
	primary signqueue.SignFunc, fallback signqueue.DegradeFunc, enableCircuit bool,
	logger *slog.Logger,
) (*signqueue.Service, *signqueue.Registry, error) {
	registry := signqueue.NewRegistry()
	serviceConfig := signqueue.ServiceConfig{
		Queue: signqueue.Config{
			Workers:        workers,
			QueueCapacity:  capacity,
			EnqueueTimeout: enqueueTimeout,
			RequestTimeout: requestTimeout,
			SLO:            slo,
			Metrics:        registry,
			Logger:         logger,
		},
		Fallback:        fallback,
		FallbackTimeout: 100 * time.Millisecond,
	}
	if enableCircuit {
		serviceConfig.Circuit = &signqueue.CircuitConfig{
			FailureThreshold: 10,
			OpenTTL:          10 * time.Second,
		}
	}
	svc, err := signqueue.NewService(serviceConfig, primary)
	if err != nil {
		return nil, nil, err
	}
	return svc, registry, nil
}

func runServer(cfg serverConfig, logger *slog.Logger) error {
	svc, registry, err := buildService(
		cfg.Workers, cfg.Capacity, cfg.EnqueueTimeout, cfg.RequestTimeout, cfg.SLO,
		primarySigner(generateKey(), cfg.DownstreamDelay, cfg.FailureRate),
		fallbackSigner(generateKey()),
		cfg.Circuit, logger,
	)
	if err != nil {
		return err
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = svc.Close(shutdownCtx)
	}()

	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           signqueue.NewHTTPHandler(svc, registry),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	serverErrors := make(chan error, 1)
	go func() {
		logger.Info("signqueue-demo listening",
			"addr", cfg.Addr,
			"workers", cfg.Workers,
			"queue_capacity", cfg.Capacity,
			"request_timeout", cfg.RequestTimeout.String(),
			"slo", cfg.SLO.String())
		if listenErr := httpServer.ListenAndServe(); listenErr != nil && !errors.Is(listenErr, http.ErrServerClosed) {
			serverErrors <- listenErr
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	select {
	case listenErr := <-serverErrors:
		return listenErr
	case <-ctx.Done():
		logger.Info("signqueue-demo received shutdown signal")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("HTTP shutdown failed", "error", err)
	}
	return nil
}

func runLoadTest(cfg loadConfig, logger *slog.Logger) int {
	svc, _, err := buildService(
		cfg.Workers, cfg.Capacity, cfg.EnqueueTimeout, cfg.RequestTimeout, cfg.SLO,
		primarySigner(generateKey(), 0, 0), nil, false, logger,
	)
	if err != nil {
		logger.Error("load test setup failed", "error", err)
		return 2
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = svc.Close(closeCtx)
	}()

	report := runBatch(context.Background(), svc, cfg.Concurrency)
	printReport(cfg, report)

	if report.Failed > 0 {
		fmt.Println("LOAD_TEST_FAIL: requests failed")
		return 1
	}
	if report.P99 > cfg.SLO {
		fmt.Printf("LOAD_TEST_FAIL: P99 %s exceeds SLO %s\n", report.P99, cfg.SLO)
		return 1
	}
	fmt.Println("LOAD_TEST_OK")
	return 0
}

func runBatch(ctx context.Context, svc *signqueue.Service, concurrency int) loadReport {
	requests := make([]signqueue.SignRequest, concurrency)
	for i := range concurrency {
		requests[i] = signqueue.SignRequest{
			ID:      fmt.Sprintf("load-%04d", i),
			Payload: []byte(fmt.Sprintf("load-payload-%04d", i)),
		}
	}

	latencies := make([]time.Duration, concurrency)
	var failed atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(concurrency)
	for i := range concurrency {
		go func(index int) {
			defer wg.Done()
			<-start
			begin := time.Now()
			if _, err := svc.Sign(ctx, requests[index]); err != nil {
				failed.Add(1)
			}
			latencies[index] = time.Since(begin)
		}(i)
	}
	close(start)
	wg.Wait()

	sorted := append([]time.Duration(nil), latencies...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	percentile := func(p float64) time.Duration {
		rank := int(float64(concurrency)*p + 0.999999)
		if rank < 1 {
			rank = 1
		}
		if rank > concurrency {
			rank = concurrency
		}
		return sorted[rank-1]
	}
	failedCount := failed.Load()
	return loadReport{
		Concurrency: concurrency,
		Success:     int64(concurrency) - failedCount,
		Failed:      failedCount,
		P50:         percentile(0.50),
		P95:         percentile(0.95),
		P99:         percentile(0.99),
		Max:         percentile(1.0),
	}
}

func printReport(cfg loadConfig, report loadReport) {
	fmt.Printf("LOAD_TEST concurrency=%d workers=%d queue_capacity=%d slo=%s\n",
		report.Concurrency, cfg.Workers, cfg.Capacity, cfg.SLO)
	fmt.Printf("  success=%d failed=%d p50=%s p95=%s p99=%s max=%s\n",
		report.Success, report.Failed, report.P50, report.P95, report.P99, report.Max)
}
