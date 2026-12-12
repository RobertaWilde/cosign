# signqueue

`signqueue` is a bounded, observable concurrency governor for signing
workloads. It turns a signing path that previously grew an unbounded wait
queue into a fixed worker pool with a hard queue cap, fast admission rejection,
Prometheus-style metrics, deadline-aware timeout handling, optional fallback
degradation, and a circuit breaker.

It is dependency-free beyond the Go standard library (metrics are rendered in
Prometheus text exposition format directly) and is safe for concurrent use.

## Why this exists

Under a release-pipeline burst (hundreds of pipelines signing at once), an
unbounded queue in front of a slow downstream signer (local key, KMS, Fulcio /
Rekor, or a remote signing service) causes:

- queue wait time to grow without bound until caller deadlines expire,
- widespread pipeline timeouts and failed releases,
- goroutine and memory growth,
- no signal on queue depth, rejection rate, or latency percentiles,
- a single slow downstream to cascade into every request.

`signqueue` makes the failure mode explicit and bounded: at most
`Workers` requests execute at once and at most `QueueCapacity` requests wait;
excess admissions are rejected immediately (or after a short bounded enqueue
timeout) and counted.

## Requirements mapping

| Requirement | Implementation | Verification |
| --- | --- | --- |
| Concurrency 500, P99 ≤ 200 ms | Fixed worker pool + buffered admission channel + lock-free atomics; real ECDSA signing in the acceptance test | `TestAcceptance_Concurrent500_P99Under200ms` (measured P99 ≈ 5–9 ms on a 16-thread host; ≈ 9 ms under `-race`) |
| Queue has an upper bound and is observable | `Config.QueueCapacity` hard cap; `signqueue_queue_depth` / `signqueue_queue_capacity` gauges; rejection counters with `reason` label; `/metrics` and `/stats` | `TestQueue_RejectsWhenFull`, `TestQueue_EnqueueTimeout`, `TestRegistry_RenderPrometheus`, `TestHTTP_QueueSaturationReturns503` |
| Downstream timeout can degrade | Per-request deadline, timeout classification, detached bounded `DegradeFunc` fallback, optional three-state circuit breaker, HTTP 504 vs degraded 200 | `TestService_DownstreamTimeout_FallbackDegrades`, `TestService_DownstreamTimeout_NoFallback`, `TestService_CircuitOpensAndRecoversWithFallback` |
| Concurrent signing has no race | All shared state is behind channels/atomics/mutexes; 500-goroutine ECDSA workloads verified with the race detector | `go test -race ./pkg/signqueue/...`; `TestHTTP_Concurrent500`; `TestAcceptance_Concurrent500_P99Under200ms` |
| No timeout failures for a week | Bounded queue, panic isolation, circuit breaker, graceful drain, and an env-controlled sustained soak test | `TestSoak_SustainedLoad` (default 2 s; set `SIGNQUEUE_SOAK_DURATION=168h` for the one-week run) |

## Architecture

```
callers (N goroutines)
      | Submit(ctx, req)
      v
admission select  (bounded buffered channel, cap = QueueCapacity)
      |  full + EnqueueTimeout==0 -> ErrQueueFull (counted, fast fail)
      |  full + EnqueueTimeout>0  -> wait bounded -> ErrEnqueueTimeout
      v
jobs channel (*job with per-request context + result channel)
      |
worker pool (Workers goroutines)
      |  pre-check deadline -> skip expired queued job
      |  recover panics -> ErrHandlerPanic (worker stays alive)
      v
Service.handle: circuit Allow -> SignFunc (downstream)
      |  timeout/error -> CircuitBreaker.OnFailure
      |  timeout + Fallback -> DegradeFunc (detached ctx) -> Degraded result
      v
result delivered to the waiting caller
```

## Quick start

### Govern a signing function

```go
key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

svc, err := signqueue.NewService(signqueue.ServiceConfig{
    Queue: signqueue.Config{
        Workers:        16,                 // concurrent downstream calls
        QueueCapacity:  1024,                // hard cap on waiting requests
        EnqueueTimeout: 100 * time.Millisecond,
        RequestTimeout: 200 * time.Millisecond, // end-to-end SLO budget
        SLO:            200 * time.Millisecond,
        Metrics:        signqueue.NewRegistry(),
    },
    FallbackTimeout: 100 * time.Millisecond,
    Fallback: func(ctx context.Context, req signqueue.SignRequest, cause error) (signqueue.SignResult, error) {
        // e.g. sign with a local/HSM key or return a cached signature.
        sig, err := localSign(ctx, req.Payload)
        return signqueue.SignResult{Signature: sig, KeyID: "local-key"}, err
    },
    Circuit: &signqueue.CircuitConfig{FailureThreshold: 10, OpenTTL: 10 * time.Second},
}, func(ctx context.Context, payload []byte) ([]byte, string, error) {
    sig, err := remoteSigner.Sign(ctx, payload) // downstream signing service
    return sig, "remote-key", err
})
if err != nil { log.Fatal(err) }
defer svc.Close(context.Background())

result, err := svc.Sign(ctx, signqueue.SignRequest{ID: "pipeline-42", Payload: artifactBytes})
// result.Degraded is true when the fallback served the request.
```

`Service.SignBatch` fans a slice of requests out concurrently and returns
results in input order; the queue still bounds execution and admission.

### Adapt a cosign Signer

`NewCosignSignFunc` adapts the existing
`github.com/sigstore/cosign/v4/internal/pkg/cosign.Signer` abstraction (the
interface used by the cosign CLI and library):

```go
svc, _ := signqueue.NewService(cfg, signqueue.NewCosignSignFunc(myCosignSigner))
```

### Expose HTTP and metrics

```go
registry := signqueue.NewRegistry()
svc, _ := signqueue.NewService(signqueue.ServiceConfig{Queue: signqueue.Config{Metrics: registry}}, signFn)
handler := signqueue.NewHTTPHandler(svc, registry)
log.Fatal(http.ListenAndServe(":18099", handler))
```

Endpoints:

- `GET /healthz` -> `ok`
- `GET /metrics` -> Prometheus text exposition
- `GET /stats` -> JSON snapshot of queue/service counters and circuit state
- `POST /sign` with `{"id":"...","payload":"..."}` (or `payload_base64`) ->
  `{"signature_base64":...,"key_id":...,"degraded":...,"degrade_reason":...}`

Queue saturation maps to `503 queue_unavailable` with `Retry-After: 1`;
downstream timeout without a usable fallback maps to `504 downstream_timeout`.

### Reference service and acceptance load

`cmd/signqueue-demo` is a runnable reference service with an in-process ECDSA
signer, optional downstream delay/failure injection, and a local-key fallback:

```shell
# One-command 500-concurrency P99 acceptance check (exits non-zero on breach)
go run ./cmd/signqueue-demo -load-test -concurrency=500 -workers=16 \
    -queue-capacity=1024 -slo=200ms
# Example output:
# LOAD_TEST concurrency=500 workers=16 queue_capacity=1024 slo=200ms
#   success=500 failed=0 p50=... p95=... p99=5.5ms max=...
# LOAD_TEST_OK

# Run the service and exercise timeout degradation (300ms downstream vs 80ms deadline)
go run ./cmd/signqueue-demo -addr=127.0.0.1:18099 -request-timeout=80ms \
    -downstream-delay=300ms
curl -s localhost:18099/sign -d '{"payload":"release-artifact"}'
curl -s localhost:18099/metrics | grep signqueue_
```

## Metrics

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `signqueue_submitted_total` | counter | - | Requests accepted into the queue |
| `signqueue_rejected_total` | counter | `reason` (`queue_full`, `enqueue_timeout`, `closed`) | Admission rejections |
| `signqueue_requests_total` | counter | `result` (`success`, `error`, `timeout`, `panic`) | Completed requests |
| `signqueue_downstream_timeouts_total` | counter | - | Primary signer timeouts |
| `signqueue_degraded_total` | counter | - | Requests served by the fallback |
| `signqueue_slo_breaches_total` | counter | - | End-to-end requests over `Config.SLO` |
| `signqueue_queue_depth` | gauge | - | Current pending requests |
| `signqueue_queue_capacity` | gauge | - | Configured queue bound |
| `signqueue_in_flight` | gauge | - | Handlers currently executing |
| `signqueue_circuit_open` | gauge | - | `1` when the breaker is open |
| `signqueue_queue_wait_seconds` | histogram | - | Queue wait (buckets include 5 ms…2.5 s and a 0.2 s boundary) |
| `signqueue_handler_duration_seconds` | histogram | - | Signer execution time |
| `signqueue_request_duration_seconds` | histogram | - | End-to-end Submit latency |

Recommended alerts:

- `rate(signqueue_rejected_total[1m]) > 0` for sustained periods -> increase
  capacity/workers or shed load at the pipeline scheduler.
- `signqueue_queue_depth / signqueue_queue_capacity > 0.8` -> capacity warning.
- `rate(signqueue_downstream_timeouts_total[5m]) > 0` or
  `signqueue_circuit_open == 1` -> downstream signing incident; fallback is
  serving traffic.
- `histogram_quantile(0.99, rate(signqueue_request_duration_seconds_bucket[5m])) > 0.2`
  -> SLO breach.

## Sizing for the 500-concurrency target

For a CPU-bound ECDSA signer (~0.1 ms per signature), `Workers = GOMAXPROCS`
and `QueueCapacity >= concurrency` keep P99 in the low-millisecond range. For
I/O-bound downstream signing (network KMS / Fulcio / Rekor), size `Workers` to
the downstream's concurrency budget and size `QueueCapacity` to
`Workers * acceptable_queue_delay / service_time`; set `RequestTimeout` to the
end-to-end budget (for example 200 ms) and always configure a fallback or
explicit fast-fail so pipeline callers never wait on an unbounded queue.

## Verification

```shell
go test -count=1 ./pkg/signqueue/... ./cmd/signqueue-demo/...
go test -race -count=1 ./pkg/signqueue/... ./cmd/signqueue-demo/...
go test -run '^$' -bench='BenchmarkService_Concurrent500|BenchmarkService_Sign' -benchtime=1x ./pkg/signqueue/
# One-week stability soak (opt-in; default test runs 2 seconds)
SIGNQUEUE_SOAK_DURATION=168h go test -run TestSoak_SustainedLoad -count=1 ./pkg/signqueue/
golangci-lint run ./pkg/signqueue/... ./cmd/signqueue-demo/...
```

In the offline evaluation environment used to develop this change, the module
cache is pre-populated and the Go 1.27.4 toolchain is at
`/home/dev/go1.27.4/go/bin/go`; tests are run with
`PATH=/home/dev/go1.27.4/go/bin:$PATH GOTOOLCHAIN=local GOPROXY=off
GOMODCACHE=/home/dev/go/pkg/mod`.
