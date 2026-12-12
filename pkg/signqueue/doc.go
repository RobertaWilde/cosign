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

// Package signqueue provides a bounded, observable concurrency governor for
// signing workloads.
//
// A Queue runs a fixed pool of worker goroutines in front of a bounded
// admission channel. Callers submit requests and wait for a result; when the
// queue is full, admission fails fast (or waits for a bounded enqueue timeout)
// instead of growing without limit or letting latency climb without bound.
//
// Service builds on Queue to add per-request deadlines, downstream-timeout
// classification, configurable degradation through a fallback function, and a
// circuit breaker. Together these give a signing service a bounded queue,
// Prometheus-observable queue and latency metrics, race-free concurrent
// signing, and a controlled path for downstream timeouts.
package signqueue
