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
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Metrics is the observability seam for a Queue or Service. Implementations
// must be safe for concurrent use. NopMetrics discards every observation and
// Registry collects counters, gauges, and histograms and renders them in
// Prometheus text exposition format.
type Metrics interface {
	// IncSubmitted counts a request accepted into the queue.
	IncSubmitted()
	// IncRejected counts an admission rejection with a stable reason label.
	IncRejected(reason string)
	// IncOutcome counts a completed request with one of the Outcome* labels.
	IncOutcome(outcome string)
	// IncDownstreamTimeout counts timeout-class failures from the signer.
	IncDownstreamTimeout()
	// IncDegraded counts requests served by a degradation fallback.
	IncDegraded()
	// IncSLOBreach counts end-to-end requests slower than the configured SLO.
	IncSLOBreach()
	// SetQueueDepth reports the current number of pending requests.
	SetQueueDepth(depth int)
	// SetInFlight reports the number of handlers currently executing.
	SetInFlight(inFlight int)
	// SetCircuitOpen reports the circuit breaker state (1 open, 0 closed).
	SetCircuitOpen(open bool)
	// ObserveQueueWait records time spent waiting in the bounded queue.
	ObserveQueueWait(d time.Duration)
	// ObserveHandlerLatency records handler execution time.
	ObserveHandlerLatency(d time.Duration)
	// ObserveRequestLatency records end-to-end Submit latency.
	ObserveRequestLatency(d time.Duration)
}

// queueCapacityMetrics is an optional Metrics extension used to export the
// configured queue capacity as a gauge.
type queueCapacityMetrics interface {
	SetQueueCapacity(capacity int)
}

// NopMetrics is a Metrics implementation that discards all observations.
type NopMetrics struct{}

// IncSubmitted implements Metrics.
func (NopMetrics) IncSubmitted() {}

// IncRejected implements Metrics.
func (NopMetrics) IncRejected(string) {}

// IncOutcome implements Metrics.
func (NopMetrics) IncOutcome(string) {}

// IncDownstreamTimeout implements Metrics.
func (NopMetrics) IncDownstreamTimeout() {}

// IncDegraded implements Metrics.
func (NopMetrics) IncDegraded() {}

// IncSLOBreach implements Metrics.
func (NopMetrics) IncSLOBreach() {}

// SetQueueDepth implements Metrics.
func (NopMetrics) SetQueueDepth(int) {}

// SetInFlight implements Metrics.
func (NopMetrics) SetInFlight(int) {}

// SetCircuitOpen implements Metrics.
func (NopMetrics) SetCircuitOpen(bool) {}

// ObserveQueueWait implements Metrics.
func (NopMetrics) ObserveQueueWait(time.Duration) {}

// ObserveHandlerLatency implements Metrics.
func (NopMetrics) ObserveHandlerLatency(time.Duration) {}

// ObserveRequestLatency implements Metrics.
func (NopMetrics) ObserveRequestLatency(time.Duration) {}

// latencyBuckets covers sub-millisecond signing work through multi-second
// downstream calls, with an explicit 200 ms SLO boundary.
var latencyBuckets = []float64{
	0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025,
	0.05, 0.1, 0.2, 0.5, 1.0, 2.5,
}

// labeledCounterSet is a concurrency-safe map of label values to counters.
type labeledCounterSet struct {
	mu     sync.Mutex
	values map[string]*atomic.Int64
}

func newLabeledCounterSet() *labeledCounterSet {
	return &labeledCounterSet{values: make(map[string]*atomic.Int64)}
}

func (s *labeledCounterSet) inc(label string) {
	s.mu.Lock()
	counter, ok := s.values[label]
	if !ok {
		counter = &atomic.Int64{}
		s.values[label] = counter
	}
	s.mu.Unlock()
	counter.Add(1)
}

func (s *labeledCounterSet) snapshot() map[string]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int64, len(s.values))
	for label, counter := range s.values {
		out[label] = counter.Load()
	}
	return out
}

// histogram is a fixed-bucket Prometheus histogram with cumulative bucket
// counts and an integer-nanosecond sum.
type histogram struct {
	buckets []float64
	counts  []atomic.Int64
	sumNS   atomic.Int64
	total   atomic.Int64
}

func newHistogram(buckets []float64) *histogram {
	return &histogram{
		buckets: append([]float64(nil), buckets...),
		counts:  make([]atomic.Int64, len(buckets)+1),
	}
}

func (h *histogram) observe(d time.Duration) {
	seconds := d.Seconds()
	h.sumNS.Add(d.Nanoseconds())
	h.total.Add(1)
	for i, boundary := range h.buckets {
		if seconds <= boundary {
			h.counts[i].Add(1)
		}
	}
	h.counts[len(h.buckets)].Add(1) // +Inf
}

func (h *histogram) render(builder *strings.Builder, name string) {
	for i, boundary := range h.buckets {
		fmt.Fprintf(builder, "%s_bucket{le=%q} %d\n", name, formatBound(boundary), h.counts[i].Load())
	}
	fmt.Fprintf(builder, "%s_bucket{le=\"+Inf\"} %d\n", name, h.counts[len(h.buckets)].Load())
	fmt.Fprintf(builder, "%s_sum %.6f\n", name, float64(h.sumNS.Load())/float64(time.Second))
	fmt.Fprintf(builder, "%s_count %d\n", name, h.total.Load())
}

func formatBound(boundary float64) string {
	return strconv.FormatFloat(boundary, 'f', -1, 64)
}

// Registry is a dependency-free Metrics implementation that renders the
// collected state in Prometheus text exposition format. It is safe for
// concurrent use.
type Registry struct {
	submitted          atomic.Int64
	downstreamTimeouts atomic.Int64
	degraded           atomic.Int64
	sloBreaches        atomic.Int64
	queueDepth         atomic.Int64
	queueCapacity      atomic.Int64
	inFlight           atomic.Int64
	circuitOpen        atomic.Int64

	rejected *labeledCounterSet
	outcomes *labeledCounterSet

	queueWaitSeconds *histogram
	handlerSeconds   *histogram
	requestSeconds   *histogram
}

// NewRegistry creates an empty metrics registry with the standard latency
// buckets.
func NewRegistry() *Registry {
	return &Registry{
		rejected:         newLabeledCounterSet(),
		outcomes:         newLabeledCounterSet(),
		queueWaitSeconds: newHistogram(latencyBuckets),
		handlerSeconds:   newHistogram(latencyBuckets),
		requestSeconds:   newHistogram(latencyBuckets),
	}
}

// IncSubmitted implements Metrics.
func (r *Registry) IncSubmitted() { r.submitted.Add(1) }

// IncRejected implements Metrics.
func (r *Registry) IncRejected(reason string) { r.rejected.inc(reason) }

// IncOutcome implements Metrics.
func (r *Registry) IncOutcome(outcome string) { r.outcomes.inc(outcome) }

// IncDownstreamTimeout implements Metrics.
func (r *Registry) IncDownstreamTimeout() { r.downstreamTimeouts.Add(1) }

// IncDegraded implements Metrics.
func (r *Registry) IncDegraded() { r.degraded.Add(1) }

// IncSLOBreach implements Metrics.
func (r *Registry) IncSLOBreach() { r.sloBreaches.Add(1) }

// SetQueueDepth implements Metrics.
func (r *Registry) SetQueueDepth(depth int) { r.queueDepth.Store(int64(depth)) }

// SetQueueCapacity implements queueCapacityMetrics.
func (r *Registry) SetQueueCapacity(capacity int) { r.queueCapacity.Store(int64(capacity)) }

// SetInFlight implements Metrics.
func (r *Registry) SetInFlight(inFlight int) { r.inFlight.Store(int64(inFlight)) }

// SetCircuitOpen implements Metrics.
func (r *Registry) SetCircuitOpen(open bool) {
	if open {
		r.circuitOpen.Store(1)
	} else {
		r.circuitOpen.Store(0)
	}
}

// ObserveQueueWait implements Metrics.
func (r *Registry) ObserveQueueWait(d time.Duration) { r.queueWaitSeconds.observe(d) }

// ObserveHandlerLatency implements Metrics.
func (r *Registry) ObserveHandlerLatency(d time.Duration) { r.handlerSeconds.observe(d) }

// ObserveRequestLatency implements Metrics.
func (r *Registry) ObserveRequestLatency(d time.Duration) { r.requestSeconds.observe(d) }

// Handler returns an HTTP handler rendering the registry as Prometheus text.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(r.Render()))
	})
}

// Render returns the current metrics in Prometheus text exposition format.
func (r *Registry) Render() string {
	var b strings.Builder

	writeCounter := func(name, help string, value int64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, value)
	}
	writeLabeledCounter := func(name, help, label string, values map[string]int64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s counter\n", name, help, name)
		labels := make([]string, 0, len(values))
		for labelValue := range values {
			labels = append(labels, labelValue)
		}
		sort.Strings(labels)
		for _, labelValue := range labels {
			fmt.Fprintf(&b, "%s{%s=%q} %d\n", name, label, labelValue, values[labelValue])
		}
	}
	writeGauge := func(name, help string, value int64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", name, help, name, name, value)
	}
	writeHistogram := func(name, help string, h *histogram) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s histogram\n", name, help, name)
		h.render(&b, name)
	}

	writeCounter("signqueue_submitted_total", "Total number of signing requests accepted into the bounded queue.", r.submitted.Load())
	writeLabeledCounter("signqueue_rejected_total", "Total number of admission rejections, by reason.", "reason", r.rejected.snapshot())
	writeLabeledCounter("signqueue_requests_total", "Total number of completed signing requests, by outcome.", "result", r.outcomes.snapshot())
	writeCounter("signqueue_downstream_timeouts_total", "Total number of downstream signing operations that timed out.", r.downstreamTimeouts.Load())
	writeCounter("signqueue_degraded_total", "Total number of requests served by a degradation fallback.", r.degraded.Load())
	writeCounter("signqueue_slo_breaches_total", "Total number of end-to-end requests that exceeded the configured SLO.", r.sloBreaches.Load())
	writeGauge("signqueue_queue_depth", "Current number of requests waiting in the bounded queue.", r.queueDepth.Load())
	writeGauge("signqueue_queue_capacity", "Maximum number of requests that may wait in the queue.", r.queueCapacity.Load())
	writeGauge("signqueue_in_flight", "Current number of signing handlers executing.", r.inFlight.Load())
	writeGauge("signqueue_circuit_open", "Circuit breaker state: 1 while open, 0 while closed.", r.circuitOpen.Load())
	writeHistogram("signqueue_queue_wait_seconds", "Time requests spend waiting in the bounded queue.", r.queueWaitSeconds)
	writeHistogram("signqueue_handler_duration_seconds", "Handler execution time for a signing request.", r.handlerSeconds)
	writeHistogram("signqueue_request_duration_seconds", "End-to-end Submit latency including queue wait and handling.", r.requestSeconds)

	return b.String()
}
