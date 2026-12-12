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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRegistry_RenderPrometheus(t *testing.T) {
	registry := NewRegistry()
	registry.IncSubmitted()
	registry.IncRejected(RejectQueueFull)
	registry.IncOutcome(OutcomeSuccess)
	registry.IncOutcome(OutcomeSuccess)
	registry.IncDownstreamTimeout()
	registry.IncDegraded()
	registry.IncSLOBreach()
	registry.SetQueueDepth(7)
	registry.SetQueueCapacity(2048)
	registry.SetInFlight(3)
	registry.SetCircuitOpen(true)
	registry.ObserveRequestLatency(150 * time.Millisecond)

	body := registry.Render()
	expected := []string{
		"# TYPE signqueue_queue_depth gauge",
		"signqueue_queue_depth 7",
		"signqueue_queue_capacity 2048",
		"signqueue_in_flight 3",
		"signqueue_circuit_open 1",
		"signqueue_submitted_total 1",
		`signqueue_rejected_total{reason="queue_full"} 1`,
		`signqueue_requests_total{result="success"} 2`,
		"signqueue_downstream_timeouts_total 1",
		"signqueue_degraded_total 1",
		"signqueue_slo_breaches_total 1",
		"# TYPE signqueue_request_duration_seconds histogram",
		`signqueue_request_duration_seconds_bucket{le="0.2"} 1`,
		`signqueue_request_duration_seconds_bucket{le="+Inf"} 1`,
		"signqueue_request_duration_seconds_count 1",
	}
	for _, want := range expected {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\n--- rendered ---\n%s", want, body)
		}
	}

	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	recorder := httptest.NewRecorder()
	registry.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", recorder.Code)
	}
	if contentType := recorder.Header().Get("Content-Type"); !strings.Contains(contentType, "text/plain") {
		t.Fatalf("/metrics content-type = %q, want text/plain", contentType)
	}
	if !strings.Contains(recorder.Body.String(), "signqueue_") {
		t.Fatal("HTTP metrics body has no signqueue_ metrics")
	}
}

func TestNopMetricsAreSafe(_ *testing.T) {
	var metrics Metrics = NopMetrics{}
	metrics.IncSubmitted()
	metrics.IncRejected("anything")
	metrics.IncOutcome("anything")
	metrics.IncDownstreamTimeout()
	metrics.IncDegraded()
	metrics.IncSLOBreach()
	metrics.SetQueueDepth(1)
	metrics.SetInFlight(1)
	metrics.SetCircuitOpen(true)
	metrics.ObserveQueueWait(time.Millisecond)
	metrics.ObserveHandlerLatency(time.Millisecond)
	metrics.ObserveRequestLatency(time.Millisecond)
}
