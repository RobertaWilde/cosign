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
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

type signRequestJSON struct {
	ID            string `json:"id"`
	Payload       string `json:"payload"`
	PayloadBase64 string `json:"payload_base64"`
}

type signResponseJSON struct {
	SignatureBase64 string `json:"signature_base64"`
	KeyID           string `json:"key_id,omitempty"`
	Degraded        bool   `json:"degraded"`
	DegradeReason   string `json:"degrade_reason,omitempty"`
	LatencyMS       int64  `json:"latency_ms"`
}

type errorResponseJSON struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// NewHTTPHandler builds the HTTP surface for a signing service:
//
//   - GET  /healthz returns "ok"
//   - GET  /metrics returns Prometheus text exposition (when metrics is non-nil)
//   - GET  /stats returns a JSON snapshot of queue/service counters
//   - POST /sign signs a JSON payload
func NewHTTPHandler(svc *Service, metrics *Registry) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc(http.MethodGet+" /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})

	if metrics != nil {
		mux.Handle(http.MethodGet+" /metrics", metrics.Handler())
	}

	mux.HandleFunc(http.MethodGet+" /stats", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, svc.Stats())
	})

	mux.HandleFunc(http.MethodPost+" /sign", handleSign(svc))

	return mux
}

func handleSign(svc *Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input signRequestJSON
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err)
			return
		}

		payload := []byte(input.Payload)
		if input.PayloadBase64 != "" {
			decoded, err := base64.StdEncoding.DecodeString(input.PayloadBase64)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_base64", err)
				return
			}
			payload = decoded
		}

		request := SignRequest{ID: input.ID, Payload: payload}
		start := time.Now()
		result, err := svc.Sign(r.Context(), request)
		if err != nil {
			writeServiceError(w, err)
			return
		}

		writeJSON(w, http.StatusOK, signResponseJSON{
			SignatureBase64: base64.StdEncoding.EncodeToString(result.Signature),
			KeyID:           result.KeyID,
			Degraded:        result.Degraded,
			DegradeReason:   result.DegradeReason,
			LatencyMS:       time.Since(start).Milliseconds(),
		})
	}
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrQueueFull),
		errors.Is(err, ErrQueueClosed),
		errors.Is(err, ErrEnqueueTimeout),
		errors.Is(err, ErrCircuitOpen):
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "queue_unavailable", err)
	case errors.Is(err, ErrDownstreamTimeout),
		errors.Is(err, ErrRequestTimeout),
		errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "downstream_timeout", err)
	default:
		writeError(w, http.StatusInternalServerError, "sign_failed", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code string, cause error) {
	writeJSON(w, status, errorResponseJSON{Error: cause.Error(), Code: code})
}
