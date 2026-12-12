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
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func newHTTPTestService(t *testing.T) (*Service, *Registry, *ecdsa.PrivateKey) {
	t.Helper()
	key := newTestECDSAKey(t)
	registry := NewRegistry()
	cfg := testServiceConfig(registry)
	cfg.Queue.Workers = 16
	cfg.Queue.QueueCapacity = 1024
	cfg.Queue.RequestTimeout = 5 * time.Second
	svc, err := NewService(cfg, ecdsaSignFunc(key))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = svc.Close(ctx)
	})
	return svc, registry, key
}

func TestHTTP_Endpoints(t *testing.T) {
	svc, registry, key := newHTTPTestService(t)
	server := httptest.NewServer(NewHTTPHandler(svc, registry))
	t.Cleanup(server.Close)

	resp, err := http.Get(server.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Fatalf("healthz = %d %q", resp.StatusCode, body)
	}

	resp, err = http.Get(server.URL + "/stats")
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	var stats ServiceStats
	if err := json.NewDecoder(resp.Body).Decode(&stats); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode stats: %v", err)
	}
	_ = resp.Body.Close()
	if stats.Queue.Workers != 16 {
		t.Fatalf("stats workers = %d, want 16", stats.Queue.Workers)
	}

	resp, err = http.Get(server.URL + "/metrics")
	if err != nil {
		t.Fatalf("metrics: %v", err)
	}
	metricsBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(metricsBody, []byte("signqueue_")) {
		t.Fatalf("metrics status=%d body-head=%s", resp.StatusCode, metricsBody[:min(200, len(metricsBody))])
	}

	payload := []byte("hello-signqueue")
	requestBody, _ := json.Marshal(signRequestJSON{ID: "http-1", Payload: string(payload)})
	resp, err = http.Post(server.URL+"/sign", "application/json", bytes.NewReader(requestBody))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	var signed signResponseJSON
	if err := json.NewDecoder(resp.Body).Decode(&signed); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode sign response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sign status = %d", resp.StatusCode)
	}
	raw, err := base64.StdEncoding.DecodeString(signed.SignatureBase64)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	verifyECDSASignature(t, &key.PublicKey, payload, raw)
}

func TestHTTP_Concurrent500(t *testing.T) {
	key := newTestECDSAKey(t)
	registry := NewRegistry()
	cfg := testServiceConfig(registry)
	cfg.Queue.Workers = 16
	cfg.Queue.QueueCapacity = 1024
	cfg.Queue.RequestTimeout = 10 * time.Second
	svc, err := NewService(cfg, ecdsaSignFunc(key))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = svc.Close(ctx)
	})

	server := httptest.NewServer(NewHTTPHandler(svc, registry))
	t.Cleanup(server.Close)

	client := &http.Client{Timeout: 20 * time.Second}
	const concurrency = 500
	payloads := make([][]byte, concurrency)
	signatures := make([][]byte, concurrency)
	var failures []string
	var failureMu sync.Mutex
	var wg sync.WaitGroup

	ctx := context.Background()
	start := make(chan struct{})
	for i := range concurrency {
		payloads[i] = []byte(fmt.Sprintf("http-concurrent-payload-%04d", i))
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			body, _ := json.Marshal(signRequestJSON{
				ID:      fmt.Sprintf("req-%04d", index),
				Payload: string(payloads[index]),
			})
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/sign", bytes.NewReader(body))
			if err != nil {
				failureMu.Lock()
				failures = append(failures, fmt.Sprintf("req %d: new request: %v", index, err))
				failureMu.Unlock()
				return
			}
			request.Header.Set("Content-Type", "application/json")
			response, err := client.Do(request)
			if err != nil {
				failureMu.Lock()
				failures = append(failures, fmt.Sprintf("req %d: do: %v", index, err))
				failureMu.Unlock()
				return
			}
			responseBody, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil {
				failureMu.Lock()
				failures = append(failures, fmt.Sprintf("req %d: read: %v", index, readErr))
				failureMu.Unlock()
				return
			}
			if response.StatusCode != http.StatusOK {
				failureMu.Lock()
				failures = append(failures, fmt.Sprintf("req %d: status %d body %s", index, response.StatusCode, responseBody))
				failureMu.Unlock()
				return
			}
			var signed signResponseJSON
			if err := json.Unmarshal(responseBody, &signed); err != nil {
				failureMu.Lock()
				failures = append(failures, fmt.Sprintf("req %d: decode: %v", index, err))
				failureMu.Unlock()
				return
			}
			raw, err := base64.StdEncoding.DecodeString(signed.SignatureBase64)
			if err != nil {
				failureMu.Lock()
				failures = append(failures, fmt.Sprintf("req %d: signature base64: %v", index, err))
				failureMu.Unlock()
				return
			}
			signatures[index] = raw
		}(i)
	}
	close(start)
	wg.Wait()

	if len(failures) > 0 {
		for _, failure := range failures[:min(10, len(failures))] {
			t.Error(failure)
		}
		t.Fatalf("%d of %d concurrent HTTP sign requests failed", len(failures), concurrency)
	}
	for i := range concurrency {
		verifyECDSASignature(t, &key.PublicKey, payloads[i], signatures[i])
	}

	response, err := http.Get(server.URL + "/metrics")
	if err != nil {
		t.Fatalf("metrics after load: %v", err)
	}
	metricsBody, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	want := fmt.Sprintf(`signqueue_requests_total{result="success"} %d`, concurrency)
	if !bytes.Contains(metricsBody, []byte(want)) {
		t.Fatalf("metrics missing %q\n%s", want, metricsBody)
	}
}

type httpSignResult struct {
	status     int
	retryAfter string
	body       []byte
}

func TestHTTP_QueueSaturationReturns503(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once

	signFunc := func(ctx context.Context, _ []byte) ([]byte, string, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			return []byte("sig"), "k", nil
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}

	registry := NewRegistry()
	svc, err := NewService(ServiceConfig{
		Queue: Config{
			Workers:        1,
			QueueCapacity:  1,
			EnqueueTimeout: 0,
			RequestTimeout: 5 * time.Second,
			Metrics:        registry,
			Logger:         discardLogger(),
		},
	}, signFunc)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = svc.Close(ctx)
	})

	server := httptest.NewServer(NewHTTPHandler(svc, registry))
	t.Cleanup(server.Close)

	doSign := func(payload string) httpSignResult {
		requestBody, marshalErr := json.Marshal(signRequestJSON{Payload: payload})
		if marshalErr != nil {
			t.Fatalf("marshal request: %v", marshalErr)
		}
		response, postErr := http.Post(server.URL+"/sign", "application/json", bytes.NewReader(requestBody))
		if postErr != nil {
			t.Fatalf("post sign: %v", postErr)
		}
		defer response.Body.Close()
		body, readErr := io.ReadAll(response.Body)
		if readErr != nil {
			t.Fatalf("read response: %v", readErr)
		}
		return httpSignResult{status: response.StatusCode, retryAfter: response.Header.Get("Retry-After"), body: body}
	}

	firstDone := make(chan httpSignResult, 1)
	go func() { firstDone <- doSign("first") }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("signer did not start")
	}

	secondDone := make(chan httpSignResult, 1)
	go func() { secondDone <- doSign("second") }()
	waitForCondition(t, func() bool {
		response, getErr := http.Get(server.URL + "/stats")
		if getErr != nil {
			return false
		}
		var stats ServiceStats
		decodeErr := json.NewDecoder(response.Body).Decode(&stats)
		_ = response.Body.Close()
		return decodeErr == nil && stats.Queue.QueueDepth == 1
	}, "queue depth to reach the single slot")

	rejected := doSign("third")
	if rejected.status != http.StatusServiceUnavailable {
		t.Fatalf("saturated status = %d body=%s, want 503", rejected.status, rejected.body)
	}
	if rejected.retryAfter != "1" {
		t.Fatalf("Retry-After = %q, want 1", rejected.retryAfter)
	}
	var errorBody errorResponseJSON
	if err := json.Unmarshal(rejected.body, &errorBody); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if errorBody.Code != "queue_unavailable" {
		t.Fatalf("error code = %q, want queue_unavailable", errorBody.Code)
	}

	releaseOnce.Do(func() { close(release) })
	for name, responseChan := range map[string]<-chan httpSignResult{
		"first":  firstDone,
		"second": secondDone,
	} {
		result := <-responseChan
		if result.status != http.StatusOK {
			t.Fatalf("%s status = %d body=%s", name, result.status, result.body)
		}
	}
}
