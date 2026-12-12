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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"log/slog"
	"sort"
	"testing"
	"time"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	return key
}

// ecdsaSignFunc returns a SignFunc that performs real ECDSA P-256 signing of
// the SHA-256 digest. It has no artificial delay, so measured latency reflects
// queue/governance overhead plus real cryptographic work.
func ecdsaSignFunc(key *ecdsa.PrivateKey) SignFunc {
	return func(_ context.Context, payload []byte) ([]byte, string, error) {
		digest := sha256.Sum256(payload)
		signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
		if err != nil {
			return nil, "", err
		}
		return signature, "ecdsa-p256", nil
	}
}

func verifyECDSASignature(t *testing.T, key *ecdsa.PublicKey, payload, signature []byte) {
	t.Helper()
	digest := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		t.Fatalf("ECDSA signature verification failed for payload %q", payload)
	}
}

// percentile returns the nearest-rank percentile (0..1) of durations. The
// input slice is sorted in place.
func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	rank := int(float64(len(sorted))*p + 0.999999) // ceil(n*p)
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}

func waitForCondition(t *testing.T, condition func() bool, message string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("condition not met within %s: %s", time.Second, message)
}

type asyncResult[Res any] struct {
	result Res
	err    error
}

//nolint:revive // the queue receiver parameter keeps the generic helper's call sites readable.
func submitAsync[Req any, Res any](q *Queue[Req, Res], ctx context.Context, req Req) <-chan asyncResult[Res] {
	ch := make(chan asyncResult[Res], 1)
	go func() {
		result, err := q.Submit(ctx, req)
		ch <- asyncResult[Res]{result: result, err: err}
	}()
	return ch
}
