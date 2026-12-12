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

package main

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestRunBatchSmall(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, _, err := buildService(
		8, 64, time.Second, 5*time.Second, time.Second,
		primarySigner(generateKey(), 0, 0), nil, false, logger,
	)
	if err != nil {
		t.Fatalf("buildService: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = svc.Close(ctx)
	})

	report := runBatch(context.Background(), svc, 16)
	if report.Failed != 0 {
		t.Fatalf("batch failures = %d, report=%+v", report.Failed, report)
	}
	if report.Success != 16 {
		t.Fatalf("success = %d, want 16", report.Success)
	}
	if report.P99 > 5*time.Second {
		t.Fatalf("P99 = %s unexpectedly high", report.P99)
	}
}
