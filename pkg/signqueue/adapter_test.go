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
	"errors"
	"testing"

	"github.com/sigstore/cosign/v4/internal/pkg/cosign"
)

type fakeSignatureProvider struct {
	raw []byte
	err error
}

func (f fakeSignatureProvider) Signature() ([]byte, error) { return f.raw, f.err }

// NewCosignSignFunc must accept the real cosign.Signer interface.
var _ func(cosign.Signer) SignFunc = NewCosignSignFunc

func TestExtractSignature(t *testing.T) {
	raw := []byte("raw-cosign-signature-bytes")
	got, err := extractSignature(fakeSignatureProvider{raw: raw})
	if err != nil {
		t.Fatalf("extractSignature: %v", err)
	}
	if string(got) != string(raw) {
		t.Fatalf("signature = %q, want %q", got, raw)
	}

	wantErr := errors.New("signature unavailable")
	if _, err := extractSignature(fakeSignatureProvider{err: wantErr}); !errors.Is(err, wantErr) {
		t.Fatalf("extractSignature error = %v, want %v", err, wantErr)
	}
}

func TestPublicKeyID(t *testing.T) {
	key := newTestECDSAKey(t)
	first := PublicKeyID(&key.PublicKey)
	second := PublicKeyID(&key.PublicKey)
	if first != second {
		t.Fatalf("PublicKeyID not stable: %q vs %q", first, second)
	}
	if len(first) != len("sha256:")+16 {
		t.Fatalf("key id = %q, want sha256:<16 hex chars>", first)
	}
	if PublicKeyID(nil) != "" {
		t.Fatal("PublicKeyID(nil) must be empty")
	}
}
