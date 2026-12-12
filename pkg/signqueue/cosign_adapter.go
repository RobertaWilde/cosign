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
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"

	"github.com/sigstore/cosign/v4/internal/pkg/cosign"
)

// NewCosignSignFunc adapts a cosign.Signer (the signing abstraction used by
// the cosign CLI and library) to the SignFunc expected by Service. The raw
// signature bytes returned by the cosign Signer are used.
//
// Example wiring a pipeline signer into the governed queue:
//
//	svc, _ := signqueue.NewService(cfg, signqueue.NewCosignSignFunc(myCosignSigner))
//	result, err := svc.Sign(ctx, signqueue.SignRequest{Payload: payload})
func NewCosignSignFunc(signer cosign.Signer) SignFunc {
	return func(ctx context.Context, payload []byte) ([]byte, string, error) {
		signature, publicKey, err := signer.Sign(ctx, bytes.NewReader(payload))
		if err != nil {
			return nil, "", fmt.Errorf("signqueue: cosign sign: %w", err)
		}
		raw, err := extractSignature(signature)
		if err != nil {
			return nil, "", fmt.Errorf("signqueue: reading cosign signature: %w", err)
		}
		return raw, PublicKeyID(publicKey), nil
	}
}

// signatureProvider is the minimal part of oci.Signature used by the adapter.
// It is declared locally so the adapter can be tested with a lightweight fake.
type signatureProvider interface {
	Signature() ([]byte, error)
}

func extractSignature(provider signatureProvider) ([]byte, error) {
	return provider.Signature()
}

// PublicKeyID returns a short stable identifier for a public key: the first
// 16 hex characters of the SHA-256 of its DER SubjectPublicKeyInfo. Keys
// that cannot be marshaled fall back to their Go type name.
func PublicKeyID(publicKey crypto.PublicKey) string {
	if publicKey == nil {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return fmt.Sprintf("%T", publicKey)
	}
	digest := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(digest[:])[:16]
}
