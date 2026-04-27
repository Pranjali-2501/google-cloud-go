// Copyright 2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package idtoken

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const metadataHostEnv = "GCE_METADATA_HOST"

func TestComputeCredentials(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, identitySuffix) {
			t.Errorf("got %q, want contains %q", r.URL.Path, identitySuffix)
		}
		if got, want := r.URL.Query().Get("audience"), "aud"; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		if got, want := r.URL.Query().Get("format"), "full"; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		if got, want := r.URL.Query().Get("licenses"), "TRUE"; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		w.Write([]byte(`fake_token`))
	}))
	defer ts.Close()
	t.Setenv(metadataHostEnv, strings.TrimPrefix(ts.URL, "http://"))
	tp, err := computeCredentials(&Options{
		Audience:           "aud",
		ComputeTokenFormat: ComputeTokenFormatFullWithLicense,
	})
	if err != nil {
		t.Fatalf("computeCredentials() = %v", err)
	}
	tok, err := tp.Token(context.Background())
	if err != nil {
		t.Fatalf("tp.Token() = %v", err)
	}
	if want := "fake_token"; tok.Value != want {
		t.Errorf("got %q, want %q", tok.Value, want)
	}
}

func TestComputeCredentials_Standard(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, identitySuffix) {
			t.Errorf("got %q, want contains %q", r.URL.Path, identitySuffix)
		}
		if got, want := r.URL.Query().Get("audience"), "aud"; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		if got, want := r.URL.Query().Get("format"), ""; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		if got, want := r.URL.Query().Get("licenses"), ""; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		w.Write([]byte(`fake_token`))
	}))
	defer ts.Close()
	t.Setenv(metadataHostEnv, strings.TrimPrefix(ts.URL, "http://"))
	tp, err := computeCredentials(&Options{
		Audience:           "aud",
		ComputeTokenFormat: ComputeTokenFormatStandard,
	})
	if err != nil {
		t.Fatalf("computeCredentials() = %v", err)
	}
	tok, err := tp.Token(context.Background())
	if err != nil {
		t.Fatalf("tp.Token() = %v", err)
	}
	if want := "fake_token"; tok.Value != want {
		t.Errorf("got %q, want %q", tok.Value, want)
	}
}

func TestComputeCredentials_Invalid(t *testing.T) {
	if _, err := computeCredentials(&Options{
		Audience:     "aud",
		CustomClaims: map[string]interface{}{"foo": "bar"},
	}); err == nil {
		t.Fatal("computeCredentials() = nil, expected non-nil error", err)
	}
}

func TestComputeCredentials_TokenExpiry(t *testing.T) {
	expiryTime := time.Now().Add(5 * time.Minute).Unix()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := fmt.Sprintf(`{"exp": %d}`, expiryTime)
		payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
		fakeToken := "eyJhbGciOiAibm9uZSJ9." + payloadB64 + "."
		w.Write([]byte(fakeToken))
	}))
	defer ts.Close()
	t.Setenv(metadataHostEnv, strings.TrimPrefix(ts.URL, "http://"))

	tp, err := computeCredentials(&Options{
		Audience: "aud",
	})
	if err != nil {
		t.Fatalf("computeCredentials() = %v", err)
	}
	tok, err := tp.Token(context.Background())
	if err != nil {
		t.Fatalf("tp.Token() = %v", err)
	}

	if tok.Expiry.Unix() != expiryTime {
		t.Errorf("got expiry %v, want %v", tok.Expiry.Unix(), expiryTime)
	}
}

func TestComputeCredentials_TokenExpiry_FallbackToDefault(t *testing.T) {
	defaultExpiry := time.Now().Add(1 * time.Hour).Unix()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`fake_token`))
	}))
	defer ts.Close()
	t.Setenv(metadataHostEnv, strings.TrimPrefix(ts.URL, "http://"))

	tp, err := computeCredentials(&Options{
		Audience: "aud",
	})
	if err != nil {
		t.Fatalf("computeCredentials() = %v", err)
	}
	
	tok, err := tp.Token(context.Background())
	if err != nil {
		t.Fatalf("tp.Token() = %v", err)
	}

	if tok.Expiry.Unix() != defaultExpiry {
		t.Errorf("got expiry %v, want %v", tok.Expiry.Unix(), defaultExpiry)
	}
}


// TestComputeCredentials_ExpireEarly verifies that setting ExpireEarly causes
// the token to be refreshed asynchronously before it actually expires. It
// checks that:
// 1. The first call fetches a token and caches it.
// 2. The second call (when the token is considered stale due to ExpireEarly)
//    returns the cached token immediately and triggers a background refresh.
// 3. A subsequent call returns the new token after the background refresh completes.
func TestComputeCredentials_ExpireEarly(t *testing.T) {
	// Set expiry to 10 minutes from now
	expiryTime := time.Now().Add(10 * time.Minute).Unix()
	
	// Set ExpireEarly to 20 minutes (so it is stale immediately since 10m < 20m)
	expireEarly := 20 * time.Minute

	callInitiated := make(chan struct{})
	var callCount int
	var mu sync.Mutex
	
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		callCount++
		count := callCount
		mu.Unlock()

		// Notify that the second call is initiated
		if count == 2 {
			close(callInitiated)
		}

		payload := fmt.Sprintf(`{"exp": %d, "count": %d}`, expiryTime, count)
		payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
		fakeToken := "eyJhbGciOiAibm9uZSJ9." + payloadB64 + "."
		w.Write([]byte(fakeToken))
	}))
	defer ts.Close()
	t.Setenv(metadataHostEnv, strings.TrimPrefix(ts.URL, "http://"))

	tp, err := computeCredentials(&Options{
		Audience:    "aud",
		ExpireEarly: expireEarly,
	})
	if err != nil {
		t.Fatalf("computeCredentials() = %v", err)
	}

	// First call should fetch token.
	tok1, err := tp.Token(context.Background())
	if err != nil {
		t.Fatalf("tp.Token() = %v", err)
	}

	// Second call should return the cached token immediately (tok1)
	// AND trigger async refresh because remaining time (10m) < ExpireEarly (20m).
	tok2, err := tp.Token(context.Background())
	if err != nil {
		t.Fatalf("tp.Token() = %v", err)
	}
	if tok2.Value != tok1.Value {
		t.Errorf("expected stale token to be returned, got %q, want %q", tok2.Value, tok1.Value)
	}

	select {
	case <-callInitiated:
		// Give it a tiny bit of time to update the cache after the server responds.
		time.Sleep(100 * time.Millisecond)
	case <-time.After(1 * time.Second):
		t.Fatal("timeout waiting for async refresh call to be initiated")
	}

	// Third call should return the refreshed token (token 2).
	tok3, err := tp.Token(context.Background())
	if err != nil {
		t.Fatalf("tp.Token() = %v", err)
	}
	if tok3.Value == tok1.Value {
		t.Errorf("expected token to be refreshed, but still got old value: %q", tok3.Value)
	}
}
