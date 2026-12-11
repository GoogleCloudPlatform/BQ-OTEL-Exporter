// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package googlehttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
)

type rewriteHostTransport struct {
	target *url.URL
	base   http.RoundTripper
}

func (r *rewriteHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	cloned.URL.Scheme = r.target.Scheme
	cloned.URL.Host = r.target.Host
	return r.base.RoundTrip(cloned)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newStaticTestCredentials(tok, universe string) *auth.Credentials {
	return auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider: tokenProviderFunc(func(context.Context) (*auth.Token, error) {
			return &auth.Token{Value: tok, Expiry: time.Now().Add(time.Hour)}, nil
		}),
		UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
			return universe, nil
		}),
	})
}

func TestImpersonatedCredentialsSuccessAndCaching(t *testing.T) {
	var (
		hits        atomic.Int32
		gotPath     atomic.Value
		gotBodyText atomic.Value
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotPath.Store(r.URL.Path)
		body, _ := io.ReadAll(r.Body)
		gotBodyText.Store(string(body))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accessToken":"impersonated-tok-1","expireTime":"2099-01-01T00:00:00Z"}`))
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	baseTransport := srv.Client().Transport.(*http.Transport).Clone()
	defer baseTransport.CloseIdleConnections()
	httpClient := &http.Client{
		Transport: &rewriteHostTransport{target: srvURL, base: baseTransport},
	}

	source := newStaticTestCredentials("source-tok-1", "custom.universe.example")
	creds := ImpersonatedCredentials(
		context.Background(),
		source,
		httpClient,
		"target@example.iam.gserviceaccount.com",
		[]string{"delegate@example.iam.gserviceaccount.com"},
		[]string{"https://www.googleapis.com/auth/bigquery"},
	)

	tok1, err := creds.Token(context.Background())
	if err != nil {
		t.Fatalf("first Token() error = %v", err)
	}
	if tok1.Value != "impersonated-tok-1" {
		t.Fatalf("first Token() = %q, want %q", tok1.Value, "impersonated-tok-1")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("IAM endpoint hits after first Token() = %d, want 1", got)
	}
	if path, _ := gotPath.Load().(string); !strings.Contains(path, "target@example.iam.gserviceaccount.com:generateAccessToken") {
		t.Fatalf("request path = %q, expected target principal generateAccessToken", path)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(gotBodyText.Load().(string)), &payload); err != nil {
		t.Fatalf("unmarshal IAM request body: %v", err)
	}
	if delegates, ok := payload["delegates"].([]any); !ok || len(delegates) != 1 {
		t.Fatalf("delegates in request body = %#v, want 1 delegate", payload["delegates"])
	}

	// Second call must hit the outer synchronous cache without another HTTP call.
	tok2, err := creds.Token(context.Background())
	if err != nil {
		t.Fatalf("second Token() error = %v", err)
	}
	if tok2.Value != "impersonated-tok-1" {
		t.Fatalf("second Token() = %q, want %q", tok2.Value, "impersonated-tok-1")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("IAM endpoint hits after cached Token() = %d, want 1", got)
	}

	universe, err := creds.UniverseDomain(context.Background())
	if err != nil {
		t.Fatalf("UniverseDomain() error = %v", err)
	}
	if universe != "custom.universe.example" {
		t.Fatalf("UniverseDomain() = %q, want %q", universe, "custom.universe.example")
	}
}

func TestImpersonatedCredentialsCancellationAndValidation(t *testing.T) {
	source := newStaticTestCredentials("source-tok", "googleapis.com")

	t.Run("already_canceled_lifetime", func(t *testing.T) {
		var called atomic.Int32
		client := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				called.Add(1)
				return nil, errors.New("should not be called")
			}),
		}
		lifetime, cancel := context.WithCancel(context.Background())
		cancel()
		creds := ImpersonatedCredentials(lifetime, source, client, "target@example.iam.gserviceaccount.com", nil, []string{"https://www.googleapis.com/auth/bigquery"})
		_, err := creds.Token(context.Background())
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Token() with canceled lifetime = %v, want context.Canceled", err)
		}
		if called.Load() != 0 {
			t.Fatalf("HTTP client called %d times, want 0", called.Load())
		}
	})

	t.Run("already_canceled_rpc_context", func(t *testing.T) {
		var called atomic.Int32
		client := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				called.Add(1)
				return nil, errors.New("should not be called")
			}),
		}
		rpcCtx, cancel := context.WithCancel(context.Background())
		cancel()
		creds := ImpersonatedCredentials(context.Background(), source, client, "target@example.iam.gserviceaccount.com", nil, []string{"https://www.googleapis.com/auth/bigquery"})
		_, err := creds.Token(rpcCtx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Token() with canceled RPC ctx = %v, want context.Canceled", err)
		}
		if called.Load() != 0 {
			t.Fatalf("HTTP client called %d times, want 0", called.Load())
		}
	})

	t.Run("lifetime_canceled_mid_refresh", func(t *testing.T) {
		entered := make(chan struct{})
		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				close(entered)
				<-req.Context().Done()
				return nil, req.Context().Err()
			}),
		}
		lifetime, cancelLifetime := context.WithCancel(context.Background())
		creds := ImpersonatedCredentials(lifetime, source, client, "target@example.iam.gserviceaccount.com", nil, []string{"https://www.googleapis.com/auth/bigquery"})

		errCh := make(chan error, 1)
		go func() {
			_, err := creds.Token(context.Background())
			errCh <- err
		}()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("in-flight refresh did not reach HTTP transport")
		}
		cancelLifetime()

		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Token() after mid-refresh lifetime cancel = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Token() did not abort after lifetime cancellation")
		}
	})

	t.Run("invalid_empty_target_principal", func(t *testing.T) {
		creds := ImpersonatedCredentials(context.Background(), source, &http.Client{}, "", nil, []string{"https://www.googleapis.com/auth/bigquery"})
		if _, err := creds.Token(context.Background()); err == nil {
			t.Fatal("Token() with empty target principal succeeded; want validation error")
		}
	})
}
