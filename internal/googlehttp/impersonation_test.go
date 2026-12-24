// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package googlehttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"go.uber.org/goleak"
)

type rewriteHostTransport struct {
	target   *url.URL
	base     http.RoundTripper
	lastHost atomic.Value
}

func (r *rewriteHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.lastHost.Store(req.URL.Host)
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
	resetAmbientAuthEnv(t)
	var (
		hits        atomic.Int32
		gotPath     atomic.Value
		gotAuth     atomic.Value
		gotBodyText atomic.Value
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		gotPath.Store(r.URL.Path)
		gotAuth.Store(r.Header.Get("Authorization"))
		body, _ := io.ReadAll(r.Body)
		gotBodyText.Store(string(body))
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Within auth.NewCachedTokenProvider's 225s early-refresh window:
			// valid, not expired, yet stale — exercising synchronous refresh
			// under DisableAsyncRefresh on the next Token() call.
			exp := time.Now().UTC().Add(time.Minute).Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"impersonated-tok-1","expireTime":%q}`, exp)
			return
		}
		exp := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
		_, _ = fmt.Fprintf(w, `{"accessToken":"impersonated-tok-2","expireTime":%q}`, exp)
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	baseTransport := srv.Client().Transport.(*http.Transport).Clone()
	defer baseTransport.CloseIdleConnections()
	rewriteRT := &rewriteHostTransport{target: srvURL, base: baseTransport}
	source := newStaticTestCredentials("source-tok-1", "custom.universe.example")
	httpClient, err := httptransport.NewClient(&httptransport.Options{
		Credentials:      source,
		BaseRoundTripper: rewriteRT,
		UniverseDomain:   "custom.universe.example",
	})
	if err != nil {
		t.Fatalf("httptransport.NewClient() error = %v", err)
	}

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
	if host, _ := rewriteRT.lastHost.Load().(string); host != "iamcredentials.custom.universe.example" {
		t.Fatalf("IAM request host = %q, want %q", host, "iamcredentials.custom.universe.example")
	}
	if authHdr, _ := gotAuth.Load().(string); authHdr != "Bearer source-tok-1" {
		t.Fatalf("Authorization header = %q, want %q", authHdr, "Bearer source-tok-1")
	}
	if path, _ := gotPath.Load().(string); !strings.Contains(path, "target@example.iam.gserviceaccount.com:generateAccessToken") {
		t.Fatalf("request path = %q, expected target principal generateAccessToken", path)
	}
	var payload struct {
		Delegates []string `json:"delegates"`
		Scope     []string `json:"scope"`
	}
	if err := json.Unmarshal([]byte(gotBodyText.Load().(string)), &payload); err != nil {
		t.Fatalf("unmarshal IAM request body: %v", err)
	}
	wantDelegates := []string{"projects/-/serviceAccounts/delegate@example.iam.gserviceaccount.com"}
	if !reflect.DeepEqual(payload.Delegates, wantDelegates) {
		t.Fatalf("delegates in request body = %#v, want %#v", payload.Delegates, wantDelegates)
	}
	wantScopes := []string{"https://www.googleapis.com/auth/bigquery"}
	if !reflect.DeepEqual(payload.Scope, wantScopes) {
		t.Fatalf("scope in request body = %#v, want %#v", payload.Scope, wantScopes)
	}

	// With DisableAsyncRefresh enabled, a stale token must attempt a synchronous
	// refresh bound to the caller's RPC context rather than returning the stale
	// token and spawning an async background refresh.
	canceledCtx, cancelRPC := context.WithCancel(context.Background())
	cancelRPC()
	if _, err := creds.Token(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("stale Token() with canceled RPC context = %v, want context.Canceled", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("IAM endpoint hits after canceled stale refresh = %d, want 1", got)
	}

	// Live RPC context synchronously refreshes the stale token to a fresh one.
	tok2, err := creds.Token(context.Background())
	if err != nil {
		t.Fatalf("synchronous stale-refresh Token() error = %v", err)
	}
	if tok2.Value != "impersonated-tok-2" {
		t.Fatalf("synchronous stale-refresh Token() = %q, want %q", tok2.Value, "impersonated-tok-2")
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("IAM endpoint hits after synchronous stale refresh = %d, want 2", got)
	}

	// Subsequent call while tok2 is fresh must hit the outer cache without another HTTP call.
	tok3, err := creds.Token(context.Background())
	if err != nil {
		t.Fatalf("cached Token() error = %v", err)
	}
	if tok3.Value != "impersonated-tok-2" {
		t.Fatalf("cached Token() = %q, want %q", tok3.Value, "impersonated-tok-2")
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("IAM endpoint hits after cached Token() = %d, want 2", got)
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
	resetAmbientAuthEnv(t)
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
		baseline := goleak.IgnoreCurrent()
		var calls atomic.Int32
		entered := make(chan struct{})
		enteredOnce := sync.OnceFunc(func() { close(entered) })
		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				enteredOnce()
				<-req.Context().Done()
				return nil, req.Context().Err()
			}),
		}
		lifetime, cancelLifetime := context.WithCancel(context.Background())
		rpcCtx, cancelRPC := context.WithCancel(context.Background())
		creds := ImpersonatedCredentials(lifetime, source, client, "target@example.iam.gserviceaccount.com", nil, []string{"https://www.googleapis.com/auth/bigquery"})

		errCh := make(chan error, 1)
		errDrained := false
		defer func() {
			goleak.VerifyNone(t, baseline)
		}()
		defer func() {
			if !errDrained {
				drainHTTPTestValue(t, errCh, googleHTTPTestWaitTimeout, "in-flight Token() exit")
			}
		}()
		defer cancelRPC()
		defer cancelLifetime()

		go func() {
			_, err := creds.Token(rpcCtx)
			errCh <- err
		}()
		awaitHTTPTestSignal(t, entered, googleHTTPTestWaitTimeout, "in-flight refresh to reach HTTP transport")
		cancelLifetime()

		err := awaitHTTPTestValue(t, errCh, googleHTTPTestWaitTimeout, "Token() to abort after lifetime cancellation")
		errDrained = true
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Token() after mid-refresh lifetime cancel = %v, want context.Canceled", err)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("HTTP transport calls = %d, want 1", got)
		}
	})

	t.Run("invalid_empty_target_principal", func(t *testing.T) {
		creds := ImpersonatedCredentials(context.Background(), source, &http.Client{}, "", nil, []string{"https://www.googleapis.com/auth/bigquery"})
		_, err := creds.Token(context.Background())
		if err == nil || !strings.Contains(err.Error(), "target service account must be provided") {
			t.Fatalf("Token() with empty target principal = %v, want target service account validation error", err)
		}
	})
}
