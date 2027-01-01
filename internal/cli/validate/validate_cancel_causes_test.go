// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package validate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type customCtxWrapErr struct {
	ctxErr error
	cause  error
}

func (e *customCtxWrapErr) Error() string {
	return fmt.Sprintf("retry failed with %v; last error: %v", e.ctxErr, e.cause)
}

func (e *customCtxWrapErr) Is(target error) bool { return target == e.ctxErr }

func (e *customCtxWrapErr) Unwrap() error { return e.cause }

func TestIsCtxInterruptedPreservesStructuredAndWrappedCauses(t *testing.T) {
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	deadlineCtx, cancelDeadline := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelDeadline()

	liveCtx := context.Background()

	pureCases := []struct {
		name string
		ctx  context.Context
		err  error
	}{
		{"plain_canceled", canceledCtx, context.Canceled},
		{"plain_deadline", deadlineCtx, context.DeadlineExceeded},
		{"wrapped_canceled", canceledCtx, fmt.Errorf("request failed: %w", context.Canceled)},
		{"url_error_deadline", deadlineCtx, &url.Error{Op: "Get", URL: "https://example.invalid", Err: context.DeadlineExceeded}},
		{"net_op_error_deadline", deadlineCtx, &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}},
		{"grpc_canceled", canceledCtx, status.Error(codes.Canceled, "context canceled")},
		{"grpc_deadline", deadlineCtx, status.Error(codes.DeadlineExceeded, "context deadline exceeded")},
		{"wrapped_grpc_deadline", deadlineCtx, fmt.Errorf("rpc: %w", status.Error(codes.DeadlineExceeded, "deadline"))},
		{"joined_pure_context_errors", deadlineCtx, errors.Join(context.Canceled, context.DeadlineExceeded)},
	}
	for _, tc := range pureCases {
		t.Run("pure/"+tc.name, func(t *testing.T) {
			if !isCtxInterrupted(tc.ctx, tc.err) {
				t.Fatalf("isCtxInterrupted(endedCtx, %T %v) = false, want true", tc.err, tc.err)
			}
			if isCtxInterrupted(liveCtx, tc.err) {
				t.Fatalf("isCtxInterrupted(liveCtx, %T %v) = true, want false", tc.err, tc.err)
			}
		})
	}

	nonCtxCases := []struct {
		name string
		ctx  context.Context
		err  error
	}{
		{"googleapi_503", deadlineCtx, &googleapi.Error{Code: http.StatusServiceUnavailable, Message: "backend unavailable"}},
		{"googleapi_429", deadlineCtx, &googleapi.Error{Code: http.StatusTooManyRequests, Message: "rate limit exceeded"}},
		{"probe_http_500", canceledCtx, &probeHTTPError{code: http.StatusInternalServerError, message: "internal error"}},
		{"bq_mapped_not_found", canceledCtx, &bq.Error{Reason: "notFound", Message: "table missing"}},
		{"bq_unmapped_billing_not_enabled", canceledCtx, &bq.Error{Reason: "billingNotEnabled", Message: "billing disabled"}},
		{"bq_unmapped_quota_exceeded", deadlineCtx, &bq.Error{Reason: "quotaExceeded", Message: "quota exceeded"}},
		{"grpc_unavailable", deadlineCtx, status.Error(codes.Unavailable, "service down")},
		{"grpc_unknown", canceledCtx, status.Error(codes.Unknown, "transport error")},
		{"joined_deadline_and_googleapi_429", deadlineCtx, errors.Join(context.DeadlineExceeded, &googleapi.Error{Code: http.StatusTooManyRequests, Message: "rate limit"})},
		{"joined_deadline_and_conn_refused", deadlineCtx, errors.Join(context.DeadlineExceeded, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED})},
		{"joined_canceled_and_unmapped_bq_err", canceledCtx, errors.Join(context.Canceled, &bq.Error{Reason: "rateLimitExceeded", Message: "slow down"})},
		{"joined_deadline_and_grpc_unavailable", deadlineCtx, errors.Join(context.DeadlineExceeded, status.Error(codes.Unavailable, "upstream down"))},
		{"custom_is_deadline_unwrap_conn_refused", deadlineCtx, &customCtxWrapErr{ctxErr: context.DeadlineExceeded, cause: &url.Error{Op: "Get", URL: "http://127.0.0.1:1", Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}}}},
		{"custom_is_deadline_unwrap_googleapi_503", deadlineCtx, &customCtxWrapErr{ctxErr: context.DeadlineExceeded, cause: &googleapi.Error{Code: http.StatusServiceUnavailable, Message: "service unavailable"}}},
	}
	for _, tc := range nonCtxCases {
		t.Run("non_ctx/"+tc.name, func(t *testing.T) {
			if isCtxInterrupted(tc.ctx, tc.err) {
				t.Fatalf("isCtxInterrupted(endedCtx, %T %v) = true, want false so underlying error is preserved", tc.err, tc.err)
			}
		})
	}
}

func TestRunPreservesUnderlyingErrorOnDeadlineExceeded(t *testing.T) {
	t.Run("persistent_http_503_surfaced_not_masked_as_timeout", func(t *testing.T) {
		var calls atomic.Int32
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":503,"message":"backend unavailable","errors":[{"reason":"backendError","message":"backend unavailable"}]}}`))
		}))
		t.Cleanup(bqSrv.Close)

		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
		}
		if calls.Load() == 0 {
			t.Fatal("expected at least one HTTP request to 503 server")
		}
		if r == nil || !r.Incomplete {
			t.Fatalf("report = %+v, want non-nil incomplete report", r)
		}
		var foundDatasetErr bool
		for _, c := range r.Checks {
			if c.Name == "dataset" && c.Status == StatusFail &&
				(strings.Contains(c.Detail, "503") || strings.Contains(strings.ToLower(c.Detail), "backend unavailable")) {
				foundDatasetErr = true
			}
		}
		if !foundDatasetErr {
			t.Fatalf("expected dataset exists failure preserving 503 cause, got checks: %+v", r.Checks)
		}
	})

	t.Run("persistent_http_429_surfaced_not_masked_as_timeout", func(t *testing.T) {
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"code":429,"message":"rate limit exceeded","errors":[{"reason":"rateLimitExceeded","message":"rate limit exceeded"}]}}`))
		}))
		t.Cleanup(bqSrv.Close)

		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
		}
		var foundDatasetErr bool
		for _, c := range r.Checks {
			if c.Name == "dataset" && c.Status == StatusFail &&
				(strings.Contains(c.Detail, "429") || strings.Contains(strings.ToLower(c.Detail), "rate limit")) {
				foundDatasetErr = true
			}
		}
		if !foundDatasetErr {
			t.Fatalf("expected dataset exists failure preserving 429 cause, got checks: %+v", r.Checks)
		}
	})

	t.Run("retryable_transport_connection_refused_surfaced", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()

		// Return an OS-independent "connection refused" transport error so
		// BigQuery's retry predicate retries until the deadline expires on
		// Linux, macOS, and Windows alike (Windows WSAECONNREFUSED uses
		// "actively refused" and is not retried by the client library).
		transportClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, &net.OpError{
					Op:  "dial",
					Net: "tcp",
					Err: errors.New("connection refused"),
				}
			}),
		}

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema},
			ClientOptions: []option.ClientOption{
				option.WithHTTPClient(transportClient),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
		}
		if r == nil || !r.Incomplete {
			t.Fatalf("report = %+v, want non-nil incomplete report", r)
		}
		var foundConnErr bool
		for _, c := range r.Checks {
			if c.Name == "dataset" && c.Status == StatusFail &&
				strings.Contains(strings.ToLower(c.Detail), "connection refused") {
				foundConnErr = true
			}
		}
		if !foundConnErr {
			t.Fatalf("expected dataset failure preserving connection refused cause, got checks: %+v", r.Checks)
		}
	})

	t.Run("unreachable_endpoint_connection_refused_surfaced", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint("http://" + addr + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		})
		if r == nil || r.Conforms {
			t.Fatalf("report = %+v, want non-nil non-conformant report", r)
		}
		if runtime.GOOS == "windows" {
			// Windows reports WSAECONNREFUSED ("actively refused"), which the
			// BigQuery retryer does not match as retryable, so Run may return
			// immediately with err == nil or after retry exhaustion.
			if err != nil && (!errors.Is(err, context.DeadlineExceeded) || !r.Incomplete) {
				t.Fatalf("Run() on windows = (err=%v, incomplete=%v), want nil or (context.DeadlineExceeded, true)", err, r.Incomplete)
			}
		} else {
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
			}
			if !r.Incomplete {
				t.Fatalf("report = %+v, want incomplete report", r)
			}
		}
		var foundConnErr bool
		for _, c := range r.Checks {
			lower := strings.ToLower(c.Detail)
			if c.Name == "dataset" && c.Status == StatusFail &&
				(strings.Contains(lower, "connection refused") || strings.Contains(lower, "actively refused")) {
				foundConnErr = true
			}
		}
		if !foundConnErr {
			t.Fatalf("expected dataset failure preserving connection refused cause, got checks: %+v", r.Checks)
		}
	})

	t.Run("plain_hanging_server_still_treated_as_interruption", func(t *testing.T) {
		block := make(chan struct{})
		bqSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-block:
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(func() {
			close(block)
			bqSrv.CloseClientConnections()
			bqSrv.Close()
		})

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
		}
		if r == nil || !r.Incomplete || r.Summary.Fail != 1 {
			t.Fatalf("report = (incomplete=%v fail=%d), want (true, 1); checks=%+v", r.Incomplete, r.Summary.Fail, r.Checks)
		}
		if r.Checks[0].Name != "validation incomplete" {
			t.Fatalf("unexpected check on pure hanging timeout: %+v", r.Checks)
		}
	})
}

func TestRunPreservesCompletedTableDiagnosticsOnLaterCancel(t *testing.T) {
	t.Run("single_destination_table1_404_preserved_when_table2_cancels", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var viewOrIAMCalls atomic.Int32
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case datasetPath:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
			case tablesPath + DefaultTracesTable:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not found: Table traces","errors":[{"reason":"notFound","message":"Not found: Table traces"}]}}`))
			default:
				if strings.Contains(r.URL.Path, "testIamPermissions") || r.URL.Path == jobsPath {
					viewOrIAMCalls.Add(1)
				}
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == tablesPath+DefaultLogsTable {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces, SignalLogs},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema, CategoryViews, CategoryIAM},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithHTTPClient(bqClient),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if viewOrIAMCalls.Load() != 0 {
			t.Errorf("viewOrIAMCalls = %d, want 0 after mid-table cancel", viewOrIAMCalls.Load())
		}
		var sawTraces404, sawLogsCheck, sawIncomplete bool
		for _, c := range r.Checks {
			switch {
			case c.Category == CategorySchema && c.Name == "traces table" && c.Status == StatusFail && strings.Contains(c.Detail, "table not found"):
				sawTraces404 = true
			case strings.Contains(c.Resource, DefaultLogsTable):
				sawLogsCheck = true
			case c.Name == "validation incomplete" && c.Status == StatusFail:
				sawIncomplete = true
			}
		}
		if !sawTraces404 {
			t.Errorf("missing preserved 404 diagnostic for completed table 1; checks=%+v", r.Checks)
		}
		if sawLogsCheck {
			t.Errorf("unexpected check emitted for unfetched/canceled table 2; checks=%+v", r.Checks)
		}
		if !sawIncomplete || !r.Incomplete {
			t.Errorf("expected incomplete report with validation incomplete check; checks=%+v", r.Checks)
		}
	})

	t.Run("routed_table1_404_preserved_when_table2_cancels", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var tenantBCalls atomic.Int32
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/projects/tenant-b/") {
				tenantBCalls.Add(1)
			}
			switch r.URL.Path {
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/" + DefaultTracesTable:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not found: Table traces","errors":[{"reason":"notFound","message":"Not found: Table traces"}]}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/"+DefaultLogsTable {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		r, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			Signals:        []Signal{SignalTraces, SignalLogs},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema, CategoryViews, CategoryIAM},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithHTTPClient(bqClient),
				option.WithoutAuthentication(),
			},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if tenantBCalls.Load() != 0 {
			t.Errorf("tenantBCalls = %d, want 0", tenantBCalls.Load())
		}
		var sawTraces404, sawLogsCheck, sawIncomplete bool
		for _, c := range r.Checks {
			switch {
			case c.Category == CategorySchema && c.Name == "traces table" && c.Resource == "tenant-a.ds_a."+DefaultTracesTable && c.Status == StatusFail && strings.Contains(c.Detail, "table not found"):
				sawTraces404 = true
			case strings.Contains(c.Resource, DefaultLogsTable):
				sawLogsCheck = true
			case c.Name == "validation incomplete" && c.Status == StatusFail &&
				strings.Contains(c.Detail, "during tenant-a.ds_a") &&
				strings.Contains(c.Detail, "unchecked destinations: tenant-b.ds_b"):
				sawIncomplete = true
			}
		}
		if !sawTraces404 {
			t.Errorf("missing preserved routed 404 diagnostic for completed table 1; checks=%+v", r.Checks)
		}
		if sawLogsCheck {
			t.Errorf("unexpected check emitted for unfetched/canceled routed table 2; checks=%+v", r.Checks)
		}
		if !sawIncomplete {
			t.Errorf("expected incomplete check naming tenant-a.ds_a and tenant-b.ds_b; checks=%+v", r.Checks)
		}
	})
}

func TestRunAutoCreatePreservesDatasetErrWhenTableReadInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var crmCalls atomic.Int32
	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == datasetPath {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":401,"message":"invalid credentials"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(bqSrv.Close)

	crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		crmCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"permissions": []string{}})
	}))
	t.Cleanup(crmSrv.Close)

	bqClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == tablesPath+DefaultTracesTable {
				cancel()
				return nil, context.Canceled
			}
			return bqSrv.Client().Transport.RoundTrip(r)
		}),
	}

	r, err := Run(ctx, Config{
		Project:        testProject,
		Dataset:        testDataset,
		Signals:        []Signal{SignalTraces},
		SkipQuarantine: true,
		AutoCreate:     true,
		Checks:         []Category{CategoryAutoCreate},
		ClientOptions: []option.ClientOption{
			option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
			option.WithHTTPClient(bqClient),
			option.WithoutAuthentication(),
		},
		ResourceManagerClientOptions: []option.ClientOption{
			option.WithEndpoint(crmSrv.URL),
			option.WithoutAuthentication(),
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
	if crmCalls.Load() != 0 {
		t.Errorf("crmCalls = %d, want 0 after table metadata interruption", crmCalls.Load())
	}
	var sawDatasetErr, sawIncomplete bool
	for _, c := range r.Checks {
		if c.Category == CategoryAutoCreate && c.Name == "dataset auto-create metadata" && c.Status == StatusFail &&
			strings.Contains(c.Detail, "credentials were rejected") {
			sawDatasetErr = true
		}
		if c.Name == "validation incomplete" && c.Status == StatusFail {
			sawIncomplete = true
		}
	}
	if !sawDatasetErr {
		t.Fatalf("expected non-interrupted resolved.datasetErr to be preserved before returning on v.interrupted; checks=%+v", r.Checks)
	}
	if !sawIncomplete || !r.Incomplete {
		t.Fatalf("expected incomplete report; checks=%+v", r.Checks)
	}
}

func TestRunRoutedScopedCMEKZeroKeyProjectCancel(t *testing.T) {
	const quarKey = "projects/host-proj/locations/us/keyRings/r/cryptoKeys/q-key"

	t.Run("mid_run_zero_key_target_not_blamed", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/" + DefaultLogsTable:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":404,"message":"not found","errors":[{"reason":"notFound","message":"not found"}]}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		// Cancel right after tenant-a's final schema table read completes.
		// tenant-a has 0 KMS keys (only QuarantineKMSKeys on host-proj is set),
		// so tenant-a is fully complete and must NOT be blamed as "during tenant-a.ds_a".
		bqClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base: bqSrv.Client().Transport,
				should: func(r *http.Request) bool {
					return r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/"+DefaultLogsTable
				},
				cancel: cancel,
			},
		}

		r, err := Run(ctx, Config{
			Project:           "host-proj",
			Dataset:           "quarantine_ds",
			Signals:           []Signal{SignalLogs},
			Checks:            []Category{CategorySchema, CategoryCMEK},
			QuarantineKMSKeys: []string{quarKey},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithHTTPClient(bqClient),
				option.WithoutAuthentication(),
			},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		var incomplete Check
		for _, c := range r.Checks {
			if c.Name == "validation incomplete" {
				incomplete = c
			}
		}
		if strings.Contains(incomplete.Detail, "during tenant-a.ds_a") {
			t.Fatalf("completed 0-key target tenant-a.ds_a was falsely blamed: %+v", incomplete)
		}
		if !strings.Contains(incomplete.Detail, "unchecked destinations: tenant-b.ds_b, host-proj.quarantine_ds") {
			t.Fatalf("expected unchecked destinations listing remaining targets only, got: %+v", incomplete)
		}
	})

	t.Run("final_zero_key_target_before_offload_attributes_to_offload", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var gcsCalls atomic.Int32
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/" + DefaultLogsTable:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":404,"message":"not found","errors":[{"reason":"notFound","message":"not found"}]}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gcsCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": defaultOffloadPermissions})
		}))
		t.Cleanup(gcsSrv.Close)

		bqClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base: bqSrv.Client().Transport,
				should: func(r *http.Request) bool {
					return r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/"+DefaultLogsTable
				},
				cancel: cancel,
			},
		}

		r, err := Run(ctx, Config{
			Project:           "host-proj",
			Dataset:           "quarantine_ds",
			Signals:           []Signal{SignalLogs},
			SkipQuarantine:    true,
			Checks:            []Category{CategorySchema, CategoryCMEK, CategoryOffload},
			QuarantineKMSKeys: []string{quarKey},
			OffloadBucket:     "my-offload-bucket",
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithHTTPClient(bqClient),
				option.WithoutAuthentication(),
			},
			StorageClientOptions: []option.ClientOption{
				option.WithEndpoint(gcsSrv.URL),
				option.WithoutAuthentication(),
			},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if gcsCalls.Load() != 0 {
			t.Errorf("gcsCalls = %d, want 0", gcsCalls.Load())
		}
		var incomplete Check
		for _, c := range r.Checks {
			if c.Name == "validation incomplete" {
				incomplete = c
			}
		}
		if incomplete.Category != CategoryOffload || incomplete.Resource != "my-offload-bucket" {
			t.Fatalf("incomplete check = %+v, want Category=offload Resource=my-offload-bucket", incomplete)
		}
		if strings.Contains(incomplete.Detail, "during tenant-a.ds_a") {
			t.Fatalf("completed 0-key final target falsely blamed: %+v", incomplete)
		}
	})
}

func TestRunOffloadAttributionExplicitSkippedFlag(t *testing.T) {
	const quarKey = "projects/host-proj/locations/us/keyRings/r/cryptoKeys/q-key"

	t.Run("routed_zero_check_completed_targets_then_mid_offload_iam_cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var gcsCalls atomic.Int32
		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gcsCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(gcsSrv.Close)

		gcsClient := &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				gcsCalls.Add(1)
				cancel()
				return nil, context.Canceled
			}),
		}

		// tenant-a.ds_a has 0 KMS keys (only QuarantineKMSKeys set, SkipQuarantine=true),
		// so all non-offload targets complete cleanly with len(allChecks) == 0 before
		// checkOffload cancels mid-doIAMTestPermissions.
		r, err := Run(ctx, Config{
			Project:           "host-proj",
			Dataset:           "quarantine_ds",
			Signals:           []Signal{SignalLogs},
			SkipQuarantine:    true,
			Checks:            []Category{CategoryCMEK, CategoryOffload},
			QuarantineKMSKeys: []string{quarKey},
			OffloadBucket:     "my-offload-bucket",
			StorageClientOptions: []option.ClientOption{
				option.WithEndpoint(gcsSrv.URL),
				option.WithHTTPClient(gcsClient),
				option.WithoutAuthentication(),
			},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if gcsCalls.Load() != 1 {
			t.Errorf("gcsCalls = %d, want 1 (entered doIAMTestPermissions)", gcsCalls.Load())
		}
		if r == nil || !r.Incomplete || r.Summary.Fail != 1 {
			t.Fatalf("report = (incomplete=%v fail=%d), want (true, 1); checks=%+v", r.Incomplete, r.Summary.Fail, r.Checks)
		}
		if r.Checks[0].Name != "validation incomplete" || r.Checks[0].Category != CategoryOffload || r.Checks[0].Resource != "my-offload-bucket" {
			t.Fatalf("incomplete check = %+v, want Category=offload Resource=my-offload-bucket", r.Checks[0])
		}
	})

	t.Run("single_destination_precanceled_schema_and_offload", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema, CategoryOffload},
			OffloadBucket:  "my-offload-bucket",
			ClientOptions:  []option.ClientOption{option.WithEndpoint("http://127.0.0.1:1/bigquery/v2/"), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || !r.Incomplete || r.Summary.Fail != 1 {
			t.Fatalf("report = (incomplete=%v fail=%d), want (true, 1); checks=%+v", r.Incomplete, r.Summary.Fail, r.Checks)
		}
		c := r.Checks[0]
		if c.Category != CategorySchema || c.Resource != testProject+"."+testDataset || !strings.Contains(c.Detail, "offload check skipped") {
			t.Fatalf("precanceled [schema, offload] check = %+v, want Category=schema Resource=%s.%s Detail containing offload check skipped", c, testProject, testDataset)
		}
	})

	t.Run("single_destination_precanceled_offload_only", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		r, err := Run(ctx, Config{
			Project:       testProject,
			Dataset:       testDataset,
			Checks:        []Category{CategoryOffload},
			OffloadBucket: "my-offload-bucket",
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || !r.Incomplete || r.Summary.Fail != 1 {
			t.Fatalf("report = (incomplete=%v fail=%d), want (true, 1); checks=%+v", r.Incomplete, r.Summary.Fail, r.Checks)
		}
		c := r.Checks[0]
		if c.Category != CategoryOffload || c.Resource != "my-offload-bucket" {
			t.Fatalf("precanceled [offload] check = %+v, want Category=offload Resource=my-offload-bucket", c)
		}
	})

	t.Run("single_destination_mid_offload_iam_cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		gcsClient := &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				cancel()
				return nil, context.Canceled
			}),
		}

		r, err := Run(ctx, Config{
			Project:       testProject,
			Dataset:       testDataset,
			Checks:        []Category{CategoryOffload},
			OffloadBucket: "my-offload-bucket",
			StorageClientOptions: []option.ClientOption{
				option.WithEndpoint("http://127.0.0.1:1"),
				option.WithHTTPClient(gcsClient),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || !r.Incomplete || r.Summary.Fail != 1 {
			t.Fatalf("report = (incomplete=%v fail=%d), want (true, 1); checks=%+v", r.Incomplete, r.Summary.Fail, r.Checks)
		}
		c := r.Checks[0]
		if c.Name != "validation incomplete" || c.Category != CategoryOffload || c.Resource != "my-offload-bucket" {
			t.Fatalf("mid-offload cancel check = %+v, want Category=offload Resource=my-offload-bucket", c)
		}
	})
}

type cancelWriteStreamServer struct {
	storagepb.UnimplementedBigQueryWriteServer
	cancel context.CancelFunc
	calls  atomic.Int32
}

func (s *cancelWriteStreamServer) GetWriteStream(_ context.Context, _ *storagepb.GetWriteStreamRequest) (*storagepb.WriteStream, error) {
	s.calls.Add(1)
	s.cancel()
	return nil, status.Error(codes.Canceled, "client canceled")
}

func TestRunCancellationCoverageBranches(t *testing.T) {
	t.Run("checkTVF_routine_metadata_canceled", func(t *testing.T) {
		f := newFake(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var routineCalls atomic.Int32
		hc := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasPrefix(r.URL.Path, routinesPath) {
					routineCalls.Add(1)
					cancel()
					return nil, context.Canceled
				}
				return f.srv.Client().Transport.RoundTrip(r)
			}),
		}

		cfg := f.config()
		cfg.Signals = []Signal{SignalTraces}
		cfg.SkipQuarantine = true
		cfg.Checks = []Category{CategoryViews}
		cfg.ClientOptions = []option.ClientOption{
			option.WithEndpoint(f.srv.URL + "/bigquery/v2/"),
			option.WithHTTPClient(hc),
			option.WithoutAuthentication(),
		}
		r, err := Run(ctx, cfg)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if routineCalls.Load() != 1 {
			t.Errorf("routineCalls = %d, want 1", routineCalls.Load())
		}
		if r == nil || !r.Incomplete || r.Summary.Fail != 1 {
			t.Fatalf("report = (incomplete=%v fail=%d), want (true, 1); checks=%+v", r.Incomplete, r.Summary.Fail, r.Checks)
		}
		for _, c := range r.Checks {
			if c.Status == StatusFail && c.Name != "validation incomplete" {
				t.Errorf("spurious TVF fail check on routine metadata cancel: %+v", c)
			}
		}
	})

	t.Run("checkTVF_dryrun_canceled", func(t *testing.T) {
		f := newFake(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var sawRoutine atomic.Bool
		hc := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasPrefix(r.URL.Path, routinesPath) {
					sawRoutine.Store(true)
					// Return routine exists so checkTVF proceeds to dryRun.
					rec := httptest.NewRecorder()
					rec.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(rec).Encode(map[string]any{
						"routineReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "routineId": "tvf"},
						"routineType":      "TABLE_VALUED_FUNCTION",
					})
					return rec.Result(), nil
				}
				if sawRoutine.Load() && r.URL.Path == jobsPath {
					cancel()
					return nil, context.Canceled
				}
				return f.srv.Client().Transport.RoundTrip(r)
			}),
		}

		cfg := f.config()
		cfg.Signals = []Signal{SignalTraces}
		cfg.SkipQuarantine = true
		cfg.Checks = []Category{CategoryViews}
		cfg.ClientOptions = []option.ClientOption{
			option.WithEndpoint(f.srv.URL + "/bigquery/v2/"),
			option.WithHTTPClient(hc),
			option.WithoutAuthentication(),
		}
		r, err := Run(ctx, cfg)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if !sawRoutine.Load() {
			t.Fatal("expected checkTVF routine metadata request before dryRun cancel")
		}
		if r == nil || !r.Incomplete || r.Summary.Fail != 1 {
			t.Fatalf("report = (incomplete=%v fail=%d), want (true, 1); checks=%+v", r.Incomplete, r.Summary.Fail, r.Checks)
		}
		for _, c := range r.Checks {
			if c.Status == StatusFail && c.Name != "validation incomplete" {
				t.Errorf("spurious TVF fail check on dryRun cancel: %+v", c)
			}
		}
	})

	t.Run("checkStorageWrite_GetWriteStream_canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		grpcSrv := grpc.NewServer()
		stub := &cancelWriteStreamServer{cancel: cancel}
		storagepb.RegisterBigQueryWriteServer(grpcSrv, stub)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = grpcSrv.Serve(lis)
		}()
		t.Cleanup(func() {
			grpcSrv.Stop()
			<-done
		})

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			Checks:         []Category{CategoryStorageWrite},
			ProbeTimeout:   5 * time.Second,
			WriteClientOptions: []option.ClientOption{
				option.WithoutAuthentication(),
				option.WithEndpoint(lis.Addr().String()),
				option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if stub.calls.Load() != 1 {
			t.Errorf("GetWriteStream calls = %d, want 1", stub.calls.Load())
		}
		if r == nil || !r.Incomplete || r.Summary.Fail != 1 {
			t.Fatalf("report = (incomplete=%v fail=%d), want (true, 1); checks=%+v", r.Incomplete, r.Summary.Fail, r.Checks)
		}
		if r.Checks[0].Name != "validation incomplete" {
			t.Fatalf("unexpected spurious check on GetWriteStream cancel: %+v", r.Checks)
		}
	})

	t.Run("checkCMEK_loop_canceled_between_key1_and_key2", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/serviceAccount") {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"email": testBQServiceAcct})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)
		var kmsCalls atomic.Int32
		kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			kmsCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bindings": []map[string]any{{
					"role":    roleKMSEncrypterDecrypter,
					"members": []string{testBQServiceMember},
				}},
			})
		}))
		t.Cleanup(kmsSrv.Close)

		var kmsTransportCalls atomic.Int32
		kmsClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					kmsTransportCalls.Add(1)
					return kmsSrv.Client().Transport.RoundTrip(r)
				}),
				should: func(r *http.Request) bool { return strings.Contains(r.URL.Path, "bq-key") },
				cancel: cancel,
			},
		}

		r, err := Run(ctx, Config{
			Project:          testProject,
			Dataset:          testDataset,
			Checks:           []Category{CategoryCMEK},
			KMSKeys:          []string{testKMSKey1, testKMSKey2},
			ClientOptions:    []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			KMSClientOptions: []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if kmsCalls.Load() != 1 || kmsTransportCalls.Load() != 1 {
			t.Errorf("kmsCalls=%d kmsTransportCalls=%d, want 1 and 1 (key 2 skipped before HTTP call)", kmsCalls.Load(), kmsTransportCalls.Load())
		}
		if r == nil || !r.Incomplete || r.Summary.Pass != 1 || r.Summary.Fail != 1 {
			t.Fatalf("report = (incomplete=%v pass=%d fail=%d), want (true, 1, 1); checks=%+v", r.Incomplete, r.Summary.Pass, r.Summary.Fail, r.Checks)
		}
	})

	t.Run("checkAutoCreate_table_iam_loop_canceled_between_iter1_and_iter2", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var (
			mu           sync.Mutex
			tableIAMHits []string
		)
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == datasetPath:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
			case r.URL.Path == tablesPath+DefaultTracesTable:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": DefaultTracesTable},
					"type":           "TABLE",
				})
			case r.URL.Path == tablesPath+DefaultLogsTable:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": DefaultLogsTable},
					"type":           "TABLE",
				})
			case strings.Contains(r.URL.Path, "testIamPermissions"):
				mu.Lock()
				tableIAMHits = append(tableIAMHits, r.URL.Path)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"permissions": []string{"bigquery.tables.update", "bigquery.tables.createIndex"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"permissions": []string{"bigquery.datasets.create", "bigquery.tables.create", "bigquery.jobs.create"},
			})
		}))
		t.Cleanup(crmSrv.Close)

		var tableIAMTransportHits atomic.Int32
		bqClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if strings.Contains(r.URL.Path, "testIamPermissions") {
						tableIAMTransportHits.Add(1)
					}
					return bqSrv.Client().Transport.RoundTrip(r)
				}),
				should: func(r *http.Request) bool {
					return strings.Contains(r.URL.Path, DefaultTracesTable) && strings.Contains(r.URL.Path, "testIamPermissions")
				},
				cancel: cancel,
			},
		}

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces, SignalLogs},
			SkipQuarantine: true,
			AutoCreate:     true,
			AutoCreatePermissions: []string{
				"bigquery.tables.update",
				"bigquery.tables.createIndex",
			},
			Checks: []Category{CategoryAutoCreate},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithHTTPClient(bqClient),
				option.WithoutAuthentication(),
			},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		mu.Lock()
		hits := len(tableIAMHits)
		mu.Unlock()
		if hits != 1 || tableIAMTransportHits.Load() != 1 {
			t.Errorf("tableIAMHits=%d tableIAMTransportHits=%d, want 1 and 1 (table 2 skipped before RPC)", hits, tableIAMTransportHits.Load())
		}
		var sawTracesPass, sawLogsFail, sawIncomplete bool
		for _, c := range r.Checks {
			if c.Category == CategoryAutoCreate && c.Name == "table auto-create permissions" &&
				c.Resource == testProject+"."+testDataset+"."+DefaultTracesTable && c.Status == StatusPass {
				sawTracesPass = true
			}
			if c.Resource == testProject+"."+testDataset+"."+DefaultLogsTable && c.Status == StatusFail {
				sawLogsFail = true
			}
			if c.Name == "validation incomplete" && c.Status == StatusFail {
				sawIncomplete = true
			}
		}
		if !sawTracesPass {
			t.Errorf("expected table 1 auto-create IAM pass preserved; checks=%+v", r.Checks)
		}
		if sawLogsFail {
			t.Errorf("unexpected fail check for skipped table 2; checks=%+v", r.Checks)
		}
		if !sawIncomplete || !r.Incomplete {
			t.Errorf("expected incomplete report; checks=%+v", r.Checks)
		}
	})
}

func TestRunRoutedZeroWorkTargetCancelAttribution(t *testing.T) {
	newCMEKServers := func(t *testing.T, cancel func()) (bqURL string, kmsURL string, kmsClient *http.Client) {
		t.Helper()
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/serviceAccount") {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"email": "bq-tenant-a@bigquery-encryption.iam.gserviceaccount.com"})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)

		kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bindings": []map[string]any{{
					"role":    roleKMSEncrypterDecrypter,
					"members": []string{"serviceAccount:bq-tenant-a@bigquery-encryption.iam.gserviceaccount.com"},
				}},
			})
		}))
		t.Cleanup(kmsSrv.Close)

		kmsClient = &http.Client{
			Transport: &cancelAfterCloseTransport{
				base:   kmsSrv.Client().Transport,
				should: func(*http.Request) bool { return true },
				cancel: cancel,
			},
		}
		return bqSrv.URL + "/bigquery/v2/", kmsSrv.URL, kmsClient
	}

	assertOffloadOnlyIncomplete := func(t *testing.T, r *Report) {
		t.Helper()
		if r == nil || !r.Incomplete || r.Conforms {
			t.Fatalf("report = %+v, want incomplete non-conformant", r)
		}
		var found *Check
		for i := range r.Checks {
			if r.Checks[i].Name == "validation incomplete" {
				found = &r.Checks[i]
				break
			}
		}
		if found == nil {
			t.Fatalf("missing validation incomplete check; checks=%+v", r.Checks)
		}
		if found.Category != CategoryOffload || found.Resource != "my-offload-bucket" {
			t.Errorf("incomplete check = %+v, want CategoryOffload on my-offload-bucket", *found)
		}
		if strings.Contains(found.Detail, "unchecked destinations") {
			t.Errorf("zero-work target listed in unchecked destinations: %+v", *found)
		}
		if !strings.Contains(found.Detail, "offload check skipped") {
			t.Errorf("expected offload check skipped detail: %+v", *found)
		}
	}

	t.Run("scoped_cmek_zero_key_quarantine_then_offload", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqURL, kmsURL, kmsClient := newCMEKServers(t, cancel)
		var gcsCalls atomic.Int32
		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gcsCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(gcsSrv.Close)

		r, err := Run(ctx, Config{
			Project:              "host-proj",
			Dataset:              "quarantine_ds",
			SkipQuarantine:       false,
			Signals:              []Signal{SignalTraces},
			Checks:               []Category{CategoryCMEK, CategoryOffload},
			KMSKeys:              []string{testKMSKey1},
			SignalKMSKeys:        []string{testKMSKey1},
			OffloadBucket:        "my-offload-bucket",
			ClientOptions:        []option.ClientOption{option.WithEndpoint(bqURL), option.WithoutAuthentication()},
			KMSClientOptions:     []option.ClientOption{option.WithEndpoint(kmsURL), option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
			StorageClientOptions: []option.ClientOption{option.WithEndpoint(gcsSrv.URL), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if gcsCalls.Load() != 0 {
			t.Errorf("gcsCalls = %d, want 0 after cancel", gcsCalls.Load())
		}
		assertOffloadOnlyIncomplete(t, r)
	})

	t.Run("same_project_multi_dataset_cmek_then_offload", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqURL, kmsURL, kmsClient := newCMEKServers(t, cancel)
		var gcsCalls atomic.Int32
		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gcsCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(gcsSrv.Close)

		r, err := Run(ctx, Config{
			Project:              "host-proj",
			Dataset:              "quarantine_ds",
			SkipQuarantine:       true,
			Signals:              []Signal{SignalTraces},
			Checks:               []Category{CategoryCMEK, CategoryOffload},
			KMSKeys:              []string{testKMSKey1},
			OffloadBucket:        "my-offload-bucket",
			ClientOptions:        []option.ClientOption{option.WithEndpoint(bqURL), option.WithoutAuthentication()},
			KMSClientOptions:     []option.ClientOption{option.WithEndpoint(kmsURL), option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
			StorageClientOptions: []option.ClientOption{option.WithEndpoint(gcsSrv.URL), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-a", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if gcsCalls.Load() != 0 {
			t.Errorf("gcsCalls = %d, want 0 after cancel", gcsCalls.Load())
		}
		assertOffloadOnlyIncomplete(t, r)
	})

	t.Run("quarantine_only_views_then_offload", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
			case r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/"+DefaultLogsTable:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a", "tableId": DefaultLogsTable},
					"type":           "TABLE",
				})
			case r.URL.Path == "/bigquery/v2/projects/tenant-a/jobs":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jobReference": map[string]any{"projectId": "tenant-a", "jobId": "dryrun"},
					"status":       map[string]any{"state": "DONE"},
				})
			case strings.HasPrefix(r.URL.Path, "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a", "tableId": "otel_logs_dedup"},
					"type":           "VIEW",
					"view":           map[string]any{"query": "SELECT 1"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		var jobCalls atomic.Int32
		bqClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base: bqSrv.Client().Transport,
				should: func(r *http.Request) bool {
					return r.URL.Path == "/bigquery/v2/projects/tenant-a/jobs" && jobCalls.Add(1) == 2
				},
				cancel: cancel,
			},
		}

		var gcsCalls atomic.Int32
		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gcsCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(gcsSrv.Close)

		r, err := Run(ctx, Config{
			Project:              "host-proj",
			Dataset:              "quarantine_ds",
			SkipQuarantine:       false,
			Signals:              []Signal{SignalLogs},
			Checks:               []Category{CategoryViews, CategoryOffload},
			OffloadBucket:        "my-offload-bucket",
			ClientOptions:        []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			StorageClientOptions: []option.ClientOption{option.WithEndpoint(gcsSrv.URL), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if gcsCalls.Load() != 0 {
			t.Errorf("gcsCalls = %d, want 0 after cancel", gcsCalls.Load())
		}
		assertOffloadOnlyIncomplete(t, r)
	})

	t.Run("precanceled_filters_zero_work_and_deduped_cmek_targets", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		r, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: false,
			Signals:        []Signal{SignalTraces},
			Checks:         []Category{CategoryCMEK},
			KMSKeys:        []string{testKMSKey1},
			SignalKMSKeys:  []string{testKMSKey1},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-a", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || len(r.Checks) != 1 {
			t.Fatalf("report checks = %+v, want single validation incomplete check", r)
		}
		chk := r.Checks[0]
		if chk.Resource != "tenant-a.ds_a" || !strings.Contains(chk.Detail, "unchecked destinations: tenant-a.ds_a") {
			t.Errorf("check = %+v, want Resource=tenant-a.ds_a and unchecked destinations: tenant-a.ds_a", chk)
		}
		if strings.Contains(chk.Detail, "tenant-a.ds_b") || strings.Contains(chk.Detail, "host-proj.quarantine_ds") {
			t.Errorf("zero-work/deduped targets leaked into unchecked destinations: %+v", chk)
		}
	})

	t.Run("interrupted_mid_cmek_filters_same_project_and_zero_key_targets", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.HasSuffix(r.URL.Path, "/projects/tenant-a/serviceAccount") {
					cancel()
					return nil, context.Canceled
				}
				return jsonHTTPResponse(http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "message": "not found"}}), nil
			}),
		}

		r, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: false,
			Signals:        []Signal{SignalTraces},
			Checks:         []Category{CategoryCMEK},
			KMSKeys:        []string{testKMSKey1},
			SignalKMSKeys:  []string{testKMSKey1},
			ClientOptions:  []option.ClientOption{option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-a", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || len(r.Checks) != 1 {
			t.Fatalf("report checks = %+v, want single validation incomplete check", r)
		}
		chk := r.Checks[0]
		if chk.Resource != "tenant-a.ds_a" || !strings.Contains(chk.Detail, "during tenant-a.ds_a") {
			t.Errorf("check = %+v, want Resource=tenant-a.ds_a during tenant-a.ds_a", chk)
		}
		if strings.Contains(chk.Detail, "unchecked destinations") {
			t.Errorf("zero-work/deduped targets leaked into unchecked destinations: %+v", chk)
		}
	})
}

func TestRunAutoCreatePreservesTableMetaErrOnInterrupt(t *testing.T) {
	const (
		datasetPath = "/bigquery/v2/projects/" + testProject + "/datasets/" + testDataset
		tablesPath  = datasetPath + "/tables/"
	)

	assertMetaErrPreserved := func(t *testing.T, r *Report, wantTable string) {
		t.Helper()
		var metaErrCount int
		var sawIncomplete bool
		wantRes := testProject + "." + testDataset + "." + wantTable
		for _, c := range r.Checks {
			if c.Category == CategoryAutoCreate && c.Name == "table auto-create permissions" &&
				c.Resource == wantRes && c.Status == StatusFail &&
				strings.Contains(c.Detail, "credentials were rejected") {
				metaErrCount++
			}
			if c.Name == "validation incomplete" && c.Status == StatusFail {
				sawIncomplete = true
			}
		}
		if metaErrCount != 1 {
			t.Errorf("metaErrCount for %s = %d, want 1; checks=%+v", wantRes, metaErrCount, r.Checks)
		}
		if !sawIncomplete || !r.Incomplete {
			t.Errorf("expected incomplete report; checks=%+v", r.Checks)
		}
	}

	t.Run("table1_401_preserved_when_table2_cancels", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case datasetPath:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
			case tablesPath + DefaultTracesTable:
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": 401, "message": "invalid token"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == tablesPath+DefaultLogsTable {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces, SignalLogs},
			SkipQuarantine: true,
			AutoCreate:     true,
			Checks:         []Category{CategoryAutoCreate},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithHTTPClient(bqClient),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		assertMetaErrPreserved(t, r, DefaultTracesTable)
	})

	t.Run("table1_401_preserved_when_crm_cancels", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case datasetPath:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
			case tablesPath + DefaultTracesTable:
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": 401, "message": "invalid token"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		crmClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				cancel()
				return nil, context.Canceled
			}),
		}

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			AutoCreate:     true,
			Checks:         []Category{CategoryAutoCreate},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithHTTPClient(crmClient),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		assertMetaErrPreserved(t, r, DefaultTracesTable)
	})

	t.Run("table2_401_preserved_when_table1_iam_cancels", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case datasetPath:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
			case tablesPath + DefaultTracesTable:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": DefaultTracesTable},
					"type":           "TABLE",
				})
			case tablesPath + DefaultLogsTable:
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": 401, "message": "invalid token"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"permissions": []string{"bigquery.datasets.create", "bigquery.tables.create", "bigquery.jobs.create"},
			})
		}))
		t.Cleanup(crmSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Path, DefaultTracesTable) && strings.Contains(r.URL.Path, "testIamPermissions") {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces, SignalLogs},
			SkipQuarantine: true,
			AutoCreate:     true,
			Checks:         []Category{CategoryAutoCreate},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithHTTPClient(bqClient),
				option.WithoutAuthentication(),
			},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		assertMetaErrPreserved(t, r, DefaultLogsTable)
	})

	t.Run("table1_401_not_duplicated_when_table2_iam_cancels", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case datasetPath:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
			case tablesPath + DefaultTracesTable:
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": 401, "message": "invalid token"},
				})
			case tablesPath + DefaultLogsTable:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": DefaultLogsTable},
					"type":           "TABLE",
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"permissions": []string{"bigquery.datasets.create", "bigquery.tables.create", "bigquery.jobs.create"},
			})
		}))
		t.Cleanup(crmSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Path, DefaultLogsTable) && strings.Contains(r.URL.Path, "testIamPermissions") {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces, SignalLogs},
			SkipQuarantine: true,
			AutoCreate:     true,
			Checks:         []Category{CategoryAutoCreate},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithHTTPClient(bqClient),
				option.WithoutAuthentication(),
			},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		assertMetaErrPreserved(t, r, DefaultTracesTable)
	})
}

func TestRunIncompleteAttributionOnExpiredNonContextFailure(t *testing.T) {
	t.Run("routed_skip_quarantine_503_on_expired_ctx_does_not_blame_quarantine", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{"code": 503, "message": "backend unavailable"},
			})
		}))
		t.Cleanup(bqSrv.Close)

		r, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalTraces},
			Checks:         []Category{CategorySchema},
			ClientOptions:  []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
		}
		var saw503 bool
		var incompleteChk *Check
		for i := range r.Checks {
			c := &r.Checks[i]
			if c.Category == CategorySchema && c.Status == StatusFail &&
				c.Resource == "tenant-a.ds_a."+DefaultTracesTable && strings.Contains(c.Detail, "backend unavailable") {
				saw503 = true
			}
			if c.Name == "validation incomplete" {
				incompleteChk = c
			}
		}
		if !saw503 {
			t.Errorf("expected surfaced 503 check on tenant-a.ds_a.%s; checks=%+v", DefaultTracesTable, r.Checks)
		}
		if incompleteChk == nil {
			t.Fatalf("expected validation incomplete check; checks=%+v", r.Checks)
		}
		if incompleteChk.Category != CategorySchema || incompleteChk.Resource != "tenant-a.ds_a" {
			t.Errorf("incomplete check = %+v, want CategorySchema on tenant-a.ds_a (never excluded host-proj.quarantine_ds)", *incompleteChk)
		}
	})

	t.Run("routed_two_dests_skip_quarantine_503_on_second_attributes_last_target", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/" + DefaultTracesTable:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
			case "/bigquery/v2/projects/tenant-b/datasets/ds_b":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-b", "datasetId": "ds_b"},
					"location":         "US",
				})
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": 503, "message": "backend unavailable"},
				})
			}
		}))
		t.Cleanup(bqSrv.Close)

		r, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalTraces},
			Checks:         []Category{CategorySchema},
			ClientOptions:  []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
		}
		var incompleteChk *Check
		for i := range r.Checks {
			if r.Checks[i].Name == "validation incomplete" {
				incompleteChk = &r.Checks[i]
				break
			}
		}
		if incompleteChk == nil {
			t.Fatalf("expected validation incomplete check; checks=%+v", r.Checks)
		}
		if incompleteChk.Category != CategorySchema || incompleteChk.Resource != "tenant-b.ds_b" {
			t.Errorf("incomplete check = %+v, want CategorySchema on tenant-b.ds_b", *incompleteChk)
		}
	})

	t.Run("routed_skip_quarantine_precanceled_multi_dest_does_not_blame_quarantine", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		r, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalTraces},
			Checks:         []Category{CategorySchema},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || len(r.Checks) != 1 {
			t.Fatalf("report checks = %+v, want single validation incomplete check", r)
		}
		chk := r.Checks[0]
		if chk.Resource != "tenant-a.ds_a, tenant-b.ds_b" {
			t.Errorf("incomplete check = %+v, want Resource='tenant-a.ds_a, tenant-b.ds_b' (never excluded host-proj.quarantine_ds)", chk)
		}
	})

	t.Run("single_dest_completed_schema_then_offload_503_on_expired_ctx", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/bigquery/v2/projects/" + testProject + "/datasets/" + testDataset:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
			default:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
			}
		}))
		t.Cleanup(bqSrv.Close)

		gcsClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				cancel()
				return jsonHTTPResponse(http.StatusServiceUnavailable, map[string]any{
					"error": map[string]any{"code": 503, "message": "gcs unavailable"},
				}), nil
			}),
		}

		r, err := Run(ctx, Config{
			Project:              testProject,
			Dataset:              testDataset,
			Signals:              []Signal{SignalTraces},
			SkipQuarantine:       true,
			Checks:               []Category{CategorySchema, CategoryOffload},
			OffloadBucket:        "my-offload-bucket",
			ClientOptions:        []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			StorageClientOptions: []option.ClientOption{option.WithHTTPClient(gcsClient), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		var sawOffload503 bool
		var incompleteChk *Check
		for i := range r.Checks {
			c := &r.Checks[i]
			if c.Category == CategoryOffload && c.Name == "bucket permissions" && c.Status == StatusFail && strings.Contains(c.Detail, "gcs unavailable") {
				sawOffload503 = true
			}
			if c.Name == "validation incomplete" {
				incompleteChk = c
			}
		}
		if !sawOffload503 {
			t.Errorf("expected surfaced 503 bucket permissions check; checks=%+v", r.Checks)
		}
		if incompleteChk == nil {
			t.Fatalf("expected validation incomplete check; checks=%+v", r.Checks)
		}
		if incompleteChk.Category != CategoryOffload || incompleteChk.Resource != "my-offload-bucket" {
			t.Errorf("incomplete check = %+v, want CategoryOffload on my-offload-bucket", *incompleteChk)
		}
		if strings.Contains(incompleteChk.Detail, "offload check skipped") {
			t.Errorf("offload ran and surfaced 503; should not claim offload check skipped: %+v", *incompleteChk)
		}
	})

	t.Run("routed_completed_schema_then_offload_503_on_expired_ctx", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
		}))
		t.Cleanup(bqSrv.Close)

		gcsClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				cancel()
				return jsonHTTPResponse(http.StatusServiceUnavailable, map[string]any{
					"error": map[string]any{"code": 503, "message": "gcs unavailable"},
				}), nil
			}),
		}

		r, err := Run(ctx, Config{
			Project:              "host-proj",
			Dataset:              "quarantine_ds",
			SkipQuarantine:       true,
			Signals:              []Signal{SignalTraces},
			Checks:               []Category{CategorySchema, CategoryOffload},
			OffloadBucket:        "my-offload-bucket",
			ClientOptions:        []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			StorageClientOptions: []option.ClientOption{option.WithHTTPClient(gcsClient), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		var sawOffload503 bool
		var incompleteChk *Check
		for i := range r.Checks {
			c := &r.Checks[i]
			if c.Category == CategoryOffload && c.Name == "bucket permissions" && c.Status == StatusFail && strings.Contains(c.Detail, "gcs unavailable") {
				sawOffload503 = true
			}
			if c.Name == "validation incomplete" {
				incompleteChk = c
			}
		}
		if !sawOffload503 {
			t.Errorf("expected surfaced 503 bucket permissions check; checks=%+v", r.Checks)
		}
		if incompleteChk == nil {
			t.Fatalf("expected validation incomplete check; checks=%+v", r.Checks)
		}
		if incompleteChk.Category != CategoryOffload || incompleteChk.Resource != "my-offload-bucket" {
			t.Errorf("incomplete check = %+v, want CategoryOffload on my-offload-bucket", *incompleteChk)
		}
		if strings.Contains(incompleteChk.Detail, "offload check skipped") {
			t.Errorf("offload ran and surfaced 503; should not claim offload check skipped: %+v", *incompleteChk)
		}
	})
}

type multiUnwrapGRPCErr struct {
	code codes.Code
	subs []error
}

func (e *multiUnwrapGRPCErr) Error() string { return "multi-unwrap grpc error" }

func (e *multiUnwrapGRPCErr) GRPCStatus() *status.Status {
	return status.New(e.code, "grpc status")
}

func (e *multiUnwrapGRPCErr) Unwrap() []error { return e.subs }

type uncomparableCauseErr struct {
	msg  string
	tags []string
}

func (e uncomparableCauseErr) Error() string { return e.msg }

type valueWrapCause struct {
	op    string
	inner error
}

func (e valueWrapCause) Error() string { return e.op + ": " + e.inner.Error() }

func (e valueWrapCause) Unwrap() error { return e.inner }

type anyMetaCause struct {
	msg  string
	meta any
}

func (e anyMetaCause) Error() string { return e.msg }

type delegatingIsWrapper struct {
	inner error
}

func (w delegatingIsWrapper) Error() string { return w.inner.Error() }

func (w delegatingIsWrapper) Unwrap() error { return w.inner }

func (w delegatingIsWrapper) Is(target error) bool { return errors.Is(w.inner, target) }

type funcFieldCause struct {
	msg string
	fn  func()
}

func (e funcFieldCause) Error() string { return e.msg }

type cyclicSingleErr struct {
	msg         string
	next        error
	matchTarget error
}

func (e *cyclicSingleErr) Error() string { return e.msg }

func (e *cyclicSingleErr) Unwrap() error { return e.next }

func (e *cyclicSingleErr) Is(target error) bool {
	return e.matchTarget != nil && target == e.matchTarget
}

type cyclicMultiErr struct {
	msg  string
	subs []error
}

func (e *cyclicMultiErr) Error() string { return e.msg }

func (e *cyclicMultiErr) Unwrap() []error { return e.subs }

type cyclicGRPCErr struct {
	msg  string
	code codes.Code
	next error
}

func (e *cyclicGRPCErr) Error() string { return e.msg }

func (e *cyclicGRPCErr) Unwrap() error { return e.next }

func (e *cyclicGRPCErr) GRPCStatus() *status.Status { return status.New(e.code, e.msg) }

func TestIsCtxInterruptedCancelCauseAndMultiUnwrapGRPC(t *testing.T) {
	t.Run("cancel_cause_treated_as_interruption", func(t *testing.T) {
		cause := errors.New("shutdown requested")
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)

		for _, tc := range []struct {
			name string
			err  error
			want bool
		}{
			{name: "bare_cause", err: cause, want: true},
			{name: "wrapped_cause", err: fmt.Errorf("rpc failed: %w", cause), want: true},
			{name: "url_error_cause", err: &url.Error{Op: "Get", URL: "http://127.0.0.1", Err: cause}, want: true},
			{name: "joined_canceled_and_cause", err: errors.Join(context.Canceled, cause), want: true},
			{name: "joined_cause_and_non_ctx_error", err: errors.Join(cause, errors.New("connection refused")), want: false},
			{name: "joined_cause_and_googleapi_503", err: errors.Join(cause, &googleapi.Error{Code: 503, Message: "unavailable"}), want: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := isCtxInterrupted(ctx, tc.err); got != tc.want {
					t.Errorf("isCtxInterrupted(ctx, %v) = %v, want %v", tc.err, got, tc.want)
				}
			})
		}
	})

	t.Run("wrapped_cancel_cause_chain_treated_as_interruption", func(t *testing.T) {
		cause := fmt.Errorf("graceful stop: %w", errors.New("signal term"))
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)

		err := fmt.Errorf("request aborted: %w", cause)
		if !isCtxInterrupted(ctx, err) {
			t.Errorf("isCtxInterrupted(ctx, %v) = false, want true", err)
		}
	})

	t.Run("grpc_status_multi_unwrap_inspects_siblings", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		withNonCtx := &multiUnwrapGRPCErr{
			code: codes.DeadlineExceeded,
			subs: []error{context.DeadlineExceeded, errors.New("connection refused")},
		}
		if isCtxInterrupted(ctx, withNonCtx) {
			t.Errorf("isCtxInterrupted(multiUnwrapGRPCErr with non-ctx sibling) = true, want false")
		}

		ctxOnly := &multiUnwrapGRPCErr{
			code: codes.Canceled,
			subs: []error{context.Canceled},
		}
		if !isCtxInterrupted(ctx, ctxOnly) {
			t.Errorf("isCtxInterrupted(multiUnwrapGRPCErr with ctx-only sibling) = false, want true")
		}
	})

	t.Run("dual_is_unwrap_preserves_transport_and_grpc_unavailable", func(t *testing.T) {
		cause := errors.New("shutdown requested")
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)

		for _, tc := range []struct {
			name string
			err  error
		}{
			{
				name: "net_op_connection_refused",
				err: &customCtxWrapErr{
					ctxErr: cause,
					cause:  &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
				},
			},
			{
				name: "grpc_unavailable",
				err: &customCtxWrapErr{
					ctxErr: cause,
					cause:  status.Error(codes.Unavailable, "upstream down"),
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if isCtxInterrupted(ctx, tc.err) {
					t.Errorf("isCtxInterrupted(ctx, %v) = true, want false (must not swallow underlying failure)", tc.err)
				}
			})
		}
	})

	t.Run("joined_cancel_cause_treated_as_interruption", func(t *testing.T) {
		cause := errors.Join(errors.New("sigterm"), errors.New("drain timeout"))
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)

		for _, tc := range []struct {
			name string
			err  error
			want bool
		}{
			{name: "bare_joined_cause", err: cause, want: true},
			{name: "wrapped_joined_cause", err: fmt.Errorf("request aborted: %w", cause), want: true},
			{name: "joined_cause_plus_non_ctx_error", err: errors.Join(cause, errors.New("connection refused")), want: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := isCtxInterrupted(ctx, tc.err); got != tc.want {
					t.Errorf("isCtxInterrupted(ctx, %v) = %v, want %v", tc.err, got, tc.want)
				}
			})
		}
	})

	t.Run("uncomparable_cancel_cause_treated_as_interruption", func(t *testing.T) {
		cause := uncomparableCauseErr{msg: "shutdown", tags: []string{"sigterm"}}
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)

		for _, tc := range []struct {
			name string
			err  error
			want bool
		}{
			{name: "bare_uncomparable_cause", err: cause, want: true},
			{name: "wrapped_uncomparable_cause", err: fmt.Errorf("rpc aborted: %w", cause), want: true},
			{name: "joined_canceled_and_uncomparable_cause", err: errors.Join(context.Canceled, cause), want: true},
			{name: "joined_uncomparable_cause_and_non_ctx", err: errors.Join(cause, errors.New("connection refused")), want: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := isCtxInterrupted(ctx, tc.err); got != tc.want {
					t.Errorf("isCtxInterrupted(ctx, %v) = %v, want %v", tc.err, got, tc.want)
				}
			})
		}
	})

	t.Run("value_struct_with_uncomparable_interface_field_never_panics", func(t *testing.T) {
		vCause := valueWrapCause{
			op:    "graceful-shutdown",
			inner: uncomparableCauseErr{msg: "drain", tags: []string{"drain"}},
		}
		vDistinct := valueWrapCause{
			op:    "graceful-shutdown",
			inner: uncomparableCauseErr{msg: "drain", tags: []string{"other"}},
		}
		vCtx, vCancel := context.WithCancelCause(context.Background())
		vCancel(vCause)

		for _, tc := range []struct {
			name string
			err  error
			want bool
		}{
			{name: "valueWrap_bare", err: vCause, want: true},
			{name: "valueWrap_wrapped", err: fmt.Errorf("rpc aborted: %w", vCause), want: true},
			{name: "valueWrap_joined_canceled", err: errors.Join(context.Canceled, vCause), want: true},
			{name: "valueWrap_joined_non_ctx", err: errors.Join(vCause, errors.New("connection refused")), want: false},
			{name: "valueWrap_distinct_value", err: vDistinct, want: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := isCtxInterrupted(vCtx, tc.err); got != tc.want {
					t.Errorf("isCtxInterrupted(vCtx, %v) = %v, want %v", tc.err, got, tc.want)
				}
			})
		}

		mCause := anyMetaCause{msg: "shutdown", meta: map[string]string{"k": "v"}}
		mDistinct := anyMetaCause{msg: "shutdown", meta: map[string]string{"k": "other"}}
		mCtx, mCancel := context.WithCancelCause(context.Background())
		mCancel(mCause)

		for _, tc := range []struct {
			name string
			err  error
			want bool
		}{
			{name: "anyMeta_bare", err: mCause, want: true},
			{name: "anyMeta_wrapped", err: fmt.Errorf("rpc aborted: %w", mCause), want: true},
			{name: "anyMeta_joined_canceled", err: errors.Join(context.Canceled, mCause), want: true},
			{name: "anyMeta_joined_non_ctx", err: errors.Join(mCause, errors.New("connection refused")), want: false},
			{name: "anyMeta_distinct_value", err: mDistinct, want: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := isCtxInterrupted(mCtx, tc.err); got != tc.want {
					t.Errorf("isCtxInterrupted(mCtx, %v) = %v, want %v", tc.err, got, tc.want)
				}
			})
		}
	})

	t.Run("end_to_end_run_with_value_struct_uncomparable_cancel_cause_never_panics", func(t *testing.T) {
		vCause := valueWrapCause{
			op:    "graceful-shutdown",
			inner: uncomparableCauseErr{msg: "drain", tags: []string{"drain"}},
		}
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)

		var gcsCalls atomic.Int32
		gcsClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				gcsCalls.Add(1)
				cancel(vCause)
				return nil, vCause
			}),
		}

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			Checks:         []Category{CategoryOffload},
			OffloadBucket:  "my-offload-bucket",
			StorageClientOptions: []option.ClientOption{
				option.WithEndpoint("http://127.0.0.1"),
				option.WithHTTPClient(gcsClient),
				option.WithoutAuthentication(),
			},
		})
		if gcsCalls.Load() != 1 {
			t.Errorf("gcsCalls = %d, want 1", gcsCalls.Load())
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || !r.Incomplete || r.Conforms || len(r.Checks) != 1 ||
			r.Checks[0].Name != "validation incomplete" ||
			r.Checks[0].Category != CategoryOffload ||
			r.Checks[0].Resource != "my-offload-bucket" {
			t.Fatalf("Run() report = %+v, want incomplete report with single offload validation incomplete check", r)
		}
	})

	t.Run("delegating_is_wrapper_with_uncomparable_cancel_cause_never_panics", func(t *testing.T) {
		vCause := valueWrapCause{
			op:    "graceful-shutdown",
			inner: uncomparableCauseErr{msg: "drain", tags: []string{"drain"}},
		}
		vCtx, vCancel := context.WithCancelCause(context.Background())
		vCancel(vCause)

		for _, tc := range []struct {
			name string
			err  error
			want bool
		}{
			{
				name: "delegating_wrapper_matching_value_struct_cause",
				err:  delegatingIsWrapper{inner: vCause},
				want: true,
			},
			{
				name: "delegating_wrapper_wrapping_distinct_error",
				err:  delegatingIsWrapper{inner: errors.New("connection refused")},
				want: false,
			},
			{
				name: "delegating_wrapper_joined_with_probe_error",
				err:  errors.Join(delegatingIsWrapper{inner: vCause}, errors.New("connection refused")),
				want: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := isCtxInterrupted(vCtx, tc.err); got != tc.want {
					t.Errorf("isCtxInterrupted(vCtx, %v) = %v, want %v", tc.err, got, tc.want)
				}
			})
		}
	})

	t.Run("value_struct_func_field_cancel_cause_unit_and_e2e", func(t *testing.T) {
		makeClosure := func(id int) func() {
			return func() { _ = id }
		}
		fCause := funcFieldCause{msg: "shutdown", fn: makeClosure(1)}
		fDistinctClosure := funcFieldCause{msg: "shutdown", fn: makeClosure(2)}
		fDistinctMsg := funcFieldCause{msg: "other", fn: fCause.fn}
		fNilFn := funcFieldCause{msg: "shutdown", fn: nil}

		fCtx, fCancel := context.WithCancelCause(context.Background())
		fCancel(fCause)

		for _, tc := range []struct {
			name string
			err  error
			want bool
		}{
			{name: "bare_copy", err: fCause, want: true},
			{name: "context_cause_same_box", err: context.Cause(fCtx), want: true},
			{name: "wrapped_copy", err: fmt.Errorf("rpc aborted: %w", fCause), want: true},
			{name: "url_wrapped_copy", err: &url.Error{Op: "Post", URL: "http://127.0.0.1", Err: fCause}, want: true},
			{name: "joined_canceled", err: errors.Join(context.Canceled, fCause), want: true},
			{name: "joined_non_ctx", err: errors.Join(fCause, errors.New("connection refused")), want: false},
			{name: "distinct_closure_same_code_pc", err: fDistinctClosure, want: false},
			{name: "distinct_msg_same_closure", err: fDistinctMsg, want: false},
			{name: "nil_func_vs_non_nil", err: fNilFn, want: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := isCtxInterrupted(fCtx, tc.err); got != tc.want {
					t.Errorf("isCtxInterrupted(fCtx, %v) = %v, want %v", tc.err, got, tc.want)
				}
			})
		}

		t.Run("e2e_offload_short_circuits_cleanly", func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)

			var gcsCalls atomic.Int32
			gcsClient := &http.Client{
				Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					gcsCalls.Add(1)
					cancel(fCause)
					return nil, fCause
				}),
			}

			r, err := Run(ctx, Config{
				Project:        testProject,
				Dataset:        testDataset,
				Signals:        []Signal{SignalTraces},
				SkipQuarantine: true,
				Checks:         []Category{CategoryOffload},
				OffloadBucket:  "my-offload-bucket",
				StorageClientOptions: []option.ClientOption{
					option.WithEndpoint("http://127.0.0.1"),
					option.WithHTTPClient(gcsClient),
					option.WithoutAuthentication(),
				},
			})
			if gcsCalls.Load() != 1 {
				t.Errorf("gcsCalls = %d, want 1", gcsCalls.Load())
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Run() error = %v, want context.Canceled", err)
			}
			if r == nil || !r.Incomplete || r.Conforms || len(r.Checks) != 1 ||
				r.Checks[0].Name != "validation incomplete" ||
				r.Checks[0].Category != CategoryOffload ||
				r.Checks[0].Resource != "my-offload-bucket" {
				t.Fatalf("Run() report = %+v, want incomplete report with single offload validation incomplete check", r)
			}
		})
	})

	t.Run("cyclic_unwrap_graphs_terminate_without_stack_overflow", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		cSingle := &cyclicSingleErr{msg: "cyclic-single"}
		cSingle.next = cSingle

		cMulti := &cyclicMultiErr{msg: "cyclic-multi"}
		cMulti.subs = []error{cMulti, cMulti}

		cCanceled := &cyclicSingleErr{msg: "cyclic-canceled", matchTarget: context.Canceled}
		cCanceled.next = cCanceled

		cGRPC := &cyclicGRPCErr{msg: "cyclic-grpc", code: codes.Canceled}
		cGRPC.next = cGRPC

		customCtx, customCancel := context.WithCancelCause(context.Background())
		customCancel(errors.New("custom shutdown"))

		for _, tc := range []struct {
			name string
			ctx  context.Context
			err  error
			want bool
		}{
			{name: "cyclic_single_non_ctx", ctx: ctx, err: cSingle, want: false},
			{name: "cyclic_multi_binary_non_ctx", ctx: ctx, err: cMulti, want: false},
			{name: "cyclic_single_with_custom_cause", ctx: customCtx, err: cSingle, want: false},
			{name: "cyclic_multi_with_custom_cause", ctx: customCtx, err: cMulti, want: false},
			{name: "cyclic_single_matching_canceled", ctx: ctx, err: cCanceled, want: true},
			{name: "cyclic_grpc_canceled", ctx: ctx, err: cGRPC, want: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := isCtxInterrupted(tc.ctx, tc.err); got != tc.want {
					t.Errorf("isCtxInterrupted(%s) = %v, want %v", tc.name, got, tc.want)
				}
			})
		}
	})

	t.Run("structured_api_and_grpc_cancel_causes_recognized_without_masking_probe_errors", func(t *testing.T) {
		gCause := &googleapi.Error{Code: http.StatusServiceUnavailable, Message: "sibling failed"}
		gCtx, gCancel := context.WithCancelCause(context.Background())
		gCancel(gCause)

		for _, tc := range []struct {
			name string
			err  error
			want bool
		}{
			{
				name: "url_wrapped_googleapi_cancel_cause",
				err:  &url.Error{Op: "Get", URL: "http://127.0.0.1", Err: gCause},
				want: true,
			},
			{
				name: "url_wrapped_distinct_googleapi_probe_error",
				err:  &url.Error{Op: "Get", URL: "http://127.0.0.1", Err: &googleapi.Error{Code: http.StatusServiceUnavailable, Message: "probe failed"}},
				want: false,
			},
			{
				name: "joined_googleapi_cause_and_distinct_probe_error",
				err:  errors.Join(gCause, &googleapi.Error{Code: http.StatusServiceUnavailable, Message: "real probe"}),
				want: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := isCtxInterrupted(gCtx, tc.err); got != tc.want {
					t.Errorf("isCtxInterrupted(gCtx, %v) = %v, want %v", tc.err, got, tc.want)
				}
			})
		}

		sCause := status.Error(codes.Aborted, "sibling aborted")
		sCtx, sCancel := context.WithCancelCause(context.Background())
		sCancel(sCause)

		for _, tc := range []struct {
			name string
			err  error
			want bool
		}{
			{
				name: "url_wrapped_grpc_aborted_cancel_cause",
				err:  &url.Error{Op: "Get", URL: "http://127.0.0.1", Err: sCause},
				want: true,
			},
			{
				name: "url_wrapped_distinct_grpc_aborted_probe_error",
				err:  &url.Error{Op: "Get", URL: "http://127.0.0.1", Err: status.Error(codes.Aborted, "probe aborted")},
				want: false,
			},
			{
				name: "joined_grpc_cause_and_unavailable_probe_error",
				err:  errors.Join(sCause, status.Error(codes.Unavailable, "real probe")),
				want: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := isCtxInterrupted(sCtx, tc.err); got != tc.want {
					t.Errorf("isCtxInterrupted(sCtx, %v) = %v, want %v", tc.err, got, tc.want)
				}
			})
		}

		stdCtx, stdCancel := context.WithCancel(context.Background())
		stdCancel()
		if isCtxInterrupted(stdCtx, &url.Error{Op: "Get", URL: "http://127.0.0.1", Err: &googleapi.Error{Code: http.StatusServiceUnavailable, Message: "probe failed"}}) {
			t.Errorf("isCtxInterrupted(stdCtx, url-wrapped googleapi 503) = true, want false")
		}
		t.Run("googleapi_error_wrapping_deadline_exceeded_preserved", func(t *testing.T) {
			gerr := &googleapi.Error{Code: http.StatusGatewayTimeout, Message: "gateway timeout"}
			gerr.Wrap(status.Error(codes.DeadlineExceeded, "upstream deadline"))
			if isCtxInterrupted(stdCtx, gerr) {
				t.Errorf("isCtxInterrupted(stdCtx, %v) = true, want false (server-returned googleapi.Error wrapping gRPC DeadlineExceeded is a probe error)", gerr)
			}
		})
	})
}

func TestRunAutoCreatePreservesCompletedCRMErrorWhenTableIAMCancels(t *testing.T) {
	const (
		datasetPath = "/bigquery/v2/projects/" + testProject + "/datasets/" + testDataset
		tablesPath  = datasetPath + "/tables/"
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case datasetPath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
				"location":         "US",
			})
		case tablesPath + DefaultTracesTable:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": DefaultTracesTable},
				"type":           "TABLE",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(bqSrv.Close)

	crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{"code": 503, "message": "crm backend unavailable"},
		})
	}))
	t.Cleanup(crmSrv.Close)

	bqClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, DefaultTracesTable) && strings.Contains(r.URL.Path, "testIamPermissions") {
				cancel()
				return nil, context.Canceled
			}
			return bqSrv.Client().Transport.RoundTrip(r)
		}),
	}

	r, err := Run(ctx, Config{
		Project:               testProject,
		Dataset:               testDataset,
		Signals:               []Signal{SignalTraces},
		SkipQuarantine:        true,
		AutoCreate:            true,
		AutoCreatePermissions: []string{permTablesCreate, permTablesUpdate},
		Checks:                []Category{CategoryAutoCreate},
		ClientOptions: []option.ClientOption{
			option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
			option.WithHTTPClient(bqClient),
			option.WithoutAuthentication(),
		},
		ResourceManagerClientOptions: []option.ClientOption{
			option.WithEndpoint(crmSrv.URL),
			option.WithoutAuthentication(),
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
	var datasetFailCount, tableFailCount, incompleteCount int
	for _, c := range r.Checks {
		switch {
		case c.Category == CategoryAutoCreate && c.Name == "dataset auto-create permissions" &&
			c.Status == StatusFail && strings.Contains(c.Detail, "crm backend unavailable"):
			datasetFailCount++
		case c.Category == CategoryAutoCreate && c.Name == "table auto-create permissions" && c.Status == StatusFail:
			tableFailCount++
		case c.Name == "validation incomplete" && c.Status == StatusFail:
			incompleteCount++
		}
	}
	if datasetFailCount != 1 {
		t.Errorf("datasetFailCount = %d, want 1 (completed CRM 503 preserved); checks=%+v", datasetFailCount, r.Checks)
	}
	if tableFailCount != 0 {
		t.Errorf("tableFailCount = %d, want 0 (canceled table IAM RPC must not emit failure); checks=%+v", tableFailCount, r.Checks)
	}
	if incompleteCount != 1 || !r.Incomplete {
		t.Errorf("incompleteCount = %d incomplete = %v, want 1 and true; checks=%+v", incompleteCount, r.Incomplete, r.Checks)
	}
}

func TestRunAutoCreateNormalExitPreservesProjectTableDatasetOrder(t *testing.T) {
	const (
		datasetPath = "/bigquery/v2/projects/" + testProject + "/datasets/" + testDataset
		tablesPath  = datasetPath + "/tables/"
	)

	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case datasetPath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
				"location":         "US",
			})
		case tablesPath + DefaultTracesTable:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": DefaultTracesTable},
				"type":           "TABLE",
			})
		case tablesPath + DefaultTracesTable + ":testIamPermissions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"permissions": []string{permTablesUpdate},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(bqSrv.Close)

	crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"permissions": []string{permDatasetsCreate, permTablesCreate},
		})
	}))
	t.Cleanup(crmSrv.Close)

	r, err := Run(context.Background(), Config{
		Project:               testProject,
		Dataset:               testDataset,
		Signals:               []Signal{SignalTraces},
		SkipQuarantine:        true,
		AutoCreate:            true,
		AutoCreatePermissions: []string{permDatasetsCreate, permTablesCreate, permTablesUpdate},
		Checks:                []Category{CategoryAutoCreate},
		ClientOptions: []option.ClientOption{
			option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
			option.WithoutAuthentication(),
		},
		ResourceManagerClientOptions: []option.ClientOption{
			option.WithEndpoint(crmSrv.URL),
			option.WithoutAuthentication(),
		},
	})
	if err != nil {
		t.Fatalf("Run() error = %v, want nil", err)
	}
	var names []string
	for _, c := range r.Checks {
		if c.Category == CategoryAutoCreate {
			names = append(names, c.Name)
		}
	}
	want := []string{
		"project auto-create permissions",
		"table auto-create permissions",
		"dataset auto-create permissions",
	}
	if strings.Join(names, " -> ") != strings.Join(want, " -> ") {
		t.Fatalf("auto_create check order = %v, want %v; checks=%+v", names, want, r.Checks)
	}
}

func TestRunAutoCreatePreservesTableCRMResultWhenQuarantineTableIAMCancels(t *testing.T) {
	const (
		datasetPath = "/bigquery/v2/projects/" + testProject + "/datasets/" + testDataset
		tablesPath  = datasetPath + "/tables/"
	)

	t.Run("missing_table_update_and_granted_tables_create_preserved_when_quarantine_cancels", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case datasetPath:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
			case tablesPath + DefaultQuarantineTable:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": DefaultQuarantineTable},
					"type":           "TABLE",
				})
			default:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
			}
		}))
		t.Cleanup(bqSrv.Close)

		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"permissions": []string{permTablesCreate},
			})
		}))
		t.Cleanup(crmSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Path, DefaultQuarantineTable) && strings.Contains(r.URL.Path, "testIamPermissions") {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		r, err := Run(ctx, Config{
			Project:               testProject,
			Dataset:               testDataset,
			Signals:               []Signal{SignalTraces},
			SkipQuarantine:        false,
			AutoCreate:            true,
			AutoCreatePermissions: []string{permTablesCreate, permTablesUpdate},
			Checks:                []Category{CategoryAutoCreate},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithHTTPClient(bqClient),
				option.WithoutAuthentication(),
			},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		var (
			tableIdx, datasetIdx = -1, -1
			sawTableWarnOrFail   bool
			sawDatasetPass       bool
			sawIncomplete        bool
		)
		for i, c := range r.Checks {
			switch {
			case c.Category == CategoryAutoCreate && c.Name == "table auto-create permissions":
				tableIdx = i
				if c.Status == StatusWarn && strings.Contains(c.Detail, permTablesUpdate) {
					sawTableWarnOrFail = true
				}
			case c.Category == CategoryAutoCreate && c.Name == "dataset auto-create permissions":
				datasetIdx = i
				if c.Status == StatusPass {
					sawDatasetPass = true
				}
			case c.Name == "validation incomplete" && c.Status == StatusFail:
				sawIncomplete = true
			}
		}
		if !sawTableWarnOrFail || !sawDatasetPass || !sawIncomplete {
			t.Fatalf("expected table warn (missing %s) + dataset pass + incomplete; checks=%+v", permTablesUpdate, r.Checks)
		}
		if tableIdx >= datasetIdx {
			t.Errorf("check order tableIdx=%d datasetIdx=%d, want table before dataset; checks=%+v", tableIdx, datasetIdx, r.Checks)
		}
	})

	t.Run("crm_503_table_auto_create_preserved_when_quarantine_cancels", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case datasetPath:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
			case tablesPath + DefaultQuarantineTable:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": DefaultQuarantineTable},
					"type":           "TABLE",
				})
			default:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
			}
		}))
		t.Cleanup(bqSrv.Close)

		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{"code": 503, "message": "crm backend unavailable"},
			})
		}))
		t.Cleanup(crmSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Path, DefaultQuarantineTable) && strings.Contains(r.URL.Path, "testIamPermissions") {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		r, err := Run(ctx, Config{
			Project:               testProject,
			Dataset:               testDataset,
			Signals:               []Signal{SignalTraces},
			SkipQuarantine:        false,
			AutoCreate:            true,
			AutoCreatePermissions: []string{permTablesUpdate},
			Checks:                []Category{CategoryAutoCreate},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithHTTPClient(bqClient),
				option.WithoutAuthentication(),
			},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		var sawTable503, sawIncomplete bool
		for _, c := range r.Checks {
			if c.Category == CategoryAutoCreate && c.Name == "table auto-create permissions" &&
				c.Status == StatusFail && strings.Contains(c.Detail, "crm backend unavailable") {
				sawTable503 = true
			}
			if c.Name == "validation incomplete" && c.Status == StatusFail {
				sawIncomplete = true
			}
		}
		if !sawTable503 || !sawIncomplete {
			t.Fatalf("expected table auto-create 503 fail + validation incomplete; checks=%+v", r.Checks)
		}
	})

	t.Run("primary_signal_table_cancel_does_not_emit_before_table_exists_fallback", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case datasetPath:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
			case tablesPath + DefaultTracesTable:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": DefaultTracesTable},
					"type":           "TABLE",
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": []string{}})
		}))
		t.Cleanup(crmSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Path, DefaultTracesTable) && strings.Contains(r.URL.Path, "testIamPermissions") {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		r, err := Run(ctx, Config{
			Project:               testProject,
			Dataset:               testDataset,
			Signals:               []Signal{SignalTraces},
			SkipQuarantine:        true,
			AutoCreate:            true,
			AutoCreatePermissions: []string{permTablesUpdate},
			Checks:                []Category{CategoryAutoCreate},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
				option.WithHTTPClient(bqClient),
				option.WithoutAuthentication(),
			},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		for _, c := range r.Checks {
			if c.Name == "table auto-create permissions" {
				t.Fatalf("unexpected table auto-create fallback check when primary signal table IAM was interrupted: %+v", c)
			}
		}
		if r == nil || !r.Incomplete {
			t.Fatalf("expected incomplete report; r=%+v", r)
		}
	})
}

func TestRunRoutedIncompleteResourceNeverBlamesZeroWorkQuarantine(t *testing.T) {
	t.Run("precanceled_views_two_routed_targets_does_not_blame_quarantine", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		r, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: false,
			Signals:        []Signal{SignalLogs},
			Checks:         []Category{CategoryViews},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || len(r.Checks) != 1 {
			t.Fatalf("report = %+v, want single validation incomplete check", r)
		}
		chk := r.Checks[0]
		if chk.Resource != "tenant-a.ds_a, tenant-b.ds_b" {
			t.Errorf("Resource = %q, want %q (must not blame host-proj.quarantine_ds)", chk.Resource, "tenant-a.ds_a, tenant-b.ds_b")
		}
		if !strings.Contains(chk.Detail, "unchecked destinations: tenant-a.ds_a, tenant-b.ds_b") {
			t.Errorf("Detail = %q, want unchecked destinations: tenant-a.ds_a, tenant-b.ds_b", chk.Detail)
		}
	})

	t.Run("mid_run_cancel_views_and_offload_attributes_interrupted_target", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/"+DefaultLogsTable {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		r, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: false,
			Signals:        []Signal{SignalLogs},
			Checks:         []Category{CategoryViews, CategoryOffload},
			OffloadBucket:  "my-offload-bucket",
			ClientOptions:  []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		var incompleteChk *Check
		for i := range r.Checks {
			if r.Checks[i].Name == "validation incomplete" {
				incompleteChk = &r.Checks[i]
				break
			}
		}
		if incompleteChk == nil {
			t.Fatalf("expected validation incomplete check; checks=%+v", r.Checks)
		}
		if incompleteChk.Category != CategoryViews || incompleteChk.Resource != "tenant-a.ds_a" {
			t.Errorf("incomplete check = %+v, want CategoryViews on tenant-a.ds_a (must not blame host-proj.quarantine_ds)", *incompleteChk)
		}
		if !strings.Contains(incompleteChk.Detail, "during tenant-a.ds_a") ||
			!strings.Contains(incompleteChk.Detail, "unchecked destinations: tenant-b.ds_b") ||
			!strings.Contains(incompleteChk.Detail, "offload check skipped") {
			t.Errorf("Detail = %q, want during tenant-a.ds_a, unchecked destinations: tenant-b.ds_b, and offload check skipped", incompleteChk.Detail)
		}
	})

	t.Run("cancel_between_routed_targets_attributes_unchecked_not_finished_target", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a" {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)

		bqClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base: bqSrv.Client().Transport,
				should: func(r *http.Request) bool {
					return r.URL.Path == "/bigquery/v2/projects/tenant-a/datasets/ds_a"
				},
				cancel: cancel,
			},
		}

		r, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: false,
			Signals:        []Signal{SignalLogs},
			Checks:         []Category{CategoryViews},
			ClientOptions:  []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		var incompleteChk *Check
		for i := range r.Checks {
			if r.Checks[i].Name == "validation incomplete" {
				incompleteChk = &r.Checks[i]
				break
			}
		}
		if incompleteChk == nil {
			t.Fatalf("expected validation incomplete check; checks=%+v", r.Checks)
		}
		if incompleteChk.Category != CategoryViews || incompleteChk.Resource != "tenant-b.ds_b" {
			t.Errorf("incomplete check = %+v, want CategoryViews on tenant-b.ds_b", *incompleteChk)
		}
		if !strings.Contains(incompleteChk.Detail, "unchecked destinations: tenant-b.ds_b") {
			t.Errorf("Detail = %q, want unchecked destinations: tenant-b.ds_b", incompleteChk.Detail)
		}
	})
}

func TestRunRoutedAutoCreateEmptyQuarantinePerms(t *testing.T) {
	t.Run("cancel_before_offload_does_not_leak_quarantine_into_unchecked", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var hostBQHits atomic.Int32
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/projects/host-proj/") {
				hostBQHits.Add(1)
			}
			switch r.URL.Path {
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
			default:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
			}
		}))
		t.Cleanup(bqSrv.Close)

		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"permissions": []string{permJobsCreate},
			})
		}))
		t.Cleanup(crmSrv.Close)

		crmClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base:   crmSrv.Client().Transport,
				should: func(*http.Request) bool { return true },
				cancel: cancel,
			},
		}

		var gcsCalls atomic.Int32
		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gcsCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(gcsSrv.Close)

		r, err := Run(ctx, Config{
			Project:               "host-proj",
			Dataset:               "quarantine_ds",
			SkipQuarantine:        false,
			Signals:               []Signal{SignalTraces},
			AutoCreate:            true,
			AutoCreatePermissions: []string{permJobsCreate},
			Checks:                []Category{CategoryAutoCreate, CategoryOffload},
			OffloadBucket:         "my-offload-bucket",
			ClientOptions:         []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithHTTPClient(crmClient),
				option.WithoutAuthentication(),
			},
			StorageClientOptions: []option.ClientOption{option.WithEndpoint(gcsSrv.URL), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if gcsCalls.Load() != 0 {
			t.Errorf("gcsCalls = %d, want 0", gcsCalls.Load())
		}
		if hostBQHits.Load() != 0 {
			t.Errorf("hostBQHits = %d, want 0 (quarantine target has no auto-create work)", hostBQHits.Load())
		}
		var incompleteChk *Check
		for i := range r.Checks {
			if r.Checks[i].Name == "validation incomplete" {
				incompleteChk = &r.Checks[i]
				break
			}
		}
		if incompleteChk == nil {
			t.Fatalf("expected validation incomplete check; checks=%+v", r.Checks)
		}
		if incompleteChk.Category != CategoryOffload || incompleteChk.Resource != "my-offload-bucket" {
			t.Errorf("incomplete check = %+v, want CategoryOffload on my-offload-bucket", *incompleteChk)
		}
		if strings.Contains(incompleteChk.Detail, "unchecked destinations") || strings.Contains(incompleteChk.Detail, "host-proj.quarantine_ds") {
			t.Errorf("empty-work quarantine target leaked into detail: %+v", *incompleteChk)
		}
	})

	t.Run("non_canceled_run_issues_zero_quarantine_metadata_rpcs", func(t *testing.T) {
		var hostBQHits atomic.Int32
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/projects/host-proj/") {
				hostBQHits.Add(1)
			}
			switch r.URL.Path {
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
			default:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
			}
		}))
		t.Cleanup(bqSrv.Close)

		crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"permissions": []string{permJobsCreate},
			})
		}))
		t.Cleanup(crmSrv.Close)

		r, err := Run(context.Background(), Config{
			Project:               "host-proj",
			Dataset:               "quarantine_ds",
			SkipQuarantine:        false,
			Signals:               []Signal{SignalTraces},
			AutoCreate:            true,
			AutoCreatePermissions: []string{permJobsCreate},
			Checks:                []Category{CategoryAutoCreate},
			ClientOptions:         []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{
				option.WithEndpoint(crmSrv.URL),
				option.WithoutAuthentication(),
			},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if !r.Conforms {
			t.Fatalf("expected conformant report; checks=%+v", r.Checks)
		}
		if hostBQHits.Load() != 0 {
			t.Errorf("hostBQHits = %d, want 0 (quarantine target has no auto-create perms to probe)", hostBQHits.Load())
		}
	})

	t.Run("direct_checkAutoCreate_empty_quarantine_perms_skips_metadata_rpcs", func(t *testing.T) {
		var bqHits atomic.Int32
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			bqHits.Add(1)
			http.NotFound(w, nil)
		}))
		t.Cleanup(bqSrv.Close)

		v := &validator{
			cfg: Config{
				Project:               "host-proj",
				Dataset:               "quarantine_ds",
				AutoCreate:            true,
				AutoCreatePermissions: []string{permJobsCreate},
				ClientOptions:         []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			},
			quarantineOnly: true,
			dedupViewsOnly: true,
			checks:         map[Category][]Check{},
		}
		v.checkAutoCreate(context.Background())
		if bqHits.Load() != 0 {
			t.Errorf("bqHits = %d, want 0 when quarantine-only auto-create has no effective perms", bqHits.Load())
		}
	})
}

func TestRunPreCanceledContextSkipsBigQueryClientCreation(t *testing.T) {
	t.Run("single_destination_precanceled_skips_client_and_returns_report", func(t *testing.T) {
		orig := newBigQueryClient
		var clientCalls atomic.Int32
		newBigQueryClient = func(ctx context.Context, _ string, _ ...option.ClientOption) (*bq.Client, error) {
			clientCalls.Add(1)
			return nil, fmt.Errorf("unexpected client creation: %w", ctx.Err())
		}
		t.Cleanup(func() { newBigQueryClient = orig })

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema},
		})
		if clientCalls.Load() != 0 {
			t.Errorf("newBigQueryClient calls = %d, want 0 for pre-canceled ctx", clientCalls.Load())
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || !r.Incomplete || r.Conforms || len(r.Checks) != 1 || r.Checks[0].Name != "validation incomplete" {
			t.Fatalf("Run() report = %+v, want incomplete report with single validation incomplete check", r)
		}
	})

	t.Run("routed_precanceled_skips_client_and_returns_report", func(t *testing.T) {
		orig := newBigQueryClient
		var clientCalls atomic.Int32
		newBigQueryClient = func(ctx context.Context, _ string, _ ...option.ClientOption) (*bq.Client, error) {
			clientCalls.Add(1)
			return nil, fmt.Errorf("unexpected client creation: %w", ctx.Err())
		}
		t.Cleanup(func() { newBigQueryClient = orig })

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		r, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalTraces},
			Checks:         []Category{CategorySchema, CategoryOffload},
			OffloadBucket:  "my-offload-bucket",
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if clientCalls.Load() != 0 {
			t.Errorf("newBigQueryClient calls = %d, want 0 for pre-canceled ctx", clientCalls.Load())
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || !r.Incomplete || r.Conforms || len(r.Checks) != 1 {
			t.Fatalf("Run() report = %+v, want incomplete report with single validation incomplete check", r)
		}
		chk := r.Checks[0]
		if chk.Category != CategorySchema || chk.Resource != "tenant-a.ds_a, tenant-b.ds_b" ||
			!strings.Contains(chk.Detail, "unchecked destinations: tenant-a.ds_a, tenant-b.ds_b") ||
			!strings.Contains(chk.Detail, "offload check skipped") {
			t.Errorf("incomplete check = %+v, want CategorySchema on tenant-a.ds_a, tenant-b.ds_b with unchecked destinations and offload skipped", chk)
		}
	})

	t.Run("single_destination_inflight_client_cancel_returns_incomplete_report", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		orig := newBigQueryClient
		var clientCalls atomic.Int32
		newBigQueryClient = func(callCtx context.Context, _ string, _ ...option.ClientOption) (*bq.Client, error) {
			clientCalls.Add(1)
			cancel()
			return nil, fmt.Errorf("client dial aborted: %w", callCtx.Err())
		}
		t.Cleanup(func() { newBigQueryClient = orig })

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema},
			ClientOptions:  []option.ClientOption{option.WithoutAuthentication()},
		})
		if clientCalls.Load() != 1 {
			t.Errorf("newBigQueryClient calls = %d, want 1", clientCalls.Load())
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || !r.Incomplete || r.Conforms || len(r.Checks) != 1 || r.Checks[0].Name != "validation incomplete" {
			t.Fatalf("Run() report = %+v, want incomplete report with single validation incomplete check", r)
		}
	})

	t.Run("routed_inflight_client_cancel_returns_incomplete_report", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		orig := newBigQueryClient
		var clientCalls atomic.Int32
		newBigQueryClient = func(callCtx context.Context, _ string, _ ...option.ClientOption) (*bq.Client, error) {
			clientCalls.Add(1)
			cancel()
			return nil, fmt.Errorf("client dial aborted: %w", callCtx.Err())
		}
		t.Cleanup(func() { newBigQueryClient = orig })

		r, err := Run(ctx, Config{
			Project:        "host-proj",
			Dataset:        "quarantine_ds",
			SkipQuarantine: true,
			Signals:        []Signal{SignalTraces},
			Checks:         []Category{CategorySchema, CategoryOffload},
			OffloadBucket:  "my-offload-bucket",
			ClientOptions:  []option.ClientOption{option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
				{Alias: "b", Project: "tenant-b", Dataset: "ds_b"},
			},
		})
		if clientCalls.Load() != 1 {
			t.Errorf("newBigQueryClient calls = %d, want 1", clientCalls.Load())
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || !r.Incomplete || r.Conforms || len(r.Checks) != 1 {
			t.Fatalf("Run() report = %+v, want incomplete report with single validation incomplete check", r)
		}
		chk := r.Checks[0]
		if chk.Category != CategorySchema || chk.Resource != "tenant-a.ds_a, tenant-b.ds_b" ||
			!strings.Contains(chk.Detail, "unchecked destinations: tenant-a.ds_a, tenant-b.ds_b") ||
			!strings.Contains(chk.Detail, "offload check skipped") {
			t.Errorf("incomplete check = %+v, want CategorySchema on tenant-a.ds_a, tenant-b.ds_b with unchecked destinations and offload skipped", chk)
		}
	})
}

func TestRunIncompleteAttributionOffloadFirstOrder(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	r, err := Run(ctx, Config{
		Project:        testProject,
		Dataset:        testDataset,
		Signals:        []Signal{SignalTraces},
		SkipQuarantine: true,
		Checks:         []Category{CategoryOffload, CategorySchema},
		OffloadBucket:  "my-offload-bucket",
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
	if r == nil || len(r.Checks) != 1 {
		t.Fatalf("report = %+v, want single validation incomplete check", r)
	}
	chk := r.Checks[0]
	if chk.Category != CategorySchema || chk.Resource != testProject+"."+testDataset {
		t.Errorf("incomplete check = %+v, want CategorySchema on %s.%s (first non-offload category)", chk, testProject, testDataset)
	}
	if !strings.Contains(chk.Detail, "offload check skipped") {
		t.Errorf("Detail = %q, want offload check skipped", chk.Detail)
	}
}

func TestRunRoutedCMEKPerDestinationAttribution(t *testing.T) {
	const (
		keySignal     = "projects/host-proj/locations/us/keyRings/ring/cryptoKeys/signal-key"
		keyQuarantine = "projects/host-proj/locations/us/keyRings/ring/cryptoKeys/quarantine-key"
		hostSA        = "bq-host-123@bigquery-encryption.iam.gserviceaccount.com"
	)

	newHostSAServer := func(t *testing.T, saCalls *atomic.Int32, statusCode int) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/bigquery/v2/projects/host-proj/serviceAccount" {
				saCalls.Add(1)
				if statusCode != http.StatusOK {
					w.WriteHeader(statusCode)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]any{"code": statusCode, "message": "service account denied"},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"email": hostSA})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("precanceled_quarantine_only_key_attributes_quarantine_not_routed_tenant", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		r, err := Run(ctx, Config{
			Project:           "host-proj",
			Dataset:           "quarantine_ds",
			SkipQuarantine:    false,
			Signals:           []Signal{SignalTraces},
			Checks:            []Category{CategoryCMEK},
			QuarantineKMSKeys: []string{keyQuarantine},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "host-proj", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || len(r.Checks) != 1 {
			t.Fatalf("report = %+v, want single validation incomplete check", r)
		}
		chk := r.Checks[0]
		if chk.Category != CategoryCMEK || chk.Resource != "host-proj.quarantine_ds" {
			t.Errorf("incomplete check = %+v, want CategoryCMEK on host-proj.quarantine_ds", chk)
		}
		if !strings.Contains(chk.Detail, "unchecked destinations: host-proj.quarantine_ds") ||
			strings.Contains(chk.Detail, "host-proj.ds_a") {
			t.Errorf("Detail = %q, want unchecked destinations: host-proj.quarantine_ds without host-proj.ds_a", chk.Detail)
		}
	})

	t.Run("live_quarantine_only_key_deadline_attributes_quarantine_not_routed_tenant", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)

		var saCalls atomic.Int32
		bqSrv := newHostSAServer(t, &saCalls, http.StatusOK)
		kmsClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Path, keyQuarantine) {
					cancel(context.DeadlineExceeded)
					return nil, context.DeadlineExceeded
				}
				return nil, fmt.Errorf("unexpected KMS request: %s", r.URL.Path)
			}),
		}

		r, err := Run(ctx, Config{
			Project:           "host-proj",
			Dataset:           "quarantine_ds",
			SkipQuarantine:    false,
			Signals:           []Signal{SignalTraces},
			Checks:            []Category{CategoryCMEK},
			QuarantineKMSKeys: []string{keyQuarantine},
			ClientOptions:     []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			KMSClientOptions:  []option.ClientOption{option.WithEndpoint("http://127.0.0.1"), option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "host-proj", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if saCalls.Load() != 1 {
			t.Errorf("saCalls = %d, want 1", saCalls.Load())
		}
		if r == nil || len(r.Checks) != 1 {
			t.Fatalf("report = %+v, want single validation incomplete check", r)
		}
		chk := r.Checks[0]
		if chk.Category != CategoryCMEK || chk.Resource != "host-proj.quarantine_ds" {
			t.Errorf("incomplete check = %+v, want CategoryCMEK on host-proj.quarantine_ds", chk)
		}
		if !strings.Contains(chk.Detail, "during host-proj.quarantine_ds") ||
			strings.Contains(chk.Detail, "host-proj.ds_a") {
			t.Errorf("Detail = %q, want during host-proj.quarantine_ds without host-proj.ds_a", chk.Detail)
		}
	})

	t.Run("signal_key_passes_then_quarantine_key_deadline_attributes_quarantine_with_single_sa_lookup", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)

		var saCalls atomic.Int32
		bqSrv := newHostSAServer(t, &saCalls, http.StatusOK)
		kmsClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch {
				case strings.Contains(r.URL.Path, keySignal):
					return jsonHTTPResponse(http.StatusOK, map[string]any{
						"bindings": []map[string]any{{
							"role":    roleKMSEncrypterDecrypter,
							"members": []string{"serviceAccount:" + hostSA},
						}},
					}), nil
				case strings.Contains(r.URL.Path, keyQuarantine):
					cancel(context.DeadlineExceeded)
					return nil, context.DeadlineExceeded
				default:
					return nil, fmt.Errorf("unexpected KMS request: %s", r.URL.Path)
				}
			}),
		}

		r, err := Run(ctx, Config{
			Project:           "host-proj",
			Dataset:           "quarantine_ds",
			SkipQuarantine:    false,
			Signals:           []Signal{SignalTraces},
			Checks:            []Category{CategoryCMEK},
			SignalKMSKeys:     []string{keySignal},
			QuarantineKMSKeys: []string{keyQuarantine},
			ClientOptions:     []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			KMSClientOptions:  []option.ClientOption{option.WithEndpoint("http://127.0.0.1"), option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "host-proj", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if saCalls.Load() != 1 {
			t.Errorf("saCalls = %d, want 1 (serviceAccount lookup must be cached per project)", saCalls.Load())
		}
		var signalPass bool
		var incompleteChk *Check
		for i := range r.Checks {
			c := &r.Checks[i]
			if c.Category == CategoryCMEK && c.Resource == keySignal && c.Status == StatusPass {
				signalPass = true
			}
			if c.Name == "validation incomplete" {
				incompleteChk = c
			}
		}
		if !signalPass {
			t.Errorf("expected PASS check for signal key %s; checks=%+v", keySignal, r.Checks)
		}
		if incompleteChk == nil {
			t.Fatalf("expected validation incomplete check; checks=%+v", r.Checks)
		}
		if incompleteChk.Category != CategoryCMEK || incompleteChk.Resource != "host-proj.quarantine_ds" {
			t.Errorf("incomplete check = %+v, want CategoryCMEK on host-proj.quarantine_ds", *incompleteChk)
		}
		if !strings.Contains(incompleteChk.Detail, "during host-proj.quarantine_ds") ||
			strings.Contains(incompleteChk.Detail, "host-proj.ds_a") {
			t.Errorf("Detail = %q, want during host-proj.quarantine_ds without host-proj.ds_a", incompleteChk.Detail)
		}
	})

	t.Run("shared_key_deduped_distinct_third_target_assigned_and_sa_error_cached", func(t *testing.T) {
		var saCalls, signalKeyCalls, quarKeyCalls atomic.Int32
		bqSrv := newHostSAServer(t, &saCalls, http.StatusOK)
		kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.Contains(r.URL.Path, keySignal):
				signalKeyCalls.Add(1)
			case strings.Contains(r.URL.Path, keyQuarantine):
				quarKeyCalls.Add(1)
			default:
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bindings": []map[string]any{{
					"role":    roleKMSEncrypterDecrypter,
					"members": []string{"serviceAccount:" + hostSA},
				}},
			})
		}))
		t.Cleanup(kmsSrv.Close)

		r, err := Run(context.Background(), Config{
			Project:           "host-proj",
			Dataset:           "quarantine_ds",
			SkipQuarantine:    false,
			Signals:           []Signal{SignalTraces},
			Checks:            []Category{CategoryCMEK},
			SignalKMSKeys:     []string{keySignal},
			QuarantineKMSKeys: []string{keyQuarantine},
			ClientOptions:     []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			KMSClientOptions:  []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "host-proj", Dataset: "ds_a"},
				{Alias: "b", Project: "host-proj", Dataset: "ds_b"},
			},
		})
		if err != nil {
			t.Fatalf("Run() error = %v, want nil", err)
		}
		if !r.Conforms || r.Summary.Pass != 2 || r.Summary.Fail != 0 || r.Summary.Warn != 0 {
			t.Fatalf("summary = %+v, want 2 PASS and conforms", r.Summary)
		}
		if saCalls.Load() != 1 || signalKeyCalls.Load() != 1 || quarKeyCalls.Load() != 1 {
			t.Errorf("calls sa=%d signal=%d quarantine=%d, want 1/1/1", saCalls.Load(), signalKeyCalls.Load(), quarKeyCalls.Load())
		}

		// Permanent 403 on GetServiceAccount is also cached per project and reported for both assigned keys.
		var saErrCalls atomic.Int32
		bqErrSrv := newHostSAServer(t, &saErrCalls, http.StatusForbidden)
		rErr, err := Run(context.Background(), Config{
			Project:           "host-proj",
			Dataset:           "quarantine_ds",
			SkipQuarantine:    false,
			Signals:           []Signal{SignalTraces},
			Checks:            []Category{CategoryCMEK},
			SignalKMSKeys:     []string{keySignal},
			QuarantineKMSKeys: []string{keyQuarantine},
			ClientOptions:     []option.ClientOption{option.WithEndpoint(bqErrSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			KMSClientOptions:  []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "host-proj", Dataset: "ds_a"},
				{Alias: "b", Project: "host-proj", Dataset: "ds_b"},
			},
		})
		if err != nil {
			t.Fatalf("Run(403 SA) error = %v, want nil", err)
		}
		if saErrCalls.Load() != 1 {
			t.Errorf("saErrCalls = %d, want 1 (403 SA result cached per project)", saErrCalls.Load())
		}
		if rErr.Summary.Warn != 2 || rErr.Summary.Fail != 0 {
			t.Errorf("summary(403 SA) = %+v, want 2 WARN, 0 FAIL; checks=%+v", rErr.Summary, rErr.Checks)
		}
	})
}

func TestRunRoutedQuarantineZeroWorkAutoCreateAfterSchemaCancel(t *testing.T) {
	newSchemaServer := func(t *testing.T) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/bigquery/v2/projects/tenant-a/datasets/ds_a":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
					"location":         "US",
				})
			case "/bigquery/v2/projects/host-proj/datasets/quarantine_ds":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": "host-proj", "datasetId": "quarantine_ds"},
					"location":         "US",
				})
			default:
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 404, "message": "not found"}})
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	newCRMServer := func(t *testing.T) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": []string{permJobsCreate}})
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("with_offload_attributes_to_offload_not_quarantine", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := newSchemaServer(t)
		crmSrv := newCRMServer(t)
		var gcsCalls atomic.Int32
		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gcsCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(gcsSrv.Close)

		bqClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base: bqSrv.Client().Transport,
				should: func(r *http.Request) bool {
					return r.URL.Path == "/bigquery/v2/projects/host-proj/datasets/quarantine_ds/tables/"+DefaultQuarantineTable
				},
				cancel: cancel,
			},
		}

		r, err := Run(ctx, Config{
			Project:                      "host-proj",
			Dataset:                      "quarantine_ds",
			SkipQuarantine:               false,
			Signals:                      []Signal{SignalTraces},
			AutoCreate:                   true,
			AutoCreatePermissions:        []string{permJobsCreate},
			Checks:                       []Category{CategorySchema, CategoryAutoCreate, CategoryOffload},
			OffloadBucket:                "my-offload-bucket",
			ClientOptions:                []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{option.WithEndpoint(crmSrv.URL), option.WithoutAuthentication()},
			StorageClientOptions:         []option.ClientOption{option.WithEndpoint(gcsSrv.URL), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if gcsCalls.Load() != 0 {
			t.Errorf("gcsCalls = %d, want 0", gcsCalls.Load())
		}
		var incompleteChk *Check
		for i := range r.Checks {
			if r.Checks[i].Name == "validation incomplete" {
				incompleteChk = &r.Checks[i]
				break
			}
		}
		if incompleteChk == nil {
			t.Fatalf("expected validation incomplete check; checks=%+v", r.Checks)
		}
		if incompleteChk.Category != CategoryOffload || incompleteChk.Resource != "my-offload-bucket" {
			t.Errorf("incomplete check = %+v, want CategoryOffload on my-offload-bucket", *incompleteChk)
		}
		if strings.Contains(incompleteChk.Detail, "during host-proj.quarantine_ds") ||
			!strings.Contains(incompleteChk.Detail, "offload check skipped") {
			t.Errorf("Detail = %q, want offload check skipped without blaming host-proj.quarantine_ds", incompleteChk.Detail)
		}
	})

	t.Run("without_offload_does_not_claim_during_quarantine", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := newSchemaServer(t)
		crmSrv := newCRMServer(t)
		bqClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base: bqSrv.Client().Transport,
				should: func(r *http.Request) bool {
					return r.URL.Path == "/bigquery/v2/projects/host-proj/datasets/quarantine_ds/tables/"+DefaultQuarantineTable
				},
				cancel: cancel,
			},
		}

		r, err := Run(ctx, Config{
			Project:                      "host-proj",
			Dataset:                      "quarantine_ds",
			SkipQuarantine:               false,
			Signals:                      []Signal{SignalTraces},
			AutoCreate:                   true,
			AutoCreatePermissions:        []string{permJobsCreate},
			Checks:                       []Category{CategorySchema, CategoryAutoCreate},
			ClientOptions:                []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
			ResourceManagerClientOptions: []option.ClientOption{option.WithEndpoint(crmSrv.URL), option.WithoutAuthentication()},
			RoutedDestinations: []RoutingDestination{
				{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		var incompleteChk *Check
		for i := range r.Checks {
			if r.Checks[i].Name == "validation incomplete" {
				incompleteChk = &r.Checks[i]
				break
			}
		}
		if incompleteChk == nil {
			t.Fatalf("expected validation incomplete check; checks=%+v", r.Checks)
		}
		if strings.Contains(incompleteChk.Detail, "during host-proj.quarantine_ds") ||
			strings.Contains(incompleteChk.Detail, "unchecked destinations") {
			t.Errorf("completed quarantine target falsely blamed in detail: %+v", *incompleteChk)
		}
	})
}

func TestRunRoutedViewsOnlySkipsQuarantineOnlyRESTClient(t *testing.T) {
	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/bigquery/v2/projects/tenant-a/datasets/ds_a":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"datasetReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a"},
				"location":         "US",
			})
		case "/bigquery/v2/projects/tenant-a/datasets/ds_a/tables/" + DefaultTracesTable:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tableReference": map[string]any{"projectId": "tenant-a", "datasetId": "ds_a", "tableId": DefaultTracesTable},
				"type":           "TABLE",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(func() {
		bqSrv.CloseClientConnections()
		bqSrv.Close()
	})

	orig := newBigQueryClient
	var hostCalls, tenantCalls atomic.Int32
	newBigQueryClient = func(ctx context.Context, project string, opts ...option.ClientOption) (*bq.Client, error) {
		switch project {
		case "host-proj":
			hostCalls.Add(1)
			return nil, errors.New("unexpected BigQuery REST client created for quarantine-only host project")
		case "tenant-a":
			tenantCalls.Add(1)
		}
		return orig(ctx, project, opts...)
	}
	t.Cleanup(func() { newBigQueryClient = orig })

	r, err := Run(context.Background(), Config{
		Project:        "host-proj",
		Dataset:        "quarantine_ds",
		SkipQuarantine: false,
		Signals:        []Signal{SignalTraces},
		Checks:         []Category{CategoryViews},
		ClientOptions: []option.ClientOption{
			option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"),
			option.WithoutAuthentication(),
		},
		RoutedDestinations: []RoutingDestination{
			{Alias: "a", Project: "tenant-a", Dataset: "ds_a"},
		},
	})
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if hostCalls.Load() != 0 {
		t.Errorf("newBigQueryClient calls for quarantine-only host-proj = %d, want 0", hostCalls.Load())
	}
	if tenantCalls.Load() != 1 {
		t.Errorf("newBigQueryClient calls for tenant-a = %d, want 1", tenantCalls.Load())
	}
	if r == nil || r.Incomplete {
		t.Fatalf("Run() report = %+v, want completed non-nil report", r)
	}
	var sawTenantViewCheck bool
	for _, chk := range r.Checks {
		if chk.Category == CategoryViews && strings.Contains(chk.Resource, "tenant-a.ds_a") {
			sawTenantViewCheck = true
		}
		if strings.Contains(chk.Resource, "host-proj.quarantine_ds") {
			t.Errorf("unexpected check emitted for quarantine-only host-proj.quarantine_ds: %+v", chk)
		}
	}
	if !sawTenantViewCheck {
		t.Errorf("expected view check on tenant-a.ds_a; checks=%+v", r.Checks)
	}
}
