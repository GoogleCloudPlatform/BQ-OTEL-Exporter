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
			t.Fatalf("expected dataset exists failure preserving connection refused cause, got checks: %+v", r.Checks)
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
