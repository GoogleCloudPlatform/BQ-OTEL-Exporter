// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
)

type nopLocationSink struct{}

func (nopLocationSink) ExportTraces(context.Context, ptrace.Traces) error    { return nil }
func (nopLocationSink) ExportLogs(context.Context, plog.Logs) error          { return nil }
func (nopLocationSink) ExportMetrics(context.Context, pmetric.Metrics) error { return nil }

type locationFakeBigQuery struct {
	mu                       sync.Mutex
	datasetLocation          string
	datasetStatus            int
	asyncJobCompleteFalse    bool
	omitJobRefLocation       bool
	datasetGetCalls          int
	queryLocations           []string
	getQueryResultsLocations []string
}

func (f *locationFakeBigQuery) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/bigquery/v2/projects/proj/datasets/ds":
		f.datasetGetCalls++
		if f.datasetStatus != 0 {
			http.Error(w, "denied", f.datasetStatus)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&bigqueryapi.Dataset{
			DatasetReference: &bigqueryapi.DatasetReference{ProjectId: "proj", DatasetId: "ds"},
			Location:         f.datasetLocation,
		})
	case r.Method == http.MethodPost && r.URL.Path == "/bigquery/v2/projects/proj/queries":
		var req bigqueryapi.QueryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.queryLocations = append(f.queryLocations, req.Location)
		jobRef := &bigqueryapi.JobReference{ProjectId: "proj", JobId: "job-loc"}
		if !f.omitJobRefLocation {
			jobRef.Location = req.Location
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&bigqueryapi.QueryResponse{
			JobReference: jobRef,
			JobComplete:  !f.asyncJobCompleteFalse,
			Schema:       &bigqueryapi.TableSchema{},
		})
	case r.Method == http.MethodGet && r.URL.Path == "/bigquery/v2/projects/proj/queries/job-loc":
		f.getQueryResultsLocations = append(f.getQueryResultsLocations, r.URL.Query().Get("location"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&bigqueryapi.GetQueryResultsResponse{
			JobReference: &bigqueryapi.JobReference{ProjectId: "proj", JobId: "job-loc"},
			JobComplete:  true,
			Schema:       &bigqueryapi.TableSchema{},
		})
	default:
		http.Error(w, "unexpected request "+r.Method+" "+r.URL.Path, http.StatusNotFound)
	}
}

func (f *locationFakeBigQuery) snapshot() (datasetGetCalls int, queryLocations, getQueryResultsLocations []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.datasetGetCalls, append([]string(nil), f.queryLocations...), append([]string(nil), f.getQueryResultsLocations...)
}

func TestReplayBigQueryLocationPropagation(t *testing.T) {
	t.Run("auto-detects dataset location via Datasets.Get", func(t *testing.T) {
		fake := &locationFakeBigQuery{datasetLocation: "EU", asyncJobCompleteFalse: true}
		srv := httptest.NewServer(fake)
		defer srv.Close()

		src := BigQuerySource{Project: "proj", Dataset: "ds"}
		if _, err := ReplayBigQuery(context.Background(), src, nopLocationSink{}, Options{},
			option.WithEndpoint(srv.URL+"/bigquery/v2/"), option.WithoutAuthentication()); err != nil {
			t.Fatalf("ReplayBigQuery() error = %v", err)
		}
		datasetGetCalls, queryLocations, getQueryResultsLocations := fake.snapshot()
		if datasetGetCalls != 1 {
			t.Fatalf("Datasets.Get calls = %d, want 1", datasetGetCalls)
		}
		if len(queryLocations) != 1 || queryLocations[0] != "EU" {
			t.Fatalf("QueryRequest locations = %v, want [EU]", queryLocations)
		}
		if len(getQueryResultsLocations) != 1 || getQueryResultsLocations[0] != "EU" {
			t.Fatalf("GetQueryResults locations = %v, want [EU]", getQueryResultsLocations)
		}
	})

	t.Run("explicit Location skips Datasets.Get and sets QueryRequest.Location", func(t *testing.T) {
		fake := &locationFakeBigQuery{
			datasetLocation:       "US",
			asyncJobCompleteFalse: true,
			omitJobRefLocation:    true,
		}
		srv := httptest.NewServer(fake)
		defer srv.Close()

		src := BigQuerySource{Project: "proj", Dataset: "ds", Location: "  europe-west1 "}
		if _, err := ReplayBigQuery(context.Background(), src, nopLocationSink{}, Options{},
			option.WithEndpoint(srv.URL+"/bigquery/v2/"), option.WithoutAuthentication()); err != nil {
			t.Fatalf("ReplayBigQuery() error = %v", err)
		}
		datasetGetCalls, queryLocations, getQueryResultsLocations := fake.snapshot()
		if datasetGetCalls != 0 {
			t.Fatalf("Datasets.Get calls = %d, want 0 when explicit Location is set", datasetGetCalls)
		}
		if len(queryLocations) != 1 || queryLocations[0] != "europe-west1" {
			t.Fatalf("QueryRequest locations = %v, want [europe-west1]", queryLocations)
		}
		if len(getQueryResultsLocations) != 1 || getQueryResultsLocations[0] != "europe-west1" {
			t.Fatalf("GetQueryResults fallback locations = %v, want [europe-west1]", getQueryResultsLocations)
		}
	})

	t.Run("falls back gracefully when Datasets.Get returns 403", func(t *testing.T) {
		fake := &locationFakeBigQuery{datasetStatus: http.StatusForbidden}
		srv := httptest.NewServer(fake)
		defer srv.Close()

		src := BigQuerySource{Project: "proj", Dataset: "ds"}
		if _, err := ReplayBigQuery(context.Background(), src, nopLocationSink{}, Options{},
			option.WithEndpoint(srv.URL+"/bigquery/v2/"), option.WithoutAuthentication()); err != nil {
			t.Fatalf("ReplayBigQuery() error = %v", err)
		}
		datasetGetCalls, queryLocations, _ := fake.snapshot()
		if datasetGetCalls != 1 {
			t.Fatalf("Datasets.Get calls = %d, want 1", datasetGetCalls)
		}
		if len(queryLocations) != 1 || queryLocations[0] != "" {
			t.Fatalf("QueryRequest locations = %v, want [\"\"]", queryLocations)
		}
	})
}

func TestReplayBigQueryForwardsUniverseDomainOverEnv(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	for _, tc := range []struct {
		name     string
		mtlsMode string
		wantHost string
	}{
		{
			name:     "standard endpoint uses googleapis.com despite sovereign env",
			mtlsMode: "never",
			wantHost: "bigquery.googleapis.com:443",
		},
		{
			name:     "mTLS endpoint uses googleapis.com despite sovereign env",
			mtlsMode: "always",
			wantHost: "bigquery.mtls.googleapis.com:443",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", tc.mtlsMode)

			origDefault := http.DefaultTransport
			base, ok := origDefault.(*http.Transport)
			if !ok {
				t.Fatalf("http.DefaultTransport is %T, want *http.Transport", origDefault)
			}
			var (
				dialMu    sync.Mutex
				dialAddrs []string
			)
			sentinel := errors.New("captured dial address")
			cloned := base.Clone()
			cloned.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
				dialMu.Lock()
				dialAddrs = append(dialAddrs, addr)
				dialMu.Unlock()
				return nil, sentinel
			}
			cloned.DialTLSContext = func(_ context.Context, _, addr string) (net.Conn, error) {
				dialMu.Lock()
				dialAddrs = append(dialAddrs, addr)
				dialMu.Unlock()
				return nil, sentinel
			}
			http.DefaultTransport = cloned
			t.Cleanup(func() { http.DefaultTransport = origDefault })

			src := BigQuerySource{Project: "proj", Dataset: "ds", Location: "US"}
			_, err := ReplayBigQuery(
				context.Background(),
				src,
				nopLocationSink{},
				Options{},
				option.WithUniverseDomain("googleapis.com"),
				option.WithoutAuthentication(),
			)
			if err == nil {
				t.Fatal("expected dial sentinel error, got nil")
			}
			if strings.Contains(err.Error(), "mTLS is not supported") {
				t.Fatalf("bigqueryapi.NewService ignored option.WithUniverseDomain(\"googleapis.com\"): %v", err)
			}
			dialMu.Lock()
			gotAddrs := append([]string(nil), dialAddrs...)
			dialMu.Unlock()
			if len(gotAddrs) == 0 {
				t.Fatalf("no dial attempted; err = %v", err)
			}
			for _, addr := range gotAddrs {
				if addr != tc.wantHost {
					t.Errorf("dialed %q, want %q (must not leak to sovereign.example)", addr, tc.wantHost)
				}
			}
		})
	}
}

func TestNewGCSObjectFetcherUniverseDomainResolution(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")

	for _, tc := range []struct {
		name     string
		opts     []option.ClientOption
		wantHost string
	}{
		{
			name:     "derives storage.<universe> from GOOGLE_CLOUD_UNIVERSE_DOMAIN",
			opts:     []option.ClientOption{option.WithoutAuthentication()},
			wantHost: "storage.sovereign.example:443",
		},
		{
			name:     "explicit WithUniverseDomain googleapis.com overrides sovereign env",
			opts:     []option.ClientOption{option.WithUniverseDomain("googleapis.com"), option.WithoutAuthentication()},
			wantHost: "storage.googleapis.com:443",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origDefault := http.DefaultTransport
			base, ok := origDefault.(*http.Transport)
			if !ok {
				t.Fatalf("http.DefaultTransport is %T, want *http.Transport", origDefault)
			}
			var (
				dialMu    sync.Mutex
				dialAddrs []string
			)
			sentinel := errors.New("captured gcs dial")
			cloned := base.Clone()
			cloned.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
				dialMu.Lock()
				dialAddrs = append(dialAddrs, addr)
				dialMu.Unlock()
				return nil, sentinel
			}
			cloned.DialTLSContext = func(_ context.Context, _, addr string) (net.Conn, error) {
				dialMu.Lock()
				dialAddrs = append(dialAddrs, addr)
				dialMu.Unlock()
				return nil, sentinel
			}
			http.DefaultTransport = cloned
			t.Cleanup(func() { http.DefaultTransport = origDefault })

			fetcher, cleanup, err := NewGCSObjectFetcher(context.Background(), tc.opts...)
			if err != nil {
				t.Fatalf("NewGCSObjectFetcher: %v", err)
			}
			defer cleanup()
			_, err = fetcher(context.Background(), "gs://my-bucket/offload/item.json")
			if err == nil {
				t.Fatal("expected captured dial error, got nil")
			}
			dialMu.Lock()
			gotAddrs := append([]string(nil), dialAddrs...)
			dialMu.Unlock()
			if len(gotAddrs) == 0 {
				t.Fatalf("no dial attempted; err = %v", err)
			}
			for _, addr := range gotAddrs {
				if addr != tc.wantHost {
					t.Errorf("dialed %q, want %q", addr, tc.wantHost)
				}
			}
		})
	}
}

func TestReplayBigQueryForwardsUniverseDomainWithExplicitEndpoint(t *testing.T) {
	fake := &locationFakeBigQuery{datasetLocation: "US"}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	origNewService := newBigQueryService
	var (
		mu       sync.Mutex
		seenOpts []option.ClientOption
	)
	newBigQueryService = func(ctx context.Context, opts ...option.ClientOption) (*bigqueryapi.Service, error) {
		mu.Lock()
		seenOpts = slices.Clone(opts)
		mu.Unlock()
		return origNewService(ctx, opts...)
	}
	t.Cleanup(func() { newBigQueryService = origNewService })

	wantEndpoint := srv.URL + "/bigquery/v2/"
	const wantUniverse = "sovereign.example"

	src := BigQuerySource{Project: "proj", Dataset: "ds", Location: "US"}
	if _, err := ReplayBigQuery(
		context.Background(),
		src,
		nopLocationSink{},
		Options{},
		option.WithEndpoint(wantEndpoint),
		option.WithUniverseDomain(wantUniverse),
		option.WithoutAuthentication(),
	); err != nil {
		t.Fatalf("ReplayBigQuery() error = %v", err)
	}

	mu.Lock()
	gotOpts := slices.Clone(seenOpts)
	mu.Unlock()

	var gotEndpoint, gotUniverse string
	for _, opt := range gotOpts {
		if opt == nil {
			continue
		}
		switch reflect.TypeOf(opt).Name() {
		case "withEndpoint":
			gotEndpoint = reflect.ValueOf(opt).String()
		case "withUniverseDomain":
			gotUniverse = reflect.ValueOf(opt).String()
		}
	}
	if gotEndpoint != wantEndpoint {
		t.Errorf("forwarded withEndpoint = %q, want %q", gotEndpoint, wantEndpoint)
	}
	if gotUniverse != wantUniverse {
		t.Errorf("forwarded withUniverseDomain = %q, want %q", gotUniverse, wantUniverse)
	}
}
