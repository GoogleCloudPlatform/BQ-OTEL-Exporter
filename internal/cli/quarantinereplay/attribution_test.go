// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
)

func TestReplayAttribution_BigQueryAndGCSUserAgentAndJobLabels(t *testing.T) {
	var (
		mu         sync.Mutex
		bqUAs      []string
		queryLabel string
		sawQuery   bool
		gcsUA      string
	)

	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		bqUAs = append(bqUAs, r.Header.Get("User-Agent"))
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/queries") {
			body, _ := io.ReadAll(r.Body)
			var req struct {
				Labels map[string]string `json:"labels"`
			}
			_ = json.Unmarshal(body, &req)
			mu.Lock()
			sawQuery = true
			queryLabel = req.Labels[clientinfo.JobLabelKey]
			mu.Unlock()
			_, _ = w.Write([]byte(`{"jobComplete":true,"jobReference":{"projectId":"proj","jobId":"q-1","location":"US"},"totalRows":"0"}`))
			return
		}
		_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"proj","datasetId":"otel"},"location":"US"}`))
	}))
	t.Cleanup(bqSrv.Close)

	_, err := ReplayBigQuery(
		context.Background(),
		BigQuerySource{Project: "proj", Dataset: "otel"},
		NewMemorySink(),
		Options{},
		option.WithoutAuthentication(),
		option.WithEndpoint(bqSrv.URL),
	)
	if err != nil {
		t.Fatalf("ReplayBigQuery: %v", err)
	}

	gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gcsUA = r.Header.Get("User-Agent")
		mu.Unlock()
		_, _ = w.Write([]byte("raw-payload"))
	}))
	t.Cleanup(gcsSrv.Close)

	fetcher, cleanup, err := NewGCSObjectFetcher(
		context.Background(),
		option.WithoutAuthentication(),
		option.WithEndpoint(gcsSrv.URL),
	)
	if err != nil {
		t.Fatalf("NewGCSObjectFetcher: %v", err)
	}
	t.Cleanup(cleanup)

	if _, err := fetcher(context.Background(), "gs://bkt/obj"); err != nil {
		t.Fatalf("fetcher: %v", err)
	}

	wantUA := clientinfo.ReplayToken
	if modVer := clientinfo.ModuleVersion(); modVer != "" {
		wantUA = clientinfo.ReplayToken + "/" + modVer
	}
	mu.Lock()
	defer mu.Unlock()
	if !sawQuery {
		t.Fatal("expected BigQuery jobs.query call")
	}
	if queryLabel != clientinfo.JobLabelReplay {
		t.Errorf("jobs.query label %q = %q, want %q", clientinfo.JobLabelKey, queryLabel, clientinfo.JobLabelReplay)
	}
	for i, ua := range bqUAs {
		if !slices.Contains(strings.Fields(ua), wantUA) {
			t.Errorf("BigQuery request[%d] User-Agent = %q, want exact token %q", i, ua, wantUA)
		}
	}
	if !slices.Contains(strings.Fields(gcsUA), wantUA) {
		t.Errorf("GCS User-Agent = %q, want exact token %q", gcsUA, wantUA)
	}
}
