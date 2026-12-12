// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
)

func TestTableStorageRegionSQLFiltersDeleted(t *testing.T) {
	t.Parallel()
	sqlText, err := tableStorageRegionSQL("my-project", "US")
	if err != nil {
		t.Fatalf("tableStorageRegionSQL: %v", err)
	}
	if !strings.Contains(sqlText, "WHERE table_schema = @dataset AND table_name = @table AND deleted = FALSE") {
		t.Fatalf("tableStorageRegionSQL missing active-table filter (AND deleted = FALSE): %s", sqlText)
	}

	var capturedSQL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		schema := &bigqueryapi.TableSchema{
			Fields: []*bigqueryapi.TableFieldSchema{
				{Name: "total_rows", Type: "INTEGER"},
				{Name: "total_logical_bytes", Type: "INTEGER"},
				{Name: "active_physical_bytes", Type: "INTEGER"},
				{Name: "long_term_physical_bytes", Type: "INTEGER"},
				{Name: "time_travel_physical_bytes", Type: "INTEGER"},
				{Name: "fail_safe_physical_bytes", Type: "INTEGER"},
			},
		}
		rows := []*bigqueryapi.TableRow{
			{
				F: []*bigqueryapi.TableCell{
					{V: "100"},
					{V: "10000"},
					{V: "4000"},
					{V: "0"},
					{V: "0"},
					{V: "0"},
				},
			},
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/queries") {
			var req bigqueryapi.QueryRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
				capturedSQL = req.Query
			}
			_ = json.NewEncoder(w).Encode(bigqueryapi.QueryResponse{
				JobReference: &bigqueryapi.JobReference{ProjectId: "my-project", JobId: "j1", Location: "US"},
				JobComplete:  true,
				TotalRows:    1,
				Schema:       schema,
				Rows:         rows,
			})
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/jobs") {
			var job bigqueryapi.Job
			if err := json.NewDecoder(r.Body).Decode(&job); err == nil &&
				job.Configuration != nil && job.Configuration.Query != nil {
				capturedSQL = job.Configuration.Query.Query
			}
			_ = json.NewEncoder(w).Encode(bigqueryapi.Job{
				JobReference: &bigqueryapi.JobReference{ProjectId: "my-project", JobId: "j1", Location: "US"},
				Status:       &bigqueryapi.JobStatus{State: "DONE"},
				Configuration: &bigqueryapi.JobConfiguration{
					Query: &bigqueryapi.JobConfigurationQuery{Query: capturedSQL},
				},
				Statistics: &bigqueryapi.JobStatistics{
					Query: &bigqueryapi.JobStatistics2{},
				},
			})
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/queries/") {
			_ = json.NewEncoder(w).Encode(bigqueryapi.GetQueryResultsResponse{
				JobComplete: true,
				TotalRows:   1,
				Schema:      schema,
				Rows:        rows,
			})
			return
		}
		http.Error(w, "unexpected request: "+r.Method+" "+r.URL.Path, http.StatusNotFound)
	}))
	defer srv.Close()

	layers := &ByteLayersSummary{ProtoRowsBytesPerRow: 100}
	cfg := RunnerConfig{
		Mode:      ModeLive,
		ProjectID: "my-project",
		DatasetID: "my_dataset",
		Location:  "US",
		ClientOptions: []option.ClientOption{
			option.WithEndpoint(srv.URL + "/bigquery/v2/"),
			option.WithoutAuthentication(),
		},
	}
	populateLiveTableStorage(context.Background(), cfg, "otel_spans", layers)
	if layers.BQStorageQueryNote != "" {
		t.Fatalf("unexpected BQStorageQueryNote: %s", layers.BQStorageQueryNote)
	}
	if !strings.Contains(capturedSQL, "AND deleted = FALSE") {
		t.Fatalf("submitted TABLE_STORAGE SQL missing AND deleted = FALSE: %q", capturedSQL)
	}
}

func TestRunByteLayersMatchDispatchedPool(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	measurePool := func(cfg RunnerConfig, signal string, poolLen int) (source []int64, otlp []int64) {
		source = make([]int64, poolLen)
		otlp = make([]int64, poolLen)
		gen := NewGenerator(GeneratorConfig{
			PayloadBytes:     cfg.PayloadBytes,
			PlantSecrets:     cfg.Redaction || cfg.PlantSecrets,
			UniquePayloads:   cfg.UniquePayloads,
			WorkloadProfile:  cfg.WorkloadProfile,
			ResourceAttrs:    cfg.ResourceAttrs,
			UpstreamInsertID: cfg.UpstreamInsertID,
		})
		tm := &ptrace.ProtoMarshaler{}
		lm := &plog.ProtoMarshaler{}
		mm := &pmetric.ProtoMarshaler{}
		for i := 0; i < poolLen; i++ {
			switch signal {
			case "traces":
				td := gen.TracesBatch(cfg.BatchSize)
				source[i] = tracesSourceContentBytes(td)
				otlp[i] = int64(tm.TracesSize(td))
			case "logs":
				ld := gen.LogsBatch(cfg.BatchSize)
				source[i] = logsSourceContentBytes(ld)
				otlp[i] = int64(lm.LogsSize(ld))
			case "metrics":
				md := gen.MetricsBatch(cfg.BatchSize)
				source[i] = metricsSourceContentBytes(md)
				otlp[i] = int64(mm.MetricsSize(md))
			}
		}
		return source, otlp
	}

	t.Run("traces 1-record-per-batch cycles 8-batch pool", func(t *testing.T) {
		cfg := RunnerConfig{
			Mode:           ModeBQFake,
			Signals:        []string{"traces"},
			Duration:       10 * time.Second,
			BatchSize:      1,
			Workers:        1,
			StreamPoolSize: 1,
			PayloadBytes:   1024,
			maxBatches:     8,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		poolSrc, poolOTLP := measurePool(cfg, "traces", 8)
		var sumSrc, sumOTLP int64
		for i := 0; i < 8; i++ {
			sumSrc += poolSrc[i]
			sumOTLP += poolOTLP[i]
		}
		wantSrcBPR := round2(float64(sumSrc) / 8.0)
		wantOTLPBPR := round2(float64(sumOTLP) / 8.0)

		singleLayers, _, err := measureByteProfile(cfg, "traces", 0)
		if err != nil {
			t.Fatalf("measureByteProfile: %v", err)
		}
		if singleLayers.OTLPBytesPerRow == wantOTLPBPR && singleLayers.SourceContentBytesPerRow == wantSrcBPR {
			t.Fatalf("expected single-batch reference (src=%.2f, otlp=%.2f) to differ from 8-batch pool mean (src=%.2f, otlp=%.2f)",
				singleLayers.SourceContentBytesPerRow, singleLayers.OTLPBytesPerRow, wantSrcBPR, wantOTLPBPR)
		}

		rep, err := Run(ctx, cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(rep.Results) != 1 || rep.Results[0].ByteLayers == nil {
			t.Fatalf("unexpected report results: %+v", rep.Results)
		}
		got := rep.Results[0].ByteLayers
		t.Logf("traces batch=1 (8-batch pool): single=(src=%.2f, otlp=%.2f) dispatched=(src=%.2f, otlp=%.2f, protorows=%.2f, otlp_amp=%.2fx)",
			singleLayers.SourceContentBytesPerRow, singleLayers.OTLPBytesPerRow,
			got.SourceContentBytesPerRow, got.OTLPBytesPerRow, got.ProtoRowsBytesPerRow, got.OTLPToProtoRowsRatio)
		if got.SourceContentBytesPerRow != wantSrcBPR {
			t.Errorf("SourceContentBytesPerRow = %.2f, want 8-batch pool mean %.2f (single-batch was %.2f)",
				got.SourceContentBytesPerRow, wantSrcBPR, singleLayers.SourceContentBytesPerRow)
		}
		if got.OTLPBytesPerRow != wantOTLPBPR {
			t.Errorf("OTLPBytesPerRow = %.2f, want 8-batch pool mean %.2f (single-batch was %.2f)",
				got.OTLPBytesPerRow, wantOTLPBPR, singleLayers.OTLPBytesPerRow)
		}
		wantOTLPRatio := round2(got.ProtoRowsBytesPerRow / (float64(sumOTLP) / 8.0))
		if got.OTLPToProtoRowsRatio != wantOTLPRatio {
			t.Errorf("OTLPToProtoRowsRatio = %.2f, want %.2f", got.OTLPToProtoRowsRatio, wantOTLPRatio)
		}
		wantSrcRatio := round2(got.ProtoRowsBytesPerRow / (float64(sumSrc) / 8.0))
		if got.SourceToProtoRowsRatio != wantSrcRatio {
			t.Errorf("SourceToProtoRowsRatio = %.2f, want %.2f", got.SourceToProtoRowsRatio, wantSrcRatio)
		}
	})

	t.Run("non-uniform 31-batch dispatch computes exact weighted mix across 28-slot pool", func(t *testing.T) {
		var dispatchedIdxs []int
		const wantDispatches = 31
		cfg := RunnerConfig{
			Mode:           ModeBQFake,
			Signals:        []string{"traces"},
			Duration:       10 * time.Second,
			BatchSize:      1,
			Workers:        1,
			StreamPoolSize: 1,
			PayloadBytes:   1024,
			maxBatches:     wantDispatches,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		poolLen := computeWorkerSlotGeometry(cfg, "traces").seedBatchCount
		if poolLen != 28 {
			t.Fatalf("seedBatchCount = %d, want 28", poolLen)
		}
		cfg.workerHook = func(_ int, seq int) {
			dispatchedIdxs = append(dispatchedIdxs, (seq-1)%poolLen)
		}

		poolSrc, poolOTLP := measurePool(cfg, "traces", poolLen)
		rep, err := Run(ctx, cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(dispatchedIdxs) != wantDispatches {
			t.Fatalf("len(dispatchedIdxs) = %d, want %d", len(dispatchedIdxs), wantDispatches)
		}
		var weightedSrc, weightedOTLP int64
		for _, idx := range dispatchedIdxs {
			weightedSrc += poolSrc[idx]
			weightedOTLP += poolOTLP[idx]
		}
		wantSrcBPR := round2(float64(weightedSrc) / float64(wantDispatches))
		wantOTLPBPR := round2(float64(weightedOTLP) / float64(wantDispatches))

		got := rep.Results[0].ByteLayers
		t.Logf("traces batch=1 (31-batch non-uniform): expected=(src=%.2f, otlp=%.2f) dispatched=(src=%.2f, otlp=%.2f, protorows=%.2f)",
			wantSrcBPR, wantOTLPBPR, got.SourceContentBytesPerRow, got.OTLPBytesPerRow, got.ProtoRowsBytesPerRow)
		if got.SourceContentBytesPerRow != wantSrcBPR {
			t.Errorf("SourceContentBytesPerRow = %.2f, want exact %d-batch weighted %.2f", got.SourceContentBytesPerRow, wantDispatches, wantSrcBPR)
		}
		if got.OTLPBytesPerRow != wantOTLPBPR {
			t.Errorf("OTLPBytesPerRow = %.2f, want exact %d-batch weighted %.2f", got.OTLPBytesPerRow, wantDispatches, wantOTLPBPR)
		}
	})

	t.Run("logs and unique-payloads 1-record-per-batch match dispatched batches", func(t *testing.T) {
		cfg := RunnerConfig{
			Mode:           ModeBQFake,
			Signals:        []string{"logs"},
			Duration:       10 * time.Second,
			BatchSize:      1,
			Workers:        1,
			StreamPoolSize: 1,
			PayloadBytes:   512,
			UniquePayloads: true,
			maxBatches:     8,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		poolSrc, poolOTLP := measurePool(cfg, "logs", 8)
		var sumSrc, sumOTLP int64
		for i := 0; i < 8; i++ {
			sumSrc += poolSrc[i]
			sumOTLP += poolOTLP[i]
		}
		wantSrcBPR := round2(float64(sumSrc) / 8.0)
		wantOTLPBPR := round2(float64(sumOTLP) / 8.0)

		rep, err := Run(ctx, cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		got := rep.Results[0].ByteLayers
		t.Logf("logs unique_payloads batch=1 (8-batch): expected=(src=%.2f, otlp=%.2f) dispatched=(src=%.2f, otlp=%.2f, protorows=%.2f)",
			wantSrcBPR, wantOTLPBPR, got.SourceContentBytesPerRow, got.OTLPBytesPerRow, got.ProtoRowsBytesPerRow)
		if got.SourceContentBytesPerRow != wantSrcBPR {
			t.Errorf("SourceContentBytesPerRow = %.2f, want %.2f", got.SourceContentBytesPerRow, wantSrcBPR)
		}
		if got.OTLPBytesPerRow != wantOTLPBPR {
			t.Errorf("OTLPBytesPerRow = %.2f, want %.2f", got.OTLPBytesPerRow, wantOTLPBPR)
		}
	})
}

func TestBuildByteLayersSummaryFromMeasuredMatchesAndIsAllocationConstant(t *testing.T) {
	dispatched := dispatchedByteTotals{
		sourceBytes: 128000,
		otlpBytes:   256000,
		records:     1000,
	}
	const protoBPR = 512.0

	got := buildByteLayersSummaryFromMeasured(dispatched, protoBPR)
	if got == nil {
		t.Fatal("buildByteLayersSummaryFromMeasured returned nil")
	}

	refCfg := RunnerConfig{
		Mode:            ModeBQFake,
		WorkloadProfile: WorkloadProfileAccessLogs,
		BatchSize:       4,
		PayloadBytes:    128,
	}
	want, _, err := measureByteProfileWithDispatched(refCfg, "logs", protoBPR, &dispatched)
	if err != nil {
		t.Fatalf("measureByteProfileWithDispatched: %v", err)
	}
	if *got != *want {
		t.Fatalf("buildByteLayersSummaryFromMeasured = %+v, want exact match %+v", *got, *want)
	}

	if nilSummary := buildByteLayersSummaryFromMeasured(dispatchedByteTotals{records: 0}, protoBPR); nilSummary != nil {
		t.Fatalf("expected nil summary for 0 records, got %+v", nilSummary)
	}
	if nilSummary := buildByteLayersSummaryFromMeasured(dispatched, 0); nilSummary != nil {
		t.Fatalf("expected nil summary for 0 protoBPR, got %+v", nilSummary)
	}

	// Verify constant minimal allocations regardless of BatchSize (no batch regeneration).
	allocs := testing.AllocsPerRun(20, func() {
		if s := buildByteLayersSummaryFromMeasured(dispatched, protoBPR); s == nil {
			t.Fatal("unexpected nil summary")
		}
	})
	if allocs > 2 {
		t.Fatalf("buildByteLayersSummaryFromMeasured allocs = %.1f, want <= 2", allocs)
	}
}
