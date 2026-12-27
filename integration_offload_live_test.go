// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package bigqueryexporter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	stdhttp "net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	bq "cloud.google.com/go/bigquery"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/quarantinereplay"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

type recordingBlobStore struct {
	inner   offload.BlobStore
	onWrite func(uri string)
}

func (r *recordingBlobStore) WriteObject(ctx context.Context, bucket, object, contentType string, data []byte) (string, error) {
	if r.onWrite != nil {
		r.onWrite("gs://" + bucket + "/" + object)
	}
	return r.inner.WriteObject(ctx, bucket, object, contentType, data)
}

func (r *recordingBlobStore) Close() error {
	if c, ok := r.inner.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func TestLiveGCSOffloadAndQuarantineReplay(t *testing.T) {
	t.Run("HermeticRoundTrip", TestHermeticOffloadAndQuarantineReplay)
	t.Run("LiveGCSAndBigQueryRoundTrip", testLiveGCSAndBigQueryOffloadRoundTrip)
}

func testLiveGCSAndBigQueryOffloadRoundTrip(t *testing.T) {
	bucket := os.Getenv("BQ_OFFLOAD_TEST_BUCKET")
	if bucket == "" {
		bucket = os.Getenv("BQ_OFFLOAD_BUCKET")
	}
	project := os.Getenv("BQ_PROJECT")
	if bucket == "" || project == "" {
		if os.Getenv("REQUIRE_LIVE_GCS") == "1" {
			t.Fatalf("REQUIRE_LIVE_GCS=1 is set but BQ_PROJECT=%q BQ_OFFLOAD_BUCKET=%q", project, bucket)
		}
		t.Skip("BQ_OFFLOAD_BUCKET (or BQ_OFFLOAD_TEST_BUCKET) or BQ_PROJECT is unset; skipping live GCS + BigQuery offload round-trip")
	}
	location := os.Getenv("BQ_LOCATION")
	if location == "" {
		location = "US"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	runNano := time.Now().UnixNano()
	dataset := testsupport.UniqueEphemeralDatasetID("otel_offload_it")
	prefix := fmt.Sprintf("it-offload-%d", runNano)

	httpClient, _, closeHTTP, err := googlehttp.NewClient(ctx, []string{
		bigqueryapi.BigqueryScope,
		"https://www.googleapis.com/auth/devstorage.read_write",
	})
	if err != nil {
		t.Fatalf("create cleanup/query HTTP client: %v", err)
	}
	admin, err := bq.NewClient(ctx, project, option.WithHTTPClient(httpClient))
	if err != nil {
		closeHTTP()
		t.Fatalf("create BigQuery admin client: %v", err)
	}
	var uploadedURIs []string
	var uriMu sync.Mutex
	seenURI := make(map[string]bool)
	recordURI := func(uri string) {
		if uri == "" {
			return
		}
		uriMu.Lock()
		if !seenURI[uri] {
			seenURI[uri] = true
			uploadedURIs = append(uploadedURIs, uri)
		}
		uriMu.Unlock()
	}

	t.Cleanup(func() {
		if err := admin.Close(); err != nil {
			t.Errorf("close BigQuery admin client: %v", err)
		}
		closeHTTP()
	})
	if err := testsupport.CreateOwnedEphemeralDataset(ctx, admin, dataset, location, t.Cleanup, func(err error) {
		t.Errorf("%v", err)
	}); err != nil {
		t.Fatalf("create dataset %s.%s: %v", project, dataset, err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Minute)
		defer cleanupCancel()
		uriMu.Lock()
		uris := append([]string(nil), uploadedURIs...)
		uriMu.Unlock()
		for _, uri := range uris {
			deleteGCSObject(cleanupCtx, t, httpClient, uri)
		}
		listAndDeleteGCSPrefix(cleanupCtx, t, httpClient, bucket, prefix+"/")
	})

	cfg := validConfig()
	cfg.Project = project
	cfg.Dataset = dataset
	cfg.Location = location
	cfg.AutoCreate.Dataset = false
	cfg.AutoCreate.Tables = true
	cfg.Quarantine.Enabled = true
	cfg.Quarantine.MaxRawPayloadBytes = 256
	cfg.Redaction.Enabled = true
	cfg.Redaction.RedactLogBody = true
	cfg.Redaction.BlockedValuePatterns = []string{`sk-live-secret-token-[0-9a-f]+`}
	cfg.Limits.MaxAttributeCount = 4
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = bucket
	cfg.Offload.Prefix = prefix
	cfg.Offload.Authorizer = "us.live-authorizer"
	cfg.Offload.MinBytes = 256

	settings := component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
	}

	traces, err := newTracesExporter(settings, cfg)
	if err != nil {
		t.Fatalf("newTracesExporter: %v", err)
	}
	if err := traces.start(ctx, nil); err != nil {
		t.Fatalf("traces.start: %v", err)
	}
	rawTraceStore := traces.offloader.Store()
	traces.offloader.SetStore(&recordingBlobStore{inner: rawTraceStore, onWrite: recordURI})
	defer func() {
		if err := shutdownLiveIntegrationWithTimeout(liveIntegrationShutdownTimeout, traces.shutdown); err != nil {
			t.Errorf("traces.shutdown: %v", err)
		}
	}()

	logs, err := newLogsExporter(settings, cfg)
	if err != nil {
		t.Fatalf("newLogsExporter: %v", err)
	}
	if err := logs.start(ctx, nil); err != nil {
		t.Fatalf("logs.start: %v", err)
	}
	logs.offloader.SetStore(&recordingBlobStore{inner: logs.offloader.Store(), onWrite: recordURI})
	defer func() {
		if err := shutdownLiveIntegrationWithTimeout(liveIntegrationShutdownTimeout, logs.shutdown); err != nil {
			t.Errorf("logs.shutdown: %v", err)
		}
	}()

	// Verify live GCS HTTP 412 Precondition Failed idempotent re-upload path
	// (ifGenerationMatch=0 -> fetchExistingGeneration) at the GCSBlobStore boundary.
	dupObject := prefix + "/spans/idempotent_precondition_check.txt"
	dupPayload := []byte("idempotent-gcs-precondition-check-payload")
	gen1, err := traces.offloader.Store().WriteObject(ctx, bucket, dupObject, "text/plain; charset=utf-8", dupPayload)
	if err != nil {
		t.Fatalf("first WriteObject(%s): %v", dupObject, err)
	}
	gen2, err := traces.offloader.Store().WriteObject(ctx, bucket, dupObject, "text/plain; charset=utf-8", dupPayload)
	if err != nil {
		t.Fatalf("second idempotent WriteObject(%s) (HTTP 412 fetchExistingGeneration path): %v", dupObject, err)
	}
	if gen1 == "" || gen1 != gen2 {
		t.Fatalf("idempotent WriteObject generations = (%q, %q), want matching non-empty generation", gen1, gen2)
	}

	const plantedSecret = "sk-live-secret-token-9876543210abcdef"
	td, ld := buildOffloadAndQuarantinePayloads(plantedSecret)

	if err := traces.pushTraceData(ctx, td); err != nil {
		t.Fatalf("pushTraceData: %v", err)
	}
	if err := logs.pushLogData(ctx, ld); err != nil {
		t.Fatalf("pushLogData: %v", err)
	}

	for _, tbl := range []string{cfg.Traces.Table + "_dedup", cfg.Logs.Table + "_dedup", cfg.Quarantine.Table} {
		if err := waitForRows(ctx, admin, project, dataset, tbl); err != nil {
			t.Fatalf("waitForRows(%s): %v", tbl, err)
		}
	}

	fetcher, closeFetcher, err := quarantinereplay.NewGCSObjectFetcher(ctx)
	if err != nil {
		t.Fatalf("NewGCSObjectFetcher: %v", err)
	}
	defer closeFetcher()

	// Verify live BigQuery object_refs on otel_spans_dedup and otel_logs_dedup.
	for _, tc := range []struct {
		table        string
		wantPrefix   string
		wantAttrPath string
		wantMIMEType string
	}{
		{
			table:        cfg.Traces.Table + "_dedup",
			wantPrefix:   "gs://" + bucket + "/" + prefix + "/spans/",
			wantAttrPath: "attributes.gen_ai.prompt",
			wantMIMEType: "text/plain; charset=utf-8",
		},
		{
			table:        cfg.Logs.Table + "_dedup",
			wantPrefix:   "gs://" + bucket + "/" + prefix + "/logs/",
			wantAttrPath: "body",
			wantMIMEType: "text/plain; charset=utf-8",
		},
	} {
		q := admin.Query(fmt.Sprintf(`
			SELECT
				object_refs[OFFSET(0)].uri,
				object_refs[OFFSET(0)].version,
				object_refs[OFFSET(0)].authorizer,
				IF(object_refs[OFFSET(0)].details IS NULL, '', TO_JSON_STRING(object_refs[OFFSET(0)].details))
			FROM `+"`%s.%s.%s`"+`
			WHERE ARRAY_LENGTH(object_refs) > 0
			LIMIT 1
		`, project, dataset, tc.table))
		it, err := q.Read(ctx)
		if err != nil {
			t.Fatalf("query %s object_refs: %v", tc.table, err)
		}
		var vals []bq.Value
		if err := it.Next(&vals); err != nil {
			t.Fatalf("read %s object_refs: %v", tc.table, err)
		}
		uri, _ := vals[0].(string)
		version, _ := vals[1].(string)
		authorizer, _ := vals[2].(string)
		detailsStr, _ := vals[3].(string)
		recordURI(uri)

		if !strings.HasPrefix(uri, tc.wantPrefix) {
			t.Errorf("%s object_refs[0].uri = %q, want prefix %q", tc.table, uri, tc.wantPrefix)
		}
		if version == "" {
			t.Errorf("%s object_refs[0].version is empty", tc.table)
		}
		if authorizer != "us.live-authorizer" {
			t.Errorf("%s object_refs[0].authorizer = %q, want us.live-authorizer", tc.table, authorizer)
		}
		if !strings.Contains(detailsStr, `"gcs_metadata"`) || !strings.Contains(detailsStr, fmt.Sprintf(`"content_type":%q`, tc.wantMIMEType)) {
			t.Errorf("%s object_refs[0].details = %q, want gcs_metadata with content_type %q", tc.table, detailsStr, tc.wantMIMEType)
		}

		blob, err := fetcher(ctx, uri+"?generation="+version)
		if err != nil {
			t.Fatalf("fetch generation-pinned live GCS object %s?generation=%s: %v", uri, version, err)
		}
		if _, wrongGenErr := fetcher(ctx, uri+"?generation=1"); wrongGenErr == nil && version != "1" {
			t.Fatalf("%s live GCS fetch with wrong generation=1 succeeded, want error", tc.table)
		}
		if !strings.Contains(detailsStr, fmt.Sprintf(`"size":%d`, len(blob))) {
			t.Errorf("%s object_refs[0].details = %q, want size %d", tc.table, detailsStr, len(blob))
		}
		sum := sha256.Sum256(blob)
		if wantSHA := hex.EncodeToString(sum[:]); !strings.HasSuffix(uri, "/"+wantSHA) {
			t.Errorf("%s uri = %s, want sha256 suffix /%s", tc.table, uri, wantSHA)
		}
		if strings.Contains(string(blob), plantedSecret) {
			t.Fatalf("%s live GCS object %s contains unredacted secret", tc.table, uri)
		}
		if !strings.Contains(string(blob), "[REDACTED]") {
			t.Errorf("%s live GCS object %s missing [REDACTED] marker", tc.table, uri)
		}
	}

	// Query otel_quarantine and replay via quarantinereplay.Replay + live GCS fetcher.
	q := admin.Query(fmt.Sprintf(`
		SELECT
			signal,
			error_code,
			COALESCE(raw_payload, ''),
			COALESCE(payload_ref.uri, ''),
			COALESCE(payload_ref.version, ''),
			COALESCE(payload_ref.authorizer, ''),
			IF(payload_ref.details IS NULL, '', TO_JSON_STRING(payload_ref.details))
		FROM `+"`%s.%s.%s`"+`
	`, project, dataset, cfg.Quarantine.Table))
	it, err := q.Read(ctx)
	if err != nil {
		t.Fatalf("query otel_quarantine: %v", err)
	}
	var jsonl bytes.Buffer
	enc := json.NewEncoder(&jsonl)
	quarantineCount := 0
	wantQuarantinePrefix := "gs://" + bucket + "/" + prefix + "/quarantine/"
	for {
		var vals []bq.Value
		err := it.Next(&vals)
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			t.Fatalf("read otel_quarantine: %v", err)
		}
		quarantineCount++
		rawPayload, _ := vals[2].(string)
		uri, _ := vals[3].(string)
		recordURI(uri)
		version, _ := vals[4].(string)
		authorizer, _ := vals[5].(string)
		detailsStr, _ := vals[6].(string)

		if rawPayload != "" {
			t.Errorf("quarantine row %d raw_payload = %q, want empty inline payload when offloaded", quarantineCount, rawPayload)
		}
		if !strings.HasPrefix(uri, wantQuarantinePrefix) {
			t.Errorf("quarantine row %d payload_ref.uri = %q, want prefix %q", quarantineCount, uri, wantQuarantinePrefix)
		}
		if version == "" {
			t.Errorf("quarantine row %d payload_ref.version is empty", quarantineCount)
		}
		if authorizer != "us.live-authorizer" {
			t.Errorf("quarantine row %d payload_ref.authorizer = %q, want us.live-authorizer", quarantineCount, authorizer)
		}
		if detailsStr == "" {
			t.Errorf("quarantine row %d payload_ref.details is empty", quarantineCount)
		}

		qBlob, err := fetcher(ctx, uri+"?generation="+version)
		if err != nil {
			t.Fatalf("fetch generation-pinned quarantine GCS object %s?generation=%s: %v", uri, version, err)
		}
		if _, wrongGenErr := fetcher(ctx, uri+"?generation=1"); wrongGenErr == nil && version != "1" {
			t.Errorf("quarantine row %d live GCS fetch with wrong generation=1 succeeded, want error", quarantineCount)
		}
		qSum := sha256.Sum256(qBlob)
		qWantSHA := hex.EncodeToString(qSum[:])
		if !strings.Contains(detailsStr, qWantSHA) {
			t.Errorf("quarantine row %d payload_ref.details = %q, want sha256 %s", quarantineCount, detailsStr, qWantSHA)
		}
		if strings.Contains(string(qBlob), plantedSecret) {
			t.Fatalf("quarantine GCS object %s contains unredacted secret", uri)
		}
		if !strings.Contains(string(qBlob), "[REDACTED]") {
			t.Errorf("quarantine GCS object %s missing [REDACTED] marker", uri)
		}

		row := quarantinereplay.Record{
			Signal:     vals[0].(string),
			ErrorCode:  vals[1].(string),
			RawPayload: rawPayload,
			PayloadRef: &quarantinereplay.ObjectRef{
				URI:        uri,
				Version:    version,
				Authorizer: authorizer,
				Details:    json.RawMessage(detailsStr),
			},
		}
		if err := enc.Encode(row); err != nil {
			t.Fatalf("encode quarantine row: %v", err)
		}
	}
	if quarantineCount != 2 {
		t.Fatalf("otel_quarantine rows = %d, want 2", quarantineCount)
	}

	liveSink := quarantinereplay.NewMemorySink()
	res, err := quarantinereplay.Replay(ctx, &jsonl, liveSink, quarantinereplay.Options{
		ObjectFetcher: fetcher,
	})
	if err != nil {
		t.Fatalf("live quarantinereplay.Replay: %v", err)
	}
	if res.TotalRead != 2 || res.ReplayedSpans != 1 || res.ReplayedLogs != 1 || res.FailedUnmarshal != 0 || res.FailedExport != 0 {
		t.Fatalf("live Replay Summary = %+v, want TotalRead=2 ReplayedSpans=1 ReplayedLogs=1 Failed=0", res)
	}
	if len(liveSink.Traces) != 1 || len(liveSink.Logs) != 1 {
		t.Fatalf("live replayed batches traces=%d logs=%d, want 1 and 1", len(liveSink.Traces), len(liveSink.Logs))
	}
	if err := assertReplayedBatchesRedacted(liveSink, plantedSecret); err != nil {
		t.Fatalf("live replayed sink redaction check: %v", err)
	}
}

func listAndDeleteGCSPrefix(ctx context.Context, t *testing.T, httpClient *stdhttp.Client, bucket, prefix string) {
	t.Helper()
	pageToken := ""
	for {
		listURL := fmt.Sprintf("https://storage.googleapis.com/storage/v1/b/%s/o?prefix=%s",
			url.PathEscape(bucket), url.QueryEscape(prefix))
		if pageToken != "" {
			listURL += "&pageToken=" + url.QueryEscape(pageToken)
		}
		req, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodGet, listURL, nil)
		if err != nil {
			t.Errorf("build GCS list request for gs://%s/%s: %v", bucket, prefix, err)
			return
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Errorf("list GCS prefix gs://%s/%s: %v", bucket, prefix, err)
			return
		}
		if resp.StatusCode == stdhttp.StatusForbidden {
			// Under prefix-scoped conditional roles/storage.objectUser, bucket-wide
			// storage.objects.list may return 403; per-object deleteGCSObject via
			// recordingBlobStore already deleted all uploaded objects above.
			_ = resp.Body.Close()
			return
		}
		if resp.StatusCode != stdhttp.StatusOK {
			_ = resp.Body.Close()
			t.Errorf("list GCS prefix gs://%s/%s returned HTTP %d", bucket, prefix, resp.StatusCode)
			return
		}
		var payload struct {
			NextPageToken string `json:"nextPageToken"`
			Items         []struct {
				Name string `json:"name"`
			} `json:"items"`
		}
		decodeErr := json.NewDecoder(resp.Body).Decode(&payload)
		_ = resp.Body.Close()
		if decodeErr != nil {
			t.Errorf("decode GCS list response for gs://%s/%s: %v", bucket, prefix, decodeErr)
			return
		}
		for _, item := range payload.Items {
			if item.Name != "" {
				deleteGCSObject(ctx, t, httpClient, "gs://"+bucket+"/"+item.Name)
			}
		}
		if payload.NextPageToken == "" {
			return
		}
		pageToken = payload.NextPageToken
	}
}

func deleteGCSObject(ctx context.Context, t *testing.T, httpClient *stdhttp.Client, gsURI string) {
	t.Helper()
	rest := strings.TrimPrefix(gsURI, "gs://")
	bucket, object, ok := strings.Cut(rest, "/")
	if !ok || bucket == "" || object == "" {
		return
	}
	endpoint := fmt.Sprintf("https://storage.googleapis.com/storage/v1/b/%s/o/%s",
		url.PathEscape(bucket), url.PathEscape(object))
	req, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodDelete, endpoint, nil)
	if err != nil {
		t.Errorf("build GCS delete request for %s: %v", gsURI, err)
		return
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Errorf("delete GCS object %s: %v", gsURI, err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != stdhttp.StatusNoContent && resp.StatusCode != stdhttp.StatusOK && resp.StatusCode != stdhttp.StatusNotFound {
		t.Errorf("delete GCS object %s returned HTTP %d", gsURI, resp.StatusCode)
	}
}

func checkIntegrationOffloadLiveShutdownsSource(src string) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "integration_offload_live_test.go", src, parser.AllErrors)
	if err != nil {
		return fmt.Errorf("parse integration_offload_live_test.go: %w", err)
	}

	var (
		problems               []string
		deferredBoundedTargets = make(map[string]bool)
		isUnboundedCtxExpr     = func(expr ast.Expr) bool {
			call, ok := expr.(*ast.CallExpr)
			if !ok {
				return false
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return false
			}
			pkg, ok := sel.X.(*ast.Ident)
			return ok && pkg.Name == "context" && (sel.Sel.Name == "Background" || sel.Sel.Name == "TODO")
		}
		isShutdownMethodCall = func(expr ast.Expr) (string, bool) {
			call, ok := expr.(*ast.CallExpr)
			if !ok {
				return "", false
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return "", false
			}
			if sel.Sel.Name == "shutdown" || sel.Sel.Name == "Shutdown" {
				return sel.Sel.Name, true
			}
			return "", false
		}
	)

	hasTargetFunc := false
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		isTargetFunc := fn.Name.Name == "testLiveGCSAndBigQueryOffloadRoundTrip"
		if isTargetFunc {
			hasTargetFunc = true
		}

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.ExprStmt:
				if name, ok := isShutdownMethodCall(node.X); ok {
					problems = append(problems, fmt.Sprintf(
						"unhandled %s return error at %s", name, fset.Position(node.Pos()),
					))
				}
				if call, ok := node.X.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "shutdownLiveIntegrationWithTimeout" {
						problems = append(problems, fmt.Sprintf(
							"unhandled shutdownLiveIntegrationWithTimeout error at %s",
							fset.Position(node.Pos()),
						))
					}
				}
			case *ast.AssignStmt:
				for i, rhs := range node.Rhs {
					if i < len(node.Lhs) {
						if lhsID, ok := node.Lhs[i].(*ast.Ident); ok && lhsID.Name == "_" {
							if name, ok := isShutdownMethodCall(rhs); ok {
								problems = append(problems, fmt.Sprintf(
									"discarded %s return error at %s", name, fset.Position(node.Pos()),
								))
							}
							if call, ok := rhs.(*ast.CallExpr); ok {
								if id, ok := call.Fun.(*ast.Ident); ok &&
									id.Name == "shutdownLiveIntegrationWithTimeout" {
									problems = append(problems, fmt.Sprintf(
										"discarded shutdownLiveIntegrationWithTimeout error at %s",
										fset.Position(node.Pos()),
									))
								}
							}
						}
					}
				}
			case *ast.CallExpr:
				if name, ok := isShutdownMethodCall(node); ok &&
					len(node.Args) > 0 && isUnboundedCtxExpr(node.Args[0]) {
					problems = append(problems, fmt.Sprintf(
						"unbounded %s(context.Background/TODO) call at %s",
						name, fset.Position(node.Pos()),
					))
				}
			case *ast.DeferStmt:
				if !isTargetFunc || node.Call == nil {
					return true
				}
				var (
					targetName   string
					errAssigned  string
					errDiscarded bool
					errReported  bool
				)
				ast.Inspect(node.Call, func(dn ast.Node) bool {
					switch d := dn.(type) {
					case *ast.AssignStmt:
						for i, rhs := range d.Rhs {
							call, ok := rhs.(*ast.CallExpr)
							if ok {
								id, idOK := call.Fun.(*ast.Ident)
								if idOK && id.Name == "shutdownLiveIntegrationWithTimeout" &&
									len(call.Args) == 2 {
									if sel, ok := call.Args[1].(*ast.SelectorExpr); ok {
										if recv, ok := sel.X.(*ast.Ident); ok && sel.Sel.Name == "shutdown" {
											targetName = recv.Name
										}
									}
									if i < len(d.Lhs) {
										if lhsID, ok := d.Lhs[i].(*ast.Ident); ok && lhsID.Name != "_" {
											errAssigned = lhsID.Name
										}
									}
								}
							}
							if i < len(d.Lhs) {
								if lhsID, ok := d.Lhs[i].(*ast.Ident); ok &&
									lhsID.Name == "_" && errAssigned != "" {
									if rhsID, ok := rhs.(*ast.Ident); ok && rhsID.Name == errAssigned {
										errDiscarded = true
									}
								}
							}
						}
					case *ast.CallExpr:
						if sel, ok := d.Fun.(*ast.SelectorExpr); ok {
							if recv, ok := sel.X.(*ast.Ident); ok && (recv.Name == "t" || recv.Name == "tb") {
								switch sel.Sel.Name {
								case "Errorf", "Error", "Fatalf", "Fatal":
									for _, arg := range d.Args {
										if id, ok := arg.(*ast.Ident); ok &&
											errAssigned != "" && id.Name == errAssigned {
											errReported = true
										}
									}
								}
							}
						}
					}
					return true
				})
				if targetName != "" && !errDiscarded && errReported {
					deferredBoundedTargets[targetName] = true
				}
			}
			return true
		})
	}
	if !hasTargetFunc {
		return errors.New("missing testLiveGCSAndBigQueryOffloadRoundTrip function")
	}

	for _, want := range []string{"traces", "logs"} {
		if !deferredBoundedTargets[want] {
			problems = append(problems, fmt.Sprintf(
				"expected deferred bounded shutdown reporting errors for %s.shutdown", want,
			))
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func TestIntegrationOffloadLiveShutdownsBounded(t *testing.T) {
	raw, err := os.ReadFile("integration_offload_live_test.go")
	if err != nil {
		t.Fatalf("read integration_offload_live_test.go: %v", err)
	}
	src := string(raw)
	if err := checkIntegrationOffloadLiveShutdownsSource(src); err != nil {
		t.Fatalf("checkIntegrationOffloadLiveShutdownsSource failed: %v", err)
	}

	tracesDeferBody := "if err := shutdownLiveIntegrationWithTimeout(" +
		"liveIntegrationShutdownTimeout, traces.shutdown); err != nil {\n" +
		"\t\t\tt.Errorf(\"traces.shutdown: %v\", err)\n\t\t}"
	logsDeferBody := "if err := shutdownLiveIntegrationWithTimeout(" +
		"liveIntegrationShutdownTimeout, logs.shutdown); err != nil {\n" +
		"\t\t\tt.Errorf(\"logs.shutdown: %v\", err)\n\t\t}"

	cases := []struct {
		name      string
		old       string
		new       string
		appendSrc string
		wantErr   string
	}{
		{
			name:    "rejects unbounded traces.shutdown(context.Background())",
			old:     tracesDeferBody,
			new:     "_ = traces.shutdown(context.Background())",
			wantErr: "unbounded shutdown",
		},
		{
			name:    "rejects unbounded logs.shutdown(context.TODO())",
			old:     logsDeferBody,
			new:     "_ = logs.shutdown(context.TODO())",
			wantErr: "unbounded shutdown",
		},
		{
			name:    "rejects discarded shutdownLiveIntegrationWithTimeout error",
			old:     tracesDeferBody,
			new:     "_ = shutdownLiveIntegrationWithTimeout(liveIntegrationShutdownTimeout, traces.shutdown)",
			wantErr: "discarded shutdownLiveIntegrationWithTimeout error",
		},
		{
			name:    "rejects suppressed error inside deferred bounded shutdown",
			old:     "t.Errorf(\"logs.shutdown: %v\", err)",
			new:     "_ = err",
			wantErr: "expected deferred bounded shutdown reporting errors for logs.shutdown",
		},
		{
			name:    "rejects non-testing logger.Error instead of t.Errorf",
			old:     "t.Errorf(\"logs.shutdown: %v\", err)",
			new:     "logger.Error(\"logs.shutdown\", err)",
			wantErr: "expected deferred bounded shutdown reporting errors for logs.shutdown",
		},
		{
			name: "rejects unbounded shutdown in helper function",
			appendSrc: "\nfunc helperCleanup(traces interface{ shutdown(context.Context) error }) {\n" +
				"\t_ = traces.shutdown(context.Background())\n}\n",
			wantErr: "unbounded shutdown",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mutated string
			if tc.appendSrc != "" {
				mutated = src + tc.appendSrc
			} else {
				if !strings.Contains(src, tc.old) {
					t.Fatalf("source missing expected snippet %q", tc.old)
				}
				mutated = strings.Replace(src, tc.old, tc.new, 1)
			}
			err := checkIntegrationOffloadLiveShutdownsSource(mutated)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}
