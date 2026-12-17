// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/config/configstorage"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	deploymentModelsDocRelPath = "docs/deployment-models.md"
	dmDeployReadmeRef          = "../deploy/README.md#safe-autoscaling-hpa-persistent-queue-scale-down-and-metrics-adapter-rules"
	dmHighVolumeValuesRef      = "../deploy/helm/bigquery-otel-collector/values-high-volume-logs.yaml"
)

type dmValidatedProfile struct {
	line int
	id   string
	doc  map[string]any
	cfg  *bigqueryexporter.Config
}

func dmDecodeAndValidateProfiles(docName, markdown string) ([]dmValidatedProfile, []string) {
	var probs []string
	blocks, unclosedLine := tsExtractCodeBlocks(markdown)
	if unclosedLine > 0 {
		probs = append(probs, fmt.Sprintf("%s:%d: unclosed fenced code block", docName, unclosedLine))
	}

	factory := bigqueryexporter.NewFactory()
	var profiles []dmValidatedProfile

	for _, blk := range blocks {
		if blk.lang != "yaml" && blk.lang != "yml" {
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(blk.body), &doc); err != nil {
			probs = append(probs, fmt.Sprintf("%s:%d: invalid YAML block: %v", docName, blk.line, err))
			continue
		}
		exportersRaw, hasExporters := doc["exporters"]
		if !hasExporters {
			continue
		}
		exporters, ok := exportersRaw.(map[string]any)
		if !ok {
			probs = append(probs, fmt.Sprintf("%s:%d: exporters block must be a YAML mapping", docName, blk.line))
			continue
		}
		if len(exporters) == 0 {
			probs = append(probs, fmt.Sprintf("%s:%d: exporters block must not be empty", docName, blk.line))
			continue
		}
		for _, id := range slices.Sorted(maps.Keys(exporters)) {
			suffix, named := strings.CutPrefix(id, "bigquery/")
			if id != "bigquery" && !named {
				probs = append(probs, fmt.Sprintf("%s:%d: unexpected non-bigquery exporter key %q", docName, blk.line, id))
				continue
			}
			if named && strings.TrimSpace(suffix) == "" {
				probs = append(probs, fmt.Sprintf("%s:%d: invalid named exporter key %q", docName, blk.line, id))
				continue
			}
			bqMap, ok := exporters[id].(map[string]any)
			if !ok {
				probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s must be a YAML mapping", docName, blk.line, id))
				continue
			}
			cfg := factory.CreateDefaultConfig().(*bigqueryexporter.Config)
			cm := confmap.NewFromStringMap(bqMap)
			if err := cm.Unmarshal(cfg); err != nil {
				probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s unmarshal failed: %v", docName, blk.line, id, err))
				continue
			}
			if err := cfg.Validate(); err != nil {
				probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s Validate() failed: %v", docName, blk.line, id, err))
				continue
			}
			if err := confmap.Validate(cfg); err != nil {
				probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s confmap.Validate() failed: %v", docName, blk.line, id, err))
				continue
			}
			if cfg.QueueSettings.HasValue() && cfg.QueueSettings.Get().StorageID.HasValue() {
				storageID := cfg.QueueSettings.Get().StorageID.Get().ComponentID().String()
				probs = append(probs, checkRecipeStorageExtensionWiring(docName, blk.line, id, storageID, doc)...)
			}
			if cfg.QueueSettings.HasValue() && cfg.QueueSettings.Get().Batch.HasValue() {
				batchCfg := cfg.QueueSettings.Get().Batch.Get()
				if cfg.Logs.SynthesizeInsertID && batchCfg.MaxSize != 0 {
					probs = append(probs, fmt.Sprintf("%s:%d: exporters.%s sets sending_queue.batch.max_size=%d while logs.synthesize_insert_id=true; must be 0 so intra-batch ordinals are not split", docName, blk.line, id, batchCfg.MaxSize))
				}
			}
			profiles = append(profiles, dmValidatedProfile{
				line: blk.line,
				id:   id,
				doc:  doc,
				cfg:  cfg,
			})
		}
	}
	return profiles, probs
}

func dmIsLowLatencyTracesProfile(cfg *bigqueryexporter.Config) bool {
	if !cfg.QueueSettings.HasValue() {
		return false
	}
	q := cfg.QueueSettings.Get()
	if q.Sizer != exporterhelper.RequestSizerTypeRequests || !q.Batch.HasValue() {
		return false
	}
	b := q.Batch.Get()
	return b.Sizer == exporterhelper.RequestSizerTypeItems &&
		b.MinSize == 0 &&
		b.MaxSize == 0 &&
		b.FlushTimeout == 200*time.Millisecond
}

func dmIsHighVolumeLogsProfile(cfg *bigqueryexporter.Config) bool {
	if !cfg.QueueSettings.HasValue() {
		return false
	}
	q := cfg.QueueSettings.Get()
	if q.Sizer != exporterhelper.RequestSizerTypeRequests || q.QueueSize < 10000 || !q.Batch.HasValue() {
		return false
	}
	b := q.Batch.Get()
	return b.Sizer == exporterhelper.RequestSizerTypeItems &&
		b.MinSize == 0 &&
		b.MaxSize == 0 &&
		b.FlushTimeout == 200*time.Millisecond &&
		cfg.Logs.SynthesizeInsertID &&
		cfg.Write.StreamPoolSize >= 8 &&
		cfg.Write.Backpressure.Enabled &&
		cfg.BackOffConfig.Enabled &&
		cfg.BackOffConfig.MaxElapsedTime >= 900*time.Second
}

func dmRelativeLinkProblems(repoRoot, docRelPath, markdown string) []string {
	var probs []string
	docDir := path.Dir(docRelPath)
	anchorsCache := map[string]map[string]bool{}
	loadAnchors := func(rel string) (map[string]bool, error) {
		if a, ok := anchorsCache[rel]; ok {
			return a, nil
		}
		abs := filepath.Join(repoRoot, filepath.FromSlash(rel))
		raw, err := os.ReadFile(abs)
		if err != nil {
			return nil, err
		}
		a := tsHeadingAnchors(string(raw))
		anchorsCache[rel] = a
		return a, nil
	}

	anchorsCache[docRelPath] = tsHeadingAnchors(markdown)
	fenceLen := 0
	for lineNo, line := range strings.Split(docsNormalizeEOL(markdown), "\n") {
		trimmed := strings.TrimSpace(line)
		runLen := leadingBackticks(trimmed)
		if fenceLen == 0 {
			if runLen >= 3 {
				fenceLen = runLen
				continue
			}
		} else {
			if runLen >= fenceLen && strings.TrimSpace(trimmed[runLen:]) == "" {
				fenceLen = 0
			}
			continue
		}
		for _, m := range tsMDLinkRE.FindAllStringSubmatch(line, -1) {
			rawTarget := m[1]
			if strings.HasPrefix(rawTarget, "http://") || strings.HasPrefix(rawTarget, "https://") || strings.HasPrefix(rawTarget, "mailto:") {
				continue
			}
			parsed, err := url.Parse(rawTarget)
			if err != nil {
				probs = append(probs, fmt.Sprintf("%s:%d: invalid link %q: %v", docRelPath, lineNo+1, rawTarget, err))
				continue
			}
			targetRel := docRelPath
			if parsed.Path != "" {
				targetRel = path.Clean(path.Join(docDir, parsed.Path))
				abs := filepath.Join(repoRoot, filepath.FromSlash(targetRel))
				if _, err := os.Stat(abs); err != nil {
					probs = append(probs, fmt.Sprintf("%s:%d: broken link %q (resolved to %q): %v", docRelPath, lineNo+1, rawTarget, targetRel, err))
					continue
				}
			}
			if parsed.Fragment != "" {
				anchors, err := loadAnchors(targetRel)
				if err != nil {
					probs = append(probs, fmt.Sprintf("%s:%d: cannot load anchors for %q: %v", docRelPath, lineNo+1, targetRel, err))
					continue
				}
				if !anchors[parsed.Fragment] {
					probs = append(probs, fmt.Sprintf("%s:%d: broken link %q: missing heading anchor #%s in %s", docRelPath, lineNo+1, rawTarget, parsed.Fragment, targetRel))
				}
			}
		}
	}
	return probs
}

func deploymentModelsProblems(repoRoot, docRelPath, markdown string) []string {
	markdown = docsNormalizeEOL(markdown)
	var probs []string

	probs = append(probs, dmRelativeLinkProblems(repoRoot, docRelPath, markdown)...)

	requiredTokens := []struct {
		token string
		why   string
	}{
		{"sending_queue.batch", "section documenting sending_queue.batch sizing profiles"},
		{"v0.166.0", "Collector v0.166.0+ queue/batch validation semantics"},
		{"8192", "note on upstream exporterhelper default batch.min_size=8192"},
		{"sending_queue.sizer", "guidance on pairing sending_queue.sizer with sending_queue.batch.sizer"},
		{"intra-batch", "explanation of intra-batch ordinal insert_id synthesis"},
		{"logs.synthesize_insert_id", "rule linking sending_queue.batch.max_size: 0 to logs.synthesize_insert_id"},
		{"write.max_request_bytes", "explanation that write.max_request_bytes bounds post-transform AppendRows RPCs"},
		{dmDeployReadmeRef, "cross-reference to deploy/README.md autoscaling & batching rules"},
		{dmHighVolumeValuesRef, "cross-reference to values-high-volume-logs.yaml"},
	}
	for _, req := range requiredTokens {
		if !strings.Contains(markdown, req.token) {
			probs = append(probs, fmt.Sprintf("%s: missing %q (%s)", docRelPath, req.token, req.why))
		}
	}

	profiles, blockProbs := dmDecodeAndValidateProfiles(docRelPath, markdown)
	probs = append(probs, blockProbs...)

	hasLowLatency := false
	hasHighVolume := false
	for _, p := range profiles {
		if dmIsLowLatencyTracesProfile(p.cfg) && strings.Contains(p.id, "traces") || (p.id == "bigquery" && dmIsLowLatencyTracesProfile(p.cfg) && !dmIsHighVolumeLogsProfile(p.cfg)) {
			hasLowLatency = true
		}
		if dmIsHighVolumeLogsProfile(p.cfg) {
			hasHighVolume = true
		}
	}
	if !hasLowLatency {
		probs = append(probs, fmt.Sprintf("%s: missing validated low-latency agent traces exporters.bigquery profile (sending_queue.sizer=requests, batch.sizer=items, min_size=0, max_size=0, flush_timeout=200ms)", docRelPath))
	}
	if !hasHighVolume {
		probs = append(probs, fmt.Sprintf("%s: missing validated high-volume access logs exporters.bigquery profile (sending_queue.sizer=requests, queue_size>=10000, batch.sizer=items, min_size=0, max_size=0, flush_timeout=200ms, logs.synthesize_insert_id=true, write.stream_pool_size>=8, write.backpressure.enabled=true, retry_on_failure.max_elapsed_time>=900s)", docRelPath))
	}
	return probs
}

func dmConfigureFakeEndpoint(cfg *bigqueryexporter.Config, srv *bqfake.Server) {
	cfg.AutoCreate = bigqueryexporter.AutoCreateConfig{}
	cfg.Endpoint = bigqueryexporter.EndpointConfig{
		URL:                   srv.Addr(),
		Insecure:              true,
		WithoutAuthentication: true,
	}
	if cfg.TimeoutSettings.Timeout < 30*time.Second {
		cfg.TimeoutSettings.Timeout = 30 * time.Second
	}
	if cfg.QueueSettings.HasValue() {
		q := *cfg.QueueSettings.Get()
		// Exercise exporterhelper's QueueBatch in-process without requiring
		// a host file_storage extension.
		q.StorageID = configoptional.None[configstorage.ID]()
		*cfg.QueueSettings.Get() = q
	}
}

func dmExportIdenticalLogsAndCountDistinctInsertIDs(t *testing.T, cfg *bigqueryexporter.Config, count int) (totalRows, distinctIDs int) {
	t.Helper()
	srv := bqfake.NewServer(t)
	cfgCopy := *cfg
	if cfgCopy.QueueSettings.HasValue() {
		qCopy := *cfgCopy.QueueSettings.Get()
		if qCopy.Batch.HasValue() {
			bCopy := *qCopy.Batch.Get()
			qCopy.Batch = configoptional.Some(bCopy)
		}
		cfgCopy.QueueSettings = configoptional.Some(qCopy)
	}
	dmConfigureFakeEndpoint(&cfgCopy, srv)

	ctx := context.Background()
	exp, err := bigqueryexporter.CreateLogsExporter(ctx, exportertest.NewNopSettings(metadata.Type), &cfgCopy)
	require.NoError(t, err)
	require.NoError(t, exp.Start(ctx, componenttest.NewNopHost()))

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "edge-proxy")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("envoy.access")
	ts := pcommon.NewTimestampFromTime(time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC))
	for range count {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(ts)
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.SetSeverityText("INFO")
		lr.Body().SetStr("GET /healthz 200")
		lr.Attributes().PutInt("http.response.status_code", 200)
	}

	require.NoError(t, exp.ConsumeLogs(ctx, ld))
	require.NoError(t, exp.Shutdown(ctx))

	rows := srv.Rows("otel_logs")
	distinct := make(map[string]struct{}, len(rows))
	for i, row := range rows {
		id, _ := row["insert_id"].(string)
		if !strings.HasPrefix(id, schema.InsertIDPrefixV1) {
			t.Fatalf("row %d insert_id = %q, want %q prefix", i, id, schema.InsertIDPrefixV1)
		}
		distinct[id] = struct{}{}
	}
	return len(rows), len(distinct)
}

func dmExportOneTraceSpan(t *testing.T, cfg *bigqueryexporter.Config) int {
	t.Helper()
	srv := bqfake.NewServer(t)
	cfgCopy := *cfg
	if cfgCopy.QueueSettings.HasValue() {
		qCopy := *cfgCopy.QueueSettings.Get()
		if qCopy.Batch.HasValue() {
			bCopy := *qCopy.Batch.Get()
			qCopy.Batch = configoptional.Some(bCopy)
		}
		cfgCopy.QueueSettings = configoptional.Some(qCopy)
	}
	dmConfigureFakeEndpoint(&cfgCopy, srv)

	ctx := context.Background()
	exp, err := bigqueryexporter.CreateTracesExporter(ctx, exportertest.NewNopSettings(metadata.Type), &cfgCopy)
	require.NoError(t, err)
	require.NoError(t, exp.Start(ctx, componenttest.NewNopHost()))

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "adk-agent")
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("gen_ai.agent")
	sp := ss.Spans().AppendEmpty()
	sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	sp.SetName("invoke_agent")
	ts := pcommon.NewTimestampFromTime(time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC))
	sp.SetStartTimestamp(ts)
	sp.SetEndTimestamp(ts + pcommon.Timestamp(time.Millisecond))

	require.NoError(t, exp.ConsumeTraces(ctx, td))
	require.NoError(t, exp.Shutdown(ctx))
	return len(srv.Rows("otel_spans"))
}

func TestDeploymentModelsSendingQueueBatchProfiles(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	raw := testsupport.ReadRepoText(t, deploymentModelsDocRelPath)
	doc := docsNormalizeEOL(raw)

	for _, p := range deploymentModelsProblems(repoRoot, deploymentModelsDocRelPath, doc) {
		t.Error(p)
	}

	t.Run("crlf_normalization_passes", func(t *testing.T) {
		crlfDoc := strings.ReplaceAll(doc, "\n", "\r\n")
		require.Empty(t, deploymentModelsProblems(repoRoot, deploymentModelsDocRelPath, crlfDoc))
	})

	profiles, probs := dmDecodeAndValidateProfiles(deploymentModelsDocRelPath, doc)
	require.Empty(t, probs)

	var lowLatencyCfg, highVolumeCfg *bigqueryexporter.Config
	for _, p := range profiles {
		if (strings.Contains(p.id, "traces") || (p.id == "bigquery" && !dmIsHighVolumeLogsProfile(p.cfg))) && dmIsLowLatencyTracesProfile(p.cfg) {
			lowLatencyCfg = p.cfg
		}
		if dmIsHighVolumeLogsProfile(p.cfg) {
			highVolumeCfg = p.cfg
		}
	}
	require.NotNil(t, lowLatencyCfg, "missing decoded low-latency agent traces profile")
	require.NotNil(t, highVolumeCfg, "missing decoded high-volume access logs profile")

	t.Run("low_latency_traces_profile_exports_span", func(t *testing.T) {
		require.Equal(t, 1, dmExportOneTraceSpan(t, lowLatencyCfg))
	})

	t.Run("high_volume_logs_profile_preserves_6000_distinct_insert_ids", func(t *testing.T) {
		totalRows, distinctIDs := dmExportIdenticalLogsAndCountDistinctInsertIDs(t, highVolumeCfg, 6000)
		require.Equal(t, 6000, totalRows)
		require.Equal(t, 6000, distinctIDs)

		// Negative control: pre-transform max_size=4000 splits the 6,000-record
		// batch and resets intra_batch_ordinal, collapsing distinct insert_ids to 4,000.
		splitCfg := *highVolumeCfg
		qCopy := *highVolumeCfg.QueueSettings.Get()
		bCopy := *qCopy.Batch.Get()
		bCopy.MaxSize = 4000
		qCopy.Batch = configoptional.Some(bCopy)
		splitCfg.QueueSettings = configoptional.Some(qCopy)

		splitTotal, splitDistinct := dmExportIdenticalLogsAndCountDistinctInsertIDs(t, &splitCfg, 6000)
		require.Equal(t, 6000, splitTotal)
		require.Equal(t, 4000, splitDistinct)
	})
}

func TestDeploymentModelsRejectsMutations(t *testing.T) {
	repoRoot := testsupport.RepoRoot(t)
	base := docsNormalizeEOL(testsupport.ReadRepoText(t, deploymentModelsDocRelPath))
	require.Empty(t, deploymentModelsProblems(repoRoot, deploymentModelsDocRelPath, base), "clean baseline must have zero problems")

	cases := []struct {
		name     string
		mutate   func(string) string
		wantSubs string
	}{
		{
			name: "missing_deploy_readme_cross_reference",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, dmDeployReadmeRef, "../deploy/README.md")
			},
			wantSubs: dmDeployReadmeRef,
		},
		{
			name: "missing_values_high_volume_logs_cross_reference",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, dmHighVolumeValuesRef, "../deploy/helm/bigquery-otel-collector/values.yaml")
			},
			wantSubs: dmHighVolumeValuesRef,
		},
		{
			name: "invalid_batch_sizer_requests",
			mutate: func(s string) string {
				return strings.Replace(s, "        sizer: items", "        sizer: requests", 1)
			},
			wantSubs: "Validate() failed",
		},
		{
			name: "non_zero_max_size_with_synthesize_insert_id",
			mutate: func(s string) string {
				return strings.Replace(s, "        max_size: 0", "        max_size: 4000", 1)
			},
			wantSubs: "max_size=4000",
		},
		{
			name: "min_size_greater_than_max_size",
			mutate: func(s string) string {
				out := strings.ReplaceAll(s, "synthesize_insert_id: true", "synthesize_insert_id: false")
				out = strings.Replace(out, "        min_size: 0", "        min_size: 5000", 1)
				return strings.Replace(out, "        max_size: 0", "        max_size: 4000", 1)
			},
			wantSubs: "Validate() failed",
		},
		{
			name: "unknown_batch_field",
			mutate: func(s string) string {
				return strings.Replace(s, "        flush_timeout: 200ms", "        flush_timeout: 200ms\n        unknown_field: 1", 1)
			},
			wantSubs: "unmarshal failed",
		},
		{
			name: "broken_heading_anchor",
			mutate: func(s string) string {
				return strings.Replace(s, dmDeployReadmeRef, "../deploy/README.md#nonexistent-anchor", 1)
			},
			wantSubs: "missing heading anchor #nonexistent-anchor",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mutate(base)
			require.NotEqual(t, base, mutated, "mutation %s did not alter markdown", tc.name)
			probs := deploymentModelsProblems(repoRoot, deploymentModelsDocRelPath, mutated)
			if !slices.ContainsFunc(probs, func(p string) bool { return strings.Contains(p, tc.wantSubs) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, probs)
			}
		})
	}
}
