// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestToBigQueryPreservesCompleteSchema(t *testing.T) {
	got, err := ToBigQuery(&storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		{Name: "required_string", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
		{Name: "optional_json", Type: storagepb.TableFieldSchema_JSON, Mode: storagepb.TableFieldSchema_NULLABLE},
		{
			Name: "nested", Type: storagepb.TableFieldSchema_STRUCT, Mode: storagepb.TableFieldSchema_REPEATED,
			Fields: []*storagepb.TableFieldSchema{
				{Name: "at", Type: storagepb.TableFieldSchema_TIMESTAMP, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "count", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_REQUIRED},
			},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	want := bq.Schema{
		{Name: "required_string", Type: bq.StringFieldType, Required: true},
		{Name: "optional_json", Type: bq.JSONFieldType},
		{
			Name: "nested", Type: bq.RecordFieldType, Repeated: true,
			Schema: bq.Schema{
				{Name: "at", Type: bq.TimestampFieldType},
				{Name: "count", Type: bq.IntegerFieldType, Required: true},
			},
		},
	}
	assertBigQuerySchemaEqual(t, got, want)
}

func TestBigQuerySchemaRoundTripPreservesCanonicalContracts(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   *storagepb.TableSchema
	}{
		{name: "spans", in: SpansTableSchema()},
		{name: "logs", in: LogsTableSchema()},
		{name: "metrics", in: MetricsTableSchema()},
		{name: "quarantine", in: QuarantineTableSchema()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bqs, err := ToBigQuery(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			got, err := FromBigQuery(bqs)
			if err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(got, tc.in) {
				t.Fatalf("schema changed across conversion\ngot:  %v\nwant: %v", got, tc.in)
			}
		})
	}
}

// DestinationMetadata is what auto-create applies, so the partitioning,
// clustering and view it returns are the physical layout of every table the
// exporter creates.
func TestDestinationMetadata(t *testing.T) {
	for _, tc := range []struct {
		name          string
		in            *storagepb.TableSchema
		partitionType bq.TimePartitioningType
		partition     string
		cluster       []string
		viewQuery     string
	}{
		{
			name:          "spans",
			in:            SpansTableSchema(),
			partitionType: bq.HourPartitioningType,
			partition:     "start_time",
			cluster:       []string{"service_name", "trace_id", "name"},
			viewQuery:     SpansDedupViewQuery,
		},
		{
			name:          "logs",
			in:            LogsTableSchema(),
			partitionType: bq.DayPartitioningType,
			partition:     "timestamp",
			cluster:       []string{"service_name", "trace_id", "severity_number"},
			viewQuery:     LogsDedupViewQuery,
		},
		{
			name:          "metrics",
			in:            MetricsTableSchema(),
			partitionType: bq.DayPartitioningType,
			partition:     "timestamp",
			cluster:       []string{"service_name", "metric_name", "metric_type"},
			viewQuery:     MetricsDedupViewQuery,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			md, view, err := DestinationMetadata(tc.in, "proj", "ds", "tbl")
			if err != nil {
				t.Fatal(err)
			}
			if tp := md.TimePartitioning; tp == nil || tp.Type != tc.partitionType || tp.Field != tc.partition {
				t.Errorf("partitioning = %+v, want type %q on %q", tp, tc.partitionType, tc.partition)
			}
			var cluster []string
			if md.Clustering != nil {
				cluster = md.Clustering.Fields
			}
			if !slices.Equal(cluster, tc.cluster) {
				t.Errorf("clustering = %v, want %v", cluster, tc.cluster)
			}
			wantSchema, err := ToBigQuery(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			assertBigQuerySchemaEqual(t, md.Schema, wantSchema)
			if want := fmt.Sprintf(tc.viewQuery, "proj", "ds", "tbl"); view != want {
				t.Errorf("view query = %q, want %q", view, want)
			}
			if !strings.Contains(view, "`proj.ds.tbl`") {
				t.Errorf("view query %q does not reference the base table", view)
			}
		})
	}

	if _, _, err := DestinationMetadata(&storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		f("not_a_contract", str, opt),
	}}, "proj", "ds", "tbl"); err == nil {
		t.Error("a schema that is not a canonical contract must be rejected")
	}
	if _, _, err := DestinationMetadata(QuarantineTableSchema(), "proj", "ds", "tbl"); err == nil {
		t.Error("the quarantine contract has no dedup view and must go through QuarantineDestinationMetadata")
	}
}

func TestDestinationMetadataWithOptions(t *testing.T) {
	const kmsKey = "projects/proj/locations/us/keyRings/ring/cryptoKeys/key"
	labels := map[string]string{"env": "prod", "team": "observability"}
	md, _, err := DestinationMetadataWithOptions(SpansTableSchema(), "proj", "ds", "tbl", DestinationOptions{
		PartitionExpirationDays: 90,
		RequirePartitionFilter:  true,
		KMSKeyName:              kmsKey,
		Labels:                  labels,
		MaxStaleness:            15 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if md.TimePartitioning.Expiration != 90*24*time.Hour {
		t.Fatalf("partition expiration = %v, want 90 days", md.TimePartitioning.Expiration)
	}
	if !md.RequirePartitionFilter {
		t.Fatal("RequirePartitionFilter = false, want true")
	}
	if md.EncryptionConfig == nil || md.EncryptionConfig.KMSKeyName != kmsKey {
		t.Fatalf("EncryptionConfig = %+v, want KMSKeyName %q", md.EncryptionConfig, kmsKey)
	}
	wantLabels := mergeContractLabels(labels, ContractV1Candidate)
	if !maps.Equal(md.Labels, wantLabels) {
		t.Fatalf("Labels = %v, want %v", md.Labels, wantLabels)
	}
	if md.MaxStaleness == nil || md.MaxStaleness.SubSecondNanos != 0 || md.MaxStaleness.Hours != 0 || md.MaxStaleness.Minutes != 15 {
		t.Fatalf("MaxStaleness = %+v, want 15m interval", md.MaxStaleness)
	}
}

// QuarantineDestinationMetadata is what auto-create applies for the opt-in
// quarantine table, so it must carry the layout QuarantineDDL declares: daily
// partitions on ingest_time that expire after 30 days, clustering on
// (signal, error_code, service_name), and no view.
func TestQuarantineDestinationMetadata(t *testing.T) {
	md, err := QuarantineDestinationMetadata()
	if err != nil {
		t.Fatal(err)
	}
	tp := md.TimePartitioning
	if tp == nil || tp.Type != bq.DayPartitioningType || tp.Field != "ingest_time" {
		t.Fatalf("partitioning = %+v, want daily on ingest_time", tp)
	}
	if tp.Expiration != 30*24*time.Hour {
		t.Errorf("partition expiration = %v, want 30 days", tp.Expiration)
	}
	days := int(tp.Expiration / (24 * time.Hour))
	if !strings.Contains(QuarantineDDL, fmt.Sprintf("partition_expiration_days = %d,", days)) {
		t.Errorf("metadata expires partitions after %d days, but QuarantineDDL disagrees", days)
	}
	var cluster []string
	if md.Clustering != nil {
		cluster = md.Clustering.Fields
	}
	if want := []string{"signal", "error_code", "service_name"}; !slices.Equal(cluster, want) {
		t.Errorf("clustering = %v, want %v", cluster, want)
	}
	wantSchema, err := ToBigQuery(QuarantineTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	assertBigQuerySchemaEqual(t, md.Schema, wantSchema)
	if md.ViewQuery != "" {
		t.Errorf("quarantine table metadata must not define a view, got %q", md.ViewQuery)
	}

	const qKMS = "projects/proj/locations/us/keyRings/ring/cryptoKeys/qkey"
	customMD, err := QuarantineDestinationMetadataWithOptions(DestinationOptions{
		PartitionExpirationDays: 14,
		RequirePartitionFilter:  true,
		KMSKeyName:              qKMS,
		Labels:                  map[string]string{"tier": "quarantine"},
		MaxStaleness:            5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if customMD.TimePartitioning.Expiration != 14*24*time.Hour || !customMD.RequirePartitionFilter {
		t.Fatalf("custom quarantine options = %+v, want 14d expiration and RequirePartitionFilter=true", customMD)
	}
	if customMD.EncryptionConfig == nil || customMD.EncryptionConfig.KMSKeyName != qKMS {
		t.Fatalf("quarantine EncryptionConfig = %+v, want %q", customMD.EncryptionConfig, qKMS)
	}
	wantQLabels := mergeContractLabels(map[string]string{"tier": "quarantine"}, ContractV1Candidate)
	if !maps.Equal(customMD.Labels, wantQLabels) {
		t.Fatalf("quarantine Labels = %v, want %v", customMD.Labels, wantQLabels)
	}
	if customMD.MaxStaleness == nil || customMD.MaxStaleness.Minutes != 5 {
		t.Fatalf("quarantine MaxStaleness = %+v, want 5m", customMD.MaxStaleness)
	}
}

func TestQuarantineDestinationMetadataZeroMeansNoExpiration(t *testing.T) {
	md, err := QuarantineDestinationMetadataWithOptions(DestinationOptions{
		PartitionExpirationDays: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if md.TimePartitioning == nil {
		t.Fatalf("TimePartitioning = nil, want daily on ingest_time")
	}
	if md.TimePartitioning.Expiration != 0 {
		t.Fatalf("quarantine TimePartitioning.Expiration = %v, want 0 (no expiration)", md.TimePartitioning.Expiration)
	}
}

func TestDestinationMetadataPartitionExpirationBounds(t *testing.T) {
	spanMD, _, err := DestinationMetadataWithOptions(SpansTableSchema(), "proj", "ds", "otel_spans", DestinationOptions{
		PartitionExpirationDays: MaxPartitionExpirationDays,
	})
	if err != nil {
		t.Fatalf("DestinationMetadataWithOptions(MaxPartitionExpirationDays=%d) failed: %v", MaxPartitionExpirationDays, err)
	}
	if spanMD.TimePartitioning.Expiration <= 0 {
		t.Fatalf("span Expiration overflowed: %v", spanMD.TimePartitioning.Expiration)
	}
	quarantineMD, err := QuarantineDestinationMetadataWithOptions(DestinationOptions{
		PartitionExpirationDays: MaxPartitionExpirationDays,
	})
	if err != nil {
		t.Fatalf("QuarantineDestinationMetadataWithOptions(MaxPartitionExpirationDays=%d) failed: %v", MaxPartitionExpirationDays, err)
	}
	if quarantineMD.TimePartitioning.Expiration <= 0 {
		t.Fatalf("quarantine Expiration overflowed: %v", quarantineMD.TimePartitioning.Expiration)
	}

	for _, bad := range []int{-1, MaxPartitionExpirationDays + 1, 213504} {
		if _, _, err := DestinationMetadataWithOptions(SpansTableSchema(), "proj", "ds", "otel_spans", DestinationOptions{
			PartitionExpirationDays: bad,
		}); err == nil {
			t.Errorf("DestinationMetadataWithOptions(PartitionExpirationDays=%d) succeeded, want error", bad)
		}
		if _, err := QuarantineDestinationMetadataWithOptions(DestinationOptions{
			PartitionExpirationDays: bad,
		}); err == nil {
			t.Errorf("QuarantineDestinationMetadataWithOptions(PartitionExpirationDays=%d) succeeded, want error", bad)
		}
	}
}

// CompanionViewsMetadata is what auto-create applies for the optional
// companion views, so each signal must get exactly its own views, under their
// published names, as plain standard SQL views over the configured tables.
func TestCompanionViewsMetadata(t *testing.T) {
	for _, tc := range []struct {
		name    string
		isSpans bool
		want    map[string]string
	}{
		{
			name:    "spans",
			isSpans: true,
			want: map[string]string{
				"otel_spans_as_allspans":    fmt.Sprintf(SpansAsAllSpansViewQuery, "proj", "ds", "spans_tbl"),
				"v_gen_ai_spans":            fmt.Sprintf(GenAISpansViewQuery, "proj", "ds", "spans_tbl"),
				"v_gen_ai_model_costs":      fmt.Sprintf(GenAIModelCostsViewQuery, "proj", "ds"),
				"v_gen_ai_sessions":         fmt.Sprintf(GenAISessionsViewQuery, "proj", "ds"),
				"v_gen_ai_tool_usage":       fmt.Sprintf(GenAIToolUsageViewQuery, "proj", "ds"),
				"v_gen_ai_agent_trajectory": fmt.Sprintf(GenAIAgentTrajectoryViewQuery, "proj", "ds"),
				"v_mcp_spans":               fmt.Sprintf(MCPSpansViewQuery, "proj", "ds", "spans_tbl"),
				"v_mcp_tool_usage":          fmt.Sprintf(MCPToolUsageViewQuery, "proj", "ds"),
				"v_service_spans":           fmt.Sprintf(ServiceSpansViewQuery, "proj", "ds", "spans_tbl"),
				"v_http_requests":           fmt.Sprintf(HTTPRequestsViewQuery, "proj", "ds", "spans_tbl"),
				"v_error_summary":           fmt.Sprintf(ErrorSummaryViewQuery, "proj", "ds", "spans_tbl"),
			},
		},
		{
			name: "logs",
			want: map[string]string{
				"otel_logs_as_alllogs": fmt.Sprintf(LogsAsAllLogsViewQuery, "proj", "ds", "logs_tbl"),
				"v_gen_ai_logs":        fmt.Sprintf(GenAILogsViewQuery, "proj", "ds", "logs_tbl", "spans_tbl"),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := CompanionViewsMetadata("proj", "ds", "spans_tbl", "logs_tbl", tc.isSpans)
			gotNames, wantNames := slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(tc.want))
			if !slices.Equal(gotNames, wantNames) {
				t.Fatalf("views = %v, want %v", gotNames, wantNames)
			}
			for name, query := range tc.want {
				md := got[name]
				if md.ViewQuery != query {
					t.Errorf("%s query = %q, want %q", name, md.ViewQuery, query)
				}
				if md.UseLegacySQL || md.Schema != nil || md.TimePartitioning != nil || md.Clustering != nil {
					t.Errorf("%s must be a plain standard SQL view, got %+v", name, md)
				}
			}
		})
	}
}

// The metrics signal has one companion view, v_gen_ai_metrics. It reads the
// metric dedup view of the configured metrics table, so a custom table name
// must reach the query, and it must be a plain standard SQL view like the
// others. None of the span or log companion views is created for metrics, and
// v_gen_ai_metrics is not created for them.
func TestMetricsCompanionViewsMetadata(t *testing.T) {
	got := MetricsCompanionViewsMetadata("proj", "ds", "metrics_tbl")
	if names := slices.Sorted(maps.Keys(got)); !slices.Equal(names, []string{"v_gen_ai_metrics"}) {
		t.Fatalf("views = %v, want [v_gen_ai_metrics]", names)
	}
	md := got[GenAIMetricsViewName]
	if want := fmt.Sprintf(GenAIMetricsViewQuery, "proj", "ds", "metrics_tbl"); md.ViewQuery != want {
		t.Errorf("v_gen_ai_metrics query = %q, want %q", md.ViewQuery, want)
	}
	if !strings.Contains(md.ViewQuery, "FROM `proj.ds.metrics_tbl_dedup`") {
		t.Errorf("v_gen_ai_metrics must read the metric dedup view, got %q", md.ViewQuery)
	}
	if md.UseLegacySQL || md.Schema != nil || md.TimePartitioning != nil || md.Clustering != nil {
		t.Errorf("v_gen_ai_metrics must be a plain standard SQL view, got %+v", md)
	}
	for _, isSpans := range []bool{true, false} {
		if _, ok := CompanionViewsMetadata("proj", "ds", "spans_tbl", "logs_tbl", isSpans)[GenAIMetricsViewName]; ok {
			t.Errorf("CompanionViewsMetadata(isSpans=%v) must not include v_gen_ai_metrics", isSpans)
		}
	}
}

// v_gen_ai_metric_exemplars joins v_gen_ai_metrics with the span dedup view, so
// its metadata helper takes the spans table name and stays separate from the
// single-signal companion view maps.
func TestMetricExemplarsCompanionViewMetadata(t *testing.T) {
	md := MetricExemplarsCompanionViewMetadata("proj", "ds", "spans_tbl")
	if want := fmt.Sprintf(GenAIMetricExemplarsViewQuery, "proj", "ds", "spans_tbl"); md.ViewQuery != want {
		t.Errorf("v_gen_ai_metric_exemplars query = %q, want %q", md.ViewQuery, want)
	}
	if !strings.Contains(md.ViewQuery, "FROM `proj.ds.v_gen_ai_metrics` m,\nUNNEST(m.exemplars) AS ex") {
		t.Errorf("v_gen_ai_metric_exemplars must unnest v_gen_ai_metrics.exemplars, got %q", md.ViewQuery)
	}
	if !strings.Contains(md.ViewQuery, "LEFT JOIN `proj.ds.spans_tbl_dedup` s") {
		t.Errorf("v_gen_ai_metric_exemplars must left join the span dedup view, got %q", md.ViewQuery)
	}
	if md.UseLegacySQL || md.Schema != nil || md.TimePartitioning != nil || md.Clustering != nil {
		t.Errorf("v_gen_ai_metric_exemplars must be a plain standard SQL view, got %+v", md)
	}
	for _, isSpans := range []bool{true, false} {
		if _, ok := CompanionViewsMetadata("proj", "ds", "spans_tbl", "logs_tbl", isSpans)[GenAIMetricExemplarsViewName]; ok {
			t.Errorf("CompanionViewsMetadata(isSpans=%v) must not include v_gen_ai_metric_exemplars", isSpans)
		}
	}
	if _, ok := MetricsCompanionViewsMetadata("proj", "ds", "metrics_tbl")[GenAIMetricExemplarsViewName]; ok {
		t.Errorf("MetricsCompanionViewsMetadata must not include v_gen_ai_metric_exemplars")
	}
}

func TestReconcileAdditiveSchema(t *testing.T) {
	want := SpansTableSchema()
	fullBQ, err := ToBigQuery(want)
	if err != nil {
		t.Fatal(err)
	}
	// Drop a top-level repeated field (object_refs) and a nested nullable field (status.code_name).
	var existing bq.Schema
	for _, f := range fullBQ {
		if f.Name == "object_refs" {
			continue
		}
		copyF := *f
		if copyF.Name == "status" {
			copyF.Schema = bq.Schema{copyF.Schema[0], copyF.Schema[2]}
		}
		existing = append(existing, &copyF)
	}

	merged, changed, err := ReconcileAdditiveSchema(existing, want)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected ReconcileAdditiveSchema to detect missing additive fields")
	}
	haveProto, err := FromBigQuery(merged)
	if err != nil {
		t.Fatal(err)
	}
	if diffs := CompatibilityDifferences(want, haveProto); len(diffs) != 0 {
		t.Fatalf("reconciled schema still has differences: %v", diffs)
	}
}

const testPolicyTag = "projects/p/locations/us/taxonomies/1/policyTags/2"

// The schema update sends the whole schema back, so the reconciled schema
// carries every policy tag the live table has, as a copy: on a top-level
// column, on a field of a RECORD that gains a field, and on a field of a
// RECORD that gains nothing.
func TestReconcileAdditiveSchemaKeepsPolicyTags(t *testing.T) {
	for _, tc := range []struct {
		name string
		want *storagepb.TableSchema
		// drop names the fields the live table lacks, so that reconciliation
		// adds them, and tagged the fields the live table tags.
		drop, tagged []string
	}{
		{
			name:   "quarantine",
			want:   QuarantineTableSchema(),
			drop:   []string{"exporter_instance"},
			tagged: []string{"raw_payload", "error_message"},
		},
		{
			name:   "spans",
			want:   SpansTableSchema(),
			drop:   []string{"scope_schema_url", "object_refs.details"},
			tagged: []string{"status.message", "object_refs.uri"},
		},
		{
			name:   "logs",
			want:   LogsTableSchema(),
			drop:   []string{"insert_id"},
			tagged: []string{"severity_text", "object_refs.uri"},
		},
		{
			name:   "metrics",
			want:   MetricsTableSchema(),
			drop:   []string{"scope_schema_url"},
			tagged: []string{"metric_description", "exemplars.trace_id"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live := liveSchema(t, tc.want, tc.drop, tc.tagged)
			merged, changed, err := ReconcileAdditiveSchema(live, tc.want)
			if err != nil {
				t.Fatal(err)
			}
			if !changed {
				t.Fatalf("live schema lacks %v, but reconciliation reports no change", tc.drop)
			}
			for _, path := range tc.drop {
				if fieldAt(merged, path) == nil {
					t.Errorf("reconciled schema lacks %s", path)
				}
			}
			assertPolicyTagsCopied(t, merged, live, tc.tagged)
		})
	}
}

// A RECORD the exporter's schema does not have, such as a column an operator
// added, is copied with its nested policy tags.
func TestReconcileAdditiveSchemaKeepsPolicyTagsOfUnknownRecords(t *testing.T) {
	live := liveSchema(t, QuarantineTableSchema(), []string{"exporter_instance"}, nil)
	live = append(live, &bq.FieldSchema{Name: "operator_notes", Type: bq.RecordFieldType, Schema: bq.Schema{
		{Name: "text", Type: bq.StringFieldType, PolicyTags: &bq.PolicyTagList{Names: []string{testPolicyTag}}},
	}})
	merged, changed, err := ReconcileAdditiveSchema(live, QuarantineTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("live schema lacks exporter_instance, but reconciliation reports no change")
	}
	assertPolicyTagsCopied(t, merged, live, []string{"operator_notes.text"})
}

// A live table whose schema differs from the exporter's only in its policy
// tags needs no update, and the schema reconciliation returns still carries
// the tags.
func TestReconcileAdditiveSchemaIgnoresPolicyTagOnlyDifferences(t *testing.T) {
	for name, tc := range map[string]struct {
		want   *storagepb.TableSchema
		tagged []string
	}{
		"quarantine": {QuarantineTableSchema(), []string{"raw_payload", "error_message"}},
		"spans":      {SpansTableSchema(), []string{"status.message", "object_refs.uri"}},
		"logs":       {LogsTableSchema(), []string{"severity_text"}},
		"metrics":    {MetricsTableSchema(), []string{"metric_description"}},
	} {
		t.Run(name, func(t *testing.T) {
			live := liveSchema(t, tc.want, nil, tc.tagged)
			merged, changed, err := ReconcileAdditiveSchema(live, tc.want)
			if err != nil {
				t.Fatal(err)
			}
			if changed {
				t.Error("live schema differs only in policy tags, but reconciliation reports a change")
			}
			assertPolicyTagsCopied(t, merged, live, tc.tagged)
		})
	}
}

// ReconcileAdditiveSchema relies on the exporter's own schemas carrying no
// policy tags: reconciliation keeps the live table's tags and never sets any.
func TestToBigQuerySetsNoPolicyTags(t *testing.T) {
	for name, in := range map[string]*storagepb.TableSchema{
		"spans":      SpansTableSchema(),
		"logs":       LogsTableSchema(),
		"metrics":    MetricsTableSchema(),
		"quarantine": QuarantineTableSchema(),
	} {
		got, err := ToBigQuery(in)
		if err != nil {
			t.Fatal(err)
		}
		if tagged := taggedFields(got, ""); len(tagged) != 0 {
			t.Errorf("%s: ToBigQuery sets policy tags on %v", name, tagged)
		}
	}
}

// liveSchema returns the BigQuery schema of want as a live table might return
// it: without the fields at the drop paths, and with testPolicyTag on the
// fields at the tagged paths. Paths are dotted, for example status.message.
func liveSchema(t *testing.T, want *storagepb.TableSchema, drop, tagged []string) bq.Schema {
	t.Helper()
	live, err := ToBigQuery(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range drop {
		fields := &live
		name := path
		if i := strings.LastIndex(path, "."); i >= 0 {
			parent := fieldAt(live, path[:i])
			if parent == nil {
				t.Fatalf("schema has no field %s", path[:i])
			}
			fields, name = &parent.Schema, path[i+1:]
		}
		before := len(*fields)
		*fields = slices.DeleteFunc(*fields, func(f *bq.FieldSchema) bool { return f.Name == name })
		if len(*fields) != before-1 {
			t.Fatalf("schema has no field %s to drop", path)
		}
	}
	for _, path := range tagged {
		f := fieldAt(live, path)
		if f == nil {
			t.Fatalf("schema has no field %s to tag", path)
		}
		f.PolicyTags = &bq.PolicyTagList{Names: []string{testPolicyTag}}
	}
	return live
}

// assertPolicyTagsCopied fails unless exactly the fields at the tagged paths
// of merged carry testPolicyTag, each in a list that shares no memory with the
// list the same field has in live.
func assertPolicyTagsCopied(t *testing.T, merged, live bq.Schema, tagged []string) {
	t.Helper()
	if got := taggedFields(merged, ""); !slices.Equal(got, slices.Sorted(slices.Values(tagged))) {
		t.Errorf("reconciled schema tags %v, want %v", got, slices.Sorted(slices.Values(tagged)))
	}
	for _, path := range tagged {
		got, was := fieldAt(merged, path), fieldAt(live, path)
		if got == nil || got.PolicyTags == nil || !slices.Equal(got.PolicyTags.Names, []string{testPolicyTag}) {
			t.Errorf("reconciled %s policy tags = %+v, want [%s]", path, got, testPolicyTag)
			continue
		}
		if got.PolicyTags == was.PolicyTags || &got.PolicyTags.Names[0] == &was.PolicyTags.Names[0] {
			t.Errorf("reconciled %s shares its policy tags with the live schema", path)
		}
	}
}

// fieldAt returns the field at the dotted path in s, or nil when there is none.
func fieldAt(s bq.Schema, path string) *bq.FieldSchema {
	name, rest, nested := strings.Cut(path, ".")
	for _, f := range s {
		if f == nil || f.Name != name {
			continue
		}
		if !nested {
			return f
		}
		return fieldAt(f.Schema, rest)
	}
	return nil
}

// taggedFields returns the sorted dotted paths of the fields in s that carry
// policy tags, each prefixed with prefix.
func taggedFields(s bq.Schema, prefix string) []string {
	var paths []string
	for _, f := range s {
		if f == nil {
			continue
		}
		if f.PolicyTags != nil {
			paths = append(paths, prefix+f.Name)
		}
		paths = append(paths, taggedFields(f.Schema, prefix+f.Name+".")...)
	}
	slices.Sort(paths)
	return paths
}

func TestToBigQueryRejectsUnsupportedTypeAndMode(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field *storagepb.TableFieldSchema
	}{
		{
			name:  "type",
			field: &storagepb.TableFieldSchema{Name: "bad", Type: storagepb.TableFieldSchema_TYPE_UNSPECIFIED, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
		{
			name:  "mode",
			field: &storagepb.TableFieldSchema{Name: "bad", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_MODE_UNSPECIFIED},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ToBigQuery(&storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{tc.field}}); err == nil {
				t.Fatal("expected unsupported schema entry to fail")
			}
		})
	}
}

func TestCompatibilityDifferencesAllowsOnlyAdditiveNullableFields(t *testing.T) {
	want := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		{Name: "original", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
	}}
	withNullable := proto.Clone(want).(*storagepb.TableSchema)
	withNullable.Fields = append(withNullable.Fields, &storagepb.TableFieldSchema{
		Name: "additive_nullable", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE,
	})
	if got := CompatibilityDifferences(want, withNullable); len(got) != 0 {
		t.Fatalf("extra nullable field must be compatible, got %v", got)
	}

	withRequired := proto.Clone(want).(*storagepb.TableSchema)
	withRequired.Fields = append(withRequired.Fields, &storagepb.TableFieldSchema{
		Name: "breaking_required", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED,
	})
	if got := CompatibilityDifferences(want, withRequired); len(got) != 1 {
		t.Fatalf("extra required field differences = %v, want one incompatibility", got)
	}
}

func TestCompatibilityDifferencesRejectsNestedConstraintDrift(t *testing.T) {
	want := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		{
			Name: "nested", Type: storagepb.TableFieldSchema_STRUCT, Mode: storagepb.TableFieldSchema_NULLABLE,
			Fields: []*storagepb.TableFieldSchema{
				{
					Name: "limited", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE,
					MaxLength: 64, DefaultValueExpression: "'unknown'",
				},
				{
					Name: "decimal", Type: storagepb.TableFieldSchema_NUMERIC, Mode: storagepb.TableFieldSchema_NULLABLE,
					Precision: 38, Scale: 9,
				},
				{
					Name: "occurred_at", Type: storagepb.TableFieldSchema_TIMESTAMP, Mode: storagepb.TableFieldSchema_NULLABLE,
					TimestampPrecision: wrapperspb.Int64(6),
				},
				{
					Name: "window", Type: storagepb.TableFieldSchema_RANGE, Mode: storagepb.TableFieldSchema_NULLABLE,
					RangeElementType: &storagepb.TableFieldSchema_FieldElementType{Type: storagepb.TableFieldSchema_DATE},
				},
			},
		},
	}}

	tests := []struct {
		name       string
		mutate     func(*storagepb.TableSchema)
		wantDetail string
	}{
		{
			name: "max length",
			mutate: func(s *storagepb.TableSchema) {
				s.Fields[0].Fields[0].MaxLength = 32
			},
			wantDetail: "nested.limited has max length 32, want 64",
		},
		{
			name: "default expression",
			mutate: func(s *storagepb.TableSchema) {
				s.Fields[0].Fields[0].DefaultValueExpression = "'other'"
			},
			wantDetail: `nested.limited has default value expression "'other'", want "'unknown'"`,
		},
		{
			name: "precision",
			mutate: func(s *storagepb.TableSchema) {
				s.Fields[0].Fields[1].Precision = 20
			},
			wantDetail: "nested.decimal has precision 20, want 38",
		},
		{
			name: "scale",
			mutate: func(s *storagepb.TableSchema) {
				s.Fields[0].Fields[1].Scale = 4
			},
			wantDetail: "nested.decimal has scale 4, want 9",
		},
		{
			name: "timestamp precision",
			mutate: func(s *storagepb.TableSchema) {
				s.Fields[0].Fields[2].TimestampPrecision = wrapperspb.Int64(3)
			},
			wantDetail: "nested.occurred_at has timestamp precision 3, want 6",
		},
		{
			name: "range element type",
			mutate: func(s *storagepb.TableSchema) {
				s.Fields[0].Fields[3].RangeElementType.Type = storagepb.TableFieldSchema_DATETIME
			},
			wantDetail: "nested.window has range element type DATETIME, want DATE",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			have := proto.Clone(want).(*storagepb.TableSchema)
			tc.mutate(have)
			differences := CompatibilityDifferences(want, have)
			if len(differences) != 1 || !strings.Contains(differences[0], tc.wantDetail) {
				t.Fatalf("differences = %v, want one containing %q", differences, tc.wantDetail)
			}
		})
	}
}

func assertBigQuerySchemaEqual(t *testing.T, got, want bq.Schema) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("schema length = %d, want %d", len(got), len(want))
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.Name != w.Name || g.Type != w.Type || g.Required != w.Required || g.Repeated != w.Repeated {
			t.Errorf("field %d = {%q %s required=%v repeated=%v}, want {%q %s required=%v repeated=%v}",
				i, g.Name, g.Type, g.Required, g.Repeated, w.Name, w.Type, w.Required, w.Repeated)
		}
		assertBigQuerySchemaEqual(t, g.Schema, w.Schema)
	}
}

func TestDestinationMetadataCustomPartitionGranularityAndClustering(t *testing.T) {
	md, _, err := DestinationMetadataWithOptions(LogsTableSchema(), "my-project", "otel", "otel_logs", DestinationOptions{
		PartitionGranularity: bq.HourPartitioningType,
		Clustering:           []string{"log_name", "service_name", "trace_id", "insert_id"},
	})
	if err != nil {
		t.Fatalf("DestinationMetadataWithOptions(logs HOUR + custom clustering) failed: %v", err)
	}
	if md.TimePartitioning.Type != bq.HourPartitioningType || md.TimePartitioning.Field != "timestamp" {
		t.Errorf("TimePartitioning = %+v, want HOUR on timestamp", md.TimePartitioning)
	}
	if !slices.Equal(md.Clustering.Fields, []string{"log_name", "service_name", "trace_id", "insert_id"}) {
		t.Errorf("Clustering = %v, want [log_name service_name trace_id insert_id]", md.Clustering.Fields)
	}

	if _, _, err := DestinationMetadataWithOptions(LogsTableSchema(), "my-project", "otel", "otel_logs", DestinationOptions{
		PartitionGranularity: "MINUTE",
	}); err == nil {
		t.Fatal("expected invalid partition_granularity MINUTE to fail")
	}

	for _, badCols := range [][]string{
		{"attributes"},
		{"body"},
		{"event_name"},
		{"service_name", "service_name"},
		{"service_name", "log_name", "severity_number", "trace_id", "span_id"},
		{""},
	} {
		if _, _, err := DestinationMetadataWithOptions(LogsTableSchema(), "my-project", "otel", "otel_logs", DestinationOptions{
			Clustering: badCols,
		}); err == nil {
			t.Errorf("expected clustering %v on logs to fail", badCols)
		}
	}
}

func TestBuildSearchIndexDDLAndValidation(t *testing.T) {
	// Verify exact byte-for-byte parity with legacy DDL constants on default config.
	for _, tc := range []struct {
		table string
		in    *storagepb.TableSchema
		tmpl  string
	}{
		{"otel_spans", SpansTableSchema(), SpansSearchIndexDDL},
		{"otel_logs", LogsTableSchema(), LogsSearchIndexDDL},
		{"otel_metrics", MetricsTableSchema(), MetricsSearchIndexDDL},
	} {
		got, err := BuildSearchIndexDDL(tc.in, "proj", "ds", tc.table, SearchIndexConfig{})
		if err != nil {
			t.Fatalf("%s BuildSearchIndexDDL(default) failed: %v", tc.table, err)
		}
		if want := fmt.Sprintf(tc.tmpl, "proj", "ds", tc.table); got != want {
			t.Errorf("%s default DDL mismatch:\ngot:\n%s\nwant:\n%s", tc.table, got, want)
		}
	}

	customDDL, err := BuildSearchIndexDDL(LogsTableSchema(), "proj", "ds", "otel_logs", SearchIndexConfig{
		Columns:  []string{"trace_id", "body", "attributes"},
		Analyzer: SearchAnalyzerLog,
	})
	if err != nil {
		t.Fatalf("custom logs BuildSearchIndexDDL failed: %v", err)
	}
	wantCustom := "\nCREATE SEARCH INDEX IF NOT EXISTS `otel_logs_search_idx`\nON `proj.ds.otel_logs` (trace_id, body, attributes) OPTIONS (analyzer = 'LOG_ANALYZER');\n"
	if customDDL != wantCustom {
		t.Errorf("custom DDL =\n%s\nwant:\n%s", customDDL, wantCustom)
	}

	allColsPattern, err := BuildSearchIndexDDL(LogsTableSchema(), "proj", "ds", "otel_logs", SearchIndexConfig{
		Columns:  []string{SearchAllColumns},
		Analyzer: SearchAnalyzerPattern,
	})
	if err != nil {
		t.Fatalf("ALL COLUMNS + PATTERN_ANALYZER failed: %v", err)
	}
	if !strings.Contains(allColsPattern, "(ALL COLUMNS) OPTIONS (analyzer = 'PATTERN_ANALYZER')") {
		t.Errorf("unexpected ALL COLUMNS DDL: %s", allColsPattern)
	}

	// Negative tests: SQL injection, unknown column, invalid analyzer, numeric/timestamp column.
	for _, bad := range []SearchIndexConfig{
		{Columns: []string{"trace_id); DROP TABLE otel_logs;--"}},
		{Columns: []string{"nonexistent_col"}},
		{Columns: []string{"severity_number"}},
		{Columns: []string{"trace_id", "trace_id"}},
		{Columns: []string{SearchAllColumns, "trace_id"}},
		{Analyzer: "TEXT_ANALYZER"},
	} {
		if _, err := BuildSearchIndexDDL(LogsTableSchema(), "proj", "ds", "otel_logs", bad); err == nil {
			t.Errorf("expected BuildSearchIndexDDL(%+v) to reject invalid config", bad)
		}
	}

	// Numeric-only STRUCT columns on otel_metrics have no STRING/JSON leaf subfields and must be rejected.
	for _, badStruct := range []string{"exp_positive", "exp_negative", "summary_quantiles"} {
		if _, err := BuildSearchIndexDDL(MetricsTableSchema(), "proj", "ds", "otel_metrics", SearchIndexConfig{
			Columns: []string{badStruct},
		}); err == nil {
			t.Errorf("expected BuildSearchIndexDDL(metrics, %q) to reject numeric-only STRUCT", badStruct)
		}
	}
	// STRUCT columns containing STRING/JSON leaf subfields remain indexable.
	for _, okStruct := range []string{"exemplars", "resource", "instrumentation_scope"} {
		if _, err := BuildSearchIndexDDL(MetricsTableSchema(), "proj", "ds", "otel_metrics", SearchIndexConfig{
			Columns: []string{okStruct},
		}); err != nil {
			t.Errorf("expected BuildSearchIndexDDL(metrics, %q) to succeed, got %v", okStruct, err)
		}
	}
}

func assertNoNilFields(t *testing.T, s bq.Schema, prefix string) {
	t.Helper()
	for i, f := range s {
		if f == nil {
			t.Fatalf("%snil *bigquery.FieldSchema at index %d", prefix, i)
		}
		assertNoNilFields(t, f.Schema, prefix+f.Name+".")
	}
}

func TestReconcileAdditiveSchemaCaseInsensitiveAndNilElements(t *testing.T) {
	want := SpansTableSchema()

	t.Run("mixed_case_complete_schema_reports_unchanged_and_preserves_casing", func(t *testing.T) {
		live, err := ToBigQuery(want)
		if err != nil {
			t.Fatal(err)
		}
		renameTop := map[string]string{
			"start_time":   "Start_Time",
			"trace_id":     "Trace_Id",
			"service_name": "Service_Name",
			"status":       "Status",
			"object_refs":  "Object_Refs",
			"resource":     "Resource",
		}
		for _, f := range live {
			if mixed, ok := renameTop[f.Name]; ok {
				f.Name = mixed
			}
			switch f.Name {
			case "Status":
				for _, sf := range f.Schema {
					switch sf.Name {
					case "code":
						sf.Name = "Code"
					case "code_name":
						sf.Name = "Code_Name"
					case "message":
						sf.Name = "Message"
						sf.PolicyTags = &bq.PolicyTagList{Names: []string{testPolicyTag}}
					}
				}
			case "Object_Refs":
				for _, sf := range f.Schema {
					if sf.Name == "uri" {
						sf.Name = "URI"
						sf.PolicyTags = &bq.PolicyTagList{Names: []string{testPolicyTag}}
					}
				}
			case "Resource":
				for _, sf := range f.Schema {
					if sf.Name == "dropped_attributes_count" {
						sf.Name = "Dropped_Attributes_Count"
					}
				}
			}
		}

		merged, changed, err := ReconcileAdditiveSchema(live, want)
		if err != nil {
			t.Fatal(err)
		}
		if changed {
			t.Fatalf("mixed-case complete schema reported changed=true; len(merged)=%d len(live)=%d", len(merged), len(live))
		}
		assertNoNilFields(t, merged, "")
		assertBigQuerySchemaEqual(t, merged, live)
		assertPolicyTagsCopied(t, merged, live, []string{"Object_Refs.URI", "Status.Message"})

		haveProto, err := FromBigQuery(merged)
		if err != nil {
			t.Fatal(err)
		}
		if diffs := CompatibilityDifferences(want, haveProto); len(diffs) != 0 {
			t.Fatalf("CompatibilityDifferences on mixed-case complete schema = %v, want nil", diffs)
		}
		md := &bq.TableMetadata{
			Schema: merged,
			Labels: ContractLabels(ContractV1),
		}
		if _, err := ValidateTableLabelsAndStructure(ContractV1, want, md, "destination table proj.ds.otel_spans"); err != nil {
			t.Fatalf("ValidateTableLabelsAndStructure rejected mixed-case schema: %v", err)
		}
	})

	t.Run("mixed_case_partial_schema_with_nil_entries_adds_only_missing_and_strips_nils", func(t *testing.T) {
		base, err := ToBigQuery(want)
		if err != nil {
			t.Fatal(err)
		}
		existing := bq.Schema{nil}
		for _, f := range base {
			if f.Name == "scope_schema_url" || f.Name == "object_refs" {
				continue
			}
			copyF := *f
			switch copyF.Name {
			case "trace_id":
				copyF.Name = "Trace_Id"
			case "service_name":
				copyF.Name = "Service_Name"
			case "status":
				copyF.Name = "Status"
				copyF.Schema = bq.Schema{
					nil,
					{Name: "Code", Type: bq.IntegerFieldType},
					{
						Name:       "Message",
						Type:       bq.StringFieldType,
						PolicyTags: &bq.PolicyTagList{Names: []string{testPolicyTag}},
					},
					nil,
				}
			}
			existing = append(existing, &copyF)
		}
		existing = append(existing,
			nil,
			&bq.FieldSchema{
				Name: "Operator_Notes",
				Type: bq.RecordFieldType,
				Schema: bq.Schema{
					nil,
					{
						Name:       "Note_Text",
						Type:       bq.StringFieldType,
						PolicyTags: &bq.PolicyTagList{Names: []string{testPolicyTag}},
					},
				},
			},
			nil,
		)

		merged, changed, err := ReconcileAdditiveSchema(existing, want)
		if err != nil {
			t.Fatal(err)
		}
		if !changed {
			t.Fatal("expected changed=true when additive top-level and nested fields are missing")
		}
		assertNoNilFields(t, merged, "")
		// One tagged leaf sits in a RECORD that want reconciles (Status), the
		// other in a RECORD want does not know (Operator_Notes); both lists
		// must be copied, not shared.
		assertPolicyTagsCopied(t, merged, existing, []string{"Operator_Notes.Note_Text", "Status.Message"})

		// Existing mixed-case names must be preserved without adding lowercase duplicates.
		for _, preserved := range []string{"Trace_Id", "Service_Name", "Status", "Status.Code", "Status.Message", "Operator_Notes", "Operator_Notes.Note_Text"} {
			if fieldAt(merged, preserved) == nil {
				t.Errorf("merged schema lost existing field casing %s", preserved)
			}
		}
		for _, dup := range []string{"trace_id", "service_name", "status", "Status.code", "Status.message"} {
			if fieldAt(merged, dup) != nil {
				t.Errorf("merged schema added duplicate lowercase column %s alongside mixed-case column", dup)
			}
		}
		// Genuinely missing additive fields must be appended in canonical casing.
		for _, added := range []string{"scope_schema_url", "object_refs", "object_refs.uri", "Status.code_name"} {
			if fieldAt(merged, added) == nil {
				t.Errorf("merged schema missing expected additive field %s", added)
			}
		}

		haveProto, err := FromBigQuery(merged)
		if err != nil {
			t.Fatalf("FromBigQuery(merged) failed (possible nil slot): %v", err)
		}
		if diffs := CompatibilityDifferences(want, haveProto); len(diffs) != 0 {
			t.Fatalf("reconciled mixed-case schema still has differences: %v", diffs)
		}
	})

	t.Run("nil_want_strips_nil_slots_and_preserves_nil_existing", func(t *testing.T) {
		gotNil, changed, err := ReconcileAdditiveSchema(nil, nil)
		if err != nil || changed || gotNil != nil {
			t.Fatalf("ReconcileAdditiveSchema(nil, nil) = (%v, %v, %v), want (nil, false, nil)", gotNil, changed, err)
		}
		withNils := bq.Schema{
			nil,
			{Name: "Trace_Id", Type: bq.StringFieldType},
			nil,
		}
		got, changed, err := ReconcileAdditiveSchema(withNils, nil)
		if err != nil || changed {
			t.Fatalf("ReconcileAdditiveSchema(withNils, nil) = (_, %v, %v), want changed=false, err=nil", changed, err)
		}
		assertNoNilFields(t, got, "")
		if len(got) != 1 || got[0].Name != "Trace_Id" {
			t.Fatalf("ReconcileAdditiveSchema(withNils, nil) = %+v, want single Trace_Id field", got)
		}
	})
}

func TestCompatibilityDifferencesCaseInsensitive(t *testing.T) {
	want := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		{Name: "start_time", Type: storagepb.TableFieldSchema_TIMESTAMP, Mode: storagepb.TableFieldSchema_REQUIRED},
		{Name: "trace_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		{
			Name: "status", Type: storagepb.TableFieldSchema_STRUCT, Mode: storagepb.TableFieldSchema_NULLABLE,
			Fields: []*storagepb.TableFieldSchema{
				{Name: "code", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "code_name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		},
		{
			Name: "object_refs", Type: storagepb.TableFieldSchema_STRUCT, Mode: storagepb.TableFieldSchema_REPEATED,
			Fields: []*storagepb.TableFieldSchema{
				{Name: "uri", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			},
		},
	}}

	mixedCompatible := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		{Name: "Start_Time", Type: storagepb.TableFieldSchema_TIMESTAMP, Mode: storagepb.TableFieldSchema_REQUIRED},
		{Name: "TRACE_ID", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		{
			Name: "Status", Type: storagepb.TableFieldSchema_STRUCT, Mode: storagepb.TableFieldSchema_NULLABLE,
			Fields: []*storagepb.TableFieldSchema{
				{Name: "Code", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Code_Name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "Extra_Note", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		},
		{
			Name: "Object_Refs", Type: storagepb.TableFieldSchema_STRUCT, Mode: storagepb.TableFieldSchema_REPEATED,
			Fields: []*storagepb.TableFieldSchema{
				// REQUIRED -> NULLABLE relaxation on a mixed-case nested subfield remains compatible.
				{Name: "URI", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		},
		{Name: "Custom_Tenant", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
	}}
	if diffs := CompatibilityDifferences(want, mixedCompatible); len(diffs) != 0 {
		t.Fatalf("CompatibilityDifferences(mixedCompatible) = %v, want nil", diffs)
	}

	t.Run("mixed_case_type_and_mode_mismatches_reported_not_missing", func(t *testing.T) {
		bad := proto.Clone(mixedCompatible).(*storagepb.TableSchema)
		bad.Fields[1].Type = storagepb.TableFieldSchema_INT64           // TRACE_ID: INT64 vs STRING
		bad.Fields[1].Mode = storagepb.TableFieldSchema_REQUIRED        // TRACE_ID: REQUIRED vs NULLABLE
		bad.Fields[2].Fields[1].Type = storagepb.TableFieldSchema_INT64 // Status.Code_Name: INT64 vs STRING
		bad.Fields[3].Mode = storagepb.TableFieldSchema_NULLABLE        // Object_Refs: NULLABLE vs REPEATED
		bad.Fields = append(bad.Fields, &storagepb.TableFieldSchema{    // Genuine extra REQUIRED top-level field
			Name: "Extra_Required_Top", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED,
		})
		bad.Fields[2].Fields = append(bad.Fields[2].Fields, &storagepb.TableFieldSchema{ // Genuine extra REQUIRED nested field
			Name: "Extra_Required_Sub", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED,
		})

		diffs := CompatibilityDifferences(want, bad)
		// A mismatch on a column the table spells differently names the
		// table's spelling of its whole path, so the operator can find it,
		// and so does an extra REQUIRED column, which only the table has.
		wantDiffs := []string{
			`trace_id (table column "TRACE_ID") has type INT64, want STRING`,
			`trace_id (table column "TRACE_ID") has mode REQUIRED, want NULLABLE`,
			`status.code_name (table column "Status.Code_Name") has type INT64, want STRING`,
			"Status.Extra_Required_Sub is an extra REQUIRED field",
			`object_refs (table column "Object_Refs") has mode NULLABLE, want REPEATED`,
			"Extra_Required_Top is an extra REQUIRED field",
		}
		if !slices.Equal(diffs, wantDiffs) {
			t.Fatalf("CompatibilityDifferences(bad) =\n  %v\nwant:\n  %v", diffs, wantDiffs)
		}
	})
}

// fieldNames returns the names of the fields of s, in order, with "<nil>"
// for a nil slot.
func fieldNames(s bq.Schema) []string {
	names := make([]string, 0, len(s))
	for _, f := range s {
		if f == nil {
			names = append(names, "<nil>")
			continue
		}
		names = append(names, f.Name)
	}
	return names
}

// assertSharesNoMemory fails if got, at any depth, holds a field or a policy
// tag list that src also holds, so that changing one would change the other.
func assertSharesNoMemory(t *testing.T, got, src bq.Schema) {
	t.Helper()
	fields := map[*bq.FieldSchema]bool{}
	tagLists := map[*bq.PolicyTagList]bool{}
	var collect func(bq.Schema)
	collect = func(s bq.Schema) {
		for _, f := range s {
			if f == nil {
				continue
			}
			fields[f] = true
			if f.PolicyTags != nil {
				tagLists[f.PolicyTags] = true
			}
			collect(f.Schema)
		}
	}
	collect(src)
	var check func(prefix string, s bq.Schema)
	check = func(prefix string, s bq.Schema) {
		for _, f := range s {
			if f == nil {
				continue
			}
			if fields[f] {
				t.Errorf("%s%s is the same *bigquery.FieldSchema as in the input", prefix, f.Name)
			}
			if f.PolicyTags != nil && tagLists[f.PolicyTags] {
				t.Errorf("%s%s shares its policy tag list with the input", prefix, f.Name)
			}
			check(prefix+f.Name+".", f.Schema)
		}
	}
	check("", got)
}

// A want schema that names one column twice, in different cases, describes
// a single BigQuery column. The first spelling decides, both when an existing
// field is matched against want and when a missing field is added: at the top
// level, inside an existing RECORD, and inside a RECORD that want adds whole.
func TestReconcileBigQueryFieldsAddsOnlyFirstOfCaseTwins(t *testing.T) {
	t.Run("missing_column_added_once_in_first_spelling", func(t *testing.T) {
		existing := bq.Schema{{Name: "id", Type: bq.StringFieldType, Required: true}}
		want := bq.Schema{
			{Name: "id", Type: bq.StringFieldType, Required: true},
			{Name: "note", Type: bq.StringFieldType},
			{Name: "Note", Type: bq.IntegerFieldType},
		}
		merged, changed := reconcileBigQueryFields(existing, want)
		if !changed {
			t.Fatal("changed = false, want true: note is missing")
		}
		if got, wantNames := fieldNames(merged), []string{"id", "note"}; !slices.Equal(got, wantNames) {
			t.Fatalf("merged columns = %q, want %q", got, wantNames)
		}
		if merged[1].Type != bq.StringFieldType {
			t.Errorf("note has type %s, want %s from its first spelling", merged[1].Type, bq.StringFieldType)
		}
	})
	t.Run("required_first_spelling_is_not_added_and_its_twin_is_not_either", func(t *testing.T) {
		want := bq.Schema{
			{Name: "Note", Type: bq.StringFieldType, Required: true},
			{Name: "note", Type: bq.StringFieldType},
		}
		merged, changed := reconcileBigQueryFields(nil, want)
		if changed || len(merged) != 0 {
			t.Fatalf("reconcileBigQueryFields(nil, want) = (%q, %v), want no columns and changed=false",
				fieldNames(merged), changed)
		}
	})
	t.Run("twins_of_an_existing_column_are_not_added", func(t *testing.T) {
		existing := bq.Schema{{Name: "NOTE", Type: bq.StringFieldType}}
		want := bq.Schema{{Name: "note", Type: bq.StringFieldType}, {Name: "Note", Type: bq.StringFieldType}}
		merged, changed := reconcileBigQueryFields(existing, want)
		if changed {
			t.Error("changed = true, want false: the table already has NOTE")
		}
		if got, wantNames := fieldNames(merged), []string{"NOTE"}; !slices.Equal(got, wantNames) {
			t.Errorf("merged columns = %q, want %q", got, wantNames)
		}
	})
	t.Run("twins_inside_a_record_added_from_want_are_added_once", func(t *testing.T) {
		existing := bq.Schema{{Name: "id", Type: bq.StringFieldType, Required: true}}
		want := bq.Schema{
			{Name: "id", Type: bq.StringFieldType, Required: true},
			{Name: "object_refs", Type: bq.RecordFieldType, Repeated: true, Schema: bq.Schema{
				{Name: "uri", Type: bq.StringFieldType, Required: true},
				{Name: "note", Type: bq.StringFieldType},
				{Name: "Note", Type: bq.IntegerFieldType},
				{Name: "URI", Type: bq.StringFieldType},
				{Name: "detail", Type: bq.RecordFieldType, Schema: bq.Schema{
					{Name: "Key", Type: bq.StringFieldType, Required: true},
					{Name: "key", Type: bq.StringFieldType},
				}},
			}},
		}
		merged, changed := reconcileBigQueryFields(existing, want)
		if !changed {
			t.Fatal("changed = false, want true: object_refs is missing")
		}
		if got, wantNames := fieldNames(merged), []string{"id", "object_refs"}; !slices.Equal(got, wantNames) {
			t.Fatalf("merged columns = %q, want %q", got, wantNames)
		}
		refs := merged[1].Schema
		if got, wantNames := fieldNames(refs), []string{"uri", "note", "detail"}; !slices.Equal(got, wantNames) {
			t.Fatalf("object_refs columns = %q, want %q", got, wantNames)
		}
		// A new RECORD may hold REQUIRED fields, so its first spelling of a
		// name is kept even when it is REQUIRED, unlike a REQUIRED column
		// added on its own.
		if !refs[0].Required {
			t.Error("object_refs.uri is not REQUIRED, want its REQUIRED first spelling")
		}
		if refs[1].Type != bq.StringFieldType {
			t.Errorf("object_refs.note has type %s, want %s from its first spelling", refs[1].Type, bq.StringFieldType)
		}
		if got, wantNames := fieldNames(refs[2].Schema), []string{"Key"}; !slices.Equal(got, wantNames) {
			t.Fatalf("object_refs.detail columns = %q, want %q", got, wantNames)
		}
		if !refs[2].Schema[0].Required {
			t.Error("object_refs.detail.Key is not REQUIRED, want its REQUIRED first spelling")
		}
	})
	t.Run("twins_inside_a_record_added_to_an_existing_record_are_added_once", func(t *testing.T) {
		existing := bq.Schema{{Name: "status", Type: bq.RecordFieldType, Schema: bq.Schema{
			{Name: "code", Type: bq.IntegerFieldType},
		}}}
		want := bq.Schema{{Name: "status", Type: bq.RecordFieldType, Schema: bq.Schema{
			{Name: "code", Type: bq.IntegerFieldType},
			{Name: "detail", Type: bq.RecordFieldType, Schema: bq.Schema{
				{Name: "reason", Type: bq.StringFieldType},
				{Name: "REASON", Type: bq.IntegerFieldType},
			}},
		}}}
		merged, changed := reconcileBigQueryFields(existing, want)
		if !changed {
			t.Fatal("changed = false, want true: status.detail is missing")
		}
		if got, wantNames := fieldNames(merged[0].Schema), []string{"code", "detail"}; !slices.Equal(got, wantNames) {
			t.Fatalf("status columns = %q, want %q", got, wantNames)
		}
		detail := merged[0].Schema[1]
		if got, wantNames := fieldNames(detail.Schema), []string{"reason"}; !slices.Equal(got, wantNames) {
			t.Fatalf("status.detail columns = %q, want %q", got, wantNames)
		}
		if detail.Schema[0].Type != bq.StringFieldType {
			t.Errorf("status.detail.reason has type %s, want %s from its first spelling",
				detail.Schema[0].Type, bq.StringFieldType)
		}
	})
}

// Production want schemas carry no policy tags, but a direct caller's may. A
// field reconcileBigQueryFields adds from want gets its own copy of the tags,
// whether it is added at the top level, inside an existing RECORD, or inside
// a RECORD that want adds whole.
func TestReconcileBigQueryFieldsCopiesPolicyTagsOfAddedFields(t *testing.T) {
	tags := func() *bq.PolicyTagList { return &bq.PolicyTagList{Names: []string{testPolicyTag}} }
	existing := bq.Schema{
		{Name: "id", Type: bq.StringFieldType, Required: true},
		{Name: "status", Type: bq.RecordFieldType, Schema: bq.Schema{{Name: "code", Type: bq.IntegerFieldType}}},
	}
	want := bq.Schema{
		{Name: "id", Type: bq.StringFieldType, Required: true},
		{Name: "status", Type: bq.RecordFieldType, Schema: bq.Schema{
			{Name: "code", Type: bq.IntegerFieldType},
			{Name: "message", Type: bq.StringFieldType, PolicyTags: tags()},
		}},
		{Name: "secret", Type: bq.StringFieldType, PolicyTags: tags()},
		{Name: "extra", Type: bq.RecordFieldType, Schema: bq.Schema{
			{Name: "text", Type: bq.StringFieldType, PolicyTags: tags()},
		}},
	}
	merged, changed := reconcileBigQueryFields(existing, want)
	if !changed {
		t.Fatal("changed = false, want true: status.message, secret and extra are missing")
	}
	assertSharesNoMemory(t, merged, want)
	assertPolicyTagsCopied(t, merged, want, []string{"extra.text", "secret", "status.message"})
}

// Both case-insensitive lookups keep the first field of a name: the want
// lookup in reconcileBigQueryFields and the table lookup in
// CompatibilityDifferences. A lookup that kept the last field would compare
// against a different field, and these tests would fail.
func TestCaseInsensitiveLookupsKeepFirstField(t *testing.T) {
	t.Run("reconcile_merges_existing_record_with_first_want_spelling", func(t *testing.T) {
		existing := bq.Schema{{Name: "note", Type: bq.RecordFieldType, Schema: bq.Schema{
			{Name: "a", Type: bq.StringFieldType},
		}}}
		want := bq.Schema{
			{Name: "Note", Type: bq.RecordFieldType, Schema: bq.Schema{
				{Name: "a", Type: bq.StringFieldType},
				{Name: "from_first", Type: bq.StringFieldType},
			}},
			{Name: "NOTE", Type: bq.RecordFieldType, Schema: bq.Schema{
				{Name: "a", Type: bq.StringFieldType},
				{Name: "from_last", Type: bq.StringFieldType},
			}},
		}
		merged, changed := reconcileBigQueryFields(existing, want)
		if !changed {
			t.Fatal("changed = false, want true: note lacks from_first")
		}
		if got, wantNames := fieldNames(merged), []string{"note"}; !slices.Equal(got, wantNames) {
			t.Fatalf("merged columns = %q, want %q", got, wantNames)
		}
		if got, wantNames := fieldNames(merged[0].Schema), []string{"a", "from_first"}; !slices.Equal(got, wantNames) {
			t.Fatalf("note columns = %q, want %q", got, wantNames)
		}
	})
	t.Run("compatibility_compares_with_first_table_spelling", func(t *testing.T) {
		want := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			{Name: "trace_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		}}
		matching := &storagepb.TableFieldSchema{
			Name: "trace_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE,
		}
		clashing := &storagepb.TableFieldSchema{
			Name: "TRACE_ID", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE,
		}
		matchingFirst := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{matching, clashing}}
		wantMatchingFirst := []string{`TRACE_ID is a duplicate column (conflicts with "trace_id")`}
		if diffs := CompatibilityDifferences(want, matchingFirst); !slices.Equal(diffs, wantMatchingFirst) {
			t.Errorf("the first table column matches: CompatibilityDifferences = %q, want %q", diffs, wantMatchingFirst)
		}
		clashingFirst := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{clashing, matching}}
		wantDiffs := []string{
			`trace_id is a duplicate column (conflicts with "TRACE_ID")`,
			`trace_id (table column "TRACE_ID") has type INT64, want STRING`,
		}
		if diffs := CompatibilityDifferences(want, clashingFirst); !slices.Equal(diffs, wantDiffs) {
			t.Errorf("the first table column clashes: CompatibilityDifferences = %q, want %q", diffs, wantDiffs)
		}
	})
}

// Column names are folded over ASCII only. Under Unicode rules the Kelvin
// sign U+212A lower-cases to the ASCII letter k, but it is a different
// character, so a column spelled with it must not stand in for "key", nor
// for a column v1.0.0 retired from v0alpha2.
func TestColumnNameFoldingIsASCIIOnly(t *testing.T) {
	const kelvinKey = "\u212Aey"
	t.Run("asciiLower", func(t *testing.T) {
		for in, want := range map[string]string{
			"Trace_ID": "trace_id",
			"trace_id": "trace_id",
			kelvinKey:  kelvinKey,
			"ÄRGER_Ü":  "Ärger_Ü",
			"":         "",
		} {
			if got := asciiLower(in); got != want {
				t.Errorf("asciiLower(%q) = %q, want %q", in, got, want)
			}
		}
	})
	t.Run("reconcile_adds_key_beside_a_kelvin_sign_column", func(t *testing.T) {
		existing := bq.Schema{{Name: "ID", Type: bq.StringFieldType}, {Name: kelvinKey, Type: bq.StringFieldType}}
		want := bq.Schema{{Name: "id", Type: bq.StringFieldType}, {Name: "key", Type: bq.StringFieldType}}
		merged, changed := reconcileBigQueryFields(existing, want)
		if !changed {
			t.Fatal("changed = false, want true: key is missing")
		}
		if got, wantNames := fieldNames(merged), []string{"ID", kelvinKey, "key"}; !slices.Equal(got, wantNames) {
			t.Fatalf("merged columns = %q, want %q", got, wantNames)
		}
	})
	t.Run("compatibility_reports_key_missing_beside_a_kelvin_sign_column", func(t *testing.T) {
		nullableString := func(name string) *storagepb.TableFieldSchema {
			return &storagepb.TableFieldSchema{
				Name: name, Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE,
			}
		}
		want := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{nullableString("id"), nullableString("key")}}
		have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{nullableString("ID"), nullableString(kelvinKey)}}
		wantDiffs := []string{"key is missing"}
		if diffs := CompatibilityDifferences(want, have); !slices.Equal(diffs, wantDiffs) {
			t.Errorf("CompatibilityDifferences = %q, want %q", diffs, wantDiffs)
		}
	})
	t.Run("v0alpha2_columns_are_matched_ignoring_ascii_case_only", func(t *testing.T) {
		column := func(name string, children ...*storagepb.TableFieldSchema) *storagepb.TableFieldSchema {
			f := &storagepb.TableFieldSchema{Name: name, Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE}
			if len(children) > 0 {
				f.Type, f.Fields = storagepb.TableFieldSchema_STRUCT, children
			}
			return f
		}
		for _, tc := range []struct {
			name     string
			column   *storagepb.TableFieldSchema
			wantPath string
		}{
			// Under Unicode rules these lower-case to links.attributes_schema
			// and schema_version (the dotted capital I U+0130 to i), but they
			// are other columns.
			{name: "kelvin_sign", column: column("lin\u212As", column("attributes_schema"))},
			{name: "dotted_capital_i", column: column("schema_vers\u0130on")},
			// The retired columns themselves, in another ASCII case.
			{name: "ascii_nested", column: column("LINKS", column("Attributes_Schema")), wantPath: "LINKS.Attributes_Schema"},
			{name: "ascii_top_level", column: column("Schema_Version"), wantPath: "Schema_Version"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{tc.column}}
				path, ok := FirstV0Alpha2Column(have)
				if wantOK := tc.wantPath != ""; path != tc.wantPath || ok != wantOK {
					t.Errorf("FirstV0Alpha2Column = (%q, %v), want (%q, %v)", path, ok, tc.wantPath, wantOK)
				}
			})
		}
	})
}

// reconcileBigQueryFields returns RECORDs that share nothing with its inputs
// and hold no nil slots, both for an existing RECORD that want does not
// reconcile and for a RECORD it adds from want.
func TestReconcileBigQueryFieldsDeepCopiesNestedRecords(t *testing.T) {
	tags := func() *bq.PolicyTagList { return &bq.PolicyTagList{Names: []string{testPolicyTag}} }
	t.Run("existing_record_that_want_does_not_reconcile", func(t *testing.T) {
		existing := bq.Schema{{Name: "Operator_Notes", Type: bq.RecordFieldType, Schema: bq.Schema{
			nil,
			{Name: "Note_Text", Type: bq.StringFieldType, PolicyTags: tags()},
			nil,
			{Name: "Inner", Type: bq.RecordFieldType, Schema: bq.Schema{
				nil,
				{Name: "Leaf", Type: bq.StringFieldType, PolicyTags: tags()},
			}},
		}}}
		want := bq.Schema{{Name: "id", Type: bq.StringFieldType, Required: true}}
		merged, changed := reconcileBigQueryFields(existing, want)
		if changed {
			t.Error("changed = true, want false: the only missing column is REQUIRED")
		}
		assertNoNilFields(t, merged, "")
		if got, wantNames := fieldNames(merged[0].Schema), []string{"Note_Text", "Inner"}; !slices.Equal(got, wantNames) {
			t.Fatalf("Operator_Notes columns = %q, want %q", got, wantNames)
		}
		assertSharesNoMemory(t, merged, existing)
		assertPolicyTagsCopied(t, merged, existing, []string{"Operator_Notes.Inner.Leaf", "Operator_Notes.Note_Text"})
	})
	t.Run("record_added_from_want", func(t *testing.T) {
		want := bq.Schema{{Name: "extra", Type: bq.RecordFieldType, Schema: bq.Schema{
			nil,
			{Name: "inner", Type: bq.RecordFieldType, Schema: bq.Schema{
				{Name: "leaf", Type: bq.StringFieldType},
				nil,
			}},
			{Name: "text", Type: bq.StringFieldType},
		}}}
		merged, changed := reconcileBigQueryFields(nil, want)
		if !changed {
			t.Fatal("changed = false, want true: extra is missing")
		}
		assertNoNilFields(t, merged, "")
		if got, wantNames := fieldNames(merged[0].Schema), []string{"inner", "text"}; !slices.Equal(got, wantNames) {
			t.Fatalf("extra columns = %q, want %q", got, wantNames)
		}
		assertSharesNoMemory(t, merged, want)
		merged[0].Schema[0].Schema[0].Name = "renamed"
		if name := want[0].Schema[1].Schema[0].Name; name != "leaf" {
			t.Errorf("renaming a nested field of the added RECORD renamed want's field to %q", name)
		}
	})
}

// A mismatch on a column the table spells differently from the contract
// names the table's spelling of the whole path; a column spelled the same
// way is named only once. An extra REQUIRED column, which only the table
// has, is named by its table path, however the contract spells its parents.
func TestCompatibilityDifferencesNameTableSpelling(t *testing.T) {
	field := func(name string, typ storagepb.TableFieldSchema_Type, edit func(*storagepb.TableFieldSchema)) *storagepb.TableFieldSchema {
		f := &storagepb.TableFieldSchema{Name: name, Type: typ, Mode: storagepb.TableFieldSchema_NULLABLE}
		if edit != nil {
			edit(f)
		}
		return f
	}
	record := func(name string, children ...*storagepb.TableFieldSchema) *storagepb.TableFieldSchema {
		return &storagepb.TableFieldSchema{
			Name: name, Type: storagepb.TableFieldSchema_STRUCT, Mode: storagepb.TableFieldSchema_NULLABLE, Fields: children,
		}
	}
	required := func(f *storagepb.TableFieldSchema) { f.Mode = storagepb.TableFieldSchema_REQUIRED }
	for _, tc := range []struct {
		name       string
		want, have *storagepb.TableFieldSchema
		wantDiff   string
	}{
		{
			name:     "type",
			want:     field("trace_id", storagepb.TableFieldSchema_STRING, nil),
			have:     field("Trace_Id", storagepb.TableFieldSchema_INT64, nil),
			wantDiff: `trace_id (table column "Trace_Id") has type INT64, want STRING`,
		},
		{
			name: "mode",
			want: field("trace_id", storagepb.TableFieldSchema_STRING, nil),
			have: field("TRACE_ID", storagepb.TableFieldSchema_STRING, func(f *storagepb.TableFieldSchema) {
				f.Mode = storagepb.TableFieldSchema_REPEATED
			}),
			wantDiff: `trace_id (table column "TRACE_ID") has mode REPEATED, want NULLABLE`,
		},
		{
			name:     "max_length",
			want:     field("limited", storagepb.TableFieldSchema_STRING, func(f *storagepb.TableFieldSchema) { f.MaxLength = 64 }),
			have:     field("Limited", storagepb.TableFieldSchema_STRING, func(f *storagepb.TableFieldSchema) { f.MaxLength = 32 }),
			wantDiff: `limited (table column "Limited") has max length 32, want 64`,
		},
		{
			name:     "precision",
			want:     field("decimal", storagepb.TableFieldSchema_NUMERIC, func(f *storagepb.TableFieldSchema) { f.Precision = 38 }),
			have:     field("DECIMAL", storagepb.TableFieldSchema_NUMERIC, func(f *storagepb.TableFieldSchema) { f.Precision = 20 }),
			wantDiff: `decimal (table column "DECIMAL") has precision 20, want 38`,
		},
		{
			name:     "scale",
			want:     field("decimal", storagepb.TableFieldSchema_NUMERIC, func(f *storagepb.TableFieldSchema) { f.Scale = 9 }),
			have:     field("Decimal", storagepb.TableFieldSchema_NUMERIC, func(f *storagepb.TableFieldSchema) { f.Scale = 4 }),
			wantDiff: `decimal (table column "Decimal") has scale 4, want 9`,
		},
		{
			name: "default_value_expression",
			want: field("kind", storagepb.TableFieldSchema_STRING, func(f *storagepb.TableFieldSchema) {
				f.DefaultValueExpression = "'unknown'"
			}),
			have: field("Kind", storagepb.TableFieldSchema_STRING, func(f *storagepb.TableFieldSchema) {
				f.DefaultValueExpression = "'other'"
			}),
			wantDiff: `kind (table column "Kind") has default value expression "'other'", want "'unknown'"`,
		},
		{
			name: "timestamp_precision",
			want: field("occurred_at", storagepb.TableFieldSchema_TIMESTAMP, func(f *storagepb.TableFieldSchema) {
				f.TimestampPrecision = wrapperspb.Int64(6)
			}),
			have: field("Occurred_At", storagepb.TableFieldSchema_TIMESTAMP, func(f *storagepb.TableFieldSchema) {
				f.TimestampPrecision = wrapperspb.Int64(3)
			}),
			wantDiff: `occurred_at (table column "Occurred_At") has timestamp precision 3, want 6`,
		},
		{
			name: "range_element_type",
			want: field("window", storagepb.TableFieldSchema_RANGE, func(f *storagepb.TableFieldSchema) {
				f.RangeElementType = &storagepb.TableFieldSchema_FieldElementType{Type: storagepb.TableFieldSchema_DATE}
			}),
			have: field("Window", storagepb.TableFieldSchema_RANGE, func(f *storagepb.TableFieldSchema) {
				f.RangeElementType = &storagepb.TableFieldSchema_FieldElementType{Type: storagepb.TableFieldSchema_DATETIME}
			}),
			wantDiff: `window (table column "Window") has range element type DATETIME, want DATE`,
		},
		{
			name:     "nested_column_under_a_parent_spelled_differently",
			want:     record("status", field("code", storagepb.TableFieldSchema_INT64, nil)),
			have:     record("Status", field("code", storagepb.TableFieldSchema_STRING, nil)),
			wantDiff: `status.code (table column "Status.code") has type STRING, want INT64`,
		},
		{
			name:     "nested_column_spelled_the_same_way",
			want:     record("status", field("code", storagepb.TableFieldSchema_INT64, nil)),
			have:     record("status", field("code", storagepb.TableFieldSchema_STRING, nil)),
			wantDiff: "status.code has type STRING, want INT64",
		},
		{
			name: "extra_required_column_under_a_parent_spelled_differently",
			want: record("status", field("code", storagepb.TableFieldSchema_INT64, nil)),
			have: record("Status", field("code", storagepb.TableFieldSchema_INT64, nil),
				field("Sub_Code", storagepb.TableFieldSchema_STRING, required)),
			wantDiff: "Status.Sub_Code is an extra REQUIRED field",
		},
		{
			name: "extra_required_column_under_a_parent_spelled_the_same_way",
			want: record("status", field("code", storagepb.TableFieldSchema_INT64, nil)),
			have: record("status", field("code", storagepb.TableFieldSchema_INT64, nil),
				field("Sub_Code", storagepb.TableFieldSchema_STRING, required)),
			wantDiff: "status.Sub_Code is an extra REQUIRED field",
		},
		{
			name: "extra_required_column_under_two_parents_spelled_differently",
			want: record("resource", record("scope", field("name", storagepb.TableFieldSchema_STRING, nil))),
			have: record("Resource", record("SCOPE", field("name", storagepb.TableFieldSchema_STRING, nil),
				field("Tenant", storagepb.TableFieldSchema_STRING, required))),
			wantDiff: "Resource.SCOPE.Tenant is an extra REQUIRED field",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{tc.want}}
			have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{tc.have}}
			if diffs := CompatibilityDifferences(want, have); !slices.Equal(diffs, []string{tc.wantDiff}) {
				t.Errorf("CompatibilityDifferences = %q, want [%q]", diffs, tc.wantDiff)
			}
		})
	}
}

func TestDedupViewQueryAndDestinationMetadataIdentifierValidation(t *testing.T) {
	t.Run("accepts domain-scoped project identifiers", func(t *testing.T) {
		q, err := DedupViewQueryForContract(ContractV1_1, SignalSpans, "example.com:my-proj", "otel_ds", "otel_spans")
		if err != nil {
			t.Fatalf("DedupViewQueryForContract(domain-scoped): %v", err)
		}
		if !strings.Contains(q, "`example.com:my-proj.otel_ds.otel_spans`") {
			t.Fatalf("unexpected query:\n%s", q)
		}
		_, viewSQL, err := DestinationMetadata(SpansTableSchema(), "example.com:my-proj", "otel_ds", "otel_spans")
		if err != nil {
			t.Fatalf("DestinationMetadata(domain-scoped): %v", err)
		}
		if !strings.Contains(viewSQL, "`example.com:my-proj.otel_ds.otel_spans`") {
			t.Fatalf("unexpected viewSQL:\n%s", viewSQL)
		}
	})

	badCases := []struct {
		name    string
		project string
		dataset string
		table   string
	}{
		{name: "empty project", project: "", dataset: "my_ds", table: "otel_spans"},
		{name: "backtick in project", project: "my-proj`bad", dataset: "my_ds", table: "otel_spans"},
		{name: "semicolon in project", project: "my-proj; DROP TABLE x", dataset: "my_ds", table: "otel_spans"},
		{name: "leading dash in project", project: "-bad-proj", dataset: "my_ds", table: "otel_spans"},
		{name: "empty dataset", project: "my-proj", dataset: "", table: "otel_spans"},
		{name: "backtick in dataset", project: "my-proj", dataset: "my_ds`bad", table: "otel_spans"},
		{name: "hyphen in dataset", project: "my-proj", dataset: "my-ds", table: "otel_spans"},
		{name: "empty table", project: "my-proj", dataset: "my_ds", table: ""},
		{name: "backtick in table", project: "my-proj", dataset: "my_ds", table: "otel_spans`invalid_ident"},
		{name: "space in table", project: "my-proj", dataset: "my_ds", table: "otel spans"},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, contract := range []Contract{ContractV1, ContractV1_1} {
				for _, sig := range []string{SignalSpans, SignalLogs, SignalMetrics} {
					if q, err := DedupViewQueryForContract(contract, sig, tc.project, tc.dataset, tc.table); err == nil {
						t.Errorf("DedupViewQueryForContract(%s, %s, %q, %q, %q) succeeded, got %q", contract, sig, tc.project, tc.dataset, tc.table, q)
					}
				}
			}
			if _, q, err := DestinationMetadata(SpansTableSchema(), tc.project, tc.dataset, tc.table); err == nil {
				t.Errorf("DestinationMetadata(%q, %q, %q) succeeded, got %q", tc.project, tc.dataset, tc.table, q)
			}
			if _, q, err := DestinationMetadataWithOptions(LogsTableSchema(), tc.project, tc.dataset, tc.table, DestinationOptions{}); err == nil {
				t.Errorf("DestinationMetadataWithOptions(%q, %q, %q) succeeded, got %q", tc.project, tc.dataset, tc.table, q)
			}
			if _, q, err := DestinationMetadataForContract(ContractV1_1, MetricsTableSchemaForContract(ContractV1_1), tc.project, tc.dataset, tc.table, DestinationOptions{}); err == nil {
				t.Errorf("DestinationMetadataForContract(%q, %q, %q) succeeded, got %q", tc.project, tc.dataset, tc.table, q)
			}
		})
	}
}

func TestQuarantineDestinationMetadataPartitionGranularityAndClustering(t *testing.T) {
	t.Run("applies valid PartitionGranularity and Clustering overrides", func(t *testing.T) {
		customCluster := []string{"service_name", "error_code"}
		md, err := QuarantineDestinationMetadataWithOptions(DestinationOptions{
			PartitionGranularity: bq.HourPartitioningType,
			Clustering:           customCluster,
		})
		if err != nil {
			t.Fatalf("QuarantineDestinationMetadataWithOptions(valid custom): %v", err)
		}
		if md.TimePartitioning == nil || md.TimePartitioning.Type != bq.HourPartitioningType || md.TimePartitioning.Field != "ingest_time" {
			t.Fatalf("TimePartitioning = %+v, want HOUR on ingest_time", md.TimePartitioning)
		}
		if md.Clustering == nil || !slices.Equal(md.Clustering.Fields, []string{"service_name", "error_code"}) {
			t.Fatalf("Clustering = %+v, want [service_name error_code]", md.Clustering)
		}
		// Mutating the caller slice must not mutate the returned metadata.
		customCluster[0] = "signal"
		if md.Clustering.Fields[0] != "service_name" {
			t.Fatalf("returned Clustering aliased caller slice: %v", md.Clustering.Fields)
		}
	})

	t.Run("rejects invalid PartitionGranularity", func(t *testing.T) {
		for _, bad := range []bq.TimePartitioningType{"INVALID", "MINUTE", "day"} {
			if _, err := QuarantineDestinationMetadataWithOptions(DestinationOptions{
				PartitionGranularity: bad,
			}); err == nil {
				t.Errorf("QuarantineDestinationMetadataWithOptions(PartitionGranularity=%q) succeeded, want error", bad)
			}
		}
	})

	t.Run("rejects invalid Clustering", func(t *testing.T) {
		for _, bad := range [][]string{
			{"nonexistent"},
			{"raw_attributes"},
			{"payload_ref"},
			{"signal", "signal"},
			{""},
			{"signal", "error_code", "service_name", "trace_id", "span_id"},
		} {
			if _, err := QuarantineDestinationMetadataWithOptions(DestinationOptions{
				Clustering: bad,
			}); err == nil {
				t.Errorf("QuarantineDestinationMetadataWithOptions(Clustering=%v) succeeded, want error", bad)
			}
		}
	})
}

func TestCompatibilityDifferencesDuplicateCaseFoldedColumns(t *testing.T) {
	col := func(name string, typ storagepb.TableFieldSchema_Type, mode storagepb.TableFieldSchema_Mode, children ...*storagepb.TableFieldSchema) *storagepb.TableFieldSchema {
		return &storagepb.TableFieldSchema{Name: name, Type: typ, Mode: mode, Fields: children}
	}
	want := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		col("trace_id", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
		col("resource", storagepb.TableFieldSchema_STRUCT, storagepb.TableFieldSchema_NULLABLE,
			col("attributes", storagepb.TableFieldSchema_JSON, storagepb.TableFieldSchema_NULLABLE),
		),
	}}

	t.Run("wanted top-level duplicate with matching first reports duplicate", func(t *testing.T) {
		have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("trace_id", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
			col("TRACE_ID", storagepb.TableFieldSchema_INT64, storagepb.TableFieldSchema_REQUIRED),
			col("resource", storagepb.TableFieldSchema_STRUCT, storagepb.TableFieldSchema_NULLABLE,
				col("attributes", storagepb.TableFieldSchema_JSON, storagepb.TableFieldSchema_NULLABLE),
			),
		}}
		diffs := CompatibilityDifferences(want, have)
		joined := strings.Join(diffs, "; ")
		wantSub := `TRACE_ID is a duplicate column (conflicts with "trace_id")`
		if !strings.Contains(joined, wantSub) {
			t.Fatalf("CompatibilityDifferences = %v, want %q", diffs, wantSub)
		}
	})

	t.Run("wanted top-level duplicate with clashing first reports duplicate and first-wins mismatch", func(t *testing.T) {
		have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("TRACE_ID", storagepb.TableFieldSchema_INT64, storagepb.TableFieldSchema_REQUIRED),
			col("trace_id", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
			col("resource", storagepb.TableFieldSchema_STRUCT, storagepb.TableFieldSchema_NULLABLE,
				col("attributes", storagepb.TableFieldSchema_JSON, storagepb.TableFieldSchema_NULLABLE),
			),
		}}
		diffs := CompatibilityDifferences(want, have)
		joined := strings.Join(diffs, "; ")
		for _, sub := range []string{
			`trace_id is a duplicate column (conflicts with "TRACE_ID")`,
			`trace_id (table column "TRACE_ID") has type INT64, want STRING`,
			`trace_id (table column "TRACE_ID") has mode REQUIRED, want NULLABLE`,
		} {
			if !strings.Contains(joined, sub) {
				t.Fatalf("CompatibilityDifferences = %v, want %q", diffs, sub)
			}
		}
	})

	t.Run("nested wanted STRUCT duplicate rejected", func(t *testing.T) {
		have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("trace_id", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
			col("resource", storagepb.TableFieldSchema_STRUCT, storagepb.TableFieldSchema_NULLABLE,
				col("attributes", storagepb.TableFieldSchema_JSON, storagepb.TableFieldSchema_NULLABLE),
				col("ATTRIBUTES", storagepb.TableFieldSchema_JSON, storagepb.TableFieldSchema_NULLABLE),
			),
		}}
		diffs := CompatibilityDifferences(want, have)
		joined := strings.Join(diffs, "; ")
		wantSub := `resource.ATTRIBUTES is a duplicate column (conflicts with "attributes")`
		if !strings.Contains(joined, wantSub) {
			t.Fatalf("CompatibilityDifferences = %v, want %q", diffs, wantSub)
		}
	})

	t.Run("extra top-level and nested extra STRUCT duplicates rejected", func(t *testing.T) {
		have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("trace_id", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
			col("resource", storagepb.TableFieldSchema_STRUCT, storagepb.TableFieldSchema_NULLABLE,
				col("attributes", storagepb.TableFieldSchema_JSON, storagepb.TableFieldSchema_NULLABLE),
			),
			col("extra", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
			col("EXTRA", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
			col("extra_struct", storagepb.TableFieldSchema_STRUCT, storagepb.TableFieldSchema_NULLABLE,
				col("k", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
				col("K", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
			),
			col("extra_rep", storagepb.TableFieldSchema_STRUCT, storagepb.TableFieldSchema_REPEATED,
				col("inner", storagepb.TableFieldSchema_STRUCT, storagepb.TableFieldSchema_NULLABLE,
					col("tag", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
					col("TAG", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
				),
			),
		}}
		diffs := CompatibilityDifferences(want, have)
		joined := strings.Join(diffs, "; ")
		for _, sub := range []string{
			`EXTRA is a duplicate column (conflicts with "extra")`,
			`extra_struct.K is a duplicate column (conflicts with "k")`,
			`extra_rep.inner.TAG is a duplicate column (conflicts with "tag")`,
		} {
			if !strings.Contains(joined, sub) {
				t.Fatalf("CompatibilityDifferences = %v, want %q", diffs, sub)
			}
		}
	})

	t.Run("additive extra NULLABLE STRUCT with unique REQUIRED subfield remains allowed", func(t *testing.T) {
		have := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
			col("trace_id", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE),
			col("resource", storagepb.TableFieldSchema_STRUCT, storagepb.TableFieldSchema_NULLABLE,
				col("attributes", storagepb.TableFieldSchema_JSON, storagepb.TableFieldSchema_NULLABLE),
			),
			col("extra_struct", storagepb.TableFieldSchema_STRUCT, storagepb.TableFieldSchema_NULLABLE,
				col("inner_required", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_REQUIRED),
			),
		}}
		if diffs := CompatibilityDifferences(want, have); len(diffs) != 0 {
			t.Fatalf("CompatibilityDifferences = %v, want empty", diffs)
		}
	})
}
