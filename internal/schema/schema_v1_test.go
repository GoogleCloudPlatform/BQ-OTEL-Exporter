// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"google.golang.org/protobuf/proto"
)

var ddlLabelEntryRE = regexp.MustCompile(`\(\s*'([a-z0-9_-]+)'\s*,\s*'([a-z0-9_-]+)'\s*\)`)

func parseDDLLabels(ddl string) map[string]string {
	idx := strings.Index(ddl, "labels = [")
	if idx < 0 {
		return nil
	}
	sub := ddl[idx:]
	end := strings.Index(sub, "]")
	if end < 0 {
		return nil
	}
	block := sub[:end]
	matches := ddlLabelEntryRE.FindAllStringSubmatch(block, -1)
	if len(matches) == 0 {
		return nil
	}
	out := make(map[string]string, len(matches))
	for _, m := range matches {
		out[m[1]] = m[2]
	}
	return out
}

func TestV1CandidateColumnCountsAndContractInvariants(t *testing.T) {
	spans := SpansTableSchema()
	logs := LogsTableSchema()
	metrics := MetricsTableSchema()
	quarantine := QuarantineTableSchema()

	if got := len(spans.GetFields()); got != 28 {
		t.Errorf("otel_spans v1 column count = %d, want 28", got)
	}
	if got := len(logs.GetFields()); got != 24 {
		t.Errorf("otel_logs v1 column count = %d, want 24", got)
	}
	if got := len(metrics.GetFields()); got != 37 {
		t.Errorf("otel_metrics v1 column count = %d, want 37", got)
	}
	if got := len(quarantine.GetFields()); got != 11 {
		t.Errorf("otel_quarantine v1 column count = %d, want 11", got)
	}

	// Verify zero *_schema sidecars, zero record_fingerprint, zero schema_version,
	// and zero payload_refs across all 4 tables recursively.
	var walk func(tbl string, fields []*storagepb.TableFieldSchema)
	walk = func(tbl string, fields []*storagepb.TableFieldSchema) {
		for _, fld := range fields {
			name := fld.GetName()
			if strings.HasSuffix(name, "_schema") || name == "schema_version" || name == "record_fingerprint" || name == "payload_refs" {
				t.Errorf("%s still contains removed field %q", tbl, name)
			}
			walk(tbl, fld.GetFields())
		}
	}
	walk("otel_spans", spans.GetFields())
	walk("otel_logs", logs.GetFields())
	walk("otel_metrics", metrics.GetFields())
	walk("otel_quarantine", quarantine.GetFields())

	// Verify ADR-08: trace_state and links[].trace_state stay STRING;
	// timestamp_source, receive_time, receive_time_unix_nano, time_unix_nano,
	// and observed_time_unix_nano stay REQUIRED; insert_id is NULLABLE.
	findCol := func(s *storagepb.TableSchema, name string) *storagepb.TableFieldSchema {
		for _, fld := range s.GetFields() {
			if fld.GetName() == name {
				return fld
			}
		}
		t.Fatalf("column %q not found", name)
		return nil
	}

	if fld := findCol(spans, "trace_state"); fld.GetType() != storagepb.TableFieldSchema_STRING {
		t.Errorf("otel_spans.trace_state type = %s, want STRING", fld.GetType())
	}
	if fld := findCol(spans, "flags"); fld.GetType() != storagepb.TableFieldSchema_INT64 {
		t.Errorf("otel_spans.flags type = %s, want INT64", fld.GetType())
	}
	if fld := findCol(spans, "scope_schema_url"); fld.GetType() != storagepb.TableFieldSchema_STRING {
		t.Errorf("otel_spans.scope_schema_url type = %s, want STRING", fld.GetType())
	}

	for _, reqCol := range []string{"timestamp", "timestamp_source", "time_unix_nano", "observed_time_unix_nano", "receive_time", "receive_time_unix_nano", "log_name"} {
		if fld := findCol(logs, reqCol); fld.GetMode() != storagepb.TableFieldSchema_REQUIRED {
			t.Errorf("otel_logs.%s mode = %s, want REQUIRED", reqCol, fld.GetMode())
		}
	}
	if fld := findCol(logs, "observed_timestamp"); fld.GetMode() != storagepb.TableFieldSchema_NULLABLE {
		t.Errorf("otel_logs.observed_timestamp mode = %s, want NULLABLE", fld.GetMode())
	}
	if fld := findCol(logs, "insert_id"); fld.GetMode() != storagepb.TableFieldSchema_NULLABLE {
		t.Errorf("otel_logs.insert_id mode = %s, want NULLABLE", fld.GetMode())
	}

	// Verify ADR-11: object_refs is REPEATED 4-field native ObjectRef with uri REQUIRED.
	for name, tbl := range map[string]*storagepb.TableSchema{"otel_spans": spans, "otel_logs": logs} {
		refs := findCol(tbl, "object_refs")
		if refs.GetType() != storagepb.TableFieldSchema_STRUCT || refs.GetMode() != storagepb.TableFieldSchema_REPEATED {
			t.Errorf("%s.object_refs = (%s, %s), want (STRUCT, REPEATED)", name, refs.GetType(), refs.GetMode())
		}
		wantChildren := []struct {
			name string
			typ  storagepb.TableFieldSchema_Type
			mode storagepb.TableFieldSchema_Mode
		}{
			{"uri", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_REQUIRED},
			{"version", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE},
			{"authorizer", storagepb.TableFieldSchema_STRING, storagepb.TableFieldSchema_NULLABLE},
			{"details", storagepb.TableFieldSchema_JSON, storagepb.TableFieldSchema_NULLABLE},
		}
		if len(refs.GetFields()) != len(wantChildren) {
			t.Fatalf("%s.object_refs child count = %d, want %d", name, len(refs.GetFields()), len(wantChildren))
		}
		for i, wc := range wantChildren {
			got := refs.GetFields()[i]
			if got.GetName() != wc.name || got.GetType() != wc.typ || got.GetMode() != wc.mode {
				t.Errorf("%s.object_refs[%d] = (%s, %s, %s), want (%s, %s, %s)",
					name, i, got.GetName(), got.GetType(), got.GetMode(), wc.name, wc.typ, wc.mode)
			}
		}
	}

	// Verify quarantine payload_ref matches object_refs element shape.
	qRef := findCol(quarantine, "payload_ref")
	sRef := findCol(spans, "object_refs")
	qClone := proto.Clone(qRef).(*storagepb.TableFieldSchema)
	qClone.Name = sRef.GetName()
	qClone.Mode = sRef.GetMode()
	if !proto.Equal(qClone, sRef) {
		t.Errorf("otel_quarantine.payload_ref %v does not match object_refs element %v", qRef, sRef)
	}
}

func TestV1CandidateDDLMatchesTableSchemaAndLabels(t *testing.T) {
	wantLabels := ContractLabels(ContractV1Candidate)
	for _, tc := range []struct {
		name string
		ddl  string
		want *storagepb.TableSchema
	}{
		{"spans", SpansDDL, SpansTableSchema()},
		{"logs", LogsDDL, LogsTableSchema()},
		{"metrics", MetricsDDL, MetricsTableSchema()},
		{"quarantine", QuarantineDDL, QuarantineTableSchema()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseDDL(tc.ddl)
			if err != nil {
				t.Fatal(err)
			}
			if diff := schemaDiff(got, tc.want); diff != "" {
				t.Fatal(diff)
			}
			gotLabels := parseDDLLabels(tc.ddl)
			if !maps.Equal(gotLabels, wantLabels) {
				t.Fatalf("%s DDL labels = %v, want %v", tc.name, gotLabels, wantLabels)
			}
		})
	}
}

func TestV1CandidateDedupViewsAndAccessPaths(t *testing.T) {
	// Spans dedup keeps start_time, start_time_unix_nano, service_name, trace_id, span_id, name.
	spansQ := strings.Join(strings.Fields(SpansDedupViewQuery), " ")
	wantSpans := "QUALIFY ROW_NUMBER() OVER ( PARTITION BY start_time, start_time_unix_nano, service_name, trace_id, span_id, name ORDER BY end_time_unix_nano DESC, receive_time_unix_nano DESC ) = 1"
	if !strings.Contains(spansQ, wantSpans) {
		t.Errorf("SpansDedupViewQuery = %q, want %q", spansQ, wantSpans)
	}

	// Logs dedup preserves NULL insert_id rows and breaks ties by receive_time_unix_nano DESC, receive_time DESC.
	logsQ := strings.Join(strings.Fields(LogsDedupViewQuery), " ")
	wantLogs := "QUALIFY insert_id IS NULL OR ROW_NUMBER() OVER ( PARTITION BY timestamp, time_unix_nano, service_name, trace_id, span_id, severity_number, log_name, insert_id ORDER BY receive_time_unix_nano DESC, receive_time DESC ) = 1"
	if !strings.Contains(logsQ, wantLogs) {
		t.Errorf("LogsDedupViewQuery = %q, want %q", logsQ, wantLogs)
	}

	for _, tc := range []struct {
		name     string
		tableDDL string
		indexDDL string
		view     string
		contract *storagepb.TableSchema
	}{
		{"spans", SpansDDL, SpansSearchIndexDDL, SpansDedupViewQuery, SpansTableSchema()},
		{"logs", LogsDDL, LogsSearchIndexDDL, LogsDedupViewQuery, LogsTableSchema()},
		{"metrics", MetricsDDL, MetricsSearchIndexDDL, MetricsDedupViewQuery, MetricsTableSchema()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			format := func(tmpl string) string { return fmt.Sprintf(tmpl, "proj", "ds", "tbl") }
			tableDDL := format(tc.tableDDL)
			tp, clustering, err := parseDDLLayout(tableDDL)
			if err != nil {
				t.Fatal(err)
			}
			m := searchIndexRE.FindStringSubmatch(format(tc.indexDDL))
			if m == nil {
				t.Fatalf("failed to parse search index DDL")
			}
			paths := accessPaths{partition: tp.Field, cluster: clustering}
			if m[1] == "ALL COLUMNS" {
				paths.indexAll = true
			} else {
				paths.index = splitColumns(m[1])
			}
			window, err := windowKeys(format(tc.view))
			if err != nil {
				t.Fatal(err)
			}
			if missing := uncoveredAccessPaths(window, paths); len(missing) > 0 {
				t.Errorf("v1 dedup window %v does not cover access paths %v", window, missing)
			}
			inTable := map[string]bool{}
			for _, col := range FieldNames(tc.contract) {
				inTable[col] = true
			}
			for _, key := range window {
				if !inTable[key] {
					t.Errorf("window key %q is not a column in %s v1", key, tc.name)
				}
			}
			allowedCluster, err := AllowedClusteringColumns(tc.contract)
			if err != nil {
				t.Fatalf("AllowedClusteringColumns(%s): %v", tc.name, err)
			}
			windowSet := map[string]bool{}
			for _, key := range window {
				windowSet[key] = true
			}
			for _, col := range allowedCluster {
				if !windowSet[col] {
					t.Errorf("%s AllowedClusteringColumns includes %q which is not in dedup PARTITION BY window %v", tc.name, col, window)
				}
			}
		})
	}
}

func TestV1CandidateDestinationMetadataStampsLabels(t *testing.T) {
	wantLabels := ContractLabels(ContractV1Candidate)
	userLabels := map[string]string{
		"env":               "prod",
		"otel_schema_major": "99", // reserved label must not override contract label
	}
	md, viewQ, err := DestinationMetadataForContract(
		ContractV1Candidate, SpansTableSchema(), "proj", "ds", "otel_spans", DestinationOptions{Labels: userLabels},
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := md.Labels; got["env"] != "prod" || got[LabelSchemaMajor] != wantLabels[LabelSchemaMajor] ||
		got[LabelSchemaMinor] != wantLabels[LabelSchemaMinor] || got[LabelSchemaPatch] != wantLabels[LabelSchemaPatch] ||
		got[LabelSchemaVariant] != wantLabels[LabelSchemaVariant] {
		t.Fatalf("DestinationMetadataForContract labels = %v, want user env=prod + contract %v", got, wantLabels)
	}
	if !strings.Contains(viewQ, "FROM `proj.ds.otel_spans`") {
		t.Errorf("unexpected view query: %s", viewQ)
	}

	qmd, err := QuarantineDestinationMetadataForContract(ContractV1Candidate, DestinationOptions{
		PartitionExpirationDays: DefaultQuarantinePartitionExpirationDays,
		Labels:                  map[string]string{"tier": "quarantine"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if qmd.Labels["tier"] != "quarantine" || qmd.Labels[LabelSchemaMajor] != "1" || qmd.Labels[LabelSchemaMinor] != "0" {
		t.Fatalf("QuarantineDestinationMetadataForContract(ContractV1Candidate) labels = %v", qmd.Labels)
	}

	qmdAlpha3, err := QuarantineDestinationMetadataForContract(ContractV0Alpha3Candidate, DestinationOptions{
		PartitionExpirationDays: DefaultQuarantinePartitionExpirationDays,
		Labels:                  map[string]string{"tier": "quarantine"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if qmdAlpha3.Labels["tier"] != "quarantine" || qmdAlpha3.Labels[LabelSchemaMajor] != "0" || qmdAlpha3.Labels[LabelSchemaMinor] != "3" {
		t.Fatalf("QuarantineDestinationMetadataForContract(ContractV0Alpha3Candidate) labels = %v", qmdAlpha3.Labels)
	}
}

func TestSchemaLabelsParsingAndReservedKeys(t *testing.T) {
	for _, k := range []string{"otel_schema_major", "otel_schema_minor", "otel_schema_patch", "otel_schema_variant", "otel_schema_custom", "OTEL_SCHEMA_FOO"} {
		if !IsReservedSchemaLabelKey(k) {
			t.Errorf("IsReservedSchemaLabelKey(%q) = false, want true", k)
		}
	}
	for _, k := range []string{"env", "team", "otel_env", "schema_version"} {
		if IsReservedSchemaLabelKey(k) {
			t.Errorf("IsReservedSchemaLabelKey(%q) = true, want false", k)
		}
	}

	if parsed, err := ParseSchemaLabels(map[string]string{"env": "prod"}); err != nil || parsed.Present {
		t.Fatalf("ParseSchemaLabels(non-schema) = (%+v, %v), want Present=false, nil", parsed, err)
	}

	for _, bad := range []map[string]string{
		{"otel_schema_major": "0"},
		{"otel_schema_major": "0", "otel_schema_minor": "3", "otel_schema_patch": "0"},
		{"otel_schema_major": "01", "otel_schema_minor": "3", "otel_schema_patch": "0", "otel_schema_variant": "default"},
		{"otel_schema_major": "0", "otel_schema_minor": "x", "otel_schema_patch": "0", "otel_schema_variant": "default"},
		{"otel_schema_major": "0", "otel_schema_minor": "3", "otel_schema_patch": "-1", "otel_schema_variant": "default"},
		{"otel_schema_major": "0", "otel_schema_minor": "3", "otel_schema_patch": "0", "otel_schema_variant": ""},
	} {
		if _, err := ParseSchemaLabels(bad); err == nil {
			t.Errorf("ParseSchemaLabels(%v) succeeded, want error", bad)
		}
	}
}

func TestCompatibilityDifferencesRequiredNullableDirection(t *testing.T) {
	want := &storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{
		{Name: "req_col", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
		{Name: "opt_col", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
	}}

	// REQUIRED -> NULLABLE relaxation on destination table MUST be accepted (ADR-12).
	relaxed := proto.Clone(want).(*storagepb.TableSchema)
	relaxed.Fields[0].Mode = storagepb.TableFieldSchema_NULLABLE
	if diffs := CompatibilityDifferences(want, relaxed); len(diffs) != 0 {
		t.Fatalf("REQUIRED -> NULLABLE relaxation reported incompatibilities %v, want none", diffs)
	}

	// NULLABLE -> REQUIRED tightening on destination table MUST be rejected.
	tightened := proto.Clone(want).(*storagepb.TableSchema)
	tightened.Fields[1].Mode = storagepb.TableFieldSchema_REQUIRED
	diffs := CompatibilityDifferences(want, tightened)
	if len(diffs) != 1 || !strings.Contains(diffs[0], "opt_col has mode REQUIRED, want NULLABLE") {
		t.Fatalf("NULLABLE -> REQUIRED tightening diffs = %v, want opt_col mode mismatch", diffs)
	}
}

// TestADR09AdmissionMatrix tests every cell of the ADR-09 / P1-2 admission matrix.
func TestADR09AdmissionMatrix(t *testing.T) {
	baseV1 := LogsTableSchema()
	baseV1BQ, err := ToBigQuery(baseV1)
	if err != nil {
		t.Fatal(err)
	}
	baseV0BQ := slices.Clone(baseV1BQ)
	baseV0BQ = append(baseV0BQ,
		&bq.FieldSchema{Name: "attributes_schema", Type: bq.JSONFieldType},
		&bq.FieldSchema{Name: "record_fingerprint", Type: bq.StringFieldType},
		&bq.FieldSchema{Name: "schema_version", Type: bq.StringFieldType, Required: true},
	)

	makeMD := func(s bq.Schema, labels map[string]string) *bq.TableMetadata {
		return &bq.TableMetadata{
			FullID: "proj:ds.otel_logs",
			Schema: s,
			Labels: maps.Clone(labels),
		}
	}

	withExtraField := func(name string, required bool) bq.Schema {
		out := slices.Clone(baseV1BQ)
		out = append(out, &bq.FieldSchema{Name: name, Type: bq.StringFieldType, Required: required})
		return out
	}

	withChangedMode := func(col string, required bool) bq.Schema {
		out := make(bq.Schema, len(baseV1BQ))
		for i, fld := range baseV1BQ {
			cp := *fld
			if cp.Name == col {
				cp.Required = required
			}
			out[i] = &cp
		}
		return out
	}

	cases := []struct {
		name            string
		writerMajor     int
		writerMinor     int
		writerVersion   string
		md              *bq.TableMetadata
		wantErrSubstr   string
		wantWarnSubstrs []string
	}{
		{
			name:            "missing labels with matching v1 structure admits with warning",
			writerMajor:     0,
			writerMinor:     3,
			writerVersion:   Version,
			md:              makeMD(baseV1BQ, nil),
			wantWarnSubstrs: []string{"missing otel_schema_* labels"},
		},
		{
			name:          "missing labels with v0alpha2 shape fails fast linking migration.md",
			writerMajor:   0,
			writerMinor:   3,
			writerVersion: Version,
			md:            makeMD(baseV0BQ, nil),
			wantErrSubstr: "docs/migration.md",
		},
		{
			name:          "0.3.0 table with 0.3.0 writer admits cleanly",
			writerMajor:   0,
			writerMinor:   3,
			writerVersion: "v0alpha3",
			md:            makeMD(baseV1BQ, ContractLabels(ContractV0Alpha3Candidate)),
		},
		{
			name:          "1.0.0 table with 0.3.0 writer admits cleanly (bidirectional rolling upgrade/rollback)",
			writerMajor:   0,
			writerMinor:   3,
			writerVersion: "v0alpha3",
			md:            makeMD(baseV1BQ, ContractLabels(ContractV1)),
		},
		{
			name:          "0.3.0 table with 1.0.0 writer admits with bq update promotion command warning",
			writerMajor:   1,
			writerMinor:   0,
			writerVersion: Version,
			md:            makeMD(baseV1BQ, ContractLabels(ContractV0Alpha3Candidate)),
			wantWarnSubstrs: []string{
				"bq update --set_label",
				"otel_schema_major:1",
				"proj:ds.otel_logs",
			},
		},
		{
			name:          "1.0.0 table with 1.0.0 writer admits cleanly",
			writerMajor:   1,
			writerMinor:   0,
			writerVersion: Version,
			md:            makeMD(baseV1BQ, ContractLabels(ContractV1)),
		},
		{
			name:          "1.2.0 table ahead of 1.0.0 writer admits with warning",
			writerMajor:   1,
			writerMinor:   0,
			writerVersion: "v1.0.0",
			md: makeMD(withExtraField("future_col", false), map[string]string{
				LabelSchemaMajor: "1", LabelSchemaMinor: "2", LabelSchemaPatch: "0", LabelSchemaVariant: "default",
			}),
			wantWarnSubstrs: []string{"1.2.0 are ahead of writer v1.0.0"},
		},
		{
			name:          "1.0.0 table behind 1.2.0 writer admits with warning when structure matches",
			writerMajor:   1,
			writerMinor:   2,
			writerVersion: "v1.2.0",
			md: makeMD(baseV1BQ, map[string]string{
				LabelSchemaMajor: "1", LabelSchemaMinor: "0", LabelSchemaPatch: "0", LabelSchemaVariant: "default",
			}),
			wantWarnSubstrs: []string{"1.0.0 are behind writer v1.2.0"},
		},
		{
			name:          "2.0.0 major mismatch fails fast even with identical structure",
			writerMajor:   1,
			writerMinor:   0,
			writerVersion: "v1.0.0",
			md: makeMD(baseV1BQ, map[string]string{
				LabelSchemaMajor: "2", LabelSchemaMinor: "0", LabelSchemaPatch: "0", LabelSchemaVariant: "default",
			}),
			wantErrSubstr: "incompatible with writer v1.0.0",
		},
		{
			name:          "0.2.0 minor mismatch fails fast",
			writerMajor:   1,
			writerMinor:   0,
			writerVersion: Version,
			md: makeMD(baseV1BQ, map[string]string{
				LabelSchemaMajor: "0", LabelSchemaMinor: "2", LabelSchemaPatch: "0", LabelSchemaVariant: "default",
			}),
			wantErrSubstr: "incompatible with writer v1.0.0",
		},
		{
			name:          "0.2.0 minor mismatch fails fast under 0.3.0 candidate writer",
			writerMajor:   0,
			writerMinor:   3,
			writerVersion: "v0alpha3",
			md: makeMD(baseV1BQ, map[string]string{
				LabelSchemaMajor: "0", LabelSchemaMinor: "2", LabelSchemaPatch: "0", LabelSchemaVariant: "default",
			}),
			wantErrSubstr: "incompatible with writer v0alpha3",
		},
		{
			name:          "unknown otel_schema_variant fails fast",
			writerMajor:   1,
			writerMinor:   0,
			writerVersion: Version,
			md: makeMD(baseV1BQ, map[string]string{
				LabelSchemaMajor: "1", LabelSchemaMinor: "0", LabelSchemaPatch: "0", LabelSchemaVariant: "lean",
			}),
			wantErrSubstr: "unsupported otel_schema_variant",
		},
		{
			name:          "extra nullable field admits",
			writerMajor:   1,
			writerMinor:   0,
			writerVersion: Version,
			md:            makeMD(withExtraField("custom_nullable", false), ContractLabels(ContractV1)),
		},
		{
			name:          "extra required field fails fast",
			writerMajor:   0,
			writerMinor:   3,
			writerVersion: Version,
			md:            makeMD(withExtraField("custom_required", true), ContractLabels(ContractV1Candidate)),
			wantErrSubstr: "extra REQUIRED field",
		},
		{
			name:          "REQUIRED to NULLABLE relaxation on destination table admits",
			writerMajor:   0,
			writerMinor:   3,
			writerVersion: Version,
			md:            makeMD(withChangedMode("time_unix_nano", false), ContractLabels(ContractV1Candidate)),
		},
		{
			name:          "NULLABLE to REQUIRED tightening on destination table fails fast",
			writerMajor:   0,
			writerMinor:   3,
			writerVersion: Version,
			md:            makeMD(withChangedMode("insert_id", true), ContractLabels(ContractV1Candidate)),
			wantErrSubstr: "insert_id has mode REQUIRED, want NULLABLE",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			warnings, err := ValidateTableLabelsAndStructureForVersion(
				tc.writerMajor, tc.writerMinor, tc.writerVersion, baseV1, tc.md, "destination table proj.ds.otel_logs",
			)
			if tc.wantErrSubstr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr) {
					t.Fatalf("err = %v, want substring %q", err, tc.wantErrSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(tc.wantWarnSubstrs) == 0 {
				if len(warnings) != 0 {
					t.Fatalf("unexpected warnings: %v", warnings)
				}
				return
			}
			joined := strings.Join(warnings, "\n")
			for _, sub := range tc.wantWarnSubstrs {
				if !strings.Contains(joined, sub) {
					t.Fatalf("warnings = %q, want substring %q", joined, sub)
				}
			}
		})
	}
}

var (
	sqlSingleQuotedRE = regexp.MustCompile(`'(?:[^'\\]|\\.)*'`)
	sqlBacktickedRE   = regexp.MustCompile("`[^`]+`")
	sqlIdentPathRE    = regexp.MustCompile(`\b[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*\b`)
	sqlAsAliasRE      = regexp.MustCompile(`(?i)\bAS\s+[a-zA-Z_][a-zA-Z0-9_]*\b`)
)

func buildSchemaFieldPathSet(s *storagepb.TableSchema) map[string]bool {
	paths := make(map[string]bool)
	var walk func(prefix string, fields []*storagepb.TableFieldSchema)
	walk = func(prefix string, fields []*storagepb.TableFieldSchema) {
		for _, fld := range fields {
			if fld == nil {
				continue
			}
			p := fld.GetName()
			if prefix != "" {
				p = prefix + "." + p
			}
			paths[p] = true
			walk(p, fld.GetFields())
		}
	}
	walk("", s.GetFields())
	return paths
}

func stripSQLCommentsAndLiterals(sql string) string {
	cleaned := stripSQLComments(sql)
	cleaned = sqlSingleQuotedRE.ReplaceAllString(cleaned, "''")
	cleaned = sqlBacktickedRE.ReplaceAllString(cleaned, "``")
	return cleaned
}

var sqlNonColumnKeywords = map[string]bool{
	"SELECT": true, "AS": true, "FROM": true, "WHERE": true, "AND": true, "OR": true,
	"IS": true, "NOT": true, "NULL": true, "COALESCE": true, "NULLIF": true,
	"IF": true, "CASE": true, "WHEN": true, "THEN": true, "ELSE": true, "END": true,
	"IN": true, "LIKE": true, "BETWEEN": true, "TRUE": true, "FALSE": true,
	"CAST": true, "STRUCT": true, "ARRAY": true, "UNNEST": true, "OFFSET": true,
	"SAFE_OFFSET": true, "ORDINAL": true, "INT64": true, "FLOAT64": true,
	"STRING": true, "JSON": true, "BOOL": true, "TIMESTAMP": true, "DATE": true,
	"ROUND": true, "JSON_VALUE": true, "LAX_INT64": true, "LAX_FLOAT64": true,
	"REGEXP_EXTRACT": true, "TO_JSON_STRING": true,
	"TIMESTAMP_SUB": true, "TIMESTAMP_ADD": true, "INTERVAL": true, "HOUR": true,
	"DISTINCT": true, "LEFT": true, "JOIN": true, "ON": true,
	"WITH": true, "ORDER": true, "BY": true,
}

func splitTopLevelSQLComma(s string) []string {
	var parts []string
	depth := 0
	inQuote := false
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		switch ch {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// sqlTopLevelKeyword returns the byte offset of the first occurrence of the
// keyword kw (upper-case) in upper that sits outside every parenthesis, or -1.
func sqlTopLevelKeyword(upper, kw string) int {
	depth := 0
	for i := 0; i < len(upper); i++ {
		switch upper[i] {
		case '(':
			depth++
			continue
		case ')':
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth != 0 || !strings.HasPrefix(upper[i:], kw) {
			continue
		}
		before := i == 0 || !isSQLIdentByte(upper[i-1])
		after := i+len(kw) == len(upper) || !isSQLIdentByte(upper[i+len(kw)])
		if before && after {
			return i
		}
	}
	return -1
}

func isSQLIdentByte(c byte) bool {
	return c == '_' || c == '.' || ('0' <= c && c <= '9') || ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z')
}

// sqlUnnestAliasRE finds the names a correlated subquery binds over an array:
// UNNEST(...) AS name [WITH OFFSET AS pos].
var sqlUnnestAliasRE = regexp.MustCompile(`(?i)\)\s+AS\s+([a-z_][a-z0-9_]*)(?:\s+WITH\s+OFFSET\s+AS\s+([a-z_][a-z0-9_]*))?`)

// sqlFunctionCallRE matches an identifier path that is called, such as
// STRING_AGG( or SAFE.FROM_HEX(; it names a function, not a column.
var sqlFunctionCallRE = regexp.MustCompile(`\b[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*\s*\(`)

// sqlStructTypeRE matches BigQuery STRUCT<field TYPE, ...> type annotations so
// field type names inside CAST(... AS STRUCT<...>) are not mistaken for base
// table columns.
var sqlStructTypeRE = regexp.MustCompile(`(?i)\bSTRUCT\s*<[^<>]*>`)

// sqlUnnestAliases returns the names that FROM UNNEST(...) AS name [WITH OFFSET
// AS pos] binds anywhere in cleaned, so a scalar subquery of a SELECT item may
// read its own array element and offset.
func sqlUnnestAliases(cleaned string) map[string]bool {
	aliases := map[string]bool{}
	upper := strings.ToUpper(cleaned)
	for i := 0; ; {
		j := strings.Index(upper[i:], "UNNEST")
		if j < 0 {
			return aliases
		}
		start := i + j + len("UNNEST")
		open := strings.IndexByte(cleaned[start:], '(')
		if open < 0 {
			return aliases
		}
		depth, end := 0, -1
		for k := start + open; k < len(cleaned) && end < 0; k++ {
			switch cleaned[k] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					end = k
				}
			}
		}
		if end < 0 {
			return aliases
		}
		if m := sqlUnnestAliasRE.FindStringSubmatchIndex(cleaned[end:]); m != nil && m[0] == 0 {
			aliases[cleaned[end+m[2]:end+m[3]]] = true
			if m[4] >= 0 {
				aliases[cleaned[end+m[4]:end+m[5]]] = true
			}
		}
		i = end
	}
}

func findInvalidSingleTableColumns(sql string, validPaths map[string]bool) []string {
	cleaned := stripSQLCommentsAndLiterals(sql)
	upper := strings.ToUpper(cleaned)
	selIdx := sqlTopLevelKeyword(upper, "SELECT")
	fromIdx := sqlTopLevelKeyword(upper, "FROM")
	if selIdx < 0 || fromIdx < 0 || fromIdx <= selIdx {
		return []string{"missing SELECT ... FROM structure"}
	}
	selectBody := cleaned[selIdx+len("SELECT") : fromIdx]
	whereBody := ""
	if whereIdx := sqlTopLevelKeyword(upper[fromIdx:], "WHERE"); whereIdx >= 0 {
		whereBody = cleaned[fromIdx+whereIdx+len("WHERE"):]
	}
	local := sqlUnnestAliases(selectBody)

	var exprs []string
	for _, item := range splitTopLevelSQLComma(selectBody) {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		expr := trimmed
		for sqlStructTypeRE.MatchString(expr) {
			expr = sqlStructTypeRE.ReplaceAllString(expr, "STRUCT")
		}
		expr = sqlAsAliasRE.ReplaceAllString(expr, "")
		exprs = append(exprs, expr)
	}
	if whereBody != "" {
		exprs = append(exprs, whereBody)
	}

	var invalid []string
	for _, expr := range exprs {
		calls := map[int]bool{}
		for _, m := range sqlFunctionCallRE.FindAllStringIndex(expr, -1) {
			calls[m[0]] = true
		}
		for _, loc := range sqlIdentPathRE.FindAllStringIndex(expr, -1) {
			tok := expr[loc[0]:loc[1]]
			if sqlNonColumnKeywords[strings.ToUpper(tok)] || calls[loc[0]] || local[tok] {
				continue
			}
			if strings.EqualFold(tok, "r") && strings.HasPrefix(expr[loc[1]:], "'") {
				continue // the prefix of a raw string literal r'...'
			}
			if !validPaths[tok] {
				invalid = append(invalid, tok)
			}
		}
	}
	return invalid
}

func findInvalidAliasedColumns(sql string, aliasSchemas map[string]map[string]bool) []string {
	cleaned := stripSQLCommentsAndLiterals(sql)
	var invalid []string
	for _, tok := range sqlIdentPathRE.FindAllString(cleaned, -1) {
		head, rest, hasDot := strings.Cut(tok, ".")
		if !hasDot {
			continue
		}
		validPaths, ok := aliasSchemas[head]
		if !ok {
			continue
		}
		if !validPaths[rest] {
			invalid = append(invalid, tok)
		}
	}
	return invalid
}

func TestV1CandidateCompanionViewsAndTVFsMatchV1Columns(t *testing.T) {
	const (
		proj       = "proj"
		ds         = "ds"
		spansTbl   = "otel_spans"
		logsTbl    = "otel_logs"
		metricsTbl = "otel_metrics"
	)

	spansPaths := buildSchemaFieldPathSet(SpansTableSchema())
	logsPaths := buildSchemaFieldPathSet(LogsTableSchema())
	metricsPaths := buildSchemaFieldPathSet(MetricsTableSchema())

	// Collect every v1 companion view and TVF query.
	allQueries := make(map[string]string)
	for name, md := range CompanionViewsMetadataForContract(ContractV1Candidate, proj, ds, spansTbl, logsTbl, true) {
		allQueries[name] = md.ViewQuery
	}
	for name, md := range CompanionViewsMetadataForContract(ContractV1Candidate, proj, ds, spansTbl, logsTbl, false) {
		allQueries[name] = md.ViewQuery
	}
	for name, md := range MetricsCompanionViewsMetadataForContract(ContractV1Candidate, proj, ds, metricsTbl) {
		allQueries[name] = md.ViewQuery
	}
	allQueries[GenAIMetricExemplarsViewName] = MetricExemplarsCompanionViewMetadataForContract(ContractV1Candidate, proj, ds, spansTbl).ViewQuery
	for name, q := range CompanionTVFQueriesForContract(ContractV1Candidate, proj, ds, spansTbl, logsTbl) {
		allQueries[name] = q
	}

	droppedV0Columns := map[string]bool{
		"attributes_schema":          true,
		"resource_attributes_schema": true,
		"scope_attributes_schema":    true,
		"body_schema":                true,
		"metric_metadata_schema":     true,
		"filtered_attributes_schema": true,
		"payload_refs":               true,
		"record_fingerprint":         true,
		"schema_version":             true,
	}

	for name, sql := range allQueries {
		cleaned := stripSQLCommentsAndLiterals(sql)
		for _, tok := range sqlIdentPathRE.FindAllString(cleaned, -1) {
			for _, part := range strings.Split(tok, ".") {
				if droppedV0Columns[part] {
					t.Errorf("v1 artifact %s references dropped v0alpha2 column %q", name, tok)
				}
			}
		}
	}

	// Single-table base dedup readers must resolve every referenced column against V1 schemas.
	for _, tc := range []struct {
		name       string
		sql        string
		validPaths map[string]bool
	}{
		{SpansAsAllSpansViewName, allQueries[SpansAsAllSpansViewName], spansPaths},
		{LogsAsAllLogsViewName, allQueries[LogsAsAllLogsViewName], logsPaths},
		{GenAISpansViewName, allQueries[GenAISpansViewName], spansPaths},
		{MCPSpansViewName, allQueries[MCPSpansViewName], spansPaths},
		{ServiceSpansViewName, allQueries[ServiceSpansViewName], spansPaths},
		{HTTPRequestsViewName, allQueries[HTTPRequestsViewName], spansPaths},
		{GenAIMetricsViewName, allQueries[GenAIMetricsViewName], metricsPaths},
	} {
		if tc.sql == "" {
			t.Fatalf("v1 %s missing from allQueries", tc.name)
		}
		if bad := findInvalidSingleTableColumns(tc.sql, tc.validPaths); len(bad) > 0 {
			t.Errorf("v1 %s references unknown base columns: %v", tc.name, bad)
		}
	}

	// v_error_summary reads otel_spans_dedup inside its first CTE (span_red);
	// validate that CTE's SELECT body against V1 span columns.
	q, ok := allQueries[ErrorSummaryViewName]
	if !ok || q == "" {
		t.Fatalf("v1 %s missing from allQueries", ErrorSummaryViewName)
	}
	const cteStart = "span_red AS ("
	const cteEnd = "),\nerror_agg AS ("
	start := strings.Index(q, cteStart)
	end := strings.Index(q, cteEnd)
	if start < 0 || end <= start+len(cteStart) {
		t.Fatalf("v1 %s missing expected span_red CTE structure", ErrorSummaryViewName)
	}
	if bad := findInvalidSingleTableColumns(q[start+len(cteStart):end], spansPaths); len(bad) > 0 {
		t.Errorf("v1 %s span_red CTE references unknown base columns: %v", ErrorSummaryViewName, bad)
	}

	// Aliased cross-signal views & TVFs must resolve every l.* / s.* column against V1 schemas.
	for _, tc := range []struct {
		name    string
		sql     string
		schemas map[string]map[string]bool
	}{
		{GenAILogsViewName, allQueries[GenAILogsViewName], map[string]map[string]bool{"l": logsPaths, "s": spansPaths}},
		{GenAILogsTVFName, allQueries[GenAILogsTVFName], map[string]map[string]bool{"l": logsPaths, "s": spansPaths}},
		{GenAIMetricExemplarsViewName, allQueries[GenAIMetricExemplarsViewName], map[string]map[string]bool{"s": spansPaths}},
		{GenAIMetricExemplarsTVFName, allQueries[GenAIMetricExemplarsTVFName], map[string]map[string]bool{"s": spansPaths}},
	} {
		if tc.sql == "" {
			t.Fatalf("v1 %s missing from allQueries", tc.name)
		}
		if bad := findInvalidAliasedColumns(tc.sql, tc.schemas); len(bad) > 0 {
			t.Errorf("v1 %s references unknown aliased base columns: %v", tc.name, bad)
		}
	}

	// Negative controls: legacy v0alpha2 queries referencing dropped columns must fail conformance checks.
	if bad := findInvalidSingleTableColumns("SELECT trace_id, attributes_schema, payload_refs FROM `proj.ds.otel_spans_dedup`", spansPaths); !slices.Contains(bad, "attributes_schema") || !slices.Contains(bad, "payload_refs") {
		t.Fatalf("expected legacy v0alpha2 single-table query to fail v1 conformance on dropped columns, got %v", bad)
	}
	if bad := findInvalidAliasedColumns("SELECT l.body, l.payload_refs FROM `proj.ds.otel_logs_dedup` l", map[string]map[string]bool{"l": logsPaths, "s": spansPaths}); !slices.Contains(bad, "l.payload_refs") {
		t.Fatalf("expected legacy v0alpha2 aliased query to fail v1 conformance on l.payload_refs, got %v", bad)
	}
}

func TestContractLabelCapAndReservedKeyStripping(t *testing.T) {
	makeLabels := func(n int) map[string]string {
		out := make(map[string]string, n)
		for i := range n {
			out[fmt.Sprintf("k%d", i)] = "v"
		}
		return out
	}

	// ContractV1Candidate allows 60 customer labels (+ 4 reserved = 64).
	md60, _, err := DestinationMetadataForContract(
		ContractV1Candidate, SpansTableSchema(), "proj", "ds", "otel_spans",
		DestinationOptions{Labels: makeLabels(60)},
	)
	if err != nil {
		t.Fatalf("60 customer labels under ContractV1Candidate failed: %v", err)
	}
	if len(md60.Labels) != MaxBigQueryLabels {
		t.Fatalf("merged label count = %d, want %d", len(md60.Labels), MaxBigQueryLabels)
	}

	if _, _, err := DestinationMetadataForContract(
		ContractV1Candidate, SpansTableSchema(), "proj", "ds", "otel_spans",
		DestinationOptions{Labels: makeLabels(61)},
	); err == nil || !strings.Contains(err.Error(), "64-label limit") || !strings.Contains(err.Error(), "4 reserved") {
		t.Fatalf("61 customer labels err = %v, want 64-label limit and 4 reserved error", err)
	}

	if _, err := QuarantineDestinationMetadataForContract(
		ContractV1Candidate, DestinationOptions{Labels: makeLabels(61)},
	); err == nil || !strings.Contains(err.Error(), "64-label limit") {
		t.Fatalf("quarantine 61 customer labels err = %v, want 64-label limit error", err)
	}

	// Programmatic reserved otel_schema_* keys (such as otel_schema_custom) are stripped.
	tbl := SpansTableSchemaForContract(ContractV1Candidate)
	md, _, err := DestinationMetadataForContract(ContractV1Candidate, tbl, "proj", "ds", "otel_spans", DestinationOptions{
		Labels: map[string]string{
			"env":                "prod",
			"otel_schema_custom": "injected",
			"OTEL_SCHEMA_EXTRA":  "injected",
		},
	})
	if err != nil {
		t.Fatalf("DestinationMetadataForContract(%s) error: %v", ContractV1Candidate, err)
	}
	if _, exists := md.Labels["otel_schema_custom"]; exists {
		t.Errorf("leaked programmatic otel_schema_custom label")
	}
	if _, exists := md.Labels["OTEL_SCHEMA_EXTRA"]; exists {
		t.Errorf("leaked programmatic OTEL_SCHEMA_EXTRA label")
	}
	if md.Labels["env"] != "prod" {
		t.Errorf("dropped non-reserved label env: %v", md.Labels)
	}
}

func TestValidateTableLabels(t *testing.T) {
	warnings, err := ValidateTableLabels(ContractV1, &bq.TableMetadata{}, "destination table proj.ds.otel_logs")
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "missing otel_schema_* labels") {
		t.Fatalf("unlabeled under v1 = (%v, %v), want missing-label warning", warnings, err)
	}

	promoWarnings, err := ValidateTableLabels(ContractV1, &bq.TableMetadata{
		FullID: "proj:ds.otel_logs",
		Labels: ContractLabels(ContractV0Alpha3Candidate),
	}, "destination table proj.ds.otel_logs")
	if err != nil || len(promoWarnings) != 1 ||
		!strings.Contains(promoWarnings[0], "bq update --set_label otel_schema_major:1") ||
		!strings.Contains(promoWarnings[0], "'proj:ds.otel_logs'") ||
		!strings.Contains(promoWarnings[0], "required before upgrading past 1.0.x") {
		t.Fatalf("0.3.0 candidate under v1 = (%v, %v), want bq update promotion warning", promoWarnings, err)
	}

	spacedWarnings, err := ValidateTableLabels(ContractV1, &bq.TableMetadata{
		FullID: "my-project:otel.audit logs",
		Labels: ContractLabels(ContractV0Alpha3Candidate),
	}, "destination table my-project.otel.audit logs")
	if err != nil || len(spacedWarnings) != 1 ||
		!strings.Contains(spacedWarnings[0], "'my-project:otel.audit logs'") ||
		!strings.Contains(spacedWarnings[0], "required before upgrading past 1.0.x") {
		t.Fatalf("spaced FullID 0.3.0 candidate under v1 = (%v, %v), want shell-quoted target and 1.0.x notice", spacedWarnings, err)
	}

	for _, tc := range []struct {
		name   string
		labels map[string]string
		want   string
	}{
		{
			name:   "unsupported variant",
			labels: map[string]string{LabelSchemaMajor: "1", LabelSchemaMinor: "0", LabelSchemaPatch: "0", LabelSchemaVariant: "lean"},
			want:   "unsupported otel_schema_variant",
		},
		{
			name:   "major 2.0.0",
			labels: map[string]string{LabelSchemaMajor: "2", LabelSchemaMinor: "0", LabelSchemaPatch: "0", LabelSchemaVariant: "default"},
			want:   "incompatible with writer v1.0.0",
		},
		{
			name:   "minor 0.2.0",
			labels: map[string]string{LabelSchemaMajor: "0", LabelSchemaMinor: "2", LabelSchemaPatch: "0", LabelSchemaVariant: "default"},
			want:   "incompatible with writer v1.0.0",
		},
		{
			name:   "malformed major",
			labels: map[string]string{LabelSchemaMajor: "abc", LabelSchemaMinor: "0", LabelSchemaPatch: "0", LabelSchemaVariant: "default"},
			want:   "invalid otel_schema_* labels",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateTableLabels(ContractV1, &bq.TableMetadata{Labels: tc.labels}, "destination table proj.ds.otel_logs")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func snapshotFieldsToBQSchema(fields []FieldSnapshot) bq.Schema {
	out := make(bq.Schema, 0, len(fields))
	for _, f := range fields {
		typ := bq.FieldType(f.Type)
		switch f.Type {
		case "INT64":
			typ = bq.IntegerFieldType
		case "FLOAT64":
			typ = bq.FloatFieldType
		case "STRUCT":
			typ = bq.RecordFieldType
		case "BOOL":
			typ = bq.BooleanFieldType
		}
		fs := &bq.FieldSchema{
			Name:     f.Name,
			Type:     typ,
			Required: f.Mode == "REQUIRED",
			Repeated: f.Mode == "REPEATED",
		}
		if len(f.Fields) > 0 {
			fs.Schema = snapshotFieldsToBQSchema(f.Fields)
		}
		out = append(out, fs)
	}
	return out
}

func TestValidateRejectsLegacyV0Alpha2ShapeUnconditionally(t *testing.T) {
	raw, err := os.ReadFile("testdata/v0alpha2_golden.json")
	if err != nil {
		t.Fatalf("reading testdata/v0alpha2_golden.json: %v", err)
	}
	var snap SchemaSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshaling testdata/v0alpha2_golden.json: %v", err)
	}
	legacyByName := make(map[string]bq.Schema, len(snap.Tables))
	for _, tbl := range snap.Tables {
		legacyByName[tbl.Name] = snapshotFieldsToBQSchema(tbl.Fields)
	}

	relaxSchemaVersion := func(in bq.Schema) bq.Schema {
		out := make(bq.Schema, len(in))
		for i, f := range in {
			cp := *f
			if cp.Name == "schema_version" {
				cp.Required = false
			}
			out[i] = &cp
		}
		return out
	}

	for _, tc := range []struct {
		name  string
		table string
		want  *storagepb.TableSchema
		// wantCol is the first retired column of the golden table, in
		// table order, which the refusal must name.
		wantCol string
	}{
		{name: "otel_metrics with NULLABLE schema_version", table: "otel_metrics", want: MetricsTableSchema(), wantCol: "attributes_schema"},
		{name: "otel_quarantine with NULLABLE schema_version", table: "otel_quarantine", want: QuarantineTableSchema(), wantCol: "schema_version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relaxedBQ := relaxSchemaVersion(legacyByName[tc.table])
			havePB, err := FromBigQuery(relaxedBQ)
			if err != nil {
				t.Fatalf("FromBigQuery: %v", err)
			}
			if diffs := CompatibilityDifferences(tc.want, havePB); len(diffs) != 0 {
				t.Fatalf("precondition failed: expected empty CompatibilityDifferences for %s with NULLABLE schema_version, got %v", tc.name, diffs)
			}

			for labelSetName, labels := range map[string]map[string]string{
				"unlabeled": nil,
				"0.3.0":     ContractLabels(ContractV0Alpha3Candidate),
				"1.0.0":     ContractLabels(ContractV1),
			} {
				t.Run(labelSetName, func(t *testing.T) {
					md := &bq.TableMetadata{
						FullID: "proj:ds." + tc.table,
						Schema: relaxedBQ,
						Labels: labels,
					}
					_, err := ValidateTableLabelsAndStructure(ContractV1, tc.want, md, "table proj.ds."+tc.table)
					if err == nil {
						t.Fatal("ValidateTableLabelsAndStructure succeeded on legacy v0alpha2 schema, want rejection")
					}
					if !strings.Contains(err.Error(), "v0alpha2") || !strings.Contains(err.Error(), MigrationGuideURL) {
						t.Fatalf("err = %v, want v0alpha2 and %s", err, MigrationGuideURL)
					}
					if want := "legacy v0alpha2 column " + tc.wantCol + " is present"; !strings.Contains(err.Error(), want) {
						t.Fatalf("err = %v, want it to name the column: %q", err, want)
					}
				})
			}
		})
	}

	t.Run("nested resource.attributes_schema NULLABLE only", func(t *testing.T) {
		spansBQ, err := ToBigQuery(SpansTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		var patched bq.Schema
		for _, f := range spansBQ {
			cp := *f
			if cp.Name == "resource" {
				cp.Schema = append(slices.Clone(cp.Schema), &bq.FieldSchema{
					Name: "attributes_schema",
					Type: bq.JSONFieldType,
				})
			}
			patched = append(patched, &cp)
		}
		havePB, err := FromBigQuery(patched)
		if err != nil {
			t.Fatal(err)
		}
		if diffs := CompatibilityDifferences(SpansTableSchema(), havePB); len(diffs) != 0 {
			t.Fatalf("precondition failed: expected empty CompatibilityDifferences, got %v", diffs)
		}
		md := &bq.TableMetadata{
			FullID: "proj:ds.otel_spans",
			Schema: patched,
			Labels: ContractLabels(ContractV1Candidate),
		}
		_, err = ValidateTableLabelsAndStructure(ContractV1Candidate, SpansTableSchema(), md, "destination table proj.ds.otel_spans")
		if err == nil || !strings.Contains(err.Error(), "v0alpha2") || !strings.Contains(err.Error(), MigrationGuideURL) {
			t.Fatalf("err = %v, want v0alpha2 and %s", err, MigrationGuideURL)
		}
		if !strings.Contains(err.Error(), "legacy v0alpha2 column resource.attributes_schema is present") {
			t.Fatalf("err = %v, want it to name resource.attributes_schema", err)
		}
	})

	t.Run("positive control extra benign NULLABLE column passes", func(t *testing.T) {
		spansBQ, err := ToBigQuery(SpansTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		withCustom := append(slices.Clone(spansBQ), &bq.FieldSchema{
			Name: "custom_note",
			Type: bq.StringFieldType,
		})
		md := &bq.TableMetadata{
			FullID: "proj:ds.otel_spans",
			Schema: withCustom,
			Labels: ContractLabels(ContractV1),
		}
		warnings, err := ValidateTableLabelsAndStructure(ContractV1, SpansTableSchema(), md, "destination table proj.ds.otel_spans")
		if err != nil {
			t.Fatalf("unexpected error on valid v1.0.0 table with extra NULLABLE column: %v", err)
		}
		if len(warnings) != 0 {
			t.Fatalf("unexpected warnings: %v", warnings)
		}
	})
}

// goldenRetiredV0Alpha2Column is a column of testdata/v0alpha2_golden.json
// that the v1.0.0 golden lacks, under a parent ("" for the table root) that
// the v1.0.0 golden still has.
type goldenRetiredV0Alpha2Column struct {
	table, parent, path string
	field               FieldSnapshot
}

// goldenRetiredV0Alpha2Columns diffs the two goldens instead of repeating the
// list FirstV0Alpha2Column matches.
func goldenRetiredV0Alpha2Columns(t *testing.T) []goldenRetiredV0Alpha2Column {
	t.Helper()
	read := func(path string) SchemaSnapshot {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		var snap SchemaSnapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatalf("unmarshaling %s: %v", path, err)
		}
		return snap
	}
	current := map[string]bool{}
	var record func(table, prefix string, fields []FieldSnapshot)
	record = func(table, prefix string, fields []FieldSnapshot) {
		for _, f := range fields {
			current[table+":"+prefix+f.Name] = true
			record(table, prefix+f.Name+".", f.Fields)
		}
	}
	for _, tbl := range read(goldenSchemaPath).Tables {
		record(tbl.Name, "", tbl.Fields)
	}
	var out []goldenRetiredV0Alpha2Column
	var walk func(table, parent string, fields []FieldSnapshot)
	walk = func(table, parent string, fields []FieldSnapshot) {
		for _, f := range fields {
			path := f.Name
			if parent != "" {
				path = parent + "." + f.Name
			}
			if !current[table+":"+path] {
				out = append(out, goldenRetiredV0Alpha2Column{table: table, parent: parent, path: path, field: f})
				continue
			}
			walk(table, path, f.Fields)
		}
	}
	for _, tbl := range read("testdata/v0alpha2_golden.json").Tables {
		walk(tbl.Name, "", tbl.Fields)
	}
	return out
}

// withBQField returns a copy of base with field added under the dotted parent
// path, or at the top level when parent is empty.
func withBQField(t *testing.T, base bq.Schema, parent string, field *bq.FieldSchema) bq.Schema {
	t.Helper()
	out := make(bq.Schema, len(base))
	for i, f := range base {
		cp := *f
		out[i] = &cp
	}
	if parent == "" {
		return append(out, field)
	}
	head, rest, _ := strings.Cut(parent, ".")
	for _, f := range out {
		if f.Name == head {
			f.Schema = withBQField(t, f.Schema, rest, field)
			return out
		}
	}
	t.Fatalf("schema has no column %q to add %s under", head, field.Name)
	return nil
}

var currentTableSchemas = map[string]func() *storagepb.TableSchema{
	"otel_spans":      SpansTableSchema,
	"otel_logs":       LogsTableSchema,
	"otel_metrics":    MetricsTableSchema,
	"otel_quarantine": QuarantineTableSchema,
}

// The retired list must be exactly what v1.0.0 dropped from v0alpha2, so a
// column added to or removed from either golden cannot leave the startup check
// matching too much or too little.
func TestV0Alpha2RetiredColumnsMatchGoldens(t *testing.T) {
	got := map[string]bool{}
	for _, c := range goldenRetiredV0Alpha2Columns(t) {
		got[strings.ToLower(c.path)] = true
	}
	if !maps.Equal(got, v0alpha2RetiredColumns) {
		t.Fatalf("v0alpha2RetiredColumns = %v, want the columns the goldens retire: %v",
			slices.Sorted(maps.Keys(v0alpha2RetiredColumns)), slices.Sorted(maps.Keys(got)))
	}
}

// Every retired column refuses an otherwise valid, labelled v1.0.0 table on
// its own, even as a NULLABLE column, and the refusal names it.
func TestValidateNamesEachRetiredV0Alpha2Column(t *testing.T) {
	retired := goldenRetiredV0Alpha2Columns(t)
	if len(retired) == 0 {
		t.Fatal("the goldens retire no columns")
	}
	refusal := func(t *testing.T, table string, want *storagepb.TableSchema, patched bq.Schema) error {
		t.Helper()
		havePB, err := FromBigQuery(patched)
		if err != nil {
			t.Fatalf("FromBigQuery: %v", err)
		}
		if diffs := CompatibilityDifferences(want, havePB); len(diffs) != 0 {
			t.Fatalf("precondition failed: the patched %s differs from v1.0.0 by more than a NULLABLE column: %v", table, diffs)
		}
		md := &bq.TableMetadata{FullID: "proj:ds." + table, Schema: patched, Labels: ContractLabels(ContractV1)}
		_, err = ValidateTableLabelsAndStructure(ContractV1, want, md, "table proj.ds."+table)
		return err
	}
	for _, c := range retired {
		t.Run(c.table+"/"+c.path, func(t *testing.T) {
			want := currentTableSchemas[c.table]()
			base, err := ToBigQuery(want)
			if err != nil {
				t.Fatal(err)
			}
			added := snapshotFieldsToBQSchema([]FieldSnapshot{c.field})[0]
			added.Required = false
			patched := withBQField(t, base, c.parent, added)
			havePB, err := FromBigQuery(patched)
			if err != nil {
				t.Fatal(err)
			}
			if col, ok := FirstV0Alpha2Column(havePB); !ok || col != c.path {
				t.Fatalf("FirstV0Alpha2Column = (%q, %v), want (%q, true)", col, ok, c.path)
			}
			err = refusal(t, c.table, want, patched)
			if err == nil || !strings.Contains(err.Error(), "legacy v0alpha2 column "+c.path+" is present") ||
				!strings.Contains(err.Error(), MigrationGuideURL) {
				t.Fatalf("err = %v, want a refusal naming %s and linking %s", err, c.path, MigrationGuideURL)
			}
		})
	}
	// BigQuery compares column names without regard to case, so a retired
	// name in another case is the same column and is refused too.
	for _, tc := range []struct {
		table, parent, name, want string
	}{
		{table: "otel_quarantine", name: "Schema_Version", want: "Schema_Version"},
		{table: "otel_metrics", name: "SCHEMA_VERSION", want: "SCHEMA_VERSION"},
		{table: "otel_spans", parent: "resource", name: "ATTRIBUTES_SCHEMA", want: "resource.ATTRIBUTES_SCHEMA"},
	} {
		t.Run("retired column in another case/"+tc.want, func(t *testing.T) {
			want := currentTableSchemas[tc.table]()
			base, err := ToBigQuery(want)
			if err != nil {
				t.Fatal(err)
			}
			patched := withBQField(t, base, tc.parent, &bq.FieldSchema{Name: tc.name, Type: bq.StringFieldType})
			err = refusal(t, tc.table, want, patched)
			if err == nil || !strings.Contains(err.Error(), "legacy v0alpha2 column "+tc.want+" is present") {
				t.Fatalf("err = %v, want a refusal naming %s", err, tc.want)
			}
		})
	}
	if _, ok := FirstV0Alpha2Column(nil); ok {
		t.Error("FirstV0Alpha2Column(nil) reported a column")
	}
}

// A customer column that only resembles a retired one, by its _schema suffix
// or by reusing a retired name inside its own STRUCT, does not make a
// labelled v1.0.0 table look like v0alpha2.
func TestValidateAdmitsCustomerColumnsResemblingRetiredV0Alpha2Columns(t *testing.T) {
	customStruct := &bq.FieldSchema{Name: "custom_struct", Type: bq.RecordFieldType, Schema: bq.Schema{
		{Name: "schema_version", Type: bq.StringFieldType},
		{Name: "payload_refs", Type: bq.StringFieldType, Repeated: true},
		{Name: "record_fingerprint", Type: bq.StringFieldType},
		{Name: "attributes_schema", Type: bq.JSONFieldType},
	}}
	type column struct {
		parent string
		field  *bq.FieldSchema
	}
	for _, tc := range []struct {
		table   string
		columns []column
	}{
		{table: "otel_spans", columns: []column{
			{"", &bq.FieldSchema{Name: "tenant_schema", Type: bq.StringFieldType}},
			{"resource", &bq.FieldSchema{Name: "k8s_schema", Type: bq.JSONFieldType}},
			{"events", &bq.FieldSchema{Name: "event_schema", Type: bq.StringFieldType}},
			{"links", &bq.FieldSchema{Name: "schema_version", Type: bq.StringFieldType}},
			{"", customStruct},
		}},
		{table: "otel_logs", columns: []column{
			{"", &bq.FieldSchema{Name: "tenant_schema", Type: bq.StringFieldType}},
			{"resource", &bq.FieldSchema{Name: "k8s_schema", Type: bq.JSONFieldType}},
			{"instrumentation_scope", &bq.FieldSchema{Name: "record_fingerprint", Type: bq.StringFieldType}},
			{"", customStruct},
		}},
		{table: "otel_metrics", columns: []column{
			{"", &bq.FieldSchema{Name: "tenant_schema", Type: bq.StringFieldType}},
			{"exemplars", &bq.FieldSchema{Name: "attributes_schema", Type: bq.JSONFieldType}},
			{"", customStruct},
		}},
		{table: "otel_quarantine", columns: []column{
			{"", &bq.FieldSchema{Name: "tenant_schema", Type: bq.StringFieldType}},
			{"", customStruct},
		}},
	} {
		t.Run(tc.table, func(t *testing.T) {
			want := currentTableSchemas[tc.table]()
			patched, err := ToBigQuery(want)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range tc.columns {
				patched = withBQField(t, patched, c.parent, c.field)
			}
			havePB, err := FromBigQuery(patched)
			if err != nil {
				t.Fatal(err)
			}
			if col, ok := FirstV0Alpha2Column(havePB); ok {
				t.Fatalf("FirstV0Alpha2Column = %q, want no retired v0alpha2 column", col)
			}
			md := &bq.TableMetadata{FullID: "proj:ds." + tc.table, Schema: patched, Labels: ContractLabels(ContractV1)}
			warnings, err := ValidateTableLabelsAndStructure(ContractV1, want, md, "table proj.ds."+tc.table)
			if err != nil {
				t.Fatalf("labelled v1.0.0 table with extra NULLABLE customer columns refused: %v", err)
			}
			if len(warnings) != 0 {
				t.Fatalf("unexpected warnings: %v", warnings)
			}
		})
	}
}

func TestContractV1_1CoordinatesAndDefaultUnchanged(t *testing.T) {
	if DefaultContract != ContractV1 {
		t.Fatalf("DefaultContract = %v, want ContractV1 (%v)", DefaultContract, ContractV1)
	}
	if ContractV1Candidate != ContractV1 {
		t.Fatalf("ContractV1Candidate = %v, want ContractV1", ContractV1Candidate)
	}
	if Version != "v1.0.0" {
		t.Fatalf("Version = %q, want %q", Version, "v1.0.0")
	}
	if VersionV1_1 != "v1.1.0" {
		t.Fatalf("VersionV1_1 = %q, want %q", VersionV1_1, "v1.1.0")
	}
	if ContractV1_1 == ContractV1 || ContractV1_1 == ContractV0Alpha3Candidate {
		t.Fatalf("ContractV1_1 (%d) must be distinct from ContractV1 (%d) and ContractV0Alpha3Candidate (%d)",
			ContractV1_1, ContractV1, ContractV0Alpha3Candidate)
	}
	if got := ContractV1_1.String(); got != "v1.1.0" {
		t.Fatalf("ContractV1_1.String() = %q, want %q", got, "v1.1.0")
	}
	maj, minVer, pat, variant, ok := ContractV1_1.VersionCoordinates()
	if !ok || maj != 1 || minVer != 1 || pat != 0 || variant != SchemaVariantDefault {
		t.Fatalf("ContractV1_1.VersionCoordinates() = (%d, %d, %d, %q, %v), want (1, 1, 0, %q, true)",
			maj, minVer, pat, variant, ok, SchemaVariantDefault)
	}
	wantLabels := map[string]string{
		LabelSchemaMajor:   "1",
		LabelSchemaMinor:   "1",
		LabelSchemaPatch:   "0",
		LabelSchemaVariant: SchemaVariantDefault,
	}
	if got := ContractLabels(ContractV1_1); !maps.Equal(got, wantLabels) {
		t.Fatalf("ContractLabels(ContractV1_1) = %v, want %v", got, wantLabels)
	}
}

func TestContractTableSchemasAndClassifyMatrix(t *testing.T) {
	type signalEntry struct {
		signal     string
		table      string
		v1Cols     int
		v1_1Cols   int
		hasTruncV1 bool
		forFn      func(Contract) *storagepb.TableSchema
		baseFn     func() *storagepb.TableSchema
	}
	entries := []signalEntry{
		{SignalSpans, "otel_spans", 28, 29, true, SpansTableSchemaForContract, SpansTableSchema},
		{SignalLogs, "otel_logs", 24, 25, true, LogsTableSchemaForContract, LogsTableSchema},
		{SignalMetrics, "otel_metrics", 37, 38, true, MetricsTableSchemaForContract, MetricsTableSchema},
		{SignalQuarantine, "otel_quarantine", 11, 11, false, QuarantineTableSchemaForContract, QuarantineTableSchema},
	}

	for _, e := range entries {
		t.Run(e.signal+"/ContractV1", func(t *testing.T) {
			s := e.forFn(ContractV1)
			if got := len(s.GetFields()); got != e.v1Cols {
				t.Fatalf("%s ContractV1 col count = %d, want %d", e.table, got, e.v1Cols)
			}
			if !proto.Equal(s, e.baseFn()) {
				t.Fatalf("%s ContractV1 schema differs from base *TableSchema()", e.table)
			}
			for _, fld := range s.GetFields() {
				if fld.GetName() == "is_truncated" {
					t.Fatalf("%s ContractV1 unexpectedly contains is_truncated", e.table)
				}
			}
			sig, gotContract, ok := ClassifyTableSchema(s)
			if !ok || sig != e.signal || gotContract != ContractV1 {
				t.Fatalf("ClassifyTableSchema(%s ContractV1) = (%q, %v, %v), want (%q, ContractV1, true)",
					e.table, sig, gotContract, ok, e.signal)
			}
			if got := ContractForSchema(s); got != ContractV1 {
				t.Fatalf("ContractForSchema(%s ContractV1) = %v, want ContractV1", e.table, got)
			}
		})

		t.Run(e.signal+"/ContractV1_1", func(t *testing.T) {
			s := e.forFn(ContractV1_1)
			if got := len(s.GetFields()); got != e.v1_1Cols {
				t.Fatalf("%s ContractV1_1 col count = %d, want %d", e.table, got, e.v1_1Cols)
			}
			base := e.baseFn()
			if !e.hasTruncV1 {
				if !proto.Equal(s, base) {
					t.Fatalf("%s ContractV1_1 should match ContractV1 unchanged", e.table)
				}
				sig, gotContract, ok := ClassifyTableSchema(s)
				if !ok || sig != SignalQuarantine || gotContract != ContractV1 {
					t.Fatalf("ClassifyTableSchema(quarantine) = (%q, %v, %v), want (%q, ContractV1, true)",
						sig, gotContract, ok, SignalQuarantine)
				}
				return
			}

			for i, wantFld := range base.GetFields() {
				if !proto.Equal(s.GetFields()[i], wantFld) {
					t.Fatalf("%s ContractV1_1 field[%d] = %v, want %v", e.table, i, s.GetFields()[i], wantFld)
				}
			}
			tail := s.GetFields()[len(s.GetFields())-1]
			if tail.GetName() != "is_truncated" ||
				tail.GetType() != storagepb.TableFieldSchema_BOOL ||
				tail.GetMode() != storagepb.TableFieldSchema_NULLABLE {
				t.Fatalf("%s ContractV1_1 tail field = (%q, %s, %s), want (\"is_truncated\", BOOL, NULLABLE)",
					e.table, tail.GetName(), tail.GetType(), tail.GetMode())
			}

			sig, gotContract, ok := ClassifyTableSchema(s)
			if !ok || sig != e.signal || gotContract != ContractV1_1 {
				t.Fatalf("ClassifyTableSchema(%s ContractV1_1) = (%q, %v, %v), want (%q, ContractV1_1, true)",
					e.table, sig, gotContract, ok, e.signal)
			}
			if got := ContractForSchema(s); got != ContractV1_1 {
				t.Fatalf("ContractForSchema(%s ContractV1_1) = %v, want ContractV1_1", e.table, got)
			}

			// Mutating a returned schema must never corrupt subsequent calls.
			s.Fields[0].Name = "mutated_col"
			fresh := e.forFn(ContractV1_1)
			if fresh.GetFields()[0].GetName() == "mutated_col" {
				t.Fatalf("mutating %s ContractV1_1 schema leaked into subsequent call", e.table)
			}
		})
	}

	t.Run("ClassifyTableSchema rejects nil and non-canonical schemas", func(t *testing.T) {
		for _, bad := range []*storagepb.TableSchema{
			nil,
			{},
			{Fields: []*storagepb.TableFieldSchema{{Name: "unknown", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE}}},
		} {
			if sig, c, ok := ClassifyTableSchema(bad); ok || sig != "" || c != 0 {
				t.Fatalf("ClassifyTableSchema(%v) = (%q, %v, %v), want (\"\", 0, false)", bad, sig, c, ok)
			}
			if got := ContractForSchema(bad); got != DefaultContract {
				t.Fatalf("ContractForSchema(%v) = %v, want DefaultContract (%v)", bad, got, DefaultContract)
			}
		}
		mutated := SpansTableSchemaForContract(ContractV1_1)
		mutated.Fields[len(mutated.Fields)-1].Mode = storagepb.TableFieldSchema_REQUIRED
		if sig, c, ok := ClassifyTableSchema(mutated); ok {
			t.Fatalf("ClassifyTableSchema(REQUIRED is_truncated) = (%q, %v, %v), want false", sig, c, ok)
		}

		// Quarantine remains unchanged in v1.1.0 and must never carry is_truncated.
		quarantineWithTrunc := withIsTruncatedField(QuarantineTableSchema())
		if sig, c, ok := ClassifyTableSchema(quarantineWithTrunc); ok || sig != "" || c != 0 {
			t.Fatalf("ClassifyTableSchema(quarantine + is_truncated) = (%q, %v, %v), want (\"\", 0, false)", sig, c, ok)
		}
		if got := ContractForSchema(quarantineWithTrunc); got == ContractV1_1 || got != DefaultContract {
			t.Fatalf("ContractForSchema(quarantine + is_truncated) = %v, want DefaultContract (%v)", got, DefaultContract)
		}
	})

	t.Run("ClassifyTableSchema concurrent goroutine safety", func(t *testing.T) {
		var wg sync.WaitGroup
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 32 {
					if sig, c, ok := ClassifyTableSchema(SpansTableSchemaForContract(ContractV1_1)); !ok || sig != SignalSpans || c != ContractV1_1 {
						t.Errorf("concurrent ClassifyTableSchema(spans v1.1) = (%q, %v, %v)", sig, c, ok)
						return
					}
					if sig, c, ok := ClassifyTableSchema(LogsTableSchema()); !ok || sig != SignalLogs || c != ContractV1 {
						t.Errorf("concurrent ClassifyTableSchema(logs v1.0) = (%q, %v, %v)", sig, c, ok)
						return
					}
				}
			}()
		}
		schemaTestWaitGroup(t, &wg, schemaTestWaitTimeout, "concurrent ClassifyTableSchema workers")
	})

	t.Run("bigquery helpers support ContractV1 and ContractV1_1 symmetrically", func(t *testing.T) {
		for _, c := range []Contract{ContractV1, ContractV1_1} {
			for _, sig := range []struct {
				name   string
				table  string
				schema *storagepb.TableSchema
			}{
				{SignalSpans, "otel_spans", SpansTableSchemaForContract(c)},
				{SignalLogs, "otel_logs", LogsTableSchemaForContract(c)},
				{SignalMetrics, "otel_metrics", MetricsTableSchemaForContract(c)},
			} {
				t.Run(fmt.Sprintf("%s/%s", sig.name, c), func(t *testing.T) {
					v1Schema := SpansTableSchema()
					switch sig.name {
					case SignalLogs:
						v1Schema = LogsTableSchema()
					case SignalMetrics:
						v1Schema = MetricsTableSchema()
					}
					wantCluster, err := AllowedClusteringColumns(v1Schema)
					if err != nil {
						t.Fatalf("AllowedClusteringColumns(v1): %v", err)
					}
					gotCluster, err := AllowedClusteringColumns(sig.schema)
					if err != nil {
						t.Fatalf("AllowedClusteringColumns(%s): %v", c, err)
					}
					if !slices.Equal(gotCluster, wantCluster) {
						t.Fatalf("AllowedClusteringColumns(%s) = %v, want %v", c, gotCluster, wantCluster)
					}
					if err := ValidateSignalClustering(sig.schema, []string{"is_truncated"}); err == nil {
						t.Fatalf("ValidateSignalClustering(%s, is_truncated) unexpectedly succeeded", c)
					}

					defSearch, err := DefaultSearchIndexConfig(sig.schema)
					if err != nil || len(defSearch.Columns) == 0 {
						t.Fatalf("DefaultSearchIndexConfig(%s) = (%v, %v), want non-empty config", c, defSearch, err)
					}
					allowedSearch, err := AllowedSearchIndexColumns(sig.schema)
					if err != nil {
						t.Fatalf("AllowedSearchIndexColumns(%s): %v", c, err)
					}
					if slices.Contains(allowedSearch, "is_truncated") {
						t.Fatalf("AllowedSearchIndexColumns(%s) must not include BOOL column is_truncated: %v", c, allowedSearch)
					}
					if _, err := BuildSearchIndexDDL(sig.schema, "my-proj", "my_ds", sig.table, SearchIndexConfig{}); err != nil {
						t.Fatalf("BuildSearchIndexDDL(%s): %v", c, err)
					}

					md, dedupSQL, err := DestinationMetadataWithOptions(sig.schema, "my-proj", "my_ds", sig.table, DestinationOptions{
						Labels: map[string]string{"env": "prod"},
					})
					if err != nil {
						t.Fatalf("DestinationMetadataWithOptions(%s): %v", c, err)
					}
					wantMinor := "0"
					if c == ContractV1_1 {
						wantMinor = "1"
					}
					if md.Labels[LabelSchemaMinor] != wantMinor || md.Labels["env"] != "prod" {
						t.Fatalf("DestinationMetadataWithOptions(%s) labels = %v, want minor=%s and env=prod", c, md.Labels, wantMinor)
					}
					hasTrunc := strings.Contains(dedupSQL, "COALESCE(is_truncated, FALSE) ASC")
					if (c == ContractV1_1) != hasTrunc {
						t.Fatalf("DestinationMetadataWithOptions(%s) dedupSQL has is_truncated=%v, want %v:\n%s",
							c, hasTrunc, c == ContractV1_1, dedupSQL)
					}
				})
			}
		}

		// Quarantine and mismatched contract/schema pairs must be rejected cleanly.
		if _, err := AllowedClusteringColumns(QuarantineTableSchema()); err == nil {
			t.Fatal("AllowedClusteringColumns(quarantine) unexpectedly succeeded")
		}
		if _, err := DefaultSearchIndexConfig(QuarantineTableSchema()); err == nil {
			t.Fatal("DefaultSearchIndexConfig(quarantine) unexpectedly succeeded")
		}
		if _, _, err := DestinationMetadataForContract(ContractV1_1, SpansTableSchema(), "p", "d", "otel_spans", DestinationOptions{}); err == nil {
			t.Fatal("DestinationMetadataForContract(ContractV1_1, v1.0 SpansTableSchema) must fail to prevent broken is_truncated view")
		}
		if _, _, err := DestinationMetadataForContract(ContractV1, SpansTableSchemaForContract(ContractV1_1), "p", "d", "otel_spans", DestinationOptions{}); err == nil {
			t.Fatal("DestinationMetadataForContract(ContractV1, v1.1 SpansTableSchema) must fail on contract/schema mismatch")
		}
		// v0alpha3 candidate shares v1.0.0 physical columns and must continue to work.
		candMD, candDedup, err := DestinationMetadataForContract(ContractV0Alpha3Candidate, SpansTableSchema(), "p", "d", "otel_spans", DestinationOptions{})
		if err != nil {
			t.Fatalf("DestinationMetadataForContract(ContractV0Alpha3Candidate, SpansTableSchema): %v", err)
		}
		if candMD.Labels[LabelSchemaMajor] != "0" || candMD.Labels[LabelSchemaMinor] != "3" {
			t.Fatalf("candidate labels = %v, want 0.3.0", candMD.Labels)
		}
		if strings.Contains(candDedup, "is_truncated") {
			t.Fatalf("candidate dedup query unexpectedly references is_truncated:\n%s", candDedup)
		}
	})
}

func TestDedupViewQueryForContractMatrix(t *testing.T) {
	const proj, ds = "my-proj", "my_ds"
	cases := []struct {
		signal       string
		table        string
		v1Query      string
		v1_1Query    string
		v1_1DDL      string
		wantV1_1Tail string
	}{
		{
			signal:       SignalSpans,
			table:        "otel_spans",
			v1Query:      SpansDedupViewQuery,
			v1_1Query:    SpansDedupViewQueryV1_1,
			v1_1DDL:      SpansDedupViewDDLV1_1,
			wantV1_1Tail: "ORDER BY\n    COALESCE(is_truncated, FALSE) ASC,\n    end_time_unix_nano DESC,\n    receive_time_unix_nano DESC",
		},
		{
			signal:       SignalLogs,
			table:        "otel_logs",
			v1Query:      LogsDedupViewQuery,
			v1_1Query:    LogsDedupViewQueryV1_1,
			v1_1DDL:      LogsDedupViewDDLV1_1,
			wantV1_1Tail: "ORDER BY\n    COALESCE(is_truncated, FALSE) ASC,\n    receive_time_unix_nano DESC,\n    receive_time DESC",
		},
		{
			signal:       SignalMetrics,
			table:        "otel_metrics",
			v1Query:      MetricsDedupViewQuery,
			v1_1Query:    MetricsDedupViewQueryV1_1,
			v1_1DDL:      MetricsDedupViewDDLV1_1,
			wantV1_1Tail: "ORDER BY\n    COALESCE(is_truncated, FALSE) ASC,\n    receive_time_unix_nano DESC",
		},
	}

	for _, tc := range cases {
		t.Run(tc.signal, func(t *testing.T) {
			gotV1, err := DedupViewQueryForContract(ContractV1, tc.signal, proj, ds, tc.table)
			if err != nil {
				t.Fatalf("DedupViewQueryForContract(ContractV1, %s): %v", tc.signal, err)
			}
			wantV1 := fmt.Sprintf(tc.v1Query, proj, ds, tc.table)
			if gotV1 != wantV1 {
				t.Fatalf("ContractV1 query mismatch:\ngot:\n%s\nwant:\n%s", gotV1, wantV1)
			}
			if strings.Contains(gotV1, "is_truncated") {
				t.Fatalf("ContractV1 %s dedup query must not reference is_truncated:\n%s", tc.signal, gotV1)
			}

			gotAlpha, err := DedupViewQueryForContract(ContractV0Alpha3Candidate, tc.signal, proj, ds, tc.table)
			if err != nil || gotAlpha != wantV1 {
				t.Fatalf("ContractV0Alpha3Candidate %s query = (%q, %v), want exact ContractV1 query", tc.signal, gotAlpha, err)
			}

			gotV1_1, err := DedupViewQueryForContract(ContractV1_1, tc.signal, proj, ds, tc.table)
			if err != nil {
				t.Fatalf("DedupViewQueryForContract(ContractV1_1, %s): %v", tc.signal, err)
			}
			wantV1_1 := fmt.Sprintf(tc.v1_1Query, proj, ds, tc.table)
			if gotV1_1 == "" || gotV1_1 != wantV1_1 {
				t.Fatalf("ContractV1_1 query mismatch:\ngot:\n%s\nwant:\n%s", gotV1_1, wantV1_1)
			}
			if !strings.Contains(gotV1_1, tc.wantV1_1Tail) {
				t.Fatalf("ContractV1_1 %s query missing %q:\n%s", tc.signal, tc.wantV1_1Tail, gotV1_1)
			}

			// Verify PARTITION BY clause is byte-identical between v1.0.0 and v1.1.0 so
			// partition, cluster, and search-index filter pushdown is preserved.
			v1BeforeOrder, _, ok1 := strings.Cut(gotV1, "ORDER BY")
			v1_1BeforeOrder, _, ok2 := strings.Cut(gotV1_1, "ORDER BY")
			if !ok1 || !ok2 || v1BeforeOrder != v1_1BeforeOrder {
				t.Fatalf("ContractV1_1 %s query altered prefix/PARTITION BY before ORDER BY:\nv1:\n%s\nv1.1:\n%s",
					tc.signal, v1BeforeOrder, v1_1BeforeOrder)
			}

			renderedDDL := fmt.Sprintf(tc.v1_1DDL, proj, ds, tc.table)
			viewName, viewBody, err := parseViewDDL(renderedDDL)
			if err != nil {
				t.Fatalf("parseViewDDL(%s v1.1): %v", tc.signal, err)
			}
			if viewName != tc.table+"_dedup" || strings.TrimSpace(viewBody) != strings.TrimSpace(gotV1_1) {
				t.Fatalf("DDL view (%q) body mismatch against DedupViewQueryForContract", viewName)
			}
		})
	}

	for _, badSignal := range []string{SignalQuarantine, "unknown", ""} {
		if got, err := DedupViewQueryForContract(ContractV1_1, badSignal, proj, ds, "tbl"); err == nil {
			t.Fatalf("DedupViewQueryForContract(ContractV1_1, %q) = %q, want error", badSignal, got)
		}
	}
	if got, err := DedupViewQueryForContract(Contract(999), SignalSpans, proj, ds, "otel_spans"); err == nil {
		t.Fatalf("DedupViewQueryForContract(Contract(999)) = %q, want error", got)
	}
}

func TestPromoteSchemaLabelsUpdate(t *testing.T) {
	t.Run("promotes 1.0.0 to 1.1.0 preserving customer labels without mutating input", func(t *testing.T) {
		in := map[string]string{
			"env":              "prod",
			"cost_center":      "analytics",
			LabelSchemaMajor:   "1",
			LabelSchemaMinor:   "0",
			LabelSchemaPatch:   "0",
			LabelSchemaVariant: SchemaVariantDefault,
		}
		origCopy := maps.Clone(in)
		got, changed := PromoteSchemaLabelsUpdate(in, ContractV1_1)
		if !changed {
			t.Fatal("PromoteSchemaLabelsUpdate(1.0.0 -> ContractV1_1) changed = false, want true")
		}
		if !maps.Equal(in, origCopy) {
			t.Fatalf("PromoteSchemaLabelsUpdate mutated caller map: got %v, want %v", in, origCopy)
		}
		want := map[string]string{
			"env":              "prod",
			"cost_center":      "analytics",
			LabelSchemaMajor:   "1",
			LabelSchemaMinor:   "1",
			LabelSchemaPatch:   "0",
			LabelSchemaVariant: SchemaVariantDefault,
		}
		if !maps.Equal(got, want) {
			t.Fatalf("PromoteSchemaLabelsUpdate = %v, want %v", got, want)
		}
	})

	t.Run("rejects non-1.x existing major versions and non-1.x target contracts", func(t *testing.T) {
		for _, maj := range []string{"0", "2", "3"} {
			existing := map[string]string{
				"env":              "prod",
				LabelSchemaMajor:   maj,
				LabelSchemaMinor:   "0",
				LabelSchemaPatch:   "0",
				LabelSchemaVariant: SchemaVariantDefault,
			}
			for _, target := range []Contract{ContractV1, ContractV1_1} {
				got, changed := PromoteSchemaLabelsUpdate(existing, target)
				if changed {
					t.Fatalf("PromoteSchemaLabelsUpdate(major=%s, target=%s) changed = true, want false", maj, target)
				}
				if !maps.Equal(got, existing) {
					t.Fatalf("PromoteSchemaLabelsUpdate(major=%s, target=%s) = %v, want %v", maj, target, got, existing)
				}
			}
		}
		v1Existing := ContractLabels(ContractV1)
		gotCand, changedCand := PromoteSchemaLabelsUpdate(v1Existing, ContractV0Alpha3Candidate)
		if changedCand || !maps.Equal(gotCand, v1Existing) {
			t.Fatalf("PromoteSchemaLabelsUpdate(1.0.0, ContractV0Alpha3Candidate) = (%v, %v), want (%v, false)",
				gotCand, changedCand, v1Existing)
		}
	})

	t.Run("post-call mutations do not alias between input and returned maps", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			existing map[string]string
			target   Contract
			wantChg  bool
		}{
			{
				name: "promoted 1.0.0 to 1.1.0",
				existing: map[string]string{
					"env":              "prod",
					LabelSchemaMajor:   "1",
					LabelSchemaMinor:   "0",
					LabelSchemaPatch:   "0",
					LabelSchemaVariant: SchemaVariantDefault,
				},
				target:  ContractV1_1,
				wantChg: true,
			},
			{
				name: "no-op already at 1.1.0",
				existing: map[string]string{
					"env":              "prod",
					LabelSchemaMajor:   "1",
					LabelSchemaMinor:   "1",
					LabelSchemaPatch:   "0",
					LabelSchemaVariant: SchemaVariantDefault,
				},
				target:  ContractV1_1,
				wantChg: false,
			},
			{
				name: "rejected major 2.0.0",
				existing: map[string]string{
					"env":              "prod",
					LabelSchemaMajor:   "2",
					LabelSchemaMinor:   "0",
					LabelSchemaPatch:   "0",
					LabelSchemaVariant: SchemaVariantDefault,
				},
				target:  ContractV1_1,
				wantChg: false,
			},
			{
				name:     "rejected non-1.x target contract",
				existing: ContractLabels(ContractV1),
				target:   ContractV0Alpha3Candidate,
				wantChg:  false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				callerInput := maps.Clone(tc.existing)
				origInput := maps.Clone(tc.existing)
				got, changed := PromoteSchemaLabelsUpdate(callerInput, tc.target)
				if changed != tc.wantChg {
					t.Fatalf("changed = %v, want %v", changed, tc.wantChg)
				}
				origGot := maps.Clone(got)

				// Mutating callerInput after the call must not affect got.
				callerInput["post_caller_mutation"] = "mutated"
				callerInput[LabelSchemaMinor] = "99"
				if !maps.Equal(got, origGot) {
					t.Fatalf("mutating caller input leaked into returned map: got %v, want %v", got, origGot)
				}

				// Mutating returned map must not affect a fresh caller input.
				callerInput2 := maps.Clone(origInput)
				got2, _ := PromoteSchemaLabelsUpdate(callerInput2, tc.target)
				got2["post_return_mutation"] = "mutated"
				got2[LabelSchemaMinor] = "88"
				if !maps.Equal(callerInput2, origInput) {
					t.Fatalf("mutating returned map leaked into caller input: got %v, want %v", callerInput2, origInput)
				}
			})
		}
	})

	for _, tc := range []struct {
		name    string
		labels  map[string]string
		target  Contract
		wantChg bool
		wantMin string
	}{
		{
			name:    "already at 1.1.0 is idempotent no-op",
			labels:  ContractLabels(ContractV1_1),
			target:  ContractV1_1,
			wantChg: false,
			wantMin: "1",
		},
		{
			name:    "never downgrades 1.1.0 back to 1.0.0",
			labels:  ContractLabels(ContractV1_1),
			target:  ContractV1,
			wantChg: false,
			wantMin: "1",
		},
		{
			name: "never downgrades 1.2.0 to 1.1.0",
			labels: map[string]string{
				LabelSchemaMajor:   "1",
				LabelSchemaMinor:   "2",
				LabelSchemaPatch:   "0",
				LabelSchemaVariant: SchemaVariantDefault,
			},
			target:  ContractV1_1,
			wantChg: false,
			wantMin: "2",
		},
		{
			name: "never downgrades patch 1.1.2 to 1.1.0",
			labels: map[string]string{
				LabelSchemaMajor:   "1",
				LabelSchemaMinor:   "1",
				LabelSchemaPatch:   "2",
				LabelSchemaVariant: SchemaVariantDefault,
			},
			target:  ContractV1_1,
			wantChg: false,
			wantMin: "1",
		},
		{
			name: "promotes 1.0.3 to 1.1.0",
			labels: map[string]string{
				LabelSchemaMajor:   "1",
				LabelSchemaMinor:   "0",
				LabelSchemaPatch:   "3",
				LabelSchemaVariant: SchemaVariantDefault,
			},
			target:  ContractV1_1,
			wantChg: true,
			wantMin: "1",
		},
		{
			name:    "does not touch 0.3.0 candidate labels",
			labels:  ContractLabels(ContractV0Alpha3Candidate),
			target:  ContractV1_1,
			wantChg: false,
			wantMin: "3",
		},
		{
			name: "does not touch 2.0.0 major labels",
			labels: map[string]string{
				LabelSchemaMajor:   "2",
				LabelSchemaMinor:   "0",
				LabelSchemaPatch:   "0",
				LabelSchemaVariant: SchemaVariantDefault,
			},
			target:  ContractV1_1,
			wantChg: false,
			wantMin: "0",
		},
		{
			name:    "does not stamp unlabeled legacy table",
			labels:  map[string]string{"env": "staging"},
			target:  ContractV1_1,
			wantChg: false,
			wantMin: "",
		},
		{
			name:    "does not touch malformed schema labels",
			labels:  map[string]string{LabelSchemaMajor: "1"},
			target:  ContractV1_1,
			wantChg: false,
			wantMin: "",
		},
		{
			name: "does not touch non-default variant",
			labels: map[string]string{
				LabelSchemaMajor:   "1",
				LabelSchemaMinor:   "0",
				LabelSchemaPatch:   "0",
				LabelSchemaVariant: "custom",
			},
			target:  ContractV1_1,
			wantChg: false,
			wantMin: "0",
		},
		{
			name:    "rejects non-1.x target contract",
			labels:  ContractLabels(ContractV1),
			target:  ContractV0Alpha3Candidate,
			wantChg: false,
			wantMin: "0",
		},
		{
			name:    "rejects unknown target contract",
			labels:  ContractLabels(ContractV1),
			target:  Contract(999),
			wantChg: false,
			wantMin: "0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, changed := PromoteSchemaLabelsUpdate(tc.labels, tc.target)
			if changed != tc.wantChg {
				t.Fatalf("changed = %v, want %v (got=%v)", changed, tc.wantChg, got)
			}
			if got[LabelSchemaMinor] != tc.wantMin {
				t.Fatalf("otel_schema_minor = %q, want %q (got=%v)", got[LabelSchemaMinor], tc.wantMin, got)
			}
		})
	}
}

func TestContractV1_1RollingUpgradeAndReconcileMatrix(t *testing.T) {
	tables := []struct {
		name       string
		hasTrunc   bool
		v1Schema   *storagepb.TableSchema
		v1_1Schema *storagepb.TableSchema
		tagField   string
		nestedRec  string
		nestedFld  string
	}{
		{"otel_spans", true, SpansTableSchema(), SpansTableSchemaForContract(ContractV1_1), "attributes", "status", "message"},
		{"otel_logs", true, LogsTableSchema(), LogsTableSchemaForContract(ContractV1_1), "body", "resource", "attributes"},
		{"otel_metrics", true, MetricsTableSchema(), MetricsTableSchemaForContract(ContractV1_1), "attributes", "exemplars", "filtered_attributes"},
		{"otel_quarantine", false, QuarantineTableSchema(), QuarantineTableSchemaForContract(ContractV1_1), "raw_payload", "payload_ref", "uri"},
	}

	for _, tbl := range tables {
		t.Run(tbl.name, func(t *testing.T) {
			v1BQ, err := ToBigQuery(tbl.v1Schema)
			if err != nil {
				t.Fatalf("ToBigQuery(v1): %v", err)
			}
			v1_1BQ, err := ToBigQuery(tbl.v1_1Schema)
			if err != nil {
				t.Fatalf("ToBigQuery(v1.1): %v", err)
			}

			// 1. 0.3.x tables are strictly refused by ContractV1_1 writers.
			mdAlpha := &bq.TableMetadata{
				FullID: "proj:ds." + tbl.name,
				Schema: v1_1BQ,
				Labels: ContractLabels(ContractV0Alpha3Candidate),
			}
			if _, err := ValidateTableLabelsAndStructure(ContractV1_1, tbl.v1_1Schema, mdAlpha, "destination table proj.ds."+tbl.name); err == nil ||
				!strings.Contains(err.Error(), "0.3.0 are incompatible with writer v1.1.0") ||
				!strings.Contains(err.Error(), MigrationGuideURL) {
				t.Fatalf("0.3.0 table against ContractV1_1 err = %v, want incompatibility error naming 0.3.0, v1.1.0, and %s", err, MigrationGuideURL)
			}

			// 2. ContractV1 writer against upgraded ContractV1_1 table (1.0 -> 1.1 rolling coexistence).
			mdV1_1 := &bq.TableMetadata{
				FullID: "proj:ds." + tbl.name,
				Schema: v1_1BQ,
				Labels: ContractLabels(ContractV1_1),
			}
			warnings, err := ValidateTableLabelsAndStructure(ContractV1, tbl.v1Schema, mdV1_1, "destination table proj.ds."+tbl.name)
			if err != nil {
				t.Fatalf("ContractV1 writer against v1.1.0 table failed: %v", err)
			}
			if len(warnings) != 1 || !strings.Contains(warnings[0], "1.1.0 are ahead of writer v1.0.0") {
				t.Fatalf("ContractV1 writer against v1.1.0 table warnings = %v, want ahead warning", warnings)
			}

			// 3. ContractV1_1 writer against 1.0.0-labeled table once is_truncated column exists.
			mdColsReadyLabelsBehind := &bq.TableMetadata{
				FullID: "proj:ds." + tbl.name,
				Schema: v1_1BQ,
				Labels: ContractLabels(ContractV1),
			}
			warnings, err = ValidateTableLabelsAndStructure(ContractV1_1, tbl.v1_1Schema, mdColsReadyLabelsBehind, "destination table proj.ds."+tbl.name)
			if err != nil {
				t.Fatalf("ContractV1_1 writer against column-upgraded 1.0.0-labeled table failed: %v", err)
			}
			if len(warnings) != 1 || !strings.Contains(warnings[0], "1.0.0 are behind writer v1.1.0") {
				t.Fatalf("ContractV1_1 writer against 1.0.0-labeled table warnings = %v, want behind warning", warnings)
			}

			// 4. ContractV1_1 writer against unmigrated v1.0.0 table (auto_create.tables: false).
			mdUnmigratedV1 := &bq.TableMetadata{
				FullID: "proj:ds." + tbl.name,
				Schema: v1BQ,
				Labels: ContractLabels(ContractV1),
			}
			_, err = ValidateTableLabelsAndStructure(ContractV1_1, tbl.v1_1Schema, mdUnmigratedV1, "destination table proj.ds."+tbl.name)
			if tbl.hasTrunc {
				if err == nil || !strings.Contains(err.Error(), "is_truncated is missing") || !strings.Contains(err.Error(), MigrationGuideURL) {
					t.Fatalf("ContractV1_1 writer against unmigrated v1.0.0 %s err = %v, want missing is_truncated error with %s",
						tbl.name, err, MigrationGuideURL)
				}
			} else if err != nil {
				t.Fatalf("ContractV1_1 writer against v1.0.0 %s failed unexpectedly: %v", tbl.name, err)
			}

			// 5. ReconcileAdditiveSchema: v1.0.0 -> v1.1.0 appends is_truncated once, is idempotent
			// on second pass, and preserves both top-level and nested PolicyTags + column casing.
			const topTag = "projects/p/locations/us/taxonomies/1/policyTags/top"
			const nestedTag = "projects/p/locations/us/taxonomies/1/policyTags/nested"
			taggedV1, err := ToBigQuery(tbl.v1Schema)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range taggedV1 {
				if f.Name == "service_name" {
					f.Name = "Service_Name"
				}
				if f.Name == tbl.tagField {
					f.PolicyTags = &bq.PolicyTagList{Names: []string{topTag}}
				}
				if f.Name == tbl.nestedRec {
					for _, nf := range f.Schema {
						if nf.Name == tbl.nestedFld {
							nf.PolicyTags = &bq.PolicyTagList{Names: []string{nestedTag}}
						}
					}
				}
			}

			reconciled, changed, err := ReconcileAdditiveSchema(taggedV1, tbl.v1_1Schema)
			if err != nil {
				t.Fatalf("ReconcileAdditiveSchema(v1 -> v1.1): %v", err)
			}
			if changed != tbl.hasTrunc {
				t.Fatalf("ReconcileAdditiveSchema(%s) changed = %v, want %v", tbl.name, changed, tbl.hasTrunc)
			}
			if tbl.hasTrunc {
				last := reconciled[len(reconciled)-1]
				if last.Name != "is_truncated" || last.Type != bq.BooleanFieldType || last.Required || last.Repeated {
					t.Fatalf("reconciled tail field = %+v, want NULLABLE BOOL is_truncated", last)
				}
			}
			// Verify casing and policy tags survived intact.
			var sawCase, sawTopTag, sawNestedTag bool
			for _, f := range reconciled {
				if f.Name == "Service_Name" {
					sawCase = true
				}
				if f.Name == tbl.tagField && f.PolicyTags != nil && slices.Equal(f.PolicyTags.Names, []string{topTag}) {
					sawTopTag = true
				}
				if f.Name == tbl.nestedRec {
					for _, nf := range f.Schema {
						if nf.Name == tbl.nestedFld && nf.PolicyTags != nil && slices.Equal(nf.PolicyTags.Names, []string{nestedTag}) {
							sawNestedTag = true
						}
					}
				}
			}
			if !sawCase || !sawTopTag || !sawNestedTag {
				t.Fatalf("reconciled %s lost casing or policy tags (case=%v topTag=%v nestedTag=%v)",
					tbl.name, sawCase, sawTopTag, sawNestedTag)
			}

			// Second pass must be a strict idempotent no-op.
			reconciled2, changed2, err := ReconcileAdditiveSchema(reconciled, tbl.v1_1Schema)
			if err != nil {
				t.Fatalf("second ReconcileAdditiveSchema: %v", err)
			}
			if changed2 {
				t.Fatalf("second ReconcileAdditiveSchema(%s) changed = true, want idempotent false", tbl.name)
			}
			if len(reconciled2) != len(reconciled) {
				t.Fatalf("second ReconcileAdditiveSchema(%s) len = %d, want %d", tbl.name, len(reconciled2), len(reconciled))
			}

			// Case-insensitive pre-existing IS_TRUNCATED must also be a no-op.
			if tbl.hasTrunc {
				upperExisting, err := ToBigQuery(tbl.v1Schema)
				if err != nil {
					t.Fatal(err)
				}
				upperExisting = append(upperExisting, &bq.FieldSchema{Name: "IS_TRUNCATED", Type: bq.BooleanFieldType})
				mergedUpper, chgUpper, err := ReconcileAdditiveSchema(upperExisting, tbl.v1_1Schema)
				if err != nil || chgUpper || len(mergedUpper) != len(upperExisting) {
					t.Fatalf("ReconcileAdditiveSchema with existing IS_TRUNCATED = (len=%d, chg=%v, err=%v), want no-op",
						len(mergedUpper), chgUpper, err)
				}
			}
		})
	}
}

const schemaTestWaitTimeout = 5 * time.Second

func schemaTestWaitGroupWithTimeout(wg *sync.WaitGroup, timeout time.Duration) (bool, <-chan struct{}) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true, done
	case <-timer.C:
		return false, done
	}
}

func schemaTestWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	if ok, _ := schemaTestWaitGroupWithTimeout(wg, timeout); !ok {
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func TestSchemaTestWaitGroupBounded(t *testing.T) {
	t.Run("returns true when WaitGroup completes", func(t *testing.T) {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { wg.Done() }()
		if ok, _ := schemaTestWaitGroupWithTimeout(&wg, time.Second); !ok {
			t.Fatal("schemaTestWaitGroupWithTimeout = false, want true")
		}
	})

	t.Run("returns false when WaitGroup exceeds timeout", func(t *testing.T) {
		var wg sync.WaitGroup
		wg.Add(1)
		ok, done := schemaTestWaitGroupWithTimeout(&wg, 20*time.Millisecond)
		wg.Done()
		drainTimer := time.NewTimer(time.Second)
		defer drainTimer.Stop()
		select {
		case <-done:
		case <-drainTimer.C:
			t.Fatal("waiter goroutine did not exit after wg.Done()")
		}
		if ok {
			t.Fatal("schemaTestWaitGroupWithTimeout = true, want false on timeout")
		}
	})
}
