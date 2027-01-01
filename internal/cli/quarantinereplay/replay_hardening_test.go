// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/ptrace"
)

func hardeningSampleSpanPayload(t *testing.T, spanName string) string {
	t.Helper()
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	ss := rs.ScopeSpans().AppendEmpty()
	sp := ss.Spans().AppendEmpty()
	sp.SetName(spanName)
	var m ptrace.JSONMarshaler
	raw, err := m.MarshalTraces(td)
	if err != nil {
		t.Fatalf("MarshalTraces: %v", err)
	}
	return string(raw)
}

func hardeningMarshalRecord(t *testing.T, rec Record) string {
	t.Helper()
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("json.Marshal(Record): %v", err)
	}
	return string(b)
}

func TestReplayJSONLRejectsTrailingTokensAndNullRecords(t *testing.T) {
	payload := hardeningSampleSpanPayload(t, "valid-span")
	validLine := hardeningMarshalRecord(t, Record{
		Signal:     "spans",
		RawPayload: payload,
	})

	cases := []struct {
		name      string
		input     string
		wantSub   string
		wantFlush int
	}{
		{
			name:    "concatenated_objects_same_line",
			input:   validLine + validLine + "\n",
			wantSub: "unexpected trailing data after JSON record",
		},
		{
			name:    "trailing_garbage_same_line",
			input:   validLine + " trailing-garbage\n",
			wantSub: "unexpected trailing data after JSON record",
		},
		{
			name:    "trailing_number_token",
			input:   validLine + " 42\n",
			wantSub: "unexpected trailing data after JSON record",
		},
		{
			name:    "bare_null_record",
			input:   "null\n",
			wantSub: "unexpected null record",
		},
		{
			name:    "null_followed_by_object",
			input:   "null " + validLine + "\n",
			wantSub: "unexpected null record",
		},
		{
			name:    "non_object_number",
			input:   "123\n",
			wantSub: "decoding quarantine JSONL record 0",
		},
		{
			name:    "non_object_string",
			input:   `"spans"` + "\n",
			wantSub: "decoding quarantine JSONL record 0",
		},
		{
			name:      "second_line_concatenated_flushes_first",
			input:     validLine + "\n" + validLine + validLine + "\n",
			wantSub:   "decoding quarantine JSONL record 1: unexpected trailing data after JSON record",
			wantFlush: 1,
		},
		{
			name:      "second_line_null_flushes_first",
			input:     validLine + "\nnull\n",
			wantSub:   "decoding quarantine JSONL record 1: unexpected null record",
			wantFlush: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			sink := NewJSONWriterSink(&out)
			sum, err := Replay(context.Background(), strings.NewReader(tc.input), sink, Options{
				BatchSize: 2,
			})
			if err == nil {
				t.Fatalf("Replay() succeeded unexpectedly (summary=%+v), want error containing %q", sum, tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("Replay() error = %q, want substring %q", err.Error(), tc.wantSub)
			}
			if sum.ReplayedSpans != tc.wantFlush {
				t.Fatalf("ReplayedSpans = %d, want %d", sum.ReplayedSpans, tc.wantFlush)
			}
		})
	}
}

func TestReplayJSONArrayRejectsNullRecords(t *testing.T) {
	payload := hardeningSampleSpanPayload(t, "array-span")
	validRec := hardeningMarshalRecord(t, Record{
		Signal:     "spans",
		RawPayload: payload,
	})

	cases := []struct {
		name      string
		input     string
		filter    Filter
		wantSub   string
		wantFlush int
	}{
		{
			name:    "single_null_element",
			input:   `[null]`,
			wantSub: "record 0): unexpected null record",
		},
		{
			name:    "null_element_with_signal_filter",
			input:   `[null]`,
			filter:  Filter{Signal: "spans"},
			wantSub: "record 0): unexpected null record",
		},
		{
			name:      "valid_then_null_flushes_first",
			input:     `[` + validRec + `, null]`,
			wantSub:   "record 1): unexpected null record",
			wantFlush: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			sink := NewJSONWriterSink(&out)
			sum, err := Replay(context.Background(), strings.NewReader(tc.input), sink, Options{
				Filter:    tc.filter,
				BatchSize: 2,
			})
			if err == nil {
				t.Fatalf("Replay() succeeded unexpectedly (summary=%+v), want error containing %q", sum, tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("Replay() error = %q, want substring %q", err.Error(), tc.wantSub)
			}
			if sum.ReplayedSpans != tc.wantFlush {
				t.Fatalf("ReplayedSpans = %d, want %d", sum.ReplayedSpans, tc.wantFlush)
			}
		})
	}
}

func TestReadRecordsRejectsTrailingTokensAndNull(t *testing.T) {
	validRec := hardeningMarshalRecord(t, Record{Signal: "spans"})

	badCases := []struct {
		name    string
		input   string
		wantSub string
	}{
		{
			name:    "jsonl_concatenated",
			input:   validRec + validRec + "\n",
			wantSub: "unexpected trailing data after JSON record",
		},
		{
			name:    "jsonl_trailing_garbage",
			input:   validRec + " junk\n",
			wantSub: "unexpected trailing data after JSON record",
		},
		{
			name:    "jsonl_null",
			input:   "null\n",
			wantSub: "unexpected null record",
		},
		{
			name:    "array_null",
			input:   `[null]`,
			wantSub: "unexpected null record",
		},
		{
			name:    "array_second_null",
			input:   `[` + validRec + `, null]`,
			wantSub: "record 1): unexpected null record",
		},
		{
			name:    "array_trailing_array",
			input:   `[` + validRec + `][` + validRec + `]`,
			wantSub: "unexpected trailing data after JSON array",
		},
		{
			name:    "array_trailing_garbage",
			input:   `[` + validRec + `] trailing`,
			wantSub: "unexpected trailing data after JSON array",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			recs, err := ReadRecords(strings.NewReader(tc.input))
			if err == nil {
				t.Fatalf("ReadRecords() = %+v, want error containing %q", recs, tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("ReadRecords() error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}

	// Valid JSONL and JSON array inputs continue to parse cleanly.
	gotJSONL, err := ReadRecords(strings.NewReader(validRec + "\n\n" + validRec + "\n"))
	if err != nil || len(gotJSONL) != 2 {
		t.Fatalf("ReadRecords(valid JSONL) = (%d recs, %v), want (2, nil)", len(gotJSONL), err)
	}
	gotArr, err := ReadRecords(strings.NewReader(`[` + validRec + `, ` + validRec + `]   `))
	if err != nil || len(gotArr) != 2 {
		t.Fatalf("ReadRecords(valid array) = (%d recs, %v), want (2, nil)", len(gotArr), err)
	}
	gotEmptyArr, err := ReadRecords(strings.NewReader(`[]`))
	if err != nil || len(gotEmptyArr) != 0 {
		t.Fatalf("ReadRecords(empty array) = (%d recs, %v), want (0, nil)", len(gotEmptyArr), err)
	}
}

func TestParsedIngestTimeRejectsNonFiniteAndOutOfRangeFloats(t *testing.T) {
	invalidCases := []struct {
		name string
		val  any
	}{
		{name: "string_NaN", val: "NaN"},
		{name: "string_nan_lower", val: "nan"},
		{name: "string_Inf", val: "Inf"},
		{name: "string_plus_Infinity", val: "+Infinity"},
		{name: "string_minus_Inf", val: "-Inf"},
		{name: "string_pos_overflow", val: "1e30"},
		{name: "string_neg_overflow", val: "-1e30"},
		{name: "string_2p63", val: "9223372036854775808"},
		{name: "string_pos_decimal_above_max_int64", val: "9223372036854775807.5"},
		{name: "string_pos_2p63_decimal", val: "9223372036854775808.0"},
		{name: "string_min_int64_minus_1", val: "-9223372036854775809"},
		{name: "string_min_int64_minus_1024", val: "-9223372036854776832"},
		{name: "string_decimal_below_min_int64", val: "-9223372036854775808.9"},
		{name: "string_small_frac_below_min_int64", val: "-9223372036854775808.0001"},
		{name: "string_long_tail_below_min_int64", val: "-9223372036854775808." + strings.Repeat("0", 5000) + "1"},
		{name: "string_min_int64_minus_1024_decimal", val: "-9223372036854776832.0"},
		{name: "string_sci_below_min_int64", val: "-9.2233720368547758089e18"},
		{name: "string_large_mantissa_sci_below_min_int64", val: "-9223372036854775808001e-3"},
		{name: "string_underscore_below_min_int64", val: "-9_223_372_036_854_775_809"},
		{name: "string_hex_below_min_int64", val: "-0x1.00000000000008p63"},
		{name: "string_hex_long_tail_below_min_int64", val: "-0x1.0000000000000000000001p63"},
		{name: "number_pos_overflow", val: json.Number("1e30")},
		{name: "number_neg_overflow", val: json.Number("-1e30")},
		{name: "number_2p63", val: json.Number("9223372036854775808")},
		{name: "number_pos_decimal_above_max_int64", val: json.Number("9223372036854775807.5")},
		{name: "number_pos_2p63_decimal", val: json.Number("9223372036854775808.0")},
		{name: "number_min_int64_minus_1", val: json.Number("-9223372036854775809")},
		{name: "number_min_int64_minus_1024", val: json.Number("-9223372036854776832")},
		{name: "number_decimal_below_min_int64", val: json.Number("-9223372036854775808.9")},
		{name: "number_small_frac_below_min_int64", val: json.Number("-9223372036854775808.0001")},
		{name: "number_long_tail_below_min_int64", val: json.Number("-9223372036854775808." + strings.Repeat("0", 5000) + "1")},
		{name: "number_min_int64_minus_1024_decimal", val: json.Number("-9223372036854776832.0")},
		{name: "number_sci_below_min_int64", val: json.Number("-9.2233720368547758089e18")},
		{name: "number_large_mantissa_sci_below_min_int64", val: json.Number("-9223372036854775808001e-3")},
		{name: "float_NaN", val: math.NaN()},
		{name: "float_pos_Inf", val: math.Inf(1)},
		{name: "float_neg_Inf", val: math.Inf(-1)},
		{name: "float_2p63", val: float64(0x1p63)},
		{name: "float_below_min_int64", val: math.Nextafter(-0x1p63, math.Inf(-1))},
		{name: "float_pos_1e30", val: 1e30},
		{name: "float_neg_1e30", val: -1e30},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			ts, ok := (Record{IngestTime: tc.val}).ParsedIngestTime()
			if ok {
				t.Fatalf("ParsedIngestTime(%#v) = (%v, true), want (_, false)", tc.val, ts)
			}
		})
	}

	// Valid finite values near and inside the supported boundaries still succeed.
	validCases := []struct {
		name string
		val  any
		want time.Time
	}{
		{
			name: "float_seconds_fractional",
			val:  float64(1760184000.5),
			want: time.Unix(1760184000, 500_000_000).UTC(),
		},
		{
			name: "float_microseconds",
			val:  float64(1760184000123456),
			want: time.UnixMicro(1760184000123456).UTC(),
		},
		{
			name: "number_seconds_fractional",
			val:  json.Number("1760184000.25"),
			want: time.Unix(1760184000, 250_000_000).UTC(),
		},
		{
			name: "max_representable_int64_float",
			val:  math.Nextafter(0x1p63, 0),
			want: time.UnixMicro(int64(math.Nextafter(0x1p63, 0))).UTC(),
		},
		{
			name: "string_exact_min_int64",
			val:  "-9223372036854775808",
			want: time.Unix(math.MinInt64, 0).UTC(),
		},
		{
			name: "number_exact_min_int64",
			val:  json.Number("-9223372036854775808"),
			want: time.Unix(math.MinInt64, 0).UTC(),
		},
		{
			name: "string_exact_min_int64_decimal",
			val:  "-9223372036854775808.0",
			want: time.Unix(math.MinInt64, 0).UTC(),
		},
		{
			name: "number_exact_min_int64_decimal",
			val:  json.Number("-9223372036854775808.0"),
			want: time.Unix(math.MinInt64, 0).UTC(),
		},
		{
			name: "number_exact_min_int64_sci",
			val:  json.Number("-9.223372036854775808e18"),
			want: time.Unix(math.MinInt64, 0).UTC(),
		},
		{
			name: "number_above_min_int64_rounds_to_neg_2p63",
			val:  json.Number("-9223372036854775296.0"),
			want: time.Unix(math.MinInt64, 0).UTC(),
		},
		{
			name: "string_exact_neg_hex_2p63",
			val:  "-0x1p63",
			want: time.Unix(math.MinInt64, 0).UTC(),
		},
		{
			name: "string_exact_max_int64",
			val:  "9223372036854775807",
			want: time.UnixMicro(math.MaxInt64).UTC(),
		},
		{
			name: "number_exact_max_int64",
			val:  json.Number("9223372036854775807"),
			want: time.UnixMicro(math.MaxInt64).UTC(),
		},
		{
			name: "number_below_pos_2p63_rounding_cutoff",
			val:  json.Number("9223372036854775295.9"),
			want: time.UnixMicro(int64(math.Nextafter(0x1p63, 0))).UTC(),
		},
		{
			name: "number_large_mantissa_sci_micros",
			val:  json.Number("1704067200000000000000e-6"),
			want: time.UnixMicro(1704067200000000).UTC(),
		},
		{
			name: "string_large_mantissa_sci_micros",
			val:  "1704067200000000000000e-6",
			want: time.UnixMicro(1704067200000000).UTC(),
		},
		{
			name: "number_large_mantissa_sci_seconds",
			val:  json.Number("1704067200000000000000e-12"),
			want: time.Unix(1704067200, 0).UTC(),
		},
		{
			name: "number_uint64_overflow_mantissa_sci_seconds",
			val:  json.Number("18446744073709551616e-10"),
			want: func() time.Time {
				v := float64(18446744073709551616e-10)
				sec := int64(v)
				return time.Unix(sec, int64((v-float64(sec))*1e9)).UTC()
			}(),
		},
		{
			name: "number_large_mantissa_sci_one_second",
			val:  json.Number("100000000000000000000e-20"),
			want: time.Unix(1, 0).UTC(),
		},
		{
			name: "number_large_mantissa_sci_exact_min_int64",
			val:  json.Number("-9223372036854775808000e-3"),
			want: time.Unix(math.MinInt64, 0).UTC(),
		},
		{
			name: "string_large_mantissa_sci_exact_min_int64",
			val:  "-9223372036854775808000e-3",
			want: time.Unix(math.MinInt64, 0).UTC(),
		},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			ts, ok := (Record{IngestTime: tc.val}).ParsedIngestTime()
			if !ok || !ts.Equal(tc.want) {
				t.Fatalf("ParsedIngestTime(%#v) = (%v, %v), want (%v, true)", tc.val, ts, ok, tc.want)
			}
		})
	}
}

func TestReplayTimeWindowFailsCorruptNonFiniteAndOverflowIngestTimes(t *testing.T) {
	payload := hardeningSampleSpanPayload(t, "corrupt-ts-span")
	lines := []string{
		hardeningMarshalRecord(t, Record{Signal: "spans", IngestTime: "NaN", RawPayload: payload}),
		hardeningMarshalRecord(t, Record{Signal: "spans", IngestTime: "-Inf", RawPayload: payload}),
		hardeningMarshalRecord(t, Record{Signal: "spans", IngestTime: "Inf", RawPayload: payload}),
		`{"signal":"spans","ingest_time":1e30,"raw_payload":` + hardeningMarshalString(t, payload) + `}`,
		`{"signal":"spans","ingest_time":-1e30,"raw_payload":` + hardeningMarshalString(t, payload) + `}`,
		`{"signal":"spans","ingest_time":-9223372036854775809,"raw_payload":` + hardeningMarshalString(t, payload) + `}`,
		`{"signal":"spans","ingest_time":-9223372036854776832,"raw_payload":` + hardeningMarshalString(t, payload) + `}`,
		`{"signal":"spans","ingest_time":-9223372036854775808.9,"raw_payload":` + hardeningMarshalString(t, payload) + `}`,
		`{"signal":"spans","ingest_time":-9223372036854776832.0,"raw_payload":` + hardeningMarshalString(t, payload) + `}`,
		`{"signal":"spans","ingest_time":9223372036854775808,"raw_payload":` + hardeningMarshalString(t, payload) + `}`,
		`{"signal":"spans","ingest_time":-9223372036854775808001e-3,"raw_payload":` + hardeningMarshalString(t, payload) + `}`,
		hardeningMarshalRecord(t, Record{Signal: "spans", IngestTime: "-9223372036854775809", RawPayload: payload}),
		hardeningMarshalRecord(t, Record{Signal: "spans", IngestTime: "-9223372036854775808.9", RawPayload: payload}),
	}
	input := strings.Join(lines, "\n") + "\n"

	for _, tc := range []struct {
		name   string
		filter Filter
	}{
		{
			name:   "until_window",
			filter: Filter{Until: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)},
		},
		{
			name:   "since_window",
			filter: Filter{Since: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			sum, err := Replay(context.Background(), strings.NewReader(input), NewJSONWriterSink(&out), Options{
				Filter: tc.filter,
			})
			if err == nil {
				t.Fatalf("Replay() error = nil (summary=%+v), want unparseable ingest_time errors", sum)
			}
			if sum.TotalRead != len(lines) || sum.FailedUnmarshal != len(lines) || sum.ReplayedSpans != 0 || sum.SkippedFiltered != 0 {
				t.Fatalf("summary = %+v, want TotalRead=%d FailedUnmarshal=%d ReplayedSpans=0 SkippedFiltered=0", sum, len(lines), len(lines))
			}
			if out.Len() != 0 {
				t.Fatalf("output bytes = %d, want 0", out.Len())
			}
		})
	}
}

func TestReplayTimeWindowAcceptsLargeMantissaScientificIngestTimes(t *testing.T) {
	payload := hardeningSampleSpanPayload(t, "sci-ts-span")
	lines := []string{
		`{"signal":"spans","ingest_time":1704067200000000000000e-6,"raw_payload":` + hardeningMarshalString(t, payload) + `}`,
		`{"signal":"spans","ingest_time":1704067200000000000000e-12,"raw_payload":` + hardeningMarshalString(t, payload) + `}`,
	}
	input := strings.Join(lines, "\n") + "\n"

	var out bytes.Buffer
	sum, err := Replay(context.Background(), strings.NewReader(input), NewJSONWriterSink(&out), Options{
		Filter: Filter{
			Since: time.Date(2023, 12, 31, 0, 0, 0, 0, time.UTC),
			Until: time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC),
		},
	})
	if err != nil {
		t.Fatalf("Replay() error = %v (summary=%+v), want nil", err, sum)
	}
	if sum.TotalRead != len(lines) || sum.ReplayedSpans != len(lines) || sum.FailedUnmarshal != 0 || sum.SkippedFiltered != 0 {
		t.Fatalf("summary = %+v, want TotalRead=%d ReplayedSpans=%d FailedUnmarshal=0 SkippedFiltered=0", sum, len(lines), len(lines))
	}
}

func hardeningMarshalString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal(string): %v", err)
	}
	return string(b)
}
