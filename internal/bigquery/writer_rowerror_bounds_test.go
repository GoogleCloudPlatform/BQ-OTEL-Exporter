// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"github.com/googleapis/gax-go/v2/apierror"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestExtractRowErrorsFromResponseBounds(t *testing.T) {
	t.Run("nil_and_empty_responses", func(t *testing.T) {
		if errs, invalid := extractRowErrorsFromResponse(nil, 0, 2); len(errs) != 0 || invalid != 0 {
			t.Fatalf("nil resp = (%v, %d), want (nil, 0)", errs, invalid)
		}
		if errs, invalid := extractRowErrorsFromResponse(&storagepb.AppendRowsResponse{}, 0, 2); len(errs) != 0 || invalid != 0 {
			t.Fatalf("empty resp = (%v, %d), want (nil, 0)", errs, invalid)
		}
	})

	t.Run("valid_boundaries_translated_by_base", func(t *testing.T) {
		resp := &storagepb.AppendRowsResponse{
			RowErrors: []*storagepb.RowError{
				{Index: 0, Code: storagepb.RowError_FIELDS_ERROR, Message: "first"},
				{Index: 1, Code: storagepb.RowError_FIELDS_ERROR, Message: "last"},
			},
		}
		errs, invalid := extractRowErrorsFromResponse(resp, 4, 2)
		if invalid != 0 {
			t.Fatalf("invalid = %d, want 0", invalid)
		}
		if len(errs) != 2 || errs[0].Index != 4 || errs[1].Index != 5 {
			t.Fatalf("errs = %+v, want indices [4, 5]", errs)
		}
	})

	t.Run("invalid_base_or_count_rejects_all", func(t *testing.T) {
		resp := &storagepb.AppendRowsResponse{
			RowErrors: []*storagepb.RowError{
				{Index: 0, Code: storagepb.RowError_FIELDS_ERROR, Message: "row 0"},
			},
		}
		if errs, invalid := extractRowErrorsFromResponse(resp, -1, 2); errs != nil || invalid != 1 {
			t.Fatalf("base=-1 got (%v, %d), want (nil, 1)", errs, invalid)
		}
		if errs, invalid := extractRowErrorsFromResponse(resp, 0, 0); errs != nil || invalid != 1 {
			t.Fatalf("count=0 got (%v, %d), want (nil, 1)", errs, invalid)
		}
		if errs, invalid := extractRowErrorsFromResponse(resp, 0, -2); errs != nil || invalid != 1 {
			t.Fatalf("count=-2 got (%v, %d), want (nil, 1)", errs, invalid)
		}
	})

	t.Run("base_plus_count_overflow_rejected_and_exact_fit_accepted", func(t *testing.T) {
		resp := &storagepb.AppendRowsResponse{
			RowErrors: []*storagepb.RowError{
				{Index: 1, Code: storagepb.RowError_FIELDS_ERROR, Message: "second row"},
			},
		}
		if errs, invalid := extractRowErrorsFromResponse(resp, math.MaxInt, 2); errs != nil || invalid != 1 {
			t.Fatalf("base=MaxInt count=2 got (%v, %d), want (nil, 1)", errs, invalid)
		}
		if errs, invalid := extractRowErrorsFromResponse(resp, math.MaxInt-1, 2); errs != nil || invalid != 1 {
			t.Fatalf("base=MaxInt-1 count=2 got (%v, %d), want (nil, 1)", errs, invalid)
		}
		singleResp := &storagepb.AppendRowsResponse{
			RowErrors: []*storagepb.RowError{
				{Index: 0, Code: storagepb.RowError_FIELDS_ERROR, Message: "first row"},
			},
		}
		if errs, invalid := extractRowErrorsFromResponse(singleResp, math.MaxInt, 1); errs != nil || invalid != 1 {
			t.Fatalf("base=MaxInt count=1 got (%v, %d), want (nil, 1)", errs, invalid)
		}

		// Exact boundary base = MaxInt - count fits within int without overflow.
		errs, invalid := extractRowErrorsFromResponse(resp, math.MaxInt-2, 2)
		if invalid != 0 || len(errs) != 1 || errs[0].Index != int64(math.MaxInt-1) {
			t.Fatalf("base=MaxInt-2 count=2 got (%+v, %d), want ([{Index:%d}], 0)", errs, invalid, int64(math.MaxInt-1))
		}
	})

	t.Run("out_of_bounds_and_nil_entries_reject_whole_slice", func(t *testing.T) {
		cases := []struct {
			name        string
			base, count int
			rowErrors   []*storagepb.RowError
			wantInvalid int
		}{
			{
				name:  "negative_one",
				base:  2,
				count: 2,
				rowErrors: []*storagepb.RowError{
					{Index: -1, Code: storagepb.RowError_FIELDS_ERROR},
				},
				wantInvalid: 1,
			},
			{
				name:  "exact_count_upper_bound",
				base:  0,
				count: 2,
				rowErrors: []*storagepb.RowError{
					{Index: 2, Code: storagepb.RowError_FIELDS_ERROR},
				},
				wantInvalid: 1,
			},
			{
				name:  "min_and_max_int64",
				base:  2,
				count: 2,
				rowErrors: []*storagepb.RowError{
					{Index: math.MinInt64, Code: storagepb.RowError_FIELDS_ERROR},
					{Index: math.MaxInt64, Code: storagepb.RowError_FIELDS_ERROR},
				},
				wantInvalid: 2,
			},
			{
				name:        "nil_entry",
				base:        0,
				count:       2,
				rowErrors:   []*storagepb.RowError{nil},
				wantInvalid: 1,
			},
			{
				name:  "mixed_valid_and_invalid_rejects_entire_response",
				base:  2,
				count: 2,
				rowErrors: []*storagepb.RowError{
					{Index: 0, Code: storagepb.RowError_FIELDS_ERROR, Message: "valid"},
					{Index: -1, Code: storagepb.RowError_FIELDS_ERROR, Message: "corrupt"},
				},
				wantInvalid: 1,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				resp := &storagepb.AppendRowsResponse{RowErrors: tc.rowErrors}
				errs, invalid := extractRowErrorsFromResponse(resp, tc.base, tc.count)
				if errs != nil || invalid != tc.wantInvalid {
					t.Fatalf("got (%+v, %d), want (nil, %d)", errs, invalid, tc.wantInvalid)
				}
			})
		}
	})
}

func TestAppendRowErrorIndexBounds(t *testing.T) {
	makeFourSplitRows := func() [][]byte {
		// Under newTestWriter's MaxRequestBytes=1000, four 400-byte rows split
		// into two 2-row sub-requests: p0=[0,2) and p1=[2,4).
		return [][]byte{
			make([]byte, 400),
			make([]byte, 400),
			make([]byte, 400),
			make([]byte, 400),
		}
	}

	t.Run("negative_index_in_second_subrequest_does_not_alias_acked_first_subrequest", func(t *testing.T) {
		rpcErr := status.Error(codes.InvalidArgument, "row error in sub-request 1")
		s := &fakeStream{
			results: []appendResult{
				fakeResult{resp: &storagepb.AppendRowsResponse{}},
				fakeResult{
					err: rpcErr,
					resp: &storagepb.AppendRowsResponse{
						RowErrors: []*storagepb.RowError{
							{Index: -1, Code: storagepb.RowError_FIELDS_ERROR, Message: "corrupt negative index"},
						},
					},
				},
			},
		}

		w := newTestWriter(s)
		defer closeWriterBounded(t, w)
		out := w.Append(context.Background(), makeFourSplitRows())
		if out.AcknowledgedRows != 2 || len(out.AckedRanges) != 1 || out.AckedRanges[0] != [2]int{0, 2} {
			t.Fatalf("acked = (%d, %v), want (2, [[0 2]])", out.AcknowledgedRows, out.AckedRanges)
		}
		if len(out.RowErrors) != 0 {
			t.Fatalf("got RowErrors=%+v, want none when sub-request 1 returned out-of-bounds index", out.RowErrors)
		}
		if out.Err == nil {
			t.Fatal("out.Err = nil, want protocol error wrapping sub-request failure")
		}
		if !errors.Is(out.Err, rpcErr) {
			t.Fatalf("out.Err = %v, want errors.Is(_, rpcErr)", out.Err)
		}
		if status.Code(out.Err) != codes.Internal {
			t.Fatalf("status.Code(out.Err) = %v, want Internal", status.Code(out.Err))
		}
		if out.Verdict.Class != Retryable || out.Verdict.Owner != OwnerExporterHelper || out.Verdict.Label != LabelInternal || !out.Verdict.StreamRecreate {
			t.Fatalf("out.Verdict = %+v, want Retryable/exporterhelper/internal/StreamRecreate=true", out.Verdict)
		}
		if s.closed != 1 || w.hasCurrentStream() {
			t.Fatalf("stream retirement: closed=%d hasCurrentStream=%v, want closed=1 hasCurrentStream=false", s.closed, w.hasCurrentStream())
		}
	})

	t.Run("out_of_range_positive_index_surfaces_retryable_protocol_error", func(t *testing.T) {
		rpcErr := status.Error(codes.InvalidArgument, "invalid row")
		s := &fakeStream{
			results: []appendResult{
				fakeResult{
					err: rpcErr,
					resp: &storagepb.AppendRowsResponse{
						RowErrors: []*storagepb.RowError{
							{Index: 5, Code: storagepb.RowError_FIELDS_ERROR, Message: "oob index"},
						},
					},
				},
			},
		}

		w := newTestWriter(s)
		defer closeWriterBounded(t, w)
		out := w.Append(context.Background(), [][]byte{{1}, {2}})
		if len(out.RowErrors) != 0 {
			t.Fatalf("got RowErrors=%+v, want empty", out.RowErrors)
		}
		if out.Err == nil || !errors.Is(out.Err, rpcErr) {
			t.Fatalf("out.Err = %v, want non-nil wrapping %v", out.Err, rpcErr)
		}
		if status.Code(out.Err) != codes.Internal {
			t.Fatalf("status.Code(out.Err) = %v, want Internal", status.Code(out.Err))
		}
		if out.Verdict.Class != Retryable || out.Verdict.Owner != OwnerExporterHelper || out.Verdict.Label != LabelInternal || !out.Verdict.StreamRecreate {
			t.Fatalf("out.Verdict = %+v, want Retryable/exporterhelper/internal/StreamRecreate=true", out.Verdict)
		}
		if s.closed != 1 || w.hasCurrentStream() {
			t.Fatalf("stream retirement: closed=%d hasCurrentStream=%v, want closed=1 hasCurrentStream=false", s.closed, w.hasCurrentStream())
		}
	})

	t.Run("exact_upper_bound_min_max_int64_and_nil_entries_rejected", func(t *testing.T) {
		cases := []struct {
			name      string
			rowErrors []*storagepb.RowError
		}{
			{
				name:      "index_equals_subrequest_count",
				rowErrors: []*storagepb.RowError{{Index: 2, Code: storagepb.RowError_FIELDS_ERROR}},
			},
			{
				name:      "min_int64",
				rowErrors: []*storagepb.RowError{{Index: math.MinInt64, Code: storagepb.RowError_FIELDS_ERROR}},
			},
			{
				name:      "max_int64",
				rowErrors: []*storagepb.RowError{{Index: math.MaxInt64, Code: storagepb.RowError_FIELDS_ERROR}},
			},
			{
				name:      "nil_entry",
				rowErrors: []*storagepb.RowError{nil},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rpcErr := status.Error(codes.InvalidArgument, "malformed row errors")
				s := &fakeStream{
					results: []appendResult{
						fakeResult{resp: &storagepb.AppendRowsResponse{}},
						fakeResult{
							err:  rpcErr,
							resp: &storagepb.AppendRowsResponse{RowErrors: tc.rowErrors},
						},
					},
				}
				out := newTestWriter(s).Append(context.Background(), makeFourSplitRows())
				if len(out.RowErrors) != 0 {
					t.Fatalf("got RowErrors=%+v, want none", out.RowErrors)
				}
				if out.Err == nil || !errors.Is(out.Err, rpcErr) {
					t.Fatalf("out.Err = %v, want non-nil wrapping %v", out.Err, rpcErr)
				}
				if out.AcknowledgedRows != 2 {
					t.Fatalf("AcknowledgedRows = %d, want 2", out.AcknowledgedRows)
				}
			})
		}
	})

	t.Run("mixed_valid_and_invalid_row_errors_rejects_entire_subrequest", func(t *testing.T) {
		for _, badIdx := range []int64{-1, 2} {
			rpcErr := status.Error(codes.InvalidArgument, "corrupt mixed row errors")
			s := &fakeStream{
				results: []appendResult{
					fakeResult{resp: &storagepb.AppendRowsResponse{}},
					fakeResult{
						err: rpcErr,
						resp: &storagepb.AppendRowsResponse{
							RowErrors: []*storagepb.RowError{
								{Index: 0, Code: storagepb.RowError_FIELDS_ERROR, Message: "valid local index"},
								{Index: badIdx, Code: storagepb.RowError_FIELDS_ERROR, Message: "invalid local index"},
							},
						},
					},
				},
			}
			out := newTestWriter(s).Append(context.Background(), makeFourSplitRows())
			if len(out.RowErrors) != 0 {
				t.Fatalf("badIdx=%d: got RowErrors=%+v, want entire corrupted sub-request rejected", badIdx, out.RowErrors)
			}
			if out.Err == nil || !errors.Is(out.Err, rpcErr) {
				t.Fatalf("badIdx=%d: out.Err = %v, want wrapped rpcErr", badIdx, out.Err)
			}
			if out.AcknowledgedRows != 2 || !out.IsAcked(0) || !out.IsAcked(1) || out.IsAcked(2) {
				t.Fatalf("badIdx=%d: acked=(%d, %v), want [0,2) only", badIdx, out.AcknowledgedRows, out.AckedRanges)
			}
		}
	})

	t.Run("valid_row_error_in_first_subrequest_preserved_when_second_subrequest_malformed", func(t *testing.T) {
		rpcErr := status.Error(codes.InvalidArgument, "corrupt second sub-request")
		s := &fakeStream{
			results: []appendResult{
				fakeResult{
					err: status.Error(codes.InvalidArgument, "valid row error in sub-request 0"),
					resp: &storagepb.AppendRowsResponse{
						RowErrors: []*storagepb.RowError{
							{Index: 1, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad row 1"},
						},
					},
				},
				fakeResult{
					err: rpcErr,
					resp: &storagepb.AppendRowsResponse{
						RowErrors: []*storagepb.RowError{
							{Index: -1, Code: storagepb.RowError_FIELDS_ERROR, Message: "corrupt index"},
						},
					},
				},
			},
		}

		out := newTestWriter(s).Append(context.Background(), makeFourSplitRows())
		if len(out.RowErrors) != 1 || out.RowErrors[0].Index != 1 {
			t.Fatalf("out.RowErrors = %+v, want [{Index:1}] from healthy sub-request 0", out.RowErrors)
		}
		if out.Err == nil || !errors.Is(out.Err, rpcErr) {
			t.Fatalf("out.Err = %v, want wrapped rpcErr from malformed sub-request 1", out.Err)
		}
		if out.AcknowledgedRows != 0 {
			t.Fatalf("AcknowledgedRows = %d, want 0", out.AcknowledgedRows)
		}
	})

	t.Run("valid_second_subrequest_boundary_indices_translated", func(t *testing.T) {
		s := &fakeStream{
			results: []appendResult{
				fakeResult{resp: &storagepb.AppendRowsResponse{}},
				fakeResult{
					err: status.Error(codes.InvalidArgument, "row errors in sub-request 1"),
					resp: &storagepb.AppendRowsResponse{
						RowErrors: []*storagepb.RowError{
							{Index: 0, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad local 0"},
							{Index: 1, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad local 1"},
						},
					},
				},
			},
		}

		out := newTestWriter(s).Append(context.Background(), makeFourSplitRows())
		if out.Err != nil {
			t.Fatalf("out.Err = %v, want nil for valid in-bounds row errors", out.Err)
		}
		if out.AcknowledgedRows != 2 {
			t.Fatalf("AcknowledgedRows = %d, want 2", out.AcknowledgedRows)
		}
		if len(out.RowErrors) != 2 || out.RowErrors[0].Index != 2 || out.RowErrors[1].Index != 3 {
			t.Fatalf("out.RowErrors = %+v, want batch indices [2, 3]", out.RowErrors)
		}
	})

	t.Run("nil_rpc_err_with_row_errors_never_acks_or_updates_schema", func(t *testing.T) {
		updatedSchema := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "a", Type: storagepb.TableFieldSchema_STRING},
			},
		}

		t.Run("out_of_bounds_with_nil_err_synthesizes_internal_protocol_error", func(t *testing.T) {
			s := &fakeStream{
				results: []appendResult{
					fakeResult{
						err: nil,
						resp: &storagepb.AppendRowsResponse{
							RowErrors: []*storagepb.RowError{
								{Index: 5, Code: storagepb.RowError_FIELDS_ERROR, Message: "oob"},
							},
							UpdatedSchema: updatedSchema,
						},
					},
				},
			}
			w := &Writer{
				opts: WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1000},
				factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
					return s, nil
				},
			}
			defer closeWriterBounded(t, w)

			out := w.Append(context.Background(), [][]byte{{1}, {2}})
			if out.AcknowledgedRows != 0 || len(out.AckedRanges) != 0 {
				t.Fatalf("acked = (%d, %v), want none", out.AcknowledgedRows, out.AckedRanges)
			}
			if len(out.RowErrors) != 0 {
				t.Fatalf("RowErrors = %+v, want empty", out.RowErrors)
			}
			if out.Err == nil || !strings.Contains(out.Err.Error(), "invalid row error") {
				t.Fatalf("out.Err = %v, want protocol error mentioning invalid row error", out.Err)
			}
			if status.Code(out.Err) != codes.Internal {
				t.Fatalf("status.Code(out.Err) = %v, want Internal", status.Code(out.Err))
			}
			if out.Verdict.Class != Retryable || out.Verdict.Owner != OwnerExporterHelper || out.Verdict.Label != LabelInternal || !out.Verdict.StreamRecreate {
				t.Fatalf("out.Verdict = %+v, want Retryable/exporterhelper/internal/StreamRecreate=true", out.Verdict)
			}
			if s.closed != 1 || w.hasCurrentStream() {
				t.Fatalf("stream retirement: closed=%d hasCurrentStream=%v, want closed=1 hasCurrentStream=false", s.closed, w.hasCurrentStream())
			}
			if w.LastUpdatedSchema() != nil {
				t.Fatalf("LastUpdatedSchema = %v, want nil on rejected response", w.LastUpdatedSchema())
			}
		})

		t.Run("valid_row_error_with_nil_err_reports_row_error_without_acking", func(t *testing.T) {
			s := &fakeStream{
				results: []appendResult{
					fakeResult{
						err: nil,
						resp: &storagepb.AppendRowsResponse{
							RowErrors: []*storagepb.RowError{
								{Index: 1, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad row"},
							},
							UpdatedSchema: updatedSchema,
						},
					},
				},
			}
			w := &Writer{
				opts: WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1000},
				factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
					return s, nil
				},
			}
			defer closeWriterBounded(t, w)

			out := w.Append(context.Background(), [][]byte{{1}, {2}})
			if out.AcknowledgedRows != 0 || len(out.AckedRanges) != 0 {
				t.Fatalf("acked = (%d, %v), want none", out.AcknowledgedRows, out.AckedRanges)
			}
			if out.Err != nil {
				t.Fatalf("out.Err = %v, want nil", out.Err)
			}
			if len(out.RowErrors) != 1 || out.RowErrors[0].Index != 1 {
				t.Fatalf("RowErrors = %+v, want [{Index:1}]", out.RowErrors)
			}
			if w.LastUpdatedSchema() != nil {
				t.Fatalf("LastUpdatedSchema = %v, want nil on row-error response", w.LastUpdatedSchema())
			}
		})
	})

	t.Run("stream_retired_and_recreated_after_malformed_row_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{
				name: "apierror_invalid_argument",
				err: func() error {
					ae, ok := apierror.FromError(status.Error(codes.InvalidArgument, "Row error"))
					if !ok {
						t.Fatal("apierror.FromError returned ok=false")
					}
					return ae
				}(),
			},
			{
				name: "already_exists",
				err:  status.Error(codes.AlreadyExists, "duplicate row error"),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clock := newRecreateClock()
				s1 := &fakeStream{
					results: []appendResult{
						fakeResult{resp: &storagepb.AppendRowsResponse{}},
						fakeResult{
							err: tc.err,
							resp: &storagepb.AppendRowsResponse{
								RowErrors: []*storagepb.RowError{
									{Index: -1, Code: storagepb.RowError_FIELDS_ERROR, Message: "corrupt index"},
								},
							},
						},
					},
				}
				s2 := &fakeStream{
					results: []appendResult{
						fakeResult{resp: &storagepb.AppendRowsResponse{}},
					},
				}
				streams := []*fakeStream{s1, s2}
				created := 0
				w := &Writer{
					opts: WriterOptions{
						Project:         "p",
						Dataset:         "d",
						Table:           "t",
						MaxRequestBytes: 1000,
						Now:             clock.Now,
					},
					factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
						idx := created
						created++
						return streams[idx], nil
					},
				}
				defer closeWriterBounded(t, w)

				out1 := w.Append(context.Background(), makeFourSplitRows())
				if out1.AcknowledgedRows != 2 || len(out1.AckedRanges) != 1 || out1.AckedRanges[0] != [2]int{0, 2} {
					t.Fatalf("out1 acked = (%d, %v), want (2, [[0 2]])", out1.AcknowledgedRows, out1.AckedRanges)
				}
				if out1.Err == nil || !errors.Is(out1.Err, tc.err) {
					t.Fatalf("out1.Err = %v, want wrapped %v", out1.Err, tc.err)
				}
				if status.Code(out1.Err) != codes.Internal {
					t.Fatalf("status.Code(out1.Err) = %v, want Internal", status.Code(out1.Err))
				}
				if out1.Verdict.Class != Retryable || out1.Verdict.Owner != OwnerExporterHelper || out1.Verdict.Label != LabelInternal || !out1.Verdict.StreamRecreate {
					t.Fatalf("out1.Verdict = %+v, want Retryable/exporterhelper/internal/StreamRecreate=true", out1.Verdict)
				}
				if s1.closed != 1 || w.hasCurrentStream() {
					t.Fatalf("s1.closed=%d hasCurrentStream=%v, want 1 and false", s1.closed, w.hasCurrentStream())
				}

				// Advance past cooldown and replay unacknowledged rows on a fresh stream.
				clock.Advance(time.Minute)
				out2 := w.Append(context.Background(), [][]byte{make([]byte, 400), make([]byte, 400)})
				if out2.Err != nil || out2.AcknowledgedRows != 2 {
					t.Fatalf("out2 = (%d, %v), want (2, nil)", out2.AcknowledgedRows, out2.Err)
				}
				if created != 2 || s2.calls != 1 {
					t.Fatalf("created=%d s2.calls=%d, want 2 and 1", created, s2.calls)
				}
			})
		}
	})

	t.Run("malformed_row_errors_preserve_higher_precedence_uncertain_outcomes", func(t *testing.T) {
		t.Run("grpc_deadline_exceeded", func(t *testing.T) {
			rpcErr := status.Error(codes.DeadlineExceeded, "rpc deadline")
			s := &fakeStream{
				results: []appendResult{
					fakeResult{
						err: rpcErr,
						resp: &storagepb.AppendRowsResponse{
							RowErrors: []*storagepb.RowError{
								{Index: -1, Code: storagepb.RowError_FIELDS_ERROR},
							},
						},
					},
				},
			}
			w := newTestWriter(s)
			defer closeWriterBounded(t, w)

			out := w.Append(context.Background(), [][]byte{{1}, {2}})
			if out.Err == nil || !errors.Is(out.Err, rpcErr) {
				t.Fatalf("out.Err = %v, want wrapped %v", out.Err, rpcErr)
			}
			if status.Code(out.Err) != codes.DeadlineExceeded {
				t.Fatalf("status.Code(out.Err) = %v, want DeadlineExceeded", status.Code(out.Err))
			}
			if out.Verdict.Class != Uncertain || out.Verdict.Label != LabelUncertainAck {
				t.Fatalf("out.Verdict = %+v, want Uncertain/uncertain_ack", out.Verdict)
			}
			if s.closed != 1 || w.hasCurrentStream() {
				t.Fatalf("stream retirement: closed=%d hasCurrentStream=%v, want 1 and false", s.closed, w.hasCurrentStream())
			}
		})

		t.Run("raw_context_deadline_exceeded", func(t *testing.T) {
			s := &fakeStream{
				results: []appendResult{
					fakeResult{
						err: context.DeadlineExceeded,
						resp: &storagepb.AppendRowsResponse{
							RowErrors: []*storagepb.RowError{
								{Index: 9, Code: storagepb.RowError_FIELDS_ERROR},
							},
						},
					},
				},
			}
			w := newTestWriter(s)
			defer closeWriterBounded(t, w)

			out := w.Append(context.Background(), [][]byte{{1}, {2}})
			if out.Err == nil || !errors.Is(out.Err, context.DeadlineExceeded) {
				t.Fatalf("out.Err = %v, want wrapped context.DeadlineExceeded", out.Err)
			}
			if status.Code(out.Err) != codes.DeadlineExceeded {
				t.Fatalf("status.Code(out.Err) = %v, want DeadlineExceeded", status.Code(out.Err))
			}
			if out.Verdict.Class != Uncertain || out.Verdict.Label != LabelUncertainAck {
				t.Fatalf("out.Verdict = %+v, want Uncertain/uncertain_ack", out.Verdict)
			}
			if s.closed != 1 || w.hasCurrentStream() {
				t.Fatalf("stream retirement: closed=%d hasCurrentStream=%v, want 1 and false", s.closed, w.hasCurrentStream())
			}
		})

		t.Run("attempt_context_canceled_during_result_wait", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			res := newControlledResult()
			res.resp = &storagepb.AppendRowsResponse{
				RowErrors: []*storagepb.RowError{
					{Index: -1, Code: storagepb.RowError_FIELDS_ERROR},
				},
			}
			defer res.complete(context.Canceled)
			s := &fakeStream{
				results: []appendResult{res},
			}
			w := newTestWriter(s)
			defer closeWriterBounded(t, w)

			go func() {
				<-res.started
				cancel()
			}()

			out := w.Append(ctx, [][]byte{{1}, {2}})
			if out.Err == nil || !errors.Is(out.Err, context.Canceled) {
				t.Fatalf("out.Err = %v, want wrapped context.Canceled", out.Err)
			}
			if status.Code(out.Err) != codes.Canceled {
				t.Fatalf("status.Code(out.Err) = %v, want Canceled", status.Code(out.Err))
			}
			if out.Verdict.Class != Uncertain || out.Verdict.Label != LabelUncertainAck {
				t.Fatalf("out.Verdict = %+v, want Uncertain/uncertain_ack", out.Verdict)
			}
			if w.hasCurrentStream() {
				t.Fatal("hasCurrentStream = true, want stream retired after attempt ended")
			}
		})
	})

	t.Run("malformed_row_errors_govern_recreate_escalation", func(t *testing.T) {
		t.Run("retry_disabled_with_quarantine_escalates_to_permanent", func(t *testing.T) {
			rpcErr := status.Error(codes.InvalidArgument, "row error")
			s := &fakeStream{
				results: []appendResult{
					fakeResult{
						err: rpcErr,
						resp: &storagepb.AppendRowsResponse{
							RowErrors: []*storagepb.RowError{
								{Index: -1, Code: storagepb.RowError_FIELDS_ERROR},
							},
						},
					},
				},
			}
			w := &Writer{
				opts: WriterOptions{
					Project:           "p",
					Dataset:           "d",
					Table:             "t",
					MaxRequestBytes:   1000,
					RetryDisabled:     true,
					QuarantineEnabled: true,
				},
				factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
					return s, nil
				},
			}
			defer closeWriterBounded(t, w)

			out := w.Append(context.Background(), [][]byte{{1}, {2}})
			if out.Err == nil || !errors.Is(out.Err, rpcErr) {
				t.Fatalf("out.Err = %v, want wrapped %v", out.Err, rpcErr)
			}
			if status.Code(out.Err) != codes.Internal {
				t.Fatalf("status.Code(out.Err) = %v, want Internal", status.Code(out.Err))
			}
			if out.Verdict.Class != Permanent || out.Verdict.Owner != OwnerExporter || out.Verdict.Label != LabelInternal || out.Verdict.StreamRecreate {
				t.Fatalf("out.Verdict = %+v, want Permanent/exporter/internal/StreamRecreate=false", out.Verdict)
			}
			if s.closed != 1 || w.hasCurrentStream() {
				t.Fatalf("stream retirement: closed=%d hasCurrentStream=%v, want 1 and false", s.closed, w.hasCurrentStream())
			}
		})

		t.Run("sustained_malformed_row_errors_past_retry_horizon_escalates_to_permanent", func(t *testing.T) {
			clock := newRecreateClock()
			rpcErr := status.Error(codes.InvalidArgument, "row error")
			makeBadStream := func() *fakeStream {
				return &fakeStream{
					results: []appendResult{
						fakeResult{
							err: rpcErr,
							resp: &storagepb.AppendRowsResponse{
								RowErrors: []*storagepb.RowError{
									{Index: 5, Code: storagepb.RowError_FIELDS_ERROR},
								},
							},
						},
					},
				}
			}
			s1 := makeBadStream()
			s2 := makeBadStream()
			streams := []*fakeStream{s1, s2}
			created := 0
			w := &Writer{
				opts: WriterOptions{
					Project:         "p",
					Dataset:         "d",
					Table:           "t",
					MaxRequestBytes: 1000,
					Now:             clock.Now,
					RetryHorizon:    30 * time.Second,
				},
				factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
					idx := created
					created++
					return streams[idx], nil
				},
			}
			defer closeWriterBounded(t, w)

			out1 := w.Append(context.Background(), [][]byte{{1}, {2}})
			if out1.Verdict.Class != Retryable || !out1.Verdict.StreamRecreate || out1.Verdict.Label != LabelInternal {
				t.Fatalf("out1.Verdict = %+v, want Retryable/internal/StreamRecreate=true", out1.Verdict)
			}
			if s1.closed != 1 {
				t.Fatalf("s1.closed = %d, want 1", s1.closed)
			}

			// Advance past both the first recreation cooldown and RetryHorizon.
			clock.Advance(35 * time.Second)
			out2 := w.Append(context.Background(), [][]byte{{1}, {2}})
			if out2.Verdict.Class != Permanent || out2.Verdict.Owner != OwnerExporter || out2.Verdict.Label != LabelInternal || out2.Verdict.StreamRecreate {
				t.Fatalf("out2.Verdict = %+v, want Permanent/exporter/internal/StreamRecreate=false", out2.Verdict)
			}
			if s2.closed != 1 || created != 2 {
				t.Fatalf("s2.closed=%d created=%d, want 1 and 2", s2.closed, created)
			}
		})
	})
}
