package bigquery

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestWriterImmediateStreamRecreatesExhausted(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	w := &Writer{
		opts: WriterOptions{
			Project: "test-project",
			Dataset: "telemetry",
			Table:   "otel_spans",
			Signal:  "traces",
			Now:     func() time.Time { return now },
		},
	}

	if w.ImmediateStreamRecreatesExhausted() {
		t.Fatal("ImmediateStreamRecreatesExhausted() = true before any failure, want false")
	}

	streamErr := Verdict{
		Class:          Permanent,
		Owner:          OwnerExporter,
		Label:          LabelInvalidStream,
		StreamRecreate: true,
	}

	// Pre-existing streams opened at epoch 0: retiring any number of them only
	// counts once against the streak, so immediate recreations are not yet
	// exhausted and governor cooldown is not armed.
	for i := range 5 {
		v, retire := w.governRecreate(streamErr, 0)
		if v.Class != Permanent || !v.StreamRecreate || !retire {
			t.Fatalf("epoch-0 failure %d = (%+v, retire=%v), want Permanent+StreamRecreate+retire", i+1, v, retire)
		}
		if w.ImmediateStreamRecreatesExhausted() {
			t.Fatalf("ImmediateStreamRecreatesExhausted() = true after retiring %d pre-existing epoch-0 stream(s), want false", i+1)
		}
		if w.creationsRefused() {
			t.Fatalf("creationsRefused() = true after retiring %d pre-existing epoch-0 stream(s), want false", i+1)
		}
	}

	// Admitting a fresh stream after the streak began gives it epoch 1.
	admission, refusal := w.admitStreamCreation()
	if refusal != nil {
		t.Fatalf("admitStreamCreation() refused fresh stream: %v", refusal)
	}
	if admission.epoch != 1 {
		t.Fatalf("admission.epoch = %d, want 1", admission.epoch)
	}

	// When that fresh stream also fails, immediate recreations are exhausted
	// before governor cooldown is armed.
	v, retire := w.governRecreate(streamErr, admission.epoch)
	if v.Class != Permanent || !v.StreamRecreate || !retire {
		t.Fatalf("fresh-stream failure = (%+v, retire=%v), want Permanent+StreamRecreate+retire", v, retire)
	}
	if !w.ImmediateStreamRecreatesExhausted() {
		t.Fatal("ImmediateStreamRecreatesExhausted() = false after fresh stream failed, want true")
	}
	if w.creationsRefused() {
		t.Fatal("creationsRefused() = true right after 2nd counted failure, want false (cooldown starts only after 3rd)")
	}

	// A clean acknowledgement resets the streak.
	w.noteRecreateSuccess()
	if w.ImmediateStreamRecreatesExhausted() {
		t.Fatal("ImmediateStreamRecreatesExhausted() = true after noteRecreateSuccess, want false")
	}
}

func TestWriterSingleRecreateExhaustedOutcome(t *testing.T) {
	t.Parallel()

	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: status.Error(codes.FailedPrecondition, "precondition failed")}
	w := newOutageWriter(clock, f, 0)
	w.opts.StreamPoolSize = 3
	w.opts.QuarantineEnabled = false
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	// Initial failure spends the streak's single fresh stream allowance without
	// marking SingleRecreateExhausted yet.
	out1 := w.Append(ctx, [][]byte{{1}})
	if out1.Err == nil || out1.Verdict.Class != Permanent || !out1.Verdict.SingleRecreate || out1.SingleRecreateExhausted {
		t.Fatalf("first bare FailedPrecondition = (%+v, exhausted=%v), want Permanent+SingleRecreate+exhausted=false",
			out1.Verdict, out1.SingleRecreateExhausted)
	}

	// Fresh stream fails the same bare precondition: exporter retry policy keeps
	// Verdict.Class == Retryable when QuarantineEnabled is false, while
	// SingleRecreateExhausted reports the exhausted bare-precondition state.
	out2 := w.Append(ctx, [][]byte{{1}})
	if out2.Err == nil || out2.Verdict.Class != Retryable || out2.Verdict.Label != LabelInvalidStream || !out2.SingleRecreateExhausted {
		t.Fatalf("fresh-stream bare FailedPrecondition = (%+v, exhausted=%v), want Retryable/invalid_stream+exhausted=true",
			out2.Verdict, out2.SingleRecreateExhausted)
	}

	// Cooldown refusals on other cold slots preserve SingleRecreateExhausted
	// without altering the retryable verdict.
	out3 := w.Append(ctx, [][]byte{{1}})
	if out3.Err == nil || out3.Verdict.Class != Retryable || out3.Verdict.Label != LabelInvalidStream || !out3.SingleRecreateExhausted {
		t.Fatalf("cooldown refusal = (%+v, exhausted=%v), want Retryable/invalid_stream+exhausted=true",
			out3.Verdict, out3.SingleRecreateExhausted)
	}

	// Once a clean ack ends the streak, an unrelated retryable error never sets
	// SingleRecreateExhausted.
	f.setAppendErr(nil)
	clock.Advance(streamRecreateCooldownBase)
	if outOK := w.Append(ctx, [][]byte{{1}}); outOK.Err != nil || outOK.SingleRecreateExhausted {
		t.Fatalf("recovery append = (%v, exhausted=%v), want nil+false", outOK.Err, outOK.SingleRecreateExhausted)
	}
	f.setAppendErr(status.Error(codes.Unavailable, "temporary backend outage"))
	outUnavail := w.Append(ctx, [][]byte{{1}})
	if outUnavail.Err == nil || outUnavail.Verdict.Class != Retryable || outUnavail.Verdict.Label != LabelUnavailable || outUnavail.SingleRecreateExhausted {
		t.Fatalf("unrelated Unavailable = (%+v, exhausted=%v), want Retryable/unavailable+exhausted=false",
			outUnavail.Verdict, outUnavail.SingleRecreateExhausted)
	}

	// When the fresh stream's creation itself fails with bare FailedPrecondition
	// (leaving zero live streams in the pool), subsequent appends during cooldown
	// hit admitStreamCreation's refusal path and preserve SingleRecreateExhausted.
	t.Run("cooldown_refusal_after_create_failure_preserves_single_recreate_exhausted", func(t *testing.T) {
		cClock := newRecreateClock()
		cf := &outageFactory{clock: cClock, appendErr: status.Error(codes.FailedPrecondition, "append precondition failed")}
		cw := newOutageWriter(cClock, cf, 0)
		cw.opts.StreamPoolSize = 3
		cw.opts.QuarantineEnabled = false
		defer closeWriterBounded(t, cw)

		first := cw.Append(ctx, [][]byte{{1}})
		if first.Err == nil || first.Verdict.Class != Permanent || !first.Verdict.SingleRecreate || first.SingleRecreateExhausted {
			t.Fatalf("first bare FailedPrecondition = (%+v, exhausted=%v), want Permanent+SingleRecreate+exhausted=false",
				first.Verdict, first.SingleRecreateExhausted)
		}

		// Fresh stream creation fails with bare FailedPrecondition, leaving 0 live streams.
		cf.setCreateErr(status.Error(codes.FailedPrecondition, "create precondition failed"))
		second := cw.Append(ctx, [][]byte{{1}})
		if second.Err == nil || second.Verdict.Class != Retryable || second.Verdict.Label != LabelInvalidStream || !second.SingleRecreateExhausted {
			t.Fatalf("fresh-stream create bare FailedPrecondition = (%+v, exhausted=%v), want Retryable/invalid_stream+exhausted=true",
				second.Verdict, second.SingleRecreateExhausted)
		}

		// With zero live streams and cooldown active, the next Append must hit
		// admitStreamCreation's cooldown refusal with SingleRecreateExhausted=true.
		refused := cw.Append(ctx, [][]byte{{1}})
		if refused.Err == nil || !strings.Contains(refused.Err.Error(), "cooling down") {
			t.Fatalf("cooldown refusal err = %v, want cooling down refusal from admitStreamCreation", refused.Err)
		}
		if refused.Verdict.Class != Retryable || refused.Verdict.Label != LabelInvalidStream || !refused.SingleRecreateExhausted {
			t.Fatalf("cooldown refusal = (%+v, exhausted=%v), want Retryable/invalid_stream+exhausted=true",
				refused.Verdict, refused.SingleRecreateExhausted)
		}
	})
}

type sequencedAppendResult struct {
	ready  chan struct{}
	err    error
	once   sync.Once
	onRead func()
}

func (r *sequencedAppendResult) Ready() <-chan struct{} { return r.ready }

func (r *sequencedAppendResult) GetResult(ctx context.Context) (int64, error) {
	_, err := r.FullResponse(ctx)
	return 0, err
}

func (r *sequencedAppendResult) FullResponse(ctx context.Context) (*storagepb.AppendRowsResponse, error) {
	select {
	case <-r.ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if r.onRead != nil {
		r.once.Do(r.onRead)
	}
	return nil, r.err
}

func TestWriterSingleRecreateExhaustedMultiSubrequest(t *testing.T) {
	t.Parallel()

	row1 := bytes.Repeat([]byte{'a'}, 60)
	row2 := bytes.Repeat([]byte{'b'}, 60)

	t.Run("sibling_ack_clears_single_recreate_exhausted", func(t *testing.T) {
		clock := newRecreateClock()
		var (
			mu          sync.Mutex
			streamCount int
			secondReady = make(chan struct{})
			firstRes    = &sequencedAppendResult{
				ready: closedReadyCh,
				err:   status.Error(codes.FailedPrecondition, "fresh precondition failed"),
				onRead: func() {
					close(secondReady)
				},
			}
			secondRes = &sequencedAppendResult{
				ready: secondReady,
				err:   nil,
			}
			freshCalls int
		)
		w := &Writer{
			opts: WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "t",
				MaxRequestBytes:     100,
				MaxInflightRequests: 2,
				StreamPoolSize:      1,
				QuarantineEnabled:   false,
				Now:                 clock.Now,
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				mu.Lock()
				streamCount++
				id := streamCount
				mu.Unlock()
				return &funcStream{appendFn: func(context.Context, [][]byte) (appendResult, error) {
					if id == 1 {
						return fakeResult{err: status.Error(codes.FailedPrecondition, "initial precondition failed")}, nil
					}
					mu.Lock()
					freshCalls++
					call := freshCalls
					mu.Unlock()
					if call == 1 {
						return firstRes, nil
					}
					return secondRes, nil
				}}, nil
			},
		}
		defer closeWriterBounded(t, w)

		ctx := context.Background()
		first := w.Append(ctx, [][]byte{row1})
		if first.Err == nil || first.Verdict.Class != Permanent || !first.Verdict.SingleRecreate {
			t.Fatalf("first append = (%+v, err=%v), want Permanent+SingleRecreate", first.Verdict, first.Err)
		}

		// Two sub-requests share the fresh stream: sub-request 0 drains first with
		// bare FailedPrecondition (setting SingleRecreateExhausted), then
		// sub-request 1 drains second with a clean acknowledgement.
		out := w.Append(ctx, [][]byte{row1, row2})
		if out.AcknowledgedRows != 1 {
			t.Fatalf("AcknowledgedRows = %d, want 1", out.AcknowledgedRows)
		}
		if out.Err == nil {
			t.Fatal("Err = nil, want non-nil failure from sub-request 0")
		}
		if out.SingleRecreateExhausted {
			t.Fatalf("SingleRecreateExhausted = true after sibling sub-request acknowledged, want false (verdict=%+v)", out.Verdict)
		}
	})

	t.Run("unavailable_before_fresh_precondition_preserves_single_recreate_exhausted", func(t *testing.T) {
		clock := newRecreateClock()
		var (
			mu          sync.Mutex
			streamCount int
			secondReady = make(chan struct{})
			firstRes    = &sequencedAppendResult{
				ready: closedReadyCh,
				err:   status.Error(codes.Unavailable, "transient sibling unavailable"),
				onRead: func() {
					close(secondReady)
				},
			}
			secondRes = &sequencedAppendResult{
				ready: secondReady,
				err:   status.Error(codes.FailedPrecondition, "fresh precondition failed"),
			}
			freshCalls int
		)
		w := &Writer{
			opts: WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "t",
				MaxRequestBytes:     100,
				MaxInflightRequests: 2,
				StreamPoolSize:      1,
				QuarantineEnabled:   false,
				Now:                 clock.Now,
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				mu.Lock()
				streamCount++
				id := streamCount
				mu.Unlock()
				return &funcStream{appendFn: func(context.Context, [][]byte) (appendResult, error) {
					if id == 1 {
						return fakeResult{err: status.Error(codes.FailedPrecondition, "initial precondition failed")}, nil
					}
					mu.Lock()
					freshCalls++
					call := freshCalls
					mu.Unlock()
					if call == 1 {
						return firstRes, nil
					}
					return secondRes, nil
				}}, nil
			},
		}
		defer closeWriterBounded(t, w)

		ctx := context.Background()
		first := w.Append(ctx, [][]byte{row1})
		if first.Err == nil || first.Verdict.Class != Permanent || !first.Verdict.SingleRecreate {
			t.Fatalf("first append = (%+v, err=%v), want Permanent+SingleRecreate", first.Verdict, first.Err)
		}

		// Sub-request 0 drains first with Unavailable (deliveryRank=1,
		// singleExhausted=false), followed by sub-request 1 draining on the fresh
		// stream with bare FailedPrecondition (deliveryRank=1, singleExhausted=true).
		out := w.Append(ctx, [][]byte{row1, row2})
		if out.AcknowledgedRows != 0 {
			t.Fatalf("AcknowledgedRows = %d, want 0", out.AcknowledgedRows)
		}
		if out.Err == nil || out.Verdict.Class != Retryable || out.Verdict.Label != LabelInvalidStream || !out.SingleRecreateExhausted {
			t.Fatalf("outcome = (verdict=%+v, exhausted=%v, err=%v), want Retryable/invalid_stream+exhausted=true",
				out.Verdict, out.SingleRecreateExhausted, out.Err)
		}
	})

	t.Run("mixed_not_found_probe_then_kept_slot_precondition_preserves_single_recreate_exhausted", func(t *testing.T) {
		clock := newRecreateClock()
		f := &outageFactory{clock: clock, appendErr: status.Error(codes.FailedPrecondition, "bare precondition")}
		w := newOutageWriter(clock, f, 0)
		w.opts.StreamPoolSize = 2
		w.opts.QuarantineEnabled = false
		defer closeWriterBounded(t, w)
		ctx := context.Background()

		// 1. Slot 0 fails initial bare FailedPrecondition (retires slot 0, spends single fresh stream).
		out1 := w.Append(ctx, [][]byte{{1}})
		if out1.Err == nil || out1.Verdict.Class != Permanent || !out1.Verdict.SingleRecreate {
			t.Fatalf("append 1 = (%+v, err=%v), want Permanent+SingleRecreate", out1.Verdict, out1.Err)
		}

		// 2. Slot 1 opens the fresh stream at epoch 1 and fails bare FailedPrecondition:
		// singleRecreateExhausted becomes true and slot 1's stream is kept alive (retire=false).
		out2 := w.Append(ctx, [][]byte{{1}})
		if out2.Err == nil || !out2.SingleRecreateExhausted {
			t.Fatalf("append 2 = (%+v, exhausted=%v), want exhausted=true", out2.Verdict, out2.SingleRecreateExhausted)
		}

		// 3. After cooldown, slot 0 opens a probe stream at epoch 2 and fails with a
		// non-SingleRecreate NotFound (retires slot 0, sets recreateLastSingle=false).
		clock.Advance(streamRecreateCooldownBase)
		f.setAppendErr(tableNotFoundErr(t))
		out3 := w.Append(ctx, [][]byte{{1}})
		if out3.Err == nil || out3.Verdict.SingleRecreate {
			t.Fatalf("append 3 (NotFound probe) = (%+v, err=%v), want non-SingleRecreate NotFound", out3.Verdict, out3.Err)
		}

		// 4. Next append lands on slot 1's kept-alive stream (genEpoch=1 < recreateEpoch=3,
		// so counted=false) and fails with bare FailedPrecondition. The exhausted branch
		// must restore recreateLastSingle=true so Append preserves SingleRecreateExhausted.
		f.setAppendErr(status.Error(codes.FailedPrecondition, "persistent bare precondition"))
		out4 := w.Append(ctx, [][]byte{{1}})
		if out4.Err == nil || out4.Verdict.Class != Retryable || out4.Verdict.Label != LabelInvalidStream || !out4.SingleRecreateExhausted {
			t.Fatalf("append 4 (kept-alive slot bare FailedPrecondition after NotFound probe) = (%+v, exhausted=%v, err=%v), want Retryable/invalid_stream+exhausted=true",
				out4.Verdict, out4.SingleRecreateExhausted, out4.Err)
		}
	})

	t.Run("schema_mismatch_probe_then_kept_slot_precondition_restores_recreate_label_on_refusal", func(t *testing.T) {
		clock := newRecreateClock()
		f := &outageFactory{clock: clock, appendErr: status.Error(codes.FailedPrecondition, "bare precondition")}
		w := newOutageWriter(clock, f, 0)
		w.opts.StreamPoolSize = 2
		w.opts.QuarantineEnabled = true
		defer closeWriterBounded(t, w)
		ctx := context.Background()

		// 1. Slot 0 fails initial bare FailedPrecondition (retires slot 0, spends single fresh stream).
		out1 := w.Append(ctx, [][]byte{{1}})
		if out1.Err == nil || out1.Verdict.Class != Permanent || !out1.Verdict.SingleRecreate {
			t.Fatalf("append 1 = (%+v, err=%v), want Permanent+SingleRecreate", out1.Verdict, out1.Err)
		}

		// 2. Slot 1 opens the fresh stream at epoch 1 and fails bare FailedPrecondition:
		// singleRecreateExhausted becomes true and slot 1's stream is kept alive (retire=false).
		out2 := w.Append(ctx, [][]byte{{1}})
		if out2.Err == nil || out2.Verdict.Class != Permanent || !out2.SingleRecreateExhausted {
			t.Fatalf("append 2 = (%+v, exhausted=%v), want Permanent+exhausted=true", out2.Verdict, out2.SingleRecreateExhausted)
		}

		// 3. After cooldown, slot 0 opens a probe stream and fails with a distinct
		// non-SingleRecreate label (LabelSchemaMismatch), setting recreateLabel=schema_mismatch
		// and recreateLastSingle=false.
		clock.Advance(streamRecreateCooldownBase)
		f.setAppendErr(mustStatusWithStorageError(t, codes.InvalidArgument, "extra fields present", storagepb.StorageError_SCHEMA_MISMATCH_EXTRA_FIELDS))
		out3 := w.Append(ctx, [][]byte{{1}})
		if out3.Err == nil || out3.Verdict.Label != LabelSchemaMismatch || out3.Verdict.SingleRecreate {
			t.Fatalf("append 3 (schema mismatch probe) = (%+v, err=%v), want non-SingleRecreate schema_mismatch", out3.Verdict, out3.Err)
		}

		// 4. Next append lands on slot 1's kept-alive stream (counted=false) and fails
		// with bare FailedPrecondition, which must restore both recreateLabel=invalid_stream
		// and recreateLastSingle=true so subsequent quarantined refusals report the latest label.
		f.setAppendErr(status.Error(codes.FailedPrecondition, "persistent bare precondition"))
		out4 := w.Append(ctx, [][]byte{{1}})
		if out4.Err == nil || out4.Verdict.Class != Permanent || out4.Verdict.Label != LabelInvalidStream || !out4.SingleRecreateExhausted {
			t.Fatalf("append 4 = (%+v, exhausted=%v, err=%v), want Permanent/invalid_stream+exhausted=true",
				out4.Verdict, out4.SingleRecreateExhausted, out4.Err)
		}

		_, refusal := w.admitStreamCreation()
		if refusal == nil {
			t.Fatal("admitStreamCreation() refusal = nil, want Permanent single-recreate refusal")
		}
		if refusal.verdict.Class != Permanent || refusal.verdict.Label != LabelInvalidStream || !refusal.singleExhausted {
			t.Fatalf("admitStreamCreation() refusal = (verdict=%+v, singleExhausted=%v), want Permanent/invalid_stream+singleExhausted=true",
				refusal.verdict, refusal.singleExhausted)
		}
	})
}
