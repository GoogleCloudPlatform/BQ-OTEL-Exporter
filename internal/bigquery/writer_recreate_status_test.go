package bigquery

import (
	"testing"
	"time"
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
