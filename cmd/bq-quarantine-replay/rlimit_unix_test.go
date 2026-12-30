// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const rlimitHelperEnv = "BQ_QUARANTINE_REPLAY_RLIMIT_HELPER"

// setRlimitCur assigns bytesLimit to an OS Rlimit.Cur field whose integer type
// varies across Unix platforms (int64 on FreeBSD and DragonFly BSD; uint64 on
// Linux, Darwin, NetBSD, OpenBSD, Solaris/illumos, and AIX). It rejects signed
// overflow and values above hardLimit without mutating cur.
func setRlimitCur[T int64 | uint64](cur *T, hardLimit T, bytesLimit uint64) error {
	if cur == nil {
		return errors.New("nil rlimit cur pointer")
	}
	switch hard := any(hardLimit).(type) {
	case int64:
		if bytesLimit > math.MaxInt64 {
			return fmt.Errorf("RLIMIT_FSIZE %d overflows signed rlim_t", bytesLimit)
		}
		if hard < 0 {
			return fmt.Errorf("invalid negative RLIMIT_FSIZE hard limit %d", hard)
		}
		if bytesLimit > uint64(hard) {
			return fmt.Errorf("RLIMIT_FSIZE %d exceeds hard limit %d", bytesLimit, hard)
		}
	case uint64:
		if bytesLimit > hard {
			return fmt.Errorf("RLIMIT_FSIZE %d exceeds hard limit %d", bytesLimit, hard)
		}
	}
	*cur = T(bytesLimit)
	return nil
}

func TestSetRlimitCur(t *testing.T) {
	t.Run("int64_valid", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			hardLimit  int64
			bytesLimit uint64
			want       int64
		}{
			{name: "zero", hardLimit: math.MaxInt64, bytesLimit: 0, want: 0},
			{name: "zero_hard_limit", hardLimit: 0, bytesLimit: 0, want: 0},
			{name: "within_hard_limit", hardLimit: 1024, bytesLimit: 64, want: 64},
			{name: "equal_hard_limit", hardLimit: 1024, bytesLimit: 1024, want: 1024},
			{name: "max_int64", hardLimit: math.MaxInt64, bytesLimit: math.MaxInt64, want: math.MaxInt64},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var cur int64 = -1
				if err := setRlimitCur(&cur, tc.hardLimit, tc.bytesLimit); err != nil {
					t.Fatalf("setRlimitCur(%d, %d) unexpected error: %v", tc.hardLimit, tc.bytesLimit, err)
				}
				if cur != tc.want {
					t.Fatalf("cur = %d, want %d", cur, tc.want)
				}
			})
		}
	})

	t.Run("int64_errors_preserve_cur", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			hardLimit  int64
			bytesLimit uint64
			wantSubstr string
		}{
			{name: "overflow_min", hardLimit: math.MaxInt64, bytesLimit: uint64(math.MaxInt64) + 1, wantSubstr: "overflows"},
			{name: "overflow_max", hardLimit: math.MaxInt64, bytesLimit: math.MaxUint64, wantSubstr: "overflows"},
			{name: "exceeds_hard_limit", hardLimit: 1024, bytesLimit: 1025, wantSubstr: "exceeds hard limit"},
			{name: "negative_hard_limit", hardLimit: -1, bytesLimit: 64, wantSubstr: "negative"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var cur int64 = 123
				err := setRlimitCur(&cur, tc.hardLimit, tc.bytesLimit)
				if err == nil {
					t.Fatalf("setRlimitCur(%d, %d) succeeded, want error containing %q", tc.hardLimit, tc.bytesLimit, tc.wantSubstr)
				}
				if !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSubstr)
				}
				if cur != 123 {
					t.Fatalf("cur mutated on error: got %d, want 123", cur)
				}
			})
		}
	})

	t.Run("uint64_valid", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			hardLimit  uint64
			bytesLimit uint64
			want       uint64
		}{
			{name: "zero", hardLimit: math.MaxUint64, bytesLimit: 0, want: 0},
			{name: "within_hard_limit", hardLimit: 1024, bytesLimit: 64, want: 64},
			{name: "max_int64", hardLimit: math.MaxUint64, bytesLimit: math.MaxInt64, want: math.MaxInt64},
			{name: "max_uint64", hardLimit: math.MaxUint64, bytesLimit: math.MaxUint64, want: math.MaxUint64},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var cur uint64 = 999
				if err := setRlimitCur(&cur, tc.hardLimit, tc.bytesLimit); err != nil {
					t.Fatalf("setRlimitCur(%d, %d) unexpected error: %v", tc.hardLimit, tc.bytesLimit, err)
				}
				if cur != tc.want {
					t.Fatalf("cur = %d, want %d", cur, tc.want)
				}
			})
		}
	})

	t.Run("uint64_errors_preserve_cur", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			hardLimit  uint64
			bytesLimit uint64
			wantSubstr string
		}{
			{name: "exceeds_hard_limit", hardLimit: 1024, bytesLimit: 1025, wantSubstr: "exceeds hard limit"},
			{name: "exceeds_solaris_rlim_infinity", hardLimit: 0xfffffffffffffffd, bytesLimit: math.MaxUint64, wantSubstr: "exceeds hard limit"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var cur uint64 = 456
				err := setRlimitCur(&cur, tc.hardLimit, tc.bytesLimit)
				if err == nil {
					t.Fatalf("setRlimitCur(%d, %d) succeeded, want error containing %q", tc.hardLimit, tc.bytesLimit, tc.wantSubstr)
				}
				if !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSubstr)
				}
				if cur != 456 {
					t.Fatalf("cur mutated on error: got %d, want 456", cur)
				}
			})
		}
	})

	t.Run("nil_cur_pointer", func(t *testing.T) {
		if err := setRlimitCur[int64](nil, 1024, 64); err == nil {
			t.Fatal("setRlimitCur[int64](nil, ...) succeeded, want error")
		}
		if err := setRlimitCur[uint64](nil, 1024, 64); err == nil {
			t.Fatal("setRlimitCur[uint64](nil, ...) succeeded, want error")
		}
	})
}

func TestCLIRlimitFSizeHelper(t *testing.T) {
	if os.Getenv(rlimitHelperEnv) != "1" {
		return
	}
	inPath := os.Getenv("BQ_RLIMIT_INPUT")
	outPath := os.Getenv("BQ_RLIMIT_OUTPUT")
	cpPath := os.Getenv("BQ_RLIMIT_CHECKPOINT")
	if inPath == "" || outPath == "" {
		t.Fatal("missing helper env vars")
	}

	signal.Ignore(unix.SIGXFSZ)
	bytesLimit, err := strconv.ParseUint(os.Getenv("BQ_RLIMIT_BYTES"), 10, 64)
	if err != nil {
		t.Fatalf("bad BQ_RLIMIT_BYTES: %v", err)
	}
	var origLimit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &origLimit); err != nil {
		t.Fatalf("Getrlimit: %v", err)
	}
	limit := origLimit
	if err := setRlimitCur(&limit.Cur, limit.Max, bytesLimit); err != nil {
		t.Fatalf("setRlimitCur: %v", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatalf("Setrlimit: %v", err)
	}
	// Restore the soft RLIMIT_FSIZE before the helper test process exits so
	// Go's -cover report writer can emit covmeta/covcounters files without EFBIG.
	t.Cleanup(func() {
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &origLimit); err != nil {
			t.Errorf("restoring RLIMIT_FSIZE: %v", err)
		}
	})

	args := []string{"-input=" + inPath, "-output=" + outPath}
	if cpPath != "" {
		args = append(args, "-checkpoint-file="+cpPath)
	}
	var stdout, stderr bytes.Buffer
	code := run(args, strings.NewReader(""), &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit under RLIMIT_FSIZE=%d, got 0", bytesLimit)
	}
}

func TestCLINonCheckpointFirstWriteRLimitFSizePreservesExistingOutput(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "in.ndjson")

	pad := strings.Repeat("x", 1024)
	rec0 := quarantineLine(t, "span-zero-"+pad)
	rec1 := quarantineLine(t, "span-one-"+pad)
	if err := os.WriteFile(inPath, []byte(rec0+rec1), 0o600); err != nil {
		t.Fatal(err)
	}

	probeIn := filepath.Join(dir, "probe-in.ndjson")
	if err := os.WriteFile(probeIn, []byte(rec0), 0o600); err != nil {
		t.Fatal(err)
	}
	probeOut := filepath.Join(dir, "probe.ndjson")
	var probeStdout, probeStderr bytes.Buffer
	if code := run([]string{"-input=" + probeIn, "-output=" + probeOut}, strings.NewReader(""), &probeStdout, &probeStderr); code != 0 {
		t.Fatalf("probe failed: code=%d stderr=%s", code, probeStderr.String())
	}
	probeBytes, err := os.ReadFile(probeOut)
	if err != nil {
		t.Fatal(err)
	}
	rec0Size := int64(len(probeBytes))

	const existing = "preexisting-replay-output-must-be-preserved\n"
	partialFirstWant := []byte(existing)
	if !supportsStagedACLVerification() {
		partialFirstWant = nil
	}

	for _, tc := range []struct {
		name       string
		limitBytes int64
		wantBytes  []byte
	}{
		{
			name:       "zero_rlimit_fsize_preserves_existing_file",
			limitBytes: 0,
			wantBytes:  []byte(existing),
		},
		{
			name:       "partial_first_envelope_rlimit_fsize_preserves_existing_file",
			limitBytes: 64,
			wantBytes:  partialFirstWant,
		},
		{
			name:       "second_envelope_rlimit_fsize_rolls_back_to_committed_first_record",
			limitBytes: rec0Size + 64,
			wantBytes:  probeBytes,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			subDir := t.TempDir()
			outPath := filepath.Join(subDir, "out.ndjson")
			if err := os.WriteFile(outPath, []byte(existing), 0o600); err != nil {
				t.Fatal(err)
			}

			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCLIRlimitFSizeHelper$")
			cmd.Env = append(os.Environ(),
				rlimitHelperEnv+"=1",
				"BQ_RLIMIT_INPUT="+inPath,
				"BQ_RLIMIT_OUTPUT="+outPath,
				"BQ_RLIMIT_CHECKPOINT=",
				"BQ_RLIMIT_BYTES="+strconv.FormatInt(tc.limitBytes, 10),
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("RLIMIT_FSIZE helper failed unexpectedly: %v\n%s", err, out)
			}

			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.wantBytes) {
				t.Fatalf("out.ndjson bytes mismatch: got %d bytes (%q), want %d bytes (%q)", len(got), got, len(tc.wantBytes), tc.wantBytes)
			}
			entries, err := os.ReadDir(subDir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), ".bq-replay-tmp-") {
					t.Fatalf("leftover staging temp file %q in %q", entry.Name(), subDir)
				}
			}
		})
	}
}

func TestCLICheckpointResumeAfterRLimitFSize(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "in.ndjson")
	outPath := filepath.Join(dir, "out.ndjson")
	cpPath := filepath.Join(dir, "replay.checkpoint.json")

	pad := strings.Repeat("x", 1024)
	rec0 := quarantineLine(t, "span-zero-"+pad)
	rec1 := quarantineLine(t, "span-one-"+pad)
	rec2 := quarantineLine(t, "span-two-"+pad)
	if err := os.WriteFile(inPath, []byte(rec0+rec1+rec2), 0o600); err != nil {
		t.Fatal(err)
	}

	// Discover the exact serialized output length of rec0 so RLIMIT_FSIZE falls
	// squarely inside rec1's write, forcing a partial short write + EFBIG.
	probeIn := filepath.Join(dir, "probe-in.ndjson")
	if err := os.WriteFile(probeIn, []byte(rec0), 0o600); err != nil {
		t.Fatal(err)
	}
	probeOut := filepath.Join(dir, "probe.ndjson")
	var probeStdout, probeStderr bytes.Buffer
	if code := run([]string{"-input=" + probeIn, "-output=" + probeOut}, strings.NewReader(""), &probeStdout, &probeStderr); code != 0 {
		t.Fatalf("probe failed: code=%d stderr=%s", code, probeStderr.String())
	}
	probeInfo, err := os.Stat(probeOut)
	if err != nil {
		t.Fatal(err)
	}
	fsizeLimit := probeInfo.Size() + 64

	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCLIRlimitFSizeHelper$")
	cmd.Env = append(os.Environ(),
		rlimitHelperEnv+"=1",
		"BQ_RLIMIT_INPUT="+inPath,
		"BQ_RLIMIT_OUTPUT="+outPath,
		"BQ_RLIMIT_CHECKPOINT="+cpPath,
		"BQ_RLIMIT_BYTES="+strconv.FormatInt(fsizeLimit, 10),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("RLIMIT_FSIZE helper failed unexpectedly: %v\n%s", err, out)
	}

	// Partial write during rec1 must have been rolled back immediately so rec0
	// remains intact with no corrupt trailing fragment.
	afterCrash, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(afterCrash)) != probeInfo.Size() {
		t.Fatalf("output size after EFBIG rollback = %d, want %d (rec0 only)", len(afterCrash), probeInfo.Size())
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("resume after RLIMIT_FSIZE failed: code=%d stderr=%s", code, stderr.String())
	}
	resumed, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(resumed), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("resumed line count = %d, want 3", len(lines))
	}
	for i, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Fatalf("line %d is invalid JSON after resume: %q", i, line)
		}
	}
	for i, wantName := range []string{"span-zero-", "span-one-", "span-two-"} {
		if !strings.Contains(lines[i], wantName) {
			t.Fatalf("line %d missing %q", i, wantName)
		}
	}
}

const rlimitFIFOWaitTimeout = 5 * time.Second

func receiveUnixValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) (T, bool) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatalf("channel closed while waiting for %s", what)
		}
		return v, true
	case <-timer.C:
		var zero T
		return zero, false
	}
}

func awaitUnixValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) T {
	t.Helper()
	v, ok := receiveUnixValue(t, ch, timeout, what)
	if !ok {
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
	return v
}

func drainUnixValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) (T, bool) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Errorf("channel closed while waiting for %s during cleanup", what)
			var zero T
			return zero, false
		}
		return v, true
	case <-timer.C:
		t.Errorf("timed out after %v waiting for %s during cleanup", timeout, what)
		var zero T
		return zero, false
	}
}

func TestCLICheckpointFIFOOutputWriteOnly(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "out.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	cpPath := filepath.Join(dir, "replay.checkpoint.json")
	rec0 := quarantineLine(t, "fifo-span-0")

	// Synchronize reader disconnect strictly before sending the first input line:
	// with O_WRONLY, closing the sole reader before Write must trigger EPIPE
	// (exit != 0) without creating/advancing the checkpoint, instead of O_RDWR
	// silently holding the pipe open and discarding unread data on close.
	pr, pw := io.Pipe()
	closePW := sync.OnceFunc(func() { _ = pw.Close() })
	closePR := sync.OnceFunc(func() { _ = pr.Close() })
	readerClosed := make(chan error, 1)
	writeDone := make(chan error, 1)
	runDone := make(chan int, 1)
	readerDrained := false
	writeStarted := false
	writeDrained := false
	runDrained := false
	t.Cleanup(func() {
		closePW()
		closePR()
		if !readerDrained || !runDrained {
			if unblockFD, err := os.OpenFile(fifoPath, os.O_RDWR, 0); err == nil {
				defer func() { _ = unblockFD.Close() }()
			}
		}
		if writeStarted && !writeDrained {
			_, _ = drainUnixValue(t, writeDone, rlimitFIFOWaitTimeout, "input pipe write exit")
		}
		if !readerDrained {
			_, _ = drainUnixValue(t, readerClosed, rlimitFIFOWaitTimeout, "FIFO reader disconnect")
		}
		if !runDrained {
			_, _ = drainUnixValue(t, runDone, rlimitFIFOWaitTimeout, "FIFO broken-pipe run exit")
		}
	})

	go func() {
		rf, err := os.OpenFile(fifoPath, os.O_RDONLY, 0)
		if err != nil {
			readerClosed <- err
			return
		}
		readerClosed <- rf.Close()
	}()

	var errOut bytes.Buffer
	go func() {
		defer closePR()
		var out bytes.Buffer
		code := run([]string{"-input=-", "-output=" + fifoPath, "-checkpoint-file=" + cpPath}, pr, &out, &errOut)
		closePR()
		runDone <- code
	}()

	// drainRunDiagnostic boundedly drains runDone on Part 1 failure paths so
	// stderr is surfaced safely (after the happens-before edge of runDone)
	// while marking runDrained to keep t.Cleanup idempotent.
	drainRunDiagnostic := func() string {
		if runDrained {
			return ""
		}
		closePW()
		closePR()
		if unblockFD, err := os.OpenFile(fifoPath, os.O_RDWR, 0); err == nil {
			defer func() { _ = unblockFD.Close() }()
		}
		code, ok := receiveUnixValue(t, runDone, rlimitFIFOWaitTimeout, "FIFO broken-pipe run exit")
		if !ok {
			return fmt.Sprintf(" (run still active after %v)", rlimitFIFOWaitTimeout)
		}
		runDrained = true
		return fmt.Sprintf(" (run exit=%d stderr=%q)", code, errOut.String())
	}

	func() {
		timer := time.NewTimer(rlimitFIFOWaitTimeout)
		defer timer.Stop()
		select {
		case err, ok := <-readerClosed:
			if !ok {
				t.Fatalf("channel closed while waiting for FIFO reader disconnect%s", drainRunDiagnostic())
			}
			readerDrained = true
			if err != nil {
				t.Fatalf("FIFO reader open/close failed: %v%s", err, drainRunDiagnostic())
			}
		case code, ok := <-runDone:
			if !ok {
				t.Fatal("channel closed while waiting for FIFO broken-pipe run exit")
			}
			runDrained = true
			t.Fatalf("run exited early before FIFO reader disconnected: code=%d stderr=%q", code, errOut.String())
		case <-timer.C:
			t.Fatalf("timed out after %v waiting for FIFO reader disconnect%s", rlimitFIFOWaitTimeout, drainRunDiagnostic())
		}
	}()

	writeStarted = true
	go func() {
		_, err := io.WriteString(pw, rec0)
		closePW()
		writeDone <- err
	}()
	writeErr, ok := receiveUnixValue(t, writeDone, rlimitFIFOWaitTimeout, "writing input pipe")
	if !ok {
		t.Fatalf("timed out after %v waiting for writing input pipe%s", rlimitFIFOWaitTimeout, drainRunDiagnostic())
	}
	writeDrained = true
	if writeErr != nil {
		t.Fatalf("writing input pipe: %v%s", writeErr, drainRunDiagnostic())
	}

	code := awaitUnixValue(t, runDone, rlimitFIFOWaitTimeout, "FIFO broken-pipe run exit")
	runDrained = true
	if code == 0 {
		t.Fatalf("expected non-zero exit when FIFO reader closed before write, got 0 (stderr=%s)", errOut.String())
	}
	if !strings.Contains(strings.ToLower(errOut.String()), "broken pipe") && !strings.Contains(strings.ToLower(errOut.String()), "epipe") {
		t.Fatalf("stderr = %q, want broken pipe error", errOut.String())
	}
	if _, statErr := os.Stat(cpPath); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("checkpoint %q exists or unexpected error after failed FIFO write: %v", cpPath, statErr)
	}

	// Re-run with an active reader draining the FIFO until EOF.
	inPath := filepath.Join(dir, "in.ndjson")
	if err := os.WriteFile(inPath, []byte(rec0), 0o600); err != nil {
		t.Fatal(err)
	}
	type fifoReadResult struct {
		data []byte
		err  error
	}
	// Hold an O_RDWR handle across the run so opening the reader never blocks
	// and closing rw guarantees EOF even if run exits before opening fifoPath.
	rw, err := os.OpenFile(fifoPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("OpenFile(%s, O_RDWR): %v", fifoPath, err)
	}
	closeRW := sync.OnceFunc(func() { _ = rw.Close() })
	readCh := make(chan fifoReadResult, 1)
	readStarted := false
	readDrained := false
	t.Cleanup(func() {
		closeRW()
		if readStarted && !readDrained {
			_, _ = drainUnixValue(t, readCh, rlimitFIFOWaitTimeout, fmt.Sprintf("FIFO %s reader exit", fifoPath))
		}
	})
	rf, err := os.OpenFile(fifoPath, os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("OpenFile(%s, O_RDONLY): %v", fifoPath, err)
	}
	readStarted = true
	go func() {
		closeRF := sync.OnceValue(rf.Close)
		defer func() { _ = closeRF() }()
		data, rerr := io.ReadAll(rf)
		if cerr := closeRF(); rerr == nil {
			rerr = cerr
		}
		readCh <- fifoReadResult{data: data, err: rerr}
	}()

	var out2, err2 bytes.Buffer
	code = run([]string{"-input=" + inPath, "-output=" + fifoPath, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out2, &err2)
	closeRW()
	if code != 0 {
		t.Fatalf("resumed FIFO run failed: code=%d stderr=%s", code, err2.String())
	}
	res := awaitUnixValue(t, readCh, rlimitFIFOWaitTimeout, fmt.Sprintf("FIFO %s reader (stderr=%q)", fifoPath, err2.String()))
	readDrained = true
	if res.err != nil {
		t.Fatalf("reading FIFO output failed: %v", res.err)
	}
	line := strings.TrimSuffix(string(res.data), "\n")
	if !json.Valid([]byte(line)) || !strings.Contains(line, "fifo-span-0") {
		t.Fatalf("unexpected FIFO output: %q", string(res.data))
	}
}

func TestCLICheckpointResumeMode0200Output(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores 0200 read permission restrictions")
	}
	rec0 := quarantineLine(t, "wronly-span-0")
	rec1 := quarantineLine(t, "wronly-span-1")

	t.Run("clean resume succeeds when size matches checkpoint output_bytes", func(t *testing.T) {
		dir := t.TempDir()
		inPath := filepath.Join(dir, "in.ndjson")
		outPath := filepath.Join(dir, "out.ndjson")
		cpPath := filepath.Join(dir, "replay.checkpoint.json")
		t.Cleanup(func() { _ = os.Chmod(outPath, 0o600) })

		if err := os.WriteFile(inPath, []byte(rec0), 0o600); err != nil {
			t.Fatal(err)
		}
		var out1, err1 bytes.Buffer
		if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out1, &err1); code != 0 {
			t.Fatalf("initial run failed: code=%d stderr=%s", code, err1.String())
		}

		if err := os.Chmod(outPath, 0o200); err != nil {
			t.Fatal(err)
		}
		requireMode0200Unreadable(t, outPath)
		if err := os.WriteFile(inPath, []byte(rec0+rec1), 0o600); err != nil {
			t.Fatal(err)
		}
		var out2, err2 bytes.Buffer
		if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out2, &err2); code != 0 {
			t.Fatalf("clean mode 0200 resume failed: code=%d stderr=%s", code, err2.String())
		}

		if err := os.Chmod(outPath, 0o600); err != nil {
			t.Fatal(err)
		}
		finalBytes, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(finalBytes), "\n"), "\n")
		if len(lines) != 2 || !json.Valid([]byte(lines[0])) || !json.Valid([]byte(lines[1])) {
			t.Fatalf("corrupt mode 0200 output after clean resume: %q", string(finalBytes))
		}
		if !strings.Contains(lines[0], "wronly-span-0") || !strings.Contains(lines[1], "wronly-span-1") {
			t.Fatalf("unexpected records after clean mode 0200 resume: %q", string(finalBytes))
		}
	})

	t.Run("fails closed without truncation when extra bytes exist under 0200 and resumes after chmod 0600", func(t *testing.T) {
		dir := t.TempDir()
		inPath := filepath.Join(dir, "in.ndjson")
		outPath := filepath.Join(dir, "out.ndjson")
		cpPath := filepath.Join(dir, "replay.checkpoint.json")
		t.Cleanup(func() { _ = os.Chmod(outPath, 0o600) })

		if err := os.WriteFile(inPath, []byte(rec0), 0o600); err != nil {
			t.Fatal(err)
		}
		var out1, err1 bytes.Buffer
		if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out1, &err1); code != 0 {
			t.Fatalf("initial run failed: code=%d stderr=%s", code, err1.String())
		}

		// Append partial crash fragment beyond checkpoint output_bytes, then enforce mode 0200.
		fCrash, err := os.OpenFile(outPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fCrash.WriteString(`{"signal":"traces","otlp":{"partial":`); err != nil {
			_ = fCrash.Close()
			t.Fatal(err)
		}
		_ = fCrash.Close()
		beforeFail, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outPath, 0o200); err != nil {
			t.Fatal(err)
		}
		requireMode0200Unreadable(t, outPath)

		if err := os.WriteFile(inPath, []byte(rec0+rec1), 0o600); err != nil {
			t.Fatal(err)
		}
		var out2, err2 bytes.Buffer
		if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out2, &err2); code == 0 {
			t.Fatalf("expected non-zero exit when mode 0200 output exceeds checkpoint output_bytes, got 0 (stdout=%s stderr=%s)", out2.String(), err2.String())
		}

		if err := os.Chmod(outPath, 0o600); err != nil {
			t.Fatal(err)
		}
		afterFail, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterFail, beforeFail) {
			t.Fatalf("mode 0200 resume modified output despite failing read check: got %q, want %q", string(afterFail), string(beforeFail))
		}

		// With read permission restored, resume trims the partial fragment and appends rec1.
		var out3, err3 bytes.Buffer
		if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out3, &err3); code != 0 {
			t.Fatalf("resume after restoring read permission failed: code=%d stderr=%s", code, err3.String())
		}
		finalBytes, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(finalBytes), "\n"), "\n")
		if len(lines) != 2 || !json.Valid([]byte(lines[0])) || !json.Valid([]byte(lines[1])) {
			t.Fatalf("corrupt output after restoring read permission and resuming: %q", string(finalBytes))
		}
		if !strings.Contains(lines[0], "wronly-span-0") || !strings.Contains(lines[1], "wronly-span-1") {
			t.Fatalf("unexpected records after restoring read permission and resuming: %q", string(finalBytes))
		}
	})
}
