// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench"
	"golang.org/x/sys/unix"
)

const testbenchWaitTimeout = 2 * time.Second

type fifoReadResult struct {
	data []byte
	err  error
}

func awaitTestbenchValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) (T, bool) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		return v, ok
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
		var zero T
		return zero, false
	}
}

func drainTestbenchValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case _, ok := <-ch:
		if !ok {
			t.Errorf("channel closed while waiting for %s during cleanup", what)
		}
	case <-timer.C:
		t.Errorf("timed out after %v waiting for %s during cleanup", timeout, what)
	}
}

func startFIFOReader(t *testing.T, fifoPath string) (closeWriter func(), read func(what string) fifoReadResult) {
	t.Helper()
	// Hold an O_RDWR handle across the run so opening the
	// reader never blocks and closing rw guarantees EOF.
	rw, err := os.OpenFile(fifoPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("OpenFile(%s, O_RDWR): %v", fifoPath, err)
	}
	closeRW := sync.OnceFunc(func() {
		_ = rw.Close()
	})

	readCh := make(chan fifoReadResult, 1)
	readStarted := false
	readDrained := false
	t.Cleanup(func() {
		closeRW()
		if readStarted && !readDrained {
			drainTestbenchValue(t, readCh, testbenchWaitTimeout, fmt.Sprintf("FIFO %s reader exit", fifoPath))
		}
	})

	rf, err := os.Open(fifoPath)
	if err != nil {
		t.Fatalf("Open(%s): %v", fifoPath, err)
	}
	readStarted = true
	go func() {
		closeRF := sync.OnceValue(rf.Close)
		defer func() { _ = closeRF() }()
		b, readErr := io.ReadAll(rf)
		if cerr := closeRF(); readErr == nil {
			readErr = cerr
		}
		readCh <- fifoReadResult{data: b, err: readErr}
	}()

	return closeRW, func(what string) fifoReadResult {
		t.Helper()
		res, ok := awaitTestbenchValue(t, readCh, testbenchWaitTimeout, what)
		readDrained = true
		if !ok {
			t.Fatalf("channel closed while waiting for %s", what)
		}
		return res
	}
}

func readOnlyLexicalParentSkipReason(euid int) string {
	if euid == 0 {
		return "root ignores 0500 directory write permission restrictions; read-only lexical parent enforcement requires non-root euid"
	}
	return ""
}

func TestReadOnlyLexicalParentSkipReason(t *testing.T) {
	if got := readOnlyLexicalParentSkipReason(0); !strings.Contains(got, "0500") || !strings.Contains(got, "root") {
		t.Fatalf("readOnlyLexicalParentSkipReason(0) = %q, want non-empty root skip reason", got)
	}
	if got := readOnlyLexicalParentSkipReason(1000); got != "" {
		t.Fatalf("readOnlyLexicalParentSkipReason(1000) = %q, want empty", got)
	}
}

func TestCLIJSONOutAtomicOverwriteAndPermissionsUnix(t *testing.T) {
	runSymlinkedParentDotDotCase := func(t *testing.T, readOnlyParent bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()

		tmpDir := t.TempDir()
		parentA := filepath.Join(tmpDir, "a")
		if err := os.MkdirAll(parentA, 0o755); err != nil {
			t.Fatalf("MkdirAll(%s): %v", parentA, err)
		}
		realDir := filepath.Join(tmpDir, "real")
		realSubDir := filepath.Join(realDir, "sub")
		if err := os.MkdirAll(realSubDir, 0o755); err != nil {
			t.Fatalf("MkdirAll(%s): %v", realSubDir, err)
		}
		currentLink := filepath.Join(parentA, "current")
		if err := os.Symlink(realSubDir, currentLink); err != nil {
			t.Fatalf("os.Symlink(%s, %s): %v", realSubDir, currentLink, err)
		}
		if readOnlyParent {
			if err := os.Chmod(parentA, 0o500); err != nil {
				t.Fatalf("Chmod(%s, 0500): %v", parentA, err)
			}
			t.Cleanup(func() {
				_ = os.Chmod(parentA, 0o755)
			})
			// Confirm directory write denial is actually enforced before
			// asserting that lexical parentA/report.json would fail.
			if probe, probeErr := os.CreateTemp(parentA, ".ro-probe-*"); probeErr == nil {
				probeName := probe.Name()
				_ = probe.Close()
				_ = os.Remove(probeName)
				t.Skipf("environment permits writing into 0500 directory %q; skipping read-only lexical parent enforcement check", parentA)
			}
		}

		// Preserve "current/.." so filepath.Join/Clean does not
		// collapse it lexically.
		outPath := currentLink + string(filepath.Separator) + ".." + string(filepath.Separator) + "report.json"

		var stdout, stderr bytes.Buffer
		if err := run(ctx, []string{
			"-mode=bqfake",
			"-signals=traces",
			"-duration=50ms",
			"-batch-size=10",
			"-workers=1",
			"-stream-pool-size=1",
			"-format=json",
			"-json-out=" + outPath,
		}, &stdout, &stderr); err != nil {
			t.Fatalf("run(-json-out=%s) unexpected error: %v (stderr: %s)", outPath, err, stderr.String())
		}

		targetPath := filepath.Join(realDir, "report.json")
		info, err := os.Lstat(targetPath)
		if err != nil {
			t.Fatalf("Lstat(%s): %v", targetPath, err)
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("%s mode = %v, want regular file", targetPath, info.Mode())
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s mode = %o, want 0600", targetPath, perm)
		}
		raw, err := os.ReadFile(targetPath)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", targetPath, err)
		}
		var report testbench.BenchmarkReport
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatalf("unmarshaling %s: %v", targetPath, err)
		}
		if len(report.Results) != 1 {
			t.Fatalf("len(report.Results) = %d, want 1", len(report.Results))
		}
		if _, err := os.Lstat(filepath.Join(parentA, "report.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("os.Lstat(%q) err = %v, want os.ErrNotExist", filepath.Join(parentA, "report.json"), err)
		}
		if leftovers, err := leftoverTempFiles(realDir); err != nil {
			t.Fatalf("leftoverTempFiles(%q): %v", realDir, err)
		} else if len(leftovers) > 0 {
			t.Errorf("leftoverTempFiles(%q) = %v, want none", realDir, leftovers)
		}
		if leftovers, err := leftoverTempFiles(parentA); err != nil {
			t.Fatalf("leftoverTempFiles(%q): %v", parentA, err)
		} else if len(leftovers) > 0 {
			t.Errorf("leftoverTempFiles(%q) = %v, want none", parentA, leftovers)
		}
	}

	t.Run("symlinked_parent_dotdot_resolves_through_kernel", func(t *testing.T) {
		runSymlinkedParentDotDotCase(t, false)
		t.Run("read_only_lexical_parent_0500", func(t *testing.T) {
			if reason := readOnlyLexicalParentSkipReason(os.Geteuid()); reason != "" {
				t.Skip(reason)
			}
			runSymlinkedParentDotDotCase(t, true)
		})
	})

	t.Run("error_paths_leave_no_temp_files/unwritable_parent", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores 0555 directory write permission restrictions")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()

		tmpDir := t.TempDir()
		roDir := filepath.Join(tmpDir, "readonly")
		if err := os.Mkdir(roDir, 0o755); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
		if err := os.Chmod(roDir, 0o555); err != nil {
			t.Fatalf("Chmod(0555): %v", err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(roDir, 0o755)
		})
		var stdout, stderr bytes.Buffer
		code := runArgs(ctx, []string{
			"-mode=bqfake",
			"-duration=10ms",
			"-batch-size=1",
			"-workers=1",
			"-json-out=" + filepath.Join(roDir, "report.json"),
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("runArgs() = %d, want 1 (stderr=%q)", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "writing --json-out") {
			t.Errorf("stderr = %q, want writing --json-out error", stderr.String())
		}
		if leftovers, err := leftoverTempFiles(roDir); err != nil {
			t.Fatalf("leftoverTempFiles(%q): %v", roDir, err)
		} else if len(leftovers) > 0 {
			t.Errorf("leftoverTempFiles(%q) = %v, want none", roDir, leftovers)
		}
	})

	t.Run("non_regular_targets_write_without_replacing_target", func(t *testing.T) {
		t.Run("dev_null", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()

			var stdout, stderr bytes.Buffer
			if err := run(ctx, []string{
				"-mode=bqfake",
				"-signals=traces",
				"-duration=50ms",
				"-batch-size=10",
				"-workers=1",
				"-stream-pool-size=1",
				"-format=json",
				"-json-out=/dev/null",
			}, &stdout, &stderr); err != nil {
				t.Fatalf("run(-json-out=/dev/null) unexpected error: %v (stderr: %s)", err, stderr.String())
			}
			info, err := os.Stat("/dev/null")
			if err != nil {
				t.Fatalf("Stat(/dev/null): %v", err)
			}
			if info.Mode().IsRegular() {
				t.Fatalf("/dev/null became a regular file")
			}
		})

		t.Run("named_pipe", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()

			tmpDir := t.TempDir()
			fifoPath := filepath.Join(tmpDir, "report.fifo")
			if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
				t.Fatalf("Mkfifo(%s): %v", fifoPath, err)
			}

			closeRW, readFIFO := startFIFOReader(t, fifoPath)

			var stdout, stderr bytes.Buffer
			runErr := run(ctx, []string{
				"-mode=bqfake",
				"-signals=traces",
				"-duration=50ms",
				"-batch-size=10",
				"-workers=1",
				"-stream-pool-size=1",
				"-format=json",
				"-json-out=" + fifoPath,
			}, &stdout, &stderr)
			closeRW()

			res := readFIFO(fmt.Sprintf("FIFO %s reader (stderr=%q)", fifoPath, stderr.String()))
			if runErr != nil {
				t.Fatalf("run(-json-out=%s) unexpected error: %v (stderr: %s)", fifoPath, runErr, stderr.String())
			}

			info, err := os.Lstat(fifoPath)
			if err != nil {
				t.Fatalf("Lstat(%s): %v", fifoPath, err)
			}
			if info.Mode()&os.ModeNamedPipe == 0 {
				t.Fatalf("%s mode = %v, want named pipe", fifoPath, info.Mode())
			}

			if res.err != nil {
				t.Fatalf("reading FIFO %s: %v", fifoPath, res.err)
			}
			var report testbench.BenchmarkReport
			if err := json.Unmarshal(res.data, &report); err != nil {
				t.Fatalf("unmarshaling FIFO JSON: %v", err)
			}
			if len(report.Results) != 1 {
				t.Fatalf("len(report.Results) = %d, want 1", len(report.Results))
			}
			if leftovers, err := leftoverTempFiles(tmpDir); err != nil {
				t.Fatalf("leftoverTempFiles(%q): %v", tmpDir, err)
			} else if len(leftovers) > 0 {
				t.Errorf("leftoverTempFiles(%q) = %v, want none", tmpDir, leftovers)
			}
		})

		t.Run("named_pipe_failed_run_does_not_hang", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()

			tmpDir := t.TempDir()
			fifoPath := filepath.Join(tmpDir, "report.fifo")
			if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
				t.Fatalf("Mkfifo(%s): %v", fifoPath, err)
			}

			closeRW, readFIFO := startFIFOReader(t, fifoPath)

			var stdout, stderr bytes.Buffer
			code := runArgs(ctx, []string{
				"-mode=bqfake",
				"-signals=traces",
				"-simulate-ack-delay=200ms",
				"-call-timeout=40ms",
				"-duration=350ms",
				"-batch-size=10",
				"-workers=1",
				"-stream-pool-size=1",
				"-format=json",
				"-json-out=" + fifoPath,
			}, &stdout, &stderr)
			closeRW()

			res := readFIFO(fmt.Sprintf("FIFO %s reader after failed run (stderr=%q)", fifoPath, stderr.String()))
			if code != 1 {
				t.Fatalf("runArgs() = %d, want 1 (stderr=%q)", code, stderr.String())
			}
			if res.err != nil {
				t.Fatalf("reading FIFO %s: %v", fifoPath, res.err)
			}
			var report testbench.BenchmarkReport
			if err := json.Unmarshal(res.data, &report); err != nil {
				t.Fatalf("unmarshaling failed-run FIFO JSON: %v", err)
			}
			if len(report.Results) != 1 || report.Results[0].BatchesFailed <= 0 {
				t.Fatalf("unexpected failed-run FIFO report results: %+v", report.Results)
			}
			info, err := os.Lstat(fifoPath)
			if err != nil {
				t.Fatalf("Lstat(%s): %v", fifoPath, err)
			}
			if info.Mode()&os.ModeNamedPipe == 0 {
				t.Fatalf("%s mode = %v, want named pipe", fifoPath, info.Mode())
			}
			if leftovers, err := leftoverTempFiles(tmpDir); err != nil {
				t.Fatalf("leftoverTempFiles(%q): %v", tmpDir, err)
			} else if len(leftovers) > 0 {
				t.Errorf("leftoverTempFiles(%q) = %v, want none", tmpDir, leftovers)
			}
		})

		t.Run("named_pipe_early_failure_does_not_hang", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()

			tmpDir := t.TempDir()
			fifoPath := filepath.Join(tmpDir, "report.fifo")
			if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
				t.Fatalf("Mkfifo(%s): %v", fifoPath, err)
			}

			closeRW, readFIFO := startFIFOReader(t, fifoPath)

			var stdout, stderr bytes.Buffer
			code := runArgs(ctx, []string{
				"-format=bogus",
				"-json-out=" + fifoPath,
			}, &stdout, &stderr)
			closeRW()

			res := readFIFO(fmt.Sprintf("FIFO %s reader after early failure (stderr=%q)", fifoPath, stderr.String()))
			if code != 2 {
				t.Fatalf("runArgs() = %d, want 2 (stderr=%q)", code, stderr.String())
			}
			if res.err != nil {
				t.Fatalf("reading FIFO %s: %v", fifoPath, res.err)
			}
			if len(res.data) != 0 {
				t.Fatalf("early failure wrote %d unexpected bytes to FIFO", len(res.data))
			}
		})

		t.Run("named_pipe_cleanup_drains_unread_reader", func(t *testing.T) {
			tmpDir := t.TempDir()
			fifoPath := filepath.Join(tmpDir, "report.fifo")
			if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
				t.Fatalf("Mkfifo(%s): %v", fifoPath, err)
			}

			_, _ = startFIFOReader(t, fifoPath)
		})
	})
}
