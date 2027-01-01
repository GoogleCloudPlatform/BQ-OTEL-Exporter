// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package quarantinereplay

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func runOutputFIFOGuarded[T any](t *testing.T, fifoPath string, unblockFlag int, deadline time.Duration, fn func() T) T {
	t.Helper()
	ch := make(chan T, 1)
	go func() {
		ch <- fn()
	}()
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	select {
	case res := <-ch:
		return res
	case <-timer.C:
		// Unblock the opposite end of the FIFO so a blocking open(2) exits
		// promptly rather than stalling until the global test timeout.
		if f, err := os.OpenFile(fifoPath, unblockFlag|unix.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
		drainTimer := time.NewTimer(2 * time.Second)
		defer drainTimer.Stop()
		select {
		case <-ch:
		case <-drainTimer.C:
			t.Errorf("FIFO %q goroutine did not exit within 2s after unblock", fifoPath)
		}
		t.Fatalf("operation on FIFO %q blocked past %v", fifoPath, deadline)
		var zero T
		return zero
	}
}

type hardeningFailingTruncateFile struct {
	*os.File
	truncErr error
}

func (f *hardeningFailingTruncateFile) Truncate(int64) error {
	return f.truncErr
}

func TestNewOutputReaderAtSwappedFIFOFailsFastWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "out.ndjson")
	if err := os.WriteFile(outPath, []byte("{\"signal\":\"spans\"}\n{\"partial"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Open write-only so direct ReadAt fails with EBADF and triggers the
	// named-path reopen inside newOutputReaderAt.
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	defer func() { _ = f.Close() }()

	origFI, err := f.Stat()
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}

	// Swap outPath on disk with a writer-less FIFO.
	if err := os.Remove(outPath); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := unix.Mkfifo(outPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	sink := NewJSONWriterSink(f)
	var usedSeek bool
	readExact := sink.newOutputReaderAt(origFI, true, &usedSeek)

	start := time.Now()
	readErr := runOutputFIFOGuarded(t, outPath, os.O_WRONLY, 500*time.Millisecond, func() error {
		buf := make([]byte, 4)
		return readExact(0, buf)
	})
	if readErr == nil || !errors.Is(readErr, errOutputNotReadable) {
		t.Fatalf("newOutputReaderAt(swapped FIFO) = %v, want errOutputNotReadable", readErr)
	}
	if !strings.Contains(readErr.Error(), "not a regular file") {
		t.Fatalf("newOutputReaderAt(swapped FIFO) error = %q, want non-regular file detail", readErr.Error())
	}
	if elapsed := time.Since(start); elapsed >= 250*time.Millisecond {
		t.Errorf("newOutputReaderAt(swapped FIFO) took %v, want < 250ms", elapsed)
	}
}

func TestTruncateWriterSwappedFIFOFailsFastWithoutBlocking(t *testing.T) {
	t.Run("readerless_fifo", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.ndjson")
		if err := os.WriteFile(outPath, []byte("hello world\n"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatalf("OpenFile: %v", err)
		}
		defer func() { _ = f.Close() }()

		if err := os.Remove(outPath); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		if err := unix.Mkfifo(outPath, 0o600); err != nil {
			t.Fatalf("Mkfifo: %v", err)
		}

		sentinel := errors.New("simulated truncate failure")
		w := &hardeningFailingTruncateFile{File: f, truncErr: sentinel}

		start := time.Now()
		gotErr := runOutputFIFOGuarded(t, outPath, os.O_RDONLY, 500*time.Millisecond, func() error {
			return truncateWriter(w, w, 5)
		})
		if !errors.Is(gotErr, sentinel) {
			t.Fatalf("truncateWriter(swapped FIFO) = %v, want %v", gotErr, sentinel)
		}
		if elapsed := time.Since(start); elapsed >= 250*time.Millisecond {
			t.Errorf("truncateWriter(swapped FIFO) took %v, want < 250ms", elapsed)
		}
	})

	t.Run("fifo_with_active_reader", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.ndjson")
		if err := os.WriteFile(outPath, []byte("hello world\n"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatalf("OpenFile: %v", err)
		}
		defer func() { _ = f.Close() }()

		if err := os.Remove(outPath); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		if err := unix.Mkfifo(outPath, 0o600); err != nil {
			t.Fatalf("Mkfifo: %v", err)
		}
		// Keep a non-blocking reader open so O_WRONLY|O_NONBLOCK succeeds and
		// openOutputWriteOnly must reject the FIFO via fstat IsRegular().
		reader, err := os.OpenFile(outPath, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			t.Fatalf("OpenFile(FIFO reader): %v", err)
		}
		defer func() { _ = reader.Close() }()

		sentinel := errors.New("simulated truncate failure")
		w := &hardeningFailingTruncateFile{File: f, truncErr: sentinel}

		gotErr := runOutputFIFOGuarded(t, outPath, os.O_RDONLY, 500*time.Millisecond, func() error {
			return truncateWriter(w, w, 5)
		})
		if !errors.Is(gotErr, sentinel) {
			t.Fatalf("truncateWriter(FIFO with reader) = %v, want %v", gotErr, sentinel)
		}
	})
}

func TestOutputReopenFollowsSymlinkToRegularFile(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real-out.ndjson")
	linkPath := filepath.Join(dir, "link-out.ndjson")
	initial := "{\"signal\":\"spans\"}\n{\"partial"
	if err := os.WriteFile(realPath, []byte(initial), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	// Open the symlink write-only so newOutputReaderAt must reopen linkPath.
	f, err := os.OpenFile(linkPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("OpenFile(symlink): %v", err)
	}
	defer func() { _ = f.Close() }()

	origFI, err := f.Stat()
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}

	// 1. newOutputReaderAt must follow the symlink to the regular file.
	sink := NewJSONWriterSink(f)
	var usedSeek bool
	readExact := sink.newOutputReaderAt(origFI, true, &usedSeek)
	buf := make([]byte, len(initial))
	if err := readExact(0, buf); err != nil {
		t.Fatalf("newOutputReaderAt(symlink) failed: %v", err)
	}
	if string(buf) != initial {
		t.Fatalf("newOutputReaderAt(symlink) = %q, want %q", string(buf), initial)
	}

	// 2. TruncateIncompleteTrailingLine must repair the symlinked output.
	if err := sink.TruncateIncompleteTrailingLine(); err != nil {
		t.Fatalf("TruncateIncompleteTrailingLine(symlink) failed: %v", err)
	}
	repaired, err := os.ReadFile(realPath)
	if err != nil {
		t.Fatalf("ReadFile(realPath) after tail repair: %v", err)
	}
	if string(repaired) != "{\"signal\":\"spans\"}\n" {
		t.Fatalf("realPath after tail repair = %q, want %q", string(repaired), "{\"signal\":\"spans\"}\n")
	}

	// 3. truncateWriter fallback reopen must follow the symlink to truncate.
	w := &hardeningFailingTruncateFile{File: f, truncErr: errors.New("simulated EACCES")}
	if err := truncateWriter(w, w, 10); err != nil {
		t.Fatalf("truncateWriter(symlink) failed: %v", err)
	}
	gotBytes, err := os.ReadFile(realPath)
	if err != nil {
		t.Fatalf("ReadFile(realPath): %v", err)
	}
	if len(gotBytes) != 10 {
		t.Fatalf("realPath size after truncateWriter(symlink) = %d, want 10", len(gotBytes))
	}
}

func assertFileDescriptorBlocking(t *testing.T, f *os.File, label string) {
	t.Helper()
	rawConn, err := f.SyscallConn()
	if err != nil {
		t.Fatalf("%s: SyscallConn: %v", label, err)
	}
	var flags int
	var fcntlErr error
	if err := rawConn.Control(func(fd uintptr) {
		flags, fcntlErr = unix.FcntlInt(fd, unix.F_GETFL, 0)
	}); err != nil {
		t.Fatalf("%s: rawConn.Control: %v", label, err)
	}
	if fcntlErr != nil {
		t.Fatalf("%s: F_GETFL: %v", label, fcntlErr)
	}
	if flags&unix.O_NONBLOCK != 0 {
		t.Fatalf("%s: returned file descriptor still has O_NONBLOCK set (flags=%#x)", label, flags)
	}
}

func TestOpenOutputRegularClearsNonblockFlag(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real-out.ndjson")
	linkPath := filepath.Join(dir, "link-out.ndjson")
	if err := os.WriteFile(realPath, []byte("{\"signal\":\"spans\"}\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	for _, tc := range []struct {
		name string
		path string
		open func(string) (*os.File, os.FileInfo, error)
	}{
		{name: "readonly_regular", path: realPath, open: openOutputReadOnly},
		{name: "writeonly_regular", path: realPath, open: openOutputWriteOnly},
		{name: "readonly_symlink", path: linkPath, open: openOutputReadOnly},
		{name: "writeonly_symlink", path: linkPath, open: openOutputWriteOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, fi, err := tc.open(tc.path)
			if err != nil {
				t.Fatalf("open(%s) failed: %v", tc.name, err)
			}
			defer func() { _ = f.Close() }()
			if !fi.Mode().IsRegular() {
				t.Fatalf("open(%s) mode = %s, want regular file", tc.name, fi.Mode())
			}
			assertFileDescriptorBlocking(t, f, tc.name)
		})
	}
}
