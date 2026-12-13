// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/quarantinereplay"
)

func TestDeferredTruncateFileUnixStagingFallbacksAndHardLinks(t *testing.T) {
	makeTraces := func(name string) ptrace.Traces {
		td := ptrace.NewTraces()
		sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetName(name)
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
		return td
	}

	t.Run("create_temp_errno_fall_back_in_place", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "erofs", err: syscall.EROFS},
			{name: "enametoolong", err: syscall.ENAMETOOLONG},
			{name: "enospc", err: syscall.ENOSPC},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				outPath := filepath.Join(dir, "out.jsonl")
				if err := os.WriteFile(outPath, bytes.Repeat([]byte("stale\n"), 10), 0o600); err != nil {
					t.Fatal(err)
				}
				origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				w := newDeferredTruncateFile(origFile)
				t.Cleanup(func() { _ = w.Close() })

				origCreate := createTempOutput
				t.Cleanup(func() { createTempOutput = origCreate })
				createTempOutput = func(string, string) (outputFile, error) {
					return nil, tc.err
				}

				if _, err := w.Write([]byte("ok\n")); err != nil {
					t.Fatalf("Write() = %v, want nil fallback on %v", err, tc.err)
				}
				if err := w.Close(); err != nil {
					t.Fatalf("Close() = %v", err)
				}
				got, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatal(err)
				}
				if want := "ok\n"; string(got) != want {
					t.Fatalf("out.jsonl = %q, want %q", got, want)
				}
			})
		}
	})

	t.Run("rename_fallback_errnos_clean_temp_and_fall_back_in_place", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "ebusy_bind_mount", err: syscall.EBUSY},
			{name: "erofs", err: syscall.EROFS},
			{name: "exdev", err: syscall.EXDEV},
			{name: "enotsup", err: syscall.ENOTSUP},
			{name: "einval", err: syscall.EINVAL},
			{name: "enosys", err: syscall.ENOSYS},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				outPath := filepath.Join(dir, "out.jsonl")
				if err := os.WriteFile(outPath, bytes.Repeat([]byte("old-bind-mount\n"), 8), 0o600); err != nil {
					t.Fatal(err)
				}
				origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				w := newDeferredTruncateFile(origFile)
				t.Cleanup(func() { _ = w.Close() })

				origRename := renameStagedOutput
				origRemove := removeStagedOutput
				t.Cleanup(func() {
					renameStagedOutput = origRename
					removeStagedOutput = origRemove
				})
				removed := ""
				removeStagedOutput = func(p string) error {
					removed = p
					return os.Remove(p)
				}
				renameStagedOutput = func(string, string) error {
					return tc.err
				}

				if _, err := w.Write([]byte("fallback\n")); err != nil {
					t.Fatalf("Write() = %v, want nil fallback on %v", err, tc.err)
				}
				if err := w.Close(); err != nil {
					t.Fatalf("Close() = %v", err)
				}
				if removed == "" {
					t.Fatal("expected staged temp file removal on rename fallback")
				}
				if _, serr := os.Stat(removed); !errors.Is(serr, os.ErrNotExist) {
					t.Fatalf("staged temp %q still exists: %v", removed, serr)
				}
				got, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatal(err)
				}
				if want := "fallback\n"; string(got) != want {
					t.Fatalf("out.jsonl = %q, want %q", got, want)
				}
			})
		}
	})

	t.Run("tmp_write_error_does_not_fall_back_or_clobber_existing", func(t *testing.T) {
		const orig = "preexisting-must-survive-staged-write-err\n"
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "efbig", err: syscall.EFBIG},
			{name: "enospc", err: syscall.ENOSPC},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				outPath := filepath.Join(dir, "out.jsonl")
				if err := os.WriteFile(outPath, []byte(orig), 0o600); err != nil {
					t.Fatal(err)
				}
				origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				w := newDeferredTruncateFile(origFile)
				t.Cleanup(func() { _ = w.Close() })

				tmpFake := &fakeOutputFile{
					name:       filepath.Join(dir, "staged.tmp"),
					writeShort: 8,
					writeErr:   tc.err,
				}
				origCreate := createTempOutput
				origRemove := removeStagedOutput
				t.Cleanup(func() {
					createTempOutput = origCreate
					removeStagedOutput = origRemove
				})
				createTempOutput = func(string, string) (outputFile, error) {
					return tmpFake, nil
				}
				removed := ""
				removeStagedOutput = func(p string) error {
					removed = p
					return nil
				}

				sink := quarantinereplay.NewJSONWriterSink(w)
				err = sink.ExportTraces(t.Context(), makeTraces("staged-fail"))
				if !errors.Is(err, tc.err) {
					t.Fatalf("ExportTraces() = %v, want %v", err, tc.err)
				}
				if strings.Contains(err.Error(), "rollback") {
					t.Fatalf("ExportTraces() = %v, unexpected rollback error", err)
				}
				if removed != tmpFake.name || tmpFake.closeCalls != 1 {
					t.Fatalf("cleanup got removed=%q closeCalls=%d, want %q and 1", removed, tmpFake.closeCalls, tmpFake.name)
				}
				if cerr := w.Close(); cerr != nil {
					t.Fatalf("Close() = %v, want nil", cerr)
				}
				got, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != orig {
					t.Fatalf("out.jsonl = %q, want %q", got, orig)
				}
			})
		}
	})

	t.Run("hardlink_output_skips_staging_to_preserve_shared_inode", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		linkPath := filepath.Join(dir, "hardlink.jsonl")
		if err := os.WriteFile(outPath, []byte("older-longer-shared-inode\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(outPath, linkPath); err != nil {
			t.Skipf("os.Link unavailable: %v", err)
		}
		origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(origFile)
		t.Cleanup(func() { _ = w.Close() })

		origCreate := createTempOutput
		t.Cleanup(func() { createTempOutput = origCreate })
		createCalled := false
		createTempOutput = func(dir, pattern string) (outputFile, error) {
			createCalled = true
			return os.CreateTemp(dir, pattern)
		}

		if _, err := w.Write([]byte("shared\n")); err != nil {
			t.Fatalf("Write() = %v, want nil", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close() = %v", err)
		}
		if createCalled {
			t.Fatal("createTempOutput called on hard-linked output file")
		}
		gotLink, err := os.ReadFile(linkPath)
		if err != nil {
			t.Fatal(err)
		}
		if want := "shared\n"; string(gotLink) != want {
			t.Fatalf("hardlink.jsonl = %q, want %q", gotLink, want)
		}
	})

	t.Run("chown_staging_file_preserves_gid_best_effort", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(origFile)
		t.Cleanup(func() { _ = w.Close() })

		fi, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			t.Skip("Stat_t unavailable")
		}

		var chownSpy *chownTempSpy
		origCreate := createTempOutput
		t.Cleanup(func() { createTempOutput = origCreate })
		createTempOutput = func(d, pattern string) (outputFile, error) {
			tf, cerr := os.CreateTemp(d, pattern)
			if cerr != nil {
				return nil, cerr
			}
			chownSpy = &chownTempSpy{File: tf}
			return chownSpy, nil
		}

		if _, err := w.Write([]byte("new\n")); err != nil {
			t.Fatalf("Write() = %v", err)
		}
		if chownSpy == nil || !chownSpy.called {
			t.Fatal("expected Chown to be invoked during staging")
		}
		if gotUID, wantUID := chownSpy.uid, -1; gotUID != wantUID {
			t.Fatalf("Chown uid = %d, want %d", gotUID, wantUID)
		}
		if gotGID, wantGID := chownSpy.gid, int(st.Gid); gotGID != wantGID {
			t.Fatalf("Chown gid = %d, want %d", gotGID, wantGID)
		}
	})
}

type chownTempSpy struct {
	*os.File
	called bool
	uid    int
	gid    int
}

func (f *chownTempSpy) Chown(uid, gid int) error {
	f.called = true
	f.uid = uid
	f.gid = gid
	return f.File.Chown(uid, gid)
}
