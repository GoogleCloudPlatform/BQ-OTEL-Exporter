// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"golang.org/x/sys/unix"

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
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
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
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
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

				var tmpSpy *spyTempFile
				var stagedPath string
				origCreate := createTempOutput
				origRemove := removeStagedOutput
				t.Cleanup(func() {
					createTempOutput = origCreate
					removeStagedOutput = origRemove
				})
				createTempOutput = func(d, pattern string) (outputFile, error) {
					tf, cerr := os.CreateTemp(d, pattern)
					if cerr != nil {
						return nil, cerr
					}
					stagedPath = tf.Name()
					tmpSpy = &spyTempFile{
						File:       tf,
						writeShort: 8,
						writeErr:   tc.err,
					}
					return tmpSpy, nil
				}
				removed := ""
				removeStagedOutput = func(p string) error {
					removed = p
					return os.Remove(p)
				}

				sink := quarantinereplay.NewJSONWriterSink(w)
				err = sink.ExportTraces(t.Context(), makeTraces("staged-fail"))
				if !errors.Is(err, tc.err) {
					t.Fatalf("ExportTraces() = %v, want %v", err, tc.err)
				}
				if strings.Contains(err.Error(), "rollback") {
					t.Fatalf("ExportTraces() = %v, unexpected rollback error", err)
				}
				if tmpSpy == nil || removed != stagedPath || tmpSpy.closeCalls != 1 {
					t.Fatalf("cleanup got removed=%q tmpSpy=%v, want %q and closeCalls=1", removed, tmpSpy, stagedPath)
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

	t.Run("chown_matches_differing_uid_and_gid", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte("old-longer-content\n"), 0o600); err != nil {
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
			chownSpy = &chownTempSpy{
				File:       tf,
				initialUID: st.Uid + 1,
				initialGID: st.Gid + 1,
				applyChown: true,
			}
			return chownSpy, nil
		}

		if _, err := w.Write([]byte("new\n")); err != nil {
			t.Fatalf("Write() = %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close() = %v", err)
		}
		if chownSpy == nil || !chownSpy.called {
			t.Fatal("expected Chown to be invoked when uid/gid differed")
		}
		if gotUID, wantUID := chownSpy.uid, int(st.Uid); gotUID != wantUID {
			t.Fatalf("Chown uid = %d, want %d", gotUID, wantUID)
		}
		if gotGID, wantGID := chownSpy.gid, int(st.Gid); gotGID != wantGID {
			t.Fatalf("Chown gid = %d, want %d", gotGID, wantGID)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if want := "new\n"; string(got) != want {
			t.Fatalf("out.jsonl = %q, want %q", got, want)
		}
	})

	t.Run("chown_failure_falls_back_in_place_without_chmod_or_rename", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		for _, tc := range []struct {
			name     string
			uidDelta uint32
			gidDelta uint32
			chownErr error
			nilStat  bool
		}{
			{name: "gid_chown_eperm", gidDelta: 1, chownErr: syscall.EPERM},
			{name: "uid_chown_eperm", uidDelta: 1, chownErr: syscall.EPERM},
			{name: "uid_chown_einval_unmapped_id", uidDelta: 1, chownErr: syscall.EINVAL},
			{name: "chown_noop_leaves_mismatch", uidDelta: 1, gidDelta: 1},
			{name: "missing_stat_t", nilStat: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				outPath := filepath.Join(dir, "out.jsonl")
				if err := os.WriteFile(outPath, []byte("older-longer-content\n"), 0o600); err != nil {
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
				var stagedPath string
				var removedPath string
				renameCalled := false

				origCreate := createTempOutput
				origRemove := removeStagedOutput
				origRename := renameStagedOutput
				t.Cleanup(func() {
					createTempOutput = origCreate
					removeStagedOutput = origRemove
					renameStagedOutput = origRename
				})
				createTempOutput = func(d, pattern string) (outputFile, error) {
					tf, cerr := os.CreateTemp(d, pattern)
					if cerr != nil {
						return nil, cerr
					}
					stagedPath = tf.Name()
					chownSpy = &chownTempSpy{
						File:       tf,
						initialUID: st.Uid + tc.uidDelta,
						initialGID: st.Gid + tc.gidDelta,
						chownErr:   tc.chownErr,
						nilStatSys: tc.nilStat,
					}
					return chownSpy, nil
				}
				removeStagedOutput = func(p string) error {
					removedPath = p
					return os.Remove(p)
				}
				renameStagedOutput = func(oldPath, newPath string) error {
					renameCalled = true
					return os.Rename(oldPath, newPath)
				}

				if _, err := w.Write([]byte("fallback\n")); err != nil {
					t.Fatalf("Write() = %v, want nil fallback", err)
				}
				if err := w.Close(); err != nil {
					t.Fatalf("Close() = %v", err)
				}
				if chownSpy == nil {
					t.Fatal("expected temp file creation attempt")
				}
				if chownSpy.chmodCalls != 0 {
					t.Fatalf("Chmod calls = %d, want 0 when ownership fails", chownSpy.chmodCalls)
				}
				if chownSpy.writeCalls != 0 {
					t.Fatalf("staged Write calls = %d, want 0 when ownership fails", chownSpy.writeCalls)
				}
				if renameCalled {
					t.Fatal("renameStagedOutput called despite ownership failure")
				}
				if removedPath != stagedPath {
					t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
				}
				if _, serr := os.Stat(stagedPath); !errors.Is(serr, os.ErrNotExist) {
					t.Fatalf("staged temp %q still exists: %v", stagedPath, serr)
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

	t.Run("chown_staging_file_direct_unit_checks", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "target.jsonl")
		if err := os.WriteFile(outPath, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		targetFI, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		targetSt, ok := targetFI.Sys().(*syscall.Stat_t)
		if !ok {
			t.Skip("Stat_t unavailable")
		}
		tf, err := os.CreateTemp(dir, ".chown-unit-*")
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = tf.Close()
			_ = os.Remove(tf.Name())
		}()

		if ok, err := chownStagingFile(nil, targetFI); ok || err != nil {
			t.Fatalf("chownStagingFile(nil, targetFI) = (%v, %v), want (false, nil)", ok, err)
		}
		if ok, err := chownStagingFile(tf, nil); ok || err != nil {
			t.Fatalf("chownStagingFile(tf, nil) = (%v, %v), want (false, nil)", ok, err)
		}
		if ok, err := chownStagingFile(tf, targetFI); !ok || err != nil {
			t.Fatalf("chownStagingFile matching real temp file = (%v, %v), want (true, nil)", ok, err)
		}
		noChown := &noChownOutputFile{
			name: tf.Name(),
			statFI: statOverrideFileInfo{
				FileInfo: targetFI,
				sys: &syscall.Stat_t{
					Uid: targetSt.Uid + 1,
					Gid: targetSt.Gid,
				},
			},
		}
		if ok, err := chownStagingFile(noChown, targetFI); ok || err != nil {
			t.Fatalf("chownStagingFile without Chown method on mismatch = (%v, %v), want (false, nil)", ok, err)
		}
		statErrFile := &chownTempSpy{
			File:       tf,
			initialUID: targetSt.Uid + 1,
			initialGID: targetSt.Gid,
			statErr:    syscall.EIO,
			statErrAt:  1,
		}
		if ok, err := chownStagingFile(statErrFile, targetFI); ok || !errors.Is(err, syscall.EIO) {
			t.Fatalf("chownStagingFile first Stat EIO = (%v, %v), want (false, EIO)", ok, err)
		}
		postChownStatErrFile := &chownTempSpy{
			File:       tf,
			initialUID: targetSt.Uid + 1,
			initialGID: targetSt.Gid,
			applyChown: true,
			statErr:    syscall.EIO,
			statErrAt:  2,
		}
		if ok, err := chownStagingFile(postChownStatErrFile, targetFI); ok || !errors.Is(err, syscall.EIO) {
			t.Fatalf("chownStagingFile post-Chown Stat EIO = (%v, %v), want (false, EIO)", ok, err)
		}
		chownEpermFile := &chownTempSpy{
			File:       tf,
			initialUID: targetSt.Uid + 1,
			initialGID: targetSt.Gid,
			chownErr:   syscall.EPERM,
		}
		if ok, err := chownStagingFile(chownEpermFile, targetFI); ok || err != nil {
			t.Fatalf("chownStagingFile Chown EPERM = (%v, %v), want (false, nil)", ok, err)
		}
		chownEnotsupFile := &chownTempSpy{
			File:       tf,
			initialUID: targetSt.Uid + 1,
			initialGID: targetSt.Gid,
			chownErr:   syscall.ENOTSUP,
		}
		if ok, err := chownStagingFile(chownEnotsupFile, targetFI); ok || err != nil {
			t.Fatalf("chownStagingFile Chown ENOTSUP = (%v, %v), want (false, nil)", ok, err)
		}
		chownEinvalFile := &chownTempSpy{
			File:       tf,
			initialUID: targetSt.Uid + 1,
			initialGID: targetSt.Gid,
			chownErr:   syscall.EINVAL,
		}
		if ok, err := chownStagingFile(chownEinvalFile, targetFI); ok || err != nil {
			t.Fatalf("chownStagingFile Chown EINVAL = (%v, %v), want (false, nil)", ok, err)
		}
		chownEioFile := &chownTempSpy{
			File:       tf,
			initialUID: targetSt.Uid + 1,
			initialGID: targetSt.Gid,
			chownErr:   syscall.EIO,
		}
		if ok, err := chownStagingFile(chownEioFile, targetFI); ok || !errors.Is(err, syscall.EIO) {
			t.Fatalf("chownStagingFile Chown EIO = (%v, %v), want (false, EIO)", ok, err)
		}
	})

	t.Run("chown_eio_discards_temp_and_preserves_original", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-must-survive-chown-eio\n"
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

		fi, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			t.Skip("Stat_t unavailable")
		}

		var spy *chownTempSpy
		var stagedPath string
		var removedPath string
		renameCalled := false

		origCreate := createTempOutput
		origRemove := removeStagedOutput
		origRename := renameStagedOutput
		t.Cleanup(func() {
			createTempOutput = origCreate
			removeStagedOutput = origRemove
			renameStagedOutput = origRename
		})
		createTempOutput = func(d, pattern string) (outputFile, error) {
			tf, cerr := os.CreateTemp(d, pattern)
			if cerr != nil {
				return nil, cerr
			}
			stagedPath = tf.Name()
			spy = &chownTempSpy{
				File:       tf,
				initialUID: st.Uid + 1,
				initialGID: st.Gid,
				chownErr:   &os.PathError{Op: "chown", Path: stagedPath, Err: syscall.EIO},
			}
			return spy, nil
		}
		removeStagedOutput = func(p string) error {
			removedPath = p
			return os.Remove(p)
		}
		renameStagedOutput = func(oldPath, newPath string) error {
			renameCalled = true
			return os.Rename(oldPath, newPath)
		}

		sink := quarantinereplay.NewJSONWriterSink(w)
		exportErr := sink.ExportTraces(t.Context(), makeTraces("chown-eio"))
		if !errors.Is(exportErr, syscall.EIO) {
			t.Fatalf("ExportTraces() = %v, want syscall.EIO", exportErr)
		}
		if strings.Contains(exportErr.Error(), "rollback") {
			t.Fatalf("ExportTraces() = %v, unexpected rollback error", exportErr)
		}
		if spy == nil || !spy.called || spy.chmodCalls != 0 || spy.writeCalls != 0 || spy.closeCalls != 1 {
			t.Fatalf("spy = %+v, want called=true chmodCalls=0 writeCalls=0 closeCalls=1", spy)
		}
		if renameCalled {
			t.Fatal("renameStagedOutput called after Chown EIO")
		}
		if removedPath != stagedPath {
			t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
		}
		if _, serr := os.Stat(stagedPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("staged temp %q still exists: %v", stagedPath, serr)
		}
		if cerr := w.Close(); cerr != nil {
			t.Fatalf("Close() = %v, want nil", cerr)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != orig {
			t.Fatalf("out.jsonl = %q, want original %q preserved", got, orig)
		}
	})

	t.Run("staging_stat_eio_discards_temp_and_preserves_original", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-must-survive-stat-eio\n"
		for _, tc := range []struct {
			name      string
			statErrAt int // 1 = pre-Chown, 2 = post-Chown, 3 = post-Chmod
		}{
			{name: "first_stat_pre_chown", statErrAt: 1},
			{name: "second_stat_post_chown", statErrAt: 2},
			{name: "third_stat_post_chmod", statErrAt: 3},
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

				fi, err := os.Stat(outPath)
				if err != nil {
					t.Fatal(err)
				}
				st, ok := fi.Sys().(*syscall.Stat_t)
				if !ok {
					t.Skip("Stat_t unavailable")
				}

				var spy *chownTempSpy
				var stagedPath string
				var removedPath string
				renameCalled := false

				origCreate := createTempOutput
				origRemove := removeStagedOutput
				origRename := renameStagedOutput
				t.Cleanup(func() {
					createTempOutput = origCreate
					removeStagedOutput = origRemove
					renameStagedOutput = origRename
				})
				createTempOutput = func(d, pattern string) (outputFile, error) {
					tf, cerr := os.CreateTemp(d, pattern)
					if cerr != nil {
						return nil, cerr
					}
					stagedPath = tf.Name()
					spy = &chownTempSpy{
						File:       tf,
						initialUID: st.Uid + 1,
						initialGID: st.Gid,
						applyChown: true,
						statErr:    syscall.EIO,
						statErrAt:  tc.statErrAt,
					}
					return spy, nil
				}
				removeStagedOutput = func(p string) error {
					removedPath = p
					return os.Remove(p)
				}
				renameStagedOutput = func(oldPath, newPath string) error {
					renameCalled = true
					return os.Rename(oldPath, newPath)
				}

				sink := quarantinereplay.NewJSONWriterSink(w)
				err = sink.ExportTraces(t.Context(), makeTraces("stat-eio"))
				if !errors.Is(err, syscall.EIO) {
					t.Fatalf("ExportTraces() = %v, want syscall.EIO", err)
				}
				if strings.Contains(err.Error(), "rollback") {
					t.Fatalf("ExportTraces() = %v, unexpected rollback error", err)
				}
				if spy == nil || spy.statCalls != tc.statErrAt {
					t.Fatalf("spy statCalls = %v, want %d", spy, tc.statErrAt)
				}
				if spy.writeCalls != 0 {
					t.Fatalf("staged writeCalls = %d, want 0 after Stat EIO", spy.writeCalls)
				}
				if spy.closeCalls != 1 {
					t.Fatalf("staged closeCalls = %d, want 1", spy.closeCalls)
				}
				if renameCalled {
					t.Fatal("renameStagedOutput called after Stat EIO")
				}
				if removedPath != stagedPath {
					t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
				}
				if _, serr := os.Stat(stagedPath); !errors.Is(serr, os.ErrNotExist) {
					t.Fatalf("staged temp %q still exists: %v", stagedPath, serr)
				}
				if cerr := w.Close(); cerr != nil {
					t.Fatalf("Close() = %v, want nil", cerr)
				}
				got, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != orig {
					t.Fatalf("out.jsonl = %q, want original %q preserved", got, orig)
				}
			})
		}
	})

	t.Run("staging_prerename_hardlink_checks_fail_closed", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-hardlink-race\n"
		for _, tc := range []struct {
			name        string
			linkTarget  string // "dest_before_rename", "tmp_before_stat", "tmp_before_rename"
			wantErrPart string
		}{
			{
				name:        "destination_gains_hardlink_before_rename",
				linkTarget:  "dest_before_rename",
				wantErrPart: "gained extra hard links before commit",
			},
			{
				name:        "staged_temp_gains_hardlink_before_post_sync_stat",
				linkTarget:  "tmp_before_stat",
				wantErrPart: "staged output",
			},
			{
				name:        "staged_temp_gains_hardlink_after_close_before_rename",
				linkTarget:  "tmp_before_rename",
				wantErrPart: "staged output",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				outPath := filepath.Join(dir, "out.jsonl")
				extraLink := filepath.Join(dir, "extra.link")
				if err := os.WriteFile(outPath, []byte(orig), 0o600); err != nil {
					t.Fatal(err)
				}
				origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				w := newDeferredTruncateFile(origFile)
				t.Cleanup(func() { _ = w.Close() })

				var stagedPath string
				var removedPath string
				renameCalled := false
				origCloseCalls := 0
				faultInjected := false

				origCreate := createTempOutput
				origClose := closeOutputFile
				origRemove := removeStagedOutput
				origRename := renameStagedOutput
				t.Cleanup(func() {
					createTempOutput = origCreate
					closeOutputFile = origClose
					removeStagedOutput = origRemove
					renameStagedOutput = origRename
				})

				createTempOutput = func(d, pattern string) (outputFile, error) {
					tf, cerr := os.CreateTemp(d, pattern)
					if cerr != nil {
						return nil, cerr
					}
					stagedPath = tf.Name()
					if tc.linkTarget == "tmp_before_stat" && !faultInjected {
						return &syncHookTempFile{
							File: tf,
							afterSync: func() {
								faultInjected = true
								if lerr := os.Link(stagedPath, extraLink); lerr != nil {
									t.Errorf("os.Link staged temp: %v", lerr)
								}
							},
						}, nil
					}
					return tf, nil
				}
				closeOutputFile = func(f outputFile) error {
					cerr := origClose(f)
					if f == origFile && !faultInjected {
						origCloseCalls++
						switch tc.linkTarget {
						case "dest_before_rename":
							faultInjected = true
							if lerr := os.Link(outPath, extraLink); lerr != nil {
								t.Errorf("os.Link destination: %v", lerr)
							}
						case "tmp_before_rename":
							faultInjected = true
							if lerr := os.Link(stagedPath, extraLink); lerr != nil {
								t.Errorf("os.Link staged temp: %v", lerr)
							}
						}
					}
					return cerr
				}
				removeStagedOutput = func(p string) error {
					removedPath = p
					return os.Remove(p)
				}
				renameStagedOutput = func(oldPath, newPath string) error {
					renameCalled = true
					return os.Rename(oldPath, newPath)
				}

				sink := quarantinereplay.NewJSONWriterSink(w)
				err = sink.ExportTraces(t.Context(), makeTraces("hardlink-race"))
				if err == nil || !strings.Contains(err.Error(), tc.wantErrPart) || !strings.Contains(err.Error(), "gained extra hard links before commit") {
					t.Fatalf("ExportTraces() = %v, want %q and hard-link error", err, tc.wantErrPart)
				}
				if strings.Contains(err.Error(), "rollback") {
					t.Fatalf("ExportTraces() = %v, unexpected rollback error", err)
				}
				if renameCalled {
					t.Fatal("renameStagedOutput called despite concurrent hard link")
				}
				if tc.linkTarget == "tmp_before_stat" {
					if origCloseCalls != 0 {
						t.Fatalf("origFile close calls = %d, want 0 when post-sync hard-link guard fires", origCloseCalls)
					}
					if _, serr := w.Stat(); serr != nil {
						t.Fatalf("w.Stat() after post-sync hard-link guard = %v, want nil (origFile still open)", serr)
					}
				}
				if removedPath != stagedPath {
					t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
				}
				if _, serr := os.Stat(stagedPath); !errors.Is(serr, os.ErrNotExist) {
					t.Fatalf("staged temp %q still exists: %v", stagedPath, serr)
				}
				gotAfterFail, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatal(err)
				}
				if string(gotAfterFail) != orig {
					t.Fatalf("out.jsonl after failed attempt = %q, want %q", gotAfterFail, orig)
				}

				// Retry must succeed because the original destination remained our
				// verified regular file (falling back in place when destination
				// gained a hard link, or staging cleanly when only temp failed).
				if rerr := sink.ExportTraces(t.Context(), makeTraces("retry-after-hardlink")); rerr != nil {
					t.Fatalf("second ExportTraces() retry = %v, want nil", rerr)
				}
				if cerr := w.Close(); cerr != nil {
					t.Fatalf("Close() = %v, want nil", cerr)
				}
				got, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(got), "retry-after-hardlink") {
					t.Fatalf("out.jsonl after retry = %q, want retry-after-hardlink", got)
				}
				if tc.linkTarget == "dest_before_rename" {
					gotExtra, lerr := os.ReadFile(extraLink)
					if lerr != nil || string(gotExtra) != string(got) {
						t.Fatalf("extra.link after in-place retry = %q (%v), want %q", gotExtra, lerr, got)
					}
				}
			})
		}
	})

	t.Run("staged_temp_replaced_before_post_sync_hardlink_cleanup_preserves_replacement", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-before-tmp-swap-at-hardlink-guard\n"
		const foreign = "foreign-replacement-at-tmp-path\n"

		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		extraLink1 := filepath.Join(dir, "extra-tmp-1.link")
		extraLink2 := filepath.Join(dir, "extra-tmp-2.link")
		foreignSrc := filepath.Join(dir, "foreign.src")
		if err := os.WriteFile(outPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(foreignSrc, []byte(foreign), 0o600); err != nil {
			t.Fatal(err)
		}
		origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(origFile)
		t.Cleanup(func() { _ = w.Close() })

		var stagedPath string
		var removedPath string
		origCreate := createTempOutput
		origRemove := removeStagedOutput
		t.Cleanup(func() {
			createTempOutput = origCreate
			removeStagedOutput = origRemove
		})
		createTempOutput = func(d, pattern string) (outputFile, error) {
			tf, cerr := os.CreateTemp(d, pattern)
			if cerr != nil {
				return nil, cerr
			}
			stagedPath = tf.Name()
			return &syncHookTempFile{
				File: tf,
				afterSync: func() {
					// Add two extra links before replacing stagedPath so the
					// displaced staged inode still has Nlink == 2 when tmp.Stat()
					// runs at the post-sync link-count guard.
					if lerr := os.Link(stagedPath, extraLink1); lerr != nil {
						t.Errorf("os.Link staged temp 1: %v", lerr)
						return
					}
					if lerr := os.Link(stagedPath, extraLink2); lerr != nil {
						t.Errorf("os.Link staged temp 2: %v", lerr)
						return
					}
					if rerr := os.Rename(foreignSrc, stagedPath); rerr != nil {
						t.Errorf("os.Rename foreign over stagedPath: %v", rerr)
					}
				},
			}, nil
		}
		removeStagedOutput = func(p string) error {
			removedPath = p
			return os.Remove(p)
		}

		sink := quarantinereplay.NewJSONWriterSink(w)
		err = sink.ExportTraces(t.Context(), makeTraces("tmp-swap-hardlink"))
		if err == nil || !strings.Contains(err.Error(), "staged output") || !strings.Contains(err.Error(), "gained extra hard links before commit") {
			t.Fatalf("ExportTraces() = %v, want staged output gained extra hard links", err)
		}
		if removedPath != "" {
			t.Fatalf("removedPath = %q, must not remove foreign replacement at stagedPath", removedPath)
		}
		gotForeign, err := os.ReadFile(stagedPath)
		if err != nil || string(gotForeign) != foreign {
			t.Fatalf("foreign file at stagedPath = %q (%v), want %q", gotForeign, err, foreign)
		}
		if cerr := w.Close(); cerr != nil {
			t.Fatalf("Close() = %v, want nil", cerr)
		}
		gotOut, err := os.ReadFile(outPath)
		if err != nil || string(gotOut) != orig {
			t.Fatalf("out.jsonl = %q (%v), want %q", gotOut, err, orig)
		}
	})

	t.Run("chmod_eio_discards_temp_and_preserves_original", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-must-survive-chmod-eio\n"
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte(orig), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outPath, 0o640); err != nil {
			t.Fatal(err)
		}
		origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(origFile)
		t.Cleanup(func() { _ = w.Close() })

		var tmpSpy *spyTempFile
		var stagedPath string
		var removedPath string
		renameCalled := false

		origCreate := createTempOutput
		origRemove := removeStagedOutput
		origRename := renameStagedOutput
		t.Cleanup(func() {
			createTempOutput = origCreate
			removeStagedOutput = origRemove
			renameStagedOutput = origRename
		})
		createTempOutput = func(d, pattern string) (outputFile, error) {
			tf, cerr := os.CreateTemp(d, pattern)
			if cerr != nil {
				return nil, cerr
			}
			stagedPath = tf.Name()
			tmpSpy = &spyTempFile{
				File:     tf,
				chmodErr: &os.PathError{Op: "chmod", Path: tf.Name(), Err: syscall.EIO},
			}
			return tmpSpy, nil
		}
		removeStagedOutput = func(p string) error {
			removedPath = p
			return os.Remove(p)
		}
		renameStagedOutput = func(oldPath, newPath string) error {
			renameCalled = true
			return os.Rename(oldPath, newPath)
		}

		sink := quarantinereplay.NewJSONWriterSink(w)
		exportErr := sink.ExportTraces(t.Context(), makeTraces("chmod-eio"))
		if !errors.Is(exportErr, syscall.EIO) {
			t.Fatalf("ExportTraces() = %v, want syscall.EIO", exportErr)
		}
		if strings.Contains(exportErr.Error(), "rollback") {
			t.Fatalf("ExportTraces() = %v, unexpected rollback error", exportErr)
		}
		if tmpSpy == nil || tmpSpy.chmodCalls != 1 || tmpSpy.writeCalls != 0 || tmpSpy.closeCalls != 1 {
			t.Fatalf("tmpSpy = %+v, want chmodCalls=1 writeCalls=0 closeCalls=1", tmpSpy)
		}
		if renameCalled {
			t.Fatal("renameStagedOutput called after Chmod EIO")
		}
		if removedPath != stagedPath {
			t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
		}
		if _, serr := os.Stat(stagedPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("staged temp %q still exists: %v", stagedPath, serr)
		}
		if cerr := w.Close(); cerr != nil {
			t.Fatalf("Close() = %v, want nil", cerr)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != orig {
			t.Fatalf("out.jsonl = %q, want original %q preserved", got, orig)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".bq-replay-tmp-") {
				t.Fatalf("leftover staging temp file %q", entry.Name())
			}
		}
	})
}

type statOverrideFileInfo struct {
	os.FileInfo
	sys any
}

func (fi statOverrideFileInfo) Sys() any {
	return fi.sys
}

type noChownOutputFile struct {
	name   string
	statFI os.FileInfo
}

func (f *noChownOutputFile) Write([]byte) (int, error)      { return 0, errors.New("unsupported") }
func (f *noChownOutputFile) Close() error                   { return nil }
func (f *noChownOutputFile) Seek(int64, int) (int64, error) { return 0, nil }
func (f *noChownOutputFile) Name() string                   { return f.name }
func (f *noChownOutputFile) Stat() (os.FileInfo, error)     { return f.statFI, nil }
func (f *noChownOutputFile) Truncate(int64) error           { return nil }
func (f *noChownOutputFile) Sync() error                    { return nil }

type chownTempSpy struct {
	*os.File
	initialUID uint32
	initialGID uint32
	applyChown bool
	chownErr   error
	nilStatSys bool
	statErr    error
	statErrAt  int // 1-based Stat call index to fail; 0 means never

	called     bool
	chowned    bool
	uid        int
	gid        int
	statCalls  int
	chmodCalls int
	writeCalls int
	closeCalls int
}

func (f *chownTempSpy) Stat() (os.FileInfo, error) {
	f.statCalls++
	if f.statErr != nil && f.statCalls == f.statErrAt {
		return nil, f.statErr
	}
	fi, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	if f.nilStatSys {
		return statOverrideFileInfo{FileInfo: fi, sys: nil}, nil
	}
	if f.chowned {
		return fi, nil
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fi, nil
	}
	clone := *st
	clone.Uid = f.initialUID
	clone.Gid = f.initialGID
	return statOverrideFileInfo{FileInfo: fi, sys: &clone}, nil
}

func (f *chownTempSpy) Close() error {
	f.closeCalls++
	return f.File.Close()
}

type syncHookTempFile struct {
	*os.File
	afterSync func()
}

func (f *syncHookTempFile) Sync() error {
	if err := f.File.Sync(); err != nil {
		return err
	}
	if f.afterSync != nil {
		f.afterSync()
	}
	return nil
}

func (f *chownTempSpy) Chown(uid, gid int) error {
	f.called = true
	f.uid = uid
	f.gid = gid
	if f.chownErr != nil {
		return f.chownErr
	}
	if f.applyChown {
		f.chowned = true
		return f.File.Chown(uid, gid)
	}
	return nil
}

func (f *chownTempSpy) Chmod(mode fs.FileMode) error {
	f.chmodCalls++
	return f.File.Chmod(mode)
}

func (f *chownTempSpy) Write(p []byte) (int, error) {
	f.writeCalls++
	return f.File.Write(p)
}

var _ fs.FileInfo = statOverrideFileInfo{}

const stagingUnixWaitTimeout = 2 * time.Second

func unblockFIFO(path string) {
	if rf, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0); err == nil {
		_ = rf.Close()
	}
}

func isNoFollowSymlinkErr(err error) bool {
	if errors.Is(err, unix.ELOOP) {
		return true
	}
	switch runtime.GOOS {
	case "freebsd":
		return errors.Is(err, unix.EMLINK)
	case "dragonfly":
		return errors.Is(err, unix.EMLINK) || errors.Is(err, unix.EINVAL)
	case "netbsd":
		// NetBSD's open(2) returns EFTYPE (0x4f) for O_NOFOLLOW on a symlink;
		// unix.EFTYPE is not defined on all Unix targets (e.g. Solaris, AIX).
		const netbsdEFTYPE = syscall.Errno(0x4f)
		return errors.Is(err, netbsdEFTYPE)
	default:
		return false
	}
}

func TestReopenPlatformOutputFileRejectsFIFOAndSymlinkAndClearsNonblock(t *testing.T) {
	t.Run("fifo_without_reader_returns_enxio_without_blocking", func(t *testing.T) {
		dir := t.TempDir()
		fifoNoReader := filepath.Join(dir, "no-reader.fifo")
		if err := unix.Mkfifo(fifoNoReader, 0o600); err != nil {
			t.Fatalf("Mkfifo(no-reader): %v", err)
		}

		type reopenRes struct {
			f   outputFile
			err error
		}
		done := make(chan reopenRes, 1)
		go func() {
			f, err := reopenPlatformOutputFile(fifoNoReader)
			done <- reopenRes{f: f, err: err}
		}()

		res, ok := receiveUnixValue(t, done, stagingUnixWaitTimeout, "reopenPlatformOutputFile on FIFO without reader")
		if !ok {
			unblockFIFO(fifoNoReader)
			unblocked, drained := drainUnixValue(t, done, stagingUnixWaitTimeout, "reopenPlatformOutputFile unblock")
			if drained && unblocked.f != nil {
				_ = unblocked.f.Close()
			}
			t.Fatalf("reopenPlatformOutputFile blocked on FIFO without reader (drained=%v, err=%v)", drained, unblocked.err)
		}
		if res.f != nil {
			_ = res.f.Close()
			t.Fatal("reopenPlatformOutputFile returned non-nil handle for FIFO without reader")
		}
		if !errors.Is(res.err, unix.ENXIO) {
			t.Fatalf("reopenPlatformOutputFile(FIFO no reader) = %v, want ENXIO", res.err)
		}
	})

	t.Run("fifo_with_active_reader_rejects_non_regular", func(t *testing.T) {
		dir := t.TempDir()
		fifoWithReader := filepath.Join(dir, "with-reader.fifo")
		if err := unix.Mkfifo(fifoWithReader, 0o600); err != nil {
			t.Fatalf("Mkfifo(with-reader): %v", err)
		}
		reader, err := os.OpenFile(fifoWithReader, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			t.Fatalf("open FIFO reader: %v", err)
		}
		defer func() { _ = reader.Close() }()

		rf, err := reopenPlatformOutputFile(fifoWithReader)
		if rf != nil {
			_ = rf.Close()
			t.Fatal("reopenPlatformOutputFile accepted FIFO with active reader")
		}
		if err == nil || !strings.Contains(err.Error(), "changed identity while reopening") {
			t.Fatalf("reopenPlatformOutputFile(FIFO with reader) = %v, want changed identity while reopening", err)
		}
	})

	t.Run("symlink_rejected_by_o_nofollow", func(t *testing.T) {
		dir := t.TempDir()
		symTarget := filepath.Join(dir, "target.jsonl")
		if err := os.WriteFile(symTarget, []byte("untouched\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		symPath := filepath.Join(dir, "link.jsonl")
		if err := os.Symlink(symTarget, symPath); err != nil {
			t.Fatal(err)
		}
		sf, err := reopenPlatformOutputFile(symPath)
		if sf != nil {
			_ = sf.Close()
			t.Fatal("reopenPlatformOutputFile followed symlink")
		}
		if !isNoFollowSymlinkErr(err) {
			t.Fatalf("reopenPlatformOutputFile(symlink) = %v, want O_NOFOLLOW symlink errno", err)
		}
		got, readErr := os.ReadFile(symTarget)
		if readErr != nil {
			t.Fatalf("ReadFile(symTarget) = %v", readErr)
		}
		if string(got) != "untouched\n" {
			t.Fatalf("symTarget = %q, want %q", got, "untouched\n")
		}
	})

	t.Run("regular_file_enforces_open_flags_and_preserves_contents", func(t *testing.T) {
		dir := t.TempDir()
		regPath := filepath.Join(dir, "target.jsonl")
		if err := os.WriteFile(regPath, []byte("untouched\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		regFile, err := reopenPlatformOutputFile(regPath)
		if err != nil {
			t.Fatalf("reopenPlatformOutputFile(regular) = %v, want nil", err)
		}
		defer func() { _ = regFile.Close() }()
		osReg, ok := regFile.(*os.File)
		if !ok {
			t.Fatalf("reopenPlatformOutputFile(regular) returned %T, want *os.File", regFile)
		}
		rawConn, err := osReg.SyscallConn()
		if err != nil {
			t.Fatalf("SyscallConn() = %v", err)
		}
		var (
			fdFlags    int
			fdFlagsErr error
			fl         int
			flErr      error
		)
		if cerr := rawConn.Control(func(fd uintptr) {
			fdFlags, fdFlagsErr = unix.FcntlInt(fd, unix.F_GETFD, 0)
			fl, flErr = unix.FcntlInt(fd, unix.F_GETFL, 0)
		}); cerr != nil {
			t.Fatalf("rawConn.Control() = %v", cerr)
		}
		if fdFlagsErr != nil {
			t.Fatalf("FcntlInt(F_GETFD) = %v", fdFlagsErr)
		}
		if fdFlags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("F_GETFD flags = %#x, want FD_CLOEXEC (%#x) set on reopened regular file", fdFlags, unix.FD_CLOEXEC)
		}
		if flErr != nil {
			t.Fatalf("FcntlInt(F_GETFL) = %v", flErr)
		}
		if fl&unix.O_ACCMODE != unix.O_WRONLY {
			t.Fatalf("F_GETFL access mode = %#x, want O_WRONLY (%#x) on reopened regular file", fl&unix.O_ACCMODE, unix.O_WRONLY)
		}
		if fl&unix.O_APPEND != 0 {
			t.Fatalf("F_GETFL flags = %#x, want O_APPEND (%#x) unset on reopened regular file", fl, unix.O_APPEND)
		}
		if fl&unix.O_NONBLOCK != 0 {
			t.Fatalf("F_GETFL flags = %#x, want O_NONBLOCK (%#x) cleared on reopened regular file", fl, unix.O_NONBLOCK)
		}
		got, err := os.ReadFile(regPath)
		if err != nil {
			t.Fatalf("ReadFile(regPath) = %v", err)
		}
		if string(got) != "untouched\n" {
			t.Fatalf("regPath = %q, want %q (reopen must not truncate or modify target)", got, "untouched\n")
		}
	})
}
