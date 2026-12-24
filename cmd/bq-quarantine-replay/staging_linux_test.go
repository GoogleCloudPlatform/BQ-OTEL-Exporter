// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"golang.org/x/sys/unix"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/quarantinereplay"
)

const (
	umaskHelperEnv    = "BQ_QUARANTINE_REPLAY_UMASK_HELPER"
	fifoSwapHelperEnv = "BQ_QUARANTINE_REPLAY_FIFO_SWAP_HELPER"
	fifoSwapDirEnv    = "BQ_QUARANTINE_REPLAY_FIFO_SWAP_DIR"
)

type posixACLEntry struct {
	tag  uint16
	perm uint16
	id   uint32
}

const (
	aclTagUserObj  uint16 = 0x01
	aclTagUser     uint16 = 0x02
	aclTagGroupObj uint16 = 0x04
	aclTagGroup    uint16 = 0x08
	aclTagMask     uint16 = 0x10
	aclTagOther    uint16 = 0x20
	aclPermRead    uint16 = 0x04
	aclPermRW      uint16 = 0x06
	aclPermRWX     uint16 = 0x07
	aclUndefinedID uint32 = 0xffffffff
)

func encodePOSIXACL(entries ...posixACLEntry) []byte {
	buf := make([]byte, 4+8*len(entries))
	binary.LittleEndian.PutUint32(buf[:4], 2)
	for i, e := range entries {
		off := 4 + i*8
		binary.LittleEndian.PutUint16(buf[off:off+2], e.tag)
		binary.LittleEndian.PutUint16(buf[off+2:off+4], e.perm)
		binary.LittleEndian.PutUint32(buf[off+4:off+8], e.id)
	}
	return buf
}

func TestDeferredTruncateFileLinuxACLParity(t *testing.T) {
	uid := uint32(os.Geteuid())
	gid := uint32(os.Getegid())

	setDefaultGroupReadACL := func(t *testing.T, dir string) {
		t.Helper()
		acl := encodePOSIXACL(
			posixACLEntry{tag: aclTagUserObj, perm: aclPermRWX, id: aclUndefinedID},
			posixACLEntry{tag: aclTagGroupObj, perm: 0, id: aclUndefinedID},
			posixACLEntry{tag: aclTagGroup, perm: aclPermRead, id: gid},
			posixACLEntry{tag: aclTagMask, perm: aclPermRead, id: aclUndefinedID},
			posixACLEntry{tag: aclTagOther, perm: 0, id: aclUndefinedID},
		)
		if err := unix.Setxattr(dir, "system.posix_acl_default", acl, 0); err != nil {
			if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ENOSYS) {
				t.Skipf("POSIX ACL xattrs unsupported on %s: %v", dir, err)
			}
			t.Fatalf("Setxattr(system.posix_acl_default): %v", err)
		}
	}

	leftoverTmpFiles := func(t *testing.T, dir string) []string {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var leftover []string
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".bq-replay-tmp-") {
				leftover = append(leftover, entry.Name())
			}
		}
		return leftover
	}

	t.Run("shared_dir_default_acl_falls_back_in_place_and_keeps_0600_private", func(t *testing.T) {
		dir := t.TempDir()
		inPath := filepath.Join(dir, "in.jsonl")
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(inPath, []byte(quarantineLine(t, "acl-private-span")), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outPath, []byte("preexisting-private-telemetry\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outPath, 0o600); err != nil {
			t.Fatal(err)
		}
		setDefaultGroupReadACL(t, dir)

		if _, present, err := readPathXattrBytes(outPath, "system.posix_acl_access"); err != nil || present {
			t.Fatalf("initial access ACL got present=%v err=%v, want false/nil", present, err)
		}

		var stdout, stderr bytes.Buffer
		code := run([]string{"-input=" + inPath, "-output=" + outPath}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run() = %d, stderr=%s", code, stderr.String())
		}

		fi, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := fi.Mode().Perm(), os.FileMode(0o600); got != want {
			t.Fatalf("out.jsonl mode = %04o, want %04o", got, want)
		}
		if acl, present, err := readPathXattrBytes(outPath, "system.posix_acl_access"); err != nil || present {
			t.Fatalf("out.jsonl inherited POSIX ACL after replay: present=%v len=%d err=%v, want no ACL", present, len(acl), err)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(got), "acl-private-span") {
			t.Fatalf("out.jsonl = %q, want replayed span", string(got))
		}
		if leftover := leftoverTmpFiles(t, dir); len(leftover) > 0 {
			t.Fatalf("leftover staging temp files %q in %q", leftover, dir)
		}
	})

	t.Run("shared_dir_default_acl_with_0640_target_falls_back_without_widening", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte("older-longer-private-group\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outPath, 0o640); err != nil {
			t.Fatal(err)
		}

		// Add a default ACL granting read access to a distinct UID so mode
		// 0640 on a freshly staged file would activate that ACL via mask::r--.
		acl := encodePOSIXACL(
			posixACLEntry{tag: aclTagUserObj, perm: aclPermRWX, id: aclUndefinedID},
			posixACLEntry{tag: aclTagUser, perm: aclPermRead, id: uid + 1},
			posixACLEntry{tag: aclTagGroupObj, perm: aclPermRead, id: aclUndefinedID},
			posixACLEntry{tag: aclTagMask, perm: aclPermRead, id: aclUndefinedID},
			posixACLEntry{tag: aclTagOther, perm: 0, id: aclUndefinedID},
		)
		if err := unix.Setxattr(dir, "system.posix_acl_default", acl, 0); err != nil {
			if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ENOSYS) {
				t.Skipf("POSIX ACL xattrs unsupported on %s: %v", dir, err)
			}
			t.Fatalf("Setxattr(system.posix_acl_default): %v", err)
		}

		origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(origFile)
		t.Cleanup(func() { _ = w.Close() })

		if _, err := w.Write([]byte("short\n")); err != nil {
			t.Fatalf("Write() = %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close() = %v", err)
		}

		fi, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := fi.Mode().Perm(), os.FileMode(0o640); got != want {
			t.Fatalf("out.jsonl mode = %04o, want %04o", got, want)
		}
		if gotACL, present, err := readPathXattrBytes(outPath, "system.posix_acl_access"); err != nil || present {
			t.Fatalf("out.jsonl gained ACL: present=%v len=%d err=%v, want none", present, len(gotACL), err)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if want := "short\n"; string(got) != want {
			t.Fatalf("out.jsonl = %q, want %q", got, want)
		}
		if leftover := leftoverTmpFiles(t, dir); len(leftover) > 0 {
			t.Fatalf("leftover staging temp files %q in %q", leftover, dir)
		}
	})

	t.Run("explicit_target_acl_without_dir_default_falls_back_to_preserve_acl", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte("older-with-explicit-acl\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		wantACL := encodePOSIXACL(
			posixACLEntry{tag: aclTagUserObj, perm: aclPermRW, id: aclUndefinedID},
			posixACLEntry{tag: aclTagUser, perm: aclPermRead, id: uid + 1},
			posixACLEntry{tag: aclTagGroupObj, perm: 0, id: aclUndefinedID},
			posixACLEntry{tag: aclTagMask, perm: 0, id: aclUndefinedID},
			posixACLEntry{tag: aclTagOther, perm: 0, id: aclUndefinedID},
		)
		if err := unix.Setxattr(outPath, "system.posix_acl_access", wantACL, 0); err != nil {
			if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ENOSYS) {
				t.Skipf("POSIX ACL xattrs unsupported on %s: %v", outPath, err)
			}
			t.Fatalf("Setxattr(system.posix_acl_access): %v", err)
		}

		origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(origFile)
		t.Cleanup(func() { _ = w.Close() })

		if _, err := w.Write([]byte("updated\n")); err != nil {
			t.Fatalf("Write() = %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close() = %v", err)
		}
		gotACL, present, err := readPathXattrBytes(outPath, "system.posix_acl_access")
		if err != nil || !present {
			t.Fatalf("readPathXattrBytes got present=%v err=%v, want true/nil", present, err)
		}
		if !bytes.Equal(gotACL, wantACL) {
			t.Fatalf("access ACL = %x, want %x", gotACL, wantACL)
		}
		if leftover := leftoverTmpFiles(t, dir); len(leftover) > 0 {
			t.Fatalf("leftover staging temp files %q in %q", leftover, dir)
		}
	})

	t.Run("matching_target_and_dir_default_acl_stages_and_preserves_mode_and_acl", func(t *testing.T) {
		dir := t.TempDir()
		setDefaultGroupReadACL(t, dir)

		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte("older-matching-acl-content\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outPath, 0o600); err != nil {
			t.Fatal(err)
		}
		wantACL, present, err := readPathXattrBytes(outPath, "system.posix_acl_access")
		if err != nil || !present {
			t.Fatalf("target missing inherited POSIX ACL: present=%v err=%v", present, err)
		}

		origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(origFile)
		t.Cleanup(func() { _ = w.Close() })

		origRename := renameStagedOutput
		t.Cleanup(func() { renameStagedOutput = origRename })
		renameCalled := false
		renameStagedOutput = func(oldPath, newPath string) error {
			renameCalled = true
			return os.Rename(oldPath, newPath)
		}

		if _, err := w.Write([]byte("staged\n")); err != nil {
			t.Fatalf("Write() = %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close() = %v", err)
		}
		if !renameCalled {
			t.Fatal("expected staged rename when mode and ACLs match")
		}
		fi, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := fi.Mode().Perm(), os.FileMode(0o600); got != want {
			t.Fatalf("out.jsonl mode = %04o, want %04o", got, want)
		}
		gotACL, present, err := readPathXattrBytes(outPath, "system.posix_acl_access")
		if err != nil || !present {
			t.Fatalf("committed access ACL got present=%v err=%v, want true/nil", present, err)
		}
		if !bytes.Equal(gotACL, wantACL) {
			t.Fatalf("committed ACL = %x, want %x", gotACL, wantACL)
		}
		if leftover := leftoverTmpFiles(t, dir); len(leftover) > 0 {
			t.Fatalf("leftover staging temp files %q in %q", leftover, dir)
		}
	})

	t.Run("injected_xattr_errors_and_mismatches_fall_back_before_payload_write", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			fdXattrFn   func(targetFD int, fd int, attr string) ([]byte, bool, error)
			pathXattrFn func(path, attr string) ([]byte, bool, error)
		}{
			{
				name: "eopnotsupp_unconfirmable_acl",
				fdXattrFn: func(_, _ int, attr string) ([]byte, bool, error) {
					if attr == "system.posix_acl_access" {
						return nil, false, unix.EOPNOTSUPP
					}
					return nil, false, unix.ENODATA
				},
			},
			{
				name: "posix_acl_mismatch",
				fdXattrFn: func(targetFD, fd int, attr string) ([]byte, bool, error) {
					if attr == "system.posix_acl_access" {
						if fd == targetFD {
							return nil, false, nil
						}
						return []byte{2, 0, 0, 0}, true, nil
					}
					return nil, false, nil
				},
			},
			{
				name: "selinux_xattr_mismatch",
				fdXattrFn: func(targetFD, fd int, attr string) ([]byte, bool, error) {
					if attr == "security.selinux" {
						if fd == targetFD {
							return []byte("system_u:object_r:target_t:s0"), true, nil
						}
						return []byte("system_u:object_r:tmp_t:s0"), true, nil
					}
					return nil, false, nil
				},
			},
			{
				name: "parent_default_acl_present_with_no_target_acl",
				fdXattrFn: func(_, _ int, _ string) ([]byte, bool, error) {
					return nil, false, nil
				},
				pathXattrFn: func(_, attr string) ([]byte, bool, error) {
					if attr == "system.posix_acl_default" {
						return []byte{2, 0, 0, 0}, true, nil
					}
					return nil, false, nil
				},
			},
			{
				name: "selinux_eperm_unconfirmable_falls_back",
				fdXattrFn: func(_, _ int, attr string) ([]byte, bool, error) {
					if attr == "security.selinux" {
						return nil, false, unix.EPERM
					}
					return nil, false, unix.ENODATA
				},
			},
			{
				name: "dir_default_acl_eopnotsupp_falls_back",
				fdXattrFn: func(_, _ int, _ string) ([]byte, bool, error) {
					return nil, false, unix.ENODATA
				},
				pathXattrFn: func(_, attr string) ([]byte, bool, error) {
					if attr == "system.posix_acl_default" {
						return nil, false, unix.EOPNOTSUPP
					}
					return nil, false, unix.ENODATA
				},
			},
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

				targetFD := int(origFile.Fd())
				var tmpSpy *spyTempFile
				var stagedPath string
				var removedPath string
				renameCalled := false

				origCreate := createTempOutput
				origRemove := removeStagedOutput
				origRename := renameStagedOutput
				origFDXattr := readFDXattr
				origPathXattr := readPathXattr
				t.Cleanup(func() {
					createTempOutput = origCreate
					removeStagedOutput = origRemove
					renameStagedOutput = origRename
					readFDXattr = origFDXattr
					readPathXattr = origPathXattr
				})

				createTempOutput = func(d, pattern string) (outputFile, error) {
					tf, cerr := os.CreateTemp(d, pattern)
					if cerr != nil {
						return nil, cerr
					}
					stagedPath = tf.Name()
					tmpSpy = &spyTempFile{File: tf}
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
				readFDXattr = func(fd int, attr string) ([]byte, bool, error) {
					return tc.fdXattrFn(targetFD, fd, attr)
				}
				if tc.pathXattrFn != nil {
					readPathXattr = tc.pathXattrFn
				} else {
					readPathXattr = func(_, _ string) ([]byte, bool, error) { return nil, false, nil }
				}

				if _, err := w.Write([]byte("in-place\n")); err != nil {
					t.Fatalf("Write() = %v", err)
				}
				if err := w.Close(); err != nil {
					t.Fatalf("Close() = %v", err)
				}
				if tmpSpy == nil || tmpSpy.writeCalls != 0 {
					t.Fatalf("staged Write calls = %v, want 0 before security verification", tmpSpy)
				}
				if renameCalled {
					t.Fatal("renameStagedOutput called despite security verification fallback")
				}
				if removedPath != stagedPath {
					t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
				}
				got, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatal(err)
				}
				if want := "in-place\n"; string(got) != want {
					t.Fatalf("out.jsonl = %q, want %q", got, want)
				}
				if leftover := leftoverTmpFiles(t, dir); len(leftover) > 0 {
					t.Fatalf("leftover staging temp files %q in %q", leftover, dir)
				}
			})
		}
	})

	t.Run("xattr_eio_fails_closed_and_preserves_original", func(t *testing.T) {
		makeTraces := func(name string) ptrace.Traces {
			td := ptrace.NewTraces()
			sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			sp.SetName(name)
			sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
			sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
			return td
		}
		const orig = "preexisting-must-survive-xattr-eio\n"
		for _, tc := range []struct {
			name        string
			fdXattrFn   func(targetFD, fd int, attr string) ([]byte, bool, error)
			pathXattrFn func(path, attr string) ([]byte, bool, error)
		}{
			{
				name: "posix_acl_fd_eio",
				fdXattrFn: func(targetFD, fd int, attr string) ([]byte, bool, error) {
					if fd == targetFD && attr == "system.posix_acl_access" {
						return nil, false, unix.EIO
					}
					return nil, false, unix.ENODATA
				},
			},
			{
				name: "optional_selinux_fd_eio",
				fdXattrFn: func(targetFD, fd int, attr string) ([]byte, bool, error) {
					if fd == targetFD && attr == "security.selinux" {
						return nil, false, unix.EIO
					}
					return nil, false, unix.ENODATA
				},
			},
			{
				name: "dir_default_acl_path_eio",
				fdXattrFn: func(_, _ int, _ string) ([]byte, bool, error) {
					return nil, false, unix.ENODATA
				},
				pathXattrFn: func(_, attr string) ([]byte, bool, error) {
					if attr == "system.posix_acl_default" {
						return nil, false, unix.EIO
					}
					return nil, false, unix.ENODATA
				},
			},
			{
				name: "staged_posix_acl_fd_eio",
				fdXattrFn: func(targetFD, fd int, attr string) ([]byte, bool, error) {
					if fd != targetFD && attr == "system.posix_acl_access" {
						return nil, false, unix.EIO
					}
					return nil, false, unix.ENODATA
				},
			},
			{
				name: "staged_optional_selinux_fd_eio",
				fdXattrFn: func(targetFD, fd int, attr string) ([]byte, bool, error) {
					if fd != targetFD && attr == "security.selinux" {
						return nil, false, unix.EIO
					}
					return nil, false, unix.ENODATA
				},
			},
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

				targetFD := int(origFile.Fd())
				var tmpSpy *spyTempFile
				var stagedPath string
				var removedPath string
				renameCalled := false

				origCreate := createTempOutput
				origRemove := removeStagedOutput
				origRename := renameStagedOutput
				origFDXattr := readFDXattr
				origPathXattr := readPathXattr
				t.Cleanup(func() {
					createTempOutput = origCreate
					removeStagedOutput = origRemove
					renameStagedOutput = origRename
					readFDXattr = origFDXattr
					readPathXattr = origPathXattr
				})

				createTempOutput = func(d, pattern string) (outputFile, error) {
					tf, cerr := os.CreateTemp(d, pattern)
					if cerr != nil {
						return nil, cerr
					}
					stagedPath = tf.Name()
					tmpSpy = &spyTempFile{File: tf}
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
				readFDXattr = func(fd int, attr string) ([]byte, bool, error) {
					return tc.fdXattrFn(targetFD, fd, attr)
				}
				if tc.pathXattrFn != nil {
					readPathXattr = tc.pathXattrFn
				} else {
					readPathXattr = func(_, _ string) ([]byte, bool, error) { return nil, false, unix.ENODATA }
				}

				sink := quarantinereplay.NewJSONWriterSink(w)
				exportErr := sink.ExportTraces(t.Context(), makeTraces("xattr-eio"))
				if !errors.Is(exportErr, unix.EIO) {
					t.Fatalf("ExportTraces() = %v, want unix.EIO", exportErr)
				}
				if strings.Contains(exportErr.Error(), "rollback") {
					t.Fatalf("ExportTraces() = %v, unexpected rollback error", exportErr)
				}
				if tmpSpy == nil || tmpSpy.writeCalls != 0 || tmpSpy.closeCalls != 1 {
					t.Fatalf("tmpSpy = %+v, want writeCalls=0 closeCalls=1", tmpSpy)
				}
				if renameCalled {
					t.Fatal("renameStagedOutput called after xattr EIO")
				}
				if removedPath != stagedPath {
					t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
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
				if leftover := leftoverTmpFiles(t, dir); len(leftover) > 0 {
					t.Fatalf("leftover staging temp files %q in %q", leftover, dir)
				}
			})
		}
	})
}

func TestCLIRestrictiveUmask0222Helper(t *testing.T) {
	if os.Getenv(umaskHelperEnv) != "1" {
		return
	}
	inPath := os.Getenv("BQ_UMASK_INPUT")
	outPath := os.Getenv("BQ_UMASK_OUTPUT")
	if inPath == "" || outPath == "" {
		t.Fatal("missing helper env vars")
	}

	old := unix.Umask(0o222)
	defer unix.Umask(old)

	if os.Getenv("BQ_UMASK_VERIFY_STAGING") == "1" {
		origRename := renameStagedOutput
		defer func() { renameStagedOutput = origRename }()
		renameCalled := false
		renameStagedOutput = func(oldPath, newPath string) error {
			renameCalled = true
			return os.Rename(oldPath, newPath)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"-input=" + inPath, "-output=" + outPath}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run() under umask 0222 = %d, stderr=%s", code, stderr.String())
		}
		if !renameCalled {
			t.Fatal("expected staged rename for existing 0600 output under umask 0222")
		}
		return
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"-input=" + inPath, "-output=" + outPath}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() under umask 0222 = %d, stderr=%s", code, stderr.String())
	}
}

func TestCLIRestrictiveUmask0222Preserves0600AndWritesMultipleRecords(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "in.ndjson")
	rec0 := quarantineLine(t, "umask-span-0")
	rec1 := quarantineLine(t, "umask-span-1")
	if err := os.WriteFile(inPath, []byte(rec0+rec1), 0o600); err != nil {
		t.Fatal(err)
	}

	runHelper := func(t *testing.T, outPath string, verifyStaging bool) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCLIRestrictiveUmask0222Helper$")
		verifyVal := "0"
		if verifyStaging {
			verifyVal = "1"
		}
		cmd.Env = append(slices.Clone(os.Environ()),
			umaskHelperEnv+"=1",
			"BQ_UMASK_INPUT="+inPath,
			"BQ_UMASK_OUTPUT="+outPath,
			"BQ_UMASK_VERIFY_STAGING="+verifyVal,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("umask 0222 helper failed: %v\n%s", err, out)
		}
	}

	t.Run("existing_0600_nonempty_output_preserves_0600_and_writes_all_records", func(t *testing.T) {
		subDir := t.TempDir()
		outPath := filepath.Join(subDir, "out.ndjson")
		if err := os.WriteFile(outPath, []byte("stale-longer-existing-output\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outPath, 0o600); err != nil {
			t.Fatal(err)
		}

		runHelper(t, outPath, true)

		fi, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := fi.Mode().Perm(), os.FileMode(0o600); got != want {
			t.Fatalf("out.ndjson mode = %04o, want %04o", got, want)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(got), "umask-span-0") || !strings.Contains(string(got), "umask-span-1") {
			t.Fatalf("out.ndjson = %q, want both replayed spans", string(got))
		}
	})

	t.Run("existing_0600_empty_output_writes_all_records", func(t *testing.T) {
		subDir := t.TempDir()
		outPath := filepath.Join(subDir, "empty.ndjson")
		if err := os.WriteFile(outPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outPath, 0o600); err != nil {
			t.Fatal(err)
		}

		runHelper(t, outPath, false)

		fi, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := fi.Mode().Perm(), os.FileMode(0o600); got != want {
			t.Fatalf("empty.ndjson mode = %04o, want %04o", got, want)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(got), "umask-span-0") || !strings.Contains(string(got), "umask-span-1") {
			t.Fatalf("empty.ndjson = %q, want both replayed spans", string(got))
		}
	})

	t.Run("new_output_under_umask_0222_writes_all_records", func(t *testing.T) {
		subDir := t.TempDir()
		outPath := filepath.Join(subDir, "new.ndjson")

		runHelper(t, outPath, false)

		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(got), "umask-span-0") || !strings.Contains(string(got), "umask-span-1") {
			t.Fatalf("new.ndjson = %q, want both replayed spans", string(got))
		}
	})
}

const (
	stagingLinuxWaitTimeout       = 2 * time.Second
	stagingLinuxSubprocessTimeout = 10 * time.Second
)

func unblockFIFO(path string) {
	if rf, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0); err == nil {
		_ = rf.Close()
	}
}

func receiveLinuxValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) (T, bool) {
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

func drainLinuxValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) (T, bool) {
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

func exactSubtestRunPattern(testName string) string {
	parts := strings.Split(testName, "/")
	for i, part := range parts {
		parts[i] = "^" + regexp.QuoteMeta(part) + "$"
	}
	return strings.Join(parts, "/")
}

func TestDeferredTruncateFilePreRenameFIFOSwapDoesNotHang(t *testing.T) {
	makeTraces := func(name string) ptrace.Traces {
		td := ptrace.NewTraces()
		sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetName(name)
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
		return td
	}

	t.Run("prerename_fifo_swap_with_no_reader_fails_closed_without_blocking", func(t *testing.T) {
		if os.Getenv(fifoSwapHelperEnv) != "1" {
			// Isolate the export and its five package-global hooks in a
			// timeout-controlled child process so a wedged or slow export can
			// be killed and reaped without racing hook restoration or logging
			// on a completed testing.T.
			dir := t.TempDir()
			exe, err := os.Executable()
			if err != nil {
				t.Fatalf("os.Executable(): %v", err)
			}
			helperCtx, cancel := context.WithTimeout(t.Context(), stagingLinuxSubprocessTimeout)
			defer cancel()
			cmd := exec.CommandContext(
				helperCtx,
				exe,
				"-test.v",
				"-test.run="+exactSubtestRunPattern(t.Name()),
			)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Cancel = func() error {
				if cmd.Process == nil || cmd.Process.Pid <= 0 {
					return os.ErrProcessDone
				}
				kerr := unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
				if errors.Is(kerr, unix.ESRCH) {
					return os.ErrProcessDone
				}
				return kerr
			}
			cmd.WaitDelay = time.Second
			cmd.Env = append(slices.Clone(os.Environ()),
				fifoSwapHelperEnv+"=1",
				fifoSwapDirEnv+"="+dir,
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				if errors.Is(helperCtx.Err(), context.DeadlineExceeded) {
					t.Fatalf("ExportTraces helper timed out after %v on swapped-in FIFO without reader:\n%s", stagingLinuxSubprocessTimeout, out)
				}
				t.Fatalf("ExportTraces helper failed: %v\n%s", err, out)
			}
			wantPassPrefix := "--- PASS: " + t.Name() + " ("
			passed := false
			for line := range strings.SplitSeq(string(out), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), wantPassPrefix) {
					passed = true
					break
				}
			}
			if !passed {
				t.Fatalf("ExportTraces helper exited 0 without running %s:\n%s", t.Name(), out)
			}
			return
		}

		dir := os.Getenv(fifoSwapDirEnv)
		if dir == "" {
			dir = t.TempDir()
		}
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte("preexisting-before-fifo-swap\n"), 0o600); err != nil {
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
		var swapErr error
		renameCalled := false
		reopenCalls := 0

		origCreate := createTempOutput
		origClose := closeOutputFile
		origRemove := removeStagedOutput
		origRename := renameStagedOutput
		origReopen := reopenOutputFile
		t.Cleanup(func() {
			createTempOutput = origCreate
			closeOutputFile = origClose
			removeStagedOutput = origRemove
			renameStagedOutput = origRename
			reopenOutputFile = origReopen
		})

		createTempOutput = func(d, pattern string) (outputFile, error) {
			tf, cerr := os.CreateTemp(d, pattern)
			if cerr != nil {
				return nil, cerr
			}
			stagedPath = tf.Name()
			return tf, nil
		}
		closeOutputFile = func(f outputFile) error {
			cerr := origClose(f)
			if f == origFile {
				if rerr := os.Remove(outPath); rerr != nil {
					swapErr = fmt.Errorf("Remove outPath: %w", rerr)
				} else if ferr := unix.Mkfifo(outPath, 0o600); ferr != nil {
					swapErr = fmt.Errorf("Mkfifo outPath: %w", ferr)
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
		reopenOutputFile = func(name string) (outputFile, error) {
			reopenCalls++
			return origReopen(name)
		}

		sink := quarantinereplay.NewJSONWriterSink(w)
		exportErr := sink.ExportTraces(t.Context(), makeTraces("fifo-swap"))
		if swapErr != nil {
			t.Fatalf("FIFO swap hook failed: %v", swapErr)
		}

		if exportErr == nil || !strings.Contains(exportErr.Error(), "changed identity before commit") {
			t.Fatalf("ExportTraces() = %v, want changed identity before commit", exportErr)
		}
		if renameCalled {
			t.Fatal("renameStagedOutput called despite FIFO swap")
		}
		if reopenCalls != 0 {
			t.Fatalf("reopenCalls = %d, want 0 when destination verification failed", reopenCalls)
		}
		if removedPath != stagedPath {
			t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
		}
		if _, serr := os.Stat(stagedPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("staged temp %q still exists: %v", stagedPath, serr)
		}
		lfi, lerr := os.Lstat(outPath)
		if lerr != nil || lfi.Mode()&os.ModeNamedPipe == 0 {
			t.Fatalf("outPath Lstat = %v (%v), want FIFO preserved", lfi, lerr)
		}
	})

	t.Run("direct_reopen_on_fifo_and_symlink_fails_fast", func(t *testing.T) {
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

		res, ok := receiveLinuxValue(t, done, stagingLinuxWaitTimeout, "reopenPlatformOutputFile on FIFO without reader")
		if !ok {
			unblockFIFO(fifoNoReader)
			unblocked, drained := drainLinuxValue(t, done, stagingLinuxWaitTimeout, "reopenPlatformOutputFile unblock")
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
		if !errors.Is(err, unix.ELOOP) {
			t.Fatalf("reopenPlatformOutputFile(symlink) = %v, want ELOOP", err)
		}

		regFile, err := reopenPlatformOutputFile(symTarget)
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
			fl    int
			flErr error
		)
		if cerr := rawConn.Control(func(fd uintptr) {
			fl, flErr = unix.FcntlInt(fd, unix.F_GETFL, 0)
		}); cerr != nil {
			t.Fatalf("rawConn.Control() = %v", cerr)
		}
		if flErr != nil {
			t.Fatalf("FcntlInt(F_GETFL) = %v", flErr)
		}
		if fl&unix.O_NONBLOCK != 0 {
			t.Fatalf("F_GETFL flags = %#x, want O_NONBLOCK (%#x) cleared on reopened regular file", fl, unix.O_NONBLOCK)
		}
	})
}
