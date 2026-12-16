// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"golang.org/x/sys/windows"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/quarantinereplay"
)

func TestIsStagingMetadataCapabilityErrWindows(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "os_err_permission", err: os.ErrPermission, want: true},
		{name: "errors_err_unsupported", err: errors.ErrUnsupported, want: true},
		{name: "windows_error_invalid_function", err: windows.ERROR_INVALID_FUNCTION, want: true},
		{name: "syscall_errno_invalid_function", err: syscall.Errno(windows.ERROR_INVALID_FUNCTION), want: true},
		{name: "path_error_syscall_errno_invalid_function", err: &os.PathError{Op: "chmod", Path: "out.tmp", Err: syscall.Errno(windows.ERROR_INVALID_FUNCTION)}, want: true},
		{name: "windows_error_not_supported", err: windows.ERROR_NOT_SUPPORTED, want: true},
		{name: "syscall_errno_not_supported", err: syscall.Errno(windows.ERROR_NOT_SUPPORTED), want: true},
		{name: "windows_error_access_denied", err: windows.ERROR_ACCESS_DENIED, want: true},
		{name: "syscall_errno_access_denied", err: syscall.Errno(windows.ERROR_ACCESS_DENIED), want: true},
		{name: "windows_error_call_not_implemented", err: windows.ERROR_CALL_NOT_IMPLEMENTED, want: true},
		{name: "syscall_errno_call_not_implemented", err: syscall.Errno(windows.ERROR_CALL_NOT_IMPLEMENTED), want: true},
		{name: "windows_error_io_device", err: windows.ERROR_IO_DEVICE, want: false},
		{name: "syscall_errno_io_device", err: syscall.Errno(windows.ERROR_IO_DEVICE), want: false},
		{name: "windows_error_crc", err: windows.ERROR_CRC, want: false},
		{name: "syscall_errno_crc", err: syscall.Errno(windows.ERROR_CRC), want: false},
		{name: "windows_error_file_corrupt", err: windows.ERROR_FILE_CORRUPT, want: false},
		{name: "windows_error_object_not_found", err: windows.ERROR_OBJECT_NOT_FOUND, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isStagingMetadataCapabilityErr(tc.err); got != tc.want {
				t.Fatalf("isStagingMetadataCapabilityErr(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestWindowsStagingSecurityErrorsAndFallbacks(t *testing.T) {
	makeTraces := func(name string) ptrace.Traces {
		td := ptrace.NewTraces()
		sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetName(name)
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
		return td
	}

	t.Run("chmod_syscall_errno_invalid_function_falls_back_in_place", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte("older-longer-windows-content\n"), 0o600); err != nil {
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
			return &spyTempFile{
				File:     tf,
				chmodErr: &os.PathError{Op: "chmod", Path: stagedPath, Err: syscall.Errno(windows.ERROR_INVALID_FUNCTION)},
			}, nil
		}
		removeStagedOutput = func(p string) error {
			removedPath = p
			return os.Remove(p)
		}

		if _, err := w.Write([]byte("short\n")); err != nil {
			t.Fatalf("Write() = %v, want nil in-place fallback", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close() = %v", err)
		}
		if removedPath != stagedPath {
			t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "short\n" {
			t.Fatalf("out.jsonl = %q, want %q", got, "short\n")
		}
	})

	t.Run("security_io_errors_fail_closed_and_preserve_original", func(t *testing.T) {
		const orig = "preexisting-windows-must-survive-io-err\n"
		for _, tc := range []struct {
			name      string
			linkFn    func(targetH, h windows.Handle) (uint32, error)
			sddlFn    func(targetH, h windows.Handle) (string, bool, error)
			wantErrno error
		}{
			{
				name: "link_count_io_device_error",
				linkFn: func(_, _ windows.Handle) (uint32, error) {
					return 0, windows.ERROR_IO_DEVICE
				},
				wantErrno: windows.ERROR_IO_DEVICE,
			},
			{
				name: "target_sddl_crc_error",
				linkFn: func(_, _ windows.Handle) (uint32, error) {
					return 1, nil
				},
				sddlFn: func(targetH, h windows.Handle) (string, bool, error) {
					if h == targetH {
						return "", false, syscall.Errno(windows.ERROR_CRC)
					}
					return "O:BAG:BAD:(A;;FA;;;BA)", true, nil
				},
				wantErrno: syscall.Errno(windows.ERROR_CRC),
			},
			{
				name: "staged_sddl_io_device_error",
				linkFn: func(_, _ windows.Handle) (uint32, error) {
					return 1, nil
				},
				sddlFn: func(targetH, h windows.Handle) (string, bool, error) {
					if h != targetH {
						return "", false, windows.ERROR_IO_DEVICE
					}
					return "O:BAG:BAD:(A;;FA;;;BA)", true, nil
				},
				wantErrno: windows.ERROR_IO_DEVICE,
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
				targetHandle := windows.Handle(origFile.Fd())
				w := newDeferredTruncateFile(origFile)
				t.Cleanup(func() { _ = w.Close() })

				var stagedPath string
				var removedPath string
				renameCalled := false

				origCreate := createTempOutput
				origRemove := removeStagedOutput
				origRename := renameStagedOutput
				origLinkQ := queryWindowsFileLinkCount
				origSDDLQ := queryWindowsFileSDDL
				t.Cleanup(func() {
					createTempOutput = origCreate
					removeStagedOutput = origRemove
					renameStagedOutput = origRename
					queryWindowsFileLinkCount = origLinkQ
					queryWindowsFileSDDL = origSDDLQ
				})

				createTempOutput = func(d, pattern string) (outputFile, error) {
					tf, cerr := os.CreateTemp(d, pattern)
					if cerr != nil {
						return nil, cerr
					}
					stagedPath = tf.Name()
					return tf, nil
				}
				removeStagedOutput = func(p string) error {
					removedPath = p
					return os.Remove(p)
				}
				renameStagedOutput = func(oldPath, newPath string) error {
					renameCalled = true
					return os.Rename(oldPath, newPath)
				}
				if tc.linkFn != nil {
					queryWindowsFileLinkCount = func(h windows.Handle) (uint32, error) {
						return tc.linkFn(targetHandle, h)
					}
				}
				if tc.sddlFn != nil {
					queryWindowsFileSDDL = func(h windows.Handle) (string, bool, error) {
						return tc.sddlFn(targetHandle, h)
					}
				}

				sink := quarantinereplay.NewJSONWriterSink(w)
				exportErr := sink.ExportTraces(t.Context(), makeTraces("win-io-err"))
				if !errors.Is(exportErr, tc.wantErrno) {
					t.Fatalf("ExportTraces() = %v, want %v", exportErr, tc.wantErrno)
				}
				if strings.Contains(exportErr.Error(), "rollback") {
					t.Fatalf("ExportTraces() = %v, unexpected rollback error", exportErr)
				}
				if renameCalled {
					t.Fatal("renameStagedOutput called after Windows security I/O error")
				}
				if removedPath != stagedPath {
					t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
				}
				if cerr := w.Close(); cerr != nil {
					t.Fatalf("Close() = %v", cerr)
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

	t.Run("security_capability_errors_and_hardlinks_fall_back_in_place", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			linkFn func(windows.Handle) (uint32, error)
			sddlFn func(windows.Handle) (string, bool, error)
		}{
			{
				name: "multiple_hardlinks",
				linkFn: func(windows.Handle) (uint32, error) {
					return 2, nil
				},
			},
			{
				name: "link_count_invalid_function",
				linkFn: func(windows.Handle) (uint32, error) {
					return 0, syscall.Errno(windows.ERROR_INVALID_FUNCTION)
				},
			},
			{
				name: "sddl_not_supported",
				linkFn: func(windows.Handle) (uint32, error) {
					return 1, nil
				},
				sddlFn: func(windows.Handle) (string, bool, error) {
					return "", false, windows.ERROR_NOT_SUPPORTED
				},
			},
			{
				name: "sddl_access_denied",
				linkFn: func(windows.Handle) (uint32, error) {
					return 1, nil
				},
				sddlFn: func(windows.Handle) (string, bool, error) {
					return "", false, windows.ERROR_ACCESS_DENIED
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				outPath := filepath.Join(dir, "out.jsonl")
				if err := os.WriteFile(outPath, []byte("older-longer-windows-fallback\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				w := newDeferredTruncateFile(origFile)
				t.Cleanup(func() { _ = w.Close() })

				origLinkQ := queryWindowsFileLinkCount
				origSDDLQ := queryWindowsFileSDDL
				origRename := renameStagedOutput
				t.Cleanup(func() {
					queryWindowsFileLinkCount = origLinkQ
					queryWindowsFileSDDL = origSDDLQ
					renameStagedOutput = origRename
				})
				renameCalled := false
				renameStagedOutput = func(oldPath, newPath string) error {
					renameCalled = true
					return os.Rename(oldPath, newPath)
				}
				if tc.linkFn != nil {
					queryWindowsFileLinkCount = tc.linkFn
				}
				if tc.sddlFn != nil {
					queryWindowsFileSDDL = tc.sddlFn
				}

				if _, err := w.Write([]byte("fallback\n")); err != nil {
					t.Fatalf("Write() = %v, want nil fallback", err)
				}
				if err := w.Close(); err != nil {
					t.Fatalf("Close() = %v", err)
				}
				if renameCalled {
					t.Fatal("renameStagedOutput called despite capability/hardlink fallback")
				}
				got, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != "fallback\n" {
					t.Fatalf("out.jsonl = %q, want %q", got, "fallback\n")
				}
			})
		}
	})

	t.Run("absent_dacl_security_descriptor_falls_back_in_place", func(t *testing.T) {
		absentDACLSD, err := windows.SecurityDescriptorFromString("O:BAG:BA")
		if err != nil {
			t.Fatalf("SecurityDescriptorFromString(O:BAG:BA): %v", err)
		}
		if _, _, daclErr := absentDACLSD.DACL(); !errors.Is(daclErr, windows.ERROR_OBJECT_NOT_FOUND) {
			t.Fatalf("absentDACLSD.DACL() err = %v, want ERROR_OBJECT_NOT_FOUND", daclErr)
		}

		origGetSec := getWindowsSecurityInfo
		origLinkQ := queryWindowsFileLinkCount
		origRename := renameStagedOutput
		origCreate := createTempOutput
		origRemove := removeStagedOutput
		t.Cleanup(func() {
			getWindowsSecurityInfo = origGetSec
			queryWindowsFileLinkCount = origLinkQ
			renameStagedOutput = origRename
			createTempOutput = origCreate
			removeStagedOutput = origRemove
		})
		getWindowsSecurityInfo = func(windows.Handle, windows.SE_OBJECT_TYPE, windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
			return absentDACLSD, nil
		}
		queryWindowsFileLinkCount = func(windows.Handle) (uint32, error) {
			return 1, nil
		}

		sddl, ok, err := getWindowsFileSDDL(0)
		if sddl != "" || ok || err != nil {
			t.Fatalf("getWindowsFileSDDL(absent DACL) = (%q, %v, %v), want (\"\", false, nil)", sddl, ok, err)
		}

		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte("older-longer-absent-dacl-content\n"), 0o600); err != nil {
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
		createTempOutput = func(d, pattern string) (outputFile, error) {
			tf, cerr := os.CreateTemp(d, pattern)
			if cerr != nil {
				return nil, cerr
			}
			stagedPath = tf.Name()
			return tf, nil
		}
		removeStagedOutput = func(p string) error {
			removedPath = p
			return os.Remove(p)
		}
		renameStagedOutput = func(oldPath, newPath string) error {
			renameCalled = true
			return os.Rename(oldPath, newPath)
		}

		if _, err := w.Write([]byte("absent-dacl\n")); err != nil {
			t.Fatalf("Write() = %v, want nil in-place fallback for absent DACL", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close() = %v", err)
		}
		if renameCalled {
			t.Fatal("renameStagedOutput called despite absent DACL fallback")
		}
		if removedPath != stagedPath {
			t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "absent-dacl\n" {
			t.Fatalf("out.jsonl = %q, want %q", got, "absent-dacl\n")
		}
	})
}
