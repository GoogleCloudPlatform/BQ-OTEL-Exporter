// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIUnixOutputBehavior(t *testing.T) {
	t.Run("deferred_truncate/symlink_output_writes_through_without_replacing_symlink", func(t *testing.T) {
		dir := t.TempDir()
		targetPath := filepath.Join(dir, "target.jsonl")
		linkPath := filepath.Join(dir, "link.jsonl")
		if err := os.WriteFile(targetPath, bytes.Repeat([]byte("old-target-data\n"), 10), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(targetPath, linkPath); err != nil {
			t.Fatalf("os.Symlink(%s, %s): %v", targetPath, linkPath, err)
		}
		f, err := os.OpenFile(linkPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(f)
		if _, err := w.Write([]byte("new-line\n")); err != nil {
			_ = w.Close()
			t.Fatalf("Write through symlink: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		lfi, err := os.Lstat(linkPath)
		if err != nil {
			t.Fatal(err)
		}
		if lfi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("%q is no longer a symlink (mode=%v)", linkPath, lfi.Mode())
		}
		got, err := os.ReadFile(targetPath)
		if err != nil {
			t.Fatal(err)
		}
		if want := "new-line\n"; string(got) != want {
			t.Fatalf("target.jsonl = %q, want %q", got, want)
		}
	})

	t.Run("deferred_truncate/read_only_parent_dir_falls_back_to_in_place_write_before_truncate", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores 0500 directory write permission restrictions")
		}
		dir := filepath.Join(t.TempDir(), "rodir")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte("older-longer-contents\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		if tf, cerr := os.CreateTemp(dir, ".precheck-*"); cerr == nil {
			_ = tf.Close()
			_ = os.Remove(tf.Name())
			t.Fatalf("precondition CreateTemp in 0500 dir %q succeeded, want fs.ErrPermission", dir)
		} else if !errors.Is(cerr, fs.ErrPermission) {
			t.Fatalf("precondition CreateTemp in 0500 dir %q err = %v, want fs.ErrPermission", dir, cerr)
		}
		f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(f)
		if _, err := w.Write([]byte("short\n")); err != nil {
			_ = w.Close()
			t.Fatalf("Write in 0500 dir: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if want := "short\n"; string(got) != want {
			t.Fatalf("out.jsonl = %q, want %q", got, want)
		}
	})

	t.Run("deferred_truncate/staging_prerename_identity_change_fails_closed/destination_replaced_with_symlink_before_rename", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-before-concurrent-swap\n"
		const newer = "newer-destination-from-other-writer\n"
		runStagingPrerenameIdentityChangeCase(t, stagingPrerenameIdentityCase{
			name:            "destination_replaced_with_symlink_before_rename",
			origContent:     orig,
			wantErrSubstr:   "changed identity before commit",
			wantDestContent: newer,
			wantTmpRemoved:  true,
			mutateOnOrigClose: func(t *testing.T, dir, outPath, _ string) {
				symTarget := filepath.Join(dir, "symlink-target.jsonl")
				if werr := os.WriteFile(symTarget, []byte(newer), 0o600); werr != nil {
					t.Errorf("WriteFile symTarget: %v", werr)
				} else if rerr := os.Remove(outPath); rerr != nil {
					t.Errorf("Remove outPath: %v", rerr)
				} else if serr := os.Symlink(symTarget, outPath); serr != nil {
					t.Errorf("Symlink outPath: %v", serr)
				}
			},
			verifyDest: func(t *testing.T, outPath string) {
				lfi, lerr := os.Lstat(outPath)
				if lerr != nil || lfi.Mode()&os.ModeSymlink == 0 {
					t.Fatalf("outPath Lstat = %v (%v), want symlink preserved", lfi, lerr)
				}
			},
		})
	})

	t.Run("checkpoint/mode_0200_preserves_pending_newline_after_filtered_run", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores 0200 read permission restrictions")
		}
		dir := t.TempDir()
		inPath := filepath.Join(dir, "in.ndjson")
		outPath := filepath.Join(dir, "out.ndjson")
		cpPath := filepath.Join(dir, "replay.checkpoint.json")
		t.Cleanup(func() { _ = os.Chmod(outPath, 0o600) })

		seed := `{"signal":"spans","otlp":{"seed":1}}`
		if err := os.WriteFile(outPath, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		filteredRec := strings.Replace(quarantineLine(t, "filtered-span"), `"error_code":"OVERSIZE_ROW"`, `"error_code":"SKIP_ME"`, 1)
		matchingRec := quarantineLine(t, "matching-span")
		if err := os.WriteFile(inPath, []byte(filteredRec), 0o600); err != nil {
			t.Fatal(err)
		}

		var out1, err1 bytes.Buffer
		if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-error-code=OVERSIZE_ROW", "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out1, &err1); code != 0 {
			t.Fatalf("filtered checkpoint run failed: code=%d stderr=%s", code, err1.String())
		}

		if err := os.Chmod(outPath, 0o200); err != nil {
			t.Fatal(err)
		}
		if _, readErr := os.ReadFile(outPath); !errors.Is(readErr, fs.ErrPermission) {
			t.Fatalf("precondition ReadFile(0200 %s) = %v, want fs.ErrPermission", outPath, readErr)
		}
		if err := os.WriteFile(inPath, []byte(filteredRec+matchingRec), 0o600); err != nil {
			t.Fatal(err)
		}
		var out2, err2 bytes.Buffer
		if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-error-code=OVERSIZE_ROW", "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out2, &err2); code != 0 {
			t.Fatalf("mode 0200 resume failed: code=%d stderr=%s", code, err2.String())
		}

		if err := os.Chmod(outPath, 0o600); err != nil {
			t.Fatal(err)
		}
		finalBytes, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(finalBytes), "\n"), "\n")
		if len(lines) != 2 || lines[0] != seed || !json.Valid([]byte(lines[1])) || !strings.Contains(lines[1], "matching-span") {
			t.Fatalf("mode 0200 resume dropped pending newline: %q", string(finalBytes))
		}
	})
}
