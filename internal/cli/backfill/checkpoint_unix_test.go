// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package backfill

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestCheckpointNonRegularPathsRejectedWithoutBlocking(t *testing.T) {
	dir := t.TempDir()

	// FIFO (named pipe): os.Open would block forever without a writer; Lstat
	// must reject it immediately.
	fifoPath := filepath.Join(dir, "cp.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	e := newTestEnv(t)
	cfg := e.config()
	cfg.CheckpointFile = fifoPath
	if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("FIFO checkpoint err = %v, want 'not a regular file'", err)
	}

	// Symlink to a regular file: Lstat rejects non-regular symlink paths.
	realFile := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}
	cfg.CheckpointFile = linkPath
	if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("symlink checkpoint err = %v, want 'not a regular file'", err)
	}
}
