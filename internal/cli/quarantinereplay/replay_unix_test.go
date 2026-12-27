// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package quarantinereplay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOpenCheckpointRejectsNonRegularUnixPaths(t *testing.T) {
	t.Run("FIFO fails fast without blocking", func(t *testing.T) {
		fifoPath := filepath.Join(t.TempDir(), "replay.ckpt.fifo")
		if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("Mkfifo(%q): %v", fifoPath, err)
		}

		start := time.Now()
		err := runFIFOGuarded(t, fifoPath, 500*time.Millisecond, func() error {
			_, openErr := openCheckpoint(
				CheckpointConfig{Path: fifoPath, Source: "file:fifo.jsonl"},
				checkpointKindFile,
				Filter{},
				NewNopSink(),
			)
			return openErr
		})
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("openCheckpoint(fifo) = %v, want non-regular file error", err)
		}
		if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
			t.Errorf("openCheckpoint(fifo) took %v, want < 100ms", elapsed)
		}
	})

	t.Run("symlink to regular checkpoint is rejected", func(t *testing.T) {
		dir := t.TempDir()
		realPath := filepath.Join(dir, "real.ckpt")
		st := checkpointState{
			Version: checkpointVersion,
			Kind:    checkpointKindFile,
			Source:  "file:real.jsonl",
			Filter:  (Filter{}).fingerprint(),
		}
		if err := os.WriteFile(realPath, mustMarshalCheckpoint(t, st), 0o600); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(dir, "link.ckpt")
		if err := os.Symlink(realPath, linkPath); err != nil {
			t.Fatal(err)
		}

		_, err := openCheckpoint(
			CheckpointConfig{Path: linkPath, Source: "file:real.jsonl"},
			checkpointKindFile,
			Filter{},
			NewNopSink(),
		)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("openCheckpoint(symlink) = %v, want non-regular file error", err)
		}
	})

	t.Run("dangling symlink is rejected instead of initializing fresh checkpoint", func(t *testing.T) {
		dir := t.TempDir()
		linkPath := filepath.Join(dir, "dangling.ckpt")
		if err := os.Symlink(filepath.Join(dir, "missing.ckpt"), linkPath); err != nil {
			t.Fatal(err)
		}

		_, err := openCheckpoint(
			CheckpointConfig{Path: linkPath, Source: "file:dangling.jsonl"},
			checkpointKindFile,
			Filter{},
			NewNopSink(),
		)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("openCheckpoint(dangling symlink) = %v, want non-regular file error", err)
		}
	})
}
