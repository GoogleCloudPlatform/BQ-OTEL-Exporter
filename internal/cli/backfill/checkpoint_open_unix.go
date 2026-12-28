// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package backfill

import (
	"os"

	"golang.org/x/sys/unix"
)

// openCheckpointReadOnly opens path with O_NONBLOCK so a writer-less FIFO
// swapped in after os.Lstat cannot block open(2) before f.Stat() rejects it.
// O_NONBLOCK has no effect on regular files.
func openCheckpointReadOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
}

// openCheckpointAppendOnly opens path for append with O_NONBLOCK so a
// reader-less FIFO swapped in after os.Lstat fails immediately with ENXIO
// instead of blocking open(2). O_NONBLOCK has no effect on regular files.
func openCheckpointAppendOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|unix.O_NONBLOCK, 0o600)
}

// openCheckpointWriteOnly opens path for partial-append rollback with
// O_NONBLOCK so a swapped-in FIFO fails immediately instead of blocking.
func openCheckpointWriteOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0o600)
}
