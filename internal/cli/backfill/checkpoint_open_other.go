// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package backfill

import "os"

// openCheckpointReadOnly uses os.Open on non-Unix platforms because O_NONBLOCK
// FIFO open semantics are Unix-only.
func openCheckpointReadOnly(path string) (*os.File, error) {
	return os.Open(path)
}

// openCheckpointAppendOnly opens path for append on non-Unix platforms.
func openCheckpointAppendOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
}

// openCheckpointWriteOnly opens path for partial-append rollback on non-Unix
// platforms.
func openCheckpointWriteOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY, 0o600)
}
