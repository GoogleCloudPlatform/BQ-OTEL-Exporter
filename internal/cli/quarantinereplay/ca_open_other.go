// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package quarantinereplay

import "os"

// openOTLPCAFile uses standard blocking os.Open on non-Unix platforms because
// O_NONBLOCK FIFO open semantics are Unix-only. LoadOTLPCAFile still validates
// that the opened descriptor is a regular file via f.Stat() prior to reading.
func openOTLPCAFile(path string) (*os.File, error) {
	return os.Open(path)
}
