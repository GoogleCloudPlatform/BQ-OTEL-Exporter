// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package googlehttp

import "os"

// openCredentialsFileOS uses standard os.Open on non-Unix platforms because
// O_NONBLOCK FIFO open semantics are Unix-only. readBoundedCredentialsFile
// still validates that the opened descriptor is a regular file via f.Stat
// before reading.
func openCredentialsFileOS(path string) (*os.File, error) {
	return os.Open(path)
}
