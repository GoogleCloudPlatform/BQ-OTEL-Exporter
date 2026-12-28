// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package boundedfile

import "os"

// openRegularReadOnly uses os.Open on non-Unix platforms because O_NONBLOCK
// FIFO open semantics are Unix-only.
func openRegularReadOnly(path string) (*os.File, error) {
	return os.Open(path)
}
