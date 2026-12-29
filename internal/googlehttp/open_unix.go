// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package googlehttp

import (
	"os"

	"golang.org/x/sys/unix"
)

// openCredentialsFileOS opens path with O_NONBLOCK so a writer-less FIFO
// swapped in between os.Stat and open(2) cannot block sync.Once before
// f.Stat rejects non-regular files. O_NONBLOCK has no effect on regular files.
func openCredentialsFileOS(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
}
