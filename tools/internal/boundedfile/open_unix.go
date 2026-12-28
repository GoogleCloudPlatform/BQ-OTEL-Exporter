// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package boundedfile

import (
	"os"

	"golang.org/x/sys/unix"
)

// openRegularReadOnly opens path with O_NONBLOCK so a FIFO swapped in after
// the pre-open Stat cannot block open(2) before f.Stat() rejects it.
// O_NONBLOCK has no effect on regular files.
func openRegularReadOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
}
