// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package quarantinereplay

import (
	"os"

	"golang.org/x/sys/unix"
)

// openOTLPCAFile opens path with O_NONBLOCK so a writer-less FIFO cannot block
// open(2) before f.Stat() rejects non-regular files. O_NONBLOCK has no effect on
// regular files.
func openOTLPCAFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
}
