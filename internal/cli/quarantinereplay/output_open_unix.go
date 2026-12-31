// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package quarantinereplay

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// openOutputReadOnly reopens an existing output path read-only without
// blocking on a concurrently swapped FIFO or device node. It deliberately
// omits O_NOFOLLOW so symlinked output paths pointing to regular files keep
// working; callers also verify descriptor identity via os.SameFile.
func openOutputReadOnly(path string) (*os.File, fs.FileInfo, error) {
	return openOutputRegular(path, os.O_RDONLY)
}

// openOutputWriteOnly reopens an existing output path write-only without
// blocking on a concurrently swapped FIFO or device node. It deliberately
// omits O_NOFOLLOW so symlinked output paths pointing to regular files keep
// working; callers also verify descriptor identity via os.SameFile.
func openOutputWriteOnly(path string) (*os.File, fs.FileInfo, error) {
	return openOutputRegular(path, os.O_WRONLY)
}

func openOutputRegular(path string, flag int) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(path, flag|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("quarantine output %q is not a regular file (mode %s)", path, fi.Mode())
	}
	rawConn, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	var setErr error
	if cerr := rawConn.Control(func(fd uintptr) {
		setErr = syscall.SetNonblock(int(fd), false)
	}); cerr != nil {
		_ = f.Close()
		return nil, nil, cerr
	}
	if setErr != nil {
		_ = f.Close()
		return nil, nil, setErr
	}
	return f, fi, nil
}
