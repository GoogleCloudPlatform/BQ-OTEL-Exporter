// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package quarantinereplay

import (
	"fmt"
	"io/fs"
	"os"
)

// openOutputReadOnly reopens an existing output path read-only and verifies
// that the opened descriptor refers to a regular file.
func openOutputReadOnly(path string) (*os.File, fs.FileInfo, error) {
	return openOutputRegular(path, os.O_RDONLY)
}

// openOutputWriteOnly reopens an existing output path write-only and verifies
// that the opened descriptor refers to a regular file.
func openOutputWriteOnly(path string) (*os.File, fs.FileInfo, error) {
	return openOutputRegular(path, os.O_WRONLY)
}

func openOutputRegular(path string, flag int) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(path, flag, 0)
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
	return f, fi, nil
}
