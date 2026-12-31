// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cliauth

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// openRegularFile opens path with O_NONBLOCK so a writer-less FIFO cannot block
// open(2) before f.Stat() rejects non-regular files. O_NONBLOCK has no effect
// on regular files. Replaced in Unix tests to exercise TOCTOU swaps.
var openRegularFile = openRegularFileOS

func openRegularFileOS(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
}

// isProcessSubstitutionPipe reports whether path refers to an already-open
// anonymous kernel pipe under /dev/fd/<n> or /proc/self/fd/<n> (such as shell
// process substitution <(cmd)), as opposed to a named filesystem FIFO.
func isProcessSubstitutionPipe(path string, info fs.FileInfo) bool {
	if info.Mode()&fs.ModeNamedPipe == 0 {
		return false
	}
	cleaned := filepath.Clean(path)
	var suffix string
	switch {
	case strings.HasPrefix(cleaned, "/dev/fd/"):
		suffix = strings.TrimPrefix(cleaned, "/dev/fd/")
	case strings.HasPrefix(cleaned, "/proc/self/fd/"):
		suffix = strings.TrimPrefix(cleaned, "/proc/self/fd/")
	default:
		return false
	}
	if suffix == "" {
		return false
	}
	for i := range len(suffix) {
		if suffix[i] < '0' || suffix[i] > '9' {
			return false
		}
	}
	target, err := os.Readlink(cleaned)
	return err == nil && strings.HasPrefix(target, "pipe:[")
}
