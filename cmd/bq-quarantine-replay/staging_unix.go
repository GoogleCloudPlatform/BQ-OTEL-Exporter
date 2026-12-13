// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"os"
	"syscall"
)

func hasMultipleHardLinks(fi os.FileInfo) bool {
	if fi == nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink > 1
}

func chownStagingFile(f outputFile, fi os.FileInfo) {
	if f == nil || fi == nil {
		return
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	if chowner, ok := f.(interface{ Chown(uid, gid int) error }); ok {
		_ = chowner.Chown(-1, int(st.Gid))
	}
}
