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

// chownStagingFile ensures the staged file's UID and GID match targetFI.
// If ownership cannot be matched or verified, callers must discard the staged
// file and fall back to in-place writes rather than changing permissions on a
// mismatched file.
func chownStagingFile(f outputFile, targetFI os.FileInfo) bool {
	if f == nil || targetFI == nil {
		return false
	}
	targetSt, ok := targetFI.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	stagedFI, err := f.Stat()
	if err != nil {
		return false
	}
	stagedSt, ok := stagedFI.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if stagedSt.Uid != targetSt.Uid || stagedSt.Gid != targetSt.Gid {
		chowner, ok := f.(interface{ Chown(uid, gid int) error })
		if !ok {
			return false
		}
		if err := chowner.Chown(int(targetSt.Uid), int(targetSt.Gid)); err != nil {
			return false
		}
		afterFI, err := f.Stat()
		if err != nil {
			return false
		}
		afterSt, ok := afterFI.Sys().(*syscall.Stat_t)
		if !ok || afterSt.Uid != targetSt.Uid || afterSt.Gid != targetSt.Gid {
			return false
		}
	}
	return true
}
