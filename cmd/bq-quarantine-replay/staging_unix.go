// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// reopenPlatformOutputFile opens an existing output path write-only without
// following symlinks or blocking on a concurrently swapped FIFO or device node.
func reopenPlatformOutputFile(name string) (outputFile, error) {
	f, err := os.OpenFile(name, os.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("output %q changed identity while reopening", name)
	}
	rawConn, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	var setErr error
	if cerr := rawConn.Control(func(fd uintptr) {
		setErr = syscall.SetNonblock(int(fd), false)
	}); cerr != nil {
		_ = f.Close()
		return nil, cerr
	}
	if setErr != nil {
		_ = f.Close()
		return nil, setErr
	}
	return f, nil
}

// isStagingMetadataCapabilityErr reports whether err indicates a permission or
// unsupported-feature failure when adjusting or reading staged file metadata,
// where falling back to in-place writes is safe. Unexpected or I/O errors
// (such as EIO) return false so callers discard the temp file and fail closed.
func isStagingMetadataCapabilityErr(err error) bool {
	return errors.Is(err, os.ErrPermission) ||
		errors.Is(err, errors.ErrUnsupported) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOSYS)
}

func hasMultipleHardLinks(fi os.FileInfo) bool {
	if fi == nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink > 1
}

// chownStagingFile ensures the staged file's UID and GID match targetFI.
// It returns (true, nil) when ownership matches, (false, nil) when ownership
// cannot be matched or verified due to a capability/permission mismatch (so
// callers discard the staged file and fall back to in-place writes), and
// (false, err) when Stat or Chown fails with a non-capability/I/O error (so
// callers discard the staged file and fail closed).
func chownStagingFile(f outputFile, targetFI os.FileInfo) (bool, error) {
	if f == nil || targetFI == nil {
		return false, nil
	}
	targetSt, ok := targetFI.Sys().(*syscall.Stat_t)
	if !ok {
		return false, nil
	}
	stagedFI, err := f.Stat()
	if err != nil {
		return false, err
	}
	stagedSt, ok := stagedFI.Sys().(*syscall.Stat_t)
	if !ok {
		return false, nil
	}
	if stagedSt.Uid != targetSt.Uid || stagedSt.Gid != targetSt.Gid {
		chowner, ok := f.(interface{ Chown(uid, gid int) error })
		if !ok {
			return false, nil
		}
		if err := chowner.Chown(int(targetSt.Uid), int(targetSt.Gid)); err != nil {
			// fchown also returns EINVAL when targetSt's UID/GID is unmapped in a
			// user namespace / rootless container (or NFSv4 BADOWNER); fall back to
			// in-place writes rather than failing closed.
			if isStagingMetadataCapabilityErr(err) || errors.Is(err, syscall.EINVAL) {
				return false, nil
			}
			return false, err
		}
		afterFI, err := f.Stat()
		if err != nil {
			return false, err
		}
		afterSt, ok := afterFI.Sys().(*syscall.Stat_t)
		if !ok || afterSt.Uid != targetSt.Uid || afterSt.Gid != targetSt.Gid {
			return false, nil
		}
	}
	return true, nil
}
