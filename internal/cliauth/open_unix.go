// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cliauth

import (
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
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

// inspectInheritedCredentialsFD reports whether path refers to an already-open
// anonymous kernel pipe or inherited regular file under /dev/fd/<n>,
// /dev/stdin, or (on Linux) /proc/self/fd/<n>, and returns the open
// descriptor's (dev, ino, size, kind) identity so callers can verify the opened
// file matches the exact descriptor target across platforms where stat(2) on
// devfs/fdescfs reports a different st_dev than fstat(2).
var inspectInheritedCredentialsFD = inspectInheritedCredentialsFDOS

func inspectInheritedCredentialsFDOS(path string) (inheritedFDIdentity, bool) {
	return inspectInheritedCredentialsFDForOS(runtime.GOOS, path, os.Readlink, os.Lstat, fstatInheritedFD)
}

func fstatInheritedFD(fd int) (inheritedFDIdentity, bool, error) {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return inheritedFDIdentity{}, false, err
	}
	if flags&unix.O_ACCMODE == unix.O_WRONLY {
		return inheritedFDIdentity{}, false, nil
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return inheritedFDIdentity{}, false, err
	}
	switch uint32(st.Mode) & unix.S_IFMT {
	case unix.S_IFIFO:
		return inheritedFDIdentity{
			dev:  uint64(st.Dev),
			ino:  uint64(st.Ino),
			kind: inheritedFDPipe,
		}, true, nil
	case unix.S_IFREG:
		return inheritedFDIdentity{
			dev:  uint64(st.Dev),
			ino:  uint64(st.Ino),
			size: int64(st.Size),
			kind: inheritedFDRegular,
		}, true, nil
	default:
		return inheritedFDIdentity{}, false, nil
	}
}

func parseInheritedFDPath(goos, cleaned string) (fd int, isDevStdin bool, ok bool) {
	if cleaned == "/dev/stdin" {
		return 0, true, true
	}
	var suffix string
	switch {
	case strings.HasPrefix(cleaned, "/dev/fd/"):
		suffix = strings.TrimPrefix(cleaned, "/dev/fd/")
	case goos == "linux" && strings.HasPrefix(cleaned, "/proc/self/fd/"):
		suffix = strings.TrimPrefix(cleaned, "/proc/self/fd/")
	default:
		return 0, false, false
	}
	if suffix == "" {
		return 0, false, false
	}
	for i := range len(suffix) {
		if suffix[i] < '0' || suffix[i] > '9' {
			return 0, false, false
		}
	}
	parsed, err := strconv.Atoi(suffix)
	if err != nil || parsed < 0 || strconv.Itoa(parsed) != suffix {
		return 0, false, false
	}
	return parsed, false, true
}

func isAllowedNonLinuxDevFDMode(mode fs.FileMode, kind inheritedFDKind) bool {
	if mode&fs.ModeSymlink != 0 {
		return false
	}
	// BSD /dev/fd/<n> and direct /dev/stdin entries can be character devices
	// (S_IFCHR -> fs.ModeDevice|fs.ModeCharDevice); the pre-open fstat(2) check
	// already verified fd <n> is an already-open S_IFIFO pipe or S_IFREG file.
	if mode&(fs.ModeDevice|fs.ModeCharDevice) == fs.ModeDevice|fs.ModeCharDevice {
		return kind == inheritedFDPipe || kind == inheritedFDRegular
	}
	switch kind {
	case inheritedFDPipe:
		return mode&fs.ModeNamedPipe != 0
	case inheritedFDRegular:
		return mode.IsRegular()
	default:
		return false
	}
}

func inspectInheritedCredentialsFDForOS(
	goos, path string,
	readlinkFn func(string) (string, error),
	lstatFn func(string) (fs.FileInfo, error),
	fstatFn func(int) (inheritedFDIdentity, bool, error),
) (inheritedFDIdentity, bool) {
	if path != filepath.Clean(path) {
		return inheritedFDIdentity{}, false
	}
	fd, isDevStdin, ok := parseInheritedFDPath(goos, path)
	if !ok {
		return inheritedFDIdentity{}, false
	}
	// Verify fd is already open as an S_IFIFO pipe or S_IFREG regular file in
	// this process before opening path so a writer-less named FIFO cannot block
	// os.Open(path) and regular-file descriptors carry their exact (dev, ino, size).
	fdID, ok, err := fstatFn(fd)
	if err != nil || !ok {
		return inheritedFDIdentity{}, false
	}
	if goos == "linux" {
		targetPath := path
		if isDevStdin {
			linkTarget, linkErr := readlinkFn(path)
			if linkErr != nil {
				return inheritedFDIdentity{}, false
			}
			if linkTarget != "/proc/self/fd/0" && linkTarget != "/dev/fd/0" && linkTarget != "fd/0" {
				return inheritedFDIdentity{}, false
			}
			targetPath = "/proc/self/fd/0"
		}
		target, linkErr := readlinkFn(targetPath)
		if linkErr != nil {
			return inheritedFDIdentity{}, false
		}
		switch fdID.kind {
		case inheritedFDPipe:
			if !strings.HasPrefix(target, "pipe:[") {
				return inheritedFDIdentity{}, false
			}
		case inheritedFDRegular:
			if !strings.HasPrefix(target, "/") {
				return inheritedFDIdentity{}, false
			}
		default:
			return inheritedFDIdentity{}, false
		}
		return fdID, true
	}
	lstatInfo, lstatErr := lstatFn(path)
	if lstatErr != nil {
		return inheritedFDIdentity{}, false
	}
	if isDevStdin && lstatInfo.Mode()&fs.ModeSymlink != 0 {
		target, linkErr := readlinkFn(path)
		if linkErr != nil || (target != "fd/0" && target != "./fd/0" && target != "/dev/fd/0") {
			return inheritedFDIdentity{}, false
		}
		lstatInfo, lstatErr = lstatFn("/dev/fd/0")
		if lstatErr != nil {
			return inheritedFDIdentity{}, false
		}
	}
	if !isAllowedNonLinuxDevFDMode(lstatInfo.Mode(), fdID.kind) {
		return inheritedFDIdentity{}, false
	}
	return fdID, true
}

var statInheritedCredentialsFile = statInheritedCredentialsFileOS

func statInheritedCredentialsFileOS(f *os.File) (inheritedFDIdentity, bool) {
	if f == nil {
		return inheritedFDIdentity{}, false
	}
	rawConn, err := f.SyscallConn()
	if err != nil {
		return inheritedFDIdentity{}, false
	}
	var (
		got     inheritedFDIdentity
		ok      bool
		statErr error
	)
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		if fd > math.MaxInt {
			statErr = unix.EBADF
			return
		}
		got, ok, statErr = fstatInheritedFD(int(fd))
	}); ctrlErr != nil || statErr != nil {
		return inheritedFDIdentity{}, false
	}
	return got, ok
}
