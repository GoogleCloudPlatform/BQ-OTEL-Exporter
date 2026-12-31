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

// inspectProcessSubstitutionPipe reports whether path refers to an already-open
// anonymous kernel pipe under /dev/fd/<n>, /dev/stdin, or (on Linux)
// /proc/self/fd/<n>, and returns the open descriptor's (dev, ino) identity so
// callers can verify the opened file matches the exact kernel pipe.
func inspectProcessSubstitutionPipe(path string) (pipeFDIdentity, bool) {
	return inspectProcessSubstitutionPipeForOS(runtime.GOOS, path, os.Readlink, os.Lstat, fstatPipeFD)
}

func fstatPipeFD(fd int) (pipeFDIdentity, bool, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return pipeFDIdentity{}, false, err
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFIFO {
		return pipeFDIdentity{}, false, nil
	}
	return pipeFDIdentity{
		dev: uint64(st.Dev),
		ino: uint64(st.Ino),
	}, true, nil
}

func parseProcessSubstitutionFDPath(goos, cleaned string) (fd int, isDevStdin bool, ok bool) {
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

func isAllowedNonLinuxDevFDMode(mode fs.FileMode) bool {
	if mode&fs.ModeSymlink != 0 {
		return false
	}
	if mode&fs.ModeNamedPipe != 0 {
		return true
	}
	// BSD /dev/fd/<n> and direct /dev/stdin entries are character devices
	// (S_IFCHR -> fs.ModeDevice|fs.ModeCharDevice); the pre-open fstat(2)
	// check already verified fd <n> is an already-open S_IFIFO pipe.
	return mode&(fs.ModeDevice|fs.ModeCharDevice) == fs.ModeDevice|fs.ModeCharDevice
}

func inspectProcessSubstitutionPipeForOS(
	goos, path string,
	readlinkFn func(string) (string, error),
	lstatFn func(string) (fs.FileInfo, error),
	fstatFn func(int) (pipeFDIdentity, bool, error),
) (pipeFDIdentity, bool) {
	cleaned := filepath.Clean(path)
	fd, isDevStdin, ok := parseProcessSubstitutionFDPath(goos, cleaned)
	if !ok {
		return pipeFDIdentity{}, false
	}
	// Verify fd is already open as an S_IFIFO pipe in this process before
	// opening path so a writer-less named FIFO cannot block os.Open(path).
	fdID, isFIFO, err := fstatFn(fd)
	if err != nil || !isFIFO {
		return pipeFDIdentity{}, false
	}
	if goos == "linux" {
		if isDevStdin {
			linkTarget, linkErr := readlinkFn(cleaned)
			if linkErr != nil {
				return pipeFDIdentity{}, false
			}
			if linkTarget != "/proc/self/fd/0" && linkTarget != "/dev/fd/0" && linkTarget != "fd/0" {
				return pipeFDIdentity{}, false
			}
			target, fdErr := readlinkFn("/proc/self/fd/0")
			if fdErr != nil || !strings.HasPrefix(target, "pipe:[") {
				return pipeFDIdentity{}, false
			}
			return fdID, true
		}
		target, linkErr := readlinkFn(cleaned)
		if linkErr != nil || !strings.HasPrefix(target, "pipe:[") {
			return pipeFDIdentity{}, false
		}
		return fdID, true
	}
	lstatInfo, lstatErr := lstatFn(cleaned)
	if lstatErr != nil {
		return pipeFDIdentity{}, false
	}
	if isDevStdin && lstatInfo.Mode()&fs.ModeSymlink != 0 {
		target, linkErr := readlinkFn(cleaned)
		if linkErr != nil || (target != "fd/0" && target != "/dev/fd/0") {
			return pipeFDIdentity{}, false
		}
		lstatInfo, lstatErr = lstatFn("/dev/fd/0")
		if lstatErr != nil {
			return pipeFDIdentity{}, false
		}
	}
	if !isAllowedNonLinuxDevFDMode(lstatInfo.Mode()) {
		return pipeFDIdentity{}, false
	}
	return fdID, true
}

func fileMatchesPipeIdentity(f *os.File, want pipeFDIdentity) bool {
	if f == nil {
		return false
	}
	rawConn, err := f.SyscallConn()
	if err != nil {
		return false
	}
	var (
		got     pipeFDIdentity
		isFIFO  bool
		statErr error
	)
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		if fd > math.MaxInt {
			statErr = unix.EBADF
			return
		}
		got, isFIFO, statErr = fstatPipeFD(int(fd))
	}); ctrlErr != nil || statErr != nil {
		return false
	}
	return isFIFO && got == want
}
