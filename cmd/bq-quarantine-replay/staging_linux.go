// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

var (
	readFDXattr   = readFDXattrBytes
	readPathXattr = readPathXattrBytes
)

func supportsStagedACLVerification() bool {
	return true
}

func verifyStagedOutputSecurity(
	targetDir string,
	targetFile *os.File,
	targetFI os.FileInfo,
	stagedFile outputFile,
	stagedFI os.FileInfo,
) bool {
	if targetDir == "" || targetFile == nil || targetFI == nil || stagedFile == nil || stagedFI == nil {
		return false
	}
	targetSt, ok := targetFI.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	stagedSt, ok := stagedFI.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if stagedSt.Uid != targetSt.Uid || stagedSt.Gid != targetSt.Gid {
		return false
	}
	const permMask = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky
	if stagedFI.Mode()&permMask != targetFI.Mode()&permMask {
		return false
	}

	targetACL, targetACLPresent, ok := readPosixACLFromFile(targetFile)
	if !ok {
		return false
	}
	stagedACL, stagedACLPresent, ok := readPosixACLFromFile(stagedFile)
	if !ok {
		return false
	}
	if targetACLPresent != stagedACLPresent || !bytes.Equal(targetACL, stagedACL) {
		return false
	}
	if !targetACLPresent {
		dirDefaultACL, dirHasDefaultACL, ok := readPosixDefaultACLFromPath(targetDir)
		if !ok || dirHasDefaultACL || len(dirDefaultACL) > 0 {
			return false
		}
	}

	for _, attr := range []string{"security.selinux", "security.capability", "system.nfs4_acl"} {
		tVal, tPresent, tOK := readOptionalXattrFromFile(targetFile, attr)
		if !tOK {
			return false
		}
		sVal, sPresent, sOK := readOptionalXattrFromFile(stagedFile, attr)
		if !sOK {
			return false
		}
		if tPresent != sPresent || !bytes.Equal(tVal, sVal) {
			return false
		}
	}
	return true
}

func readPosixACLFromFile(f any) ([]byte, bool, bool) {
	connProvider, ok := f.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return nil, false, false
	}
	rawConn, err := connProvider.SyscallConn()
	if err != nil {
		return nil, false, false
	}
	var (
		val     []byte
		present bool
		readErr error
	)
	if cerr := rawConn.Control(func(fd uintptr) {
		val, present, readErr = readFDXattr(int(fd), "system.posix_acl_access")
	}); cerr != nil {
		return nil, false, false
	}
	if readErr != nil {
		if errors.Is(readErr, unix.ENODATA) {
			return nil, false, true
		}
		return nil, false, false
	}
	return val, present, true
}

func readPosixDefaultACLFromPath(dir string) ([]byte, bool, bool) {
	val, present, err := readPathXattr(dir, "system.posix_acl_default")
	if err != nil {
		if errors.Is(err, unix.ENODATA) {
			return nil, false, true
		}
		return nil, false, false
	}
	return val, present, true
}

func readOptionalXattrFromFile(f any, attr string) ([]byte, bool, bool) {
	connProvider, ok := f.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return nil, false, false
	}
	rawConn, err := connProvider.SyscallConn()
	if err != nil {
		return nil, false, false
	}
	var (
		val     []byte
		present bool
		readErr error
	)
	if cerr := rawConn.Control(func(fd uintptr) {
		val, present, readErr = readFDXattr(int(fd), attr)
	}); cerr != nil {
		return nil, false, false
	}
	if readErr != nil {
		if errors.Is(readErr, unix.ENODATA) || errors.Is(readErr, unix.EOPNOTSUPP) || errors.Is(readErr, unix.ENOTSUP) {
			return nil, false, true
		}
		return nil, false, false
	}
	return val, present, true
}

func readFDXattrBytes(fd int, attr string) ([]byte, bool, error) {
	sz, err := unix.Fgetxattr(fd, attr, nil)
	if err != nil {
		if errors.Is(err, unix.ENODATA) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if sz == 0 {
		return nil, true, nil
	}
	for range 3 {
		buf := make([]byte, sz)
		n, err := unix.Fgetxattr(fd, attr, buf)
		if err == nil {
			return buf[:n], true, nil
		}
		if errors.Is(err, unix.ENODATA) {
			return nil, false, nil
		}
		if !errors.Is(err, unix.ERANGE) {
			return nil, false, err
		}
		sz, err = unix.Fgetxattr(fd, attr, nil)
		if err != nil {
			if errors.Is(err, unix.ENODATA) {
				return nil, false, nil
			}
			return nil, false, err
		}
		if sz == 0 {
			return nil, true, nil
		}
	}
	return nil, false, unix.ERANGE
}

func readPathXattrBytes(path, attr string) ([]byte, bool, error) {
	sz, err := unix.Getxattr(path, attr, nil)
	if err != nil {
		if errors.Is(err, unix.ENODATA) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if sz == 0 {
		return nil, true, nil
	}
	for range 3 {
		buf := make([]byte, sz)
		n, err := unix.Getxattr(path, attr, buf)
		if err == nil {
			return buf[:n], true, nil
		}
		if errors.Is(err, unix.ENODATA) {
			return nil, false, nil
		}
		if !errors.Is(err, unix.ERANGE) {
			return nil, false, err
		}
		sz, err = unix.Getxattr(path, attr, nil)
		if err != nil {
			if errors.Is(err, unix.ENODATA) {
				return nil, false, nil
			}
			return nil, false, err
		}
		if sz == 0 {
			return nil, true, nil
		}
	}
	return nil, false, unix.ERANGE
}
