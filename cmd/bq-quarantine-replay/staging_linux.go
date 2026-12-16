// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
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

func verifyStagedOutputSecurity(targetDir string, targetFile *os.File, targetFI os.FileInfo, stagedFile outputFile, stagedFI os.FileInfo) (bool, error) {
	if targetDir == "" || targetFile == nil || targetFI == nil || stagedFile == nil || stagedFI == nil {
		return false, nil
	}
	targetSt, ok := targetFI.Sys().(*syscall.Stat_t)
	if !ok {
		return false, nil
	}
	stagedSt, ok := stagedFI.Sys().(*syscall.Stat_t)
	if !ok {
		return false, nil
	}
	if stagedSt.Uid != targetSt.Uid || stagedSt.Gid != targetSt.Gid {
		return false, nil
	}
	const permMask = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky
	if stagedFI.Mode()&permMask != targetFI.Mode()&permMask {
		return false, nil
	}

	targetACL, targetACLPresent, ok, err := readPOSIXACLFromFile(targetFile)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	stagedACL, stagedACLPresent, ok, err := readPOSIXACLFromFile(stagedFile)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	if targetACLPresent != stagedACLPresent || !bytes.Equal(targetACL, stagedACL) {
		return false, nil
	}
	if !targetACLPresent {
		dirDefaultACL, dirHasDefaultACL, ok, err := readPOSIXDefaultACLFromPath(targetDir)
		if err != nil {
			return false, err
		}
		if !ok || dirHasDefaultACL || len(dirDefaultACL) > 0 {
			return false, nil
		}
	}

	for _, attr := range []string{"security.selinux", "security.capability", "system.nfs4_acl"} {
		tVal, tPresent, tOK, err := readOptionalXattrFromFile(targetFile, attr)
		if err != nil {
			return false, err
		}
		if !tOK {
			return false, nil
		}
		sVal, sPresent, sOK, err := readOptionalXattrFromFile(stagedFile, attr)
		if err != nil {
			return false, err
		}
		if !sOK {
			return false, nil
		}
		if tPresent != sPresent || !bytes.Equal(tVal, sVal) {
			return false, nil
		}
	}
	return true, nil
}

func readPOSIXACLFromFile(f any) ([]byte, bool, bool, error) {
	connProvider, ok := f.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return nil, false, false, nil
	}
	rawConn, err := connProvider.SyscallConn()
	if err != nil {
		if isStagingMetadataCapabilityErr(err) {
			return nil, false, false, nil
		}
		return nil, false, false, fmt.Errorf("accessing file descriptor for POSIX ACL xattr: %w", err)
	}
	var (
		val     []byte
		present bool
		readErr error
	)
	if cerr := rawConn.Control(func(fd uintptr) {
		val, present, readErr = readFDXattr(int(fd), "system.posix_acl_access")
	}); cerr != nil {
		if isStagingMetadataCapabilityErr(cerr) {
			return nil, false, false, nil
		}
		return nil, false, false, fmt.Errorf("controlling file descriptor for POSIX ACL xattr: %w", cerr)
	}
	if readErr != nil {
		if errors.Is(readErr, unix.ENODATA) {
			return nil, false, true, nil
		}
		if isStagingMetadataCapabilityErr(readErr) {
			return nil, false, false, nil
		}
		return nil, false, false, fmt.Errorf("reading POSIX ACL xattr: %w", readErr)
	}
	return val, present, true, nil
}

func readPOSIXDefaultACLFromPath(dir string) ([]byte, bool, bool, error) {
	val, present, err := readPathXattr(dir, "system.posix_acl_default")
	if err != nil {
		if errors.Is(err, unix.ENODATA) {
			return nil, false, true, nil
		}
		if isStagingMetadataCapabilityErr(err) {
			return nil, false, false, nil
		}
		return nil, false, false, fmt.Errorf("reading directory default POSIX ACL xattr: %w", err)
	}
	return val, present, true, nil
}

func readOptionalXattrFromFile(f any, attr string) ([]byte, bool, bool, error) {
	connProvider, ok := f.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return nil, false, false, nil
	}
	rawConn, err := connProvider.SyscallConn()
	if err != nil {
		if isStagingMetadataCapabilityErr(err) {
			return nil, false, false, nil
		}
		return nil, false, false, fmt.Errorf("accessing file descriptor for xattr %q: %w", attr, err)
	}
	var (
		val     []byte
		present bool
		readErr error
	)
	if cerr := rawConn.Control(func(fd uintptr) {
		val, present, readErr = readFDXattr(int(fd), attr)
	}); cerr != nil {
		if isStagingMetadataCapabilityErr(cerr) {
			return nil, false, false, nil
		}
		return nil, false, false, fmt.Errorf("controlling file descriptor for xattr %q: %w", attr, cerr)
	}
	if readErr != nil {
		if errors.Is(readErr, unix.ENODATA) || errors.Is(readErr, unix.EOPNOTSUPP) || errors.Is(readErr, unix.ENOTSUP) {
			return nil, false, true, nil
		}
		if isStagingMetadataCapabilityErr(readErr) {
			return nil, false, false, nil
		}
		return nil, false, false, fmt.Errorf("reading xattr %q: %w", attr, readErr)
	}
	return val, present, true, nil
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
