// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

func hasMultipleHardLinks(os.FileInfo) bool {
	return false
}

func chownStagingFile(outputFile, os.FileInfo) (bool, error) {
	return true, nil
}

func supportsStagedACLVerification() bool {
	return true
}

func verifyStagedOutputSecurity(_ string, targetFile *os.File, targetFI os.FileInfo, stagedFile outputFile, stagedFI os.FileInfo) bool {
	if targetFile == nil || targetFI == nil || stagedFile == nil || stagedFI == nil {
		return false
	}
	if stagedFI.Mode().Perm() != targetFI.Mode().Perm() {
		return false
	}
	if hasMultipleWindowsHardLinks(targetFile) {
		return false
	}
	targetSDDL, ok := readWindowsFileSDDL(targetFile)
	if !ok {
		return false
	}
	stagedSDDL, ok := readWindowsFileSDDL(stagedFile)
	if !ok {
		return false
	}
	return targetSDDL == stagedSDDL
}

func hasMultipleWindowsHardLinks(f *os.File) bool {
	rawConn, err := f.SyscallConn()
	if err != nil {
		return true
	}
	var (
		info    windows.ByHandleFileInformation
		infoErr error
	)
	if cerr := rawConn.Control(func(fd uintptr) {
		infoErr = windows.GetFileInformationByHandle(windows.Handle(fd), &info)
	}); cerr != nil || infoErr != nil {
		return true
	}
	return info.NumberOfLinks > 1
}

func readWindowsFileSDDL(f any) (string, bool) {
	connProvider, ok := f.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return "", false
	}
	rawConn, err := connProvider.SyscallConn()
	if err != nil {
		return "", false
	}
	var (
		sd    *windows.SECURITY_DESCRIPTOR
		sdErr error
	)
	const infoMask = windows.OWNER_SECURITY_INFORMATION |
		windows.GROUP_SECURITY_INFORMATION |
		windows.DACL_SECURITY_INFORMATION
	if cerr := rawConn.Control(func(fd uintptr) {
		sd, sdErr = windows.GetSecurityInfo(windows.Handle(fd), windows.SE_FILE_OBJECT, infoMask)
	}); cerr != nil || sdErr != nil || sd == nil || !sd.IsValid() {
		return "", false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return "", false
	}
	group, _, err := sd.Group()
	if err != nil || group == nil {
		return "", false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return "", false
	}
	s := sd.String()
	if s == "" {
		return "", false
	}
	return s, true
}
