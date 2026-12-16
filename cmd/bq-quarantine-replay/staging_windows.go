// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

var (
	queryWindowsFileLinkCount = getWindowsFileLinkCount
	queryWindowsFileSDDL      = getWindowsFileSDDL
)

func reopenPlatformOutputFile(name string) (outputFile, error) {
	return os.OpenFile(name, os.O_WRONLY, 0)
}

func isStagingMetadataCapabilityErr(err error) bool {
	return errors.Is(err, os.ErrPermission) ||
		errors.Is(err, errors.ErrUnsupported) ||
		errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, syscall.Errno(windows.ERROR_ACCESS_DENIED)) ||
		errors.Is(err, windows.ERROR_NOT_SUPPORTED) ||
		errors.Is(err, syscall.Errno(windows.ERROR_NOT_SUPPORTED)) ||
		errors.Is(err, windows.ERROR_CALL_NOT_IMPLEMENTED) ||
		errors.Is(err, syscall.Errno(windows.ERROR_CALL_NOT_IMPLEMENTED)) ||
		errors.Is(err, windows.ERROR_INVALID_FUNCTION) ||
		errors.Is(err, syscall.Errno(windows.ERROR_INVALID_FUNCTION))
}

func hasMultipleHardLinks(os.FileInfo) bool {
	return false
}

func chownStagingFile(outputFile, os.FileInfo) (bool, error) {
	return true, nil
}

func supportsStagedACLVerification() bool {
	return true
}

func verifyStagedOutputSecurity(_ string, targetFile *os.File, targetFI os.FileInfo, stagedFile outputFile, stagedFI os.FileInfo) (bool, error) {
	if targetFile == nil || targetFI == nil || stagedFile == nil || stagedFI == nil {
		return false, nil
	}
	if stagedFI.Mode().Perm() != targetFI.Mode().Perm() {
		return false, nil
	}
	multiLinks, ok, err := hasMultipleWindowsHardLinks(targetFile)
	if err != nil {
		return false, err
	}
	if !ok || multiLinks {
		return false, nil
	}
	targetSDDL, ok, err := readWindowsFileSDDL(targetFile)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	stagedSDDL, ok, err := readWindowsFileSDDL(stagedFile)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	return targetSDDL == stagedSDDL, nil
}

func hasMultipleWindowsHardLinks(f any) (bool, bool, error) {
	connProvider, ok := f.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return false, false, nil
	}
	rawConn, err := connProvider.SyscallConn()
	if err != nil {
		if isStagingMetadataCapabilityErr(err) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("accessing file handle for Windows link count: %w", err)
	}
	var (
		links   uint32
		infoErr error
	)
	if cerr := rawConn.Control(func(fd uintptr) {
		links, infoErr = queryWindowsFileLinkCount(windows.Handle(fd))
	}); cerr != nil {
		if isStagingMetadataCapabilityErr(cerr) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("controlling file handle for Windows link count: %w", cerr)
	}
	if infoErr != nil {
		if isStagingMetadataCapabilityErr(infoErr) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("reading Windows file link count: %w", infoErr)
	}
	return links > 1, true, nil
}

func getWindowsFileLinkCount(handle windows.Handle) (uint32, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return 0, err
	}
	return info.NumberOfLinks, nil
}

func readWindowsFileSDDL(f any) (string, bool, error) {
	connProvider, ok := f.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return "", false, nil
	}
	rawConn, err := connProvider.SyscallConn()
	if err != nil {
		if isStagingMetadataCapabilityErr(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("accessing file handle for Windows security descriptor: %w", err)
	}
	var (
		sddl   string
		sddlOK bool
		sdErr  error
	)
	if cerr := rawConn.Control(func(fd uintptr) {
		sddl, sddlOK, sdErr = queryWindowsFileSDDL(windows.Handle(fd))
	}); cerr != nil {
		if isStagingMetadataCapabilityErr(cerr) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("controlling file handle for Windows security descriptor: %w", cerr)
	}
	if sdErr != nil {
		if isStagingMetadataCapabilityErr(sdErr) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("reading Windows security descriptor: %w", sdErr)
	}
	if !sddlOK || sddl == "" {
		return "", false, nil
	}
	return sddl, true, nil
}

func getWindowsFileSDDL(handle windows.Handle) (string, bool, error) {
	const infoMask = windows.OWNER_SECURITY_INFORMATION |
		windows.GROUP_SECURITY_INFORMATION |
		windows.DACL_SECURITY_INFORMATION
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, infoMask)
	if err != nil {
		return "", false, err
	}
	if sd == nil || !sd.IsValid() {
		return "", false, nil
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return "", false, err
	}
	if owner == nil {
		return "", false, nil
	}
	group, _, err := sd.Group()
	if err != nil {
		return "", false, err
	}
	if group == nil {
		return "", false, nil
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return "", false, err
	}
	if dacl == nil {
		return "", false, nil
	}
	s := sd.String()
	if s == "" {
		return "", false, nil
	}
	return s, true, nil
}
