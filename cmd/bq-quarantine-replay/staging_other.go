// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package main

import (
	"errors"
	"os"
)

func isStagingMetadataCapabilityErr(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, errors.ErrUnsupported)
}

func reopenPlatformOutputFile(name string) (outputFile, error) {
	return os.OpenFile(name, os.O_WRONLY, 0)
}

func hasMultipleHardLinks(os.FileInfo) bool {
	return false
}

func chownStagingFile(outputFile, os.FileInfo) (bool, error) {
	return false, nil
}

func supportsStagedACLVerification() bool {
	return false
}

func verifyStagedOutputSecurity(string, *os.File, os.FileInfo, outputFile, os.FileInfo) (bool, error) {
	return false, nil
}
