// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !linux

package main

import "os"

// Non-Linux Unix platforms (such as darwin and BSDs) store ACLs outside Linux
// posix_acl xattrs and cannot verify inherited ACL parity via portable pure-Go
// APIs; fail safe by falling back to in-place writes.
func supportsStagedACLVerification() bool {
	return false
}

func verifyStagedOutputSecurity(string, *os.File, os.FileInfo, outputFile, os.FileInfo) (bool, error) {
	return false, nil
}
