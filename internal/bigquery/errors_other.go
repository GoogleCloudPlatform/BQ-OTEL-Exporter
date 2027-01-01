// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package bigquery

import "syscall"

func isTransientSocketErrno(syscall.Errno) bool {
	return false
}

func isTransientPathErrno(syscall.Errno) bool {
	return false
}
