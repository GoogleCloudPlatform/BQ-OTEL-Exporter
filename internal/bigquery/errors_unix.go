// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package bigquery

import "syscall"

func isTransientSocketErrno(errno syscall.Errno) bool {
	if errno == syscall.EWOULDBLOCK {
		return true
	}
	switch errno {
	case syscall.ECONNREFUSED,
		syscall.ECONNRESET,
		syscall.ECONNABORTED,
		syscall.EPIPE,
		syscall.ENETUNREACH,
		syscall.EHOSTUNREACH,
		syscall.ENETDOWN,
		syscall.ENETRESET,
		syscall.EADDRNOTAVAIL,
		syscall.ETIMEDOUT,
		syscall.EAGAIN:
		return true
	default:
		return false
	}
}
