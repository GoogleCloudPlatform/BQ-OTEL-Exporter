// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package bigquery

import (
	"syscall"

	"golang.org/x/sys/windows"
)

func isTransientSocketErrno(errno syscall.Errno) bool {
	switch errno {
	case windows.WSAECONNREFUSED,
		windows.WSAECONNRESET,
		windows.WSAECONNABORTED,
		windows.WSAENETUNREACH,
		windows.WSAEHOSTUNREACH,
		windows.WSAENETDOWN,
		windows.WSAENETRESET,
		windows.WSAEADDRNOTAVAIL,
		windows.WSAETIMEDOUT,
		windows.WSAEWOULDBLOCK,
		syscall.EPIPE,
		syscall.EAGAIN:
		return true
	default:
		return false
	}
}
