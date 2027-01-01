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

func isTransientPathErrno(errno syscall.Errno) bool {
	if errno == syscall.EWOULDBLOCK {
		return true
	}
	switch errno {
	case windows.ERROR_TOO_MANY_OPEN_FILES,
		windows.ERROR_NOT_ENOUGH_MEMORY,
		windows.ERROR_OUTOFMEMORY,
		windows.ERROR_SHARING_VIOLATION,
		windows.ERROR_LOCK_VIOLATION,
		windows.ERROR_SEM_TIMEOUT,
		windows.ERROR_BUSY,
		windows.ERROR_OPERATION_ABORTED,
		windows.ERROR_IO_DEVICE,
		windows.ERROR_RETRY,
		windows.ERROR_NO_SYSTEM_RESOURCES,
		windows.ERROR_TIMEOUT,
		windows.WSAENOBUFS,
		syscall.EMFILE,
		syscall.ENFILE,
		syscall.EINTR,
		syscall.EAGAIN,
		syscall.EIO,
		syscall.ETIMEDOUT,
		syscall.ENOMEM:
		return true
	default:
		return false
	}
}
