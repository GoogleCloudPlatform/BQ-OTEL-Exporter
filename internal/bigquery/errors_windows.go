// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package bigquery

import (
	"syscall"

	"golang.org/x/sys/windows"
)

func isTransientSocketErrno(errno syscall.Errno) bool {
	if errno == syscall.EWOULDBLOCK {
		return true
	}
	switch errno {
	case windows.WSAECONNREFUSED,
		windows.WSAECONNRESET,
		windows.WSAECONNABORTED,
		windows.WSAENOTCONN,
		windows.WSAESHUTDOWN,
		windows.WSAENETUNREACH,
		windows.WSAEHOSTUNREACH,
		windows.WSAEHOSTDOWN,
		windows.WSAENETDOWN,
		windows.WSAENETRESET,
		windows.WSAEADDRNOTAVAIL,
		windows.WSAETIMEDOUT,
		windows.WSAEWOULDBLOCK,
		windows.ERROR_CONNECTION_ABORTED,
		windows.ERROR_CONNECTION_REFUSED,
		windows.ERROR_CONNECTION_INVALID,
		windows.ERROR_GRACEFUL_DISCONNECT,
		windows.ERROR_NETWORK_UNREACHABLE,
		windows.ERROR_HOST_UNREACHABLE,
		windows.ERROR_HOST_DOWN,
		syscall.ECONNREFUSED,
		syscall.ECONNRESET,
		syscall.ECONNABORTED,
		syscall.ENOTCONN,
		syscall.ESHUTDOWN,
		syscall.EPIPE,
		syscall.ENETUNREACH,
		syscall.EHOSTUNREACH,
		syscall.EHOSTDOWN,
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
		windows.ERROR_NETWORK_BUSY,
		windows.ERROR_DEV_NOT_EXIST,
		windows.ERROR_UNEXP_NET_ERR,
		windows.ERROR_NETNAME_DELETED,
		windows.ERROR_NET_WRITE_FAULT,
		windows.ERROR_NOT_CONNECTED,
		windows.ERROR_VC_DISCONNECTED,
		windows.ERROR_WORKING_SET_QUOTA,
		windows.ERROR_COMMITMENT_LIMIT,
		windows.WSAENOBUFS,
		syscall.EMFILE,
		syscall.ENFILE,
		syscall.EINTR,
		syscall.EAGAIN,
		syscall.EIO,
		syscall.ETIMEDOUT,
		syscall.ENOMEM,
		syscall.ENOBUFS,
		syscall.EBUSY,
		syscall.ESTALE:
		return true
	default:
		return false
	}
}
