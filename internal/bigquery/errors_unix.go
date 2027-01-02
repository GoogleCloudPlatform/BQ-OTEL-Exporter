// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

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
	case syscall.EMFILE,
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
