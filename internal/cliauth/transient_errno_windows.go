// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cliauth

import (
	"errors"
	"syscall"
)

// Winsock and Windows IOCP transient network error codes. Go's syscall.ECONN*
// constants on Windows are synthetic APPLICATION_ERROR values that do not
// match the real Winsock codes returned by wsarecv/wsasend/connectex.
const (
	winErrNetnameDeleted = syscall.Errno(64)    // ERROR_NETNAME_DELETED
	winWSAEnetunreach    = syscall.Errno(10051) // WSAENETUNREACH
	winWSAEconnaborted   = syscall.Errno(10053) // WSAECONNABORTED
	winWSAEconnreset     = syscall.Errno(10054) // WSAECONNRESET
	winWSAEtimedout      = syscall.Errno(10060) // WSAETIMEDOUT
	winWSAEconnrefused   = syscall.Errno(10061) // WSAECONNREFUSED
	winWSAEhostunreach   = syscall.Errno(10065) // WSAEHOSTUNREACH
)

func isTransientSocketErrno(err error) bool {
	return errors.Is(err, winWSAEconnrefused) ||
		errors.Is(err, winWSAEconnreset) ||
		errors.Is(err, winWSAEconnaborted) ||
		errors.Is(err, winWSAEnetunreach) ||
		errors.Is(err, winWSAEhostunreach) ||
		errors.Is(err, winWSAEtimedout) ||
		errors.Is(err, winErrNetnameDeleted)
}
