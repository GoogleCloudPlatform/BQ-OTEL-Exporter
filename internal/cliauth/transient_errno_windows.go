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
	winErrNetnameDeleted    = syscall.Errno(64)    // ERROR_NETNAME_DELETED
	winErrConnectionRefused = syscall.Errno(1225)  // ERROR_CONNECTION_REFUSED
	winErrGracefulDisc      = syscall.Errno(1226)  // ERROR_GRACEFUL_DISCONNECT
	winErrConnectionInvalid = syscall.Errno(1229)  // ERROR_CONNECTION_INVALID
	winErrNetworkUnreach    = syscall.Errno(1231)  // ERROR_NETWORK_UNREACHABLE
	winErrHostUnreach       = syscall.Errno(1232)  // ERROR_HOST_UNREACHABLE
	winErrConnectionAborted = syscall.Errno(1236)  // ERROR_CONNECTION_ABORTED
	winErrHostDown          = syscall.Errno(1256)  // ERROR_HOST_DOWN
	winWSAEnetdown          = syscall.Errno(10050) // WSAENETDOWN
	winWSAEnetunreach       = syscall.Errno(10051) // WSAENETUNREACH
	winWSAEnetreset         = syscall.Errno(10052) // WSAENETRESET
	winWSAEconnaborted      = syscall.Errno(10053) // WSAECONNABORTED
	winWSAEconnreset        = syscall.Errno(10054) // WSAECONNRESET
	winWSAEnotconn          = syscall.Errno(10057) // WSAENOTCONN
	winWSAEshutdown         = syscall.Errno(10058) // WSAESHUTDOWN
	winWSAEtimedout         = syscall.Errno(10060) // WSAETIMEDOUT
	winWSAEconnrefused      = syscall.Errno(10061) // WSAECONNREFUSED
	winWSAEhostdown         = syscall.Errno(10064) // WSAEHOSTDOWN
	winWSAEhostunreach      = syscall.Errno(10065) // WSAEHOSTUNREACH
)

func isTransientSocketErrno(err error) bool {
	return errors.Is(err, winWSAEconnrefused) ||
		errors.Is(err, winWSAEconnreset) ||
		errors.Is(err, winWSAEconnaborted) ||
		errors.Is(err, winWSAEnotconn) ||
		errors.Is(err, winWSAEshutdown) ||
		errors.Is(err, winWSAEnetdown) ||
		errors.Is(err, winWSAEnetunreach) ||
		errors.Is(err, winWSAEnetreset) ||
		errors.Is(err, winWSAEhostunreach) ||
		errors.Is(err, winWSAEhostdown) ||
		errors.Is(err, winWSAEtimedout) ||
		errors.Is(err, winErrNetnameDeleted) ||
		errors.Is(err, winErrConnectionRefused) ||
		errors.Is(err, winErrGracefulDisc) ||
		errors.Is(err, winErrConnectionInvalid) ||
		errors.Is(err, winErrNetworkUnreach) ||
		errors.Is(err, winErrHostUnreach) ||
		errors.Is(err, winErrConnectionAborted) ||
		errors.Is(err, winErrHostDown)
}
