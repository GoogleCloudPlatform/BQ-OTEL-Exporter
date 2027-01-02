// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package cliauth

import (
	"net"
	"os"
	"syscall"
	"testing"
)

func testTransientConnRefusedErrno() error { return winWSAEconnrefused }
func testTransientConnResetErrno() error   { return winWSAEconnreset }

func TestIsTransientMetadataErrorWindowsSocketErrnos(t *testing.T) {
	transient := []struct {
		name    string
		op      string
		syscall string
		errno   syscall.Errno
	}{
		{name: "dial_wsaeconnrefused", op: "dial", syscall: "connectex", errno: winWSAEconnrefused},
		{name: "read_wsaeconnreset", op: "read", syscall: "wsarecv", errno: winWSAEconnreset},
		{name: "write_wsaeconnaborted", op: "write", syscall: "wsasend", errno: winWSAEconnaborted},
		{name: "read_wsaenotconn", op: "read", syscall: "wsarecv", errno: winWSAEnotconn},
		{name: "write_wsaeshutdown", op: "write", syscall: "wsasend", errno: winWSAEshutdown},
		{name: "dial_wsaenetdown", op: "dial", syscall: "connectex", errno: winWSAEnetdown},
		{name: "dial_wsaenetunreach", op: "dial", syscall: "connectex", errno: winWSAEnetunreach},
		{name: "read_wsaenetreset", op: "read", syscall: "wsarecv", errno: winWSAEnetreset},
		{name: "dial_wsaehostunreach", op: "dial", syscall: "connectex", errno: winWSAEhostunreach},
		{name: "dial_wsaehostdown", op: "dial", syscall: "connectex", errno: winWSAEhostdown},
		{name: "read_wsaetimedout", op: "read", syscall: "wsarecv", errno: winWSAEtimedout},
		{name: "read_error_netname_deleted", op: "read", syscall: "wsarecv", errno: winErrNetnameDeleted},
		{name: "dial_error_connection_refused", op: "dial", syscall: "connectex", errno: winErrConnectionRefused},
		{name: "read_error_graceful_disconnect", op: "read", syscall: "wsarecv", errno: winErrGracefulDisc},
		{name: "read_error_connection_invalid", op: "read", syscall: "wsarecv", errno: winErrConnectionInvalid},
		{name: "dial_error_network_unreachable", op: "dial", syscall: "connectex", errno: winErrNetworkUnreach},
		{name: "dial_error_host_unreachable", op: "dial", syscall: "connectex", errno: winErrHostUnreach},
		{name: "write_error_connection_aborted", op: "write", syscall: "wsasend", errno: winErrConnectionAborted},
		{name: "read_error_host_down", op: "read", syscall: "wsarecv", errno: winErrHostDown},
	}
	for _, tc := range transient {
		t.Run(tc.name, func(t *testing.T) {
			err := &net.OpError{
				Op:  tc.op,
				Net: "tcp",
				Err: &os.SyscallError{Syscall: tc.syscall, Err: tc.errno},
			}
			if !isTransientSocketErrno(err) {
				t.Fatalf("isTransientSocketErrno(%v) = false, want true", err)
			}
			if !isTransientMetadataError(err) {
				t.Fatalf("isTransientMetadataError(%v) = false, want true", err)
			}
		})
	}

	nonTransient := []struct {
		name  string
		op    string
		errno syscall.Errno
	}{
		{name: "dial_error_file_not_found", op: "dial", errno: syscall.Errno(2)},
		{name: "dial_error_access_denied", op: "dial", errno: syscall.Errno(5)},
		{name: "read_error_access_denied", op: "read", errno: syscall.Errno(5)},
		{name: "dial_error_invalid_parameter", op: "dial", errno: syscall.Errno(87)},
		{name: "dial_error_bad_netpath", op: "dial", errno: syscall.Errno(53)},
		{name: "dial_error_bad_net_name", op: "dial", errno: syscall.Errno(67)},
	}
	for _, tc := range nonTransient {
		t.Run(tc.name, func(t *testing.T) {
			err := &net.OpError{
				Op:  tc.op,
				Net: "tcp",
				Err: &os.SyscallError{Syscall: tc.op, Err: tc.errno},
			}
			if isTransientSocketErrno(err) {
				t.Fatalf("isTransientSocketErrno(%v) = true, want false", err)
			}
			if isTransientMetadataError(err) {
				t.Fatalf("isTransientMetadataError(%v) = true, want false", err)
			}
		})
	}
}
