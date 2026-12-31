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
		{name: "dial_wsaenetunreach", op: "dial", syscall: "connectex", errno: winWSAEnetunreach},
		{name: "dial_wsaehostunreach", op: "dial", syscall: "connectex", errno: winWSAEhostunreach},
		{name: "read_wsaetimedout", op: "read", syscall: "wsarecv", errno: winWSAEtimedout},
		{name: "read_error_netname_deleted", op: "read", syscall: "wsarecv", errno: winErrNetnameDeleted},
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
		{name: "dial_error_access_denied", op: "dial", errno: syscall.Errno(5)},
		{name: "read_error_access_denied", op: "read", errno: syscall.Errno(5)},
		{name: "dial_error_invalid_parameter", op: "dial", errno: syscall.Errno(87)},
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
