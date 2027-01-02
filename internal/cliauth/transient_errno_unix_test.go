// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cliauth

import (
	"net"
	"os"
	"syscall"
	"testing"
)

func testTransientConnRefusedErrno() error { return syscall.ECONNREFUSED }
func testTransientConnResetErrno() error   { return syscall.ECONNRESET }

func TestIsTransientMetadataErrorUnixSocketErrnos(t *testing.T) {
	transient := []struct {
		name  string
		op    string
		errno syscall.Errno
	}{
		{name: "dial_econnrefused", op: "dial", errno: syscall.ECONNREFUSED},
		{name: "read_econnreset", op: "read", errno: syscall.ECONNRESET},
		{name: "write_econnaborted", op: "write", errno: syscall.ECONNABORTED},
		{name: "write_eshutdown", op: "write", errno: syscall.ESHUTDOWN},
		{name: "write_epipe", op: "write", errno: syscall.EPIPE},
		{name: "dial_enetunreach", op: "dial", errno: syscall.ENETUNREACH},
		{name: "dial_ehostunreach", op: "dial", errno: syscall.EHOSTUNREACH},
		{name: "dial_ehostdown", op: "dial", errno: syscall.EHOSTDOWN},
	}
	for _, tc := range transient {
		t.Run(tc.name, func(t *testing.T) {
			err := &net.OpError{
				Op:  tc.op,
				Net: "tcp",
				Err: &os.SyscallError{Syscall: tc.op, Err: tc.errno},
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
		{name: "dial_eacces", op: "dial", errno: syscall.EACCES},
		{name: "read_eacces", op: "read", errno: syscall.EACCES},
		{name: "dial_einval", op: "dial", errno: syscall.EINVAL},
		{name: "dial_enoent", op: "dial", errno: syscall.ENOENT},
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
