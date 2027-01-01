// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package bigquery

import (
	"fmt"
	"io/fs"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsTransientAndPermanentErrnos(t *testing.T) {
	retryableUnavailable := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	retryableConnection := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	permanentAuth := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}

	transientPathErrnos := []struct {
		name  string
		errno syscall.Errno
	}{
		{name: "ERROR_TOO_MANY_OPEN_FILES", errno: windows.ERROR_TOO_MANY_OPEN_FILES},
		{name: "ERROR_NOT_ENOUGH_MEMORY", errno: windows.ERROR_NOT_ENOUGH_MEMORY},
		{name: "ERROR_OUTOFMEMORY", errno: windows.ERROR_OUTOFMEMORY},
		{name: "ERROR_SHARING_VIOLATION", errno: windows.ERROR_SHARING_VIOLATION},
		{name: "ERROR_LOCK_VIOLATION", errno: windows.ERROR_LOCK_VIOLATION},
		{name: "ERROR_SEM_TIMEOUT", errno: windows.ERROR_SEM_TIMEOUT},
		{name: "ERROR_BUSY", errno: windows.ERROR_BUSY},
		{name: "ERROR_OPERATION_ABORTED", errno: windows.ERROR_OPERATION_ABORTED},
		{name: "ERROR_IO_DEVICE", errno: windows.ERROR_IO_DEVICE},
		{name: "ERROR_RETRY", errno: windows.ERROR_RETRY},
		{name: "ERROR_NO_SYSTEM_RESOURCES", errno: windows.ERROR_NO_SYSTEM_RESOURCES},
		{name: "ERROR_TIMEOUT", errno: windows.ERROR_TIMEOUT},
		{name: "ERROR_NETWORK_BUSY", errno: windows.ERROR_NETWORK_BUSY},
		{name: "ERROR_DEV_NOT_EXIST", errno: windows.ERROR_DEV_NOT_EXIST},
		{name: "ERROR_UNEXP_NET_ERR", errno: windows.ERROR_UNEXP_NET_ERR},
		{name: "ERROR_NETNAME_DELETED", errno: windows.ERROR_NETNAME_DELETED},
		{name: "ERROR_NET_WRITE_FAULT", errno: windows.ERROR_NET_WRITE_FAULT},
		{name: "ERROR_WORKING_SET_QUOTA", errno: windows.ERROR_WORKING_SET_QUOTA},
		{name: "ERROR_COMMITMENT_LIMIT", errno: windows.ERROR_COMMITMENT_LIMIT},
		{name: "WSAENOBUFS", errno: windows.WSAENOBUFS},
		{name: "syscall_ENOBUFS", errno: syscall.ENOBUFS},
		{name: "syscall_EBUSY", errno: syscall.EBUSY},
		{name: "syscall_ESTALE", errno: syscall.ESTALE},
	}
	for _, tc := range transientPathErrnos {
		t.Run("transient_path_"+tc.name, func(t *testing.T) {
			if !IsTransientPathErrno(tc.errno) {
				t.Fatalf("IsTransientPathErrno(%v) = false, want true", tc.errno)
			}
			err := &fs.PathError{Op: "open", Path: `C:\otel\bq-sa.json`, Err: tc.errno}
			if got := ClassifyClientError(err); got != retryableUnavailable {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", err, got, retryableUnavailable)
			}
		})
	}

	permanentPathErrnos := []struct {
		name  string
		errno syscall.Errno
	}{
		{name: "ERROR_FILE_NOT_FOUND", errno: windows.ERROR_FILE_NOT_FOUND},
		{name: "ERROR_ACCESS_DENIED", errno: windows.ERROR_ACCESS_DENIED},
		{name: "ERROR_PATH_NOT_FOUND", errno: windows.ERROR_PATH_NOT_FOUND},
		{name: "ERROR_INVALID_NAME", errno: windows.ERROR_INVALID_NAME},
	}
	for _, tc := range permanentPathErrnos {
		t.Run("permanent_path_"+tc.name, func(t *testing.T) {
			if IsTransientPathErrno(tc.errno) {
				t.Fatalf("IsTransientPathErrno(%v) = true, want false", tc.errno)
			}
			if IsTransientSocketErrno(tc.errno) {
				t.Fatalf("IsTransientSocketErrno(%v) = true, want false", tc.errno)
			}
			err := &fs.PathError{Op: "open", Path: `C:\otel\bq-sa.json`, Err: tc.errno}
			if got := ClassifyClientError(err); got != permanentAuth {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", err, got, permanentAuth)
			}
		})
	}

	transientSocketErrnos := []struct {
		name  string
		errno syscall.Errno
	}{
		{name: "WSAECONNREFUSED", errno: windows.WSAECONNREFUSED},
		{name: "WSAECONNRESET", errno: windows.WSAECONNRESET},
		{name: "WSAECONNABORTED", errno: windows.WSAECONNABORTED},
		{name: "WSAENETUNREACH", errno: windows.WSAENETUNREACH},
		{name: "WSAEHOSTUNREACH", errno: windows.WSAEHOSTUNREACH},
		{name: "WSAENETDOWN", errno: windows.WSAENETDOWN},
		{name: "WSAENETRESET", errno: windows.WSAENETRESET},
		{name: "WSAEADDRNOTAVAIL", errno: windows.WSAEADDRNOTAVAIL},
		{name: "WSAETIMEDOUT", errno: windows.WSAETIMEDOUT},
		{name: "WSAEWOULDBLOCK", errno: windows.WSAEWOULDBLOCK},
		{name: "syscall_ECONNREFUSED", errno: syscall.ECONNREFUSED},
		{name: "syscall_ECONNRESET", errno: syscall.ECONNRESET},
		{name: "syscall_ECONNABORTED", errno: syscall.ECONNABORTED},
		{name: "syscall_ENETUNREACH", errno: syscall.ENETUNREACH},
		{name: "syscall_EHOSTUNREACH", errno: syscall.EHOSTUNREACH},
		{name: "syscall_ENETDOWN", errno: syscall.ENETDOWN},
		{name: "syscall_ENETRESET", errno: syscall.ENETRESET},
		{name: "syscall_EADDRNOTAVAIL", errno: syscall.EADDRNOTAVAIL},
		{name: "syscall_ETIMEDOUT", errno: syscall.ETIMEDOUT},
		{name: "syscall_EWOULDBLOCK", errno: syscall.EWOULDBLOCK},
		{name: "syscall_EPIPE", errno: syscall.EPIPE},
		{name: "syscall_EAGAIN", errno: syscall.EAGAIN},
	}
	for _, tc := range transientSocketErrnos {
		t.Run("transient_socket_"+tc.name, func(t *testing.T) {
			if !IsTransientSocketErrno(tc.errno) {
				t.Fatalf("IsTransientSocketErrno(%v) = false, want true", tc.errno)
			}
			err := fmt.Errorf("socket op: %w", tc.errno)
			if got := ClassifyClientError(err); got != retryableConnection {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", err, got, retryableConnection)
			}
		})
	}
}
