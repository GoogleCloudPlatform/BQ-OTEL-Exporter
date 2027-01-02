// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package bigquery

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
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
		{name: "ERROR_NOT_CONNECTED", errno: windows.ERROR_NOT_CONNECTED},
		{name: "ERROR_VC_DISCONNECTED", errno: windows.ERROR_VC_DISCONNECTED},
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
		{name: "ERROR_BAD_NETPATH", errno: windows.ERROR_BAD_NETPATH},
		{name: "ERROR_BAD_NET_NAME", errno: windows.ERROR_BAD_NET_NAME},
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
			if IsTransientPathError(err) {
				t.Fatalf("IsTransientPathError(%v) = true, want false", err)
			}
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
		{name: "WSAENOTCONN", errno: windows.WSAENOTCONN},
		{name: "WSAESHUTDOWN", errno: windows.WSAESHUTDOWN},
		{name: "WSAENETUNREACH", errno: windows.WSAENETUNREACH},
		{name: "WSAEHOSTUNREACH", errno: windows.WSAEHOSTUNREACH},
		{name: "WSAEHOSTDOWN", errno: windows.WSAEHOSTDOWN},
		{name: "WSAENETDOWN", errno: windows.WSAENETDOWN},
		{name: "WSAENETRESET", errno: windows.WSAENETRESET},
		{name: "WSAEADDRNOTAVAIL", errno: windows.WSAEADDRNOTAVAIL},
		{name: "WSAETIMEDOUT", errno: windows.WSAETIMEDOUT},
		{name: "WSAEWOULDBLOCK", errno: windows.WSAEWOULDBLOCK},
		{name: "ERROR_CONNECTION_ABORTED", errno: windows.ERROR_CONNECTION_ABORTED},
		{name: "ERROR_CONNECTION_REFUSED", errno: windows.ERROR_CONNECTION_REFUSED},
		{name: "ERROR_CONNECTION_INVALID", errno: windows.ERROR_CONNECTION_INVALID},
		{name: "ERROR_GRACEFUL_DISCONNECT", errno: windows.ERROR_GRACEFUL_DISCONNECT},
		{name: "ERROR_NETWORK_UNREACHABLE", errno: windows.ERROR_NETWORK_UNREACHABLE},
		{name: "ERROR_HOST_UNREACHABLE", errno: windows.ERROR_HOST_UNREACHABLE},
		{name: "ERROR_HOST_DOWN", errno: windows.ERROR_HOST_DOWN},
		{name: "syscall_ECONNREFUSED", errno: syscall.ECONNREFUSED},
		{name: "syscall_ECONNRESET", errno: syscall.ECONNRESET},
		{name: "syscall_ECONNABORTED", errno: syscall.ECONNABORTED},
		{name: "syscall_ENOTCONN", errno: syscall.ENOTCONN},
		{name: "syscall_ESHUTDOWN", errno: syscall.ESHUTDOWN},
		{name: "syscall_ENETUNREACH", errno: syscall.ENETUNREACH},
		{name: "syscall_EHOSTUNREACH", errno: syscall.EHOSTUNREACH},
		{name: "syscall_EHOSTDOWN", errno: syscall.EHOSTDOWN},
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
			pathErr := &fs.PathError{Op: "open", Path: `\\fileserver\share\bq-sa.json`, Err: tc.errno}
			if !IsTransientPathError(pathErr) {
				t.Fatalf("IsTransientPathError(%v) = false, want true", pathErr)
			}
			if got := ClassifyClientError(pathErr); got != retryableUnavailable {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", pathErr, got, retryableUnavailable)
			}
		})
	}

	t.Run("windows_netmount_wrapped_and_joined_disconnect_retryable", func(t *testing.T) {
		permNotFound := &fs.PathError{Op: "open", Path: `C:\otel\missing.json`, Err: windows.ERROR_FILE_NOT_FOUND}
		for _, tc := range []struct {
			name  string
			errno syscall.Errno
		}{
			{name: "WSAENOTCONN", errno: windows.WSAENOTCONN},
			{name: "WSAESHUTDOWN", errno: windows.WSAESHUTDOWN},
			{name: "WSAEHOSTUNREACH", errno: windows.WSAEHOSTUNREACH},
			{name: "WSAEHOSTDOWN", errno: windows.WSAEHOSTDOWN},
			{name: "ERROR_HOST_DOWN", errno: windows.ERROR_HOST_DOWN},
			{name: "ERROR_CONNECTION_REFUSED", errno: windows.ERROR_CONNECTION_REFUSED},
			{name: "ERROR_CONNECTION_INVALID", errno: windows.ERROR_CONNECTION_INVALID},
			{name: "ERROR_GRACEFUL_DISCONNECT", errno: windows.ERROR_GRACEFUL_DISCONNECT},
			{name: "WSAECONNRESET", errno: windows.WSAECONNRESET},
			{name: "ERROR_NOT_CONNECTED", errno: windows.ERROR_NOT_CONNECTED},
			{name: "ERROR_VC_DISCONNECTED", errno: windows.ERROR_VC_DISCONNECTED},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pathErr := &fs.PathError{
					Op:   "read",
					Path: `\\fileserver\share\bq-sa.json`,
					Err:  os.NewSyscallError("ReadFile", tc.errno),
				}
				if !IsTransientPathError(pathErr) {
					t.Fatalf("IsTransientPathError(%v) = false, want true", pathErr)
				}
				if got := ClassifyClientError(pathErr); got != retryableUnavailable {
					t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", pathErr, got, retryableUnavailable)
				}
				for _, directJoined := range []*fs.PathError{
					{Op: "read", Path: `\\fileserver\share\bq-sa.json`, Err: errors.Join(windows.ERROR_FILE_NOT_FOUND, tc.errno)},
					{Op: "read", Path: `\\fileserver\share\bq-sa.json`, Err: errors.Join(tc.errno, windows.ERROR_FILE_NOT_FOUND)},
				} {
					if !IsTransientPathError(directJoined) {
						t.Fatalf("IsTransientPathError(%v) = false, want true", directJoined)
					}
				}
				for _, joined := range []error{
					errors.Join(permNotFound, pathErr),
					errors.Join(pathErr, permNotFound),
				} {
					if got := ClassifyClientError(joined); got != retryableUnavailable {
						t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", joined, got, retryableUnavailable)
					}
				}
			})
		}
	})
}
