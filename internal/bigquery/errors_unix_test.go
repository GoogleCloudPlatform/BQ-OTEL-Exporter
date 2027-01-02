// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package bigquery

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"syscall"
	"testing"
)

func TestClassifyClientErrorUnixPathAndSocketErrnos(t *testing.T) {
	retryableUnavailable := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}
	retryableConnection := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelConnection}
	permanentAuth := Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelAuth}

	transientErrnos := []struct {
		name  string
		errno syscall.Errno
	}{
		{name: "EMFILE", errno: syscall.EMFILE},
		{name: "ENFILE", errno: syscall.ENFILE},
		{name: "EINTR", errno: syscall.EINTR},
		{name: "EAGAIN", errno: syscall.EAGAIN},
		{name: "EWOULDBLOCK", errno: syscall.EWOULDBLOCK},
		{name: "EIO", errno: syscall.EIO},
		{name: "ETIMEDOUT", errno: syscall.ETIMEDOUT},
		{name: "ENOMEM", errno: syscall.ENOMEM},
		{name: "ENOBUFS", errno: syscall.ENOBUFS},
		{name: "EBUSY", errno: syscall.EBUSY},
		{name: "ESTALE", errno: syscall.ESTALE},
	}

	for _, tc := range transientErrnos {
		t.Run("path_error_"+tc.name+"_retryable", func(t *testing.T) {
			if !IsTransientPathErrno(tc.errno) {
				t.Fatalf("IsTransientPathErrno(%v) = false, want true", tc.errno)
			}
			err := &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: tc.errno}
			if got := ClassifyClientError(err); got != retryableUnavailable {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", err, got, retryableUnavailable)
			}
			wrapped := &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: fmt.Errorf("reading credentials file: %w", err),
			}
			if got := ClassifyClientError(wrapped); got != retryableUnavailable {
				t.Fatalf("ClassifyClientError(wrapped %v) = %+v, want %+v", wrapped, got, retryableUnavailable)
			}
		})
	}

	t.Run("path_error_wrapped_syscall_error_emfile_retryable", func(t *testing.T) {
		err := &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: os.NewSyscallError("open", syscall.EMFILE)}
		if got := ClassifyClientError(err); got != retryableUnavailable {
			t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", err, got, retryableUnavailable)
		}
	})

	t.Run("bare_emfile_retryable", func(t *testing.T) {
		err := fmt.Errorf("opening socket: %w", syscall.EMFILE)
		if got := ClassifyClientError(err); got != retryableUnavailable {
			t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", err, got, retryableUnavailable)
		}
	})

	netMountDisconnectErrnos := []struct {
		name  string
		errno syscall.Errno
	}{
		{name: "ENOTCONN", errno: syscall.ENOTCONN},
		{name: "ESHUTDOWN", errno: syscall.ESHUTDOWN},
		{name: "EHOSTUNREACH", errno: syscall.EHOSTUNREACH},
		{name: "EHOSTDOWN", errno: syscall.EHOSTDOWN},
		{name: "ECONNRESET", errno: syscall.ECONNRESET},
	}
	for _, tc := range netMountDisconnectErrnos {
		t.Run("path_error_netmount_"+tc.name+"_retryable", func(t *testing.T) {
			if IsTransientPathErrno(tc.errno) {
				t.Fatalf("IsTransientPathErrno(%v) = true, want false (socket errno stays scoped)", tc.errno)
			}
			if !IsTransientSocketErrno(tc.errno) {
				t.Fatalf("IsTransientSocketErrno(%v) = false, want true", tc.errno)
			}
			direct := &fs.PathError{Op: "open", Path: "/mnt/nfs/bq-sa.json", Err: tc.errno}
			if !IsTransientPathError(direct) {
				t.Fatalf("IsTransientPathError(%v) = false, want true", direct)
			}
			if got := ClassifyClientError(direct); got != retryableUnavailable {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", direct, got, retryableUnavailable)
			}

			syscallWrapped := &fs.PathError{Op: "read", Path: "/mnt/nfs/bq-sa.json", Err: os.NewSyscallError("read", tc.errno)}
			if !IsTransientPathError(syscallWrapped) {
				t.Fatalf("IsTransientPathError(%v) = false, want true", syscallWrapped)
			}
			if got := ClassifyClientError(syscallWrapped); got != retryableUnavailable {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", syscallWrapped, got, retryableUnavailable)
			}

			urlWrapped := &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: fmt.Errorf("reading credentials file: %w", direct),
			}
			if got := ClassifyClientError(urlWrapped); got != retryableUnavailable {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", urlWrapped, got, retryableUnavailable)
			}

			permENOENT := &fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT}
			for _, joined := range []error{
				errors.Join(permENOENT, direct),
				errors.Join(direct, permENOENT),
			} {
				if got := ClassifyClientError(joined); got != retryableUnavailable {
					t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", joined, got, retryableUnavailable)
				}
			}
		})
	}

	t.Run("bare_enotconn_retryable_connection", func(t *testing.T) {
		if !IsTransientSocketErrno(syscall.ENOTCONN) {
			t.Fatal("IsTransientSocketErrno(ENOTCONN) = false, want true")
		}
		err := fmt.Errorf("socket read: %w", syscall.ENOTCONN)
		if got := ClassifyClientError(err); got != retryableConnection {
			t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", err, got, retryableConnection)
		}
	})

	t.Run("bare_ehostdown_retryable_connection", func(t *testing.T) {
		if !IsTransientSocketErrno(syscall.EHOSTDOWN) {
			t.Fatal("IsTransientSocketErrno(EHOSTDOWN) = false, want true")
		}
		err := fmt.Errorf("socket read: %w", syscall.EHOSTDOWN)
		if got := ClassifyClientError(err); got != retryableConnection {
			t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", err, got, retryableConnection)
		}
	})

	t.Run("bare_eshutdown_retryable_connection", func(t *testing.T) {
		if !IsTransientSocketErrno(syscall.ESHUTDOWN) {
			t.Fatal("IsTransientSocketErrno(ESHUTDOWN) = false, want true")
		}
		err := fmt.Errorf("socket write: %w", syscall.ESHUTDOWN)
		if got := ClassifyClientError(err); got != retryableConnection {
			t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", err, got, retryableConnection)
		}
	})

	t.Run("direct_is_transient_path_error_multi_error_order_independent", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  *fs.PathError
			want bool
		}{
			{
				name: "joined_enoent_then_enotconn",
				err: &fs.PathError{
					Op:   "open",
					Path: "/mnt/nfs/bq-sa.json",
					Err:  errors.Join(syscall.ENOENT, syscall.ENOTCONN),
				},
				want: true,
			},
			{
				name: "joined_enotconn_then_enoent",
				err: &fs.PathError{
					Op:   "open",
					Path: "/mnt/nfs/bq-sa.json",
					Err:  errors.Join(syscall.ENOTCONN, syscall.ENOENT),
				},
				want: true,
			},
			{
				name: "joined_nested_path_enoent_then_eshutdown",
				err: &fs.PathError{
					Op:   "open",
					Path: "/mnt/cifs/outer.json",
					Err: errors.Join(
						&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
						&fs.PathError{Op: "read", Path: "/mnt/cifs/bq-sa.json", Err: syscall.ESHUTDOWN},
					),
				},
				want: true,
			},
			{
				name: "joined_nested_path_eshutdown_then_enoent",
				err: &fs.PathError{
					Op:   "open",
					Path: "/mnt/cifs/outer.json",
					Err: errors.Join(
						&fs.PathError{Op: "read", Path: "/mnt/cifs/bq-sa.json", Err: syscall.ESHUTDOWN},
						&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
					),
				},
				want: true,
			},
			{
				name: "joined_all_permanent_stays_false",
				err: &fs.PathError{
					Op:   "open",
					Path: "/etc/otel/bq-sa.json",
					Err:  errors.Join(syscall.ENOENT, syscall.EACCES),
				},
				want: false,
			},
			{
				name: "nested_path_error_file_changed_substring_in_path_stays_false",
				err: &fs.PathError{
					Op:   "open",
					Path: "/etc/otel/outer.json",
					Err: &fs.PathError{
						Op:   "open",
						Path: "/tmp/file changed while opening/creds.json",
						Err:  syscall.ENOENT,
					},
				},
				want: false,
			},
			{
				name: "wrapped_nested_path_error_file_changed_substring_in_path_stays_false",
				err: &fs.PathError{
					Op:   "open",
					Path: "/etc/otel/outer.json",
					Err: fmt.Errorf("loading credentials: %w", &fs.PathError{
						Op:   "open",
						Path: "/tmp/file changed while opening/creds.json",
						Err:  syscall.ENOENT,
					}),
				},
				want: false,
			},
			{
				name: "multi_wrap_fmt_errorf_spoofed_nested_path_with_unix_errnos_stays_false",
				err: &fs.PathError{
					Op:   "open",
					Path: "/etc/otel/outer.json",
					Err: fmt.Errorf(
						"outer: %w; %w",
						&fs.PathError{Op: "open", Path: "/tmp/file changed while opening/creds.json", Err: syscall.ENOENT},
						syscall.EACCES,
					),
				},
				want: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := IsTransientPathError(tc.err); got != tc.want {
					t.Fatalf("IsTransientPathError(%v) = %v, want %v", tc.err, got, tc.want)
				}
			})
		}
	})

	for _, tc := range []struct {
		name  string
		errno syscall.Errno
	}{
		{name: "ENOENT", errno: syscall.ENOENT},
		{name: "EACCES", errno: syscall.EACCES},
		{name: "EPERM", errno: syscall.EPERM},
		{name: "EISDIR", errno: syscall.EISDIR},
		{name: "ENOTDIR", errno: syscall.ENOTDIR},
	} {
		t.Run("path_error_"+tc.name+"_permanent_auth", func(t *testing.T) {
			if IsTransientPathErrno(tc.errno) {
				t.Fatalf("IsTransientPathErrno(%v) = true, want false", tc.errno)
			}
			if IsTransientSocketErrno(tc.errno) {
				t.Fatalf("IsTransientSocketErrno(%v) = true, want false", tc.errno)
			}
			err := &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: tc.errno}
			if IsTransientPathError(err) {
				t.Fatalf("IsTransientPathError(%v) = true, want false", err)
			}
			if got := ClassifyClientError(err); got != permanentAuth {
				t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", err, got, permanentAuth)
			}
		})
	}

	t.Run("path_error_file_changed_substring_in_path_name_stays_permanent_auth", func(t *testing.T) {
		err := &fs.PathError{
			Op:   "open",
			Path: "/tmp/file changed while opening/creds.json",
			Err:  syscall.ENOENT,
		}
		if IsTransientPathError(err) {
			t.Fatalf("IsTransientPathError(%v) = true, want false", err)
		}
		if got := ClassifyClientError(err); got != permanentAuth {
			t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", err, got, permanentAuth)
		}
	})

	t.Run("joined_unix_errnos_transient_dominates_both_orders", func(t *testing.T) {
		permPath := &fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT}
		transPath := &fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: syscall.EMFILE}
		dialErr := &url.Error{
			Op:  "Get",
			URL: "https://bigquery.googleapis.com",
			Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
		}
		cases := []struct {
			name string
			err  error
			want Verdict
		}{
			{
				name: "path_enoent_then_path_emfile",
				err:  errors.Join(permPath, transPath),
				want: retryableUnavailable,
			},
			{
				name: "path_emfile_then_path_enoent",
				err:  errors.Join(transPath, permPath),
				want: retryableUnavailable,
			},
			{
				name: "path_enoent_then_dial_econnrefused",
				err:  errors.Join(permPath, dialErr),
				want: retryableConnection,
			},
			{
				name: "dial_econnrefused_then_path_enoent",
				err:  errors.Join(dialErr, permPath),
				want: retryableConnection,
			},
			{
				name: "custom_net_timeout_then_enoent",
				err:  errors.Join(stubNetTimeoutErr{}, syscall.ENOENT),
				want: retryableConnection,
			},
			{
				name: "enoent_then_custom_net_timeout",
				err:  errors.Join(syscall.ENOENT, stubNetTimeoutErr{}),
				want: retryableConnection,
			},
			{
				name: "loading_credentials_file_wrapping_dial_econnrefused",
				err: fmt.Errorf("loading credentials file %q: %w", "/etc/creds.json", &url.Error{
					Op:  "Get",
					URL: "https://sts.example.com/token",
					Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
				}),
				want: retryableConnection,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := ClassifyClientError(tc.err); got != tc.want {
					t.Fatalf("ClassifyClientError(%v) = %+v, want %+v", tc.err, got, tc.want)
				}
			})
		}
	})
}
