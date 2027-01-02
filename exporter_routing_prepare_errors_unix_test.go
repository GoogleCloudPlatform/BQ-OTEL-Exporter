// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package bigqueryexporter

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"sync/atomic"
	"syscall"
	"testing"

	bq "cloud.google.com/go/bigquery"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"google.golang.org/api/option"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
)

func TestClassifyDestinationPrepareErrorUnixErrnos(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantPerm  bool
		wantLabel string
	}{
		{
			name: "fs_path_error_enoent_direct_permanent_auth",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.ENOENT,
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "fs_path_error_eacces_wrapped_permanent_auth",
			err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.EACCES,
			}),
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "url_error_wrapped_fs_path_error_enoent_permanent_auth",
			err: &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
					Op:   "stat",
					Path: "/etc/otel/bq-sa.json",
					Err:  syscall.ENOENT,
				}),
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "fs_path_error_emfile_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.EMFILE,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_enfile_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.ENFILE,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_eintr_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.EINTR,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_eagain_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.EAGAIN,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_ewouldblock_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.EWOULDBLOCK,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_eio_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.EIO,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_etimedout_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.ETIMEDOUT,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_enomem_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.ENOMEM,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_enobufs_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.ENOBUFS,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_ebusy_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.EBUSY,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_estale_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.ESTALE,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_enotconn_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "open",
				Path: "/mnt/nfs/bq-sa.json",
				Err:  syscall.ENOTCONN,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_eshutdown_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/mnt/cifs/bq-sa.json",
				Err:  syscall.ESHUTDOWN,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_ehostunreach_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "open",
				Path: "/mnt/nfs/bq-sa.json",
				Err:  syscall.EHOSTUNREACH,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_ehostdown_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "open",
				Path: "/mnt/cifs/bq-sa.json",
				Err:  syscall.EHOSTDOWN,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_econnreset_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/mnt/nfs/bq-sa.json",
				Err:  syscall.ECONNRESET,
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_wrapped_syscall_error_enotconn_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/mnt/nfs/bq-sa.json",
				Err:  os.NewSyscallError("read", syscall.ENOTCONN),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_wrapped_syscall_error_eshutdown_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/mnt/cifs/bq-sa.json",
				Err:  os.NewSyscallError("read", syscall.ESHUTDOWN),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_wrapped_syscall_error_ehostunreach_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/mnt/nfs/bq-sa.json",
				Err:  os.NewSyscallError("read", syscall.EHOSTUNREACH),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_wrapped_syscall_error_ehostdown_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/mnt/cifs/bq-sa.json",
				Err:  os.NewSyscallError("read", syscall.EHOSTDOWN),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_wrapped_syscall_error_econnreset_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "read",
				Path: "/mnt/nfs/bq-sa.json",
				Err:  os.NewSyscallError("read", syscall.ECONNRESET),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "url_error_wrapped_fs_path_error_enotconn_stays_retryable_unavailable",
			err: &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
					Op:   "open",
					Path: "/mnt/nfs/bq-sa.json",
					Err:  syscall.ENOTCONN,
				}),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "url_error_wrapped_fs_path_error_eshutdown_stays_retryable_unavailable",
			err: &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
					Op:   "read",
					Path: "/mnt/cifs/bq-sa.json",
					Err:  syscall.ESHUTDOWN,
				}),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "url_error_wrapped_fs_path_error_ehostunreach_stays_retryable_unavailable",
			err: &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
					Op:   "open",
					Path: "/mnt/nfs/bq-sa.json",
					Err:  syscall.EHOSTUNREACH,
				}),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "url_error_wrapped_fs_path_error_ehostdown_stays_retryable_unavailable",
			err: &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
					Op:   "open",
					Path: "/mnt/cifs/bq-sa.json",
					Err:  syscall.EHOSTDOWN,
				}),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "url_error_wrapped_fs_path_error_econnreset_stays_retryable_unavailable",
			err: &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
					Op:   "read",
					Path: "/mnt/nfs/bq-sa.json",
					Err:  syscall.ECONNRESET,
				}),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "url_error_wrapped_fs_path_error_emfile_stays_retryable_unavailable",
			err: &url.Error{
				Op:  "Post",
				URL: "https://oauth2.googleapis.com/token",
				Err: fmt.Errorf("reading credentials file: %w", &fs.PathError{
					Op:   "open",
					Path: "/etc/otel/bq-sa.json",
					Err:  syscall.EMFILE,
				}),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_wrapped_syscall_error_emfile_stays_retryable_unavailable",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  os.NewSyscallError("open", syscall.EMFILE),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "fs_path_error_eperm_permanent_auth",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/bq-sa.json",
				Err:  syscall.EPERM,
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "fs_path_error_eisdir_permanent_auth",
			err: &fs.PathError{
				Op:   "read",
				Path: "/etc/otel/creds-dir",
				Err:  syscall.EISDIR,
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "fs_path_error_enotdir_permanent_auth",
			err: &fs.PathError{
				Op:   "open",
				Path: "/etc/otel/file/creds.json",
				Err:  syscall.ENOTDIR,
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name:      "bare_transient_path_errno_emfile_stays_retryable_unavailable",
			err:       fmt.Errorf("opening descriptor: %w", syscall.EMFILE),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "transient_socket_errno_eagain_stays_retryable_connection",
			err:       fmt.Errorf("socket read: %w", syscall.EAGAIN),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "transient_socket_errno_econnrefused_stays_retryable_connection",
			err:       fmt.Errorf("socket dial: %w", syscall.ECONNREFUSED),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "transient_socket_errno_econnreset_stays_retryable_connection",
			err:       fmt.Errorf("socket read: %w", syscall.ECONNRESET),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "transient_socket_errno_enotconn_stays_retryable_connection",
			err:       fmt.Errorf("socket read: %w", syscall.ENOTCONN),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "transient_socket_errno_ehostdown_stays_retryable_connection",
			err:       fmt.Errorf("socket read: %w", syscall.EHOSTDOWN),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "transient_socket_errno_eshutdown_stays_retryable_connection",
			err:       fmt.Errorf("socket write: %w", syscall.ESHUTDOWN),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "non_transient_bare_errno_enoent_not_connection",
			err:       fmt.Errorf("unexpected syscall error: %w", syscall.ENOENT),
			wantPerm:  false,
			wantLabel: bqi.LabelUnknown,
		},
		{
			name: "errors_join_fs_path_enoent_and_emfile_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
				&fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: syscall.EMFILE},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_emfile_and_enoent_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/etc/otel/bq-sa.json", Err: syscall.EMFILE},
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_enoent_and_enotconn_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
				&fs.PathError{Op: "open", Path: "/mnt/nfs/bq-sa.json", Err: syscall.ENOTCONN},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_enotconn_and_enoent_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/mnt/nfs/bq-sa.json", Err: syscall.ENOTCONN},
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_enoent_and_eshutdown_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
				&fs.PathError{Op: "read", Path: "/mnt/cifs/bq-sa.json", Err: syscall.ESHUTDOWN},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_eshutdown_and_enoent_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "read", Path: "/mnt/cifs/bq-sa.json", Err: syscall.ESHUTDOWN},
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_enoent_and_ehostunreach_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
				&fs.PathError{Op: "open", Path: "/mnt/nfs/bq-sa.json", Err: syscall.EHOSTUNREACH},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_ehostunreach_and_enoent_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/mnt/nfs/bq-sa.json", Err: syscall.EHOSTUNREACH},
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_enoent_and_ehostdown_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
				&fs.PathError{Op: "open", Path: "/mnt/cifs/bq-sa.json", Err: syscall.EHOSTDOWN},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_ehostdown_and_enoent_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/mnt/cifs/bq-sa.json", Err: syscall.EHOSTDOWN},
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_enoent_and_econnreset_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
				&fs.PathError{Op: "read", Path: "/mnt/nfs/bq-sa.json", Err: syscall.ECONNRESET},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_econnreset_and_enoent_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "read", Path: "/mnt/nfs/bq-sa.json", Err: syscall.ECONNRESET},
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "errors_join_fs_path_enoent_and_url_wrapped_dial_econnrefused_transient_dominates",
			err: errors.Join(
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
				&url.Error{
					Op:  "Get",
					URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
					Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
				},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name: "errors_join_url_wrapped_dial_econnrefused_and_fs_path_enoent_transient_dominates",
			err: errors.Join(
				&url.Error{
					Op:  "Get",
					URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
					Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
				},
				&fs.PathError{Op: "open", Path: "/bad/creds.json", Err: syscall.ENOENT},
			),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "joined_custom_net_timeout_and_enoent_stays_retryable_connection",
			err:       errors.Join(stubRoutingNetErr{timeout: true}, syscall.ENOENT),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "joined_enoent_and_custom_net_timeout_stays_retryable_connection",
			err:       errors.Join(syscall.ENOENT, stubRoutingNetErr{timeout: true}),
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPerm, gotLabel := classifyDestinationPrepareError(tc.err)
			assert.Equal(t, tc.wantPerm, gotPerm, "permanent mismatch for %v", tc.err)
			assert.Equal(t, tc.wantLabel, gotLabel, "label mismatch for %v", tc.err)
		})
	}
}

func TestDynamicRoutingPrepareUnixTransientPathRecovery(t *testing.T) {
	recoveryCases := []struct {
		name  string
		path  string
		errno syscall.Errno
	}{
		{name: "EMFILE", path: "/etc/otel/bq-sa.json", errno: syscall.EMFILE},
		{name: "ENOTCONN", path: "/mnt/nfs/bq-sa.json", errno: syscall.ENOTCONN},
		{name: "ESHUTDOWN", path: "/mnt/cifs/bq-sa.json", errno: syscall.ESHUTDOWN},
		{name: "EHOSTUNREACH", path: "/mnt/nfs/bq-sa.json", errno: syscall.EHOSTUNREACH},
		{name: "EHOSTDOWN", path: "/mnt/cifs/bq-sa.json", errno: syscall.EHOSTDOWN},
		{name: "ECONNRESET", path: "/mnt/nfs/bq-sa.json", errno: syscall.ECONNRESET},
	}

	for _, tc := range recoveryCases {
		t.Run(tc.name, func(t *testing.T) {
			origAdmin := newDestinationAdmin
			t.Cleanup(func() { newDestinationAdmin = origAdmin })

			dest := bqi.DestinationKey{
				Project: "tenant-a-proj",
				Dataset: "otel_a",
				Table:   "spans_a",
			}

			cfg := routingTestConfig(false, false)
			require.NoError(t, cfg.Validate())

			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
			require.NoError(t, err)
			enc, err := protoenc.New(exp.schema)
			require.NoError(t, err)
			exp.enc = enc
			exp.router = newFakeSignalRouter()
			exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
			t.Cleanup(func() {
				exp.lifetimeCancel()
				exp.destPrepareWG.Wait()
			})

			router := exp.router.(*fakeSignalRouter)
			validMD, _, mdErr := exp.destinationMetadata()
			require.NoError(t, mdErr)

			var adminCalls atomic.Int32
			newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
				if adminCalls.Add(1) == 1 {
					return nil, fmt.Errorf("reading credentials file: %w", &fs.PathError{
						Op:   "open",
						Path: tc.path,
						Err:  tc.errno,
					})
				}
				return &routingFakeAdmin{
					key: project + "." + dataset,
					onTableMetadata: func(string) (*bq.TableMetadata, error) {
						return validMD, nil
					},
				}, nil
			}

			err1 := exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
			require.Error(t, err1)
			assert.False(t, consumererror.IsPermanent(err1), "transient %s must remain retryable and not drop batch: %v", tc.name, err1)
			perm, label := classifyDestinationPrepareError(err1)
			assert.False(t, perm, "%s prepare error must not be permanent: %v", tc.name, err1)
			assert.Equal(t, bqi.LabelUnavailable, label)

			exp.destReadyMu.Lock()
			_, cached := exp.destNegCache[dest]
			exp.destReadyMu.Unlock()
			require.False(t, cached, "transient %s must not poison destNegCache", tc.name)

			require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
			assert.Equal(t, int32(2), adminCalls.Load(), "next batch must retry destination preparation and succeed for %s", tc.name)

			exp.destReadyMu.Lock()
			ready := exp.destReady[dest]
			exp.destReadyMu.Unlock()
			assert.True(t, ready)

			assert.Equal(t, 1, router.batchCount(dest), "recovered batch must append rows")
			assert.Equal(t, 1, router.rowCount(dest), "recovered batch must deliver 1 span row")
		})
	}
}
