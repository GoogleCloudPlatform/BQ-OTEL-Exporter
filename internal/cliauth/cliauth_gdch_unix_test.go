// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cliauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestGDCHCACertPathRejectsFIFO(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	p256PEM, _ := generateECDSAP256KeyAndCACert(t)
	fifoPath := filepath.Join(t.TempDir(), "ca.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	credFile := writeJSONCredFile(t, "gdch_fifo_ca.json", gdchPayload(fifoPath, p256PEM, "https://sts.gdch.example/authenticate"))

	done := make(chan error, 1)
	go func() {
		cfg := &Config{CredentialsFile: credFile}
		done <- cfg.Validate()
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Validate() succeeded for FIFO ca_cert_path, want non-regular file error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Validate() blocked on writer-less FIFO ca_cert_path")
	}

	// Verify ambient ADC also fails closed without blocking on a FIFO ca_cert_path.
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
	adcDone := make(chan error, 1)
	go func() {
		ctx := context.Background()
		cfg := &Config{QuotaProject: "billing-proj"}
		if _, cleanup, err := cfg.BigQueryRESTOptions(ctx); err == nil {
			cleanup()
			adcDone <- fmt.Errorf("BigQueryRESTOptions succeeded for FIFO ca_cert_path")
			return
		}
		if _, cleanup, err := cfg.BigQueryWriteOptions(ctx); err == nil {
			cleanup()
			adcDone <- fmt.Errorf("BigQueryWriteOptions succeeded for FIFO ca_cert_path")
			return
		}
		if _, cleanup, err := cfg.StorageOptions(ctx, nil); err == nil {
			cleanup()
			adcDone <- fmt.Errorf("StorageOptions succeeded for FIFO ca_cert_path")
			return
		}
		adcDone <- nil
	}()

	select {
	case err := <-adcDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ambient ADC option builders blocked on writer-less FIFO ca_cert_path")
	}
}

func TestCredentialsFileRejectsFIFOAndAcceptsSymlink(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	t.Run("writer-less FIFO fails closed without blocking", func(t *testing.T) {
		fifoPath := filepath.Join(t.TempDir(), "creds.fifo")
		if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("Mkfifo: %v", err)
		}

		done := make(chan error, 1)
		go func() {
			cfg := &Config{CredentialsFile: fifoPath}
			done <- cfg.Validate()
		}()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("Validate() succeeded for FIFO -credentials-file, want error")
			}
			if !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("Validate() error = %q, want non-regular file error", err.Error())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Validate() blocked on writer-less FIFO -credentials-file")
		}
	})

	t.Run("symlink to regular credentials file succeeds (Kubernetes Secret mount)", func(t *testing.T) {
		dir := t.TempDir()
		realDir := filepath.Join(dir, "..2026_12_31")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(realDir, "sa.json")
		src := writeExternalAccountCredFile(t, "https://sts.googleapis.com/v1/token", "")
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
		dataLink := filepath.Join(dir, "..data")
		if err := os.Symlink(realDir, dataLink); err != nil {
			t.Fatal(err)
		}
		credLink := filepath.Join(dir, "sa.json")
		if err := os.Symlink(filepath.Join("..data", "sa.json"), credLink); err != nil {
			t.Fatal(err)
		}

		cfg := &Config{CredentialsFile: credLink}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(symlinked secret) = %v, want nil", err)
		}
	})
}

func TestOpenRegularFileFIFOTOCTOU(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	t.Run("readBoundedRegularFile rejects post-Stat FIFO swap without blocking", func(t *testing.T) {
		p256PEM, caPath := generateECDSAP256KeyAndCACert(t)
		origOpen := openRegularFile
		t.Cleanup(func() { openRegularFile = origOpen })
		swapped := false
		openRegularFile = func(p string) (*os.File, error) {
			if p == caPath && !swapped {
				swapped = true
				if err := os.Remove(p); err != nil {
					return nil, err
				}
				if err := unix.Mkfifo(p, 0o600); err != nil {
					return nil, err
				}
			}
			return origOpen(p)
		}

		credFile := writeJSONCredFile(t, "gdch_toctou.json", gdchPayload(caPath, p256PEM, "https://sts.gdch.example/authenticate"))
		done := make(chan error, 1)
		go func() {
			cfg := &Config{CredentialsFile: credFile}
			done <- cfg.Validate()
		}()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("Validate() succeeded after post-Stat FIFO swap, want error")
			}
			if !swapped {
				t.Fatal("expected TOCTOU hook to trigger on ca_cert_path")
			}
			if !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("Validate() error = %q, want non-regular file error", err.Error())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Validate() blocked on post-Stat FIFO swap of ca_cert_path")
		}
	})

	t.Run("readBoundedCredentialsFile rejects post-Stat FIFO swap without blocking", func(t *testing.T) {
		credFile := writeExternalAccountCredFile(t, "https://sts.googleapis.com/v1/token", "")
		origOpen := openRegularFile
		t.Cleanup(func() { openRegularFile = origOpen })
		swapped := false
		openRegularFile = func(p string) (*os.File, error) {
			if p == credFile && !swapped {
				swapped = true
				if err := os.Remove(p); err != nil {
					return nil, err
				}
				if err := unix.Mkfifo(p, 0o600); err != nil {
					return nil, err
				}
			}
			return origOpen(p)
		}

		done := make(chan error, 1)
		go func() {
			cfg := &Config{CredentialsFile: credFile}
			done <- cfg.Validate()
		}()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("Validate() succeeded after post-Stat FIFO swap of -credentials-file, want error")
			}
			if !swapped {
				t.Fatal("expected TOCTOU hook to trigger on -credentials-file")
			}
			if !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("Validate() error = %q, want non-regular file error", err.Error())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Validate() blocked on post-Stat FIFO swap of -credentials-file")
		}
	})
}

type fakeFileInfo struct {
	mode fs.FileMode
}

func (f fakeFileInfo) Name() string       { return "fd" }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

func TestInspectInheritedCredentialsFDForOS(t *testing.T) {
	pipeInfo := fakeFileInfo{mode: fs.ModeNamedPipe | 0o600}
	charDevInfo := fakeFileInfo{mode: fs.ModeDevice | fs.ModeCharDevice | 0o666}
	symlinkPipeInfo := fakeFileInfo{mode: fs.ModeSymlink | fs.ModeNamedPipe | 0o777}
	symlinkOnlyInfo := fakeFileInfo{mode: fs.ModeSymlink | 0o777}
	regularInfo := fakeFileInfo{mode: 0o600}
	einval := errors.New("invalid argument")
	ebadf := errors.New("bad file descriptor")

	pipeID := inheritedFDIdentity{dev: 7, ino: 123456, kind: inheritedFDPipe}
	regID := inheritedFDIdentity{dev: 9, ino: 654321, size: 512, kind: inheritedFDRegular}
	openFstat := func(wantFD int, id inheritedFDIdentity) func(int) (inheritedFDIdentity, bool, error) {
		return func(fd int) (inheritedFDIdentity, bool, error) {
			if fd == wantFD {
				return id, true, nil
			}
			return inheritedFDIdentity{}, false, ebadf
		}
	}

	cases := []struct {
		name     string
		goos     string
		path     string
		readlink func(string) (string, error)
		lstat    func(string) (fs.FileInfo, error)
		fstat    func(int) (inheritedFDIdentity, bool, error)
		wantID   inheritedFDIdentity
		wantOK   bool
	}{
		{
			name:     "linux_dev_fd_pipe_accept",
			goos:     "linux",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:    openFstat(63, pipeID),
			wantID:   pipeID,
			wantOK:   true,
		},
		{
			name:     "linux_proc_self_fd_pipe_accept",
			goos:     "linux",
			path:     "/proc/self/fd/63",
			readlink: func(string) (string, error) { return "pipe:[987654]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:    openFstat(63, pipeID),
			wantID:   pipeID,
			wantOK:   true,
		},
		{
			name: "linux_dev_stdin_proc_self_fd0_pipe_accept",
			goos: "linux",
			path: "/dev/stdin",
			readlink: func(p string) (string, error) {
				switch p {
				case "/dev/stdin":
					return "/proc/self/fd/0", nil
				case "/proc/self/fd/0":
					return "pipe:[55555]", nil
				default:
					return "", einval
				}
			},
			lstat:  func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:  openFstat(0, pipeID),
			wantID: pipeID,
			wantOK: true,
		},
		{
			name: "linux_dev_stdin_fd0_relative_symlink_accept",
			goos: "linux",
			path: "/dev/stdin",
			readlink: func(p string) (string, error) {
				switch p {
				case "/dev/stdin":
					return "fd/0", nil
				case "/proc/self/fd/0":
					return "pipe:[55555]", nil
				default:
					return "", einval
				}
			},
			lstat:  func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:  openFstat(0, pipeID),
			wantID: pipeID,
			wantOK: true,
		},
		{
			name:     "linux_dev_stdin_arbitrary_symlink_reject",
			goos:     "linux",
			path:     "/dev/stdin",
			readlink: func(string) (string, error) { return "/tmp/evil.fifo", nil },
			lstat:    func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:    openFstat(0, pipeID),
			wantOK:   false,
		},
		{
			name: "linux_dev_stdin_named_fifo_on_fd0_reject",
			goos: "linux",
			path: "/dev/stdin",
			readlink: func(p string) (string, error) {
				if p == "/dev/stdin" {
					return "/proc/self/fd/0", nil
				}
				return "/tmp/named.fifo", nil
			},
			lstat:  func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:  openFstat(0, pipeID),
			wantOK: false,
		},
		{
			name:     "linux_dev_fd_symlink_to_named_fifo_reject",
			goos:     "linux",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "/tmp/evil.fifo", nil },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openFstat(63, pipeID),
			wantOK:   false,
		},
		{
			name:     "linux_dev_fd_regular_accept",
			goos:     "linux",
			path:     "/dev/fd/3",
			readlink: func(string) (string, error) { return "/tmp/sa.json", nil },
			lstat:    func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:    openFstat(3, regID),
			wantID:   regID,
			wantOK:   true,
		},
		{
			name:     "linux_proc_self_fd_regular_accept",
			goos:     "linux",
			path:     "/proc/self/fd/3",
			readlink: func(string) (string, error) { return "/tmp/sa.json", nil },
			lstat:    func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:    openFstat(3, regID),
			wantID:   regID,
			wantOK:   true,
		},
		{
			name: "linux_dev_stdin_regular_accept",
			goos: "linux",
			path: "/dev/stdin",
			readlink: func(p string) (string, error) {
				switch p {
				case "/dev/stdin":
					return "/proc/self/fd/0", nil
				case "/proc/self/fd/0":
					return "/tmp/sa.json", nil
				default:
					return "", einval
				}
			},
			lstat:  func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:  openFstat(0, regID),
			wantID: regID,
			wantOK: true,
		},
		{
			name: "linux_dev_stdin_unlinked_herestring_regular_accept",
			goos: "linux",
			path: "/dev/stdin",
			readlink: func(p string) (string, error) {
				switch p {
				case "/dev/stdin":
					return "/proc/self/fd/0", nil
				case "/proc/self/fd/0":
					return "/tmp/sh-thd.12345 (deleted)", nil
				default:
					return "", einval
				}
			},
			lstat:  func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:  openFstat(0, regID),
			wantID: regID,
			wantOK: true,
		},
		{
			name:     "linux_dev_fd_regular_non_path_target_reject",
			goos:     "linux",
			path:     "/dev/fd/3",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:    openFstat(3, regID),
			wantOK:   false,
		},
		{
			name:     "linux_dev_fd_unopened_fd_reject",
			goos:     "linux",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    func(int) (inheritedFDIdentity, bool, error) { return inheritedFDIdentity{}, false, ebadf },
			wantOK:   false,
		},
		{
			name:     "linux_dev_fd_unsupported_fd_kind_reject",
			goos:     "linux",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    func(int) (inheritedFDIdentity, bool, error) { return inheritedFDIdentity{}, false, nil },
			wantOK:   false,
		},
		{
			name:     "linux_arbitrary_fifo_reject",
			goos:     "linux",
			path:     "/tmp/foo.fifo",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openFstat(63, pipeID),
			wantOK:   false,
		},
		{
			name:     "darwin_dev_fd_non_symlink_pipe_accept",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openFstat(63, pipeID),
			wantID:   pipeID,
			wantOK:   true,
		},
		{
			name:     "darwin_dev_fd_non_symlink_regular_accept",
			goos:     "darwin",
			path:     "/dev/fd/3",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return regularInfo, nil },
			fstat:    openFstat(3, regID),
			wantID:   regID,
			wantOK:   true,
		},
		{
			name: "darwin_dev_stdin_symlink_to_fd0_pipe_accept",
			goos: "darwin",
			path: "/dev/stdin",
			readlink: func(p string) (string, error) {
				if p == "/dev/stdin" {
					return "fd/0", nil
				}
				return "", einval
			},
			lstat: func(p string) (fs.FileInfo, error) {
				switch p {
				case "/dev/stdin":
					return symlinkOnlyInfo, nil
				case "/dev/fd/0":
					return pipeInfo, nil
				default:
					return nil, fs.ErrNotExist
				}
			},
			fstat:  openFstat(0, pipeID),
			wantID: pipeID,
			wantOK: true,
		},
		{
			name: "darwin_dev_stdin_symlink_to_fd0_regular_accept",
			goos: "darwin",
			path: "/dev/stdin",
			readlink: func(p string) (string, error) {
				if p == "/dev/stdin" {
					return "fd/0", nil
				}
				return "", einval
			},
			lstat: func(p string) (fs.FileInfo, error) {
				switch p {
				case "/dev/stdin":
					return symlinkOnlyInfo, nil
				case "/dev/fd/0":
					return regularInfo, nil
				default:
					return nil, fs.ErrNotExist
				}
			},
			fstat:  openFstat(0, regID),
			wantID: regID,
			wantOK: true,
		},
		{
			name: "darwin_dev_stdin_arbitrary_symlink_reject",
			goos: "darwin",
			path: "/dev/stdin",
			readlink: func(string) (string, error) {
				return "/tmp/evil.fifo", nil
			},
			lstat:  func(string) (fs.FileInfo, error) { return symlinkOnlyInfo, nil },
			fstat:  openFstat(0, pipeID),
			wantOK: false,
		},
		{
			name:     "freebsd_dev_fd_char_device_pipe_accept",
			goos:     "freebsd",
			path:     "/dev/fd/12",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return charDevInfo, nil },
			fstat:    openFstat(12, pipeID),
			wantID:   pipeID,
			wantOK:   true,
		},
		{
			name:     "freebsd_dev_fd_char_device_regular_accept",
			goos:     "freebsd",
			path:     "/dev/fd/3",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return charDevInfo, nil },
			fstat:    openFstat(3, regID),
			wantID:   regID,
			wantOK:   true,
		},
		{
			name:     "openbsd_dev_stdin_direct_char_device_pipe_accept",
			goos:     "openbsd",
			path:     "/dev/stdin",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return charDevInfo, nil },
			fstat:    openFstat(0, pipeID),
			wantID:   pipeID,
			wantOK:   true,
		},
		{
			name:     "openbsd_dev_stdin_direct_char_device_regular_accept",
			goos:     "openbsd",
			path:     "/dev/stdin",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return charDevInfo, nil },
			fstat:    openFstat(0, regID),
			wantID:   regID,
			wantOK:   true,
		},
		{
			name:     "darwin_writerless_named_fifo_at_unopened_fd_reject",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    func(int) (inheritedFDIdentity, bool, error) { return inheritedFDIdentity{}, false, ebadf },
			wantOK:   false,
		},
		{
			name:     "darwin_proc_self_fd_reject",
			goos:     "darwin",
			path:     "/proc/self/fd/63",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openFstat(63, pipeID),
			wantOK:   false,
		},
		{
			name:     "darwin_symlinked_dev_fd_reject",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "/tmp/evil.fifo", nil },
			lstat:    func(string) (fs.FileInfo, error) { return symlinkOnlyInfo, nil },
			fstat:    openFstat(63, pipeID),
			wantOK:   false,
		},
		{
			name:     "darwin_symlinked_dev_fd_regular_reject",
			goos:     "darwin",
			path:     "/dev/fd/3",
			readlink: func(string) (string, error) { return "/tmp/evil.json", nil },
			lstat:    func(string) (fs.FileInfo, error) { return symlinkOnlyInfo, nil },
			fstat:    openFstat(3, regID),
			wantOK:   false,
		},
		{
			name:     "darwin_symlink_and_pipe_bits_reject",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return symlinkPipeInfo, nil },
			fstat:    openFstat(63, pipeID),
			wantOK:   false,
		},
		{
			name:     "darwin_lstat_regular_for_pipe_fd_reject",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return regularInfo, nil },
			fstat:    openFstat(63, pipeID),
			wantOK:   false,
		},
		{
			name:     "darwin_lstat_pipe_for_regular_fd_reject",
			goos:     "darwin",
			path:     "/dev/fd/3",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openFstat(3, regID),
			wantOK:   false,
		},
		{
			name:     "darwin_lstat_error_reject",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist },
			fstat:    openFstat(63, pipeID),
			wantOK:   false,
		},
		{
			name:     "darwin_arbitrary_named_fifo_reject",
			goos:     "darwin",
			path:     "/tmp/foo.fifo",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openFstat(63, pipeID),
			wantOK:   false,
		},
		{
			name:     "darwin_non_numeric_dev_fd_reject",
			goos:     "darwin",
			path:     "/dev/fd/63a",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openFstat(63, pipeID),
			wantOK:   false,
		},
		{
			name: "solaris_dev_stdin_dot_slash_fd0_accept",
			goos: "solaris",
			path: "/dev/stdin",
			readlink: func(p string) (string, error) {
				if p == "/dev/stdin" {
					return "./fd/0", nil
				}
				return "", einval
			},
			lstat: func(p string) (fs.FileInfo, error) {
				switch p {
				case "/dev/stdin":
					return symlinkOnlyInfo, nil
				case "/dev/fd/0":
					return charDevInfo, nil
				default:
					return nil, fs.ErrNotExist
				}
			},
			fstat:  openFstat(0, regID),
			wantID: regID,
			wantOK: true,
		},
		{
			name:     "non_canonical_dotdot_dev_fd_reject",
			goos:     "linux",
			path:     "/tmp/dir/s/../../../dev/fd/63",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openFstat(63, pipeID),
			wantOK:   false,
		},
		{
			name:     "non_canonical_dot_dev_stdin_reject",
			goos:     "darwin",
			path:     "/dev/./stdin",
			readlink: func(string) (string, error) { return "fd/0", nil },
			lstat:    func(string) (fs.FileInfo, error) { return symlinkOnlyInfo, nil },
			fstat:    openFstat(0, regID),
			wantOK:   false,
		},
		{
			name:     "darwin_leading_zero_dev_fd_reject",
			goos:     "darwin",
			path:     "/dev/fd/063",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openFstat(63, pipeID),
			wantOK:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotID, gotOK := inspectInheritedCredentialsFDForOS(tc.goos, tc.path, tc.readlink, tc.lstat, tc.fstat)
			if gotOK != tc.wantOK || gotID != tc.wantID {
				t.Fatalf("inspectInheritedCredentialsFDForOS(%q, %q) = (%+v, %v), want (%+v, %v)",
					tc.goos, tc.path, gotID, gotOK, tc.wantID, tc.wantOK)
			}
		})
	}
}

func TestStatInheritedCredentialsFile(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = r.Close() }()
	defer func() { _ = w.Close() }()

	pipeID, ok, err := fstatInheritedFD(int(r.Fd()))
	if err != nil || !ok || pipeID.kind != inheritedFDPipe {
		t.Fatalf("fstatInheritedFD(pipe) = (%+v, %v, %v), want inheritedFDPipe", pipeID, ok, err)
	}
	gotPipe, ok := statInheritedCredentialsFile(r)
	if !ok || !gotPipe.sameTarget(pipeID) {
		t.Fatalf("statInheritedCredentialsFile(pipe) = (%+v, %v), want match %+v", gotPipe, ok, pipeID)
	}
	if gotPipe.sameTarget(inheritedFDIdentity{dev: pipeID.dev, ino: pipeID.ino + 1, kind: inheritedFDPipe}) {
		t.Fatal("sameTarget matched different inode")
	}
	if gotPipe.sameTarget(inheritedFDIdentity{dev: pipeID.dev + 1, ino: pipeID.ino, kind: inheritedFDPipe}) {
		t.Fatal("sameTarget matched different device")
	}
	if gotPipe.sameTarget(inheritedFDIdentity{dev: pipeID.dev, ino: pipeID.ino, kind: inheritedFDRegular}) {
		t.Fatal("sameTarget matched pipe against regular kind")
	}
	if _, ok := statInheritedCredentialsFile(nil); ok {
		t.Fatal("statInheritedCredentialsFile(nil) = true, want false")
	}

	regFile, err := os.CreateTemp(t.TempDir(), "reg-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	defer func() { _ = regFile.Close() }()
	if _, err := regFile.WriteString("hello-creds"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	regID, ok, err := fstatInheritedFD(int(regFile.Fd()))
	if err != nil || !ok || regID.kind != inheritedFDRegular || regID.size != int64(len("hello-creds")) {
		t.Fatalf("fstatInheritedFD(reg) = (%+v, %v, %v), want inheritedFDRegular size=11", regID, ok, err)
	}
	gotReg, ok := statInheritedCredentialsFile(regFile)
	if !ok || !gotReg.sameTarget(regID) {
		t.Fatalf("statInheritedCredentialsFile(reg) = (%+v, %v), want match %+v", gotReg, ok, regID)
	}
	if gotReg.sameTarget(pipeID) {
		t.Fatal("sameTarget matched regular file against pipe identity")
	}
}

func TestReadBoundedCredentialsFileInheritedRegularFD(t *testing.T) {
	saPath := writeExternalAccountCredFile(t, "https://sts.googleapis.com/v1/token", "")
	wantBytes, err := os.ReadFile(saPath)
	if err != nil {
		t.Fatal(err)
	}
	decoyPath := filepath.Join(t.TempDir(), "decoy.json")
	if err := os.WriteFile(decoyPath, []byte(`{"decoy":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	decoyInfo, err := os.Stat(decoyPath)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("dev_fd_regular_file_succeeds_when_stat_reports_different_device", func(t *testing.T) {
		f, err := os.Open(saPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		fdPath := fmt.Sprintf("/dev/fd/%d", f.Fd())
		if _, err := os.Stat(fdPath); err != nil {
			t.Skipf("%s unavailable: %v", fdPath, err)
		}

		origStat := statCredentialsPath
		t.Cleanup(func() { statCredentialsPath = origStat })
		// Return a FileInfo from a different inode/device so os.SameFile(info, fInfo)
		// would fail just like Darwin devfs stat(2) vs APFS fstat(2).
		statCredentialsPath = func(p string) (os.FileInfo, error) {
			if p == fdPath {
				return decoyInfo, nil
			}
			return origStat(p)
		}

		got, err := readBoundedCredentialsFile(fdPath)
		if err != nil {
			t.Fatalf("readBoundedCredentialsFile(%q) with mismatched stat dev/ino = %v, want nil", fdPath, err)
		}
		if string(got) != string(wantBytes) {
			t.Fatalf("readBoundedCredentialsFile(%q) bytes mismatch", fdPath)
		}
	})

	t.Run("dev_stdin_regular_file_succeeds_when_stat_reports_different_device", func(t *testing.T) {
		f, err := os.Open(saPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		regID, ok, err := fstatInheritedFD(int(f.Fd()))
		if err != nil || !ok {
			t.Fatalf("fstatInheritedFD: %+v, %v, %v", regID, ok, err)
		}

		origStat := statCredentialsPath
		origInspect := inspectInheritedCredentialsFD
		origOpen := openRegularFile
		t.Cleanup(func() {
			statCredentialsPath = origStat
			inspectInheritedCredentialsFD = origInspect
			openRegularFile = origOpen
		})
		statCredentialsPath = func(p string) (os.FileInfo, error) {
			if p == "/dev/stdin" {
				return fakeFileInfo{mode: fs.ModeDevice | fs.ModeCharDevice | 0o666}, nil
			}
			return origStat(p)
		}
		inspectInheritedCredentialsFD = func(p string) (inheritedFDIdentity, bool) {
			if p == "/dev/stdin" {
				return regID, true
			}
			return origInspect(p)
		}
		openRegularFile = func(p string) (*os.File, error) {
			if p == "/dev/stdin" {
				return origOpen(saPath)
			}
			return origOpen(p)
		}

		got, err := readBoundedCredentialsFile("/dev/stdin")
		if err != nil {
			t.Fatalf("readBoundedCredentialsFile(/dev/stdin) = %v, want nil", err)
		}
		if string(got) != string(wantBytes) {
			t.Fatal("readBoundedCredentialsFile(/dev/stdin) bytes mismatch")
		}
	})

	t.Run("dev_fd_swapped_inode_toctou_fails_closed", func(t *testing.T) {
		f, err := os.Open(saPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		fdPath := fmt.Sprintf("/dev/fd/%d", f.Fd())
		if _, err := os.Stat(fdPath); err != nil {
			t.Skipf("%s unavailable: %v", fdPath, err)
		}

		origOpen := openRegularFile
		t.Cleanup(func() { openRegularFile = origOpen })
		openRegularFile = func(p string) (*os.File, error) {
			if p == fdPath {
				return origOpen(decoyPath)
			}
			return origOpen(p)
		}

		_, err = readBoundedCredentialsFile(fdPath)
		if err == nil || !strings.Contains(err.Error(), "file changed while opening") {
			t.Fatalf("readBoundedCredentialsFile(%q) with swapped inode = %v, want 'file changed while opening'", fdPath, err)
		}
	})

	t.Run("dev_fd_oversized_regular_file_fails_pre_and_post_open", func(t *testing.T) {
		bigPath := filepath.Join(t.TempDir(), "oversized.json")
		if err := os.WriteFile(bigPath, make([]byte, maxCredentialsFileBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(bigPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		fdPath := fmt.Sprintf("/dev/fd/%d", f.Fd())
		if _, err := os.Stat(fdPath); err != nil {
			t.Skipf("%s unavailable: %v", fdPath, err)
		}

		// Even if stat(2) reports a 0-byte BSD char device, pre-open fstat(2)
		// size catches the oversized file before opening.
		origStat := statCredentialsPath
		t.Cleanup(func() { statCredentialsPath = origStat })
		statCredentialsPath = func(p string) (os.FileInfo, error) {
			if p == fdPath {
				return fakeFileInfo{mode: fs.ModeDevice | fs.ModeCharDevice | 0o666}, nil
			}
			return origStat(p)
		}

		_, err = readBoundedCredentialsFile(fdPath)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("readBoundedCredentialsFile(%q) oversized pre-open = %v, want size limit error", fdPath, err)
		}

		// Even if pre-open size looked small (file grew before open), post-open
		// fstat(2) and LimitReader still reject it.
		regID, ok, err := fstatInheritedFD(int(f.Fd()))
		if err != nil || !ok {
			t.Fatalf("fstatInheritedFD: %+v, %v, %v", regID, ok, err)
		}
		regID.size = 16
		origInspect := inspectInheritedCredentialsFD
		t.Cleanup(func() { inspectInheritedCredentialsFD = origInspect })
		inspectInheritedCredentialsFD = func(p string) (inheritedFDIdentity, bool) {
			if p == fdPath {
				return regID, true
			}
			return origInspect(p)
		}
		_, err = readBoundedCredentialsFile(fdPath)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("readBoundedCredentialsFile(%q) oversized post-open = %v, want size limit error", fdPath, err)
		}
	})

	t.Run("ordinary_filesystem_path_still_enforces_os_SameFile", func(t *testing.T) {
		origStat := statCredentialsPath
		t.Cleanup(func() { statCredentialsPath = origStat })
		statCredentialsPath = func(p string) (os.FileInfo, error) {
			if p == saPath {
				return decoyInfo, nil
			}
			return origStat(p)
		}

		_, err := readBoundedCredentialsFile(saPath)
		if err == nil || !strings.Contains(err.Error(), "file changed while opening") {
			t.Fatalf("readBoundedCredentialsFile(%q) ordinary path mismatch = %v, want 'file changed while opening'", saPath, err)
		}
	})

	t.Run("dev_fd_pipe_identity_mismatch_fails_closed", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		defer func() { _ = r.Close() }()
		if _, err := w.Write([]byte(`{"type":"service_account"}`)); err != nil {
			_ = w.Close()
			t.Fatalf("pipe write: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("pipe close: %v", err)
		}
		fdPath := fmt.Sprintf("/dev/fd/%d", r.Fd())
		if _, err := os.Stat(fdPath); err != nil {
			t.Skipf("%s unavailable: %v", fdPath, err)
		}

		origStatFD := statInheritedCredentialsFile
		t.Cleanup(func() { statInheritedCredentialsFile = origStatFD })
		statInheritedCredentialsFile = func(f *os.File) (inheritedFDIdentity, bool) {
			id, ok := origStatFD(f)
			if !ok {
				return id, false
			}
			id.ino++
			return id, true
		}

		_, err = readBoundedCredentialsFile(fdPath)
		if err == nil || !strings.Contains(err.Error(), "file changed while opening") {
			t.Fatalf("readBoundedCredentialsFile(%q) with mismatched pipe identity = %v, want 'file changed while opening'", fdPath, err)
		}
	})
}

func TestReadBoundedCredentialsFileNonCanonicalSymlinkDotDotPath(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = r.Close() }()
	defer func() { _ = w.Close() }()
	pipeFD := int(r.Fd())

	dir := t.TempDir()
	cleanDir := filepath.Clean(dir)
	components := strings.Split(strings.TrimPrefix(cleanDir, "/"), "/")
	depth := len(components) + 1
	deep := cleanDir + strings.Repeat("/x", depth)
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatalf("MkdirAll(%q): %v", deep, err)
	}
	sym := filepath.Join(cleanDir, "s")
	if err := os.Symlink(deep, sym); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	fakeDevFD := filepath.Join(cleanDir, "dev", "fd")
	if err := os.MkdirAll(fakeDevFD, 0o700); err != nil {
		t.Fatalf("MkdirAll(%q): %v", fakeDevFD, err)
	}

	targetNode := filepath.Join(fakeDevFD, strconv.Itoa(pipeFD))
	crafted := sym + strings.Repeat("/..", depth) + fmt.Sprintf("/dev/fd/%d", pipeFD)
	if gotClean := filepath.Clean(crafted); gotClean != fmt.Sprintf("/dev/fd/%d", pipeFD) {
		t.Fatalf("filepath.Clean(%q) = %q, want /dev/fd/%d", crafted, gotClean, pipeFD)
	}

	t.Run("writerless_fifo_via_symlink_dotdot_does_not_block", func(t *testing.T) {
		if err := unix.Mkfifo(targetNode, 0o600); err != nil {
			t.Fatalf("Mkfifo: %v", err)
		}
		t.Cleanup(func() { _ = os.Remove(targetNode) })

		done := make(chan error, 1)
		go func() {
			_, readErr := readBoundedCredentialsFile(crafted)
			done <- readErr
		}()

		select {
		case readErr := <-done:
			if readErr == nil || !strings.Contains(readErr.Error(), "not a regular file") {
				t.Fatalf("readBoundedCredentialsFile(symlink+.. FIFO) = %v, want non-regular file error", readErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("readBoundedCredentialsFile blocked on writer-less FIFO reached via symlink+..")
		}
	})

	t.Run("regular_file_via_symlink_dotdot_reads_cleanly", func(t *testing.T) {
		want := []byte(`{"type":"service_account","project_id":"test-proj"}`)
		if err := os.WriteFile(targetNode, want, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		t.Cleanup(func() { _ = os.Remove(targetNode) })

		got, readErr := readBoundedCredentialsFile(crafted)
		if readErr != nil {
			t.Fatalf("readBoundedCredentialsFile(symlink+.. regular file) = %v, want nil", readErr)
		}
		if string(got) != string(want) {
			t.Fatalf("readBoundedCredentialsFile(symlink+.. regular file) = %q, want %q", got, want)
		}
	})
}

func TestWriteOnlyPipeFDRejectedWithoutDeadlock(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = r.Close() }()
	defer func() { _ = w.Close() }()

	if id, ok, fErr := fstatInheritedFD(int(w.Fd())); fErr != nil || ok {
		t.Fatalf("fstatInheritedFD(write-end pipe) = (%+v, %v, %v), want (zero, false, nil)", id, ok, fErr)
	}

	fdPath := fmt.Sprintf("/dev/fd/%d", w.Fd())
	if _, err := os.Stat(fdPath); err != nil {
		t.Skipf("%s unavailable: %v", fdPath, err)
	}

	done := make(chan error, 1)
	go func() {
		_, readErr := readBoundedCredentialsFile(fdPath)
		done <- readErr
	}()

	select {
	case readErr := <-done:
		if readErr == nil {
			t.Fatalf("readBoundedCredentialsFile(%q) on write-only pipe succeeded, want error", fdPath)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("readBoundedCredentialsFile(%q) blocked on write-only pipe", fdPath)
	}
}

func TestReadBoundedCredentialsFileInheritedRegularFDSharedOffset(t *testing.T) {
	privPEM := generateRSAPrivateKeyPEM(t)
	saPath := writeServiceAccountCredFile(t, privPEM, "")
	wantBytes, err := os.ReadFile(saPath)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", saPath, err)
	}

	openDupHandle := func(t *testing.T, orig *os.File, fdPath string) {
		t.Helper()
		origOpen := openRegularFile
		t.Cleanup(func() { openRegularFile = origOpen })
		openRegularFile = func(p string) (*os.File, error) {
			if p == fdPath {
				// Simulate BSD/macOS/Solaris devfs/fdescfs dupfdopen semantics:
				// the returned descriptor shares orig's kernel file offset.
				dupFD, dupErr := unix.Dup(int(orig.Fd()))
				if dupErr != nil {
					return nil, dupErr
				}
				return os.NewFile(uintptr(dupFD), p), nil
			}
			return origOpen(p)
		}
	}

	t.Run("nonzero_eof_offset_reads_from_zero_and_preserves_cursor", func(t *testing.T) {
		orig, openErr := os.Open(saPath)
		if openErr != nil {
			t.Fatalf("os.Open(%q): %v", saPath, openErr)
		}
		defer func() { _ = orig.Close() }()

		fdPath := fmt.Sprintf("/dev/fd/%d", orig.Fd())
		if _, statErr := os.Stat(fdPath); statErr != nil {
			t.Skipf("%s unavailable: %v", fdPath, statErr)
		}

		eofOffset, seekErr := orig.Seek(0, io.SeekEnd)
		if seekErr != nil || eofOffset != int64(len(wantBytes)) {
			t.Fatalf("Seek(EOF) = (%d, %v), want (%d, nil)", eofOffset, seekErr, len(wantBytes))
		}

		openDupHandle(t, orig, fdPath)

		got, readErr := readBoundedCredentialsFile(fdPath)
		if readErr != nil {
			t.Fatalf("readBoundedCredentialsFile(%q) at EOF offset = %v, want nil", fdPath, readErr)
		}
		if string(got) != string(wantBytes) {
			t.Fatalf("readBoundedCredentialsFile(%q) returned %d bytes, want %d bytes", fdPath, len(got), len(wantBytes))
		}

		afterOffset, curErr := orig.Seek(0, io.SeekCurrent)
		if curErr != nil || afterOffset != eofOffset {
			t.Fatalf("shared FD cursor after read = (%d, %v), want unchanged %d", afterOffset, curErr, eofOffset)
		}

		cfg := Config{CredentialsFile: fdPath}
		if valErr := cfg.Validate(); valErr != nil {
			t.Fatalf("Config{CredentialsFile: %q}.Validate() at EOF offset = %v, want nil", fdPath, valErr)
		}
		afterValOffset, curErr := orig.Seek(0, io.SeekCurrent)
		if curErr != nil || afterValOffset != eofOffset {
			t.Fatalf("shared FD cursor after Validate = (%d, %v), want unchanged %d", afterValOffset, curErr, eofOffset)
		}
	})

	t.Run("repeated_validate_on_same_shared_offset_regular_fd_succeeds", func(t *testing.T) {
		orig, openErr := os.Open(saPath)
		if openErr != nil {
			t.Fatalf("os.Open(%q): %v", saPath, openErr)
		}
		defer func() { _ = orig.Close() }()

		fdPath := fmt.Sprintf("/dev/fd/%d", orig.Fd())
		if _, statErr := os.Stat(fdPath); statErr != nil {
			t.Skipf("%s unavailable: %v", fdPath, statErr)
		}

		openDupHandle(t, orig, fdPath)

		for attempt := 1; attempt <= 2; attempt++ {
			cfg := Config{CredentialsFile: fdPath}
			if valErr := cfg.Validate(); valErr != nil {
				t.Fatalf("attempt %d: Config{CredentialsFile: %q}.Validate() = %v, want nil", attempt, fdPath, valErr)
			}
			cur, curErr := orig.Seek(0, io.SeekCurrent)
			if curErr != nil || cur != 0 {
				t.Fatalf("attempt %d: shared FD cursor = (%d, %v), want (0, nil)", attempt, cur, curErr)
			}
		}
	})

	t.Run("real_dev_fd_at_eof_offset_succeeds", func(t *testing.T) {
		orig, openErr := os.Open(saPath)
		if openErr != nil {
			t.Fatalf("os.Open(%q): %v", saPath, openErr)
		}
		defer func() { _ = orig.Close() }()

		fdPath := fmt.Sprintf("/dev/fd/%d", orig.Fd())
		if _, statErr := os.Stat(fdPath); statErr != nil {
			t.Skipf("%s unavailable: %v", fdPath, statErr)
		}
		eofOffset, seekErr := orig.Seek(0, io.SeekEnd)
		if seekErr != nil || eofOffset != int64(len(wantBytes)) {
			t.Fatalf("Seek(EOF) = (%d, %v), want (%d, nil)", eofOffset, seekErr, len(wantBytes))
		}

		cfg := Config{CredentialsFile: fdPath}
		if valErr := cfg.Validate(); valErr != nil {
			t.Fatalf("real %s Validate() at EOF = %v, want nil", fdPath, valErr)
		}
		afterOffset, curErr := orig.Seek(0, io.SeekCurrent)
		if curErr != nil || afterOffset != eofOffset {
			t.Fatalf("real %s cursor after Validate = (%d, %v), want unchanged %d", fdPath, afterOffset, curErr, eofOffset)
		}
	})

	t.Run("oversized_inherited_regular_fd_concurrent_growth_rejected_via_pread", func(t *testing.T) {
		bigPath := filepath.Join(t.TempDir(), "oversized-growth.json")
		if writeErr := os.WriteFile(bigPath, make([]byte, maxCredentialsFileBytes+1), 0o600); writeErr != nil {
			t.Fatalf("WriteFile: %v", writeErr)
		}
		orig, openErr := os.Open(bigPath)
		if openErr != nil {
			t.Fatalf("os.Open: %v", openErr)
		}
		defer func() { _ = orig.Close() }()

		fdPath := fmt.Sprintf("/dev/fd/%d", orig.Fd())
		if _, statErr := os.Stat(fdPath); statErr != nil {
			t.Skipf("%s unavailable: %v", fdPath, statErr)
		}
		if _, seekErr := orig.Seek(0, io.SeekEnd); seekErr != nil {
			t.Fatalf("Seek(EOF): %v", seekErr)
		}

		regID, ok, fErr := fstatInheritedFD(int(orig.Fd()))
		if fErr != nil || !ok {
			t.Fatalf("fstatInheritedFD: (%+v, %v, %v)", regID, ok, fErr)
		}
		regID.size = 16 // Simulate file growing past maxCredentialsFileBytes after fstat.

		origInspect := inspectInheritedCredentialsFD
		origStatFD := statInheritedCredentialsFile
		t.Cleanup(func() {
			inspectInheritedCredentialsFD = origInspect
			statInheritedCredentialsFile = origStatFD
		})
		inspectInheritedCredentialsFD = func(p string) (inheritedFDIdentity, bool) {
			if p == fdPath {
				return regID, true
			}
			return origInspect(p)
		}
		statInheritedCredentialsFile = func(f *os.File) (inheritedFDIdentity, bool) {
			id, ok := origStatFD(f)
			if ok && id.dev == regID.dev && id.ino == regID.ino {
				id.size = 16
			}
			return id, ok
		}
		openDupHandle(t, orig, fdPath)

		_, readErr := readBoundedCredentialsFile(fdPath)
		if readErr == nil || !strings.Contains(readErr.Error(), "content exceeds maximum size") {
			t.Fatalf("readBoundedCredentialsFile(%q) concurrent growth = %v, want content exceeds maximum size error", fdPath, readErr)
		}
	})
}
