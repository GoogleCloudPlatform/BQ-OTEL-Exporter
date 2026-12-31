// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cliauth

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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

func TestInspectProcessSubstitutionPipeForOS(t *testing.T) {
	pipeInfo := fakeFileInfo{mode: fs.ModeNamedPipe | 0o600}
	charDevInfo := fakeFileInfo{mode: fs.ModeDevice | fs.ModeCharDevice | 0o666}
	symlinkPipeInfo := fakeFileInfo{mode: fs.ModeSymlink | fs.ModeNamedPipe | 0o777}
	symlinkOnlyInfo := fakeFileInfo{mode: fs.ModeSymlink | 0o777}
	regularInfo := fakeFileInfo{mode: 0o600}
	einval := errors.New("invalid argument")
	ebadf := errors.New("bad file descriptor")

	pipeID := pipeFDIdentity{dev: 7, ino: 123456}
	openPipeFstat := func(wantFD int) func(int) (pipeFDIdentity, bool, error) {
		return func(fd int) (pipeFDIdentity, bool, error) {
			if fd == wantFD {
				return pipeID, true, nil
			}
			return pipeFDIdentity{}, false, ebadf
		}
	}

	cases := []struct {
		name     string
		goos     string
		path     string
		readlink func(string) (string, error)
		lstat    func(string) (fs.FileInfo, error)
		fstat    func(int) (pipeFDIdentity, bool, error)
		wantID   pipeFDIdentity
		wantOK   bool
	}{
		{
			name:     "linux_dev_fd_pipe_accept",
			goos:     "linux",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:    openPipeFstat(63),
			wantID:   pipeID,
			wantOK:   true,
		},
		{
			name:     "linux_proc_self_fd_pipe_accept",
			goos:     "linux",
			path:     "/proc/self/fd/63",
			readlink: func(string) (string, error) { return "pipe:[987654]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:    openPipeFstat(63),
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
			fstat:  openPipeFstat(0),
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
			fstat:  openPipeFstat(0),
			wantID: pipeID,
			wantOK: true,
		},
		{
			name:     "linux_dev_stdin_arbitrary_symlink_reject",
			goos:     "linux",
			path:     "/dev/stdin",
			readlink: func(string) (string, error) { return "/tmp/evil.fifo", nil },
			lstat:    func(string) (fs.FileInfo, error) { return nil, einval },
			fstat:    openPipeFstat(0),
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
			fstat:  openPipeFstat(0),
			wantOK: false,
		},
		{
			name:     "linux_dev_fd_symlink_to_named_fifo_reject",
			goos:     "linux",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "/tmp/evil.fifo", nil },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openPipeFstat(63),
			wantOK:   false,
		},
		{
			name:     "linux_dev_fd_unopened_fd_reject",
			goos:     "linux",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    func(int) (pipeFDIdentity, bool, error) { return pipeFDIdentity{}, false, ebadf },
			wantOK:   false,
		},
		{
			name:     "linux_dev_fd_non_fifo_fd_reject",
			goos:     "linux",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    func(int) (pipeFDIdentity, bool, error) { return pipeFDIdentity{}, false, nil },
			wantOK:   false,
		},
		{
			name:     "linux_arbitrary_fifo_reject",
			goos:     "linux",
			path:     "/tmp/foo.fifo",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openPipeFstat(63),
			wantOK:   false,
		},
		{
			name:     "darwin_dev_fd_non_symlink_pipe_accept",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openPipeFstat(63),
			wantID:   pipeID,
			wantOK:   true,
		},
		{
			name: "darwin_dev_stdin_symlink_to_fd0_accept",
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
			fstat:  openPipeFstat(0),
			wantID: pipeID,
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
			fstat:  openPipeFstat(0),
			wantOK: false,
		},
		{
			name:     "freebsd_dev_fd_char_device_accept",
			goos:     "freebsd",
			path:     "/dev/fd/12",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return charDevInfo, nil },
			fstat:    openPipeFstat(12),
			wantID:   pipeID,
			wantOK:   true,
		},
		{
			name:     "openbsd_dev_stdin_direct_char_device_accept",
			goos:     "openbsd",
			path:     "/dev/stdin",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return charDevInfo, nil },
			fstat:    openPipeFstat(0),
			wantID:   pipeID,
			wantOK:   true,
		},
		{
			name:     "darwin_writerless_named_fifo_at_unopened_fd_reject",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    func(int) (pipeFDIdentity, bool, error) { return pipeFDIdentity{}, false, ebadf },
			wantOK:   false,
		},
		{
			name:     "darwin_proc_self_fd_reject",
			goos:     "darwin",
			path:     "/proc/self/fd/63",
			readlink: func(string) (string, error) { return "pipe:[123456]", nil },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openPipeFstat(63),
			wantOK:   false,
		},
		{
			name:     "darwin_symlinked_dev_fd_reject",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "/tmp/evil.fifo", nil },
			lstat:    func(string) (fs.FileInfo, error) { return symlinkOnlyInfo, nil },
			fstat:    openPipeFstat(63),
			wantOK:   false,
		},
		{
			name:     "darwin_symlink_and_pipe_bits_reject",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return symlinkPipeInfo, nil },
			fstat:    openPipeFstat(63),
			wantOK:   false,
		},
		{
			name:     "darwin_lstat_regular_reject",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return regularInfo, nil },
			fstat:    openPipeFstat(63),
			wantOK:   false,
		},
		{
			name:     "darwin_lstat_error_reject",
			goos:     "darwin",
			path:     "/dev/fd/63",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist },
			fstat:    openPipeFstat(63),
			wantOK:   false,
		},
		{
			name:     "darwin_arbitrary_named_fifo_reject",
			goos:     "darwin",
			path:     "/tmp/foo.fifo",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openPipeFstat(63),
			wantOK:   false,
		},
		{
			name:     "darwin_non_numeric_dev_fd_reject",
			goos:     "darwin",
			path:     "/dev/fd/63a",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openPipeFstat(63),
			wantOK:   false,
		},
		{
			name:     "darwin_leading_zero_dev_fd_reject",
			goos:     "darwin",
			path:     "/dev/fd/063",
			readlink: func(string) (string, error) { return "", einval },
			lstat:    func(string) (fs.FileInfo, error) { return pipeInfo, nil },
			fstat:    openPipeFstat(63),
			wantOK:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotID, gotOK := inspectProcessSubstitutionPipeForOS(tc.goos, tc.path, tc.readlink, tc.lstat, tc.fstat)
			if gotOK != tc.wantOK || gotID != tc.wantID {
				t.Fatalf("inspectProcessSubstitutionPipeForOS(%q, %q) = (%+v, %v), want (%+v, %v)",
					tc.goos, tc.path, gotID, gotOK, tc.wantID, tc.wantOK)
			}
		})
	}
}

func TestFileMatchesPipeIdentity(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = r.Close() }()
	defer func() { _ = w.Close() }()

	id, isFIFO, err := fstatPipeFD(int(r.Fd()))
	if err != nil || !isFIFO {
		t.Fatalf("fstatPipeFD(pipe) = (%+v, %v, %v), want isFIFO=true, err=nil", id, isFIFO, err)
	}
	if !fileMatchesPipeIdentity(r, id) {
		t.Fatalf("fileMatchesPipeIdentity(r, %+v) = false, want true", id)
	}
	if fileMatchesPipeIdentity(r, pipeFDIdentity{dev: id.dev, ino: id.ino + 1}) {
		t.Fatal("fileMatchesPipeIdentity matched different inode")
	}
	if fileMatchesPipeIdentity(r, pipeFDIdentity{dev: id.dev + 1, ino: id.ino}) {
		t.Fatal("fileMatchesPipeIdentity matched different device")
	}
	if fileMatchesPipeIdentity(nil, id) {
		t.Fatal("fileMatchesPipeIdentity(nil) = true, want false")
	}

	regFile, err := os.CreateTemp(t.TempDir(), "reg-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	defer func() { _ = regFile.Close() }()
	if fileMatchesPipeIdentity(regFile, id) {
		t.Fatal("fileMatchesPipeIdentity matched regular file")
	}
}
