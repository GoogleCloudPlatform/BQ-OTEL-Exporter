// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cliauth

import (
	"context"
	"fmt"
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
