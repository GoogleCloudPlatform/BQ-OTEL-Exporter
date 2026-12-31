// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cliauth

import (
	"context"
	"fmt"
	"path/filepath"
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
