// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package googlehttp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/auth/credentials"
	"golang.org/x/sys/unix"
)

func runGoogleHTTPFIFOGuarded[T any](t *testing.T, fifoPath string, deadline time.Duration, fn func() T) T {
	t.Helper()
	ch := make(chan T, 1)
	go func() {
		ch <- fn()
	}()
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	select {
	case res := <-ch:
		return res
	case <-timer.C:
		// Unblock a goroutine stuck in blocking open(2) on the writer-less FIFO
		// so the test fails cleanly instead of hanging until the global timeout.
		if w, err := os.OpenFile(fifoPath, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		drainTimer := time.NewTimer(googleHTTPTestWaitTimeout)
		defer drainTimer.Stop()
		select {
		case <-ch:
		case <-drainTimer.C:
			t.Fatalf(
				"operation on FIFO %q blocked past %v and did not exit within %v after unblocking",
				fifoPath, deadline, googleHTTPTestWaitTimeout,
			)
		}
		t.Fatalf("operation on FIFO %q blocked past %v", fifoPath, deadline)
		var zero T
		return zero
	}
}

func TestLazyCredentialsFIFOFailsFastWithoutBlocking(t *testing.T) {
	scopes := []string{"https://www.googleapis.com/auth/bigquery"}

	loadErr := func() error {
		creds, cleanup, err := Credentials(credentials.DetectOptions{Scopes: scopes}, nil)
		if err != nil {
			return fmt.Errorf("Credentials() unexpected init error: %w", err)
		}
		defer cleanup()
		_, err = creds.QuotaProjectID(context.Background())
		return err
	}

	t.Run("google_application_credentials_fifo", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		openCalls := countOpenCredentialsCalls(t)

		fifoPath := filepath.Join(t.TempDir(), "adc.fifo")
		if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("Mkfifo(%q): %v", fifoPath, err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", fifoPath)

		err := runGoogleHTTPFIFOGuarded(t, fifoPath, googleHTTPTestWaitTimeout, loadErr)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("QuotaProjectID(fifo) = %v, want not a regular file error", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openCredentialsFile calls = %d, want 0 for pre-open FIFO rejection", got)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("well_known_credentials_fifo", func(t *testing.T) {
		_, wellKnown := isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		openCalls := countOpenCredentialsCalls(t)

		if err := os.MkdirAll(filepath.Dir(wellKnown), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(wellKnown, 0o600); err != nil {
			t.Fatalf("Mkfifo(%q): %v", wellKnown, err)
		}

		err := runGoogleHTTPFIFOGuarded(t, wellKnown, googleHTTPTestWaitTimeout, loadErr)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("QuotaProjectID(well-known fifo) = %v, want not a regular file error", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openCredentialsFile calls = %d, want 0 for pre-open FIFO rejection", got)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 (must not fall back)", detectCalls.Load())
		}
	})

	t.Run("google_application_credentials_symlink_to_fifo", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		openCalls := countOpenCredentialsCalls(t)

		dir := t.TempDir()
		fifoPath := filepath.Join(dir, "target.fifo")
		if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("Mkfifo(%q): %v", fifoPath, err)
		}
		linkPath := filepath.Join(dir, "link-to-fifo.json")
		if err := os.Symlink(fifoPath, linkPath); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", linkPath)

		err := runGoogleHTTPFIFOGuarded(t, fifoPath, googleHTTPTestWaitTimeout, loadErr)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("QuotaProjectID(symlink->fifo) = %v, want not a regular file error", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openCredentialsFile calls = %d, want 0 for pre-open symlink->FIFO rejection", got)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("well_known_symlink_to_fifo", func(t *testing.T) {
		_, wellKnown := isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		openCalls := countOpenCredentialsCalls(t)

		fifoPath := filepath.Join(t.TempDir(), "target.fifo")
		if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("Mkfifo(%q): %v", fifoPath, err)
		}
		if err := os.MkdirAll(filepath.Dir(wellKnown), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(fifoPath, wellKnown); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}

		err := runGoogleHTTPFIFOGuarded(t, fifoPath, googleHTTPTestWaitTimeout, loadErr)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("QuotaProjectID(well-known symlink->fifo) = %v, want not a regular file error", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openCredentialsFile calls = %d, want 0 for pre-open symlink->FIFO rejection", got)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0 (must not fall back)", detectCalls.Load())
		}
	})

	t.Run("toctou_fifo_swapped_after_stat_does_not_block", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		path := filepath.Join(t.TempDir(), "swapped-to-fifo.json")
		if err := os.WriteFile(path, newPaddedAuthorizedUserJSON(t, 256), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)

		origOpen := openCredentialsFile
		t.Cleanup(func() { openCredentialsFile = origOpen })
		openCredentialsFile = func(name string) (*os.File, error) {
			if err := os.Remove(name); err != nil {
				return nil, err
			}
			if err := unix.Mkfifo(name, 0o600); err != nil {
				return nil, err
			}
			return origOpen(name)
		}

		err := runGoogleHTTPFIFOGuarded(t, path, googleHTTPTestWaitTimeout, loadErr)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("QuotaProjectID(toctou fifo) = %v, want not a regular file error", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("valid_symlink_google_application_credentials", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		dir := t.TempDir()
		target := filepath.Join(dir, "real-creds.json")
		if err := os.WriteFile(target, newPaddedAuthorizedUserJSON(t, 256), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link-creds.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", link)

		creds, cleanup, err := Credentials(credentials.DetectOptions{Scopes: scopes}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		got, err := creds.QuotaProjectID(context.Background())
		if err != nil || got != "bounded-quota-project" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "bounded-quota-project")
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("valid_symlink_well_known_credentials_file", func(t *testing.T) {
		_, wellKnown := isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		target := filepath.Join(t.TempDir(), "real-adc.json")
		if err := os.WriteFile(target, newPaddedAuthorizedUserJSON(t, 256), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(wellKnown), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, wellKnown); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}

		creds, cleanup, err := Credentials(credentials.DetectOptions{Scopes: scopes}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		got, err := creds.QuotaProjectID(context.Background())
		if err != nil || got != "bounded-quota-project" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "bounded-quota-project")
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("home_dev_null_falls_back_to_detect_default", func(t *testing.T) {
		resetAmbientAuthEnv(t)
		detectCalls := stubBoundsDetectDefault(t)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		t.Setenv("HOME", "/dev/null")
		t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")

		creds, cleanup, err := Credentials(credentials.DetectOptions{Scopes: scopes}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		got, err := creds.QuotaProjectID(context.Background())
		if err != nil || got != "fallback-quota-project" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "fallback-quota-project")
		}
		if detectCalls.Load() != 1 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
		}
	})
}
