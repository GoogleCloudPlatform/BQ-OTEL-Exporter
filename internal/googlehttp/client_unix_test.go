// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package googlehttp

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"cloud.google.com/go/auth"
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

func TestLazyCredentialsWellKnownStatFallbackUnix(t *testing.T) {
	scopes := []string{"https://www.googleapis.com/auth/bigquery"}

	loadQuotaProject := func(t *testing.T) (string, error) {
		t.Helper()
		creds, cleanup, err := Credentials(credentials.DetectOptions{Scopes: scopes}, nil)
		if err != nil {
			t.Fatalf("Credentials() unexpected init error: %v", err)
		}
		defer cleanup()
		return creds.QuotaProjectID(context.Background())
	}

	stubFailingDetect := func(t *testing.T, sentinel error) *atomic.Int32 {
		t.Helper()
		orig := detectDefaultCredentials
		t.Cleanup(func() { detectDefaultCredentials = orig })
		var calls atomic.Int32
		detectDefaultCredentials = func(*credentials.DetectOptions) (*auth.Credentials, error) {
			calls.Add(1)
			return nil, sentinel
		}
		return &calls
	}

	t.Run("eloop_well_known_falls_back_to_detect_default", func(t *testing.T) {
		_, wellKnown := isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		if err := os.MkdirAll(filepath.Dir(wellKnown), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(wellKnown, wellKnown); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}

		got, err := loadQuotaProject(t)
		if err != nil || got != "fallback-quota-project" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "fallback-quota-project")
		}
		if detectCalls.Load() != 1 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
		}
	})

	t.Run("eloop_well_known_joins_stat_error_when_detect_default_fails", func(t *testing.T) {
		_, wellKnown := isolateBoundsADC(t)
		defaultErr := errors.New("default credentials unavailable")
		detectCalls := stubFailingDetect(t, defaultErr)

		if err := os.MkdirAll(filepath.Dir(wellKnown), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(wellKnown, wellKnown); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}

		_, err := loadQuotaProject(t)
		if !errors.Is(err, defaultErr) || !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("QuotaProjectID() error = %v, want joined default error and syscall.ELOOP", err)
		}
		if detectCalls.Load() != 1 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
		}
	})

	t.Run("eloop_google_application_credentials_fails_closed", func(t *testing.T) {
		isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)

		loopPath := filepath.Join(t.TempDir(), "loop.json")
		if err := os.Symlink(loopPath, loopPath); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", loopPath)

		_, err := loadQuotaProject(t)
		if !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("QuotaProjectID() error = %v, want syscall.ELOOP", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})

	t.Run("enametoolong_well_known_falls_back_to_detect_default", func(t *testing.T) {
		home, _ := isolateBoundsADC(t)
		detectCalls := stubBoundsDetectDefault(t)
		t.Setenv("HOME", filepath.Join(home, strings.Repeat("a", 512)))

		got, err := loadQuotaProject(t)
		if err != nil || got != "fallback-quota-project" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "fallback-quota-project")
		}
		if detectCalls.Load() != 1 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
		}
	})

	t.Run("enametoolong_well_known_joins_stat_error_when_detect_default_fails", func(t *testing.T) {
		home, _ := isolateBoundsADC(t)
		defaultErr := errors.New("default credentials unavailable")
		detectCalls := stubFailingDetect(t, defaultErr)
		t.Setenv("HOME", filepath.Join(home, strings.Repeat("a", 512)))

		_, err := loadQuotaProject(t)
		if !errors.Is(err, defaultErr) || !errors.Is(err, syscall.ENAMETOOLONG) {
			t.Fatalf("QuotaProjectID() error = %v, want joined default error and syscall.ENAMETOOLONG", err)
		}
		if detectCalls.Load() != 1 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
		}
	})

	setupUnsearchableWellKnown := func(t *testing.T) string {
		t.Helper()
		home, wellKnown := isolateBoundsADC(t)
		configDir := filepath.Join(home, ".config")
		if err := os.MkdirAll(filepath.Dir(wellKnown), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wellKnown, newPaddedAuthorizedUserJSON(t, 256), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(configDir, 0o000); err != nil {
			t.Fatalf("os.Chmod(%q, 0): %v", configDir, err)
		}
		t.Cleanup(func() { _ = os.Chmod(configDir, 0o700) })
		return wellKnown
	}

	t.Run("unsearchable_home_dir_falls_back_to_detect_default", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores 0000 directory search permission restrictions")
		}
		wellKnown := setupUnsearchableWellKnown(t)
		if _, statErr := os.Stat(wellKnown); !errors.Is(statErr, fs.ErrPermission) {
			t.Fatalf("precondition os.Stat(%q) = %v, want fs.ErrPermission", wellKnown, statErr)
		}
		detectCalls := stubBoundsDetectDefault(t)

		got, err := loadQuotaProject(t)
		if err != nil || got != "fallback-quota-project" {
			t.Fatalf("QuotaProjectID() = (%q, %v), want (%q, nil)", got, err, "fallback-quota-project")
		}
		if detectCalls.Load() != 1 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
		}
	})

	t.Run("unsearchable_home_dir_joins_stat_error_when_detect_default_fails", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores 0000 directory search permission restrictions")
		}
		_ = setupUnsearchableWellKnown(t)
		defaultErr := errors.New("default credentials unavailable")
		detectCalls := stubFailingDetect(t, defaultErr)

		_, err := loadQuotaProject(t)
		if !errors.Is(err, defaultErr) || !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("QuotaProjectID() error = %v, want joined default error and fs.ErrPermission", err)
		}
		if strings.Contains(err.Error(), "secret-value-must-not-leak") {
			t.Fatalf("error leaked file content: %v", err)
		}
		if detectCalls.Load() != 1 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 1", detectCalls.Load())
		}
	})

	t.Run("unsearchable_google_application_credentials_dir_fails_closed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores 0000 directory search permission restrictions")
		}
		wellKnown := setupUnsearchableWellKnown(t)
		detectCalls := stubBoundsDetectDefault(t)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", wellKnown)

		_, err := loadQuotaProject(t)
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("QuotaProjectID() error = %v, want fs.ErrPermission", err)
		}
		if detectCalls.Load() != 0 {
			t.Fatalf("detectDefaultCredentials calls = %d, want 0", detectCalls.Load())
		}
	})
}
