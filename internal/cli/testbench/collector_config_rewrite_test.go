// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type stubCollectorConfigFileInfo struct {
	name string
	size int64
	mode fs.FileMode
}

func (s stubCollectorConfigFileInfo) Name() string       { return s.name }
func (s stubCollectorConfigFileInfo) Size() int64        { return s.size }
func (s stubCollectorConfigFileInfo) Mode() fs.FileMode  { return s.mode }
func (s stubCollectorConfigFileInfo) ModTime() time.Time { return time.Time{} }
func (s stubCollectorConfigFileInfo) IsDir() bool        { return s.mode.IsDir() }
func (s stubCollectorConfigFileInfo) Sys() any           { return nil }

type errOnReadReader struct {
	called bool
}

func (r *errOnReadReader) Read([]byte) (int, error) {
	r.called = true
	return 0, io.ErrUnexpectedEOF
}

func TestValidateCollectorPreflightConfigBoundedRead(t *testing.T) {
	const baseYAML = `receivers:
  otlp: {}
exporters:
  bigquery:
    project: test-proj
    dataset: otel
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	newCfg := func(cfgPath string) RunnerConfig {
		return RunnerConfig{
			Mode:            ModeCollector,
			ProjectID:       "test-proj",
			DatasetID:       "otel",
			Location:        "US",
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
		}
	}

	t.Run("exact_size_limit_accepted", func(t *testing.T) {
		padded := baseYAML + strings.Repeat("#", maxCollectorConfigBytes-len(baseYAML))
		if len(padded) != maxCollectorConfigBytes {
			t.Fatalf("padded len = %d, want %d", len(padded), maxCollectorConfigBytes)
		}
		cfgPath := filepath.Join(t.TempDir(), "exact-limit.yaml")
		if err := os.WriteFile(cfgPath, []byte(padded), 0o600); err != nil {
			t.Fatalf("write exact-limit config: %v", err)
		}
		if _, err := validateCollectorPreflightConfigWithMeta(newCfg(cfgPath), "logs"); err != nil {
			t.Fatalf("validateCollectorPreflightConfigWithMeta(exact limit) err = %v, want nil", err)
		}
	})

	t.Run("oversized_rejected", func(t *testing.T) {
		oversized := baseYAML + strings.Repeat("#", maxCollectorConfigBytes-len(baseYAML)+1)
		if len(oversized) != maxCollectorConfigBytes+1 {
			t.Fatalf("oversized len = %d, want %d", len(oversized), maxCollectorConfigBytes+1)
		}
		cfgPath := filepath.Join(t.TempDir(), "oversized.yaml")
		if err := os.WriteFile(cfgPath, []byte(oversized), 0o600); err != nil {
			t.Fatalf("write oversized config: %v", err)
		}
		_, err := validateCollectorPreflightConfigWithMeta(newCfg(cfgPath), "logs")
		if err == nil {
			t.Fatalf("validateCollectorPreflightConfigWithMeta(%d bytes) = nil, want size limit error", len(oversized))
		}
		if !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("error = %q, want substring %q", err.Error(), "exceeds maximum size")
		}
	})

	t.Run("directory_rejected", func(t *testing.T) {
		dir := t.TempDir()
		_, err := validateCollectorPreflightConfigWithMeta(newCfg(dir), "logs")
		if err == nil {
			t.Fatal("validateCollectorPreflightConfigWithMeta(directory) = nil, want directory error")
		}
		if !strings.Contains(err.Error(), "path is a directory") {
			t.Fatalf("error = %q, want substring %q", err.Error(), "path is a directory")
		}
	})

	t.Run("missing_file_rejected", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing.yaml")
		_, err := validateCollectorPreflightConfigWithMeta(newCfg(missing), "logs")
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("error = %v, want fs.ErrNotExist", err)
		}
	})

	t.Run("symlink_to_regular_file_accepted", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.yaml")
		if err := os.WriteFile(target, []byte(baseYAML), 0o600); err != nil {
			t.Fatalf("write target config: %v", err)
		}
		link := filepath.Join(dir, "link.yaml")
		if err := os.Symlink(target, link); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable on Windows: %v", err)
			}
			t.Fatalf("os.Symlink: %v", err)
		}
		if _, err := validateCollectorPreflightConfigWithMeta(newCfg(link), "logs"); err != nil {
			t.Fatalf("validateCollectorPreflightConfigWithMeta(symlink) err = %v, want nil", err)
		}
	})

	t.Run("symlink_to_oversized_file_rejected", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "oversized-target.yaml")
		oversized := baseYAML + strings.Repeat("#", maxCollectorConfigBytes-len(baseYAML)+1)
		if err := os.WriteFile(target, []byte(oversized), 0o600); err != nil {
			t.Fatalf("write oversized target config: %v", err)
		}
		link := filepath.Join(dir, "oversized-link.yaml")
		if err := os.Symlink(target, link); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable on Windows: %v", err)
			}
			t.Fatalf("os.Symlink: %v", err)
		}
		_, err := validateCollectorPreflightConfigWithMeta(newCfg(link), "logs")
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("validateCollectorPreflightConfigWithMeta(oversized symlink) err = %v, want size limit error", err)
		}
	})

	t.Run("non_regular_device_rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("char device /dev/null check is Unix-specific")
		}
		_, err := validateCollectorPreflightConfigWithMeta(newCfg(os.DevNull), "logs")
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("validateCollectorPreflightConfigWithMeta(%q) err = %v, want not a regular file", os.DevNull, err)
		}
	})
}

func TestReadBoundedCollectorConfigGuards(t *testing.T) {
	t.Run("non_regular_modes_rejected_without_reading", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mode fs.FileMode
		}{
			{name: "named_pipe", mode: fs.ModeNamedPipe | 0o600},
			{name: "device", mode: fs.ModeDevice | 0o600},
			{name: "socket", mode: fs.ModeSocket | 0o600},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := &errOnReadReader{}
				_, err := readBoundedCollectorConfig(r, stubCollectorConfigFileInfo{
					name: tc.name,
					size: 0,
					mode: tc.mode,
				})
				if err == nil || !strings.Contains(err.Error(), "not a regular file") {
					t.Fatalf("readBoundedCollectorConfig(%s) err = %v, want not a regular file", tc.name, err)
				}
				if r.called {
					t.Fatalf("readBoundedCollectorConfig(%s) read from non-regular file", tc.name)
				}
			})
		}
	})

	t.Run("growing_regular_file_capped_by_limit_reader", func(t *testing.T) {
		// Simulate a regular file whose Stat reports 0 bytes but grows past
		// maxCollectorConfigBytes while being read.
		payload := bytes.Repeat([]byte("a"), maxCollectorConfigBytes+1024)
		lr := bytes.NewReader(payload)
		_, err := readBoundedCollectorConfig(lr, stubCollectorConfigFileInfo{
			name: "growing.yaml",
			size: 0,
			mode: 0o600,
		})
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("readBoundedCollectorConfig(growing) err = %v, want size limit error", err)
		}
		if readBytes := int64(len(payload) - lr.Len()); readBytes != maxCollectorConfigBytes+1 {
			t.Fatalf("bytes read = %d, want %d (LimitReader must stop at max+1)", readBytes, maxCollectorConfigBytes+1)
		}
	})
}
