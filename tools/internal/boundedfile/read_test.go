// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package boundedfile

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadRegularFile(t *testing.T) {
	t.Parallel()

	t.Run("accepts_empty_and_exact_limit_and_rejects_limit_plus_one", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()

		emptyPath := filepath.Join(dir, "empty.txt")
		require.NoError(t, os.WriteFile(emptyPath, nil, 0o600))
		gotEmpty, err := ReadRegularFile(emptyPath, 1)
		require.NoError(t, err)
		assert.Empty(t, gotEmpty)

		exactPath := filepath.Join(dir, "exact.txt")
		payload := bytes.Repeat([]byte("a"), 64)
		require.NoError(t, os.WriteFile(exactPath, payload, 0o600))

		got, err := ReadRegularFile(exactPath, 64)
		require.NoError(t, err)
		assert.Equal(t, payload, got)

		overPath := filepath.Join(dir, "over.txt")
		require.NoError(t, os.WriteFile(overPath, append(payload, 'b'), 0o600))
		openCalls := 0
		_, err = readRegularFileWithHooks(overPath, 64, func(name string) (*os.File, error) {
			openCalls++
			return os.Open(name)
		}, nil)
		require.Error(t, err)
		assert.Zero(t, openCalls, "oversized file must be rejected before open")
		assert.Contains(t, err.Error(), "file size 65 exceeds maximum size of 64 bytes")
	})

	t.Run("rejects_missing_file", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "absent.txt")
		got, err := ReadRegularFile(missing, 64)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("rejects_directory_before_open", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		openCalls := 0
		got, err := readRegularFileWithHooks(dir, 64, func(name string) (*os.File, error) {
			openCalls++
			return os.Open(name)
		}, nil)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Zero(t, openCalls, "directory must be rejected before open")
		assert.Equal(t, "path is a directory", err.Error())
	})

	t.Run("rejects_invalid_limit_before_open", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "ok.txt")
		require.NoError(t, os.WriteFile(p, []byte("ok"), 0o600))

		for _, limit := range []int64{0, -1, math.MaxInt64} {
			openCalls := 0
			_, err := readRegularFileWithHooks(p, limit, func(name string) (*os.File, error) {
				openCalls++
				return os.Open(name)
			}, nil)
			require.Error(t, err)
			assert.Zero(t, openCalls)
			assert.Contains(t, err.Error(), "invalid maximum file size")
		}
	})

	t.Run("propagates_open_and_fstat_errors", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "ok.txt")
		require.NoError(t, os.WriteFile(p, []byte("ok"), 0o600))

		sentinel := errors.New("boom open")
		_, err := readRegularFileWithHooks(p, 64, func(string) (*os.File, error) {
			return nil, sentinel
		}, nil)
		require.ErrorIs(t, err, sentinel)

		_, err = readRegularFileWithHooks(p, 64, func(name string) (*os.File, error) {
			f, oerr := os.Open(name)
			if oerr != nil {
				return nil, oerr
			}
			_ = f.Close()
			return f, nil
		}, nil)
		require.Error(t, err)
	})

	t.Run("rejects_file_replaced_between_stat_and_open", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p := filepath.Join(dir, "swap.txt")
		require.NoError(t, os.WriteFile(p, []byte("initial"), 0o600))

		_, err := readRegularFileWithHooks(p, 64, func(name string) (*os.File, error) {
			repl := filepath.Join(dir, "replacement.txt")
			if werr := os.WriteFile(repl, []byte("replaced"), 0o600); werr != nil {
				return nil, werr
			}
			if rerr := os.Rename(repl, name); rerr != nil {
				return nil, rerr
			}
			return os.Open(name)
		}, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "file changed or is not a regular file")
		assert.Contains(t, err.Error(), "/dev/stdin")
	})

	t.Run("primes_lazy_sameFile_identity_before_open", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p := filepath.Join(dir, "lazy-swap.txt")
		require.NoError(t, os.WriteFile(p, []byte("initial"), 0o600))

		var captured os.FileInfo
		lazySameFile := func(a, b os.FileInfo) bool {
			if captured == nil {
				st, serr := os.Stat(p)
				if serr != nil {
					return false
				}
				captured = st
			}
			if a == b {
				return os.SameFile(captured, captured)
			}
			return os.SameFile(captured, b)
		}

		_, err := readRegularFileWithHooks(p, 64, func(name string) (*os.File, error) {
			repl := filepath.Join(dir, "replacement.txt")
			if werr := os.WriteFile(repl, []byte("replaced"), 0o600); werr != nil {
				return nil, werr
			}
			if rerr := os.Rename(repl, name); rerr != nil {
				return nil, rerr
			}
			return os.Open(name)
		}, lazySameFile)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "file changed or is not a regular file")
		assert.Contains(t, err.Error(), "/dev/stdin")
	})

	t.Run("rejects_same_inode_growth_between_stat_and_open", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p := filepath.Join(dir, "grow.txt")
		require.NoError(t, os.WriteFile(p, []byte("small"), 0o600))

		_, err := readRegularFileWithHooks(p, 16, func(name string) (*os.File, error) {
			af, oerr := os.OpenFile(name, os.O_WRONLY|os.O_APPEND, 0o600)
			if oerr != nil {
				return nil, oerr
			}
			_, werr := af.Write(bytes.Repeat([]byte("x"), 32))
			cerr := af.Close()
			if werr != nil {
				return nil, werr
			}
			if cerr != nil {
				return nil, cerr
			}
			return os.Open(name)
		}, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "file size 37 exceeds maximum size of 16 bytes")
	})

	t.Run("rejects_same_inode_growth_after_fstat", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "late-grow.txt")
		require.NoError(t, os.WriteFile(p, []byte("small"), 0o600))

		calls := 0
		got, err := readRegularFileWithHooks(p, 16, nil, func(a, b os.FileInfo) bool {
			calls++
			if calls == 2 { // After f.Stat observed size 5, before io.ReadAll.
				af, oerr := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
				if !assert.NoError(t, oerr) {
					return false
				}
				_, werr := af.Write(bytes.Repeat([]byte("x"), 32))
				assert.NoError(t, werr)
				assert.NoError(t, af.Close())
			}
			return os.SameFile(a, b)
		})
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Contains(t, err.Error(), "content exceeds maximum size of 16 bytes")
	})

	t.Run("rejects_non_regular_opened_descriptor", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "pipe-swap.txt")
		require.NoError(t, os.WriteFile(p, []byte("small"), 0o600))

		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		// Close write end up front so a broken guard returns EOF immediately
		// rather than blocking on io.ReadAll.
		require.NoError(t, pw.Close())
		t.Cleanup(func() { _ = pr.Close() })

		got, err := readRegularFileWithHooks(
			p,
			16,
			func(string) (*os.File, error) { return pr, nil },
			func(os.FileInfo, os.FileInfo) bool { return true },
		)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Contains(t, err.Error(), "file changed or is not a regular file")
		assert.Contains(t, err.Error(), "/dev/stdin")
	})

	t.Run("stops_before_open_when_identity_lookup_fails", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "no-id.txt")
		require.NoError(t, os.WriteFile(p, []byte("small"), 0o600))

		opened := false
		_, err := readRegularFileWithHooks(p, 16, func(name string) (*os.File, error) {
			opened = true
			return os.Open(name)
		}, func(a, b os.FileInfo) bool { return a != b })
		require.Error(t, err)
		assert.Contains(t, err.Error(), "file changed or is not a regular file")
		assert.False(t, opened)
	})
}
