// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package boundedfile

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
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

func TestFormatReadFileError(t *testing.T) {
	t.Parallel()

	const target = "/tmp/input.txt"

	t.Run("nil_error_returns_nil", func(t *testing.T) {
		t.Parallel()
		assert.NoError(t, FormatReadFileError(target, "", nil))
		assert.NoError(t, FormatReadFileError(target, "reading ", nil))
	})

	t.Run("matching_path_error_is_returned_unchanged", func(t *testing.T) {
		t.Parallel()
		matching := &os.PathError{Op: "stat", Path: target, Err: os.ErrNotExist}
		for _, prefix := range []string{"", "reading "} {
			got := FormatReadFileError(target, prefix, matching)
			assert.Same(t, matching, got)
			assert.Equal(t, 1, strings.Count(got.Error(), target))
			assert.NotContains(t, got.Error(), "reading ")
			assert.ErrorIs(t, got, os.ErrNotExist)
		}
	})

	t.Run("wrapped_matching_path_error_is_returned_unchanged", func(t *testing.T) {
		t.Parallel()
		inner := &fs.PathError{Op: "open", Path: target, Err: fs.ErrPermission}
		wrapped := fmt.Errorf("bounded read: %w", inner)
		for _, prefix := range []string{"", "reading "} {
			got := FormatReadFileError(target, prefix, wrapped)
			assert.Equal(t, wrapped, got)
			assert.Equal(t, "bounded read: "+inner.Error(), got.Error())
			assert.Equal(t, 1, strings.Count(got.Error(), target))
			assert.NotContains(t, got.Error(), "reading ")
			assert.ErrorIs(t, got, fs.ErrPermission)
			var pathErr *fs.PathError
			require.ErrorAs(t, got, &pathErr)
			assert.Equal(t, target, pathErr.Path)
		}
	})

	t.Run("mismatched_path_error_keeps_requested_path_and_prefix", func(t *testing.T) {
		t.Parallel()
		other := &fs.PathError{Op: "open", Path: "/tmp/other.txt", Err: fs.ErrPermission}

		gotNoPrefix := FormatReadFileError(target, "", other)
		assert.Equal(t, target+": "+other.Error(), gotNoPrefix.Error())
		assert.ErrorIs(t, gotNoPrefix, other)
		assert.ErrorIs(t, gotNoPrefix, fs.ErrPermission)

		gotPrefixed := FormatReadFileError(target, "reading ", other)
		assert.Equal(t, "reading "+target+": "+other.Error(), gotPrefixed.Error())
		assert.ErrorIs(t, gotPrefixed, other)
		assert.ErrorIs(t, gotPrefixed, fs.ErrPermission)

		wrappedOther := fmt.Errorf("bounded read: %w", other)
		gotWrappedNoPrefix := FormatReadFileError(target, "", wrappedOther)
		assert.Equal(t, target+": "+wrappedOther.Error(), gotWrappedNoPrefix.Error())
		assert.ErrorIs(t, gotWrappedNoPrefix, wrappedOther)
		assert.ErrorIs(t, gotWrappedNoPrefix, other)

		gotWrappedPrefixed := FormatReadFileError(target, "reading ", wrappedOther)
		assert.Equal(t, "reading "+target+": "+wrappedOther.Error(), gotWrappedPrefixed.Error())
		assert.ErrorIs(t, gotWrappedPrefixed, wrappedOther)
		assert.ErrorIs(t, gotWrappedPrefixed, other)
	})

	t.Run("plain_error_keeps_requested_path_and_prefix", func(t *testing.T) {
		t.Parallel()
		plain := errors.New("path is a directory")

		gotNoPrefix := FormatReadFileError(target, "", plain)
		assert.Equal(t, target+": path is a directory", gotNoPrefix.Error())
		assert.ErrorIs(t, gotNoPrefix, plain)

		gotPrefixed := FormatReadFileError(target, "reading ", plain)
		assert.Equal(t, "reading "+target+": path is a directory", gotPrefixed.Error())
		assert.ErrorIs(t, gotPrefixed, plain)
	})

	t.Run("typed_nil_path_error_does_not_panic", func(t *testing.T) {
		t.Parallel()
		var nilPathErr *fs.PathError
		wrappedNil := fmt.Errorf("bounded read: %w", nilPathErr)

		for _, tc := range []struct {
			name   string
			err    error
			prefix string
			want   string
		}{
			{name: "direct_no_prefix", err: nilPathErr, prefix: "", want: target + ": <nil>"},
			{name: "direct_with_prefix", err: nilPathErr, prefix: "reading ", want: "reading " + target + ": <nil>"},
			{name: "wrapped_no_prefix", err: wrappedNil, prefix: "", want: target + ": bounded read: <nil>"},
			{name: "wrapped_with_prefix", err: wrappedNil, prefix: "reading ", want: "reading " + target + ": bounded read: <nil>"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var got error
				require.NotPanics(t, func() {
					got = FormatReadFileError(target, tc.prefix, tc.err)
				})
				require.Error(t, got)
				assert.Equal(t, tc.want, got.Error())
				var pe *fs.PathError
				assert.ErrorAs(t, got, &pe)
				assert.Nil(t, pe)
			})
		}
	})

	t.Run("joined_errors_walk_all_branches_for_matching_path_error", func(t *testing.T) {
		t.Parallel()
		matching := &fs.PathError{Op: "open", Path: target, Err: fs.ErrNotExist}
		other := &fs.PathError{Op: "open", Path: "/tmp/other.txt", Err: fs.ErrPermission}
		var nilPathErr *fs.PathError

		t.Run("other_path_error_before_matching_path_error", func(t *testing.T) {
			t.Parallel()
			joined := errors.Join(other, matching)
			for _, prefix := range []string{"", "reading "} {
				got := FormatReadFileError(target, prefix, joined)
				assert.Equal(t, joined, got)
				assert.Equal(t, 1, strings.Count(got.Error(), target))
				assert.NotContains(t, got.Error(), "reading ")
				assert.ErrorIs(t, got, fs.ErrPermission)
				assert.ErrorIs(t, got, fs.ErrNotExist)
			}
		})

		t.Run("typed_nil_path_error_before_matching_path_error", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name       string
				err        error
				checkError bool
			}{
				{name: "direct_typed_nil", err: errors.Join(nilPathErr, matching), checkError: false},
				{name: "wrapped_typed_nil", err: errors.Join(fmt.Errorf("bounded read: %w", nilPathErr), matching), checkError: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					for _, prefix := range []string{"", "reading "} {
						var got error
						require.NotPanics(t, func() {
							got = FormatReadFileError(target, prefix, tc.err)
						})
						assert.Same(t, tc.err, got)
						if tc.checkError {
							assert.Equal(t, 1, strings.Count(got.Error(), target))
							assert.NotContains(t, got.Error(), "reading ")
						}
					}
				})
			}
		})

		t.Run("only_mismatched_path_errors_wraps_with_path_and_prefix", func(t *testing.T) {
			t.Parallel()
			joined := errors.Join(other, &fs.PathError{Op: "stat", Path: "/tmp/another.txt", Err: fs.ErrNotExist})
			got := FormatReadFileError(target, "reading ", joined)
			assert.Equal(t, "reading "+target+": "+joined.Error(), got.Error())
			assert.ErrorIs(t, got, fs.ErrPermission)
			assert.ErrorIs(t, got, fs.ErrNotExist)
		})

		t.Run("nested_matching_path_error_inside_mismatched_path_error", func(t *testing.T) {
			t.Parallel()
			nested := &fs.PathError{Op: "read", Path: "/tmp/other.txt", Err: matching}
			got := FormatReadFileError(target, "reading ", nested)
			assert.Same(t, nested, got)
			assert.Equal(t, 1, strings.Count(got.Error(), target))
			assert.NotContains(t, got.Error(), "reading ")
		})

		t.Run("custom_as_wrapper_matching_and_typed_nil", func(t *testing.T) {
			t.Parallel()
			matchCustom := &customAsPathError{pathErr: matching}
			gotMatch := FormatReadFileError(target, "reading ", matchCustom)
			assert.Same(t, matchCustom, gotMatch)

			nilCustom := &customAsPathError{pathErr: nilPathErr}
			var gotNil error
			require.NotPanics(t, func() {
				gotNil = FormatReadFileError(target, "reading ", nilCustom)
			})
			assert.Equal(t, "reading "+target+": "+nilCustom.Error(), gotNil.Error())

			nilCustomWithInnerMatch := &customAsPathError{pathErr: nilPathErr, inner: matching}
			var gotInner error
			require.NotPanics(t, func() {
				gotInner = FormatReadFileError(target, "reading ", nilCustomWithInnerMatch)
			})
			assert.Same(t, nilCustomWithInnerMatch, gotInner)
		})
	})
}

type customAsPathError struct {
	pathErr *fs.PathError
	inner   error
}

func (e *customAsPathError) Error() string {
	if e.pathErr != nil {
		return "custom: " + e.pathErr.Error()
	}
	return "custom: <nil>"
}

func (e *customAsPathError) As(target any) bool {
	pe, ok := target.(**fs.PathError)
	if !ok {
		return false
	}
	*pe = e.pathErr
	return true
}

func (e *customAsPathError) Unwrap() error {
	return e.inner
}
