// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package boundedfile

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func runFIFOGuarded[T any](t *testing.T, fifoPath string, deadline time.Duration, fn func() T) T {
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
		if w, err := os.OpenFile(fifoPath, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		drain := time.NewTimer(2 * time.Second)
		defer drain.Stop()
		select {
		case <-ch:
		case <-drain.C:
			t.Errorf("FIFO %q goroutine did not exit within 2s after unblock", fifoPath)
		}
		t.Fatalf("operation on FIFO %q blocked past %v", fifoPath, deadline)
		var zero T
		return zero
	}
}

func TestReadRegularFileUnixPaths(t *testing.T) {
	t.Parallel()

	t.Run("FIFO_rejected_fast_without_blocking", func(t *testing.T) {
		t.Parallel()
		fifoPath := filepath.Join(t.TempDir(), "input.fifo")
		require.NoError(t, unix.Mkfifo(fifoPath, 0o600))

		err := runFIFOGuarded(t, fifoPath, 2*time.Second, func() error {
			_, rerr := ReadRegularFile(fifoPath, 64)
			return rerr
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "path is not a regular file")
		assert.Contains(t, err.Error(), "/dev/stdin")
	})

	t.Run("symlink_to_FIFO_rejected_fast_without_blocking", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		fifoPath := filepath.Join(dir, "input.fifo")
		require.NoError(t, unix.Mkfifo(fifoPath, 0o600))
		linkPath := filepath.Join(dir, "input-link")
		require.NoError(t, os.Symlink(fifoPath, linkPath))

		err := runFIFOGuarded(t, fifoPath, 2*time.Second, func() error {
			_, rerr := ReadRegularFile(linkPath, 64)
			return rerr
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "path is not a regular file")
		assert.Contains(t, err.Error(), "/dev/stdin")
	})

	t.Run("symlink_to_regular_file_accepted", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		realPath := filepath.Join(dir, "real.txt")
		want := []byte("bounded-content\n")
		require.NoError(t, os.WriteFile(realPath, want, 0o600))
		linkPath := filepath.Join(dir, "link.txt")
		require.NoError(t, os.Symlink(realPath, linkPath))

		got, err := ReadRegularFile(linkPath, 64)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})

	t.Run("FIFO_swapped_in_before_open_rejected_without_blocking", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "swap.fifo")
		require.NoError(t, os.WriteFile(p, []byte("initial"), 0o600))

		err := runFIFOGuarded(t, p, 2*time.Second, func() error {
			_, rerr := readRegularFileWithHooks(p, 64, func(name string) (*os.File, error) {
				if err := os.Remove(name); err != nil {
					return nil, err
				}
				if err := unix.Mkfifo(name, 0o600); err != nil {
					return nil, err
				}
				return openRegularReadOnly(name)
			}, nil)
			return rerr
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "file changed or is not a regular file")
		assert.Contains(t, err.Error(), "/dev/stdin")
	})

	t.Run("caps_bytes_read_to_limit_plus_one_on_late_growth", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "late-grow-capped.txt")
		require.NoError(t, os.WriteFile(p, []byte("small"), 0o600))

		var dupFile *os.File
		t.Cleanup(func() {
			if dupFile != nil {
				_ = dupFile.Close()
			}
		})

		calls := 0
		const maxBytes int64 = 16
		got, err := readRegularFileWithHooks(
			p,
			maxBytes,
			func(name string) (*os.File, error) {
				f, oerr := openRegularReadOnly(name)
				if oerr != nil {
					return nil, oerr
				}
				dupFD, derr := unix.Dup(int(f.Fd()))
				if derr != nil {
					_ = f.Close()
					return nil, derr
				}
				dupFile = os.NewFile(uintptr(dupFD), name+"-dup")
				return f, nil
			},
			func(a, b os.FileInfo) bool {
				calls++
				if calls == 2 { // After f.Stat observed size 5, before io.ReadAll.
					af, oerr := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
					if !assert.NoError(t, oerr) {
						return false
					}
					_, werr := af.Write(bytes.Repeat([]byte("x"), 4096))
					assert.NoError(t, werr)
					assert.NoError(t, af.Close())
				}
				return os.SameFile(a, b)
			},
		)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Contains(t, err.Error(), "content exceeds maximum size of 16 bytes")
		require.NotNil(t, dupFile)
		offset, serr := dupFile.Seek(0, io.SeekCurrent)
		require.NoError(t, serr)
		assert.Equal(t, maxBytes+1, offset, "read must stop at maxBytes+1 bytes rather than draining the whole file")
	})
}
