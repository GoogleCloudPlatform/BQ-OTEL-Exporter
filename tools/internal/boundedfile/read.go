// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package boundedfile reads bounded regular files safely for repository CLI
// tools.
//
// ReadRegularFile follows symlinks to regular files while rejecting
// directories, non-regular /dev/stdin, pipes, FIFOs, and device nodes before
// opening. After opening, it re-verifies regular-file mode, identity (which
// also rejects redirected regular files on /dev/stdin on macOS, where stat and
// fstat report different device numbers), and size against the opened file
// descriptor, and caps reads to maxBytes bytes.
package boundedfile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
)

const (
	errNotRegularFile = "path is not a regular file; pass a regular file path instead of /dev/stdin, a pipe, or a FIFO"
	errFileChanged    = "file changed or is not a regular file; pass a regular file path instead of /dev/stdin, a pipe, or a FIFO"
)

// ReadRegularFile reads a regular file (or symlink to one) up to maxBytes
// bytes. It rejects directories, non-regular paths such as /dev/stdin, pipes,
// and FIFOs, files replaced between Stat and Open, and files whose size or
// content exceeds maxBytes.
func ReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	return readRegularFileWithHooks(path, maxBytes, openRegularReadOnly, os.SameFile)
}

func readRegularFileWithHooks(
	path string,
	maxBytes int64,
	openFn func(string) (*os.File, error),
	sameFileFn func(os.FileInfo, os.FileInfo) bool,
) ([]byte, error) {
	if maxBytes <= 0 || maxBytes == math.MaxInt64 {
		return nil, fmt.Errorf("invalid maximum file size %d", maxBytes)
	}
	if openFn == nil {
		openFn = openRegularReadOnly
	}
	if sameFileFn == nil {
		sameFileFn = os.SameFile
	}
	// Stat (not Lstat) so valid symlinks to regular files work in CI/workspace
	// runs, while directories, FIFOs, and devices fail immediately before open.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, errors.New("path is a directory")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New(errNotRegularFile)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds maximum size of %d bytes", info.Size(), maxBytes)
	}
	// Prime lazy file-ID lookup on Windows (os.Stat uses GetFileAttributesEx
	// and resolves volume/index on the first os.SameFile call) before opening.
	if !sameFileFn(info, info) {
		return nil, errors.New(errFileChanged)
	}
	f, err := openFn(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fInfo.Mode().IsRegular() || !sameFileFn(info, fInfo) {
		return nil, errors.New(errFileChanged)
	}
	if fInfo.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds maximum size of %d bytes", fInfo.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("content exceeds maximum size of %d bytes", maxBytes)
	}
	return data, nil
}

// FormatReadFileError formats an error returned while reading path. It returns
// nil when err is nil. When err already wraps an *fs.PathError (aliased as
// *os.PathError) whose Path equals path, err is returned unchanged to avoid
// duplicating path. Otherwise it wraps err as "<fallbackPrefix><path>: <err>"
// (with fallbackPrefix prepended verbatim, such as "reading " or ""),
// preserving the error chain via %w.
func FormatReadFileError(path, fallbackPrefix string, err error) error {
	if err == nil {
		return nil
	}
	if hasMatchingPathError(err, path) {
		return err
	}
	return fmt.Errorf("%s%s: %w", fallbackPrefix, path, err)
}

func hasMatchingPathError(err error, path string) bool {
	for err != nil {
		if pathErr, ok := err.(*fs.PathError); ok { //nolint:errorlint // inspects current node while walking the full error tree
			if pathErr == nil {
				return false
			}
			if pathErr.Path == path {
				return true
			}
		} else if x, ok := err.(interface{ As(any) bool }); ok {
			var pathErr *fs.PathError
			if x.As(&pathErr) && pathErr != nil && pathErr.Path == path {
				return true
			}
		}
		switch x := err.(type) { //nolint:errorlint // explicit unwrap traversal for multi-error trees
		case interface{ Unwrap() error }:
			err = x.Unwrap()
		case interface{ Unwrap() []error }:
			for _, child := range x.Unwrap() {
				if hasMatchingPathError(child, path) {
					return true
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}
