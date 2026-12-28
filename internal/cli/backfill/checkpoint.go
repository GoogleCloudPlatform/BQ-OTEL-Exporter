// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package backfill

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	checkpointVersion  = 1
	maxCheckpointBytes = 32 << 20 // 32 MiB ceiling for append-only JSONL checkpoint ledgers
)

// checkpointMaxBytes is the enforced byte limit for reading, creating,
// compacting, and appending checkpoint ledgers. Tests override it to exercise
// limit enforcement without allocating 32 MiB.
var checkpointMaxBytes int64 = maxCheckpointBytes

// ErrCheckpointMismatch reports that an existing checkpoint file was created
// for a different source prefix, signal, time window, or destination dataset /
// table set than the current run.
var ErrCheckpointMismatch = errors.New("checkpoint scope mismatch")

// checkpointScope captures the persisted scope fields validated on resume:
// source prefix, signal, start/end time bounds, destination project and
// dataset, and destination signal table names. Reusing a checkpoint across a
// different scope would silently skip objects; per-run transformation settings
// such as redaction, structural limits, or synthesize_insert_id are not stored
// in the checkpoint header.
type checkpointScope struct {
	Source       string
	Signal       string
	StartTime    string
	EndTime      string
	Project      string
	Dataset      string
	TracesTable  string
	LogsTable    string
	MetricsTable string
}

func scopeFromConfig(cfg Config) checkpointScope {
	var startStr, endStr string
	if cfg.StartTime != nil {
		startStr = cfg.StartTime.UTC().Format(time.RFC3339Nano)
	}
	if cfg.EndTime != nil {
		endStr = cfg.EndTime.UTC().Format(time.RFC3339Nano)
	}
	return checkpointScope{
		Source:       cfg.Source,
		Signal:       cfg.Signal,
		StartTime:    startStr,
		EndTime:      endStr,
		Project:      cfg.Project,
		Dataset:      cfg.Dataset,
		TracesTable:  cfg.TracesTable,
		LogsTable:    cfg.LogsTable,
		MetricsTable: cfg.MetricsTable,
	}
}

func (s checkpointScope) diff(other checkpointScope) []string {
	var diffs []string
	check := func(field, got, want string) {
		if got != want {
			diffs = append(diffs, fmt.Sprintf("%s=%q (current %q)", field, got, want))
		}
	}
	check("source", other.Source, s.Source)
	check("signal", other.Signal, s.Signal)
	check("start_time", other.StartTime, s.StartTime)
	check("end_time", other.EndTime, s.EndTime)
	check("project", other.Project, s.Project)
	check("dataset", other.Dataset, s.Dataset)
	check("traces_table", other.TracesTable, s.TracesTable)
	check("logs_table", other.LogsTable, s.LogsTable)
	check("metrics_table", other.MetricsTable, s.MetricsTable)
	return diffs
}

// checkpointFS holds the filesystem operations used to load, create, compact,
// and append a checkpoint ledger. Tests swap fields to verify durability
// ordering, TOCTOU guards, and error handling.
type checkpointFS struct {
	createTemp   func(dir, pattern string) (*os.File, error)
	openRead     func(name string) (*os.File, error)
	openAppend   func(name string) (*os.File, error)
	openWrite    func(name string) (*os.File, error)
	sameFile     func(fi1, fi2 os.FileInfo) bool
	writeFile    func(f *os.File, p []byte) (int, error)
	truncateFile func(f *os.File, size int64) error
	chmod        func(f *os.File, mode os.FileMode) error
	syncFile     func(f *os.File) error
	rename       func(oldpath, newpath string) error
	remove       func(name string) error
	syncDir      func(dir string) error
}

var defaultCheckpointFS = checkpointFS{
	createTemp:   os.CreateTemp,
	openRead:     openCheckpointReadOnly,
	openAppend:   openCheckpointAppendOnly,
	openWrite:    openCheckpointWriteOnly,
	sameFile:     os.SameFile,
	writeFile:    func(f *os.File, p []byte) (int, error) { return f.Write(p) },
	truncateFile: func(f *os.File, size int64) error { return f.Truncate(size) },
	chmod:        func(f *os.File, mode os.FileMode) error { return f.Chmod(mode) },
	syncFile:     func(f *os.File) error { return f.Sync() },
	rename:       os.Rename,
	remove:       os.Remove,
	syncDir:      syncDirectoryBestEffort,
}

func syncDirectoryBestEffort(dir string) error {
	if runtime.GOOS == "windows" {
		// Windows does not support FlushFileBuffers on a directory handle opened
		// via os.Open (GENERIC_READ), returning ERROR_ACCESS_DENIED.
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil
	}
	err = d.Sync()
	_ = d.Close()
	if err != nil && isIgnorableDirSyncError(err) {
		return nil
	}
	return err
}

func isIgnorableDirSyncError(err error) bool {
	return errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EROFS) ||
		errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EPERM)
}

// checkpointHeader is line 1 of an append-only JSONL checkpoint ledger.
type checkpointHeader struct {
	Version      int       `json:"version"`
	Source       string    `json:"source"`
	Signal       string    `json:"signal"`
	StartTime    string    `json:"start_time,omitempty"`
	EndTime      string    `json:"end_time,omitempty"`
	Project      string    `json:"project"`
	Dataset      string    `json:"dataset"`
	TracesTable  string    `json:"traces_table"`
	LogsTable    string    `json:"logs_table"`
	MetricsTable string    `json:"metrics_table"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// checkpointEntry is a subsequent JSONL line recording one completed GCS object.
type checkpointEntry struct {
	Object string `json:"object"`
}

// checkpoint tracks GCS object names that have completed cleanly in an
// append-only JSONL ledger so an interrupted backfill can resume without
// re-reading them.
type checkpoint struct {
	path   string
	scope  checkpointScope
	dryRun bool
	now    func() time.Time

	mu              sync.Mutex
	completed       map[string]struct{}
	headerUpdatedAt time.Time
	fileExists      bool
	fileBytes       int64
	reservedBytes   int64
	writeErr        error
}

func validateCheckpointPath(path string) error {
	if path == "" {
		return nil
	}
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, 0) {
		return errors.New("checkpoint_file path must not be blank or contain NUL bytes")
	}
	return nil
}

func decodeStrictJSONLine(line []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func openCheckpoint(path string, scope checkpointScope, dryRun bool, now func() time.Time) (*checkpoint, error) {
	if err := validateCheckpointPath(path); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	cp := &checkpoint{
		path:      path,
		scope:     scope,
		dryRun:    dryRun,
		now:       now,
		completed: map[string]struct{}{},
	}

	// Lstat before Open so non-regular paths such as directories, symlinks, or
	// FIFOs (named pipes) fail immediately instead of blocking on os.Open.
	info, err := os.Lstat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("stat checkpoint file %q: %w", path, err)
		}
		if !dryRun {
			dir := filepath.Dir(path)
			dirInfo, derr := os.Stat(dir)
			if derr != nil {
				return nil, fmt.Errorf("checkpoint directory %q: %w", dir, derr)
			}
			if !dirInfo.IsDir() {
				return nil, fmt.Errorf("checkpoint parent %q is not a directory", dir)
			}
			// Create the header-only ledger atomically upfront so unwritable
			// directories or over-limit headers fail fast before any GCS read
			// or BigQuery append.
			if werr := cp.writeFullLocked(); werr != nil {
				return nil, fmt.Errorf("initializing checkpoint file %q: %w", path, werr)
			}
		}
		return cp, nil
	}
	if info.IsDir() {
		return nil, fmt.Errorf("checkpoint file %q is a directory", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("checkpoint file %q is not a regular file", path)
	}
	limit := checkpointMaxBytes
	if info.Size() > limit {
		return nil, fmt.Errorf("checkpoint file %q size %d exceeds maximum of %d bytes", path, info.Size(), limit)
	}

	fs := defaultCheckpointFS
	// Prime info's file identity before opening so platforms that resolve
	// os.SameFile IDs lazily by path (such as Windows) capture the pre-open
	// file rather than any post-replacement file at the same path.
	if !fs.sameFile(info, info) {
		return nil, fmt.Errorf("checkpoint file %q changed or is not a regular file", path)
	}

	f, err := fs.openRead(path)
	if err != nil {
		return nil, fmt.Errorf("opening checkpoint file %q: %w", path, err)
	}
	fInfo, serr := f.Stat()
	if serr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat checkpoint file %q: %w", path, serr)
	}
	if !fInfo.Mode().IsRegular() || !fs.sameFile(info, fInfo) {
		_ = f.Close()
		return nil, fmt.Errorf("checkpoint file %q changed or is not a regular file", path)
	}
	if fInfo.Size() > limit {
		_ = f.Close()
		return nil, fmt.Errorf("checkpoint file %q size %d exceeds maximum of %d bytes", path, fInfo.Size(), limit)
	}
	data, rerr := io.ReadAll(io.LimitReader(f, limit+1))
	_ = f.Close()
	if rerr != nil {
		return nil, fmt.Errorf("reading checkpoint file %q: %w", path, rerr)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("checkpoint file %q exceeds maximum size of %d bytes", path, limit)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("decoding checkpoint file %q: empty file", path)
	}

	hasTrailingNewline := bytes.HasSuffix(data, []byte("\n"))
	trimmed := data
	if hasTrailingNewline {
		trimmed = data[:len(data)-1]
	}
	lines := bytes.Split(trimmed, []byte("\n"))

	var header checkpointHeader
	if err := decodeStrictJSONLine(bytes.TrimSuffix(lines[0], []byte("\r")), &header); err != nil {
		return nil, fmt.Errorf("decoding checkpoint file %q header: %w", path, err)
	}
	if header.Version != checkpointVersion {
		return nil, fmt.Errorf("checkpoint file %q has unsupported version %d (want %d)", path, header.Version, checkpointVersion)
	}
	fileScope := checkpointScope{
		Source:       header.Source,
		Signal:       header.Signal,
		StartTime:    header.StartTime,
		EndTime:      header.EndTime,
		Project:      header.Project,
		Dataset:      header.Dataset,
		TracesTable:  header.TracesTable,
		LogsTable:    header.LogsTable,
		MetricsTable: header.MetricsTable,
	}

	hasDuplicates := false
	hasTornTail := false
	for i := 1; i < len(lines); i++ {
		line := bytes.TrimSuffix(lines[i], []byte("\r"))
		isUnterminatedFinalLine := i == len(lines)-1 && !hasTrailingNewline
		if len(bytes.TrimSpace(line)) == 0 {
			if isUnterminatedFinalLine {
				hasTornTail = true
				continue
			}
			return nil, fmt.Errorf("decoding checkpoint file %q line %d: empty entry", path, i+1)
		}
		var entry checkpointEntry
		if err := decodeStrictJSONLine(line, &entry); err != nil {
			if isUnterminatedFinalLine {
				// A crash, ENOSPC, or I/O error mid-append can leave one
				// unacknowledged partial record without a trailing newline.
				// Discard only that torn tail so resume re-reads at most one
				// unacknowledged object; header line 1, middle lines, and
				// newline-terminated lines always fail closed.
				hasTornTail = true
				continue
			}
			return nil, fmt.Errorf("decoding checkpoint file %q line %d: %w", path, i+1, err)
		}
		if strings.TrimSpace(entry.Object) == "" {
			return nil, fmt.Errorf("checkpoint file %q has empty completed entry at line %d", path, i+1)
		}
		if _, dup := cp.completed[entry.Object]; dup {
			hasDuplicates = true
		}
		cp.completed[entry.Object] = struct{}{}
	}

	needsRebind := false
	if diffs := scope.diff(fileScope); len(diffs) > 0 {
		// A clean 0-entry header-only ledger (e.g., left by a run that failed
		// before completing any object) can safely rebind to the corrected
		// scope. Any ledger with completed entries or a torn entry tail must
		// fail closed with ErrCheckpointMismatch.
		if len(cp.completed) > 0 || hasTornTail {
			return nil, fmt.Errorf("%w: checkpoint file %q does not match current run (%s); use a separate -checkpoint-file for each source, signal, time window, and destination",
				ErrCheckpointMismatch, path, strings.Join(diffs, ", "))
		}
		needsRebind = true
	}

	if !needsRebind {
		cp.headerUpdatedAt = header.UpdatedAt.UTC()
	}
	cp.fileExists = true
	cp.fileBytes = int64(len(data))

	// For non-dry runs, verify write access immediately before any object is
	// read or appended, and compact/rebind atomically if duplicate entries
	// exist, a torn tail record was discarded, a 0-entry header is rebinding to
	// a new scope, or the ledger lacks a terminating newline before future
	// O_APPEND writes. Dry-run never opens for write or mutates.
	if !dryRun {
		if err := verifyCheckpointWritable(path, info); err != nil {
			return nil, err
		}
		if needsRebind || hasDuplicates || hasTornTail || !hasTrailingNewline {
			if err := cp.writeFullLocked(); err != nil {
				return nil, fmt.Errorf("compacting checkpoint file %q: %w", path, err)
			}
		}
	}
	return cp, nil
}

func verifyCheckpointWritable(path string, origInfo os.FileInfo) error {
	fs := defaultCheckpointFS
	// Prime origInfo's file identity before opening so platforms that resolve
	// os.SameFile IDs lazily by path (such as Windows) capture the pre-open
	// file rather than any post-replacement file at the same path.
	if !fs.sameFile(origInfo, origInfo) {
		return fmt.Errorf("checkpoint file %q changed or is not a regular file", path)
	}
	f, err := fs.openAppend(path)
	if err != nil {
		return fmt.Errorf("opening checkpoint file %q for write verification: %w", path, err)
	}
	fInfo, serr := f.Stat()
	if serr != nil {
		_ = f.Close()
		return fmt.Errorf("stat checkpoint file %q: %w", path, serr)
	}
	if !fInfo.Mode().IsRegular() || !fs.sameFile(origInfo, fInfo) {
		_ = f.Close()
		return fmt.Errorf("checkpoint file %q changed or is not a regular file", path)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("closing checkpoint file %q: %w", path, err)
	}
	return nil
}

func checkpointEntryLine(name string) ([]byte, error) {
	line, err := json.Marshal(checkpointEntry{Object: name})
	if err != nil {
		return nil, fmt.Errorf("encoding checkpoint entry: %w", err)
	}
	return append(line, '\n'), nil
}

func (c *checkpoint) isCompleted(name string) bool {
	c.mu.Lock()
	_, ok := c.completed[name]
	c.mu.Unlock()
	return ok
}

// reserveCapacity verifies under c.mu that appending name fits within
// checkpointMaxBytes alongside all in-flight reservations and reserves its
// exact serialized JSONL line length before the object is read or appended to
// BigQuery. Every successful non-zero reservation must be balanced by either
// completeReserved or releaseReservation.
func (c *checkpoint) reserveCapacity(name string) (int64, error) {
	if c.dryRun {
		return 0, nil
	}
	line, err := checkpointEntryLine(name)
	if err != nil {
		return 0, err
	}
	needed := int64(len(line))

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeErr != nil {
		return 0, fmt.Errorf("checkpoint file %q previously failed: %w", c.path, c.writeErr)
	}
	if _, existed := c.completed[name]; existed {
		return 0, nil
	}
	limit := checkpointMaxBytes
	if c.fileBytes+c.reservedBytes+needed > limit {
		return 0, fmt.Errorf("checkpoint file %q would exceed maximum size of %d bytes", c.path, limit)
	}
	c.reservedBytes += needed
	return needed, nil
}

func (c *checkpoint) releaseReservation(reserved int64) {
	if reserved <= 0 {
		return
	}
	c.mu.Lock()
	c.reservedBytes -= reserved
	if c.reservedBytes < 0 {
		c.reservedBytes = 0
	}
	c.mu.Unlock()
}

func (c *checkpoint) markCompleted(name string) error {
	return c.completeReserved(name, 0)
}

func (c *checkpoint) completeReserved(name string, reserved int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if reserved > 0 {
		c.reservedBytes -= reserved
		if c.reservedBytes < 0 {
			c.reservedBytes = 0
		}
	}
	if c.dryRun {
		return nil
	}
	if c.writeErr != nil {
		return fmt.Errorf("checkpoint file %q previously failed: %w", c.path, c.writeErr)
	}
	if _, existed := c.completed[name]; existed {
		return nil
	}
	if !c.fileExists {
		c.completed[name] = struct{}{}
		if err := c.writeFullLocked(); err != nil {
			delete(c.completed, name)
			return err
		}
		return nil
	}
	if err := c.appendEntryLocked(name); err != nil {
		return err
	}
	c.completed[name] = struct{}{}
	return nil
}

func (c *checkpoint) writeFullLocked() error {
	completed := make([]string, 0, len(c.completed))
	for name := range c.completed {
		completed = append(completed, name)
	}
	slices.Sort(completed)

	// Preserve original updated_at during open-time compaction so variable-width
	// RFC3339Nano re-marshaling cannot push a valid near-cap ledger over
	// checkpointMaxBytes.
	updatedAt := c.headerUpdatedAt
	if updatedAt.IsZero() {
		updatedAt = c.now().UTC()
	}
	headerBytes, err := json.Marshal(checkpointHeader{
		Version:      checkpointVersion,
		Source:       c.scope.Source,
		Signal:       c.scope.Signal,
		StartTime:    c.scope.StartTime,
		EndTime:      c.scope.EndTime,
		Project:      c.scope.Project,
		Dataset:      c.scope.Dataset,
		TracesTable:  c.scope.TracesTable,
		LogsTable:    c.scope.LogsTable,
		MetricsTable: c.scope.MetricsTable,
		UpdatedAt:    updatedAt,
	})
	if err != nil {
		return fmt.Errorf("encoding checkpoint header: %w", err)
	}

	limit := checkpointMaxBytes
	var buf bytes.Buffer
	buf.Write(headerBytes)
	buf.WriteByte('\n')
	if int64(buf.Len()) > limit {
		return fmt.Errorf("checkpoint file %q size %d exceeds maximum of %d bytes", c.path, buf.Len(), limit)
	}
	for _, name := range completed {
		line, err := json.Marshal(checkpointEntry{Object: name})
		if err != nil {
			return fmt.Errorf("encoding checkpoint entry: %w", err)
		}
		if int64(buf.Len())+int64(len(line))+1 > limit {
			return fmt.Errorf("checkpoint file %q size %d exceeds maximum of %d bytes", c.path, int64(buf.Len())+int64(len(line))+1, limit)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	payload := buf.Bytes()

	fs := defaultCheckpointFS
	dir := filepath.Dir(c.path)
	tmp, err := fs.createTemp(dir, "."+filepath.Base(c.path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("creating temporary checkpoint file: %w", err)
	}
	tmpName := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = fs.remove(tmpName)
	}
	if err := fs.chmod(tmp, 0o600); err != nil {
		cleanupTmp()
		return fmt.Errorf("setting checkpoint permissions: %w", err)
	}
	if n, err := fs.writeFile(tmp, payload); err != nil || n != len(payload) {
		if err == nil {
			err = io.ErrShortWrite
		}
		cleanupTmp()
		return fmt.Errorf("writing temporary checkpoint file: %w", err)
	}
	if err := fs.syncFile(tmp); err != nil {
		cleanupTmp()
		return fmt.Errorf("syncing temporary checkpoint file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = fs.remove(tmpName)
		return fmt.Errorf("closing temporary checkpoint file: %w", err)
	}
	if err := fs.rename(tmpName, c.path); err != nil {
		_ = fs.remove(tmpName)
		return fmt.Errorf("renaming checkpoint file: %w", err)
	}
	c.headerUpdatedAt = updatedAt
	c.fileExists = true
	c.fileBytes = int64(len(payload))
	if err := fs.syncDir(dir); err != nil && !isIgnorableDirSyncError(err) {
		c.writeErr = fmt.Errorf("syncing checkpoint directory: %w", err)
		return c.writeErr
	}
	return nil
}

func (c *checkpoint) appendEntryLocked(name string) error {
	line, err := checkpointEntryLine(name)
	if err != nil {
		return err
	}

	limit := checkpointMaxBytes
	if c.fileBytes+int64(len(line)) > limit {
		return fmt.Errorf("checkpoint file %q would exceed maximum size of %d bytes", c.path, limit)
	}

	// Lstat before openAppend so a path swapped to a non-regular file (such as
	// a symlink or FIFO) fails immediately without blocking.
	info, err := os.Lstat(c.path)
	if err != nil {
		return fmt.Errorf("stat checkpoint file %q: %w", c.path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("checkpoint file %q is not a regular file", c.path)
	}
	if info.Size()+int64(len(line)) > limit {
		return fmt.Errorf("checkpoint file %q would exceed maximum size of %d bytes", c.path, limit)
	}

	fs := defaultCheckpointFS
	// Prime info's file identity before opening so platforms that resolve
	// os.SameFile IDs lazily by path (such as Windows) capture the pre-open
	// file rather than any post-replacement file at the same path.
	if !fs.sameFile(info, info) {
		return fmt.Errorf("checkpoint file %q changed or is not a regular file", c.path)
	}
	f, err := fs.openAppend(c.path)
	if err != nil {
		return fmt.Errorf("opening checkpoint file %q for append: %w", c.path, err)
	}
	fInfo, serr := f.Stat()
	if serr != nil {
		_ = f.Close()
		return fmt.Errorf("stat checkpoint file %q: %w", c.path, serr)
	}
	if !fInfo.Mode().IsRegular() || !fs.sameFile(info, fInfo) {
		_ = f.Close()
		return fmt.Errorf("checkpoint file %q changed or is not a regular file", c.path)
	}
	origSize := fInfo.Size()
	if origSize+int64(len(line)) > limit {
		_ = f.Close()
		return fmt.Errorf("checkpoint file %q would exceed maximum size of %d bytes", c.path, limit)
	}
	n, werr := fs.writeFile(f, line)
	if werr == nil && n != len(line) {
		werr = io.ErrShortWrite
	}
	if werr != nil {
		errs := []error{fmt.Errorf("appending checkpoint file %q: %w", c.path, werr)}
		// Close the O_APPEND handle first: on Windows, os.O_WRONLY|os.O_APPEND
		// omits FILE_WRITE_DATA so f.Truncate fails with ERROR_ACCESS_DENIED.
		_ = f.Close()
		if n > 0 {
			if rerr := c.rollbackPartialAppendLocked(fs, fInfo, origSize); rerr != nil {
				errs = append(errs, rerr)
			}
		}
		joined := errors.Join(errs...)
		c.writeErr = joined
		return joined
	}
	if err := fs.syncFile(f); err != nil {
		_ = f.Close()
		c.writeErr = fmt.Errorf("syncing checkpoint file %q: %w", c.path, err)
		return c.writeErr
	}
	if err := f.Close(); err != nil {
		c.writeErr = fmt.Errorf("closing checkpoint file %q: %w", c.path, err)
		return c.writeErr
	}
	c.fileBytes = origSize + int64(len(line))
	return nil
}

func (c *checkpoint) rollbackPartialAppendLocked(fs checkpointFS, origInfo os.FileInfo, origSize int64) error {
	rf, err := fs.openWrite(c.path)
	if err != nil {
		return fmt.Errorf("opening checkpoint file %q to roll back partial append: %w", c.path, err)
	}
	rfInfo, serr := rf.Stat()
	if serr != nil {
		_ = rf.Close()
		return fmt.Errorf("stat checkpoint file %q during rollback: %w", c.path, serr)
	}
	if !rfInfo.Mode().IsRegular() || !fs.sameFile(origInfo, rfInfo) {
		_ = rf.Close()
		return fmt.Errorf("checkpoint file %q changed before partial-append rollback", c.path)
	}
	if terr := fs.truncateFile(rf, origSize); terr != nil {
		_ = rf.Close()
		return fmt.Errorf("rolling back partial append to checkpoint file %q: %w", c.path, terr)
	}
	if rserr := fs.syncFile(rf); rserr != nil {
		_ = rf.Close()
		return fmt.Errorf("syncing rolled-back checkpoint file %q: %w", c.path, rserr)
	}
	if cerr := rf.Close(); cerr != nil {
		return fmt.Errorf("closing rolled-back checkpoint file %q: %w", c.path, cerr)
	}
	return nil
}
