// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package backfill

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	checkpointVersion  = 1
	maxCheckpointBytes = 32 << 20 // 32 MiB bounded read for checkpoint JSON files
)

// ErrCheckpointMismatch reports that an existing checkpoint file was created
// for a different source prefix, signal, time window, or destination dataset /
// table set than the current run.
var ErrCheckpointMismatch = errors.New("checkpoint scope mismatch")

// checkpointScope captures every run parameter that affects which records are
// read or where they are written. Reusing a checkpoint across a different scope
// would silently skip objects that were only partially or differently processed.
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

// checkpointFS holds the filesystem operations used to atomically persist a
// checkpoint file. Tests swap fields to verify durability ordering and error
// handling.
type checkpointFS struct {
	createTemp func(dir, pattern string) (*os.File, error)
	chmod      func(f *os.File, mode os.FileMode) error
	syncFile   func(f *os.File) error
	rename     func(oldpath, newpath string) error
	remove     func(name string) error
	syncDir    func(dir string) error
}

var defaultCheckpointFS = checkpointFS{
	createTemp: os.CreateTemp,
	chmod:      func(f *os.File, mode os.FileMode) error { return f.Chmod(mode) },
	syncFile:   func(f *os.File) error { return f.Sync() },
	rename:     os.Rename,
	remove:     os.Remove,
	syncDir:    syncDirectoryBestEffort,
}

func syncDirectoryBestEffort(dir string) error {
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

type checkpointState struct {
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
	Completed    []string  `json:"completed"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// checkpoint tracks GCS object names that have completed cleanly so an
// interrupted backfill can resume without re-reading them.
type checkpoint struct {
	path   string
	scope  checkpointScope
	dryRun bool
	now    func() time.Time

	mu        sync.Mutex
	completed map[string]struct{}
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
		}
		return cp, nil
	}
	if info.IsDir() {
		return nil, fmt.Errorf("checkpoint file %q is a directory", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("checkpoint file %q is not a regular file", path)
	}
	if info.Size() > maxCheckpointBytes {
		return nil, fmt.Errorf("checkpoint file %q size %d exceeds maximum of %d bytes", path, info.Size(), maxCheckpointBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening checkpoint file %q: %w", path, err)
	}
	fInfo, serr := f.Stat()
	if serr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat checkpoint file %q: %w", path, serr)
	}
	if !fInfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("checkpoint file %q is not a regular file", path)
	}
	data, rerr := io.ReadAll(io.LimitReader(f, maxCheckpointBytes+1))
	_ = f.Close()
	if rerr != nil {
		return nil, fmt.Errorf("reading checkpoint file %q: %w", path, rerr)
	}
	if int64(len(data)) > maxCheckpointBytes {
		return nil, fmt.Errorf("checkpoint file %q exceeds maximum size of %d bytes", path, maxCheckpointBytes)
	}

	var state checkpointState
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil {
		return nil, fmt.Errorf("decoding checkpoint file %q: %w", path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("decoding checkpoint file %q: unexpected trailing data", path)
	}
	if state.Version != checkpointVersion {
		return nil, fmt.Errorf("checkpoint file %q has unsupported version %d (want %d)", path, state.Version, checkpointVersion)
	}
	fileScope := checkpointScope{
		Source:       state.Source,
		Signal:       state.Signal,
		StartTime:    state.StartTime,
		EndTime:      state.EndTime,
		Project:      state.Project,
		Dataset:      state.Dataset,
		TracesTable:  state.TracesTable,
		LogsTable:    state.LogsTable,
		MetricsTable: state.MetricsTable,
	}
	if diffs := scope.diff(fileScope); len(diffs) > 0 {
		return nil, fmt.Errorf("%w: checkpoint file %q does not match current run (%s); use a separate -checkpoint-file for each source, signal, time window, and destination",
			ErrCheckpointMismatch, path, strings.Join(diffs, ", "))
	}
	for i, name := range state.Completed {
		if strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("checkpoint file %q has empty completed entry at index %d", path, i)
		}
		cp.completed[name] = struct{}{}
	}
	return cp, nil
}

func (c *checkpoint) isCompleted(name string) bool {
	c.mu.Lock()
	_, ok := c.completed[name]
	c.mu.Unlock()
	return ok
}

func (c *checkpoint) markCompleted(name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dryRun {
		return nil
	}
	_, existed := c.completed[name]
	c.completed[name] = struct{}{}
	if err := c.saveLocked(); err != nil {
		if !existed {
			delete(c.completed, name)
		}
		return err
	}
	return nil
}

func (c *checkpoint) saveLocked() error {
	completed := make([]string, 0, len(c.completed))
	for name := range c.completed {
		completed = append(completed, name)
	}
	slices.Sort(completed)

	payload, err := json.MarshalIndent(checkpointState{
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
		Completed:    completed,
		UpdatedAt:    c.now().UTC(),
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding checkpoint state: %w", err)
	}
	payload = append(payload, '\n')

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
	if _, err := tmp.Write(payload); err != nil {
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
	_ = fs.syncDir(dir)
	return nil
}
