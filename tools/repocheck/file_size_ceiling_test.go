// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const maxWatchedGoFileLines = 8000

var watchedGoFileSizeDirs = []string{
	"internal/cli/testbench",
	"tools/repocheck",
	"internal/testfakes/bqfake",
}

type goFileSizeViolation struct {
	Path  string
	Lines int
}

// TestWatchedGoFileSizeCeiling enforces the 8,000-line ceiling on every
// non-generated Go file under the watched test-heavy directories so large test
// files stay split into cohesive units.
func TestWatchedGoFileSizeCeiling(t *testing.T) {
	t.Parallel()

	violations, err := checkWatchedGoFileSizeCeiling(
		testsupport.RepoRoot(t),
		watchedGoFileSizeDirs,
		maxWatchedGoFileLines,
	)
	if err != nil {
		t.Fatalf("checking watched Go file size ceiling: %v", err)
	}
	if len(violations) > 0 {
		formatted := make([]string, len(violations))
		for i, v := range violations {
			formatted[i] = fmt.Sprintf("  %s: %d lines (limit %d)", v.Path, v.Lines, maxWatchedGoFileLines)
		}
		t.Fatalf("Go files exceeding %d-line ceiling:\n%s", maxWatchedGoFileLines, strings.Join(formatted, "\n"))
	}
}

func checkWatchedGoFileSizeCeiling(repoRoot string, watchedDirs []string, maxLines int) ([]goFileSizeViolation, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return nil, errors.New("repository root must not be empty")
	}
	return checkWatchedGoFileSizeCeilingFS(os.DirFS(repoRoot), watchedDirs, maxLines)
}

func checkWatchedGoFileSizeCeilingFS(rootFS fs.FS, watchedDirs []string, maxLines int) ([]goFileSizeViolation, error) {
	if rootFS == nil {
		return nil, errors.New("root filesystem must not be nil")
	}
	if maxLines <= 0 {
		return nil, fmt.Errorf("maxLines must be positive, got %d", maxLines)
	}
	if len(watchedDirs) == 0 {
		return nil, errors.New("watchedDirs must not be empty")
	}

	seenDirs := make(map[string]struct{}, len(watchedDirs))
	seenFiles := make(map[string]struct{})
	var violations []goFileSizeViolation

	for _, relDir := range watchedDirs {
		if !fs.ValidPath(relDir) || strings.Contains(relDir, `\`) {
			return nil, fmt.Errorf("invalid watched directory path %q", relDir)
		}
		if _, dup := seenDirs[relDir]; dup {
			return nil, fmt.Errorf("duplicate watched directory %q", relDir)
		}
		seenDirs[relDir] = struct{}{}

		if err := verifyWatchedDirPath(rootFS, relDir); err != nil {
			return nil, err
		}

		checkedInDir := 0
		err := fs.WalkDir(rootFS, relDir, func(entryPath string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return fmt.Errorf("walk %q: %w", entryPath, walkErr)
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return fmt.Errorf("unexpected symlink %q under watched directory %q", entryPath, relDir)
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("unexpected non-regular Go path %q (mode %s)", entryPath, d.Type())
			}

			data, err := fs.ReadFile(rootFS, entryPath)
			if err != nil {
				return fmt.Errorf("read %q: %w", entryPath, err)
			}
			if isGeneratedGoFile(entryPath, data) {
				return nil
			}
			checkedInDir++

			if _, dup := seenFiles[entryPath]; dup {
				return nil
			}
			seenFiles[entryPath] = struct{}{}

			if lines := countLines(data); lines > maxLines {
				violations = append(violations, goFileSizeViolation{
					Path:  entryPath,
					Lines: lines,
				})
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if checkedInDir == 0 {
			return nil, fmt.Errorf("watched directory %q contains no non-generated .go files", relDir)
		}
	}

	slices.SortFunc(violations, func(a, b goFileSizeViolation) int {
		return cmp.Compare(a.Path, b.Path)
	})
	return violations, nil
}

func verifyWatchedDirPath(rootFS fs.FS, relDir string) error {
	if relDir != "." {
		parts := strings.Split(relDir, "/")
		for i := range parts {
			prefix := strings.Join(parts[:i+1], "/")
			info, err := fs.Lstat(rootFS, prefix)
			if err != nil {
				return fmt.Errorf("stat watched directory %q: %w", relDir, err)
			}
			if info.Mode()&fs.ModeSymlink != 0 {
				return fmt.Errorf("watched directory %q must not traverse symlink %q", relDir, prefix)
			}
			if !info.IsDir() {
				return fmt.Errorf("watched path %q is not a directory", relDir)
			}
		}
		return nil
	}
	info, err := fs.Lstat(rootFS, relDir)
	if err != nil {
		return fmt.Errorf("stat watched directory %q: %w", relDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("watched path %q is not a directory", relDir)
	}
	return nil
}

// isGeneratedGoFile reports whether data carries the standard Go generated-file
// marker (`// Code generated ... DO NOT EDIT.`) before the package clause.
// Files that fail package-clause parsing are treated as non-generated so files
// with malformed package clauses are never silently exempt from the ceiling.
func isGeneratedGoFile(filename string, data []byte) bool {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, data, parser.PackageClauseOnly|parser.ParseComments)
	if err != nil {
		return false
	}
	return ast.IsGenerated(file)
}

// countLines returns the number of lines in data across both LF and CRLF line
// endings. An empty input has 0 lines; otherwise every '\n' terminates a line,
// and trailing bytes after the final '\n' count as one additional line (matching
// `wc -l` for newline-terminated files while still counting a non-empty final
// line lacking a trailing newline).
func countLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := bytes.Count(data, []byte{'\n'})
	if data[len(data)-1] != '\n' {
		n++
	}
	return n
}

func TestCountLines(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		data string
		want int
	}{
		{name: "empty", data: "", want: 0},
		{name: "single_lf", data: "\n", want: 1},
		{name: "single_crlf", data: "\r\n", want: 1},
		{name: "single_line_no_newline", data: "package p", want: 1},
		{name: "single_line_lf", data: "package p\n", want: 1},
		{name: "single_line_crlf", data: "package p\r\n", want: 1},
		{name: "two_lines_lf_no_trailing_newline", data: "package p\nvar x = 1", want: 2},
		{name: "two_lines_crlf_no_trailing_newline", data: "package p\r\nvar x = 1", want: 2},
		{name: "two_lines_lf_trailing_newline", data: "package p\nvar x = 1\n", want: 2},
		{name: "two_lines_crlf_trailing_newline", data: "package p\r\nvar x = 1\r\n", want: 2},
		{name: "blank_final_line_lf", data: "package p\n\n", want: 2},
		{name: "blank_final_line_crlf", data: "package p\r\n\r\n", want: 2},
		{name: "exact_ceiling_lf", data: repeatGoLines(maxWatchedGoFileLines, "\n", true), want: maxWatchedGoFileLines},
		{name: "exact_ceiling_crlf", data: repeatGoLines(maxWatchedGoFileLines, "\r\n", true), want: maxWatchedGoFileLines},
		{name: "over_ceiling_lf", data: repeatGoLines(maxWatchedGoFileLines+1, "\n", true), want: maxWatchedGoFileLines + 1},
		{name: "over_ceiling_crlf", data: repeatGoLines(maxWatchedGoFileLines+1, "\r\n", true), want: maxWatchedGoFileLines + 1},
		{name: "over_ceiling_no_trailing_newline", data: repeatGoLines(maxWatchedGoFileLines+1, "\n", false), want: maxWatchedGoFileLines + 1},
		{name: "long_line_over_64kib", data: "package p\n// " + strings.Repeat("a", 128*1024) + "\n", want: 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := countLines([]byte(tc.data)); got != tc.want {
				t.Fatalf("countLines(%s) = %d, want %d", tc.name, got, tc.want)
			}
		})
	}
}

func TestCheckGoFileSizeCeiling(t *testing.T) {
	t.Parallel()

	t.Run("exact_limit_passes_lf_and_crlf", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(t, root, "watched/exact_lf.go", repeatGoLines(maxWatchedGoFileLines, "\n", true))
		writeFixtureFile(t, root, "watched/exact_crlf.go", repeatGoLines(maxWatchedGoFileLines, "\r\n", true))
		writeFixtureFile(t, root, "watched/exact_no_eol.go", repeatGoLines(maxWatchedGoFileLines, "\n", false))
		writeFixtureFile(t, root, "watched/empty.go", "")

		violations, err := checkWatchedGoFileSizeCeiling(root, []string{"watched"}, maxWatchedGoFileLines)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 {
			t.Fatalf("violations = %v, want empty", violations)
		}
	})

	t.Run("exceeding_limit_reports_all_sorted_with_path_and_count", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(t, root, "dir_b/over_crlf.go", repeatGoLines(maxWatchedGoFileLines+1, "\r\n", true))
		writeFixtureFile(t, root, "dir_a/ok.go", "package a\n")
		writeFixtureFile(t, root, "dir_a/over_no_eol.go", repeatGoLines(maxWatchedGoFileLines+1, "\n", false))
		writeFixtureFile(t, root, "dir_a/over_lf.go", repeatGoLines(maxWatchedGoFileLines+5, "\n", true))

		// Pass directories out of alphabetical order to verify deterministic sorting.
		violations, err := checkWatchedGoFileSizeCeiling(root, []string{"dir_b", "dir_a"}, maxWatchedGoFileLines)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []goFileSizeViolation{
			{Path: "dir_a/over_lf.go", Lines: maxWatchedGoFileLines + 5},
			{Path: "dir_a/over_no_eol.go", Lines: maxWatchedGoFileLines + 1},
			{Path: "dir_b/over_crlf.go", Lines: maxWatchedGoFileLines + 1},
		}
		if !slices.Equal(violations, want) {
			t.Fatalf("violations = %+v, want %+v", violations, want)
		}
	})

	t.Run("nested_subdirectories_are_walked", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(t, root, "watched/nested/deep/oversized.go", repeatGoLines(maxWatchedGoFileLines+1, "\n", true))

		violations, err := checkWatchedGoFileSizeCeiling(root, []string{"watched"}, maxWatchedGoFileLines)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []goFileSizeViolation{
			{Path: "watched/nested/deep/oversized.go", Lines: maxWatchedGoFileLines + 1},
		}
		if !slices.Equal(violations, want) {
			t.Fatalf("violations = %+v, want %+v", violations, want)
		}
	})

	t.Run("overlapping_watched_dirs_deduplicate_violations", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(t, root, "watched/root_over.go", repeatGoLines(maxWatchedGoFileLines+1, "\n", true))
		writeFixtureFile(t, root, "watched/sub/nested_over.go", repeatGoLines(maxWatchedGoFileLines+3, "\n", true))
		writeFixtureFile(t, root, "watched/sub/ok.go", "package sub\n")

		want := []goFileSizeViolation{
			{Path: "watched/root_over.go", Lines: maxWatchedGoFileLines + 1},
			{Path: "watched/sub/nested_over.go", Lines: maxWatchedGoFileLines + 3},
		}
		for _, dirs := range [][]string{
			{"watched", "watched/sub"},
			{"watched/sub", "watched"},
		} {
			violations, err := checkWatchedGoFileSizeCeiling(root, dirs, maxWatchedGoFileLines)
			if err != nil {
				t.Fatalf("checkWatchedGoFileSizeCeiling(%v) unexpected error: %v", dirs, err)
			}
			if !slices.Equal(violations, want) {
				t.Fatalf("checkWatchedGoFileSizeCeiling(%v) violations = %+v, want %+v", dirs, violations, want)
			}
		}
	})

	t.Run("special_subdirs_and_test_files_are_checked", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(t, root, "watched/ok_test.go", "package watched\n")
		writeFixtureFile(t, root, "watched/oversized_test.go", repeatGoLines(maxWatchedGoFileLines+5, "\n", true))
		writeFixtureFile(t, root, "watched/testdata/oversized_fixture.go", repeatGoLines(maxWatchedGoFileLines+1, "\n", true))
		writeFixtureFile(t, root, "watched/vendor/dep/oversized_vendor.go", repeatGoLines(maxWatchedGoFileLines+2, "\n", true))
		writeFixtureFile(t, root, "watched/.hidden/oversized_hidden.go", repeatGoLines(maxWatchedGoFileLines+3, "\n", true))
		writeFixtureFile(t, root, "watched/_internal/oversized_underscore.go", repeatGoLines(maxWatchedGoFileLines+4, "\n", true))

		violations, err := checkWatchedGoFileSizeCeiling(root, []string{"watched"}, maxWatchedGoFileLines)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []goFileSizeViolation{
			{Path: "watched/.hidden/oversized_hidden.go", Lines: maxWatchedGoFileLines + 3},
			{Path: "watched/_internal/oversized_underscore.go", Lines: maxWatchedGoFileLines + 4},
			{Path: "watched/oversized_test.go", Lines: maxWatchedGoFileLines + 5},
			{Path: "watched/testdata/oversized_fixture.go", Lines: maxWatchedGoFileLines + 1},
			{Path: "watched/vendor/dep/oversized_vendor.go", Lines: maxWatchedGoFileLines + 2},
		}
		if !slices.Equal(violations, want) {
			t.Fatalf("violations = %+v, want %+v", violations, want)
		}
	})

	t.Run("non_go_files_exceeding_limit_are_ignored", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(t, root, "watched/ok.go", "package watched\n")
		writeFixtureFile(t, root, "watched/notes.md", strings.Repeat("line\n", maxWatchedGoFileLines+100))
		writeFixtureFile(t, root, "watched/data.txt", strings.Repeat("line\n", maxWatchedGoFileLines+100))
		writeFixtureFile(t, root, "watched/fixture.go.txt", strings.Repeat("line\n", maxWatchedGoFileLines+100))

		violations, err := checkWatchedGoFileSizeCeiling(root, []string{"watched"}, maxWatchedGoFileLines)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 {
			t.Fatalf("violations = %v, want empty", violations)
		}
	})

	t.Run("generated_go_files_skipped_only_when_header_precedes_package", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		genHeaderLF := "// Code generated by tool. DO NOT EDIT.\n"
		genHeaderCRLF := "// Code generated by tool. DO NOT EDIT.\r\n"
		writeFixtureFile(t, root, "watched/handwritten.go", "package watched\n")
		writeFixtureFile(t, root, "watched/gen_lf.go", genHeaderLF+repeatGoLines(maxWatchedGoFileLines+10, "\n", true))
		writeFixtureFile(t, root, "watched/gen_crlf.go", genHeaderCRLF+repeatGoLines(maxWatchedGoFileLines+10, "\r\n", true))
		writeFixtureFile(
			t,
			root,
			"watched/gen_malformed_pkg.go",
			genHeaderLF+"package \n"+strings.Repeat("// line\n", maxWatchedGoFileLines),
		)
		writeFixtureFile(
			t,
			root,
			"watched/post_package_marker.go",
			"package watched\n// Code generated by tool. DO NOT EDIT.\n"+strings.Repeat("// line\n", maxWatchedGoFileLines),
		)

		violations, err := checkWatchedGoFileSizeCeiling(root, []string{"watched"}, maxWatchedGoFileLines)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []goFileSizeViolation{
			{Path: "watched/gen_malformed_pkg.go", Lines: maxWatchedGoFileLines + 2},
			{Path: "watched/post_package_marker.go", Lines: maxWatchedGoFileLines + 2},
		}
		if !slices.Equal(violations, want) {
			t.Fatalf("violations = %+v, want %+v", violations, want)
		}

		// A directory containing only generated Go files must still fail closed.
		writeFixtureFile(t, root, "only_gen/gen.go", genHeaderLF+"package onlygen\n")
		if _, err := checkWatchedGoFileSizeCeiling(root, []string{"only_gen"}, maxWatchedGoFileLines); err == nil {
			t.Fatal("expected error for directory with only generated .go files, got nil")
		}
	})

	t.Run("missing_empty_or_invalid_watched_dirs_fail_closed", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(t, root, "not_a_dir", "plain file\n")
		writeFixtureFile(t, root, "no_go_files/README.md", "docs only\n")
		writeFixtureFile(t, root, "valid/ok.go", "package valid\n")

		cases := []struct {
			name        string
			repoRoot    string
			dirs        []string
			maxLines    int
			wantSubstrs []string
		}{
			{
				name:        "empty_repo_root",
				repoRoot:    "   ",
				dirs:        []string{"valid"},
				maxLines:    maxWatchedGoFileLines,
				wantSubstrs: []string{"repository root"},
			},
			{
				name:        "non_positive_limit",
				repoRoot:    root,
				dirs:        []string{"valid"},
				maxLines:    0,
				wantSubstrs: []string{"maxLines"},
			},
			{
				name:        "empty_watched_dirs",
				repoRoot:    root,
				dirs:        nil,
				maxLines:    maxWatchedGoFileLines,
				wantSubstrs: []string{"watchedDirs"},
			},
			{
				name:        "missing_watched_dir",
				repoRoot:    root,
				dirs:        []string{"does/not/exist"},
				maxLines:    maxWatchedGoFileLines,
				wantSubstrs: []string{"does/not/exist"},
			},
			{
				name:        "watched_path_is_file",
				repoRoot:    root,
				dirs:        []string{"not_a_dir"},
				maxLines:    maxWatchedGoFileLines,
				wantSubstrs: []string{"not_a_dir", "not a directory"},
			},
			{
				name:        "zero_go_files",
				repoRoot:    root,
				dirs:        []string{"no_go_files"},
				maxLines:    maxWatchedGoFileLines,
				wantSubstrs: []string{"no_go_files", "no non-generated .go files"},
			},
			{
				name:        "duplicate_watched_dir",
				repoRoot:    root,
				dirs:        []string{"valid", "valid"},
				maxLines:    maxWatchedGoFileLines,
				wantSubstrs: []string{"duplicate watched directory"},
			},
			{
				name:        "parent_escape_path",
				repoRoot:    root,
				dirs:        []string{"../outside"},
				maxLines:    maxWatchedGoFileLines,
				wantSubstrs: []string{"invalid watched directory path"},
			},
			{
				name:        "backslash_path",
				repoRoot:    root,
				dirs:        []string{`valid\sub`},
				maxLines:    maxWatchedGoFileLines,
				wantSubstrs: []string{"invalid watched directory path"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := checkWatchedGoFileSizeCeiling(tc.repoRoot, tc.dirs, tc.maxLines)
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
				for _, sub := range tc.wantSubstrs {
					if !strings.Contains(err.Error(), sub) {
						t.Fatalf("error %q missing %q", err.Error(), sub)
					}
				}
			})
		}
	})

	t.Run("symlinks_and_non_regular_paths_fail_closed", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name       string
			fsys       fstest.MapFS
			dirs       []string
			wantSubstr string
		}{
			{
				name: "symlink_go_file",
				fsys: fstest.MapFS{
					"watched/ok.go":   &fstest.MapFile{Data: []byte("package w\n")},
					"watched/link.go": &fstest.MapFile{Data: []byte("ok.go"), Mode: fs.ModeSymlink | 0o777},
				},
				dirs:       []string{"watched"},
				wantSubstr: "unexpected symlink",
			},
			{
				name: "symlink_subdirectory",
				fsys: fstest.MapFS{
					"watched/ok.go":  &fstest.MapFile{Data: []byte("package w\n")},
					"watched/sublnk": &fstest.MapFile{Data: []byte("../other"), Mode: fs.ModeSymlink | 0o777},
				},
				dirs:       []string{"watched"},
				wantSubstr: "unexpected symlink",
			},
			{
				name: "symlink_watched_root",
				fsys: fstest.MapFS{
					"real/ok.go":   &fstest.MapFile{Data: []byte("package r\n")},
					"watched_link": &fstest.MapFile{Data: []byte("real"), Mode: fs.ModeSymlink | 0o777},
				},
				dirs:       []string{"watched_link"},
				wantSubstr: "must not traverse symlink",
			},
			{
				name: "symlink_watched_parent",
				fsys: fstest.MapFS{
					"real/sub/ok.go": &fstest.MapFile{Data: []byte("package r\n")},
					"parent_link":    &fstest.MapFile{Data: []byte("real"), Mode: fs.ModeSymlink | 0o777},
				},
				dirs:       []string{"parent_link/sub"},
				wantSubstr: "must not traverse symlink",
			},
			{
				name: "non_regular_go_path",
				fsys: fstest.MapFS{
					"watched/ok.go":   &fstest.MapFile{Data: []byte("package w\n")},
					"watched/pipe.go": &fstest.MapFile{Mode: fs.ModeNamedPipe | 0o600},
				},
				dirs:       []string{"watched"},
				wantSubstr: "unexpected non-regular Go path",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := checkWatchedGoFileSizeCeilingFS(tc.fsys, tc.dirs, maxWatchedGoFileLines)
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
				if !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Fatalf("error %q missing %q", err.Error(), tc.wantSubstr)
				}
			})
		}
	})

	t.Run("nil_root_fs_fails_closed", func(t *testing.T) {
		t.Parallel()
		if _, err := checkWatchedGoFileSizeCeilingFS(nil, []string{"watched"}, maxWatchedGoFileLines); err == nil {
			t.Fatal("expected error for nil rootFS, got nil")
		}
	})

	t.Run("non_readlink_fs_falls_back_to_stat", func(t *testing.T) {
		t.Parallel()

		fsys := openOnlyFS{FS: fstest.MapFS{
			"watched/sub/ok.go":   &fstest.MapFile{Data: []byte("package sub\n")},
			"watched/sub/over.go": &fstest.MapFile{Data: []byte(repeatGoLines(maxWatchedGoFileLines+1, "\n", true))},
		}}
		if _, ok := any(fsys).(fs.ReadLinkFS); ok {
			t.Fatal("openOnlyFS unexpectedly implements fs.ReadLinkFS")
		}
		for _, dirs := range [][]string{
			{"watched/sub"},
			{"."},
		} {
			violations, err := checkWatchedGoFileSizeCeilingFS(fsys, dirs, maxWatchedGoFileLines)
			if err != nil {
				t.Fatalf("checkWatchedGoFileSizeCeilingFS(%v) unexpected error: %v", dirs, err)
			}
			want := []goFileSizeViolation{
				{Path: "watched/sub/over.go", Lines: maxWatchedGoFileLines + 1},
			}
			if !slices.Equal(violations, want) {
				t.Fatalf("checkWatchedGoFileSizeCeilingFS(%v) violations = %+v, want %+v", dirs, violations, want)
			}
		}
	})

	t.Run("unreadable_file_and_dir_fail_closed", func(t *testing.T) {
		t.Parallel()

		baseFS := fstest.MapFS{
			"watched/ok.go":            &fstest.MapFile{Data: []byte("package w\n")},
			"watched/secret.go":        &fstest.MapFile{Data: []byte("package w\n")},
			"watched/locked/nested.go": &fstest.MapFile{Data: []byte("package locked\n")},
		}

		t.Run("unreadable_go_file", func(t *testing.T) {
			t.Parallel()
			fsys := &failingOpenFS{FS: baseFS, failPath: "watched/secret.go", err: fs.ErrPermission}
			_, err := checkWatchedGoFileSizeCeilingFS(fsys, []string{"watched"}, maxWatchedGoFileLines)
			if !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("err = %v, want wrapped fs.ErrPermission", err)
			}
			if !strings.Contains(err.Error(), "watched/secret.go") {
				t.Fatalf("err %q missing failing file path", err.Error())
			}
		})

		t.Run("unreadable_subdirectory", func(t *testing.T) {
			t.Parallel()
			fsys := &failingOpenFS{FS: baseFS, failPath: "watched/locked", err: fs.ErrPermission}
			_, err := checkWatchedGoFileSizeCeilingFS(fsys, []string{"watched"}, maxWatchedGoFileLines)
			if !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("err = %v, want wrapped fs.ErrPermission", err)
			}
			if !strings.Contains(err.Error(), "watched/locked") {
				t.Fatalf("err %q missing failing directory path", err.Error())
			}
		})
	})
}

type openOnlyFS struct {
	fs.FS
}

type failingOpenFS struct {
	fs.FS
	failPath string
	err      error
}

func (f *failingOpenFS) Open(name string) (fs.File, error) {
	if name == f.failPath {
		return nil, f.err
	}
	return f.FS.Open(name)
}

func repeatGoLines(count int, eol string, trailingEOL bool) string {
	if count <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(count * (len("// line") + len(eol)))
	b.WriteString("package fixture")
	if count == 1 {
		if trailingEOL {
			b.WriteString(eol)
		}
		return b.String()
	}
	b.WriteString(eol)
	for i := 1; i < count-1; i++ {
		b.WriteString("// line")
		b.WriteString(eol)
	}
	b.WriteString("// line")
	if trailingEOL {
		b.WriteString(eol)
	}
	return b.String()
}

func writeFixtureFile(t *testing.T, root, relSlashPath, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(relSlashPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", relSlashPath, err)
	}
}
