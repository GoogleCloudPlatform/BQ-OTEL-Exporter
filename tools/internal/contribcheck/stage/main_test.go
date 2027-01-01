// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/internal/contribcheck"
)

func repoRootForTest(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	return filepath.Clean(filepath.Join(wd, "..", "..", "..", ".."))
}

func TestRunStageAllPRs(t *testing.T) {
	repoRoot := repoRootForTest(t)

	for _, tc := range []struct {
		pr               int
		wantFactoryMatch string
		wantStability    string
		wantChlogType    string
	}{
		{
			pr:               1,
			wantFactoryMatch: "errNotImplemented",
			wantStability:    "development: [traces, logs, metrics]",
			wantChlogType:    "change_type: new_component",
		},
		{
			pr:               2,
			wantFactoryMatch: "bqotel.NewFactory().CreateTraces",
			wantStability:    "development: [traces, logs, metrics]",
			wantChlogType:    "change_type: enhancement",
		},
		{
			pr:               3,
			wantFactoryMatch: "bqotel.NewFactory().CreateTraces",
			wantStability:    "alpha: [traces, logs, metrics]",
			wantChlogType:    "change_type: enhancement",
		},
	} {
		t.Run(
			fmt.Sprintf("pr-%d", tc.pr),
			func(t *testing.T) {
				out := t.TempDir()
				chlogPath := filepath.Join(out, ".chloggen", "pr.yaml")
				err := runStage(stageOptions{
					repoDir:        repoRoot,
					pr:             tc.pr,
					outDir:         out,
					libraryVersion: "v0.2.0",
					localRepoDir:   repoRoot,
					chlogOut:       chlogPath,
					issueNumber:    "54321",
				})
				require.NoError(t, err)

				compDir := filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir))
				factoryBytes, err := os.ReadFile(filepath.Join(compDir, "factory.go"))
				require.NoError(t, err)
				assert.Contains(t, string(factoryBytes), tc.wantFactoryMatch)

				metaBytes, err := os.ReadFile(filepath.Join(compDir, "metadata.yaml"))
				require.NoError(t, err)
				assert.Contains(t, string(metaBytes), tc.wantStability)

				modBytes, err := os.ReadFile(filepath.Join(compDir, "go.mod"))
				require.NoError(t, err)
				assert.Contains(t, string(modBytes), "replace "+contribcheck.LibraryPath+" => "+formatGoModPath(repoRoot))

				chlogBytes, err := os.ReadFile(chlogPath)
				require.NoError(t, err)
				assert.Contains(t, string(chlogBytes), tc.wantChlogType)
				assert.Contains(t, string(chlogBytes), "issues: [54321]")
				assert.NotContains(t, string(chlogBytes), "<donation-issue>")
			},
		)
	}
}

func TestRunStageLibraryVersionOverrideWithoutLocalReplace(t *testing.T) {
	repoRoot := repoRootForTest(t)
	out := t.TempDir()

	err := runStage(stageOptions{
		repoDir:        repoRoot,
		pr:             1,
		outDir:         out,
		libraryVersion: "v0.2.3",
	})
	require.NoError(t, err)

	modBytes, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir), "go.mod"))
	require.NoError(t, err)
	assert.Contains(t, string(modBytes), contribcheck.LibraryPath+" v0.2.3")
	assert.NotContains(t, string(modBytes), "replace ")
}

func TestRunStageNegativeProbes(t *testing.T) {
	repoRoot := repoRootForTest(t)

	t.Run("invalid PR number", func(t *testing.T) {
		err := runStage(stageOptions{
			repoDir: repoRoot,
			pr:      4,
			outDir:  t.TempDir(),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "pr must be 1, 2, or 3")
	})

	t.Run("missing out directory", func(t *testing.T) {
		err := runStage(stageOptions{
			repoDir: repoRoot,
			pr:      1,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "out directory is required")
	})

	t.Run("invalid local-repo path", func(t *testing.T) {
		badLocal := t.TempDir()
		err := runStage(stageOptions{
			repoDir:      repoRoot,
			pr:           1,
			outDir:       t.TempDir(),
			localRepoDir: badLocal,
		})
		require.Error(t, err)
		assert.Contains(t, strings.ToLower(err.Error()), "go.mod")
	})

	t.Run("invalid library-version rejected", func(t *testing.T) {
		for _, badVer := range []string{
			"0.1.0",
			"v0.1",
			"   ",
			"v0.1.0\nreplace github.com/evil/mod => /tmp/evil",
			"v0.1.0 replace evil => /tmp/evil",
			"v0.1.0\n",
		} {
			err := runStage(stageOptions{
				repoDir:        repoRoot,
				pr:             1,
				outDir:         t.TempDir(),
				libraryVersion: badVer,
			})
			require.Errorf(t, err, "expected invalid libraryVersion %q to fail", badVer)
			assert.Contains(t, err.Error(), "library-version")

			_, modErr := rewriteGoMod("require github.com/GoogleCloudPlatform/BQ-OTEL-Exporter v0.1.0\n", badVer, "")
			require.Errorf(t, modErr, "expected rewriteGoMod to reject %q", badVer)
		}
	})

	t.Run("invalid donation issue rejected", func(t *testing.T) {
		for _, badIssue := range []string{
			"",
			"abc",
			"$1",
			"123abc",
			"123\nfoo: bar",
			"123 ",
		} {
			out := t.TempDir()
			err := runStage(stageOptions{
				repoDir:     repoRoot,
				pr:          1,
				outDir:      out,
				chlogOut:    filepath.Join(out, ".chloggen", "pr.yaml"),
				issueNumber: badIssue,
			})
			require.Errorf(t, err, "expected invalid issueNumber %q to fail", badIssue)
			assert.Contains(t, err.Error(), "issue number")
		}

		err := runStage(stageOptions{
			repoDir:     repoRoot,
			pr:          1,
			outDir:      t.TempDir(),
			issueNumber: "$1",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "issue number")

		_, chErr := extractChangelogEntry("## Pull request 1\n\n### Changelog entry\n\n```yaml\nissues: [<donation-issue>]\n```\n", 1, "$1")
		require.Error(t, chErr)
		assert.Contains(t, chErr.Error(), "issue number")
	})
}

func TestRunStageLibraryVersionPrereleaseAndBuildMetadata(t *testing.T) {
	repoRoot := repoRootForTest(t)
	out := t.TempDir()

	err := runStage(stageOptions{
		repoDir:        repoRoot,
		pr:             1,
		outDir:         out,
		libraryVersion: "v0.2.3-rc.1+build.4",
	})
	require.NoError(t, err)

	modBytes, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir), "go.mod"))
	require.NoError(t, err)
	assert.Contains(t, string(modBytes), contribcheck.LibraryPath+" v0.2.3-rc.1+build.4")
}

func TestRewriteGoModQuotesLocalRepoWithSpaces(t *testing.T) {
	baseMod := "module github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter\n\ngo 1.24.0\n\nrequire " + contribcheck.LibraryPath + " " + contribcheck.LibraryVersion + "\n"

	for _, dirName := range []string{
		"dir with spaces",
		"ws-[1]",
		"ws-{canary}",
		"[matrix-go1.26]",
	} {
		t.Run(dirName, func(t *testing.T) {
			localDir := filepath.Join(t.TempDir(), dirName, "BQ-OTEL-Exporter")
			require.NoError(t, os.MkdirAll(localDir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(localDir, "go.mod"), []byte("module "+contribcheck.LibraryPath+"\n\ngo 1.24.0\n"), 0o600))

			updated, err := rewriteGoMod(baseMod, contribcheck.LibraryVersion, localDir)
			require.NoError(t, err)

			modFile := filepath.Join(t.TempDir(), "go.mod")
			require.NoError(t, os.WriteFile(modFile, []byte(updated), 0o600))

			cmd := exec.Command("go", "mod", "edit", "-json", modFile)
			out, err := cmd.CombinedOutput()
			require.NoErrorf(t, err, "go mod edit -json failed on generated go.mod:\n%s\noutput:\n%s", updated, string(out))

			var parsed struct {
				Replace []struct {
					Old struct{ Path string }
					New struct{ Path string }
				}
			}
			require.NoError(t, json.Unmarshal(out, &parsed))
			require.Len(t, parsed.Replace, 1)
			assert.Equal(t, contribcheck.LibraryPath, parsed.Replace[0].Old.Path)
			assert.Equal(t, filepath.ToSlash(localDir), filepath.ToSlash(parsed.Replace[0].New.Path))
		})
	}
}

func TestRunStageRemovesStaleComponentFilesAndGuardsSymlinks(t *testing.T) {
	repoRoot := repoRootForTest(t)

	t.Run("removes stale files across restaging", func(t *testing.T) {
		out := t.TempDir()
		compDir := filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir))
		staleFile := filepath.Join(compDir, "internal", "metadata", "generated_telemetry.go")
		staleGoSum := filepath.Join(compDir, "go.sum")
		require.NoError(t, os.MkdirAll(filepath.Dir(staleFile), 0o755))
		require.NoError(t, os.WriteFile(staleFile, []byte("package metadata\n"), 0o600))
		require.NoError(t, os.WriteFile(staleGoSum, []byte("// stale go.sum\n"), 0o600))

		// Also place a sibling file outside compDir to verify cleanup stays
		// strictly scoped to exporter/bigqueryexporter.
		sibling := filepath.Join(out, "exporter", "otherexporter", "keep.txt")
		require.NoError(t, os.MkdirAll(filepath.Dir(sibling), 0o755))
		require.NoError(t, os.WriteFile(sibling, []byte("keep\n"), 0o600))

		err := runStage(stageOptions{
			repoDir:        repoRoot,
			pr:             1,
			outDir:         out,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.NoError(t, err)

		_, err = os.Stat(staleFile)
		assert.ErrorIs(t, err, os.ErrNotExist, "stale generated file must be removed")
		_, err = os.Stat(staleGoSum)
		assert.ErrorIs(t, err, os.ErrNotExist, "stale go.sum must be removed")

		kept, err := os.ReadFile(sibling)
		require.NoError(t, err)
		assert.Equal(t, "keep\n", string(kept))

		_, err = os.Stat(filepath.Join(compDir, "factory.go"))
		require.NoError(t, err)
	})

	t.Run("refuses symlinked component path", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		out := t.TempDir()
		victim := t.TempDir()
		victimFile := filepath.Join(victim, "precious.txt")
		require.NoError(t, os.WriteFile(victimFile, []byte("do not delete"), 0o600))

		exporterParent := filepath.Join(out, "exporter")
		require.NoError(t, os.MkdirAll(exporterParent, 0o755))
		require.NoError(t, os.Symlink(victim, filepath.Join(exporterParent, "bigqueryexporter")))

		err := runStage(stageOptions{
			repoDir:        repoRoot,
			pr:             1,
			outDir:         out,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symlink")

		got, readErr := os.ReadFile(victimFile)
		require.NoError(t, readErr)
		assert.Equal(t, "do not delete", string(got))
	})

	t.Run("refuses symlinked parent directory under out", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		out := t.TempDir()
		victimRoot := t.TempDir()
		victimComp := filepath.Join(victimRoot, "bigqueryexporter")
		require.NoError(t, os.MkdirAll(victimComp, 0o755))
		victimFile := filepath.Join(victimComp, "precious.txt")
		require.NoError(t, os.WriteFile(victimFile, []byte("do not delete"), 0o600))

		require.NoError(t, os.Symlink(victimRoot, filepath.Join(out, "exporter")))

		err := runStage(stageOptions{
			repoDir:        repoRoot,
			pr:             1,
			outDir:         out,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symlink")

		got, readErr := os.ReadFile(victimFile)
		require.NoError(t, readErr)
		assert.Equal(t, "do not delete", string(got))
	})

	t.Run("refuses cleaning when repoDir is inside component directory", func(t *testing.T) {
		out := t.TempDir()
		compDir := filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir))
		nestedRepo := filepath.Join(compDir, "repo")
		for _, doc := range stagedDocs {
			src, err := os.ReadFile(filepath.Join(repoRoot, doc.relPath))
			require.NoError(t, err)
			dst := filepath.Join(nestedRepo, doc.relPath)
			require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0o755))
			require.NoError(t, os.WriteFile(dst, src, 0o600))
		}

		err := runStage(stageOptions{
			repoDir:        nestedRepo,
			pr:             1,
			outDir:         out,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside")

		_, statErr := os.Stat(filepath.Join(nestedRepo, stagedDocs[0].relPath))
		require.NoError(t, statErr, "nested repo must not be deleted")
	})

	copyStagedDocs := func(t *testing.T, dstRepo string) {
		t.Helper()
		for _, doc := range stagedDocs {
			src, err := os.ReadFile(filepath.Join(repoRoot, doc.relPath))
			require.NoError(t, err)
			dst := filepath.Join(dstRepo, doc.relPath)
			require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0o755))
			require.NoError(t, os.WriteFile(dst, src, 0o600))
		}
	}

	t.Run("refuses out equal to repo", func(t *testing.T) {
		fakeRepo := t.TempDir()
		copyStagedDocs(t, fakeRepo)
		compDir := filepath.Join(fakeRepo, filepath.FromSlash(contribcheck.ComponentDir))

		// First run: component directory does not exist yet.
		err := runStage(stageOptions{
			repoDir:        fakeRepo,
			pr:             1,
			outDir:         fakeRepo,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside")
		_, statErr := os.Stat(compDir)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "component dir must not be created inside repo")

		// Pre-existing component directory inside repo must also not be deleted.
		marker := filepath.Join(compDir, "keep.txt")
		require.NoError(t, os.MkdirAll(compDir, 0o755))
		require.NoError(t, os.WriteFile(marker, []byte("keep"), 0o600))
		err = runStage(stageOptions{
			repoDir:        fakeRepo,
			pr:             1,
			outDir:         fakeRepo,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside")
		got, readErr := os.ReadFile(marker)
		require.NoError(t, readErr)
		assert.Equal(t, "keep", string(got))
	})

	t.Run("refuses out inside repo", func(t *testing.T) {
		fakeRepo := t.TempDir()
		copyStagedDocs(t, fakeRepo)
		nestedOut := filepath.Join(fakeRepo, "nested", "out")

		err := runStage(stageOptions{
			repoDir:        fakeRepo,
			pr:             1,
			outDir:         nestedOut,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside")
		_, statErr := os.Stat(nestedOut)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "nested out dir must not be created inside repo")
	})

	t.Run("refuses out equal to or inside local-repo", func(t *testing.T) {
		localRepo := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(localRepo, "go.mod"), []byte("module "+contribcheck.LibraryPath+"\n\ngo 1.24.0\n"), 0o600))

		for _, tc := range []struct {
			name   string
			outDir string
		}{
			{name: "same_dir", outDir: localRepo},
			{name: "nested_dir", outDir: filepath.Join(localRepo, "staged")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := runStage(stageOptions{
					repoDir:        repoRoot,
					pr:             1,
					outDir:         tc.outDir,
					libraryVersion: contribcheck.LibraryVersion,
					localRepoDir:   localRepo,
				})
				require.Error(t, err)
				assert.Contains(t, err.Error(), "inside")
				_, statErr := os.Stat(filepath.Join(tc.outDir, filepath.FromSlash(contribcheck.ComponentDir)))
				assert.ErrorIs(t, statErr, os.ErrNotExist, "component dir must not be created inside local-repo")
			})
		}
	})

	t.Run("refuses symlinked out pointing to repo or local-repo", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		fakeRepo := t.TempDir()
		copyStagedDocs(t, fakeRepo)
		linkDir := t.TempDir()
		repoLink := filepath.Join(linkDir, "out-to-repo")
		require.NoError(t, os.Symlink(fakeRepo, repoLink))

		compDir := filepath.Join(fakeRepo, filepath.FromSlash(contribcheck.ComponentDir))

		// Case 1: component dir does not exist yet on first run.
		err := runStage(stageOptions{
			repoDir:        fakeRepo,
			pr:             1,
			outDir:         repoLink,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside")
		_, statErr := os.Stat(compDir)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "symlinked out must not create component dir inside repo")

		// Case 2: nonexistent subdir under symlinked out pointing into repo.
		nestedViaLink := filepath.Join(repoLink, "new-sub")
		err = runStage(stageOptions{
			repoDir:        fakeRepo,
			pr:             1,
			outDir:         nestedViaLink,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside")
		_, statErr = os.Stat(filepath.Join(fakeRepo, "new-sub"))
		assert.ErrorIs(t, statErr, os.ErrNotExist, "nonexistent subdir under symlinked out must not be created inside repo")

		// Case 3: component dir already exists inside repo.
		marker := filepath.Join(compDir, "keep.txt")
		require.NoError(t, os.MkdirAll(compDir, 0o755))
		require.NoError(t, os.WriteFile(marker, []byte("keep"), 0o600))
		err = runStage(stageOptions{
			repoDir:        fakeRepo,
			pr:             1,
			outDir:         repoLink,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside")
		got, readErr := os.ReadFile(marker)
		require.NoError(t, readErr)
		assert.Equal(t, "keep", string(got))

		// Case 4: symlinked out pointing to local-repo before component dir exists.
		localRepo := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(localRepo, "go.mod"), []byte("module "+contribcheck.LibraryPath+"\n\ngo 1.24.0\n"), 0o600))
		localLink := filepath.Join(linkDir, "out-to-local")
		require.NoError(t, os.Symlink(localRepo, localLink))
		err = runStage(stageOptions{
			repoDir:        repoRoot,
			pr:             1,
			outDir:         localLink,
			libraryVersion: contribcheck.LibraryVersion,
			localRepoDir:   localRepo,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside")
		_, statErr = os.Stat(filepath.Join(localRepo, filepath.FromSlash(contribcheck.ComponentDir)))
		assert.ErrorIs(t, statErr, os.ErrNotExist, "symlinked out must not create component dir inside local-repo")
	})

	t.Run("refuses non-directory component path without deleting file", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			filePath func(out string) string
		}{
			{
				name:     "exporter_parent_is_regular_file",
				filePath: func(out string) string { return filepath.Join(out, "exporter") },
			},
			{
				name:     "component_dir_is_regular_file",
				filePath: func(out string) string { return filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir)) },
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := t.TempDir()
				target := tc.filePath(out)
				require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o755))
				require.NoError(t, os.WriteFile(target, []byte("keep-file"), 0o600))

				err := runStage(stageOptions{
					repoDir:        repoRoot,
					pr:             1,
					outDir:         out,
					libraryVersion: contribcheck.LibraryVersion,
				})
				require.Error(t, err)
				assert.Contains(t, err.Error(), "non-directory")

				got, readErr := os.ReadFile(target)
				require.NoError(t, readErr)
				assert.Equal(t, "keep-file", string(got))
			})
		}
	})

	t.Run("refuses dangling symlink out before cleaning or writing", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		fakeRepo := t.TempDir()
		copyStagedDocs(t, fakeRepo)
		linkDir := t.TempDir()

		danglingInRepo := filepath.Join(linkDir, "dangling-to-repo")
		require.NoError(t, os.Symlink(filepath.Join(fakeRepo, "nonexistent-target"), danglingInRepo))

		danglingOutside := filepath.Join(linkDir, "dangling-outside")
		require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "missing-target"), danglingOutside))

		for _, tc := range []struct {
			name   string
			outDir string
		}{
			{name: "direct_dangling_into_repo", outDir: danglingInRepo},
			{name: "child_under_dangling_into_repo", outDir: filepath.Join(danglingInRepo, "nested")},
			{name: "direct_dangling_outside_repo", outDir: danglingOutside},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := runStage(stageOptions{
					repoDir:        fakeRepo,
					pr:             1,
					outDir:         tc.outDir,
					libraryVersion: contribcheck.LibraryVersion,
				})
				require.Error(t, err)
				assert.Contains(t, err.Error(), "dangling symlink")
				_, statErr := os.Stat(filepath.Join(fakeRepo, "nonexistent-target"))
				assert.ErrorIs(t, statErr, os.ErrNotExist)
			})
		}
	})

	t.Run("fails closed when resolving existing component directory fails", func(t *testing.T) {
		out := t.TempDir()
		compDir := filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir))
		marker := filepath.Join(compDir, "keep.txt")
		require.NoError(t, os.MkdirAll(compDir, 0o755))
		require.NoError(t, os.WriteFile(marker, []byte("keep"), 0o600))

		origEval := evalSymlinksFn
		t.Cleanup(func() { evalSymlinksFn = origEval })
		evalSymlinksFn = func(path string) (string, error) {
			if filepath.Clean(path) == filepath.Clean(compDir) {
				return "", errors.New("simulated eval failure")
			}
			return origEval(path)
		}

		err := cleanComponentDir(out, compDir, repoRoot, "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "simulated eval failure")

		got, readErr := os.ReadFile(marker)
		require.NoError(t, readErr, "component dir must not be deleted when EvalSymlinks fails")
		assert.Equal(t, "keep", string(got))
	})

	t.Run("changelog extraction failure preserves existing component dir", func(t *testing.T) {
		t.Run("empty issue number with chlog-out", func(t *testing.T) {
			out := t.TempDir()
			compDir := filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir))
			marker := filepath.Join(compDir, "existing.txt")
			require.NoError(t, os.MkdirAll(compDir, 0o755))
			require.NoError(t, os.WriteFile(marker, []byte("preserve-me"), 0o600))

			err := runStage(stageOptions{
				repoDir:        repoRoot,
				pr:             1,
				outDir:         out,
				libraryVersion: contribcheck.LibraryVersion,
				chlogOut:       filepath.Join(out, ".chloggen", "pr.yaml"),
				issueNumber:    "",
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "issue number")

			got, readErr := os.ReadFile(marker)
			require.NoError(t, readErr, "existing component files must not be deleted before changelog validation")
			assert.Equal(t, "preserve-me", string(got))
		})

		t.Run("missing changelog section in staging doc", func(t *testing.T) {
			fakeRepo := t.TempDir()
			copyStagedDocs(t, fakeRepo)
			docPath := filepath.Join(fakeRepo, stagedDocs[0].relPath)
			raw, err := os.ReadFile(docPath)
			require.NoError(t, err)
			broken := strings.Replace(string(raw), "### Changelog entry", "### Renamed section", 1)
			require.NoError(t, os.WriteFile(docPath, []byte(broken), 0o600))

			out := t.TempDir()
			compDir := filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir))
			marker := filepath.Join(compDir, "existing.txt")
			require.NoError(t, os.MkdirAll(compDir, 0o755))
			require.NoError(t, os.WriteFile(marker, []byte("preserve-me"), 0o600))

			err = runStage(stageOptions{
				repoDir:        fakeRepo,
				pr:             1,
				outDir:         out,
				libraryVersion: contribcheck.LibraryVersion,
				chlogOut:       filepath.Join(out, ".chloggen", "pr.yaml"),
				issueNumber:    "12345",
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "### Changelog entry")

			got, readErr := os.ReadFile(marker)
			require.NoError(t, readErr, "existing component files must not be deleted when changelog extraction fails")
			assert.Equal(t, "preserve-me", string(got))
		})
	})
}

func TestExtractChangelogEntryHeadingBoundaryAndCommonMarkFences(t *testing.T) {
	t.Run("PR 1 does not prefix-match PR 10", func(t *testing.T) {
		md := strings.Join([]string{
			"## Pull request 10: unrelated",
			"",
			"### Changelog entry",
			"",
			"```yaml",
			"component: wrong_pr10",
			"```",
			"",
			"## Pull request 1: initial scaffold",
			"",
			"### Changelog entry",
			"",
			"```yaml",
			"component: right_pr1",
			"issues: [<donation-issue>]",
			"```",
		}, "\n")

		got, err := extractChangelogEntry(md, 1, "4242")
		require.NoError(t, err)
		assert.Equal(t, "component: right_pr1\nissues: [4242]\n", got)
	})

	t.Run("accepts 1 to 3 space indented CommonMark yaml fences", func(t *testing.T) {
		md := strings.Join([]string{
			"## Pull request 1",
			"",
			"### Changelog entry",
			"",
			"   ```yaml",
			"   change_type: new_component",
			"   issues: [<donation-issue>]",
			"   ```",
		}, "\n")

		got, err := extractChangelogEntry(md, 1, "777")
		require.NoError(t, err)
		assert.Equal(t, "change_type: new_component\nissues: [777]\n", got)
	})

	t.Run("ignores non-yaml yamlfoo fence and 4-space indented code block", func(t *testing.T) {
		md := strings.Join([]string{
			"## Pull request 1",
			"",
			"### Changelog entry",
			"",
			"    ```yaml",
			"    component: indented_code_block",
			"    ```",
			"",
			"```yamlfoo",
			"component: wrong_info",
			"```",
			"",
			"  ~~~yml",
			"  component: right_yml",
			"  issues: [<donation-issue>]",
			"  ~~~~",
		}, "\n")

		got, err := extractChangelogEntry(md, 1, "888")
		require.NoError(t, err)
		assert.Equal(t, "component: right_yml\nissues: [888]\n", got)
	})

	t.Run("rejects punctuated PR heading suffixes", func(t *testing.T) {
		for _, heading := range []string{
			"## Pull request 1.2: sub-phase",
			"## Pull request 1-alpha: preview",
			"## Pull request 1/2: split",
		} {
			t.Run(heading, func(t *testing.T) {
				md := strings.Join([]string{
					heading,
					"",
					"### Changelog entry",
					"",
					"```yaml",
					"component: wrong_heading",
					"```",
					"",
					"## Pull request 1: real section",
					"",
					"### Changelog entry",
					"",
					"```yaml",
					"component: right_pr1",
					"issues: [<donation-issue>]",
					"```",
				}, "\n")

				got, err := extractChangelogEntry(md, 1, "555")
				require.NoError(t, err)
				assert.Equal(t, "component: right_pr1\nissues: [555]\n", got)
			})
		}
	})

	t.Run("stops section scans on H1 and tab-delimited ATX headings", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			md      string
			wantErr string
		}{
			{
				name: "H1 terminates PR section before changelog heading",
				md: strings.Join([]string{
					"## Pull request 1",
					"",
					"# Next top-level section",
					"",
					"### Changelog entry",
					"",
					"```yaml",
					"component: leaked_across_h1",
					"```",
				}, "\n"),
				wantErr: "could not find ### Changelog entry",
			},
			{
				name: "tab-delimited H2 terminates PR section before changelog heading",
				md: strings.Join([]string{
					"## Pull request 1",
					"",
					"##\tNext section",
					"",
					"### Changelog entry",
					"",
					"```yaml",
					"component: leaked_across_tab_h2",
					"```",
				}, "\n"),
				wantErr: "could not find ### Changelog entry",
			},
			{
				name: "H1 terminates changelog section before yaml fence",
				md: strings.Join([]string{
					"## Pull request 1",
					"",
					"### Changelog entry",
					"",
					"# Next top-level section",
					"",
					"```yaml",
					"component: leaked_yaml_across_h1",
					"```",
				}, "\n"),
				wantErr: "could not find yaml code fence",
			},
			{
				name: "tab-delimited H3 terminates changelog section before yaml fence",
				md: strings.Join([]string{
					"## Pull request 1",
					"",
					"### Changelog entry",
					"",
					"###\tGates",
					"",
					"```yaml",
					"component: leaked_yaml_across_tab_h3",
					"```",
				}, "\n"),
				wantErr: "could not find yaml code fence",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := extractChangelogEntry(tc.md, 1, "999")
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			})
		}

		// Verify YAML comments inside the changelog fence are preserved.
		mdWithComment := strings.Join([]string{
			"## Pull request 1",
			"",
			"### Changelog entry",
			"",
			"```yaml",
			"# comment inside yaml fence",
			"issues: [<donation-issue>]",
			"```",
		}, "\n")
		got, err := extractChangelogEntry(mdWithComment, 1, "321")
		require.NoError(t, err)
		assert.Equal(t, "# comment inside yaml fence\nissues: [321]\n", got)
	})
}

func TestRunStageRefusesSameFileOverlap(t *testing.T) {
	repoRoot := repoRootForTest(t)

	copyStagedDocs := func(t *testing.T, dstRepo string) {
		t.Helper()
		for _, doc := range stagedDocs {
			src, err := os.ReadFile(filepath.Join(repoRoot, doc.relPath))
			require.NoError(t, err)
			dst := filepath.Join(dstRepo, doc.relPath)
			require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0o755))
			require.NoError(t, os.WriteFile(dst, src, 0o600))
		}
	}

	resolvedTempDir := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		resolved, err := filepath.EvalSymlinks(dir)
		require.NoError(t, err)
		return resolved
	}

	withAliasedStat := func(t *testing.T, aliases map[string]string) {
		t.Helper()
		origStat := statFn
		t.Cleanup(func() { statFn = origStat })
		cleanAliases := make(map[string]string, len(aliases))
		for from, to := range aliases {
			cleanAliases[filepath.Clean(from)] = filepath.Clean(to)
		}
		statFn = func(path string) (os.FileInfo, error) {
			if target, ok := cleanAliases[filepath.Clean(path)]; ok {
				return origStat(target)
			}
			return origStat(path)
		}
	}

	t.Run("repo same as component dir via case alias", func(t *testing.T) {
		out := resolvedTempDir(t)
		compDir := filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir))
		marker := filepath.Join(compDir, "keep.txt")
		require.NoError(t, os.MkdirAll(compDir, 0o755))
		require.NoError(t, os.WriteFile(marker, []byte("keep"), 0o600))

		caseAliasRepo := filepath.Join(out, "exporter", "BigQueryExporter")
		copyStagedDocs(t, caseAliasRepo)

		withAliasedStat(t, map[string]string{compDir: caseAliasRepo})

		err := runStage(stageOptions{
			repoDir:        caseAliasRepo,
			pr:             1,
			outDir:         out,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside")

		got, readErr := os.ReadFile(marker)
		require.NoError(t, readErr, "component dir must not be deleted on SameFile overlap")
		assert.Equal(t, "keep", string(got))
		_, docErr := os.Stat(filepath.Join(caseAliasRepo, stagedDocs[0].relPath))
		require.NoError(t, docErr, "source repo docs must remain intact")
	})

	t.Run("local-repo same as component dir via case alias", func(t *testing.T) {
		out := resolvedTempDir(t)
		compDir := filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir))
		marker := filepath.Join(compDir, "keep.txt")
		require.NoError(t, os.MkdirAll(compDir, 0o755))
		require.NoError(t, os.WriteFile(marker, []byte("keep"), 0o600))

		caseAliasLocal := filepath.Join(out, "exporter", "BigQueryExporter")
		require.NoError(t, os.MkdirAll(caseAliasLocal, 0o755))
		goMod := filepath.Join(caseAliasLocal, "go.mod")
		require.NoError(t, os.WriteFile(goMod, []byte("module "+contribcheck.LibraryPath+"\n\ngo 1.24.0\n"), 0o600))

		withAliasedStat(t, map[string]string{compDir: caseAliasLocal})

		err := runStage(stageOptions{
			repoDir:        repoRoot,
			pr:             1,
			outDir:         out,
			libraryVersion: contribcheck.LibraryVersion,
			localRepoDir:   caseAliasLocal,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "local-repo")
		assert.Contains(t, err.Error(), "inside")

		got, readErr := os.ReadFile(marker)
		require.NoError(t, readErr, "component dir must not be deleted on local-repo SameFile overlap")
		assert.Equal(t, "keep", string(got))
		_, modErr := os.Stat(goMod)
		require.NoError(t, modErr, "local-repo go.mod must remain intact")
	})

	t.Run("repo nested inside component dir via case alias", func(t *testing.T) {
		out := resolvedTempDir(t)
		compDir := filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir))
		marker := filepath.Join(compDir, "keep.txt")
		require.NoError(t, os.MkdirAll(compDir, 0o755))
		require.NoError(t, os.WriteFile(marker, []byte("keep"), 0o600))

		caseAliasParent := filepath.Join(out, "exporter", "BigQueryExporter")
		nestedRepo := filepath.Join(caseAliasParent, "sub", "repo")
		copyStagedDocs(t, nestedRepo)

		withAliasedStat(t, map[string]string{compDir: caseAliasParent})

		err := runStage(stageOptions{
			repoDir:        nestedRepo,
			pr:             1,
			outDir:         out,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside")

		got, readErr := os.ReadFile(marker)
		require.NoError(t, readErr, "component dir must not be deleted when repo is nested inside case alias")
		assert.Equal(t, "keep", string(got))
		_, docErr := os.Stat(filepath.Join(nestedRepo, stagedDocs[0].relPath))
		require.NoError(t, docErr, "nested repo docs must remain intact")
	})

	t.Run("out equal to or inside repo via case alias before compDir exists", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			outSuffix string
		}{
			{name: "same_dir", outSuffix: ""},
			{name: "nested_nonexistent_out", outSuffix: filepath.Join("nested", "out")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				base := resolvedTempDir(t)
				fakeRepo := filepath.Join(base, "MyRepo")
				copyStagedDocs(t, fakeRepo)

				aliasRoot := filepath.Join(base, "myrepo")
				outDir := aliasRoot
				if tc.outSuffix != "" {
					outDir = filepath.Join(aliasRoot, tc.outSuffix)
				}
				withAliasedStat(t, map[string]string{aliasRoot: fakeRepo})

				err := runStage(stageOptions{
					repoDir:        fakeRepo,
					pr:             1,
					outDir:         outDir,
					libraryVersion: contribcheck.LibraryVersion,
				})
				require.Error(t, err)
				assert.Contains(t, err.Error(), "inside")

				_, statErr := os.Stat(filepath.Join(outDir, filepath.FromSlash(contribcheck.ComponentDir)))
				assert.ErrorIs(t, statErr, os.ErrNotExist, "component dir must not be created inside case-aliased repo")
			})
		}
	})

	t.Run("out inside local-repo via case alias before compDir exists", func(t *testing.T) {
		base := resolvedTempDir(t)
		localRepo := filepath.Join(base, "LocalRepo")
		require.NoError(t, os.MkdirAll(localRepo, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(localRepo, "go.mod"), []byte("module "+contribcheck.LibraryPath+"\n\ngo 1.24.0\n"), 0o600))

		aliasLocal := filepath.Join(base, "localrepo")
		outDir := filepath.Join(aliasLocal, "staged")
		withAliasedStat(t, map[string]string{aliasLocal: localRepo})

		err := runStage(stageOptions{
			repoDir:        repoRoot,
			pr:             1,
			outDir:         outDir,
			libraryVersion: contribcheck.LibraryVersion,
			localRepoDir:   localRepo,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "local-repo")
		assert.Contains(t, err.Error(), "inside")

		_, statErr := os.Stat(filepath.Join(outDir, filepath.FromSlash(contribcheck.ComponentDir)))
		assert.ErrorIs(t, statErr, os.ErrNotExist, "component dir must not be created inside case-aliased local-repo")
	})

	t.Run("symlinked out pointing into case-aliased repo subdir", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		base := resolvedTempDir(t)
		fakeRepo := filepath.Join(base, "MyRepo")
		copyStagedDocs(t, fakeRepo)

		aliasRoot := filepath.Join(base, "myrepo")
		aliasSubdir := filepath.Join(aliasRoot, "subdir")
		require.NoError(t, os.MkdirAll(aliasSubdir, 0o755))

		linkDir := resolvedTempDir(t)
		outLink := filepath.Join(linkDir, "out-link")
		require.NoError(t, os.Symlink(aliasSubdir, outLink))

		withAliasedStat(t, map[string]string{aliasRoot: fakeRepo})

		err := runStage(stageOptions{
			repoDir:        fakeRepo,
			pr:             1,
			outDir:         filepath.Join(outLink, "new-out"),
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inside")

		_, statErr := os.Stat(filepath.Join(aliasSubdir, "new-out"))
		assert.ErrorIs(t, statErr, os.ErrNotExist, "symlinked out must not create directory inside case-aliased repo")
	})

	t.Run("unexpected stat error fails closed without deleting component dir", func(t *testing.T) {
		out := resolvedTempDir(t)
		compDir := filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir))
		marker := filepath.Join(compDir, "keep.txt")
		require.NoError(t, os.MkdirAll(compDir, 0o755))
		require.NoError(t, os.WriteFile(marker, []byte("keep"), 0o600))

		origStat := statFn
		t.Cleanup(func() { statFn = origStat })
		statFn = func(path string) (os.FileInfo, error) {
			if filepath.Clean(path) == filepath.Clean(compDir) {
				return nil, errors.New("simulated stat failure")
			}
			return origStat(path)
		}

		err := cleanComponentDir(out, compDir, repoRoot, "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "simulated stat failure")

		got, readErr := os.ReadFile(marker)
		require.NoError(t, readErr, "component dir must not be deleted when Stat fails")
		assert.Equal(t, "keep", string(got))
	})

	t.Run("disjoint sibling directory still stages cleanly", func(t *testing.T) {
		out := resolvedTempDir(t)
		sibling := filepath.Join(out, "exporter", "otherexporter")
		copyStagedDocs(t, sibling)
		marker := filepath.Join(sibling, "keep.txt")
		require.NoError(t, os.WriteFile(marker, []byte("keep-sibling"), 0o600))

		err := runStage(stageOptions{
			repoDir:        sibling,
			pr:             1,
			outDir:         out,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.NoError(t, err)

		got, readErr := os.ReadFile(marker)
		require.NoError(t, readErr)
		assert.Equal(t, "keep-sibling", string(got))
		_, factoryErr := os.Stat(filepath.Join(out, filepath.FromSlash(contribcheck.ComponentDir), "factory.go"))
		require.NoError(t, factoryErr)
	})
}

func TestRunStageRefusesRealCaseInsensitiveOverlap(t *testing.T) {
	probeRoot := t.TempDir()
	mixedDir := filepath.Join(probeRoot, "BigQueryExporter")
	lowerDir := filepath.Join(probeRoot, "bigqueryexporter")
	require.NoError(t, os.MkdirAll(mixedDir, 0o755))

	mixedInfo, err := os.Stat(mixedDir)
	require.NoError(t, err)
	lowerInfo, lowerErr := os.Stat(lowerDir)
	if lowerErr != nil || !os.SameFile(mixedInfo, lowerInfo) {
		t.Skip("case-sensitive filesystem")
	}

	repoRoot := repoRootForTest(t)
	copyStagedDocs := func(t *testing.T, dstRepo string) {
		t.Helper()
		for _, doc := range stagedDocs {
			src, readErr := os.ReadFile(filepath.Join(repoRoot, doc.relPath))
			require.NoError(t, readErr)
			dst := filepath.Join(dstRepo, doc.relPath)
			require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0o755))
			require.NoError(t, os.WriteFile(dst, src, 0o600))
		}
	}

	t.Run("repo at case-variant component dir", func(t *testing.T) {
		out := t.TempDir()
		mixedRepo := filepath.Join(out, "exporter", "BigQueryExporter")
		copyStagedDocs(t, mixedRepo)

		runErr := runStage(stageOptions{
			repoDir:        mixedRepo,
			pr:             1,
			outDir:         out,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, runErr)
		assert.Contains(t, runErr.Error(), "inside")
		_, statErr := os.Stat(filepath.Join(mixedRepo, stagedDocs[0].relPath))
		require.NoError(t, statErr, "case-variant repo must not be deleted")
	})

	t.Run("repo nested inside case-variant component dir", func(t *testing.T) {
		out := t.TempDir()
		nestedRepo := filepath.Join(out, "exporter", "BigQueryExporter", "sub")
		copyStagedDocs(t, nestedRepo)

		runErr := runStage(stageOptions{
			repoDir:        nestedRepo,
			pr:             1,
			outDir:         out,
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, runErr)
		assert.Contains(t, runErr.Error(), "inside")
		_, statErr := os.Stat(filepath.Join(nestedRepo, stagedDocs[0].relPath))
		require.NoError(t, statErr, "nested case-variant repo must not be deleted")
	})

	t.Run("local-repo at case-variant component dir", func(t *testing.T) {
		out := t.TempDir()
		mixedLocal := filepath.Join(out, "exporter", "BigQueryExporter")
		require.NoError(t, os.MkdirAll(mixedLocal, 0o755))
		goMod := filepath.Join(mixedLocal, "go.mod")
		require.NoError(t, os.WriteFile(goMod, []byte("module "+contribcheck.LibraryPath+"\n\ngo 1.24.0\n"), 0o600))

		runErr := runStage(stageOptions{
			repoDir:        repoRoot,
			pr:             1,
			outDir:         out,
			libraryVersion: contribcheck.LibraryVersion,
			localRepoDir:   mixedLocal,
		})
		require.Error(t, runErr)
		assert.Contains(t, runErr.Error(), "inside")
		_, statErr := os.Stat(goMod)
		require.NoError(t, statErr, "case-variant local-repo must not be deleted")
	})

	t.Run("out at case-variant repo root", func(t *testing.T) {
		base := t.TempDir()
		repoDir := filepath.Join(base, "MyRepo")
		copyStagedDocs(t, repoDir)

		runErr := runStage(stageOptions{
			repoDir:        repoDir,
			pr:             1,
			outDir:         filepath.Join(base, "myrepo"),
			libraryVersion: contribcheck.LibraryVersion,
		})
		require.Error(t, runErr)
		assert.Contains(t, runErr.Error(), "inside")
		_, statErr := os.Stat(filepath.Join(repoDir, filepath.FromSlash(contribcheck.ComponentDir)))
		assert.ErrorIs(t, statErr, os.ErrNotExist)
	})
}
