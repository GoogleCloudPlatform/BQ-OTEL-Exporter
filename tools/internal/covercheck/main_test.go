// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testGoMod = "module example.com/m // test module\n\ngo 1.26.0\n"

// writeFile writes content to name under dir and returns its path.
func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

// runCheck runs covercheck against profile with a test go.mod and returns the
// exit code and output.
func runCheck(t *testing.T, profile string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	profilePath := writeFile(t, dir, "cover.out", profile)
	goMod := writeFile(t, dir, "go.mod", testGoMod)
	var out, errOut bytes.Buffer
	all := append([]string{"-profile=" + profilePath, "-gomod=" + goMod}, args...)
	code = run(all, &out, &errOut)
	return code, out.String(), errOut.String()
}

// The root package covers 4 of 5 statements (exactly 80%), and internal/a
// covers 3 of 4 (75%).
const mixedProfile = `mode: atomic
example.com/m/root.go:3.10,5.2 2 1
example.com/m/root.go:7.10,9.2 2 7
example.com/m/root.go:11.10,12.2 1 0
example.com/m/internal/a/a.go:3.10,5.2 3 1
example.com/m/internal/a/a.go:7.10,9.2 1 0
`

func TestRunPassesPackageExactlyAtFloor(t *testing.T) {
	code, stdout, stderr := runCheck(t, mixedProfile, ".")
	assert.Equal(t, exitOK, code, stderr)
	assert.Empty(t, stderr)
	assert.Regexp(t, `(?m)^\.\s+80\.00%\s+4\s+5\s+ok$`, stdout)
	assert.Contains(t, stdout, "covercheck: all 1 packages meet the 80.00% coverage floor")
}

func TestRunFailsPackageBelowFloor(t *testing.T) {
	code, stdout, stderr := runCheck(t, mixedProfile, ".", "./internal/a")
	assert.Equal(t, exitBelowFloor, code)
	assert.Regexp(t, `(?m)^\./internal/a\s+75\.00%\s+3\s+4\s+below floor$`, stdout)
	assert.Contains(t, stderr, "covercheck: ./internal/a covers 75.00% of its statements (3 of 4), below the 80.00% floor")
	assert.Contains(t, stderr, "covercheck: FAIL: 1 of 2 packages do not meet the 80.00% coverage floor")
	assert.NotContains(t, stderr, "covercheck: . covers")
}

func TestRunHonorsFractionalAndLoweredFloors(t *testing.T) {
	code, _, stderr := runCheck(t, mixedProfile, "-min=80.01", ".")
	assert.Equal(t, exitBelowFloor, code)
	assert.Contains(t, stderr, "covercheck: . covers 80.00% of its statements (4 of 5), below the 80.01% floor")

	code, stdout, stderr := runCheck(t, mixedProfile, "-min=75", ".", "./internal/a")
	assert.Equal(t, exitOK, code, stderr)
	assert.Contains(t, stdout, "covercheck: all 2 packages meet the 75.00% coverage floor")
}

func TestRunExactRationalFloorComparison(t *testing.T) {
	// These exact rational ratios suffer IEEE-754 binary64 upward rounding when
	// multiplied by float64(total) (e.g., float64(80.4)*750 == 60300.00000000001).
	for _, tc := range []struct {
		name    string
		minFlag string
		covered int64
		total   int64
		want    int
	}{
		{name: "exact 80.40 percent (603/750)", minFlag: "80.4", covered: 603, total: 750, want: exitOK},
		{name: "just below 80.40 percent (602/750)", minFlag: "80.4", covered: 602, total: 750, want: exitBelowFloor},
		{name: "exact 70.40 percent (264/375)", minFlag: "70.4", covered: 264, total: 375, want: exitOK},
		{name: "exact 86.40 percent (324/375)", minFlag: "86.4", covered: 324, total: 375, want: exitOK},
		{name: "exact 90.40 percent (1243/1375)", minFlag: "90.4", covered: 1243, total: 1375, want: exitOK},
		{name: "scientific notation exact 80.4 (8.04e1)", minFlag: "8.04e1", covered: 603, total: 750, want: exitOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uncovered := tc.total - tc.covered
			profile := "mode: atomic\n" +
				"example.com/m/root.go:1.1,10.2 " + strings.TrimSpace(strconvFormatInt(tc.covered)) + " 1\n" +
				"example.com/m/root.go:11.1,20.2 " + strings.TrimSpace(strconvFormatInt(uncovered)) + " 0\n"
			code, stdout, stderr := runCheck(t, profile, "-min="+tc.minFlag, ".")
			assert.Equal(t, tc.want, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
			if tc.want == exitOK {
				assert.Empty(t, stderr)
				assert.Regexp(t, `(?m)^\.\s+.*ok$`, stdout)
			} else {
				assert.Contains(t, stderr, "below the")
			}
		})
	}

	t.Run("rejects Inf whitespace and high-precision value above 100", func(t *testing.T) {
		for _, tc := range []struct {
			minFlag string
			wantErr string
		}{
			{minFlag: "+Inf", wantErr: "must be greater than 0 and at most 100"},
			{minFlag: "-Inf", wantErr: "must be greater than 0 and at most 100"},
			{minFlag: " 80.4 ", wantErr: "invalid value"},
			{minFlag: "100.0000000000000001", wantErr: "must be greater than 0 and at most 100"},
		} {
			code, stdout, stderr := runCheck(t, mixedProfile, "-min="+tc.minFlag, ".")
			assert.Equal(t, exitUsage, code, "min=%q stderr=%q", tc.minFlag, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, tc.wantErr)
		}
	})
}

func strconvFormatInt(n int64) string {
	return fmt.Sprintf("%d", n)
}

func TestRunFailsMissingAndEmptyPackages(t *testing.T) {
	profile := mixedProfile + "example.com/m/internal/empty/empty.go:3.20,3.22 0 0\n"
	code, stdout, stderr := runCheck(t, profile, "./internal/empty", "./internal/gone", ".")
	assert.Equal(t, exitBelowFloor, code)
	assert.Regexp(t, `(?m)^\./internal/empty\s+-\s+0\s+0\s+no statements$`, stdout)
	assert.Regexp(t, `(?m)^\./internal/gone\s+-\s+0\s+0\s+missing from profile$`, stdout)
	assert.Contains(t, stderr, "covercheck: ./internal/empty has no statements in ")
	assert.Contains(t, stderr, "covercheck: ./internal/gone is missing from ")
	assert.Contains(t, stderr, "covercheck: FAIL: 2 of 3 packages do not meet the 80.00% coverage floor")
}

func TestRunCountsRepeatedBlocksOnce(t *testing.T) {
	// The same block listed by two merged profiles counts its statements once,
	// as covered because one entry executed it.
	profile := `mode: set
example.com/m/internal/a/a.go:3.10,5.2 4 0
example.com/m/internal/a/a.go:7.10,9.2 1 0
mode: set
example.com/m/internal/a/a.go:3.10,5.2 4 1
`
	code, stdout, stderr := runCheck(t, profile, "./internal/a")
	assert.Equal(t, exitOK, code, stderr)
	assert.Regexp(t, `(?m)^\./internal/a\s+80\.00%\s+4\s+5\s+ok$`, stdout)
}

func TestRunKeepsNestedPackagesSeparate(t *testing.T) {
	profile := `mode: count
example.com/m/internal/a/a.go:3.10,5.2 4 2
example.com/m/internal/a/b/b.go:3.10,5.2 4 0
example.com/m/internal/ab/ab.go:3.10,5.2 4 0
`
	code, stdout, stderr := runCheck(t, profile, "./internal/a")
	assert.Equal(t, exitOK, code, stderr)
	assert.Regexp(t, `(?m)^\./internal/a\s+100\.00%\s+4\s+4\s+ok$`, stdout)

	code, _, stderr = runCheck(t, profile, "./internal/a/b")
	assert.Equal(t, exitBelowFloor, code)
	assert.Contains(t, stderr, "covercheck: ./internal/a/b covers 0.00% of its statements (0 of 4)")
}

func TestRunAcceptsWindowsLineEndings(t *testing.T) {
	profile := strings.ReplaceAll(mixedProfile, "\n", "\r\n")
	code, stdout, stderr := runCheck(t, profile, ".")
	assert.Equal(t, exitOK, code, stderr)
	assert.Regexp(t, `(?m)^\.\s+80\.00%\s+4\s+5\s+ok$`, stdout)
}

func TestRunRejectsMalformedProfiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile string
		wantErr string
	}{
		{name: "empty", profile: "", wantErr: "not a coverage profile: no mode line"},
		{name: "block before mode", profile: "example.com/m/root.go:3.10,5.2 2 1\nmode: set\n", wantErr: "cover.out:1: coverage block before the mode line"},
		{name: "unknown mode", profile: "mode: sometimes\n", wantErr: `cover.out:1: unknown coverage mode "sometimes"`},
		{name: "conflicting modes", profile: "mode: set\nmode: count\n", wantErr: `cover.out:2: coverage mode "count" conflicts with earlier mode "set"`},
		{name: "missing count", profile: "mode: set\nexample.com/m/root.go:3.10,5.2 2\n", wantErr: "cover.out:2: malformed coverage block"},
		{name: "bad span", profile: "mode: set\nexample.com/m/root.go:3.10-5.2 2 1\n", wantErr: "cover.out:2: malformed coverage block"},
		{name: "negative count", profile: "mode: set\nexample.com/m/root.go:3.10,5.2 2 -1\n", wantErr: "cover.out:2: malformed coverage block"},
		{name: "no file", profile: "mode: set\n:3.10,5.2 2 1\n", wantErr: "cover.out:2: malformed coverage block"},
		{name: "count overflow", profile: "mode: count\nexample.com/m/root.go:3.10,5.2 2 99999999999999999999\n", wantErr: "cover.out:2: execution count:"},
		{
			name:    "repeated block with different statements",
			profile: "mode: set\nexample.com/m/root.go:3.10,5.2 2 1\nexample.com/m/root.go:3.10,5.2 3 1\n",
			wantErr: "cover.out:3: block example.com/m/root.go:3.10,5.2 has 3 statements, but an earlier entry has 2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCheck(t, tc.profile, ".")
			assert.Equal(t, exitUsage, code)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, tc.wantErr)
		})
	}
}

func TestRunRejectsBadUsage(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "no packages", args: nil, wantErr: "at least one package is required"},
		{name: "zero floor", args: []string{"-min=0", "."}, wantErr: "-min=0 must be greater than 0 and at most 100"},
		{name: "negative floor", args: []string{"-min=-5", "."}, wantErr: "-min=-5 must be greater than 0"},
		{name: "floor above 100", args: []string{"-min=100.5", "."}, wantErr: "-min=100.5 must be greater than 0 and at most 100"},
		{name: "NaN floor", args: []string{"-min=NaN", "."}, wantErr: "-min=NaN must be greater than 0"},
		{name: "unparsable floor", args: []string{"-min=eighty", "."}, wantErr: `invalid value "eighty" for flag -min`},
		{name: "unknown flag", args: []string{"-max=90", "."}, wantErr: "flag provided but not defined: -max"},
		{name: "empty gomod", args: []string{"-gomod=", "."}, wantErr: "-gomod must not be empty"},
		{name: "bare path", args: []string{"internal/a"}, wantErr: `package "internal/a" must be "." or a path starting with "./"`},
		{name: "import path", args: []string{"example.com/m/internal/a"}, wantErr: `must be "." or a path starting with "./"`},
		{name: "absolute path", args: []string{"/internal/a"}, wantErr: `must be "." or a path starting with "./"`},
		{name: "dot slash only", args: []string{"./"}, wantErr: `package "./" must be "."`},
		{name: "wildcard", args: []string{"./internal/..."}, wantErr: `package "./internal/..." is not a clean package directory without wildcards`},
		{name: "unclean path", args: []string{"./internal/x/../a"}, wantErr: "is not a clean package directory"},
		{name: "trailing slash", args: []string{"./internal/a/"}, wantErr: "is not a clean package directory"},
		{name: "backslash", args: []string{`./internal\a`}, wantErr: "is not a clean package directory"},
		{name: "parent directory", args: []string{"./../other"}, wantErr: `package "./../other" leaves the module root`},
		{name: "duplicate", args: []string{".", "./internal/a", "./internal/a"}, wantErr: `package "./internal/a" is listed more than once`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCheck(t, mixedProfile, tc.args...)
			assert.Equal(t, exitUsage, code)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, tc.wantErr)
		})
	}
}

func TestRunRequiresProfileAndReadableInputs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	assert.Equal(t, exitUsage, run([]string{"."}, &stdout, &stderr))
	assert.Contains(t, stderr.String(), "covercheck: -profile is required")
	assert.Contains(t, stderr.String(), "usage: covercheck")

	dir := t.TempDir()
	goMod := writeFile(t, dir, "go.mod", testGoMod)
	profile := writeFile(t, dir, "cover.out", mixedProfile)

	stderr.Reset()
	assert.Equal(t, exitUsage, run([]string{"-profile=" + filepath.Join(dir, "absent.out"), "-gomod=" + goMod, "."}, &stdout, &stderr))
	assert.Contains(t, stderr.String(), "absent.out")

	stderr.Reset()
	assert.Equal(t, exitUsage, run([]string{"-profile=" + profile, "-gomod=" + filepath.Join(dir, "absent.mod"), "."}, &stdout, &stderr))
	assert.Contains(t, stderr.String(), "absent.mod")
	assert.Empty(t, stdout.String())
}

func TestRunHelpExitsZero(t *testing.T) {
	var stdout, stderr bytes.Buffer
	assert.Equal(t, exitOK, run([]string{"-h"}, &stdout, &stderr))
	assert.Contains(t, stderr.String(), "usage: covercheck")
	assert.Contains(t, stderr.String(), "-min percent")
	assert.NotContains(t, stderr.String(), "-min value")
	assert.Contains(t, stderr.String(), "-summary")
	assert.Contains(t, stderr.String(), "/dev/stdin")
	assert.Contains(t, stderr.String(), "pipes, and FIFOs")
}

func TestOptionsMinRatioAndEvaluateFailClosed(t *testing.T) {
	byPkg := map[string]coverage{
		"example.com/m": {covered: 603, total: 750},
	}
	pkgs := []pkgArg{{arg: ".", rel: ""}}

	for _, tc := range []struct {
		name string
		opts options
	}{
		{name: "NaN", opts: options{min: math.NaN(), pkgs: pkgs}},
		{name: "pos_inf", opts: options{min: math.Inf(1), pkgs: pkgs}},
		{name: "neg_inf", opts: options{min: math.Inf(-1), pkgs: pkgs}},
		{name: "zero", opts: options{min: 0, pkgs: pkgs}},
		{name: "negative", opts: options{min: -5, pkgs: pkgs}},
		{name: "above_100", opts: options{min: 100.5, pkgs: pkgs}},
		{name: "zero_rat", opts: options{minRat: big.NewRat(0, 1), pkgs: pkgs}},
		{name: "rat_above_1", opts: options{minRat: big.NewRat(101, 100), pkgs: pkgs}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rat, err := tc.opts.minRatio()
			require.Error(t, err)
			assert.Nil(t, rat)
			assert.Contains(t, err.Error(), "invalid coverage floor")

			res, evalErr := evaluate(tc.opts, "example.com/m", byPkg)
			require.Error(t, evalErr)
			assert.Nil(t, res)
			assert.Contains(t, evalErr.Error(), "invalid coverage floor")
		})
	}

	t.Run("valid_float_fallback", func(t *testing.T) {
		opts := options{min: 80.4, pkgs: pkgs}
		res, err := evaluate(opts, "example.com/m", byPkg)
		require.NoError(t, err)
		require.Len(t, res, 1)
		assert.Equal(t, statusOK, res[0].status)

		below := map[string]coverage{
			"example.com/m": {covered: 602, total: 750},
		}
		res, err = evaluate(opts, "example.com/m", below)
		require.NoError(t, err)
		require.Len(t, res, 1)
		assert.Equal(t, statusBelowFloor, res[0].status)
	})
}

func TestRunAppendsMarkdownSummary(t *testing.T) {
	dir := t.TempDir()
	summary := writeFile(t, dir, "summary.md", "earlier step output\n")

	code, _, _ := runCheck(t, mixedProfile, "-summary="+summary, ".", "./internal/a", "./internal/gone")
	assert.Equal(t, exitBelowFloor, code)
	got, err := os.ReadFile(summary)
	require.NoError(t, err)
	assert.Equal(t, "earlier step output\n"+
		"### Package statement coverage (floor 80.00%)\n\n"+
		"| Package | Coverage | Covered | Statements | Status |\n"+
		"| --- | ---: | ---: | ---: | --- |\n"+
		"| `.` | 80.00% | 4 | 5 | ok |\n"+
		"| `./internal/a` | 75.00% | 3 | 4 | below floor |\n"+
		"| `./internal/gone` | - | 0 | 0 | missing from profile |\n"+
		"| **Aggregate** | **77.78%** | **7** | **9** | **2 of 3 failed** |\n\n",
		string(got))

	created := filepath.Join(dir, "created.md")
	code, _, stderr := runCheck(t, mixedProfile, "-summary="+created, ".")
	assert.Equal(t, exitOK, code, stderr)
	got, err = os.ReadFile(created)
	require.NoError(t, err)
	assert.Contains(t, string(got), "| `.` | 80.00% | 4 | 5 | ok |\n| **Aggregate** | **80.00%** | **4** | **5** | **ok** |")

	code, _, stderr = runCheck(t, mixedProfile, "-summary="+filepath.Join(dir, "missing-dir", "summary.md"), ".")
	assert.Equal(t, exitUsage, code)
	assert.Contains(t, stderr, "covercheck: writing summary:")
}

func TestRunReportsAggregateCoverage(t *testing.T) {
	t.Run("weighted aggregate across passing packages", func(t *testing.T) {
		profile := `mode: atomic
example.com/m/root.go:1.1,10.2 85 1
example.com/m/root.go:11.1,20.2 15 0
example.com/m/internal/a/a.go:1.1,10.2 80 1
example.com/m/internal/a/a.go:11.1,20.2 20 0
`
		summary := filepath.Join(t.TempDir(), "summary.md")
		code, stdout, stderr := runCheck(t, profile, "-summary="+summary, ".", "./internal/a")
		assert.Equal(t, exitOK, code, stderr)
		assert.Empty(t, stderr)
		assert.Regexp(t, `(?m)^AGGREGATE\s+82\.50%\s+165\s+200\s+ok$`, stdout)
		got, err := os.ReadFile(summary)
		require.NoError(t, err)
		assert.Contains(t, string(got), "| **Aggregate** | **82.50%** | **165** | **200** | **ok** |")
	})

	t.Run("high aggregate does not mask per-package floor failure", func(t *testing.T) {
		profile := `mode: atomic
example.com/m/root.go:1.1,10.2 95 1
example.com/m/root.go:11.1,20.2 5 0
example.com/m/internal/a/a.go:1.1,10.2 3 1
example.com/m/internal/a/a.go:11.1,20.2 1 0
`
		summary := filepath.Join(t.TempDir(), "summary.md")
		code, stdout, stderr := runCheck(t, profile, "-summary="+summary, ".", "./internal/a")
		assert.Equal(t, exitBelowFloor, code)
		assert.Contains(t, stderr, "covercheck: ./internal/a covers 75.00% of its statements (3 of 4), below the 80.00% floor")
		assert.Regexp(t, `(?m)^AGGREGATE\s+94\.23%\s+98\s+104\s+1 of 2 failed$`, stdout)
		got, err := os.ReadFile(summary)
		require.NoError(t, err)
		assert.Contains(t, string(got), "| **Aggregate** | **94.23%** | **98** | **104** | **1 of 2 failed** |")
	})

	t.Run("zero statements across all packages formats dash", func(t *testing.T) {
		profile := "mode: atomic\nexample.com/m/internal/empty/empty.go:1.1,1.2 0 0\n"
		summary := filepath.Join(t.TempDir(), "summary.md")
		code, stdout, _ := runCheck(t, profile, "-summary="+summary, "./internal/empty", "./internal/gone")
		assert.Equal(t, exitBelowFloor, code)
		assert.Regexp(t, `(?m)^AGGREGATE\s+-\s+0\s+0\s+2 of 2 failed$`, stdout)
		got, err := os.ReadFile(summary)
		require.NoError(t, err)
		assert.Contains(t, string(got), "| **Aggregate** | **-** | **0** | **0** | **2 of 2 failed** |")
	})
}

func TestReadModulePath(t *testing.T) {
	for _, tc := range []struct {
		name    string
		goMod   string
		want    string
		wantErr string
	}{
		{name: "plain", goMod: "module example.com/m\n\ngo 1.26.0\n", want: "example.com/m"},
		{name: "trailing comment", goMod: "// header\nmodule example.com/m // the module\n", want: "example.com/m"},
		{name: "double quoted", goMod: "module \"example.com/m\" // quoted\n", want: "example.com/m"},
		{name: "back quoted", goMod: "module `example.com/m`\n", want: "example.com/m"},
		{name: "windows line endings", goMod: "module example.com/m\r\ngo 1.26.0\r\n", want: "example.com/m"},
		{name: "indented", goMod: "  module\texample.com/m\n", want: "example.com/m"},
		{name: "missing", goMod: "go 1.26.0\n", wantErr: "no module directive"},
		{name: "module-like word", goMod: "modules example.com/m\n", wantErr: "no module directive"},
		{name: "empty path", goMod: "module // nothing\n", wantErr: "unsupported module directive"},
		{name: "block form", goMod: "module (\n\texample.com/m\n)\n", wantErr: "unsupported module directive"},
		{name: "unterminated quote", goMod: "module \"example.com/m\n", wantErr: "unterminated module path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := writeFile(t, t.TempDir(), "go.mod", tc.goMod)
			got, err := readModulePath(p)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestRunChecksRootModulePackageOnly(t *testing.T) {
	// "." maps to the module path itself, not to every package under it.
	profile := `mode: set
example.com/m/root.go:3.10,5.2 4 1
example.com/m/internal/a/a.go:3.10,5.2 4 0
`
	code, stdout, stderr := runCheck(t, profile, ".")
	assert.Equal(t, exitOK, code, stderr)
	assert.Regexp(t, `(?m)^\.\s+100\.00%\s+4\s+4\s+ok$`, stdout)
}

func TestCovercheckBoundedRegularFileReads(t *testing.T) {
	t.Parallel()

	assert.Equal(t, int64(64<<20), maxCoverProfileBytes)
	assert.Equal(t, int64(1<<20), maxGoModBytes)

	t.Run("run_rejects_directory_profile_and_gomod", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		goMod := writeFile(t, dir, "go.mod", testGoMod)
		profile := writeFile(t, dir, "cover.out", mixedProfile)
		subDir := filepath.Join(dir, "subdir")
		require.NoError(t, os.Mkdir(subDir, 0o700))

		var stdout, stderr bytes.Buffer
		code := run([]string{"-profile=" + subDir, "-gomod=" + goMod, "."}, &stdout, &stderr)
		assert.Equal(t, exitUsage, code)
		assert.Empty(t, stdout.String())
		assert.Contains(t, stderr.String(), "covercheck: "+subDir+": path is a directory")

		stdout.Reset()
		stderr.Reset()
		code = run([]string{"-profile=" + profile, "-gomod=" + subDir, "."}, &stdout, &stderr)
		assert.Equal(t, exitUsage, code)
		assert.Empty(t, stdout.String())
		assert.Contains(t, stderr.String(), "covercheck: "+subDir+": path is a directory")
	})

	t.Run("run_rejects_oversized_profile_and_gomod", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		goMod := writeFile(t, dir, "go.mod", testGoMod)
		profile := writeFile(t, dir, "cover.out", mixedProfile)

		bigProfile := filepath.Join(dir, "big.out")
		pf, err := os.Create(bigProfile)
		require.NoError(t, err)
		require.NoError(t, pf.Truncate(maxCoverProfileBytes+1))
		require.NoError(t, pf.Close())

		var stdout, stderr bytes.Buffer
		code := run([]string{"-profile=" + bigProfile, "-gomod=" + goMod, "."}, &stdout, &stderr)
		assert.Equal(t, exitUsage, code)
		assert.Empty(t, stdout.String())
		assert.Contains(t, stderr.String(), "covercheck: "+bigProfile+":")
		assert.Contains(t, stderr.String(), "exceeds maximum size")

		bigGoMod := filepath.Join(dir, "big.mod")
		mf, err := os.Create(bigGoMod)
		require.NoError(t, err)
		require.NoError(t, mf.Truncate(maxGoModBytes+1))
		require.NoError(t, mf.Close())

		stdout.Reset()
		stderr.Reset()
		code = run([]string{"-profile=" + profile, "-gomod=" + bigGoMod, "."}, &stdout, &stderr)
		assert.Equal(t, exitUsage, code)
		assert.Empty(t, stdout.String())
		assert.Contains(t, stderr.String(), "covercheck: "+bigGoMod+":")
		assert.Contains(t, stderr.String(), "exceeds maximum size")
	})

	t.Run("run_missing_profile_and_gomod_do_not_duplicate_path", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		goMod := writeFile(t, dir, "go.mod", testGoMod)
		profile := writeFile(t, dir, "cover.out", mixedProfile)
		absentProfile := filepath.Join(dir, "absent.out")
		absentGoMod := filepath.Join(dir, "absent.mod")

		var stdout, stderr bytes.Buffer
		code := run([]string{"-profile=" + absentProfile, "-gomod=" + goMod, "."}, &stdout, &stderr)
		assert.Equal(t, exitUsage, code)
		assert.Empty(t, stdout.String())
		assert.Equal(t, 1, strings.Count(stderr.String(), absentProfile), "stderr: %s", stderr.String())
		assert.NotContains(t, stderr.String(), "covercheck: "+absentProfile+":")

		stdout.Reset()
		stderr.Reset()
		code = run([]string{"-profile=" + profile, "-gomod=" + absentGoMod, "."}, &stdout, &stderr)
		assert.Equal(t, exitUsage, code)
		assert.Empty(t, stdout.String())
		assert.Equal(t, 1, strings.Count(stderr.String(), absentGoMod), "stderr: %s", stderr.String())
		assert.NotContains(t, stderr.String(), "covercheck: "+absentGoMod+":")
	})
}
