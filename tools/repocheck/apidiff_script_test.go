// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	apidiffScriptRelPath = "scripts/check_apidiff.sh"
	apidiffCmdTimeout    = 2 * time.Minute
	apidiffBuildTimeout  = 5 * time.Minute
)

func runBoundedAPIDiffCmdWithTimeout(t *testing.T, timeout time.Duration, workdir string, env []string, name string, args ...string) (string, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()

	var cmd *exec.Cmd
	if name == "bash" {
		cmd = newBoundedBashCommand(ctx, args...)
	} else {
		cmd = newBoundedCommand(ctx, name, args...)
	}
	if workdir != "" {
		cmd.Dir = workdir
	}
	if env != nil {
		cmd.Env = env
	} else {
		cmd.Env = cleanBashEnv()
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	combined := stdoutBuf.String() + stderrBuf.String()
	failIfBoundedCommandTimedOut(ctx, t, name+" "+strings.Join(args, " "), err, []byte(combined))
	return stdoutBuf.String(), stderrBuf.String(), err
}

func runBoundedAPIDiffCmd(t *testing.T, workdir string, env []string, name string, args ...string) (string, string, error) {
	t.Helper()
	return runBoundedAPIDiffCmdWithTimeout(t, apidiffCmdTimeout, workdir, env, name, args...)
}

func apidiffGoEnv(extra ...string) []string {
	entries := append([]string(nil), extra...)
	for _, key := range []string{"GOCACHE", "GOPATH", "GOMODCACHE", "HOME", "GOTMPDIR", "XDG_CACHE_HOME"} {
		if val, ok := os.LookupEnv(key); ok && val != "" {
			entries = append(entries, key+"="+val)
		}
	}
	entries = append(entries, "GOPROXY=off")
	return cleanBashEnv(entries...)
}

func apidiffGitEnv(extra ...string) []string {
	entries := []string{
		"GIT_AUTHOR_NAME=Test Author",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test Committer",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
	}
	entries = append(entries, extra...)
	return cleanBashEnv(entries...)
}

func buildFakeAPIDiffBinary(t *testing.T) string {
	t.Helper()
	srcDir := t.TempDir()
	binPath := filepath.Join(t.TempDir(), "fake-apidiff")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}

	const fakeSrc = `package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type apiSnapshot struct {
	Symbols map[string]string ` + "`json:\"symbols\"`" + `
}

func extractSignature(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.StarExpr:
		return "*" + extractSignature(e.X)
	case *ast.SelectorExpr:
		return extractSignature(e.X) + "." + e.Sel.Name
	case *ast.ArrayType:
		if e.Len == nil {
			return "[]" + extractSignature(e.Elt)
		}
		return "[N]" + extractSignature(e.Elt)
	case *ast.FuncType:
		var params []string
		if e.Params != nil {
			for _, f := range e.Params.List {
				t := extractSignature(f.Type)
				n := len(f.Names)
				if n == 0 {
					n = 1
				}
				for i := 0; i < n; i++ {
					params = append(params, t)
				}
			}
		}
		var results []string
		if e.Results != nil {
			for _, f := range e.Results.List {
				t := extractSignature(f.Type)
				n := len(f.Names)
				if n == 0 {
					n = 1
				}
				for i := 0; i < n; i++ {
					results = append(results, t)
				}
			}
		}
		return "func(" + strings.Join(params, ",") + ")(" + strings.Join(results, ",") + ")"
	default:
		return fmt.Sprintf("%T", expr)
	}
}

func collectRootPackageAPI(dir string) (apiSnapshot, error) {
	snap := apiSnapshot{Symbols: map[string]string{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return snap, err
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			return snap, err
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.IsExported() {
					snap.Symbols["func "+d.Name.Name] = extractSignature(d.Type)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if !s.Name.IsExported() {
							continue
						}
						snap.Symbols["type "+s.Name.Name] = "type"
						if st, ok := s.Type.(*ast.StructType); ok && st.Fields != nil {
							for _, field := range st.Fields.List {
								ft := extractSignature(field.Type)
								for _, fn := range field.Names {
									if fn.IsExported() {
										snap.Symbols["field "+s.Name.Name+"."+fn.Name] = ft
									}
								}
							}
						}
					case *ast.ValueSpec:
						for _, vn := range s.Names {
							if vn.IsExported() {
								snap.Symbols["val "+vn.Name] = extractSignature(s.Type)
							}
						}
					}
				}
			}
		}
	}
	return snap, nil
}

func main() {
	outFile := flag.String("w", "", "write export data")
	incompatibleOnly := flag.Bool("incompatible", false, "display only incompatible changes")
	moduleMode := flag.Bool("m", false, "module mode")
	flag.Parse()

	if *moduleMode {
		fmt.Fprintln(os.Stderr, "unexpected -m module mode: script must compare only root package '.'")
		os.Exit(2)
	}

	if *outFile != "" {
		if len(flag.Args()) != 1 || flag.Arg(0) != "." {
			fmt.Fprintf(os.Stderr, "expected single '.' target, got %v\n", flag.Args())
			os.Exit(2)
		}
		snap, err := collectRootPackageAPI(".")
		if err != nil {
			fmt.Fprintf(os.Stderr, "collectRootPackageAPI: %v\n", err)
			os.Exit(1)
		}
		raw, err := json.Marshal(snap)
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outFile, raw, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", *outFile, err)
			os.Exit(1)
		}
		return
	}

	if !*incompatibleOnly || len(flag.Args()) != 2 {
		fmt.Fprintf(os.Stderr, "expected -incompatible OLD NEW, got incompatible=%v args=%v\n", *incompatibleOnly, flag.Args())
		os.Exit(2)
	}

	var oldSnap, newSnap apiSnapshot
	oldRaw, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read old: %v\n", err)
		os.Exit(1)
	}
	newRaw, err := os.ReadFile(flag.Arg(1))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read new: %v\n", err)
		os.Exit(1)
	}
	if err := json.Unmarshal(oldRaw, &oldSnap); err != nil {
		fmt.Fprintf(os.Stderr, "unmarshal old: %v\n", err)
		os.Exit(1)
	}
	if err := json.Unmarshal(newRaw, &newSnap); err != nil {
		fmt.Fprintf(os.Stderr, "unmarshal new: %v\n", err)
		os.Exit(1)
	}

	var diffs []string
	for sym, oldSig := range oldSnap.Symbols {
		newSig, ok := newSnap.Symbols[sym]
		if !ok {
			diffs = append(diffs, fmt.Sprintf("- %s: removed", sym))
			continue
		}
		if newSig != oldSig {
			diffs = append(diffs, fmt.Sprintf("- %s: changed from %s to %s", sym, oldSig, newSig))
		}
	}
	sort.Strings(diffs)
	for _, d := range diffs {
		fmt.Println(d)
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/fakeapidiff\n\ngo 1.26.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(fakeSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := runBoundedAPIDiffCmdWithTimeout(t, apidiffBuildTimeout, srcDir, apidiffGoEnv(), "go", "build", "-o", binPath, ".")
	if err != nil {
		t.Fatalf("failed to compile hermetic fake apidiff binary with GOPROXY=off: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	return binPath
}

func runGitInDir(t *testing.T, dir string, args ...string) string {
	t.Helper()
	stdout, stderr, err := runBoundedAPIDiffCmd(t, dir, apidiffGitEnv(), "git", args...)
	if err != nil {
		t.Fatalf("git %s failed: %v\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), err, stdout, stderr)
	}
	return stdout
}

func writeScratchFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func initScratchAPIDiffRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()

	writeScratchFile(t, filepath.Join(repo, "go.mod"), "module example.com/testpkg\n\ngo 1.26.0\n")
	writeScratchFile(t, filepath.Join(repo, "api.go"), `package testpkg

type Config struct {
	Project string
}

func New() int {
	return 1
}
`)
	writeScratchFile(t, filepath.Join(repo, "internal", "secret", "secret.go"), `package secret

func InternalHelper() string {
	return "v1"
}
`)
	writeScratchFile(t, filepath.Join(repo, "cmd", "tool", "main.go"), `package main

func CmdHelper() {}

func main() {}
`)
	writeScratchFile(t, filepath.Join(repo, "tools", "helper", "helper.go"), `package helper

func ToolHelper() {}
`)

	runGitInDir(t, repo, "init", "-q")
	runGitInDir(t, repo, "add", ".")
	runGitInDir(t, repo, "commit", "-q", "-m", "baseline v0.1.0")
	runGitInDir(t, repo, "tag", "v0.1.0")
	return repo
}

func canonicalPath(t *testing.T, path string) string {
	t.Helper()
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatalf("filepath.Abs(%q): %v", path, err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks(%q): %v", abs, err)
	}
	return filepath.Clean(resolved)
}

func verifyRelativeAPIDiffAndTMPDIR(t *testing.T, scriptPath, fakeBin, scratch, callerDir string) {
	t.Helper()
	relTmpName := "reltmp"
	absRelTmp := filepath.Join(callerDir, relTmpName)
	if err := os.MkdirAll(absRelTmp, 0o755); err != nil {
		t.Fatal(err)
	}

	recordedTmpFile := filepath.Join(t.TempDir(), "observed_tmpdir.txt")
	wrapperPath := filepath.Join(callerDir, "rel-apidiff-wrapper")
	wrapperScript := "#!/usr/bin/env bash\nset -euo pipefail\nprintf '%s\\n' \"${TMPDIR:-}\" >> " +
		posixSingleQuote(recordedTmpFile) + "\nexec " + posixSingleQuote(fakeBin) + " \"$@\"\n"
	if err := os.WriteFile(wrapperPath, []byte(wrapperScript), 0o755); err != nil {
		t.Fatal(err)
	}
	relWrapper := "./" + filepath.Base(wrapperPath)

	// Relative APIDIFF_BIN=./... and relative TMPDIR=./... must both work
	// across the script's internal cd into baseline and target directories,
	// and exported TMPDIR seen by APIDIFF_BIN must be canonicalized absolute.
	env := cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+relWrapper, "TMPDIR=./"+relTmpName)
	stdout, stderr, err := runBoundedAPIDiffCmd(t, callerDir, env, scriptPath, "--repo", scratch, "--baseline", "v0.1.0")
	if err != nil {
		t.Fatalf("relative APIDIFF_BIN/TMPDIR failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if !strings.Contains(stdout, "no incompatible exported API changes") {
		t.Errorf("expected success confirmation in stdout, got %q", stdout)
	}
	observedRaw, readTmpErr := os.ReadFile(recordedTmpFile)
	if readTmpErr != nil {
		t.Fatalf("read recorded TMPDIR: %v", readTmpErr)
	}
	lines := strings.Split(strings.TrimSpace(string(observedRaw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 apidiff invocations recording TMPDIR, got %d (%q)", len(lines), lines)
	}
	wantCanonicalTmp := canonicalPath(t, absRelTmp)
	for i, gotTmp := range lines {
		if !filepath.IsAbs(gotTmp) {
			t.Errorf("invocation %d TMPDIR = %q, want absolute path", i+1, gotTmp)
			continue
		}
		gotCanonicalTmp := canonicalPath(t, gotTmp)
		if gotCanonicalTmp != wantCanonicalTmp {
			t.Errorf("invocation %d TMPDIR = %q (canonical %q), want canonicalized %q (from %q)",
				i+1, gotTmp, gotCanonicalTmp, wantCanonicalTmp, absRelTmp)
		}
	}
	entries, readErr := os.ReadDir(absRelTmp)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Errorf("expected trap cleanup to remove all temp dirs in %s, leftover: %v", absRelTmp, entries)
	}
}

func TestAPIDiffScript(t *testing.T) {
	requirePOSIXTool(t, "bash")
	requirePOSIXTool(t, "git")
	requirePOSIXTool(t, "tar")

	repoRoot := testsupport.RepoRoot(t)
	scriptPath := filepath.Join(repoRoot, filepath.FromSlash(apidiffScriptRelPath))
	fakeBin := buildFakeAPIDiffBinary(t)

	t.Run("supply_chain_and_shell_invariants", func(t *testing.T) {
		info, err := os.Stat(scriptPath)
		if err != nil {
			t.Fatalf("stat %s: %v", apidiffScriptRelPath, err)
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("%s must be a regular file", apidiffScriptRelPath)
		}
		if info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("%s must be executable (got mode %#o)", apidiffScriptRelPath, info.Mode().Perm())
		}

		raw, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatalf("read %s: %v", apidiffScriptRelPath, err)
		}
		text := string(raw)

		if !strings.HasPrefix(text, "#!/usr/bin/env bash\n") {
			t.Errorf("%s must start with #!/usr/bin/env bash", apidiffScriptRelPath)
		}
		if !strings.Contains(text, "set -euo pipefail") {
			t.Errorf("%s must enable set -euo pipefail", apidiffScriptRelPath)
		}
		if !strings.Contains(text, "trap cleanup EXIT") {
			t.Errorf("%s must register trap cleanup EXIT for temporary checkout removal", apidiffScriptRelPath)
		}
		if !strings.Contains(text, "APIDIFF_BIN") {
			t.Errorf("%s must support APIDIFF_BIN override for hermetic offline testing", apidiffScriptRelPath)
		}

		goModRaw, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
		if err != nil {
			t.Fatalf("read go.mod: %v", err)
		}
		expModRe := regexp.MustCompile(`(?m)^\s*golang\.org/x/exp\s+(v[^\s]+)`)
		expMatches := expModRe.FindStringSubmatch(string(goModRaw))
		if len(expMatches) != 2 {
			t.Fatalf("failed to find golang.org/x/exp version in go.mod")
		}
		wantExpVersion := expMatches[1]

		if !strings.Contains(text, `readonly APIDIFF_MODULE_PATH="golang.org/x/exp/cmd/apidiff"`) {
			t.Errorf("%s must define readonly APIDIFF_MODULE_PATH=\"golang.org/x/exp/cmd/apidiff\"", apidiffScriptRelPath)
		}
		wantVersionDecl := `readonly APIDIFF_VERSION="` + wantExpVersion + `"`
		if !strings.Contains(text, wantVersionDecl) {
			t.Errorf("%s must pin %s matching go.mod", apidiffScriptRelPath, wantVersionDecl)
		}
		if !strings.Contains(text, `readonly APIDIFF_TOOL="${APIDIFF_MODULE_PATH}@${APIDIFF_VERSION}"`) ||
			!strings.Contains(text, `go run "${APIDIFF_TOOL}"`) {
			t.Errorf("%s must invoke go run \"${APIDIFF_TOOL}\" with ${APIDIFF_MODULE_PATH}@${APIDIFF_VERSION}", apidiffScriptRelPath)
		}
		if !strings.Contains(text, `export GOWORK=off`) {
			t.Errorf("%s must export GOWORK=off at top level so both go run and APIDIFF_BIN ignore ambient go.work", apidiffScriptRelPath)
		}
		for _, gitVar := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR", "GIT_ALTERNATE_OBJECT_DIRECTORIES"} {
			if !strings.Contains(text, gitVar) {
				t.Errorf("%s must unset %s before git operations", apidiffScriptRelPath, gitVar)
			}
		}
		if !strings.Contains(text, "ERROR: apidiff -incompatible failed with exit code") {
			t.Errorf("%s must preserve diagnostics and report explicit exit error when apidiff -incompatible fails under set -e", apidiffScriptRelPath)
		}
		if strings.Contains(text, "@latest") || strings.Contains(text, "@main") || strings.Contains(text, "@master") {
			t.Errorf("%s must not reference floating @latest/@main/@master tool versions", apidiffScriptRelPath)
		}

		if stdout, stderr, err := runBoundedAPIDiffCmd(t, repoRoot, cleanBashEnv(), "bash", "-n", scriptPath); err != nil {
			t.Fatalf("bash -n %s failed: %v\nstdout:\n%s\nstderr:\n%s", apidiffScriptRelPath, err, stdout, stderr)
		}

		if shellcheckBin, lookErr := exec.LookPath("shellcheck"); lookErr == nil {
			if stdout, stderr, err := runBoundedAPIDiffCmd(t, repoRoot, cleanBashEnv(), shellcheckBin, scriptPath); err != nil {
				t.Fatalf("shellcheck %s failed: %v\nstdout:\n%s\nstderr:\n%s", apidiffScriptRelPath, err, stdout, stderr)
			}
		}
	})

	t.Run("help_flag_exits_zero", func(t *testing.T) {
		stdout, stderr, err := runBoundedAPIDiffCmd(t, repoRoot, cleanBashEnv(), scriptPath, "--help")
		if err != nil {
			t.Fatalf("%s --help failed: %v\nstdout:\n%s\nstderr:\n%s", apidiffScriptRelPath, err, stdout, stderr)
		}
		if !strings.Contains(stdout, "--baseline") || !strings.Contains(stdout, "APIDIFF_BIN") {
			t.Fatalf("--help output missing expected usage details:\n%s", stdout)
		}
	})

	t.Run("argument_validation_and_missing_baseline_fail_closed", func(t *testing.T) {
		scratch := initScratchAPIDiffRepo(t)

		cases := []struct {
			name       string
			env        []string
			args       []string
			wantExit   int
			wantStderr string
		}{
			{
				name:       "missing_baseline_flag",
				env:        cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+fakeBin),
				args:       []string{"--repo", scratch},
				wantExit:   2,
				wantStderr: "--baseline <git-ref> is required",
			},
			{
				name:       "empty_baseline_flag",
				env:        cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+fakeBin),
				args:       []string{"--repo", scratch, "--baseline", ""},
				wantExit:   2,
				wantStderr: "--baseline <git-ref> is required",
			},
			{
				name:       "option_like_baseline_ref_rejected",
				env:        cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+fakeBin),
				args:       []string{"--repo", scratch, "--baseline", "-foo"},
				wantExit:   2,
				wantStderr: `must not start with "-"`,
			},
			{
				name:       "whitespace_baseline_ref_rejected",
				env:        cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+fakeBin),
				args:       []string{"--repo", scratch, "--baseline", "a b"},
				wantExit:   2,
				wantStderr: "must not contain whitespace or control characters",
			},
			{
				name:       "nonexistent_baseline_ref",
				env:        cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+fakeBin),
				args:       []string{"--repo", scratch, "--baseline", "refs/tags/does-not-exist"},
				wantExit:   1,
				wantStderr: "could not be resolved to a commit",
			},
			{
				name:       "unknown_flag",
				env:        cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+fakeBin),
				args:       []string{"--repo", scratch, "--baseline", "v0.1.0", "--unknown-flag"},
				wantExit:   2,
				wantStderr: "unknown option",
			},
			{
				name:       "nonexistent_apidiff_bin",
				env:        cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+filepath.Join(t.TempDir(), "missing-apidiff")),
				args:       []string{"--repo", scratch, "--baseline", "v0.1.0"},
				wantExit:   2,
				wantStderr: "is not an executable file",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				stdout, stderr, err := runBoundedAPIDiffCmd(t, repoRoot, tc.env, scriptPath, tc.args...)
				if err == nil {
					t.Fatalf("%s unexpectedly succeeded (stdout=%q stderr=%q)", tc.name, stdout, stderr)
				}
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != tc.wantExit {
					t.Fatalf("%s exit error = %v (want exit code %d, stderr=%q)", tc.name, err, tc.wantExit, stderr)
				}
				if tc.wantStderr != "" && !strings.Contains(stderr, tc.wantStderr) {
					t.Errorf("%s stderr = %q, want substring %q", tc.name, stderr, tc.wantStderr)
				}
			})
		}
	})

	t.Run("compatible_additive_and_internal_changes_exit_zero", func(t *testing.T) {
		scratch := initScratchAPIDiffRepo(t)
		customTmp := t.TempDir()

		// Add exported symbols in root package '.' (backward compatible), while
		// breaking exported symbols under internal/, cmd/, and tools/ which must
		// be excluded from the public root package comparison.
		writeScratchFile(t, filepath.Join(scratch, "api.go"), `package testpkg

type Config struct {
	Project  string
	Location string
}

func New() int {
	return 1
}

func NewWithLocation() string {
	return "US"
}
`)
		writeScratchFile(t, filepath.Join(scratch, "internal", "secret", "secret.go"), "package secret\n")
		writeScratchFile(t, filepath.Join(scratch, "cmd", "tool", "main.go"), "package main\n\nfunc main() {}\n")
		writeScratchFile(t, filepath.Join(scratch, "tools", "helper", "helper.go"), "package helper\n")

		env := cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+fakeBin, "TMPDIR="+customTmp)
		stdout, stderr, err := runBoundedAPIDiffCmd(t, repoRoot, env, scriptPath, "--repo", scratch, "--baseline", "v0.1.0")
		if err != nil {
			t.Fatalf("compatible additive change failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if !strings.Contains(stdout, "no incompatible exported API changes") {
			t.Errorf("expected success confirmation in stdout, got %q", stdout)
		}
		entries, readErr := os.ReadDir(customTmp)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if len(entries) != 0 {
			t.Errorf("expected trap cleanup to remove all temp dirs in %s, leftover: %v", customTmp, entries)
		}
	})

	t.Run("incompatible_exported_symbol_and_field_removal_fails_nonzero", func(t *testing.T) {
		scratch := initScratchAPIDiffRepo(t)
		customTmp := t.TempDir()

		// Remove Config.Project and New() from root package '.'.
		writeScratchFile(t, filepath.Join(scratch, "api.go"), `package testpkg

type Config struct {
	Location string
}
`)

		env := cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+fakeBin, "TMPDIR="+customTmp)
		stdout, stderr, err := runBoundedAPIDiffCmd(t, repoRoot, env, scriptPath, "--repo", scratch, "--baseline", "v0.1.0")
		if err == nil {
			t.Fatalf("incompatible exported API removal unexpectedly exited 0 (stdout=%q stderr=%q)", stdout, stderr)
		}
		if !strings.Contains(stderr, "Config.Project") || !strings.Contains(stderr, "func New") {
			t.Errorf("expected incompatible symbol report in stderr, got:\nstdout=%q\nstderr=%q", stdout, stderr)
		}
		entries, readErr := os.ReadDir(customTmp)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if len(entries) != 0 {
			t.Errorf("expected trap cleanup on failure to remove all temp dirs in %s, leftover: %v", customTmp, entries)
		}
	})

	t.Run("two_commit_annotated_tag_baseline_detects_committed_removal", func(t *testing.T) {
		repo := t.TempDir()
		writeScratchFile(t, filepath.Join(repo, "go.mod"), "module example.com/testpkg\n\ngo 1.26.0\n")
		writeScratchFile(t, filepath.Join(repo, "api.go"), `package testpkg

type Config struct {
	Project string
}

func New() int {
	return 1
}
`)
		runGitInDir(t, repo, "init", "-q")
		runGitInDir(t, repo, "add", ".")
		runGitInDir(t, repo, "commit", "-q", "-m", "baseline v0.1.0")
		// Disable tag signing so annotated tag creation does not depend on host GPG/SSH config.
		stdout, stderr, err := runBoundedAPIDiffCmd(
			t,
			repo,
			apidiffGitEnv("GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=tag.gpgsign", "GIT_CONFIG_VALUE_0=false"),
			"git", "tag", "-a", "v0.1.0", "-m", "baseline",
		)
		if err != nil {
			t.Fatalf("git tag -a failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}

		// Commit a breaking removal on commit 2 (HEAD).
		writeScratchFile(t, filepath.Join(repo, "api.go"), `package testpkg

type Config struct {
	Location string
}
`)
		runGitInDir(t, repo, "add", ".")
		runGitInDir(t, repo, "commit", "-q", "-m", "remove Config.Project and New")

		customTmp := t.TempDir()
		env := cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+fakeBin, "TMPDIR="+customTmp)

		// Comparing annotated baseline v0.1.0 against HEAD must detect the committed breaking change.
		stdout, stderr, err = runBoundedAPIDiffCmd(t, repoRoot, env, scriptPath, "--repo", repo, "--baseline", "v0.1.0")
		if err == nil {
			t.Fatalf("--baseline v0.1.0 unexpectedly exited 0 against committed removal (stdout=%q stderr=%q)", stdout, stderr)
		}
		if !strings.Contains(stderr, "Config.Project") || !strings.Contains(stderr, "func New") {
			t.Errorf("expected incompatible symbol report in stderr, got:\nstdout=%q\nstderr=%q", stdout, stderr)
		}

		// Comparing HEAD against itself must exit 0 (proving v0.1.0 actually selected commit 1).
		stdout, stderr, err = runBoundedAPIDiffCmd(t, repoRoot, env, scriptPath, "--repo", repo, "--baseline", "HEAD")
		if err != nil {
			t.Fatalf("--baseline HEAD against clean HEAD failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
	})

	t.Run("relative_apidiff_bin_and_relative_tmpdir_succeed_and_export_tmpdir", func(t *testing.T) {
		scratch := initScratchAPIDiffRepo(t)
		verifyRelativeAPIDiffAndTMPDIR(t, scriptPath, fakeBin, scratch, filepath.Dir(fakeBin))
	})

	t.Run("relative_tmpdir_through_symlinked_parent_dir_matches_canonical_path", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		scratch := initScratchAPIDiffRepo(t)
		baseDir := t.TempDir()
		realCallerDir := filepath.Join(baseDir, "private", "caller")
		if err := os.MkdirAll(realCallerDir, 0o755); err != nil {
			t.Fatal(err)
		}
		symCallerDir := filepath.Join(baseDir, "var_caller")
		if err := os.Symlink(realCallerDir, symCallerDir); err != nil {
			t.Fatal(err)
		}
		verifyRelativeAPIDiffAndTMPDIR(t, scriptPath, fakeBin, scratch, symCallerDir)
	})

	t.Run("apidiff_bin_nonzero_exit_and_empty_export_fail_closed", func(t *testing.T) {
		scratch := initScratchAPIDiffRepo(t)

		cases := []struct {
			name       string
			script     string
			wantStderr string
		}{
			{
				name: "fails_during_write_export",
				script: `#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-w" ]]; then
  exit 3
fi
exit 0
`,
			},
			{
				name: "fails_during_incompatible_check",
				script: `#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-w" ]]; then
  printf 'export\n' > "$2"
  exit 0
fi
exit 3
`,
			},
			{
				name: "empty_export_data_from_noop_binary",
				script: `#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-w" ]]; then
  : > "$2"
  exit 0
fi
exit 0
`,
				wantStderr: "empty or missing export data",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				stubBin := filepath.Join(t.TempDir(), "stub-apidiff")
				if err := os.WriteFile(stubBin, []byte(tc.script), 0o755); err != nil {
					t.Fatal(err)
				}
				env := cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+stubBin)
				stdout, stderr, err := runBoundedAPIDiffCmd(t, repoRoot, env, scriptPath, "--repo", scratch, "--baseline", "v0.1.0")
				if err == nil {
					t.Fatalf("%s unexpectedly exited 0 (stdout=%q stderr=%q)", tc.name, stdout, stderr)
				}
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 {
					t.Fatalf("%s unexpected error type %v (stderr=%q)", tc.name, err, stderr)
				}
				if tc.wantStderr != "" && !strings.Contains(stderr, tc.wantStderr) {
					t.Errorf("%s stderr = %q, want substring %q", tc.name, stderr, tc.wantStderr)
				}
			})
		}
	})

	t.Run("unset_git_dir_and_git_work_tree_ignores_poisoned_git_env", func(t *testing.T) {
		scratch := initScratchAPIDiffRepo(t)
		poisonRepo := t.TempDir()
		runGitInDir(t, poisonRepo, "init", "-q")

		env := cleanBashEnv(
			"GOPROXY=off",
			"APIDIFF_BIN="+fakeBin,
			"GIT_DIR="+filepath.Join(poisonRepo, ".git"),
			"GIT_WORK_TREE="+poisonRepo,
			"GIT_COMMON_DIR="+filepath.Join(poisonRepo, ".git"),
			"GIT_INDEX_FILE="+filepath.Join(poisonRepo, "missing-index"),
			"GIT_OBJECT_DIRECTORY="+filepath.Join(poisonRepo, "missing-objects"),
			"GIT_ALTERNATE_OBJECT_DIRECTORIES="+filepath.Join(poisonRepo, "missing-alt-objects"),
		)
		stdout, stderr, err := runBoundedAPIDiffCmd(t, repoRoot, env, scriptPath, "--repo", scratch, "--baseline", "v0.1.0")
		if err != nil {
			t.Fatalf("poisoned GIT_* variables broke check_apidiff.sh: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if !strings.Contains(stdout, "no incompatible exported API changes") {
			t.Errorf("expected success confirmation in stdout, got %q", stdout)
		}
	})

	t.Run("gowork_off_isolates_ambient_go_work", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX shell go shim test skipped on Windows")
		}
		scratch := initScratchAPIDiffRepo(t)
		shimDir := t.TempDir()
		observedGowork := filepath.Join(t.TempDir(), "observed_gowork.txt")
		fakeGoPath := filepath.Join(shimDir, "go")
		fakeGoScript := "#!/usr/bin/env bash\nset -euo pipefail\n" +
			"printf '%s\\n' \"${GOWORK:-UNSET}\" >> " + posixSingleQuote(observedGowork) + "\n" +
			"if [[ \"${GOWORK:-}\" != \"off\" ]]; then\n" +
			"  printf 'go: ambient GOWORK leaked (%s)\\n' \"${GOWORK:-UNSET}\" >&2\n" +
			"  exit 1\n" +
			"fi\n" +
			"if [[ \"${1:-}\" != \"run\" || $# -lt 3 ]]; then\n" +
			"  printf 'unexpected fake go args: %s\\n' \"$*\" >&2\n" +
			"  exit 2\n" +
			"fi\n" +
			"shift 2\n" +
			"exec " + posixSingleQuote(fakeBin) + " \"$@\"\n"
		if err := os.WriteFile(fakeGoPath, []byte(fakeGoScript), 0o755); err != nil {
			t.Fatal(err)
		}

		ambientPath := shimDir + string(os.PathListSeparator) + os.Getenv("PATH")
		env := cleanBashEnv(
			"GOPROXY=off",
			"PATH="+ambientPath,
			"GOWORK="+filepath.Join(t.TempDir(), "nonexistent.work"),
		)
		stdout, stderr, err := runBoundedAPIDiffCmd(t, repoRoot, env, scriptPath, "--repo", scratch, "--baseline", "v0.1.0")
		if err != nil {
			t.Fatalf("ambient GOWORK broke check_apidiff.sh: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if !strings.Contains(stdout, "no incompatible exported API changes") {
			t.Errorf("expected success confirmation in stdout, got %q", stdout)
		}
		rawObs, err := os.ReadFile(observedGowork)
		if err != nil {
			t.Fatalf("read observed GOWORK log: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(rawObs)), "\n")
		if len(lines) != 3 {
			t.Fatalf("expected 3 go run invocations, got %d (%q)", len(lines), lines)
		}
		for i, line := range lines {
			if line != "off" {
				t.Errorf("invocation %d GOWORK = %q, want \"off\"", i+1, line)
			}
		}
	})

	t.Run("gowork_off_isolates_apidiff_bin", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX shell APIDIFF_BIN wrapper test skipped on Windows")
		}
		scratch := initScratchAPIDiffRepo(t)
		observedGowork := filepath.Join(t.TempDir(), "observed_bin_gowork.txt")
		wrapperBin := filepath.Join(t.TempDir(), "apidiff-bin-gowork-check")
		wrapperScript := "#!/usr/bin/env bash\nset -euo pipefail\n" +
			"printf '%s\\n' \"${GOWORK:-UNSET}\" >> " + posixSingleQuote(observedGowork) + "\n" +
			"if [[ \"${GOWORK:-}\" != \"off\" ]]; then\n" +
			"  printf 'apidiff_bin: ambient GOWORK leaked (%s)\\n' \"${GOWORK:-UNSET}\" >&2\n" +
			"  exit 1\n" +
			"fi\n" +
			"exec " + posixSingleQuote(fakeBin) + " \"$@\"\n"
		if err := os.WriteFile(wrapperBin, []byte(wrapperScript), 0o755); err != nil {
			t.Fatal(err)
		}

		env := cleanBashEnv(
			"GOPROXY=off",
			"APIDIFF_BIN="+wrapperBin,
			"GOWORK="+filepath.Join(t.TempDir(), "nonexistent.work"),
		)
		stdout, stderr, err := runBoundedAPIDiffCmd(t, repoRoot, env, scriptPath, "--repo", scratch, "--baseline", "v0.1.0")
		if err != nil {
			t.Fatalf("ambient GOWORK broke APIDIFF_BIN check_apidiff.sh: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		rawObs, err := os.ReadFile(observedGowork)
		if err != nil {
			t.Fatalf("read observed GOWORK log: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(rawObs)), "\n")
		if len(lines) != 3 {
			t.Fatalf("expected 3 APIDIFF_BIN invocations, got %d (%q)", len(lines), lines)
		}
		for i, line := range lines {
			if line != "off" {
				t.Errorf("APIDIFF_BIN invocation %d GOWORK = %q, want \"off\"", i+1, line)
			}
		}
	})

	t.Run("incompat_stderr_preserved_under_errexit", func(t *testing.T) {
		scratch := initScratchAPIDiffRepo(t)
		stubBin := filepath.Join(t.TempDir(), "stub-incompat-stderr")
		stubScript := `#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-w" ]]; then
  printf 'export\n' > "$2"
  exit 0
fi
printf 'partial stdout diagnostic\n'
printf 'fatal incompat error: corrupt export\n' >&2
exit 2
`
		if err := os.WriteFile(stubBin, []byte(stubScript), 0o755); err != nil {
			t.Fatal(err)
		}
		env := cleanBashEnv("GOPROXY=off", "APIDIFF_BIN="+stubBin)
		stdout, stderr, err := runBoundedAPIDiffCmd(t, repoRoot, env, scriptPath, "--repo", scratch, "--baseline", "v0.1.0")
		if err == nil {
			t.Fatalf("expected non-zero exit on apidiff -incompatible failure (stdout=%q stderr=%q)", stdout, stderr)
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
			t.Fatalf("exit error = %v, want exit code 2 (stderr=%q)", err, stderr)
		}
		for _, want := range []string{
			"fatal incompat error: corrupt export",
			"partial stdout diagnostic",
			"ERROR: apidiff -incompatible failed with exit code 2",
		} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
	})
}
