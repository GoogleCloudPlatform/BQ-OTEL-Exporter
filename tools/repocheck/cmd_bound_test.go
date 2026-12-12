// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	defaultBoundedWaitDelay = 2 * time.Second
	boundedBashWaitDelay    = defaultBoundedWaitDelay

	boundedHelperModeEnv      = "REPOCHECK_BOUNDED_HELPER_MODE"
	boundedHelperPIDFileEnv   = "REPOCHECK_BOUNDED_HELPER_PIDFILE"
	boundedHelperExitEarlyEnv = "REPOCHECK_BOUNDED_HELPER_EXIT_EARLY"
)

// newBoundedCommand builds an exec.CommandContext configured with Unix
// process-group teardown (-pid) and a bounded WaitDelay so a surviving
// descendant holding stdout/stderr pipes open cannot hang CombinedOutput.
//
// Note on clean-exit WaitDelay: WaitDelay also applies when cmd exits 0 while a
// background child still holds inherited stdout/stderr pipes open; in that case
// CombinedOutput closes the pipes after WaitDelay and returns exec.ErrWaitDelay.
func newBoundedCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	return newBoundedCommandWithWaitDelay(ctx, defaultBoundedWaitDelay, name, args...)
}

func newBoundedCommandWithWaitDelay(ctx context.Context, waitDelay time.Duration, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	configureBoundedCommand(cmd, waitDelay)
	return cmd
}

func newBoundedBashCommand(ctx context.Context, args ...string) *exec.Cmd {
	return newBoundedCommand(ctx, "bash", args...)
}

// describeBoundedCommandError formats err while naming exec.ErrWaitDelay
// explicitly whenever pipe teardown triggered WaitDelay.
func describeBoundedCommandError(err error) string {
	if err == nil {
		return "<nil>"
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		return fmt.Sprintf("%v [exec.ErrWaitDelay: child held stdout/stderr pipes open past WaitDelay]", err)
	}
	return err.Error()
}

// failIfBoundedCommandTimedOut fails tb immediately when a bounded subprocess
// hit its context deadline/cancellation or returned exec.ErrWaitDelay because a
// background descendant kept stdout/stderr pipes open. Calling this before
// returning a normal non-zero exit error prevents negative tests that only
// check err != nil from mistaking a hung command for an expected rejection.
func failIfBoundedCommandTimedOut(ctx context.Context, tb testing.TB, label string, err error, out []byte) {
	tb.Helper()
	if err == nil {
		return
	}
	if ctx != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			tb.Fatalf("%s timed out or was canceled: %v (%s): %s",
				label, ctxErr, describeBoundedCommandError(err), out)
		}
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		tb.Fatalf("%s exited while a background process held stdout/stderr pipes open (%s): %s",
			label, describeBoundedCommandError(err), out)
	}
}

func writeHelperPIDAtomically(pidFile string, pid int) error {
	tmp := pidFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, pidFile)
}

func waitForRecordedPID(tb testing.TB, pidFile string, timeout time.Duration) int {
	tb.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(pidFile)
		if err == nil {
			pid, perr := strconv.Atoi(strings.TrimSpace(string(raw)))
			if perr == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	tb.Fatalf("timed out after %v waiting for background child PID file %s", timeout, pidFile)
	return 0
}

func cleanupRecordedPID(t *testing.T, pidFile string) {
	t.Helper()
	t.Cleanup(func() {
		raw, err := os.ReadFile(pidFile)
		if err != nil {
			return
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || pid <= 0 {
			return
		}
		if proc, err := os.FindProcess(pid); err == nil {
			_ = proc.Kill()
		}
	})
}

// TestBoundedCommandHelperProcess implements hermetic child/grandchild modes
// via os.Executable() so session-escape (syscall.Setsid on macOS and Linux) and
// cross-platform WaitDelay pipe-holder tests do not depend on external binaries
// such as util-linux setsid.
func TestBoundedCommandHelperProcess(_ *testing.T) {
	mode := os.Getenv(boundedHelperModeEnv)
	if mode == "" {
		return
	}
	pidFile := os.Getenv(boundedHelperPIDFileEnv)
	switch mode {
	case "setsid_pipe_holder":
		if err := detachSessionIfSupported(); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "detachSessionIfSupported: %v\n", err)
			os.Exit(2)
		}
		if err := writeHelperPIDAtomically(pidFile, os.Getpid()); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "writeHelperPIDAtomically: %v\n", err)
			os.Exit(2)
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)

	case "pipe_sleeper":
		if err := writeHelperPIDAtomically(pidFile, os.Getpid()); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "writeHelperPIDAtomically: %v\n", err)
			os.Exit(2)
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)

	case "spawner_holding_pipe":
		exe, err := os.Executable()
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "os.Executable: %v\n", err)
			os.Exit(2)
		}
		child := exec.Command(exe, "-test.run=^TestBoundedCommandHelperProcess$")
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		child.Env = append(os.Environ(),
			boundedHelperModeEnv+"=pipe_sleeper",
			boundedHelperPIDFileEnv+"="+pidFile,
		)
		if err := child.Start(); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "child.Start: %v\n", err)
			os.Exit(2)
		}
		// Wait until pipe_sleeper has started and inherited stdout/stderr.
		pidRecorded := false
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(pidFile); err == nil {
				pidRecorded = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !pidRecorded {
			_ = child.Process.Kill()
			_, _ = fmt.Fprintf(os.Stderr, "spawner_holding_pipe: pipe_sleeper did not record its PID in %s within 10s\n", pidFile)
			os.Exit(2)
		}
		if os.Getenv(boundedHelperExitEarlyEnv) == "1" {
			_, _ = fmt.Fprintln(os.Stdout, "spawner-exiting-0")
			os.Exit(0)
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)

	default:
		_, _ = fmt.Fprintf(os.Stderr, "unknown %s=%q\n", boundedHelperModeEnv, mode)
		os.Exit(2)
	}
}

func TestBoundedBashCommandTerminatesWithBackgroundPipeHolder(t *testing.T) {
	t.Run("cross_platform_wait_delay_only_bounds_pipe_holder_on_cancel", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		dir := t.TempDir()
		pidFile := filepath.Join(dir, "waitdelay_cancel.pid")
		cleanupRecordedPID(t, pidFile)

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		// Intentionally omit Unix process-group kill (configure only WaitDelay,
		// matching cmd_bound_other_test.go on Windows) to prove WaitDelay alone
		// bounds CombinedOutput on every OS when a grandchild holds the pipes.
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestBoundedCommandHelperProcess$")
		cmd.WaitDelay = 200 * time.Millisecond
		cmd.Env = append(os.Environ(),
			boundedHelperModeEnv+"=spawner_holding_pipe",
			boundedHelperPIDFileEnv+"="+pidFile,
			boundedHelperExitEarlyEnv+"=0",
		)

		type cmdResult struct {
			out []byte
			err error
		}
		done := make(chan cmdResult, 1)
		go func() {
			out, err := cmd.CombinedOutput()
			done <- cmdResult{out: out, err: err}
		}()

		_ = waitForRecordedPID(t, pidFile, 10*time.Second)
		cancelAt := time.Now()
		cancel()
		res := <-done
		teardownElapsed := time.Since(cancelAt)

		if res.err == nil {
			t.Fatalf("expected error after context cancellation + WaitDelay, got nil (out=%q)", res.out)
		}
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("ctx.Err() = %v, want %v", ctx.Err(), context.Canceled)
		}
		if teardownElapsed > 3*time.Second {
			t.Fatalf("CombinedOutput waited %v after cancel despite 200ms WaitDelay", teardownElapsed)
		}
	})

	t.Run("cross_platform_clean_exit_with_surviving_pipe_holder_returns_ErrWaitDelay", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		dir := t.TempDir()
		pidFile := filepath.Join(dir, "waitdelay_clean_exit.pid")
		cleanupRecordedPID(t, pidFile)

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		cmd := newBoundedCommandWithWaitDelay(ctx, 200*time.Millisecond, exe, "-test.run=^TestBoundedCommandHelperProcess$")
		cmd.Env = append(os.Environ(),
			boundedHelperModeEnv+"=spawner_holding_pipe",
			boundedHelperPIDFileEnv+"="+pidFile,
			boundedHelperExitEarlyEnv+"=1",
		)

		type cmdResult struct {
			out []byte
			err error
		}
		done := make(chan cmdResult, 1)
		go func() {
			out, err := cmd.CombinedOutput()
			done <- cmdResult{out: out, err: err}
		}()

		// Start the clock only once pipe_sleeper has recorded its PID (the
		// spawner exits right after), so cold helper startup under -race or
		// -cover does not eat into the WaitDelay budget.
		_ = waitForRecordedPID(t, pidFile, 10*time.Second)
		start := time.Now()
		res := <-done
		elapsed := time.Since(start)
		out, runErr := res.out, res.err

		if !errors.Is(runErr, exec.ErrWaitDelay) {
			t.Fatalf("CombinedOutput err = %v, want errors.Is(_, exec.ErrWaitDelay) (out=%q)", runErr, out)
		}
		if desc := describeBoundedCommandError(runErr); !strings.Contains(desc, "exec.ErrWaitDelay") {
			t.Fatalf("describeBoundedCommandError(%v) = %q, want exec.ErrWaitDelay annotation", runErr, desc)
		}
		if elapsed > 5*time.Second {
			t.Fatalf("clean-exit WaitDelay took %v, expected prompt return after 200ms WaitDelay", elapsed)
		}
	})

	if runtime.GOOS == "windows" {
		return
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found in PATH")
	}

	t.Run("process_group_kill_terminates_descendant_holding_pipes", func(t *testing.T) {
		dir := t.TempDir()
		pidFile := filepath.Join(dir, "child.pid")
		cleanupRecordedPID(t, pidFile)

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		script := `sleep 30 &
child=$!
printf '%s\n' "$child" > "$PIDFILE.tmp"
mv "$PIDFILE.tmp" "$PIDFILE"
wait "$child"`
		// Build through newBoundedBashCommand so removing configureBoundedCommand
		// from newBoundedCommand breaks this test directly. Override WaitDelay to
		// 10s so fast completion (<3s) proves -pid process-group SIGKILL killed
		// the sleeper rather than waiting for WaitDelay.
		cmd := newBoundedBashCommand(ctx, "--noprofile", "--norc", "-c", script)
		cmd.WaitDelay = 10 * time.Second
		cmd.Env = cleanBashEnv("PIDFILE=" + pidFile)

		done := make(chan error, 1)
		go func() {
			_, err := cmd.CombinedOutput()
			done <- err
		}()

		_ = waitForRecordedPID(t, pidFile, 10*time.Second)
		cancelAt := time.Now()
		cancel()
		err := <-done
		teardownElapsed := time.Since(cancelAt)

		if err == nil {
			t.Fatalf("expected error after context cancel, got nil (elapsed %v)", teardownElapsed)
		}
		if teardownElapsed > 3*time.Second {
			t.Fatalf("CombinedOutput waited %v after cancel (WaitDelay=10s); descendant likely survived process-group kill",
				teardownElapsed)
		}
	})

	t.Run("wait_delay_bounds_pipe_when_descendant_escapes_process_group_via_setsid", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		dir := t.TempDir()
		pidFile := filepath.Join(dir, "escaped.pid")
		cleanupRecordedPID(t, pidFile)

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		// Re-exec the test binary to call syscall.Setsid() directly (portable across
		// Linux and macOS without requiring util-linux setsid) while keeping bash's
		// stdout/stderr pipes inherited.
		script := `"$HELPER_EXE" -test.run='^TestBoundedCommandHelperProcess$' &
sleep 30`
		// Build through newBoundedCommandWithWaitDelay instead of assigning
		// cmd.WaitDelay by hand, so dropping configureBoundedCommand from the
		// helper fails this subtest.
		cmd := newBoundedCommandWithWaitDelay(ctx, 250*time.Millisecond, "bash", "--noprofile", "--norc", "-c", script)
		if cmd.WaitDelay != 250*time.Millisecond {
			t.Fatalf("cmd.WaitDelay = %v, want 250ms from newBoundedCommandWithWaitDelay", cmd.WaitDelay)
		}
		cmd.Env = cleanBashEnv(
			"HELPER_EXE="+exe,
			boundedHelperModeEnv+"=setsid_pipe_holder",
			boundedHelperPIDFileEnv+"="+pidFile,
		)

		done := make(chan error, 1)
		go func() {
			_, err := cmd.CombinedOutput()
			done <- err
		}()

		_ = waitForRecordedPID(t, pidFile, 10*time.Second)
		cancelAt := time.Now()
		cancel()
		runErr := <-done
		teardownElapsed := time.Since(cancelAt)

		if runErr == nil {
			t.Fatalf("expected error after context cancel + WaitDelay, got nil (elapsed %v)", teardownElapsed)
		}
		if teardownElapsed > 3*time.Second {
			t.Fatalf("CombinedOutput waited %v after cancel despite 250ms WaitDelay", teardownElapsed)
		}
	})

	t.Run("newBoundedCommand_and_newBoundedBashCommand_set_wait_delay", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := newBoundedBashCommand(ctx, "--noprofile", "--norc", "-c", "echo ok")
		if cmd.WaitDelay != boundedBashWaitDelay {
			t.Fatalf("cmd.WaitDelay = %v, want %v", cmd.WaitDelay, boundedBashWaitDelay)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("echo ok failed: %v (%s)", err, out)
		}
		if got := strings.TrimSpace(string(out)); got != "ok" {
			t.Fatalf("output = %q, want %q", got, "ok")
		}
	})
}

type fatalCaptureTB struct {
	testing.TB
	mu       sync.Mutex
	fatalMsg string
	fatalled bool
}

func (f *fatalCaptureTB) Helper() {}

func (f *fatalCaptureTB) Fatalf(format string, args ...any) {
	f.mu.Lock()
	f.fatalled = true
	f.fatalMsg = fmt.Sprintf(format, args...)
	f.mu.Unlock()
	runtime.Goexit()
}

func runWithFatalCapture(t *testing.T, fn func(tb testing.TB)) (fatalled bool, msg string) {
	t.Helper()
	capTB := &fatalCaptureTB{TB: t}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		fn(capTB)
	}()
	wg.Wait()
	capTB.mu.Lock()
	defer capTB.mu.Unlock()
	return capTB.fatalled, capTB.fatalMsg
}

func TestFailIfBoundedCommandTimedOutDistinguishesTimeoutFromRejection(t *testing.T) {
	t.Run("deadline_exceeded_triggers_Fatalf", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			failIfBoundedCommandTimedOut(ctx, tb, "SBOM script", context.DeadlineExceeded, []byte("partial"))
		})
		if !fatalled || !strings.Contains(msg, "SBOM script timed out or was canceled") {
			t.Fatalf("fatalled=%v msg=%q, want Fatalf on context termination", fatalled, msg)
		}
	})

	t.Run("ErrWaitDelay_triggers_Fatalf_naming_ErrWaitDelay", func(t *testing.T) {
		ctx := context.Background()
		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			failIfBoundedCommandTimedOut(ctx, tb, "workflow bash script", exec.ErrWaitDelay, []byte("out"))
		})
		if !fatalled || !strings.Contains(msg, "exec.ErrWaitDelay") {
			t.Fatalf("fatalled=%v msg=%q, want Fatalf naming exec.ErrWaitDelay", fatalled, msg)
		}
	})

	t.Run("ordinary_non_zero_exit_does_not_Fatalf", func(t *testing.T) {
		ctx := context.Background()
		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			failIfBoundedCommandTimedOut(ctx, tb, "verify_ref script", errors.New("exit status 1"), []byte("rejected"))
		})
		if fatalled {
			t.Fatalf("ordinary rejection unexpectedly triggered Fatalf: %s", msg)
		}
	})
}

// deferredSliceBUnboundedRunnerFiles lists the tools/repocheck files that still
// build raw os/exec commands and are therefore exempt from
// TestRepocheckRunnersUseBoundedCommand. contrib_verify_workflow_test.go stays
// exempt while the pending Issue #360 change edits it. The test fails once an
// exempt file no longer builds any raw command, so an exemption cannot outlive
// the file's migration to newBoundedCommand.
var deferredSliceBUnboundedRunnerFiles = map[string]bool{
	"contrib_verify_workflow_test.go": true,
}

// rawCommandConstructors are the os/exec functions that create a subprocess.
// Repocheck runners must reach them only through newBoundedCommand,
// newBoundedCommandWithWaitDelay or newBoundedBashCommand.
var rawCommandConstructors = map[string]bool{
	"Command":        true,
	"CommandContext": true,
}

// findUnboundedCommandViolations scans a Go source file in tools/repocheck for
// raw os/exec subprocess construction, whatever name the file imports os/exec
// under (exec, an alias such as osexec, or a dot import):
//  1. Any exec.CommandContext(...) call: context-bounded subprocesses must
//     route through newBoundedCommand / newBoundedBashCommand so process
//     groups and WaitDelay are configured consistently.
//  2. Any exec.Command(...) call, whether argv0 is a literal program (bash,
//     sh, git, python3, terraform, go, awk, ...) or a variable such as a
//     resolved binary path: it has no deadline, no process-group teardown and
//     no WaitDelay.
//  3. exec.Command or exec.CommandContext used as a function value, which
//     would hide the calls above behind a local name.
//  4. A dot import of os/exec, which would make those calls unqualified.
func findUnboundedCommandViolations(filename string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, err
	}
	var violations []string
	execNames := map[string]bool{}
	for _, imp := range file.Imports {
		if path, err := strconv.Unquote(imp.Path.Value); err != nil || path != "os/exec" {
			continue
		}
		switch {
		case imp.Name == nil:
			execNames["exec"] = true
		case imp.Name.Name == ".":
			violations = append(violations, fmt.Sprintf(
				"%s:%d: dot import of os/exec hides raw Command/CommandContext calls; import os/exec by name and use newBoundedCommand or newBoundedBashCommand",
				filename, fset.Position(imp.Pos()).Line))
		case imp.Name.Name != "_":
			execNames[imp.Name.Name] = true
		}
	}

	calls := map[ast.Expr]*ast.CallExpr{}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			// ast.Inspect visits a call before its Fun, so the selector case
			// below already knows whether a constructor is being called.
			calls[node.Fun] = node
		case *ast.SelectorExpr:
			pkgIdent, ok := node.X.(*ast.Ident)
			if !ok || !execNames[pkgIdent.Name] || !rawCommandConstructors[node.Sel.Name] {
				return true
			}
			line := fset.Position(node.Pos()).Line
			call := calls[node]
			if call == nil {
				violations = append(violations, fmt.Sprintf(
					"%s:%d: raw %s.%s used as a function value; use newBoundedCommand or newBoundedBashCommand",
					filename, line, pkgIdent.Name, node.Sel.Name))
				return true
			}
			argv0Idx := 0
			if node.Sel.Name == "CommandContext" {
				argv0Idx = 1
			}
			argv0 := "<missing>"
			if len(call.Args) > argv0Idx {
				argv0 = types.ExprString(call.Args[argv0Idx])
			}
			violations = append(violations, fmt.Sprintf(
				"%s:%d: raw %s.%s call (argv0 %s); use newBoundedCommand or newBoundedBashCommand",
				filename, line, pkgIdent.Name, node.Sel.Name, argv0))
		}
		return true
	})
	return violations, nil
}

func TestRepocheckRunnersUseBoundedCommand(t *testing.T) {
	t.Run("negative_mutations_flagged_by_AST_scanner", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
			want int
		}{
			{
				name: "literal_and_variable_programs_and_function_values",
				src: `package repocheck
import (
	"context"
	"os/exec"
)
func bad(ctx context.Context, bin string) {
	_ = exec.CommandContext(ctx, "bash", "-c", "echo hi")
	_ = exec.CommandContext(ctx, "git", "status")
	_ = exec.Command("sh", "-c", "echo hi")
	_ = exec.Command("/bin/bash", "-c", "echo hi")
	_ = exec.Command("git", "init")
	_ = exec.Command(bin, "--version")
	_ = exec.Command("python3", "-c", "pass")
	_ = exec.Command("terraform", "version")
	_ = exec.Command("go", "env")
	run := exec.Command
	_ = run
}
`,
				want: 10,
			},
			{
				name: "aliased_os_exec_import",
				src: `package repocheck
import (
	"context"
	osexec "os/exec"
)
func bad(ctx context.Context, tfBin string) {
	_ = osexec.Command(tfBin, "console")
	_ = osexec.CommandContext(ctx, "go", "env")
}
`,
				want: 2,
			},
			{
				name: "dot_os_exec_import",
				src: `package repocheck
import . "os/exec"
func bad() { _ = Command("bash", "-c", "echo hi") }
`,
				want: 1,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := findUnboundedCommandViolations("synthetic_test.go", []byte(tc.src))
				if err != nil {
					t.Fatalf("findUnboundedCommandViolations: %v", err)
				}
				if len(got) != tc.want {
					t.Fatalf("violations = %d (%v), want %d", len(got), got, tc.want)
				}
			})
		}
	})

	t.Run("bounded_helpers_and_other_os_exec_uses_not_flagged", func(t *testing.T) {
		src := []byte(`package repocheck
import (
	"context"
	"errors"
	"os/exec"
)
type runner struct{}
func (runner) Command(string) {}
func good(ctx context.Context, err error) {
	_, _ = exec.LookPath("bash")
	var exitErr *exec.ExitError
	_ = errors.As(err, &exitErr)
	_ = errors.Is(err, exec.ErrWaitDelay)
	runner{}.Command("bash")
	_ = newBoundedCommand(ctx, "bash")
	_ = newBoundedBashCommand(ctx, "-c", "true")
}
`)
		got, err := findUnboundedCommandViolations("synthetic_test.go", src)
		if err != nil {
			t.Fatalf("findUnboundedCommandViolations: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("violations = %v, want none", got)
		}
	})

	repocheckDir := filepath.Join(testsupport.RepoRoot(t), "tools", "repocheck")
	entries, err := os.ReadDir(repocheckDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", repocheckDir, err)
	}

	var allViolations []string
	for name := range deferredSliceBUnboundedRunnerFiles {
		if _, err := os.Stat(filepath.Join(repocheckDir, name)); err != nil {
			allViolations = append(allViolations, fmt.Sprintf(
				"%s: listed in deferredSliceBUnboundedRunnerFiles but cannot be read: %v", name, err))
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		// cmd_bound_test.go implements newBoundedCommand itself, houses the
		// explicit WaitDelay-only unit test that omits process-group teardown,
		// and starts the pipe-holding helper grandchild with a raw command.
		if name == "cmd_bound_test.go" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(repocheckDir, name))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		v, err := findUnboundedCommandViolations(name, raw)
		if err != nil {
			t.Fatalf("parsing %s: %v", name, err)
		}
		if deferredSliceBUnboundedRunnerFiles[name] {
			if len(v) == 0 {
				allViolations = append(allViolations, fmt.Sprintf(
					"%s: builds no raw os/exec commands any more; remove it from deferredSliceBUnboundedRunnerFiles", name))
			}
			continue
		}
		allViolations = append(allViolations, v...)
	}
	slices.Sort(allViolations)
	if len(allViolations) > 0 {
		t.Fatalf("raw os/exec subprocess construction in tools/repocheck:\n%s",
			strings.Join(allViolations, "\n"))
	}
}
