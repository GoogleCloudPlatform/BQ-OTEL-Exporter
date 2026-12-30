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
	boundedCmdWaitTimeout   = 8 * time.Second
	boundedCmdDrainTimeout  = 2 * time.Second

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

// posixSingleQuote wraps s in POSIX single quotes so $, backticks, spaces,
// and backslashes pass literally in sh/bash scripts even when cmd.Env is
// scrubbed with cleanBashEnv. Embedded single quotes are escaped as:
//
//	'\''
func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildBoundedHelperShimBody(mode, pidFile, exe string, exitEarly bool) string {
	exitEarlyLine := ""
	if exitEarly {
		exitEarlyLine = fmt.Sprintf("export %s=1\n", boundedHelperExitEarlyEnv)
	}
	return fmt.Sprintf("#!/bin/sh\nexport %s=%s\nexport %s=%s\n%sexec %s -test.run='^TestBoundedCommandHelperProcess$'\n",
		boundedHelperModeEnv, posixSingleQuote(mode),
		boundedHelperPIDFileEnv, posixSingleQuote(pidFile),
		exitEarlyLine,
		posixSingleQuote(exe))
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

type boundedCmdResult struct {
	out []byte
	err error
}

type asyncCmdRun struct {
	ready   chan struct{}
	res     boundedCmdResult
	cancel  context.CancelFunc
	pidFile string
}

func startAsyncCmd(cmd *exec.Cmd, cancel context.CancelFunc, pidFile string) *asyncCmdRun {
	return startAsyncCmdFunc(cmd.CombinedOutput, cancel, pidFile)
}

func startAsyncCmdFunc(fn func() ([]byte, error), cancel context.CancelFunc, pidFile string) *asyncCmdRun {
	run := &asyncCmdRun{
		ready:   make(chan struct{}),
		cancel:  cancel,
		pidFile: pidFile,
	}
	go func() {
		out, err := fn()
		run.res = boundedCmdResult{out: out, err: err}
		close(run.ready)
	}()
	return run
}

func (r *asyncCmdRun) drain(timeout time.Duration) bool {
	select {
	case <-r.ready:
		return true
	default:
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-r.ready:
		return true
	case <-timer.C:
		return false
	}
}

func (r *asyncCmdRun) forceTeardown(drainTimeout time.Duration) bool {
	if r.cancel != nil {
		r.cancel()
	}
	killRecordedPID(r.pidFile)
	return r.drain(drainTimeout)
}

func (r *asyncCmdRun) fatalWithForcedTeardown(tb testing.TB, drainTimeout time.Duration, prefix string) {
	tb.Helper()
	if r.forceTeardown(drainTimeout) {
		tb.Fatalf("%s (after forced teardown: err=%v out=%q)", prefix, r.res.err, r.res.out)
		return
	}
	tb.Fatalf("%s (subprocess did not exit within %v after forced teardown)", prefix, drainTimeout)
}

func (r *asyncCmdRun) wait(tb testing.TB, timeout time.Duration, desc string) boundedCmdResult {
	tb.Helper()
	return r.waitWithDrain(tb, timeout, boundedCmdDrainTimeout, desc)
}

func (r *asyncCmdRun) waitWithDrain(tb testing.TB, timeout, drainTimeout time.Duration, desc string) boundedCmdResult {
	tb.Helper()
	select {
	case <-r.ready:
		return r.res
	default:
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-r.ready:
		return r.res
	case <-timer.C:
		r.fatalWithForcedTeardown(tb, drainTimeout, fmt.Sprintf("timed out after %v waiting for %s", timeout, desc))
		return boundedCmdResult{}
	}
}

func readRecordedPID(pidFile string) (int, bool) {
	if pidFile == "" {
		return 0, false
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func killRecordedPID(pidFile string) {
	pid, ok := readRecordedPID(pidFile)
	if !ok {
		return
	}
	if proc, err := os.FindProcess(pid); err == nil {
		_ = proc.Kill()
	}
}

func (r *asyncCmdRun) waitForRecordedPID(tb testing.TB, timeout time.Duration) int {
	tb.Helper()
	return r.waitForRecordedPIDWithDrain(tb, timeout, boundedCmdDrainTimeout)
}

func (r *asyncCmdRun) waitForRecordedPIDWithDrain(tb testing.TB, timeout, drainTimeout time.Duration) int {
	tb.Helper()
	if pid, ok := readRecordedPID(r.pidFile); ok {
		return pid
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-r.ready:
			if pid, ok := readRecordedPID(r.pidFile); ok {
				return pid
			}
			tb.Fatalf("command exited before recording background child PID in %s (err=%v out=%q)",
				r.pidFile, r.res.err, r.res.out)
			return 0
		case <-ticker.C:
			if pid, ok := readRecordedPID(r.pidFile); ok {
				return pid
			}
		case <-timer.C:
			if pid, ok := readRecordedPID(r.pidFile); ok {
				return pid
			}
			r.fatalWithForcedTeardown(tb, drainTimeout,
				fmt.Sprintf("timed out after %v waiting for background child PID file %s", timeout, r.pidFile))
			return 0
		}
	}
}

func cleanupRecordedPID(t *testing.T, pidFile string) {
	t.Helper()
	t.Cleanup(func() {
		killRecordedPID(pidFile)
	})
}

// TestBoundedCommandHelperProcess implements hermetic child/grandchild modes
// via os.Executable() so session-escape (unix.Setsid on Unix) and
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
		// Intentionally hold inherited pipes open in this child helper subprocess
		// until the parent test's WaitDelay or cleanup kill terminates it.
		time.Sleep(30 * time.Second)
		os.Exit(0)

	case "pipe_sleeper":
		if err := writeHelperPIDAtomically(pidFile, os.Getpid()); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "writeHelperPIDAtomically: %v\n", err)
			os.Exit(2)
		}
		// Intentionally sleep in this child helper subprocess to hold pipes open
		// until killed by the parent test's cleanup.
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
		if _, err := os.Stat(pidFile); err == nil {
			pidRecorded = true
		} else {
			pollDeadline := time.NewTimer(10 * time.Second)
			pollTicker := time.NewTicker(5 * time.Millisecond)
		pollLoop:
			for {
				select {
				case <-pollTicker.C:
					if _, err := os.Stat(pidFile); err == nil {
						pidRecorded = true
						break pollLoop
					}
				case <-pollDeadline.C:
					if _, err := os.Stat(pidFile); err == nil {
						pidRecorded = true
					}
					break pollLoop
				}
			}
			pollTicker.Stop()
			pollDeadline.Stop()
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
		// Intentionally stay alive in this child helper subprocess until the
		// parent test cancels the command context.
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

		run := startAsyncCmd(cmd, cancel, pidFile)

		_ = run.waitForRecordedPID(t, 10*time.Second)
		cancelAt := time.Now()
		cancel()
		res := run.wait(t, boundedCmdWaitTimeout, "WaitDelay-only command after cancel")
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

		run := startAsyncCmd(cmd, cancel, pidFile)

		// Start the clock only once pipe_sleeper has recorded its PID (the
		// spawner exits right after), so cold helper startup under -race or
		// -cover does not eat into the WaitDelay budget.
		_ = run.waitForRecordedPID(t, 10*time.Second)
		start := time.Now()
		res := run.wait(t, boundedCmdWaitTimeout, "clean-exit command with surviving pipe holder")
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

	requirePOSIXBash := func(t *testing.T) {
		t.Helper()
		if runtime.GOOS == "windows" {
			t.Skip("POSIX bash process-group checks require Unix")
		}
		if _, err := exec.LookPath("bash"); err != nil {
			t.Skipf("bash not found in PATH: %v", err)
		}
	}

	t.Run("process_group_kill_terminates_descendant_holding_pipes", func(t *testing.T) {
		requirePOSIXBash(t)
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

		run := startAsyncCmd(cmd, cancel, pidFile)

		_ = run.waitForRecordedPID(t, 10*time.Second)
		cancelAt := time.Now()
		cancel()
		res := run.wait(t, boundedCmdWaitTimeout, "process-group-killed bash command")
		teardownElapsed := time.Since(cancelAt)

		if res.err == nil {
			t.Fatalf("expected error after context cancel, got nil (elapsed %v, out=%q)", teardownElapsed, res.out)
		}
		if teardownElapsed > 3*time.Second {
			t.Fatalf("CombinedOutput waited %v after cancel (WaitDelay=10s); descendant likely survived process-group kill (err=%v, out=%q)",
				teardownElapsed, res.err, res.out)
		}
	})

	t.Run("wait_delay_bounds_pipe_when_descendant_escapes_process_group_via_setsid", func(t *testing.T) {
		requirePOSIXBash(t)
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		dir := t.TempDir()
		pidFile := filepath.Join(dir, "escaped.pid")
		cleanupRecordedPID(t, pidFile)

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		// Re-exec the test binary to call unix.Setsid() directly (portable across
		// Unix targets without requiring util-linux setsid) while keeping bash's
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

		run := startAsyncCmd(cmd, cancel, pidFile)

		escapedPID := run.waitForRecordedPID(t, 10*time.Second)
		if err := verifyEscapedSessionLeader(escapedPID); err != nil {
			run.fatalWithForcedTeardown(t, boundedCmdDrainTimeout,
				fmt.Sprintf("escaped helper did not detach into its own session before cancel: %v", err))
		}
		cancelAt := time.Now()
		cancel()
		res := run.wait(t, boundedCmdWaitTimeout, "setsid-escaped command with WaitDelay")
		teardownElapsed := time.Since(cancelAt)

		if res.err == nil {
			t.Fatalf("expected error after context cancel + WaitDelay, got nil (elapsed %v, out=%q)", teardownElapsed, res.out)
		}
		if teardownElapsed < 200*time.Millisecond {
			t.Fatalf("CombinedOutput returned in %v after cancel (< 200ms with WaitDelay=250ms); helper likely did not survive process-group kill (err=%v, out=%q)",
				teardownElapsed, res.err, res.out)
		}
		if teardownElapsed > 3*time.Second {
			t.Fatalf("CombinedOutput waited %v after cancel despite 250ms WaitDelay (err=%v, out=%q)",
				teardownElapsed, res.err, res.out)
		}
		if err := verifyEscapedSessionLeader(escapedPID); err != nil {
			t.Fatalf("escaped session-leader helper did not survive process-group kill past WaitDelay: %v", err)
		}
	})

	t.Run("newBoundedCommand_and_newBoundedBashCommand_set_wait_delay", func(t *testing.T) {
		requirePOSIXBash(t)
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

type fatalCaptureResult struct {
	fatalled bool
	msg      string
}

// startFatalCapture runs fn in a goroutine with an isolated fatalCaptureTB and
// always delivers the captured result on the returned buffered channel via
// defer, even when fn exits via tb.Fatalf / runtime.Goexit(). Use this instead
// of calling runWithFatalCapture from a non-test goroutine.
func startFatalCapture(tb testing.TB, fn func(tb testing.TB)) <-chan fatalCaptureResult {
	tb.Helper()
	capTB := &fatalCaptureTB{TB: tb}
	done := make(chan fatalCaptureResult, 1)
	go func() {
		defer func() {
			capTB.mu.Lock()
			res := fatalCaptureResult{fatalled: capTB.fatalled, msg: capTB.fatalMsg}
			capTB.mu.Unlock()
			done <- res
		}()
		fn(capTB)
	}()
	return done
}

// runWithFatalCapture must be called from the test goroutine because a timeout
// calls tb.Fatalf directly. Callers whose inner timeout meets or exceeds
// boundedCmdWaitTimeout must use runWithFatalCaptureTimeout with a strictly
// larger outer budget; callers orchestrating a background probe from the test
// goroutine must use startFatalCapture.
func runWithFatalCapture(tb testing.TB, fn func(tb testing.TB)) (fatalled bool, msg string) {
	tb.Helper()
	return runWithFatalCaptureTimeout(tb, boundedCmdWaitTimeout, fn)
}

func runWithFatalCaptureTimeout(tb testing.TB, timeout time.Duration, fn func(tb testing.TB)) (fatalled bool, msg string) {
	tb.Helper()
	done := startFatalCapture(tb, fn)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-done:
		return res.fatalled, res.msg
	case <-timer.C:
		tb.Fatalf("timed out after %v waiting for runWithFatalCapture callback", timeout)
		return false, ""
	}
}

func TestFatalCaptureHelpers(t *testing.T) {
	t.Run("startFatalCapture_delivers_Fatalf_result_on_goexit", func(t *testing.T) {
		done := startFatalCapture(t, func(tb testing.TB) {
			tb.Fatalf("captured boom %d", 42)
		})
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case res := <-done:
			if !res.fatalled || res.msg != "captured boom 42" {
				t.Fatalf("got (%v, %q), want (true, %q)", res.fatalled, res.msg, "captured boom 42")
			}
		case <-timer.C:
			t.Fatal("startFatalCapture did not deliver result after tb.Fatalf")
		}
	})

	t.Run("startFatalCapture_delivers_result_on_raw_goexit", func(t *testing.T) {
		done := startFatalCapture(t, func(_ testing.TB) {
			runtime.Goexit()
		})
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case res := <-done:
			if res.fatalled || res.msg != "" {
				t.Fatalf("got (%v, %q), want (false, \"\")", res.fatalled, res.msg)
			}
		case <-timer.C:
			t.Fatal("startFatalCapture deadlocked on runtime.Goexit")
		}
	})

	t.Run("startFatalCapture_waits_for_caller_control_without_background_timeout", func(t *testing.T) {
		release := make(chan struct{})
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}()
		done := startFatalCapture(t, func(tb testing.TB) {
			<-release
			tb.Fatalf("released after caller signal")
		})
		waitTimer := time.NewTimer(40 * time.Millisecond)
		defer waitTimer.Stop()
		select {
		case res := <-done:
			t.Fatalf("startFatalCapture returned early before release: %+v", res)
		case <-waitTimer.C:
		}
		close(release)
		drainTimer := time.NewTimer(2 * time.Second)
		defer drainTimer.Stop()
		select {
		case res := <-done:
			if !res.fatalled || res.msg != "released after caller signal" {
				t.Fatalf("got (%v, %q), want (true, %q)", res.fatalled, res.msg, "released after caller signal")
			}
		case <-drainTimer.C:
			t.Fatal("startFatalCapture did not deliver result after release")
		}
	})

	t.Run("runWithFatalCaptureTimeout_fails_on_caller_tb_when_callback_exceeds_budget", func(t *testing.T) {
		release := make(chan struct{})
		exited := make(chan struct{})
		defer func() {
			close(release)
			drainTimer := time.NewTimer(2 * time.Second)
			defer drainTimer.Stop()
			select {
			case <-exited:
			case <-drainTimer.C:
				t.Error("blocked callback did not exit after release")
			}
		}()
		outerDone := startFatalCapture(t, func(outerTB testing.TB) {
			_, _ = runWithFatalCaptureTimeout(outerTB, 25*time.Millisecond, func(_ testing.TB) {
				defer close(exited)
				<-release
			})
		})
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case res := <-outerDone:
			if !res.fatalled || !strings.Contains(res.msg, "timed out after 25ms waiting for runWithFatalCapture callback") {
				t.Fatalf("got (%v, %q), want outer timeout Fatalf", res.fatalled, res.msg)
			}
		case <-timer.C:
			t.Fatal("runWithFatalCaptureTimeout did not trigger Fatalf on caller tb")
		}
	})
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

func TestAsyncCmdRunBoundedWaits(t *testing.T) {
	t.Run("wait_returns_result_before_timeout", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		run := startAsyncCmdFunc(func() ([]byte, error) {
			return []byte("done-ok"), nil
		}, cancel, "")

		var got boundedCmdResult
		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			got = run.wait(tb, time.Second, "fast command")
		})
		if fatalled {
			t.Fatalf("unexpected Fatalf: %s", msg)
		}
		if got.err != nil || string(got.out) != "done-ok" {
			t.Fatalf("wait() = (%q, %v), want (%q, nil)", got.out, got.err, "done-ok")
		}
		if ctx.Err() != nil {
			t.Fatalf("ctx.Err() = %v, want nil on normal completion", ctx.Err())
		}
	})

	t.Run("wait_timeout_cancels_drains_and_reports_diagnostics", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		run := startAsyncCmdFunc(func() ([]byte, error) {
			<-ctx.Done()
			return []byte("partial-output"), ctx.Err()
		}, cancel, "")

		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			_ = run.waitWithDrain(tb, 20*time.Millisecond, time.Second, "stalled command")
		})
		if !fatalled {
			t.Fatal("expected Fatalf on wait timeout, got none")
		}
		for _, want := range []string{"timed out after 20ms", "stalled command", "after forced teardown", "partial-output"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("Fatalf message = %q, want substring %q", msg, want)
			}
		}
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("ctx.Err() = %v, want %v", ctx.Err(), context.Canceled)
		}
	})

	t.Run("wait_timeout_reports_undrained_subprocess", func(t *testing.T) {
		release := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		run := startAsyncCmdFunc(func() ([]byte, error) {
			<-release
			return nil, nil
		}, cancel, "")
		defer func() {
			close(release)
			if !run.drain(time.Second) {
				t.Error("test worker goroutine did not exit after release")
			}
		}()

		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			_ = run.waitWithDrain(tb, 20*time.Millisecond, 20*time.Millisecond, "wedged command")
		})
		if !fatalled {
			t.Fatal("expected Fatalf when subprocess ignores teardown, got none")
		}
		for _, want := range []string{"timed out after 20ms", "wedged command", "did not exit within 20ms after forced teardown"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("Fatalf message = %q, want substring %q", msg, want)
			}
		}
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("ctx.Err() = %v, want %v", ctx.Err(), context.Canceled)
		}
	})

	t.Run("waitForRecordedPID_fails_promptly_on_early_exit", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "missing.pid")
		_, cancel := context.WithCancel(context.Background())
		defer cancel()
		run := startAsyncCmdFunc(func() ([]byte, error) {
			return []byte("early-exit-stderr"), errors.New("exit status 2")
		}, cancel, pidFile)

		start := time.Now()
		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			_ = run.waitForRecordedPID(tb, 5*time.Second)
		})
		elapsed := time.Since(start)
		if !fatalled {
			t.Fatal("expected Fatalf when command exits before recording PID")
		}
		if elapsed > 2*time.Second {
			t.Fatalf("waitForRecordedPID waited %v after early command exit, want prompt failure", elapsed)
		}
		for _, want := range []string{"command exited before recording background child PID", "exit status 2", "early-exit-stderr"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("Fatalf message = %q, want substring %q", msg, want)
			}
		}
	})

	t.Run("waitForRecordedPID_preserves_result_when_pid_and_exit_race", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "raced.pid")
		_, cancel := context.WithCancel(context.Background())
		defer cancel()
		run := startAsyncCmdFunc(func() ([]byte, error) {
			if err := writeHelperPIDAtomically(pidFile, 42424); err != nil {
				return nil, err
			}
			return []byte("spawner-exiting-0\n"), exec.ErrWaitDelay
		}, cancel, pidFile)

		if !run.drain(time.Second) {
			t.Fatal("worker did not finish in time")
		}
		var pid int
		var res boundedCmdResult
		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			pid = run.waitForRecordedPID(tb, time.Second)
			res = run.wait(tb, time.Second, "already-completed command")
		})
		if fatalled {
			t.Fatalf("unexpected Fatalf: %s", msg)
		}
		if pid != 42424 {
			t.Fatalf("waitForRecordedPID() = %d, want 42424", pid)
		}
		if !errors.Is(res.err, exec.ErrWaitDelay) || string(res.out) != "spawner-exiting-0\n" {
			t.Fatalf("wait() = (%q, %v), want (%q, %v)", res.out, res.err, "spawner-exiting-0\n", exec.ErrWaitDelay)
		}
	})

	t.Run("waitForRecordedPID_timeout_cancels_and_drains", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "never.pid")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		run := startAsyncCmdFunc(func() ([]byte, error) {
			<-ctx.Done()
			return []byte("hung-before-pid"), ctx.Err()
		}, cancel, pidFile)

		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			_ = run.waitForRecordedPIDWithDrain(tb, 20*time.Millisecond, time.Second)
		})
		if !fatalled {
			t.Fatal("expected Fatalf on PID wait timeout, got none")
		}
		for _, want := range []string{"timed out after 20ms", "waiting for background child PID file", "after forced teardown", "hung-before-pid"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("Fatalf message = %q, want substring %q", msg, want)
			}
		}
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("ctx.Err() = %v, want %v", ctx.Err(), context.Canceled)
		}
	})

	t.Run("fatalWithForcedTeardown_reports_drained_result", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		run := startAsyncCmdFunc(func() ([]byte, error) {
			<-ctx.Done()
			return []byte("teardown-output"), ctx.Err()
		}, cancel, "")

		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			run.fatalWithForcedTeardown(tb, time.Second, "escaped helper did not detach")
		})
		if !fatalled {
			t.Fatal("expected Fatalf from fatalWithForcedTeardown, got none")
		}
		for _, want := range []string{"escaped helper did not detach", "after forced teardown", "context canceled", "teardown-output"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("Fatalf message = %q, want substring %q", msg, want)
			}
		}
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("ctx.Err() = %v, want %v", ctx.Err(), context.Canceled)
		}
	})

	t.Run("fatalWithForcedTeardown_reports_undrained_subprocess", func(t *testing.T) {
		release := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		run := startAsyncCmdFunc(func() ([]byte, error) {
			<-release
			return nil, nil
		}, cancel, "")
		defer func() {
			close(release)
			if !run.drain(time.Second) {
				t.Error("test worker goroutine did not exit after release")
			}
		}()

		fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
			run.fatalWithForcedTeardown(tb, 20*time.Millisecond, "escaped helper did not detach")
		})
		if !fatalled {
			t.Fatal("expected Fatalf when subprocess ignores forced teardown, got none")
		}
		for _, want := range []string{"escaped helper did not detach", "did not exit within 20ms after forced teardown"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("Fatalf message = %q, want substring %q", msg, want)
			}
		}
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("ctx.Err() = %v, want %v", ctx.Err(), context.Canceled)
		}
	})
}

func TestPosixSingleQuote(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	for _, tc := range []struct {
		name string
		val  string
	}{
		{name: "empty", val: ""},
		{name: "dollar_backtick_quote_space", val: `/tmp/tmp$dollar ` + "`echo pwned`" + ` 'q' space\dir`},
		{name: "double_quotes_and_glob", val: `"/path/with/*"?"[a]"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			script := fmt.Sprintf("v=%s\nprintf '%%s' \"$v\"", posixSingleQuote(tc.val))
			out, err := newBoundedCommand(ctx, "sh", "-c", script).CombinedOutput()
			if err != nil {
				failIfBoundedCommandTimedOut(ctx, t, "sh posixSingleQuote", err, out)
				t.Fatalf("sh failed: %v\n%s", err, out)
			}
			if string(out) != tc.val {
				t.Fatalf("round-trip = %q, want %q", string(out), tc.val)
			}
		})
	}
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

	var scopes []map[string]bool
	pushScope := func() {
		scopes = append(scopes, map[string]bool{})
	}
	popScope := func() {
		scopes = scopes[:len(scopes)-1]
	}
	bindIdent := func(id *ast.Ident) {
		if id == nil || id.Name == "" || id.Name == "_" || len(scopes) == 0 {
			return
		}
		scopes[len(scopes)-1][id.Name] = true
	}
	bindFieldNames := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			for _, name := range field.Names {
				bindIdent(name)
			}
		}
	}
	walkFieldTypes := func(walkFn func(ast.Node), fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			if field.Type != nil {
				walkFn(field.Type)
			}
		}
	}
	bindRecvTypeParams := func(recv *ast.FieldList) {
		if recv == nil || len(recv.List) == 0 {
			return
		}
		t := recv.List[0].Type
		if star, ok := t.(*ast.StarExpr); ok {
			t = star.X
		}
		switch idx := t.(type) {
		case *ast.IndexExpr:
			if id, ok := idx.Index.(*ast.Ident); ok {
				bindIdent(id)
			}
		case *ast.IndexListExpr:
			for _, expr := range idx.Indices {
				if id, ok := expr.(*ast.Ident); ok {
					bindIdent(id)
				}
			}
		}
	}
	isShadowed := func(name string) bool {
		for i := len(scopes) - 1; i >= 0; i-- {
			if scopes[i][name] {
				return true
			}
		}
		return false
	}

	calls := map[ast.Expr]*ast.CallExpr{}
	var walk func(ast.Node)
	walk = func(n ast.Node) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.FuncDecl:
			pushScope()
			bindRecvTypeParams(node.Recv)
			bindFieldNames(node.Type.TypeParams)
			walkFieldTypes(walk, node.Type.TypeParams)
			walkFieldTypes(walk, node.Recv)
			walkFieldTypes(walk, node.Type.Params)
			walkFieldTypes(walk, node.Type.Results)
			bindFieldNames(node.Recv)
			bindFieldNames(node.Type.Params)
			bindFieldNames(node.Type.Results)
			if node.Body != nil {
				walk(node.Body)
			}
			popScope()
		case *ast.FuncLit:
			pushScope()
			walkFieldTypes(walk, node.Type.Params)
			walkFieldTypes(walk, node.Type.Results)
			bindFieldNames(node.Type.Params)
			bindFieldNames(node.Type.Results)
			if node.Body != nil {
				walk(node.Body)
			}
			popScope()
		case *ast.BlockStmt:
			pushScope()
			for _, stmt := range node.List {
				walk(stmt)
			}
			popScope()
		case *ast.IfStmt:
			pushScope()
			if node.Init != nil {
				walk(node.Init)
			}
			walk(node.Cond)
			walk(node.Body)
			if node.Else != nil {
				walk(node.Else)
			}
			popScope()
		case *ast.ForStmt:
			pushScope()
			if node.Init != nil {
				walk(node.Init)
			}
			if node.Cond != nil {
				walk(node.Cond)
			}
			if node.Post != nil {
				walk(node.Post)
			}
			walk(node.Body)
			popScope()
		case *ast.RangeStmt:
			pushScope()
			walk(node.X)
			if node.Tok == token.DEFINE {
				if id, ok := node.Key.(*ast.Ident); ok {
					bindIdent(id)
				}
				if id, ok := node.Value.(*ast.Ident); ok {
					bindIdent(id)
				}
			} else {
				if node.Key != nil {
					walk(node.Key)
				}
				if node.Value != nil {
					walk(node.Value)
				}
			}
			walk(node.Body)
			popScope()
		case *ast.SwitchStmt:
			pushScope()
			if node.Init != nil {
				walk(node.Init)
			}
			if node.Tag != nil {
				walk(node.Tag)
			}
			if node.Body != nil {
				for _, stmt := range node.Body.List {
					cc, ok := stmt.(*ast.CaseClause)
					if !ok {
						walk(stmt)
						continue
					}
					for _, expr := range cc.List {
						walk(expr)
					}
					pushScope()
					for _, bodyStmt := range cc.Body {
						walk(bodyStmt)
					}
					popScope()
				}
			}
			popScope()
		case *ast.TypeSwitchStmt:
			pushScope()
			if node.Init != nil {
				walk(node.Init)
			}
			var guardIdent *ast.Ident
			if assign, ok := node.Assign.(*ast.AssignStmt); ok && assign.Tok == token.DEFINE {
				for _, rhs := range assign.Rhs {
					walk(rhs)
				}
				if len(assign.Lhs) == 1 {
					guardIdent, _ = assign.Lhs[0].(*ast.Ident)
				}
			} else {
				walk(node.Assign)
			}
			if node.Body != nil {
				for _, stmt := range node.Body.List {
					cc, ok := stmt.(*ast.CaseClause)
					if !ok {
						walk(stmt)
						continue
					}
					for _, expr := range cc.List {
						walk(expr)
					}
					pushScope()
					if guardIdent != nil {
						bindIdent(guardIdent)
					}
					for _, bodyStmt := range cc.Body {
						walk(bodyStmt)
					}
					popScope()
				}
			}
			popScope()
		case *ast.SelectStmt:
			if node.Body != nil {
				for _, stmt := range node.Body.List {
					cc, ok := stmt.(*ast.CommClause)
					if !ok {
						walk(stmt)
						continue
					}
					pushScope()
					if cc.Comm != nil {
						walk(cc.Comm)
					}
					for _, bodyStmt := range cc.Body {
						walk(bodyStmt)
					}
					popScope()
				}
			}
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				for _, rhs := range node.Rhs {
					walk(rhs)
				}
				for _, lhs := range node.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						bindIdent(id)
					} else {
						walk(lhs)
					}
				}
			} else {
				for _, lhs := range node.Lhs {
					walk(lhs)
				}
				for _, rhs := range node.Rhs {
					walk(rhs)
				}
			}
		case *ast.GenDecl:
			for _, s := range node.Specs {
				switch spec := s.(type) {
				case *ast.ValueSpec:
					if spec.Type != nil {
						walk(spec.Type)
					}
					for _, val := range spec.Values {
						walk(val)
					}
					for _, name := range spec.Names {
						bindIdent(name)
					}
				case *ast.TypeSpec:
					bindIdent(spec.Name)
					if spec.TypeParams != nil {
						pushScope()
						bindFieldNames(spec.TypeParams)
						walkFieldTypes(walk, spec.TypeParams)
						walk(spec.Type)
						popScope()
					} else {
						walk(spec.Type)
					}
				default:
					walk(s)
				}
			}
		case *ast.CallExpr:
			calls[ast.Unparen(node.Fun)] = node
			walk(node.Fun)
			for _, arg := range node.Args {
				walk(arg)
			}
		case *ast.SelectorExpr:
			if pkgIdent, ok := node.X.(*ast.Ident); ok &&
				execNames[pkgIdent.Name] &&
				!isShadowed(pkgIdent.Name) &&
				rawCommandConstructors[node.Sel.Name] {
				line := fset.Position(node.Pos()).Line
				call := calls[node]
				if call == nil {
					violations = append(violations, fmt.Sprintf(
						"%s:%d: raw %s.%s used as a function value; use newBoundedCommand or newBoundedBashCommand",
						filename, line, pkgIdent.Name, node.Sel.Name))
				} else {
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
			}
			walk(node.X)
		default:
			ast.Inspect(node, func(child ast.Node) bool {
				if child == nil || child == node {
					return true
				}
				walk(child)
				return false
			})
		}
	}
	walk(file)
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
func (runner) CommandContext(context.Context, string) {}
func (exec runner) methodReceiverShadow(ctx context.Context) {
	exec.Command("go")
	exec.CommandContext(ctx, "go")
	_ = exec.Command
}
func paramShadow(ctx context.Context, exec runner) {
	exec.Command("go")
	exec.CommandContext(ctx, "go")
}
func localAndControlFlowShadow(ctx context.Context, list []runner, anyVal any, ch <-chan runner) {
	_, _ = exec.LookPath("bash")
	{
		exec := runner{}
		exec.Command("go")
	}
	{
		var exec runner
		exec.CommandContext(ctx, "go")
		_ = exec.Command
	}
	if exec := (runner{}); true {
		exec.Command("go")
	}
	for _, exec := range list {
		exec.Command("go")
	}
	switch exec := anyVal.(type) {
	case runner:
		exec.Command("go")
	}
	select {
	case exec := <-ch:
		exec.Command("go")
	default:
	}
}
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

	t.Run("shadowed_import_alias_and_lexical_boundary_checks", func(t *testing.T) {
		src := []byte(`package repocheck
import (
	"context"
	runner "os/exec"
)
type fakeRunner struct{}
func (fakeRunner) Command(string) {}
func (fakeRunner) CommandContext(context.Context, string) {}

func shadowedParam(ctx context.Context, runner fakeRunner) {
	runner.Command("go")
	runner.CommandContext(ctx, "go")
}

func unshadowedBeforeAndOnRHSAndAfterInnerBlock(ctx context.Context) {
	_ = runner.Command("sh")
	{
		runner := fakeRunner{}
		runner.Command("go")
	}
	_ = runner.CommandContext(ctx, "sh")
	runner := runner.Command("git")
	_ = runner
}

func unshadowedOnVarSpecRHS() {
	var runner = runner.Command("python3")
	_ = runner
}

func unshadowedSibling() {
	_ = (runner.Command)("go")
}
`)
		got, err := findUnboundedCommandViolations("shadow_alias_test.go", src)
		if err != nil {
			t.Fatalf("findUnboundedCommandViolations: %v", err)
		}
		want := []string{
			`shadow_alias_test.go:16: raw runner.Command call (argv0 "sh"); use newBoundedCommand or newBoundedBashCommand`,
			`shadow_alias_test.go:21: raw runner.CommandContext call (argv0 "sh"); use newBoundedCommand or newBoundedBashCommand`,
			`shadow_alias_test.go:22: raw runner.Command call (argv0 "git"); use newBoundedCommand or newBoundedBashCommand`,
			`shadow_alias_test.go:27: raw runner.Command call (argv0 "python3"); use newBoundedCommand or newBoundedBashCommand`,
			`shadow_alias_test.go:32: raw runner.Command call (argv0 "go"); use newBoundedCommand or newBoundedBashCommand`,
		}
		if !slices.Equal(got, want) {
			t.Fatalf("violations = %q, want %q", got, want)
		}
	})

	repocheckDir := filepath.Join(testsupport.RepoRoot(t), "tools", "repocheck")
	entries, err := os.ReadDir(repocheckDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", repocheckDir, err)
	}

	var allViolations []string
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
		allViolations = append(allViolations, v...)
	}
	slices.Sort(allViolations)
	if len(allViolations) > 0 {
		t.Fatalf("raw os/exec subprocess construction in tools/repocheck:\n%s",
			strings.Join(allViolations, "\n"))
	}
}
