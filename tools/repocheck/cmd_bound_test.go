// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const boundedBashWaitDelay = 2 * time.Second

func newBoundedBashCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "bash", args...)
	configureBoundedCommand(cmd, boundedBashWaitDelay)
	return cmd
}

func TestBoundedBashCommandTerminatesWithBackgroundPipeHolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX bash process-group test requires a Unix host")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found in PATH")
	}

	cleanupRecordedPID := func(t *testing.T, pidFile string) {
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

	t.Run("process_group_kill_terminates_descendant_holding_pipes", func(t *testing.T) {
		dir := t.TempDir()
		pidFile := filepath.Join(dir, "child.pid")
		cleanupRecordedPID(t, pidFile)

		// Give WaitDelay a large value (10s) so this subtest proves process-group
		// teardown kills the background sleeper immediately rather than waiting
		// for WaitDelay or the 30s sleep to expire.
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		script := `sleep 30 &
echo $! > "$PIDFILE"
wait`
		cmd := exec.CommandContext(ctx, "bash", "--noprofile", "--norc", "-c", script)
		cmd.Env = cleanBashEnv("PIDFILE=" + pidFile)
		configureBoundedCommand(cmd, 10*time.Second)

		start := time.Now()
		_, err := cmd.CombinedOutput()
		elapsed := time.Since(start)

		if err == nil {
			t.Fatalf("expected error after context deadline, got nil (elapsed %v)", elapsed)
		}
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("ctx.Err() = %v, want %v", ctx.Err(), context.DeadlineExceeded)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("CombinedOutput waited %v past 200ms deadline; descendant likely survived process-group kill", elapsed)
		}
	})

	t.Run("wait_delay_bounds_pipe_when_descendant_escapes_process_group", func(t *testing.T) {
		if _, err := exec.LookPath("setsid"); err != nil {
			t.Skip("setsid not found in PATH")
		}
		dir := t.TempDir()
		pidFile := filepath.Join(dir, "escaped.pid")
		cleanupRecordedPID(t, pidFile)

		// Spawn a background sleeper in a new session (outside bash's process
		// group) while keeping stdout/stderr pipes open. Even though -pid kill
		// cannot reach the detached session, WaitDelay must bound CombinedOutput.
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		script := `setsid sleep 30 &
echo $! > "$PIDFILE"
sleep 30`
		cmd := exec.CommandContext(ctx, "bash", "--noprofile", "--norc", "-c", script)
		cmd.Env = cleanBashEnv("PIDFILE=" + pidFile)
		configureBoundedCommand(cmd, 250*time.Millisecond)

		start := time.Now()
		_, err := cmd.CombinedOutput()
		elapsed := time.Since(start)

		if err == nil {
			t.Fatalf("expected error after context deadline + WaitDelay, got nil (elapsed %v)", elapsed)
		}
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("ctx.Err() = %v, want %v", ctx.Err(), context.DeadlineExceeded)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("CombinedOutput waited %v despite 200ms deadline + 250ms WaitDelay", elapsed)
		}
	})

	t.Run("newBoundedBashCommand_sets_wait_delay", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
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
