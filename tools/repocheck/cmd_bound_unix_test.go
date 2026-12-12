// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package repocheck

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// configureBoundedCommand isolates cmd in its own process group so context
// cancellation terminates the entire process tree (-pid) rather than only the
// top-level shell, and sets a bounded WaitDelay so any surviving descendant
// holding stdout/stderr pipes open cannot hang CombinedOutput past the deadline.
func configureBoundedCommand(cmd *exec.Cmd, waitDelay time.Duration) {
	if waitDelay <= 0 {
		waitDelay = boundedBashWaitDelay
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil || cmd.Process.Pid <= 0 {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = waitDelay
}
