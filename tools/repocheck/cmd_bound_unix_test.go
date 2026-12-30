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

	"golang.org/x/sys/unix"
)

// configureBoundedCommand isolates cmd in its own process group so context
// cancellation terminates the entire process tree (-pid) rather than only the
// top-level process, and sets a bounded WaitDelay so any surviving descendant
// holding stdout/stderr pipes open cannot hang CombinedOutput past the deadline.
//
// WaitDelay also applies after a clean exit: if the top-level process exits 0
// while a background child still holds inherited stdout/stderr pipes open,
// CombinedOutput closes the pipes after WaitDelay and returns exec.ErrWaitDelay
// (failing closed while leaving the un-reaped background child running).
func configureBoundedCommand(cmd *exec.Cmd, waitDelay time.Duration) {
	if waitDelay <= 0 {
		waitDelay = defaultBoundedWaitDelay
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

func detachSessionIfSupported() error {
	_, err := unix.Setsid()
	return err
}
