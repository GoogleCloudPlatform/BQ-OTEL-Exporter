// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package repocheck

import (
	"os/exec"
	"time"
)

// configureBoundedCommand bounds WaitDelay on non-Unix platforms so a
// descendant holding stdout/stderr pipes open cannot hang CombinedOutput past
// the context deadline (or past a clean parent exit, which fails closed with
// exec.ErrWaitDelay once WaitDelay elapses).
func configureBoundedCommand(cmd *exec.Cmd, waitDelay time.Duration) {
	if waitDelay <= 0 {
		waitDelay = defaultBoundedWaitDelay
	}
	cmd.WaitDelay = waitDelay
}

func detachSessionIfSupported() error {
	return nil
}

func verifyEscapedSessionLeader(int) error {
	return nil
}
