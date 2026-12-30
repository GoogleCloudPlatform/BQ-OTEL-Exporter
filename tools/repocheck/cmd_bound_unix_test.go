// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package repocheck

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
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
	sid, err := unix.Setsid()
	if err != nil {
		return err
	}
	pid := os.Getpid()
	if sid != pid {
		return fmt.Errorf("unix.Setsid() returned sid %d, want pid %d", sid, pid)
	}
	// Self-verify session and process-group leadership inside the detached
	// helper: same-session Getsid(0)/Getpgid(0) never return EPERM on strict
	// POSIX.1-2008 kernels (AIX, Solaris/illumos, OpenBSD).
	gotSID, err := unix.Getsid(0)
	if err != nil {
		return fmt.Errorf("unix.Getsid(0): %w", err)
	}
	if gotSID != pid {
		return fmt.Errorf("detached helper unix.Getsid(0) = %d, want pid %d", gotSID, pid)
	}
	gotPGID, err := unix.Getpgid(0)
	if err != nil {
		return fmt.Errorf("unix.Getpgid(0): %w", err)
	}
	if gotPGID != pid {
		return fmt.Errorf("detached helper unix.Getpgid(0) = %d, want pid %d", gotPGID, pid)
	}
	return nil
}

func verifyEscapedSessionLeader(pid int) error {
	return verifyEscapedSessionLeaderWith(
		pid,
		func(p int) error { return unix.Kill(p, 0) },
		unix.Getsid,
		unix.Getpgid,
	)
}

func verifyEscapedSessionLeaderWith(
	pid int,
	killAlive func(int) error,
	getsid func(int) (int, error),
	getpgid func(int) (int, error),
) error {
	if pid <= 0 {
		return fmt.Errorf("escaped helper pid = %d, want > 0", pid)
	}
	if err := killAlive(pid); err != nil {
		return fmt.Errorf("escaped helper pid %d is not alive: %w", pid, err)
	}

	verifyCrossSessionEPERM := func(op string, err error) error {
		parentSID, pErr := getsid(0)
		if pErr != nil {
			return fmt.Errorf("%s(%d) returned EPERM and parent getsid(0) failed: %w (orig: %w)", op, pid, pErr, err)
		}
		if parentSID <= 0 || parentSID == pid {
			return fmt.Errorf("%s(%d) returned EPERM with invalid parent sid %d: %w", op, pid, parentSID, err)
		}
		return nil
	}

	sid, err := getsid(pid)
	if err != nil {
		// Under POSIX.1-2008 (AIX, Solaris/illumos, OpenBSD), getsid(pid) returns
		// EPERM when pid is in a different session from the caller, which only
		// happens after unix.Setsid() succeeded. Same-session processes (no-op
		// Setsid or Setpgid(0, 0)-only) return parentSID != pid instead of EPERM.
		if errors.Is(err, unix.EPERM) {
			return verifyCrossSessionEPERM("unix.Getsid", err)
		}
		return fmt.Errorf("unix.Getsid(%d): %w", pid, err)
	}
	if sid != pid {
		return fmt.Errorf("escaped helper pid %d has sid %d, want session leader (sid == pid)", pid, sid)
	}

	pgid, err := getpgid(pid)
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			return verifyCrossSessionEPERM("unix.Getpgid", err)
		}
		return fmt.Errorf("unix.Getpgid(%d): %w", pid, err)
	}
	if pgid != pid {
		return fmt.Errorf("escaped helper pid %d has pgid %d, want process-group leader (pgid == pid)", pid, pgid)
	}
	return nil
}

func TestVerifyEscapedSessionLeaderWith(t *testing.T) {
	t.Parallel()

	const (
		childPID  = 4242
		parentSID = 1001
	)

	okKill := func(int) error { return nil }
	okGetpgid := func(p int) (int, error) {
		if p == childPID {
			return childPID, nil
		}
		return 0, unix.ESRCH
	}

	cases := []struct {
		name       string
		pid        int
		killAlive  func(int) error
		getsid     func(int) (int, error)
		getpgid    func(int) (int, error)
		wantErr    bool
		wantErrIs  error
		wantSubstr string
	}{
		{
			name:       "non_positive_pid_rejected",
			pid:        0,
			killAlive:  okKill,
			getsid:     func(int) (int, error) { return childPID, nil },
			getpgid:    okGetpgid,
			wantErr:    true,
			wantSubstr: "want > 0",
		},
		{
			name:      "happy_path_sid_and_pgid_match_pid",
			pid:       childPID,
			killAlive: okKill,
			getsid: func(p int) (int, error) {
				if p == childPID {
					return childPID, nil
				}
				return parentSID, nil
			},
			getpgid: okGetpgid,
		},
		{
			name:      "getsid_eperm_with_distinct_parent_sid_accepted",
			pid:       childPID,
			killAlive: okKill,
			getsid: func(p int) (int, error) {
				if p == 0 {
					return parentSID, nil
				}
				return 0, unix.EPERM
			},
			getpgid: func(int) (int, error) {
				return 0, errors.New("getpgid should not be called after getsid EPERM")
			},
		},
		{
			name:      "getsid_eperm_with_parent_getsid_error_rejected",
			pid:       childPID,
			killAlive: okKill,
			getsid: func(p int) (int, error) {
				if p == 0 {
					return 0, unix.ESRCH
				}
				return 0, unix.EPERM
			},
			getpgid:    okGetpgid,
			wantErr:    true,
			wantErrIs:  unix.ESRCH,
			wantSubstr: "parent getsid(0) failed",
		},
		{
			name:      "getsid_eperm_with_zero_parent_sid_rejected",
			pid:       childPID,
			killAlive: okKill,
			getsid: func(p int) (int, error) {
				if p == 0 {
					return 0, nil
				}
				return 0, unix.EPERM
			},
			getpgid:    okGetpgid,
			wantErr:    true,
			wantErrIs:  unix.EPERM,
			wantSubstr: "invalid parent sid",
		},
		{
			name:      "getsid_eperm_with_negative_parent_sid_rejected",
			pid:       childPID,
			killAlive: okKill,
			getsid: func(p int) (int, error) {
				if p == 0 {
					return -1, nil
				}
				return 0, unix.EPERM
			},
			getpgid:    okGetpgid,
			wantErr:    true,
			wantErrIs:  unix.EPERM,
			wantSubstr: "invalid parent sid",
		},
		{
			name:      "getsid_eperm_with_parent_sid_equal_pid_rejected",
			pid:       childPID,
			killAlive: okKill,
			getsid: func(p int) (int, error) {
				if p == 0 {
					return childPID, nil
				}
				return 0, unix.EPERM
			},
			getpgid:    okGetpgid,
			wantErr:    true,
			wantErrIs:  unix.EPERM,
			wantSubstr: "invalid parent sid",
		},
		{
			name:      "getpgid_eperm_after_sid_match_with_distinct_parent_sid_accepted",
			pid:       childPID,
			killAlive: okKill,
			getsid: func(p int) (int, error) {
				if p == 0 {
					return parentSID, nil
				}
				return childPID, nil
			},
			getpgid: func(int) (int, error) { return 0, unix.EPERM },
		},
		{
			name:      "getpgid_eperm_with_zero_parent_sid_rejected",
			pid:       childPID,
			killAlive: okKill,
			getsid: func(p int) (int, error) {
				if p == 0 {
					return 0, nil
				}
				return childPID, nil
			},
			getpgid:    func(int) (int, error) { return 0, unix.EPERM },
			wantErr:    true,
			wantErrIs:  unix.EPERM,
			wantSubstr: "invalid parent sid",
		},
		{
			name:      "getpgid_eperm_with_parent_getsid_error_rejected",
			pid:       childPID,
			killAlive: okKill,
			getsid: func(p int) (int, error) {
				if p == 0 {
					return 0, unix.ESRCH
				}
				return childPID, nil
			},
			getpgid:    func(int) (int, error) { return 0, unix.EPERM },
			wantErr:    true,
			wantErrIs:  unix.ESRCH,
			wantSubstr: "parent getsid(0) failed",
		},
		{
			name:       "kill_esrch_rejected",
			pid:        childPID,
			killAlive:  func(int) error { return unix.ESRCH },
			getsid:     func(int) (int, error) { return childPID, nil },
			getpgid:    okGetpgid,
			wantErr:    true,
			wantErrIs:  unix.ESRCH,
			wantSubstr: "is not alive",
		},
		{
			name:      "getsid_esrch_rejected",
			pid:       childPID,
			killAlive: okKill,
			getsid: func(p int) (int, error) {
				if p == 0 {
					return parentSID, nil
				}
				return 0, unix.ESRCH
			},
			getpgid:    okGetpgid,
			wantErr:    true,
			wantErrIs:  unix.ESRCH,
			wantSubstr: "unix.Getsid",
		},
		{
			name:      "getpgid_esrch_rejected",
			pid:       childPID,
			killAlive: okKill,
			getsid: func(p int) (int, error) {
				if p == 0 {
					return parentSID, nil
				}
				return childPID, nil
			},
			getpgid:    func(int) (int, error) { return 0, unix.ESRCH },
			wantErr:    true,
			wantErrIs:  unix.ESRCH,
			wantSubstr: "unix.Getpgid",
		},
		{
			name:       "same_session_sid_mismatch_rejected",
			pid:        childPID,
			killAlive:  okKill,
			getsid:     func(int) (int, error) { return parentSID, nil },
			getpgid:    okGetpgid,
			wantErr:    true,
			wantSubstr: "want session leader",
		},
		{
			name:       "pgid_mismatch_rejected",
			pid:        childPID,
			killAlive:  okKill,
			getsid:     func(int) (int, error) { return childPID, nil },
			getpgid:    func(int) (int, error) { return parentSID, nil },
			wantErr:    true,
			wantSubstr: "want process-group leader",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := verifyEscapedSessionLeaderWith(tc.pid, tc.killAlive, tc.getsid, tc.getpgid)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("verifyEscapedSessionLeaderWith() = nil, want error containing %q", tc.wantSubstr)
				}
				if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
					t.Fatalf("verifyEscapedSessionLeaderWith() err = %v, want errors.Is(_, %v)", err, tc.wantErrIs)
				}
				if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Fatalf("verifyEscapedSessionLeaderWith() err = %q, want substring %q", err.Error(), tc.wantSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("verifyEscapedSessionLeaderWith() unexpected error: %v", err)
			}
		})
	}
}
