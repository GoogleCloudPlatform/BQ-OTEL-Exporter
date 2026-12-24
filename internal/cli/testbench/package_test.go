// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv("GO_WANT_FAKE_COLLECTOR"); mode != "" {
		runFakeCollectorHelperMain(mode)
		return
	}
	// Unit builds clear the ambient Google auth settings; integration builds
	// keep them for the live tests. See testenv_unit_test.go and
	// testenv_integration_test.go.
	prepareTestEnvironment()
	options := []goleak.Option{
		goleak.IgnoreTopFunction("go.opencensus.io/stats/view.(*worker).start"),
		goleak.IgnoreAnyFunction("cloud.google.com/go/bigquery/storage/managedwriter.(*connection).getStream.func1"),
	}
	goleak.VerifyTestMain(m, append(options, environmentGoleakOptions()...)...)
}

func awaitTestbenchSignal(t *testing.T, ch <-chan struct{}, timeout time.Duration, desc string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out after %s waiting for %s", timeout, desc)
	}
}

func drainTestbenchSignal(t *testing.T, ch <-chan struct{}, timeout time.Duration, desc string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Errorf("timed out after %s waiting for %s", timeout, desc)
	}
}

func assertTestbenchSignalStaysOpen(t *testing.T, ch <-chan struct{}, window time.Duration, failMsg string) {
	t.Helper()
	timer := time.NewTimer(window)
	defer timer.Stop()
	select {
	case <-ch:
		t.Fatal(failMsg)
	case <-timer.C:
	}
}

func awaitTestbenchValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, desc string) T {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatalf("channel closed without value while waiting for %s", desc)
		}
		return v
	case <-timer.C:
		var zero T
		t.Fatalf("timed out after %s waiting for %s", timeout, desc)
		return zero
	}
}

func awaitSubprocessDone(t *testing.T, cmd *exec.Cmd, cancel context.CancelFunc, doneCh <-chan struct{}, timeout time.Duration, desc string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-doneCh:
		return
	case <-timer.C:
		if cancel != nil {
			cancel()
		}
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		drainTimer := time.NewTimer(2 * time.Second)
		defer drainTimer.Stop()
		select {
		case <-doneCh:
		case <-drainTimer.C:
		}
		t.Fatalf("timed out after %s waiting for %s", timeout, desc)
	}
}
