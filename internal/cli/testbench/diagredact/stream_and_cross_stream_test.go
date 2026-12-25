// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

const diagredactStreamWaitTimeout = 10 * time.Second

func waitDiagRedactStreamWaitGroupDone(wg *sync.WaitGroup, timeout time.Duration) (bool, <-chan struct{}) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true, done
	case <-timer.C:
		return false, done
	}
}

func waitDiagRedactStreamWaitGroup(wg *sync.WaitGroup, timeout time.Duration) bool {
	ok, _ := waitDiagRedactStreamWaitGroupDone(wg, timeout)
	return ok
}

func awaitDiagRedactStreamWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	if !waitDiagRedactStreamWaitGroup(wg, timeout) {
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func drainDiagRedactStreamWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	if !waitDiagRedactStreamWaitGroup(wg, timeout) {
		t.Errorf("cleanup: timed out after %v waiting for %s", timeout, what)
	}
}

func TestWaitDiagRedactStreamWaitGroup(t *testing.T) {
	t.Parallel()

	t.Run("completes_before_timeout", func(t *testing.T) {
		t.Parallel()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
		}()
		awaitDiagRedactStreamWaitGroup(t, &wg, diagredactStreamWaitTimeout, "completing worker")
	})

	t.Run("times_out_when_blocked", func(t *testing.T) {
		t.Parallel()
		var wg sync.WaitGroup
		wg.Add(1)
		ok, done := waitDiagRedactStreamWaitGroupDone(&wg, 20*time.Millisecond)
		wg.Done()
		timer := time.NewTimer(diagredactStreamWaitTimeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			t.Fatal("wait helper goroutine did not exit after wg.Done")
		}
		if ok {
			t.Fatal("waitDiagRedactStreamWaitGroupDone returned true for blocked WaitGroup, want false")
		}
	})
}

func TestOverlongBearerPeriodicCycleSkipLookaheadGuard(t *testing.T) {
	t.Parallel()
	pad := strings.Repeat("p", collectorMaxPendingDiagLineBytes+256)
	cases := []struct {
		name            string
		payload         string
		forbidden       []string
		preservedDirect []string
		preservedStream []string
	}{
		{
			name:            "comma_bearer_200_folded_next_line",
			payload:         pad + " " + strings.Repeat(",Bearer", 200) + "\n  SECRET_TOK_12345678\nlevel=info ok=1\n",
			forbidden:       []string{"SECRET_TOK_12345678"},
			preservedDirect: []string{"[REDACTED]", "level=info ok=1"},
			preservedStream: []string{"[overlong diagnostic line omitted]", "[REDACTED]", "level=info ok=1"},
		},
		{
			name:            "semicolon_bearer_100_inline_and_folded_line2",
			payload:         pad + " " + strings.Repeat(";Bearer", 100) + " SECRET_TOK_12345678\n  FOLDED_LINE2_SECRET\nlevel=info ok=1\n",
			forbidden:       []string{"SECRET_TOK_12345678", "FOLDED_LINE2_SECRET"},
			preservedDirect: []string{"[REDACTED]", "level=info ok=1"},
			preservedStream: []string{"[overlong diagnostic line omitted]", "[REDACTED]", "level=info ok=1"},
		},
		{
			name:            "auth_semicolon_bearer_100_indented_next_line",
			payload:         pad + " Authorization: " + strings.Repeat(";Bearer", 100) + "\n  INDENTED_NEXT_LINE_TOK_12345\nlevel=info ok=1\n",
			forbidden:       []string{"INDENTED_NEXT_LINE_TOK_12345"},
			preservedDirect: []string{"[REDACTED]", "level=info ok=1"},
			preservedStream: []string{"[overlong diagnostic line omitted]", "[REDACTED]", "level=info ok=1"},
		},
		{
			name:            "bearer_backslash_100_escaped_nl_and_folded_continuation",
			payload:         pad + " " + strings.Repeat(`Bearer\`, 100) + "nSECRET_BEARER_TOKEN_12345\n  FOLDED_CONTINUATION_SECRET\nlevel=info ok=1\n",
			forbidden:       []string{"SECRET_BEARER_TOKEN_12345", "FOLDED_CONTINUATION_SECRET"},
			preservedDirect: []string{"[REDACTED]", "level=info ok=1"},
			preservedStream: []string{"[overlong diagnostic line omitted]", "[REDACTED]", "level=info ok=1"},
		},
		{
			name:            "auth_bearer_backslash_100_escaped_tab_next_line",
			payload:         pad + " Authorization: " + strings.Repeat(`Bearer\`, 100) + "t\n  NEXT_LINE_PENDING_BEARER_SECRET\nlevel=info ok=1\n",
			forbidden:       []string{"NEXT_LINE_PENDING_BEARER_SECRET"},
			preservedDirect: []string{"[REDACTED]", "level=info ok=1"},
			preservedStream: []string{"[overlong diagnostic line omitted]", "[REDACTED]", "level=info ok=1"},
		},
		{
			name:            "space_bearer_120_next_line_secret",
			payload:         pad + " " + strings.Repeat(" Bearer", 120) + "\n  SPACE_BEARER_NEXT_LINE_SECRET\nlevel=info ok=1\n",
			forbidden:       []string{"SPACE_BEARER_NEXT_LINE_SECRET"},
			preservedDirect: []string{"[REDACTED]", "level=info ok=1"},
			preservedStream: []string{"[overlong diagnostic line omitted]", "[REDACTED]", "level=info ok=1"},
		},
		{
			name:            "periodic_dashes_trailing_into_pem_marker",
			payload:         pad + " " + strings.Repeat("a-----", 120) + "BEGIN PRIVATE KEY-----\nMIIE_PERIODIC_PEM_SECRET\n-----END PRIVATE KEY-----\nlevel=info ok=1\n",
			forbidden:       []string{"MIIE_PERIODIC_PEM_SECRET"},
			preservedDirect: []string{"[REDACTED]", "level=info ok=1"},
			preservedStream: []string{"[overlong diagnostic line omitted]", "level=info ok=1"},
		},
		{
			name:            "periodic_x_backslash_trailing_into_escaped_nl_bearer",
			payload:         pad + " " + strings.Repeat(`x\`, 300) + "nBearer \n  TRAILING_BS_FOLDED_SECRET_99\nlevel=info ok=1\n",
			forbidden:       []string{"TRAILING_BS_FOLDED_SECRET_99"},
			preservedDirect: []string{"[REDACTED]", "level=info ok=1"},
			preservedStream: []string{"[overlong diagnostic line omitted]", "[REDACTED]", "level=info ok=1"},
		},
	}

	steps := []int{0, 1, 7, 4096}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			direct := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil)
			for _, bad := range tc.forbidden {
				if strings.Contains(direct, bad) {
					t.Fatalf("direct leaked %q:\n%s", bad, direct[max(0, len(direct)-400):])
				}
			}
			for _, keep := range tc.preservedDirect {
				if !strings.Contains(direct, keep) {
					t.Fatalf("direct missing %q:\n%s", keep, direct[max(0, len(direct)-400):])
				}
			}
			for _, step := range diagParityChunkSteps(len(tc.payload), steps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, tc.payload, step)
				got := buf.String()
				for _, bad := range tc.forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("stream(step=%d) leaked %q:\n%s", step, bad, got[max(0, len(got)-400):])
					}
				}
				for _, keep := range tc.preservedStream {
					if !strings.Contains(got, keep) {
						t.Fatalf("stream(step=%d) missing %q:\n%s", step, keep, got[max(0, len(got)-400):])
					}
				}
			}
		})
	}
}

func TestRepeatedPeriodRunLen(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		in     string
		period int
		want   int
	}{
		{name: "period_zero", in: "aaaaaaaa", period: 0, want: 0},
		{name: "period_one", in: "aaaaaaaa", period: 1, want: 0},
		{name: "shorter_than_four_copies", in: "ababab", period: 2, want: 0},
		{name: "two_copies_with_trailing_bytes", in: "ababxxxx", period: 2, want: 0},
		{name: "three_copies_with_trailing_bytes", in: "abababxx", period: 2, want: 0},
		{name: "exact_four_copies", in: "abababab", period: 2, want: 8},
		{name: "five_copies", in: "ababababab", period: 2, want: 10},
		{name: "six_copies_plus_mismatch", in: "ababababababxx", period: 2, want: 12},
		{name: "period3_three_copies", in: strings.Repeat("abc", 3) + "xyz", period: 3, want: 0},
		{name: "period3_four_copies_plus_partial", in: strings.Repeat("abc", 4) + "ab", period: 3, want: 12},
		{name: "period4_hundred_copies_plus_partial", in: strings.Repeat("abcd", 100) + "abxx", period: 4, want: 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := repeatedPeriodRunLen([]byte(tc.in), tc.period); got != tc.want {
				t.Errorf("repeatedPeriodRunLen(%q, %d) = %d, want %d", tc.in, tc.period, got, tc.want)
			}
			if got := repeatedStringPeriodRunLen(tc.in, tc.period); got != tc.want {
				t.Errorf("repeatedStringPeriodRunLen(%q, %d) = %d, want %d", tc.in, tc.period, got, tc.want)
			}
		})
	}
}

func TestSeparateStdoutStderrDiagBuffersCrossStreamPartialSecretNeverSplices(t *testing.T) {
	t.Parallel()
	const secret = "super-secret-token-12345"
	stdoutDiag := &BoundedDiagBuffer{}
	stderrDiag := &BoundedDiagBuffer{}
	stdoutDiag.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secret)
	stderrDiag.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secret)
	diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

	if _, err := stdoutDiag.Write([]byte("Authorization: Bearer ")); err != nil {
		t.Fatalf("stdoutDiag.Write(prefix) = %v, want nil", err)
	}
	if _, err := stderrDiag.Write([]byte("unrelated stderr line\n")); err != nil {
		t.Fatalf("stderrDiag.Write(line) = %v, want nil", err)
	}
	if _, err := stdoutDiag.Write([]byte(secret + "\n")); err != nil {
		t.Fatalf("stdoutDiag.Write(secret) = %v, want nil", err)
	}
	if _, err := stdoutDiag.Write([]byte("tail_no_nl_stdout ")); err != nil {
		t.Fatalf("stdoutDiag.Write(tail) = %v, want nil", err)
	}
	if _, err := stderrDiag.Write([]byte("tail_no_nl_stderr " + secret)); err != nil {
		t.Fatalf("stderrDiag.Write(tail secret) = %v, want nil", err)
	}

	got := diag.String()
	if strings.Contains(got, secret) {
		t.Fatalf("CombinedCollectorDiag.String() leaked secret %q in %q", secret, got)
	}
	if !strings.Contains(got, "unrelated stderr line") {
		t.Fatalf("CombinedCollectorDiag.String() = %q, want substring %q", got, "unrelated stderr line")
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("CombinedCollectorDiag.String() = %q, want redacted Bearer token", got)
	}
	if !strings.Contains(got, "tail_no_nl_stdout\n") || !strings.Contains(got, "\ntail_no_nl_stderr [REDACTED]") {
		t.Fatalf("CombinedCollectorDiag.String() = %q, want non-newline partial tails separated across streams", got)
	}
}

func TestSeparateStdoutStderrDiagBuffersInterleavedStderrPreservesMultilineBearerRedaction(t *testing.T) {
	t.Parallel()
	const dynToken = "ya29." + "dynamic_adc_access_token_9876543210_secret"
	stdoutDiag := &BoundedDiagBuffer{}
	stderrDiag := &BoundedDiagBuffer{}
	stdoutDiag.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
	stderrDiag.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
	diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

	if _, err := stdoutDiag.Write([]byte("Authorization: Bearer\n")); err != nil {
		t.Fatalf("stdoutDiag.Write(bearer header) = %v, want nil", err)
	}
	if _, err := stderrDiag.Write([]byte("stderr info line between bearer header and token\n")); err != nil {
		t.Fatalf("stderrDiag.Write(interleaved) = %v, want nil", err)
	}
	if _, err := stdoutDiag.Write([]byte(dynToken + "\n")); err != nil {
		t.Fatalf("stdoutDiag.Write(dynToken) = %v, want nil", err)
	}

	got := diag.String()
	if strings.Contains(got, dynToken) {
		t.Fatalf("CombinedCollectorDiag.String() leaked folded Bearer token %q in %q", dynToken, got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("CombinedCollectorDiag.String() = %q, want [REDACTED] for folded Bearer token", got)
	}
	if !strings.Contains(got, "stderr info line between bearer header and token") {
		t.Fatalf("CombinedCollectorDiag.String() = %q, want interleaved stderr line preserved", got)
	}
}

func TestSeparateStdoutStderrDiagBuffersOverlongChunkedPEMRedactedWithoutSeamDuplication(t *testing.T) {
	t.Parallel()
	const (
		seamCanary = "SEAM_CANARY_88421"
		keyCanary  = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk_RAW_PRIVATE_KEY_LEAK_CANARY"
	)
	stdoutDiag := &BoundedDiagBuffer{}
	stderrDiag := &BoundedDiagBuffer{}
	stdoutDiag.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
	stderrDiag.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
	diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

	var overlong strings.Builder
	overlong.WriteString(strings.Repeat("A", collectorMaxPendingDiagLineBytes-len(seamCanary)-128))
	overlong.WriteString(seamCanary)
	overlong.WriteString(strings.Repeat("B", 128+16*1024))
	overlong.WriteString("-----BEGIN PRIVATE KEY-----")
	overlong.WriteString(strings.Repeat("C", 16*1024))
	overlong.WriteByte('\n')

	raw := []byte(overlong.String())
	const pipeChunk = 32 * 1024
	for off := 0; off < len(raw); off += pipeChunk {
		end := min(off+pipeChunk, len(raw))
		if _, err := stdoutDiag.Write(raw[off:end]); err != nil {
			t.Fatalf("stdoutDiag.Write(chunk[%d:%d]) = %v, want nil", off, end, err)
		}
	}
	if _, err := stdoutDiag.Write([]byte(keyCanary + "\n-----END PRIVATE KEY-----\n")); err != nil {
		t.Fatalf("stdoutDiag.Write(keyCanary) = %v, want nil", err)
	}

	got := diag.String()
	if strings.Contains(got, keyCanary) {
		t.Fatalf("CombinedCollectorDiag.String() leaked PEM key body %q in %q", keyCanary, got)
	}
	if !strings.Contains(got, "[REDACTED_PRIVATE_KEY]") {
		t.Fatalf("CombinedCollectorDiag.String() = %q, want [REDACTED_PRIVATE_KEY]", got)
	}
	if cnt := strings.Count(got, seamCanary); cnt > 1 {
		t.Fatalf("strings.Count(got, %q) = %d, want <= 1 (no seam duplication)", seamCanary, cnt)
	}
}

func TestSeparateStdoutStderrDiagBuffersCombinedBudgetPrioritizesStderrOverNoisyStdout(t *testing.T) {
	t.Parallel()
	stdoutDiag := &BoundedDiagBuffer{}
	stderrDiag := &BoundedDiagBuffer{}
	diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

	noisyLine := strings.Repeat("stdout-noise-", 10) + "\n"
	for i := 0; i < 600; i++ {
		_, _ = stdoutDiag.Write([]byte(noisyLine))
	}
	const fatalLine = "Error: fatal stderr line"
	if _, err := stderrDiag.Write([]byte(fatalLine + "\n")); err != nil {
		t.Fatalf("stderrDiag.Write(fatalLine) = %v, want nil", err)
	}

	got := diag.String()
	if len(got) > collectorMaxDiagBytes {
		t.Fatalf("len(CombinedCollectorDiag.String()) = %d, want <= %d", len(got), collectorMaxDiagBytes)
	}
	wantSuffix := "\n" + collectorDiagTruncatedMarker + "\n" + fatalLine
	if !strings.HasSuffix(got, wantSuffix) {
		t.Fatalf("CombinedCollectorDiag.String() tail = %q, want suffix %q", got[max(0, len(got)-80):], wantSuffix)
	}
}

func TestTruncateDiagToBudget(t *testing.T) {
	t.Parallel()
	exactCases := []struct {
		name   string
		in     string
		budget int
		want   string
	}{
		{name: "zero_budget", in: "abc", budget: 0, want: ""},
		{name: "empty_input", in: "", budget: 10, want: ""},
		{name: "fits_within_budget", in: "aaaaa\u20ac", budget: 8, want: "aaaaa\u20ac"},
		{name: "three_byte_rune_split_at_lead", in: "aaaaa\u20ac", budget: 6, want: "aaaaa"},
		{name: "three_byte_rune_split_at_second_cont", in: "aaaaa\u20ac", budget: 7, want: "aaaaa"},
		{name: "three_byte_rune_exact_with_trailing", in: "aaaaa\u20acz", budget: 8, want: "aaaaa\u20ac"},
		{name: "two_byte_rune_split_after_budget_4", in: "aaaaa\u00f0", budget: 6, want: "aaaaa"},
		{name: "four_byte_rune_split_at_cont_3", in: "aaaaa\U0001f600", budget: 8, want: "aaaaa"},
		{name: "newline_boundary_truncation", in: "first line\nsecond line\n", budget: 15, want: "first line\n"},
		{name: "newline_boundary_drops_partial_utf8_tail", in: "alpha\nbeta\u20ac\n", budget: 11, want: "alpha\n"},
		{name: "exact_fit_second_line_at_newline_boundary", in: "first\nsecond\n", budget: 12, want: "first\nsecond"},
	}
	for _, tc := range exactCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := truncateDiagToBudget(tc.in, tc.budget)
			if got != tc.want {
				t.Fatalf("truncateDiagToBudget(%q, %d) = %q, want %q", tc.in, tc.budget, got, tc.want)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("truncateDiagToBudget(%q, %d) produced invalid UTF-8: % x", tc.in, tc.budget, got)
			}
		})
	}

	sweepInputs := []struct {
		name string
		s    string
	}{
		{name: "two_byte_runes", s: "aaaaa\u00f0\u00f0bc"},
		{name: "three_byte_runes", s: "aaaaa\u20ac\u20acbc"},
		{name: "four_byte_runes", s: "aaaaa\U0001f600\U0001f600bc"},
		{name: "leading_four_byte_rune", s: "\U0001f600\U0001f600abc"},
	}
	for _, sw := range sweepInputs {
		t.Run("valid_utf8_sweep_"+sw.name, func(t *testing.T) {
			t.Parallel()
			for budget := 0; budget <= len(sw.s)+1; budget++ {
				got := truncateDiagToBudget(sw.s, budget)
				if len(got) > budget {
					t.Fatalf("budget=%d: len(%q)=%d > budget", budget, got, len(got))
				}
				if !utf8.ValidString(got) {
					t.Fatalf("budget=%d: invalid UTF-8 % x", budget, got)
				}
				if !strings.HasPrefix(sw.s, got) {
					t.Fatalf("budget=%d: %q is not a prefix of %q", budget, got, sw.s)
				}
			}
		})
	}
}

func TestFormatCombinedCollectorDiagPreservesMarkerAndDropsTinyStdoutFragment(t *testing.T) {
	t.Parallel()

	t.Run("preserves_truncation_marker_when_stderr_alone_overflows_budget", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		line := strings.Repeat("e", 63) + "\n"
		for i := 0; i < 1023; i++ {
			_, _ = stderrDiag.Write([]byte(line))
		}
		_, _ = stderrDiag.Write([]byte(strings.Repeat("f", 50) + "\n"))
		_, _ = stderrDiag.Write([]byte(strings.Repeat("g", 60) + "\n"))
		if rawLen := len(stderrDiag.String()); rawLen <= collectorMaxDiagBytes {
			t.Fatalf("precondition: len(stderrDiag.String()) = %d, want > %d", rawLen, collectorMaxDiagBytes)
		}
		got := diag.String()
		if len(got) > collectorMaxDiagBytes {
			t.Fatalf("len(diag.String()) = %d, want <= %d", len(got), collectorMaxDiagBytes)
		}
		if !strings.HasSuffix(got, collectorDiagTruncatedMarker) {
			t.Fatalf("diag.String() tail = %q, want suffix %q", got[max(0, len(got)-80):], collectorDiagTruncatedMarker)
		}
	})

	t.Run("preserves_truncation_marker_when_stderr_overflows_with_nonempty_stdout", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		_, _ = stdoutDiag.Write([]byte("stdout line before stderr overflow\n"))
		line := strings.Repeat("e", 63) + "\n"
		for i := 0; i < 1023; i++ {
			_, _ = stderrDiag.Write([]byte(line))
		}
		_, _ = stderrDiag.Write([]byte(strings.Repeat("f", 50) + "\n"))
		_, _ = stderrDiag.Write([]byte(strings.Repeat("g", 60) + "\n"))
		if rawLen := len(stderrDiag.String()); rawLen <= collectorMaxDiagBytes {
			t.Fatalf("precondition: len(stderrDiag.String()) = %d, want > %d", rawLen, collectorMaxDiagBytes)
		}
		got := diag.String()
		if len(got) > collectorMaxDiagBytes {
			t.Fatalf("len(diag.String()) = %d, want <= %d", len(got), collectorMaxDiagBytes)
		}
		if !strings.HasSuffix(got, collectorDiagTruncatedMarker) {
			t.Fatalf("diag.String() tail = %q, want suffix %q", got[max(0, len(got)-80):], collectorDiagTruncatedMarker)
		}
	})

	t.Run("preserves_truncation_marker_when_stdout_alone_overflows_budget", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		line := strings.Repeat("o", 63) + "\n"
		for i := 0; i < 1023; i++ {
			_, _ = stdoutDiag.Write([]byte(line))
		}
		_, _ = stdoutDiag.Write([]byte(strings.Repeat("p", 50) + "\n"))
		_, _ = stdoutDiag.Write([]byte(strings.Repeat("q", 60) + "\n"))
		if rawLen := len(stdoutDiag.String()); rawLen <= collectorMaxDiagBytes {
			t.Fatalf("precondition: len(stdoutDiag.String()) = %d, want > %d", rawLen, collectorMaxDiagBytes)
		}
		got := diag.String()
		if len(got) > collectorMaxDiagBytes {
			t.Fatalf("len(diag.String()) = %d, want <= %d", len(got), collectorMaxDiagBytes)
		}
		if !strings.HasSuffix(got, collectorDiagTruncatedMarker) {
			t.Fatalf("diag.String() tail = %q, want suffix %q", got[max(0, len(got)-80):], collectorDiagTruncatedMarker)
		}
	})

	t.Run("newline_free_stderr_overflow_preserves_marker", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		_, _ = stderrDiag.Write([]byte(strings.Repeat("e", 65530) + "\n" + strings.Repeat("f", 100)))
		if rawLen := len(stderrDiag.String()); rawLen <= collectorMaxDiagBytes {
			t.Fatalf("precondition: len(stderrDiag.String()) = %d, want > %d", rawLen, collectorMaxDiagBytes)
		}
		got := diag.String()
		if len(got) > collectorMaxDiagBytes {
			t.Fatalf("len(diag.String()) = %d, want <= %d", len(got), collectorMaxDiagBytes)
		}
		if !strings.HasSuffix(got, collectorDiagTruncatedMarker) {
			t.Fatalf("diag.String() tail = %q, want suffix %q", got[max(0, len(got)-80):], collectorDiagTruncatedMarker)
		}
	})

	t.Run("drops_tiny_partial_stdout_fragment_at_sub_64_body_budget", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		_, _ = stdoutDiag.Write([]byte("STDOUT_PARTIAL_" + strings.Repeat("x", 500) + "\n"))

		const stderrTail = "STDERR_TAIL_MUST_STAY"
		pad := strings.Repeat("s", collectorMaxDiagBytes-25-40-len(stderrTail)-1)
		_, _ = stderrDiag.Write([]byte(pad + "\n" + stderrTail + "\n"))
		errStr := stderrDiag.String()
		if len(errStr) != collectorMaxDiagBytes-25-40 {
			t.Fatalf("precondition: len(stderrDiag.String()) = %d, want %d", len(errStr), collectorMaxDiagBytes-25-40)
		}

		got := diag.String()
		want := collectorDiagTruncatedMarker + "\n" + errStr
		if got != want {
			t.Fatalf("len(got)=%d want=%d, prefix=%q", len(got), len(want), got[:min(80, len(got))])
		}
		if strings.Contains(got, "STDOUT_PARTIAL_") {
			t.Fatalf("diag.String() kept tiny stdout fragment: %q", got[:min(80, len(got))])
		}
	})

	t.Run("drops_stdout_when_body_budget_nonpositive", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		_, _ = stdoutDiag.Write([]byte("STDOUT_DROPPED_" + strings.Repeat("x", 500) + "\n"))

		const stderrTail = "STDERR_TAIL_MUST_STAY"
		pad := strings.Repeat("s", collectorMaxDiagBytes-16-len(stderrTail)-1)
		_, _ = stderrDiag.Write([]byte(pad + "\n" + stderrTail + "\n"))
		errStr := stderrDiag.String()

		got := diag.String()
		if got != errStr {
			t.Fatalf("len(got)=%d want=%d, prefix=%q", len(got), len(errStr), got[:min(80, len(got))])
		}
		if strings.Contains(got, "STDOUT_DROPPED_") {
			t.Fatalf("diag.String() kept stdout when bodyBudget <= 0: %q", got[:min(80, len(got))])
		}
	})

	t.Run("keeps_complete_short_stdout_line_when_body_budget_is_40", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		_, _ = stdoutDiag.Write([]byte("ok\n" + strings.Repeat("y", 500) + "\n"))

		const stderrTail = "STDERR_TAIL_MUST_STAY"
		pad := strings.Repeat("s", collectorMaxDiagBytes-25-40-len(stderrTail)-1)
		_, _ = stderrDiag.Write([]byte(pad + "\n" + stderrTail + "\n"))
		errStr := stderrDiag.String()

		got := diag.String()
		want := "ok\n" + collectorDiagTruncatedMarker + "\n" + errStr
		if got != want {
			t.Fatalf("len(got)=%d want=%d, prefix=%q", len(got), len(want), got[:min(80, len(got))])
		}
	})

	t.Run("places_marker_between_streams_when_noisy_stdout_truncated", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		noisyLine := strings.Repeat("stdout-noise-", 10) + "x\n"
		for range 600 {
			_, _ = stdoutDiag.Write([]byte(noisyLine))
		}
		const stderrLine = "Error: single fatal stderr line"
		_, _ = stderrDiag.Write([]byte(stderrLine + "\n"))

		got := diag.String()
		if len(got) > collectorMaxDiagBytes {
			t.Fatalf("len(diag.String()) = %d, want <= %d", len(got), collectorMaxDiagBytes)
		}
		wantSuffix := "\n" + collectorDiagTruncatedMarker + "\n" + stderrLine
		if !strings.HasSuffix(got, wantSuffix) {
			t.Fatalf("diag.String() tail = %q, want suffix %q", got[max(0, len(got)-80):], wantSuffix)
		}
	})

	t.Run("exact_fit_concatenates_without_truncation_or_marker", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		outPayload := strings.Repeat("o", 64535)
		errPayload := strings.Repeat("e", 1000)
		_, _ = stdoutDiag.Write([]byte(outPayload))
		_, _ = stderrDiag.Write([]byte(errPayload))

		got := diag.String()
		want := outPayload + "\n" + errPayload
		if len(want) != collectorMaxDiagBytes {
			t.Fatalf("precondition: len(want) = %d, want %d", len(want), collectorMaxDiagBytes)
		}
		if got != want {
			t.Fatalf("len(got)=%d want=%d, containsMarker=%v", len(got), len(want), strings.Contains(got, collectorDiagTruncatedMarker))
		}
	})

	t.Run("exact_fit_minus_separator_truncates_instead_of_overflowing", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		outPayload := strings.Repeat("o", 64536)
		errPayload := strings.Repeat("e", 1000)
		_, _ = stdoutDiag.Write([]byte(outPayload))
		_, _ = stderrDiag.Write([]byte(errPayload))

		got := diag.String()
		if len(got) > collectorMaxDiagBytes {
			t.Fatalf("len(diag.String()) = %d, want <= %d", len(got), collectorMaxDiagBytes)
		}
		if !strings.Contains(got, collectorDiagTruncatedMarker) {
			t.Fatalf("diag.String() missing %q when separator pushes combined size over budget", collectorDiagTruncatedMarker)
		}
	})

	t.Run("newline_free_stdout_truncates_with_marker_before_stderr", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		_, _ = stdoutDiag.Write([]byte(strings.Repeat("x", 60000)))
		errPayload := strings.Repeat("e", 10000)
		_, _ = stderrDiag.Write([]byte(errPayload))

		got := diag.String()
		if len(got) > collectorMaxDiagBytes {
			t.Fatalf("len(diag.String()) = %d, want <= %d", len(got), collectorMaxDiagBytes)
		}
		if !strings.HasPrefix(got, strings.Repeat("x", minCombinedStdoutFragmentBytes)) {
			t.Fatalf("diag.String() dropped substantial newline-free stdout prefix")
		}
		wantSuffix := "\n" + collectorDiagTruncatedMarker + "\n" + errPayload
		if !strings.HasSuffix(got, wantSuffix) {
			t.Fatalf("diag.String() missing marker+stderr suffix")
		}
	})

	t.Run("preserves_overlong_pem_omitted_marker_within_budget", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		line := strings.Repeat("x", 63) + "\n"
		for range 1023 {
			_, _ = stderrDiag.Write([]byte(line))
		}
		_, _ = stderrDiag.Write([]byte("1234567\n"))
		_, _ = stderrDiag.Write([]byte("-----BEGIN PRIVATE KEY-----" + strings.Repeat("K", collectorMaxPendingDiagLineBytes)))

		if rawLen := len(stderrDiag.String()); rawLen <= collectorMaxDiagBytes {
			t.Fatalf("precondition: len(stderrDiag.String()) = %d, want > %d", rawLen, collectorMaxDiagBytes)
		}
		got := diag.String()
		if len(got) > collectorMaxDiagBytes {
			t.Fatalf("len(diag.String()) = %d, want <= %d", len(got), collectorMaxDiagBytes)
		}
		if !strings.HasSuffix(got, collectorDiagOverlongPEMOmittedMarker) {
			t.Fatalf("diag.String() tail = %q, want suffix %q", got[max(0, len(got)-90):], collectorDiagOverlongPEMOmittedMarker)
		}
		if strings.Contains(got, "KKKK") {
			t.Fatalf("diag.String() leaked overlong PEM body")
		}
	})

	t.Run("preserves_overlong_non_pem_omitted_marker_within_budget", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		line := strings.Repeat("y", 63) + "\n"
		for range 1023 {
			_, _ = stderrDiag.Write([]byte(line))
		}
		_, _ = stderrDiag.Write([]byte(strings.Repeat("z", 37) + "\n"))
		_, _ = stderrDiag.Write([]byte(strings.Repeat("K", collectorMaxPendingDiagLineBytes+1)))

		if rawLen := len(stderrDiag.String()); rawLen <= collectorMaxDiagBytes {
			t.Fatalf("precondition: len(stderrDiag.String()) = %d, want > %d", rawLen, collectorMaxDiagBytes)
		}
		got := diag.String()
		if len(got) > collectorMaxDiagBytes {
			t.Fatalf("len(diag.String()) = %d, want <= %d", len(got), collectorMaxDiagBytes)
		}
		if !strings.HasSuffix(got, collectorDiagOverlongOmittedMarker) {
			t.Fatalf("diag.String() tail = %q, want suffix %q", got[max(0, len(got)-80):], collectorDiagOverlongOmittedMarker)
		}
	})

	t.Run("omission_marker_emitted_exactly_while_it_fits", func(t *testing.T) {
		t.Parallel()
		const stderrTail = "STDERR_TAIL_MUST_STAY"
		limit := collectorMaxDiagBytes - len(collectorDiagTruncatedMarker) - 1
		for _, tc := range []struct {
			errLen     int
			wantMarker bool
		}{
			{limit - 1, true},
			{limit, true},
			{limit + 1, false},
		} {
			stdoutDiag := &BoundedDiagBuffer{}
			stderrDiag := &BoundedDiagBuffer{}
			diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}
			_, _ = stdoutDiag.Write([]byte("STDOUT_DROPPED_" + strings.Repeat("x", 500) + "\n"))
			pad := strings.Repeat("s", tc.errLen-len(stderrTail)-1)
			_, _ = stderrDiag.Write([]byte(pad + "\n" + stderrTail + "\n"))
			errStr := stderrDiag.String()
			if len(errStr) != tc.errLen {
				t.Fatalf("precondition: len(stderrDiag.String()) = %d, want %d", len(errStr), tc.errLen)
			}
			got := diag.String()
			want := errStr
			if tc.wantMarker {
				want = collectorDiagTruncatedMarker + "\n" + errStr
			}
			if got != want {
				t.Fatalf("errLen=%d: len(got)=%d markerHead=%v, want len=%d markerHead=%v (cap %d)", tc.errLen, len(got),
					strings.HasPrefix(got, collectorDiagTruncatedMarker+"\n"), len(want), tc.wantMarker, collectorMaxDiagBytes)
			}
		}
	})

	t.Run("stdout_holding_only_an_omitted_line_marker_is_reported_as_truncated", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}
		_, _ = stdoutDiag.Write([]byte(strings.Repeat("Z", collectorMaxPendingDiagLineBytes+1)))
		if got := stdoutDiag.String(); got != collectorDiagOverlongOmittedMarker {
			t.Fatalf("precondition: stdoutDiag.String() = %q, want %q", got[:min(60, len(got))], collectorDiagOverlongOmittedMarker)
		}
		const stderrTail = "STDERR_TAIL_MUST_STAY"
		pad := strings.Repeat("s", collectorMaxDiagBytes-31-len(stderrTail)-1)
		_, _ = stderrDiag.Write([]byte(pad + "\n" + stderrTail + "\n"))
		errStr := stderrDiag.String()
		if got, want := diag.String(), collectorDiagTruncatedMarker+"\n"+errStr; got != want {
			t.Fatalf("len(got)=%d markerHead=%v, want marker + stderr (len=%d)", len(got),
				strings.HasPrefix(got, collectorDiagTruncatedMarker+"\n"), len(want))
		}
	})

	t.Run("keeps_short_complete_stdout_body_after_omitted_marker_strip", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		const shortBody = "short complete stdout body"
		_, _ = stdoutDiag.Write([]byte(shortBody + "\n"))
		_, _ = stdoutDiag.Write([]byte(strings.Repeat("Z", collectorMaxPendingDiagLineBytes+1)))

		const stderrTail = "STDERR_TAIL_MUST_STAY"
		// 65,476 B stderr + 61 B stdout > 65,536 B cap, leaving 35 B bodyBudget > len(shortBody).
		pad := strings.Repeat("s", collectorMaxDiagBytes-60-len(stderrTail)-1)
		_, _ = stderrDiag.Write([]byte(pad + "\n" + stderrTail + "\n"))
		errStr := stderrDiag.String()
		want := shortBody + "\n" + collectorDiagTruncatedMarker + "\n" + errStr
		if got := diag.String(); got != want {
			t.Fatalf("len(got)=%d want=%d, prefix=%q", len(got), len(want), got[:min(80, len(got))])
		}
	})

	t.Run("keeps_exact_fit_complete_short_stdout_line_when_body_budget_equals_line_len", func(t *testing.T) {
		t.Parallel()
		stdoutDiag := &BoundedDiagBuffer{}
		stderrDiag := &BoundedDiagBuffer{}
		diag := &CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

		_, _ = stdoutDiag.Write([]byte("ok\n" + strings.Repeat("y", 500) + "\n"))

		const stderrTail = "STDERR_TAIL_MUST_STAY"
		// Leave bodyBudget == len("ok") == 2 bytes.
		errLen := collectorMaxDiagBytes - len(collectorDiagTruncatedMarker) - 1 - len("ok") - 1
		pad := strings.Repeat("s", errLen-len(stderrTail)-1)
		_, _ = stderrDiag.Write([]byte(pad + "\n" + stderrTail + "\n"))
		errStr := stderrDiag.String()
		if len(errStr) != errLen {
			t.Fatalf("precondition: len(stderrDiag.String()) = %d, want %d", len(errStr), errLen)
		}

		got := diag.String()
		want := "ok\n" + collectorDiagTruncatedMarker + "\n" + errStr
		if len(want) != collectorMaxDiagBytes {
			t.Fatalf("precondition: len(want) = %d, want %d", len(want), collectorMaxDiagBytes)
		}
		if got != want {
			t.Fatalf("len(got)=%d want=%d, prefix=%q", len(got), len(want), got[:min(80, len(got))])
		}
	})
}

func TestTruncateDiagPreservingMarkerExactBoundaries(t *testing.T) {
	t.Parallel()
	markers := []struct {
		name   string
		marker string
	}{
		{name: "truncated_marker", marker: collectorDiagTruncatedMarker},
		{name: "overlong_omitted_marker", marker: collectorDiagOverlongOmittedMarker},
		{name: "overlong_pem_omitted_marker", marker: collectorDiagOverlongPEMOmittedMarker},
	}
	for _, mc := range markers {
		t.Run(mc.name, func(t *testing.T) {
			t.Parallel()
			input := "alpha\nbeta\n" + mc.marker
			mLen := len(mc.marker)

			gotBelow := truncateDiagPreservingMarker(input, mLen-1)
			if len(gotBelow) > mLen-1 || strings.Contains(gotBelow, mc.marker) {
				t.Fatalf("budget=%d: got %q, want marker dropped within budget", mLen-1, gotBelow)
			}
			for _, budget := range []int{mLen, mLen + 1} {
				if got := truncateDiagPreservingMarker(input, budget); got != mc.marker {
					t.Fatalf("budget=%d: got %q, want %q", budget, got, mc.marker)
				}
			}
			gotPlusTwo := truncateDiagPreservingMarker("a\n"+strings.Repeat("b", 10)+"\n"+mc.marker, mLen+2)
			wantPlusTwo := "a\n" + mc.marker
			if gotPlusTwo != wantPlusTwo {
				t.Fatalf("budget=%d: got %q, want %q", mLen+2, gotPlusTwo, wantPlusTwo)
			}
		})
	}
}

func TestSeparateStdoutStderrDiagBuffersCrossStreamRedactionAndSaturation(t *testing.T) {
	t.Parallel()
	const bearerSecret = "ya29." + "split_bearer_secret_token_42"
	const pemSecret = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk_SPLIT_PEM_BODY"
	const benignTok = "retryable_startup_status_token"

	cases := []struct {
		name      string
		extraSecs []string
		outChunks []string
		errChunks []string
		wantSubs  []string
		forbid    []string
	}{
		{
			name:      "bearer_split_across_streams",
			outChunks: []string{"Authorization: Bearer\n"},
			errChunks: []string{bearerSecret + "\nError: bearer auth failed\n"},
			wantSubs:  []string{"[REDACTED]", "Error: bearer auth failed"},
			forbid:    []string{bearerSecret},
		},
		{
			name:      "pem_split_across_streams",
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{pemSecret + "\n-----END PRIVATE KEY-----\nError: pem failed\n"},
			wantSubs:  []string{"[REDACTED_PRIVATE_KEY]", "Error: pem failed"},
			forbid:    []string{pemSecret, "END PRIVATE KEY"},
		},
		{
			name:      "non_newline_bearer_opener_at_stdout_eof",
			outChunks: []string{"Authorization: Bearer"},
			errChunks: []string{bearerSecret + "\nError: eof bearer\n"},
			wantSubs:  []string{"[REDACTED]", "Error: eof bearer"},
			forbid:    []string{bearerSecret},
		},
		{
			name:      "non_newline_pem_opener_at_stdout_eof",
			outChunks: []string{"-----BEGIN PRIVATE KEY-----"},
			errChunks: []string{pemSecret + "\n-----END PRIVATE KEY-----\nError: eof pem\n"},
			wantSubs:  []string{"[REDACTED_PRIVATE_KEY]", "Error: eof pem"},
			forbid:    []string{pemSecret, "END PRIVATE KEY"},
		},
		{
			name:      "post_64kb_stdout_saturation_bearer_opener_single_write",
			outChunks: []string{strings.Repeat("o", 65537) + "\nAuthorization: Bearer\n"},
			errChunks: []string{bearerSecret + "\nError: post-64k bearer\n"},
			wantSubs:  []string{"[REDACTED]", "Error: post-64k bearer"},
			forbid:    []string{bearerSecret},
		},
		{
			name:      "post_64kb_stdout_saturation_bearer_opener_two_writes",
			outChunks: []string{strings.Repeat("o", 65537) + "\n", "Authorization: Bearer\n"},
			errChunks: []string{bearerSecret + "\nError: post-64k two writes\n"},
			wantSubs:  []string{"[REDACTED]", "Error: post-64k two writes"},
			forbid:    []string{bearerSecret},
		},
		{
			name: "post_64kb_stdout_saturation_closed_pem_keeps_stderr",
			outChunks: []string{
				strings.Repeat("o", 65537) + "\n",
				"-----BEGIN PRIVATE KEY-----\nMII_POST_SAT_PEM\n-----END PRIVATE KEY-----\n",
			},
			errChunks: []string{"Error: post-64k pem closed\n"},
			wantSubs:  []string{"Error: post-64k pem closed"},
			forbid:    []string{"MII_POST_SAT_PEM"},
		},
		{
			name: "post_64kb_stdout_saturation_unclosed_pem_redacts_stderr",
			outChunks: []string{
				strings.Repeat("o", 65537) + "\n",
				"-----BEGIN PRIVATE KEY-----\n",
			},
			errChunks: []string{pemSecret + "\n-----END PRIVATE KEY-----\nError: post-64k pem split\n"},
			wantSubs:  []string{"Error: post-64k pem split"},
			forbid:    []string{pemSecret, "END PRIVATE KEY"},
		},
		{
			name:      "stdout_saturated_on_opener_line",
			outChunks: []string{strings.Repeat("o", collectorMaxDiagBytes-12) + "\n", "Authorization: Bearer\n"},
			errChunks: []string{bearerSecret + "\nError: after saturated bearer\n"},
			wantSubs:  []string{"[REDACTED]", "Error: after saturated bearer"},
			forbid:    []string{bearerSecret},
		},
		{
			name:      "omit_stdout_budget_exhausted_with_pem",
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{pemSecret + "\n-----END PRIVATE KEY-----\n" + strings.Repeat("e", collectorMaxDiagBytes-100) + "\n"},
			forbid:    []string{pemSecret, "END PRIVATE KEY"},
		},
		{
			name:      "obs_fold_space_continuation_across_streams",
			outChunks: []string{"Authorization: Bearer tokPart1_1234\n"},
			errChunks: []string{" Zq9xSecretContSpace\nError: fold space\n"},
			wantSubs:  []string{"[REDACTED]", "Error: fold space"},
			forbid:    []string{"Zq9xSecretContSpace"},
		},
		{
			name:      "obs_fold_tab_continuation_across_streams",
			outChunks: []string{"Authorization: Bearer tokPart1_1234\n"},
			errChunks: []string{"\tZq9xSecretContTab\nError: fold tab\n"},
			wantSubs:  []string{"[REDACTED]", "Error: fold tab"},
			forbid:    []string{"Zq9xSecretContTab"},
		},
		{
			name:      "pem_pre_marker_prefix_redacted_and_trailing_preserved",
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{"SECRET_PRE_MARKER_PREFIX -----BEGIN PRIVATE KEY-----\nMII_INNER_PEM\n-----END PRIVATE KEY-----\nError: after nested pem\n"},
			wantSubs:  []string{"[REDACTED_PRIVATE_KEY]", "Error: after nested pem"},
			forbid:    []string{"SECRET_PRE_MARKER_PREFIX", "MII_INNER_PEM", "END PRIVATE KEY"},
		},
		{
			name:      "literal_redacted_marker_on_stderr_does_not_close_stdout_pem",
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{"note=[REDACTED_PRIVATE_KEY]\nRAW_PEM_SECRET_KEY_LINE\n-----END PRIVATE KEY-----\nError: pem failed\n"},
			wantSubs:  []string{"[REDACTED_PRIVATE_KEY]", "Error: pem failed"},
			forbid:    []string{"note=[REDACTED_PRIVATE_KEY]", "RAW_PEM_SECRET_KEY_LINE", "END PRIVATE KEY"},
		},
		{
			name:      "pem_end_then_msg_key_then_complete_pem_preserves_msg_key",
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{"TAIL-----END PRIVATE KEY----- msg key=-----BEGIN PRIVATE KEY-----AAAA-----END PRIVATE KEY----- z\nError: x\n"},
			wantSubs:  []string{"msg key=[REDACTED_PRIVATE_KEY] z", "Error: x"},
			forbid:    []string{"TAIL", "AAAA"},
		},
		{
			name:      "mixed_literal_and_real_pem_on_same_stderr_line",
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{"lit=[REDACTED_PRIVATE_KEY] real=-----BEGIN PRIVATE KEY-----AAAA-----END PRIVATE KEY----- z\nError: x\n"},
			wantSubs:  []string{"[REDACTED_PRIVATE_KEY] z", "Error: x"},
			forbid:    []string{"lit=", "real=", "AAAA"},
		},
		{
			name:      "unclosed_overlong_stdout_bearer_opener",
			outChunks: []string{strings.Repeat("x", collectorMaxPendingDiagLineBytes+64) + " Authorization: Bearer"},
			errChunks: []string{bearerSecret + "\nError: overlong bearer\n"},
			wantSubs:  []string{"[REDACTED]", "Error: overlong bearer"},
			forbid:    []string{bearerSecret},
		},
		{
			name:      "unclosed_overlong_stdout_quote_tracker",
			outChunks: []string{`{"api_key":"` + strings.Repeat("x", collectorMaxPendingDiagLineBytes+64)},
			errChunks: []string{"OVERLONG_QUOTE_SECRET\"\nError: overlong quote\n"},
			wantSubs:  []string{"[REDACTED]", "Error: overlong quote"},
			forbid:    []string{"OVERLONG_QUOTE_SECRET"},
		},
		{
			name: "unclosed_overlong_stdout_active_start_fold",
			outChunks: []string{
				"Authorization: Bearer abcd\n",
				strings.Repeat(" ", collectorMaxPendingDiagLineBytes+64) + "ef",
			},
			errChunks: []string{"  ghijkl\nError: overlong start fold\n"},
			wantSubs:  []string{"[REDACTED]", "Error: overlong start fold"},
			forbid:    []string{"ghijkl"},
		},
		{
			name:      "unclosed_overlong_stdout_trailing_short_bearer",
			outChunks: []string{strings.Repeat("x", collectorMaxPendingDiagLineBytes+64) + " Authorization: Bearer abcde"},
			errChunks: []string{"  fghij\nError: overlong short bearer\n"},
			wantSubs:  []string{"[REDACTED]", "Error: overlong short bearer"},
			forbid:    []string{"fghij"},
		},
		{
			name:      "unclosed_overlong_stdout_explicit_auth_header_only",
			outChunks: []string{"Authorization:" + strings.Repeat(" ", collectorMaxPendingDiagLineBytes+64)},
			errChunks: []string{"Bearer tok5\nError: overlong auth hdr\n"},
			wantSubs:  []string{"[REDACTED]", "Error: overlong auth hdr"},
			forbid:    []string{"tok5"},
		},
		{
			name:      "benign_single_token_stderr_without_opener",
			outChunks: []string{"collector startup stdout ok\n"},
			errChunks: []string{benignTok + "\nError: status failure\n"},
			wantSubs:  []string{benignTok, "Error: status failure"},
		},
		{
			name:      "benign_single_token_stderr_after_closed_opener",
			outChunks: []string{"Authorization: Bearer already_consumed_tok\nnormal line\n"},
			errChunks: []string{benignTok + "\n"},
			wantSubs:  []string{benignTok},
		},
		{
			name:      "json_quoted_pem_after_literal_redacts_body_and_preserves_trailing",
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{`{"k":"literal=[REDACTED_PRIVATE_KEY] -----BEGIN PRIVATE KEY-----` + "\nBODYTOKQQQQ1\n-----END PRIVATE KEY-----\\n\"} tail_benign_s16\nError: after_s16\n"},
			wantSubs:  []string{"Error: after_s16"},
			forbid:    []string{"BODYTOKQQQQ1"},
		},
		{
			name:      "stderr_overlong_pem_end_with_open_stdout_pem_preserves_trailing",
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{strings.Repeat("x", collectorMaxPendingDiagLineBytes+64) + " -----END PRIVATE KEY-----\n" + benignTok + "\n"},
			wantSubs:  []string{"[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]", benignTok},
		},
		{
			name:      "pending_literal_before_real_pem_preserves_trailing",
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{"pre litmark_1 [REDACTED_PRIVATE_KEY] MID_SECRET_BEFORE_REAL_PEM -----BEGIN PRIVATE KEY-----BODY1-----END PRIVATE KEY----- tail_ok"},
			wantSubs:  []string{"[REDACTED_PRIVATE_KEY] tail_ok"},
			forbid:    []string{"pre litmark_1", "MID_SECRET_BEFORE_REAL_PEM", "BODY1"},
		},
		{
			name:      "multiline_cred_merges_literal_and_real_lines",
			extraSecs: []string{"CREDMLPART_1\nCREDMLPART_2"},
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{"line litmark_1 [REDACTED_PRIVATE_KEY] BODYTOKGGGG1 CREDMLPART_1\nCREDMLPART_2 BODYTOKGGGG2 realpem_1 -----BEGIN PRIVATE KEY-----INNER_PEM_1-----END PRIVATE KEY----- tail_benign_s6\nError: after_s6\n"},
			wantSubs:  []string{"tail_benign_s6", "Error: after_s6"},
			forbid:    []string{"BODYTOKGGGG1", "BODYTOKGGGG2", "INNER_PEM_1", "CREDMLPART"},
		},
		{
			name:      "multiline_cred_with_embedded_literal_before_real_pem",
			extraSecs: []string{"CRED_1\nCRED_[REDACTED_PRIVATE_KEY]_2"},
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{"CRED_1\nCRED_[REDACTED_PRIVATE_KEY]_2 realpem_1 -----BEGIN PRIVATE KEY-----INNER_A13-----END PRIVATE KEY----- tail_a13\nError: after_a13\n"},
			wantSubs:  []string{"[REDACTED_PRIVATE_KEY] tail_a13", "Error: after_a13"},
			forbid:    []string{"CRED_1", "INNER_A13"},
		},
		{
			name:      "multiline_cred_merges_literal_into_pending_line",
			extraSecs: []string{"CREDMLPART_1\nCREDMLPART_2"},
			outChunks: []string{"-----BEGIN PRIVATE KEY-----\n"},
			errChunks: []string{"line litmark_1 [REDACTED_PRIVATE_KEY] BODYTOKHHHH1 CREDMLPART_1\nCREDMLPART_2 BODYTOKHHHH2 realpem_1 -----BEGIN PRIVATE KEY-----INNER_PEM_2-----END PRIVATE KEY----- tail_benign_s7"},
			wantSubs:  []string{"[REDACTED_PRIVATE_KEY] tail_benign_s7"},
			forbid:    []string{"BODYTOKHHHH1", "BODYTOKHHHH2", "INNER_PEM_2", "CREDMLPART"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.extraSecs...)
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.extraSecs...)
			for _, chunk := range tc.outChunks {
				if _, err := outBuf.Write([]byte(chunk)); err != nil {
					t.Fatalf("outBuf.Write: %v", err)
				}
			}
			for _, chunk := range tc.errChunks {
				if _, err := errBuf.Write([]byte(chunk)); err != nil {
					t.Fatalf("errBuf.Write: %v", err)
				}
			}
			got := (&CombinedCollectorDiag{Stdout: outBuf, Stderr: errBuf}).String()
			for _, bad := range tc.forbid {
				if strings.Contains(got, bad) {
					t.Fatalf("got leaked forbidden %q in %q", bad, got[max(0, len(got)-300):])
				}
			}
			for _, want := range tc.wantSubs {
				if !strings.Contains(got, want) {
					t.Fatalf("got missing %q in %q", want, got[max(0, len(got)-300):])
				}
			}
		})
	}

	t.Run("stderr_no_post_trunc_stays_nil_after_saturation", func(t *testing.T) {
		t.Parallel()
		_, errBuf := newCollectorDiagBuffers()
		errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
		payload := strings.Repeat("Authorization: Bearer\n", 6000)
		if _, err := errBuf.Write([]byte(payload)); err != nil {
			t.Fatalf("errBuf.Write: %v", err)
		}
		if !errBuf.truncated {
			t.Fatal("precondition: expected errBuf.truncated = true")
		}
		if errBuf.postTrunc != nil {
			t.Fatalf("errBuf.postTrunc = %v, want nil when noPostTrunc=true", errBuf.postTrunc)
		}
	})

	t.Run("post_trunc_forwarded_after_materialize_truncation", func(t *testing.T) {
		t.Parallel()
		const shrinkSec = "secret_long_tok_1234567890123456789012345678901234567890"
		const omittedLineSecret = "ya29." + "omitted_line_secret_token_999"
		outBuf, errBuf := newCollectorDiagBuffers()
		outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "abcd\nefgh", shrinkSec)
		errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "abcd\nefgh", shrinkSec)

		line1 := "abcd\nefgh\n"
		line2 := "Authorization: Bearer " + shrinkSec + "\n"
		cleanLine2Len := len("Authorization: Bearer [REDACTED]\n")
		remBytes := collectorMaxDiagBytes - len(line1) - cleanLine2Len
		padLine := strings.Repeat("p", 63) + "\n"
		padCount := remBytes / len(padLine)
		remLast := remBytes - padCount*len(padLine)
		var outPayload strings.Builder
		outPayload.WriteString(line1)
		outPayload.WriteString(line2)
		for range padCount {
			outPayload.WriteString(padLine)
		}
		if remLast > 0 {
			outPayload.WriteString(strings.Repeat("q", remLast-1) + "\n")
		}
		outPayload.WriteString(strings.Repeat("x", collectorMaxPendingDiagLineBytes+64) + " Authorization: Bearer\n")

		if _, err := outBuf.Write([]byte(outPayload.String())); err != nil {
			t.Fatalf("outBuf.Write: %v", err)
		}
		if !outBuf.truncated {
			t.Fatal("precondition: expected outBuf to truncate during overlong materialize")
		}
		if _, err := errBuf.Write([]byte(omittedLineSecret + "\nError: after_omitted_line\n")); err != nil {
			t.Fatalf("errBuf.Write: %v", err)
		}
		got := (&CombinedCollectorDiag{Stdout: outBuf, Stderr: errBuf}).String()
		if strings.Contains(got, omittedLineSecret) {
			t.Fatalf("leaked %q after materialize truncation: %q", omittedLineSecret, got[max(0, len(got)-200):])
		}
		if !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, "Error: after_omitted_line") {
			t.Fatalf("missing [REDACTED] or Error: after_omitted_line in %q", got[max(0, len(got)-200):])
		}
	})

	t.Run("concurrent_redaction_setters_with_post_trunc_writes", func(t *testing.T) {
		t.Parallel()
		buf, _ := newCollectorDiagBuffers()
		buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
		if _, err := buf.Write([]byte(strings.Repeat("o", collectorMaxDiagBytes+64) + "\n")); err != nil {
			t.Fatalf("prefill Write: %v", err)
		}
		if !buf.truncated || buf.postTrunc == nil {
			t.Fatalf("precondition: truncated=%v postTrunc=%v", buf.truncated, buf.postTrunc)
		}
		start := make(chan struct{})
		stop := make(chan struct{})
		stopOnce := sync.OnceFunc(func() { close(stop) })
		errCh := make(chan error, 1)
		var wg sync.WaitGroup
		workersDrained := false
		defer func() {
			stopOnce()
			if !workersDrained {
				drainDiagRedactStreamWaitGroup(t, &wg, diagredactStreamWaitTimeout, "concurrent redaction setter workers")
			}
		}()
		wg.Add(4)
		go func() {
			defer wg.Done()
			select {
			case <-start:
			case <-stop:
				return
			}
			for range 200 {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := buf.Write([]byte("line bigquery/east_exp\nAuthorization: Bearer\npost_trunc_sec\n")); err != nil {
					errCh <- err
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			select {
			case <-start:
			case <-stop:
				return
			}
			for range 500 {
				select {
				case <-stop:
					return
				default:
				}
				buf.SetExporterIDRedaction("bigquery/east_exp")
			}
		}()
		go func() {
			defer wg.Done()
			select {
			case <-start:
			case <-stop:
				return
			}
			for range 200 {
				select {
				case <-stop:
					return
				default:
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "Bearer")
			}
		}()
		go func() {
			defer wg.Done()
			select {
			case <-start:
			case <-stop:
				return
			}
			for range 500 {
				select {
				case <-stop:
					return
				default:
				}
				_ = buf.crossStreamExitState()
			}
		}()
		close(start)
		awaitDiagRedactStreamWaitGroup(t, &wg, diagredactStreamWaitTimeout, "concurrent redaction setter workers")
		workersDrained = true
		stopOnce()
		close(errCh)
		for workerErr := range errCh {
			t.Errorf("concurrent buf.Write: %v", workerErr)
		}
		if _, err := buf.Write([]byte("foo Bearer\n")); err != nil {
			t.Fatalf("final Write: %v", err)
		}
		if st := buf.crossStreamExitState(); st.pendingBearer {
			t.Fatalf("post-trunc crossStreamExitState pendingBearer=%v after Bearer secret update, want false", st.pendingBearer)
		}
	})
}

func TestIssue540CrossStreamPEMAndDiagRegressions(t *testing.T) {
	t.Parallel()

	t.Run("540_1_literal_pem_marker_on_earlier_line_does_not_inflate_later_pem_occ", func(t *testing.T) {
		t.Parallel()
		outBuf, errBuf := newCollectorDiagBuffers()
		outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

		_, _ = outBuf.Write([]byte("-----BEGIN PRIVATE KEY-----\n"))
		_, _ = errBuf.Write([]byte(
			"earlier_literal=[REDACTED_PRIVATE_KEY]\n" +
				"MID_KEY_BYTES -----BEGIN PRIVATE KEY-----INNER_KEY_BODY-----END PRIVATE KEY----- after_end_marker_ok\n" +
				"line3=LATER_LITERAL_SECRET_540_1 status=ready_540_1\n",
		))
		// Setting credential redactions after Write forces retained-segment span merging
		// (applyDiagRedactionMergedSpansWithTypedMetaAndPEMOcc) with a span on line 3.
		errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "LATER_LITERAL_SECRET_540_1")

		got := formatCombinedCollectorDiag(outBuf, errBuf)
		if !strings.Contains(got, "after_end_marker_ok") || !strings.Contains(got, "status=ready_540_1") {
			t.Fatalf("formatCombinedCollectorDiag dropped post-END text after earlier literal marker:\n%s", got)
		}
		for _, forbid := range []string{"earlier_literal", "MID_KEY_BYTES", "INNER_KEY_BODY", "LATER_LITERAL_SECRET_540_1"} {
			if strings.Contains(got, forbid) {
				t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", forbid, got)
			}
		}
	})

	t.Run("540_2_later_unterminated_pem_block_does_not_cancel_earlier_end", func(t *testing.T) {
		t.Parallel()

		t.Run("inline_stderr_pem_before_unterminated_second_block", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("-----BEGIN PRIVATE KEY-----\nSTDOUT_KEY_BODY_LINE\n"))
			_, _ = errBuf.Write([]byte(
				"STDERR_KEY_TAIL -----BEGIN PRIVATE KEY-----INNER_PEM_1-----END PRIVATE KEY----- safe_between_blocks=visible_540_2\n" +
					"Error: middle_diagnostic_540_2\n" +
					"-----BEGIN RSA PRIVATE KEY-----\n" +
					"SECOND_UNTERMINATED_KEY_BODY\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, want := range []string{"safe_between_blocks=visible_540_2", "Error: middle_diagnostic_540_2"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q when later PEM block is unterminated:\n%s", want, got)
				}
			}
			for _, forbid := range []string{"STDOUT_KEY_BODY_LINE", "STDERR_KEY_TAIL", "INNER_PEM_1", "SECOND_UNTERMINATED_KEY_BODY"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked PEM body %q:\n%s", forbid, got)
				}
			}
		})

		t.Run("overlong_stderr_pem_end_before_unterminated_second_block", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("-----BEGIN PRIVATE KEY-----\nSTDOUT_KEY_BODY_LINE\n"))
			_, _ = errBuf.Write([]byte(
				strings.Repeat("k", collectorMaxPendingDiagLineBytes+64) + " -----END PRIVATE KEY-----\n" +
					"Error: visible_after_overlong_end_540_2\n" +
					"-----BEGIN RSA PRIVATE KEY-----\n" +
					"SECOND_UNTERMINATED_KEY_BODY\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, want := range []string{collectorDiagOverlongPEMOmittedMarker, "Error: visible_after_overlong_end_540_2"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
			for _, forbid := range []string{"STDOUT_KEY_BODY_LINE", "SECOND_UNTERMINATED_KEY_BODY"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked PEM body %q:\n%s", forbid, got)
				}
			}
		})

		t.Run("stdout_open_pem_then_stderr_unterminated_pem_and_overlong_tail", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("-----BEGIN PRIVATE KEY-----\nSTDOUT_OPEN_PEM_BODY_540_2\n"))
			_, _ = errBuf.Write([]byte(
				"STDERR_PRE_BEGIN_540_2 -----BEGIN RSA PRIVATE KEY-----\n" +
					strings.Repeat("z", collectorMaxPendingDiagLineBytes+64),
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if !strings.Contains(got, collectorDiagOverlongPEMOmittedMarker) {
				t.Fatalf("formatCombinedCollectorDiag missing %q when stderr re-enters PEM before unterminated overlong tail:\n%s", collectorDiagOverlongPEMOmittedMarker, got)
			}
			for _, forbid := range []string{"STDOUT_OPEN_PEM_BODY_540_2", "STDERR_PRE_BEGIN_540_2"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", forbid, got)
				}
			}
		})
	})

	t.Run("540_5_deferred_bearer_fragments_redacted_across_streams", func(t *testing.T) {
		t.Parallel()

		t.Run("stdout_retained_short_token_resolved_by_stderr_fold", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("note Bearer abcd\n"))
			_, _ = errBuf.Write([]byte("  efgh_secret_540_5\nError: after_fold_540_5\n"))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"abcd", "efgh_secret_540_5"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked deferred Bearer fragment %q:\n%s", forbid, got)
				}
			}
			if !strings.Contains(got, "Error: after_fold_540_5") {
				t.Fatalf("formatCombinedCollectorDiag missing post-fold diagnostic:\n%s", got)
			}
		})

		t.Run("stderr_multi_hop_short_tokens_resolved_across_streams", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("note Bearer ab12\n"))
			_, _ = errBuf.Write([]byte("  cd\n  efgh_resolving_both_540_5\nError: done_540_5\n"))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"ab12", "cd", "efgh_resolving_both_540_5"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked multi-hop deferred fragment %q:\n%s", forbid, got)
				}
			}
			if !strings.Contains(got, "Error: done_540_5") {
				t.Fatalf("formatCombinedCollectorDiag missing trailing error:\n%s", got)
			}
		})

		t.Run("stdout_pending_short_token_resolved_by_stderr_fold", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("note Bearer pnd1"))
			_, _ = errBuf.Write([]byte("  efgh_pending_540_5\n"))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"pnd1", "efgh_pending_540_5"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked pending deferred fragment %q:\n%s", forbid, got)
				}
			}
		})

		t.Run("quoted_auth_short_fragments_resolved_on_stderr_close_quote", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\":\"Bearer \n  q1\n"))
			_, _ = errBuf.Write([]byte("  q2\n  q3\"}\nError: auth_quote_done_540_5\n"))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"q1", "q2", "q3"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked quoted auth fragment %q:\n%s", forbid, got)
				}
			}
			if !strings.Contains(got, "Error: auth_quote_done_540_5") {
				t.Fatalf("formatCombinedCollectorDiag missing trailing error:\n%s", got)
			}
		})
	})

	t.Run("540_6_omitted_overlong_stderr_line_does_not_disarm_bearer_redaction", func(t *testing.T) {
		t.Parallel()

		t.Run("nonspace_overlong_stderr_line_preserves_fold_redaction", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("Authorization: Bearer\n"))
			_, _ = errBuf.Write([]byte(strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "\n"))
			_, _ = errBuf.Write([]byte("  folded_secret_after_overlong_540_6\nError: after_overlong_540_6\n"))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "folded_secret_after_overlong_540_6") {
				t.Fatalf("formatCombinedCollectorDiag leaked folded Bearer continuation after omitted stderr line:\n%s", got)
			}
			for _, want := range []string{collectorDiagOverlongOmittedMarker, "Error: after_overlong_540_6"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("space_only_overlong_stderr_line_preserves_pending_bearer", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("Authorization: Bearer\n"))
			_, _ = errBuf.Write([]byte(strings.Repeat(" ", collectorMaxPendingDiagLineBytes+128) + "\n"))
			_, _ = errBuf.Write([]byte("direct_bearer_token_after_ws_overlong_540_6\n"))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "direct_bearer_token_after_ws_overlong_540_6") {
				t.Fatalf("formatCombinedCollectorDiag leaked Bearer token after whitespace-only overlong stderr line:\n%s", got)
			}
		})

		t.Run("omitted_stderr_lines_preserve_stdout_open_quotes_containers_and_arrays", func(t *testing.T) {
			t.Parallel()
			overlongNonSpace := strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "\n"
			overlongInlinePEM := strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) +
				" -----BEGIN PRIVATE KEY-----INLINE_KEY_540_6-----END PRIVATE KEY-----\n"

			cases := []struct {
				name    string
				stdout  string
				stderr  string
				secrets []string
				forbid  []string
				want    []string
			}{
				{
					name:   "open_quoted_secret_no_nl_across_nonspace_overlong",
					stdout: `{"api_key":"QSTART_A1`,
					stderr: overlongNonSpace + `QTAIL_A1", "ok":1}` + "\n",
					forbid: []string{"QSTART_A1", "QTAIL_A1"},
					want:   []string{`"ok":1}`, collectorDiagOverlongOmittedMarker},
				},
				{
					name:   "open_quoted_secret_with_nl_and_mid_line_across_nonspace_overlong",
					stdout: "{\"private_key\":\"PK_START_A14\n",
					stderr: "PK_MID_A10\n" + overlongNonSpace + "PK_TAIL_A14\n\", \"x\":1}\n",
					forbid: []string{"PK_START_A14", "PK_MID_A10", "PK_TAIL_A14"},
					want:   []string{`"x":1}`, collectorDiagOverlongOmittedMarker},
				},
				{
					name:   "open_quoted_secret_across_inline_pem_overlong",
					stdout: `{"api_key":"QS_A12`,
					stderr: overlongInlinePEM + `QTAIL_A12", "ok":2}` + "\n",
					forbid: []string{"QS_A12", "INLINE_KEY_540_6", "QTAIL_A12"},
					want:   []string{`"ok":2}`, collectorDiagOverlongPEMOmittedMarker},
				},
				{
					name:   "open_auth_quote_across_nonspace_overlong_closed",
					stdout: "{\"Authorization\": \"Bearer \n",
					stderr: overlongNonSpace + "SECRET_PART2_AUTH\", \"ok\":3}\n",
					forbid: []string{"SECRET_PART2_AUTH"},
					want:   []string{`"ok":3}`, collectorDiagOverlongOmittedMarker},
				},
				{
					name:   "open_auth_quote_across_nonspace_overlong_unclosed_eof",
					stdout: "{\"Authorization\": \"Bearer \n",
					stderr: overlongNonSpace + "SECRET_UNCLOSED_AUTH_EOF\n",
					forbid: []string{"SECRET_UNCLOSED_AUTH_EOF"},
					want:   []string{collectorDiagOverlongOmittedMarker},
				},
				{
					name:   "open_cred_container_across_two_nonspace_overlong_lines",
					stdout: "{\"credentials\": {\n",
					stderr: overlongNonSpace + overlongNonSpace + "  \"token\": \"CC_A4_SECRET\",\n  \"refresh\": \"CC_A13_SECRET\"\n}}\nError: post_cred_container_ok\n",
					forbid: []string{"CC_A4_SECRET", "CC_A13_SECRET"},
					want:   []string{"Error: post_cred_container_ok", collectorDiagOverlongOmittedMarker},
				},
				{
					name:   "open_secret_array_across_nonspace_overlong",
					stdout: "{\"client_secret\": [\n",
					stderr: overlongNonSpace + "  \"ARR_SECRET_540_6\"\n]}\nError: post_secret_array_ok\n",
					forbid: []string{"ARR_SECRET_540_6"},
					want:   []string{"Error: post_secret_array_ok", collectorDiagOverlongOmittedMarker},
				},
				{
					name:   "top_level_pending_colon_across_nonspace_overlong",
					stdout: "\"client_secret\":\n",
					stderr: overlongNonSpace + "  \"COLON_SECRET_540_6\"\nError: post_colon_ok\n",
					forbid: []string{"COLON_SECRET_540_6"},
					want:   []string{"Error: post_colon_ok", collectorDiagOverlongOmittedMarker},
				},
				{
					name:    "multiline_secret_containing_omitted_marker_keeps_line_meta_aligned",
					stdout:  "{\"api_key\":\"OPEN_F5\n",
					stderr:  "before_f5\nSECH_F5\n" + overlongNonSpace + "SECT_F5\nSECRET_AFTER_F5\", \"ok\":5}\n",
					secrets: []string{"SECH_F5\n[overlong diagnostic line omitted]\nSECT_F5"},
					forbid:  []string{"OPEN_F5", "SECH_F5", "SECT_F5", "SECRET_AFTER_F5"},
					want:    []string{`"ok":5}`},
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					outBuf, errBuf := newCollectorDiagBuffers()
					outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secrets...)
					errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secrets...)

					_, _ = outBuf.Write([]byte(tc.stdout))
					_, _ = errBuf.Write([]byte(tc.stderr))

					got := formatCombinedCollectorDiag(outBuf, errBuf)
					for _, forbid := range tc.forbid {
						if strings.Contains(got, forbid) {
							t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", forbid, got)
						}
					}
					for _, want := range tc.want {
						if !strings.Contains(got, want) {
							t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
						}
					}
				})
			}
		})

		t.Run("spoofed_unterminated_omitted_marker_suppressed_under_open_stdout_pem", func(t *testing.T) {
			t.Parallel()
			for _, spoof := range []string{
				collectorDiagOverlongOmittedMarker,
				collectorDiagOverlongPEMOmittedMarker,
			} {
				outBuf, errBuf := newCollectorDiagBuffers()
				outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

				_, _ = outBuf.Write([]byte("-----BEGIN PRIVATE KEY-----\n"))
				_, _ = errBuf.Write([]byte(spoof))

				got := formatCombinedCollectorDiag(outBuf, errBuf)
				if got != "[REDACTED_PRIVATE_KEY]" {
					t.Fatalf("formatCombinedCollectorDiag(spoof=%q) = %q, want %q (spoofed unterminated marker must not escape PEM suppression)", spoof, got, "[REDACTED_PRIVATE_KEY]")
				}
			}
		})
	})

	t.Run("540_7_json_credential_key_waiting_for_colon_and_value_across_streams", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name   string
			stdout string
			stderr string
			forbid string
		}{
			{
				name:   "top_level_secret_key_ending_in_colon_string_value",
				stdout: "\"client_secret\":\n",
				stderr: "  \"super_secret_json_val_540_7\"\nError: json_done_540_7\n",
				forbid: "super_secret_json_val_540_7",
			},
			{
				name:   "top_level_secret_key_ending_in_colon_array_value",
				stdout: "\"private_key\": \n",
				stderr: "  [\n    \"arr_secret_val_540_7\"\n  ]\nError: json_done_540_7\n",
				forbid: "arr_secret_val_540_7",
			},
			{
				name:   "top_level_auth_key_ending_in_colon_bearer_value",
				stdout: "\"Authorization\":\n",
				stderr: "  \"Bearer auth_colon_secret_540_7\"\nError: json_done_540_7\n",
				forbid: "auth_colon_secret_540_7",
			},
			{
				name:   "top_level_auth_key_ending_in_colon_blank_line_then_bearer_value",
				stdout: "\"Authorization\":\n",
				stderr: "\n  \"Bearer tokC2zz\"\nError: json_done_540_7\n",
				forbid: "tokC2zz",
			},
			{
				name:   "top_level_auth_key_ending_in_colon_folded_bearer_value",
				stdout: "\"Authorization\":\n",
				stderr: "  \"Bearer\n  tokC4zz\"\nError: json_done_540_7\n",
				forbid: "tokC4zz",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				outBuf, errBuf := newCollectorDiagBuffers()
				outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

				_, _ = outBuf.Write([]byte(tc.stdout))
				_, _ = errBuf.Write([]byte(tc.stderr))

				got := formatCombinedCollectorDiag(outBuf, errBuf)
				if strings.Contains(got, tc.forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked %q across streams:\n%s", tc.forbid, got)
				}
				if !strings.Contains(got, "Error: json_done_540_7") {
					t.Fatalf("formatCombinedCollectorDiag missing trailing error:\n%s", got)
				}
			})
		}
	})

	t.Run("540_8_exact_fit_second_stdout_line_kept_in_combined_diag", func(t *testing.T) {
		t.Parallel()
		outBuf, errBuf := newCollectorDiagBuffers()
		line1 := strings.Repeat("a", 40) + "\n"
		line2 := strings.Repeat("b", 40) + "\n"
		// Choose stderr length (no trailing newline stripped by TrimSpace) so bodyBudget in
		// formatCombinedCollectorDiag equals len(line1+line2)-1 = 81, landing on line2's '\n'.
		wantBodyBudget := len(line1) + len(line2) - 1 // 41 + 40 = 81
		errLen := collectorMaxDiagBytes - 1 - (wantBodyBudget + len(collectorDiagTruncatedMarker) + 1)
		errPayload := strings.Repeat("e", errLen)
		line3 := strings.Repeat("c", 200) + "\n"

		_, _ = outBuf.Write([]byte(line1 + line2 + line3))
		_, _ = errBuf.Write([]byte(errPayload))

		got := formatCombinedCollectorDiag(outBuf, errBuf)
		wantPrefix := line1 + strings.TrimSuffix(line2, "\n") + "\n" + collectorDiagTruncatedMarker + "\n"
		if !strings.HasPrefix(got, wantPrefix) {
			t.Fatalf("formatCombinedCollectorDiag dropped exact-fit second stdout line:\ngot prefix:  %q\nwant prefix: %q", got[:min(len(got), len(wantPrefix)+20)], wantPrefix)
		}
	})

	t.Run("540_9_omitted_saw_pem_line_fails_closed_pending_short_bearer_defers", func(t *testing.T) {
		t.Parallel()
		overlongSawPEM := strings.Repeat("x", collectorMaxPendingDiagLineBytes+128) +
			" -----BEGIN PRIVATE KEY-----INLINE_PEM_540_9-----END PRIVATE KEY-----\n"

		t.Run("stdout_short_bearer_defer_before_omitted_saw_pem", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("note Bearer ab12\n"))
			_, _ = errBuf.Write([]byte(overlongSawPEM + "Error: p1_1_stdout_ok\n"))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"ab12", "INLINE_PEM_540_9"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked %q before omitted sawPEM stderr line:\n%s", forbid, got)
				}
			}
			for _, want := range []string{"note Bearer [REDACTED]", collectorDiagOverlongPEMOmittedMarker, "Error: p1_1_stdout_ok"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("stderr_short_bearer_defer_before_omitted_saw_pem", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("note Bearer\n"))
			_, _ = errBuf.Write([]byte("  cd34\n" + overlongSawPEM + "Error: p1_1_stderr_ok\n"))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"cd34", "INLINE_PEM_540_9"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked %q on stderr before omitted sawPEM line:\n%s", forbid, got)
				}
			}
			for _, want := range []string{collectorDiagOverlongPEMOmittedMarker, "Error: p1_1_stderr_ok"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})
	})

	t.Run("540_10_oversized_first_stderr_line_truncation_keeps_line_meta_aligned", func(t *testing.T) {
		t.Parallel()

		t.Run("pem_marker_near_start_survives_first_line_truncation", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			_, _ = outBuf.Write([]byte("-----BEGIN PRIVATE KEY-----\nSTDOUT_PEM_P1_2\n"))
			_, _ = errBuf.Write([]byte(
				"STDERR_PEM_PRE_P1_2 -----BEGIN PRIVATE KEY-----INNER_P1_2-----END PRIVATE KEY----- safe_after_pem_p1_2 " +
					strings.Repeat("xyzw ", 7000) + "\n",
			))
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "xyzw")

			_, meta, marker := errBuf.formatStringWithLineMeta(false, false, false)
			if marker != collectorDiagTruncatedMarker {
				t.Fatalf("trailingMarker = %q, want %q", marker, collectorDiagTruncatedMarker)
			}
			if len(meta) != 1 || meta[0].pemOcc != 1 || meta[0].exitInPEM {
				t.Fatalf("lineMeta = %+v, want len=1 with pemOcc=1 and exitInPEM=false", meta)
			}

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"STDOUT_PEM_P1_2", "STDERR_PEM_PRE_P1_2", "INNER_P1_2"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", forbid, got)
				}
			}
			for _, want := range []string{"safe_after_pem_p1_2", collectorDiagTruncatedMarker} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("pem_marker_past_truncation_cutoff_clears_pem_occ_and_exit_in_pem", func(t *testing.T) {
			t.Parallel()
			_, errBuf := newCollectorDiagBuffers()
			_, _ = errBuf.Write([]byte(
				"head_no_pem_p1_2b " + strings.Repeat("xyzw ", 7000) + " -----BEGIN PRIVATE KEY-----\n",
			))
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "xyzw")

			_, meta, marker := errBuf.formatStringWithLineMeta(false, false, false)
			if marker != collectorDiagTruncatedMarker {
				t.Fatalf("trailingMarker = %q, want %q", marker, collectorDiagTruncatedMarker)
			}
			if len(meta) != 1 {
				t.Fatalf("len(lineMeta) = %d, want 1", len(meta))
			}
			if meta[0].pemOcc != 0 || meta[0].exitInPEM {
				t.Fatalf("lineMeta[0] = %+v, want pemOcc=0 and exitInPEM=false after PEM marker truncated away", meta[0])
			}
		})

		t.Run("closed_pem_near_start_and_truncated_unterminated_pem_clears_exit_in_pem_only", func(t *testing.T) {
			t.Parallel()
			_, errBuf := newCollectorDiagBuffers()
			_, _ = errBuf.Write([]byte(
				"-----BEGIN PRIVATE KEY-----K_P1_2C-----END PRIVATE KEY----- " +
					strings.Repeat("xyzw ", 7000) + " -----BEGIN PRIVATE KEY-----\n",
			))
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "xyzw")

			_, meta, marker := errBuf.formatStringWithLineMeta(false, false, false)
			if marker != collectorDiagTruncatedMarker {
				t.Fatalf("trailingMarker = %q, want %q", marker, collectorDiagTruncatedMarker)
			}
			if len(meta) != 1 {
				t.Fatalf("len(lineMeta) = %d, want 1", len(meta))
			}
			if meta[0].pemOcc != 1 || meta[0].exitInPEM {
				t.Fatalf("lineMeta[0] = %+v, want pemOcc=1 and exitInPEM=false after second unterminated PEM truncated away", meta[0])
			}
		})

		t.Run("multibyte_utf8_runes_straddling_single_line_truncation_cutoff", func(t *testing.T) {
			t.Parallel()
			// 5957 * len("[REDACTED] ") == 65527, leaving 9 bytes before collectorMaxDiagBytes (65536).
			basePrefix := strings.Repeat("xyzw ", 5957)
			const remBeforeCut = collectorMaxDiagBytes - 5957*len("[REDACTED] ")
			for _, tc := range []struct {
				name string
				r    string
			}{
				{name: "3byte_euro", r: "€"},
				{name: "4byte_emoji", r: "😀"},
			} {
				for bytesBeforeCut := 0; bytesBeforeCut <= len(tc.r); bytesBeforeCut++ {
					padLen := remBeforeCut - bytesBeforeCut
					outBuf, errBuf := newCollectorDiagBuffers()
					_, _ = errBuf.Write([]byte(basePrefix + strings.Repeat("p", padLen) + tc.r + " tail_after_utf8_cut\n"))
					outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "xyzw")
					errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "xyzw")

					raw, meta, marker := errBuf.formatStringWithLineMeta(false, false, false)
					if marker != collectorDiagTruncatedMarker {
						t.Fatalf("%s/bytesBeforeCut=%d: trailingMarker = %q, want %q", tc.name, bytesBeforeCut, marker, collectorDiagTruncatedMarker)
					}
					if len(meta) != 1 {
						t.Fatalf("%s/bytesBeforeCut=%d: len(lineMeta) = %d, want 1", tc.name, bytesBeforeCut, len(meta))
					}
					if !utf8.ValidString(raw) {
						t.Fatalf("%s/bytesBeforeCut=%d: formatStringWithLineMeta returned invalid UTF-8", tc.name, bytesBeforeCut)
					}
					if strings.Contains(raw, "tail_after_utf8_cut") {
						t.Fatalf("%s/bytesBeforeCut=%d: expected tail past cutoff to be truncated", tc.name, bytesBeforeCut)
					}
					combined := formatCombinedCollectorDiag(outBuf, errBuf)
					if !utf8.ValidString(combined) {
						t.Fatalf("%s/bytesBeforeCut=%d: formatCombinedCollectorDiag returned invalid UTF-8", tc.name, bytesBeforeCut)
					}
				}
			}
		})
	})

	t.Run("540_11_omitted_secret_spans_overlapping_trailing_marker_preserve_pem_and_omitted_meta", func(t *testing.T) {
		t.Parallel()

		t.Run("merged_open_pem_line_and_trailing_omitted_marker_keeps_exit_in_pem_and_omitted", func(t *testing.T) {
			t.Parallel()
			_, errBuf := newCollectorDiagBuffers()
			secret := "[REDACTED_PRIVATE_KEY]\n" + collectorDiagOverlongOmittedMarker
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secret)

			_, _ = errBuf.Write([]byte(
				strings.Repeat("x", collectorMaxPendingDiagLineBytes+64) + "\n" +
					"-----BEGIN PRIVATE KEY-----\n" +
					strings.Repeat("z", collectorMaxPendingDiagLineBytes+64),
			))

			res, meta, newTrailing := errBuf.formatStringWithLineMeta(false, false, false)
			if newTrailing != "" {
				t.Fatalf("newTrailing = %q, want empty after trailing marker redacted", newTrailing)
			}
			lines := strings.Split(strings.TrimSuffix(res, "\n"), "\n")
			if len(meta) != len(lines) || len(meta) != 2 {
				t.Fatalf("len(meta)=%d len(lines)=%d, want 2/2; res=%q", len(meta), len(lines), res)
			}
			if !meta[1].exitInPEM || !meta[1].omitted {
				t.Fatalf("meta[1] = %+v, want exitInPEM=true and omitted=true", meta[1])
			}
		})

		t.Run("direct_trailing_marker_overlap_inherits_open_pem_and_omitted", func(t *testing.T) {
			t.Parallel()
			raw := collectorDiagOverlongOmittedMarker + "\n[REDACTED_PRIVATE_KEY]\n" + collectorDiagOverlongOmittedMarker
			inMeta := []diagStderrLineMeta{
				{omitted: true},
				{pemOcc: 1, entryInPEM: false, exitInPEM: true},
			}
			markerStart := len(raw) - len(collectorDiagOverlongOmittedMarker)
			spans := []diagSpan{{start: markerStart, end: len(raw), repl: "[REDACTED]"}}

			res, meta, newTrailing := applyOmittedSecretSpansWithLineMeta(
				raw, spans, inMeta, collectorDiagOverlongOmittedMarker, true,
			)
			if newTrailing != "" {
				t.Fatalf("newTrailing = %q, want empty", newTrailing)
			}
			lines := strings.Split(strings.TrimSuffix(res, "\n"), "\n")
			if len(meta) != len(lines) || len(meta) != 3 {
				t.Fatalf("len(meta)=%d len(lines)=%d, want 3/3; res=%q", len(meta), len(lines), res)
			}
			if !meta[0].omitted {
				t.Fatalf("meta[0] = %+v, want omitted=true", meta[0])
			}
			if !meta[2].entryInPEM || !meta[2].exitInPEM || !meta[2].omitted {
				t.Fatalf("meta[2] = %+v, want entryInPEM=true exitInPEM=true omitted=true", meta[2])
			}
		})

		t.Run("merged_line_preserving_uncovered_pem_marker_before_omitted_secret", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			secret := "tail_sec_p1_3c\n" + collectorDiagOverlongOmittedMarker
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secret)
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secret)

			_, _ = outBuf.Write([]byte("-----BEGIN PRIVATE KEY-----\nSTDOUT_PEM_P1_3C\n"))
			_, _ = errBuf.Write([]byte(
				"STDERR_PEM_TAIL_P1_3C -----BEGIN PRIVATE KEY-----K_P1_3C-----END PRIVATE KEY----- after_end_visible_p1_3c tail_sec_p1_3c\n" +
					strings.Repeat("y", collectorMaxPendingDiagLineBytes+64) + "\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"STDOUT_PEM_P1_3C", "STDERR_PEM_TAIL_P1_3C", "K_P1_3C", "tail_sec_p1_3c"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", forbid, got)
				}
			}
			if !strings.Contains(got, "after_end_visible_p1_3c") {
				t.Fatalf("formatCombinedCollectorDiag dropped post-END text after merged omitted span:\n%s", got)
			}
		})
	})

	t.Run("540_12_json_credential_key_on_stdout_colon_and_value_on_stderr", func(t *testing.T) {
		t.Parallel()
		writeChunked := func(buf *BoundedDiagBuffer, s string, mode string) {
			if strings.Contains(mode, "crlf") {
				s = strings.ReplaceAll(s, "\n", "\r\n")
			}
			switch mode {
			case "whole", "crlf":
				_, _ = buf.Write([]byte(s))
			case "byte_wise", "crlf_byte_wise":
				for i := 0; i < len(s); i++ {
					_, _ = buf.Write([]byte{s[i]})
				}
			case "chunk_7":
				for i := 0; i < len(s); i += 7 {
					end := min(len(s), i+7)
					_, _ = buf.Write([]byte(s[i:end]))
				}
			default:
				t.Fatalf("unknown mode %q", mode)
			}
		}

		modes := []string{"whole", "byte_wise", "chunk_7", "crlf", "crlf_byte_wise"}
		cases := []struct {
			name        string
			stdout      string
			stderr      string
			forbid      []string
			want        []string
			checkParity bool
		}{
			{
				name:        "plain_secret_key_colon_on_stderr",
				stdout:      "\"client_secret\"\n",
				stderr:      "  : \"colon_on_err_zz21\"\nError: x_zz\n",
				forbid:      []string{"colon_on_err_zz21"},
				want:        []string{"\"client_secret\"", "[REDACTED]", "Error: x_zz"},
				checkParity: true,
			},
			{
				name:        "escaped_secret_key_colon_on_stderr",
				stdout:      "\\\"api_key\\\"\n",
				stderr:      "  : \\\"esc_colon_on_err_zz22\\\"\nError: x_zz\n",
				forbid:      []string{"esc_colon_on_err_zz22"},
				want:        []string{"[REDACTED]", "Error: x_zz"},
				checkParity: true,
			},
			{
				name:        "secret_key_colon_and_array_on_stderr",
				stdout:      "\"private_key\"\n",
				stderr:      "  : [\n    \"arr_colon_on_err_zz23\"\n  ]\nError: x_zz\n",
				forbid:      []string{"arr_colon_on_err_zz23"},
				want:        []string{"[REDACTED]", "Error: x_zz"},
				checkParity: true,
			},
			{
				name:        "auth_key_colon_and_object_on_stderr",
				stdout:      "\"Authorization\"\n",
				stderr:      "  : {\"tok\": \"auth_obj_colon_zz24\"}\nError: x_zz\n",
				forbid:      []string{"auth_obj_colon_zz24"},
				want:        []string{"[REDACTED]", "Error: x_zz"},
				checkParity: true,
			},
			{
				name:        "secret_key_blank_then_standalone_colon_then_value",
				stdout:      "\"client_secret\"\n",
				stderr:      "\n  :\n  \"three_line_colon_zz25\"\nError: x_zz\n",
				forbid:      []string{"three_line_colon_zz25"},
				want:        []string{"[REDACTED]", "Error: x_zz"},
				checkParity: true,
			},
			{
				name:        "secret_key_followed_by_non_colon_diagnostic_not_overredacted",
				stdout:      "\"client_secret\"\n",
				stderr:      "Error: \"benign_err_zz26\"\n",
				want:        []string{"Error: \"benign_err_zz26\""},
				checkParity: true,
			},
			{
				name:        "benign_key_followed_by_colon_value_not_redacted",
				stdout:      "\"prompt_tokens\"\n",
				stderr:      "  : \"benign_tokens_zz27\"\nError: x_zz\n",
				want:        []string{"benign_tokens_zz27", "Error: x_zz"},
				checkParity: true,
			},
			{
				name:   "secret_key_across_whitespace_overlong_stderr_line",
				stdout: "\"client_secret\"\n",
				stderr: strings.Repeat(" ", collectorMaxPendingDiagLineBytes+64) + "\n  : \"ws_overlong_colon_zz28\"\nError: x_zz\n",
				forbid: []string{"ws_overlong_colon_zz28"},
				want:   []string{collectorDiagOverlongOmittedMarker, "[REDACTED]", "Error: x_zz"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				modesToRun := modes
				if !tc.checkParity {
					modesToRun = []string{"whole"}
				}
				for _, mode := range modesToRun {
					outBuf, errBuf := newCollectorDiagBuffers()
					outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeChunked(outBuf, tc.stdout, mode)
					writeChunked(errBuf, tc.stderr, mode)
					got := formatCombinedCollectorDiag(outBuf, errBuf)

					for _, forbid := range tc.forbid {
						if strings.Contains(got, forbid) {
							t.Fatalf("mode=%s formatCombinedCollectorDiag leaked %q:\n%s", mode, forbid, got)
						}
					}
					for _, want := range tc.want {
						if !strings.Contains(got, want) {
							t.Fatalf("mode=%s formatCombinedCollectorDiag missing %q:\n%s", mode, want, got)
						}
					}
					if tc.checkParity {
						var single BoundedDiagBuffer
						single.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeChunked(&single, tc.stdout, mode)
						writeChunked(&single, tc.stderr, mode)
						wantSingle := single.String()
						normGot := strings.ReplaceAll(got, "\r\n", "\n")
						normSingle := strings.ReplaceAll(wantSingle, "\r\n", "\n")
						// Trim leading horizontal spaces per line where TrimSpace on errStr differs on line 0 of stderr.
						if strings.Contains(normSingle, "[REDACTED]") != strings.Contains(normGot, "[REDACTED]") {
							t.Fatalf("mode=%s cross-stream redaction mismatch vs single buffer:\ngot:    %q\nsingle: %q", mode, got, wantSingle)
						}
					}
				}
			})
		}
	})

	t.Run("540_13_fail_closed_defers_on_omitted_nonspace_stderr_line", func(t *testing.T) {
		t.Parallel()
		overlongNonSpace := strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "\n"

		t.Run("stdout_short_bearer_token_before_omitted_nonspace_stderr", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("note Bearer shrt1\n"))
			_, _ = errBuf.Write([]byte(overlongNonSpace + "Error: after_m03_a\n"))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "shrt1") {
				t.Fatalf("formatCombinedCollectorDiag leaked deferred short Bearer token %q:\n%s", "shrt1", got)
			}
			for _, want := range []string{"note Bearer [REDACTED]", collectorDiagOverlongOmittedMarker, "Error: after_m03_a"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("stdout_open_auth_quote_short_defer_before_omitted_nonspace_stderr", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\":\"Bearer \n  qf1\n"))
			_, _ = errBuf.Write([]byte(overlongNonSpace))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "qf1") {
				t.Fatalf("formatCombinedCollectorDiag leaked deferred quoted auth fragment %q:\n%s", "qf1", got)
			}
		})

		t.Run("stderr_short_bearer_defer_before_omitted_nonspace_stderr", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("note Bearer\n"))
			_, _ = errBuf.Write([]byte("  sf1\n" + overlongNonSpace + "Error: after_m03_c\n"))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "sf1") {
				t.Fatalf("formatCombinedCollectorDiag leaked stderr deferred short Bearer token %q:\n%s", "sf1", got)
			}
			for _, want := range []string{collectorDiagOverlongOmittedMarker, "Error: after_m03_c"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("stderr_auth_quote_short_defer_before_omitted_nonspace_stderr", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\":\"Bearer \n"))
			_, _ = errBuf.Write([]byte("  qferr1\n" + overlongNonSpace))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "qferr1") {
				t.Fatalf("formatCombinedCollectorDiag leaked stderr deferred quoted auth fragment %q:\n%s", "qferr1", got)
			}
		})
	})

	t.Run("576_1_quoted_credential_suffix_after_pem_end_between_pem_blocks_redacted", func(t *testing.T) {
		t.Parallel()

		t.Run("quoted_secret_suffix_between_pem_blocks", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"private_key\":\"-----BEGIN PRIVATE KEY-----\nSTDOUT_PEM_576_A\n"))
			_, _ = errBuf.Write([]byte(
				"STDERR_PEM_576_A -----END PRIVATE KEY-----SECRET_SUFFIX_576_A\", \"k2\":\"-----BEGIN PRIVATE KEY-----INNER_576_A-----END PRIVATE KEY-----\"}\n" +
					"Error: after_576_a\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"STDOUT_PEM_576_A", "STDERR_PEM_576_A", "SECRET_SUFFIX_576_A", "INNER_576_A"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", forbid, got)
				}
			}
			for _, want := range []string{`"k2":"[REDACTED_PRIVATE_KEY]"}`, "Error: after_576_a"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("quoted_auth_short_fragments_closed_in_kept_prefix_before_second_pem", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\":\"Bearer \n  qa1\nsecret norm out\n-----BEGIN PRIVATE KEY-----\n"))
			_, _ = errBuf.Write([]byte(
				"-----END PRIVATE KEY-----  qa2\", \"k2\":\"-----BEGIN PRIVATE KEY-----INNER_576_B-----END PRIVATE KEY-----\"}\n" +
					"Error: after_576_b\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"qa1", "secret norm out", "qa2", "INNER_576_B"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", forbid, got)
				}
			}
			for _, want := range []string{`"k2":"[REDACTED_PRIVATE_KEY]"}`, "Error: after_576_b"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})
	})

	t.Run("576_2_omitted_stderr_line_closing_stdout_auth_quote_preserves_following_error", func(t *testing.T) {
		t.Parallel()

		t.Run("plain_auth_quote_closed_on_omitted_stderr_line", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\": \"Bearer \n  qa_pre\n"))
			_, _ = errBuf.Write([]byte(
				strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "\"}\n" +
					"Error: visible_after_omitted_auth_close_576\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "qa_pre") {
				t.Fatalf("formatCombinedCollectorDiag leaked pre-omitted auth fragment %q:\n%s", "qa_pre", got)
			}
			for _, want := range []string{collectorDiagOverlongOmittedMarker, "Error: visible_after_omitted_auth_close_576"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("escaped_auth_quote_closed_on_omitted_stderr_line", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("msg=\"{\\\"Authorization\\\": \\\"Bearer \n"))
			_, _ = errBuf.Write([]byte(
				strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "\\\"}\" status=ok\n" +
					"Error: visible_after_escaped_auth_close_576\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, want := range []string{collectorDiagOverlongOmittedMarker, "Error: visible_after_escaped_auth_close_576"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("saw_pem_omitted_stderr_line_closing_auth_quote", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\": \"Bearer \n"))
			_, _ = errBuf.Write([]byte(
				strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) +
					" -----BEGIN PRIVATE KEY-----K_576_C-----END PRIVATE KEY-----\"}\n" +
					"Error: visible_after_pem_omitted_auth_close_576\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "K_576_C") {
				t.Fatalf("formatCombinedCollectorDiag leaked inline PEM %q:\n%s", "K_576_C", got)
			}
			for _, want := range []string{collectorDiagOverlongPEMOmittedMarker, "Error: visible_after_pem_omitted_auth_close_576"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})
	})

	t.Run("576_3_in_pem_omitted_stderr_line_resolves_deferred_auth_lines", func(t *testing.T) {
		t.Parallel()

		t.Run("stdout_deferred_auth_pem_omitted_end_with_trailing_error", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\":\"Bearer \nsecret foo bar\n-----BEGIN PRIVATE KEY-----\n"))
			_, _ = errBuf.Write([]byte(
				strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "-----END PRIVATE KEY-----\"}\n" +
					"Error: visible_1a\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "secret foo bar") {
				t.Fatalf("formatCombinedCollectorDiag leaked stdout deferred auth line:\n%s", got)
			}
			for _, want := range []string{"[REDACTED]", collectorDiagOverlongPEMOmittedMarker, "Error: visible_1a"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("stdout_deferred_auth_pem_omitted_end_at_eof", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\":\"Bearer \nsecret foo bar eof\n-----BEGIN PRIVATE KEY-----\n"))
			_, _ = errBuf.Write([]byte(
				strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "-----END PRIVATE KEY-----\"}\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "secret foo bar eof") {
				t.Fatalf("formatCombinedCollectorDiag leaked stdout deferred auth line at EOF:\n%s", got)
			}
			for _, want := range []string{"[REDACTED]", collectorDiagOverlongPEMOmittedMarker} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("stderr_deferred_auth_pem_omitted_end_with_trailing_error", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\":\"Bearer \n"))
			_, _ = errBuf.Write([]byte(
				"secret baz qux\n-----BEGIN PRIVATE KEY-----\n" +
					strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "-----END PRIVATE KEY-----\"}\n" +
					"Error: visible_1b\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "secret baz qux") {
				t.Fatalf("formatCombinedCollectorDiag leaked stderr deferred auth line:\n%s", got)
			}
			for _, want := range []string{"[REDACTED]", collectorDiagOverlongPEMOmittedMarker, "Error: visible_1b"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("stderr_deferred_auth_pem_omitted_end_at_eof", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\":\"Bearer \n"))
			_, _ = errBuf.Write([]byte(
				"secret baz qux eof\n-----BEGIN PRIVATE KEY-----\n" +
					strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "-----END PRIVATE KEY-----\"}\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "secret baz qux eof") {
				t.Fatalf("formatCombinedCollectorDiag leaked stderr deferred auth line at EOF:\n%s", got)
			}
			for _, want := range []string{"[REDACTED]", collectorDiagOverlongPEMOmittedMarker} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("unclosed_auth_quote_after_omitted_pem_end_at_eof_resolves_deferred_auth", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\":\"Bearer \nsecret unclosed out\n-----BEGIN PRIVATE KEY-----\n"))
			_, _ = errBuf.Write([]byte(
				strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "-----END PRIVATE KEY-----\n" +
					"secret unclosed err\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"secret unclosed out", "secret unclosed err"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", forbid, got)
				}
			}
			for _, want := range []string{"[REDACTED]", collectorDiagOverlongPEMOmittedMarker} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("pb2_pb8_escaped_auth_stdout_pem_omitted_end_supersedes_into_quoted_secret", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name       string
				stdoutHead string
				secretLine string
			}{
				{
					name:       "pb2_json_escaped_auth",
					stdoutHead: "{\"outer\": \"{\\\"Authorization\\\": \\\"Bearer \n",
					secretLine: "secret foo pb2",
				},
				{
					name:       "pb8_logfmt_escaped_auth",
					stdoutHead: "msg=\"{\\\"Authorization\\\": \\\"Bearer \n",
					secretLine: "secret foo pb8",
				},
			} {
				outBuf, errBuf := newCollectorDiagBuffers()
				outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

				_, _ = outBuf.Write([]byte(tc.stdoutHead + tc.secretLine + "\n-----BEGIN PRIVATE KEY-----\n"))
				_, _ = errBuf.Write([]byte(
					strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "-----END PRIVATE KEY----- {\"password\": \"\n" +
						strings.Repeat("b", collectorMaxPendingDiagLineBytes+128) + "\n" +
						"pw_tail_pb2\"}\n" +
						"Error: visible_after_supersede\n",
				))

				got := formatCombinedCollectorDiag(outBuf, errBuf)
				for _, forbid := range []string{tc.secretLine, "pw_tail_pb2"} {
					if strings.Contains(got, forbid) {
						t.Fatalf("%s: formatCombinedCollectorDiag leaked %q:\n%s", tc.name, forbid, got)
					}
				}
				for _, want := range []string{"[REDACTED]", collectorDiagOverlongPEMOmittedMarker, collectorDiagOverlongOmittedMarker, "Error: visible_after_supersede"} {
					if !strings.Contains(got, want) {
						t.Fatalf("%s: formatCombinedCollectorDiag missing %q:\n%s", tc.name, want, got)
					}
				}
			}
		})

		t.Run("pb9_escaped_auth_stdout_pem_omitted_end_supersedes_into_cred_container", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				endSuffix string
				closeLine string
				wantErr   bool
			}{
				{
					name:      "json_credentials_object",
					endSuffix: "-----END PRIVATE KEY----- {\"credentials\": {\n",
					closeLine: "\"secret\": \"inner_pb9\"}}\n",
					wantErr:   true,
				},
				{
					name:      "logfmt_credentials_container",
					endSuffix: "-----END PRIVATE KEY----- credentials={\n",
					closeLine: "\"secret\": \"inner_pb9\"}\n",
					wantErr:   false,
				},
			} {
				outBuf, errBuf := newCollectorDiagBuffers()
				outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

				_, _ = outBuf.Write([]byte("{\"outer\": \"{\\\"Authorization\\\": \\\"Bearer \nsecret foo pb9\n-----BEGIN PRIVATE KEY-----\n"))
				_, _ = errBuf.Write([]byte(
					strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + tc.endSuffix +
						tc.closeLine +
						"Error: visible_pb9\n",
				))

				got := formatCombinedCollectorDiag(outBuf, errBuf)
				for _, forbid := range []string{"secret foo pb9", "inner_pb9"} {
					if strings.Contains(got, forbid) {
						t.Fatalf("%s: formatCombinedCollectorDiag leaked %q:\n%s", tc.name, forbid, got)
					}
				}
				wants := []string{"[REDACTED]", collectorDiagOverlongPEMOmittedMarker}
				if tc.wantErr {
					wants = append(wants, "Error: visible_pb9")
				}
				for _, want := range wants {
					if !strings.Contains(got, want) {
						t.Fatalf("%s: formatCombinedCollectorDiag missing %q:\n%s", tc.name, want, got)
					}
				}
			}
		})

		t.Run("pb10_escaped_auth_stderr_pem_omitted_end_supersedes_into_quoted_secret", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"outer\": \"{\\\"Authorization\\\": \\\"Bearer \n"))
			_, _ = errBuf.Write([]byte(
				"secret baz pb10\n-----BEGIN PRIVATE KEY-----\n" +
					strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "-----END PRIVATE KEY----- {\"password\": \"\n" +
					strings.Repeat("b", collectorMaxPendingDiagLineBytes+128) + "\n" +
					"pw_tail_pb10\"}\n" +
					"Error: visible_pb10\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"secret baz pb10", "pw_tail_pb10"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", forbid, got)
				}
			}
			for _, want := range []string{"[REDACTED]", collectorDiagOverlongPEMOmittedMarker, collectorDiagOverlongOmittedMarker, "Error: visible_pb10"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("pb7_escaped_auth_pem_omitted_end_supersede_at_eof", func(t *testing.T) {
			t.Parallel()
			t.Run("stdout_pem_eof", func(t *testing.T) {
				t.Parallel()
				outBuf, errBuf := newCollectorDiagBuffers()
				outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

				_, _ = outBuf.Write([]byte("{\"outer\": \"{\\\"Authorization\\\": \\\"Bearer \nsecret foo pb7 out\n-----BEGIN PRIVATE KEY-----\n"))
				_, _ = errBuf.Write([]byte(
					strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "-----END PRIVATE KEY----- {\"password\": \"\n",
				))

				got := formatCombinedCollectorDiag(outBuf, errBuf)
				if strings.Contains(got, "secret foo pb7 out") {
					t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", "secret foo pb7 out", got)
				}
				for _, want := range []string{"[REDACTED]", collectorDiagOverlongPEMOmittedMarker} {
					if !strings.Contains(got, want) {
						t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
					}
				}
			})

			t.Run("stderr_pem_eof", func(t *testing.T) {
				t.Parallel()
				outBuf, errBuf := newCollectorDiagBuffers()
				outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

				_, _ = outBuf.Write([]byte("{\"outer\": \"{\\\"Authorization\\\": \\\"Bearer \n"))
				_, _ = errBuf.Write([]byte(
					"secret baz pb7 err\n-----BEGIN PRIVATE KEY-----\n" +
						strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "-----END PRIVATE KEY----- {\"password\": \"\n",
				))

				got := formatCombinedCollectorDiag(outBuf, errBuf)
				if strings.Contains(got, "secret baz pb7 err") {
					t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", "secret baz pb7 err", got)
				}
				for _, want := range []string{"[REDACTED]", collectorDiagOverlongPEMOmittedMarker} {
					if !strings.Contains(got, want) {
						t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
					}
				}
			})
		})
	})

	t.Run("576_4_passive_escaped_logfmt_bare_quote_requires_ws_and_accepts_quoted_kv", func(t *testing.T) {
		t.Parallel()

		t.Run("bare_quote_without_space_keeps_escaped_logfmt_auth_open_two_line", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("msg=\"{\\\"Authorization\\\": \\\"Bearer \n"))
			_, _ = errBuf.Write([]byte(
				strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "\"x=1\n" +
					"secret_part_2a\\\"}\" status=ok\n" +
					"Error: visible_2a\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "secret_part_2a") {
				t.Fatalf("formatCombinedCollectorDiag leaked %q after bare quote without whitespace:\n%s", "secret_part_2a", got)
			}
			for _, want := range []string{collectorDiagOverlongOmittedMarker, "Error: visible_2a"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("bare_quote_without_space_or_with_cr_keeps_escaped_logfmt_auth_open_single_line", func(t *testing.T) {
			t.Parallel()
			for _, tail := range []string{"\"x=1\n", "\"\rx=1\n"} {
				outBuf, errBuf := newCollectorDiagBuffers()
				outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

				_, _ = outBuf.Write([]byte("msg=\"{\\\"Authorization\\\": \\\"Bearer \n"))
				_, _ = errBuf.Write([]byte(
					strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + tail +
						"secret_single_2a\\\"}\"\n" +
						"Error: after_single_2a\n",
				))

				got := formatCombinedCollectorDiag(outBuf, errBuf)
				if strings.Contains(got, "secret_single_2a") {
					t.Fatalf("tail=%q: formatCombinedCollectorDiag leaked %q:\n%s", tail, "secret_single_2a", got)
				}
				for _, want := range []string{collectorDiagOverlongOmittedMarker, "Error: after_single_2a"} {
					if !strings.Contains(got, want) {
						t.Fatalf("tail=%q: formatCombinedCollectorDiag missing %q:\n%s", tail, want, got)
					}
				}
			}
		})

		t.Run("bare_quote_with_space_and_quoted_logfmt_kv_closes_escaped_logfmt_auth", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("msg=\"{\\\"Authorization\\\": \\\"Bearer \n  qa_pre_2b\n"))
			_, _ = errBuf.Write([]byte(
				strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "\" status=\"ok\" detail=\"fine\\\"here\"\n" +
					"Error: visible_2b\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "qa_pre_2b") {
				t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", "qa_pre_2b", got)
			}
			for _, want := range []string{collectorDiagOverlongOmittedMarker, "Error: visible_2b"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("bare_quote_with_bracketed_logfmt_key_tail_closes_escaped_logfmt_auth", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("msg=\"{\\\"Authorization\\\": \\\"Bearer \n  qa_pre_arrkey\n"))
			_, _ = errBuf.Write([]byte(
				strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "\" tags[0]=v\n" +
					"Error: visible_arrkey\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			if strings.Contains(got, "qa_pre_arrkey") {
				t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", "qa_pre_arrkey", got)
			}
			for _, want := range []string{collectorDiagOverlongOmittedMarker, "Error: visible_arrkey"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("bare_quote_followed_by_cr_and_space_at_eol_keeps_escaped_logfmt_auth_open", func(t *testing.T) {
			t.Parallel()
			for _, tail := range []string{"\"\r \n", "\"\r\r\n"} {
				outBuf, errBuf := newCollectorDiagBuffers()
				outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

				_, _ = outBuf.Write([]byte("msg=\"{\\\"Authorization\\\": \\\"Bearer \n"))
				_, _ = errBuf.Write([]byte(
					strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + tail +
						"secret_crbad\\\"}\"\n" +
						"Error: visible_crbad\n",
				))

				got := formatCombinedCollectorDiag(outBuf, errBuf)
				if strings.Contains(got, "secret_crbad") {
					t.Fatalf("tail=%q: formatCombinedCollectorDiag leaked %q:\n%s", tail, "secret_crbad", got)
				}
				for _, want := range []string{collectorDiagOverlongOmittedMarker, "Error: visible_crbad"} {
					if !strings.Contains(got, want) {
						t.Fatalf("tail=%q: formatCombinedCollectorDiag missing %q:\n%s", tail, want, got)
					}
				}
			}
		})
	})

	t.Run("576_5_fresh_timestamp_overlong_stderr_preserves_unclosed_stdout_auth_quote", func(t *testing.T) {
		t.Parallel()

		t.Run("pa6_plain_auth_quote_kept_open_across_fresh_timestamp_overlong_line", func(t *testing.T) {
			t.Parallel()
			outBuf, errBuf := newCollectorDiagBuffers()
			outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

			_, _ = outBuf.Write([]byte("{\"Authorization\": \"Bearer \n"))
			_, _ = errBuf.Write([]byte(
				"2026-12-16T03:00:00Z " + strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "\n" +
					"  tok_one_pa6 tok_two_pa6\"}\n" +
					"Error: after_pa6\n",
			))

			got := formatCombinedCollectorDiag(outBuf, errBuf)
			for _, forbid := range []string{"tok_one_pa6", "tok_two_pa6"} {
				if strings.Contains(got, forbid) {
					t.Fatalf("formatCombinedCollectorDiag leaked %q:\n%s", forbid, got)
				}
			}
			for _, want := range []string{collectorDiagOverlongOmittedMarker, "Error: after_pa6"} {
				if !strings.Contains(got, want) {
					t.Fatalf("formatCombinedCollectorDiag missing %q:\n%s", want, got)
				}
			}
		})

		t.Run("escaped_auth_quotes_kept_open_across_fresh_timestamp_overlong_line", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name       string
				stdoutText string
				closeTail  string
			}{
				{
					name:       "json_escaped_auth",
					stdoutText: "{\"outer\": \"{\\\"Authorization\\\": \\\"Bearer \n",
					closeTail:  "  tok_esc_one tok_esc_two\\\"}\"}\n",
				},
				{
					name:       "logfmt_escaped_auth",
					stdoutText: "msg=\"{\\\"Authorization\\\": \\\"Bearer \n",
					closeTail:  "  tok_esc_one tok_esc_two\\\"}\" status=ok\n",
				},
			} {
				outBuf, errBuf := newCollectorDiagBuffers()
				outBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				errBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})

				_, _ = outBuf.Write([]byte(tc.stdoutText))
				_, _ = errBuf.Write([]byte(
					"2026-12-16T03:00:00Z " + strings.Repeat("a", collectorMaxPendingDiagLineBytes+128) + "\n" +
						tc.closeTail +
						"Error: after_esc_pa6\n",
				))

				got := formatCombinedCollectorDiag(outBuf, errBuf)
				for _, forbid := range []string{"tok_esc_one", "tok_esc_two"} {
					if strings.Contains(got, forbid) {
						t.Fatalf("%s: formatCombinedCollectorDiag leaked %q:\n%s", tc.name, forbid, got)
					}
				}
				for _, want := range []string{collectorDiagOverlongOmittedMarker, "Error: after_esc_pa6"} {
					if !strings.Contains(got, want) {
						t.Fatalf("%s: formatCombinedCollectorDiag missing %q:\n%s", tc.name, want, got)
					}
				}
			}
		})
	})

}

func TestCollectorBoundedDiagBufferInternalCachingAndTruncationShortCircuit(t *testing.T) {
	t.Parallel()
	credPath := filepath.Join(t.TempDir(), "cached-sa.json")
	const (
		cachedKeyID = "cached-key-id-4411"
		cachedEmail = "cached-sa@proj.iam.gserviceaccount.com"
		cachedPEM   = "-----BEGIN PRIVATE KEY-----\nCACHED_SA_KEY_BODY_7788\n-----END PRIVATE KEY-----\n"
	)
	credPayload, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "proj",
		"private_key_id": cachedKeyID,
		"private_key":    cachedPEM,
		"client_email":   cachedEmail,
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if err := os.WriteFile(credPath, credPayload, 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}

	var cachedBuf BoundedDiagBuffer
	cachedBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{File: credPath})
	if err := os.Remove(credPath); err != nil {
		t.Fatalf("remove creds: %v", err)
	}
	if len(cachedBuf.preparedSecrets) == 0 {
		t.Fatal("preparedSecrets empty after SetCredentialRedactions")
	}

	var truncBuf BoundedDiagBuffer
	truncBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{
		ImpersonateServiceAccount: "post-trunc@proj.iam.gserviceaccount.com",
	})
	fill := strings.Repeat(strings.Repeat("x", 127)+"\n", 513) // 65,664 B > MaxDiagBytes
	if n, wErr := truncBuf.Write([]byte(fill)); wErr != nil || n != len(fill) {
		t.Fatalf("fill Write = (%d, %v), want (%d, nil)", n, wErr, len(fill))
	}
	if !truncBuf.truncated {
		t.Fatal("expected truncBuf.truncated = true after exceeding MaxDiagBytes")
	}
	if truncBuf.pending.Len() != 0 {
		t.Fatalf("expected empty pending buffer after truncation, got %d", truncBuf.pending.Len())
	}
	postTruncPayload := []byte("-----BEGIN PRIVATE KEY-----\nPOST_TRUNC_SECRET_PEM\npost-trunc@proj.iam.gserviceaccount.com")
	if n, wErr := truncBuf.Write(postTruncPayload); wErr != nil || n != len(postTruncPayload) {
		t.Fatalf("post-trunc Write = (%d, %v), want (%d, nil)", n, wErr, len(postTruncPayload))
	}
	if truncBuf.inPEMKeyBlock {
		t.Fatal("post-trunc Write mutated inPEMKeyBlock; expected immediate short-circuit")
	}
	if truncBuf.pending.Len() != 0 {
		t.Fatalf("post-trunc Write wrote %d bytes into pending; expected immediate short-circuit", truncBuf.pending.Len())
	}
}
