// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"strings"
	"testing"
	"time"
)

func TestLogfmtPEMMaskMemoizationParity(t *testing.T) {
	spanContains := func(t *testing.T, line string, spans []diagSpan, needle string) bool {
		t.Helper()
		idx := strings.Index(line, needle)
		if idx < 0 {
			t.Fatalf("needle %q not found in line", needle)
		}
		end := idx + len(needle)
		for _, sp := range spans {
			if sp.start <= idx && end <= sp.end {
				return true
			}
		}
		return false
	}

	spanOverlaps := func(t *testing.T, line string, spans []diagSpan, needle string) bool {
		t.Helper()
		idx := strings.Index(line, needle)
		if idx < 0 {
			t.Fatalf("needle %q not found in line", needle)
		}
		end := idx + len(needle)
		for _, sp := range spans {
			if sp.start < end && idx < sp.end {
				return true
			}
		}
		return false
	}

	t.Run("unclosed_pem_before_container_keeps_nil_masks", func(t *testing.T) {
		// Because valStart > lastPEMDashIdx, line[valStart:eol] has no "-----" and
		// linePEMMasks must stay nil (matching strings.Contains(line[valStart:eol], "-----")).
		// If the unclosed PEM span were applied here, it would cover valStart and prevent
		// findBalancedLogfmtContainerEndWithState from matching "{a b}".
		line := "prefix=-----BEGIN PRIVATE KEY-----MIIBODY secret={a b} component=bq"
		_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
		if exitSt.active {
			t.Fatalf("expected inactive exit container state, got %+v", exitSt)
		}
		if !spanContains(t, line, spans, "{a b}") {
			t.Fatalf("expected entire {a b} container to be masked, got spans=%+v", spans)
		}
		if spanOverlaps(t, line, spans, "component=bq") {
			t.Fatalf("unexpectedly masked trailing benign field, spans=%+v", spans)
		}
	})

	t.Run("unclosed_pem_after_earlier_container_keeps_nil_masks", func(t *testing.T) {
		// The first container primes cachedLinePEMMasks with the unclosed PEM span that
		// extends to EOL (covering the later container). For the second container,
		// valStart > lastPEMDashIdx, so linePEMMasks must still stay nil instead of
		// reusing cachedLinePEMMasks.
		line := "secret={k0 v0} prefix=-----BEGIN PRIVATE KEY-----MIIBODY secret={a b} component=bq"
		_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
		if exitSt.active {
			t.Fatalf("expected inactive exit container state, got %+v", exitSt)
		}
		for _, wantMasked := range []string{"{k0 v0}", "{a b}"} {
			if !spanContains(t, line, spans, wantMasked) {
				t.Fatalf("expected %q to be masked, got spans=%+v", wantMasked, spans)
			}
		}
		if spanOverlaps(t, line, spans, "component=bq") {
			t.Fatalf("unexpectedly masked trailing benign field, spans=%+v", spans)
		}

		// End-to-end standalone scanning runs with credContext=false, so using
		// secret= (rather than token=) ensures the earlier container is also
		// redacted before the unclosed PEM masks the remainder of the line.
		// Closing the PEM block on a following line and then emitting a benign
		// non-fresh continuation line also verifies end-to-end that the second
		// container did not reuse the cached unclosed PEM mask (which would
		// leave pendingCredContainer active and corrupt the post-PEM line).
		payload := line + "\n-----END PRIVATE KEY-----\nsafe_after_pem=ok\n"
		var buf BoundedDiagBuffer
		if _, err := buf.Write([]byte(payload)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		got := buf.String()
		const wantFirstLine = "secret=[REDACTED] prefix=[REDACTED_PRIVATE_KEY]"
		firstLine, _, _ := strings.Cut(got, "\n")
		if firstLine != wantFirstLine {
			t.Fatalf("BoundedDiagBuffer first line = %q, want %q (full=%q)", firstLine, wantFirstLine, got)
		}
		if !strings.Contains(got, "safe_after_pem=ok") {
			t.Fatalf("BoundedDiagBuffer spuriously masked post-PEM line: %q", got)
		}
		if strings.Contains(got, "k0") || strings.Contains(got, "MIIBODY") {
			t.Fatalf("BoundedDiagBuffer leaked pre-PEM or PEM content: %q", got)
		}
	})

	t.Run("closed_pem_before_container", func(t *testing.T) {
		line := "pem=-----BEGIN PRIVATE KEY-----MII}BODY-----END PRIVATE KEY----- secret={a b} component=bq"
		_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
		if exitSt.active {
			t.Fatalf("expected inactive exit container state, got %+v", exitSt)
		}
		if !spanContains(t, line, spans, "{a b}") {
			t.Fatalf("expected {a b} to be masked, got spans=%+v", spans)
		}
		if spanOverlaps(t, line, spans, "component=bq") {
			t.Fatalf("unexpectedly masked component=bq, spans=%+v", spans)
		}
	})

	t.Run("containers_before_around_and_after_pem_block", func(t *testing.T) {
		line := `secret={k1 v1} credentials={"pk":"-----BEGIN PRIVATE KEY-----MII"}BODY-----END PRIVATE KEY-----","k":"SECRET_AFTER_PEM"} token={k2 v2} component=bq`
		_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
		if exitSt.active {
			t.Fatalf("expected inactive exit container state, got %+v", exitSt)
		}
		for _, wantMasked := range []string{"{k1 v1}", "SECRET_AFTER_PEM", "{k2 v2}"} {
			if !spanContains(t, line, spans, wantMasked) {
				t.Fatalf("expected %q to be masked, got spans=%+v", wantMasked, spans)
			}
		}
		if spanOverlaps(t, line, spans, "component=bq") {
			t.Fatalf("unexpectedly masked component=bq, spans=%+v", spans)
		}

		var buf BoundedDiagBuffer
		if _, err := buf.Write([]byte(line + "\n")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		got := buf.String()
		for _, bad := range []string{"k1", "v1", "MII", "SECRET_AFTER_PEM", "k2", "v2"} {
			if strings.Contains(got, bad) {
				t.Fatalf("BoundedDiagBuffer leaked %q in %q", bad, got)
			}
		}
		if !strings.Contains(got, "component=bq") {
			t.Fatalf("BoundedDiagBuffer dropped component=bq in %q", got)
		}
	})

	t.Run("long_container_step_fallback_with_pem_body", func(t *testing.T) {
		pad := strings.Repeat("x", 4200)
		line := `secret={k1 v1} credentials={"pad":"` + pad + `","pk":"-----BEGIN PRIVATE KEY-----MII"}BODY-----END PRIVATE KEY-----","k":"SECRET_PAST_4096"} component=bq`
		_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
		if exitSt.active {
			t.Fatalf("expected inactive exit container state, got %+v", exitSt)
		}
		for _, wantMasked := range []string{"{k1 v1}", "SECRET_PAST_4096"} {
			if !spanContains(t, line, spans, wantMasked) {
				t.Fatalf("expected %q to be masked, got spans=%+v", wantMasked, spans)
			}
		}
		if spanOverlaps(t, line, spans, "component=bq") {
			t.Fatalf("unexpectedly masked component=bq, spans=%+v", spans)
		}
	})

	t.Run("preceding_bare_dashes_with_unquoted_pem_in_container", func(t *testing.T) {
		// Pins strings.LastIndex (not strings.Index) for lastPEMDashIdx: a bare "-----"
		// before valStart must not hide the PEM block inside the later container.
		line := "sep=----- secret={-----BEGIN PRIVATE KEY-----MII}BODY2-----END PRIVATE KEY----- hunter4LEAK} component=bq"
		_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
		if exitSt.active {
			t.Fatalf("expected inactive exit container state, got %+v", exitSt)
		}
		if !spanContains(t, line, spans, "hunter4LEAK") {
			t.Fatalf("expected hunter4LEAK inside container to be masked, got spans=%+v", spans)
		}
		if spanOverlaps(t, line, spans, "component=bq") {
			t.Fatalf("unexpectedly masked component=bq, spans=%+v", spans)
		}

		var buf BoundedDiagBuffer
		if _, err := buf.Write([]byte(line + "\n")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		got := buf.String()
		for _, bad := range []string{"MII", "BODY2", "hunter4LEAK"} {
			if strings.Contains(got, bad) {
				t.Fatalf("BoundedDiagBuffer leaked %q in %q", bad, got)
			}
		}
		if !strings.Contains(got, "component=bq") {
			t.Fatalf("BoundedDiagBuffer dropped component=bq in %q", got)
		}
	})

	t.Run("preceding_container_and_closed_pem_reuses_cached_masks", func(t *testing.T) {
		// First container primes cachedLinePEMMasks; the later container follows a closed
		// PEM block and contains an unquoted PEM with "}", pinning both strings.LastIndex
		// and cachedLinePEMMasks reuse.
		line := "secret={k0 v0} pem=-----BEGIN PRIVATE KEY-----MIIBODY1-----END PRIVATE KEY----- credentials={-----BEGIN PRIVATE KEY-----MII}BODY2-----END PRIVATE KEY----- hunter4LEAK} component=bq"
		_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
		if exitSt.active {
			t.Fatalf("expected inactive exit container state, got %+v", exitSt)
		}
		for _, wantMasked := range []string{"{k0 v0}", "hunter4LEAK"} {
			if !spanContains(t, line, spans, wantMasked) {
				t.Fatalf("expected %q to be masked, got spans=%+v", wantMasked, spans)
			}
		}
		if spanOverlaps(t, line, spans, "component=bq") {
			t.Fatalf("unexpectedly masked component=bq, spans=%+v", spans)
		}

		var buf BoundedDiagBuffer
		if _, err := buf.Write([]byte(line + "\n")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		got := buf.String()
		for _, bad := range []string{"k0", "v0", "MIIBODY1", "BODY2", "hunter4LEAK"} {
			if strings.Contains(got, bad) {
				t.Fatalf("BoundedDiagBuffer leaked %q in %q", bad, got)
			}
		}
		if !strings.Contains(got, "component=bq") {
			t.Fatalf("BoundedDiagBuffer dropped component=bq in %q", got)
		}
	})

	t.Run("bare_dashes_without_pem_block", func(t *testing.T) {
		line := "secret={a b} token={c d} sep=----- component=bq"
		_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
		if exitSt.active {
			t.Fatalf("expected inactive exit container state, got %+v", exitSt)
		}
		for _, wantMasked := range []string{"{a b}", "{c d}"} {
			if !spanContains(t, line, spans, wantMasked) {
				t.Fatalf("expected %q to be masked, got spans=%+v", wantMasked, spans)
			}
		}
		if spanOverlaps(t, line, spans, "component=bq") {
			t.Fatalf("unexpectedly masked component=bq, spans=%+v", spans)
		}
	})

	t.Run("trailing_cr_with_pem_and_bare_dashes", func(t *testing.T) {
		cases := []struct {
			name       string
			line       string
			wantMasked []string
		}{
			{
				name:       "pem_before_cr",
				line:       `secret={a b} credentials={"pk":"-----BEGIN PRIVATE KEY-----MII"}BODY-----END PRIVATE KEY-----","k":"S1"}` + "\r",
				wantMasked: []string{"{a b}", "S1"},
			},
			{
				name:       "bare_dashes_before_cr",
				line:       "secret={a b} tail=-----\r",
				wantMasked: []string{"{a b}"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				eol := len(tc.line) - 1
				_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(tc.line, 0, true, nil, true)
				if exitSt.active {
					t.Fatalf("expected inactive exit container state, got %+v", exitSt)
				}
				for _, sp := range spans {
					if sp.end > eol {
						t.Fatalf("span %+v crossed trailing CR boundary eol=%d", sp, eol)
					}
				}
				for _, want := range tc.wantMasked {
					if !spanContains(t, tc.line, spans, want) {
						t.Fatalf("expected %q to be masked, got spans=%+v", want, spans)
					}
				}
			})
		}
	})

	t.Run("multiple_containers_without_dashes", func(t *testing.T) {
		line := "secret={a b} token=[c d] password={e f} component=bq"
		_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
		if exitSt.active {
			t.Fatalf("expected inactive exit container state, got %+v", exitSt)
		}
		for _, wantMasked := range []string{"{a b}", "[c d]", "{e f}"} {
			if !spanContains(t, line, spans, wantMasked) {
				t.Fatalf("expected %q to be masked, got spans=%+v", wantMasked, spans)
			}
		}
		if spanOverlaps(t, line, spans, "component=bq") {
			t.Fatalf("unexpectedly masked component=bq, spans=%+v", spans)
		}
	})
}

func TestLogfmtPEMMaskSliceImmutability(t *testing.T) {
	line := `{"pk":"-----BEGIN PRIVATE KEY-----MII"}BODY-----END PRIVATE KEY-----","k":"v"}`
	ps, _ := collectPEMLineSpans(line)
	if len(ps) != 1 {
		t.Fatalf("expected 1 PEM span, got %+v", ps)
	}
	sentinel := diagSpan{start: 999, end: 1000, kind: diagSpanPEM, repl: "SENTINEL"}
	backing := make([]diagSpan, 2, 4)
	backing[0] = ps[0]
	backing[1] = sentinel
	masks := backing[:1]

	budget := 4096
	end, ok, _, _ := findBalancedLogfmtContainerEndWithState(line, 0, &budget, masks)
	if !ok || end != len(line) {
		t.Fatalf("findBalancedLogfmtContainerEndWithState = (%d, %v), want (%d, true)", end, ok, len(line))
	}
	if backing[0] != ps[0] || backing[1] != sentinel {
		t.Fatalf("findBalancedLogfmtContainerEndWithState mutated masks backing array: %+v", backing)
	}

	stepEnd, stepExit := stepDiagCredContainerLineWithMasks(line[1:], 1, diagCredContainerState{active: true, depth: 1}, masks)
	if stepExit.active || stepEnd != len(line)-1 {
		t.Fatalf("stepDiagCredContainerLineWithMasks = (%d, %+v), want (%d, inactive)", stepEnd, stepExit, len(line)-1)
	}
	if backing[0] != ps[0] || backing[1] != sentinel {
		t.Fatalf("stepDiagCredContainerLineWithMasks mutated masks backing array: %+v", backing)
	}
}

// TestLogfmtPEMMaskMemoizationLinearScaling checks allocation and time scaling.
// Do not call t.Parallel() here or in child subtests: testing.AllocsPerRun panics in parallel tests.
func TestLogfmtPEMMaskMemoizationLinearScaling(t *testing.T) {
	buildLine := func(n int, prefix, suffix string) string {
		var sb strings.Builder
		sb.Grow(len(prefix) + n*13 + len(suffix))
		sb.WriteString(prefix)
		for range n {
			sb.WriteString("secret={a b} ")
		}
		sb.WriteString(suffix)
		return sb.String()
	}

	const pemSuffix = `credentials={"pk":"-----BEGIN PRIVATE KEY-----MII"}BODY-----END PRIVATE KEY-----","k":"S1"}`
	const pemPrefix = `pem=-----BEGIN PRIVATE KEY-----MII}BODY-----END PRIVATE KEY----- `

	// Deterministic allocation gate: with memoization, collectPEMLineSpans runs once per line
	// instead of once per container. Only allocs_bounded_with_trailing_pem fails on unmemoized
	// logfmt.go; allocs_bounded_with_leading_pem catches per-container rescans that ignore the
	// valStart <= lastPEMDashIdx predicate, while the memoized predicate-bypass case is
	// covered by the unclosed_pem_*_keeps_nil_masks subtests.
	t.Run("allocs_bounded_with_trailing_pem", func(t *testing.T) {
		line := buildLine(3200, "", pemSuffix)
		allocs := testing.AllocsPerRun(5, func() {
			_, spans, _ := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
			if len(spans) < 3200 {
				t.Fatalf("expected >= 3200 spans, got %d", len(spans))
			}
		})
		t.Logf("n=3200 trailing PEM allocs=%.1f", allocs)
		if allocs > 256 {
			t.Fatalf("n=3200 trailing PEM allocated %.1f objects per run, want <= 256 (per-container PEM rescan regression)", allocs)
		}
	})

	t.Run("allocs_bounded_with_leading_pem", func(t *testing.T) {
		line := buildLine(3200, pemPrefix, "")
		allocs := testing.AllocsPerRun(5, func() {
			_, spans, _ := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
			if len(spans) < 3200 {
				t.Fatalf("expected >= 3200 spans, got %d", len(spans))
			}
		})
		t.Logf("n=3200 leading PEM allocs=%.1f", allocs)
		if allocs > 256 {
			t.Fatalf("n=3200 leading PEM allocated %.1f objects per run, want <= 256", allocs)
		}
	})

	measureOnce := func(line string, iters int) (time.Duration, int) {
		start := time.Now()
		sum := 0
		for range iters {
			_, spans, _ := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
			sum += len(spans)
		}
		return time.Since(start), sum
	}

	// Calibrate iterations by doubling until the minimum of two samples reaches targetWindow,
	// so a single scheduling spike cannot stop calibration early and coarse clocks (e.g.
	// 15.625ms Windows InterruptTime ticks) measure >= 2 full ticks in plain mode.
	calibrate := func(line string, target time.Duration, maxIters int) (int, int) {
		iters := 1
		acc := 0
		for {
			d1, n1 := measureOnce(line, iters)
			acc += n1
			if iters >= maxIters {
				return iters, acc
			}
			if d1 >= target {
				d2, n2 := measureOnce(line, iters)
				acc += n2
				if min(d1, d2) >= target {
					return iters, acc
				}
			}
			iters = min(iters*2, maxIters)
		}
	}

	const (
		nSmall = 200
		nLarge = 12800 // 64x input size: ~64x linear vs ~4096x quadratic.
	)
	targetWindow := 40 * time.Millisecond
	minReliableSample := 10 * time.Millisecond
	rounds := 5
	maxSmallIters := 4096
	maxLargeIters := 64
	if raceDetectorEnabled {
		targetWindow = 16 * time.Millisecond
		minReliableSample = time.Millisecond
		rounds = 4
		maxSmallIters = 512
		maxLargeIters = 16
	}

	for _, tc := range []struct {
		name   string
		suffix string
	}{
		{name: "trailing_pem", suffix: pemSuffix},
		{name: "trailing_bare_dashes", suffix: "sep=-----"},
		{name: "no_dashes", suffix: "component=bq"},
	} {
		t.Run("scaling_"+tc.name, func(t *testing.T) {
			smallLine := buildLine(nSmall, "", tc.suffix)
			largeLine := buildLine(nLarge, "", tc.suffix)

			// Warm up and dynamically calibrate both sizes before collecting alternating rounds.
			acc := 0
			_, warmSmallSpans, _ := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(smallLine, 0, true, nil, true)
			_, warmLargeSpans, _ := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(largeLine, 0, true, nil, true)
			acc += len(warmSmallSpans) + len(warmLargeSpans)

			smallIters, calSmallAcc := calibrate(smallLine, targetWindow, maxSmallIters)
			largeIters, calLargeAcc := calibrate(largeLine, targetWindow, maxLargeIters)
			acc += calSmallAcc + calLargeAcc

			bestSmall := time.Duration(1<<63 - 1)
			bestLarge := time.Duration(1<<63 - 1)
			for r := range rounds {
				var dSmall, dLarge time.Duration
				var nS, nL int
				if r%2 == 0 {
					dSmall, nS = measureOnce(smallLine, smallIters)
					dLarge, nL = measureOnce(largeLine, largeIters)
				} else {
					dLarge, nL = measureOnce(largeLine, largeIters)
					dSmall, nS = measureOnce(smallLine, smallIters)
				}
				acc += nS + nL
				if dSmall < bestSmall {
					bestSmall = dSmall
				}
				if dLarge < bestLarge {
					bestLarge = dLarge
				}
			}
			if acc <= 0 {
				t.Fatalf("unexpected span accumulator %d", acc)
			}
			if bestSmall < minReliableSample {
				t.Skipf("%s: small sample below reliable clock resolution (%v < %v at smallIters=%d)", tc.name, bestSmall, minReliableSample, smallIters)
			}
			if bestLarge < minReliableSample {
				t.Skipf("%s: large sample below reliable clock resolution (%v < %v at largeIters=%d)", tc.name, bestLarge, minReliableSample, largeIters)
			}

			perSmallBest := float64(bestSmall) / float64(smallIters)
			perLargeBest := float64(bestLarge) / float64(largeIters)
			ratio := perLargeBest / perSmallBest
			t.Logf("%s: n=%d iters=%d best=%v (%.1fµs/op), n=%d iters=%d best=%v (%.1fµs/op), ratio=%.2fx (size ratio=64x)",
				tc.name, nSmall, smallIters, bestSmall, perSmallBest/1e3, nLarge, largeIters, bestLarge, perLargeBest/1e3, ratio)

			// 64x input growth scales ~64x linearly vs >>250x quadratically; 192x allows 3x
			// headroom for noisy CI runners and coarse Windows tick quantization while
			// reliably catching O(n^2) regressions across all three input shapes.
			const maxRatio = 192.0
			if ratio > maxRatio {
				t.Fatalf("%s scaled super-linearly: %.2fx for 64x size increase (want <= %.0fx; n=%d best: %.1fµs, n=%d best: %.1fµs)",
					tc.name, ratio, maxRatio, nSmall, perSmallBest/1e3, nLarge, perLargeBest/1e3)
			}
		})
	}
}
