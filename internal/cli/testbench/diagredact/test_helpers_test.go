// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"fmt"
	"runtime/debug"
	"strings"
	"testing"
)

func formatCollectorExitErr(prefix string, waitErr error, diag DiagSource) error {
	diagStr := ReadCollectorDiag(diag)
	if waitErr == nil {
		return fmt.Errorf("%s (exit status 0): %s", prefix, diagStr)
	}
	return fmt.Errorf("%s (%w): %s", prefix, waitErr, diagStr)
}

var raceDetectorEnabled = func() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-race" && s.Value == "true" {
			return true
		}
	}
	return false
}()

func diagParityChunkSteps(payloadLen int, steps []int) []int {
	if !raceDetectorEnabled || payloadLen <= 64*1024 || len(steps) <= 2 {
		return steps
	}
	var hasZero bool
	bestNonZero := 0
	for _, s := range steps {
		if s == 0 {
			hasZero = true
			continue
		}
		if s == 4096 || (bestNonZero != 4096 && s > bestNonZero) {
			bestNonZero = s
		}
	}
	out := make([]int, 0, 2)
	if hasZero {
		out = append(out, 0)
	}
	if bestNonZero > 0 {
		out = append(out, bestNonZero)
	}
	if len(out) == 0 {
		return steps
	}
	return out
}

func writeDiagBoundaryChunks(t *testing.T, buf *BoundedDiagBuffer, payload string, step int) {
	t.Helper()
	if raceDetectorEnabled && len(payload) > 64*1024 && step > 0 && step < 1024 {
		writeDiagBoundaryChunksWithWriterOpts(t, buf.Write, payload, step, 32, 16384)
		return
	}
	writeDiagBoundaryChunksWithWriter(t, buf.Write, payload, step)
}

func writeDiagBoundaryChunksWithWriter(t *testing.T, writeFn func([]byte) (int, error), payload string, step int) {
	t.Helper()
	writeDiagBoundaryChunksWithWriterOpts(t, writeFn, payload, step, 96, 4096)
}

func writeDiagBoundaryChunksWithWriterOpts(t *testing.T, writeFn func([]byte) (int, error), payload string, step, edgeGuard, strideSize int) {
	t.Helper()
	if step <= 0 {
		if _, err := writeFn([]byte(payload)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		return
	}
	if step >= 1024 || len(payload) <= 2048 {
		for off := 0; off < len(payload); off += step {
			end := min(len(payload), off+step)
			if _, err := writeFn([]byte(payload[off:end])); err != nil {
				t.Fatalf("Write(step=%d): %v", step, err)
			}
		}
		return
	}
	const minFillerRun = 256
	// Keep line breaks, quotes, key/value delimiters, escapes, brackets/braces,
	// and PEM/header dashes stepped at step at all times; long homogeneous runs
	// (>= minFillerRun) of non-structural filler bytes still step leading/trailing
	// edges and all buffer/line threshold windows at step while striding identical
	// interiors.
	isNonStrideable := func(b byte) bool {
		switch b {
		case '\n', '\r', '"', ':', '=', '\\', '[', ']', '{', '}', '-':
			return true
		default:
			return false
		}
	}
	stepStride := max(step, (strideSize/step)*step)
	lineStart := 0
	emitChunk := func(start, end int) {
		if end <= start {
			return
		}
		if _, err := writeFn([]byte(payload[start:end])); err != nil {
			t.Fatalf("Write(step=%d): %v", step, err)
		}
		if nl := strings.LastIndexByte(payload[start:end], '\n'); nl >= 0 {
			lineStart = start + nl + 1
		}
	}
	for off := 0; off < len(payload); {
		if !isNonStrideable(payload[off]) {
			if run := repeatedStringByteRunLen(payload[off:]); run >= minFillerRun {
				runEnd := off + run
				// Step the leading and trailing edges of identical filler runs on the k*step grid,
				// plus +-edgeGuard windows around line/buffer thresholds, and stride pure interiors on grid multiples.
				leadEnd := min(runEnd, off+edgeGuard)
				for off < leadEnd {
					end := min(len(payload), off+step)
					emitChunk(off, end)
					off = end
				}
				tailGuardStart := max(off, runEnd-edgeGuard)
				crits := [8]int{
					4096,
					8192,
					collectorMaxDiagBytes,
					collectorMaxPendingDiagLineBytes,
					lineStart + 4096,
					lineStart + 8192,
					lineStart + collectorMaxDiagBytes,
					lineStart + collectorMaxPendingDiagLineBytes,
				}
				for off < tailGuardStart {
					stop := tailGuardStart
					inGuard := false
					guardEnd := off
					for _, crit := range crits {
						lo := crit - edgeGuard
						hi := crit + edgeGuard
						if off >= lo && off < hi {
							inGuard = true
							guardEnd = max(guardEnd, min(tailGuardStart, hi))
						} else if lo > off && lo < stop {
							stop = lo
						}
					}
					if inGuard {
						for off < guardEnd {
							end := min(len(payload), off+step)
							emitChunk(off, end)
							off = end
						}
						continue
					}
					stopGrid := (stop / step) * step
					if stopGrid > off {
						for off < stopGrid {
							end := min(stopGrid, off+stepStride)
							emitChunk(off, end)
							off = end
						}
					} else {
						end := min(len(payload), off+step)
						emitChunk(off, end)
						off = end
					}
				}
				for off < runEnd {
					end := min(len(payload), off+step)
					emitChunk(off, end)
					off = end
				}
				continue
			}
		}
		end := min(len(payload), off+step)
		emitChunk(off, end)
		off = end
	}
}
