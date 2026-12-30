// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"math"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

type pairedScalingMeasurement struct {
	itSmall     int
	itLarge     int
	medSmallNS  float64
	medLargeNS  float64
	medRatio    float64
	roundRatios []float64
}

func assertPairedLinearScaling(
	t *testing.T,
	label string,
	nSmall, nLarge int,
	runSmall, runLarge func() int,
	maxPerUnitRatio float64,
) pairedScalingMeasurement {
	t.Helper()
	if nSmall <= 0 || nLarge <= nSmall {
		t.Fatalf("%s: invalid scaling sizes nSmall=%d nLarge=%d", label, nSmall, nLarge)
	}

	// Warmup before calibration so caches and lazy tables are initialized.
	acc := runSmall() + runLarge()

	measure := func(fn func() int, iters int) time.Duration {
		runtime.GC()
		start := time.Now()
		for range iters {
			acc += fn()
		}
		return time.Since(start)
	}

	// Double iterations until two consecutive samples both reach targetWindow
	// so coarse clocks (e.g., 15.625ms Windows InterruptTime ticks) span
	// multiple full ticks and a single stall or tick boundary cannot stop
	// calibration early.
	calibrate := func(fn func() int, target time.Duration, maxI int) int {
		iters := 1
		for iters < maxI {
			d1 := measure(fn, iters)
			d2 := measure(fn, iters)
			if min(d1, d2) >= target {
				return iters
			}
			iters = min(iters*2, maxI)
		}
		return maxI
	}

	targetWindow := 8 * time.Millisecond
	minReliableSample := time.Millisecond
	maxSmallIters := 4096
	maxLargeIters := 256
	if runtime.GOOS == "windows" {
		// Go on Windows reads 15.625ms _INTERRUPT_TIME ticks when high-res
		// timers are inactive; target >= 5 ticks so quantized ratios remain
		// stable and never collapse to 0ns.
		targetWindow = 80 * time.Millisecond
		minReliableSample = 20 * time.Millisecond
		maxSmallIters = 16384
		maxLargeIters = 1024
	} else if raceDetectorEnabled {
		targetWindow = 6 * time.Millisecond
		maxSmallIters = 512
		maxLargeIters = 64
	}

	itLarge := calibrate(runLarge, targetWindow, maxLargeIters)
	itSmall := calibrate(runSmall, targetWindow, max(maxSmallIters, itLarge*max(1, nLarge/nSmall)))

	const rounds = 5
	smallSamples := make([]time.Duration, 0, rounds)
	largeSamples := make([]time.Duration, 0, rounds)
	bestSmall := time.Duration(math.MaxInt64)
	bestLarge := time.Duration(math.MaxInt64)
	for r := range rounds {
		var dSmall, dLarge time.Duration
		if r%2 == 0 {
			dSmall = measure(runSmall, itSmall)
			dLarge = measure(runLarge, itLarge)
		} else {
			dLarge = measure(runLarge, itLarge)
			dSmall = measure(runSmall, itSmall)
		}
		if dSmall < bestSmall {
			bestSmall = dSmall
		}
		if dLarge < bestLarge {
			bestLarge = dLarge
		}
		smallSamples = append(smallSamples, dSmall)
		largeSamples = append(largeSamples, dLarge)
	}
	if acc == -0x7fffffff {
		t.Fatalf("%s: unexpected accumulator sentinel", label)
	}
	if bestSmall < minReliableSample || bestLarge < minReliableSample {
		t.Skipf(
			"%s timing sample below reliable clock resolution (bestSmall=%v, bestLarge=%v, min=%v, smallIters=%d, largeIters=%d)",
			label, bestSmall, bestLarge, minReliableSample, itSmall, itLarge,
		)
	}

	smallNS := make([]float64, 0, rounds)
	largeNS := make([]float64, 0, rounds)
	roundRatios := make([]float64, 0, rounds)
	for i := range rounds {
		nsSmall := float64(smallSamples[i].Nanoseconds()) / float64(itSmall)
		nsLarge := float64(largeSamples[i].Nanoseconds()) / float64(itLarge)
		smallNS = append(smallNS, nsSmall)
		largeNS = append(largeNS, nsLarge)
		perUnitSmall := nsSmall / float64(nSmall)
		perUnitLarge := nsLarge / float64(nLarge)
		roundRatios = append(roundRatios, perUnitLarge/perUnitSmall)
	}

	sortedRatios := slices.Clone(roundRatios)
	slices.Sort(sortedRatios)
	sortedSmall := slices.Clone(smallNS)
	slices.Sort(sortedSmall)
	sortedLarge := slices.Clone(largeNS)
	slices.Sort(sortedLarge)

	medSmallNS := sortedSmall[len(sortedSmall)/2]
	medLargeNS := sortedLarge[len(sortedLarge)/2]
	medRatio := sortedRatios[len(sortedRatios)/2]

	t.Logf("%s paired scaling (%d -> %d, %d rounds, iters=%d/%d): med ns/op=(%.0f -> %.0f), med ns/unit=(%.1f -> %.1f), med_ratio=%.2fx, round_ratios=%.2f",
		label, nSmall, nLarge, rounds, itSmall, itLarge,
		medSmallNS, medLargeNS, medSmallNS/float64(nSmall), medLargeNS/float64(nLarge),
		medRatio, roundRatios)
	if !(medRatio <= maxPerUnitRatio) {
		t.Fatalf("%s super-linear scaling (%d -> %d): med_ratio=%.2fx, want <= %.1fx (med ns/op=%.0f -> %.0f, med ns/unit=%.1f -> %.1f, iters=%d/%d, round_ratios=%.2f)",
			label, nSmall, nLarge, medRatio, maxPerUnitRatio,
			medSmallNS, medLargeNS, medSmallNS/float64(nSmall), medLargeNS/float64(nLarge),
			itSmall, itLarge, roundRatios)
	}

	return pairedScalingMeasurement{
		itSmall:     itSmall,
		itLarge:     itLarge,
		medSmallNS:  medSmallNS,
		medLargeNS:  medLargeNS,
		medRatio:    medRatio,
		roundRatios: roundRatios,
	}
}

func TestCollectorIssue213FollowUpsPart1(t *testing.T) {
	assertExactParity := func(t *testing.T, name, input, want string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			direct := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(input, nil, nil), "\r\n")
			if direct != want {
				t.Fatalf("direct = %q, want %q", direct, want)
			}
			doubleDirect := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(direct+"\n", nil, nil), "\r\n")
			if doubleDirect != want {
				t.Fatalf("double-sanitized direct = %q, want %q", doubleDirect, want)
			}
			for _, step := range diagParityChunkSteps(len(input), []int{0, 1, 7, 64, 4096}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, input, step)
				if got := buf.String(); got != want {
					t.Fatalf("stream(step=%d) = %q, want %q", step, got, want)
				}
			}
		})
	}

	t.Run("item1_empty_iap_assertion_framing", func(t *testing.T) {
		t.Parallel()
		assertExactParity(
			t,
			"json_empty_iap_assertion_valid_json",
			`{"msg":"X-Goog-Iap-Jwt-Assertion: ","component":"bq"}`+"\n",
			`{"msg":"X-Goog-Iap-Jwt-Assertion: ","component":"bq"}`,
		)
		assertExactParity(
			t,
			"logfmt_quoted_empty_iap_assertion",
			`level=info msg="X-Goog-Iap-Jwt-Assertion: " component=bq`+"\n",
			`level=info msg="X-Goog-Iap-Jwt-Assertion: " component=bq`,
		)
		assertExactParity(
			t,
			"escaped_json_empty_iap_assertion",
			`level=info msg="{\"hdr\":\"X-Goog-Iap-Jwt-Assertion: \"}" component=bq`+"\n",
			`level=info msg="{\"hdr\":\"X-Goog-Iap-Jwt-Assertion: \"}" component=bq`,
		)
		assertExactParity(
			t,
			"unquoted_empty_iap_assertion_before_logfmt_component",
			"X-Goog-Iap-Jwt-Assertion:  component=bq\n",
			"X-Goog-Iap-Jwt-Assertion:  component=bq",
		)
		assertExactParity(
			t,
			"single_quoted_empty_iap_assertion",
			"msg='X-Goog-Iap-Jwt-Assertion: ' component=bq\n",
			"msg='X-Goog-Iap-Jwt-Assertion: ' component=bq",
		)
		assertExactParity(
			t,
			"json_empty_x_api_key_valid_json",
			`{"msg":"X-Api-Key: ","component":"bq"}`+"\n",
			`{"msg":"X-Api-Key: ","component":"bq"}`,
		)
		assertExactParity(
			t,
			"quoted_nonempty_iap_assertion_still_redacted",
			`{"msg":"X-Goog-Iap-Jwt-Assertion: \"eyJhbGciOiJFUzI1NiJ9.p.s\"","component":"bq"}`+"\n",
			`{"msg":"X-Goog-Iap-Jwt-Assertion: [REDACTED]","component":"bq"}`,
		)
	})

	t.Run("item2_standalone_auth_decision_preserves_response", func(t *testing.T) {
		t.Parallel()
		for _, status := range []string{
			"denied", "none", "failed", "allowed", "granted", "required",
			"missing", "invalid", "expired", "ok", "rejected", "unauthorized",
			"forbidden", "skipped", "disabled", "enabled",
		} {
			assertExactParity(
				t,
				"status_"+status,
				"level=info authorization="+status+" response=403 component=bq\n",
				"level=info authorization=[REDACTED] response=403 component=bq",
			)
		}
		assertExactParity(
			t,
			"unknown_scheme_does_not_swallow_uncomma_response",
			"level=info authorization=CustomToken response=403 component=bq\n",
			"level=info authorization=[REDACTED] response=403 component=bq",
		)
		assertExactParity(
			t,
			"digest_still_redacts_response_param",
			`level=info authorization=Digest username="alice", response="digest_resp_213" component=bq`+"\n",
			"level=info authorization=[REDACTED] component=bq",
		)
		assertExactParity(
			t,
			"digest_single_response_param_redacted",
			`level=info authorization=Digest response="digest_only_resp_213" component=bq`+"\n",
			"level=info authorization=[REDACTED] component=bq",
		)
	})

	t.Run("item3_preserve_errno_with_unsafe_and_context_tails", func(t *testing.T) {
		t.Parallel()
		assertExactParity(
			t,
			"context_deadline_exceeded_preserved",
			`level=error msg="reading credentials file: open /sec/k.json: permission denied: context deadline exceeded" component=bq`+"\n",
			`level=error msg="reading credentials file: open [REDACTED]: permission denied: context deadline exceeded" component=bq`,
		)
		assertExactParity(
			t,
			"context_canceled_preserved",
			`{"level":"error","msg":"reading credentials file: open /sec/k.json: permission denied: context canceled","component":"bq"}`+"\n",
			`{"level":"error","msg":"reading credentials file: open [REDACTED]: permission denied: context canceled","component":"bq"}`,
		)
		assertExactParity(
			t,
			"unsafe_retrying_tail_preserves_errno",
			`level=error msg="reading credentials file: open /sec/k.json: permission denied: retrying in 5s" component=bq`+"\n",
			`level=error msg="reading credentials file: open [REDACTED]: permission denied: [REDACTED]" component=bq`,
		)
		assertExactParity(
			t,
			"secret_tails_redacted_after_preserved_errno",
			`level=error msg="reading credentials file: open /sec/k.json: permission denied: password=MY_DB_SECRET" component=bq`+"\n"+
				`{"level":"error","msg":"reading credentials file: open /sec/k.json: permission denied: Authorization: Basic dTpwdw==","component":"bq"}`+"\n"+
				`level=error msg="reading credentials file: open /sec/k.json: permission denied: impersonating sa@my-prod-project.iam.gserviceaccount.com" component=bq`+"\n"+
				`{"level":"error","msg":"reading credentials file: open /sec/k.json: permission denied: credential SECRET_OPERAND_Y","component":"bq"}`+"\n",
			`level=error msg="reading credentials file: open [REDACTED]: permission denied: [REDACTED]" component=bq`+"\n"+
				`{"level":"error","msg":"reading credentials file: open [REDACTED]: permission denied: [REDACTED]","component":"bq"}`+"\n"+
				`level=error msg="reading credentials file: open [REDACTED]: permission denied: [REDACTED]" component=bq`+"\n"+
				`{"level":"error","msg":"reading credentials file: open [REDACTED]: permission denied: [REDACTED]","component":"bq"}`,
		)
	})

	t.Run("item5_one_line_auth_array_linear_scaling", func(t *testing.T) {
		buildArrayLine := func(n int) string {
			var b strings.Builder
			b.Grow(n*9 + 64)
			b.WriteString(`{"headers":{"Authorization":[`)
			for i := range n {
				if i > 0 {
					b.WriteByte(',')
				}
				b.WriteString(`"other"`)
			}
			b.WriteString(`,"Basic dTpwdw=="]},"component":"bq"}` + "\n")
			return b.String()
		}
		const (
			nSmall = 4000
			nLarge = 32000
		)
		smallLine := buildArrayLine(nSmall)
		largeLine := buildArrayLine(nLarge)
		// Warmup + correctness check.
		gotSmall := sanitizeCollectorDiagnosticsWithExporterID(smallLine, nil, nil)
		if strings.Contains(gotSmall, "dTpwdw==") || !strings.Contains(gotSmall, `"other"`) || !strings.Contains(gotSmall, `"[REDACTED]"`) {
			t.Fatalf("auth array sanitization mismatch (len=%d)", len(gotSmall))
		}
		gotLarge := sanitizeCollectorDiagnosticsWithExporterID(largeLine, nil, nil)
		if strings.Contains(gotLarge, "dTpwdw==") || !strings.Contains(gotLarge, `"[REDACTED]"`) {
			t.Fatalf("large auth array sanitization mismatch (len=%d)", len(gotLarge))
		}

		// Paired interleaved rounds with calibrated windows for direct
		// collectDirectAuthArrayNonBearerSpans (8x input: O(N) ~1.0x/elem,
		// O(N^2) ~8.0x/elem).
		oneLineRes := assertPairedLinearScaling(
			t,
			"collectDirectAuthArrayNonBearerSpans one-line",
			nSmall,
			nLarge,
			func() int {
				sp := collectDirectAuthArrayNonBearerSpans(smallLine)
				if len(sp) != 1 {
					t.Fatalf("smallLine spans = %d, want 1", len(sp))
				}
				return len(sp)
			},
			func() int {
				sp := collectDirectAuthArrayNonBearerSpans(largeLine)
				if len(sp) != 1 {
					t.Fatalf("largeLine spans = %d, want 1", len(sp))
				}
				return len(sp)
			},
			4.0,
		)
		if time.Duration(oneLineRes.medLargeNS) > 2*time.Second {
			t.Fatalf("one-line auth array scan too slow: %d=%v", nLarge, time.Duration(oneLineRes.medLargeNS))
		}

		// Also verify repeated authorization=["Basic dTpwdw=="] fields on one
		// line scale linearly (16x input: O(N) ~1.0x/field vs O(N^2) ~16.0x/field).
		// Include realistic surrounding log bytes per field so O(N^2) byte-prefix
		// rescans dominate even under -race where bytealg scans are uninstrumented.
		const (
			repSmallN = 500
			repLargeN = 8000
			repEntry  = `authorization=["Basic dTpwdw=="] ` +
				`msg=request_forwarded_without_retry_payload_padding_` +
				`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef `
		)
		repSmall := strings.Repeat(repEntry, repSmallN) + "\n"
		repLarge := strings.Repeat(repEntry, repLargeN) + "\n"
		assertPairedLinearScaling(
			t,
			"repeated auth-array fields",
			repSmallN,
			repLargeN,
			func() int {
				sp := collectDirectAuthArrayNonBearerSpans(repSmall)
				if len(sp) != repSmallN {
					t.Fatalf("repSmall spans = %d, want %d", len(sp), repSmallN)
				}
				return len(sp)
			},
			func() int {
				sp := collectDirectAuthArrayNonBearerSpans(repLarge)
				if len(sp) != repLargeN {
					t.Fatalf("repLarge spans = %d, want %d", len(sp), repLargeN)
				}
				return len(sp)
			},
			4.0,
		)
	})

	t.Run("item6_pin_unpinned_errno_allowlist_and_semicolon_break", func(t *testing.T) {
		t.Parallel()
		assertExactParity(
			t,
			"errno_tail_password_is_swordfish_logfmt",
			`level=error msg="reading credentials file: open /sec/k.json: permission denied: password is swordfish" component=bq`+"\n",
			`level=error msg="reading credentials file: open [REDACTED]: permission denied: [REDACTED]" component=bq`,
		)
		assertExactParity(
			t,
			"errno_tail_password_is_swordfish_json",
			`{"level":"error","msg":"reading credentials file: open /sec/k.json: permission denied: password is swordfish","component":"bq"}`+"\n",
			`{"level":"error","msg":"reading credentials file: open [REDACTED]: permission denied: [REDACTED]","component":"bq"}`,
		)
		assertExactParity(
			t,
			"basic_semicolon_no_space_charset_and_component_colon",
			"Authorization: Basic dTpwdw==;charset=utf-8\nAuthorization: Basic dTpwdw==;component=bq\n",
			"Authorization: [REDACTED];charset=utf-8\nAuthorization: [REDACTED];component=bq",
		)
		assertExactParity(
			t,
			"basic_semicolon_no_space_charset_and_component_logfmt",
			"level=info authorization=Basic dTpwdw==;charset=utf-8\nlevel=info authorization=Basic dTpwdw==;component=bq\n",
			"level=info authorization=[REDACTED];charset=utf-8\nlevel=info authorization=[REDACTED];component=bq",
		)
	})

	t.Run("item7_iap_jwt_debug_exporter_slice_and_str", func(t *testing.T) {
		t.Parallel()
		assertExactParity(
			t,
			"iap_debug_slice_single_and_multi",
			"-> http.request.header.x-goog-iap-jwt-assertion: Slice([\"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig_slice_1\"])\n"+
				"-> x-goog-iap-jwt-assertion: Slice([\"eyJ1.p1.s1\", \"eyJ2.p2.s2\"])\n"+
				"-> http.request.header.x-goog-iap-jwt-assertion: Str(eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig_str_1)\n"+
				"-> http.request.header.x-goog-iap-jwt-assertion: Slice([])\n",
			"-> http.request.header.x-goog-iap-jwt-assertion: Slice([\"[REDACTED]\"])\n"+
				"-> x-goog-iap-jwt-assertion: Slice([\"[REDACTED]\", \"[REDACTED]\"])\n"+
				"-> http.request.header.x-goog-iap-jwt-assertion: Str([REDACTED])\n"+
				"-> http.request.header.x-goog-iap-jwt-assertion: Slice([])",
		)
		assertExactParity(
			t,
			"iap_debug_slice_inside_json_escaped",
			`{"msg":"x-goog-iap-jwt-assertion: Slice([\"eyJhbGciOiJFUzI1NiJ9.payload.sig_esc_slice\"])","component":"bq"}`+"\n",
			`{"msg":"x-goog-iap-jwt-assertion: Slice([\"[REDACTED]\"])","component":"bq"}`,
		)
	})

	t.Run("item8_preexisting_shapes", func(t *testing.T) {
		t.Parallel()
		assertExactParity(
			t,
			"debug_exporter_str_slice_and_go_map_grpc_metadata",
			"-> http.request.header.authorization: Str(Basic dTpwdw==)\n"+
				"-> http.request.header.authorization: Slice([\"other\", \"Basic dTpwdw==\"])\n"+
				"map[authorization:[Basic dTpwdw==] content-type:[application/json]]\n"+
				"map[authorization:[other Basic dTpwdw== NTLM TlRMTVNTUAAB] content-type:[application/json]]\n"+
				"authorization:[Basic dTpwdw==]\n"+
				"map[proxy-authorization:[NTLM TlRMTVNTUAAB] host:[example.com]]\n",
			"-> http.request.header.authorization: Str([REDACTED])\n"+
				"-> http.request.header.authorization: Slice([\"other\", \"[REDACTED]\"])\n"+
				"map[authorization:[[REDACTED]] content-type:[application/json]]\n"+
				"map[authorization:[other [REDACTED] [REDACTED]] content-type:[application/json]]\n"+
				"authorization:[[REDACTED]]\n"+
				"map[proxy-authorization:[[REDACTED]] host:[example.com]]",
		)
		assertExactParity(
			t,
			"json_array_under_http_request_header_authorization",
			`{"http.request.header.authorization":["Basic dTpwdw==","other"],"component":"bq"}`+"\n"+
				"{\"http.request.header.authorization\":[\n  \"other\",\n  \"Basic dTpwdw==\"\n],\"component\":\"bq\"}\n"+
				`level=info msg="{\"http.request.header.authorization\":[\"Basic dTpwdw==\",\"other\"]}" component=bq`+"\n",
			`{"http.request.header.authorization":["[REDACTED]","other"],"component":"bq"}`+"\n"+
				"{\"http.request.header.authorization\":[\n  \"other\",\n  \"[REDACTED]\"\n],\"component\":\"bq\"}\n"+
				`level=info msg="{\"http.request.header.authorization\":[\"[REDACTED]\",\"other\"]}" component=bq`,
		)
		assertExactParity(
			t,
			"data_uri_empty_media_type_with_charset",
			"payload=data:;charset=UTF-8,secret_charset_val component=bq\n"+
				`{"msg":"loaded data:;charset=UTF-8;base64,c2VjcmV0X2NoYXJzZXQ=","component":"bq"}`+"\n",
			"payload=[REDACTED] component=bq\n"+
				`{"msg":"loaded [REDACTED]","component":"bq"}`,
		)
		assertExactParity(
			t,
			"custom_http_request_header_token_case_insensitive",
			"level=info http.request.header.token=TOK_LOW_1 http.request.header.Token=TOK_MIX_2 HTTP.REQUEST.HEADER.TOKEN=TOK_UP_3 component=bq\n"+
				`{"http.request.header.token":"TOK_JSON_1","http.request.header.Token":["TOK_JSON_ARR"],"component":"bq"}`+"\n"+
				"level=info token=standalone_tok_preserved component=bq\n",
			"level=info http.request.header.token=[REDACTED] http.request.header.Token=[REDACTED] HTTP.REQUEST.HEADER.TOKEN=[REDACTED] component=bq\n"+
				`{"http.request.header.token":"[REDACTED]","http.request.header.Token":["[REDACTED]"],"component":"bq"}`+"\n"+
				"level=info token=standalone_tok_preserved component=bq",
		)
		assertExactParity(
			t,
			"x_api_key_and_x_goog_api_key_colon_headers",
			"X-Api-Key: sk_live_secret_123\n"+
				"X-Goog-Api-Key: AIzaSySecretKey999\n"+
				`{"msg":"X-Api-Key: sk_json_secret_456","component":"bq"}`+"\n"+
				`level=info msg="{\"hdr\":\"X-Api-Key: sk_esc_secret_789\"}" component=bq`+"\n"+
				"X-Api-Key: [REDACTED]\n"+
				"X-Api-Key: [REDACTED].SPOOF_SECRET_1\n"+
				"X-Api-Key:\n  sk_folded_multiline_213\n"+
				"-> http.request.header.x-api-key: Slice([\"sk_slice_213\"])\n"+
				"map[x-api-key:[sk_map_213] host:[example.com]]\n",
			"X-Api-Key: [REDACTED]\n"+
				"X-Goog-Api-Key: [REDACTED]\n"+
				`{"msg":"X-Api-Key: [REDACTED]","component":"bq"}`+"\n"+
				`level=info msg="{\"hdr\":\"X-Api-Key: [REDACTED]\"}" component=bq`+"\n"+
				"X-Api-Key: [REDACTED]\n"+
				"X-Api-Key: [REDACTED]\n"+
				"X-Api-Key:\n  [REDACTED]\n"+
				"-> http.request.header.x-api-key: Slice([\"[REDACTED]\"])\n"+
				"map[x-api-key:[[REDACTED]] host:[example.com]]",
		)
		assertExactParity(
			t,
			"yaml_password_dsn_userinfo_and_json_msg_password_eq",
			"exporters:\n  postgres:\n    password: yaml_db_secret_213\n    api_key: \"yaml_ak_quoted_213\"\n"+
				"dial tcp: postgres://alice:PG_PASS_213@db.internal:5432/prod?sslmode=require\n"+
				`{"level":"error","msg":"connect failed: postgres://admin:JSON_PG_213@db:5432/app password=JSON_KV_PW_213 host=db","component":"bq"}`+"\n"+
				`{"level":"info","msg":"https://api.example.com/v1?email=a:b@c.com","component":"bq"}`+"\n",
			"exporters:\n  postgres:\n    password: [REDACTED]\n    api_key: \"[REDACTED]\"\n"+
				"dial tcp: postgres://alice:[REDACTED]@db.internal:5432/prod?sslmode=require\n"+
				`{"level":"error","msg":"connect failed: postgres://admin:[REDACTED]@db:5432/app password=[REDACTED] host=db","component":"bq"}`+"\n"+
				`{"level":"info","msg":"https://api.example.com/v1?email=a:b@c.com","component":"bq"}`,
		)
	})

	t.Run("item9_unknown_scheme_prose_preserved", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			line string
		}{
			{name: "envoy_ext_authz", line: "authorization: Envoy ext_authz denied the request\n"},
			{name: "mode_rbac", line: "authorization: Mode RBAC\n"},
			{name: "webhook_url", line: "authorization: Webhook https://auth.example.com/verify\n"},
			{name: "grpc_permission_denied", line: "Authorization: gRPC PermissionDenied\n"},
			{name: "http_basic_auth_required", line: "Authorization: HTTP Basic authentication required\n"},
			{name: "basic_auth_required", line: "Authorization: Basic authentication required\n"},
			{name: "debug_str_envoy_prose", line: "-> http.request.header.authorization: Str(Envoy ext_authz denied the request)\n"},
			{name: "debug_slice_envoy_prose", line: "-> http.request.header.authorization: Slice([\"Envoy ext_authz denied the request\"])\n"},
		} {
			assertExactParity(t, tc.name, tc.line, strings.TrimRight(tc.line, "\n"))
		}
		// Control: real unknown-scheme secret still redacted.
		assertExactParity(
			t,
			"control_custom_scheme_secret_still_redacted",
			"Authorization: CustomScheme tok_custom_213\n",
			"Authorization: [REDACTED]",
		)
	})

	t.Run("item10_data_volume_mounts_and_numeric_logfmt_tokens", func(t *testing.T) {
		t.Parallel()
		assertExactParity(
			t,
			"data_volume_mount_preserved",
			"level=info msg=\"volume mounts: data:/var/lib/otelcol,ro\" component=bq\n",
			"level=info msg=\"volume mounts: data:/var/lib/otelcol,ro\" component=bq",
		)
		assertExactParity(
			t,
			"numeric_logfmt_tokens_preserved_and_non_numeric_redacted",
			"level=info tokens=1500 usage.tokens=42 component=bq\n"+
				"level=info tokens=sk_secret_123 api_tokens=1500 http.request.header.tokens=1500 component=bq\n",
			"level=info tokens=1500 usage.tokens=42 component=bq\n"+
				"level=info tokens=[REDACTED] api_tokens=[REDACTED] http.request.header.tokens=[REDACTED] component=bq",
		)
	})

	t.Run("item12_folded_authorization_basic_direct_and_streaming_parity", func(t *testing.T) {
		t.Parallel()
		assertExactParity(
			t,
			"folded_authorization_basic",
			"Authorization:\n  Basic dTpwdw==\n",
			"Authorization:\n  [REDACTED]",
		)
		t.Run("folded_authorization_basic_crlf", func(t *testing.T) {
			const input = "Authorization:\r\n  Basic dTpwdw==\r\n"
			const wantDirect = "Authorization:\r\n  [REDACTED]\r\n"
			const wantStream = "Authorization:\n  [REDACTED]"
			direct := sanitizeCollectorDiagnosticsWithExporterID(input, nil, nil)
			if direct != wantDirect {
				t.Fatalf("direct = %q, want %q", direct, wantDirect)
			}
			if doubleDirect := sanitizeCollectorDiagnosticsWithExporterID(direct, nil, nil); doubleDirect != wantDirect {
				t.Fatalf("double-sanitized direct = %q, want %q", doubleDirect, wantDirect)
			}
			for _, step := range diagParityChunkSteps(len(input), []int{0, 1, 7, 64, 4096}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, input, step)
				if got := buf.String(); got != wantStream {
					t.Fatalf("stream(step=%d) = %q, want %q", step, got, wantStream)
				}
			}
		})
		assertExactParity(
			t,
			"folded_proxy_authorization_digest",
			"Proxy-Authorization:\n  Digest username=\"alice\", response=\"resp_folded_213\"\n",
			"Proxy-Authorization:\n  [REDACTED]",
		)
		assertExactParity(
			t,
			"folded_authorization_prose_preserved",
			"Authorization:\n  Envoy ext_authz denied the request\n",
			"Authorization:\n  Envoy ext_authz denied the request",
		)
	})

	t.Run("review_round2_regressions", func(t *testing.T) {
		t.Run("unknown_scheme_credential_with_trailing_text", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"splunk_uuid_followed_by_prose",
				"Authorization: Splunk 7c2a8e4f-1b3d-4e5f-9a8b-0c1d2e3f4a5b rejected by HEC\n",
				"Authorization: [REDACTED] rejected by HEC",
			)
			assertExactParity(
				t,
				"api_token_dotted_followed_by_parenthetical",
				`msg="retry with Authorization: Api-Token dt0c01.ST2EY72KQINMH574WMNVI7YN.G3DFPBEJYMODIDAEX454M7 (from env)"`+"\n",
				`msg="retry with Authorization: [REDACTED] (from env)"`,
			)
			assertExactParity(
				t,
				"splunk_uuid_followed_by_user_agent",
				"Authorization: Splunk 7c2a8e4f-1b3d-4e5f-9a8b-0c1d2e3f4a5b User-Agent: otelcol\n",
				"Authorization: [REDACTED] User-Agent: otelcol",
			)
			assertExactParity(
				t,
				"folded_splunk_uuid_followed_by_prose",
				"Authorization:\n  Splunk 7c2a8e4f-1b3d-4e5f-9a8b-0c1d2e3f4a5b rejected\n",
				"Authorization:\n  [REDACTED] rejected",
			)
			assertExactParity(
				t,
				"unknown_scheme_explicit_status_allowlist_preserved_and_alpha_tokens_redacted",
				"Authorization: CustomScheme PermissionDenied\n"+
					"Authorization: CustomScheme Disabled\n"+
					"Authorization: CustomScheme InvalidArgument\n"+
					"Authorization: CustomScheme CorrectHorse rejected by policy\n"+
					"Authorization: CustomScheme eFoo rejected by policy\n"+
					"Authorization: CustomScheme MYSECRETTOKEN\n"+
					"Authorization: CustomScheme AlphaBeta\n",
				"Authorization: CustomScheme PermissionDenied\n"+
					"Authorization: CustomScheme Disabled\n"+
					"Authorization: CustomScheme InvalidArgument\n"+
					"Authorization: [REDACTED] rejected by policy\n"+
					"Authorization: [REDACTED] rejected by policy\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]",
			)
		})

		t.Run("redacted_prefix_spoofing_in_http_auth_payload", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"colon_basic_redacted_spoof_dot_colon_underscore_backslash_and_b64",
				"Authorization: Basic [REDACTED].MY_REAL_BASIC_SECRET_213\n"+
					"Authorization: Basic [REDACTED]:MY_REAL_BASIC_SECRET_213\n"+
					"Authorization: Basic [REDACTED]_MY_REAL_BASIC_SECRET_213\n"+
					`Authorization: Basic [REDACTED]\MY_REAL_BASIC_SECRET_213`+"\n"+
					"Authorization: Basic [REDACTED].dTpwdw==\n"+
					"Authorization: Basic [REDACTED]\n"+
					"Authorization: Basic [REDACTED].\n",
				"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: Basic [REDACTED]\n"+
					"Authorization: Basic [REDACTED].",
			)
			assertExactParity(
				t,
				"logfmt_authorization_basic_redacted_spoof",
				"level=info authorization=Basic [REDACTED].MY_REAL_BASIC_SECRET_213 component=bq\n",
				"level=info authorization=[REDACTED] component=bq",
			)
			assertExactParity(
				t,
				"debug_slice_basic_redacted_spoof",
				"-> http.request.header.authorization: Slice([\"Basic [REDACTED].MY_REAL_BASIC_SECRET_213\"])\n",
				"-> http.request.header.authorization: Slice([\"[REDACTED]\"])",
			)
		})

		t.Run("json_msg_kv_escapes_unclosed_spoof_containers_and_commas", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"json_msg_escaped_newline_before_password",
				`{"level":"error","msg":"connect failed\npassword=JSON_ESC_NL_PW_213\nhost=db","component":"bq"}`+"\n",
				`{"level":"error","msg":"connect failed\npassword=[REDACTED]\nhost=db","component":"bq"}`,
			)
			assertExactParity(
				t,
				"escaped_json_msg_double_escaped_newline_before_password",
				`level=error msg="{\"msg\":\"connect failed\\npassword=ESC_NL_PW_213\\nhost=db\"}" component=bq`+"\n",
				`level=error msg="{\"msg\":\"connect failed\\npassword=[REDACTED]\\nhost=db\"}" component=bq`,
			)
			assertExactParity(
				t,
				"escaped_json_msg_quoted_password",
				`level=error msg="{\"msg\":\"connect failed: password=\\\"ESCAPED_JSON_PW_213\\\" host=db\"}" component=bq`+"\n",
				`level=error msg="{\"msg\":\"connect failed: password=\\\"[REDACTED]\\\" host=db\"}" component=bq`,
			)
			assertExactParity(
				t,
				"json_msg_unclosed_escaped_and_single_quoted_password",
				`{"msg":"connect failed: password=\"UNCLOSED_PW_213"}`+"\n"+
					`{"msg":"connect failed: password='UNCLOSED_SQ_213"}`+"\n",
				`{"msg":"connect failed: password=\"[REDACTED]"}`+"\n"+
					`{"msg":"connect failed: password='[REDACTED]"}`,
			)
			assertExactParity(
				t,
				"multiline_unclosed_json_msg_password",
				"{\"level\":\"error\",\"msg\":\"connect failed: password=MULTILINE_JSON_PW_213\nretry later\",\"component\":\"bq\"}\n",
				"{\"level\":\"error\",\"msg\":\"connect failed: password=[REDACTED]\nretry later\",\"component\":\"bq\"}",
			)
			assertExactParity(
				t,
				"json_msg_redacted_spoof_and_single_line_containers",
				`{"msg":"password=[REDACTED].SPOOF_JSON_PW_213 host=db"}`+"\n"+
					`{"msg":"password=[REDACTED]_SPOOF_JSON_PW_213 host=db"}`+"\n"+
					`{"msg":"password=[REDACTED] host=db"}`+"\n"+
					`{"msg":"password=[SECRET_IN_BRACKETS] host=db"}`+"\n"+
					`{"msg":"password={SECRET_IN_BRACES} host=db"}`+"\n",
				`{"msg":"password=[REDACTED] host=db"}`+"\n"+
					`{"msg":"password=[REDACTED] host=db"}`+"\n"+
					`{"msg":"password=[REDACTED] host=db"}`+"\n"+
					`{"msg":"password=[REDACTED] host=db"}`+"\n"+
					`{"msg":"password=[REDACTED] host=db"}`,
			)
			assertExactParity(
				t,
				"json_msg_unquoted_password_with_interior_comma_vs_kv_comma",
				`{"msg":"connect failed: password=Sup3r,Secret host=db"}`+"\n"+
					`{"msg":"connect failed: password=Sup3r,host=db"}`+"\n"+
					`{"msg":"connect failed: password=Sup3r;host=db"}`+"\n",
				`{"msg":"connect failed: password=[REDACTED] host=db"}`+"\n"+
					`{"msg":"connect failed: password=[REDACTED],host=db"}`+"\n"+
					`{"msg":"connect failed: password=[REDACTED];host=db"}`,
			)
		})

		t.Run("go_map_authorization_with_embedded_redacted_bracket", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"go_map_authorization_embedded_redacted_before_basic",
				"map[authorization:[[REDACTED] Basic dTpwdw==] host:[example.com]]\n"+
					"map[authorization:[Bearer [REDACTED] Basic dTpwdw==] host:[example.com]]\n"+
					"map[x-api-key:[[REDACTED] sk_second_213] host:[example.com]]\n",
				"map[authorization:[[REDACTED] [REDACTED]] host:[example.com]]\n"+
					"map[authorization:[Bearer [REDACTED] [REDACTED]] host:[example.com]]\n"+
					"map[x-api-key:[[REDACTED]] host:[example.com]]",
			)
		})

		t.Run("yaml_single_quote_placeholder_and_auth_key_variants", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"yaml_doubled_single_quote_escape",
				"exporters:\n  postgres:\n    password: 'p''SECRET_AFTER_QUOTE_213'\n",
				"exporters:\n  postgres:\n    password: '[REDACTED]'",
			)
			assertExactParity(
				t,
				"yaml_placeholder_bypass_and_default_values",
				"exporters:\n  postgres:\n"+
					"    password: ${PREFIX}LITERAL_SECRET_213${SUFFIX}\n"+
					"    api_key: \"${PREFIX}QUOTED_SECRET_213${SUFFIX}\"\n"+
					"    secret: ${env:X:-hunter2}\n"+
					"    access_token: ${env:Y:=hunter3}\n"+
					"    passphrase: ${env:SAFE_ENV_REF}\n",
				"exporters:\n  postgres:\n"+
					"    password: [REDACTED]\n"+
					"    api_key: \"[REDACTED]\"\n"+
					"    secret: [REDACTED]\n"+
					"    access_token: [REDACTED]\n"+
					"    passphrase: ${env:SAFE_ENV_REF}",
			)
			assertExactParity(
				t,
				"yaml_and_colon_proxy_underscore_and_x_authorization_vs_non_authorization",
				"headers:\n"+
					"  proxy_authorization: Basic dTpwdw==\n"+
					"  x-authorization: raw_xauth_secret_213\n"+
					`{"msg":"proxy_authorization: Basic dTpwdw== x-authorization: Basic Zjpi"}`+"\n"+
					"non_authorization: keep_me\n",
				"headers:\n"+
					"  proxy_authorization: [REDACTED]\n"+
					"  x-authorization: [REDACTED]\n"+
					`{"msg":"proxy_authorization: [REDACTED] x-authorization: [REDACTED]"}`+"\n"+
					"non_authorization: keep_me",
			)
		})

		t.Run("data_uri_bare_utf8_charset_vs_volume_mount", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"data_uri_utf8_redacted_and_volume_mount_preserved",
				"data:image/svg+xml;utf8,SECRET_SVG_213\n"+
					"data:text/plain;utf8,SECRET_TXT_213\n"+
					"data:text/plain;utf-8,SECRET_UTF8_213\n"+
					"level=info msg=\"volume mounts: data:/var/lib/otelcol,ro\" component=bq\n",
				"[REDACTED]\n"+
					"[REDACTED]\n"+
					"[REDACTED]\n"+
					"level=info msg=\"volume mounts: data:/var/lib/otelcol,ro\" component=bq",
			)
		})

		t.Run("unclosed_authorization_str_linear_scaling", func(t *testing.T) {
			var totalScanBytes atomic.Int64
			prevHook := testColonHTTPAuthCloseParenScanBytesHook
			testColonHTTPAuthCloseParenScanBytesHook = func(n int) {
				totalScanBytes.Add(int64(n))
			}
			t.Cleanup(func() {
				testColonHTTPAuthCloseParenScanBytesHook = prevHook
			})

			for _, tc := range []struct {
				name      string
				line      string
				wantSpans int
			}{
				{
					name:      "4000_unclosed_str_openers_no_close_paren",
					line:      strings.Repeat("authorization: Str(foo ", 4000) + "\n",
					wantSpans: 0,
				},
				{
					name:      "4000_str_openers_sharing_one_final_close_paren",
					line:      strings.Repeat("authorization: Str(foo ", 4000) + ")\n",
					wantSpans: 0,
				},
				{
					name:      "mixed_auth_and_direct_token_str_openers_share_close_paren_cache",
					line:      strings.Repeat("authorization: Str(foo ", 2000) + "denied x-api-key: Str(secret " + strings.Repeat("pad ", 10000) + ")\n",
					wantSpans: 1,
				},
				{
					name:      "4000_closed_direct_token_str_openers_all_iterations",
					line:      strings.Repeat("x-api-key: Str(ok) ", 4000) + "\n",
					wantSpans: 0,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					totalScanBytes.Store(0)
					spans := collectColonHTTPAuthSchemeSpansInLine(tc.line, 0, nil)
					if len(spans) != tc.wantSpans {
						t.Fatalf("%s: got %d spans, want %d", tc.name, len(spans), tc.wantSpans)
					}
					gotBytes := totalScanBytes.Load()
					maxAllowed := int64(len(tc.line))
					t.Logf("%s: line_len=%d close_paren_scan_bytes=%d (limit=%d)", tc.name, len(tc.line), gotBytes, maxAllowed)
					if gotBytes <= 0 {
						t.Fatalf("%s: expected close-paren scan hook to observe > 0 bytes, got %d", tc.name, gotBytes)
					}
					if gotBytes > maxAllowed {
						t.Fatalf("%s: super-linear close-paren scan: scanned %d bytes for line_len=%d (limit=%d)", tc.name, gotBytes, len(tc.line), maxAllowed)
					}
				})
			}

			// Verify repeated unclosed and shared-close Str(Basic ...) redacts every occurrence.
			assertExactParity(
				t,
				"repeated_unclosed_and_shared_close_str_basic_redacts_all",
				"authorization: Str(Basic dTpwdw== authorization: Str(Basic Zjpi\n"+
					"authorization: Str(Basic dTpwdw== authorization: Str(Basic Zjpi)\n",
				"authorization: Str([REDACTED] authorization: Str([REDACTED]\n"+
					"authorization: Str([REDACTED] authorization: Str([REDACTED])",
			)
		})

		t.Run("authorization_decision_word_followed_by_credential", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"authorization_none_with_b64_payload_vs_response_kv",
				"level=info authorization=none dTpwdw== component=bq\n"+
					"level=info authorization=none Zm9vYg= component=bq\n"+
					"level=info authorization=none response=403 component=bq\n"+
					`{"msg":"authorization=none dTpwdw== component=bq"}`+"\n",
				"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] response=403 component=bq\n"+
					`{"msg":"authorization=[REDACTED] component=bq"}`,
			)
		})

		t.Run("direct_colon_quoted_value_leading_space_or_colon", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"x_api_key_quoted_leading_space_and_colon_vs_empty_framing",
				`X-Api-Key: " sk_secret"`+"\n"+
					`X-Api-Key: ":sk_secret"`+"\n"+
					`{"msg":"X-Api-Key: \" sk_secret\"","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: \":sk_secret\"","component":"bq"}`+"\n"+
					`level=info msg="X-Goog-Iap-Jwt-Assertion: " component="bq"`+"\n"+
					`level=info msg="X-Goog-Iap-Jwt-Assertion: " component=bq`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: ","component":"bq"}`+"\n",
				"X-Api-Key: [REDACTED]\n"+
					"X-Api-Key: [REDACTED]\n"+
					`{"msg":"X-Api-Key: [REDACTED]","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: [REDACTED]","component":"bq"}`+"\n"+
					`level=info msg="X-Goog-Iap-Jwt-Assertion: " component="bq"`+"\n"+
					`level=info msg="X-Goog-Iap-Jwt-Assertion: " component=bq`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: ","component":"bq"}`,
			)
		})
	})

	t.Run("issue_225_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("auth_array_unrecognized_first_param_fails_closed", func(t *testing.T) {
			assertExactParity(
				t,
				"digest_username_star_and_privatetoken_in_array_and_headers",
				`{"headers":{"Authorization":["Digest username*=UTF-8''alice, realm=\"api\", nonce=\"n1\", response=\"deadbeef\""]}}`+"\n"+
					`{"headers":{"Authorization":["PrivateToken token=demo-secret-225"]}}`+"\n"+
					`{"headers":{"Proxy-Authorization":["CustomScheme param=demo-secret-225","Basic [REDACTED]"]}}`+"\n"+
					`Authorization: Digest username*=UTF-8''alice, realm="api", nonce="n1", response="deadbeef"`+"\n"+
					"Authorization: PrivateToken token=demo-secret-225\n"+
					"Authorization:\n  PrivateToken token=demo-folded-225\n",
				`{"headers":{"Authorization":["[REDACTED]"]}}`+"\n"+
					`{"headers":{"Authorization":["[REDACTED]"]}}`+"\n"+
					`{"headers":{"Proxy-Authorization":["[REDACTED]","Basic [REDACTED]"]}}`+"\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization:\n  [REDACTED]",
			)
		})

		t.Run("saml_auth_header_redacted_and_prose_preserved", func(t *testing.T) {
			assertExactParity(
				t,
				"saml_oidc_iam_auth_redacted_vs_benign_prose",
				"Authorization: SAML ZGVtby1hc3NlcnRpb24=\n"+
					"Authorization: OIDC eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig225\n"+
					"Authorization: IAM tok_iam_225\n"+
					"Authorization: SAML assertion expired\n",
				"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: SAML assertion expired",
			)
		})

		t.Run("indexed_and_secret_namespaced_tokens_not_exempt", func(t *testing.T) {
			assertExactParity(
				t,
				"recovery_and_indexed_tokens_redacted_while_scalar_counters_preserved",
				"level=info recovery.tokens[0]=31415926 tokens[0]=31415926 tokens.0=31415926 recovery.tokens=31415926 backup.tokens=31415926 auth.tokens=31415926 recovery.usage.tokens=31415926 component=bq\n"+
					"level=info tokens=1500 usage.tokens=42 gen_ai.usage.tokens=99 component=bq\n"+
					`{"msg":"recovery.tokens[0]=31415926 usage.tokens=42"}`+"\n",
				"level=info recovery.tokens[0]=[REDACTED] tokens[0]=[REDACTED] tokens.0=[REDACTED] recovery.tokens=[REDACTED] backup.tokens=[REDACTED] auth.tokens=[REDACTED] recovery.usage.tokens=[REDACTED] component=bq\n"+
					"level=info tokens=1500 usage.tokens=42 gen_ai.usage.tokens=99 component=bq\n"+
					`{"msg":"recovery.tokens[0]=[REDACTED] usage.tokens=42"}`,
			)
		})

		t.Run("untrusted_prefix_before_credentials_path_fails_closed", func(t *testing.T) {
			assertExactParity(
				t,
				"api_key_prefix_before_reading_credentials_file_redacts_whole_msg",
				`level=error msg="invalid API key demo-key-213: reading credentials file: open /etc/creds.json: permission denied: detail" component=bq`+"\n"+
					`level=error msg="invalid API key demo-key-213: reading credentials file: open /etc/creds.json: permission denied: password=MY_DB_SECRET" component=bq`+"\n"+
					`level=error msg="reading credentials file: open /etc/creds.json: permission denied: password=MY_DB_SECRET" component=bq`+"\n",
				`level=error msg="[REDACTED]" component=bq`+"\n"+
					`level=error msg="[REDACTED]" component=bq`+"\n"+
					`level=error msg="reading credentials file: open [REDACTED]: permission denied: [REDACTED]" component=bq`,
			)
		})

		t.Run("empty_key_header_inside_quoted_msg_with_multiple_following_fields", func(t *testing.T) {
			assertExactParity(
				t,
				"empty_direct_colon_header_preserves_multiple_following_logfmt_fields",
				`level=info msg="X-Api-Key: " status=401 component=""`+"\n"+
					`level=info msg="X-Api-Key: " status=401 component=" bq"`+"\n"+
					`level=info msg="Authorization: ok X-Api-Key: " status=401 component="exporter"`+"\n"+
					`level=info msg="X-Goog-Iap-Jwt-Assertion: " status=401 component=""`+"\n"+
					"level=info msg='X-Api-Key: ' status=401 component=''\n"+
					`level=info msg="X-Api-Key: " X-Api-Key: " sk_secret"`+"\n",
				`level=info msg="X-Api-Key: " status=401 component=""`+"\n"+
					`level=info msg="X-Api-Key: " status=401 component=" bq"`+"\n"+
					`level=info msg="Authorization: ok X-Api-Key: " status=401 component="exporter"`+"\n"+
					`level=info msg="X-Goog-Iap-Jwt-Assertion: " status=401 component=""`+"\n"+
					"level=info msg='X-Api-Key: ' status=401 component=''\n"+
					`level=info msg="X-Api-Key: " X-Api-Key: [REDACTED]`,
			)
			assertExactParity(
				t,
				"quoted_direct_colon_secret_after_prior_unmatched_double_quote",
				`level=info note='missing "' X-Api-Key: "demo-api-key-225"`+"\n"+
					`2026-12-03 WARN unmatched " in header; X-Goog-Api-Key: "demo-api-key-225"`+"\n"+
					`level=info raw=foo\"bar X-Api-Key: "demo-api-key-225"`+"\n"+
					`level=info msg="bad header X-Api-Key: "demo-api-key-225"" component=bq`+"\n",
				`level=info note='missing "' X-Api-Key: [REDACTED]`+"\n"+
					`2026-12-03 WARN unmatched " in header; X-Goog-Api-Key: [REDACTED]`+"\n"+
					`level=info raw=foo\"bar X-Api-Key: [REDACTED]`+"\n"+
					`level=info msg="bad header X-Api-Key: [REDACTED]" component=bq`,
			)
		})

		t.Run("nested_open_operand_before_unsafe_tail_direct_and_stream_parity", func(t *testing.T) {
			assertExactParity(
				t,
				"nested_open_operand_before_retrying_tail",
				`level=error msg="reading credentials file: open /sec/a.json: permission denied: open fallback: no such file or directory: retrying in 5s" component=bq`+"\n"+
					`level=error msg="reading credentials file: open /sec/a.json: permission denied: open fallback: retrying in 5s" component=bq`+"\n"+
					`{"level":"error","msg":"reading credentials file: open /sec/a.json: permission denied: open fallback: no such file or directory: retrying in 5s","component":"bq"}`+"\n",
				`level=error msg="reading credentials file: open [REDACTED]: permission denied: open [REDACTED]: no such file or directory: [REDACTED]" component=bq`+"\n"+
					`level=error msg="reading credentials file: open [REDACTED]: permission denied: open [REDACTED]" component=bq`+"\n"+
					`{"level":"error","msg":"reading credentials file: open [REDACTED]: permission denied: open [REDACTED]: no such file or directory: [REDACTED]","component":"bq"}`,
			)
		})
	})

	t.Run("issue_225_round2_regressions", func(t *testing.T) {
		t.Run("custom_scheme_words_with_jwt_and_base64_redacted_while_benign_phrases_preserved", func(t *testing.T) {
			const (
				jwtTok = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig"
				b64Tok = "ZGVtby1zZWNyZXQtdG9rZW4tMjI1"
			)
			// Every operational word previously allowlisted in isNonAuthSchemeProseWord plus representative prose words.
			words := []string{
				"Other", "Mode", "Type", "Kind", "Level", "Layer", "Stage", "Phase", "Step",
				"State", "Result", "Decision", "Action", "Event", "Rule", "Rules",
				"Checks", "Hook", "Webhook", "Envoy", "Istio", "Nginx", "HAProxy",
				"Apache", "Caddy", "Traefik", "gRPC", "HTTP", "HTTPS", "HTTP2",
				"TLS", "mTLS", "SSL", "TCP", "UDP", "RPC", "REST", "GraphQL",
				"RBAC", "ABAC", "ACL", "OPA",
				"ext_authz", "Authz", "Authn", "Middleware", "Handler", "Filter",
				"Interceptor", "Plugin", "Module", "Driver", "Engine", "Manager",
				"Controller", "Validator", "Verifier", "Enforcer", "Evaluator",
				"Cache", "Store", "Frontend", "Worker",
				"Proxy", "Failed", "Client", "Server", "Request", "Denied",
			}
			for _, word := range words {
				t.Run("word_"+word, func(t *testing.T) {
					assertExactParity(
						t,
						"header_jwt",
						"Authorization: "+word+" "+jwtTok+"\n",
						"Authorization: [REDACTED]",
					)
					assertExactParity(
						t,
						"header_b64",
						"Authorization: "+word+" "+b64Tok+"\n",
						"Authorization: [REDACTED]",
					)
					assertExactParity(
						t,
						"json_array_jwt",
						`{"headers":{"Authorization":["`+word+" "+jwtTok+`"]}}`+"\n",
						`{"headers":{"Authorization":["[REDACTED]"]}}`,
					)
					assertExactParity(
						t,
						"json_array_b64",
						`{"headers":{"Authorization":["`+word+" "+b64Tok+`"]}}`+"\n",
						`{"headers":{"Authorization":["[REDACTED]"]}}`,
					)
				})
			}
			assertExactParity(
				t,
				"folded_webhook_and_envoy_credentials_redacted",
				"Authorization:\n  Webhook "+jwtTok+"\n"+
					"Authorization:\n  Envoy "+b64Tok+"\n",
				"Authorization:\n  [REDACTED]\n"+
					"Authorization:\n  [REDACTED]",
			)
			for _, tc := range []struct {
				name string
				line string
			}{
				{name: "array_webhook_url", line: `{"headers":{"Authorization":["Webhook https://auth.example.com/verify"]}}` + "\n"},
				{name: "array_envoy_ext_authz", line: `{"headers":{"Authorization":["Envoy ext_authz denied the request"]}}` + "\n"},
				{name: "array_mode_rbac", line: `{"headers":{"Authorization":["Mode RBAC"]}}` + "\n"},
				{name: "array_grpc_permission_denied", line: `{"headers":{"Authorization":["gRPC PermissionDenied"]}}` + "\n"},
				{name: "array_http_basic_auth_required", line: `{"headers":{"Authorization":["HTTP Basic authentication required"]}}` + "\n"},
				{name: "array_proxy_misconfigured", line: `{"headers":{"Authorization":["Proxy misconfigured"]}}` + "\n"},
			} {
				assertExactParity(t, tc.name, tc.line, strings.TrimRight(tc.line, "\n"))
			}
		})

		t.Run("named_credentials_on_apikey_unknown_schemes_and_logfmt", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"apikey_and_unknown_scheme_single_param_eol",
				"Authorization: ApiKey credential=fixture-key-42\n"+
					`Authorization: ApiKey credential="fixture-key-42"`+"\n"+
					"Authorization: CustomScheme credential=fixture-key-42\n"+
					"Authorization: CustomScheme token=fixture-tok-42\n"+
					"Authorization: CustomScheme key=fixture-key-42\n"+
					"Authorization: CustomScheme apikey=fixture-ak-42\n"+
					"Authorization: CustomScheme secret=fixture-sec-42\n"+
					"Authorization: CustomScheme password=fixture-pw-42\n"+
					"Authorization: CustomScheme sig=deadbeef1234\n"+
					"Authorization: CustomScheme signature=deadbeef1234\n",
				"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]",
			)
			assertExactParity(
				t,
				"logfmt_decision_response_status_with_credential_and_safe_controls",
				"authorization=denied response=403 credential=fixture-key-42\n"+
					"level=info authorization=denied response=403 credential=fixture-key-42 component=bq\n"+
					`{"msg":"authorization=denied response=403 credential=fixture-key-42"}`+"\n"+
					"level=info credential_source=adc credential_type=service_account component=bq\n",
				"authorization=[REDACTED] response=403 credential=[REDACTED]\n"+
					"level=info authorization=[REDACTED] response=403 credential=[REDACTED] component=bq\n"+
					`{"msg":"authorization=[REDACTED] response=403 credential=[REDACTED]"}`+"\n"+
					"level=info credential_source=adc credential_type=service_account component=bq",
			)
		})

		t.Run("response_after_decision_word_limited_to_http_status_code", func(t *testing.T) {
			t.Parallel()
			const jwtTok = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig"
			assertExactParity(
				t,
				"response_status_preserved_vs_jwt_redacted",
				"level=info authorization=denied response=403 component=bq\n"+
					"level=info authorization=denied response=401 component=bq\n"+
					"level=info authorization=denied response=200 component=bq\n"+
					"level=info authorization=denied response="+jwtTok+" component=bq\n"+
					`level=info authorization=denied response="`+jwtTok+`" component=bq`+"\n"+
					"level=info authorization=CustomToken response="+jwtTok+" component=bq\n"+
					`{"msg":"authorization=denied response=`+jwtTok+` component=bq"}`+"\n"+
					"Authorization: CustomToken response="+jwtTok+"\n",
				"level=info authorization=[REDACTED] response=403 component=bq\n"+
					"level=info authorization=[REDACTED] response=401 component=bq\n"+
					"level=info authorization=[REDACTED] response=200 component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					`{"msg":"authorization=[REDACTED] component=bq"}`+"\n"+
					"Authorization: [REDACTED]",
			)
		})

		t.Run("json_escaped_tab_inside_quoted_iap_assertion", func(t *testing.T) {
			t.Parallel()
			const jwtTok = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig"
			assertExactParity(
				t,
				"json_escaped_tab_newline_and_double_escaped_iap_assertion",
				`{"msg":"X-Goog-Iap-Jwt-Assertion: \"\t`+jwtTok+`\""}`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: \"\t`+jwtTok+`\"","component":"bq"}`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: \"\n`+jwtTok+`\"","component":"bq"}`+"\n"+
					`level=info msg="{\"hdr\":\"X-Goog-Iap-Jwt-Assertion: \\\"\\t`+jwtTok+`\\\"\"}" component=bq`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: \""}`+"\n",
				`{"msg":"X-Goog-Iap-Jwt-Assertion: [REDACTED]"}`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: [REDACTED]","component":"bq"}`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: [REDACTED]","component":"bq"}`+"\n"+
					`level=info msg="{\"hdr\":\"X-Goog-Iap-Jwt-Assertion: [REDACTED]\"}" component=bq`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: \""}`,
			)
		})

		t.Run("apostrophe_before_closing_json_quote_does_not_swallow_record", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"lone_apostrophe_and_unclosed_single_quote_in_json",
				`{"msg":"X-Api-Key: '","component":"bq"}`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: '","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: 'sk_secret","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: '\"","note":"it's ok"}`+"\n"+
					`level=info msg="{\"hdr\":\"X-Api-Key: '\"}" component=bq`+"\n"+
					`{"msg":"X-Api-Key: '\"sk_secret\"'","component":"bq"}`+"\n"+
					`X-Api-Key: '"sk_secret"'`+"\n",
				`{"msg":"X-Api-Key: '","component":"bq"}`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: '","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: [REDACTED]","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: '\"","note":"it's ok"}`+"\n"+
					`level=info msg="{\"hdr\":\"X-Api-Key: '\"}" component=bq`+"\n"+
					`{"msg":"X-Api-Key: [REDACTED]","component":"bq"}`+"\n"+
					`X-Api-Key: [REDACTED]`,
			)
		})

		t.Run("empty_direct_header_followed_by_non_allowlisted_logfmt_key", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"empty_direct_header_preserves_following_non_secret_logfmt_keys",
				"X-Api-Key:  duration_ms=18\n"+
					"X-Api-Key:  latency_ms=12\n"+
					"X-Api-Key:  attempts=3\n"+
					`X-Api-Key:  duration_ms="18"`+"\n"+
					"X-Goog-Iap-Jwt-Assertion:  duration_ms=18\n"+
					"X-Api-Key:  sk_live_secret_123\n"+
					"X-Api-Key:  token=sk_secret_123\n"+
					"X-Api-Key: v1=secret123\n",
				"X-Api-Key:  duration_ms=18\n"+
					"X-Api-Key:  latency_ms=12\n"+
					"X-Api-Key:  attempts=3\n"+
					`X-Api-Key:  duration_ms="18"`+"\n"+
					"X-Goog-Iap-Jwt-Assertion:  duration_ms=18\n"+
					"X-Api-Key:  [REDACTED]\n"+
					"X-Api-Key:  [REDACTED]\n"+
					"X-Api-Key: [REDACTED]",
			)
		})

		t.Run("bare_numeric_tokens_redacted_in_recovery_and_mfa_records", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"recovery_mfa_otp_backup_passcode_tokens_redacted_vs_telemetry_preserved",
				`level=info msg="generated MFA recovery codes" tokens=31415926 component=bq`+"\n"+
					"level=info component=mfa tokens=123456\n"+
					"level=info event=recovery_codes tokens=847291\n"+
					`level=info msg="totp verification" tokens=654321`+"\n"+
					`level=info msg="otp sent" tokens=987654`+"\n"+
					`level=info msg="2fa backup code" tokens=11223344`+"\n"+
					`level=info msg="one-time passcode issued" tokens=445566`+"\n"+
					`{"component":"mfa","msg":"issued tokens=123456"}`+"\n"+
					`{"msg":"generated MFA recovery codes tokens=31415926"}`+"\n"+
					`level=info msg="footprint check" tokens=1500 usage.tokens=42 component=bq`+"\n",
				`level=info msg="generated MFA recovery codes" tokens=[REDACTED] component=bq`+"\n"+
					"level=info component=mfa tokens=[REDACTED]\n"+
					"level=info event=recovery_codes tokens=[REDACTED]\n"+
					`level=info msg="totp verification" tokens=[REDACTED]`+"\n"+
					`level=info msg="otp sent" tokens=[REDACTED]`+"\n"+
					`level=info msg="2fa backup code" tokens=[REDACTED]`+"\n"+
					`level=info msg="one-time passcode issued" tokens=[REDACTED]`+"\n"+
					`{"component":"mfa","msg":"issued tokens=[REDACTED]"}`+"\n"+
					`{"msg":"generated MFA recovery codes tokens=[REDACTED]"}`+"\n"+
					`level=info msg="footprint check" tokens=1500 usage.tokens=42 component=bq`,
			)
		})

		t.Run("spoofed_marker_backslash_run_linear_scaling", func(t *testing.T) {
			var totalBSBytes atomic.Int64
			prevHook := testSpoofedBackslashScanBytesHook
			testSpoofedBackslashScanBytesHook = func(n int) {
				totalBSBytes.Add(int64(n))
			}
			t.Cleanup(func() {
				testSpoofedBackslashScanBytesHook = prevHook
			})

			bs8k := strings.Repeat(`\`, 8000)
			for _, tc := range []struct {
				name string
				line string
				want string
			}{
				{
					name: "direct_colon_8k_backslashes",
					line: "X-Api-Key: [REDACTED]" + bs8k + "SECRET_TAIL\n",
					want: "X-Api-Key: [REDACTED]",
				},
				{
					name: "http_auth_scheme_8k_backslashes",
					line: "Authorization: Basic [REDACTED]" + bs8k + "SECRET_TAIL\n",
					want: "Authorization: [REDACTED]",
				},
				{
					name: "json_msg_spoof_8k_backslashes",
					line: `{"msg":"password=[REDACTED]` + bs8k + `SECRET_TAIL"}` + "\n",
					want: `{"msg":"password=[REDACTED]"}`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					totalBSBytes.Store(0)
					got := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(tc.line, nil, nil), "\r\n")
					if got != tc.want {
						t.Fatalf("got %q, want %q", got, tc.want)
					}
					scanned := totalBSBytes.Load()
					if scanned != 8000 {
						t.Fatalf("scanned %d backslash bytes, want exactly 8000 (linear O(N))", scanned)
					}
				})
			}
			// Even backslash pair before closing JSON quote preserves valid JSON.
			assertExactParity(
				t,
				"even_backslashes_before_closing_json_quote",
				`{"msg":"X-Api-Key: [REDACTED]\\"}`+"\n",
				`{"msg":"X-Api-Key: [REDACTED]"}`,
			)
		})

		t.Run("preexisting_dsn_semicolon_comma_json_backslash_and_str_digest_paren", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"dsn_userinfo_with_semicolon_and_comma",
				"dial tcp: postgres://alice:p;a,ss@db.internal:5432/prod?sslmode=require\n"+
					"postgres://alice:p;a,ss@db.internal:5432,component=bq\n"+
					"postgres://u;1:p,2@db.internal:5432/prod\n"+
					"postgres://example.com:5432,email=a:b@c.com\n",
				"dial tcp: postgres://alice:[REDACTED]@db.internal:5432/prod?sslmode=require\n"+
					"postgres://alice:[REDACTED]@db.internal:5432,component=bq\n"+
					"postgres://u;1:[REDACTED]@db.internal:5432/prod\n"+
					"postgres://example.com:5432,email=a:b@c.com",
			)
			assertExactParity(
				t,
				"json_msg_unquoted_password_with_encoded_backslashes",
				`{"msg":"connect failed: password=abc\\def host=db","component":"bq"}`+"\n"+
					`{"msg":"password=\\leading\\mid\\\\tail host=db","component":"bq"}`+"\n"+
					`level=error msg="{\"msg\":\"connect failed: password=abc\\\\def host=db\"}" component=bq`+"\n"+
					`{"msg":"password=abc\nhost=db"}`+"\n",
				`{"msg":"connect failed: password=[REDACTED] host=db","component":"bq"}`+"\n"+
					`{"msg":"password=[REDACTED] host=db","component":"bq"}`+"\n"+
					`level=error msg="{\"msg\":\"connect failed: password=[REDACTED] host=db\"}" component=bq`+"\n"+
					`{"msg":"password=[REDACTED]\nhost=db"}`,
			)
			assertExactParity(
				t,
				"debug_exporter_str_digest_uri_with_close_paren",
				`-> http.request.header.authorization: Str(Digest username="alice", uri="/api/v1/items(1)", nonce="n1", response="deadbeef1234")`+"\n"+
					`{"msg":"-> http.request.header.authorization: Str(Digest username=\"alice\", uri=\"/api/v1/items(1)\", nonce=\"n1\", response=\"deadbeef1234\")"}`+"\n"+
					`-> http.request.header.x-api-key: Str("sk_(1)_secret")`+"\n",
				"-> http.request.header.authorization: Str([REDACTED])\n"+
					`{"msg":"-> http.request.header.authorization: Str([REDACTED])"}`+"\n"+
					"-> http.request.header.x-api-key: Str([REDACTED])",
			)
		})

		t.Run("p1_1_url_query_fragment_userinfo_credentials_redacted", func(t *testing.T) {
			t.Parallel()
			const jwtTok = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig"
			assertExactParity(
				t,
				"url_query_fragment_userinfo_redacted_vs_clean_url_preserved",
				`{"headers":{"Authorization":["Webhook https://auth.example.com/verify?token=sk_live_secret_225"]}}`+"\n"+
					`{"headers":{"Authorization":["Webhook https://auth.example.com/verify#access_token=`+jwtTok+`"]}}`+"\n"+
					`{"headers":{"Authorization":["Webhook https://user:pw@auth.example.com/verify"]}}`+"\n"+
					"Authorization: Webhook https://auth.example.com/verify?api_key=sk_live_secret_225\n"+
					"Authorization: Webhook https://auth.example.com/verify#access_token="+jwtTok+"\n"+
					"Authorization: Proxy https://auth.example.com/verify?token=sk_live_secret_225\n"+
					"Authorization:\n  Webhook https://auth.example.com/verify?sig=deadbeef1234\n"+
					"Authorization: Webhook https://auth.example.com/verify\n"+
					`{"headers":{"Authorization":["Webhook https://auth.example.com/verify"]}}`+"\n"+
					"Authorization:\n  Webhook https://auth.example.com/verify\n",
				`{"headers":{"Authorization":["[REDACTED]"]}}`+"\n"+
					`{"headers":{"Authorization":["[REDACTED]"]}}`+"\n"+
					`{"headers":{"Authorization":["[REDACTED]"]}}`+"\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization:\n  [REDACTED]\n"+
					"Authorization: Webhook https://auth.example.com/verify\n"+
					`{"headers":{"Authorization":["Webhook https://auth.example.com/verify"]}}`+"\n"+
					"Authorization:\n  Webhook https://auth.example.com/verify",
			)
		})

		t.Run("p1_2_multi_word_safe_status_prefix_with_trailing_credential", func(t *testing.T) {
			t.Parallel()
			const jwtTok = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig"
			assertExactParity(
				t,
				"safe_status_prefix_followed_by_jwt_redacted_across_modes",
				"Authorization: Envoy ext_authz "+jwtTok+"\n"+
					"Authorization: Mode RBAC "+jwtTok+"\n"+
					"Authorization:\n  Envoy ext_authz "+jwtTok+"\n"+
					"level=info authorization=Envoy ext_authz "+jwtTok+" component=bq\n"+
					"level=info authorization=Mode RBAC "+jwtTok+" component=bq\n"+
					`{"msg":"authorization=Envoy ext_authz `+jwtTok+` component=bq"}`+"\n"+
					"-> http.request.header.authorization: Str(Envoy ext_authz "+jwtTok+")\n"+
					"Authorization: Envoy ext_authz denied the request\n"+
					"Authorization: Mode RBAC\n"+
					"Authorization: gRPC PermissionDenied\n"+
					"Authorization: HTTP Basic authentication required\n",
				"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization:\n  [REDACTED]\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					`{"msg":"authorization=[REDACTED] component=bq"}`+"\n"+
					"-> http.request.header.authorization: Str([REDACTED])\n"+
					"Authorization: Envoy ext_authz denied the request\n"+
					"Authorization: Mode RBAC\n"+
					"Authorization: gRPC PermissionDenied\n"+
					"Authorization: HTTP Basic authentication required",
			)
		})

		t.Run("p1_3_short_hex_underscore_hyphen_tokens_after_prose_schemes", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"prose_scheme_short_hex_underscore_hyphen_redacted_vs_prose_preserved",
				"Authorization: Proxy deadbeef1234\n"+
					"Authorization: Proxy sk_live_abc\n"+
					"Authorization: Client tok-1234abcd\n"+
					"Authorization: Proxy sk-live-abc\n"+
					"Authorization: Proxy misconfigured\n"+
					"Authorization: Proxy rate-limited\n"+
					"Authorization: Proxy read-only\n",
				"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: Proxy misconfigured\n"+
					"Authorization: Proxy rate-limited\n"+
					"Authorization: Proxy read-only",
			)
		})

		t.Run("p2_4_backup_tokens_plural_in_mfa_recovery_context", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"generated_backup_tokens_redacted",
				`level=info msg="generated backup tokens" tokens=11223344 component=bq`+"\n"+
					`{"msg":"generated backup tokens tokens=11223344"}`+"\n",
				`level=info msg="generated backup tokens" tokens=[REDACTED] component=bq`+"\n"+
					`{"msg":"generated backup tokens tokens=[REDACTED]"}`,
			)
		})
	})

	t.Run("round3_review_regressions", func(t *testing.T) {
		t.Run("blocking1_numeric_tokens_fail_closed_on_auth_verification_reset_and_ambiguous", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"auth_verification_reset_leading_zero_and_ambiguous_tokens_redacted",
				"level=info component=auth tokens=123456\n"+
					"level=info component=auth tokens=012345\n"+
					`level=info msg="verification token issued" tokens=654321 component=bq`+"\n"+
					`level=info msg="verification token issued" tokens=006543 component=bq`+"\n"+
					`level=info msg="issued password reset token" tokens=000042 component=identity`+"\n"+
					`level=info msg="issued password reset token" tokens=42 component=identity`+"\n"+
					"level=info tokens=123456 component=bq\n"+
					`level=info msg="usage verification" tokens=123456 component=bq`+"\n"+
					`level=info msg="usage" tokens=000042 component=bq`+"\n"+
					`level=info msg="rate limit budget" tokens=500 component=bq`+"\n"+
					"level=info event=rate_limit_budget tokens=500 component=bq\n"+
					"level=info usage.tokens=42 tokens=1500 component=bq\n",
				"level=info component=auth tokens=[REDACTED]\n"+
					"level=info component=auth tokens=[REDACTED]\n"+
					`level=info msg="verification token issued" tokens=[REDACTED] component=bq`+"\n"+
					`level=info msg="verification token issued" tokens=[REDACTED] component=bq`+"\n"+
					`level=info msg="issued password reset token" tokens=[REDACTED] component=identity`+"\n"+
					`level=info msg="issued password reset token" tokens=[REDACTED] component=identity`+"\n"+
					"level=info tokens=[REDACTED] component=bq\n"+
					`level=info msg="usage verification" tokens=[REDACTED] component=bq`+"\n"+
					`level=info msg="usage" tokens=[REDACTED] component=bq`+"\n"+
					`level=info msg="rate limit budget" tokens=[REDACTED] component=bq`+"\n"+
					"level=info event=rate_limit_budget tokens=500 component=bq\n"+
					"level=info usage.tokens=42 tokens=1500 component=bq",
			)
		})

		t.Run("blocking2_webhook_capability_url_path_secrets_redacted", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"webhook_capability_urls_redacted_vs_public_verify_and_healthz_preserved",
				"Authorization: Webhook https://hooks.example.invalid/services/team/channel/EXAMPLE_ONLY\n"+
					`{"headers":{"Authorization":["Webhook https://hooks.example.invalid/services/team/channel/EXAMPLE_ONLY"]}}`+"\n"+
					"Authorization:\n  Webhook https://hooks.example.invalid/services/team/channel/EXAMPLE_ONLY\n"+
					"Authorization: Webhook https://example.com/api/webhooks/123456/AbCdEfGhIjKl\n"+
					`{"headers":{"Authorization":["Webhook https://example.com/api/webhooks/123456/AbCdEfGhIjKl"]}}`+"\n"+
					"Authorization: Webhook https://auth.example.com/verify/secret_tok_99\n"+
					"Authorization: Proxy https://hooks.example.invalid/services/team/channel/EXAMPLE_ONLY\n"+
					"Authorization: Webhook https://auth.example.com/verify\n"+
					`{"headers":{"Authorization":["Webhook https://auth.example.com/verify"]}}`+"\n"+
					"Authorization: Webhook https://auth.example.com/healthz\n",
				"Authorization: [REDACTED]\n"+
					`{"headers":{"Authorization":["[REDACTED]"]}}`+"\n"+
					"Authorization:\n  [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					`{"headers":{"Authorization":["[REDACTED]"]}}`+"\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: Webhook https://auth.example.com/verify\n"+
					`{"headers":{"Authorization":["Webhook https://auth.example.com/verify"]}}`+"\n"+
					"Authorization: Webhook https://auth.example.com/healthz",
			)
		})

		t.Run("note_a_bare_tokens_context_scan_linear_1024_records", func(t *testing.T) {
			var totalScanBytes atomic.Int64
			prevHook := testBareTokensContextScanBytesHook
			testBareTokensContextScanBytesHook = func(n int) {
				totalScanBytes.Add(int64(n))
			}
			t.Cleanup(func() {
				testBareTokensContextScanBytesHook = prevHook
			})

			for _, tc := range []struct {
				name        string
				line        string
				wantContain string
				wantAbsent  string
			}{
				{
					name:        "1024_json_ambiguous_tokens_redacted_in_single_line_scan",
					line:        strings.Repeat(`{"msg":"tokens=42"} `, 1024) + "\n",
					wantContain: `{"msg":"tokens=[REDACTED]"}`,
					wantAbsent:  `tokens=42`,
				},
				{
					name:        "1024_json_usage_tokens_preserved_in_single_line_scan",
					line:        strings.Repeat(`{"event":"prompt_usage","msg":"tokens=42"} `, 1024) + "\n",
					wantContain: `{"event":"prompt_usage","msg":"tokens=42"}`,
					wantAbsent:  `[REDACTED]`,
				},
				{
					name:        "1024_logfmt_ambiguous_tokens_redacted_in_single_line_scan",
					line:        "level=info " + strings.Repeat("tokens=42 ", 1024) + "\n",
					wantContain: "tokens=[REDACTED]",
					wantAbsent:  "tokens=42",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					totalScanBytes.Store(0)
					got := sanitizeCollectorDiagnosticsWithExporterID(tc.line, nil, nil)
					if !strings.Contains(got, tc.wantContain) || strings.Contains(got, tc.wantAbsent) {
						t.Fatalf("%s: unexpected sanitization result (len=%d)", tc.name, len(got))
					}
					scanned := totalScanBytes.Load()
					lineLen := int64(len(strings.TrimRight(tc.line, "\n")))
					if scanned <= 0 || scanned > lineLen {
						t.Fatalf("%s: context scan bytes = %d, want in (0, %d] (single O(N) pass)", tc.name, scanned, lineLen)
					}
				})
			}
		})

		t.Run("note_b_versioned_service_name_after_status_prose_preserved", func(t *testing.T) {
			t.Parallel()
			const jwtTok = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig"
			assertExactParity(
				t,
				"versioned_service_identifier_preserved_while_trailing_jwt_redacted",
				"Authorization: Proxy connection refused by otel-collector-v2\n"+
					"Authorization: Envoy ext_authz rejected by auth-proxy-v1\n"+
					"Authorization: Proxy connection refused by otel-collector-v2 "+jwtTok+"\n"+
					"Authorization: Client tok-1234abcd\n",
				"Authorization: Proxy connection refused by otel-collector-v2\n"+
					"Authorization: Envoy ext_authz rejected by auth-proxy-v1\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]",
			)
		})

		t.Run("note_c_errno_suffix_precedence_preserves_earliest_os_errno", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"permission_denied_before_retry_and_context_canceled_preserves_original_errno",
				`level=error msg="reading credentials file: open /sec/k.json: permission denied: retry in 5s: context canceled" component=bq`+"\n"+
					`{"level":"error","msg":"reading credentials file: open /sec/k.json: permission denied: retry in 5s: context canceled","component":"bq"}`+"\n"+
					`level=error msg="reading credentials file: open /sec/k.json: permission denied: context deadline exceeded" component=bq`+"\n",
				`level=error msg="reading credentials file: open [REDACTED]: permission denied: [REDACTED]" component=bq`+"\n"+
					`{"level":"error","msg":"reading credentials file: open [REDACTED]: permission denied: [REDACTED]","component":"bq"}`+"\n"+
					`level=error msg="reading credentials file: open [REDACTED]: permission denied: context deadline exceeded" component=bq`,
			)
		})
	})

	t.Run("round4_review_regressions", func(t *testing.T) {
		t.Run("finding1_logfmt_and_colon_prose_scheme_hex_operands_redacted", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"proxy_and_client_hex_and_opaque_operands_redacted_vs_status_prose_preserved",
				"level=info authorization=Proxy deadbeefcafebabe component=bq\n"+
					"level=info authorization=Client deadbeefcafebabe component=bq\n"+
					"authorization=Proxy deadbeefcafebabe\n"+
					"authorization=Client deadbeefcafebabe\n"+
					"level=info authorization=Proxy mysecretpayload component=bq\n"+
					`{"msg":"authorization=Proxy deadbeefcafebabe component=bq"}`+"\n"+
					"Authorization: Proxy deadbeefcafebabe\n"+
					"Authorization: Client deadbeefcafebabe\n"+
					"Authorization: Proxy connection refused by otel-collector-v2\n"+
					"Authorization: Envoy ext_authz rejected by auth-proxy-v1\n"+
					"Authorization: gRPC PermissionDenied\n"+
					"Authorization: HTTP Basic authentication required\n",
				"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"authorization=[REDACTED]\n"+
					"authorization=[REDACTED]\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					`{"msg":"authorization=[REDACTED] component=bq"}`+"\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: Proxy connection refused by otel-collector-v2\n"+
					"Authorization: Envoy ext_authz rejected by auth-proxy-v1\n"+
					"Authorization: gRPC PermissionDenied\n"+
					"Authorization: HTTP Basic authentication required",
			)
		})

		t.Run("finding2_quoted_params_on_non_digest_schemes", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"custom_and_apikey_quoted_param_lists_redacted_vs_decision_response_preserved",
				`Authorization: CustomScheme username="alice", response="deadbeef"`+"\n"+
					`Authorization: ApiKey realm="prod", key="secret_value"`+"\n"+
					`level=info msg="Authorization: CustomScheme username=\"alice\", response=\"deadbeef\"" component=bq`+"\n"+
					`level=info msg="Authorization: ApiKey realm=\"prod\", key=\"secret_value\"" component=bq`+"\n"+
					`{"msg":"Authorization: CustomScheme username=\"alice\", response=\"deadbeef\""}`+"\n"+
					`{"msg":"Authorization: ApiKey realm=\"prod\", key=\"secret_value\""}`+"\n"+
					`level=info authorization=CustomScheme username="alice", response="deadbeef" component=bq`+"\n"+
					`level=info authorization=ApiKey realm="prod", key="secret_value" component=bq`+"\n"+
					`Authorization: CustomScheme username="alice" , response="deadbeef"`+"\n"+
					`Authorization: ApiKey realm="prod" , key="secret_value"`+"\n"+
					"Authorization: CustomScheme username=alice , response=deadbeef\n"+
					`{"msg":"Authorization: CustomScheme username=\"alice\\\\\" , response=\"deadbeef\""}`+"\n"+
					`level=info msg="{\"hdr\":\"Authorization: CustomScheme username=\\\"alice\\\\\\\\\\\" , response=\\\"deadbeef\\\"\"}" component=bq`+"\n"+
					"level=info authorization=denied response=403 component=bq\n",
				"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					`level=info msg="Authorization: [REDACTED]" component=bq`+"\n"+
					`level=info msg="Authorization: [REDACTED]" component=bq`+"\n"+
					`{"msg":"Authorization: [REDACTED]"}`+"\n"+
					`{"msg":"Authorization: [REDACTED]"}`+"\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					`{"msg":"Authorization: [REDACTED]"}`+"\n"+
					`level=info msg="{\"hdr\":\"Authorization: [REDACTED]\"}" component=bq`+"\n"+
					"level=info authorization=[REDACTED] response=403 component=bq",
			)
		})

		t.Run("finding3_compound_camelcase_identifiers_in_bare_tokens_context", func(t *testing.T) {
			assertExactParity(
				t,
				"camelcase_sensitive_events_override_telemetry_while_camelcase_telemetry_preserved",
				"logger=telemetry event=OTPIssued tokens=123456\n"+
					"logger=telemetry event=AuthTokenIssued tokens=654321\n"+
					"logger=telemetry event=SessionReset tokens=000042\n"+
					"logger=telemetry event=PasswordVerification tokens=998877\n"+
					"logger=telemetry event=MFAChallenge tokens=445566\n"+
					`{"logger":"telemetry","msg":"event=OTPIssued tokens=123456"}`+"\n"+
					"event=RateLimitBudget tokens=500 component=bq\n",
				"logger=telemetry event=OTPIssued tokens=[REDACTED]\n"+
					"logger=telemetry event=AuthTokenIssued tokens=[REDACTED]\n"+
					"logger=telemetry event=SessionReset tokens=[REDACTED]\n"+
					"logger=telemetry event=PasswordVerification tokens=[REDACTED]\n"+
					"logger=telemetry event=MFAChallenge tokens=[REDACTED]\n"+
					`{"logger":"telemetry","msg":"event=OTPIssued tokens=[REDACTED]"}`+"\n"+
					"event=RateLimitBudget tokens=500 component=bq",
			)
			// Verify CamelCase splitting remains strictly single-pass O(n).
			var totalScanBytes atomic.Int64
			prevHook := testBareTokensContextScanBytesHook
			testBareTokensContextScanBytesHook = func(n int) {
				totalScanBytes.Add(int64(n))
			}
			t.Cleanup(func() {
				testBareTokensContextScanBytesHook = prevHook
			})
			line := strings.Repeat(`{"logger":"telemetry","msg":"event=OTPIssued tokens=123456"} `, 1024) + "\n"
			got := sanitizeCollectorDiagnosticsWithExporterID(line, nil, nil)
			if strings.Contains(got, "tokens=123456") || !strings.Contains(got, "tokens=[REDACTED]") {
				t.Fatalf("expected all 1024 OTPIssued tokens to be redacted")
			}
			scanned := totalScanBytes.Load()
			lineLen := int64(len(strings.TrimRight(line, "\n")))
			if scanned <= 0 || scanned > lineLen {
				t.Fatalf("CamelCase context scan bytes = %d, want in (0, %d] (single O(n) pass)", scanned, lineLen)
			}
		})

		t.Run("finding4_hooks_host_empty_path_and_subdomain_always_redacted", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"hooks_subdomains_and_empty_paths_redacted_vs_public_verify_preserved",
				"Authorization: Webhook https://secretkey.hooks.example.invalid\n"+
					"Authorization: Webhook https://hooks.example.invalid/\n"+
					"Authorization: Webhook https://hooks.example.invalid/verify\n"+
					"Authorization: Webhook https://secretkey.hooks.example.invalid/verify\n"+
					"Authorization: Webhook https://secretkey.example.invalid\n"+
					`{"headers":{"Authorization":["Webhook https://hooks.example.invalid"]}}`+"\n"+
					`{"headers":{"Authorization":["Webhook https://secretkey.hooks.example.invalid"]}}`+"\n"+
					`{"headers":{"Authorization":["Webhook https://hooks.example.invalid/"]}}`+"\n"+
					"Authorization:\n  Webhook https://secretkey.hooks.example.invalid\n"+
					"Authorization: Webhook https://auth.example.com:secretkey/verify\n"+
					"Authorization: Webhook https://[dead:beef::cafe]/verify\n"+
					"Authorization: Webhook https://[dead:beef::1]:443/verify\n"+
					"Authorization: Webhook https://auth.example.com:443/verify\n"+
					"Authorization: Webhook https://auth.example.com/verify\n"+
					`{"headers":{"Authorization":["Webhook https://auth.example.com/verify"]}}`+"\n",
				"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: Webhook https://hooks.example.invalid/verify\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					`{"headers":{"Authorization":["[REDACTED]"]}}`+"\n"+
					`{"headers":{"Authorization":["[REDACTED]"]}}`+"\n"+
					`{"headers":{"Authorization":["[REDACTED]"]}}`+"\n"+
					"Authorization:\n  [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: Webhook https://auth.example.com:443/verify\n"+
					"Authorization: Webhook https://auth.example.com/verify\n"+
					`{"headers":{"Authorization":["Webhook https://auth.example.com/verify"]}}`,
			)
		})
	})

	t.Run("round5_review_regressions", func(t *testing.T) {
		t.Run("finding1_credential_lifecycle_and_strict_usage_counter_exemption", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"credential_lifecycle_words_win_and_generic_telemetry_or_remaining_rejected",
				`level=info logger=telemetry msg="access token created" tokens=123456`+"\n"+
					`msg="CSRF token generated" tokens=11223344`+"\n"+
					`level=info logger=telemetry msg="CSRF token generated" tokens=11223344`+"\n"+
					"event=sign_in_code_sent attempts_remaining=2 tokens=624831\n"+
					"level=info event=SignInCodeSent tokens_remaining=2 tokens=624831\n"+
					`level=info event=prompt_usage msg="refresh token created" tokens=998877`+"\n"+
					`level=info event=RateLimitBudget msg="xsrf token generated" tokens=554433`+"\n"+
					"level=info logger=telemetry tokens=123456\n"+
					"level=info attempts_remaining=2 tokens=123456\n"+
					`{"logger":"telemetry","msg":"access token created tokens=123456"}`+"\n"+
					`{"event":"sign_in_code_sent","msg":"attempts_remaining=2 tokens=624831"}`+"\n"+
					"event=prompt_usage tokens=1500\n"+
					"event=RateLimitBudget tokens=500\n"+
					"level=info logger=telemetry event=prompt_usage tokens=1500\n"+
					"level=info tokens_remaining=50 tokens=10 component=bq\n"+
					"level=info quota_tokens=100 tokens=25 component=bq\n",
				`level=info logger=telemetry msg="access token created" tokens=[REDACTED]`+"\n"+
					`msg="CSRF token generated" tokens=[REDACTED]`+"\n"+
					`level=info logger=telemetry msg="CSRF token generated" tokens=[REDACTED]`+"\n"+
					"event=sign_in_code_sent attempts_remaining=2 tokens=[REDACTED]\n"+
					"level=info event=SignInCodeSent tokens_remaining=2 tokens=[REDACTED]\n"+
					`level=info event=prompt_usage msg="refresh token created" tokens=[REDACTED]`+"\n"+
					`level=info event=RateLimitBudget msg="xsrf token generated" tokens=[REDACTED]`+"\n"+
					"level=info logger=telemetry tokens=[REDACTED]\n"+
					"level=info attempts_remaining=2 tokens=[REDACTED]\n"+
					`{"logger":"telemetry","msg":"access token created tokens=[REDACTED]"}`+"\n"+
					`{"event":"sign_in_code_sent","msg":"attempts_remaining=2 tokens=[REDACTED]"}`+"\n"+
					"event=prompt_usage tokens=1500\n"+
					"event=RateLimitBudget tokens=500\n"+
					"level=info logger=telemetry event=prompt_usage tokens=1500\n"+
					"level=info tokens_remaining=50 tokens=[REDACTED] component=bq\n"+
					"level=info quota_tokens=100 tokens=25 component=bq",
			)
		})

		t.Run("finding2_explicit_auth_header_space_comma_and_single_params", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"explicit_auth_header_params_consumed_while_logfmt_decision_response_preserved",
				`Authorization: ApiKey realm="prod" key="secret"`+"\n"+
					`Proxy-Authorization: ApiKey realm="prod" key="secret"`+"\n"+
					`Authorization: ApiKey realm="prod" opaque="secret"`+"\n"+
					"Authorization: ApiKey realm=prod key=secret\n"+
					`Authorization: Token opaque="secret"`+"\n"+
					`Proxy-Authorization: Token opaque="secret"`+"\n"+
					"Authorization: Token opaque=secret\n"+
					`Authorization: CustomScheme uri="https://example.com/verify?access_token=secret"`+"\n"+
					`Proxy-Authorization: CustomScheme uri="https://example.com/verify?access_token=secret"`+"\n"+
					`Authorization: Digest realm="prod" username="alice" uri="/v1" response="deadbeef"`+"\n"+
					`Authorization: ApiKey realm="prod", key="secret"`+"\n"+
					`level=info msg="Authorization: ApiKey realm=\"prod\" key=\"secret\"" component=bq`+"\n"+
					`{"msg":"Authorization: Token opaque=\"secret\""}`+"\n"+
					`{"msg":"Authorization: CustomScheme uri=\"https://example.com/verify?access_token=secret\""}`+"\n"+
					"Authorization:\n  ApiKey realm=\"prod\" key=\"secret\"\n"+
					`Authorization: ApiKey realm="prod" key="secret" component=bq`+"\n"+
					"authorization=denied response=403\n"+
					"level=info authorization=denied response=403 component=bq\n",
				"Authorization: [REDACTED]\n"+
					"Proxy-Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Proxy-Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Proxy-Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					`level=info msg="Authorization: [REDACTED]" component=bq`+"\n"+
					`{"msg":"Authorization: [REDACTED]"}`+"\n"+
					`{"msg":"Authorization: [REDACTED]"}`+"\n"+
					"Authorization:\n  [REDACTED]\n"+
					"Authorization: [REDACTED] component=bq\n"+
					"authorization=[REDACTED] response=403\n"+
					"level=info authorization=[REDACTED] response=403 component=bq",
			)
		})

		t.Run("smaller1_empty_authorization_blank_line_preserves_next_request_line", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"empty_auth_header_blank_line_does_not_swallow_http_request_line",
				"Authorization:\n\nGET /v1/traces HTTP/1.1\n"+
					"Proxy-Authorization:\n\nPOST /v1/logs HTTP/1.1\n"+
					"Authorization:\nGET /v1/traces HTTP/1.1\n"+
					"Authorization:\n\n  GET /v1/traces HTTP/1.1\n"+
					"Authorization:\n  Host: example.com\n"+
					"Authorization:\n  Basic dTpwdw==\n"+
					"Proxy-Authorization:\n   \n  Bearer x12\n",
				"Authorization:\n\nGET /v1/traces HTTP/1.1\n"+
					"Proxy-Authorization:\n\nPOST /v1/logs HTTP/1.1\n"+
					"Authorization:\nGET /v1/traces HTTP/1.1\n"+
					"Authorization:\n\n  GET /v1/traces HTTP/1.1\n"+
					"Authorization:\n  Host: example.com\n"+
					"Authorization:\n  [REDACTED]\n"+
					"Proxy-Authorization:\n   \n  Bearer [REDACTED]",
			)
		})

		t.Run("smaller2_proxy_connection_refused_ip_port_preserved", func(t *testing.T) {
			t.Parallel()
			const jwtTok = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig"
			assertExactParity(
				t,
				"proxy_connection_refused_diagnostic_ip_port_preserved_while_trailing_secret_redacted",
				"Authorization: Proxy connection refused by 10.0.0.5:4317\n"+
					"Authorization: Proxy connection refused by 192.168.100.200:4317\n"+
					"Authorization: Proxy connection refused by [2001:db8::1]:4317\n"+
					"Authorization: Proxy connection refused by 10.0.0.5\n"+
					"level=info authorization=Proxy 10.0.0.5:4317 component=bq\n"+
					"Authorization: Proxy connection refused by 10.0.0.5:4317 "+jwtTok+"\n"+
					"Authorization: Proxy deadbeefcafebabe\n",
				"Authorization: Proxy connection refused by 10.0.0.5:4317\n"+
					"Authorization: Proxy connection refused by 192.168.100.200:4317\n"+
					"Authorization: Proxy connection refused by [2001:db8::1]:4317\n"+
					"Authorization: Proxy connection refused by 10.0.0.5\n"+
					"level=info authorization=[REDACTED] 10.0.0.5:4317 component=bq\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]",
			)
		})

		t.Run("smaller3_data_uri_empty_charset_param_redacted", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"data_uri_empty_charset_param_redacted_while_volume_mount_preserved",
				"data:application/json;charset=;base64,eyJzZWNyZXQiOiJ2YWwifQ==\n"+
					"level=info payload=data:application/json;charset=;base64,eyJzZWNyZXQiOiJ2YWwifQ== component=bq\n"+
					"data:text/plain;charset=,topsecretvalue\n"+
					"data:;charset=;base64,c2VjcmV0\n"+
					"level=info mount=data:/var/lib/otelcol,ro component=bq\n",
				"[REDACTED]\n"+
					"level=info payload=[REDACTED] component=bq\n"+
					"[REDACTED]\n"+
					"[REDACTED]\n"+
					"level=info mount=data:/var/lib/otelcol,ro component=bq",
			)
		})

		t.Run("smaller4_repeated_unclosed_x_authorization_str_linear_scaling", func(t *testing.T) {
			assertExactParity(
				t,
				"repeated_unclosed_x_authorization_str_preserves_trailing_redaction",
				"x-authorization:Str(x-authorization:Str(Basic dTpwdw==\n",
				"x-authorization:Str(x-authorization:Str([REDACTED]",
			)
			const reps = 4000
			cases := []struct {
				name        string
				line        string
				wantContain string
				wantAbsent  string
			}{
				{
					name:       "unclosed_str_only",
					line:       strings.Repeat("x-authorization:Str(", reps) + "\n",
					wantAbsent: "[REDACTED]",
				},
				{
					name:        "unclosed_str_with_trailing_basic",
					line:        strings.Repeat("x-authorization:Str(", reps) + "Basic dTpwdw==\n",
					wantContain: "x-authorization:Str([REDACTED]",
					wantAbsent:  "dTpwdw==",
				},
				{
					name:       "repeated_bare_authorization_colon",
					line:       strings.Repeat("authorization:", reps) + "\n",
					wantAbsent: "[REDACTED]",
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					var closeParenBytes, schemeBytes atomic.Int64
					prevCP := testColonHTTPAuthCloseParenScanBytesHook
					prevSch := testColonHTTPAuthSchemeScanBytesHook
					testColonHTTPAuthCloseParenScanBytesHook = func(n int) {
						closeParenBytes.Add(int64(n))
					}
					testColonHTTPAuthSchemeScanBytesHook = func(n int) {
						schemeBytes.Add(int64(n))
					}
					t.Cleanup(func() {
						testColonHTTPAuthCloseParenScanBytesHook = prevCP
						testColonHTTPAuthSchemeScanBytesHook = prevSch
					})
					got := sanitizeCollectorDiagnosticsWithExporterID(tc.line, nil, nil)
					if tc.wantContain != "" && !strings.Contains(got, tc.wantContain) {
						t.Fatalf("%s: expected output to contain %q", tc.name, tc.wantContain)
					}
					if tc.wantAbsent != "" && strings.Contains(got, tc.wantAbsent) {
						t.Fatalf("%s: expected output not to contain %q", tc.name, tc.wantAbsent)
					}
					lineLen := int64(len(strings.TrimRight(tc.line, "\n")))
					if cp := closeParenBytes.Load(); cp > lineLen {
						t.Fatalf("%s: close-paren scan bytes = %d, want <= %d (O(n))", tc.name, cp, lineLen)
					}
					maxSchemeBytes := int64(reps) * 40
					if sb := schemeBytes.Load(); sb <= 0 || sb > maxSchemeBytes {
						t.Fatalf("%s: scheme scan bytes = %d, want in (0, %d] (O(n))", tc.name, sb, maxSchemeBytes)
					}
				})
			}
		})

		t.Run("gate2_obs_fold_whitespace_vs_empty_blank_line", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"indented_obs_fold_whitespace_lines_preserve_pending_auth_while_empty_blank_clears",
				"Proxy-Authorization:\n   \n  Basic dTpwdw==\n"+
					"Authorization:\n\t\n  Basic dTpwdw==\n"+
					"Authorization:\n   \n  ApiKey realm=\"prod\" key=\"secret\"\n"+
					"X-Api-Key:\n   \n  my-short-secret\n"+
					"Authorization:\n\nGET /v1/traces HTTP/1.1\n"+
					"Authorization:\n\n  GET /v1/traces HTTP/1.1\n"+
					"X-Api-Key:\n\n  not-a-header\n",
				"Proxy-Authorization:\n   \n  [REDACTED]\n"+
					"Authorization:\n\t\n  [REDACTED]\n"+
					"Authorization:\n   \n  [REDACTED]\n"+
					"X-Api-Key:\n   \n  [REDACTED]\n"+
					"Authorization:\n\nGET /v1/traces HTTP/1.1\n"+
					"Authorization:\n\n  GET /v1/traces HTTP/1.1\n"+
					"X-Api-Key:\n\n  not-a-header",
			)
			// Overlong whitespace-only obs-fold line (>collectorMaxPendingDiagLineBytes) preserves pending plain Authorization in both direct & streaming.
			spaces := strings.Repeat(" ", collectorMaxPendingDiagLineBytes+256)
			overlongPayload := "Authorization:\n" + spaces + "\n  Basic dTpwdw==\n"
			wantDirect := "Authorization:\n" + spaces + "\n  [REDACTED]\n"
			if gotDirect := sanitizeCollectorDiagnosticsWithExporterID(overlongPayload, nil, nil); gotDirect != wantDirect {
				t.Fatalf("overlong obs-fold direct leaked or mismatched (len=%d vs want len=%d, contains secret=%v)", len(gotDirect), len(wantDirect), strings.Contains(gotDirect, "dTpwdw=="))
			}
			wantStream := "Authorization:\n[overlong diagnostic line omitted]\n  [REDACTED]"
			for _, step := range diagParityChunkSteps(len(overlongPayload), []int{0, 1, 7, 64, 4096}) {
				var buf BoundedDiagBuffer
				writeDiagBoundaryChunks(t, &buf, overlongPayload, step)
				if gotStream := buf.String(); gotStream != wantStream {
					t.Fatalf("overlong obs-fold stream(step=%d) = %q, want %q", step, gotStream, wantStream)
				}
			}
		})

		t.Run("gate2_comma_multi_scheme_and_framing_named_auth_params", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"comma_separated_multi_scheme_and_comma_list_framing_params_redacted",
				"Authorization: Basic dTpwdw==, Basic c2Vjb25kOnB3\n"+
					`Authorization: Basic dTpwdw==, CustomScheme opaque="secret"`+"\n"+
					`Authorization: ApiKey realm="prod", Basic dTpwdw==`+"\n"+
					"Authorization: Basic dTpwdw==, Bearer secret_tok_2, Basic c2Vjb25kOnB3\n"+
					"Authorization: Bearer secret_tok_1, Basic c2Vjb25kOnB3\n"+
					"Authorization: Basic dTpwdw==, Bearer x34\n"+
					"Authorization: Bearer x12, Bearer x34\n"+
					"x-authorization:Str(Basic dTpwdw==, Basic c2Vjb25kOnB3)\n"+
					"x-authorization:Str(Bearer secret_tok_1, Basic c2Vjb25kOnB3)\n"+
					"x-authorization:Str(Bearer x12, Bearer x34)\n"+
					"Authorization:\n  Basic dTpwdw==, Basic c2Vjb25kOnB3\n"+
					"Authorization:\n  Bearer secret_tok_1, Basic c2Vjb25kOnB3\n"+
					"Authorization:\n  Bearer x12, Bearer x34\n"+
					"Authorization:\n  Bearer x12, component=bq\n"+
					`Authorization: CustomAuth ts="1700000000", opaque="secret"`+"\n"+
					`Authorization: CustomAuth opaque="s1", ts="1700000000", nextnonce="s2"`+"\n"+
					`Authorization: CustomAuth ts="1700000000", service="bigquery", opaque="secret"`+"\n"+
					`Authorization: CustomAuth opaque="s1", rspauth="deadbeef", cnonce="abc123"`+"\n"+
					`Authorization: CustomAuth ts="1700000000" opaque="secret"`+"\n"+
					"Authorization: CustomAuth ts=1700000000 opaque=secret\n"+
					`Authorization: CustomAuth opaque="s1" ts="1700000000" nextnonce="s2"`+"\n"+
					`Authorization: CustomAuth ts="1700000000" service="bigquery" opaque="secret"`+"\n"+
					`{"msg":"Authorization: CustomAuth ts=\"1700000000\" opaque=\"secret\""}`+"\n"+
					`Authorization: ApiKey realm="prod" key="secret" ts=1700000000 component=bq`+"\n"+
					"Authorization: CustomAuth ts=1700000000 component=bq\n"+
					"level=info Authorization: Bearer tok12345, component=bq\n"+
					"Authorization: Basic dTpwdw==, component=bq\n"+
					"level=info authorization=denied response=403 component=bq\n",
				"Authorization: [REDACTED], [REDACTED]\n"+
					"Authorization: [REDACTED], [REDACTED]\n"+
					"Authorization: [REDACTED], [REDACTED]\n"+
					"Authorization: [REDACTED], Bearer [REDACTED], [REDACTED]\n"+
					"Authorization: Bearer [REDACTED], [REDACTED]\n"+
					"Authorization: [REDACTED], Bearer [REDACTED]\n"+
					"Authorization: Bearer [REDACTED], Bearer [REDACTED]\n"+
					"x-authorization:Str([REDACTED], [REDACTED])\n"+
					"x-authorization:Str(Bearer [REDACTED], [REDACTED])\n"+
					"x-authorization:Str(Bearer [REDACTED], Bearer [REDACTED])\n"+
					"Authorization:\n  [REDACTED], [REDACTED]\n"+
					"Authorization:\n  Bearer [REDACTED], [REDACTED]\n"+
					"Authorization:\n  Bearer [REDACTED], Bearer [REDACTED]\n"+
					"Authorization:\n  Bearer [REDACTED], component=bq\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					`{"msg":"Authorization: [REDACTED]"}`+"\n"+
					"Authorization: [REDACTED] ts=1700000000 component=bq\n"+
					"Authorization: CustomAuth ts=1700000000 component=bq\n"+
					"level=info Authorization: Bearer [REDACTED], component=bq\n"+
					"Authorization: [REDACTED], component=bq\n"+
					"level=info authorization=[REDACTED] response=403 component=bq",
			)
		})

		t.Run("gate2_bracketed_ipv6_bare_and_zero_word_proxy_endpoints", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"bracketed_ipv6_bare_and_port_preserved_while_trailing_secrets_redacted",
				"Authorization: Proxy connection refused by [::1]\n"+
					"Authorization: Proxy connection refused by [2001:db8::1]\n"+
					"Authorization: Proxy [2001:db8::1]:4317\n"+
					"Authorization: Proxy [2001:db8::1]\n"+
					"Authorization: Proxy connection refused by [::1] deadbeefcafebabe\n"+
					"Authorization: Proxy [2001:db8::1]:4317 eyJhbGciOiJIUzI1NiJ9.e30.c2ln\n"+
					"Authorization: Proxy [::1] deadbeefcafebabe\n",
				"Authorization: Proxy connection refused by [::1]\n"+
					"Authorization: Proxy connection refused by [2001:db8::1]\n"+
					"Authorization: Proxy [2001:db8::1]:4317\n"+
					"Authorization: Proxy [2001:db8::1]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]",
			)
		})

		t.Run("gate2_oauth2_passkey_and_digit_to_upper_camelcase_tokens", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"oauth2_passkey_webauthn_and_digit_to_upper_splits_fail_closed",
				"level=info event=prompt_usage provider=oauth2 tokens=123456\n"+
					"level=info event=prompt_usage handler=v2AccessToken tokens=482910\n"+
					"level=info event=prompt_usage flow=oauth2Refresh tokens=334455\n"+
					"event=RateLimitBudget step=step2SignIn tokens=624831\n"+
					"event=RateLimitBudget hash=sha256Secret tokens=778899\n"+
					"event=prompt_usage method=passkey tokens=991122\n"+
					"event=prompt_usage method=webauthn tokens=882211\n"+
					"event=RateLimitBudget mode=2FA tokens=556677\n"+
					"event=RateLimitBudget mode=2FACode tokens=556688\n"+
					"level=info event=prompt_usage handler=1AccessToken tokens=123456\n"+
					"event=RateLimitBudget step=0SignIn tokens=624831\n"+
					"event=prompt_usage handler=2AccessToken tokens=445566\n"+
					"event=prompt_usage tokens=1500\n"+
					"event=RateLimitBudget tokens=500\n",
				"level=info event=prompt_usage provider=oauth2 tokens=[REDACTED]\n"+
					"level=info event=prompt_usage handler=v2AccessToken tokens=[REDACTED]\n"+
					"level=info event=prompt_usage flow=oauth2Refresh tokens=[REDACTED]\n"+
					"event=RateLimitBudget step=step2SignIn tokens=[REDACTED]\n"+
					"event=RateLimitBudget hash=sha256Secret tokens=[REDACTED]\n"+
					"event=prompt_usage method=passkey tokens=[REDACTED]\n"+
					"event=prompt_usage method=webauthn tokens=[REDACTED]\n"+
					"event=RateLimitBudget mode=2FA tokens=[REDACTED]\n"+
					"event=RateLimitBudget mode=2FACode tokens=[REDACTED]\n"+
					"level=info event=prompt_usage handler=1AccessToken tokens=[REDACTED]\n"+
					"event=RateLimitBudget step=0SignIn tokens=[REDACTED]\n"+
					"event=prompt_usage handler=2AccessToken tokens=[REDACTED]\n"+
					"event=prompt_usage tokens=1500\n"+
					"event=RateLimitBudget tokens=500",
			)
		})

		t.Run("gate2_folded_header_overlong_scheme_not_sliced_mid_token", func(t *testing.T) {
			t.Parallel()
			longWord := strings.Repeat("a", 40)
			assertExactParity(
				t,
				"folded_header_rejects_over_32_byte_scheme_without_mid_token_slicing",
				"Authorization:\n  "+longWord+" normalword\n"+
					"Authorization:\n  "+longWord+"Basic dTpwdw==\n"+
					"Authorization:\n  Basic dTpwdw==\n",
				"Authorization:\n  "+longWord+" normalword\n"+
					"Authorization:\n  "+longWord+"Basic dTpwdw==\n"+
					"Authorization:\n  [REDACTED]",
			)
		})
	})

	t.Run("round6_review_regressions", func(t *testing.T) {
		t.Run("finding1_logfmt_authorization_scheme_params_parity", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"logfmt_authorization_consumes_scheme_params_while_preserving_decision_response_and_telemetry",
				`level=debug authorization=ApiKey realm="demo" key="demo_api_key_7531" component=bq`+"\n"+
					"level=info authorization=CustomScheme opaque=fixture_secret_123 component=bq\n"+
					"level=info authorization=CustomScheme username=alice nonce=n1 cnonce=c1 rspauth=r1 nextnonce=n2 component=bq\n"+
					`level=info authorization=Token opaque="fixture_secret_456" component=bq`+"\n"+
					`level=info authorization=CustomScheme uri="https://example.com/verify?access_token=secret" component=bq`+"\n"+
					`level=info authorization=CustomScheme keyid="k1" opaque="secret_opaque" component=bq`+"\n"+
					`level=info authorization=CustomScheme mac="secret_mac" bodyhash="bhash123" component=bq`+"\n"+
					`{"msg":"level=debug authorization=ApiKey realm=\"demo\" key=\"demo_api_key_7531\" component=bq"}`+"\n"+
					`{"msg":"level=info authorization=CustomScheme opaque=fixture_secret_123 component=bq"}`+"\n"+
					"level=info authorization=denied response=403 component=bq\n"+
					"level=info authorization=ApiKey realm=demo retry_count=3 component=bq\n",
				"level=debug authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					`{"msg":"level=debug authorization=[REDACTED] component=bq"}`+"\n"+
					`{"msg":"level=info authorization=[REDACTED] component=bq"}`+"\n"+
					"level=info authorization=[REDACTED] response=403 component=bq\n"+
					"level=info authorization=[REDACTED] retry_count=3 component=bq",
			)
		})

		t.Run("finding2_numeric_tokens_oauth2_pin_validation_and_device_code", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"oauth2_pin_validation_and_device_code_fail_closed_over_rate_limit_remaining",
				"level=warn event=pin_validation rate_limit_remaining=4 tokens=624831\n"+
					"provider=OAuth2 event=device_code_poll rate_limit_remaining=4 tokens=624831\n"+
					`msg="device code" rate_limit_remaining=4 tokens=123456`+"\n"+
					"provider=OAuth2Client rate_limit_remaining=4 tokens=998877\n"+
					"event=user_code_poll rate_limit_remaining=4 tokens=624831\n"+
					`msg="user code" rate_limit_remaining=4 tokens=123456`+"\n"+
					`msg="pin validation" rate_limit_remaining=4 tokens=123456`+"\n"+
					`{"provider":"OAuth2","msg":"event=device_code_poll rate_limit_remaining=4 tokens=624831"}`+"\n"+
					"event=prompt_usage rate_limit_remaining=4 tokens=1500\n"+
					"event=RateLimitBudget tokens=500\n",
				"level=warn event=pin_validation rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"provider=OAuth2 event=device_code_poll rate_limit_remaining=4 tokens=[REDACTED]\n"+
					`msg="device code" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					"provider=OAuth2Client rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"event=user_code_poll rate_limit_remaining=4 tokens=[REDACTED]\n"+
					`msg="user code" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`msg="pin validation" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`{"provider":"OAuth2","msg":"event=device_code_poll rate_limit_remaining=4 tokens=[REDACTED]"}`+"\n"+
					"event=prompt_usage rate_limit_remaining=4 tokens=1500\n"+
					"event=RateLimitBudget tokens=500",
			)
		})

		t.Run("finding3_unindented_folded_authorization_continuations", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"unindented_credential_continuations_redacted_while_http_request_and_headers_preserved",
				"Authorization:\nBasic cmVhZGVyOnNhbXBsZQ==\n"+
					"Proxy-Authorization:\nBasic cmVhZGVyOnNhbXBsZQ==\n"+
					"Authorization:\nApiKey realm=\"prod\" key=\"secret\"\n"+
					"Authorization:\nBasic dTpwdw==, Basic c2Vjb25kOnB3\n"+
					"Authorization:\nBearer secret_tok_1\n"+
					"Authorization:\nBearer secret_tok_1, Basic c2Vjb25kOnB3\n"+
					"X-Api-Key:\nmy-short-secret\n"+
					"Authorization:\nGET /v1/traces HTTP/1.1\n"+
					"Authorization:\nHost: example.com\n"+
					"Authorization:\n\nGET /v1/traces HTTP/1.1\n"+
					"X-Api-Key:\nGET /v1/traces HTTP/1.1\n"+
					"X-Api-Key:\nHost: example.com\n",
				"Authorization:\n[REDACTED]\n"+
					"Proxy-Authorization:\n[REDACTED]\n"+
					"Authorization:\n[REDACTED]\n"+
					"Authorization:\n[REDACTED], [REDACTED]\n"+
					"Authorization:\nBearer [REDACTED]\n"+
					"Authorization:\nBearer [REDACTED], [REDACTED]\n"+
					"X-Api-Key:\n[REDACTED]\n"+
					"Authorization:\nGET /v1/traces HTTP/1.1\n"+
					"Authorization:\nHost: example.com\n"+
					"Authorization:\n\nGET /v1/traces HTTP/1.1\n"+
					"X-Api-Key:\nGET /v1/traces HTTP/1.1\n"+
					"X-Api-Key:\nHost: example.com",
			)
		})

		t.Run("smaller1_diagnostic_hostname_and_service_endpoints", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"diagnostic_hostname_port_preserved_in_proxy_refusal_while_secrets_and_known_schemes_redacted",
				"Authorization: Proxy connection refused by localhost:4317\n"+
					"Authorization: Proxy localhost:4317\n"+
					"Authorization: Proxy connection refused by otel-collector:4317\n"+
					"Authorization: Proxy connection refused by otel-collector-v2:4317\n"+
					"Authorization: Proxy connection refused by collector.internal:4317\n"+
					"Authorization: Proxy connection refused by localhost:4317 alice:12345\n"+
					"Authorization: CustomAuth alice:12345\n"+
					"Authorization: CustomAuth my-user:12345\n"+
					"level=info authorization=CustomAuth alice:12345 component=bq\n"+
					"Authorization: Proxy connection refused by otel-collector:4317 deadbeefcafebabe\n"+
					"Authorization: Proxy connection refused by localhost:4317 eyJhbGciOiJIUzI1NiJ9.e30.c2ln\n"+
					"Authorization: Proxy deadbeefcafebabe:4317\n"+
					"Authorization: Basic localhost:4317\n"+
					"Authorization: Bearer otel-collector.internal\n"+
					"Authorization: Bearer localhost:4317\n",
				"Authorization: Proxy connection refused by localhost:4317\n"+
					"Authorization: Proxy localhost:4317\n"+
					"Authorization: Proxy connection refused by otel-collector:4317\n"+
					"Authorization: Proxy connection refused by otel-collector-v2:4317\n"+
					"Authorization: Proxy connection refused by collector.internal:4317\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: Bearer [REDACTED]\n"+
					"Authorization: Bearer [REDACTED]:4317",
			)
		})

		t.Run("smaller2_unrelated_retry_count_not_swallowed", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"unrelated_retry_count_preserved_after_auth_params",
				"Authorization: ApiKey realm=demo retry_count=3\n"+
					`Authorization: ApiKey realm="demo" key="demo_api_key_7531" retry_count=3`+"\n"+
					"Authorization: CustomScheme retry_count=3\n"+
					"Authorization: ApiKey realm=demo, retry_count=3\n",
				"Authorization: [REDACTED] retry_count=3\n"+
					"Authorization: [REDACTED] retry_count=3\n"+
					"Authorization: CustomScheme retry_count=3\n"+
					"Authorization: [REDACTED], retry_count=3",
			)
		})

		t.Run("smaller3_quoted_list_empty_first_member_iap_assertion", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"quoted_and_unquoted_direct_colon_comma_lists_redacted_while_json_and_logfmt_preserved",
				`X-Goog-Iap-Jwt-Assertion: ", eyJhbGciOiJFUzI1NiJ9.e30.sig"`+"\n"+
					`X-Api-Key: ", secret_after_empty_first"`+"\n"+
					"X-Api-Key: , secret_after_empty_first\n"+
					"X-Goog-Iap-Jwt-Assertion: , opaque_iap_assertion_123\n"+
					`X-Api-Key: "", secret_after_empty_first`+"\n"+
					"X-Api-Key: first_key_123, second_key_456\n"+
					`X-Api-Key: "first_key_123", "second_key_456"`+"\n"+
					"X-Api-Key: first_key_123, component=bq\n"+
					`{"x-api-key": "", "other": "keep_visible"}`+"\n"+
					`{"msg":"{\"x-api-key\": \"\", \"other\": \"keep_visible\"}"}`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: \", eyJhbGciOiJFUzI1NiJ9.e30.sig\""}`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: ", "other":"keep_visible"}`+"\n",
				"X-Goog-Iap-Jwt-Assertion: [REDACTED]\n"+
					"X-Api-Key: [REDACTED]\n"+
					"X-Api-Key: , [REDACTED]\n"+
					"X-Goog-Iap-Jwt-Assertion: , [REDACTED]\n"+
					`X-Api-Key: "", [REDACTED]`+"\n"+
					"X-Api-Key: [REDACTED], [REDACTED]\n"+
					"X-Api-Key: [REDACTED], [REDACTED]\n"+
					"X-Api-Key: [REDACTED], component=bq\n"+
					`{"x-api-key": "", "other": "keep_visible"}`+"\n"+
					`{"msg":"{\"x-api-key\": \"\", \"other\": \"keep_visible\"}"}`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: [REDACTED]"}`+"\n"+
					`{"msg":"X-Goog-Iap-Jwt-Assertion: ", "other":"keep_visible"}`,
			)
		})

		t.Run("smaller4_linear_bracket_lookup_in_long_url", func(t *testing.T) {
			measure := func(brackets int) int64 {
				t.Helper()
				prefix := "https://example.com/"
				line := "Authorization: Webhook " + prefix + strings.Repeat("a", brackets) + "[" + strings.Repeat("]", brackets) + "\n"
				var scanned atomic.Int64
				prevHook := testHTTPAuthCloseBracketScanStepsHook
				testHTTPAuthCloseBracketScanStepsHook = func(n int) {
					scanned.Add(int64(n))
				}
				defer func() {
					testHTTPAuthCloseBracketScanStepsHook = prevHook
				}()
				got := sanitizeCollectorDiagnosticsWithExporterID(line, nil, nil)
				if got != "Authorization: [REDACTED]\n" {
					t.Fatalf("long bracketed URL redaction (n=%d) = %q (len=%d), want %q", brackets, got[:min(len(got), 80)], len(got), "Authorization: [REDACTED]\n")
				}
				wantScanned := int64(len(prefix) + brackets + 1)
				if gotScanned := scanned.Load(); gotScanned != wantScanned {
					t.Fatalf("opener search scanned %d bytes for n=%d, want exact %d (monotonic O(n) cursor, vs O(n^2) rescan)", gotScanned, brackets, wantScanned)
				}
				return scanned.Load()
			}
			small := measure(2000)
			large := measure(40000)
			// 20x input must scale linearly (<= 22x), never quadratically (~400x).
			if large > small*22 {
				t.Fatalf("opener search scaled super-linearly: small=%d large=%d (ratio=%.1fx)", small, large, float64(large)/float64(small))
			}
		})
	})

	t.Run("round7_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("finding1_retained_uri_query_credentials_after_decision_response", func(t *testing.T) {
			assertExactParity(
				t,
				"retained_uri_query_credentials_redacted_while_decision_response_and_safe_params_preserved",
				`level=warn authorization=denied response=403 uri="/v1/traces?access_token=secret_tok_123" component=bq`+"\n"+
					"level=warn authorization=denied response=403 uri=/v1/traces?access_token=secret_tok_123 component=bq\n"+
					`level=warn authorization=denied response=403 uri="/v1/traces?access_token=secret_tok_123&ok=1&api_key=ak_456&sig=sig_789#token=frag_999" component=bq`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/v1/traces?access_token=secret_tok_123&token=tok_456\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/v1/traces#access_token=secret_tok_123\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/v1/traces?ok=1#token=frag_999\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/v1/traces?access_token=secret_tok_123#section2\" component=bq"}`+"\n"+
					`level=warn msg="{\"msg\":\"uri=\\\"/v1/traces#access_token=secret_tok_123\\\"\"}" component=bq`+"\n"+
					`{"level":"warn","authorization":"denied","response":403,"uri":"/v1/traces?access_token=secret_tok_123","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"/v1/traces#access_token=secret_tok_123","component":"bq"}`+"\n"+
					`{"level":"warn","request_uri":"/v1/traces?access_token=secret_tok_123#section2","component":"bq"}`+"\n"+
					`{"level":"info","uri":"/v1/traces?page_token=pg_ok&ok=1","component":"bq"}`+"\n"+
					`level=info authorization=denied response=403 uri="/v1/traces?page_token=pg_ok&ok=1" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="/v1/traces?access_token=[REDACTED]" component=bq`+"\n"+
					"level=warn authorization=[REDACTED] response=403 uri=/v1/traces?access_token=[REDACTED] component=bq\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/v1/traces?access_token=[REDACTED]&ok=1&api_key=[REDACTED]&sig=[REDACTED]#token=[REDACTED]" component=bq`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/v1/traces?access_token=[REDACTED]&token=[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/v1/traces#access_token=[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/v1/traces?ok=1#token=[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/v1/traces?access_token=[REDACTED]#section2\" component=bq"}`+"\n"+
					`level=warn msg="{\"msg\":\"uri=\\\"/v1/traces#access_token=[REDACTED]\\\"\"}" component=bq`+"\n"+
					`{"level":"warn","authorization":"[REDACTED]","response":403,"uri":"/v1/traces?access_token=[REDACTED]","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"/v1/traces#access_token=[REDACTED]","component":"bq"}`+"\n"+
					`{"level":"warn","request_uri":"/v1/traces?access_token=[REDACTED]#section2","component":"bq"}`+"\n"+
					`{"level":"info","uri":"/v1/traces?page_token=pg_ok&ok=1","component":"bq"}`+"\n"+
					`level=info authorization=[REDACTED] response=403 uri="/v1/traces?page_token=pg_ok&ok=1" component=bq`,
			)
		})

		t.Run("finding2_credential_params_after_telemetry_shaped_fields", func(t *testing.T) {
			assertExactParity(
				t,
				"telemetry_fields_bridged_when_followed_by_auth_param_and_preserved_when_trailing",
				`Authorization: ApiKey realm="prod", retry_count=3, key="secret"`+"\n"+
					`Authorization: ApiKey realm="prod" retry_count=3 key="secret"`+"\n"+
					`Authorization: ApiKey realm="prod", duration_ms=12, attempt=2, key="secret"`+"\n"+
					`Authorization: Digest username="alice", retry_count=3, response="deadbeef"`+"\n"+
					`level=info authorization=ApiKey realm="prod", retry_count=3, key="secret" component=bq`+"\n"+
					`level=info authorization=Digest username="alice", duration_ms=15, response="deadbeef" component=bq`+"\n"+
					"Authorization: ApiKey realm=demo retry_count=3\n"+
					"Authorization: ApiKey realm=demo, retry_count=3\n"+
					"Authorization: ApiKey realm=demo retry_count=3 response=403\n"+
					`level=info authorization=ApiKey realm="prod" retry_count=3 custom_tag=foo component=bq`+"\n"+
					`Authorization: CustomScheme realm="prod", retry_count=3, custom_token="sec"`+"\n",
				"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"level=info authorization=[REDACTED] component=bq\n"+
					"Authorization: [REDACTED] retry_count=3\n"+
					"Authorization: [REDACTED], retry_count=3\n"+
					"Authorization: [REDACTED] retry_count=3 response=403\n"+
					"level=info authorization=[REDACTED] retry_count=3 custom_tag=foo component=bq\n"+
					"Authorization: [REDACTED]",
			)
		})

		t.Run("finding3_verb_first_pin_events_veto_numeric_tokens", func(t *testing.T) {
			assertExactParity(
				t,
				"verb_first_pin_events_fail_closed_over_rate_limit_remaining",
				"level=warn event=validate_pin rate_limit_remaining=4 tokens=624831\n"+
					"level=warn event=verify_pin rate_limit_remaining=4 tokens=624831\n"+
					"level=warn event=check_pin rate_limit_remaining=4 tokens=624831\n"+
					"level=warn event=ValidatePin rate_limit_remaining=4 tokens=624831\n"+
					"level=warn event=reset_pin rate_limit_remaining=4 tokens=624831\n"+
					"level=warn event=rotate_pin rate_limit_remaining=4 tokens=624831\n"+
					`msg="validate pin" rate_limit_remaining=4 tokens=624831`+"\n"+
					`msg="verify pin" rate_limit_remaining=4 tokens=624831`+"\n"+
					"event=prompt_usage rate_limit_remaining=4 tokens=1500\n",
				"level=warn event=validate_pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=verify_pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=check_pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=ValidatePin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=reset_pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=rotate_pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					`msg="validate pin" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`msg="verify pin" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					"event=prompt_usage rate_limit_remaining=4 tokens=1500",
			)
		})

		t.Run("smaller1_empty_x_api_key_before_json_object_preserved", func(t *testing.T) {
			assertExactParity(
				t,
				"empty_x_api_key_does_not_corrupt_following_json_object_line",
				"X-Api-Key:\n{\"healthy\":true}\n"+
					"X-Api-Key:\n  {\"healthy\":true}\n"+
					"X-Api-Key:\n{\"client_secret\":\"s3cr3t\"}\n"+
					"X-Api-Key:\n  {s3cr3t_raw_token}\n"+
					"X-Api-Key:\n{s3cr3t_raw_token}\n"+
					"X-Api-Key:\nmy-short-secret\n",
				"X-Api-Key:\n{\"healthy\":true}\n"+
					"X-Api-Key:\n  {\"healthy\":true}\n"+
					"X-Api-Key:\n{\"client_secret\":\"[REDACTED]\"}\n"+
					"X-Api-Key:\n  [REDACTED]}\n"+
					"X-Api-Key:\n[REDACTED]}\n"+
					"X-Api-Key:\n[REDACTED]",
			)
		})

		t.Run("smaller2_prose_diagnostic_collector_port_preserved", func(t *testing.T) {
			assertExactParity(
				t,
				"single_label_infra_host_port_preserved_in_proxy_refusal_while_user_pin_and_custom_scheme_redacted",
				"Authorization: Proxy connection refused by collector:4317\n"+
					"Authorization: Proxy connection refused by backend:8080\n"+
					"Authorization: Proxy connection refused by receiver:4318\n"+
					"Authorization: CustomAuth collector:4317\n"+
					"Authorization: CustomAuth alice:12345\n"+
					"Authorization: Proxy connection refused by localhost:4317 alice:12345\n"+
					"Authorization: Proxy connection refused by localhost:4317 alice:8080\n"+
					"Authorization: Proxy connection refused by collector:4317 admin:3000\n"+
					"Authorization: Proxy connection refused by alice:4317\n"+
					"Authorization: Proxy connection refused by localhost:4317 postgres:12345\n"+
					"Authorization: Proxy connection refused by localhost:4317 agent:12345\n"+
					"Authorization: Proxy connection refused by collector:4317 deadbeefcafebabe\n",
				"Authorization: Proxy connection refused by collector:4317\n"+
					"Authorization: Proxy connection refused by backend:8080\n"+
					"Authorization: Proxy connection refused by receiver:4318\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]",
			)
		})

		t.Run("smaller3_data_uri_slash_inside_mime_param_redacted", func(t *testing.T) {
			assertExactParity(
				t,
				"data_uri_mime_param_with_slash_redacted_while_volume_mount_preserved",
				"data:text/plain;name=keys/client.pem;base64,c2VjcmV0\n"+
					"level=info payload=data:text/plain;name=keys/client.pem;base64,c2VjcmV0 component=bq\n"+
					"level=info mount=data:/var/lib/otelcol,ro component=bq\n"+
					"level=info mount=data:/var/lib/otelcol;foo=bar,ro component=bq\n",
				"[REDACTED]\n"+
					"level=info payload=[REDACTED] component=bq\n"+
					"level=info mount=data:/var/lib/otelcol,ro component=bq\n"+
					"level=info mount=data:/var/lib/otelcol;foo=bar,ro component=bq",
			)
		})
	})

	t.Run("round8_review_regressions", func(t *testing.T) {
		t.Run("finding1_oauth_code_query_and_fragment_in_retained_uris", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"oauth_code_masked_across_logfmt_json_msg_and_structured_json_while_non_secret_codes_preserved",
				`level=warn authorization=denied response=403 uri="/oauth/callback?code=oauth_grant_123&state=xyz" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/oauth/callback#code=oauth_grant_123&state=xyz" component=bq`+"\n"+
					"level=warn authorization=denied response=403 uri=/oauth/callback?auth_code=ac_123&authorization_code=az_456&status_code=403&error_code=E1&http_code=403&exit_code=1&state=xyz component=bq\n"+
					`{"authorization":"denied","response":403,"uri":"/oauth/callback?code=oauth_grant_123&state=xyz"}`+"\n"+
					`{"authorization":"denied","response":403,"uri":"/oauth/callback#code=oauth_grant_123&state=xyz"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/oauth/callback?code=oauth_grant_123&state=xyz\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/oauth/callback?state=xyz;code=oauth_grant_123\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/oauth/callback?code=oauth_grant_123;state=xyz\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/oauth/callback#code=oauth_grant_123\" component=bq"}`+"\n"+
					`level=info authorization=denied response=403 uri="/v1/traces?status_code=403&error_code=denied&page_token=pg_ok&state=xyz" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="/oauth/callback?code=[REDACTED]&state=xyz" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/oauth/callback#code=[REDACTED]&state=xyz" component=bq`+"\n"+
					"level=warn authorization=[REDACTED] response=403 uri=/oauth/callback?auth_code=[REDACTED]&authorization_code=[REDACTED]&status_code=403&error_code=E1&http_code=403&exit_code=1&state=xyz component=bq\n"+
					`{"authorization":"[REDACTED]","response":403,"uri":"/oauth/callback?code=[REDACTED]&state=xyz"}`+"\n"+
					`{"authorization":"[REDACTED]","response":403,"uri":"/oauth/callback#code=[REDACTED]&state=xyz"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/oauth/callback?code=[REDACTED]&state=xyz\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/oauth/callback?state=xyz;code=[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/oauth/callback?code=[REDACTED];state=xyz\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/oauth/callback#code=[REDACTED]\" component=bq"}`+"\n"+
					`level=info authorization=[REDACTED] response=403 uri="/v1/traces?status_code=403&error_code=denied&page_token=pg_ok&state=xyz" component=bq`,
			)
		})

		t.Run("finding2_explicit_pin_method_and_factor_veto_numeric_tokens", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"explicit_pin_method_amr_and_factor_veto_rate_limit_numeric_tokens_while_benign_pin_count_preserved",
				"level=warn method=pin result=rejected rate_limit_remaining=4 tokens=348219\n"+
					"level=warn amr=pin result=rejected rate_limit_remaining=4 tokens=348219\n"+
					"level=warn factor=pin result=rejected rate_limit_remaining=4 tokens=348219\n"+
					"level=warn auth_method=pin rate_limit_remaining=4 tokens=348219\n"+
					"level=warn mfa=pin rate_limit_remaining=4 tokens=348219\n"+
					"level=warn mfa_method=pin rate_limit_remaining=4 tokens=348219\n"+
					"level=warn challenge=pin rate_limit_remaining=4 tokens=348219\n"+
					"level=warn type=pin rate_limit_remaining=4 tokens=348219\n"+
					"level=warn grant_type=pin rate_limit_remaining=4 tokens=348219\n"+
					`{"level":"warn","method":"pin","result":"rejected","rate_limit_remaining":4,"msg":"tokens=348219"}`+"\n"+
					`{"level":"warn","amr":["pin"],"rate_limit_remaining":4,"msg":"tokens=348219"}`+"\n"+
					`{"level":"warn","amr":["kba","pin"],"rate_limit_remaining":4,"msg":"tokens=348219"}`+"\n"+
					"level=info event=prompt_usage pin_count=4 tokens=1500\n"+
					"event=prompt_usage tokens=1500\n",
				"level=warn method=pin result=rejected rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn amr=pin result=rejected rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn factor=pin result=rejected rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn auth_method=pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn mfa=pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn mfa_method=pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn challenge=pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn type=pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn grant_type=pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					`{"level":"warn","method":"pin","result":"rejected","rate_limit_remaining":4,"msg":"tokens=[REDACTED]"}`+"\n"+
					`{"level":"warn","amr":["pin"],"rate_limit_remaining":4,"msg":"tokens=[REDACTED]"}`+"\n"+
					`{"level":"warn","amr":["kba","pin"],"rate_limit_remaining":4,"msg":"tokens=[REDACTED]"}`+"\n"+
					"level=info event=prompt_usage pin_count=4 tokens=1500\n"+
					"event=prompt_usage tokens=1500",
			)
		})

		t.Run("smaller1_standalone_open_brace_and_x_api_key_trailing_logfmt", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"pretty_printed_json_open_brace_and_safe_trailing_logfmt_preserved_while_secrets_redacted",
				"X-Api-Key:\n{\n  \"healthy\": true\n}\n"+
					"X-Api-Key:\n  {  \n  \"healthy\": true\n}\n"+
					"X-Api-Key:\n  {s3cr3t_raw_token}\n"+
					"X-Api-Key: custom_tag=foo component=bq\n"+
					`X-Api-Key: custom_tag="foo bar" component=bq`+"\n"+
					`X-Api-Key: v1="9f8e7d6c5b4a392817263544" component=bq`+"\n"+
					`X-Api-Key: custom_tag="AbCdEfGhIjKlMnOp1234" component=bq`+"\n"+
					`X-Api-Key: custom_tag="sk_live_12345" component=bq`+"\n"+
					"X-Api-Key: v1=sec123 component=bq\n"+
					"X-Api-Key: secret_key=foo component=bq\n"+
					"X-Api-Key: api_key=foo component=bq\n"+
					"X-Api-Key: token=foo component=bq\n"+
					"X-Api-Key: key=abc123 component=bq\n"+
					"X-Api-Key: custom_tag=sk_live_12345 component=bq\n"+
					"X-Api-Key: dTpwdw== component=bq\n"+
					"X-Api-Key: k=v\n",
				"X-Api-Key:\n{\n  \"healthy\": true\n}\n"+
					"X-Api-Key:\n  {  \n  \"healthy\": true\n}\n"+
					"X-Api-Key:\n  [REDACTED]}\n"+
					"X-Api-Key: custom_tag=foo component=bq\n"+
					`X-Api-Key: custom_tag="foo bar" component=bq`+"\n"+
					"X-Api-Key: [REDACTED] component=bq\n"+
					"X-Api-Key: [REDACTED] component=bq\n"+
					"X-Api-Key: [REDACTED] component=bq\n"+
					"X-Api-Key: [REDACTED] component=bq\n"+
					"X-Api-Key: [REDACTED] component=bq\n"+
					"X-Api-Key: [REDACTED] component=bq\n"+
					"X-Api-Key: [REDACTED] component=bq\n"+
					"X-Api-Key: [REDACTED] component=bq\n"+
					"X-Api-Key: [REDACTED] component=bq\n"+
					"X-Api-Key: [REDACTED] component=bq\n"+
					"X-Api-Key: [REDACTED]",
			)
		})

		t.Run("smaller2_parenthesized_status_in_auth_refusal_prose", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"parenthesized_status_in_auth_prose_preserved_while_parenthesized_or_trailing_secrets_redacted",
				"Authorization: Envoy ext_authz denied the request (status=403)\n"+
					"Authorization: Envoy ext_authz denied the request (code=403)\n"+
					"Authorization: Envoy ext_authz denied the request (status=403, reason=denied)\n"+
					"Authorization: Envoy ext_authz denied the request (status=403) deadbeefcafebabe\n"+
					"Authorization: Envoy ext_authz denied the request (status=403, token=xyz123)\n"+
					"Authorization: Envoy ext_authz denied the request (code=oauth_grant_123)\n"+
					"Authorization: Envoy ext_authz denied the request (access_token=secret_123)\n"+
					"Authorization: Envoy ext_authz denied the request (secret=s3cr3t)\n",
				"Authorization: Envoy ext_authz denied the request (status=403)\n"+
					"Authorization: Envoy ext_authz denied the request (code=403)\n"+
					"Authorization: Envoy ext_authz denied the request (status=403, reason=denied)\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]",
			)
		})

		t.Run("smaller3_percent_encoded_query_and_fragment_param_names", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"percent_encoded_query_and_fragment_param_keys_masked_without_offset_drift",
				`level=warn uri="/v1/traces?access%5Ftoken=secret_1&api%5Fkey=ak_2&id%5Ftoken=id_3&refresh%5Ftoken=rt_4&client%5Fsecret=cs_5&%63ode=oc_6&status%5Fcode=403&state=xyz" component=bq`+"\n"+
					`level=warn uri="/v1/traces?access%255Ftoken=secret_1&%2563ode=oc_2&status%255Fcode=403" component=bq`+"\n"+
					`{"uri":"/v1/traces?access%5Ftoken=secret_1&api%5Fkey=ak_2#refresh%5Ftoken=rt_4"}`+"\n"+
					`{"uri":"/v1/traces?access%255Ftoken=secret_1&%2563ode=oc_2"}`+"\n"+
					`{"uri":"/v1/traces?access_token=sec_part1\\nsec_part2"}`+"\n"+
					`level=warn uri="/v1/traces?access_token=sec_part1\\rsec_part2&api_key=ak_1\\tak_2" component=bq`+"\n"+
					`{"msg":"level=warn uri=\"/v1/traces?access%5Ftoken=secret_1&%63ode=oc_6&access%255Ftoken=secret_2#api%5Fkey=ak_2\" component=bq"}`+"\n",
				`level=warn uri="/v1/traces?access%5Ftoken=[REDACTED]&api%5Fkey=[REDACTED]&id%5Ftoken=[REDACTED]&refresh%5Ftoken=[REDACTED]&client%5Fsecret=[REDACTED]&%63ode=[REDACTED]&status%5Fcode=403&state=xyz" component=bq`+"\n"+
					`level=warn uri="/v1/traces?access%255Ftoken=[REDACTED]&%2563ode=[REDACTED]&status%255Fcode=403" component=bq`+"\n"+
					`{"uri":"/v1/traces?access%5Ftoken=[REDACTED]&api%5Fkey=[REDACTED]#refresh%5Ftoken=[REDACTED]"}`+"\n"+
					`{"uri":"/v1/traces?access%255Ftoken=[REDACTED]&%2563ode=[REDACTED]"}`+"\n"+
					`{"uri":"/v1/traces?access_token=[REDACTED]"}`+"\n"+
					`level=warn uri="/v1/traces?access_token=[REDACTED]&api_key=[REDACTED]" component=bq`+"\n"+
					`{"msg":"level=warn uri=\"/v1/traces?access%5Ftoken=[REDACTED]&%63ode=[REDACTED]&access%255Ftoken=[REDACTED]#api%5Fkey=[REDACTED]\" component=bq"}`,
			)
		})

		t.Run("smaller4_linear_backslash_run_in_url_query_scan", func(t *testing.T) {
			measure := func(n int) int64 {
				t.Helper()
				val := "/v1/traces?access_token=tok_val" + strings.Repeat(`\`, n) + `" /v1/next?api_key=ak_tail`
				var scanned atomic.Int64
				prevHook := testURLQueryParamScanBytesHook
				testURLQueryParamScanBytesHook = func(b int) {
					scanned.Add(int64(b))
				}
				defer func() {
					testURLQueryParamScanBytesHook = prevHook
				}()
				var spans []diagSpan
				appendSensitiveURLQueryParamSpans(val, 0, func(s, e int) {
					spans = append(spans, diagSpan{start: s, end: e, kind: diagSpanCred, repl: "[REDACTED]"})
				})
				got := applyDiagRedactionSpans(val, spans)
				if strings.Contains(got, "tok_val") || strings.Contains(got, "ak_tail") {
					t.Fatalf("backslash run (n=%d) leaked token/api_key", n)
				}
				if !strings.Contains(got, "access_token=[REDACTED]"+strings.Repeat(`\`, n)+`" /v1/next?api_key=[REDACTED]`) {
					t.Fatalf("backslash run (n=%d) corrupted backslash delimiter", n)
				}
				gotScanned := scanned.Load()
				if gotScanned <= 0 || gotScanned > int64(len(val)+16) {
					t.Fatalf("backslash run (n=%d) scanned %d bytes, want in (0, %d] (strict O(n))", n, gotScanned, len(val)+16)
				}
				return gotScanned
			}
			small := measure(2000)
			large := measure(40000)
			if large > small*22 {
				t.Fatalf("backslash run scaled super-linearly: small=%d large=%d (ratio=%.1fx)", small, large, float64(large)/float64(small))
			}
		})
	})

	t.Run("round9_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("finding1_token_validation_and_pin_lifecycle_veto_numeric_tokens", func(t *testing.T) {
			assertExactParity(
				t,
				"token_validation_and_pin_prompt_or_result_veto_numeric_tokens_while_prompt_usage_and_pin_count_preserved",
				"level=warn event=token_validation rate_limit_remaining=4 tokens=624831\n"+
					"event=pin_prompt tokens=348219\n"+
					"event=pin_accepted rate_limit_remaining=4 tokens=348219\n"+
					"event=pin_rejected rate_limit_remaining=4 tokens=348219\n"+
					"event=pin_denied rate_limit_remaining=4 tokens=348219\n"+
					"event=validate_token rate_limit_remaining=4 tokens=624831\n"+
					"event=token_validation_failed rate_limit_remaining=4 tokens=624831\n"+
					`level=warn msg="validating token" rate_limit_remaining=4 tokens=624831`+"\n"+
					"event=check_token rate_limit_remaining=4 tokens=624831\n"+
					`{"event":"token_validation","rate_limit_remaining":4,"msg":"tokens=624831"}`+"\n"+
					`{"event":"pin_prompt","msg":"tokens=348219"}`+"\n"+
					"event=prompt_usage rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=prompt_usage pin_count=4 tokens=1500\n",
				"level=warn event=token_validation rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"event=pin_prompt tokens=[REDACTED]\n"+
					"event=pin_accepted rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"event=pin_rejected rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"event=pin_denied rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"event=validate_token rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"event=token_validation_failed rate_limit_remaining=4 tokens=[REDACTED]\n"+
					`level=warn msg="validating token" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					"event=check_token rate_limit_remaining=4 tokens=[REDACTED]\n"+
					`{"event":"token_validation","rate_limit_remaining":4,"msg":"tokens=[REDACTED]"}`+"\n"+
					`{"event":"pin_prompt","msg":"tokens=[REDACTED]"}`+"\n"+
					"event=prompt_usage rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=prompt_usage pin_count=4 tokens=1500",
			)
		})

		t.Run("finding2_path_matrix_session_and_sso_ticket_params_in_retained_uris", func(t *testing.T) {
			assertExactParity(
				t,
				"matrix_jsessionid_and_sso_ticket_masked_while_non_uri_semicolon_prose_preserved",
				`level=warn authorization=denied response=403 uri="/orders;jsessionid=ReviewSession42" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/orders;jsessionid=ReviewSession42/items" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/app;jsession%5Fid=Sec7/profile" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/orders;a=1;jsessionid=ReviewSession42?ok=1" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/sso?ticket=ST-ReviewTicket42&state=ok" component=bq`+"\n"+
					`level=warn uri="/callback?access_token=abc/def/ghi&ok=1" component=bq`+"\n"+
					`{"authorization":"denied","response":403,"uri":"/orders;jsessionid=ReviewSession42"}`+"\n"+
					`{"authorization":"denied","response":403,"uri":"/orders;jsessionid=ReviewSession42/items?ticket=ST-1"}`+"\n"+
					`{"authorization":"denied","response":403,"uri":"/app;jsession%5Fid=Sec7"}`+"\n"+
					`{"authorization":"denied","response":403,"uri":"/sso?ticket=ST-ReviewTicket42"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/orders;jsessionid=ReviewSession42\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/orders;jsessionid=ReviewSession42/items\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/app;jsession%5Fid=Sec7/profile\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/sso?ticket=ST-ReviewTicket42\" component=bq"}`+"\n"+
					`level=info msg="foo;bar=1;code=503" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="/orders;jsessionid=[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/orders;jsessionid=[REDACTED]/items" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/app;jsession%5Fid=[REDACTED]/profile" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/orders;a=1;jsessionid=[REDACTED]?ok=1" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/sso?ticket=[REDACTED]&state=ok" component=bq`+"\n"+
					`level=warn uri="/callback?access_token=[REDACTED]&ok=1" component=bq`+"\n"+
					`{"authorization":"[REDACTED]","response":403,"uri":"/orders;jsessionid=[REDACTED]"}`+"\n"+
					`{"authorization":"[REDACTED]","response":403,"uri":"/orders;jsessionid=[REDACTED]/items?ticket=[REDACTED]"}`+"\n"+
					`{"authorization":"[REDACTED]","response":403,"uri":"/app;jsession%5Fid=[REDACTED]"}`+"\n"+
					`{"authorization":"[REDACTED]","response":403,"uri":"/sso?ticket=[REDACTED]"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/orders;jsessionid=[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/orders;jsessionid=[REDACTED]/items\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/app;jsession%5Fid=[REDACTED]/profile\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/sso?ticket=[REDACTED]\" component=bq"}`+"\n"+
					`level=info msg="foo;bar=1;code=503" component=bq`,
			)
		})

		t.Run("finding3_json_unicode_escaped_url_query_separators", func(t *testing.T) {
			assertExactParity(
				t,
				"unicode_escaped_ampersand_and_delimiters_handled_in_both_param_orders",
				`{"uri":"/callback?state=ok\u0026access_token=secret_123"}`+"\n"+
					`{"uri":"/callback?access_token=secret_123\u0026state=ok"}`+"\n"+
					`{"uri":"/callback?access_token=sec_part1\\u0026sec_part2"}`+"\n"+
					`{"uri":"/callback?state=ok\\\\\u0026access_token=secret_123"}`+"\n"+
					`{"uri":"/callback?access_token=secret_123\\\\\u0026state=ok"}`+"\n"+
					`{"uri":"/callback\u003faccess_token\u003dsecret_123\u0026state=ok"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/callback?state=ok\\u0026access_token=secret_123\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/callback?access_token=secret_123\\u0026state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/callback?access_token=sec_part1\\\\u0026sec_part2\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/callback?state=ok\\\\\\u0026access_token=secret_123\" component=bq"}`+"\n"+
					`level=warn uri="/callback?state=ok\u0026access_token=secret_123" component=bq`+"\n"+
					`level=warn uri="/callback?access_token=secret_123\u0026state=ok" component=bq`+"\n",
				`{"uri":"/callback?state=ok\u0026access_token=[REDACTED]"}`+"\n"+
					`{"uri":"/callback?access_token=[REDACTED]\u0026state=ok"}`+"\n"+
					`{"uri":"/callback?access_token=[REDACTED]"}`+"\n"+
					`{"uri":"/callback?state=ok\\\\\u0026access_token=[REDACTED]"}`+"\n"+
					`{"uri":"/callback?access_token=[REDACTED]\u0026state=ok"}`+"\n"+
					`{"uri":"/callback\u003faccess_token\u003d[REDACTED]\u0026state=ok"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/callback?state=ok\\u0026access_token=[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/callback?access_token=[REDACTED]\\u0026state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/callback?access_token=[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/callback?state=ok\\\\\\u0026access_token=[REDACTED]\" component=bq"}`+"\n"+
					`level=warn uri="/callback?state=ok\u0026access_token=[REDACTED]" component=bq`+"\n"+
					`level=warn uri="/callback?access_token=[REDACTED]\u0026state=ok" component=bq`,
			)
		})

		t.Run("smaller4_compact_json_array_after_x_api_key_preserved", func(t *testing.T) {
			assertExactParity(
				t,
				"compact_json_array_and_empty_array_preserved_while_raw_or_string_array_secrets_redacted",
				"X-Api-Key:\n[{\"healthy\":true}]\n"+
					"X-Api-Key:\n[]\n"+
					"X-Api-Key:\n[1,2,3]\n"+
					"X-Api-Key:\n[true,false]\n"+
					"X-Api-Key:\n[null]\n"+
					"X-Api-Key:\n[\n  {\"healthy\":true}\n]\n"+
					"X-Api-Key:\n[\n  \"my-custom-api-key-1234\"\n]\n"+
					"X-Api-Key:\n[\n  \"key_one\",\n  \"key_two\"\n]\n"+
					"X-Api-Key:\n[{\"client_secret\":\"s3cr3t\"}]\n"+
					"X-Api-Key:\n[\"sk_arr_secret_1\"]\n"+
					"X-Api-Key:\n[624831]\n"+
					"X-Api-Key:\n[s3cr3t_raw_token]\n",
				"X-Api-Key:\n[{\"healthy\":true}]\n"+
					"X-Api-Key:\n[]\n"+
					"X-Api-Key:\n[1,2,3]\n"+
					"X-Api-Key:\n[true,false]\n"+
					"X-Api-Key:\n[null]\n"+
					"X-Api-Key:\n[\n  {\"healthy\":true}\n]\n"+
					"X-Api-Key:\n[\n  \"[REDACTED]\"\n]\n"+
					"X-Api-Key:\n[\n  \"[REDACTED]\",\n  \"[REDACTED]\"\n]\n"+
					"X-Api-Key:\n[{\"client_secret\":\"[REDACTED]\"}]\n"+
					"X-Api-Key:\n[\"[REDACTED]\"]\n"+
					"X-Api-Key:\n[[REDACTED]]\n"+
					"X-Api-Key:\n[[REDACTED]]",
			)
		})

		t.Run("smaller5_postgres_5432_and_redis_6379_in_proxy_refusal_prose", func(t *testing.T) {
			assertExactParity(
				t,
				"standard_db_and_cache_service_ports_preserved_while_non_standard_or_unknown_hosts_redacted",
				"Authorization: Proxy connection refused by postgres:5432\n"+
					"Authorization: Proxy connection refused by redis:6379\n"+
					"Authorization: Proxy connection refused by localhost:4317 alice:5432\n"+
					"Authorization: Proxy connection refused by localhost:4317 postgres:12345\n"+
					"Authorization: Proxy connection refused by localhost:4317 redis:12345\n"+
					"Authorization: CustomAuth postgres:5432\n",
				"Authorization: Proxy connection refused by postgres:5432\n"+
					"Authorization: Proxy connection refused by redis:6379\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]",
			)
		})

		t.Run("smaller6_whitespace_ends_url_query_context_in_prose", func(t *testing.T) {
			assertExactParity(
				t,
				"question_mark_followed_by_space_does_not_redact_subsequent_code_field",
				`level=warn msg="Retry? code=503" component=bq`+"\n"+
					`{"msg":"Retry? code=503"}`+"\n"+
					`level=warn msg="Retry? uri=\"/oauth/callback?code=oauth_grant_123&state=xyz\"" component=bq`+"\n",
				`level=warn msg="Retry? code=503" component=bq`+"\n"+
					`{"msg":"Retry? code=503"}`+"\n"+
					`level=warn msg="Retry? uri=\"/oauth/callback?code=[REDACTED]&state=xyz\"" component=bq`,
			)
		})

		t.Run("smaller7_blank_line_after_authorization_redacts_known_scheme_and_preserves_http_request", func(t *testing.T) {
			assertExactParity(
				t,
				"authorization_blank_line_basic_redacted_in_direct_and_streaming_while_http_request_preserved",
				"Authorization:\n\nBasic cmVhZGVyOnNhbXBsZQ==\n"+
					"Authorization:\n\n  Basic cmVhZGVyOnNhbXBsZQ==\n"+
					"Proxy-Authorization:\n\nDigest username=\"alice\", response=\"deadbeef\"\n"+
					"Authorization:\n\nBearer secret_tok_1, Basic c2Vjb25kOnB3\n"+
					"Authorization:\n\nGET /v1/traces HTTP/1.1\n"+
					"Authorization:\n\n  GET /v1/traces HTTP/1.1\n"+
					"Proxy-Authorization:\n\nPOST /v1/logs HTTP/1.1\n",
				"Authorization:\n\n[REDACTED]\n"+
					"Authorization:\n\n  [REDACTED]\n"+
					"Proxy-Authorization:\n\n[REDACTED]\n"+
					"Authorization:\n\nBearer [REDACTED], [REDACTED]\n"+
					"Authorization:\n\nGET /v1/traces HTTP/1.1\n"+
					"Authorization:\n\n  GET /v1/traces HTTP/1.1\n"+
					"Proxy-Authorization:\n\nPOST /v1/logs HTTP/1.1",
			)
		})
	})

	t.Run("round10_review_regressions", func(t *testing.T) {
		t.Parallel()
		slackHost := strings.Join([]string{"hooks", "slack", "com"}, ".")
		slackSecretPath := strings.Join([]string{"", "services", "T00000000", "B00000000", strings.Repeat("X", 24)}, "/")
		slackURL := "https://" + slackHost + slackSecretPath
		slackURLEsc := strings.ReplaceAll(slackURL, "/", `\/`)
		slackPathEsc := strings.ReplaceAll(slackSecretPath, "/", `\/`)
		slackRedactedURL := "https://" + slackHost + "/services/[REDACTED]"
		slackRedactedURLEsc := strings.ReplaceAll(slackRedactedURL, "/", `\/`)

		discordHost := strings.Join([]string{"discord", "com"}, ".")
		discordLegacyHost := strings.Join([]string{"discordapp", "com"}, ".")
		discordPath := strings.Join([]string{"", "api", "webhooks", "123456789012345678", "AbCdEfGhIjKlMnOpQrStUvWxYz"}, "/")
		discordV10Path := strings.Join([]string{"", "api", "v10", "webhooks", "123456789012345678", "AbCdEfGhIjKlMnOpQrStUvWxYz"}, "/")
		discordV9Path := strings.Join([]string{"", "api", "v9", "webhooks", "123456789012345678", "AbCdEfGhIjKlMnOpQrStUvWxYz"}, "/")
		discordURL := "https://" + discordHost + discordPath
		discordV10URL := "https://" + discordHost + discordV10Path
		discordV10URLEsc := strings.ReplaceAll(discordV10URL, "/", `\/`)
		discordV9URL := "https://" + discordLegacyHost + discordV9Path

		teamsHost := strings.Join([]string{"contoso", "webhook", "office", "com"}, ".")
		teamsPath := strings.Join([]string{"", "webhookb2", "a1b2c3d4", "IncomingWebhook", "secret999"}, "/")
		teamsURL := "https://" + teamsHost + teamsPath
		teamsURLEsc := strings.ReplaceAll(teamsURL, "/", `\/`)

		pdHost := strings.Join([]string{"events", "pagerduty", "com"}, ".")
		pdPath := strings.Join([]string{"", "integration", "0123456789abcdef0123456789abcdef", "enqueue"}, "/")
		pdURL := "https://" + pdHost + pdPath
		pdURLEsc := strings.ReplaceAll(pdURL, "/", `\/`)
		pdURLDoubleEsc := strings.ReplaceAll(pdURL, "/", `\\/`)

		zapierHost := strings.Join([]string{"hooks", "zapier", "com"}, ".")
		zapierPath := strings.Join([]string{"", "hooks", "catch", "12345", "abcdef98765"}, "/")
		zapierURLEsc := strings.ReplaceAll("https://"+zapierHost+zapierPath, "/", `\/`)

		t.Run("finding1_webhook_urls_in_retained_uris_without_equals", func(t *testing.T) {
			assertExactParity(
				t,
				"slack_discord_teams_webhook_paths_masked_in_retained_uris_while_benign_urls_preserved",
				`level=warn authorization=denied response=403 uri="`+slackURL+`" component=bq`+"\n"+
					"level=warn authorization=denied response=403 uri="+slackURL+" component=bq\n"+
					`level=warn authorization=denied response=403 uri="`+discordURL+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="`+discordV10URL+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="`+discordV9URL+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="`+teamsURL+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="`+pdURL+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="`+slackSecretPath+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="`+discordPath+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="`+discordV10Path+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="`+teamsPath+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="`+zapierPath+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="`+pdPath+`" component=bq`+"\n"+
					`level=info authorization=denied response=403 uri="/services/health" component=bq`+"\n"+
					`{"level":"warn","authorization":"denied","response":403,"uri":"`+slackURL+`","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"`+discordURL+`","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"`+slackURLEsc+`","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"`+discordV10URLEsc+`","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"`+pdURLEsc+`","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"`+teamsURLEsc+`","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"`+zapierURLEsc+`","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"`+slackPathEsc+`","component":"bq"}`+"\n"+
					`{"level":"info","uri":"\/services\/health","component":"bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"`+slackURL+`\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"`+slackURLEsc+`\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"`+pdURLDoubleEsc+`\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"`+slackSecretPath+`\" component=bq"}`+"\n"+
					`level=info authorization=denied response=403 uri="https://auth.example.com/verify" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="`+slackRedactedURL+`" component=bq`+"\n"+
					"level=warn authorization=[REDACTED] response=403 uri="+slackRedactedURL+" component=bq\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://`+discordHost+`/api/webhooks/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://`+discordHost+`/api/v10/webhooks/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://`+discordLegacyHost+`/api/v9/webhooks/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://`+teamsHost+`/webhookb2/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://`+pdHost+`/integration/[REDACTED]/enqueue" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/services/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/api/webhooks/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/api/v10/webhooks/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/webhookb2/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/hooks/catch/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/integration/[REDACTED]/enqueue" component=bq`+"\n"+
					`level=info authorization=[REDACTED] response=403 uri="/services/health" component=bq`+"\n"+
					`{"level":"warn","authorization":"[REDACTED]","response":403,"uri":"`+slackRedactedURL+`","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"https://`+discordHost+`/api/webhooks/[REDACTED]","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"`+slackRedactedURLEsc+`","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"https:\/\/`+discordHost+`\/api\/v10\/webhooks\/[REDACTED]","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"https:\/\/`+pdHost+`\/integration\/[REDACTED]\/enqueue","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"https:\/\/`+teamsHost+`\/webhookb2\/[REDACTED]","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"https:\/\/`+zapierHost+`\/hooks\/catch\/[REDACTED]","component":"bq"}`+"\n"+
					`{"level":"warn","uri":"\/services\/[REDACTED]","component":"bq"}`+"\n"+
					`{"level":"info","uri":"\/services\/health","component":"bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"`+slackRedactedURL+`\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"`+slackRedactedURLEsc+`\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"https:\\/\\/`+pdHost+`\\/integration\\/[REDACTED]\\/enqueue\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/services/[REDACTED]\" component=bq"}`+"\n"+
					`level=info authorization=[REDACTED] response=403 uri="https://auth.example.com/verify" component=bq`,
			)
		})

		t.Run("finding2_samlart_influxdb_up_pair_and_credential_shaped_query_values", func(t *testing.T) {
			jwtTok := strings.Join([]string{"eyJhbGciOiJFUzI1NiJ9", "eyJzdWIiOiJ1c2VyIn0", "sig"}, ".")
			liveKey := strings.Join([]string{"sk", "live", "9988776655"}, "_")
			assertExactParity(
				t,
				"samlart_influxdb_up_pair_and_secret_shaped_unlisted_params_masked_while_pagination_p_preserved",
				`level=warn authorization=denied response=403 uri="/sso/acs?SAMLart=AAQAAMFbLinlXaCM%2BFIxiGnWDmtNRWjj333&state=ok" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/query?db=metrics&u=admin&p=InfluxPass99&q=SELECT" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/query?p=InfluxPass99&u=admin&db=metrics" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/query?u=admin;p=InfluxPass99" component=bq`+"\n"+
					`{"uri":"/query?u=admin\u0026p=InfluxPass99"}`+"\n"+
					`{"uri":"/sso/acs?SAMLart=AAQAAMFbLinlXaCM"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/query?u=admin&p=InfluxPass99\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/sso/acs?SAMLart=AAQAAMFbLinlXaCM\" component=bq"}`+"\n"+
					`level=warn uri="/cb?custom=`+jwtTok+`&x=`+liveKey+`&grant=a1b2c3d4e5f60718293a4b5c&state=ok&status_code=403&p=2" component=bq`+"\n"+
					`{"msg":"level=warn uri=\"/cb?custom=`+jwtTok+`&x=`+liveKey+`&p=2\" component=bq"}`+"\n"+
					`level=info uri="/search?q=otel&p=2&page=2&retry_count=3" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="/sso/acs?SAMLart=[REDACTED]&state=ok" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/query?db=metrics&u=admin&p=[REDACTED]&q=SELECT" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/query?p=[REDACTED]&u=admin&db=metrics" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/query?u=admin;p=[REDACTED]" component=bq`+"\n"+
					`{"uri":"/query?u=admin\u0026p=[REDACTED]"}`+"\n"+
					`{"uri":"/sso/acs?SAMLart=[REDACTED]"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/query?u=admin&p=[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/sso/acs?SAMLart=[REDACTED]\" component=bq"}`+"\n"+
					`level=warn uri="/cb?custom=[REDACTED]&x=[REDACTED]&grant=[REDACTED]&state=ok&status_code=403&p=2" component=bq`+"\n"+
					`{"msg":"level=warn uri=\"/cb?custom=[REDACTED]&x=[REDACTED]&p=2\" component=bq"}`+"\n"+
					`level=info uri="/search?q=otel&p=2&page=2&retry_count=3" component=bq`,
			)
		})

		t.Run("finding3_multi_word_pin_failure_phrases_veto_numeric_tokens", func(t *testing.T) {
			assertExactParity(
				t,
				"multi_word_pin_failure_phrases_override_rate_limit_while_prompt_usage_and_pin_count_behave_consistently",
				`level=warn msg="PIN is incorrect" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN was invalid" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN has expired" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN does not match" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN check failed" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN could not be verified" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="the PIN you entered is incorrect" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN provided is invalid" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="the PIN that you supplied is incorrect" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="did not match PIN" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="does not match the PIN" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="invalid user PIN" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="wrong 6-digit PIN" rate_limit_remaining=4 tokens=624831`+"\n"+
					`{"level":"warn","msg":"PIN is incorrect","rate_limit_remaining":4,"tokens_note":"tokens=624831"}`+"\n"+
					"level=info pin_count=4 tokens=1500\n"+
					"level=info event=prompt_usage pin_count=4 tokens=1500\n"+
					"event=prompt_usage rate_limit_remaining=4 tokens=1500\n",
				`level=warn msg="PIN is incorrect" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN was invalid" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN has expired" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN does not match" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN check failed" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN could not be verified" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="the PIN you entered is incorrect" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN provided is invalid" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="the PIN that you supplied is incorrect" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="did not match PIN" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="does not match the PIN" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="invalid user PIN" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="wrong 6-digit PIN" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`{"level":"warn","msg":"PIN is incorrect","rate_limit_remaining":4,"tokens_note":"tokens=624831"}`+"\n"+
					"level=info pin_count=4 tokens=[REDACTED]\n"+
					"level=info event=prompt_usage pin_count=4 tokens=1500\n"+
					"event=prompt_usage rate_limit_remaining=4 tokens=1500",
			)
		})

		t.Run("finding4_rfc3986_uri_punctuation_userinfo_paren_and_quoted_apostrophe", func(t *testing.T) {
			slackQuoteURL := "https://" + slackHost + strings.Join([]string{"", "services", "T00000000", "B00000000", `sec"Only42`}, "/")
			assertExactParity(
				t,
				"rfc3986_subdelims_paren_and_apostrophe_masked_without_leaking_tails_or_swallowing_outer_delims",
				"level=warn url=https://user:p)ss@host/path component=bq\n"+
					"level=warn msg=\"see (https://user:pass@host/path) and (https://user:p)ss@host)\" component=bq\n"+
					`level=warn uri="https://user:p'ss@host/path" component=bq`+"\n"+
					`level=warn uri="https://host/?password=sec'Only42" component=bq`+"\n"+
					`level=warn uri='https://host/?password=sec"Only42' component=bq`+"\n"+
					`level=warn uri='`+slackQuoteURL+`' component=bq`+"\n"+
					`{"uri":"https://host/?password=sec'Only42"}`+"\n"+
					`{"msg":"level=warn uri=\"https://host/?password=sec'Only42\" component=bq"}`+"\n"+
					`level=warn msg="failed on 'https://host/?password=sec' next=1" component=bq`+"\n",
				"level=warn url=https://user:[REDACTED]@host/path component=bq\n"+
					"level=warn msg=\"see (https://user:[REDACTED]@host/path) and (https://user:[REDACTED]@host)\" component=bq\n"+
					`level=warn uri="https://user:[REDACTED]@host/path" component=bq`+"\n"+
					`level=warn uri="https://host/?password=[REDACTED]" component=bq`+"\n"+
					`level=warn uri='https://host/?password=[REDACTED]' component=bq`+"\n"+
					`level=warn uri='`+slackRedactedURL+`' component=bq`+"\n"+
					`{"uri":"https://host/?password=[REDACTED]"}`+"\n"+
					`{"msg":"level=warn uri=\"https://host/?password=[REDACTED]\" component=bq"}`+"\n"+
					`level=warn msg="failed on 'https://host/?password=[REDACTED]' next=1" component=bq`,
			)
		})

		t.Run("smaller_a_direct_colon_trailing_logfmt_screens_jwt_and_secret_values", func(t *testing.T) {
			jwtTok := strings.Join([]string{"eyJhbGciOiJFUzI1NiJ9", "eyJzdWIiOiJ1c2VyIn0", "sig"}, ".")
			liveSecret := strings.Join([]string{"sk", "live", "secret", "12345"}, "_")
			assertExactParity(
				t,
				"direct_colon_trailing_logfmt_redacts_jwt_and_secret_values_while_preserving_benign_tags",
				"X-Api-Key: note="+jwtTok+"\n"+
					"X-Goog-Iap-Jwt-Assertion: note="+jwtTok+"\n"+
					`X-Api-Key: note="`+jwtTok+`"`+"\n"+
					"X-Api-Key: note="+liveSecret+"\n"+
					"X-Api-Key: note=sec123\n"+
					"X-Api-Key: custom_tag=foo note="+jwtTok+" component=bq\n"+
					"X-Api-Key: custom_tag=foo note=9f8e7d6c5b4a392817263544 component=bq\n"+
					`X-Api-Key: custom_tag="foo" note=`+jwtTok+" component=bq\n"+
					`X-Api-Key: custom_tag="foo bar" note="`+jwtTok+`" component=bq`+"\n"+
					"X-Goog-Iap-Jwt-Assertion:  component=bq\n"+
					"X-Api-Key:  duration_ms=18\n"+
					"X-Api-Key: custom_tag=foo component=bq\n"+
					`X-Api-Key: custom_tag="foo bar" component=bq`+"\n",
				"X-Api-Key: [REDACTED]\n"+
					"X-Goog-Iap-Jwt-Assertion: [REDACTED]\n"+
					"X-Api-Key: [REDACTED]\n"+
					"X-Api-Key: [REDACTED]\n"+
					"X-Api-Key: [REDACTED]\n"+
					"X-Api-Key: custom_tag=foo note=[REDACTED] component=bq\n"+
					"X-Api-Key: custom_tag=foo note=[REDACTED] component=bq\n"+
					`X-Api-Key: custom_tag="foo" note=[REDACTED] component=bq`+"\n"+
					`X-Api-Key: custom_tag="foo bar" note="[REDACTED]" component=bq`+"\n"+
					"X-Goog-Iap-Jwt-Assertion:  component=bq\n"+
					"X-Api-Key:  duration_ms=18\n"+
					"X-Api-Key: custom_tag=foo component=bq\n"+
					`X-Api-Key: custom_tag="foo bar" component=bq`,
			)
		})
	})

	t.Run("round11_review_regressions", func(t *testing.T) {
		t.Run("finding1_influx_up_pair_with_long_username", func(t *testing.T) {
			t.Parallel()
			longUser := "monitoring-service-prod-01"
			assertExactParity(
				t,
				"long_influx_username_still_sets_user_flag_and_redacts_password_in_both_orders",
				`level=warn authorization=denied response=403 uri="/query?u=`+longUser+`&p=InfluxPass99&q=SELECT" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/query?p=InfluxPass99&u=`+longUser+`&q=SELECT" component=bq`+"\n"+
					`{"uri":"/query?u=`+longUser+`\u0026p=InfluxPass99"}`+"\n"+
					`{"uri":"/query?p=InfluxPass99\u0026u=`+longUser+`"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/query?u=`+longUser+`&p=InfluxPass99\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/query?p=InfluxPass99&u=`+longUser+`\" component=bq"}`+"\n"+
					`level=warn uri="/query?u=[REDACTED]&p=InfluxPass99" component=bq`+"\n"+
					`{"msg":"level=warn uri=\"/query?u=[REDACTED]&p=InfluxPass99\" component=bq"}`+"\n"+
					`level=info uri="/search?q=otel&p=2&page=2" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="/query?u=[REDACTED]&p=[REDACTED]&q=SELECT" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/query?p=[REDACTED]&u=[REDACTED]&q=SELECT" component=bq`+"\n"+
					`{"uri":"/query?u=[REDACTED]\u0026p=[REDACTED]"}`+"\n"+
					`{"uri":"/query?p=[REDACTED]\u0026u=[REDACTED]"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/query?u=[REDACTED]&p=[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/query?p=[REDACTED]&u=[REDACTED]\" component=bq"}`+"\n"+
					`level=warn uri="/query?u=[REDACTED]&p=[REDACTED]" component=bq`+"\n"+
					`{"msg":"level=warn uri=\"/query?u=[REDACTED]&p=[REDACTED]\" component=bq"}`+"\n"+
					`level=info uri="/search?q=otel&p=2&page=2" component=bq`,
			)
		})

		t.Run("finding2_secret_key_as_basic_userinfo_username", func(t *testing.T) {
			t.Parallel()
			skKey := strings.Join([]string{"sk", "live", "998877665544332211"}, "_")
			rkKey := strings.Join([]string{"rk", "live", "abcdef1234567890"}, "_")
			ghPat := strings.Join([]string{"ghp", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"}, "_")
			tokKey := strings.Join([]string{"tok", "secret99887766"}, "_")
			hexKey := "0123456789abcdef0123456789abcdef"
			mixedKey := "mySecretKey1234"
			opaqueKey := "AbCdEfGh12345678"
			jwtTok := strings.Join([]string{"eyJhbGciOiJFUzI1NiJ9", "eyJzdWIiOiJ1c2VyIn0", "sig"}, ".")
			assertExactParity(
				t,
				"basic_userinfo_secret_usernames_masked_with_empty_password_or_no_colon_while_benign_users_preserved",
				`level=warn uri="https://`+skKey+`:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://`+rkKey+`:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://`+tokKey+`:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://`+mixedKey+`:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://MYAPIKEY:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://MYSECRETTOKEN1234@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://`+jwtTok+`:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://`+skKey+`@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://`+ghPat+`@github.com/org/repo.git" component=bq`+"\n"+
					`level=warn uri="https://`+hexKey+`@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://abcdef0123456789-fedcba9876543210@api.example.com/v1" component=bq`+"\n"+
					`level=warn uri="https://a1b2c3d4-e5f6-4789-abcd-ef0123456789@sentry.example.com/1" component=bq`+"\n"+
					`level=warn uri="https://k9m2p4x7q1w8z3n5r6t0@api.example.com/v1" component=bq`+"\n"+
					`level=warn uri="https://abcdefgh%2bijkl%3d@api.example.com/v1" component=bq`+"\n"+
					`level=warn uri="https://`+opaqueKey+`@api.example.com/v1/customers" component=bq`+"\n"+
					`{"uri":"https://`+rkKey+`:@api.example.com/v1/customers"}`+"\n"+
					`{"uri":"https:\/\/`+rkKey+`:@api.example.com\/v1\/customers"}`+"\n"+
					`{"msg":"level=warn uri=\"https://`+skKey+`:@api.example.com/v1/customers\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"https://`+ghPat+`@github.com/org/repo.git\" component=bq"}`+"\n"+
					"level=info uri=postgres://alice@localhost:5432/db component=bq\n"+
					"level=info uri=postgres://root:@localhost:5432/db component=bq\n"+
					"level=info uri=postgres://otel_collector:@localhost:5432/db component=bq\n"+
					"level=info uri=postgres://administrator:@localhost:5432/db component=bq\n"+
					"level=info uri=ssh://git@github.com/org/repo component=bq\n"+
					"level=info contact=alice@example.com component=bq\n",
				`level=warn uri="https://[REDACTED]:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]:@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]@github.com/org/repo.git" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]@api.example.com/v1/customers" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]@api.example.com/v1" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]@sentry.example.com/1" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]@api.example.com/v1" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]@api.example.com/v1" component=bq`+"\n"+
					`level=warn uri="https://[REDACTED]@api.example.com/v1/customers" component=bq`+"\n"+
					`{"uri":"https://[REDACTED]:@api.example.com/v1/customers"}`+"\n"+
					`{"uri":"https:\/\/[REDACTED]:@api.example.com\/v1\/customers"}`+"\n"+
					`{"msg":"level=warn uri=\"https://[REDACTED]:@api.example.com/v1/customers\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"https://[REDACTED]@github.com/org/repo.git\" component=bq"}`+"\n"+
					"level=info uri=postgres://alice@localhost:5432/db component=bq\n"+
					"level=info uri=postgres://root:@localhost:5432/db component=bq\n"+
					"level=info uri=postgres://otel_collector:@localhost:5432/db component=bq\n"+
					"level=info uri=postgres://administrator:@localhost:5432/db component=bq\n"+
					"level=info uri=ssh://git@github.com/org/repo component=bq\n"+
					"level=info contact=alice@example.com component=bq",
			)
		})

		t.Run("finding3_bracketed_form_query_parameters", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"bracketed_and_percent_encoded_bracket_form_params_redacted_while_benign_bracket_params_preserved",
				`level=warn authorization=denied response=403 uri="/login?user%5Bpassword%5D=SecretPass42&meta%5Bstatus_code%5D=403" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/login?user[password]=SecretPass42&filter[state]=ok" component=bq`+"\n"+
					`level=warn uri="/auth?auth%5Bclient_secret%5D=ClientSec99&oauth%5Bcode%5D=GrantCode77&session[jsessionid]=Sess42&saml[SAMLart]=Art99" component=bq`+"\n"+
					`level=warn uri="/cfg?creds[0][api_key]=KeyVal88&filter[user][pass]=UserPass55&error[error_code]=500&page[page_token]=next123" component=bq`+"\n"+
					`level=warn uri="/acct?password[current]=OldPass1&password[new]=NewPass2&password[confirmation]=NewPass2&password[min_length]=12&token[access]=AccTok1&token[refresh]=RefTok2&token[type]=bearer" component=bq`+"\n"+
					`level=warn uri="/query?influx[u]=admin&influx[p]=InfluxPass99&page[p]=2" component=bq`+"\n"+
					`level=warn uri="/query?influx[p]=InfluxPass99&influx[u]=admin&page[p]=2" component=bq`+"\n"+
					`{"uri":"/deep?organization%5Bsettings%5D%5Bintegrations%5D%5Boauth2_provider%5D%5Bcredentials%5D%5Bclient_secret%5D=Secret99&state=ok"}`+"\n"+
					`{"uri":"/login?user%5Bpassword%5D=SecretPass42&meta%5Bstatus_code%5D=403"}`+"\n"+
					`{"uri":"/login?user[password]=SecretPass42&credentials[0][api_key]=KeyVal88&error[error_code]=500"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?[password]=SecretPass42&state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/query?influx[u]=admin&influx[p]=InfluxPass99&page[p]=2\" component=bq"}`+"\n"+
					`{"msg":"[uri=/cb?q=a[1];code=503"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?user%5Bpassword%5D=SecretPass42&meta%5Bstatus_code%5D=403\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?user[name]=alice&user[password]=SecretPass42&credentials[0][api_key]=KeyVal88&auth[client_secret]=ClientSec99&filter[state]=ok\" component=bq"}`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="/login?user%5Bpassword%5D=[REDACTED]&meta%5Bstatus_code%5D=403" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/login?user[password]=[REDACTED]&filter[state]=ok" component=bq`+"\n"+
					`level=warn uri="/auth?auth%5Bclient_secret%5D=[REDACTED]&oauth%5Bcode%5D=[REDACTED]&session[jsessionid]=[REDACTED]&saml[SAMLart]=[REDACTED]" component=bq`+"\n"+
					`level=warn uri="/cfg?creds[0][api_key]=[REDACTED]&filter[user][pass]=[REDACTED]&error[error_code]=500&page[page_token]=next123" component=bq`+"\n"+
					`level=warn uri="/acct?password[current]=[REDACTED]&password[new]=[REDACTED]&password[confirmation]=[REDACTED]&password[min_length]=12&token[access]=[REDACTED]&token[refresh]=[REDACTED]&token[type]=bearer" component=bq`+"\n"+
					`level=warn uri="/query?influx[u]=admin&influx[p]=[REDACTED]&page[p]=2" component=bq`+"\n"+
					`level=warn uri="/query?influx[p]=[REDACTED]&influx[u]=admin&page[p]=2" component=bq`+"\n"+
					`{"uri":"/deep?organization%5Bsettings%5D%5Bintegrations%5D%5Boauth2_provider%5D%5Bcredentials%5D%5Bclient_secret%5D=[REDACTED]&state=ok"}`+"\n"+
					`{"uri":"/login?user%5Bpassword%5D=[REDACTED]&meta%5Bstatus_code%5D=403"}`+"\n"+
					`{"uri":"/login?user[password]=[REDACTED]&credentials[0][api_key]=[REDACTED]&error[error_code]=500"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?[password]=[REDACTED]&state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/query?influx[u]=admin&influx[p]=[REDACTED]&page[p]=2\" component=bq"}`+"\n"+
					`{"msg":"[uri=/cb?q=a[1];code=503"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?user%5Bpassword%5D=[REDACTED]&meta%5Bstatus_code%5D=403\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?user[name]=alice&user[password]=[REDACTED]&credentials[0][api_key]=[REDACTED]&auth[client_secret]=[REDACTED]&filter[state]=ok\" component=bq"}`,
			)
		})

		t.Run("finding4_question_mark_inside_query_password", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"question_mark_and_unicode_u003f_inside_query_password_masked_while_nested_redirect_and_matrix_params_work",
				`level=warn uri="/login?password=?abc123&state=ok" component=bq`+"\n"+
					`level=warn uri="/login?password=?a=b&state=ok" component=bq`+"\n"+
					`level=warn uri="/login?password=foo?bar&state=ok" component=bq`+"\n"+
					`level=warn uri="/login?password=foo/bar?baz&state=ok" component=bq`+"\n"+
					`level=warn uri="/query?u=admin&p=?Pass99&q=SELECT" component=bq`+"\n"+
					`level=warn uri="/login?redirect_uri=https://other.example/cb?access_token=secret123&state=ok" component=bq`+"\n"+
					`level=warn uri="/redirect?p=https://other.example/cb?access_token=secret123&state=ok" component=bq`+"\n"+
					`level=warn uri="/redirect?p=/oauth/callback?code=oauth_grant_123&state=ok" component=bq`+"\n"+
					`level=warn uri="/login?next=cb?password=SecretPass&state=ok" component=bq`+"\n"+
					`level=warn uri="/login?state=cb?access_token=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789" component=bq`+"\n"+
					`level=warn uri="/orders;jsessionid=ReviewSession42?access_token=secTok99&state=ok" component=bq`+"\n"+
					`{"uri":"/login?password=?abc123&state=ok"}`+"\n"+
					`{"uri":"/login?password=\u003fabc123\u0026state=ok"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=?abc123&state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=foo?bar&state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=\\u003fabc123\\u0026state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?redirect_uri=https://other.example/cb?access_token=secret123&state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/redirect?p=https://other.example/cb?access_token=secret123&state=ok\" component=bq"}`+"\n",
				`level=warn uri="/login?password=[REDACTED]&state=ok" component=bq`+"\n"+
					`level=warn uri="/login?password=[REDACTED]&state=ok" component=bq`+"\n"+
					`level=warn uri="/login?password=[REDACTED]&state=ok" component=bq`+"\n"+
					`level=warn uri="/login?password=[REDACTED]&state=ok" component=bq`+"\n"+
					`level=warn uri="/query?u=admin&p=[REDACTED]&q=SELECT" component=bq`+"\n"+
					`level=warn uri="/login?redirect_uri=https://other.example/cb?access_token=[REDACTED]&state=ok" component=bq`+"\n"+
					`level=warn uri="/redirect?p=https://other.example/cb?access_token=[REDACTED]&state=ok" component=bq`+"\n"+
					`level=warn uri="/redirect?p=/oauth/callback?code=[REDACTED]&state=ok" component=bq`+"\n"+
					`level=warn uri="/login?next=cb?password=[REDACTED]&state=ok" component=bq`+"\n"+
					`level=warn uri="/login?state=cb?access_token=[REDACTED]" component=bq`+"\n"+
					`level=warn uri="/orders;jsessionid=[REDACTED]?access_token=[REDACTED]&state=ok" component=bq`+"\n"+
					`{"uri":"/login?password=[REDACTED]&state=ok"}`+"\n"+
					`{"uri":"/login?password=[REDACTED]\u0026state=ok"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=[REDACTED]&state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=[REDACTED]&state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=[REDACTED]\\u0026state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?redirect_uri=https://other.example/cb?access_token=[REDACTED]&state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/redirect?p=https://other.example/cb?access_token=[REDACTED]&state=ok\" component=bq"}`,
			)
		})

		t.Run("finding5_pin_retry_and_lockout_phrases_veto_numeric_tokens", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"pin_retry_lockout_throttle_phrases_override_rate_limit_while_prompt_usage_stays_preserved",
				`level=warn msg="PIN retry limit exceeded" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN lockout" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN attempts exceeded" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="too many PIN retries" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN throttled" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN limit exceeded" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN count exceeded" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN rate limited" rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn event=pin_rate_limit rate_limit_remaining=4 tokens=624831`+"\n"+
					`level=warn msg="PIN temporarily blocked" rate_limit_remaining=4 tokens=624831`+"\n"+
					"level=info event=prompt_usage rate_limit_remaining=4 retry_count=2 tokens=1500\n"+
					"level=info event=prompt_usage pin_count=4 tokens=1500\n"+
					"level=info event=prompt_usage pin_count=4 rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=prompt_usage retry_count=2 pin_count=4 tokens=1500\n",
				`level=warn msg="PIN retry limit exceeded" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN lockout" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN attempts exceeded" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="too many PIN retries" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN throttled" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN limit exceeded" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN count exceeded" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN rate limited" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn event=pin_rate_limit rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN temporarily blocked" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					"level=info event=prompt_usage rate_limit_remaining=4 retry_count=2 tokens=1500\n"+
					"level=info event=prompt_usage pin_count=4 tokens=1500\n"+
					"level=info event=prompt_usage pin_count=4 rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=prompt_usage retry_count=2 pin_count=4 tokens=1500",
			)
		})

		t.Run("smaller_a_linear_webhook_scan_cursor", func(t *testing.T) {
			const numURLs = 1000
			var sb strings.Builder
			for i := range numURLs {
				if i > 0 {
					sb.WriteByte(' ')
				}
				sb.WriteString("https://example.com/a/b/c")
			}
			dense := sb.String()
			totalChecks := 0
			origHook := testWebhookCoverChecksHook
			testWebhookCoverChecksHook = func(n int) {
				totalChecks += n
			}
			defer func() { testWebhookCoverChecksHook = origHook }()

			appendSensitiveWebhookURLPathSpans(dense, 0, func(_, _ int) {}, 0)
			// With a monotonic cursor, covered-range checks scale O(numURLs)
			// rather than O(numURLs^2) (~500,000+ checks for 1000 URLs).
			if totalChecks <= 0 || totalChecks > numURLs*4 {
				t.Fatalf("expected linear webhook cover checks in (0, %d], got %d", numURLs*4, totalChecks)
			}
		})

		t.Run("smaller_b_json_exponent_number_array_after_empty_api_key", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				in   string
				want bool
			}{
				{in: "[1e-3,2e-3]", want: true},
				{in: "[1E+5, -2.5e-4, 0]", want: true},
				{in: "[0, -0, 0.125, -0e0, 1e-3, 2e-3]", want: true},
				{in: "[012345, 067890]", want: false},
				{in: "[0012e4, 0056e8]", want: false},
				{in: "[624831]", want: false},
				{in: "[1e, 2e+]", want: false},
				{in: "[1e-3abc, 2]", want: false},
				{in: "[1.e3, 2]", want: false},
			} {
				if got := isCompactJSONPrimitiveArray(tc.in); got != tc.want {
					t.Fatalf("isCompactJSONPrimitiveArray(%q) = %v, want %v", tc.in, got, tc.want)
				}
			}
			assertExactParity(
				t,
				"json_scientific_notation_arrays_preserved_after_empty_api_key_while_single_and_malformed_tokens_redacted",
				"X-Api-Key:\n[1e-3,2e-3]\n"+
					"X-Api-Key:\n[1E+5, -2.5e-4, 0]\n"+
					"X-Api-Key:\n[0, -0, 0.125, -0e0, 1e-3, 2e-3]\n"+
					"X-Api-Key:\n[012345, 067890]\n"+
					"X-Api-Key:\n[0012e4, 0056e8]\n"+
					"X-Api-Key:\n[624831]\n"+
					"X-Api-Key:\n[1e-3abc]\n",
				"X-Api-Key:\n[1e-3,2e-3]\n"+
					"X-Api-Key:\n[1E+5, -2.5e-4, 0]\n"+
					"X-Api-Key:\n[0, -0, 0.125, -0e0, 1e-3, 2e-3]\n"+
					"X-Api-Key:\n[[REDACTED]]\n"+
					"X-Api-Key:\n[[REDACTED]]\n"+
					"X-Api-Key:\n[[REDACTED]]\n"+
					"X-Api-Key:\n[[REDACTED]]",
			)
		})
	})

	t.Run("round12_review_regressions", func(t *testing.T) {
		t.Run("finding1_tokens_in_request_path_and_benign_webhook_status", func(t *testing.T) {
			t.Parallel()
			tgHost := strings.Join([]string{"api", "telegram", "org"}, ".")
			tgBotSeg := "bot" + strings.Join([]string{"123456789", "AAH" + "SyntheticTokenValue1234567890abc"}, ":")
			tgURL := "https://" + tgHost + "/" + tgBotSeg + "/getMe"
			tgOriginless := "/" + tgBotSeg + "/getMe"
			hcHost := strings.Join([]string{"hc-ping", "com"}, ".")
			hcUUID := strings.Join([]string{"a1b2c3d4", "e5f6", "4789", "abcd", "ef0123456789"}, "-")
			snitchHost := strings.Join([]string{"nosnch", "in"}, ".")
			cronHost := strings.Join([]string{"cronitor", "link"}, ".")
			buHost := strings.Join([]string{"betteruptime", "com"}, ".")
			jwtSeg := strings.Join([]string{"eyJhbGciOiJFUzI1NiJ9", "eyJzdWIiOiJ1c2VyIn0", "sig"}, ".")
			skSeg := strings.Join([]string{"sk", "live", "998877665544"}, "_")
			hexSeg := "0123456789abcdef0123456789abcdef"
			opaqueSeg := "AbCdEfGhIjKlMnOpQrStUvWx12"
			assertExactParity(
				t,
				"telegram_heartbeat_and_opaque_path_tokens_masked_while_rest_and_webhook_status_preserved",
				`level=warn authorization=denied response=403 uri="`+tgURL+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="`+tgOriginless+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://`+hcHost+`/`+hcUUID+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://`+hcHost+`/`+hcUUID+`/start" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://`+snitchHost+`/a1b2c3d4e5" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://`+cronHost+`/p/tok998877/mon1" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://`+buHost+`/api/v1/heartbeat/hbTok998877" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example.com/verify/`+jwtSeg+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example.com/magic/`+opaqueSeg+`/accept" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example.com/invite/AbCdEfGh12345678/accept" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example.com/invite/k9m2p4x7q1w8z3n5r6t0/accept" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example.com/magic/a1b2c3d4_e5f6g7h8_i9j0k1l2m3n4/accept" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example.com/projects/my-analytics-prod-01/status" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/api/v1/callback/`+hexSeg+`" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/api/v1/keys/`+skSeg+`" component=bq`+"\n"+
					`{"uri":"`+tgURL+`"}`+"\n"+
					`{"msg":"level=warn uri=\"`+tgURL+`\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"https://app.example.com/invite/AbCdEfGh12345678/accept\" component=bq"}`+"\n"+
					`{"level":"warn","status": 403,"uri":"https://app.example.com/invite/AbCdEfGh12345678/accept"}`+"\n"+
					`{"level":"warn","status_code":403,"uri":"https://app.example.com/invite/AbCdEfGh12345678/accept"}`+"\n"+
					`level=warn err="permission denied" uri="https://app.example.com/invite/AbCdEfGh12345678/accept" component=bq`+"\n"+
					`level=info status=200 uri="/v1/traces/`+hexSeg+`" component=bq`+"\n"+
					`level=info status=200 uri="/api/v1/users/`+hcUUID+`/profile" component=bq`+"\n"+
					`{"level":"info","status":200,"uri":"/v1/traces/`+hexSeg+`"}`+"\n"+
					`{"level":"info","status": 200,"uri":"/v1/traces/`+hexSeg+`"}`+"\n"+
					`level=info uri="https://example.com/api/webhooks/status" component=bq`+"\n"+
					`level=info uri="https://example.com/api/webhooks/health" component=bq`+"\n"+
					`level=info uri="/api/webhooks/status" component=bq`+"\n"+
					`level=info uri="/v1/traces" component=bq`+"\n"+
					`level=info uri="/api/v1/customers" component=bq`+"\n"+
					`level=info uri="/orders/12345/items" component=bq`+"\n"+
					`level=info uri="/services/health" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="https://`+tgHost+`/bot[REDACTED]/getMe" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/bot[REDACTED]/getMe" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://`+hcHost+`/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://`+hcHost+`/[REDACTED]/start" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://`+snitchHost+`/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://`+cronHost+`/p/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://`+buHost+`/api/v1/heartbeat/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example.com/verify/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example.com/magic/[REDACTED]/accept" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example.com/invite/[REDACTED]/accept" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example.com/invite/[REDACTED]/accept" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example.com/magic/[REDACTED]/accept" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example.com/projects/my-analytics-prod-01/status" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/api/v1/callback/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/api/v1/keys/[REDACTED]" component=bq`+"\n"+
					`{"uri":"https://`+tgHost+`/bot[REDACTED]/getMe"}`+"\n"+
					`{"msg":"level=warn uri=\"https://`+tgHost+`/bot[REDACTED]/getMe\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"https://app.example.com/invite/[REDACTED]/accept\" component=bq"}`+"\n"+
					`{"level":"warn","status": 403,"uri":"https://app.example.com/invite/[REDACTED]/accept"}`+"\n"+
					`{"level":"warn","status_code":403,"uri":"https://app.example.com/invite/[REDACTED]/accept"}`+"\n"+
					`level=warn err="permission denied" uri="https://app.example.com/invite/[REDACTED]/accept" component=bq`+"\n"+
					`level=info status=200 uri="/v1/traces/`+hexSeg+`" component=bq`+"\n"+
					`level=info status=200 uri="/api/v1/users/`+hcUUID+`/profile" component=bq`+"\n"+
					`{"level":"info","status":200,"uri":"/v1/traces/`+hexSeg+`"}`+"\n"+
					`{"level":"info","status": 200,"uri":"/v1/traces/`+hexSeg+`"}`+"\n"+
					`level=info uri="https://example.com/api/webhooks/status" component=bq`+"\n"+
					`level=info uri="https://example.com/api/webhooks/health" component=bq`+"\n"+
					`level=info uri="/api/webhooks/status" component=bq`+"\n"+
					`level=info uri="/v1/traces" component=bq`+"\n"+
					`level=info uri="/api/v1/customers" component=bq`+"\n"+
					`level=info uri="/orders/12345/items" component=bq`+"\n"+
					`level=info uri="/services/health" component=bq`,
			)
		})

		t.Run("finding2_postgresql_unix_socket_uris", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"postgresql_unix_socket_empty_host_and_percent_encoded_socket_passwords_masked",
				"level=warn uri=postgresql://reader:PgSocketPass1@/metrics?host=/var/run/postgresql component=bq\n"+
					"level=warn uri=postgresql://reader:PgSocketPass2@%2Fvar%2Frun%2Fpostgresql/metrics component=bq\n"+
					`{"uri":"postgresql://reader:PgSocketPass3@/metrics?host=/var/run/postgresql"}`+"\n"+
					`{"uri":"postgresql:\/\/reader:PgSocketPass4@\/metrics?host=\/var\/run\/postgresql"}`+"\n"+
					`{"uri":"postgresql://reader:PgSocketPass5@%2Fvar%2Frun%2Fpostgresql/metrics"}`+"\n"+
					`{"msg":"level=warn uri=\"postgresql://reader:PgSocketPass6@/metrics?host=/var/run/postgresql\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"postgresql://reader:PgSocketPass7@%2Fvar%2Frun%2Fpostgresql/metrics\" component=bq"}`+"\n"+
					`level=warn uri="postgresql://reader:PgSocketPass8@:5432/metrics?host=/var/run/postgresql" component=bq`+"\n"+
					`level=warn uri="postgresql://reader:PgSocketPass9@" component=bq`+"\n"+
					"level=warn uri=postgresql://reader:PgSocketPass10@ component=bq\n"+
					`level=warn uri="postgresql://reader:PgSocketPass11@$DB_HOST/metrics" component=bq`+"\n"+
					`level=warn uri="postgresql://reader:PgSocketPass12@${DB_HOST}:5432/metrics" component=bq`+"\n"+
					`level=warn uri="postgresql://reader:PgSocketPass13@_pg._tcp.local/metrics" component=bq`+"\n"+
					"level=info uri=postgresql://reader:@/metrics?host=/var/run/postgresql component=bq\n"+
					"level=info uri=postgresql://reader:@:5432/metrics?host=/var/run/postgresql component=bq\n"+
					`level=info uri="postgresql://reader:@$DB_HOST/metrics" component=bq`+"\n"+
					"level=info uri=postgresql://reader:@ component=bq\n",
				"level=warn uri=postgresql://reader:[REDACTED]@/metrics?host=/var/run/postgresql component=bq\n"+
					"level=warn uri=postgresql://reader:[REDACTED]@%2Fvar%2Frun%2Fpostgresql/metrics component=bq\n"+
					`{"uri":"postgresql://reader:[REDACTED]@/metrics?host=/var/run/postgresql"}`+"\n"+
					`{"uri":"postgresql:\/\/reader:[REDACTED]@\/metrics?host=\/var\/run\/postgresql"}`+"\n"+
					`{"uri":"postgresql://reader:[REDACTED]@%2Fvar%2Frun%2Fpostgresql/metrics"}`+"\n"+
					`{"msg":"level=warn uri=\"postgresql://reader:[REDACTED]@/metrics?host=/var/run/postgresql\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"postgresql://reader:[REDACTED]@%2Fvar%2Frun%2Fpostgresql/metrics\" component=bq"}`+"\n"+
					`level=warn uri="postgresql://reader:[REDACTED]@:5432/metrics?host=/var/run/postgresql" component=bq`+"\n"+
					`level=warn uri="postgresql://reader:[REDACTED]@"`+" component=bq\n"+
					"level=warn uri=postgresql://reader:[REDACTED]@ component=bq\n"+
					`level=warn uri="postgresql://reader:[REDACTED]@$DB_HOST/metrics" component=bq`+"\n"+
					`level=warn uri="postgresql://reader:[REDACTED]@${DB_HOST}:5432/metrics" component=bq`+"\n"+
					`level=warn uri="postgresql://reader:[REDACTED]@_pg._tcp.local/metrics" component=bq`+"\n"+
					"level=info uri=postgresql://reader:@/metrics?host=/var/run/postgresql component=bq\n"+
					"level=info uri=postgresql://reader:@:5432/metrics?host=/var/run/postgresql component=bq\n"+
					`level=info uri="postgresql://reader:@$DB_HOST/metrics" component=bq`+"\n"+
					"level=info uri=postgresql://reader:@ component=bq",
			)
		})

		t.Run("finding3_percent_encoded_login_redirect_tokens", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"percent_encoded_and_double_encoded_redirect_tokens_masked_while_benign_redirects_preserved",
				`level=warn uri="/accounts/login/?next=/cb%3Faccess_token%3DsecretTok99" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=/cb%3Faccess_token%3DsecretTok99%26state%3Dok" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=https%3A%2F%2Fapp.example.com%2Fcb%3Fcode%3Doauth_grant_123%26state%3Dok" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=/cb%253Faccess_token%253DdoubleEncTok99%2526state%253Dok" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=/cb%253Faccess_token%253DeyJhbGciOiJub25lIn0=%2526state%253Dok" component=bq`+"\n"+
					`level=warn redirect_uri="https%3A%2F%2Fapp.example.com%2Fcb%3Faccess_token%3DsecretTok99%26state%3Dok" component=bq`+"\n"+
					`level=warn redirect_uri="https://app.example.com/cb%23access_token=secretTok99" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=/cb%23access_token=secretTok99" component=bq`+"\n"+
					`level=warn uri="%2Fcb%3Faccess_token%3DsecretTok99%26state%3Dok" component=bq`+"\n"+
					`{"redirect_uri":"https%3A%2F%2Fapp.example.com%2Fcb%3Faccess_token%3DsecretTok99"}`+"\n"+
					`{"msg":"level=warn redirect_uri=\"https%3A%2F%2Fapp.example.com%2Fcb%3Faccess_token%3DsecretTok99\" component=bq"}`+"\n"+
					`{"uri":"/accounts/login/?next=/cb%3Faccess_token%3DsecretTok99%26state%3Dok"}`+"\n"+
					`{"msg":"level=warn uri=\"/accounts/login/?next=/cb%3Faccess_token%3DsecretTok99%26state%3Dok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/accounts/login/?state=/cb%3Fcode%3Doauth_grant_123%26page%3D2\" component=bq"}`+"\n"+
					`level=info uri="/accounts/login/?next=/dashboard" component=bq`+"\n"+
					`level=info uri="/accounts/login/?next=/cb%3Fpage%3D2%26sort%3Dasc" component=bq`+"\n"+
					`{"msg":"level=info uri=\"/accounts/login/?next=/cb%3Fpage%3D2\" component=bq"}`+"\n",
				`level=warn uri="/accounts/login/?next=/cb%3Faccess_token%3D[REDACTED]" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=/cb%3Faccess_token%3D[REDACTED]%26state%3Dok" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=https%3A%2F%2Fapp.example.com%2Fcb%3Fcode%3D[REDACTED]%26state%3Dok" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=/cb%253Faccess_token%253D[REDACTED]%2526state%253Dok" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=/cb%253Faccess_token%253D[REDACTED]%2526state%253Dok" component=bq`+"\n"+
					`level=warn redirect_uri="https%3A%2F%2Fapp.example.com%2Fcb%3Faccess_token%3D[REDACTED]%26state%3Dok" component=bq`+"\n"+
					`level=warn redirect_uri="https://app.example.com/cb%23access_token=[REDACTED]" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=/cb%23access_token=[REDACTED]" component=bq`+"\n"+
					`level=warn uri="%2Fcb%3Faccess_token%3D[REDACTED]%26state%3Dok" component=bq`+"\n"+
					`{"redirect_uri":"https%3A%2F%2Fapp.example.com%2Fcb%3Faccess_token%3D[REDACTED]"}`+"\n"+
					`{"msg":"level=warn redirect_uri=\"https%3A%2F%2Fapp.example.com%2Fcb%3Faccess_token%3D[REDACTED]\" component=bq"}`+"\n"+
					`{"uri":"/accounts/login/?next=/cb%3Faccess_token%3D[REDACTED]%26state%3Dok"}`+"\n"+
					`{"msg":"level=warn uri=\"/accounts/login/?next=/cb%3Faccess_token%3D[REDACTED]%26state%3Dok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/accounts/login/?state=/cb%3Fcode%3D[REDACTED]%26page%3D2\" component=bq"}`+"\n"+
					`level=info uri="/accounts/login/?next=/dashboard" component=bq`+"\n"+
					`level=info uri="/accounts/login/?next=/cb%3Fpage%3D2%26sort%3Dasc" component=bq`+"\n"+
					`{"msg":"level=info uri=\"/accounts/login/?next=/cb%3Fpage%3D2\" component=bq"}`,
			)
		})

		t.Run("smaller1_pin_comparison_failed_veto", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"pin_comparison_and_lookup_failed_veto_numeric_tokens_while_prompt_usage_preserved",
				`level=warn msg="PIN comparison failed" rate_limit_remaining=4 tokens=581203`+"\n"+
					`level=warn msg="PIN lookup failed" rate_limit_remaining=4 tokens=581203`+"\n"+
					"level=info event=prompt_usage rate_limit_remaining=4 tokens=1500\n",
				`level=warn msg="PIN comparison failed" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN lookup failed" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					"level=info event=prompt_usage rate_limit_remaining=4 tokens=1500",
			)
		})

		t.Run("smaller2_repeated_question_marks_linear_scan", func(t *testing.T) {
			// Check both an uppercase prefix ("A", catching strings.ToLower O(n^2)
			// allocations) and a lowercase prefix ("a", catching O(n^2) byte scans via
			// testURLQueryParamScanBytesHook inside hasHTTPURLPrefixFold).
			for _, lead := range []string{"A", "a"} {
				rawVal := "/login?password=" + lead + strings.Repeat("?", 4000) + "abc&state=ok"
				in := `level=warn uri="` + rawVal + `" component=bq`
				want := `level=warn uri="/login?password=[REDACTED]&state=ok" component=bq`
				scanned := 0
				origHook := testURLQueryParamScanBytesHook
				testURLQueryParamScanBytesHook = func(n int) {
					scanned += n
				}
				got := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(in+"\n", nil, nil), "\r\n")
				testURLQueryParamScanBytesHook = origHook
				if got != want {
					t.Fatalf("lead=%q: got %q, want %q", lead, got, want)
				}
				// Each '?' examines at most 12 prefix bytes + 1 loop byte = ~13n, well
				// below quadratic (~8,000,000 bytes for 4000 '?').
				if scanned <= 0 || scanned > len(in)*20 {
					t.Fatalf("lead=%q: expected linear scan bytes in (0, %d], got %d", lead, len(in)*20, scanned)
				}

				var minAllocBytes uint64 = math.MaxUint64
				var minMallocs uint64 = math.MaxUint64
				for range 3 {
					var mBefore, mAfter runtime.MemStats
					runtime.ReadMemStats(&mBefore)
					emitted := 0
					appendSensitiveURLQueryParamSpans(rawVal, 0, func(_, _ int) {
						emitted++
					})
					runtime.ReadMemStats(&mAfter)
					if emitted != 1 {
						t.Fatalf("lead=%q: expected 1 redacted span, got %d", lead, emitted)
					}
					allocBytes := mAfter.TotalAlloc - mBefore.TotalAlloc
					mallocs := mAfter.Mallocs - mBefore.Mallocs
					if allocBytes < minAllocBytes {
						minAllocBytes = allocBytes
					}
					if mallocs < minMallocs {
						minMallocs = mallocs
					}
				}
				t.Logf("repeated_question_marks(lead=%q, 4000): scanned=%d minAllocBytes=%d minMallocs=%d", lead, scanned, minAllocBytes, minMallocs)
				if minAllocBytes > 64*1024 || minMallocs > 100 {
					t.Fatalf("lead=%q: repeated '?' prefix check allocated quadratically: minAllocBytes=%d minMallocs=%d (limits: 65536 bytes, 100 mallocs)", lead, minAllocBytes, minMallocs)
				}
			}
		})

		t.Run("smaller3_component_api_server_preserved_while_real_api_key_redacted", func(t *testing.T) {
			t.Parallel()
			realAPIKey := strings.Join([]string{"api", "9f8e7d6c5b4a"}, "-")
			assertExactParity(
				t,
				"component_api_server_and_service_labels_preserved_while_opaque_api_tokens_redacted",
				`level=info uri="/metrics?component=api-server&service=api-gateway&app=api-proxy" component=bq`+"\n"+
					`level=info uri="/metrics?component=api-server-01&service=api-gateway-2" component=bq`+"\n"+
					`{"uri":"/metrics?component=api-server&service=api-gateway"}`+"\n"+
					`{"msg":"level=info uri=\"/metrics?component=api-server\" component=bq"}`+"\n"+
					`level=warn uri="/metrics?x=`+realAPIKey+`&component=api-server" component=bq`+"\n",
				`level=info uri="/metrics?component=api-server&service=api-gateway&app=api-proxy" component=bq`+"\n"+
					`level=info uri="/metrics?component=api-server-01&service=api-gateway-2" component=bq`+"\n"+
					`{"uri":"/metrics?component=api-server&service=api-gateway"}`+"\n"+
					`{"msg":"level=info uri=\"/metrics?component=api-server\" component=bq"}`+"\n"+
					`level=warn uri="/metrics?x=[REDACTED]&component=api-server" component=bq`,
			)
		})

		t.Run("smaller4_semicolon_in_password_and_slash_influx_p_parity", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"semicolon_inside_password_and_slash_prefixed_influx_p_have_exact_direct_and_streaming_parity",
				`level=warn uri="/login?password=blue;secret&lang=en" component=bq`+"\n"+
					`level=warn uri="/login?password=blue;secret;more&lang=en" component=bq`+"\n"+
					`level=warn uri="/login?password=abc;state=ok" component=bq`+"\n"+
					`{"uri":"/login?password=blue\u003bsecret\u0026lang=en"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=blue;secret&lang=en\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=abc;state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=[REDACTED];secret&lang=en\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=[REDACTED]?secret&lang=en\" component=bq"}`+"\n"+
					`level=warn uri="/login?password=[REDACTED];secret&lang=en" component=bq`+"\n"+
					`level=warn uri="/login?password=[REDACTED]?secret&lang=en" component=bq`+"\n"+
					`level=warn uri="/query?u=admin&p=/foo?bar&q=SELECT" component=bq`+"\n"+
					`level=warn uri="/query?p=/foo?bar&u=admin&q=SELECT" component=bq`+"\n"+
					`level=warn uri="/query?u=admin&p=/foo?bar=1&q=SELECT" component=bq`+"\n"+
					`{"msg":"level=warn uri=\"/query?u=admin&p=/foo?bar&q=SELECT\" component=bq"}`+"\n"+
					`level=warn uri="/redirect?p=/oauth/callback?code=oauth_grant_123&state=ok" component=bq`+"\n",
				`level=warn uri="/login?password=[REDACTED]&lang=en" component=bq`+"\n"+
					`level=warn uri="/login?password=[REDACTED]&lang=en" component=bq`+"\n"+
					`level=warn uri="/login?password=[REDACTED];state=ok" component=bq`+"\n"+
					`{"uri":"/login?password=[REDACTED]\u0026lang=en"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=[REDACTED]&lang=en\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=[REDACTED];state=ok\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=[REDACTED]&lang=en\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"/login?password=[REDACTED]&lang=en\" component=bq"}`+"\n"+
					`level=warn uri="/login?password=[REDACTED]&lang=en" component=bq`+"\n"+
					`level=warn uri="/login?password=[REDACTED]&lang=en" component=bq`+"\n"+
					`level=warn uri="/query?u=admin&p=[REDACTED]&q=SELECT" component=bq`+"\n"+
					`level=warn uri="/query?p=[REDACTED]&u=admin&q=SELECT" component=bq`+"\n"+
					`level=warn uri="/query?u=admin&p=[REDACTED]?bar=1&q=SELECT" component=bq`+"\n"+
					`{"msg":"level=warn uri=\"/query?u=admin&p=[REDACTED]&q=SELECT\" component=bq"}`+"\n"+
					`level=warn uri="/redirect?p=/oauth/callback?code=[REDACTED]&state=ok" component=bq`,
			)
		})

		t.Run("smaller5_same_line_x_api_key_json_container", func(t *testing.T) {
			t.Parallel()
			trailingKey := strings.Join([]string{"sk", "live", "trailing998877"}, "_")
			assertExactParity(
				t,
				"same_line_x_api_key_json_containers_preserved_while_nested_and_non_json_braced_secrets_redacted",
				`X-Api-Key: {"healthy":true}`+"\n"+
					`X-Api-Key: {"healthy":true} component=bq`+"\n"+
					`X-Api-Key: {"healthy":true} `+trailingKey+"\n"+
					`X-Api-Key: [{"healthy":true}]`+"\n"+
					`X-Api-Key: [{"healthy":true}, "my_second_elem_api_key_12345"]`+"\n"+
					`X-Api-Key: [["my_nested_elem_api_key_12345"]]`+"\n"+
					`X-Api-Key: {"value":"my_wrapped_api_key_12345"}`+"\n"+
					`{"msg":"X-Api-Key: {\"value\":\"my_wrapped_api_key_12345\"}","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: [{\"healthy\":true}, \"my_second_elem_api_key_12345\"]","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: [\"my_single_elem_api_key_12345\"]","component":"bq"}`+"\n"+
					"X-Api-Key: []\n"+
					"X-Api-Key: [1e-3,2e-3]\n"+
					`X-Api-Key: {"api_key":"secret_val_99"}`+"\n"+
					`X-Api-Key: [{"api_key":"secret_val_99"}]`+"\n"+
					`X-Api-Key: {"a":my_unquoted_secret_123`+"\n"+
					"X-Api-Key: {not_json_secret}\n"+
					`X-Api-Key: {"not_a_kv_secret"}`+"\n"+
					`{"msg":"X-Api-Key: {unclosed_secret","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: {\"healthy\":true}","component":"bq"}`+"\n",
				`X-Api-Key: {"healthy":true}`+"\n"+
					`X-Api-Key: {"healthy":true} component=bq`+"\n"+
					`X-Api-Key: {"healthy":true} [REDACTED]`+"\n"+
					`X-Api-Key: [{"healthy":true}]`+"\n"+
					`X-Api-Key: [{"healthy":true}, "[REDACTED]"]`+"\n"+
					`X-Api-Key: [["[REDACTED]"]]`+"\n"+
					`X-Api-Key: {"value":"[REDACTED]"}`+"\n"+
					`{"msg":"X-Api-Key: {\"value\":\"[REDACTED]\"}","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: [{\"healthy\":true}, \"[REDACTED]\"]","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: [\"[REDACTED]\"]","component":"bq"}`+"\n"+
					"X-Api-Key: []\n"+
					"X-Api-Key: [1e-3,2e-3]\n"+
					`X-Api-Key: {"api_key":"[REDACTED]"}`+"\n"+
					`X-Api-Key: [{"api_key":"[REDACTED]"}]`+"\n"+
					"X-Api-Key: [REDACTED]\n"+
					"X-Api-Key: [REDACTED]}\n"+
					"X-Api-Key: [REDACTED]}\n"+
					`{"msg":"X-Api-Key: [REDACTED]","component":"bq"}`+"\n"+
					`{"msg":"X-Api-Key: {\"healthy\":true}","component":"bq"}`,
			)
		})

		t.Run("smaller6_auth_status_401_403_scan_linear_time", func(t *testing.T) {
			const (
				nSmall = 500
				nLarge = 16000
			)
			for _, tok := range []string{"port:401 ", "port:403 "} {
				small := strings.Repeat(tok, nSmall) + `uri="/v1/traces/0123456789abcdef0123456789abcdef"`
				large := strings.Repeat(tok, nLarge) + `uri="/v1/traces/0123456789abcdef0123456789abcdef"`
				if hasLineAuthHTTPStatus401Or403(small) || hasLineAuthHTTPStatus401Or403(large) {
					t.Fatalf("unexpected auth status match for %q", tok)
				}
				// 32x input: O(N) scales ~1.0x/token vs O(N^2) ~32.0x/token.
				assertPairedLinearScaling(
					t,
					"hasLineAuthHTTPStatus401Or403("+strings.TrimSpace(tok)+")",
					nSmall,
					nLarge,
					func() int {
						if hasLineAuthHTTPStatus401Or403(small) {
							t.Fatalf("unexpected auth status match for %q", tok)
						}
						return 1
					},
					func() int {
						if hasLineAuthHTTPStatus401Or403(large) {
							t.Fatalf("unexpected auth status match for %q", tok)
						}
						return 1
					},
					4.0,
				)
				sanSmall := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(small+"\n", nil, nil), "\r\n")
				sanLarge := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(large+"\n", nil, nil), "\r\n")
				if sanSmall != small || sanLarge != large {
					t.Fatalf("expected benign %q line to remain preserved", tok)
				}
			}
		})
	})

	t.Run("round13_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("finding1_mongodb_and_ldap_dn_userinfo_commas", func(t *testing.T) {
			dn := "cn=collector,ou=services,dc=example,dc=org"
			assertExactParity(
				t,
				"mongodb_and_ldap_dn_commas_in_username_redact_password_while_preserving_passwordless_and_comma_logfmt",
				`level=warn uri="mongodb://`+dn+`:MongoPass1@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					`level=warn uri="mongodb+srv://`+dn+`:MongoPass2@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					`level=warn uri="ldap://`+dn+`:LdapPass3@ldap.test/dc=example" component=bq`+"\n"+
					`level=warn uri="ldaps://`+dn+`:LdapPass4@ldap.test:636/dc=example" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="mongodb://mail=svc@example.org,ou=services,dc=example,dc=org:MongoPass2@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="ldap://userPrincipalName=svc@example.org,ou=services,dc=example,dc=org:LdapPass3@ldap.test/dc=example" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="mongodb://emailAddress=svc@example.org,cn=collector,dc=example,dc=org:MongoPass4@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="postgresql://reader:MyPass,role=admin@db.test/metrics" component=bq`+"\n"+
					`{"uri":"postgresql://reader:MyPass,role=admin@db.test/metrics"}`+"\n"+
					`level=warn uri="mongodb://serialNumber=998877,cn=collector,dc=example:MongoPass5@db.test" component=bq`+"\n"+
					`level=warn uri="mongodb://commonName=collector,organizationalUnitName=services,organizationName=acme,countryName=US:MongoPass7@db.test" component=bq`+"\n"+
					`level=warn uri="mongodb://userid=collector,domainComponent=example:MongoPass8@db.test" component=bq`+"\n"+
					`level=warn uri="ldap://2.5.4.3=collector,2.5.4.11=services:LdapPass9@ldap.test" component=bq`+"\n"+
					`level=warn uri="ldap://cn=collector;ou=services;dc=example;dc=org:LdapPass10@ldap.test/dc=example" component=bq`+"\n"+
					`level=warn uri="ldap://cn=Collector\,Svc,ou=services,dc=example:LdapPass12@ldap.test/dc=example" component=bq`+"\n"+
					`{"uri":"ldap://cn=Collector\\,Svc,ou=services,dc=example,dc=org:LdapPass12b@ldap.test/dc=example"}`+"\n"+
					`{"msg":"level=warn uri=\"ldap://cn=Collector\\\\,Svc,ou=services,dc=example,dc=org:LdapPass12c@ldap.test/dc=example\" component=bq"}`+"\n"+
					"level=warn uri=mongodb://mail=svc@example.org,ou=services,dc=example:MongoPass13@db.test,next_field=ok component=bq\n"+
					"level=warn uri=mongodb://"+dn+":MongoPass5@db.test,next_field=ok component=bq\n"+
					`{"uri":"mongodb://`+dn+`:MongoPass6@db.test/?authMechanism=PLAIN"}`+"\n"+
					`{"msg":"level=warn uri=\"mongodb://`+dn+`:MongoPass7@db.test/?authMechanism=PLAIN\" component=bq"}`+"\n"+
					`level=info uri="mongodb://`+dn+`:@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					`level=info uri="mongodb://mail=svc@example.org,ou=services:@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					"level=warn uri=mongodb://user:PlainPass8@db.test,next_field=ok component=bq\n"+
					"postgres://example.com:5432,email=a:b@c.com\n"+
					`"postgres://example.com:5432,email=a:b@c.com"`+"\n"+
					`level=info msg="postgres://example.com:5432,email=a:b@c.com" component=bq`+"\n"+
					`{"level":"info","msg":"postgres://example.com:5432,email=a:b@c.com","component":"bq"}`+"\n",
				`level=warn uri="mongodb://`+dn+`:[REDACTED]@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					`level=warn uri="mongodb+srv://`+dn+`:[REDACTED]@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					`level=warn uri="ldap://`+dn+`:[REDACTED]@ldap.test/dc=example" component=bq`+"\n"+
					`level=warn uri="ldaps://`+dn+`:[REDACTED]@ldap.test:636/dc=example" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="mongodb://mail=svc@example.org,ou=services,dc=example,dc=org:[REDACTED]@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="ldap://userPrincipalName=svc@example.org,ou=services,dc=example,dc=org:[REDACTED]@ldap.test/dc=example" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="mongodb://emailAddress=svc@example.org,cn=collector,dc=example,dc=org:[REDACTED]@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="postgresql://reader:[REDACTED]@db.test/metrics" component=bq`+"\n"+
					`{"uri":"postgresql://reader:[REDACTED]@db.test/metrics"}`+"\n"+
					`level=warn uri="mongodb://serialNumber=998877,cn=collector,dc=example:[REDACTED]@db.test" component=bq`+"\n"+
					`level=warn uri="mongodb://commonName=collector,organizationalUnitName=services,organizationName=acme,countryName=US:[REDACTED]@db.test" component=bq`+"\n"+
					`level=warn uri="mongodb://userid=collector,domainComponent=example:[REDACTED]@db.test" component=bq`+"\n"+
					`level=warn uri="ldap://2.5.4.3=collector,2.5.4.11=services:[REDACTED]@ldap.test" component=bq`+"\n"+
					`level=warn uri="ldap://cn=collector;ou=services;dc=example;dc=org:[REDACTED]@ldap.test/dc=example" component=bq`+"\n"+
					`level=warn uri="ldap://cn=Collector\,Svc,ou=services,dc=example:[REDACTED]@ldap.test/dc=example" component=bq`+"\n"+
					`{"uri":"ldap://cn=Collector\\,Svc,ou=services,dc=example,dc=org:[REDACTED]@ldap.test/dc=example"}`+"\n"+
					`{"msg":"level=warn uri=\"ldap://cn=Collector\\\\,Svc,ou=services,dc=example,dc=org:[REDACTED]@ldap.test/dc=example\" component=bq"}`+"\n"+
					"level=warn uri=mongodb://mail=svc@example.org,ou=services,dc=example:[REDACTED]@db.test,next_field=ok component=bq\n"+
					"level=warn uri=mongodb://"+dn+":[REDACTED]@db.test,next_field=ok component=bq\n"+
					`{"uri":"mongodb://`+dn+`:[REDACTED]@db.test/?authMechanism=PLAIN"}`+"\n"+
					`{"msg":"level=warn uri=\"mongodb://`+dn+`:[REDACTED]@db.test/?authMechanism=PLAIN\" component=bq"}`+"\n"+
					`level=info uri="mongodb://`+dn+`:@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					`level=info uri="mongodb://mail=svc@example.org,ou=services:@db.test/?authMechanism=PLAIN" component=bq`+"\n"+
					"level=warn uri=mongodb://user:[REDACTED]@db.test,next_field=ok component=bq\n"+
					"postgres://example.com:5432,email=a:b@c.com\n"+
					`"postgres://example.com:5432,email=a:b@c.com"`+"\n"+
					`level=info msg="postgres://example.com:5432,email=a:b@c.com" component=bq`+"\n"+
					`{"level":"info","msg":"postgres://example.com:5432,email=a:b@c.com","component":"bq"}`,
			)
		})

		t.Run("finding2_password_reset_timestamp_plus_hex_path_tokens", func(t *testing.T) {
			resetTok := strings.Join([]string{"d0rz23", "657af33d83ec47ac25d1c3a2bcc5e968"}, "-")
			traceHex := "0123456789abcdef0123456789abcdef"
			userUUID := strings.Join([]string{"a1b2c3d4", "e5f6", "4789", "abcd", "ef0123456789"}, "-")
			assertExactParity(
				t,
				"django_reset_and_delimited_crypto_path_tokens_masked_while_200_traces_uuids_and_human_slugs_preserved",
				`level=info uri="/accounts/reset/MQ/`+resetTok+`/" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/reset/MQ/`+resetTok+`/" component=bq`+"\n"+
					`level=info uri="https://app.example.com/accounts/reset/MQ/`+resetTok+`/" component=bq`+"\n"+
					`level=info uri="https://app.example.com/password-reset/AbCdEfGh12345678" component=bq`+"\n"+
					`level=info uri="/accounts/password-reset/confirm/MQ/k9m2p4x7q1w8z3n5r6t0ab/" component=bq`+"\n"+
					`level=info uri="/accounts/reset/MQ/set-password/" component=bq`+"\n"+
					`level=info uri="/accounts/reset/done/" component=bq`+"\n"+
					`level=info uri="/p/`+resetTok+`" component=bq`+"\n"+
					`{"uri":"/accounts/reset/MQ/`+resetTok+`/"}`+"\n"+
					`{"msg":"level=info uri=\"/accounts/reset/MQ/`+resetTok+`/\" component=bq"}`+"\n"+
					`level=info status=200 uri="/v1/traces/`+traceHex+`" component=bq`+"\n"+
					`level=info status=200 uri="/api/v1/users/`+userUUID+`/profile" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example.com/projects/my-analytics-prod-01/us-central1-prod/status" component=bq`+"\n",
				`level=info uri="/accounts/reset/MQ/[REDACTED]/" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/reset/MQ/[REDACTED]/" component=bq`+"\n"+
					`level=info uri="https://app.example.com/accounts/reset/MQ/[REDACTED]/" component=bq`+"\n"+
					`level=info uri="https://app.example.com/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=info uri="/accounts/password-reset/confirm/MQ/[REDACTED]/" component=bq`+"\n"+
					`level=info uri="/accounts/reset/MQ/set-password/" component=bq`+"\n"+
					`level=info uri="/accounts/reset/done/" component=bq`+"\n"+
					`level=info uri="/p/[REDACTED]" component=bq`+"\n"+
					`{"uri":"/accounts/reset/MQ/[REDACTED]/"}`+"\n"+
					`{"msg":"level=info uri=\"/accounts/reset/MQ/[REDACTED]/\" component=bq"}`+"\n"+
					`level=info status=200 uri="/v1/traces/`+traceHex+`" component=bq`+"\n"+
					`level=info status=200 uri="/api/v1/users/`+userUUID+`/profile" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example.com/projects/my-analytics-prod-01/us-central1-prod/status" component=bq`,
			)
		})

		t.Run("finding3_percent_encoded_saml_response_and_assertion", func(t *testing.T) {
			samlVal := strings.Join([]string{"PHNhbWxwOlJlc3BvbnNl", "YWJjZGVm%2F123456%3D"}, "")
			samlNestedVal := strings.Join([]string{"PHNhbWxwOlJlc3BvbnNl", "YWJjZGVm%252F123456%253D"}, "")
			assertExactParity(
				t,
				"direct_and_percent_encoded_nested_saml_response_and_assertion_redacted_while_relay_state_preserved",
				`level=warn uri="/sso/acs?SAMLResponse=`+samlVal+`&RelayState=home" component=bq`+"\n"+
					`level=warn uri="/sso/acs?saml_assertion=`+samlVal+`&RelayState=home" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=/sso%3FSAMLResponse%3D`+samlNestedVal+`%26RelayState%3Dhome" component=bq`+"\n"+
					`{"uri":"/sso/acs?SAMLResponse=`+samlVal+`&RelayState=home"}`+"\n"+
					`{"uri":"/accounts/login/?next=/sso%3FSAMLResponse%3D`+samlNestedVal+`%26RelayState%3Dhome"}`+"\n"+
					`{"msg":"level=warn uri=\"/accounts/login/?next=/sso%3FSAMLResponse%3D`+samlNestedVal+`%26RelayState%3Dhome\" component=bq"}`+"\n"+
					`{"SAMLResponse":"PHNhbWxwOlJlc3BvbnNlYWJj","RelayState":"home"}`+"\n"+
					`level=warn SAMLResponse=PHNhbWxwOlJlc3BvbnNlYWJj RelayState=home component=bq`+"\n"+
					`level=warn uri="/sso/wsfed?wa=wsignin1.0&wresult=%3Ct%3ARequestSecurityTokenResponse%3Esecret%3C%2Ft%3ARequestSecurityTokenResponse%3E&wctx=home" component=bq`+"\n"+
					`{"wa":"wsignin1.0","wresult":"<t:RequestSecurityTokenResponse>secret</t:RequestSecurityTokenResponse>","wctx":"home"}`+"\n",
				`level=warn uri="/sso/acs?SAMLResponse=[REDACTED]&RelayState=home" component=bq`+"\n"+
					`level=warn uri="/sso/acs?saml_assertion=[REDACTED]&RelayState=home" component=bq`+"\n"+
					`level=warn uri="/accounts/login/?next=/sso%3FSAMLResponse%3D[REDACTED]%26RelayState%3Dhome" component=bq`+"\n"+
					`{"uri":"/sso/acs?SAMLResponse=[REDACTED]&RelayState=home"}`+"\n"+
					`{"uri":"/accounts/login/?next=/sso%3FSAMLResponse%3D[REDACTED]%26RelayState%3Dhome"}`+"\n"+
					`{"msg":"level=warn uri=\"/accounts/login/?next=/sso%3FSAMLResponse%3D[REDACTED]%26RelayState%3Dhome\" component=bq"}`+"\n"+
					`{"SAMLResponse":"[REDACTED]","RelayState":"home"}`+"\n"+
					`level=warn SAMLResponse=[REDACTED] RelayState=home component=bq`+"\n"+
					`level=warn uri="/sso/wsfed?wa=wsignin1.0&wresult=[REDACTED]&wctx=home" component=bq`+"\n"+
					`{"wa":"wsignin1.0","wresult":"[REDACTED]","wctx":"home"}`,
			)
		})

		t.Run("finding4_pin_error_compound_identifiers_veto_numeric_tokens", func(t *testing.T) {
			assertExactParity(
				t,
				"pin_error_and_compound_pin_failure_events_veto_rate_limit_while_spin_pinning_alpine_and_level_error_pin_count_preserved",
				"level=warn event=pin_error rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=pin-error rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=pin_failed rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=pin_invalid rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=pin_mismatch rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=pin_check_failed rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=invalid_pin rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=wrong_pin rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=bad_pin rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=token_error rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=token_failure rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=token_timeout rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=token_fault rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=pin_not_found rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=pin_unverified rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=pin_malformed rate_limit_remaining=4 tokens=726381\n"+
					"level=warn event=pin_unknown rate_limit_remaining=4 tokens=726381\n"+
					`{"level":"warn","event":"pin_error","rate_limit_remaining":4,"msg":"tokens=726381"}`+"\n"+
					"level=info event=prompt_usage rate_limit_remaining=4 tokens=1500\n"+
					"level=error event=prompt_usage rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=spin_error usage.tokens=10 rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=pinning_stats usage.tokens=10 rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=alpine_error usage.tokens=10 rate_limit_remaining=4 tokens=1500\n"+
					"level=error pin_count=4 event=prompt_usage tokens=1500\n",
				"level=warn event=pin_error rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=pin-error rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=pin_failed rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=pin_invalid rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=pin_mismatch rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=pin_check_failed rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=invalid_pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=wrong_pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=bad_pin rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=token_error rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=token_failure rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=token_timeout rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=token_fault rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=pin_not_found rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=pin_unverified rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=pin_malformed rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=warn event=pin_unknown rate_limit_remaining=4 tokens=[REDACTED]\n"+
					`{"level":"warn","event":"pin_error","rate_limit_remaining":4,"msg":"tokens=[REDACTED]"}`+"\n"+
					"level=info event=prompt_usage rate_limit_remaining=4 tokens=1500\n"+
					"level=error event=prompt_usage rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=spin_error usage.tokens=10 rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=pinning_stats usage.tokens=10 rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=alpine_error usage.tokens=10 rate_limit_remaining=4 tokens=1500\n"+
					"level=error pin_count=4 event=prompt_usage tokens=1500",
			)
		})
	})

}
