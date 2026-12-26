// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func TestCollectorIssue199DiagRedactionFollowUpsPart1(t *testing.T) {
	paritySteps := []int{0, 1, 3, 7, 64}
	assertParity := func(t *testing.T, name, line string, extraSecrets []string, forbidden, required []string, wantExact string) string {
		t.Helper()
		direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(line, extraSecrets, nil))
		if wantExact != "" && direct != wantExact {
			t.Fatalf("%s whole output = %q, want %q", name, direct, wantExact)
		}
		for _, bad := range forbidden {
			if strings.Contains(direct, bad) {
				t.Fatalf("%s whole output leaked %q:\n%s", name, bad, direct)
			}
		}
		for _, req := range required {
			if !strings.Contains(direct, req) {
				t.Fatalf("%s whole output missing %q:\n%s", name, req, direct)
			}
		}
		for _, step := range diagParityChunkSteps(len(line), paritySteps) {
			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, extraSecrets...)
			writeDiagBoundaryChunks(t, &buf, line, step)
			got := buf.String()
			if got != direct {
				t.Fatalf("%s chunk parity mismatch (step=%d):\ngot:\n%s\nwant:\n%s", name, step, got, direct)
			}
		}
		return direct
	}

	t.Run("1_incomplete_json_credential_object_snapshot_and_resume", func(t *testing.T) {
		t.Parallel()
		incomplete := `msg="credentials: open config: permission denied: default credentials failed" token_json={"k": "VALUE_FIXTURE"`
		wantSnapshot := `msg="credentials: open [REDACTED]: permission denied: default credentials failed" token_json=[REDACTED]`
		directSnap := sanitizeCollectorDiagnosticsWithExporterID(incomplete, nil, nil)
		if directSnap != wantSnapshot {
			t.Fatalf("direct snapshot = %q, want %q", directSnap, wantSnapshot)
		}
		for _, step := range diagParityChunkSteps(len(incomplete), paritySteps) {
			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			writeDiagBoundaryChunks(t, &buf, incomplete, step)
			snap := buf.String()
			if strings.Contains(snap, "VALUE_FIXTURE") || snap != wantSnapshot {
				t.Fatalf("snapshot(step=%d) = %q, want %q", step, snap, wantSnapshot)
			}
			if _, err := buf.Write([]byte("} component=bq\n")); err != nil {
				t.Fatalf("Write resume(step=%d): %v", step, err)
			}
			resumed := buf.String()
			wantResumed := `msg="credentials: open [REDACTED]: permission denied: default credentials failed" token_json=[REDACTED] component=bq`
			if resumed != wantResumed {
				t.Fatalf("resumed(step=%d) = %q, want %q", step, resumed, wantResumed)
			}
		}
		assertParity(
			t,
			"standalone_incomplete_token_json_then_closed",
			`level=info token_json={"k": "VALUE_FIXTURE"} component=bq`+"\n",
			nil,
			[]string{"VALUE_FIXTURE"},
			nil,
			`level=info token_json=[REDACTED] component=bq`,
		)
		assertParity(
			t,
			"incomplete_secret_array_snapshot",
			`level=error msg="credentials: open config: permission denied" secret=["a", "VALUE_ARR_199"`,
			nil,
			[]string{"VALUE_ARR_199"},
			nil,
			`level=error msg="credentials: open [REDACTED]: permission denied" secret=[REDACTED]`,
		)
	})

	t.Run("2_encoded_data_uri_and_auth_scheme_payloads", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			wantExact string
		}{
			{
				name:      "quoted_cred_error_then_keyed_data_uri",
				line:      `level=error msg="credentials: open /sec/k.json: permission denied" source=data:application/json;base64,eyJrIjoidjEifQ== component=bq` + "\n",
				forbidden: []string{"eyJrIjoidjEifQ", "/sec/k.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" source=[REDACTED] component=bq`,
			},
			{
				name:      "quoted_cred_error_then_bare_data_uri_and_auth",
				line:      `level=error msg="credentials: open /sec/k.json: permission denied", data:application/json;base64,eyJrIjoidjEifQ==, authorization=Basic dTpwdw== component=bq` + "\n",
				forbidden: []string{"eyJrIjoidjEifQ", "dTpwdw==", "dTpwdw", "/sec/k.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied", [REDACTED], authorization=[REDACTED] component=bq`,
			},
			{
				name:      "comma_prefixed_authorization_basic_base64_padding",
				line:      `msg="credentials: open /sec/k.json: permission denied", authorization=Basic dTpwdw== component=bq` + "\n",
				forbidden: []string{"dTpwdw==", "dTpwdw", "/sec/k.json"},
				wantExact: `msg="credentials: open [REDACTED]: permission denied", authorization=[REDACTED] component=bq`,
			},
			{
				name:      "standalone_authorization_basic_base64",
				line:      "level=info authorization=Basic dTpwdw== component=bq\n",
				forbidden: []string{"dTpwdw==", "dTpwdw"},
				wantExact: "level=info authorization=[REDACTED] component=bq",
			},
			{
				name:      "standalone_authorization_bearer_short_payload",
				line:      "level=info authorization=Bearer abcd component=bq\n",
				forbidden: []string{"abcd"},
				wantExact: "level=info authorization=[REDACTED] component=bq",
			},
			{
				name:      "standalone_authorization_aws4_params_preserves_component",
				line:      "level=info authorization=AWS4-HMAC-SHA256 Credential=AKIA1234/20261130/us/bq/aws4_request, SignedHeaders=host, Signature=deadbeef component=bq\n",
				forbidden: []string{"AKIA1234", "deadbeef"},
				wantExact: "level=info authorization=[REDACTED] component=bq",
			},
			{
				name:      "standalone_authorization_empty_scheme_before_component",
				line:      "level=info authorization=Basic component=bq\n",
				wantExact: "level=info authorization=[REDACTED] component=bq",
			},
			{
				name:      "data_uri_without_slash_base64_masked",
				line:      `level=error msg="credentials: open /sec/k.json: permission denied" source=data:;base64,eyJrIjoidjEifQ== component=bq` + "\n",
				forbidden: []string{"eyJrIjoidjEifQ", "/sec/k.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" source=[REDACTED] component=bq`,
			},
			{
				name:      "standalone_bare_token_and_auth_preserved_compound_redacted",
				line:      `level=info token=tok_standalone_ok auth=auth_standalone_ok access_token=at_199 component=bq` + "\n",
				forbidden: []string{"at_199"},
				wantExact: `level=info token=tok_standalone_ok auth=auth_standalone_ok access_token=[REDACTED] component=bq`,
			},
			{
				name:      "cred_context_bare_token_and_auth_redacted",
				line:      `level=error msg="credentials: open /sec/k.json: permission denied" token=tok_cred_199 auth=auth_cred_199 component=bq` + "\n",
				forbidden: []string{"tok_cred_199", "auth_cred_199", "/sec/k.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" token=[REDACTED] auth=[REDACTED] component=bq`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
			})
		}
	})

	t.Run("3_wrapped_permission_error_preserves_errno_and_wrapper", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			wantExact string
		}{
			{
				name:      "wrapped_reading_credentials_open_identity",
				line:      `msg="reading credentials file: open identity: permission denied: default credentials unavailable" component=bq` + "\n",
				forbidden: []string{"open identity"},
				wantExact: `msg="reading credentials file: open [REDACTED]: permission denied: default credentials unavailable" component=bq`,
			},
			{
				name:      "wrapped_credentials_open_config",
				line:      `level=error msg="credentials: open config: permission denied: default credentials failed" component=bq` + "\n",
				forbidden: []string{"open config"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied: default credentials failed" component=bq`,
			},
			{
				name:      "two_wrapped_os_ops_preserve_both_errnos",
				line:      `msg="credentials: open primary: no such file: open secondary: permission denied: exhausted" component=bq` + "\n",
				forbidden: []string{"primary", "secondary"},
				wantExact: `msg="credentials: open [REDACTED]: no such file: open [REDACTED]: permission denied: exhausted" component=bq`,
			},
			{
				name:      "wrapped_invalid_json_with_unsafe_struct_path_stays_redacted",
				line:      "reading credentials file: /etc/sa.json: invalid JSON: cannot unmarshal string into Go struct field my_secret.json\n",
				forbidden: []string{"/etc/sa.json", "my_secret.json"},
				wantExact: "reading credentials file: [REDACTED]",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
			})
		}
	})

	t.Run("4_extensionless_status_word_operands_after_path_op", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			wantExact string
		}{
			{
				name:      "open_status_permission_denied",
				line:      `level=error msg="credentials: open status: permission denied" component=bq` + "\n",
				forbidden: []string{"open status"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" component=bq`,
			},
			{
				name:      "open_empty_permission_denied_wrapped",
				line:      `level=error msg="reading credentials file: open empty: permission denied: default credentials unavailable" component=bq` + "\n",
				forbidden: []string{"open empty"},
				wantExact: `level=error msg="reading credentials file: open [REDACTED]: permission denied: default credentials unavailable" component=bq`,
			},
			{
				name:      "stat_required_no_such_file",
				line:      `level=error msg="credentials: stat required: no such file" component=bq` + "\n",
				forbidden: []string{"stat required"},
				wantExact: `level=error msg="credentials: stat [REDACTED]: no such file" component=bq`,
			},
			{
				name:      "prose_status_label_without_path_op_preserved",
				line:      `level=error msg="credentials: status: permission denied" component=bq` + "\n",
				wantExact: `level=error msg="credentials: status: permission denied" component=bq`,
			},
			{
				name:      "prose_action_prefix_before_errno_preserved",
				line:      `level=error msg="credentials: open failed to load: permission denied" component=bq` + "\n",
				wantExact: `level=error msg="credentials: open failed to load: permission denied" component=bq`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
			})
		}
	})

	t.Run("5_legitimate_loggers_preserved_and_standalone_backup_loggers_redacted", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			wantExact string
		}{
			{
				name:      "kafka_connect_json_converter_cred_context_preserved",
				line:      `level=error msg="credentials: open /sec/k.json: permission denied" logger=org.apache.kafka.connect.json.JsonConverter component=bq` + "\n",
				forbidden: []string{"/sec/k.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=org.apache.kafka.connect.json.JsonConverter component=bq`,
			},
			{
				name:      "versioned_bigquery_v2_and_v1beta1_cred_context_preserved",
				line:      `level=error msg="credentials: open /sec/k.json: permission denied" logger=google.cloud.bigquery.v2 component=bq` + "\n" + `level=error msg="credentials: open /sec/k2.json: permission denied" logger=google.cloud.bigquery.storage.v1beta1 component=bq` + "\n",
				forbidden: []string{"/sec/k.json", "/sec/k2.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=google.cloud.bigquery.v2 component=bq` + "\n" + `level=error msg="credentials: open [REDACTED]: permission denied" logger=google.cloud.bigquery.storage.v1beta1 component=bq`,
			},
			{
				name:      "standalone_service_account_bak_and_tmp_redacted",
				line:      `level=info logger=service-account.bak component=bq` + "\n" + `level=info logger="service-account.tmp" component=bq` + "\n" + `level=info logger=collector.bq.bak_1 component=bq` + "\n",
				forbidden: []string{"service-account.bak", "service-account.tmp", "collector.bq.bak_1"},
				wantExact: `level=info logger=[REDACTED] component=bq` + "\n" + `level=info logger="[REDACTED]" component=bq` + "\n" + `level=info logger=[REDACTED] component=bq`,
			},
			{
				name:      "standalone_versioned_logger_and_auth_pkg_preserved",
				line:      `level=info logger=org.apache.kafka.connect.json.JsonConverter component=bq` + "\n" + `level=info logger=google.cloud.bigquery.v2 component=bq` + "\n" + `level=info logger=otel.auth.handler component=bq` + "\n",
				wantExact: `level=info logger=org.apache.kafka.connect.json.JsonConverter component=bq` + "\n" + `level=info logger=google.cloud.bigquery.v2 component=bq` + "\n" + `level=info logger=otel.auth.handler component=bq`,
			},
			{
				name:      "app_yaml_v1_and_json_log_backup_still_redacted",
				line:      `level=error msg="credentials: open /sec/k.json: permission denied" logger=app.yaml.v1 component=bq` + "\n" + `level=info logger=service-account.json.log component=bq` + "\n",
				forbidden: []string{"/sec/k.json", "app.yaml.v1", "service-account.json.log"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq` + "\n" + `level=info logger=[REDACTED] component=bq`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
			})
		}
	})

	t.Run("6_unquoted_records_preserve_collector_component_ids", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			wantExact string
		}{
			{
				name:      "unquoted_credentials_file_preserves_bigquery_prod",
				line:      "credentials_file=sample.json component=bigquery/prod\n",
				forbidden: []string{"sample.json"},
				wantExact: "credentials_file=[REDACTED] component=bigquery/prod",
			},
			{
				name:      "cred_error_preserves_collector_component_ids",
				line:      `level=error msg="credentials: open /sec/k.json: permission denied" component=bigquery/prod exporter=otlp/grpc receiver=otlp/1 processor=batch/default pipeline=traces/prod` + "\n",
				forbidden: []string{"/sec/k.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" component=bigquery/prod exporter=otlp/grpc receiver=otlp/1 processor=batch/default pipeline=traces/prod`,
			},
			{
				name:      "unsafe_component_paths_remain_redacted",
				line:      `msg="credentials: open some_file: permission denied" component=secret_dir/sa.json` + "\n" + `msg="credentials: open some_file: permission denied" component=bigquery/sa.json` + "\n" + `msg="credentials: open some_file: permission denied" component=secret_dir/prod` + "\n" + `msg="credentials: open some_file: permission denied" extra=bigquery/prod` + "\n",
				forbidden: []string{"some_file", "secret_dir", "sa.json", "extra=bigquery/prod", "component=secret_dir/prod"},
				wantExact: `msg="credentials: open [REDACTED]: permission denied" component=[REDACTED]` + "\n" + `msg="credentials: open [REDACTED]: permission denied" component=[REDACTED]` + "\n" + `msg="credentials: open [REDACTED]: permission denied" component=[REDACTED]` + "\n" + `msg="credentials: open [REDACTED]: permission denied" extra=[REDACTED]`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
			})
		}
	})

	t.Run("7_json_credential_fields_and_iap_assertion_headers", func(t *testing.T) {
		t.Parallel()
		overlongPad := strings.Repeat(" ", 262144)
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			required  []string
			wantExact string
		}{
			{
				name:      "json_password_and_iap_assertion_and_benign_keys",
				line:      `{"level":"error","component":"bigquery/prod","status":"ok","password":"pw_json_199","X-Goog-Iap-Jwt-Assertion":"eyJ_iap_199","api_key":"ak_json_199","prompt_tokens":"15"}` + "\n",
				forbidden: []string{"pw_json_199", "eyJ_iap_199", "ak_json_199"},
				wantExact: `{"level":"error","component":"bigquery/prod","status":"ok","password":"[REDACTED]","X-Goog-Iap-Jwt-Assertion":"[REDACTED]","api_key":"[REDACTED]","prompt_tokens":"15"}`,
			},
			{
				name:      "json_http_header_array_iap_assertion_redacted",
				line:      `{"headers":{"X-Goog-Iap-Jwt-Assertion":["eyJ_arr_1","eyJ_arr_2"],"X-API-Key":["ak_arr_1"]},"component":"bq"}` + "\n",
				forbidden: []string{"eyJ_arr_1", "eyJ_arr_2", "ak_arr_1"},
				wantExact: `{"headers":{"X-Goog-Iap-Jwt-Assertion":["[REDACTED]","[REDACTED]"],"X-API-Key":["[REDACTED]"]},"component":"bq"}`,
			},
			{
				name:      "escaped_json_in_logfmt_and_json_envelope",
				line:      `{"log":"{\"password\":\"pw_esc_199\",\"X-Goog-Iap-Jwt-Assertion\":\"eyJ_esc_199\"}"}` + "\n" + `msg="{\"http.request.header.x-goog-iap-jwt-assertion[0]\":\"eyJ_logfmt_199\"}" component=bq` + "\n",
				forbidden: []string{"pw_esc_199", "eyJ_esc_199", "eyJ_logfmt_199"},
				wantExact: `{"log":"{\"password\":\"[REDACTED]\",\"X-Goog-Iap-Jwt-Assertion\":\"[REDACTED]\"}"}` + "\n" + `msg="{\"http.request.header.x-goog-iap-jwt-assertion[0]\":\"[REDACTED]\"}" component=bq`,
			},
			{
				name:      "unclosed_multiline_json_password_redacted",
				line:      `{"password":"pw_line1` + "\n" + `pw_line2"}` + "\n" + `level=info component=bq` + "\n",
				forbidden: []string{"pw_line1", "pw_line2"},
				wantExact: `{"password":"[REDACTED]"}` + "\n" + `level=info component=bq`,
			},
			{
				name:      "authorization_json_bearer_contract_preserved",
				line:      `{"Authorization":"Bearer ab\\n"}` + "\n",
				forbidden: []string{"ab"},
				wantExact: `{"Authorization":"Bearer [REDACTED]\\n"}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.required, tc.wantExact)
			})
		}

		for _, ovCase := range []struct {
			name    string
			payload string
		}{
			{
				name:    "overlong_json_password",
				payload: overlongPad + `"password":"` + overlongPad + "\nOVERLONG_PW_LEAK\"\nafter_ok\n",
			},
			{
				name:    "overlong_json_http_header_iap_assertion_indexed",
				payload: overlongPad + `"http.request.header.x-goog-iap-jwt-assertion[0]":"` + overlongPad + "\nOVERLONG_IAP_LEAK\"\nafter_ok\n",
			},
		} {
			t.Run(ovCase.name, func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, ovCase.payload, 7)
				got := buf.String()
				if strings.Contains(got, "OVERLONG_") || !strings.Contains(got, "after_ok") {
					t.Fatalf("%s unexpected output:\n%s", ovCase.name, got)
				}
			})
		}
	})

	t.Run("8_tail_cache_trim_bytes_scanned_non_empty_no_padding", func(t *testing.T) {
		t.Parallel()
		const fieldCount = 64
		field := `f=\"hello\" `
		body := strings.TrimRight(strings.Repeat(field, fieldCount), " ")
		raw := body + "\n\n" + body + "  "

		cache := logfmtTailLineCache{lineStart: -1, invalidAtAbs: -1}
		for i := 0; i < fieldCount; i++ {
			sliceStart := i * len(field)
			bareRel, _ := findEscapedQuoteOuterCloseWithTailCache(raw, 0, len(body), sliceStart, false, false, &cache)
			if bareRel >= 0 {
				t.Fatalf("field %d unexpectedly matched outer close at %d", i, bareRel)
			}
		}
		if cache.trimScans != 1 || cache.trimBytesScanned != 1 {
			t.Fatalf("no-padding line scanned trimScans=%d trimBytesScanned=%d, want 1 and 1", cache.trimScans, cache.trimBytesScanned)
		}
		emptyStart := len(body) + 1
		_, _ = findEscapedQuoteOuterCloseWithTailCache(raw, emptyStart, emptyStart, emptyStart, false, false, &cache)
		if cache.trimScans != 2 || cache.trimBytesScanned != 1 {
			t.Fatalf("empty line scanned trimScans=%d trimBytesScanned=%d, want 2 and 1", cache.trimScans, cache.trimBytesScanned)
		}
		paddedStart := emptyStart + 1
		_, _ = findEscapedQuoteOuterCloseWithTailCache(raw, paddedStart, len(raw), paddedStart, false, false, &cache)
		if cache.trimScans != 3 || cache.trimBytesScanned != 3 {
			t.Fatalf("2-space line scanned trimScans=%d trimBytesScanned=%d, want 3 and 3", cache.trimScans, cache.trimBytesScanned)
		}
	})

	t.Run("9_password_open_covering_span_linear_time_probe", func(t *testing.T) {
		smallLine := `msg="credentials: open /sec/k.json: permission denied" ` + strings.Repeat("password=open ", 250) + "component=bq\n"
		wantSmall := `msg="credentials: open [REDACTED]: permission denied" ` + strings.Repeat("password=[REDACTED] ", 250) + "component=bq"
		gotSmall := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(smallLine, nil, nil))
		if gotSmall != wantSmall {
			t.Fatalf("small password=open mismatch: got len=%d want len=%d", len(gotSmall), len(wantSmall))
		}

		// Direct coveringSortedSpanAt probe: compare 8x4,000 vs 1x32,000 sequential lookups
		// (equal total calls = 32,000). Linear scanning runs in ~1.0x ratio; resetting *idx = 0
		// turns this into 64M vs 512M loop iterations (~8x ratio) and fails deterministically.
		buildSpans := func(n int) []diagSpan {
			spans := make([]diagSpan, n)
			for i := range n {
				spans[i] = diagSpan{start: i * 10, end: i*10 + 5, kind: diagSpanCred, repl: "[REDACTED]"}
			}
			return spans
		}
		spans4k := buildSpans(4000)
		spans32k := buildSpans(32000)
		benchDirect := func(fn func() int) time.Duration {
			_ = fn()
			best := time.Duration(1<<62 - 1)
			for range 3 {
				start := time.Now()
				hits := fn()
				dur := time.Since(start)
				if hits != 32000 {
					t.Fatalf("unexpected covering span hits: got %d want 32000", hits)
				}
				if dur < best {
					best = dur
				}
			}
			return best
		}
		durCovSmall := benchDirect(func() int {
			hits := 0
			for range 8 {
				idx := 0
				for i := range 4000 {
					if _, ok := coveringSortedSpanAt(spans4k, &idx, i*10+2); ok {
						hits++
					}
				}
			}
			return hits
		})
		durCovLarge := benchDirect(func() int {
			hits := 0
			idx := 0
			for i := range 32000 {
				if _, ok := coveringSortedSpanAt(spans32k, &idx, i*10+2); ok {
					hits++
				}
			}
			return hits
		})
		t.Logf("coveringSortedSpanAt direct scaling (32k calls): 8x4k=%v 1x32k=%v", durCovSmall, durCovLarge)
		maxCovLinear := max(5*time.Millisecond, 3*durCovSmall)
		if durCovLarge > maxCovLinear || durCovLarge > time.Second {
			t.Fatalf("coveringSortedSpanAt direct probe exceeded linear bound: 8x4k=%v 1x32k=%v (max=%v)", durCovSmall, durCovLarge, maxCovLinear)
		}

		// End-to-end password=open scaling: use a wide 64x scale spread (1,000 vs 64,000)
		// in non-race mode with equal-work interleaved paired trials (smallReps*nSmall == nLarge)
		// so coarse OS timers (e.g. Windows) cannot quantize durSmall to 0s, while a
		// quadratic cursor-reset regression still exceeds the per-field bound.
		nSmall := 1000
		nLarge := 64000
		trials := 3
		maxPerFieldRatio := 4.0
		if raceDetectorEnabled {
			nSmall = 2000
			nLarge = 16000
			trials = 2
			maxPerFieldRatio = 2.5
		}
		smallReps := nLarge / nSmall
		lineSmall := `msg="credentials: open /sec/k.json: permission denied" ` + strings.Repeat("password=open ", nSmall) + "component=bq\n"
		lineLarge := `msg="credentials: open /sec/k.json: permission denied" ` + strings.Repeat("password=open ", nLarge) + "component=bq\n"
		_ = sanitizeCollectorDiagnosticsWithExporterID(lineSmall, nil, nil)
		_ = sanitizeCollectorDiagnosticsWithExporterID(lineLarge, nil, nil)
		durSmall := time.Duration(1<<62 - 1)
		durLarge := time.Duration(1<<62 - 1)
		for range trials {
			t0 := time.Now()
			for range smallReps {
				gotSmall := sanitizeCollectorDiagnosticsWithExporterID(lineSmall, nil, nil)
				if len(gotSmall) == 0 {
					t.Fatalf("unexpected empty output")
				}
			}
			dS := time.Since(t0)
			if dS < durSmall {
				durSmall = dS
			}
			t1 := time.Now()
			gotLarge := sanitizeCollectorDiagnosticsWithExporterID(lineLarge, nil, nil)
			dL := time.Since(t1)
			if len(gotLarge) == 0 {
				t.Fatalf("unexpected empty output")
			}
			if dL < durLarge {
				durLarge = dL
			}
		}
		nsPerFieldSmall := float64(durSmall.Nanoseconds()) / float64(nSmall*smallReps)
		nsPerFieldLarge := float64(durLarge.Nanoseconds()) / float64(nLarge)
		perFieldRatio := nsPerFieldLarge / max(1.0, nsPerFieldSmall)
		t.Logf("password=open covering span scaling: %dx%d=%v (%.0f ns/field) 1x%d=%v (%.0f ns/field, ratio=%.2fx)",
			smallReps, nSmall, durSmall, nsPerFieldSmall, nLarge, durLarge, nsPerFieldLarge, perFieldRatio)
		if durLarge > 25*time.Millisecond && perFieldRatio > maxPerFieldRatio {
			t.Fatalf("password=open covering span per-field scaling super-linear: %dx%d=%v (%.0f ns/field) 1x%d=%v (%.0f ns/field, ratio=%.2fx > %.2fx)",
				smallReps, nSmall, durSmall, nsPerFieldSmall, nLarge, durLarge, nsPerFieldLarge, perFieldRatio, maxPerFieldRatio)
		}
		maxLinear := max(50*time.Millisecond, 5*durSmall)
		if durLarge > maxLinear || durLarge > 10*time.Second {
			t.Fatalf("password=open covering span exceeded linear bound: %dx%d=%v 1x%d=%v (max=%v)", smallReps, nSmall, durSmall, nLarge, durLarge, maxLinear)
		}
	})

	t.Run("10_s1_review_regressions", func(t *testing.T) {
		t.Run("p1_1_json_secret_array_mixed_bare_quote_fresh_record_multiline_and_overlong", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				secrets   []string
				forbidden []string
				required  []string
				wantExact string
			}{
				{
					name:      "mixed_scalars_and_subcontainers_preserve_safe_note_and_redact_all_elements",
					line:      `{"X-API-Key":[null,true,false,123,-45.6e2,{"note":"safe_ok","secret_key":"SEC_NEST"},["SEC_SUB"],"SEC_AFTER"],"component":"bq"}` + "\n",
					forbidden: []string{"SEC_NEST", "SEC_SUB", "SEC_AFTER"},
					required:  []string{`[null,true,false,123,-45.6e2,{"note":"safe_ok","secret_key":"[REDACTED]"},["[REDACTED]"],"[REDACTED]"]`, `"component":"bq"`},
					wantExact: `{"X-API-Key":[null,true,false,123,-45.6e2,{"note":"safe_ok","secret_key":"[REDACTED]"},["[REDACTED]"],"[REDACTED]"],"component":"bq"}`,
				},
				{
					name:      "escaped_json_array_bare_outer_quote_preserves_logfmt_component",
					line:      `level=info msg="{\"headers\":{\"X-API-Key\":[null,\"SEC_1\",\"SEC_2"} component=bq` + "\n",
					forbidden: []string{"SEC_1", "SEC_2"},
					required:  []string{`component=bq`, `[REDACTED]`},
					wantExact: `level=info msg="{\"headers\":{\"X-API-Key\":[null,\"[REDACTED]\",\"[REDACTED]"} component=bq`,
				},
				{
					name:      "escaped_json_array_nested_bare_quote_mid_array",
					line:      `level=info msg="{\"headers\":{\"X-API-Key\":[\"SEC_1\",\"SEC_2\"} component=bq"` + "\n",
					forbidden: []string{"SEC_1", "SEC_2"},
					required:  []string{`component=bq`},
					wantExact: `level=info msg="{\"headers\":{\"X-API-Key\":[\"[REDACTED]\",\"[REDACTED]\"} component=bq"`,
				},
				{
					name:      "unclosed_array_aborted_at_fresh_json_record_resumes_scanning_next_line",
					line:      "{\"X-API-Key\": [\n{\"ts\":\"2026-11-30T00:00:00Z\",\"level\":\"info\",\"msg\":\"{\\\"token_json\\\":[\\\"SEC_NEXT_LINE\\\"]}\",\"component\":\"bq\"}\n",
					forbidden: []string{"SEC_NEXT_LINE"},
					required:  []string{`"component":"bq"`, `\"[REDACTED]\"`},
				},
				{
					name:      "pretty_printed_multiline_secret_array_with_object_and_nested_array_parity",
					line:      "{\n  \"X-API-Key\": [\n    null,\n    {\n      \"note\": \"safe_note\",\n      \"api_secret\": \"SEC_OBJ\"\n    },\n    [\n      \"SEC_NEST_1\",\n      \"SEC_NEST_2\"\n    ],\n    \"SEC_TAIL\"\n  ],\n  \"component\": \"bq\"\n}\n",
					forbidden: []string{"SEC_OBJ", "SEC_NEST_1", "SEC_NEST_2", "SEC_TAIL"},
					required:  []string{`"note": "safe_note"`, `"component": "bq"`},
					wantExact: "{\n  \"X-API-Key\": [\n    null,\n    {\n      \"note\": \"safe_note\",\n      \"api_secret\": \"[REDACTED]\"\n    },\n    [\n      \"[REDACTED]\",\n      \"[REDACTED]\"\n    ],\n    \"[REDACTED]\"\n  ],\n  \"component\": \"bq\"\n}",
				},
				{
					name:      "pretty_printed_escaped_json_multiline_secret_array_parity",
					line:      "level=info msg=\"{\\\"headers\\\":{\\\"X-API-Key\\\":[\n  null,\n  \\\"SEC_ESC_1\\\",\n  {\\\"note\\\":\\\"safe_esc\\\",\\\"jwt\\\":\\\"SEC_ESC_OBJ\\\"},\n  \\\"SEC_ESC_2\\\"\n]}}\" component=bq\n",
					forbidden: []string{"SEC_ESC_1", "SEC_ESC_OBJ", "SEC_ESC_2"},
					required:  []string{`\"note\":\"safe_esc\"`, `component=bq`},
					wantExact: "level=info msg=\"{\\\"headers\\\":{\\\"X-API-Key\\\":[\n  null,\n  \\\"[REDACTED]\\\",\n  {\\\"note\\\":\\\"safe_esc\\\",\\\"jwt\\\":\\\"[REDACTED]\\\"},\n  \\\"[REDACTED]\\\"\n]}}\" component=bq",
				},
				{
					name:      "array_string_element_spanning_newline_direct_and_streaming_safe",
					line:      "{\n  \"X-API-Key\": [\n    \"ELEM_PART1\nELEM_PART2\",\n    \"SEC_AFTER_NL_ELEM\"\n  ],\n  \"component\": \"bq\"\n}\n",
					forbidden: []string{"ELEM_PART1", "ELEM_PART2", "SEC_AFTER_NL_ELEM"},
					required:  []string{`"component": "bq"`},
				},
				{
					name:      "escaped_array_string_element_spanning_newline_preserves_logfmt_tail",
					line:      "level=info msg=\"{\\\"headers\\\":{\\\"X-API-Key\\\":[\\\"ESC_P1\nESC_P2\\\",\\\"SEC_AFTER_NL\\\"]}}\" component=bq\n",
					forbidden: []string{"ESC_P1", "ESC_P2", "SEC_AFTER_NL"},
					required:  []string{`component=bq`},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if tc.wantExact != "" {
						assertParity(t, tc.name, tc.line, tc.secrets, tc.forbidden, tc.required, tc.wantExact)
						return
					}
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.line, tc.secrets, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q in %q", tc.name, bad, direct)
						}
					}
					for _, req := range tc.required {
						if !strings.Contains(direct, req) {
							t.Fatalf("%s direct missing %q in %q", tc.name, req, direct)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.line), paritySteps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secrets...)
						writeDiagBoundaryChunks(t, &buf, tc.line, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s stream(step=%d) leaked %q in %q", tc.name, step, bad, got)
							}
						}
						for _, req := range tc.required {
							if !strings.Contains(got, req) {
								t.Fatalf("%s stream(step=%d) missing %q in %q", tc.name, step, req, got)
							}
						}
					}
				})
			}

			t.Run("snapshot_mid_array_then_resume_parity", func(t *testing.T) {
				part1 := "{\n  \"X-API-Key\": [\n    \"MID_SNAP_1\",\n"
				part2 := "    \"MID_SNAP_2\"\n  ]\n}\n"
				for _, step := range diagParityChunkSteps(len(part1), paritySteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeDiagBoundaryChunks(t, &buf, part1, step)
					snap := buf.String()
					if strings.Contains(snap, "MID_SNAP_1") || !strings.Contains(snap, `"[REDACTED]",`) {
						t.Fatalf("step=%d mid-array snapshot = %q", step, snap)
					}
					writeDiagBoundaryChunks(t, &buf, part2, step)
					full := buf.String()
					wantFull := "{\n  \"X-API-Key\": [\n    \"[REDACTED]\",\n    \"[REDACTED]\"\n  ]\n}"
					if full != wantFull {
						t.Fatalf("step=%d resumed = %q, want %q", step, full, wantFull)
					}
				}
			})

			t.Run("overlong_260kb_secret_array_continuation_parity", func(t *testing.T) {
				bigA := strings.Repeat("A", 265*1024)
				for _, otc := range []struct {
					name      string
					payload   string
					mlSecret  string
					forbidden []string
					required  []string
				}{
					{
						name:      "plain_overlong_element_then_next_line_element",
						payload:   `{"X-API-Key":["` + bigA + `",` + "\n" + `  "TAIL_PLAIN_ARR_SECRET"` + "\n" + `],"component":"bq"}` + "\n",
						forbidden: []string{"TAIL_PLAIN_ARR_SECRET"},
						required:  []string{"[overlong diagnostic line omitted]", `"[REDACTED]"`, `],"component":"bq"}`},
					},
					{
						name:      "plain_overlong_multiline_element_then_next_line_element",
						payload:   `{"X-API-Key":["` + bigA + "\nPART2_IN_OPEN_ELEM" + `", "SECOND_INLINE_SECRET"` + "\n" + `],"component":"bq"}` + "\n",
						forbidden: []string{"PART2_IN_OPEN_ELEM", "SECOND_INLINE_SECRET"},
						required:  []string{"[overlong diagnostic line omitted]", `],"component":"bq"}`},
					},
					{
						name:      "escaped_overlong_element_then_next_line_element",
						payload:   `level=info msg="{\"headers\":{\"X-API-Key\":[\"` + bigA + `\",` + "\n" + `  \"TAIL_ESC_ARR_SECRET\"` + "\n" + `]}}" component=bq` + "\n",
						forbidden: []string{"TAIL_ESC_ARR_SECRET"},
						required:  []string{"[overlong diagnostic line omitted]", `\"[REDACTED]\"`, `component=bq`},
					},
					{
						name:      "overlong_secret_array_with_multiline_secret_registered",
						payload:   `{"X-API-Key":["` + bigA + `",` + "\n" + `  "TAIL_ARR_WITH_ML"` + "\n" + `],"component":"bq"}` + "\n" + "lineA\nlineB\n",
						mlSecret:  "lineA\nlineB",
						forbidden: []string{"TAIL_ARR_WITH_ML", "lineA", "lineB"},
						required:  []string{"[overlong diagnostic line omitted]", `],"component":"bq"}`},
					},
				} {
					t.Run(otc.name, func(t *testing.T) {
						for _, step := range diagParityChunkSteps(len(otc.payload), []int{0, 64}) {
							var buf BoundedDiagBuffer
							if otc.mlSecret != "" {
								buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, otc.mlSecret)
							} else {
								buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
							}
							writeDiagBoundaryChunks(t, &buf, otc.payload, step)
							got := buf.String()
							for _, bad := range otc.forbidden {
								if strings.Contains(got, bad) {
									t.Fatalf("%s(step=%d) leaked %q in %q", otc.name, step, bad, got)
								}
							}
							for _, req := range otc.required {
								if !strings.Contains(got, req) {
									t.Fatalf("%s(step=%d) missing %q in %q", otc.name, step, req, got)
								}
							}
						}
					})
				}
			})
		})

		t.Run("p1_2_http_auth_compact_commas_quoted_base64_digest_oauth_and_double_eq", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "compact_bearer_comma_component",
					line:      "authorization=Bearer tok_cmp_1,component=bq\n",
					forbidden: []string{"tok_cmp_1"},
					wantExact: "authorization=[REDACTED],component=bq",
				},
				{
					name:      "compact_aws4_hmac_commas_stop_before_component",
					line:      "authorization=AWS4-HMAC-SHA256 Credential=AKIA123456/20261130/us/s3/aws4_request,SignedHeaders=host;x-amz-date,Signature=deadbeef1234,component=bq\n",
					forbidden: []string{"AKIA123456", "deadbeef1234"},
					wantExact: "authorization=[REDACTED],component=bq",
				},
				{
					name:      "quoted_base64_basic_space_component",
					line:      `authorization=Basic "dTpwdw==" component=bq` + "\n",
					forbidden: []string{"dTpwdw"},
					wantExact: "authorization=[REDACTED] component=bq",
				},
				{
					name:      "quoted_base64_basic_compact_comma_component",
					line:      `authorization=Basic "dTpwdw==",component=bq` + "\n",
					forbidden: []string{"dTpwdw"},
					wantExact: "authorization=[REDACTED],component=bq",
				},
				{
					name:      "digest_rfc7616_all_params_and_compact_commas",
					line:      `authorization=Digest username="alice",charset=UTF-8,domain="/sec",userhash=true,stale=false,nextnonce="nn1",rspauth="ra1",component=bq` + "\n",
					forbidden: []string{"alice", "UTF-8", "/sec", "nn1", "ra1"},
					wantExact: "authorization=[REDACTED],component=bq",
				},
				{
					name:      "oauth1_params_compact_commas",
					line:      `authorization=OAuth oauth_consumer_key="ck1",oauth_token="ot1",oauth_signature_method="HMAC-SHA1",oauth_signature="sig1",component=bq` + "\n",
					forbidden: []string{"ck1", "ot1", "sig1"},
					wantExact: "authorization=[REDACTED],component=bq",
				},
				{
					name:      "double_eq_standalone_password_and_api_key",
					line:      "password==s3cr3t api_key==my_api_key,component=bq\n",
					forbidden: []string{"s3cr3t", "my_api_key"},
					wantExact: "password=[REDACTED] api_key=[REDACTED],component=bq",
				},
				{
					name:      "double_eq_after_comma_still_recognized_as_key",
					line:      "level=info msg=ok,password==s3cr3t component=bq\n",
					forbidden: []string{"s3cr3t"},
					wantExact: "level=info msg=ok,password=[REDACTED] component=bq",
				},
				{
					name:      "trailing_base64_double_eq_after_comma_still_rejected",
					line:      "authorization=Basic dTpwdw==,component=bq msg=dG9r== component=bq\n",
					forbidden: []string{"dTpwdw"},
					wantExact: "authorization=[REDACTED],component=bq msg=dG9r== component=bq",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("p1_3_json_keys_and_json_authorization_non_bearer_strings", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "hyphen_and_standalone_bearer_jwt_and_compound_keys_plain_json",
					line:      `{"credentials-file":"/sec/a.json","credential-file":"/sec/b.json","bearer":"b_1","jwt":"j_1","bq_private_key":"pk_1","sa-private-key-id":"pki_1","oauth_client_secret":"cs_1","sa_client_email":"sa@p.iam","app-client-id":"cid_1","adc_credentials_json":"cj_1","adc-credentials-file":"/sec/c.json","sa_token_json":"tj_1","app_bearer":"ab_1","iap-jwt":"ij_1","component":"bq"}` + "\n",
					forbidden: []string{"/sec/a.json", "/sec/b.json", "b_1", "j_1", "pk_1", "pki_1", "cs_1", "sa@p.iam", "cid_1", "cj_1", "/sec/c.json", "tj_1", "ab_1", "ij_1"},
					wantExact: `{"credentials-file":"[REDACTED]","credential-file":"[REDACTED]","bearer":"[REDACTED]","jwt":"[REDACTED]","bq_private_key":"[REDACTED]","sa-private-key-id":"[REDACTED]","oauth_client_secret":"[REDACTED]","sa_client_email":"[REDACTED]","app-client-id":"[REDACTED]","adc_credentials_json":"[REDACTED]","adc-credentials-file":"[REDACTED]","sa_token_json":"[REDACTED]","app_bearer":"[REDACTED]","iap-jwt":"[REDACTED]","component":"bq"}`,
				},
				{
					name:      "compound_keys_in_json_arrays_plain_and_escaped",
					line:      `{"credentials-file":["/sec/a","/sec/b"],"msg":"{\"bq_private_key\":[\"k1\",\"k2\"]}","component":"bq"}` + "\n",
					forbidden: []string{"/sec/a", "/sec/b", "k1", "k2"},
					wantExact: `{"credentials-file":["[REDACTED]","[REDACTED]"],"msg":"{\"bq_private_key\":[\"[REDACTED]\",\"[REDACTED]\"]}","component":"bq"}`,
				},
				{
					name:      "json_authorization_and_proxy_authorization_non_bearer_strings_redacted_while_bearer_preserved",
					line:      `{"Authorization":"Basic dTpwdw==","Proxy-Authorization":"Token ptok_99","msg":"{\"Authorization\":\"Basic esc_tok\",\"Proxy-Authorization\":\"Bearer br_esc\"}","headers":{"Authorization":"Bearer br_plain\\n"}}` + "\n",
					forbidden: []string{"dTpwdw", "ptok_99", "esc_tok", "br_esc", "br_plain"},
					wantExact: `{"Authorization":"[REDACTED]","Proxy-Authorization":"[REDACTED]","msg":"{\"Authorization\":\"[REDACTED]\",\"Proxy-Authorization\":\"Bearer [REDACTED]\"}","headers":{"Authorization":"Bearer [REDACTED]\\n"}}`,
				},
				{
					name:      "json_proxy_authorization_array_redacts_basic_element",
					line:      `{"msg":"{\"headers\":{\"Proxy-Authorization\":[\"Basic x\",\"Bearer qk2\"]}}"}` + "\n",
					forbidden: []string{"Basic x", "qk2"},
					wantExact: `{"msg":"{\"headers\":{\"Proxy-Authorization\":[\"[REDACTED]\",\"Bearer [REDACTED]\"]}}"}`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}

			t.Run("overlong_json_authorization_basic_continuation_vs_bearer_continuation", func(t *testing.T) {
				bigA := strings.Repeat("A", 265*1024)
				basicLine := `{"Authorization":"Basic ` + bigA + "\nNEXT_BASIC_LINE\"\n"
				for _, step := range diagParityChunkSteps(len(basicLine), []int{0, 64}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeDiagBoundaryChunks(t, &buf, basicLine, step)
					got := buf.String()
					if strings.Contains(got, "NEXT_BASIC_LINE") {
						t.Fatalf("basic overlong Auth leaked continuation (step=%d): %q", step, got)
					}
				}
				bearerLine := `{"Authorization":"Bearer ` + bigA + `"` + "\n" + `level=info safe=visible` + "\n"
				for _, step := range diagParityChunkSteps(len(bearerLine), []int{0, 64}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeDiagBoundaryChunks(t, &buf, bearerLine, step)
					got := buf.String()
					if !strings.Contains(got, "level=info safe=visible") {
						t.Fatalf("bearer overlong Auth suppressed next logfmt line (step=%d): %q", step, got)
					}
				}
			})
		})

		t.Run("p1_4_balanced_container_trailing_delims_and_multiline_container_parity", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "balanced_brace_containers_followed_by_closing_punct_delims",
					line:      `level=info token_json={"k":"V1"}) token_json={"k":"V2"}; secret={"k":"V3"}] component=bq` + "\n",
					forbidden: []string{"V1", "V2", "V3"},
					wantExact: `level=info token_json=[REDACTED]) token_json=[REDACTED]; secret=[REDACTED]] component=bq`,
				},
				{
					name:      "rejected_bracket_followed_by_letter_still_keeps_existing_behavior",
					line:      "level=info secret=[ a ]x password=tok_199 component=bq\n",
					forbidden: []string{"tok_199"},
					wantExact: "level=info secret=[REDACTED] a ]x password=[REDACTED] component=bq",
				},
				{
					name:      "multiline_token_json_brace_at_eol_parity",
					line:      "level=info token_json={\n  \"k\": \"VALUE_FIXTURE_NL\"\n} component=bq\n",
					forbidden: []string{"VALUE_FIXTURE_NL"},
					wantExact: "level=info token_json=[REDACTED]\n[REDACTED]\n[REDACTED] component=bq",
				},
				{
					name:      "multiline_token_json_multi_field_and_nested_secret_parity",
					line:      "level=info token_json={\"k\": \"VAL_1\",\n  \"k2\": \"VAL_LINE2_LEAK\",\n  \"secret_key\": \"NL_1\nNL_2\"\n} component=bq\n",
					forbidden: []string{"VAL_1", "VAL_LINE2_LEAK", "NL_1", "NL_2"},
					wantExact: "level=info token_json=[REDACTED]\n[REDACTED]\n[REDACTED]\n[REDACTED]\n[REDACTED] component=bq",
				},
				{
					name:      "multiline_cred_container_resets_at_fresh_structured_record",
					line:      "level=info token_json={\n  \"k\": \"VAL_UNCLOSED\"\n{\"ts\":\"2026-11-30T00:00:00Z\",\"level\":\"info\",\"msg\":\"after\",\"component\":\"bq\"}\n",
					forbidden: []string{"VAL_UNCLOSED"},
					wantExact: "level=info token_json=[REDACTED]\n[REDACTED]\n{\"ts\":\"2026-11-30T00:00:00Z\",\"level\":\"info\",\"msg\":\"after\",\"component\":\"bq\"}",
				},
				{
					name:      "auth_array_open_bracket_preserves_existing_contract",
					line:      "Authorization=[\n  \"Bearer qk\"\n]\n",
					forbidden: []string{"qk"},
					wantExact: "Authorization=[REDACTED]\n  \"Bearer [REDACTED]\"\n]",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}

			t.Run("multiline_container_mid_snapshot_resume_and_overlong", func(t *testing.T) {
				part1 := "token_json={\n  \"k\": \"VAL_SNAP_1\"\n"
				part2 := "  \"k2\": \"VAL_SNAP_2\"\n} component=bq\n"
				for _, step := range diagParityChunkSteps(len(part1), paritySteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeDiagBoundaryChunks(t, &buf, part1, step)
					if got := buf.String(); strings.Contains(got, "VAL_SNAP_1") || got != "token_json=[REDACTED]\n[REDACTED]" {
						t.Fatalf("step=%d container snap = %q", step, got)
					}
					writeDiagBoundaryChunks(t, &buf, part2, step)
					want := "token_json=[REDACTED]\n[REDACTED]\n[REDACTED]\n[REDACTED] component=bq"
					if got := buf.String(); got != want {
						t.Fatalf("step=%d container resumed = %q, want %q", step, got, want)
					}
				}

				bigA := strings.Repeat("A", 265*1024)
				overlongPayload := "level=info token_json={\"big\":\"" + bigA + "\",\n  \"k2\":\"VAL_AFTER_OVERLONG\"\n} component=bq\n"
				for _, step := range diagParityChunkSteps(len(overlongPayload), []int{0, 64}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeDiagBoundaryChunks(t, &buf, overlongPayload, step)
					got := buf.String()
					if strings.Contains(got, "VAL_AFTER_OVERLONG") || !strings.Contains(got, "[REDACTED] component=bq") || !strings.Contains(got, "[overlong diagnostic line omitted]") {
						t.Fatalf("step=%d overlong container = %q", step, got)
					}
				}
			})
		})

		t.Run("p1_5_data_uri_after_errno_stays_redacted", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "data_semicolon_base64_after_errno",
					line:      `msg="credentials: open /sec/key: no such file or directory: data:;base64,SECRET_B64_1" component=bq` + "\n",
					forbidden: []string{"/sec/key", "SECRET_B64_1"},
					wantExact: `msg="credentials: open [REDACTED]: no such file or directory: [REDACTED]" component=bq`,
				},
				{
					name:      "data_media_base64_after_errno",
					line:      `msg="credentials: open /sec/key: permission denied: data:application;base64,SECRET_B64_2" component=bq` + "\n",
					forbidden: []string{"/sec/key", "SECRET_B64_2"},
					wantExact: `msg="credentials: open [REDACTED]: permission denied: [REDACTED]" component=bq`,
				},
				{
					name:      "safe_non_uri_data_colon_prose_after_errno_preserved",
					line:      `msg="credentials: open /sec/key: no such file or directory: data: none" component=bq` + "\n",
					forbidden: []string{"/sec/key"},
					wantExact: `msg="credentials: open [REDACTED]: no such file or directory: data: none" component=bq`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("p2_1_standalone_logger_over_12_segments_or_64_bytes", func(t *testing.T) {
			t.Parallel()
			longSeg := strings.Repeat("a", 65)
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "14_segments_gz_redacted",
					line:      "level=info logger=a.b.c.d.e.f.g.h.i.j.k.l.m.gz component=bq\n",
					forbidden: []string{"a.b.c.d"},
					wantExact: "level=info logger=[REDACTED] component=bq",
				},
				{
					name:      "over_64b_segment_gz_redacted",
					line:      "level=info logger=" + longSeg + ".gz component=bq\n",
					forbidden: []string{longSeg},
					wantExact: "level=info logger=[REDACTED] component=bq",
				},
				{
					name:      "valid_java_logger_preserved",
					line:      "level=info logger=org.apache.kafka.clients.NetworkClient component=bq\n",
					wantExact: "level=info logger=org.apache.kafka.clients.NetworkClient component=bq",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("p2_2_overlong_roll_buffer_retains_over_80b_dotted_json_key", func(t *testing.T) {
			t.Parallel()
			dottedKey := strings.Repeat("ns.", 40) + "private_key"
			payload := `{"` + dottedKey + `":"` + strings.Repeat("X", 265*1024) + "\nSECRET_120B_DOTTED_KEY_CONTINUATION\"\n"
			for _, step := range diagParityChunkSteps(len(payload), []int{0, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, payload, step)
				got := buf.String()
				if strings.Contains(got, "SECRET_120B_DOTTED_KEY_CONTINUATION") {
					t.Fatalf("step=%d 120B dotted key overlong continuation leaked: %q", step, got)
				}
			}
		})

		t.Run("linear_time_mixed_secret_array_and_nested_brackets_scaling", func(t *testing.T) {
			makeArr := func(n int) string {
				return `{"X-API-Key":[` + strings.Repeat(`null,{"note":"ok"},[1,true],`, n) + `"TAIL_SEC"]}` + "\n"
			}
			small := makeArr(150)
			large := makeArr(1200)
			minSanitize := func(in string) time.Duration {
				_ = sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
				best := time.Duration(1<<62 - 1)
				for range 3 {
					start := time.Now()
					got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
					d := time.Since(start)
					if !strings.Contains(got, `"[REDACTED]"`) || strings.Contains(got, "TAIL_SEC") {
						t.Fatalf("array linear probe leaked or missing redaction")
					}
					if d < best {
						best = d
					}
				}
				return best
			}
			dSmall := minSanitize(small)
			dLarge := minSanitize(large)
			t.Logf("mixed JSON secret array scaling: 150=%v 1200=%v", dSmall, dLarge)
			maxLinear := max(50*time.Millisecond, 24*dSmall)
			if dLarge > maxLinear || dLarge > 3*time.Second {
				t.Fatalf("mixed JSON secret array exceeded linear bound: 150=%v 1200=%v (max=%v)", dSmall, dLarge, maxLinear)
			}
		})
	})

	t.Run("11_s2_review_regressions", func(t *testing.T) {
		t.Run("p0_exit_cont_active_preserves_preceding_quoted_and_array_redaction", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				required  []string
			}{
				{
					name:      "single_line_quoted_secret_before_unclosed_token_json",
					input:     `level=info msg="{\"password\":\"PW_LEAK\"}" token_json={"k": "VAL_1"` + "\n",
					forbidden: []string{"PW_LEAK", "VAL_1"},
					required:  []string{`msg="{\"password\":\"[REDACTED]\"}"`, `token_json=[REDACTED]`},
				},
				{
					name:      "single_line_snapshot_without_newline_before_unclosed_token_json",
					input:     `level=info msg="{\"password\":\"SECRET_ON_LINE1\"}" token_json={"a":1`,
					forbidden: []string{"SECRET_ON_LINE1", `"a":1`},
					required:  []string{`msg="{\"password\":\"[REDACTED]\"}"`, `token_json=[REDACTED]`},
				},
				{
					name: "multiline_prior_lines_before_trailing_unclosed_token_json",
					input: "{\"level\":\"error\",\"X-Goog-Iap-Jwt-Assertion\":\"eyJ_LEAK\",\"password\":\"PW_LEAK\"}\n" +
						`msg="credentials: open config: permission denied" token_json={"k": "VAL"`,
					forbidden: []string{"eyJ_LEAK", "PW_LEAK", `"VAL"`},
					required:  []string{`"X-Goog-Iap-Jwt-Assertion":"[REDACTED]"`, `"password":"[REDACTED]"`, `token_json=[REDACTED]`},
				},
				{
					name:      "active_secret_array_closes_before_unclosed_token_json",
					input:     "level=info msg=\"{\\\"X-API-Key\\\":[\n  \\\"SEC_ARR\\\"]}\\\"\" token_json={\"k\": \"VAL_1\"",
					forbidden: []string{"SEC_ARR", "VAL_1"},
					required:  []string{`\"[REDACTED]\"`, `token_json=[REDACTED]`},
				},
				{
					name:      "active_secret_array_closes_and_trailing_json_secret_before_unclosed_token_json",
					input:     "level=info msg=\"{\\\"X-API-Key\\\":[\n  \\\"SEC_ARR\\\"],\\\"password\\\":\\\"PW_AFTER\\\"}\" token_json={\"k\": \"VAL_1\"\n",
					forbidden: []string{"SEC_ARR", "PW_AFTER", "VAL_1"},
					required:  []string{`token_json=[REDACTED]`},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q: %q", tc.name, bad, direct)
						}
					}
					for _, req := range tc.required {
						if !strings.Contains(direct, req) {
							t.Fatalf("%s direct missing %q: %q", tc.name, req, direct)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), paritySteps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if got != direct {
							t.Fatalf("%s stream/direct mismatch (step=%d):\ngot:\n%s\nwant:\n%s", tc.name, step, got, direct)
						}
					}
				})
			}
		})

		t.Run("p1_2_4kb_to_256kb_multiline_cred_container_state", func(t *testing.T) {
			t.Parallel()
			big5KB := strings.Repeat("A", 5000)
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantSub   string
			}{
				{
					name:      "5kb_token_json_multiline",
					line:      "level=info token_json={\"big\":\"" + big5KB + "\",\n  \"k2\":\"VAL_5KB_LEAK\"\n} component=bq\n",
					forbidden: []string{"VAL_5KB_LEAK"},
					wantSub:   "[REDACTED]\n[REDACTED]\n[REDACTED] component=bq",
				},
				{
					name:      "5kb_secret_array_multiline",
					line:      "level=info secret=[\"" + big5KB + "\",\n  \"ARR_5KB_LEAK\"\n] component=bq\n",
					forbidden: []string{"ARR_5KB_LEAK"},
					wantSub:   "[REDACTED]\n[REDACTED]\n[REDACTED] component=bq",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.line, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q: %q", tc.name, bad, direct)
						}
					}
					if !strings.Contains(direct, tc.wantSub) {
						t.Fatalf("%s direct container closure check failed: %q (want substring %q)", tc.name, direct, tc.wantSub)
					}
					for _, step := range diagParityChunkSteps(len(tc.line), []int{0, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.line, step)
						if got := buf.String(); got != direct {
							t.Fatalf("%s stream/direct mismatch (step=%d):\ngot:\n%s\nwant:\n%s", tc.name, step, got, direct)
						}
					}
				})
			}
		})

		t.Run("p1_3_multiline_and_overlong_obj_in_secret_array_resets_obj_in_quote", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "normal_multiline_plain_obj_secret_then_second_elem",
					line:      "{\"X-API-Key\":[\n  {\"secret_key\":\"PART1\nPART2\"},\n  \"SECOND_ELEM_LEAK\"\n]}\nlevel=info component=bq\n",
					forbidden: []string{"PART1", "PART2", "SECOND_ELEM_LEAK"},
					wantExact: "{\"X-API-Key\":[\n  {\"secret_key\":\"[REDACTED]\"},\n  \"[REDACTED]\"\n]}\nlevel=info component=bq",
				},
				{
					name:      "normal_multiline_escaped_obj_secret_then_second_elem",
					line:      "level=info msg=\"{\\\"X-API-Key\\\":[\n  {\\\"secret_key\\\":\\\"PART1\nPART2\\\"},\n  \\\"SECOND_ELEM_LEAK\\\"\n]}\" component=bq\n",
					forbidden: []string{"PART1", "PART2", "SECOND_ELEM_LEAK"},
					wantExact: "level=info msg=\"{\\\"X-API-Key\\\":[\n  {\\\"secret_key\\\":\\\"[REDACTED]\\\"},\n  \\\"[REDACTED]\\\"\n]}\" component=bq",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}

			big265 := strings.Repeat("A", 265*1024)
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				required  []string
			}{
				{
					name:      "overlong_obj_api_secret_newline_then_after_obj_secret",
					line:      "{\"X-API-Key\":[{\"api_secret\":\"" + big265 + "\nPART2_SECRET\"},\"AFTER_OBJ_SECRET\"]}\nlevel=info safe=should_remain_visible\n",
					forbidden: []string{"PART2_SECRET", "AFTER_OBJ_SECRET", big265[:128]},
					required:  []string{"[REDACTED]", "level=info safe=should_remain_visible"},
				},
				{
					name:      "overlong_obj_benign_note_newline_then_after_obj_secret",
					line:      "{\"X-API-Key\":[{\"note\":\"" + big265 + "\nPART2_NOTE\"},\"AFTER_OBJ_SECRET\"]}\nlevel=info safe=should_remain_visible\n",
					forbidden: []string{"AFTER_OBJ_SECRET"},
					required:  []string{"[REDACTED]", "level=info safe=should_remain_visible"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.line, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.line), []int{0, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.line, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s stream(step=%d) leaked %q: %q", tc.name, step, bad, got)
							}
						}
						for _, req := range tc.required {
							if !strings.Contains(got, req) {
								t.Fatalf("%s stream(step=%d) missing %q: %q", tc.name, step, req, got)
							}
						}
					}
				})
			}
		})

		t.Run("p1_4_nested_secret_arrays_inside_objects_and_deep_scaling", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "single_line_nested_array_preserves_benign_key",
					line:      `{"X-API-Key":[{"note":"benign_val","nested_api_key":["NEST_1","NEST_2"]},"OUTER_2"]}` + "\n",
					forbidden: []string{"NEST_1", "NEST_2", "OUTER_2"},
					wantExact: `{"X-API-Key":[{"note":"benign_val","nested_api_key":["[REDACTED]","[REDACTED]"]},"[REDACTED]"]}`,
				},
				{
					name:      "escaped_single_line_nested_array_preserves_benign_key",
					line:      `level=info msg="{\"X-API-Key\":[{\"note\":\"benign_val\",\"nested_api_key\":[\"NEST_1\",\"NEST_2\"]},\"OUTER_2\"]}" component=bq` + "\n",
					forbidden: []string{"NEST_1", "NEST_2", "OUTER_2"},
					wantExact: `level=info msg="{\"X-API-Key\":[{\"note\":\"benign_val\",\"nested_api_key\":[\"[REDACTED]\",\"[REDACTED]\"]},\"[REDACTED]\"]}" component=bq`,
				},
				{
					name:      "multiline_nested_array_direct_and_streaming_parity",
					line:      "{\"X-API-Key\":[\n  {\"note\":\"ok\",\"nested_api_key\":[\"NEST_1\"]}\n]}\n",
					forbidden: []string{"NEST_1"},
					wantExact: "{\"X-API-Key\":[\n  {\"note\":\"ok\",\"nested_api_key\":[\"[REDACTED]\"]}\n]}",
				},
				{
					name:      "multiline_nested_array_spanning_own_lines",
					line:      "{\"X-API-Key\":[\n  {\"nested_api_key\":[\n    \"NEST_ML_1\"\n  ]},\n  \"OUTER_AFTER\"\n]}\n",
					forbidden: []string{"NEST_ML_1", "OUTER_AFTER"},
					wantExact: "{\"X-API-Key\":[\n  {\"nested_api_key\":[\n    \"[REDACTED]\"\n  ]},\n  \"[REDACTED]\"\n]}",
				},
				{
					name:      "benign_array_wrapping_object_with_nested_secret_array",
					line:      `{"X-API-Key":[{"benign_arr":["safe_a",{"secret":["DEEP_SEC"]}],"benign2":["safe_b"]}]}` + "\n",
					forbidden: []string{"DEEP_SEC"},
					wantExact: `{"X-API-Key":[{"benign_arr":["safe_a",{"secret":["[REDACTED]"]}],"benign2":["safe_b"]}]}`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}

			big265 := strings.Repeat("A", 265*1024)
			nestedOverlong := "{\"X-API-Key\":[{\"nested_api_key\":[\"" + big265 + "\nPART2_NEST\"]},\"OUTER\"]}\nlevel=info ok=1\n"
			for _, step := range diagParityChunkSteps(len(nestedOverlong), []int{0, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, nestedOverlong, step)
				got := buf.String()
				if strings.Contains(got, "PART2_NEST") || strings.Contains(got, "OUTER") || !strings.Contains(got, "level=info ok=1") {
					t.Fatalf("overlong nested array(step=%d) failed: %q", step, got)
				}
			}

			t.Run("linear_time_deeply_nested_secret_array_objects_scaling", func(t *testing.T) {
				makeDeep := func(n int) string {
					return strings.Repeat(`{"X-API-Key":[`, n) + `"DEEP_TAIL"` + strings.Repeat(`]}`, n) + "\n"
				}
				small := makeDeep(150)
				large := makeDeep(1200)
				measure := func(in string) time.Duration {
					_ = sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
					best := time.Duration(1<<62 - 1)
					for range 3 {
						start := time.Now()
						got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
						d := time.Since(start)
						if !strings.Contains(got, `"[REDACTED]"`) || strings.Contains(got, "DEEP_TAIL") {
							t.Fatalf("deep nested array scaling probe leaked")
						}
						if d < best {
							best = d
						}
					}
					return best
				}
				dSmall := measure(small)
				dLarge := measure(large)
				t.Logf("deep nested secret array scaling: 150=%v 1200=%v", dSmall, dLarge)
				maxLinear := max(50*time.Millisecond, 24*dSmall)
				if dLarge > maxLinear || dLarge > 3*time.Second {
					t.Fatalf("deep nested secret array exceeded linear bound: 150=%v 1200=%v (max=%v)", dSmall, dLarge, maxLinear)
				}
			})
		})

		t.Run("p1_5_overlong_non_logfmt_prefix_comma_and_tail_handoff", func(t *testing.T) {
			t.Parallel()
			big265 := strings.Repeat("A", 265*1024)
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				required  []string
			}{
				{
					name:      "non_logfmt_timestamp_prefix_before_overlong_token_json",
					input:     "2026-11-30T00:00:00Z INFO token_json={\"big\":\"" + big265 + "\",\n  \"k2\":\"SECRET_LEAK_TS\"\n} component=bq\n",
					forbidden: []string{"SECRET_LEAK_TS"},
					required:  []string{"component=bq"},
				},
				{
					name:      "comma_after_quoted_field_before_overlong_token_json",
					input:     "msg=\"ok\", token_json={\"big\":\"" + big265 + "\",\n  \"k2\":\"SECRET_LEAK_COMMA\"\n} component=bq\n",
					forbidden: []string{"SECRET_LEAK_COMMA"},
					required:  []string{"component=bq"},
				},
				{
					name:      "overlong_tail_opens_cred_container_for_next_line",
					input:     strings.Repeat("x", 265*1024) + " token_json={\n  \"k2\": \"TAIL_CONT_SECRET\"\n} component=bq\n",
					forbidden: []string{"TAIL_CONT_SECRET"},
					required:  []string{"component=bq"},
				},
				{
					name:      "overlong_tail_opens_secret_array_for_next_line",
					input:     strings.Repeat("x", 265*1024) + " \"X-API-Key\":[\n  \"TAIL_ARR_SECRET\"\n] component=bq\n",
					forbidden: []string{"TAIL_ARR_SECRET"},
					required:  []string{"component=bq"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s stream(step=%d) leaked %q: %q", tc.name, step, bad, got)
							}
						}
						for _, req := range tc.required {
							if !strings.Contains(got, req) {
								t.Fatalf("%s stream(step=%d) missing %q: %q", tc.name, step, req, got)
							}
						}
					}
				})
			}
		})

		t.Run("p1_6_closed_plain_array_element_does_not_leak_spurious_quote", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "multiline_plain_element_with_escaped_password_prefix",
					line:      "{\"X-API-Key\":[\n  \"literal \\\"password\\\":\\\"unclosed_inner\",\n  \"REAL_ELEM\"], \"component\": \"bq\"}\nlevel=info after=visible\n",
					forbidden: []string{"unclosed_inner", "REAL_ELEM"},
					wantExact: "{\"X-API-Key\":[\n  \"[REDACTED]\",\n  \"[REDACTED]\"], \"component\": \"bq\"}\nlevel=info after=visible",
				},
				{
					name:      "same_line_array_open_plain_element_with_escaped_password_prefix",
					line:      "{\"X-API-Key\":[\"literal \\\"password\\\":\\\"unclosed_inner\",\n  \"REAL_ELEM\"], \"component\": \"bq\"}\nlevel=info after=visible\n",
					forbidden: []string{"unclosed_inner", "REAL_ELEM"},
					wantExact: "{\"X-API-Key\":[\"[REDACTED]\",\n  \"[REDACTED]\"], \"component\": \"bq\"}\nlevel=info after=visible",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("p1_7_linear_time_escaped_secret_array_scaling", func(t *testing.T) {
			makeEsc := func(n int) string {
				return `level=info msg="{\"X-API-Key\":[` + strings.Repeat(`\"a\",`, n) + `\"TAIL\"]}" component=bq` + "\n"
			}
			small := makeEsc(150)
			large := makeEsc(1200)
			measure := func(in string) time.Duration {
				_ = sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
				best := time.Duration(1<<62 - 1)
				for range 3 {
					start := time.Now()
					got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
					d := time.Since(start)
					if strings.Contains(got, "TAIL") || !strings.Contains(got, "component=bq") || !strings.Contains(got, `\"[REDACTED]\"`) {
						t.Fatalf("escaped secret array probe unexpected output")
					}
					if d < best {
						best = d
					}
				}
				return best
			}
			dSmall := measure(small)
			dLarge := measure(large)
			t.Logf("escaped JSON secret array scaling: 150=%v 1200=%v", dSmall, dLarge)
			maxLinear := max(50*time.Millisecond, 24*dSmall)
			if dLarge > maxLinear || dLarge > 3*time.Second {
				t.Fatalf("escaped JSON secret array exceeded linear bound: 150=%v 1200=%v (max=%v)", dSmall, dLarge, maxLinear)
			}
		})

		t.Run("p1_8_overlong_escaped_secret_array_bare_close_with_logfmt_tail", func(t *testing.T) {
			t.Parallel()
			big265 := strings.Repeat("A", 265*1024)
			for _, tc := range []struct {
				name  string
				input string
			}{
				{
					name:  "array_elem_bare_close_with_logfmt_tail_preserves_next_line",
					input: "level=info msg=\"{\\\"X-API-Key\\\": [\\\"" + big265 + "\" component=bq\nlevel=info msg=\"benign status line should survive\" component=bq\n",
				},
				{
					name:  "obj_elem_in_array_bare_close_with_logfmt_tail_preserves_next_line",
					input: "level=info msg=\"{\\\"X-API-Key\\\": [{\\\"note\\\":\\\"" + big265 + "\" component=bq\nlevel=info msg=\"benign status line should survive\" component=bq\n",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil))
					if !strings.Contains(direct, `msg="benign status line should survive" component=bq`) {
						t.Fatalf("%s direct dropped benign line 2: %q", tc.name, direct)
					}
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if !strings.Contains(got, `msg="benign status line should survive" component=bq`) {
							t.Fatalf("%s stream(step=%d) dropped benign line 2: %q", tc.name, step, got)
						}
					}
				})
			}
		})

		t.Run("p1_9_multiline_json_authorization_bearer_non_indented", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"short_multiline_json_auth_bearer_non_indented",
				"{\"Authorization\":\"Bearer tok1\nNON_INDENTED_SHORT_SECRET\"}\nlevel=info ok=1\n",
				nil,
				[]string{"tok1", "NON_INDENTED_SHORT_SECRET"},
				nil,
				"{\"Authorization\":\"Bearer [REDACTED]\"}\nlevel=info ok=1",
			)
			assertParity(
				t,
				"short_multiline_escaped_json_auth_bearer_non_indented",
				"level=info msg=\"{\\\"Authorization\\\":\\\"Bearer tok1\nNON_INDENTED_ESC_SECRET\\\"}\" component=bq\nlevel=info ok=1\n",
				nil,
				[]string{"tok1", "NON_INDENTED_ESC_SECRET"},
				nil,
				"level=info msg=\"{\\\"Authorization\\\":\\\"Bearer [REDACTED]\\\"}\" component=bq\nlevel=info ok=1",
			)

			big265 := strings.Repeat("A", 265*1024)
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				required  []string
			}{
				{
					name:      "overlong_multiline_json_auth_bearer_non_indented",
					input:     "{\"Authorization\":\"Bearer " + big265 + "\nNON_INDENTED_JSON_SECRET\"\n}\nlevel=info ok=1\n",
					forbidden: []string{"NON_INDENTED_JSON_SECRET"},
					required:  []string{"[REDACTED]", "level=info ok=1"},
				},
				{
					name:      "overlong_multiline_escaped_json_auth_bearer_non_indented",
					input:     "level=info msg=\"{\\\"Authorization\\\":\\\"Bearer " + big265 + "\nNON_INDENTED_ESC_OVERLONG\\\"}\" component=bq\nlevel=info ok=1\n",
					forbidden: []string{"NON_INDENTED_ESC_OVERLONG"},
					required:  []string{"[REDACTED]", "level=info ok=1"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					if !strings.Contains(direct, "level=info ok=1") {
						t.Fatalf("%s direct dropped ok=1: %q", tc.name, direct)
					}
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s stream(step=%d) leaked %q: %q", tc.name, step, bad, got)
							}
						}
						for _, req := range tc.required {
							if !strings.Contains(got, req) {
								t.Fatalf("%s stream(step=%d) missing %q: %q", tc.name, step, req, got)
							}
						}
					}
				})
			}
		})

		t.Run("p2_1_escaped_ws_in_escaped_json_secret_arrays", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"pretty_escaped_json_array_literal_newlines_tabs_cr",
				`{"log":"{\"X-API-Key\":[\n  \t\r\"SEC_1\",\n  \"SEC_2\"]}"}`+"\n",
				nil,
				[]string{"SEC_1", "SEC_2"},
				nil,
				`{"log":"{\"X-API-Key\":[\n  \t\r\"[REDACTED]\",\n  \"[REDACTED]\"]}"}`,
			)
			assertParity(
				t,
				"pretty_escaped_json_nested_object_array_literal_newlines",
				`{"log":"{\"X-API-Key\":[\n  {\"nested_api_key\":[\n  \t\"NEST_ESC_WS\"]}]}"}`+"\n",
				nil,
				[]string{"NEST_ESC_WS"},
				nil,
				`{"log":"{\"X-API-Key\":[\n  {\"nested_api_key\":[\n  \t\"[REDACTED]\"]}]}"}`,
			)
		})

		t.Run("p2_2_scram_hoba_and_single_quoted_basic_auth_payloads", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "scram_sha_256_sid_and_data",
					line:      "level=info authorization=SCRAM-SHA-256 sid=01234567, data=c2VjcmV0X3NjcmFtX3BheWxvYWQ== component=bq\n",
					forbidden: []string{"01234567", "c2VjcmV0X3NjcmFtX3BheWxvYWQ"},
					wantExact: "level=info authorization=[REDACTED] component=bq",
				},
				{
					name:      "scram_sha_1_sid_and_data",
					line:      "level=info authorization=SCRAM-SHA-1 sid=0123, data=YWJj component=bq\n",
					forbidden: []string{"0123", "YWJj"},
					wantExact: "level=info authorization=[REDACTED] component=bq",
				},
				{
					name:      "hoba_result_param",
					line:      "level=info authorization=HOBA result=hoba_secret_token== component=bq\n",
					forbidden: []string{"hoba_secret_token"},
					wantExact: "level=info authorization=[REDACTED] component=bq",
				},
				{
					name:      "single_quoted_basic_base64",
					line:      "level=info authorization=Basic 'dTpwdw==' component=bq\n",
					forbidden: []string{"dTpwdw"},
					wantExact: "level=info authorization=[REDACTED] component=bq",
				},
				{
					name:      "bearer_still_preserves_trailing_data_field",
					line:      "level=info authorization=Bearer tok_99, data=ok_visible component=bq\n",
					forbidden: []string{"tok_99"},
					wantExact: "level=info authorization=[REDACTED], data=ok_visible component=bq",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("p2_3_entry_secret_array_mid_line_tail_and_unknown_eof_guard", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"entry_secret_array_closes_mid_line_redacts_trailing_json_password",
				"level=info msg=\"{\\\"X-API-Key\\\":[\n  \\\"SEC_1\\\"],\\\"password\\\":\\\"PW_AFTER_ARR\\\"}\" secret=S_AFTER\n",
				nil,
				[]string{"SEC_1", "PW_AFTER_ARR", "S_AFTER"},
				nil,
				"level=info msg=\"{\\\"X-API-Key\\\":[\n  \\\"[REDACTED]\\\"],\\\"password\\\":\\\"[REDACTED]\\\"}\" secret=[REDACTED]",
			)
			assertParity(
				t,
				"entry_secret_array_closes_escaped_then_trailing_json_secret",
				"level=info msg=\"{\\\"X-API-Key\\\":[\n  \\\"SEC_1\\\"}\" {\"api_secret\":\"PW_AFTER_ARR\"}\n",
				nil,
				[]string{"SEC_1", "PW_AFTER_ARR"},
				nil,
				"level=info msg=\"{\\\"X-API-Key\\\":[\n  \\\"[REDACTED]\\\"}\" {\"api_secret\":\"[REDACTED]\"}",
			)
			assertParity(
				t,
				"entry_secret_array_closes_via_bare_quote_mid_line_redacts_tail_secrets",
				"level=info msg=\"{\\\"X-API-Key\\\":[\n  \\\"SEC_1\" component=bq password=\"PW_LOGFMT_TAIL\"\n{\"api_secret\":\"PW_AFTER_BARE\"}\n",
				nil,
				[]string{"SEC_1", "PW_LOGFMT_TAIL", "PW_AFTER_BARE"},
				nil,
				"level=info msg=\"{\\\"X-API-Key\\\":[\n  \\\"[REDACTED]\" component=bq password=\"[REDACTED]\"\n{\"api_secret\":\"[REDACTED]\"}",
			)
			assertParity(
				t,
				"entry_secret_array_object_closes_via_bare_quote_mid_line_redacts_tail_secrets",
				"level=info msg=\"{\\\"X-API-Key\\\":[{\\\"k\\\":\\\"v\"\n  \" component=bq api_secret=\"PW_AFTER_OBJ_BARE\"\n{\"api_secret\":\"PW_AFTER_NEXT\"}\n",
				nil,
				[]string{"PW_AFTER_OBJ_BARE", "PW_AFTER_NEXT"},
				nil,
				"level=info msg=\"{\\\"X-API-Key\\\":[{\\\"k\\\":\\\"v\"\n  \" component=bq api_secret=\"[REDACTED]\"\n{\"api_secret\":\"[REDACTED]\"}",
			)

			seg := "\"[REDACTED]"
			_, rebuiltPend, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFullWithContainerAndArray(
				seg, 0, len(seg), nil, false,
				true, `  "RAW_ARRAY_ELEM"`, `  "[REDACTED]"`,
				false, false, false, 0, false, false, pendingAuthArrayState{},
				diagSecretArrayState{kind: diagOpenQuotePlain, depth: 1},
				diagCredContainerState{}, diagOpenQuoteNone, false, false,
				[]diagQuoteBarrier{{pos: len(seg), enterLogfmtKnown: false}},
				nil, nil, []string{"unused_ml_1\nunused_ml_2"}, nil,
			)
			if strings.Contains(rebuiltPend, "RAW_ARRAY_ELEM") || rebuiltPend != `  "[REDACTED]"` {
				t.Fatalf("unknown EOF fallback clobbered pendingSecretArray clean line: %q", rebuiltPend)
			}
		})
	})

	t.Run("12_s3_review_regressions", func(t *testing.T) {
		t.Run("item1_unclosed_logfmt_container_before_json_obj", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"unclosed_token_json_array_before_balanced_json_password",
				"level=info token_json=[ {\"password\":\"LEAK_1\"}\n  \"k2\": \"LEAK_2\"\n] component=bq\n",
				nil,
				[]string{"LEAK_1", "LEAK_2"},
				nil,
				"level=info token_json=[REDACTED]\n[REDACTED]\n[REDACTED] component=bq",
			)
			assertParity(
				t,
				"credentials_file_plus_unclosed_token_json_before_json_obj",
				"level=info credentials_file=x token_json=[ {\"password\":\"LEAK_CF\"}\n] component=bq\n",
				nil,
				[]string{"LEAK_CF"},
				nil,
				"level=info credentials_file=[REDACTED] token_json=[REDACTED]\n[REDACTED] component=bq",
			)
			assertParity(
				t,
				"unclosed_token_json_array_before_balanced_json_password_eof_or_fresh",
				"level=info token_json=[ {\"password\":\"LEAK_FRESH\"}\n2026-11-30T00:00:00Z INFO safe=1\n",
				nil,
				[]string{"LEAK_FRESH"},
				nil,
				"level=info token_json=[REDACTED]\n2026-11-30T00:00:00Z INFO safe=1",
			)
			assertParity(
				t,
				"closed_token_json_array_wrapping_json_obj",
				"level=info token_json=[ {\"password\":\"LEAK_CLOSED\"}] component=bq\n",
				nil,
				[]string{"LEAK_CLOSED"},
				nil,
				"level=info token_json=[REDACTED] component=bq",
			)
		})

		t.Run("item2_pem_block_inside_cred_container", func(t *testing.T) {
			t.Parallel()
			sixLineSA := "level=info token_json={\n" +
				"  \"private_key\": \"-----BEGIN PRIVATE KEY-----\n" +
				"MIIE_BODY_SECRET\n" +
				"-----END PRIVATE KEY-----\",\n" +
				"  \"k2\": \"SECRET_VALUE_AFTER_PEM\"\n" +
				"} component=bq\n" +
				"level=info after_ok=1\n"
			for _, step := range diagParityChunkSteps(len(sixLineSA), []int{0, 1, 7, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, sixLineSA, step)
				got := buf.String()
				for _, bad := range []string{"MIIE_BODY_SECRET", "SECRET_VALUE_AFTER_PEM"} {
					if strings.Contains(got, bad) {
						t.Fatalf("sixLineSA stream(step=%d) leaked %q:\n%s", step, bad, got)
					}
				}
				for _, req := range []string{"component=bq", "level=info after_ok=1"} {
					if !strings.Contains(got, req) {
						t.Fatalf("sixLineSA stream(step=%d) missing %q:\n%s", step, req, got)
					}
				}
			}
			directSA := sanitizeCollectorDiagnosticsWithExporterID(sixLineSA, nil, nil)
			for _, bad := range []string{"MIIE_BODY_SECRET", "SECRET_VALUE_AFTER_PEM"} {
				if strings.Contains(directSA, bad) {
					t.Fatalf("sixLineSA direct leaked %q:\n%s", bad, directSA)
				}
			}
			for _, req := range []string{"component=bq", "level=info after_ok=1"} {
				if !strings.Contains(directSA, req) {
					t.Fatalf("sixLineSA direct missing %q:\n%s", req, directSA)
				}
			}

			overlongPEM := "level=info token_json={\n" +
				"  \"private_key\": \"-----BEGIN PRIVATE KEY-----\n" +
				strings.Repeat("A", 265*1024) + "\n" +
				"MIIE_BODY_LINE2\n" +
				"-----END PRIVATE KEY-----\",\n" +
				"  \"k2\": \"SECRET_OVERLONG_PEM\"\n" +
				"} component=bq\n" +
				"level=info after_ok=1\n"
			for _, step := range diagParityChunkSteps(len(overlongPEM), []int{0, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, overlongPEM, step)
				got := buf.String()
				for _, bad := range []string{"MIIE_BODY_LINE2", "SECRET_OVERLONG_PEM"} {
					if strings.Contains(got, bad) {
						t.Fatalf("overlongPEM stream(step=%d) leaked %q:\n%s", step, bad, got)
					}
				}
				for _, req := range []string{"component=bq", "level=info after_ok=1"} {
					if !strings.Contains(got, req) {
						t.Fatalf("overlongPEM stream(step=%d) missing %q:\n%s", step, req, got)
					}
				}
			}
		})

		t.Run("item3_closed_gt4kb_logfmt_container_continues_trailing_fields", func(t *testing.T) {
			t.Parallel()
			big5k := `{"big":"` + strings.Repeat("A", 5000) + `"}`
			assertParity(
				t,
				"gt4kb_closed_then_multiline_token_json",
				"level=info token_json="+big5k+" token_json={\n  \"k2\": \"SECRET_LEAK_AFTER_5K\"\n} component=bq\n",
				nil,
				[]string{"SECRET_LEAK_AFTER_5K"},
				[]string{"token_json=[REDACTED]", "component=bq"},
				"level=info token_json=[REDACTED] token_json=[REDACTED]\n[REDACTED]\n[REDACTED] component=bq",
			)
			assertParity(
				t,
				"gt4kb_closed_preserves_component_bq",
				"level=info token_json="+big5k+" component=bq\n",
				nil,
				nil,
				nil,
				"level=info token_json=[REDACTED] component=bq",
			)
			assertParity(
				t,
				"gt4kb_closed_preserves_msg_and_redacts_trailing_password",
				"level=info token_json="+big5k+" msg=\"ok\" password=\"PW_TAIL\" component=bq\n",
				nil,
				[]string{"PW_TAIL"},
				nil,
				"level=info token_json=[REDACTED] msg=\"ok\" password=\"[REDACTED]\" component=bq",
			)
		})

		t.Run("item4_deep_66k_nesting_no_uint16_overflow", func(t *testing.T) {
			t.Parallel()
			const depth66k = 65536
			arr66k := `{"X-API-Key":` + strings.Repeat("[", depth66k) + "\n\"LEAK_ARR_66K\"\n" + strings.Repeat("]", depth66k) + "}\nlevel=info safe=1\n"
			for _, step := range diagParityChunkSteps(len(arr66k), []int{0, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, arr66k, step)
				got := buf.String()
				if strings.Contains(got, "LEAK_ARR_66K") || (!strings.Contains(got, "level=info safe=1") && !strings.Contains(got, "[diagnostics truncated]")) {
					t.Fatalf("arr66k stream(step=%d) failed: %q", step, got)
				}
			}
			directArr66k := sanitizeCollectorDiagnosticsWithExporterID(arr66k, nil, nil)
			if strings.Contains(directArr66k, "LEAK_ARR_66K") || !strings.Contains(directArr66k, "level=info safe=1") {
				t.Fatalf("arr66k direct failed: %q", directArr66k)
			}

			cont66k := "level=info token_json=" + strings.Repeat("{", depth66k) + "\n\"k2\":\"LEAK_CONT_66K\"\n" + strings.Repeat("}", depth66k) + " component=bq\n"
			for _, step := range diagParityChunkSteps(len(cont66k), []int{0, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, cont66k, step)
				got := buf.String()
				if strings.Contains(got, "LEAK_CONT_66K") || !strings.Contains(got, "component=bq") {
					t.Fatalf("cont66k stream(step=%d) failed: %q", step, got)
				}
			}
			directCont66k := sanitizeCollectorDiagnosticsWithExporterID(cont66k, nil, nil)
			if strings.Contains(directCont66k, "LEAK_CONT_66K") || !strings.Contains(directCont66k, "component=bq") {
				t.Fatalf("cont66k direct failed: %q", directCont66k)
			}

			const depth265k = 265 * 1024
			arrOverlong := `{"X-API-Key":` + strings.Repeat("[", depth265k) + "\n\"LEAK_OV_ARR\"\n" + strings.Repeat("]", depth265k) + "}\nlevel=info safe=1\n"
			contOverlong := "level=info token_json=" + strings.Repeat("{", depth265k) + "\n\"k2\":\"LEAK_OV_CONT\"\n" + strings.Repeat("}", depth265k) + "\nlevel=info safe=1\n"
			for _, ov := range []struct {
				name string
				in   string
				leak string
			}{
				{name: "overlong_arr_265k", in: arrOverlong, leak: "LEAK_OV_ARR"},
				{name: "overlong_cont_265k", in: contOverlong, leak: "LEAK_OV_CONT"},
			} {
				for _, step := range diagParityChunkSteps(len(ov.in), []int{0, 64}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeDiagBoundaryChunks(t, &buf, ov.in, step)
					got := buf.String()
					if strings.Contains(got, ov.leak) || !strings.Contains(got, "level=info safe=1") {
						t.Fatalf("%s stream(step=%d) failed: %q", ov.name, step, got)
					}
				}
			}
		})

		t.Run("item5_escaped_json_array_scalar_escaped_ws_terminator", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"null_followed_by_escaped_newline",
				`{"log":"{\"X-API-Key\":[null\n,\"SEC_1\"]}"}`+"\n",
				nil,
				[]string{"SEC_1"},
				nil,
				`{"log":"{\"X-API-Key\":[null\n,\"[REDACTED]\"]}"}`,
			)
			assertParity(
				t,
				"number_and_bool_followed_by_escaped_tab_cr",
				`{"log":"{\"X-API-Key\":[123\t,\"SEC_2\",true\r,\"SEC_3\"]}"}`+"\n",
				nil,
				[]string{"SEC_2", "SEC_3"},
				nil,
				`{"log":"{\"X-API-Key\":[123\t,\"[REDACTED]\",true\r,\"[REDACTED]\"]}"}`,
			)
		})

		t.Run("item6_escaped_json_pretty_ws_after_colon_and_roll_end", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"escaped_secret_array_escaped_nl_after_colon",
				`msg="{\"X-API-Key\":\n  [\"sk-probe-secret-alpha-12345\",\n  \"tok_probe_beta_67890_xyz\"]}" component=bq`+"\n",
				nil,
				[]string{"sk-probe-secret-alpha-12345", "tok_probe_beta_67890_xyz"},
				nil,
				`msg="{\"X-API-Key\":\n  [\"[REDACTED]\",\n  \"[REDACTED]\"]}" component=bq`,
			)
			assertParity(
				t,
				"escaped_secret_string_escaped_nl_after_colon",
				`msg="{\"api_key\":\n  \"sk-probe-secret-alpha-12345\"}" component=bq`+"\n",
				nil,
				[]string{"sk-probe-secret-alpha-12345"},
				nil,
				`msg="{\"api_key\":\n  \"[REDACTED]\"}" component=bq`,
			)
			assertParity(
				t,
				"escaped_auth_header_escaped_cr_tab_after_colon",
				`msg="{\"Authorization\":\r\t\"Bearer\n  tok_auth_esc_ws\"}" component=bq`+"\n",
				nil,
				[]string{"tok_auth_esc_ws"},
				nil,
				`msg="{\"Authorization\":\r\t\"Bearer\n  [REDACTED]\"}" component=bq`,
			)
			big265 := strings.Repeat("A", 265*1024)
			ovNested := `{"log":"{\"X-API-Key\":[\"` + big265 + `\",{\"nested_api_key\":\n  [\"SECRET_OVERLONG_NEST_ESC_WS\"]}]}"}` + "\nlevel=info ok=1\n"
			for _, step := range diagParityChunkSteps(len(ovNested), []int{0, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, ovNested, step)
				got := buf.String()
				if strings.Contains(got, "SECRET_OVERLONG_NEST_ESC_WS") || !strings.Contains(got, "level=info ok=1") {
					t.Fatalf("ovNested stream(step=%d) failed: %q", step, got)
				}
			}
		})

		t.Run("item7_multiline_json_bearer_newline_before_first_token", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"v4a_short_plain_json_non_indented_line3",
				"{\"Authorization\":\"Bearer\n  tok1\nNON_INDENTED_LINE3\"}\nlevel=info ok=1\n",
				nil,
				[]string{"tok1", "NON_INDENTED_LINE3"},
				nil,
				"{\"Authorization\":\"Bearer\n  [REDACTED]\n[REDACTED]\"}\nlevel=info ok=1",
			)
			assertParity(
				t,
				"v4a_4line_mid_and_end_non_indented",
				"{\"Authorization\":\"Bearer\n  tok1\nMID_NON_INDENTED\nEND_NON_INDENTED\"}\nlevel=info ok=1\n",
				nil,
				[]string{"tok1", "MID_NON_INDENTED", "END_NON_INDENTED"},
				nil,
				"{\"Authorization\":\"Bearer\n  [REDACTED]\n[REDACTED]\n[REDACTED]\"}\nlevel=info ok=1",
			)
			assertParity(
				t,
				"p2_v4_short_escaped_json_non_indented_line3",
				"level=info msg=\"{\\\"Authorization\\\":\\\"Bearer\n  tok1\nNON_INDENTED_ESC_LINE3\\\"}\" component=bq\nlevel=info ok=1\n",
				nil,
				[]string{"tok1", "NON_INDENTED_ESC_LINE3"},
				nil,
				"level=info msg=\"{\\\"Authorization\\\":\\\"Bearer\n  [REDACTED]\n[REDACTED]\\\"}\" component=bq\nlevel=info ok=1",
			)
			assertParity(
				t,
				"p3_4_escaped_nl_then_real_nl_non_indented",
				"{\"Authorization\":\"Bearer\\n\n  tok1\nNON_INDENTED_AFTER_ESC_NL\"}\nlevel=info ok=1\n",
				nil,
				[]string{"tok1", "NON_INDENTED_AFTER_ESC_NL"},
				nil,
				"{\"Authorization\":\"Bearer\\n\n  [REDACTED]\n[REDACTED]\"}\nlevel=info ok=1",
			)
			assertParity(
				t,
				"unclosed_json_bearer_still_preserves_after_line",
				"\"Authorization\": \"Bearer\nopaque_tok_1234\nok_after_preserved\n",
				nil,
				[]string{"opaque_tok_1234"},
				[]string{"ok_after_preserved"},
				"\"Authorization\": \"Bearer\n[REDACTED]\nok_after_preserved",
			)

			big265 := strings.Repeat("A", 265*1024)
			for _, ov := range []struct {
				name  string
				input string
				leak  string
			}{
				{
					name:  "v4e_overlong_plain_json_non_indented",
					input: "{\"Authorization\":\"Bearer \n" + big265 + "\nNON_INDENTED_OVERLONG\"}\nlevel=info ok=1\n",
					leak:  "NON_INDENTED_OVERLONG",
				},
				{
					name:  "v4j_overlong_plain_crlf_tab_non_indented",
					input: "{\"Authorization\":\"Bearer\r\n\t\r\n" + big265 + "\r\nNON_INDENTED_CRLF\"}\r\nlevel=info ok=1\r\n",
					leak:  "NON_INDENTED_CRLF",
				},
				{
					name:  "v4j_overlong_escaped_crlf_tab_non_indented",
					input: "level=info msg=\"{\\\"Authorization\\\":\\\"Bearer\r\n\t\r\n" + big265 + "\r\nNON_INDENTED_ESC_OVERLONG\\\"}\" component=bq\r\nlevel=info ok=1\r\n",
					leak:  "NON_INDENTED_ESC_OVERLONG",
				},
			} {
				t.Run(ov.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(ov.input, nil, nil)
					if strings.Contains(direct, ov.leak) || !strings.Contains(direct, "level=info ok=1") {
						t.Fatalf("%s direct failed: %q", ov.name, direct)
					}
					for _, step := range diagParityChunkSteps(len(ov.input), []int{0, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, ov.input, step)
						got := buf.String()
						if strings.Contains(got, ov.leak) || !strings.Contains(got, "level=info ok=1") {
							t.Fatalf("%s stream(step=%d) failed: %q", ov.name, step, got)
						}
					}
				})
			}
		})

		t.Run("item8_inner_token_json_inside_quoted_secret_or_array", func(t *testing.T) {
			t.Parallel()
			big265 := strings.Repeat("A", 265*1024)
			p32 := "{\"X-API-Key\":[\n  \"" + big265 + "\",\n  \"prefix token_json={\",\n  \"x}\",\n  \"LEAKED_AFTER_OVERLONG_EXITCONT\"\n]}\nlevel=info safe=1\n"
			directP32 := sanitizeCollectorDiagnosticsWithExporterID(p32, nil, nil)
			if strings.Contains(directP32, "LEAKED_AFTER_OVERLONG_EXITCONT") || !strings.Contains(directP32, "level=info safe=1") {
				t.Fatalf("p3_2 direct failed: %q", directP32)
			}
			for _, step := range diagParityChunkSteps(len(p32), []int{0, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, p32, step)
				got := buf.String()
				if strings.Contains(got, "LEAKED_AFTER_OVERLONG_EXITCONT") || !strings.Contains(got, "level=info safe=1") {
					t.Fatalf("p3_2 stream(step=%d) failed: %q", step, got)
				}
			}

			assertParity(
				t,
				"v1f_valid_escaped_quotes_inside_password_string",
				`{"password":"prefix token_json={`+"\n"+`  \"k\":\"v\"`+"\n"+`}`+"\n"+`LEAKED_PW_LINE4"}`+"\nlevel=info safe=visible\n",
				nil,
				[]string{"LEAKED_PW_LINE4", "prefix token_json"},
				nil,
				`{"password":"[REDACTED]"}`+"\nlevel=info safe=visible",
			)
			assertParity(
				t,
				"v1f_logfmt_escaped_password_with_inner_token_json",
				"level=info msg=\"{\\\"password\\\":\\\"prefix token_json={\n  \\\\\\\"k\\\\\\\":\\\\\\\"v\\\\\\\"\n}\nLEAKED_PW_LINE4\\\"}\" component=bq\nlevel=info safe=visible\n",
				nil,
				[]string{"LEAKED_PW_LINE4"},
				[]string{"component=bq", "level=info safe=visible"},
				"level=info msg=\"{\\\"password\\\":\\\"[REDACTED]\\\"}\" component=bq\nlevel=info safe=visible",
			)
			assertParity(
				t,
				"v1e_secret_array_with_token_json_preserves_trailing_plain_line",
				"{\"X-API-Key\":[\n  \"msg token_json={\",\n  \"ELEM_2\"\n]}\nplain status line should survive\n",
				nil,
				[]string{"ELEM_2", "token_json"},
				nil,
				"{\"X-API-Key\":[\n  \"[REDACTED]\",\n  \"[REDACTED]\"\n]}\nplain status line should survive",
			)
		})

		t.Run("item9_overlong_secret_array_stray_close_bracket_in_obj", func(t *testing.T) {
			t.Parallel()
			big265 := strings.Repeat("A", 265*1024)
			v2f := `{"X-API-Key":[{"note":"` + big265 + "\" ]\n" + `,"k":"ok"},"LEAK_ON_MALFORMED_BRACKET"]}` + "\nlevel=info ok=1\n"
			direct := sanitizeCollectorDiagnosticsWithExporterID(v2f, nil, nil)
			if strings.Contains(direct, "LEAK_ON_MALFORMED_BRACKET") || !strings.Contains(direct, `,"k":"ok"`) || !strings.Contains(direct, "level=info ok=1") {
				t.Fatalf("v2f direct failed: %q", direct)
			}
			for _, step := range diagParityChunkSteps(len(v2f), []int{0, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, v2f, step)
				got := buf.String()
				if strings.Contains(got, "LEAK_ON_MALFORMED_BRACKET") || !strings.Contains(got, `,"k":"ok"`) || !strings.Contains(got, "level=info ok=1") {
					t.Fatalf("v2f stream(step=%d) failed: %q", step, got)
				}
			}
		})

		t.Run("item10_linear_time_single_line_arrays_and_escaped_array", func(t *testing.T) {
			measureLinear := func(name, small, large, badSub string) {
				t.Helper()
				measure := func(in string) time.Duration {
					_ = sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
					best := time.Duration(1<<62 - 1)
					for range 3 {
						start := time.Now()
						got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
						d := time.Since(start)
						if strings.Contains(got, badSub) || !strings.Contains(got, "[REDACTED]") {
							t.Fatalf("%s probe leaked %q", name, badSub)
						}
						if d < best {
							best = d
						}
					}
					return best
				}
				dSmall := measure(small)
				dLarge := measure(large)
				t.Logf("%s: n=150=%v n=1200=%v", name, dSmall, dLarge)
				maxLinear := max(50*time.Millisecond, 24*dSmall)
				if dLarge > maxLinear || dLarge > 3*time.Second {
					t.Fatalf("%s exceeded linear bound: n=150=%v n=1200=%v (max=%v)", name, dSmall, dLarge, maxLinear)
				}
			}
			measureLinear(
				"single_line_repeated_plain_secret_arrays",
				strings.Repeat(`{"X-API-Key":["a"]},`, 150)+`{"password":"TAIL"`+"\n",
				strings.Repeat(`{"X-API-Key":["a"]},`, 1200)+`{"password":"TAIL"`+"\n",
				"TAIL",
			)
			measureLinear(
				"single_line_escaped_json_secret_array",
				`level=info msg="{\"X-API-Key\":[`+strings.Repeat(`\"a\",`, 150)+`\"TAIL\"]}" component=bq`+"\n",
				`level=info msg="{\"X-API-Key\":[`+strings.Repeat(`\"a\",`, 1200)+`\"TAIL\"]}" component=bq`+"\n",
				"TAIL",
			)
		})

		t.Run("item11_escaped_array_before_plain_array_same_line", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"escaped_then_plain_array_then_open_password",
				"msg=\"{\\\"X-API-Key\\\":[\\\"ESC_SEC\\\"]}\" {\"X-API-Key\":[\"PLAIN_SEC\"],\"password\":\"OPEN\nNEXT_PW\"}\nlevel=info ok=1\n",
				nil,
				[]string{"ESC_SEC", "PLAIN_SEC", "OPEN", "NEXT_PW"},
				nil,
				"msg=\"{\\\"X-API-Key\\\":[\\\"[REDACTED]\\\"]}\" {\"X-API-Key\":[\"[REDACTED]\"],\"password\":\"[REDACTED]\"}\nlevel=info ok=1",
			)
		})

		t.Run("item12_overlong_stale_auth_unicode_escape_mode", func(t *testing.T) {
			t.Parallel()
			big265 := strings.Repeat("A", 265*1024)
			for _, tc := range []struct {
				name  string
				input string
				leak  string
				keep  string
			}{
				{
					name:  "aborted_u00_then_closed_bearer_ws_preserves_next_line",
					input: `{"Authorization":"` + `\u00zz` + big265 + `","Authorization":"Bearer   "` + "\nok_next_line\n",
					keep:  "ok_next_line",
				},
				{
					name:  "aborted_u00_then_newline_bearer_disarms_plain_open",
					input: `{"Authorization":"` + `\u00zz` + big265 + `","Authorization":"Bearer   ` + "\n  tok1_line2_secret\nok_after_preserved\n",
					leak:  "tok1_line2_secret",
					keep:  "ok_after_preserved",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					if (tc.leak != "" && strings.Contains(direct, tc.leak)) || !strings.Contains(direct, tc.keep) {
						t.Fatalf("%s direct failed: %q", tc.name, direct)
					}
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if (tc.leak != "" && strings.Contains(got, tc.leak)) || !strings.Contains(got, tc.keep) {
							t.Fatalf("%s stream(step=%d) failed: %q", tc.name, step, got)
						}
					}
				})
			}
		})

		t.Run("item13_scram_plus_and_colon_http_auth_headers", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "logfmt_scram_sha_256_plus",
					line:      "level=info authorization=SCRAM-SHA-256-PLUS sid=01234567, data=c2VjcmV0X3NjcmFtX3BheWxvYWQ== component=bq\n",
					forbidden: []string{"01234567", "c2VjcmV0X3NjcmFtX3BheWxvYWQ"},
					wantExact: "level=info authorization=[REDACTED] component=bq",
				},
				{
					name:      "logfmt_scram_sha_1_plus",
					line:      "level=info authorization=SCRAM-SHA-1-PLUS sid=0123, data=YWJj component=bq\n",
					forbidden: []string{"0123", "YWJj"},
					wantExact: "level=info authorization=[REDACTED] component=bq",
				},
				{
					name:      "colon_http_scram_sha_256_single_quoted",
					line:      "Authorization: SCRAM-SHA-256 data='c2stcHJvYmUtc2VjcmV0LWFscGhh'\n",
					forbidden: []string{"c2stcHJvYmUtc2VjcmV0LWFscGhh"},
					wantExact: "Authorization: [REDACTED]",
				},
				{
					name:      "colon_http_hoba_single_quoted",
					line:      "Authorization: HOBA result='hoba_secret_tok=='\n",
					forbidden: []string{"hoba_secret_tok"},
					wantExact: "Authorization: [REDACTED]",
				},
				{
					name:      "colon_http_proxy_scram_sha_256_plus",
					line:      "Proxy-Authorization: SCRAM-SHA-256-PLUS sid=0123, data=c2VjcmV0\n",
					forbidden: []string{"0123", "c2VjcmV0"},
					wantExact: "Proxy-Authorization: [REDACTED]",
				},
				{
					name:      "colon_http_inside_logfmt_msg_preserves_trailing_component",
					line:      "level=info msg=\"Authorization: Basic 'dTpwdw=='\" component=bq\n",
					forbidden: []string{"dTpwdw"},
					wantExact: "level=info msg=\"Authorization: [REDACTED]\" component=bq",
				},
				{
					name:      "colon_http_benign_prose_not_redacted",
					line:      "Authorization: basic check failed\nnon_authorization: keep_me\n",
					forbidden: nil,
					wantExact: "Authorization: basic check failed\nnon_authorization: keep_me",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})
	})

	t.Run("13_s4_review_regressions", func(t *testing.T) {
		t.Run("item1_overlong_tracker_no_false_cred_container", func(t *testing.T) {
			t.Parallel()
			big265 := strings.Repeat("a", 265*1024)
			for _, tc := range []struct {
				name  string
				input string
				leak  string
				keep  []string
			}{
				{
					name:  "overlong_json_obj_line_lead_brace_with_embedded_token_json",
					input: `{"pad":"` + big265 + `", "api_key":"LEAK_OVERLONG_OBJ", "note":" token_json={ "}` + "\nlevel=info safe_tail=keep_me\n",
					leak:  "LEAK_OVERLONG_OBJ",
					keep:  []string{"level=info safe_tail=keep_me"},
				},
				{
					name:  "overlong_plain_secret_open_with_embedded_token_json",
					input: `{"password":"` + big265 + ` token_json={", "ok":"1"}` + "\nlevel=info safe_next=keep_quoted\n",
					leak:  big265[:16],
					keep:  []string{"level=info safe_next=keep_quoted"},
				},
				{
					name:  "overlong_secret_array_with_embedded_token_json_field",
					input: `level=info secret=["` + big265 + `", " token_json={"` + "\n]\nlevel=info safe_after_arr=1\n",
					leak:  big265[:16],
					keep:  []string{"level=info safe_after_arr=1"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					if tc.leak != "" && strings.Contains(direct, tc.leak) {
						t.Fatalf("%s direct leaked %q:\n%s", tc.name, tc.leak, direct)
					}
					for _, req := range tc.keep {
						if !strings.Contains(direct, req) {
							t.Fatalf("%s direct missing %q:\n%s", tc.name, req, direct)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if tc.leak != "" && strings.Contains(got, tc.leak) {
							t.Fatalf("%s stream(step=%d) leaked %q:\n%s", tc.name, step, tc.leak, got)
						}
						for _, req := range tc.keep {
							if !strings.Contains(got, req) {
								t.Fatalf("%s stream(step=%d) missing %q:\n%s", tc.name, step, req, got)
							}
						}
					}
					// Hybrid split: large prefix chunk + 1-byte tail around newline boundary.
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					splitAt := min(len(tc.input), 260*1024)
					if _, err := buf.Write([]byte(tc.input[:splitAt])); err != nil {
						t.Fatalf("%s hybrid prefix write: %v", tc.name, err)
					}
					writeDiagBoundaryChunks(t, &buf, tc.input[splitAt:], 1)
					gotHybrid := buf.String()
					if tc.leak != "" && strings.Contains(gotHybrid, tc.leak) {
						t.Fatalf("%s stream(hybrid step=1) leaked %q:\n%s", tc.name, tc.leak, gotHybrid)
					}
					for _, req := range tc.keep {
						if !strings.Contains(gotHybrid, req) {
							t.Fatalf("%s stream(hybrid step=1) missing %q:\n%s", tc.name, req, gotHybrid)
						}
					}
				})
			}
		})

		t.Run("item2_unclosed_entry_auth_quote_standalone_creds", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"unclosed_auth_quote_line_redacts_password_and_basic_before_fresh_record",
				"{\"Authorization\":\"Bearer \npassword=LEAK_UNCLOSED_PW Authorization: Basic dXNlcjpwYXNz\n2026-11-30T00:00:00Z INFO after=ok\n",
				nil,
				[]string{"LEAK_UNCLOSED_PW", "dXNlcjpwYXNz"},
				[]string{"2026-11-30T00:00:00Z INFO after=ok"},
				"{\"Authorization\":\"Bearer \n[REDACTED] Authorization: [REDACTED]\n2026-11-30T00:00:00Z INFO after=ok",
			)
			assertParity(
				t,
				"open_auth_quote_not_hijacked_by_inner_cred_container_before_close",
				"{\"Authorization\":\"Bearer \ntok_part password=INNER_PW token_json={\n\" component=bq\nlevel=info safe_next=1\n",
				nil,
				[]string{"tok_part", "INNER_PW"},
				[]string{"component=bq", "level=info safe_next=1"},
				"{\"Authorization\":\"Bearer \n[REDACTED]\n\" component=bq\nlevel=info safe_next=1",
			)
		})

		t.Run("item3_secret_array_inner_envelope_and_nested_masks", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"unredacted_array_obj_sibling_with_nested_token_json_preserves_outer_array_exit",
				"level=info token_json=[\n  {\"note\":\"keep_note\", \"api_key\":\"LEAK_NESTED\"}\n, \"LEAK_OUTER_ELEM\"] component=bq\n",
				nil,
				[]string{"LEAK_NESTED", "LEAK_OUTER_ELEM"},
				[]string{"component=bq"},
				"level=info token_json=[REDACTED]\n[REDACTED]\n[REDACTED] component=bq",
			)
			assertParity(
				t,
				"same_line_secret_array_with_inner_obj_and_trailing_safe_field",
				`{"X-API-Key":["SAFE_A", {"note":"safe_b token_json={", "api_key":"LEAK_SAME_LINE"}, "SECRET_C"], "safe_tail":"KEEP_TAIL"}`+"\n",
				nil,
				[]string{"SAFE_A", "LEAK_SAME_LINE", "SECRET_C"},
				[]string{`"safe_tail":"KEEP_TAIL"`},
				`{"X-API-Key":["[REDACTED]", {"note":"safe_b token_json={", "api_key":"[REDACTED]"}, "[REDACTED]"], "safe_tail":"KEEP_TAIL"}`,
			)
			assertParity(
				t,
				"closed_entry_array_does_not_leak_unredacted_tail_api_key",
				"level=info token_json=[\"FIRST\"\n] {\"note\":\"safe_note\",\"api_key\":\"LEAK_TAIL_OBJ\"}\nlevel=info after=ok\n",
				nil,
				[]string{"FIRST", "LEAK_TAIL_OBJ"},
				[]string{"level=info after=ok"},
				"level=info token_json=[REDACTED]\n[REDACTED] {\"note\":\"safe_note\",\"api_key\":\"[REDACTED]\"}\nlevel=info after=ok",
			)
		})

		t.Run("item4_pend_auth_quote_multiline_recovery", func(t *testing.T) {
			t.Parallel()
			extraML := []string{"ML_S4_PART1\nML_S4_PART2"}
			assertParity(
				t,
				"multiline_literal_triggers_recovery_preserving_auth_quote",
				"{\"Authorization\":\"Bearer \ntok_auth_1\ntok_auth_2\"}\nML_S4_PART1\nML_S4_PART2 tail_safe=1\n",
				extraML,
				[]string{"tok_auth_1", "tok_auth_2", "ML_S4_PART1", "ML_S4_PART2"},
				[]string{"tail_safe=1"},
				"",
			)
			assertParity(
				t,
				"multiline_literal_crossing_c_pref_with_pending_auth_quote",
				"level=info msg=\"{\"Authorization\":\"Bearer \nML_S4_PART1\nML_S4_PART2 tok_tail\"}\" component=bq\n",
				extraML,
				[]string{"ML_S4_PART1", "ML_S4_PART2", "tok_tail"},
				[]string{"component=bq"},
				"",
			)
		})

		t.Run("item6_http_auth_schemes_escaped_quotes_and_prose_bounds", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "signature_scheme_json_escaped_quotes",
					line:      `{"msg":"Authorization: Signature keyId=\"my-key\",algorithm=\"hmac-sha256\",headers=\"(request-target) host date\",signature=\"Base64Sig==\""}` + "\n",
					forbidden: []string{"my-key", "Base64Sig"},
					wantExact: `{"msg":"Authorization: [REDACTED]"}`,
				},
				{
					name:      "digest_scheme_json_escaped_quotes",
					line:      `{"msg":"Authorization: Digest username=\"alice\", realm=\"app\", nonce=\"dcd98b71\", uri=\"/dir\", response=\"6629f\""}` + "\n",
					forbidden: []string{"alice", "dcd98b71", "6629f"},
					wantExact: `{"msg":"Authorization: [REDACTED]"}`,
				},
				{
					name:      "token_scheme_quoted_and_unquoted",
					line:      `Authorization: Token token="ghp_SecretTok123"` + "\n" + `Authorization: Token token=tok_abc_123` + "\n",
					forbidden: []string{"ghp_SecretTok123", "tok_abc_123"},
					wantExact: "Authorization: [REDACTED]\nAuthorization: [REDACTED]",
				},
				{
					name:      "basic_escaped_quote_with_trailing_prose",
					line:      `{"msg":"Authorization: Basic \"dXNlcjpwYXNz\" rejected"}` + "\n",
					forbidden: []string{"dXNlcjpwYXNz"},
					wantExact: `{"msg":"Authorization: [REDACTED] rejected"}`,
				},
				{
					name:      "basic_with_trailing_status_code_prose",
					line:      "Authorization: Basic dXNlcjpwYXNz (401)\nAuthorization: Basic dXNlcjpwYXNz expired\n",
					forbidden: []string{"dXNlcjpwYXNz"},
					wantExact: "Authorization: [REDACTED] (401)\nAuthorization: [REDACTED] expired",
				},
				{
					name:      "lowercase_prose_words_not_overredacted",
					line:      "Authorization: Basic unauthorized\nAuthorization: Basic mismatch.\nAuthorization: Basic check\n",
					forbidden: nil,
					wantExact: "Authorization: Basic unauthorized\nAuthorization: Basic mismatch.\nAuthorization: Basic check",
				},
				{
					name:      "logfmt_authorization_basic_comma_component",
					line:      "level=info authorization=Basic dXNlcjpwYXNz, component=bq\n",
					forbidden: []string{"dXNlcjpwYXNz"},
					wantExact: "level=info authorization=[REDACTED], component=bq",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("item7_single_line_escaped_nl_json_bearer", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"plain_json_bearer_escaped_nl_token",
				`{"Authorization":"Bearer\nmy-secret-token"}`+"\n",
				nil,
				[]string{"my-secret-token"},
				[]string{`{"Authorization":"Bearer`},
				`{"Authorization":"Bearer\n[REDACTED]"}`,
			)
			assertParity(
				t,
				"plain_json_bearer_tok1_then_non_indented_escaped_nl_tok2",
				`{"Authorization":"Bearer tok1\nnon-indented-tok2"}`+"\n",
				nil,
				[]string{"tok1", "non-indented-tok2"},
				nil,
				`{"Authorization":"Bearer [REDACTED]"}`,
			)
			assertParity(
				t,
				"logfmt_escaped_json_bearer_double_escaped_nl",
				`level=info msg="{\"Authorization\":\"Bearer\\ntok1\\ntok2\"}" component=bq`+"\n",
				nil,
				[]string{"tok1", "tok2"},
				[]string{"component=bq"},
				`level=info msg="{\"Authorization\":\"Bearer\\n[REDACTED]\"}" component=bq`,
			)
			assertParity(
				t,
				"regression_bearer_trailing_nl_only_preserved",
				`{"Authorization":"Bearer ab\n"}`+"\n",
				nil,
				[]string{"ab"},
				nil,
				`{"Authorization":"Bearer [REDACTED]\n"}`,
			)
			assertParity(
				t,
				"multiline_bearer_multiple_escaped_nl_lines",
				`{"Authorization":"Bearer\n\n`+"\n  SECRET_AFTER_NL_NL\n\"}\nlevel=info ok=1\n",
				nil,
				[]string{"SECRET_AFTER_NL_NL"},
				[]string{"level=info ok=1"},
				"",
			)
		})

		t.Run("item8_14_15_pem_inside_open_auth_quote_and_overlong", func(t *testing.T) {
			t.Parallel()
			checkDirectAndStreamPEM := func(t *testing.T, name, in, wantDirect string, forbidden, requiredStream []string) {
				t.Helper()
				direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil))
				if wantDirect != "" && direct != wantDirect {
					t.Fatalf("%s direct = %q, want %q", name, direct, wantDirect)
				}
				for _, bad := range forbidden {
					if strings.Contains(direct, bad) {
						t.Fatalf("%s direct leaked %q:\n%s", name, bad, direct)
					}
				}
				for _, step := range diagParityChunkSteps(len(in), []int{0, 1, 64}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeDiagBoundaryChunks(t, &buf, in, step)
					got := buf.String()
					for _, bad := range forbidden {
						if strings.Contains(got, bad) {
							t.Fatalf("%s stream(step=%d) leaked %q:\n%s", name, step, bad, got)
						}
					}
					for _, req := range requiredStream {
						if !strings.Contains(got, req) {
							t.Fatalf("%s stream(step=%d) missing %q:\n%s", name, step, req, got)
						}
					}
				}
			}
			checkDirectAndStreamPEM(
				t,
				"auth_quote_closes_mid_line_before_pem",
				"{\"Authorization\":\"Bearer \ntok_part\" -----BEGIN RSA PRIVATE KEY-----\nPEM_BODY_SECRET\n-----END RSA PRIVATE KEY----- after=SAFE_AFTER\n",
				"{\"Authorization\":\"Bearer \n[REDACTED]\" [REDACTED] after=SAFE_AFTER",
				[]string{"tok_part", "PEM_BODY_SECRET"},
				[]string{"[REDACTED_PRIVATE_KEY]", "after=SAFE_AFTER"},
			)
			checkDirectAndStreamPEM(
				t,
				"pem_inside_open_auth_quote_closes_after_pem_empty_tail",
				"{\"Authorization\":\"Bearer \ntok_before -----BEGIN RSA PRIVATE KEY-----\nPEM_BODY_SECRET\n-----END RSA PRIVATE KEY-----\"}\nlevel=info safe_next=1\n",
				"",
				[]string{"tok_before", "PEM_BODY_SECRET"},
				[]string{"[REDACTED_PRIVATE_KEY]", "\"}\nlevel=info safe_next=1"},
			)
			checkDirectAndStreamPEM(
				t,
				"inline_pem_on_auth_quote_closing_line_preserves_marker",
				"{\"Authorization\":\"Bearer \n-----BEGIN RSA PRIVATE KEY-----INLINE_PEM_BODY-----END RSA PRIVATE KEY-----\"}\nlevel=info safe_next=1\n",
				"",
				[]string{"INLINE_PEM_BODY"},
				[]string{"[REDACTED_PRIVATE_KEY]\"", "level=info safe_next=1"},
			)
			checkDirectAndStreamPEM(
				t,
				"pem_inside_open_auth_quote_closes_after_pem_with_secret_tail",
				"{\"Authorization\":\"Bearer \ntok_before -----BEGIN RSA PRIVATE KEY-----\nPEM_BODY_SECRET\n-----END RSA PRIVATE KEY----- tok_after\"}\nlevel=info safe_next=1\n",
				"",
				[]string{"tok_before", "PEM_BODY_SECRET", "tok_after"},
				[]string{"level=info safe_next=1"},
			)

			big265 := strings.Repeat("B", 265*1024)
			overlongLogfmtAuth := `level=info pad="` + big265 + `" msg="{\"Authorization\":\"Bearer` + "\n" +
				"  SECRET_OVERLONG_LOGFMT_AUTH\n" +
				`\"}" component=bq` + "\n" +
				"level=info ok=1\n"
			for _, step := range diagParityChunkSteps(len(overlongLogfmtAuth), []int{0, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, overlongLogfmtAuth, step)
				got := buf.String()
				if strings.Contains(got, "SECRET_OVERLONG_LOGFMT_AUTH") {
					t.Fatalf("item15 overlong(step=%d) leaked secret:\n%s", step, got)
				}
				for _, req := range []string{"component=bq", "level=info ok=1"} {
					if !strings.Contains(got, req) {
						t.Fatalf("item15 overlong(step=%d) missing %q:\n%s", step, req, got)
					}
				}
			}
		})

		t.Run("item9_case_c_cred_container_tail_with_token_json", func(t *testing.T) {
			t.Parallel()
			in := "level=info credentials={\n" +
				"  \"k\": \"V1\"\n" +
				`} {"api_key":"INNER_VAL token_json={","tail":"SAFE_TAIL"}` + "\n" +
				"level=info ok=1\n"
			assertParity(
				t,
				"cred_container_closes_before_token_json_payload",
				in,
				nil,
				[]string{"V1", "INNER_VAL"},
				[]string{`"tail":"SAFE_TAIL"`, "level=info ok=1"},
				"",
			)
			inArr := "level=info credentials={\n" +
				"  \"k\": \"V1\"\n" +
				`} {"X-API-Key":["S1", {"note":"safe_b", "api_key":"S_NEST"}, "S2"], "tail":"SAFE_TAIL"}` + "\n" +
				"level=info ok=1\n"
			assertParity(
				t,
				"cred_container_closes_before_secret_array_tail",
				inArr,
				nil,
				[]string{"V1", "S1", "S_NEST", "S2"},
				[]string{`"note":"safe_b"`, `"tail":"SAFE_TAIL"`, "level=info ok=1"},
				"",
			)
		})

		t.Run("item10_comma_separated_logfmt_and_step11", func(t *testing.T) {
			t.Parallel()
			cases := []struct {
				name      string
				in        string
				forbidden []string
				required  []string
			}{
				{
					name:      "unquoted_comma_before_logfmt_auth_quote_close_with_comma_secret",
					in:        `component=bq,log="{\"Authorization\":\"Bearer` + "\n" + `tok1\"}",secret=S4_COMMA_SEC` + "\n" + "level=info next=1\n",
					forbidden: []string{"tok1", "S4_COMMA_SEC"},
					required:  []string{"component=bq", "level=info next=1"},
				},
				{
					name:      "quoted_comma_before_logfmt_auth_quote",
					in:        `level=info msg="hello",log="{\"Authorization\":\"Bearer ` + "\n" + `tok_line2` + "\n" + `\"", after=ok` + "\n",
					forbidden: []string{"tok_line2"},
					required:  []string{"level=info", "after=ok"},
				},
				{
					name:      "pending_quoted_secret_bare_close_with_comma_secret",
					in:        `level=info msg="{\"secret\":\"v1` + "\n" + `line2\"}",secret=S4_TAIL_PW` + "\n" + "level=info next=1\n",
					forbidden: []string{"v1", "line2", "S4_TAIL_PW"},
					required:  []string{"level=info next=1"},
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					direct := assertParity(t, tc.name, tc.in, nil, tc.forbidden, tc.required, "")
					var buf11 BoundedDiagBuffer
					buf11.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeDiagBoundaryChunks(t, &buf11, tc.in, 11)
					if got11 := buf11.String(); got11 != direct {
						t.Fatalf("%s step=11 mismatch:\ngot:\n%s\nwant:\n%s", tc.name, got11, direct)
					}
				})
			}
		})

		t.Run("item11_overlong_escaped_bearer_newlines", func(t *testing.T) {
			t.Parallel()
			big265 := strings.Repeat("C", 265*1024)
			for _, tc := range []struct {
				name  string
				input string
				leak  string
				keep  string
			}{
				{
					name:  "overlong_plain_json_bearer_escaped_nl_nl",
					input: `{"pad":"` + big265 + `","Authorization":"Bearer\n\n` + "\n  SECRET_OVERLONG_PLAIN_NL\n\"}\nok_after=1\n",
					leak:  "SECRET_OVERLONG_PLAIN_NL",
					keep:  "ok_after=1",
				},
				{
					name:  "overlong_escaped_json_bearer_double_escaped_u000a",
					input: `level=info msg="{\"pad\":\"` + big265 + `\",\"Authorization\":\"Bearer\\u000a\\n` + "\n  SECRET_OVERLONG_ESC_NL\n\\\"}" + `"` + "\nok_esc_after=1\n",
					leak:  "SECRET_OVERLONG_ESC_NL",
					keep:  "ok_esc_after=1",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					if strings.Contains(direct, tc.leak) || !strings.Contains(direct, tc.keep) {
						t.Fatalf("%s direct failed:\n%s", tc.name, direct)
					}
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if strings.Contains(got, tc.leak) || !strings.Contains(got, tc.keep) {
							t.Fatalf("%s stream(step=%d) failed:\n%s", tc.name, step, got)
						}
					}
				})
			}
		})

		t.Run("item12_errno_colon_path_safety_and_stripping", func(t *testing.T) {
			t.Parallel()
			assertParity(
				t,
				"nested_errno_without_inner_path_strips_at_first_errno",
				"credentials: open /etc/secret.conf: permission denied: no such file or directory\n",
				nil,
				[]string{"/etc/secret.conf"},
				[]string{": permission denied: no such file or directory"},
				"credentials: open [REDACTED]: permission denied: no such file or directory",
			)
			assertParity(
				t,
				"wrapped_inner_secret_path_not_exposed_by_outer_errno",
				"credentials: open /tmp/a: permission denied: /secret/key.json: no such file or directory\n",
				nil,
				[]string{"/tmp/a", "/secret/key.json"},
				nil,
				"credentials: open [REDACTED]: no such file or directory",
			)
		})

		t.Run("linear_time_probes_s4", func(t *testing.T) {
			measureLinear := func(name string, runOnce func(n int)) {
				t.Helper()
				measure := func(n int) time.Duration {
					runOnce(n)
					best := time.Duration(1<<62 - 1)
					for range 3 {
						start := time.Now()
						runOnce(n)
						d := time.Since(start)
						if d < best {
							best = d
						}
					}
					return best
				}
				dSmall := measure(150)
				dLarge := measure(1200)
				t.Logf("%s: n=150=%v n=1200=%v", name, dSmall, dLarge)
				maxLinear := max(50*time.Millisecond, 24*dSmall)
				if dLarge > maxLinear || dLarge > 3*time.Second {
					t.Fatalf("%s exceeded linear bound: n=150=%v n=1200=%v (max=%v)", name, dSmall, dLarge, maxLinear)
				}
			}

			measureLinear("1_unbalanced_cred_containers", func(n int) {
				in := strings.Repeat("credentials={foo=1 ", n) + "password=LINEAR_PW\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
				if strings.Contains(got, "LINEAR_PW") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("unbalanced_cred_containers failed")
				}
			})

			measureLinear("2_colon_http_auth_invalid_tokens", func(n int) {
				in := strings.Repeat("Authorization: Basic tok rejected ", n) + "Authorization: Basic dXNlcjpwYXNz\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
				if strings.Contains(got, "dXNlcjpwYXNz") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("colon_http_auth_invalid_tokens failed")
				}
			})

			measureLinear("3_many_errno_colons", func(n int) {
				in := "credentials: open /tmp/cred.json" + strings.Repeat(": broken", n) + ": invalid json\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
				if strings.Contains(got, "/tmp/cred.json") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("many_errno_colons failed")
				}
			})

			measureLinear("4_many_short_fold_deferrals", func(n int) {
				in := "{\"Authorization\":\"Bearer \n" + strings.Repeat("a\n", n) + "\"}\n"
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, in, 64)
				got := buf.String()
				if strings.Contains(got, "\na\n") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("many_short_fold_deferrals failed")
				}
			})
		})
	})

	t.Run("14_s5_review_regressions", func(t *testing.T) {
		t.Run("item1_active_pending_fold_overlap_no_panic_and_parity", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name  string
				input string
				leaks []string
				want  string
			}{
				{
					name:  "overlapping_short_and_auth_fold_no_trailing_nl",
					input: "{\"Authorization\":\"Bearer \n  ab\n  cdefgh\"}",
					leaks: []string{"ab", "cdefgh"},
					want:  "{\"Authorization\":\"Bearer \n  [REDACTED]\n  [REDACTED]\"}",
				},
				{
					name:  "overlapping_short_and_auth_fold_with_trailing_nl",
					input: "{\"Authorization\":\"Bearer \n  ab\n  cdefgh\"}\n",
					leaks: []string{"ab", "cdefgh"},
					want:  "{\"Authorization\":\"Bearer \n  [REDACTED]\n  [REDACTED]\"}",
				},
				{
					name:  "short_only_indented_auth_fold_no_trailing_nl",
					input: "{\"Authorization\":\"Bearer \n  ab\n  cd\"}",
					leaks: []string{"ab", "cd"},
					want:  "{\"Authorization\":\"Bearer \n  [REDACTED]\n[REDACTED]\"}",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					for _, bad := range tc.leaks {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q:\n%s", tc.name, bad, direct)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 1, 7, 11, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.leaks {
							if strings.Contains(got, bad) {
								t.Fatalf("%s stream(step=%d) leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						if got != tc.want {
							t.Fatalf("%s stream(step=%d) mismatch:\ngot:\n%s\nwant:\n%s", tc.name, step, got, tc.want)
						}
					}
				})
			}
		})

		t.Run("item2_overlong_pem_inside_cred_container_retains_container", func(t *testing.T) {
			t.Parallel()
			big258 := strings.Repeat("a", 258*1024)
			for _, tc := range []struct {
				name      string
				input     string
				leak      string
				keep      string
				steps     []int
				runHybrid bool
			}{
				{
					name:      "overlong_container_pem_comma_after_close_quote",
					input:     `level=info token_json={"pad":"` + big258 + `","private_key":"-----BEGIN PRIVATE KEY-----` + "\nMIIE_BODY\n" + `-----END PRIVATE KEY-----",` + "\n  \"k2\": \"SECRET_AFTER_PEM_1\"\n} component=bq\n",
					leak:      "SECRET_AFTER_PEM_1",
					keep:      "component=bq",
					runHybrid: true,
				},
				{
					name:  "overlong_container_pem_no_comma_after_close_quote",
					input: `level=info token_json={"pad":"` + big258 + `","private_key":"-----BEGIN PRIVATE KEY-----` + "\nMIIE_BODY\n" + `-----END PRIVATE KEY-----"` + "\n  \"k2\": \"SECRET_AFTER_PEM_2\"\n} component=bq\n",
					leak:  "SECRET_AFTER_PEM_2",
					keep:  "component=bq",
					steps: []int{64},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					if strings.Contains(direct, tc.leak) || !strings.Contains(direct, tc.keep) {
						t.Fatalf("%s direct failed (leak=%v keep=%v):\n%s", tc.name, strings.Contains(direct, tc.leak), strings.Contains(direct, tc.keep), direct)
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if strings.Contains(got, tc.leak) || !strings.Contains(got, tc.keep) {
							t.Fatalf("%s stream(step=%d) failed:\n%s", tc.name, step, got)
						}
					}
					if tc.runHybrid {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						splitAt := max(0, len(tc.input)-256)
						if _, err := buf.Write([]byte(tc.input[:splitAt])); err != nil {
							t.Fatalf("%s hybrid write: %v", tc.name, err)
						}
						writeDiagBoundaryChunks(t, &buf, tc.input[splitAt:], 1)
						gotHybrid := buf.String()
						if strings.Contains(gotHybrid, tc.leak) || !strings.Contains(gotHybrid, tc.keep) {
							t.Fatalf("%s hybrid stream failed:\n%s", tc.name, gotHybrid)
						}
					}
				})
			}
		})

		t.Run("item3_multiline_secret_auth_defer_closes_on_passthrough_line", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				mlSecrets []string
				input     string
				leaks     []string
			}{
				{
					name:      "ml_auth_defer_unindented_no_trailing_nl",
					mlSecrets: []string{"ML_1\nML_2"},
					input:     "{\"Authorization\":\"Bearer \n  prefix ML_1\nML_2 UNINDENTED_AUTH_SECRET\n\"}",
					leaks:     []string{"ML_1", "ML_2", "UNINDENTED_AUTH_SECRET"},
				},
				{
					name:      "ml_auth_defer_unindented_with_trailing_nl",
					mlSecrets: []string{"ML_1\nML_2"},
					input:     "{\"Authorization\":\"Bearer \n  prefix ML_1\nML_2 UNINDENTED_AUTH_SECRET\n\"}\n",
					leaks:     []string{"ML_1", "ML_2", "UNINDENTED_AUTH_SECRET"},
				},
				{
					name:      "ml_auth_defer_bearer_boundary_no_trailing_nl",
					mlSecrets: []string{"Bearer \nML_2"},
					input:     "log {\"Authorization\":\"Bearer \nML_2 UNINDENTED_AUTH_SECRET\n\"}",
					leaks:     []string{"ML_2", "UNINDENTED_AUTH_SECRET"},
				},
				{
					name:      "ml_auth_defer_short_fold_close_no_trailing_nl",
					mlSecrets: []string{"ML_1\nML_2"},
					input:     "{\"Authorization\":\"Bearer \n  prefix ML_1\nML_2 ab\n  cdefgh\"}",
					leaks:     []string{"ML_1", "ML_2", "ab", "cdefgh"},
				},
				{
					name:      "ml_auth_defer_closes_after_pem_end_passthrough_no_nl",
					mlSecrets: []string{"ML_1\nML_2"},
					input:     "{\"Authorization\":\"Bearer \n  prefix ML_1\nML_2 UNINDENTED_BEFORE_PEM\n-----BEGIN RSA PRIVATE KEY-----\nMIIE_BODY\n-----END RSA PRIVATE KEY-----\"}",
					leaks:     []string{"ML_1", "ML_2", "UNINDENTED_BEFORE_PEM", "MIIE_BODY"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, tc.mlSecrets, nil)
					for _, bad := range tc.leaks {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q:\n%s", tc.name, bad, direct)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 1, 7, 11, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.mlSecrets...)
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.leaks {
							if strings.Contains(got, bad) {
								t.Fatalf("%s stream(step=%d) leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
					}
				})
			}
		})

		t.Run("item4_pre_pem_auth_quote_defers_and_reopened_bearer_tail", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name  string
				input string
				leaks []string
			}{
				{
					name:  "unindented_before_pem_inside_open_auth_quote",
					input: "{\"Authorization\":\"Bearer \nUNINDENTED_BEFORE_PEM -----BEGIN RSA PRIVATE KEY-----\nPEM_BODY\n-----END RSA PRIVATE KEY-----\"}\n",
					leaks: []string{"UNINDENTED_BEFORE_PEM", "PEM_BODY"},
				},
				{
					name:  "tok1_plus_uncovered_tok_before_pem",
					input: "{\"Authorization\":\"Bearer \ntok1_secret tok_before -----BEGIN RSA PRIVATE KEY-----\nPEM_BODY\n-----END RSA PRIVATE KEY-----\"}\n",
					leaks: []string{"tok1_secret", "tok_before", "PEM_BODY"},
				},
				{
					name:  "indented_short_token_before_pem",
					input: "{\"Authorization\":\"Bearer \n  ab -----BEGIN RSA PRIVATE KEY-----\nPEM_BODY\n-----END RSA PRIVATE KEY-----\"}\n",
					leaks: []string{"ab ", "PEM_BODY"},
				},
				{
					name:  "closed_auth_then_reopened_bearer_before_pem_opener",
					input: "{\"Authorization\":\"Bearer \ntok1_secret\"} {\"Authorization\":\"Bearer -----BEGIN RSA PRIVATE KEY-----\nPEM_BODY\n-----END RSA PRIVATE KEY-----\n  AFTER_PEM_AUTH_SECRET\n\"}\n",
					leaks: []string{"tok1_secret", "PEM_BODY", "AFTER_PEM_AUTH_SECRET"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					for _, bad := range tc.leaks {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q:\n%s", tc.name, bad, direct)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 1, 7, 11, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.leaks {
							if strings.Contains(got, bad) {
								t.Fatalf("%s stream(step=%d) leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
					}
				})
			}
		})

		t.Run("item5_colon_http_auth_scheme_edge_cases_and_prose_preservation", func(t *testing.T) {
			t.Parallel()
			checkHTTPAuthParity := func(name, input string, forbidden, required []string, wantExact string) {
				t.Helper()
				t.Run(name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(input, nil, nil))
					for _, bad := range forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q:\n%s", name, bad, direct)
						}
					}
					for _, req := range required {
						if !strings.Contains(direct, req) {
							t.Fatalf("%s direct missing %q:\n%s", name, req, direct)
						}
					}
					if wantExact != "" && direct != wantExact {
						t.Fatalf("%s direct mismatch:\ngot:\n%s\nwant:\n%s", name, direct, wantExact)
					}
					for _, step := range diagParityChunkSteps(len(input), []int{0, 1, 7, 11, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, input, step)
						if got := buf.String(); got != direct {
							t.Fatalf("%s stream/direct mismatch (step=%d):\ngot:\n%s\nwant:\n%s", name, step, got, direct)
						}
					}
				})
			}

			checkHTTPAuthParity(
				"doubly_escaped_json_digest_logfmt",
				`msg="{\"err\":\"Authorization: Digest username=\\\"alice\\\", realm=\\\"corp\\\", nonce=\\\"NONCE_DBL_1\\\", response=\\\"RESP_DBL_1\\\"\"}"`+"\n",
				[]string{"alice", "corp", "NONCE_DBL_1", "RESP_DBL_1"},
				[]string{`Authorization: [REDACTED]\"}"`},
				`msg="{\"err\":\"Authorization: [REDACTED]\"}"`,
			)
			checkHTTPAuthParity(
				"doubly_escaped_json_signature_logfmt",
				`msg="{\"err\":\"Authorization: Signature keyId=\\\"k1\\\",headers=\\\"(request-target) host\\\",signature=\\\"SIG_DBL_1\\\"\"}"`+"\n",
				[]string{"k1", "SIG_DBL_1"},
				[]string{`Authorization: [REDACTED]\"}"`},
				`msg="{\"err\":\"Authorization: [REDACTED]\"}"`,
			)
			checkHTTPAuthParity(
				"lowercase_static_secret_8_to_19_chars",
				"Authorization: Basic mysecretapikey\nAuthorization: Token supersecretlocal\nAuthorization: ApiKey apikeysecretlocal\n",
				[]string{"mysecretapikey", "supersecretlocal", "apikeysecretlocal"},
				[]string{"Authorization: [REDACTED]"},
				"Authorization: [REDACTED]\nAuthorization: [REDACTED]\nAuthorization: [REDACTED]",
			)
			checkHTTPAuthParity(
				"lowercase_status_words_still_preserved",
				"Authorization: Basic unauthorized\nAuthorization: Basic mismatch.\nAuthorization: Basic check\nAuthorization: Negotiate unsupported\n",
				nil,
				nil,
				"Authorization: Basic unauthorized\nAuthorization: Basic mismatch.\nAuthorization: Basic check\nAuthorization: Negotiate unsupported",
			)
			checkHTTPAuthParity(
				"hmac_keyId_and_apikey_key_param",
				"Authorization: HMAC keyId=\"hmac-id-1\", signature=\"HMAC_SIG_SECRET\"\nAuthorization: ApiKey key=\"APIKEY_PARAM_SECRET\"\n",
				[]string{"hmac-id-1", "HMAC_SIG_SECRET", "APIKEY_PARAM_SECRET"},
				[]string{"Authorization: [REDACTED]"},
				"Authorization: [REDACTED]\nAuthorization: [REDACTED]",
			)
			checkHTTPAuthParity(
				"digest_space_before_comma",
				"Authorization: Digest username=\"alice\" , response=\"RESP_AFTER_SPC_COMMA\"\n",
				[]string{"alice", "RESP_AFTER_SPC_COMMA"},
				nil,
				"Authorization: [REDACTED]",
			)
			checkHTTPAuthParity(
				"quoted_base64_single_eq_and_digest_trailing_prose",
				"Authorization: Basic \"dXNlcjpwYXNz=\" rejected\nAuthorization: Digest username=\"alice\", response=\"RESP1\" status_safe_word\nlevel=info authorization=Digest username=\"alice\" , component=bq\n",
				[]string{"dXNlcjpwYXNz", "alice", "RESP1"},
				[]string{"rejected", "status_safe_word", "component=bq"},
				"Authorization: [REDACTED] rejected\nAuthorization: [REDACTED] status_safe_word\nlevel=info authorization=[REDACTED] , component=bq",
			)
		})

		t.Run("item6_json_token_json_false_container_and_non_cred_brace_recovery", func(t *testing.T) {
			t.Parallel()
			big258 := strings.Repeat("a", 258*1024)
			for _, tc := range []struct {
				name  string
				input string
				leaks []string
				keeps []string
				steps []int
				hyb   bool
			}{
				{
					name:  "timestamp_prefixed_overlong_json_with_note_token_json_and_multiline_api_key",
					input: `2026-11-30T00:00:00Z INFO {"pad":"` + big258 + `", "note":" token_json={ ", "api_key":"SECRET1` + "\n} SECRET2_IN_APIKEY\"\nlevel=info safe_tail=keep_me\n",
					leaks: []string{"SECRET1", "SECRET2_IN_APIKEY"},
					keeps: []string{"level=info safe_tail=keep_me"},
					hyb:   true,
				},
				{
					name:  "timestamp_prefixed_compact_json_with_note_token_json_and_multiline_api_key",
					input: `2026-11-30T00:00:00Z INFO {"pad":"compact_pad_value","note":" token_json={ ","api_key":"SECRET1` + "\n} SECRET2_IN_APIKEY\"\nlevel=info safe_tail=keep_me\n",
					leaks: []string{"SECRET1", "SECRET2_IN_APIKEY"},
					keeps: []string{"level=info safe_tail=keep_me"},
					steps: []int{0, 1, 7, 11, 64},
				},
				{
					name:  "timestamp_prefixed_closed_json_with_note_token_json_preserves_next_line",
					input: `2026-11-30T00:00:00Z INFO {"pad":"closed_pad_value", "note":" token_json={ "}` + "\nlevel=info safe_tail=keep_me\n",
					keeps: []string{"level=info safe_tail=keep_me"},
					steps: []int{0, 1, 7, 11, 64},
				},
				{
					name:  "top_level_overlong_json_array_with_note_token_json_preserves_next_line",
					input: `[{"pad":"` + big258 + `", "note":" token_json={ "}]` + "\nlevel=info safe_tail=keep_me\n",
					keeps: []string{"level=info safe_tail=keep_me"},
					steps: []int{64},
				},
				{
					name:  "logfmt_payload_overlong_json_with_note_token_json_preserves_next_line",
					input: `level=info payload={"pad":"` + big258 + `", "note":" token_json={ "}` + "\nlevel=info safe_tail=keep_me\n",
					keeps: []string{"level=info safe_tail=keep_me"},
					steps: []int{64},
				},
				{
					name:  "logfmt_payload_json_with_note_token_json_and_multiline_api_key",
					input: `level=info payload={"pad":"payload_pad_value", "note":" token_json={ ", "api_key":"SECRET1` + "\n} SECRET2_IN_APIKEY\"}\nlevel=info safe_tail=keep_me\n",
					leaks: []string{"SECRET1", "SECRET2_IN_APIKEY"},
					keeps: []string{"level=info safe_tail=keep_me"},
					steps: []int{0, 1, 7, 11, 64},
				},
				{
					name:  "overlong_err_non_json_brace_allows_later_token_json_container",
					input: `level=info err={oops ` + big258 + ` token_json={` + "\n  \"k2\":\"SECRET_AFTER_ERR_BRACE\"\n}\nlevel=info safe_tail=keep_me\n",
					leaks: []string{"SECRET_AFTER_ERR_BRACE"},
					keeps: []string{"level=info safe_tail=keep_me"},
					steps: []int{0, 64},
					hyb:   true,
				},
				{
					name:  "short_err_space_brace_and_broken_json_still_redact_token_json",
					input: "level=info err={ token_json={\"k\":\"SECRET_SPACE_BRACE\"}\n2026-11-30T00:00:00Z INFO {\"a\":1 token_json={\n  \"k2\":\"SECRET_BROKEN_JSON\"\n}\nlevel=info safe_tail=keep_me\n",
					leaks: []string{"SECRET_SPACE_BRACE", "SECRET_BROKEN_JSON"},
					keeps: []string{"level=info safe_tail=keep_me"},
					steps: []int{0, 1, 7, 11, 64},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					for _, bad := range tc.leaks {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q:\n%s", tc.name, bad, direct)
						}
					}
					for _, req := range tc.keeps {
						if !strings.Contains(direct, req) {
							t.Fatalf("%s direct missing %q:\n%s", tc.name, req, direct)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.leaks {
							if strings.Contains(got, bad) {
								t.Fatalf("%s stream(step=%d) leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, req := range tc.keeps {
							if !strings.Contains(got, req) {
								t.Fatalf("%s stream(step=%d) missing %q:\n%s", tc.name, step, req, got)
							}
						}
					}
					if tc.hyb {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						splitAt := max(0, len(tc.input)-256)
						if _, err := buf.Write([]byte(tc.input[:splitAt])); err != nil {
							t.Fatalf("%s hybrid write: %v", tc.name, err)
						}
						writeDiagBoundaryChunks(t, &buf, tc.input[splitAt:], 1)
						gotHybrid := buf.String()
						for _, bad := range tc.leaks {
							if strings.Contains(gotHybrid, bad) {
								t.Fatalf("%s hybrid stream leaked %q:\n%s", tc.name, bad, gotHybrid)
							}
						}
						for _, req := range tc.keeps {
							if !strings.Contains(gotHybrid, req) {
								t.Fatalf("%s hybrid stream missing %q:\n%s", tc.name, req, gotHybrid)
							}
						}
					}
				})
			}
		})

		t.Run("linear_time_probes_s5", func(t *testing.T) {
			measureLinear := func(name string, smallN, largeN int, runOnce func(n int)) {
				t.Helper()
				measure := func(n int) time.Duration {
					runOnce(n)
					best := time.Duration(1<<62 - 1)
					for range 3 {
						start := time.Now()
						runOnce(n)
						d := time.Since(start)
						if d < best {
							best = d
						}
					}
					return best
				}
				dSmall := measure(smallN)
				dLarge := measure(largeN)
				t.Logf("%s: n=%d=%v n=%d=%v", name, smallN, dSmall, largeN, dLarge)
				maxLinear := max(50*time.Millisecond, 24*dSmall)
				if dLarge > maxLinear || dLarge > 2*time.Second {
					t.Fatalf("%s exceeded linear bound: n=%d=%v n=%d=%v (max=%v)", name, smallN, dSmall, largeN, dLarge, maxLinear)
				}
			}

			measureLinear("1_unclosed_malformed_quotes_in_logfmt", 100, 800, func(n int) {
				in := "2026-11-30T00:00:00Z INFO " + strings.Repeat("\"unclosed ", n) + "token_json={\"k\":\"LINEAR_JSON_SECRET\"}\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
				if strings.Contains(got, "LINEAR_JSON_SECRET") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("unclosed_malformed_quotes_in_logfmt failed")
				}
			})

			measureLinear("2_doubly_escaped_digest_headers", 60, 480, func(n int) {
				in := strings.Repeat(`msg="{\"err\":\"Authorization: Digest username=\\\"alice\\\", response=\\\"R\\\"\"}" `, n) + "\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
				if strings.Contains(got, "alice") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("doubly_escaped_digest_headers failed")
				}
			})

			measureLinear("3_repeated_non_cred_braces_before_token_json", 100, 800, func(n int) {
				in := strings.Repeat("err={oops ", n) + "token_json={\"k\":\"LINEAR_ERR_BRACE\"}\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
				if strings.Contains(got, "LINEAR_ERR_BRACE") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("repeated_non_cred_braces_before_token_json failed")
				}
			})

			measureLinear("4_overlapping_short_and_auth_folds_stream_no_nl", 100, 800, func(n int) {
				in := "{\"Authorization\":\"Bearer \n" + strings.Repeat("  ab\n", n) + "  cdefgh\"}"
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, in, 64)
				got := buf.String()
				if strings.Contains(got, "cdefgh") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("overlapping_short_and_auth_folds_stream_no_nl failed")
				}
			})
		})
	})

	t.Run("15_s6_review_regressions", func(t *testing.T) {
		t.Run("p1_1_repeated_path_errno_colons_preserves_semantics", func(t *testing.T) {
			t.Parallel()
			in := "credentials: " + strings.Repeat("open /etc/secret.json: permission denied: ", 12) + "done\n"
			direct := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
			if strings.Contains(direct, "/etc/secret.json") || !strings.Contains(direct, "[REDACTED]: permission denied") {
				t.Fatalf("direct path errno redaction mismatch:\n%s", direct)
			}
			for _, step := range diagParityChunkSteps(len(in), []int{0, 1, 7, 11, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, in, step)
				if got := buf.String(); got != strings.TrimSpace(direct) {
					t.Fatalf("stream(step=%d) parity mismatch:\ngot:\n%s\nwant:\n%s", step, got, direct)
				}
			}
		})

		t.Run("p1_2_json_arrays_containers_and_multiline_strings", func(t *testing.T) {
			t.Parallel()
			big260 := strings.Repeat("z", 260*1024)
			for _, tc := range []struct {
				name        string
				input       string
				mlSecrets   []string
				leaks       []string
				keeps       []string
				matchDirect bool
				steps       []int
				hyb         bool
			}{
				{
					name:        "standalone_json_array_token_json_with_eq_and_credentials",
					input:       "level=info credentials=ok [\"a\", \" token_json={ \"] component=bq\n",
					keeps:       []string{`["a", " token_json={ "]`, "component=bq"},
					matchDirect: true,
					steps:       []int{0, 1, 7, 11, 64},
				},
				{
					name:        "msg_array_with_token_json_and_url_query_eq",
					input:       "level=info err=something msg=[1, \"x token_json={ \"] url=\"https://a?k=v\"\n",
					keeps:       []string{`msg=[1, "x token_json={ "]`, `url="https://a?k=v"`},
					matchDirect: true,
					steps:       []int{0, 1, 7, 11, 64},
				},
				{
					name:        "msg_array_at_eol_with_path_and_token_json",
					input:       "level=info credentials=ok payload=[\"ok\", \" token_json={ \"] msg=[\"open /etc/secret.json: No such file or directory\"]\n",
					leaks:       []string{"/etc/secret.json"},
					keeps:       []string{"credentials=[REDACTED]", `payload=["ok", " token_json={ "]`, `msg=["open [REDACTED]: No such file or directory"]`},
					matchDirect: true,
					steps:       []int{0, 1, 7, 11, 64},
				},
				{
					name:        "payload_object_with_tags_array_and_sibling_component",
					input:       "level=info payload={\"tags\":[\"ok\", \" token_json={ \"]} component=bq\n",
					keeps:       []string{`payload={"tags":["ok", " token_json={ "]}`, "component=bq"},
					matchDirect: true,
					steps:       []int{0, 1, 7, 11, 64},
				},
				{
					name:        "multiline_pretty_json_array_with_token_json_element",
					input:       "{\n  \"tags\": [\n    \"ok\",\n    \" token_json={ \"\n  ]\n}\nlevel=info safe_tail=keep_me\n",
					keeps:       []string{"\" token_json={ \"", "level=info safe_tail=keep_me"},
					matchDirect: true,
					steps:       []int{0, 1, 7, 11, 64},
				},
				{
					name:  "overlong_260kb_json_array_with_token_json_element",
					input: "level=info msg=[\"pad_" + big260 + "\", \" token_json={ \"] url=\"https://a?k=v\"\nlevel=info safe_tail=keep_me\n",
					keeps: []string{"[overlong diagnostic line omitted]", "level=info safe_tail=keep_me"},
					steps: []int{0, 64},
					hyb:   true,
				},
				{
					name:        "multiline_non_cred_json_note_and_multiline_api_key",
					input:       "{\"note\": \"line1\n  token_json={ \n  still_in_note\", \"api_key\": \"SECRET1\n} SECRET2\"}\n",
					leaks:       []string{"SECRET1", "SECRET2"},
					keeps:       []string{"{\"note\": \"line1\n  token_json={ \n  still_in_note\", \"api_key\": \"[REDACTED]\"}"},
					matchDirect: true,
					steps:       []int{0, 1, 7, 11, 64},
				},
				{
					name:  "overlong_line1_multiline_non_cred_note_and_multiline_api_key",
					input: "{\"note\": \"line1_" + big260 + "\n  token_json={ \n  still_in_note\", \"api_key\": \"SECRET1\n} SECRET2\"}\nlevel=info safe_tail=keep_me\n",
					leaks: []string{"SECRET1", "SECRET2"},
					keeps: []string{"token_json={ ", "still_in_note\", \"api_key\": \"[REDACTED]", "level=info safe_tail=keep_me"},
					steps: []int{0, 64},
					hyb:   true,
				},
				{
					name:  "overlong_line2_multiline_non_cred_note_and_multiline_api_key",
					input: "{\"note\": \"line1\n  token_json={ " + big260 + "\n  still_in_note\", \"api_key\": \"SECRET1\n} SECRET2\"}\nlevel=info safe_tail=keep_me\n",
					leaks: []string{"SECRET1", "SECRET2"},
					keeps: []string{"[overlong diagnostic line omitted]", "still_in_note\", \"api_key\": \"[REDACTED]", "level=info safe_tail=keep_me"},
					steps: []int{0, 64},
					hyb:   true,
				},
				{
					name:        "negative_broken_json_and_cred_array_still_redact",
					input:       "2026-11-30T00:00:00Z INFO {\"a\":1 token_json={\n  \"k2\":\"SECRET_BROKEN_JSON\"\n}\nlevel=info token_json=[ {\"password\":\"LEAK_PWD\"} ]\nlevel=info safe_tail=keep_me\n",
					leaks:       []string{"SECRET_BROKEN_JSON", "LEAK_PWD"},
					keeps:       []string{"level=info safe_tail=keep_me"},
					matchDirect: true,
					steps:       []int{0, 1, 7, 11, 64},
				},
				{
					name:        "negative_nested_cred_values_and_log_bearer_inside_json_still_redact",
					input:       "{\n  \"note\": \"ok token_json={ \",\n  \"token_json\": [\n    \"tok1_arr\",\n    {\"nested_secret\": \"NESTED_JSON_SECRET\"}\n  ],\n  \"log\": \"Authorization: Bearer NESTED_LOG_BEARER\",\n  \"msg\": \"unsupported credentials type \\\"BAD_CRED_TYPE\\\"\"\n}\nlevel=info safe_tail=keep_me\n",
					leaks:       []string{"tok1_arr", "NESTED_JSON_SECRET", "NESTED_LOG_BEARER", "BAD_CRED_TYPE"},
					keeps:       []string{"\"note\": \"ok token_json={ \"", "level=info safe_tail=keep_me"},
					matchDirect: true,
					steps:       []int{0, 1, 7, 11, 64},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, tc.mlSecrets, nil))
					for _, bad := range tc.leaks {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q:\n%s", tc.name, bad, direct)
						}
					}
					if !strings.Contains(direct, "[overlong diagnostic line omitted]") {
						for _, req := range tc.keeps {
							if req == "[overlong diagnostic line omitted]" {
								continue
							}
							if !strings.Contains(direct, req) {
								t.Fatalf("%s direct missing %q:\n%s", tc.name, req, direct)
							}
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.mlSecrets...)
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if tc.matchDirect && got != direct {
							t.Fatalf("%s stream(step=%d) parity mismatch:\ngot:\n%s\ndirect:\n%s", tc.name, step, got, direct)
						}
						for _, bad := range tc.leaks {
							if strings.Contains(got, bad) {
								t.Fatalf("%s stream(step=%d) leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, req := range tc.keeps {
							if !strings.Contains(got, req) {
								t.Fatalf("%s stream(step=%d) missing %q:\n%s", tc.name, step, req, got)
							}
						}
					}
					if tc.hyb {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.mlSecrets...)
						splitAt := max(0, len(tc.input)-256)
						if _, err := buf.Write([]byte(tc.input[:splitAt])); err != nil {
							t.Fatalf("%s hybrid write: %v", tc.name, err)
						}
						writeDiagBoundaryChunks(t, &buf, tc.input[splitAt:], 1)
						gotHybrid := buf.String()
						for _, bad := range tc.leaks {
							if strings.Contains(gotHybrid, bad) {
								t.Fatalf("%s hybrid leaked %q:\n%s", tc.name, bad, gotHybrid)
							}
						}
						for _, req := range tc.keeps {
							if !strings.Contains(gotHybrid, req) {
								t.Fatalf("%s hybrid missing %q:\n%s", tc.name, req, gotHybrid)
							}
						}
					}
				})
			}
		})

		t.Run("p1_3_pre_pem_folded_bearer_and_pem_marker_preservation", func(t *testing.T) {
			t.Parallel()
			pemBody70KLines := strings.Repeat("MIIE_BASE64_SECRET_LINE_0123456789ABCDEF0123456789ABCDEF0123456789\n", 1100)
			pemBody70KSingle := strings.Repeat("K", 70*1024)
			for _, tc := range []struct {
				name      string
				mlSecrets []string
				input     string
				leaks     []string
				keeps     []string
				steps     []int
				hyb       bool
			}{
				{
					name:  "authorization_field_short_pre_pem_preserves_pem_marker",
					input: "{\"Authorization\": \"Bearer \n  ab -----BEGIN PRIVATE KEY-----\nMIIE_BODY_A\n-----END PRIVATE KEY-----\"}\n",
					leaks: []string{"ab ", "MIIE_BODY_A"},
					keeps: []string{"[REDACTED] [REDACTED_PRIVATE_KEY]", "\"}", "Bearer"},
					steps: []int{0, 1, 7, 11, 64},
				},
				{
					name:  "authorization_field_short_pre_pem_no_trailing_nl",
					input: "{\"Authorization\": \"Bearer \n  ab -----BEGIN RSA PRIVATE KEY-----\nMIIE_BODY_A2\n-----END RSA PRIVATE KEY-----\"}",
					leaks: []string{"ab ", "MIIE_BODY_A2"},
					keeps: []string{"[REDACTED] [REDACTED_PRIVATE_KEY]", "\"}"},
					steps: []int{0, 1, 7, 11, 64},
				},
				{
					name:  "authorization_field_uncovered_multi_token_pre_pem_preserves_marker",
					input: "{\"Authorization\": \"Bearer \n  tok1_secret tok_before -----BEGIN RSA PRIVATE KEY-----\nMIIE_BODY_MULTI\n-----END RSA PRIVATE KEY-----\"}\n",
					leaks: []string{"tok1_secret", "tok_before", "MIIE_BODY_MULTI"},
					keeps: []string{"[REDACTED] [REDACTED_PRIVATE_KEY]", "\"}"},
					steps: []int{0, 1, 7, 11, 64},
				},
				{
					name:  "log_field_folded_authorization_bearer_short_pre_pem_and_pem_eof",
					input: "{\"log\": \"Authorization: Bearer \n  ab -----BEGIN PRIVATE KEY-----\nMIIE_BODY_B\n-----END PRIVATE KEY-----\"}\n",
					leaks: []string{"ab ", "MIIE_BODY_B"},
					keeps: []string{"[REDACTED] [REDACTED_PRIVATE_KEY]", "\"}"},
					steps: []int{0, 1, 7, 11, 64},
				},
				{
					name:  "log_field_folded_authorization_bearer_short_pre_pem_no_end_eof",
					input: "{\"log\": \"Authorization: Bearer \n  ab -----BEGIN PRIVATE KEY-----\nMIIE_BODY_UNCLOSED",
					leaks: []string{"ab ", "MIIE_BODY_UNCLOSED"},
					keeps: []string{"[REDACTED] [REDACTED_PRIVATE_KEY]"},
					steps: []int{0, 1, 7, 11, 64},
				},
				{
					name:      "multiline_secret_passthrough_and_overlap_pre_pem_preserves_marker",
					mlSecrets: []string{"ML_1\nML_2"},
					input:     "prefix ML_1\nML_2 done\n{\"Authorization\": \"Bearer \n  tok1_secret tok_before -----BEGIN RSA PRIVATE KEY-----\nMIIE_BODY_C\n-----END RSA PRIVATE KEY-----\"}",
					leaks:     []string{"ML_1", "ML_2", "tok1_secret", "tok_before", "MIIE_BODY_C"},
					keeps:     []string{"prefix [REDACTED] done", "[REDACTED] [REDACTED_PRIVATE_KEY]", "\"}"},
					steps:     []int{0, 1, 7, 11, 64},
					hyb:       true,
				},
				{
					name:      "70kb_pem_multiline_eviction_and_pre_pem_auth_eof",
					mlSecrets: []string{"ML_1\nML_2"},
					input:     "prefix ML_1\nML_2 done\n{\"Authorization\": \"Bearer \n  tok1_secret tok_before -----BEGIN RSA PRIVATE KEY-----\n" + pemBody70KLines + "-----END PRIVATE KEY-----\"}",
					leaks:     []string{"ML_1", "ML_2", "tok1_secret", "tok_before", "MIIE_BASE64_SECRET_LINE"},
					keeps:     []string{"prefix [REDACTED] done", "[REDACTED] [REDACTED_PRIVATE_KEY]", "\"}"},
					steps:     []int{0, 64},
					hyb:       true,
				},
				{
					name:  "70kb_single_line_pem_at_eof_log_field",
					input: "{\"log\": \"Authorization: Bearer \n  ab -----BEGIN PRIVATE KEY-----" + pemBody70KSingle,
					leaks: []string{"ab ", pemBody70KSingle[:64]},
					keeps: []string{"[REDACTED] [REDACTED_PRIVATE_KEY]"},
					steps: []int{0, 64},
					hyb:   true,
				},
				{
					name:  "70kb_single_line_closed_pem_at_eof_authorization_field",
					input: "{\"Authorization\": \"Bearer \n  tok1_secret tok_before -----BEGIN RSA PRIVATE KEY-----" + pemBody70KSingle + "-----END RSA PRIVATE KEY-----\"}",
					leaks: []string{"tok1_secret", "tok_before", pemBody70KSingle[:64]},
					keeps: []string{"[REDACTED] [REDACTED_PRIVATE_KEY]\"}"},
					steps: []int{0, 64},
					hyb:   true,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, tc.mlSecrets, nil))
					for _, bad := range tc.leaks {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					keepCheck := func(got string, stepDesc string, isDirect bool) {
						for _, req := range tc.keeps {
							checkReq := req
							if isDirect {
								checkReq = strings.ReplaceAll(checkReq, "[REDACTED] [REDACTED_PRIVATE_KEY]", "[REDACTED]")
								checkReq = strings.ReplaceAll(checkReq, "[REDACTED_PRIVATE_KEY]", "[REDACTED]")
							}
							if !strings.Contains(got, checkReq) {
								t.Fatalf("%s %s missing %q:\n%s", tc.name, stepDesc, checkReq, got)
							}
						}
						if !isDirect && strings.Contains(got, "[REDACTED_PRIVATE_KEY]") && !strings.Contains(got, "[REDACTED] [REDACTED_PRIVATE_KEY]") {
							t.Fatalf("%s %s corrupted auth+PEM sequence:\n%s", tc.name, stepDesc, got)
						}
					}
					keepCheck(direct, "direct", true)
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.mlSecrets...)
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.leaks {
							if strings.Contains(got, bad) {
								t.Fatalf("%s stream(step=%d) leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						keepCheck(got, fmt.Sprintf("stream(step=%d)", step), false)
					}
					if tc.hyb {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.mlSecrets...)
						splitAt := max(0, len(tc.input)-256)
						if _, err := buf.Write([]byte(tc.input[:splitAt])); err != nil {
							t.Fatalf("%s hybrid write: %v", tc.name, err)
						}
						writeDiagBoundaryChunks(t, &buf, tc.input[splitAt:], 1)
						gotHybrid := buf.String()
						for _, bad := range tc.leaks {
							if strings.Contains(gotHybrid, bad) {
								t.Fatalf("%s hybrid leaked %q:\n%s", tc.name, bad, gotHybrid)
							}
						}
						keepCheck(gotHybrid, "hybrid", false)
					}
				})
			}
		})

		t.Run("linear_time_probes_s6", func(t *testing.T) {
			measureLinear := func(name string, smallN, largeN int, runOnce func(n int)) {
				t.Helper()
				measure := func(n int) time.Duration {
					runOnce(n)
					best := time.Duration(1<<62 - 1)
					for range 3 {
						start := time.Now()
						runOnce(n)
						d := time.Since(start)
						if d < best {
							best = d
						}
					}
					return best
				}
				dSmall := measure(smallN)
				dLarge := measure(largeN)
				t.Logf("%s: n=%d=%v n=%d=%v", name, smallN, dSmall, largeN, dLarge)
				maxLinear := max(80*time.Millisecond, 24*dSmall)
				if dLarge > maxLinear || dLarge > 3*time.Second {
					t.Fatalf("%s exceeded linear bound: n=%d=%v n=%d=%v (max=%v)", name, smallN, dSmall, largeN, dLarge, maxLinear)
				}
			}

			measureLinear("1_repeated_open_errno_colons", 400, 3200, func(n int) {
				in := "credentials: " + strings.Repeat("open /etc/secret.json: permission denied: ", n) + "done\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
				if strings.Contains(got, "/etc/secret.json") || !strings.Contains(got, "[REDACTED]: permission denied") {
					t.Fatalf("repeated_open_errno_colons failed")
				}
			})

			measureLinear("2_repeated_open_errno_distinct_json_strings", 125, 1000, func(n int) {
				var sb strings.Builder
				sb.WriteString(`{"cred0":"credentials"`)
				for i := range n {
					sb.WriteByte(',')
					sb.WriteString(`"f`)
					sb.WriteString(strconv.Itoa(i))
					sb.WriteString(`":"open /tmp/cred.json: permission denied"`)
				}
				sb.WriteString("}\n")
				got := sanitizeCollectorDiagnosticsWithExporterID(sb.String(), nil, nil)
				if strings.Contains(got, "/tmp/cred.json") || !strings.Contains(got, "[REDACTED]: permission denied") {
					t.Fatalf("repeated_open_errno_distinct_json_strings failed")
				}
			})

			measureLinear("3_repeated_unclosed_json_arrays_before_token_json", 200, 1600, func(n int) {
				in := "2026-11-30T00:00:00Z INFO " + strings.Repeat("[ ", n) + "oops token_json={\"k\":\"LINEAR_ARR_SECRET\"}\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
				if strings.Contains(got, "LINEAR_ARR_SECRET") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("repeated_unclosed_json_arrays_before_token_json failed")
				}
			})
		})
	})

	t.Run("16_s7_review_regressions", func(t *testing.T) {
		steps := []int{0, 1, 7, 11, 64}
		assertAllModes := func(t *testing.T, name, input string, mlSecrets []string, forbidden, requiredDirect, requiredStream []string) {
			t.Helper()
			direct := sanitizeCollectorDiagnosticsWithExporterID(input, mlSecrets, nil)
			for _, bad := range forbidden {
				if strings.Contains(direct, bad) {
					t.Fatalf("%s direct leaked %q in:\n%s", name, bad, direct)
				}
			}
			for _, req := range requiredDirect {
				if !strings.Contains(direct, req) {
					t.Fatalf("%s direct missing %q in:\n%s", name, req, direct)
				}
			}
			runSteps := steps
			if len(input) > 64*1024 {
				runSteps = []int{0, 1, 64}
			}
			for _, step := range diagParityChunkSteps(len(input), runSteps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecrets...)
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				for _, bad := range forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("%s stream(step=%d) leaked %q in:\n%s", name, step, bad, got)
					}
				}
				for _, req := range requiredStream {
					if !strings.Contains(got, req) {
						t.Fatalf("%s stream(step=%d) missing %q in:\n%s", name, step, req, got)
					}
				}
			}
		}

		t.Run("p1_1_pre_pem_auth_defer_raw_clean_sync_and_cap", func(t *testing.T) {
			t.Parallel()
			pemBody70KLines := strings.Repeat("MIIE_BASE64_SECRET_LINE_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/\n", 1120)
			inLarge := "prefix ML_A\nML_B done\n" +
				"{\"Authorization\":\"Bearer \n" +
				"  UNINDENTED_PRE_PEM -----BEGIN PRIVATE KEY-----\n" +
				pemBody70KLines +
				"-----END PRIVATE KEY-----\"}\nafter_ok=1\n"
			assertAllModes(
				t,
				"70kb_pem_before_after_multiline_sync",
				inLarge,
				[]string{"ML_A\nML_B"},
				[]string{"ML_A", "ML_B", "UNINDENTED_PRE_PEM", "MIIE_BASE64_SECRET_LINE"},
				[]string{"prefix [REDACTED] done", "[REDACTED]\"}", "after_ok=1"},
				[]string{"prefix [REDACTED] done", "[REDACTED] [REDACTED_PRIVATE_KEY]\n\"}", "after_ok=1"},
			)

			inSmall := "{\"Authorization\":\"Bearer \n" +
				"  PRE_TOK_RAW -----BEGIN PRIVATE KEY-----\n" +
				"MIIE_SMALL_BODY\n" +
				"-----END PRIVATE KEY-----\"}\nML_1\nML_2\nafter_small=1\n"
			assertAllModes(
				t,
				"small_pre_pem_auth_close_then_multiline_recovery",
				inSmall,
				[]string{"ML_1\nML_2"},
				[]string{"PRE_TOK_RAW", "MIIE_SMALL_BODY", "ML_1", "ML_2"},
				[]string{"[REDACTED]\"}", "after_small=1"},
				[]string{"  [REDACTED] [REDACTED_PRIVATE_KEY]\n\"}", "after_small=1"},
			)

			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "DUMMY_ML_1\nDUMMY_ML_2")
			writeDiagBoundaryChunks(t, &buf, "{\"Authorization\":\"Bearer \n  tok1  extra\n  PRE_TOK_CAP -----BEGIN PRIVATE KEY-----\nMIIE_CAP\n-----END PRIVATE KEY-----\"}\n", 1)
			if len(buf.pendingAuthFold) != 0 {
				t.Fatalf("expected pendingAuthFold cleared after close, got %+v", buf.pendingAuthFold)
			}
			if len(buf.rawLines) < 3 {
				t.Fatalf("expected at least 3 rawLines, got %d", len(buf.rawLines))
			}
			for _, idx := range []int{1, 2} {
				if buf.rawLines[idx].deferAuthFoldTok != "" {
					t.Fatalf("expected deferAuthFoldTok cleared on resolved rawLines[%d], got %q", idx, buf.rawLines[idx].deferAuthFoldTok)
				}
				if buf.rawLines[idx].resolvedShortFoldEnd <= 0 {
					t.Fatalf("expected positive resolvedShortFoldEnd on rawLines[%d], got %d", idx, buf.rawLines[idx].resolvedShortFoldEnd)
				}
			}
			pemIdx := strings.Index(buf.rawLines[2].rawLine, "-----BEGIN")
			if buf.rawLines[2].resolvedShortFoldEnd > pemIdx {
				t.Fatalf("expected resolvedShortFoldEnd capped before PEM (%d), got %d", pemIdx, buf.rawLines[2].resolvedShortFoldEnd)
			}
			gotCap := buf.String()
			if strings.Contains(gotCap, "tok1") || strings.Contains(gotCap, "extra") || strings.Contains(gotCap, "PRE_TOK_CAP") || strings.Contains(gotCap, "MIIE_CAP") {
				t.Fatalf("expected pre-PEM tokens and body redacted in:%s", gotCap)
			}
		})

		t.Run("p1_2_overflow_materialization_defer_auth_token_sync", func(t *testing.T) {
			t.Parallel()
			var padBuilder strings.Builder
			for range 1418 {
				padBuilder.WriteString("level=info msg=safe_pad_line_for_buffer_limit\n")
			}
			pad64K := padBuilder.String()
			mlStartTail := "ML_START_" + strings.Repeat("X", 262)
			inAuthTail := pad64K +
				"note=" + mlStartTail + "\n" +
				"{\"Authorization\":\"Bearer \n" +
				"  ML_END_TOK\n" +
				"\"}\nafter_ml_ok=1\n"
			assertAllModes(
				t,
				"materialize_line_with_trailing_defer_auth_tok",
				inAuthTail,
				[]string{mlStartTail + "\n{\"Authorization\":\"Bearer \n  ML_END_TOK"},
				[]string{mlStartTail, "ML_END_TOK"},
				[]string{"[REDACTED]", "after_ml_ok=1"},
				[]string{"[REDACTED]", "after_ml_ok=1"},
			)

			mlStartPEM := "ML_PEM_START_" + strings.Repeat("Y", 258)
			inAuthPrePEM := pad64K +
				"note=" + mlStartPEM + "\n" +
				"{\"Authorization\":\"Bearer \n" +
				"  ML_PEM_END_DEFER_TOK -----BEGIN PRIVATE KEY-----\n" +
				"MIIE_OVR_PEM_BODY\n" +
				"-----END PRIVATE KEY-----\"}\nafter_pem_ok=1\n"
			assertAllModes(
				t,
				"materialize_line_with_pre_pem_defer_auth_tok",
				inAuthPrePEM,
				[]string{mlStartPEM + "\n{\"Authorization\":\"Bearer \n  ML_PEM_END_DEFER_TOK"},
				[]string{mlStartPEM, "ML_PEM_END_DEFER_TOK", "MIIE_OVR_PEM_BODY"},
				[]string{"[REDACTED]", "after_pem_ok=1"},
				[]string{"[REDACTED]\n\"}", "after_pem_ok=1"},
			)

			// White-box checks that overflow materialization clears deferAuthTok when rebuiltPending is [REDACTED]
			// (both trailing-token and pre-PEM deferAuthTok paths).
			var wbBuf BoundedDiagBuffer
			wbBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlStartTail+"\n{\"Authorization\":\"Bearer \n  ML_END_TOK")
			writeDiagBoundaryChunks(t, &wbBuf, inAuthTail, 0)
			if wbBuf.truncated || len(wbBuf.pendingAuthFold) != 0 {
				t.Fatalf("expected non-truncated buffer with cleared pendingAuthFold, got truncated=%v pendingAuthFold=%+v", wbBuf.truncated, wbBuf.pendingAuthFold)
			}

			mlStartPEM2 := "ML_PEM2_" + strings.Repeat("Z", 263)
			mlSec2 := mlStartPEM2 + "\n{\"Authorization\":\"Bearer \n  ML_END_PART  PRE_PEM_TOK"
			inPrePEMDefer := pad64K +
				"note=" + mlStartPEM2 + "\n" +
				"{\"Authorization\":\"Bearer \n" +
				"  ML_END_PART  PRE_PEM_TOK -----BEGIN PRIVATE KEY-----\n" +
				"MIIE_OVR_PEM_BODY\n" +
				"-----END PRIVATE KEY-----\"}\nafter_pem2_ok=1\n"
			var wbBuf2 BoundedDiagBuffer
			wbBuf2.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSec2)
			writeDiagBoundaryChunks(t, &wbBuf2, inPrePEMDefer, 1)
			if wbBuf2.truncated || len(wbBuf2.pendingAuthFold) != 0 {
				t.Fatalf("expected non-truncated pre-PEM defer buffer with cleared pendingAuthFold, got truncated=%v pendingAuthFold=%+v", wbBuf2.truncated, wbBuf2.pendingAuthFold)
			}
			gotWB2 := wbBuf2.String()
			if strings.Contains(gotWB2, mlStartPEM2) || strings.Contains(gotWB2, "PRE_PEM_TOK") || strings.Contains(gotWB2, "MIIE_OVR_PEM_BODY") || !strings.Contains(gotWB2, "after_pem2_ok=1") {
				t.Fatalf("unexpected pre-PEM overflow materialization output:\n%s", gotWB2)
			}
		})

		t.Run("p1_3_nested_non_cred_objects_inside_secret_array", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				required  []string
			}{
				{
					name:      "compact_object_with_note_inside_x_api_key_array",
					input:     "{\"X-API-Key\":[{\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"},\"SEC_AFTER_OBJ\"]}\n",
					forbidden: []string{"SEC_AFTER_OBJ"},
					required:  []string{`"note2":"safe"`, `"[REDACTED]"`},
				},
				{
					name:      "nested_cred_key_inside_object_in_secret_array_still_redacted",
					input:     "{\"X-API-Key\":[{\"note\":\"line1\n  token_json={\",\"api_key\":\"INNER_CRED\",\"note2\":\"safe\"},\"SEC_AFTER_OBJ\"]}\n",
					forbidden: []string{"INNER_CRED", "SEC_AFTER_OBJ"},
					required:  []string{`"note2":"safe"`, `"[REDACTED]"`},
				},
				{
					name:      "nested_array_and_credentials_object_inside_secret_array",
					input:     "{\"X-API-Key\":[[{\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"}],\"SEC_OUTER\"]}\n",
					forbidden: []string{"SEC_OUTER"},
					required:  []string{`"note2":"safe"`, `"[REDACTED]"`},
				},
				{
					name:      "pretty_printed_nested_object_inside_secret_array",
					input:     "{\n  \"X-API-Key\": [\n    {\n      \"note\": \"line1\n  token_json={\",\n      \"note2\": \"safe\"\n    },\n    \"SEC_AFTER_OBJ\"\n  ]\n}\n",
					forbidden: []string{"SEC_AFTER_OBJ"},
					required:  []string{`"note2": "safe"`, `"[REDACTED]"`},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertAllModes(t, tc.name, tc.input, nil, tc.forbidden, tc.required, tc.required)
				})
			}
		})

		t.Run("p1_4_non_cred_json_across_auth_overlong_escaped_key_and_logfmt", func(t *testing.T) {
			t.Parallel()
			big265 := strings.Repeat("A", 265*1024)
			longNonCredKey := strings.Repeat("k", 600)
			for _, tc := range []struct {
				name           string
				input          string
				forbidden      []string
				requiredDirect []string
				requiredStream []string
			}{
				{
					name:           "multiline_plain_auth_then_note_with_token_json",
					input:          "{\"auth\":\"Authorization: Bearer \n  tok1\n  tok2\",\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"}\n",
					forbidden:      []string{"tok1", "tok2"},
					requiredDirect: []string{`"note2":"safe"`, "[REDACTED]"},
					requiredStream: []string{`"note2":"safe"`, "[REDACTED]"},
				},
				{
					name:           "multiline_auth_with_pem_then_note_with_token_json",
					input:          "{\"auth\":\"Authorization: Bearer \n  tok1 -----BEGIN PRIVATE KEY-----\nMIIE_AUTH_PEM\n-----END PRIVATE KEY-----\",\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"}\n",
					forbidden:      []string{"tok1", "MIIE_AUTH_PEM"},
					requiredDirect: []string{`"note2":"safe"`, "[REDACTED]"},
					requiredStream: []string{`"note2":"safe"`, "[REDACTED]"},
				},
				{
					name:           "escaped_inner_auth_inside_json_log_field_then_note",
					input:          "{\"log\":\"prefix {\\\"auth\\\":\\\"Authorization: Bearer \\n  tok1\\\"}\",\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"}\n",
					forbidden:      []string{"tok1"},
					requiredDirect: []string{`"note2":"safe"`, "[REDACTED]"},
					requiredStream: []string{`"note2":"safe"`, "[REDACTED]"},
				},
				{
					name:           "overlong_265kb_line_and_multiline_api_key_before_note_with_token_json",
					input:          "{\"pad\":\"" + big265 + "\",\"api_key\":\"SECRET1\nSECRET2\",\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"}\n",
					forbidden:      []string{"SECRET1", "SECRET2"},
					requiredDirect: []string{`"note2":"safe"`, "[REDACTED]"},
					requiredStream: []string{`"note2":"safe"`, "[REDACTED]", "[overlong diagnostic line omitted]"},
				},
				{
					name:           "overlong_265kb_line_and_multiline_pem_before_note_with_token_json",
					input:          "{\"pad\":\"" + big265 + "\",\"private_key\":\"-----BEGIN PRIVATE KEY-----\nMIIE_OVR_PEM\n-----END PRIVATE KEY-----\",\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"}\n",
					forbidden:      []string{"MIIE_OVR_PEM"},
					requiredDirect: []string{`"note2":"safe"`, "[REDACTED]"},
					requiredStream: []string{`"note2":"safe"`, "[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]"},
				},
				{
					name:           "two_consecutive_overlong_lines_secret_then_note_with_token_json",
					input:          "{\"pad\":\"" + big265 + "\",\"api_key\":\"SECRET1\nSECRET2" + big265 + "\",\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"}\n",
					forbidden:      []string{"SECRET1", "SECRET2"},
					requiredDirect: []string{`"note2":"safe"`, "[REDACTED]"},
					requiredStream: []string{`"note2":"safe"`, "[overlong diagnostic line omitted]"},
				},
				{
					name:           "overlong_265kb_line_before_multiline_auth_then_note",
					input:          "{\"pad\":\"" + big265 + "\",\"auth\":\"Authorization: Bearer \n  tok_overlong\n  tok2_ovr\",\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"}\n",
					forbidden:      []string{"tok_overlong", "tok2_ovr"},
					requiredDirect: []string{`"note2":"safe"`, "[REDACTED]"},
					requiredStream: []string{`"note2":"safe"`, "[REDACTED]", "[overlong diagnostic line omitted]"},
				},
				{
					name:           "overlong_long_key_and_multiline_value",
					input:          "{\"pad\":\"" + big265 + "\",\"" + longNonCredKey + "_api_token\":\"LONG_KEY_SEC1\nLONG_KEY_SEC2\",\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"}\n",
					forbidden:      []string{"LONG_KEY_SEC1", "LONG_KEY_SEC2"},
					requiredDirect: []string{`"note2":"safe"`, "[REDACTED]"},
					requiredStream: []string{`"note2":"safe"`, "[REDACTED]", "[overlong diagnostic line omitted]"},
				},
				{
					name:           "unclosed_logfmt_quoted_brace_does_not_skip_nested_token_json",
					input:          "level=info msg=\"hello {\n  token_json={\"api_key\":\"LOGFMT_OPEN_SEC_1\"}\n\" component=bq\n",
					forbidden:      []string{"LOGFMT_OPEN_SEC_1"},
					requiredDirect: []string{"component=bq", "[REDACTED]"},
					requiredStream: []string{"component=bq", "[REDACTED]"},
				},
				{
					name:           "unclosed_logfmt_quoted_next_line_object_does_not_skip_token_json",
					input:          "level=info msg=\"hello\n{\"note\":\"line1\n  token_json={\"api_key\":\"LOGFMT_OPEN_SEC_2\"}\n\" component=bq\n",
					forbidden:      []string{"LOGFMT_OPEN_SEC_2"},
					requiredDirect: []string{"component=bq", "[REDACTED]"},
					requiredStream: []string{"component=bq", "[REDACTED]"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertAllModes(t, tc.name, tc.input, nil, tc.forbidden, tc.requiredDirect, tc.requiredStream)
				})
			}

			t.Run("overlong_escaped_quote_inside_json_key_stays_cred_fail_closed", func(t *testing.T) {
				var escKeyTr overlongQuotedSecretTracker
				escKeyTr.reset(diagOpenQuoteNone)
				escKeyTr.feed([]byte(`{"pad":"` + big265 + `","a\"note":"val`))
				if !escKeyTr.nonCredJSON.active || !escKeyTr.nonCredJSON.topEffCred() {
					t.Fatalf("expected escaped quote inside JSON key to fail closed as cred, got active=%v topEffCred=%v", escKeyTr.nonCredJSON.active, escKeyTr.nonCredJSON.topEffCred())
				}

				escKeyStreamIn := "{\"pad\":\"" + big265 + "\",\"a\\\"note\":\"LINE1_ESC_KEY_VAL\n  token_json={secret=SEC_INSIDE_ESC_KEY_MUST_REDACT}\n\",\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"}\n"
				for _, step := range diagParityChunkSteps(len(escKeyStreamIn), steps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeDiagBoundaryChunks(t, &buf, escKeyStreamIn, step)
					got := buf.String()
					for _, bad := range []string{"LINE1_ESC_KEY_VAL", "SEC_INSIDE_ESC_KEY_MUST_REDACT"} {
						if strings.Contains(got, bad) {
							t.Fatalf("stream(step=%d) leaked %q in:\n%s", step, bad, got)
						}
					}
					if !strings.Contains(got, `"note2":"safe"`) || !strings.Contains(got, "[overlong diagnostic line omitted]") || !strings.Contains(got, "[REDACTED]") {
						t.Fatalf("stream(step=%d) did not preserve note2 after escaped-quote JSON key: %s", step, got)
					}
				}
			})

			// Negative parity: verify escaped quote line1 still keeps logfmtOuterInvalid in overlong tracker.
			var trFast overlongQuotedSecretTracker
			trFast.reset(diagOpenQuoteNone)
			trFast.feed([]byte(`{"client_secret":"{\"access_token\":\"part1` + strings.Repeat("A", 128) + "\n" + `k="v\"}{\"client_secret\":\"BBB`))
			if trFast.logfmtPhase != logfmtOuterInvalid || trFast.escapedLogfmt || trFast.quote() != diagOpenQuoteEscaped {
				t.Fatalf("expected logfmtOuterInvalid/Escaped, got phase=%v escapedLogfmt=%v quote=%v", trFast.logfmtPhase, trFast.escapedLogfmt, trFast.quote())
			}
		})

		t.Run("p1_5_two_line_folded_bearer_before_pem", func(t *testing.T) {
			t.Parallel()
			pem36 := "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKcw"
			for _, tc := range []struct {
				name           string
				input          string
				forbidden      []string
				requiredDirect []string
				requiredStream []string
			}{
				{
					name:           "single_line_pem_in_json_log_two_line_short_bearer",
					input:          "{\"log\":\"Authorization: Bearer \n  ab\n  cd -----BEGIN PRIVATE KEY-----" + pem36 + "-----END PRIVATE KEY-----\"}\n",
					forbidden:      []string{"  ab", "  cd", pem36},
					requiredDirect: []string{"Authorization: Bearer \n  [REDACTED] [REDACTED]\"}"},
					requiredStream: []string{"  [REDACTED]\n  [REDACTED] [REDACTED_PRIVATE_KEY]\"}"},
				},
				{
					name:           "escaped_newline_two_line_short_bearer_before_pem",
					input:          "{\"log\":\"Authorization: Bearer \\n  ab\\n  cd -----BEGIN PRIVATE KEY-----" + pem36 + "-----END PRIVATE KEY-----\"}\n",
					forbidden:      []string{"ab\\n", "cd ", pem36},
					requiredDirect: []string{"Authorization: Bearer \\n  [REDACTED] [REDACTED]\"}"},
					requiredStream: []string{"Authorization: Bearer \\n  [REDACTED] [REDACTED_PRIVATE_KEY]\"}"},
				},
				{
					name:           "multiline_pem_two_line_short_bearer_in_json_log",
					input:          "{\"log\":\"Authorization: Bearer \n  ab\n  cd -----BEGIN PRIVATE KEY-----\nMIIE_LINE_BODY\n-----END PRIVATE KEY-----\"}\n",
					forbidden:      []string{"  ab", "  cd", "MIIE_LINE_BODY"},
					requiredDirect: []string{"Authorization: Bearer \n  [REDACTED] [REDACTED]\"}"},
					requiredStream: []string{"  [REDACTED]\n  [REDACTED] [REDACTED_PRIVATE_KEY]\n\"}"},
				},
				{
					name:           "three_line_short_bearer_before_pem",
					input:          "{\"log\":\"Authorization: Bearer \n  ab\n  cd\n  ef -----BEGIN PRIVATE KEY-----\nMIIE_THREE_LINE\n-----END PRIVATE KEY-----\"}\n",
					forbidden:      []string{"  ab", "  cd", "  ef", "MIIE_THREE_LINE"},
					requiredDirect: []string{"Authorization: Bearer \n  [REDACTED] [REDACTED]\"}"},
					requiredStream: []string{"  [REDACTED]\n  [REDACTED]\n  [REDACTED] [REDACTED_PRIVATE_KEY]\n\"}"},
				},
				{
					name:           "long_bearer_then_short_folded_segment_before_pem",
					input:          "Bearer abcdefgh\n  cd -----BEGIN PRIVATE KEY-----\nMIIE_LONG_PRE\n-----END PRIVATE KEY-----\n",
					forbidden:      []string{"abcdefgh", "  cd", "MIIE_LONG_PRE"},
					requiredDirect: []string{"Bearer [REDACTED]"},
					requiredStream: []string{"Bearer [REDACTED]\n  [REDACTED] [REDACTED_PRIVATE_KEY]"},
				},
				{
					name:           "unquoted_folded_short_bearer_before_pem",
					input:          "Authorization: Bearer \n  ab\n  cd -----BEGIN PRIVATE KEY-----\nMIIE_UNQUOTED\n-----END PRIVATE KEY-----\n",
					forbidden:      []string{"  ab", "  cd", "MIIE_UNQUOTED"},
					requiredDirect: []string{"Authorization: Bearer \n  [REDACTED] [REDACTED]"},
					requiredStream: []string{"  [REDACTED]\n  [REDACTED] [REDACTED_PRIVATE_KEY]"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertAllModes(t, tc.name, tc.input, nil, tc.forbidden, tc.requiredDirect, tc.requiredStream)
				})
			}

			proseInput := "{\"log\":\"Authorization: Bearer \n  ab\n  cd normal trailing words\"}\n"
			assertAllModes(
				t,
				"negative_prose_trailing_words_not_over_redacted",
				proseInput,
				nil,
				nil,
				[]string{"normal trailing words"},
				[]string{"normal trailing words"},
			)
		})

		t.Run("p2_6_deep_non_cred_json_depth_over_64_and_linear_scaling", func(t *testing.T) {
			open40 := strings.Repeat("{\"outer\":[", 40)
			close40 := strings.Repeat("]}", 40)
			deepPayload := open40 +
				"{\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"},{\"api_key\":\"DEEP_OVER_64_SEC\"},\"OUTER_ARR_SAFE\"" +
				close40 + "\n"
			assertAllModes(
				t,
				"depth_80_nested_non_cred_json",
				deepPayload,
				nil,
				[]string{"DEEP_OVER_64_SEC"},
				[]string{`"note2":"safe"`, `"[REDACTED]"`, "OUTER_ARR_SAFE"},
				[]string{`"note2":"safe"`, `"[REDACTED]"`, "OUTER_ARR_SAFE"},
			)

			measureDeep := func(name string, smallN, largeN int, makeIn func(n int) string) {
				t.Helper()
				measure := func(n int) time.Duration {
					in := makeIn(n)
					_ = sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
					best := time.Duration(1<<62 - 1)
					for range 3 {
						start := time.Now()
						got := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
						d := time.Since(start)
						if !strings.Contains(got, "[REDACTED]") || strings.Contains(got, "DEEP_SCALE_SEC") || !strings.Contains(got, `"note2":"safe"`) {
							t.Fatalf("%s unexpected output at n=%d", name, n)
						}
						if d < best {
							best = d
						}
					}
					return best
				}
				dSmall := measure(smallN)
				dLarge := measure(largeN)
				t.Logf("%s: n=%d=%v n=%d=%v", name, smallN, dSmall, largeN, dLarge)
				maxLinear := max(50*time.Millisecond, 24*dSmall)
				if dLarge > maxLinear || dLarge > 3*time.Second {
					t.Fatalf("%s exceeded linear bound: n=%d=%v n=%d=%v (max=%v)", name, smallN, dSmall, largeN, dLarge, maxLinear)
				}
			}
			measureDeep("deep_nesting_single_line", 60, 480, func(n int) string {
				return strings.Repeat("{\"outer\":[", n) +
					`{"note":"line1 token_json={","note2":"safe"},{"api_key":"DEEP_SCALE_SEC"}` +
					strings.Repeat("]}", n) + "\n"
			})
			measureDeep("deep_depth_100_many_lines", 60, 480, func(n int) string {
				open50 := strings.Repeat("{\"outer\":[", 50)
				close50 := strings.Repeat("]}", 50)
				return open50 +
					strings.Repeat("{\"note\":\"line1\n  token_json={\",\"note2\":\"safe\"},", n) +
					`{"api_key":"DEEP_SCALE_SEC"}` +
					close50 + "\n"
			})
		})

		t.Run("p2_7_redacted_marker_json_delimiters_and_digest_quote_bs", func(t *testing.T) {
			t.Parallel()
			if end, ok := scanLikelyJSONContainerPrefixEnd(`{"k":[REDACTED]}`, 0, nil, nil); !ok || end != len(`{"k":[REDACTED]}`) {
				t.Fatalf("scanLikelyJSONContainerPrefixEnd failed on object closing brace after [REDACTED]: end=%d ok=%v", end, ok)
			}
			if end, ok := scanLikelyJSONContainerPrefixEnd(`[[REDACTED]]`, 0, nil, nil); !ok || end != len(`[[REDACTED]]`) {
				t.Fatalf("scanLikelyJSONContainerPrefixEnd failed on array closing bracket after [REDACTED]: end=%d ok=%v", end, ok)
			}
			skip1, st1 := stepNonCredJSONLine(`{"k":[REDACTED],"note":"ok`, diagNonCredJSONState{}, true, nil)
			if !st1.active || !st1.inString || st1.topEffCred() {
				t.Fatalf("stepNonCredJSONLine expected active non-cred string state after [REDACTED], got active=%v inString=%v", st1.active, st1.inString)
			}
			if len(skip1) == 0 {
				t.Fatalf("expected non-cred skip span for open note string")
			}
			skip2, st2 := stepNonCredJSONLine(`  token_json={"}`, st1, false, nil)
			if st2.active || len(skip2) != 1 || skip2[0].start != 0 || skip2[0].end != len(`  token_json={"`) {
				t.Fatalf("expected closed non-cred skip span over token_json={, got st2.active=%v skip2=%+v", st2.active, skip2)
			}

			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				required  []string
			}{
				{
					name:      "redacted_marker_before_brace_then_token_json",
					input:     "2026-11-30T00:00:00Z INFO err={\"k\":[REDACTED]} token_json={\"api_key\":\"SEC_AFTER_BRACE\"}\n",
					forbidden: []string{"SEC_AFTER_BRACE"},
					required:  []string{"err={\"k\":[REDACTED]}", "[REDACTED]"},
				},
				{
					name:      "redacted_marker_before_bracket_then_token_json",
					input:     "2026-11-30T00:00:00Z INFO err=[[REDACTED]] token_json={\"api_key\":\"SEC_AFTER_BRACKET\"}\n",
					forbidden: []string{"SEC_AFTER_BRACKET"},
					required:  []string{"err=[[REDACTED]]", "[REDACTED]"},
				},
				{
					name:      "digest_doubly_escaped_unclosed_quote_preserves_outer_closing_escaped_quote",
					input:     "msg=\"{\\\"err\\\":\\\"Authorization: Digest realm=\\\\\\\"unclosed\\\"}\" component=bq\n",
					forbidden: []string{"unclosed"},
					required:  []string{`Authorization: [REDACTED]\"}" component=bq`},
				},
				{
					name:      "digest_doubly_escaped_multi_param_with_unclosed_final_param",
					input:     "msg=\"{\\\"err\\\":\\\"Authorization: Digest username=\\\\\\\"alice\\\\\\\", response=\\\\\\\"R\\\\\\\", realm=\\\\\\\"open\\\"}\" component=bq\n",
					forbidden: []string{"alice", "open"},
					required:  []string{`Authorization: [REDACTED]\"}" component=bq`},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertAllModes(t, tc.name, tc.input, nil, tc.forbidden, tc.required, tc.required)
				})
			}
		})
	})

	t.Run("17_s8_review_regressions", func(t *testing.T) {
		steps := []int{0, 1, 7, 11, 64}
		assertAllModes := func(t *testing.T, name, input string, mlSecrets []string, forbidden, requiredDirect, requiredStream []string) {
			t.Helper()
			direct := sanitizeCollectorDiagnosticsWithExporterID(input, mlSecrets, nil)
			for _, bad := range forbidden {
				if strings.Contains(direct, bad) {
					t.Fatalf("%s direct leaked %q in:\n%s", name, bad, direct)
				}
			}
			for _, req := range requiredDirect {
				if !strings.Contains(direct, req) {
					t.Fatalf("%s direct missing %q in:\n%s", name, req, direct)
				}
			}
			runSteps := steps
			if len(input) > 64*1024 {
				runSteps = []int{0, 1, 64}
			}
			for _, step := range diagParityChunkSteps(len(input), runSteps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecrets...)
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				for _, bad := range forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("%s stream(step=%d) leaked %q in:\n%s", name, step, bad, got)
					}
				}
				for _, req := range requiredStream {
					if !strings.Contains(got, req) {
						t.Fatalf("%s stream(step=%d) missing %q in:\n%s", name, step, req, got)
					}
				}
			}
		}

		t.Run("overlong_leading_open_brace_does_not_suppress_tail", func(t *testing.T) {
			t.Parallel()
			overlongPrefix := `{"a":"` + strings.Repeat("x", collectorMaxPendingDiagLineBytes+4096) + `"}`
			inSameLine := overlongPrefix + ` "api_key":"OVERLONG_BRACE_SAMELINE_SEC"` + "\n" + `{"api_key":"OVERLONG_BRACE_NEXTLINE_SEC"}` + "\n"
			assertAllModes(
				t,
				"overlong_open_brace_same_and_next_line",
				inSameLine,
				nil,
				[]string{"OVERLONG_BRACE_SAMELINE_SEC", "OVERLONG_BRACE_NEXTLINE_SEC"},
				[]string{`"api_key":"[REDACTED]"`, `{"api_key":"[REDACTED]"}`},
				[]string{`{"api_key":"[REDACTED]"}`},
			)

			inLogfmtTail := `{"a":"` + strings.Repeat("x", collectorMaxPendingDiagLineBytes+4096) + `"} msg="ok` + "\n" + `token_json={"k":"OVERLONG_BRACE_TOKEN_JSON_SEC"}` + "\n"
			assertAllModes(
				t,
				"overlong_open_brace_then_logfmt_token_json",
				inLogfmtTail,
				nil,
				[]string{"OVERLONG_BRACE_TOKEN_JSON_SEC"},
				[]string{`token_json=[REDACTED]`},
				[]string{`token_json=[REDACTED]`},
			)
		})

		t.Run("non_cred_already_scanned_and_fresh_record_masks", func(t *testing.T) {
			t.Parallel()
			assertAllModes(
				t,
				"multiline_under_credentials_container",
				"{\"credentials\":{\"a\":\"line1\",\n\"note\":\"line2\n  token_json={\\\"k\\\":\\\"UNDER_CRED_MULTILINE_SEC\\\"}\"}}\n",
				nil,
				[]string{"line1", "line2", "UNDER_CRED_MULTILINE_SEC"},
				[]string{`"a":"[REDACTED]"`, `"note":"[REDACTED]`},
				[]string{`"a":"[REDACTED]"`, `"note":"[REDACTED]`},
			)
			assertAllModes(
				t,
				"timestamped_fresh_record_after_multiline_preserves_masks",
				"2026-11-30T12:00:00Z {\"note\":\"token_json={\",\"api_key\":\"\nFRESH_TS_API_SEC\"}\n",
				nil,
				[]string{"FRESH_TS_API_SEC"},
				[]string{`"note":"token_json={"`, `"api_key":"[REDACTED]"`},
				[]string{`"note":"token_json={"`, `"api_key":"[REDACTED]"`},
			)
			assertAllModes(
				t,
				"multiline_auth_quote_then_api_key",
				"\"Authorization\":\"Bearer auth_part_1\n  auth_part_2\n\" \"api_key\":\"POST_AUTH_MULTILINE_SEC\"\n",
				nil,
				[]string{"auth_part_1", "auth_part_2", "POST_AUTH_MULTILINE_SEC"},
				[]string{`"Authorization":"Bearer [REDACTED]`, `"api_key":"[REDACTED]"`},
				[]string{`"Authorization":"Bearer [REDACTED]`, `"api_key":"[REDACTED]"`},
			)
		})

		t.Run("bearer_short_fold_with_pem_on_resolving_line", func(t *testing.T) {
			t.Parallel()
			if !doesLineResolveBearerShortFold("  efgh -----BEGIN PRIVATE KEY-----BODY-----END PRIVATE KEY-----", 4, true) {
				t.Fatalf("expected short token before inline PEM to resolve explicit Bearer fold")
			}
			if doesLineResolveBearerShortFold("  -----BEGIN PRIVATE KEY-----", 4, true) {
				t.Fatalf("PEM header alone must not resolve deferred Bearer fold")
			}

			mlSecrets := []string{"ML_A\nML_B"}
			assertAllModes(
				t,
				"short_bearer_fold_before_inline_closed_pem",
				"ML_A\nML_B\nfoo Bearer abcd\n  efgh -----BEGIN PRIVATE KEY-----PEM_INLINE_SEC-----END PRIVATE KEY-----\nok=1\n",
				mlSecrets,
				[]string{"ML_A", "ML_B", "abcd", "efgh", "PEM_INLINE_SEC"},
				[]string{"[REDACTED]", "ok=1"},
				[]string{"[REDACTED]", "ok=1"},
			)
			assertAllModes(
				t,
				"short_bearer_fold_before_multiline_unclosed_pem",
				"ML_A\nML_B\nfoo Bearer abcd\n  efgh -----BEGIN PRIVATE KEY-----\nMIIE_MULTI_SEC\n-----END PRIVATE KEY-----\nok=2\n",
				mlSecrets,
				[]string{"ML_A", "ML_B", "abcd", "efgh", "MIIE_MULTI_SEC"},
				[]string{"[REDACTED]", "ok=2"},
				[]string{"[REDACTED]", "ok=2"},
			)
		})

		t.Run("escaped_wrapper_pem_preserves_non_cred_and_tail_exit", func(t *testing.T) {
			t.Parallel()
			assertAllModes(
				t,
				"escaped_json_wrapper_multiline_pem_keeps_non_cred",
				"{\"log\":\"{\\\"msg\\\":\\\"before\n-----BEGIN PRIVATE KEY-----\nMIIE_WRAPPER_SEC\n-----END PRIVATE KEY----- after\\\", \\\"note\\\":\\\"k=keep_ok\\\", \\\"api_key\\\":\\\"WRAPPER_API_SEC\\\"}\"}\n",
				nil,
				[]string{"MIIE_WRAPPER_SEC", "WRAPPER_API_SEC"},
				[]string{`"note\":\"k=keep_ok\"`, `[REDACTED]`},
				[]string{`"note\":\"k=keep_ok\"`, `[REDACTED]`},
			)
			assertAllModes(
				t,
				"escaped_json_tail_pem_after_inner_escaped_quote_close",
				"{\"log\":\"\\\"inner\\\" -----BEGIN PRIVATE KEY-----\nMIIE_TAIL_SEC\n-----END PRIVATE KEY-----\n\",\"note\":\"k=tail_ok\",\"api_key\":\"TAIL_API_SEC\"}\n",
				nil,
				[]string{"MIIE_TAIL_SEC", "TAIL_API_SEC"},
				[]string{`"note":"k=tail_ok"`, `"api_key":"[REDACTED]"`},
				[]string{`"note":"k=tail_ok"`, `"api_key":"[REDACTED]"`},
			)
			assertAllModes(
				t,
				"escaped_logfmt_wrapper_pem_still_redacts_trailing_api_key",
				"msg=\"{\\\"msg\\\":\\\"before\n-----BEGIN PRIVATE KEY-----\nMIIE_LOGFMT_SEC\n-----END PRIVATE KEY-----\n\\\"}\" api_key=\"LOGFMT_AFTER_PEM_SEC\"\n",
				nil,
				[]string{"MIIE_LOGFMT_SEC", "LOGFMT_AFTER_PEM_SEC"},
				[]string{`api_key="[REDACTED]"`},
				[]string{`api_key="[REDACTED]"`},
			)
		})

		t.Run("bounded_non_cred_depth_cap_fail_closed_and_linear_scaling", func(t *testing.T) {
			// Within the depth cap (depth 200 < maxDiagJSONTrackedDepth), benign containers unwind cleanly
			// and secret containers fail closed.
			withinDepth := 200
			withinBenign := `{"outer":{"a":` + strings.Repeat("[", withinDepth) + `"line1` + "\n" + `  token_json={secret=within_benign_ok}"` + "\n" + strings.Repeat("]", withinDepth) + `},"note":"line2` + "\n" + `  token_json={secret=AFTER_WITHIN_UNWIND_OK}"}` + "\n"
			gotWithinBenign := sanitizeCollectorDiagnosticsWithExporterID(withinBenign, nil, nil)
			if !strings.Contains(gotWithinBenign, `  token_json={secret=within_benign_ok}"`) ||
				!strings.Contains(gotWithinBenign, `  token_json={secret=AFTER_WITHIN_UNWIND_OK}"}`) {
				t.Fatalf("within-cap benign container over-redacted:\n%s", gotWithinBenign)
			}

			// Past the depth cap (65540 and overlong 266240), both secret and non-cred trackers fail closed
			// in O(1) bounded memory without leaking secrets.
			deepCred := `{"secret":{"a":` + strings.Repeat("[", 65540) + `"line1` + "\n" + `  token_json={secret=DEEP_65540_SEC}"` + "\n" + strings.Repeat("]", 65540) + `},"note":"line2` + "\n" + `  token_json={secret=AFTER_DEEP_CAP}"}` + "\n"
			gotCredDirect := sanitizeCollectorDiagnosticsWithExporterID(deepCred, nil, nil)
			if strings.Contains(gotCredDirect, "DEEP_65540_SEC") {
				idx := strings.Index(gotCredDirect, "DEEP_65540_SEC")
				t.Fatalf("deep cred direct leaked secret at depth 65540; around=%q",
					gotCredDirect[max(0, idx-40):min(len(gotCredDirect), idx+40)])
			}
			if !strings.Contains(gotCredDirect, `[REDACTED]`) {
				t.Fatalf("deep cred direct missing redaction marker in:\n%s", gotCredDirect)
			}

			deepDepthStream := collectorMaxPendingDiagLineBytes + 4096
			deepCredStream := `{"secret":{"a":` + strings.Repeat("[", deepDepthStream) + `"line1` + "\n" + `  token_json={secret=DEEP_OVERLONG_STREAM_SEC}"` + "\n]}}\n"
			assertAllModes(
				t,
				"deep_overlong_cred_direct_and_stream",
				deepCredStream,
				nil,
				[]string{"DEEP_OVERLONG_STREAM_SEC"},
				[]string{`[REDACTED]`},
				[]string{`[overlong diagnostic line omitted]`, `[REDACTED]`},
			)

			// Beyond the depth cap, even non-cred containers fail closed (bounded memory instead of unbounded depth chain).
			deepBenign := `{"outer":{"a":` + strings.Repeat("[", deepDepthStream) + `"line1` + "\n" + `  token_json={secret=deep_benign_cap}"` + "\n]}}\n"
			assertAllModes(
				t,
				"deep_overlong_benign_fails_closed_at_depth_cap",
				deepBenign,
				nil,
				[]string{"deep_benign_cap"},
				[]string{`token_json=[REDACTED]`},
				[]string{`[overlong diagnostic line omitted]`, `token_json=[REDACTED]`},
			)

			runDeepStep := func(depth int) time.Duration {
				lineCred := `{"secret":{"a":` + strings.Repeat("[", depth)
				lineOuter := `{"outer":{"a":` + strings.Repeat("[", depth)
				lineStrOpen := `"line1`
				lineStrPayload := `  token_json={\"k\":\"val\"}"`
				_, stCred := stepNonCredJSONLine(lineCred, diagNonCredJSONState{}, true, nil)
				if stCred.active {
					t.Fatalf("expected depth=%d cred non-cred state to fail closed, got active depth=%d", depth, stCred.depth)
				}
				_, stOuter := stepNonCredJSONLine(lineOuter, diagNonCredJSONState{}, true, nil)
				if stOuter.active {
					t.Fatalf("expected depth=%d outer non-cred state to fail closed, got active depth=%d", depth, stOuter.depth)
				}
				start := time.Now()
				for range 4 {
					_, stCred = stepNonCredJSONLine(lineCred, diagNonCredJSONState{}, true, nil)
					_, stCredStr := stepNonCredJSONLine(lineStrOpen, stCred, true, nil)
					spans, _ := stepNonCredJSONLine(lineStrPayload, stCredStr, true, nil)
					if len(spans) != 0 {
						t.Fatalf("expected zero non-cred skip spans beyond depth cap=%d, got %+v", depth, spans)
					}
				}
				return time.Since(start)
			}
			durSmall := runDeepStep(4096)
			durLarge := runDeepStep(65540)
			maxLinear := max(50*time.Millisecond, 32*durSmall)
			if durLarge > maxLinear || durLarge > 3*time.Second {
				t.Fatalf("non-cred deep stack exceeded linear bound: 4096=%v 65540=%v (max=%v)", durSmall, durLarge, maxLinear)
			}
		})

		t.Run("cr_whitespace_in_non_cred_json", func(t *testing.T) {
			t.Parallel()
			assertAllModes(
				t,
				"cr_after_bool_scalar_preserves_note",
				"{\"pad\":true\r,\n\"note\":\"line1\n  token_json={\"}\"}\n",
				nil,
				nil,
				[]string{"  token_json={\"}\""},
				[]string{"  token_json={\"}\""},
			)
			assertAllModes(
				t,
				"cr_after_number_scalar_preserves_note_token_json",
				"{\"num\":123\r,\"note\":\"line1\n  token_json={\"}\n",
				nil,
				nil,
				[]string{"  token_json={\""},
				[]string{"  token_json={\""},
			)
			assertAllModes(
				t,
				"cr_inside_secret_container_still_redacts",
				"{\"secret\":{\"a\":true\r,\n\"note\":\"line1\n  token_json={\\\"k\\\":\\\"CR_SECRET\\\"}\"}}\n",
				nil,
				[]string{"line1", "CR_SECRET"},
				[]string{`"note":"[REDACTED]`},
				[]string{`"note":"[REDACTED]`},
			)
		})

		t.Run("logfmt_literal_redacted_string_parity", func(t *testing.T) {
			t.Parallel()
			assertAllModes(
				t,
				"literal_redacted_note_before_multiline_api_key",
				"level=info note=\"[REDACTED\" msg=\"{\\\"api_key\\\":\\\"\nAFTER_LITERAL_REDACTED_SEC\\\"}\"\n",
				nil,
				[]string{"AFTER_LITERAL_REDACTED_SEC"},
				[]string{`note="[REDACTED"`, `[REDACTED]`},
				[]string{`note="[REDACTED"`, `[REDACTED]`},
			)
			assertAllModes(
				t,
				"literal_redacted_bracket_before_multiline_secret_field",
				"level=info msg=\"[REDACTED] \\\"secret\\\":\\\"\nSEC_IN_MSG\\\"\"\n",
				nil,
				[]string{"SEC_IN_MSG"},
				[]string{`msg="[REDACTED]`, `[REDACTED]`},
				[]string{`msg="[REDACTED]`, `[REDACTED]`},
			)
		})

		t.Run("explicit_folded_bearer_close_quote_and_pem", func(t *testing.T) {
			t.Parallel()
			assertAllModes(
				t,
				"explicit_folded_bearer_two_short_segments_newline",
				"{\"log\":\"Authorization: Bearer \n  ab\n  cd\"}\n",
				nil,
				[]string{"ab", "cd"},
				[]string{`{"log":"Authorization: Bearer `, `[REDACTED]"}`},
				[]string{`{"log":"Authorization: Bearer `, `[REDACTED]`},
			)
			assertAllModes(
				t,
				"explicit_folded_bearer_two_short_segments_eof",
				"{\"log\":\"Authorization: Bearer \n  ab\n  cd\"}",
				nil,
				[]string{"ab", "cd"},
				[]string{`{"log":"Authorization: Bearer `, `[REDACTED]"}`},
				[]string{`{"log":"Authorization: Bearer `, `[REDACTED]`},
			)
			assertAllModes(
				t,
				"explicit_folded_bearer_head_and_single_short_segment",
				"{\"log\":\"Authorization: Bearer ab\n  cd\"}\n",
				nil,
				[]string{"ab", "cd"},
				[]string{`{"log":"Authorization: Bearer `, `[REDACTED]"}`},
				[]string{`{"log":"Authorization: Bearer `, `[REDACTED]`},
			)
			assertAllModes(
				t,
				"explicit_folded_bearer_three_short_segments_with_trailing_spaces",
				"{\"log\":\"Authorization: Bearer \n  ab\n  cd\n  ef  \"}\n",
				nil,
				[]string{"ab", "cd", "ef"},
				[]string{`{"log":"Authorization: Bearer `, `[REDACTED]`},
				[]string{`{"log":"Authorization: Bearer `, `[REDACTED]`},
			)
			assertAllModes(
				t,
				"explicit_folded_bearer_escaped_wrapper_quote",
				"msg=\"{\\\"log\\\":\\\"Authorization: Bearer \n  ab\n  cd\\\"}\"\n",
				nil,
				[]string{"ab", "cd"},
				[]string{`Authorization: Bearer `, `[REDACTED]\"}"`},
				[]string{`Authorization: Bearer `, `[REDACTED]`},
			)
			assertAllModes(
				t,
				"explicit_folded_bearer_after_overlong_prefix",
				`{"pad":"`+strings.Repeat("x", collectorMaxPendingDiagLineBytes+4096)+`"}`+"\n"+`{"log":"Authorization: Bearer `+"\n"+`  ab`+"\n"+`  cd"}`+"\n",
				nil,
				[]string{"ab", "cd"},
				[]string{`{"log":"Authorization: Bearer `, `[REDACTED]"}`},
				[]string{`{"log":"Authorization: Bearer `, `[REDACTED]`},
			)
			assertAllModes(
				t,
				"negative_unlabeled_bearer_short_fold_with_close_quote_preserved",
				"foo Bearer ab\n  cd\"}\n",
				nil,
				nil,
				[]string{"foo Bearer ab", `  cd"}`},
				[]string{"foo Bearer ab", `  cd"}`},
			)
			assertAllModes(
				t,
				"negative_explicit_folded_bearer_non_closing_short_tail_preserved",
				"Authorization: Bearer abcd\n  xy\n",
				nil,
				[]string{"abcd"},
				[]string{"Authorization: Bearer [REDACTED]", "  xy"},
				[]string{"Authorization: Bearer [REDACTED]", "  xy"},
			)
			assertAllModes(
				t,
				"explicit_folded_bearer_before_multiline_pem",
				"{\"log\":\"Authorization: Bearer ab\n  cd -----BEGIN PRIVATE KEY-----\nPEM_FOLD_ML_SEC\n-----END PRIVATE KEY-----\"}\n",
				nil,
				[]string{"ab", "cd", "PEM_FOLD_ML_SEC"},
				[]string{`Authorization: Bearer [REDACTED]`, `"}`},
				[]string{`Authorization: Bearer [REDACTED]`, `[REDACTED_PRIVATE_KEY]`},
			)
			assertAllModes(
				t,
				"negative_explicit_folded_bearer_with_logfmt_next_line_preserved",
				"Authorization: Bearer ab\n  ok=1\n",
				nil,
				[]string{"ab"},
				[]string{"Authorization: Bearer [REDACTED]", "  ok=1"},
				[]string{"Authorization: Bearer [REDACTED]", "  ok=1"},
			)
		})

		t.Run("digest_doubly_escaped_five_backslash_quote_guard", func(t *testing.T) {
			t.Parallel()
			in := `msg="{\"err\":\"Authorization: Digest realm=\\\"a\\\\\" not_a_param\\\", nonce=\\\"NONCE_AFTER_5BS\\\"\"}" component=bq` + "\n"
			assertAllModes(
				t,
				"digest_5bs_keeps_quote_and_redacts_trailing_param",
				in,
				nil,
				[]string{"not_a_param", "NONCE_AFTER_5BS"},
				[]string{`Authorization: [REDACTED]\"}" component=bq`},
				[]string{`Authorization: [REDACTED]\"}" component=bq`},
			)
		})
	})

}
