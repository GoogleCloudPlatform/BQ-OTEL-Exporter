// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func TestCollectorIssue204FollowUps(t *testing.T) {
	assertParity := func(t *testing.T, name, input string, forbidden, required []string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			direct := sanitizeCollectorDiagnosticsWithExporterID(input, nil, nil)
			for _, bad := range forbidden {
				if strings.Contains(direct, bad) {
					t.Fatalf("direct leaked %q:\n%s", bad, direct)
				}
			}
			for _, want := range required {
				if !strings.Contains(direct, want) {
					t.Fatalf("direct missing %q:\n%s", want, direct)
				}
			}
			steps := []int{0, 1, 7, 64, 4096}
			if len(input) > 64*1024 {
				steps = []int{0, 64, 4096}
			}
			for _, step := range diagParityChunkSteps(len(input), steps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				for _, bad := range forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("stream(step=%d) leaked %q:\n%s", step, bad, got)
					}
				}
				for _, want := range required {
					if !strings.Contains(got, want) {
						t.Fatalf("stream(step=%d) missing %q:\n%s", step, want, got)
					}
				}
			}
		})
	}

	t.Run("itemA_padded_basic_delimiters", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			input     string
			forbidden []string
			required  []string
		}{
			{
				name:      "json_msg_double_padded",
				input:     `{"level":"error","msg":"Authorization: Basic dTpwdw=="}` + "\n",
				forbidden: []string{"dTpwdw=="},
				required:  []string{`"level":"error"`, `"msg":"Authorization: [REDACTED]"`},
			},
			{
				name:      "json_msg_single_padded",
				input:     `{"level":"error","msg":"Authorization: Basic Zm9vYg="}` + "\n",
				forbidden: []string{"Zm9vYg="},
				required:  []string{`"msg":"Authorization: [REDACTED]"`},
			},
			{
				name:      "logfmt_quoted_msg_double_padded",
				input:     `level=error msg="Authorization: Basic dTpwdw==" component=bq` + "\n",
				forbidden: []string{"dTpwdw=="},
				required:  []string{`msg="Authorization: [REDACTED]"`, `component=bq`},
			},
			{
				name:      "parenthesized_with_colon",
				input:     "(Authorization: Basic dTpwdw==): 401\n",
				forbidden: []string{"dTpwdw=="},
				required:  []string{"(Authorization: [REDACTED]): 401"},
			},
			{
				name:      "logfmt_semicolon_after_padding",
				input:     "authorization=Basic dTpwdw==; component=bq\n",
				forbidden: []string{"dTpwdw=="},
				required:  []string{"authorization=[REDACTED];", "component=bq"},
			},
			{
				name:      "single_quote_colon_period_delimiters",
				input:     "a='Authorization: Basic dTpwdw==' b=(Authorization: Basic Zm9vYg=.) c=Authorization: Basic dTpwdw==:401\n",
				forbidden: []string{"dTpwdw==", "Zm9vYg="},
				required:  []string{"a='Authorization: [REDACTED]'", "b=(Authorization: [REDACTED].)", "c=Authorization: [REDACTED]:401"},
			},
			{
				name:      "proxy_authorization_json_and_escaped_json",
				input:     `{"msg":"{\"inner\":\"Proxy-Authorization: Basic dTpwdw==\"}"}` + "\n" + `level=error msg="{\"hdr\":\"Authorization: Basic dTpwdw==\"}" component=bq` + "\n",
				forbidden: []string{"dTpwdw=="},
				required:  []string{`Proxy-Authorization: [REDACTED]\"`, `Authorization: [REDACTED]\"`, `component=bq`},
			},
			{
				name:      "closing_brace_and_bracket_after_padded_basic",
				input:     "authorization=Basic dTpwdw==} authorization=Basic Zm9vYg=] component=bq\n",
				forbidden: []string{"dTpwdw==", "Zm9vYg="},
				required:  []string{"authorization=[REDACTED]}", "authorization=[REDACTED]]", "component=bq"},
			},
		} {
			assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
		}
	})

	t.Run("itemB_and_2_wrapped_errno_tails", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			input     string
			forbidden []string
			required  []string
		}{
			{
				name:      "logfmt_wrapped_password_eq",
				input:     `level=error msg="reading credentials file: open /sec/k.json: permission denied: password=MY_DB_SECRET" component=bq` + "\n",
				forbidden: []string{"/sec/k.json", "MY_DB_SECRET"},
				required:  []string{"component=bq", "[REDACTED]"},
			},
			{
				name:      "json_wrapped_password_eq",
				input:     `{"level":"error","msg":"reading credentials file: open /sec/k.json: permission denied: password=MY_DB_SECRET","component":"bq"}` + "\n",
				forbidden: []string{"/sec/k.json", "MY_DB_SECRET"},
				required:  []string{`"component":"bq"`, "[REDACTED]"},
			},
			{
				name:      "logfmt_wrapped_authorization_basic",
				input:     `level=error msg="reading credentials file: open /sec/k.json: permission denied: Authorization: Basic dTpwdw==" component=bq` + "\n",
				forbidden: []string{"/sec/k.json", "dTpwdw=="},
				required:  []string{"component=bq", "[REDACTED]"},
			},
			{
				name:      "json_wrapped_authorization_basic",
				input:     `{"level":"error","msg":"reading credentials file: open /sec/k.json: permission denied: Authorization: Basic dTpwdw==","component":"bq"}` + "\n",
				forbidden: []string{"/sec/k.json", "dTpwdw=="},
				required:  []string{`"component":"bq"`, "[REDACTED]"},
			},
			{
				name:      "logfmt_wrapped_impersonating_sa",
				input:     `level=error msg="reading credentials file: open /sec/k.json: permission denied: impersonating sa@my-prod-project.iam.gserviceaccount.com" component=bq` + "\n",
				forbidden: []string{"/sec/k.json", "sa@my-prod-project.iam.gserviceaccount.com"},
				required:  []string{"component=bq", "[REDACTED]"},
			},
			{
				name:      "json_wrapped_impersonating_sa",
				input:     `{"level":"error","msg":"reading credentials file: open /sec/k.json: permission denied: impersonating sa@my-prod-project.iam.gserviceaccount.com","component":"bq"}` + "\n",
				forbidden: []string{"/sec/k.json", "sa@my-prod-project.iam.gserviceaccount.com"},
				required:  []string{`"component":"bq"`, "[REDACTED]"},
			},
			{
				name:      "logfmt_wrapped_password_prose_operand",
				input:     `level=error msg="reading credentials file: open /sec/k.json: permission denied: password is SECRET_OPERAND_X" component=bq` + "\n",
				forbidden: []string{"/sec/k.json", "SECRET_OPERAND_X"},
				required:  []string{"component=bq", "[REDACTED]"},
			},
			{
				name:      "json_wrapped_credential_bare_operand",
				input:     `{"level":"error","msg":"reading credentials file: open /sec/k.json: permission denied: credential SECRET_OPERAND_Y","component":"bq"}` + "\n",
				forbidden: []string{"/sec/k.json", "SECRET_OPERAND_Y"},
				required:  []string{`"component":"bq"`, "[REDACTED]"},
			},
			{
				name:      "safe_default_credentials_unavailable_still_preserved",
				input:     `level=error msg="reading credentials file: open /sec/k.json: permission denied: default credentials unavailable" component=bq` + "\n",
				forbidden: []string{"/sec/k.json"},
				required:  []string{"permission denied: default credentials unavailable", "component=bq"},
			},
			{
				name:      "plaintext_wrapped_errno_secret_tails",
				input:     "reading credentials file: open /sec/k.json: permission denied: password=MY_DB_SECRET\nreading credentials file: open /sec/k.json: permission denied: Authorization: Basic dTpwdw==\nreading credentials file: open /sec/k.json: permission denied: impersonating sa@my-prod-project.iam.gserviceaccount.com\n",
				forbidden: []string{"/sec/k.json", "MY_DB_SECRET", "dTpwdw==", "sa@my-prod-project.iam.gserviceaccount.com"},
				required:  []string{"[REDACTED]"},
			},
		} {
			assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
		}
	})

	t.Run("itemC_auth_header_prefix_and_multiline_array", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			input     string
			forbidden []string
			required  []string
		}{
			{
				name:      "standalone_http_request_header_auth_basic",
				input:     "level=info http.request.header.auth=Basic dTpwdw== component=bq\n",
				forbidden: []string{"dTpwdw=="},
				required:  []string{"http.request.header.auth=[REDACTED]", "component=bq"},
			},
			{
				name:      "multiline_logfmt_authorization_array_basic",
				input:     "level=info authorization=[\n  \"Basic dTpwdw==\"\n] component=bq\n",
				forbidden: []string{"dTpwdw=="},
				required:  []string{"[REDACTED]", "component=bq"},
			},
			{
				name:      "multiline_logfmt_authorization_array_mixed_elements",
				input:     "level=info authorization=[\n  \"other\",\n  \"Basic dTpwdw==\",\n  \"NTLM TlRMTVNTUAAB\"\n] component=bq\n",
				forbidden: []string{"dTpwdw==", "TlRMTVNTUAAB"},
				required:  []string{`"other"`, "[REDACTED]", "component=bq"},
			},
			{
				name:      "multiline_json_authorization_array_basic",
				input:     "{\"headers\":{\"Authorization\":[\n  \"other\",\n  \"Basic dTpwdw==\"\n]},\"component\":\"bq\"}\n",
				forbidden: []string{"dTpwdw=="},
				required:  []string{`"other"`, "[REDACTED]", `"component":"bq"`},
			},
			{
				name:      "multiline_escaped_json_authorization_array_basic",
				input:     "level=info msg=\"{\\\"headers\\\":{\\\"Authorization\\\":[\n  \\\"other\\\",\n  \\\"Basic dTpwdw==\\\"\n]}}\" component=bq\n",
				forbidden: []string{"dTpwdw=="},
				required:  []string{`\"other\"`, "[REDACTED]", "component=bq"},
			},
		} {
			assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
		}
	})

	t.Run("item3_bounded_nesting_depth_memory", func(t *testing.T) {
		const unmatchedDepth = 500_000
		openSecretLine := `{"api_key":` + strings.Repeat("[", unmatchedDepth) + "\n"
		openNonCredLine := `{"outer":` + strings.Repeat("[", unmatchedDepth) + "\n"

		secretAllocs := testing.AllocsPerRun(2, func() {
			var st diagSecretArrayState
			st.kind = diagOpenQuotePlain
			st.pushFrame(diagJSONFrameSecretArr)
			for range unmatchedDepth {
				st.pushFrame(diagJSONFrameSecretArr)
			}
			if !st.active() || st.topFrame() != diagJSONFrameSecretArr {
				t.Fatalf("expected pinned fail-closed secret array state, got %+v", st)
			}
			// Popping past the cap must stay pinned fail-closed rather than unwinding to benign.
			for range 1000 {
				st.popFrame()
			}
			if !st.active() || st.topFrame() != diagJSONFrameSecretArr {
				t.Fatalf("expected pinned secret array state to stay active after pops, got %+v", st)
			}
		})
		if secretAllocs > 1000 {
			t.Fatalf("diagSecretArrayState unmatched nesting allocated %.0f objects for depth %d, want <= 1000", secretAllocs, unmatchedDepth)
		}

		nonCredAllocs := testing.AllocsPerRun(2, func() {
			_, st := stepNonCredJSONLine(openNonCredLine[:len(openNonCredLine)-1], diagNonCredJSONState{}, true, nil)
			if st.active {
				t.Fatalf("expected diagNonCredJSONState to fail closed beyond depth cap, got active depth=%d", st.depth)
			}
		})
		if nonCredAllocs > 1000 {
			t.Fatalf("diagNonCredJSONState unmatched nesting allocated %.0f objects for depth %d, want <= 1000", nonCredAllocs, unmatchedDepth)
		}

		// Verify bounded allocation DURING writing the 500k unmatched '[' lines into BoundedDiagBuffer
		// and fail-closed redaction on continuation lines for both secret and non-cred containers.
		openSecretBytes := []byte(openSecretLine)
		openNonCredBytes := []byte(openNonCredLine)
		streamSecretAllocs := testing.AllocsPerRun(2, func() {
			var b BoundedDiagBuffer
			b.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			if _, err := b.Write(openSecretBytes); err != nil {
				t.Fatalf("Write openSecretLine: %v", err)
			}
			if _, err := b.Write([]byte("\"DEEP_PINNED_SECRET_VAL\"\n")); err != nil {
				t.Fatalf("Write continuation: %v", err)
			}
			if got := b.String(); strings.Contains(got, "DEEP_PINNED_SECRET_VAL") {
				t.Fatalf("deep pinned secret array leaked continuation secret:\n%s", got)
			}
		})
		if streamSecretAllocs > 2000 {
			t.Fatalf("BoundedDiagBuffer.Write deep secret nesting allocated %.0f objects, want <= 2000", streamSecretAllocs)
		}
		streamNonCredAllocs := testing.AllocsPerRun(2, func() {
			var b BoundedDiagBuffer
			b.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			if _, err := b.Write(openNonCredBytes); err != nil {
				t.Fatalf("Write openNonCredLine: %v", err)
			}
			if _, err := b.Write([]byte("password=DEEP_NONCRED_SECRET\n")); err != nil {
				t.Fatalf("Write non-cred continuation: %v", err)
			}
			if got := b.String(); strings.Contains(got, "DEEP_NONCRED_SECRET") {
				t.Fatalf("deep non-cred nesting leaked continuation secret:\n%s", got)
			}
		})
		if streamNonCredAllocs > 2000 {
			t.Fatalf("BoundedDiagBuffer.Write deep non-cred nesting allocated %.0f objects, want <= 2000", streamNonCredAllocs)
		}

		// Verify pinned fail-closed secret container does not drop pinned state on ':' or '}'
		// inside deeply nested objects past maxDiagJSONTrackedDepth (256).
		deepObjSecret := strings.Repeat(`{"X-API-Key":[`, 150) + `{"note":"SECRET_PAST_DEPTH_256"}` + strings.Repeat(`]}`, 150) + "\n"
		assertParity(t, "deep_pinned_secret_object_past_256", deepObjSecret, []string{"SECRET_PAST_DEPTH_256"}, []string{"[REDACTED]"})
	})

	t.Run("item5_normalized_secret_keys_and_object_values", func(t *testing.T) {
		t.Parallel()
		overlongPad := strings.Repeat("p", collectorMaxPendingDiagLineBytes+2048)
		for _, tc := range []struct {
			name      string
			input     string
			forbidden []string
			required  []string
		}{
			{
				name:      "json_camel_case_no_sep_pwd_plurals",
				input:     `{"apiKey":"AK_CAMEL","accessToken":"AT_CAMEL","clientSecret":"CS_CAMEL","apikey":"AK_NOSEP","pwd":"PWD_SHORT","dbPwd":"DB_PWD_VAL","passwords":["PW_1","PW_2"],"secrets":["SEC_1"],"tokens":["TOK_1"],"apiKeys":["AK_PL_1"],"promptTokens":12,"tokenCount":34,"component":"bq"}` + "\n",
				forbidden: []string{"AK_CAMEL", "AT_CAMEL", "CS_CAMEL", "AK_NOSEP", "PWD_SHORT", "DB_PWD_VAL", "PW_1", "PW_2", "SEC_1", "TOK_1", "AK_PL_1"},
				required:  []string{`"apiKey":"[REDACTED]"`, `"accessToken":"[REDACTED]"`, `"clientSecret":"[REDACTED]"`, `"apikey":"[REDACTED]"`, `"pwd":"[REDACTED]"`, `"promptTokens":12`, `"tokenCount":34`, `"component":"bq"`},
			},
			{
				name:      "logfmt_camel_case_no_sep_pwd_plurals",
				input:     `level=info apiKey=AK_LF accessToken=AT_LF clientSecret=CS_LF apikey=AK_NS pwd=PWD_LF passwords=PW_LF secrets=SEC_LF tokens=TOK_LF promptTokens=12 tokenCount=34 component=bq` + "\n",
				forbidden: []string{"AK_LF", "AT_LF", "CS_LF", "AK_NS", "PWD_LF", "PW_LF", "SEC_LF", "TOK_LF"},
				required:  []string{`apiKey=[REDACTED]`, `accessToken=[REDACTED]`, `clientSecret=[REDACTED]`, `apikey=[REDACTED]`, `pwd=[REDACTED]`, `promptTokens=12`, `tokenCount=34`, `component=bq`},
			},
			{
				name:      "json_secret_key_holding_object_value",
				input:     `{"credentials":{"user":"alice_cred","pass":"bob_cred","nested":{"k":"nested_cred"},"arr":["arr_cred"]},"apiKey":{"primary":"prim_ak","secondary":"sec_ak"},"component":"bq"}` + "\n",
				forbidden: []string{"alice_cred", "bob_cred", "nested_cred", "arr_cred", "prim_ak", "sec_ak"},
				required:  []string{`"user":"[REDACTED]"`, `"pass":"[REDACTED]"`, `"k":"[REDACTED]"`, `"primary":"[REDACTED]"`, `"component":"bq"`},
			},
			{
				name:      "multiline_and_escaped_secret_object_value",
				input:     "{\"credentials\": {\n  \"user\": \"ml_user_sec\",\n  \"pass\": \"ml_pass_sec\"\n},\"component\":\"bq\"}\n" + `level=info msg="{\"apiKey\":{\"primary\":\"esc_ak_sec\"}}" component=bq` + "\n",
				forbidden: []string{"ml_user_sec", "ml_pass_sec", "esc_ak_sec"},
				required:  []string{`"user": "[REDACTED]"`, `"pass": "[REDACTED]"`, `\"primary\":\"[REDACTED]\"`, `"component":"bq"`, `component=bq`},
			},
			{
				name:      "overlong_camel_case_and_secret_object",
				input:     `{"pad":"` + overlongPad + `","apiKey":"` + "\nOVERLONG_CAMEL_AK\"\n" + `{"pad":"` + overlongPad + `","credentials":{` + "\n  \"user\":\"OVERLONG_OBJ_USER\"\n}\n",
				forbidden: []string{"OVERLONG_CAMEL_AK", "OVERLONG_OBJ_USER"},
				required:  []string{"[REDACTED]"},
			},
			{
				name:      "standalone_bare_token_and_auth_still_preserved",
				input:     "level=info token=standalone_tok_ok auth=standalone_auth_ok page_token=pg_ok prompt_tokens=15 token_count=7 component=bq\n",
				forbidden: nil,
				required:  []string{"token=standalone_tok_ok", "auth=standalone_auth_ok", "page_token=pg_ok", "prompt_tokens=15", "token_count=7", "component=bq"},
			},
		} {
			assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
		}
	})

	t.Run("item6_unknown_auth_schemes_and_digest_params", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			input     string
			forbidden []string
			required  []string
		}{
			{
				name:      "logfmt_ntlm_unknown_scheme",
				input:     "level=info authorization=NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw== component=bq\n",
				forbidden: []string{"TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw=="},
				required:  []string{"authorization=[REDACTED]", "component=bq"},
			},
			{
				name:      "colon_header_ntlm_and_custom_scheme",
				input:     "Authorization: NTLM TlRMTVNTUAABAAAAB4IIog==\nAuthorization: CustomScheme tok_custom_99\n",
				forbidden: []string{"TlRMTVNTUAABAAAAB4IIog==", "tok_custom_99"},
				required:  []string{"Authorization: [REDACTED]"},
			},
			{
				name:      "digest_off_list_session_before_response_logfmt",
				input:     `level=info authorization=Digest username="alice", session=sess_val_1, response="digest_resp_99" component=bq` + "\n",
				forbidden: []string{"alice", "sess_val_1", "digest_resp_99"},
				required:  []string{"authorization=[REDACTED]", "component=bq"},
			},
			{
				name:      "digest_off_list_session_before_response_colon",
				input:     `level=error msg="Authorization: Digest username=\"alice\", session=\"sess_val_2\", response=\"digest_resp_88\"" component=bq` + "\n",
				forbidden: []string{"alice", "sess_val_2", "digest_resp_88"},
				required:  []string{"Authorization: [REDACTED]", "component=bq"},
			},
			{
				name:      "digest_off_list_param_first_unquoted_and_quoted",
				input:     "level=info authorization=Digest session=sess_first, response=\"resp_first\" component=bq\n" + `level=error msg="Authorization: Digest session=\"sess_q_first\", response=\"resp_q_first\"" component=bq` + "\n",
				forbidden: []string{"sess_first", "resp_first", "sess_q_first", "resp_q_first"},
				required:  []string{"authorization=[REDACTED]", "Authorization: [REDACTED]", "component=bq"},
			},
		} {
			assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
		}
	})

	t.Run("item7_standalone_data_uri_and_iap_jwt_header", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			input     string
			forbidden []string
			required  []string
		}{
			{
				name:      "standalone_data_uri_logfmt_and_json_and_plain",
				input:     "level=info payload=data:application/json;base64,eyJrZXkiOiJzZWNyZXQifQ== component=bq\n" + `{"level":"info","msg":"loaded data:text/plain;base64,c2VjcmV0X3ZhbA==","component":"bq"}` + "\n" + "failed reading data:;base64,c2VjcmV0X3BsYWlu\n",
				forbidden: []string{"eyJrZXkiOiJzZWNyZXQifQ==", "c2VjcmV0X3ZhbA==", "c2VjcmV0X3BsYWlu"},
				required:  []string{"payload=[REDACTED]", "component=bq", `"msg":"loaded [REDACTED]"`, "failed reading [REDACTED]"},
			},
			{
				name:      "plain_iap_jwt_assertion_colon_header",
				input:     "X-Goog-Iap-Jwt-Assertion: eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig_iap_secret\n" + `{"msg":"X-Goog-Iap-Jwt-Assertion: eyJhbGciOiJFUzI1NiJ9.payload.sig_json_iap","component":"bq"}` + "\n" + `level=info msg="iap-jwt-assertion: eyJhbGciOiJFUzI1NiJ9.p.sig_lower_iap" component=bq` + "\n" + "inline data:,plain_data_secret_val tail=ok\n",
				forbidden: []string{"sig_iap_secret", "sig_json_iap", "sig_lower_iap", "eyJhbGciOiJFUzI1NiJ9", "plain_data_secret_val"},
				required:  []string{"X-Goog-Iap-Jwt-Assertion: [REDACTED]", "iap-jwt-assertion: [REDACTED]", `"component":"bq"`, "component=bq", "inline [REDACTED] tail=ok"},
			},
		} {
			assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
		}
	})

	t.Run("item8_over_redaction_leftovers", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			input     string
			forbidden []string
			required  []string
		}{
			{
				name:      "contrib_component_types_preserved_on_cred_lines",
				input:     `level=error msg="credentials: open /sec/k.json: permission denied" component=filelog/prod receiver=syslog/main processor=tail_sampling/default exporter=elasticsearch/logs extension=prometheusremotewrite/eu connector=docker_stats/node1` + "\n",
				forbidden: []string{"/sec/k.json"},
				required:  []string{"component=filelog/prod", "receiver=syslog/main", "processor=tail_sampling/default", "exporter=elasticsearch/logs", "extension=prometheusremotewrite/eu", "connector=docker_stats/node1"},
			},
			{
				name:      "logger_auth_segment_preserved_in_cred_context",
				input:     `level=error msg="credentials: open /sec/k.json: permission denied" logger=otel.auth.handler component=bq` + "\n",
				forbidden: []string{"/sec/k.json"},
				required:  []string{"logger=otel.auth.handler", "component=bq"},
			},
			{
				name:      "java_logger_gt12_segments_and_inner_class",
				input:     `level=error msg="credentials: open /sec/k.json: permission denied" logger=com.example.cloud.data.analytics.otel.exporter.bq.internal.client.v1.impl.auth.Writer$InnerHandler component=bq` + "\n" + `level=error msg="credentials: open /sec/k.json: permission denied" logger=com.example.oauth.Client$SessionRefresher component=bq` + "\n",
				forbidden: []string{"/sec/k.json"},
				required:  []string{"logger=com.example.cloud.data.analytics.otel.exporter.bq.internal.client.v1.impl.auth.Writer$InnerHandler", "logger=com.example.oauth.Client$SessionRefresher", "component=bq"},
			},
			{
				name:      "prompt_tokens_and_token_count_preserved_on_cred_lines",
				input:     `level=error msg="credentials: open /sec/k.json: permission denied" prompt_tokens=15 token_count=42 component=bq` + "\n",
				forbidden: []string{"/sec/k.json"},
				required:  []string{"prompt_tokens=15", "token_count=42", "component=bq"},
			},
			{
				name:      "windows_path_error_ending_in_period_logfmt_and_json",
				input:     `level=error msg="reading credentials file: open C:\secrets\sa.json: The system cannot find the file specified." component=bq` + "\n" + `level=error msg="credentials: CreateFile C:\secrets\sa.json: Access is denied." component=bq` + "\n" + `{"level":"error","msg":"reading credentials file: open C:\\secrets\\sa.json: The system cannot find the file specified.","component":"bq"}` + "\n",
				forbidden: []string{`C:\secrets\sa.json`, `C:\\secrets\\sa.json`, "sa.json"},
				required:  []string{`msg="reading credentials file: open [REDACTED]: The system cannot find the file specified."`, `msg="credentials: CreateFile [REDACTED]: Access is denied."`, `"msg":"reading credentials file: open [REDACTED]: The system cannot find the file specified."`, "component=bq"},
			},
		} {
			assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
		}
	})

	t.Run("review_followups", func(t *testing.T) {
		overlongPad := strings.Repeat("p", collectorMaxPendingDiagLineBytes+2048)

		t.Run("p1_1_noncred_depth_cap_latch_and_boundaries", func(t *testing.T) {
			const deepN = 250_000
			objSpam := strings.Repeat(`{"a":`, deepN)
			arrSpam := strings.Repeat(`[ `, deepN)

			objAllocs := testing.AllocsPerRun(2, func() {
				_, st := stepNonCredJSONLine(objSpam, diagNonCredJSONState{}, true, nil)
				if st.active {
					t.Fatalf("expected inactive state for deep object spam, got depth=%d", st.depth)
				}
			})
			if objAllocs > 1000 {
				t.Fatalf("stepNonCredJSONLine deep object spam allocated %.0f objects for N=%d, want <= 1000", objAllocs, deepN)
			}
			arrAllocs := testing.AllocsPerRun(2, func() {
				_, st := stepNonCredJSONLine(arrSpam, diagNonCredJSONState{}, true, nil)
				if st.active {
					t.Fatalf("expected inactive state for deep array spam, got depth=%d", st.depth)
				}
			})
			if arrAllocs > 1000 {
				t.Fatalf("stepNonCredJSONLine deep array spam allocated %.0f objects for N=%d, want <= 1000", arrAllocs, deepN)
			}

			// Credential-chain depth cap abort must not restart a fresh non-cred container past depth 256.
			credDeepCont := `{"a\\b":` + strings.Repeat(`{"a":`, 255) + `{"x":{"note":"line1` + "\n" + `  token_json={secret=LEAKED_PAST_256}` + "\n" + `  password=LEAKED_PW_PAST_256"` + "\n"
			assertParity(
				t,
				"cred_chain_depth_cap_no_restart",
				credDeepCont,
				[]string{"LEAKED_PAST_256", "LEAKED_PW_PAST_256"},
				[]string{"[REDACTED]"},
			)

			// Overlong streaming variant of credential-chain depth cap abort.
			credDeepOverlong := `{"a\\b":` + strings.Repeat(`{"a":`, 255) + `{"x":{"pad":"` + overlongPad + `","note":"line1` + "\n" + `  token_json={secret=LEAKED_OVERLONG_256}` + "\n" + `  password=LEAKED_OVERLONG_PW_256"` + "\n"
			assertParity(
				t,
				"cred_chain_depth_cap_overlong_no_restart",
				credDeepOverlong,
				[]string{"LEAKED_OVERLONG_256", "LEAKED_OVERLONG_PW_256"},
				[]string{"[REDACTED]"},
			)

			// Exact depth boundary checks: 254 (within cap secret container), 255, 256 (max tracked), 257 (cap exceeded).
			credWithin254 := `{"a\\b":` + strings.Repeat(`{"a":`, 252) + `{"note":"line1` + "\n" + `  password=WITHIN_254_SECRET"` + strings.Repeat("}", 254) + "\n"
			assertParity(
				t,
				"within_cap_254_cred_container_redacts",
				credWithin254,
				[]string{"WITHIN_254_SECRET"},
				[]string{"[REDACTED]"},
			)

			for _, depth := range []int{255, 256, 257} {
				line := strings.Repeat(`{"a":`, depth-1) + `{"note":"line1` + "\n" + `  password=BOUNDARY_VAL"` + strings.Repeat("}", depth) + "\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(line, nil, nil)
				if depth <= maxDiagJSONTrackedDepth {
					if !strings.Contains(got, `  password=BOUNDARY_VAL"`) {
						t.Fatalf("depth=%d (<= cap %d) benign non-cred container unexpectedly redacted:\n%s", depth, maxDiagJSONTrackedDepth, got)
					}
				} else if strings.Contains(got, "BOUNDARY_VAL") {
					t.Fatalf("depth=%d (> cap %d) failed to fail-closed and leaked BOUNDARY_VAL:\n%s", depth, maxDiagJSONTrackedDepth, got)
				}
			}
		})

		t.Run("p1_2_camel_compound_and_oauth2_key_matcher", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				required  []string
			}{
				{
					name:      "json_camel_compound_and_oauth2",
					input:     `{"passWord":"PW_C1","PassWord":"PW_C2","PASSword":"PW_C3","passPhrase":"PP_C1","PassPhrase":"PP_C2","passWd":"PWD_C1","PassWd":"PWD_C2","userPassWord":"UPW_C1","myPassPhrase":"MPP_C1","dbPassWd":"DPW_C1","OAuth2Token":"OA2_T1","OAuth2Key":"OA2_K1","oauth2token":"OA2_T2","oauth2key":"OA2_K2","OAuth2Tokens":["OA2_PL1"],"OAuth2Keys":["OA2_PK1"],"component":"bq"}` + "\n",
					forbidden: []string{"PW_C1", "PW_C2", "PW_C3", "PP_C1", "PP_C2", "PWD_C1", "PWD_C2", "UPW_C1", "MPP_C1", "DPW_C1", "OA2_T1", "OA2_K1", "OA2_T2", "OA2_K2", "OA2_PL1", "OA2_PK1"},
					required:  []string{`"passWord":"[REDACTED]"`, `"passPhrase":"[REDACTED]"`, `"passWd":"[REDACTED]"`, `"OAuth2Token":"[REDACTED]"`, `"OAuth2Key":"[REDACTED]"`, `"component":"bq"`},
				},
				{
					name:      "logfmt_and_escaped_json_camel_compound_and_oauth2",
					input:     "level=info passWord=PW_LF1 passPhrase=PP_LF1 passWd=PWD_LF1 PASSword=PW_LF2 OAuth2Token=OA2_LF1 OAuth2Key=OA2_LF2 component=bq\n" + `level=info msg="{\"passWord\":\"PW_ESC1\",\"passPhrase\":\"PP_ESC1\",\"OAuth2Token\":\"OA2_ESC1\"}" component=bq` + "\n",
					forbidden: []string{"PW_LF1", "PP_LF1", "PWD_LF1", "PW_LF2", "OA2_LF1", "OA2_LF2", "PW_ESC1", "PP_ESC1", "OA2_ESC1"},
					required:  []string{"passWord=[REDACTED]", "passPhrase=[REDACTED]", "passWd=[REDACTED]", "OAuth2Token=[REDACTED]", "OAuth2Key=[REDACTED]", "component=bq"},
				},
				{
					name:      "overlong_camel_compound_and_oauth2",
					input:     `{"pad":"` + overlongPad + `","passWord":"` + "\nOVERLONG_PW_CAMEL\"\n" + `{"pad":"` + overlongPad + `","OAuth2Token":"` + "\nOVERLONG_OA2_TOK\"\n",
					forbidden: []string{"OVERLONG_PW_CAMEL", "OVERLONG_OA2_TOK"},
					required:  []string{"[REDACTED]"},
				},
			} {
				assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
			}

			// Backwards-compatibility invariant: every representative legacy key matched by
			// reDiagJSONSecretKeyExact must match classifyDiagJSONKey in lower, UPPER, camel, and mixed case.
			legacyKeys := []string{
				"password", "passWord", "PassWord", "PASSword", "PASSWORD", "db_passWord", "db-PassWord",
				"passwd", "passWd", "PassWd", "PASSwd", "PASSWD", "db_passWd",
				"passphrase", "passPhrase", "PassPhrase", "PASSphrase", "PASSPHRASE", "key_passPhrase",
				"secret", "SecRet", "SECRET", "my_SecRet",
				"private_key", "private_Key", "PRIVATE_KEY", "private_key_id", "private_Key_Id",
				"client_secret", "client_Secret", "client_email", "client_Email", "client_id", "client_Id",
				"access_token", "access_ToKen", "refresh_token", "id_token", "subject_token", "actor_token",
				"session_token", "auth_token", "bearer_token", "api_token", "oauth_token",
				"token_json", "credentials_json", "credentials_file", "credential_file",
				"impersonate", "impersonate_service_account", "audience",
				"api_key", "x-api-key", "x-goog-api-key", "x-goog-iap-jwt-assertion", "iap-jwt-assertion",
				"x-auth-token", "x-csrf-token", "x-xsrf-token", "x-amz-security-token",
				"cookie", "cookie2", "set-cookie", "set-cookie2", "bearer", "jwt",
				"signing_secret", "hmac_secret", "webhook_secret", "jwt_secret", "session_secret", "shared_secret", "api_secret",
			}
			for _, k := range legacyKeys {
				if reDiagJSONSecretKeyExact.MatchString(k) && classifyDiagJSONKey(k) == overlongKeyMatchNone {
					t.Fatalf("legacy key %q matched reDiagJSONSecretKeyExact but missed classifyDiagJSONKey", k)
				}
			}
		})

		t.Run("p1_3_case_insensitive_header_auth_and_overlong_pending_colon", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				required  []string
			}{
				{
					name:      "mixed_case_header_prefixed_auth_logfmt",
					input:     "level=info http.request.header.Auth=s3cr3tBareValue99 HTTP.REQUEST.HEADER.AUTH=s3cr3tUpper99 header.Auth=s3cr3tHdr99 http_request_header_Auth=s3cr3tUnder99 request.headers.Auth=s3cr3tReq99 component=bq\n" + "level=info http.request.header.Auth=Basic dTpwdw== component=bq\n",
					forbidden: []string{"s3cr3tBareValue99", "s3cr3tUpper99", "s3cr3tHdr99", "s3cr3tUnder99", "s3cr3tReq99", "dTpwdw=="},
					required:  []string{"http.request.header.Auth=[REDACTED]", "HTTP.REQUEST.HEADER.AUTH=[REDACTED]", "header.Auth=[REDACTED]", "http_request_header_Auth=[REDACTED]", "request.headers.Auth=[REDACTED]", "component=bq"},
				},
				{
					name:      "overlong_pending_colon_http_header_auth_plain_and_escaped",
					input:     `{"pad":"` + overlongPad + `","http.request.header.auth":` + "\n\"OVERLONG_HDR_AUTH_PLAIN\"\n" + `{"pad":"` + overlongPad + `","http.request.header.Auth":` + "\n\"OVERLONG_HDR_AUTH_MIXED\"\n" + `level=info msg="{\"pad\":\"` + overlongPad + `\",\"http.request.header.auth\":` + "\n\\\"OVERLONG_HDR_AUTH_ESC\\\"}\"\n",
					forbidden: []string{"OVERLONG_HDR_AUTH_PLAIN", "OVERLONG_HDR_AUTH_MIXED", "OVERLONG_HDR_AUTH_ESC"},
					required:  []string{"[REDACTED]"},
				},
				{
					name:      "overlong_chained_index_suffixes",
					input:     `{"pad":"` + overlongPad + `","api_key[0][1]":` + "\n\"OVERLONG_BRACKET_CHAIN\"\n" + `{"pad":"` + overlongPad + `","api_key.0.1":` + "\n\"OVERLONG_DOT_CHAIN\"\n" + `{"pad":"` + overlongPad + `","http.request.header.Auth[0][1]":` + "\n\"OVERLONG_HDR_IDX_CHAIN\"\n",
					forbidden: []string{"OVERLONG_BRACKET_CHAIN", "OVERLONG_DOT_CHAIN", "OVERLONG_HDR_IDX_CHAIN"},
					required:  []string{"[REDACTED]"},
				},
			} {
				assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
			}
		})

		t.Run("p1_4_auth_object_containers_and_secret_obj_array_obj", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				required  []string
			}{
				{
					name:      "authorization_object_containers_single_multiline_overlong",
					input:     `{"authorization":{"scheme":"Basic","raw":"MY_AUTH_OBJ_SECRET","token":"MY_AUTH_OBJ_TOK"},"proxy_authorization":{"raw":"MY_PROXY_AUTH_OBJ"},"http.request.header.authorization":{"val":"MY_HDR_AUTH_OBJ"},"component":"bq"}` + "\n" + "{\"authorization\":\n{\"raw\":\"ML_AUTH_OBJ_SEC\"}}\n" + `{"pad":"` + overlongPad + `","authorization":` + "\n{\"raw\":\"OV_AUTH_OBJ_SEC\"}\n",
					forbidden: []string{"MY_AUTH_OBJ_SECRET", "MY_AUTH_OBJ_TOK", "MY_PROXY_AUTH_OBJ", "MY_HDR_AUTH_OBJ", "ML_AUTH_OBJ_SEC", "OV_AUTH_OBJ_SEC"},
					required:  []string{`"raw":"[REDACTED]"`, `"token":"[REDACTED]"`, `"component":"bq"`},
				},
				{
					name:      "secret_obj_nested_array_of_objects",
					input:     `{"credentials":{"entries":[{"value":"SECRET_IN_OBJ_IN_ARR"}]},"apiKey":{"keys":[{"raw":"AK_NESTED_SECRET"}]},"secrets":{"matrix":[[{"deep":"SECRET_2D_ARR_OBJ"}]]},"component":"bq"}` + "\n" + `{"pad":"` + overlongPad + `","credentials":{"entries":[` + "\n{\"value\":\"OV_SECRET_IN_OBJ_IN_ARR\"}\n]}}\n",
					forbidden: []string{"SECRET_IN_OBJ_IN_ARR", "AK_NESTED_SECRET", "SECRET_2D_ARR_OBJ", "OV_SECRET_IN_OBJ_IN_ARR"},
					required:  []string{`"value":"[REDACTED]"`, `"raw":"[REDACTED]"`, `"deep":"[REDACTED]"`, `"component":"bq"`},
				},
				{
					name:      "controls_auth_array_and_top_secret_array_obj_preserved",
					input:     `{"headers":{"Authorization":["other","Basic dTpwdw=="]},"X-API-Key":[{"note":"safe_note","api_secret":"SEC_INNER"}],"component":"bq"}` + "\n",
					forbidden: []string{"dTpwdw==", "SEC_INNER"},
					required:  []string{`"other"`, `"note":"safe_note"`, `"api_secret":"[REDACTED]"`, `"component":"bq"`},
				},
			} {
				assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
			}
		})

		t.Run("p2_1_iap_header_idempotency_exact", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name string
				in   string
				want string
			}{
				{
					name: "plain_colon",
					in:   "X-Goog-Iap-Jwt-Assertion: eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig_iap_idemp\n",
					want: "X-Goog-Iap-Jwt-Assertion: [REDACTED]",
				},
				{
					name: "escaped_json_colon",
					in:   `level=info msg="{\"hdr\":\"X-Goog-Iap-Jwt-Assertion: eyJhbGciOiJFUzI1NiJ9.payload.sig_esc\"}" component=bq` + "\n",
					want: `level=info msg="{\"hdr\":\"X-Goog-Iap-Jwt-Assertion: [REDACTED]\"}" component=bq`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil))
					if direct != tc.want {
						t.Fatalf("direct IAP header = %q, want %q", direct, tc.want)
					}
					doubleDirect := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(direct+"\n", nil, nil))
					if doubleDirect != tc.want {
						t.Fatalf("double-sanitized IAP header = %q, want %q", doubleDirect, tc.want)
					}
					for _, step := range diagParityChunkSteps(len(tc.in), []int{0, 1, 7, 64, 4096}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.in, step)
						got := buf.String()
						if got != tc.want {
							t.Fatalf("stream(step=%d) IAP header = %q, want %q", step, got, tc.want)
						}
					}
				})
			}
		})

		t.Run("p2_2_hawk_mac_googlelogin_sharedkey_and_proxy_prose", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				required  []string
			}{
				{
					name:      "hawk_id_ts_nonce_mac_colon_and_logfmt",
					input:     `level=error msg="Authorization: Hawk id=\"dh37fgj492je\", ts=\"1353832234\", nonce=\"j4h3g2\", mac=\"aB3dE5fG7h==\"" component=bq` + "\n" + `level=info authorization=Hawk id="dh37fgj492je", ts="1353832234", nonce="j4h3g2", mac="aB3dE5fG7h==" component=bq` + "\n",
					forbidden: []string{"dh37fgj492je", "j4h3g2", "aB3dE5fG7h=="},
					required:  []string{`msg="Authorization: [REDACTED]"`, `authorization=[REDACTED]`, "component=bq"},
				},
				{
					name:      "mac_googlelogin_sharedkey_schemes",
					input:     "Authorization: MAC id=\"h480djs93hd8\", ts=\"1336363200\", nonce=\"dj83hs9s\", mac=\"bhCQXTVyfj5cmA9uKkPFx1zeOXM=\"\nAuthorization: GoogleLogin auth=DQAAAGgA_GOOGLE_LOGIN_SECRET\nAuthorization: SharedKey myaccount:ctzMq410TV3wS7upTBcunJTDLExehWrFP8gm7rA4=\n",
					forbidden: []string{"h480djs93hd8", "dj83hs9s", "bhCQXTVyfj5cmA9uKkPFx1zeOXM=", "DQAAAGgA_GOOGLE_LOGIN_SECRET", "ctzMq410TV3wS7upTBcunJTDLExehWrFP8gm7rA4="},
					required:  []string{"Authorization: [REDACTED]"},
				},
				{
					name:      "proxy_misconfigured_prose_preserved",
					input:     `level=error msg="Authorization: Proxy misconfigured" component=bq` + "\n",
					forbidden: nil,
					required:  []string{`msg="Authorization: Proxy misconfigured"`, "component=bq"},
				},
			} {
				assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
			}
		})

		t.Run("p2_3_telemetry_exemption_and_llm_tokens", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				required  []string
			}{
				{
					name:      "singular_token_keys_redacted_on_cred_lines",
					input:     `level=error msg="credentials: open /sec/k.json: permission denied" generated_token=SECRET_GEN_TOK input_token=SECRET_IN_TOK context_token=SECRET_CTX_TOK component=bq` + "\n",
					forbidden: []string{"/sec/k.json", "SECRET_GEN_TOK", "SECRET_IN_TOK", "SECRET_CTX_TOK"},
					required:  []string{"generated_token=[REDACTED]", "input_token=[REDACTED]", "context_token=[REDACTED]", "component=bq"},
				},
				{
					name:      "llm_plural_token_telemetry_preserved_and_secret_tokens_redacted",
					input:     `level=error msg="credentials: open /sec/k.json: permission denied" prompt_tokens=120 completion_tokens=45 total_tokens=165 token_count=42 audio_tokens=10 image_tokens=5 cache_read_tokens=50 cache_creation_tokens=20 reasoning_tokens=30 thinking_tokens=15 thought_tokens=15 prediction_tokens=12 accepted_prediction_tokens=10 rejected_prediction_tokens=2 component=bq` + "\n" + `{"api_tokens":"SECRET_API_TOKS","tokens":["SECRET_BARE_TOKS"],"audioTokens":10,"cacheReadTokens":50,"acceptedPredictionTokens":12,"component":"bq"}` + "\n",
					forbidden: []string{"/sec/k.json", "SECRET_API_TOKS", "SECRET_BARE_TOKS"},
					required:  []string{"prompt_tokens=120", "audio_tokens=10", "image_tokens=5", "cache_read_tokens=50", "cache_creation_tokens=20", "reasoning_tokens=30", "thinking_tokens=15", "thought_tokens=15", "prediction_tokens=12", "accepted_prediction_tokens=10", "rejected_prediction_tokens=2", `"api_tokens":"[REDACTED]"`, `"audioTokens":10`, `"cacheReadTokens":50`, `"acceptedPredictionTokens":12`},
				},
			} {
				assertParity(t, tc.name, tc.input, tc.forbidden, tc.required)
			}
		})

		t.Run("final_review_followups", func(t *testing.T) {
			t.Parallel()
			t.Run("p1_1_standalone_client_id_preserved_and_prefixed_json_redacted", func(t *testing.T) {
				assertParity(
					t,
					"standalone_client_id_variants_preserved",
					"level=info client_id=otel-collector-01 clientId=otel-collector-02 client-id=otel-collector-03 component=bq\n",
					nil,
					[]string{"client_id=otel-collector-01", "clientId=otel-collector-02", "client-id=otel-collector-03", "component=bq"},
				)
				assertParity(
					t,
					"prefixed_and_json_client_id_still_redacted",
					"level=info oauth_client_id=SECRET_CID_1 oauthClientId=SECRET_CID_2 component=bq\n"+`{"client_id":"SECRET_JSON_CID","clientId":"SECRET_JSON_CAMEL_CID","component":"bq"}`+"\n",
					[]string{"SECRET_CID_1", "SECRET_CID_2", "SECRET_JSON_CID", "SECRET_JSON_CAMEL_CID"},
					[]string{"oauth_client_id=[REDACTED]", "oauthClientId=[REDACTED]", `"client_id":"[REDACTED]"`, `"clientId":"[REDACTED]"`, "component=bq", `"component":"bq"`},
				)
			})

			t.Run("p1_2_iap_redacted_prefix_spoof_and_idempotency", func(t *testing.T) {
				for _, tc := range []struct {
					name string
					in   string
					want string
				}{
					{
						name: "spoof_dot_suffix",
						in:   "X-Goog-Iap-Jwt-Assertion: [REDACTED].MY_REAL_IAP_TOKEN_999\n",
						want: "X-Goog-Iap-Jwt-Assertion: [REDACTED]",
					},
					{
						name: "spoof_backslash_suffix",
						in:   `X-Goog-Iap-Jwt-Assertion: [REDACTED]\MY_REAL_IAP_TOKEN_999` + "\n",
						want: "X-Goog-Iap-Jwt-Assertion: [REDACTED]",
					},
					{
						name: "spoof_underscore_suffix",
						in:   "X-Goog-Iap-Jwt-Assertion: [REDACTED]_MY_REAL_IAP_TOKEN_999\n",
						want: "X-Goog-Iap-Jwt-Assertion: [REDACTED]",
					},
					{
						name: "spoof_escaped_json_dot_suffix",
						in:   `level=info msg="{\"hdr\":\"X-Goog-Iap-Jwt-Assertion: [REDACTED].MY_REAL_IAP_TOKEN_999\"}" component=bq` + "\n",
						want: `level=info msg="{\"hdr\":\"X-Goog-Iap-Jwt-Assertion: [REDACTED]\"}" component=bq`,
					},
					{
						name: "idemp_plain",
						in:   "X-Goog-Iap-Jwt-Assertion: [REDACTED]\n",
						want: "X-Goog-Iap-Jwt-Assertion: [REDACTED]",
					},
					{
						name: "idemp_comma_tail",
						in:   "X-Goog-Iap-Jwt-Assertion: [REDACTED], ok\n",
						want: "X-Goog-Iap-Jwt-Assertion: [REDACTED], ok",
					},
					{
						name: "idemp_trailing_period",
						in:   "X-Goog-Iap-Jwt-Assertion: [REDACTED].\n",
						want: "X-Goog-Iap-Jwt-Assertion: [REDACTED].",
					},
					{
						name: "idemp_escaped_json",
						in:   `level=info msg="{\"hdr\":\"X-Goog-Iap-Jwt-Assertion: [REDACTED]\"}" component=bq` + "\n",
						want: `level=info msg="{\"hdr\":\"X-Goog-Iap-Jwt-Assertion: [REDACTED]\"}" component=bq`,
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil))
						if direct != tc.want {
							t.Fatalf("direct = %q, want %q", direct, tc.want)
						}
						for _, step := range diagParityChunkSteps(len(tc.in), []int{0, 1, 7, 64, 4096}) {
							var buf BoundedDiagBuffer
							buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
							writeDiagBoundaryChunks(t, &buf, tc.in, step)
							if got := buf.String(); got != tc.want {
								t.Fatalf("stream(step=%d) = %q, want %q", step, got, tc.want)
							}
						}
					})
				}
			})

			t.Run("p2_1_hawk_trailing_space_logfmt_ts_preserved", func(t *testing.T) {
				assertParity(
					t,
					"hawk_comma_ts_redacted_and_space_logfmt_ts_preserved",
					`level=info authorization=Hawk id="dh37fgj492je", nonce="j4h3g2", mac="aB3dE5fG7h==" ts=2026-12-02T00:00:00Z component=bq`+"\n"+`level=info authorization=Hawk id="dh37fgj492je", ts="1353832234", nonce="j4h3g2", mac="aB3dE5fG7h==" ts=2026-12-02T00:00:01Z component=bq`+"\n",
					[]string{"dh37fgj492je", "j4h3g2", "aB3dE5fG7h==", "1353832234"},
					[]string{"authorization=[REDACTED] ts=2026-12-02T00:00:00Z component=bq", "authorization=[REDACTED] ts=2026-12-02T00:00:01Z component=bq"},
				)
			})
		})
	})
}

func TestCollectorIssue225FollowUps(t *testing.T) {
	assertExactParity := func(t *testing.T, name, input, want string, checkJSON bool) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			direct := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(input, nil, nil), "\r\n")
			if direct != want {
				t.Fatalf("direct = %q, want %q", direct, want)
			}
			if checkJSON && !json.Valid([]byte(direct)) {
				t.Fatalf("direct JSON invalid: %s", direct)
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

	t.Run("standalone_semicolon_odbc_preserves_trailing_params", func(t *testing.T) {
		assertExactParity(
			t,
			"standalone_odbc_unquoted_and_quoted_passwords",
			"Server=db;Uid=sa;Password=SecretPass225;Encrypt=yes\n"+
				"Server=db;Uid=sa;Password=abc'def;Encrypt=yes\n"+
				`Server=db;Uid=sa;Password="a;b";Encrypt=yes`+"\n"+
				`Server=db;Uid=sa;Password="my""secret";Encrypt=yes`+"\n"+
				"Server=db;Uid=sa;Password='my''secret';Encrypt=yes\n"+
				"Server=db;Uid=sa;Password={a;b};Encrypt=yes\n"+
				"Driver={ODBC Driver 18};Server=db;Uid=sa;PWD=SecretPass225;Encrypt=yes\n",
			"Server=db;Uid=sa;Password=[REDACTED];Encrypt=yes\n"+
				"Server=db;Uid=sa;Password=[REDACTED];Encrypt=yes\n"+
				`Server=db;Uid=sa;Password="[REDACTED]";Encrypt=yes`+"\n"+
				`Server=db;Uid=sa;Password="[REDACTED]";Encrypt=yes`+"\n"+
				"Server=db;Uid=sa;Password='[REDACTED]';Encrypt=yes\n"+
				"Server=db;Uid=sa;Password=[REDACTED];Encrypt=yes\n"+
				"Driver={ODBC Driver 18};Server=db;Uid=sa;PWD=[REDACTED];Encrypt=yes",
			false,
		)
		assertExactParity(
			t,
			"non_odbc_semicolon_passwords_still_masked_in_full",
			"host=db.example user=reader password=first;Tail42 sslmode=require\n"+
				"level=warn password=abc;def component=bq\n"+
				"level=warn password=a;b=c component=bq\n"+
				"user=alice password=sec;ret=123 component=bq\n"+
				"host=web01 user=alice password=sec;ret=123 component=bq\n"+
				"Password=SecretPass225;Server=db\n"+
				"Server=db;Uid=sa password=sec;ret component=bq\n"+
				"Forwarded: for=192.0.2.1;host=api.example;proto=https password=MyPass;word9 component=bq\n"+
				"Server=db;Uid=sa password=sec;ret=123 component=bq\n"+
				"Server=db;Uid=sa;Password=sec;ret component=bq\n"+
				"Server = db ; Uid = sa ; Password = SecretPass225 ; Encrypt = yes\n"+
				"Server=db;Uid=sa;Password=SecretPass225;User ID=sa\n"+
				"Server=db;Uid=sa;Password=hello;not a conn key=123 component=bq\n",
			"host=db.example user=reader password=[REDACTED] sslmode=require\n"+
				"level=warn password=[REDACTED] component=bq\n"+
				"level=warn password=[REDACTED] component=bq\n"+
				"user=alice password=[REDACTED] component=bq\n"+
				"host=web01 user=alice password=[REDACTED] component=bq\n"+
				"Password=[REDACTED];Server=db\n"+
				"Server=db;Uid=sa password=[REDACTED] component=bq\n"+
				"Forwarded: for=192.0.2.1;host=api.example;proto=https password=[REDACTED] component=bq\n"+
				"Server=db;Uid=sa password=[REDACTED] component=bq\n"+
				"Server=db;Uid=sa;Password=[REDACTED] component=bq\n"+
				"Server = db ; Uid = sa ; Password = [REDACTED] ; Encrypt = yes\n"+
				"Server=db;Uid=sa;Password=[REDACTED];User ID=sa\n"+
				"Server=db;Uid=sa;Password=[REDACTED] key=123 component=bq",
			false,
		)
		assertExactParity(
			t,
			"json_connectionstring_trailing_semicolon_preserved",
			`{"connectionString":"Server=db;Uid=sa;Password=SecretPass225;"}`+"\n",
			`{"connectionString":"Server=db;Uid=sa;Password=[REDACTED];"}`,
			true,
		)
		t.Run("semicolon_anchor_check_linear_scaling", func(t *testing.T) {
			for _, pat := range []struct {
				name   string
				prefix string
				unit   string
				small  int
				large  int
			}{
				{name: "password_many_semicolons", prefix: "password=", unit: "a;", small: 500, large: 4000},
				{name: "repeated_password_semicolon_tokens", prefix: "", unit: "password=a;b ", small: 500, large: 4000},
				{name: "repeated_quoted_semicolon_pairs", prefix: "", unit: `a="x";`, small: 500, large: 4000},
				{name: "repeated_anchored_semicolon_runs", prefix: "", unit: "Server=db;Uid=sa ", small: 500, large: 4000},
			} {
				t.Run(pat.name, func(t *testing.T) {
					smallIn := pat.prefix + strings.Repeat(pat.unit, pat.small) + "\n"
					largeIn := pat.prefix + strings.Repeat(pat.unit, pat.large) + "\n"
					_ = sanitizeCollectorDiagnosticsWithExporterID(smallIn, nil, nil)
					s0 := time.Now()
					_ = sanitizeCollectorDiagnosticsWithExporterID(smallIn, nil, nil)
					durSmall := time.Since(s0)
					l0 := time.Now()
					_ = sanitizeCollectorDiagnosticsWithExporterID(largeIn, nil, nil)
					durLarge := time.Since(l0)
					t.Logf("%s scaling: %d=%v %d=%v", pat.name, pat.small, durSmall, pat.large, durLarge)
					maxLinear := max(150*time.Millisecond, 24*durSmall)
					if durLarge > maxLinear || durLarge > 3*time.Second {
						t.Fatalf("%s 8x linear bound exceeded: small=%v large=%v (max=%v)", pat.name, durSmall, durLarge, maxLinear)
					}
				})
			}
		})
	})

	t.Run("single_quoted_libpq_password_with_spaces_no_stray_quote", func(t *testing.T) {
		assertExactParity(
			t,
			"logfmt_and_standalone_single_quoted_libpq_spaces",
			"password='several words here' sslmode=require\n"+
				"host=db.example user=reader password='several words here' sslmode=require\n"+
				`host=db.example user=reader password='a\'b c' sslmode=require`+"\n"+
				"host = db.example user = reader password = 'several words' sslmode = require\n",
			"password='[REDACTED]' sslmode=require\n"+
				"host=db.example user=reader password='[REDACTED]' sslmode=require\n"+
				"host=db.example user=reader password='[REDACTED]' sslmode=require\n"+
				"host = db.example user = reader password = '[REDACTED]' sslmode = require",
			false,
		)
		// Parity guard: confirms JSON msg single-quoted libpq spacing matches standalone behavior.
		assertExactParity(
			t,
			"json_msg_single_quoted_libpq_spaces",
			`{"msg":"password='several words here' sslmode=require"}`+"\n",
			`{"msg":"password='[REDACTED]' sslmode=require"}`,
			true,
		)
		assertExactParity(
			t,
			"json_msg_single_quoted_libpq_escaped_quote",
			`{"msg":"host=db.example user=reader password='a\'b c' sslmode=require"}`+"\n",
			`{"msg":"host=db.example user=reader password='[REDACTED]' sslmode=require"}`,
			true,
		)
	})

	t.Run("bare_http_request_lines_and_debug_wrappers", func(t *testing.T) {
		bearerTok := strings.Join([]string{"eyJhbGciOiJFUzI1NiJ9", "eyJzdWIiOiJ1c2VyIn0", "sig_bare_225"}, ".")
		apiKeyTok := strings.Join([]string{"ak", "test", "225", "abc123456789"}, "_")
		assertExactParity(
			t,
			"bare_http_request_lines_secrets_and_benign_controls",
			"GET /cb?password=SecretPass225 401\n"+
				"POST /auth/otp/3G8X5Q2Z HTTP/1.1 200\n"+
				"GET /verify?token=SecretTok225&code=123456 HTTP/1.1 403\n"+
				"PUT /oauth/callback?access_token=SecretAcc225&state=ok HTTP/1.1 302\n"+
				"GET /healthz?format=json 200\n"+
				"POST /api/v1/metrics?limit=50 HTTP/1.1 200\n"+
				"GET /auth/otp/status HTTP/1.1 200\n"+
				"GET https://api.example/cb?password=SecretPass225 401\n"+
				"GET http://alice:SecretPass225@api.example/path 401\n"+
				"GET /webhooks/550e8400-e29b-41d4-a716-446655440000 401\n"+
				"GET /webhooks/550e8400-e29b-41d4-a716-446655440000 HTTP/1.1 403\n"+
				"GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"GET http://[::1]:8080/cb?password=SecretPass225 401\n"+
				"[GET http://[::1]:8080/cb?password=SecretPass225]\n"+
				"GET http://[::1]:8080/healthz?format=json 200\n"+
				"GET /cb?user[password]=SecretPass225&ok=1 401\n"+
				"[GET /cb?user[password]=SecretPass225]\n"+
				"[GET http://[::1/cb?password=SecretPass225]\n",
			"GET /cb?password=[REDACTED] 401\n"+
				"POST /auth/otp/[REDACTED] HTTP/1.1 200\n"+
				"GET /verify?token=[REDACTED]&code=[REDACTED] HTTP/1.1 403\n"+
				"PUT /oauth/callback?access_token=[REDACTED]&state=ok HTTP/1.1 302\n"+
				"GET /healthz?format=json 200\n"+
				"POST /api/v1/metrics?limit=50 HTTP/1.1 200\n"+
				"GET /auth/otp/status HTTP/1.1 200\n"+
				"GET https://api.example/cb?password=[REDACTED] 401\n"+
				"GET http://alice:[REDACTED]@api.example/path 401\n"+
				"GET /webhooks/[REDACTED] 401\n"+
				"GET /webhooks/[REDACTED] HTTP/1.1 403\n"+
				"GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"GET http://[::1]:8080/cb?password=[REDACTED] 401\n"+
				"[GET http://[::1]:8080/cb?password=[REDACTED]]\n"+
				"GET http://[::1]:8080/healthz?format=json 200\n"+
				"GET /cb?user[password]=[REDACTED]&ok=1 401\n"+
				"[GET /cb?user[password]=[REDACTED]]\n"+
				"[GET http://[::1/cb?password=[REDACTED]]",
			false,
		)
		// Parity guard: confirms bare HTTP request targets inside JSON msg remain redacted and valid JSON.
		assertExactParity(
			t,
			"json_msg_bare_http_request_line",
			`{"msg":"GET /cb?password=SecretPass225 401"}`+"\n",
			`{"msg":"GET /cb?password=[REDACTED] 401"}`,
			true,
		)
		t.Run("standalone_single_line_without_colon_eq_or_c", func(t *testing.T) {
			synthSK := strings.Join([]string{"sk", "live", "9988776655443322"}, "_")
			for _, tc := range []struct {
				name string
				in   string
				want string
			}{
				{
					name: "post_otp_route",
					in:   "POST /auth/otp/3G8X5Q2Z HTTP/1.1 200\n",
					want: "POST /auth/otp/[REDACTED] HTTP/1.1 200",
				},
				{
					name: "get_verify_numeric_code",
					in:   "GET /verify/634275 200\n",
					want: "GET /verify/[REDACTED] 200",
				},
				{
					name: "bare_str_apikey",
					in:   "Str(ApiKey " + synthSK + ")\n",
					want: "Str([REDACTED])",
				},
				{
					// Regression check: 7-char tok_9a8 is below collectBearerTokenSpans's 8-byte floor,
					// guarding the appendNonQuotedStructuralSpansCore Str( fast path.
					name: "bare_str_bearer",
					in:   "Str(Bearer tok_9a8)\n",
					want: "Str(Bearer [REDACTED])",
				},
				{
					name: "get_webhooks_uuid_401",
					in:   "GET /webhooks/550e8400-e29b-41d4-a716-446655440000 HTTP/1.1 401\n",
					want: "GET /webhooks/[REDACTED] HTTP/1.1 401",
				},
			} {
				assertExactParity(t, tc.name, tc.in, tc.want, false)
			}
		})
		assertExactParity(
			t,
			"bare_debug_str_and_slice_auth_schemes_and_benign_controls",
			"Str(Basic dXNlcjpwYXNz)\n"+
				"Str(Bearer "+bearerTok+")\n"+
				`Str(Digest username="alice", realm="api", nonce="abc", response="6629fae49393a05397450978507c4ef1")`+"\n"+
				"Str(ApiKey "+apiKeyTok+")\n"+
				"Str(AWS4-HMAC-SHA256 Credential="+strings.Join([]string{"AKIA", "TESTFIXTURE225EX"}, "")+"/20260101/us-east-1/s3/aws4_request, Signature=abcdef0123456789)\n"+
				`Slice(["Basic dXNlcjpwYXNz"])`+"\n"+
				`Slice(["Bearer `+bearerTok+`"])`+"\n"+
				`Slice(["Basic dXNlcjpwYXNz", "ok"])`+"\n"+
				"Str(hello world)\n"+
				"Str(Basic info)\n"+
				"Str(Basic authentication enabled)\n"+
				`Slice(["ok", "ready"])`+"\n"+
				`Slice(["Basic usage"])`+"\n"+
				`Str(Digest realm="api", username="unclosed) benign="1"`+"\n",
			"Str([REDACTED])\n"+
				"Str(Bearer [REDACTED])\n"+
				"Str([REDACTED])\n"+
				"Str([REDACTED])\n"+
				"Str([REDACTED])\n"+
				`Slice(["[REDACTED]"])`+"\n"+
				`Slice(["Bearer [REDACTED]"])`+"\n"+
				`Slice(["[REDACTED]", "ok"])`+"\n"+
				"Str(hello world)\n"+
				"Str(Basic info)\n"+
				"Str(Basic authentication enabled)\n"+
				`Slice(["ok", "ready"])`+"\n"+
				`Slice(["Basic usage"])`+"\n"+
				`Str([REDACTED]) benign="1"`,
			false,
		)
		t.Run("bare_debug_wrapper_linear_scaling", func(t *testing.T) {
			for _, pat := range []struct {
				name string
				unit string
			}{
				{name: "unclosed_str_openers", unit: "Str(Basic "},
				{name: "unclosed_slice_openers", unit: "Slice(["},
			} {
				t.Run(pat.name, func(t *testing.T) {
					smallIn := strings.Repeat(pat.unit, 500) + "\n"
					largeIn := strings.Repeat(pat.unit, 4000) + "\n"
					_ = sanitizeCollectorDiagnosticsWithExporterID(smallIn, nil, nil)
					s0 := time.Now()
					_ = sanitizeCollectorDiagnosticsWithExporterID(smallIn, nil, nil)
					durSmall := time.Since(s0)
					l0 := time.Now()
					_ = sanitizeCollectorDiagnosticsWithExporterID(largeIn, nil, nil)
					durLarge := time.Since(l0)
					maxLinear := max(150*time.Millisecond, 24*durSmall)
					if durLarge > maxLinear || durLarge > 3*time.Second {
						t.Fatalf("%s 8x linear bound exceeded: small=%v large=%v (max=%v)", pat.name, durSmall, durLarge, maxLinear)
					}
				})
			}
		})
	})

	t.Run("authorization_denied_preserves_following_http_method", func(t *testing.T) {
		assertExactParity(
			t,
			"logfmt_authorization_denied_before_http_request_and_secret_controls",
			"authorization=denied GET /verify?token=SecretTok225 403\n"+
				"level=warn authorization=denied POST /cb?password=SecretPass225 401 component=bq\n"+
				"level=warn authorization=denied PUT /auth/otp/3G8X5Q2Z 403 component=bq\n"+
				"authorization=denied GET https://api.example/verify?token=SecretTok225 403\n"+
				"authorization=denied GET http://[2001:db8::1]:8443/verify?token=SecretTok225 403\n"+
				"level=warn authorization=denied SecretTok225Actual component=bq\n"+
				"level=warn authorization=denied GET SecretTok225Actual component=bq\n"+
				"level=warn authorization=denied GET tok_a,tok_b component=bq\n"+
				"level=warn authorization=denied GET sec;ret component=bq\n"+
				"level=warn authorization=denied GET tok_a,component=bq\n",
			"authorization=[REDACTED] GET /verify?token=[REDACTED] 403\n"+
				"level=warn authorization=[REDACTED] POST /cb?password=[REDACTED] 401 component=bq\n"+
				"level=warn authorization=[REDACTED] PUT /auth/otp/[REDACTED] 403 component=bq\n"+
				"authorization=[REDACTED] GET https://api.example/verify?token=[REDACTED] 403\n"+
				"authorization=[REDACTED] GET http://[2001:db8::1]:8443/verify?token=[REDACTED] 403\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED],component=bq",
			false,
		)
		// Parity guard: confirms JSON msg authorization=denied before an HTTP request matches logfmt.
		assertExactParity(
			t,
			"json_msg_authorization_denied_before_http_request",
			`{"msg":"authorization=denied GET /verify?token=SecretTok225 403"}`+"\n",
			`{"msg":"authorization=[REDACTED] GET /verify?token=[REDACTED] 403"}`,
			true,
		)
		assertExactParity(
			t,
			"json_msg_authorization_denied_non_request_get_secret_fail_closed",
			`{"msg":"authorization=denied GET SecretTok225Actual component=bq"}`+"\n",
			`{"msg":"authorization=[REDACTED] component=bq"}`,
			true,
		)
		assertExactParity(
			t,
			"json_msg_authorization_denied_comma_token_fail_closed",
			`{"msg":"authorization=denied GET tok_a,tok_b component=bq"}`+"\n",
			`{"msg":"authorization=[REDACTED] component=bq"}`,
			true,
		)
	})

	t.Run("credentials_open_quoted_path_masks_untrusted_tail", func(t *testing.T) {
		assertExactParity(
			t,
			"quoted_and_unquoted_credentials_open_with_tails_and_benign_controls",
			`credentials: open "/tmp/secret.json": permission denied: secret_tail_225`+"\n"+
				"credentials: open /tmp/secret.json: permission denied: secret_tail_225\n"+
				`credentials: open "/tmp/secret.json": no such file or directory: /etc/other/key.json`+"\n"+
				`credentials: open "/tmp/secret.json": no such file or directory`+"\n"+
				`open "/tmp/benign.txt": permission denied: detail`+"\n",
			`credentials: open "[REDACTED]": permission denied: [REDACTED]`+"\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				`credentials: open "[REDACTED]": no such file or directory: [REDACTED]`+"\n"+
				`credentials: open "[REDACTED]": no such file or directory`+"\n"+
				`open "/tmp/benign.txt": permission denied: detail`,
			false,
		)
		// Parity guard: confirms JSON-escaped credentials: open quoted path redacts untrusted tails.
		assertExactParity(
			t,
			"json_credentials_open_quoted_path_masks_tail",
			`{"error":"credentials: open \"/tmp/secret.json\": permission denied: secret_tail_225"}`+"\n",
			`{"error":"credentials: open \"[REDACTED]\": permission denied: [REDACTED]"}`,
			true,
		)
	})
}

func TestCollectorIssue273FollowUps(t *testing.T) {
	assertExactParity := func(t *testing.T, name, input, want string, checkJSON bool) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			direct := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(input, nil, nil), "\r\n")
			if direct != want {
				t.Fatalf("direct = %q, want %q", direct, want)
			}
			if checkJSON && !json.Valid([]byte(direct)) {
				t.Fatalf("direct JSON invalid: %s", direct)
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

	t.Run("logfmt_password_with_anchor_key_tail_masked_in_full", func(t *testing.T) {
		assertExactParity(
			t,
			"space_separated_logfmt_vs_standalone_and_quoted_conn_strings",
			"level=warn password=sec;host=db.example component=bq\n"+
				"level=warn password=sec;server=db component=bq\n"+
				"password=sec;host=db.example component=bq\n"+
				"Password=SecretPass273;Server=db\n"+
				"Server=db;Uid=sa;Password=SecretPass273;Encrypt=yes\n"+
				`msg="Password=SecretPass273;Server=db"`+"\n"+
				`level=warn msg="note=1 password=sec;host=db.example component=bq"`+"\n",
			"level=warn password=[REDACTED] component=bq\n"+
				"level=warn password=[REDACTED] component=bq\n"+
				"password=[REDACTED] component=bq\n"+
				"Password=[REDACTED];Server=db\n"+
				"Server=db;Uid=sa;Password=[REDACTED];Encrypt=yes\n"+
				`msg="Password=[REDACTED];Server=db"`+"\n"+
				`level=warn msg="note=1 password=[REDACTED] component=bq"`,
			false,
		)
		// Regression check: JSON msg space-separated logfmt password with anchor-key tail masks in full.
		assertExactParity(
			t,
			"json_msg_logfmt_password_with_anchor_key_tail_masked_in_full",
			`{"msg":"level=warn password=sec;host=db.example component=bq"}`+"\n",
			`{"msg":"level=warn password=[REDACTED] component=bq"}`,
			true,
		)
		// Parity guard: confirms standalone post-password anchor inside JSON msg/connectionString stays preserved.
		assertExactParity(
			t,
			"json_msg_standalone_post_password_server_anchor",
			`{"msg":"Password=SecretPass273;Server=db"}`+"\n",
			`{"msg":"Password=[REDACTED];Server=db"}`,
			true,
		)
		// Parity guard: confirms JSON connectionString post-password Server anchor preserves ;Server=db.
		assertExactParity(
			t,
			"json_connectionstring_post_password_server_anchor",
			`{"connectionString":"Password=SecretPass273;Server=db"}`+"\n",
			`{"connectionString":"Password=[REDACTED];Server=db"}`,
			true,
		)
	})

	t.Run("benign_200_uuid_titlecase_basic_prose_and_unquoted_open_tail", func(t *testing.T) {
		assertExactParity(
			t,
			"plain_200_uuid_preserved_while_401_403_otp_and_query_masked",
			"auth=ok GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"oauth_client=ready GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000 HTTP/1.1 200\n"+
				"authorization=ok GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"GET /webhooks/550e8400-e29b-41d4-a716-446655440000 401\n"+
				"GET /webhooks/550e8400-e29b-41d4-a716-446655440000 HTTP/1.1 403\n"+
				"GET /auth/otp/3G8X5Q2Z HTTP/1.1 200\n"+
				"GET /cb?password=SecretPass273 200\n"+
				"authorization=ok GET /api/v1/items/0123456789abcdef01234567 200\n"+
				"authorization=Bearer tok_abc123456789 GET /download/ZZSECRETOPAQUE273TOKENXX 200\n"+
				"authorization=Bearer tok_abc123456789 GET /share/ZZSECRETOPAQUE273TOKENXX 200\n"+
				"authorization=Bearer tok_abc123456789 GET /files/ZZSECRETOPAQUE273TOKENXX 200\n"+
				"authorization=Bearer tok_abc123456789 GET /webhooks/ZZSECRETOPAQUE273TOKENXX 200\n"+
				"authorization=Bearer tok_abc123456789 GET /s/ZZSECRETOPAQUE273TOKENXX 200\n"+
				"auth=ok GET /auth/otp/123e4567-e89b-12d3-a456-426614174000 200\n"+
				"authorization=ok GET /download/123e4567-e89b-12d3-a456-426614174000 200\n"+
				"authorization=ok GET /download/v1/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /files/reports/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /share/links/0123456789abcdef01234567 200\n"+
				"authorization=ok GET /s/v1/550e8400-e29b-41d4-a716-446655440000 404\n"+
				"authorization=ok GET /webhooks/v2/550e8400-e29b-41d4-a716-446655440000 404\n"+
				"authorization=ok GET /api/v1/items/0123456789abcdef01234567 404\n"+
				"authorization=ok GET /download-file/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /file-download/v1/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /signed-download/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /share-link/0123456789abcdef01234567 200\n"+
				"authorization=ok GET /public-share/550e8400-e29b-41d4-a716-446655440000 404\n"+
				"authorization=ok GET /shared-file/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /webhook-callback/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /file_download/v2/550e8400-e29b-41d4-a716-446655440000 404\n"+
				"authorization=ok GET /go/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /go/v1/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /v1/s/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /api/s/0123456789abcdef01234567 200\n"+
				"authorization=ok GET /tenant/r/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /api/go/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /api/go/0123456789abcdef01234567 200\n"+
				"authorization=ok GET /api/go//550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /api/go/550e8400-e29b-41d4-a716-446655440000/meta 200\n"+
				"authorization=ok GET /downloadFile/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /v1/downloadFile/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /DownloadFile/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /tenant-a/DownloadFile/0123456789abcdef01234567 404\n"+
				"authorization=ok GET /shareLink/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /v1/shareLink/0123456789abcdef01234567 200\n"+
				"authorization=ok GET /webhookCallback/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /tenant-a/webhookCallback/0123456789abcdef01234567 404\n"+
				"authorization=ok GET /fileDownload/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /publicShare/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /oauth2Callback/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /OAuth2Callback/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /magicLink/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /passwordReset/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /APIKey/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /HTTPSDownload/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /download.file/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /download%2Dfile/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /download%5Ffile/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /file%2Edownload/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /upload/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /v1/export/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /signed-url/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /signedUrl/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /credentials/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /v1/credentials/0123456789abcdef01234567 200\n"+
				"authorization=ok GET /authentication/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /authorization/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /jwt/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /assertion/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /assertions/550e8400-e29b-41d4-a716-446655440000 404\n"+
				"authorization=ok GET /foo/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /mystery-endpoint/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /v1/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /api/v1/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /profile/v1/foo/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /api/v1/UserProfile123456/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /user-apikeys/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /project-passphrase/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /user-privatekey/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /user-sharelink/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /service-bearer/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /user-mystery/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /user-somethingverylongunknown/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /%64ownload/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /%77ebhooks/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /%64ownload/items/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /v1/%63redentials/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /%69tems/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /api%2Fdownload/items/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /api/v1/users/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /api/v1/traces/0123456789abcdef01234567 200\n"+
				"authorization=ok GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000/comments/660e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000/660e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /profile/v1/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /filetype/v1/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /userProfile/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /v1/userProfile/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /UserProfile/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /itemList/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /ItemList/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /userS/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /rService/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /goItems/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /user-s/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /r-service/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=ok GET /api/go/items/550e8400-e29b-41d4-a716-446655440000 200\n",
			"auth=ok GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"oauth_client=ready GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000 HTTP/1.1 200\n"+
				"authorization=[REDACTED] GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"GET /webhooks/[REDACTED] 401\n"+
				"GET /webhooks/[REDACTED] HTTP/1.1 403\n"+
				"GET /auth/otp/[REDACTED] HTTP/1.1 200\n"+
				"GET /cb?password=[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /api/v1/items/0123456789abcdef01234567 200\n"+
				"authorization=[REDACTED] GET /download/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /share/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /files/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /webhooks/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /s/[REDACTED] 200\n"+
				"auth=ok GET /auth/otp/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /download/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /download/v1/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /files/reports/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /share/links/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /s/v1/[REDACTED] 404\n"+
				"authorization=[REDACTED] GET /webhooks/[REDACTED] 404\n"+
				"authorization=[REDACTED] GET /api/v1/items/0123456789abcdef01234567 404\n"+
				"authorization=[REDACTED] GET /download-file/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /file-download/v1/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /signed-download/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /share-link/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /public-share/[REDACTED] 404\n"+
				"authorization=[REDACTED] GET /shared-file/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /webhook-callback/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /file_download/v2/[REDACTED] 404\n"+
				"authorization=[REDACTED] GET /go/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /go/v1/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /v1/s/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /api/s/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /tenant/r/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /api/go/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /api/go/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /api/go//[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /api/go/[REDACTED]/meta 200\n"+
				"authorization=[REDACTED] GET /downloadFile/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /v1/downloadFile/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /DownloadFile/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /tenant-a/DownloadFile/[REDACTED] 404\n"+
				"authorization=[REDACTED] GET /shareLink/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /v1/shareLink/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /webhookCallback/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /tenant-a/webhookCallback/[REDACTED] 404\n"+
				"authorization=[REDACTED] GET /fileDownload/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /publicShare/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /oauth2Callback/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /OAuth2Callback/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /magicLink/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /passwordReset/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /APIKey/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /HTTPSDownload/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /download.file/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /download%2Dfile/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /download%5Ffile/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /file%2Edownload/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /upload/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /v1/export/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /signed-url/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /signedUrl/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /credentials/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /v1/credentials/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /authentication/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /authorization/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /jwt/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /assertion/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /assertions/[REDACTED] 404\n"+
				"authorization=[REDACTED] GET /foo/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /mystery-endpoint/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /v1/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /api/v1/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /profile/v1/foo/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /api/v1/[REDACTED]/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /user-apikeys/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /project-passphrase/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /user-privatekey/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /user-sharelink/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /service-bearer/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /user-mystery/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /user-somethingverylongunknown/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /%64ownload/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /%77ebhooks/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /%64ownload/items/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /v1/%63redentials/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /%69tems/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /api%2Fdownload/items/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /api/v1/users/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /api/v1/traces/0123456789abcdef01234567 200\n"+
				"authorization=[REDACTED] GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000/comments/660e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000/[REDACTED] 200\n"+
				"authorization=[REDACTED] GET /profile/v1/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /filetype/v1/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /userProfile/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /v1/userProfile/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /UserProfile/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /itemList/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /ItemList/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /userS/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /rService/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /goItems/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /user-s/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /r-service/550e8400-e29b-41d4-a716-446655440000 200\n"+
				"authorization=[REDACTED] GET /api/go/items/550e8400-e29b-41d4-a716-446655440000 200",
			false,
		)
		for _, tc := range []struct {
			name  string
			input string
			want  string
		}{
			{
				name:  "json_msg_credentials_route_masked",
				input: `{"msg":"authorization=ok GET /credentials/550e8400-e29b-41d4-a716-446655440000 200"}` + "\n",
				want:  `{"msg":"authorization=[REDACTED] GET /credentials/[REDACTED] 200"}`,
			},
			{
				name:  "json_msg_authentication_route_masked",
				input: `{"msg":"authorization=ok GET /authentication/550e8400-e29b-41d4-a716-446655440000 200"}` + "\n",
				want:  `{"msg":"authorization=[REDACTED] GET /authentication/[REDACTED] 200"}`,
			},
			{
				name:  "json_msg_authorization_route_masked",
				input: `{"msg":"authorization=ok GET /authorization/550e8400-e29b-41d4-a716-446655440000 200"}` + "\n",
				want:  `{"msg":"authorization=[REDACTED] GET /authorization/[REDACTED] 200"}`,
			},
			{
				name:  "json_msg_jwt_route_masked",
				input: `{"msg":"authorization=ok GET /jwt/550e8400-e29b-41d4-a716-446655440000 200"}` + "\n",
				want:  `{"msg":"authorization=[REDACTED] GET /jwt/[REDACTED] 200"}`,
			},
			{
				name:  "json_msg_assertion_route_masked",
				input: `{"msg":"authorization=ok GET /assertion/550e8400-e29b-41d4-a716-446655440000 200"}` + "\n",
				want:  `{"msg":"authorization=[REDACTED] GET /assertion/[REDACTED] 200"}`,
			},
			{
				name:  "json_msg_percent_encoded_download_route_masked",
				input: `{"msg":"authorization=ok GET /%64ownload/550e8400-e29b-41d4-a716-446655440000 200"}` + "\n",
				want:  `{"msg":"authorization=[REDACTED] GET /%64ownload/[REDACTED] 200"}`,
			},
		} {
			assertExactParity(t, tc.name, tc.input, tc.want, true)
		}
		assertExactParity(
			t,
			"titlecase_basic_words_preserved_while_base64_basic_masked",
			"Str(Basic Authentication)\n"+
				"Str(Basic Overview)\n"+
				`Slice(["Basic Settings"])`+"\n"+
				"Str(Basic Configuration)\n"+
				"Str(Basic Documentation)\n"+
				"Str(Basic Password)\n"+
				"Str(Basic Secret)\n"+
				"Str(Basic Qwertyuiopasdfgh)\n"+
				"Str(Basic Sunshine)\n"+
				"Str(Basic Qwertyuiop)\n"+
				"Str(Basic dXNlcjpwYXNz)\n"+
				`Slice(["Basic dXNlcjpwYXNz"])`+"\n"+
				"Str(Basic YWRtaW46c2VjcmV0)\n",
			"Str(Basic Authentication)\n"+
				"Str(Basic Overview)\n"+
				`Slice(["Basic Settings"])`+"\n"+
				"Str(Basic Configuration)\n"+
				"Str(Basic Documentation)\n"+
				"Str([REDACTED])\n"+
				"Str([REDACTED])\n"+
				"Str([REDACTED])\n"+
				"Str([REDACTED])\n"+
				"Str([REDACTED])\n"+
				"Str([REDACTED])\n"+
				`Slice(["[REDACTED]"])`+"\n"+
				"Str([REDACTED])",
			false,
		)
		assertExactParity(
			t,
			"authorization_denied_preserves_benign_prose_while_masking_secrets",
			"level=warn authorization=denied user not permitted component=bq\n"+
				"level=warn authorization=denied missing scope component=bq\n"+
				"level=warn authorization=denied request rejected by policy component=bq\n"+
				"level=warn authorization=denied actor not allowed component=bq\n"+
				"level=warn authorization=denied user not permitted to access bigquery dataset component=bq\n"+
				"level=warn authorization=denied failed because IAM service returned 403 component=bq\n"+
				"level=warn authorization=denied caller does not have permission to use bigquery component=bq\n"+
				"level=warn authorization=denied missing key component=bq\n"+
				"level=warn authorization=denied missing key SecretTok273 component=bq\n"+
				"level=warn authorization=denied missing key mypassphrase component=bq\n"+
				"level=warn authorization=denied user not permitted on project my-prod-project component=bq\n"+
				"level=warn authorization=denied user not permitted on dataset my_dataset_1 component=bq\n"+
				"level=warn authorization=denied user not permitted on project us-east1-prod component=bq\n"+
				"level=warn authorization=denied user not permitted my_dataset_1 component=bq\n"+
				"level=warn authorization=denied user not permitted on dataset my_dataset_a1b2c3d4 component=bq\n"+
				"level=warn authorization=denied user not permitted on dataset my_dataset_634275 component=bq\n"+
				"level=warn authorization=denied user not permitted on dataset my_dataset_1 SecretTok273Actual component=bq\n"+
				"level=warn authorization=denied user not permitted on project my-secret-token component=bq\n"+
				"level=warn authorization=denied user not permitted on project mypassphrase component=bq\n"+
				"level=warn authorization=denied user not permitted my-prod-project component=bq\n"+
				"level=warn authorization=denied user not permitted 634275 component=bq\n"+
				"level=warn authorization=denied user not permitted 4827 component=bq\n"+
				"level=warn authorization=denied invalid code 0482 component=bq\n"+
				"level=warn authorization=denied GET SecretTok273Actual component=bq\n"+
				"level=warn authorization=denied GET tok_a,tok_b component=bq\n"+
				"level=warn authorization=denied GET sec;ret component=bq\n"+
				"level=warn authorization=denied user not permitted SecretTok273Actual component=bq\n"+
				"level=warn authorization=denied mypassphrase here component=bq\n"+
				"level=warn authorization=denied tok_a for SecretTok273Actual component=bq\n"+
				"level=warn authorization=denied GET for SecretTok273Actual component=bq\n"+
				"level=warn authorization=denied SecretTok1 via SecretTok2 component=bq\n"+
				"level=warn authorization=denied GET user not permitted component=bq\n"+
				"level=warn authorization=denied GET for mypassphrase component=bq\n"+
				"level=warn authorization=denied GET mypassphrase component=bq\n"+
				"level=warn authorization=denied tok_a for mypassphrase component=bq\n"+
				"level=warn authorization=denied user not permitted mypassphrase component=bq\n"+
				"level=warn authorization=denied missing scope mypassphrase component=bq\n"+
				"level=warn authorization=denied GET user is not permitted to access resource at endpoint SecretTok273Actual component=bq\n"+
				"level=warn authorization=denied user not permitted, SecretTok273Actual component=bq\n"+
				"authorization=denied GET /verify?token=SecretTok273 403\n",
			"level=warn authorization=[REDACTED] user not permitted component=bq\n"+
				"level=warn authorization=[REDACTED] missing scope component=bq\n"+
				"level=warn authorization=[REDACTED] request rejected by policy component=bq\n"+
				"level=warn authorization=[REDACTED] actor not allowed component=bq\n"+
				"level=warn authorization=[REDACTED] user not permitted to access bigquery dataset component=bq\n"+
				"level=warn authorization=[REDACTED] failed because IAM service returned 403 component=bq\n"+
				"level=warn authorization=[REDACTED] caller does not have permission to use bigquery component=bq\n"+
				"level=warn authorization=[REDACTED] missing key component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] user not permitted on project my-prod-project component=bq\n"+
				"level=warn authorization=[REDACTED] user not permitted on dataset my_dataset_1 component=bq\n"+
				"level=warn authorization=[REDACTED] user not permitted on project us-east1-prod component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] user not permitted component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"level=warn authorization=[REDACTED] component=bq\n"+
				"authorization=[REDACTED] GET /verify?token=[REDACTED] 403",
			false,
		)
		// Parity guard: confirms JSON msg authorization=denied preserves closed-list benign prose.
		assertExactParity(
			t,
			"json_msg_authorization_denied_preserves_benign_prose",
			`{"msg":"authorization=denied user not permitted component=bq"}`+"\n",
			`{"msg":"authorization=[REDACTED] user not permitted component=bq"}`,
			true,
		)
		assertExactParity(
			t,
			"json_msg_authorization_denied_preserves_dataset_id",
			`{"msg":"authorization=denied user not permitted on dataset my_dataset_1 component=bq"}`+"\n",
			`{"msg":"authorization=[REDACTED] user not permitted on dataset my_dataset_1 component=bq"}`,
			true,
		)
		assertExactParity(
			t,
			"custom_auth_scheme_with_resource_noun_masks_token",
			"Authorization: CustomAuth service xy_live_99\n"+
				"level=warn authorization=CustomAuth service xy_live_99 component=bq\n",
			"Authorization: [REDACTED]\n"+
				"level=warn authorization=[REDACTED] component=bq",
			false,
		)
		assertExactParity(
			t,
			"json_msg_custom_auth_scheme_with_resource_noun_masks_token",
			`{"msg":"authorization=CustomAuth service xy_live_99 component=bq"}`+"\n",
			`{"msg":"authorization=[REDACTED] component=bq"}`,
			true,
		)
		assertExactParity(
			t,
			"json_msg_authorization_denied_mypassphrase_and_get_for_secret_masked",
			`{"msg":"authorization=denied mypassphrase here component=bq"}`+"\n"+
				`{"msg":"authorization=denied GET for SecretTok273Actual component=bq"}`+"\n"+
				`{"msg":"authorization=denied GET for mypassphrase component=bq"}`+"\n",
			`{"msg":"authorization=[REDACTED] component=bq"}`+"\n"+
				`{"msg":"authorization=[REDACTED] component=bq"}`+"\n"+
				`{"msg":"authorization=[REDACTED] component=bq"}`,
			false,
		)
		assertExactParity(
			t,
			"unquoted_and_quoted_credentials_open_preserves_trailing_safe_logfmt_kv",
			"credentials: open /tmp/secret.json: permission denied: secret_tail_273 component=bq\n"+
				`credentials: open "/tmp/secret.json": permission denied: secret_tail_273 component=bq`+"\n"+
				"credentials: open /tmp/secret.json: permission denied: secret_tail_273 extra leak\n"+
				"credentials: open /tmp/secret.json: permission denied: secret_tail_273 password=MY_DB_SECRET component=bq\n"+
				"credentials: open /tmp/secret.json: permission denied: secret_tail_273 component=bq password=MY_DB_SECRET\n"+
				"credentials: open /tmp/secret.json: permission denied: raw_tail component=bq MY_ACTUAL_SECRET\n"+
				"credentials: open /tmp/secret.json: permission denied: raw_tail foo=bar /etc/other/key.json\n"+
				"credentials: open /tmp/secret.json: permission denied: detail hint=MySecretPassPhrase component=bq\n"+
				`credentials: open "/tmp/secret.json": permission denied: detail hint=MySecretPassPhrase component=bq`+"\n"+
				`credentials: open /tmp/secret.json: permission denied: raw_tail component="MY_ACTUAL_SECRET"`+"\n"+
				"credentials: open /tmp/secret.json: permission denied: detail error=ZZSECRET273 component=bq\n"+
				"credentials: open /tmp/secret.json: permission denied: detail error=ZZSECRET273\n"+
				"credentials: open /tmp/secret.json: permission denied: detail msg=ZZSECRET273\n"+
				"credentials: open /tmp/secret.json: permission denied: detail reason=ZZSECRET273\n"+
				"credentials: open /tmp/secret.json: permission denied: detail status=ZZSECRET273\n"+
				"credentials: open /tmp/secret.json: permission denied: detail host=ZZSECRET273\n"+
				"credentials: open /tmp/secret.json: permission denied: detail component=ZZSECRET273\n"+
				"credentials: open /tmp/secret.json: permission denied: detail code=0482 component=bq\n"+
				"credentials: open /tmp/secret.json: permission denied: detail code=4827 component=bq\n"+
				"credentials: open /tmp/secret.json: permission denied: detail status=403 component=bq\n"+
				"credentials: open /tmp/secret.json: permission denied: detail component=mypassphrase\n"+
				"credentials: open /tmp/secret.json: permission denied: detail service=my_secret_value component=bq\n"+
				"credentials: open /tmp/secret.json: permission denied: detail service=bigquery_exporter component=otel-collector\n"+
				"credentials: open /tmp/secret.json: permission denied: detail component=correcthorsebatterystaple\n"+
				"credentials: open /tmp/secret.json: permission denied: detail service=mycredential component=bq\n",
			"credentials: open [REDACTED]: permission denied: [REDACTED] component=bq\n"+
				`credentials: open "[REDACTED]": permission denied: [REDACTED] component=bq`+"\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED] component=bq\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED] component=bq password=[REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED] component=bq\n"+
				`credentials: open "[REDACTED]": permission denied: [REDACTED] component=bq`+"\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED] component=bq\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED] component=bq\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED] component=bq\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED] status=403 component=bq\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED] component=bq\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED] service=bigquery_exporter component=otel-collector\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED]\n"+
				"credentials: open [REDACTED]: permission denied: [REDACTED] component=bq",
			false,
		)
	})

	t.Run("non_root_go_configured_secret_idempotency_and_stream_parity", func(t *testing.T) {
		cases := []struct {
			name    string
			secrets []string
			input   string
			want    string
		}{
			{
				name:    "unrecognized_configured_secret_masks_trailing_uuid",
				secrets: []string{"MyCustomLiteral"},
				input:   "authorization=ok GET /api/go/MyCustomLiteral/550e8400-e29b-41d4-a716-446655440000 200\n",
				want:    "authorization=[REDACTED] GET /api/go/[REDACTED]/[REDACTED] 200",
			},
			{
				name:    "resource_noun_configured_secret_masks_trailing_uuid_under_go",
				secrets: []string{"items"},
				input:   "authorization=ok GET /api/go/items/550e8400-e29b-41d4-a716-446655440000 200\n",
				want:    "authorization=[REDACTED] GET /api/go/[REDACTED]/[REDACTED] 200",
			},
			{
				name:    "resource_noun_configured_secret_masks_trailing_uuid_under_v1",
				secrets: []string{"items"},
				input:   "authorization=ok GET /api/v1/items/550e8400-e29b-41d4-a716-446655440000 200\n",
				want:    "authorization=[REDACTED] GET /api/v1/[REDACTED]/[REDACTED] 200",
			},
			{
				name:    "unrelated_configured_secret_preserves_benign_go_items_uuid",
				secrets: []string{"OtherSecretVal"},
				input:   "authorization=ok GET /api/go/items/550e8400-e29b-41d4-a716-446655440000 200\n",
				want:    "authorization=[REDACTED] GET /api/go/items/550e8400-e29b-41d4-a716-446655440000 200",
			},
			{
				name:    "camel_secret_word_configured_secret_masks_trailing_uuid",
				secrets: []string{"SuperSecretPass"},
				input:   "authorization=ok GET /api/go/SuperSecretPass/550e8400-e29b-41d4-a716-446655440000 200\n",
				want:    "authorization=[REDACTED] GET /api/go/[REDACTED]/[REDACTED] 200",
			},
			{
				name:    "opaque_configured_secret_masks_trailing_uuid",
				secrets: []string{"ZZSECRETOPAQUE273TOKENXX"},
				input:   "authorization=ok GET /api/go/ZZSECRETOPAQUE273TOKENXX/550e8400-e29b-41d4-a716-446655440000 200\n",
				want:    "authorization=[REDACTED] GET /api/go/[REDACTED]/[REDACTED] 200",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				direct := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(tc.input, tc.secrets, nil), "\r\n")
				if direct != tc.want {
					t.Fatalf("direct = %q, want %q", direct, tc.want)
				}
				doubleDirect := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(direct+"\n", tc.secrets, nil), "\r\n")
				if doubleDirect != tc.want {
					t.Fatalf("double-sanitized direct = %q, want %q", doubleDirect, tc.want)
				}
				for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 1, 7, 64, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secrets...)
					writeDiagBoundaryChunks(t, &buf, tc.input, step)
					if got := buf.String(); got != tc.want {
						t.Fatalf("stream(step=%d) = %q, want %q", step, got, tc.want)
					}
				}
			})
		}
	})

	t.Run("scan_logfmt_unquoted_direct_key_start_resolution", func(t *testing.T) {
		logfmtLine := "level=warn password=sec;host=db.example component=bq"
		valStart := strings.Index(logfmtLine, "password=") + len("password=")
		vEnd, _, _ := scanLogfmtUnquotedFieldEndWithFlags(logfmtLine, valStart, logfmtKeyExplicitCred)
		wantEnd := strings.Index(logfmtLine, " component=bq")
		if vEnd != wantEnd {
			t.Fatalf("logfmt direct scan vEnd = %d (%q), want %d (%q)", vEnd, logfmtLine[valStart:vEnd], wantEnd, logfmtLine[valStart:wantEnd])
		}
		odbcLine := "Server=db;Uid=sa;Password=SecretPass273;Encrypt=yes"
		odbcValStart := strings.Index(odbcLine, "Password=") + len("Password=")
		odbcEnd, _, _ := scanLogfmtUnquotedFieldEndWithFlags(odbcLine, odbcValStart, logfmtKeyExplicitCred)
		wantODBCEnd := strings.Index(odbcLine, ";Encrypt=yes")
		if odbcEnd != wantODBCEnd {
			t.Fatalf("odbc direct scan vEnd = %d (%q), want %d (%q)", odbcEnd, odbcLine[odbcValStart:odbcEnd], wantODBCEnd, odbcLine[odbcValStart:wantODBCEnd])
		}
	})

	t.Run("nil_state_scan_logfmt_unquoted_linear_scaling", func(t *testing.T) {
		smallIn := "password=" + strings.Repeat("a;", 500)
		largeIn := "password=" + strings.Repeat("a;", 16000)
		minDuration := func(in string) (time.Duration, int) {
			var best time.Duration
			vEnd := 0
			for trial := range 5 {
				t0 := time.Now()
				vEnd, _, _ = scanLogfmtUnquotedFieldEndWithFlags(in, len("password="), logfmtKeyExplicitCred)
				d := time.Since(t0)
				if trial == 0 || d < best {
					best = d
				}
			}
			return best, vEnd
		}
		_, _, _ = scanLogfmtUnquotedFieldEndWithFlags(smallIn, len("password="), logfmtKeyExplicitCred)
		durSmall, _ := minDuration(smallIn)
		durLarge, vEnd := minDuration(largeIn)
		if vEnd != len(largeIn) {
			t.Fatalf("vEnd = %d, want %d", vEnd, len(largeIn))
		}
		t.Logf("nil_state_scan_logfmt_unquoted scaling (min-of-5): 500=%v 16000=%v", durSmall, durLarge)
		maxLinear := max(400*time.Millisecond, 200*durSmall)
		if durLarge > maxLinear || durLarge > 2*time.Second {
			t.Fatalf("nil-state scan exceeded linear bound: small=%v large=%v (max=%v)", durSmall, durLarge, maxLinear)
		}
	})
}
