// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/config/configopaque"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func TestCollectorIssue156DiagRedactionHardening(t *testing.T) {
	t.Run("credential_masking_precedes_exporter_id_redaction", func(t *testing.T) {
		forms := buildExporterIDRedactionForms("bigquery")
		secrets := []string{"bigquery@example.iam.gserviceaccount.com"}

		rawBearer := "Authorization: Bearer examplePrefix+bigquery+exampleSuffix"
		gotBearer := sanitizeCollectorDiagnosticsWithExporterID(rawBearer, secrets, forms)
		if gotBearer != "Authorization: Bearer [REDACTED]" {
			t.Fatalf("sanitizeCollectorDiagnosticsWithExporterID(bearer) = %q, want %q", gotBearer, "Authorization: Bearer [REDACTED]")
		}

		rawSA := "impersonate_service_account=bigquery@example.iam.gserviceaccount.com exporter=bigquery"
		gotSA := sanitizeCollectorDiagnosticsWithExporterID(rawSA, secrets, forms)
		if strings.Contains(gotSA, "example.iam.gserviceaccount.com") || strings.Contains(gotSA, "bigquery") {
			t.Fatalf("sanitizeCollectorDiagnosticsWithExporterID(SA) leaked details: %q", gotSA)
		}
		if gotSA != "impersonate_service_account=[REDACTED] exporter=<interpolated-exporter>" {
			t.Fatalf("sanitizeCollectorDiagnosticsWithExporterID(SA) = %q", gotSA)
		}

		pemLine := "Authorization: Bearer examplePrefix+bigquery+exampleSuffix sa=bigquery@example.iam.gserviceaccount.com -----BEGIN PRIVATE KEY-----MII"
		gotPEM, nextInBlock, suppress := sanitizePEMLineWithExporterID(pemLine, false, secrets, forms)
		if suppress || !nextInBlock {
			t.Fatalf("sanitizePEMLineWithExporterID flags = (nextInBlock=%v, suppress=%v), want (true, false)", nextInBlock, suppress)
		}
		for _, leaked := range []string{"exampleSuffix", "examplePrefix", "example.iam.gserviceaccount.com", "MII", "bigquery"} {
			if strings.Contains(gotPEM, leaked) {
				t.Fatalf("sanitizePEMLineWithExporterID leaked %q in %q", leaked, gotPEM)
			}
		}
		if !strings.Contains(gotPEM, "Bearer [REDACTED]") || !strings.Contains(gotPEM, "sa=[REDACTED]") || !strings.Contains(gotPEM, "[REDACTED_PRIVATE_KEY]") {
			t.Fatalf("sanitizePEMLineWithExporterID = %q, missing expected redactions", gotPEM)
		}

		// One-pass span-union masks the entire overlapping credential + exporter ID
		// instead of leaving suffixes like "bigquery/[REDACTED]-routealpha".
		overlapForms := buildExporterIDRedactionForms("bigquery/projsecret-routealpha")
		overlapSecrets := []string{"projsecret"}
		for _, tc := range []struct {
			name string
			in   string
			want string
		}{
			{
				name: "plain_id_with_embedded_cred",
				in:   "failed to start exporters.bigquery/projsecret-routealpha on pipeline logs",
				want: "failed to start exporters.[REDACTED] on pipeline logs",
			},
			{
				name: "percent_lower_id_with_embedded_cred",
				in:   "route=exporters/bigquery%2fprojsecret-routealpha/logs",
				want: "route=exporters/[REDACTED]/logs",
			},
			{
				name: "unicode_slash_id_with_embedded_cred",
				in:   `{"otelcol.component.id":"bigquery\u002fprojsecret-routealpha"}`,
				want: `{"otelcol.component.id":"[REDACTED]"}`,
			},
			{
				name: "json_secret_overlapping_exporter_id",
				in:   `{"private_key": "prefix-bigquery/projsecret-routealpha-tail"}`,
				want: `{"private_key": "[REDACTED]"}`,
			},
			{
				name: "path_op_overlapping_exporter_id",
				in:   `credentials: open /creds/bigquery/projsecret-routealpha/key.json: no such file or directory`,
				want: `credentials: open [REDACTED]: no such file or directory`,
			},
			{
				name: "quoted_path_op_overlapping_exporter_id",
				in:   `credentials: open "/creds/bigquery/projsecret-routealpha/key.json": no such file or directory`,
				want: `credentials: open "[REDACTED]": no such file or directory`,
			},
			{
				name: "escaped_quoted_path_op_overlapping_exporter_id",
				in:   `{"err":"credentials open \"/creds/bigquery/projsecret-routealpha/key.json\": no such file or directory"}`,
				want: `{"err":"credentials open \"[REDACTED]\": no such file or directory"}`,
			},
			{
				name: "unquoted_credentials_file_overlapping_exporter_id",
				in:   `reading credentials file /creds/bigquery/projsecret-routealpha/key.json: permission denied`,
				want: `reading credentials file [REDACTED]: permission denied`,
			},
		} {
			t.Run("span_union_"+tc.name, func(t *testing.T) {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, overlapSecrets, overlapForms)
				for _, sec := range []string{"projsecret", "routealpha", "bigquery/", "bigquery%2f", `bigquery\u002f`} {
					if strings.Contains(got, sec) {
						t.Fatalf("sanitizeCollectorDiagnosticsWithExporterID(%q) leaked %q in %q", tc.in, sec, got)
					}
				}
				if got != tc.want {
					t.Fatalf("sanitizeCollectorDiagnosticsWithExporterID(%q) = %q, want %q", tc.in, got, tc.want)
				}
			})
		}

		pemOverlapIn := "exporter=bigquery/projsecret-routealpha -----BEGIN PRIVATE KEY-----MII"
		gotPEMOverlap, pemNext, pemSup := sanitizePEMLineWithExporterID(pemOverlapIn, false, overlapSecrets, overlapForms)
		if pemSup || !pemNext {
			t.Fatalf("sanitizePEMLineWithExporterID flags = (%v, %v), want (true, false)", pemNext, pemSup)
		}
		for _, sec := range []string{"projsecret", "routealpha", "bigquery/", "MII"} {
			if strings.Contains(gotPEMOverlap, sec) {
				t.Fatalf("sanitizePEMLineWithExporterID leaked %q in %q", sec, gotPEMOverlap)
			}
		}
		if !strings.Contains(gotPEMOverlap, "exporter=[REDACTED]") || !strings.Contains(gotPEMOverlap, "[REDACTED_PRIVATE_KEY]") {
			t.Fatalf("gotPEMOverlap = %q", gotPEMOverlap)
		}
	})

	t.Run("startup_log_token_boundaries_and_url_html_forms", func(t *testing.T) {
		eastForms := buildExporterIDRedactionForms("bigquery/east")
		bareForms := buildExporterIDRedactionForms("bigquery")
		htmlForms := buildExporterIDRedactionForms("bigquery/a<b&c>")
		spaceForms := buildExporterIDRedactionForms("bigquery/my route")

		cases := []struct {
			name  string
			forms []string
			in    string
			want  string
		}{
			{
				name:  "trailing_sentence_period",
				forms: eastForms,
				in:    "Failed to initialize exporter bigquery/east.",
				want:  "Failed to initialize exporter <interpolated-exporter>.",
			},
			{
				name:  "exporters_dot_prefix",
				forms: eastForms,
				in:    "exporters.bigquery/east failed",
				want:  "exporters.<interpolated-exporter> failed",
			},
			{
				name:  "exporters_slash_prefix",
				forms: eastForms,
				in:    "exporters/bigquery/east failed",
				want:  "exporters/<interpolated-exporter> failed",
			},
			{
				name:  "signal_slash_suffix",
				forms: eastForms,
				in:    "pipeline bigquery/east/logs errored",
				want:  "pipeline <interpolated-exporter>/logs errored",
			},
			{
				name:  "do_not_split_at_sign",
				forms: eastForms,
				in:    "component bigquery/east@canary untouched",
				want:  "component bigquery/east@canary untouched",
			},
			{
				name:  "do_not_split_dotted_suffix_name",
				forms: eastForms,
				in:    "component bigquery/east.canary untouched",
				want:  "component bigquery/east.canary untouched",
			},
			{
				name:  "preserve_hostnames_and_urls_for_bare_type",
				forms: bareForms,
				in:    "storage=bigquerystorage.mtls.googleapis.com:443 rest=https://bigquery.googleapis.com/v2/bigquery/projects id=\"bigquery\"",
				want:  "storage=bigquerystorage.mtls.googleapis.com:443 rest=https://bigquery.googleapis.com/v2/bigquery/projects id=\"<interpolated-exporter>\"",
			},
			{
				name:  "percent_path_escape",
				forms: eastForms,
				in:    "route=exporters/bigquery%2Feast/logs",
				want:  "route=exporters/<interpolated-exporter>/logs",
			},
			{
				name:  "percent_lower_path_escape",
				forms: eastForms,
				in:    "route=exporters/bigquery%2feast/logs",
				want:  "route=exporters/<interpolated-exporter>/logs",
			},
			{
				name:  "percent_lower_query_escape_space",
				forms: spaceForms,
				in:    "https://diag.example?exp=bigquery%2fmy+route&other=bigquery%2fmy%20route",
				want:  "https://diag.example?exp=<interpolated-exporter>&other=<interpolated-exporter>",
			},
			{
				name:  "json_unicode_slash_lower_and_upper",
				forms: eastForms,
				in:    `{"a":"bigquery\u002feast","b":"bigquery\u002Feast","c":"{\"id\":\"bigquery\\u002feast\"}"}`,
				want:  `{"a":"<interpolated-exporter>","b":"<interpolated-exporter>","c":"{\"id\":\"<interpolated-exporter>\"}"}`,
			},
			{
				name:  "json_unicode_slash_combined_html",
				forms: htmlForms,
				in:    `{"id":"bigquery\u002fa\u003cb\u0026c\u003e","url":"https://x.test?id=bigquery%2fa%3cb%26c%3e"}`,
				want:  `{"id":"<interpolated-exporter>","url":"https://x.test?id=<interpolated-exporter>"}`,
			},
			{
				name:  "percent_query_escape_space",
				forms: spaceForms,
				in:    "https://diag.example?exp=bigquery%2Fmy+route&other=bigquery%2Fmy%20route",
				want:  "https://diag.example?exp=<interpolated-exporter>&other=<interpolated-exporter>",
			},
			{
				name:  "html_unicode_escaped_json_form",
				forms: htmlForms,
				in:    `{"otelcol.component.id":"bigquery/a\u003cb\u0026c\u003e"}`,
				want:  `{"otelcol.component.id":"<interpolated-exporter>"}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, tc.forms)
				if got != tc.want {
					t.Fatalf("got %q, want %q", got, tc.want)
				}
			})
		}
	})

}

func TestCollectorIssue164DiagRedactionHardening(t *testing.T) {
	t.Run("item1_bounded_diag_buffer_wrapped_bearer_overlapping_exporter_id", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			chunks    []string
			want      string
			forbidden []string
		}{
			{
				name:      "two_lines_newline_terminated",
				chunks:    []string{"Authorization: Bearer\n", "abcbigquery/east/xyz\n"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"abcbigquery", "bigquery/east", "/xyz", "<interpolated-exporter>"},
			},
			{
				name:      "pending_line_without_trailing_newline",
				chunks:    []string{"Authorization: Bearer\nabcbigquery/east/xyz"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"abcbigquery", "bigquery/east", "/xyz", "<interpolated-exporter>"},
			},
			{
				name:      "crlf_and_blank_line_with_leading_spaces",
				chunks:    []string{"Authorization: Bearer   \r\n   \r\n  abcbigquery/east/xyz tail\r\n"},
				want:      "Authorization: Bearer   \n   \n  [REDACTED] tail",
				forbidden: []string{"abcbigquery", "bigquery/east", "/xyz", "<interpolated-exporter>"},
			},
			{
				name:      "split_mid_bearer_word_and_token",
				chunks:    []string{"Authorization: Bea", "rer\nabc", "bigquery/east/xyz"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"abcbigquery", "bigquery/east", "/xyz", "<interpolated-exporter>"},
			},
			{
				name:      "bearer_followed_by_pem_block_preserves_pem_suppression",
				chunks:    []string{"Authorization: Bearer\n-----BEGIN PRIVATE KEY-----\nMIISECRETBODY\n-----END PRIVATE KEY-----\nafter\n"},
				want:      "Authorization: Bearer\n[REDACTED_PRIVATE_KEY]\nafter",
				forbidden: []string{"MIISECRETBODY", "BEGIN PRIVATE KEY"},
			},
			{
				name:      "bearer_token_and_pem_on_same_wrapped_line",
				chunks:    []string{"Authorization: Bearer\nabcbigquery/east/xyz -----BEGIN PRIVATE KEY-----MIIHEAD\nMIIBODY\n-----END PRIVATE KEY-----\n"},
				want:      "Authorization: Bearer\n[REDACTED] [REDACTED_PRIVATE_KEY]",
				forbidden: []string{"abcbigquery", "bigquery/east", "/xyz", "MIIHEAD", "MIIBODY", "<interpolated-exporter>"},
			},
			{
				name:      "short_next_line_below_bearer_min_length_explicit_auth_redacts",
				chunks:    []string{"Authorization: Bearer\nshort\n"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"short"},
			},
			{
				name:      "short_next_line_below_bearer_min_length_non_header_prose_preserved",
				chunks:    []string{"bearer\nshort\n"},
				want:      "bearer\nshort",
				forbidden: []string{"[REDACTED]"},
			},
			{
				name:      "slash_bounded_newline",
				chunks:    []string{"Authorization: Bearer\nabcdefgh/bigquery/east/tailtailtail\n"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"abcdefgh", "bigquery/east", "tailtailtail", "<interpolated-exporter>"},
			},
			{
				name:      "slash_bounded_pending",
				chunks:    []string{"Authorization: Bearer\nabcdefgh/bigquery/east/tailtailtail"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"abcdefgh", "bigquery/east", "tailtailtail", "<interpolated-exporter>"},
			},
			{
				name:      "dot_left_slash_right_newline",
				chunks:    []string{"Authorization: Bearer\nabcdefgh.bigquery/east/tailtailtail\n"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"abcdefgh", "bigquery/east", "tailtailtail", "<interpolated-exporter>"},
			},
			{
				name:      "dot_left_slash_right_pending",
				chunks:    []string{"Authorization: Bearer\nabcdefgh.bigquery/east/tailtailtail"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"abcdefgh", "bigquery/east", "tailtailtail", "<interpolated-exporter>"},
			},
			{
				name:      "dot_left_eq_right_newline",
				chunks:    []string{"Authorization: Bearer\nabcdefgh.bigquery/east=tailtailtail\n"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"abcdefgh", "bigquery/east", "tailtailtail", "<interpolated-exporter>"},
			},
			{
				name:      "eq_bounded_newline",
				chunks:    []string{"Authorization: Bearer\nabcdefgh=bigquery/east=tailtailtail\n"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"abcdefgh", "bigquery/east", "tailtailtail", "<interpolated-exporter>"},
			},
			{
				name:      "leading_exporter_id_slash_tail_pending",
				chunks:    []string{"Authorization: Bearer\nbigquery/east/tailtailtail"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"bigquery/east", "tailtailtail", "<interpolated-exporter>"},
			},
			{
				name:      "leading_exporter_id_eq_tail_newline",
				chunks:    []string{"Authorization: Bearer\nbigquery/east=tailtailtail\n"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"bigquery/east", "tailtailtail", "<interpolated-exporter>"},
			},
			{
				name:      "trailing_dot_exporter_id_pending",
				chunks:    []string{"Authorization: Bearer\nabcdefgh.bigquery/east"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"abcdefgh", "bigquery/east", "<interpolated-exporter>"},
			},
			{
				name:      "trailing_slash_exporter_id_newline",
				chunks:    []string{"Authorization: Bearer\nabcdefgh/bigquery/east\n"},
				want:      "Authorization: Bearer\n[REDACTED]",
				forbidden: []string{"abcdefgh", "bigquery/east", "<interpolated-exporter>"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetExporterIDRedaction("bigquery/east")
				for _, ch := range tc.chunks {
					if _, err := buf.Write([]byte(ch)); err != nil {
						t.Fatalf("Write: %v", err)
					}
				}
				got := buf.String()
				if got != tc.want {
					t.Fatalf("buf.String() = %q, want %q", got, tc.want)
				}
				for _, bad := range tc.forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("buf.String() contains %q in %q", bad, got)
					}
				}
			})
		}

		t.Run("secret_named_Bearer_does_not_bypass_next_line_redaction", func(t *testing.T) {
			forms := buildExporterIDRedactionForms("bigquery/east")
			clean, nextInBlock, nextPending, suppress := sanitizePEMLineWithPendingBearer("abcbigquery/east/xyz supersecrettoken9999", false, true, []string{"Bearer"}, forms)
			if nextInBlock || nextPending || suppress {
				t.Fatalf("unexpected flags: nextInBlock=%v nextPending=%v suppress=%v", nextInBlock, nextPending, suppress)
			}
			if clean != "[REDACTED] supersecrettoken9999" {
				t.Fatalf("sanitizePEMLineWithPendingBearer = %q, want %q", clean, "[REDACTED] supersecrettoken9999")
			}
			tokClean, _, _, _ := sanitizePEMLineWithPendingBearer("supersecrettoken9999", false, true, []string{"Bearer"}, forms)
			if tokClean != "[REDACTED]" {
				t.Fatalf("sanitizePEMLineWithPendingBearer(single token) = %q, want [REDACTED]", tokClean)
			}
			pemClean, pemNext, pemPending, pemSuppress := sanitizePEMLineWithPendingBearer("abcbigquery/east/xyz -----BEGIN PRIVATE KEY-----MIIHEAD", false, true, []string{"Bearer"}, forms)
			if !pemNext || pemPending || pemSuppress || pemClean != "[REDACTED] [REDACTED_PRIVATE_KEY]" {
				t.Fatalf("pem+bearer clean=%q flags=(%v,%v,%v)", pemClean, pemNext, pemPending, pemSuppress)
			}

			// End-to-end BoundedDiagBuffer transitions (both newline-terminated and pending EOF).
			for _, suffix := range []string{"\n", ""} {
				buf := &BoundedDiagBuffer{}
				buf.SetExporterIDRedaction("bigquery/east")
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "Bearer")
				_, _ = buf.Write([]byte("Authorization: Bearer\nsupersecrettoken9999" + suffix))
				got := buf.String()
				if strings.Contains(got, "supersecrettoken9999") || strings.Contains(got, "Bearer") {
					t.Fatalf("BoundedDiagBuffer(suffix=%q) leaked in %q", suffix, got)
				}
				if got != "Authorization: [REDACTED]\n[REDACTED]" {
					t.Fatalf("BoundedDiagBuffer(suffix=%q) = %q, want %q", suffix, got, "Authorization: [REDACTED]\n[REDACTED]")
				}
			}

			// Exporter IDs ending in Bearer must not trigger pendingBearer on unrelated next lines.
			nonBearerBuf := &BoundedDiagBuffer{}
			nonBearerBuf.SetExporterIDRedaction("bigquery/Bearer")
			_, _ = nonBearerBuf.Write([]byte("starting exporter bigquery/Bearer\nreconciling_word"))
			if got := nonBearerBuf.String(); got != "starting exporter <interpolated-exporter>\nreconciling_word" {
				t.Fatalf("exporter ending in Bearer over-redacted next line: %q", got)
			}
		})

		t.Run("bounded_diag_buffer_closed_pem_trailing_bearer_and_stray_end", func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				input      string
				extraSec   []string
				wantSubs   []string
				forbidSubs []string
			}{
				{
					name:       "closed_pem_plus_trailing_bearer_pending_line",
					input:      "Authorization: Bearer\n-----BEGIN PRIVATE KEY-----k1_secret-----END PRIVATE KEY----- Authorization: Bearer\nsecret-bigquery/east-tail",
					wantSubs:   []string{"[REDACTED_PRIVATE_KEY] Authorization: Bearer", "\n[REDACTED]"},
					forbidSubs: []string{"k1_secret", "secret-", "bigquery/east", "-tail"},
				},
				{
					name:       "prefix_token_plus_multiple_pems_plus_trailing_bearer_secret",
					input:      "Authorization: Bearer\ntok1_secret_xyz -----BEGIN PRIVATE KEY-----k1_secret-----END PRIVATE KEY----- mid_ok -----BEGIN PRIVATE KEY-----k2_secret-----END PRIVATE KEY----- Authorization: Bearer\nsecret-bigquery/east-tail\n",
					extraSec:   []string{"Bearer"},
					wantSubs:   []string{"[REDACTED] [REDACTED_PRIVATE_KEY] mid_ok [REDACTED_PRIVATE_KEY] Authorization: [REDACTED]\n[REDACTED]"},
					forbidSubs: []string{"tok1_secret_xyz", "k1_secret", "k2_secret", "secret-", "bigquery/east", "-tail"},
				},
				{
					name:       "stray_end_marker_on_wrapped_bearer_line_with_newline",
					input:      "Authorization: Bearer\nabcbigquery/east/xyz -----END PRIVATE KEY-----\n",
					wantSubs:   []string{"Authorization: Bearer\n[REDACTED] -----END PRIVATE KEY-----"},
					forbidSubs: []string{"abcbigquery", "bigquery/east", "/xyz"},
				},
				{
					name:       "stray_end_marker_on_wrapped_bearer_pending_line",
					input:      "Authorization: Bearer\nabcbigquery/east/xyz -----END PRIVATE KEY-----",
					wantSubs:   []string{"Authorization: Bearer\n[REDACTED] -----END PRIVATE KEY-----"},
					forbidSubs: []string{"abcbigquery", "bigquery/east", "/xyz"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					buf := &BoundedDiagBuffer{}
					buf.SetExporterIDRedaction("bigquery/east")
					if len(tc.extraSec) > 0 {
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.extraSec...)
					}
					_, _ = buf.Write([]byte(tc.input))
					got := buf.String()
					for _, bad := range tc.forbidSubs {
						if strings.Contains(got, bad) {
							t.Fatalf("buf.String() leaked %q in %q", bad, got)
						}
					}
					for _, want := range tc.wantSubs {
						if !strings.Contains(got, want) {
							t.Fatalf("buf.String() = %q, want substring %q", got, want)
						}
					}
				})
			}
		})
	})

}

func TestCollectorIssue168DiagRedactionHardening(t *testing.T) {
	t.Run("item1_escaped_json_quotes_and_path_errors", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			in        string
			want      string
			forbidden []string
		}{
			{
				name:      "json_escaped_open_quote_with_escaped_inner_quote",
				in:        `{"msg":"reading credentials file: open \"/creds/we\\\"ird/sec-dir/key.json\": no such file or directory"}`,
				want:      `{"msg":"reading credentials file: open \"[REDACTED]\": no such file or directory"}`,
				forbidden: []string{"sec-dir", "key.json", "weird", `we\"ird`},
			},
			{
				name:      "json_escaped_open_quote_with_escaped_trailing_backslash",
				in:        `{"msg":"reading credentials file: open \"/creds/sec-dir\\\\\": permission denied"}`,
				want:      `{"msg":"reading credentials file: open \"[REDACTED]\": permission denied"}`,
				forbidden: []string{"sec-dir"},
			},
			{
				name:      "json_escaped_credentials_file_path",
				in:        `{"err":"credentials.file \"/creds/we\\\"ird/sec-key.json\" failed"}`,
				want:      `{"err":"credentials.file \"[REDACTED]\" failed"}`,
				forbidden: []string{"sec-key", "weird"},
			},
			{
				name:      "json_escaped_unsupported_credentials_type",
				in:        `{"err":"unsupported credentials type \"bad\\\"secret-type\""}`,
				want:      `{"err":"unsupported credentials type \"[REDACTED]\""}`,
				forbidden: []string{"secret-type"},
			},
			{
				name:      "plain_unsupported_credentials_type_escaped_inner_quote",
				in:        `unsupported credentials type "bad\"secret-type" tail`,
				want:      `unsupported credentials type "[REDACTED]" tail`,
				forbidden: []string{"secret-type"},
			},
			{
				name:      "json_escaped_private_key_and_credentials_json_fields",
				in:        `{"msg":"{\"private_key\":\"sec\\\"key99\",\"credentials_json\":\"{\\\"token\\\":\\\"sec\\\"val\\\"}\"}"}`,
				forbidden: []string{"sec", "key99", "val"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
				if tc.want != "" && got != tc.want {
					t.Fatalf("sanitizeCollectorDiagnosticsWithExporterID(%q) = %q, want %q", tc.in, got, tc.want)
				}
				for _, bad := range tc.forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("redacted output %q still contains %q", got, bad)
					}
				}
				var buf BoundedDiagBuffer
				_, _ = buf.Write([]byte(tc.in + "\n"))
				bufGot := buf.String()
				if tc.want != "" && bufGot != tc.want {
					t.Fatalf("BoundedDiagBuffer(%q) = %q, want %q", tc.in, bufGot, tc.want)
				}
				for _, bad := range tc.forbidden {
					if strings.Contains(bufGot, bad) {
						t.Fatalf("BoundedDiagBuffer output %q still contains %q", bufGot, bad)
					}
				}
			})
		}

		spans := collectCollectorPathErrorSpansInLine(`reading credentials file: open \"/creds/we\\\"ird/sec-dir/key.json\": ok`, 10)
		if len(spans) != 1 || spans[0].start != 43 || spans[0].end != 76 {
			t.Fatalf("unexpected path spans: %+v", spans)
		}
		if findClosingJSONEscapedQuote(`we\\\"ird\": tail`) != 9 {
			t.Fatalf("findClosingJSONEscapedQuote unexpected index: %d", findClosingJSONEscapedQuote(`we\\\"ird\": tail`))
		}
		if findClosingJSONEscapedQuote(`bad"eol`) != -1 {
			t.Fatalf("findClosingJSONEscapedQuote should stop at unescaped quote")
		}
	})

	t.Run("item2_pending_bearer_line_followed_by_credentials_json_and_pem", func(t *testing.T) {
		t.Parallel()
		for _, suffix := range []string{"\n", ""} {
			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "topsecret-cred-val")
			line := "Authorization: Bearer\n{\"type\":\"service_account\",\"private_key_id\":\"sec-key-id-123\",\"private_key\":\"-----BEGIN PRIVATE KEY-----\\nMIIBODY123\\n-----END PRIVATE KEY-----\",\"client_email\":\"bot@secret-proj.iam.gserviceaccount.com\"}\nafter secret=topsecret-cred-val" + suffix
			if _, err := buf.Write([]byte(line)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			got := buf.String()
			for _, bad := range []string{"sec-key-id-123", "MIIBODY123", "bot@secret-proj", "topsecret-cred-val", "BEGIN PRIVATE KEY"} {
				if strings.Contains(got, bad) {
					t.Fatalf("leaked %q in %q (suffix=%q)", bad, got, suffix)
				}
			}
			if !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, "after secret=[REDACTED]") {
				t.Fatalf("missing expected markers in %q", got)
			}
		}

		// Cross-line PEM following wrapped credentials JSON still suppresses body and clears pending Bearer.
		var crossBuf BoundedDiagBuffer
		crossBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "topsecret-cred-val")
		_, _ = crossBuf.Write([]byte("Authorization: Bearer\n{\"client_email\":\"sa@sec.iam\",\"private_key\":\"-----BEGIN PRIVATE KEY-----MIIHEAD\nMIISECRETPEMBODY\n-----END PRIVATE KEY-----\"\nplain after line\n"))
		crossGot := crossBuf.String()
		for _, bad := range []string{"sa@sec.iam", "MIIHEAD", "MIISECRETPEMBODY"} {
			if strings.Contains(crossGot, bad) {
				t.Fatalf("cross-line PEM leaked %q in %q", bad, crossGot)
			}
		}
		if !strings.Contains(crossGot, "[REDACTED]") || !strings.Contains(crossGot, "plain after line") {
			t.Fatalf("cross-line PEM unexpected output: %q", crossGot)
		}

		// Direct per-line check confirms PEM marker and nextInBlock handoff alongside pending Bearer.
		pemLineClean, nextIn, nextPend, nextFold, suppress := sanitizePEMLineWithPendingState(
			`{"client_email":"sa@sec.iam","private_key":"-----BEGIN PRIVATE KEY-----MIIHEAD`,
			false, true, false, nil, nil,
		)
		if !nextIn || nextPend || nextFold || suppress || pemLineClean != `{"client_email":"[REDACTED]","private_key":"[REDACTED_PRIVATE_KEY]` {
			t.Fatalf("sanitizePEMLineWithPendingState = (%q, %v,%v,%v,%v)", pemLineClean, nextIn, nextPend, nextFold, suppress)
		}
	})

	t.Run("item3_credentials_prose_errors_preserved_while_paths_redacted", func(t *testing.T) {
		t.Parallel()
		preserved := []string{
			"credentials.file and credentials.json are mutually exclusive",
			"parsing credentials.file: invalid JSON",
			"credentials file: permission denied",
			"loading credentials.file: unsupported credentials type",
			"reading credentials.json failed unexpectedly",
		}
		for _, msg := range preserved {
			got := sanitizeCollectorDiagnosticsWithExporterID(msg, nil, nil)
			if got != msg {
				t.Fatalf("prose over-redacted: %q -> %q", msg, got)
			}
			if len(collectCollectorPathErrorSpansInLine(msg, 0)) != 0 {
				t.Fatalf("unexpected path spans for prose %q", msg)
			}
		}

		for _, tc := range []struct {
			in   string
			want string
		}{
			{
				in:   `loading credentials file: open "/creds/sec/key.json": no such file`,
				want: `loading credentials file: open "[REDACTED]": no such file`,
			},
			{
				in:   `reading credentials file creds/sec/key.json: permission denied`,
				want: `reading credentials file [REDACTED]: permission denied`,
			},
			{
				in:   `credentials.file /creds/sec/key.json: no such file`,
				want: `credentials.file [REDACTED]: no such file`,
			},
		} {
			got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
			if got != tc.want {
				t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}
	})

	t.Run("item4_complete_consumed_bearer_line_does_not_arm_next_line", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			secs []string
			in   string
			want string
		}{
			{
				name: "authorization_bearer_token_ending_in_Bearer",
				in:   "Authorization: Bearer secret-Bearer\nconnection refused\n",
				want: "Authorization: Bearer [REDACTED]\nconnection refused",
			},
			{
				name: "json_access_token_ending_in_Bearer",
				in:   "\"access_token\":\"Bearer\"\nconnection refused\n",
				want: "\"access_token\":\"[REDACTED]\"\nconnection refused",
			},
			{
				name: "path_error_ending_in_Bearer",
				in:   "reading credentials file: open /creds/my-Bearer: permission denied\nconnection refused\n",
				want: "reading credentials file: open [REDACTED]: permission denied\nconnection refused",
			},
			{
				name: "open_path_ending_in_Bearer_bare",
				in:   "reading credentials file: open /creds/my-Bearer\nconnection refused\n",
				want: "reading credentials file: open [REDACTED]\nconnection refused",
			},
			{
				name: "prepared_secret_ending_in_Bearer",
				secs: []string{"supersecret-Bearer"},
				in:   "failed token supersecret-Bearer\nconnection refused\n",
				want: "failed token [REDACTED]\nconnection refused",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secs...)
				if _, err := buf.Write([]byte(tc.in)); err != nil {
					t.Fatalf("Write: %v", err)
				}
				got := buf.String()
				if got != tc.want {
					t.Fatalf("buf.String() = %q, want %q", got, tc.want)
				}
				if !strings.Contains(got, "connection refused") {
					t.Fatalf("over-redacted next line: %q", got)
				}
				if !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("expected redaction on line 1: %q", got)
				}
			})
		}

		// A literal secret named "Bearer" must still allow Authorization: Bearer to arm next line.
		if !pendingBearerHeaderSurvives("Authorization: Bearer", "Authorization: Bearer", []string{"Bearer"}, nil) {
			t.Fatalf("pendingBearerHeaderSurvives should keep Authorization: Bearer armed even if secret == Bearer")
		}
		if pendingBearerHeaderSurvives("Authorization: Bearer secret-Bearer", "Authorization: Bearer [REDACTED]", nil, nil) {
			t.Fatalf("consumed secret ending in Bearer must not arm next line")
		}
	})

	t.Run("smaller_bullets_bounds_headers_intervals_quotes_and_folds", func(t *testing.T) {
		t.Run("bullet4_overlong_lines_and_folded_or_json_escaped_bearer", func(t *testing.T) {
			t.Parallel()
			overlongPad := strings.Repeat("x", collectorMaxPendingDiagLineBytes+64)

			var trailBuf BoundedDiagBuffer
			_, _ = trailBuf.Write([]byte(overlongPad + " Authorization: Bearer\nlongsecrettoken1234\n"))
			if got := trailBuf.String(); !strings.Contains(got, "[overlong diagnostic line omitted]\n[REDACTED]") || strings.Contains(got, "longsecrettoken1234") {
				t.Fatalf("overlong trailing bearer leaked or failed: %q", got)
			}

			var wsBuf BoundedDiagBuffer
			_, _ = wsBuf.Write([]byte("Authorization: Bearer\n" + strings.Repeat(" ", collectorMaxPendingDiagLineBytes+64) + "\nlongsecrettoken1234\n"))
			if got := wsBuf.String(); strings.Contains(got, "longsecrettoken1234") || !strings.Contains(got, "[overlong diagnostic line omitted]\n[REDACTED]") {
				t.Fatalf("overlong whitespace failed to preserve pendingBearer: %q", got)
			}

			var foldBuf BoundedDiagBuffer
			_, _ = foldBuf.Write([]byte("Authorization: Bearer tok1_prefix_123456\n  tok2_folded_secret\n  tok3_folded_secret\nafter prose line\n"))
			foldGot := foldBuf.String()
			for _, bad := range []string{"tok1_prefix_123456", "tok2_folded_secret", "tok3_folded_secret"} {
				if strings.Contains(foldGot, bad) {
					t.Fatalf("folded bearer leaked %q in %q", bad, foldGot)
				}
			}
			if !strings.Contains(foldGot, "after prose line") {
				t.Fatalf("folded bearer over-redacted trailing line: %q", foldGot)
			}

			var proseFoldBuf BoundedDiagBuffer
			_, _ = proseFoldBuf.Write([]byte("Authorization: Bearer tok1_prefix_123456\n  connection refused\n"))
			if got := proseFoldBuf.String(); !strings.Contains(got, "  connection refused") || strings.Contains(got, "tok1_prefix_123456") {
				t.Fatalf("folded non-token prose handling wrong: %q", got)
			}

			for _, jline := range []string{
				`{"h":"Authorization: Bearer\ntok12345678"}`,
				`{"h":"Authorization: Bearer\r\n  tok12345678"}`,
				`{"h":"Authorization:\nBearer\ntok12345678"}`,
				`{"h":"Authorization: Bearer\\ntok12345678"}`,
				`{"h":"Authorization: Bearer\u000atok12345678"}`,
			} {
				got := sanitizeCollectorDiagnosticsWithExporterID(jline, nil, nil)
				if strings.Contains(got, "tok12345678") || !strings.Contains(got, "Bearer") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("JSON-escaped Bearer redaction failed for %q -> %q", jline, got)
				}
			}
		})

		t.Run("bullets_linear_time_probes", func(t *testing.T) {
			for _, probe := range []struct {
				name        string
				expectAlloc bool
				build       func(n int) (func() int, bool)
			}{
				{
					name:        "unclosed_spaced_escapes_quote_scan",
					expectAlloc: false,
					build: func(n int) (func() int, bool) {
						in := strings.Repeat(strings.Repeat("a", 18)+`\\`, n)
						wantEOL := len(in)
						return func() int {
							if findClosingJSONEscapedQuote(in) != -1 {
								return 0
							}
							if scanUnescapedQuoteOrEOL(in) != wantEOL {
								return 0
							}
							if findClosingDoubleQuoteWithLineLimit(in, true) != -1 {
								return 0
							}
							return 1
						}, true
					},
				},

				{
					name:        "short_closed_quoted_fields_no_escapes_logfmt",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						var logfmtSB strings.Builder
						logfmtSB.WriteString(`msg="credentials: open /sec/k.json: denied"`)
						for i := range n {
							fmt.Fprintf(&logfmtSB, ` k%04d="val_%014d"`, i, i)
						}
						logfmtLine := logfmtSB.String()
						return func() int {
							ctx := buildLineLogfmtContext(logfmtLine)
							if ctx == nil || len(ctx.strSpans) != 1 {
								return 0
							}
							return n
						}, true
					},
				},
				{
					name:        "overlong_backslash_suffix_discard",
					expectAlloc: false,
					build: func(n int) (func() int, bool) {
						// 1,000 -> 8,000 expands across 3,000 -> 24,000 backslashes appended past 256 KiB.
						prefix := "Authorization: Bearer " + strings.Repeat("a", collectorMaxPendingDiagLineBytes+64)
						bsChunk := strings.Repeat(`\`, n*3) + "non_esc\nvisible_tail\n"
						return func() int {
							var buf BoundedDiagBuffer
							if _, err := buf.Write([]byte(prefix)); err != nil {
								return 0
							}
							if _, err := buf.Write([]byte(bsChunk)); err != nil {
								return 0
							}
							if !strings.Contains(buf.String(), "visible_tail") {
								return 0
							}
							return 1
						}, true
					},
				},

				{
					name:        "compact_json_single_line_quoted_fields",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						// Compact single-line JSON with n distinct quoted secret fields (1,000 -> 8,000).
						var sb strings.Builder
						sb.WriteByte('{')
						for i := range n {
							if i > 0 {
								sb.WriteByte(',')
							}
							fmt.Fprintf(&sb, `"access_token":"v%05d"`, i)
						}
						sb.WriteString("}\n")
						raw := sb.String()
						return func() int {
							spans, _ := collectQuotedDiagSpansWithOpenState(raw, reDiagJSONSecretPlainPrefix, false, true)
							if len(spans) != n {
								return 0
							}
							return len(spans)
						}, true
					},
				},

				{
					name:        "compact_logfmt_escaped_quoted_fields",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						// Compact single-line logfmt msg="{...}" with 256 -> 2,048 escaped secret fields.
						fields := max(1, (n*256)/1000)
						var sb strings.Builder
						sb.WriteString(`level=error msg="{`)
						for i := range fields {
							if i > 0 {
								sb.WriteByte(',')
							}
							fmt.Fprintf(&sb, `\"access_token\":\"v%05d\"`, i)
						}
						sb.WriteString(`}" component=exporter` + "\n")
						raw := sb.String()
						return func() int {
							spans, _ := collectQuotedDiagSpansWithOpenState(raw, reDiagJSONSecretEscapedPrefix, true, true)
							if len(spans) != fields {
								return 0
							}
							return len(spans)
						}, true
					},
				},

				{
					name:        "logfmt_prefix_scanner_bare_close",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						// Exercise checkLogfmtTail -> logfmtPrefixScanner.advanceTo across 256 -> 2,048 logfmt fields
						// (mixing empty unquoted values, escaped quotes, and bare-quote outer close).
						fields := max(1, (n*256)/1000)
						var sb strings.Builder
						sb.WriteString(`level=error`)
						for i := range fields {
							if i%4 == 0 {
								fmt.Fprintf(&sb, ` k%d=`, i)
							} else {
								fmt.Fprintf(&sb, ` f%d="\"q%04d\""`, i, i)
							}
						}
						sb.WriteString(` msg="{\"client_secret\":\"bare" tail=1` + "\n")
						raw := sb.String()
						return func() int {
							spans, _ := collectQuotedDiagSpansWithOpenState(raw, reDiagJSONSecretEscapedPrefix, true, true)
							if len(spans) != 1 || raw[spans[0].start:spans[0].end] != "bare" {
								return 0
							}
							return len(spans)
						}, true
					},
				},

				{
					name:        "overlong_quoted_tracker_open_escapes_scan",
					expectAlloc: false,
					build: func(n int) (func() int, bool) {
						opener := []byte(`{"client_secret":"{\"access_token\":\"`)
						body := []byte(strings.Repeat(`\a`, n) + strings.Repeat(`\aa`, n))
						var baseTr overlongQuotedSecretTracker
						baseTr.feed(opener)
						if !baseTr.plainOpen || !baseTr.escapedOpen {
							return func() int { return 0 }, true
						}
						return func() int {
							tr := baseTr
							tr.feed(body)
							if tr.plainOpen && tr.escapedOpen {
								return 1
							}
							return 0
						}, true
					},
				},

				{
					name:        "repeated_escaped_logfmt_tail_fields",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						parts := make([]string, 0, n+1)
						for i := range n {
							parts = append(parts, `k`+strconv.Itoa(i)+`="{\"access_token\":\"SEC_LIN_`+strconv.Itoa(i)+`"`)
						}
						parts = append(parts, "tail=ok")
						line := strings.Join(parts, " ")
						return func() int {
							spans, _ := collectQuotedDiagSpansWithOpenState(line, reDiagJSONSecretEscapedPrefix, true, true)
							if len(spans) != n {
								return 0
							}
							return len(spans)
						}, true
					},
				},

				{
					name:        "repeated_bearer_words_pending_line",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						half := max(1, n/2)
						pendingLine := strings.Repeat("Bearer foo ", half) + "Authorization: Bearer tok"
						return func() int {
							spans := collectPendingExplicitBearerSpans(pendingLine, false, true, true, true, diagOpenQuoteNone)
							if len(spans) != 1 || pendingLine[spans[0].start:spans[0].end] != "tok" {
								return 0
							}
							return half
						}, true
					},
				},

				{
					name:        "padded_repeated_truncated_escaped_logfmt_fields",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						fields := max(1, (n*256)/1000)
						parts := make([]string, 0, fields+3)
						parts = append(parts, "level=error")
						for i := range fields {
							parts = append(parts, `k`+strconv.Itoa(i)+`="{\"access_token\":\"S`+strconv.Itoa(i)+`"`)
						}
						parts = append(parts, "refresh_token=RT_195_PAD", "component=visible_195_pad")
						line := strings.Join(parts, " ") + strings.Repeat(" ", n*8) + "\n"
						return func() int {
							spans, _ := collectQuotedDiagSpansWithOpenState(line, reDiagJSONSecretEscapedPrefix, true, true)
							if len(spans) <= fields {
								return 0
							}
							return len(spans)
						}, true
					},
				},
			} {
				t.Run(probe.name, func(t *testing.T) {
					runSmall, expectPositive := probe.build(1000)
					runLarge, _ := probe.build(8000)
					var acc int

					// Warm up, verify non-zero matches, and capture deterministic heap allocation scaling
					// before CPU timing so GC heap growth stabilizes and cache-warmth cliffs cannot
					// trigger false failures while O(N^2) allocations fail deterministically.
					gotSmall := runSmall()
					tStartLarge := time.Now()
					gotLarge := runLarge()
					warmLarge := time.Since(tStartLarge)
					if expectPositive && (gotSmall <= 0 || gotLarge <= 0) {
						t.Fatalf("%s returned non-positive matches: gotSmall=%d gotLarge=%d", probe.name, gotSmall, gotLarge)
					}
					acc += gotSmall + gotLarge

					allocIters := 4
					trials := 3
					maxSingleAllocsTrials := 8
					rounds := 5
					targetWindow := 32 * time.Millisecond
					if raceDetectorEnabled {
						trials = 2
						maxSingleAllocsTrials = 3
						rounds = 3
						targetWindow = 10 * time.Millisecond
					}
					switch {
					case warmLarge > 80*time.Millisecond || (raceDetectorEnabled && warmLarge > 15*time.Millisecond):
						allocIters = 1
					case warmLarge > 20*time.Millisecond || raceDetectorEnabled:
						allocIters = 2
					case warmLarge < 2*time.Millisecond:
						allocIters = 8
					}
					measureAllocOnce := func(run func() int, iters int) (float64, float64, time.Duration) {
						defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
						runtime.GC()
						var before, after runtime.MemStats
						runtime.ReadMemStats(&before)
						start := time.Now()
						for range iters {
							acc += run()
						}
						elapsed := time.Since(start)
						runtime.ReadMemStats(&after)
						return float64(after.TotalAlloc-before.TotalAlloc) / float64(iters),
							float64(after.Mallocs-before.Mallocs) / float64(iters),
							elapsed / time.Duration(iters)
					}
					measureAllocMin := func(run func() int, iters int, earlyOK float64) (float64, float64, time.Duration) {
						bestBytes := math.MaxFloat64
						bestAllocs := math.MaxFloat64
						bestDur := time.Duration(math.MaxInt64)
						maxTrials := trials
						if iters == 1 {
							maxTrials = maxSingleAllocsTrials
						}
						for i := range maxTrials {
							b, a, d := measureAllocOnce(run, iters)
							if b < bestBytes {
								bestBytes = b
							}
							if a < bestAllocs {
								bestAllocs = a
							}
							if d < bestDur {
								bestDur = d
							}
							if i+1 >= trials && earlyOK > 0 && bestAllocs <= earlyOK {
								break
							}
						}
						return bestBytes, bestAllocs, bestDur
					}
					bSmall, allocsSmall, perSmall := measureAllocMin(runSmall, allocIters, 32.0)
					largeEarlyOK := max(2.0, allocsSmall*4.0)
					if probe.expectAlloc && allocsSmall > 0 {
						largeEarlyOK = allocsSmall * 16.0
					}
					bLarge, allocsLarge, perLarge := measureAllocMin(runLarge, allocIters, largeEarlyOK)

					cal := func(d time.Duration, maxI int) int {
						if d >= targetWindow {
							return 1
						}
						return min(max(int(targetWindow/max(d, 5*time.Microsecond)), 1), maxI)
					}
					itLarge := cal(perLarge, 512)
					itSmall := cal(perSmall, max(512, itLarge*8))

					sSmall := make([]float64, 0, rounds)
					sLarge := make([]float64, 0, rounds)
					ratios := make([]float64, 0, rounds)
					meas := func(fn func() int, iters int) float64 {
						s := time.Now()
						for range iters {
							acc += fn()
						}
						return float64(time.Since(s).Nanoseconds()) / float64(iters)
					}
					for r := range rounds {
						runtime.GC()
						var nsSmall, nsLarge float64
						if r%2 == 0 {
							nsSmall = meas(runSmall, itSmall)
							nsLarge = meas(runLarge, itLarge)
						} else {
							nsLarge = meas(runLarge, itLarge)
							nsSmall = meas(runSmall, itSmall)
						}
						sSmall = append(sSmall, nsSmall)
						sLarge = append(sLarge, nsLarge)
						ratios = append(ratios, nsLarge/max(1.0, nsSmall))
					}
					if acc == -0x7fffffff {
						t.Fatalf("unexpected acc")
					}
					sortedRatios := slices.Clone(ratios)
					slices.Sort(sortedRatios)
					medianRoundRatio := sortedRatios[len(sortedRatios)/2]
					slices.Sort(sSmall)
					slices.Sort(sLarge)
					minSmall := sSmall[0]
					minLarge := sLarge[0]
					medSmall := sSmall[len(sSmall)/2]
					medLarge := sLarge[len(sLarge)/2]
					bestRatio := minLarge / max(1.0, minSmall)
					// Paired alternating rounds cancel out cross-round host load shifts
					// (such as concurrent go test packages on CI runners), while the
					// best-of-rounds ratio resists asymmetric single-sample stalls.
					cpuRatio := min(bestRatio, medianRoundRatio)
					allocRatio := bLarge / max(1.0, bSmall)
					t.Logf("%s scaling (1k -> 8k, %d paired rounds): B/op=(%.0f -> %.0f, %.2fx), allocs/op=(%.1f -> %.1f), min ns/op=(%.0f -> %.0f, best_ratio=%.2fx, median_ratio=%.2fx, ratio=%.2fx), med ns/op=(%.0f -> %.0f), round_ratios=%.2f",
						probe.name, rounds, bSmall, bLarge, allocRatio, allocsSmall, allocsLarge, minSmall, minLarge, bestRatio, medianRoundRatio, cpuRatio, medSmall, medLarge, ratios)
					// 8x larger input scales ~8x for O(N) vs ~64x for O(N^2); gating on
					// min(bestRatio, medianRoundRatio) <= 32x tolerates shared-CI load shifts
					// while catching O(N^2), and deterministic byte/alloc ratios catch
					// quadratic allocation growth at 16x.
					const maxCPURatio = 32.0
					if !(cpuRatio <= maxCPURatio) {
						t.Fatalf("non-linear CPU scaling in %s: ratio=%.2fx > %.1fx (best_ratio=%.2fx, median_ratio=%.2fx, minSmall=%.0f, minLarge=%.0f, medSmall=%.0f, medLarge=%.0f, rounds=%.2f)",
							probe.name, cpuRatio, maxCPURatio, bestRatio, medianRoundRatio, minSmall, minLarge, medSmall, medLarge, ratios)
					}
					if probe.expectAlloc {
						if allocRatio > 16.0 || (allocsSmall > 0 && allocsLarge > allocsSmall*16.0) {
							t.Fatalf("non-linear alloc scaling in %s: B/op=(%.0f -> %.0f, %.2fx), allocs/op=(%.1f -> %.1f)",
								probe.name, bSmall, bLarge, allocRatio, allocsSmall, allocsLarge)
						}
					} else if (bLarge > 256 && bLarge > bSmall*16.0) || allocsLarge > max(2.0, allocsSmall*4.0) {
						t.Fatalf("unexpected heap allocation growth in %s: B/op=(%.0f -> %.0f), allocs/op=(%.1f -> %.1f)",
							probe.name, bSmall, bLarge, allocsSmall, allocsLarge)
					}
				})
			}
		})

	})

	t.Run("s2_review_followups", func(t *testing.T) {
		t.Run("fix2_pending_bearer_token_byte_prefix_and_extra_spans", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				chunks    []string
				wantSub   []string
				forbidden []string
			}{
				{
					name:      "line2_token_dash_bearer_does_not_arm_next_line",
					chunks:    []string{"Authorization: Bearer\n", "tok_line2_12345-Bearer\n", "connection refused\n"},
					wantSub:   []string{"[REDACTED]", "connection refused"},
					forbidden: []string{"tok_line2_12345"},
				},
				{
					name:      "indented_cont_dash_bearer_does_not_arm_next_line",
					chunks:    []string{"Authorization: Bearer tok1_12345678\n", "  tok2_cont-Bearer\n", "connection refused\n"},
					wantSub:   []string{"[REDACTED]", "connection refused"},
					forbidden: []string{"tok1_12345678", "tok2_cont"},
				},
				{
					name:      "overlong_line_token_dash_bearer_does_not_arm_next_line",
					chunks:    []string{strings.Repeat("x", 270*1024) + " tok_12345678-Bearer\n", "connection refused\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "connection refused"},
					forbidden: []string{"tok_12345678"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					for _, chunk := range tc.chunks {
						if _, err := buf.Write([]byte(chunk)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					for _, sub := range tc.wantSub {
						if !strings.Contains(got, sub) {
							t.Fatalf("missing %q in %q", sub, got)
						}
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}
				})
			}

			// Direct unit guard for extraConsumedSpans covering tailWrappedSpans.
			if !pendingBearerHeaderSurvives("prefix Bearer", "prefix [REDACTED]", nil, nil) {
				t.Fatalf("expected baseline pendingBearerHeaderSurvives without extraConsumedSpans to survive")
			}
			if pendingBearerHeaderSurvives("prefix Bearer", "prefix [REDACTED]", nil, nil, diagSpan{start: 7, end: 13}) {
				t.Fatalf("expected extraConsumedSpans to suppress false pendingBearer survivor")
			}
		})

		t.Run("fix3_overlong_bearer_and_split_crlf", func(t *testing.T) {
			t.Parallel()
			overlongX := strings.Repeat("X", 270*1024)
			for _, tc := range []struct {
				name      string
				chunks    []string
				wantSub   []string
				forbidden []string
			}{
				{
					name:      "single_write_overlong_bearer_folds_next_line",
					chunks:    []string{"Authorization: Bearer " + overlongX + "\n  tok2_folded_secret\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"tok2_folded_secret"},
				},
				{
					name:      "split_write_header_then_overlong_body_with_prefix",
					chunks:    []string{"Authorization: Bearer ", overlongX + "\n  tok2_folded_secret\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"tok2_folded_secret"},
				},
				{
					name:      "split_write_prefix_token_then_overlong_body",
					chunks:    []string{"Authorization: Bearer abc", overlongX + "\n  tok2_folded_secret\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"tok2_folded_secret"},
				},
				{
					name:      "pending_bearer_then_indented_overlong_chunk",
					chunks:    []string{"Authorization: Bearer\n", "  " + overlongX + "\n  tok2_folded_secret\n"},
					wantSub:   []string{"Authorization: Bearer", "[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"tok2_folded_secret"},
				},
				{
					name:      "split_crlf_across_writes_on_overlong_bearer",
					chunks:    []string{"Authorization: Bearer " + overlongX + "\r", "\n  tok2_folded_secret\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"tok2_folded_secret"},
				},
				{
					name:      "split_cr_midline_not_treated_as_eol",
					chunks:    []string{"Authorization: Bearer " + overlongX + "\r", "midcr_still_on_same_line\n", "post_line_ok\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "post_line_ok"},
					forbidden: []string{"midcr_still_on_same_line"},
				},
				{
					name:      "split_crlf_across_writes_non_bearer",
					chunks:    []string{"safe_prefix " + overlongX + "\r", "\nsafe_after_overlong\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "safe_after_overlong"},
					forbidden: []string{overlongX[:32]},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					for _, chunk := range tc.chunks {
						if _, err := buf.Write([]byte(chunk)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					for _, sub := range tc.wantSub {
						if !strings.Contains(got, sub) {
							t.Fatalf("missing %q in %q", sub, got)
						}
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}
				})
			}
		})

		t.Run("fix4_match_bearer_folded_gap_tabs", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				in        string
				forbidden []string
			}{
				{
					name:      "lf_tab",
					in:        "Authorization: Bearer abcdef\n\tghijkl",
					forbidden: []string{"abcdef", "ghijkl"},
				},
				{
					name:      "crlf_tab",
					in:        "Authorization: Bearer abcdef\r\n\tghijkl",
					forbidden: []string{"abcdef", "ghijkl"},
				},
				{
					name:      "escaped_lf_tab",
					in:        `Authorization: Bearer abcdef\n\tghijkl`,
					forbidden: []string{"abcdef", "ghijkl"},
				},
				{
					name:      "unicode_lf_tab",
					in:        `Authorization: Bearer abcdef\u000a\u0009ghijkl`,
					forbidden: []string{"abcdef", "ghijkl"},
				},
				{
					name:      "json_escaped_crlf_tab",
					in:        `{"h":"Authorization: Bearer abcdef\r\n\tghijkl"}`,
					forbidden: []string{"abcdef", "ghijkl"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
					if !strings.Contains(got, "[REDACTED]") {
						t.Fatalf("expected [REDACTED] in %q", got)
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}
				})
			}
		})

		t.Run("fix5_unclosed_json_open_slash_and_escaped_quotes_secret", func(t *testing.T) {
			t.Parallel()
			gotOpen := sanitizeCollectorDiagnosticsWithExporterID(`{"error":"credentials: open \"/creds/dir: sec_sub/key.json`, nil, nil)
			if !strings.Contains(gotOpen, "[REDACTED]") || strings.Contains(gotOpen, "sec_sub") || strings.Contains(gotOpen, "key.json") {
				t.Fatalf("unclosed JSON-escaped open path failed: %q", gotOpen)
			}

			gotUnclosed := sanitizeCollectorDiagnosticsWithExporterID(`{"client_secret": "abc\"def_unclosed_secret_123`, nil, nil)
			if !strings.Contains(gotUnclosed, "[REDACTED]") || strings.Contains(gotUnclosed, "abc") || strings.Contains(gotUnclosed, "def_unclosed_secret_123") {
				t.Fatalf("unclosed plain JSON secret with escaped quote leaked: %q", gotUnclosed)
			}

			gotClosed := sanitizeCollectorDiagnosticsWithExporterID(`{"client_secret": "abc\"def_closed_secret_123", "ok": "visible_tail"}`, nil, nil)
			if !strings.Contains(gotClosed, `"[REDACTED]"`) || strings.Contains(gotClosed, "def_closed_secret_123") || !strings.Contains(gotClosed, "visible_tail") {
				t.Fatalf("closed plain JSON secret with escaped quote failed: %q", gotClosed)
			}
		})

		t.Run("fix7_looks_like_path_or_quote_operand", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				in   string
				want bool
			}{
				{in: "C:secret_rel.json", want: true},
				{in: "creds/sec_sub/tok.json", want: true},
				{in: "foo/bar/", want: true},
				{in: `foo\bar`, want: true},
				{in: "credentials.json", want: true},
				{in: "open/read", want: false},
				{in: "missing/corrupt", want: false},
				{in: "PEM/JSON", want: false},
			} {
				if got := looksLikePathOrQuoteOperand(tc.in); got != tc.want {
					t.Fatalf("looksLikePathOrQuoteOperand(%q) = %v, want %v", tc.in, got, tc.want)
				}
			}

			for _, preserve := range []string{
				"credentials.file: open/read failure",
				"credentials file: missing/corrupt",
				"credentials.file: invalid PEM/JSON format",
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(preserve, nil, nil); got != preserve {
					t.Fatalf("over-redacted prose %q -> %q", preserve, got)
				}
			}

			gotWin := sanitizeCollectorDiagnosticsWithExporterID("credentials.file C:secret_rel.json: no such file", nil, nil)
			if strings.Contains(gotWin, "secret_rel.json") || !strings.Contains(gotWin, "[REDACTED]") {
				t.Fatalf("windows drive-relative path not redacted: %q", gotWin)
			}
			gotUnix := sanitizeCollectorDiagnosticsWithExporterID("reading credentials file: creds/sec_sub/tok.json: no such file", nil, nil)
			if strings.Contains(gotUnix, "sec_sub") || strings.Contains(gotUnix, "tok.json") || !strings.Contains(gotUnix, "[REDACTED]") {
				t.Fatalf("relative slash path not redacted: %q", gotUnix)
			}
		})

	})

	t.Run("s3_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("fix1_overlong_bearer_2048_boundary_and_split_deficit", func(t *testing.T) {
			overlongA := strings.Repeat("a", 300000)
			for _, tc := range []struct {
				name      string
				chunks    []string
				wantSub   []string
				forbidden []string
			}{
				{
					name:      "single_write_bearer_space_at_2048",
					chunks:    []string{strings.Repeat("x", 2025) + " Authorization: Bearer " + overlongA + "\n\tsec_boundary_0_tok\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"sec_boundary_0_tok"},
				},
				{
					name:      "single_write_bearer_5_token_bytes_at_2048",
					chunks:    []string{strings.Repeat("x", 2020) + " Authorization: Bearer abcde" + overlongA + "\n\tsec_boundary_5_tok\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"sec_boundary_5_tok"},
				},
				{
					name: "split_write_overflow_below_8_then_completed",
					chunks: []string{
						strings.Repeat("x", collectorMaxPendingDiagLineBytes-len(" Authorization: Bearer ab")) + " Authorization: Bearer ab",
						"cd",
						"efghijkl\n",
						"  sec_split_deficit_tok\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"sec_split_deficit_tok"},
				},
				{
					name: "split_write_overflow_below_8_split_crlf_completed",
					chunks: []string{
						strings.Repeat("x", collectorMaxPendingDiagLineBytes-len(" Authorization: Bearer ab")) + " Authorization: Bearer ab",
						"cdefgh\r",
						"\n",
						"  sec_split_deficit_crlf_tok\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"sec_split_deficit_crlf_tok"},
				},
				{
					name: "split_write_overflow_stays_below_8_not_overmasked",
					chunks: []string{
						strings.Repeat("x", collectorMaxPendingDiagLineBytes-len(" note: Bearer ab")) + " note: Bearer ab",
						"cd\r",
						"\n",
						"  xy\n",
						"safe_short_non_secret\n",
					},
					wantSub: []string{"[overlong diagnostic line omitted]", "  xy\nsafe_short_non_secret"},
				},
				{
					name: "pending_bearer_whitespace_overflow_then_completed",
					chunks: []string{
						"Authorization: Bearer\n",
						strings.Repeat(" ", collectorMaxPendingDiagLineBytes-2),
						"  ab",
						"cdefgh\n",
						"  sec_pending_deficit_tok\n",
					},
					wantSub:   []string{"Authorization: Bearer", "[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"sec_pending_deficit_tok"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					for _, chunk := range tc.chunks {
						if _, err := buf.Write([]byte(chunk)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					for _, sub := range tc.wantSub {
						if !strings.Contains(got, sub) {
							t.Fatalf("missing %q in %q", sub, got)
						}
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}
				})
			}
		})

		t.Run("fix2_collect_quoted_diag_spans_line_bounded", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				in        string
				wantSub   string
				forbidden []string
			}{
				{
					name:      "escaped_inner_quote_unclosed_across_newline",
					in:        "{\"client_secret\": \"abc\\\"def_unclosed\n{\"level\": \"info\", \"msg\": \"visible_tail\"}",
					wantSub:   "{\"level\": \"info\", \"msg\": \"visible_tail\"}",
					forbidden: []string{"def_unclosed", "abc"},
				},
				{
					name:      "trailing_backslash_unclosed_across_newline",
					in:        "{\"client_secret\": \"abc\\\n{\"level\": \"info\", \"msg\": \"visible_tail\"}",
					wantSub:   "{\"level\": \"info\", \"msg\": \"visible_tail\"}",
					forbidden: []string{"abc"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
					if !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, tc.wantSub) {
						t.Fatalf("sanitize unexpected: %q (want %q and [REDACTED])", got, tc.wantSub)
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}

					var buf BoundedDiagBuffer
					if _, err := buf.Write([]byte(tc.in + "\n")); err != nil {
						t.Fatalf("Write: %v", err)
					}
					bufGot := buf.String()
					if !strings.Contains(bufGot, "[REDACTED]") || !strings.Contains(bufGot, tc.wantSub) {
						t.Fatalf("buffer sanitize unexpected: %q (want %q and [REDACTED])", bufGot, tc.wantSub)
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(bufGot, sec) {
							t.Fatalf("buffer leaked %q in %q", sec, bufGot)
						}
					}
				})
			}
		})

		t.Run("fix3_logfmt_equals_pending_bearer_streaming", func(t *testing.T) {
			var buf BoundedDiagBuffer
			for _, chunk := range []string{"auth=Bearer\n", strings.Repeat(" ", 270*1024) + "\n", "  secret_logfmt_tok12\n"} {
				if _, err := buf.Write([]byte(chunk)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			got := buf.String()
			if strings.Contains(got, "secret_logfmt_tok12") || !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("logfmt key=Bearer streaming failed across overlong whitespace line: %q", got)
			}

			_, _, pendEq, _, _ := sanitizePEMLineWithPendingState("auth=Bearer", false, false, false, nil, nil)
			if !pendEq {
				t.Fatalf("expected sanitizePEMLineWithPendingState(auth=Bearer) to set pendingBearer")
			}
			_, _, pendDash, _, _ := sanitizePEMLineWithPendingState("tok_123456-Bearer", false, false, false, nil, nil)
			if pendDash {
				t.Fatalf("expected sanitizePEMLineWithPendingState(tok_123456-Bearer) NOT to set pendingBearer")
			}

			var negBuf BoundedDiagBuffer
			for _, chunk := range []string{"tok_123456-Bearer\n", strings.Repeat(" ", 270*1024) + "\n", "  safe_dash_not_secret\n"} {
				if _, err := negBuf.Write([]byte(chunk)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			negGot := negBuf.String()
			if !strings.Contains(negGot, "safe_dash_not_secret") {
				t.Fatalf("token-byte -Bearer over-redacted next line across overlong whitespace: %q", negGot)
			}
		})

		t.Run("fix4_match_bearer_folded_gap_double_escaped_tabs", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				in        string
				forbidden []string
			}{
				{
					name:      "double_encoded_json_crlf_u0009",
					in:        `{"h":"Authorization: Bearer abcdef\\r\\n\\u0009ghijkl"}`,
					forbidden: []string{"abcdef", "ghijkl"},
				},
				{
					name:      "triple_backslash_t_fold",
					in:        `Authorization: Bearer abcdef\n\\\tghijkl`,
					forbidden: []string{"abcdef", "ghijkl"},
				},
				{
					name:      "triple_backslash_u0009_fold",
					in:        `Authorization: Bearer abcdef\n\\\u0009ghijkl`,
					forbidden: []string{"abcdef", "ghijkl"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
					if !strings.Contains(got, "[REDACTED]") {
						t.Fatalf("expected [REDACTED] in %q", got)
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}
				})
			}
		})
	})

	t.Run("s4_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("fix1_escape_separator_chars_not_counted_as_bearer_token_bytes", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				chunks    []string
				wantSub   []string
				forbidden []string
			}{
				{
					name: "split_overlong_bearer_u0009_3_bytes_then_completed",
					chunks: []string{
						strings.Repeat("x", collectorMaxPendingDiagLineBytes-len(` Authorization: Bearer\u0009abc`)) + ` Authorization: Bearer\u0009abc`,
						"defgh\n",
						"  folded_secret_u0009\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"folded_secret_u0009"},
				},
				{
					name: "split_overlong_bearer_tab_7_bytes_then_completed",
					chunks: []string{
						strings.Repeat("x", collectorMaxPendingDiagLineBytes-len(` Authorization: Bearer\tabcdefg`)) + ` Authorization: Bearer\tabcdefg`,
						"h\n",
						"  folded_secret_tab\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"folded_secret_tab"},
				},
				{
					name: "split_overlong_bearer_u0009_2_bytes_stays_below_8",
					chunks: []string{
						strings.Repeat("x", collectorMaxPendingDiagLineBytes-len(` note: Bearer\u0009ab`)) + ` note: Bearer\u0009ab`,
						"c\n",
						"  xy\n",
						"safe_short_non_secret\n",
					},
					wantSub: []string{"[overlong diagnostic line omitted]", "  xy\nsafe_short_non_secret"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					for _, chunk := range tc.chunks {
						if _, err := buf.Write([]byte(chunk)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					for _, sub := range tc.wantSub {
						if !strings.Contains(got, sub) {
							t.Fatalf("missing %q in %q", sub, got)
						}
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}
				})
			}
		})

		t.Run("fix2_double_cr_lf_straddling_head_add_2048", func(t *testing.T) {
			var buf BoundedDiagBuffer
			if _, err := buf.Write([]byte(strings.Repeat("x", 260100))); err != nil {
				t.Fatalf("Write 1: %v", err)
			}
			chunk2 := strings.Repeat("x", 2016) + " Authorization: Bearer abcdefgh\r\r\n  safe_after_midline_cr\n"
			if _, err := buf.Write([]byte(chunk2)); err != nil {
				t.Fatalf("Write 2: %v", err)
			}
			got := buf.String()
			if !strings.Contains(got, "[overlong diagnostic line omitted]") || !strings.Contains(got, "safe_after_midline_cr") {
				t.Fatalf("midline CR before CRLF straddling 2048 was misclassified: %q", got)
			}
		})
	})

	t.Run("s5_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item1_bare_credential_filenames_and_prose_preserved", func(t *testing.T) {
			for _, tc := range []struct {
				in   string
				want string
			}{
				{
					in:   "reading credentials file: private_sa_key.json: permission denied",
					want: "reading credentials file: [REDACTED]: permission denied",
				},
				{
					in:   "credentials.file: private_sa_key.json: no such file",
					want: "credentials.file: [REDACTED]: no such file",
				},
				{
					in:   "parsing credentials.file: private_sa_key.json: invalid JSON",
					want: "parsing credentials.file: [REDACTED]: invalid JSON",
				},
				{
					in:   "reading credentials file: .gcp_key: permission denied",
					want: "reading credentials file: [REDACTED]: permission denied",
				},
				{
					in:   "credentials.file: sa-key: permission denied",
					want: "credentials.file: [REDACTED]: permission denied",
				},
				{
					in:   "credentials.file: creds_1: no such file",
					want: "credentials.file: [REDACTED]: no such file",
				},
				{
					in:   "credentials.file: creds: no such file",
					want: "credentials.file: [REDACTED]: no such file",
				},
				{
					in:   "credentials.file and credentials.json are mutually exclusive",
					want: "credentials.file and credentials.json are mutually exclusive",
				},
				{
					in:   "parsing credentials.file: invalid JSON",
					want: "parsing credentials.file: invalid JSON",
				},
				{
					in:   "credentials file: permission denied",
					want: "credentials file: permission denied",
				},
				{
					in:   "credentials.file must be non-empty",
					want: "credentials.file must be non-empty",
				},
				{
					in:   "credentials.file: non-empty string required",
					want: "credentials.file: non-empty string required",
				},
				{
					in:   "credentials.file: open/read failure",
					want: "credentials.file: open/read failure",
				},
				{
					in:   "credentials file: missing/corrupt",
					want: "credentials file: missing/corrupt",
				},
			} {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
				if got != tc.want {
					t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}

			for _, op := range []struct {
				in   string
				want bool
			}{
				{in: "private_sa_key.json", want: true},
				{in: ".gcp-key", want: true},
				{in: "sa-key", want: true},
				{in: "creds_1", want: true},
				{in: "creds: no such file", want: true},
				{in: "and credentials.json are mutually exclusive", want: false},
				{in: "permission denied.", want: false},
				{in: "non-empty", want: false},
				{in: "error: invalid JSON", want: false},
			} {
				if got := looksLikePathOrQuoteOperand(op.in); got != op.want {
					t.Fatalf("looksLikePathOrQuoteOperand(%q) = %v, want %v", op.in, got, op.want)
				}
			}
		})

		t.Run("item2_incomplete_escaped_path_redacts_suffix", func(t *testing.T) {
			for _, tc := range []struct {
				in   string
				want string
			}{
				{
					in:   `{"error":"reading credentials file: open \"/tmp/key: archived.json`,
					want: `{"error":"reading credentials file: open \"[REDACTED]`,
				},
				{
					in:   `{"error":"credentials: open \"/creds/dir: sec_sub/key.json`,
					want: `{"error":"credentials: open \"[REDACTED]`,
				},
				{
					in:   `{"error":"credentials: open \"/tmp/dir: secret_token`,
					want: `{"error":"credentials: open \"[REDACTED]`,
				},
			} {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
				if got != tc.want {
					t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}
		})

		t.Run("item3_multiline_wrapped_quoted_secret_and_fresh_records", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				in        string
				want      string
				forbidden []string
			}{
				{
					name:      "plain_client_secret_wrapped_2_lines",
					in:        "{\"client_secret\": \"part1\npart2\"}",
					want:      `{"client_secret": "[REDACTED]"}`,
					forbidden: []string{"part1", "part2"},
				},
				{
					name:      "plain_client_secret_wrapped_3_lines",
					in:        "{\"client_secret\": \"part1\npart2\npart3\"}",
					want:      `{"client_secret": "[REDACTED]"}`,
					forbidden: []string{"part1", "part2", "part3"},
				},
				{
					name:      "escaped_client_secret_wrapped_2_lines",
					in:        "{\"msg\":\"{\\\"client_secret\\\":\\\"part1\npart2\\\"}\"}",
					want:      `{"msg":"{\"client_secret\":\"[REDACTED]\"}"}`,
					forbidden: []string{"part1", "part2"},
				},
				{
					name:      "unclosed_escaped_quote_followed_by_fresh_json_record",
					in:        "{\"client_secret\": \"abc\\\"def_unclosed\n{\"level\": \"info\", \"msg\": \"visible_tail\"}",
					want:      "{\"client_secret\": \"[REDACTED]\n{\"level\": \"info\", \"msg\": \"visible_tail\"}",
					forbidden: []string{"abc", "def_unclosed"},
				},
				{
					name:      "unclosed_followed_by_timestamped_zap_record",
					in:        "{\"client_secret\": \"abc\\\"def_unclosed\n2026-11-26T09:00:00Z\tINFO\tvisible_zap_tail",
					want:      "{\"client_secret\": \"[REDACTED]\n2026-11-26T09:00:00Z\tINFO\tvisible_zap_tail",
					forbidden: []string{"abc", "def_unclosed"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
					if got != tc.want {
						t.Fatalf("sanitize = %q, want %q", got, tc.want)
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("sanitize leaked %q in %q", sec, got)
						}
					}

					// Streaming chunked writes (line-by-line and 7-byte splits).
					for _, step := range []int{0, 7} {
						var buf BoundedDiagBuffer
						payload := tc.in + "\n"
						if step == 0 {
							for _, part := range strings.SplitAfter(payload, "\n") {
								if part != "" {
									if _, err := buf.Write([]byte(part)); err != nil {
										t.Fatalf("Write: %v", err)
									}
								}
							}
						} else {
							for off := 0; off < len(payload); off += step {
								end := min(len(payload), off+step)
								if _, err := buf.Write([]byte(payload[off:end])); err != nil {
									t.Fatalf("Write: %v", err)
								}
							}
						}
						bufGot := buf.String()
						if bufGot != tc.want {
							t.Fatalf("BoundedDiagBuffer(step=%d) = %q, want %q", step, bufGot, tc.want)
						}
					}
				})
			}
		})

		t.Run("item4_extra_literal_header_keeps_pending_bearer", func(t *testing.T) {
			if !pendingBearerHeaderSurvives("Authorization: Bearer", "[REDACTED]", []string{"Authorization: Bearer"}, nil) {
				t.Fatalf("expected extra literal covering Authorization: Bearer to preserve pendingBearer")
			}
			if !pendingBearerHeaderSurvives("Authorization: Bearer  ", "[REDACTED]  ", []string{"Authorization: Bearer"}, nil) {
				t.Fatalf("expected trailing-space Authorization: Bearer to preserve pendingBearer")
			}

			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "Authorization: Bearer", "Authorization: Bearer ")
			for _, chunk := range []string{"Authorization: Bearer\n", "token_after_header_literal_123\n", "connection refused\n"} {
				if _, err := buf.Write([]byte(chunk)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			exitMsg := formatCollectorExitErr("collector exited", errors.New("exit status 1"), &buf).Error()
			if strings.Contains(exitMsg, "token_after_header_literal_123") || !strings.Contains(exitMsg, "[REDACTED]") || !strings.Contains(exitMsg, "connection refused") {
				t.Fatalf("formatCollectorExitErr unexpected: %q", exitMsg)
			}
		})

		t.Run("item5_bearer_form_feed_and_vertical_tab", func(t *testing.T) {
			for _, tc := range []struct {
				in   string
				want string
			}{
				{in: "Authorization: Bearer\fsecret_ff_tok12", want: "Authorization: Bearer\f[REDACTED]"},
				{in: "Authorization: Bearer\vsecret_vt_tok12", want: "Authorization: Bearer\v[REDACTED]"},
				{in: `{"h":"Authorization: Bearer\fsecret_esc_ff"}`, want: `{"h":"Authorization: Bearer\f[REDACTED]"}`},
				{in: `{"h":"Authorization: Bearer\u000csecret_u000c"}`, want: `{"h":"Authorization: Bearer\u000c[REDACTED]"}`},
				{in: "Authorization: Bearer abcdef\n\fghijkl", want: "Authorization: Bearer [REDACTED]"},
				{in: `{"h":"Authorization: Bearer abcdef\r\n\u000cghijkl"}`, want: `{"h":"Authorization: Bearer [REDACTED]"}`},
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil); got != tc.want {
					t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}

			for _, chunks := range [][]string{
				{"Authorization: Bearer\n", "\fsecret_wrap_ff\n"},
				{"Authorization: Bearer\f\n", "\tsecret_trail_ff\n"},
			} {
				var buf BoundedDiagBuffer
				for _, chunk := range chunks {
					if _, err := buf.Write([]byte(chunk)); err != nil {
						t.Fatalf("Write: %v", err)
					}
				}
				got := buf.String()
				if strings.Contains(got, "secret_") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("streaming form-feed Bearer failed for %v -> %q", chunks, got)
				}
			}
		})

		t.Run("item8_overlong_bearer_anywhere_in_line", func(t *testing.T) {
			fill300K := strings.Repeat("x", 300*1024)
			tok300K := strings.Repeat("a", 300*1024)
			for _, tc := range []struct {
				name      string
				chunks    []string
				wantSub   []string
				forbidden []string
			}{
				{
					name:      "single_write_300k_filler_bearer_300k_token",
					chunks:    []string{fill300K + " Authorization: Bearer " + tok300K + "\n  secret_mid_overlong_tail\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"secret_mid_overlong_tail"},
				},
				{
					name: "chunked_bearer_and_u0009_split_beyond_256k",
					chunks: []string{
						fill300K + " Authoriz",
						"ation: Be",
						`arer\u`,
						"0009abcd",
						tok300K + "\n",
						"\tsecret_chunk_mid_tail\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"secret_chunk_mid_tail"},
				},
				{
					name:      "overlong_trailing_bearer_plus_3000_spaces",
					chunks:    []string{fill300K + " Authorization: Bearer" + strings.Repeat(" ", 3000) + "\n  secret_pending_after_overlong_spaces\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"secret_pending_after_overlong_spaces"},
				},
				{
					name:      "overlong_closed_pem_then_bearer_300k_token",
					chunks:    []string{fill300K + " -----BEGIN PRIVATE KEY-----k1-----END PRIVATE KEY----- Authorization: Bearer " + tok300K + "\n  secret_post_pem_overlong\n"},
					wantSub:   []string{"[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"secret_post_pem_overlong"},
				},
				{
					name:    "overlong_bearer_followed_by_non_token_preserves_next_line",
					chunks:  []string{fill300K + " Authorization: Bearer tok12345678 safe_non_bearer_tail\n  preserve_next_line\n"},
					wantSub: []string{"[overlong diagnostic line omitted]", "preserve_next_line"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					for _, chunk := range tc.chunks {
						if _, err := buf.Write([]byte(chunk)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					for _, sub := range tc.wantSub {
						if !strings.Contains(got, sub) {
							t.Fatalf("missing %q in %q", sub, got)
						}
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}
				})
			}
		})

	})

	t.Run("s6_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item1_outermost_open_quote_parity", func(t *testing.T) {
			in := "{\"credentials_json\": \"{\\\"type\\\": \\\"service_account\\\", \\\"client_secret\\\": \\\"part1\npart2\\\", \\\"extra_field\\\": \\\"secret_inside_creds\\\"}\"}\n{\"status\":\"ok\"}\n"
			forbidden := []string{"service_account", "part1", "part2", "extra_field", "secret_inside_creds"}

			gotSingle := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
			if !strings.Contains(gotSingle, `{"status":"ok"}`) || !strings.Contains(gotSingle, `"[REDACTED]"`) {
				t.Fatalf("single-call unexpected: %q", gotSingle)
			}
			for _, sec := range forbidden {
				if strings.Contains(gotSingle, sec) {
					t.Fatalf("single-call leaked %q in %q", sec, gotSingle)
				}
			}

			for _, step := range []int{0, 7} {
				var buf BoundedDiagBuffer
				if step == 0 {
					for _, part := range strings.SplitAfter(in, "\n") {
						if part != "" {
							if _, err := buf.Write([]byte(part)); err != nil {
								t.Fatalf("Write: %v", err)
							}
						}
					}
				} else {
					for off := 0; off < len(in); off += step {
						end := min(len(in), off+step)
						if _, err := buf.Write([]byte(in[off:end])); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
				}
				gotStream := buf.String()
				if !strings.Contains(gotStream, `{"status":"ok"}`) || !strings.Contains(gotStream, `"[REDACTED]`) {
					t.Fatalf("stream(step=%d) unexpected: %q", step, gotStream)
				}
				for _, sec := range forbidden {
					if strings.Contains(gotStream, sec) {
						t.Fatalf("stream(step=%d) leaked %q in %q", step, sec, gotStream)
					}
				}
			}
		})

		t.Run("item2_overlong_bearer_nested_introducer", func(t *testing.T) {
			fill300K := strings.Repeat("x", 300*1024)
			tok300K := strings.Repeat("a", 300*1024)
			for _, tc := range []struct {
				name      string
				chunks    []string
				wantSub   []string
				forbidden []string
			}{
				{
					name: "pending_bearer_then_overlong_nested_bearer",
					chunks: []string{
						"Authorization: Bearer\n",
						"  Bearer " + tok300K + "\n",
						"  folded_secret_after_nested_bearer\n",
					},
					wantSub:   []string{"Authorization: Bearer", "[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"folded_secret_after_nested_bearer"},
				},
				{
					name:      "overlong_double_bearer_inline",
					chunks:    []string{fill300K + " Authorization: Bearer Bearer " + tok300K + "\n", "  folded_after_double_bearer\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"folded_after_double_bearer"},
				},
				{
					name:      "overlong_eq_bearer_inline",
					chunks:    []string{fill300K + " Authorization: Bearer foo=Bearer " + tok300K + "\n", "  folded_after_eq_bearer\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"folded_after_eq_bearer"},
				},
				{
					name: "overlong_escaped_gap_then_nested_bearer",
					chunks: []string{
						fill300K + ` {"h":"Authorization: Bearer abcdef\n  Bearer ` + tok300K + "\n",
						"  folded_after_gap_bearer\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"folded_after_gap_bearer"},
				},
				{
					name: "overlong_chunk_split_nested_bearer",
					chunks: []string{
						fill300K + " Authorization: Bearer foo=Be",
						"arer " + tok300K + "\n",
						"  folded_chunk_nested_bearer\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"folded_chunk_nested_bearer"},
				},
				{
					name: "overlong_fold_bearertok_not_split",
					chunks: []string{
						"Authorization: Bearer tok12345678\n",
						"  BearerTok" + tok300K + "\n",
						"  folded_bearertok_cont\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"folded_bearertok_cont"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					for _, chunk := range tc.chunks {
						if _, err := buf.Write([]byte(chunk)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					for _, sub := range tc.wantSub {
						if !strings.Contains(got, sub) {
							t.Fatalf("missing %q in %q", sub, got)
						}
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}
				})
			}
		})

		t.Run("item4_folded_bearer_escaped_formfeed_and_vtab_boundaries", func(t *testing.T) {
			for _, tc := range []struct {
				in   string
				want string
			}{
				{
					in:   `{"h":"Authorization: Bearer abcdef\n  ghijkl\f"}`,
					want: `{"h":"Authorization: Bearer [REDACTED]\f"}`,
				},
				{
					in:   `{"h":"Authorization: Bearer abcdef\n  ghijkl\v"}`,
					want: `{"h":"Authorization: Bearer [REDACTED]\v"}`,
				},
				{
					in:   `{"h":"Authorization: Bearer abcdef\n  ghijkl\u000b"}`,
					want: `{"h":"Authorization: Bearer [REDACTED]\u000b"}`,
				},
				{
					in:   `{"h":"Authorization: Bearer abcdef\n  ghijkl\u000c"}`,
					want: `{"h":"Authorization: Bearer [REDACTED]\u000c"}`,
				},
				{
					in:   `{"h":"Authorization: Bearer abcdef\n  ghijkl\\f"}`,
					want: `{"h":"Authorization: Bearer [REDACTED]\\f"}`,
				},
				{
					in:   `{"h":"Authorization: Bearer abcdef\n  ghijkl\\v"}`,
					want: `{"h":"Authorization: Bearer [REDACTED]\\v"}`,
				},
				{
					in:   `{"h":"Authorization: Bearer abcdef\n  ghijkl\\u000B"}`,
					want: `{"h":"Authorization: Bearer [REDACTED]\\u000B"}`,
				},
				{
					in:   `{"h":"Authorization: Bearer abcdef\n  ghijkl\\u000C"}`,
					want: `{"h":"Authorization: Bearer [REDACTED]\\u000C"}`,
				},
				{
					in:   `Authorization: Bearer abc\n  connection\trefused`,
					want: `Authorization: Bearer abc\n  connection\trefused`,
				},
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil); got != tc.want {
					t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}
		})

		t.Run("item5_overlong_non_pending_bearer_prefixes_do_not_arm_next_line", func(t *testing.T) {
			fill300K := strings.Repeat("x", 300*1024)
			sp1500 := strings.Repeat(" ", 1500)
			for _, prefix := range []string{
				" tok-Bearer",
				" foo.Bearer",
				" foo/Bearer",
				" Authorization: Bearer foo-Bearer",
			} {
				var buf BoundedDiagBuffer
				for _, chunk := range []string{fill300K + prefix + sp1500 + "\n", "connection refused\n"} {
					if _, err := buf.Write([]byte(chunk)); err != nil {
						t.Fatalf("Write: %v", err)
					}
				}
				got := buf.String()
				if !strings.Contains(got, "connection refused") || strings.Contains(got, "[REDACTED]") {
					t.Fatalf("prefix %q falsely armed pendingBearer: %q", prefix, got)
				}
			}

			var posBuf BoundedDiagBuffer
			for _, chunk := range []string{fill300K + " Authorization: Bearer" + sp1500 + "\n", "  secret_overlong_spaces_tok\n"} {
				if _, err := posBuf.Write([]byte(chunk)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			posGot := posBuf.String()
			if strings.Contains(posGot, "secret_overlong_spaces_tok") || !strings.Contains(posGot, "[REDACTED]") {
				t.Fatalf("valid overlong Bearer+spaces failed to arm next line: %q", posGot)
			}
		})

		t.Run("item6_pending_bearer_header_survives_auth_prefix_scoped", func(t *testing.T) {
			for _, tc := range []struct {
				rawTail string
				clean   string
				secs    []string
				want    bool
			}{
				{rawTail: "Authorization: Bearer", clean: "[REDACTED]", secs: []string{"Authorization: Bearer"}, want: true},
				{rawTail: "Proxy-Authorization: Bearer", clean: "[REDACTED]", secs: []string{"Proxy-Authorization: Bearer"}, want: true},
				{rawTail: "auth=Bearer", clean: "[REDACTED]", secs: []string{"auth=Bearer"}, want: true},
				{rawTail: "authorization=Bearer", clean: "[REDACTED]", secs: []string{"authorization=Bearer"}, want: true},
				{rawTail: "Authorization: Bearer  ", clean: "[REDACTED]  ", secs: []string{"Authorization: Bearer "}, want: true},
				{rawTail: "my_credential_val Bearer", clean: "[REDACTED]", secs: []string{"my_credential_val Bearer"}, want: false},
				{rawTail: "prefix:Bearer", clean: "[REDACTED]", secs: []string{"prefix:Bearer"}, want: false},
				{rawTail: "non_authorization: Bearer", clean: "[REDACTED]", secs: []string{"non_authorization: Bearer"}, want: false},
				{rawTail: "foo Bearer ", clean: "foo [REDACTED]", secs: []string{"Bearer "}, want: false},
			} {
				if got := pendingBearerHeaderSurvives(tc.rawTail, tc.clean, tc.secs, nil); got != tc.want {
					t.Fatalf("pendingBearerHeaderSurvives(%q, %v) = %v, want %v", tc.rawTail, tc.secs, got, tc.want)
				}
			}

			for _, hdr := range []string{"Authorization: Bearer", "Proxy-Authorization: Bearer"} {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, hdr)
				for _, chunk := range []string{hdr + "\n", "wrapped_secret_tok_123\n", "connection refused\n"} {
					if _, err := buf.Write([]byte(chunk)); err != nil {
						t.Fatalf("Write: %v", err)
					}
				}
				exitMsg := formatCollectorExitErr("collector exited", errors.New("exit status 1"), &buf).Error()
				if strings.Contains(exitMsg, "wrapped_secret_tok_123") || !strings.Contains(exitMsg, "[REDACTED]") || !strings.Contains(exitMsg, "connection refused") {
					t.Fatalf("auth header %q failed end-to-end redaction: %q", hdr, exitMsg)
				}
			}

			for _, badSec := range []string{"my_credential_val Bearer", "prefix:Bearer"} {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, badSec)
				for _, chunk := range []string{badSec + "\n", "connection refused\n"} {
					if _, err := buf.Write([]byte(chunk)); err != nil {
						t.Fatalf("Write: %v", err)
					}
				}
				exitMsg := formatCollectorExitErr("collector exited", errors.New("exit status 1"), &buf).Error()
				if !strings.Contains(exitMsg, "connection refused") || !strings.Contains(exitMsg, "[REDACTED]") || strings.Contains(exitMsg, "my_credential_val") || strings.Contains(exitMsg, "prefix:Bearer") {
					t.Fatalf("non-header literal %q over-redacted next line: %q", badSec, exitMsg)
				}
			}
		})

	})

	t.Run("s7_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item1_pending_bearer_panic_boundary_and_auth_prefix_consistency", func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				rawTail string
				clean   string
				secs    []string
				want    bool
			}{
				{
					name:    "partial_secret_bear_no_panic",
					rawTail: "Authorization: Bearer",
					clean:   "Authorization: [REDACTED]er",
					secs:    []string{"Bear"},
					want:    true,
				},
				{
					name:    "partial_secret_auth_bear_no_panic",
					rawTail: "Authorization: Bearer",
					clean:   "[REDACTED]er",
					secs:    []string{"Authorization: Bear"},
					want:    true,
				},
				{
					name:    "partial_secret_suffix_earer_keeps_armed",
					rawTail: "Authorization: Bearer",
					clean:   "Authorization: B[REDACTED]",
					secs:    []string{"earer"},
					want:    true,
				},
				{
					name:    "left_boundary_bypass_non_authorization",
					rawTail: "non_authorization: Bearer",
					clean:   "non_[REDACTED]",
					secs:    []string{"authorization: Bearer"},
					want:    false,
				},
				{
					name:    "exact_bearer_on_foo_bearer",
					rawTail: "foo Bearer",
					clean:   "foo [REDACTED]",
					secs:    []string{"Bearer"},
					want:    false,
				},
				{
					name:    "exact_bearer_on_prefix_colon_bearer",
					rawTail: "prefix:Bearer",
					clean:   "prefix:[REDACTED]",
					secs:    []string{"Bearer"},
					want:    false,
				},
				{
					name:    "exact_bearer_on_my_key_eq_bearer",
					rawTail: "my_key=Bearer",
					clean:   "my_key=[REDACTED]",
					secs:    []string{"Bearer"},
					want:    false,
				},
				{
					name:    "exact_bearer_on_bare_bearer",
					rawTail: "Bearer",
					clean:   "[REDACTED]",
					secs:    []string{"Bearer"},
					want:    false,
				},
				{
					name:    "exact_bearer_on_authorization_header_survives",
					rawTail: "Authorization: Bearer",
					clean:   "Authorization: [REDACTED]",
					secs:    []string{"Bearer"},
					want:    true,
				},
				{
					name:    "exact_bearer_on_proxy_authorization_header_survives",
					rawTail: "Proxy-Authorization: Bearer",
					clean:   "Proxy-Authorization: [REDACTED]",
					secs:    []string{"Bearer"},
					want:    true,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if got := pendingBearerHeaderSurvives(tc.rawTail, tc.clean, tc.secs, nil); got != tc.want {
						t.Fatalf("pendingBearerHeaderSurvives(%q, %q, %v) = %v, want %v", tc.rawTail, tc.clean, tc.secs, got, tc.want)
					}
				})
			}

			var bearBuf BoundedDiagBuffer
			bearBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "Bear")
			for _, chunk := range []string{"Authorization: Bearer\n", "wrapped_tok_after_bear\n", "foo bar\n"} {
				if _, err := bearBuf.Write([]byte(chunk)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			bearMsg := formatCollectorExitErr("collector exited", errors.New("exit status 1"), &bearBuf).Error()
			if strings.Contains(bearMsg, "wrapped_tok_after_bear") || !strings.Contains(bearMsg, "foo bar") || !strings.Contains(bearMsg, "[REDACTED]er") {
				t.Fatalf("Bear literal secret mismatch: %q", bearMsg)
			}

			var fooBuf BoundedDiagBuffer
			fooBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "Bearer")
			for _, chunk := range []string{"foo Bearer\n", "connection refused\n"} {
				if _, err := fooBuf.Write([]byte(chunk)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			fooMsg := formatCollectorExitErr("collector exited", errors.New("exit status 1"), &fooBuf).Error()
			if !strings.Contains(fooMsg, "connection refused") || !strings.Contains(fooMsg, "foo [REDACTED]") {
				t.Fatalf("foo Bearer with literal Bearer over-redacted next line: %q", fooMsg)
			}

			var authBuf BoundedDiagBuffer
			authBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "Bearer")
			for _, chunk := range []string{"Authorization: Bearer\n", "secret_next_tok_1234\n", "connection refused\n"} {
				if _, err := authBuf.Write([]byte(chunk)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			authMsg := formatCollectorExitErr("collector exited", errors.New("exit status 1"), &authBuf).Error()
			if strings.Contains(authMsg, "secret_next_tok_1234") || !strings.Contains(authMsg, "[REDACTED]") || !strings.Contains(authMsg, "connection refused") {
				t.Fatalf("Authorization: Bearer with literal Bearer failed to redact wrapped token: %q", authMsg)
			}
		})

		t.Run("item2_overlong_nested_bearer_folded_gap_parity", func(t *testing.T) {
			fill300K := strings.Repeat("x", 300*1024)
			sp500 := strings.Repeat(" ", 500)
			sp1000 := strings.Repeat(" ", 1000)
			sp1500 := strings.Repeat(" ", 1500)

			// Direct single-call sanitization parity check on the folded Bearer+gap line.
			directPayload := fill300K + ` Authorization: Bearer Bearer\n` + sp1500 + "xy\n  zzzzzzzz\n"
			directGot := sanitizeCollectorDiagnosticsWithExporterID(directPayload, nil, nil)
			if strings.Contains(directGot, "zzzzzzzz") || !strings.Contains(directGot, "[REDACTED]") {
				t.Fatalf("direct sanitize failed on nested Bearer folded gap: %q", directGot)
			}

			for _, tc := range []struct {
				name      string
				chunks    []string
				wantSub   []string
				forbidden []string
			}{
				{
					name:      "bearer_bearer_nl_1500sp_xy",
					chunks:    []string{fill300K + ` Authorization: Bearer Bearer\n` + sp1500 + "xy\n  zzzzzzzz\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"zzzzzzzz"},
				},
				{
					name:      "bearer_abcdef_nl_bearer_nl_1500sp_xy",
					chunks:    []string{fill300K + ` Authorization: Bearer abcdef\n  Bearer\n` + sp1500 + "xy\n  zzzzzzzz\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"zzzzzzzz"},
				},
				{
					name:      "bearer_foo_eq_bearer_nl_1500sp_xy",
					chunks:    []string{fill300K + ` Authorization: Bearer foo=Bearer\n` + sp1500 + "xy\n  zzzzzzzz\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"zzzzzzzz"},
				},
				{
					name: "chunk_split_inside_1500_space_fold_gap",
					chunks: []string{
						fill300K + ` Authorization: Bearer Bearer\n` + sp500,
						sp1000 + "xy\n",
						"  zzzzzzzz\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"zzzzzzzz"},
				},
				{
					name: "chunk_split_right_after_nested_bearer_before_fold_gap",
					chunks: []string{
						fill300K + " Authorization: Bearer foo=Bearer",
						`\n` + sp1500 + "xy\n",
						"  zzzzzzzz\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"zzzzzzzz"},
				},
				{
					name:      "nested_bearer_non_fold_space_sep_still_redacts",
					chunks:    []string{fill300K + ` Authorization: Bearer abcdef\n  Bearer tok12345678` + "\n  zzzzzzzz\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"zzzzzzzz"},
				},
				{
					name:      "non_token_after_fold_gap_preserves_next_line",
					chunks:    []string{fill300K + ` Authorization: Bearer abc\n  connection\trefused` + "\n  preserve_next_line\n"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "preserve_next_line"},
					forbidden: []string{"[REDACTED]"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					for _, chunk := range tc.chunks {
						if _, err := buf.Write([]byte(chunk)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					for _, sub := range tc.wantSub {
						if !strings.Contains(got, sub) {
							t.Fatalf("missing %q in %q", sub, got)
						}
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}
				})
			}
		})

	})

	t.Run("s10_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item1_whole_operand_bare_and_spaced_credential_filenames", func(t *testing.T) {
			for _, tc := range []struct {
				in   string
				want string
			}{
				{
					in:   "reading credentials file: service account.json: permission denied",
					want: "reading credentials file: [REDACTED]: permission denied",
				},
				{
					in:   "reading credentials file: service account.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "credentials.file: service account.json: permission denied",
					want: "credentials.file: [REDACTED]: permission denied",
				},
				{
					in:   "credentials.file: service account.json",
					want: "credentials.file: [REDACTED]",
				},
				{
					in:   "parsing credentials.file: service account.json: permission denied",
					want: "parsing credentials.file: [REDACTED]: permission denied",
				},
				{
					in:   "parsing credentials.file: service account.json",
					want: "parsing credentials.file: [REDACTED]",
				},
				{
					in:   "reading credentials file: key",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: key: no such file",
					want: "reading credentials file: [REDACTED]: no such file",
				},
				{
					in:   "credentials.file: key",
					want: "credentials.file: [REDACTED]",
				},
				{
					in:   "credentials.file: key: no such file",
					want: "credentials.file: [REDACTED]: no such file",
				},
				{
					in:   "parsing credentials.file: key",
					want: "parsing credentials.file: [REDACTED]",
				},
				{
					in:   "parsing credentials.file: key: no such file",
					want: "parsing credentials.file: [REDACTED]: no such file",
				},
				{
					in:   "reading credentials file: key: permission denied",
					want: "reading credentials file: [REDACTED]: permission denied",
				},
				{
					in:   "reading credentials file: missing key.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: invalid secret.json: permission denied",
					want: "reading credentials file: [REDACTED]: permission denied",
				},
				{
					in:   "reading credentials file: open service account.json: permission denied",
					want: "reading credentials file: open [REDACTED]: permission denied",
				},
				{
					in:   `{"error":"reading credentials file: service account.json: permission denied"}`,
					want: `{"error":"reading credentials file: [REDACTED]: permission denied"}`,
				},
				{
					in:   `{"error":"parsing credentials.file: key: no such file"}`,
					want: `{"error":"parsing credentials.file: [REDACTED]: no such file"}`,
				},
			} {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
				if got != tc.want {
					t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}

			for _, prose := range []string{
				"credentials.file and credentials.json are mutually exclusive",
				"credentials.file or credentials.json are mutually exclusive",
				"credentials.file must be non-empty",
				"credentials.file is required",
				"credentials.file cannot be empty",
				"parsing credentials.file: invalid JSON",
				"parsing credentials.file: invalid JSON: unexpected end of JSON input",
				"credentials file: permission denied",
				"credentials.file: no such file or directory",
				"credentials.file: not found",
				"credentials.file: open/read failure",
				"credentials file: missing/corrupt",
				"credentials.file: missing credentials",
				"credentials.file: empty",
				"credentials.file: required",
				"credentials.file: unreadable",
				"reading credentials file: failed to open",
				"reading credentials file: unable to read file",
				"credentials.file: error: invalid JSON",
				`{"error":"parsing credentials.file: invalid JSON"}`,
				`{"msg":"{\"error\":\"parsing credentials.file: invalid JSON\"}"}`,
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(prose, nil, nil); got != prose {
					t.Fatalf("prose over-redacted: %q -> %q", prose, got)
				}
			}

			for _, op := range []struct {
				in   string
				want bool
			}{
				{in: "service account.json: permission denied", want: true},
				{in: "service account.json", want: true},
				{in: "key", want: true},
				{in: "key: no such file", want: true},
				{in: "key: permission denied", want: true},
				{in: "missing key.json", want: true},
				{in: "invalid secret.json", want: true},
				{in: "and credentials.json are mutually exclusive", want: false},
				{in: "must be non-empty", want: false},
				{in: "is required", want: false},
				{in: "cannot be empty", want: false},
				{in: "invalid JSON", want: false},
				{in: "permission denied", want: false},
				{in: "no such file or directory", want: false},
				{in: "not found", want: false},
				{in: "open/read failure", want: false},
				{in: "missing/corrupt", want: false},
				{in: "empty", want: false},
				{in: "required", want: false},
				{in: "unreadable", want: false},
				{in: "failed to open", want: false},
				{in: "unable to read", want: false},
				{in: "error: invalid JSON", want: false},
			} {
				if got := looksLikePathOrQuoteOperand(op.in); got != op.want {
					t.Fatalf("looksLikePathOrQuoteOperand(%q) = %v, want %v", op.in, got, op.want)
				}
			}
		})

		t.Run("item2_strict_fresh_structured_record_open_quote_framing", func(t *testing.T) {
			for _, uc := range []struct {
				in   string
				want bool
			}{
				{in: `{part2}`, want: false},
				{in: `{part2}"}`, want: false},
				{in: `{\"type\":\"service_account\"}`, want: false},
				{in: `{"ok": "visible_tail"}`, want: false},
				{in: `{"level": "info", "msg": "visible_tail"`, want: false},
				{in: `{"level": "info", "msg": "visible_tail"}`, want: true},
				{in: `[123]`, want: false},
				{in: `["foo"]`, want: false},
				{in: `[overlong diagnostic line omitted]`, want: false},
				{in: `[diagnostics truncated]`, want: false},
				{in: `[2026-11-26T09:00:00Z] ok`, want: true},
			} {
				if got := isFreshDiagStructuredRecordLine(uc.in); got != uc.want {
					t.Fatalf("isFreshDiagStructuredRecordLine(%q) = %v, want %v", uc.in, got, uc.want)
				}
			}

			for _, tc := range []struct {
				name      string
				in        string
				want      string
				forbidden []string
			}{
				{
					name:      "non_json_brace_continuation_plain",
					in:        "{\"client_secret\": \"part1\n{part2}\"}",
					want:      `{"client_secret": "[REDACTED]"}`,
					forbidden: []string{"part1", "part2"},
				},
				{
					name:      "escaped_json_object_body_inside_credentials_json",
					in:        "{\"credentials_json\": \"part1\n{\\\"type\\\":\\\"service_account\\\",\\\"client_secret\\\":\\\"s\\\"}\"}",
					want:      `{"credentials_json": "[REDACTED]"}`,
					forbidden: []string{"part1", "service_account", "client_secret"},
				},
				{
					name:      "double_escaped_object_body_inside_escaped_client_secret",
					in:        "{\\\"client_secret\\\": \\\"part1\n{\\\\\\\"k\\\\\\\":\\\\\\\"v\\\\\\\"}\\\"}",
					want:      `{\"client_secret\": \"[REDACTED]\"}`,
					forbidden: []string{"part1"},
				},
				{
					name:      "bracket_array_literal_does_not_release_open_secret",
					in:        "{\"client_secret\": \"part1\n[\\\"foo\\\", 123]\"}",
					want:      `{"client_secret": "[REDACTED]"}`,
					forbidden: []string{"part1", "foo", "123"},
				},
				{
					name:      "unclosed_escaped_quote_followed_by_fresh_valid_json_record",
					in:        "{\"client_secret\": \"abc\\\"def_unclosed\n{\"level\": \"info\", \"msg\": \"visible_tail\"}",
					want:      "{\"client_secret\": \"[REDACTED]\n{\"level\": \"info\", \"msg\": \"visible_tail\"}",
					forbidden: []string{"abc", "def_unclosed"},
				},
				{
					name:      "unclosed_followed_by_bracket_timestamp_record",
					in:        "{\"client_secret\": \"abc\\\"def_unclosed\n[2026-11-26T09:00:00Z] visible_ts_tail",
					want:      "{\"client_secret\": \"[REDACTED]\n[2026-11-26T09:00:00Z] visible_ts_tail",
					forbidden: []string{"abc", "def_unclosed"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
					if directGot != tc.want {
						t.Fatalf("direct sanitize = %q, want %q", directGot, tc.want)
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(directGot, sec) {
							t.Fatalf("direct sanitize leaked %q in %q", sec, directGot)
						}
					}

					for _, step := range []int{0, 7} {
						var buf BoundedDiagBuffer
						payload := tc.in + "\n"
						if step == 0 {
							for _, part := range strings.SplitAfter(payload, "\n") {
								if part != "" {
									if _, err := buf.Write([]byte(part)); err != nil {
										t.Fatalf("Write: %v", err)
									}
								}
							}
						} else {
							for off := 0; off < len(payload); off += step {
								end := min(len(payload), off+step)
								if _, err := buf.Write([]byte(payload[off:end])); err != nil {
									t.Fatalf("Write: %v", err)
								}
							}
						}
						bufGot := buf.String()
						if bufGot != tc.want {
							t.Fatalf("stream(step=%d) = %q, want %q", step, bufGot, tc.want)
						}
					}
				})
			}

			// Spoofed literal "[overlong diagnostic line omitted]" in direct and streaming paths
			// must NOT release an open quoted secret.
			spoofDirectIn := "{\"client_secret\": \"part1\n[overlong diagnostic line omitted]\npart3\"}"
			spoofDirectGot := sanitizeCollectorDiagnosticsWithExporterID(spoofDirectIn, nil, nil)
			if spoofDirectGot != `{"client_secret": "[REDACTED]"}` {
				t.Fatalf("direct spoof overlong marker leaked: %q", spoofDirectGot)
			}
			var spoofBuf BoundedDiagBuffer
			for _, line := range []string{"{\"client_secret\": \"part1\n", "[overlong diagnostic line omitted]\n", "part3\"}\n"} {
				if _, err := spoofBuf.Write([]byte(line)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			if got := spoofBuf.String(); strings.Contains(got, "part3") || got != `{"client_secret": "[REDACTED]"}` {
				t.Fatalf("streaming spoof overlong marker unexpected: %q", got)
			}
		})

		t.Run("item3_partial_literal_in_bearer_keeps_pending_bearer", func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				rawTail string
				clean   string
				secs    []string
				want    bool
			}{
				{
					name:    "bear_inside_authorization_bearer",
					rawTail: "Authorization: Bearer",
					clean:   "Authorization: [REDACTED]er",
					secs:    []string{"Bear"},
					want:    true,
				},
				{
					name:    "earer_inside_authorization_bearer",
					rawTail: "Authorization: Bearer",
					clean:   "Authorization: B[REDACTED]",
					secs:    []string{"earer"},
					want:    true,
				},
				{
					name:    "authorization_bear_prefix_overlap",
					rawTail: "Authorization: Bearer",
					clean:   "[REDACTED]er",
					secs:    []string{"Authorization: Bear"},
					want:    true,
				},
				{
					name:    "bear_inside_bare_bearer",
					rawTail: "Bearer",
					clean:   "[REDACTED]er",
					secs:    []string{"Bear"},
					want:    true,
				},
				{
					name:    "non_authorization_bearer_still_rejected",
					rawTail: "non_authorization: Bearer",
					clean:   "non_[REDACTED]",
					secs:    []string{"authorization: Bearer"},
					want:    false,
				},
				{
					name:    "foo_bearer_with_bearer_still_rejected",
					rawTail: "foo Bearer",
					clean:   "foo [REDACTED]",
					secs:    []string{"Bearer"},
					want:    false,
				},
				{
					name:    "bare_bearer_with_bearer_still_rejected",
					rawTail: "Bearer",
					clean:   "[REDACTED]",
					secs:    []string{"Bearer"},
					want:    false,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if got := pendingBearerHeaderSurvives(tc.rawTail, tc.clean, tc.secs, nil); got != tc.want {
						t.Fatalf("pendingBearerHeaderSurvives(%q, %q, %v) = %v, want %v", tc.rawTail, tc.clean, tc.secs, got, tc.want)
					}
				})
			}

			for _, tc := range []struct {
				name string
				hdr  string
				sec  string
			}{
				{name: "auth_bear_literal", hdr: "Authorization: Bearer", sec: "Bear"},
				{name: "auth_earer_literal", hdr: "Authorization: Bearer", sec: "earer"},
				{name: "auth_header_bear_literal", hdr: "Authorization: Bearer", sec: "Authorization: Bear"},
				{name: "bare_bearer_with_bear_literal", hdr: "Bearer", sec: "Bear"},
			} {
				t.Run("e2e_"+tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.sec)
					for _, chunk := range []string{tc.hdr + "\n", "wrapped_secret_tok_9876\n", "foo bar\n"} {
						if _, err := buf.Write([]byte(chunk)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					exitMsg := formatCollectorExitErr("collector exited", errors.New("exit status 1"), &buf).Error()
					if strings.Contains(exitMsg, "wrapped_secret_tok_9876") || !strings.Contains(exitMsg, "[REDACTED]") || !strings.Contains(exitMsg, "foo bar") {
						t.Fatalf("end-to-end Bearer partial literal failed (%s): %q", tc.name, exitMsg)
					}
				})
			}
		})

		t.Run("item4_streaming_continuation_literal_crossing_closing_quote_parity", func(t *testing.T) {
			plainCrossSecret := `end_sec", "note": "tail_secret_123`
			plainPayload := "{\"client_secret\": \"part1\n" + plainCrossSecret + "\"}\nplain_ok\n"

			escCrossSecret := `end_esc\", \"note\": \"esc_tail_secret_123`
			escPayload := `{"msg":"{\"client_secret\":\"part1` + "\n" + escCrossSecret + `\"}"}` + "\nplain_ok\n"

			for _, tc := range []struct {
				name      string
				secret    string
				payload   string
				wantSub   string
				forbidden []string
			}{
				{
					name:      "plain_closing_quote_crossed_by_literal",
					secret:    plainCrossSecret,
					payload:   plainPayload,
					wantSub:   "plain_ok",
					forbidden: []string{"part1", "end_sec", "tail_secret_123"},
				},
				{
					name:      "escaped_closing_quote_crossed_by_literal",
					secret:    escCrossSecret,
					payload:   escPayload,
					wantSub:   "plain_ok",
					forbidden: []string{"part1", "end_esc", "esc_tail_secret_123"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					secs := []string{tc.secret}
					directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, secs, nil)
					if !strings.Contains(directGot, tc.wantSub) || !strings.Contains(directGot, "[REDACTED]") {
						t.Fatalf("direct sanitize unexpected: %q", directGot)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct sanitize leaked %q in %q", bad, directGot)
						}
					}

					for _, step := range []int{0, 7} {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secs...)
						if step == 0 {
							for _, part := range strings.SplitAfter(tc.payload, "\n") {
								if part != "" {
									if _, err := buf.Write([]byte(part)); err != nil {
										t.Fatalf("Write: %v", err)
									}
								}
							}
						} else {
							for off := 0; off < len(tc.payload); off += step {
								end := min(len(tc.payload), off+step)
								if _, err := buf.Write([]byte(tc.payload[off:end])); err != nil {
									t.Fatalf("Write: %v", err)
								}
							}
						}
						exitMsg := formatCollectorExitErr("collector exited", errors.New("exit status 1"), &buf).Error()
						if !strings.Contains(exitMsg, tc.wantSub) || !strings.Contains(exitMsg, "[REDACTED]") {
							t.Fatalf("stream(step=%d) missing expected output: %q", step, exitMsg)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(exitMsg, bad) {
								t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, exitMsg)
							}
						}
					}
				})
			}

			// Crossing literal ending inside an HTTP Bearer header on continuation tail still arms next line.
			var authCrossBuf BoundedDiagBuffer
			authCrossSec := `end_sec", "auth": "Authorization: Bear`
			authCrossBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, authCrossSec)
			for _, line := range []string{
				"{\"client_secret\": \"part1\n",
				"end_sec\", \"auth\": \"Authorization: Bearer\n",
				"wrapped_tok_after_cross\n",
				"foo bar\n",
			} {
				if _, err := authCrossBuf.Write([]byte(line)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			authCrossGot := authCrossBuf.String()
			if strings.Contains(authCrossGot, "wrapped_tok_after_cross") || strings.Contains(authCrossGot, "end_sec") || !strings.Contains(authCrossGot, "foo bar") {
				t.Fatalf("cross-quote Authorization: Bearer handoff failed: %q", authCrossGot)
			}
		})

		t.Run("item5_overlong_middle_line_quoted_secret_tracking", func(t *testing.T) {
			fill300K := strings.Repeat("x", 300*1024)
			for _, tc := range []struct {
				name      string
				payload   string
				wantSub   []string
				forbidden []string
			}{
				{
					name: "plain_unclosed_overlong_middle_redacts_final_segment",
					payload: "{\"client_secret\": \"part1\n" +
						fill300K + "\n" +
						"part3_final_secret\"}\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]"}`, "visible_after"},
					forbidden: []string{"part1", "part3_final_secret"},
				},
				{
					name: "escaped_unclosed_overlong_middle_redacts_final_segment",
					payload: `{"msg":"{\"client_secret\":\"part1` + "\n" +
						fill300K + "\n" +
						`part3_final_secret\"}"}` + "\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]\"}`, "visible_after"},
					forbidden: []string{"part1", "part3_final_secret"},
				},
				{
					name: "plain_overlong_middle_with_escaped_quote_stays_open",
					payload: "{\"client_secret\": \"part1\n" +
						fill300K + `\"` + "\n" +
						"part3_final_secret\"}\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]"}`, "visible_after"},
					forbidden: []string{"part1", "part3_final_secret"},
				},
				{
					name: "escaped_overlong_middle_with_triple_backslash_quote_stays_open",
					payload: `{"msg":"{\"client_secret\":\"part1` + "\n" +
						fill300K + `\\\"` + "\n" +
						`part3_final_secret\"}"}` + "\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]\"}`, "visible_after"},
					forbidden: []string{"part1", "part3_final_secret"},
				},
				{
					name: "plain_overlong_middle_closes_quote_preserves_visible_next_line",
					payload: "{\"client_secret\": \"part1\n" +
						fill300K + "\"}\n" +
						"visible_next_line\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", "visible_next_line"},
					forbidden: []string{"part1"},
				},
				{
					name: "escaped_overlong_middle_closes_quote_preserves_visible_next_line",
					payload: `{"msg":"{\"client_secret\":\"part1` + "\n" +
						fill300K + `\"}"}` + "\n" +
						"visible_next_line\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", "visible_next_line"},
					forbidden: []string{"part1"},
				},
				{
					name: "escaped_overlong_middle_closes_bare_double_bs_quote_preserves_next_line",
					payload: `{"msg":"{\"client_secret\":\"part1` + "\n" +
						fill300K + `\\"}"}` + "\n" +
						"visible_next_line\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", "visible_next_line"},
					forbidden: []string{"part1"},
				},
				{
					name: "fresh_timestamped_overlong_middle_releases_open_secret",
					payload: "{\"client_secret\": \"part1_unclosed\n" +
						"2026-11-26T09:00:00Z\tINFO\t" + fill300K + "\n" +
						"visible_after_fresh_overlong\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", "visible_after_fresh_overlong"},
					forbidden: []string{"part1_unclosed"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, step := range []int{0, 4096} {
						var buf BoundedDiagBuffer
						if step == 0 {
							if _, err := buf.Write([]byte(tc.payload)); err != nil {
								t.Fatalf("single Write: %v", err)
							}
						} else {
							for off := 0; off < len(tc.payload); off += step {
								end := min(len(tc.payload), off+step)
								if _, err := buf.Write([]byte(tc.payload[off:end])); err != nil {
									t.Fatalf("chunked Write: %v", err)
								}
							}
						}
						got := buf.String()
						got2 := buf.String()
						if got != got2 {
							t.Fatalf("step=%d String() not idempotent", step)
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
						for _, sec := range tc.forbidden {
							if strings.Contains(got, sec) {
								t.Fatalf("step=%d leaked %q in %q", step, sec, got)
							}
						}
						exitMsg := formatCollectorExitErr("collector exited", errors.New("exit status 1"), &buf).Error()
						for _, sec := range tc.forbidden {
							if strings.Contains(exitMsg, sec) {
								t.Fatalf("step=%d formatCollectorExitErr leaked %q", step, sec)
							}
						}
					}
				})
			}

			// Exact backslash parity split across chunk boundaries inside >256 KiB line.
			var splitEscBuf BoundedDiagBuffer
			for _, chunk := range []string{
				`{"msg":"{\"client_secret\":\"part1` + "\n",
				fill300K + `\\\`,
				"\"\n",
				`part3_final_secret\"}"}` + "\n",
			} {
				if _, err := splitEscBuf.Write([]byte(chunk)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			splitEscGot := splitEscBuf.String()
			if strings.Contains(splitEscGot, "part1") || strings.Contains(splitEscGot, "part3_final_secret") || !strings.Contains(splitEscGot, "[overlong diagnostic line omitted]") {
				t.Fatalf("chunk-split \\\\\\\" leaked final segment: %q", splitEscGot)
			}
		})
	})

	t.Run("s11_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item1_prose_prefix_colon_and_anchored_paths_redacted", func(t *testing.T) {
			for _, tc := range []struct {
				in   string
				want string
			}{
				{
					in:   "reading credentials file: failed: /etc/secret/sa.json: permission denied",
					want: "reading credentials file: [REDACTED]: permission denied",
				},
				{
					in:   "reading credentials file: failed to open: /etc/gcp/secret-sa.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: failed to open: /etc/gcp/secret-sa.json: permission denied",
					want: "reading credentials file: [REDACTED]: permission denied",
				},
				{
					in:   "reading credentials file: failed to open: service account.json: permission denied",
					want: "reading credentials file: [REDACTED]: permission denied",
				},
				{
					in:   "reading credentials file: open/read failure: service account.json: no such file",
					want: "reading credentials file: [REDACTED]: no such file",
				},
				{
					in:   "reading credentials file: not found: key.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: not found: service account.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: not found: key",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "credentials.file: permission denied: /etc/gcp/secret-sa.json",
					want: "credentials.file: [REDACTED]",
				},
				{
					in:   `credentials.file: permission denied: C:\secrets\sa.json`,
					want: "credentials.file: [REDACTED]",
				},
				{
					in:   "parsing credentials.file: invalid JSON: /etc/secret/sa.json: unexpected character",
					want: "parsing credentials.file: [REDACTED]: unexpected character",
				},
				{
					in:   "reading credentials file: error: failed: /etc/secret/sa.json: permission denied",
					want: "reading credentials file: [REDACTED]: permission denied",
				},
				{
					in:   "reading credentials file: missing required /etc/gcp/sa.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: missing required key.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: is missing /etc/gcp/sa.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: must be key.json",
					want: "reading credentials file: [REDACTED]",
				},
			} {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
				if got != tc.want {
					t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}

			for _, prose := range []string{
				"credentials.file and credentials.json are mutually exclusive",
				"reading credentials file: could not find default credentials",
				"parsing credentials.file: invalid JSON: unexpected character",
				"parsing credentials.file: invalid JSON: unexpected end of JSON input",
				"credentials.file: missing required credentials",
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(prose, nil, nil); got != prose {
					t.Fatalf("prose over-redacted: %q -> %q", prose, got)
				}
			}
		})

		t.Run("item2_overlong_close_and_reopen_quoted_secret_redacts_line3", func(t *testing.T) {
			fill300K := strings.Repeat("x", 300*1024)
			for _, tc := range []struct {
				name      string
				payload   string
				wantSub   []string
				forbidden []string
			}{
				{
					name: "reproA_overlong_closes_then_reopens_plain_secret",
					payload: "{\"client_secret\": \"part1\n" +
						`part1_end", "client_secret": "part2_start` + fill300K + "\n" +
						"part2_final_secret\"}\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]"}`, "visible_after"},
					forbidden: []string{"part1", "part1_end", "part2_start", "part2_final_secret"},
				},
				{
					name: "reproB_overlong_new_json_object_opening_plain_secret",
					payload: "{\"client_secret\": \"unclosed\n" +
						`{"client_secret": "part2` + fill300K + "\n" +
						"part2_final\"}\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", "visible_after"},
					forbidden: []string{"unclosed", "part2", "part2_final"},
				},
				{
					name: "reproB_escaped_overlong_new_json_object_opening_escaped_secret",
					payload: `{"msg":"{\"client_secret\":\"unclosed` + "\n" +
						`{\"client_secret\":\"part2` + fill300K + "\n" +
						`part2_final\"}"}` + "\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", "visible_after"},
					forbidden: []string{"unclosed", "part2", "part2_final"},
				},
				{
					name: "reproC_overlong_closes_early_then_reopens_in_tail",
					payload: "{\"client_secret\": \"part1\n" +
						`part1_end"` + fill300K + `, "client_secret": "part2_in_tail` + "\n" +
						"part2_final_in_line3\"}\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]"}`, "visible_after"},
					forbidden: []string{"part1", "part1_end", "part2_in_tail", "part2_final_in_line3"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, step := range []int{0, 4096} {
						var buf BoundedDiagBuffer
						if step == 0 {
							if _, err := buf.Write([]byte(tc.payload)); err != nil {
								t.Fatalf("Write: %v", err)
							}
						} else {
							for off := 0; off < len(tc.payload); off += step {
								end := min(len(tc.payload), off+step)
								if _, err := buf.Write([]byte(tc.payload[off:end])); err != nil {
									t.Fatalf("Write: %v", err)
								}
							}
						}
						got := buf.String()
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
						for _, sec := range tc.forbidden {
							if strings.Contains(got, sec) {
								t.Fatalf("step=%d leaked %q in %q", step, sec, got)
							}
						}
					}
				})
			}

			// Direct non-overlong Repro B parity check.
			directReproB := "{\"client_secret\": \"unclosed\n{\"client_secret\": \"part2\npart2_final\"}\nvisible_after\n"
			directGot := sanitizeCollectorDiagnosticsWithExporterID(directReproB, nil, nil)
			if strings.Contains(directGot, "unclosed") || strings.Contains(directGot, "part2") || strings.Contains(directGot, "part2_final") || !strings.Contains(directGot, "visible_after") {
				t.Fatalf("direct Repro B leaked or over-redacted: %q", directGot)
			}
		})

		t.Run("item3_partial_literal_spanning_auth_colon_keeps_pending_bearer", func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				rawTail string
				clean   string
				secs    []string
				want    bool
			}{
				{
					name:    "colon_bear_across_auth_colon",
					rawTail: "Authorization: Bearer",
					clean:   "Authorization[REDACTED]er",
					secs:    []string{": Bear"},
					want:    true,
				},
				{
					name:    "ion_colon_bear_across_auth_colon",
					rawTail: "Authorization: Bearer",
					clean:   "Authorizat[REDACTED]er",
					secs:    []string{"ion: Bear"},
					want:    true,
				},
				{
					name:    "colon_bearer_across_auth_colon",
					rawTail: "Authorization: Bearer",
					clean:   "Authorization[REDACTED]",
					secs:    []string{": Bearer"},
					want:    true,
				},
				{
					name:    "non_authorization_colon_bearer_rejected",
					rawTail: "non_authorization: Bearer",
					clean:   "non_authorization[REDACTED]",
					secs:    []string{": Bearer"},
					want:    false,
				},
				{
					name:    "foo_colon_bearer_rejected",
					rawTail: "foo: Bearer",
					clean:   "foo[REDACTED]",
					secs:    []string{": Bearer"},
					want:    false,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if got := pendingBearerHeaderSurvives(tc.rawTail, tc.clean, tc.secs, nil); got != tc.want {
						t.Fatalf("pendingBearerHeaderSurvives(%q, %q, %v) = %v, want %v", tc.rawTail, tc.clean, tc.secs, got, tc.want)
					}
				})
			}

			for _, sec := range []string{": Bear", "ion: Bear"} {
				t.Run("parity_"+sec, func(t *testing.T) {
					payload := "Authorization: Bearer\nwrapped_tok_secret_123\nok_after\n"
					secs := []string{sec}
					directGot := sanitizeCollectorDiagnosticsWithExporterID(payload, secs, nil)
					if strings.Contains(directGot, "wrapped_tok_secret_123") || !strings.Contains(directGot, "[REDACTED]") || !strings.Contains(directGot, "ok_after") {
						t.Fatalf("direct failed for %q: %q", sec, directGot)
					}
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					if _, err := buf.Write([]byte(payload)); err != nil {
						t.Fatalf("Write: %v", err)
					}
					streamGot := buf.String()
					if streamGot != strings.TrimSpace(directGot) {
						t.Fatalf("stream/direct mismatch for %q:\nstream=%q\ndirect=%q", sec, streamGot, directGot)
					}
				})
			}
		})

		t.Run("item4_quote_barrier_preserves_multiline_literal_across_consumed_delimiter", func(t *testing.T) {
			secs := []string{`end_sec"`, "multi_line_A\nmulti_line_B"}
			payload := "{\"client_secret\": \"part1\nend_sec\" multi_line_A\nmulti_line_B\nok_after\n"
			forbidden := []string{"part1", "end_sec", "multi_line_A", "multi_line_B"}

			directGot := sanitizeCollectorDiagnosticsWithExporterID(payload, secs, nil)
			if !strings.Contains(directGot, "ok_after") || !strings.Contains(directGot, "[REDACTED]") {
				t.Fatalf("direct sanitize unexpected: %q", directGot)
			}
			for _, sec := range forbidden {
				if strings.Contains(directGot, sec) {
					t.Fatalf("direct leaked %q in %q", sec, directGot)
				}
			}

			for _, step := range []int{0, 7} {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secs...)
				if step == 0 {
					for _, part := range strings.SplitAfter(payload, "\n") {
						if part != "" {
							if _, err := buf.Write([]byte(part)); err != nil {
								t.Fatalf("Write: %v", err)
							}
						}
					}
				} else {
					for off := 0; off < len(payload); off += step {
						end := min(len(payload), off+step)
						if _, err := buf.Write([]byte(payload[off:end])); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
				}
				streamGot := buf.String()
				if !strings.Contains(streamGot, "ok_after") || !strings.Contains(streamGot, "[REDACTED]") {
					t.Fatalf("stream(step=%d) missing expected text: %q", step, streamGot)
				}
				for _, sec := range forbidden {
					if strings.Contains(streamGot, sec) {
						t.Fatalf("stream(step=%d) leaked %q in %q", step, sec, streamGot)
					}
				}
			}
		})

		t.Run("item5_spoofed_diagnostics_truncated_does_not_release_open_secret", func(t *testing.T) {
			for _, tc := range []struct {
				name string
				in   string
			}{
				{
					name: "exact_diagnostics_truncated_line",
					in:   "{\"client_secret\": \"part1\n[diagnostics truncated]\npart3\"}",
				},
				{
					name: "prefixed_diagnostics_truncated_with_extra_text",
					in:   "{\"client_secret\": \"part1\n[diagnostics truncated] extra\npart3\"}",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
					if directGot != `{"client_secret": "[REDACTED]"}` {
						t.Fatalf("direct spoof truncated marker leaked: %q", directGot)
					}
					for _, step := range []int{0, 7} {
						var buf BoundedDiagBuffer
						payload := tc.in + "\n"
						if step == 0 {
							for _, part := range strings.SplitAfter(payload, "\n") {
								if part != "" {
									if _, err := buf.Write([]byte(part)); err != nil {
										t.Fatalf("Write: %v", err)
									}
								}
							}
						} else {
							for off := 0; off < len(payload); off += step {
								end := min(len(payload), off+step)
								if _, err := buf.Write([]byte(payload[off:end])); err != nil {
									t.Fatalf("Write: %v", err)
								}
							}
						}
						streamGot := buf.String()
						if streamGot != `{"client_secret": "[REDACTED]"}` {
							t.Fatalf("stream(step=%d) spoof truncated marker leaked: %q", step, streamGot)
						}
					}
				})
			}
		})
	})

	t.Run("s12_review_followups", func(t *testing.T) {
		t.Run("item1_fail_closed_errno_suffix_and_tight_invalid_detail", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				in   string
				want string
			}{
				{
					in:   "reading credentials file: error: key",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "credentials.file: detail: service account",
					want: "credentials.file: [REDACTED]",
				},
				{
					in:   "parsing credentials.file: reason: prod_sa_key",
					want: "parsing credentials.file: [REDACTED]",
				},
				{
					in:   "reading credentials file: error: sa_secret_key",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: note: my_sa_secret",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: details: client_secret_file",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: warning: token_file_no_ext",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: info: private_key_alias",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: error: details: sa_secret_key",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: status: client_secret_key",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: cannot open: key",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal sa.json into Go value",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal sa.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: invalid JSON: unexpected token secret_sa_key",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: invalid JSON: unexpected character 'secret_token'",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: service account.json: permission denied",
					want: "reading credentials file: [REDACTED]: permission denied",
				},
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil); got != tc.want {
					t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}

			for _, prose := range []string{
				"parsing credentials.file: invalid JSON: cannot unmarshal string into Go value of type int",
				"parsing credentials.file: invalid JSON: unexpected character 'a' looking for beginning of object key string",
				"parsing credentials.file: invalid JSON: unexpected token true",
				"credentials.file and credentials.json are mutually exclusive",
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(prose, nil, nil); got != prose {
					t.Fatalf("prose over-redacted: %q -> %q", prose, got)
				}
			}
		})

		t.Run("item2_continuous_overlong_quoted_secret_tracker", func(t *testing.T) {
			fill10K := strings.Repeat("a", 10000)
			fill270K := strings.Repeat("b", 270*1024)
			for _, tc := range []struct {
				name      string
				payload   string
				wantSub   []string
				forbidden []string
			}{
				{
					name: "late_close_reopen_plain_overlong",
					payload: "{\"client_secret\": \"part1\n" +
						fill10K + `part1_end", "access_token": "` + fill270K + "\n" +
						"LEAKED_REOPENED_OVERLONG_SECRET\"}\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]"}`, "visible_after"},
					forbidden: []string{"part1", "part1_end", "LEAKED_REOPENED_OVERLONG_SECRET"},
				},
				{
					name: "late_close_reopen_escaped_overlong",
					payload: `{"err":"\"client_secret\": \"part1` + "\n" +
						fill10K + `part1_end\", \"access_token\": \"` + fill270K + "\n" +
						`LEAKED_REOPENED_OVERLONG_ESC_SECRET\"}"}` + "\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]\"}`, "visible_after"},
					forbidden: []string{"part1", "part1_end", "LEAKED_REOPENED_OVERLONG_ESC_SECRET"},
				},
				{
					name: "fresh_overlong_midline_secret",
					payload: strings.Repeat("x", 10000) + `"client_secret": "` + fill270K + "\n" +
						"LEAKED_MID_OVERLONG_SECRET\"}\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]"}`, "visible_after"},
					forbidden: []string{"LEAKED_MID_OVERLONG_SECRET"},
				},
				{
					name: "prefix_straddling_8192_boundary",
					payload: `{"client_secret": "` + strings.Repeat("a", 8169) + `", "access_token": "` + fill270K + "\n" +
						"LEAKED_SPLIT_8192_BOUNDARY_SECRET\"}\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]"}`, "visible_after"},
					forbidden: []string{"LEAKED_SPLIT_8192_BOUNDARY_SECRET"},
				},
				{
					name: "over_128_backslashes_odd_stays_open",
					payload: `{"client_secret": "` + strings.Repeat("a", 8061) + strings.Repeat(`\`, 131) + `"` + fill270K + "\n" +
						"LEAKED_ODD_131_BS_SECRET\"}\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]"}`, "visible_after"},
					forbidden: []string{"LEAKED_ODD_131_BS_SECRET"},
				},
				{
					name: "over_128_backslashes_even_closes_cleanly",
					payload: `{"client_secret": "` + strings.Repeat("a", 8062) + strings.Repeat(`\`, 130) + `"` + fill270K + "\n" +
						"visible_after_even_130_bs\n",
					wantSub: []string{"[overlong diagnostic line omitted]", "visible_after_even_130_bs"},
				},
				{
					name: "inline_pem_crossing_8192_inside_open_quoted_secret",
					payload: "{\"client_secret\": \"part1\n" +
						strings.Repeat("a", 100) + "-----BEGIN PRIVATE KEY-----" + strings.Repeat("b", 10000) + "-----END PRIVATE KEY-----" + fill270K + "\n" +
						"LEAKED_POST_INLINE_PEM_SECRET\"}\nvisible_after\n",
					wantSub:   []string{"[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]", `[REDACTED]"}`, "visible_after"},
					forbidden: []string{"part1", "LEAKED_POST_INLINE_PEM_SECRET"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, step := range []int{0, 1024} {
						var buf BoundedDiagBuffer
						if step == 0 {
							if _, err := buf.Write([]byte(tc.payload)); err != nil {
								t.Fatalf("Write: %v", err)
							}
						} else {
							for off := 0; off < len(tc.payload); off += step {
								end := min(len(tc.payload), off+step)
								if _, err := buf.Write([]byte(tc.payload[off:end])); err != nil {
									t.Fatalf("Write: %v", err)
								}
							}
						}
						got := buf.String()
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
						for _, sec := range tc.forbidden {
							if strings.Contains(got, sec) {
								t.Fatalf("step=%d leaked %q in %q", step, sec, got)
							}
						}
					}
				})
			}

			// Verify strict O(N) scaling across pathological backslash & colon-quote overlong lines.
			t.Run("pathological_scaling", func(t *testing.T) {
				buildOverlongRun := func(n int) func() int {
					line := `{"client_secret": "part1` + "\n" +
						strings.Repeat(`\`, n) + strings.Repeat(`: "`, n) + strings.Repeat(`: \"`, n) + "\n" +
						"final_tail\"}\n"
					payload := []byte(line)
					return func() int {
						var buf BoundedDiagBuffer
						_, _ = buf.Write(payload)
						return len(buf.String())
					}
				}
				runSmall := buildOverlongRun(33 * 1024)
				runLarge := buildOverlongRun(264 * 1024)
				var acc int
				t0 := time.Now()
				acc += runLarge()
				perLarge := time.Since(t0)
				t1 := time.Now()
				acc += runSmall()
				perSmall := time.Since(t1)
				calIters := func(d time.Duration, maxI int) int {
					if d >= 16*time.Millisecond {
						return 1
					}
					return min(max(int(16*time.Millisecond/max(d, 5*time.Microsecond)), 1), maxI)
				}
				itLarge := calIters(perLarge, 128)
				itSmall := calIters(perSmall, max(128, itLarge*8))
				measOverlong := func(fn func() int, iters int) float64 {
					start := time.Now()
					for range iters {
						acc += fn()
					}
					return float64(time.Since(start).Nanoseconds()) / float64(iters)
				}
				rounds := 5
				if raceDetectorEnabled {
					rounds = 3
				}
				smallSamples := make([]float64, 0, rounds)
				largeSamples := make([]float64, 0, rounds)
				roundRatios := make([]float64, 0, rounds)
				for round := range rounds {
					runtime.GC()
					var nsSmall, nsLarge float64
					if round%2 == 0 {
						nsSmall = measOverlong(runSmall, itSmall)
						nsLarge = measOverlong(runLarge, itLarge)
					} else {
						nsLarge = measOverlong(runLarge, itLarge)
						nsSmall = measOverlong(runSmall, itSmall)
					}
					smallSamples = append(smallSamples, nsSmall)
					largeSamples = append(largeSamples, nsLarge)
					roundRatios = append(roundRatios, nsLarge/max(1.0, nsSmall))
				}
				if acc == 0 {
					t.Fatalf("unexpected zero total output length")
				}
				sortedRatios := slices.Clone(roundRatios)
				slices.Sort(sortedRatios)
				medianRoundRatio := sortedRatios[len(sortedRatios)/2]
				minSmall := slices.Min(smallSamples)
				minLarge := slices.Min(largeSamples)
				bestRatio := minLarge / max(1.0, minSmall)
				// Paired alternating rounds cancel out cross-round host load shifts
				// (such as concurrent go test packages on CI runners), while the
				// best-of-rounds ratio resists asymmetric single-sample stalls.
				cpuRatio := min(bestRatio, medianRoundRatio)
				t.Logf("overlong_quoted_tracker pathological scaling (33k -> 264k, %d paired rounds): min ns/op=(%.0f -> %.0f, best_ratio=%.2fx, median_ratio=%.2fx, ratio=%.2fx, round_ratios=%.2f)",
					rounds, minSmall, minLarge, bestRatio, medianRoundRatio, cpuRatio, roundRatios)
				const maxCPURatio = 24.0
				if !(cpuRatio <= maxCPURatio) {
					t.Fatalf("overlongQuotedSecretTracker non-linear scaling: 8x input gave ratio=%.2fx > %.1fx (best_ratio=%.2fx, median_ratio=%.2fx, min %.0f -> %.0f, rounds=%.2f)",
						cpuRatio, maxCPURatio, bestRatio, medianRoundRatio, minSmall, minLarge, roundRatios)
				}
			})
		})

		t.Run("item3_escaped_fallback_bare_quote_reopens_plain_and_escaped_secret", func(t *testing.T) {
			t.Parallel()
			fill300K := strings.Repeat("x", 300*1024)
			for _, tc := range []struct {
				name      string
				payload   string
				forbidden []string
			}{
				{
					name: "non_overlong_escaped_to_plain",
					payload: `{"msg":"{\"client_secret\":\"unclosed` + "\n" +
						`{"client_secret": "part2` + "\n" +
						"part2_final\"}\nvisible_after\n",
					forbidden: []string{"unclosed", "part2", "part2_final"},
				},
				{
					name: "overlong_escaped_to_plain",
					payload: `{"msg":"{\"client_secret\":\"unclosed` + "\n" +
						`{"client_secret": "part2` + fill300K + "\n" +
						"part2_final\"}\nvisible_after\n",
					forbidden: []string{"unclosed", "part2", "part2_final"},
				},
				{
					name: "non_overlong_escaped_to_escaped",
					payload: `{"msg":"{\"client_secret\":\"unclosed` + "\n" +
						`\"client_secret\": \"part2` + "\n" +
						`part2_final\"}"}` + "\nvisible_after\n",
					forbidden: []string{"unclosed", "part2", "part2_final"},
				},
				{
					name: "overlong_escaped_to_escaped",
					payload: `{"msg":"{\"client_secret\":\"unclosed` + "\n" +
						`\"client_secret\": \"part2` + fill300K + "\n" +
						`part2_final\"}"}` + "\nvisible_after\n",
					forbidden: []string{"unclosed", "part2", "part2_final"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					if _, err := buf.Write([]byte(tc.payload)); err != nil {
						t.Fatalf("Write: %v", err)
					}
					got := buf.String()
					if !strings.Contains(got, "visible_after") {
						t.Fatalf("missing visible_after in %q", got)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(got, bad) {
							t.Fatalf("stream leaked %q in %q", bad, got)
						}
					}
					if !strings.Contains(tc.payload, fill300K) {
						directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil)
						for _, bad := range tc.forbidden {
							if strings.Contains(directGot, bad) {
								t.Fatalf("direct leaked %q in %q", bad, directGot)
							}
						}
						if !strings.Contains(directGot, "visible_after") {
							t.Fatalf("direct missing visible_after in %q", directGot)
						}
					}
				})
			}
		})

		t.Run("item4_pending_bearer_exporter_id_and_json_auth_header_parity", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name       string
				exporterID string
				secs       []string
				payload    string
				forbidden  []string
			}{
				{
					name:       "exporter_id_bearer_on_authorization_bearer",
					exporterID: "Bearer",
					payload:    "Authorization: Bearer\nopaque_bearer_tok_L\nok_after\n",
					forbidden:  []string{"opaque_bearer_tok_L", "Bearer"},
				},
				{
					name:      "json_quoted_authorization_with_partial_literal",
					secs:      []string{`: "Bear`},
					payload:   "{\"Authorization\": \"Bearer\nopaque_bearer_json_auth\nok_after\n",
					forbidden: []string{"opaque_bearer_json_auth"},
				},
				{
					name:      "json_quoted_authorization_with_full_literal",
					secs:      []string{`: "Bearer`},
					payload:   "{\"Authorization\": \"Bearer\nopaque_bearer_json_full\nok_after\n",
					forbidden: []string{"opaque_bearer_json_full"},
				},
				{
					name:      "json_escaped_authorization_with_partial_literal",
					secs:      []string{`: \"Bear`},
					payload:   "{\"msg\":\"{\\\"Authorization\\\": \\\"Bearer\nopaque_bearer_json_esc\nok_after\n",
					forbidden: []string{"opaque_bearer_json_esc"},
				},
				{
					name:      "partial_foo_bear_on_foo_bearer_matches_direct",
					secs:      []string{"foo: Bear"},
					payload:   "foo: Bearer\nopaque_bearer_tok_F\nok_after\n",
					forbidden: []string{"opaque_bearer_tok_F"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var expForms []string
					if tc.exporterID != "" {
						expForms = buildExporterIDRedactionForms(tc.exporterID)
					}
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, tc.secs, expForms))
					if !strings.Contains(directGot, "ok_after") {
						t.Fatalf("direct dropped ok_after: %q", directGot)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}

					var buf BoundedDiagBuffer
					if tc.exporterID != "" {
						buf.SetExporterIDRedaction(tc.exporterID)
					}
					if len(tc.secs) > 0 {
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secs...)
					}
					if _, err := buf.Write([]byte(tc.payload)); err != nil {
						t.Fatalf("Write: %v", err)
					}
					streamGot := buf.String()
					if streamGot != directGot {
						t.Fatalf("stream/direct mismatch:\nstream=%q\ndirect=%q", streamGot, directGot)
					}
				})
			}

			// Exact "Bearer" literal secret on non-auth headers continues to keep prose on the next line readable.
			var nonAuthBuf BoundedDiagBuffer
			nonAuthBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "Bearer")
			for _, line := range []string{"non_authorization: Bearer\n", "connection refused\n"} {
				if _, err := nonAuthBuf.Write([]byte(line)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			if got := nonAuthBuf.String(); got != "non_authorization: [REDACTED]\nconnection refused" {
				t.Fatalf("non_authorization: Bearer with literal Bearer over-redacted: %q", got)
			}
		})
	})

	t.Run("s13_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item1_reachable_io_allowlist_and_dotted_go_struct_errors", func(t *testing.T) {
			for _, tc := range []struct {
				in   string
				want string
			}{
				{
					in:   "reading credentials file: /etc/sa.json: Input/output error",
					want: "reading credentials file: [REDACTED]: Input/output error",
				},
				{
					in:   "reading credentials file: sa_secret: I/O error",
					want: "reading credentials file: [REDACTED]: I/O error",
				},
				{
					in:   "reading credentials file: token_alias: i/o timeout",
					want: "reading credentials file: [REDACTED]: i/o timeout",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Config.Timeout of type time.Duration",
					want: "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Config.Timeout of type time.Duration",
				},
				{
					in:   "reading credentials file: /etc/sa.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: dir/sa.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: sa.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: invalid JSON: sa.json",
					want: "reading credentials file: [REDACTED]",
				},
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil); got != tc.want {
					t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}
		})

		t.Run("item2_overlapping_bearer_trailing_whitespace_suffix", func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				secs       []string
				payload    string
				wantDirect string
				forbidden  []string
			}{
				{
					name:       "strict_suffix_plus_trailing_space_keeps_pending_bearer",
					secs:       []string{"earer "},
					payload:    "foo: Bearer \nopaque_bearer_ws_tok\nok_after\n",
					wantDirect: "foo: B[REDACTED]\n[REDACTED]\nok_after",
					forbidden:  []string{"opaque_bearer_ws_tok"},
				},
				{
					name:       "full_bearer_plus_trailing_space_on_non_auth_disarms_pending_bearer",
					secs:       []string{"Bearer "},
					payload:    "foo: Bearer \nok_next\n",
					wantDirect: "foo: [REDACTED]\nok_next",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, tc.secs, nil))
					if directGot != tc.wantDirect {
						t.Fatalf("direct=%q, want %q", directGot, tc.wantDirect)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secs...)
					if _, err := buf.Write([]byte(tc.payload)); err != nil {
						t.Fatalf("Write: %v", err)
					}
					streamGot := buf.String()
					if streamGot != directGot {
						t.Fatalf("stream/direct mismatch:\nstream=%q\ndirect=%q", streamGot, directGot)
					}
				})
			}
		})

		t.Run("item3_overlong_midline_cr_normalized_before_opening_quote", func(t *testing.T) {
			fill270K := strings.Repeat("b", 270*1024)
			for _, tc := range []struct {
				name      string
				payload   string
				wantSub   []string
				forbidden []string
			}{
				{
					name: "plain_secret_after_midline_cr",
					payload: `{"k":"ok", "client_secret":` + "\r\"" + fill270K + "\n" +
						"LEAKED_CR_OVERLONG_PLAIN\"}\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]"}`, "visible_after"},
					forbidden: []string{"LEAKED_CR_OVERLONG_PLAIN"},
				},
				{
					name: "escaped_secret_after_midline_cr",
					payload: `{"msg":"{\"k\":\"ok\", \"client_secret\":` + "\r\\\"" + fill270K + "\n" +
						`LEAKED_CR_OVERLONG_ESC\"}"}` + "\nvisible_after\n",
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]\"}`, "visible_after"},
					forbidden: []string{"LEAKED_CR_OVERLONG_ESC"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					if _, err := buf.Write([]byte(tc.payload)); err != nil {
						t.Fatalf("Write: %v", err)
					}
					got := buf.String()
					for _, sub := range tc.wantSub {
						if !strings.Contains(got, sub) {
							t.Fatalf("missing %q in %q", sub, got)
						}
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(got, bad) {
							t.Fatalf("leaked %q in %q", bad, got)
						}
					}
				})
			}
		})
	})

	t.Run("s14_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item1_go_unmarshal_smuggling_and_backslash_guard", func(t *testing.T) {
			for _, tc := range []struct {
				in   string
				want string
			}{
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field sa.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Config.sa.json of type string",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: /etc/sa.json: invalid JSON: cannot unmarshal string into Go struct field my_secret.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go value of type []sa.json",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go value of type map[sa.json]string",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   `reading credentials file: /etc/sa.json: invalid JSON: cannot unmarshal string into Go value of type map[\\server\share\sa.json]string`,
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   `reading credentials file: /etc/sa.json: invalid JSON: unexpected character in secrets\sa.json`,
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Config.SA.JSON of type string",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: /etc/sa.json: cannot unmarshal string into Go struct field Config.Timeout of type time.Duration",
					want: "reading credentials file: [REDACTED]: cannot unmarshal string into Go struct field Config.Timeout of type time.Duration",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Config.Timeout of type time.Duration",
					want: "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Config.Timeout of type time.Duration",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal object into Go struct field Config.Labels of type map[string][]string",
					want: "reading credentials file: invalid JSON: cannot unmarshal object into Go struct field Config.Labels of type map[string][]string",
				},
				{
					in:   "reading credentials file: /etc/sa.json: Input/output error",
					want: "reading credentials file: [REDACTED]: Input/output error",
				},
				{
					in:   "reading credentials file: sa_secret: i/o timeout",
					want: "reading credentials file: [REDACTED]: i/o timeout",
				},
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil); got != tc.want {
					t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}
		})

		t.Run("item3_bearer_space_auth_and_non_auth_parity", func(t *testing.T) {
			// On an HTTP Authorization header, "Bearer " preserves pendingBearer so streaming matches direct redaction.
			authPayload := "Authorization: Bearer \nopaque_bearer_ws_auth\nok_after\n"
			secs := []string{"Bearer "}
			directAuth := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(authPayload, secs, nil))
			if strings.Contains(directAuth, "opaque_bearer_ws_auth") || !strings.Contains(directAuth, "ok_after") {
				t.Fatalf("direct auth Bearer failed: %q", directAuth)
			}
			var authBuf BoundedDiagBuffer
			authBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secs...)
			if _, err := authBuf.Write([]byte(authPayload)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			if got := authBuf.String(); got != directAuth {
				t.Fatalf("auth stream/direct mismatch:\nstream=%q\ndirect=%q", got, directAuth)
			}

			// On a non-HTTP-auth line ("foo: Bearer "), literal "Bearer " consumes the introducer and
			// intentionally disarms pendingBearer in streaming so normal next-line prose is not over-redacted.
			if got := pendingBearerHeaderSurvives("foo: Bearer ", "foo: [REDACTED]", secs, nil); got {
				t.Fatalf("expected foo: Bearer with literal Bearer_space to disarm pendingBearer")
			}
			var nonAuthBuf BoundedDiagBuffer
			nonAuthBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secs...)
			if _, err := nonAuthBuf.Write([]byte("foo: Bearer \nconnection refused\n")); err != nil {
				t.Fatalf("Write: %v", err)
			}
			if got := nonAuthBuf.String(); got != "foo: [REDACTED]\nconnection refused" {
				t.Fatalf("foo: Bearer with literal Bearer_space over-redacted prose: %q", got)
			}
		})

	})

	t.Run("s15_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item1_non_ascii_toLower_offset_safety_no_panic", func(t *testing.T) {
			for _, tc := range []struct {
				name string
				in   string
				want string
			}{
				{
					name: "expanding_u023a_path_and_type",
					in:   "reading credentials file: /etc/sa.json: cannot unmarshal string into Go struct field \u023a\u023a\u023a\u023a\u023a of type x",
					want: "reading credentials file: [REDACTED]",
				},
				{
					name: "expanding_u023a_invalid_json_operand",
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field \u023a\u023a\u023a\u023a\u023a of type string",
					want: "reading credentials file: [REDACTED]",
				},
				{
					name: "expanding_u023e_path",
					in:   "reading credentials file: /etc/sa.json: cannot unmarshal string into Go struct field \u023e\u023e\u023e\u023e\u023e of type string",
					want: "reading credentials file: [REDACTED]",
				},
				{
					name: "shrinking_u0130_path",
					in:   "reading credentials file: /etc/sa.json: cannot unmarshal string into Go struct field \u0130\u0130\u0130\u0130 of type string",
					want: "reading credentials file: [REDACTED]",
				},
				{
					name: "non_ascii_in_go_value_type",
					in:   "reading credentials file: /etc/sa.json: cannot unmarshal string into Go value of type \u023a\u023a",
					want: "reading credentials file: [REDACTED]",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if isSafeGoUnmarshalDetail(tc.in) {
						t.Fatalf("expected isSafeGoUnmarshalDetail(%q) = false", tc.in)
					}
					if got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil); got != tc.want {
						t.Fatalf("direct sanitize(%q) = %q, want %q", tc.in, got, tc.want)
					}
					var buf BoundedDiagBuffer
					if _, err := buf.Write([]byte(tc.in + "\n")); err != nil {
						t.Fatalf("Write: %v", err)
					}
					if got := buf.String(); got != tc.want {
						t.Fatalf("stream sanitize(%q) = %q, want %q", tc.in, got, tc.want)
					}
				})
			}

			for _, rawDetail := range []string{
				"cannot unmarshal string into Go struct field \u023a\u023a\u023a\u023a\u023a of type string",
				"cannot unmarshal string into Go struct field \u023e\u023e\u023e of type int",
				"cannot unmarshal string into Go struct field \u0130\u0130\u0130 of type string",
			} {
				if isSafeGoUnmarshalDetail(rawDetail) {
					t.Fatalf("isSafeGoUnmarshalDetail(%q) = true, want false", rawDetail)
				}
			}
		})

		t.Run("item2_trailing_period_on_invalid_detail_suffix", func(t *testing.T) {
			for _, tc := range []struct {
				in   string
				want string
			}{
				{
					in:   "reading credentials file: /etc/sa.json: unexpected token true.",
					want: "reading credentials file: [REDACTED]: unexpected token true.",
				},
				{
					in:   "reading credentials file: /etc/sa.json: unexpected character 'a' looking for beginning of value.",
					want: "reading credentials file: [REDACTED]: unexpected character 'a' looking for beginning of value.",
				},
				{
					in:   "reading credentials file: /etc/sa.json: unexpected EOF.",
					want: "reading credentials file: [REDACTED]: unexpected EOF.",
				},
				{
					in:   "reading credentials file: /etc/sa.json: sa.json.",
					want: "reading credentials file: [REDACTED]",
				},
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil); got != tc.want {
					t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}
		})

		t.Run("item3_disallowed_p8_and_pub_extensions", func(t *testing.T) {
			for _, bad := range []string{
				"reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Config.SA.P8 of type string",
				"reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Config.SA.Pub of type string",
				"reading credentials file: /etc/sa.json: cannot unmarshal string into Go struct field Config.SA.P8 of type string",
				"reading credentials file: /etc/sa.json: cannot unmarshal string into Go struct field Config.SA.Pub of type string",
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(bad, nil, nil); got != "reading credentials file: [REDACTED]" {
					t.Fatalf("sanitize(%q) = %q, want redacted", bad, got)
				}
			}
		})
	})

	t.Run("s16_review_followups", func(t *testing.T) {
		t.Parallel()
		chunkSteps := []int{1, 3, 7, 64, 4096, 0}
		writeAllChunks := writeDiagBoundaryChunks

		t.Run("item1_overlapping_plain_escaped_overlong_quotes", func(t *testing.T) {
			pad := strings.Repeat("a", 270*1024)
			for _, tc := range []struct {
				name      string
				payload   string
				forbidden []string
				wantSub   []string
			}{
				{
					name: "escaped_open_then_plain_close_overlapping_escaped_opener",
					payload: `{"msg":"{\"client_secret\":\"open` + "\n" +
						`"access_token":"\\"refresh_token\":\"\\\` + pad + "\n" +
						`LEAKED_OVERLAP_NEXT_LINE\"}"}` + "\nvisible_after\n",
					forbidden: []string{"open", "LEAKED_OVERLAP_NEXT_LINE"},
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]\"}`, "visible_after"},
				},
				{
					name: "escaped_open_then_plain_close_overlapping_plain_opener",
					payload: `{"msg":"{\"client_secret\":\"open` + "\n" +
						`"access_token":"\\" "refresh_token":"` + pad + "\n" +
						"LEAKED_OVERLAP_PLAIN\"}\nvisible_after\n",
					forbidden: []string{"open", "LEAKED_OVERLAP_PLAIN"},
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]"}`, "visible_after"},
				},
				{
					name: "plain_open_then_two_backslashes_close_overlapping_escaped_opener",
					payload: `{"client_secret":"open` + "\n" +
						`\\"refresh_token\":\"` + pad + "\n" +
						`LEAKED_PLAIN_TO_ESC_OVERLAP\"}"}` + "\nvisible_after\n",
					forbidden: []string{"open", "LEAKED_PLAIN_TO_ESC_OVERLAP"},
					wantSub:   []string{"[overlong diagnostic line omitted]", `[REDACTED]\"}`, "visible_after"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, step := range chunkSteps {
						var buf BoundedDiagBuffer
						writeAllChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
					}
				})
			}
		})

		t.Run("item2_multiline_registered_credentials_raw_recovery", func(t *testing.T) {
			mlJSON := "{\n  \"type\": \"service_account\",\n  \"project_id\": \"secret-project-s16-999\"\n}"
			creds := bigqueryexporter.CredentialsConfig{JSON: configopaque.String(mlJSON)}
			for _, tc := range []struct {
				name       string
				creds      bigqueryexporter.CredentialsConfig
				extra      []string
				payload    string
				wantExact  string
				forbidden  []string
				wantSub    []string
				checkExact bool
			}{
				{
					name:       "eaten_first_line_open_quote_no_trailing_nl",
					creds:      creds,
					payload:    "{\"client_secret\": \"open\nfoo{\n  \"type\": \"service_account\",\n  \"project_id\": \"secret-project-s16-999\"\n}",
					forbidden:  []string{"open", "service_account", "project_id", "secret-project-s16-999"},
					wantSub:    []string{"[REDACTED]"},
					checkExact: false,
				},
				{
					name:       "eaten_first_line_open_quote_with_trailing_nl",
					creds:      creds,
					payload:    "{\"client_secret\": \"open\nfoo{\n  \"type\": \"service_account\",\n  \"project_id\": \"secret-project-s16-999\"\n}\nvisible_after\n",
					forbidden:  []string{"open", "service_account", "project_id", "secret-project-s16-999"},
					wantSub:    []string{"[REDACTED]", "visible_after"},
					checkExact: false,
				},
				{
					name:       "unquoted_multiline_creds_preserves_prefix_exact_parity",
					creds:      creds,
					payload:    "err okPrefix {\n  \"type\": \"service_account\",\n  \"project_id\": \"secret-project-s16-999\"\n}\nafter_ok\n",
					wantExact:  "err okPrefix [REDACTED]\nafter_ok",
					forbidden:  []string{"service_account", "secret-project-s16-999"},
					checkExact: true,
				},
				{
					name:       "multiline_json_containing_pem_before_project_id",
					extra:      []string{"{\n  \"private_key\": \"-----BEGIN PRIVATE KEY-----\nMIIBODY1234\n-----END PRIVATE KEY-----\",\n  \"project_id\": \"secret-after-pem-s16\"\n}"},
					payload:    "detail:\n{\n  \"private_key\": \"-----BEGIN PRIVATE KEY-----\nMIIBODY1234\n-----END PRIVATE KEY-----\",\n  \"project_id\": \"secret-after-pem-s16\"\n}\nafter_ok\n",
					wantExact:  "detail:\n[REDACTED]\nafter_ok",
					checkExact: true,
					forbidden:  []string{"MIIBODY1234", "secret-after-pem-s16"},
					wantSub:    []string{"[REDACTED]", "after_ok"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(
						tc.payload,
						collectCollectorCredentialSecrets(tc.creds, tc.extra...),
						nil,
					))
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, step := range chunkSteps {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(tc.creds, tc.extra...)
						writeAllChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
						if tc.checkExact && got != tc.wantExact {
							t.Fatalf("step=%d got=%q, want=%q (direct=%q)", step, got, tc.wantExact, directGot)
						}
					}
				})
			}

			t.Run("rolling_raw_window_bounded_over_64kib", func(t *testing.T) {
				var fill strings.Builder
				redactedPad := strings.Repeat("a", 2000)
				for i := range 50 {
					fmt.Fprintf(&fill, "{\"client_secret\":\"s16_%04d_%s\"}\n", i, redactedPad)
				}
				tailPayload := fill.String() + mlJSON + "\nvisible_tail_after_eviction\n"
				for _, step := range chunkSteps {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(creds)
					writeAllChunks(t, &buf, tailPayload, step)
					if buf.rawBytes > collectorMaxDiagBytes {
						t.Fatalf("step=%d rawBytes=%d > collectorMaxDiagBytes=%d", step, buf.rawBytes, collectorMaxDiagBytes)
					}
					got := buf.String()
					for _, bad := range []string{"service_account", "secret-project-s16-999", redactedPad} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, "visible_tail_after_eviction") {
						t.Fatalf("step=%d missing redacted/tail markers in len=%d", step, len(got))
					}
				}

				// Early multiline secret followed by >64 KiB of raw bytes (kept <64 KiB retained) evicts raw cleanly.
				evictPayload := mlJSON + "\n" + fill.String() + mlJSON + "\nvisible_final_line\n"
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(creds)
				writeAllChunks(t, &buf, evictPayload, 64)
				if buf.rawBytes > collectorMaxDiagBytes {
					t.Fatalf("evict rawBytes=%d > collectorMaxDiagBytes=%d", buf.rawBytes, collectorMaxDiagBytes)
				}
				got := buf.String()
				for _, bad := range []string{"service_account", "secret-project-s16-999", redactedPad} {
					if strings.Contains(got, bad) {
						t.Fatalf("evict leaked %q", bad)
					}
				}
				if !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, "visible_final_line") {
					t.Fatalf("evict missing markers in %q", got)
				}
			})
		})

		t.Run("item3_escaped_quote_in_bare_filename_and_strict_mutually_exclusive", func(t *testing.T) {
			for _, tc := range []struct {
				in   string
				want string
			}{
				{
					in:   `credentials.file: required\"path_sentinel/key.json`,
					want: "credentials.file: [REDACTED]",
				},
				{
					in:   "reading credentials file: and tenant_sentinel.json are mutually exclusive",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "credentials.file and credentials.json are mutually exclusive",
					want: "credentials.file and credentials.json are mutually exclusive",
				},
				{
					in:   "credentials.file and credentials.impersonate_service_account are mutually exclusive",
					want: "credentials.file and credentials.impersonate_service_account are mutually exclusive",
				},
				{
					in:   "credentials.json and credentials.impersonate_service_account are mutually exclusive",
					want: "credentials.json and credentials.impersonate_service_account are mutually exclusive",
				},
				{
					in:   `{"msg":"{\"error\":\"parsing credentials.file: invalid JSON\"}"}`,
					want: `{"msg":"{\"error\":\"parsing credentials.file: invalid JSON\"}"}`,
				},
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil); got != tc.want {
					t.Fatalf("direct(%q) = %q, want %q", tc.in, got, tc.want)
				}
				var buf BoundedDiagBuffer
				if _, err := buf.Write([]byte(tc.in + "\n")); err != nil {
					t.Fatalf("Write: %v", err)
				}
				if got := buf.String(); got != tc.want {
					t.Fatalf("stream(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}
		})

		t.Run("item4_strict_structured_record_framing_and_valid_dates", func(t *testing.T) {
			for _, uc := range []struct {
				in   string
				want bool
			}{
				{in: "{}", want: false},
				{in: "{   }", want: false},
				{in: "[]", want: false},
				{in: "[2026-11-26T09:00:00Z unclosed", want: false},
				{in: "[9999-99-99T99:99:99] invalid_cal", want: false},
				{in: "9999-99-99T99:99:99Z\tINFO\tinvalid_cal", want: false},
				{in: "[2026-02-29T00:00:00Z] nonleap", want: false},
				{in: "[2026-11-26T25:00:00Z] bad_hour", want: false},
				{in: "[2026-11-26T09:60:00Z] bad_min", want: false},
				{in: "[2024-02-29T23:59:59Z] leap", want: true},
				{in: "[2026-11-26 09:00:00.123 -0800] ok", want: true},
				{in: `{"level":"info","msg":"ok"}`, want: true},
			} {
				if got := isFreshDiagStructuredRecordLine(uc.in); got != uc.want {
					t.Fatalf("isFreshDiagStructuredRecordLine(%q) = %v, want %v", uc.in, got, uc.want)
				}
			}

			for _, tc := range []struct {
				name      string
				payload   string
				forbidden []string
			}{
				{
					name:      "empty_json_object_inside_open_secret",
					payload:   "{\"client_secret\":\"first\n{}\nobject_tail\"}\nvisible_after\n",
					forbidden: []string{"first", "object_tail"},
				},
				{
					name:      "invalid_unclosed_bracket_ts_inside_open_secret",
					payload:   "{\"client_secret\":\"first\n[9999-99-99T99:99:99\nbad_ts_tail\"}\nvisible_after\n",
					forbidden: []string{"first", "bad_ts_tail"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, step := range chunkSteps {
						var buf BoundedDiagBuffer
						writeAllChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
						if !strings.Contains(got, "visible_after") {
							t.Fatalf("step=%d dropped visible_after in %q", step, got)
						}
					}
				})
			}
		})

		t.Run("item5_overlong_4kib_prefix_fails_closed", func(t *testing.T) {
			pad270 := strings.Repeat("x", 270*1024)
			for _, tc := range []struct {
				name      string
				payload   string
				forbidden []string
			}{
				{
					name: "empty_json_plus_4094_spaces_overlong",
					payload: "{\"client_secret\":\"first\n{}" + strings.Repeat(" ", 4094) + pad270 + "\n" +
						"LEAKED_OVERLONG_EMPTY_JSON\"}\nvisible_after\n",
					forbidden: []string{"first", "LEAKED_OVERLONG_EMPTY_JSON"},
				},
				{
					name: "padded_empty_json_braces_plus_spaces_overlong",
					payload: "{\"client_secret\":\"first\n{   }" + strings.Repeat(" ", 4094) + pad270 + "\n" +
						"LEAKED_OVERLONG_PADDED_BRACES\"}\nvisible_after\n",
					forbidden: []string{"first", "LEAKED_OVERLONG_PADDED_BRACES"},
				},
				{
					name: "braced_nonjson_prefix_plus_spaces_overlong",
					payload: "{\"client_secret\":\"first\n{foo:bar}" + strings.Repeat(" ", 4094) + pad270 + "\n" +
						"LEAKED_OVERLONG_BRACED_NONJSON\"}\nvisible_after\n",
					forbidden: []string{"first", "LEAKED_OVERLONG_BRACED_NONJSON"},
				},
				{
					name: "unclosed_bracket_ts_plus_spaces_overlong",
					payload: "{\"client_secret\":\"first\n[2026-11-26T09:00:00Z" + strings.Repeat(" ", 4094) + pad270 + "\n" +
						"LEAKED_OVERLONG_UNCLOSED_BRACKET_TS\"}\nvisible_after\n",
					forbidden: []string{"first", "LEAKED_OVERLONG_UNCLOSED_BRACKET_TS"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, step := range chunkSteps {
						var buf BoundedDiagBuffer
						writeAllChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
						if !strings.Contains(got, "[overlong diagnostic line omitted]") || !strings.Contains(got, "visible_after") {
							t.Fatalf("step=%d unexpected output: %q", step, got)
						}
					}
				})
			}
		})

		t.Run("item6_interrupted_system_call_and_multichunk_parity_matrix", func(t *testing.T) {
			if got := sanitizeCollectorDiagnosticsWithExporterID("reading credentials file: /etc/sa.json: Interrupted system call", nil, nil); got != "reading credentials file: [REDACTED]: Interrupted system call" {
				t.Fatalf("unexpected Interrupted system call output: %q", got)
			}

			mlSecret := "secret-line-1\nsecret-line-2-proj-xyz"
			for _, tc := range []struct {
				name      string
				secs      []string
				payload   string
				sentinels []string
			}{
				{
					name: "combined_open_quote_escaped_overlap_and_multiline_literal",
					secs: []string{mlSecret},
					payload: "{\"msg\":\"{\\\"client_secret\\\":\\\"S1_OPEN\n" +
						`"access_token":"\\"refresh_token\":\"\\\` + strings.Repeat("z", 270*1024) + "\n" +
						"S2_STILL_OPEN\"}\n" +
						"{\"client_secret\":\"S3_OPEN\n" +
						"secret-line-1\nsecret-line-2-proj-xyz\n" +
						`credentials.file: required\"S4_PATH_SENTINEL/key.json` + "\n",
					sentinels: []string{"S1_OPEN", "S2_STILL_OPEN", "S3_OPEN", "secret-line-1", "secret-line-2-proj-xyz", "S4_PATH_SENTINEL"},
				},
				{
					name: "empty_json_and_bad_bracket_ts_followed_by_auth_bearer",
					secs: []string{"earer "},
					payload: "{\"client_secret\":\"S5_OPEN\n{}\nS6_OBJ_TAIL\n[9999-99-99T99:99:99\nS7_TS_TAIL\"}\n" +
						"Authorization: Bearer \nS8_BEARER_TOK_VALUE\nvisible_end\n",
					sentinels: []string{"S5_OPEN", "S6_OBJ_TAIL", "S7_TS_TAIL", "S8_BEARER_TOK_VALUE"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, tc.secs, nil)
					for _, sec := range tc.sentinels {
						if strings.Contains(directGot, sec) {
							t.Fatalf("direct leaked sentinel %q in %q", sec, directGot)
						}
					}
					for _, step := range chunkSteps {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secs...)
						writeAllChunks(t, &buf, tc.payload, step)
						streamGot := buf.String()
						for _, sec := range tc.sentinels {
							if strings.Contains(streamGot, sec) {
								t.Fatalf("step=%d leaked sentinel %q in %q", step, sec, streamGot)
							}
						}
					}
				})
			}
		})
	})

	t.Run("s17_review_followups", func(t *testing.T) {
		t.Parallel()
		chunkSteps := []int{1, 3, 7, 64, 4096, 0}
		writeAllChunks := writeDiagBoundaryChunks

		t.Run("item1_pending_raw_preserves_state_in_multiline_recovery", func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				secs       []string
				payload    string
				wantExact  string
				checkExact bool
				forbidden  []string
				wantSub    []string
			}{
				{
					name:       "repro_a_open_quote_on_unterminated_pending_line",
					secs:       []string{"ml_top\nml_bot"},
					payload:    "{\"client_secret\":\"ml_top\nml_bot STILL_SECRET_IN_OPEN_QUOTE",
					wantExact:  "{\"client_secret\":\"[REDACTED]",
					checkExact: true,
					forbidden:  []string{"ml_top", "ml_bot", "STILL_SECRET_IN_OPEN_QUOTE"},
				},
				{
					name:       "repro_b_pending_bearer_on_unterminated_pending_line",
					secs:       []string{"Bearer \nml_bearer_pfx"},
					payload:    "Authorization: Bearer \nml_bearer_pfx_SECRET_BEARER_SUFFIX",
					wantExact:  "Authorization: [REDACTED]",
					checkExact: true,
					forbidden:  []string{"ml_bearer_pfx", "SECRET_BEARER_SUFFIX"},
				},
				{
					name:       "repro_c_open_quote_closes_after_multiline_overlap_on_pending_line",
					secs:       []string{"part1\npart2"},
					payload:    "{\"client_secret\":\"open\npart1\npart2 LEAKED_SECRET\"}",
					wantExact:  "{\"client_secret\":\"[REDACTED]\"}",
					checkExact: true,
					forbidden:  []string{"open", "part1", "part2", "LEAKED_SECRET"},
				},
				{
					name:      "in_pem_block_pending_line_with_end_and_trailing_secret",
					secs:      []string{"MIIBODY_BOT_S17\n-----END PRIVATE KEY-----"},
					payload:   "-----BEGIN PRIVATE KEY-----\nMIIBODY_TOP_S17\nMIIBODY_BOT_S17\n-----END PRIVATE KEY----- trailing_ok token=bearer_val_s17",
					wantExact: "[REDACTED_PRIVATE_KEY]\n trailing_ok token=bearer_val_s17",
					forbidden: []string{"MIIBODY_TOP_S17", "MIIBODY_BOT_S17", "BEGIN PRIVATE KEY", "END PRIVATE KEY"},
					wantSub:   []string{"[REDACTED_PRIVATE_KEY]", "trailing_ok"},
				},
				{
					name:      "in_pem_block_pending_line_with_end_and_trailing_bearer",
					secs:      []string{"MIIBODY_BOT_S17\n-----END PRIVATE KEY-----"},
					payload:   "-----BEGIN PRIVATE KEY-----\nMIIBODY_TOP_S17\nMIIBODY_BOT_S17\n-----END PRIVATE KEY----- after_pem Authorization: Bearer s17_pem_tail_secret_1234",
					wantExact: "[REDACTED_PRIVATE_KEY]\n after_pem Authorization: Bearer [REDACTED]",
					forbidden: []string{"MIIBODY_TOP_S17", "MIIBODY_BOT_S17", "s17_pem_tail_secret_1234"},
					wantSub:   []string{"[REDACTED_PRIVATE_KEY]", "after_pem", "Authorization: Bearer [REDACTED]"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, tc.secs, nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					if tc.checkExact && directGot != tc.wantExact {
						t.Fatalf("direct = %q, want %q", directGot, tc.wantExact)
					}
					for _, step := range chunkSteps {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secs...)
						writeAllChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
						if tc.wantExact != "" && got != tc.wantExact {
							t.Fatalf("step=%d got=%q, want=%q", step, got, tc.wantExact)
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
					}
				})
			}
		})

		t.Run("item2_overlong_escaped_quote_after_4k_backslashes", func(t *testing.T) {
			pad := strings.Repeat("a", 270*1024)
			for _, tc := range []struct {
				name     string
				bsCount  int
				sentinel string
			}{
				{name: "four_backslashes_4bs", bsCount: 4, sentinel: "LEAKED_4BS_SECRET"},
				{name: "eight_backslashes_8bs", bsCount: 8, sentinel: "LEAKED_8BS_SECRET"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					payload := `{"msg":"{\"client_secret\":\"open` + "\n" +
						strings.Repeat(`\`, tc.bsCount) + `"refresh_token\":\"` + pad + "\n" +
						tc.sentinel + `\"}"}` + "\nvisible_after\n"
					for _, step := range chunkSteps {
						var buf BoundedDiagBuffer
						writeAllChunks(t, &buf, payload, step)
						got := buf.String()
						for _, bad := range []string{"open", tc.sentinel} {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
						for _, sub := range []string{"[overlong diagnostic line omitted]", `[REDACTED]\"}`, "visible_after"} {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
					}
				})
			}
		})

		t.Run("item3_crlf_logs_recover_lf_multiline_credentials", func(t *testing.T) {
			mlJSON := "{\n  \"type\": \"service_account\",\n  \"project_id\": \"ml-proj-secret-s17\"\n}"
			creds := bigqueryexporter.CredentialsConfig{JSON: configopaque.String(mlJSON)}
			for _, tc := range []struct {
				name      string
				payload   string
				forbidden []string
				wantSub   []string
			}{
				{
					name:      "crlf_open_quote_wrapping_lf_creds_json",
					payload:   "{\"client_secret\":\"open\r\n{\r\n  \"type\": \"service_account\",\r\n  \"project_id\": \"ml-proj-secret-s17\"\r\n}\r\nafter_crlf\r\n",
					forbidden: []string{"open", "service_account", "project_id", "ml-proj-secret-s17"},
					wantSub:   []string{"[REDACTED]", "after_crlf"},
				},
				{
					name:      "crlf_unquoted_creds_with_pending_tail_no_trailing_nl",
					payload:   "detail:\r\n{\r\n  \"type\": \"service_account\",\r\n  \"project_id\": \"ml-proj-secret-s17\"\r\n}",
					forbidden: []string{"service_account", "project_id", "ml-proj-secret-s17"},
					wantSub:   []string{"detail:", "[REDACTED]"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, collectCollectorCredentialSecrets(creds), nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, step := range chunkSteps {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(creds)
						writeAllChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
					}
				})
			}
		})

		t.Run("item4_trailing_path_after_quote_redacted_in_direct_and_streaming", func(t *testing.T) {
			for _, tc := range []struct {
				name string
				in   string
				want string
			}{
				{
					name: "escaped_json_closed_then_comma_path",
					in:   `{"msg":"{\"error\":\"credentials.file: required\"},/etc/sa.json"}`,
					want: `{"msg":"{\"error\":\"credentials.file: [REDACTED]"}`,
				},
				{
					name: "logfmt_escaped_quote_closed_then_comma_path",
					in:   `note="\" credentials.file: required\",secret_dir/sa.json`,
					want: `note="\" credentials.file: [REDACTED]`,
				},
				{
					name: "logfmt_plain_quote_closed_then_comma_path",
					in:   `note="\" credentials.file: required",secret_dir/sa.json`,
					want: `note="\" credentials.file: [REDACTED]`,
				},
				{
					name: "valid_multifield_escaped_json_prose_preserved",
					in:   `{"msg":"{\"error\":\"parsing credentials.file: invalid JSON\",\"caller\":\"foo.go:1\"}"}`,
					want: `{"msg":"{\"error\":\"parsing credentials.file: invalid JSON\",\"caller\":\"foo.go:1\"}"}`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil); got != tc.want {
						t.Fatalf("direct(%q) = %q, want %q", tc.in, got, tc.want)
					}
					for _, step := range chunkSteps {
						var buf BoundedDiagBuffer
						writeAllChunks(t, &buf, tc.in+"\n", step)
						if got := buf.String(); got != tc.want {
							t.Fatalf("stream(step=%d, %q) = %q, want %q", step, tc.in, got, tc.want)
						}
					}
				})
			}
		})

		t.Run("item5_suppressed_pem_collapse_strict_json_log_keys_and_bracket_tz", func(t *testing.T) {
			for _, uc := range []struct {
				in   string
				want bool
			}{
				{in: `{}`, want: false},
				{in: `{"x":1}`, want: false},
				{in: `{"k":"v"}`, want: false},
				{in: `{"ok": "visible_tail"}`, want: false},
				{in: `{"level":"info"}`, want: true},
				{in: `{"ts":1732611600}`, want: true},
				{in: `{"timestamp":"2026-11-26T09:00:00Z"}`, want: true},
				{in: `{"time":"2026-11-26T09:00:00Z"}`, want: true},
				{in: `{"msg":"ok"}`, want: false},
				{in: `{"message":"ok"}`, want: false},
				{in: `{"logger":"exporter"}`, want: false},
				{in: `{"caller":"exporter.go:42"}`, want: false},
				{in: `{"logger":"exporter","msg":"ok"}`, want: true},
				{in: `{"caller":"exporter.go:42","error":"dial timeout"}`, want: true},
				{in: `{"severity":"ERROR"}`, want: true},
				{in: `{"error":"dial timeout"}`, want: false},
				{in: `{"kind":"exporter"}`, want: false},
				{in: `{"name":"bigquery"}`, want: false},
				{in: `[2026-11-26T09:00:00Z ARBITRARY_SECRET_TOKEN] leak`, want: false},
				{in: `[2026-11-26T09:00:00Z SECRET] leak`, want: false},
				{in: `[2026-11-26T09:00:00 +9900] bad_tz`, want: false},
				{in: `[2026-11-26T09:00:00.] bad_frac`, want: false},
				{in: `[2026-11-26T09:00:00Z] ok`, want: true},
				{in: `[2026-11-26 09:00:00.123 -0800] ok`, want: true},
				{in: `[2026-11-26 09:00:00 -0700 PDT] ok`, want: true},
				{in: `[2026-11-26T09:00:00 UTC] ok`, want: true},
			} {
				if got := isFreshDiagStructuredRecordLine(uc.in); got != uc.want {
					t.Fatalf("isFreshDiagStructuredRecordLine(%q) = %v, want %v", uc.in, got, uc.want)
				}
			}

			for _, tc := range []struct {
				name        string
				secs        []string
				payload     string
				matchDirect bool
				forbidden   []string
				wantSub     []string
			}{
				{
					name:        "arbitrary_non_log_json_not_treated_as_fresh_record",
					payload:     "{\"client_secret\":\"first\n{\"x\":1}\nobject_tail\"}\nvisible_after\n",
					matchDirect: true,
					forbidden:   []string{"first", `{"x":1}`},
					wantSub:     []string{"[REDACTED]", "visible_after"},
				},
				{
					name:        "arbitrary_bracket_tz_token_inside_open_secret_redacts_tail",
					payload:     "{\"client_secret\":\"first\n[2026-11-26T09:00:00Z ARBITRARY_SECRET_TOKEN]\nbracket_tail\"}\nvisible_after\n",
					matchDirect: true,
					forbidden:   []string{"first", "ARBITRARY_SECRET_TOKEN", "bracket_tail"},
					wantSub:     []string{"visible_after"},
				},
				{
					name:      "suppressed_pem_crossed_by_multiline_secret_resets_collapse_cleanly",
					secs:      []string{"ml_a\n-----BEGIN PRIVATE KEY-----\nMII_PEM_SEC_LINE\n-----END PRIVATE KEY-----\nml_b"},
					payload:   "header_visible\nml_a\n-----BEGIN PRIVATE KEY-----\nMII_PEM_SEC_LINE\n-----END PRIVATE KEY-----\nml_b\nafter_pem_ml\n",
					forbidden: []string{"MII_PEM_SEC_LINE", "ml_a", "ml_b"},
					wantSub:   []string{"header_visible", "[REDACTED]", "after_pem_ml"},
				},
				{
					name:      "suppressed_pem_after_multiline_secret_resets_prev_crossed",
					secs:      []string{"ml_pre_a\nMII_PEM_MID_LINE", "ml_post_a\nml_post_b"},
					payload:   "header_ok\n-----BEGIN PRIVATE KEY-----\nml_pre_a\nMII_PEM_MID_LINE\n-----END PRIVATE KEY-----\nml_post_a\nml_post_b\ntail_ok\n",
					forbidden: []string{"ml_pre_a", "MII_PEM_MID_LINE", "ml_post_a", "ml_post_b"},
					wantSub:   []string{"header_ok", "[REDACTED]", "tail_ok"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, tc.secs, nil))
					for _, step := range chunkSteps {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secs...)
						writeAllChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
						if tc.matchDirect && got != directGot {
							t.Fatalf("step=%d got=%q, want direct=%q", step, got, directGot)
						}
					}
				})
			}
		})
	})

	t.Run("s18_review_followups", func(t *testing.T) {
		t.Parallel()
		paritySteps := []int{0, 1, 2, 3, 7, 13, 64, 4096}
		writeChunks := writeDiagBoundaryChunks

		t.Run("item1_bracket_tz_malformed_colon_no_panic", func(t *testing.T) {
			for _, uc := range []struct {
				in   string
				want bool
			}{
				{in: `[2026-11-26T09:00:00+08:]`, want: false},
				{in: `[2026-11-26T09:00:00-08:]`, want: false},
				{in: `[2026-11-26T09:00:00+08: UTC]`, want: false},
				{in: `[2026-11-26T09:00:00+080]`, want: false},
				{in: `[2026-11-26T09:00:00+08:30 IST] ok`, want: true},
				{in: `[2026-11-26T09:00:00+08 UTC] ok`, want: true},
			} {
				if got := isFreshDiagStructuredRecordLine(uc.in); got != uc.want {
					t.Fatalf("isFreshDiagStructuredRecordLine(%q) = %v, want %v", uc.in, got, uc.want)
				}
			}

			for _, line := range []string{
				"[2026-11-26T09:00:00+08:]",
				"[2026-11-26T09:00:00-08:]",
				"[2026-11-26T09:00:00+08: UTC]",
			} {
				payload := "{\"client_secret\":\"open\n" + line + "\ntail_after_bad_offset\"}\nvisible_after\n"
				directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, nil, nil))
				if strings.Contains(directGot, "tail_after_bad_offset") || !strings.Contains(directGot, "visible_after") {
					t.Fatalf("direct(%q) unexpected: %q", line, directGot)
				}
				var buf BoundedDiagBuffer
				writeChunks(t, &buf, payload, 3)
				if got := buf.String(); got != directGot {
					t.Fatalf("stream(%q) = %q, want %q", line, got, directGot)
				}
			}
		})

		t.Run("item2_unbracketed_iso8601_suffix_validation", func(t *testing.T) {
			for _, uc := range []struct {
				in   string
				want bool
			}{
				{in: `2026-11-26T09:00:00Z_SECRET_TOKEN`, want: false},
				{in: `2026-11-26T09:00:00-secret-id`, want: false},
				{in: `2026-11-26T09:00:00.secret`, want: false},
				{in: `2026-11-26T09:00:00+08:`, want: false},
				{in: "2026-11-26T09:00:00.123Z\tINFO\tok", want: true},
				{in: `2026-11-26T09:00:00+08:00 INFO ok`, want: true},
				{in: `2026-11-26 09:00:00 -0800 INFO ok`, want: true},
			} {
				if got := isFreshDiagStructuredRecordLine(uc.in); got != uc.want {
					t.Fatalf("isFreshDiagStructuredRecordLine(%q) = %v, want %v", uc.in, got, uc.want)
				}
				if got := isFreshOverlongDiagRecordPrefix(uc.in); got != uc.want {
					t.Fatalf("isFreshOverlongDiagRecordPrefix(%q) = %v, want %v", uc.in, got, uc.want)
				}
			}

			pad270 := strings.Repeat("p", 270*1024)
			for _, badTok := range []string{
				"2026-11-26T09:00:00Z_SECRET_TOKEN",
				"2026-11-26T09:00:00-secret-id",
				"2026-11-26T09:00:00.secret",
			} {
				payload := "{\"client_secret\":\"open\n" + badTok + " " + pad270 + "\nLEAK_AFTER_BAD_TS\"}\nvisible_after\n"
				var buf BoundedDiagBuffer
				writeChunks(t, &buf, payload, 4096)
				got := buf.String()
				if strings.Contains(got, "LEAK_AFTER_BAD_TS") || !strings.Contains(got, "visible_after") {
					t.Fatalf("overlong bad ts (%s) leaked/dropped: %q", badTok, got)
				}
			}
		})

		t.Run("item3_complete_json_tail_redacts_all_smuggled_paths", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				in        string
				want      string
				forbidden []string
			}{
				{
					name:      "bare_colon_quote_comma_unquoted_path",
					in:        `credentials.file: required","k":secret_dir/sa.json`,
					want:      `credentials.file: [REDACTED]`,
					forbidden: []string{"secret_dir", "sa.json"},
				},
				{
					name:      "path_quote_comma_path_with_errno",
					in:        `credentials.file: /tmp/a", "k": secret_dir/key.json: no such file`,
					want:      `credentials.file: [REDACTED]: no such file`,
					forbidden: []string{"/tmp/a", "secret_dir", "key.json"},
				},
				{
					name:      "bare_colon_quote_spaced_comma_unquoted_path",
					in:        `credentials.file: required", "k": /etc/secret/sa.json`,
					want:      `credentials.file: [REDACTED]`,
					forbidden: []string{"/etc/secret", "sa.json"},
				},
				{
					name:      "bare_colon_quote_unclosed_quoted_path",
					in:        `credentials.file: required", "a": "/etc/sa.json`,
					want:      `credentials.file: [REDACTED]`,
					forbidden: []string{"/etc/sa.json"},
				},
				{
					name:      "unclosed_json_obj_comma_unquoted_path",
					in:        `{"err":"credentials.file: required", "a":/etc/sa.json`,
					want:      `{"err":"credentials.file: [REDACTED]`,
					forbidden: []string{"/etc/sa.json"},
				},
				{
					name:      "logfmt_escaped_opener_quote_comma_unquoted_path",
					in:        `note="\" credentials.file: required","k":secret_dir/sa.json`,
					want:      `note="\" credentials.file: [REDACTED]`,
					forbidden: []string{"secret_dir", "sa.json"},
				},
				{
					name:      "outer_valid_json_escaped_inner_broken_json_path",
					in:        `{"msg":"{\"error\":\"credentials.file: required\",\"k\":secret_dir/sa.json"}`,
					want:      `{"msg":"{\"error\":\"credentials.file: [REDACTED]"}`,
					forbidden: []string{"secret_dir", "sa.json"},
				},
				{
					name:      "reading_credentials_file_path_quote_comma_path",
					in:        `reading credentials file: /etc/dir","k":/etc/secret/sa.json`,
					want:      `reading credentials file: [REDACTED]`,
					forbidden: []string{"/etc/dir", "/etc/secret", "sa.json"},
				},
				{
					name: "valid_json_structured_error_prose_preserved",
					in:   `{"level":"error","msg":"credentials.file: required","caller":"exporter.go:42"}`,
					want: `{"level":"error","msg":"credentials.file: required","caller":"exporter.go:42"}`,
				},
				{
					name: "zap_ts_tab_valid_json_prose_preserved",
					in:   "2026-11-26T09:00:00Z\tERROR\t" + `{"level":"error","msg":"credentials.file: required","caller":"exporter.go:42"}`,
					want: "2026-11-26T09:00:00Z\tERROR\t" + `{"level":"error","msg":"credentials.file: required","caller":"exporter.go:42"}`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
					if directGot != tc.want {
						t.Fatalf("direct(%q) = %q, want %q", tc.in, directGot, tc.want)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.in+"\n", step)
						if got := buf.String(); got != tc.want {
							t.Fatalf("stream(step=%d, %q) = %q, want %q", step, tc.in, got, tc.want)
						}
					}
				})
			}
		})

		t.Run("item4_structured_log_envelope_rejects_payload_json", func(t *testing.T) {
			for _, uc := range []struct {
				in   string
				want bool
			}{
				{in: `{"name":"my-secret-sa","role":"admin"}`, want: false},
				{in: `{"kind":"ServiceAccount"}`, want: false},
				{in: `{"error":"secret_inner_detail"}`, want: false},
				{in: `{"level":"SECRET_TOK"}`, want: false},
				{in: `{"ts":1}`, want: false},
				{in: `{"ts":"not_ts"}`, want: false},
				{in: `{"level":"info","msg":"visible_after_secret"}`, want: true},
				{in: `{"severity":"WARNING","message":"ok"}`, want: true},
				{in: `{"ts":1732611600}`, want: true},
				{in: `{"logger":"otelcol","msg":"ready"}`, want: true},
				{in: `{"caller":"main.go:10","error":"ok"}`, want: true},
			} {
				if got := isFreshDiagStructuredRecordLine(uc.in); got != uc.want {
					t.Fatalf("isFreshDiagStructuredRecordLine(%q) = %v, want %v", uc.in, got, uc.want)
				}
			}

			for _, embedded := range []string{
				`{"name":"my-secret-sa","role":"admin"}`,
				`{"kind":"ServiceAccount"}`,
				`{"error":"secret_inner_detail"}`,
			} {
				payload := "{\"client_secret\":\"open\n" + embedded + "\nafter_payload_tail\"}\nvisible_after\n"
				directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, nil, nil))
				if strings.Contains(directGot, "open") || strings.Contains(directGot, embedded) {
					t.Fatalf("direct(%s) failed to eat brace / leaked secret: %q", embedded, directGot)
				}
				var buf BoundedDiagBuffer
				writeChunks(t, &buf, payload, 7)
				if got := buf.String(); got != directGot || !strings.Contains(got, "visible_after") {
					t.Fatalf("stream(%s) = %q, want direct %q", embedded, got, directGot)
				}
			}
		})

		t.Run("item5_eviction_split_multiline_secret_redacted", func(t *testing.T) {
			ml1 := "ml1_top_secret_alpha\nml1_bot_secret_beta"
			ml2 := "ml2_top_secret_gamma\nml2_bot_secret_delta"
			redactedPad := strings.Repeat("a", 2000)
			var pre strings.Builder
			for i := range 32 {
				fmt.Fprintf(&pre, "{\"client_secret\":\"pre_%02d_%s\"}\n", i, redactedPad)
			}
			// pre is ~65,000 raw bytes (< 64 KiB until one more line evicts Line 0).
			// Place ml1 so Line A of ml1 is pushed out of b.rawLines while Line B stays in rawLines[0].
			var post strings.Builder
			for i := range 10 {
				fmt.Fprintf(&post, "{\"client_secret\":\"post_%02d_%s\"}\n", i, redactedPad)
			}
			payload := ml1 + "\n" + pre.String() + ml1 + "\n" + post.String() + ml2 + "\nvisible_end\n"
			headPad := strings.Repeat("h", 650)
			tailFiller := strings.Builder{}
			for i := range 55 {
				fmt.Fprintf(&tailFiller, "{\"client_secret\":\"tail_%02d_%s\"}\n", i, strings.Repeat("c", 1170))
			}
			evictSplitPayload := fmt.Sprintf("{\"client_secret\":\"%s\"}\n%s\n%s%s\nvisible_split_end\n",
				headPad, ml1, tailFiller.String(), ml2)

			var directBufClean = sanitizeCollectorDiagnosticsWithExporterID(evictSplitPayload, []string{ml1, ml2}, nil)
			if strings.Contains(directBufClean, "ml1_top_secret_alpha") || strings.Contains(directBufClean, "ml1_bot_secret_beta") ||
				strings.Contains(directBufClean, "ml2_top_secret_gamma") || strings.Contains(directBufClean, "ml2_bot_secret_delta") {
				t.Fatalf("direct leaked multiline secret: %q", directBufClean)
			}

			for _, payloadCase := range []string{payload, evictSplitPayload} {
				for _, step := range []int{0, 64, 4096} {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1, ml2)
					writeChunks(t, &buf, payloadCase, step)
					if buf.rawBytes > collectorMaxDiagBytes {
						t.Fatalf("step=%d rawBytes=%d exceeded cap=%d", step, buf.rawBytes, collectorMaxDiagBytes)
					}
					got := buf.String()
					for _, bad := range []string{"ml1_top_secret_alpha", "ml1_bot_secret_beta", "ml2_top_secret_gamma", "ml2_bot_secret_delta"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked evicted-split secret %q", step, bad)
						}
					}
					if !strings.Contains(got, "[REDACTED]") {
						t.Fatalf("step=%d missing [REDACTED]", step)
					}
				}
			}
		})

		t.Run("item6_carriage_return_inside_escaped_and_plain_values", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				payload   string
				forbidden []string
				wantSub   []string
			}{
				{
					name:      "escaped_secret_with_interior_cr_single_line",
					payload:   "{\"msg\":\"{\\\"client_secret\\\":\\\"part1\rpart2\\\"}\"}\nvisible_after\n",
					forbidden: []string{"part1", "part2"},
					wantSub:   []string{`\"client_secret\":\"[REDACTED]\"`, "visible_after"},
				},
				{
					name:      "escaped_secret_multiline_continuation_with_interior_cr",
					payload:   "{\"msg\":\"{\\\"client_secret\\\":\\\"open\nmid1\rmid2\\\"}\"}\nvisible_after\n",
					forbidden: []string{"open", "mid1", "mid2"},
					wantSub:   []string{`[REDACTED]\"}"`, "visible_after"},
				},
				{
					name:      "plain_secret_with_interior_cr_stops_at_closing_quote",
					payload:   "{\"client_secret\":\"part1\rpart2\",\"other\":\"ok\"}\n",
					forbidden: []string{"part1", "part2"},
					wantSub:   []string{`"client_secret":"[REDACTED]","other":"ok"`},
				},
				{
					name:      "unclosed_escaped_and_plain_open_path_with_cr",
					payload:   "reading credentials file: open \"/creds/sec\rdir/key.json\n",
					forbidden: []string{"/creds/sec", "dir", "key.json"},
					wantSub:   []string{`open "[REDACTED]`},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						got := buf.String()
						if got != directGot {
							t.Fatalf("step=%d got=%q, want direct=%q", step, got, directGot)
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
					}
				})
			}
		})

		t.Run("item7_interior_lone_cr_multiline_secrets", func(t *testing.T) {
			mlLoneCR := "line1_sec\nline2_sec\rline3_sec"
			for _, tc := range []struct {
				name    string
				payload string
			}{
				{
					name:    "lf_payload_with_interior_lone_cr_secret_pending",
					payload: "{\"client_secret\":\"open\nline1_sec\nline2_sec\rline3_sec",
				},
				{
					name:    "crlf_payload_with_interior_lone_cr_secret",
					payload: "{\"client_secret\":\"open\r\nline1_sec\r\nline2_sec\rline3_sec\r\nvisible_after\r\n",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, []string{mlLoneCR}, nil))
					for _, bad := range []string{"line1_sec", "line2_sec", "line3_sec"} {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlLoneCR)
						writeChunks(t, &buf, tc.payload, step)
						if got := buf.String(); got != directGot {
							t.Fatalf("step=%d got=%q, want direct=%q", step, got, directGot)
						}
					}
				})
			}
		})

		t.Run("item8_lowercase_go_json_struct_field_paths_preserved", func(t *testing.T) {
			for _, tc := range []struct {
				in   string
				want string
			}{
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Config.client_id of type int",
					want: "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Config.client_id of type int",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field CredentialsConfig.private_key_id of type string",
					want: "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field CredentialsConfig.private_key_id of type string",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field serviceAccountKey.client_email of type string",
					want: "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field serviceAccountKey.client_email of type string",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal bool into Go struct field Config.nested.field_name of type string",
					want: "reading credentials file: invalid JSON: cannot unmarshal bool into Go struct field Config.nested.field_name of type string",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field my_secret.foo of type string",
					want: "reading credentials file: [REDACTED]",
				},
				{
					in:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Config.sa.pem of type string",
					want: "reading credentials file: [REDACTED]",
				},
			} {
				if got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil); got != tc.want {
					t.Fatalf("sanitize(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}
		})

		t.Run("item9_arbitrary_chunk_parity_matrix", func(t *testing.T) {
			mlCreds := "{\n  \"type\": \"service_account\",\n  \"project_id\": \"s18-matrix-proj-01\"\n}"
			creds := bigqueryexporter.CredentialsConfig{JSON: configopaque.String(mlCreds)}
			extra := []string{"Bearer \nml_mat_bearer_p1", "mat_cr_line1\nmat_cr_line2\rmat_cr_tail"}
			secs := collectCollectorCredentialSecrets(creds, extra...)
			payload := strings.Join([]string{
				`{"level":"error","msg":"credentials.file: required","caller":"exporter.go:42"}`,
				`note="\" credentials.file: required","k":secret_dir/sa.json`,
				`{"msg":"{\"client_secret\":\"open` + "\n" + `mid1` + "\r" + `mid2\"}"}`,
				"Authorization: Bearer \nml_mat_bearer_p1_REST_TOKEN",
				"{\"client_secret\":\"unclosed\n{\n  \"type\": \"service_account\",\n  \"project_id\": \"s18-matrix-proj-01\"\n}\nvisible_after_matrix",
				"mat_cr_line1\r\nmat_cr_line2\rmat_cr_tail\r\nfinal_ok_matrix",
			}, "\n")
			directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, secs, nil))
			for _, bad := range []string{"secret_dir", "s18-matrix-proj-01", "ml_mat_bearer_p1", "REST_TOKEN", "mid1", "mid2", "mat_cr_line1", "mat_cr_tail"} {
				if strings.Contains(directGot, bad) {
					t.Fatalf("matrix direct leaked %q in %q", bad, directGot)
				}
			}
			directGotNorm := strings.ReplaceAll(directGot, "\r\n", "\n")
			for _, step := range paritySteps {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(creds, extra...)
				writeChunks(t, &buf, payload, step)
				if got := buf.String(); got != directGotNorm {
					t.Fatalf("matrix step=%d mismatch:\nstream=%q\ndirect=%q", step, got, directGotNorm)
				}
			}
		})
	})

	t.Run("s19_review_followups", func(t *testing.T) {
		t.Parallel()
		paritySteps := []int{0, 1, 2, 3, 7, 13, 64, 4096}
		writeChunks := writeDiagBoundaryChunks

		t.Run("item1_overlong_interior_cr_quote_tracker", func(t *testing.T) {
			pad270 := strings.Repeat("p", 270*1024)
			for _, tc := range []struct {
				name      string
				payload   string
				forbidden []string
				wantSub   []string
			}{
				{
					name:      "escaped_interior_cr_close_then_open_plain_refresh_token",
					payload:   "{\"msg\":\"{\\\"client_secret\\\":\\\"a\rb\\\"}\"} {\"refresh_token\":\"" + pad270 + "\npart1\\\"LEAKED_PLAIN_REFRESH_TOKEN\"}\nvisible_after_plain_sync\n",
					forbidden: []string{"LEAKED_PLAIN_REFRESH_TOKEN", "part1"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "visible_after_plain_sync"},
				},
				{
					name:      "plain_interior_cr_close_then_open_escaped_refresh_token",
					payload:   "{\"client_secret\":\"a\rb\"} {\"msg\":\"{\\\"refresh_token\\\":\\\"" + pad270 + "\npart1\\\", \\\"other\\\":\\\"visible_after_esc_sync\\\"}\"}\nvisible_after_esc_line3\n",
					forbidden: []string{"part1"},
					wantSub:   []string{"[overlong diagnostic line omitted]", `visible_after_esc_sync\"}"`, "visible_after_esc_line3"},
				},
				{
					name:      "plain_open_line1_closed_on_overlong_line2_after_interior_cr",
					payload:   "{\"client_secret\":\"open\n" + pad270 + "\rclose_me\"}\nvisible_after_plain_cr\n",
					forbidden: []string{"open", "close_me"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "visible_after_plain_cr"},
				},
				{
					name:      "escaped_open_line1_closed_on_overlong_line2_after_interior_cr",
					payload:   "{\"msg\":\"{\\\"client_secret\\\":\\\"open\n" + pad270 + "\rclose_me\\\"}\"}\nvisible_after_esc_cr\n",
					forbidden: []string{"open", "close_me"},
					wantSub:   []string{"[overlong diagnostic line omitted]", "visible_after_esc_cr"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, sub := range tc.wantSub {
						if sub == "[overlong diagnostic line omitted]" {
							continue
						}
						if !strings.Contains(directGot, sub) {
							t.Fatalf("direct dropped visible %q in %q", sub, directGot)
						}
					}

					var baseline string
					for i, step := range []int{0, 1, 64, 4096} {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, got)
							}
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("stream(step=%d) missing %q in %q", step, sub, got)
							}
						}
						if i == 0 {
							baseline = got
						} else if got != baseline {
							t.Fatalf("stream(step=%d) != step=0:\ngot=%q\nwant=%q", step, got, baseline)
						}
					}
				})
			}
		})

		t.Run("item2_crlf_multiline_creds_trailing_newline_lf_normalized", func(t *testing.T) {
			crlfCreds := "{\r\n  \"type\": \"service_account\",\r\n  \"project_id\": \"s19-crlf-proj-01\"\r\n}\r\n"
			creds := bigqueryexporter.CredentialsConfig{JSON: configopaque.String(crlfCreds)}
			secs := collectCollectorCredentialSecrets(creds)
			for _, tc := range []struct {
				name    string
				payload string
				wantSub []string
			}{
				{
					name:    "lf_logged_with_trailing_text_on_closing_brace",
					payload: "{\"client_secret\":\"open\n{\n  \"type\": \"service_account\",\n  \"project_id\": \"s19-crlf-proj-01\"\n} err=invalid\nvisible_after_crlf\n",
					wantSub: []string{`[REDACTED] err=invalid`, "visible_after_crlf"},
				},
				{
					name:    "lf_logged_as_unterminated_pending_eof",
					payload: "{\"client_secret\":\"open\n{\n  \"type\": \"service_account\",\n  \"project_id\": \"s19-crlf-proj-01\"\n}",
				},
				{
					name:    "crlf_logged_with_trailing_text_on_closing_brace",
					payload: "{\"client_secret\":\"open\r\n{\r\n  \"type\": \"service_account\",\r\n  \"project_id\": \"s19-crlf-proj-01\"\r\n} err=invalid\r\nvisible_after_crlf\r\n",
					wantSub: []string{`[REDACTED] err=invalid`, "visible_after_crlf"},
				},
				{
					name:    "zap_double_encoded_lf_without_trailing_newline",
					payload: `{"level":"error","msg":"invalid creds: ` + `{\n  \"type\": \"service_account\",\n  \"project_id\": \"s19-crlf-proj-01\"\n}` + ` err=invalid"}`,
					wantSub: []string{`[REDACTED] err=invalid`},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, secs, nil))
					for _, bad := range []string{"service_account", "s19-crlf-proj-01"} {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					directNorm := strings.ReplaceAll(directGot, "\r\n", "\n")
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(creds)
						writeChunks(t, &buf, tc.payload, step)
						got := buf.String()
						if got != directNorm {
							t.Fatalf("step=%d got=%q, want direct=%q", step, got, directNorm)
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
					}
				})
			}
		})

		t.Run("item3_eviction_split_retained_to_pending_parity", func(t *testing.T) {
			ml2 := "ml2_split_alpha_part1\nml2_split_beta_pending"
			ml3 := "ml3_top_evicted\nml3_mid_in_rawlines_" + strings.Repeat("m", 60) + "\nml3_bot_pending"
			mlBarrier := "ml4_top_barrier\nml4_bot_barrier"
			for _, tc := range []struct {
				name           string
				secs           []string
				payload        string
				forbidden      []string
				expectEmptyRaw bool
				wantSub        []string
			}{
				{
					name:           "single_over_64k_line_empties_rawlines_crosses_to_pending",
					secs:           []string{ml2},
					payload:        fmt.Sprintf("{\"client_secret\":\"%s\"}ml2_split_alpha_part1\nml2_split_beta_pending", strings.Repeat("a", 66*1024)),
					forbidden:      []string{"ml2_split_alpha_part1", "ml2_split_beta_pending"},
					expectEmptyRaw: true,
					wantSub:        []string{`{"client_secret":"[REDACTED]"}[REDACTED]`},
				},
				{
					name:      "evicted_prefix_through_remaining_rawline_into_pending",
					secs:      []string{ml3},
					payload:   fmt.Sprintf("{\"client_secret\":\"%s\"}ml3_top_evicted\nml3_mid_in_rawlines_%s\nml3_bot_pending", strings.Repeat("a", 65450), strings.Repeat("m", 60)),
					forbidden: []string{"ml3_top_evicted", "ml3_mid_in_rawlines_", "ml3_bot_pending"},
					wantSub:   []string{`{"client_secret":"[REDACTED]"}[REDACTED]`},
				},
				{
					name:           "two_evicted_lines_with_quote_barrier_into_pending",
					secs:           []string{mlBarrier, "SEC_QUOTE_CONSUME"},
					payload:        fmt.Sprintf("reading credentials file: \"open\nSEC_QUOTE_CONSUME\" Authorization: Bearer %s\n{\"client_secret\":\"%s\"}ml4_top_barrier\nml4_bot_barrier visible_tail_after_barrier", strings.Repeat("t", 66*1024), strings.Repeat("x", 66*1024)),
					forbidden:      []string{"SEC_QUOTE_CONSUME", "ml4_top_barrier", "ml4_bot_barrier"},
					expectEmptyRaw: true,
					wantSub:        []string{"visible_tail_after_barrier"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, tc.secs, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, step := range []int{0, 1, 64, 4096} {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secs...)
						writeChunks(t, &buf, tc.payload, step)
						if tc.expectEmptyRaw && step == 0 && (len(buf.rawLines) != 1 || !buf.rawLines[0].trimmedTail || buf.rawBytes != collectorMaxDiagBytes) {
							t.Fatalf("expected single tail-trimmed rawLine at capacity, got len=%d rawBytes=%d", len(buf.rawLines), buf.rawBytes)
						}
						got := buf.String()
						if got != directGot {
							t.Fatalf("step=%d got=%q, want direct=%q", step, got, directGot)
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("step=%d missing %q in %q", step, sub, got)
							}
						}
					}
				})
			}
		})

		t.Run("item4_iso8601_bare_and_cr_framing_no_bypass", func(t *testing.T) {
			for _, uc := range []struct {
				in       string
				wantLine bool
				wantOver bool
			}{
				{in: "2026-11-26T09:00:00", wantLine: false, wantOver: false},
				{in: "2026-11-26T09:00:00 ", wantLine: false, wantOver: false},
				{in: "2026-11-26T09:00:00\rLEAK_BARE_TS_CR", wantLine: false, wantOver: false},
				{in: "2026-11-26T09:00:00 LEAK_BARE_TS_SPACE", wantLine: false, wantOver: false},
				{in: "2026-11-26T09:00:00.123 LEAK_FRAC_SPACE", wantLine: false, wantOver: false},
				{in: "2026-11-26T09:00:00Z\rLEAK_ZONE_CR", wantLine: false, wantOver: false},
				{in: "2026-11-26T09:00:00 INFO\rLEAK_LEVEL_CR", wantLine: false, wantOver: false},
				{in: "2026-11-26 09:00:00 +9900 INFO", wantLine: false, wantOver: false},
				{in: "2026-11-26T09:00:00Z", wantLine: true, wantOver: false},
				{in: "2026-11-26T09:00:00Z ", wantLine: true, wantOver: true},
				{in: "2026-11-26T09:00:00Z\r", wantLine: true, wantOver: false},
				{in: "2026-11-26T09:00:00 INFO ok", wantLine: true, wantOver: true},
				{in: "2026-11-26T09:00:00\tERROR\tok", wantLine: true, wantOver: true},
				{in: "2026-11-26 09:00:00.123 [WARN] ok", wantLine: true, wantOver: true},
				{in: "2026-11-26 09:00:00 -0800 INFO ok", wantLine: true, wantOver: true},
				{in: "2026-11-26 09:00:00 +0000 UTC\tok", wantLine: true, wantOver: true},
			} {
				if got := isFreshDiagStructuredRecordLine(uc.in); got != uc.wantLine {
					t.Fatalf("isFreshDiagStructuredRecordLine(%q) = %v, want %v", uc.in, got, uc.wantLine)
				}
				if got := isFreshOverlongDiagRecordPrefix(uc.in); got != uc.wantOver {
					t.Fatalf("isFreshOverlongDiagRecordPrefix(%q) = %v, want %v", uc.in, got, uc.wantOver)
				}
			}

			for _, tsLine := range []string{
				"2026-11-26T09:00:00\rLEAK_BARE_TS_CR",
				"2026-11-26T09:00:00 LEAK_BARE_TS_SPACE",
				"2026-11-26T09:00:00.123 LEAK_FRAC_SPACE",
				"2026-11-26T09:00:00Z\rLEAK_ZONE_CR",
				"2026-11-26T09:00:00 INFO\rLEAK_LEVEL_CR",
			} {
				payload := "{\"client_secret\":\"open\n" + tsLine + "\nTAIL_LEAK\"}\nvisible_end\n"
				directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, nil, nil))
				for _, bad := range []string{"open", "LEAK_", "TAIL_LEAK"} {
					if strings.Contains(directGot, bad) {
						t.Fatalf("direct(%q) leaked %q in %q", tsLine, bad, directGot)
					}
				}
				if !strings.Contains(directGot, "visible_end") {
					t.Fatalf("direct(%q) dropped visible_end: %q", tsLine, directGot)
				}
				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					writeChunks(t, &buf, payload, step)
					if got := buf.String(); got != directGot {
						t.Fatalf("step=%d (%q) got=%q, want direct=%q", step, tsLine, got, directGot)
					}
				}
			}

			pad270 := strings.Repeat("p", 270*1024)
			for _, prefix := range []string{
				"2026-11-26T09:00:00\r" + pad270,
				"2026-11-26T09:00:00 " + pad270,
				"2026-11-26T09:00:00Z\r" + pad270,
			} {
				payload := "{\"client_secret\":\"open\n" + prefix + "\nCONTINUATION_SECRET_LEAK\"}\nvisible_end\n"
				for _, step := range []int{0, 64, 4096} {
					var buf BoundedDiagBuffer
					writeChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "CONTINUATION_SECRET_LEAK") || !strings.Contains(got, "visible_end") {
						t.Fatalf("overlong bare/cr ts (step=%d) failed: %q", step, got)
					}
				}
			}
		})

		t.Run("item5_json_string_offset_table_equivalence_and_linear_scaling", func(t *testing.T) {
			inner := `{"err":"credentials.file: required","utf8":"\u023a\u023e\u0130é🚀","q":"a\"b\\c\nd"}`
			outerJSON, err := json.Marshal(map[string]string{"msg": inner})
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			line := string(outerJSON)
			ctx := buildLineJSONObjectContext(line)
			if ctx == nil || len(ctx.strSpans) < 2 {
				t.Fatalf("expected parsed JSON string spans, got %+v", ctx)
			}
			valSpan := ctx.strSpans[1]
			innerCtx, offsets := ctx.innerContext(valSpan)
			if innerCtx == nil || offsets == nil {
				t.Fatalf("expected non-nil innerCtx and offset table")
			}
			for rel := 1; rel < len(offsets); rel++ {
				gotOff, gotOK := resolveInnerJSONStringOffset(ctx, valSpan, offsets, valSpan.start+rel)
				if !gotOK {
					continue
				}
				wantOff, wantOK := decodeJSONStringPrefixOffset(line[valSpan.start : valSpan.start+rel])
				if !wantOK || gotOff != wantOff {
					t.Fatalf("rel=%d resolved (%d, %v), decodeJSONStringPrefixOffset=(%d, %v)", rel, gotOff, gotOK, wantOff, wantOK)
				}
			}

			// Verify repeated "credentials.file: invalid JSON" across many fields inside a large nested JSON string
			// resolves offsets in O(L) time and preserves valid prose while still redacting trailing broken-JSON paths.
			var innerBuilder strings.Builder
			innerBuilder.WriteByte('{')
			for i := range 2000 {
				if i > 0 {
					innerBuilder.WriteByte(',')
				}
				fmt.Fprintf(&innerBuilder, `"k%d":"credentials.file: invalid JSON"`, i)
			}
			innerBuilder.WriteByte('}')
			innerObj := innerBuilder.String()
			outerBig, err := json.Marshal(map[string]string{"level": "error", "msg": innerObj})
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			bigLine := string(outerBig)
			if got := sanitizeCollectorDiagnosticsWithExporterID(bigLine, nil, nil); got != bigLine {
				t.Fatalf("large valid nested JSON prose was unexpectedly modified")
			}
			tailSmuggle := `{"msg":"{\"detail\":\"credentials.file: invalid JSON\",\"k\":/etc/secret/sa.json"}`
			gotSmuggle := sanitizeCollectorDiagnosticsWithExporterID(tailSmuggle, nil, nil)
			if strings.Contains(gotSmuggle, "/etc/secret/sa.json") {
				t.Fatalf("failed to redact broken-inner tail path: %q", gotSmuggle)
			}
		})
	})

	t.Run("s20_review_followups", func(t *testing.T) {
		t.Parallel()
		paritySteps := []int{0, 1, 64, 4096}
		writeChunks := writeDiagBoundaryChunks

		t.Run("item1_overlong_4k_truncation_boundary", func(t *testing.T) {
			pad270 := strings.Repeat("p", 270*1024)
			for _, tc := range []struct {
				name       string
				prefix     string
				wantPrefix bool
			}{
				{
					name:       "z_suffix_aligned_at_4096_with_secret_suffix",
					prefix:     strings.Repeat(" ", 4076) + "2026-11-26T09:00:00Z_SECRET_TOKEN",
					wantPrefix: false,
				},
				{
					name:       "z_suffix_aligned_at_4096_with_cr_leak",
					prefix:     strings.Repeat(" ", 4076) + "2026-11-26T09:00:00Z\rLEAK",
					wantPrefix: false,
				},
				{
					name:       "level_token_aligned_at_4096_with_secret_suffix",
					prefix:     strings.Repeat(" ", 4072) + "2026-11-26T09:00:00 INFO_SECRET",
					wantPrefix: false,
				},
				{
					name:       "space_tz_aligned_at_4096_with_secret_suffix",
					prefix:     strings.Repeat(" ", 4071) + "2026-11-26 09:00:00 -0800_SECRET",
					wantPrefix: false,
				},
				{
					name:       "valid_z_with_space_before_4096",
					prefix:     strings.Repeat(" ", 4075) + "2026-11-26T09:00:00Z ",
					wantPrefix: true,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					head := tc.prefix + pad270
					if got := isFreshOverlongDiagRecordPrefix(head[:overlongFreshPrefixBytes]); got != tc.wantPrefix {
						t.Fatalf("isFreshOverlongDiagRecordPrefix(4KiB head) = %v, want %v", got, tc.wantPrefix)
					}
					payload := "{\"client_secret\":\"open\n" + head + "\nLEAKED_NEXT_LINE\"}\nvisible_after\n"
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, nil, nil))
					if tc.wantPrefix {
						if !strings.Contains(directGot, "LEAKED_NEXT_LINE") || !strings.Contains(directGot, "visible_after") {
							t.Fatalf("direct positive control unexpectedly changed: %q", directGot)
						}
					} else {
						if strings.Contains(directGot, "LEAKED_NEXT_LINE") || !strings.Contains(directGot, "visible_after") {
							t.Fatalf("direct failed on %s: %q", tc.name, directGot)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, payload, step)
						got := buf.String()
						if tc.wantPrefix {
							if !strings.Contains(got, "LEAKED_NEXT_LINE") || !strings.Contains(got, "visible_after") {
								t.Fatalf("stream(step=%d) dropped valid lines after overlong zoned record: %q", step, got)
							}
						} else {
							if strings.Contains(got, "LEAKED_NEXT_LINE") || !strings.Contains(got, "visible_after") {
								t.Fatalf("stream(step=%d) leaked/dropped on %s: %q", step, tc.name, got)
							}
						}
					}
				})
			}
		})

		t.Run("item2_normal_2kb_bearer_lines_eviction_preserves_subsequent_logs", func(t *testing.T) {
			ml1 := "\"} ml1_top_retained\nml1_bot"
			ml2 := "ml2_seg_top\nml2_seg_bot"
			var pb strings.Builder
			pb.WriteString("{\"client_secret\":\"open\n")
			pb.WriteString("\"} ml1_top_retained\n")
			pb.WriteString("ml1_bot Authorization: Bearer ")
			pb.WriteString(strings.Repeat("b", 1800))
			pb.WriteByte('\n')
			for i := range 36 {
				fmt.Fprintf(&pb, "Authorization: Bearer tok_%02d_%s\n", i, strings.Repeat("x", 1830))
			}
			pb.WriteString(ml2)
			pb.WriteString("\nvisible_tail_after_bearer_logs\n")
			payload2KB := pb.String()

			// Also test single 66 KiB line eviction + fromRetained closing quote followed by Bearer and visible line,
			// plus a line opening a fresh quoted secret right after the collapsed multiline span.
			mlCollapse := "\"} mlc_top_retained\nmlc_bot"
			payloadSingle := "{\"client_secret\":\"s20_open_val\n\"} mlc_top_retained\nmlc_bot Authorization: Bearer " + strings.Repeat("b", 66*1024) + "\nvisible_line3\n"
			payloadReopen := "{\"client_secret\":\"s20_open_val\n\"} mlc_top_retained\nmlc_bot {\"refresh_token\":\"SECOND_" + strings.Repeat("r", 66*1024) + "\nSECOND_TAIL\"}\nvisible_after_reopen\n"

			for _, tc := range []struct {
				name      string
				secs      []string
				payload   string
				forbidden []string
				wantSub   []string
			}{
				{
					name:      "normal_2kb_bearer_lines_eviction",
					secs:      []string{ml1, ml2},
					payload:   payload2KB,
					forbidden: []string{"open", "ml1_top_retained", "ml1_bot", "tok_00_", "tok_35_", "ml2_seg_top", "ml2_seg_bot"},
					wantSub:   []string{"Authorization: Bearer [REDACTED]", "visible_tail_after_bearer_logs"},
				},
				{
					name:      "single_evicted_bearer_line_preserves_visible_line",
					secs:      []string{mlCollapse},
					payload:   payloadSingle,
					forbidden: []string{"s20_open_val", "mlc_top_retained", "mlc_bot"},
					wantSub:   []string{"Authorization: Bearer [REDACTED]", "visible_line3"},
				},
				{
					name:      "evicted_close_then_collapsed_new_open_quote",
					secs:      []string{mlCollapse},
					payload:   payloadReopen,
					forbidden: []string{"s20_open_val", "mlc_top_retained", "mlc_bot", "SECOND_", "SECOND_TAIL"},
					wantSub:   []string{"visible_after_reopen"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, tc.secs, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, sub := range tc.wantSub {
						if !strings.Contains(directGot, sub) {
							t.Fatalf("direct missing %q in %q", sub, directGot)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secs...)
						writeChunks(t, &buf, tc.payload, step)
						if got := buf.String(); got != directGot {
							t.Fatalf("step=%d mismatch:\ngot=%q\nwant=%q", step, got, directGot)
						}
					}
				})
			}
		})

		t.Run("item3_crlf_in_json_lf_extra_secret_and_trimmed_quoting", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				extra     string
				payload   string
				want      string
				forbidden []string
			}{
				{
					name:      "lf_extra_secret_logged_crlf_in_json",
					extra:     "sec_lf_1\nsec_lf_2",
					payload:   `{"level":"error","msg":"bad: sec_lf_1\r\nsec_lf_2 ok"}`,
					want:      `{"level":"error","msg":"bad: [REDACTED] ok"}`,
					forbidden: []string{"sec_lf_1", "sec_lf_2"},
				},
				{
					name:      "whitespace_padded_quoted_secret_logged_json_escaped",
					extra:     "  \"sec_quote\"  \n",
					payload:   `{"level":"error","msg":"bad: \"sec_quote\" ok"}`,
					want:      `{"level":"error","msg":"bad: [REDACTED] ok"}`,
					forbidden: []string{"sec_quote"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					secs := collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, tc.extra)
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, secs, nil))
					if directGot != tc.want {
						t.Fatalf("direct = %q, want %q", directGot, tc.want)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q", bad)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.extra)
						writeChunks(t, &buf, tc.payload, step)
						if got := buf.String(); got != tc.want {
							t.Fatalf("step=%d got=%q, want %q", step, got, tc.want)
						}
					}
				})
			}
		})
	})

	t.Run("s21_review_followups", func(t *testing.T) {
		t.Parallel()
		paritySteps := []int{0, 1, 7, 64, 4096}
		writeChunks := writeDiagBoundaryChunks

		t.Run("item1_bracket_ts_requires_delimiter", func(t *testing.T) {
			pad270 := strings.Repeat("p", 270*1024)
			for _, tc := range []struct {
				name      string
				line      string
				wantFresh bool
			}{
				{name: "bracket_ts_dot_pem", line: "[2026-11-26T09:00:00Z].pem", wantFresh: false},
				{name: "bracket_ts_dot_key", line: "[2026-11-26 09:00:00].key", wantFresh: false},
				{name: "bracket_ts_eol", line: "[2026-11-26T09:00:00Z]", wantFresh: true},
				{name: "bracket_ts_space_msg", line: "[2026-11-26T09:00:00Z] collector started", wantFresh: true},
				{name: "bracket_ts_tab_msg", line: "[2026-11-26T09:00:00Z]\tcollector started", wantFresh: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if got := isFreshDiagStructuredRecordLine(tc.line); got != tc.wantFresh {
						t.Fatalf("isFreshDiagStructuredRecordLine(%q) = %v, want %v", tc.line, got, tc.wantFresh)
					}
					payload := "{\"client_secret\":\"open\n" + tc.line + "\nAFTER_BRACKET_LINE\"}\nvisible_after\n"
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, nil, nil))
					if tc.wantFresh {
						if !strings.Contains(directGot, "AFTER_BRACKET_LINE") || !strings.Contains(directGot, "visible_after") {
							t.Fatalf("direct positive control lost lines: %q", directGot)
						}
					} else {
						if strings.Contains(directGot, "AFTER_BRACKET_LINE") || strings.Contains(directGot, ".pem") || strings.Contains(directGot, ".key") || !strings.Contains(directGot, "visible_after") {
							t.Fatalf("direct leaked continuation on %s: %q", tc.name, directGot)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, payload, step)
						got := buf.String()
						if tc.wantFresh {
							if !strings.Contains(got, "AFTER_BRACKET_LINE") || !strings.Contains(got, "visible_after") {
								t.Fatalf("stream(step=%d) lost lines on positive control: %q", step, got)
							}
						} else {
							if strings.Contains(got, "AFTER_BRACKET_LINE") || strings.Contains(got, ".pem") || strings.Contains(got, ".key") || !strings.Contains(got, "visible_after") {
								t.Fatalf("stream(step=%d) leaked continuation on %s: %q", step, tc.name, got)
							}
						}
					}
				})
			}

			for _, otc := range []struct {
				name       string
				prefix     string
				wantPrefix bool
			}{
				{
					name:       "clipped_close_bracket_at_4095_no_delim",
					prefix:     strings.Repeat(" ", 4073) + "[2026-11-26T09:00:00Z]",
					wantPrefix: false,
				},
				{
					name:       "clipped_close_bracket_exact_4096_end_of_prefix",
					prefix:     strings.Repeat(" ", 4074) + "[2026-11-26T09:00:00Z]",
					wantPrefix: false,
				},
				{
					name:       "clipped_close_bracket_exact_4096_with_secret_suffix",
					prefix:     strings.Repeat(" ", 4074) + "[2026-11-26T09:00:00Z]_SECRET_SUFFIX",
					wantPrefix: false,
				},
				{
					name:       "clipped_close_bracket_at_4095_with_secret_suffix",
					prefix:     strings.Repeat(" ", 4073) + "[2026-11-26T09:00:00Z]_SECRET_SUFFIX",
					wantPrefix: false,
				},
				{
					name:       "close_bracket_at_4095_with_space_4096",
					prefix:     strings.Repeat(" ", 4073) + "[2026-11-26T09:00:00Z] ",
					wantPrefix: true,
				},
				{
					name:       "close_bracket_with_space_inside_4096",
					prefix:     strings.Repeat(" ", 4072) + "[2026-11-26T09:00:00Z] ",
					wantPrefix: true,
				},
			} {
				t.Run(otc.name, func(t *testing.T) {
					head := otc.prefix + pad270
					if got := isFreshOverlongDiagRecordPrefix(head[:overlongFreshPrefixBytes]); got != otc.wantPrefix {
						t.Fatalf("isFreshOverlongDiagRecordPrefix(4KiB) = %v, want %v", got, otc.wantPrefix)
					}
					payload := "{\"client_secret\":\"open\n" + head + "\nLEAKED_AFTER_OVERLONG\"}\nvisible_after\n"
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, nil, nil))
					if otc.wantPrefix {
						if !strings.Contains(directGot, "LEAKED_AFTER_OVERLONG") || !strings.Contains(directGot, "visible_after") {
							t.Fatalf("direct positive control lost lines: %q", directGot)
						}
					} else {
						if strings.Contains(directGot, "LEAKED_AFTER_OVERLONG") || !strings.Contains(directGot, "visible_after") {
							t.Fatalf("direct leaked after %s: %q", otc.name, directGot)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, payload, step)
						got := buf.String()
						if otc.wantPrefix {
							if !strings.Contains(got, "LEAKED_AFTER_OVERLONG") || !strings.Contains(got, "visible_after") {
								t.Fatalf("stream(step=%d) lost lines on positive control: %q", step, got)
							}
						} else {
							if strings.Contains(got, "LEAKED_AFTER_OVERLONG") || !strings.Contains(got, "visible_after") {
								t.Fatalf("stream(step=%d) leaked after %s: %q", step, otc.name, got)
							}
						}
					}
				})
			}
		})

		t.Run("item2_eviction_64kb_never_reexposes_masked_project_id", func(t *testing.T) {
			credsJSON := "{\n  \"type\": \"service_account\",\n  \"project_id\": \"secret-proj-id-s21\",\n  \"private_key_id\": \"kid-s21\"\n}"
			creds := bigqueryexporter.CredentialsConfig{JSON: configopaque.String(credsJSON)}
			bearerLine := "Authorization: Bearer " + strings.Repeat("tokS21_", 32) + "\n"
			bearerFill := strings.Repeat(bearerLine, 320) // > 64 KiB raw, shrinks cleanly in retained

			for _, mode := range []struct {
				name   string
				prefix string
			}{
				{name: "clean_multiline_creds_before_eviction", prefix: credsJSON + "\n"},
				{name: "open_quote_masked_line1_before_eviction", prefix: "{\"client_secret\":\"open\n" + credsJSON + "\n"},
			} {
				t.Run(mode.name, func(t *testing.T) {
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(creds)
						writeChunks(t, &buf, mode.prefix, step)
						first := buf.String()
						if strings.Contains(first, "secret-proj-id-s21") || strings.Contains(first, "kid-s21") {
							t.Fatalf("step=%d first read exposed creds: %q", step, first)
						}
						writeChunks(t, &buf, bearerFill+"visible_after_eviction\n", step)
						after := buf.String()
						if strings.Contains(after, "secret-proj-id-s21") || strings.Contains(after, "kid-s21") || strings.Contains(after, "tokS21_") {
							t.Fatalf("step=%d post-eviction read re-exposed secret", step)
						}
						if !strings.Contains(after, "visible_after_eviction") {
							t.Fatalf("step=%d post-eviction read dropped visible_after_eviction", step)
						}
					}
				})
			}
		})

		t.Run("item3_trailing_cr_cr_lf_no_panic", func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				payload string
			}{
				{name: "credentials_open_cr_cr_lf", payload: "credentials: open \r\r\nvisible_after\n"},
				{name: "bare_open_cr_cr_lf", payload: "open \r\r\nvisible_after\n"},
				{name: "read_cr_cr_lf", payload: "read \r\r\nvisible_after\n"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil)
					if !strings.Contains(directGot, "visible_after") {
						t.Fatalf("direct dropped visible_after: %q", directGot)
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						got := buf.String()
						if !strings.Contains(got, "visible_after") {
							t.Fatalf("stream(step=%d) dropped visible_after: %q", step, got)
						}
					}
				})
			}
		})

		t.Run("item4_one_field_json_inside_escaped_secret_stays_redacted", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				payload   string
				forbidden []string
				wantKeep  []string
			}{
				{
					name:      "one_field_json_object_inside_escaped_secret",
					payload:   "{\"log\":\"{\\\"client_secret\\\":\\\"open\n{\"k\":\"v\"}\nLEAKED_AFTER_ONE_FIELD\"}\"}\nvisible_after\n",
					forbidden: []string{"\"k\"", "\"v\"", "LEAKED_AFTER_ONE_FIELD"},
					wantKeep:  []string{"visible_after"},
				},
				{
					name:      "positive_control_escaped_secret_closes_outer_json_before_brace",
					payload:   "{\"log\":\"{\\\"client_secret\\\":\\\"secret_line1\nsecret_line2\"}\"}\nvisible_after\n",
					forbidden: []string{"secret_line1", "secret_line2"},
					wantKeep:  []string{"visible_after"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, keep := range tc.wantKeep {
						if !strings.Contains(directGot, keep) {
							t.Fatalf("direct missing %q in %q", keep, directGot)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, got)
							}
						}
						for _, keep := range tc.wantKeep {
							if !strings.Contains(got, keep) {
								t.Fatalf("stream(step=%d) missing %q in %q", step, keep, got)
							}
						}
					}
				})
			}
		})

		t.Run("item5_uppercase_unrelated_dotted_filename_redacted", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				payload   string
				wantExact string
				forbidden []string
			}{
				{
					name:      "uppercase_unrelated_fixture_marker_go_struct",
					payload:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Unrelated.fixture_marker of type string\n",
					wantExact: "reading credentials file: [REDACTED]",
					forbidden: []string{"Unrelated", "fixture_marker"},
				},
				{
					name:      "uppercase_secrets_config_prod_go_struct",
					payload:   "credentials file: invalid JSON: cannot unmarshal string into Go struct field Secrets.config_prod of type string\n",
					wantExact: "credentials file: [REDACTED]",
					forbidden: []string{"Secrets", "config_prod"},
				},
				{
					name:      "uppercase_unrelated_fixture_marker_plain",
					payload:   "reading credentials file: invalid JSON: Unrelated.fixture_marker\n",
					wantExact: "reading credentials file: [REDACTED]",
					forbidden: []string{"Unrelated", "fixture_marker"},
				},
				{
					name:      "positive_control_go_struct_credentials_config",
					payload:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field CredentialsConfig.private_key_id of type string\n",
					wantExact: "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field CredentialsConfig.private_key_id of type string",
				},
				{
					name:      "positive_control_go_struct_bigquery_config",
					payload:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field BigQueryConfig.ProjectID of type string\n",
					wantExact: "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field BigQueryConfig.ProjectID of type string",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
					if directGot != tc.wantExact {
						t.Fatalf("direct = %q, want %q", directGot, tc.wantExact)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q", bad)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						if got := buf.String(); got != tc.wantExact {
							t.Fatalf("stream(step=%d) = %q, want %q", step, got, tc.wantExact)
						}
					}
				})
			}
		})

		t.Run("item6_logfmt_credentials_open_preserves_errno_and_siblings", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				payload   string
				wantExact string
				forbidden []string
				wantKeep  []string
			}{
				{
					name:      "logfmt_msg_credentials_open_component",
					payload:   "msg=\"credentials: open some_file: permission denied\" component=exporter\n",
					wantExact: "msg=\"credentials: open [REDACTED]: permission denied\" component=exporter",
					forbidden: []string{"some_file"},
					wantKeep:  []string{"permission denied", "component=exporter"},
				},
				{
					name:      "logfmt_msg_comma_smuggling_still_redacts_secret",
					payload:   "msg=\"credentials: open some_file: permission denied\", secret_dir/sa.json\n",
					forbidden: []string{"some_file", "secret_dir", "sa.json"},
				},
				{
					name:      "logfmt_msg_unsafe_sibling_key_redacted",
					payload:   "msg=\"credentials: open some_file: permission denied\" secret_token=TOP_SECRET_S21\n",
					forbidden: []string{"some_file", "TOP_SECRET_S21"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
					if tc.wantExact != "" && directGot != tc.wantExact {
						t.Fatalf("direct = %q, want %q", directGot, tc.wantExact)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, keep := range tc.wantKeep {
						if !strings.Contains(directGot, keep) {
							t.Fatalf("direct missing %q in %q", keep, directGot)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						got := buf.String()
						if tc.wantExact != "" && got != tc.wantExact {
							t.Fatalf("stream(step=%d) = %q, want %q", step, got, tc.wantExact)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, got)
							}
						}
						for _, keep := range tc.wantKeep {
							if !strings.Contains(got, keep) {
								t.Fatalf("stream(step=%d) missing %q in %q", step, keep, got)
							}
						}
					}
				})
			}
		})
	})

	t.Run("s22_review_followups", func(t *testing.T) {
		t.Parallel()
		paritySteps := []int{0, 1, 7, 64, 4096}
		writeChunks := writeDiagBoundaryChunks

		t.Run("item1_escaped_secret_embedded_json_secret_keys_stay_masked", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				payload   string
				forbidden []string
				wantKeep  []string
			}{
				{
					name:      "embedded_one_field_access_token_json",
					payload:   "{\"log\":\"{\\\"client_secret\\\":\\\"OUTER_1\n{\"access_token\":\"INNER_SECRET\"}\nLEAK_AFTER_INNER\\\"}\"}\nvisible_after\n",
					forbidden: []string{"OUTER_1", "INNER_SECRET", "LEAK_AFTER_INNER", "access_token"},
					wantKeep:  []string{"visible_after"},
				},
				{
					name:      "embedded_one_field_token_json",
					payload:   "{\"log\":\"{\\\"client_secret\\\":\\\"open\n{\"token\":\"v\"}\nLEAKED_AFTER_ONE_FIELD\\\"}\"}\nvisible_after\n",
					forbidden: []string{"\"token\"", "LEAKED_AFTER_ONE_FIELD"},
					wantKeep:  []string{"visible_after"},
				},
				{
					name:      "embedded_one_field_client_secret_under_private_key",
					payload:   "{\"log\":\"{\\\"private_key\\\":\\\"PK_OUTER_1\n{\"client_secret\":\"INNER_CS\"}\nPK_LINE_3_LEAK\\\"}\"}\nvisible_after\n",
					forbidden: []string{"PK_OUTER_1", "INNER_CS", "PK_LINE_3_LEAK", "client_secret"},
					wantKeep:  []string{"visible_after"},
				},
				{
					name:      "embedded_pretty_printed_private_key_field",
					payload:   "{\"log\":\"{\\\"client_secret\\\":\\\"OUTER_PRETTY\n  \"private_key\": \"SECRET_PK_VAL\",\nPRETTY_LINE_3_LEAK\\\"}\"}\nvisible_after\n",
					forbidden: []string{"OUTER_PRETTY", "SECRET_PK_VAL", "PRETTY_LINE_3_LEAK", "private_key"},
					wantKeep:  []string{"visible_after"},
				},
				{
					name:      "embedded_json_array_secret_key",
					payload:   "{\"log\":\"{\\\"client_secret\\\":\\\"OUTER_ARR\n[{\"access_token\":\"ARR_SECRET\"}]\nLEAK_AFTER_ARR\\\"}\"}\nvisible_after\n",
					forbidden: []string{"OUTER_ARR", "ARR_SECRET", "LEAK_AFTER_ARR", "access_token"},
					wantKeep:  []string{"visible_after"},
				},
				{
					name:      "positive_control_genuine_outer_close_before_comma_secret_sibling",
					payload:   "{\"log\":\"{\\\"client_secret\\\":\\\"OUTER_VAL\nsecret_tail\",\"access_token\":\"NEXT_SECRET\"}\nvisible_after\n",
					forbidden: []string{"OUTER_VAL", "secret_tail", "NEXT_SECRET"},
					wantKeep:  []string{"visible_after"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, keep := range tc.wantKeep {
						if !strings.Contains(directGot, keep) {
							t.Fatalf("direct missing %q in %q", keep, directGot)
						}
					}
					for _, step := range []int{0, 1, 7, 64} {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, got)
							}
						}
						for _, keep := range tc.wantKeep {
							if !strings.Contains(got, keep) {
								t.Fatalf("stream(step=%d) missing %q in %q", step, keep, got)
							}
						}
					}
				})
			}
		})

		t.Run("item2_logfmt_harmless_quoted_prefix_and_relative_path_siblings", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				payload   string
				wantExact string
				forbidden []string
				wantKeep  []string
			}{
				{
					name:      "logfmt_ts_unquoted_level_quoted_before_msg",
					payload:   "ts=2026-11-26T09:00:00Z level=\"error\" msg=\"credentials: open some_file: permission denied\" component=exporter\n",
					wantExact: "ts=2026-11-26T09:00:00Z level=\"error\" msg=\"credentials: open [REDACTED]: permission denied\" component=exporter",
					forbidden: []string{"some_file"},
					wantKeep:  []string{"level=\"error\"", "permission denied", "component=exporter"},
				},
				{
					name:      "logfmt_ts_quoted_level_quoted_before_msg",
					payload:   "ts=\"2026-11-26T09:00:00Z\" level=\"error\" msg=\"credentials: open some_file: permission denied\" component=exporter\n",
					wantExact: "ts=\"2026-11-26T09:00:00Z\" level=\"error\" msg=\"credentials: open [REDACTED]: permission denied\" component=exporter",
					forbidden: []string{"some_file"},
					wantKeep:  []string{"ts=\"2026-11-26T09:00:00Z\"", "level=\"error\"", "component=exporter"},
				},
				{
					name:      "logfmt_caller_quoted_before_msg",
					payload:   "caller=\"exporter.go:42\" msg=\"credentials: open some_file: permission denied\" component=exporter\n",
					wantExact: "caller=\"exporter.go:42\" msg=\"credentials: open [REDACTED]: permission denied\" component=exporter",
					forbidden: []string{"some_file"},
					wantKeep:  []string{"caller=\"exporter.go:42\"", "component=exporter"},
				},
				{
					name:      "logfmt_unquoted_component_relative_path_redacted",
					payload:   "msg=\"credentials: open some_file: permission denied\" component=secret_dir/sa.json\n",
					forbidden: []string{"some_file", "secret_dir", "sa.json"},
				},
				{
					name:      "logfmt_unquoted_extra_relative_creds_json_redacted",
					payload:   "msg=\"credentials: open some_file: permission denied\" extra=secret_dir/creds.json component=exporter\n",
					forbidden: []string{"some_file", "secret_dir", "creds.json"},
				},
				{
					name:      "logfmt_unquoted_target_relative_creds_redacted",
					payload:   "msg=\"credentials: open some_file: permission denied\" target=creds/prod-sa.json component=exporter\n",
					forbidden: []string{"some_file", "prod-sa.json"},
				},
				{
					name:      "logfmt_unquoted_disallowed_ext_redacted",
					payload:   "msg=\"credentials: open some_file: permission denied\" extra=creds.pem component=exporter\n",
					forbidden: []string{"some_file", "creds.pem"},
				},
				{
					name:      "logfmt_quoted_sibling_relative_path_after_op_redacted",
					payload:   "op=\"open some_file\" extra=\"secret_dir/creds.json\" tag=\"credentials\"\n",
					forbidden: []string{"some_file", "secret_dir", "creds.json"},
				},
				{
					name:      "logfmt_quoted_sibling_relative_path_after_msg_redacted",
					payload:   "msg=\"credentials: open some_file: permission denied\" extra=\"secret_dir/creds.json\" component=exporter\n",
					forbidden: []string{"some_file", "secret_dir", "creds.json"},
				},
				{
					name:      "logfmt_quoted_sibling_relative_path_before_op_still_redacts_op",
					payload:   "extra=\"secret_dir/creds.json\" op=\"open some_file\" tag=\"credentials\"\n",
					forbidden: []string{"some_file"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
					if tc.wantExact != "" && directGot != tc.wantExact {
						t.Fatalf("direct = %q, want %q", directGot, tc.wantExact)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, keep := range tc.wantKeep {
						if !strings.Contains(directGot, keep) {
							t.Fatalf("direct missing %q in %q", keep, directGot)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						got := buf.String()
						if tc.wantExact != "" && got != tc.wantExact {
							t.Fatalf("stream(step=%d) = %q, want %q", step, got, tc.wantExact)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, got)
							}
						}
						for _, keep := range tc.wantKeep {
							if !strings.Contains(got, keep) {
								t.Fatalf("stream(step=%d) missing %q in %q", step, keep, got)
							}
						}
					}
				})
			}
		})

		t.Run("item3_eviction_preserves_second_in_progress_multiline_secret", func(t *testing.T) {
			ml1 := "ml1_top_part\nml1_bot_part"
			creds2JSON := "{\n  \"type\": \"service_account\",\n  \"project_id\": \"secret-proj-s22-second\",\n  \"private_key_id\": \"kid-s22-second\"\n}"
			creds2 := bigqueryexporter.CredentialsConfig{JSON: configopaque.String(creds2JSON)}

			var prefix strings.Builder
			prefix.WriteString(ml1)
			prefix.WriteByte('\n')
			bearerLine := "Authorization: Bearer " + strings.Repeat("b", 1850) + "\n" // 1873 bytes
			for range 34 {
				prefix.WriteString(bearerLine)
			}
			// Cumulative so far: 26 + 34*1873 = 63708. Add 1793-byte Bearer line -> 65501.
			prefix.WriteString("Authorization: Bearer " + strings.Repeat("b", 1770) + "\n")
			// Add 35-byte open-quote line -> 65536, then "{\n" (2 bytes) -> 65538 (> 64 KiB) evicts ml1.
			prefix.WriteString("{\"client_secret\":\"open_before_c2\n")
			prefix.WriteString("{\n")
			rest := creds2JSON[2:] + "\nvisible_after_second\n"

			for _, step := range paritySteps {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(creds2, ml1)
				writeChunks(t, &buf, prefix.String(), step)
				mid := buf.String()
				if strings.Contains(mid, "ml1_top_part") || strings.Contains(mid, "ml1_bot_part") || strings.Contains(mid, "open_before_c2") {
					t.Fatalf("step=%d mid read leaked secret: %q", step, mid)
				}
				writeChunks(t, &buf, rest, step)
				got := buf.String()
				for _, bad := range []string{"ml1_top_part", "ml1_bot_part", "open_before_c2", "secret-proj-s22-second", "kid-s22-second"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d final read leaked %q", step, bad)
					}
				}
				if !strings.Contains(got, "visible_after_second") {
					t.Fatalf("step=%d final read missing visible_after_second", step)
				}
			}
		})

		t.Run("item4_delta_positive_near_64kb_fails_closed", func(t *testing.T) {
			shortML := "a1\nb2" // 5 bytes -> 10 bytes [REDACTED], delta = +5
			var pb strings.Builder
			pb.WriteString(shortML)
			pb.WriteByte('\n')                                        // retained += 6, raw += 6
			pb.WriteString("Authorization: Bearer 123456789012345\n") // retained += 33, raw += 38 (diff +5)
			padLine := strings.Repeat("p", 63) + "\n"                 // 64 bytes
			for range 1023 {                                          // 65472 bytes -> retained=65511, raw=65516
				pb.WriteString(padLine)
			}
			pb.WriteString(strings.Repeat("q", 14) + "\n") // 15 bytes -> retained=65526, raw=65531
			pb.WriteString(strings.Repeat("r", 9) + "\n")  // 10 bytes -> retained=65536, raw=65541 (>65536!)
			payload := pb.String()

			for _, step := range paritySteps {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, shortML)
				writeChunks(t, &buf, payload, step)
				got := buf.String()
				if len(got) > collectorMaxDiagBytes+len("\n[diagnostics truncated]") {
					t.Fatalf("step=%d exceeded bounded size: len=%d", step, len(got))
				}
				if strings.Contains(got, "a1\nb2") || strings.Contains(got, "a1") || strings.Contains(got, "b2") {
					t.Fatalf("step=%d leaked short multiline secret near 64 KiB cap", step)
				}
				if !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("step=%d missing [REDACTED] marker", step)
				}
			}
		})

		t.Run("item5_bare_credentials_root_not_allowlisted", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				payload   string
				wantExact string
				forbidden []string
			}{
				{
					name:      "lowercase_credentials_prod_east",
					payload:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field credentials.prod_east of type string\n",
					wantExact: "reading credentials file: [REDACTED]",
					forbidden: []string{"credentials.prod_east", "prod_east"},
				},
				{
					name:      "uppercase_credentials_fixture_marker",
					payload:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field Credentials.fixture_marker of type string\n",
					wantExact: "reading credentials file: [REDACTED]",
					forbidden: []string{"Credentials.fixture_marker", "fixture_marker"},
				},
				{
					name:      "positive_control_credentials_config_private_key_id",
					payload:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field CredentialsConfig.private_key_id of type string\n",
					wantExact: "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field CredentialsConfig.private_key_id of type string",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
					if directGot != tc.wantExact {
						t.Fatalf("direct = %q, want %q", directGot, tc.wantExact)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q", bad)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						if got := buf.String(); got != tc.wantExact {
							t.Fatalf("stream(step=%d) = %q, want %q", step, got, tc.wantExact)
						}
					}
				})
			}
		})

		t.Run("item6_equal_length_cross_newline_replacement_rebuilds_meta", func(t *testing.T) {
			mlEqual := "x123\ny6789" // len=10 == len("[REDACTED]"), collapses across '\n'
			ml2 := "ml2_eq_top\nml2_eq_bot"
			var pb strings.Builder
			pb.WriteString(mlEqual)
			pb.WriteByte('\n')
			bearerLine := "Authorization: Bearer " + strings.Repeat("e", 1850) + "\n"
			for range 36 {
				pb.WriteString(bearerLine)
			}
			pb.WriteString(ml2)
			pb.WriteString("\nvisible_after_equal_len\n")
			payload := pb.String()

			directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, []string{mlEqual, ml2}, nil))
			for _, bad := range []string{"x123", "y6789", "ml2_eq_top", "ml2_eq_bot"} {
				if strings.Contains(directGot, bad) {
					t.Fatalf("direct leaked %q", bad)
				}
			}
			for _, step := range paritySteps {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlEqual, ml2)
				writeChunks(t, &buf, payload, step)
				if got := buf.String(); got != directGot {
					t.Fatalf("step=%d mismatch:\ngot=%q\nwant=%q", step, got, directGot)
				}
			}
		})

		t.Run("item7_amortized_eviction_redacted_lines", func(t *testing.T) {
			bigML := strings.Repeat("secret_line_chunk_", 160) + "\n" + strings.Repeat("tail_secret_chunk_", 160)
			var pb strings.Builder
			pb.WriteString("-----BEGIN PRIVATE KEY-----\n")
			pemBody := strings.Repeat("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A", 62) + "\n"
			for range 1200 {
				pb.WriteString(pemBody)
			}
			pb.WriteString("-----END PRIVATE KEY-----\n")
			pb.WriteString("visible_after_pem_flood\n")
			payload := pb.String()

			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, bigML)
			writeChunks(t, &buf, payload, 4096)
			got := buf.String()
			if strings.Contains(got, "MIIBIjAN") || !strings.Contains(got, "visible_after_pem_flood") {
				t.Fatalf("unexpected PEM flood output: %q", got)
			}
		})
	})

	t.Run("s23_review_followups", func(t *testing.T) {
		t.Parallel()
		paritySteps := []int{0, 1, 7, 4096}
		writeChunks := writeDiagBoundaryChunks

		t.Run("item1_eviction_scan_target_and_safe_bytes_boundary", func(t *testing.T) {
			t.Run("credentials_config_json_only_pem_boundary_all_chunks", func(t *testing.T) {
				credsJSON := "{\n  \"project_id\": \"LEAKED_PROJ_ID_S23_EVICT_BOUNDARY\",\n  \"type\": \"service_account\",\n  \"client_id\": \"1234567890\"\n}"
				creds := bigqueryexporter.CredentialsConfig{JSON: configopaque.String(credsJSON)}
				var pb strings.Builder
				pb.WriteString("-----BEGIN PRIVATE KEY-----\n")
				pb.WriteString(strings.Repeat("A", 4065) + "\n")
				pb.WriteString(strings.Repeat("B", 4925) + "-----END PRIVATE KEY-----{\n")
				pb.WriteString(credsJSON[2:] + "\n")
				padLine := strings.Repeat("P", 999) + "\n"
				for range 58 {
					pb.WriteString(padLine)
				}
				pb.WriteString("visible_after_creds_json_pem\n")
				payload := pb.String()

				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(creds)
					writeChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"LEAKED_PROJ_ID_S23_EVICT_BOUNDARY", "1234567890", "MIIBI"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_after_creds_json_pem") {
						t.Fatalf("step=%d missing visible_after_creds_json_pem", step)
					}
				}
			})

			t.Run("credentials_config_json_only_masked_4952b_line_all_chunks", func(t *testing.T) {
				credsJSON := "{\n  \"type\": \"service_account\",\n  \"project_id\": \"LEAKED_PROJ_ID_S23_MASKED_BOUNDARY\",\n  \"client_id\": \"1234567890\"\n}"
				creds := bigqueryexporter.CredentialsConfig{JSON: configopaque.String(credsJSON)}
				var pb strings.Builder
				pb.WriteString("{\"client_secret\":\"open\n")
				pb.WriteString(strings.Repeat("A", 4065) + "\n")
				pb.WriteString("Authorization: Bearer " + strings.Repeat("B", 4928) + "{\n")
				pb.WriteString("  \"type\": \"service_account\",\n")
				pb.WriteString("  \"project_id\": \"LEAKED_PROJ_ID_S23_MASKED_BOUNDARY\",\n")
				pb.WriteString("  \"client_id\": \"1234567890\"\n}\n")
				padLine := strings.Repeat("P", 999) + "\n"
				for range 58 {
					pb.WriteString(padLine)
				}
				pb.WriteString("visible_after_creds_json_masked\n")
				payload := pb.String()

				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(creds)
					writeChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"LEAKED_PROJ_ID_S23_MASKED_BOUNDARY", "1234567890", strings.Repeat("B", 20)} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q", step, bad)
						}
					}
					if !strings.Contains(got, "visible_after_creds_json_masked") {
						t.Fatalf("step=%d missing visible_after_creds_json_masked", step)
					}
				}
			})

			t.Run("zero_pem_bearer_5000b_line_all_chunks", func(t *testing.T) {
				mlSecret := strings.Repeat("Z", 80) + "\nSECOND_LINE_LEAK_NO_PEM"
				var pb strings.Builder
				pb.WriteString(strings.Repeat("P", 4080) + "\n")
				pb.WriteString("Authorization: Bearer " + strings.Repeat("Q", 4897) + strings.Repeat("Z", 80) + "\n")
				pb.WriteString("SECOND_LINE_LEAK_NO_PEM\n")
				padLine := strings.Repeat("R", 999) + "\n"
				for range 58 {
					pb.WriteString(padLine)
				}
				pb.WriteString("visible_after_zero_pem\n")
				payload := pb.String()

				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
					writeChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "SECOND_LINE_LEAK_NO_PEM") || strings.Contains(got, strings.Repeat("Z", 20)) || strings.Contains(got, strings.Repeat("Q", 20)) {
						t.Fatalf("step=%d leaked secret in zero-PEM 5000B Bearer stream", step)
					}
					if !strings.Contains(got, "visible_after_zero_pem") {
						t.Fatalf("step=%d missing visible_after_zero_pem", step)
					}
				}
			})

			t.Run("straddling_evict_safe_bytes_4100_plus_100", func(t *testing.T) {
				mlStraddle := "PART1_SECRET\nPART2_SECRET"
				var pb strings.Builder
				pb.WriteString(strings.Repeat("A", 4099) + "\n")                                      // 4100B
				pb.WriteString("Authorization: Bearer " + strings.Repeat("B", 65) + "PART1_SECRET\n") // 22+65+13 = 100B
				pb.WriteString("PART2_SECRET\n")                                                      // unmasked without multiline match
				bearerPad := "Authorization: Bearer " + strings.Repeat("C", 1850) + "\n"
				for range 36 {
					pb.WriteString(bearerPad)
				}
				pb.WriteString("visible_after_straddle\n")
				payload := pb.String()

				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlStraddle)
					writeChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "PART1_SECRET") || strings.Contains(got, "PART2_SECRET") {
						t.Fatalf("step=%d leaked straddled multiline secret", step)
					}
					if !strings.Contains(got, "visible_after_straddle") {
						t.Fatalf("step=%d missing visible_after_straddle", step)
					}
				}
			})

			t.Run("large_head_line_4500b_ending_with_part1_secret", func(t *testing.T) {
				mlHead := "PART1_SECRET\nPART2_SECRET"
				var pb strings.Builder
				pb.WriteString("Authorization: Bearer " + strings.Repeat("D", 4465) + "PART1_SECRET\n") // 22+4465+13 = 4500B
				pb.WriteString("PART2_SECRET\n")
				padLine := strings.Repeat("E", 999) + "\n"
				for range 63 {
					pb.WriteString(padLine)
				}
				pb.WriteString("visible_after_large_head\n")
				payload := pb.String()

				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlHead)
					writeChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "PART1_SECRET") || strings.Contains(got, "PART2_SECRET") {
						t.Fatalf("step=%d leaked multiline secret starting at tail of 4500B head line", step)
					}
					if !strings.Contains(got, "visible_after_large_head") {
						t.Fatalf("step=%d missing visible_after_large_head", step)
					}
				}
			})
		})

		t.Run("item2_logfmt_disallowed_credential_extensions_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				payload   string
				wantExact string
				forbidden []string
			}{
				{
					name:      "unquoted_prod_creds",
					payload:   "msg=\"credentials: open some_file: permission denied\" extra=prod.creds component=exporter\n",
					forbidden: []string{"some_file", "prod.creds"},
				},
				{
					name:      "unquoted_prod_cred",
					payload:   "msg=\"credentials: open some_file: permission denied\" extra=prod.cred component=exporter\n",
					forbidden: []string{"some_file", "prod.cred"},
				},
				{
					name:      "unquoted_prod_secret",
					payload:   "msg=\"credentials: open some_file: permission denied\" extra=prod.secret component=exporter\n",
					forbidden: []string{"some_file", "prod.secret"},
				},
				{
					name:      "quoted_prod_secret",
					payload:   "msg=\"credentials: open some_file: permission denied\" extra=\"prod.secret\" component=exporter\n",
					forbidden: []string{"some_file", "prod.secret"},
				},
				{
					name:      "unquoted_sa_yaml",
					payload:   "msg=\"credentials: open some_file: permission denied\" extra=sa.yaml component=exporter\n",
					forbidden: []string{"some_file", "sa.yaml"},
				},
				{
					name:      "unquoted_sa_yml",
					payload:   "msg=\"credentials: open some_file: permission denied\" extra=sa.yml component=exporter\n",
					forbidden: []string{"some_file", "sa.yml"},
				},
				{
					name:      "unquoted_sa_env",
					payload:   "msg=\"credentials: open some_file: permission denied\" extra=sa.env component=exporter\n",
					forbidden: []string{"some_file", "sa.env"},
				},
				{
					name:      "positive_control_caller_go_and_logger_preserved",
					payload:   "caller=\"exporter.go:42\" msg=\"credentials: open some_file: permission denied\" logger=\"collector.exporter\"\n",
					wantExact: "caller=\"exporter.go:42\" msg=\"credentials: open [REDACTED]: permission denied\" logger=\"collector.exporter\"",
					forbidden: []string{"some_file"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
					if tc.wantExact != "" && directGot != tc.wantExact {
						t.Fatalf("direct = %q, want %q", directGot, tc.wantExact)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						got := buf.String()
						if tc.wantExact != "" && got != tc.wantExact {
							t.Fatalf("stream(step=%d) = %q, want %q", step, got, tc.wantExact)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, got)
							}
						}
					}
				})
			}
		})

		t.Run("item3_and_item6_barrier_at_subend_and_exporter_id_prefix", func(t *testing.T) {
			ml1 := "ml_b_top\nml_b_bot"
			var pb strings.Builder
			pb.WriteString(ml1 + "\n")
			pb.WriteString("{\"client_secret\":\"open_at_subend\n\"}\n")
			bearerLine := "Authorization: Bearer " + strings.Repeat("m", 1850) + "\n"
			for range 36 {
				pb.WriteString(bearerLine)
			}
			pb.WriteString("ml_after_subend\nvisible_barrier_subend\n")
			payloadBarrier := pb.String()

			directBarrier := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payloadBarrier, []string{ml1}, nil))
			for _, step := range paritySteps {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1)
				writeChunks(t, &buf, payloadBarrier, step)
				if got := buf.String(); got != directBarrier {
					t.Fatalf("step=%d barrier subEnd mismatch:\ngot=%q\nwant=%q", step, got, directBarrier)
				}
			}

			// Verify exporter ID redaction placeholder triggers multilineHasRedactedMarker amortization check.
			expID := "exporter-s23-redacted-id"
			mlWithRedactedPrefix := "sec prefix " + interpolatedExporterPlaceholder + " part1\nsec_part2_secret"
			var expBuf strings.Builder
			expBuf.WriteString("sec prefix " + expID + " part1\n")
			expBuf.WriteString("sec_part2_secret\n")
			for range 36 {
				expBuf.WriteString(bearerLine)
			}
			expBuf.WriteString("visible_after_exporter_ml\n")
			for _, step := range paritySteps {
				var buf BoundedDiagBuffer
				buf.SetExporterIDRedaction(expID)
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlWithRedactedPrefix)
				writeChunks(t, &buf, expBuf.String(), step)
				got := buf.String()
				if strings.Contains(got, expID) || strings.Contains(got, "sec_part2_secret") {
					t.Fatalf("step=%d leaked exporter multiline secret", step)
				}
				if !strings.Contains(got, "visible_after_exporter_ml") {
					t.Fatalf("step=%d missing visible_after_exporter_ml", step)
				}
			}
		})
	})

	t.Run("s25_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("quote_escape_scanners_edge_equivalence", func(t *testing.T) {
			pad18 := strings.Repeat("a", 18)
			for _, tc := range []struct {
				name       string
				in         string
				wantJSON   int
				wantScan   int
				wantLine   int
				wantNoStop int
			}{
				{
					name:       "spaced_escapes_unclosed",
					in:         strings.Repeat(pad18+`\\`, 128),
					wantJSON:   -1,
					wantScan:   20 * 128,
					wantLine:   -1,
					wantNoStop: -1,
				},
				{
					name:       "spaced_escapes_then_escaped_quote",
					in:         pad18 + `\\` + pad18 + `\"tail`,
					wantJSON:   38,
					wantScan:   44,
					wantLine:   -1,
					wantNoStop: -1,
				},
				{
					name:       "spaced_escapes_then_escaped_and_bare_quote",
					in:         pad18 + `\\` + pad18 + `\"` + pad18 + `"tail`,
					wantJSON:   38,
					wantScan:   58,
					wantLine:   58,
					wantNoStop: 58,
				},
				{
					name:       "spaced_escapes_then_bare_quote",
					in:         pad18 + `\\` + pad18 + `"tail`,
					wantJSON:   -1,
					wantScan:   38,
					wantLine:   38,
					wantNoStop: 38,
				},
				{
					name:       "spaced_escapes_then_newline_then_quote",
					in:         pad18 + `\\` + pad18 + "\n" + pad18 + `"tail`,
					wantJSON:   -1,
					wantScan:   38,
					wantLine:   -1,
					wantNoStop: 57,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if got := findClosingJSONEscapedQuote(tc.in); got != tc.wantJSON {
						t.Fatalf("findClosingJSONEscapedQuote = %d, want %d", got, tc.wantJSON)
					}
					if got := scanUnescapedQuoteOrEOL(tc.in); got != tc.wantScan {
						t.Fatalf("scanUnescapedQuoteOrEOL = %d, want %d", got, tc.wantScan)
					}
					if got := findClosingDoubleQuoteWithLineLimit(tc.in, true); got != tc.wantLine {
						t.Fatalf("findClosingDoubleQuoteWithLineLimit(true) = %d, want %d", got, tc.wantLine)
					}
					if got := findClosingDoubleQuoteWithLineLimit(tc.in, false); got != tc.wantNoStop {
						t.Fatalf("findClosingDoubleQuoteWithLineLimit(false) = %d, want %d", got, tc.wantNoStop)
					}
				})
			}
		})

		t.Run("overlong_tracker_open_escapes_and_non_skippable_runs", func(t *testing.T) {
			opener := []byte(`{"client_secret":"{\"access_token\":\"`)
			var tr overlongQuotedSecretTracker
			tr.feed(opener)
			if !tr.plainOpen || !tr.escapedOpen {
				t.Fatalf("expected both plainOpen and escapedOpen after opener, got plain=%v escaped=%v", tr.plainOpen, tr.escapedOpen)
			}
			// Feed repeated \a / \aa escapes (no quotes), then close both quotes cleanly.
			tr.feed([]byte(strings.Repeat(`\a`, 4000) + strings.Repeat(`\aa`, 4000)))
			if !tr.plainOpen || !tr.escapedOpen {
				t.Fatalf("expected both quotes to remain open after \\a runs, got plain=%v escaped=%v", tr.plainOpen, tr.escapedOpen)
			}
			// Re-verify mixed whitespace, non-skippable mid-length runs, and skippable runs close and reopen identically.
			tr.feed([]byte("  " + strings.Repeat("a", 200) + "x" + strings.Repeat("b", 200) + "   " + strings.Repeat("a", 400) + "x" + strings.Repeat("a", 600) + `\"` + `"`))
			if tr.plainOpen || tr.escapedOpen {
				t.Fatalf("expected both quotes closed at tail, got plain=%v escaped=%v", tr.plainOpen, tr.escapedOpen)
			}
			// Also exercise nonSkipUntil / repeatedByteRunLen with only plainOpen, only escapedOpen, and both closed.
			tr.feed([]byte("  " + strings.Repeat("c", 200) + "x" + strings.Repeat("d", 600)))
			if tr.plainOpen || tr.escapedOpen {
				t.Fatalf("expected both closed after closed-state mixed runs, got plain=%v escaped=%v", tr.plainOpen, tr.escapedOpen)
			}
			tr.feed([]byte(`"refresh_token":"still_secret`))
			if !tr.plainOpen || tr.escapedOpen {
				t.Fatalf("expected plainOpen=true escapedOpen=false, got plain=%v escaped=%v", tr.plainOpen, tr.escapedOpen)
			}
			tr.feed([]byte("  " + strings.Repeat("e", 200) + "x" + strings.Repeat("f", 600) + `"`))
			if tr.plainOpen || tr.escapedOpen {
				t.Fatalf("expected plainOpen closed cleanly after single-open run, got plain=%v escaped=%v", tr.plainOpen, tr.escapedOpen)
			}
			tr.feed([]byte(`\"access_token\":\"esc_only_open`))
			if tr.plainOpen || !tr.escapedOpen {
				t.Fatalf("expected plainOpen=false escapedOpen=true, got plain=%v escaped=%v", tr.plainOpen, tr.escapedOpen)
			}
			tr.feed([]byte("  " + strings.Repeat("g", 200) + "x" + strings.Repeat("h", 600) + `\"`))
			if tr.plainOpen || tr.escapedOpen {
				t.Fatalf("expected escapedOpen closed cleanly after escaped-only run, got plain=%v escaped=%v", tr.plainOpen, tr.escapedOpen)
			}
		})
	})

}
