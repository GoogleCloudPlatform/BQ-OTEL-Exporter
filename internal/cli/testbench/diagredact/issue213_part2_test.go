// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"encoding/json"
	"strings"
	"testing"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func TestCollectorIssue213FollowUpsPart2(t *testing.T) {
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

	_ = assertExactParity

	t.Run("round14_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("blocking1_sensitive_route_base64_padded_tokens", func(t *testing.T) {
			b64Core := "c2FtcGxlLXJlc2V0LWtleQ"
			assertExactParity(
				t,
				"sensitive_route_tokens_with_terminal_base64_and_percent_encoded_padding_masked_while_path_kv_preserved",
				`level=warn authorization=denied response=403 uri="/accounts/password-reset/`+b64Core+`==" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/`+b64Core+`%3D%3D" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/c2FtcGxl%2Fc2VjcmV0%2Ba2V5%3D%3D" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/c2FtcGxl%2Fc2VjcmV0%2Ba2V5==" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/qrstuvwxyzabcdefghijkl==" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/qrstuvwxyzabcdef==" component=bq`+"\n"+
					`level=info status=200 uri="/v1/cb/d0rz23-657af33d83ec47ac25d1c3a2bcc5e968=" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/password-reset/callbackUrl=" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/`+b64Core+`%3d%3d?next=/login" component=bq`+"\n"+
					`level=warn uri="/accounts/reset/MQ/`+b64Core+`==/" component=bq`+"\n"+
					`level=warn uri="https://app.example.com/verify/`+b64Core+`==#done" component=bq`+"\n"+
					`{"uri":"/accounts/password-reset/`+b64Core+`=="}`+"\n"+
					`{"uri":"/accounts/password-reset/`+b64Core+`%3D%3D"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/accounts/password-reset/`+b64Core+`==\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/accounts/password-reset/`+b64Core+`%3D%3D\" component=bq"}`+"\n"+
					`level=info uri="/accounts/password-reset/step=1" component=bq`+"\n"+
					`level=info uri="/users/id=123" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="/v1/cb/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/password-reset/callbackUrl=" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]?next=/login" component=bq`+"\n"+
					`level=warn uri="/accounts/reset/MQ/[REDACTED]/" component=bq`+"\n"+
					`level=warn uri="https://app.example.com/verify/[REDACTED]#done" component=bq`+"\n"+
					`{"uri":"/accounts/password-reset/[REDACTED]"}`+"\n"+
					`{"uri":"/accounts/password-reset/[REDACTED]"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/accounts/password-reset/[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/accounts/password-reset/[REDACTED]\" component=bq"}`+"\n"+
					`level=info uri="/accounts/password-reset/step=1" component=bq`+"\n"+
					`level=info uri="/users/id=123" component=bq`,
			)
		})

		t.Run("blocking2_pin_success_and_pin_hash_mismatch_veto_numeric_tokens", func(t *testing.T) {
			assertExactParity(
				t,
				"explicit_pin_success_and_hash_mismatch_override_rate_limit_while_pin_count_and_rate_limit_preserved",
				"level=info event=pin_success rate_limit_remaining=4 tokens=648251\n"+
					"level=info event=pin_ok rate_limit_remaining=4 tokens=648251\n"+
					"level=info event=pin_valid rate_limit_remaining=4 tokens=648251\n"+
					"level=info event=pin_verified rate_limit_remaining=4 tokens=648251\n"+
					"level=info event=pin_accepted rate_limit_remaining=4 tokens=648251\n"+
					"level=info event=pin_passed rate_limit_remaining=4 tokens=648251\n"+
					"level=info event=pin_matched rate_limit_remaining=4 tokens=648251\n"+
					"level=info event=pin_hash_mismatch rate_limit_remaining=4 tokens=648251\n"+
					"level=info event=pin_revoked rate_limit_remaining=4 tokens=648251\n"+
					"level=info event=pin_step_up rate_limit_remaining=4 tokens=648251\n"+
					"level=info event=pin_used rate_limit_remaining=4 tokens=648251\n"+
					`level=warn msg="PIN hash mismatch" rate_limit_remaining=4 tokens=648251`+"\n"+
					`level=warn msg="PIN digest mismatch" rate_limit_remaining=4 tokens=648251`+"\n"+
					`level=info msg="PIN verification succeeded" rate_limit_remaining=4 tokens=648251`+"\n"+
					`level=info msg="PIN validation passed" rate_limit_remaining=4 tokens=648251`+"\n"+
					`{"level":"info","event":"pin_success","rate_limit_remaining":4,"msg":"tokens=648251"}`+"\n"+
					"level=info pin_count=4 usage.tokens=10 rate_limit_remaining=4 tokens=42\n"+
					"level=info status=ok pin_count=4 usage.tokens=10 rate_limit_remaining=4 tokens=42\n"+
					"level=info cpu_pin=1 usage.tokens=10 rate_limit_remaining=4 tokens=42\n"+
					`level=info msg="content hash mismatch" event=prompt_usage rate_limit_remaining=4 tokens=1500`+"\n"+
					"level=info event=rate_limit token_bucket=10 rate_limit_remaining=4 tokens=42\n"+
					"level=info event=prompt_usage pin_count=4 tokens=1500\n",
				"level=info event=pin_success rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=pin_ok rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=pin_valid rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=pin_verified rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=pin_accepted rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=pin_passed rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=pin_matched rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=pin_hash_mismatch rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=pin_revoked rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=pin_step_up rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=pin_used rate_limit_remaining=4 tokens=[REDACTED]\n"+
					`level=warn msg="PIN hash mismatch" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=warn msg="PIN digest mismatch" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="PIN verification succeeded" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="PIN validation passed" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`{"level":"info","event":"pin_success","rate_limit_remaining":4,"msg":"tokens=[REDACTED]"}`+"\n"+
					"level=info pin_count=4 usage.tokens=10 rate_limit_remaining=4 tokens=42\n"+
					"level=info status=ok pin_count=4 usage.tokens=10 rate_limit_remaining=4 tokens=42\n"+
					"level=info cpu_pin=1 usage.tokens=10 rate_limit_remaining=4 tokens=42\n"+
					`level=info msg="content hash mismatch" event=prompt_usage rate_limit_remaining=4 tokens=1500`+"\n"+
					"level=info event=rate_limit token_bucket=10 rate_limit_remaining=4 tokens=42\n"+
					"level=info event=prompt_usage pin_count=4 tokens=1500",
			)
		})

		t.Run("smaller1_authorization_denied_for_post_path_preserved", func(t *testing.T) {
			skTrailing := strings.Join([]string{"sk", "live", "secret123456"}, "_")
			assertExactParity(
				t,
				"authorization_diagnostic_prose_with_rest_path_preserved_while_real_credentials_redacted",
				"Authorization: denied for POST /v1/traces\n"+
					"Authorization: refused for GET /api/v1/logs\n"+
					"Authorization: failed for POST /v1/metrics\n"+
					"Authorization: Bearer denied\n"+
					"Authorization: denied-token-abc123456789\n"+
					"Authorization: denied for POST /v1/traces "+skTrailing+"\n",
				"Authorization: denied for POST /v1/traces\n"+
					"Authorization: refused for GET /api/v1/logs\n"+
					"Authorization: failed for POST /v1/metrics\n"+
					"Authorization: Bearer [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]",
			)
		})

		t.Run("smaller2_query_range_start_end_timestamps_preserved", func(t *testing.T) {
			skTok := strings.Join([]string{"sk", "live", "9988776655"}, "_")
			jwtTok := strings.Join([]string{"eyJhbGciOiJFUzI1NiJ9", "eyJzdWIiOiJ1c2VyIn0", "sig"}, ".")
			assertExactParity(
				t,
				"query_range_epoch_fractional_and_rfc3339_timestamps_preserved_while_secret_params_and_tokens_masked",
				`level=info uri="/api/v1/query_range?query=up&start=1700000000&end=1700003600&step=60" component=bq`+"\n"+
					`level=info uri="/api/v1/query_range?query=up&start=1700000000000000&end=1700003600000000&step=60" component=bq`+"\n"+
					`level=info uri="/api/v1/query_range?query=up&start=1700000000.123&end=1700003600.456&step=60" component=bq`+"\n"+
					`level=info uri="/api/v1/query_range?query=up&start=2026-12-05T12:00:00.000Z&end=2026-12-05T13:00:00.000Z&step=60" component=bq`+"\n"+
					`level=info uri="/api/v1/query_range?query=up&from=2026-12-05T12%3A00%3A00%2B00%3A00&to=2026-12-05T13%3A00%3A00Z" component=bq`+"\n"+
					`level=warn uri="/api/v1/query_range?start=`+skTok+`&end=`+jwtTok+`&token=SecretTok99" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/api/v1/sync?since=AbCdEfGhIjKlMnOpQrStUvWx123456" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/api/v1/events?from=657af33d83ec47ac25d1c3a2bcc5e968" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/api/v1/transfer?to=AbCdEfGhIjKlMnOpQrStUvWx123456" component=bq`+"\n",
				`level=info uri="/api/v1/query_range?query=up&start=1700000000&end=1700003600&step=60" component=bq`+"\n"+
					`level=info uri="/api/v1/query_range?query=up&start=1700000000000000&end=1700003600000000&step=60" component=bq`+"\n"+
					`level=info uri="/api/v1/query_range?query=up&start=1700000000.123&end=1700003600.456&step=60" component=bq`+"\n"+
					`level=info uri="/api/v1/query_range?query=up&start=2026-12-05T12:00:00.000Z&end=2026-12-05T13:00:00.000Z&step=60" component=bq`+"\n"+
					`level=info uri="/api/v1/query_range?query=up&from=2026-12-05T12%3A00%3A00%2B00%3A00&to=2026-12-05T13%3A00%3A00Z" component=bq`+"\n"+
					`level=warn uri="/api/v1/query_range?start=[REDACTED]&end=[REDACTED]&token=[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/api/v1/sync?since=[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/api/v1/events?from=[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/api/v1/transfer?to=[REDACTED]" component=bq`,
			)
		})

		t.Run("smaller3_hooks_host_static_webhook_status_route_preserved", func(t *testing.T) {
			slackHost := strings.Join([]string{"hooks", "slack", "com"}, ".")
			slackPath := strings.Join([]string{"", "services", "T00000000", "B00000000", strings.Repeat("X", 24)}, "/")
			discordHost := strings.Join([]string{"discord", "com"}, ".")
			discordPath := strings.Join([]string{"", "api", "webhooks", "123456789012345678", "AbCdEfGhIjKlMnOpQrStUvWxYz"}, "/")
			assertExactParity(
				t,
				"hooks_host_static_webhook_routes_preserved_while_real_webhook_tokens_masked",
				`level=info uri="https://hooks.example.invalid/api/webhooks/status" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/api/webhooks/status/" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/api/webhooks/health" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/webhooks/metrics" component=bq`+"\n"+
					`level=warn uri="https://hooks.example.invalid/api/webhooks/AbCdEfGh12345678" component=bq`+"\n"+
					`level=warn uri="https://hooks.example.invalid/api/webhooks/1234567890/AbCdEfGh12345678" component=bq`+"\n"+
					`level=warn uri="https://hooks.example.invalid/api/webhooks/status/AbCdEfGh12345678" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/api/webhooks/AbCdEfGhIjKlMnOpQrStUvWx1234/status" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/api/webhooks/AbCdEfGhIjKlMnOpQrStUvWx1234/test" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://`+strings.Join([]string{"hooks", "zapier", "com"}, ".")+`/hooks/catch/1234567/test" component=bq`+"\n"+
					`level=warn uri="https://`+slackHost+slackPath+`" component=bq`+"\n"+
					`level=warn uri="https://`+discordHost+discordPath+`" component=bq`+"\n",
				`level=info uri="https://hooks.example.invalid/api/webhooks/status" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/api/webhooks/status/" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/api/webhooks/health" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/webhooks/metrics" component=bq`+"\n"+
					`level=warn uri="https://hooks.example.invalid/api/webhooks/[REDACTED]" component=bq`+"\n"+
					`level=warn uri="https://hooks.example.invalid/api/webhooks/[REDACTED]" component=bq`+"\n"+
					`level=warn uri="https://hooks.example.invalid/api/webhooks/[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/api/webhooks/[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/api/webhooks/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://`+strings.Join([]string{"hooks", "zapier", "com"}, ".")+`/hooks/catch/[REDACTED]" component=bq`+"\n"+
					`level=warn uri="https://`+slackHost+`/services/[REDACTED]" component=bq`+"\n"+
					`level=warn uri="https://`+discordHost+`/api/webhooks/[REDACTED]" component=bq`,
			)
		})

		t.Run("smaller4_scheme_relative_uri_password_redacted_while_comments_preserved", func(t *testing.T) {
			assertExactParity(
				t,
				"scheme_relative_uri_passwords_masked_while_slash_comments_preserved",
				"//user:pass@host/\n"+
					"//user:pass@host:5432/db\n"+
					`url="//user:pass@host/path"`+"\n"+
					"target=//user:pass@host/?a=1\n"+
					"//alice:p%40ss@example.com/v1\n"+
					"<//user:pass@host/>\n"+
					`{"uri":"\/\/user:pass@host\/path"}`+"\n"+
					`{"msg":"level=warn url=\"//user:pass@host/path\" component=bq"}`+"\n"+
					"// contact: alice@example.com\n"+
					"// author: bob@corp.com\n"+
					"// http: see foo@bar.com\n"+
					"//author:bob@corp.com\n"+
					`level=info msg="//author:bob@corp.com" component=bq`+"\n"+
					`{"msg":"//author:bob@corp.com"}`+"\n"+
					"//alice@example.com/v1\n",
				"//user:[REDACTED]@host/\n"+
					"//user:[REDACTED]@host:5432/db\n"+
					`url="//user:[REDACTED]@host/path"`+"\n"+
					"target=//user:[REDACTED]@host/?a=1\n"+
					"//alice:[REDACTED]@example.com/v1\n"+
					"<//user:[REDACTED]@host/>\n"+
					`{"uri":"\/\/user:[REDACTED]@host\/path"}`+"\n"+
					`{"msg":"level=warn url=\"//user:[REDACTED]@host/path\" component=bq"}`+"\n"+
					"// contact: alice@example.com\n"+
					"// author: bob@corp.com\n"+
					"// http: see foo@bar.com\n"+
					"//author:bob@corp.com\n"+
					`level=info msg="//author:bob@corp.com" component=bq`+"\n"+
					`{"msg":"//author:bob@corp.com"}`+"\n"+
					"//alice@example.com/v1",
			)
		})
	})

	t.Run("round15_review_regressions", func(t *testing.T) {
		t.Run("blocking1_jdbc_semicolon_properties_after_host_port", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"jdbc_sqlserver_db2_and_bare_semicolon_uri_passwords_redacted_while_non_uri_semicolon_preserved",
				`authorization=denied uri="jdbc:sqlserver://db.example.invalid:1433;user=reader;password=sample-only"`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid;databaseName=app;password=secret99;trustStorePassword=tspw1;keyStorePassword=kspw2;accessToken=at1234" component=bq`+"\n"+
					`level=warn uri="jdbc:jtds:sqlserver://db.example.invalid:1433;user=reader;password=jtdsPass99" component=bq`+"\n"+
					`level=warn uri="jdbc:db2://host:50000/db:user=u;password=db2Pass99;" component=bq`+"\n"+
					`level=warn uri="jdbc:db2://host:50000/db:password=db2PassFirst;user=u;" component=bq`+"\n"+
					`level=warn uri="jdbc:informix-sqli://host:1526/db:informixserver=s;user=u;password=ifxPass99" component=bq`+"\n"+
					`level=warn uri=sqlserver://db.example.invalid:1433;user=reader;password=bareSqlPass component=bq`+"\n"+
					`{"uri":"jdbc:sqlserver://db.example.invalid:1433;user=reader;password=jsonJdbcPass"}`+"\n"+
					`{"msg":"authorization=denied uri=\"jdbc:sqlserver://db.example.invalid:1433;user=reader;password=msgJdbcPass\""}`+"\n"+
					`{"msg":"level=warn uri=\"jdbc:db2://host:50000/db:password=msgDb2Pass;user=u;\" component=bq"}`+"\n"+
					`uri="jdbc:sqlserver://db.example.invalid;encrypt=true;password=abc@def"`+"\n"+
					`uri="jdbc:sqlserver://db.example.invalid:1433;password=abc@def;user=reader"`+"\n"+
					`uri="jdbc:sqlserver://dbhost:1433;password=abc@def;user=reader"`+"\n"+
					`uri="sqlserver://dbhost:1433;password=abc@def;user=reader"`+"\n"+
					`{"uri":"sqlserver://dbhost:1433;password=abc@def;user=reader"}`+"\n"+
					`uri="jdbc:sqlserver://[::1]:1433;password=abc@def;user=reader"`+"\n"+
					"postgres://alice:foo;password=bar@db.example.invalid/app\n"+
					`authorization=denied uri="jdbc:sqlserver://db.example.invalid:1433;user=reader;password=s@mple-only"`+"\n"+
					`authorization=denied uri="jdbc:sqlserver://myserver.database.windows.net:1433;user=alice@contoso.com;password=p@ssw0rd123;encrypt=true"`+"\n"+
					`{"msg":"uri=\"jdbc:sqlserver://db.example.invalid;encrypt=true;password=abc@def\""}`+"\n"+
					`{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433\\u003bpassword=abc@def\\u003buser=reader\""}`+"\n"+
					"ldap://cn=collector;ou=services:LdapPass10@ldap.test/dc=example\n"+
					`uri="ldap://cn=collector;ou=services;dc=example:LdapPass10@ldap.test/dc=example"`+"\n"+
					`level=info msg="https://example.com:443; status=200" component=bq`+"\n",
				`authorization=[REDACTED] uri="jdbc:sqlserver://db.example.invalid:1433;user=reader;password=[REDACTED]"`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid;databaseName=app;password=[REDACTED];trustStorePassword=[REDACTED];keyStorePassword=[REDACTED];accessToken=[REDACTED]" component=bq`+"\n"+
					`level=warn uri="jdbc:jtds:sqlserver://db.example.invalid:1433;user=reader;password=[REDACTED]" component=bq`+"\n"+
					`level=warn uri="jdbc:db2://host:50000/db:user=u;password=[REDACTED];" component=bq`+"\n"+
					`level=warn uri="jdbc:db2://host:50000/db:password=[REDACTED];user=u;" component=bq`+"\n"+
					`level=warn uri="jdbc:informix-sqli://host:1526/db:informixserver=s;user=u;password=[REDACTED]" component=bq`+"\n"+
					`level=warn uri=sqlserver://db.example.invalid:1433;user=reader;password=[REDACTED] component=bq`+"\n"+
					`{"uri":"jdbc:sqlserver://db.example.invalid:1433;user=reader;password=[REDACTED]"}`+"\n"+
					`{"msg":"authorization=[REDACTED] uri=\"jdbc:sqlserver://db.example.invalid:1433;user=reader;password=[REDACTED]\""}`+"\n"+
					`{"msg":"level=warn uri=\"jdbc:db2://host:50000/db:password=[REDACTED];user=u;\" component=bq"}`+"\n"+
					`uri="jdbc:sqlserver://db.example.invalid;encrypt=true;password=[REDACTED]"`+"\n"+
					`uri="jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];user=reader"`+"\n"+
					`uri="jdbc:sqlserver://dbhost:1433;password=[REDACTED];user=reader"`+"\n"+
					`uri="sqlserver://dbhost:1433;password=[REDACTED];user=reader"`+"\n"+
					`{"uri":"sqlserver://dbhost:1433;password=[REDACTED];user=reader"}`+"\n"+
					`uri="jdbc:sqlserver://[::1]:1433;password=[REDACTED];user=reader"`+"\n"+
					"postgres://alice:[REDACTED]@db.example.invalid/app\n"+
					`authorization=[REDACTED] uri="jdbc:sqlserver://db.example.invalid:1433;user=reader;password=[REDACTED]"`+"\n"+
					`authorization=[REDACTED] uri="jdbc:sqlserver://myserver.database.windows.net:1433;user=alice@contoso.com;password=[REDACTED];encrypt=true"`+"\n"+
					`{"msg":"uri=\"jdbc:sqlserver://db.example.invalid;encrypt=true;password=[REDACTED]\""}`+"\n"+
					`{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433\\u003bpassword=[REDACTED]\\u003buser=reader\""}`+"\n"+
					"ldap://cn=collector;ou=services:[REDACTED]@ldap.test/dc=example\n"+
					`uri="ldap://cn=collector;ou=services;dc=example:[REDACTED]@ldap.test/dc=example"`+"\n"+
					`level=info msg="https://example.com:443; status=200" component=bq`,
			)
		})

		t.Run("blocking2_passwordless_and_email_code_veto_rate_limit", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"passwordless_email_code_and_auth_codes_override_rate_limit_while_status_exit_error_codes_preserved",
				`event=passwordless msg="email code delivered" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="email code delivered" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="sms code sent" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="voice code delivered" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="phone code verified" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="backup code accepted" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="recovery code used" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="login code delivered" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="one-time code sent" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="6-digit code delivered" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="temporary code delivered" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="short code delivered" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="code delivered to user" rate_limit_remaining=4 tokens=482731`+"\n"+
					"level=info event=step_up rate_limit_remaining=4 tokens=482731\n"+
					"level=info event=email_code rate_limit_remaining=4 tokens=482731\n"+
					`{"event":"passwordless","msg":"email code delivered tokens=482731","rate_limit_remaining":4}`+"\n"+
					"level=info event=rate_limit token_bucket=10 rate_limit_remaining=4 tokens=42\n"+
					"level=info pin_count=4 usage.tokens=10 rate_limit_remaining=4 tokens=42\n"+
					`level=info msg="http status code 200" usage.tokens=10 rate_limit_remaining=4 tokens=42`+"\n"+
					`level=info msg="exit code 0" usage.tokens=10 rate_limit_remaining=4 tokens=42`+"\n"+
					`level=info msg="error code 429" usage.tokens=10 rate_limit_remaining=4 tokens=42`+"\n",
				`event=passwordless msg="email code delivered" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="email code delivered" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="sms code sent" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="voice code delivered" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="phone code verified" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="backup code accepted" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="recovery code used" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="login code delivered" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="one-time code sent" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="6-digit code delivered" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="temporary code delivered" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="short code delivered" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="code delivered to user" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					"level=info event=step_up rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=email_code rate_limit_remaining=4 tokens=[REDACTED]\n"+
					`{"event":"passwordless","msg":"email code delivered tokens=[REDACTED]","rate_limit_remaining":4}`+"\n"+
					"level=info event=rate_limit token_bucket=10 rate_limit_remaining=4 tokens=42\n"+
					"level=info pin_count=4 usage.tokens=10 rate_limit_remaining=4 tokens=42\n"+
					`level=info msg="http status code 200" usage.tokens=10 rate_limit_remaining=4 tokens=42`+"\n"+
					`level=info msg="exit code 0" usage.tokens=10 rate_limit_remaining=4 tokens=42`+"\n"+
					`level=info msg="error code 429" usage.tokens=10 rate_limit_remaining=4 tokens=42`,
			)
		})

		t.Run("blocking3_json_framing_preserved_for_padded_auth_apikey", func(t *testing.T) {
			t.Parallel()
			pad1 := "MDEyMzQ1Njc4OWFiY2RlZWY="
			pad2 := "MDEyMzQ1Njc4OWFiY2RlZg=="
			jsonLines := []struct {
				in   string
				want string
			}{
				{
					in:   `{"msg":"Authorization: ApiKey ` + pad1 + `","component":"bq"}`,
					want: `{"msg":"Authorization: [REDACTED]","component":"bq"}`,
				},
				{
					in:   `{"msg":"Authorization: ApiKey ` + pad2 + `","component":"bq"}`,
					want: `{"msg":"Authorization: [REDACTED]","component":"bq"}`,
				},
				{
					in:   `{"msg":"Authorization: ApiKey ` + pad1 + `"}`,
					want: `{"msg":"Authorization: [REDACTED]"}`,
				},
				{
					in:   `["Authorization: ApiKey Zm9v=","next"]`,
					want: `["Authorization: [REDACTED]","next"]`,
				},
				{
					in:   `{"msg":"Authorization: Bearer ` + pad1 + `","component":"bq"}`,
					want: `{"msg":"Authorization: Bearer [REDACTED]","component":"bq"}`,
				},
				{
					in:   `{"msg":"Authorization: Basic ` + pad1 + `","component":"bq"}`,
					want: `{"msg":"Authorization: [REDACTED]","component":"bq"}`,
				},
				{
					in:   `{"msg":"Authorization: Token ` + pad1 + `","component":"bq"}`,
					want: `{"msg":"Authorization: [REDACTED]","component":"bq"}`,
				},
				{
					in:   `{"msg":"{\"inner\":\"Authorization: ApiKey ` + pad1 + `\",\"component\":\"bq\"}"}`,
					want: `{"msg":"{\"inner\":\"Authorization: [REDACTED]\",\"component\":\"bq\"}"}`,
				},
				{
					in:   `{"msg":"Authorization: Digest username=\"alice\", realm=\"api\", response=\"deadbeef1234\"","component":"bq"}`,
					want: `{"msg":"Authorization: [REDACTED]","component":"bq"}`,
				},
				{
					in:   `{"msg" : "Authorization: ApiKey MDEyZWY=" , "component" : "bq"}`,
					want: `{"msg" : "Authorization: [REDACTED]" , "component" : "bq"}`,
				},
				{
					in:   `{"msg": "Authorization: ApiKey Zm9v=" , "component": "bq"}`,
					want: `{"msg": "Authorization: [REDACTED]" , "component": "bq"}`,
				},
				{
					in:   `{"msg": "Authorization: ApiKey Zm9v=" }`,
					want: `{"msg": "Authorization: [REDACTED]" }`,
				},
				{
					in:   `["Authorization: ApiKey Zm9v=" ]`,
					want: `["Authorization: [REDACTED]" ]`,
				},
				{
					in:   `{"msg":"Authorization: ApiKey YWJjZGVm=" }`,
					want: `{"msg":"Authorization: [REDACTED]" }`,
				},
				{
					in:   `{"msg":"Authorization: ApiKey YWJjZGVmZ2hpamts=" , "component":"bq"}`,
					want: `{"msg":"Authorization: [REDACTED]" , "component":"bq"}`,
				},
			}
			var inBuf, wantBuf strings.Builder
			for i, tc := range jsonLines {
				got := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(tc.in+"\n", nil, nil), "\r\n")
				if !json.Valid([]byte(got)) {
					t.Fatalf("case %d produced invalid JSON: %s", i, got)
				}
				if got != tc.want {
					t.Fatalf("case %d: got %q, want %q", i, got, tc.want)
				}
				if i > 0 {
					inBuf.WriteByte('\n')
					wantBuf.WriteByte('\n')
				}
				inBuf.WriteString(tc.in)
				wantBuf.WriteString(tc.want)
			}
			inBuf.WriteByte('\n')
			assertExactParity(
				t,
				"padded_authorization_headers_in_json_and_logfmt_preserve_framing",
				inBuf.String()+
					`level=warn msg="Authorization: ApiKey `+pad1+`" component=bq`+"\n"+
					`Authorization: Digest username="alice", response="deadbeef12345678", realm="api"`+"\n",
				wantBuf.String()+"\n"+
					`level=warn msg="Authorization: [REDACTED]" component=bq`+"\n"+
					"Authorization: [REDACTED]",
			)
		})

		t.Run("smaller1_scheme_relative_webhook_uris", func(t *testing.T) {
			t.Parallel()
			slackHost := strings.Join([]string{"hooks", "slack", "com"}, ".")
			slackPath := strings.Join([]string{"", "services", "T00000000", "B00000000", strings.Repeat("X", 24)}, "/")
			discordHost := strings.Join([]string{"discord", "com"}, ".")
			discordPath := strings.Join([]string{"", "api", "webhooks", "123456789012345678", "AbCdEfGhIjKlMnOpQrStUvWxYz"}, "/")
			zapierHost := strings.Join([]string{"hooks", "zapier", "com"}, ".")
			zapierPath := strings.Join([]string{"", "hooks", "catch", "12345", "abcdef98765"}, "/")
			assertExactParity(
				t,
				"scheme_relative_webhook_uris_masked_while_static_routes_and_comments_preserved",
				"//hooks.example.invalid/api/webhooks/AbCdEfGh12345678\n"+
					`url="//hooks.example.invalid/api/webhooks/AbCdEfGh12345678"`+"\n"+
					`{"uri":"\/\/hooks.example.invalid\/api\/webhooks\/AbCdEfGh12345678"}`+"\n"+
					`{"msg":"level=warn url=\"//hooks.example.invalid/api/webhooks/AbCdEfGh12345678\" component=bq"}`+"\n"+
					"//"+slackHost+slackPath+"\n"+
					"//"+discordHost+discordPath+"\n"+
					"//"+zapierHost+zapierPath+"\n"+
					"//hooks.example.invalid/api/webhooks/status\n"+
					"//hooks.example.invalid/api/webhooks/status/\n"+
					"// see hooks.example.invalid/api/webhooks/AbCdEfGh12345678\n",
				"//hooks.example.invalid/api/webhooks/[REDACTED]\n"+
					`url="//hooks.example.invalid/api/webhooks/[REDACTED]"`+"\n"+
					`{"uri":"\/\/hooks.example.invalid\/api\/webhooks\/[REDACTED]"}`+"\n"+
					`{"msg":"level=warn url=\"//hooks.example.invalid/api/webhooks/[REDACTED]\" component=bq"}`+"\n"+
					"//"+slackHost+"/services/[REDACTED]\n"+
					"//"+discordHost+"/api/webhooks/[REDACTED]\n"+
					"//"+zapierHost+"/hooks/catch/[REDACTED]\n"+
					"//hooks.example.invalid/api/webhooks/status\n"+
					"//hooks.example.invalid/api/webhooks/status/\n"+
					"// see hooks.example.invalid/api/webhooks/AbCdEfGh12345678",
			)
		})

		t.Run("smaller2_long_ldap_dn_authority_linear_scan", func(t *testing.T) {
			buildDN := func(n int) string {
				var sb strings.Builder
				sb.WriteString("uri=mongodb://cn=collector")
				for range n {
					sb.WriteString(",ou=services")
				}
				sb.WriteString(",dc=example,dc=org:LongDnPass99@db.test/?authMechanism=PLAIN")
				return sb.String()
			}
			smallIn := buildDN(400)
			largeIn := buildDN(4000)

			var scanBytes int
			origHook := testDSNAuthorityCommaScanBytesHook
			testDSNAuthorityCommaScanBytesHook = func(n int) {
				scanBytes += n
			}
			defer func() { testDSNAuthorityCommaScanBytesHook = origHook }()

			scanBytes = 0
			smallGot := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(smallIn+"\n", nil, nil), "\r\n")
			smallBytes := scanBytes

			scanBytes = 0
			largeGot := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(largeIn+"\n", nil, nil), "\r\n")
			largeBytes := scanBytes

			if !strings.Contains(smallGot, ":[REDACTED]@db.test") || strings.Contains(smallGot, "LongDnPass99") {
				t.Fatalf("small LDAP DN did not mask password cleanly: %q", smallGot[:min(len(smallGot), 200)])
			}
			if !strings.Contains(largeGot, ":[REDACTED]@db.test") || strings.Contains(largeGot, "LongDnPass99") {
				t.Fatalf("large LDAP DN did not mask password cleanly: %q", largeGot[:min(len(largeGot), 200)])
			}
			t.Logf("long_ldap_dn_authority_scan: n=400 bytes=%d, n=4000 bytes=%d (ratio=%.2fx)", smallBytes, largeBytes, float64(largeBytes)/float64(max(smallBytes, 1)))
			// 10x DN commas must scale linearly (<= 20x bytes; O(N^2) would be ~100x).
			if smallBytes <= 0 || largeBytes > smallBytes*20 {
				t.Fatalf("LDAP DN comma authority scan exceeded linear bound: n=400=%d n=4000=%d (max=%d)", smallBytes, largeBytes, smallBytes*20)
			}
		})

		t.Run("smaller3_single_space_x_api_key_span_id_preserved", func(t *testing.T) {
			t.Parallel()
			skTok := strings.Join([]string{"sk", "live", "9988776655"}, "_")
			jwtTok := strings.Join([]string{"eyJhbGciOiJFUzI1NiJ9", "eyJzdWIiOiJ1c2VyIn0", "sig"}, ".")
			assertExactParity(
				t,
				"single_space_x_api_key_preserves_safe_telemetry_ids_while_redacting_real_secrets",
				"X-Api-Key: span_id=0123456789abcdef\n"+
					"X-Api-Key: trace_id=0123456789abcdef0123456789abcdef\n"+
					"X-Api-Key: request_id=req-1234567890abcdef\n"+
					"X-Api-Key: correlation_id=550e8400-e29b-41d4-a716-446655440000\n"+
					"X-Api-Key: component=bq\n"+
					"X-Api-Key: status=200\n"+
					"X-Api-Key: secret_value_12345 span_id=0123456789abcdef\n"+
					"X-Api-Key: rawkey=abcd1234efgh5678\n"+
					"X-Api-Key: span_id="+skTok+"\n"+
					"X-Api-Key: span_id="+jwtTok+"\n"+
					"X-Api-Key: span_id=AbCdEfGhIjKlMnOpQrStUvWx123456==\n"+
					"X-Api-Key: trace_id=abc/def+ghi=123\n"+
					"X-Api-Key: request_id=alice@example.invalid\n",
				"X-Api-Key: span_id=0123456789abcdef\n"+
					"X-Api-Key: trace_id=0123456789abcdef0123456789abcdef\n"+
					"X-Api-Key: request_id=req-1234567890abcdef\n"+
					"X-Api-Key: correlation_id=550e8400-e29b-41d4-a716-446655440000\n"+
					"X-Api-Key: component=bq\n"+
					"X-Api-Key: status=200\n"+
					"X-Api-Key: [REDACTED] span_id=0123456789abcdef\n"+
					"X-Api-Key: [REDACTED]\n"+
					"X-Api-Key: [REDACTED]\n"+
					"X-Api-Key: [REDACTED]\n"+
					"X-Api-Key: [REDACTED]\n"+
					"X-Api-Key: [REDACTED]\n"+
					"X-Api-Key: [REDACTED]",
			)
		})
	})

	t.Run("round16_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("blocking1_jdbc_braced_and_slash_passwords", func(t *testing.T) {
			jsonCases := []struct {
				in   string
				want string
			}{
				{
					in:   `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password={alpha;tail};encrypt=true","component":"bq"}`,
					want: `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true","component":"bq"}`,
				},
				{
					in:   `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password={a}}b;tail};encrypt=true","component":"bq"}`,
					want: `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true","component":"bq"}`,
				},
				{
					in:   `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password=/secret;encrypt=true","component":"bq"}`,
					want: `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true","component":"bq"}`,
				},
				{
					in:   `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password={unclosed","component":"bq"}`,
					want: `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED]","component":"bq"}`,
				},
				{
					in:   `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;password={alpha;tail};encrypt=true\""}`,
					want: `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true\""}`,
				},
				{
					in:   `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;user={alice;admin};password={a}}b;tail};encrypt=true\""}`,
					want: `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;user={alice;admin};password=[REDACTED];encrypt=true\""}`,
				},
				{
					in:   `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;password=/secret;encrypt=true\""}`,
					want: `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true\""}`,
				},
				{
					in:   `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;password={unclosed\" component=bq"}`,
					want: `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED]\" component=bq"}`,
				},
				{
					in:   `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;password=\\u007balpha\\u003btail\\u007d\\u003bencrypt=true\""}`,
					want: `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED]\\u003bencrypt=true\""}`,
				},
				{
					in:   `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password={a\"b;c};encrypt=true","component":"bq"}`,
					want: `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true","component":"bq"}`,
				},
				{
					in:   `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password={a\"b","component":"bq"}`,
					want: `{"uri":"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED]","component":"bq"}`,
				},
				{
					in:   `{"msg":"authorization=denied uri=\"jdbc:sqlserver://db.example.invalid:1433;password={a\\\"b;c};encrypt=true\""}`,
					want: `{"msg":"authorization=[REDACTED] uri=\"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true\""}`,
				},
				{
					in:   `{"msg":"authorization=denied uri=\"jdbc:sqlserver://db.example.invalid:1433;password={a\\\"b\" component=bq"}`,
					want: `{"msg":"authorization=[REDACTED] uri=\"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED]\" component=bq"}`,
				},
				{
					in:   `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;user={a\\\"b;c};password={x\\\"y;z};encrypt=true\""}`,
					want: `{"msg":"uri=\"jdbc:sqlserver://db.example.invalid:1433;user={a\\\"b;c};password=[REDACTED];encrypt=true\""}`,
				},
				{
					in:   `{"msg":"jdbc:sqlserver://db.example.invalid:1433;password={a\"b;c};encrypt=true"}`,
					want: `{"msg":"jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for i, tc := range jsonCases {
				got := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(tc.in+"\n", nil, nil), "\r\n")
				if !json.Valid([]byte(got)) {
					t.Fatalf("json case %d produced invalid JSON: %s", i, got)
				}
				if got != tc.want {
					t.Fatalf("json case %d: got %q, want %q", i, got, tc.want)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"jdbc_braced_double_brace_and_slash_passwords_masked_while_http_matrix_path_preserved",
				`authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password={alpha;tail};encrypt=true"`+"\n"+
					`authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password={a}}b;tail};encrypt=true"`+"\n"+
					`authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password={a}}}}b;c;d};user=reader"`+"\n"+
					`authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password={/alpha;beta};encrypt=true"`+"\n"+
					`authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password={alpha; tail};encrypt=true"`+"\n"+
					`authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid:1433;user={alice;admin};password={a}}b;tail};encrypt=true"`+"\n"+
					`authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password=/secret;encrypt=true"`+"\n"+
					`authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password=foo/bar;encrypt=true"`+"\n"+
					`authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid:1433;user=reader;password=/secret;encrypt=true"`+"\n"+
					`authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid:1433;trustStore=/etc/ca.jks;trustStorePassword=/secret;encrypt=true"`+"\n"+
					`authorization=denied response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password=p@ss&w0rd#1?2;encrypt=true"`+"\n"+
					`uri="jdbc:sqlserver://db.example.invalid:1433;password={unclosed" component=bq`+"\n"+
					"Server=db.example.invalid,1433;User Id=reader;Password={a}}b;tail};Encrypt=true\n"+
					`level=warn uri="jdbc:db2://host:50000/db:user=u;password=/db2/secret;" component=bq`+"\n"+
					jsonIn.String()+
					`level=info uri="http://example.com/api;token=secret123/next" component=bq`+"\n",
				`authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true"`+"\n"+
					`authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true"`+"\n"+
					`authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];user=reader"`+"\n"+
					`authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true"`+"\n"+
					`authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true"`+"\n"+
					`authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid:1433;user={alice;admin};password=[REDACTED];encrypt=true"`+"\n"+
					`authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true"`+"\n"+
					`authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true"`+"\n"+
					`authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid:1433;user=reader;password=[REDACTED];encrypt=true"`+"\n"+
					`authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid:1433;trustStore=/etc/ca.jks;trustStorePassword=[REDACTED];encrypt=true"`+"\n"+
					`authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED];encrypt=true"`+"\n"+
					`uri="jdbc:sqlserver://db.example.invalid:1433;password=[REDACTED]" component=bq`+"\n"+
					"Server=db.example.invalid,1433;User Id=reader;Password=[REDACTED];Encrypt=true\n"+
					`level=warn uri="jdbc:db2://host:50000/db:user=u;password=[REDACTED];" component=bq`+"\n"+
					jsonWant.String()+
					`level=info uri="http://example.com/api;token=[REDACTED]/next" component=bq`,
			)
		})

		t.Run("blocking2_letters_only_base64url_reset_and_verify_tokens", func(t *testing.T) {
			assertExactParity(
				t,
				"letters_only_base64url_tokens_on_reset_and_verify_routes_masked_while_static_routes_preserved",
				`level=warn authorization=denied response=403 uri="/accounts/password-reset/AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/qrstuvwxyzabcdefghijkl" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/ABCDEFGHIJKLMNOPQRSTUV" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/password-reset/AbCdEfGhIjKlMnOp" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/password-reset/AbCdEfGh-IjKlMnOpQrStU" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/password-reset/AbCdEfGh_IjKlMnOpQrStU" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/QRSTUVWXYZ-ABCDEFGHIJKL" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/QRSTUVWXYZ_ABCDEFGHIJKL" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/qrstuvwxyz_abcdefghijkl" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/activation/qrstuvwxyzabcdefghijkl" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/users/unlock/qrstuvwxyzabcdefghijkl" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/set-password/qrstuvwxyzabcdefghijkl" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/password-reset/abcdefghijklmno" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/password-reset/Abcdefghijkl" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/verify/AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/verify-email/AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/reset/MQ/AbCdEfGhIjKlMnOpQrStUv/" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					"GET /password-reset/AbCdEfGhIjKlMnOpQrStUv HTTP/1.1\n"+
					`{"msg":"authorization=denied response=403 uri=\"/accounts/password-reset/AbCdEfGhIjKlMnOpQrStUv\""}`+"\n"+
					`level=info status=200 uri="/password-reset/complete" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/confirm" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/request" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/resend-verification" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/callbackUrl=" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/step=1" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/confirmation" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/reset/MQ/set-password/" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/var/log/application/password-reset/status" component=bq`+"\n"+
					`level=info status=200 uri="/api/v1/organizations/abcdefghijklmnopqr/datasets" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/activation/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/users/unlock/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/set-password/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/verify/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/verify-email/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/reset/MQ/[REDACTED]/" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/[REDACTED]" component=bq`+"\n"+
					"GET /password-reset/[REDACTED] HTTP/1.1\n"+
					`{"msg":"authorization=[REDACTED] response=403 uri=\"/accounts/password-reset/[REDACTED]\""}`+"\n"+
					`level=info status=200 uri="/password-reset/complete" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/confirm" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/request" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/resend-verification" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/callbackUrl=" component=bq`+"\n"+
					`level=info status=200 uri="/password-reset/step=1" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/confirmation" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/reset/MQ/set-password/" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/var/log/application/password-reset/status" component=bq`+"\n"+
					`level=info status=200 uri="/api/v1/organizations/abcdefghijklmnopqr/datasets" component=bq`,
			)
		})

		t.Run("smaller1_require_explicit_usage_field_for_bare_tokens", func(t *testing.T) {
			assertExactParity(
				t,
				"localized_code_sent_and_bare_rate_limit_remaining_mask_tokens_unless_explicit_usage_present",
				`level=info msg="código enviado" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="認証コードを送信しました" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="Code gesendet" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="已发送验证码" rate_limit_remaining=4 tokens=482731`+"\n"+
					`{"msg":"código enviado tokens=482731","rate_limit_remaining":4}`+"\n"+
					"level=info rate_limit_remaining=4 tokens=482731\n"+
					"level=info event=rate_limit rate_limit_remaining=4 tokens=482731\n"+
					"level=info event=rate_limit_exceeded tokens=482731\n"+
					"level=info event=prompt_usage rate_limit_remaining=4 tokens=1500\n"+
					"level=info usage.tokens=42 rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=RateLimitBudget rate_limit_remaining=4 tokens=500\n"+
					"level=info token_bucket=10 rate_limit_remaining=4 tokens=42\n"+
					"level=info quota_tokens=100 rate_limit_remaining=4 tokens=25\n"+
					"level=info tokens_remaining=50 rate_limit_remaining=4 tokens=10\n"+
					"level=info prompt_tokens=120 completion_tokens=80 rate_limit_remaining=4 tokens=200\n",
				`level=info msg="código enviado" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="認証コードを送信しました" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="Code gesendet" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="已发送验证码" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`{"msg":"código enviado tokens=[REDACTED]","rate_limit_remaining":4}`+"\n"+
					"level=info rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=rate_limit rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info event=rate_limit_exceeded tokens=[REDACTED]\n"+
					"level=info event=prompt_usage rate_limit_remaining=4 tokens=1500\n"+
					"level=info usage.tokens=42 rate_limit_remaining=4 tokens=1500\n"+
					"level=info event=RateLimitBudget rate_limit_remaining=4 tokens=500\n"+
					"level=info token_bucket=10 rate_limit_remaining=4 tokens=42\n"+
					"level=info quota_tokens=100 rate_limit_remaining=4 tokens=25\n"+
					"level=info tokens_remaining=50 rate_limit_remaining=4 tokens=[REDACTED]\n"+
					"level=info prompt_tokens=120 completion_tokens=80 rate_limit_remaining=4 tokens=200",
			)
		})
	})

	t.Run("round17_review_regressions", func(t *testing.T) {
		t.Run("blocking1_jdbc_whitespace_after_semicolon_and_around_equals", func(t *testing.T) {
			t.Parallel()
			jsonCases := []struct {
				in   string
				want string
			}{
				{
					in:   `{"uri":"jdbc:sqlserver://db.example:1433; password=sample-secret;encrypt=true","component":"bq"}`,
					want: `{"uri":"jdbc:sqlserver://db.example:1433; password=[REDACTED];encrypt=true","component":"bq"}`,
				},
				{
					in:   `{"uri":"jdbc:sqlserver://db.example:1433; password = sample-secret ; encrypt=true","component":"bq"}`,
					want: `{"uri":"jdbc:sqlserver://db.example:1433; password = [REDACTED] ; encrypt=true","component":"bq"}`,
				},
				{
					in:   `{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:sqlserver://db.example:1433; password=sample-secret;encrypt=true\" component=bq"}`,
					want: `{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:sqlserver://db.example:1433; password=[REDACTED];encrypt=true\" component=bq"}`,
				},
				{
					in:   `{"msg":"level=warn uri=\"jdbc:sqlserver://db.example:1433; user = reader; password = {alpha; tail}; encrypt=true\" component=bq"}`,
					want: `{"msg":"level=warn uri=\"jdbc:sqlserver://db.example:1433; user = reader; password = [REDACTED]; encrypt=true\" component=bq"}`,
				},
				{
					in:   `{"msg":"level=warn uri=\"jdbc:sqlserver://db.example:1433; password = /secret ; encrypt=true\" component=bq"}`,
					want: `{"msg":"level=warn uri=\"jdbc:sqlserver://db.example:1433; password = [REDACTED] ; encrypt=true\" component=bq"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for i, tc := range jsonCases {
				got := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(tc.in+"\n", nil, nil), "\r\n")
				if !json.Valid([]byte(got)) {
					t.Fatalf("json case %d produced invalid JSON: %s", i, got)
				}
				if got != tc.want {
					t.Fatalf("json case %d: got %q, want %q", i, got, tc.want)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"jdbc_semicolon_and_equals_whitespace_masked_while_https_semicolon_prose_preserved",
				`level=warn authorization=denied response=403 uri="jdbc:sqlserver://db.example:1433; password=sample-secret;encrypt=true" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:sqlserver://db.example:1433; password = sample-secret ; encrypt=true" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:sqlserver://db.example:1433; user = reader; password = {alpha; tail}; encrypt=true" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:sqlserver://db.example:1433; password = /secret; encrypt=true" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="sqlserver://db.example:1433; password=sample-secret;encrypt=true" component=bq`+"\n"+
					jsonIn.String()+
					`level=info msg="https://example.com:443; status=200" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example:1433; password=[REDACTED];encrypt=true" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example:1433; password = [REDACTED] ; encrypt=true" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example:1433; user = reader; password = [REDACTED]; encrypt=true" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example:1433; password = [REDACTED]; encrypt=true" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="sqlserver://db.example:1433; password=[REDACTED];encrypt=true" component=bq`+"\n"+
					jsonWant.String()+
					`level=info msg="https://example.com:443; status=200" component=bq`,
			)
		})

		t.Run("blocking2_oracle_thin_and_oci_user_password_urls", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"oracle_thin_and_oci_credentials_masked_while_passwordless_oracle_urls_preserved",
				`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:reader/sample-only@db.example:1521/metrics" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:reader/sample-only@//db.example:1521/metrics" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:reader/p@ss@db.example:1521/metrics" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:reader/sample-only@db.example:1521:ORCL" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:reader/sample-only@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)))" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:sys as sysdba/sample-only@db.example:1521/ORCL" component=bq`+"\n"+
					`level=warn uri="jdbc:oracle:oci:reader/sample-only@ORCL" component=bq`+"\n"+
					`{"uri":"jdbc:oracle:thin:reader\/sample-only@db.example:1521\/metrics"}`+"\n"+
					`{"uri":"jdbc:oracle:thin:\"sys as sysdba\"/sample-only@db.example:1521/ORCL"}`+"\n"+
					`{"uri":"jdbc:oracle:thin:reader\u002fsample-only@db.example:1521/metrics"}`+"\n"+
					`{"uri":"jdbc:oracle:thin:reader/sample-only\u0040db.example:1521/metrics"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:oracle:thin:reader/sample-only@db.example:1521/metrics\" component=bq"}`+"\n"+
					`{"msg":"uri=\"jdbc:oracle:thin:\\\"sys as sysdba\\\"/sample-only@db.example:1521/ORCL\""}`+"\n"+
					`{"msg":"uri=\"jdbc:oracle:thin:reader\\u002fsample-only\\u0040db.example:1521/metrics\""}`+"\n"+
					`level=info uri="jdbc:oracle:thin:@db.example:1521/metrics" user=alice@example.com component=bq`+"\n"+
					`level=info uri="jdbc:oracle:thin:reader@db.example:1521/metrics" user=alice@example.com component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:reader/[REDACTED]@db.example:1521/metrics" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:reader/[REDACTED]@//db.example:1521/metrics" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:reader/[REDACTED]@db.example:1521/metrics" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:reader/[REDACTED]@db.example:1521:ORCL" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:reader/[REDACTED]@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)))" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:sys as sysdba/[REDACTED]@db.example:1521/ORCL" component=bq`+"\n"+
					`level=warn uri="jdbc:oracle:oci:reader/[REDACTED]@ORCL" component=bq`+"\n"+
					`{"uri":"jdbc:oracle:thin:reader\/[REDACTED]@db.example:1521\/metrics"}`+"\n"+
					`{"uri":"jdbc:oracle:thin:\"sys as sysdba\"/[REDACTED]@db.example:1521/ORCL"}`+"\n"+
					`{"uri":"jdbc:oracle:thin:reader\u002f[REDACTED]@db.example:1521/metrics"}`+"\n"+
					`{"uri":"jdbc:oracle:thin:reader/[REDACTED]\u0040db.example:1521/metrics"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:oracle:thin:reader/[REDACTED]@db.example:1521/metrics\" component=bq"}`+"\n"+
					`{"msg":"uri=\"jdbc:oracle:thin:\\\"sys as sysdba\\\"/[REDACTED]@db.example:1521/ORCL\""}`+"\n"+
					`{"msg":"uri=\"jdbc:oracle:thin:reader\\u002f[REDACTED]\\u0040db.example:1521/metrics\""}`+"\n"+
					`level=info uri="jdbc:oracle:thin:@db.example:1521/metrics" user=alice@example.com component=bq`+"\n"+
					`level=info uri="jdbc:oracle:thin:reader@db.example:1521/metrics" user=alice@example.com component=bq`,
			)
		})

		t.Run("blocking3_numeric_and_signed_dotted_verification_reset_links", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"numeric_codes_and_dotted_signed_tokens_on_sensitive_routes_masked_while_static_files_preserved",
				`level=warn authorization=denied response=403 uri="/accounts/confirm-email/482731" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/password-reset/918273" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/verify/1234" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/confirm-email/482731?next=/login" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/password-reset/1700000000.AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/accounts/confirm-email/1700000000.deadbeefcafebabe.sig123456" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/password-reset/eyJ1c2VyIjoiYSJ9.sig_abc123" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="/verify/user42.1700000000.hmac987654" component=bq`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/accounts/confirm-email/482731\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"/accounts/password-reset/1700000000.AbCdEfGhIjKlMnOpQrStUv\" component=bq"}`+"\n"+
					`level=info status=200 uri="/accounts/password-reset/complete" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/password-reset/index.html" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/password-reset/app.min.js" component=bq`+"\n"+
					`level=info status=200 uri="/verify/styles.min.css" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/recovery/backup.tar.gz" component=bq`+"\n"+
					`level=info status=200 uri="/verify/2026.01.15" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/password-reset/v1.2" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/reset/1/complete" component=bq`+"\n"+
					`level=info status=200 uri="/api/v1/users/482731" component=bq`+"\n"+
					`level=warn msg="open /etc/otelcol/verify/config.yaml: permission denied" component=bq`+"\n"+
					`level=warn msg="open /etc/otelcol/verify/otel.v1.yaml: permission denied" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="/accounts/confirm-email/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/verify/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/confirm-email/[REDACTED]?next=/login" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/accounts/confirm-email/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="/verify/[REDACTED]" component=bq`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/accounts/confirm-email/[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"/accounts/password-reset/[REDACTED]\" component=bq"}`+"\n"+
					`level=info status=200 uri="/accounts/password-reset/complete" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/password-reset/index.html" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/password-reset/app.min.js" component=bq`+"\n"+
					`level=info status=200 uri="/verify/styles.min.css" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/recovery/backup.tar.gz" component=bq`+"\n"+
					`level=info status=200 uri="/verify/2026.01.15" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/password-reset/v1.2" component=bq`+"\n"+
					`level=info status=200 uri="/accounts/reset/1/complete" component=bq`+"\n"+
					`level=info status=200 uri="/api/v1/users/482731" component=bq`+"\n"+
					`level=warn msg="open /etc/otelcol/verify/config.yaml: permission denied" component=bq`+"\n"+
					`level=warn msg="open /etc/otelcol/verify/otel.v1.yaml: permission denied" component=bq`,
			)
		})

		t.Run("blocking4_parsed_accounting_fields_not_logger_or_free_text", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"logger_component_caller_and_free_text_never_exempt_bare_tokens_while_parsed_accounting_fields_do",
				`logger=app.prompt msg="código enviado" rate_limit_remaining=4 tokens=482731`+"\n"+
					`component=token-budget msg="código enviado" rate_limit_remaining=4 tokens=482731`+"\n"+
					`service=quota-login msg="código enviado" rate_limit_remaining=4 tokens=482731`+"\n"+
					`caller=usage.go:42 msg="código enviado" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="prompt user for verification" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg="usage.tokens=42" rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg='código enviado usage.tokens=42' rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg='código enviado usage.tokens=42 ok' rate_limit_remaining=4 tokens=482731`+"\n"+
					`level=info msg='código enviado event=prompt_usage' rate_limit_remaining=4 tokens=482731`+"\n"+
					`{"logger":"app.prompt","msg":"código enviado tokens=482731","rate_limit_remaining":4}`+"\n"+
					"event=passwordless usage.tokens=10 tokens=482731\n"+
					"event=prompt_usage pin_count=4 tokens=1500\n"+
					"event='prompt_usage' rate_limit_remaining=4 tokens=1500\n"+
					"prompt_tokens=120 completion_tokens=80 tokens=200\n"+
					"usage.tokens=10 pin_count=4 rate_limit_remaining=4 tokens=42\n"+
					`{"event":"prompt_usage","msg":"tokens=1500"}`+"\n"+
					`{"usage":{"prompt_tokens":120},"msg":"tokens=200"}`+"\n",
				`logger=app.prompt msg="código enviado" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`component=token-budget msg="código enviado" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`service=quota-login msg="código enviado" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`caller=usage.go:42 msg="código enviado" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="prompt user for verification" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="usage.tokens=42" rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg='código enviado usage.tokens=[REDACTED] rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg='código enviado usage.tokens=42 ok' rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg='código enviado event=prompt_usage' rate_limit_remaining=4 tokens=[REDACTED]`+"\n"+
					`{"logger":"app.prompt","msg":"código enviado tokens=[REDACTED]","rate_limit_remaining":4}`+"\n"+
					"event=passwordless usage.tokens=10 tokens=[REDACTED]\n"+
					"event=prompt_usage pin_count=4 tokens=1500\n"+
					"event='prompt_usage' rate_limit_remaining=4 tokens=1500\n"+
					"prompt_tokens=120 completion_tokens=80 tokens=200\n"+
					"usage.tokens=10 pin_count=4 rate_limit_remaining=4 tokens=42\n"+
					`{"event":"prompt_usage","msg":"tokens=1500"}`+"\n"+
					`{"usage":{"prompt_tokens":120},"msg":"tokens=200"}`,
			)
		})

		t.Run("smaller1_json_msg_comma_endpoint_url_lookahead_linear", func(t *testing.T) {
			for _, tc := range []struct {
				name string
				elem string
			}{
				{name: "comma_separated", elem: "endpoint=https://example.invalid/v1,"},
				{name: "semicolon_separated", elem: "endpoint=localhost:8080;"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					buildMsg := func(n int) string {
						var sb strings.Builder
						sb.WriteString(`{"msg":"`)
						for range n {
							sb.WriteString(tc.elem)
						}
						sb.WriteString(`endpoint=https%3A%2F%2Fexample.invalid%2Fv1%3Faccess_token%3Dsecret_tail_99"}`)
						return sb.String()
					}
					smallIn := buildMsg(400)
					largeIn := buildMsg(4000)

					var scanBytes int
					origHook := testJSONMsgURLLookaheadScanBytesHook
					testJSONMsgURLLookaheadScanBytesHook = func(n int) {
						scanBytes += n
					}
					defer func() { testJSONMsgURLLookaheadScanBytesHook = origHook }()

					scanBytes = 0
					smallGot := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(smallIn+"\n", nil, nil), "\r\n")
					smallBytes := scanBytes

					scanBytes = 0
					largeGot := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(largeIn+"\n", nil, nil), "\r\n")
					largeBytes := scanBytes

					if !json.Valid([]byte(smallGot)) || strings.Contains(smallGot, "secret_tail_99") || !strings.Contains(smallGot, "[REDACTED]") {
						t.Fatalf("small %s JSON msg did not cleanly redact trailing percent-encoded secret", tc.name)
					}
					if !json.Valid([]byte(largeGot)) || strings.Contains(largeGot, "secret_tail_99") || !strings.Contains(largeGot, "[REDACTED]") {
						t.Fatalf("large %s JSON msg did not cleanly redact trailing percent-encoded secret", tc.name)
					}
					t.Logf("json_msg_url_lookahead_scan(%s): n=400 bytes=%d, n=4000 bytes=%d (ratio=%.2fx)", tc.name, smallBytes, largeBytes, float64(largeBytes)/float64(max(smallBytes, 1)))
					// 10x repeated endpoint= fields must scale linearly (<= 20x bytes; O(N^2) would be ~100x).
					if smallBytes <= 0 || largeBytes > smallBytes*20 {
						t.Fatalf("JSON msg unquoted URL lookahead (%s) exceeded linear bound: n=400=%d n=4000=%d (max=%d)", tc.name, smallBytes, largeBytes, smallBytes*20)
					}
				})
			}
		})

		t.Run("smaller2_named_checksum_hex_query_params_preserved", func(t *testing.T) {
			t.Parallel()
			md5Hex := strings.Repeat("a1", 16)
			sha1Hex := strings.Repeat("b2", 20)
			sha256Hex := strings.Repeat("c3", 32)
			sha384Hex := strings.Repeat("d4", 48)
			sha512Hex := strings.Repeat("e5", 64)
			skTok := strings.Join([]string{"sk", "live", "9988776655"}, "_")
			jwtTok := strings.Join([]string{"eyJhbGciOiJFUzI1NiJ9", "eyJzdWIiOiJ1c2VyIn0", "sig"}, ".")
			assertExactParity(
				t,
				"correctly_sized_checksum_hex_preserved_while_wrong_size_non_hex_and_token_keys_masked",
				`level=info uri="https://releases.example.invalid/app.tgz?sha256=`+sha256Hex+`&sha512=`+sha512Hex+`&sha384=`+sha384Hex+`&sha1=`+sha1Hex+`&md5=`+md5Hex+`" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?checksum=`+sha256Hex+`&digest=sha256:`+sha256Hex+`&etag=`+md5Hex+`" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?digest=sha256%3A`+sha256Hex+`" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?sha256=`+md5Hex+`" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?sha256=`+skTok+`" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?sha256=`+jwtTok+`" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?sha256=AbCdEfGhIjKlMnOpQrStUvWx123456" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?token=`+sha256Hex+`" component=bq`+"\n",
				`level=info uri="https://releases.example.invalid/app.tgz?sha256=`+sha256Hex+`&sha512=`+sha512Hex+`&sha384=`+sha384Hex+`&sha1=`+sha1Hex+`&md5=`+md5Hex+`" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?checksum=`+sha256Hex+`&digest=sha256:`+sha256Hex+`&etag=`+md5Hex+`" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?digest=sha256%3A`+sha256Hex+`" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?sha256=[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?sha256=[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?sha256=[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?sha256=[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://releases.example.invalid/app.tgz?token=[REDACTED]" component=bq`,
			)
		})

		t.Run("smaller3_path_bearing_jdbc_urls_with_slash_passwords", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"path_bearing_jdbc_urls_mask_slash_and_braced_passwords_while_http_matrix_stops_at_slash",
				`level=warn authorization=denied response=403 uri="jdbc:postgresql://host/db;password=/s3cret/path" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:mysql://host:3306/app;password=/s3cret/path;ssl=true" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:postgresql://host/db;password={alpha;tail};ssl=true" component=bq`+"\n"+
					`{"uri":"jdbc:postgresql://host/db;password=/s3cret/path;ssl=true"}`+"\n"+
					`{"msg":"level=warn uri=\"jdbc:postgresql://host/db;password=/s3cret/path;ssl=true\" component=bq"}`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=/s3cret/path;AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:h2:mem:testdb;USER=sa;PASSWORD=sample-secret;DB_CLOSE_DELAY=-1" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:sqlite:/var/data/app.db; password = /s3cret/path ; journal_mode=WAL" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:derby:/data/mydb;create=true;bootPassword=/s3cret/key" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)));user=reader;password=sample-secret" component=bq`+"\n"+
					`{"uri":"jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=/s3cret/path;AUTO_SERVER=TRUE"}`+"\n"+
					`{"msg":"level=warn uri=\"jdbc:derby:/data/mydb;create=true;bootPassword=/s3cret/key\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)));user=reader;password=sample-secret\" component=bq"}`+"\n"+
					`level=info uri="http://example.com/api;token=secret123/next" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="jdbc:postgresql://host/db;password=[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:mysql://host:3306/app;password=[REDACTED];ssl=true" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:postgresql://host/db;password=[REDACTED];ssl=true" component=bq`+"\n"+
					`{"uri":"jdbc:postgresql://host/db;password=[REDACTED];ssl=true"}`+"\n"+
					`{"msg":"level=warn uri=\"jdbc:postgresql://host/db;password=[REDACTED];ssl=true\" component=bq"}`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:h2:mem:testdb;USER=sa;PASSWORD=[REDACTED];DB_CLOSE_DELAY=-1" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:sqlite:/var/data/app.db; password = [REDACTED] ; journal_mode=WAL" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:derby:/data/mydb;create=true;bootPassword=[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)));user=reader;password=[REDACTED]" component=bq`+"\n"+
					`{"uri":"jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE"}`+"\n"+
					`{"msg":"level=warn uri=\"jdbc:derby:/data/mydb;create=true;bootPassword=[REDACTED]\" component=bq"}`+"\n"+
					`{"msg":"level=warn uri=\"jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)));user=reader;password=[REDACTED]\" component=bq"}`+"\n"+
					`level=info uri="http://example.com/api;token=[REDACTED]/next" component=bq`,
			)
		})
	})

	t.Run("round18_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("blocking1_oracle_common_users_and_hash_in_passwords", func(t *testing.T) {
			assertExactParity(
				t,
				"oracle_c_hash_hash_users_and_hash_passwords_masked_while_passwordless_oracle_preserved",
				`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:C##OTEL/FixtureOnly42@db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:reader/pw#123@db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:C##OTEL/pw#123@db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:C##OTEL as sysdba/pw#123@db.example:1521/ORCL" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:C##OTEL/pw#1#2@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)))" component=bq`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:oracle:thin:C##OTEL/pw#1#2@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)))\" component=bq"}`+"\n"+
					`level=warn uri="jdbc:oracle:oci:C##OTEL/FixtureOnly42@db.example:1521/reports" component=bq`+"\n"+
					`{"uri":"jdbc:oracle:thin:C##OTEL/pw#123@db.example:1521/reports"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:oracle:thin:C##OTEL/pw#123@db.example:1521/reports\" component=bq"}`+"\n"+
					`level=info uri="jdbc:oracle:thin:C##OTEL@db.example:1521/reports" component=bq`+"\n"+
					`level=info uri="jdbc:oracle:thin:@db.example:1521/reports" user=alice@example.com component=bq`+"\n"+
					`level=info uri="jdbc:oracle:thin:@db.example:1521/reports#frag" user=alice@example.com component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:C##OTEL/[REDACTED]@db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:reader/[REDACTED]@db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:C##OTEL/[REDACTED]@db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:C##OTEL as sysdba/[REDACTED]@db.example:1521/ORCL" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:C##OTEL/[REDACTED]@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)))" component=bq`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:oracle:thin:C##OTEL/[REDACTED]@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)))\" component=bq"}`+"\n"+
					`level=warn uri="jdbc:oracle:oci:C##OTEL/[REDACTED]@db.example:1521/reports" component=bq`+"\n"+
					`{"uri":"jdbc:oracle:thin:C##OTEL/[REDACTED]@db.example:1521/reports"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:oracle:thin:C##OTEL/[REDACTED]@db.example:1521/reports\" component=bq"}`+"\n"+
					`level=info uri="jdbc:oracle:thin:C##OTEL@db.example:1521/reports" component=bq`+"\n"+
					`level=info uri="jdbc:oracle:thin:@db.example:1521/reports" user=alice@example.com component=bq`+"\n"+
					`level=info uri="jdbc:oracle:thin:@db.example:1521/reports#frag" user=alice@example.com component=bq`,
			)
		})

		t.Run("blocking2_jdbc_spaces_in_values_and_h2_backslash_escaped_semicolon", func(t *testing.T) {
			jsonCases := []struct {
				in   string
				want string
			}{
				{
					in:   `{"level":"warn","authorization":"denied","response":403,"uri":"jdbc:sqlserver://db.example:1433;applicationName=Telemetry Collector;password=sample-secret;encrypt=true"}`,
					want: `{"level":"warn","authorization":"[REDACTED]","response":403,"uri":"jdbc:sqlserver://db.example:1433;applicationName=Telemetry Collector;password=[REDACTED];encrypt=true"}`,
				},
				{
					in:   `{"level":"warn","authorization":"denied","response":403,"uri":"jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=filePwd userPwd;AUTO_SERVER=TRUE"}`,
					want: `{"level":"warn","authorization":"[REDACTED]","response":403,"uri":"jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE"}`,
				},
				{
					in:   `{"level":"warn","authorization":"denied","response":403,"uri":"jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=first\\;second;AUTO_SERVER=TRUE"}`,
					want: `{"level":"warn","authorization":"[REDACTED]","response":403,"uri":"jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE"}`,
				},
				{
					in:   `{"level":"warn","uri":"jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=first\\\\;AUTO_SERVER=TRUE"}`,
					want: `{"level":"warn","uri":"jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE"}`,
				},
				{
					in:   `{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:sqlserver://db.example:1433;applicationName=Telemetry Collector;password=sample-secret;encrypt=true\" component=bq"}`,
					want: `{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:sqlserver://db.example:1433;applicationName=Telemetry Collector;password=[REDACTED];encrypt=true\" component=bq"}`,
				},
				{
					in:   `{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=filePwd userPwd;AUTO_SERVER=TRUE\" component=bq"}`,
					want: `{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE\" component=bq"}`,
				},
				{
					in:   `{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=first\\;second;AUTO_SERVER=TRUE\" component=bq"}`,
					want: `{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE\" component=bq"}`,
				},
				{
					in:   `{"msg":"level=warn uri=\"jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=first\\\\\\\\;AUTO_SERVER=TRUE\" component=bq"}`,
					want: `{"msg":"level=warn uri=\"jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE\" component=bq"}`,
				},
				{
					in:   `{"level":"warn","authorization":"denied","response":403,"uri":"jdbc:sqlserver://db.example:1433;applicationName=Telemetry env=prod;password=sample-secret;encrypt=true"}`,
					want: `{"level":"warn","authorization":"[REDACTED]","response":403,"uri":"jdbc:sqlserver://db.example:1433;applicationName=Telemetry env=prod;password=[REDACTED];encrypt=true"}`,
				},
				{
					in:   `{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:sqlserver://db.example:1433;applicationName=Telemetry env=prod;password=sample-secret;encrypt=true\" component=bq"}`,
					want: `{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:sqlserver://db.example:1433;applicationName=Telemetry env=prod;password=[REDACTED];encrypt=true\" component=bq"}`,
				},
				{
					in:   `{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=filePwd MDEyMzQ1Njc4OWFiY2RlZWY=;AUTO_SERVER=TRUE\" component=bq"}`,
					want: `{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE\" component=bq"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for i, tc := range jsonCases {
				got := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(tc.in+"\n", nil, nil), "\r\n")
				if !json.Valid([]byte(got)) {
					t.Fatalf("json case %d produced invalid JSON: %s", i, got)
				}
				if got != tc.want {
					t.Fatalf("json case %d: got %q, want %q", i, got, tc.want)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"jdbc_spaces_and_h2_escaped_semicolons_masked_across_logfmt_json_and_streaming",
				`level=warn authorization=denied response=403 uri="jdbc:sqlserver://db.example:1433;applicationName=Telemetry Collector;password=sample-secret;encrypt=true" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=filePwd userPwd;AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=filePwd userPwd" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=filePwd MDEyMzQ1Njc4OWFiY2RlZWY=;AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=filePwd user=Pwd99;AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:sqlserver://db.example:1433;applicationName=Telemetry env=prod;password=sample-secret;encrypt=true" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri='jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=filePwd userPwd;AUTO_SERVER=TRUE' component=bq`+"\n"+
					`level=warn uri='jdbc:h2:file:/var/lib/db;AUTO_SERVER=TRUE authorization=secret`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=first\;second;AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=first\\\\;AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn uri=jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=first\\;AUTO_SERVER=TRUE component=bq`+"\n"+
					jsonIn.String()+
					`level=info msg="https://example.com:443; status=200" component=bq`+"\n"+
					`level=info uri="http://example.com/api;token=secret123/next" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example:1433;applicationName=Telemetry Collector;password=[REDACTED];encrypt=true" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:sqlserver://db.example:1433;applicationName=Telemetry env=prod;password=[REDACTED];encrypt=true" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri='jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE' component=bq`+"\n"+
					`level=warn uri='jdbc:h2:file:/var/lib/db;AUTO_SERVER=TRUE authorization=[REDACTED]`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn uri=jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE component=bq`+"\n"+
					jsonWant.String()+
					`level=info msg="https://example.com:443; status=200" component=bq`+"\n"+
					`level=info uri="http://example.com/api;token=[REDACTED]/next" component=bq`,
			)
		})

		t.Run("blocking3_compressed_leading_dot_signed_reset_links", func(t *testing.T) {
			assertExactParity(
				t,
				"compressed_leading_dot_signed_reset_tokens_masked_while_dotfiles_and_non_sensitive_preserved",
				`level=warn authorization=denied response=403 uri="https://app.example/reset/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg.Z9x2yQ.AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/accounts/password-reset/.eJy1234567890abcdef.Zabc12.Sig_1234567890" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/accounts/confirm-email/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg.Sig_abcdef123456" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/reset/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/accounts/password-reset/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg:1tXyZ2:AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/accounts/verify/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg:AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"https://app.example/reset/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg.Z9x2yQ.AbCdEfGhIjKlMnOpQrStUv\" component=bq"}`+"\n"+
					`level=info status=200 uri="/verify/.htaccess" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.gitignore" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.eslintrc.json" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.prettierrc.yaml" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.env.example" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.app.min.js" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.well-known" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.." component=bq`+"\n"+
					`level=info status=200 uri="/verify/." component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/2026-01-01T12:00:00.000Z" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/user:2026.01.15" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/v1.0:app.min.js" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn:oid:1.2.3.4" component=bq`+"\n"+
					`level=info status=200 uri="/api/v1/assets/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg.Z9x2yQ.AbCdEfGh" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="https://app.example/reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/accounts/confirm-email/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/accounts/verify/[REDACTED]" component=bq`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"https://app.example/reset/[REDACTED]\" component=bq"}`+"\n"+
					`level=info status=200 uri="/verify/.htaccess" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.gitignore" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.eslintrc.json" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.prettierrc.yaml" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.env.example" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.app.min.js" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.well-known" component=bq`+"\n"+
					`level=info status=200 uri="/verify/.." component=bq`+"\n"+
					`level=info status=200 uri="/verify/." component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/2026-01-01T12:00:00.000Z" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/user:2026.01.15" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/v1.0:app.min.js" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn:oid:1.2.3.4" component=bq`+"\n"+
					`level=info status=200 uri="/api/v1/assets/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg.Z9x2yQ.AbCdEfGh" component=bq`,
			)
		})

		t.Run("blocking4_quota_remaining_never_exempts_bare_tokens", func(t *testing.T) {
			assertExactParity(
				t,
				"non_token_quota_and_budget_remaining_mask_bare_tokens_while_token_accounting_fields_preserve",
				`level=info msg="código de verificación enviado" quota_remaining=4 tokens=482731`+"\n"+
					`level=info msg="認証コードを送信しました" quota_remaining=4 tokens=482731`+"\n"+
					`level=info msg="código de verificación enviado" budget_remaining=4 tokens=482731`+"\n"+
					`level=info msg="código enviado" rate_limit.budget=4 tokens=482731`+"\n"+
					`level=info event=quota_exceeded tokens=482731`+"\n"+
					`{"level":"info","msg":"código de verificación enviado","quota_remaining":4,"tokens":"482731"}`+"\n"+
					`{"level":"info","quota_remaining":4,"msg":"código de verificación enviado tokens=482731"}`+"\n"+
					`{"msg":"código enviado tokens=482731","usage":{"requests":1}}`+"\n"+
					`{"msg":"tokens=200","usage":{"total_tokens":200}}`+"\n"+
					"level=info quota_tokens=100 tokens=25 component=bq\n"+
					"level=info tokens_remaining=50 tokens=10 component=bq\n"+
					"level=info prompt_tokens=120 completion_tokens=80 tokens=200 component=bq\n",
				`level=info msg="código de verificación enviado" quota_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="認証コードを送信しました" quota_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="código de verificación enviado" budget_remaining=4 tokens=[REDACTED]`+"\n"+
					`level=info msg="código enviado" rate_limit.budget=4 tokens=[REDACTED]`+"\n"+
					`level=info event=quota_exceeded tokens=[REDACTED]`+"\n"+
					`{"level":"info","msg":"código de verificación enviado","quota_remaining":4,"tokens":"[REDACTED]"}`+"\n"+
					`{"level":"info","quota_remaining":4,"msg":"código de verificación enviado tokens=[REDACTED]"}`+"\n"+
					`{"msg":"código enviado tokens=[REDACTED]","usage":{"requests":1}}`+"\n"+
					`{"msg":"tokens=200","usage":{"total_tokens":200}}`+"\n"+
					"level=info quota_tokens=100 tokens=25 component=bq\n"+
					"level=info tokens_remaining=50 tokens=[REDACTED] component=bq\n"+
					"level=info prompt_tokens=120 completion_tokens=80 tokens=200 component=bq",
			)
		})

		t.Run("smaller1_boolean_password_metadata_keys_preserved_while_real_secrets_masked", func(t *testing.T) {
			skTok := strings.Join([]string{"sk", "live", "9988776655"}, "_")
			jsonCases := []struct {
				in   string
				want string
			}{
				{
					in:   `{"has_password":"true","use_password":"false","require_password":"1"}`,
					want: `{"has_password":"true","use_password":"false","require_password":"1"}`,
				},
				{
					in:   `{"msg":"{\"has_password\":\"true\"}"}`,
					want: `{"msg":"{\"has_password\":\"true\"}"}`,
				},
				{
					in:   `{"msg":"level=info has_password=\"true\" use_password='false' component=bq"}`,
					want: `{"msg":"level=info has_password=\"true\" use_password='false' component=bq"}`,
				},
				{
					in:   `{"has_password":"superSecretPass123","use_password":"` + skTok + `"}`,
					want: `{"has_password":"[REDACTED]","use_password":"[REDACTED]"}`,
				},
				{
					in:   `{"reset_password":"true","password":"true","db_password":"1","bootPassword":"1"}`,
					want: `{"reset_password":"[REDACTED]","password":"[REDACTED]","db_password":"[REDACTED]","bootPassword":"[REDACTED]"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for i, tc := range jsonCases {
				got := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(tc.in+"\n", nil, nil), "\r\n")
				if !json.Valid([]byte(got)) {
					t.Fatalf("json case %d produced invalid JSON: %s", i, got)
				}
				if got != tc.want {
					t.Fatalf("json case %d: got %q, want %q", i, got, tc.want)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"has_use_require_password_flags_preserved_while_secret_values_and_password_keys_masked",
				`level=info uri="https://app.example/login?has_password=true&use_password=false&require_password=1" component=bq`+"\n"+
					"level=info has_password=true use_password=false require_password=1 component=bq\n"+
					`level=info uri="https://app.example/login?has_password=`+skTok+`" component=bq`+"\n"+
					"level=info has_password="+skTok+" component=bq\n"+
					"level=info has_password=superSecretPass123 component=bq\n"+
					`level=info uri="https://app.example/login?has_password=superSecretPass123" component=bq`+"\n"+
					`level=info uri="https://app.example/login?db_password=sample-secret&keyStorePassword=sample-secret" component=bq`+"\n"+
					"level=info db_password=sample-secret reset_password=newPass123 component=bq\n"+
					jsonIn.String(),
				`level=info uri="https://app.example/login?has_password=true&use_password=false&require_password=1" component=bq`+"\n"+
					"level=info has_password=true use_password=false require_password=1 component=bq\n"+
					`level=info uri="https://app.example/login?has_password=[REDACTED]" component=bq`+"\n"+
					"level=info has_password=[REDACTED] component=bq\n"+
					"level=info has_password=[REDACTED] component=bq\n"+
					`level=info uri="https://app.example/login?has_password=[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://app.example/login?db_password=[REDACTED]&keyStorePassword=[REDACTED]" component=bq`+"\n"+
					"level=info db_password=[REDACTED] reset_password=[REDACTED] component=bq\n"+
					strings.TrimRight(jsonWant.String(), "\n"),
			)
		})
	})

	t.Run("round19_review_regressions", func(t *testing.T) {
		t.Run("blocking1_oracle_password_punctuation_commas_and_semicolons", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"oracle_passwords_with_commas_semicolons_and_punctuation_masked_while_trailing_fields_preserved",
				`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:reader/Sample,Only47@//db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:reader/Sample;Only47@db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:reader/p@ss,word@db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:reader/Sample,Only47@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)))" component=bq`+"\n"+
					"level=warn uri=jdbc:oracle:thin:reader/Sample,Only47@//db.example:1521/reports component=bq\n"+
					`{"uri":"jdbc:oracle:thin:reader/Sample,Only47@//db.example:1521/reports"}`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:oracle:thin:reader/Sample,Only47@//db.example:1521/reports\" component=bq"}`+"\n"+
					"jdbc:oracle:thin:reader/pw@db.example:1521/ORCL,user=alice@example.com\n"+
					"jdbc:oracle:thin:reader/pw@ORCL,user=alice@example.com\n"+
					"level=info uri=jdbc:oracle:thin:reader@db.example:1521/reports,contact=alice@example.com component=bq\n"+
					"level=warn uri=jdbc:oracle:thin:wallet/prod,contact=alice@example.com component=bq\n"+
					"level=warn uri=jdbc:oracle:thin:wallet/prod;contact=alice@example.com component=bq\n"+
					`level=warn uri="jdbc:oracle:thin:reader/p,k=v@db.example:1521/reports" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:reader/[REDACTED]@//db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:reader/[REDACTED]@db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:reader/[REDACTED]@db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:reader/[REDACTED]@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db.example)(PORT=1521)))" component=bq`+"\n"+
					"level=warn uri=jdbc:oracle:thin:reader/[REDACTED]@//db.example:1521/reports component=bq\n"+
					`{"uri":"jdbc:oracle:thin:reader/[REDACTED]@//db.example:1521/reports"}`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:oracle:thin:reader/[REDACTED]@//db.example:1521/reports\" component=bq"}`+"\n"+
					"jdbc:oracle:thin:reader/[REDACTED]@db.example:1521/ORCL,user=alice@example.com\n"+
					"jdbc:oracle:thin:reader/[REDACTED]@ORCL,user=alice@example.com\n"+
					"level=info uri=jdbc:oracle:thin:reader@db.example:1521/reports,contact=alice@example.com component=bq\n"+
					"level=warn uri=jdbc:oracle:thin:wallet/prod,contact=alice@example.com component=bq\n"+
					"level=warn uri=jdbc:oracle:thin:wallet/prod;contact=alice@example.com component=bq\n"+
					`level=warn uri="jdbc:oracle:thin:reader/[REDACTED]@db.example:1521/reports" component=bq`,
			)
		})

		t.Run("blocking2_percent_encoded_colons_and_dots_in_signed_reset_links", func(t *testing.T) {
			t.Parallel()
			jwtTok := strings.Join([]string{"eyJhbGciOiJFUzI1NiJ9", "eyJzdWIiOiJ1c2VyIn0", "sig123456"}, ".")
			skTok := strings.Join([]string{"sk", "live", "9988776655443322"}, "_")
			assertExactParity(
				t,
				"percent_encoded_django_and_dotted_signed_tokens_masked_while_timestamps_urns_and_non_sensitive_preserved",
				`level=warn authorization=denied response=403 uri="https://app.example/accounts/password-reset/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg%3A1tXyZ2%3AAbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/accounts/verify/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg%3a1tXyZ2%3aAbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/accounts/password-reset/eyJ1c2VyIjoiYSJ9%3A1tXyZ2%3AAbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/accounts/confirm-email/user42%3A1tXyZ2%3AAbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/accounts/password-reset/1700000000%2EAbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/accounts/password-reset/%2EeJyrVkrLz1eyUsoqTVWyUgIAIqQETg%3A1tXyZ2%3AAbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/reset/`+jwtTok+`%3A1" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/reset/`+skTok+`%3A1" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/550e8400-e29b-41d4-a716-446655440000%3A1" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/550e8400-e29b-41d4-a716-446655440000:1" component=bq`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"https://app.example/accounts/password-reset/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg%3A1tXyZ2%3AAbCdEfGhIjKlMnOpQrStUv\" component=bq"}`+"\n"+
					`level=info status=200 uri="https://app.example/verify/2026-01-01T12%3A00%3A00.000Z" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn%3Aoid%3A1.2.3.4" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn%3Auuid%3A550e8400-e29b-41d4-a716-446655440000" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn:uuid:550e8400-e29b-41d4-a716-446655440000" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/user%3Aaccount-management" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/step:email-verification" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/v1%3A2" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/.eslintrc.json" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/api/v1/assets/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg%3A1tXyZ2%3AAbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="https://app.example/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/accounts/verify/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/accounts/confirm-email/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/reset/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/reset/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"https://app.example/accounts/password-reset/[REDACTED]\" component=bq"}`+"\n"+
					`level=info status=200 uri="https://app.example/verify/2026-01-01T12%3A00%3A00.000Z" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn%3Aoid%3A1.2.3.4" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn%3Auuid%3A550e8400-e29b-41d4-a716-446655440000" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn:uuid:550e8400-e29b-41d4-a716-446655440000" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/user%3Aaccount-management" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/step:email-verification" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/v1%3A2" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/.eslintrc.json" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/api/v1/assets/.eJyrVkrLz1eyUsoqTVWyUgIAIqQETg%3A1tXyZ2%3AAbCdEfGhIjKlMnOpQrStUv" component=bq`,
			)
		})

		t.Run("blocking3_quoted_logfmt_h2_doubled_backslash_semicolon", func(t *testing.T) {
			t.Parallel()
			jsonCases := []struct {
				in   string
				want string
			}{
				{
					in:   `{"level":"warn","authorization":"denied","response":403,"uri":"jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=file\\; ExampleUser47;AUTO_SERVER=TRUE"}`,
					want: `{"level":"warn","authorization":"[REDACTED]","response":403,"uri":"jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE"}`,
				},
				{
					in:   `{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=file\\\\; ExampleUser47;AUTO_SERVER=TRUE\" component=bq"}`,
					want: `{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE\" component=bq"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for i, tc := range jsonCases {
				got := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(tc.in+"\n", nil, nil), "\r\n")
				if !json.Valid([]byte(got)) {
					t.Fatalf("json case %d produced invalid JSON: %s", i, got)
				}
				if got != tc.want {
					t.Fatalf("json case %d: got %q, want %q", i, got, tc.want)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"logfmt_escaped_doubled_backslash_h2_passwords_masked_in_full",
				`level=warn authorization=denied response=403 uri="jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=file\\; ExampleUser47;AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=file\\; user=Pwd47;AUTO_SERVER=TRUE" component=bq`+"\n"+
					jsonIn.String(),
				`level=warn authorization=[REDACTED] response=403 uri="jdbc:h2:file:/var/lib/db;CIPHER=AES;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:h2:file:/var/lib/db;USER=sa;PASSWORD=[REDACTED];AUTO_SERVER=TRUE" component=bq`+"\n"+
					strings.TrimRight(jsonWant.String(), "\n"),
			)
		})

		t.Run("blocking4_billing_and_budget_actions_never_exempt_bare_tokens", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"non_token_billing_budget_and_usage_actions_mask_bare_tokens_while_token_accounting_events_preserve",
				`action=update_billing_address detail="código de verificación enviado" tokens=462715`+"\n"+
					`action=create_budget detail="código enviado" tokens=462715`+"\n"+
					`level=info event=billing_updated tokens=462715`+"\n"+
					`level=info event=budget_alert tokens=462715`+"\n"+
					`level=info action=update_usage_settings tokens=462715`+"\n"+
					`{"action":"update_billing_address","msg":"código de verificación enviado tokens=462715"}`+"\n"+
					"level=info event=prompt_usage tokens=1500\n"+
					"level=info event=token_usage tokens=1500\n"+
					"level=info event=llm_usage tokens=1500\n"+
					"level=info event=rate_limit_budget tokens=500\n",
				`action=update_billing_address detail="código de verificación enviado" tokens=[REDACTED]`+"\n"+
					`action=create_budget detail="código enviado" tokens=[REDACTED]`+"\n"+
					`level=info event=billing_updated tokens=[REDACTED]`+"\n"+
					`level=info event=budget_alert tokens=[REDACTED]`+"\n"+
					`level=info action=update_usage_settings tokens=[REDACTED]`+"\n"+
					`{"action":"update_billing_address","msg":"código de verificación enviado tokens=[REDACTED]"}`+"\n"+
					"level=info event=prompt_usage tokens=1500\n"+
					"level=info event=token_usage tokens=1500\n"+
					"level=info event=llm_usage tokens=1500\n"+
					"level=info event=rate_limit_budget tokens=500",
			)
		})

		t.Run("smaller1_user_agent_oauth2_proxy_preserves_trace_ids", func(t *testing.T) {
			t.Parallel()
			traceHex := "0123456789abcdef0123456789abcdef"
			assertExactParity(
				t,
				"benign_oauth2_proxy_metadata_preserves_trace_ids_while_real_oauth_endpoints_still_redact",
				"level=info user_agent=oauth2-proxy trace_id="+traceHex+" path=/api/v1/traces/"+traceHex+"\n"+
					`level=info user_agent="Mozilla/5.0 (compatible; oauth2-proxy/7.6)" path=/api/v1/traces/`+traceHex+"\n"+
					`{"level":"info","http.user_agent":"oauth2-proxy/7.6","path":"/api/v1/traces/`+traceHex+`"}`+"\n"+
					`{"level":"info","http.user_agent":"Mozilla/5.0 (X11; Linux x86_64) oauth2-proxy/7.6","path":"/api/v1/traces/`+traceHex+`"}`+"\n"+
					`{"level":"info","http.user_agent":"Mozilla/5.0 (+https://example.com/bot) oauth2-proxy/7.6","path":"/api/v1/traces/`+traceHex+`"}`+"\n"+
					"level=info component=oauth2-proxy path=/api/v1/traces/"+traceHex+"\n"+
					`level=warn path=/oauth/token uri="/v1/custom/`+traceHex+`"`+"\n"+
					`level=warn provider=oauth uri="/v1/custom/`+traceHex+`"`+"\n"+
					`level=warn msg="oauth token exchange failed" uri="/v1/custom/`+traceHex+`"`+"\n"+
					`level=warn component=gateway POST /oauth/token uri="/v1/custom/`+traceHex+`"`+"\n"+
					`level=warn user_agent=curl/8.4 oidc callback failed uri="/v1/custom/`+traceHex+`"`+"\n"+
					`level=warn component="gateway" POST /oauth/token uri="/v1/custom/`+traceHex+`"`+"\n",
				"level=info user_agent=oauth2-proxy trace_id="+traceHex+" path=/api/v1/traces/"+traceHex+"\n"+
					`level=info user_agent="Mozilla/5.0 (compatible; oauth2-proxy/7.6)" path=/api/v1/traces/`+traceHex+"\n"+
					`{"level":"info","http.user_agent":"oauth2-proxy/7.6","path":"/api/v1/traces/`+traceHex+`"}`+"\n"+
					`{"level":"info","http.user_agent":"Mozilla/5.0 (X11; Linux x86_64) oauth2-proxy/7.6","path":"/api/v1/traces/`+traceHex+`"}`+"\n"+
					`{"level":"info","http.user_agent":"Mozilla/5.0 (+https://example.com/bot) oauth2-proxy/7.6","path":"/api/v1/traces/`+traceHex+`"}`+"\n"+
					"level=info component=oauth2-proxy path=/api/v1/traces/"+traceHex+"\n"+
					`level=warn path=/oauth/token uri="/v1/custom/[REDACTED]"`+"\n"+
					`level=warn provider=oauth uri="/v1/custom/[REDACTED]"`+"\n"+
					`level=warn msg="oauth token exchange failed" uri="/v1/custom/[REDACTED]"`+"\n"+
					`level=warn component=gateway POST /oauth/token uri="/v1/custom/[REDACTED]"`+"\n"+
					`level=warn user_agent=curl/8.4 oidc callback failed uri="/v1/custom/[REDACTED]"`+"\n"+
					`level=warn component="gateway" POST /oauth/token uri="/v1/custom/[REDACTED]"`,
			)
		})

		t.Run("smaller2_x_quota_tokens_header_redacted_while_quota_tokens_counter_preserved", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"header_prefixed_quota_tokens_masked_while_metric_quota_tokens_preserved",
				"level=info x-quota-tokens=sample-secret component=bq\n"+
					`{"x-quota-tokens":"sample-secret","component":"bq"}`+"\n"+
					`{"headers":{"quota_tokens":"sample-secret"}}`+"\n"+
					`{"http.request.header.quota-tokens":"sample-secret"}`+"\n"+
					`{"headers.quota_tokens":"sample-secret"}`+"\n"+
					`{"msg":"{\"http.request.header.quota-tokens\":\"sample-secret\"}"}`+"\n"+
					`level=info msg="código de verificación enviado" http.request.header.prompt_tokens=100 tokens=462715`+"\n"+
					"level=info http.request.header.x-quota-tokens=sample-secret component=bq\n"+
					"level=info http.request.header.quota-tokens=sample-secret component=bq\n"+
					"level=info quota_tokens=sample-secret component=bq\n"+
					`{"quota_tokens":100}`+"\n"+
					"level=info quota_tokens=100 tokens=25 component=bq\n",
				"level=info x-quota-tokens=[REDACTED] component=bq\n"+
					`{"x-quota-tokens":"[REDACTED]","component":"bq"}`+"\n"+
					`{"headers":{"quota_tokens":"[REDACTED]"}}`+"\n"+
					`{"http.request.header.quota-tokens":"[REDACTED]"}`+"\n"+
					`{"headers.quota_tokens":"[REDACTED]"}`+"\n"+
					`{"msg":"{\"http.request.header.quota-tokens\":\"[REDACTED]\"}"}`+"\n"+
					`level=info msg="código de verificación enviado" http.request.header.prompt_tokens=[REDACTED] tokens=[REDACTED]`+"\n"+
					"level=info http.request.header.x-quota-tokens=[REDACTED] component=bq\n"+
					"level=info http.request.header.quota-tokens=[REDACTED] component=bq\n"+
					"level=info quota_tokens=[REDACTED] component=bq\n"+
					`{"quota_tokens":100}`+"\n"+
					"level=info quota_tokens=100 tokens=25 component=bq",
			)
		})

		t.Run("smaller3_oracle_jdbc_repeated_prefixes_linear_scan", func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				prefix string
			}{
				{name: "repeated_thin_prefixes", prefix: "jdbc:oracle:thin:"},
				{name: "repeated_thin_user_no_slash", prefix: "jdbc:oracle:thin:reader"},
				{name: "repeated_thin_user_slash", prefix: "jdbc:oracle:thin:u/"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					// Space-separate the repeated failed-candidate prefixes from the valid trailing
					// Oracle URL so every prefix must fail without hitting the valid credential.
					smallIn := strings.Repeat(tc.prefix, 400) + " jdbc:oracle:thin:reader/TailSecret47@db.example:1521/reports"
					largeIn := strings.Repeat(tc.prefix, 4000) + " jdbc:oracle:thin:reader/TailSecret47@db.example:1521/reports"

					var scanBytes int
					origHook := testOracleJDBCScanBytesHook
					testOracleJDBCScanBytesHook = func(n int) {
						scanBytes += n
					}
					defer func() { testOracleJDBCScanBytesHook = origHook }()

					scanBytes = 0
					smallGot := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(smallIn+"\n", nil, nil), "\r\n")
					smallBytes := scanBytes

					scanBytes = 0
					largeGot := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(largeIn+"\n", nil, nil), "\r\n")
					largeBytes := scanBytes

					if strings.Contains(smallGot, "TailSecret47") || !strings.Contains(smallGot, "[REDACTED]@db.example:1521/reports") {
						t.Fatalf("small %s did not redact trailing Oracle password", tc.name)
					}
					if strings.Contains(largeGot, "TailSecret47") || !strings.Contains(largeGot, "[REDACTED]@db.example:1521/reports") {
						t.Fatalf("large %s did not redact trailing Oracle password", tc.name)
					}
					t.Logf("oracle_jdbc_scan(%s): n=400 bytes=%d, n=4000 bytes=%d (ratio=%.2fx)", tc.name, smallBytes, largeBytes, float64(largeBytes)/float64(max(smallBytes, 1)))
					if smallBytes <= 0 || largeBytes > smallBytes*20 {
						t.Fatalf("Oracle JDBC scan (%s) exceeded linear bound: n=400=%d n=4000=%d (max=%d)", tc.name, smallBytes, largeBytes, smallBytes*20)
					}
				})
			}
		})
	})

	t.Run("round20_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("blocking1_prompt_for_token_events_never_exempt_bare_tokens", func(t *testing.T) {
			assertExactParity(
				t,
				"prompt_for_token_and_action_token_events_mask_bare_tokens_while_accounting_events_preserve",
				`event=prompt_for_token msg="verification code sent" tokens=482731`+"\n"+
					`event=prompt_for_token msg="código de verificación enviado" tokens=482731`+"\n"+
					`event=prompt_token msg="código enviado" tokens=482731`+"\n"+
					`event=prompt_for_tokens msg="código enviado" tokens=482731`+"\n"+
					`event=request_token msg="código enviado" tokens=482731`+"\n"+
					`event=send_token msg="código enviado" tokens=482731`+"\n"+
					`event=enter_token msg="código enviado" tokens=482731`+"\n"+
					`event=token_used msg="código enviado" tokens=482731`+"\n"+
					`{"event":"prompt_for_token","msg":"código de verificación enviado tokens=482731"}`+"\n"+
					"level=info event=prompt_usage tokens=1500\n"+
					"level=info event=token_usage tokens=1500\n"+
					"level=info event=llm_usage tokens=1500\n"+
					"level=info event=token_count tokens=1500\n"+
					"level=info event=rate_limit_budget tokens=500\n",
				`event=prompt_for_token msg="verification code sent" tokens=[REDACTED]`+"\n"+
					`event=prompt_for_token msg="código de verificación enviado" tokens=[REDACTED]`+"\n"+
					`event=prompt_token msg="código enviado" tokens=[REDACTED]`+"\n"+
					`event=prompt_for_tokens msg="código enviado" tokens=[REDACTED]`+"\n"+
					`event=request_token msg="código enviado" tokens=[REDACTED]`+"\n"+
					`event=send_token msg="código enviado" tokens=[REDACTED]`+"\n"+
					`event=enter_token msg="código enviado" tokens=[REDACTED]`+"\n"+
					`event=token_used msg="código enviado" tokens=[REDACTED]`+"\n"+
					`{"event":"prompt_for_token","msg":"código de verificación enviado tokens=[REDACTED]"}`+"\n"+
					"level=info event=prompt_usage tokens=1500\n"+
					"level=info event=token_usage tokens=1500\n"+
					"level=info event=llm_usage tokens=1500\n"+
					"level=info event=token_count tokens=1500\n"+
					"level=info event=rate_limit_budget tokens=500",
			)
		})

		t.Run("blocking2_oracle_quoted_passwords_with_spaces", func(t *testing.T) {
			jsonCases := []struct {
				in   string
				want string
			}{
				{
					in:   `{"level":"warn","authorization":"denied","response":403,"uri":"jdbc:oracle:thin:reader/\"Fixture Pass47\"@//db.example:1521/reports"}`,
					want: `{"level":"warn","authorization":"[REDACTED]","response":403,"uri":"jdbc:oracle:thin:reader/\"[REDACTED]\"@//db.example:1521/reports"}`,
				},
				{
					in:   `{"level":"warn","uri":"jdbc:oracle:thin:\"sys as sysdba\"/\"Fixture @ Pass47\"@//db.example:1521/ORCL"}`,
					want: `{"level":"warn","uri":"jdbc:oracle:thin:\"sys as sysdba\"/\"[REDACTED]\"@//db.example:1521/ORCL"}`,
				},
				{
					in:   `{"msg":"level=warn authorization=denied response=403 uri=\"jdbc:oracle:thin:reader/\\\"Fixture Pass47\\\"@//db.example:1521/reports\" component=bq"}`,
					want: `{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"jdbc:oracle:thin:reader/\\\"[REDACTED]\\\"@//db.example:1521/reports\" component=bq"}`,
				},
				{
					in:   `{"msg":"level=warn uri='jdbc:oracle:thin:reader/\"Fixture Pass47\"@//db.example:1521/reports' component=bq"}`,
					want: `{"msg":"level=warn uri='jdbc:oracle:thin:reader/\"[REDACTED]\"@//db.example:1521/reports' component=bq"}`,
				},
				{
					in:   `{"uri":"jdbc:oracle:thin:reader/\"unclosed pass","component":"bq"}`,
					want: `{"uri":"jdbc:oracle:thin:reader/\"unclosed pass","component":"bq"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for i, tc := range jsonCases {
				got := strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(tc.in+"\n", nil, nil), "\r\n")
				if !json.Valid([]byte(got)) {
					t.Fatalf("json case %d produced invalid JSON: %s", i, got)
				}
				if got != tc.want {
					t.Fatalf("json case %d: got %q, want %q", i, got, tc.want)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"oracle_quoted_passwords_with_spaces_and_at_signs_masked_across_all_quoting_forms",
				`level=warn authorization=denied response=403 uri='jdbc:oracle:thin:reader/"Fixture Pass47"@//db.example:1521/reports' component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri='jdbc:oracle:thin:reader/"Fixture @ Pass47"@//db.example:1521/reports' component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri='jdbc:oracle:thin:"sys as sysdba"/"Fixture Pass47"@//db.example:1521/ORCL' component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:reader/\"Fixture Pass47\"@//db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri=jdbc:oracle:thin:reader/"Fixture Pass47"@//db.example:1521/reports component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri=jdbc:oracle:thin:"C##OTEL"/"Fixture Pass47"@//db.example:1521/reports component=bq`+"\n"+
					jsonIn.String(),
				`level=warn authorization=[REDACTED] response=403 uri='jdbc:oracle:thin:reader/"[REDACTED]"@//db.example:1521/reports' component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri='jdbc:oracle:thin:reader/"[REDACTED]"@//db.example:1521/reports' component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri='jdbc:oracle:thin:"sys as sysdba"/"[REDACTED]"@//db.example:1521/ORCL' component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:reader/\"[REDACTED]\"@//db.example:1521/reports" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri=jdbc:oracle:thin:reader/"[REDACTED]"@//db.example:1521/reports component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri=jdbc:oracle:thin:"C##OTEL"/"[REDACTED]"@//db.example:1521/reports component=bq`+"\n"+
					strings.TrimRight(jsonWant.String(), "\n"),
			)
		})

		t.Run("blocking2_unclosed_quoted_oracle_username_breaks_at_next_prefix", func(t *testing.T) {
			jsonCases := []struct {
				name string
				in   string
				want string
			}{
				{
					name: "json_msg_unclosed_quoted_username_then_valid_quoted_oracle",
					in:   `{"level":"warn","authorization":"denied","response":403,"msg":"first=jdbc:oracle:thin:\"u1 second=jdbc:oracle:thin:\"u2\"/RealSecret47@db.example:1521/ORCL"}`,
					want: `{"level":"warn","authorization":"[REDACTED]","response":403,"msg":"first=jdbc:oracle:thin:\"u1 second=jdbc:oracle:thin:\"u2\"/[REDACTED]@db.example:1521/ORCL"}`,
				},
				{
					name: "json_adjacent_fields_unclosed_quoted_username_then_valid_quoted_oracle",
					in:   `{"a":"jdbc:oracle:thin:\"u1","b":"jdbc:oracle:thin:\"u2\"/RealSecret47@db.example:1521/ORCL"}`,
					want: `{"a":"jdbc:oracle:thin:\"u1","b":"jdbc:oracle:thin:\"u2\"/[REDACTED]@db.example:1521/ORCL"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for _, tc := range jsonCases {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
				if got != tc.want {
					t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
				}
				if !json.Valid([]byte(got)) {
					t.Fatalf("%s: sanitized JSON invalid: %s", tc.name, got)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"unclosed_quoted_oracle_username_does_not_skip_next_oracle_prefix",
				`level=warn authorization=denied response=403 msg='first=jdbc:oracle:thin:"u1 second=jdbc:oracle:thin:"u2"/RealSecret47@db.example:1521/ORCL' component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri='jdbc:oracle:thin:"u""2"/RealSecret47@db.example:1521/ORCL' component=bq`+"\n"+
					jsonIn.String(),
				`level=warn authorization=[REDACTED] response=403 msg='first=jdbc:oracle:thin:"u1 second=jdbc:oracle:thin:"u2"/[REDACTED]@db.example:1521/ORCL' component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri='jdbc:oracle:thin:"u""2"/[REDACTED]@db.example:1521/ORCL' component=bq`+"\n"+
					strings.TrimRight(jsonWant.String(), "\n"),
			)
		})

		t.Run("blocking3_email_signed_verification_links_with_colon_and_dot", func(t *testing.T) {
			hexSig := "0123456789abcdef0123456789abcdef"
			jsonDotIn := `{"uri":"https://app.example/verify/reader%40example.invalid.1tXyZ2.AbCdEfGhIjKlMnOpQrStUv","msg":"uri=\"https://app.example/verify/reader@example.invalid.1tXyZ2.AbCdEfGhIjKlMnOpQrStUv\""}`
			jsonDotWant := `{"uri":"https://app.example/verify/[REDACTED]","msg":"uri=\"https://app.example/verify/[REDACTED]\""}`
			if got := sanitizeCollectorDiagnosticsWithExporterID(jsonDotIn, nil, nil); got != jsonDotWant {
				t.Fatalf("json dot-separated email-signed link:\ngot:  %q\nwant: %q", got, jsonDotWant)
			} else if !json.Valid([]byte(got)) {
				t.Fatalf("json dot-separated email-signed link produced invalid JSON: %s", got)
			}
			assertExactParity(
				t,
				"email_signed_links_with_colon_and_dot_masked_while_bare_emails_timestamps_urns_and_slugs_preserved",
				`level=warn authorization=denied response=403 uri="https://app.example/verify/reader%40example.invalid%3A1tXyZ2%3AAbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/verify/reader@example.invalid:1tXyZ2:AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/verify/reader%40example.invalid.1tXyZ2.AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/reader%40example.invalid.1tXyZ2.AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/verify/reader@example.invalid.1tXyZ2.AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/reader@example.invalid.1tXyZ2.AbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/verify/reader%40example.invalid%2E1tXyZ2%2EAbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/reader%40example.invalid%2E1tXyZ2%2EAbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/accounts/password-reset/alice.smith%40corp.example%3A1tXyZ2%3AAbCdEfGhIjKlMnOpQrStUv" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/verify/reader@example.invalid:1700000000:`+hexSig+`" component=bq`+"\n"+
					`{"msg":"level=warn authorization=denied response=403 uri=\"https://app.example/verify/reader%40example.invalid%3A1tXyZ2%3AAbCdEfGhIjKlMnOpQrStUv\" component=bq"}`+"\n"+
					jsonDotIn+"\n"+
					`level=info status=200 uri="https://app.example/verify/reader@example.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/reader%40example.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith@sub.corp.example.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith%40sub.corp.example.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith@example.very-long-domain-name.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith@sub.very-long-domain-name" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/2026-01-01T12:00:00.000Z" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/2026-01-01T12%3A00%3A00.000Z" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/user:2026.01.15" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/v1.0:app.min.js" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn:oid:1.2.3.4" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn%3Auuid%3A550e8400-e29b-41d4-a716-446655440000" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/user%3Aaccount-management" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/step:email-verification" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/accounts/password-reset/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`{"msg":"level=warn authorization=[REDACTED] response=403 uri=\"https://app.example/verify/[REDACTED]\" component=bq"}`+"\n"+
					jsonDotWant+"\n"+
					`level=info status=200 uri="https://app.example/verify/reader@example.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/reader%40example.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith@sub.corp.example.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith%40sub.corp.example.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith@example.very-long-domain-name.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith@sub.very-long-domain-name" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/2026-01-01T12:00:00.000Z" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/2026-01-01T12%3A00%3A00.000Z" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/user:2026.01.15" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/v1.0:app.min.js" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn:oid:1.2.3.4" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn%3Auuid%3A550e8400-e29b-41d4-a716-446655440000" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/user%3Aaccount-management" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/step:email-verification" component=bq`,
			)
		})

		t.Run("smaller1_webhook_static_verify_preserved_while_capability_tokens_masked", func(t *testing.T) {
			slackHost := strings.Join([]string{"hooks", "slack", "com"}, ".")
			slackPath := strings.Join([]string{"", "services", "T00000000", "B00000000", strings.Repeat("X", 24)}, "/")
			assertExactParity(
				t,
				"benign_webhook_verify_url_preserved_while_subdomain_and_capability_webhook_urls_masked",
				"Authorization: Webhook https://hooks.example.invalid/verify\n"+
					"Authorization: Webhook https://hooks.example.invalid/status\n"+
					"Authorization: Webhook https://hooks.example.invalid/v1/AbCdEfGh12345678\n"+
					"Authorization: Webhook https://secretkey.hooks.example.invalid/verify\n"+
					"Authorization: Webhook https://"+slackHost+slackPath+"\n"+
					"Authorization: Bearer sample_bearer_token_99\n",
				"Authorization: Webhook https://hooks.example.invalid/verify\n"+
					"Authorization: Webhook https://hooks.example.invalid/status\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: [REDACTED]\n"+
					"Authorization: Bearer [REDACTED]",
			)
		})
	})

	t.Run("round21_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("blocking1_oracle_oci_local_bequeath_passwords", func(t *testing.T) {
			jsonCases := []struct {
				name string
				in   string
				want string
			}{
				{
					name: "json_uri_oci_bequeath_unquoted_slash_at",
					in:   `{"level":"warn","uri":"jdbc:oracle:oci:reader/SecretPass47/@"}`,
					want: `{"level":"warn","uri":"jdbc:oracle:oci:reader/[REDACTED]/@"}`,
				},
				{
					name: "json_uri_oci8_bequeath_unquoted_at",
					in:   `{"level":"warn","uri":"jdbc:oracle:oci8:reader/SecretPass47@"}`,
					want: `{"level":"warn","uri":"jdbc:oracle:oci8:reader/[REDACTED]@"}`,
				},
				{
					name: "json_uri_oci_bequeath_quoted_password_slash_at",
					in:   `{"level":"warn","uri":"jdbc:oracle:oci:reader/\"Fixture Pass47\"/@"}`,
					want: `{"level":"warn","uri":"jdbc:oracle:oci:reader/\"[REDACTED]\"/@"}`,
				},
				{
					name: "json_msg_oci_bequeath_nested_quoted_password_slash_at",
					in:   `{"level":"warn","msg":"uri=\"jdbc:oracle:oci:reader/\\\"Fixture Pass47\\\"/@\" component=bq"}`,
					want: `{"level":"warn","msg":"uri=\"jdbc:oracle:oci:reader/\\\"[REDACTED]\\\"/@\" component=bq"}`,
				},
				{
					name: "json_msg_oci_bequeath_unquoted_slash_at",
					in:   `{"level":"warn","msg":"uri=\"jdbc:oracle:oci:reader/SecretPass47/@\" component=bq"}`,
					want: `{"level":"warn","msg":"uri=\"jdbc:oracle:oci:reader/[REDACTED]/@\" component=bq"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for _, tc := range jsonCases {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
				if got != tc.want {
					t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
				}
				if !json.Valid([]byte(got)) {
					t.Fatalf("%s: sanitized JSON invalid: %s", tc.name, got)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"oracle_oci_bequeath_unquoted_and_quoted_passwords_masked_while_external_auth_preserved",
				`level=warn uri="jdbc:oracle:oci:reader/SecretPass47/@" component=bq`+"\n"+
					`level=warn uri='jdbc:oracle:oci:reader/SecretPass47/@' component=bq`+"\n"+
					`level=warn uri=jdbc:oracle:oci:reader/SecretPass47/@ component=bq`+"\n"+
					`level=warn uri=jdbc:oracle:oci:reader/SecretPass47/@`+"\n"+
					`level=warn uri="jdbc:oracle:oci8:reader/SecretPass47/@" component=bq`+"\n"+
					`level=warn uri="jdbc:oracle:oci:reader/SecretPass47@" component=bq`+"\n"+
					`level=warn uri="jdbc:oracle:oci:reader/Sec@ret47/@" component=bq`+"\n"+
					`level=warn uri='jdbc:oracle:oci:reader/"Fixture Pass47"/@' component=bq`+"\n"+
					`level=warn uri='jdbc:oracle:oci:reader/"Fixture Pass47"@' component=bq`+"\n"+
					`level=warn uri="jdbc:oracle:oci:reader/\"Fixture Pass47\"/@" component=bq`+"\n"+
					`level=warn uri='jdbc:oracle:oci:"sys as sysdba"/"Fixture Pass47"/@' component=bq`+"\n"+
					`level=warn uri="jdbc:oracle:oci:sys as sysdba/SecretPass47/@" component=bq`+"\n"+
					`level=warn msg='uri=jdbc:oracle:oci:reader/SecretPass47/@' component=bq`+"\n"+
					`level=info uri="jdbc:oracle:oci:/@" component=bq`+"\n"+
					`level=info uri="jdbc:oracle:oci:reader//@" component=bq`+"\n"+
					jsonIn.String(),
				`level=warn uri="jdbc:oracle:oci:reader/[REDACTED]/@" component=bq`+"\n"+
					`level=warn uri='jdbc:oracle:oci:reader/[REDACTED]/@' component=bq`+"\n"+
					`level=warn uri=jdbc:oracle:oci:reader/[REDACTED]/@ component=bq`+"\n"+
					`level=warn uri=jdbc:oracle:oci:reader/[REDACTED]/@`+"\n"+
					`level=warn uri="jdbc:oracle:oci8:reader/[REDACTED]/@" component=bq`+"\n"+
					`level=warn uri="jdbc:oracle:oci:reader/[REDACTED]@" component=bq`+"\n"+
					`level=warn uri="jdbc:oracle:oci:reader/[REDACTED]/@" component=bq`+"\n"+
					`level=warn uri='jdbc:oracle:oci:reader/"[REDACTED]"/@' component=bq`+"\n"+
					`level=warn uri='jdbc:oracle:oci:reader/"[REDACTED]"@' component=bq`+"\n"+
					`level=warn uri="jdbc:oracle:oci:reader/\"[REDACTED]\"/@" component=bq`+"\n"+
					`level=warn uri='jdbc:oracle:oci:"sys as sysdba"/"[REDACTED]"/@' component=bq`+"\n"+
					`level=warn uri="jdbc:oracle:oci:sys as sysdba/[REDACTED]/@" component=bq`+"\n"+
					`level=warn msg='uri=jdbc:oracle:oci:reader/[REDACTED]/@' component=bq`+"\n"+
					`level=info uri="jdbc:oracle:oci:/@" component=bq`+"\n"+
					`level=info uri="jdbc:oracle:oci:reader//@" component=bq`+"\n"+
					strings.TrimRight(jsonWant.String(), "\n"),
			)
		})

		t.Run("blocking2_credential_prompt_events_veto_sibling_counters", func(t *testing.T) {
			jsonCases := []struct {
				name string
				in   string
				want string
			}{
				{
					name: "json_prompt_for_token_vetoes_tokens_remaining_in_msg",
					in:   `{"event":"prompt_for_token","tokens_remaining":2,"msg":"código de verificación enviado tokens=482731"}`,
					want: `{"event":"prompt_for_token","tokens_remaining":2,"msg":"código de verificación enviado tokens=[REDACTED]"}`,
				},
				{
					name: "json_tokens_remaining_before_prompt_for_token_vetoed_in_msg",
					in:   `{"tokens_remaining":2,"event":"prompt_for_token","msg":"tokens=482731"}`,
					want: `{"tokens_remaining":2,"event":"prompt_for_token","msg":"tokens=[REDACTED]"}`,
				},
				{
					name: "json_prompt_for_token_string_tokens_redacted",
					in:   `{"event":"prompt_for_token","tokens_remaining":2,"msg":"código de verificación enviado","tokens":"482731"}`,
					want: `{"event":"prompt_for_token","tokens_remaining":2,"msg":"código de verificación enviado","tokens":"[REDACTED]"}`,
				},
				{
					name: "json_embedded_prompt_for_token_in_msg_vetoes_tokens_remaining",
					in:   `{"tokens_remaining":2,"msg":"event=prompt_for_token tokens=482731"}`,
					want: `{"tokens_remaining":2,"msg":"event=prompt_for_token tokens=[REDACTED]"}`,
				},
				{
					name: "json_llm_usage_with_tokens_remaining_preserved",
					in:   `{"event":"llm_usage","tokens_remaining":2,"msg":"tokens=482731"}`,
					want: `{"event":"llm_usage","tokens_remaining":2,"msg":"tokens=482731"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for _, tc := range jsonCases {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
				if got != tc.want {
					t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
				}
				if !json.Valid([]byte(got)) {
					t.Fatalf("%s: sanitized JSON invalid: %s", tc.name, got)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"credential_prompt_and_verification_events_veto_sibling_accounting_counters_while_llm_accounting_preserved",
				`event=prompt_for_token tokens_remaining=2 msg="código de verificación enviado" tokens=482731`+"\n"+
					`tokens_remaining=2 event=prompt_for_token tokens=482731`+"\n"+
					`event=token_used tokens_remaining=2 tokens=482731`+"\n"+
					`event=request_token prompt_tokens=10 tokens=482731`+"\n"+
					`event=verify_user tokens_remaining=2 tokens=482731`+"\n"+
					`action=confirm_email total_tokens=5 tokens=482731`+"\n"+
					`event=prompt_user_factor tokens_remaining=2 tokens=482731`+"\n"+
					`event=llm_usage tokens_remaining=2 tokens=482731`+"\n"+
					`event=prompt_tokens_counted tokens_remaining=2 tokens=482731`+"\n"+
					`event=rate_limit_budget tokens_remaining=2 tokens=100`+"\n"+
					`event=request_completed prompt_tokens=10 completion_tokens=20 tokens=30`+"\n"+
					`event=prompt_completed prompt_tokens=10 completion_tokens=20 tokens=30`+"\n"+
					jsonIn.String(),
				`event=prompt_for_token tokens_remaining=2 msg="código de verificación enviado" tokens=[REDACTED]`+"\n"+
					`tokens_remaining=2 event=prompt_for_token tokens=[REDACTED]`+"\n"+
					`event=token_used tokens_remaining=2 tokens=[REDACTED]`+"\n"+
					`event=request_token prompt_tokens=10 tokens=[REDACTED]`+"\n"+
					`event=verify_user tokens_remaining=2 tokens=[REDACTED]`+"\n"+
					`action=confirm_email total_tokens=5 tokens=[REDACTED]`+"\n"+
					`event=prompt_user_factor tokens_remaining=2 tokens=[REDACTED]`+"\n"+
					`event=llm_usage tokens_remaining=2 tokens=482731`+"\n"+
					`event=prompt_tokens_counted tokens_remaining=2 tokens=482731`+"\n"+
					`event=rate_limit_budget tokens_remaining=2 tokens=100`+"\n"+
					`event=request_completed prompt_tokens=10 completion_tokens=20 tokens=30`+"\n"+
					`event=prompt_completed prompt_tokens=10 completion_tokens=20 tokens=30`+"\n"+
					strings.TrimRight(jsonWant.String(), "\n"),
			)
		})

		t.Run("blocking3_servlet_matrix_params_on_verification_paths", func(t *testing.T) {
			jsonCases := []struct {
				name string
				in   string
				want string
			}{
				{
					name: "json_uri_verify_code_with_jsessionid",
					in:   `{"uri":"https://app.example/verify/762015;jsessionid=ReviewSession42"}`,
					want: `{"uri":"https://app.example/verify/[REDACTED];jsessionid=[REDACTED]"}`,
				},
				{
					name: "json_uri_verify_code_with_unicode_semicolon_jsessionid",
					in:   `{"uri":"https://app.example/verify/762015\u003bjsessionid=ReviewSession42"}`,
					want: `{"uri":"https://app.example/verify/[REDACTED]\u003bjsessionid=[REDACTED]"}`,
				},
				{
					name: "json_msg_verify_code_with_jsessionid",
					in:   `{"msg":"redirect uri=\"https://app.example/verify/762015;jsessionid=ReviewSession42\" status=302"}`,
					want: `{"msg":"redirect uri=\"https://app.example/verify/[REDACTED];jsessionid=[REDACTED]\" status=302"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for _, tc := range jsonCases {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
				if got != tc.want {
					t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
				}
				if !json.Valid([]byte(got)) {
					t.Fatalf("%s: sanitized JSON invalid: %s", tc.name, got)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"servlet_jsessionid_matrix_params_on_verify_segments_mask_both_code_and_session_while_benign_matrix_preserved",
				`level=info uri=https://app.example/verify/762015;jsessionid=ReviewSession42 component=bq`+"\n"+
					`level=info uri="https://app.example/verify/762015;jsessionid=ReviewSession42" component=bq`+"\n"+
					`level=info uri="https://app.example/verify;jsessionid=ReviewSession42/762015" component=bq`+"\n"+
					`level=info uri="https://app.example/verify/762015;foo=bar;jsessionid=ReviewSession42" component=bq`+"\n"+
					`level=info uri="https://app.example/verify/762015;foo=bar" component=bq`+"\n"+
					`level=info uri="https://app.example/verify/reader@example.invalid:1tXyZ2:AbCdEfGhIjKlMnOpQrStUv;jsessionid=ReviewSession42" component=bq`+"\n"+
					`level=info redirect https://app.example/verify/762015;jsessionid=ReviewSession42 component=bq`+"\n"+
					`level=info uri="https://app.example/verify/762015%3Bjsessionid=ReviewSession42" component=bq`+"\n"+
					`level=info uri="https://app.example/docs/overview;v=2" component=bq`+"\n"+
					`level=info uri="https://app.example/api/v1/items;sort=asc" component=bq`+"\n"+
					`level=info uri="/orders;jsessionid=ReviewSession42/items" component=bq`+"\n"+
					jsonIn.String(),
				`level=info uri=https://app.example/verify/[REDACTED];jsessionid=[REDACTED] component=bq`+"\n"+
					`level=info uri="https://app.example/verify/[REDACTED];jsessionid=[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://app.example/verify;jsessionid=[REDACTED]/[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://app.example/verify/[REDACTED];foo=bar;jsessionid=[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://app.example/verify/[REDACTED];foo=bar" component=bq`+"\n"+
					`level=info uri="https://app.example/verify/[REDACTED];jsessionid=[REDACTED]" component=bq`+"\n"+
					`level=info redirect https://app.example/verify/[REDACTED];jsessionid=[REDACTED] component=bq`+"\n"+
					`level=info uri="https://app.example/verify/[REDACTED]%3Bjsessionid=[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://app.example/docs/overview;v=2" component=bq`+"\n"+
					`level=info uri="https://app.example/api/v1/items;sort=asc" component=bq`+"\n"+
					`level=info uri="/orders;jsessionid=[REDACTED]/items" component=bq`+"\n"+
					strings.TrimRight(jsonWant.String(), "\n"),
			)
		})

		t.Run("blocking4_mixed_case_urlsafe_hmac_signatures_on_signed_links", func(t *testing.T) {
			jsonIn := `{"uri":"https://app.example/verify/reader@example.invalid:1tXyZ2:AbCd-EfGhIjKl-MnOpQrStUvWx","msg":"uri=\"https://app.example/verify/reader%40example.invalid.1tXyZ2.AbCdEfGh_IjKlMnOpQrStUvWxYz\""}`
			jsonWant := `{"uri":"https://app.example/verify/[REDACTED]","msg":"uri=\"https://app.example/verify/[REDACTED]\""}`
			if got := sanitizeCollectorDiagnosticsWithExporterID(jsonIn, nil, nil); got != jsonWant {
				t.Fatalf("json mixed-case HMAC signed links:\ngot:  %q\nwant: %q", got, jsonWant)
			} else if !json.Valid([]byte(got)) {
				t.Fatalf("json mixed-case HMAC signed links invalid JSON: %s", got)
			}
			assertExactParity(
				t,
				"mixed_case_urlsafe_hmac_with_hyphen_or_underscore_masked_in_both_signed_link_forms_while_lowercase_slugs_preserved",
				`level=warn authorization=denied response=403 uri="https://app.example/verify/reader@example.invalid:1tXyZ2:AbCd-EfGhIjKl-MnOpQrStUvWx" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/reader%40example.invalid%3A1tXyZ2%3AAbCdEfGh_IjKlMnOpQrStUvWxYz" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/verify/reader@example.invalid.1tXyZ2.AbCd-EfGhIjKl-MnOpQrStUvWx" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/reader%40example.invalid.1tXyZ2.AbCdEfGh_IjKlMnOpQrStUvWxYz" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/verify/reader%40example.invalid%2E1tXyZ2%2EAbCd-EfGhIjKl_MnOpQrStUvWx" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/user42:1tXyZ2:aBcDeFgH-iJkLmNoPqRsTuVwXyZ" component=bq`+"\n"+
					jsonIn+"\n"+
					`level=info status=200 uri="https://app.example/verify/user:account-management" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/step:email-verification" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith@sub.corp.example.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith@sub.very-long-domain-name" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/2026-01-01T12:00:00.000Z" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/v1.0:app.min.js" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn:oid:1.2.3.4" component=bq`+"\n",
				`level=warn authorization=[REDACTED] response=403 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					jsonWant+"\n"+
					`level=info status=200 uri="https://app.example/verify/user:account-management" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/step:email-verification" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith@sub.corp.example.invalid" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/alice.smith@sub.very-long-domain-name" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/2026-01-01T12:00:00.000Z" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/v1.0:app.min.js" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/urn:oid:1.2.3.4" component=bq`,
			)
		})

		t.Run("blocking5_webhook_subdomain_capability_host_in_structured_uri", func(t *testing.T) {
			jsonCases := []struct {
				name string
				in   string
				want string
			}{
				{
					name: "json_uri_webhook_subdomain_verify",
					in:   `{"uri":"https://secretkey.hooks.example.invalid/verify"}`,
					want: `{"uri":"https://[REDACTED].hooks.example.invalid/verify"}`,
				},
				{
					name: "json_uri_escaped_slashes_webhook_subdomain_verify",
					in:   `{"uri":"https:\/\/secretkey.hooks.example.invalid\/verify"}`,
					want: `{"uri":"https:\/\/[REDACTED].hooks.example.invalid\/verify"}`,
				},
				{
					name: "json_msg_webhook_subdomain_verify",
					in:   `{"msg":"callback uri=\"https://secretkey.hooks.example.invalid/verify\""}`,
					want: `{"msg":"callback uri=\"https://[REDACTED].hooks.example.invalid/verify\""}`,
				},
				{
					name: "json_uri_root_hooks_verify_preserved",
					in:   `{"uri":"https://hooks.example.invalid/verify"}`,
					want: `{"uri":"https://hooks.example.invalid/verify"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for _, tc := range jsonCases {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
				if got != tc.want {
					t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
				}
				if !json.Valid([]byte(got)) {
					t.Fatalf("%s: sanitized JSON invalid: %s", tc.name, got)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"webhook_subdomain_capability_hosts_redacted_in_structured_uris_and_plain_urls_while_root_static_hooks_preserved",
				`level=info uri=https://secretkey.hooks.example.invalid/verify component=bq`+"\n"+
					`level=info uri="https://secretkey.hooks.example.invalid/verify" component=bq`+"\n"+
					`level=info uri="https://secretkey.hooks.example.invalid" component=bq`+"\n"+
					`level=info uri="https://secretkey.hooks.example.invalid:8443/verify" component=bq`+"\n"+
					`level=info uri="https://team.secretkey.callback.example.invalid/status" component=bq`+"\n"+
					`level=info uri="https://secretkey.hooks.example.invalid/v1/AbCdEfGh12345678" component=bq`+"\n"+
					`level=info uri="https://secretkey.hooks.example.invalid/verify?token=abc12345" component=bq`+"\n"+
					`level=info callback https://secretkey.hooks.example.invalid/verify ok`+"\n"+
					`level=info uri="https://hooks.example.invalid/verify" component=bq`+"\n"+
					`level=info uri=https://hooks.example.invalid/status component=bq`+"\n"+
					`level=info uri="https://api.example.invalid/verify" component=bq`+"\n"+
					`Authorization: Webhook https://hooks.example.invalid/verify`+"\n"+
					`Authorization: Webhook https://secretkey.hooks.example.invalid/verify`+"\n"+
					jsonIn.String(),
				`level=info uri=https://[REDACTED].hooks.example.invalid/verify component=bq`+"\n"+
					`level=info uri="https://[REDACTED].hooks.example.invalid/verify" component=bq`+"\n"+
					`level=info uri="https://[REDACTED].hooks.example.invalid" component=bq`+"\n"+
					`level=info uri="https://[REDACTED].hooks.example.invalid:8443/verify" component=bq`+"\n"+
					`level=info uri="https://[REDACTED].callback.example.invalid/status" component=bq`+"\n"+
					`level=info uri="https://[REDACTED].hooks.example.invalid/[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://[REDACTED].hooks.example.invalid/verify?token=[REDACTED]" component=bq`+"\n"+
					`level=info callback https://[REDACTED].hooks.example.invalid/verify ok`+"\n"+
					`level=info uri="https://hooks.example.invalid/verify" component=bq`+"\n"+
					`level=info uri=https://hooks.example.invalid/status component=bq`+"\n"+
					`level=info uri="https://api.example.invalid/verify" component=bq`+"\n"+
					`Authorization: Webhook https://hooks.example.invalid/verify`+"\n"+
					`Authorization: [REDACTED]`+"\n"+
					strings.TrimRight(jsonWant.String(), "\n"),
			)
		})

		t.Run("round21b_p1_and_p2_edge_cases", func(t *testing.T) {
			jsonCases := []struct {
				name string
				in   string
				want string
			}{
				{
					name: "p1_1_json_msg_event_token_used_vetoes_tokens_remaining",
					in:   `{"tokens_remaining":2,"msg":"event=token_used tokens=482731"}`,
					want: `{"tokens_remaining":2,"msg":"event=token_used tokens=[REDACTED]"}`,
				},
				{
					name: "p1_1_json_msg_event_request_token_vetoes_tokens_remaining",
					in:   `{"tokens_remaining":2,"msg":"event=request_token tokens=482731"}`,
					want: `{"tokens_remaining":2,"msg":"event=request_token tokens=[REDACTED]"}`,
				},
				{
					name: "p1_1_json_msg_event_enter_token_vetoes_tokens_remaining",
					in:   `{"tokens_remaining":2,"msg":"event=enter_token tokens=482731"}`,
					want: `{"tokens_remaining":2,"msg":"event=enter_token tokens=[REDACTED]"}`,
				},
				{
					name: "p1_1_json_multilingual_llm_preserved",
					in:   `{"msg":"resumen completado tokens=30","prompt_tokens":10,"completion_tokens":20}`,
					want: `{"msg":"resumen completado tokens=30","prompt_tokens":10,"completion_tokens":20}`,
				},
				{
					name: "p1_2_json_uri_percent_encoded_matrix_equals",
					in:   `{"uri":"https://app.example/verify/762015%3Bjsessionid%3DReviewSession42?next=/home"}`,
					want: `{"uri":"https://app.example/verify/[REDACTED]%3Bjsessionid%3D[REDACTED]?next=/home"}`,
				},
				{
					name: "p1_2_json_uri_unicode_matrix_equals",
					in:   `{"uri":"https://app.example/verify/762015\u003bjsessionid\u003dReviewSession42"}`,
					want: `{"uri":"https://app.example/verify/[REDACTED]\u003bjsessionid\u003d[REDACTED]"}`,
				},
				{
					name: "p1_2_json_msg_percent_encoded_matrix_equals",
					in:   `{"msg":"uri=\"https://app.example/verify/762015%3Bjsessionid%3DReviewSession42?next=/home\""}`,
					want: `{"msg":"uri=\"https://app.example/verify/[REDACTED]%3Bjsessionid%3D[REDACTED]?next=/home\""}`,
				},
				{
					name: "p1_3_json_uri_oracle_post_password_as_sysdba_oci_and_thin",
					in:   `{"a":"jdbc:oracle:oci:sys/SecretPass47 as sysdba/@","b":"jdbc:oracle:thin:sys/SecretPass47 as sysdba@db.example:1521/ORCL"}`,
					want: `{"a":"jdbc:oracle:oci:sys/[REDACTED] as sysdba/@","b":"jdbc:oracle:thin:sys/[REDACTED] as sysdba@db.example:1521/ORCL"}`,
				},
				{
					name: "p2_1_json_uri_webhook_subdomain_verify_jsessionid",
					in:   `{"uri":"https://secretkey.hooks.example.invalid/verify;jsessionid=ReviewSession42"}`,
					want: `{"uri":"https://[REDACTED].hooks.example.invalid/verify;jsessionid=[REDACTED]"}`,
				},
			}
			var jsonIn, jsonWant strings.Builder
			for _, tc := range jsonCases {
				got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
				if got != tc.want {
					t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
				}
				if !json.Valid([]byte(got)) {
					t.Fatalf("%s: sanitized JSON invalid: %s", tc.name, got)
				}
				jsonIn.WriteString(tc.in)
				jsonIn.WriteByte('\n')
				jsonWant.WriteString(tc.want)
				jsonWant.WriteByte('\n')
			}
			assertExactParity(
				t,
				"embedded_msg_events_localized_otp_percent_matrix_oracle_post_pw_sysdba_upper_hmac_and_webhook_matrix",
				`level=info tokens_remaining=2 msg="event=token_used" tokens=482731`+"\n"+
					`level=info msg="código de verificación enviado" tokens_remaining=2 tokens=482731`+"\n"+
					`level=info msg="認証コードを送信しました" tokens_remaining=2 tokens=482731`+"\n"+
					`level=info msg="已发送验证码" tokens_remaining=2 tokens=482731`+"\n"+
					`level=info msg="resumen completado" prompt_tokens=10 completion_tokens=20 tokens=30`+"\n"+
					`level=info input_tokens=10 tokens_used=20 tokens=30`+"\n"+
					`level=info uri="https://app.example/verify/762015%3Bjsessionid%3DReviewSession42?next=/home" component=bq`+"\n"+
					`level=info redirect https://app.example/verify/762015%3Bjsessionid%3DReviewSession42 component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:oci:sys/SecretPass47 as sysdba/@" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="jdbc:oracle:thin:sys/SecretPass47 as sysdba@db.example:1521/ORCL" component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri='jdbc:oracle:oci:sys/"Fixture Pass47" as sysdba/@' component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri='jdbc:oracle:thin:sys/"Fixture Pass47" as sysoper@db.example:1521/ORCL' component=bq`+"\n"+
					`level=warn authorization=denied response=403 uri="https://app.example/verify/reader@example.invalid:1tXyZ2:ABCDEFGH-IJKLMNOPQRSTUVWX" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/reader@example.invalid:1tXyZ2:ABCDEFGH-IJKLMNOPQRSTUVWX" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/reader@example.invalid.1tXyZ2.ABCDEFGH_IJKLMNOPQRSTUVWX" component=bq`+"\n"+
					`level=info uri="https://secretkey.hooks.example.invalid/verify;jsessionid=ReviewSession42" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/verify;jsessionid=ReviewSession42" component=bq`+"\n"+
					jsonIn.String(),
				`level=info tokens_remaining=2 msg="event=token_used" tokens=[REDACTED]`+"\n"+
					`level=info msg="código de verificación enviado" tokens_remaining=2 tokens=[REDACTED]`+"\n"+
					`level=info msg="認証コードを送信しました" tokens_remaining=2 tokens=[REDACTED]`+"\n"+
					`level=info msg="已发送验证码" tokens_remaining=2 tokens=[REDACTED]`+"\n"+
					`level=info msg="resumen completado" prompt_tokens=10 completion_tokens=20 tokens=30`+"\n"+
					`level=info input_tokens=10 tokens_used=20 tokens=30`+"\n"+
					`level=info uri="https://app.example/verify/[REDACTED]%3Bjsessionid%3D[REDACTED]?next=/home" component=bq`+"\n"+
					`level=info redirect https://app.example/verify/[REDACTED]%3Bjsessionid%3D[REDACTED] component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:oci:sys/[REDACTED] as sysdba/@" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="jdbc:oracle:thin:sys/[REDACTED] as sysdba@db.example:1521/ORCL" component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri='jdbc:oracle:oci:sys/"[REDACTED]" as sysdba/@' component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri='jdbc:oracle:thin:sys/"[REDACTED]" as sysoper@db.example:1521/ORCL' component=bq`+"\n"+
					`level=warn authorization=[REDACTED] response=403 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=info status=200 uri="https://app.example/verify/[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://[REDACTED].hooks.example.invalid/verify;jsessionid=[REDACTED]" component=bq`+"\n"+
					`level=info uri="https://hooks.example.invalid/verify;jsessionid=[REDACTED]" component=bq`+"\n"+
					strings.TrimRight(jsonWant.String(), "\n"),
			)
		})
	})

	t.Run("round22_review_regressions", func(t *testing.T) {
		t.Parallel()
		type parityCase struct {
			name      string
			in        string
			want      string
			checkJSON bool
		}
		groups := []struct {
			name  string
			cases []parityCase
		}{
			{
				name: "blocking1_mysql_native_dsn_and_json_unicode_uri_passwords",
				cases: []parityCase{
					{
						name: "mysql_native_tcp_unquoted_and_quoted",
						in: `level=warn dsn=reader:SecretPass47@tcp(db.example:3306)/app?tls=true component=bq` + "\n" +
							`level=warn uri="reader:SecretPass47@tcp(db.example)/app" component=bq` + "\n" +
							`level=warn target='reader:p@ss:47@tcp([::1]:3306)/app' component=bq` + "\n" +
							`level=warn dsn="reader:SecretPass47@unix(/var/run/mysqld/mysqld.sock)/app" component=bq` + "\n" +
							`level=warn dsn="reader:SecretPass47@cloudsql(proj:us-central1:inst)/app" component=bq` + "\n" +
							`level=warn dsn="reader:SecretPass47@(db.example:3306)/app" component=bq` + "\n" +
							`level=warn dsn="reader:SecretPass47@tcp()/app" component=bq` + "\n" +
							`level=warn connecting to reader:SecretPass47@tcp(db.example:3306)/app failed` + "\n" +
							`level=warn connect(reader:p(1)@tcp(db.example:3306)/app) failed`,
						want: `level=warn dsn=reader:[REDACTED]@tcp(db.example:3306)/app?tls=true component=bq` + "\n" +
							`level=warn uri="reader:[REDACTED]@tcp(db.example)/app" component=bq` + "\n" +
							`level=warn target='reader:[REDACTED]@tcp([::1]:3306)/app' component=bq` + "\n" +
							`level=warn dsn="reader:[REDACTED]@unix(/var/run/mysqld/mysqld.sock)/app" component=bq` + "\n" +
							`level=warn dsn="reader:[REDACTED]@cloudsql(proj:us-central1:inst)/app" component=bq` + "\n" +
							`level=warn dsn="reader:[REDACTED]@(db.example:3306)/app" component=bq` + "\n" +
							`level=warn dsn="reader:[REDACTED]@tcp()/app" component=bq` + "\n" +
							`level=warn connecting to reader:[REDACTED]@tcp(db.example:3306)/app failed` + "\n" +
							`level=warn connect(reader:[REDACTED]@tcp(db.example:3306)/app) failed`,
					},
					{
						name:      "json_mysql_native_dsn_with_unicode_escape",
						in:        `{"level":"warn","dsn":"reader:Pass\u0026Word@tcp(db.example:3306)/app"}`,
						want:      `{"level":"warn","dsn":"reader:[REDACTED]@tcp(db.example:3306)/app"}`,
						checkJSON: true,
					},
					{
						name:      "json_postgres_uri_password_with_unicode_ampersand",
						in:        `{"level":"warn","target":"postgres://reader:Pass\u0026Word@db.example:5432/app?sslmode=require"}`,
						want:      `{"level":"warn","target":"postgres://reader:[REDACTED]@db.example:5432/app?sslmode=require"}`,
						checkJSON: true,
					},
					{
						name:      "json_postgres_uri_password_with_unicode_angle_brackets",
						in:        `{"level":"warn","target":"postgres://reader:Pass\u003cWord\u003e@db.example:5432/app"}`,
						want:      `{"level":"warn","target":"postgres://reader:[REDACTED]@db.example:5432/app"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_postgres_uri_password_with_double_escaped_unicode_ampersand",
						in:        `{"level":"warn","msg":"target=\"postgres://reader:Pass\\u0026Word@db.example:5432/app\""}`,
						want:      `{"level":"warn","msg":"target=\"postgres://reader:[REDACTED]@db.example:5432/app\""}`,
						checkJSON: true,
					},
					{
						name:      "json_redis_and_mysql_uri_unicode_escapes_and_ipv6",
						in:        `{"a":"redis://default:Pass\u003dWord@[::1]:6379/0","b":"mysql://reader:Pass\u0026Word@db.example:3306/app"}`,
						want:      `{"a":"redis://default:[REDACTED]@[::1]:6379/0","b":"mysql://reader:[REDACTED]@db.example:3306/app"}`,
						checkJSON: true,
					},
					{
						name: "benign_non_dsn_strings_preserved",
						in:   `level=info contact=alice@example.com repo=git@github.com:org/repo uri=https://db.example:443/healthz tag=foo:bar note=user@tcp component=bq`,
						want: `level=info contact=alice@example.com repo=git@github.com:org/repo uri=https://db.example:443/healthz tag=foo:bar note=user@tcp component=bq`,
					},
				},
			},
			{
				name: "blocking2_oauth1_verifier_redacted_regardless_of_length",
				cases: []parityCase{
					{
						name: "oauth1_callback_query_and_logfmt_short_verifiers",
						in: `level=info uri="https://app.example/oauth/callback?oauth_token=reqtok99&oauth_verifier=7be083ca&oauth_callback_confirmed=true" component=bq` + "\n" +
							`level=info uri="https://app.example/oauth/callback?oauth_verifier=1234" component=bq` + "\n" +
							`level=info uri="https://app.example/oauth/callback;oauth_verifier=7be083ca" component=bq` + "\n" +
							`level=info oauth_verifier=7be083ca oauth_callback_confirmed=true component=bq`,
						want: `level=info uri="https://app.example/oauth/callback?oauth_token=[REDACTED]&oauth_verifier=[REDACTED]&oauth_callback_confirmed=true" component=bq` + "\n" +
							`level=info uri="https://app.example/oauth/callback?oauth_verifier=[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://app.example/oauth/callback;oauth_verifier=[REDACTED]" component=bq` + "\n" +
							`level=info oauth_verifier=[REDACTED] oauth_callback_confirmed=true component=bq`,
					},
					{
						name:      "json_oauth_verifier_short_value",
						in:        `{"oauth_token":"reqtok99","oauth_verifier":"7be083ca","oauth_callback_confirmed":true}`,
						want:      `{"oauth_token":"[REDACTED]","oauth_verifier":"[REDACTED]","oauth_callback_confirmed":true}`,
						checkJSON: true,
					},
				},
			},
			{
				name: "blocking3_unambiguous_token_metering_required_for_bare_tokens",
				cases: []parityCase{
					{
						name: "localized_otp_and_ambiguous_tokens_remaining_always_masked",
						in: `level=info msg="inserisci il codice monouso" tokens_remaining=2 tokens=482736` + "\n" +
							`level=info msg="saisissez le code à usage unique" tokens_remaining=2 tokens=482736` + "\n" +
							`level=info msg="wprowadź kod jednorazowy" tokens_remaining=2 tokens=482736` + "\n" +
							`level=info tokens_remaining=2 tokens=482736 component=bq`,
						want: `level=info msg="inserisci il codice monouso" tokens_remaining=2 tokens=[REDACTED]` + "\n" +
							`level=info msg="saisissez le code à usage unique" tokens_remaining=2 tokens=[REDACTED]` + "\n" +
							`level=info msg="wprowadź kod jednorazowy" tokens_remaining=2 tokens=[REDACTED]` + "\n" +
							`level=info tokens_remaining=2 tokens=[REDACTED] component=bq`,
					},
					{
						name: "unambiguous_token_metering_signals_preserved",
						in: `level=info event=rate_limit_budget tokens_remaining=2 tokens=100` + "\n" +
							`level=info event=llm_usage tokens_remaining=2 tokens=482731` + "\n" +
							`level=info tokens_used=100 tokens_remaining=2 tokens=30` + "\n" +
							`level=info msg="informe enviado" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info token_bucket=10 tokens_remaining=2 tokens=42`,
						want: `level=info event=rate_limit_budget tokens_remaining=2 tokens=100` + "\n" +
							`level=info event=llm_usage tokens_remaining=2 tokens=482731` + "\n" +
							`level=info tokens_used=100 tokens_remaining=2 tokens=30` + "\n" +
							`level=info msg="informe enviado" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info token_bucket=10 tokens_remaining=2 tokens=42`,
					},
				},
			},
			{
				name: "blocking4_ipv6_hosts_in_url_path_and_credential_scanners",
				cases: []parityCase{
					{
						name: "ipv6_verify_code_signed_link_matrix_and_benign_controls",
						in: `level=info uri="https://[::1]:8443/verify/634275" component=bq` + "\n" +
							`level=info uri="https://[2001:db8::1]/verify/634275" component=bq` + "\n" +
							`level=info uri="https://[fe80::1%25eth0]:8443/verify/reader@example.invalid:1tXyZ2:AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="https://[::1]:8443/verify/634275;jsessionid=ReviewSession42" component=bq` + "\n" +
							`level=info uri="//[::1]:8443/verify/634275" component=bq` + "\n" +
							`level=info uri="https://[::1]:8443/healthz" component=bq` + "\n" +
							`level=info uri="https://[2001:db8::1]/docs/overview" component=bq`,
						want: `level=info uri="https://[::1]:8443/verify/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://[2001:db8::1]/verify/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://[fe80::1%25eth0]:8443/verify/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://[::1]:8443/verify/[REDACTED];jsessionid=[REDACTED]" component=bq` + "\n" +
							`level=info uri="//[::1]:8443/verify/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://[::1]:8443/healthz" component=bq` + "\n" +
							`level=info uri="https://[2001:db8::1]/docs/overview" component=bq`,
					},
					{
						name:      "json_uri_and_msg_ipv6_verify",
						in:        `{"uri":"https://[::1]:8443/verify/634275","msg":"goto https://[::1]:8443/verify/634275"}`,
						want:      `{"uri":"https://[::1]:8443/verify/[REDACTED]","msg":"goto https://[::1]:8443/verify/[REDACTED]"}`,
						checkJSON: true,
					},
				},
			},
			{
				name: "blocking5_hash_route_spa_reset_and_verify_links",
				cases: []parityCase{
					{
						name: "hash_route_reset_verify_hashbang_ipv6_and_plain_anchor_controls",
						in: `level=info uri="https://app.example/#/reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="https://app.example#/reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="https://app.example/auth#/verify/634275" component=bq` + "\n" +
							`level=info uri="https://app.example/#!/reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="https://app.example/app?lang=en#/reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="https://app.example/#/reset-password/AbCdEfGhIjKlMnOpQrStUv?next=/login&oauth_verifier=7be083ca" component=bq` + "\n" +
							`level=info uri="https://app.example/#/verify/762015;jsessionid=ReviewSession42" component=bq` + "\n" +
							`level=info uri="https://[::1]:8443/#/reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="/#/reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="#/reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info reset link https://app.example/#/reset-password/AbCdEfGhIjKlMnOpQrStUv sent` + "\n" +
							`level=info uri="https://app.example/docs#section-2" component=bq` + "\n" +
							`level=info uri="https://app.example/guide#reset-password" component=bq` + "\n" +
							`level=info uri="https://app.example/page#top" component=bq` + "\n" +
							`level=info uri="https://app.example/#/docs/overview" component=bq`,
						want: `level=info uri="https://app.example/#/reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://app.example#/reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://app.example/auth#/verify/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://app.example/#!/reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://app.example/app?lang=en#/reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://app.example/#/reset-password/[REDACTED]?next=/login&oauth_verifier=[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://app.example/#/verify/[REDACTED];jsessionid=[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://[::1]:8443/#/reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info uri="/#/reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info uri="#/reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info reset link https://app.example/#/reset-password/[REDACTED] sent` + "\n" +
							`level=info uri="https://app.example/docs#section-2" component=bq` + "\n" +
							`level=info uri="https://app.example/guide#reset-password" component=bq` + "\n" +
							`level=info uri="https://app.example/page#top" component=bq` + "\n" +
							`level=info uri="https://app.example/#/docs/overview" component=bq`,
					},
					{
						name:      "json_hash_route_escaped_slashes_and_unicode_hash",
						in:        `{"a":"https:\/\/app.example\/#\/reset-password\/AbCdEfGhIjKlMnOpQrStUv","b":"https://app.example/\u0023/reset-password/AbCdEfGhIjKlMnOpQrStUv"}`,
						want:      `{"a":"https:\/\/app.example\/#\/reset-password\/[REDACTED]","b":"https://app.example/\u0023/reset-password/[REDACTED]"}`,
						checkJSON: true,
					},
					{
						name: "hashbang_without_leading_slash_and_percent_encoded_hash_routes",
						in: `level=info uri="https://app.example/#!reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="https://app.example#!reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="#!reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="%23/reset-password/AbCdEfGhIjKlMnOpQrStUv?next=/login" component=bq` + "\n" +
							`level=info uri="https://app.example/%23/reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="https://app.example/%23%21reset-password/AbCdEfGhIjKlMnOpQrStUv" component=bq` + "\n" +
							`level=info uri="https://app.example/#!top" component=bq` + "\n" +
							`level=info uri="https://app.example/#!reset-password" component=bq` + "\n" +
							`level=info uri="https://app.example/#!docs/overview" component=bq`,
						want: `level=info uri="https://app.example/#!reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://app.example#!reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info uri="#!reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info uri="%23/reset-password/[REDACTED]?next=/login" component=bq` + "\n" +
							`level=info uri="https://app.example/%23/reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://app.example/%23%21reset-password/[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://app.example/#!top" component=bq` + "\n" +
							`level=info uri="https://app.example/#!reset-password" component=bq` + "\n" +
							`level=info uri="https://app.example/#!docs/overview" component=bq`,
					},
				},
			},
			{
				name: "mysql_native_edge_forms_unicode_marshal_and_localized_otp_controls",
				cases: []parityCase{
					{
						name: "mysql_parenthesis_free_secret_user_and_quoted_passwords",
						in: `level=warn uri="reader:SecretPass47@/mydb?charset=utf8mb4" component=bq` + "\n" +
							`level=warn uri="reader:SecretPass47@tcp/mydb" component=bq` + "\n" +
							`level=warn uri="` + strings.Join([]string{"sk", "live", "synthetic1234567890"}, "_") + `:@tcp(db.example:3306)/app" component=bq` + "\n" +
							`level=warn uri="` + strings.Join([]string{"sk", "live", "synthetic1234567890"}, "_") + `@tcp(db.example:3306)/app" component=bq` + "\n" +
							`level=warn uri="reader:Secret Pass47@tcp(db.example:3306)/app" component=bq` + "\n" +
							`level=warn uri="reader:pa's:s@tcp(db.example:3306)/app" component=bq` + "\n" +
							`level=info ts=12:00:00 contact=alice@example.com/team component=bq`,
						want: `level=warn uri="reader:[REDACTED]@/mydb?charset=utf8mb4" component=bq` + "\n" +
							`level=warn uri="reader:[REDACTED]@tcp/mydb" component=bq` + "\n" +
							`level=warn uri="[REDACTED]:@tcp(db.example:3306)/app" component=bq` + "\n" +
							`level=warn uri="[REDACTED]@tcp(db.example:3306)/app" component=bq` + "\n" +
							`level=warn uri="reader:[REDACTED]@tcp(db.example:3306)/app" component=bq` + "\n" +
							`level=warn uri="reader:[REDACTED]@tcp(db.example:3306)/app" component=bq` + "\n" +
							`level=info ts=12:00:00 contact=alice@example.com/team component=bq`,
					},
					{
						name:      "json_mysql_escaped_quote_in_password",
						in:        `{"level":"warn","dsn":"reader:pa\"ss@tcp(db.example:3306)/app"}`,
						want:      `{"level":"warn","dsn":"reader:[REDACTED]@tcp(db.example:3306)/app"}`,
						checkJSON: true,
					},
					{
						name:      "json_marshal_three_backslash_unicode_escape_in_postgres_uri",
						in:        `{"target":"postgres://reader:Pass\\\u0026Word@db.example:5432/app","at":"postgres://reader:Pass\\\u0040db.example:5432/app"}`,
						want:      `{"target":"postgres://reader:[REDACTED]@db.example:5432/app","at":"postgres://reader:[REDACTED]\u0040db.example:5432/app"}`,
						checkJSON: true,
					},
					{
						name: "non_token_bucket_keys_and_localized_otp_phrases_veto_bare_tokens",
						in: `level=info msg="inserisci il codice monouso" bucket_capacity=5 refill_rate=1 tokens=482736` + "\n" +
							`level=info msg="wprowadź kod jednorazowy" refill_rate=1 tokens=482736` + "\n" +
							`level=info msg="inserisci il codice monouso" token_bucket=10 tokens=482736` + "\n" +
							`level=info msg="saisissez le code à usage unique" token_bucket=10 tokens=482736` + "\n" +
							`level=info msg="wprowadź kod jednorazowy" token_bucket=10 tokens=482736` + "\n" +
							`level=info msg="résumé terminé" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info token_bucket_capacity=50 token_refill_rate=5 tokens=30`,
						want: `level=info msg="inserisci il codice monouso" bucket_capacity=5 refill_rate=1 tokens=[REDACTED]` + "\n" +
							`level=info msg="wprowadź kod jednorazowy" refill_rate=1 tokens=[REDACTED]` + "\n" +
							`level=info msg="inserisci il codice monouso" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="saisissez le code à usage unique" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="wprowadź kod jednorazowy" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="résumé terminé" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info token_bucket_capacity=50 token_refill_rate=5 tokens=30`,
					},
					{
						name: "oauth_verifier_in_form_body",
						in:   `level=info body="oauth_token=req1&oauth_verifier=7be083ca" component=bq`,
						want: `level=info body="oauth_token=[REDACTED]&oauth_verifier=[REDACTED]" component=bq`,
					},
					{
						name: "mysql_closed_quote_siblings_do_not_bleed_into_following_dsn",
						in: `level=warn tag='alpha' dsn=reader:SecretPass47@tcp(db.example:3306)/app` + "\n" +
							`level=warn caller='db.go:42' dsn=reader:SecretPass47@tcp(db.example:3306)/app`,
						want: `level=warn tag='alpha' dsn=reader:[REDACTED]@tcp(db.example:3306)/app` + "\n" +
							`level=warn caller='db.go:42' dsn=reader:[REDACTED]@tcp(db.example:3306)/app`,
					},
					{
						name:      "json_msg_closed_escaped_quote_and_nested_json_mysql_dsn",
						in:        `{"level":"warn","msg":"dsn=\"foo\" other=reader:SecretPass47@tcp(db.example:3306)/app"}`,
						want:      `{"level":"warn","msg":"dsn=\"foo\" other=reader:[REDACTED]@tcp(db.example:3306)/app"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_closed_escaped_colon_quote_does_not_corrupt_following_dsn",
						in:        `{"level":"warn","msg":"dsn=\"a:b\" other=reader:SecretPass47@tcp(db.example:3306)/app"}`,
						want:      `{"level":"warn","msg":"dsn=\"a:b\" other=reader:[REDACTED]@tcp(db.example:3306)/app"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_nested_json_mysql_dsn_with_and_without_spaces",
						in:        `{"msg":"{\"dsn\":\"reader:Secret Pass47@tcp(db.example:3306)/app\"}"}`,
						want:      `{"msg":"{\"dsn\":\"reader:[REDACTED]@tcp(db.example:3306)/app\"}"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_nested_json_mysql_dsn_no_spaces_valid_json",
						in:        `{"msg":"{\"dsn\":\"reader:SecretPass47@tcp(db.example:3306)/app\"}"}`,
						want:      `{"msg":"{\"dsn\":\"reader:[REDACTED]@tcp(db.example:3306)/app\"}"}`,
						checkJSON: true,
					},
					{
						name: "standalone_form_encoded_delimiters_escapes_and_boolean_metadata",
						in: `level=warn msg="payload (oauth_token=req1&oauth_verifier=7be083ca) failed"` + "\n" +
							`level=info msg="body=\"oauth_token=req1&oauth_verifier=7be083ca\""` + "\n" +
							`level=info msg="body=oauth_token=req1&oauth_verifier=7be083ca,status=200"` + "\n" +
							`level=info body="has_password=true&use_password=false"`,
						want: `level=warn msg="payload (oauth_token=[REDACTED]&oauth_verifier=[REDACTED]) failed"` + "\n" +
							`level=info msg="body=\"oauth_token=[REDACTED]&oauth_verifier=[REDACTED]\""` + "\n" +
							`level=info msg="body=oauth_token=[REDACTED]&oauth_verifier=[REDACTED],status=200"` + "\n" +
							`level=info body="has_password=true&use_password=false"`,
					},
					{
						name:      "json_uri_and_msg_embedded_form_encoded_valid_json",
						in:        `{"uri":"x=\"oauth_token=req1&oauth_verifier=7be083ca\"","msg":"body=\"oauth_token=req1&oauth_verifier=7be083ca\""}`,
						want:      `{"uri":"x=\"oauth_token=[REDACTED]&oauth_verifier=[REDACTED]\"","msg":"body=\"oauth_token=[REDACTED]&oauth_verifier=[REDACTED]\""}`,
						checkJSON: true,
					},
					{
						name:      "json_unicode_ampersand_form_encoded_body",
						in:        `{"body":"oauth_token=req1\u0026oauth_verifier=7be083ca","msg":"body=\"oauth_token=req1\\u0026oauth_verifier=7be083ca\""}`,
						want:      `{"body":"oauth_token=[REDACTED]\u0026oauth_verifier=[REDACTED]","msg":"body=\"oauth_token=[REDACTED]\\u0026oauth_verifier=[REDACTED]\""}`,
						checkJSON: true,
					},
					{
						name: "usage_unique_requires_code_in_clause_preserving_llm_usage_unique_id",
						in: `level=info event=llm_usage unique_id=req1 prompt_tokens=100 completion_tokens=50 tokens=150` + "\n" +
							`level=info msg="saisissez le code a usage unique" token_bucket=10 tokens=482736`,
						want: `level=info event=llm_usage unique_id=req1 prompt_tokens=100 completion_tokens=50 tokens=150` + "\n" +
							`level=info msg="saisissez le code a usage unique" token_bucket=10 tokens=[REDACTED]`,
					},
				},
			},
		}
		for _, g := range groups {
			t.Run(g.name, func(t *testing.T) {
				for _, tc := range g.cases {
					if tc.checkJSON {
						got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
						if got != tc.want {
							t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
						}
						if !json.Valid([]byte(got)) {
							t.Fatalf("%s: sanitized JSON invalid: %s", tc.name, got)
						}
					}
					assertExactParity(t, tc.name, tc.in+"\n", tc.want)
				}
			})
		}
	})

	t.Run("round23_review_regressions", func(t *testing.T) {
		type parityCase struct {
			name      string
			in        string
			want      string
			checkJSON bool
		}
		groups := []struct {
			name  string
			cases []parityCase
		}{
			{
				name: "confirmation_code_cognito_and_sibling_code_keys",
				cases: []parityCase{
					{
						name: "cognito_confirmation_link_and_non_secret_codes",
						in: `level=warn authorization=denied response=403 uri=/confirmUser/?client_id=example&user_name=demo&confirmation_code=483726 component=bq` + "\n" +
							`level=info uri="https://app.example/confirmUser/?confirmation_code=483726&status_code=200&country_code=US&postal_code=94105&promo_code=SAVE10" component=bq` + "\n" +
							`level=info uri="https://app.example/confirm;confirmation_code=483726" component=bq` + "\n" +
							`level=info body="user_name=demo&confirmation_code=483726&security_code=991122&currency_code=USD" component=bq` + "\n" +
							`level=info confirmation_code=483726 error_code=E42 http_code=403 exit_code=1 component=bq`,
						want: `level=warn authorization=[REDACTED] response=403 uri=/confirmUser/?client_id=example&user_name=demo&confirmation_code=[REDACTED] component=bq` + "\n" +
							`level=info uri="https://app.example/confirmUser/?confirmation_code=[REDACTED]&status_code=200&country_code=US&postal_code=94105&promo_code=SAVE10" component=bq` + "\n" +
							`level=info uri="https://app.example/confirm;confirmation_code=[REDACTED]" component=bq` + "\n" +
							`level=info body="user_name=demo&confirmation_code=[REDACTED]&security_code=[REDACTED]&currency_code=USD" component=bq` + "\n" +
							`level=info confirmation_code=[REDACTED] error_code=E42 http_code=403 exit_code=1 component=bq`,
					},
					{
						name:      "json_string_and_numeric_confirmation_code_and_oauth_verifier",
						in:        `{"confirmation_code":483726,"oauth_verifier":123456,"status_code":200,"msg":"{\"confirmation_code\":483726,\"oauth_verifier\":789012}"}`,
						want:      `{"confirmation_code":"[REDACTED]","oauth_verifier":"[REDACTED]","status_code":200,"msg":"{\"confirmation_code\":\"[REDACTED]\",\"oauth_verifier\":\"[REDACTED]\"}"}`,
						checkJSON: true,
					},
					{
						name:      "json_string_confirmation_code_preserved_benign_codes",
						in:        `{"confirmation_code":"483726","security_code":"112233","country_code":"US","exit_code":0}`,
						want:      `{"confirmation_code":"[REDACTED]","security_code":"[REDACTED]","country_code":"US","exit_code":0}`,
						checkJSON: true,
					},
				},
			},
			{
				name: "mysql_native_dsn_empty_database_boundaries",
				cases: []parityCase{
					{
						name: "mysql_empty_db_quoted_unquoted_and_benign_controls",
						in: `level=warn authorization=denied response=403 uri="reader:SampleOnly@/" component=bq` + "\n" +
							`level=warn uri='reader:SampleOnly@/' component=bq` + "\n" +
							`level=warn uri=reader:SampleOnly@/ component=bq` + "\n" +
							`level=warn uri=reader:SampleOnly@/` + "\n" +
							`level=warn uri="reader:SampleOnly@tcp/" component=bq` + "\n" +
							`level=warn uri="reader:SampleOnly@tcp(db.example:3306)/" component=bq` + "\n" +
							`level=info contact=alice@example.com/ note=user@/ tag=foo:bar@example.com/ component=bq`,
						want: `level=warn authorization=[REDACTED] response=403 uri="reader:[REDACTED]@/" component=bq` + "\n" +
							`level=warn uri='reader:[REDACTED]@/' component=bq` + "\n" +
							`level=warn uri=reader:[REDACTED]@/ component=bq` + "\n" +
							`level=warn uri=reader:[REDACTED]@/` + "\n" +
							`level=warn uri="reader:[REDACTED]@tcp/" component=bq` + "\n" +
							`level=warn uri="reader:[REDACTED]@tcp(db.example:3306)/" component=bq` + "\n" +
							`level=info contact=alice@example.com/ note=user@/ tag=foo:bar@example.com/ component=bq`,
					},
					{
						name:      "json_uri_and_msg_mysql_empty_db",
						in:        `{"uri":"reader:SampleOnly@/","msg":"uri=\"reader:SampleOnly@/\""}`,
						want:      `{"uri":"reader:[REDACTED]@/","msg":"uri=\"reader:[REDACTED]@/\""}`,
						checkJSON: true,
					},
				},
			},
			{
				name: "explicit_code_prompts_veto_sibling_accounting_fields",
				cases: []parityCase{
					{
						name: "code_prompts_with_determiners_veto_token_bucket_while_benign_telemetry_preserved",
						in: `level=info msg="Enter your code" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Please enter the 6-digit code" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Input your security code" prompt_tokens=10 tokens=483726` + "\n" +
							`level=info msg="Type your login code" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Submit the code" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Enter your token" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Provide your confirmation code" prompt_tokens=10 tokens=483726` + "\n" +
							`level=info msg="code generation completed" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info status_code=200 token_bucket=10 tokens=30` + "\n" +
							`level=info msg="enter review mode" prompt_tokens=10 tokens=30`,
						want: `level=info msg="Enter your code" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Please enter the 6-digit code" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Input your security code" prompt_tokens=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Type your login code" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Submit the code" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Enter your token" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Provide your confirmation code" prompt_tokens=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="code generation completed" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info status_code=200 token_bucket=10 tokens=30` + "\n" +
							`level=info msg="enter review mode" prompt_tokens=10 tokens=30`,
					},
				},
			},
			{
				name: "service_name_query_param_preserved_while_random_tokens_redacted",
				cases: []parityCase{
					{
						name: "hyphenated_service_name_preserved_and_mixed_case_token_masked",
						in: `level=info uri="https://app.example/trace?service.name=checkout-prod-shared-service-01&target=checkout-prod-shared-service-01&x=AbCdEfGh-IjKlMnOpQrStUv-01" component=bq` + "\n" +
							`level=info uri="https://app.example/trace?service.name=AbCdEfGh-IjKlMnOpQrStUv-01&other=AbCdEfGh-IjKlMnOpQrStUv-01" component=bq`,
						want: `level=info uri="https://app.example/trace?service.name=checkout-prod-shared-service-01&target=checkout-prod-shared-service-01&x=[REDACTED]" component=bq` + "\n" +
							`level=info uri="https://app.example/trace?service.name=[REDACTED]&other=[REDACTED]" component=bq`,
					},
				},
			},
			{
				name: "code_prompt_boundaries_numeric_json_codes_and_mysql_unicode_query",
				cases: []parityCase{
					{
						name: "benign_code_phrases_and_keys_preserved_while_bridged_code_prompts_masked",
						in: `level=info msg="submit code diff" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="provide error code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="enter code review" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="request code completion" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info request_code=200 prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info input_code=python prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="Enter a code" token_bucket=10 tokens=483726`,
						want: `level=info msg="submit code diff" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="provide error code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="enter code review" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="request code completion" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info request_code=200 prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info input_code=python prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="Enter a code" token_bucket=10 tokens=[REDACTED]`,
					},
					{
						name:      "json_numeric_sms_email_2fa_prefixed_confirmation_pin_and_scientific_notation",
						in:        `{"sms_code":483726,"email_code":483726,"2fa_code":483726,"user_confirmation_code":483726,"pin":1234,"pin_code":1e5,"gpio_pin":12,"code":200}`,
						want:      `{"sms_code":"[REDACTED]","email_code":"[REDACTED]","2fa_code":"[REDACTED]","user_confirmation_code":"[REDACTED]","pin":"[REDACTED]","pin_code":"[REDACTED]","gpio_pin":12,"code":200}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_colon_separated_oauth_verifier_and_confirmation_code",
						in:        `{"msg":"oauth_verifier: 123456, confirmation_code: 483726, status_code: 200, has_password: true, url: https://app.example/docs"}`,
						want:      `{"msg":"oauth_verifier: [REDACTED], confirmation_code: [REDACTED], status_code: 200, has_password: true, url: https://app.example/docs"}`,
						checkJSON: true,
					},
					{
						name:      "json_mysql_empty_db_unicode_question_mark_boundary",
						in:        `{"uri":"reader:SampleOnly@/\u003ftls=true"}`,
						want:      `{"uri":"reader:[REDACTED]@/\u003ftls=true"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_colon_kv_trailing_escaped_backslashes_and_newlines_valid_json",
						in:        `{"msg":"confirmation_code: 483726\\"}`,
						want:      `{"msg":"confirmation_code: [REDACTED]"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_colon_kv_oauth_verifier_trailing_backslash_valid_json",
						in:        `{"msg":"oauth_verifier: abc\\"}`,
						want:      `{"msg":"oauth_verifier: [REDACTED]"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_colon_kv_literal_backslash_n_stays_valid_json",
						in:        `{"msg":"confirmation_code: 483726\\nnext"}`,
						want:      `{"msg":"confirmation_code: [REDACTED]"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_colon_kv_embedded_escaped_quotes_and_quoted_values",
						in:        `{"msg":"x=\"oauth_verifier: 123456\" y=\"confirmation_code: 483726\ndone\""}`,
						want:      `{"msg":"x=\"oauth_verifier: [REDACTED]\" y=\"confirmation_code: [REDACTED]\ndone\""}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_colon_kv_double_and_single_quoted_values",
						in:        `{"msg":"oauth_verifier: \"7be083ca\", confirmation_code: '483726'"}`,
						want:      `{"msg":"oauth_verifier: \"[REDACTED]\", confirmation_code: '[REDACTED]'"}`,
						checkJSON: true,
					},
					{
						name: "cross_field_prev_cleared_preserving_role_user_text_and_api_logs",
						in: `level=info role="user" tokens=30 prompt_tokens=10 completion_tokens=20` + "\n" +
							`level=info msg="summarized input text" token_bucket=10 tokens=30` + "\n" +
							`level=info msg="called backend api" token_bucket=10 tokens=30` + "\n" +
							`level=info method=pin token_bucket=10 tokens=123456`,
						want: `level=info role="user" tokens=30 prompt_tokens=10 completion_tokens=20` + "\n" +
							`level=info msg="summarized input text" token_bucket=10 tokens=30` + "\n" +
							`level=info msg="called backend api" token_bucket=10 tokens=30` + "\n" +
							`level=info method=pin token_bucket=10 tokens=[REDACTED]`,
					},
					{
						name: "comma_separated_urls_query_values_bounded_before_next_url",
						in:   `level=info urls=https://a.example/trace?service.name=checkout-prod-shared-service-01,https://b.example/trace?service.name=AbCdEfGh-IjKlMnOpQrStUv-01`,
						want: `level=info urls=https://a.example/trace?service.name=checkout-prod-shared-service-01,https://b.example/trace?service.name=[REDACTED]`,
					},
				},
			},
		}
		for _, g := range groups {
			t.Run(g.name, func(t *testing.T) {
				for _, tc := range g.cases {
					if tc.checkJSON {
						got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
						if got != tc.want {
							t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
						}
						if !json.Valid([]byte(got)) {
							t.Fatalf("%s: sanitized JSON invalid: %s", tc.name, got)
						}
					}
					assertExactParity(t, tc.name, tc.in+"\n", tc.want)
				}
			})
		}

		t.Run("backslash_run_unicode_escape_linear_scaling", func(t *testing.T) {
			measure := func(n int) int {
				steps := 0
				prev := testJSONUnicodeBackslashStepsHook
				testJSONUnicodeBackslashStepsHook = func(s int) { steps += s }
				defer func() { testJSONUnicodeBackslashStepsHook = prev }()
				line := `level=warn note="` + strings.Repeat(`\`, n) + `" dsn="reader:SecretPass47@tcp(db.example:3306)/app"` + "\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(line, nil, nil)
				if strings.Contains(got, "SecretPass47") {
					t.Fatalf("n=%d leaked SecretPass47: %q", n, got)
				}
				return steps
			}
			s400 := measure(400)
			s4000 := measure(4000)
			ratio := float64(s4000) / float64(max(1, s400))
			t.Logf("backslash_run_unicode_escape: n=400 steps=%d, n=4000 steps=%d (ratio=%.2fx)", s400, s4000, ratio)
			if s400 == 0 || ratio > 20.0 {
				t.Fatalf("expected O(N) backslash scan (ratio <= 20x), got s400=%d s4000=%d ratio=%.2fx", s400, s4000, ratio)
			}
			// Also verify colon-KV scanning inside JSON msg scales linearly over long backslash runs.
			measureMsg := func(n int) int {
				steps := 0
				prev := testJSONUnicodeBackslashStepsHook
				testJSONUnicodeBackslashStepsHook = func(s int) { steps += s }
				defer func() { testJSONUnicodeBackslashStepsHook = prev }()
				line := `{"msg":"confirmation_code: 483726` + strings.Repeat(`\\`, n/2) + `"}` + "\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(line, nil, nil)
				if strings.Contains(got, "483726") {
					t.Fatalf("n=%d leaked confirmation_code", n)
				}
				if !json.Valid([]byte(strings.TrimSpace(got))) {
					t.Fatalf("n=%d produced invalid JSON: %q", n, got)
				}
				return steps
			}
			m400 := measureMsg(400)
			m4000 := measureMsg(4000)
			mRatio := float64(m4000) / float64(max(1, m400))
			t.Logf("json_msg_colon_kv_backslash_run: n=400 steps=%d, n=4000 steps=%d (ratio=%.2fx)", m400, m4000, mRatio)
			if m400 == 0 || mRatio > 20.0 {
				t.Fatalf("expected O(N) json msg colon-KV backslash scan (ratio <= 20x), got m400=%d m4000=%d ratio=%.2fx", m400, m4000, mRatio)
			}
		})

		t.Run("comma_separated_url_list_frag_probe_linear_scaling", func(t *testing.T) {
			// Verify mid-list and trailing secrets inside a comma-separated URL list both redact.
			mixed := "level=info urls=https://a.example/x?page=1,https://app.example/verify/634275,https://app.example/#/reset-password/AbCdEfGhIjKlMnOpQrStUv\n"
			mixedWant := "level=info urls=https://a.example/x?page=1,https://app.example/verify/[REDACTED],https://app.example/#/reset-password/[REDACTED]"
			assertExactParity(t, "comma_separated_url_list_mid_and_trailing_secrets", mixed, mixedWant)

			// End with a plain #top anchor so removing ',' from fragProbe cannot skip
			// URLs 2..n via a single hash-route jump and reliably blows up ~100x.
			measure := func(n int) int {
				probed := 0
				prev := testWebhookFragProbeBytesHook
				testWebhookFragProbeBytesHook = func(b int) { probed += b }
				defer func() { testWebhookFragProbeBytesHook = prev }()
				line := "level=info urls=" + strings.Repeat("https://a.example/x?page=1,", n) + "https://app.example/docs#top\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(line, nil, nil)
				if !strings.HasSuffix(strings.TrimRight(got, "\n"), "https://app.example/docs#top") {
					t.Fatalf("n=%d unexpectedly altered trailing plain anchor: %q", n, got[max(0, len(got)-60):])
				}
				return probed
			}
			p400 := measure(400)
			p4000 := measure(4000)
			ratio := float64(p4000) / float64(max(1, p400))
			t.Logf("comma_separated_url_list_frag_probe: n=400 bytes=%d, n=4000 bytes=%d (ratio=%.2fx)", p400, p4000, ratio)
			if p400 == 0 || ratio > 20.0 {
				t.Fatalf("expected O(N) fragProbe scan (ratio <= 20x), got p400=%d p4000=%d ratio=%.2fx", p400, p4000, ratio)
			}
		})
	})

	t.Run("round24_review_regressions", func(t *testing.T) {
		type parityCase struct {
			name      string
			in        string
			want      string
			checkJSON bool
		}
		groups := []struct {
			name  string
			cases []parityCase
		}{
			{
				name: "mysql_native_dsn_password_containing_double_slash",
				cases: []parityCase{
					{
						name: "quoted_and_unquoted_base64_double_slash_passwords_and_scheme_uris",
						in: `level=warn authorization=denied response=403 uri="reader:ZGVt//9Pbmx5@tcp(db.example:3306)/metrics" component=bq` + "\n" +
							`level=warn uri=reader:ZGVt//9Pbmx5@unix(/var/run/mysqld.sock)/metrics component=bq` + "\n" +
							`level=warn uri="reader:ZGVt//9Pbmx5@/" component=bq` + "\n" +
							`level=warn uri=reader:ZGVt//9Pbmx5@tcp(db.example:3306)/metrics component=bq` + "\n" +
							`level=warn uri="mysql://reader:SecretPass47@db.example:3306/metrics" component=bq` + "\n" +
							`level=warn uri="https://user:PassWord47@example.com/path" component=bq`,
						want: `level=warn authorization=[REDACTED] response=403 uri="reader:[REDACTED]@tcp(db.example:3306)/metrics" component=bq` + "\n" +
							`level=warn uri=reader:[REDACTED]@unix(/var/run/mysqld.sock)/metrics component=bq` + "\n" +
							`level=warn uri="reader:[REDACTED]@/" component=bq` + "\n" +
							`level=warn uri=reader:[REDACTED]@tcp(db.example:3306)/metrics component=bq` + "\n" +
							`level=warn uri="mysql://reader:[REDACTED]@db.example:3306/metrics" component=bq` + "\n" +
							`level=warn uri="https://user:[REDACTED]@example.com/path" component=bq`,
					},
					{
						name:      "json_uri_and_msg_mysql_double_slash_password",
						in:        `{"uri":"reader:ZGVt//9Pbmx5@tcp(db.example:3306)/metrics","msg":"uri=\"reader:ZGVt//9Pbmx5@tcp(db.example:3306)/metrics\""}`,
						want:      `{"uri":"reader:[REDACTED]@tcp(db.example:3306)/metrics","msg":"uri=\"reader:[REDACTED]@tcp(db.example:3306)/metrics\""}`,
						checkJSON: true,
					},
					{
						name: "mysql_passwords_with_colon_double_slash_or_leading_double_slash",
						in: `level=warn uri=reader:a://b@tcp(db.example:3306)/metrics component=bq` + "\n" +
							`level=warn uri=reader:ab://cd@tcp(db.example:3306)/metrics component=bq` + "\n" +
							`level=warn uri="reader://9Pbmx5@tcp(db.example:3306)/metrics" component=bq` + "\n" +
							`level=warn uri=reader://9Pbmx5@tcp(db.example:3306)/metrics component=bq` + "\n" +
							`level=warn uri="reader://9Pbmx5@/" component=bq` + "\n" +
							`level=warn uri="https://alice@example.com/" component=bq` + "\n" +
							`level=warn uri="https://alice@/" component=bq` + "\n" +
							`level=warn uri="mysql://reader:SecretPass47@tcp(db.example:3306)/metrics" component=bq`,
						want: `level=warn uri=reader:[REDACTED]@tcp(db.example:3306)/metrics component=bq` + "\n" +
							`level=warn uri=reader:[REDACTED]@tcp(db.example:3306)/metrics component=bq` + "\n" +
							`level=warn uri="reader:[REDACTED]@tcp(db.example:3306)/metrics" component=bq` + "\n" +
							`level=warn uri=reader:[REDACTED]@tcp(db.example:3306)/metrics component=bq` + "\n" +
							`level=warn uri="reader:[REDACTED]@/" component=bq` + "\n" +
							`level=warn uri="https://alice@example.com/" component=bq` + "\n" +
							`level=warn uri="https://alice@/" component=bq` + "\n" +
							`level=warn uri="mysql://reader:[REDACTED]@tcp(db.example:3306)/metrics" component=bq`,
					},
				},
			},
			{
				name: "adjacent_code_prompt_phrasing_vs_benign_engineering_nouns",
				cases: []parityCase{
					{
						name: "direct_verb_code_prompts_veto_token_bucket_while_code_nouns_preserved",
						in: `level=info msg="Enter code to continue" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Enter code" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Type code below" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Submit code now" prompt_tokens=10 tokens=483726` + "\n" +
							`level=info msg="Provide code from email" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="submit code diff" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="enter code review" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="provide error code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="input code block" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="paste code snippet" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info role="user" tokens=30 prompt_tokens=10 completion_tokens=20`,
						want: `level=info msg="Enter code to continue" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Enter code" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Type code below" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Submit code now" prompt_tokens=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Provide code from email" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="submit code diff" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="enter code review" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="provide error code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="input code block" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="paste code snippet" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info role="user" tokens=30 prompt_tokens=10 completion_tokens=20`,
					},
				},
			},
			{
				name: "camel_case_trace_and_correlation_id_query_params",
				cases: []parityCase{
					{
						name: "traceid_spanid_correlationid_requestid_preserved_while_secret_ids_redacted",
						in: `level=info uri="https://app.example/lookup?traceId=4bf92f3577b34da6a3ce929d0e0e4736&spanId=00f067aa0ba902b7&parentSpanId=b7ad6b7169203331&correlationId=0123456789abcdef0123456789abcdef&requestId=fedcba9876543210fedcba9876543210" component=bq` + "\n" +
							`level=info uri="https://app.example/lookup?tokenId=0123456789abcdef0123456789abcdef&sessionId=fedcba9876543210fedcba9876543210&apiKey=AbCdEfGhIjKlMnOpQrStUvWx" component=bq`,
						want: `level=info uri="https://app.example/lookup?traceId=4bf92f3577b34da6a3ce929d0e0e4736&spanId=00f067aa0ba902b7&parentSpanId=b7ad6b7169203331&correlationId=0123456789abcdef0123456789abcdef&requestId=fedcba9876543210fedcba9876543210" component=bq` + "\n" +
							`level=info uri="https://app.example/lookup?tokenId=[REDACTED]&sessionId=[REDACTED]&apiKey=[REDACTED]" component=bq`,
					},
					{
						name: "direct_colon_empty_api_key_preserves_camel_case_traceid",
						in:   strings.Join([]string{"X-Api-Key:", "traceId=" + "4bf92f3577b34da6a3ce929d0e0e4736", "component=bq"}, " "),
						want: strings.Join([]string{"X-Api-Key:", "traceId=" + "4bf92f3577b34da6a3ce929d0e0e4736", "component=bq"}, " "),
					},
				},
			},
			{
				name: "hash_fragment_unicode_odd_backslash_runs",
				cases: []parityCase{
					{
						name:      "odd_backslash_unicode_hash_redacts_while_quad_backslash_stays_literal",
						in:        `{"a":"https://app.example/app?lang=en\u0023/reset-password/AbCdEfGhIjKlMnOpQrStUv","b":"https://app.example/app?lang=en\\\u0023/reset-password/AbCdEfGhIjKlMnOpQrStUv","c":"https://app.example/app?lang=en\\\\\u0023/reset-password/AbCdEfGhIjKlMnOpQrStUv"}`,
						want:      `{"a":"https://app.example/app?lang=en\u0023/reset-password/[REDACTED]","b":"https://app.example/app?lang=en\\\u0023/reset-password/[REDACTED]","c":"https://app.example/app?lang=en\\\\\u0023/reset-password/[REDACTED]"}`,
						checkJSON: true,
					},
				},
			},
			{
				name: "camel_case_numeric_json_codes_and_json_newline_before_colon_kv",
				cases: []parityCase{
					{
						name:      "camel_case_numeric_verification_codes_masked_while_status_codes_preserved",
						in:        `{"verificationCode":483726,"confirmationCode":483726,"mfaCode":483726,"otpCode":483726,"oauthVerifier":483726,"recoveryCode":483726,"resetCode":483726,"authCode":483726,"securityCode":483726,"passCode":483726,"backupCode":483726,"statusCode":200,"errorCode":404,"httpCode":200,"exitCode":0,"responseCode":403}`,
						want:      `{"verificationCode":"[REDACTED]","confirmationCode":"[REDACTED]","mfaCode":"[REDACTED]","otpCode":"[REDACTED]","oauthVerifier":"[REDACTED]","recoveryCode":"[REDACTED]","resetCode":"[REDACTED]","authCode":"[REDACTED]","securityCode":"[REDACTED]","passCode":"[REDACTED]","backupCode":"[REDACTED]","statusCode":200,"errorCode":404,"httpCode":200,"exitCode":0,"responseCode":403}`,
						checkJSON: true,
					},
					{
						name:      "json_newline_tab_escapes_immediately_before_colon_kv_secrets",
						in:        `{"msg":"hello\npassword: SecretValue123","message":"hello\r\nconfirmation_code: 483726","detail":"hello\toauth_verifier: 7be083ca","description":"hello\\npassword: LiteralNotKey"}`,
						want:      `{"msg":"hello\npassword: [REDACTED]","message":"hello\r\nconfirmation_code: [REDACTED]","detail":"hello\toauth_verifier: [REDACTED]","description":"hello\\npassword: LiteralNotKey"}`,
						checkJSON: true,
					},
					{
						name:      "prefixed_oauth_and_long_camel_case_numeric_json_keys",
						in:        `{"userOAuthVerifier":483726,"veryLongApplicationNamespacePrefixUserConfirmationCode":483726,"statusCode":200}`,
						want:      `{"userOAuthVerifier":"[REDACTED]","veryLongApplicationNamespacePrefixUserConfirmationCode":"[REDACTED]","statusCode":200}`,
						checkJSON: true,
					},
				},
			},
		}
		for _, g := range groups {
			t.Run(g.name, func(t *testing.T) {
				for _, tc := range g.cases {
					if tc.checkJSON {
						got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
						if got != tc.want {
							t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
						}
						if !json.Valid([]byte(got)) {
							t.Fatalf("%s: sanitized JSON invalid: %s", tc.name, got)
						}
					}
					assertExactParity(t, tc.name, tc.in+"\n", tc.want)
				}
			})
		}

		t.Run("hash_fragment_probe_backslash_run_linear_scaling", func(t *testing.T) {
			measure := func(n int) int {
				steps := 0
				prev := testJSONUnicodeBackslashStepsHook
				testJSONUnicodeBackslashStepsHook = func(s int) { steps += s }
				defer func() { testJSONUnicodeBackslashStepsHook = prev }()
				line := `level=info uri="https://a.example/x?k=` + strings.Repeat(`\`, n) + `#top"` + "\n"
				got := sanitizeCollectorDiagnosticsWithExporterID(line, nil, nil)
				if !strings.HasSuffix(strings.TrimRight(got, "\n"), `#top"`) {
					t.Fatalf("n=%d unexpectedly altered trailing #top anchor", n)
				}
				return steps
			}
			s4k := measure(4000)
			s40k := measure(40000)
			ratio := float64(s40k) / float64(max(1, s4k))
			t.Logf("hash_fragment_probe_backslash_run: n=4000 steps=%d, n=40000 steps=%d (ratio=%.2fx)", s4k, s40k, ratio)
			if s4k == 0 || ratio > 20.0 {
				t.Fatalf("expected O(N) fragProbe backslash scan (ratio <= 20x), got s4k=%d s40k=%d ratio=%.2fx", s4k, s40k, ratio)
			}
		})
	})

	t.Run("round25_review_regressions", func(t *testing.T) {
		t.Parallel()
		type parityCase struct {
			name      string
			in        string
			want      string
			checkJSON bool
		}
		groups := []struct {
			name  string
			cases []parityCase
		}{
			{
				name: "libpq_and_odbc_connection_string_passwords",
				cases: []parityCase{
					{
						name: "libpq_and_odbc_inside_quoted_uri_dsn_and_standalone",
						in: `level=warn authorization=denied response=403 uri="host=db.example port=5432 dbname=metrics user=reader password=SecretLibpqPass sslmode=require" component=bq` + "\n" +
							`level=warn uri="host=db.example user=reader password='p a s s' sslpassword=KeyPass99 sslmode=verify-full" component=bq` + "\n" +
							`level=warn uri="host=db.example user=reader password='p\'a\\ss' sslmode=require" component=bq` + "\n" +
							`level=warn authorization=denied response=403 uri="Driver={ODBC Driver 18};Server=db.example,1433;Database=metrics;Uid=reader;PWD=SecretOdbcPass;Encrypt=yes;" component=bq` + "\n" +
							`level=warn dsn="Driver={ODBC Driver 18};Server=db.example,1433;Uid=reader;PWD={my;sec}}ret};Encrypt=yes;" component=bq` + "\n" +
							`level=warn conn="Endpoint=sb://bus.example/;SharedAccessKeyName=RootManage;SharedAccessKey=AbCdEfGh1234567890" component=bq` + "\n" +
							`level=warn Driver={ODBC Driver 18};Server=db.example,1433;Uid=reader;PWD=StandaloneOdbcPass;Encrypt=yes;` + "\n" +
							`level=info msg="host=db.example has_password=true use_password=false password_set=true" component=bq`,
						want: `level=warn authorization=[REDACTED] response=403 uri="host=db.example port=5432 dbname=metrics user=reader password=[REDACTED] sslmode=require" component=bq` + "\n" +
							`level=warn uri="host=db.example user=reader password='[REDACTED]' sslpassword=[REDACTED] sslmode=verify-full" component=bq` + "\n" +
							`level=warn uri="host=db.example user=reader password='[REDACTED]' sslmode=require" component=bq` + "\n" +
							`level=warn authorization=[REDACTED] response=403 uri="Driver={ODBC Driver 18};Server=db.example,1433;Database=metrics;Uid=reader;PWD=[REDACTED];Encrypt=yes;" component=bq` + "\n" +
							`level=warn dsn="Driver={ODBC Driver 18};Server=db.example,1433;Uid=reader;PWD={[REDACTED]};Encrypt=yes;" component=bq` + "\n" +
							`level=warn conn="Endpoint=sb://bus.example/;SharedAccessKeyName=RootManage;SharedAccessKey=[REDACTED]" component=bq` + "\n" +
							`level=warn Driver={ODBC Driver 18};Server=db.example,1433;Uid=reader;PWD=[REDACTED];Encrypt=yes;` + "\n" +
							`level=info msg="host=db.example has_password=true use_password=false password_set=true" component=bq`,
					},
					{
						name:      "json_uri_dsn_and_msg_libpq_and_odbc_valid_json",
						in:        `{"uri":"host=db.example port=5432 user=reader password=SecretLibpqPass sslmode=require","dsn":"Driver={ODBC Driver 18};Server=db.example,1433;Uid=reader;PWD=SecretOdbcPass;Encrypt=yes;","msg":"uri=\"host=db.example user=reader password=NestedPass47\""}`,
						want:      `{"uri":"host=db.example port=5432 user=reader password=[REDACTED] sslmode=require","dsn":"Driver={ODBC Driver 18};Server=db.example,1433;Uid=reader;PWD=[REDACTED];Encrypt=yes;","msg":"uri=\"host=db.example user=reader password=[REDACTED]\""}`,
						checkJSON: true,
					},
					{
						name: "odbc_wrapped_in_msg_space_keys_and_adonet_doubled_quotes",
						in: `level=warn msg="uri=\"Driver={ODBC Driver 18};Server=db.example,1433;Uid=reader;PWD=SecretOdbcPass;Encrypt=yes;\""` + "\n" +
							`level=warn conn="Endpoint=sb://bus.example/;Shared Access Key=SecKey1;Account Key=AccKey2;Database Password=DbPass3"` + "\n" +
							`level=warn dsn='Server=db.example;User ID=sa;Password="my""secret";' component=bq`,
						want: `level=warn msg="uri=\"Driver={ODBC Driver 18};Server=db.example,1433;Uid=reader;PWD=[REDACTED];Encrypt=yes;\""` + "\n" +
							`level=warn conn="Endpoint=sb://bus.example/;Shared Access Key=[REDACTED];Account Key=[REDACTED];Database Password=[REDACTED]"` + "\n" +
							`level=warn dsn='Server=db.example;User ID=sa;Password="[REDACTED]";' component=bq`,
					},
					{
						name:      "json_connectionstring_camel_case_standalone_libpq",
						in:        `{"connectionString":"host=db.example port=5432 user=reader password=SecretLibpqPass sslmode=require"}`,
						want:      `{"connectionString":"host=db.example port=5432 user=reader password=[REDACTED] sslmode=require"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_wrapped_braced_odbc",
						in:        `{"msg":"uri=\"Driver={ODBC Driver 18};Server=db.example,1433;Uid=reader;PWD={my;sec}}ret};Encrypt=yes;\""}`,
						want:      `{"msg":"uri=\"Driver={ODBC Driver 18};Server=db.example,1433;Uid=reader;PWD={[REDACTED]};Encrypt=yes;\""}`,
						checkJSON: true,
					},
				},
			},
			{
				name: "digest_auth_response_hash_redaction",
				cases: []parityCase{
					{
						name: "digest_response_hex_masked_in_both_orders_while_status_codes_preserved",
						in: `level=warn authorization=denied auth_scheme=Digest response=6629fae49393a05397450978507c4ef1 uri=/api/data component=bq` + "\n" +
							`level=warn authorization=denied auth_scheme=Digest response="6629fae49393a05397450978507c4ef1" uri=/api/data component=bq` + "\n" +
							`level=warn response=6629fae49393a05397450978507c4ef1 auth_scheme=Digest authorization=denied component=bq` + "\n" +
							`level=warn auth_scheme=Digest response=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 component=bq` + "\n" +
							`level=warn realm=api nonce=dcd98b7102dd2f0e8b11d0f600bfb0c093 response=6629fae49393a05397450978507c4ef1 component=bq` + "\n" +
							`level=warn nc=00000001 cnonce=0a4f113b response=6629fae49393a05397450978507c4ef1 component=bq` + "\n" +
							`level=warn authorization=denied auth_scheme=Digest response=401 component=bq` + "\n" +
							`level=warn authorization=denied auth_scheme=Digest response=denied component=bq` + "\n" +
							`level=warn authorization=denied response=403 component=bq`,
						want: `level=warn authorization=[REDACTED] auth_scheme=Digest response=[REDACTED] uri=/api/data component=bq` + "\n" +
							`level=warn authorization=[REDACTED] auth_scheme=Digest response="[REDACTED]" uri=/api/data component=bq` + "\n" +
							`level=warn response=[REDACTED] auth_scheme=Digest authorization=[REDACTED] component=bq` + "\n" +
							`level=warn auth_scheme=Digest response=[REDACTED] component=bq` + "\n" +
							`level=warn realm=api nonce=dcd98b7102dd2f0e8b11d0f600bfb0c093 response=[REDACTED] component=bq` + "\n" +
							`level=warn nc=00000001 cnonce=0a4f113b response=[REDACTED] component=bq` + "\n" +
							`level=warn authorization=[REDACTED] auth_scheme=Digest response=401 component=bq` + "\n" +
							`level=warn authorization=[REDACTED] auth_scheme=Digest response=denied component=bq` + "\n" +
							`level=warn authorization=[REDACTED] response=403 component=bq`,
					},
					{
						name:      "json_digest_response_hex_masked_while_status_preserved",
						in:        `{"authorization":"denied","auth_scheme":"Digest","response":"6629fae49393a05397450978507c4ef1"}`,
						want:      `{"authorization":"[REDACTED]","auth_scheme":"Digest","response":"[REDACTED]"}`,
						checkJSON: true,
					},
					{
						name:      "json_digest_status_401_preserved",
						in:        `{"authorization":"denied","auth_scheme":"Digest","response":"401"}`,
						want:      `{"authorization":"[REDACTED]","auth_scheme":"Digest","response":"401"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_embedded_digest_response_hex_masked_while_401_preserved",
						in:        `{"msg":"authorization=denied auth_scheme=Digest response=6629fae49393a05397450978507c4ef1 uri=/api","detail":"authorization=denied auth_scheme=Digest response=401"}`,
						want:      `{"msg":"authorization=[REDACTED] auth_scheme=Digest response=[REDACTED] uri=/api","detail":"authorization=[REDACTED] auth_scheme=Digest response=401"}`,
						checkJSON: true,
					},
				},
			},
			{
				name: "email_and_expiring_code_prompts_veto_sibling_counters",
				cases: []parityCase{
					{
						name: "email_and_expiring_code_prompts_masked_while_benign_code_phrases_preserved",
						in: `level=info msg="Use the code from your email" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Your code expires in five minutes" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Copy the code from your inbox" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Your code is valid for 10 minutes" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="The code was sent to your phone" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Code expiring soon" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Redeem the code" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="submit code diff" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="enter code review" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="provide error code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="use error code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="your error code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="your source code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="your code review" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="use the code block" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="copy the code snippet" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="check the status code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="check exit code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="extracted code from text" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="convert code to text" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="refactoring your code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="compiling your code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="debugging your code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="Your code: 483726" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="Your code is 483726" token_bucket=10 tokens=483726` + "\n" +
							`level=info msg="code sent via text" token_bucket=10 tokens=483726` + "\n" +
							`level=info role="user" tokens=30 prompt_tokens=10 completion_tokens=20`,
						want: `level=info msg="Use the code from your email" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Your code expires in five minutes" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Copy the code from your inbox" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Your code is valid for 10 minutes" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="The code was sent to your phone" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Code expiring soon" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Redeem the code" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="submit code diff" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="enter code review" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="provide error code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="use error code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="your error code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="your source code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="your code review" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="use the code block" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="copy the code snippet" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="check the status code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="check exit code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="extracted code from text" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="convert code to text" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="refactoring your code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="compiling your code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="debugging your code" prompt_tokens=10 completion_tokens=20 tokens=30` + "\n" +
							`level=info msg="Your code: 483726" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="Your code is 483726" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info msg="code sent via text" token_bucket=10 tokens=[REDACTED]` + "\n" +
							`level=info role="user" tokens=30 prompt_tokens=10 completion_tokens=20`,
					},
				},
			},
			{
				name: "otp_and_totp_route_path_redaction",
				cases: []parityCase{
					{
						name: "otp_totp_codes_and_hex_tokens_masked_while_static_subroutes_preserved",
						in: `level=warn authorization=denied response=403 uri=/auth/otp/483726 component=bq` + "\n" +
							`level=warn authorization=denied response=403 uri=/auth/totp/483726 component=bq` + "\n" +
							`level=info uri=https://auth.example.com/api/v1/auth/otp/829104 component=bq` + "\n" +
							`level=info uri=/auth/otp/7be083ca9f12 component=bq` + "\n" +
							`level=info uri=https://app.example/#/auth/otp/483726 component=bq` + "\n" +
							`level=info uri=/auth/otp/status component=bq` + "\n" +
							`level=info uri=/auth/otp/setup component=bq` + "\n" +
							`level=info uri=/auth/otp/enroll component=bq` + "\n" +
							`level=info uri=/docs/otp/overview component=bq`,
						want: `level=warn authorization=[REDACTED] response=403 uri=/auth/otp/[REDACTED] component=bq` + "\n" +
							`level=warn authorization=[REDACTED] response=403 uri=/auth/totp/[REDACTED] component=bq` + "\n" +
							`level=info uri=https://auth.example.com/api/v1/auth/otp/[REDACTED] component=bq` + "\n" +
							`level=info uri=/auth/otp/[REDACTED] component=bq` + "\n" +
							`level=info uri=https://app.example/#/auth/otp/[REDACTED] component=bq` + "\n" +
							`level=info uri=/auth/otp/status component=bq` + "\n" +
							`level=info uri=/auth/otp/setup component=bq` + "\n" +
							`level=info uri=/auth/otp/enroll component=bq` + "\n" +
							`level=info uri=/docs/otp/overview component=bq`,
					},
					{
						name: "short_alphanumeric_otp_codes_masked_while_tech_tokens_preserved",
						in: `level=info uri=/auth/otp/ABC123 component=bq` + "\n" +
							`level=info uri=/auth/otp/A7B9K2 component=bq` + "\n" +
							`level=info uri=/auth/totp/7b83ca component=bq` + "\n" +
							`level=info uri=/auth/otp/oauth2 component=bq` + "\n" +
							`level=info uri=/auth/otp/resend component=bq` + "\n" +
							`level=info uri=/auth/otp/qrcode component=bq`,
						want: `level=info uri=/auth/otp/[REDACTED] component=bq` + "\n" +
							`level=info uri=/auth/otp/[REDACTED] component=bq` + "\n" +
							`level=info uri=/auth/totp/[REDACTED] component=bq` + "\n" +
							`level=info uri=/auth/otp/oauth2 component=bq` + "\n" +
							`level=info uri=/auth/otp/resend component=bq` + "\n" +
							`level=info uri=/auth/otp/qrcode component=bq`,
					},
				},
			},
		}
		for _, g := range groups {
			t.Run(g.name, func(t *testing.T) {
				for _, tc := range g.cases {
					if tc.checkJSON {
						got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
						if got != tc.want {
							t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
						}
						if !json.Valid([]byte(got)) {
							t.Fatalf("%s: sanitized JSON invalid: %s", tc.name, got)
						}
					}
					assertExactParity(t, tc.name, tc.in+"\n", tc.want)
				}
			})
		}
	})

	t.Run("round26_review_regressions", func(t *testing.T) {
		t.Parallel()
		type parityCase struct {
			name      string
			in        string
			want      string
			checkJSON bool
		}
		cosmosKey := strings.Join([]string{
			"AbCdEf0123456789+/",
			"GhIjKlMnOpQrStUvWxYz0123456789+/",
			"AbCdEf0123456789==",
		}, "")
		groups := []struct {
			name  string
			cases []parityCase
		}{
			{
				name: "empty_password_preserves_json_and_quoted_fields",
				cases: []parityCase{
					{
						name:      "json_connectionstring_empty_password",
						in:        `{"connectionString":"Server=db;Database=metrics;Password=","component":"bq"}`,
						want:      `{"connectionString":"Server=db;Database=metrics;Password=","component":"bq"}`,
						checkJSON: true,
					},
					{
						name:      "json_otherfield_empty_password",
						in:        `{"otherField":"Server=db;Database=metrics;Password=","component":"bq"}`,
						want:      `{"otherField":"Server=db;Database=metrics;Password=","component":"bq"}`,
						checkJSON: true,
					},
					{
						name:      "json_uri_libpq_empty_password",
						in:        `{"uri":"host=db user=reader password=","component":"bq"}`,
						want:      `{"uri":"host=db user=reader password=","component":"bq"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_nested_json_empty_password",
						in:        `{"msg":"{\"otherField\":\"Server=db;Database=metrics;Password=\",\"component\":\"bq\"}"}`,
						want:      `{"msg":"{\"otherField\":\"Server=db;Database=metrics;Password=\",\"component\":\"bq\"}"}`,
						checkJSON: true,
					},
					{
						name:      "json_otherfield_unclosed_braced_password_preserves_json_boundary",
						in:        `{"otherField":"Server=db;Uid=u;Password={unclosed","component":"bq"}`,
						want:      `{"otherField":"Server=db;Uid=u;Password={[REDACTED]","component":"bq"}`,
						checkJSON: true,
					},
					{
						name: "logfmt_quoted_empty_password_variants",
						in: `level=info uri="Server=db;Database=metrics;Password=" component=bq` + "\n" +
							`level=info uri="Server=db;Database=metrics;Password=;Encrypt=yes" component=bq` + "\n" +
							`level=info uri='Server=db;Database=metrics;Password=' component=bq` + "\n" +
							`level=info uri="host=db user=reader password=" component=bq`,
						want: `level=info uri="Server=db;Database=metrics;Password=" component=bq` + "\n" +
							`level=info uri="Server=db;Database=metrics;Password=;Encrypt=yes" component=bq` + "\n" +
							`level=info uri='Server=db;Database=metrics;Password=' component=bq` + "\n" +
							`level=info uri="host=db user=reader password=" component=bq`,
					},
				},
			},
			{
				name: "libpq_spaces_around_equals_and_comma_semicolon_passwords",
				cases: []parityCase{
					{
						name: "libpq_spaced_eq_and_comma_semicolon_unquoted_values",
						in: `level=warn uri="host = db.example port = 5432 user = reader password = SecretSpacePass" component=bq` + "\n" +
							`level=warn uri="host = db.example port = 5432 user = reader password = 'sec ret'" component=bq` + "\n" +
							`level=warn uri="host=db.example user=reader password=first,Tail42 sslmode=require" component=bq` + "\n" +
							`level=warn uri="host=db.example user=reader password=first;Tail42 sslmode=require" component=bq` + "\n" +
							`level=warn uri="host=db.example user=reader password= sslmode=require" component=bq`,
						want: `level=warn uri="host = db.example port = 5432 user = reader password = [REDACTED]" component=bq` + "\n" +
							`level=warn uri="host = db.example port = 5432 user = reader password = '[REDACTED]'" component=bq` + "\n" +
							`level=warn uri="host=db.example user=reader password=[REDACTED] sslmode=require" component=bq` + "\n" +
							`level=warn uri="host=db.example user=reader password=[REDACTED] sslmode=require" component=bq` + "\n" +
							`level=warn uri="host=db.example user=reader password= sslmode=require" component=bq`,
					},
					{
						name:      "json_connectionstring_libpq_spaced_eq_with_comma",
						in:        `{"connectionString":"host = db.example user = reader password = first,Tail42"}`,
						want:      `{"connectionString":"host = db.example user = reader password = [REDACTED]"}`,
						checkJSON: true,
					},
					{
						name:      "json_connectionstring_libpq_spaced_eq_single_quoted",
						in:        `{"connectionString":"host = db.example port = 5432 user = reader password = 'sec ret' sslmode = require"}`,
						want:      `{"connectionString":"host = db.example port = 5432 user = reader password = '[REDACTED]' sslmode = require"}`,
						checkJSON: true,
					},
					{
						name: "libpq_standalone_and_single_quoted_without_semicolon",
						in: `host = db.example port = 5432 user = reader password = SecretSpacePass` + "\n" +
							`level=warn uri='host = db.example port = 5432 user = reader password = SecretSpacePass' component=bq` + "\n" +
							`level=warn uri='host=db.example user=reader password=SecretLibpqPass' component=bq`,
						want: `host = db.example port = 5432 user = reader password = [REDACTED]` + "\n" +
							`level=warn uri='host = db.example port = 5432 user = reader password = [REDACTED]' component=bq` + "\n" +
							`level=warn uri='host=db.example user=reader password=[REDACTED]' component=bq`,
					},
					{
						name:      "json_otherfield_libpq_spaced_eq",
						in:        `{"otherField":"host = db.example port = 5432 user = reader password = SecretSpacePass"}`,
						want:      `{"otherField":"host = db.example port = 5432 user = reader password = [REDACTED]"}`,
						checkJSON: true,
					},
					{
						name:      "json_connectionstring_libpq_backslash_prefixed_passwords",
						in:        `{"connectionString":"host=db.example user=reader password=\u0026SecretPass47 sslmode=require"}`,
						want:      `{"connectionString":"host=db.example user=reader password=[REDACTED] sslmode=require"}`,
						checkJSON: true,
					},
					{
						name:      "json_connectionstring_libpq_double_backslash_password",
						in:        `{"connectionString":"host=db.example user=reader password=\\SecretPass47 sslmode=require"}`,
						want:      `{"connectionString":"host=db.example user=reader password=[REDACTED] sslmode=require"}`,
						checkJSON: true,
					},
					{
						name: "logfmt_single_quoted_libpq_escaped_single_quote_password",
						in: `level=warn uri='host=db.example user=reader password=\'sec\'ret\'' component=bq` + "\n" +
							`level=warn uri='host=db.example user=reader password=\'sec ret\' sslmode=require' component=bq`,
						want: `level=warn uri='host=db.example user=reader password=\'[REDACTED]\'' component=bq` + "\n" +
							`level=warn uri='host=db.example user=reader password=\'[REDACTED]\' sslmode=require' component=bq`,
					},
				},
			},
			{
				name: "adonet_quotes_inside_unquoted_and_doubled_quoted_passwords",
				cases: []parityCase{
					{
						name: "adonet_unquoted_quotes_and_doubled_quotes_logfmt",
						in: `level=warn uri="Server=db.example;Uid=sa;Password=abc'def;Encrypt=yes" component=bq` + "\n" +
							`level=warn uri='Server=db.example;Uid=sa;Password=abc"def;Encrypt=yes' component=bq` + "\n" +
							`level=warn dsn="Server=db.example;Uid=sa;Password='my''secret';Encrypt=yes" component=bq` + "\n" +
							`level=warn dsn='Server=db.example;Uid=sa;Password="my""secret";Encrypt=yes' component=bq` + "\n" +
							`level=warn dsn='Server=db.example;Uid=sa;Password=''mysecret'';Encrypt=yes' component=bq`,
						want: `level=warn uri="Server=db.example;Uid=sa;Password=[REDACTED];Encrypt=yes" component=bq` + "\n" +
							`level=warn uri='Server=db.example;Uid=sa;Password=[REDACTED];Encrypt=yes' component=bq` + "\n" +
							`level=warn dsn="Server=db.example;Uid=sa;Password='[REDACTED]';Encrypt=yes" component=bq` + "\n" +
							`level=warn dsn='Server=db.example;Uid=sa;Password="[REDACTED]";Encrypt=yes' component=bq` + "\n" +
							`level=warn dsn='Server=db.example;Uid=sa;Password=''[REDACTED]'';Encrypt=yes' component=bq`,
					},
					{
						name:      "json_connectionstring_adonet_doubled_escaped_quotes",
						in:        `{"connectionString":"Server=db.example;Uid=sa;Password=\"my\"\"secret\";Encrypt=yes"}`,
						want:      `{"connectionString":"Server=db.example;Uid=sa;Password=\"[REDACTED]\";Encrypt=yes"}`,
						checkJSON: true,
					},
					{
						name:      "json_connectionstring_adonet_unquoted_apostrophe",
						in:        `{"connectionString":"Server=db.example;Uid=sa;Password=abc'def;Encrypt=yes"}`,
						want:      `{"connectionString":"Server=db.example;Uid=sa;Password=[REDACTED];Encrypt=yes"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_wrapped_adonet_doubled_escaped_quotes",
						in:        `{"msg":"uri=\"Server=db.example;Uid=sa;Password=\\\"my\\\"\\\"secret\\\";Encrypt=yes\""}`,
						want:      `{"msg":"uri=\"Server=db.example;Uid=sa;Password=\\\"[REDACTED]\\\";Encrypt=yes\""}`,
						checkJSON: true,
					},
					{
						name:      "json_connectionstring_adonet_unicode_escaped_prefix_password",
						in:        `{"connectionString":"Server=db;Uid=sa;Password=\u0026SecretPass47;Encrypt=yes"}`,
						want:      `{"connectionString":"Server=db;Uid=sa;Password=[REDACTED];Encrypt=yes"}`,
						checkJSON: true,
					},
					{
						name:      "json_connectionstring_adonet_double_backslash_prefix_password",
						in:        `{"connectionString":"Server=db;Uid=sa;Password=\\SecretPass47;Encrypt=yes"}`,
						want:      `{"connectionString":"Server=db;Uid=sa;Password=[REDACTED];Encrypt=yes"}`,
						checkJSON: true,
					},
				},
			},
			{
				name: "auth_scheme_camel_case_and_siblings_digest_response",
				cases: []parityCase{
					{
						name: "logfmt_camel_case_auth_scheme_digest_response",
						in: `level=warn authScheme=Digest response=6629fae49393a05397450978507c4ef1 component=bq` + "\n" +
							`level=warn authType=Digest response=6629fae49393a05397450978507c4ef1 component=bq` + "\n" +
							`level=warn authMethod=Digest response=6629fae49393a05397450978507c4ef1 component=bq` + "\n" +
							`level=warn authorizationScheme=Digest response=6629fae49393a05397450978507c4ef1 component=bq` + "\n" +
							`level=warn authScheme=Digest response=401 component=bq` + "\n" +
							`level=warn authScheme=Digest response=403 component=bq`,
						want: `level=warn authScheme=Digest response=[REDACTED] component=bq` + "\n" +
							`level=warn authType=Digest response=[REDACTED] component=bq` + "\n" +
							`level=warn authMethod=Digest response=[REDACTED] component=bq` + "\n" +
							`level=warn authorizationScheme=Digest response=[REDACTED] component=bq` + "\n" +
							`level=warn authScheme=Digest response=401 component=bq` + "\n" +
							`level=warn authScheme=Digest response=403 component=bq`,
					},
					{
						name:      "json_authscheme_digest_response_hex",
						in:        `{"authScheme":"Digest","response":"6629fae49393a05397450978507c4ef1"}`,
						want:      `{"authScheme":"Digest","response":"[REDACTED]"}`,
						checkJSON: true,
					},
					{
						name:      "json_authscheme_digest_response_401_preserved",
						in:        `{"authScheme":"Digest","response":"401"}`,
						want:      `{"authScheme":"Digest","response":"401"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_authscheme_digest_response_hex",
						in:        `{"msg":"authScheme=Digest response=6629fae49393a05397450978507c4ef1 status=401"}`,
						want:      `{"msg":"authScheme=Digest response=[REDACTED] status=401"}`,
						checkJSON: true,
					},
					{
						name:      "json_msg_authscheme_digest_response_401_preserved",
						in:        `{"msg":"authScheme=Digest response=401 component=bq"}`,
						want:      `{"msg":"authScheme=Digest response=401 component=bq"}`,
						checkJSON: true,
					},
					{
						name:      "json_wwwauthenticate_camel_case_digest_response",
						in:        `{"wwwAuthenticate":"Digest realm=api","response":"6629fae49393a05397450978507c4ef1"}`,
						want:      `{"wwwAuthenticate":"Digest realm=api","response":"[REDACTED]"}`,
						checkJSON: true,
					},
					{
						name: "logfmt_http_response_header_www_authenticate_digest_response",
						in: `level=warn http_response_header_www_authenticate="Digest" response=6629fae49393a05397450978507c4ef1 component=bq` + "\n" +
							`level=warn http_response_header_www_authenticate="Digest" response=401 component=bq`,
						want: `level=warn http_response_header_www_authenticate="Digest" response=[REDACTED] component=bq` + "\n" +
							`level=warn http_response_header_www_authenticate="Digest" response=401 component=bq`,
					},
					{
						name: "logfmt_indexed_http_response_header_www_authenticate_digest_response",
						in: `level=warn http.response.header.www-authenticate[0]="Digest" response=6629fae49393a05397450978507c4ef1 component=bq` + "\n" +
							`level=warn http.response.header.www-authenticate[0]="Digest" response=401 component=bq`,
						want: `level=warn http.response.header.www-authenticate[0]="Digest" response=[REDACTED] component=bq` + "\n" +
							`level=warn http.response.header.www-authenticate[0]="Digest" response=401 component=bq`,
					},
					{
						name:      "json_indexed_http_response_header_www_authenticate_digest_response",
						in:        `{"http.response.header.www-authenticate[0]":"Digest","response":"6629fae49393a05397450978507c4ef1"}`,
						want:      `{"http.response.header.www-authenticate[0]":"Digest","response":"[REDACTED]"}`,
						checkJSON: true,
					},
				},
			},
			{
				name: "cosmos_db_account_endpoint_and_key_both_orders",
				cases: []parityCase{
					{
						name: "logfmt_and_standalone_cosmos_both_orders",
						in: `level=warn uri="AccountEndpoint=https://acct.documents.azure.com:443/;AccountKey=` + cosmosKey + `;" component=bq` + "\n" +
							`level=warn uri="AccountKey=` + cosmosKey + `;AccountEndpoint=https://acct.documents.azure.com:443/;" component=bq` + "\n" +
							`AccountEndpoint=https://acct.documents.azure.com:443/;AccountKey=` + cosmosKey + `;` + "\n" +
							`AccountKey=` + cosmosKey + `;AccountEndpoint=https://acct.documents.azure.com:443/;`,
						want: `level=warn uri="AccountEndpoint=https://acct.documents.azure.com:443/;AccountKey=[REDACTED];" component=bq` + "\n" +
							`level=warn uri="AccountKey=[REDACTED];AccountEndpoint=https://acct.documents.azure.com:443/;" component=bq` + "\n" +
							`AccountEndpoint=https://acct.documents.azure.com:443/;AccountKey=[REDACTED];` + "\n" +
							`AccountKey=[REDACTED];AccountEndpoint=https://acct.documents.azure.com:443/;`,
					},
					{
						name:      "json_connectionstring_cosmos_endpoint_first",
						in:        `{"connectionString":"AccountEndpoint=https://acct.documents.azure.com:443/;AccountKey=` + cosmosKey + `;"}`,
						want:      `{"connectionString":"AccountEndpoint=https://acct.documents.azure.com:443/;AccountKey=[REDACTED];"}`,
						checkJSON: true,
					},
					{
						name:      "json_connectionstring_cosmos_key_first",
						in:        `{"connectionString":"AccountKey=` + cosmosKey + `;AccountEndpoint=https://acct.documents.azure.com:443/;"}`,
						want:      `{"connectionString":"AccountKey=[REDACTED];AccountEndpoint=https://acct.documents.azure.com:443/;"}`,
						checkJSON: true,
					},
					{
						name:      "json_uri_cosmos_key_first",
						in:        `{"uri":"AccountKey=` + cosmosKey + `;AccountEndpoint=https://acct.documents.azure.com:443/;"}`,
						want:      `{"uri":"AccountKey=[REDACTED];AccountEndpoint=https://acct.documents.azure.com:443/;"}`,
						checkJSON: true,
					},
					{
						name:      "json_otherfield_cosmos_key_first",
						in:        `{"otherField":"AccountKey=` + cosmosKey + `;AccountEndpoint=https://acct.documents.azure.com:443/;"}`,
						want:      `{"otherField":"AccountKey=[REDACTED];AccountEndpoint=https://acct.documents.azure.com:443/;"}`,
						checkJSON: true,
					},
					{
						name:      "json_otherfield_blob_endpoint_shared_access_signature",
						in:        `{"otherField":"BlobEndpoint=https://acct.blob.core.windows.net/;SharedAccessSignature=sv=2022-11-02&sig=` + strings.Join([]string{"AbCdEfGh", "1234567890=="}, "") + `;"}`,
						want:      `{"otherField":"BlobEndpoint=https://acct.blob.core.windows.net/;SharedAccessSignature=[REDACTED];"}`,
						checkJSON: true,
					},
				},
			},
			{
				name: "long_alphanumeric_otp_totp_route_segments",
				cases: []parityCase{
					{
						name: "eight_plus_char_alphanumeric_otp_masked_while_benign_preserved",
						in: `level=info uri=/auth/otp/3G8X5Q2Z component=bq` + "\n" +
							`level=info uri=/auth/totp/3G8X5Q2Z component=bq` + "\n" +
							`level=info uri=/auth/otp/a7b9k2m4 component=bq` + "\n" +
							`level=info uri=https://app.example/#/auth/otp/3G8X5Q2Z component=bq` + "\n" +
							`level=info uri=/auth/otp/v1alpha1 component=bq` + "\n" +
							`level=info uri=/auth/otp/status component=bq` + "\n" +
							`level=info uri=/auth/otp/oauth2 component=bq` + "\n" +
							`level=info uri=/auth/otp/sha256 component=bq` + "\n" +
							`level=info uri=/auth/otp/base32 component=bq` + "\n" +
							`level=info uri=/auth/otp/ed25519 component=bq` + "\n" +
							`level=info uri=/auth/otp/v1alpha2 component=bq` + "\n" +
							`level=info uri=/auth/otp/v2beta3 component=bq` + "\n" +
							`level=info uri=/auth/otp/base64url component=bq` + "\n" +
							`level=info uri=/auth/otp/hmacsha256 component=bq`,
						want: `level=info uri=/auth/otp/[REDACTED] component=bq` + "\n" +
							`level=info uri=/auth/totp/[REDACTED] component=bq` + "\n" +
							`level=info uri=/auth/otp/[REDACTED] component=bq` + "\n" +
							`level=info uri=https://app.example/#/auth/otp/[REDACTED] component=bq` + "\n" +
							`level=info uri=/auth/otp/v1alpha1 component=bq` + "\n" +
							`level=info uri=/auth/otp/status component=bq` + "\n" +
							`level=info uri=/auth/otp/oauth2 component=bq` + "\n" +
							`level=info uri=/auth/otp/sha256 component=bq` + "\n" +
							`level=info uri=/auth/otp/base32 component=bq` + "\n" +
							`level=info uri=/auth/otp/ed25519 component=bq` + "\n" +
							`level=info uri=/auth/otp/v1alpha2 component=bq` + "\n" +
							`level=info uri=/auth/otp/v2beta3 component=bq` + "\n" +
							`level=info uri=/auth/otp/base64url component=bq` + "\n" +
							`level=info uri=/auth/otp/hmacsha256 component=bq`,
					},
				},
			},
		}
		for _, g := range groups {
			t.Run(g.name, func(t *testing.T) {
				for _, tc := range g.cases {
					if tc.checkJSON {
						got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
						if got != tc.want {
							t.Fatalf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
						}
						if !json.Valid([]byte(got)) {
							t.Fatalf("%s: sanitized JSON invalid: %s", tc.name, got)
						}
					}
					assertExactParity(t, tc.name, tc.in+"\n", tc.want)
				}
			})
		}
	})

}
