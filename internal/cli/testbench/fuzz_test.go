// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"strings"
	"testing"

	"go.opentelemetry.io/collector/config/configopaque"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
)

// diagFuzzPlaceholders lists the fixed replacement markers emitted by the
// collector diagnostic sanitizers. Fuzzed literal secrets and exporter IDs
// that overlap these markers are excluded when checking idempotency so a
// second pass does not re-match a replacement marker itself.
var diagFuzzPlaceholders = []string{
	"[REDACTED]",
	"[REDACTED_PRIVATE_KEY]",
	diagredact.InterpolatedExporterPlaceholder,
	diagredact.InvalidExporterIDPlaceholder,
	diagredact.OverlongOmittedMarker,
	diagredact.OverlongPEMOmittedMarker,
	diagredact.TruncatedMarker,
}

type diagFuzzPlantedCase struct {
	name      string
	stdout    string
	stderr    string
	exporter  string
	secrets   []string
	forbidden []string
}

func diagFuzzPlantedCases() []diagFuzzPlantedCase {
	pemKey := strings.Join([]string{
		"-----BEGIN PRIVATE KEY-----",
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQfuzzPemBodyLine1",
		"SENTINEL_FUZZ_PEM_KEY_BODY_987654321",
		"-----END PRIVATE KEY-----",
	}, "\n")
	return []diagFuzzPlantedCase{
		{
			name:   "pem_multiline_and_crlf",
			stdout: "error: failed loading key:\r\n" + strings.ReplaceAll(pemKey, "\n", "\r\n") + "\r\npost_pem_ok\r\n",
			stderr: "-----BEGIN EC PRIVATE KEY-----\nFUZZ_EC_SECRET_LINE\n-----END EC PRIVATE KEY-----\nerr_tail_ok\n",
			forbidden: []string{
				"SENTINEL_FUZZ_PEM_KEY_BODY_987654321",
				"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQfuzzPemBodyLine1",
				"FUZZ_EC_SECRET_LINE",
				"PRIVATE KEY",
			},
		},
		{
			name:   "cross_stream_pem_and_literal_marker",
			stdout: "-----BEGIN PRIVATE KEY-----\nSTDOUT_OPEN_PEM_SECRET_11\n",
			stderr: "earlier_literal=[REDACTED_PRIVATE_KEY]\nSTDERR_PEM_TAIL -----BEGIN PRIVATE KEY-----INNER_PEM_22-----END PRIVATE KEY----- after_end_ok\n",
			forbidden: []string{
				"STDOUT_OPEN_PEM_SECRET_11",
				"STDERR_PEM_TAIL",
				"INNER_PEM_22",
			},
		},
		{
			name:     "bearer_folded_and_exporter_id",
			stdout:   "Authorization: Bearer\n",
			stderr:   "abcbigquery/east/xyz_fuzz_bearer_99\nAuthorization: Bearer tok_direct_fuzz_77\n",
			exporter: "bigquery/east",
			forbidden: []string{
				"abcbigquery",
				"xyz_fuzz_bearer_99",
				"tok_direct_fuzz_77",
			},
		},
		{
			name:   "json_and_escaped_json_colon_cross_stream",
			stdout: "\"client_secret\"\n",
			stderr: "  : \"json_colon_secret_33\"\n{\"credentials\":{\"token\":\"cred_obj_tok_44\"}}\n",
			forbidden: []string{
				"json_colon_secret_33",
				"cred_obj_tok_44",
			},
		},
		{
			name:   "escaped_json_key_and_unclosed_eof",
			stdout: `\"api_key\"` + "\n",
			stderr: "  : " + `\"esc_api_secret_55\"` + "\n" + `{"level":"error","client_secret":"UNCLOSED_EOF_SECRET_66`,
			forbidden: []string{
				"esc_api_secret_55",
				"UNCLOSED_EOF_SECRET_66",
			},
		},
		{
			name:   "url_dsn_query_and_webhook_secrets",
			stdout: `Post "https://epuser:secret_ep_pass_88@write-private.example.test:443/v2?k=ab&token=secret_ep_tok_88": dial tcp` + "\n",
			stderr: `level=warn uri="/v1/traces?access_token=url_at_secret_88&api_key=url_ak_secret_88#token=url_frag_88" Authorization: Webhook https://example.com/api/webhooks/123456/WebhookSecretTok88` + "\n",
			secrets: []string{
				"https://epuser:secret_ep_pass_88@write-private.example.test:443/v2?k=ab&token=secret_ep_tok_88",
				"secret_ep_pass_88",
				"secret_ep_tok_88",
			},
			forbidden: []string{
				"secret_ep_pass_88",
				"secret_ep_tok_88",
				"url_at_secret_88",
				"url_ak_secret_88",
				"url_frag_88",
				"WebhookSecretTok88",
			},
		},
		{
			name:   "form_encoded_and_connstring_kv",
			stdout: "body=grant_type=refresh_token&client_secret=form_cs_secret_99&refresh_token=form_rt_secret_99\n",
			stderr: "conn: host=db.internal;password=conn_pw_secret_99;user=otel\n",
			forbidden: []string{
				"form_cs_secret_99",
				"form_rt_secret_99",
				"conn_pw_secret_99",
			},
		},
		{
			name:     "exporter_id_overlap_variants",
			stdout:   `failed exporters.bigquery/projsecret-routealpha and route=exporters/bigquery%2fprojsecret-routealpha/logs` + "\n",
			stderr:   `{"otelcol.component.id":"bigquery\u002fprojsecret-routealpha","private_key":"prefix-bigquery/projsecret-routealpha-tail"}` + "\n",
			exporter: "bigquery/projsecret-routealpha",
			secrets:  []string{"projsecret"},
			forbidden: []string{
				"projsecret",
				"routealpha",
				"bigquery/",
				"bigquery%2f",
				`bigquery\u002f`,
			},
		},
	}
}

// FuzzSanitizeCollectorDiagnostics exercises the direct and streaming
// diagnostic redaction engine across arbitrary log payloads, cross-stream
// stdout/stderr splits, credential/exporter-ID configurations, and arbitrary
// Write chunk boundaries. It verifies:
//   - zero panics across direct, entry-state, streaming, and cross-stream paths;
//   - idempotency of diagredact.SanitizeCollectorDiagnostics and diagredact.BoundedDiagBuffer.String;
//   - chunk-split parity between single-write and chunked writes to diagredact.BoundedDiagBuffer
//     and diagredact.FormatCombinedCollectorDiag (including >64 KiB truncation and >256 KiB overlong paths);
//   - zero leakage of configured literal secrets or planted PEM/Bearer/JSON/URL credentials.
func FuzzSanitizeCollectorDiagnostics(f *testing.F) {
	// Seed corpus covering PR #570 PEM/Bearer/JSON/cross-stream/URL cases.
	f.Add(
		"error: failed loading key:\n-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA0000\nPEM_SEED_SECRET_11\n-----END PRIVATE KEY-----\npost_pem_ok\n",
		"startup:\r\n-----BEGIN RSA PRIVATE KEY-----\r\nRSA_SEED_SECRET_11\r\n-----END RSA PRIVATE KEY-----\r\n",
		"bigquery/seed",
		"PEM_SEED_SECRET_11",
		uint8(0x00),
	)
	f.Add(
		"-----BEGIN PRIVATE KEY-----\nSTDOUT_OPEN_PEM_22\n",
		"earlier=[REDACTED_PRIVATE_KEY]\nSTDERR_MID -----BEGIN PRIVATE KEY-----INNER_22-----END PRIVATE KEY----- ok\n-----BEGIN RSA PRIVATE KEY-----\nUNTERM_22\n",
		"",
		"",
		uint8(0x01),
	)
	f.Add(
		"Authorization: Bearer\n",
		"abcbigquery/east/xyz_token_33\nAuthorization: Bearer direct_tok_33\n{\"Authorization\":[\"Bearer\",\"arr_tok_33\"]}\n",
		"bigquery/east",
		"Bearer",
		uint8(0x02),
	)
	f.Add(
		"\"client_secret\"\n",
		"  : \"colon_secret_44\"\n{\"credentials\":{\"token\":\"obj_tok_44\"}}\n",
		"",
		"",
		uint8(0x03),
	)
	f.Add(
		`\"api_key\"`+"\n",
		`  : \"esc_secret_55\"`+"\n"+`{"client_secret":"UNCLOSED_EOF_55`,
		"",
		"",
		uint8(0x04),
	)
	f.Add(
		`Post "https://epuser:secret_ep_pass@write-private.example.test:443/v2?k=ab&token=secret_ep_tok": tls error`+"\n",
		`level=warn uri="/v1/traces?access_token=url_tok_66&api_key=url_ak_66#token=frag_66" Authorization: Webhook https://example.com/api/webhooks/123456/WebhookSecret66`+"\n",
		"",
		"secret_ep_pass",
		uint8(0x15),
	)
	f.Add(
		"failed exporters.bigquery/projsecret-routealpha\nroute=exporters/bigquery%2fprojsecret-routealpha/logs\n",
		`{"otelcol.component.id":"bigquery\u002fprojsecret-routealpha","private_key":"pre-bigquery/projsecret-routealpha-post"}`+"\n",
		"bigquery/projsecret-routealpha",
		"projsecret",
		uint8(0x06),
	)
	f.Add(
		"progress 10%\rlevel=info password=pw_seed_77 client_secret=cs_seed_77\n",
		"grant_type=refresh_token&client_secret=form_sec_77 host=db;password=conn_sec_77\xff\xfe\x00",
		"bigquery/logfmt",
		"cs_seed_77",
		uint8(0x0d),
	)
	// Counterexamples for straddling placeholder overlaps and JSON-quoted secrets.
	f.Add("level=info password=pw_seed_77\n", "", "", "=[REDAC", uint8(0x00))
	f.Add("\"client_secret\"\n  : \"colon_secret_44\"\n", "", "", ": \"[", uint8(0x00))
	f.Add("failed exporters.bigquery/east: boom\n", "", "bigquery/east", ">: b", uint8(0x00))
	f.Add("password=1234\n", "", "", `{"token":"\u003d\u005b\u0052\u0045"}`, uint8(0x00))

	f.Fuzz(func(t *testing.T, stdoutRaw, stderrRaw, exporterID, extraSecret string, flags uint8) {
		if len(stdoutRaw) > 32*1024 || len(stderrRaw) > 32*1024 || len(exporterID) > 256 || len(extraSecret) > 256 {
			return
		}

		var creds bigqueryexporter.CredentialsConfig
		var rawExtra []string
		if flags&0x10 != 0 {
			creds = bigqueryexporter.CredentialsConfig{
				JSON:                      configopaque.String(`{"type":"service_account","private_key_id":"fuzz-key-id-91","private_key":"-----BEGIN PRIVATE KEY-----\nFUZZ_CRED_PEM_91\n-----END PRIVATE KEY-----\n","client_email":"fuzz-sa@proj.iam.gserviceaccount.com"}`),
				ImpersonateServiceAccount: "imp-fuzz@proj.iam.gserviceaccount.com",
				STSAudience:               "//iam.googleapis.com/fuzz-pool-91",
			}
			ep := bigqueryexporter.EndpointConfig{
				URL:      "https://fuzzuser:fuzzpass_ep91@write.example.internal:443/v2?token=fuzztok_ep91",
				AdminURL: "https://aduser:adpass_ep91@admin.example.internal:8443/v2?sig=fuzzsig_ep91",
			}
			rawExtra = append(rawExtra, diagredact.CollectEndpointURLSecrets(ep)...)
		}

		if extraSecretAllowedForFuzz(extraSecret) {
			rawExtra = append(rawExtra, extraSecret)
		}

		prepared := diagredact.CollectCollectorCredentialSecrets(creds, rawExtra...)
		var safeSecrets []string
		for _, s := range prepared {
			if len(s) >= 4 && !diagFuzzOverlapsPlaceholder(s) {
				safeSecrets = append(safeSecrets, s)
			}
		}

		effectiveExporterID := ""
		var safeForms []string
		if exporterID != "" && !diagFuzzOverlapsPlaceholder(exporterID) {
			forms := diagredact.BuildExporterIDRedactionForms(exporterID)
			allSafe := true
			for _, fm := range forms {
				if diagFuzzOverlapsPlaceholder(fm) {
					allSafe = false
					break
				}
			}
			if allSafe {
				effectiveExporterID = exporterID
				safeForms = forms
			}
		}

		// 1. Direct sanitization (stdout & stderr): no panics, idempotency, literal secret non-leakage.
		entryLogfmt := flags&0x08 != 0
		direct := diagredact.SanitizeCollectorDiagnosticsWithEntryState(stdoutRaw, safeSecrets, safeForms, entryLogfmt)
		if !entryLogfmt {
			direct2 := diagredact.SanitizeCollectorDiagnostics(direct, safeSecrets, safeForms)
			if direct2 != direct {
				t.Fatalf("diagredact.SanitizeCollectorDiagnostics not idempotent:\npass1=%q\npass2=%q", direct, direct2)
			}
		} else {
			direct2 := diagredact.SanitizeCollectorDiagnosticsWithEntryState(direct, safeSecrets, safeForms, true)
			if direct2 != direct {
				t.Fatalf("diagredact.SanitizeCollectorDiagnosticsWithEntryState(true) not idempotent:\npass1=%q\npass2=%q", direct, direct2)
			}
		}

		directErr := diagredact.SanitizeCollectorDiagnostics(stderrRaw, safeSecrets, safeForms)
		if directErr2 := diagredact.SanitizeCollectorDiagnostics(directErr, safeSecrets, safeForms); directErr2 != directErr {
			t.Fatalf("diagredact.SanitizeCollectorDiagnostics(stderr) not idempotent:\npass1=%q\npass2=%q", directErr, directErr2)
		}

		for _, sec := range safeSecrets {
			if strings.Contains(direct, sec) {
				t.Fatalf("direct stdout sanitize leaked literal secret %q in %q", sec, direct)
			}
			if strings.Contains(directErr, sec) {
				t.Fatalf("direct stderr sanitize leaked literal secret %q in %q", sec, directErr)
			}
		}

		// 2. Streaming diagredact.BoundedDiagBuffer: single-write vs chunked-write parity, determinism & 2-pass idempotency.
		configureBuf := func(b *diagredact.BoundedDiagBuffer) {
			if effectiveExporterID != "" {
				b.SetExporterIDRedaction(effectiveExporterID)
			}
			if flags&0x10 != 0 || len(rawExtra) > 0 {
				b.SetCredentialRedactions(creds, rawExtra...)
			}
		}

		outSingle, errSingle := diagredact.NewCollectorDiagBuffers()
		configureBuf(outSingle)
		configureBuf(errSingle)
		if _, err := outSingle.Write([]byte(stdoutRaw)); err != nil {
			t.Fatalf("outSingle.Write: %v", err)
		}
		if _, err := errSingle.Write([]byte(stderrRaw)); err != nil {
			t.Fatalf("errSingle.Write: %v", err)
		}

		outChunked, errChunked := diagredact.NewCollectorDiagBuffers()
		configureBuf(outChunked)
		configureBuf(errChunked)
		writeDiagFuzzChunks(t, outChunked, stdoutRaw, flags)
		writeDiagFuzzChunks(t, errChunked, stderrRaw, flags^0x03)

		outSingleStr1 := outSingle.String()
		outSingleStr2 := outSingle.String()
		if outSingleStr1 != outSingleStr2 {
			t.Fatalf("diagredact.BoundedDiagBuffer.String() not deterministic:\nfirst=%q\nsecond=%q", outSingleStr1, outSingleStr2)
		}
		outChunkedStr := outChunked.String()
		if outSingleStr1 != outChunkedStr {
			t.Fatalf("diagredact.BoundedDiagBuffer chunk-split parity mismatch (flags=0x%02x):\nsingle=%q\nchunked=%q", flags, outSingleStr1, outChunkedStr)
		}

		if !strings.HasSuffix(outSingleStr1, diagredact.TruncatedMarker) {
			var outPass2 diagredact.BoundedDiagBuffer
			configureBuf(&outPass2)
			if _, err := outPass2.Write([]byte(outSingleStr1)); err != nil {
				t.Fatalf("outPass2.Write: %v", err)
			}
			if outPass2Str := outPass2.String(); outPass2Str != outSingleStr1 {
				t.Fatalf("diagredact.BoundedDiagBuffer not 2-pass idempotent:\npass1=%q\npass2=%q", outSingleStr1, outPass2Str)
			}
		}

		errSingleStr := errSingle.String()
		errChunkedStr := errChunked.String()
		if errSingleStr != errChunkedStr {
			t.Fatalf("stderr diagredact.BoundedDiagBuffer chunk-split parity mismatch (flags=0x%02x):\nsingle=%q\nchunked=%q", flags, errSingleStr, errChunkedStr)
		}

		// 3. Cross-stream diagredact.FormatCombinedCollectorDiag: determinism & chunk-split parity.
		combSingle1 := diagredact.FormatCombinedCollectorDiag(outSingle, errSingle)
		combSingle2 := diagredact.FormatCombinedCollectorDiag(outSingle, errSingle)
		if combSingle1 != combSingle2 {
			t.Fatalf("diagredact.FormatCombinedCollectorDiag not deterministic:\nfirst=%q\nsecond=%q", combSingle1, combSingle2)
		}
		combChunked := diagredact.FormatCombinedCollectorDiag(outChunked, errChunked)
		if combSingle1 != combChunked {
			t.Fatalf("diagredact.FormatCombinedCollectorDiag chunk-split parity mismatch (flags=0x%02x):\nsingle=%q\nchunked=%q", flags, combSingle1, combChunked)
		}

		for _, sec := range safeSecrets {
			if strings.ContainsAny(sec, "\r\n") {
				continue
			}
			if strings.Contains(outSingleStr1, sec) {
				t.Fatalf("streaming stdout leaked single-line secret %q in %q", sec, outSingleStr1)
			}
			if strings.Contains(errSingleStr, sec) {
				t.Fatalf("streaming stderr leaked single-line secret %q in %q", sec, errSingleStr)
			}
			if strings.Contains(combSingle1, sec) {
				t.Fatalf("combined streaming diag leaked single-line secret %q in %q", sec, combSingle1)
			}
		}

		// 4. Exercise >64 KiB truncation/eviction and >256 KiB overlong-line paths with coarse chunks.
		if flags&0xc0 != 0 && (stdoutRaw != "" || stderrRaw != "") {
			checkBoundedDiagStreamingScale(t, stdoutRaw, stderrRaw, flags, configureBuf)
		}

		// 5. Planted PR #570 / PEM / Bearer / JSON / URL credential verification under fuzzed chunking.
		cases := diagFuzzPlantedCases()
		pc := cases[int(flags>>5)%len(cases)]
		checkPlantedCase(t, pc, flags)
	})
}

func extraSecretAllowedForFuzz(extraSecret string) bool {
	if len(extraSecret) < 4 {
		return false
	}
	// Never pass .json paths into diagredact.CollectCollectorCredentialSecrets, which stats/reads host files.
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(extraSecret)), ".json") {
		return false
	}
	if diagFuzzOverlapsPlaceholder(extraSecret) {
		return false
	}
	for _, derived := range diagredact.CollectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, extraSecret) {
		if diagFuzzOverlapsPlaceholder(derived) {
			return false
		}
	}
	return true
}

func checkBoundedDiagStreamingScale(t *testing.T, stdoutRaw, stderrRaw string, flags uint8, configureBuf func(*diagredact.BoundedDiagBuffer)) {
	t.Helper()
	unit := stdoutRaw
	if unit == "" {
		unit = stderrRaw
	}
	if len(unit) > 512 {
		unit = unit[:512]
	}

	if flags&0x40 != 0 {
		truncPayload := repeatToMinBytes(unit, diagredact.MaxDiagBytes+512)
		out1, err1 := diagredact.NewCollectorDiagBuffers()
		out2, err2 := diagredact.NewCollectorDiagBuffers()
		for _, b := range []*diagredact.BoundedDiagBuffer{out1, err1, out2, err2} {
			configureBuf(b)
		}
		if _, err := out1.Write([]byte(truncPayload)); err != nil {
			t.Fatalf("trunc out1.Write: %v", err)
		}
		if _, err := err1.Write([]byte(stderrRaw)); err != nil {
			t.Fatalf("trunc err1.Write: %v", err)
		}
		writeDiagCoarseChunks(t, out2, truncPayload, 4099)
		writeDiagCoarseChunks(t, err2, stderrRaw, 513)

		maxBoundedLen := diagredact.MaxDiagBytes + 1 + max(len(diagredact.TruncatedMarker), len(diagredact.OverlongPEMOmittedMarker))
		if got1, got2 := out1.String(), out2.String(); got1 != got2 {
			t.Fatalf("truncation chunk-split parity mismatch:\nsingle=%q\nchunked=%q", got1, got2)
		} else if len(got1) > maxBoundedLen {
			t.Fatalf("diagredact.BoundedDiagBuffer exceeded bounded cap %d: len=%d", maxBoundedLen, len(got1))
		}
		if comb1, comb2 := diagredact.FormatCombinedCollectorDiag(out1, err1), diagredact.FormatCombinedCollectorDiag(out2, err2); comb1 != comb2 {
			t.Fatalf("truncation combined chunk-split parity mismatch")
		}
	}

	if flags&0x80 != 0 {
		singleLineUnit := strings.NewReplacer("\n", " ", "\r", " ").Replace(unit)
		if singleLineUnit == "" {
			singleLineUnit = "x"
		}
		overlongPayload := repeatToMinBytes(singleLineUnit, diagredact.MaxPendingDiagLineBytes+512) + "\n" + stderrRaw
		var buf1, buf2 diagredact.BoundedDiagBuffer
		configureBuf(&buf1)
		configureBuf(&buf2)
		if _, err := buf1.Write([]byte(overlongPayload)); err != nil {
			t.Fatalf("overlong buf1.Write: %v", err)
		}
		writeDiagCoarseChunks(t, &buf2, overlongPayload, 16381)
		if got1, got2 := buf1.String(), buf2.String(); got1 != got2 {
			t.Fatalf("overlong line chunk-split parity mismatch:\nsingle=%q\nchunked=%q", got1, got2)
		}
	}
}

func repeatToMinBytes(unit string, minBytes int) string {
	if unit == "" || minBytes <= 0 {
		return ""
	}
	reps := (minBytes + len(unit) - 1) / len(unit)
	return strings.Repeat(unit, reps)
}

func writeDiagCoarseChunks(t *testing.T, buf *diagredact.BoundedDiagBuffer, payload string, step int) {
	t.Helper()
	if payload == "" {
		return
	}
	for off := 0; off < len(payload); off += step {
		end := min(len(payload), off+step)
		if _, err := buf.Write([]byte(payload[off:end])); err != nil {
			t.Fatalf("coarse chunk Write(step=%d): %v", step, err)
		}
	}
}

func checkPlantedCase(t *testing.T, pc diagFuzzPlantedCase, flags uint8) {
	t.Helper()
	var forms []string
	if pc.exporter != "" {
		forms = diagredact.BuildExporterIDRedactionForms(pc.exporter)
	}
	var secrets []string
	if len(pc.secrets) > 0 {
		secrets = diagredact.CollectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, pc.secrets...)
	}

	directOut := diagredact.SanitizeCollectorDiagnostics(pc.stdout, secrets, forms)
	if directOut2 := diagredact.SanitizeCollectorDiagnostics(directOut, secrets, forms); directOut2 != directOut {
		t.Fatalf("planted %s stdout not idempotent:\n%q\nvs\n%q", pc.name, directOut, directOut2)
	}
	directErr := diagredact.SanitizeCollectorDiagnostics(pc.stderr, secrets, forms)
	if directErr2 := diagredact.SanitizeCollectorDiagnostics(directErr, secrets, forms); directErr2 != directErr {
		t.Fatalf("planted %s stderr not idempotent:\n%q\nvs\n%q", pc.name, directErr, directErr2)
	}

	outSingle, errSingle := diagredact.NewCollectorDiagBuffers()
	outChunked, errChunked := diagredact.NewCollectorDiagBuffers()
	for _, b := range []*diagredact.BoundedDiagBuffer{outSingle, errSingle, outChunked, errChunked} {
		if pc.exporter != "" {
			b.SetExporterIDRedaction(pc.exporter)
		}
		if len(pc.secrets) > 0 {
			b.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, pc.secrets...)
		}
	}
	if _, err := outSingle.Write([]byte(pc.stdout)); err != nil {
		t.Fatalf("planted %s outSingle.Write: %v", pc.name, err)
	}
	if _, err := errSingle.Write([]byte(pc.stderr)); err != nil {
		t.Fatalf("planted %s errSingle.Write: %v", pc.name, err)
	}
	writeDiagFuzzChunks(t, outChunked, pc.stdout, flags)
	writeDiagFuzzChunks(t, errChunked, pc.stderr, flags^0x05)

	combSingle := diagredact.FormatCombinedCollectorDiag(outSingle, errSingle)
	combChunked := diagredact.FormatCombinedCollectorDiag(outChunked, errChunked)
	if combSingle != combChunked {
		t.Fatalf("planted %s cross-stream chunk-split mismatch:\nsingle=%q\nchunked=%q", pc.name, combSingle, combChunked)
	}
	for _, bad := range pc.forbidden {
		if strings.Contains(combSingle, bad) {
			t.Fatalf("planted %s leaked %q in combined output:\n%s", pc.name, bad, combSingle)
		}
	}
}

func diagFuzzOverlapsPlaceholder(s string) bool {
	if s == "" {
		return false
	}
	if strings.ContainsAny(s, "[]<>") {
		return true
	}
	low := strings.ToLower(s)
	for _, ph := range diagFuzzPlaceholders {
		phLow := strings.ToLower(ph)
		if strings.Contains(phLow, low) || strings.Contains(low, phLow) {
			return true
		}
		maxOverlap := min(len(low), len(phLow))
		for k := 1; k <= maxOverlap; k++ {
			if low[len(low)-k:] == phLow[:k] || low[:k] == phLow[len(phLow)-k:] {
				return true
			}
		}
	}
	for _, kw := range []string{"redact", "interpolated", "overlong", "truncated", "private key"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func writeDiagFuzzChunks(t *testing.T, buf *diagredact.BoundedDiagBuffer, payload string, flags uint8) {
	t.Helper()
	if payload == "" {
		return
	}
	mode := flags & 0x07
	if mode == 5 || mode == 6 {
		// Split immediately before/after structural delimiters (\n, \r, ", \, :, =, -).
		start := 0
		for i := 0; i < len(payload); i++ {
			switch payload[i] {
			case '\n', '\r', '"', '\\', ':', '=', '-':
				splitAt := i
				if mode == 6 {
					splitAt = i + 1
				}
				if splitAt > start {
					if _, err := buf.Write([]byte(payload[start:splitAt])); err != nil {
						t.Fatalf("chunk Write: %v", err)
					}
					start = splitAt
				}
			}
		}
		if start < len(payload) {
			if _, err := buf.Write([]byte(payload[start:])); err != nil {
				t.Fatalf("chunk tail Write: %v", err)
			}
		}
		return
	}

	sizes := []int{1, 3, 7, 13, 64, 1, 5, 32}
	step := sizes[int(mode)%len(sizes)]
	if len(payload) > 2048 && step < len(payload)/128 {
		step = len(payload) / 128
	}
	for off := 0; off < len(payload); off += step {
		end := min(len(payload), off+step)
		if _, err := buf.Write([]byte(payload[off:end])); err != nil {
			t.Fatalf("chunk Write(step=%d): %v", step, err)
		}
	}
}
