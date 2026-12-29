// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func TestSetCredentialRedactionsWithFilesAndLiterals(t *testing.T) {
	t.Parallel()

	const (
		diskSecret       = "disk-file-client-secret-9f8e7d6c"
		diskRefreshToken = "disk-file-refresh-token-5a4b3c2d"
		inlineSecret     = "inline-json-secret-value-1a2b3c4d"
	)

	credBytes, err := json.Marshal(map[string]string{
		"type":          "authorized_user",
		"client_id":     "plain-literal-test-client-id",
		"client_secret": diskSecret,
		"refresh_token": diskRefreshToken,
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	credJSONPath := filepath.Join(t.TempDir(), "creds.json")
	if err := os.WriteFile(credJSONPath, credBytes, 0o600); err != nil {
		t.Fatalf("os.WriteFile: %v", err)
	}

	t.Run("plain_literal_dot_json_does_not_read_disk", func(t *testing.T) {
		t.Parallel()

		_, buf := NewCollectorDiagBuffers()
		buf.SetCredentialRedactionsWithFilesAndLiterals(
			bigqueryexporter.CredentialsConfig{},
			nil,
			nil,
			[]string{credJSONPath},
		)
		_, _ = io.WriteString(buf, "path="+credJSONPath+" marker="+diskSecret+" other="+diskRefreshToken+"\n")
		got := buf.String()
		if strings.Contains(got, credJSONPath) {
			t.Fatalf("diag buffer = %q, want literal %q redacted", got, credJSONPath)
		}
		if !strings.Contains(got, diskSecret) || !strings.Contains(got, diskRefreshToken) {
			t.Fatalf("diag buffer = %q, plainLiterals must not read .json file secrets from disk", got)
		}
	})

	t.Run("plain_literal_inline_json_does_not_parse_fields", func(t *testing.T) {
		t.Parallel()

		inlineJSON := `{"client_secret":"` + inlineSecret + `"}`
		_, buf := NewCollectorDiagBuffers()
		buf.SetCredentialRedactionsWithFilesAndLiterals(
			bigqueryexporter.CredentialsConfig{},
			nil,
			nil,
			[]string{inlineJSON},
		)
		_, _ = io.WriteString(buf, "raw="+inlineJSON+" standalone="+inlineSecret+"\n")
		got := buf.String()
		if strings.Contains(got, inlineJSON) {
			t.Fatalf("diag buffer = %q, want inline literal %q redacted", got, inlineJSON)
		}
		if !strings.Contains(got, "standalone="+inlineSecret) {
			t.Fatalf("diag buffer = %q, plainLiterals must not parse JSON fields", got)
		}
	})

	t.Run("extra_secrets_and_credential_files_still_inspect_json", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			configure func(*BoundedDiagBuffer)
		}{
			{
				name: "extraSecrets_via_WithFilesAndLiterals",
				configure: func(b *BoundedDiagBuffer) {
					b.SetCredentialRedactionsWithFilesAndLiterals(
						bigqueryexporter.CredentialsConfig{},
						nil,
						[]string{credJSONPath},
						nil,
					)
				},
			},
			{
				name: "extraSecrets_via_WithFiles",
				configure: func(b *BoundedDiagBuffer) {
					b.SetCredentialRedactionsWithFiles(
						bigqueryexporter.CredentialsConfig{},
						nil,
						credJSONPath,
					)
				},
			},
			{
				name: "credentialFiles_via_WithFilesAndLiterals",
				configure: func(b *BoundedDiagBuffer) {
					b.SetCredentialRedactionsWithFilesAndLiterals(
						bigqueryexporter.CredentialsConfig{},
						[]string{credJSONPath},
						nil,
						nil,
					)
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, buf := NewCollectorDiagBuffers()
				tc.configure(buf)
				_, _ = io.WriteString(buf, "path="+credJSONPath+" marker="+diskSecret+" other="+diskRefreshToken+"\n")
				got := buf.String()
				for _, secret := range []string{credJSONPath, diskSecret, diskRefreshToken} {
					if strings.Contains(got, secret) {
						t.Fatalf("%s: diag buffer = %q, want %q redacted", tc.name, got, secret)
					}
				}
			})
		}
	})

	t.Run("plain_literal_floor_and_empty_entries", func(t *testing.T) {
		t.Parallel()

		_, buf := NewCollectorDiagBuffers()
		buf.SetCredentialRedactionsWithFilesAndLiterals(
			bigqueryexporter.CredentialsConfig{},
			nil,
			nil,
			[]string{"", "abc", "tok1"},
		)
		_, _ = io.WriteString(buf, "short=abc token=tok1\n")
		got := buf.String()
		if !strings.Contains(got, "short=abc") {
			t.Fatalf("diag buffer = %q, must not redact <4-byte literal", got)
		}
		if strings.Contains(got, "tok1") {
			t.Fatalf("diag buffer = %q, want 4-byte literal tok1 redacted", got)
		}
	})
}
