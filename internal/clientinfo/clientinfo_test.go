// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package clientinfo

import (
	"regexp"
	"runtime/debug"
	"strings"
	"testing"
)

func TestSanitizeVersion(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "whitespace", in: "   \t\n ", want: ""},
		{name: "devel placeholder", in: "(devel)", want: ""},
		{name: "unknown placeholder", in: "unknown", want: ""},
		{name: "unknown uppercase", in: "UNKNOWN", want: ""},
		{name: "plain semver", in: "0.2.0", want: "0.2.0"},
		{name: "leading v stripped", in: "v0.2.0", want: "0.2.0"},
		{name: "leading uppercase V stripped", in: "V1.2.3-rc.1+build.4", want: "1.2.3-rc.1+build.4"},
		{name: "prerelease dev", in: "0.2.0-dev", want: "0.2.0-dev"},
		{name: "v followed by non-digit kept", in: "vnext", want: "vnext"},
		{name: "trimmed", in: "  v0.2.1  ", want: "0.2.1"},
		{name: "rejects spaces", in: "0.2.0 evil", want: ""},
		{name: "rejects crlf injection", in: "0.2.0\r\nX-Test: 1", want: ""},
		{name: "rejects slash", in: "0.2.0/extra", want: ""},
		{name: "rejects colon", in: "0.2.0:foo", want: ""},
		{name: "rejects overlong", in: strings.Repeat("1", 65), want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeVersion(tc.in); got != tc.want {
				t.Errorf("SanitizeVersion(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestAgent(t *testing.T) {
	if got := Agent(ExporterToken, "v0.2.1"); got != "otel-bigqueryexporter/0.2.1" {
		t.Errorf("Agent(ExporterToken, v0.2.1) = %q, want %q", got, "otel-bigqueryexporter/0.2.1")
	}
	if got := Agent(ExporterToken, "0.2.0-dev"); got != "otel-bigqueryexporter/0.2.0-dev" {
		t.Errorf("Agent(ExporterToken, 0.2.0-dev) = %q, want %q", got, "otel-bigqueryexporter/0.2.0-dev")
	}
	if got := Agent(ExporterToken, "bad version\r\n"); got != ExporterToken {
		t.Errorf("Agent with invalid explicit version = %q, want bare %q", got, ExporterToken)
	}
	if got := Agent(ExporterToken, "(devel)"); got != ExporterToken {
		t.Errorf("Agent with (devel) = %q, want bare %q", got, ExporterToken)
	}
	for _, tok := range []string{ExporterToken, BackfillToken, ValidateToken, ReplayToken} {
		got := Agent(tok, "")
		if !strings.HasPrefix(got, tok) {
			t.Errorf("Agent(%q, \"\") = %q, want prefix %q", tok, got, tok)
		}
		if strings.HasSuffix(got, "/") {
			t.Errorf("Agent(%q, \"\") = %q, must not have trailing slash", tok, got)
		}
	}
}

func TestJobLabels(t *testing.T) {
	// BigQuery label keys/values allow lowercase letters, digits, underscores,
	// and dashes up to 63 bytes, with keys starting with a letter.
	keyRE := regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
	valRE := regexp.MustCompile(`^[a-z0-9_-]{0,63}$`)

	for _, op := range []string{JobLabelDDL, JobLabelValidate, JobLabelReplay} {
		labels := JobLabels(op)
		if len(labels) != 1 || labels[JobLabelKey] != op {
			t.Fatalf("JobLabels(%q) = %v, want {%q: %q}", op, labels, JobLabelKey, op)
		}
		if !keyRE.MatchString(JobLabelKey) {
			t.Errorf("JobLabelKey %q violates BigQuery label key syntax", JobLabelKey)
		}
		if !valRE.MatchString(op) {
			t.Errorf("operation value %q violates BigQuery label value syntax", op)
		}
		// Returned maps must be independent copies.
		labels["mutated"] = "yes"
		if _, leaked := JobLabels(op)["mutated"]; leaked {
			t.Errorf("JobLabels(%q) shared backing map across calls", op)
		}
	}
}

func TestModuleVersionFromBuildInfo(t *testing.T) {
	tests := []struct {
		name string
		info *debug.BuildInfo
		want string
	}{
		{name: "nil build info", info: nil, want: ""},
		{
			name: "main module release tag",
			info: &debug.BuildInfo{Main: debug.Module{Path: ModulePath, Version: "v0.2.1"}},
			want: "0.2.1",
		},
		{
			name: "main module devel",
			info: &debug.BuildInfo{Main: debug.Module{Path: ModulePath, Version: "(devel)"}},
			want: "",
		},
		{
			name: "dependency module release tag",
			info: &debug.BuildInfo{
				Main: debug.Module{Path: "example.com/custom-collector", Version: "v9.9.9"},
				Deps: []*debug.Module{
					{Path: ModulePath, Version: "v0.3.0"},
				},
			},
			want: "0.3.0",
		},
		{
			name: "dependency module with versioned replace uses replace version",
			info: &debug.BuildInfo{
				Main: debug.Module{Path: "example.com/custom-collector", Version: "v9.9.9"},
				Deps: []*debug.Module{
					{
						Path:    ModulePath,
						Version: "v0.2.0",
						Replace: &debug.Module{Path: "github.com/fork/BQ-OTEL-Exporter", Version: "v0.2.2-fork.1"},
					},
				},
			},
			want: "0.2.2-fork.1",
		},
		{
			name: "dependency module with local path replace returns empty",
			info: &debug.BuildInfo{
				Main: debug.Module{Path: "example.com/custom-collector", Version: "v9.9.9"},
				Deps: []*debug.Module{
					{
						Path:    ModulePath,
						Version: "v0.0.0-00010101000000-000000000000",
						Replace: &debug.Module{Path: "../BQ-OTEL-Exporter", Version: ""},
					},
				},
			},
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := moduleVersionFromBuildInfo(tc.info); got != tc.want {
				t.Errorf("moduleVersionFromBuildInfo() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidateUserAgent(t *testing.T) {
	valid := []struct {
		name string
		in   string
	}{
		{name: "empty unset", in: ""},
		{name: "single product token", in: "my-platform"},
		{name: "product with version", in: "my-platform/1.0"},
		{name: "product with semver prerelease and build", in: "my-platform/1.0.2-rc.1+build.4"},
		{name: "product and comment", in: "my-platform/1.0 (team-observability; linux)"},
		{name: "multiple products and comments", in: "my-platform/1.0 sub-agent/2.1 (prod-eu)"},
		{name: "comment only suffix", in: "(team-observability)"},
		{name: "nested balanced comment", in: "my-platform/1.0 (outer (inner) tail)"},
		{name: "quoted pair inside comment", in: `my-platform/1.0 (foo\)bar)`},
		{name: "all RFC 9110 tchar punctuation", in: "!#$%&'*+-.^_`|~/1.0"},
		{name: "max length 128 bytes", in: strings.Repeat("a", MaxUserAgentBytes)},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := ValidateUserAgent(tc.in); err != nil {
				t.Fatalf("ValidateUserAgent(%q) error = %v, want nil", tc.in, err)
			}
		})
	}

	invalid := []struct {
		name string
		in   string
	}{
		{name: "leading space", in: " my-platform/1.0"},
		{name: "trailing space", in: "my-platform/1.0 "},
		{name: "whitespace only", in: "   "},
		{name: "double space separator", in: "my-platform/1.0  sub/2.0"},
		{name: "tab character", in: "my-platform/1.0\tsub/2.0"},
		{name: "cr", in: "my-platform/1.0\r"},
		{name: "lf", in: "my-platform/1.0\n"},
		{name: "crlf header injection", in: "my-platform/1.0\r\nX-Injected: true"},
		{name: "nul byte", in: "my-platform/1.0\x00"},
		{name: "control char 0x1f", in: "my-platform/\x1f1.0"},
		{name: "del 0x7f", in: "my-platform/1.0\x7f"},
		{name: "non-ascii utf8", in: "my-platform/1.0-β"},
		{name: "over 128 bytes", in: strings.Repeat("a", MaxUserAgentBytes+1)},
		{name: "trailing slash in product", in: "my-platform/"},
		{name: "leading slash in product", in: "/1.0"},
		{name: "multiple slashes in product", in: "my-platform/1.0/extra"},
		{name: "colon injection outside comment", in: "my-platform:1.0"},
		{name: "semicolon outside comment", in: "my-platform/1.0;extra"},
		{name: "equals outside comment", in: "my-platform=1.0"},
		{name: "unclosed comment", in: "my-platform/1.0 (unclosed"},
		{name: "stray closing paren", in: "my-platform/1.0 extra)"},
		{name: "missing space before comment", in: "my-platform/1.0(nospace)"},
		{name: "missing space after comment", in: "(team)my-platform/1.0"},
		{name: "trailing escape breaks comment close", in: `my-platform/1.0 (foo\)`},
		{name: "tab inside comment", in: "my-platform/1.0 (bad\ttab)"},
		{name: "del inside comment", in: "my-platform/1.0 (bad\x7fdel)"},
		{name: "dquote inside token", in: `my"platform/1.0`},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := ValidateUserAgent(tc.in); err == nil {
				t.Fatalf("ValidateUserAgent(%q) = nil, want validation error", tc.in)
			}
		})
	}
}

func TestAgentWithUserAgent(t *testing.T) {
	if got := AgentWithUserAgent(ExporterToken, "v0.4.0", ""); got != "otel-bigqueryexporter/0.4.0" {
		t.Errorf("AgentWithUserAgent(empty suffix) = %q, want %q", got, "otel-bigqueryexporter/0.4.0")
	}
	if got := AgentWithUserAgent(ExporterToken, "v0.4.0", "my-platform/1.0 (team-a)"); got != "otel-bigqueryexporter/0.4.0 my-platform/1.0 (team-a)" {
		t.Errorf("AgentWithUserAgent(valid suffix) = %q, want primary first + suffix", got)
	}
	if got := AgentWithUserAgent(ExporterToken, "v0.4.0", "bad\r\nX-Inject: 1"); got != "otel-bigqueryexporter/0.4.0" {
		t.Errorf("AgentWithUserAgent(invalid suffix) = %q, want bare primary agent", got)
	}
}
