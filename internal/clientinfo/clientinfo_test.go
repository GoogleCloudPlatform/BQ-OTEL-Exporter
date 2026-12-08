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
