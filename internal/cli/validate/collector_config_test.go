// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package validate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/confmap"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

// testEnv is the environment the tests resolve ${...} references in.
type testEnv map[string]string

func (e testEnv) lookup(name string) (string, bool) {
	value, ok := e[name]
	return value, ok
}

// exporterSettings parses config and returns its only bigquery exporter.
func exporterSettings(t *testing.T, env testEnv, config string) *ExporterSettings {
	t.Helper()
	s, err := parseExporterSettings([]byte(config), "", env.lookup)
	if err != nil {
		t.Fatalf("parseExporterSettings: %v\n%s", err, config)
	}
	return s
}

// exporterBlock returns a configuration whose only exporter is bigquery, with
// the given settings, one per line.
func exporterBlock(settings ...string) string {
	return "exporters:\n  bigquery:\n    " + strings.Join(settings, "\n    ") + "\n"
}

func TestParseComponentID(t *testing.T) {
	for _, tc := range []struct {
		text    string
		want    string // "" for an invalid ID
		wantErr string
	}{
		{text: "bigquery", want: "bigquery"},
		{text: "bigquery/prod", want: "bigquery/prod"},
		{text: " bigquery / prod ", want: "bigquery/prod"},
		{text: "bigquery/eu/west-1", want: "bigquery/eu/west-1"},
		{text: "bigquery/名前", want: "bigquery/名前"},
		{text: "otlp_http/2", want: "otlp_http/2"},
		{text: "", wantErr: "the type must start with a letter"},
		{text: "/prod", wantErr: "the type must start with a letter"},
		{text: "2bigquery", wantErr: "the type must start with a letter"},
		{text: "big-query", wantErr: "the type must start with a letter"},
		{text: "b" + strings.Repeat("q", 63), wantErr: "the type must start with a letter"},
		{text: "bigquery/", wantErr: `the name after "/"`},
		{text: "bigquery/  ", wantErr: `the name after "/"`},
		{text: "bigquery/a b", wantErr: `the name after "/"`},
		{text: "bigquery/a$b", wantErr: `the name after "/"`},
		{text: "bigquery/" + strings.Repeat("n", 1025), wantErr: `the name after "/"`},
	} {
		id, err := parseComponentID(tc.text)
		switch {
		case tc.wantErr == "" && (err != nil || id.String() != tc.want):
			t.Errorf("parseComponentID(%q) = %q, %v; want %q", tc.text, id, err, tc.want)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("parseComponentID(%q) = %q, %v; want an error containing %q", tc.text, id, err, tc.wantErr)
		}
	}
	if id, err := parseComponentID("bigquery/" + strings.Repeat("n", 1024)); err != nil || len(id.name) != 1024 {
		t.Errorf("a 1024-character name: %v", err)
	}
	if id, err := parseComponentID("b" + strings.Repeat("q", 62)); err != nil || len(id.typ) != 63 {
		t.Errorf("a 63-character type: %v", err)
	}
}

func TestParseExporterSettingsSelection(t *testing.T) {
	const several = `
exporters:
  otlp:
    endpoint: collector.example:4317
  bigquery/us:
    dataset: us
  bigquery:
    dataset: unnamed
  " bigquery / eu ":
    dataset: eu
`
	for _, tc := range []struct {
		name     string
		config   string
		selector string
		wantID   string
		wantData string // the dataset of the selected exporter
		wantErr  string
	}{
		{name: "unnamed among several", config: several, selector: "bigquery", wantID: "bigquery", wantData: "unnamed"},
		{name: "named among several", config: several, selector: "bigquery/us", wantID: "bigquery/us", wantData: "us"},
		{name: "IDs are compared without the spaces around their parts", config: several, selector: "bigquery/eu", wantID: "bigquery/eu", wantData: "eu"},
		{name: "selector with spaces", config: several, selector: " bigquery / us ", wantID: "bigquery/us", wantData: "us"},
		{
			name:    "several without a selector",
			config:  several,
			wantErr: "exporters defines 3 bigquery exporters (bigquery, bigquery/eu, bigquery/us); select one with -exporter",
		},
		{
			name:     "undefined name",
			config:   several,
			selector: "bigquery/asia",
			wantErr:  `-exporter "bigquery/asia" is not defined: exporters defines bigquery, bigquery/eu, bigquery/us`,
		},
		{
			name:     "another component type",
			config:   several,
			selector: "otlp",
			wantErr:  `-exporter "otlp" is not a bigquery exporter: want bigquery or bigquery/<name>`,
		},
		{
			name:     "the type is case-sensitive",
			config:   several,
			selector: "BigQuery",
			wantErr:  `-exporter "BigQuery" is not a bigquery exporter`,
		},
		{name: "invalid selector", config: several, selector: "bigquery/", wantErr: `-exporter is not a component ID: the name after "/"`},
		{name: "one unnamed", config: "exporters:\n  bigquery:\n    dataset: only\n", wantID: "bigquery", wantData: "only"},
		{name: "one named", config: "exporters:\n  otlp:\n  bigquery/only:\n    dataset: only\n", wantID: "bigquery/only", wantData: "only"},
		{name: "exporter without a body", config: "exporters:\n  bigquery:\n", wantID: "bigquery"},
		{
			name:     "undefined name when the file has no bigquery exporter",
			config:   "exporters:\n  otlp:\n",
			selector: "bigquery",
			wantErr:  `-exporter "bigquery" is not defined: exporters defines no bigquery exporter`,
		},
		{name: "no bigquery exporter", config: "exporters:\n  otlp:\n  bigquerystorage:\n", wantErr: "exporters defines no bigquery exporter"},
		{name: "empty exporters", config: "exporters: {}\n", wantErr: "exporters defines no bigquery exporter"},
		{name: "empty file", config: "", wantErr: "no exporters section"},
		{name: "comments only", config: "# exporters:\n", wantErr: "no exporters section"},
		{name: "no exporters key", config: "receivers:\n  otlp:\n", wantErr: "no exporters section"},
		{name: "null exporters", config: "exporters:\n", wantErr: "no exporters section"},
		{name: "top level is a sequence", config: "- exporters\n", wantErr: "the top level is not a mapping"},
		{name: "top level is a scalar", config: "exporters\n", wantErr: "the top level is not a mapping"},
		{name: "exporters is a sequence", config: "exporters:\n  - bigquery\n", wantErr: "exporters is not a mapping of component IDs"},
		{name: "exporters is a provider reference", config: "exporters: ${file:exporters.yaml}\n", wantErr: "exporters is not a mapping of component IDs"},
		{name: "exporters has a key that is not a string", config: "exporters:\n  1: {}\n  bigquery: {}\n", wantErr: "exporters is not a mapping of component IDs"},
		{
			name:    "exporters has an invalid component ID",
			config:  "exporters:\n  bigquery: {}\n  bigquery/: {}\n",
			wantErr: `exporters has a key that is not a component ID: the name after "/"`,
		},
		{
			name:    "one ID written twice",
			config:  "exporters:\n  bigquery/eu: {}\n  \"bigquery/ eu\": {}\n",
			wantErr: "exporters defines bigquery/eu more than once",
		},
		{name: "exporter is a scalar", config: "exporters:\n  bigquery: enabled\n", wantErr: "exporters::bigquery is not a mapping"},
		{name: "exporter is a sequence", config: "exporters:\n  bigquery/a:\n    - project\n", wantErr: "exporters::bigquery/a is not a mapping"},
		{
			name:     "only the first YAML document is read",
			config:   "exporters:\n  bigquery:\n    dataset: first\n---\nexporters:\n  bigquery:\n    dataset: second\n",
			wantID:   "bigquery",
			wantData: "first",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := parseExporterSettings([]byte(tc.config), tc.selector, testEnv{}.lookup)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if s.ID() != tc.wantID {
				t.Errorf("ID() = %q, want %q", s.ID(), tc.wantID)
			}
			if dataset, _, err := s.Dataset(); err != nil || dataset != tc.wantData {
				t.Errorf("Dataset() = %q, %v; want %q", dataset, err, tc.wantData)
			}
		})
	}
}

// TestParseExporterSettingsDoesNotEchoTheFile feeds configurations that the
// YAML decoder refuses, each with a marker where its message would quote the
// file, and checks that the error keeps only the kind of problem and a line.
func TestParseExporterSettingsDoesNotEchoTheFile(t *testing.T) {
	const secret = "YAML_ERROR_SECRET_5150"
	summary := regexp.MustCompile(`^(invalid YAML|duplicate mapping key)( at line [0-9]+)?$`)
	for name, config := range map[string]string{
		"unclosed flow sequence":  "exporters:\n  bigquery:\n    project: [" + secret + "\n",
		"bad indentation":         "exporters:\n  bigquery:\n    project: p\n   dataset: " + secret + "\n",
		"tab indentation":         "exporters:\n\tbigquery: " + secret + "\n",
		"duplicate key":           "exporters:\n  bigquery:\n    " + secret + ": 1\n    " + secret + ": 2\n",
		"duplicate exporter":      "exporters:\n  bigquery:\n    project: " + secret + "\n  bigquery:\n    project: p\n",
		"scalar with a wrong tag": "exporters:\n  bigquery:\n    project: !!int " + secret + "\n",
		"unknown anchor":          "exporters:\n  bigquery:\n    project: *" + secret + "\n",
		"mapping as a key":        "exporters:\n  bigquery:\n    ? [" + secret + "]\n    : 1\n    ? [" + secret + "]\n    : 2\n",
		"merge of a scalar":       "exporters:\n  bigquery:\n    <<: " + secret + "\n",
		"unterminated quote":      "exporters:\n  bigquery:\n    project: \"" + secret + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseExporterSettings([]byte(config), "", testEnv{}.lookup)
			if err == nil {
				t.Fatal("the configuration was accepted")
			}
			if strings.Contains(err.Error(), secret) || !summary.MatchString(err.Error()) {
				t.Errorf("error = %q, want only the kind of problem and its line", err)
			}
		})
	}

	_, err := parseExporterSettings([]byte("exporters:\n  bigquery:\n    project: a\n  otlp:\n  bigquery:\n    project: b\n"), "", testEnv{}.lookup)
	if err == nil || err.Error() != "duplicate mapping key at line 5" {
		t.Errorf("duplicate exporter: error = %v, want the line of the second key", err)
	}
}

func TestExporterSettingsValues(t *testing.T) {
	s := exporterSettings(t, testEnv{}, `
x-destination: &destination
  project: anchored-project
  dataset: anchored_dataset
exporters:
  bigquery:
    <<: *destination
    dataset: own_dataset
    location: EU
    timeout: 30s
    traces:
      table: spans_v2
      partition_granularity: HOUR
    logs:
      table: logs_v2
    metrics:
      table: metrics_v2
    quarantine:
      enabled: true
      table: dlq_v2
    credentials:
      file: /etc/otelcol/credentials.json
      quota_project: billing-project
      universe_domain: sovereign.example
    endpoint:
      url: bigquerystorage-psc.p.googleapis.com:443
      admin_url: https://bigquery-psc.p.googleapis.com/bigquery/v2/
`)
	for _, tc := range []struct {
		name string
		read func() (string, bool, error)
		want string
	}{
		{"Project", s.Project, "anchored-project"},
		{"Dataset", s.Dataset, "own_dataset"},
		{"TracesTable", s.TracesTable, "spans_v2"},
		{"LogsTable", s.LogsTable, "logs_v2"},
		{"MetricsTable", s.MetricsTable, "metrics_v2"},
		{"QuarantineTable", s.QuarantineTable, "dlq_v2"},
		{"QuotaProject", s.QuotaProject, "billing-project"},
		{"UniverseDomain", s.UniverseDomain, "sovereign.example"},
	} {
		if got, ok, err := tc.read(); err != nil || !ok || got != tc.want {
			t.Errorf("%s() = %q, %v, %v; want %q", tc.name, got, ok, err, tc.want)
		}
	}
	if enabled, err := s.QuarantineEnabled(); err != nil || !enabled {
		t.Errorf("QuarantineEnabled() = %v, %v; want true", enabled, err)
	}
	if file, account, err := s.CredentialSource(); err != nil || file != "/etc/otelcol/credentials.json" || account != "" {
		t.Errorf("CredentialSource() = %q, %q, %v", file, account, err)
	}
	if got, err := s.RESTEndpoint(); err != nil || got != "https://bigquery-psc.p.googleapis.com/bigquery/v2/" {
		t.Errorf("RESTEndpoint() = %q, %v", got, err)
	}
	if got, err := s.WriteEndpoint(); err != nil || got != "https://bigquerystorage-psc.p.googleapis.com:443" {
		t.Errorf("WriteEndpoint() = %q, %v", got, err)
	}
}

// TestExporterSettingsUnset checks that a setting the block leaves out, sets
// to null, or (where empty means unset) sets to "" reads as not set.
func TestExporterSettingsUnset(t *testing.T) {
	for name, config := range map[string]string{
		"exporter without a body": "exporters:\n  bigquery:\n",
		"empty exporter":          "exporters:\n  bigquery: {}\n",
		"null settings": exporterBlock(
			"project:", "dataset: ~", "traces:", "logs: null", "metrics:", "  table:", "quarantine:", "  enabled:", "  table: ~",
			"credentials:", "endpoint: ~"),
		"null leaves": exporterBlock(
			"credentials:", "  file:", "  json:", "  impersonate_service_account: ~", "  impersonate_delegates:", "  quota_project:",
			"  universe_domain:", "  sts_audience:",
			"endpoint:", "  url:", "  admin_url:", "  insecure:", "  without_authentication:"),
		"empty values": exporterBlock(
			`project: ""`, `dataset: ""`,
			"credentials:", `  file: ""`, `  json: ""`, `  impersonate_service_account: ""`, "  impersonate_delegates: []", `  quota_project: ""`,
			`  universe_domain: ""`, `  sts_audience: ""`,
			"endpoint:", `  url: ""`, `  admin_url: ""`, "  insecure: false", "  without_authentication: false"),
	} {
		t.Run(name, func(t *testing.T) {
			s := exporterSettings(t, testEnv{}, config)
			for accessor, read := range map[string]func() (string, bool, error){
				"Project": s.Project, "Dataset": s.Dataset,
				"TracesTable": s.TracesTable, "LogsTable": s.LogsTable, "MetricsTable": s.MetricsTable, "QuarantineTable": s.QuarantineTable,
				"QuotaProject": s.QuotaProject, "UniverseDomain": s.UniverseDomain,
			} {
				if got, ok, err := read(); err != nil || ok || got != "" {
					t.Errorf("%s() = %q, %v, %v; want not set", accessor, got, ok, err)
				}
			}
			if enabled, err := s.QuarantineEnabled(); err != nil || enabled {
				t.Errorf("QuarantineEnabled() = %v, %v; want false", enabled, err)
			}
			if file, account, err := s.CredentialSource(); err != nil || file != "" || account != "" {
				t.Errorf("CredentialSource() = %q, %q, %v; want none", file, account, err)
			}
			if got, err := s.RESTEndpoint(); err != nil || got != "" {
				t.Errorf("RESTEndpoint() = %q, %v; want none", got, err)
			}
			if got, err := s.WriteEndpoint(); err != nil || got != "" {
				t.Errorf("WriteEndpoint() = %q, %v; want none", got, err)
			}
		})
	}
}

// TestExporterSettingsExpansion checks ${...} resolution against the rules of
// the Collector's configuration resolver and its env provider.
func TestExporterSettingsExpansion(t *testing.T) {
	const secret = "EXPANSION_SECRET_2718"
	env := testEnv{
		"A":               "alpha",
		"B":               "beta",
		"FOO":             "bar",
		"FOO_REF":         "{env:BAR}",
		"BAR":             "secret",
		"DOLLARS":         "a$$b",
		"TRAILING_DOLLAR": "foo$",
		"CHAIN_A":         "${env:B}",
		"ESCAPED_REF":     "$${env:BAR}",
		"EMPTY":           "",
		"NAME_OF_A":       "A",
		"NESTED":          "${env:A}-${B}",
		"LOOP":            "${env:LOOP}",
		"HALF":            strings.Repeat("x", maxExpandedBytes/2),
		"HUGE":            strings.Repeat("x", maxExpandedBytes+1),
		"QUOTED":          `"alpha"`,
		"NUMBER":          "0123",
	}
	// DOUBLE_0 expands to two references to DOUBLE_1, and so on, down to one
	// byte for DOUBLE_17: every value is short, and DOUBLE_0 is 128 KiB.
	for i := range 17 {
		next := fmt.Sprintf("${env:DOUBLE_%d}", i+1)
		env[fmt.Sprintf("DOUBLE_%d", i)] = next + next
	}
	env["DOUBLE_17"] = "x"
	// FANOUT tests the pre-ReplaceAll size check against many repeated references
	// to a large value that would otherwise allocate tens of MiB before failing.
	env["FANOUT"] = strings.Repeat("x", maxExpandedBytes)
	for _, tc := range []struct {
		value   string // the YAML scalar, written in single quotes
		want    string
		wantErr string
	}{
		{value: "plain", want: "plain"},
		{value: "${env:A}", want: "alpha"},
		{value: "${A}", want: "alpha"},
		{value: "pre-${env:A}-post", want: "pre-alpha-post"},
		{value: "${env:A}${B}", want: "alphabeta"},
		{value: "${env:A}/${env:A}", want: "alpha/alpha"},
		// A string setting takes the variable's text as it is, not its YAML value.
		{value: "${env:QUOTED}", want: `"alpha"`},
		{value: "${env:NUMBER}", want: "0123"},
		// The default applies only to an unset variable.
		{value: "${env:UNSET:-fallback}", want: "fallback"},
		{value: "${env:UNSET:-}", want: ""},
		{value: "${env:UNSET:-a:-b}", want: "a:-b"},
		{value: "${env:A:-fallback}", want: "alpha"},
		{value: "${env:EMPTY:-fallback}", want: ""},
		{value: "${env:EMPTY}", want: ""},
		// $$ is a literal $, and an odd number of $ before ${ escapes it.
		{value: "cost$$", want: "cost$"},
		{value: "$${env:A}", want: "${env:A}"},
		{value: "$$${env:A}", want: "$alpha"},
		{value: "$$$${env:A}", want: "$${env:A}"},
		// Upstream confmap replaces every occurrence of the matched reference
		// with strings.ReplaceAll and unescapes $$ -> $ after expansion; pin
		// exact Collector parity on mixed escaped/unescaped and $$ inputs.
		{value: "$${env:A} ${env:A}", want: "$alpha alpha"},
		{value: "$${env:FOO}_${env:FOO}", want: "$bar_bar"},
		{value: "${env:FOO}_$${env:FOO}", want: "bar_$bar"},
		{value: "$${env:FOO_REF}_${env:FOO_REF}", want: "secret_{env:BAR}"},
		{value: "$$${env:FOO_REF}", want: "${env:BAR}"},
		{value: "${env:DOLLARS}", want: "a$b"},
		{value: "cost$$-${env:DOLLARS}-$$", want: "cost$-a$b-$"},
		{value: "${env:TRAILING_DOLLAR}$${env:B}", want: "foo$beta"},
		{value: "${env:TRAILING_DOLLAR}{env:BAR}", want: "foosecret"},
		{value: "${env:TRAILING_DOLLAR}$", want: "foo$"},
		{value: "${env:ESCAPED_REF}", want: "${env:BAR}"},
		// A value can hold further references, and a reference can be nested.
		{value: "${env:CHAIN_A}", want: "beta"},
		{value: "${env:NESTED}", want: "alpha-beta"},
		{value: "${env:${env:NAME_OF_A}}", want: "alpha"},
		// Text that is not a complete reference stays as it is.
		{value: "${env:A", want: "${env:A"},
		{value: "$A and $B", want: "$A and $B"},
		{value: "} ${env:A}", want: "} alpha"},
		{value: "{env:A}", want: "{env:A}"},

		{value: "${env:UNSET}", wantErr: "references environment variable UNSET, which is not set"},
		{value: "${UNSET}", wantErr: "references environment variable UNSET, which is not set"},
		{value: "x-${env:A}-${env:UNSET}", wantErr: "references environment variable UNSET, which is not set"},
		{value: "${env:}", wantErr: "references an environment variable with an invalid name"},
		{value: "${}", wantErr: "references an environment variable with an invalid name"},
		{value: "${env:" + secret + " b}", wantErr: "references an environment variable with an invalid name"},
		{value: "${env:1" + secret + "}", wantErr: "references an environment variable with an invalid name"},
		{value: "${file:/etc/" + secret + "}", wantErr: "uses the ${file:...} configuration provider, which bq-otel-validate does not resolve"},
		{value: "${googlesecretmanager:projects/p/secrets/" + secret + "}", wantErr: "uses the ${googlesecretmanager:...} configuration provider, which bq-otel-validate does not resolve"},
		{value: "${ENV:A}", wantErr: "uses the ${ENV:...} configuration provider, which bq-otel-validate does not resolve"},
		{value: "${https://user:" + secret + "@host}", wantErr: "uses the ${https:...} configuration provider, which bq-otel-validate does not resolve"},
		{value: "${s" + strings.Repeat("x", maxEchoedSchemeBytes) + ":" + secret + "}", wantErr: "uses a configuration provider that bq-otel-validate does not resolve"},
		{value: "${a:" + secret + "}", wantErr: "has a malformed ${...} reference"},
		{value: "${:" + secret + "}", wantErr: "has a malformed ${...} reference"},
		{value: "${env:A$" + secret + "}", wantErr: "has a malformed ${...} reference"},
		{value: "${env:LOOP}", wantErr: "has ${...} references that expand without end"},
		{value: "${env:DOUBLE_0}", wantErr: "expands to more than 65536 bytes"},
		{value: "${env:DOUBLE_12}", want: strings.Repeat("x", 32)},
		{value: "${env:HALF}${env:HALF}", want: strings.Repeat("x", maxExpandedBytes)},
		{value: "${env:HALF}${env:HALF}x", wantErr: "expands to more than 65536 bytes"},
		{value: "${env:HUGE}", wantErr: "expands to more than 65536 bytes"},
		{value: strings.Repeat("${env:FANOUT}", 1024), wantErr: "expands to more than 65536 bytes"},
	} {
		t.Run(tc.value, func(t *testing.T) {
			s := exporterSettings(t, env, exporterBlock("traces:", "  table: '"+tc.value+"'", "credentials:", "  quota_project: '"+tc.value+"'"))
			got, ok, err := s.str("traces", "table")
			if tc.wantErr != "" {
				if err == nil || err.Error() != "exporters::bigquery::traces::table "+tc.wantErr {
					t.Fatalf("error = %v, want %q", err, "exporters::bigquery::traces::table "+tc.wantErr)
				}
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error echoes the reference: %v", err)
				}
				if _, _, err := s.QuotaProject(); err == nil || !strings.HasPrefix(err.Error(), "exporters::bigquery::credentials::quota_project ") {
					t.Errorf("QuotaProject() error = %v, want one that names the setting", err)
				}
				return
			}
			if err != nil || !ok || got != tc.want {
				t.Errorf("value = %q, %v, %v; want %q", got, ok, err, tc.want)
			}
		})
	}
}

type staticConfmapProvider struct {
	scheme   string
	retrieve func(opaque string) (*confmap.Retrieved, error)
}

func (p staticConfmapProvider) Scheme() string { return p.scheme }
func (p staticConfmapProvider) Retrieve(_ context.Context, uri string, _ confmap.WatcherFunc) (*confmap.Retrieved, error) {
	opaque, ok := strings.CutPrefix(uri, p.scheme+":")
	if !ok {
		return nil, fmt.Errorf("unexpected scheme in %q", uri)
	}
	return p.retrieve(opaque)
}
func (p staticConfmapProvider) Shutdown(context.Context) error { return nil }

// TestExporterSettingsExpansionMatchesConfmap runs ExporterSettings.expand
// side-by-side against go.opentelemetry.io/collector/confmap.Resolver to pin
// exact parity with the Collector on escaped $${...}, $$, and multi-pass inputs.
func TestExporterSettingsExpansionMatchesConfmap(t *testing.T) {
	env := testEnv{
		"A":               "alpha",
		"B":               "beta",
		"FOO":             "bar",
		"BAR":             "secret",
		"FOO_REF":         "{env:BAR}",
		"DOLLARS":         "a$$b",
		"TRAILING_DOLLAR": "foo$",
		"ESCAPED_REF":     "$${env:BAR}",
		"NAME_OF_A":       "A",
		"NESTED":          "${env:A}-${env:B}",
		"CHAIN_A":         "${env:B}",
		"EMPTY":           "",
	}
	inputs := []string{
		"plain",
		"${env:A}",
		"${A}",
		"cost$$",
		"$${env:A}",
		"$$${env:A}",
		"$$$${env:A}",
		"$${env:A} ${env:A}",
		"$${env:FOO}_${env:FOO}",
		"${env:FOO}_$${env:FOO}",
		"$${env:FOO_REF}_${env:FOO_REF}",
		"$$${env:FOO_REF}",
		"${env:DOLLARS}",
		"cost$$-${env:DOLLARS}-$$",
		"${env:TRAILING_DOLLAR}$${env:B}",
		"${env:TRAILING_DOLLAR}{env:BAR}",
		"${env:TRAILING_DOLLAR}$",
		"${env:ESCAPED_REF}",
		"${env:CHAIN_A}",
		"${env:NESTED}",
		"${env:${env:NAME_OF_A}}",
		"${env:UNSET:-fallback}",
		"${env:A:-fallback}",
		"${env:EMPTY:-fallback}",
		"${env:A",
		"$A and $B",
		"} ${env:A}",
	}
	for _, value := range inputs {
		t.Run(value, func(t *testing.T) {
			cfgYAML := exporterBlock("traces:", "  table: '"+value+"'")
			s := exporterSettings(t, env, cfgYAML)
			got, ok, err := s.str("traces", "table")
			if err != nil || !ok {
				t.Fatalf("ExporterSettings.str(%q) = %q, %v, %v", value, got, ok, err)
			}

			resolver, err := confmap.NewResolver(confmap.ResolverSettings{
				URIs:          []string{"yaml:config"},
				DefaultScheme: "env",
				ProviderFactories: []confmap.ProviderFactory{
					confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
						return staticConfmapProvider{
							scheme: "yaml",
							retrieve: func(string) (*confmap.Retrieved, error) {
								return confmap.NewRetrievedFromYAML([]byte(cfgYAML))
							},
						}
					}),
					confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
						return staticConfmapProvider{
							scheme: "env",
							retrieve: func(opaque string) (*confmap.Retrieved, error) {
								name, fallback, hasFallback := strings.Cut(opaque, ":-")
								if v, exists := env[name]; exists {
									return confmap.NewRetrievedFromYAML([]byte(v))
								}
								if hasFallback {
									return confmap.NewRetrievedFromYAML([]byte(fallback))
								}
								return confmap.NewRetrieved(nil)
							},
						}
					}),
				},
			})
			if err != nil {
				t.Fatalf("confmap.NewResolver: %v", err)
			}
			resolved, err := resolver.Resolve(context.Background())
			if err != nil {
				t.Fatalf("confmap.Resolve(%q): %v", value, err)
			}
			want, _ := resolved.Get("exporters::bigquery::traces::table").(string)
			if got != want {
				t.Errorf("expand(%q) = %q, Collector confmap resolved %q", value, got, want)
			}
		})
	}
}

func TestExpandedLenExceedsLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		textLen int
		count   int
		refLen  int
		valLen  int
		limit   int
		want    bool
	}{
		{name: "exact limit on growth", textLen: 22, count: 2, refLen: 11, valLen: 32768, limit: 65536, want: false},
		{name: "one byte over limit on growth", textLen: 23, count: 2, refLen: 11, valLen: 32768, limit: 65536, want: true},
		{name: "already at limit and growing", textLen: 65536, count: 1, refLen: 8, valLen: 9, limit: 65536, want: true},
		{name: "already at limit and unchanged", textLen: 65536, count: 1, refLen: 8, valLen: 8, limit: 65536, want: false},
		{name: "shrinks back to exact limit", textLen: 65540, count: 1, refLen: 12, valLen: 8, limit: 65536, want: false},
		{name: "shrinks but still above limit", textLen: 70000, count: 1, refLen: 12, valLen: 0, limit: 65536, want: true},
		{name: "overflow-safe huge fanout", textLen: 1000, count: math.MaxInt / 2, refLen: 3, valLen: math.MaxInt, limit: 65536, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := expandedLenExceedsLimit(tc.textLen, tc.count, tc.refLen, tc.valLen, tc.limit); got != tc.want {
				t.Errorf("expandedLenExceedsLimit(%d, %d, %d, %d, %d) = %v, want %v",
					tc.textLen, tc.count, tc.refLen, tc.valLen, tc.limit, got, tc.want)
			}
		})
	}
}

// TestExporterSettingsResolveLazily checks that a setting which cannot be
// resolved fails only its own accessor.
func TestExporterSettingsResolveLazily(t *testing.T) {
	s := exporterSettings(t, testEnv{"DATASET": "telemetry"}, exporterBlock(
		"project: ${env:UNSET_PROJECT}",
		"dataset: ${env:DATASET}",
		"traces: 7",
		"logs:",
		"  table: [a, b]",
		"metrics:",
		"  table: metrics_v2",
		"quarantine:",
		"  enabled: maybe",
		"credentials:",
		"  quota_project: 42",
		"  universe_domain: sovereign.example",
	))
	if _, _, err := s.Project(); err == nil || err.Error() != "exporters::bigquery::project references environment variable UNSET_PROJECT, which is not set" {
		t.Errorf("Project() error = %v", err)
	}
	if got, ok, err := s.Dataset(); err != nil || !ok || got != "telemetry" {
		t.Errorf("Dataset() = %q, %v, %v", got, ok, err)
	}
	if _, _, err := s.TracesTable(); err == nil || err.Error() != "exporters::bigquery::traces is not a mapping" {
		t.Errorf("TracesTable() error = %v", err)
	}
	if _, _, err := s.LogsTable(); err == nil || err.Error() != "exporters::bigquery::logs::table is not a string" {
		t.Errorf("LogsTable() error = %v", err)
	}
	if got, ok, err := s.MetricsTable(); err != nil || !ok || got != "metrics_v2" {
		t.Errorf("MetricsTable() = %q, %v, %v", got, ok, err)
	}
	if _, err := s.QuarantineEnabled(); err == nil || err.Error() != "exporters::bigquery::quarantine::enabled is not a boolean" {
		t.Errorf("QuarantineEnabled() error = %v", err)
	}
	if _, _, err := s.QuotaProject(); err == nil || err.Error() != "exporters::bigquery::credentials::quota_project is not a string: quote the value" {
		t.Errorf("QuotaProject() error = %v", err)
	}
	if got, ok, err := s.UniverseDomain(); err != nil || !ok || got != "sovereign.example" {
		t.Errorf("UniverseDomain() = %q, %v, %v", got, ok, err)
	}
}

// TestExporterSettingsStrings checks that, like the Collector, a string
// setting takes only a YAML string.
func TestExporterSettingsStrings(t *testing.T) {
	const quote = "exporters::bigquery::dataset is not a string: quote the value"
	for value, wantErr := range map[string]string{
		"2026":                 quote,
		"0123":                 quote,
		"1.5":                  quote,
		"true":                 quote,
		"2026-12-16":           quote,
		"18446744073709551615": quote,
		"[telemetry]":          "exporters::bigquery::dataset is not a string",
		"{name: telemetry}":    "exporters::bigquery::dataset is not a string",
	} {
		s := exporterSettings(t, testEnv{}, exporterBlock("dataset: "+value))
		if _, _, err := s.Dataset(); err == nil || err.Error() != wantErr {
			t.Errorf("dataset: %s: error = %v, want %q", value, err, wantErr)
		}
	}
	for value, want := range map[string]string{
		`"2026"`:       "2026",
		"'true'":       "true",
		"telemetry":    "telemetry",
		"yes":          "yes",
		"!!str 2026":   "2026",
		`"2026-12-16"`: "2026-12-16",
	} {
		s := exporterSettings(t, testEnv{}, exporterBlock("dataset: "+value))
		if got, ok, err := s.Dataset(); err != nil || !ok || got != want {
			t.Errorf("dataset: %s = %q, %v, %v; want %q", value, got, ok, err, want)
		}
	}
}

func TestExporterSettingsTables(t *testing.T) {
	s := exporterSettings(t, testEnv{"EMPTY": ""}, exporterBlock(
		"traces:", `  table: ""`,
		"logs:", "  table: ${env:EMPTY}",
		"metrics:", "  table: ${env:UNSET:-}",
		"quarantine:", `  table: ""`,
	))
	for section, read := range map[string]func() (string, bool, error){
		"traces": s.TracesTable, "logs": s.LogsTable, "metrics": s.MetricsTable, "quarantine": s.QuarantineTable,
	} {
		want := "exporters::bigquery::" + section + "::table is empty"
		if got, ok, err := read(); err == nil || err.Error() != want || ok || got != "" {
			t.Errorf("%s table = %q, %v, %v; want the error %q", section, got, ok, err, want)
		}
	}
}

func TestExporterSettingsQuarantineEnabled(t *testing.T) {
	env := testEnv{"ON": "true", "OFF": "false", "UPPER": "TRUE", "EMPTY": "", "NULL": "null", "YES": "yes", "ONE": "1", "TEXT": "'true'", "INDIRECT": "${env:ON}", "NAME_OF_ON": "ON"}
	const notBoolean = "exporters::bigquery::quarantine::enabled is not a boolean"
	for _, tc := range []struct {
		value   string
		want    bool
		wantErr string
	}{
		{value: "true", want: true},
		{value: "false"},
		{value: "True", want: true},
		{value: "${env:ON}", want: true},
		{value: "${ON}", want: true},
		{value: "${env:${env:NAME_OF_ON}}", want: true},
		{value: "${env:OFF}"},
		{value: "${env:UPPER}", want: true},
		{value: "${env:UNSET:-true}", want: true},
		{value: "${env:INDIRECT}", want: true},
		// The Collector leaves a field at its zero value for an empty variable.
		{value: "${env:EMPTY}"},
		{value: "${env:NULL}"},
		{value: "${env:UNSET}", wantErr: "exporters::bigquery::quarantine::enabled references environment variable UNSET, which is not set"},
		{value: "${file:enabled.txt}", wantErr: "exporters::bigquery::quarantine::enabled uses the ${file:...} configuration provider, which bq-otel-validate does not resolve"},
		// Only YAML's own true and false are booleans.
		{value: "${env:YES}", wantErr: notBoolean},
		{value: "${env:ONE}", wantErr: notBoolean},
		{value: "${env:TEXT}", wantErr: notBoolean},
		{value: "yes", wantErr: notBoolean},
		{value: "1", wantErr: notBoolean},
		{value: `"true"`, wantErr: notBoolean},
		{value: `""`, wantErr: notBoolean},
		{value: "x${env:ON}", wantErr: notBoolean},
		{value: "${env:ON}${env:EMPTY}", wantErr: notBoolean},
		{value: "[true]", wantErr: notBoolean},
	} {
		s := exporterSettings(t, env, exporterBlock("quarantine:", "  enabled: "+tc.value))
		got, err := s.QuarantineEnabled()
		switch {
		case tc.wantErr != "" && (err == nil || err.Error() != tc.wantErr):
			t.Errorf("enabled: %s: error = %v, want %q", tc.value, err, tc.wantErr)
		case tc.wantErr == "" && (err != nil || got != tc.want):
			t.Errorf("enabled: %s = %v, %v; want %v", tc.value, got, err, tc.want)
		}
	}
	s := exporterSettings(t, env, exporterBlock("quarantine: on"))
	if _, err := s.QuarantineEnabled(); err == nil || err.Error() != "exporters::bigquery::quarantine is not a mapping" {
		t.Errorf("quarantine: on: error = %v", err)
	}
}

func TestExporterSettingsCredentialSource(t *testing.T) {
	const (
		secret  = "CREDENTIAL_SECRET_1123"
		account = "collector@my-project.iam.gserviceaccount.com"
	)
	env := testEnv{"KEY_FILE": "/var/secrets/key.json", "KEY_JSON": `{"private_key":"` + secret + `"}`, "EMPTY": ""}
	for _, tc := range []struct {
		name        string
		credentials []string
		wantFile    string
		wantAccount string
		wantErr     string
	}{
		{name: "application default credentials"},
		{name: "file", credentials: []string{"file: /etc/otelcol/key.json"}, wantFile: "/etc/otelcol/key.json"},
		{name: "file from the environment", credentials: []string{"file: ${env:KEY_FILE}"}, wantFile: "/var/secrets/key.json"},
		{name: "impersonation", credentials: []string{"impersonate_service_account: " + account}, wantAccount: account},
		{name: "an empty variable leaves the file unset", credentials: []string{"file: ${env:EMPTY}", "impersonate_service_account: " + account}, wantAccount: account},
		{
			name:        "file and impersonation",
			credentials: []string{"file: /etc/otelcol/" + secret + ".json", "impersonate_service_account: " + account},
			wantErr:     "exporters::bigquery::credentials::file and exporters::bigquery::credentials::impersonate_service_account are mutually exclusive",
		},
		{
			name:        "file in an unset variable",
			credentials: []string{"file: ${env:UNSET_KEY_FILE}"},
			wantErr:     "exporters::bigquery::credentials::file references environment variable UNSET_KEY_FILE, which is not set",
		},
		{
			name:        "inline credentials",
			credentials: []string{`json: '{"type":"service_account","private_key":"` + secret + `"}'`},
			wantErr:     "exporters::bigquery::credentials::json holds inline credentials, which bq-otel-validate does not read",
		},
		{
			name:        "inline credentials from the environment are not resolved",
			credentials: []string{"json: ${env:KEY_JSON}"},
			wantErr:     "exporters::bigquery::credentials::json holds inline credentials, which bq-otel-validate does not read",
		},
		{
			name:        "inline credentials next to a file",
			credentials: []string{"file: /etc/otelcol/key.json", "json: ${env:UNSET_KEY_JSON}"},
			wantErr:     "exporters::bigquery::credentials::json holds inline credentials, which bq-otel-validate does not read",
		},
		{
			name:        "inline credentials of another type",
			credentials: []string{"json:", "  private_key: " + secret},
			wantErr:     "exporters::bigquery::credentials::json holds inline credentials, which bq-otel-validate does not read",
		},
		{
			name:        "delegation chain",
			credentials: []string{"impersonate_service_account: " + account, "impersonate_delegates:", "  - hop@my-project.iam.gserviceaccount.com"},
			wantErr:     "exporters::bigquery::credentials::impersonate_delegates sets a delegation chain, which bq-otel-validate cannot follow",
		},
		{
			name:        "STS audience",
			credentials: []string{"file: /etc/otelcol/gdch.json", "sts_audience: https://bigquery.gdch.example"},
			wantErr:     "exporters::bigquery::credentials::sts_audience sets an STS audience, which bq-otel-validate derives from the endpoint instead",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := []string{"project: my-project", "credentials:"}
			for _, line := range tc.credentials {
				settings = append(settings, "  "+line)
			}
			s := exporterSettings(t, env, exporterBlock(settings...))
			file, serviceAccount, err := s.CredentialSource()
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr || file != "" || serviceAccount != "" {
					t.Errorf("CredentialSource() = %q, %q, %v; want the error %q", file, serviceAccount, err, tc.wantErr)
				}
				return
			}
			if err != nil || file != tc.wantFile || serviceAccount != tc.wantAccount {
				t.Errorf("CredentialSource() = %q, %q, %v; want %q, %q", file, serviceAccount, err, tc.wantFile, tc.wantAccount)
			}
		})
	}
	s := exporterSettings(t, env, exporterBlock("credentials: ${env:KEY_JSON}"))
	if _, _, err := s.CredentialSource(); err == nil || err.Error() != "exporters::bigquery::credentials is not a mapping" {
		t.Errorf("credentials as a scalar: error = %v", err)
	}
}

func TestExporterSettingsEndpoints(t *testing.T) {
	const secret = "ADMIN_URL_SECRET_8821"
	env := testEnv{"WRITE_HOST": "bigquerystorage.example", "PLAINTEXT": "true", "NO_AUTH": "true"}
	const (
		noAuth         = "exporters::bigquery::endpoint::without_authentication is set, and bq-otel-validate always authenticates"
		restPathErr    = "exporters::bigquery::endpoint::admin_url must include an explicit trailing-slash path (for example, /bigquery/v2/) so bq-otel-validate checks the exact URL the exporter calls"
		restRawPathErr = "exporters::bigquery::endpoint::admin_url uses percent-encoded path segments that bq-otel-validate cannot preserve verbatim"
		restSchemeErr  = "exporters::bigquery::endpoint::admin_url must be an absolute http(s):// URL with an explicit trailing-slash path (for example, /bigquery/v2/)"
	)
	for _, tc := range []struct {
		name      string
		endpoint  []string
		wantREST  string
		wantWrite string
		restErr   string
		writeErr  string
	}{
		{name: "default endpoints"},
		{
			name:      "one endpoint for each API",
			endpoint:  []string{"url: bigquerystorage-psc.p.googleapis.com:443", "admin_url: https://bigquery-psc.p.googleapis.com/bigquery/v2/"},
			wantREST:  "https://bigquery-psc.p.googleapis.com/bigquery/v2/",
			wantWrite: "https://bigquerystorage-psc.p.googleapis.com:443",
		},
		{name: "REST endpoint only", endpoint: []string{"admin_url: https://bigquery.example/bigquery/v2/"}, wantREST: "https://bigquery.example/bigquery/v2/"},
		{name: "write endpoint without a port", endpoint: []string{"url: bigquerystorage.example"}, wantWrite: "https://bigquerystorage.example"},
		{name: "write endpoint from the environment", endpoint: []string{"url: ${env:WRITE_HOST}:443"}, wantWrite: "https://bigquerystorage.example:443"},
		// The exporter dials with TLS unless endpoint.insecure is set,
		// whatever scheme the value carries.
		{name: "https scheme and trailing slash", endpoint: []string{"url: https://bigquerystorage.example:443/"}, wantWrite: "https://bigquerystorage.example:443"},
		{name: "http scheme without insecure", endpoint: []string{"url: HTTP://bigquerystorage.example:443"}, wantWrite: "https://bigquerystorage.example:443"},
		{name: "insecure", endpoint: []string{"url: 127.0.0.1:9050", "insecure: true"}, wantWrite: "http://127.0.0.1:9050"},
		{name: "insecure with an https scheme", endpoint: []string{"url: https://localhost:9050", "insecure: true"}, wantWrite: "http://localhost:9050"},
		{name: "insecure from the environment", endpoint: []string{"url: '[::1]:9050'", "insecure: ${env:PLAINTEXT}"}, wantWrite: "http://[::1]:9050"},
		{name: "insecure set to false", endpoint: []string{"url: 127.0.0.1:9050", "insecure: false"}, wantWrite: "https://127.0.0.1:9050"},
		{name: "surrounding spaces", endpoint: []string{`url: "  bigquerystorage.example:443  "`}, wantWrite: "https://bigquerystorage.example:443"},
		{
			name:     "gRPC resolver scheme",
			endpoint: []string{"url: dns:///bigquerystorage.example:443"},
			writeErr: "exporters::bigquery::endpoint::url uses a gRPC resolver scheme, which bq-otel-validate cannot dial",
		},
		{
			name:     "resolver scheme after an https scheme",
			endpoint: []string{"url: https://passthrough:///bigquerystorage.example:443"},
			writeErr: "exporters::bigquery::endpoint::url uses a gRPC resolver scheme, which bq-otel-validate cannot dial",
		},
		{name: "blank write endpoint", endpoint: []string{`url: "   "`}, writeErr: "exporters::bigquery::endpoint::url names no target"},
		{name: "write endpoint that is only a scheme", endpoint: []string{"url: https://"}, writeErr: "exporters::bigquery::endpoint::url names no target"},
		{name: "insecure is not a boolean", endpoint: []string{"url: 127.0.0.1:9050", "insecure: plaintext"}, writeErr: "exporters::bigquery::endpoint::insecure is not a boolean"},
		{
			name:     "an endpoint that cannot be read fails only its own accessor",
			endpoint: []string{"url: ${env:UNSET_WRITE}", "admin_url: https://bigquery.example/bigquery/v2/"},
			wantREST: "https://bigquery.example/bigquery/v2/",
			writeErr: "exporters::bigquery::endpoint::url references environment variable UNSET_WRITE, which is not set",
		},
		{
			name:      "REST endpoint in an unset variable",
			endpoint:  []string{"url: bigquerystorage.example:443", "admin_url: ${env:UNSET_REST}"},
			wantWrite: "https://bigquerystorage.example:443",
			restErr:   "exporters::bigquery::endpoint::admin_url references environment variable UNSET_REST, which is not set",
		},
		{name: "without authentication", endpoint: []string{"url: 127.0.0.1:9050", "insecure: true", "without_authentication: true"}, restErr: noAuth, writeErr: noAuth},
		{name: "without authentication from the environment", endpoint: []string{"url: 127.0.0.1:9050", "without_authentication: ${env:NO_AUTH}"}, restErr: noAuth, writeErr: noAuth},
		{
			name:      "without authentication set to false",
			endpoint:  []string{"url: 127.0.0.1:9050", "admin_url: http://127.0.0.1:9050/bigquery/v2/", "insecure: true", "without_authentication: false"},
			wantREST:  "http://127.0.0.1:9050/bigquery/v2/",
			wantWrite: "http://127.0.0.1:9050",
		},
		{
			name:     "REST endpoint with explicit /bigquery/v2/ path",
			endpoint: []string{"admin_url: https://psc.example.com/bigquery/v2/"},
			wantREST: "https://psc.example.com/bigquery/v2/",
		},
		{
			name:     "REST endpoint with custom trailing-slash path",
			endpoint: []string{"admin_url: https://psc.example.com/custom-prefix/"},
			wantREST: "https://psc.example.com/custom-prefix/",
		},
		{
			name:     "REST endpoint without a path is rejected",
			endpoint: []string{"admin_url: https://psc.example.com"},
			restErr:  restPathErr,
		},
		{
			name:     "REST endpoint with root slash path is rejected",
			endpoint: []string{"admin_url: https://psc.example.com/"},
			restErr:  restPathErr,
		},
		{
			name:     "REST endpoint without trailing slash is rejected",
			endpoint: []string{"admin_url: https://psc.example.com/bigquery/v2"},
			restErr:  restPathErr,
		},
		{
			name:     "REST endpoint error does not echo URL or credentials",
			endpoint: []string{"admin_url: https://user:" + secret + "@psc.example.com/bigquery/v2?token=" + secret},
			restErr:  restPathErr,
		},
		{
			name:     "REST endpoint with percent-encoded path segment is rejected",
			endpoint: []string{"admin_url: https://psc.example.com/a%2Fb/"},
			restErr:  restRawPathErr,
		},
		{
			name:     "REST endpoint percent-encoded error does not echo URL or credentials",
			endpoint: []string{"admin_url: https://user:" + secret + "@psc.example.com/a%2Fb/?token=" + secret},
			restErr:  restRawPathErr,
		},
		{
			name:     "REST endpoint without http(s) scheme is rejected",
			endpoint: []string{"admin_url: psc.example.com:443"},
			restErr:  restSchemeErr,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := []string{"project: my-project", "endpoint:"}
			for _, line := range tc.endpoint {
				settings = append(settings, "  "+line)
			}
			s := exporterSettings(t, env, exporterBlock(settings...))
			rest, err := s.RESTEndpoint()
			if rest != tc.wantREST && tc.restErr == "" || (err == nil) != (tc.restErr == "") || (err != nil && err.Error() != tc.restErr) {
				t.Errorf("RESTEndpoint() = %q, %v; want %q, error %q", rest, err, tc.wantREST, tc.restErr)
			}
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Errorf("RESTEndpoint() error leaked secret: %v", err)
			}
			write, err := s.WriteEndpoint()
			if write != tc.wantWrite || (err == nil) != (tc.writeErr == "") || (err != nil && err.Error() != tc.writeErr) {
				t.Errorf("WriteEndpoint() = %q, %v; want %q, error %q", write, err, tc.wantWrite, tc.writeErr)
			}
		})
	}
}

func TestLoadExporterSettings(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	config := exporterBlock("project: ${env:BQ_OTEL_VALIDATE_TEST_LOAD_PROJECT}", "dataset: telemetry")

	t.Run("reads the file and the environment", func(t *testing.T) {
		t.Setenv("BQ_OTEL_VALIDATE_TEST_LOAD_PROJECT", "env-project")
		s, err := LoadExporterSettings(write("collector.yaml", config), "bigquery")
		if err != nil {
			t.Fatal(err)
		}
		if project, ok, err := s.Project(); err != nil || !ok || project != "env-project" {
			t.Errorf("Project() = %q, %v, %v; want env-project", project, ok, err)
		}
	})
	t.Run("a file at the size limit is read", func(t *testing.T) {
		padded := config + strings.Repeat("#", maxCollectorConfigBytes-len(config))
		if _, err := LoadExporterSettings(write("limit.yaml", padded), ""); err != nil {
			t.Errorf("%d bytes: %v", len(padded), err)
		}
	})
	t.Run("a larger file is refused", func(t *testing.T) {
		padded := config + strings.Repeat("#", maxCollectorConfigBytes-len(config)+1)
		if _, err := LoadExporterSettings(write("large.yaml", padded), ""); err == nil || err.Error() != "larger than 4194304 bytes" {
			t.Errorf("%d bytes: error = %v", len(padded), err)
		}
	})
	t.Run("missing file", func(t *testing.T) {
		path := filepath.Join(dir, "absent.yaml")
		_, err := LoadExporterSettings(path, "")
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("error = %v, want one that is fs.ErrNotExist", err)
		}
		if err != nil && strings.Contains(err.Error(), "absent.yaml") {
			t.Errorf("error = %v, want one without the path, which the caller names", err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		if _, err := LoadExporterSettings(dir, ""); err == nil || err.Error() != "is a directory" {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("the file does not define the exporter", func(t *testing.T) {
		if _, err := LoadExporterSettings(write("other.yaml", config), "bigquery/eu"); err == nil || !strings.Contains(err.Error(), `-exporter "bigquery/eu" is not defined`) {
			t.Errorf("error = %v", err)
		}
	})
}

// TestExporterSettingsRefuseWhatTheExporterRefuses checks, against the
// exporter's own decoding, that the values ExporterSettings refuses for their
// type are values the Collector refuses too.
func TestExporterSettingsRefuseWhatTheExporterRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		settings []string
		read     func(*ExporterSettings) error
	}{
		"number as a string": {
			[]string{"dataset: 2026"},
			func(s *ExporterSettings) error { _, _, err := s.Dataset(); return err },
		},
		"boolean as a string": {
			[]string{"project: true"},
			func(s *ExporterSettings) error { _, _, err := s.Project(); return err },
		},
		"sequence as a string": {
			[]string{"logs:", "  table: [otel_logs]"},
			func(s *ExporterSettings) error { _, _, err := s.LogsTable(); return err },
		},
		"string as a boolean": {
			[]string{"quarantine:", `  enabled: "true"`},
			func(s *ExporterSettings) error { _, err := s.QuarantineEnabled(); return err },
		},
		"number as a boolean": {
			[]string{"endpoint:", "  url: 127.0.0.1:9050", "  insecure: 1"},
			func(s *ExporterSettings) error { _, err := s.WriteEndpoint(); return err },
		},
		"scalar as a section": {
			[]string{"traces: otel_spans"},
			func(s *ExporterSettings) error { _, _, err := s.TracesTable(); return err },
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := exporterSettings(t, testEnv{}, exporterBlock(tc.settings...))
			cfg := bigqueryexporter.NewFactory().CreateDefaultConfig()
			if err := confmap.NewFromStringMap(s.block).Unmarshal(cfg); err == nil {
				t.Errorf("the exporter accepts %v", tc.settings)
			}
			if err := tc.read(s); err == nil {
				t.Errorf("ExporterSettings accepts %v", tc.settings)
			}
		})
	}
}

// mappingKeys returns the path of every key in a YAML mapping, including the
// keys of the mappings in it.
func mappingKeys(mapping map[string]any, prefix []string) [][]string {
	var keys [][]string
	for key, value := range mapping {
		path := append(slices.Clone(prefix), key)
		keys = append(keys, path)
		if nested, ok := value.(map[string]any); ok {
			keys = append(keys, mappingKeys(nested, path)...)
		}
	}
	return keys
}

// isExporterConfigKey reports whether path names a field of the struct type
// t by the mapstructure tags that the Collector decodes it with.
func isExporterConfigKey(t reflect.Type, path []string) bool {
	for _, key := range path {
		if t.Kind() != reflect.Struct {
			return false
		}
		found := false
		for i := range t.NumField() {
			if name, _, _ := strings.Cut(t.Field(i).Tag.Get("mapstructure"), ","); name == key {
				t, found = t.Field(i).Type, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// TestExporterSettingsMatchExporterConfig decodes each exporter block into
// the exporter's own Config, as the Collector does, and compares it with what
// ExporterSettings reads from the same block. The decoding refuses a key that
// Config does not have, so a setting that is renamed in the exporter, or
// whose default changes, fails here.
func TestExporterSettingsMatchExporterConfig(t *testing.T) {
	const config = `
exporters:
  bigquery/file:
    project: parity-project
    dataset: parity_dataset
    traces:
      table: parity_spans
    logs:
      table: parity_logs
    metrics:
      table: parity_metrics
    quarantine:
      enabled: true
      table: parity_quarantine
    credentials:
      file: /etc/otelcol/parity-credentials.json
      quota_project: parity-quota-project
      universe_domain: parity.example
    endpoint:
      url: https://bigquerystorage.parity.example:443/
      admin_url: https://bigquery.parity.example/bigquery/v2/
      insecure: false
      without_authentication: false
  bigquery/impersonated:
    project: parity-project
    dataset: parity_dataset
    credentials:
      impersonate_service_account: collector@parity-project.iam.gserviceaccount.com
    endpoint:
      url: 127.0.0.1:9050
      insecure: true
  bigquery/defaults:
    project: parity-project
    dataset: parity_dataset
  bigquery/unsupported:
    project: parity-project
    dataset: parity_dataset
    credentials:
      json: '{"type":"service_account"}'
      impersonate_delegates: [hop@parity-project.iam.gserviceaccount.com]
      sts_audience: https://bigquery.parity.example
    endpoint:
      url: 127.0.0.1:9050
      without_authentication: true
`
	load := func(t *testing.T, id string) (*ExporterSettings, *bigqueryexporter.Config) {
		t.Helper()
		s, err := parseExporterSettings([]byte(config), id, testEnv{}.lookup)
		if err != nil {
			t.Fatal(err)
		}
		cfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
		if !ok {
			t.Fatal("the exporter's default configuration is not a *bigqueryexporter.Config")
		}
		if err := confmap.NewFromStringMap(s.block).Unmarshal(cfg); err != nil {
			t.Fatalf("the exporter does not accept the %s block: %v", id, err)
		}
		// The decoding also accepts a key the exporter has deprecated in
		// favor of another. Such a key must not stay in this test: the
		// settings read here have to be the ones the exporter documents.
		for _, key := range mappingKeys(s.block, nil) {
			if !isExporterConfigKey(reflect.TypeFor[bigqueryexporter.Config](), key) {
				t.Errorf("%s is not a key of the exporter's Config", strings.Join(key, "."))
			}
		}
		return s, cfg
	}
	wantWrite := map[string]string{
		"bigquery/file":         "https://bigquerystorage.parity.example:443",
		"bigquery/impersonated": "http://127.0.0.1:9050",
		"bigquery/defaults":     "",
	}
	for id := range wantWrite {
		t.Run(id, func(t *testing.T) {
			s, cfg := load(t, id)
			for _, setting := range []struct {
				name     string
				read     func() (string, bool, error)
				exporter string // the value in the exporter's Config
				fallback string // what the validator uses when the block does not set it
			}{
				{"project", s.Project, cfg.Project, ""},
				{"dataset", s.Dataset, cfg.Dataset, ""},
				{"traces.table", s.TracesTable, cfg.Traces.Table, DefaultTracesTable},
				{"logs.table", s.LogsTable, cfg.Logs.Table, DefaultLogsTable},
				{"metrics.table", s.MetricsTable, cfg.Metrics.Table, DefaultMetricsTable},
				{"quarantine.table", s.QuarantineTable, cfg.Quarantine.Table, DefaultQuarantineTable},
				{"credentials.quota_project", s.QuotaProject, cfg.Credentials.QuotaProject, ""},
				{"credentials.universe_domain", s.UniverseDomain, cfg.Credentials.UniverseDomain, ""},
			} {
				got, ok, err := setting.read()
				if err != nil {
					t.Errorf("%s: %v", setting.name, err)
					continue
				}
				if !ok {
					got = setting.fallback
				}
				if got != setting.exporter {
					t.Errorf("%s = %q (set: %v), the exporter has %q", setting.name, got, ok, setting.exporter)
				}
			}
			if enabled, err := s.QuarantineEnabled(); err != nil || enabled != cfg.Quarantine.Enabled {
				t.Errorf("quarantine.enabled = %v, %v; the exporter has %v", enabled, err, cfg.Quarantine.Enabled)
			}
			file, account, err := s.CredentialSource()
			if err != nil || file != cfg.Credentials.File || account != cfg.Credentials.ImpersonateServiceAccount {
				t.Errorf("credential source = %q, %q, %v; the exporter has %q, %q",
					file, account, err, cfg.Credentials.File, cfg.Credentials.ImpersonateServiceAccount)
			}
			if rest, err := s.RESTEndpoint(); err != nil || rest != cfg.Endpoint.AdminURL {
				t.Errorf("REST endpoint = %q, %v; the exporter has %q", rest, err, cfg.Endpoint.AdminURL)
			}
			write, err := s.WriteEndpoint()
			if err != nil || write != wantWrite[id] {
				t.Errorf("write endpoint = %q, %v; want %q", write, err, wantWrite[id])
			}
			if (write != "") != (cfg.Endpoint.URL != "") || strings.HasPrefix(write, "http://") != cfg.Endpoint.Insecure {
				t.Errorf("write endpoint = %q; the exporter has url %q, insecure %v", write, cfg.Endpoint.URL, cfg.Endpoint.Insecure)
			}
		})
	}

	// The settings that ExporterSettings refuses are settings of the exporter.
	s, cfg := load(t, "bigquery/unsupported")
	if cfg.Credentials.JSON == "" || len(cfg.Credentials.ImpersonateDelegates) != 1 || cfg.Credentials.STSAudience == "" || !cfg.Endpoint.WithoutAuthentication {
		t.Errorf("the exporter did not decode the unsupported settings: %+v, %+v", cfg.Credentials, cfg.Endpoint)
	}
	if _, _, err := s.CredentialSource(); err == nil {
		t.Error("CredentialSource() accepted inline credentials")
	}
	if _, err := s.WriteEndpoint(); err == nil {
		t.Error("WriteEndpoint() accepted an endpoint without authentication")
	}

	// The key check above can fail.
	for _, key := range [][]string{{"traces", "table_id"}, {"project", "id"}, {"timeout", "seconds"}, {"exporters"}} {
		if isExporterConfigKey(reflect.TypeFor[bigqueryexporter.Config](), key) {
			t.Errorf("isExporterConfigKey accepts %v", key)
		}
	}
}

func TestExporterSettings_EndpointTLSFailClosed(t *testing.T) {
	allowed := []struct {
		name string
		yaml string
	}{
		{
			name: "absent",
			yaml: "exporters:\n  bigquery:\n    project: p\n    dataset: d\n",
		},
		{
			name: "null_tls",
			yaml: "exporters:\n  bigquery:\n    endpoint:\n      tls: null\n",
		},
		{
			name: "empty_mapping",
			yaml: "exporters:\n  bigquery:\n    endpoint:\n      tls: {}\n",
		},
		{
			name: "zero_defaults",
			yaml: `
exporters:
  bigquery:
    endpoint:
      url: 127.0.0.1:9050
      tls:
        insecure: false
        insecure_skip_verify: false
        ca_file: ""
        reload_interval: 0s
        cipher_suites: []
        tpm:
          enabled: false
`,
		},
		{
			name: "delimited_null_and_empty_tls",
			yaml: "exporters:\n  bigquery:\n    endpoint::tls: {}\n",
		},
		{
			name: "delimited_zero_defaults",
			yaml: `
exporters:
  bigquery:
    endpoint::tls::insecure: false
    endpoint::tls::ca_file: ""
    endpoint::tls::reload_interval: 0s
    endpoint:
      tls::insecure_skip_verify: false
`,
		},
	}
	for _, tc := range allowed {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			s := exporterSettings(t, nil, tc.yaml)
			if err := s.CheckEndpointAuthenticates(); err != nil {
				t.Errorf("CheckEndpointAuthenticates() error = %v, want nil", err)
			}
			if _, err := s.RESTEndpoint(); err != nil {
				t.Errorf("RESTEndpoint() error = %v, want nil", err)
			}
			if _, err := s.WriteEndpoint(); err != nil {
				t.Errorf("WriteEndpoint() error = %v, want nil", err)
			}
		})
	}

	rejected := []struct {
		name      string
		yaml      string
		noLeakStr string
	}{
		{
			name: "tls_insecure_true",
			yaml: `
exporters:
  bigquery:
    endpoint:
      url: 127.0.0.1:9050
      tls:
        insecure: true
`,
		},
		{
			name: "custom_ca_file",
			yaml: `
exporters:
  bigquery:
    endpoint:
      url: psc.example.internal:443
      admin_url: https://psc.example.internal/bigquery/v2/
      tls:
        ca_file: /etc/ssl/private-ca.pem
`,
		},
		{
			name:      "inline_key_pem_env_not_expanded_or_leaked",
			noLeakStr: "SUPER_SECRET_PRIVATE_KEY_MATERIAL",
			yaml: `
exporters:
  bigquery:
    endpoint:
      tls:
        key_pem: "${env:BQ_VALIDATE_UNSET_TLS_SECRET}"
`,
		},
		{
			name: "min_version",
			yaml: `
exporters:
  bigquery:
    endpoint:
      tls:
        min_version: "1.3"
`,
		},
		{
			name: "tpm_enabled",
			yaml: `
exporters:
  bigquery:
    endpoint:
      tls:
        tpm:
          enabled: true
`,
		},
		{
			name: "non_mapping_tls",
			yaml: `
exporters:
  bigquery:
    endpoint:
      tls: "${env:BQ_VALIDATE_TLS_BLOCK}"
`,
		},
		{
			name: "delimited_top_level_ca_file",
			yaml: `
exporters:
  bigquery:
    endpoint::tls::ca_file: /etc/ssl/private-ca.pem
`,
		},
		{
			name:      "delimited_top_level_key_pem_env_not_expanded_or_leaked",
			noLeakStr: "SUPER_SECRET_DELIMITED_KEY",
			yaml: `
exporters:
  bigquery:
    endpoint::tls::key_pem: "${env:BQ_VALIDATE_UNSET_TLS_SECRET}"
`,
		},
		{
			name: "delimited_top_level_block",
			yaml: `
exporters:
  bigquery:
    endpoint::tls:
      ca_file: /etc/ssl/private-ca.pem
`,
		},
		{
			name: "delimited_top_level_non_mapping",
			yaml: `
exporters:
  bigquery:
    endpoint::tls: "${env:BQ_VALIDATE_TLS_BLOCK}"
`,
		},
		{
			name: "delimited_nested_under_endpoint",
			yaml: `
exporters:
  bigquery:
    endpoint:
      url: psc.example.internal:443
      tls::ca_file: /etc/ssl/private-ca.pem
`,
		},
	}
	for _, tc := range rejected {
		t.Run("rejected/"+tc.name, func(t *testing.T) {
			env := testEnv{}
			if tc.noLeakStr != "" {
				env["BQ_VALIDATE_UNSET_TLS_SECRET"] = tc.noLeakStr
			}
			s := exporterSettings(t, env, tc.yaml)
			for _, check := range []struct {
				method string
				fn     func() error
			}{
				{"CheckEndpointAuthenticates", s.CheckEndpointAuthenticates},
				{"RESTEndpoint", func() error { _, err := s.RESTEndpoint(); return err }},
				{"WriteEndpoint", func() error { _, err := s.WriteEndpoint(); return err }},
			} {
				err := check.fn()
				if err == nil {
					t.Errorf("%s() = nil, want fail-closed error for endpoint.tls", check.method)
					continue
				}
				if !strings.Contains(err.Error(), "exporters::bigquery::endpoint::tls") {
					t.Errorf("%s() error = %q, want exporters::bigquery::endpoint::tls", check.method, err.Error())
				}
				if tc.noLeakStr != "" && strings.Contains(err.Error(), tc.noLeakStr) {
					t.Errorf("%s() error leaked secret value", check.method)
				}
			}
		})
	}
}

func TestExporterSettingsLimitsOnOversize(t *testing.T) {
	t.Run("unset returns false", func(t *testing.T) {
		s := exporterSettings(t, nil, exporterBlock("project: p", "dataset: d"))
		val, ok, err := s.LimitsOnOversize()
		if err != nil || ok || val != "" {
			t.Fatalf("LimitsOnOversize() = (%q, %v, %v), want (\"\", false, nil)", val, ok, err)
		}
	})

	t.Run("reject and truncate accepted including env expansion", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			yaml string
			env  testEnv
			want string
		}{
			{
				name: "reject",
				yaml: exporterBlock("limits:", "  on_oversize: reject"),
				want: "reject",
			},
			{
				name: "truncate",
				yaml: exporterBlock("limits:", "  on_oversize: truncate"),
				want: "truncate",
			},
			{
				name: "env_truncate",
				yaml: exporterBlock("limits:", `  on_oversize: "${env:BQ_OVERSIZE_MODE}"`),
				env:  testEnv{"BQ_OVERSIZE_MODE": "truncate"},
				want: "truncate",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := exporterSettings(t, tc.env, tc.yaml)
				val, ok, err := s.LimitsOnOversize()
				if err != nil || !ok || val != tc.want {
					t.Fatalf("LimitsOnOversize() = (%q, %v, %v), want (%q, true, nil)", val, ok, err, tc.want)
				}
			})
		}
	})

	t.Run("invalid value rejected without leaking secret", func(t *testing.T) {
		const secret = "super-secret-invalid-mode"
		s := exporterSettings(t, testEnv{"MODE": secret}, exporterBlock("limits:", `  on_oversize: "${env:MODE}"`))
		_, _, err := s.LimitsOnOversize()
		if err == nil {
			t.Fatal("expected error for invalid limits.on_oversize")
		}
		if !strings.Contains(err.Error(), "limits::on_oversize") {
			t.Errorf("error %q should mention limits::on_oversize", err.Error())
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error %q leaked config value", err.Error())
		}
	})
}
