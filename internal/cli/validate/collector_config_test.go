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
	"go.yaml.in/yaml/v3"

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

func TestExporterSettingsConfmapDoubleColonExpansion(t *testing.T) {
	t.Run("all delimited exporter settings expand cleanly", func(t *testing.T) {
		const yamlCfg = `
exporters:
  bigquery:
    project: p-delim
    dataset: ds_delim
    traces::table: custom_spans
    logs::table: custom_logs
    metrics::table: custom_metrics
    quarantine::enabled: true
    quarantine::table: custom_dlq
    limits::on_oversize: truncate
    offload::enabled: true
    offload::bucket: delim-offload-bucket
    auto_create::tables: true
    auto_create::search_indexes: true
    traces::kms_key_name: projects/p-delim/locations/us/keyRings/r/cryptoKeys/k1
    credentials::file: /etc/otelcol/creds.json
    credentials::quota_project: qp-delim
    credentials::universe_domain: example.universe
    endpoint::url: https://bigquerystorage.delim.example:443/
    endpoint::admin_url: https://bigquery.delim.example/bigquery/v2/
    routing::from_resource_attribute: tenant.id
    routing::allowed_destinations:
      - alias: acme
        project: acme-proj
        dataset: acme_ds
        traces_table: acme_spans
`
		s := exporterSettings(t, nil, yamlCfg)
		if got, ok, err := s.TracesTable(); err != nil || !ok || got != "custom_spans" {
			t.Errorf("TracesTable() = (%q, %v, %v), want (custom_spans, true, nil)", got, ok, err)
		}
		if got, ok, err := s.LogsTable(); err != nil || !ok || got != "custom_logs" {
			t.Errorf("LogsTable() = (%q, %v, %v), want (custom_logs, true, nil)", got, ok, err)
		}
		if got, ok, err := s.MetricsTable(); err != nil || !ok || got != "custom_metrics" {
			t.Errorf("MetricsTable() = (%q, %v, %v), want (custom_metrics, true, nil)", got, ok, err)
		}
		if enabled, err := s.QuarantineEnabled(); err != nil || !enabled {
			t.Errorf("QuarantineEnabled() = (%v, %v), want (true, nil)", enabled, err)
		}
		if got, ok, err := s.QuarantineTable(); err != nil || !ok || got != "custom_dlq" {
			t.Errorf("QuarantineTable() = (%q, %v, %v), want (custom_dlq, true, nil)", got, ok, err)
		}
		if got, ok, err := s.LimitsOnOversize(); err != nil || !ok || got != "truncate" {
			t.Errorf("LimitsOnOversize() = (%q, %v, %v), want (truncate, true, nil)", got, ok, err)
		}
		if enabled, err := s.OffloadEnabled(); err != nil || !enabled {
			t.Errorf("OffloadEnabled() = (%v, %v), want (true, nil)", enabled, err)
		}
		if got, ok, err := s.OffloadBucket(); err != nil || !ok || got != "delim-offload-bucket" {
			t.Errorf("OffloadBucket() = (%q, %v, %v), want (delim-offload-bucket, true, nil)", got, ok, err)
		}
		if perms, err := s.AutoCreatePermissions(); err != nil || !slices.Contains(perms, permTablesCreateIndex) {
			t.Errorf("AutoCreatePermissions() = (%v, %v), want %s", perms, err, permTablesCreateIndex)
		}
		if keys, err := s.KMSKeys(allSignals, true); err != nil || len(keys) != 1 || keys[0] != "projects/p-delim/locations/us/keyRings/r/cryptoKeys/k1" {
			t.Errorf("KMSKeys() = (%v, %v)", keys, err)
		}
		if file, sa, err := s.CredentialSource(); err != nil || file != "/etc/otelcol/creds.json" || sa != "" {
			t.Errorf("CredentialSource() = (%q, %q, %v)", file, sa, err)
		}
		if qp, ok, err := s.QuotaProject(); err != nil || !ok || qp != "qp-delim" {
			t.Errorf("QuotaProject() = (%q, %v, %v)", qp, ok, err)
		}
		if ud, ok, err := s.UniverseDomain(); err != nil || !ok || ud != "example.universe" {
			t.Errorf("UniverseDomain() = (%q, %v, %v)", ud, ok, err)
		}
		if rest, err := s.RESTEndpoint(); err != nil || rest != "https://bigquery.delim.example/bigquery/v2/" {
			t.Errorf("RESTEndpoint() = (%q, %v)", rest, err)
		}
		if write, err := s.WriteEndpoint(); err != nil || write != "https://bigquerystorage.delim.example:443" {
			t.Errorf("WriteEndpoint() = (%q, %v)", write, err)
		}
		rt, err := s.Routing()
		if err != nil {
			t.Fatalf("Routing() error = %v", err)
		}
		if rt.FromResourceAttribute != "tenant.id" || len(rt.AllowedDestinations) != 1 || rt.AllowedDestinations[0].TracesTable != "acme_spans" {
			t.Errorf("Routing() = %+v", rt)
		}
		// Verify parity with OTel confmap unmarshaling into bigqueryexporter.Config.
		cfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
		if !ok {
			t.Fatal("default config is not *bigqueryexporter.Config")
		}
		if err := confmap.NewFromStringMap(s.block).Unmarshal(cfg); err != nil {
			t.Fatalf("confmap unmarshal failed: %v", err)
		}
		if cfg.Traces.Table != "custom_spans" || cfg.Limits.OnOversize != "truncate" || cfg.Routing.FromResourceAttribute != "tenant.id" {
			t.Errorf("confmap parity mismatch: %+v", cfg)
		}
	})

	t.Run("top-level and exporter-level delimited keys merge disjoint settings", func(t *testing.T) {
		const yamlCfg = `
exporters::bigquery/prod::dataset: prod_ds
exporters::bigquery/prod::limits::on_oversize: truncate
exporters:
  bigquery/prod:
    project: prod-proj
  bigquery/prod::traces::table: prod_spans
`
		s, err := parseExporterSettings([]byte(yamlCfg), "bigquery/prod", testEnv{}.lookup)
		if err != nil {
			t.Fatalf("parseExporterSettings: %v", err)
		}
		if p, _, err := s.Project(); err != nil || p != "prod-proj" {
			t.Errorf("Project() = (%q, %v), want prod-proj", p, err)
		}
		if d, _, err := s.Dataset(); err != nil || d != "prod_ds" {
			t.Errorf("Dataset() = (%q, %v), want prod_ds", d, err)
		}
		if tbl, _, err := s.TracesTable(); err != nil || tbl != "prod_spans" {
			t.Errorf("TracesTable() = (%q, %v), want prod_spans", tbl, err)
		}
		if lim, _, err := s.LimitsOnOversize(); err != nil || lim != "truncate" {
			t.Errorf("LimitsOnOversize() = (%q, %v), want truncate", lim, err)
		}
	})

	t.Run("slice_of_maps_element_double_colon_expansion", func(t *testing.T) {
		const validYAML = `
exporters:
  bigquery:
    project: p-slice
    dataset: ds_slice
    custom_items:
      - nested::leaf: ok
        deep::a::b: 42
`
		s, err := parseExporterSettings([]byte(validYAML), "bigquery", testEnv{}.lookup)
		if err != nil {
			t.Fatalf("parseExporterSettings(validYAML): %v", err)
		}
		items, ok := s.block["custom_items"].([]any)
		if !ok || len(items) != 1 {
			t.Fatalf("custom_items = %#v, want 1-element slice", s.block["custom_items"])
		}
		elem, ok := items[0].(map[string]any)
		if !ok {
			t.Fatalf("custom_items[0] = %#v, want map[string]any", items[0])
		}
		nested, ok := elem["nested"].(map[string]any)
		if !ok || nested["leaf"] != "ok" {
			t.Fatalf("custom_items[0][nested] = %#v, want map{leaf: ok}", elem["nested"])
		}
		deep, ok := elem["deep"].(map[string]any)
		if !ok {
			t.Fatalf("custom_items[0][deep] = %#v, want map[string]any", elem["deep"])
		}
		deepA, ok := deep["a"].(map[string]any)
		if !ok || deepA["b"] != 42 {
			t.Fatalf("custom_items[0][deep][a] = %#v, want map{b: 42}", deep["a"])
		}

		const conflictYAML = `
exporters:
  bigquery:
    project: p-slice
    dataset: ds_slice
    custom_items:
      - nested: scalar
        nested::leaf: conflict
`
		if _, err := parseExporterSettings([]byte(conflictYAML), "bigquery", testEnv{}.lookup); err == nil ||
			!strings.Contains(err.Error(), "custom_items[0]::nested") {
			t.Fatalf("parseExporterSettings(conflictYAML) err = %v, want conflict naming custom_items[0]::nested", err)
		}
	})

	t.Run("symmetric disjoint parent mappings and :: leaves succeed and match confmap", func(t *testing.T) {
		cases := []struct {
			name       string
			exporterID string
			yamlCfg    string
			wantProj   string
			wantDS     string
			wantLogs   string
			wantExp    int
		}{
			{
				name:       "root_in_exporters_leaf_in_top_delimited",
				exporterID: "bigquery/prod",
				yamlCfg: `
exporters::bigquery/prod::dataset: prod_ds
exporters:
  bigquery/prod:
    project: prod-proj
`,
				wantProj: "prod-proj",
				wantDS:   "prod_ds",
			},
			{
				name:       "root_in_top_delimited_leaf_in_exporters",
				exporterID: "bigquery/prod",
				yamlCfg: `
exporters::bigquery/prod:
  project: prod-proj
exporters:
  bigquery/prod::dataset: prod_ds
`,
				wantProj: "prod-proj",
				wantDS:   "prod_ds",
			},
			{
				name:       "nested_map_in_exporters_leaf_in_top_delimited",
				exporterID: "bigquery",
				yamlCfg: `
exporters:
  bigquery::logs:
    partition_expiration_days: 30
exporters::bigquery::logs::table: custom_logs
`,
				wantLogs: "custom_logs",
				wantExp:  30,
			},
			{
				name:       "nested_map_in_top_delimited_leaf_in_exporters",
				exporterID: "bigquery",
				yamlCfg: `
exporters:
  bigquery::logs::table: custom_logs
exporters::bigquery::logs:
  partition_expiration_days: 30
`,
				wantLogs: "custom_logs",
				wantExp:  30,
			},
			{
				name:       "nested_explicit_logs_map_inside_top_delimited_root_after_exporters_leaf",
				exporterID: "bigquery",
				yamlCfg: `
exporters:
  bigquery::logs::table: custom_logs
exporters::bigquery:
  project: sym-proj
  logs:
    partition_expiration_days: 30
`,
				wantProj: "sym-proj",
				wantLogs: "custom_logs",
				wantExp:  30,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				s, err := parseExporterSettings([]byte(tc.yamlCfg), tc.exporterID, testEnv{}.lookup)
				if err != nil {
					t.Fatalf("parseExporterSettings: %v", err)
				}
				var rawRoot map[string]any
				if err := yaml.Unmarshal([]byte(tc.yamlCfg), &rawRoot); err != nil {
					t.Fatalf("yaml.Unmarshal: %v", err)
				}
				var otelRoot struct {
					Exporters map[string]*bigqueryexporter.Config `mapstructure:"exporters"`
				}
				if err := confmap.NewFromStringMap(rawRoot).Unmarshal(&otelRoot); err != nil {
					t.Fatalf("otel confmap Unmarshal: %v", err)
				}
				otelCfg := otelRoot.Exporters[tc.exporterID]
				if otelCfg == nil {
					t.Fatalf("otel confmap missing exporter %q in %+v", tc.exporterID, otelRoot.Exporters)
				}
				parsedCfg := &bigqueryexporter.Config{}
				if err := confmap.NewFromStringMap(s.block).Unmarshal(parsedCfg); err != nil {
					t.Fatalf("parsed block confmap Unmarshal: %v", err)
				}
				if tc.wantProj != "" {
					if p, _, err := s.Project(); err != nil || p != tc.wantProj || otelCfg.Project != tc.wantProj {
						t.Errorf("project = (%q, %v), otel=%q, want %q", p, err, otelCfg.Project, tc.wantProj)
					}
				}
				if tc.wantDS != "" {
					if d, _, err := s.Dataset(); err != nil || d != tc.wantDS || otelCfg.Dataset != tc.wantDS {
						t.Errorf("dataset = (%q, %v), otel=%q, want %q", d, err, otelCfg.Dataset, tc.wantDS)
					}
				}
				if tc.wantLogs != "" {
					if tbl, _, err := s.LogsTable(); err != nil || tbl != tc.wantLogs || otelCfg.Logs.Table != tc.wantLogs {
						t.Errorf("logs.table = (%q, %v), otel=%q, want %q", tbl, err, otelCfg.Logs.Table, tc.wantLogs)
					}
				}
				if tc.wantExp != 0 {
					if parsedCfg.Logs.PartitionExpirationDays != tc.wantExp || otelCfg.Logs.PartitionExpirationDays != tc.wantExp {
						t.Errorf("logs.partition_expiration_days parsed=%d otel=%d, want %d",
							parsedCfg.Logs.PartitionExpirationDays, otelCfg.Logs.PartitionExpirationDays, tc.wantExp)
					}
				}
			})
		}
	})

	t.Run("sibling :: leaf keys under same parent succeed and match confmap", func(t *testing.T) {
		const yamlCfg = `
exporters::bigquery::project: sibling-proj
exporters::bigquery::dataset: sibling_ds
exporters::bigquery::logs::table: custom_logs
exporters::bigquery::logs::partition_expiration_days: 30
`
		s, err := parseExporterSettings([]byte(yamlCfg), "", testEnv{}.lookup)
		if err != nil {
			t.Fatalf("parseExporterSettings: %v", err)
		}
		if tbl, _, err := s.LogsTable(); err != nil || tbl != "custom_logs" {
			t.Errorf("LogsTable() = (%q, %v), want custom_logs", tbl, err)
		}
		cfg := &bigqueryexporter.Config{}
		if err := confmap.NewFromStringMap(s.block).Unmarshal(cfg); err != nil {
			t.Fatalf("confmap unmarshal failed: %v", err)
		}
		if cfg.Logs.Table != "custom_logs" || cfg.Logs.PartitionExpirationDays != 30 {
			t.Errorf("confmap parity mismatch: logs=%+v", cfg.Logs)
		}
	})

	t.Run("unsupported delimited credentials and endpoint keys fail closed without leaking secrets", func(t *testing.T) {
		const secret = "INLINE_SECRET_MATERIAL_9991"
		cases := []struct {
			name    string
			yaml    string
			check   func(*ExporterSettings) error
			wantErr string
		}{
			{
				name:    "credentials::json",
				yaml:    exporterBlock("credentials::json: '" + secret + "'"),
				check:   func(s *ExporterSettings) error { _, _, err := s.CredentialSource(); return err },
				wantErr: "exporters::bigquery::credentials::json holds inline credentials",
			},
			{
				name:    "credentials::json env ref not expanded",
				yaml:    exporterBlock(`credentials::json: "${env:UNSET_CREDS_SECRET}"`),
				check:   func(s *ExporterSettings) error { _, _, err := s.CredentialSource(); return err },
				wantErr: "exporters::bigquery::credentials::json holds inline credentials",
			},
			{
				name:    "credentials::impersonate_delegates",
				yaml:    exporterBlock("credentials::impersonate_delegates: [" + secret + "]"),
				check:   func(s *ExporterSettings) error { _, _, err := s.CredentialSource(); return err },
				wantErr: "exporters::bigquery::credentials::impersonate_delegates sets a delegation chain",
			},
			{
				name:    "credentials::sts_audience",
				yaml:    exporterBlock("credentials::sts_audience: " + secret),
				check:   func(s *ExporterSettings) error { _, _, err := s.CredentialSource(); return err },
				wantErr: "exporters::bigquery::credentials::sts_audience sets an STS audience",
			},
			{
				name:    "endpoint::without_authentication",
				yaml:    exporterBlock("endpoint::without_authentication: true"),
				check:   func(s *ExporterSettings) error { return s.CheckEndpointAuthenticates() },
				wantErr: "exporters::bigquery::endpoint::without_authentication is set",
			},
			{
				name:    "top-level exporters::bigquery::credentials::json",
				yaml:    "exporters::bigquery::credentials::json: '" + secret + "'\n",
				check:   func(s *ExporterSettings) error { _, _, err := s.CredentialSource(); return err },
				wantErr: "exporters::bigquery::credentials::json holds inline credentials",
			},
			{
				name:    "exporter-level bigquery::endpoint::without_authentication",
				yaml:    "exporters:\n  bigquery::endpoint::without_authentication: true\n",
				check:   func(s *ExporterSettings) error { return s.CheckEndpointAuthenticates() },
				wantErr: "exporters::bigquery::endpoint::without_authentication is set",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				s := exporterSettings(t, testEnv{"UNSET_CREDS_SECRET": secret}, tc.yaml)
				err := tc.check(s)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error %q leaked secret material", err.Error())
				}
			})
		}
	})

	t.Run("yaml aliases are cloned rather than mutated", func(t *testing.T) {
		const yamlCfg = `
x-base: &base
  project: shared-proj
  traces::table: shared_spans
exporters:
  bigquery/a:
    <<: *base
    dataset: ds_a
  bigquery/b:
    <<: *base
    dataset: ds_b
`
		sa, err := parseExporterSettings([]byte(yamlCfg), "bigquery/a", testEnv{}.lookup)
		if err != nil {
			t.Fatalf("bigquery/a: %v", err)
		}
		sb, err := parseExporterSettings([]byte(yamlCfg), "bigquery/b", testEnv{}.lookup)
		if err != nil {
			t.Fatalf("bigquery/b: %v", err)
		}
		if da, _, _ := sa.Dataset(); da != "ds_a" {
			t.Errorf("bigquery/a dataset = %q, want ds_a", da)
		}
		if db, _, _ := sb.Dataset(); db != "ds_b" {
			t.Errorf("bigquery/b dataset = %q, want ds_b", db)
		}
		if ta, _, _ := sa.TracesTable(); ta != "shared_spans" {
			t.Errorf("bigquery/a traces.table = %q, want shared_spans", ta)
		}
		if tb, _, _ := sb.TracesTable(); tb != "shared_spans" {
			t.Errorf("bigquery/b traces.table = %q, want shared_spans", tb)
		}
	})
}

func TestExporterSettingsConfmapDoubleColonFailClosed(t *testing.T) {
	const secret = "COLLISION_SECRET_VALUE_8842"
	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "colliding credentials::json and nested credentials.json",
			yaml: exporterBlock(
				"credentials:",
				"  json: '"+secret+"'",
				"credentials::json: '"+secret+"-2'",
			),
			wantErr: "exporters::bigquery::credentials::json is defined more than once",
		},
		{
			name:    "colliding top-level and exporters map leaf",
			yaml:    "exporters::bigquery::project: " + secret + "\nexporters:\n  bigquery:\n    project: " + secret + "\n",
			wantErr: "exporters::bigquery::project is defined more than once",
		},
		{
			name:    "overlapping top-level :: map and nested exporter logs map",
			yaml:    "exporters::bigquery::logs:\n  partition_expiration_days: 30\n  secret_note: " + secret + "\nexporters:\n  bigquery:\n    logs:\n      table: custom_logs\n",
			wantErr: "exporters::bigquery::logs is defined more than once",
		},
		{
			name:    "overlapping exporter-level :: logs map and top-level exporters::bigquery nested logs map",
			yaml:    "exporters:\n  bigquery::logs:\n    partition_expiration_days: 30\nexporters::bigquery:\n  logs:\n    table: " + secret + "\n",
			wantErr: "exporters::bigquery::logs is defined more than once",
		},
		{
			name:    "duplicate leaf when explicit :: map arrives after :: leaf",
			yaml:    "exporters:\n  bigquery::logs::table: " + secret + "\nexporters::bigquery::logs:\n  table: " + secret + "-2\n",
			wantErr: "exporters::bigquery::logs::table is defined more than once",
		},
		{
			name:    "duplicate leaf when explicit root map arrives after :: leaf",
			yaml:    "exporters:\n  bigquery::dataset: " + secret + "\nexporters::bigquery:\n  dataset: " + secret + "-2\n",
			wantErr: "exporters::bigquery::dataset is defined more than once",
		},
		{
			name:    "null top-level exporter after exporter-level :: leaf",
			yaml:    "exporters:\n  bigquery::project: " + secret + "\nexporters::bigquery: null\n",
			wantErr: "exporters::bigquery is defined as both a mapping and a non-mapping value",
		},
		{
			name:    "null exporter-level exporter before top-level :: leaf",
			yaml:    "exporters:\n  bigquery: null\nexporters::bigquery::project: " + secret + "\n",
			wantErr: "exporters::bigquery is defined as both a mapping and a non-mapping value",
		},
		{
			name:    "overlapping top-level exporters::bigquery map and exporters.bigquery map",
			yaml:    "exporters::bigquery:\n  dataset: " + secret + "\nexporters:\n  bigquery:\n    project: p\n",
			wantErr: "exporters::bigquery is defined more than once",
		},
		{
			name: "overlapping nested :: map inside exporter block",
			yaml: exporterBlock(
				"logs:",
				"  nested:",
				"    table: custom_logs",
				"logs::nested:",
				"  secret_note: "+secret,
			),
			wantErr: "exporters::bigquery::logs::nested is defined more than once",
		},
		{
			name:    "overlapping exporter-level :: map and top-level :: map",
			yaml:    "exporters:\n  bigquery::logs:\n    table: custom_logs\nexporters::bigquery::logs:\n  secret_note: " + secret + "\n",
			wantErr: "exporters::bigquery::logs is defined more than once",
		},
		{
			name: "null vs mapping collision on credentials",
			yaml: exporterBlock(
				"credentials: null",
				"credentials::json: '"+secret+"'",
			),
			wantErr: "exporters::bigquery::credentials is defined as both a mapping and a non-mapping value",
		},
		{
			name: "scalar vs mapping collision on credentials",
			yaml: exporterBlock(
				"credentials: '"+secret+"'",
				"credentials::file: /tmp/a.json",
			),
			wantErr: "exporters::bigquery::credentials is defined as both a mapping and a non-mapping value",
		},
		{
			name:    "null vs mapping collision on top-level exporters",
			yaml:    "exporters: null\nexporters::bigquery::project: p\n",
			wantErr: "exporters is defined as both a mapping and a non-mapping value",
		},
		{
			name:    "leading empty segment",
			yaml:    exporterBlock("::project: " + secret),
			wantErr: "empty :: key segment",
		},
		{
			name:    "trailing empty segment",
			yaml:    exporterBlock("project::: " + secret),
			wantErr: "empty :: key segment",
		},
		{
			name:    "middle empty segment",
			yaml:    exporterBlock("credentials::::json: " + secret),
			wantErr: "empty :: key segment",
		},
		{
			name:    "top-level exporters trailing empty segment",
			yaml:    "exporters::: {}\n",
			wantErr: "empty :: key segment",
		},
		{
			name:    "exporter-level empty segment",
			yaml:    "exporters:\n  \"bigquery::\": {}\n",
			wantErr: "empty :: key segment",
		},
		{
			name:    "flat :: key exceeding maxConfmapDepth",
			yaml:    exporterBlock(strings.Repeat("a::", 65) + "leaf: " + secret),
			wantErr: "exceeds maximum nesting depth",
		},
		{
			name: "nested maps exceeding maxConfmapDepth",
			yaml: func() string {
				var b strings.Builder
				b.WriteString("exporters:\n  bigquery:\n")
				for i := range 66 {
					b.WriteString(strings.Repeat("  ", i+2))
					b.WriteString("k:\n")
				}
				b.WriteString(strings.Repeat("  ", 68))
				b.WriteString("v: " + secret + "\n")
				return b.String()
			}(),
			wantErr: "exceeds maximum nesting depth",
		},
		{
			name: "nested slices exceeding maxConfmapDepth",
			yaml: exporterBlock(
				"deep_seq: " + strings.Repeat("[", 66) + "1" + strings.Repeat("]", 66),
			),
			wantErr: "exceeds maximum nesting depth",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseExporterSettings([]byte(tc.yaml), "", testEnv{}.lookup)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("parseExporterSettings error = %v, want substring %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error %q leaked secret material", err.Error())
			}
		})
	}
}

func TestExporterSettingsRouting(t *testing.T) {
	t.Run("absent routing returns zero value", func(t *testing.T) {
		s := exporterSettings(t, nil, exporterBlock("project: p", "dataset: d"))
		rt, err := s.Routing()
		if err != nil {
			t.Fatalf("Routing() error = %v", err)
		}
		if rt.FromResourceAttribute != "" || len(rt.AllowedDestinations) != 0 {
			t.Errorf("Routing() = %+v, want zero", rt)
		}
	})

	t.Run("valid nested routing with env expansion", func(t *testing.T) {
		const yamlCfg = `
exporters:
  bigquery:
    project: host-proj
    dataset: host_ds
    auto_create:
      tables: true
    routing:
      from_resource_attribute: "${env:ROUTE_ATTR}"
      max_destinations: 32
      idle_ttl: 10m
      allowed_destinations:
        - alias: acme
          project: "${env:ACME_PROJ}"
          dataset: acme_ds
          traces_table: acme_spans
        - project: beta-proj
          dataset: beta_ds
`
		env := testEnv{"ROUTE_ATTR": "tenant.id", "ACME_PROJ": "acme-proj"}
		s := exporterSettings(t, env, yamlCfg)
		rt, err := s.Routing()
		if err != nil {
			t.Fatalf("Routing() error = %v", err)
		}
		if rt.FromResourceAttribute != "tenant.id" || len(rt.AllowedDestinations) != 2 || !rt.AutoCreateTables {
			t.Fatalf("Routing() = %+v", rt)
		}
		if rt.AllowedDestinations[0] != (RoutingDestination{
			Alias: "acme", Project: "acme-proj", Dataset: "acme_ds", TracesTable: "acme_spans",
		}) {
			t.Errorf("dest[0] = %+v", rt.AllowedDestinations[0])
		}
		if rt.AllowedDestinations[1] != (RoutingDestination{
			Project: "beta-proj", Dataset: "beta_ds",
		}) {
			t.Errorf("dest[1] = %+v", rt.AllowedDestinations[1])
		}
	})

	t.Run("invalid routing configurations fail closed", func(t *testing.T) {
		cases := []struct {
			name    string
			yaml    string
			wantErr string
		}{
			{
				name:    "routing not a mapping",
				yaml:    exporterBlock("routing: bad"),
				wantErr: "exporters::bigquery::routing is not a mapping",
			},
			{
				name:    "from_resource_attribute blank spaces",
				yaml:    exporterBlock("routing:", `  from_resource_attribute: "   "`),
				wantErr: "from_resource_attribute must not be blank",
			},
			{
				name:    "from_resource_attribute without allowed_destinations",
				yaml:    exporterBlock("routing:", "  from_resource_attribute: tenant.id"),
				wantErr: "allowed_destinations must not be empty",
			},
			{
				name: "allowed_destinations without from_resource_attribute",
				yaml: exporterBlock(
					"routing:",
					"  allowed_destinations:",
					"    - project: proj-a",
					"      dataset: d",
				),
				wantErr: "allowed_destinations requires",
			},
			{
				name: "wildcard in project",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
					"    - project: 'tenant-*'",
					"      dataset: d",
				),
				wantErr: "must not contain wildcards",
			},
			{
				name: "numeric project number rejected",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
					`    - project: "123456789012"`,
					"      dataset: d",
				),
				wantErr: "is not a valid BigQuery project ID",
			},
			{
				name: "project starting with digit rejected",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
					"    - project: 9tenant-proj",
					"      dataset: d",
				),
				wantErr: "is not a valid BigQuery project ID",
			},
			{
				name: "project shorter than 6 chars rejected",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
					"    - project: short",
					"      dataset: d",
				),
				wantErr: "is not a valid BigQuery project ID",
			},
			{
				name: "dot-prefixed domain project rejected",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
					`    - project: ".example.com:tenant-a"`,
					"      dataset: d",
				),
				wantErr: "is not a valid BigQuery project ID",
			},
			{
				name: "dash-prefixed domain project rejected",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
					`    - project: "-example.com:tenant-a"`,
					"      dataset: d",
				),
				wantErr: "is not a valid BigQuery project ID",
			},
			{
				name: "oversize 129-char domain project rejected",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
					"    - project: "+strings.Repeat("a", 116)+".com:tenant-a",
					"      dataset: d",
				),
				wantErr: "is not a valid BigQuery project ID",
			},
			{
				name: "wildcard in dataset",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
					"    - project: proj-a",
					"      dataset: 'ds_*'",
				),
				wantErr: "must not contain wildcards",
			},
			{
				name: "wildcard in alias",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
					"    - alias: 'team-*'",
					"      project: proj-a",
					"      dataset: d",
				),
				wantErr: "must not contain wildcards",
			},
			{
				name: "duplicate match key",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
					"    - alias: acme",
					"      project: proj-1",
					"      dataset: d1",
					"    - alias: acme",
					"      project: proj-2",
					"      dataset: d2",
				),
				wantErr: "duplicate match key",
			},
			{
				name: "companion_views rejected when routing active",
				yaml: exporterBlock(
					"auto_create::companion_views: true",
					"routing::from_resource_attribute: tenant.id",
					"routing::allowed_destinations:",
					"  - project: proj-1",
					"    dataset: d1",
				),
				wantErr: "auto_create::companion_views is not supported",
			},
			{
				name: "companion_tvfs rejected when routing active",
				yaml: exporterBlock(
					"auto_create::companion_tvfs: true",
					"routing::from_resource_attribute: tenant.id",
					"routing::allowed_destinations:",
					"  - project: proj-1",
					"    dataset: d1",
				),
				wantErr: "auto_create::companion_tvfs is not supported",
			},
			{
				name: "unknown routing key rejected",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attr: tenant.id",
				),
				wantErr: "unknown routing key exporters::bigquery::routing::from_resource_attr",
			},
			{
				name: "unknown routing destination key rejected",
				yaml: exporterBlock(
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
					"    - project: proj-1",
					"      dataset: d1",
					"      trace_table: custom_spans",
				),
				wantErr: "unknown routing destination key exporters::bigquery::routing::allowed_destinations[0]::trace_table",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				s := exporterSettings(t, nil, tc.yaml)
				_, err := s.Routing()
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Routing() error = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
	})
}

func TestExporterSettingsScopedKMSKeys(t *testing.T) {
	const (
		keyDefault = "projects/p/locations/us/keyRings/r/cryptoKeys/def"
		keyTraces  = "projects/p/locations/us/keyRings/r/cryptoKeys/traces"
		keyQuar    = "projects/p/locations/us/keyRings/r/cryptoKeys/quar"
	)

	t.Run("separate signal and quarantine keys without top-level default", func(t *testing.T) {
		s := exporterSettings(t, nil, exporterBlock(
			"traces::kms_key_name: "+keyTraces,
			"quarantine::kms_key_name: "+keyQuar,
		))
		sigKeys, qKeys, err := s.ScopedKMSKeys([]Signal{SignalTraces}, true)
		if err != nil {
			t.Fatalf("ScopedKMSKeys: %v", err)
		}
		if !slices.Equal(sigKeys, []string{keyTraces}) {
			t.Errorf("signalKeys = %v, want [%s]", sigKeys, keyTraces)
		}
		if !slices.Equal(qKeys, []string{keyQuar}) {
			t.Errorf("quarantineKeys = %v, want [%s]", qKeys, keyQuar)
		}
		sigOnly, qDisabled, err := s.ScopedKMSKeys([]Signal{SignalTraces}, false)
		if err != nil {
			t.Fatalf("ScopedKMSKeys(includeQuarantine=false): %v", err)
		}
		if !slices.Equal(sigOnly, []string{keyTraces}) || len(qDisabled) != 0 {
			t.Errorf("includeQuarantine=false got (%v, %v)", sigOnly, qDisabled)
		}
	})

	t.Run("per-signal and quarantine overrides suppress default kms_key_name when auto_create.dataset is false", func(t *testing.T) {
		s := exporterSettings(t, nil, exporterBlock(
			"kms_key_name: "+keyDefault,
			"traces::kms_key_name: "+keyTraces,
			"quarantine::kms_key_name: "+keyQuar,
		))
		sigKeys, qKeys, err := s.ScopedKMSKeys([]Signal{SignalTraces}, true)
		if err != nil {
			t.Fatalf("ScopedKMSKeys: %v", err)
		}
		if !slices.Equal(sigKeys, []string{keyTraces}) {
			t.Errorf("signalKeys = %v, want [%s]", sigKeys, keyTraces)
		}
		if !slices.Equal(qKeys, []string{keyQuar}) {
			t.Errorf("quarantineKeys = %v, want [%s]", qKeys, keyQuar)
		}
	})

	t.Run("unoverridden signal or quarantine inherits default kms_key_name", func(t *testing.T) {
		s := exporterSettings(t, nil, exporterBlock(
			"kms_key_name: "+keyDefault,
			"traces::kms_key_name: "+keyTraces,
		))
		sigKeys, qKeys, err := s.ScopedKMSKeys([]Signal{SignalTraces}, true)
		if err != nil {
			t.Fatalf("ScopedKMSKeys([traces], true): %v", err)
		}
		if !slices.Equal(sigKeys, []string{keyTraces}) {
			t.Errorf("signalKeys([traces]) = %v, want [%s]", sigKeys, keyTraces)
		}
		if !slices.Equal(qKeys, []string{keyDefault}) {
			t.Errorf("quarantineKeys = %v, want [%s]", qKeys, keyDefault)
		}

		sigBoth, qBoth, err := s.ScopedKMSKeys([]Signal{SignalTraces, SignalLogs}, true)
		if err != nil {
			t.Fatalf("ScopedKMSKeys([traces, logs], true): %v", err)
		}
		if !slices.Equal(sigBoth, []string{keyTraces, keyDefault}) {
			t.Errorf("signalKeys([traces, logs]) = %v, want [%s %s]", sigBoth, keyTraces, keyDefault)
		}
		if !slices.Equal(qBoth, []string{keyDefault}) {
			t.Errorf("quarantineKeys([traces, logs]) = %v, want [%s]", qBoth, keyDefault)
		}
	})

	t.Run("auto_create.dataset true retains default kms_key_name even when overridden", func(t *testing.T) {
		s := exporterSettings(t, nil, exporterBlock(
			"auto_create::dataset: true",
			"kms_key_name: "+keyDefault,
			"traces::kms_key_name: "+keyTraces,
			"quarantine::kms_key_name: "+keyQuar,
		))
		sigKeys, qKeys, err := s.ScopedKMSKeys([]Signal{SignalTraces}, true)
		if err != nil {
			t.Fatalf("ScopedKMSKeys: %v", err)
		}
		if !slices.Equal(sigKeys, []string{keyDefault, keyTraces}) {
			t.Errorf("signalKeys = %v, want [%s %s]", sigKeys, keyDefault, keyTraces)
		}
		if !slices.Equal(qKeys, []string{keyDefault, keyQuar}) {
			t.Errorf("quarantineKeys = %v, want [%s %s]", qKeys, keyDefault, keyQuar)
		}
	})

	t.Run("unset default kms_key_name skips reading auto_create.dataset", func(t *testing.T) {
		s := exporterSettings(t, testEnv{}, exporterBlock(
			"auto_create::dataset: ${env:UNSET_AUTO_CREATE_DATASET}",
			"traces::kms_key_name: "+keyTraces,
		))
		sigKeys, qKeys, err := s.ScopedKMSKeys([]Signal{SignalTraces}, false)
		if err != nil {
			t.Fatalf("ScopedKMSKeys: %v", err)
		}
		if !slices.Equal(sigKeys, []string{keyTraces}) || len(qKeys) != 0 {
			t.Errorf("ScopedKMSKeys = (%v, %v), want ([%s], nil)", sigKeys, qKeys, keyTraces)
		}
	})

	t.Run("inherited default kms_key_name skips reading auto_create.dataset", func(t *testing.T) {
		s := exporterSettings(t, testEnv{}, exporterBlock(
			"kms_key_name: "+keyDefault,
			"auto_create::dataset: ${env:UNSET_AUTO_CREATE_DATASET}",
		))
		sigKeys, qKeys, err := s.ScopedKMSKeys([]Signal{SignalLogs}, false)
		if err != nil {
			t.Fatalf("ScopedKMSKeys([logs], false): %v", err)
		}
		if !slices.Equal(sigKeys, []string{keyDefault}) || len(qKeys) != 0 {
			t.Errorf("ScopedKMSKeys([logs], false) = (%v, %v), want ([%s], nil)", sigKeys, qKeys, keyDefault)
		}
		sigWithQ, qWithQ, err := s.ScopedKMSKeys([]Signal{SignalLogs}, true)
		if err != nil {
			t.Fatalf("ScopedKMSKeys([logs], true): %v", err)
		}
		if !slices.Equal(sigWithQ, []string{keyDefault}) || !slices.Equal(qWithQ, []string{keyDefault}) {
			t.Errorf("ScopedKMSKeys([logs], true) = (%v, %v), want ([%s], [%s])", sigWithQ, qWithQ, keyDefault, keyDefault)
		}
		flatKeys, err := s.KMSKeys([]Signal{SignalLogs}, false)
		if err != nil {
			t.Fatalf("KMSKeys([logs], false): %v", err)
		}
		if !slices.Equal(flatKeys, []string{keyDefault}) {
			t.Errorf("KMSKeys([logs], false) = %v, want [%s]", flatKeys, keyDefault)
		}
	})

	t.Run("static KMSKeys skips auto_create.dataset when quarantine inherits default key while ScopedKMSKeys still reads it", func(t *testing.T) {
		s := exporterSettings(t, testEnv{}, exporterBlock(
			"kms_key_name: "+keyDefault,
			"logs::kms_key_name: "+keyTraces,
			"auto_create::dataset: ${env:UNSET_AUTO_CREATE_DATASET}",
		))
		flatKeys, err := s.KMSKeys([]Signal{SignalLogs}, true)
		if err != nil {
			t.Fatalf("KMSKeys([logs], true) should skip auto_create.dataset when default key is already included via quarantine: %v", err)
		}
		if !slices.Equal(flatKeys, []string{keyTraces, keyDefault}) {
			t.Errorf("KMSKeys([logs], true) = %v, want [%s %s]", flatKeys, keyTraces, keyDefault)
		}
		if _, _, err := s.ScopedKMSKeys([]Signal{SignalLogs}, true); err == nil || !strings.Contains(err.Error(), "UNSET_AUTO_CREATE_DATASET") {
			t.Errorf("ScopedKMSKeys([logs], true) error = %v, want fail-closed UNSET_AUTO_CREATE_DATASET error", err)
		}
	})

	t.Run("overridden signal and disabled quarantine still read auto_create.dataset fail-closed", func(t *testing.T) {
		s := exporterSettings(t, testEnv{}, exporterBlock(
			"kms_key_name: "+keyDefault,
			"logs::kms_key_name: "+keyTraces,
			"auto_create::dataset: ${env:UNSET_AUTO_CREATE_DATASET}",
		))
		if _, err := s.KMSKeys([]Signal{SignalLogs}, false); err == nil || !strings.Contains(err.Error(), "UNSET_AUTO_CREATE_DATASET") {
			t.Errorf("KMSKeys([logs], false) error = %v, want fail-closed UNSET_AUTO_CREATE_DATASET error", err)
		}
		if _, _, err := s.ScopedKMSKeys([]Signal{SignalLogs}, false); err == nil || !strings.Contains(err.Error(), "UNSET_AUTO_CREATE_DATASET") {
			t.Errorf("ScopedKMSKeys([logs], false) error = %v, want fail-closed UNSET_AUTO_CREATE_DATASET error", err)
		}
	})

	t.Run("malformed whitespace and comma kms_key_name scalars fail closed without echoing value", func(t *testing.T) {
		const secretVal = "SUPER_SECRET_KMS_SCALAR_9942"
		cases := []struct {
			name        string
			lines       []string
			signals     []Signal
			quarantine  bool
			wantKeyPath string
		}{
			{
				name:        "whitespace default kms_key_name",
				lines:       []string{`kms_key_name: "   "`},
				signals:     []Signal{SignalTraces},
				quarantine:  false,
				wantKeyPath: "exporters::bigquery::kms_key_name",
			},
			{
				name:        "comma-separated default kms_key_name",
				lines:       []string{"kms_key_name: " + keyDefault + "," + keyTraces},
				signals:     []Signal{SignalTraces},
				quarantine:  false,
				wantKeyPath: "exporters::bigquery::kms_key_name",
			},
			{
				name:        "comma suffix in single kms_key_name",
				lines:       []string{"kms_key_name: " + keyDefault + "," + secretVal},
				signals:     []Signal{SignalTraces},
				quarantine:  false,
				wantKeyPath: "exporters::bigquery::kms_key_name",
			},
			{
				name:        "malformed default kms_key_name rejected even when overridden",
				lines:       []string{"kms_key_name: " + secretVal, "traces::kms_key_name: " + keyTraces, "quarantine::kms_key_name: " + keyQuar},
				signals:     []Signal{SignalTraces},
				quarantine:  true,
				wantKeyPath: "exporters::bigquery::kms_key_name",
			},
			{
				name:        "whitespace signal kms_key_name",
				lines:       []string{`traces::kms_key_name: "   "`, "logs::kms_key_name: " + keyDefault},
				signals:     []Signal{SignalTraces, SignalLogs},
				quarantine:  false,
				wantKeyPath: "exporters::bigquery::traces::kms_key_name",
			},
			{
				name:        "malformed quarantine kms_key_name",
				lines:       []string{"quarantine::kms_key_name: " + secretVal},
				signals:     []Signal{SignalTraces},
				quarantine:  true,
				wantKeyPath: "exporters::bigquery::quarantine::kms_key_name",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				s := exporterSettings(t, nil, exporterBlock(tc.lines...))
				_, _, err := s.ScopedKMSKeys(tc.signals, tc.quarantine)
				if err == nil {
					t.Fatalf("ScopedKMSKeys succeeded for %s, want error", tc.name)
				}
				if !strings.Contains(err.Error(), tc.wantKeyPath) {
					t.Errorf("error = %q, want key path %q", err.Error(), tc.wantKeyPath)
				}
				if strings.Contains(err.Error(), secretVal) {
					t.Errorf("error leaked raw YAML value %q: %v", secretVal, err)
				}
			})
		}
	})
}

func TestExporterSettingsHasRouting(t *testing.T) {
	var nilSettings *ExporterSettings
	if nilSettings.HasRouting() {
		t.Error("nil ExporterSettings.HasRouting() = true, want false")
	}

	cases := []struct {
		name  string
		lines []string
		want  bool
	}{
		{
			name:  "absent routing block",
			lines: []string{"project: host-proj", "dataset: host_ds"},
			want:  false,
		},
		{
			name:  "null routing block",
			lines: []string{"project: host-proj", "dataset: host_ds", "routing: null"},
			want:  false,
		},
		{
			name:  "empty routing mapping",
			lines: []string{"project: host-proj", "dataset: host_ds", "routing: {}"},
			want:  false,
		},
		{
			name: "empty allowed_destinations list only",
			lines: []string{
				"project: host-proj",
				"dataset: host_ds",
				"routing:",
				"  allowed_destinations: []",
			},
			want: false,
		},
		{
			name: "whitespace-only from_resource_attribute",
			lines: []string{
				"project: host-proj",
				"dataset: host_ds",
				"routing:",
				"  from_resource_attribute: \"   \"",
			},
			want: false,
		},
		{
			name: "from_resource_attribute alone",
			lines: []string{
				"project: host-proj",
				"dataset: host_ds",
				"routing:",
				"  from_resource_attribute: tenant.id",
			},
			want: true,
		},
		{
			name: "unset env placeholder in from_resource_attribute does not expand",
			lines: []string{
				"project: host-proj",
				"dataset: host_ds",
				"routing:",
				"  from_resource_attribute: ${env:UNSET_ROUTING_ATTR}",
			},
			want: true,
		},
		{
			name: "non-empty allowed_destinations without from_resource_attribute",
			lines: []string{
				"project: host-proj",
				"dataset: host_ds",
				"routing:",
				"  allowed_destinations:",
				"    - project: tenant-a",
				"      dataset: ds_a",
			},
			want: true,
		},
		{
			name: "non-mapping routing value",
			lines: []string{
				"project: host-proj",
				"dataset: host_ds",
				"routing: invalid-scalar",
			},
			want: true,
		},
		{
			name: "confmap double-colon routing key",
			lines: []string{
				"project: host-proj",
				"dataset: host_ds",
				"routing::from_resource_attribute: tenant.id",
			},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := exporterSettings(t, nil, exporterBlock(tc.lines...))
			if got := s.HasRouting(); got != tc.want {
				t.Errorf("HasRouting() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestExporterSettingsRoutingMaxDestinationsAndIdleTTL(t *testing.T) {
	baseRouted := []string{
		"project: host-proj",
		"dataset: host_ds",
		"routing:",
		"  from_resource_attribute: tenant.id",
		"  allowed_destinations:",
		"    - project: tenant-a",
		"      dataset: ds_a",
	}

	validCases := []struct {
		name  string
		lines []string
	}{
		{
			name:  "valid max_destinations and idle_ttl",
			lines: append(slices.Clone(baseRouted), "  max_destinations: 64", "  idle_ttl: 15m"),
		},
		{
			name:  "max_destinations at upper bound 1024",
			lines: append(slices.Clone(baseRouted), "  max_destinations: 1024", "  idle_ttl: 1s"),
		},
		{
			name:  "unset env placeholders skipped cleanly",
			lines: append(slices.Clone(baseRouted), "  max_destinations: ${env:UNSET_MAX_DESTS}", "  idle_ttl: ${env:UNSET_IDLE_TTL}"),
		},
		{
			name: "zero values allowed when routing is inactive",
			lines: []string{
				"project: host-proj",
				"dataset: host_ds",
				"routing:",
				"  max_destinations: 0",
				"  idle_ttl: 0s",
			},
		},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			s := exporterSettings(t, nil, exporterBlock(tc.lines...))
			if _, err := s.Routing(); err != nil {
				t.Fatalf("Routing() unexpected error = %v", err)
			}
		})
	}

	invalidCases := []struct {
		name      string
		lines     []string
		wantErr   string
		forbidVal string
	}{
		{
			name:    "negative max_destinations",
			lines:   append(slices.Clone(baseRouted), "  max_destinations: -1"),
			wantErr: "must not be negative",
		},
		{
			name:      "max_destinations exceeds 1024",
			lines:     append(slices.Clone(baseRouted), "  max_destinations: 1025"),
			wantErr:   "must not exceed 1024",
			forbidVal: "1025",
		},
		{
			name:    "zero max_destinations when from_resource_attribute set",
			lines:   append(slices.Clone(baseRouted), "  max_destinations: 0"),
			wantErr: "must be positive",
		},
		{
			name:    "string max_destinations rejected",
			lines:   append(slices.Clone(baseRouted), `  max_destinations: "64"`),
			wantErr: "must be an integer",
		},
		{
			name:    "negative idle_ttl",
			lines:   append(slices.Clone(baseRouted), "  idle_ttl: -5s"),
			wantErr: "must not be negative",
		},
		{
			name:    "zero idle_ttl when from_resource_attribute set",
			lines:   append(slices.Clone(baseRouted), "  idle_ttl: 0s"),
			wantErr: "must be positive",
		},
		{
			name:      "invalid idle_ttl duration string does not echo raw value",
			lines:     append(slices.Clone(baseRouted), "  idle_ttl: SUPER_SECRET_TOKEN_XYZ"),
			wantErr:   "is not a valid duration",
			forbidVal: "SUPER_SECRET_TOKEN_XYZ",
		},
		{
			name:    "boolean idle_ttl rejected",
			lines:   append(slices.Clone(baseRouted), "  idle_ttl: true"),
			wantErr: "must be a duration",
		},
		{
			name: "negative max_destinations rejected even when routing inactive",
			lines: []string{
				"project: host-proj",
				"dataset: host_ds",
				"routing:",
				"  max_destinations: -2",
			},
			wantErr: "must not be negative",
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			s := exporterSettings(t, nil, exporterBlock(tc.lines...))
			_, err := s.Routing()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Routing() error = %v, want substring %q", err, tc.wantErr)
			}
			if tc.forbidVal != "" && strings.Contains(err.Error(), tc.forbidVal) {
				t.Fatalf("Routing() error %q leaked raw config value %q", err.Error(), tc.forbidVal)
			}
		})
	}
}
