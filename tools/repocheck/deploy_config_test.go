// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"text/template"
	"text/template/parse"
	"time"

	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/config/configstorage"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func exporterConfigKeys() []string {
	rt := reflect.TypeFor[bigqueryexporter.Config]()
	pkgPath := rt.PkgPath()
	var keys []string
	var walk func(rt reflect.Type, prefix string)
	walk = func(rt reflect.Type, prefix string) {
		for i := range rt.NumField() {
			field := rt.Field(i)
			name, opts, _ := strings.Cut(field.Tag.Get("mapstructure"), ",")
			if name == "-" {
				continue
			}
			if slices.Contains(strings.Split(opts, ","), "squash") {
				walk(field.Type, prefix)
				continue
			}
			if name == "" {
				continue
			}
			path := prefix + name
			if field.Type.Kind() == reflect.Struct && field.Type.PkgPath() == pkgPath {
				walk(field.Type, path+".")
				continue
			}
			keys = append(keys, path)
		}
	}
	walk(rt, "")
	sort.Strings(keys)
	return keys
}

func presentExporterKeys(section map[string]any, options map[string]bool, prefix string) []string {
	var present []string
	for key, value := range section {
		path := prefix + key
		if options[path] {
			present = append(present, path)
			continue
		}
		if nested, ok := value.(map[string]any); ok {
			present = append(present, presentExporterKeys(nested, options, path+".")...)
		}
	}
	sort.Strings(present)
	return present
}

func exporterKeySet() map[string]bool {
	set := map[string]bool{}
	for _, key := range exporterConfigKeys() {
		set[key] = true
	}
	return set
}

func configureFakeLogsEndpoint(cfg *bigqueryexporter.Config, srv *bqfake.Server) {
	cfg.AutoCreate = bigqueryexporter.AutoCreateConfig{}
	cfg.Endpoint = bigqueryexporter.EndpointConfig{
		URL:                   srv.Addr(),
		Insecure:              true,
		WithoutAuthentication: true,
	}
}

func configInventorySinceByKey(t *testing.T) map[string]string {
	t.Helper()
	raw := docsNormalizeEOL(testsupport.ReadRepoText(t, "docs/config-inventory.md"))
	out := map[string]string{}
	inSection, inTable, headerSep := false, false, false
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "## Keys":
			inSection = true
			continue
		case !inSection:
			continue
		case strings.HasPrefix(trimmed, "## "):
			return out
		case !strings.HasPrefix(trimmed, "|"):
			if inTable {
				return out
			}
			continue
		}
		inTable = true
		cells := strings.Split(strings.Trim(trimmed, "|"), "|")
		for i := range cells {
			cells[i] = strings.Trim(strings.TrimSpace(cells[i]), "`")
		}
		if !headerSep {
			if strings.HasPrefix(cells[0], "---") {
				headerSep = true
			}
			continue
		}
		if len(cells) >= 4 {
			out[cells[0]] = cells[3]
		}
	}
	return out
}

// deployEnvironment holds the values the deploy templates read from the
// environment (the example config, Compose, Cloud Run and the Helm ConfigMap
// all take the destination from BQ_PROJECT, BQ_DATASET and BQ_LOCATION).
var deployEnvironment = strings.NewReplacer(
	"${env:BQ_PROJECT}", "my-project",
	"${env:BQ_DATASET}", "otel",
	"${env:BQ_LOCATION}", "US",
)

// expandDeployEnv resolves the environment references a template contains and
// fails when it contains one this test does not provide.
func expandDeployEnv(t *testing.T, name, text string) string {
	t.Helper()
	out := deployEnvironment.Replace(text)
	if i := strings.Index(out, "${"); i >= 0 {
		t.Fatalf("%s references an unexpected placeholder near %q", name, out[i:min(len(out), i+40)])
	}
	return out
}

// exampleCollectorConfig returns the bundled example Collector configuration
// with its environment references resolved.
func exampleCollectorConfig(t *testing.T) map[string]any {
	t.Helper()
	const path = "example/otel-collector-config.yml"
	return testsupport.ParseYAMLMap(t, path, expandDeployEnv(t, path, testsupport.ReadRepoText(t, path)))
}

// exporterBlock returns the exporters::<id> section of a Collector
// configuration.
func exporterBlock(t *testing.T, conf *confmap.Conf, id string) map[string]any {
	t.Helper()
	sub, err := conf.Sub("exporters::" + id)
	if err != nil {
		t.Fatalf("reading exporters::%s: %v", id, err)
	}
	block := sub.ToStringMap()
	if len(block) == 0 {
		t.Fatalf("the configuration has no exporters::%s section", id)
	}
	return block
}

// decodeExporterConfig decodes an exporter section onto the factory defaults
// the way the Collector does, where an unknown or mistyped key is an error, and
// then runs both cfg.Validate and confmap.Validate (which recursively validates
// sending_queue, sending_queue.batch, retry_on_failure, and timeout). It is the
// check that a collector started with the configuration would accept it.
func decodeExporterConfig(t *testing.T, name string, section map[string]any) *bigqueryexporter.Config {
	t.Helper()
	cfg := bigqueryexporter.CreateDefaultConfig().(*bigqueryexporter.Config)
	if err := confmap.NewFromStringMap(section).Unmarshal(cfg); err != nil {
		t.Fatalf("%s: the bigquery exporter section does not decode: %v", name, err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("%s: the bigquery exporter configuration is invalid: %v", name, err)
	}
	if err := confmap.Validate(cfg); err != nil {
		t.Fatalf("%s: the collector exporter configuration is invalid: %v", name, err)
	}
	return cfg
}

// applyCollectorYAML merges one `--config=yaml:<document>` argument over conf.
// Keys may be written as `a::b::c`, which the Collector expands to nested maps.
func applyCollectorYAML(t *testing.T, conf *confmap.Conf, document string) {
	t.Helper()
	var overlay map[string]any
	if err := yaml.Unmarshal([]byte(document), &overlay); err != nil {
		t.Fatalf("overlay %q is not valid YAML: %v", document, err)
	}
	if err := conf.Merge(confmap.NewFromStringMap(overlay)); err != nil {
		t.Fatalf("merging overlay %q: %v", document, err)
	}
}

// applyCollectorSet merges one `--set=a.b.c=value` argument over conf. The
// Collector turns it into the `yaml:` document `a::b::c: value`, so the value
// is parsed as YAML and replaces whatever the configuration had.
func applyCollectorSet(t *testing.T, conf *confmap.Conf, arg string) {
	t.Helper()
	spec, ok := strings.CutPrefix(arg, "--set=")
	if !ok {
		t.Fatalf("%q is not a --set argument", arg)
	}
	key, value, ok := strings.Cut(spec, "=")
	if !ok {
		t.Fatalf("--set argument %q has no value", arg)
	}
	applyCollectorYAML(t, conf, strings.ReplaceAll(key, ".", "::")+": "+value)
}

func TestExampleCollectorConfigDecodesAndWiresEverySignal(t *testing.T) {
	doc := exampleCollectorConfig(t)
	exporters, _ := doc["exporters"].(map[string]any)
	var bigquery []string
	for id := range exporters {
		if id == "bigquery" || strings.HasPrefix(id, "bigquery/") {
			bigquery = append(bigquery, id)
		}
	}
	if !slices.Equal(bigquery, []string{"bigquery"}) {
		t.Fatalf("the example configures the bigquery exporters %v, want exactly bigquery", bigquery)
	}
	cfg := decodeExporterConfig(t, "example config", exporters["bigquery"].(map[string]any))

	// auto_create is what the image does by default, and the views and indexes
	// stay opt-in, so a Cloud Run service that turns table creation off does
	// not inherit an option that requires it.
	if !cfg.AutoCreate.Dataset || !cfg.AutoCreate.Tables {
		t.Errorf("example auto_create = %+v, want dataset and tables creation on", cfg.AutoCreate)
	}
	if cfg.AutoCreate.CompanionViews || cfg.AutoCreate.SearchIndexes {
		t.Errorf("example auto_create = %+v, want companion_views and search_indexes off (documented as opt-in)", cfg.AutoCreate)
	}
	for _, signal := range []string{"traces", "logs", "metrics"} {
		pipeline := testsupport.YAMLPath(doc, "service", "pipelines", signal)
		if pipeline == nil {
			t.Errorf("the example has no %s pipeline", signal)
			continue
		}
		if got := testsupport.YAMLPath(pipeline, "exporters"); !reflect.DeepEqual(got, []any{"bigquery"}) {
			t.Errorf("%s pipeline exporters = %v, want [bigquery]", signal, got)
		}
		if got := testsupport.YAMLPath(pipeline, "receivers"); !reflect.DeepEqual(got, []any{"otlp"}) {
			t.Errorf("%s pipeline receivers = %v, want [otlp]", signal, got)
		}
	}
	if cfg.Metrics.Table != "otel_metrics" || cfg.Traces.Table != "otel_spans" || cfg.Logs.Table != "otel_logs" {
		t.Errorf("example tables = %q, %q, %q", cfg.Traces.Table, cfg.Logs.Table, cfg.Metrics.Table)
	}
}

func TestHighVolumeLogsExampleConfigDecodesAndWiresTrimmingProcessors(t *testing.T) {
	const path = "example/otel-collector-high-volume-logs.yaml"
	doc := testsupport.ParseYAMLMap(t, path, expandDeployEnv(t, path, testsupport.ReadRepoText(t, path)))
	exporters, _ := doc["exporters"].(map[string]any)
	section, ok := exporters["bigquery"].(map[string]any)
	if !ok {
		t.Fatalf("%s has no exporters::bigquery mapping", path)
	}
	cfg := decodeExporterConfig(t, path, section)
	if cfg.Logs.Table != "otel_logs" {
		t.Errorf("%s logs.table = %q, want otel_logs", path, cfg.Logs.Table)
	}
	if cfg.Write.StreamPoolSize != 8 {
		t.Errorf("%s write.stream_pool_size = %d, want 8", path, cfg.Write.StreamPoolSize)
	}
	if !cfg.Write.Backpressure.Enabled {
		t.Errorf("%s write.backpressure.enabled = false, want true", path)
	}
	pipeline := testsupport.YAMLPath(doc, "service", "pipelines", "logs")
	if pipeline == nil {
		t.Fatalf("%s has no service.pipelines.logs", path)
	}
	wantProcessors := []any{
		"memory_limiter",
		"resource/trim_access_logs",
		"attributes/trim_access_logs",
		"transform/trim_access_logs",
		"batch",
	}
	if got := testsupport.YAMLPath(pipeline, "processors"); !reflect.DeepEqual(got, wantProcessors) {
		t.Errorf("%s logs processors = %v, want %v", path, got, wantProcessors)
	}
	if got := testsupport.YAMLPath(pipeline, "exporters"); !reflect.DeepEqual(got, []any{"bigquery"}) {
		t.Errorf("%s logs exporters = %v, want [bigquery]", path, got)
	}
}

// The Compose smoke test starts the example with the loopback endpoint and
// auto_create overlays layered on by `--config=yaml:` arguments.
func TestComposeSmokeOverlayDecodesAndValidates(t *testing.T) {
	var compose struct {
		Services map[string]struct {
			Command []string `yaml:"command"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, ".github/compose-smoke.yml")), &compose); err != nil {
		t.Fatal(err)
	}
	command := compose.Services["otelcollector"].Command
	if !slices.Contains(command, "--config=/etc/otel/config.yml") {
		t.Fatalf("compose-smoke command = %v, want the bundled config first", command)
	}
	conf := confmap.NewFromStringMap(exampleCollectorConfig(t))
	overlays := 0
	for _, arg := range command {
		if document, ok := strings.CutPrefix(arg, "--config=yaml:"); ok {
			applyCollectorYAML(t, conf, document)
			overlays++
		}
	}
	if overlays == 0 {
		t.Fatalf("compose-smoke command = %v, want yaml: overlays", command)
	}
	cfg := decodeExporterConfig(t, "example config with the compose-smoke overlays", exporterBlock(t, conf, "bigquery"))
	if !cfg.Endpoint.Insecure || !cfg.Endpoint.WithoutAuthentication || cfg.Endpoint.URL == "" {
		t.Errorf("compose-smoke endpoint = %+v, want an insecure unauthenticated loopback endpoint", cfg.Endpoint)
	}
	if cfg.AutoCreate != (bigqueryexporter.AutoCreateConfig{}) {
		t.Errorf("compose-smoke auto_create = %+v, want everything off", cfg.AutoCreate)
	}
}

func cloudRunArgs(t *testing.T) []string {
	t.Helper()
	var svc struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Args []string `yaml:"args"`
					} `yaml:"containers"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, "deploy/cloudrun/service.yaml")), &svc); err != nil {
		t.Fatal(err)
	}
	containers := svc.Spec.Template.Spec.Containers
	if len(containers) != 1 {
		t.Fatalf("Cloud Run service has %d containers, want 1", len(containers))
	}
	return containers[0].Args
}

// The Cloud Run container starts the bundled config and turns off whatever
// would create resources, because the service account may only append rows.
// Every --set merges over the bundled config, so the bundled options that
// depend on the ones turned off must not leave the result invalid.
func TestCloudRunTemplateValid(t *testing.T) {
	args := cloudRunArgs(t)
	if !slices.Contains(args, "--config=/etc/otel/config.yml") {
		t.Fatalf("Cloud Run args = %v, want --config=/etc/otel/config.yml", args)
	}
	conf := confmap.NewFromStringMap(exampleCollectorConfig(t))
	for _, arg := range args {
		if strings.HasPrefix(arg, "--set=") {
			applyCollectorSet(t, conf, arg)
		}
	}
	cfg := decodeExporterConfig(t, "bundled config with the Cloud Run args", exporterBlock(t, conf, "bigquery"))
	if cfg.AutoCreate != (bigqueryexporter.AutoCreateConfig{}) {
		t.Errorf("Cloud Run auto_create = %+v, want every option off: the service account only appends rows", cfg.AutoCreate)
	}
}

// The header of the manifest lists --set overrides to add for the enterprise
// options. Applied together on top of the live args they must give a valid
// configuration, so an option cannot be documented that the manifest's own
// auto_create settings forbid.
func TestCloudRunDocumentedOverridesValidate(t *testing.T) {
	var documented []string
	for _, line := range strings.Split(testsupport.ReadRepoText(t, "deploy/cloudrun/service.yaml"), "\n") {
		comment, ok := strings.CutPrefix(strings.TrimSpace(line), "#")
		if !ok {
			continue
		}
		if arg := strings.TrimSpace(comment); strings.HasPrefix(arg, "--set=") {
			documented = append(documented, strings.TrimSpace(strings.TrimSuffix(arg, `\`)))
		}
	}
	if len(documented) == 0 {
		t.Fatal("deploy/cloudrun/service.yaml documents no --set overrides in its header")
	}
	conf := confmap.NewFromStringMap(exampleCollectorConfig(t))
	for _, arg := range append(cloudRunArgs(t), documented...) {
		if strings.HasPrefix(arg, "--set=") {
			applyCollectorSet(t, conf, arg)
		}
	}
	cfg := decodeExporterConfig(t, "bundled config with the Cloud Run args and every documented override", exporterBlock(t, conf, "bigquery"))
	if !cfg.Offload.Enabled || cfg.Offload.Bucket == "" || !cfg.Quarantine.Enabled || !cfg.Redaction.Enabled || cfg.KMSKeyName == "" {
		t.Errorf("the documented overrides did not enable offload, quarantine, redaction and CMEK: %+v", cfg)
	}
}

// helmFuncs are the template functions the chart's ConfigMap uses, with the
// semantics Helm gives them (toYaml from sigs.k8s.io/yaml, nindent and quote
// from sprig).
var helmFuncs = template.FuncMap{
	"toYaml": func(v any) (string, error) {
		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(v); err != nil {
			return "", err
		}
		if err := enc.Close(); err != nil {
			return "", err
		}
		return strings.TrimSuffix(buf.String(), "\n"), nil
	},
	"nindent": func(spaces int, text string) string {
		pad := strings.Repeat(" ", spaces)
		return "\n" + pad + strings.ReplaceAll(text, "\n", "\n"+pad)
	},
	"quote": func(v any) string {
		if v == nil {
			return ""
		}
		return fmt.Sprintf("%q", fmt.Sprint(v))
	},
	"hasKey": func(m map[string]any, key string) bool {
		_, ok := m[key]
		return ok
	},
	"kindIs": func(target string, v any) bool {
		if v == nil {
			return target == "invalid"
		}
		return reflect.ValueOf(v).Kind().String() == target
	},
	"fail": func(msg string) (string, error) {
		return "", errors.New(msg)
	},
	"int": helmToInt,
	// Matches Masterminds/sprig v3 add/sub returning int64.
	"add": func(vals ...any) int64 {
		var sum int64
		for _, v := range vals {
			sum += int64(helmToInt(v))
		}
		return sum
	},
	"sub": func(a, b any) int64 {
		return int64(helmToInt(a)) - int64(helmToInt(b))
	},
	"contains": func(substr, str string) bool {
		return strings.Contains(str, substr)
	},
	"lower":      strings.ToLower,
	"upper":      strings.ToUpper,
	"trim":       strings.TrimSpace,
	"regexMatch": regexp.MatchString,
	"regexReplaceAll": func(pattern, s, repl string) (string, error) {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return "", err
		}
		return re.ReplaceAllString(s, repl), nil
	},
	// Matches Masterminds/sprig v3 substring(start, end, s).
	"substr": func(start, end int, s string) string {
		if start < 0 {
			start = 0
		}
		if end < 0 || end > len(s) {
			end = len(s)
		}
		if start >= len(s) || start >= end {
			return ""
		}
		return s[start:end]
	},
	// Matches Masterminds/sprig v3 slice(list, indices...), which accepts only
	// slices/arrays (NOT strings, unlike Go text/template's builtin slice).
	"slice": func(list any, indices ...any) ([]any, error) {
		if list == nil {
			return nil, errors.New("cannot slice nil")
		}
		v := reflect.ValueOf(list)
		if v.Kind() != reflect.Slice && v.Kind() != reflect.Array {
			return nil, fmt.Errorf("cannot slice type %T", list)
		}
		l := v.Len()
		start, end := 0, l
		if len(indices) > 0 {
			start = helmToInt(indices[0])
		}
		if len(indices) > 1 {
			end = helmToInt(indices[1])
		}
		if start < 0 || end < start || end > l {
			return nil, fmt.Errorf("slice bounds out of range [%d:%d] with length %d", start, end, l)
		}
		out := make([]any, end-start)
		for i := start; i < end; i++ {
			out[i-start] = v.Index(i).Interface()
		}
		return out, nil
	},
	"dict": func(kv ...any) map[string]any {
		m := make(map[string]any, len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			m[fmt.Sprint(kv[i])] = kv[i+1]
		}
		return m
	},
	// Helm v3.4.1, the oldest release CI renders the chart with, is built
	// with Go 1.14, whose text/template evaluates every argument of and and
	// or before calling them; Go 1.18 made the builtins stop at the first
	// deciding argument. These replacements keep the older semantics, so a
	// nil guard that only holds because and short-circuits fails here as it
	// does on Helm v3.4.1.
	"and": func(arg0 any, args ...any) any {
		for _, arg := range args {
			if !helmTruth(arg0) {
				break
			}
			arg0 = arg
		}
		return arg0
	},
	"or": func(arg0 any, args ...any) any {
		for _, arg := range args {
			if helmTruth(arg0) {
				break
			}
			arg0 = arg
		}
		return arg0
	},
}

// helmToInt matches Sprig's base-0 int conversion used by Helm templates.
func helmToInt(v any) int {
	switch x := v.(type) {
	case nil:
		return 0
	case int:
		return x
	case int64:
		return int(x)
	case uint64:
		return int(x)
	case float64:
		return int(x)
	case bool:
		if x {
			return 1
		}
		return 0
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(x), 0, 64); err == nil {
			return int(n)
		}
		return 0
	default:
		n, _ := strconv.Atoi(fmt.Sprint(v))
		return n
	}
}

// helmTruth is text/template's truth: false, 0, nil, and empty values are
// false.
func helmTruth(v any) bool {
	truth, _ := template.IsTrue(v)
	return truth
}

const helmChartDir = "deploy/helm/bigquery-otel-collector"

// helmValues returns the chart's values.yaml merged with overrides. Helm reads
// values files through JSON, so every number there is a float64, while --set
// produces int64 and strings; overrides use those types.
func helmValues(t *testing.T, overrides map[string]any) map[string]any {
	t.Helper()
	values := testsupport.ParseYAMLMap(t, helmChartDir+"/values.yaml", testsupport.ReadRepoText(t, helmChartDir+"/values.yaml"))
	var floats func(v any) any
	floats = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				x[k] = floats(e)
			}
		case []any:
			for i, e := range x {
				x[i] = floats(e)
			}
		case int:
			return float64(x)
		}
		return v
	}
	floats(values)
	var merge func(dst, src map[string]any)
	merge = func(dst, src map[string]any) {
		for k, v := range src {
			if sub, ok := v.(map[string]any); ok {
				if existing, ok := dst[k].(map[string]any); ok {
					merge(existing, sub)
					continue
				}
			}
			dst[k] = v
		}
	}
	merge(values, overrides)
	return values
}

type helmLookupFunc func(apiVersion, kind, namespace, name string) map[string]any

// renderHelmTemplateWithValuesErr renders any named template under
// deploy/helm/bigquery-otel-collector/templates/ with a complete Values map,
// returning any template execution error (such as Helm `fail` guards).
func renderHelmTemplateWithValuesErr(t *testing.T, templateName string, values map[string]any) (string, error) {
	t.Helper()
	return renderHelmTemplateWithLookupErr(t, templateName, values, nil)
}

// renderHelmTemplateWithLookupErr renders a named Helm template alongside
// templates/_helpers.tpl with an optional `lookup` stub so tests can simulate
// live `helm upgrade` cluster state alongside offline `helm template` renders.
func renderHelmTemplateWithLookupErr(t *testing.T, templateName string, values map[string]any, lookupFn helmLookupFunc) (string, error) {
	t.Helper()
	return renderHelmTemplateWithReleaseAndLookupErr(t, "bq-otel", templateName, values, lookupFn)
}

func renderHelmTemplateWithReleaseAndLookupErr(t *testing.T, releaseName, templateName string, values map[string]any, lookupFn helmLookupFunc) (string, error) {
	t.Helper()
	funcMap := template.FuncMap{}
	for k, v := range helmFuncs {
		funcMap[k] = v
	}
	funcMap["default"] = func(def, val any) any {
		if val == nil || val == "" || val == false || val == 0 || val == int64(0) || val == float64(0) {
			return def
		}
		if m, ok := val.(map[string]any); ok && len(m) == 0 {
			return def
		}
		return val
	}
	funcMap["lookup"] = func(apiVersion, kind, namespace, name string) map[string]any {
		if lookupFn != nil {
			if res := lookupFn(apiVersion, kind, namespace, name); res != nil {
				return res
			}
		}
		return map[string]any{}
	}
	var tmpl *template.Template
	funcMap["include"] = func(name string, data any) (string, error) {
		if name == "bigquery-otel-collector.serviceAccountName" {
			return releaseName + "-sa", nil
		}
		if tmpl != nil && tmpl.Lookup(name) != nil {
			var buf bytes.Buffer
			if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
				return "", err
			}
			return buf.String(), nil
		}
		return "", nil
	}
	funcMap["sha256sum"] = func(s string) string {
		return fmt.Sprintf("sha256-%d", len(s))
	}
	tmpl = template.New("_root").Option("missingkey=zero").Funcs(funcMap)
	if _, err := tmpl.New("_helpers.tpl").Parse(testsupport.ReadRepoText(t, helmChartDir+"/templates/_helpers.tpl")); err != nil {
		return "", fmt.Errorf("parsing the chart's _helpers.tpl template: %w", err)
	}
	if _, err := tmpl.New(templateName).Parse(testsupport.ReadRepoText(t, helmChartDir+"/templates/"+templateName)); err != nil {
		return "", fmt.Errorf("parsing the chart's %s template: %w", templateName, err)
	}
	var out bytes.Buffer
	data := map[string]any{
		"Release":  map[string]any{"Name": releaseName, "Namespace": "observability"},
		"Chart":    map[string]any{"AppVersion": "0.2.0"},
		"Template": map[string]any{"BasePath": helmChartDir + "/templates"},
		"Values":   values,
	}
	if err := tmpl.ExecuteTemplate(&out, templateName, data); err != nil {
		return "", err
	}
	return out.String(), nil
}

// renderHelmTemplateWithValues renders any named template under
// deploy/helm/bigquery-otel-collector/templates/ with a complete Values map.
func renderHelmTemplateWithValues(t *testing.T, templateName string, values map[string]any) string {
	t.Helper()
	rendered, err := renderHelmTemplateWithValuesErr(t, templateName, values)
	if err != nil {
		t.Fatalf("rendering the chart's %s template: %v", templateName, err)
	}
	return rendered
}

// renderHelmConfigMapWithValues renders the chart's ConfigMap template with a
// complete Values map and returns the rendered manifest.
func renderHelmConfigMapWithValues(t *testing.T, values map[string]any) string {
	t.Helper()
	return renderHelmTemplateWithValues(t, "configmap.yaml", values)
}

// renderHelmConfigMap renders the chart's ConfigMap template with the given
// value overrides and returns the rendered manifest.
func renderHelmConfigMap(t *testing.T, overrides map[string]any) string {
	t.Helper()
	return renderHelmConfigMapWithValues(t, helmValues(t, overrides))
}

func helmCollectorConfigFromManifest(t *testing.T, manifest string) map[string]any {
	t.Helper()
	var cm struct {
		Data map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal([]byte(manifest), &cm); err != nil {
		t.Fatalf("the rendered ConfigMap is not valid YAML: %v\n%s", err, manifest)
	}
	raw, ok := cm.Data["config.yml"]
	if !ok {
		t.Fatalf("the rendered ConfigMap has no config.yml:\n%s", manifest)
	}
	return testsupport.ParseYAMLMap(t, "the rendered config.yml", expandDeployEnv(t, "the rendered config.yml", raw))
}

// helmCollectorConfigWithValues renders the chart with a complete Values map
// and returns the Collector configuration its ConfigMap embeds.
func helmCollectorConfigWithValues(t *testing.T, values map[string]any) map[string]any {
	t.Helper()
	return helmCollectorConfigFromManifest(t, renderHelmConfigMapWithValues(t, values))
}

// helmCollectorConfig renders the chart and returns the Collector
// configuration its ConfigMap embeds.
func helmCollectorConfig(t *testing.T, overrides map[string]any) map[string]any {
	t.Helper()
	return helmCollectorConfigFromManifest(t, renderHelmConfigMap(t, overrides))
}

// helmEnterpriseValues turns on every optional section of the chart, with
// values written the way --set and --set-string deliver them: counts as int64,
// a numeric label value as int64 and an all-digit bucket name as a string.
func helmEnterpriseValues(maskReplacement string) map[string]any {
	const key = "projects/my-project/locations/us/keyRings/otel/cryptoKeys/"
	signal := func(name string) map[string]any {
		granularity := "DAY"
		clustering := []any{"service_name", "metric_name", "metric_type"}
		searchCols := []any{"ALL COLUMNS"}
		analyzer := "NO_OP_ANALYZER"
		switch name {
		case "traces":
			granularity = "HOUR"
			clustering = []any{"service_name", "trace_id", "span_id", "name"}
			searchCols = []any{"trace_id", "span_id"}
		case "logs":
			granularity = "HOUR"
			clustering = []any{"service_name", "log_name", "severity_number", "trace_id"}
			searchCols = []any{"trace_id", "span_id", "body"}
			analyzer = "LOG_ANALYZER"
		}
		return map[string]any{
			"partitionGranularity":    granularity,
			"clustering":              clustering,
			"partitionExpirationDays": int64(90),
			"requirePartitionFilter":  true,
			"kmsKeyName":              key + name,
			"labels":                  map[string]any{"signal": name},
			"maxStaleness":            "15m",
			"searchIndex": map[string]any{
				"columns":  searchCols,
				"analyzer": analyzer,
			},
		}
	}
	logs := signal("logs")
	logs["synthesizeInsertID"] = false
	return map[string]any{
		"bigquery": map[string]any{
			"timeout":                  "60s",
			"userAgent":                "platform-telemetry/1.0",
			"autoCreateDataset":        true,
			"autoCreateTables":         true,
			"autoCreateCompanionViews": true,
			"autoCreateCompanionTVFs":  true,
			"autoCreateSearchIndexes":  true,
			"kmsKeyName":               key + "default",
			"labels":                   map[string]any{"env": "prod", "cost-center": int64(1234)},
			"traces":                   signal("traces"),
			"logs":                     logs,
			"metrics":                  signal("metrics"),
		},
		"credentials": map[string]any{
			"impersonateServiceAccount": "bq-writer@my-project.iam.gserviceaccount.com",
			"impersonateDelegates":      []any{"delegate@my-project.iam.gserviceaccount.com"},
			"quotaProject":              "my-quota-project",
			"universeDomain":            "googleapis.com",
			"stsAudience":               "https://sts.gdc.example.com/v1/token",
		},
		"endpoint": map[string]any{
			"url":        "bigquerystorage.p.googleapis.com:443",
			"adminURL":   "https://bigquery.p.googleapis.com",
			"storageURL": "https://storage.p.googleapis.com",
			"tls": map[string]any{
				"caFile":                   "/etc/ssl/certs/corp-ca.pem",
				"certFile":                 "/etc/ssl/certs/client.crt",
				"keyFile":                  "/etc/ssl/private/client.key",
				"includeSystemCACertsPool": true,
				"minVersion":               "1.2",
				"maxVersion":               "1.3",
				"cipherSuites":             []any{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
				"reloadInterval":           "15m",
				"serverNameOverride":       "bigquerystorage.p.googleapis.com",
			},
		},
		"limits": map[string]any{
			"maxAttributeCount":    int64(128),
			"maxEventCount":        int64(128),
			"maxLinkCount":         int64(128),
			"maxNestingDepth":      int64(16),
			"maxCollectionSize":    int64(256),
			"maxAttributeKeyBytes": int64(256),
			"maxValueBytes":        int64(65536),
		},
		"offload": map[string]any{
			"enabled":        true,
			"bucket":         "123456",
			"prefix":         "otel",
			"authorizer":     "my-project.us.otel-gcs",
			"kmsKeyName":     key + "offload",
			"minBytes":       int64(1048576),
			"maxObjectBytes": int64(67108864),
			"maxConcurrency": int64(4),
			"timeout":        "30s",
			"cacheSize":      int64(2048),
		},
		"quarantine": map[string]any{
			"enabled":                 true,
			"table":                   "otel_quarantine",
			"metadataOnly":            true,
			"maxRawPayloadBytes":      int64(1048576),
			"timeout":                 "5s",
			"partitionExpirationDays": int64(14),
			"requirePartitionFilter":  true,
			"kmsKeyName":              key + "quarantine",
			"labels":                  map[string]any{"signal": "quarantine"},
			"maxStaleness":            "30m",
		},
		"redaction": map[string]any{
			"enabled":              true,
			"blockedKeys":          []any{"x-custom-secret", "*.ssn"},
			"disableDefaultKeys":   true,
			"blockedValuePatterns": []any{`Bearer [A-Za-z0-9._-]+`, `\b\d{3}-\d{2}-\d{4}\b`},
			"maskReplacement":      maskReplacement,
			"redactLogBody":        true,
		},
		"write": map[string]any{
			"maxRequestBytes":     int64(8388608),
			"maxRowBytes":         int64(4194304),
			"maxInflightRequests": int64(16),
			"maxInflightBytes":    int64(67108864),
			"streamPoolSize":      int64(4),
			"enableMultiplexing":  false,
			"connectionPoolSize":  int64(8),
			"compression":         "gzip",
			"keepalive": map[string]any{
				"time":                "30s",
				"timeout":             "10s",
				"permitWithoutStream": true,
			},
			"backpressure": map[string]any{
				"enabled":             true,
				"minRequestBytes":     int64(524288),
				"minInflightRequests": int64(2),
				"decreaseFactor":      0.5,
				"recoveryInterval":    "30s",
				"latencyThreshold":    "1500ms",
			},
		},
	}
}

func TestHelmChartStructure(t *testing.T) {
	var chart struct {
		APIVersion  string `yaml:"apiVersion"`
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
		Type        string `yaml:"type"`
		Version     string `yaml:"version"`
		AppVersion  string `yaml:"appVersion"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, helmChartDir+"/Chart.yaml")), &chart); err != nil {
		t.Fatal(err)
	}
	if chart.APIVersion != "v2" || chart.Name != "bigquery-otel-collector" || chart.Type != "application" ||
		chart.Version == "" || chart.AppVersion == "" {
		t.Errorf("Chart.yaml = %+v, want a v2 application chart named bigquery-otel-collector with a version", chart)
	}
	for _, signal := range []string{"traces", "logs", "metrics"} {
		if !strings.Contains(chart.Description, signal) {
			t.Errorf("Chart.yaml description %q does not mention %s; the chart ships all three pipelines", chart.Description, signal)
		}
	}

	// A template that reads a value values.yaml does not define renders
	// "<no value>" rather than failing, so scan the default render for it.
	for name, overrides := range map[string]map[string]any{
		"defaults":   nil,
		"enterprise": helmEnterpriseValues("[REDACTED]"),
	} {
		if manifest := renderHelmConfigMap(t, overrides); strings.Contains(manifest, "<no value>") {
			t.Errorf("%s render has an undefined value:\n%s", name, manifest)
		}
	}
}

func TestHelmConfigMapDecodesAndValidates(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		doc := helmCollectorConfig(t, nil)
		conf := confmap.NewFromStringMap(doc)
		cfg := decodeExporterConfig(t, "default values", exporterBlock(t, conf, "bigquery"))
		if cfg.Metrics.Table != "otel_metrics" {
			t.Errorf("metrics.table = %q, want otel_metrics", cfg.Metrics.Table)
		}
		if cfg.Write.StreamPoolSize != 1 {
			t.Errorf("write.stream_pool_size = %d, want 1", cfg.Write.StreamPoolSize)
		}
		if !cfg.Logs.SynthesizeInsertID {
			t.Errorf("logs.synthesize_insert_id = %v, want true by default", cfg.Logs.SynthesizeInsertID)
		}
		for _, signal := range []string{"traces", "logs", "metrics"} {
			if got := testsupport.YAMLPath(doc, "service", "pipelines", signal, "exporters"); !reflect.DeepEqual(got, []any{"bigquery"}) {
				t.Errorf("%s pipeline exporters = %v, want [bigquery]", signal, got)
			}
		}
	})

	// Values a YAML parser reads as something other than a string, a list or a
	// mapping when written bare (a flow sequence, an alias, a tag, null, a
	// boolean, a number) must still reach the exporter as the string the
	// operator wrote.
	for _, mask := range []string{
		"[REDACTED]", "***", "*", "{redacted}", "&anchor", "!tag", "#hash", "@at", "%pct",
		"- dash", "key: value", "null", "true", "123", `"quoted"`, `back\slash`,
	} {
		t.Run("enterprise/mask="+mask, func(t *testing.T) {
			conf := confmap.NewFromStringMap(helmCollectorConfig(t, helmEnterpriseValues(mask)))
			cfg := decodeExporterConfig(t, "enterprise values", exporterBlock(t, conf, "bigquery"))
			if cfg.Redaction.MaskReplacement != mask {
				t.Errorf("redaction.mask_replacement = %q, want %q", cfg.Redaction.MaskReplacement, mask)
			}
			if cfg.Offload.Bucket != "123456" {
				t.Errorf("offload.bucket = %q, want the all-digit bucket name as a string", cfg.Offload.Bucket)
			}
			if got := cfg.Labels["cost-center"]; got != "1234" {
				t.Errorf("labels[cost-center] = %q, want %q: a numeric label value must stay a string", got, "1234")
			}
			if cfg.Traces.MaxStaleness != "15m" || cfg.Quarantine.MaxStaleness != "30m" {
				t.Errorf("max_staleness = %q (traces) and %q (quarantine), want 15m and 30m",
					cfg.Traces.MaxStaleness, cfg.Quarantine.MaxStaleness)
			}
			if cfg.KMSKeyName == "" || cfg.Logs.KMSKeyName == "" || cfg.Quarantine.KMSKeyName == "" {
				t.Errorf("kms_key_name did not reach the exporter: %q, %q, %q",
					cfg.KMSKeyName, cfg.Logs.KMSKeyName, cfg.Quarantine.KMSKeyName)
			}
			// The enterprise values enable companion views with a traces
			// partition filter and leave autoCreateAllowUnprunableViews unset,
			// as values written before that key existed do; they must keep
			// validating.
			if !cfg.AutoCreate.CompanionViews || !cfg.AutoCreate.SearchIndexes || cfg.AutoCreate.AllowUnprunableViews {
				t.Errorf("auto_create = %+v, want companion_views and search_indexes on and allow_unprunable_views off", cfg.AutoCreate)
			}
			if !cfg.Traces.RequirePartitionFilter {
				t.Errorf("traces.require_partition_filter = %v, want true", cfg.Traces.RequirePartitionFilter)
			}
			if !reflect.DeepEqual(cfg.Redaction.BlockedKeys, []string{"x-custom-secret", "*.ssn"}) ||
				len(cfg.Redaction.BlockedValuePatterns) != 2 {
				t.Errorf("redaction lists = %v and %v", cfg.Redaction.BlockedKeys, cfg.Redaction.BlockedValuePatterns)
			}
			if cfg.Write.StreamPoolSize != 4 {
				t.Errorf("write.stream_pool_size = %d, want 4", cfg.Write.StreamPoolSize)
			}
			if cfg.Logs.SynthesizeInsertID {
				t.Errorf("logs.synthesize_insert_id = %v, want false from enterprise values", cfg.Logs.SynthesizeInsertID)
			}
			if cfg.Logs.PartitionGranularity != "HOUR" || !slices.Equal(cfg.Logs.Clustering, []string{"service_name", "log_name", "severity_number", "trace_id"}) {
				t.Errorf("logs layout = (%q, %v), want HOUR and 4-column dedup clustering", cfg.Logs.PartitionGranularity, cfg.Logs.Clustering)
			}
			if cfg.Logs.SearchIndex.Analyzer != "LOG_ANALYZER" || !slices.Equal(cfg.Logs.SearchIndex.Columns, []string{"trace_id", "span_id", "body"}) {
				t.Errorf("logs search_index = %+v, want [trace_id span_id body] with LOG_ANALYZER", cfg.Logs.SearchIndex)
			}
		})
	}

	t.Run("traces requirePartitionFilter without companionViews", func(t *testing.T) {
		overrides := helmEnterpriseValues("[REDACTED]")
		bq := overrides["bigquery"].(map[string]any)
		bq["autoCreateCompanionViews"] = false
		bq["traces"].(map[string]any)["requirePartitionFilter"] = true
		conf := confmap.NewFromStringMap(helmCollectorConfig(t, overrides))
		cfg := decodeExporterConfig(t, "traces requirePartitionFilter", exporterBlock(t, conf, "bigquery"))
		if !cfg.Traces.RequirePartitionFilter || cfg.AutoCreate.CompanionViews {
			t.Errorf("decoded traces.require_partition_filter = %v, auto_create.companion_views = %v, want true and false",
				cfg.Traces.RequirePartitionFilter, cfg.AutoCreate.CompanionViews)
		}
	})

	// The chart renders auto_create.allow_unprunable_views only when
	// autoCreateAllowUnprunableViews is set, so the default render keeps the
	// exporter default.
	for _, allow := range []bool{false, true} {
		t.Run(fmt.Sprintf("autoCreateAllowUnprunableViews=%v", allow), func(t *testing.T) {
			overrides := helmEnterpriseValues("[REDACTED]")
			overrides["bigquery"].(map[string]any)["autoCreateAllowUnprunableViews"] = allow
			doc := helmCollectorConfig(t, overrides)
			rendered := testsupport.YAMLPath(doc, "exporters", "bigquery", "auto_create", "allow_unprunable_views")
			var want any // absent
			if allow {
				want = true
			}
			if rendered != want {
				t.Errorf("rendered auto_create.allow_unprunable_views = %#v, want %#v", rendered, want)
			}
			cfg := decodeExporterConfig(t, "autoCreateAllowUnprunableViews", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
			if cfg.AutoCreate.AllowUnprunableViews != allow || !cfg.AutoCreate.CompanionViews || !cfg.Traces.RequirePartitionFilter {
				t.Errorf("auto_create = %+v, traces.require_partition_filter = %v; want allow_unprunable_views %v with companion_views and a traces partition filter",
					cfg.AutoCreate, cfg.Traces.RequirePartitionFilter, allow)
			}
		})
	}
}

// An offload.cacheSize of 0 disables the cross-batch cache, whose exporter
// default is 4096, so it has to reach the exporter rather than be dropped as
// false; an explicit quarantine.partitionExpirationDays of 0 renders as
// written too. A values file delivers numbers as float64 and --set as int64.
// An unset, nil, or omitted value is still left to the exporter default.
func TestHelmConfigMapRendersZeroCacheSizeAndPartitionExpiration(t *testing.T) {
	defaults := bigqueryexporter.CreateDefaultConfig().(*bigqueryexporter.Config)
	defaultOffloadCacheSize := defaults.Offload.CacheSize
	defaultQuarantinePartitionExpiryDays := defaults.Quarantine.PartitionExpirationDays
	for _, tc := range []struct {
		name                  string
		omitKeys              bool
		cacheSize, expiration any
		// Rendered values, nil when the key is absent.
		renderedCacheSize, renderedExpiration any
		// Decoded onto the factory defaults.
		wantCacheSize, wantExpiration int
	}{
		{"zero from --set", false, int64(0), int64(0), 0, 0, 0, 0},
		{"zero from a values file", false, float64(0), float64(0), 0, 0, 0, 0},
		{"positive", false, int64(2048), int64(14), 2048, 14, 2048, 14},
		{"unset", false, nil, nil, nil, nil, defaultOffloadCacheSize, defaultQuarantinePartitionExpiryDays},
		{"empty", false, "", "", nil, nil, defaultOffloadCacheSize, defaultQuarantinePartitionExpiryDays},
		{"omitted", true, nil, nil, nil, nil, defaultOffloadCacheSize, defaultQuarantinePartitionExpiryDays},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			if tc.omitKeys {
				values := helmValues(t, map[string]any{
					"offload":    map[string]any{"enabled": true, "bucket": "test-offload-bucket"},
					"quarantine": map[string]any{"enabled": true},
				})
				delete(values["offload"].(map[string]any), "cacheSize")
				delete(values["quarantine"].(map[string]any), "partitionExpirationDays")
				doc = helmCollectorConfigWithValues(t, values)
			} else {
				doc = helmCollectorConfig(t, map[string]any{
					"offload":    map[string]any{"enabled": true, "bucket": "test-offload-bucket", "cacheSize": tc.cacheSize},
					"quarantine": map[string]any{"enabled": true, "partitionExpirationDays": tc.expiration},
				})
			}
			if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "offload", "cache_size"); got != tc.renderedCacheSize {
				t.Errorf("rendered offload.cache_size = %#v, want %#v", got, tc.renderedCacheSize)
			}
			if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "quarantine", "partition_expiration_days"); got != tc.renderedExpiration {
				t.Errorf("rendered quarantine.partition_expiration_days = %#v, want %#v", got, tc.renderedExpiration)
			}
			cfg := decodeExporterConfig(t, tc.name, exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
			if cfg.Offload.CacheSize != tc.wantCacheSize || cfg.Quarantine.PartitionExpirationDays != tc.wantExpiration {
				t.Errorf("offload.cache_size = %d and quarantine.partition_expiration_days = %d, want %d and %d",
					cfg.Offload.CacheSize, cfg.Quarantine.PartitionExpirationDays, tc.wantCacheSize, tc.wantExpiration)
			}
			md, err := schema.QuarantineDestinationMetadataWithOptions(schema.DestinationOptions{
				PartitionExpirationDays: cfg.Quarantine.PartitionExpirationDays,
			})
			if err != nil {
				t.Fatalf("QuarantineDestinationMetadataWithOptions(%d) failed: %v", cfg.Quarantine.PartitionExpirationDays, err)
			}
			if want := time.Duration(tc.wantExpiration) * 24 * time.Hour; md.TimePartitioning.Expiration != want {
				t.Errorf("quarantine TimePartitioning.Expiration = %v, want %v", md.TimePartitioning.Expiration, want)
			}
		})
	}
}

// Helm v3.4.1 (Go 1.15 text/template) rejects `ne`/`eq` when comparing a
// numeric value against untyped nil (`incompatible types for comparison`).
// Walk the parsed template AST for every Helm template so any `eq ... nil` or
// `ne ... nil` regression fails immediately regardless of local Helm version.
func TestHelmConfigMapTemplateAvoidsTypedNilComparison(t *testing.T) {
	tmplDir := filepath.Join(testsupport.RepoRoot(t), helmChartDir, "templates")
	entries, err := os.ReadDir(tmplDir)
	if err != nil {
		t.Fatalf("reading Helm templates dir %s: %v", tmplDir, err)
	}
	funcMap := template.FuncMap{}
	for k, v := range helmFuncs {
		funcMap[k] = v
	}
	// Stub standard Helm/Sprig helpers used across non-ConfigMap templates so
	// every file parses with Go's text/template/parse.
	for _, extra := range []string{"include", "tpl", "required", "default", "empty", "coalesce", "dig", "sha256sum", "trunc", "trimSuffix", "fromYaml", "b64enc", "lookup", "regexReplaceAll", "replace", "lower", "upper"} {
		if _, ok := funcMap[extra]; !ok {
			funcMap[extra] = func(_ ...any) string { return "" }
		}
	}

	var checkNode func(file string, node parse.Node)
	checkNode = func(file string, node parse.Node) {
		if node == nil {
			return
		}
		switch n := node.(type) {
		case *parse.ListNode:
			if n == nil {
				return
			}
			for _, child := range n.Nodes {
				checkNode(file, child)
			}
		case *parse.ActionNode:
			checkNode(file, n.Pipe)
		case *parse.IfNode:
			checkNode(file, n.Pipe)
			checkNode(file, n.List)
			checkNode(file, n.ElseList)
		case *parse.RangeNode:
			checkNode(file, n.Pipe)
			checkNode(file, n.List)
			checkNode(file, n.ElseList)
		case *parse.WithNode:
			checkNode(file, n.Pipe)
			checkNode(file, n.List)
			checkNode(file, n.ElseList)
		case *parse.TemplateNode:
			if n != nil && n.Pipe != nil {
				checkNode(file, n.Pipe)
			}
		case *parse.ChainNode:
			if n != nil {
				checkNode(file, n.Node)
			}
		case *parse.PipeNode:
			if n == nil {
				return
			}
			for _, cmd := range n.Cmds {
				checkNode(file, cmd)
			}
		case *parse.CommandNode:
			if n == nil || len(n.Args) == 0 {
				return
			}
			if id, ok := n.Args[0].(*parse.IdentifierNode); ok && (id.Ident == "ne" || id.Ident == "eq") {
				for _, arg := range n.Args[1:] {
					if _, isNil := arg.(*parse.NilNode); isNil {
						t.Errorf("%s: comparison %q with untyped nil (`%s`) fails on Helm v3.4.1; use hasKey plus stringified printf comparison instead", file, id.Ident, n.String())
					}
				}
			}
			for _, arg := range n.Args {
				checkNode(file, arg)
			}
		}
	}

	var checked int
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || (!strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".tpl")) {
			continue
		}
		path := filepath.Join(helmChartDir, "templates", name)
		raw := testsupport.ReadRepoText(t, path)
		tmpl, err := template.New(name).Funcs(funcMap).Parse(raw)
		if err != nil {
			t.Fatalf("parsing Helm template %s: %v", path, err)
		}
		checked++
		for _, sub := range tmpl.Templates() {
			if sub.Root != nil {
				checkNode(path, sub.Root)
			}
		}
	}
	if checked == 0 {
		t.Fatalf("no Helm templates found in %s", tmplDir)
	}
}

// helmUnexposedExporterKeys lists the exporter options the chart does not
// surface as values, with the reason. Every other option must reach the
// exporter's section of the rendered ConfigMap, and an option listed here must
// not have been exposed since: a new Config field forces a decision.
var helmUnexposedExporterKeys = map[string]string{
	"credentials.json": "inline credential JSON must never be rendered into a plaintext ConfigMap; mount a Kubernetes Secret via credentials.secretName",

	"endpoint.insecure":               "disabling TLS is loopback emulator test configuration, not a Kubernetes deployment option",
	"endpoint.without_authentication": "disabling authentication is loopback emulator test configuration, not a Kubernetes deployment option",

	"logs.log_name_attribute":  "the exporter falls back to well-known attributes, then the service name",
	"logs.insert_id_attribute": "the exporter falls back to well-known attributes, then a synthesized content-hash insert_id when logs.synthesize_insert_id is enabled",

	"limits.on_oversize": "experimental opt-in v1.1.0 truncate-and-flag policy not yet surfaced as a Helm chart value",

	"redaction.hmac_key":             "a secret that must never be rendered into a plaintext ConfigMap, and the chart has no Secret-backed value for it yet",
	"redaction.hmac_key_id":          "labels the pseudonyms made with redaction.hmac_key, which the chart does not expose yet",
	"redaction.pseudonymize_keys":    "requires redaction.hmac_key, which the chart does not expose yet",
	"redaction.parse_json_strings":   "experimental opt-in JSON-string scrubbing knob not yet surfaced as a Helm chart value",
	"redaction.max_json_parse_bytes": "bounds redaction.parse_json_strings, which the chart does not expose yet",
	"redaction.max_json_parse_depth": "bounds redaction.parse_json_strings, which the chart does not expose yet",

	"routing.from_resource_attribute": "experimental multi-tenant dynamic routing knob not yet surfaced as a Helm chart value",
	"routing.allowed_destinations":    "explicit multi-tenant destination allowlist for routing.from_resource_attribute, which the chart does not expose yet",
	"routing.max_destinations":        "bounds the dynamic routing LRU writer pool for routing.from_resource_attribute, which the chart does not expose yet",
	"routing.idle_ttl":                "bounds idle eviction for dynamic routing writers, which the chart does not expose yet",
}

func TestHelmChartExposesExporterOptions(t *testing.T) {
	overrides := helmEnterpriseValues("[REDACTED]")
	// Off by default and rendered only when set; the enterprise values leave
	// it unset, as values written before it existed do.
	overrides["bigquery"].(map[string]any)["autoCreateAllowUnprunableViews"] = true
	conf := confmap.NewFromStringMap(helmCollectorConfig(t, overrides))
	section := exporterBlock(t, conf, "bigquery")
	decodeExporterConfig(t, "enterprise values with allowUnprunableViews", section)

	// credentials.file and credentials.impersonate_service_account are mutually
	// exclusive, so validate Secret-mounted credentials.file in a second render.
	secretCredsDoc := helmCollectorConfig(t, map[string]any{
		"credentials": map[string]any{
			"secretName": "bq-gcp-creds",
		},
	})
	secretCredsSection := exporterBlock(t, confmap.NewFromStringMap(secretCredsDoc), "bigquery")
	decodeExporterConfig(t, "credentials.secretName render", secretCredsSection)

	exposed := map[string]bool{}
	for _, sec := range []map[string]any{section, secretCredsSection} {
		for _, key := range presentExporterKeys(sec, exporterKeySet(), "") {
			exposed[key] = true
		}
	}
	for _, key := range exporterConfigKeys() {
		reason, unexposed := helmUnexposedExporterKeys[key]
		switch {
		case !exposed[key] && !unexposed:
			t.Errorf("the chart renders no %q: expose it as a value or list it in helmUnexposedExporterKeys with the reason", key)
		case exposed[key] && unexposed:
			t.Errorf("the chart now renders %q but helmUnexposedExporterKeys still lists it (%s)", key, reason)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(helmUnexposedExporterKeys)) {
		if !slices.Contains(exporterConfigKeys(), key) {
			t.Errorf("helmUnexposedExporterKeys lists %q, which is not an exporter option", key)
		}
		if strings.TrimSpace(helmUnexposedExporterKeys[key]) == "" {
			t.Errorf("helmUnexposedExporterKeys[%q] must document why the key is not exposed in the Helm chart", key)
		}
	}
}

// helmFreeformLabelMapKeys lists the exporter map[string]string options whose
// map entries are user-defined Google Cloud label keys rather than schema keys.
var helmFreeformLabelMapKeys = map[string]bool{
	"labels":            true,
	"traces.labels":     true,
	"logs.labels":       true,
	"metrics.labels":    true,
	"quarantine.labels": true,
}

// helmAppVersionExporterKeys records the complete set of dotted key paths
// accepted under exporters.bigquery by each released image version that
// Chart.yaml's appVersion pins. Updating Chart.yaml appVersion requires adding
// the corresponding image release's exporter key set here.
var helmAppVersionExporterKeys = func() map[string]map[string]bool {
	// Verified directly from v0.1.0 config.go plus Collector v0.164.0
	// exporterhelper.QueueBatchConfig and configretry.BackOffConfig.
	v010 := map[string]bool{
		"timeout":      true,
		"project":      true,
		"dataset":      true,
		"location":     true,
		"kms_key_name": true,
		"labels":       true,

		"traces.table":                     true,
		"traces.partition_expiration_days": true,
		"traces.require_partition_filter":  true,
		"traces.kms_key_name":              true,
		"traces.labels":                    true,
		"traces.max_staleness":             true,

		"logs.table":                     true,
		"logs.partition_expiration_days": true,
		"logs.require_partition_filter":  true,
		"logs.kms_key_name":              true,
		"logs.labels":                    true,
		"logs.max_staleness":             true,
		"logs.log_name_attribute":        true,
		"logs.insert_id_attribute":       true,

		"metrics.table":                     true,
		"metrics.partition_expiration_days": true,
		"metrics.require_partition_filter":  true,
		"metrics.kms_key_name":              true,
		"metrics.labels":                    true,
		"metrics.max_staleness":             true,

		"credentials.file":                        true,
		"credentials.json":                        true,
		"credentials.impersonate_service_account": true,
		"credentials.impersonate_delegates":       true,
		"credentials.quota_project":               true,
		"credentials.universe_domain":             true,

		"endpoint.url":                    true,
		"endpoint.admin_url":              true,
		"endpoint.insecure":               true,
		"endpoint.without_authentication": true,

		"auto_create.dataset":                true,
		"auto_create.tables":                 true,
		"auto_create.companion_views":        true,
		"auto_create.allow_unprunable_views": true,
		"auto_create.search_indexes":         true,

		"write.max_request_bytes":                  true,
		"write.max_row_bytes":                      true,
		"write.max_inflight_requests":              true,
		"write.max_inflight_bytes":                 true,
		"write.stream_pool_size":                   true,
		"write.enable_multiplexing":                true,
		"write.connection_pool_size":               true,
		"write.compression":                        true,
		"write.keepalive.time":                     true,
		"write.keepalive.timeout":                  true,
		"write.keepalive.permit_without_stream":    true,
		"write.backpressure.enabled":               true,
		"write.backpressure.min_request_bytes":     true,
		"write.backpressure.min_inflight_requests": true,
		"write.backpressure.decrease_factor":       true,
		"write.backpressure.recovery_interval":     true,
		"write.backpressure.latency_threshold":     true,

		"limits.max_attribute_count":     true,
		"limits.max_event_count":         true,
		"limits.max_link_count":          true,
		"limits.max_nesting_depth":       true,
		"limits.max_collection_size":     true,
		"limits.max_attribute_key_bytes": true,
		"limits.max_value_bytes":         true,

		"quarantine.enabled":                   true,
		"quarantine.table":                     true,
		"quarantine.partition_expiration_days": true,
		"quarantine.require_partition_filter":  true,
		"quarantine.kms_key_name":              true,
		"quarantine.labels":                    true,
		"quarantine.max_staleness":             true,
		"quarantine.metadata_only":             true,
		"quarantine.max_raw_payload_bytes":     true,
		"quarantine.timeout":                   true,

		"offload.enabled":          true,
		"offload.bucket":           true,
		"offload.prefix":           true,
		"offload.authorizer":       true,
		"offload.min_bytes":        true,
		"offload.max_object_bytes": true,
		"offload.max_concurrency":  true,
		"offload.cache_size":       true,
		"offload.timeout":          true,

		"redaction.enabled":                true,
		"redaction.blocked_keys":           true,
		"redaction.disable_default_keys":   true,
		"redaction.blocked_value_patterns": true,
		"redaction.mask_replacement":       true,
		"redaction.redact_log_body":        true,

		"sending_queue.enabled":                       true,
		"sending_queue.wait_for_result":               true,
		"sending_queue.sizer":                         true,
		"sending_queue.queue_size":                    true,
		"sending_queue.block_on_overflow":             true,
		"sending_queue.storage":                       true,
		"sending_queue.num_consumers":                 true,
		"sending_queue.batch.enabled":                 true,
		"sending_queue.batch.flush_timeout":           true,
		"sending_queue.batch.sizer":                   true,
		"sending_queue.batch.min_size":                true,
		"sending_queue.batch.max_size":                true,
		"sending_queue.batch.partition.metadata_keys": true,

		"retry_on_failure.enabled":              true,
		"retry_on_failure.initial_interval":     true,
		"retry_on_failure.randomization_factor": true,
		"retry_on_failure.multiplier":           true,
		"retry_on_failure.max_interval":         true,
		"retry_on_failure.max_elapsed_time":     true,
	}
	v020 := maps.Clone(v010)
	for _, key := range []string{
		"traces.partition_granularity",
		"traces.clustering",
		"traces.search_index.columns",
		"traces.search_index.analyzer",
		"logs.partition_granularity",
		"logs.clustering",
		"logs.synthesize_insert_id",
		"logs.search_index.columns",
		"logs.search_index.analyzer",
		"metrics.partition_granularity",
		"metrics.clustering",
		"metrics.search_index.columns",
		"metrics.search_index.analyzer",
	} {
		v020[key] = true
	}
	// Keys accepted by the v0.3.0 image: every key added after v0.2.0,
	// including keys whose inventory "Since" names a later roadmap milestone.
	v030 := maps.Clone(v020)
	for _, key := range []string{
		"user_agent",
		"credentials.sts_audience",
		"endpoint.storage_url",
		"endpoint.tls",
		"auto_create.companion_tvfs",
		"limits.on_oversize",
		"offload.kms_key_name",
		"redaction.hmac_key",
		"redaction.hmac_key_id",
		"redaction.pseudonymize_keys",
		"redaction.parse_json_strings",
		"redaction.max_json_parse_bytes",
		"redaction.max_json_parse_depth",
		"routing.from_resource_attribute",
		"routing.allowed_destinations",
		"routing.max_destinations",
		"routing.idle_ttl",
	} {
		v030[key] = true
	}
	return map[string]map[string]bool{
		"0.1.0": v010,
		"0.2.0": v020,
		"0.3.0": v030,
	}
}()

// renderedExporterKeyPaths walks every nested map under exporters.bigquery and
// returns every leaf key path (stopping at free-form label maps, while still
// reporting empty nested maps so unknown empty blocks cannot slip past).
func renderedExporterKeyPaths(section map[string]any) []string {
	var paths []string
	var walk func(m map[string]any, prefix string)
	walk = func(m map[string]any, prefix string) {
		for key, value := range m {
			path := prefix + key
			if helmFreeformLabelMapKeys[path] {
				paths = append(paths, path)
				continue
			}
			if nested, ok := value.(map[string]any); ok {
				if len(nested) == 0 {
					paths = append(paths, path)
					continue
				}
				walk(nested, path+".")
				continue
			}
			paths = append(paths, path)
		}
	}
	walk(section, "")
	sort.Strings(paths)
	return paths
}

// pinnedImageSchemaVersion records the internal/schema.Version contract
// written by each released collector image version referenced in Helm
// (Chart.yaml appVersion / values.yaml image.tag) and Cloud Run
// (deploy/cloudrun/service.yaml).
var pinnedImageSchemaVersion = map[string]string{
	"0.1.0": "v0alpha2",
	"0.2.0": "v1.0.0",
	"0.3.0": "v1.0.0",
}

func checkPinnedImageSchemaContract(
	imageTag, targetSchema string,
	schemaVersions map[string]string,
	deployDocs map[string]string,
) error {
	pinnedSchema, ok := schemaVersions[imageTag]
	if !ok {
		return fmt.Errorf(
			"pinned collector image tag %q has no entry in pinnedImageSchemaVersion; record the internal/schema.Version it writes",
			imageTag,
		)
	}
	if pinnedSchema == targetSchema {
		return nil
	}
	for _, path := range slices.Sorted(maps.Keys(deployDocs)) {
		content := deployDocs[path]
		normalized := strings.ReplaceAll(strings.ToLower(content), "-", " ")
		if !strings.Contains(content, pinnedSchema) ||
			!strings.Contains(content, targetSchema) ||
			!strings.Contains(content, imageTag) ||
			!strings.Contains(normalized, "same revision") ||
			!strings.Contains(normalized, "build") {
			return fmt.Errorf(
				"pinned image tag %q writes %s while repository/Terraform provisions %s, and %s does not explicitly document the %s vs %s skew and same-revision build requirement",
				imageTag, pinnedSchema, targetSchema, path, pinnedSchema, targetSchema,
			)
		}
	}
	return nil
}

func cloudRunImageTag(t *testing.T, serviceYAML string) string {
	t.Helper()
	var svc struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Image string `yaml:"image"`
					} `yaml:"containers"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal([]byte(serviceYAML), &svc); err != nil {
		t.Fatalf("parsing deploy/cloudrun/service.yaml: %v", err)
	}
	if len(svc.Spec.Template.Spec.Containers) != 1 {
		t.Fatalf("Cloud Run service has %d containers, want 1", len(svc.Spec.Template.Spec.Containers))
	}
	img := svc.Spec.Template.Spec.Containers[0].Image
	if img == "" {
		t.Fatal("deploy/cloudrun/service.yaml container image must not be empty")
	}
	lastSlash := strings.LastIndex(img, "/")
	tail := img[lastSlash+1:]
	_, tag, ok := strings.Cut(tail, ":")
	if !ok || tag == "" {
		t.Fatalf("deploy/cloudrun/service.yaml container image %q must carry an explicit tag", img)
	}
	return tag
}

func terraformSchemaLabels(t *testing.T, mainTF string) map[string]string {
	t.Helper()
	block := testsupport.FirstCapture(`(?s)otel_schema_labels\s*=\s*\{(.*?)\}`, mainTF)
	if block == "" {
		t.Fatal("deploy/terraform/main.tf does not define locals.otel_schema_labels")
	}
	re := regexp.MustCompile(`(?m)^\s*(otel_schema_[a-z]+)\s*=\s*"([^"]+)"`)
	matches := re.FindAllStringSubmatch(block, -1)
	if len(matches) == 0 {
		t.Fatalf("locals.otel_schema_labels in deploy/terraform/main.tf has no entries: %s", block)
	}
	labels := make(map[string]string, len(matches))
	for _, m := range matches {
		labels[m[1]] = m[2]
	}
	return labels
}

func checkExporterSectionMatchesAppVersion(appVersion string, section map[string]any) error {
	allowed, ok := helmAppVersionExporterKeys[appVersion]
	if !ok {
		return fmt.Errorf("Chart.yaml appVersion %q has no entry in helmAppVersionExporterKeys; record the exporter keys supported by %q", appVersion, appVersion)
	}
	rendered := renderedExporterKeyPaths(section)
	if len(rendered) == 0 {
		return fmt.Errorf("rendered exporters.bigquery section is empty")
	}
	var unsupported []string
	for _, key := range rendered {
		if !allowed[key] {
			unsupported = append(unsupported, key)
		}
	}
	if len(unsupported) > 0 {
		return fmt.Errorf("default Helm render contains exporter config key(s) %v not supported by pinned appVersion %q", unsupported, appVersion)
	}
	return nil
}

func TestHelmDefaultRenderMatchesChartAppVersion(t *testing.T) {
	var chart struct {
		AppVersion string `yaml:"appVersion"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, helmChartDir+"/Chart.yaml")), &chart); err != nil {
		t.Fatalf("parsing Chart.yaml: %v", err)
	}
	if chart.AppVersion == "" {
		t.Fatal("Chart.yaml appVersion must not be empty")
	}

	values := testsupport.ParseYAMLMap(t, helmChartDir+"/values.yaml", testsupport.ReadRepoText(t, helmChartDir+"/values.yaml"))
	if tag, _ := testsupport.YAMLPath(values, "image", "tag").(string); tag != "" && tag != chart.AppVersion {
		t.Errorf("values.yaml image.tag = %q, want %q matching Chart.yaml appVersion", tag, chart.AppVersion)
	}

	// Cross-check versioned allowlists against docs/config-inventory.md so an
	// option introduced in a later release cannot slip into an earlier allowlist,
	// and verify the current appVersion allowlist covers every live inventory key.
	inventorySince := configInventorySinceByKey(t)
	for key := range helmAppVersionExporterKeys["0.1.0"] {
		if strings.HasPrefix(key, "sending_queue.") || strings.HasPrefix(key, "retry_on_failure.") {
			continue
		}
		since, ok := inventorySince[key]
		if !ok {
			t.Errorf("helmAppVersionExporterKeys[\"0.1.0\"] lists unknown exporter key %q", key)
			continue
		}
		if since != "v0.0.1" && since != "v0.1.0" {
			t.Errorf("helmAppVersionExporterKeys[\"0.1.0\"] lists %q (introduced in %s), which did not exist in v0.1.0", key, since)
		}
	}
	for key := range helmAppVersionExporterKeys["0.2.0"] {
		if strings.HasPrefix(key, "sending_queue.") || strings.HasPrefix(key, "retry_on_failure.") {
			continue
		}
		since, ok := inventorySince[key]
		if !ok {
			t.Errorf("helmAppVersionExporterKeys[\"0.2.0\"] lists unknown exporter key %q", key)
			continue
		}
		if since != "v0.0.1" && since != "v0.1.0" && since != "v0.2.0" {
			t.Errorf("helmAppVersionExporterKeys[\"0.2.0\"] lists %q (introduced in %s), which did not exist in v0.2.0", key, since)
		}
	}
	for key, since := range inventorySince {
		if key == "sending_queue" || key == "retry_on_failure" {
			continue
		}
		if since == "v0.0.1" || since == "v0.1.0" || since == "v0.2.0" {
			if !helmAppVersionExporterKeys["0.2.0"][key] {
				t.Errorf("docs/config-inventory.md key %q (since %s) is missing from helmAppVersionExporterKeys[\"0.2.0\"]", key, since)
			}
		}
	}
	for key := range helmAppVersionExporterKeys["0.3.0"] {
		if strings.HasPrefix(key, "sending_queue.") || strings.HasPrefix(key, "retry_on_failure.") {
			continue
		}
		if _, ok := inventorySince[key]; !ok {
			t.Errorf("helmAppVersionExporterKeys[\"0.3.0\"] lists unknown exporter key %q", key)
		}
	}
	for key := range inventorySince {
		if key == "sending_queue" || key == "retry_on_failure" {
			continue
		}
		if !helmAppVersionExporterKeys["0.3.0"][key] {
			t.Errorf("docs/config-inventory.md key %q is missing from helmAppVersionExporterKeys[\"0.3.0\"]", key)
		}
	}

	doc := helmCollectorConfig(t, nil)
	section := exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery")
	if err := checkExporterSectionMatchesAppVersion(chart.AppVersion, section); err != nil {
		t.Fatal(err)
	}
	deployDocs := map[string]string{
		"deploy/README.md":             testsupport.ReadRepoText(t, "deploy/README.md"),
		helmChartDir + "/values.yaml":  testsupport.ReadRepoText(t, helmChartDir+"/values.yaml"),
		"deploy/cloudrun/service.yaml": testsupport.ReadRepoText(t, "deploy/cloudrun/service.yaml"),
	}
	if err := checkPinnedImageSchemaContract(chart.AppVersion, schema.Version, pinnedImageSchemaVersion, deployDocs); err != nil {
		t.Fatal(err)
	}
	if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "logs", "synthesize_insert_id"); got != nil {
		t.Errorf("default Helm render sets exporters.bigquery.logs.synthesize_insert_id = %#v, want omitted", got)
	}
	for _, path := range [][]string{
		{"timeout"},
		{"user_agent"},
		{"auto_create", "companion_tvfs"},
		{"credentials"},
		{"endpoint"},
		{"limits"},
		{"offload"},
		{"write", "max_request_bytes"},
		{"write", "max_row_bytes"},
		{"write", "max_inflight_requests"},
		{"write", "max_inflight_bytes"},
		{"write", "enable_multiplexing"},
		{"write", "connection_pool_size"},
		{"write", "compression"},
		{"write", "keepalive"},
		{"write", "backpressure", "min_request_bytes"},
		{"write", "backpressure", "min_inflight_requests"},
		{"write", "backpressure", "decrease_factor"},
		{"write", "backpressure", "recovery_interval"},
		{"write", "backpressure", "latency_threshold"},
	} {
		full := append([]string{"exporters", "bigquery"}, path...)
		if got := testsupport.YAMLPath(doc, full...); got != nil {
			t.Errorf("default Helm render sets %s = %#v, want omitted to stay compatible with Chart.yaml appVersion %q", strings.Join(full, "."), got, chart.AppVersion)
		}
	}
	for _, signal := range []string{"traces", "logs", "metrics"} {
		for _, key := range []string{"partition_granularity", "clustering", "search_index"} {
			if got := testsupport.YAMLPath(doc, "exporters", "bigquery", signal, key); got != nil {
				t.Errorf("default Helm render sets exporters.bigquery.%s.%s = %#v, want omitted", signal, key, got)
			}
		}
	}
	cfg := decodeExporterConfig(t, "default values", section)
	if !cfg.Logs.SynthesizeInsertID {
		t.Errorf("default decoded Logs.SynthesizeInsertID = %v, want true", cfg.Logs.SynthesizeInsertID)
	}
	if cfg.Traces.PartitionGranularity != schema.PartitionGranularityHour {
		t.Errorf("default decoded Traces.PartitionGranularity = %q, want %q", cfg.Traces.PartitionGranularity, schema.PartitionGranularityHour)
	}
	if cfg.Logs.PartitionGranularity != schema.PartitionGranularityDay {
		t.Errorf("default decoded Logs.PartitionGranularity = %q, want %q", cfg.Logs.PartitionGranularity, schema.PartitionGranularityDay)
	}
	if cfg.Metrics.PartitionGranularity != schema.PartitionGranularityDay {
		t.Errorf("default decoded Metrics.PartitionGranularity = %q, want %q", cfg.Metrics.PartitionGranularity, schema.PartitionGranularityDay)
	}
	if cfg.Traces.SearchIndex.Analyzer != schema.SearchAnalyzerNoOp ||
		cfg.Logs.SearchIndex.Analyzer != schema.SearchAnalyzerNoOp ||
		cfg.Metrics.SearchIndex.Analyzer != schema.SearchAnalyzerNoOp {
		t.Errorf("default decoded search_index.analyzer = (%q, %q, %q), want %q",
			cfg.Traces.SearchIndex.Analyzer, cfg.Logs.SearchIndex.Analyzer, cfg.Metrics.SearchIndex.Analyzer, schema.SearchAnalyzerNoOp)
	}
	if len(cfg.Traces.Clustering) != 0 || len(cfg.Logs.Clustering) != 0 || len(cfg.Metrics.Clustering) != 0 {
		t.Errorf("default decoded clustering = (%v, %v, %v), want empty",
			cfg.Traces.Clustering, cfg.Logs.Clustering, cfg.Metrics.Clustering)
	}
	if len(cfg.Traces.SearchIndex.Columns) != 0 || len(cfg.Logs.SearchIndex.Columns) != 0 || len(cfg.Metrics.SearchIndex.Columns) != 0 {
		t.Errorf("default decoded search_index.columns = (%v, %v, %v), want empty",
			cfg.Traces.SearchIndex.Columns, cfg.Logs.SearchIndex.Columns, cfg.Metrics.SearchIndex.Columns)
	}

	t.Run("negative control rejects post-appVersion key in default render", func(t *testing.T) {
		mutated := helmCollectorConfig(t, nil)
		mutatedSection := exporterBlock(t, confmap.NewFromStringMap(mutated), "bigquery")
		logsMap, ok := mutatedSection["logs"].(map[string]any)
		if !ok {
			t.Fatalf("exporters.bigquery.logs is %T, want map[string]any", mutatedSection["logs"])
		}
		logsMap["synthesize_insert_id"] = true
		err := checkExporterSectionMatchesAppVersion("0.1.0", mutatedSection)
		if err == nil || !strings.Contains(err.Error(), "logs.synthesize_insert_id") {
			t.Fatalf("checkExporterSectionMatchesAppVersion(0.1.0) with injected logs.synthesize_insert_id = %v, want error naming logs.synthesize_insert_id", err)
		}

		tracesMap, ok := mutatedSection["traces"].(map[string]any)
		if !ok {
			t.Fatalf("exporters.bigquery.traces is %T, want map[string]any", mutatedSection["traces"])
		}
		tracesMap["partition_granularity"] = "HOUR"
		logsMap["search_index"] = map[string]any{"analyzer": "LOG_ANALYZER"}
		err = checkExporterSectionMatchesAppVersion("0.1.0", mutatedSection)
		if err == nil || !strings.Contains(err.Error(), "traces.partition_granularity") || !strings.Contains(err.Error(), "logs.search_index.analyzer") {
			t.Fatalf("checkExporterSectionMatchesAppVersion(0.1.0) with injected layout/search keys = %v, want error naming traces.partition_granularity and logs.search_index.analyzer", err)
		}

		tracesMap["future_option"] = true
		err = checkExporterSectionMatchesAppVersion(chart.AppVersion, mutatedSection)
		if err == nil || !strings.Contains(err.Error(), "traces.future_option") {
			t.Fatalf("checkExporterSectionMatchesAppVersion(%q) with injected traces.future_option = %v, want error naming traces.future_option", chart.AppVersion, err)
		}
	})

	t.Run("negative control rejects unknown nested and unrecorded appVersion", func(t *testing.T) {
		mutated := helmCollectorConfig(t, nil)
		mutatedSection := exporterBlock(t, confmap.NewFromStringMap(mutated), "bigquery")
		mutatedSection["schema"] = map[string]any{}
		if err := checkExporterSectionMatchesAppVersion(chart.AppVersion, mutatedSection); err == nil || !strings.Contains(err.Error(), "schema") {
			t.Fatalf("checkExporterSectionMatchesAppVersion with empty unknown block = %v, want error naming schema", err)
		}
		if err := checkExporterSectionMatchesAppVersion("0.0.0-unlisted", section); err == nil {
			t.Fatal("checkExporterSectionMatchesAppVersion with unlisted appVersion succeeded, want error")
		}
	})
}

func TestPinnedImageSchemaMatchesRepoOrDocumentedSkew(t *testing.T) {
	var chart struct {
		AppVersion string `yaml:"appVersion"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, helmChartDir+"/Chart.yaml")), &chart); err != nil {
		t.Fatalf("parsing Chart.yaml: %v", err)
	}
	values := testsupport.ParseYAMLMap(t, helmChartDir+"/values.yaml", testsupport.ReadRepoText(t, helmChartDir+"/values.yaml"))
	valuesTag, _ := testsupport.YAMLPath(values, "image", "tag").(string)
	if valuesTag == "" {
		t.Fatal("values.yaml image.tag must not be empty")
	}
	serviceYAML := testsupport.ReadRepoText(t, "deploy/cloudrun/service.yaml")
	cloudRunTag := cloudRunImageTag(t, serviceYAML)

	// Terraform provisioned schema labels must match schema.DefaultContract (schema.Version).
	tfLabels := terraformSchemaLabels(t, testsupport.ReadRepoText(t, "deploy/terraform/main.tf"))
	wantLabels := schema.ContractLabels(schema.DefaultContract)
	if !maps.Equal(tfLabels, wantLabels) {
		t.Fatalf("deploy/terraform/main.tf otel_schema_labels = %v, want %v matching %s", tfLabels, wantLabels, schema.Version)
	}

	deployDocs := map[string]string{
		"deploy/README.md":             testsupport.ReadRepoText(t, "deploy/README.md"),
		helmChartDir + "/values.yaml":  testsupport.ReadRepoText(t, helmChartDir+"/values.yaml"),
		"deploy/cloudrun/service.yaml": serviceYAML,
	}

	for name, tag := range map[string]string{
		"Chart.yaml appVersion": chart.AppVersion,
		"values.yaml image.tag": valuesTag,
		"Cloud Run image tag":   cloudRunTag,
	} {
		t.Run("live/"+name, func(t *testing.T) {
			if err := checkPinnedImageSchemaContract(tag, schema.Version, pinnedImageSchemaVersion, deployDocs); err != nil {
				t.Fatal(err)
			}
		})
	}

	t.Run("negative control rejects unlisted pinned image version", func(t *testing.T) {
		err := checkPinnedImageSchemaContract("0.0.0-unlisted", schema.Version, pinnedImageSchemaVersion, deployDocs)
		if err == nil || !strings.Contains(err.Error(), "pinnedImageSchemaVersion") {
			t.Fatalf("err = %v, want error naming pinnedImageSchemaVersion", err)
		}
	})

	t.Run("negative control rejects undocumented schema skew in any deploy doc", func(t *testing.T) {
		skewNotice := "0.1.0 image writes v0alpha2 against v1.0.0 tables; build from the same revision"
		skewDocs := map[string]string{
			"deploy/README.md":             skewNotice,
			helmChartDir + "/values.yaml":  skewNotice,
			"deploy/cloudrun/service.yaml": skewNotice,
		}
		if err := checkPinnedImageSchemaContract("0.1.0", schema.Version, pinnedImageSchemaVersion, skewDocs); err != nil {
			t.Fatalf("explicitly documented skew fixture failed: %v", err)
		}
		for path := range skewDocs {
			t.Run(path, func(t *testing.T) {
				incomplete := maps.Clone(skewDocs)
				incomplete[path] = "# no schema skew notice here"
				err := checkPinnedImageSchemaContract("0.1.0", schema.Version, pinnedImageSchemaVersion, incomplete)
				if err == nil || !strings.Contains(err.Error(), path) {
					t.Fatalf("err = %v, want error naming %s", err, path)
				}
			})
		}
	})

	t.Run("positive control accepts matching pinned schema without skew notice", func(t *testing.T) {
		matchingMap := maps.Clone(pinnedImageSchemaVersion)
		matchingMap["0.2.0-matching"] = schema.Version
		emptyDocs := map[string]string{
			"deploy/README.md":             "",
			helmChartDir + "/values.yaml":  "",
			"deploy/cloudrun/service.yaml": "",
		}
		if err := checkPinnedImageSchemaContract("0.2.0-matching", schema.Version, matchingMap, emptyDocs); err != nil {
			t.Fatalf("unexpected error for matching schema version: %v", err)
		}
	})
}

func TestHelmConfigMapSynthesizeInsertID(t *testing.T) {
	for _, tc := range []struct {
		name     string
		omitKey  bool
		value    any
		rendered any
		want     bool
	}{
		{name: "default values true", omitKey: false, value: true, rendered: nil, want: true},
		{name: "explicit string true", omitKey: false, value: "true", rendered: nil, want: true},
		{name: "explicit uppercase TRUE", omitKey: false, value: "TRUE", rendered: nil, want: true},
		{name: "null value", omitKey: false, value: nil, rendered: nil, want: true},
		{name: "empty string", omitKey: false, value: "", rendered: nil, want: true},
		{name: "omitted key", omitKey: true, value: nil, rendered: nil, want: true},
		{name: "explicit bool false", omitKey: false, value: false, rendered: false, want: false},
		{name: "explicit string false", omitKey: false, value: "false", rendered: false, want: false},
		{name: "explicit uppercase FALSE", omitKey: false, value: "FALSE", rendered: false, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			if tc.omitKey {
				values := helmValues(t, nil)
				delete(values["bigquery"].(map[string]any)["logs"].(map[string]any), "synthesizeInsertID")
				doc = helmCollectorConfigWithValues(t, values)
			} else {
				doc = helmCollectorConfig(t, map[string]any{
					"bigquery": map[string]any{
						"logs": map[string]any{"synthesizeInsertID": tc.value},
					},
				})
			}
			if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "logs", "synthesize_insert_id"); got != tc.rendered {
				t.Errorf("rendered logs.synthesize_insert_id = %#v, want %#v", got, tc.rendered)
			}
			cfg := decodeExporterConfig(t, tc.name, exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
			if cfg.Logs.SynthesizeInsertID != tc.want {
				t.Errorf("decoded Logs.SynthesizeInsertID = %v, want %v", cfg.Logs.SynthesizeInsertID, tc.want)
			}
		})
	}
}

func validateSafeHPAScalingManifest(manifest string) error {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(manifest), &doc); err != nil {
		return fmt.Errorf("HPA manifest is not valid YAML: %w", err)
	}
	if len(doc) == 0 {
		return errors.New("HPA manifest is empty")
	}
	if got := doc["apiVersion"]; got != "autoscaling/v2" {
		return fmt.Errorf("HPA apiVersion = %v, want autoscaling/v2", got)
	}
	if got := doc["kind"]; got != "HorizontalPodAutoscaler" {
		return fmt.Errorf("HPA kind = %v, want HorizontalPodAutoscaler", got)
	}
	spec, _ := doc["spec"].(map[string]any)
	if spec == nil {
		return errors.New("HPA manifest missing spec")
	}
	maxRep, ok := spec["maxReplicas"]
	if !ok {
		return errors.New("HPA spec missing hard maxReplicas cap")
	}
	if n, ok := maxRep.(int); !ok || n <= 0 {
		return fmt.Errorf("HPA maxReplicas = %#v, want positive int cap", maxRep)
	}
	metrics, _ := spec["metrics"].([]any)
	if len(metrics) == 0 {
		return errors.New("HPA spec.metrics must define at least one safe scaling metric")
	}
	for _, item := range metrics {
		m, _ := item.(map[string]any)
		for _, sectionKey := range []string{"pods", "object", "external"} {
			if sec, ok := m[sectionKey].(map[string]any); ok {
				if metricMeta, ok := sec["metric"].(map[string]any); ok {
					name := fmt.Sprint(metricMeta["name"])
					if strings.Contains(strings.ToLower(name), "backpressure") {
						return fmt.Errorf("forbidden HPA scaling metric %q: scaling on BigQuery adaptive backpressure metrics adds writers against a congested/quota-exhausted destination", name)
					}
				}
			}
		}
	}
	return nil
}

func validateSafeAutoscalingValues(values map[string]any) error {
	raw, err := yaml.Marshal(values["autoscaling"])
	if err != nil {
		return fmt.Errorf("marshaling autoscaling values: %w", err)
	}
	if strings.Contains(strings.ToLower(string(raw)), "backpressure") {
		return errors.New("autoscaling values must never reference backpressure metrics for scaling")
	}
	return nil
}

func TestHelmAutoscalingAndPersistenceTemplates(t *testing.T) {
	// Default values keep autoscaling and persistence disabled.
	defaultValues := helmValues(t, nil)
	if got := strings.TrimSpace(renderHelmTemplateWithValues(t, "hpa.yaml", defaultValues)); got != "" {
		t.Errorf("default hpa.yaml should render empty when autoscaling.enabled is false, got:\n%s", got)
	}
	if got := strings.TrimSpace(renderHelmTemplateWithValues(t, "pvc.yaml", defaultValues)); got != "" {
		t.Errorf("default pvc.yaml should render empty when persistence.enabled is false, got:\n%s", got)
	}
	defaultDeploy := testsupport.ParseYAMLMap(t, "default deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", defaultValues))
	if got := defaultDeploy["kind"]; got != "Deployment" {
		t.Errorf("default deployment.yaml kind = %v, want Deployment", got)
	}

	// autoscaling.enabled: true renders a valid autoscaling/v2 HPA targeting Deployment (or StatefulSet).
	hpaValues := helmValues(t, map[string]any{
		"autoscaling": map[string]any{
			"enabled": true,
		},
	})
	hpaManifest := renderHelmTemplateWithValues(t, "hpa.yaml", hpaValues)
	if strings.Contains(hpaManifest, "<no value>") {
		t.Fatalf("hpa.yaml has undefined value:\n%s", hpaManifest)
	}
	if err := validateSafeHPAScalingManifest(hpaManifest); err != nil {
		t.Fatalf("autoscaling.enabled=true failed HPA validation: %v\n%s", err, hpaManifest)
	}
	hpaDoc := testsupport.ParseYAMLMap(t, "rendered hpa.yaml", hpaManifest)
	if got := testsupport.YAMLPath(hpaDoc, "spec", "scaleTargetRef", "kind"); got != "Deployment" {
		t.Errorf("hpa scaleTargetRef.kind = %v, want Deployment", got)
	}

	// persistence.enabled: true renders a standalone PVC and mounts it in Deployment.
	pvcValues := helmValues(t, map[string]any{
		"persistence": map[string]any{
			"enabled": true,
		},
	})
	pvcManifest := renderHelmTemplateWithValues(t, "pvc.yaml", pvcValues)
	if strings.Contains(pvcManifest, "<no value>") {
		t.Fatalf("pvc.yaml has undefined value:\n%s", pvcManifest)
	}
	pvcDoc := testsupport.ParseYAMLMap(t, "rendered pvc.yaml", pvcManifest)
	if pvcDoc["apiVersion"] != "v1" || pvcDoc["kind"] != "PersistentVolumeClaim" {
		t.Errorf("pvc.yaml apiVersion/kind = %v/%v, want v1/PersistentVolumeClaim", pvcDoc["apiVersion"], pvcDoc["kind"])
	}
	if got := testsupport.YAMLPath(pvcDoc, "spec", "resources", "requests", "storage"); got != "20Gi" {
		t.Errorf("pvc.yaml storage request = %v, want 20Gi", got)
	}
	pvcCM := helmCollectorConfigWithValues(t, pvcValues)
	if got := testsupport.YAMLPath(pvcCM, "exporters", "bigquery", "sending_queue", "storage"); got != "file_storage" {
		t.Errorf("persistence.enabled=true sending_queue.storage = %v, want file_storage", got)
	}
}

func TestHelmHighVolumeLogsValuesPreset(t *testing.T) {
	preset := testsupport.ParseYAMLMap(t, helmChartDir+"/values-high-volume-logs.yaml", testsupport.ReadRepoText(t, helmChartDir+"/values-high-volume-logs.yaml"))
	merged := helmValues(t, preset)

	for _, tmpl := range []string{"configmap.yaml", "deployment.yaml", "hpa.yaml", "pvc.yaml"} {
		rendered := renderHelmTemplateWithValues(t, tmpl, merged)
		if strings.Contains(rendered, "<no value>") {
			t.Errorf("%s with values-high-volume-logs.yaml contains <no value>:\n%s", tmpl, rendered)
		}
	}

	doc := helmCollectorConfigWithValues(t, merged)
	cfg := decodeExporterConfig(t, "values-high-volume-logs.yaml", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
	if cfg.Write.StreamPoolSize != 8 {
		t.Errorf("write.stream_pool_size = %d, want 8", cfg.Write.StreamPoolSize)
	}
	if !cfg.Write.Backpressure.Enabled {
		t.Errorf("write.backpressure.enabled = false, want true")
	}
	if !cfg.QueueSettings.HasValue() || !cfg.QueueSettings.Get().Batch.HasValue() {
		t.Fatalf("sending_queue.batch must be explicitly enabled in values-high-volume-logs.yaml")
	}
	q := cfg.QueueSettings.Get()
	if got := q.Sizer.String(); got != "requests" {
		t.Errorf("sending_queue.sizer = %q, want \"requests\"", got)
	}
	if q.QueueSize != 10000 {
		t.Errorf("sending_queue.queue_size = %d, want 10000", q.QueueSize)
	}
	if q.NumConsumers != 8 {
		t.Errorf("sending_queue.num_consumers = %d, want 8", q.NumConsumers)
	}
	if got := q.Batch.Get().Sizer.String(); got != "items" {
		t.Errorf("sending_queue.batch.sizer = %q, want \"items\"", got)
	}
	if q.Batch.Get().MinSize != 0 {
		t.Errorf("sending_queue.batch.min_size = %d, want 0", q.Batch.Get().MinSize)
	}
	if q.Batch.Get().MaxSize != 0 {
		t.Errorf("sending_queue.batch.max_size = %d, want 0", q.Batch.Get().MaxSize)
	}
	if got := testsupport.YAMLPath(merged, "autoscaling", "queueDepthMetric", "targetAverageValue"); got != "500" {
		t.Errorf("autoscaling.queueDepthMetric.targetAverageValue = %v, want \"500\" (in requests, matching sendingQueue.sizer)", got)
	}
	if cfg.BackOffConfig.MaxElapsedTime != 900*time.Second {
		t.Errorf("retry_on_failure.max_elapsed_time = %v, want 900s", cfg.BackOffConfig.MaxElapsedTime)
	}
	if !cfg.Logs.RequirePartitionFilter {
		t.Errorf("logs.require_partition_filter = false, want true")
	}

	// StatefulSet per-pod PVCs should be active (not single Deployment PVC).
	deployDoc := testsupport.ParseYAMLMap(t, "high-volume deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", merged))
	if deployDoc["kind"] != "StatefulSet" {
		t.Errorf("high-volume deployment.yaml kind = %v, want StatefulSet", deployDoc["kind"])
	}
	if pvc := strings.TrimSpace(renderHelmTemplateWithValues(t, "pvc.yaml", merged)); pvc != "" {
		t.Errorf("high-volume preset uses StatefulSet volumeClaimTemplates, expected empty pvc.yaml, got:\n%s", pvc)
	}

	hpaManifest := renderHelmTemplateWithValues(t, "hpa.yaml", merged)
	if err := validateSafeHPAScalingManifest(hpaManifest); err != nil {
		t.Fatalf("high-volume HPA invalid: %v\n%s", err, hpaManifest)
	}
	hpaDoc := testsupport.ParseYAMLMap(t, "high-volume hpa.yaml", hpaManifest)
	if got := testsupport.YAMLPath(hpaDoc, "spec", "scaleTargetRef", "kind"); got != "StatefulSet" {
		t.Errorf("high-volume hpa scaleTargetRef.kind = %v, want StatefulSet", got)
	}
}

// Guard test (ADR-19): hpa.yaml and values-high-volume-logs.yaml
// must NEVER reference otelcol_exporter_bigquery_backpressure_level as a
// scaling metric.
func TestHelmHPANeverScalesOnBackpressureLevel(t *testing.T) {
	hpaSrc := testsupport.ReadRepoText(t, helmChartDir+"/templates/hpa.yaml")
	hvRaw := testsupport.ReadRepoText(t, helmChartDir+"/values-high-volume-logs.yaml")
	for name, text := range map[string]string{
		"templates/hpa.yaml":           hpaSrc,
		"values-high-volume-logs.yaml": hvRaw,
	} {
		if strings.Contains(text, "otelcol_exporter_bigquery_backpressure_level") {
			t.Errorf("%s must not reference otelcol_exporter_bigquery_backpressure_level", name)
		}
	}

	hvValues := testsupport.ParseYAMLMap(t, helmChartDir+"/values-high-volume-logs.yaml", hvRaw)
	if err := validateSafeAutoscalingValues(hvValues); err != nil {
		t.Fatalf("values-high-volume-logs.yaml failed autoscaling safety check: %v", err)
	}

	// Negative control: injecting otelcol_exporter_bigquery_backpressure_level
	// into an HPA manifest or autoscaling values must fail validation.
	brokenHPA := `apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: bq-otel
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: bq-otel
  minReplicas: 2
  maxReplicas: 10
  metrics:
    - type: Pods
      pods:
        metric:
          name: otelcol_exporter_bigquery_backpressure_level
        target:
          type: AverageValue
          averageValue: "0.5"
`
	if err := validateSafeHPAScalingManifest(brokenHPA); err == nil {
		t.Fatal("negative control failed: validateSafeHPAScalingManifest accepted otelcol_exporter_bigquery_backpressure_level")
	}
	brokenValues := map[string]any{
		"autoscaling": map[string]any{
			"enabled": true,
			"queueDepthMetric": map[string]any{
				"enabled": true,
				"name":    "otelcol_exporter_bigquery_backpressure_level",
			},
		},
	}
	if err := validateSafeAutoscalingValues(brokenValues); err == nil {
		t.Fatal("negative control failed: validateSafeAutoscalingValues accepted otelcol_exporter_bigquery_backpressure_level")
	}
}

func exportIdenticalLogsAndCountDistinctInsertIDs(t *testing.T, cfg *bigqueryexporter.Config, count int) (totalRows int, distinctIDs int) {
	t.Helper()
	srv := bqfake.NewServer(t)

	cfgCopy := *cfg
	configureFakeLogsEndpoint(&cfgCopy, srv)
	if cfgCopy.TimeoutSettings.Timeout < 30*time.Second {
		cfgCopy.TimeoutSettings.Timeout = 30 * time.Second
	}
	if cfgCopy.QueueSettings.HasValue() {
		q := *cfgCopy.QueueSettings.Get()
		// Exercise exporterhelper's real QueueBatch + partitionBatcher without
		// requiring an external file_storage host extension in-process.
		q.StorageID = configoptional.None[configstorage.ID]()
		cfgCopy.QueueSettings.GetOrInsertDefault()
		*cfgCopy.QueueSettings.Get() = q
	}

	ctx := context.Background()
	exp, err := bigqueryexporter.CreateLogsExporter(ctx, exportertest.NewNopSettings(metadata.Type), &cfgCopy)
	if err != nil {
		t.Fatalf("CreateLogsExporter: %v", err)
	}
	if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
		t.Fatalf("LogsExporter.Start: %v", err)
	}

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "edge-proxy")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("envoy.access")
	ts := pcommon.NewTimestampFromTime(time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC))
	for range count {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(ts)
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.SetSeverityText("INFO")
		lr.Body().SetStr("GET /healthz 200")
		lr.Attributes().PutInt("http.response.status_code", 200)
	}

	if err := exp.ConsumeLogs(ctx, ld); err != nil {
		t.Fatalf("ConsumeLogs(%d): %v", count, err)
	}
	if err := exp.Shutdown(ctx); err != nil {
		t.Fatalf("LogsExporter.Shutdown: %v", err)
	}

	rows := srv.Rows("otel_logs")
	distinct := make(map[string]struct{}, len(rows))
	for i, row := range rows {
		id, _ := row["insert_id"].(string)
		if !strings.HasPrefix(id, schema.InsertIDPrefixV1) {
			t.Fatalf("row %d insert_id = %q, want %q prefix", i, id, schema.InsertIDPrefixV1)
		}
		distinct[id] = struct{}{}
	}
	return len(rows), len(distinct)
}

func TestHelmHighVolumeLogsSynthesizes6000DistinctInsertIDs(t *testing.T) {
	preset := testsupport.ParseYAMLMap(t, helmChartDir+"/values-high-volume-logs.yaml", testsupport.ReadRepoText(t, helmChartDir+"/values-high-volume-logs.yaml"))
	merged := helmValues(t, preset)
	doc := helmCollectorConfigWithValues(t, merged)
	cfg := decodeExporterConfig(t, "values-high-volume-logs.yaml", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))

	if !cfg.Logs.SynthesizeInsertID {
		t.Fatalf("values-high-volume-logs.yaml logs.synthesize_insert_id = false, want true")
	}
	if !cfg.QueueSettings.HasValue() || !cfg.QueueSettings.Get().Batch.HasValue() {
		t.Fatalf("values-high-volume-logs.yaml must enable sending_queue.batch")
	}
	if got := cfg.QueueSettings.Get().Batch.Get().MaxSize; got != 0 {
		t.Fatalf("values-high-volume-logs.yaml sending_queue.batch.max_size = %d, want 0 (unbounded pre-transform batching so intra-batch ordinals are not split)", got)
	}

	totalRows, distinctIDs := exportIdenticalLogsAndCountDistinctInsertIDs(t, cfg, 6000)
	if totalRows != 6000 || distinctIDs != 6000 {
		t.Fatalf("values-high-volume-logs.yaml exported %d rows with %d distinct insert_ids for 6000 identical logs, want 6000 rows and 6000 distinct insert_ids", totalRows, distinctIDs)
	}

	// Negative control 1: confirm that pre-transform max_size=4000 really
	// collapses 6,000 identical logs to 4,000 distinct insert_ids.
	brokenCfg := decodeExporterConfig(t, "values-high-volume-logs.yaml", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
	brokenCfg.QueueSettings.Get().Batch.Get().MaxSize = 4000
	brokenTotal, brokenDistinct := exportIdenticalLogsAndCountDistinctInsertIDs(t, brokenCfg, 6000)
	if brokenTotal != 6000 || brokenDistinct != 4000 {
		t.Fatalf("negative control mismatch: max_size=4000 produced (%d rows, %d distinct IDs), want (6000, 4000)", brokenTotal, brokenDistinct)
	}

	// Negative control 2: Helm ConfigMap template must reject
	// sendingQueue.batch.maxSize > 0 while bigquery.logs.synthesizeInsertID is enabled,
	// and allow it when bigquery.logs.synthesizeInsertID is explicitly false.
	badSplitValues := helmValues(t, map[string]any{
		"sendingQueue": map[string]any{
			"sizer": "items",
			"batch": map[string]any{
				"enabled": true,
				"sizer":   "items",
				"minSize": int64(1000),
				"maxSize": int64(4000),
			},
		},
	})
	if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", badSplitValues); err == nil {
		t.Fatal("negative control failed: configmap.yaml accepted sendingQueue.batch.maxSize > 0 with synthesized log insert IDs enabled")
	}

	explicitUpstreamIDValues := helmValues(t, map[string]any{
		"bigquery": map[string]any{
			"logs": map[string]any{
				"synthesizeInsertID": false,
			},
		},
		"sendingQueue": map[string]any{
			"sizer": "requests",
			"batch": map[string]any{
				"enabled": true,
				"sizer":   "items",
				"minSize": int64(1000),
				"maxSize": int64(4000),
			},
		},
	})
	if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", explicitUpstreamIDValues); err != nil {
		t.Fatalf("configmap.yaml rejected sendingQueue.batch.maxSize > 0 when bigquery.logs.synthesizeInsertID=false: %v", err)
	}
}

func TestHelmHighVolumeLogsOversizedBatchAndRetryBurstZeroDrops(t *testing.T) {
	preset := testsupport.ParseYAMLMap(t, helmChartDir+"/values-high-volume-logs.yaml", testsupport.ReadRepoText(t, helmChartDir+"/values-high-volume-logs.yaml"))
	merged := helmValues(t, preset)
	doc := helmCollectorConfigWithValues(t, merged)
	cfg := decodeExporterConfig(t, "values-high-volume-logs.yaml", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))

	// (a) Single oversized batch (>10,000 records: 15,000 identical logs) on an
	// empty queue must enqueue and export all 15,000 rows with 15,000 distinct
	// synthesized insert_ids and 0 drops.
	t.Run("single_oversized_batch_15000_records_on_empty_queue", func(t *testing.T) {
		totalRows, distinctIDs := exportIdenticalLogsAndCountDistinctInsertIDs(t, cfg, 15000)
		if totalRows != 15000 || distinctIDs != 15000 {
			t.Fatalf("oversized single batch exported (%d rows, %d distinct IDs), want (15000, 15000)", totalRows, distinctIDs)
		}

		// Negative control: under sizer="items" with queue_size=10000, a single
		// 15,000-record batch exceeds queue capacity (15,000 > 10,000) and is
		// immediately rejected on an empty queue.
		srv := bqfake.NewServer(t)
		badCfg := decodeExporterConfig(t, "values-high-volume-logs.yaml", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		configureFakeLogsEndpoint(badCfg, srv)
		q := *badCfg.QueueSettings.Get()
		q.StorageID = configoptional.None[configstorage.ID]()
		if err := q.Sizer.UnmarshalText([]byte("items")); err != nil {
			t.Fatalf("UnmarshalText(items): %v", err)
		}
		q.QueueSize = 10000
		*badCfg.QueueSettings.Get() = q

		ctx := context.Background()
		exp, err := bigqueryexporter.CreateLogsExporter(ctx, exportertest.NewNopSettings(metadata.Type), badCfg)
		if err != nil {
			t.Fatalf("CreateLogsExporter: %v", err)
		}
		if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		ts := pcommon.NewTimestampFromTime(time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC))
		for range 15000 {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(ts)
			lr.Body().SetStr("oversized batch record")
		}
		if err := exp.ConsumeLogs(ctx, ld); err == nil {
			t.Fatal("negative control failed: sizer=items with queue_size=10000 accepted a 15,000-record batch")
		}
		if err := exp.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if got := srv.RowCount("otel_logs"); got != 0 {
			t.Fatalf("negative control wrote %d rows, want 0", got)
		}
	})

	// (b) Multi-batch burst while all 8 consumer workers are parked in retry
	// backoff on retryable errors: 8 initial batches park the 8 workers on
	// Unavailable faults, then 16 additional batches (24 batches * 1,500 logs =
	// 36,000 records total) arrive while the workers are still parked. All 24
	// batches must enqueue with 0 immediate rejections and drain completely once
	// the transient faults clear.
	t.Run("multi_batch_burst_while_8_workers_parked_on_retryable_errors", func(t *testing.T) {
		srv := bqfake.NewServer(t)
		for range 8 {
			srv.EnqueueFault(bqfake.Fault{
				Mode:  bqfake.FaultUnavailable,
				Table: "otel_logs",
			})
		}

		cfgCopy := decodeExporterConfig(t, "values-high-volume-logs.yaml", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		configureFakeLogsEndpoint(cfgCopy, srv)
		cfgCopy.BackOffConfig.InitialInterval = 150 * time.Millisecond
		cfgCopy.BackOffConfig.RandomizationFactor = 0
		q := *cfgCopy.QueueSettings.Get()
		q.StorageID = configoptional.None[configstorage.ID]()
		*cfgCopy.QueueSettings.Get() = q

		ctx := context.Background()
		exp, err := bigqueryexporter.CreateLogsExporter(ctx, exportertest.NewNopSettings(metadata.Type), cfgCopy)
		if err != nil {
			t.Fatalf("CreateLogsExporter: %v", err)
		}
		if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		// A failed assertion below must still stop the exporter's retrying
		// workers before the fake server's own cleanup closes it, or Close
		// waits on their streams. Cleanups run last-registered first, and the
		// bounded context keeps a stuck Shutdown from hanging the test binary.
		shutdown := sync.OnceValue(func() error {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			return exp.Shutdown(shutdownCtx)
		})
		t.Cleanup(func() { _ = shutdown() })

		makeBatch := func(batchIdx, recordsPerBatch int) plog.Logs {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "edge-proxy")
			sl := rl.ScopeLogs().AppendEmpty()
			ts := pcommon.NewTimestampFromTime(time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC))
			for i := range recordsPerBatch {
				lr := sl.LogRecords().AppendEmpty()
				lr.SetTimestamp(ts)
				lr.SetSeverityNumber(plog.SeverityNumberInfo)
				lr.Body().SetStr("GET /burst 200")
				lr.Attributes().PutInt("batch_idx", int64(batchIdx))
				lr.Attributes().PutInt("record_idx", int64(i))
			}
			return ld
		}

		const (
			workerCount     = 8
			burstBatches    = 16
			totalBatches    = workerCount + burstBatches
			recordsPerBatch = 1500
			wantTotalRows   = totalBatches * recordsPerBatch
		)

		// Dispatch 8 batches to park all 8 workers in retry backoff on the 8
		// Unavailable faults.
		for b := range workerCount {
			if err := exp.ConsumeLogs(ctx, makeBatch(b, recordsPerBatch)); err != nil {
				t.Fatalf("ConsumeLogs(initial worker batch %d): %v", b, err)
			}
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			_, reqs, _ := srv.Counts()
			if reqs >= workerCount {
				break
			}
			if time.Now().After(deadline) {
				_, reqs, _ := srv.Counts()
				t.Fatalf("timed out waiting for %d workers to hit initial Unavailable faults (got %d requests)", workerCount, reqs)
			}
			time.Sleep(2 * time.Millisecond)
		}

		// While all 8 workers are parked in retry backoff, send a 16-batch burst
		// (24,000 more records; 36,000 total in-flight + queued).
		for b := workerCount; b < totalBatches; b++ {
			if err := exp.ConsumeLogs(ctx, makeBatch(b, recordsPerBatch)); err != nil {
				t.Fatalf("ConsumeLogs(burst batch %d while workers parked): %v", b, err)
			}
		}

		// Wait for retry backoff to clear and drain all 36,000 rows before
		// calling Shutdown (Shutdown cancels active retry sleeps). The drain
		// takes well under a second on an idle machine; the deadline leaves
		// room for a loaded CI runner.
		drainDeadline := time.Now().Add(20 * time.Second)
		for srv.RowCount("otel_logs") < wantTotalRows {
			if time.Now().After(drainDeadline) {
				t.Fatalf("timed out waiting for %d rows to drain after retry burst; got %d", wantTotalRows, srv.RowCount("otel_logs"))
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := shutdown(); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if got := srv.RowCount("otel_logs"); got != wantTotalRows {
			t.Fatalf("drained row count = %d, want %d (zero drops)", got, wantTotalRows)
		}

		// Negative control: with sizer="items" and queue_size=10000, the same
		// 1,500-record batches overflow the 10,000-item limit on batch #7
		// (7 * 1,500 = 10,500 > 10,000) while workers are parked on retry backoff.
		badSrv := bqfake.NewServer(t)
		for range workerCount {
			badSrv.EnqueueFault(bqfake.Fault{
				Mode:  bqfake.FaultUnavailable,
				Table: "otel_logs",
			})
		}
		badCfg := decodeExporterConfig(t, "values-high-volume-logs.yaml", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		configureFakeLogsEndpoint(badCfg, badSrv)
		badCfg.BackOffConfig.InitialInterval = 2 * time.Second
		badQ := *badCfg.QueueSettings.Get()
		badQ.StorageID = configoptional.None[configstorage.ID]()
		if err := badQ.Sizer.UnmarshalText([]byte("items")); err != nil {
			t.Fatalf("UnmarshalText(items): %v", err)
		}
		badQ.QueueSize = 10000
		*badCfg.QueueSettings.Get() = badQ

		badExp, err := bigqueryexporter.CreateLogsExporter(ctx, exportertest.NewNopSettings(metadata.Type), badCfg)
		if err != nil {
			t.Fatalf("CreateLogsExporter: %v", err)
		}
		if err := badExp.Start(ctx, componenttest.NewNopHost()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		badShutdown := sync.OnceValue(func() error {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			return badExp.Shutdown(shutdownCtx)
		})
		t.Cleanup(func() { _ = badShutdown() })
		var overflowErr error
		for b := range totalBatches {
			if err := badExp.ConsumeLogs(ctx, makeBatch(b, recordsPerBatch)); err != nil {
				overflowErr = err
				break
			}
		}
		_ = badShutdown()
		if overflowErr == nil {
			t.Fatal("negative control failed: sizer=items with queue_size=10000 accepted 36,000 in-flight/queued items without overflowing")
		}
	})
}

func TestHelmSendingQueueBatchMinSizeAndMaxSizeValidation(t *testing.T) {
	// 1. Setting bigquery.logs.synthesizeInsertID=false and
	// sendingQueue.batch.maxSize=4000 (with default minSize=0 in values.yaml or
	// with minSize omitted from values) must explicitly render min_size: 0,
	// pass both cfg.Validate() and confmap.Validate(cfg), and start/export
	// cleanly through a real CreateLogsExporter.
	for _, omitMinSize := range []bool{false, true} {
		name := "default_minSize_zero"
		if omitMinSize {
			name = "omitted_minSize_defaults_to_zero"
		}
		t.Run(name, func(t *testing.T) {
			values := helmValues(t, map[string]any{
				"bigquery": map[string]any{
					"logs": map[string]any{
						"synthesizeInsertID": false,
					},
				},
				"sendingQueue": map[string]any{
					"batch": map[string]any{
						"enabled": true,
						"maxSize": int64(4000),
					},
				},
			})
			if omitMinSize {
				delete(values["sendingQueue"].(map[string]any)["batch"].(map[string]any), "minSize")
			}

			doc := helmCollectorConfigWithValues(t, values)
			if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "sending_queue", "batch", "min_size"); got != 0 {
				t.Fatalf("rendered sending_queue.batch.min_size = %#v, want explicit 0", got)
			}
			if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "sending_queue", "batch", "max_size"); got != 4000 {
				t.Fatalf("rendered sending_queue.batch.max_size = %#v, want 4000", got)
			}

			cfg := decodeExporterConfig(t, name, exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
			if cfg.Logs.SynthesizeInsertID {
				t.Fatalf("cfg.Logs.SynthesizeInsertID = true, want false")
			}
			batchCfg := cfg.QueueSettings.Get().Batch.Get()
			if batchCfg.MinSize != 0 || batchCfg.MaxSize != 4000 {
				t.Fatalf("decoded batch (MinSize, MaxSize) = (%d, %d), want (0, 4000)", batchCfg.MinSize, batchCfg.MaxSize)
			}

			srv := bqfake.NewServer(t)
			cfgCopy := *cfg
			configureFakeLogsEndpoint(&cfgCopy, srv)
			ctx := context.Background()
			exp, err := bigqueryexporter.CreateLogsExporter(ctx, exportertest.NewNopSettings(metadata.Type), &cfgCopy)
			if err != nil {
				t.Fatalf("CreateLogsExporter: %v", err)
			}
			if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			ld := plog.NewLogs()
			lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.NewTimestampFromTime(time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)))
			lr.Body().SetStr("upstream-id-log")
			lr.Attributes().PutStr("logging.googleapis.com/insertId", "up-1")
			if err := exp.ConsumeLogs(ctx, ld); err != nil {
				t.Fatalf("ConsumeLogs: %v", err)
			}
			if err := exp.Shutdown(ctx); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}
			if got := srv.RowCount("otel_logs"); got != 1 {
				t.Fatalf("exported %d rows, want 1", got)
			}
		})
	}

	// 2. Negative control: minSize=8192 with maxSize=4000 must fail both
	// configmap.yaml template rendering AND Collector confmap.Validate(cfg).
	badMinGreaterThanMaxValues := helmValues(t, map[string]any{
		"bigquery": map[string]any{
			"logs": map[string]any{
				"synthesizeInsertID": false,
			},
		},
		"sendingQueue": map[string]any{
			"batch": map[string]any{
				"enabled": true,
				"minSize": int64(8192),
				"maxSize": int64(4000),
			},
		},
	})
	if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", badMinGreaterThanMaxValues); err == nil {
		t.Fatal("negative control failed: configmap.yaml accepted sendingQueue.batch.minSize (8192) > maxSize (4000)")
	}

	rawInvalidCfg := bigqueryexporter.CreateDefaultConfig().(*bigqueryexporter.Config)
	rawInvalidCfg.Project = "my-project"
	rawInvalidCfg.Dataset = "otel"
	rawInvalidCfg.Logs.SynthesizeInsertID = false
	batch := rawInvalidCfg.QueueSettings.Get().Batch.GetOrInsertDefault()
	batch.MinSize = 8192
	batch.MaxSize = 4000
	if err := confmap.Validate(rawInvalidCfg); err == nil {
		t.Fatal("negative control failed: confmap.Validate accepted sending_queue.batch.min_size (8192) > max_size (4000)")
	}

	// 3. Nil-safety under missingkey=zero when optional sub-maps (sendingQueue,
	// sendingQueue.batch, bigquery.logs.synthesizeInsertID, autoscaling.behavior)
	// are omitted from Values.
	noSendingQueueValues := helmValues(t, nil)
	delete(noSendingQueueValues, "sendingQueue")
	delete(noSendingQueueValues["bigquery"].(map[string]any)["logs"].(map[string]any), "synthesizeInsertID")
	if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", noSendingQueueValues); err != nil {
		t.Fatalf("configmap.yaml failed under missingkey=zero when sendingQueue and synthesizeInsertID are omitted: %v", err)
	}
	noBehaviorValues := helmValues(t, map[string]any{
		"autoscaling": map[string]any{"enabled": true},
	})
	delete(noBehaviorValues["autoscaling"].(map[string]any), "behavior")
	if _, err := renderHelmTemplateWithValuesErr(t, "hpa.yaml", noBehaviorValues); err != nil {
		t.Fatalf("hpa.yaml failed under missingkey=zero when autoscaling.behavior is omitted: %v", err)
	}
}

// helmValuesEdit changes a complete Values map the way a missing or null
// values block reaches the templates.
type helmValuesEdit func(t *testing.T, values map[string]any)

// helmDrop deletes the key at path, as `helm upgrade --reuse-values` does for
// a block the old release never had and as `--set <path>=null` does for any
// block (Helm deletes a key whose user-supplied value is null).
func helmDrop(path ...string) helmValuesEdit {
	return func(t *testing.T, values map[string]any) {
		t.Helper()
		parent := values
		for _, key := range path[:len(path)-1] {
			next, ok := parent[key].(map[string]any)
			if !ok {
				t.Fatalf("values have no map at %q in %v", key, path)
			}
			parent = next
		}
		delete(parent, path[len(path)-1])
	}
}

// helmSet sets the value at path, creating maps on the way.
func helmSet(value any, path ...string) helmValuesEdit {
	return func(t *testing.T, values map[string]any) {
		t.Helper()
		parent := values
		for _, key := range path[:len(path)-1] {
			next, ok := parent[key].(map[string]any)
			if !ok {
				next = map[string]any{}
				parent[key] = next
			}
			parent = next
		}
		parent[path[len(path)-1]] = value
	}
}

// The emulation must reproduce the failure Helm v3.4.1 reports for a guard
// that relies on and short-circuiting, or the nil-safety tests below prove
// nothing about that release.
func TestHelmFuncsEvaluateEveryAndOrArgumentLikeHelm341(t *testing.T) {
	for _, src := range []string{
		`{{ if and (hasKey .Values "x") .Values.x.y }}set{{ end }}`,
		`{{ if or (not (hasKey .Values "x")) .Values.x.y }}unset{{ end }}`,
	} {
		tmpl, err := template.New("guard").Option("missingkey=zero").Funcs(helmFuncs).Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		err = tmpl.Execute(io.Discard, map[string]any{"Values": map[string]any{}})
		if err == nil || !strings.Contains(err.Error(), "nil pointer evaluating interface {}.y") {
			t.Errorf("%s with no x: err = %v, want the nil pointer error Helm v3.4.1 reports", src, err)
		}
	}
	funcs := template.FuncMap{"default": func(def, val any) any {
		if val == nil {
			return def
		}
		return val
	}}
	for k, v := range helmFuncs {
		funcs[k] = v
	}
	tmpl := template.Must(template.New("bound").Option("missingkey=zero").Funcs(funcs).Parse(
		`{{ $x := .Values.x | default dict }}{{ if and (hasKey $x "y") $x.y }}set{{ else }}unset{{ end }}`))
	var out strings.Builder
	if err := tmpl.Execute(&out, map[string]any{"Values": map[string]any{}}); err != nil || out.String() != "unset" {
		t.Errorf("default dict binding = (%q, %v), want (\"unset\", nil)", out.String(), err)
	}
}

// Every template renders when a values block is missing or null: a release
// installed before persistence, autoscaling, sendingQueue, and
// write.backpressure existed keeps its old values on `helm upgrade
// --reuse-values`, and `--set persistence=null` removes a block the same way.
// CI renders the legacy reuse-values block drops with real Helm v3.4.1 and the
// latest Helm; this Go test additionally covers the opt-in config-parity and HA
// blocks under the same Helm v3.4.1 eager-and/or semantics.
func TestHelmTemplatesRenderWithMissingOrNullValueBlocks(t *testing.T) {
	templates := []string{"configmap.yaml", "deployment.yaml", "hpa.yaml", "networkpolicy.yaml", "pdb.yaml", "pvc.yaml", "service.yaml"}
	preReuseValues := []helmValuesEdit{
		helmDrop("persistence"), helmDrop("autoscaling"), helmDrop("sendingQueue"),
		helmDrop("terminationGracePeriodSeconds"), helmDrop("write", "backpressure"),
		helmDrop("telemetry"), helmDrop("credentials"), helmDrop("endpoint"),
		helmDrop("limits"), helmDrop("pipelines"), helmDrop("trimAccessLogs"),
		helmDrop("podDisruptionBudget"), helmDrop("networkPolicy"), helmDrop("topologySpreadConstraints"),
	}
	for _, tc := range []struct {
		name  string
		edits []helmValuesEdit
		// kind is the workload deployment.yaml renders.
		kind string
		// hpaKind is the HPA scale target, or "" when hpa.yaml renders empty.
		hpaKind string
		// fileStorage reports whether the ConfigMap wires file_storage.
		fileStorage bool
	}{
		{name: "values of a release installed before persistence and autoscaling", edits: preReuseValues, kind: "Deployment"},
		{name: "same, with persistentQueue enabled", edits: append(slices.Clone(preReuseValues), helmSet(true, "persistentQueue", "enabled")), kind: "StatefulSet", fileStorage: true},
		{name: "persistence omitted", edits: []helmValuesEdit{helmDrop("persistence")}, kind: "Deployment"},
		{name: "persistence null", edits: []helmValuesEdit{helmSet(nil, "persistence")}, kind: "Deployment"},
		{name: "autoscaling omitted", edits: []helmValuesEdit{helmDrop("autoscaling")}, kind: "Deployment"},
		{name: "autoscaling null", edits: []helmValuesEdit{helmSet(nil, "autoscaling")}, kind: "Deployment"},
		{name: "persistence and autoscaling null", edits: []helmValuesEdit{helmSet(nil, "persistence"), helmSet(nil, "autoscaling")}, kind: "Deployment"},
		{name: "persistentQueue omitted", edits: []helmValuesEdit{helmDrop("persistentQueue")}, kind: "Deployment"},
		{name: "persistentQueue null", edits: []helmValuesEdit{helmSet(nil, "persistentQueue")}, kind: "Deployment"},
		{name: "persistentQueue null with autoscaling enabled", edits: []helmValuesEdit{helmSet(nil, "persistentQueue"), helmSet(true, "autoscaling", "enabled")}, kind: "Deployment", hpaKind: "Deployment"},
		{name: "persistentQueue enabled with persistence and autoscaling null", edits: []helmValuesEdit{helmSet(nil, "persistence"), helmSet(nil, "autoscaling"), helmSet(true, "persistentQueue", "enabled")}, kind: "StatefulSet", fileStorage: true},
		{name: "persistence enabled with autoscaling omitted", edits: []helmValuesEdit{helmDrop("autoscaling"), helmSet(true, "persistence", "enabled")}, kind: "Deployment", fileStorage: true},
		{name: "autoscaling enabled without behavior", edits: []helmValuesEdit{helmSet(true, "autoscaling", "enabled"), helmDrop("autoscaling", "behavior")}, kind: "Deployment", hpaKind: "Deployment"},
		{name: "autoscaling enabled with persistence null", edits: []helmValuesEdit{helmSet(nil, "persistence"), helmSet(true, "autoscaling", "enabled")}, kind: "Deployment", hpaKind: "Deployment"},
		{name: "sendingQueue.batch omitted", edits: []helmValuesEdit{helmDrop("sendingQueue", "batch")}, kind: "Deployment"},
		{name: "write.backpressure null", edits: []helmValuesEdit{helmSet(nil, "write", "backpressure")}, kind: "Deployment"},
		{name: "bigquery.logs null", edits: []helmValuesEdit{helmSet(nil, "bigquery", "logs")}, kind: "Deployment"},
		{name: "bigquery.traces and bigquery.metrics null", edits: []helmValuesEdit{helmSet(nil, "bigquery", "traces"), helmSet(nil, "bigquery", "metrics")}, kind: "Deployment"},
		{name: "offload, quarantine, and redaction null", edits: []helmValuesEdit{helmSet(nil, "offload"), helmSet(nil, "quarantine"), helmSet(nil, "redaction")}, kind: "Deployment"},
		{name: "healthCheck omitted", edits: []helmValuesEdit{helmDrop("healthCheck")}, kind: "Deployment"},
		{name: "healthCheck null with persistentQueue enabled", edits: []helmValuesEdit{helmSet(nil, "healthCheck"), helmSet(true, "persistentQueue", "enabled")}, kind: "StatefulSet", fileStorage: true},
		{name: "telemetry omitted", edits: []helmValuesEdit{helmDrop("telemetry")}, kind: "Deployment"},
		{name: "telemetry null", edits: []helmValuesEdit{helmSet(nil, "telemetry")}, kind: "Deployment"},
		{name: "telemetry.metrics null with persistentQueue enabled", edits: []helmValuesEdit{helmSet(nil, "telemetry", "metrics"), helmSet(true, "persistentQueue", "enabled")}, kind: "StatefulSet", fileStorage: true},
		{name: "persistentQueue.serviceName omitted with persistentQueue enabled", edits: []helmValuesEdit{helmDrop("persistentQueue", "serviceName"), helmSet(true, "persistentQueue", "enabled")}, kind: "StatefulSet", fileStorage: true},
		{name: "persistentQueue.serviceName null with persistentQueue enabled", edits: []helmValuesEdit{helmSet(nil, "persistentQueue", "serviceName"), helmSet(true, "persistentQueue", "enabled")}, kind: "StatefulSet", fileStorage: true},
		// The receivers cases with persistentQueue enabled are regression
		// coverage for the StatefulSet path: the templates already rendered
		// them when the cases were added, so they do not prove a template fix.
		{name: "receivers omitted falls back to default OTLP ports", edits: []helmValuesEdit{helmDrop("receivers")}, kind: "Deployment"},
		{name: "receivers_omitted_persistent_queue_enabled", edits: []helmValuesEdit{helmDrop("receivers"), helmSet(true, "persistentQueue", "enabled")}, kind: "StatefulSet", fileStorage: true},
		{name: "receivers null falls back to default OTLP ports", edits: []helmValuesEdit{helmSet(nil, "receivers")}, kind: "Deployment"},
		{name: "receivers null with persistentQueue enabled falls back to default OTLP ports", edits: []helmValuesEdit{helmSet(nil, "receivers"), helmSet(true, "persistentQueue", "enabled")}, kind: "StatefulSet", fileStorage: true},
		{name: "receivers.grpc and receivers.http null fall back to default OTLP ports", edits: []helmValuesEdit{helmSet(nil, "receivers", "grpc"), helmSet(nil, "receivers", "http")}, kind: "Deployment"},
		{name: "receivers.grpc and receivers.http empty maps fall back to default OTLP ports", edits: []helmValuesEdit{helmSet(map[string]any{}, "receivers", "grpc"), helmSet(map[string]any{}, "receivers", "http")}, kind: "Deployment"},
		{name: "receivers.grpc and receivers.http empty maps with persistentQueue enabled fall back to default OTLP ports", edits: []helmValuesEdit{helmSet(map[string]any{}, "receivers", "grpc"), helmSet(map[string]any{}, "receivers", "http"), helmSet(true, "persistentQueue", "enabled")}, kind: "StatefulSet", fileStorage: true},
		{name: "credentials, endpoint, limits, and write.keepalive null", edits: []helmValuesEdit{helmSet(nil, "credentials"), helmSet(nil, "endpoint"), helmSet(nil, "limits"), helmSet(nil, "write", "keepalive")}, kind: "Deployment"},
		{name: "endpoint.tls null", edits: []helmValuesEdit{helmSet(nil, "endpoint", "tls")}, kind: "Deployment"},
		{name: "pipelines and trimAccessLogs omitted", edits: []helmValuesEdit{helmDrop("pipelines"), helmDrop("trimAccessLogs")}, kind: "Deployment"},
		{name: "pipelines and trimAccessLogs null", edits: []helmValuesEdit{helmSet(nil, "pipelines"), helmSet(nil, "trimAccessLogs")}, kind: "Deployment"},
		{name: "podDisruptionBudget, networkPolicy, and topologySpreadConstraints null", edits: []helmValuesEdit{helmSet(nil, "podDisruptionBudget"), helmSet(nil, "networkPolicy"), helmSet(nil, "topologySpreadConstraints")}, kind: "Deployment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := helmValues(t, nil)
			for _, edit := range tc.edits {
				edit(t, values)
			}
			rendered := map[string]string{}
			for _, tmpl := range templates {
				out, err := renderHelmTemplateWithValuesErr(t, tmpl, values)
				if err != nil {
					t.Fatalf("rendering %s: %v", tmpl, err)
				}
				if strings.Contains(out, "<no value>") {
					t.Errorf("%s has an undefined value:\n%s", tmpl, out)
				}
				rendered[tmpl] = out
			}
			deployDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", rendered["deployment.yaml"])
			if got := deployDoc["kind"]; got != tc.kind {
				t.Errorf("deployment.yaml kind = %v, want %s", got, tc.kind)
			}
			containers, _ := testsupport.YAMLPath(deployDoc, "spec", "template", "spec", "containers").([]any)
			if len(containers) != 1 {
				t.Fatalf("deployment.yaml containers = %d, want 1", len(containers))
			}
			cPorts, _ := testsupport.YAMLPath(containers[0], "ports").([]any)
			for _, want := range []struct {
				name string
				port int
			}{
				{name: "otlp-grpc", port: 4317},
				{name: "otlp-http", port: 4318},
			} {
				if mp, ok := findPortEntry(cPorts, want.name); !ok || mp["containerPort"] != want.port {
					t.Errorf("deployment.yaml containerPort %s = %v (found=%v), want %d", want.name, mp, ok, want.port)
				}
			}

			svcDocs := parseMultiDocYAML(t, tc.name+" service.yaml", rendered["service.yaml"])
			wantSvcs := 1
			if tc.kind == "StatefulSet" {
				wantSvcs = 2
			}
			if len(svcDocs) != wantSvcs {
				t.Fatalf("service.yaml rendered %d Services, want %d", len(svcDocs), wantSvcs)
			}
			for svcIdx, svcDoc := range svcDocs {
				sPorts, _ := testsupport.YAMLPath(svcDoc, "spec", "ports").([]any)
				for _, want := range []struct {
					name string
					port int
				}{
					{name: "otlp-grpc", port: 4317},
					{name: "otlp-http", port: 4318},
				} {
					if mp, ok := findPortEntry(sPorts, want.name); !ok || mp["port"] != want.port || mp["targetPort"] != want.name {
						t.Errorf("Service[%d] port %s = %v (found=%v), want port=%d targetPort=%s", svcIdx, want.name, mp, ok, want.port, want.name)
					}
				}
			}

			if tc.hpaKind == "" {
				if got := strings.TrimSpace(rendered["hpa.yaml"]); got != "" {
					t.Errorf("hpa.yaml rendered with autoscaling off:\n%s", got)
				}
			} else if got := testsupport.YAMLPath(testsupport.ParseYAMLMap(t, "hpa.yaml", rendered["hpa.yaml"]), "spec", "scaleTargetRef", "kind"); got != tc.hpaKind {
				t.Errorf("hpa.yaml scaleTargetRef.kind = %v, want %s", got, tc.hpaKind)
			}
			doc := helmCollectorConfigFromManifest(t, rendered["configmap.yaml"])
			if got := testsupport.YAMLPath(doc, "receivers", "otlp", "protocols", "grpc", "endpoint"); got != "0.0.0.0:4317" {
				t.Errorf("configmap.yaml grpc endpoint = %v, want 0.0.0.0:4317", got)
			}
			if got := testsupport.YAMLPath(doc, "receivers", "otlp", "protocols", "http", "endpoint"); got != "0.0.0.0:4318" {
				t.Errorf("configmap.yaml http endpoint = %v, want 0.0.0.0:4318", got)
			}
			if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "sending_queue", "storage") == "file_storage"; got != tc.fileStorage {
				t.Errorf("sending_queue.storage is file_storage = %v, want %v", got, tc.fileStorage)
			}
			decodeExporterConfig(t, tc.name, exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		})
	}

	// File storage keeps its queue in persistentQueue.mountPath, so turning
	// persistence on with persistentQueue removed fails with a message that
	// says so instead of a nil pointer.
	values := helmValues(t, nil)
	helmSet(nil, "persistentQueue")(t, values)
	helmSet(true, "persistence", "enabled")(t, values)
	if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", values); err == nil ||
		!strings.Contains(err.Error(), "persistentQueue.mountPath must be set") {
		t.Errorf("configmap.yaml with persistence on and persistentQueue null: err = %v, want the mountPath guard", err)
	}
}

// A block that is missing or null renders as empty, so the values a resource
// cannot do without get their own guards: an HPA needs both replica bounds,
// and a claim or volume the chart creates needs its access modes and size.
// Without them, Kubernetes would refuse the manifest instead of the render
// failing with a message.
func TestHelmFailGuardsForMissingRequiredValues(t *testing.T) {
	for _, tc := range []struct {
		name     string
		template string
		edits    []helmValuesEdit
		// wantErr is the guard message, or "" when the template must render.
		wantErr string
	}{
		{name: "autoscaling defaults render", template: "hpa.yaml", edits: []helmValuesEdit{helmSet(true, "autoscaling", "enabled")}},
		{name: "minReplicas omitted", template: "hpa.yaml", edits: []helmValuesEdit{helmSet(true, "autoscaling", "enabled"), helmDrop("autoscaling", "minReplicas")}, wantErr: "autoscaling.minReplicas must be set"},
		{name: "minReplicas empty", template: "hpa.yaml", edits: []helmValuesEdit{helmSet(true, "autoscaling", "enabled"), helmSet("", "autoscaling", "minReplicas")}, wantErr: "autoscaling.minReplicas must be set"},
		{name: "maxReplicas null", template: "hpa.yaml", edits: []helmValuesEdit{helmSet(true, "autoscaling", "enabled"), helmSet(nil, "autoscaling", "maxReplicas")}, wantErr: "autoscaling.maxReplicas must be set"},
		{name: "autoscaling enabled on values from before autoscaling existed", template: "hpa.yaml", edits: []helmValuesEdit{helmDrop("autoscaling"), helmSet(true, "autoscaling", "enabled")}, wantErr: "autoscaling.minReplicas must be set"},
		{name: "persistence defaults render", template: "pvc.yaml", edits: []helmValuesEdit{helmSet(true, "persistence", "enabled")}},
		{name: "accessModes omitted", template: "pvc.yaml", edits: []helmValuesEdit{helmSet(true, "persistence", "enabled"), helmDrop("persistence", "accessModes")}, wantErr: "persistence.accessModes must list at least one access mode"},
		{name: "accessModes empty", template: "pvc.yaml", edits: []helmValuesEdit{helmSet(true, "persistence", "enabled"), helmSet([]any{}, "persistence", "accessModes")}, wantErr: "persistence.accessModes must list at least one access mode"},
		{name: "size omitted", template: "pvc.yaml", edits: []helmValuesEdit{helmSet(true, "persistence", "enabled"), helmDrop("persistence", "size")}, wantErr: "persistence.size must be set"},
		{name: "size empty", template: "pvc.yaml", edits: []helmValuesEdit{helmSet(true, "persistence", "enabled"), helmSet("", "persistence", "size")}, wantErr: "persistence.size must be set"},
		{name: "persistence enabled on values from before persistence existed", template: "pvc.yaml", edits: []helmValuesEdit{helmDrop("persistence"), helmSet(true, "persistence", "enabled")}, wantErr: "persistence.accessModes must list at least one access mode"},
		{name: "existing claim needs neither", template: "pvc.yaml", edits: []helmValuesEdit{helmSet(true, "persistence", "enabled"), helmSet("claim", "persistence", "existingClaim"), helmDrop("persistence", "accessModes"), helmDrop("persistence", "size")}},
		{name: "persistentQueue defaults render", template: "deployment.yaml", edits: []helmValuesEdit{helmSet(true, "persistentQueue", "enabled")}},
		{name: "persistentQueue size omitted", template: "deployment.yaml", edits: []helmValuesEdit{helmSet(true, "persistentQueue", "enabled"), helmDrop("persistentQueue", "size")}, wantErr: "persistentQueue.size must be set"},
		{name: "persistentQueue size empty", template: "deployment.yaml", edits: []helmValuesEdit{helmSet(true, "persistentQueue", "enabled"), helmSet("", "persistentQueue", "size")}, wantErr: "persistentQueue.size must be set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := helmValues(t, nil)
			for _, edit := range tc.edits {
				edit(t, values)
			}
			out, err := renderHelmTemplateWithValuesErr(t, tc.template, values)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("rendering %s: %v", tc.template, err)
				}
				if strings.Contains(out, "<no value>") {
					t.Errorf("%s has an undefined value:\n%s", tc.template, out)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("rendering %s: err = %v, want the guard %q", tc.template, err, tc.wantErr)
			}
		})
	}
}

// The batch-split guard and the rendered synthesize_insert_id read
// bigquery.logs.synthesizeInsertID the same way: only a case-insensitive
// "false" turns synthesis off, so "FALSE" allows sendingQueue.batch.maxSize
// > 0 and renders synthesize_insert_id: false, while anything else keeps
// synthesis on and the guard refuses the split.
func TestHelmSynthesizeInsertIDSpellingsAgreeWithBatchSplitGuard(t *testing.T) {
	for _, tc := range []struct {
		value      any
		synthesize bool
	}{
		{false, false}, {"false", false}, {"FALSE", false}, {"False", false},
		{true, true}, {"true", true}, {"TRUE", true}, {nil, true}, {"", true}, {"no", true},
	} {
		t.Run(fmt.Sprintf("%T(%v)", tc.value, tc.value), func(t *testing.T) {
			values := helmValues(t, map[string]any{
				"bigquery": map[string]any{"logs": map[string]any{"synthesizeInsertID": tc.value}},
				"sendingQueue": map[string]any{"batch": map[string]any{
					"enabled": true,
					"maxSize": int64(4000),
				}},
			})
			out, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", values)
			if tc.synthesize {
				if err == nil || !strings.Contains(err.Error(), "sendingQueue.batch.maxSize > 0 splits log batches") {
					t.Fatalf("err = %v, want the batch-split guard while synthesis stays on", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("configmap.yaml refused maxSize 4000 with synthesis off: %v", err)
			}
			doc := helmCollectorConfigFromManifest(t, out)
			if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "logs", "synthesize_insert_id"); got != false {
				t.Errorf("rendered logs.synthesize_insert_id = %#v, want false", got)
			}
			if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "sending_queue", "batch", "max_size"); got != 4000 {
				t.Errorf("rendered sending_queue.batch.max_size = %#v, want 4000", got)
			}
			cfg := decodeExporterConfig(t, "synthesizeInsertID", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
			if cfg.Logs.SynthesizeInsertID {
				t.Error("decoded Logs.SynthesizeInsertID = true, want false")
			}
		})
	}
}

func TestHelmPersistentQueueDisablesHPAScaleDown(t *testing.T) {
	// 1. High-volume logs preset must render selectPolicy: Disabled under behavior.scaleDown.
	preset := testsupport.ParseYAMLMap(t, helmChartDir+"/values-high-volume-logs.yaml", testsupport.ReadRepoText(t, helmChartDir+"/values-high-volume-logs.yaml"))
	hvHPA := testsupport.ParseYAMLMap(t, "high-volume hpa.yaml", renderHelmTemplateWithValues(t, "hpa.yaml", helmValues(t, preset)))
	if got := testsupport.YAMLPath(hvHPA, "spec", "behavior", "scaleDown", "selectPolicy"); got != "Disabled" {
		t.Errorf("values-high-volume-logs.yaml HPA spec.behavior.scaleDown.selectPolicy = %v, want Disabled", got)
	}

	// 2. Enabling persistentQueue + autoscaling on default values automatically defaults scaleDown.selectPolicy to Disabled.
	autoDisabledValues := helmValues(t, map[string]any{
		"persistentQueue": map[string]any{"enabled": true},
		"autoscaling":     map[string]any{"enabled": true},
	})
	autoHPA := testsupport.ParseYAMLMap(t, "persistentQueue hpa.yaml", renderHelmTemplateWithValues(t, "hpa.yaml", autoDisabledValues))
	if got := testsupport.YAMLPath(autoHPA, "spec", "behavior", "scaleDown", "selectPolicy"); got != "Disabled" {
		t.Errorf("persistentQueue+autoscaling HPA spec.behavior.scaleDown.selectPolicy = %v, want Disabled", got)
	}

	// 3. Stateless Deployment HPA keeps normal scaleDown behavior (selectPolicy unset) by default,
	// and honors an explicit selectPolicy: Disabled override when operators opt out of stateless scale-in.
	statelessValues := helmValues(t, map[string]any{
		"autoscaling": map[string]any{"enabled": true},
	})
	statelessHPA := testsupport.ParseYAMLMap(t, "stateless hpa.yaml", renderHelmTemplateWithValues(t, "hpa.yaml", statelessValues))
	if got := testsupport.YAMLPath(statelessHPA, "spec", "behavior", "scaleDown", "selectPolicy"); got != nil {
		t.Errorf("stateless HPA spec.behavior.scaleDown.selectPolicy = %v, want nil", got)
	}
	if got := testsupport.YAMLPath(statelessHPA, "spec", "behavior", "scaleDown", "stabilizationWindowSeconds"); got != 300 {
		t.Errorf("stateless HPA spec.behavior.scaleDown.stabilizationWindowSeconds = %v, want 300", got)
	}

	statelessDisabledValues := helmValues(t, map[string]any{
		"persistentQueue": map[string]any{"enabled": false},
		"autoscaling": map[string]any{
			"enabled": true,
			"behavior": map[string]any{
				"scaleDownStabilizationWindowSeconds": int64(600),
				"scaleDown": map[string]any{
					"selectPolicy": "Disabled",
				},
			},
		},
	})
	statelessDisabledHPA := testsupport.ParseYAMLMap(t, "stateless disabled hpa.yaml", renderHelmTemplateWithValues(t, "hpa.yaml", statelessDisabledValues))
	if got := testsupport.YAMLPath(statelessDisabledHPA, "spec", "scaleTargetRef", "kind"); got != "Deployment" {
		t.Errorf("stateless disabled HPA scaleTargetRef.kind = %v, want Deployment", got)
	}
	if got := testsupport.YAMLPath(statelessDisabledHPA, "spec", "behavior", "scaleDown", "selectPolicy"); got != "Disabled" {
		t.Errorf("stateless disabled HPA spec.behavior.scaleDown.selectPolicy = %v, want Disabled", got)
	}
	if got := testsupport.YAMLPath(statelessDisabledHPA, "spec", "behavior", "scaleDown", "stabilizationWindowSeconds"); got != 600 {
		t.Errorf("stateless disabled HPA spec.behavior.scaleDown.stabilizationWindowSeconds = %v, want 600", got)
	}

	// Positive control: real nil (YAML null) selectPolicy is treated as unset
	// for both stateless Deployments and StatefulSets with persistentQueue.
	for _, pqEnabled := range []bool{false, true} {
		nullPolicyValues := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{"enabled": pqEnabled},
			"autoscaling": map[string]any{
				"enabled": true,
				"behavior": map[string]any{
					"scaleDown": map[string]any{
						"selectPolicy": nil,
					},
				},
			},
		})
		nullPolicyHPA := testsupport.ParseYAMLMap(t, fmt.Sprintf("null selectPolicy (pq=%v) hpa.yaml", pqEnabled), renderHelmTemplateWithValues(t, "hpa.yaml", nullPolicyValues))
		got := testsupport.YAMLPath(nullPolicyHPA, "spec", "behavior", "scaleDown", "selectPolicy")
		if pqEnabled {
			if got != "Disabled" {
				t.Errorf("null selectPolicy with persistentQueue.enabled=true: spec.behavior.scaleDown.selectPolicy = %v, want Disabled", got)
			}
		} else if got != nil {
			t.Errorf("null selectPolicy with persistentQueue.enabled=false: spec.behavior.scaleDown.selectPolicy = %v, want nil", got)
		}
	}

	// Negative control: invalid stateless selectPolicy value (including literal "<nil>") must fail render.
	for _, badPolicy := range []string{"InvalidPolicy", "<nil>"} {
		invalidStatelessPolicy := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{"enabled": false},
			"autoscaling": map[string]any{
				"enabled": true,
				"behavior": map[string]any{
					"scaleDown": map[string]any{
						"selectPolicy": badPolicy,
					},
				},
			},
		})
		if _, err := renderHelmTemplateWithValuesErr(t, "hpa.yaml", invalidStatelessPolicy); err == nil {
			t.Fatalf("negative control failed: hpa.yaml accepted invalid stateless scaleDown.selectPolicy=%q", badPolicy)
		}
	}

	// 4. Negative control: explicitly overriding selectPolicy away from Disabled (including literal "<nil>") with persistentQueue.enabled=true must fail render.
	for _, badPolicy := range []string{"Max", "<nil>"} {
		overrideScaleDown := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{"enabled": true},
			"autoscaling": map[string]any{
				"enabled": true,
				"behavior": map[string]any{
					"scaleDown": map[string]any{
						"selectPolicy": badPolicy,
					},
				},
			},
		})
		if _, err := renderHelmTemplateWithValuesErr(t, "hpa.yaml", overrideScaleDown); err == nil {
			t.Fatalf("negative control failed: hpa.yaml allowed scaleDown.selectPolicy=%q with persistentQueue.enabled=true", badPolicy)
		}
	}
}

func TestHelmStandaloneDeploymentPersistenceGuardsAndRecreateStrategy(t *testing.T) {
	// (i) Deployment + persistence.enabled=true + replicaCount=1 renders strategy.type: Recreate.
	singleReplicaPVC := helmValues(t, map[string]any{
		"persistence":  map[string]any{"enabled": true},
		"replicaCount": int64(1),
	})
	deployDoc := testsupport.ParseYAMLMap(t, "persistence deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", singleReplicaPVC))
	if got := deployDoc["kind"]; got != "Deployment" {
		t.Fatalf("persistence deployment.yaml kind = %v, want Deployment", got)
	}
	if got := testsupport.YAMLPath(deployDoc, "spec", "strategy", "type"); got != "Recreate" {
		t.Errorf("persistence deployment.yaml spec.strategy.type = %v, want Recreate (avoids RWO + bbolt lock deadlock during rollout)", got)
	}

	// Default stateless Deployment omits explicit Recreate strategy (uses default RollingUpdate),
	// and StatefulSet (persistentQueue.enabled=true) never emits Deployment-only spec.strategy.
	defaultDeploy := testsupport.ParseYAMLMap(t, "default deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", helmValues(t, nil)))
	if got := testsupport.YAMLPath(defaultDeploy, "spec", "strategy"); got != nil {
		t.Errorf("default stateless deployment.yaml spec.strategy = %v, want nil", got)
	}
	stsDeploy := testsupport.ParseYAMLMap(t, "statefulset deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", helmValues(t, map[string]any{
		"persistentQueue": map[string]any{"enabled": true},
	})))
	if got := testsupport.YAMLPath(stsDeploy, "spec", "strategy"); got != nil {
		t.Errorf("StatefulSet deployment.yaml spec.strategy = %v, want nil", got)
	}

	// (ii) Negative control: Deployment + persistence.enabled=true + autoscaling.enabled=true must fail render.
	withAutoscaling := helmValues(t, map[string]any{
		"persistence": map[string]any{"enabled": true},
		"autoscaling": map[string]any{"enabled": true},
	})
	for _, tmpl := range []string{"deployment.yaml", "hpa.yaml", "pvc.yaml"} {
		if _, err := renderHelmTemplateWithValuesErr(t, tmpl, withAutoscaling); err == nil {
			t.Errorf("negative control failed: %s rendered without error for persistence.enabled=true + autoscaling.enabled=true", tmpl)
		}
	}

	// (iii) Negative control: Deployment + persistence.enabled=true + replicaCount=2 must fail render
	// for both --set int64(2) and values-file float64(2).
	for _, repVal := range []any{int64(2), float64(2)} {
		withTwoReplicas := helmValues(t, map[string]any{
			"persistence":  map[string]any{"enabled": true},
			"replicaCount": repVal,
		})
		for _, tmpl := range []string{"deployment.yaml", "pvc.yaml"} {
			if _, err := renderHelmTemplateWithValuesErr(t, tmpl, withTwoReplicas); err == nil {
				t.Errorf("negative control failed: %s rendered without error for persistence.enabled=true + replicaCount=%T(%v)", tmpl, repVal, repVal)
			}
		}
	}

	// (iv) Negative control: setting both persistence.enabled=true and persistentQueue.enabled=true must fail render.
	bothPersistenceModes := helmValues(t, map[string]any{
		"persistence":     map[string]any{"enabled": true},
		"persistentQueue": map[string]any{"enabled": true},
	})
	for _, tmpl := range []string{"deployment.yaml", "pvc.yaml"} {
		if _, err := renderHelmTemplateWithValuesErr(t, tmpl, bothPersistenceModes); err == nil {
			t.Errorf("negative control failed: %s rendered without error when both persistence.enabled and persistentQueue.enabled are true", tmpl)
		}
	}
}

func TestHelmHPAMetricNamesAndTemplateFailGuards(t *testing.T) {
	// 1. exporterhelper v0.165.0 does not emit otelcol_exporter_queue_oldest_item_age_seconds;
	// verify chart values, templates, and docs never advertise it or queueAgeMetric.
	for _, path := range []string{
		helmChartDir + "/values.yaml",
		helmChartDir + "/values-high-volume-logs.yaml",
		helmChartDir + "/templates/hpa.yaml",
		"README.md",
		"deploy/README.md",
		"docs/cost-estimation.md",
		"docs/operator-guides/load-testbench-and-sizing.md",
	} {
		text := testsupport.ReadRepoText(t, path)
		if strings.Contains(text, "otelcol_exporter_queue_oldest_item_age_seconds") {
			t.Errorf("%s still references nonexistent v0.165.0 metric otelcol_exporter_queue_oldest_item_age_seconds", path)
		}
	}
	for _, path := range []string{
		helmChartDir + "/values.yaml",
		helmChartDir + "/values-high-volume-logs.yaml",
	} {
		if strings.Contains(testsupport.ReadRepoText(t, path), "queueAgeMetric") {
			t.Errorf("%s still defines unsupported queueAgeMetric", path)
		}
	}

	// 2. Verify admittedRateMetric and queueDepthMetric render valid Pods metrics,
	// and deploy/README.md documents the rate() metrics-adapter rule for the
	// cumulative counter otelcol_receiver_accepted_log_records.
	validPodMetrics := helmValues(t, map[string]any{
		"autoscaling": map[string]any{
			"enabled": true,
			"admittedRateMetric": map[string]any{
				"enabled":            true,
				"name":               "otelcol_receiver_accepted_log_records",
				"targetAverageValue": "10000",
			},
			"queueDepthMetric": map[string]any{
				"enabled":            true,
				"name":               "otelcol_exporter_queue_size",
				"targetAverageValue": "500",
			},
		},
	})
	hpaManifest := renderHelmTemplateWithValues(t, "hpa.yaml", validPodMetrics)
	if err := validateSafeHPAScalingManifest(hpaManifest); err != nil {
		t.Fatalf("valid admittedRateMetric + queueDepthMetric HPA failed validation: %v\n%s", err, hpaManifest)
	}
	deployReadme := testsupport.ReadRepoText(t, "deploy/README.md")
	if !strings.Contains(deployReadme, "rate(") || !strings.Contains(deployReadme, "otelcol_receiver_accepted_log_records") {
		t.Errorf("deploy/README.md must document the Prometheus/GCM adapter rate() rule for cumulative counter otelcol_receiver_accepted_log_records")
	}

	// 3. Negative control: setting ANY HPA metric slot to any backpressure metric
	// (including backpressure_level and backpressure_events, whether enabled=true or
	// enabled=false, regardless of case) MUST fail template rendering itself.
	for _, slot := range []string{"admittedRateMetric", "queueDepthMetric", "queueAgeMetric"} {
		for _, enabled := range []bool{true, false} {
			for _, badName := range []string{
				"otelcol_exporter_bigquery_backpressure_level",
				"otelcol_exporter_bigquery_backpressure_events",
				"OTELCOL_EXPORTER_BIGQUERY_BACKPRESSURE_LEVEL",
			} {
				badValues := helmValues(t, map[string]any{
					"autoscaling": map[string]any{
						"enabled": true,
						slot: map[string]any{
							"enabled":            enabled,
							"name":               badName,
							"targetAverageValue": "1",
						},
					},
				})
				if _, err := renderHelmTemplateWithValuesErr(t, "hpa.yaml", badValues); err == nil {
					t.Errorf("negative control failed: hpa.yaml rendered without error when %s (enabled=%v) used forbidden metric %q", slot, enabled, badName)
				}
			}
		}
	}

	// 4. Negative control: enabling legacy queueAgeMetric with any metric name must fail render on v0.165.0.
	legacyAgeValues := helmValues(t, map[string]any{
		"autoscaling": map[string]any{
			"enabled": true,
			"queueAgeMetric": map[string]any{
				"enabled":            true,
				"name":               "custom_queue_age_seconds",
				"targetAverageValue": "30",
			},
		},
	})
	if _, err := renderHelmTemplateWithValuesErr(t, "hpa.yaml", legacyAgeValues); err == nil {
		t.Fatal("negative control failed: hpa.yaml accepted unsupported queueAgeMetric.enabled=true")
	}

	// 5. Negative control: disabling CPU with all pod metrics disabled must fail render rather than emitting empty spec.metrics.
	noMetricsValues := helmValues(t, map[string]any{
		"autoscaling": map[string]any{
			"enabled":                        true,
			"targetCPUUtilizationPercentage": int64(0),
		},
	})
	if _, err := renderHelmTemplateWithValuesErr(t, "hpa.yaml", noMetricsValues); err == nil {
		t.Fatal("negative control failed: hpa.yaml accepted autoscaling.enabled=true with zero active metrics")
	}
}

func TestGCSBatchLoaderSpecForbidsLiveStagingTTLAndRequiresManifestOrphanReaper(t *testing.T) {
	const specPath = "docs/architecture/gcs-batch-row-loader.md"
	spec := testsupport.ReadRepoText(t, specPath)
	if !strings.Contains(spec, "../adr/0001-schema-v1-and-high-volume-logs.md") {
		t.Errorf("%s must link to ../adr/0001-schema-v1-and-high-volume-logs.md", specPath)
	}

	// Every relative Markdown link in the spec must resolve on disk.
	linkRE := regexp.MustCompile(`\]\(([^)#\s]+)(?:#[^)]+)?\)`)
	for _, m := range linkRE.FindAllStringSubmatch(spec, -1) {
		target := m[1]
		if strings.Contains(target, "://") {
			continue
		}
		resolved := filepath.Clean(filepath.Join(testsupport.RepoRoot(t), filepath.Dir(specPath), target))
		if _, err := os.Stat(resolved); err != nil {
			t.Errorf("%s links to nonexistent path %q (resolved: %s)", specPath, target, resolved)
		}
	}

	// Must not instruct applying a bucket lifecycle Delete rule across the whole staging prefix,
	// and must specify manifest-aware orphan reaping for unreferenced objects only.
	if strings.Contains(spec, "Configure a GCS Object Lifecycle policy on the staging bucket/prefix (`Delete`") ||
		strings.Contains(spec, "reaped by bucket TTL") {
		t.Errorf("%s still instructs applying an unconditional bucket lifecycle Delete TTL to the live staging prefix", specPath)
	}
	lowerSpec := strings.ToLower(spec)
	for _, requiredPhrase := range []string{
		"never apply",
		"manifests/pending",
		"otel_quarantine",
		"orphan",
		"unreferenced",
		"serialized",
	} {
		if !strings.Contains(lowerSpec, requiredPhrase) {
			t.Errorf("%s missing manifest-aware orphan GC requirement %q", specPath, requiredPhrase)
		}
	}
}

func TestHelmConfigMapPartitioningClusteringAndSearchIndex(t *testing.T) {
	checkDefaults := func(t *testing.T, manifest string, doc map[string]any, cfg *bigqueryexporter.Config) {
		t.Helper()
		if strings.Contains(manifest, "<no value>") {
			t.Fatalf("rendered manifest contains <no value>:\n%s", manifest)
		}
		for _, signal := range []string{"traces", "logs", "metrics"} {
			for _, key := range []string{"partition_granularity", "clustering", "search_index"} {
				if got := testsupport.YAMLPath(doc, "exporters", "bigquery", signal, key); got != nil {
					t.Errorf("rendered %s.%s = %#v, want omitted", signal, key, got)
				}
			}
		}
		if cfg.Traces.PartitionGranularity != schema.PartitionGranularityHour ||
			cfg.Logs.PartitionGranularity != schema.PartitionGranularityDay ||
			cfg.Metrics.PartitionGranularity != schema.PartitionGranularityDay {
			t.Errorf("decoded partition_granularity = (%q, %q, %q), want (HOUR, DAY, DAY)",
				cfg.Traces.PartitionGranularity, cfg.Logs.PartitionGranularity, cfg.Metrics.PartitionGranularity)
		}
		if cfg.Traces.SearchIndex.Analyzer != schema.SearchAnalyzerNoOp ||
			cfg.Logs.SearchIndex.Analyzer != schema.SearchAnalyzerNoOp ||
			cfg.Metrics.SearchIndex.Analyzer != schema.SearchAnalyzerNoOp {
			t.Errorf("decoded search_index.analyzer = (%q, %q, %q), want NO_OP_ANALYZER",
				cfg.Traces.SearchIndex.Analyzer, cfg.Logs.SearchIndex.Analyzer, cfg.Metrics.SearchIndex.Analyzer)
		}
		if len(cfg.Traces.Clustering) != 0 || len(cfg.Logs.Clustering) != 0 || len(cfg.Metrics.Clustering) != 0 {
			t.Errorf("decoded clustering = (%v, %v, %v), want empty",
				cfg.Traces.Clustering, cfg.Logs.Clustering, cfg.Metrics.Clustering)
		}
		if len(cfg.Traces.SearchIndex.Columns) != 0 || len(cfg.Logs.SearchIndex.Columns) != 0 || len(cfg.Metrics.SearchIndex.Columns) != 0 {
			t.Errorf("decoded search_index.columns = (%v, %v, %v), want empty",
				cfg.Traces.SearchIndex.Columns, cfg.Logs.SearchIndex.Columns, cfg.Metrics.SearchIndex.Columns)
		}
	}

	t.Run("default values omit keys and preserve Go defaults", func(t *testing.T) {
		manifest := renderHelmConfigMap(t, nil)
		doc := helmCollectorConfigFromManifest(t, manifest)
		cfg := decodeExporterConfig(t, "default values", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		checkDefaults(t, manifest, doc, cfg)
	})

	t.Run("null and empty searchIndex maps omit keys without template errors", func(t *testing.T) {
		manifest := renderHelmConfigMap(t, map[string]any{
			"bigquery": map[string]any{
				"traces": map[string]any{
					"partitionGranularity": nil,
					"clustering":           nil,
					"searchIndex":          nil,
				},
				"logs": map[string]any{
					"partitionGranularity": "",
					"clustering":           []any{},
					"searchIndex":          map[string]any{"columns": nil, "analyzer": nil},
				},
				"metrics": map[string]any{
					"partitionGranularity": nil,
					"clustering":           nil,
					"searchIndex":          map[string]any{},
				},
			},
		})
		doc := helmCollectorConfigFromManifest(t, manifest)
		cfg := decodeExporterConfig(t, "null/empty layout and searchIndex", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		checkDefaults(t, manifest, doc, cfg)
	})

	t.Run("omitted keys omit YAML keys and preserve Go defaults", func(t *testing.T) {
		values := helmValues(t, nil)
		bq := values["bigquery"].(map[string]any)
		for _, signal := range []string{"traces", "logs", "metrics"} {
			sigMap := bq[signal].(map[string]any)
			delete(sigMap, "partitionGranularity")
			delete(sigMap, "clustering")
			delete(sigMap, "searchIndex")
		}
		manifest := renderHelmConfigMapWithValues(t, values)
		doc := helmCollectorConfigFromManifest(t, manifest)
		cfg := decodeExporterConfig(t, "omitted layout and searchIndex keys", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		checkDefaults(t, manifest, doc, cfg)
	})

	t.Run("explicit partitionGranularity override renders and decodes", func(t *testing.T) {
		doc := helmCollectorConfig(t, map[string]any{
			"bigquery": map[string]any{
				"traces":  map[string]any{"partitionGranularity": "DAY"},
				"logs":    map[string]any{"partitionGranularity": "HOUR"},
				"metrics": map[string]any{"partitionGranularity": "HOUR"},
			},
		})
		for _, tc := range []struct {
			signal string
			want   string
		}{
			{"traces", "DAY"},
			{"logs", "HOUR"},
			{"metrics", "HOUR"},
		} {
			if got := testsupport.YAMLPath(doc, "exporters", "bigquery", tc.signal, "partition_granularity"); got != tc.want {
				t.Errorf("rendered %s.partition_granularity = %#v, want %q", tc.signal, got, tc.want)
			}
			if got := testsupport.YAMLPath(doc, "exporters", "bigquery", tc.signal, "search_index"); got != nil {
				t.Errorf("rendered %s.search_index = %#v, want omitted", tc.signal, got)
			}
		}
		cfg := decodeExporterConfig(t, "explicit partitionGranularity", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		if cfg.Traces.PartitionGranularity != "DAY" || cfg.Logs.PartitionGranularity != "HOUR" || cfg.Metrics.PartitionGranularity != "HOUR" {
			t.Errorf("decoded partition_granularity = (%q, %q, %q), want (DAY, HOUR, HOUR)",
				cfg.Traces.PartitionGranularity, cfg.Logs.PartitionGranularity, cfg.Metrics.PartitionGranularity)
		}
	})

	t.Run("explicit clustering override renders and decodes", func(t *testing.T) {
		doc := helmCollectorConfig(t, map[string]any{
			"bigquery": map[string]any{
				"logs": map[string]any{"clustering": []any{"service_name", "trace_id"}},
			},
		})
		if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "logs", "clustering"); !reflect.DeepEqual(got, []any{"service_name", "trace_id"}) {
			t.Errorf("rendered logs.clustering = %#v, want [service_name trace_id]", got)
		}
		if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "logs", "partition_granularity"); got != nil {
			t.Errorf("rendered logs.partition_granularity = %#v, want omitted", got)
		}
		cfg := decodeExporterConfig(t, "explicit clustering", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		if !slices.Equal(cfg.Logs.Clustering, []string{"service_name", "trace_id"}) {
			t.Errorf("decoded Logs.Clustering = %v, want [service_name trace_id]", cfg.Logs.Clustering)
		}
	})

	t.Run("explicit searchIndex columns only omits analyzer and keeps Go default", func(t *testing.T) {
		doc := helmCollectorConfig(t, map[string]any{
			"bigquery": map[string]any{
				"traces": map[string]any{
					"searchIndex": map[string]any{
						"columns": []any{"trace_id", "span_id"},
					},
				},
			},
		})
		if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "traces", "search_index", "columns"); !reflect.DeepEqual(got, []any{"trace_id", "span_id"}) {
			t.Errorf("rendered traces.search_index.columns = %#v, want [trace_id span_id]", got)
		}
		if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "traces", "search_index", "analyzer"); got != nil {
			t.Errorf("rendered traces.search_index.analyzer = %#v, want omitted", got)
		}
		cfg := decodeExporterConfig(t, "searchIndex columns only", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		if !slices.Equal(cfg.Traces.SearchIndex.Columns, []string{"trace_id", "span_id"}) || cfg.Traces.SearchIndex.Analyzer != schema.SearchAnalyzerNoOp {
			t.Errorf("decoded Traces.SearchIndex = %+v, want columns [trace_id span_id] and analyzer %q",
				cfg.Traces.SearchIndex, schema.SearchAnalyzerNoOp)
		}
	})

	t.Run("explicit searchIndex analyzer only omits columns and decodes", func(t *testing.T) {
		doc := helmCollectorConfig(t, map[string]any{
			"bigquery": map[string]any{
				"logs": map[string]any{
					"searchIndex": map[string]any{
						"analyzer": "LOG_ANALYZER",
					},
				},
			},
		})
		if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "logs", "search_index", "analyzer"); got != "LOG_ANALYZER" {
			t.Errorf("rendered logs.search_index.analyzer = %#v, want LOG_ANALYZER", got)
		}
		if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "logs", "search_index", "columns"); got != nil {
			t.Errorf("rendered logs.search_index.columns = %#v, want omitted", got)
		}
		cfg := decodeExporterConfig(t, "searchIndex analyzer only", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		if cfg.Logs.SearchIndex.Analyzer != "LOG_ANALYZER" || len(cfg.Logs.SearchIndex.Columns) != 0 {
			t.Errorf("decoded Logs.SearchIndex = %+v, want LOG_ANALYZER with empty columns", cfg.Logs.SearchIndex)
		}
	})

	t.Run("explicit searchIndex NO_OP_ANALYZER renders when set", func(t *testing.T) {
		doc := helmCollectorConfig(t, map[string]any{
			"bigquery": map[string]any{
				"metrics": map[string]any{
					"searchIndex": map[string]any{
						"columns":  []any{"ALL COLUMNS"},
						"analyzer": "NO_OP_ANALYZER",
					},
				},
			},
		})
		if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "metrics", "search_index", "columns"); !reflect.DeepEqual(got, []any{"ALL COLUMNS"}) {
			t.Errorf("rendered metrics.search_index.columns = %#v, want [ALL COLUMNS]", got)
		}
		if got := testsupport.YAMLPath(doc, "exporters", "bigquery", "metrics", "search_index", "analyzer"); got != "NO_OP_ANALYZER" {
			t.Errorf("rendered metrics.search_index.analyzer = %#v, want NO_OP_ANALYZER", got)
		}
		cfg := decodeExporterConfig(t, "searchIndex explicit NO_OP_ANALYZER", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		if !slices.Equal(cfg.Metrics.SearchIndex.Columns, []string{"ALL COLUMNS"}) || cfg.Metrics.SearchIndex.Analyzer != "NO_OP_ANALYZER" {
			t.Errorf("decoded Metrics.SearchIndex = %+v, want [ALL COLUMNS] with NO_OP_ANALYZER", cfg.Metrics.SearchIndex)
		}
	})
}

func TestHelmConfigMapFullParityCredentialsEndpointLimitsAndWrite(t *testing.T) {
	t.Run("credentials secret mounts volume and wires credentials.file", func(t *testing.T) {
		values := helmValues(t, map[string]any{
			"credentials": map[string]any{
				"secretName":     "gcp-sa-key",
				"secretKey":      "key.json",
				"mountPath":      "/var/run/secrets/custom-gcp",
				"quotaProject":   "quota-proj",
				"universeDomain": "gdc.example.com",
				"stsAudience":    "https://sts.gdc.example.com/v1/token",
			},
		})
		doc := helmCollectorConfigWithValues(t, values)
		cfg := decodeExporterConfig(t, "credentials secret", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		if cfg.Credentials.File != "/var/run/secrets/custom-gcp/key.json" {
			t.Errorf("credentials.file = %q, want /var/run/secrets/custom-gcp/key.json", cfg.Credentials.File)
		}
		if cfg.Credentials.QuotaProject != "quota-proj" || cfg.Credentials.UniverseDomain != "gdc.example.com" || cfg.Credentials.STSAudience != "https://sts.gdc.example.com/v1/token" {
			t.Errorf("credentials metadata = %+v", cfg.Credentials)
		}

		for _, pqEnabled := range []bool{false, true} {
			workloadValues := helmValues(t, map[string]any{
				"persistentQueue": map[string]any{"enabled": pqEnabled},
				"credentials": map[string]any{
					"secretName":     "gcp-sa-key",
					"secretKey":      "key.json",
					"mountPath":      "/var/run/secrets/custom-gcp",
					"quotaProject":   "quota-proj",
					"universeDomain": "gdc.example.com",
					"stsAudience":    "https://sts.gdc.example.com/v1/token",
				},
			})
			deployDoc := testsupport.ParseYAMLMap(t, "credentials deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", workloadValues))
			containers, _ := testsupport.YAMLPath(deployDoc, "spec", "template", "spec", "containers").([]any)
			if len(containers) != 1 {
				t.Fatalf("persistentQueue=%v: containers = %d, want 1", pqEnabled, len(containers))
			}
			mounts, _ := testsupport.YAMLPath(containers[0], "volumeMounts").([]any)
			foundMount := false
			for _, m := range mounts {
				mm, _ := m.(map[string]any)
				if mm["name"] == "gcp-credentials" && mm["mountPath"] == "/var/run/secrets/custom-gcp" && mm["readOnly"] == true {
					foundMount = true
				}
			}
			if !foundMount {
				t.Errorf("persistentQueue=%v: deployment.yaml missing readOnly gcp-credentials volumeMount at /var/run/secrets/custom-gcp; got %#v", pqEnabled, mounts)
			}
			volumes, _ := testsupport.YAMLPath(deployDoc, "spec", "template", "spec", "volumes").([]any)
			foundVol := false
			for _, v := range volumes {
				vm, _ := v.(map[string]any)
				if vm["name"] == "gcp-credentials" {
					if sec, _ := vm["secret"].(map[string]any); sec["secretName"] == "gcp-sa-key" {
						foundVol = true
					}
				}
			}
			if !foundVol {
				t.Errorf("persistentQueue=%v: deployment.yaml missing gcp-credentials Secret volume for gcp-sa-key; got %#v", pqEnabled, volumes)
			}
		}
	})

	t.Run("credentials mutual exclusion and mount path fail guards", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			creds   map[string]any
			wantErr string
		}{
			{
				name:    "secretName and file both set",
				creds:   map[string]any{"secretName": "s", "file": "/etc/creds.json"},
				wantErr: "mutually exclusive",
			},
			{
				name:    "secretName and impersonateServiceAccount both set",
				creds:   map[string]any{"secretName": "s", "impersonateServiceAccount": "sa@proj.iam.gserviceaccount.com"},
				wantErr: "mutually exclusive",
			},
			{
				name:    "file and impersonateServiceAccount both set",
				creds:   map[string]any{"file": "/etc/creds.json", "impersonateServiceAccount": "sa@proj.iam.gserviceaccount.com"},
				wantErr: "mutually exclusive",
			},
			{
				name:    "mountPath under /etc/otel rejected",
				creds:   map[string]any{"secretName": "s", "mountPath": "/etc/otel/creds"},
				wantErr: "/etc/otel",
			},
			{
				name:    "mountPath /etc masking /etc/otel rejected",
				creds:   map[string]any{"secretName": "s", "mountPath": "/etc"},
				wantErr: "/etc/otel",
			},
			{
				name:    "mountPath / rejected",
				creds:   map[string]any{"secretName": "s", "mountPath": "/"},
				wantErr: "absolute directory path",
			},
			{
				name:    "mountPath with .. segment rejected",
				creds:   map[string]any{"secretName": "s", "mountPath": "/var/../etc/otel"},
				wantErr: "'.' or '..'",
			},
			{
				name:    "mountPath with . segment rejected",
				creds:   map[string]any{"secretName": "s", "mountPath": "/etc/./otel"},
				wantErr: "'.' or '..'",
			},
			{
				name:    "mountPath ending in /. rejected",
				creds:   map[string]any{"secretName": "s", "mountPath": "/foo/."},
				wantErr: "'.' or '..'",
			},
			{
				name:    "mountPath ending in /.. rejected",
				creds:   map[string]any{"secretName": "s", "mountPath": "/foo/.."},
				wantErr: "'.' or '..'",
			},
			{
				name:    "mountPath with leading repeated slashes rejected",
				creds:   map[string]any{"secretName": "s", "mountPath": "//etc/otel"},
				wantErr: "absolute directory path",
			},
			{
				name:    "mountPath with interior repeated slashes rejected",
				creds:   map[string]any{"secretName": "s", "mountPath": "/var//lib"},
				wantErr: "absolute directory path",
			},
			{
				name:    "mountPath with trailing slash rejected",
				creds:   map[string]any{"secretName": "s", "mountPath": "/var/run/secrets/"},
				wantErr: "absolute directory path",
			},
			{
				name:    "relative mountPath rejected",
				creds:   map[string]any{"secretName": "s", "mountPath": "var/run/secrets"},
				wantErr: "absolute directory path",
			},
			{
				name:    "whitespace-only impersonateServiceAccount rejected",
				creds:   map[string]any{"secretName": "s", "impersonateServiceAccount": "   "},
				wantErr: "whitespace-only",
			},
			{
				name:    "impersonateDelegates without impersonateServiceAccount rejected",
				creds:   map[string]any{"impersonateDelegates": []any{"d@proj.iam.gserviceaccount.com"}},
				wantErr: "impersonateDelegates requires credentials.impersonateServiceAccount",
			},
			{
				name:    "secretKey with path separator rejected",
				creds:   map[string]any{"secretName": "s", "secretKey": "../escape.json"},
				wantErr: "credentials.secretKey",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				values := helmValues(t, map[string]any{"credentials": tc.creds})
				for _, tmpl := range []string{"configmap.yaml", "deployment.yaml"} {
					if _, err := renderHelmTemplateWithValuesErr(t, tmpl, values); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Errorf("%s err = %v, want error containing %q", tmpl, err, tc.wantErr)
					}
				}
			})
		}
	})

	t.Run("PSC endpoint, TLS secret mounts, CMEK offload, userAgent, limits, and full write tuning", func(t *testing.T) {
		values := helmValues(t, map[string]any{
			"bigquery": map[string]any{
				"timeout":                 "45s",
				"userAgent":               "corp-agent/2.1",
				"autoCreateTables":        true,
				"autoCreateCompanionTVFs": true,
			},
			"offload": map[string]any{
				"enabled":    true,
				"bucket":     "corp-offload",
				"kmsKeyName": "projects/p/locations/us/keyRings/kr/cryptoKeys/k",
			},
			"endpoint": map[string]any{
				"url":        "bigquerystorage.psc.internal:443",
				"adminURL":   "https://bigquery.psc.internal",
				"storageURL": "https://storage.psc.internal",
				"tls": map[string]any{
					"caSecretName":             "corp-ca-secret",
					"clientSecretName":         "corp-mtls-secret",
					"includeSystemCACertsPool": false,
					"minVersion":               "1.2",
					"maxVersion":               "1.3",
					"cipherSuites":             []any{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
					"reloadInterval":           "10m",
					"serverNameOverride":       "bigquerystorage.psc.internal",
				},
			},
			"limits": map[string]any{
				"maxAttributeCount":    int64(64),
				"maxEventCount":        int64(32),
				"maxLinkCount":         int64(16),
				"maxNestingDepth":      int64(8),
				"maxCollectionSize":    int64(128),
				"maxAttributeKeyBytes": int64(128),
				"maxValueBytes":        int64(32768),
			},
			"write": map[string]any{
				"maxRequestBytes":     float64(6291456),
				"maxRowBytes":         float64(2097152),
				"maxInflightRequests": int64(12),
				"maxInflightBytes":    float64(33554432),
				"streamPoolSize":      int64(4),
				"enableMultiplexing":  false,
				"connectionPoolSize":  int64(4),
				"compression":         "gzip",
				"keepalive": map[string]any{
					"time":                "20s",
					"timeout":             "5s",
					"permitWithoutStream": true,
				},
				"backpressure": map[string]any{
					"enabled":             true,
					"minRequestBytes":     int64(262144),
					"minInflightRequests": int64(1),
					"decreaseFactor":      0.6,
					"recoveryInterval":    "45s",
					"latencyThreshold":    "0s",
				},
			},
		})
		doc := helmCollectorConfigWithValues(t, values)
		cfg := decodeExporterConfig(t, "full PSC/TLS/write/limits render", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
		if cfg.TimeoutSettings.Timeout != 45*time.Second || cfg.UserAgent != "corp-agent/2.1" || !cfg.AutoCreate.CompanionTVFs {
			t.Errorf("top-level/auto_create = (timeout=%v, ua=%q, tvfs=%v)", cfg.TimeoutSettings.Timeout, cfg.UserAgent, cfg.AutoCreate.CompanionTVFs)
		}
		if cfg.Offload.KMSKeyName != "projects/p/locations/us/keyRings/kr/cryptoKeys/k" {
			t.Errorf("offload.kms_key_name = %q", cfg.Offload.KMSKeyName)
		}
		if cfg.Endpoint.URL != "bigquerystorage.psc.internal:443" || cfg.Endpoint.AdminURL != "https://bigquery.psc.internal" || cfg.Endpoint.StorageURL != "https://storage.psc.internal" {
			t.Errorf("endpoint = %+v", cfg.Endpoint)
		}
		if cfg.Endpoint.TLS.CAFile != "/etc/otel-tls/ca/ca.crt" || cfg.Endpoint.TLS.CertFile != "/etc/otel-tls/client/tls.crt" || cfg.Endpoint.TLS.KeyFile != "/etc/otel-tls/client/tls.key" {
			t.Errorf("endpoint.tls files = (ca=%q, cert=%q, key=%q)", cfg.Endpoint.TLS.CAFile, cfg.Endpoint.TLS.CertFile, cfg.Endpoint.TLS.KeyFile)
		}
		if cfg.Limits.MaxAttributeCount != 64 || cfg.Limits.MaxValueBytes != 32768 {
			t.Errorf("limits = %+v", cfg.Limits)
		}
		if cfg.Write.EnableMultiplexing || cfg.Write.ConnectionPoolSize != 4 || cfg.Write.Compression != "gzip" || !cfg.Write.Keepalive.PermitWithoutStream || cfg.Write.Backpressure.LatencyThreshold != 0 {
			t.Errorf("write = %+v", cfg.Write)
		}

		for _, pqEnabled := range []bool{false, true} {
			workloadValues := helmValues(t, map[string]any{
				"persistentQueue": map[string]any{"enabled": pqEnabled},
				"endpoint":        values["endpoint"],
			})
			deployDoc := testsupport.ParseYAMLMap(t, "tls deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", workloadValues))
			containers, _ := testsupport.YAMLPath(deployDoc, "spec", "template", "spec", "containers").([]any)
			mounts, _ := testsupport.YAMLPath(containers[0], "volumeMounts").([]any)
			mountPaths := map[string]string{}
			mountReadOnly := map[string]bool{}
			for _, m := range mounts {
				mm, _ := m.(map[string]any)
				if name, _ := mm["name"].(string); name != "" {
					mountPaths[name], _ = mm["mountPath"].(string)
					mountReadOnly[name], _ = mm["readOnly"].(bool)
				}
			}
			if mountPaths["tls-ca"] != "/etc/otel-tls/ca" || !mountReadOnly["tls-ca"] {
				t.Errorf("persistentQueue=%v: tls-ca volumeMount = (path=%q, readOnly=%v), want (/etc/otel-tls/ca, true)", pqEnabled, mountPaths["tls-ca"], mountReadOnly["tls-ca"])
			}
			if mountPaths["tls-client"] != "/etc/otel-tls/client" || !mountReadOnly["tls-client"] {
				t.Errorf("persistentQueue=%v: tls-client volumeMount = (path=%q, readOnly=%v), want (/etc/otel-tls/client, true)", pqEnabled, mountPaths["tls-client"], mountReadOnly["tls-client"])
			}
			volumes, _ := testsupport.YAMLPath(deployDoc, "spec", "template", "spec", "volumes").([]any)
			secretVolumes := map[string]map[string]any{}
			for _, v := range volumes {
				vm, _ := v.(map[string]any)
				if name, _ := vm["name"].(string); name != "" {
					if sec, ok := vm["secret"].(map[string]any); ok {
						secretVolumes[name] = sec
					}
				}
			}
			wantTLSCAItems := []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}}
			if sec := secretVolumes["tls-ca"]; sec == nil || sec["secretName"] != "corp-ca-secret" || !reflect.DeepEqual(sec["items"], wantTLSCAItems) {
				t.Errorf("persistentQueue=%v: tls-ca Secret volume = %#v, want secretName=corp-ca-secret items=%#v", pqEnabled, sec, wantTLSCAItems)
			}
			wantTLSClientItems := []any{
				map[string]any{"key": "tls.crt", "path": "tls.crt"},
				map[string]any{"key": "tls.key", "path": "tls.key"},
			}
			if sec := secretVolumes["tls-client"]; sec == nil || sec["secretName"] != "corp-mtls-secret" || !reflect.DeepEqual(sec["items"], wantTLSClientItems) {
				t.Errorf("persistentQueue=%v: tls-client Secret volume = %#v, want secretName=corp-mtls-secret items=%#v", pqEnabled, sec, wantTLSClientItems)
			}
		}
	})

	t.Run("endpoint.tls fail guards reject conflicting secret and explicit files or unpaired cert/key", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			tls     map[string]any
			wantErr string
		}{
			{
				name:    "caSecretName and caFile both set",
				tls:     map[string]any{"caSecretName": "ca", "caFile": "/etc/ca.crt"},
				wantErr: "mutually exclusive",
			},
			{
				name:    "clientSecretName and certFile both set",
				tls:     map[string]any{"clientSecretName": "mtls", "certFile": "/etc/client.crt"},
				wantErr: "endpoint.tls.clientSecretName",
			},
			{
				name:    "certFile without keyFile",
				tls:     map[string]any{"certFile": "/etc/client.crt"},
				wantErr: "must be set together",
			},
			{
				name:    "keyFile without certFile",
				tls:     map[string]any{"keyFile": "/etc/client.key"},
				wantErr: "must be set together",
			},
			{
				name:    "clientSecretName and keyFile both set",
				tls:     map[string]any{"clientSecretName": "mtls", "keyFile": "/etc/client.key"},
				wantErr: "endpoint.tls.clientSecretName",
			},
			{
				name:    "caMountPath under /etc/otel rejected",
				tls:     map[string]any{"caSecretName": "ca", "caMountPath": "/etc/otel/tls"},
				wantErr: "/etc/otel",
			},
			{
				name:    "caMountPath /etc masking /etc/otel rejected",
				tls:     map[string]any{"caSecretName": "ca", "caMountPath": "/etc"},
				wantErr: "/etc/otel",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				values := helmValues(t, map[string]any{"endpoint": map[string]any{"tls": tc.tls}})
				for _, tmpl := range []string{"configmap.yaml", "deployment.yaml"} {
					if _, err := renderHelmTemplateWithValuesErr(t, tmpl, values); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Errorf("%s err = %v, want error containing %q", tmpl, err, tc.wantErr)
					}
				}
			})
		}

		// Secret mount paths colliding or overlapping with persistentQueue.mountPath must fail closed.
		for _, tc := range []struct {
			name      string
			overrides map[string]any
			wantErr   string
		}{
			{
				name: "credentials mountPath equals persistentQueue.mountPath",
				overrides: map[string]any{
					"persistentQueue": map[string]any{"enabled": true},
					"credentials":     map[string]any{"secretName": "s", "mountPath": "/var/lib/otel/queue"},
				},
				wantErr: "persistentQueue.mountPath",
			},
			{
				name: "tls-ca mountPath nested under persistentQueue.mountPath",
				overrides: map[string]any{
					"persistentQueue": map[string]any{"enabled": true},
					"endpoint":        map[string]any{"tls": map[string]any{"caSecretName": "ca", "caMountPath": "/var/lib/otel/queue/ca"}},
				},
				wantErr: "persistentQueue.mountPath",
			},
			{
				name: "tls-client mountPath is parent of persistentQueue.mountPath",
				overrides: map[string]any{
					"persistentQueue": map[string]any{"enabled": true},
					"endpoint":        map[string]any{"tls": map[string]any{"clientSecretName": "mtls", "clientMountPath": "/var/lib/otel"}},
				},
				wantErr: "persistentQueue.mountPath",
			},
			{
				name: "credentials mountPath overlaps tls-ca mountPath",
				overrides: map[string]any{
					"credentials": map[string]any{"secretName": "s", "mountPath": "/var/run/secrets/otel"},
					"endpoint":    map[string]any{"tls": map[string]any{"caSecretName": "ca", "caMountPath": "/var/run/secrets/otel/ca"}},
				},
				wantErr: "must not collide or overlap",
			},
			{
				name: "trailing slash persistentQueue.mountPath equals credentials mountPath",
				overrides: map[string]any{
					"persistentQueue": map[string]any{"enabled": true, "mountPath": "/var/lib/otel/queue/"},
					"credentials":     map[string]any{"secretName": "s", "mountPath": "/var/lib/otel/queue"},
				},
				wantErr: "persistentQueue.mountPath",
			},
			{
				name: "trailing slash persistentQueue.mountPath is ancestor of credentials mountPath",
				overrides: map[string]any{
					"persistentQueue": map[string]any{"enabled": true, "mountPath": "/var/lib/otel/queue/"},
					"credentials":     map[string]any{"secretName": "s", "mountPath": "/var/lib/otel/queue/creds"},
				},
				wantErr: "persistentQueue.mountPath",
			},
			{
				name: "trailing slash persistentQueue.mountPath nested under tls-ca mountPath",
				overrides: map[string]any{
					"persistentQueue": map[string]any{"enabled": true, "mountPath": "/var/lib/otel/queue/"},
					"endpoint":        map[string]any{"tls": map[string]any{"caSecretName": "ca", "caMountPath": "/var/lib/otel"}},
				},
				wantErr: "persistentQueue.mountPath",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				values := helmValues(t, tc.overrides)
				if _, err := renderHelmTemplateWithValuesErr(t, "deployment.yaml", values); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("deployment.yaml err = %v, want error containing %q", err, tc.wantErr)
				}
			})
		}

		// Single-character root directories (/a and /a/b) and non-overlapping
		// sibling paths with trailing slashes on persistentQueue.mountPath are valid.
		for _, tc := range []struct {
			name      string
			overrides map[string]any
			wantFile  string
		}{
			{
				name: "single-char root dir /a for secret mount and /b for persistentQueue",
				overrides: map[string]any{
					"persistentQueue": map[string]any{"enabled": true, "mountPath": "/b"},
					"credentials":     map[string]any{"secretName": "s", "mountPath": "/a"},
				},
				wantFile: "/a/credentials.json",
			},
			{
				name: "single-char nested dir /a/b for secret mount and trailing-slash sibling persistentQueue",
				overrides: map[string]any{
					"persistentQueue": map[string]any{"enabled": true, "mountPath": "/var/lib/otel/queue/"},
					"credentials":     map[string]any{"secretName": "s", "mountPath": "/a/b"},
				},
				wantFile: "/a/b/credentials.json",
			},
			{
				name: "trailing-slash persistentQueue does not collide with sibling directory",
				overrides: map[string]any{
					"persistentQueue": map[string]any{"enabled": true, "mountPath": "/var/lib/otel/queue/"},
					"credentials":     map[string]any{"secretName": "s", "mountPath": "/var/lib/otel/queue2"},
				},
				wantFile: "/var/lib/otel/queue2/credentials.json",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				values := helmValues(t, tc.overrides)
				doc := helmCollectorConfigWithValues(t, values)
				cfg := decodeExporterConfig(t, tc.name, exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
				if cfg.Credentials.File != tc.wantFile {
					t.Errorf("credentials.file = %q, want %q", cfg.Credentials.File, tc.wantFile)
				}
				if _, err := renderHelmTemplateWithValuesErr(t, "deployment.yaml", values); err != nil {
					t.Errorf("deployment.yaml unexpectedly failed: %v", err)
				}
			})
		}

		// Invalid persistentQueue.mountPath values fail closed in both configmap.yaml and deployment.yaml.
		for _, tc := range []struct {
			name      string
			mountPath string
			wantErr   string
		}{
			{name: "root /", mountPath: "/", wantErr: "absolute directory path"},
			{name: "relative path", mountPath: "var/lib/otel/queue", wantErr: "absolute directory path"},
			{name: "leading repeated slashes", mountPath: "//var/lib/otel/queue", wantErr: "absolute directory path"},
			{name: "interior repeated slashes", mountPath: "/var//lib/otel/queue", wantErr: "absolute directory path"},
			{name: "trailing repeated slashes", mountPath: "/var/lib/otel/queue//", wantErr: "absolute directory path"},
			{name: "dotdot segment", mountPath: "/var/../etc/otel", wantErr: "'.' or '..'"},
			{name: "dot segment", mountPath: "/etc/./otel", wantErr: "'.' or '..'"},
			{name: "trailing dot segment", mountPath: "/foo/.", wantErr: "'.' or '..'"},
			{name: "trailing dotdot segment", mountPath: "/foo/..", wantErr: "'.' or '..'"},
			{name: "exact /etc/otel", mountPath: "/etc/otel", wantErr: "/etc/otel"},
			{name: "trailing slash /etc/otel/", mountPath: "/etc/otel/", wantErr: "/etc/otel"},
			{name: "parent /etc/", mountPath: "/etc/", wantErr: "/etc/otel"},
			{name: "child /etc/otel/queue", mountPath: "/etc/otel/queue", wantErr: "/etc/otel"},
		} {
			t.Run("persistentQueue.mountPath "+tc.name, func(t *testing.T) {
				values := helmValues(t, map[string]any{
					"persistentQueue": map[string]any{"enabled": true, "mountPath": tc.mountPath},
				})
				for _, tmpl := range []string{"configmap.yaml", "deployment.yaml"} {
					if _, err := renderHelmTemplateWithValuesErr(t, tmpl, values); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Errorf("%s err = %v, want error containing %q", tmpl, err, tc.wantErr)
					}
				}
			})
		}

		// Render-time guards matching Config.Validate() for autoCreateCompanionTVFs and endpoint.tls URL scoping.
		t.Run("autoCreateCompanionTVFs requires autoCreateTables", func(t *testing.T) {
			for _, tablesVal := range []any{false, "false", nil} {
				values := helmValues(t, map[string]any{
					"bigquery": map[string]any{
						"autoCreateTables":        tablesVal,
						"autoCreateCompanionTVFs": true,
					},
				})
				if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", values); err == nil || !strings.Contains(err.Error(), "bigquery.autoCreateCompanionTVFs requires bigquery.autoCreateTables") {
					t.Errorf("autoCreateTables=%#v: configmap.yaml err = %v, want autoCreateTables guard", tablesVal, err)
				}
			}
			for _, tablesVal := range []any{true, "true"} {
				values := helmValues(t, map[string]any{
					"bigquery": map[string]any{
						"autoCreateTables":        tablesVal,
						"autoCreateCompanionTVFs": true,
					},
				})
				doc := helmCollectorConfigWithValues(t, values)
				cfg := decodeExporterConfig(t, "autoCreateCompanionTVFs positive", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
				if !cfg.AutoCreate.Tables || !cfg.AutoCreate.CompanionTVFs {
					t.Errorf("autoCreateTables=%#v: decoded auto_create = %+v, want both true", tablesVal, cfg.AutoCreate)
				}
			}
		})

		t.Run("endpoint.tls serverNameOverride and private CA multi-plane guards match Config.Validate", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				overrides map[string]any
				wantErr   string
			}{
				{
					name: "serverNameOverride without endpoint.url",
					overrides: map[string]any{
						"endpoint": map[string]any{
							"adminURL": "https://bigquery.psc.internal",
							"tls":      map[string]any{"serverNameOverride": "psc.internal"},
						},
					},
					wantErr: "endpoint.tls.serverNameOverride requires endpoint.url",
				},
				{
					name: "serverNameOverride with scheme-only endpoint.url",
					overrides: map[string]any{
						"endpoint": map[string]any{
							"url":      "https://",
							"adminURL": "https://bigquery.psc.internal",
							"tls":      map[string]any{"serverNameOverride": "psc.internal"},
						},
					},
					wantErr: "endpoint.tls.serverNameOverride requires endpoint.url",
				},
				{
					name: "serverNameOverride without endpoint.adminURL even with includeSystemCACertsPool",
					overrides: map[string]any{
						"endpoint": map[string]any{
							"url": "bigquerystorage.psc.internal:443",
							"tls": map[string]any{
								"serverNameOverride":       "psc.internal",
								"includeSystemCACertsPool": true,
							},
						},
					},
					wantErr: "endpoint.tls.serverNameOverride requires endpoint.adminURL",
				},
				{
					name: "serverNameOverride with offload.enabled without endpoint.storageURL",
					overrides: map[string]any{
						"offload": map[string]any{"enabled": true, "bucket": "bkt"},
						"endpoint": map[string]any{
							"url":      "bigquerystorage.psc.internal:443",
							"adminURL": "https://bigquery.psc.internal",
							"tls":      map[string]any{"serverNameOverride": "psc.internal"},
						},
					},
					wantErr: "endpoint.tls.serverNameOverride requires endpoint.storageURL when offload.enabled is true",
				},
				{
					name: "private-only CA with endpoint.url only missing adminURL",
					overrides: map[string]any{
						"endpoint": map[string]any{
							"url": "bigquerystorage.psc.internal:443",
							"tls": map[string]any{"caSecretName": "corp-ca"},
						},
					},
					wantErr: "endpoint.tls private CA with custom endpoint overrides requires endpoint.adminURL",
				},
				{
					name: "private-only CA file with endpoint.adminURL only missing url",
					overrides: map[string]any{
						"endpoint": map[string]any{
							"adminURL": "https://bigquery.psc.internal",
							"tls":      map[string]any{"caFile": "/etc/ssl/corp-ca.crt"},
						},
					},
					wantErr: "endpoint.tls private CA with custom endpoint overrides requires endpoint.url",
				},
				{
					name: "private-only CA with endpoint.storageURL only missing url",
					overrides: map[string]any{
						"endpoint": map[string]any{
							"storageURL": "https://storage.psc.internal",
							"tls":        map[string]any{"caSecretName": "corp-ca"},
						},
					},
					wantErr: "endpoint.tls private CA with custom endpoint overrides requires endpoint.url",
				},
				{
					name: "private-only CA with offload.enabled missing storageURL",
					overrides: map[string]any{
						"offload": map[string]any{"enabled": true, "bucket": "bkt"},
						"endpoint": map[string]any{
							"url":      "bigquerystorage.psc.internal:443",
							"adminURL": "https://bigquery.psc.internal",
							"tls":      map[string]any{"caSecretName": "corp-ca"},
						},
					},
					wantErr: "endpoint.tls private CA with custom endpoint overrides requires endpoint.storageURL when offload.enabled is true",
				},
			} {
				t.Run("reject "+tc.name, func(t *testing.T) {
					values := helmValues(t, tc.overrides)
					if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", values); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Errorf("configmap.yaml err = %v, want error containing %q", err, tc.wantErr)
					}
				})
			}

			// Positive cases: must render cleanly AND pass Config.Validate() with zero false positives.
			for _, tc := range []struct {
				name      string
				overrides map[string]any
			}{
				{
					name: "private-only CA with no endpoint overrides (default public endpoints)",
					overrides: map[string]any{
						"endpoint": map[string]any{
							"tls": map[string]any{"caSecretName": "corp-proxy-ca"},
						},
					},
				},
				{
					name: "private CA with includeSystemCACertsPool=true and partial endpoint override + offload",
					overrides: map[string]any{
						"offload": map[string]any{"enabled": true, "bucket": "bkt"},
						"endpoint": map[string]any{
							"url": "bigquerystorage.psc.internal:443",
							"tls": map[string]any{
								"caSecretName":             "corp-ca",
								"includeSystemCACertsPool": true,
							},
						},
					},
				},
				{
					name: "private-only CA with url + adminURL and offload disabled",
					overrides: map[string]any{
						"endpoint": map[string]any{
							"url":      "bigquerystorage.psc.internal:443",
							"adminURL": "https://bigquery.psc.internal",
							"tls":      map[string]any{"caFile": "/etc/ssl/corp-ca.crt"},
						},
					},
				},
				{
					name: "serverNameOverride with url + adminURL and offload disabled",
					overrides: map[string]any{
						"endpoint": map[string]any{
							"url":      "bigquerystorage.psc.internal:443",
							"adminURL": "https://bigquery.psc.internal",
							"tls":      map[string]any{"serverNameOverride": "psc.internal"},
						},
					},
				},
			} {
				t.Run("accept "+tc.name, func(t *testing.T) {
					values := helmValues(t, tc.overrides)
					doc := helmCollectorConfigWithValues(t, values)
					decodeExporterConfig(t, tc.name, exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
				})
			}
		})

		// Strict boolFlag parsing for autoCreateCompanionTVFs and write.backpressure.enabled.
		strFalseDoc := helmCollectorConfig(t, map[string]any{
			"bigquery": map[string]any{"autoCreateCompanionTVFs": "false"},
			"write":    map[string]any{"backpressure": map[string]any{"enabled": "false"}},
		})
		if got := testsupport.YAMLPath(strFalseDoc, "exporters", "bigquery", "auto_create", "companion_tvfs"); got != nil {
			t.Errorf("string \"false\" autoCreateCompanionTVFs rendered %#v, want omitted", got)
		}
		if got := testsupport.YAMLPath(strFalseDoc, "exporters", "bigquery", "write", "backpressure", "enabled"); got != false {
			t.Errorf("string \"false\" write.backpressure.enabled rendered %#v (%T), want bool false", got, got)
		}
		if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", helmValues(t, map[string]any{
			"bigquery": map[string]any{"autoCreateCompanionTVFs": "maybe"},
		})); err == nil || !strings.Contains(err.Error(), "bigquery.autoCreateCompanionTVFs") {
			t.Errorf("invalid autoCreateCompanionTVFs err = %v, want boolean guard", err)
		}
		if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", helmValues(t, map[string]any{
			"write": map[string]any{"backpressure": map[string]any{"enabled": "maybe"}},
		})); err == nil || !strings.Contains(err.Error(), "write.backpressure.enabled") {
			t.Errorf("invalid write.backpressure.enabled err = %v, want boolean guard", err)
		}
	})
}

func TestHelmPipelinesAndTrimAccessLogsPreset(t *testing.T) {
	t.Run("defaults enable all three pipelines without trimAccessLogs processors", func(t *testing.T) {
		doc := helmCollectorConfig(t, nil)
		for _, proc := range []string{"resource/trim_access_logs", "attributes/trim_access_logs", "transform/trim_access_logs"} {
			if got := testsupport.YAMLPath(doc, "processors", proc); got != nil {
				t.Errorf("default render defines processor %s = %#v, want omitted", proc, got)
			}
		}
		for _, signal := range []string{"traces", "logs", "metrics"} {
			if got := testsupport.YAMLPath(doc, "service", "pipelines", signal, "processors"); !reflect.DeepEqual(got, []any{"memory_limiter", "batch"}) {
				t.Errorf("default %s pipeline processors = %#v, want [memory_limiter batch]", signal, got)
			}
		}
	})

	t.Run("logs-only mode with trimAccessLogs enabled", func(t *testing.T) {
		doc := helmCollectorConfig(t, map[string]any{
			"pipelines": map[string]any{
				"traces":  map[string]any{"enabled": false},
				"logs":    map[string]any{"enabled": true},
				"metrics": map[string]any{"enabled": false},
			},
			"trimAccessLogs": map[string]any{
				"enabled": true,
			},
		})
		if got := testsupport.YAMLPath(doc, "service", "pipelines", "traces"); got != nil {
			t.Errorf("traces pipeline should be omitted when disabled, got %#v", got)
		}
		if got := testsupport.YAMLPath(doc, "service", "pipelines", "metrics"); got != nil {
			t.Errorf("metrics pipeline should be omitted when disabled, got %#v", got)
		}
		wantLogsProcs := []any{
			"memory_limiter",
			"resource/trim_access_logs",
			"attributes/trim_access_logs",
			"transform/trim_access_logs",
			"batch",
		}
		if got := testsupport.YAMLPath(doc, "service", "pipelines", "logs", "processors"); !reflect.DeepEqual(got, wantLogsProcs) {
			t.Errorf("logs pipeline processors = %#v, want %#v", got, wantLogsProcs)
		}
		for _, proc := range []string{"resource/trim_access_logs", "attributes/trim_access_logs", "transform/trim_access_logs"} {
			if got := testsupport.YAMLPath(doc, "processors", proc); got == nil {
				t.Errorf("expected processor %s to be rendered when trimAccessLogs.enabled=true", proc)
			}
		}
		exampleDoc := testsupport.ParseYAMLMap(t, "example/otel-collector-high-volume-logs.yaml", testsupport.ReadRepoText(t, "example/otel-collector-high-volume-logs.yaml"))
		for _, proc := range []string{"resource/trim_access_logs", "attributes/trim_access_logs", "transform/trim_access_logs"} {
			got := testsupport.YAMLPath(doc, "processors", proc)
			want := testsupport.YAMLPath(exampleDoc, "processors", proc)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("chart processor %s drifted from example/otel-collector-high-volume-logs.yaml:\ngot:  %#v\nwant: %#v", proc, got, want)
			}
		}
		if got, want := testsupport.YAMLPath(doc, "service", "pipelines", "logs", "processors"), testsupport.YAMLPath(exampleDoc, "service", "pipelines", "logs", "processors"); !reflect.DeepEqual(got, want) {
			t.Errorf("chart logs pipeline processors drifted from example/otel-collector-high-volume-logs.yaml:\ngot:  %#v\nwant: %#v", got, want)
		}
		decodeExporterConfig(t, "logs-only trimAccessLogs", exporterBlock(t, confmap.NewFromStringMap(doc), "bigquery"))
	})

	t.Run("trimAccessLogs leaves traces and metrics pipelines untouched when all pipelines enabled", func(t *testing.T) {
		doc := helmCollectorConfig(t, map[string]any{
			"trimAccessLogs": map[string]any{"enabled": true},
		})
		for _, signal := range []string{"traces", "metrics"} {
			if got := testsupport.YAMLPath(doc, "service", "pipelines", signal, "processors"); !reflect.DeepEqual(got, []any{"memory_limiter", "batch"}) {
				t.Errorf("%s pipeline processors = %#v, want [memory_limiter batch]", signal, got)
			}
		}
	})

	t.Run("fail guards reject disabling all pipelines or enabling trimAccessLogs without logs pipeline", func(t *testing.T) {
		allOff := helmValues(t, map[string]any{
			"pipelines": map[string]any{
				"traces":  map[string]any{"enabled": false},
				"logs":    map[string]any{"enabled": false},
				"metrics": map[string]any{"enabled": false},
			},
		})
		if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", allOff); err == nil || !strings.Contains(err.Error(), "at least one pipeline") {
			t.Errorf("all pipelines disabled: err = %v, want at least one pipeline guard", err)
		}

		trimWithoutLogs := helmValues(t, map[string]any{
			"pipelines": map[string]any{
				"logs": map[string]any{"enabled": false},
			},
			"trimAccessLogs": map[string]any{"enabled": true},
		})
		if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", trimWithoutLogs); err == nil || !strings.Contains(err.Error(), "trimAccessLogs.enabled requires pipelines.logs.enabled") {
			t.Errorf("trimAccessLogs with logs disabled: err = %v, want trimAccessLogs guard", err)
		}
	})
}

func TestHelmHighAvailabilityPDBNetworkPolicyAndTopologySpread(t *testing.T) {
	t.Run("defaults keep PDB, NetworkPolicy, and topologySpreadConstraints off", func(t *testing.T) {
		defaults := helmValues(t, nil)
		if got := strings.TrimSpace(renderHelmTemplateWithValues(t, "pdb.yaml", defaults)); got != "" {
			t.Errorf("default pdb.yaml should render empty, got:\n%s", got)
		}
		if got := strings.TrimSpace(renderHelmTemplateWithValues(t, "networkpolicy.yaml", defaults)); got != "" {
			t.Errorf("default networkpolicy.yaml should render empty, got:\n%s", got)
		}
		deployDoc := testsupport.ParseYAMLMap(t, "default deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", defaults))
		if got := testsupport.YAMLPath(deployDoc, "spec", "template", "spec", "topologySpreadConstraints"); got != nil {
			t.Errorf("default deployment.yaml topologySpreadConstraints = %#v, want omitted", got)
		}
	})

	t.Run("PodDisruptionBudget renders valid policy/v1 manifest with numeric release quoting and fail guards", func(t *testing.T) {
		defaultPDBValues := helmValues(t, map[string]any{
			"podDisruptionBudget": map[string]any{"enabled": true},
		})
		manifest, err := renderHelmTemplateWithReleaseAndLookupErr(t, "123", "pdb.yaml", defaultPDBValues, nil)
		if err != nil {
			t.Fatalf("rendering pdb.yaml with numeric release: %v", err)
		}
		doc := testsupport.ParseYAMLMap(t, "pdb.yaml", manifest)
		if doc["apiVersion"] != "policy/v1" || doc["kind"] != "PodDisruptionBudget" {
			t.Errorf("pdb apiVersion/kind = %v/%v, want policy/v1/PodDisruptionBudget", doc["apiVersion"], doc["kind"])
		}
		if got := testsupport.YAMLPath(doc, "metadata", "name"); got != "123" {
			t.Errorf("pdb metadata.name = %#v (%T), want string \"123\"", got, got)
		}
		if got := testsupport.YAMLPath(doc, "spec", "maxUnavailable"); got != 1 {
			t.Errorf("pdb spec.maxUnavailable = %#v, want 1", got)
		}
		if got := testsupport.YAMLPath(doc, "spec", "minAvailable"); got != nil {
			t.Errorf("pdb spec.minAvailable = %#v, want omitted", got)
		}
		if got := testsupport.YAMLPath(doc, "spec", "selector", "matchLabels", "app.kubernetes.io/instance"); got != "123" {
			t.Errorf("pdb selector instance label = %#v (%T), want string \"123\"", got, got)
		}

		// Percentage minAvailable with maxUnavailable cleared.
		pctValues := helmValues(t, map[string]any{
			"podDisruptionBudget": map[string]any{
				"enabled":        true,
				"minAvailable":   "50%",
				"maxUnavailable": "",
			},
		})
		pctDoc := testsupport.ParseYAMLMap(t, "pct pdb.yaml", renderHelmTemplateWithValues(t, "pdb.yaml", pctValues))
		if got := testsupport.YAMLPath(pctDoc, "spec", "minAvailable"); got != "50%" {
			t.Errorf("pct pdb spec.minAvailable = %#v, want \"50%%\"", got)
		}
		if got := testsupport.YAMLPath(pctDoc, "spec", "maxUnavailable"); got != nil {
			t.Errorf("pct pdb spec.maxUnavailable = %#v, want omitted", got)
		}

		// Fail guards: both set, neither set, malformed value.
		for _, tc := range []struct {
			name    string
			pdb     map[string]any
			wantErr string
		}{
			{
				name:    "both minAvailable and maxUnavailable set",
				pdb:     map[string]any{"enabled": true, "minAvailable": int64(1), "maxUnavailable": int64(1)},
				wantErr: "mutually exclusive",
			},
			{
				name:    "neither minAvailable nor maxUnavailable set",
				pdb:     map[string]any{"enabled": true, "minAvailable": "", "maxUnavailable": ""},
				wantErr: "must be set",
			},
			{
				name:    "malformed maxUnavailable rejected",
				pdb:     map[string]any{"enabled": true, "minAvailable": "", "maxUnavailable": "-1"},
				wantErr: "non-negative integer or percentage",
			},
			{
				name:    "percentage over 100 rejected",
				pdb:     map[string]any{"enabled": true, "minAvailable": "150%", "maxUnavailable": ""},
				wantErr: "non-negative integer or percentage",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				values := helmValues(t, map[string]any{"podDisruptionBudget": tc.pdb})
				if _, err := renderHelmTemplateWithValuesErr(t, "pdb.yaml", values); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("pdb.yaml err = %v, want error containing %q", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("NetworkPolicy tracks receiver/metrics/health ports, peer selectors, and numeric release names", func(t *testing.T) {
		npValues := helmValues(t, map[string]any{
			"receivers": map[string]any{
				"grpc": map[string]any{"port": int64(14317)},
				"http": map[string]any{"port": int64(14318)},
			},
			"telemetry": map[string]any{
				"metrics": map[string]any{"enabled": false},
			},
			"healthCheck": map[string]any{
				"enabled": true,
				"port":    int64(13134),
			},
			"networkPolicy": map[string]any{
				"enabled": true,
				"ingressFrom": []any{
					map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"env": "prod"}}},
				},
				"additionalEgress": []any{
					map[string]any{
						"ports": []any{map[string]any{"protocol": "TCP", "port": int64(8443)}},
					},
				},
			},
		})
		manifest, err := renderHelmTemplateWithReleaseAndLookupErr(t, "1e3", "networkpolicy.yaml", npValues, nil)
		if err != nil {
			t.Fatalf("rendering networkpolicy.yaml: %v", err)
		}
		doc := testsupport.ParseYAMLMap(t, "networkpolicy.yaml", manifest)
		if doc["apiVersion"] != "networking.k8s.io/v1" || doc["kind"] != "NetworkPolicy" {
			t.Errorf("networkpolicy apiVersion/kind = %v/%v, want networking.k8s.io/v1/NetworkPolicy", doc["apiVersion"], doc["kind"])
		}
		if got := testsupport.YAMLPath(doc, "metadata", "name"); got != "1e3" {
			t.Errorf("networkpolicy metadata.name = %#v (%T), want string \"1e3\"", got, got)
		}
		if got := testsupport.YAMLPath(doc, "spec", "policyTypes"); !reflect.DeepEqual(got, []any{"Ingress", "Egress"}) {
			t.Errorf("networkpolicy spec.policyTypes = %#v, want [Ingress Egress]", got)
		}
		ingress, _ := testsupport.YAMLPath(doc, "spec", "ingress").([]any)
		// OTLP rule + health rule (metrics disabled => 2 rules, not 3).
		if len(ingress) != 2 {
			t.Fatalf("networkpolicy spec.ingress rules = %d, want 2 (OTLP + health; metrics disabled): %#v", len(ingress), ingress)
		}
		otlpRule, _ := ingress[0].(map[string]any)
		wantOTLPPorts := []any{
			map[string]any{"protocol": "TCP", "port": 14317},
			map[string]any{"protocol": "TCP", "port": 14318},
		}
		if !reflect.DeepEqual(otlpRule["ports"], wantOTLPPorts) {
			t.Errorf("networkpolicy OTLP ingress ports = %#v, want %#v", otlpRule["ports"], wantOTLPPorts)
		}
		wantIngressFrom := []any{
			map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"env": "prod"}}},
		}
		if !reflect.DeepEqual(otlpRule["from"], wantIngressFrom) {
			t.Errorf("networkpolicy OTLP ingress from = %#v, want %#v", otlpRule["from"], wantIngressFrom)
		}
		healthRule, _ := ingress[1].(map[string]any)
		wantHealthPorts := []any{
			map[string]any{"protocol": "TCP", "port": 13134},
		}
		if !reflect.DeepEqual(healthRule["ports"], wantHealthPorts) {
			t.Errorf("networkpolicy health ingress ports = %#v, want %#v", healthRule["ports"], wantHealthPorts)
		}
		egress, _ := testsupport.YAMLPath(doc, "spec", "egress").([]any)
		// DNS + HTTPS/443 + 2 GKE metadata server rules (default allowMetadataServer=true) + 1 additionalEgress = 5 rules.
		if len(egress) != 5 {
			t.Fatalf("networkpolicy spec.egress rules = %d, want 5 (DNS + 443 + 2 metadata server rules + additionalEgress): %#v", len(egress), egress)
		}
		extraEgress, _ := egress[4].(map[string]any)
		wantExtraPorts := []any{map[string]any{"protocol": "TCP", "port": 8443}}
		if !reflect.DeepEqual(extraEgress["ports"], wantExtraPorts) {
			t.Errorf("networkpolicy additionalEgress ports = %#v, want %#v", extraEgress["ports"], wantExtraPorts)
		}
		hasMetadataRule := func(rules []any, wantCIDR string, wantPort int) bool {
			for _, r := range rules {
				rm, _ := r.(map[string]any)
				toList, _ := rm["to"].([]any)
				portList, _ := rm["ports"].([]any)
				cidrMatch := false
				for _, peer := range toList {
					pm, _ := peer.(map[string]any)
					if ipb, _ := pm["ipBlock"].(map[string]any); ipb["cidr"] == wantCIDR {
						cidrMatch = true
					}
				}
				portMatch := false
				for _, p := range portList {
					pm, _ := p.(map[string]any)
					if pm["protocol"] == "TCP" && pm["port"] == wantPort {
						portMatch = true
					}
				}
				if cidrMatch && portMatch {
					return true
				}
			}
			return false
		}
		wantMetadataEndpoints := []struct {
			cidr string
			port int
		}{
			{"169.254.169.254/32", 80},
			{"169.254.169.254/32", 8080},
			{"169.254.169.252/32", 988},
			{"169.254.169.252/32", 987},
		}
		for _, ep := range wantMetadataEndpoints {
			if !hasMetadataRule(egress, ep.cidr, ep.port) {
				t.Errorf("default networkpolicy egress missing GKE metadata server rule (%s:%d TCP): %#v", ep.cidr, ep.port, egress)
			}
		}

		// allowMetadataServer: false omits all GKE metadata server egress rules.
		noMetaValues := helmValues(t, map[string]any{
			"networkPolicy": map[string]any{
				"enabled":             true,
				"allowMetadataServer": false,
			},
		})
		noMetaDoc := testsupport.ParseYAMLMap(t, "no-metadata networkpolicy.yaml", renderHelmTemplateWithValues(t, "networkpolicy.yaml", noMetaValues))
		noMetaEgress, _ := testsupport.YAMLPath(noMetaDoc, "spec", "egress").([]any)
		if len(noMetaEgress) != 2 {
			t.Fatalf("allowMetadataServer=false spec.egress rules = %d, want 2 (DNS + 443): %#v", len(noMetaEgress), noMetaEgress)
		}
		for _, ep := range wantMetadataEndpoints {
			if hasMetadataRule(noMetaEgress, ep.cidr, ep.port) {
				t.Errorf("allowMetadataServer=false unexpectedly rendered metadata server rule (%s:%d TCP): %#v", ep.cidr, ep.port, noMetaEgress)
			}
		}

		// Missing or null allowMetadataServer (e.g. helm upgrade --reuse-values) defaults safely to true.
		for _, tc := range []struct {
			name string
			edit helmValuesEdit
		}{
			{name: "null allowMetadataServer", edit: helmSet(nil, "networkPolicy", "allowMetadataServer")},
			{name: "omitted allowMetadataServer", edit: helmDrop("networkPolicy", "allowMetadataServer")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				v := helmValues(t, map[string]any{"networkPolicy": map[string]any{"enabled": true}})
				tc.edit(t, v)
				d := testsupport.ParseYAMLMap(t, tc.name+" networkpolicy.yaml", renderHelmTemplateWithValues(t, "networkpolicy.yaml", v))
				eg, _ := testsupport.YAMLPath(d, "spec", "egress").([]any)
				if len(eg) != 4 {
					t.Fatalf("%s: spec.egress len = %d, want 4: %#v", tc.name, len(eg), eg)
				}
				for _, ep := range wantMetadataEndpoints {
					if !hasMetadataRule(eg, ep.cidr, ep.port) {
						t.Errorf("%s: spec.egress missing GKE metadata server endpoint (%s:%d TCP): %#v", tc.name, ep.cidr, ep.port, eg)
					}
				}
			})
		}
	})

	t.Run("topologySpreadConstraints renders into both Deployment and StatefulSet pod specs", func(t *testing.T) {
		constraints := []any{
			map[string]any{
				"maxSkew":           int64(1),
				"topologyKey":       "topology.kubernetes.io/zone",
				"whenUnsatisfiable": "ScheduleAnyway",
				"labelSelector": map[string]any{
					"matchLabels": map[string]any{
						"app.kubernetes.io/name": "bigquery-otel-collector",
					},
				},
			},
		}
		for _, pqEnabled := range []bool{false, true} {
			values := helmValues(t, map[string]any{
				"persistentQueue":           map[string]any{"enabled": pqEnabled},
				"topologySpreadConstraints": constraints,
			})
			deployDoc := testsupport.ParseYAMLMap(t, "topology deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", values))
			got, _ := testsupport.YAMLPath(deployDoc, "spec", "template", "spec", "topologySpreadConstraints").([]any)
			if len(got) != 1 {
				t.Fatalf("persistentQueue=%v: topologySpreadConstraints len = %d, want 1", pqEnabled, len(got))
			}
			first, _ := got[0].(map[string]any)
			if first["topologyKey"] != "topology.kubernetes.io/zone" || first["maxSkew"] != 1 {
				t.Errorf("persistentQueue=%v: topologySpreadConstraints[0] = %#v", pqEnabled, first)
			}
		}
	})
}

// The Terraform module provisions the tables the collector would otherwise
// create, so each retention variable defaults to what the exporter applies
// when it creates that table, and a number of days becomes the partition
// expiration the exporter sets for that many days. One partition filter
// variable covers all four tables, so it defaults to what the exporter
// applies to each of them.
func TestTerraformRetentionMatchesExporter(t *testing.T) {
	cfg := bigqueryexporter.CreateDefaultConfig().(*bigqueryexporter.Config)
	vars := testsupport.ReadRepoText(t, "deploy/terraform/variables.tf")
	defaultOf := func(variable string) string {
		t.Helper()
		block := testsupport.TerraformBlock(vars, `variable "`+variable+`"`)
		if block == "" {
			t.Fatalf("variables.tf declares no %s", variable)
		}
		return testsupport.FirstCapture(`(?m)^  default\s+=\s+(.+)$`, block)
	}
	for table, days := range map[string]int{
		"otel_spans":      cfg.Traces.PartitionExpirationDays,
		"otel_logs":       cfg.Logs.PartitionExpirationDays,
		"otel_metrics":    cfg.Metrics.PartitionExpirationDays,
		"otel_quarantine": cfg.Quarantine.PartitionExpirationDays,
	} {
		variable := terraformExpirationVariables[table]
		if got := defaultOf(variable); got != strconv.Itoa(days) {
			t.Errorf("variables.tf %s defaults to %s, but the exporter creates %s with %d", variable, got, table, days)
		}
	}
	for table, required := range map[string]bool{
		"otel_spans":      cfg.Traces.RequirePartitionFilter,
		"otel_logs":       cfg.Logs.RequirePartitionFilter,
		"otel_metrics":    cfg.Metrics.RequirePartitionFilter,
		"otel_quarantine": cfg.Quarantine.RequirePartitionFilter,
	} {
		if got := defaultOf("require_partition_filter"); got != strconv.FormatBool(required) {
			t.Errorf("variables.tf require_partition_filter defaults to %s, but the exporter creates %s with %t", got, table, required)
		}
	}

	// exporterExpiration is the partition expiration the exporter gives a
	// table it creates with partition_expiration_days set to days.
	exporterExpiration := func(table string, days int) time.Duration {
		t.Helper()
		opts := schema.DestinationOptions{PartitionExpirationDays: days}
		if table == "otel_quarantine" {
			md, err := schema.QuarantineDestinationMetadataWithOptions(opts)
			if err != nil {
				t.Fatal(err)
			}
			return md.TimePartitioning.Expiration
		}
		in := schema.SpansTableSchema()
		switch table {
		case "otel_logs":
			in = schema.LogsTableSchema()
		case "otel_metrics":
			in = schema.MetricsTableSchema()
		}
		md, _, err := schema.DestinationMetadataWithOptions(in, "my-project", "otel", table, opts)
		if err != nil {
			t.Fatal(err)
		}
		return md.TimePartitioning.Expiration
	}
	mainTF := testsupport.ReadRepoText(t, "deploy/terraform/main.tf")
	for table, variable := range terraformExpirationVariables {
		perDay, err := strconv.ParseInt(testsupport.FirstCapture(`var\.`+variable+` \* ([0-9]+) : null`, mainTF), 10, 64)
		if err != nil {
			t.Fatalf("main.tf does not convert %s to milliseconds: %v", variable, err)
		}
		for _, days := range []int{0, 1, 30, 400} {
			if got, want := time.Duration(int64(days)*perDay)*time.Millisecond, exporterExpiration(table, days); got != want {
				t.Errorf("%s = %d expires %s partitions after %v, but the exporter expires them after %v",
					variable, days, table, got, want)
			}
		}
	}
}

// Strict Collector v0.166.0 service.telemetry schema (matching
// go.opentelemetry.io/collector/service/telemetry/otelconftelemetry +
// go.opentelemetry.io/contrib/otelconf/v0.3.0) decoded via confmap so unknown
// or deprecated v0.2.0 keys (such as metrics.address) fail closed without
// expanding go.mod dependencies.
type strictCollectorTelemetryConfig struct {
	Logs struct {
		Level             string         `mapstructure:"level"`
		Encoding          string         `mapstructure:"encoding"`
		Development       bool           `mapstructure:"development"`
		DisableCaller     bool           `mapstructure:"disable_caller"`
		DisableStacktrace bool           `mapstructure:"disable_stacktrace"`
		OutputPaths       []string       `mapstructure:"output_paths"`
		ErrorOutputPaths  []string       `mapstructure:"error_output_paths"`
		InitialFields     map[string]any `mapstructure:"initial_fields"`
	} `mapstructure:"logs"`
	Metrics struct {
		Level   string                        `mapstructure:"level"`
		Readers []strictCollectorMetricReader `mapstructure:"readers"`
	} `mapstructure:"metrics"`
}

type strictCollectorMetricReader struct {
	Pull *struct {
		Exporter struct {
			Prometheus *strictPrometheusReaderConfig `mapstructure:"prometheus"`
		} `mapstructure:"exporter"`
	} `mapstructure:"pull"`
}

type strictPrometheusReaderConfig struct {
	Host              *string `mapstructure:"host"`
	Port              *int    `mapstructure:"port"`
	WithoutScopeInfo  *bool   `mapstructure:"without_scope_info"`
	WithoutUnits      *bool   `mapstructure:"without_units"`
	WithoutTypeSuffix *bool   `mapstructure:"without_type_suffix"`
}

func decodeCollectorTelemetryConfig(t *testing.T, name string, collectorDoc map[string]any) *strictCollectorTelemetryConfig {
	t.Helper()
	rawTelem, ok := testsupport.YAMLPath(collectorDoc, "service", "telemetry").(map[string]any)
	if !ok || rawTelem == nil {
		t.Fatalf("%s has no service.telemetry mapping", name)
	}
	cfg := &strictCollectorTelemetryConfig{}
	cfg.Metrics.Level = "normal"
	if err := confmap.NewFromStringMap(rawTelem).Unmarshal(cfg); err != nil {
		t.Fatalf("%s: service.telemetry failed strict Collector v0.166.0 confmap decode: %v", name, err)
	}
	level := strings.ToLower(strings.TrimSpace(cfg.Metrics.Level))
	if !slices.Contains([]string{"none", "basic", "normal", "detailed"}, level) {
		t.Fatalf("%s: invalid service.telemetry.metrics.level %q", name, cfg.Metrics.Level)
	}
	if level != "none" && len(cfg.Metrics.Readers) == 0 {
		t.Fatalf("%s: service.telemetry.metrics.readers must be configured when metrics.level (%q) != none (otherwise Collector v0.166.0 binds localhost:8888)", name, cfg.Metrics.Level)
	}
	return cfg
}

func assertPrometheusPullReader(t *testing.T, name string, collectorDoc map[string]any, wantHost string, wantPort int) {
	t.Helper()
	cfg := decodeCollectorTelemetryConfig(t, name, collectorDoc)
	if strings.EqualFold(strings.TrimSpace(cfg.Metrics.Level), "none") {
		t.Fatalf("%s decoded Metrics.Level = none, want active metrics reader", name)
	}
	if len(cfg.Metrics.Readers) != 1 || cfg.Metrics.Readers[0].Pull == nil || cfg.Metrics.Readers[0].Pull.Exporter.Prometheus == nil {
		t.Fatalf("%s decoded Metrics.Readers = %+v, want 1 Prometheus pull reader", name, cfg.Metrics.Readers)
	}
	prom := cfg.Metrics.Readers[0].Pull.Exporter.Prometheus
	if prom.Host == nil {
		t.Errorf("%s Prometheus reader host = <nil>, want %q", name, wantHost)
	} else if *prom.Host != wantHost {
		t.Errorf("%s Prometheus reader host = %q, want %q", name, *prom.Host, wantHost)
	}
	if prom.Port == nil {
		t.Errorf("%s Prometheus reader port = <nil>, want %d", name, wantPort)
	} else if *prom.Port != wantPort {
		t.Errorf("%s Prometheus reader port = %d, want %d", name, *prom.Port, wantPort)
	}
	// If any Prometheus translation flag is explicitly set, it must remain true
	// (otelconftelemetry v0.166.0 defaults nil flags to true via applyPrometheusDefaults)
	// so metric names match hpa.yaml and collector-self-telemetry.json.
	for flagName, ptr := range map[string]*bool{
		"without_scope_info":  prom.WithoutScopeInfo,
		"without_units":       prom.WithoutUnits,
		"without_type_suffix": prom.WithoutTypeSuffix,
	} {
		if ptr != nil && !*ptr {
			t.Errorf("%s sets %s=false, which alters Prometheus metric names expected by HPA and Grafana dashboards", name, flagName)
		}
	}
}

func parseMultiDocYAML(t *testing.T, name, manifest string) []map[string]any {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(manifest))
	var docs []map[string]any
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("%s: decoding YAML document %d: %v\n%s", name, len(docs)+1, err, manifest)
		}
		if len(doc) > 0 {
			docs = append(docs, doc)
		}
	}
	return docs
}

func findPortEntry(ports []any, portName string) (map[string]any, bool) {
	for _, p := range ports {
		m, ok := p.(map[string]any)
		if ok && m["name"] == portName {
			return m, true
		}
	}
	return nil, false
}

func TestCollectorSelfTelemetryAndHeadlessService(t *testing.T) {
	t.Run("example configs and docker-compose expose self-telemetry on 8888", func(t *testing.T) {
		assertPrometheusPullReader(t, "example/otel-collector-config.yml", exampleCollectorConfig(t), "0.0.0.0", 8888)

		const hvPath = "example/otel-collector-high-volume-logs.yaml"
		hvDoc := testsupport.ParseYAMLMap(t, hvPath, expandDeployEnv(t, hvPath, testsupport.ReadRepoText(t, hvPath)))
		assertPrometheusPullReader(t, hvPath, hvDoc, "0.0.0.0", 8888)

		var compose struct {
			Services map[string]struct {
				Ports []string `yaml:"ports"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, "example/docker-compose.yml")), &compose); err != nil {
			t.Fatalf("parsing example/docker-compose.yml: %v", err)
		}
		ports := compose.Services["otelcollector"].Ports
		if !slices.Contains(ports, "127.0.0.1:8888:8888") {
			t.Errorf("example/docker-compose.yml ports = %v, want loopback-bound 127.0.0.1:8888:8888", ports)
		}
	})

	t.Run("Helm default Deployment binds 0.0.0.0:8888 and exposes metrics on ClusterIP Service", func(t *testing.T) {
		values := helmValues(t, nil)
		cmDoc := helmCollectorConfigWithValues(t, values)
		assertPrometheusPullReader(t, "default Helm configmap.yaml", cmDoc, "0.0.0.0", 8888)

		deployDoc := testsupport.ParseYAMLMap(t, "default deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", values))
		if got := deployDoc["kind"]; got != "Deployment" {
			t.Fatalf("kind = %v, want Deployment", got)
		}
		if got := testsupport.YAMLPath(deployDoc, "spec", "serviceName"); got != nil {
			t.Errorf("Deployment must not set spec.serviceName, got %v", got)
		}
		containers, _ := testsupport.YAMLPath(deployDoc, "spec", "template", "spec", "containers").([]any)
		if len(containers) != 1 {
			t.Fatalf("containers = %d, want 1", len(containers))
		}
		cPorts, _ := testsupport.YAMLPath(containers[0], "ports").([]any)
		if mp, ok := findPortEntry(cPorts, "metrics"); !ok || mp["containerPort"] != 8888 {
			t.Errorf("Deployment container metrics port = %v (found=%v), want containerPort 8888", mp, ok)
		}

		svcDocs := parseMultiDocYAML(t, "default service.yaml", renderHelmTemplateWithValues(t, "service.yaml", values))
		if len(svcDocs) != 1 {
			t.Fatalf("default service.yaml rendered %d Services, want 1 ClusterIP Service", len(svcDocs))
		}
		if got := testsupport.YAMLPath(svcDocs[0], "spec", "type"); got != "ClusterIP" {
			t.Errorf("primary Service spec.type = %v, want ClusterIP", got)
		}
		if comp := testsupport.YAMLPath(svcDocs[0], "metadata", "labels", "app.kubernetes.io/component"); comp != "collector" {
			t.Errorf("primary Service app.kubernetes.io/component = %v, want collector", comp)
		}
		sPorts, _ := testsupport.YAMLPath(svcDocs[0], "spec", "ports").([]any)
		if mp, ok := findPortEntry(sPorts, "metrics"); !ok || mp["port"] != 8888 || mp["targetPort"] != "metrics" {
			t.Errorf("primary Service metrics port = %v (found=%v), want port=8888 targetPort=metrics", mp, ok)
		}
	})

	t.Run("Helm StatefulSet (persistentQueue and values-high-volume-logs) wires dedicated headless Service", func(t *testing.T) {
		preset := testsupport.ParseYAMLMap(t, helmChartDir+"/values-high-volume-logs.yaml", testsupport.ReadRepoText(t, helmChartDir+"/values-high-volume-logs.yaml"))
		values := helmValues(t, preset)

		cmDoc := helmCollectorConfigWithValues(t, values)
		assertPrometheusPullReader(t, "high-volume Helm configmap.yaml", cmDoc, "0.0.0.0", 8888)

		stsDoc := testsupport.ParseYAMLMap(t, "statefulset deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", values))
		if got := stsDoc["kind"]; got != "StatefulSet" {
			t.Fatalf("kind = %v, want StatefulSet", got)
		}
		if got := testsupport.YAMLPath(stsDoc, "spec", "serviceName"); got != "bq-otel-headless" {
			t.Fatalf("StatefulSet spec.serviceName = %v, want bq-otel-headless", got)
		}
		stsSelector := testsupport.YAMLPath(stsDoc, "spec", "selector", "matchLabels")

		svcDocs := parseMultiDocYAML(t, "statefulset service.yaml", renderHelmTemplateWithValues(t, "service.yaml", values))
		if len(svcDocs) != 2 {
			t.Fatalf("StatefulSet service.yaml rendered %d Services, want 2 (ClusterIP + headless)", len(svcDocs))
		}
		if name := testsupport.YAMLPath(svcDocs[0], "metadata", "name"); name != "bq-otel" {
			t.Errorf("first Service name = %v, want bq-otel", name)
		}
		if typ := testsupport.YAMLPath(svcDocs[0], "spec", "type"); typ != "ClusterIP" {
			t.Errorf("first Service spec.type = %v, want ClusterIP", typ)
		}
		if comp := testsupport.YAMLPath(svcDocs[0], "metadata", "labels", "app.kubernetes.io/component"); comp != "collector" {
			t.Errorf("first Service app.kubernetes.io/component = %v, want collector", comp)
		}

		headless := svcDocs[1]
		if name := testsupport.YAMLPath(headless, "metadata", "name"); name != "bq-otel-headless" {
			t.Errorf("headless Service metadata.name = %v, want bq-otel-headless", name)
		}
		if comp := testsupport.YAMLPath(headless, "metadata", "labels", "app.kubernetes.io/component"); comp != "headless" {
			t.Errorf("headless Service app.kubernetes.io/component = %v, want headless", comp)
		}
		if cip := testsupport.YAMLPath(headless, "spec", "clusterIP"); cip != "None" {
			t.Errorf("headless Service spec.clusterIP = %v, want None", cip)
		}
		if typ := testsupport.YAMLPath(headless, "spec", "type"); typ != nil && typ != "ClusterIP" {
			t.Errorf("headless Service spec.type = %v, want omitted or ClusterIP", typ)
		}
		if sel := testsupport.YAMLPath(headless, "spec", "selector"); !reflect.DeepEqual(sel, stsSelector) {
			t.Errorf("headless Service selector = %v, want matching StatefulSet selector %v", sel, stsSelector)
		}
		primaryPorts, _ := testsupport.YAMLPath(svcDocs[0], "spec", "ports").([]any)
		if mp, ok := findPortEntry(primaryPorts, "metrics"); !ok || mp["port"] != 8888 || mp["targetPort"] != "metrics" {
			t.Errorf("primary Service metrics port = %v (found=%v), want port=8888 targetPort=metrics", mp, ok)
		}
		headlessPorts, _ := testsupport.YAMLPath(headless, "spec", "ports").([]any)
		if mp, ok := findPortEntry(headlessPorts, "metrics"); ok {
			t.Errorf("headless Service must not expose metrics port (avoids ServiceMonitor double-scraping), got %v", mp)
		}
	})

	t.Run("Helm StatefulSet upgrade compatibility preserves existing serviceName and omits duplicate Service", func(t *testing.T) {
		legacyLookup := func(apiVersion, kind, namespace, name string) map[string]any {
			if apiVersion == "apps/v1" && kind == "StatefulSet" && namespace == "observability" && name == "bq-otel" {
				return map[string]any{
					"spec": map[string]any{"serviceName": "bq-otel"},
				}
			}
			return nil
		}

		// Live helm upgrade with default persistentQueue.serviceName="" preserves
		// existing StatefulSet.spec.serviceName via lookup and avoids emitting a
		// duplicate Service with name bq-otel.
		upgradeValues := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{"enabled": true},
		})
		stsRaw, err := renderHelmTemplateWithLookupErr(t, "deployment.yaml", upgradeValues, legacyLookup)
		if err != nil {
			t.Fatalf("rendering deployment.yaml with legacy lookup: %v", err)
		}
		stsDoc := testsupport.ParseYAMLMap(t, "upgrade deployment.yaml", stsRaw)
		if got := testsupport.YAMLPath(stsDoc, "spec", "serviceName"); got != "bq-otel" {
			t.Fatalf("lookup-upgraded StatefulSet spec.serviceName = %v, want bq-otel", got)
		}
		svcRaw, err := renderHelmTemplateWithLookupErr(t, "service.yaml", upgradeValues, legacyLookup)
		if err != nil {
			t.Fatalf("rendering service.yaml with legacy lookup: %v", err)
		}
		svcDocs := parseMultiDocYAML(t, "upgrade service.yaml", svcRaw)
		if len(svcDocs) != 1 {
			t.Fatalf("lookup-upgraded service.yaml rendered %d Services, want 1 ClusterIP Service (no duplicate)", len(svcDocs))
		}
		if comp := testsupport.YAMLPath(svcDocs[0], "metadata", "labels", "app.kubernetes.io/component"); comp != "collector" {
			t.Errorf("lookup-upgraded Service app.kubernetes.io/component = %v, want collector", comp)
		}

		// Explicit persistentQueue.serviceName=<release> for GitOps / offline helm template.
		pinnedValues := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{
				"enabled":     true,
				"serviceName": "bq-otel",
			},
		})
		pinnedSts := testsupport.ParseYAMLMap(t, "pinned deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", pinnedValues))
		if got := testsupport.YAMLPath(pinnedSts, "spec", "serviceName"); got != "bq-otel" {
			t.Fatalf("pinned StatefulSet spec.serviceName = %v, want bq-otel", got)
		}
		pinnedSvcs := parseMultiDocYAML(t, "pinned service.yaml", renderHelmTemplateWithValues(t, "service.yaml", pinnedValues))
		if len(pinnedSvcs) != 1 {
			t.Fatalf("pinned service.yaml rendered %d Services, want 1 ClusterIP Service (no duplicate)", len(pinnedSvcs))
		}

		// Explicit custom DNS-1035 serviceName overrides lookup and names the headless Service.
		customValues := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{
				"enabled":     true,
				"serviceName": "my-headless",
			},
		})
		customStsRaw, err := renderHelmTemplateWithLookupErr(t, "deployment.yaml", customValues, legacyLookup)
		if err != nil {
			t.Fatalf("rendering deployment.yaml with custom serviceName: %v", err)
		}
		customSts := testsupport.ParseYAMLMap(t, "custom deployment.yaml", customStsRaw)
		if got := testsupport.YAMLPath(customSts, "spec", "serviceName"); got != "my-headless" {
			t.Fatalf("custom StatefulSet spec.serviceName = %v, want my-headless", got)
		}
		customSvcRaw, err := renderHelmTemplateWithLookupErr(t, "service.yaml", customValues, legacyLookup)
		if err != nil {
			t.Fatalf("rendering service.yaml with custom serviceName: %v", err)
		}
		customSvcs := parseMultiDocYAML(t, "custom service.yaml", customSvcRaw)
		if len(customSvcs) != 2 {
			t.Fatalf("custom service.yaml rendered %d Services, want 2", len(customSvcs))
		}
		if name := testsupport.YAMLPath(customSvcs[1], "metadata", "name"); name != "my-headless" {
			t.Errorf("custom headless Service name = %v, want my-headless", name)
		}
		if comp := testsupport.YAMLPath(customSvcs[1], "metadata", "labels", "app.kubernetes.io/component"); comp != "headless" {
			t.Errorf("custom headless Service app.kubernetes.io/component = %v, want headless", comp)
		}

		// Positive DNS-1035 boundary lengths (1 and 63 chars) must render cleanly.
		for _, validName := range []string{"a", strings.Repeat("a", 63)} {
			validValues := helmValues(t, map[string]any{
				"persistentQueue": map[string]any{
					"enabled":     true,
					"serviceName": validName,
				},
			})
			validSts := testsupport.ParseYAMLMap(t, "boundary deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", validValues))
			if got := testsupport.YAMLPath(validSts, "spec", "serviceName"); got != validName {
				t.Errorf("boundary StatefulSet spec.serviceName = %v, want %q (len=%d)", got, validName, len(validName))
			}
			validSvcs := parseMultiDocYAML(t, "boundary service.yaml", renderHelmTemplateWithValues(t, "service.yaml", validValues))
			if len(validSvcs) != 2 {
				t.Fatalf("boundary service.yaml (%q) rendered %d Services, want 2", validName, len(validSvcs))
			}
			if name := testsupport.YAMLPath(validSvcs[1], "metadata", "name"); name != validName {
				t.Errorf("boundary headless Service name = %v, want %q (len=%d)", name, validName, len(validName))
			}
		}

		// Invalid DNS-1035 labels (including digit-leading names) must fail closed.
		for _, badName := range []string{"123-headless", "0", "9abc", "Bad_Name!", "-leading", "trailing-", "has.dot", "<nil>", strings.Repeat("a", 64)} {
			badValues := helmValues(t, map[string]any{
				"persistentQueue": map[string]any{
					"enabled":     true,
					"serviceName": badName,
				},
			})
			for _, tmpl := range []string{"deployment.yaml", "service.yaml"} {
				_, err := renderHelmTemplateWithValuesErr(t, tmpl, badValues)
				if err == nil || !strings.Contains(err.Error(), "valid DNS-1035 label") {
					t.Errorf("negative control failed: %s with persistentQueue.serviceName=%q returned %v, want DNS-1035 error", tmpl, badName, err)
				}
			}
		}

		// Live `helm upgrade` of an existing legacy digit-leading or
		// >54-char (>63-char `<release>-headless` helper boundary)
		// StatefulSet release preserves spec.serviceName via `lookup`
		// without hitting the fallback DNS-1035 guard.
		long55Release := strings.Repeat("a", 55)
		for _, legacyRel := range []string{"1-prod", long55Release} {
			relLookup := func(apiVersion, kind, namespace, name string) map[string]any {
				if apiVersion == "apps/v1" && kind == "StatefulSet" && namespace == "observability" && name == legacyRel {
					return map[string]any{
						"spec": map[string]any{"serviceName": legacyRel},
					}
				}
				return nil
			}
			for _, unpinned := range []helmValuesEdit{
				helmSet("", "persistentQueue", "serviceName"),
				helmSet(nil, "persistentQueue", "serviceName"),
				helmDrop("persistentQueue", "serviceName"),
			} {
				vals := helmValues(t, map[string]any{"persistentQueue": map[string]any{"enabled": true}})
				unpinned(t, vals)
				stsRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, legacyRel, "deployment.yaml", vals, relLookup)
				if err != nil {
					t.Fatalf("live lookup upgrade for %q failed: %v", legacyRel, err)
				}
				stsDoc := testsupport.ParseYAMLMap(t, legacyRel+" lookup deployment.yaml", stsRaw)
				if got := testsupport.YAMLPath(stsDoc, "spec", "serviceName"); got != legacyRel {
					t.Errorf("live lookup upgrade for %q spec.serviceName = %v, want %q", legacyRel, got, legacyRel)
				}
				svcRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, legacyRel, "service.yaml", vals, relLookup)
				if err != nil {
					t.Fatalf("live lookup upgrade service.yaml for %q failed: %v", legacyRel, err)
				}
				svcs := parseMultiDocYAML(t, legacyRel+" lookup service.yaml", svcRaw)
				if len(svcs) != 1 {
					t.Errorf("live lookup upgrade service.yaml for %q rendered %d Services, want 1", legacyRel, len(svcs))
				}
			}
		}

		// Fresh installs and offline `helm template` renders (empty
		// lookup) must reject unpinned releases whose
		// `<release>-headless` Service name is not a valid DNS-1035
		// label (digit-leading, uppercase, or >54 chars -> >63 chars in
		// the template helper), while accepting the 54-char helper
		// boundary (63-char `<release>-headless`) and explicit DNS-1035
		// overrides on digit-leading releases. Helm CLI itself enforces
		// a 53-character release name limit, but a StatefulSet pod's
		// controller-revision-hash label only fits a 52-character name,
		// so the user-facing error recommends at most 52 characters and
		// scopes the pin advice to installs whose existing
		// spec.serviceName already matches.
		for _, badDefaultRel := range []string{"1-prod", "123", "1e3", "My-Prod", long55Release} {
			for _, unpinned := range []helmValuesEdit{
				helmSet("", "persistentQueue", "serviceName"),
				helmSet(nil, "persistentQueue", "serviceName"),
				helmDrop("persistentQueue", "serviceName"),
			} {
				vals := helmValues(t, map[string]any{"persistentQueue": map[string]any{"enabled": true}})
				unpinned(t, vals)
				for _, tmpl := range []string{"deployment.yaml", "service.yaml"} {
					_, err := renderHelmTemplateWithReleaseAndLookupErr(t, badDefaultRel, tmpl, vals, nil)
					if err == nil || !strings.Contains(err.Error(), "valid DNS-1035 label") {
						t.Errorf("negative control failed: %s for unpinned release %q returned %v, want DNS-1035 error", tmpl, badDefaultRel, err)
					} else {
						errText := err.Error()
						wantSubstrs := []string{
							"pin persistentQueue.serviceName=",
							"whose spec.serviceName already equals",
							"--cascade=orphan",
							statefulSetNameAdvice,
							"controller-revision-hash",
							fmt.Sprintf("already equals %q", badDefaultRel),
							fmt.Sprintf("pin persistentQueue.serviceName=%q", badDefaultRel),
							fmt.Sprintf("already %q from an unreleased build", badDefaultRel+"-headless"),
						}
						for _, wantSubstr := range wantSubstrs {
							if !strings.Contains(errText, wantSubstr) {
								t.Errorf("%s error for unpinned release %q = %v, missing %q", tmpl, badDefaultRel, err, wantSubstr)
							}
						}
						for _, stale := range []string{"at most 53 characters", "54 characters"} {
							if strings.Contains(errText, stale) {
								t.Errorf("%s error for unpinned release %q = %v, unexpectedly recommends %s", tmpl, badDefaultRel, err, stale)
							}
						}
					}
				}
			}
		}
		boundary54Rel := strings.Repeat("a", 54)
		boundary54Vals := helmValues(t, map[string]any{"persistentQueue": map[string]any{"enabled": true, "serviceName": ""}})
		b54StsRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, boundary54Rel, "deployment.yaml", boundary54Vals, nil)
		if err != nil {
			t.Fatalf("rendering deployment.yaml for 54-char release boundary: %v", err)
		}
		if got := testsupport.YAMLPath(testsupport.ParseYAMLMap(t, "54-char deployment.yaml", b54StsRaw), "spec", "serviceName"); got != boundary54Rel+"-headless" {
			t.Errorf("54-char release spec.serviceName = %v, want %q", got, boundary54Rel+"-headless")
		}
		b54SvcRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, boundary54Rel, "service.yaml", boundary54Vals, nil)
		if err != nil {
			t.Fatalf("rendering service.yaml for 54-char release boundary: %v", err)
		}
		b54Svcs := parseMultiDocYAML(t, "54-char service.yaml", b54SvcRaw)
		if len(b54Svcs) != 2 || testsupport.YAMLPath(b54Svcs[1], "metadata", "name") != boundary54Rel+"-headless" {
			t.Errorf("54-char release service.yaml = %v, want 2 Services with headless name %q", b54Svcs, boundary54Rel+"-headless")
		}

		explicitHeadlessOnDigit := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{
				"enabled":     true,
				"serviceName": "my-headless",
			},
		})
		expDigitStsRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, "1-prod", "deployment.yaml", explicitHeadlessOnDigit, nil)
		if err != nil {
			t.Fatalf("rendering deployment.yaml for 1-prod with explicit DNS-1035 serviceName: %v", err)
		}
		if got := testsupport.YAMLPath(testsupport.ParseYAMLMap(t, "1-prod explicit deployment.yaml", expDigitStsRaw), "spec", "serviceName"); got != "my-headless" {
			t.Errorf("1-prod explicit spec.serviceName = %v, want my-headless", got)
		}
		expDigitSvcRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, "1-prod", "service.yaml", explicitHeadlessOnDigit, nil)
		if err != nil {
			t.Fatalf("rendering service.yaml for 1-prod with explicit DNS-1035 serviceName: %v", err)
		}
		expDigitSvcs := parseMultiDocYAML(t, "1-prod explicit service.yaml", expDigitSvcRaw)
		if len(expDigitSvcs) != 2 || testsupport.YAMLPath(expDigitSvcs[1], "metadata", "name") != "my-headless" {
			t.Errorf("1-prod explicit service.yaml = %v, want 2 Services with headless name my-headless", expDigitSvcs)
		}

		// Legacy digit-leading release names pinned equal to .Release.Name (DNS-1123)
		// skip creating a new headless Service and stay upgradable, while any
		// differing headless Service name still requires DNS-1035.
		legacyDigitPin := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{
				"enabled":     true,
				"serviceName": "1-prod",
			},
		})
		digitStsRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, "1-prod", "deployment.yaml", legacyDigitPin, nil)
		if err != nil {
			t.Fatalf("rendering deployment.yaml for release 1-prod with matching pin: %v", err)
		}
		digitSts := testsupport.ParseYAMLMap(t, "1-prod deployment.yaml", digitStsRaw)
		if got := testsupport.YAMLPath(digitSts, "spec", "serviceName"); got != "1-prod" {
			t.Errorf("1-prod StatefulSet spec.serviceName = %v, want 1-prod", got)
		}
		digitSvcRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, "1-prod", "service.yaml", legacyDigitPin, nil)
		if err != nil {
			t.Fatalf("rendering service.yaml for release 1-prod with matching pin: %v", err)
		}
		digitSvcs := parseMultiDocYAML(t, "1-prod service.yaml", digitSvcRaw)
		if len(digitSvcs) != 1 {
			t.Fatalf("1-prod pinned service.yaml rendered %d Services, want 1 ClusterIP Service", len(digitSvcs))
		}
		for _, badDigitSvc := range []string{"1-prod-headless", "1-other"} {
			badDigitValues := helmValues(t, map[string]any{
				"persistentQueue": map[string]any{
					"enabled":     true,
					"serviceName": badDigitSvc,
				},
			})
			for _, tmpl := range []string{"deployment.yaml", "service.yaml"} {
				_, err := renderHelmTemplateWithReleaseAndLookupErr(t, "1-prod", tmpl, badDigitValues, nil)
				if err == nil || !strings.Contains(err.Error(), "valid DNS-1035 label") {
					t.Errorf("negative control failed: 1-prod %s with serviceName=%q returned %v, want DNS-1035 error", tmpl, badDigitSvc, err)
				}
			}
		}
		badDNS1123Pin := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{
				"enabled":     true,
				"serviceName": "-bad",
			},
		})
		if _, err := renderHelmTemplateWithReleaseAndLookupErr(t, "-bad", "deployment.yaml", badDNS1123Pin, nil); err == nil || !strings.Contains(err.Error(), "valid DNS-1123 label") {
			t.Errorf("negative control failed: -bad release with matching pin returned %v, want DNS-1123 error", err)
		}

		// Numeric and scientific-notation release names pinned to
		// themselves must render as quoted YAML strings (not integers
		// or floats like 123 or 1000) across StatefulSet, Deployment,
		// Service, ConfigMap, HPA, PVC, and ServiceAccount.
		for _, numRelease := range []string{"123", "1e3"} {
			numPinValues := helmValues(t, map[string]any{
				"persistentQueue": map[string]any{
					"enabled":     true,
					"serviceName": numRelease,
				},
				"autoscaling": map[string]any{
					"enabled": true,
				},
			})
			stsRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, numRelease, "deployment.yaml", numPinValues, nil)
			if err != nil {
				t.Fatalf("rendering deployment.yaml for release %q: %v", numRelease, err)
			}
			wantConfigName := numRelease + "-config"
			if !strings.Contains(stsRaw, fmt.Sprintf("name: %q", wantConfigName)) {
				t.Errorf("release %q StatefulSet deployment.yaml did not quote configMap volume name %q:\n%s", numRelease, wantConfigName, stsRaw)
			}
			stsDoc := testsupport.ParseYAMLMap(t, numRelease+" deployment.yaml", stsRaw)
			for _, check := range []struct {
				label string
				val   any
			}{
				{label: "StatefulSet metadata.name", val: testsupport.YAMLPath(stsDoc, "metadata", "name")},
				{label: "StatefulSet metadata.labels.instance", val: testsupport.YAMLPath(stsDoc, "metadata", "labels", "app.kubernetes.io/instance")},
				{label: "StatefulSet spec.serviceName", val: testsupport.YAMLPath(stsDoc, "spec", "serviceName")},
				{label: "StatefulSet spec.selector.matchLabels.instance", val: testsupport.YAMLPath(stsDoc, "spec", "selector", "matchLabels", "app.kubernetes.io/instance")},
				{label: "StatefulSet pod template instance label", val: testsupport.YAMLPath(stsDoc, "spec", "template", "metadata", "labels", "app.kubernetes.io/instance")},
			} {
				if s, ok := check.val.(string); !ok || s != numRelease {
					t.Errorf("release %q %s = %T(%v), want string(%q)", numRelease, check.label, check.val, check.val, numRelease)
				}
			}
			stsVols, _ := testsupport.YAMLPath(stsDoc, "spec", "template", "spec", "volumes").([]any)
			if cfgVol, ok := findPortEntry(stsVols, "config"); !ok || testsupport.YAMLPath(cfgVol, "configMap", "name") != wantConfigName {
				t.Errorf("release %q StatefulSet config volume = %v (found=%v), want configMap.name=%q", numRelease, cfgVol, ok, wantConfigName)
			}

			svcRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, numRelease, "service.yaml", numPinValues, nil)
			if err != nil {
				t.Fatalf("rendering service.yaml for release %q: %v", numRelease, err)
			}
			svcDocs := parseMultiDocYAML(t, numRelease+" service.yaml", svcRaw)
			if len(svcDocs) != 1 {
				t.Fatalf("release %q service.yaml rendered %d Services, want 1", numRelease, len(svcDocs))
			}
			for _, check := range []struct {
				label string
				val   any
			}{
				{label: "Service metadata.name", val: testsupport.YAMLPath(svcDocs[0], "metadata", "name")},
				{label: "Service metadata.labels.instance", val: testsupport.YAMLPath(svcDocs[0], "metadata", "labels", "app.kubernetes.io/instance")},
				{label: "Service spec.selector.instance", val: testsupport.YAMLPath(svcDocs[0], "spec", "selector", "app.kubernetes.io/instance")},
			} {
				if s, ok := check.val.(string); !ok || s != numRelease {
					t.Errorf("release %q %s = %T(%v), want string(%q)", numRelease, check.label, check.val, check.val, numRelease)
				}
			}

			cmRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, numRelease, "configmap.yaml", numPinValues, nil)
			if err != nil {
				t.Fatalf("rendering configmap.yaml for release %q: %v", numRelease, err)
			}
			if !strings.Contains(cmRaw, fmt.Sprintf("name: %q", wantConfigName)) {
				t.Errorf("release %q configmap.yaml did not quote metadata.name %q:\n%s", numRelease, wantConfigName, cmRaw)
			}
			cmDoc := testsupport.ParseYAMLMap(t, numRelease+" configmap.yaml", cmRaw)
			if got := testsupport.YAMLPath(cmDoc, "metadata", "name"); got != wantConfigName {
				t.Errorf("release %q ConfigMap metadata.name = %T(%v), want string(%q)", numRelease, got, got, wantConfigName)
			}
			if got := testsupport.YAMLPath(cmDoc, "metadata", "labels", "app.kubernetes.io/instance"); got != numRelease {
				t.Errorf("release %q ConfigMap instance label = %T(%v), want string(%q)", numRelease, got, got, numRelease)
			}

			hpaRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, numRelease, "hpa.yaml", numPinValues, nil)
			if err != nil {
				t.Fatalf("rendering hpa.yaml for release %q: %v", numRelease, err)
			}
			hpaDoc := testsupport.ParseYAMLMap(t, numRelease+" hpa.yaml", hpaRaw)
			for _, check := range []struct {
				label string
				val   any
			}{
				{label: "HPA metadata.name", val: testsupport.YAMLPath(hpaDoc, "metadata", "name")},
				{label: "HPA metadata.labels.instance", val: testsupport.YAMLPath(hpaDoc, "metadata", "labels", "app.kubernetes.io/instance")},
				{label: "HPA spec.scaleTargetRef.name", val: testsupport.YAMLPath(hpaDoc, "spec", "scaleTargetRef", "name")},
			} {
				if s, ok := check.val.(string); !ok || s != numRelease {
					t.Errorf("release %q %s = %T(%v), want string(%q)", numRelease, check.label, check.val, check.val, numRelease)
				}
			}

			pvcValues := helmValues(t, map[string]any{"persistence": map[string]any{"enabled": true}})
			pvcRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, numRelease, "pvc.yaml", pvcValues, nil)
			if err != nil {
				t.Fatalf("rendering pvc.yaml for release %q: %v", numRelease, err)
			}
			wantQueueName := numRelease + "-queue"
			if !strings.Contains(pvcRaw, fmt.Sprintf("name: %q", wantQueueName)) {
				t.Errorf("release %q pvc.yaml did not quote metadata.name %q:\n%s", numRelease, wantQueueName, pvcRaw)
			}
			pvcDoc := testsupport.ParseYAMLMap(t, numRelease+" pvc.yaml", pvcRaw)
			if got := testsupport.YAMLPath(pvcDoc, "metadata", "name"); got != wantQueueName {
				t.Errorf("release %q PVC metadata.name = %T(%v), want string(%q)", numRelease, got, got, wantQueueName)
			}
			if got := testsupport.YAMLPath(pvcDoc, "metadata", "labels", "app.kubernetes.io/instance"); got != numRelease {
				t.Errorf("release %q PVC instance label = %T(%v), want string(%q)", numRelease, got, got, numRelease)
			}
			pvcDeployRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, numRelease, "deployment.yaml", pvcValues, nil)
			if err != nil {
				t.Fatalf("rendering persistence deployment.yaml for release %q: %v", numRelease, err)
			}
			if !strings.Contains(pvcDeployRaw, fmt.Sprintf("name: %q", wantConfigName)) {
				t.Errorf("release %q persistence deployment.yaml did not quote configMap volume name %q:\n%s", numRelease, wantConfigName, pvcDeployRaw)
			}
			if !strings.Contains(pvcDeployRaw, fmt.Sprintf("claimName: %q", wantQueueName)) {
				t.Errorf("release %q persistence deployment.yaml did not quote PVC claimName %q:\n%s", numRelease, wantQueueName, pvcDeployRaw)
			}
			pvcDeployDoc := testsupport.ParseYAMLMap(t, numRelease+" persistence deployment.yaml", pvcDeployRaw)
			pvcVols, _ := testsupport.YAMLPath(pvcDeployDoc, "spec", "template", "spec", "volumes").([]any)
			if cfgVol, ok := findPortEntry(pvcVols, "config"); !ok || testsupport.YAMLPath(cfgVol, "configMap", "name") != wantConfigName {
				t.Errorf("release %q Deployment config volume = %v (found=%v), want configMap.name=%q", numRelease, cfgVol, ok, wantConfigName)
			}
			if qVol, ok := findPortEntry(pvcVols, "file-storage"); !ok || testsupport.YAMLPath(qVol, "persistentVolumeClaim", "claimName") != wantQueueName {
				t.Errorf("release %q Deployment file-storage volume = %v (found=%v), want claimName=%q", numRelease, qVol, ok, wantQueueName)
			}

			saValues := helmValues(t, map[string]any{"serviceAccount": map[string]any{"create": true}})
			saRaw, err := renderHelmTemplateWithReleaseAndLookupErr(t, numRelease, "serviceaccount.yaml", saValues, nil)
			if err != nil {
				t.Fatalf("rendering serviceaccount.yaml for release %q: %v", numRelease, err)
			}
			saDoc := testsupport.ParseYAMLMap(t, numRelease+" serviceaccount.yaml", saRaw)
			if got := testsupport.YAMLPath(saDoc, "metadata", "labels", "app.kubernetes.io/instance"); got != numRelease {
				t.Errorf("release %q ServiceAccount instance label = %T(%v), want string(%q)", numRelease, got, got, numRelease)
			}
		}
	})

	t.Run("custom port override, port collision guards, disabled metrics, and HPA pod-metrics guard", func(t *testing.T) {
		for _, pqEnabled := range []bool{false, true} {
			customPortValues := helmValues(t, map[string]any{
				"persistentQueue": map[string]any{"enabled": pqEnabled},
				"telemetry": map[string]any{
					"metrics": map[string]any{"port": int64(9090)},
				},
			})
			assertPrometheusPullReader(t, fmt.Sprintf("custom port 9090 (pq=%v) configmap.yaml", pqEnabled), helmCollectorConfigWithValues(t, customPortValues), "0.0.0.0", 9090)

			deployDoc := testsupport.ParseYAMLMap(t, "custom port deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", customPortValues))
			containers, _ := testsupport.YAMLPath(deployDoc, "spec", "template", "spec", "containers").([]any)
			if len(containers) != 1 {
				t.Fatalf("custom port deployment.yaml (pq=%v) containers = %d, want 1", pqEnabled, len(containers))
			}
			cPorts, _ := testsupport.YAMLPath(containers[0], "ports").([]any)
			if mp, ok := findPortEntry(cPorts, "metrics"); !ok || mp["containerPort"] != 9090 {
				t.Errorf("custom port deployment.yaml (pq=%v) container metrics port = %v (found=%v), want containerPort 9090", pqEnabled, mp, ok)
			}

			svcDocs := parseMultiDocYAML(t, "custom port service.yaml", renderHelmTemplateWithValues(t, "service.yaml", customPortValues))
			wantSvcs := 1
			if pqEnabled {
				wantSvcs = 2
			}
			if len(svcDocs) != wantSvcs {
				t.Fatalf("custom port service.yaml (pq=%v) rendered %d Services, want %d", pqEnabled, len(svcDocs), wantSvcs)
			}
			sPorts, _ := testsupport.YAMLPath(svcDocs[0], "spec", "ports").([]any)
			if mp, ok := findPortEntry(sPorts, "metrics"); !ok || mp["port"] != 9090 || mp["targetPort"] != "metrics" {
				t.Errorf("primary Service (pq=%v) custom metrics port = %v (found=%v), want port=9090 targetPort=metrics", pqEnabled, mp, ok)
			}
			if pqEnabled {
				hPorts, _ := testsupport.YAMLPath(svcDocs[1], "spec", "ports").([]any)
				if mp, ok := findPortEntry(hPorts, "metrics"); ok {
					t.Errorf("headless Service must not expose custom metrics port, got %v", mp)
				}
			}
		}

		for _, badPort := range []any{int64(0), int64(-1), int64(70000), "abc", "8888.5", "010", "00", "-010", "08888"} {
			badValues := helmValues(t, map[string]any{
				"telemetry": map[string]any{"metrics": map[string]any{"port": badPort}},
			})
			for _, tmpl := range []string{"configmap.yaml", "deployment.yaml", "service.yaml"} {
				if _, err := renderHelmTemplateWithValuesErr(t, tmpl, badValues); err == nil {
					t.Errorf("negative control failed: %s accepted invalid telemetry.metrics.port=%v", tmpl, badPort)
				}
			}
		}

		// Port collisions with OTLP gRPC, OTLP HTTP, and active healthCheck must fail closed.
		for _, tc := range []struct {
			name      string
			overrides map[string]any
			wantErr   string
		}{
			{
				name:      "collides with default receivers.grpc.port",
				overrides: map[string]any{"telemetry": map[string]any{"metrics": map[string]any{"port": int64(4317)}}},
				wantErr:   "receivers.grpc.port",
			},
			{
				name:      "collides with default receivers.http.port",
				overrides: map[string]any{"telemetry": map[string]any{"metrics": map[string]any{"port": int64(4318)}}},
				wantErr:   "receivers.http.port",
			},
			{
				name:      "collides with default active healthCheck.port",
				overrides: map[string]any{"telemetry": map[string]any{"metrics": map[string]any{"port": int64(13133)}}},
				wantErr:   "healthCheck.port",
			},
			{
				name: "collides with custom active healthCheck.port",
				overrides: map[string]any{
					"healthCheck": map[string]any{"enabled": true, "port": int64(19999)},
					"telemetry":   map[string]any{"metrics": map[string]any{"port": int64(19999)}},
				},
				wantErr: "healthCheck.port",
			},
		} {
			badValues := helmValues(t, tc.overrides)
			for _, tmpl := range []string{"configmap.yaml", "deployment.yaml", "service.yaml"} {
				_, err := renderHelmTemplateWithValuesErr(t, tmpl, badValues)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("negative control %s: %s returned %v, want error containing %q", tc.name, tmpl, err, tc.wantErr)
				}
			}
		}

		// Port 13133 is allowed when healthCheck is disabled (boolean false, string "false"/"FALSE", or nil/empty),
		// and health_check extension, health containerPort/probes, and health Service ports must all be omitted.
		for _, offVal := range []any{false, "false", "FALSE"} {
			healthDisabledValues := helmValues(t, map[string]any{
				"persistentQueue": map[string]any{"enabled": true},
				"healthCheck":     map[string]any{"enabled": offVal},
				"telemetry":       map[string]any{"metrics": map[string]any{"port": int64(13133)}},
			})
			cmDoc := helmCollectorConfigWithValues(t, healthDisabledValues)
			assertPrometheusPullReader(t, fmt.Sprintf("healthCheck disabled (%v) port 13133", offVal), cmDoc, "0.0.0.0", 13133)
			if ext, _ := testsupport.YAMLPath(cmDoc, "extensions").(map[string]any); ext != nil {
				if _, found := ext["health_check"]; found {
					t.Errorf("healthCheck.enabled=%v must omit extensions.health_check from configmap.yaml, got %v", offVal, ext)
				}
			}
			if svcExts, _ := testsupport.YAMLPath(cmDoc, "service", "extensions").([]any); slices.Contains(svcExts, any("health_check")) {
				t.Errorf("healthCheck.enabled=%v must omit health_check from service.extensions, got %v", offVal, svcExts)
			}

			deployDoc := testsupport.ParseYAMLMap(t, fmt.Sprintf("healthCheck disabled (%v) deployment.yaml", offVal), renderHelmTemplateWithValues(t, "deployment.yaml", healthDisabledValues))
			containers, _ := testsupport.YAMLPath(deployDoc, "spec", "template", "spec", "containers").([]any)
			if len(containers) != 1 {
				t.Fatalf("healthCheck disabled (%v) deployment.yaml containers = %d, want 1", offVal, len(containers))
			}
			cPorts, _ := testsupport.YAMLPath(containers[0], "ports").([]any)
			if mp, ok := findPortEntry(cPorts, "health"); ok {
				t.Errorf("healthCheck.enabled=%v still exposed health containerPort on deployment.yaml: %v", offVal, mp)
			}
			for _, probe := range []string{"startupProbe", "livenessProbe", "readinessProbe"} {
				if got := testsupport.YAMLPath(containers[0], probe); got != nil {
					t.Errorf("healthCheck.enabled=%v still rendered %s on deployment.yaml: %v", offVal, probe, got)
				}
			}

			svcDocs := parseMultiDocYAML(t, fmt.Sprintf("healthCheck disabled (%v) service.yaml", offVal), renderHelmTemplateWithValues(t, "service.yaml", healthDisabledValues))
			if len(svcDocs) != 2 {
				t.Fatalf("healthCheck disabled (%v) service.yaml rendered %d Services, want 2", offVal, len(svcDocs))
			}
			for i, svc := range svcDocs {
				sPorts, _ := testsupport.YAMLPath(svc, "spec", "ports").([]any)
				if mp, ok := findPortEntry(sPorts, "health"); ok {
					t.Errorf("healthCheck.enabled=%v still exposed health port on Service[%d]: %v", offVal, i, mp)
				}
			}
		}
		// String "true" still counts as enabled for collision checks.
		healthStrTrueValues := helmValues(t, map[string]any{
			"healthCheck": map[string]any{"enabled": "true"},
			"telemetry":   map[string]any{"metrics": map[string]any{"port": int64(13133)}},
		})
		if _, err := renderHelmTemplateWithValuesErr(t, "configmap.yaml", healthStrTrueValues); err == nil {
			t.Error("negative control failed: configmap.yaml allowed metrics port 13133 when healthCheck.enabled=\"true\"")
		}
		// Invalid non-boolean healthCheck.enabled values (including literal "<nil>")
		// must fail closed across configmap, deployment, and service, while real nil
		// disables probes cleanly.
		nilHealthValues := helmValues(t, map[string]any{
			"healthCheck": map[string]any{"enabled": nil},
			"telemetry":   map[string]any{"metrics": map[string]any{"port": int64(13133)}},
		})
		assertPrometheusPullReader(t, "nil healthCheck.enabled frees port 13133", helmCollectorConfigWithValues(t, nilHealthValues), "0.0.0.0", 13133)

		for _, badHealthEnabled := range []any{"0", "no", "off", "yes", "fals", "<nil>"} {
			badValues := helmValues(t, map[string]any{
				"healthCheck": map[string]any{"enabled": badHealthEnabled},
			})
			for _, tmpl := range []string{"configmap.yaml", "deployment.yaml", "service.yaml"} {
				_, err := renderHelmTemplateWithValuesErr(t, tmpl, badValues)
				if err == nil || !strings.Contains(err.Error(), "must be a boolean") {
					t.Errorf("negative control failed: %s accepted healthCheck.enabled=%q (%v)", tmpl, badHealthEnabled, err)
				}
			}
		}

		// Invalid non-boolean telemetry.metrics.enabled strings (including literal "<nil>") must fail closed.
		for _, badEnabled := range []any{"yes", "off", "0", "fals", "<nil>"} {
			badValues := helmValues(t, map[string]any{
				"telemetry": map[string]any{"metrics": map[string]any{"enabled": badEnabled}},
			})
			for _, tmpl := range []string{"configmap.yaml", "deployment.yaml", "service.yaml", "hpa.yaml"} {
				_, err := renderHelmTemplateWithValuesErr(t, tmpl, badValues)
				if err == nil || !strings.Contains(err.Error(), "must be a boolean") {
					t.Errorf("negative control failed: %s accepted telemetry.metrics.enabled=%q (%v)", tmpl, badEnabled, err)
				}
			}
		}

		// Missing or nil telemetry.metrics.enabled defaults to enabled (0.0.0.0:8888)
		// for `--reuse-values` compatibility.
		nilEnabledValues := helmValues(t, map[string]any{
			"telemetry": map[string]any{"metrics": map[string]any{"enabled": nil}},
		})
		assertPrometheusPullReader(t, "nil telemetry.metrics.enabled defaults to 0.0.0.0:8888", helmCollectorConfigWithValues(t, nilEnabledValues), "0.0.0.0", 8888)

		for _, offVal := range []any{false, "FALSE", "false"} {
			disabledValues := helmValues(t, map[string]any{
				"telemetry": map[string]any{
					"metrics": map[string]any{"enabled": offVal},
				},
			})
			disabledCM := helmCollectorConfigWithValues(t, disabledValues)
			decodedDisabled := decodeCollectorTelemetryConfig(t, fmt.Sprintf("disabled metrics (%v) configmap.yaml", offVal), disabledCM)
			if !strings.EqualFold(strings.TrimSpace(decodedDisabled.Metrics.Level), "none") {
				t.Errorf("disabled metrics (%v) Level = %q, want none", offVal, decodedDisabled.Metrics.Level)
			}
			disabledDeploy := testsupport.ParseYAMLMap(t, fmt.Sprintf("disabled metrics (%v) deployment.yaml", offVal), renderHelmTemplateWithValues(t, "deployment.yaml", disabledValues))
			containers, _ := testsupport.YAMLPath(disabledDeploy, "spec", "template", "spec", "containers").([]any)
			if len(containers) != 1 {
				t.Fatalf("disabled metrics (%v) deployment.yaml containers = %d, want 1", offVal, len(containers))
			}
			cPorts, _ := testsupport.YAMLPath(containers[0], "ports").([]any)
			if _, found := findPortEntry(cPorts, "metrics"); found {
				t.Errorf("disabled telemetry.metrics (%v) still exposed metrics containerPort on Deployment: %v", offVal, cPorts)
			}
			disabledSvc := parseMultiDocYAML(t, fmt.Sprintf("disabled metrics (%v) service.yaml", offVal), renderHelmTemplateWithValues(t, "service.yaml", disabledValues))[0]
			sPorts, _ := testsupport.YAMLPath(disabledSvc, "spec", "ports").([]any)
			if _, found := findPortEntry(sPorts, "metrics"); found {
				t.Errorf("disabled telemetry.metrics (%v) still exposed metrics port on Service: %v", offVal, sPorts)
			}
		}

		// HPA with custom pod metrics must fail closed when telemetry.metrics.enabled is false.
		for _, metricKey := range []string{"queueDepthMetric", "admittedRateMetric"} {
			hpaWithDisabledTelemetry := helmValues(t, map[string]any{
				"telemetry": map[string]any{"metrics": map[string]any{"enabled": false}},
				"autoscaling": map[string]any{
					"enabled": true,
					metricKey: map[string]any{"enabled": true},
				},
			})
			if _, err := renderHelmTemplateWithValuesErr(t, "hpa.yaml", hpaWithDisabledTelemetry); err == nil {
				t.Errorf("negative control failed: hpa.yaml allowed %s.enabled=true when telemetry.metrics.enabled=false", metricKey)
			}
		}
	})

	t.Run("deploy/README.md documents StatefulSet upgrade paths, PodMonitoring vs ServiceMonitor selectors, and CI reuse-values strips telemetry", func(t *testing.T) {
		readme := testsupport.ReadRepoText(t, "deploy/README.md")
		for _, want := range []string{
			"persistentQueue.serviceName",
			"--cascade=orphan",
			"app.kubernetes.io/component: collector",
			"PodMonitoring",
			"selects **pods** directly",
			"ServiceMonitor",
			"port: metrics",
			"targetPort: metrics",
			"Flux",
			"HelmRelease",
			"Argo CD",
			"DNS-1123",
			"DNS-1035",
			"1-prod",
			statefulSetNameAdvice,
			"controller-revision-hash",
			"fresh installs",
			"offline upgrades",
			"distinct from `<release>`",
			"Leaving `persistentQueue.serviceName` empty on a digit-leading release",
			"--set-string persistentQueue.serviceName=<release>",
			"persistentQueue.serviceName: \"<release>\"",
			"already equals `<release>`",
			"Only when the existing `StatefulSet.spec.serviceName` already equals `<release>` (such as `v0.1.0`/`v0.2.0` installs), pin `persistentQueue.serviceName: \"<release>\"`",
			"whose `StatefulSet.spec.serviceName` is already `<release>-headless`, do **not** pin `persistentQueue.serviceName: \"<release>\"`",
			"offline `helm template` rejects `1-prod-headless` as non-DNS-1035",
			"for offline upgrades of an existing digit-leading DNS-1123 release whose `StatefulSet.spec.serviceName` already equals `<release>`",
			"53-character release-name limit",
			"do **not** use `helm upgrade --dry-run=server`",
			"collector-h",
			"templates/service.yaml",
		} {
			if !strings.Contains(readme, want) {
				t.Errorf("deploy/README.md is missing required operator guidance %q", want)
			}
		}
		// TestHelmStatefulSetCutoverRunbookStopsAtFirstFailure checks and
		// runs the cutover block itself.
		for _, forbid := range []string{
			"skips that explicit-name check and still renders",
			"--set persistentQueue.serviceName=<release>",
			"persistentQueue.serviceName: <release>",
			"at most 53 characters",
			"54 characters",
			"maxReleaseNameLength",
		} {
			if strings.Contains(readme, forbid) {
				t.Errorf("deploy/README.md still contains stale or unquoted snippet %q", forbid)
			}
		}
		if unquotedYAML := regexp.MustCompile(`(?m)^\s*(?:name|app\.kubernetes\.io/instance|serviceName):\s*<release>(?:[[:space:]#]|$)`); unquotedYAML.MatchString(readme) {
			t.Errorf("deploy/README.md contains unquoted YAML <release> placeholder: %q", unquotedYAML.FindString(readme))
		}
		serviceMonitorSnippet := regexp.MustCompile("(?s)```yaml\\r?\\n\\s*apiVersion: monitoring\\.coreos\\.com/v1\\r?\\n\\s*kind: ServiceMonitor\\r?\\n\\s*metadata:\\r?\\n\\s*name: \"<release>\"\\r?\\n.*?app\\.kubernetes\\.io/instance: \"<release>\"\\r?\\n\\s*app\\.kubernetes\\.io/component: collector\\r?\\n.*?endpoints:\\r?\\n\\s*- port: metrics\\r?\\n\\s*```")
		if !serviceMonitorSnippet.MatchString(readme) {
			t.Error("deploy/README.md is missing the fenced YAML ServiceMonitor example quoting \"<release>\" and selecting app.kubernetes.io/component: collector and endpoints[].port: metrics")
		}
		valuesYAML := testsupport.ReadRepoText(t, helmChartDir+"/values.yaml")
		for _, want := range []string{"Flux", "HelmRelease", "Argo CD", "DNS-1123", "DNS-1035", `distinct from "<release>"`, "digit-leading release", statefulSetNameAdvice, "controller-revision-hash", "fresh installs", "1-prod", `already equals "<release>"`, "--cascade=orphan", "templates/service.yaml"} {
			if !strings.Contains(valuesYAML, want) {
				t.Errorf("%s/values.yaml is missing %q in persistentQueue.serviceName guidance", helmChartDir, want)
			}
		}
		for _, stale := range []string{"at most 53 characters", "54 characters"} {
			if strings.Contains(valuesYAML, stale) {
				t.Errorf("%s/values.yaml still recommends %s for a StatefulSet release name instead of %s", helmChartDir, stale, statefulSetNameAdvice)
			}
		}
		if strings.Contains(valuesYAML, "skips that check and still renders") {
			t.Errorf("%s/values.yaml still contains stale guidance claiming digit-leading empty serviceName renders -headless", helmChartDir)
		}
		gitOpsSnippet := regexp.MustCompile("(?m)^\\s*```yaml\\r?\\n\\s*persistentQueue:\\r?\\n\\s*enabled: true\\r?\\n\\s*serviceName: \"<release>\" # only when existing StatefulSet\\.spec\\.serviceName already equals \"<release>\"\\r?\\n\\s*```$")
		if !gitOpsSnippet.MatchString(readme) {
			t.Error("deploy/README.md is missing the fenced YAML values snippet for GitOps persistentQueue.serviceName: \"<release>\" scoped to existing spec.serviceName == \"<release>\"")
		}
		for _, stale := range []string{
			"ServiceMonitor` / `PodMonitoring`",
			"Filter `ServiceMonitor` / `PodMonitoring`",
		} {
			if strings.Contains(readme, stale) {
				t.Errorf("deploy/README.md still groups PodMonitoring with Service-component selector %q", stale)
			}
		}
		ci := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
		const reuseStripPattern = "persistence|autoscaling|sendingQueue|terminationGracePeriodSeconds|telemetry"
		if strings.Count(ci, reuseStripPattern) < 2 {
			t.Errorf(".github/workflows/ci.yml must strip telemetry in both the awk filter and grep verification (found %d occurrences of %q, want >= 2)", strings.Count(ci, reuseStripPattern), reuseStripPattern)
		}
		activeCIRecvNull := false
		for _, line := range strings.Split(strings.ReplaceAll(ci, "\r\n", "\n"), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.Contains(trimmed, `template bq-otel deploy/helm/bigquery-otel-collector --set persistentQueue.enabled=true --set receivers=null`) {
				activeCIRecvNull = true
				break
			}
		}
		if !activeCIRecvNull {
			t.Error(".github/workflows/ci.yml is missing uncommented StatefulSet --set persistentQueue.enabled=true --set receivers=null render check")
		}
	})
}

// TestHelmServiceNameMonitorPortAndLiteralNil covers follow-up guards for
// legacy DNS-1123 release pins, ServiceMonitor vs PodMonitoring selector/port
// guidance, literal "<nil>" handling, and consistent base-10 port validation
// across receivers.grpc.port, receivers.http.port, healthCheck.port, and
// telemetry.metrics.port.
func TestHelmServiceNameMonitorPortAndLiteralNil(t *testing.T) {
	t.Run("base-10 port validation rejects leading zeros and invalid ports on grpc, http, and healthCheck", func(t *testing.T) {
		badPortCases := []struct {
			port       any
			wantErr    string
			forbidText string
		}{
			{port: int64(0), wantErr: "valid TCP port between 1 and 65535"},
			{port: int64(-1), wantErr: "valid TCP port between 1 and 65535"},
			{port: int64(65536), wantErr: "valid TCP port between 1 and 65535"},
			{port: int64(70000), wantErr: "valid TCP port between 1 and 65535"},
			{port: "abc", wantErr: "not a base-10 integer", forbidText: "without leading zeros"},
			{port: "4317.5", wantErr: "not a base-10 integer", forbidText: "without leading zeros"},
			{port: "0x10dd", wantErr: "not a base-10 integer", forbidText: "without leading zeros"},
			{port: "<nil>", wantErr: "not a base-10 integer", forbidText: "without leading zeros"},
			{port: "04317", wantErr: "without leading zeros"},
			{port: "08888", wantErr: "without leading zeros"},
			{port: "017750", wantErr: "without leading zeros"},
			{port: "00", wantErr: "without leading zeros"},
			{port: "-010", wantErr: "without leading zeros"},
		}
		for _, tc := range []struct {
			name      string
			makeEdits func(port any) map[string]any
		}{
			{
				name: "receivers.grpc.port",
				makeEdits: func(port any) map[string]any {
					return map[string]any{"receivers": map[string]any{"grpc": map[string]any{"port": port}}}
				},
			},
			{
				name: "receivers.http.port",
				makeEdits: func(port any) map[string]any {
					return map[string]any{"receivers": map[string]any{"http": map[string]any{"port": port}}}
				},
			},
			{
				name: "healthCheck.port",
				makeEdits: func(port any) map[string]any {
					return map[string]any{"healthCheck": map[string]any{"enabled": true, "port": port}}
				},
			},
		} {
			for _, bad := range badPortCases {
				badValues := helmValues(t, tc.makeEdits(bad.port))
				for _, tmpl := range []string{"configmap.yaml", "deployment.yaml", "service.yaml"} {
					_, err := renderHelmTemplateWithValuesErr(t, tmpl, badValues)
					if err == nil || !strings.Contains(err.Error(), bad.wantErr) {
						t.Errorf("negative control failed: %s with %s=%v returned %v, want error containing %q", tmpl, tc.name, bad.port, err, bad.wantErr)
					} else if bad.forbidText != "" && strings.Contains(err.Error(), bad.forbidText) {
						t.Errorf("%s with %s=%v returned misleading error %q (must not contain %q)", tmpl, tc.name, bad.port, err.Error(), bad.forbidText)
					}
				}
			}
		}

		assertValidatedPorts := func(label string, values map[string]any, wantGrpc, wantHTTP, wantHealth int) {
			t.Helper()
			cmDoc := helmCollectorConfigWithValues(t, values)
			if got := testsupport.YAMLPath(cmDoc, "receivers", "otlp", "protocols", "grpc", "endpoint"); got != fmt.Sprintf("0.0.0.0:%d", wantGrpc) {
				t.Errorf("%s: configmap grpc endpoint = %v, want 0.0.0.0:%d", label, got, wantGrpc)
			}
			if got := testsupport.YAMLPath(cmDoc, "receivers", "otlp", "protocols", "http", "endpoint"); got != fmt.Sprintf("0.0.0.0:%d", wantHTTP) {
				t.Errorf("%s: configmap http endpoint = %v, want 0.0.0.0:%d", label, got, wantHTTP)
			}
			if got := testsupport.YAMLPath(cmDoc, "extensions", "health_check", "endpoint"); got != fmt.Sprintf("0.0.0.0:%d", wantHealth) {
				t.Errorf("%s: configmap health_check endpoint = %v, want 0.0.0.0:%d", label, got, wantHealth)
			}

			deployDoc := testsupport.ParseYAMLMap(t, label+" deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", values))
			containers, _ := testsupport.YAMLPath(deployDoc, "spec", "template", "spec", "containers").([]any)
			if len(containers) != 1 {
				t.Fatalf("%s: deployment.yaml containers = %d, want 1", label, len(containers))
			}
			cPorts, _ := testsupport.YAMLPath(containers[0], "ports").([]any)
			for _, want := range []struct {
				name string
				port int
			}{
				{name: "otlp-grpc", port: wantGrpc},
				{name: "otlp-http", port: wantHTTP},
				{name: "health", port: wantHealth},
			} {
				if mp, ok := findPortEntry(cPorts, want.name); !ok || mp["containerPort"] != want.port {
					t.Errorf("%s: deployment containerPort %s = %v (found=%v), want %d", label, want.name, mp, ok, want.port)
				}
			}

			svcDocs := parseMultiDocYAML(t, label+" service.yaml", renderHelmTemplateWithValues(t, "service.yaml", values))
			if len(svcDocs) != 2 {
				t.Fatalf("%s: service.yaml rendered %d Services, want 2 (primary + headless)", label, len(svcDocs))
			}
			for svcIdx, svcDoc := range svcDocs {
				sPorts, _ := testsupport.YAMLPath(svcDoc, "spec", "ports").([]any)
				for _, want := range []struct {
					name string
					port int
				}{
					{name: "otlp-grpc", port: wantGrpc},
					{name: "otlp-http", port: wantHTTP},
					{name: "health", port: wantHealth},
				} {
					if mp, ok := findPortEntry(sPorts, want.name); !ok || mp["port"] != want.port || mp["targetPort"] != want.name {
						t.Errorf("%s: Service[%d] port %s = %v (found=%v), want port=%d targetPort=%s", label, svcIdx, want.name, mp, ok, want.port, want.name)
					}
				}
			}
		}

		// Valid custom ports (including boundary ports 1 and 65535) propagate cleanly
		// to configmap, deployment, and both primary & headless services.
		validCustom := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{"enabled": true},
			"receivers": map[string]any{
				"grpc": map[string]any{"port": int64(14317)},
				"http": map[string]any{"port": int64(14318)},
			},
			"healthCheck": map[string]any{
				"enabled": true,
				"port":    int64(13134),
			},
		})
		assertValidatedPorts("custom ports", validCustom, 14317, 14318, 13134)

		validBoundary := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{"enabled": true},
			"receivers": map[string]any{
				"grpc": map[string]any{"port": int64(1)},
				"http": map[string]any{"port": int64(65535)},
			},
			"healthCheck": map[string]any{
				"enabled": true,
				"port":    int64(13133),
			},
		})
		assertValidatedPorts("boundary ports 1 and 65535", validBoundary, 1, 65535, 13133)

		// Missing, nil, empty, or whitespace-trimmed ports fall back to / normalize to 4317, 4318, and 13133
		// across configmap endpoints, deployment containerPorts, and both primary & headless Services.
		for _, tc := range []struct {
			name     string
			httpPort any
			wantHTTP int
		}{
			{name: "empty http port", httpPort: "", wantHTTP: 4318},
			{name: "whitespace padded http port", httpPort: " 4318 ", wantHTTP: 4318},
			{name: "whitespace padded custom http port", httpPort: " 14318 ", wantHTTP: 14318},
		} {
			nilOrBlankPorts := helmValues(t, map[string]any{
				"persistentQueue": map[string]any{"enabled": true},
				"receivers": map[string]any{
					"grpc": map[string]any{"port": nil},
					"http": map[string]any{"port": tc.httpPort},
				},
				"healthCheck": map[string]any{
					"enabled": true,
					"port":    nil,
				},
			})
			assertValidatedPorts(tc.name, nilOrBlankPorts, 4317, tc.wantHTTP, 13133)
		}

		// Disabled healthCheck (false or nil) leaves healthCheck.port unvalidated
		// across configmap, deployment, and service.
		for _, disabledHealth := range []any{false, nil} {
			for _, unvalidatedPort := range []any{int64(0), "bad", "013133", "<nil>"} {
				disabledValues := helmValues(t, map[string]any{
					"healthCheck": map[string]any{
						"enabled": disabledHealth,
						"port":    unvalidatedPort,
					},
				})
				for _, tmpl := range []string{"configmap.yaml", "deployment.yaml", "service.yaml"} {
					if _, err := renderHelmTemplateWithValuesErr(t, tmpl, disabledValues); err != nil {
						t.Errorf("healthCheck.enabled=%v should leave healthCheck.port=%v unvalidated, but %s failed: %v", disabledHealth, unvalidatedPort, tmpl, err)
					}
				}
			}
		}
	})

	t.Run("non-map receiver blocks fail closed instead of falling back to default ports", func(t *testing.T) {
		nonMaps := []any{false, true, int64(0), int64(4317), "", "false", "<nil>", []any{"grpc"}}
		for _, tc := range []struct {
			name      string
			wantErr   string
			makeEdits func(val any) map[string]any
		}{
			{
				name:    "receivers",
				wantErr: "receivers must be a mapping",
				makeEdits: func(val any) map[string]any {
					return map[string]any{"receivers": val}
				},
			},
			{
				name:    "receivers.grpc",
				wantErr: "receivers.grpc must be a mapping",
				makeEdits: func(val any) map[string]any {
					return map[string]any{"receivers": map[string]any{"grpc": val}}
				},
			},
			{
				name:    "receivers.http",
				wantErr: "receivers.http must be a mapping",
				makeEdits: func(val any) map[string]any {
					return map[string]any{"receivers": map[string]any{"http": val}}
				},
			},
		} {
			for _, badVal := range nonMaps {
				badValues := helmValues(t, tc.makeEdits(badVal))
				for _, tmpl := range []string{"configmap.yaml", "deployment.yaml", "service.yaml"} {
					_, err := renderHelmTemplateWithValuesErr(t, tmpl, badValues)
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Errorf("negative control failed: %s accepted non-map %s=%#v (err=%v, want %q)", tmpl, tc.name, badVal, err, tc.wantErr)
					}
				}
			}
		}
	})

	t.Run("Service and Deployment selectors keep collector component label isolated to primary Service", func(t *testing.T) {
		values := helmValues(t, map[string]any{"persistentQueue": map[string]any{"enabled": true}})
		stsDoc := testsupport.ParseYAMLMap(t, "statefulset deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", values))
		if comp := testsupport.YAMLPath(stsDoc, "spec", "selector", "matchLabels", "app.kubernetes.io/component"); comp != nil {
			t.Errorf("StatefulSet spec.selector.matchLabels must omit app.kubernetes.io/component, got %v", comp)
		}
		if comp := testsupport.YAMLPath(stsDoc, "spec", "template", "metadata", "labels", "app.kubernetes.io/component"); comp != nil {
			t.Errorf("StatefulSet pod template labels must omit app.kubernetes.io/component (PodMonitoring safety), got %v", comp)
		}
		svcDocs := parseMultiDocYAML(t, "statefulset service.yaml", renderHelmTemplateWithValues(t, "service.yaml", values))
		if len(svcDocs) != 2 {
			t.Fatalf("service.yaml rendered %d docs, want 2", len(svcDocs))
		}
		if comp := testsupport.YAMLPath(svcDocs[0], "metadata", "labels", "app.kubernetes.io/component"); comp != "collector" {
			t.Errorf("primary Service component label = %v, want collector", comp)
		}
		if comp := testsupport.YAMLPath(svcDocs[1], "metadata", "labels", "app.kubernetes.io/component"); comp != "headless" {
			t.Errorf("headless Service component label = %v, want headless", comp)
		}
		if comp := testsupport.YAMLPath(svcDocs[0], "spec", "selector", "app.kubernetes.io/component"); comp != nil {
			t.Errorf("primary Service pod selector must omit app.kubernetes.io/component, got %v", comp)
		}
	})
}

// A StatefulSet labels each of its pods controller-revision-hash
// "<name>-<hash>". The hash is a 32-bit number in decimal, so it has at most
// 10 characters, and a label value holds at most 63. Only a StatefulSet name
// of up to 52 characters, one fewer than Helm's 53-character release name
// limit, can therefore always be labeled.
const (
	k8sLabelValueMaxLen           = 63
	statefulSetRevisionHashMaxLen = 10
	statefulSetNameMaxLen         = k8sLabelValueMaxLen - len("-") - statefulSetRevisionHashMaxLen
)

// statefulSetNameAdvice is how the chart and deploy/README.md word that bound
// for a release that renders a StatefulSet.
var statefulSetNameAdvice = fmt.Sprintf("at most %d characters", statefulSetNameMaxLen)

// The cutover notes in deploy/README.md rest on how deployment.yaml renders
// spec.replicas, because a StatefulSet that is orphan-deleted and created
// again keeps only as many pods as it renders replicas: the chart takes them
// from replicaCount, and leaves the field out while an HPA owns the count.
func TestHelmWorkloadReplicasFollowAutoscaling(t *testing.T) {
	for _, tc := range []struct {
		kind            string
		persistentQueue bool
	}{
		{kind: "Deployment"},
		{kind: "StatefulSet", persistentQueue: true},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			// --set delivers a count as int64 and a values file as float64.
			for _, replicaCount := range []any{int64(4), float64(4)} {
				values := helmValues(t, map[string]any{
					"persistentQueue": map[string]any{"enabled": tc.persistentQueue},
					"replicaCount":    replicaCount,
				})
				doc := testsupport.ParseYAMLMap(t, "deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", values))
				if got := doc["kind"]; got != tc.kind {
					t.Fatalf("deployment.yaml kind = %v, want %s", got, tc.kind)
				}
				if got := testsupport.YAMLPath(doc, "spec", "replicas"); got != 4 {
					t.Errorf("%s spec.replicas with replicaCount %T(%v) and autoscaling off = %#v, want 4", tc.kind, replicaCount, replicaCount, got)
				}
			}

			values := helmValues(t, map[string]any{
				"persistentQueue": map[string]any{"enabled": tc.persistentQueue},
				"replicaCount":    int64(4),
				"autoscaling":     map[string]any{"enabled": true, "minReplicas": int64(6)},
			})
			doc := testsupport.ParseYAMLMap(t, "autoscaled deployment.yaml", renderHelmTemplateWithValues(t, "deployment.yaml", values))
			spec, _ := doc["spec"].(map[string]any)
			if spec == nil {
				t.Fatalf("the autoscaled %s has no spec", tc.kind)
			}
			if got, ok := spec["replicas"]; ok {
				t.Errorf("%s spec.replicas with autoscaling on = %#v, want the field left out so that the HPA owns the replica count", tc.kind, got)
			}
			hpa := testsupport.ParseYAMLMap(t, "hpa.yaml", renderHelmTemplateWithValues(t, "hpa.yaml", values))
			if got := testsupport.YAMLPath(hpa, "spec", "scaleTargetRef", "kind"); got != tc.kind {
				t.Errorf("hpa.yaml scaleTargetRef.kind = %v, want %s", got, tc.kind)
			}
			if got := testsupport.YAMLPath(hpa, "spec", "minReplicas"); got != 6 {
				t.Errorf("hpa.yaml minReplicas with autoscaling.minReplicas=6 = %#v, want 6", got)
			}
		})
	}
}

// TestHelmStatefulSetDefaultsAndConfigChecksum pins the StatefulSet template
// behavior behind the cutover caveats in deploy/README.md: podManagementPolicy
// and updateStrategy stay at Kubernetes defaults (OrderedReady and
// RollingUpdate), and checksum/config hashes configmap.yaml so changing only
// persistentQueue.serviceName leaves the pod template unchanged while any
// ConfigMap change rolls the adopted pods.
func TestHelmStatefulSetDefaultsAndConfigChecksum(t *testing.T) {
	renderWithChecksum := func(t *testing.T, overrides map[string]any) map[string]any {
		t.Helper()
		values := helmValues(t, overrides)
		funcMap := template.FuncMap{}
		for k, v := range helmFuncs {
			funcMap[k] = v
		}
		funcMap["default"] = func(def, val any) any {
			if val == nil || val == "" || val == false || val == 0 || val == int64(0) || val == float64(0) {
				return def
			}
			if m, ok := val.(map[string]any); ok && len(m) == 0 {
				return def
			}
			return val
		}
		funcMap["lookup"] = func(string, string, string, string) map[string]any { return map[string]any{} }
		var tmpl *template.Template
		funcMap["include"] = func(name string, data any) (string, error) {
			if name == "bigquery-otel-collector.serviceAccountName" {
				return "bq-otel-sa", nil
			}
			if tmpl != nil && tmpl.Lookup(name) != nil {
				var buf bytes.Buffer
				if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
					return "", err
				}
				return buf.String(), nil
			}
			return "", fmt.Errorf("unexpected include %q", name)
		}
		funcMap["sha256sum"] = func(s string) string {
			sum := sha256.Sum256([]byte(s))
			return fmt.Sprintf("%x", sum)
		}
		tmpl = template.New("_root").Option("missingkey=zero").Funcs(funcMap)
		for name, path := range map[string]string{
			"_helpers.tpl": helmChartDir + "/templates/_helpers.tpl",
			helmChartDir + "/templates/configmap.yaml": helmChartDir + "/templates/configmap.yaml",
			"deployment.yaml":                          helmChartDir + "/templates/deployment.yaml",
		} {
			if _, err := tmpl.New(name).Parse(testsupport.ReadRepoText(t, path)); err != nil {
				t.Fatalf("parsing %s: %v", path, err)
			}
		}
		var out bytes.Buffer
		data := map[string]any{
			"Release":  map[string]any{"Name": "bq-otel", "Namespace": "observability"},
			"Chart":    map[string]any{"AppVersion": "0.2.0"},
			"Template": map[string]any{"BasePath": helmChartDir + "/templates"},
			"Values":   values,
		}
		if err := tmpl.ExecuteTemplate(&out, "deployment.yaml", data); err != nil {
			t.Fatalf("rendering deployment.yaml: %v", err)
		}
		return testsupport.ParseYAMLMap(t, "deployment.yaml", out.String())
	}

	legacySvc := renderWithChecksum(t, map[string]any{
		"persistentQueue": map[string]any{"enabled": true, "serviceName": "bq-otel"},
		"replicaCount":    int64(3),
	})
	headlessSvc := renderWithChecksum(t, map[string]any{
		"persistentQueue": map[string]any{"enabled": true, "serviceName": "bq-otel-headless"},
		"replicaCount":    int64(3),
	})
	changedConfig := renderWithChecksum(t, map[string]any{
		"persistentQueue": map[string]any{"enabled": true, "serviceName": "bq-otel-headless"},
		"replicaCount":    int64(3),
		"telemetry":       map[string]any{"metrics": map[string]any{"enabled": false}},
	})

	spec, _ := headlessSvc["spec"].(map[string]any)
	if spec == nil {
		t.Fatal("rendered StatefulSet has no spec")
	}
	if got, ok := spec["podManagementPolicy"]; ok {
		t.Errorf("StatefulSet spec.podManagementPolicy = %#v, want omitted (Kubernetes default OrderedReady)", got)
	}
	if got, ok := spec["updateStrategy"]; ok {
		t.Errorf("StatefulSet spec.updateStrategy = %#v, want omitted (Kubernetes default RollingUpdate)", got)
	}

	sumLegacy, _ := testsupport.YAMLPath(legacySvc, "spec", "template", "metadata", "annotations", "checksum/config").(string)
	sumHeadless, _ := testsupport.YAMLPath(headlessSvc, "spec", "template", "metadata", "annotations", "checksum/config").(string)
	sumChanged, _ := testsupport.YAMLPath(changedConfig, "spec", "template", "metadata", "annotations", "checksum/config").(string)
	if len(sumLegacy) != 64 || len(sumHeadless) != 64 || len(sumChanged) != 64 {
		t.Fatalf("checksum/config digests = (%q, %q, %q), want 64-hex-char SHA-256 sums", sumLegacy, sumHeadless, sumChanged)
	}
	if !reflect.DeepEqual(testsupport.YAMLPath(legacySvc, "spec", "template"), testsupport.YAMLPath(headlessSvc, "spec", "template")) {
		t.Error("changing only persistentQueue.serviceName unexpectedly altered StatefulSet spec.template")
	}
	if sumHeadless == sumChanged {
		t.Errorf("changing configmap.yaml left checksum/config unchanged (%q), expected a different digest triggering RollingUpdate", sumHeadless)
	}
}

// statefulSetCutoverBlock returns the fenced shell block of deploy/README.md
// that orphans the StatefulSet, without the indentation it has inside its
// list item, so that it reads as an operator pastes it.
func statefulSetCutoverBlock(readme string) (string, error) {
	var bodies []string
	for _, b := range extractFencedBlocks(readme) {
		if (b.lang == "bash" || b.lang == "sh") && strings.Contains(b.body, "--cascade=orphan") {
			bodies = append(bodies, b.body)
		}
	}
	if len(bodies) != 1 {
		return "", fmt.Errorf("deploy/README.md has %d fenced shell blocks that pass --cascade=orphan, want exactly 1", len(bodies))
	}
	lines := docsLines(bodies[0])
	indent := -1
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if n := len(line) - len(strings.TrimLeft(line, " ")); indent < 0 || n < indent {
			indent = n
		}
	}
	for i, line := range lines {
		if indent > 0 && len(line) >= indent {
			lines[i] = line[indent:]
		}
	}
	return strings.Join(lines, "\n") + "\n", nil
}

const (
	cutoverStepOrphan  = `kubectl delete statefulset "$release" --cascade=orphan -n "$namespace"`
	cutoverStepUpgrade = `helm upgrade "$release" deploy/helm/bigquery-otel-collector -n "$namespace" "${cutover_args[@]}"`
)

// cutoverBlockSteps are the commands of the cutover block in the order that
// keeps the orphan delete behind every check: the pending-operation check, the
// export of the last deployed revision, the refusal of an empty export, and
// the offline pre-render with the arguments the upgrade then reuses.
var cutoverBlockSteps = []string{
	`helm history "$release" -n "$namespace" -o json`,
	`pending-*)`,
	`helm get values "$release" -n "$namespace" --revision "$revision" -o yaml > current-values.yaml`,
	`[ -s current-values.yaml ]`,
	`helm template "$release" deploy/helm/bigquery-otel-collector -n "$namespace" "${cutover_args[@]}"`,
	cutoverStepOrphan,
	cutoverStepUpgrade,
}

// cutoverBlockProblems reports, from the text of the cutover block alone,
// what would let it reach the orphan delete after a failed step: it has to be
// one subshell that turns on errexit, nounset and pipefail before any other
// command, and run cutoverBlockSteps in order. The check needs no shell, so
// it also runs where the block cannot be executed.
func cutoverBlockProblems(block string) []string {
	var problems []string
	var code []string
	for _, line := range docsLines(block) {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			code = append(code, trimmed)
		}
	}
	if len(code) < 3 || code[0] != "(" || code[len(code)-1] != ")" {
		problems = append(problems, "the cutover block must be one ( ... ) subshell, so that a failed step ends all of it")
	}
	if len(code) < 2 || code[1] != "set -euo pipefail" {
		problems = append(problems, "the cutover subshell must run `set -euo pipefail` before any other command")
	}
	at := 0
	for _, step := range cutoverBlockSteps {
		i := strings.Index(block[at:], step)
		switch {
		case i >= 0:
			at += i + len(step)
		case strings.Contains(block, step):
			problems = append(problems, fmt.Sprintf("the cutover block runs `%s` out of order", step))
		default:
			problems = append(problems, fmt.Sprintf("the cutover block does not run `%s`", step))
		}
	}
	if strings.Contains(block, "--dry-run") {
		problems = append(problems, "the cutover block must pre-render offline with helm template, not with --dry-run")
	}
	return problems
}

// cutoverStandIns defines helm, kubectl and jq as shell functions for a run
// of the cutover block. helm and kubectl record their arguments and exit 1
// for the step named by CUTOVER_FAIL_STEP; jq is the real one, by absolute
// path. The block runs with an empty PATH, so a command it gains later cannot
// reach a real cluster from the test.
const cutoverStandIns = `
readonly PATH HOME CUTOVER_REC_DIR CUTOVER_JQ CUTOVER_FAIL_STEP CUTOVER_HISTORY_JSON CUTOVER_EXPORTED_VALUES
cutover_record() {
  local n=1
  while [ -e "$CUTOVER_REC_DIR/call_${n}.args" ]; do n=$((n + 1)); done
  printf '%s\0' "$@" > "$CUTOVER_REC_DIR/call_${n}.args"
}
helm() {
  cutover_record helm "$@"
  case "${1:-}" in
    history)
      if [ "$CUTOVER_FAIL_STEP" = history ]; then return 1; fi
      printf '%s' "$CUTOVER_HISTORY_JSON"
      ;;
    get)
      if [ "$CUTOVER_FAIL_STEP" = export ]; then return 1; fi
      # Like helm, reject a --revision that is not a number.
      local prev=
      for arg in "$@"; do
        if [ "$prev" = --revision ]; then
          case "$arg" in
            '' | *[!0-9]*) return 1 ;;
          esac
        fi
        prev=$arg
      done
      printf '%s' "$CUTOVER_EXPORTED_VALUES"
      ;;
    template)
      if [ "$CUTOVER_FAIL_STEP" = render ]; then return 1; fi
      printf 'kind: StatefulSet\n'
      ;;
    upgrade)
      if [ "$CUTOVER_FAIL_STEP" = upgrade ]; then return 1; fi
      ;;
    *)
      return 64
      ;;
  esac
}
kubectl() {
  cutover_record kubectl "$@"
  if [ "$CUTOVER_FAIL_STEP" = orphan ]; then return 1; fi
}
jq() { "$CUTOVER_JQ" "$@"; }
`

// cutoverScenario is the state the stand-ins present to a cutover block.
type cutoverScenario struct {
	// history is what `helm history -o json` prints.
	history string
	// exported is what `helm get values` prints; "" is an export that
	// succeeds without any output.
	exported string
	// failStep names the stand-in that exits 1: history, export, render,
	// orphan or upgrade. Every step succeeds when it is empty.
	failStep string
}

// cutoverRun is what one run of a cutover block did.
type cutoverRun struct {
	// calls holds the arguments of each helm and kubectl call, in order,
	// with the command name first.
	calls    [][]string
	exitCode int
	output   string
}

const (
	cutoverRelease   = "bq-otel"
	cutoverNamespace = "observability"
)

// cutoverShell returns the jq that a run of the cutover block uses, and skips
// the test where the block cannot run: it is a bash block that reads
// `helm history -o json` with jq.
func cutoverShell(t *testing.T) (jqBin string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the cutover block runs in bash, which this test does not start on windows")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found in PATH")
	}
	jqBin, err := exec.LookPath("jq")
	if err != nil {
		t.Skip("jq not found in PATH")
	}
	jqBin, err = filepath.Abs(jqBin)
	if err != nil {
		t.Fatalf("resolving jq: %v", err)
	}
	return jqBin
}

// runCutoverBlock runs block the way a non-interactive paste does, without
// errexit from outside it, against the stand-ins in the given scenario.
func runCutoverBlock(t *testing.T, jqBin, block string, sc cutoverScenario) cutoverRun {
	t.Helper()
	dir := t.TempDir()
	recDir := filepath.Join(dir, "rec")
	emptyBinDir := filepath.Join(dir, "empty-path")
	homeDir := filepath.Join(dir, "home")
	workDir := filepath.Join(dir, "work")
	for _, d := range []string{recDir, emptyBinDir, homeDir, workDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatalf("creating %s: %v", d, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := newBoundedBashCommand(ctx, "--noprofile", "--norc", "-c", cutoverStandIns+"\n"+block)
	cmd.Dir = workDir
	cmd.Env = []string{
		"PATH=" + emptyBinDir,
		"HOME=" + homeDir,
		"LC_ALL=C",
		"LANG=C",
		"CUTOVER_REC_DIR=" + recDir,
		"CUTOVER_JQ=" + jqBin,
		"CUTOVER_FAIL_STEP=" + sc.failStep,
		"CUTOVER_HISTORY_JSON=" + sc.history,
		"CUTOVER_EXPORTED_VALUES=" + sc.exported,
	}
	out, err := cmd.CombinedOutput()
	run := cutoverRun{output: string(out)}
	if err != nil {
		// A deadline or a held pipe is a harness failure, not a block that
		// stopped itself.
		failIfBoundedCommandTimedOut(ctx, t, "cutover block", err, out)
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("running the cutover block: %v\n%s", err, out)
		}
		run.exitCode = exitErr.ExitCode()
	}
	recorded, err := readRecordedInvocations(recDir, "call")
	if err != nil {
		t.Fatalf("reading the recorded helm and kubectl calls: %v", err)
	}
	for _, call := range recorded {
		run.calls = append(run.calls, call.args)
	}
	return run
}

// cutoverCalls returns the helm and kubectl calls of a cutover that exports
// the given revision and runs to the end.
func cutoverCalls(revision, serviceName string) [][]string {
	target := []string{cutoverRelease, helmChartDir, "-n", cutoverNamespace}
	values := []string{"-f", "current-values.yaml", "--set", "persistentQueue.enabled=true", "--set", "persistentQueue.serviceName=" + serviceName}
	return [][]string{
		{"helm", "history", cutoverRelease, "-n", cutoverNamespace, "-o", "json"},
		{"helm", "get", "values", cutoverRelease, "-n", cutoverNamespace, "--revision", revision, "-o", "yaml"},
		slices.Concat([]string{"helm", "template"}, target, values),
		{"kubectl", "delete", "statefulset", cutoverRelease, "--cascade=orphan", "-n", cutoverNamespace},
		slices.Concat([]string{"helm", "upgrade"}, target, values),
	}
}

// cutoverRunProblems compares a run with the calls it had to make and no
// others, and requires a zero exit status exactly when wantCalls is a whole
// cutover that nothing failed.
func cutoverRunProblems(run cutoverRun, wantCalls [][]string, wantSuccess bool) []string {
	var problems []string
	describe := func(calls [][]string) string {
		lines := make([]string, len(calls))
		for i, call := range calls {
			lines[i] = "  " + strings.Join(call, " ")
		}
		return strings.Join(lines, "\n")
	}
	if !slices.EqualFunc(run.calls, wantCalls, slices.Equal[[]string]) {
		problems = append(problems, fmt.Sprintf("the block made these calls:\n%s\nwant:\n%s", describe(run.calls), describe(wantCalls)))
	}
	if success := run.exitCode == 0; success != wantSuccess {
		problems = append(problems, fmt.Sprintf("the block exited %d, want success = %v", run.exitCode, wantSuccess))
	}
	return problems
}

// helmHistoryJSON returns what `helm history -o json` prints for a release
// whose revisions 1, 2, ... have the given statuses.
func helmHistoryJSON(statuses ...string) string {
	entries := make([]string, len(statuses))
	for i, status := range statuses {
		entries[i] = fmt.Sprintf(`{"revision":%d,"updated":"2026-12-01T10:%02d:00.000000000Z","status":%q,"chart":"bigquery-otel-collector-0.2.0","app_version":"0.2.0","description":"revision %d"}`,
			i+1, i, status, i+1)
	}
	return "[" + strings.Join(entries, ",") + "]"
}

// The --cascade=orphan cutover in deploy/README.md leaves the pods without a
// controller between its delete and its upgrade, so nothing that can fail
// before the delete may let it run. The block is executed here against
// stand-ins for helm and kubectl, once with every step succeeding and once
// per failing step, and each run has to make exactly the calls up to the
// failure. Unsafe variants of the block go through the same runs, to show
// that these catch them.
func TestHelmStatefulSetCutoverRunbookStopsAtFirstFailure(t *testing.T) {
	readme := docsNormalizeEOL(testsupport.ReadRepoText(t, deployReadMeRelPath))
	documented, err := statefulSetCutoverBlock(readme)
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(t *testing.T, block, old, replacement string) string {
		t.Helper()
		mutated := strings.Replace(block, old, replacement, 1)
		if mutated == block {
			t.Fatalf("test setup error: the cutover block has no %q to replace", old)
		}
		return mutated
	}
	dropLine := func(t *testing.T, block, needle string) string {
		t.Helper()
		var kept []string
		for _, line := range docsLines(block) {
			if !strings.Contains(line, needle) {
				kept = append(kept, line)
			}
		}
		mutated := strings.Join(kept, "\n") + "\n"
		if mutated == block {
			t.Fatalf("test setup error: the cutover block has no line with %q to drop", needle)
		}
		return mutated
	}

	t.Run("the block is one strict subshell that keeps the delete behind every check", func(t *testing.T) {
		for _, p := range cutoverBlockProblems(documented) {
			t.Error(p)
		}
		for _, tc := range []struct {
			name    string
			block   string
			wantSub string
		}{
			{name: "errexit dropped", block: mutate(t, documented, "set -euo pipefail", "set -uo pipefail"), wantSub: "set -euo pipefail"},
			{name: "strict mode after the first command", block: mutate(t, documented, "set -euo pipefail\n", "release=x\n  set -euo pipefail\n"), wantSub: "before any other command"},
			{name: "a group instead of a subshell", block: mutate(t, documented, "(\n", "{\n"), wantSub: "subshell"},
			{name: "pending operation check dropped", block: dropLine(t, documented, "pending-*)"), wantSub: "pending-*)"},
			{name: "pending check after the orphan delete", block: mutate(t, dropLine(t, documented, "pending-*)"), cutoverStepOrphan, cutoverStepOrphan+"\n  pending-*) exit 1 ;;"), wantSub: "out of order"},
			{name: "export of the latest revision", block: mutate(t, documented, ` --revision "$revision"`, ""), wantSub: "helm get values"},
			{name: "empty export not refused", block: dropLine(t, documented, "[ -s current-values.yaml ]"), wantSub: "[ -s current-values.yaml ]"},
			{name: "delete before the pre-render", block: mutate(t, dropLine(t, documented, cutoverStepOrphan), "  helm template ", "  "+cutoverStepOrphan+"\n  helm template "), wantSub: "out of order"},
			{name: "pre-render with different arguments", block: mutate(t, documented, `-n "$namespace" "${cutover_args[@]}" > /dev/null`, `-n "$namespace" -f current-values.yaml > /dev/null`), wantSub: "helm template"},
			{name: "server dry run", block: mutate(t, documented, cutoverStepUpgrade, cutoverStepUpgrade+" --dry-run=server"), wantSub: "--dry-run"},
		} {
			t.Run("rejects "+tc.name, func(t *testing.T) {
				problems := cutoverBlockProblems(tc.block)
				if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSub) }) {
					t.Errorf("cutoverBlockProblems = %q, want a problem that mentions %q", problems, tc.wantSub)
				}
			})
		}
	})

	t.Run("deploy/README.md states what the block needs and what the recreated StatefulSet keeps", func(t *testing.T) {
		for _, want := range []string{
			"This sequence is for Helm-managed releases only",
			"has no Helm release for `helm history` or `helm get values` to read",
			"it needs `jq`",
			"`set -euo pipefail` subshell",
			"reads the latest revision, even a failed one",
			"`pending-*` status",
			"the last `deployed` revision",
			"Adopted pods stay running without restarting only when `spec.template` and `configmap.yaml` (`checksum/config`) are unchanged",
			"`RollingUpdate`",
			"the chart omits `spec.replicas`",
			"--set autoscaling.minReplicas=<current-replicas>",
			"`OrderedReady`",
			"takes longer than one HPA sync period",
			"still triggers a rolling restart",
			"kubectl get statefulset <release> -n <namespace>",
			"may have recreated the StatefulSet",
			"without its `kubectl delete` line",
		} {
			if !strings.Contains(readme, want) {
				t.Errorf("deploy/README.md is missing the cutover guidance %q", want)
			}
		}
		// Reject stale unconditional promises about pod adoption, single-sync
		// recovery, zero-restart in-place upgrades, and always-orphaned failures.
		for _, stale := range []string{
			"are adopted intact by the recreated StatefulSet.",
			"every pod is adopted intact as long as",
			"To limit this to one HPA sync period",
			"If the highest ordinals must not restart at all, skip this optional cutover and keep the in-place upgrade.",
			"If `helm upgrade` fails after the delete, the pods keep running without a controller",
		} {
			if strings.Contains(readme, stale) {
				t.Errorf("deploy/README.md still contains overstated cutover claim %q", stale)
			}
		}
	})

	exported := "bigquery:\n  project: my-project\nreplicaCount: 4\n"
	deployed := helmHistoryJSON("superseded", "deployed")
	failedAttempt := helmHistoryJSON("superseded", "deployed", "failed")
	pendingUpgrade := helmHistoryJSON("deployed", "pending-upgrade")
	unsortedPending := `[{"revision":2,"updated":"2026-12-01T10:01:00.000000000Z","status":"pending-upgrade","chart":"bigquery-otel-collector-0.2.0","app_version":"0.2.0","description":"revision 2"},{"revision":1,"updated":"2026-12-01T10:00:00.000000000Z","status":"deployed","chart":"bigquery-otel-collector-0.2.0","app_version":"0.2.0","description":"revision 1"}]`
	block := strings.NewReplacer("<release>", cutoverRelease, "<namespace>", cutoverNamespace).Replace(documented)
	if block == documented {
		t.Fatal("the cutover block has no <release> or <namespace> placeholder to fill in")
	}

	t.Run("the documented block stops at the first failing step", func(t *testing.T) {
		jqBin := cutoverShell(t)
		whole := cutoverCalls("2", "")
		for _, tc := range []struct {
			name string
			sc   cutoverScenario
			// wantCalls is how many calls of the whole cutover the run makes.
			wantCalls int
		}{
			{name: "every step succeeds", sc: cutoverScenario{history: deployed, exported: exported}, wantCalls: 5},
			{name: "a later failed attempt is not the revision exported", sc: cutoverScenario{history: failedAttempt, exported: exported}, wantCalls: 5},
			{name: "the newest of several deployed revisions is exported", sc: cutoverScenario{history: helmHistoryJSON("deployed", "deployed", "failed"), exported: exported}, wantCalls: 5},
			{name: "an older pending revision superseded by a deployed revision proceeds", sc: cutoverScenario{history: helmHistoryJSON("pending-upgrade", "deployed"), exported: exported}, wantCalls: 5},
			{name: "helm history fails", sc: cutoverScenario{history: deployed, exported: exported, failStep: "history"}, wantCalls: 1},
			{name: "latest revision is pending-upgrade after a deployed revision", sc: cutoverScenario{history: pendingUpgrade, exported: exported}, wantCalls: 1},
			{name: "latest revision is pending-rollback after a deployed revision", sc: cutoverScenario{history: helmHistoryJSON("deployed", "pending-rollback"), exported: exported}, wantCalls: 1},
			{name: "latest revision is pending-install after a deployed revision", sc: cutoverScenario{history: helmHistoryJSON("deployed", "pending-install"), exported: exported}, wantCalls: 1},
			{name: "unsorted history with pending-upgrade as highest revision", sc: cutoverScenario{history: unsortedPending, exported: exported}, wantCalls: 1},
			{name: "no revision is deployed", sc: cutoverScenario{history: helmHistoryJSON("superseded", "failed"), exported: exported}, wantCalls: 1},
			{name: "the history is empty", sc: cutoverScenario{history: "[]", exported: exported}, wantCalls: 1},
			{name: "helm get values fails", sc: cutoverScenario{history: deployed, exported: exported, failStep: "export"}, wantCalls: 2},
			{name: "helm get values prints nothing", sc: cutoverScenario{history: deployed}, wantCalls: 2},
			{name: "the pre-render fails", sc: cutoverScenario{history: deployed, exported: exported, failStep: "render"}, wantCalls: 3},
			{name: "the orphan delete fails", sc: cutoverScenario{history: deployed, exported: exported, failStep: "orphan"}, wantCalls: 4},
			{name: "the upgrade fails", sc: cutoverScenario{history: deployed, exported: exported, failStep: "upgrade"}, wantCalls: 5},
		} {
			t.Run(tc.name, func(t *testing.T) {
				run := runCutoverBlock(t, jqBin, block, tc.sc)
				wantSuccess := tc.wantCalls == len(whole) && tc.sc.failStep == ""
				for _, p := range cutoverRunProblems(run, whole[:tc.wantCalls], wantSuccess) {
					t.Errorf("%s\noutput:\n%s", p, run.output)
				}
			})
		}

		t.Run("an explicit service name reaches the pre-render and the upgrade", func(t *testing.T) {
			named := mutate(t, block, `service_name=""`, `service_name="collector-h"`)
			run := runCutoverBlock(t, jqBin, named, cutoverScenario{history: deployed, exported: exported})
			for _, p := range cutoverRunProblems(run, cutoverCalls("2", "collector-h"), true) {
				t.Errorf("%s\noutput:\n%s", p, run.output)
			}
		})
	})

	t.Run("the same runs catch an unsafe block", func(t *testing.T) {
		jqBin := cutoverShell(t)
		ran := func(run cutoverRun, name ...string) bool {
			return slices.ContainsFunc(run.calls, func(call []string) bool {
				return len(call) >= len(name) && slices.Equal(call[:len(name)], name)
			})
		}

		// The four commands the block consisted of before it became one
		// strict subshell do not depend on each other, so a failed export
		// still orphans the StatefulSet and upgrades with an empty values
		// file.
		t.Run("independent commands run the delete after a failed export", func(t *testing.T) {
			target := cutoverRelease + " " + helmChartDir + " -n " + cutoverNamespace
			values := ` -f current-values.yaml --set persistentQueue.enabled=true --set persistentQueue.serviceName=""`
			legacy := "helm get values " + cutoverRelease + " -n " + cutoverNamespace + " -o yaml > current-values.yaml\n" +
				"helm template " + target + values + "\n\n" +
				"kubectl delete statefulset " + cutoverRelease + " --cascade=orphan -n " + cutoverNamespace + "\n" +
				"helm upgrade " + target + values + "\n"
			run := runCutoverBlock(t, jqBin, legacy, cutoverScenario{history: deployed, exported: exported, failStep: "export"})
			if !ran(run, "kubectl", "delete") || !ran(run, "helm", "upgrade") || run.exitCode != 0 {
				t.Errorf("independent commands made the calls %q and exited %d, want the delete and the upgrade to run and exit 0 after the failed export:\n%s", run.calls, run.exitCode, run.output)
			}
		})

		for _, tc := range []struct {
			name  string
			block string
			sc    cutoverScenario
			// wantCalls is how many calls of the whole cutover the documented
			// block makes in this scenario.
			wantCalls int
		}{
			{
				name:      "without errexit a failed pre-render reaches the delete",
				block:     mutate(t, block, "set -euo pipefail", "set -uo pipefail"),
				sc:        cutoverScenario{history: deployed, exported: exported, failStep: "render"},
				wantCalls: 3,
			},
			{
				name:      "without the pending check a pending-upgrade latest revision reaches the delete",
				block:     dropLine(t, block, "pending-*)"),
				sc:        cutoverScenario{history: pendingUpgrade, exported: exported},
				wantCalls: 1,
			},
			{
				name:      "checking the last JSON element instead of max revision misses unsorted pending-upgrade",
				block:     mutate(t, block, "max_by(.revision)", ".[-1]"),
				sc:        cutoverScenario{history: unsortedPending, exported: exported},
				wantCalls: 1,
			},
			{
				name:      "without the empty export check an empty export reaches the delete",
				block:     dropLine(t, block, "[ -s current-values.yaml ]"),
				sc:        cutoverScenario{history: deployed},
				wantCalls: 2,
			},
			{
				name:      "without --revision the export reads the latest revision",
				block:     mutate(t, block, ` --revision "$revision"`, ""),
				sc:        cutoverScenario{history: failedAttempt, exported: exported},
				wantCalls: 5,
			},
			{
				name:      "a filter that ignores the status exports the failed attempt",
				block:     mutate(t, block, `select(.status == "deployed")`, "select(true)"),
				sc:        cutoverScenario{history: failedAttempt, exported: exported},
				wantCalls: 5,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				whole := cutoverCalls("2", "")
				wantSuccess := tc.wantCalls == len(whole) && tc.sc.failStep == ""
				sound := runCutoverBlock(t, jqBin, block, tc.sc)
				if problems := cutoverRunProblems(sound, whole[:tc.wantCalls], wantSuccess); len(problems) != 0 {
					t.Fatalf("the documented block fails this scenario itself: %q\n%s", problems, sound.output)
				}
				broken := runCutoverBlock(t, jqBin, tc.block, tc.sc)
				if problems := cutoverRunProblems(broken, whole[:tc.wantCalls], wantSuccess); len(problems) == 0 {
					t.Errorf("the unsafe block made the same calls as the documented one, so this scenario cannot tell them apart: %q", broken.calls)
				}
			})
		}
	})
}

const (
	helmCLIHelperModeEnv           = "REPOCHECK_HELM_CLI_HELPER_MODE"
	helmCLIHelperWantKubeconfigEnv = "REPOCHECK_HELM_CLI_HELPER_WANT_KUBECONFIG"
)

// cleanHelmCLIEnv removes ambient HELM_* and KUBECONFIG variables
// (case-insensitively) and points KUBECONFIG at kubeconfigPath so Helm CLI
// invocations do not depend on host kubeconfig permissions or ambient settings.
func cleanHelmCLIEnv(environ []string, kubeconfigPath string) []string {
	env := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		key, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "HELM_") || upper == "KUBECONFIG" {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "KUBECONFIG="+kubeconfigPath)
}

// runHelmCLICommand runs a bounded Helm CLI (or helper) process capturing
// stdout and stderr separately so Helm warnings on stderr cannot corrupt YAML
// decoding of stdout while remaining available in failure diagnostics.
func runHelmCLICommand(ctx context.Context, t *testing.T, bin string, env []string, args ...string) (string, string, error) {
	t.Helper()
	cmd := newBoundedCommand(ctx, bin, args...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		combined := append(append([]byte(nil), stdout.Bytes()...), stderr.Bytes()...)
		failIfBoundedCommandTimedOut(ctx, t, bin+" "+strings.Join(args, " "), err, combined)
	}
	return stdout.String(), stderr.String(), err
}

func writeKubeconfigWithMode(t *testing.T, name string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, nil, mode); err != nil {
		t.Fatalf("writing kubeconfig %s: %v", name, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("chmod %#o on %s: %v", mode, name, err)
		}
	}
	return path
}

// TestHelmCLIHelperProcess acts as a cross-platform subprocess fixture for
// TestHelmCLIRunnerIsolatesEnvAndStderr so stdout/stderr separation and env
// stripping are verified even when the helm binary is not installed locally.
func TestHelmCLIHelperProcess(_ *testing.T) {
	mode := os.Getenv(helmCLIHelperModeEnv)
	if mode == "" {
		return
	}
	switch mode {
	case "emit_warning_and_yaml":
		for _, kv := range os.Environ() {
			key, _, _ := strings.Cut(kv, "=")
			if strings.HasPrefix(strings.ToUpper(key), "HELM_") {
				_, _ = fmt.Fprintf(os.Stderr, "ambient helm variable leaked: %s\n", key)
				os.Exit(2)
			}
		}
		if got, want := os.Getenv("KUBECONFIG"), os.Getenv(helmCLIHelperWantKubeconfigEnv); got != want {
			_, _ = fmt.Fprintf(os.Stderr, "KUBECONFIG = %q, want %q\n", got, want)
			os.Exit(2)
		}
		_, _ = fmt.Fprintln(os.Stderr, "WARNING: Kubernetes configuration file is group-readable. This is insecure. Location: /etc/rancher/k3s/k3s.yaml")
		_, _ = fmt.Fprint(os.Stdout, "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: \"123\"\nspec:\n  serviceName: \"123\"\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: \"123\"\n")
		os.Exit(0)
	case "emit_error":
		_, _ = fmt.Fprintln(os.Stderr, "Error: execution error at (bigquery-otel-collector/templates/deployment.yaml): simulated failure")
		os.Exit(1)
	default:
		_, _ = fmt.Fprintf(os.Stderr, "unknown %s=%q\n", helmCLIHelperModeEnv, mode)
		os.Exit(2)
	}
}

func TestHelmCLIRunnerIsolatesEnvAndStderr(t *testing.T) {
	privateKC := writeKubeconfigWithMode(t, "private-kubeconfig", 0o600)
	groupReadableKC := writeKubeconfigWithMode(t, "group-readable-kubeconfig", 0o644)

	t.Run("cleanHelmCLIEnv strips HELM_* and KUBECONFIG case-insensitively and pins private kubeconfig", func(t *testing.T) {
		input := []string{
			"PATH=/usr/bin",
			"HELM_NAMESPACE=ambient-ns",
			"HELM_DEBUG=1",
			"helm_driver=secret",
			"KUBECONFIG=" + groupReadableKC,
			"kubeconfig=/etc/rancher/k3s/k3s.yaml",
			"KEEP_ME=ok",
		}
		got := cleanHelmCLIEnv(input, privateKC)
		var kubeconfigs []string
		sawKeep := false
		for _, kv := range got {
			key, val, _ := strings.Cut(kv, "=")
			upper := strings.ToUpper(key)
			if strings.HasPrefix(upper, "HELM_") {
				t.Errorf("cleanHelmCLIEnv leaked %q", kv)
			}
			if upper == "KUBECONFIG" {
				kubeconfigs = append(kubeconfigs, val)
			}
			if kv == "KEEP_ME=ok" {
				sawKeep = true
			}
		}
		if len(kubeconfigs) != 1 || kubeconfigs[0] != privateKC {
			t.Errorf("cleanHelmCLIEnv KUBECONFIG entries = %v, want [%q]", kubeconfigs, privateKC)
		}
		if !sawKeep {
			t.Errorf("cleanHelmCLIEnv dropped unrelated env var KEEP_ME")
		}
	})

	t.Run("runHelmCLICommand keeps stderr warnings out of stdout YAML", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		t.Setenv("HELM_NAMESPACE", "ambient-helm-ns-override")
		t.Setenv("HELM_DEBUG", "1")
		t.Setenv("KUBECONFIG", groupReadableKC)
		t.Setenv(helmCLIHelperModeEnv, "emit_warning_and_yaml")
		t.Setenv(helmCLIHelperWantKubeconfigEnv, privateKC)

		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		stdout, stderr, err := runHelmCLICommand(ctx, t, exe, cleanHelmCLIEnv(os.Environ(), privateKC), "-test.run=^TestHelmCLIHelperProcess$")
		if err != nil {
			t.Fatalf("helper exited with error: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if !strings.Contains(stderr, "group-readable") {
			t.Errorf("stderr = %q, want preserved group-readable warning", stderr)
		}
		docs := parseMultiDocYAML(t, "helper stdout YAML", stdout)
		if len(docs) != 2 {
			t.Fatalf("parsed %d YAML docs from stdout, want 2", len(docs))
		}
		if got := testsupport.YAMLPath(docs[0], "spec", "serviceName"); got != "123" {
			t.Errorf("doc[0] spec.serviceName = %T(%v), want string(\"123\")", got, got)
		}
	})

	t.Run("runHelmCLICommand surfaces stderr diagnostics on failure", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		t.Setenv(helmCLIHelperModeEnv, "emit_error")
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		stdout, stderr, err := runHelmCLICommand(ctx, t, exe, cleanHelmCLIEnv(os.Environ(), privateKC), "-test.run=^TestHelmCLIHelperProcess$")
		if err == nil {
			t.Fatalf("expected helper error, got nil (stdout=%q stderr=%q)", stdout, stderr)
		}
		if stdout != "" {
			t.Errorf("stdout = %q, want empty on failure", stdout)
		}
		if !strings.Contains(stderr, "simulated failure") {
			t.Errorf("stderr = %q, want error message containing %q", stderr, "simulated failure")
		}
	})
}

func TestHelmCLITemplateValidation(t *testing.T) {
	helmBin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not found in PATH")
	}
	root := testsupport.RepoRoot(t)
	chartPath := filepath.Join(root, helmChartDir)

	privateKubeconfig := writeKubeconfigWithMode(t, "private-kubeconfig", 0o600)
	groupReadableKubeconfig := writeKubeconfigWithMode(t, "group-readable-kubeconfig", 0o644)

	t.Setenv("HELM_NAMESPACE", "ambient-helm-ns-override")
	t.Setenv("HELM_DEBUG", "1")
	t.Setenv("KUBECONFIG", groupReadableKubeconfig)

	runHelmWithKubeconfig := func(kubeconfig string, args ...string) (string, string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		return runHelmCLICommand(ctx, t, helmBin, cleanHelmCLIEnv(os.Environ(), kubeconfig), args...)
	}
	runHelm := func(args ...string) (string, string, error) {
		return runHelmWithKubeconfig(privateKubeconfig, args...)
	}

	if stdout, stderr, err := runHelm("lint", chartPath); err != nil {
		t.Fatalf("helm lint failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}

	t.Run("group-readable kubeconfig stderr warning does not corrupt stdout YAML decode", func(t *testing.T) {
		stdout, stderr, err := runHelmWithKubeconfig(groupReadableKubeconfig, "template", "bq-otel", chartPath)
		if err != nil {
			t.Fatalf("helm template with 0644 kubeconfig failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		docs := parseMultiDocYAML(t, "0644 kubeconfig helm template", stdout)
		if len(docs) == 0 {
			t.Fatalf("helm template with 0644 kubeconfig decoded 0 YAML documents (stderr=%s)", stderr)
		}
	})

	t.Run("legacy digit-leading release pin accepted only when matching release name", func(t *testing.T) {
		stdout, stderr, err := runHelm("template", "1-prod", chartPath,
			"--set", "persistentQueue.enabled=true",
			"--set", "persistentQueue.serviceName=1-prod",
		)
		if err != nil {
			t.Fatalf("helm template 1-prod with matching pin failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if strings.Contains(stderr, "group-readable") {
			t.Errorf("ambient 0644 KUBECONFIG leaked into helm stderr despite private kubeconfig override: %s", stderr)
		}
		docs := parseMultiDocYAML(t, "1-prod helm template", stdout)
		var stsCount, svcCount int
		for _, doc := range docs {
			switch doc["kind"] {
			case "StatefulSet":
				stsCount++
				if got := testsupport.YAMLPath(doc, "spec", "serviceName"); got != "1-prod" {
					t.Errorf("StatefulSet spec.serviceName = %v, want 1-prod", got)
				}
			case "Service":
				svcCount++
				if got := testsupport.YAMLPath(doc, "metadata", "name"); got != "1-prod" {
					t.Errorf("Service metadata.name = %v, want 1-prod", got)
				}
			}
		}
		if stsCount != 1 || svcCount != 1 {
			t.Errorf("1-prod pinned render emitted %d StatefulSets and %d Services, want 1 and 1", stsCount, svcCount)
		}

		for _, numRelease := range []string{"123", "1e3"} {
			numStdout, numStderr, err := runHelm("template", numRelease, chartPath,
				"--set", "persistentQueue.enabled=true",
				"--set-string", "persistentQueue.serviceName="+numRelease,
			)
			if err != nil {
				t.Fatalf("helm template %q with matching pin failed: %v\nstdout:\n%s\nstderr:\n%s", numRelease, err, numStdout, numStderr)
			}
			for _, doc := range parseMultiDocYAML(t, numRelease+" helm template", numStdout) {
				switch doc["kind"] {
				case "ConfigMap":
					if got := testsupport.YAMLPath(doc, "metadata", "name"); got != numRelease+"-config" {
						t.Errorf("release %q ConfigMap metadata.name = %T(%v), want string(%q)", numRelease, got, got, numRelease+"-config")
					}
				case "StatefulSet":
					for _, field := range []struct {
						label string
						val   any
					}{
						{label: "metadata.name", val: testsupport.YAMLPath(doc, "metadata", "name")},
						{label: "metadata.labels.instance", val: testsupport.YAMLPath(doc, "metadata", "labels", "app.kubernetes.io/instance")},
						{label: "spec.serviceName", val: testsupport.YAMLPath(doc, "spec", "serviceName")},
					} {
						if s, ok := field.val.(string); !ok || s != numRelease {
							t.Errorf("release %q StatefulSet %s = %T(%v), want string(%q)", numRelease, field.label, field.val, field.val, numRelease)
						}
					}
					vols, _ := testsupport.YAMLPath(doc, "spec", "template", "spec", "volumes").([]any)
					if cfgVol, ok := findPortEntry(vols, "config"); !ok || testsupport.YAMLPath(cfgVol, "configMap", "name") != numRelease+"-config" {
						t.Errorf("release %q StatefulSet config volume = %v (found=%v), want configMap.name=%q", numRelease, cfgVol, ok, numRelease+"-config")
					}
				case "Service":
					for _, field := range []struct {
						label string
						val   any
					}{
						{label: "metadata.name", val: testsupport.YAMLPath(doc, "metadata", "name")},
						{label: "metadata.labels.instance", val: testsupport.YAMLPath(doc, "metadata", "labels", "app.kubernetes.io/instance")},
					} {
						if s, ok := field.val.(string); !ok || s != numRelease {
							t.Errorf("release %q Service %s = %T(%v), want string(%q)", numRelease, field.label, field.val, field.val, numRelease)
						}
					}
				}
			}
		}

		for _, unpinnedBadRel := range []string{"1-prod", "123", "1e3"} {
			badDefaultOut, badDefaultErr, err := runHelm("template", unpinnedBadRel, chartPath,
				"--set", "persistentQueue.enabled=true",
			)
			if err == nil || !strings.Contains(badDefaultErr, "valid DNS-1035 label") {
				t.Errorf("helm template %q unpinned persistentQueue.enabled=true returned err=%v stdout=%s stderr=%s, want DNS-1035 error", unpinnedBadRel, err, badDefaultOut, badDefaultErr)
			}
		}

		for _, badSvc := range []string{"1-prod-headless", "1-other"} {
			badOut, badErr, err := runHelm("template", "1-prod", chartPath,
				"--set", "persistentQueue.enabled=true",
				"--set", "persistentQueue.serviceName="+badSvc,
			)
			if err == nil || !strings.Contains(badErr, "valid DNS-1035 label") {
				t.Errorf("helm template 1-prod with serviceName=%q returned err=%v stdout=%s stderr=%s, want DNS-1035 error", badSvc, err, badOut, badErr)
			}
		}

		badNilOut, badNilErr, err := runHelm("template", "bq-otel", chartPath,
			"--set", "persistentQueue.enabled=true",
			"--set-string", "persistentQueue.serviceName=<nil>",
		)
		if err == nil || !strings.Contains(badNilErr, "valid DNS-1035 label") {
			t.Errorf("helm template with --set-string persistentQueue.serviceName=<nil> returned err=%v stdout=%s stderr=%s, want DNS-1035 error", err, badNilOut, badNilErr)
		}

		// Helm enforces a 53-character release name ceiling, so a
		// 53-char DNS-1035 release name renders cleanly with a
		// 62-char `<release>-headless` StatefulSet Service. The chart
		// recommends at most 52 characters for a StatefulSet but does
		// not reject 53.
		rel53 := strings.Repeat("a", 53)
		rel53Out, rel53Err, err := runHelm("template", rel53, chartPath,
			"--set", "persistentQueue.enabled=true",
		)
		if err != nil {
			t.Fatalf("helm template 53-char release with persistentQueue.enabled=true failed: %v\nstdout:\n%s\nstderr:\n%s", err, rel53Out, rel53Err)
		}
		var rel53Sts, rel53Headless bool
		for _, doc := range parseMultiDocYAML(t, "53-char helm template", rel53Out) {
			if doc["kind"] == "StatefulSet" && testsupport.YAMLPath(doc, "spec", "serviceName") == rel53+"-headless" {
				rel53Sts = true
			}
			if doc["kind"] == "Service" && testsupport.YAMLPath(doc, "metadata", "name") == rel53+"-headless" {
				rel53Headless = true
			}
		}
		if !rel53Sts || !rel53Headless {
			t.Errorf("53-char helm template missing StatefulSet/headless Service %q (sts=%v, headless=%v)", rel53+"-headless", rel53Sts, rel53Headless)
		}
	})

	t.Run("receivers_null_persistent_queue_enabled", func(t *testing.T) {
		nullRecvOut, nullRecvErr, err := runHelm("template", "bq-otel", chartPath,
			"--set", "persistentQueue.enabled=true",
			"--set", "receivers=null",
		)
		if err != nil {
			t.Fatalf("helm template with persistentQueue.enabled=true and receivers=null failed: %v\nstdout:\n%s\nstderr:\n%s", err, nullRecvOut, nullRecvErr)
		}
		var sawSts bool
		var svcCount int
		for _, doc := range parseMultiDocYAML(t, "null receivers statefulset", nullRecvOut) {
			switch doc["kind"] {
			case "StatefulSet":
				sawSts = true
			case "Service":
				svcCount++
				sPorts, _ := testsupport.YAMLPath(doc, "spec", "ports").([]any)
				for _, want := range []struct {
					name string
					port int
				}{
					{name: "otlp-grpc", port: 4317},
					{name: "otlp-http", port: 4318},
				} {
					if mp, ok := findPortEntry(sPorts, want.name); !ok || mp["port"] != want.port || mp["targetPort"] != want.name {
						t.Errorf("Service[%d] port %s = %v (found=%v), want port=%d targetPort=%s", svcCount-1, want.name, mp, ok, want.port, want.name)
					}
				}
			}
		}
		if !sawSts || svcCount != 2 {
			t.Errorf("receivers=null StatefulSet render got sawSts=%v svcCount=%d, want true and 2", sawSts, svcCount)
		}
	})

	t.Run("healthCheck.enabled null vs literal <nil> and base-10 port guards", func(t *testing.T) {
		nullStdout, nullStderr, err := runHelm("template", "bq-otel", chartPath,
			"--set", "healthCheck.enabled=null",
			"--set", "telemetry.metrics.port=13133",
		)
		if err != nil {
			t.Fatalf("helm template with --set healthCheck.enabled=null failed: %v\nstdout:\n%s\nstderr:\n%s", err, nullStdout, nullStderr)
		}
		sawDeployment := false
		for _, doc := range parseMultiDocYAML(t, "healthCheck null render", nullStdout) {
			if ns := testsupport.YAMLPath(doc, "metadata", "namespace"); ns == "ambient-helm-ns-override" {
				t.Errorf("ambient HELM_NAMESPACE leaked into helm template output: %v", doc)
			}
			if doc["kind"] == "Deployment" {
				sawDeployment = true
				containers, _ := testsupport.YAMLPath(doc, "spec", "template", "spec", "containers").([]any)
				if len(containers) != 1 {
					t.Fatalf("healthCheck null render Deployment containers = %d, want 1", len(containers))
				}
				cPorts, _ := testsupport.YAMLPath(containers[0], "ports").([]any)
				if _, found := findPortEntry(cPorts, "health"); found {
					t.Errorf("--set healthCheck.enabled=null still rendered health containerPort")
				}
				for _, probe := range []string{"startupProbe", "livenessProbe", "readinessProbe"} {
					if testsupport.YAMLPath(containers[0], probe) != nil {
						t.Errorf("--set healthCheck.enabled=null still rendered %s", probe)
					}
				}
			}
		}
		if !sawDeployment {
			t.Fatal("healthCheck null render emitted no Deployment document")
		}

		for _, tc := range []struct {
			name    string
			setArgs []string
			wantErr string
		}{
			{
				name:    "literal nil healthCheck.enabled",
				setArgs: []string{"--set-string", "healthCheck.enabled=<nil>"},
				wantErr: "must be a boolean",
			},
			{
				name:    "literal nil telemetry.metrics.enabled",
				setArgs: []string{"--set-string", "telemetry.metrics.enabled=<nil>"},
				wantErr: "must be a boolean",
			},
			{
				name:    "leading zero receivers.grpc.port",
				setArgs: []string{"--set-string", "receivers.grpc.port=04317"},
				wantErr: "without leading zeros",
			},
			{
				name:    "leading zero receivers.http.port",
				setArgs: []string{"--set-string", "receivers.http.port=04318"},
				wantErr: "without leading zeros",
			},
			{
				name:    "leading zero healthCheck.port",
				setArgs: []string{"--set-string", "healthCheck.port=013133"},
				wantErr: "without leading zeros",
			},
			{
				name:    "leading zero telemetry.metrics.port",
				setArgs: []string{"--set-string", "telemetry.metrics.port=08888"},
				wantErr: "without leading zeros",
			},
			{
				name:    "non-integer receivers.grpc.port",
				setArgs: []string{"--set-string", "receivers.grpc.port=abc"},
				wantErr: "not a base-10 integer",
			},
			{
				name:    "literal nil healthCheck.port",
				setArgs: []string{"--set-string", "healthCheck.port=<nil>"},
				wantErr: "not a base-10 integer",
			},
			{
				name:    "non-map receivers.grpc",
				setArgs: []string{"--set", "receivers.grpc=false"},
				wantErr: "receivers.grpc must be a mapping",
			},
			{
				name:    "non-map receivers.http",
				setArgs: []string{"--set", "receivers.http=false"},
				wantErr: "receivers.http must be a mapping",
			},
			{
				name:    "non-map receivers",
				setArgs: []string{"--set", "receivers=false"},
				wantErr: "receivers must be a mapping",
			},
		} {
			args := append([]string{"template", "bq-otel", chartPath}, tc.setArgs...)
			badOut, badErr, err := runHelm(args...)
			if err == nil || !strings.Contains(badErr, tc.wantErr) {
				t.Errorf("%s: helm template returned err=%v stdout=%s stderr=%s, want error containing %q", tc.name, err, badOut, badErr, tc.wantErr)
			}
		}
	})

	t.Run("intValue_scientific_notation_and_required_block_guards", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			setArgs []string
			wantKey string
		}{
			{
				name:    "set_1e7",
				setArgs: []string{"--set", "sendingQueue.queueSize=1e7"},
				wantKey: "queue_size: 10000000",
			},
			{
				name:    "set_string_1e7",
				setArgs: []string{"--set-string", "sendingQueue.queueSize=1e7"},
				wantKey: "queue_size: 10000000",
			},
			{
				name:    "set_limits_maxAttributeCount_1e7",
				setArgs: []string{"--set", "limits.maxAttributeCount=1e7"},
				wantKey: "max_attribute_count: 10000000",
			},
			{
				name:    "set_string_1_5e7",
				setArgs: []string{"--set-string", "sendingQueue.queueSize=1.5e7"},
				wantKey: "queue_size: 15000000",
			},
			{
				name:    "set_string_1_5e3",
				setArgs: []string{"--set-string", "sendingQueue.queueSize=1.5e3"},
				wantKey: "queue_size: 1500",
			},
			{
				name:    "set_string_decreaseFactor_0_5",
				setArgs: []string{"--set-string", "write.backpressure.decreaseFactor=0.5"},
				wantKey: "decrease_factor: 0.5",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				args := append([]string{"template", "bq-otel", chartPath}, tc.setArgs...)
				out, stderr, err := runHelm(args...)
				if err != nil {
					t.Fatalf("helm template (%s) failed: %v\nstdout:\n%s\nstderr:\n%s", tc.name, err, out, stderr)
				}
				foundCM := false
				for _, doc := range parseMultiDocYAML(t, tc.name, out) {
					if doc["kind"] != "ConfigMap" {
						continue
					}
					foundCM = true
					rawCfg, _ := testsupport.YAMLPath(doc, "data", "config.yml").(string)
					if !strings.Contains(rawCfg, tc.wantKey) {
						t.Errorf("%s: rendered config.yml missing %q:\n%s", tc.name, tc.wantKey, rawCfg)
					}
				}
				if !foundCM {
					t.Fatalf("%s: helm template emitted no ConfigMap", tc.name)
				}
			})
		}

		// Empty replicaCount placeholder is allowed when autoscaling is enabled.
		asOut, asErr, err := runHelm("template", "bq-otel", chartPath,
			"--set", "autoscaling.enabled=true",
			"--set-string", "replicaCount=",
		)
		if err != nil {
			t.Fatalf("helm template autoscaling.enabled=true with empty replicaCount failed: %v\nstdout:\n%s\nstderr:\n%s", err, asOut, asErr)
		}

		// String zero on write.backpressure.decreaseFactor is omitted identically to numeric 0.
		dfZeroOut, dfZeroErr, err := runHelm("template", "bq-otel", chartPath,
			"--set-string", "write.backpressure.decreaseFactor=0",
		)
		if err != nil {
			t.Fatalf("helm template --set-string write.backpressure.decreaseFactor=0 failed: %v\nstdout:\n%s\nstderr:\n%s", err, dfZeroOut, dfZeroErr)
		}
		if strings.Contains(dfZeroOut, "decrease_factor:") {
			t.Errorf("helm template --set-string write.backpressure.decreaseFactor=0 leaked decrease_factor:\n%s", dfZeroOut)
		}

		for _, tc := range []struct {
			name    string
			setArgs []string
			wantErr string
		}{
			{
				name:    "malformed_queueSize_30d",
				setArgs: []string{"--set-string", "sendingQueue.queueSize=30d"},
				wantErr: "sendingQueue.queueSize",
			},
			{
				name:    "null_image",
				setArgs: []string{"--set", "image=null"},
				wantErr: "image must be a non-null mapping",
			},
			{
				name:    "empty_image_repository",
				setArgs: []string{"--set-string", "image.repository="},
				wantErr: "image.repository must be a non-empty string",
			},
			{
				name:    "null_bigquery",
				setArgs: []string{"--set", "bigquery=null"},
				wantErr: "bigquery must be a non-null mapping",
			},
			{
				name:    "non_map_telemetry_false",
				setArgs: []string{"--set", "telemetry=false"},
				wantErr: "telemetry must be a mapping",
			},
			{
				name:    "non_map_persistentQueue_string_false",
				setArgs: []string{"--set-string", "persistentQueue=false"},
				wantErr: "persistentQueue must be a mapping",
			},
			{
				name:    "decreaseFactor_out_of_range_1",
				setArgs: []string{"--set", "write.backpressure.decreaseFactor=1.0"},
				wantErr: "write.backpressure.decreaseFactor",
			},
			{
				name:    "negative_replicaCount",
				setArgs: []string{"--set", "replicaCount=-1"},
				wantErr: "replicaCount",
			},
		} {
			args := append([]string{"template", "bq-otel", chartPath}, tc.setArgs...)
			badOut, badErr, err := runHelm(args...)
			if err == nil || !strings.Contains(badErr, tc.wantErr) {
				t.Errorf("%s: helm template returned err=%v stdout=%s stderr=%s, want error containing %q", tc.name, err, badOut, badErr, tc.wantErr)
			}
		}
	})
}
