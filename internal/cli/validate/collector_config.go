// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package validate

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// exporterType is the component type of the BigQuery exporter. Its instances
// in a Collector configuration are the keys "bigquery" and "bigquery/<name>"
// under exporters.
const exporterType = "bigquery"

const (
	// maxCollectorConfigBytes bounds the Collector configuration file read.
	maxCollectorConfigBytes = 4 << 20
	// maxExpansionRounds and maxExpandedBytes bound the resolution of one
	// setting, whose ${...} references can expand to further references.
	maxExpansionRounds = 100
	maxExpandedBytes   = 64 << 10
	// maxEchoedSchemeBytes bounds the provider scheme an error message names.
	maxEchoedSchemeBytes = 32
)

var (
	// componentTypePattern and componentNamePattern are the Collector's rules
	// for the two parts of a component ID, "type" and "type/name".
	componentTypePattern = regexp.MustCompile(`^[a-zA-Z][0-9a-zA-Z_]{0,62}$`)
	componentNamePattern = regexp.MustCompile(`^[^\pZ\pC\pS]+$`)
	// providerReferencePattern splits the inside of a ${scheme:value}
	// reference the way the Collector's configuration resolver does.
	providerReferencePattern = regexp.MustCompile(`(?s)^([A-Za-z][A-Za-z0-9+.-]+):(.*)$`)
	envVarNamePattern        = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	// yamlErrorLinePattern finds the line a YAML decoding error reports.
	yamlErrorLinePattern = regexp.MustCompile(`^(?:yaml: )?line (\d+): `)
	yamlDuplicateKey     = regexp.MustCompile(`^line (\d+): mapping key .* already defined at line \d+$`)
)

// ExporterSettings is one bigquery exporter block of a Collector
// configuration file, read for the settings that say what the validator
// checks and how it reaches BigQuery: the destination (project, dataset,
// table names, and whether quarantine is enabled), the credentials, and the
// endpoints.
//
// Each accessor resolves its setting when it is called. A setting the caller
// never asks for, such as one that an explicit command-line flag replaces, is
// therefore never resolved: it may reference an unset environment variable or
// hold a value of the wrong type without failing the run.
//
// Values follow the Collector's rules. A string setting must be a YAML
// string; ${env:NAME}, ${env:NAME:-default}, and ${NAME} expand to the
// environment variable, and $$ is a literal $. Two cases are stricter than
// the Collector, which would otherwise make the validator check a destination
// the Collector does not write to: a reference to a variable that is unset
// and has no default is an error (the Collector reads it as empty), and so
// is a reference to any other configuration provider, such as ${file:...}.
type ExporterSettings struct {
	id        string
	block     map[string]any
	lookupEnv func(string) (string, bool)
}

// LoadExporterSettings reads the Collector configuration file at path and
// returns the settings of one bigquery exporter in it. exporterID names the
// exporter by its component ID, "bigquery" or "bigquery/<name>". When it is
// empty the file must define exactly one bigquery exporter, so that the
// exporter read never depends on the order of the file. path may name a pipe
// such as /dev/stdin.
//
// Errors from this function and from the accessors do not name the file,
// which the caller knows, and do not quote its values, which may be secrets:
// they name component IDs, settings, and the environment variable or the
// provider of a ${...} reference.
func LoadExporterSettings(path, exporterID string) (*ExporterSettings, error) {
	data, err := readCollectorConfig(path)
	if err != nil {
		return nil, err
	}
	return parseExporterSettings(data, exporterID, os.LookupEnv)
}

func readCollectorConfig(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, withoutPath(err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, withoutPath(err)
	}
	if info.IsDir() {
		return nil, errors.New("is a directory")
	}
	// The read is bounded rather than the reported size, which a pipe such as
	// /dev/stdin does not have.
	data, err := io.ReadAll(io.LimitReader(f, maxCollectorConfigBytes+1))
	if err != nil {
		return nil, withoutPath(err)
	}
	if len(data) > maxCollectorConfigBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxCollectorConfigBytes)
	}
	return data, nil
}

// withoutPath drops the operation and path from a file error. The caller
// names the file.
func withoutPath(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

func parseExporterSettings(data []byte, exporterID string, lookupEnv func(string) (string, bool)) (*ExporterSettings, error) {
	// Decoding into an untyped value keeps what the Collector's own YAML
	// decoding accepts and rejects: anchors, aliases, and merge keys are
	// resolved, and a mapping that repeats a key is refused.
	var doc any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, errors.New(describeYAMLError(err))
	}
	root, ok := doc.(map[string]any)
	if !ok && doc != nil {
		return nil, errors.New("the top level is not a mapping")
	}
	if root["exporters"] == nil {
		return nil, errors.New("no exporters section")
	}
	exporters, ok := root["exporters"].(map[string]any)
	if !ok {
		return nil, errors.New("exporters is not a mapping of component IDs")
	}

	blocks := map[string]any{}
	for _, key := range slices.Sorted(maps.Keys(exporters)) {
		id, err := parseComponentID(key)
		if err != nil {
			return nil, fmt.Errorf("exporters has a key that is not a component ID: %w", err)
		}
		if id.typ != exporterType {
			continue
		}
		if _, dup := blocks[id.String()]; dup {
			return nil, fmt.Errorf("exporters defines %s more than once", id)
		}
		blocks[id.String()] = exporters[key]
	}
	defined := slices.Sorted(maps.Keys(blocks))

	var selected string
	if exporterID != "" {
		id, err := parseComponentID(exporterID)
		switch {
		case err != nil:
			return nil, fmt.Errorf("-exporter is not a component ID: %w", err)
		case id.typ != exporterType:
			return nil, fmt.Errorf("-exporter %q is not a %s exporter: want %s or %s/<name>", id, exporterType, exporterType, exporterType)
		}
		selected = id.String()
		if _, ok := blocks[selected]; !ok {
			if len(defined) == 0 {
				return nil, fmt.Errorf("-exporter %q is not defined: exporters defines no %s exporter", selected, exporterType)
			}
			return nil, fmt.Errorf("-exporter %q is not defined: exporters defines %s", selected, strings.Join(defined, ", "))
		}
	} else {
		switch len(defined) {
		case 0:
			return nil, fmt.Errorf("exporters defines no %s exporter", exporterType)
		case 1:
			selected = defined[0]
		default:
			return nil, fmt.Errorf("exporters defines %d %s exporters (%s); select one with -exporter",
				len(defined), exporterType, strings.Join(defined, ", "))
		}
	}

	settings := &ExporterSettings{id: selected, lookupEnv: lookupEnv}
	switch block := blocks[selected].(type) {
	case nil:
		// "bigquery:" without a body: every setting has its default.
	case map[string]any:
		settings.block = block
	default:
		return nil, fmt.Errorf("exporters::%s is not a mapping", selected)
	}
	return settings, nil
}

// describeYAMLError summarizes a YAML decoding error. The decoder's own
// message can quote keys and scalars of the file, which may be secrets, so
// only the kind of problem and its line are kept.
func describeYAMLError(err error) string {
	var typeErr *yaml.TypeError
	if errors.As(err, &typeErr) {
		for _, problem := range typeErr.Errors {
			if m := yamlDuplicateKey.FindStringSubmatch(problem); m != nil {
				return "duplicate mapping key at line " + m[1]
			}
		}
		for _, problem := range typeErr.Errors {
			if m := yamlErrorLinePattern.FindStringSubmatch(problem); m != nil {
				return "invalid YAML at line " + m[1]
			}
		}
		return "invalid YAML"
	}
	if m := yamlErrorLinePattern.FindStringSubmatch(err.Error()); m != nil {
		return "invalid YAML at line " + m[1]
	}
	return "invalid YAML"
}

// componentID is a Collector component ID: "type" or "type/name".
type componentID struct {
	typ  string
	name string
}

func (id componentID) String() string {
	if id.name == "" {
		return id.typ
	}
	return id.typ + "/" + id.name
}

// parseComponentID parses a component ID the way the Collector does: the
// type and the name are separated by the first "/", and spaces around either
// are dropped. Errors do not quote the text.
func parseComponentID(text string) (componentID, error) {
	typ, name, hasName := strings.Cut(text, "/")
	typ, name = strings.TrimSpace(typ), strings.TrimSpace(name)
	switch {
	case !componentTypePattern.MatchString(typ):
		return componentID{}, errors.New("the type must start with a letter and hold at most 63 letters, digits, and underscores")
	case hasName && (len(name) > 1024 || !componentNamePattern.MatchString(name)):
		return componentID{}, errors.New("the name after \"/\" must hold 1 to 1024 characters other than spaces, control characters, and symbols")
	}
	return componentID{typ: typ, name: name}, nil
}

// ID returns the component ID of the exporter, such as "bigquery/prod".
func (s *ExporterSettings) ID() string { return s.id }

// Project returns the exporter's project.
func (s *ExporterSettings) Project() (value string, ok bool, err error) { return s.optional("project") }

// Dataset returns the exporter's dataset.
func (s *ExporterSettings) Dataset() (value string, ok bool, err error) { return s.optional("dataset") }

// TracesTable returns the exporter's traces.table. ok is false when the
// exporter uses the default table name.
func (s *ExporterSettings) TracesTable() (value string, ok bool, err error) {
	return s.table("traces")
}

// LogsTable returns the exporter's logs.table. ok is false when the exporter
// uses the default table name.
func (s *ExporterSettings) LogsTable() (value string, ok bool, err error) { return s.table("logs") }

// MetricsTable returns the exporter's metrics.table. ok is false when the
// exporter uses the default table name.
func (s *ExporterSettings) MetricsTable() (value string, ok bool, err error) {
	return s.table("metrics")
}

// QuarantineTable returns the exporter's quarantine.table. ok is false when
// the exporter uses the default table name. The table is a destination only
// while QuarantineEnabled reports true.
func (s *ExporterSettings) QuarantineTable() (value string, ok bool, err error) {
	return s.table("quarantine")
}

// QuarantineEnabled returns the exporter's quarantine.enabled, which is false
// unless the block sets it.
func (s *ExporterSettings) QuarantineEnabled() (bool, error) {
	return s.boolean("quarantine", "enabled")
}

// OffloadEnabled returns the exporter's offload.enabled, which is false unless
// the block sets it.
func (s *ExporterSettings) OffloadEnabled() (bool, error) {
	return s.boolean("offload", "enabled")
}

// OffloadBucket returns the exporter's offload.bucket.
func (s *ExporterSettings) OffloadBucket() (value string, ok bool, err error) {
	return s.optional("offload", "bucket")
}

// LimitsOnOversize returns the exporter's limits.on_oversize mode ("reject" or
// "truncate"). ok is false when limits.on_oversize is unset or empty.
func (s *ExporterSettings) LimitsOnOversize() (value string, ok bool, err error) {
	val, present, err := s.optional("limits", "on_oversize")
	if err != nil || !present {
		return "", false, err
	}
	switch val {
	case "reject", "truncate":
		return val, true, nil
	default:
		return "", false, fmt.Errorf("exporters::%s::limits::on_oversize must be reject or truncate", s.id)
	}
}

// KMSKeys returns the unique Cloud KMS key resource names configured across
// the exporter's default kms_key_name, the checked signals' kms_key_name
// overrides, and (when enabled) quarantine.kms_key_name. Unchecked signals and
// disabled quarantine sections are not read.
func (s *ExporterSettings) KMSKeys(signals []Signal, includeQuarantine bool) ([]string, error) {
	paths := [][]string{{"kms_key_name"}}
	for _, sig := range []Signal{SignalTraces, SignalLogs, SignalMetrics} {
		if slices.Contains(signals, sig) {
			paths = append(paths, []string{string(sig), "kms_key_name"})
		}
	}
	if includeQuarantine {
		paths = append(paths, []string{"quarantine", "kms_key_name"})
	}
	var keys []string
	for _, path := range paths {
		val, ok, err := s.optional(path...)
		if err != nil {
			return nil, err
		}
		if ok && !slices.Contains(keys, val) {
			keys = append(keys, val)
		}
	}
	return keys, nil
}

// AutoCreatePermissions returns the BigQuery IAM permissions required by the
// exporter's enabled auto_create settings, or nil when none of
// auto_create.dataset, auto_create.tables, auto_create.companion_views,
// auto_create.search_indexes, or auto_create.companion_tvfs is true.
func (s *ExporterSettings) AutoCreatePermissions() ([]string, error) {
	dataset, err := s.boolean("auto_create", "dataset")
	if err != nil {
		return nil, err
	}
	tables, err := s.boolean("auto_create", "tables")
	if err != nil {
		return nil, err
	}
	views, err := s.boolean("auto_create", "companion_views")
	if err != nil {
		return nil, err
	}
	indexes, err := s.boolean("auto_create", "search_indexes")
	if err != nil {
		return nil, err
	}
	tvfs, err := s.boolean("auto_create", "companion_tvfs")
	if err != nil {
		return nil, err
	}
	var perms []string
	addPerm := func(p string) {
		if !slices.Contains(perms, p) {
			perms = append(perms, p)
		}
	}
	if dataset {
		addPerm(permDatasetsCreate)
	}
	if tables || views || indexes || tvfs {
		addPerm(permTablesCreate)
		addPerm(permTablesUpdate)
	}
	if indexes {
		addPerm(permTablesCreateIndex)
		addPerm(permJobsCreate)
	}
	if tvfs {
		addPerm(permJobsCreate)
		addPerm(permRoutinesCreate)
		addPerm(permRoutinesGet)
		addPerm(permRoutinesUpdate)
	}
	return perms, nil
}

// QuotaProject returns the exporter's credentials.quota_project.
func (s *ExporterSettings) QuotaProject() (value string, ok bool, err error) {
	return s.optional("credentials", "quota_project")
}

// UniverseDomain returns the exporter's credentials.universe_domain.
func (s *ExporterSettings) UniverseDomain() (value string, ok bool, err error) {
	return s.optional("credentials", "universe_domain")
}

// CredentialSource returns the explicit credential source of the exporter in
// the two forms the command-line flags take: the path of a credentials file
// (credentials.file) or the service account to impersonate
// (credentials.impersonate_service_account). Both are empty when the exporter
// uses Application Default Credentials.
//
// It returns an error when the exporter authenticates in a way the flags
// cannot express: inline credentials (credentials.json, which is never read
// or quoted), a delegation chain (credentials.impersonate_delegates), or an
// explicit STS audience (credentials.sts_audience). Checking with other
// credentials than the exporter's would test another identity's permissions.
func (s *ExporterSettings) CredentialSource() (file, serviceAccount string, err error) {
	for _, unsupported := range []struct{ key, why string }{
		{"json", "holds inline credentials, which bq-otel-validate does not read"},
		{"impersonate_delegates", "sets a delegation chain, which bq-otel-validate cannot follow"},
		{"sts_audience", "sets an STS audience, which bq-otel-validate derives from the endpoint instead"},
	} {
		value, err := s.raw("credentials", unsupported.key)
		if err != nil {
			return "", "", err
		}
		if !isUnset(value) {
			return "", "", fmt.Errorf("%s %s", s.keyName("credentials", unsupported.key), unsupported.why)
		}
	}
	if file, _, err = s.optional("credentials", "file"); err != nil {
		return "", "", err
	}
	if serviceAccount, _, err = s.optional("credentials", "impersonate_service_account"); err != nil {
		return "", "", err
	}
	if file != "" && serviceAccount != "" {
		return "", "", fmt.Errorf("%s and %s are mutually exclusive",
			s.keyName("credentials", "file"), s.keyName("credentials", "impersonate_service_account"))
	}
	return file, serviceAccount, nil
}

// RESTEndpoint returns the exporter's BigQuery REST endpoint override
// (endpoint.admin_url) as a -bigquery-endpoint value, or "" when the exporter
// uses the default endpoint. The exporter passes endpoint.admin_url verbatim
// to option.WithEndpoint, whereas the CLI's endpoint helper rewrites empty or
// "/" paths to "/bigquery/v2/" and appends a missing trailing slash. To keep
// bq-otel-validate checking the exact URL the exporter calls, RESTEndpoint
// fails closed unless endpoint.admin_url is an absolute http(s):// URL with an
// explicit trailing-slash path (such as /bigquery/v2/).
func (s *ExporterSettings) RESTEndpoint() (string, error) {
	if err := s.checkEndpointAuthenticates(); err != nil {
		return "", err
	}
	endpoint, _, err := s.optional("endpoint", "admin_url")
	if err != nil || endpoint == "" {
		return "", err
	}
	u, parseErr := url.Parse(endpoint)
	scheme := ""
	if u != nil {
		scheme = strings.ToLower(u.Scheme)
	}
	if parseErr != nil || !u.IsAbs() || (scheme != "https" && scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("%s must be an absolute http(s):// URL with an explicit trailing-slash path (for example, /bigquery/v2/)", s.keyName("endpoint", "admin_url"))
	}
	if u.Path == "" || u.Path == "/" || !strings.HasSuffix(u.Path, "/") {
		return "", fmt.Errorf("%s must include an explicit trailing-slash path (for example, /bigquery/v2/) so bq-otel-validate checks the exact URL the exporter calls", s.keyName("endpoint", "admin_url"))
	}
	if u.RawPath != "" {
		return "", fmt.Errorf("%s uses percent-encoded path segments that bq-otel-validate cannot preserve verbatim", s.keyName("endpoint", "admin_url"))
	}
	return endpoint, nil
}

// WriteEndpoint returns the exporter's Storage Write API endpoint override
// (endpoint.url) as a -bigquery-endpoint value, or "" when the exporter uses
// the default endpoint. The exporter dials the target with TLS unless
// endpoint.insecure is set, whatever scheme the value carries, so the result
// is https://target, or http://target for an insecure endpoint. A target
// with a gRPC resolver scheme such as dns:/// has no such form and is an
// error.
func (s *ExporterSettings) WriteEndpoint() (string, error) {
	if err := s.checkEndpointAuthenticates(); err != nil {
		return "", err
	}
	raw, _, err := s.optional("endpoint", "url")
	if err != nil || raw == "" {
		return "", err
	}
	target := writeEndpointTarget(raw)
	switch {
	case target == "":
		return "", fmt.Errorf("%s names no target", s.keyName("endpoint", "url"))
	case strings.Contains(target, "://"):
		return "", fmt.Errorf("%s uses a gRPC resolver scheme, which bq-otel-validate cannot dial", s.keyName("endpoint", "url"))
	}
	insecure, err := s.boolean("endpoint", "insecure")
	if err != nil {
		return "", err
	}
	if insecure {
		return "http://" + target, nil
	}
	return "https://" + target, nil
}

// CheckEndpointAuthenticates refuses an exporter that sends no credentials
// (endpoint.without_authentication) or configures custom TLS settings
// (endpoint.tls). The validator always authenticates using system trust roots,
// so it cannot reach Google Cloud APIs the way that exporter does.
func (s *ExporterSettings) CheckEndpointAuthenticates() error {
	return s.checkEndpointAuthenticates()
}

// checkEndpointAuthenticates refuses an exporter that sends no credentials
// (endpoint.without_authentication) or configures custom TLS settings
// (endpoint.tls). The validator always authenticates using system trust roots,
// so it cannot reach BigQuery the way that exporter does.
func (s *ExporterSettings) checkEndpointAuthenticates() error {
	off, err := s.boolean("endpoint", "without_authentication")
	if err != nil {
		return err
	}
	if off {
		return fmt.Errorf("%s is set, and bq-otel-validate always authenticates", s.keyName("endpoint", "without_authentication"))
	}
	return s.checkEndpointTLS()
}

// checkEndpointTLS refuses an exporter that configures endpoint.tls (including
// endpoint.tls.insecure, Collector "::"-delimited keys such as
// endpoint::tls::ca_file or endpoint -> tls::ca_file, or any custom CA, client
// certificate, version, cipher, server_name_override, insecure_skip_verify,
// reload_interval, or TPM option). It inspects the raw YAML value without
// expanding ${...} references so inline PEM secrets are never dereferenced or
// echoed.
func (s *ExporterSettings) checkEndpointTLS() error {
	tlsErr := func() error {
		return fmt.Errorf("%s is set, which bq-otel-validate does not support", s.keyName("endpoint", "tls"))
	}
	v, err := s.raw("endpoint", "tls")
	if err != nil {
		return err
	}
	if v != nil {
		mapping, ok := v.(map[string]any)
		if !ok || hasConfiguredTLSValue(mapping) {
			return tlsErr()
		}
	}
	if ep, ok := s.block["endpoint"].(map[string]any); ok {
		for k, val := range ep {
			if strings.HasPrefix(k, "tls::") && hasConfiguredTLSValue(val) {
				return tlsErr()
			}
		}
	}
	for k, val := range s.block {
		switch {
		case k == "endpoint::tls":
			if val != nil {
				mapping, ok := val.(map[string]any)
				if !ok || hasConfiguredTLSValue(mapping) {
					return tlsErr()
				}
			}
		case strings.HasPrefix(k, "endpoint::tls::"):
			if hasConfiguredTLSValue(val) {
				return tlsErr()
			}
		}
	}
	return nil
}

// hasConfiguredTLSValue reports whether a raw YAML value under endpoint.tls
// specifies any non-zero / non-default TLS setting (without expanding ${...}).
func hasConfiguredTLSValue(v any) bool {
	switch val := v.(type) {
	case nil:
		return false
	case bool:
		return val
	case int:
		return val != 0
	case int64:
		return val != 0
	case uint64:
		return val != 0
	case float64:
		return val != 0
	case string:
		if val == "" {
			return false
		}
		if d, err := time.ParseDuration(val); err == nil && d == 0 {
			return false
		}
		return true
	case []any:
		return len(val) > 0
	case map[string]any:
		for _, child := range val {
			if hasConfiguredTLSValue(child) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// writeEndpointTarget returns the gRPC target the exporter dials for an
// endpoint.url value: without a leading http:// or https://, and without
// trailing slashes unless a resolver scheme remains.
func writeEndpointTarget(raw string) string {
	target := strings.TrimSpace(raw)
	lower := strings.ToLower(target)
	switch {
	case strings.HasPrefix(lower, "https://"):
		target = target[len("https://"):]
	case strings.HasPrefix(lower, "http://"):
		target = target[len("http://"):]
	}
	if !strings.Contains(target, "://") {
		target = strings.TrimRight(target, "/")
	}
	return strings.TrimSpace(target)
}

// keyName names a setting the way the Collector does, for example
// exporters::bigquery/prod::traces::table.
func (s *ExporterSettings) keyName(path ...string) string {
	return "exporters::" + s.id + "::" + strings.Join(path, "::")
}

// raw returns the YAML value at path below the exporter block, or nil when
// the key, or a mapping on the way to it, is absent or null. The Collector
// keeps the default for both.
func (s *ExporterSettings) raw(path ...string) (any, error) {
	var value any = s.block
	for i, key := range path {
		mapping, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s is not a mapping", s.keyName(path[:i]...))
		}
		if value = mapping[key]; value == nil {
			return nil, nil
		}
	}
	return value, nil
}

// str returns the string setting at path, with its ${...} references
// resolved. ok is false when the block does not set it.
func (s *ExporterSettings) str(path ...string) (value string, ok bool, err error) {
	v, err := s.raw(path...)
	if err != nil || v == nil {
		return "", false, err
	}
	text, isString := v.(string)
	if !isString {
		switch v.(type) {
		case bool, int, int64, uint64, float64, time.Time:
			// The Collector does not convert a YAML number, boolean, or
			// timestamp to a string either.
			return "", false, fmt.Errorf("%s is not a string: quote the value", s.keyName(path...))
		}
		return "", false, fmt.Errorf("%s is not a string", s.keyName(path...))
	}
	if value, err = s.expand(text); err != nil {
		return "", false, fmt.Errorf("%s %w", s.keyName(path...), err)
	}
	return value, true, nil
}

// optional is str for a setting whose empty value means "not set".
func (s *ExporterSettings) optional(path ...string) (value string, ok bool, err error) {
	value, ok, err = s.str(path...)
	return value, ok && value != "", err
}

// table returns the table name of a signal or quarantine section. The
// exporter refuses an empty table name, and the validator would read one as
// the default name, so an empty name is an error.
func (s *ExporterSettings) table(section string) (value string, ok bool, err error) {
	value, ok, err = s.str(section, "table")
	if err == nil && ok && value == "" {
		return "", false, fmt.Errorf("%s is empty", s.keyName(section, "table"))
	}
	return value, ok, err
}

// boolean returns the boolean setting at path, which is false when the block
// does not set it. As in the Collector, a value that is one whole ${...}
// reference takes the type of what it expands to.
func (s *ExporterSettings) boolean(path ...string) (bool, error) {
	v, err := s.raw(path...)
	if err != nil || v == nil {
		return false, err
	}
	switch v := v.(type) {
	case bool:
		return v, nil
	case string:
		if !isSingleReference(v) {
			break
		}
		expanded, err := s.expand(v)
		if err != nil {
			return false, fmt.Errorf("%s %w", s.keyName(path...), err)
		}
		var parsed any
		if yaml.Unmarshal([]byte(expanded), &parsed) != nil {
			break
		}
		switch parsed := parsed.(type) {
		case nil:
			return false, nil
		case bool:
			return parsed, nil
		}
	}
	return false, fmt.Errorf("%s is not a boolean", s.keyName(path...))
}

// isUnset reports whether a YAML value leaves a setting at its zero value.
func isUnset(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// expand resolves the ${...} references of a string setting, then turns $$
// into $, matching go.opentelemetry.io/collector/confmap (expand.go and
// resolver.go), which substitutes every occurrence of the matched reference
// with strings.ReplaceAll on each round and unescapes "$$" to "$" after
// expansion completes. Preserving that exact behavior keeps bq-otel-validate
// aligned with what the Collector passes to the exporter. Errors complete the
// sentence "<setting> ...".
func (s *ExporterSettings) expand(text string) (string, error) {
	for range maxExpansionRounds {
		ref := findReference(text)
		if ref == "" {
			return strings.ReplaceAll(text, "$$", "$"), nil
		}
		value, err := s.resolve(ref)
		if err != nil {
			return "", err
		}
		count := strings.Count(text, ref)
		if expandedLenExceedsLimit(len(text), count, len(ref), len(value), maxExpandedBytes) {
			return "", fmt.Errorf("expands to more than %d bytes", maxExpandedBytes)
		}
		text = strings.ReplaceAll(text, ref, value)
	}
	return "", errors.New("has ${...} references that expand without end")
}

// expandedLenExceedsLimit reports whether replacing count occurrences of a
// refLen-byte reference with a valLen-byte value in a textLen-byte string
// would exceed limit, without allocating or overflowing int.
func expandedLenExceedsLimit(textLen, count, refLen, valLen, limit int) bool {
	if count <= 0 || valLen <= refLen {
		return textLen-count*(refLen-valLen) > limit
	}
	if textLen >= limit {
		return true
	}
	return valLen-refLen > (limit-textLen)/count
}

// findReference returns the first ${...} reference in text that the Collector
// would expand, or "". It is the innermost reference that ends at the first
// "}" with a "${" before it, unless an odd number of "$" directly before the
// "${" escapes it.
func findReference(text string) string {
	for {
		end := strings.Index(text, "}")
		if end < 0 {
			return ""
		}
		if start := strings.LastIndex(text[:end+1], "${"); start >= 0 {
			dollars := 0
			for i := start - 1; i >= 0 && text[i] == '$'; i-- {
				dollars++
			}
			if dollars%2 == 0 {
				return text[start : end+1]
			}
		}
		text = text[end+1:]
	}
}

// isSingleReference reports whether text is one complete unescaped ${...}
// reference with no surrounding characters.
func isSingleReference(text string) bool {
	if !strings.HasPrefix(text, "${") || !strings.HasSuffix(text, "}") {
		return false
	}
	depth := 0
	for i := 0; i < len(text); {
		switch text[i] {
		case '$':
			j := i
			for j < len(text) && text[j] == '$' {
				j++
			}
			if j < len(text) && text[j] == '{' {
				if (j-i)%2 == 1 {
					if depth == 0 && i > 0 {
						return false
					}
					depth++
				}
				i = j + 1
				continue
			}
			i = j
		case '}':
			if depth == 0 {
				return false
			}
			depth--
			if depth == 0 {
				return i == len(text)-1
			}
			i++
		default:
			i++
		}
	}
	return false
}

// resolve returns the value of one ${...} reference. Only the env provider
// is resolved, which is also the provider of a reference without a scheme.
// Errors name the provider or the variable, never the rest of the reference.
func (s *ExporterSettings) resolve(ref string) (string, error) {
	uri := ref[len("${") : len(ref)-len("}")]
	if !strings.Contains(uri, ":") {
		uri = "env:" + uri
	}
	parts := providerReferencePattern.FindStringSubmatch(uri)
	if parts == nil || strings.Contains(parts[2], "$") {
		return "", errors.New("has a malformed ${...} reference")
	}
	scheme, opaque := parts[1], parts[2]
	if scheme != "env" {
		if len(scheme) > maxEchoedSchemeBytes {
			return "", errors.New("uses a configuration provider that bq-otel-validate does not resolve")
		}
		return "", fmt.Errorf("uses the ${%s:...} configuration provider, which bq-otel-validate does not resolve", scheme)
	}
	name, fallback, hasFallback := strings.Cut(opaque, ":-")
	if !envVarNamePattern.MatchString(name) {
		return "", errors.New("references an environment variable with an invalid name")
	}
	if value, ok := s.lookupEnv(name); ok {
		return value, nil
	}
	if hasFallback {
		return fallback, nil
	}
	return "", fmt.Errorf("references environment variable %s, which is not set", name)
}
