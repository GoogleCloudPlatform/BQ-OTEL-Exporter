// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package cliauth provides shared enterprise Google Cloud authentication and
// service-endpoint flags (using Go's single-dash -flag convention) for the
// BigQuery OpenTelemetry operator CLIs.
package cliauth // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	htransport "google.golang.org/api/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
)

const (
	defaultStorageReadOnlyScope        = "https://www.googleapis.com/auth/devstorage.read_only"
	cloudPlatformScope                 = "https://www.googleapis.com/auth/cloud-platform"
	maxCredentialsFileBytes            = 1 << 20 // 1 MiB upper bound for credentials JSON files
	impersonationResponseHeaderTimeout = 30 * time.Second
	impersonationClientTimeout         = 60 * time.Second
)

var (
	// projectPattern matches Google Cloud project IDs, including optional
	// domain-scoped prefixes (e.g. "example.com:my-project").
	projectPattern = regexp.MustCompile(`^(?:[a-z0-9.-]+\.[a-z]{2,}:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	// serviceAccountPattern validates target principal emails so path
	// characters, query delimiters, or control characters cannot be injected
	// into IAM Credentials API URLs.
	serviceAccountPattern = regexp.MustCompile(`^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	// universeDomainPattern matches a bare domain hostname without scheme,
	// port, path, or whitespace (e.g. "googleapis.com", "apis-tpclp.goog").
	universeDomainPattern = regexp.MustCompile(`^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$`)

	supportedCredentialTypes = []credentials.CredType{
		credentials.ServiceAccount,
		credentials.AuthorizedUser,
		credentials.ExternalAccount,
		credentials.ExternalAccountAuthorizedUser,
		credentials.ImpersonatedServiceAccount,
		credentials.GDCHServiceAccount,
	}

	impersonationTransportMu   sync.RWMutex
	impersonationTransportHook func(http.RoundTripper) http.RoundTripper
	newImpersonationTransport  = htransport.NewTransport
	credCacheInitMu            sync.Mutex

	errBigQueryWriteEndpointPath = errors.New("invalid -bigquery-endpoint: Storage Write API gRPC endpoint must not include a URL path (expected https://host[:port], host:port, or loopback http://127.0.0.1:port)")
)

// SetImpersonationHTTPTransport installs a module-internal transport wrapper
// around the HTTP client used for IAM Credentials generateAccessToken calls and
// returns a function restoring the previous hook. Hermetic unit tests use it to
// route impersonation exchanges to an in-process httptest.Server.
func SetImpersonationHTTPTransport(hook func(http.RoundTripper) http.RoundTripper) (restore func()) {
	impersonationTransportMu.Lock()
	prev := impersonationTransportHook
	impersonationTransportHook = hook
	impersonationTransportMu.Unlock()
	return func() {
		impersonationTransportMu.Lock()
		impersonationTransportHook = prev
		impersonationTransportMu.Unlock()
	}
}

func hardenImpersonationTransport(base *http.Transport, responseHeaderTimeout time.Duration) {
	if base.TLSClientConfig == nil {
		base.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tlsCfg := base.TLSClientConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		base.TLSClientConfig = tlsCfg
	}
	if base.ResponseHeaderTimeout <= 0 {
		if responseHeaderTimeout <= 0 {
			responseHeaderTimeout = impersonationResponseHeaderTimeout
		}
		base.ResponseHeaderTimeout = responseHeaderTimeout
	}
}

func newImpersonationHTTPClient(ctx context.Context, opts ...option.ClientOption) (*http.Client, func(), error) {
	return newImpersonationHTTPClientWithTimeouts(ctx, impersonationResponseHeaderTimeout, impersonationClientTimeout, opts...)
}

func newImpersonationHTTPClientWithTimeouts(
	ctx context.Context,
	responseHeaderTimeout time.Duration,
	clientTimeout time.Duration,
	opts ...option.ClientOption,
) (*http.Client, func(), error) {
	if responseHeaderTimeout <= 0 {
		responseHeaderTimeout = impersonationResponseHeaderTimeout
	}
	if clientTimeout <= 0 {
		clientTimeout = impersonationClientTimeout
	}
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, nil, errors.New("default HTTP transport is not configurable")
	}
	base := defaultTransport.Clone()
	hardenImpersonationTransport(base, responseHeaderTimeout)
	rt, err := newImpersonationTransport(ctx, base, opts...)
	if err != nil {
		base.CloseIdleConnections()
		return nil, nil, err
	}
	impersonationTransportMu.RLock()
	hook := impersonationTransportHook
	impersonationTransportMu.RUnlock()
	if hook != nil {
		rt = hook(rt)
	}
	return &http.Client{
		Transport: rt,
		// Bounds the full impersonation exchange, including fetching or
		// refreshing the source token for context-aware token providers (such
		// as option.WithAuthCredentials used in production), plus the IAM
		// Credentials response body read. Custom option.WithTokenSource
		// implementations that ignore context cancellation are not bounded by
		// http.Client.Timeout.
		Timeout: clientTimeout,
		// Refuse redirects so source bearer tokens injected by authTransport
		// are never re-sent to a redirect target.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, base.CloseIdleConnections, nil
}

type credFileCache struct {
	mu   sync.Mutex
	path string
	data []byte
}

// Config holds the shared enterprise authentication and service-endpoint flags
// registered across operator CLIs.
type Config struct {
	CredentialsFile           string
	ImpersonateServiceAccount string
	QuotaProject              string
	UniverseDomain            string
	BigQueryEndpoint          string
	StorageEndpoint           string

	credCache *credFileCache
}

// RegisterFlags registers the shared single-dash authentication and endpoint
// flags on fs and returns the bound *Config.
func RegisterFlags(fs *flag.FlagSet) *Config {
	cfg := &Config{credCache: &credFileCache{}}
	cfg.RegisterFlags(fs)
	return cfg
}

// RegisterFlags registers the shared single-dash authentication and endpoint
// flags on fs, binding them to c.
func (c *Config) RegisterFlags(fs *flag.FlagSet) {
	c.ensureCredCache()
	fs.StringVar(&c.CredentialsFile, "credentials-file", "", "Path to a Google credentials JSON file (mutually exclusive with -impersonate-service-account)")
	fs.StringVar(&c.ImpersonateServiceAccount, "impersonate-service-account", "", "Target service account email to impersonate using ambient Application Default Credentials")
	fs.StringVar(&c.QuotaProject, "quota-project", "", "Google Cloud project ID billed for API quota")
	fs.StringVar(&c.UniverseDomain, "universe-domain", "", "Google Cloud universe domain override (defaults to GOOGLE_CLOUD_UNIVERSE_DOMAIN, -credentials-file universe_domain, or googleapis.com; set explicitly or via GOOGLE_CLOUD_UNIVERSE_DOMAIN for non-default ambient ADC)")
	fs.StringVar(&c.BigQueryEndpoint, "bigquery-endpoint", "", "Custom BigQuery API endpoint (https://host[:port][/path] for REST, https://host[:port] or host:port for Storage Write gRPC, or loopback http://127.0.0.1:port; for separate REST and Storage Write PSC hosts in bq-otel-validate, use split -checks runs)")
	fs.StringVar(&c.StorageEndpoint, "storage-endpoint", "", "Custom Cloud Storage API endpoint (https://host[:port][/path] or loopback http://127.0.0.1:port)")
}

// IsZero reports whether no authentication or endpoint flag was set.
func (c *Config) IsZero() bool {
	if c == nil {
		return true
	}
	return c.CredentialsFile == "" &&
		c.ImpersonateServiceAccount == "" &&
		c.QuotaProject == "" &&
		c.UniverseDomain == "" &&
		c.BigQueryEndpoint == "" &&
		c.StorageEndpoint == ""
}

func (c *Config) hasEffectiveSettings() bool {
	return !c.IsZero() || os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN") != ""
}

// Validate checks all configured flags synchronously before any network client
// is opened. A nil receiver is treated identically to a zero Config.
func (c *Config) Validate() error {
	if c == nil {
		c = &Config{}
	}
	_, err := c.resolveAndValidate([]string{cloudPlatformScope})
	return err
}

// ValidateBigQueryWriteEndpoint checks that -bigquery-endpoint, when set, is
// valid for the BigQuery Storage Write API gRPC client (which does not accept
// a URL path). Callers that use BigQueryWriteOptions can run this during flag
// validation so invalid write endpoints exit as usage errors before any
// client or credential setup runs.
func (c *Config) ValidateBigQueryWriteEndpoint() error {
	if c == nil || c.BigQueryEndpoint == "" {
		return nil
	}
	ep, err := parseAndValidateEndpoint("-bigquery-endpoint", c.BigQueryEndpoint)
	if err != nil {
		return err
	}
	if ep.hasPath {
		return errBigQueryWriteEndpointPath
	}
	return nil
}

type parsedEndpoint struct {
	origin       string
	bqRESTURL    string
	storageURL   string
	grpcTarget   string
	hasPath      bool
	loopbackHTTP bool
}

type universeSource int

const (
	universeSourceNone universeSource = iota
	universeSourceFlag
	universeSourceEnv
)

type resolvedConfig struct {
	configuredUniverse   string
	universeSrc          universeSource
	effectiveUniverse    string
	nestedSourceUniverse string
	credData             []byte
	bqEP                 *parsedEndpoint
	storageEP            *parsedEndpoint
}

func defaultUniverse(u string) string {
	if u != "" {
		return strings.ToLower(u)
	}
	return "googleapis.com"
}

func isNonDefaultUniverse(u string) bool {
	return u != "" && !strings.EqualFold(u, "googleapis.com")
}

func (c *Config) ensureCredCache() *credFileCache {
	credCacheInitMu.Lock()
	cache := c.credCache
	if cache == nil {
		cache = &credFileCache{}
		c.credCache = cache
	}
	credCacheInitMu.Unlock()
	return cache
}

func (c *Config) readCredentialsFileOnce(path string) ([]byte, error) {
	cache := c.ensureCredCache()
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.data != nil && cache.path == path {
		return slices.Clone(cache.data), nil
	}
	data, err := readBoundedCredentialsFile(path)
	if err != nil {
		return nil, err
	}
	cache.path = path
	cache.data = slices.Clone(data)
	return data, nil
}

func (c *Config) resolveAndValidate(scopes []string) (*resolvedConfig, error) {
	if c == nil {
		c = &Config{}
	}
	var (
		res  resolvedConfig
		errs []error
	)

	credFile := strings.TrimSpace(c.CredentialsFile)
	if c.CredentialsFile != "" && (credFile == "" || strings.ContainsRune(c.CredentialsFile, 0)) {
		errs = append(errs, errors.New("invalid -credentials-file: path must not be blank or contain NUL bytes"))
	}

	impersonateSA := strings.TrimSpace(c.ImpersonateServiceAccount)
	if c.ImpersonateServiceAccount != "" && impersonateSA == "" {
		errs = append(errs, errors.New("invalid -impersonate-service-account: value must not be blank"))
	} else if impersonateSA != "" && !serviceAccountPattern.MatchString(impersonateSA) {
		errs = append(errs, fmt.Errorf("invalid -impersonate-service-account %q: expected a valid service account email", c.ImpersonateServiceAccount))
	}

	if credFile != "" && impersonateSA != "" {
		errs = append(errs, errors.New("-credentials-file and -impersonate-service-account are mutually exclusive"))
	}

	quotaProj := strings.TrimSpace(c.QuotaProject)
	if c.QuotaProject != "" && quotaProj == "" {
		errs = append(errs, errors.New("invalid -quota-project: value must not be blank"))
	} else if quotaProj != "" && !projectPattern.MatchString(quotaProj) {
		errs = append(errs, fmt.Errorf("invalid -quota-project %q: must be a valid Google Cloud project ID", c.QuotaProject))
	}

	// Precedence: -universe-domain flag > GOOGLE_CLOUD_UNIVERSE_DOMAIN env var >
	// credential file universe_domain > "googleapis.com".
	rawFlagUniverse := strings.TrimSpace(c.UniverseDomain)
	switch {
	case c.UniverseDomain != "" && rawFlagUniverse == "":
		errs = append(errs, errors.New("invalid -universe-domain: value must not be blank"))
	case rawFlagUniverse != "":
		if !universeDomainPattern.MatchString(rawFlagUniverse) {
			errs = append(errs, fmt.Errorf("invalid -universe-domain %q: expected a bare domain name such as googleapis.com", c.UniverseDomain))
		} else {
			res.configuredUniverse = rawFlagUniverse
			res.universeSrc = universeSourceFlag
			res.effectiveUniverse = strings.ToLower(rawFlagUniverse)
		}
	default:
		if envVal := os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN"); envVal != "" {
			rawEnvUniverse := strings.TrimSpace(envVal)
			switch {
			case rawEnvUniverse == "":
				errs = append(errs, errors.New("invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN: value must not be blank"))
			case !universeDomainPattern.MatchString(rawEnvUniverse):
				errs = append(errs, fmt.Errorf("invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN %q: expected a bare domain name such as googleapis.com", envVal))
			default:
				res.configuredUniverse = rawEnvUniverse
				res.universeSrc = universeSourceEnv
				res.effectiveUniverse = strings.ToLower(rawEnvUniverse)
			}
		}
	}

	if c.BigQueryEndpoint != "" {
		ep, epErr := parseAndValidateEndpoint("-bigquery-endpoint", c.BigQueryEndpoint)
		if epErr != nil {
			errs = append(errs, epErr)
		} else {
			res.bqEP = &ep
		}
	}
	if c.StorageEndpoint != "" {
		ep, epErr := parseAndValidateEndpoint("-storage-endpoint", c.StorageEndpoint)
		if epErr != nil {
			errs = append(errs, epErr)
		} else {
			res.storageEP = &ep
		}
	}

	if credFile != "" && !strings.ContainsRune(c.CredentialsFile, 0) {
		valAudience := "https://bigquery." + defaultUniverse(res.effectiveUniverse)
		switch {
		case res.bqEP != nil:
			valAudience = res.bqEP.origin
		case res.storageEP != nil:
			valAudience = res.storageEP.origin
		}
		data, fileUniverse, nestedSourceUniverse, credErr := c.readAndValidateCredentialsFile(
			credFile, scopes, res.configuredUniverse, res.universeSrc, valAudience,
		)
		if credErr != nil {
			errs = append(errs, credErr)
		} else {
			res.credData = data
			res.nestedSourceUniverse = nestedSourceUniverse
			if fileUniverse != "" {
				res.effectiveUniverse = fileUniverse
			}
		}
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return &res, nil
}

const credentialsFlagReadErrPrefix = "reading -credentials-file"

func readBoundedCredentialsReader(path string, r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, googlehttp.WrapCredentialsReadError(credentialsFlagReadErrPrefix, path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s %q: content exceeds maximum size of %d bytes",
			credentialsFlagReadErrPrefix, path, maxBytes)
	}
	return data, nil
}

func readBoundedCredentialsFile(path string) ([]byte, error) {
	return readBoundedCredentialsFileWithOpen(path, os.Open)
}

func readBoundedCredentialsFileWithOpen(path string, openFn func(string) (*os.File, error)) ([]byte, error) {
	f, err := openFn(path)
	if err != nil {
		return nil, googlehttp.WrapCredentialsReadError(credentialsFlagReadErrPrefix, path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, googlehttp.WrapCredentialsReadError(credentialsFlagReadErrPrefix, path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s %q: path is a directory", credentialsFlagReadErrPrefix, path)
	}
	if info.Size() > maxCredentialsFileBytes {
		return nil, fmt.Errorf("%s %q: file size %d exceeds maximum size of %d bytes",
			credentialsFlagReadErrPrefix, path, info.Size(), maxCredentialsFileBytes)
	}
	return readBoundedCredentialsReader(path, f, maxCredentialsFileBytes)
}

func extractNestedSourceUniverse(raw json.RawMessage, path string, depth int) (string, error) {
	if len(raw) == 0 || string(raw) == "null" || depth > 8 {
		return "", nil
	}
	var nested struct {
		Type              string          `json:"type"`
		UniverseDomain    string          `json:"universe_domain"`
		SourceCredentials json.RawMessage `json:"source_credentials"`
	}
	if err := json.Unmarshal(raw, &nested); err != nil {
		return "", nil
	}
	trimmed := strings.TrimSpace(nested.UniverseDomain)
	if nested.UniverseDomain != "" && (trimmed == "" || !universeDomainPattern.MatchString(trimmed)) {
		return "", fmt.Errorf("-credentials-file %q contains invalid source_credentials universe_domain %q", path, nested.UniverseDomain)
	}
	if credentials.CredType(nested.Type) == credentials.ImpersonatedServiceAccount {
		deeper, err := extractNestedSourceUniverse(nested.SourceCredentials, path, depth+1)
		if err != nil {
			return "", err
		}
		if trimmed != "" && deeper != "" && !strings.EqualFold(trimmed, deeper) {
			return "", fmt.Errorf("-credentials-file %q source_credentials universe_domain %q conflicts with nested universe_domain %q",
				path, trimmed, deeper)
		}
		if trimmed == "" {
			return deeper, nil
		}
	}
	return trimmed, nil
}

func universeConflictError(configuredUniverse string, src universeSource, credUniverse, credPath string) error {
	switch src {
	case universeSourceFlag:
		if credPath != "" {
			return fmt.Errorf("-universe-domain %q conflicts with universe_domain %q in -credentials-file %q",
				configuredUniverse, credUniverse, credPath)
		}
		return fmt.Errorf("-universe-domain %q conflicts with credentials universe_domain %q",
			configuredUniverse, credUniverse)
	case universeSourceEnv:
		if credPath != "" {
			return fmt.Errorf("GOOGLE_CLOUD_UNIVERSE_DOMAIN %q conflicts with universe_domain %q in -credentials-file %q",
				configuredUniverse, credUniverse, credPath)
		}
		return fmt.Errorf("GOOGLE_CLOUD_UNIVERSE_DOMAIN %q conflicts with credentials universe_domain %q",
			configuredUniverse, credUniverse)
	default:
		if credPath != "" {
			return fmt.Errorf("configured universe_domain %q conflicts with universe_domain %q in -credentials-file %q",
				configuredUniverse, credUniverse, credPath)
		}
		return fmt.Errorf("configured universe_domain %q conflicts with credentials universe_domain %q (set -universe-domain or GOOGLE_CLOUD_UNIVERSE_DOMAIN to match)",
			configuredUniverse, credUniverse)
	}
}

func (c *Config) readAndValidateCredentialsFile(
	path string,
	scopes []string,
	configuredUniverse string,
	universeSrc universeSource,
	stsAudience string,
) (data []byte, fileUniverse string, nestedSourceUniverse string, err error) {
	data, err = c.readCredentialsFileOnce(path)
	if err != nil {
		return nil, "", "", err
	}
	var header struct {
		Type              string          `json:"type"`
		UniverseDomain    string          `json:"universe_domain"`
		SourceCredentials json.RawMessage `json:"source_credentials"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return nil, "", "", fmt.Errorf("parsing -credentials-file %q: %w", path, err)
	}
	if header.Type == "" {
		return nil, "", "", fmt.Errorf("-credentials-file %q is missing required \"type\" field", path)
	}
	credType := credentials.CredType(header.Type)
	if !slices.Contains(supportedCredentialTypes, credType) {
		return nil, "", "", fmt.Errorf("-credentials-file %q has unsupported type %q; supported types: %v",
			path, header.Type, supportedCredentialTypes)
	}
	topUniverse := strings.TrimSpace(header.UniverseDomain)
	if header.UniverseDomain != "" && (topUniverse == "" || !universeDomainPattern.MatchString(topUniverse)) {
		return nil, "", "", fmt.Errorf("-credentials-file %q contains invalid universe_domain %q", path, header.UniverseDomain)
	}

	fileUniverse = topUniverse
	if credType == credentials.ImpersonatedServiceAccount {
		sourceUniverse, srcErr := extractNestedSourceUniverse(header.SourceCredentials, path, 0)
		if srcErr != nil {
			return nil, "", "", srcErr
		}
		if topUniverse != "" && sourceUniverse != "" && !strings.EqualFold(topUniverse, sourceUniverse) {
			return nil, "", "", fmt.Errorf("-credentials-file %q universe_domain %q conflicts with source_credentials universe_domain %q",
				path, topUniverse, sourceUniverse)
		}
		if fileUniverse == "" && sourceUniverse != "" {
			fileUniverse = sourceUniverse
			nestedSourceUniverse = sourceUniverse
		}
	}

	if configuredUniverse != "" && fileUniverse != "" && !strings.EqualFold(configuredUniverse, fileUniverse) {
		return nil, "", "", universeConflictError(configuredUniverse, universeSrc, fileUniverse, path)
	}
	if len(scopes) == 0 {
		scopes = []string{cloudPlatformScope}
	}
	// Leave DetectOptions.UniverseDomain empty so cloud.google.com/go/auth
	// resolves the credential's own universe_domain instead of echoing back the
	// caller's flag or environment override.
	creds, err := credentials.NewCredentialsFromJSON(credType, data, &credentials.DetectOptions{
		Scopes:           scopes,
		STSAudience:      stsAudience,
		UseSelfSignedJWT: true,
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("validating -credentials-file %q: %w", path, err)
	}
	credUniverse, err := creds.UniverseDomain(context.Background())
	if err != nil {
		return nil, "", "", fmt.Errorf("validating -credentials-file %q universe_domain: %w", path, err)
	}
	if nestedSourceUniverse != "" {
		credUniverse = nestedSourceUniverse
	}
	if configuredUniverse != "" && !strings.EqualFold(configuredUniverse, credUniverse) {
		return nil, "", "", universeConflictError(configuredUniverse, universeSrc, credUniverse, path)
	}
	if fileUniverse != "" && !strings.EqualFold(fileUniverse, credUniverse) {
		return nil, "", "", fmt.Errorf("-credentials-file %q universe_domain %q conflicts with resolved universe_domain %q",
			path, fileUniverse, credUniverse)
	}
	if fileUniverse == "" && configuredUniverse != "" {
		// Preserve the credential's resolved casing (e.g. "googleapis.com") when
		// the flag or environment matched case-insensitively.
		fileUniverse = credUniverse
	}
	return data, fileUniverse, nestedSourceUniverse, nil
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func parseAndValidateEndpoint(flagName, raw string) (parsedEndpoint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasASCIIControl(raw) || strings.ContainsRune(trimmed, ' ') {
		return parsedEndpoint{}, fmt.Errorf("invalid %s: endpoint must not be blank or contain whitespace or control characters", flagName)
	}
	if strings.ContainsRune(trimmed, '\\') {
		return parsedEndpoint{}, fmt.Errorf("invalid %s: backslash is not permitted in endpoint URL", flagName)
	}

	candidate := trimmed
	if !strings.Contains(trimmed, "://") {
		// Bare host:port defaults to TLS (https:// for REST and TLS for gRPC).
		if strings.ContainsRune(trimmed, '@') {
			return parsedEndpoint{}, fmt.Errorf("invalid %s: userinfo is not permitted in endpoint URL", flagName)
		}
		if strings.ContainsAny(trimmed, "/?#") {
			return parsedEndpoint{}, fmt.Errorf("invalid %s: bare host:port endpoint must include https:// when specifying a path or query", flagName)
		}
		host, portStr, err := net.SplitHostPort(trimmed)
		if err != nil || strings.TrimSpace(host) == "" || portStr == "" {
			return parsedEndpoint{}, fmt.Errorf("invalid %s: expected https://host[:port][/path], loopback http://127.0.0.1:port, or host:port", flagName)
		}
		candidate = "https://" + trimmed
	}

	u, err := url.Parse(candidate)
	if err != nil {
		// Omit raw input and *url.Error (which embeds the raw URL and invalid
		// port/escape tokens) so credentials or tokens in malformed endpoint
		// flags are never echoed to stderr or logs.
		return parsedEndpoint{}, fmt.Errorf("invalid %s: malformed endpoint URL (expected https://host[:port][/path], loopback http://127.0.0.1:port, or host:port)", flagName)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return parsedEndpoint{}, fmt.Errorf("invalid %s: scheme must be https:// (or http:// for loopback)", flagName)
	}
	if u.User != nil || strings.ContainsRune(trimmed, '@') {
		return parsedEndpoint{}, fmt.Errorf("invalid %s: userinfo is not permitted in endpoint URL", flagName)
	}
	if u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(trimmed, "?#") {
		return parsedEndpoint{}, fmt.Errorf("invalid %s: query parameters and fragments are not permitted in endpoint URL", flagName)
	}
	hostname := u.Hostname()
	if hostname == "" {
		return parsedEndpoint{}, fmt.Errorf("invalid %s: missing host", flagName)
	}
	if portStr := u.Port(); portStr != "" {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return parsedEndpoint{}, fmt.Errorf("invalid %s: port must be between 1 and 65535", flagName)
		}
	}
	if u.Port() == "" && strings.HasSuffix(u.Host, ":") {
		return parsedEndpoint{}, fmt.Errorf("invalid %s: empty port after colon", flagName)
	}
	loopbackHTTP := false
	if scheme == "http" {
		if !isLoopbackHost(hostname) {
			return parsedEndpoint{}, fmt.Errorf("invalid %s: plain http:// is only allowed for loopback endpoints", flagName)
		}
		loopbackHTTP = true
	}
	grpcTarget := u.Host
	if u.Port() == "" {
		defaultPort := "443"
		if scheme == "http" {
			defaultPort = "80"
		}
		grpcTarget = net.JoinHostPort(hostname, defaultPort)
	}

	bqU := *u
	bqU.Scheme = scheme
	switch {
	case bqU.Path == "" || bqU.Path == "/":
		bqU.Path = "/bigquery/v2/"
	case !strings.HasSuffix(bqU.Path, "/"):
		bqU.Path += "/"
	}
	bqU.RawPath = ""

	stU := *u
	stU.Scheme = scheme
	stPath := strings.TrimRight(stU.Path, "/")
	stPath = strings.TrimSuffix(stPath, "/storage/v1")
	stU.Path = stPath
	stU.RawPath = ""

	hasPath := (u.Path != "" && u.Path != "/") || u.RawPath != ""

	return parsedEndpoint{
		origin:       scheme + "://" + u.Host,
		bqRESTURL:    bqU.String(),
		storageURL:   strings.TrimRight(stU.String(), "/"),
		grpcTarget:   grpcTarget,
		hasPath:      hasPath,
		loopbackHTTP: loopbackHTTP,
	}, nil
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func sliceHasAuthOption(opts []option.ClientOption) bool {
	for _, opt := range opts {
		typ := reflect.TypeOf(opt)
		for typ != nil && typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		if typ != nil {
			switch typ.Name() {
			case "withoutAuthentication", "withAuthCredentials", "withTokenSource",
				"withCredFile", "withAuthCredentialsFile", "withCredentialsJSON",
				"withAuthCredentialsJSON", "withCredentials", "withCreds", "withAPIKey":
				return true
			}
		}
	}
	return false
}

func wrapCredentialUniverse(creds *auth.Credentials, universe string) *auth.Credentials {
	return auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider: auth.NewCachedTokenProvider(creds, &auth.CachedTokenProviderOptions{
			DisableAsyncRefresh: true,
		}),
		JSON:                   creds.JSON(),
		ProjectIDProvider:      auth.CredentialsPropertyFunc(creds.ProjectID),
		QuotaProjectIDProvider: auth.CredentialsPropertyFunc(creds.QuotaProjectID),
		UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
			return universe, nil
		}),
	})
}

func validateLoadedUniverse(ctx context.Context, creds *auth.Credentials, res *resolvedConfig) (string, error) {
	credUniverse, err := creds.UniverseDomain(ctx)
	if err != nil {
		return "", fmt.Errorf("resolving credentials universe_domain: %w", err)
	}
	expected := defaultUniverse(res.effectiveUniverse)
	if !strings.EqualFold(expected, credUniverse) {
		configured := expected
		if res.configuredUniverse != "" {
			configured = res.configuredUniverse
		}
		return "", universeConflictError(configured, res.universeSrc, credUniverse, "")
	}
	// Preserve exact credential casing whenever a universe is configured so
	// case-sensitive ValidateUniverseDomain checks succeed.
	if res.effectiveUniverse != "" {
		return credUniverse, nil
	}
	return "", nil
}

func (c *Config) buildAuthOptions(
	ctx context.Context,
	scopes []string,
	stsAudience string,
	res *resolvedConfig,
	extraHasAuth bool,
) ([]option.ClientOption, string, func(), error) {
	if c == nil {
		c = &Config{}
	}
	var (
		opts     []option.ClientOption
		cleanups []func()
	)
	runCleanup := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	resolvedUniverse := res.effectiveUniverse
	impersonateSA := strings.TrimSpace(c.ImpersonateServiceAccount)
	explicitAuth := len(res.credData) > 0 || impersonateSA != ""

	switch {
	case impersonateSA != "":
		// Leave DetectOptions.UniverseDomain empty so ambient ADC reports its
		// own universe_domain instead of echoing the caller's override.
		sourceCreds, closeSource, err := googlehttp.Credentials(credentials.DetectOptions{
			Scopes:           []string{cloudPlatformScope},
			UseSelfSignedJWT: true,
		}, nil)
		if err != nil {
			return nil, "", nil, fmt.Errorf("loading source credentials for impersonation: %w", err)
		}
		cleanups = append(cleanups, closeSource)

		resolvedUniverse, err = validateLoadedUniverse(ctx, sourceCreds, res)
		if err != nil {
			runCleanup()
			return nil, "", nil, err
		}

		sourceOpts := []option.ClientOption{option.WithAuthCredentials(sourceCreds)}
		if resolvedUniverse != "" {
			sourceOpts = append(sourceOpts, option.WithUniverseDomain(resolvedUniverse))
		}
		iamClient, closeIAMTransport, err := newImpersonationHTTPClient(ctx, sourceOpts...)
		if err != nil {
			runCleanup()
			return nil, "", nil, fmt.Errorf("creating IAM Credentials HTTP client: %w", err)
		}
		cleanups = append(cleanups, closeIAMTransport)

		lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
		cleanups = append(cleanups, cancelLifetime)

		impCreds := googlehttp.ImpersonatedCredentials(lifetimeCtx, sourceCreds, iamClient, impersonateSA, nil, scopes)
		opts = append(opts, option.WithAuthCredentials(impCreds), option.WithScopes(scopes...))

	case explicitAuth || !extraHasAuth:
		// Leave DetectOptions.UniverseDomain empty so service_account,
		// external_account, impersonated_service_account, and ambient ADC keep
		// their declared universe_domain for fail-closed validation.
		creds, closeCreds, err := googlehttp.Credentials(credentials.DetectOptions{
			Scopes:           scopes,
			STSAudience:      stsAudience,
			UseSelfSignedJWT: true,
		}, res.credData)
		if err != nil {
			return nil, "", nil, fmt.Errorf("loading credentials: %w", err)
		}
		cleanups = append(cleanups, closeCreds)

		if res.nestedSourceUniverse != "" {
			creds = wrapCredentialUniverse(creds, res.nestedSourceUniverse)
		}
		resolvedUniverse, err = validateLoadedUniverse(ctx, creds, res)
		if err != nil {
			runCleanup()
			return nil, "", nil, err
		}
		opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))
	}

	if qp := strings.TrimSpace(c.QuotaProject); qp != "" {
		opts = append(opts, option.WithQuotaProject(qp))
	}
	if resolvedUniverse != "" {
		opts = append(opts, option.WithUniverseDomain(resolvedUniverse))
	}
	return opts, resolvedUniverse, runCleanup, nil
}

// BigQueryRESTOptions returns client options (and an owned-transport cleanup
// callback) for BigQuery REST v2 clients, followed by any caller/test
// extraOpts. When c.IsZero() is true and GOOGLE_CLOUD_UNIVERSE_DOMAIN is unset,
// it returns extraOpts unchanged.
func (c *Config) BigQueryRESTOptions(ctx context.Context, extraOpts ...option.ClientOption) ([]option.ClientOption, func(), error) {
	if !c.hasEffectiveSettings() {
		if len(extraOpts) == 0 {
			return nil, func() {}, nil
		}
		return slices.Clone(extraOpts), func() {}, nil
	}
	scopes := []string{bigqueryapi.BigqueryScope}
	res, err := c.resolveAndValidate(scopes)
	if err != nil {
		return nil, nil, err
	}
	stsAudience := "https://bigquery." + defaultUniverse(res.effectiveUniverse)
	if res.bqEP != nil {
		stsAudience = res.bqEP.origin
	}
	opts, resolvedUniverse, cleanup, err := c.buildAuthOptions(ctx, scopes, stsAudience, res, sliceHasAuthOption(extraOpts))
	if err != nil {
		return nil, nil, err
	}
	switch {
	case res.bqEP != nil:
		opts = append(opts, option.WithEndpoint(res.bqEP.bqRESTURL))
	case isNonDefaultUniverse(resolvedUniverse):
		opts = append(opts, option.WithEndpoint("https://bigquery."+strings.ToLower(resolvedUniverse)+"/bigquery/v2/"))
	}
	opts = append(opts, extraOpts...)
	return opts, cleanup, nil
}

// BigQueryWriteOptions returns client options (and an owned-transport cleanup
// callback) for BigQuery Storage Write API gRPC clients, followed by any
// caller/test extraOpts. When c.IsZero() is true and
// GOOGLE_CLOUD_UNIVERSE_DOMAIN is unset, it returns extraOpts unchanged
// (preserving nil when extraOpts is empty).
func (c *Config) BigQueryWriteOptions(ctx context.Context, extraOpts ...option.ClientOption) ([]option.ClientOption, func(), error) {
	if !c.hasEffectiveSettings() {
		if len(extraOpts) == 0 {
			return nil, func() {}, nil
		}
		return slices.Clone(extraOpts), func() {}, nil
	}
	scopes := []string{bigqueryapi.BigqueryInsertdataScope}
	res, err := c.resolveAndValidate(scopes)
	if err != nil {
		return nil, nil, err
	}
	if res.bqEP != nil && res.bqEP.hasPath {
		return nil, nil, errBigQueryWriteEndpointPath
	}
	stsAudience := "https://bigquerystorage." + defaultUniverse(res.effectiveUniverse)
	if res.bqEP != nil {
		stsAudience = res.bqEP.origin
	}
	opts, resolvedUniverse, cleanup, err := c.buildAuthOptions(ctx, scopes, stsAudience, res, sliceHasAuthOption(extraOpts))
	if err != nil {
		return nil, nil, err
	}
	switch {
	case res.bqEP != nil:
		opts = append(opts, option.WithEndpoint(res.bqEP.grpcTarget))
		if res.bqEP.loopbackHTTP {
			opts = append(opts, option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())))
		}
	case isNonDefaultUniverse(resolvedUniverse):
		opts = append(opts, option.WithEndpoint("bigquerystorage."+strings.ToLower(resolvedUniverse)+":443"))
	}
	opts = append(opts, extraOpts...)
	return opts, cleanup, nil
}

// StorageOptions returns client options (and an owned-transport cleanup
// callback) for Google Cloud Storage JSON API HTTP clients, followed by any
// caller/test extraOpts. When scopes is empty, it defaults to
// devstorage.read_only. When c.IsZero() is true and
// GOOGLE_CLOUD_UNIVERSE_DOMAIN is unset, it returns extraOpts unchanged.
func (c *Config) StorageOptions(ctx context.Context, scopes []string, extraOpts ...option.ClientOption) ([]option.ClientOption, func(), error) {
	if len(scopes) == 0 {
		scopes = []string{defaultStorageReadOnlyScope}
	}
	if !c.hasEffectiveSettings() {
		if len(extraOpts) == 0 {
			return nil, func() {}, nil
		}
		return slices.Clone(extraOpts), func() {}, nil
	}
	res, err := c.resolveAndValidate(scopes)
	if err != nil {
		return nil, nil, err
	}
	stsAudience := "https://storage." + defaultUniverse(res.effectiveUniverse)
	if res.storageEP != nil {
		stsAudience = res.storageEP.origin
	}
	opts, resolvedUniverse, cleanup, err := c.buildAuthOptions(ctx, scopes, stsAudience, res, sliceHasAuthOption(extraOpts))
	if err != nil {
		return nil, nil, err
	}
	switch {
	case res.storageEP != nil:
		opts = append(opts, option.WithEndpoint(res.storageEP.storageURL))
	case isNonDefaultUniverse(resolvedUniverse):
		opts = append(opts, option.WithEndpoint("https://storage."+strings.ToLower(resolvedUniverse)))
	}
	opts = append(opts, extraOpts...)
	return opts, cleanup, nil
}
