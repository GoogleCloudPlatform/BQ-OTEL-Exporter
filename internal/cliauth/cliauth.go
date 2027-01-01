// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package cliauth provides shared enterprise Google Cloud authentication and
// service-endpoint flags (using Go's single-dash -flag convention) for the
// BigQuery OpenTelemetry operator CLIs.
package cliauth // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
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
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	htransport "google.golang.org/api/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
)

const (
	defaultStorageReadOnlyScope        = "https://www.googleapis.com/auth/devstorage.read_only"
	cloudPlatformScope                 = "https://www.googleapis.com/auth/cloud-platform"
	maxCredentialsFileBytes            = 1 << 20 // 1 MiB upper bound for credentials JSON and GDCH CA files
	maxNestedCredentialDepth           = 8
	maxProxyConnectResponseBytes       = 64 << 10 // 64 KiB upper bound for HTTP CONNECT response headers
	impersonationResponseHeaderTimeout = 30 * time.Second
	impersonationClientTimeout         = 60 * time.Second
	maxTransientUniverseLoadFailures   = 3
	// outerCacheBypassEarlyExpiry forces the outer auth.CachedTokenProvider on
	// lazyValidatedAmbientCredentials to always delegate to
	// lazyAmbientTokenProvider.Token while preserving the concrete
	// *auth.cachedTokenProvider type with DisableAsyncRefresh=true so
	// httptransport does not re-wrap it with detached async refreshes.
	// lazyAmbientTokenProvider.Token clamps zero or far-future expiries on a
	// shallow clone below now+outerCacheBypassEarlyExpiry so the outer cache
	// never serves a stale token after cleanup(), while actual token caching
	// still happens inside the loaded underlying credentials' synchronous cache.
	outerCacheBypassEarlyExpiry = 100 * 365 * 24 * time.Hour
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
	errAmbientCredentialsClosed  = fmt.Errorf("ambient credentials have been closed: %w", context.Canceled)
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

type credChainInfo struct {
	credType             credentials.CredType
	fileUniverse         string
	nestedSourceUniverse string
	gdchRoots            map[string]*x509.CertPool
}

type resolvedConfig struct {
	configuredUniverse   string
	universeSrc          universeSource
	effectiveUniverse    string
	nestedSourceUniverse string
	credType             credentials.CredType
	credData             []byte
	gdchRoots            map[string]*x509.CertPool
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
		data, info, credErr := c.readAndValidateCredentialsFile(
			credFile, scopes, res.configuredUniverse, res.universeSrc, valAudience,
		)
		if credErr != nil {
			errs = append(errs, credErr)
		} else {
			res.credData = data
			res.credType = info.credType
			res.nestedSourceUniverse = info.nestedSourceUniverse
			res.gdchRoots = info.gdchRoots
			if info.fileUniverse != "" {
				res.effectiveUniverse = info.fileUniverse
			}
		}
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return &res, nil
}

const credentialsFlagReadErrPrefix = "reading -credentials-file"

type inheritedFDKind uint8

const (
	inheritedFDNone inheritedFDKind = iota
	inheritedFDPipe
	inheritedFDRegular
)

type inheritedFDIdentity struct {
	dev  uint64
	ino  uint64
	size int64
	kind inheritedFDKind
}

func (id inheritedFDIdentity) sameTarget(other inheritedFDIdentity) bool {
	return id.kind != inheritedFDNone &&
		id.kind == other.kind &&
		id.dev == other.dev &&
		id.ino == other.ino
}

// statCredentialsPath wraps os.Stat so Unix tests can simulate BSD/Darwin
// devfs stat device-ID divergence on inherited /dev/stdin and /dev/fd/<n> paths.
var statCredentialsPath = os.Stat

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
	info, err := statCredentialsPath(path)
	if err != nil {
		return nil, googlehttp.WrapCredentialsReadError(credentialsFlagReadErrPrefix, path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s %q: path is a directory", credentialsFlagReadErrPrefix, path)
	}
	if fdID, ok := inspectInheritedCredentialsFD(path); ok {
		if fdID.kind == inheritedFDRegular && fdID.size > maxCredentialsFileBytes {
			return nil, fmt.Errorf("%s %q: file size %d exceeds maximum size of %d bytes",
				credentialsFlagReadErrPrefix, path, fdID.size, maxCredentialsFileBytes)
		}
		var (
			f       *os.File
			openErr error
		)
		if fdID.kind == inheritedFDRegular {
			f, openErr = openRegularFile(path)
		} else {
			f, openErr = os.Open(path)
		}
		if openErr != nil {
			return nil, googlehttp.WrapCredentialsReadError(credentialsFlagReadErrPrefix, path, openErr)
		}
		defer func() { _ = f.Close() }()

		openedID, ok := statInheritedCredentialsFile(f)
		if !ok || !openedID.sameTarget(fdID) {
			return nil, fmt.Errorf("%s %q: file changed while opening", credentialsFlagReadErrPrefix, path)
		}
		if openedID.kind == inheritedFDRegular && openedID.size > maxCredentialsFileBytes {
			return nil, fmt.Errorf("%s %q: file size %d exceeds maximum size of %d bytes",
				credentialsFlagReadErrPrefix, path, openedID.size, maxCredentialsFileBytes)
		}
		if openedID.kind == inheritedFDRegular {
			// On macOS, BSD, and Solaris, opening /dev/fd/<n> or /dev/stdin
			// duplicates the descriptor and shares its open file offset. Read
			// positionally from byte 0 via pread(2) so non-zero offsets and
			// repeated reads do not hit EOF or advance the caller's cursor.
			return readBoundedCredentialsReader(
				path,
				io.NewSectionReader(f, 0, maxCredentialsFileBytes+2),
				maxCredentialsFileBytes,
			)
		}
		return readBoundedCredentialsReader(path, f, maxCredentialsFileBytes)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %q: path is not a regular file", credentialsFlagReadErrPrefix, path)
	}
	if info.Size() > maxCredentialsFileBytes {
		return nil, fmt.Errorf("%s %q: file size %d exceeds maximum size of %d bytes",
			credentialsFlagReadErrPrefix, path, info.Size(), maxCredentialsFileBytes)
	}
	// Prime info's file identity before opening so platforms that resolve
	// os.SameFile lazily by path capture the pre-open file identity.
	if !os.SameFile(info, info) {
		return nil, fmt.Errorf("%s %q: file changed while opening", credentialsFlagReadErrPrefix, path)
	}
	f, err := openRegularFile(path)
	if err != nil {
		return nil, googlehttp.WrapCredentialsReadError(credentialsFlagReadErrPrefix, path, err)
	}
	defer func() { _ = f.Close() }()

	fInfo, err := f.Stat()
	if err != nil {
		return nil, googlehttp.WrapCredentialsReadError(credentialsFlagReadErrPrefix, path, err)
	}
	if fInfo.IsDir() {
		return nil, fmt.Errorf("%s %q: path is a directory", credentialsFlagReadErrPrefix, path)
	}
	if !fInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %q: path is not a regular file", credentialsFlagReadErrPrefix, path)
	}
	if !os.SameFile(info, fInfo) {
		return nil, fmt.Errorf("%s %q: file changed while opening", credentialsFlagReadErrPrefix, path)
	}
	if fInfo.Size() > maxCredentialsFileBytes {
		return nil, fmt.Errorf("%s %q: file size %d exceeds maximum size of %d bytes",
			credentialsFlagReadErrPrefix, path, fInfo.Size(), maxCredentialsFileBytes)
	}
	return readBoundedCredentialsReader(path, f, maxCredentialsFileBytes)
}

func gdchHostPortKey(host, port string) string {
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(strings.Trim(host, "[]")), port)
}

func hasAuthorityUserinfo(raw string) bool {
	_, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return strings.ContainsRune(raw, '@')
	}
	authority := rest
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		authority = rest[:idx]
	}
	return strings.ContainsRune(authority, '@')
}

func validateStrictHTTPSURL(fieldName, raw string, allowAtInPath bool) (*url.URL, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || hasASCIIControl(raw) || strings.ContainsAny(raw, " \t") {
		return nil, fmt.Errorf("invalid %s: URL must not be empty or contain whitespace or control characters", fieldName)
	}
	if strings.ContainsRune(raw, '\\') {
		return nil, fmt.Errorf("invalid %s: backslash is not permitted in URL", fieldName)
	}
	if (!allowAtInPath && strings.ContainsRune(raw, '@')) || (allowAtInPath && hasAuthorityUserinfo(raw)) {
		return nil, fmt.Errorf("invalid %s: userinfo is not permitted in URL", fieldName)
	}
	if strings.ContainsAny(raw, "?#") {
		return nil, fmt.Errorf("invalid %s: query parameters and fragments are not permitted in URL", fieldName)
	}
	u, err := url.Parse(raw)
	if err != nil {
		// Omit raw input and *url.Error so credentials or tokens in malformed
		// URLs are never echoed to stderr or logs.
		return nil, fmt.Errorf("invalid %s: malformed https URL", fieldName)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("invalid %s: scheme must be https://", fieldName)
	}
	if u.User != nil {
		return nil, fmt.Errorf("invalid %s: userinfo is not permitted in URL", fieldName)
	}
	if u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("invalid %s: query parameters and fragments are not permitted in URL", fieldName)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("invalid %s: missing host", fieldName)
	}
	if portStr := u.Port(); portStr != "" {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid %s: port must be between 1 and 65535", fieldName)
		}
	}
	if u.Port() == "" && strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("invalid %s: empty port after colon", fieldName)
	}
	return u, nil
}

func validateGDCHPrivateKey(rawKey, sourceLabel string) error {
	if strings.TrimSpace(rawKey) == "" {
		return fmt.Errorf("%s gdch_service_account is missing required \"private_key\" field", sourceLabel)
	}
	keyBytes := []byte(rawKey)
	if block, _ := pem.Decode(keyBytes); block != nil {
		keyBytes = block.Bytes
	}
	var parsedKey crypto.PrivateKey
	var err error
	if parsedKey, err = x509.ParsePKCS8PrivateKey(keyBytes); err != nil {
		if parsedKey, err = x509.ParsePKCS1PrivateKey(keyBytes); err != nil {
			if parsedKey, err = x509.ParseECPrivateKey(keyBytes); err != nil {
				return fmt.Errorf("%s gdch_service_account private_key could not be parsed as PKCS8, PKCS1, or EC private key", sourceLabel)
			}
		}
	}
	ecKey, ok := parsedKey.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P256() {
		return fmt.Errorf("%s gdch_service_account private_key must be an ECDSA P-256 key for ES256 signing", sourceLabel)
	}
	return nil
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, 0) {
		return nil, errors.New("path must not be blank or contain NUL bytes")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("path is not a regular file")
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds maximum size of %d bytes", info.Size(), maxBytes)
	}
	// Prime info's file identity before opening so platforms that resolve
	// os.SameFile lazily by path capture the pre-open file identity.
	if !os.SameFile(info, info) {
		return nil, errors.New("file changed while opening")
	}
	f, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fInfo.Mode().IsRegular() {
		return nil, errors.New("path is not a regular file")
	}
	if !os.SameFile(info, fInfo) {
		return nil, errors.New("file changed while opening")
	}
	if fInfo.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds maximum size of %d bytes", fInfo.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("content exceeds maximum size of %d bytes", maxBytes)
	}
	return data, nil
}

func validateGDCHCACertPath(path, sourceLabel string) (*x509.CertPool, error) {
	pemBytes, err := readBoundedRegularFile(path, maxCredentialsFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%s gdch_service_account ca_cert_path: %w", sourceLabel, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("%s gdch_service_account ca_cert_path does not contain any valid PEM certificates", sourceLabel)
	}
	return pool, nil
}

func validateGDCHPayload(raw json.RawMessage, sourceLabel string, roots map[string]*x509.CertPool) error {
	var doc struct {
		PrivateKey string `json:"private_key"`
		TokenURI   string `json:"token_uri"`
		CACertPath string `json:"ca_cert_path"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parsing %s gdch_service_account JSON: %w", sourceLabel, err)
	}
	if err := validateGDCHPrivateKey(doc.PrivateKey, sourceLabel); err != nil {
		return err
	}
	u, err := validateStrictHTTPSURL(sourceLabel+" gdch_service_account token_uri", doc.TokenURI, false)
	if err != nil {
		return err
	}
	pool, err := validateGDCHCACertPath(doc.CACertPath, sourceLabel)
	if err != nil {
		return err
	}
	roots[gdchHostPortKey(u.Hostname(), u.Port())] = pool
	return nil
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func isValidDNSHostname(host string) bool {
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || len(trimmed) > 253 {
		return false
	}
	for _, label := range strings.Split(trimmed, ".") {
		if !isValidDNSLabel(label) {
			return false
		}
	}
	return true
}

func validateImpersonationURL(rawURL, expectedUniverse, sourceLabel string) error {
	u, err := validateStrictHTTPSURL(sourceLabel+" service_account_impersonation_url", rawURL, true)
	if err != nil {
		return err
	}
	host := strings.ToLower(u.Hostname())
	var (
		urlUniverse      string
		matchedIAMHost   bool
		isPlainIAMPrefix bool
	)
	switch {
	case strings.HasPrefix(host, "iamcredentials."):
		matchedIAMHost = true
		isPlainIAMPrefix = true
		urlUniverse = strings.TrimPrefix(host, "iamcredentials.")
	default:
		if idx := strings.Index(host, "-iamcredentials."); idx >= 0 {
			matchedIAMHost = true
			if idx == 0 {
				return fmt.Errorf("%s service_account_impersonation_url has invalid universe host", sourceLabel)
			}
			urlUniverse = host[idx+len("-iamcredentials."):]
		} else if idx := strings.Index(host, ".iamcredentials."); idx >= 0 {
			matchedIAMHost = true
			if idx == 0 {
				return fmt.Errorf("%s service_account_impersonation_url has invalid universe host", sourceLabel)
			}
			urlUniverse = host[idx+len(".iamcredentials."):]
		}
	}
	if matchedIAMHost {
		if !isValidDNSHostname(host) {
			return fmt.Errorf("%s service_account_impersonation_url has invalid universe host", sourceLabel)
		}
		var strippedMTLS bool
		urlUniverse, strippedMTLS = strings.CutPrefix(urlUniverse, "mtls.")
		urlUniverse = strings.TrimSuffix(urlUniverse, ".")
		if isPlainIAMPrefix && !strings.EqualFold(urlUniverse, expectedUniverse) {
			if loc, rest, ok := strings.Cut(urlUniverse, ".rep."); ok && isValidDNSLabel(loc) && rest != "" {
				if !strippedMTLS {
					rest = strings.TrimPrefix(rest, "mtls.")
				}
				urlUniverse = rest
			}
		}
		if urlUniverse == "" || !universeDomainPattern.MatchString(urlUniverse) {
			return fmt.Errorf("%s service_account_impersonation_url has invalid universe host", sourceLabel)
		}
		if !strings.EqualFold(urlUniverse, expectedUniverse) {
			return fmt.Errorf("%s service_account_impersonation_url host universe %q conflicts with credential universe_domain %q",
				sourceLabel, urlUniverse, expectedUniverse)
		}
	}
	return nil
}

func inspectNestedSourceCredentials(
	raw json.RawMessage,
	sourceLabel string,
	depth int,
	roots map[string]*x509.CertPool,
) (string, error) {
	if depth > maxNestedCredentialDepth {
		return "", fmt.Errorf("%s impersonated_service_account chain exceeds maximum nesting depth of %d",
			sourceLabel, maxNestedCredentialDepth)
	}
	trimmedRaw := bytes.TrimSpace(raw)
	if len(trimmedRaw) == 0 || bytes.Equal(trimmedRaw, []byte("null")) {
		return "", fmt.Errorf("%s impersonated_service_account is missing required \"source_credentials\" object", sourceLabel)
	}
	var nested struct {
		Type                           string          `json:"type"`
		UniverseDomain                 string          `json:"universe_domain"`
		ServiceAccountImpersonationURL string          `json:"service_account_impersonation_url"`
		SourceCredentials              json.RawMessage `json:"source_credentials"`
	}
	if err := json.Unmarshal(trimmedRaw, &nested); err != nil {
		return "", fmt.Errorf("%s contains invalid source_credentials JSON: %w", sourceLabel, err)
	}
	if nested.Type == "" {
		return "", fmt.Errorf("%s source_credentials is missing required \"type\" field", sourceLabel)
	}
	nestedType := credentials.CredType(nested.Type)
	if !slices.Contains(supportedCredentialTypes, nestedType) {
		return "", fmt.Errorf("%s source_credentials has unsupported type %q; supported types: %v",
			sourceLabel, nested.Type, supportedCredentialTypes)
	}
	if nested.UniverseDomain != "" && (strings.TrimSpace(nested.UniverseDomain) != nested.UniverseDomain || !universeDomainPattern.MatchString(nested.UniverseDomain)) {
		return "", fmt.Errorf("%s contains invalid source_credentials universe_domain %q", sourceLabel, nested.UniverseDomain)
	}
	nestedUniverse := nested.UniverseDomain
	switch nestedType {
	case credentials.GDCHServiceAccount:
		if err := validateGDCHPayload(trimmedRaw, sourceLabel, roots); err != nil {
			return "", err
		}
	case credentials.ExternalAccount:
		if nested.ServiceAccountImpersonationURL != "" {
			if err := validateImpersonationURL(nested.ServiceAccountImpersonationURL, defaultUniverse(nestedUniverse), sourceLabel); err != nil {
				return "", err
			}
		}
	case credentials.ImpersonatedServiceAccount:
		deeper, err := inspectNestedSourceCredentials(nested.SourceCredentials, sourceLabel, depth+1, roots)
		if err != nil {
			return "", err
		}
		if nestedUniverse != "" && !strings.EqualFold(defaultUniverse(nestedUniverse), defaultUniverse(deeper)) {
			return "", fmt.Errorf("%s source_credentials universe_domain %q conflicts with nested universe_domain %q",
				sourceLabel, nestedUniverse, defaultUniverse(deeper))
		}
		hopUniverse := nestedUniverse
		if hopUniverse == "" {
			hopUniverse = deeper
		}
		if err := validateImpersonationURL(nested.ServiceAccountImpersonationURL, defaultUniverse(hopUniverse), sourceLabel); err != nil {
			return "", err
		}
		return hopUniverse, nil
	}
	return nestedUniverse, nil
}

func inspectCredentialsChain(data []byte, sourceLabel string) (*credChainInfo, error) {
	var header struct {
		Type                           string          `json:"type"`
		UniverseDomain                 string          `json:"universe_domain"`
		ServiceAccountImpersonationURL string          `json:"service_account_impersonation_url"`
		SourceCredentials              json.RawMessage `json:"source_credentials"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", sourceLabel, err)
	}
	if header.Type == "" {
		return nil, fmt.Errorf("%s is missing required \"type\" field", sourceLabel)
	}
	credType := credentials.CredType(header.Type)
	if !slices.Contains(supportedCredentialTypes, credType) {
		return nil, fmt.Errorf("%s has unsupported type %q; supported types: %v",
			sourceLabel, header.Type, supportedCredentialTypes)
	}
	if header.UniverseDomain != "" && (strings.TrimSpace(header.UniverseDomain) != header.UniverseDomain || !universeDomainPattern.MatchString(header.UniverseDomain)) {
		return nil, fmt.Errorf("%s contains invalid universe_domain %q", sourceLabel, header.UniverseDomain)
	}
	topUniverse := header.UniverseDomain

	roots := make(map[string]*x509.CertPool)
	info := &credChainInfo{
		credType:     credType,
		fileUniverse: topUniverse,
	}

	switch credType {
	case credentials.GDCHServiceAccount:
		if err := validateGDCHPayload(data, sourceLabel, roots); err != nil {
			return nil, err
		}
	case credentials.ExternalAccount:
		if header.ServiceAccountImpersonationURL != "" {
			if err := validateImpersonationURL(header.ServiceAccountImpersonationURL, defaultUniverse(info.fileUniverse), sourceLabel); err != nil {
				return nil, err
			}
		}
	case credentials.ImpersonatedServiceAccount:
		sourceUniverse, err := inspectNestedSourceCredentials(header.SourceCredentials, sourceLabel, 1, roots)
		if err != nil {
			return nil, err
		}
		if topUniverse != "" && !strings.EqualFold(defaultUniverse(topUniverse), defaultUniverse(sourceUniverse)) {
			return nil, fmt.Errorf("%s universe_domain %q conflicts with source_credentials universe_domain %q",
				sourceLabel, topUniverse, defaultUniverse(sourceUniverse))
		}
		if info.fileUniverse == "" && sourceUniverse != "" {
			info.fileUniverse = sourceUniverse
			info.nestedSourceUniverse = sourceUniverse
		}
		if err := validateImpersonationURL(header.ServiceAccountImpersonationURL, defaultUniverse(info.fileUniverse), sourceLabel); err != nil {
			return nil, err
		}
	}

	if len(roots) > 0 {
		info.gdchRoots = roots
	}
	return info, nil
}

// newGDCHSafeCredentials builds GDCH-backed credentials on a dedicated
// *http.Transport whose DialTLSContext enforces TLS 1.2+ and scopes the
// validated GDCH CA cert pool exclusively to the GDCH token_uri host:port.
// Upstream cloud.google.com/go/auth/credentials/internal/gdch overwrites
// trans.TLSClientConfig = &tls.Config{RootCAs: certPool} on every Token call,
// which clears TLSClientConfig.MinVersion and would otherwise apply the GDCH
// root pool to unrelated hosts on shared transports (e.g. iamcredentials when
// GDCH is nested inside impersonated_service_account). Clearing base.Proxy and
// handling optional HTTP/HTTPS CONNECT proxy tunneling inside DialTLSContext
// ensures net/http always dials through DialTLSContext and never falls back to
// the mutated base.TLSClientConfig even when HTTPS_PROXY is configured.
func newGDCHSafeCredentials(
	credType credentials.CredType,
	data []byte,
	detect credentials.DetectOptions,
	gdchRoots map[string]*x509.CertPool,
) (*auth.Credentials, func(), error) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, nil, errors.New("default HTTP transport is not configurable")
	}
	baseTLS := googlehttp.CloneTLSConfigWithFloor(defaultTransport.TLSClientConfig)
	// base.Protocols is pinned to HTTP/1.1 below; explicitly advertise only
	// "http/1.1" via ALPN so neither direct GDCH dials nor HTTPS CONNECT proxy
	// handshakes negotiate h2.
	baseTLS.NextProtos = []string{"http/1.1"}
	base := defaultTransport.Clone()
	proxyFn := base.Proxy
	base.Proxy = nil
	base.ForceAttemptHTTP2 = false
	// Pin Protocols to HTTP/1.1 so net/http.(*Transport).protocols() returns
	// *base.Protocols without reading base.TLSClientConfig, preventing a data
	// race when upstream gdch.addCertToTransport overwrites base.TLSClientConfig
	// on every Token() call while an earlier dialConn goroutine is still active.
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	base.Protocols = &protocols
	if base.ResponseHeaderTimeout <= 0 {
		base.ResponseHeaderTimeout = impersonationResponseHeaderTimeout
	}
	base.TLSClientConfig = baseTLS.Clone()
	base.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var proxyURL *url.URL
		if proxyFn != nil {
			proxyURL, err = proxyFn(&http.Request{
				Method: http.MethodConnect,
				URL:    &url.URL{Scheme: "https", Host: addr},
				Host:   addr,
			})
			if err != nil {
				return nil, err
			}
		}
		netDialer := &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		tlsCfg := baseTLS.Clone()
		tlsCfg.ServerName = host
		if pool := gdchRoots[gdchHostPortKey(host, port)]; pool != nil {
			tlsCfg.RootCAs = pool
		}
		if proxyURL == nil {
			return (&tls.Dialer{
				NetDialer: netDialer,
				Config:    tlsCfg,
			}).DialContext(ctx, network, addr)
		}
		return dialTLSThroughProxy(ctx, netDialer, proxyURL, network, addr, baseTLS, tlsCfg)
	}
	detect.Client = &http.Client{
		Transport:     base,
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	detect.DisableAsyncRefresh = true
	creds, err := credentials.NewCredentialsFromJSON(credType, data, &detect)
	if err != nil {
		base.CloseIdleConnections()
		return nil, nil, err
	}
	return creds, base.CloseIdleConnections, nil
}

func dialTLSThroughProxy(
	ctx context.Context,
	netDialer *net.Dialer,
	proxyURL *url.URL,
	network, targetAddr string,
	baseTLS *tls.Config,
	targetTLS *tls.Config,
) (net.Conn, error) {
	if strings.ContainsAny(targetAddr, "\r\n") {
		return nil, errors.New("invalid proxy CONNECT target address")
	}
	proxyScheme := strings.ToLower(proxyURL.Scheme)
	if proxyScheme != "http" && proxyScheme != "https" {
		return nil, fmt.Errorf("unsupported proxy scheme %q for GDCH HTTPS transport", proxyScheme)
	}
	proxyHost := proxyURL.Hostname()
	if proxyHost == "" {
		return nil, errors.New("proxy URL missing host")
	}
	proxyPort := proxyURL.Port()
	if proxyPort == "" {
		if proxyScheme == "https" {
			proxyPort = "443"
		} else {
			proxyPort = "80"
		}
	}
	proxyAddr := net.JoinHostPort(proxyHost, proxyPort)

	var (
		proxyConn net.Conn
		err       error
	)
	if proxyScheme == "https" {
		proxyTLS := googlehttp.CloneTLSConfigWithFloor(baseTLS)
		proxyTLS.ServerName = proxyHost
		proxyTLS.NextProtos = []string{"http/1.1"}
		proxyConn, err = (&tls.Dialer{
			NetDialer: netDialer,
			Config:    proxyTLS,
		}).DialContext(ctx, network, proxyAddr)
	} else {
		proxyConn, err = netDialer.DialContext(ctx, network, proxyAddr)
	}
	if err != nil {
		return nil, fmt.Errorf("dialing HTTPS proxy: %w", err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		if err := proxyConn.SetDeadline(deadline); err != nil {
			_ = proxyConn.Close()
			return nil, err
		}
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = proxyConn.SetDeadline(time.Now())
	})

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
	}
	if proxyURL.User != nil {
		user := proxyURL.User.Username()
		pass, _ := proxyURL.User.Password()
		basic := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		connectReq.Header.Set("Proxy-Authorization", "Basic "+basic)
	}
	if err := connectReq.Write(proxyConn); err != nil {
		stopCancel()
		_ = proxyConn.Close()
		return nil, fmt.Errorf("sending proxy CONNECT request: %w", err)
	}

	br := bufio.NewReader(io.LimitReader(proxyConn, maxProxyConnectResponseBytes))
	resp, err := http.ReadResponse(br, connectReq)
	if err != nil {
		stopCancel()
		_ = proxyConn.Close()
		return nil, fmt.Errorf("reading proxy CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		stopCancel()
		_ = proxyConn.Close()
		return nil, fmt.Errorf("proxy CONNECT rejected with HTTP %d", resp.StatusCode)
	}
	if br.Buffered() > 0 {
		stopCancel()
		_ = proxyConn.Close()
		return nil, errors.New("proxy CONNECT response contained unexpected trailing bytes")
	}

	stopCancel()
	if err := ctx.Err(); err != nil {
		_ = proxyConn.Close()
		return nil, err
	}
	if err := proxyConn.SetDeadline(time.Time{}); err != nil {
		_ = proxyConn.Close()
		return nil, err
	}

	tlsConn := tls.Client(proxyConn, targetTLS)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = proxyConn.Close()
		return nil, err
	}
	return tlsConn, nil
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
) ([]byte, *credChainInfo, error) {
	data, err := c.readCredentialsFileOnce(path)
	if err != nil {
		return nil, nil, err
	}
	sourceLabel := fmt.Sprintf("-credentials-file %q", path)
	info, err := inspectCredentialsChain(data, sourceLabel)
	if err != nil {
		return nil, nil, err
	}

	if configuredUniverse != "" && info.fileUniverse != "" && !strings.EqualFold(configuredUniverse, info.fileUniverse) {
		return nil, nil, universeConflictError(configuredUniverse, universeSrc, info.fileUniverse, path)
	}
	if len(scopes) == 0 {
		scopes = []string{cloudPlatformScope}
	}
	// Leave DetectOptions.UniverseDomain empty so cloud.google.com/go/auth
	// resolves the credential's own universe_domain instead of echoing back the
	// caller's flag or environment override.
	creds, err := credentials.NewCredentialsFromJSON(info.credType, data, &credentials.DetectOptions{
		Scopes:           scopes,
		STSAudience:      stsAudience,
		UseSelfSignedJWT: true,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("validating -credentials-file %q: %w", path, err)
	}
	credUniverse, err := creds.UniverseDomain(context.Background())
	if err != nil {
		return nil, nil, fmt.Errorf("validating -credentials-file %q universe_domain: %w", path, err)
	}
	if info.nestedSourceUniverse != "" {
		credUniverse = info.nestedSourceUniverse
	}
	if configuredUniverse != "" && !strings.EqualFold(configuredUniverse, credUniverse) {
		return nil, nil, universeConflictError(configuredUniverse, universeSrc, credUniverse, path)
	}
	if info.fileUniverse != "" && !strings.EqualFold(info.fileUniverse, credUniverse) {
		return nil, nil, fmt.Errorf("-credentials-file %q universe_domain %q conflicts with resolved universe_domain %q",
			path, info.fileUniverse, credUniverse)
	}
	if info.fileUniverse == "" && configuredUniverse != "" {
		// Preserve the credential's resolved casing (e.g. "googleapis.com") when
		// the flag or environment matched case-insensitively.
		info.fileUniverse = credUniverse
	}
	if strings.EqualFold(info.fileUniverse, "googleapis.com") {
		info.fileUniverse = "googleapis.com"
	}
	return data, info, nil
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
				"withAuthCredentialsJSON", "withCredentials", "withCreds", "withAPIKey",
				"withHTTPClient", "withGRPCConn":
				return true
			}
		}
	}
	return false
}

func explicitOptionUniverseDomain(opts []option.ClientOption) string {
	universe := ""
	for _, opt := range opts {
		typ := reflect.TypeOf(opt)
		if typ != nil && typ.PkgPath() == "google.golang.org/api/option" &&
			typ.Name() == "withUniverseDomain" && typ.Kind() == reflect.String {
			universe = reflect.ValueOf(opt).String()
		}
	}
	return universe
}

func explicitOptionAudiences(opts []option.ClientOption) []string {
	var audiences []string
	for _, opt := range opts {
		typ := reflect.TypeOf(opt)
		if typ != nil && typ.PkgPath() == "google.golang.org/api/option" &&
			typ.Name() == "withAudiences" && typ.Kind() == reflect.Slice && typ.Elem().Kind() == reflect.String {
			v := reflect.ValueOf(opt)
			audiences = make([]string, v.Len())
			for i := range v.Len() {
				audiences[i] = v.Index(i).String()
			}
		}
	}
	return audiences
}

func explicitOptionScopes(opts []option.ClientOption) ([]string, bool) {
	var scopes []string
	for _, opt := range opts {
		typ := reflect.TypeOf(opt)
		if typ != nil && typ.PkgPath() == "google.golang.org/api/option" &&
			typ.Name() == "withScopes" && typ.Kind() == reflect.Slice && typ.Elem().Kind() == reflect.String {
			v := reflect.ValueOf(opt)
			scopes = make([]string, v.Len())
			for i := range v.Len() {
				scopes[i] = v.Index(i).String()
			}
		}
	}
	return scopes, len(scopes) > 0
}

func explicitOptionEndpoint(opts []option.ClientOption) string {
	endpoint := ""
	for _, opt := range opts {
		typ := reflect.TypeOf(opt)
		if typ != nil && typ.PkgPath() == "google.golang.org/api/option" &&
			typ.Name() == "withEndpoint" && typ.Kind() == reflect.String {
			endpoint = reflect.ValueOf(opt).String()
		}
	}
	return endpoint
}

func stsAudienceOriginFromEndpoint(raw string) string {
	ep, err := parseAndValidateEndpoint("option.WithEndpoint", raw)
	if err != nil {
		return ""
	}
	return ep.origin
}

// detectAmbientCredentials wraps googlehttp.CredentialsWithPolicy so tests can
// inject deterministic metadata-timeout failures without sleeping on external
// network dialers.
var detectAmbientCredentials = googlehttp.CredentialsWithPolicy

// metadataUniverseLoadBackoffs defines the bounded per-load backoff schedule
// for transient GCE metadata-server universe-domain errors during startup.
// Five sleeps (6 total attempts, 2.5s total backoff) cover both upstream's
// 1-second metadata timeout on slow first responses and brief startup TCP
// connection refusals without unbounded retry loops. Replaced in unit tests
// for fast deterministic coverage.
var (
	metadataUniverseLoadBackoffs = []time.Duration{
		100 * time.Millisecond,
		200 * time.Millisecond,
		400 * time.Millisecond,
		800 * time.Millisecond,
		1 * time.Second,
	}
	sleepMetadataRetry = sleepMetadataRetryOS
)

func sleepMetadataRetryOS(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func computeMetadataErrorCode(err error) (int, bool) {
	rv := reflect.ValueOf(err)
	if !rv.IsValid() {
		return 0, false
	}
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return 0, false
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return 0, false
	}
	rt := rv.Type()
	if rt.PkgPath() != "cloud.google.com/go/compute/metadata" || rt.Name() != "Error" {
		return 0, false
	}
	codeField := rv.FieldByName("Code")
	if !codeField.IsValid() || !codeField.CanInt() {
		return 0, false
	}
	return int(codeField.Int()), true
}

func isNilError(err error) bool {
	if err == nil {
		return true
	}
	rv := reflect.ValueOf(err)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

func metadataHTTPStatusCode(err error) (int, bool) {
	if isNilError(err) {
		return 0, false
	}
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) && apiErr != nil && apiErr.Code > 0 {
		return apiErr.Code, true
	}
	for cur := err; !isNilError(cur); {
		if sc, ok := cur.(interface{ HTTPStatusCode() int }); ok {
			if code := sc.HTTPStatusCode(); code > 0 {
				return code, true
			}
		}
		if code, ok := computeMetadataErrorCode(cur); ok && code > 0 {
			return code, true
		}
		if multi, ok := cur.(interface{ Unwrap() []error }); ok {
			for _, sub := range multi.Unwrap() {
				if code, ok := metadataHTTPStatusCode(sub); ok {
					return code, true
				}
			}
			return 0, false
		}
		cur = errors.Unwrap(cur)
	}
	return 0, false
}

func isCredentialsFilePathError(err error) bool {
	if isNilError(err) {
		return false
	}
	var pathErr *fs.PathError
	return errors.As(err, &pathErr) && pathErr != nil
}

// isTransientMetadataError reports whether err is a transient GCE metadata
// backend timeout, connection error, or retryable HTTP/gRPC status that may
// recover during instance or Pod startup. Caller context cancellations,
// deterministic address/DNS errors, and non-retryable 4xx / policy errors
// return false.
func isTransientMetadataError(err error) bool {
	if isNilError(err) || errors.Is(err, context.Canceled) {
		return false
	}
	if code, ok := metadataHTTPStatusCode(err); ok {
		return code == http.StatusTooManyRequests || (code >= http.StatusInternalServerError && code <= 599)
	}
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) && addrErr != nil {
		return false
	}
	var invalidAddrErr net.InvalidAddrError
	if errors.As(err, &invalidAddrErr) {
		return false
	}
	var unknownNetErr net.UnknownNetworkError
	if errors.As(err, &unknownNetErr) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr != nil {
		return dnsErr.IsTimeout || dnsErr.IsTemporary
	}
	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	if isTransientSocketErrno(err) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr != nil {
		if rv := reflect.ValueOf(netErr); (rv.Kind() != reflect.Pointer || !rv.IsNil()) && netErr.Timeout() {
			return true
		}
	}
	var tempErr interface{ Temporary() bool }
	if errors.As(err, &tempErr) && tempErr != nil {
		if rv := reflect.ValueOf(tempErr); (rv.Kind() != reflect.Pointer || !rv.IsNil()) && tempErr.Temporary() {
			return true
		}
	}
	var grpcErr interface{ GRPCStatus() *status.Status }
	if errors.As(err, &grpcErr) && grpcErr != nil {
		if rv := reflect.ValueOf(grpcErr); rv.Kind() != reflect.Pointer || !rv.IsNil() {
			if s := grpcErr.GRPCStatus(); s != nil {
				switch s.Code() {
				case codes.DeadlineExceeded, codes.Unavailable, codes.ResourceExhausted:
					return true
				default:
					return false
				}
			}
		}
	}
	return false
}

type inFlightLoad struct {
	done           chan struct{}
	err            error
	leaderCanceled bool
}

type lazyAmbientCredentials struct {
	clientUniverse string
	detect         credentials.DetectOptions
	startupCtx     context.Context
	lifetimeCtx    context.Context

	// stateMu protects cached state, in-flight singleflight coordination,
	// transient failure counts, and shutdown flags; never held across I/O.
	stateMu           sync.Mutex
	inFlight          *inFlightLoad
	transientFailures int
	cancelLifetime    context.CancelFunc
	loaded            bool
	closed            bool
	creds             *auth.Credentials
	err               error
	cleanup           func()
	resolvedUniverse  string
}

func (l *lazyAmbientCredentials) effectiveClientUniverse() string {
	if l.clientUniverse != "" {
		return l.clientUniverse
	}
	if envUD := os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN"); envUD != "" {
		return envUD
	}
	return defaultUniverse("")
}

func (l *lazyAmbientCredentials) isClosed() bool {
	l.stateMu.Lock()
	closed := l.closed
	l.stateMu.Unlock()
	return closed
}

func (l *lazyAmbientCredentials) withLifetimeCancel(ctx context.Context) (context.Context, func()) {
	opCtx, cancelOp := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(l.lifetimeCtx, cancelOp)
	if l.lifetimeCtx.Err() != nil {
		cancelOp()
	}
	return opCtx, func() {
		stopCancel()
		cancelOp()
	}
}

func (l *lazyAmbientCredentials) withLoadCancel(ctx context.Context) (context.Context, func()) {
	opCtx, cancelOp := context.WithCancel(ctx)
	stopLifetime := context.AfterFunc(l.lifetimeCtx, cancelOp)
	stopStartup := context.AfterFunc(l.startupCtx, cancelOp)
	if l.lifetimeCtx.Err() != nil || l.startupCtx.Err() != nil {
		cancelOp()
	}
	return opCtx, func() {
		stopStartup()
		stopLifetime()
		cancelOp()
	}
}

func (l *lazyAmbientCredentials) storeLoadError(err error) (*auth.Credentials, func(), string, error) {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	if l.closed {
		return nil, nil, "", errAmbientCredentialsClosed
	}
	l.err = err
	l.loaded = true
	return nil, nil, "", l.err
}

func (l *lazyAmbientCredentials) load(ctx context.Context) (*auth.Credentials, func(), string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		l.stateMu.Lock()
		if l.closed {
			l.stateMu.Unlock()
			return nil, nil, "", errAmbientCredentialsClosed
		}
		if l.loaded {
			creds, cleanup, universe, err := l.creds, l.cleanup, l.resolvedUniverse, l.err
			l.stateMu.Unlock()
			return creds, cleanup, universe, err
		}
		if err := ctx.Err(); err != nil {
			l.stateMu.Unlock()
			return nil, nil, "", err
		}
		if err := l.startupCtx.Err(); err != nil {
			l.stateMu.Unlock()
			return nil, nil, "", err
		}
		if call := l.inFlight; call != nil {
			l.stateMu.Unlock()
			select {
			case <-call.done:
				if l.isClosed() || l.lifetimeCtx.Err() != nil {
					return nil, nil, "", errAmbientCredentialsClosed
				}
				if call.leaderCanceled || call.err == nil {
					continue
				}
				return nil, nil, "", call.err
			case <-l.lifetimeCtx.Done():
				return nil, nil, "", errAmbientCredentialsClosed
			case <-l.startupCtx.Done():
				if l.isClosed() || l.lifetimeCtx.Err() != nil {
					return nil, nil, "", errAmbientCredentialsClosed
				}
				return nil, nil, "", l.startupCtx.Err()
			case <-ctx.Done():
				return nil, nil, "", ctx.Err()
			}
		}
		call := &inFlightLoad{done: make(chan struct{})}
		l.inFlight = call
		l.stateMu.Unlock()

		var (
			creds          *auth.Credentials
			cleanup        func()
			universe       string
			err            error
			leaderCanceled bool
			completed      bool
		)
		func() {
			defer func() {
				l.stateMu.Lock()
				if completed {
					call.err = err
					call.leaderCanceled = leaderCanceled
				} else {
					call.leaderCanceled = true
				}
				l.inFlight = nil
				close(call.done)
				l.stateMu.Unlock()
			}()
			creds, cleanup, universe, leaderCanceled, err = l.loadAsLeader(ctx)
			completed = true
		}()
		return creds, cleanup, universe, err
	}
}

func (l *lazyAmbientCredentials) loadAsLeader(ctx context.Context) (*auth.Credentials, func(), string, bool, error) {
	var (
		policyMu  sync.Mutex
		seenTop   bool
		topType   credentials.CredType
		topData   []byte
		chainInfo *credChainInfo
		policyErr error
	)
	policy := func(_ credentials.CredType, data []byte) error {
		policyMu.Lock()
		defer policyMu.Unlock()
		if seenTop {
			return nil
		}
		info, err := inspectCredentialsChain(data, "ambient credentials")
		if err != nil {
			policyErr = err
			return err
		}
		seenTop = true
		topType = info.credType
		topData = slices.Clone(data)
		chainInfo = info
		return nil
	}

	creds, closeCreds, err := detectAmbientCredentials(l.detect, nil, policy)
	if err != nil {
		if l.isClosed() || l.lifetimeCtx.Err() != nil {
			return nil, nil, "", false, errAmbientCredentialsClosed
		}
		c, fn, u, storeErr := l.storeLoadError(fmt.Errorf("loading credentials: %w", err))
		return c, fn, u, false, storeErr
	}
	published := false
	defer func() {
		if !published && closeCreds != nil {
			closeCreds()
		}
	}()

	policyMu.Lock()
	pErr := policyErr
	policyMu.Unlock()
	if pErr != nil {
		if l.isClosed() || l.lifetimeCtx.Err() != nil {
			return nil, nil, "", false, errAmbientCredentialsClosed
		}
		c, fn, u, storeErr := l.storeLoadError(fmt.Errorf("loading credentials: %w", pErr))
		return c, fn, u, false, storeErr
	}

	backoffs := metadataUniverseLoadBackoffs

	var credUniverse string
	for attempt := 0; ; attempt++ {
		loadCtx, stopLoad := l.withLoadCancel(ctx)
		credUniverse, err = creds.UniverseDomain(loadCtx)
		loadCtxErr := loadCtx.Err()
		stopLoad()
		if err == nil {
			break
		}
		if l.isClosed() || l.lifetimeCtx.Err() != nil {
			return nil, nil, "", false, errAmbientCredentialsClosed
		}
		policyMu.Lock()
		info := chainInfo
		pErr = policyErr
		policyMu.Unlock()
		if pErr != nil {
			c, fn, u, storeErr := l.storeLoadError(fmt.Errorf("loading credentials: %w", pErr))
			return c, fn, u, false, storeErr
		}
		if loadCtxErr != nil || ctx.Err() != nil || l.startupCtx.Err() != nil {
			if ctx.Err() == nil && l.startupCtx.Err() != nil && !errors.Is(err, l.startupCtx.Err()) {
				return nil, nil, "", true, l.startupCtx.Err()
			}
			return nil, nil, "", true, err
		}
		// Only ambient compute/metadata credentials (no JSON credential file and no
		// file-system path error from lazy ADC file loading) retry transient
		// metadata-server failures during startup universe resolution.
		canRetryMetadata := info == nil && len(creds.JSON()) == 0 && !isCredentialsFilePathError(err)
		if !canRetryMetadata || !isTransientMetadataError(err) {
			c, fn, u, storeErr := l.storeLoadError(err)
			return c, fn, u, false, storeErr
		}
		if attempt >= len(backoffs) {
			l.stateMu.Lock()
			if l.closed {
				l.stateMu.Unlock()
				return nil, nil, "", false, errAmbientCredentialsClosed
			}
			l.transientFailures++
			if l.transientFailures >= maxTransientUniverseLoadFailures {
				l.err = err
				l.loaded = true
			}
			l.stateMu.Unlock()
			return nil, nil, "", false, err
		}
		waitCtx, stopWait := l.withLoadCancel(ctx)
		sleepErr := sleepMetadataRetry(waitCtx, backoffs[attempt])
		stopWait()
		if sleepErr != nil {
			if l.isClosed() || l.lifetimeCtx.Err() != nil {
				return nil, nil, "", false, errAmbientCredentialsClosed
			}
			cancelErr := sleepErr
			if ctx.Err() == nil && l.startupCtx.Err() != nil {
				cancelErr = l.startupCtx.Err()
			} else if ctx.Err() != nil {
				cancelErr = ctx.Err()
			}
			return nil, nil, "", true, fmt.Errorf("%w (last metadata error: %w)", cancelErr, err)
		}
	}

	l.stateMu.Lock()
	l.transientFailures = 0
	l.stateMu.Unlock()

	policyMu.Lock()
	info := chainInfo
	capturedType := topType
	capturedData := topData
	policyMu.Unlock()

	if info != nil {
		if len(info.gdchRoots) > 0 {
			oldClose := closeCreds
			closeCreds = nil
			if oldClose != nil {
				oldClose()
			}
			creds, closeCreds, err = newGDCHSafeCredentials(capturedType, capturedData, l.detect, info.gdchRoots)
			if err != nil {
				c, fn, u, storeErr := l.storeLoadError(fmt.Errorf("loading credentials: %w", err))
				return c, fn, u, false, storeErr
			}
		}
		if info.nestedSourceUniverse != "" {
			credUniverse = info.nestedSourceUniverse
			creds = wrapCredentialUniverse(creds, info.nestedSourceUniverse)
		}
	}

	expectedUniverse := l.effectiveClientUniverse()
	resolvedCredUniverse := defaultUniverse(credUniverse)
	if !strings.EqualFold(expectedUniverse, resolvedCredUniverse) {
		c, fn, u, storeErr := l.storeLoadError(fmt.Errorf(
			"the configured universe domain (%q) does not match the universe domain found in the credentials (%q)",
			expectedUniverse, resolvedCredUniverse,
		))
		return c, fn, u, false, storeErr
	}

	l.stateMu.Lock()
	if l.closed {
		l.stateMu.Unlock()
		return nil, nil, "", false, errAmbientCredentialsClosed
	}
	l.creds = creds
	l.cleanup = closeCreds
	l.resolvedUniverse = expectedUniverse
	l.loaded = true
	published = true
	l.stateMu.Unlock()
	return creds, closeCreds, expectedUniverse, false, nil
}

func (l *lazyAmbientCredentials) close() {
	l.stateMu.Lock()
	l.closed = true
	fn := l.cleanup
	l.cleanup = nil
	cancel := l.cancelLifetime
	l.cancelLifetime = nil
	l.stateMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if fn != nil {
		fn()
	}
}

type lazyAmbientTokenProvider struct {
	loader *lazyAmbientCredentials
}

func (p *lazyAmbientTokenProvider) Token(ctx context.Context) (*auth.Token, error) {
	if p.loader.isClosed() || p.loader.lifetimeCtx.Err() != nil {
		return nil, errAmbientCredentialsClosed
	}
	creds, closeCreds, _, err := p.loader.load(ctx)
	if err != nil {
		return nil, err
	}
	tokenCtx, stopCancel := p.loader.withLifetimeCancel(ctx)
	defer stopCancel()

	tok, err := creds.Token(tokenCtx)
	if p.loader.isClosed() || p.loader.lifetimeCtx.Err() != nil {
		if closeCreds != nil {
			closeCreds()
		}
		return nil, errAmbientCredentialsClosed
	}
	if err == nil && tok != nil {
		now := time.Now()
		if tok.Expiry.IsZero() || !tok.Expiry.Round(0).Add(-outerCacheBypassEarlyExpiry).Before(now) {
			cloned := *tok
			cloned.Expiry = now.Add(outerCacheBypassEarlyExpiry / 2)
			tok = &cloned
		}
	}
	return tok, err
}

func newLazyValidatedAmbientCredentials(startupCtx context.Context, scopes []string, audience, stsAudience, clientUniverse string) (*auth.Credentials, func()) {
	if startupCtx == nil {
		startupCtx = context.Background()
	}
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	loader := &lazyAmbientCredentials{
		clientUniverse: clientUniverse,
		startupCtx:     startupCtx,
		lifetimeCtx:    lifetimeCtx,
		cancelLifetime: cancelLifetime,
		detect: credentials.DetectOptions{
			Scopes:           slices.Clone(scopes),
			Audience:         audience,
			STSAudience:      stsAudience,
			UseSelfSignedJWT: true,
		},
	}
	creds := auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider: auth.NewCachedTokenProvider(&lazyAmbientTokenProvider{loader: loader}, &auth.CachedTokenProviderOptions{
			DisableAsyncRefresh: true,
			ExpireEarly:         outerCacheBypassEarlyExpiry,
		}),
		ProjectIDProvider: auth.CredentialsPropertyFunc(func(ctx context.Context) (string, error) {
			c, closeCreds, _, err := loader.load(ctx)
			if err != nil {
				return "", err
			}
			opCtx, stopCancel := loader.withLifetimeCancel(ctx)
			defer stopCancel()
			projectID, err := c.ProjectID(opCtx)
			if loader.isClosed() {
				if closeCreds != nil {
					closeCreds()
				}
				return "", errAmbientCredentialsClosed
			}
			return projectID, err
		}),
		QuotaProjectIDProvider: auth.CredentialsPropertyFunc(func(ctx context.Context) (string, error) {
			c, closeCreds, _, err := loader.load(ctx)
			if err != nil {
				return "", err
			}
			opCtx, stopCancel := loader.withLifetimeCancel(ctx)
			defer stopCancel()
			quotaProjectID, err := c.QuotaProjectID(opCtx)
			if loader.isClosed() {
				if closeCreds != nil {
					closeCreds()
				}
				return "", errAmbientCredentialsClosed
			}
			return quotaProjectID, err
		}),
		UniverseDomainProvider: auth.CredentialsPropertyFunc(func(ctx context.Context) (string, error) {
			_, _, universe, err := loader.load(ctx)
			if err != nil {
				return "", err
			}
			return universe, nil
		}),
	})
	return creds, loader.close
}

func zeroFlagAmbientOptions(ctx context.Context, scopes []string, stsService string, extraOpts []option.ClientOption) ([]option.ClientOption, func(), error) {
	if sliceHasAuthOption(extraOpts) {
		return slices.Clone(extraOpts), func() {}, nil
	}
	clientUniverse := explicitOptionUniverseDomain(extraOpts)
	stsUniverse := defaultUniverse("")
	if universeDomainPattern.MatchString(clientUniverse) {
		stsUniverse = strings.ToLower(clientUniverse)
	}
	stsAudience := "https://" + stsService + "." + stsUniverse
	if rawEndpoint := explicitOptionEndpoint(extraOpts); rawEndpoint != "" {
		if origin := stsAudienceOriginFromEndpoint(rawEndpoint); origin != "" {
			stsAudience = origin
		}
	}
	audiences := explicitOptionAudiences(extraOpts)
	explicitScopes, hasExplicitScopes := explicitOptionScopes(extraOpts)
	effectiveScopes := scopes
	if hasExplicitScopes {
		effectiveScopes = explicitScopes
	}

	var (
		lazyCreds *auth.Credentials
		cleanup   func()
	)
	opts := make([]option.ClientOption, 0, 2+len(extraOpts))
	if len(audiences) > 0 {
		lazyCreds, cleanup = newLazyValidatedAmbientCredentials(ctx, nil, audiences[0], stsAudience, clientUniverse)
		opts = append(opts, option.WithAuthCredentials(lazyCreds))
	} else {
		lazyCreds, cleanup = newLazyValidatedAmbientCredentials(ctx, effectiveScopes, "", stsAudience, clientUniverse)
		opts = append(opts, option.WithAuthCredentials(lazyCreds))
		if !hasExplicitScopes {
			opts = append(opts, option.WithScopes(scopes...))
		}
	}
	opts = append(opts, extraOpts...)
	return opts, cleanup, nil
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

func validateLoadedUniverse(
	ctx context.Context,
	creds *auth.Credentials,
	nestedSourceUniverse string,
	res *resolvedConfig,
) (*auth.Credentials, string, error) {
	rawCredUniverse, err := creds.UniverseDomain(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("resolving credentials universe_domain: %w", err)
	}
	credUniverse := rawCredUniverse
	if nestedSourceUniverse != "" {
		credUniverse = nestedSourceUniverse
	}
	expected := defaultUniverse(res.effectiveUniverse)
	if !strings.EqualFold(expected, credUniverse) {
		configured := expected
		if res.configuredUniverse != "" {
			configured = res.configuredUniverse
		}
		return nil, "", universeConflictError(configured, res.universeSrc, credUniverse, "")
	}
	// Canonicalize default GDU ("googleapis.com") to lowercase so default
	// ValidateUniverseDomain and mTLS endpoint selection succeed, while
	// preserving exact credential casing for non-default sovereign universes.
	effectiveCredUniverse := credUniverse
	if strings.EqualFold(credUniverse, "googleapis.com") {
		effectiveCredUniverse = "googleapis.com"
	}
	if effectiveCredUniverse != rawCredUniverse {
		creds = wrapCredentialUniverse(creds, effectiveCredUniverse)
	}
	if res.effectiveUniverse != "" {
		return creds, effectiveCredUniverse, nil
	}
	return creds, "", nil
}

func loadAndValidateCredentials(
	ctx context.Context,
	detect credentials.DetectOptions,
	res *resolvedConfig,
	useExplicitData bool,
	errPrefix string,
) (*auth.Credentials, string, func(), error) {
	if useExplicitData && len(res.credData) > 0 {
		var (
			creds      *auth.Credentials
			closeCreds func()
			err        error
		)
		if len(res.gdchRoots) > 0 {
			creds, closeCreds, err = newGDCHSafeCredentials(res.credType, res.credData, detect, res.gdchRoots)
		} else {
			creds, closeCreds, err = googlehttp.Credentials(detect, res.credData)
		}
		if err != nil {
			return nil, "", nil, fmt.Errorf("%s: %w", errPrefix, err)
		}
		creds, resolvedUniverse, err := validateLoadedUniverse(ctx, creds, res.nestedSourceUniverse, res)
		if err != nil {
			closeCreds()
			return nil, "", nil, err
		}
		return creds, resolvedUniverse, closeCreds, nil
	}

	var (
		mu        sync.Mutex
		seenTop   bool
		topType   credentials.CredType
		topData   []byte
		chainInfo *credChainInfo
		policyErr error
	)
	policy := func(_ credentials.CredType, data []byte) error {
		mu.Lock()
		defer mu.Unlock()
		if seenTop {
			return nil
		}
		info, err := inspectCredentialsChain(data, "ambient credentials")
		if err != nil {
			policyErr = err
			return err
		}
		seenTop = true
		topType = info.credType
		topData = slices.Clone(data)
		chainInfo = info
		return nil
	}

	creds, closeCreds, err := googlehttp.CredentialsWithPolicy(detect, nil, policy)
	if err != nil {
		return nil, "", nil, fmt.Errorf("%s: %w", errPrefix, err)
	}
	if _, err := creds.UniverseDomain(ctx); err != nil {
		closeCreds()
		mu.Lock()
		pErr := policyErr
		mu.Unlock()
		if pErr != nil {
			return nil, "", nil, fmt.Errorf("%s: %w", errPrefix, pErr)
		}
		return nil, "", nil, fmt.Errorf("resolving credentials universe_domain: %w", err)
	}

	mu.Lock()
	info := chainInfo
	capturedType := topType
	capturedData := topData
	mu.Unlock()

	var nestedSourceUniverse string
	if info != nil {
		if len(info.gdchRoots) > 0 {
			closeCreds()
			creds, closeCreds, err = newGDCHSafeCredentials(capturedType, capturedData, detect, info.gdchRoots)
			if err != nil {
				return nil, "", nil, fmt.Errorf("%s: %w", errPrefix, err)
			}
		}
		nestedSourceUniverse = info.nestedSourceUniverse
	}

	creds, resolvedUniverse, err := validateLoadedUniverse(ctx, creds, nestedSourceUniverse, res)
	if err != nil {
		closeCreds()
		return nil, "", nil, err
	}
	return creds, resolvedUniverse, closeCreds, nil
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
		sourceCreds, sourceUniverse, closeSource, err := loadAndValidateCredentials(
			ctx,
			credentials.DetectOptions{
				Scopes:           []string{cloudPlatformScope},
				STSAudience:      "https://iamcredentials." + defaultUniverse(res.effectiveUniverse),
				UseSelfSignedJWT: true,
			},
			res,
			false,
			"loading source credentials for impersonation",
		)
		if err != nil {
			return nil, "", nil, err
		}
		cleanups = append(cleanups, closeSource)
		resolvedUniverse = sourceUniverse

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
		creds, loadedUniverse, closeCreds, err := loadAndValidateCredentials(
			ctx,
			credentials.DetectOptions{
				Scopes:           scopes,
				STSAudience:      stsAudience,
				UseSelfSignedJWT: true,
			},
			res,
			true,
			"loading credentials",
		)
		if err != nil {
			return nil, "", nil, err
		}
		cleanups = append(cleanups, closeCreds)
		resolvedUniverse = loadedUniverse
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
// extraOpts. Each returned option slice owns a single client's credential
// lifecycle and must not be shared concurrently across multiple client
// constructors. When c.IsZero() is true and GOOGLE_CLOUD_UNIVERSE_DOMAIN is
// unset, it returns extraOpts unchanged if extraOpts supplies an auth/transport
// override, or otherwise attaches lazily policy-validated ambient ADC options
// while leaving the endpoint unset so default mTLS selection is preserved.
func (c *Config) BigQueryRESTOptions(ctx context.Context, extraOpts ...option.ClientOption) ([]option.ClientOption, func(), error) {
	scopes := []string{bigqueryapi.BigqueryScope}
	if !c.hasEffectiveSettings() {
		return zeroFlagAmbientOptions(ctx, scopes, "bigquery", extraOpts)
	}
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
// caller/test extraOpts. Each returned option slice owns a single client's
// credential lifecycle and must not be shared concurrently across multiple
// client constructors. When c.IsZero() is true and GOOGLE_CLOUD_UNIVERSE_DOMAIN
// is unset, it returns extraOpts unchanged if extraOpts supplies an
// auth/transport override, or otherwise attaches lazily policy-validated
// ambient ADC options while leaving the endpoint unset.
func (c *Config) BigQueryWriteOptions(ctx context.Context, extraOpts ...option.ClientOption) ([]option.ClientOption, func(), error) {
	scopes := []string{bigqueryapi.BigqueryInsertdataScope}
	if !c.hasEffectiveSettings() {
		return zeroFlagAmbientOptions(ctx, scopes, "bigquerystorage", extraOpts)
	}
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
// caller/test extraOpts. Each returned option slice owns a single client's
// credential lifecycle and must not be shared concurrently across multiple
// client constructors. When scopes is empty, it defaults to
// devstorage.read_only. When c.IsZero() is true and
// GOOGLE_CLOUD_UNIVERSE_DOMAIN is unset, it returns extraOpts unchanged if
// extraOpts supplies an auth/transport override, or otherwise attaches lazily
// policy-validated ambient ADC options while leaving the endpoint unset.
func (c *Config) StorageOptions(ctx context.Context, scopes []string, extraOpts ...option.ClientOption) ([]option.ClientOption, func(), error) {
	if len(scopes) == 0 {
		scopes = []string{defaultStorageReadOnlyScope}
	}
	if !c.hasEffectiveSettings() {
		return zeroFlagAmbientOptions(ctx, scopes, "storage", extraOpts)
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
