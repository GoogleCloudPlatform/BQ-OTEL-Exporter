// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package cliauth provides shared enterprise Google Cloud authentication and
// service-endpoint flags (using Go's single-dash -flag convention) for the
// BigQuery OpenTelemetry operator CLIs.
package cliauth // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"

import (
	"context"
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

	"cloud.google.com/go/auth/credentials"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	htransport "google.golang.org/api/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
)

const (
	defaultStorageReadOnlyScope = "https://www.googleapis.com/auth/devstorage.read_only"
	cloudPlatformScope          = "https://www.googleapis.com/auth/cloud-platform"
	maxCredentialsFileBytes     = 1 << 20 // 1 MiB upper bound for credentials JSON files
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

func newImpersonationHTTPClient(ctx context.Context, opts ...option.ClientOption) (*http.Client, func(), error) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, nil, errors.New("default HTTP transport is not configurable")
	}
	base := defaultTransport.Clone()
	rt, err := htransport.NewTransport(ctx, base, opts...)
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
	return &http.Client{Transport: rt}, base.CloseIdleConnections, nil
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
}

// RegisterFlags registers the shared single-dash authentication and endpoint
// flags on fs and returns the bound *Config.
func RegisterFlags(fs *flag.FlagSet) *Config {
	var cfg Config
	cfg.RegisterFlags(fs)
	return &cfg
}

// RegisterFlags registers the shared single-dash authentication and endpoint
// flags on fs, binding them to c.
func (c *Config) RegisterFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.CredentialsFile, "credentials-file", "", "Path to a Google credentials JSON file (mutually exclusive with -impersonate-service-account)")
	fs.StringVar(&c.ImpersonateServiceAccount, "impersonate-service-account", "", "Target service account email to impersonate using ambient Application Default Credentials")
	fs.StringVar(&c.QuotaProject, "quota-project", "", "Google Cloud project ID billed for API quota")
	fs.StringVar(&c.UniverseDomain, "universe-domain", "", "Google Cloud universe domain override (default googleapis.com)")
	fs.StringVar(&c.BigQueryEndpoint, "bigquery-endpoint", "", "Custom BigQuery API endpoint (https://host[:port][/path] or loopback http://127.0.0.1:port)")
	fs.StringVar(&c.StorageEndpoint, "storage-endpoint", "", "Custom Cloud Storage API endpoint (https://host[:port][/path] or loopback http://127.0.0.1:port)")
}

// IsZero reports whether no authentication or endpoint flag was set.
func (c Config) IsZero() bool {
	return strings.TrimSpace(c.CredentialsFile) == "" &&
		strings.TrimSpace(c.ImpersonateServiceAccount) == "" &&
		strings.TrimSpace(c.QuotaProject) == "" &&
		strings.TrimSpace(c.UniverseDomain) == "" &&
		strings.TrimSpace(c.BigQueryEndpoint) == "" &&
		strings.TrimSpace(c.StorageEndpoint) == ""
}

// Validate checks all configured flags synchronously before any network client
// is opened.
func (c Config) Validate() error {
	_, _, _, _, err := c.resolveAndValidate([]string{cloudPlatformScope})
	return err
}

type parsedEndpoint struct {
	origin       string
	bqRESTURL    string
	storageURL   string
	grpcTarget   string
	loopbackHTTP bool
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

func (c Config) resolveAndValidate(scopes []string) (
	effectiveUniverse string,
	credData []byte,
	bqEP *parsedEndpoint,
	storageEP *parsedEndpoint,
	err error,
) {
	var errs []error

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

	rawExplicitUniverse := strings.TrimSpace(c.UniverseDomain)
	if c.UniverseDomain != "" && rawExplicitUniverse == "" {
		errs = append(errs, errors.New("invalid -universe-domain: value must not be blank"))
	} else if rawExplicitUniverse != "" && !universeDomainPattern.MatchString(rawExplicitUniverse) {
		errs = append(errs, fmt.Errorf("invalid -universe-domain %q: expected a bare domain name such as googleapis.com", c.UniverseDomain))
	}
	explicitUniverse := strings.ToLower(rawExplicitUniverse)
	effectiveUniverse = explicitUniverse

	if c.BigQueryEndpoint != "" {
		ep, epErr := parseAndValidateEndpoint("-bigquery-endpoint", c.BigQueryEndpoint)
		if epErr != nil {
			errs = append(errs, epErr)
		} else {
			bqEP = &ep
		}
	}
	if c.StorageEndpoint != "" {
		ep, epErr := parseAndValidateEndpoint("-storage-endpoint", c.StorageEndpoint)
		if epErr != nil {
			errs = append(errs, epErr)
		} else {
			storageEP = &ep
		}
	}

	if credFile != "" && !strings.ContainsRune(c.CredentialsFile, 0) {
		valAudience := "https://bigquery." + defaultUniverse(effectiveUniverse)
		switch {
		case bqEP != nil:
			valAudience = bqEP.origin
		case storageEP != nil:
			valAudience = storageEP.origin
		}
		data, fileUniverse, credErr := readAndValidateCredentialsFile(credFile, scopes, rawExplicitUniverse, valAudience)
		if credErr != nil {
			errs = append(errs, credErr)
		} else {
			credData = data
			if fileUniverse != "" {
				effectiveUniverse = fileUniverse
			}
		}
	}

	if len(errs) > 0 {
		return "", nil, nil, nil, errors.Join(errs...)
	}
	return effectiveUniverse, credData, bqEP, storageEP, nil
}

func readBoundedCredentialsFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("reading -credentials-file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("reading -credentials-file %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("reading -credentials-file %q: path is a directory", path)
	}
	if info.Size() > maxCredentialsFileBytes {
		return nil, fmt.Errorf("reading -credentials-file %q: file size %d exceeds maximum size of %d bytes",
			path, info.Size(), maxCredentialsFileBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCredentialsFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading -credentials-file %q: %w", path, err)
	}
	if int64(len(data)) > maxCredentialsFileBytes {
		return nil, fmt.Errorf("reading -credentials-file %q: content exceeds maximum size of %d bytes",
			path, maxCredentialsFileBytes)
	}
	return data, nil
}

func readAndValidateCredentialsFile(path string, scopes []string, explicitUniverse, stsAudience string) ([]byte, string, error) {
	data, err := readBoundedCredentialsFile(path)
	if err != nil {
		return nil, "", err
	}
	var header struct {
		Type           string `json:"type"`
		UniverseDomain string `json:"universe_domain"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return nil, "", fmt.Errorf("parsing -credentials-file %q: %w", path, err)
	}
	if header.Type == "" {
		return nil, "", fmt.Errorf("-credentials-file %q is missing required \"type\" field", path)
	}
	credType := credentials.CredType(header.Type)
	if !slices.Contains(supportedCredentialTypes, credType) {
		return nil, "", fmt.Errorf("-credentials-file %q has unsupported type %q; supported types: %v",
			path, header.Type, supportedCredentialTypes)
	}
	fileUniverse := strings.TrimSpace(header.UniverseDomain)
	if fileUniverse != "" && !universeDomainPattern.MatchString(fileUniverse) {
		return nil, "", fmt.Errorf("-credentials-file %q contains invalid universe_domain %q", path, header.UniverseDomain)
	}
	if explicitUniverse != "" && fileUniverse != "" && !strings.EqualFold(explicitUniverse, fileUniverse) {
		return nil, "", fmt.Errorf("-universe-domain %q conflicts with universe_domain %q in -credentials-file %q",
			explicitUniverse, fileUniverse, path)
	}
	effectiveUniverse := strings.ToLower(explicitUniverse)
	if fileUniverse != "" {
		effectiveUniverse = fileUniverse
	}
	if len(scopes) == 0 {
		scopes = []string{cloudPlatformScope}
	}
	creds, err := credentials.NewCredentialsFromJSON(credType, data, &credentials.DetectOptions{
		Scopes:           scopes,
		STSAudience:      stsAudience,
		UseSelfSignedJWT: true,
		UniverseDomain:   effectiveUniverse,
	})
	if err != nil {
		return nil, "", fmt.Errorf("validating -credentials-file %q: %w", path, err)
	}
	credUniverse, err := creds.UniverseDomain(context.Background())
	if err != nil {
		return nil, "", fmt.Errorf("validating -credentials-file %q universe_domain: %w", path, err)
	}
	if effectiveUniverse != "" && !strings.EqualFold(effectiveUniverse, credUniverse) {
		if explicitUniverse != "" {
			return nil, "", fmt.Errorf("-universe-domain %q conflicts with universe_domain %q in -credentials-file %q",
				explicitUniverse, credUniverse, path)
		}
		return nil, "", fmt.Errorf("-credentials-file %q universe_domain %q conflicts with resolved universe_domain %q",
			path, fileUniverse, credUniverse)
	}
	return data, fileUniverse, nil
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

	return parsedEndpoint{
		origin:       scheme + "://" + u.Host,
		bqRESTURL:    bqU.String(),
		storageURL:   strings.TrimRight(stU.String(), "/"),
		grpcTarget:   grpcTarget,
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
		if typ := reflect.TypeOf(opt); typ != nil {
			switch typ.Name() {
			case "withoutAuthentication", "withAuthCredentials", "withTokenSource",
				"withCredFile", "withAuthCredentialsFile", "withCredentialsJSON",
				"withAuthCredentialsJSON", "withCredentials", "withAPIKey":
				return true
			}
		}
	}
	return false
}

func (c Config) buildAuthOptions(
	ctx context.Context,
	scopes []string,
	stsAudience string,
	effectiveUniverse string,
	credData []byte,
	extraHasAuth bool,
) ([]option.ClientOption, func(), error) {
	var (
		opts     []option.ClientOption
		cleanups []func()
	)
	runCleanup := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	impersonateSA := strings.TrimSpace(c.ImpersonateServiceAccount)
	explicitAuth := len(credData) > 0 || impersonateSA != ""

	switch {
	case impersonateSA != "":
		sourceCreds, closeSource, err := googlehttp.Credentials(credentials.DetectOptions{
			Scopes:           []string{cloudPlatformScope},
			UseSelfSignedJWT: true,
			UniverseDomain:   effectiveUniverse,
		}, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("loading source credentials for impersonation: %w", err)
		}
		cleanups = append(cleanups, closeSource)

		sourceOpts := []option.ClientOption{option.WithAuthCredentials(sourceCreds)}
		if effectiveUniverse != "" {
			sourceOpts = append(sourceOpts, option.WithUniverseDomain(effectiveUniverse))
		}
		iamClient, closeIAMTransport, err := newImpersonationHTTPClient(ctx, sourceOpts...)
		if err != nil {
			runCleanup()
			return nil, nil, fmt.Errorf("creating IAM Credentials HTTP client: %w", err)
		}
		cleanups = append(cleanups, closeIAMTransport)

		lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
		cleanups = append(cleanups, cancelLifetime)

		impCreds := googlehttp.ImpersonatedCredentials(lifetimeCtx, sourceCreds, iamClient, impersonateSA, nil, scopes)
		opts = append(opts, option.WithAuthCredentials(impCreds), option.WithScopes(scopes...))

	case explicitAuth || !extraHasAuth:
		creds, closeCreds, err := googlehttp.Credentials(credentials.DetectOptions{
			Scopes:           scopes,
			STSAudience:      stsAudience,
			UseSelfSignedJWT: true,
			UniverseDomain:   effectiveUniverse,
		}, credData)
		if err != nil {
			return nil, nil, fmt.Errorf("loading credentials: %w", err)
		}
		cleanups = append(cleanups, closeCreds)
		opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))
	}

	if qp := strings.TrimSpace(c.QuotaProject); qp != "" {
		opts = append(opts, option.WithQuotaProject(qp))
	}
	if effectiveUniverse != "" {
		opts = append(opts, option.WithUniverseDomain(effectiveUniverse))
	}
	return opts, runCleanup, nil
}

// BigQueryRESTOptions returns client options (and an owned-transport cleanup
// callback) for BigQuery REST v2 clients, followed by any caller/test
// extraOpts. When c.IsZero() is true, it returns extraOpts unchanged.
func (c Config) BigQueryRESTOptions(ctx context.Context, extraOpts ...option.ClientOption) ([]option.ClientOption, func(), error) {
	if c.IsZero() {
		if len(extraOpts) == 0 {
			return nil, func() {}, nil
		}
		return slices.Clone(extraOpts), func() {}, nil
	}
	scopes := []string{bigqueryapi.BigqueryScope}
	effectiveUniverse, credData, bqEP, _, err := c.resolveAndValidate(scopes)
	if err != nil {
		return nil, nil, err
	}
	stsAudience := "https://bigquery." + defaultUniverse(effectiveUniverse)
	if bqEP != nil {
		stsAudience = bqEP.origin
	}
	opts, cleanup, err := c.buildAuthOptions(ctx, scopes, stsAudience, effectiveUniverse, credData, sliceHasAuthOption(extraOpts))
	if err != nil {
		return nil, nil, err
	}
	switch {
	case bqEP != nil:
		opts = append(opts, option.WithEndpoint(bqEP.bqRESTURL))
	case isNonDefaultUniverse(effectiveUniverse):
		opts = append(opts, option.WithEndpoint("https://bigquery."+strings.ToLower(effectiveUniverse)+"/bigquery/v2/"))
	}
	opts = append(opts, extraOpts...)
	return opts, cleanup, nil
}

// BigQueryWriteOptions returns client options (and an owned-transport cleanup
// callback) for BigQuery Storage Write API gRPC clients, followed by any
// caller/test extraOpts. When c.IsZero() is true, it returns extraOpts
// unchanged (preserving nil when extraOpts is empty).
func (c Config) BigQueryWriteOptions(ctx context.Context, extraOpts ...option.ClientOption) ([]option.ClientOption, func(), error) {
	if c.IsZero() {
		if len(extraOpts) == 0 {
			return nil, func() {}, nil
		}
		return slices.Clone(extraOpts), func() {}, nil
	}
	scopes := []string{bigqueryapi.BigqueryInsertdataScope}
	effectiveUniverse, credData, bqEP, _, err := c.resolveAndValidate(scopes)
	if err != nil {
		return nil, nil, err
	}
	stsAudience := "https://bigquerystorage." + defaultUniverse(effectiveUniverse)
	if bqEP != nil {
		stsAudience = bqEP.origin
	}
	opts, cleanup, err := c.buildAuthOptions(ctx, scopes, stsAudience, effectiveUniverse, credData, sliceHasAuthOption(extraOpts))
	if err != nil {
		return nil, nil, err
	}
	if bqEP != nil {
		opts = append(opts, option.WithEndpoint(bqEP.grpcTarget))
		if bqEP.loopbackHTTP {
			opts = append(opts, option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())))
		}
	}
	opts = append(opts, extraOpts...)
	return opts, cleanup, nil
}

// StorageOptions returns client options (and an owned-transport cleanup
// callback) for Google Cloud Storage JSON API HTTP clients, followed by any
// caller/test extraOpts. When scopes is empty, it defaults to
// devstorage.read_only. When c.IsZero() is true, it returns extraOpts unchanged.
func (c Config) StorageOptions(ctx context.Context, scopes []string, extraOpts ...option.ClientOption) ([]option.ClientOption, func(), error) {
	if len(scopes) == 0 {
		scopes = []string{defaultStorageReadOnlyScope}
	}
	if c.IsZero() {
		if len(extraOpts) == 0 {
			return nil, func() {}, nil
		}
		return slices.Clone(extraOpts), func() {}, nil
	}
	effectiveUniverse, credData, _, storageEP, err := c.resolveAndValidate(scopes)
	if err != nil {
		return nil, nil, err
	}
	stsAudience := "https://storage." + defaultUniverse(effectiveUniverse)
	if storageEP != nil {
		stsAudience = storageEP.origin
	}
	opts, cleanup, err := c.buildAuthOptions(ctx, scopes, stsAudience, effectiveUniverse, credData, sliceHasAuthOption(extraOpts))
	if err != nil {
		return nil, nil, err
	}
	switch {
	case storageEP != nil:
		opts = append(opts, option.WithEndpoint(storageEP.storageURL))
	case isNonDefaultUniverse(effectiveUniverse):
		opts = append(opts, option.WithEndpoint("https://storage."+strings.ToLower(effectiveUniverse)))
	}
	opts = append(opts, extraOpts...)
	return opts, cleanup, nil
}
