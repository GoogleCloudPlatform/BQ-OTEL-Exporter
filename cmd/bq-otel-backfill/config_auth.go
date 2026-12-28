// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	htransport "google.golang.org/api/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
)

const (
	gcsReadOnlyScope                         = "https://www.googleapis.com/auth/devstorage.read_only"
	cloudPlatformScope                       = "https://www.googleapis.com/auth/cloud-platform"
	defaultUniverseDomain                    = "googleapis.com"
	maxCredentialsFileBytes                  = 1 << 20 // 1 MiB bounded credentials.file read
	maxNestedCredentialDepth                 = 8
	customImpersonationResponseHeaderTimeout = 30 * time.Second
	customImpersonationClientTimeout         = 60 * time.Second
)

var (
	yamlSupportedCredentialTypes = []credentials.CredType{
		credentials.ServiceAccount,
		credentials.AuthorizedUser,
		credentials.ExternalAccount,
		credentials.ExternalAccountAuthorizedUser,
		credentials.ImpersonatedServiceAccount,
		credentials.GDCHServiceAccount,
	}
	yamlServiceAccountPattern = regexp.MustCompile(`^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	yamlUniverseDomainPattern = regexp.MustCompile(`^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$`)

	// customImpersonationTransport allows tests to inject an HTTP transport for
	// delegated or custom impersonation calls.
	customImpersonationTransport    func() http.RoundTripper
	newCustomImpersonationTransport = htransport.NewTransport
)

// yamlAuthExtras captures exporter YAML authentication and endpoint settings
// that do not have direct equivalents in cliauth.Config flags.
type yamlAuthExtras struct {
	inlineCredsJSON            []byte
	inlineCredsUniverse        string
	inlineNestedSourceUniverse string
	impersonateDelegates       []string
	stsAudience                string
	endpointInsecure           bool
	endpointWithoutAuth        bool
	configuredUniverse         string
	universeSource             string
	useCustomAuthForStore      bool
	useCustomAuthForWrite      bool
}

type inspectedCreds struct {
	credType             credentials.CredType
	effectiveUniverse    string
	nestedSourceUniverse string
	hasGDCH              bool
}

type parsedBackfillEndpoint struct {
	storageURL   string
	grpcTarget   string
	hasPath      bool
	loopbackHTTP bool
}

// applyYAMLAuthAndEndpoint merges credentials.* and endpoint.* from exp into
// authFlags while respecting explicit CLI flag overrides in visited.
func applyYAMLAuthAndEndpoint(exp *bigqueryexporter.Config, authFlags *cliauth.Config, visited map[string]bool) (*yamlAuthExtras, error) {
	extras := &yamlAuthExtras{}
	if exp == nil {
		return extras, nil
	}

	if !visited["quota-project"] && exp.Credentials.QuotaProject != "" {
		authFlags.QuotaProject = exp.Credentials.QuotaProject
	}

	if err := resolveAndMergeUniverseDomain(exp, authFlags, visited, extras); err != nil {
		return nil, err
	}

	// credentials.sts_audience has no CLI flag equivalent, so validate and
	// propagate it whenever present in YAML across all auth paths (inline JSON,
	// credentials.file, single-hop or delegated impersonation, and ambient ADC).
	if exp.Credentials.STSAudience != "" {
		aud := strings.TrimSpace(exp.Credentials.STSAudience)
		if aud == "" || hasASCIIControl(exp.Credentials.STSAudience) || strings.ContainsAny(exp.Credentials.STSAudience, " \t\r\n") {
			return nil, errors.New("invalid credentials.sts_audience: must not be blank or contain whitespace or control characters")
		}
		extras.stsAudience = aud
		extras.useCustomAuthForStore = true
		extras.useCustomAuthForWrite = true
	}

	cliAuthExplicit := visited["credentials-file"] || visited["impersonate-service-account"]
	if !cliAuthExplicit {
		creds := exp.Credentials
		sources := 0
		if creds.File != "" {
			sources++
		}
		if creds.JSON != "" {
			sources++
		}
		if creds.ImpersonateServiceAccount != "" {
			sources++
		}
		if sources > 1 {
			return nil, errors.New("credentials.file, credentials.json, and credentials.impersonate_service_account are mutually exclusive")
		}
		if len(creds.ImpersonateDelegates) > 0 && creds.ImpersonateServiceAccount == "" {
			return nil, errors.New("credentials.impersonate_delegates requires credentials.impersonate_service_account")
		}
		for _, rawDelegate := range creds.ImpersonateDelegates {
			delegate := strings.TrimSpace(rawDelegate)
			if delegate == "" || delegate != rawDelegate || !yamlServiceAccountPattern.MatchString(delegate) {
				return nil, fmt.Errorf("invalid credentials.impersonate_delegates entry %q: expected a service account email", rawDelegate)
			}
		}
		if creds.File != "" {
			authFlags.CredentialsFile = creds.File
			// Enforce bounded <= 1 MiB regular-file read and GDCH sts_audience
			// requirement upfront so invalid YAML credentials fail with exit 2.
			fileData, err := readBoundedCredentialsFile(creds.File)
			if err != nil {
				return nil, err
			}
			if _, err := inspectAndValidateCredentialsJSON(
				fileData,
				fmt.Sprintf("credentials.file %q", creds.File),
				false,
				extras.configuredUniverse,
				extras.universeSource,
				extras.stsAudience,
			); err != nil {
				return nil, err
			}
		}
		if creds.ImpersonateServiceAccount != "" {
			authFlags.ImpersonateServiceAccount = creds.ImpersonateServiceAccount
			if len(creds.ImpersonateDelegates) > 0 {
				extras.impersonateDelegates = slices.Clone(creds.ImpersonateDelegates)
				extras.useCustomAuthForStore = true
				extras.useCustomAuthForWrite = true
			}
		}
		if creds.JSON != "" {
			raw := []byte(creds.JSON)
			inspected, err := inspectAndValidateCredentialsJSON(
				raw,
				"credentials.json",
				true,
				extras.configuredUniverse,
				extras.universeSource,
				extras.stsAudience,
			)
			if err != nil {
				return nil, err
			}
			extras.inlineCredsJSON = raw
			extras.inlineCredsUniverse = inspected.effectiveUniverse
			extras.inlineNestedSourceUniverse = inspected.nestedSourceUniverse
			extras.useCustomAuthForStore = true
			extras.useCustomAuthForWrite = true
		}
	}

	if !visited["bigquery-endpoint"] {
		ep := exp.Endpoint
		if ep.HasTLSConfig() {
			return nil, errors.New("endpoint.tls is set, which bq-otel-backfill does not support; pass -bigquery-endpoint to override the endpoint block")
		}
		if (ep.Insecure || ep.WithoutAuthentication) && ep.URL == "" {
			return nil, errors.New("endpoint.insecure and endpoint.without_authentication require endpoint.url")
		}
		if ep.URL != "" {
			authFlags.BigQueryEndpoint = ep.URL
			if ep.Insecure || ep.WithoutAuthentication {
				if err := requireLoopbackEndpoint(ep.URL); err != nil {
					return nil, err
				}
				extras.endpointInsecure = ep.Insecure
				extras.endpointWithoutAuth = ep.WithoutAuthentication
				if ep.WithoutAuthentication {
					extras.useCustomAuthForWrite = true
				}
			}
		}
	}

	return extras, nil
}

func resolveAndMergeUniverseDomain(
	exp *bigqueryexporter.Config,
	authFlags *cliauth.Config,
	visited map[string]bool,
	extras *yamlAuthExtras,
) error {
	yamlRaw := exp.Credentials.UniverseDomain
	yamlUniverse := strings.TrimSpace(yamlRaw)
	if yamlRaw != "" && (yamlUniverse == "" || !yamlUniverseDomainPattern.MatchString(yamlUniverse)) {
		return fmt.Errorf("invalid credentials.universe_domain %q: expected a DNS domain such as googleapis.com", yamlRaw)
	}

	if visited["universe-domain"] {
		cliUniverse := strings.TrimSpace(authFlags.UniverseDomain)
		if cliUniverse != "" {
			extras.configuredUniverse = cliUniverse
			extras.universeSource = "-universe-domain"
		}
		return nil
	}

	envRaw := os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN")
	envUniverse := strings.TrimSpace(envRaw)
	if envRaw != "" && (envUniverse == "" || !yamlUniverseDomainPattern.MatchString(envUniverse)) {
		return fmt.Errorf("invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN %q: expected a DNS domain such as googleapis.com", envRaw)
	}
	if yamlUniverse != "" && envUniverse != "" && !strings.EqualFold(yamlUniverse, envUniverse) {
		return fmt.Errorf("credentials.universe_domain %q conflicts with GOOGLE_CLOUD_UNIVERSE_DOMAIN %q", yamlUniverse, envUniverse)
	}
	if yamlUniverse != "" {
		authFlags.UniverseDomain = yamlUniverse
		extras.configuredUniverse = yamlUniverse
		extras.universeSource = "credentials.universe_domain"
		return nil
	}
	if envUniverse != "" {
		extras.configuredUniverse = envUniverse
		extras.universeSource = "GOOGLE_CLOUD_UNIVERSE_DOMAIN"
	}
	return nil
}

// wrapCredentialsReadError avoids duplicating path when err already wraps an
// *fs.PathError (aliased as *os.PathError) carrying the same path, while
// retaining the requested path for path-less or mismatched-path errors.
func wrapCredentialsReadError(path string, err error) error {
	if err == nil {
		return nil
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) && pathErr.Path == path {
		return fmt.Errorf("reading credentials file: %w", err)
	}
	return fmt.Errorf("reading credentials file %q: %w", path, err)
}

func readBoundedCredentialsReader(path string, r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, wrapCredentialsReadError(path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("reading credentials file %q: content exceeds maximum size of %d bytes",
			path, maxBytes)
	}
	return data, nil
}

func readBoundedCredentialsFile(path string) ([]byte, error) {
	return readBoundedCredentialsFileWithHooks(path, os.Stat, os.Open)
}

func readBoundedCredentialsFileWithHooks(
	path string,
	statFn func(string) (os.FileInfo, error),
	openFn func(string) (*os.File, error),
) ([]byte, error) {
	info, err := statFn(path)
	if err != nil {
		return nil, wrapCredentialsReadError(path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("reading credentials file %q: not a regular file", path)
	}
	if info.Size() > maxCredentialsFileBytes {
		return nil, fmt.Errorf("reading credentials file %q: file size %d exceeds maximum size of %d bytes",
			path, info.Size(), maxCredentialsFileBytes)
	}
	f, err := openFn(path)
	if err != nil {
		return nil, wrapCredentialsReadError(path, err)
	}
	defer func() { _ = f.Close() }()
	fInfo, err := f.Stat()
	if err != nil {
		return nil, wrapCredentialsReadError(path, err)
	}
	if !fInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("reading credentials file %q: not a regular file", path)
	}
	return readBoundedCredentialsReader(path, f, maxCredentialsFileBytes)
}

func inspectNestedSourceCredentials(raw json.RawMessage, label string, redactDetail bool, depth int) (universe string, hasGDCH bool, err error) {
	trimmedRaw := bytes.TrimSpace(raw)
	if len(trimmedRaw) == 0 || bytes.Equal(trimmedRaw, []byte("null")) {
		return "", false, nil
	}
	if depth > maxNestedCredentialDepth {
		return "", false, fmt.Errorf("invalid %s: source_credentials nesting exceeds maximum depth of %d", label, maxNestedCredentialDepth)
	}
	var nested struct {
		Type              string          `json:"type"`
		UniverseDomain    string          `json:"universe_domain"`
		SourceCredentials json.RawMessage `json:"source_credentials"`
	}
	if err := json.Unmarshal(trimmedRaw, &nested); err != nil {
		if redactDetail {
			return "", false, fmt.Errorf("invalid %s: source_credentials must be a valid JSON object", label)
		}
		return "", false, fmt.Errorf("parsing %s source_credentials: %w", label, err)
	}
	if nested.Type == "" {
		return "", false, fmt.Errorf(`invalid %s: source_credentials missing required "type" field`, label)
	}
	credType := credentials.CredType(nested.Type)
	if !slices.Contains(yamlSupportedCredentialTypes, credType) {
		return "", false, fmt.Errorf("invalid %s: unsupported source_credentials type %q", label, nested.Type)
	}
	trimmed := strings.TrimSpace(nested.UniverseDomain)
	if nested.UniverseDomain != "" && (trimmed == "" || !yamlUniverseDomainPattern.MatchString(trimmed)) {
		return "", false, fmt.Errorf("%s contains invalid source_credentials universe_domain %q", label, nested.UniverseDomain)
	}
	if credType == credentials.GDCHServiceAccount {
		hasGDCH = true
	}
	if credType == credentials.ImpersonatedServiceAccount {
		deeper, deeperGDCH, err := inspectNestedSourceCredentials(nested.SourceCredentials, label, redactDetail, depth+1)
		if err != nil {
			return "", false, err
		}
		if deeperGDCH {
			hasGDCH = true
		}
		if trimmed != "" && deeper != "" && !strings.EqualFold(trimmed, deeper) {
			return "", false, fmt.Errorf("%s source_credentials universe_domain %q conflicts with nested universe_domain %q",
				label, trimmed, deeper)
		}
		if trimmed == "" {
			return deeper, hasGDCH, nil
		}
	}
	return trimmed, hasGDCH, nil
}

func inspectAndValidateCredentialsJSON(
	data []byte,
	label string,
	redactDetail bool,
	configuredUniverse string,
	universeSrc string,
	stsAudience string,
) (inspectedCreds, error) {
	var header struct {
		Type              string          `json:"type"`
		UniverseDomain    string          `json:"universe_domain"`
		SourceCredentials json.RawMessage `json:"source_credentials"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		if redactDetail {
			return inspectedCreds{}, fmt.Errorf("invalid %s: must be a valid JSON object", label)
		}
		return inspectedCreds{}, fmt.Errorf("parsing %s: %w", label, err)
	}
	if header.Type == "" {
		return inspectedCreds{}, fmt.Errorf(`invalid %s: missing required "type" field`, label)
	}
	credType := credentials.CredType(header.Type)
	if !slices.Contains(yamlSupportedCredentialTypes, credType) {
		return inspectedCreds{}, fmt.Errorf("invalid %s: unsupported type %q", label, header.Type)
	}

	topUniverse := strings.TrimSpace(header.UniverseDomain)
	if header.UniverseDomain != "" && (topUniverse == "" || !yamlUniverseDomainPattern.MatchString(topUniverse)) {
		return inspectedCreds{}, fmt.Errorf("invalid %s: invalid universe_domain %q", label, header.UniverseDomain)
	}

	fileUniverse := topUniverse
	nestedSourceUniverse := ""
	hasGDCH := credType == credentials.GDCHServiceAccount
	if credType == credentials.ImpersonatedServiceAccount {
		srcUniverse, srcGDCH, err := inspectNestedSourceCredentials(header.SourceCredentials, label, redactDetail, 1)
		if err != nil {
			return inspectedCreds{}, err
		}
		if srcGDCH {
			hasGDCH = true
		}
		if topUniverse != "" && srcUniverse != "" && !strings.EqualFold(topUniverse, srcUniverse) {
			return inspectedCreds{}, fmt.Errorf("%s universe_domain %q conflicts with source_credentials universe_domain %q",
				label, topUniverse, srcUniverse)
		}
		if fileUniverse == "" && srcUniverse != "" {
			fileUniverse = srcUniverse
			nestedSourceUniverse = srcUniverse
		}
	}

	if hasGDCH && stsAudience == "" {
		return inspectedCreds{}, fmt.Errorf(`%s with type %q requires credentials.sts_audience`, label, credentials.GDCHServiceAccount)
	}
	if configuredUniverse != "" && fileUniverse != "" && !strings.EqualFold(configuredUniverse, fileUniverse) {
		return inspectedCreds{}, backfillUniverseConflictError(configuredUniverse, universeSrc, fileUniverse, label)
	}

	// Keep DetectOptions.UniverseDomain empty so cloud.google.com/go/auth reports
	// the credential's own universe_domain instead of echoing the caller's flag,
	// YAML, or environment value.
	creds, err := credentials.NewCredentialsFromJSON(credType, data, &credentials.DetectOptions{
		Scopes:           []string{cloudPlatformScope},
		STSAudience:      stsAudience,
		UseSelfSignedJWT: true,
	})
	if err != nil {
		if redactDetail {
			return inspectedCreds{}, fmt.Errorf("invalid %s: failed to parse credentials", label)
		}
		return inspectedCreds{}, fmt.Errorf("validating %s: %w", label, err)
	}
	credUniverse, err := creds.UniverseDomain(context.Background())
	if err != nil {
		if redactDetail {
			return inspectedCreds{}, fmt.Errorf("invalid %s: failed to resolve universe_domain", label)
		}
		return inspectedCreds{}, fmt.Errorf("validating %s universe_domain: %w", label, err)
	}
	if nestedSourceUniverse != "" {
		credUniverse = nestedSourceUniverse
	}
	if configuredUniverse != "" && !strings.EqualFold(configuredUniverse, credUniverse) {
		return inspectedCreds{}, backfillUniverseConflictError(configuredUniverse, universeSrc, credUniverse, label)
	}
	if fileUniverse != "" && !strings.EqualFold(fileUniverse, credUniverse) {
		return inspectedCreds{}, fmt.Errorf("%s universe_domain %q conflicts with resolved universe_domain %q",
			label, fileUniverse, credUniverse)
	}
	effectiveUniverse := fileUniverse
	if effectiveUniverse == "" && configuredUniverse != "" {
		effectiveUniverse = credUniverse
	}
	return inspectedCreds{
		credType:             credType,
		effectiveUniverse:    effectiveUniverse,
		nestedSourceUniverse: nestedSourceUniverse,
		hasGDCH:              hasGDCH,
	}, nil
}

func backfillUniverseConflictError(configuredUniverse, universeSrc, credUniverse, credLabel string) error {
	srcName := universeSrc
	if srcName == "" {
		srcName = "configured universe_domain"
	}
	if credLabel != "" {
		return fmt.Errorf("%s %q conflicts with universe_domain %q in %s", srcName, configuredUniverse, credUniverse, credLabel)
	}
	if universeSrc == "" {
		return fmt.Errorf("configured universe_domain %q conflicts with credentials universe_domain %q (set -universe-domain, credentials.universe_domain, or GOOGLE_CLOUD_UNIVERSE_DOMAIN to match)",
			configuredUniverse, credUniverse)
	}
	return fmt.Errorf("%s %q conflicts with credentials universe_domain %q", srcName, configuredUniverse, credUniverse)
}

func gdchCredentialsPolicy(stsAudience string) googlehttp.CredentialsPolicy {
	if stsAudience != "" {
		return nil
	}
	return func(credType credentials.CredType, _ []byte) error {
		if credType == credentials.GDCHServiceAccount {
			return fmt.Errorf(`credentials with type %q require credentials.sts_audience`, credentials.GDCHServiceAccount)
		}
		return nil
	}
}

func requireLoopbackEndpoint(raw string) error {
	candidate := strings.TrimSpace(raw)
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return errors.New("invalid endpoint.url: malformed endpoint URL")
	}
	if isLoopbackHost(u.Hostname()) {
		return nil
	}
	return errors.New("endpoint.insecure and endpoint.without_authentication are only allowed for loopback endpoints")
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func parseBackfillEndpoint(flagName, raw string) (parsedBackfillEndpoint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasASCIIControl(raw) || strings.ContainsRune(trimmed, ' ') {
		return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: endpoint must not be blank or contain whitespace or control characters", flagName)
	}
	if strings.ContainsRune(trimmed, '\\') {
		return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: backslash is not permitted in endpoint URL", flagName)
	}

	candidate := trimmed
	if !strings.Contains(trimmed, "://") {
		if strings.ContainsRune(trimmed, '@') {
			return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: userinfo is not permitted in endpoint URL", flagName)
		}
		if strings.ContainsAny(trimmed, "/?#") {
			return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: bare host:port endpoint must include https:// when specifying a path or query", flagName)
		}
		host, portStr, err := net.SplitHostPort(trimmed)
		if err != nil || strings.TrimSpace(host) == "" || portStr == "" {
			return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: expected https://host[:port][/path], loopback http://127.0.0.1:port, or host:port", flagName)
		}
		candidate = "https://" + trimmed
	}

	u, err := url.Parse(candidate)
	if err != nil {
		return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: malformed endpoint URL", flagName)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: scheme must be https:// (or http:// for loopback)", flagName)
	}
	if u.User != nil || strings.ContainsRune(trimmed, '@') {
		return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: userinfo is not permitted in endpoint URL", flagName)
	}
	if u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(trimmed, "?#") {
		return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: query parameters and fragments are not permitted in endpoint URL", flagName)
	}
	hostname := u.Hostname()
	if hostname == "" {
		return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: missing host", flagName)
	}
	if portStr := u.Port(); portStr != "" {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: port must be between 1 and 65535", flagName)
		}
	}
	if u.Port() == "" && strings.HasSuffix(u.Host, ":") {
		return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: empty port after colon", flagName)
	}
	loopbackHTTP := false
	if scheme == "http" {
		if !isLoopbackHost(hostname) {
			return parsedBackfillEndpoint{}, fmt.Errorf("invalid %s: plain http:// is only allowed for loopback endpoints", flagName)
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

	stU := *u
	stU.Scheme = scheme
	stPath := strings.TrimRight(stU.Path, "/")
	stPath = strings.TrimSuffix(stPath, "/storage/v1")
	stU.Path = stPath
	stU.RawPath = ""

	return parsedBackfillEndpoint{
		storageURL:   strings.TrimRight(stU.String(), "/"),
		grpcTarget:   grpcTarget,
		hasPath:      (u.Path != "" && u.Path != "/") || u.RawPath != "",
		loopbackHTTP: loopbackHTTP,
	}, nil
}

func defaultUniverseOr(u string) string {
	if u == "" {
		return defaultUniverseDomain
	}
	return u
}

func isNonDefaultUniverseDomain(u string) bool {
	return u != "" && !strings.EqualFold(u, defaultUniverseDomain)
}

func wrapBackfillCredentialUniverse(creds *auth.Credentials, universe string) *auth.Credentials {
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

func hasAuthClientOption(opts []option.ClientOption) bool {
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

func validateResolvedUniverse(
	ctx context.Context,
	creds *auth.Credentials,
	effectiveUniverse string,
	configuredUniverse string,
	universeSrc string,
	credLabel string,
) (string, error) {
	credUniverse, err := creds.UniverseDomain(ctx)
	if err != nil {
		if credLabel == "credentials.json" {
			return "", errors.New("resolving credentials.json universe_domain failed")
		}
		return "", fmt.Errorf("resolving credentials universe_domain: %w", err)
	}
	expected := defaultUniverseOr(effectiveUniverse)
	if !strings.EqualFold(expected, credUniverse) {
		configured := expected
		if configuredUniverse != "" {
			configured = configuredUniverse
		}
		return "", backfillUniverseConflictError(configured, universeSrc, credUniverse, credLabel)
	}
	if effectiveUniverse != "" {
		return credUniverse, nil
	}
	return "", nil
}

func resolveStorageClientOptions(
	ctx context.Context,
	authFlags *cliauth.Config,
	extras *yamlAuthExtras,
	extraOpts ...option.ClientOption,
) ([]option.ClientOption, func(), error) {
	if extras == nil || !extras.useCustomAuthForStore {
		return authFlags.StorageOptions(ctx, nil, extraOpts...)
	}
	return buildCustomClientOptions(ctx, authFlags, extras, []string{gcsReadOnlyScope}, false, extraOpts)
}

func resolveWriteClientOptions(
	ctx context.Context,
	authFlags *cliauth.Config,
	extras *yamlAuthExtras,
	extraOpts ...option.ClientOption,
) ([]option.ClientOption, func(), error) {
	if extras == nil || !extras.useCustomAuthForWrite {
		// Preserve all standard credentials (-credentials-file, YAML
		// credentials.file, single-hop impersonation, ambient ADC) when YAML
		// requests loopback endpoint.insecure: true without custom auth extras.
		if extras != nil && extras.endpointInsecure {
			insecureOpt := option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials()))
			merged := make([]option.ClientOption, 0, len(extraOpts)+1)
			merged = append(merged, insecureOpt)
			merged = append(merged, extraOpts...)
			return authFlags.BigQueryWriteOptions(ctx, merged...)
		}
		return authFlags.BigQueryWriteOptions(ctx, extraOpts...)
	}
	return buildCustomClientOptions(ctx, authFlags, extras, []string{bigqueryapi.BigqueryInsertdataScope}, true, extraOpts)
}

func hardenCustomImpersonationTransport(base *http.Transport, responseHeaderTimeout time.Duration) {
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
			responseHeaderTimeout = customImpersonationResponseHeaderTimeout
		}
		base.ResponseHeaderTimeout = responseHeaderTimeout
	}
}

func newCustomImpersonationHTTPClient(ctx context.Context, sourceOpts ...option.ClientOption) (*http.Client, func(), error) {
	return newCustomImpersonationHTTPClientWithTimeouts(
		ctx,
		customImpersonationResponseHeaderTimeout,
		customImpersonationClientTimeout,
		sourceOpts...,
	)
}

func newCustomImpersonationHTTPClientWithTimeouts(
	ctx context.Context,
	responseHeaderTimeout time.Duration,
	clientTimeout time.Duration,
	sourceOpts ...option.ClientOption,
) (*http.Client, func(), error) {
	if responseHeaderTimeout <= 0 {
		responseHeaderTimeout = customImpersonationResponseHeaderTimeout
	}
	if clientTimeout <= 0 {
		clientTimeout = customImpersonationClientTimeout
	}
	var (
		base      http.RoundTripper
		closeBase = func() {}
	)
	if customImpersonationTransport != nil {
		base = customImpersonationTransport()
	}
	if base == nil {
		defaultTransport, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, nil, errors.New("default HTTP transport is not configurable")
		}
		cloned := defaultTransport.Clone()
		hardenCustomImpersonationTransport(cloned, responseHeaderTimeout)
		base = cloned
		closeBase = cloned.CloseIdleConnections
	} else if tr, ok := base.(*http.Transport); ok {
		// Non-*http.Transport values come only from the test-only
		// customImpersonationTransport seam and pass through unhardened.
		cloned := tr.Clone()
		hardenCustomImpersonationTransport(cloned, responseHeaderTimeout)
		base = cloned
		closeBase = cloned.CloseIdleConnections
	}
	rt, err := newCustomImpersonationTransport(ctx, base, sourceOpts...)
	if err != nil {
		closeBase()
		return nil, nil, err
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
	}, closeBase, nil
}

func buildCustomClientOptions(
	ctx context.Context,
	authFlags *cliauth.Config,
	extras *yamlAuthExtras,
	scopes []string,
	forWrite bool,
	extraOpts []option.ClientOption,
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

	resolvedUniverse := extras.configuredUniverse
	policy := gdchCredentialsPolicy(extras.stsAudience)
	impersonateSA := strings.TrimSpace(authFlags.ImpersonateServiceAccount)
	credsFile := strings.TrimSpace(authFlags.CredentialsFile)
	extraHasAuth := hasAuthClientOption(extraOpts)

	switch {
	case forWrite && extras.endpointWithoutAuth:
		opts = append(opts, option.WithoutAuthentication())

	case len(extras.inlineCredsJSON) > 0:
		// Keep DetectOptions.UniverseDomain empty so credentials lacking
		// "universe_domain" are never silently relabeled to a non-default universe.
		creds, closeCreds, err := googlehttp.CredentialsWithPolicy(credentials.DetectOptions{
			Scopes:           scopes,
			STSAudience:      extras.stsAudience,
			UseSelfSignedJWT: true,
		}, extras.inlineCredsJSON, policy)
		if err != nil {
			runCleanup()
			return nil, nil, errors.New("loading credentials.json failed")
		}
		cleanups = append(cleanups, closeCreds)
		if extras.inlineNestedSourceUniverse != "" {
			creds = wrapBackfillCredentialUniverse(creds, extras.inlineNestedSourceUniverse)
		}
		effectiveUniverse := extras.configuredUniverse
		if effectiveUniverse == "" {
			effectiveUniverse = extras.inlineCredsUniverse
		}
		resolvedUniverse, err = validateResolvedUniverse(ctx, creds, effectiveUniverse, extras.configuredUniverse, extras.universeSource, "credentials.json")
		if err != nil {
			runCleanup()
			return nil, nil, err
		}
		opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))

	case impersonateSA != "":
		sourceCreds, closeSource, err := googlehttp.CredentialsWithPolicy(credentials.DetectOptions{
			Scopes:           []string{cloudPlatformScope},
			STSAudience:      extras.stsAudience,
			UseSelfSignedJWT: true,
		}, nil, policy)
		if err != nil {
			runCleanup()
			return nil, nil, fmt.Errorf("loading source credentials for impersonation: %w", err)
		}
		cleanups = append(cleanups, closeSource)

		resolvedUniverse, err = validateResolvedUniverse(ctx, sourceCreds, extras.configuredUniverse, extras.configuredUniverse, extras.universeSource, "")
		if err != nil {
			runCleanup()
			return nil, nil, err
		}

		sourceOpts := []option.ClientOption{option.WithAuthCredentials(sourceCreds)}
		if resolvedUniverse != "" {
			sourceOpts = append(sourceOpts, option.WithUniverseDomain(resolvedUniverse))
		}
		iamClient, closeIAM, err := newCustomImpersonationHTTPClient(ctx, sourceOpts...)
		if err != nil {
			runCleanup()
			return nil, nil, fmt.Errorf("creating IAM Credentials HTTP client: %w", err)
		}
		cleanups = append(cleanups, closeIAM)
		lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
		cleanups = append(cleanups, cancelLifetime)
		impCreds := googlehttp.ImpersonatedCredentials(
			lifetimeCtx, sourceCreds, iamClient,
			impersonateSA, extras.impersonateDelegates, scopes,
		)
		opts = append(opts, option.WithAuthCredentials(impCreds), option.WithScopes(scopes...))

	case credsFile != "":
		data, err := readBoundedCredentialsFile(credsFile)
		if err != nil {
			runCleanup()
			return nil, nil, err
		}
		inspected, err := inspectAndValidateCredentialsJSON(
			data,
			fmt.Sprintf("credentials file %q", credsFile),
			false,
			extras.configuredUniverse,
			extras.universeSource,
			extras.stsAudience,
		)
		if err != nil {
			runCleanup()
			return nil, nil, err
		}
		creds, closeCreds, err := googlehttp.CredentialsWithPolicy(credentials.DetectOptions{
			Scopes:           scopes,
			STSAudience:      extras.stsAudience,
			UseSelfSignedJWT: true,
		}, data, policy)
		if err != nil {
			runCleanup()
			return nil, nil, fmt.Errorf("loading credentials file: %w", err)
		}
		cleanups = append(cleanups, closeCreds)
		if inspected.nestedSourceUniverse != "" {
			creds = wrapBackfillCredentialUniverse(creds, inspected.nestedSourceUniverse)
		}
		effectiveUniverse := extras.configuredUniverse
		if effectiveUniverse == "" {
			effectiveUniverse = inspected.effectiveUniverse
		}
		resolvedUniverse, err = validateResolvedUniverse(ctx, creds, effectiveUniverse, extras.configuredUniverse, extras.universeSource, fmt.Sprintf("credentials file %q", credsFile))
		if err != nil {
			runCleanup()
			return nil, nil, err
		}
		opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))

	case !extraHasAuth:
		creds, closeCreds, err := googlehttp.CredentialsWithPolicy(credentials.DetectOptions{
			Scopes:           scopes,
			STSAudience:      extras.stsAudience,
			UseSelfSignedJWT: true,
		}, nil, policy)
		if err != nil {
			runCleanup()
			return nil, nil, fmt.Errorf("loading credentials: %w", err)
		}
		cleanups = append(cleanups, closeCreds)
		resolvedUniverse, err = validateResolvedUniverse(ctx, creds, extras.configuredUniverse, extras.configuredUniverse, extras.universeSource, "")
		if err != nil {
			runCleanup()
			return nil, nil, err
		}
		opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))
	}

	if qp := strings.TrimSpace(authFlags.QuotaProject); qp != "" {
		opts = append(opts, option.WithQuotaProject(qp))
	}
	if resolvedUniverse != "" {
		opts = append(opts, option.WithUniverseDomain(resolvedUniverse))
	}

	if forWrite {
		if rawEP := strings.TrimSpace(authFlags.BigQueryEndpoint); rawEP != "" {
			ep, err := parseBackfillEndpoint("-bigquery-endpoint", rawEP)
			if err != nil {
				runCleanup()
				return nil, nil, err
			}
			if ep.hasPath {
				runCleanup()
				return nil, nil, errors.New("invalid -bigquery-endpoint: BigQuery Storage Write API gRPC endpoint does not accept a URL path")
			}
			opts = append(opts, option.WithEndpoint(ep.grpcTarget))
			if extras.endpointInsecure || ep.loopbackHTTP {
				opts = append(opts, option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())))
			}
		} else if isNonDefaultUniverseDomain(resolvedUniverse) {
			opts = append(opts, option.WithEndpoint("bigquerystorage."+strings.ToLower(resolvedUniverse)+":443"))
		}
	} else {
		if rawEP := strings.TrimSpace(authFlags.StorageEndpoint); rawEP != "" {
			ep, err := parseBackfillEndpoint("-storage-endpoint", rawEP)
			if err != nil {
				runCleanup()
				return nil, nil, err
			}
			opts = append(opts, option.WithEndpoint(ep.storageURL))
		} else if isNonDefaultUniverseDomain(resolvedUniverse) {
			opts = append(opts, option.WithEndpoint("https://storage."+strings.ToLower(resolvedUniverse)))
		}
	}

	opts = append(opts, extraOpts...)
	return opts, runCleanup, nil
}
