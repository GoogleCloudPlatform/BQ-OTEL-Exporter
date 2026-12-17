// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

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
	gcsReadOnlyScope   = "https://www.googleapis.com/auth/devstorage.read_only"
	cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"
)

var yamlSupportedCredentialTypes = []credentials.CredType{
	credentials.ServiceAccount,
	credentials.AuthorizedUser,
	credentials.ExternalAccount,
	credentials.ExternalAccountAuthorizedUser,
	credentials.ImpersonatedServiceAccount,
	credentials.GDCHServiceAccount,
}

// yamlAuthExtras captures exporter YAML authentication and endpoint settings
// that do not have direct equivalents in cliauth.Config flags.
type yamlAuthExtras struct {
	inlineCredsJSON       []byte
	impersonateTarget     string
	impersonateDelegates  []string
	stsAudience           string
	endpointInsecure      bool
	endpointWithoutAuth   bool
	endpointURL           string
	quotaProject          string
	universeDomain        string
	useCustomAuthForStore bool
	useCustomAuthForWrite bool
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
	if !visited["universe-domain"] && exp.Credentials.UniverseDomain != "" {
		authFlags.UniverseDomain = exp.Credentials.UniverseDomain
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
		if creds.File != "" {
			authFlags.CredentialsFile = creds.File
		}
		if creds.ImpersonateServiceAccount != "" {
			authFlags.ImpersonateServiceAccount = creds.ImpersonateServiceAccount
			if len(creds.ImpersonateDelegates) > 0 {
				extras.impersonateTarget = strings.TrimSpace(creds.ImpersonateServiceAccount)
				extras.impersonateDelegates = slices.Clone(creds.ImpersonateDelegates)
				extras.useCustomAuthForStore = true
				extras.useCustomAuthForWrite = true
			}
		}
		if creds.JSON != "" {
			raw := []byte(creds.JSON)
			if err := validateInlineCredentialsJSON(raw); err != nil {
				return nil, err
			}
			extras.inlineCredsJSON = raw
			extras.useCustomAuthForStore = true
			extras.useCustomAuthForWrite = true
		}
		if creds.STSAudience != "" {
			aud := strings.TrimSpace(creds.STSAudience)
			if aud == "" || strings.ContainsAny(creds.STSAudience, " \t\r\n\x00") {
				return nil, errors.New("invalid credentials.sts_audience: must not be blank or contain whitespace")
			}
			extras.stsAudience = aud
			if creds.File != "" {
				extras.useCustomAuthForStore = true
				extras.useCustomAuthForWrite = true
			}
		}
	}

	if !visited["bigquery-endpoint"] {
		ep := exp.Endpoint
		if (ep.Insecure || ep.WithoutAuthentication) && ep.URL == "" {
			return nil, errors.New("endpoint.insecure and endpoint.without_authentication require endpoint.url")
		}
		if ep.URL != "" {
			authFlags.BigQueryEndpoint = ep.URL
			extras.endpointURL = ep.URL
			if ep.Insecure || ep.WithoutAuthentication {
				if err := requireLoopbackEndpoint(ep.URL); err != nil {
					return nil, err
				}
				extras.endpointInsecure = ep.Insecure
				extras.endpointWithoutAuth = ep.WithoutAuthentication
				extras.useCustomAuthForWrite = true
			}
		}
	}

	extras.quotaProject = strings.TrimSpace(authFlags.QuotaProject)
	extras.universeDomain = strings.TrimSpace(authFlags.UniverseDomain)
	if extras.universeDomain == "" {
		extras.universeDomain = strings.TrimSpace(os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN"))
	}
	return extras, nil
}

func validateInlineCredentialsJSON(data []byte) error {
	var header struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		// Omit json.Unmarshal error detail in case it quotes fragments of
		// inline credential JSON.
		return errors.New("invalid credentials.json: must be a valid JSON object")
	}
	if header.Type == "" {
		return errors.New(`invalid credentials.json: missing required "type" field`)
	}
	if !slices.Contains(yamlSupportedCredentialTypes, credentials.CredType(header.Type)) {
		return fmt.Errorf("invalid credentials.json: unsupported type %q", header.Type)
	}
	return nil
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
	host := strings.Trim(strings.TrimSpace(u.Hostname()), "[]")
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	return errors.New("endpoint.insecure and endpoint.without_authentication are only allowed for loopback endpoints")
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
	if len(extraOpts) > 0 {
		// Test seams pass explicit endpoint + WithoutAuthentication.
		return buildCustomClientOptions(ctx, authFlags, extras, []string{gcsReadOnlyScope}, false, extraOpts)
	}
	return buildCustomClientOptions(ctx, authFlags, extras, []string{gcsReadOnlyScope}, false, nil)
}

func resolveWriteClientOptions(
	ctx context.Context,
	authFlags *cliauth.Config,
	extras *yamlAuthExtras,
	extraOpts ...option.ClientOption,
) ([]option.ClientOption, func(), error) {
	if extras == nil || !extras.useCustomAuthForWrite {
		return authFlags.BigQueryWriteOptions(ctx, extraOpts...)
	}
	return buildCustomClientOptions(ctx, authFlags, extras, []string{bigqueryapi.BigqueryInsertdataScope}, true, extraOpts)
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

	switch {
	case forWrite && extras.endpointWithoutAuth:
		opts = append(opts, option.WithoutAuthentication())

	case len(extras.inlineCredsJSON) > 0:
		creds, closeCreds, err := googlehttp.Credentials(credentials.DetectOptions{
			Scopes:           scopes,
			STSAudience:      extras.stsAudience,
			UniverseDomain:   extras.universeDomain,
			UseSelfSignedJWT: true,
		}, extras.inlineCredsJSON)
		if err != nil {
			runCleanup()
			return nil, nil, errors.New("loading credentials.json failed")
		}
		cleanups = append(cleanups, closeCreds)
		opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))

	case extras.impersonateTarget != "" && len(extras.impersonateDelegates) > 0:
		sourceCreds, closeSource, err := googlehttp.Credentials(credentials.DetectOptions{
			Scopes:           []string{cloudPlatformScope},
			STSAudience:      extras.stsAudience,
			UniverseDomain:   extras.universeDomain,
			UseSelfSignedJWT: true,
		}, nil)
		if err != nil {
			runCleanup()
			return nil, nil, fmt.Errorf("loading source credentials for impersonation: %w", err)
		}
		cleanups = append(cleanups, closeSource)
		sourceOpts := []option.ClientOption{option.WithAuthCredentials(sourceCreds)}
		if extras.universeDomain != "" {
			sourceOpts = append(sourceOpts, option.WithUniverseDomain(extras.universeDomain))
		}
		defaultTransport, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			runCleanup()
			return nil, nil, errors.New("default HTTP transport is not configurable")
		}
		base := defaultTransport.Clone()
		rt, err := htransport.NewTransport(ctx, base, sourceOpts...)
		if err != nil {
			base.CloseIdleConnections()
			runCleanup()
			return nil, nil, fmt.Errorf("creating IAM Credentials HTTP client: %w", err)
		}
		cleanups = append(cleanups, base.CloseIdleConnections)
		lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
		cleanups = append(cleanups, cancelLifetime)
		impCreds := googlehttp.ImpersonatedCredentials(
			lifetimeCtx, sourceCreds, &http.Client{Transport: rt},
			extras.impersonateTarget, extras.impersonateDelegates, scopes,
		)
		opts = append(opts, option.WithAuthCredentials(impCreds), option.WithScopes(scopes...))

	case authFlags.CredentialsFile != "" && extras.stsAudience != "":
		data, err := os.ReadFile(authFlags.CredentialsFile)
		if err != nil {
			runCleanup()
			return nil, nil, fmt.Errorf("reading credentials file: %w", err)
		}
		creds, closeCreds, err := googlehttp.Credentials(credentials.DetectOptions{
			Scopes:           scopes,
			STSAudience:      extras.stsAudience,
			UniverseDomain:   extras.universeDomain,
			UseSelfSignedJWT: true,
		}, data)
		if err != nil {
			runCleanup()
			return nil, nil, fmt.Errorf("loading credentials file: %w", err)
		}
		cleanups = append(cleanups, closeCreds)
		opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))
	}

	if extras.quotaProject != "" {
		opts = append(opts, option.WithQuotaProject(extras.quotaProject))
	}
	if extras.universeDomain != "" {
		opts = append(opts, option.WithUniverseDomain(extras.universeDomain))
	}
	if forWrite && extras.endpointURL != "" {
		target := grpcTargetFromEndpoint(extras.endpointURL)
		opts = append(opts, option.WithEndpoint(target))
		if extras.endpointInsecure || strings.HasPrefix(strings.ToLower(strings.TrimSpace(extras.endpointURL)), "http://") {
			opts = append(opts, option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())))
		}
	}
	if !forWrite && authFlags.StorageEndpoint != "" {
		st := strings.TrimRight(strings.TrimSpace(authFlags.StorageEndpoint), "/")
		st = strings.TrimSuffix(st, "/storage/v1")
		opts = append(opts, option.WithEndpoint(st))
	}
	opts = append(opts, extraOpts...)
	return opts, runCleanup, nil
}

func grpcTargetFromEndpoint(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if !strings.Contains(trimmed, "://") {
		return trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return trimmed
	}
	if u.Port() != "" {
		return u.Host
	}
	defaultPort := "443"
	if strings.EqualFold(u.Scheme, "http") {
		defaultPort = "80"
	}
	return net.JoinHostPort(u.Hostname(), defaultPort)
}
