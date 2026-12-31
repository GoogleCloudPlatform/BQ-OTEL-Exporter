// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package googlehttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/credentials/impersonate"
)

const (
	impersonationCloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"
	defaultImpersonationLifetime    = "3600s"
	maxImpersonationResponseBytes   = 1 << 20
)

func hardenImpersonationHTTPClient(client *http.Client, defaultTimeout time.Duration) *http.Client {
	if client == nil {
		return nil
	}
	cloned := *client
	if cloned.CheckRedirect == nil {
		cloned.CheckRedirect = refuseRedirects
	}
	if cloned.Timeout <= 0 {
		if defaultTimeout <= 0 {
			defaultTimeout = ImpersonationClientTimeout
		}
		cloned.Timeout = defaultTimeout
	}
	return &cloned
}

// ImpersonatedCredentials binds every refresh to both its RPC and its owner's
// lifetime, including refreshes of stale tokens. When client is non-nil, it
// makes a shallow copy without mutating the caller's *http.Client, adding
// redirect refusal (http.ErrUseLastResponse) when CheckRedirect is nil and a
// default overall timeout (ImpersonationClientTimeout) when Timeout is not
// positive; positive caller timeouts and custom CheckRedirect callbacks are
// preserved. At least one of source or client must be non-nil; when both are
// nil, Token and UniverseDomain fail closed without consulting ambient ADC.
func ImpersonatedCredentials(lifetime context.Context, source *auth.Credentials, client *http.Client, target string, delegates, scopes []string) *auth.Credentials {
	return impersonatedCredentialsWithDefaultTimeout(lifetime, source, client, ImpersonationClientTimeout, target, delegates, scopes)
}

func impersonatedCredentialsWithDefaultTimeout(
	lifetime context.Context,
	source *auth.Credentials,
	client *http.Client,
	defaultTimeout time.Duration,
	target string,
	delegates, scopes []string,
) *auth.Credentials {
	if lifetime == nil {
		lifetime = context.Background()
	}
	hardenedClient := hardenImpersonationHTTPClient(client, defaultTimeout)
	refresh := tokenProviderFunc(func(ctx context.Context) (*auth.Token, error) {
		if ctx == nil {
			return nil, errors.New("impersonated credentials: nil context")
		}
		if source == nil && hardenedClient == nil {
			return nil, errors.New("impersonated credentials: source credentials or HTTP client is required")
		}
		if err := lifetime.Err(); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(lifetime, cancel)
		defer stop()
		defer cancel()
		if lifetime.Err() != nil {
			cancel()
		}
		// A fresh provider leaves caching to our synchronous outer cache; the
		// library's default cache otherwise starts refreshes on a background context.
		creds, err := impersonate.NewCredentials(&impersonate.CredentialsOptions{
			TargetPrincipal: target, Delegates: delegates, Scopes: scopes,
			Client: hardenedClient, Credentials: source,
		})
		if err != nil {
			return nil, err
		}
		return creds.Token(ctx)
	})
	universeDomainProvider := auth.CredentialsPropertyFunc(func(ctx context.Context) (string, error) {
		if ctx == nil {
			return "", errors.New("googlehttp: impersonated credentials: nil context")
		}
		if hardenedClient == nil {
			return "", errors.New("impersonated credentials: source credentials or HTTP client is required")
		}
		return "googleapis.com", nil
	})
	if source != nil {
		universeDomainProvider = auth.CredentialsPropertyFunc(func(ctx context.Context) (string, error) {
			if ctx == nil {
				return "", errors.New("googlehttp: impersonated credentials: nil context")
			}
			return source.UniverseDomain(ctx)
		})
	}
	return auth.NewCredentials(&auth.CredentialsOptions{
		// Expose the library's cache directly, so HTTP auth middleware recognizes it
		// and does not add a second cache with asynchronous refresh enabled.
		TokenProvider:          auth.NewCachedTokenProvider(refresh, &auth.CachedTokenProviderOptions{DisableAsyncRefresh: true}),
		UniverseDomainProvider: universeDomainProvider,
	})
}

type tokenProviderFunc func(context.Context) (*auth.Token, error)

func (f tokenProviderFunc) Token(ctx context.Context) (*auth.Token, error) { return f(ctx) }

type impersonatedFileHop struct {
	Type                           credentials.CredType `json:"type"`
	ServiceAccountImpersonationURL string               `json:"service_account_impersonation_url"`
	Delegates                      []string             `json:"delegates"`
	Scopes                         []string             `json:"scopes"`
	CredSource                     json.RawMessage      `json:"source_credentials"`
	UniverseDomain                 string               `json:"universe_domain"`
}

type impersonatedFileTokenProvider struct {
	source    auth.TokenProvider
	url       string
	delegates []string
	scopes    []string
	client    *http.Client
}

type generateAccessTokenRequest struct {
	Delegates []string `json:"delegates,omitempty"`
	Lifetime  string   `json:"lifetime,omitempty"`
	Scope     []string `json:"scope,omitempty"`
}

type generateAccessTokenResponse struct {
	AccessToken string `json:"accessToken"`
	ExpireTime  string `json:"expireTime"`
}

func (p *impersonatedFileTokenProvider) Token(ctx context.Context) (*auth.Token, error) {
	if ctx == nil {
		return nil, errors.New("impersonated credentials: nil context")
	}
	sourceToken, err := p.source.Token(ctx)
	if err != nil {
		return nil, err
	}
	if sourceToken == nil || sourceToken.Value == "" {
		return nil, errors.New("credentials: source credential returned an empty token")
	}
	payload, err := json.Marshal(generateAccessTokenRequest{
		Delegates: p.delegates,
		Lifetime:  defaultImpersonationLifetime,
		Scope:     p.scopes,
	})
	if err != nil {
		return nil, fmt.Errorf("credentials: unable to marshal request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("credentials: unable to create impersonation request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	tokenType := sourceToken.Type
	if tokenType == "" {
		tokenType = "Bearer"
	}
	req.Header.Set("Authorization", tokenType+" "+sourceToken.Value)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("credentials: unable to generate access token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxImpersonationResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("credentials: unable to read impersonation response: %w", err)
	}
	if len(body) > maxImpersonationResponseBytes {
		return nil, fmt.Errorf("credentials: impersonation response exceeds maximum size of %d bytes", maxImpersonationResponseBytes)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("credentials: status code %d: %s", resp.StatusCode, body)
	}
	var tokenResp generateAccessTokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("credentials: unable to parse response: %w", err)
	}
	if tokenResp.AccessToken == "" {
		return nil, errors.New("credentials: impersonation response missing accessToken")
	}
	expiry, err := time.Parse(time.RFC3339, tokenResp.ExpireTime)
	if err != nil {
		return nil, fmt.Errorf("credentials: unable to parse expiry: %w", err)
	}
	return &auth.Token{
		Value:  tokenResp.AccessToken,
		Type:   "Bearer",
		Expiry: expiry,
	}, nil
}

// buildImpersonatedChainWithDefaultExternalCert constructs credentials for an
// impersonated_service_account chain ending in an external_account that uses
// default workload certificate discovery. It clears DetectOptions.Client only
// on the leaf external_account so default X.509 certificate discovery runs,
// while preserving the hardened outer HTTP client (including ambient client
// certificates, TLS 1.2 floor, timeout, and redirect refusal) on every outer
// IAM generateAccessToken hop.
func buildImpersonatedChainWithDefaultExternalCert(
	data []byte, detect credentials.DetectOptions,
) (*auth.Credentials, error) {
	var hops []impersonatedFileHop
	cur := data
	for depth := 0; ; depth++ {
		if depth > maxImpersonationChainDepth {
			return nil, fmt.Errorf(
				"impersonated_service_account source_credentials nesting depth exceeds maximum of %d",
				maxImpersonationChainDepth,
			)
		}
		var hop impersonatedFileHop
		if err := json.Unmarshal(cur, &hop); err != nil {
			return nil, fmt.Errorf("parsing credentials JSON: %w", err)
		}
		if hop.Type != credentials.ImpersonatedServiceAccount {
			if hop.Type != credentials.ExternalAccount {
				return nil, fmt.Errorf("unexpected leaf credentials type %q in impersonation chain", hop.Type)
			}
			break
		}
		trimmedSource := bytes.TrimSpace(hop.CredSource)
		if hop.ServiceAccountImpersonationURL == "" || len(trimmedSource) == 0 || string(trimmedSource) == "null" {
			return nil, errors.New("missing 'source_credentials' field or 'service_account_impersonation_url' in credentials")
		}
		hops = append(hops, hop)
		cur = trimmedSource
	}
	if len(hops) == 0 {
		return nil, errors.New("missing impersonated_service_account hop")
	}

	leafDetect := detect
	leafDetect.Client = nil
	leafDetect.Scopes = []string{impersonationCloudPlatformScope}
	clearDetectCredentialsSource(&leafDetect)

	leafCreds, err := credentials.NewCredentialsFromJSON(credentials.ExternalAccount, cur, &leafDetect)
	if err != nil {
		return nil, err
	}

	outerClient := hardenImpersonationHTTPClient(detect.Client, ImpersonationClientTimeout)
	if outerClient == nil {
		outerClient = &http.Client{
			Timeout:       ImpersonationClientTimeout,
			CheckRedirect: refuseRedirects,
		}
	}

	cacheOpts := &auth.CachedTokenProviderOptions{
		ExpireEarly:         detect.EarlyTokenRefresh,
		DisableAsyncRefresh: detect.DisableAsyncRefresh,
	}

	var tp auth.TokenProvider = leafCreds
	for i := len(hops) - 1; i >= 0; i-- {
		hop := hops[i]
		var scopes []string
		if i == 0 {
			if len(detect.Scopes) > 0 {
				scopes = slices.Clone(detect.Scopes)
			} else {
				scopes = slices.Clone(hop.Scopes)
			}
		} else {
			scopes = []string{impersonationCloudPlatformScope}
		}
		tp = auth.NewCachedTokenProvider(&impersonatedFileTokenProvider{
			source:    tp,
			url:       hop.ServiceAccountImpersonationURL,
			delegates: slices.Clone(hop.Delegates),
			scopes:    scopes,
			client:    outerClient,
		}, cacheOpts)
	}

	universeDomain := detect.UniverseDomain
	if universeDomain == "" {
		universeDomain = hops[0].UniverseDomain
	}

	return auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider: tp,
		JSON:          data,
		UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
			return universeDomain, nil
		}),
	}), nil
}
