// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package googlehttp

import (
	"context"
	"errors"
	"net/http"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials/impersonate"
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
// preserved. source must be non-nil; when source is nil (regardless of whether
// client is nil or non-nil), Token and UniverseDomain fail closed without
// consulting ambient ADC or sending requests through client.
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
		if source == nil {
			return nil, errors.New("impersonated credentials: source credentials are required")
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
		if source == nil {
			return "", errors.New("impersonated credentials: source credentials are required")
		}
		return source.UniverseDomain(ctx)
	})
	return auth.NewCredentials(&auth.CredentialsOptions{
		// Expose the library's cache directly, so HTTP auth middleware recognizes it
		// and does not add a second cache with asynchronous refresh enabled.
		TokenProvider:          auth.NewCachedTokenProvider(refresh, &auth.CachedTokenProviderOptions{DisableAsyncRefresh: true}),
		UniverseDomainProvider: universeDomainProvider,
	})
}

type tokenProviderFunc func(context.Context) (*auth.Token, error)

func (f tokenProviderFunc) Token(ctx context.Context) (*auth.Token, error) { return f(ctx) }
