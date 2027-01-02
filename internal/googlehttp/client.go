// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package googlehttp retains the connection pools underneath API and auth
// middleware, which does not forward CloseIdleConnections.
package googlehttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/httptransport"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"
	htransport "google.golang.org/api/transport/http"
)

// Keep the external constructors replaceable so lifecycle tests can exercise
// failures after a constructor has used the owned transports.
var newAPITransport = htransport.NewTransport
var newAPIClient = htransport.NewClient
var newAuthHTTPClient = httptransport.NewClient

// detectDefaultCredentials is replaceable so tests can return a credential
// file found by default detection itself, such as a relative well-known path.
var detectDefaultCredentials = credentials.DetectDefault

// statCredentialsFile is replaceable so tests can exercise pre-open stat
// errors deterministically across platforms.
var statCredentialsFile = os.Stat

// lstatCredentialsFile is replaceable so tests can exercise relative well-known
// CWD guards deterministically across platforms.
var lstatCredentialsFile = os.Lstat

// currentUserHomeDir is replaceable so tests can exercise unmapped-UID
// container environments where user.Current() fails.
var currentUserHomeDir = func() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

// onGCE is replaceable so tests can exercise GCE metadata fallback gating
// deterministically without network access.
var onGCE = credentials.OnGCE

// openCredentialsFile is replaceable so tests can exercise open-time permission
// errors and TOCTOU swaps deterministically regardless of process privileges.
var openCredentialsFile = openCredentialsFileOS

// sameCredentialsFile is replaceable so tests can exercise pre-open file-ID
// priming and TOCTOU file-identity checks deterministically across platforms.
var sameCredentialsFile = os.SameFile

// maxCredentialsFileBytes bounds credential JSON files read by lazyCredentials
// so oversized files or non-regular paths cannot exhaust memory or block load.
const maxCredentialsFileBytes = 1 << 20

// maxCredentialsReadAttempts retries once when a post-open file-identity check
// observes a concurrent atomic replacement, such as a Secret rotation.
const maxCredentialsReadAttempts = 2

// maxImpersonationChainDepth bounds nested impersonated_service_account
// source_credentials inspection to prevent quadratic JSON reparsing and memory
// amplification on deeply nested credentials within the 1 MiB file cap.
const maxImpersonationChainDepth = 16

var errCredentialsFileChanged = errors.New("file changed while opening")
var errNoDefaultCredentials = errors.New("credentials: could not find default credentials. See https://cloud.google.com/docs/authentication/external/set-up-adc for more information")
var errRelativeWellKnownCredentials = errors.New("refusing to read relative well-known credentials path")
var errRelativeWellKnownCertificateConfig = errors.New("refusing to read relative well-known certificate config path")
var errRelativeAmbientCertificateConfig = fmt.Errorf(
	"%w (set an absolute HOME, set GOOGLE_API_CERTIFICATE_CONFIG, or set GOOGLE_API_USE_CLIENT_CERTIFICATE=false)",
	errRelativeWellKnownCertificateConfig,
)
var errRelativeDefaultCertificateConfig = fmt.Errorf(
	"%w (set an absolute HOME or GOOGLE_API_CERTIFICATE_CONFIG)",
	errRelativeWellKnownCertificateConfig,
)
var errLegacyAuthLibUnsupported = errors.New(
	"googlehttp: GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB is not supported with auth credentials; unset GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB",
)

// credentialsStatError marks an error from the initial pre-open Stat of a
// credentials path before the file is known to be an existing regular file.
type credentialsStatError struct {
	err error
}

func (e *credentialsStatError) Error() string { return e.err.Error() }
func (e *credentialsStatError) Unwrap() error { return e.err }

// CredentialsPolicy inspects credential JSON before it is loaded. It receives
// the declared type and the exact bytes about to be parsed: explicit JSON,
// application default credentials read from GOOGLE_APPLICATION_CREDENTIALS or
// the gcloud well-known file (whatever the file name), a credential file found
// by the remaining default detection, and the source_credentials nested in an
// impersonated_service_account credential. A non-nil error stops loading before
// any token exchange and is returned unchanged by every credential method.
type CredentialsPolicy func(credType credentials.CredType, data []byte) error

// ImpersonationResponseHeaderTimeout bounds stalled IAM Credentials response
// headers on impersonation HTTP clients.
const ImpersonationResponseHeaderTimeout = 30 * time.Second

// ImpersonationClientTimeout bounds end-to-end IAM Credentials token exchange
// requests on impersonation HTTP clients. Because http.Client.Timeout spans the
// full RoundTrip, this 60s budget also bounds nested source-token minting
// (including executable-sourced external_account ADC, which can configure
// timeout_millis up to 120s).
const ImpersonationClientTimeout = 60 * time.Second

func refuseRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newBase() (*http.Transport, error) {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("default HTTP transport is not configurable")
	}
	cloned := base.Clone()
	EnsureTransportTLS12Floor(cloned)
	return cloned, nil
}

// Credentials owns ordinary token pools and drains certificate-specific
// connections after each synchronous token exchange.
// The provided JSON is restricted to supported credential types and loaded
// through the typed API. Nil JSON selects ADC. The returned cleanup must run
// after all clients using the credentials close.
func Credentials(detect credentials.DetectOptions, data []byte) (*auth.Credentials, func(), error) {
	return CredentialsWithPolicy(detect, data, nil)
}

// CredentialsWithPolicy is Credentials with policy applied to the credential
// JSON when it is first loaded. A nil policy accepts every supported credential.
func CredentialsWithPolicy(
	detect credentials.DetectOptions, data []byte, policy CredentialsPolicy,
) (*auth.Credentials, func(), error) {
	return CredentialsForUniverse(detect, data, policy, "")
}

// CredentialsForUniverseWithoutAmbientClientCert is CredentialsForUniverse with
// ambient GOOGLE_API_USE_CLIENT_CERTIFICATE / GOOGLE_API_CERTIFICATE_CONFIG
// resolution disabled on the token exchange transport, so OAuth2 token
// endpoints keep system trust roots and standard token URLs when endpoint.tls
// supplies an explicit client certificate.
func CredentialsForUniverseWithoutAmbientClientCert(
	detect credentials.DetectOptions, data []byte, policy CredentialsPolicy, clientUniverse string,
) (*auth.Credentials, func(), error) {
	return credentialsForUniverse(detect, data, policy, clientUniverse, false, nil)
}

// CredentialsForUniverse is CredentialsWithPolicy for clients whose universe
// domain is configured: clientUniverse is their option.WithUniverseDomain, or
// else GOOGLE_CLOUD_UNIVERSE_DOMAIN. A non-empty clientUniverse must equal the
// universe domain of a metadata server credential before that credential
// returns a token, even to a transport that skips its own check. An empty
// clientUniverse adds no check and no metadata server request.
func CredentialsForUniverse(
	detect credentials.DetectOptions, data []byte, policy CredentialsPolicy, clientUniverse string,
) (*auth.Credentials, func(), error) {
	return credentialsForUniverse(detect, data, policy, clientUniverse, true, nil)
}

func canonicalUniverseDomain(u string) string {
	if strings.EqualFold(u, "googleapis.com") {
		return "googleapis.com"
	}
	return u
}

func ambientClientCertEnvState() (set bool, enabled bool) {
	value, ok := os.LookupEnv("GOOGLE_API_USE_CLIENT_CERTIFICATE")
	if !ok {
		return false, false
	}
	b, _ := strconv.ParseBool(value)
	return true, b
}

func shouldSuppressAmbientDefaultCert(universe string) (bool, error) {
	if os.Getenv("GOOGLE_API_CERTIFICATE_CONFIG") != "" || WellKnownCredentialsFile() != "" {
		return false, nil
	}
	set, enabled := ambientClientCertEnvState()
	if set && !enabled {
		return true, nil
	}
	rawCertCfg := rawWellKnownCertificateConfigFile()
	if set && enabled {
		return false, credentialsPathError("open", rawCertCfg, errRelativeAmbientCertificateConfig)
	}
	canonUniverse := canonicalUniverseDomain(universe)
	if canonUniverse != "" && canonUniverse != "googleapis.com" {
		return true, nil
	}
	if _, err := lstatCredentialsFile(rawCertCfg); err == nil || !isMissingCredentialsPath(err) {
		return false, credentialsPathError("open", rawCertCfg, errRelativeAmbientCertificateConfig)
	}
	return true, nil
}

//nolint:staticcheck // Inspecting deprecated upstream field to resolve embedded universe_domain before ambient cert discovery.
func peekDetectCredentialsJSON(detect *credentials.DetectOptions) []byte {
	return detect.CredentialsJSON
}

func embeddedUniverseDomain(data []byte) (string, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return "", nil
	}
	cur := data
	var resolved string
	for depth := 0; ; depth++ {
		if depth > maxImpersonationChainDepth {
			return "", fmt.Errorf("impersonated_service_account source_credentials nesting depth exceeds maximum of %d", maxImpersonationChainDepth)
		}
		var doc struct {
			Type           credentials.CredType `json:"type"`
			UniverseDomain string               `json:"universe_domain"`
			Source         json.RawMessage      `json:"source_credentials"`
		}
		if err := json.Unmarshal(cur, &doc); err != nil {
			return "", err
		}
		if u := canonicalUniverseDomain(doc.UniverseDomain); u != "" {
			if resolved != "" && resolved != u {
				return "", fmt.Errorf("impersonated_service_account chain has conflicting universe_domain values %q and %q", resolved, u)
			}
			resolved = u
		}
		if doc.Type != credentials.ImpersonatedServiceAccount {
			return resolved, nil
		}
		src := bytes.TrimSpace(doc.Source)
		if len(src) == 0 || string(src) == "null" {
			return resolved, nil
		}
		cur = src
	}
}

func credentialsForUniverse(
	detect credentials.DetectOptions, data []byte, policy CredentialsPolicy, clientUniverse string,
	resolveAmbientClientCert bool, explicitCertSource option.ClientCertSource,
) (*auth.Credentials, func(), error) {
	base, err := newBase()
	if err != nil {
		return nil, nil, err
	}
	origTokenURL := detect.TokenURL
	ambientClientCertAttached := false
	ambientClientCertForced := false
	explicitClientCertAttached := false
	if explicitCertSource != nil || resolveAmbientClientCert {
		// Let the auth library resolve ambient certificate configuration, or attach
		// an explicit option.WithClientCertSource on the default universe, while
		// retaining the pool ourselves rather than letting credential detection
		// allocate an inaccessible token transport.
		authUniverse := detect.UniverseDomain
		if authUniverse == "" {
			authUniverse = clientUniverse
		}
		if authUniverse == "" {
			authUniverse = os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN")
		}
		if authUniverse == "" {
			rawJSON := data
			if len(rawJSON) == 0 {
				rawJSON = peekDetectCredentialsJSON(&detect)
			}
			if len(rawJSON) > 0 {
				if u, err := embeddedUniverseDomain(rawJSON); err == nil && u != "" {
					authUniverse = u
				}
			}
		}
		authUniverse = canonicalUniverseDomain(authUniverse)
		mode := mtlsEndpointMode()
		mtlsEnabled := mode == "always" || mode == "auto"
		if explicitCertSource != nil {
			set, enabled := ambientClientCertEnvState()
			if mtlsEnabled && (!set || enabled) && (authUniverse == "" || authUniverse == "googleapis.com") {
				base.TLSClientConfig = CloneTLSConfigWithFloor(base.TLSClientConfig)
				base.TLSClientConfig.GetClientCertificate = explicitCertSource
				if detect.TokenURL == "" {
					detect.TokenURL = credentials.GoogleMTLSTokenURL
				}
				explicitClientCertAttached = true
			}
		} else {
			suppressAmbientCert, err := shouldSuppressAmbientDefaultCert(authUniverse)
			if err != nil {
				base.CloseIdleConnections()
				return nil, nil, err
			}
			if !suppressAmbientCert {
				opts := &httptransport.Options{
					DisableAuthentication: true,
					BaseRoundTripper:      base,
					UniverseDomain:        authUniverse,
					// Supply a non-empty endpoint so GOOGLE_API_USE_MTLS_ENDPOINT=always
					// does not reject non-GDU credential construction before the caller
					// selects its sovereign API endpoint; cert discovery still uses
					// UniverseDomain.
					Endpoint: "https://oauth2.googleapis.com",
				}
				if _, err := newAuthHTTPClient(opts); err != nil {
					base.CloseIdleConnections()
					return nil, nil, err
				}
				if opts.ClientCertProvider != nil {
					if authUniverse != "" && authUniverse != "googleapis.com" {
						base.CloseIdleConnections()
						return nil, nil, fmt.Errorf("mTLS client certificate is not supported for universe domain %q", authUniverse)
					}
					set, enabled := ambientClientCertEnvState()
					ambientClientCertForced = set && enabled
					// Under GOOGLE_API_USE_MTLS_ENDPOINT=never, the token transport
					// omits client-cert attachment and GoogleMTLSTokenURL rewriting
					// (matching standard non-mTLS API connections), while keeping
					// ambientClientCertForced recorded so lazy sovereign ADC still
					// fails closed when GOOGLE_API_USE_CLIENT_CERTIFICATE=true.
					if mtlsEnabled {
						base.TLSClientConfig = CloneTLSConfigWithFloor(base.TLSClientConfig)
						base.TLSClientConfig.GetClientCertificate = opts.ClientCertProvider
						if detect.TokenURL == "" {
							detect.TokenURL = credentials.GoogleMTLSTokenURL
						}
						ambientClientCertAttached = true
					}
				}
			}
		}
	}
	detect.Client = &http.Client{
		Transport: base,
		Timeout:   30 * time.Second,
		// Refuse redirects so source-token exchange and impersonated_service_account
		// ADC never replay credentials or request bodies cross-origin (matching
		// cloud.google.com/go/auth DisableRedirects).
		CheckRedirect: refuseRedirects,
	}
	// Keep refreshes on the RPC context so shutdown can cancel all token
	// requests before closing the pool, including refreshes of stale tokens.
	detect.DisableAsyncRefresh = true
	// Resolve ADC when the API constructor first asks for a credential
	// property. Merely rendering client options must not consult ADC.
	lazy := &lazyCredentials{
		detect:                     detect,
		data:                       data,
		policy:                     policy,
		clientUniverse:             clientUniverse,
		baseTransport:              base,
		origTokenURL:               origTokenURL,
		ambientClientCertAttached:  ambientClientCertAttached,
		ambientClientCertForced:    ambientClientCertForced,
		explicitClientCertAttached: explicitClientCertAttached,
	}
	creds := auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider:          auth.NewCachedTokenProvider(lazy, &auth.CachedTokenProviderOptions{DisableAsyncRefresh: true}),
		JSON:                   data,
		ProjectIDProvider:      lazy.property((*auth.Credentials).ProjectID),
		QuotaProjectIDProvider: lazy.property((*auth.Credentials).QuotaProjectID),
		UniverseDomainProvider: auth.CredentialsPropertyFunc(func(ctx context.Context) (string, error) {
			u, err := lazy.property((*auth.Credentials).UniverseDomain).GetProperty(ctx)
			if err != nil {
				return "", err
			}
			return canonicalUniverseDomain(u), nil
		}),
	})
	return creds, base.CloseIdleConnections, nil
}

type lazyCredentials struct {
	closeTokenConnections      bool
	once                       sync.Once
	detect                     credentials.DetectOptions
	data                       []byte
	policy                     CredentialsPolicy
	clientUniverse             string
	baseTransport              *http.Transport
	origTokenURL               string
	ambientClientCertAttached  bool
	ambientClientCertForced    bool
	explicitClientCertAttached bool
	creds                      *auth.Credentials
	err                        error
}

// takeDetectCredentialsOverrides extracts and clears caller-supplied
// DetectOptions.CredentialsJSON / CredentialsFile overrides so they flow
// through bounded file reads, policy validation, and X.509 certificate
// detection instead of falling through to unbounded reads in DetectDefault.
//
//nolint:staticcheck // Intercepting deprecated upstream fields to enforce local bounds and policy.
func takeDetectCredentialsOverrides(detect *credentials.DetectOptions) (jsonBytes []byte, filePath string) {
	jsonBytes = detect.CredentialsJSON
	filePath = detect.CredentialsFile
	detect.CredentialsJSON = nil
	detect.CredentialsFile = ""
	return jsonBytes, filePath
}

func (l *lazyCredentials) load() (*auth.Credentials, error) {
	l.once.Do(func() {
		data := l.data
		if data == nil {
			detectJSON, detectFile := takeDetectCredentialsOverrides(&l.detect)
			if len(detectJSON) > 0 && detectFile != "" {
				l.err = errors.New("credentials: both credentials file and JSON were provided")
				return
			}
			if len(detectJSON) > 0 {
				data = detectJSON
			} else if detectFile != "" {
				data, l.err = readBoundedCredentialsFile(detectFile)
				if l.err != nil {
					return
				}
			} else if filename := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS"); filename != "" {
				data, l.err = readBoundedCredentialsFile(filename)
				if l.err != nil {
					return
				}
			} else {
				var wellKnownStatErr error
				filename := WellKnownCredentialsFile()
				if filename != "" {
					var err error
					data, err = readBoundedCredentialsFile(filename)
					if err != nil {
						var statErr *credentialsStatError
						if !errors.As(err, &statErr) {
							l.err = err
							return
						}
						if !isMissingCredentialsPath(err) {
							wellKnownStatErr = err
						}
						data = nil
					}
				}
				if data == nil {
					if filename == "" {
						if !onGCE() {
							l.err = errNoDefaultCredentials
							return
						}
						rawWellKnown := rawWellKnownCredentialsFile()
						if _, err := lstatCredentialsFile(rawWellKnown); err == nil || !isMissingCredentialsPath(err) {
							l.err = credentialsPathError("open", rawWellKnown, errRelativeWellKnownCredentials)
							return
						}
					}
					l.creds, l.err = detectDefaultCredentials(&l.detect)
					if l.err != nil {
						if wellKnownStatErr != nil {
							l.err = errors.Join(l.err, wellKnownStatErr)
						}
						return
					}
					if filename == "" && len(l.creds.JSON()) > 0 {
						l.creds = nil
						l.err = credentialsPathError("open", rawWellKnownCredentialsFile(), errRelativeWellKnownCredentials)
						return
					}
					if err := l.checkDetectedPolicy(l.creds.JSON()); err != nil {
						l.creds, l.err = nil, err
					}
					return
				}
			}
		}
		var header struct {
			Type credentials.CredType `json:"type"`
		}
		if err := json.Unmarshal(data, &header); err != nil {
			l.err = fmt.Errorf("parsing credentials JSON: %w", err)
			return
		}
		switch header.Type {
		case credentials.ServiceAccount, credentials.AuthorizedUser,
			credentials.ExternalAccount, credentials.ExternalAccountAuthorizedUser,
			credentials.ImpersonatedServiceAccount, credentials.GDCHServiceAccount:
			if l.err = l.checkPolicy(header.Type, data); l.err != nil {
				return
			}
			loadedUniverse, err := embeddedUniverseDomain(data)
			if err != nil {
				l.err = err
				return
			}
			if loadedUniverse != "" && loadedUniverse != "googleapis.com" {
				if l.ambientClientCertForced {
					l.err = fmt.Errorf("mTLS client certificate is not supported for universe domain %q", loadedUniverse)
					return
				}
				if l.ambientClientCertAttached || l.explicitClientCertAttached {
					if l.ambientClientCertAttached {
						if set, enabled := ambientClientCertEnvState(); set && enabled {
							l.err = fmt.Errorf("mTLS client certificate is not supported for universe domain %q", loadedUniverse)
							return
						}
					}
					if l.baseTransport != nil && l.baseTransport.TLSClientConfig != nil {
						tlsCfg := CloneTLSConfigWithFloor(l.baseTransport.TLSClientConfig)
						tlsCfg.GetClientCertificate = nil
						l.baseTransport.TLSClientConfig = tlsCfg
					}
					l.detect.TokenURL = l.origTokenURL
				}
			}
			certInfo, err := inspectExternalAccountCertificateSource(header.Type, data)
			if err != nil {
				l.err = err
				return
			}
			loadData := data
			rewroteLeafCert := false
			if certInfo.hasCertificate {
				if certInfo.usesDefaultConfig && os.Getenv("GOOGLE_API_CERTIFICATE_CONFIG") == "" && WellKnownCredentialsFile() == "" {
					l.err = credentialsPathError("open", rawWellKnownCertificateConfigFile(), errRelativeDefaultCertificateConfig)
					return
				}
				l.closeTokenConnections = true
				if certInfo.clearsCustomClient {
					if header.Type == credentials.ImpersonatedServiceAccount && certInfo.usesDefaultConfig {
						resolvedCertPath, err := resolveDefaultCertificateConfigPath()
						if err != nil {
							l.err = err
							return
						}
						patchedData, err := rewriteNestedDefaultCertificateConfig(data, resolvedCertPath, 0)
						if err != nil {
							l.err = err
							return
						}
						loadData = patchedData
						rewroteLeafCert = true
					} else {
						// A custom client suppresses default workload certificate selection.
						// Clear detect.Client for top-level external_account credentials or
						// malformed certificate objects so upstream validation runs.
						l.detect.Client = nil
					}
				}
			}
			loadDetect := l.detect
			if loadDetect.UniverseDomain != "" {
				loadDetect.UniverseDomain = canonicalUniverseDomain(loadDetect.UniverseDomain)
			}
			if loadDetect.UniverseDomain == "" && loadedUniverse != "" {
				loadDetect.UniverseDomain = loadedUniverse
			}
			creds, err := credentials.NewCredentialsFromJSON(header.Type, loadData, &loadDetect)
			if err != nil {
				l.err = err
				return
			}
			if rewroteLeafCert {
				creds = wrapCredentialsWithJSON(creds, data)
			}
			l.creds = creds
		case "":
			// Preserve the startup diagnostic for an ADC file that can be read
			// but is not a credential, including an empty JSON placeholder.
			l.err = errors.New("google: missing 'type' field in credentials")
		default:
			l.err = fmt.Errorf("unsupported credentials type %q", header.Type)
		}
	})
	return l.creds, l.err
}

type externalAccountCertInfo struct {
	hasCertificate     bool
	clearsCustomClient bool
	usesDefaultConfig  bool
}

// inspectExternalAccountCertificateSource reports whether data is an
// external_account with a non-null credential_source.certificate, either
// directly or nested inside an impersonated_service_account chain, along with
// whether it relies on default certificate config discovery.
func inspectExternalAccountCertificateSource(credType credentials.CredType, data []byte) (externalAccountCertInfo, error) {
	for depth := 0; ; depth++ {
		if depth > maxImpersonationChainDepth {
			return externalAccountCertInfo{}, fmt.Errorf("impersonated_service_account source_credentials nesting depth exceeds maximum of %d", maxImpersonationChainDepth)
		}
		switch credType {
		case credentials.ExternalAccount:
			var file struct {
				Source struct {
					Certificate json.RawMessage `json:"certificate"`
				} `json:"credential_source"`
			}
			if err := json.Unmarshal(data, &file); err != nil {
				return externalAccountCertInfo{}, err
			}
			cert := bytes.TrimSpace(file.Source.Certificate)
			if len(cert) == 0 || string(cert) == "null" {
				return externalAccountCertInfo{}, nil
			}
			var certCfg struct {
				UseDefaultCertificateConfig bool   `json:"use_default_certificate_config"`
				CertificateConfigLocation   string `json:"certificate_config_location"`
			}
			if err := json.Unmarshal(cert, &certCfg); err != nil {
				return externalAccountCertInfo{
					hasCertificate:     true,
					clearsCustomClient: true,
				}, nil
			}
			return externalAccountCertInfo{
				hasCertificate:     true,
				clearsCustomClient: certCfg.CertificateConfigLocation == "",
				usesDefaultConfig:  certCfg.UseDefaultCertificateConfig,
			}, nil
		case credentials.ImpersonatedServiceAccount:
			var file struct {
				Source json.RawMessage `json:"source_credentials"`
			}
			if err := json.Unmarshal(data, &file); err != nil {
				return externalAccountCertInfo{}, fmt.Errorf("parsing credentials JSON: %w", err)
			}
			src := bytes.TrimSpace(file.Source)
			if len(src) == 0 || string(src) == "null" {
				// The typed loader rejects an impersonated credential without a source.
				return externalAccountCertInfo{}, nil
			}
			var header struct {
				Type credentials.CredType `json:"type"`
			}
			if err := json.Unmarshal(src, &header); err != nil {
				return externalAccountCertInfo{}, fmt.Errorf("parsing source_credentials JSON: %w", err)
			}
			credType, data = header.Type, src
		default:
			return externalAccountCertInfo{}, nil
		}
	}
}

func resolveDefaultCertificateConfigPath() (string, error) {
	if envPath := os.Getenv("GOOGLE_API_CERTIFICATE_CONFIG"); envPath != "" {
		if absPath, err := filepath.Abs(envPath); err == nil {
			return absPath, nil
		}
		return envPath, nil
	}
	if WellKnownCredentialsFile() == "" {
		return "", credentialsPathError("open", rawWellKnownCertificateConfigFile(), errRelativeDefaultCertificateConfig)
	}
	return rawWellKnownCertificateConfigFile(), nil
}

// rewriteNestedDefaultCertificateConfig returns a private copy of data where
// the leaf external_account's credential_source.certificate uses explicit
// certificate_config_location instead of use_default_certificate_config so
// upstream credentials.NewCredentialsFromJSON uses the leaf workload X.509
// client while preserving the hardened outer HTTP client and trust-boundary
// provider across impersonation hops.
func rewriteNestedDefaultCertificateConfig(data []byte, resolvedPath string, depth int) ([]byte, error) {
	if depth > maxImpersonationChainDepth {
		return nil, fmt.Errorf("impersonated_service_account source_credentials nesting depth exceeds maximum of %d", maxImpersonationChainDepth)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("parsing credentials JSON: %w", err)
	}
	var credType credentials.CredType
	if rawType, ok := obj["type"]; ok {
		if err := json.Unmarshal(rawType, &credType); err != nil {
			return nil, fmt.Errorf("parsing credentials JSON: %w", err)
		}
	}
	switch credType {
	case credentials.ImpersonatedServiceAccount:
		rawSrc, ok := obj["source_credentials"]
		if !ok {
			return nil, errors.New("missing 'source_credentials' field in credentials")
		}
		patchedSrc, err := rewriteNestedDefaultCertificateConfig(rawSrc, resolvedPath, depth+1)
		if err != nil {
			return nil, err
		}
		obj["source_credentials"] = json.RawMessage(patchedSrc)
		return json.Marshal(obj)
	case credentials.ExternalAccount:
		rawCS, ok := obj["credential_source"]
		if !ok {
			return nil, errors.New("missing 'credential_source' field in external_account credentials")
		}
		var csMap map[string]json.RawMessage
		if err := json.Unmarshal(rawCS, &csMap); err != nil {
			return nil, fmt.Errorf("parsing credential_source JSON: %w", err)
		}
		rawCert, ok := csMap["certificate"]
		if !ok {
			return nil, errors.New("missing 'certificate' field in credential_source")
		}
		var certMap map[string]json.RawMessage
		if err := json.Unmarshal(rawCert, &certMap); err != nil {
			return nil, fmt.Errorf("parsing certificate JSON: %w", err)
		}
		pathJSON, err := json.Marshal(resolvedPath)
		if err != nil {
			return nil, err
		}
		delete(certMap, "use_default_certificate_config")
		certMap["certificate_config_location"] = json.RawMessage(pathJSON)
		patchedCert, err := json.Marshal(certMap)
		if err != nil {
			return nil, err
		}
		csMap["certificate"] = json.RawMessage(patchedCert)
		patchedCS, err := json.Marshal(csMap)
		if err != nil {
			return nil, err
		}
		obj["credential_source"] = json.RawMessage(patchedCS)
		return json.Marshal(obj)
	default:
		return nil, fmt.Errorf("unexpected leaf credentials type %q in impersonation chain", credType)
	}
}

func wrapCredentialsWithJSON(creds *auth.Credentials, rawJSON []byte) *auth.Credentials {
	if creds == nil {
		return nil
	}
	return auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider:          creds.TokenProvider,
		JSON:                   rawJSON,
		ProjectIDProvider:      auth.CredentialsPropertyFunc(creds.ProjectID),
		QuotaProjectIDProvider: auth.CredentialsPropertyFunc(creds.QuotaProjectID),
		UniverseDomainProvider: auth.CredentialsPropertyFunc(creds.UniverseDomain),
	})
}

func rawWellKnownGcloudDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("APPDATA"), "gcloud")
	}
	homeDir := os.Getenv("HOME")
	if homeDir == "" {
		if h, err := currentUserHomeDir(); err == nil {
			homeDir = h
		}
	}
	return filepath.Join(homeDir, ".config", "gcloud")
}

func rawWellKnownCredentialsFile() string {
	return filepath.Join(rawWellKnownGcloudDir(), "application_default_credentials.json")
}

func rawWellKnownCertificateConfigFile() string {
	return filepath.Join(rawWellKnownGcloudDir(), "certificate_config.json")
}

// WellKnownCredentialsFile returns the gcloud application default credentials
// file that Credentials reads when GOOGLE_APPLICATION_CREDENTIALS is unset, or
// "" when no absolute home directory is known.
func WellKnownCredentialsFile() string {
	path := rawWellKnownCredentialsFile()
	if !filepath.IsAbs(path) {
		return ""
	}
	return path
}

func isMissingCredentialsPath(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// CredentialsFileReadErrPrefix is the error prefix used when wrapping errors
// returned while reading a credentials file.
const CredentialsFileReadErrPrefix = "reading credentials file"

func credentialsPathError(op, path string, err error) error {
	return fmt.Errorf("%s: %w", CredentialsFileReadErrPrefix, &fs.PathError{
		Op:   op,
		Path: path,
		Err:  err,
	})
}

// WrapCredentialsReadError wraps an error returned while reading a credentials
// file at path with prefix. It returns nil when err is nil. When err already
// wraps a non-nil *fs.PathError (aliased as *os.PathError) whose Path equals
// path, it omits the redundant path and formats "<prefix>: <err>" (or returns
// err unchanged when prefix is empty). Otherwise it formats "<prefix> %q: <err>"
// (or "%q: <err>" when prefix is empty), preserving the error chain via %w.
func WrapCredentialsReadError(prefix, path string, err error) error {
	if err == nil {
		return nil
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) && pathErr != nil && pathErr.Path == path {
		if prefix == "" {
			return err
		}
		return fmt.Errorf("%s: %w", prefix, err)
	}
	if prefix == "" {
		return fmt.Errorf("%q: %w", path, err)
	}
	return fmt.Errorf("%s %q: %w", prefix, path, err)
}

func readBoundedCredentialsReader(path string, r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, WrapCredentialsReadError(CredentialsFileReadErrPrefix, path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, credentialsPathError(
			"read",
			path,
			fmt.Errorf("content exceeds maximum size of %d bytes", maxBytes),
		)
	}
	return data, nil
}

func readBoundedCredentialsFileAttempt(path string, attempt int) ([]byte, bool, error) {
	info, err := statCredentialsFile(path)
	if err != nil {
		wrapped := WrapCredentialsReadError(CredentialsFileReadErrPrefix, path, err)
		if attempt == 0 {
			return nil, false, &credentialsStatError{err: wrapped}
		}
		return nil, false, wrapped
	}
	if !info.Mode().IsRegular() {
		return nil, false, credentialsPathError("open", path, errors.New("path is not a regular file"))
	}
	if info.Size() > maxCredentialsFileBytes {
		return nil, false, credentialsPathError(
			"open",
			path,
			fmt.Errorf("file size %d exceeds maximum size of %d bytes", info.Size(), maxCredentialsFileBytes),
		)
	}
	// Prime info's file identity before opening so platforms that resolve
	// os.SameFile file IDs lazily by path (such as Windows) capture the
	// pre-open file rather than any post-replacement file at the same path.
	if !sameCredentialsFile(info, info) {
		return nil, false, credentialsPathError("open", path, errCredentialsFileChanged)
	}
	f, err := openCredentialsFile(path)
	if err != nil {
		return nil, false, WrapCredentialsReadError(CredentialsFileReadErrPrefix, path, err)
	}
	defer func() { _ = f.Close() }()
	fInfo, err := f.Stat()
	if err != nil {
		return nil, false, WrapCredentialsReadError(CredentialsFileReadErrPrefix, path, err)
	}
	if !fInfo.Mode().IsRegular() {
		return nil, false, credentialsPathError("open", path, errors.New("path is not a regular file"))
	}
	if !sameCredentialsFile(info, fInfo) {
		return nil, true, nil
	}
	if fInfo.Size() > maxCredentialsFileBytes {
		return nil, false, credentialsPathError(
			"open",
			path,
			fmt.Errorf("file size %d exceeds maximum size of %d bytes", fInfo.Size(), maxCredentialsFileBytes),
		)
	}
	data, err := readBoundedCredentialsReader(path, f, maxCredentialsFileBytes)
	return data, false, err
}

func readBoundedCredentialsFile(path string) ([]byte, error) {
	for attempt := range maxCredentialsReadAttempts {
		data, retry, err := readBoundedCredentialsFileAttempt(path, attempt)
		if retry {
			continue
		}
		return data, err
	}
	return nil, credentialsPathError("open", path, errCredentialsFileChanged)
}

// checkPolicy applies the policy to a credential and then to each source
// nested in an impersonated_service_account chain, which the typed loader
// otherwise loads without exposing the source bytes.
func (l *lazyCredentials) checkPolicy(credType credentials.CredType, data []byte) error {
	if l.policy == nil {
		return nil
	}
	for depth := 0; ; depth++ {
		if depth > maxImpersonationChainDepth {
			return fmt.Errorf("impersonated_service_account source_credentials nesting depth exceeds maximum of %d", maxImpersonationChainDepth)
		}
		if err := l.policy(credType, data); err != nil {
			return err
		}
		if credType != credentials.ImpersonatedServiceAccount {
			return nil
		}
		var file struct {
			Source json.RawMessage `json:"source_credentials"`
		}
		if err := json.Unmarshal(data, &file); err != nil {
			return fmt.Errorf("parsing credentials JSON: %w", err)
		}
		src := bytes.TrimSpace(file.Source)
		if len(src) == 0 || string(src) == "null" {
			// The typed loader rejects an impersonated credential without a source.
			return nil
		}
		var header struct {
			Type credentials.CredType `json:"type"`
		}
		if err := json.Unmarshal(src, &header); err != nil {
			return fmt.Errorf("parsing source_credentials JSON: %w", err)
		}
		credType, data = header.Type, src
	}
}

// checkDetectedPolicy applies the policy to a credential file found by default
// detection. Metadata server credentials carry no JSON and are not inspected.
func (l *lazyCredentials) checkDetectedPolicy(data []byte) error {
	if l.policy == nil || len(data) == 0 {
		return nil
	}
	var header struct {
		Type credentials.CredType `json:"type"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return fmt.Errorf("parsing credentials JSON: %w", err)
	}
	return l.checkPolicy(header.Type, data)
}

func (l *lazyCredentials) Token(ctx context.Context) (*auth.Token, error) {
	creds, err := l.load()
	if err != nil {
		return nil, err
	}
	if l.closeTokenConnections {
		// The pinned library does not expose its certificate-specific transport.
		// These refreshes are synchronous: close their actual connections once all
		// token response bodies have been consumed, instead of leaving a hidden pool
		// alive until process exit. This also covers HTTP/2 and impersonation hops.
		trace, closeConnections := tokenConnectionTrace()
		defer closeConnections()
		ctx = httptrace.WithClientTrace(ctx, trace)
	}
	token, err := creds.Token(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.checkMetadataServerUniverse(ctx, creds, token); err != nil {
		return nil, err
	}
	return token, nil
}

// checkMetadataServerUniverse rejects a metadata server token from a universe
// other than the configured client universe domain. The auth transports check
// every credential before they ask for a token, except where they are built to
// skip that, as impersonate.NewCredentials does without a client or universe.
func (l *lazyCredentials) checkMetadataServerUniverse(ctx context.Context, creds *auth.Credentials, token *auth.Token) error {
	if l.clientUniverse == "" || token.MetadataString("auth.google.tokenSource") != "compute-metadata" {
		return nil
	}
	universe, err := creds.UniverseDomain(ctx)
	if err != nil {
		return fmt.Errorf("looking up the universe domain of metadata server credentials: %w", err)
	}
	if canonicalUniverseDomain(universe) != canonicalUniverseDomain(l.clientUniverse) {
		return fmt.Errorf(
			"the configured universe domain (%q) does not match the universe domain found in the credentials (%q)",
			l.clientUniverse, universe,
		)
	}
	return nil
}

func tokenConnectionTrace() (*httptrace.ClientTrace, func()) {
	var mu sync.Mutex
	connections := make(map[net.Conn]struct{})
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		mu.Lock()
		connections[info.Conn] = struct{}{}
		mu.Unlock()
	}}
	closeConnections := func() {
		mu.Lock()
		defer mu.Unlock()
		for conn := range connections {
			_ = conn.Close()
		}
	}
	return trace, closeConnections
}

func (l *lazyCredentials) property(get func(*auth.Credentials, context.Context) (string, error)) auth.CredentialsPropertyProvider {
	return auth.CredentialsPropertyFunc(func(ctx context.Context) (string, error) {
		creds, err := l.load()
		if err != nil {
			return "", err
		}
		return get(creds, ctx)
	})
}

// ConfiguredUniverseDomain returns the canonical universe domain configured via
// the last option.WithUniverseDomain in opts, or GOOGLE_CLOUD_UNIVERSE_DOMAIN
// when unset. It returns "" when neither is set.
func ConfiguredUniverseDomain(opts []option.ClientOption) string {
	return canonicalUniverseDomain(configuredUniverseDomain(opts))
}

func configuredUniverseDomain(opts []option.ClientOption) string {
	universe := ""
	if dsVal, ok := applyDialSettings(nil, opts); ok {
		universe = dialSettingsStringField(dsVal, "UniverseDomain")
	}
	if universe == "" {
		universe = os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN")
	}
	return universe
}

func applyDialSettings(scopes []string, opts []option.ClientOption) (reflect.Value, bool) {
	applyRef := reflect.ValueOf(internaloption.SkipDialSettingsValidation()).MethodByName("Apply")
	if !applyRef.IsValid() || applyRef.Type().NumIn() != 1 || applyRef.Type().In(0).Kind() != reflect.Pointer {
		return reflect.Value{}, false
	}
	dsPtr := reflect.New(applyRef.Type().In(0).Elem())
	if len(scopes) > 0 {
		if m := reflect.ValueOf(option.WithScopes(scopes...)).MethodByName("Apply"); m.IsValid() && m.Type().NumIn() == 1 && m.Type().In(0) == dsPtr.Type() {
			m.Call([]reflect.Value{dsPtr})
		}
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if m := reflect.ValueOf(opt).MethodByName("Apply"); m.IsValid() && m.Type().NumIn() == 1 && m.Type().In(0) == dsPtr.Type() {
			m.Call([]reflect.Value{dsPtr})
		}
	}
	return dsPtr.Elem(), true
}

func dialSettingsBoolField(dsVal reflect.Value, name string) bool {
	f := dsVal.FieldByName(name)
	return f.IsValid() && f.Kind() == reflect.Bool && f.Bool()
}

func dialSettingsStringField(dsVal reflect.Value, name string) string {
	f := dsVal.FieldByName(name)
	if f.IsValid() && f.Kind() == reflect.String {
		return f.String()
	}
	return ""
}

func dialSettingsBytesField(dsVal reflect.Value, name string) []byte {
	f := dsVal.FieldByName(name)
	if f.IsValid() && f.Kind() == reflect.Slice && f.Type().Elem().Kind() == reflect.Uint8 {
		return f.Bytes()
	}
	return nil
}

func dialSettingsNonNilField(dsVal reflect.Value, name string) bool {
	f := dsVal.FieldByName(name)
	return f.IsValid() && !f.IsNil()
}

func dialSettingsHasCredentialDetect(dsVal reflect.Value) bool {
	return dialSettingsStringField(dsVal, "AuthCredentialsFile") != "" ||
		len(dialSettingsBytesField(dsVal, "AuthCredentialsJSON")) > 0 ||
		dialSettingsStringField(dsVal, "CredentialsFile") != "" ||
		len(dialSettingsBytesField(dsVal, "CredentialsJSON")) > 0
}

func hasAuthOption(opts []option.ClientOption) bool {
	dsVal, ok := applyDialSettings(nil, opts)
	if !ok {
		return false
	}
	return dialSettingsBoolField(dsVal, "NoAuth") ||
		dialSettingsStringField(dsVal, "APIKey") != "" ||
		dialSettingsNonNilField(dsVal, "TokenSource") ||
		dialSettingsNonNilField(dsVal, "Credentials") ||
		dialSettingsNonNilField(dsVal, "InternalCredentials") ||
		dialSettingsNonNilField(dsVal, "AuthCredentials") ||
		dialSettingsNonNilField(dsVal, "ImpersonationConfig") ||
		dialSettingsHasCredentialDetect(dsVal)
}

type withoutAmbientClientCert struct {
	internaloption.EmbeddableAdapter
}

// WithoutAmbientClientCert suppresses ambient GOOGLE_API_USE_CLIENT_CERTIFICATE
// / GOOGLE_API_CERTIFICATE_CONFIG resolution on HTTP transports that do not
// carry an explicit endpoint.tls client certificate (such as internal
// impersonation source-credential HTTP clients).
func WithoutAmbientClientCert() option.ClientOption {
	return &withoutAmbientClientCert{}
}

func hasWithoutAmbientClientCert(opts []option.ClientOption) bool {
	for _, opt := range opts {
		if w, ok := opt.(*withoutAmbientClientCert); ok && w != nil {
			return true
		}
	}
	return false
}

type withResponseHeaderTimeout struct {
	internaloption.EmbeddableAdapter
	timeout time.Duration
}

// WithResponseHeaderTimeout configures ResponseHeaderTimeout on the owned base
// *http.Transport created by NewClient and NewImpersonationClient. It bounds
// how long the transport waits for response headers after writing a request
// without setting a whole-request http.Client.Timeout, so streaming response
// bodies remain governed by the request context. A non-positive duration is a
// no-op. If specified more than once, the last positive duration wins. Cannot
// be combined with option.WithHTTPClient.
func WithResponseHeaderTimeout(d time.Duration) option.ClientOption {
	if d <= 0 {
		return &withResponseHeaderTimeout{}
	}
	return &withResponseHeaderTimeout{timeout: d}
}

// ConfiguredResponseHeaderTimeout returns the last positive duration supplied
// via WithResponseHeaderTimeout in opts, or 0 when unset.
func ConfiguredResponseHeaderTimeout(opts []option.ClientOption) time.Duration {
	return extractResponseHeaderTimeout(opts)
}

// HasHTTPClientOption reports whether opts configures a non-nil
// option.WithHTTPClient, matching NewClient's DialSettings evaluation.
func HasHTTPClientOption(opts []option.ClientOption) bool {
	dsVal, ok := applyDialSettings(nil, opts)
	return ok && dialSettingsNonNilField(dsVal, "HTTPClient")
}

func extractResponseHeaderTimeout(opts []option.ClientOption) time.Duration {
	var timeout time.Duration
	for _, opt := range opts {
		if w, ok := opt.(*withResponseHeaderTimeout); ok && w != nil && w.timeout > 0 {
			timeout = w.timeout
		}
	}
	return timeout
}

type withTLSConfig struct {
	internaloption.EmbeddableAdapter
	cfg *tls.Config
}

// WithTLSConfig configures the TLS client settings applied to the owned base
// *http.Transport created by NewClient and NewImpersonationClient (and applied
// via ApplyTLSConfig). The supplied *tls.Config is cloned at option creation
// via CloneTLSConfigWithFloor (cloning value fields and CipherSuites, with a
// minimum TLS 1.2 floor where MinVersion below TLS 1.2 is clamped to TLS 1.2,
// higher minimums such as TLS 1.3 are preserved, and MaxVersion below TLS 1.2
// fails closed on handshake), so post-capture edits to scalar fields or
// CipherSuites do not affect the transport. Other slice or pointer fields
// remain shallow-copied per (*tls.Config).Clone. A nil tlsCfg is a no-op.
func WithTLSConfig(tlsCfg *tls.Config) option.ClientOption {
	if tlsCfg == nil {
		return &withTLSConfig{}
	}
	return &withTLSConfig{cfg: CloneTLSConfigWithFloor(tlsCfg)}
}

func extractTLSConfig(opts []option.ClientOption) *tls.Config {
	var cfg *tls.Config
	for _, opt := range opts {
		if w, ok := opt.(*withTLSConfig); ok && w != nil && w.cfg != nil {
			cfg = w.cfg
		}
	}
	return cfg
}

// CloneTLSConfigWithFloor returns a defensive clone of cfg (or a fresh
// tls.Config when cfg is nil) with MinVersion clamped to at least
// tls.VersionTLS12 while preserving any higher caller-configured minimum
// version (such as tls.VersionTLS13) and leaving MaxVersion intact so a
// MaxVersion below TLS 1.2 fails closed at handshake time.
func CloneTLSConfigWithFloor(cfg *tls.Config) *tls.Config {
	if cfg == nil {
		return &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cloned := cfg.Clone()
	cloned.CipherSuites = slices.Clone(cloned.CipherSuites)
	cloned.MinVersion = max(cloned.MinVersion, tls.VersionTLS12)
	return cloned
}

// EnsureTransportTLS12Floor ensures base.TLSClientConfig is non-nil and has
// MinVersion clamped to at least tls.VersionTLS12 without mutating any
// caller-owned *tls.Config. Higher minimums such as tls.VersionTLS13 and any
// configured MaxVersion are preserved.
func EnsureTransportTLS12Floor(base *http.Transport) {
	if base == nil {
		return
	}
	base.TLSClientConfig = CloneTLSConfigWithFloor(base.TLSClientConfig)
}

// ApplyTLSConfig applies the last non-nil WithTLSConfig option in opts to
// base.TLSClientConfig using a defensive clone, enforcing a minimum floor of
// tls.VersionTLS12 while preserving any higher caller-configured minimum
// version (such as tls.VersionTLS13). If the supplied TLS config does not
// specify a client certificate (GetClientCertificate or Certificates), any
// existing GetClientCertificate callback already configured on base is
// preserved.
func ApplyTLSConfig(base *http.Transport, opts []option.ClientOption) {
	if base == nil {
		return
	}
	customTLS := extractTLSConfig(opts)
	if customTLS == nil {
		return
	}
	cloned := CloneTLSConfigWithFloor(customTLS)
	if cloned.GetClientCertificate == nil && len(cloned.Certificates) == 0 &&
		base.TLSClientConfig != nil && base.TLSClientConfig.GetClientCertificate != nil {
		cloned.GetClientCertificate = base.TLSClientConfig.GetClientCertificate
	}
	base.TLSClientConfig = cloned
}

// NewClient creates an API client and returns its endpoint and pool cleanup.
// It also owns ADC token transport when options only configure the API. For
// owned clients (when option.WithHTTPClient is not supplied), it enforces an
// explicit TLS 1.2 minimum floor on the base transport and refuses HTTP
// redirects (http.ErrUseLastResponse) without setting a whole-request timeout.
// Explicit credentials and option.WithHTTPClient clients retain their
// caller-owned lifetime and configuration.
func NewClient(ctx context.Context, scopes []string, opts ...option.ClientOption) (*http.Client, string, func(), error) {
	return newClientWithOptions(ctx, scopes, 0, 0, opts...)
}

// NewImpersonationClient creates an API HTTP client hardened for IAM
// Credentials service-account impersonation calls. For owned clients (when
// option.WithHTTPClient is not supplied), it enforces NewClient's explicit
// TLS 1.2 minimum floor and redirect refusal, bounds stalled response headers
// to ImpersonationResponseHeaderTimeout (preserving any positive
// ResponseHeaderTimeout already configured on the base transport), and bounds
// end-to-end requests to ImpersonationClientTimeout. When option.WithHTTPClient
// is supplied, it returns a shallow copy of the caller's client without
// mutating the caller or its transport, adding redirect refusal if
// CheckRedirect is nil and ImpersonationClientTimeout if Timeout is not
// positive (positive caller timeouts, custom CheckRedirect callbacks, and
// caller-configured transports are preserved).
func NewImpersonationClient(ctx context.Context, scopes []string, opts ...option.ClientOption) (*http.Client, string, func(), error) {
	return newClientWithOptions(ctx, scopes, ImpersonationResponseHeaderTimeout, ImpersonationClientTimeout, opts...)
}

func newClientWithOptions(
	ctx context.Context,
	scopes []string,
	responseHeaderTimeout time.Duration,
	clientTimeout time.Duration,
	opts ...option.ClientOption,
) (*http.Client, string, func(), error) {
	if dsVal, ok := applyDialSettings(nil, opts); ok {
		if dialSettingsNonNilField(dsVal, "ImpersonationConfig") {
			return nil, "", nil, errors.New("googlehttp: option.ImpersonateCredentials is not supported; use googlehttp.ImpersonatedCredentials with option.WithAuthCredentials")
		}
		if dialSettingsNonNilField(dsVal, "HTTPClient") {
			if extractTLSConfig(opts) != nil {
				return nil, "", nil, errors.New("googlehttp: WithTLSConfig cannot be combined with option.WithHTTPClient")
			}
			if extractResponseHeaderTimeout(opts) > 0 {
				return nil, "", nil, errors.New("googlehttp: WithResponseHeaderTimeout cannot be combined with option.WithHTTPClient")
			}
			// A supplied client and its pools belong to the caller.
			client, endpoint, err := htransport.NewClient(ctx, opts...)
			if err == nil && clientTimeout > 0 {
				client = hardenImpersonationHTTPClient(client, clientTimeout)
			}
			return client, endpoint, func() {}, err
		}
		if dialSettingsNonNilField(dsVal, "TokenSource") &&
			(dialSettingsNonNilField(dsVal, "Credentials") ||
				dialSettingsNonNilField(dsVal, "InternalCredentials") ||
				dialSettingsNonNilField(dsVal, "AuthCredentials")) {
			return nil, "", nil, errors.New("googlehttp: option.WithTokenSource cannot be combined with explicit credential options")
		}
	}
	closeAuth := func() {}
	if !hasAuthOption(opts) {
		if isNewAuthLibraryDisabled() {
			return nil, "", nil, errLegacyAuthLibUnsupported
		}
		// Leave DetectOptions.UniverseDomain empty so service_account,
		// external_account, impersonated_service_account, and ambient ADC keep
		// their declared universe_domain. The API transport then fails closed,
		// before sending a token, when it differs from the configured universe.
		// The credentials also check metadata server tokens against a
		// configured universe domain themselves.
		resolveAmbientCert, explicitCert := tokenClientCertOptions(opts)
		creds, cleanup, err := credentialsForUniverse(
			credentials.DetectOptions{Scopes: scopes, UseSelfSignedJWT: true},
			nil, nil, configuredUniverseDomain(opts),
			resolveAmbientCert, explicitCert,
		)
		if err != nil {
			return nil, "", nil, err
		}
		closeAuth = cleanup
		// Strip nil WithAuthCredentials options and append after caller options so
		// a no-op option.WithAuthCredentials(nil) in opts cannot clear AuthCredentials.
		opts = append(stripNilAuthCredentialsOptions(opts), option.WithAuthCredentials(creds))
	} else if hasCredentialDetectOption(opts) {
		resolvedOpts, cleanup, err := resolveRawCredentialOptions(scopes, opts)
		if err != nil {
			return nil, "", nil, err
		}
		if cleanup != nil {
			closeAuth = cleanup
		}
		opts = resolvedOpts
	}
	base, err := newBase()
	if err != nil {
		closeAuth()
		return nil, "", nil, err
	}
	if explicitHeaderTimeout := extractResponseHeaderTimeout(opts); explicitHeaderTimeout > 0 {
		base.ResponseHeaderTimeout = explicitHeaderTimeout
	} else if responseHeaderTimeout > 0 && base.ResponseHeaderTimeout <= 0 {
		base.ResponseHeaderTimeout = responseHeaderTimeout
	}
	cleanup := func() {
		base.CloseIdleConnections()
		closeAuth()
	}
	certSrc := explicitClientCertSource(opts)
	resolvedCertSrc, err := configureAPICertificateSource(base, opts)
	if err != nil {
		cleanup()
		return nil, "", nil, err
	}
	ApplyTLSConfig(base, opts)
	allOpts := append([]option.ClientOption{option.WithScopes(scopes...)}, opts...)
	if u := configuredUniverseDomain(opts); u != "" && u != canonicalUniverseDomain(u) {
		allOpts = append(allOpts, option.WithUniverseDomain(canonicalUniverseDomain(u)))
	}
	allOpts = canonicalizeGDUAuthCredentials(allOpts)
	if certSrc == nil && !hasWithoutAmbientClientCert(opts) && !hasExplicitClientCertSourceOption(opts) {
		suppressAmbientCert, err := shouldSuppressAmbientDefaultCert(configuredUniverseDomain(opts))
		if err != nil {
			cleanup()
			return nil, "", nil, err
		}
		if suppressAmbientCert {
			allOpts = append(allOpts, WithoutAmbientClientCert())
		}
	}
	transportOpts := TransportOptionsWithExplicitClientCert(allOpts)
	var legacyCreds *google.Credentials
	if dsVal, ok := applyDialSettings(nil, transportOpts); ok {
		if isNewAuthLibraryDisabled() && dialSettingsNonNilField(dsVal, "AuthCredentials") {
			cleanup()
			return nil, "", nil, errLegacyAuthLibUnsupported
		}
		legacyCreds = effectiveLegacyCredentials(dsVal)
	}
	rt, err := newAPITransport(ctx, base, transportOpts...)
	if err != nil {
		cleanup()
		return nil, "", nil, err
	}
	if legacyCreds != nil {
		rt = &universeValidatingRoundTripper{
			base:             rt,
			configuredDomain: configuredUniverseDomain(opts),
			creds:            legacyCreds,
		}
	}
	client := &http.Client{
		Transport: rt,
		Timeout:   clientTimeout,
		// Refuse redirects so authTransport never re-sends bearer tokens to a
		// redirect target (matching cloud.google.com/go/auth DisableRedirects).
		CheckRedirect: refuseRedirects,
	}
	// Resolve the endpoint using the complete, already-validated options. Only
	// the HTTP client is replaced. Skip the second validation because adding that
	// client conflicts with options (such as certificate sources or quota project)
	// that already applied to rt; endpoint resolution does not allocate a pool.
	endpointOpts := append([]option.ClientOption{}, allOpts...)
	suppressAmbientCertSrc := certSrc
	if suppressAmbientCertSrc == nil && hasWithoutAmbientClientCert(allOpts) {
		suppressAmbientCertSrc = noClientCertSource
	}
	if suppressAmbientCertSrc != nil {
		endpoint, resolvedDefault := inspectEndpointDialSettings(allOpts)
		if endpoint == "" && resolvedDefault == "" {
			return client, "", cleanup, nil
		}
		// Suppress ambient GOOGLE_API_CERTIFICATE_CONFIG resolution in
		// htransport.NewClient when WithTLSConfig already supplies a client
		// certificate or WithoutAmbientClientCert disables ambient discovery
		// (and pin the resolved default endpoint when empty so non-default
		// universes do not hit errUniverseNotSupportedMTLS or rewrite to
		// *.mtls.googleapis.com); WithHTTPClient prevents any transport or
		// token use.
		if endpoint == "" {
			endpointOpts = append(endpointOpts, option.WithEndpoint(resolvedDefault))
		}
		endpointOpts = append(endpointOpts, option.WithClientCertSource(suppressAmbientCertSrc))
	} else if resolvedCertSrc != nil {
		// Forward the certificate source resolved via cloud.google.com/go/auth
		// (which supports workload X.509 certificate configs, auto-mTLS, and
		// GOOGLE_API_USE_CLIENT_CERTIFICATE="1") so htransport.NewClient does
		// not fall back to legacy google.golang.org/api/internal/cert.DefaultSource()
		// (which ignores workload certs and leaks config file handles on Windows).
		if !hasExplicitClientCertSourceOption(allOpts) {
			endpointOpts = append(endpointOpts, option.WithClientCertSource(resolvedCertSrc))
		}
		endpoint, resolvedDefault, defaultMTLS, universe := parseEndpointDialSettings(allOpts)
		mode := mtlsEndpointMode()
		if endpoint == "" && universe == "googleapis.com" {
			if defaultMTLS != "" && (mode == "always" || mode == "auto") {
				endpointOpts = append(endpointOpts, option.WithEndpoint(defaultMTLS))
			} else if defaultMTLS == "" && resolvedDefault != "" {
				endpointOpts = append(endpointOpts, option.WithEndpoint(resolvedDefault))
			}
		}
	}
	endpointOpts = append(endpointOpts, option.WithHTTPClient(client), internaloption.SkipDialSettingsValidation())
	_, endpoint, err := newAPIClient(ctx, endpointOpts...)
	if err != nil {
		cleanup()
		return nil, "", nil, err
	}
	return client, endpoint, cleanup, nil
}

// ConfigureAPICertificate resolves ambient (SecureConnect/DCA/workload) or
// explicit option.WithClientCertSource client certificate callbacks and
// installs the resulting provider on base.TLSClientConfig.GetClientCertificate,
// enforcing a minimum tls.VersionTLS12 floor without mutating any previously
// attached TLS config.
func ConfigureAPICertificate(base *http.Transport, opts []option.ClientOption) error {
	return configureAPICertificate(base, opts)
}

// ResolveClientCertProvider resolves any ambient (SecureConnect/DCA/workload)
// or explicit option.WithClientCertSource client certificate callback for opts.
// It returns (nil, nil) when no client certificate provider is active.
func ResolveClientCertProvider(opts []option.ClientOption) (func(*tls.CertificateRequestInfo) (*tls.Certificate, error), error) {
	base := &http.Transport{}
	defer base.CloseIdleConnections()
	if err := configureAPICertificate(base, opts); err != nil {
		return nil, err
	}
	if base.TLSClientConfig == nil {
		return nil, nil
	}
	return base.TLSClientConfig.GetClientCertificate, nil
}

func mtlsEndpointMode() string {
	mode := os.Getenv("GOOGLE_API_USE_MTLS_ENDPOINT")
	if mode == "" {
		mode = os.Getenv("GOOGLE_API_USE_MTLS")
	}
	if mode == "" {
		return "auto"
	}
	return strings.ToLower(mode)
}

// IsMTLSAlwaysMode reports whether GOOGLE_API_USE_MTLS_ENDPOINT (or the
// deprecated GOOGLE_API_USE_MTLS fallback) is set to "always"
// (case-insensitive).
func IsMTLSAlwaysMode() bool {
	return mtlsEndpointMode() == "always"
}

func inspectEndpointDialSettings(opts []option.ClientOption) (endpoint, resolvedDefault string) {
	endpoint, resolvedDefault, _, _ = parseEndpointDialSettings(opts)
	return endpoint, resolvedDefault
}

func parseEndpointDialSettings(opts []option.ClientOption) (endpoint, resolvedDefault, defaultMTLS, universe string) {
	applyRef := reflect.ValueOf(internaloption.SkipDialSettingsValidation()).MethodByName("Apply")
	if !applyRef.IsValid() || applyRef.Type().NumIn() != 1 || applyRef.Type().In(0).Kind() != reflect.Pointer {
		return "", "", "", ""
	}
	dsPtr := reflect.New(applyRef.Type().In(0).Elem())
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if m := reflect.ValueOf(opt).MethodByName("Apply"); m.IsValid() && m.Type().NumIn() == 1 && m.Type().In(0) == dsPtr.Type() {
			m.Call([]reflect.Value{dsPtr})
		}
	}
	dsVal := dsPtr.Elem()
	strField := func(name string) string {
		f := dsVal.FieldByName(name)
		if f.IsValid() && f.Kind() == reflect.String {
			return f.String()
		}
		return ""
	}
	endpoint = strField("Endpoint")
	defaultEndpoint := strField("DefaultEndpoint")
	defaultTemplate := strField("DefaultEndpointTemplate")
	defaultMTLS = strField("DefaultMTLSEndpoint")
	universe = strField("UniverseDomain")
	if universe == "" {
		universe = os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN")
	}
	if universe == "" {
		universe = "googleapis.com"
	}
	universe = canonicalUniverseDomain(universe)
	resolvedDefault = defaultEndpoint
	if defaultTemplate != "" {
		resolvedDefault = strings.Replace(defaultTemplate, "UNIVERSE_DOMAIN", universe, 1)
	}
	if universe == "googleapis.com" && IsMTLSAlwaysMode() && defaultMTLS != "" {
		resolvedDefault = defaultMTLS
	}
	return endpoint, resolvedDefault, defaultMTLS, universe
}

// ExplicitClientCertSourceFromTLS returns an option.ClientCertSource backed by
// tlsCfg's GetClientCertificate callback or first static certificate, or nil
// when tlsCfg supplies neither.
func ExplicitClientCertSourceFromTLS(tlsCfg *tls.Config) option.ClientCertSource {
	if tlsCfg == nil {
		return nil
	}
	if tlsCfg.GetClientCertificate != nil {
		return tlsCfg.GetClientCertificate
	}
	if len(tlsCfg.Certificates) > 0 {
		cert := tlsCfg.Certificates[0]
		return func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cert, nil
		}
	}
	return nil
}

// ExplicitClientCertSource returns an option.ClientCertSource derived from the
// last WithTLSConfig option in opts when it supplies a client certificate.
func ExplicitClientCertSource(opts []option.ClientOption) option.ClientCertSource {
	return explicitClientCertSource(opts)
}

func explicitClientCertSource(opts []option.ClientOption) option.ClientCertSource {
	return ExplicitClientCertSourceFromTLS(extractTLSConfig(opts))
}

// HasCredentialDetectOption reports whether opts configures raw JSON or file
// credentials via option.WithCredentialsFile/JSON or
// option.WithAuthCredentialsFile/JSON.
func HasCredentialDetectOption(opts []option.ClientOption) bool {
	return hasCredentialDetectOption(opts)
}

func isCredentialDetectOption(opt option.ClientOption) bool {
	if opt == nil {
		return false
	}
	return hasCredentialDetectOption([]option.ClientOption{opt})
}

func hasCredentialDetectOption(opts []option.ClientOption) bool {
	dsVal, ok := applyDialSettings(nil, opts)
	if !ok {
		return false
	}
	return dialSettingsHasCredentialDetect(dsVal)
}

func checkDeclaredCredentialType(data []byte, expected credentials.CredType) error {
	var header struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return fmt.Errorf("unable to parse credential type: %w", err)
	}
	if header.Type == "" {
		return errors.New("missing `type` field in credential")
	}
	if credentials.CredType(header.Type) != expected {
		return fmt.Errorf("credential type mismatch: got %q, expected %q", header.Type, expected)
	}
	return nil
}

// resolveRawCredentialOptions resolves raw JSON/file credential options
// (WithAuthCredentialsJSON/File and deprecated WithCredentialsJSON/File)
// through credentialsForUniverse and replaces them with
// option.WithAuthCredentials so httptransport.NewClient never invokes
// resolveDetectOptions or attaches client certificates to sovereign token
// exchanges. Combining raw credential options with option.WithTokenSource or
// supplying multiple raw credential options fails closed immediately here;
// other non-raw auth option combinations are left untouched so
// DialSettings.Validate produces its standard error.
func resolveRawCredentialOptions(scopes []string, opts []option.ClientOption) ([]option.ClientOption, func(), error) {
	dsVal, ok := applyDialSettings(scopes, opts)
	if !ok {
		return opts, nil, nil
	}
	strSliceField := func(name string) []string {
		f := dsVal.FieldByName(name)
		if f.IsValid() && f.CanInterface() {
			s, _ := f.Interface().([]string)
			return s
		}
		return nil
	}
	if dialSettingsNonNilField(dsVal, "TokenSource") {
		return nil, nil, errors.New("googlehttp: option.WithTokenSource cannot be combined with raw credential options")
	}
	// Preserve upstream validation and precedence when any other auth option is set.
	if dialSettingsBoolField(dsVal, "NoAuth") || dialSettingsStringField(dsVal, "APIKey") != "" ||
		dialSettingsNonNilField(dsVal, "Credentials") ||
		dialSettingsNonNilField(dsVal, "InternalCredentials") || dialSettingsNonNilField(dsVal, "AuthCredentials") ||
		dialSettingsNonNilField(dsVal, "ImpersonationConfig") {
		return opts, nil, nil
	}
	authJSON := dialSettingsBytesField(dsVal, "AuthCredentialsJSON")
	authFile := dialSettingsStringField(dsVal, "AuthCredentialsFile")
	credJSON := dialSettingsBytesField(dsVal, "CredentialsJSON")
	credFile := dialSettingsStringField(dsVal, "CredentialsFile")
	rawCount := 0
	if len(authJSON) > 0 {
		rawCount++
	}
	if authFile != "" {
		rawCount++
	}
	if len(credJSON) > 0 {
		rawCount++
	}
	if credFile != "" {
		rawCount++
	}
	if rawCount != 1 {
		if rawCount > 1 && dialSettingsBoolField(dsVal, "SkipValidation") {
			return nil, nil, errors.New("googlehttp: multiple raw credential options provided")
		}
		return opts, nil, nil
	}
	effectiveScopes := slices.Clone(strSliceField("Scopes"))
	audiences := strSliceField("Audiences")
	if !dialSettingsBoolField(dsVal, "SkipValidation") && len(effectiveScopes) > 0 && len(audiences) > 0 {
		return opts, nil, nil
	}
	if isNewAuthLibraryDisabled() {
		return nil, nil, errLegacyAuthLibUnsupported
	}

	var (
		rawJSON   []byte
		checkType bool
		expected  credentials.CredType
		err       error
	)
	switch {
	case len(authJSON) > 0:
		rawJSON = slices.Clone(authJSON)
		checkType = true
		expected = credentials.CredType(dialSettingsStringField(dsVal, "AuthCredentialsType"))
	case authFile != "":
		rawJSON, err = readBoundedCredentialsFile(authFile)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot read credentials file: %w", err)
		}
		checkType = true
		expected = credentials.CredType(dialSettingsStringField(dsVal, "AuthCredentialsType"))
	case len(credJSON) > 0:
		rawJSON = slices.Clone(credJSON)
	case credFile != "":
		rawJSON, err = readBoundedCredentialsFile(credFile)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot read credentials file: %w", err)
		}
	}
	if checkType {
		if err := checkDeclaredCredentialType(rawJSON, expected); err != nil {
			return nil, nil, err
		}
	}

	var aud string
	if len(audiences) > 0 {
		aud = audiences[0]
	}
	if len(effectiveScopes) == 0 && aud == "" {
		if defScopes := strSliceField("DefaultScopes"); len(defScopes) > 0 {
			effectiveScopes = slices.Clone(defScopes)
		}
	}
	if len(effectiveScopes) == 0 && aud == "" {
		aud = dialSettingsStringField(dsVal, "DefaultAudience")
	}
	var logger *slog.Logger
	if f := dsVal.FieldByName("Logger"); f.IsValid() && f.CanInterface() {
		logger, _ = f.Interface().(*slog.Logger)
	}
	clientUniverse := configuredUniverseDomain(opts)
	canonUniverse := canonicalUniverseDomain(clientUniverse)
	useSelfSignedJWT := dialSettingsBoolField(dsVal, "EnableJwtWithScope") || aud != "" ||
		(canonUniverse != "" && canonUniverse != "googleapis.com")
	detect := credentials.DetectOptions{
		Scopes:           effectiveScopes,
		Audience:         aud,
		UseSelfSignedJWT: useSelfSignedJWT,
		Logger:           logger,
	}
	resolveAmbientCert, explicitCert := tokenClientCertOptions(opts)
	creds, cleanup, err := credentialsForUniverse(detect, rawJSON, nil, clientUniverse, resolveAmbientCert, explicitCert)
	if err != nil {
		return nil, nil, err
	}
	filtered := make([]option.ClientOption, 0, len(opts)+1)
	for _, opt := range opts {
		if isCredentialDetectOption(opt) || isNilAuthCredentialsOption(opt) {
			continue
		}
		filtered = append(filtered, opt)
	}
	// Append after caller options so a trailing option.WithAuthCredentials(nil)
	// cannot overwrite the resolved credentials.
	filtered = append(filtered, option.WithAuthCredentials(creds))
	return filtered, cleanup, nil
}

// HasExplicitClientCert reports whether opts includes a WithTLSConfig option
// that already configures an explicit client certificate via Certificates or
// GetClientCertificate.
func HasExplicitClientCert(opts []option.ClientOption) bool {
	return explicitClientCertSource(opts) != nil
}

func noClientCertSource(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return &tls.Certificate{}, nil
}

// TransportOptionsWithExplicitClientCert appends a synthetic
// option.WithClientCertSource derived from WithTLSConfig when opts already
// configures an explicit client certificate and does not rely on raw credential
// detection options, preventing htransport.NewTransport from resolving ambient
// GOOGLE_API_CERTIFICATE_CONFIG in the new auth transport path. When
// WithoutAmbientClientCert is set without raw credential detection options, an
// empty-certificate ClientCertSource suppresses ambient discovery without
// sending a client certificate or violating crypto/tls's non-nil contract.
// Whenever explicit client cert configuration (or WithoutAmbientClientCert) is
// present on a non-default universe domain without an explicit endpoint
// override, it also pins a resolved endpoint—independently of whether raw
// credential detection options are present—so cloud.google.com/go/auth's
// non-GDU mTLS guard does not reject the transport options before endpoint
// selection runs.
func TransportOptionsWithExplicitClientCert(opts []option.ClientOption) []option.ClientOption {
	certSrc := explicitClientCertSource(opts)
	if certSrc == nil && hasWithoutAmbientClientCert(opts) {
		certSrc = noClientCertSource
	}
	if certSrc == nil {
		return opts
	}
	var extra []option.ClientOption
	if !hasCredentialDetectOption(opts) {
		extra = append(extra, option.WithClientCertSource(certSrc))
	}
	if universe := canonicalUniverseDomain(configuredUniverseDomain(opts)); universe != "" && universe != "googleapis.com" {
		endpoint, resolvedDefault := inspectEndpointDialSettings(opts)
		if endpoint == "" {
			if resolvedDefault == "" {
				resolvedDefault = "https://" + universe
			}
			extra = append(extra, option.WithEndpoint(resolvedDefault))
		}
	}
	if len(extra) == 0 {
		return opts
	}
	out := make([]option.ClientOption, 0, len(opts)+len(extra))
	out = append(out, opts...)
	out = append(out, extra...)
	return out
}

var nilAuthCredsSentinel = &auth.Credentials{}

func extractAuthCredentialsOption(opt option.ClientOption) (*auth.Credentials, bool) {
	if opt == nil {
		return nil, false
	}
	dsVal, applied := applyDialSettings(nil, []option.ClientOption{
		option.WithAuthCredentials(nilAuthCredsSentinel),
		opt,
	})
	if !applied {
		return nil, false
	}
	field := dsVal.FieldByName("AuthCredentials")
	if !field.IsValid() || !field.CanInterface() {
		return nil, false
	}
	creds, _ := field.Interface().(*auth.Credentials)
	if creds == nilAuthCredsSentinel {
		return nil, false
	}
	return creds, true
}

func wrapCanonicalGDUCredentials(creds *auth.Credentials) *auth.Credentials {
	if creds == nil {
		return nil
	}
	return auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider:          creds.TokenProvider,
		JSON:                   creds.JSON(),
		ProjectIDProvider:      auth.CredentialsPropertyFunc(creds.ProjectID),
		QuotaProjectIDProvider: auth.CredentialsPropertyFunc(creds.QuotaProjectID),
		UniverseDomainProvider: auth.CredentialsPropertyFunc(func(ctx context.Context) (string, error) {
			u, err := creds.UniverseDomain(ctx)
			if err != nil {
				return "", err
			}
			return canonicalUniverseDomain(u), nil
		}),
	})
}

func isNilAuthCredentialsOption(opt option.ClientOption) bool {
	creds, ok := extractAuthCredentialsOption(opt)
	return ok && creds == nil
}

func stripNilAuthCredentialsOptions(opts []option.ClientOption) []option.ClientOption {
	filtered := make([]option.ClientOption, 0, len(opts)+1)
	for _, opt := range opts {
		if isNilAuthCredentialsOption(opt) {
			continue
		}
		filtered = append(filtered, opt)
	}
	return filtered
}

func extractLegacyCredentialsOption(opt option.ClientOption) (creds *google.Credentials, internalOpt bool, ok bool) {
	if opt == nil {
		return nil, false, false
	}
	dsVal, applied := applyDialSettings(nil, []option.ClientOption{opt})
	if !applied {
		return nil, false, false
	}
	if field := dsVal.FieldByName("InternalCredentials"); field.IsValid() && field.CanInterface() {
		if c, _ := field.Interface().(*google.Credentials); c != nil {
			return c, true, true
		}
	}
	if field := dsVal.FieldByName("Credentials"); field.IsValid() && field.CanInterface() {
		if c, _ := field.Interface().(*google.Credentials); c != nil {
			return c, false, true
		}
	}
	return nil, false, false
}

func effectiveLegacyCredentials(dsVal reflect.Value) *google.Credentials {
	if dialSettingsBoolField(dsVal, "NoAuth") || dialSettingsStringField(dsVal, "APIKey") != "" {
		return nil
	}
	for _, fieldName := range []string{"InternalCredentials", "Credentials"} {
		f := dsVal.FieldByName(fieldName)
		if f.IsValid() && f.CanInterface() {
			if creds, ok := f.Interface().(*google.Credentials); ok && creds != nil {
				return creds
			}
		}
	}
	return nil
}

type universeValidatingRoundTripper struct {
	base             http.RoundTripper
	configuredDomain string
	creds            *google.Credentials
}

func closeRequestBody(req *http.Request) {
	if req != nil && req.Body != nil {
		_ = req.Body.Close()
	}
}

func (u *universeValidatingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req != nil {
		if err := req.Context().Err(); err != nil {
			closeRequestBody(req)
			return nil, err
		}
	}
	credDomain, err := u.creds.GetUniverseDomain()
	if err != nil {
		closeRequestBody(req)
		return nil, err
	}
	want := canonicalUniverseDomain(u.configuredDomain)
	if want == "" {
		want = "googleapis.com"
	}
	got := canonicalUniverseDomain(credDomain)
	if got == "" {
		got = "googleapis.com"
	}
	if got != want {
		closeRequestBody(req)
		return nil, fmt.Errorf(
			"the configured universe domain (%q) does not match the universe domain found in the credentials (%q)",
			want, got,
		)
	}
	return u.base.RoundTrip(req)
}

type nilTokenSource struct{}

func (nilTokenSource) Token() (*oauth2.Token, error) {
	return nil, errors.New("oauth2: Transport's Source is nil")
}

func wrapCanonicalGDULegacyCredentials(creds *google.Credentials) *google.Credentials {
	if creds == nil {
		return nil
	}
	ts := creds.TokenSource
	if ts == nil {
		ts = nilTokenSource{}
	}
	return &google.Credentials{
		ProjectID:   creds.ProjectID,
		TokenSource: ts,
		JSON:        creds.JSON,
		UniverseDomainProvider: func() (string, error) {
			u, err := creds.GetUniverseDomain()
			if err != nil {
				return "", err
			}
			return canonicalUniverseDomain(u), nil
		},
	}
}

func canonicalizeGDUAuthCredentials(opts []option.ClientOption) []option.ClientOption {
	var out []option.ClientOption
	for i, opt := range opts {
		if creds, ok := extractAuthCredentialsOption(opt); ok && creds != nil {
			if out == nil {
				out = append([]option.ClientOption(nil), opts...)
			}
			out[i] = option.WithAuthCredentials(wrapCanonicalGDUCredentials(creds))
			continue
		}
		if gCreds, internalOpt, ok := extractLegacyCredentialsOption(opt); ok && gCreds != nil {
			if out == nil {
				out = append([]option.ClientOption(nil), opts...)
			}
			wrapped := wrapCanonicalGDULegacyCredentials(gCreds)
			if internalOpt {
				out[i] = internaloption.WithCredentials(wrapped)
			} else {
				out[i] = option.WithCredentials(wrapped)
			}
		}
	}
	if out == nil {
		return opts
	}
	return out
}

func isNewAuthLibraryDisabled() bool {
	b, err := strconv.ParseBool(os.Getenv("GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB"))
	return err == nil && b
}

func explicitClientCertSourceOption(opts []option.ClientOption) option.ClientCertSource {
	dsVal, ok := applyDialSettings(nil, opts)
	if !ok {
		return nil
	}
	field := dsVal.FieldByName("ClientCertSource")
	if !field.IsValid() || !field.CanInterface() {
		return nil
	}
	source, _ := field.Interface().(option.ClientCertSource)
	return source
}

func hasExplicitClientCertSourceOption(opts []option.ClientOption) bool {
	return explicitClientCertSourceOption(opts) != nil
}

func tokenClientCertOptions(opts []option.ClientOption) (resolveAmbientCert bool, explicitCert option.ClientCertSource) {
	if explicitClientCertSource(opts) != nil || hasWithoutAmbientClientCert(opts) {
		return false, nil
	}
	if src := explicitClientCertSourceOption(opts); src != nil {
		return false, src
	}
	return true, nil
}

// configureAPICertificate resolves the provider before auth middleware wraps the
// retained pool. NewTransport leaves this step to callers supplying a base.
func configureAPICertificate(base *http.Transport, opts []option.ClientOption) error {
	_, err := configureAPICertificateSource(base, opts)
	return err
}

func configureAPICertificateSource(base *http.Transport, opts []option.ClientOption) (option.ClientCertSource, error) {
	if HasExplicitClientCert(opts) || hasWithoutAmbientClientCert(opts) {
		return nil, nil
	}
	config := &httptransport.Options{DisableAuthentication: true, BaseRoundTripper: base}
	explicitCertSource := false
	if dsVal, ok := applyDialSettings(nil, opts); ok {
		if field := dsVal.FieldByName("ClientCertSource"); field.IsValid() && field.CanInterface() {
			if source, _ := field.Interface().(option.ClientCertSource); source != nil {
				config.ClientCertProvider = source
				explicitCertSource = true
			}
		}
		config.UniverseDomain = dialSettingsStringField(dsVal, "UniverseDomain")
		config.Endpoint = dialSettingsStringField(dsVal, "Endpoint")
	}
	if config.UniverseDomain == "" {
		config.UniverseDomain = os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN")
	}
	config.UniverseDomain = canonicalUniverseDomain(config.UniverseDomain)
	if config.Endpoint == "" && config.UniverseDomain != "" && config.UniverseDomain != "googleapis.com" && IsMTLSAlwaysMode() {
		return nil, fmt.Errorf("mTLS is not supported for universe domain %q", config.UniverseDomain)
	}
	if explicitCertSource {
		if set, enabled := ambientClientCertEnvState(); set && !enabled {
			return nil, nil
		}
		if config.Endpoint == "" && config.UniverseDomain != "" && config.UniverseDomain != "googleapis.com" {
			if mode := mtlsEndpointMode(); mode == "always" || mode == "auto" {
				return nil, fmt.Errorf("mTLS client certificate is not supported for universe domain %q", config.UniverseDomain)
			}
		}
		base.TLSClientConfig = CloneTLSConfigWithFloor(base.TLSClientConfig)
		base.TLSClientConfig.GetClientCertificate = config.ClientCertProvider
		return config.ClientCertProvider, nil
	}
	suppressAmbientCert, err := shouldSuppressAmbientDefaultCert(config.UniverseDomain)
	if err != nil {
		return nil, err
	}
	if suppressAmbientCert {
		return nil, nil
	}
	if _, err := newAuthHTTPClient(config); err != nil {
		return nil, err
	}
	if config.ClientCertProvider != nil &&
		config.UniverseDomain != "" && config.UniverseDomain != "googleapis.com" {
		return nil, fmt.Errorf("mTLS client certificate is not supported for universe domain %q", config.UniverseDomain)
	}
	if config.ClientCertProvider != nil {
		base.TLSClientConfig = CloneTLSConfigWithFloor(base.TLSClientConfig)
		base.TLSClientConfig.GetClientCertificate = config.ClientCertProvider
		return config.ClientCertProvider, nil
	}
	// newBase clones DialTLSContext as well as TLSClientConfig. In particular,
	// installing the certificate must not discard a caller's TLS dialer.
	return nil, nil
}
