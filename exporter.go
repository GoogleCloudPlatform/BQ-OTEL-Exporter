// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componentstatus"
	"go.opentelemetry.io/collector/config/configretry"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.uber.org/zap"
	"golang.org/x/oauth2/google"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/impersonate"
	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"
	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/keepalive"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/diag"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

// writeAPITraceID identifies this client to the Storage Write API backend.
const writeAPITraceID = clientinfo.ExporterToken

// scopeRead is sufficient for existence and schema validation when startup is
// not authorized to create control-plane resources.
const scopeRead = "https://www.googleapis.com/auth/bigquery.readonly"

// scopeStorageReadWrite authorizes uploading offloaded payloads to GCS.
const scopeStorageReadWrite = "https://www.googleapis.com/auth/devstorage.read_write"

// writerRetryHorizon derives the signal writer's retry horizon from the
// retry_on_failure settings and the attempt timeout. A sustained stream
// outage stays retryable until it is this old; the first attempt that finds
// it older fails the batch permanently, so that its rows reach the
// quarantine table. The exporter sets the horizon only when quarantine is
// enabled: without it, failing the batch permanently would just drop it
// before its retry budget runs out.
//
// The horizon has to expire before exporterhelper's retry sender gives up,
// or the batch is dropped instead. The sender gives up once the backoff
// after a failed attempt would end past max_elapsed_time, so its last
// attempt fails later than max_elapsed_time less the longest backoff: the
// larger of initial_interval and max_interval, stretched by
// randomization_factor. That attempt reaches its verdict at most one
// timeout before it fails, and an outage the batch's first attempt found
// began at most one timeout after the batch started, so at the last verdict
// the outage is older than max_elapsed_time less the longest backoff and
// two timeouts. That is the horizon: 845s with the default settings, which
// still rides out a ten-minute outage. A budget too short to leave any gets
// a 1ns horizon, so only the first failure of an outage is retried.
//
// With retries disabled exporterhelper makes a single attempt. With
// quarantine enabled the writer then fails stream outages permanently from
// the start instead (WriterOptions.RetryDisabled); without it they stay
// retryable, so whatever sent the batch can still retry it. With no
// elapsed-time limit the sender never gives up. Neither has a horizon.
func writerRetryHorizon(retry configretry.BackOffConfig, attemptTimeout time.Duration) time.Duration {
	if !retry.Enabled || retry.MaxElapsedTime <= 0 {
		return 0
	}
	longestWait := math.Ceil(float64(max(retry.InitialInterval, retry.MaxInterval, 0)) * (1 + math.Abs(retry.RandomizationFactor)))
	margin := longestWait + 2*float64(max(attemptTimeout, 0))
	if margin < float64(retry.MaxElapsedTime) {
		return retry.MaxElapsedTime - time.Duration(margin)
	}
	return time.Nanosecond
}

// newManagedWriterClient is the external constructor seam. Keeping it narrow
// lets lifecycle tests prove which context is retained without opening a real
// Storage Write API connection.
var newManagedWriterClient = managedwriter.NewClient

// newBlobStore constructs the GCS blob store used when offload.enabled is set.
var newBlobStore = func(ctx context.Context, opts ...option.ClientOption) (offload.BlobStore, error) {
	return offload.NewGCSBlobStore(ctx, opts...)
}

// newImpersonatedTokenSource builds the fallback impersonated token source
// used when authenticationOptions is inspected outside Start.
var newImpersonatedTokenSource = impersonate.CredentialsTokenSource

// newRunningCredentials builds the credentials, and their token pool, that a
// running exporter owns. Tests replace it to see which client universe domain
// those credentials check.
var newRunningCredentials = googlehttp.CredentialsForUniverse
var newRunningCredentialsWithoutAmbientClientCert = googlehttp.CredentialsForUniverseWithoutAmbientClientCert

// rowAppender is the append surface the push paths depend on. Narrowing it to
// an interface is what lets the FR6 subset logic be tested without a live
// BigQuery client, which is the part most worth testing.
type rowAppender interface {
	Append(ctx context.Context, rows [][]byte) bqi.AppendOutcome
	Close() error
	CloseContext(ctx context.Context) error
}

// rowEncoder serializes one row.
type rowEncoder interface {
	Encode(row transform.Row) ([]byte, error)
}

// errWriterClosed is returned when a push reaches an exporter whose writer has
// already been detached by Shutdown. It matches internal/bigquery's closed
// writer error and is classified as a retryable shutdown error so
// exporterhelper returns unacknowledged records to the queue.
var errWriterClosed = errors.New("writer is closed")

type quarantineHandle struct {
	writer          rowAppender
	client          io.Closer
	clientCancel    context.CancelFunc
	inFlight        int
	interrupted     bool
	teardownTracked bool
	closed          bool
}

const quarantineInterruptTeardownTimeout = 30 * time.Second

// trackedWaitGroup pairs a sync.WaitGroup with an atomic pending counter so
// shutdown can avoid spawning a waiter goroutine and racing an already-expired
// context when no background work is active. Callers must only invoke
// WaitContext after closing the gate that prevents any further Add calls.
type trackedWaitGroup struct {
	wg      sync.WaitGroup
	pending atomic.Int64
}

func (t *trackedWaitGroup) Add(delta int) {
	t.pending.Add(int64(delta))
	t.wg.Add(delta)
}

func (t *trackedWaitGroup) Done() {
	t.pending.Add(-1)
	t.wg.Done()
}

func (t *trackedWaitGroup) Wait() {
	t.wg.Wait()
}

func (t *trackedWaitGroup) WaitContext(ctx context.Context) error {
	if t.pending.Load() == 0 {
		// Wait synchronously so any worker still between pending.Add(-1)
		// and wg.Done() finishes before WaitContext returns, giving full
		// happens-before synchronization without allocating a goroutine.
		t.wg.Wait()
		return nil
	}
	done := make(chan struct{})
	go func() {
		t.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		select {
		case <-done:
			return nil
		default:
			if t.pending.Load() == 0 {
				<-done
				return nil
			}
			return ctx.Err()
		}
	}
}

// signalExporter holds everything the signal pipelines share. The traces,
// logs, and metrics exporters differ only in which table they target and how
// they build rows.
type signalExporter struct {
	cfg          *Config
	table        string
	signal       string
	buildVersion string
	logger       *zap.Logger
	tel          *metadata.Telemetry
	host         component.Host

	lifetimeCtx    context.Context
	lifetimeCancel context.CancelFunc
	authCleanup    []func()
	tlsMu          sync.RWMutex
	tlsConfig      *tls.Config
	grpcClientCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
	// tvfRetryDelay overrides companion TVF conflict backoff in unit tests.
	tvfRetryDelay func(int) time.Duration
	// writerNow replaces the writers' clock in unit tests; nil keeps the
	// wall clock.
	writerNow func() time.Time
	// teardownTimeout overrides quarantineInterruptTeardownTimeout for
	// internal teardown paths when positive.
	teardownTimeout time.Duration

	// writerMu guards writer, router, and quarantine between concurrent push
	// calls and shutdown detach. Always released before any network call or wait.
	writerMu sync.RWMutex
	client   io.Closer
	writer   rowAppender
	router   signalRouter
	enc      rowEncoder

	// routeTable maps exact resource attribute match keys to resolved
	// signal-specific physical BigQuery destinations when
	// routing.from_resource_attribute is configured. routeIntended caches the
	// sanitized intended-destination tag per allowlisted destination.
	routeTable    map[string]bqi.DestinationKey
	routeIntended map[bqi.DestinationKey]string

	// destReadyMu guards lazy per-destination validation/reconciliation state
	// keyed by physical (project, dataset, table) so concurrent pushes (even
	// across aliases pointing at the same physical table) share one
	// control-plane call without duplicate DDL races.
	destReadyMu    sync.Mutex
	destClosed     bool
	destReady      map[bqi.DestinationKey]bool
	destDeferred   map[bqi.DestinationKey]bool
	destNegCache   map[bqi.DestinationKey]destNegCacheEntry
	destInflight   map[bqi.DestinationKey]*destReconcileCall
	destPrepareSem chan struct{}
	destPrepareWG  trackedWaitGroup
	destNegTTL     time.Duration

	// quarantine, quarantineClient, and quarantineEnc write the opt-in
	// quarantine table on a client and stream of its own so an idle quarantine
	// stream never holds open the primary writer's multiplexed connection. All
	// stay nil unless quarantine is enabled.
	quarantineClient          io.Closer
	quarantine                rowAppender
	quarantineEnc             rowEncoder
	quarantineHandle          *quarantineHandle
	quarantineFactory         func(context.Context) (*quarantineHandle, error)
	quarantineClosed          bool
	quarantineDialing         chan struct{}
	quarantineReconnectCtx    context.Context
	quarantineReconnectCancel context.CancelFunc
	quarantineActiveWG        trackedWaitGroup
	quarantineCloseWG         trackedWaitGroup

	// offloader offloads oversized span/log values and quarantine payloads
	// when offload.enabled is set.
	offloader *offload.Offloader

	schema        *storagepb.TableSchema
	cachedTableID string
	opts          transform.Options

	// startErr is a construction-time failure that start returns, so a
	// misbuilt security control fails the component instead of being
	// silently skipped.
	startErr error

	// createdDataset records whether ensureDataset created the destination
	// dataset during start (true only when admin.CreateDataset returned nil;
	// false when DatasetMetadata succeeded or CreateDataset returned 409
	// AlreadyExists or any other error).
	createdDataset atomic.Bool
}

func newSignalExporter(
	set component.TelemetrySettings,
	cfg *Config,
	table string,
	tableSchema *storagepb.TableSchema,
) *signalExporter {
	logConfigDeprecations(set.Logger, cfg)
	signal := signalForSchema(tableSchema)
	se := &signalExporter{
		cfg:           cfg,
		table:         table,
		signal:        signal,
		logger:        set.Logger,
		schema:        tableSchema,
		cachedTableID: cfg.Project + "." + cfg.Dataset + "." + table,
		opts: transform.Options{
			Limits:                    cfg.Limits.toTransform(),
			LogNameAttribute:          cfg.Logs.LogNameAttribute,
			InsertIDAttribute:         cfg.Logs.InsertIDAttribute,
			SynthesizeInsertID:        cfg.Logs.SynthesizeInsertID,
			Contract:                  schema.ContractForSchema(tableSchema),
			ExporterInstance:          exporterInstance(set.Resource),
			MaxRowBytes:               cfg.Write.MaxRowBytes,
			QuarantineMetadataOnly:    cfg.Quarantine.MetadataOnly,
			MaxQuarantinePayloadBytes: cfg.Quarantine.MaxRawPayloadBytes,
		},
	}
	if cfg.Routing.FromResourceAttribute != "" {
		se.routeTable = make(map[string]bqi.DestinationKey, len(cfg.Routing.AllowedDestinations))
		se.destPrepareSem = make(chan struct{}, maxRoutedBatchConcurrency)
		for _, d := range cfg.Routing.AllowedDestinations {
			se.routeTable[d.MatchKey()] = bqi.DestinationKey{
				Project: d.Project,
				Dataset: d.Dataset,
				Table:   d.TableForSignal(signal, cfg),
			}
		}
	}
	if err := se.opts.Limits.Validate(); err != nil {
		se.startErr = errors.Join(se.startErr, fmt.Errorf("validating limits: %w", err))
	}
	if cfg.Offload.Enabled {
		off, err := offload.New(nil, offload.Options{
			Bucket:         cfg.Offload.Bucket,
			Prefix:         cfg.Offload.Prefix,
			Authorizer:     cfg.Offload.Authorizer,
			MinBytes:       cfg.Offload.MinBytes,
			MaxObjectBytes: cfg.Offload.MaxObjectBytes,
			MaxConcurrency: cfg.Offload.MaxConcurrency,
			CacheSize:      cfg.Offload.CacheSize,
			Timeout:        cfg.Offload.Timeout,
			OnOffload: func(payloads int, bytes int64, errClass string) {
				if se.tel == nil {
					return
				}
				ctx := context.Background()
				if payloads > 0 {
					se.tel.RecordOffloadedPayloads(ctx, signal, payloads)
					se.tel.RecordOffloadedBytes(ctx, signal, bytes)
				}
				if errClass != "" {
					se.tel.RecordOffloadError(ctx, signal, errClass, 1)
				}
			},
			OnDedupHit: func() {
				if se.tel == nil {
					return
				}
				se.tel.RecordOffloadDedupHit(context.Background(), signal, 1)
			},
		})
		if err != nil {
			se.startErr = errors.Join(se.startErr, fmt.Errorf("building offloader: %w", err))
		} else {
			se.offloader = off
			se.opts.PayloadOffloader = off
			se.opts.QuarantinePayloadOffloader = off.OffloadQuarantine
		}
	}
	if cfg.Redaction.Enabled {
		rc := cfg.Redaction.toRedact(func(matchType string, n int) {
			if se.tel == nil {
				return
			}
			se.tel.RecordRedactedValues(context.Background(), signal, matchType, int64(n))
		})
		rc.MaxNestingDepth = cfg.Limits.MaxNestingDepth
		rd, err := redact.New(rc)
		if err != nil {
			// Validate rejects every input that can get here, so this is a
			// programming error; fail start rather than export cleartext.
			se.startErr = errors.Join(se.startErr, fmt.Errorf("building redactor: %w", err))
		} else {
			se.opts.Redactor = rd
			if signal == schema.SignalLogs {
				warnRedactionFallbackCollisions(set.Logger, cfg, rd)
			}
		}
	}
	if len(se.routeTable) > 0 {
		se.routeIntended = make(map[bqi.DestinationKey]string, len(se.routeTable))
		for _, dest := range se.routeTable {
			if _, ok := se.routeIntended[dest]; !ok {
				se.routeIntended[dest] = se.sanitizeIntendedDestination(dest.TableID())
			}
		}
	}
	return se
}

type redactionFallbackWarnKey struct {
	column                  string
	explicitAttribute       string
	matchedAttributes       string
	pseudonymizedAttributes string
}

type redactionFallbackWarnState struct {
	mu   sync.Mutex
	seen map[redactionFallbackWarnKey]struct{}
}

func (s *redactionFallbackWarnState) markSeen(c transform.RedactionFallbackCollision) bool {
	key := redactionFallbackWarnKey{
		column:                  c.Column,
		explicitAttribute:       c.ExplicitAttribute,
		matchedAttributes:       strings.Join(c.MatchedAttributes, "\x00"),
		pseudonymizedAttributes: strings.Join(c.PseudonymizedAttributes, "\x00"),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[key]; ok {
		return false
	}
	if s.seen == nil {
		s.seen = make(map[redactionFallbackWarnKey]struct{})
	}
	s.seen[key] = struct{}{}
	return true
}

// warnRedactionFallbackCollisions logs a startup warning when redaction masks
// (redaction.blocked_keys) or pseudonymizes (redaction.pseudonymize_keys) a
// built-in fallback log identity attribute. The matched_attributes field lists
// every such attribute; pseudonymized_attributes, present only when non-empty,
// lists the pseudonymized ones among them. When cfg was initialized via
// CreateDefaultConfig or Unmarshal, identical warnings (same column, explicit
// attribute, matched keys, and pseudonymized keys) are logged once per shared
// state; direct Config struct literals have nil state and warn on every
// construction. Even when logs.insert_id_attribute or logs.log_name_attribute
// is set, records without a non-empty string in that attribute still fall
// through to the built-in fallback keys, so both unset and explicit-attribute
// configs warn with distinct advice.
func warnRedactionFallbackCollisions(logger *zap.Logger, cfg *Config, rd *redact.Redactor) {
	if logger == nil || cfg == nil || rd == nil || !cfg.Redaction.Enabled {
		return
	}
	collisions := transform.RedactionFallbackCollisions(
		rd,
		cfg.Logs.InsertIDAttribute,
		cfg.Logs.LogNameAttribute,
	)
	if len(collisions) == 0 {
		return
	}
	for _, c := range collisions {
		if cfg.redactionFallbackWarn != nil && !cfg.redactionFallbackWarn.markSeen(c) {
			continue
		}
		fields := []zap.Field{
			zap.String("column", c.Column),
			zap.String("config_field", c.ConfigField),
			zap.Strings("matched_attributes", c.MatchedAttributes),
		}
		if len(c.PseudonymizedAttributes) > 0 {
			fields = append(fields, zap.Strings("pseudonymized_attributes", c.PseudonymizedAttributes))
		}
		if c.ExplicitAttribute != "" {
			fields = append(fields, zap.String("explicit_attribute", c.ExplicitAttribute))
		}
		logger.Warn(c.Message(), fields...)
	}
}

// signalName returns the bounded self-telemetry signal label for e, falling
// back to e.schema when a test constructs signalExporter directly.
func (e *signalExporter) signalName() string {
	if e.signal != "" {
		return e.signal
	}
	return signalForSchema(e.schema)
}

// signalForSchema names the signal an exporter instance serves for the
// closed signal label on self-telemetry.
func signalForSchema(s *storagepb.TableSchema) string {
	sig, _, ok := schema.ClassifyTableSchema(s)
	if ok && (sig == schema.SignalLogs || sig == schema.SignalMetrics || sig == schema.SignalSpans) {
		return sig
	}
	return schema.SignalSpans
}

// exporterInstance labels quarantine rows with the service.instance.id of the
// collector's own telemetry resource, or nothing when the host sets none.
func exporterInstance(res pcommon.Resource) string {
	if res == (pcommon.Resource{}) {
		return ""
	}
	if v, ok := res.Attributes().Get("service.instance.id"); ok {
		return v.AsString()
	}
	return ""
}

// validateUniverseDomain verifies that a non-empty universe domain is a bare
// host domain without URL-template injection characters ('/', '?', '#', ':',
// '@', '\\'), empty DNS labels (leading/trailing '.' or ".."), or Unicode
// whitespace/control characters.
func validateUniverseDomain(field, raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("%s %q must not contain leading or trailing whitespace", field, raw)
	}
	if strings.HasPrefix(raw, ".") || strings.HasSuffix(raw, ".") || strings.Contains(raw, "..") {
		return "", fmt.Errorf("%s %q must not contain empty DNS labels", field, raw)
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '/' || r == '?' || r == '#' || r == ':' || r == '@' || r == '\\' {
			return "", fmt.Errorf(
				"%s %q must be a bare host domain without scheme, path, query, credentials, or whitespace",
				field, raw,
			)
		}
	}
	return raw, nil
}

// validateSTSAudience verifies that a non-empty STS audience has no
// leading/trailing whitespace or Unicode whitespace/control characters.
func validateSTSAudience(field, raw string) error {
	if raw == "" {
		return nil
	}
	if raw != strings.TrimSpace(raw) {
		return fmt.Errorf("%s must not contain leading or trailing whitespace", field)
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("%s must not contain whitespace or control characters", field)
		}
	}
	return nil
}

const defaultGoogleUniverseDomain = "googleapis.com"

// resolveCredentialsUniverseDomain combines optional YAML
// credentials.universe_domain and ambient GOOGLE_CLOUD_UNIVERSE_DOMAIN targets
// with an optional universe_domain field embedded in credential JSON or a
// credentials file. All non-empty inputs are validated upfront, and when an
// embedded value is present it is checked against each non-empty target
// independently so matching YAML cannot mask a conflicting
// GOOGLE_CLOUD_UNIVERSE_DOMAIN. When an embedded value matches, it returns jsonU
// verbatim so case-sensitive ValidateUniverseDomain checks in
// cloud.google.com/go/auth match credential types that preserve f.UniverseDomain
// verbatim. When the credential omits universe_domain, an explicit YAML
// credentials.universe_domain takes precedence over GOOGLE_CLOUD_UNIVERSE_DOMAIN
// for non-GDCH credentials (while gdch_service_account also checks its resolved
// default against GOOGLE_CLOUD_UNIVERSE_DOMAIN), and mixed-case "GOOGLEAPIS.COM"
// in YAML or GOOGLE_CLOUD_UNIVERSE_DOMAIN is normalized to canonical
// "googleapis.com" so case-sensitive runtime checks succeed. When YAML is unset,
// GOOGLE_CLOUD_UNIVERSE_DOMAIN is set to a non-default universe (or canonical
// "googleapis.com"), and the credential omits universe_domain, effective is left
// empty so google.golang.org/api preserves GOOGLE_CLOUD_UNIVERSE_DOMAIN
// fail-closed validation. effective configures clients only: credentials keep
// the universe_domain they declare (googleapis.com when they omit it), so a
// credential from another universe fails closed.
func resolveCredentialsUniverseDomain(cfgUniverse, jsonUniverse string) (effective, envU string, err error) {
	cfgU, err := validateUniverseDomain("credentials.universe_domain", cfgUniverse)
	if err != nil {
		return "", "", err
	}
	jsonU, err := validateUniverseDomain("embedded universe_domain", jsonUniverse)
	if err != nil {
		return "", "", err
	}
	envU, err = validateUniverseDomain("GOOGLE_CLOUD_UNIVERSE_DOMAIN", os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN"))
	if err != nil {
		return "", "", err
	}
	if jsonU != "" {
		if cfgU != "" && !strings.EqualFold(cfgU, jsonU) {
			return "", "", fmt.Errorf(
				"credentials.universe_domain %q conflicts with embedded universe_domain %q in credentials",
				cfgU, jsonU,
			)
		}
		if envU != "" && !strings.EqualFold(envU, jsonU) {
			return "", "", fmt.Errorf(
				"GOOGLE_CLOUD_UNIVERSE_DOMAIN %q conflicts with embedded universe_domain %q in credentials",
				envU, jsonU,
			)
		}
		return jsonU, envU, nil
	}
	if cfgU != "" {
		if strings.EqualFold(cfgU, defaultGoogleUniverseDomain) {
			return defaultGoogleUniverseDomain, envU, nil
		}
		return cfgU, envU, nil
	}
	if envU != "" {
		if strings.EqualFold(envU, defaultGoogleUniverseDomain) && envU != defaultGoogleUniverseDomain {
			return defaultGoogleUniverseDomain, envU, nil
		}
		return "", envU, nil
	}
	return "", "", nil
}

type validatedCredentials struct {
	credType       google.CredentialsType
	universeDomain string
	// authCreds is populated for credential types (such as gdch_service_account)
	// that require explicit DetectOptions (like STSAudience) which
	// option.WithAuthCredentialsJSON cannot convey to google.golang.org/api.
	authCreds *auth.Credentials
}

func (v validatedCredentials) clientOption(rawJSON []byte) option.ClientOption {
	if v.authCreds != nil {
		return option.WithAuthCredentials(v.authCreds)
	}
	return option.WithAuthCredentialsJSON(option.CredentialsType(v.credType), rawJSON)
}

// validateGDCHPayload verifies GDCH credential fields locally before creating
// auth credentials or attempting an STS token exchange. It checks that:
//   - private_key parses as an ECDSA P-256 key (required by ES256 JWS signing
//     in cloud.google.com/go/auth; P-384/P-521 keys panic on FillBytes and RSA
//     keys fail later at token exchange),
//   - token_uri is an absolute https:// URL without whitespace/control chars,
//   - ca_cert_path is readable and contains at least one parseable PEM X.509
//     certificate.
//
// Returned errors never echo private_key bytes, PEM blocks, or token_uri
// contents.
func validateGDCHPayload(rawJSON []byte) error {
	var payload struct {
		PrivateKey string `json:"private_key"`
		TokenURI   string `json:"token_uri"`
		CACertPath string `json:"ca_cert_path"`
	}
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return errors.New("parsing gdch_service_account credentials")
	}
	if err := validateGDCHPrivateKey(payload.PrivateKey); err != nil {
		return err
	}
	if err := validateGDCHTokenURI(payload.TokenURI); err != nil {
		return err
	}
	return validateGDCHCACertPath(payload.CACertPath)
}

func validateGDCHPrivateKey(rawKey string) error {
	if strings.TrimSpace(rawKey) == "" {
		return errors.New("gdch_service_account private_key must not be empty")
	}
	keyBytes := []byte(rawKey)
	if block, _ := pem.Decode(keyBytes); block != nil {
		keyBytes = block.Bytes
	}
	var parsed any
	if k, err := x509.ParsePKCS8PrivateKey(keyBytes); err == nil {
		parsed = k
	} else if k, err := x509.ParseECPrivateKey(keyBytes); err == nil {
		parsed = k
	} else if k, err := x509.ParsePKCS1PrivateKey(keyBytes); err == nil {
		parsed = k
	} else {
		return errors.New("gdch_service_account private_key must be a valid PEM-encoded ECDSA P-256 private key")
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return fmt.Errorf(
			"gdch_service_account private_key must be an ECDSA P-256 private key for ES256 signing, got %s",
			privateKeyTypeName(parsed),
		)
	}
	if ecKey.Curve != elliptic.P256() {
		curveName := "unknown"
		if ecKey.Curve != nil {
			if params := ecKey.Params(); params != nil && params.Name != "" {
				curveName = params.Name
			}
		}
		return fmt.Errorf(
			"gdch_service_account private_key must use ECDSA curve P-256 for ES256 signing, got %s",
			curveName,
		)
	}
	return nil
}

func privateKeyTypeName(key any) string {
	switch key.(type) {
	case *rsa.PrivateKey:
		return "RSA"
	case ed25519.PrivateKey:
		return "Ed25519"
	default:
		return fmt.Sprintf("%T", key)
	}
}

func validateGDCHTokenURI(raw string) error {
	if raw == "" {
		return errors.New("gdch_service_account token_uri must not be empty")
	}
	if raw != strings.TrimSpace(raw) {
		return errors.New("gdch_service_account token_uri must not contain leading or trailing whitespace")
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("gdch_service_account token_uri must not contain whitespace or control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.Hostname() == "" {
		return errors.New("gdch_service_account token_uri must be an absolute https:// URL")
	}
	return nil
}

func validateGDCHCACertPath(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("gdch_service_account ca_cert_path must not be empty")
	}
	pemBytes, err := readBoundedRegularFile(path, maxCredentialsFileBytes)
	if err != nil {
		return fmt.Errorf("gdch_service_account ca_cert_path: failed to read certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return errors.New("gdch_service_account ca_cert_path contains no valid PEM certificates")
	}
	return nil
}

// validateAndLoadCredentialsJSON is the single shared parser and validator for
// both credentials.json and credentials.file. It enforces the allowed type list,
// resolves and validates embedded vs. YAML universe_domain, and validates the
// credential payload at startup (using cloud.google.com/go/auth directly for
// gdch_service_account so STSAudience, format_version, private_key, token_uri,
// and ca_cert_path are verified before the first export).
func validateAndLoadCredentialsJSON(
	ctx context.Context,
	source string,
	rawJSON []byte,
	scopes []string,
	universeDomain string,
	stsAudience string,
) (validatedCredentials, error) {
	var header struct {
		Type           string `json:"type"`
		UniverseDomain string `json:"universe_domain"`
	}
	if err := json.Unmarshal(rawJSON, &header); err != nil {
		return validatedCredentials{}, fmt.Errorf("parsing %s: %w", source, err)
	}
	credType := google.CredentialsType(header.Type)
	if !slices.Contains(credentialFileTypes, credType) {
		if credType == "" {
			return validatedCredentials{}, fmt.Errorf(
				"%s has unsupported type %q (missing 'type' field in credentials); supported types: %v",
				source, header.Type, credentialFileTypes,
			)
		}
		return validatedCredentials{}, fmt.Errorf(
			"%s has unsupported type %q; supported types: %v",
			source, header.Type, credentialFileTypes,
		)
	}
	effectiveUniverse, envUniverse, err := resolveCredentialsUniverseDomain(universeDomain, header.UniverseDomain)
	if err != nil {
		return validatedCredentials{}, err
	}
	if credType == google.GDCHServiceAccount {
		if stsAudience == "" {
			return validatedCredentials{}, errors.New(
				"credentials.sts_audience must be set when using gdch_service_account credentials",
			)
		}
		if err := validateSTSAudience("credentials.sts_audience", stsAudience); err != nil {
			return validatedCredentials{}, err
		}
		if err := validateGDCHPayload(rawJSON); err != nil {
			return validatedCredentials{}, err
		}
		creds, err := credentials.NewCredentialsFromJSON(
			credentials.GDCHServiceAccount,
			rawJSON,
			&credentials.DetectOptions{
				Scopes:           scopes,
				UseSelfSignedJWT: true,
				UniverseDomain:   effectiveUniverse,
				STSAudience:      stsAudience,
			},
		)
		if err != nil {
			return validatedCredentials{}, err
		}
		// GDCHServiceAccount stores f.UniverseDomain via StaticCredentialsProperty,
		// so creds.UniverseDomain(ctx) is purely local (no network RPC). Compare
		// the credential's resolved domain independently against every non-empty
		// target (YAML credentials.universe_domain and GOOGLE_CLOUD_UNIVERSE_DOMAIN)
		// even when the JSON omits universe_domain, so YAML cannot mask a
		// conflicting GOOGLE_CLOUD_UNIVERSE_DOMAIN.
		credUD, udErr := creds.UniverseDomain(ctx)
		if udErr != nil {
			return validatedCredentials{}, udErr
		}
		omitted := strings.TrimSpace(header.UniverseDomain) == ""
		if err := checkGDCHUniverseTargets(credUD, omitted, effectiveUniverse, envUniverse); err != nil {
			return validatedCredentials{}, err
		}
		if effectiveUniverse != "" || (envUniverse != "" && envUniverse != credUD) {
			effectiveUniverse = credUD
		}
		return validatedCredentials{
			credType:       credType,
			universeDomain: effectiveUniverse,
			authCreds:      creds,
		}, nil
	}
	if _, err := google.CredentialsFromJSONWithTypeAndParams(ctx, rawJSON, credType, google.CredentialsParams{
		Scopes:         scopes,
		UniverseDomain: effectiveUniverse,
	}); err != nil {
		return validatedCredentials{}, err
	}
	return validatedCredentials{
		credType:       credType,
		universeDomain: effectiveUniverse,
	}, nil
}

// checkGDCHUniverseTargets compares a gdch_service_account credential's
// universe domain (its embedded universe_domain, or googleapis.com when
// omitted) with every non-empty target independently, so a matching YAML value
// cannot mask a conflicting GOOGLE_CLOUD_UNIVERSE_DOMAIN.
func checkGDCHUniverseTargets(credUD string, omitted bool, configured, env string) error {
	for _, target := range []struct {
		label string
		value string
	}{
		{"credentials.universe_domain", configured},
		{"GOOGLE_CLOUD_UNIVERSE_DOMAIN", env},
	} {
		if target.value == "" || strings.EqualFold(credUD, target.value) {
			continue
		}
		if omitted {
			return fmt.Errorf(
				"gdch_service_account credential omits universe_domain (defaulting to %q) and conflicts with configured universe_domain %q (%s)",
				credUD, target.value, target.label,
			)
		}
		return fmt.Errorf(
			"gdch_service_account credential universe_domain %q conflicts with configured universe_domain %q (%s)",
			credUD, target.value, target.label,
		)
	}
	return nil
}

// clientUniverseDomain resolves the universe domain a client uses the way the
// auth transport does: the client option, then GOOGLE_CLOUD_UNIVERSE_DOMAIN,
// then googleapis.com.
func clientUniverseDomain(fromOption, env string) string {
	if fromOption != "" {
		return fromOption
	}
	if env != "" {
		return env
	}
	return defaultGoogleUniverseDomain
}

// gdchCredentialsPolicy applies the startup gdch_service_account checks to a
// key that is only read when a client first loads credentials: application
// default credentials, the source of credentials.impersonate_service_account,
// or a source nested in an impersonated_service_account credential. Such a key
// cannot change client options that are already rendered, so its universe
// domain must also equal the client universe domain exactly; the auth library
// checks that only after exchanging the key for a token.
func gdchCredentialsPolicy(
	source, configuredUniverse, envUniverse, clientUniverse, stsAudience string,
) googlehttp.CredentialsPolicy {
	return func(credType credentials.CredType, data []byte) error {
		if credType != credentials.GDCHServiceAccount {
			return nil
		}
		if err := checkGDCHKey(data, configuredUniverse, envUniverse, clientUniverse, stsAudience); err != nil {
			return fmt.Errorf("loading %s: %w", source, err)
		}
		return nil
	}
}

func checkGDCHKey(data []byte, configuredUniverse, envUniverse, clientUniverse, stsAudience string) error {
	if stsAudience == "" {
		return errors.New("credentials.sts_audience must be set when using gdch_service_account credentials")
	}
	if err := validateGDCHPayload(data); err != nil {
		return err
	}
	var header struct {
		UniverseDomain string `json:"universe_domain"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return errors.New("parsing gdch_service_account credentials")
	}
	embedded, err := validateUniverseDomain("embedded universe_domain", header.UniverseDomain)
	if err != nil {
		return err
	}
	credUD := embedded
	if credUD == "" {
		credUD = defaultGoogleUniverseDomain
	}
	if err := checkGDCHUniverseTargets(credUD, embedded == "", configuredUniverse, envUniverse); err != nil {
		return err
	}
	if credUD != clientUniverse {
		return fmt.Errorf(
			"gdch_service_account credential universe_domain %q must exactly match the client universe_domain %q; set credentials.universe_domain to %q",
			credUD, clientUniverse, credUD,
		)
	}
	return nil
}

// authenticationOptions renders the configured identity for either BigQuery
// client.
func (e *signalExporter) authenticationOptions(
	ctx context.Context, scopes []string,
) ([]option.ClientOption, error) {
	var opts []option.ClientOption
	var rawJSON []byte
	effectiveUniverse, envUniverse, err := resolveCredentialsUniverseDomain(e.cfg.Credentials.UniverseDomain, "")
	if err != nil {
		return nil, err
	}
	// Keys read lazily by the auth library get the explicit-key checks too.
	policySource := "application default credentials"
	policy := func() googlehttp.CredentialsPolicy {
		return gdchCredentialsPolicy(
			policySource, e.cfg.Credentials.UniverseDomain, envUniverse,
			clientUniverseDomain(effectiveUniverse, envUniverse), e.cfg.Credentials.STSAudience,
		)
	}
	// When a universe domain is configured, the credentials that a running
	// exporter owns check metadata server tokens against it themselves, in
	// addition to the universe domain check in the auth transports.
	checkedUniverse := func() string {
		if e.cfg.Credentials.UniverseDomain == "" && envUniverse == "" {
			return ""
		}
		return clientUniverseDomain(effectiveUniverse, envUniverse)
	}
	if err := validateSTSAudience("credentials.sts_audience", e.cfg.Credentials.STSAudience); err != nil {
		return nil, err
	}

	credsFn := newRunningCredentials
	if e.hasExplicitEndpointClientCert() {
		credsFn = newRunningCredentialsWithoutAmbientClientCert
	}

	switch {
	case e.cfg.Credentials.JSON != "":
		rawJSON = []byte(e.cfg.Credentials.JSON)
		loaded, err := validateAndLoadCredentialsJSON(
			ctx, "credentials JSON", rawJSON, scopes,
			e.cfg.Credentials.UniverseDomain, e.cfg.Credentials.STSAudience,
		)
		if err != nil {
			return nil, fmt.Errorf("loading credentials.json: %w", err)
		}
		effectiveUniverse = loaded.universeDomain
		policySource = "credentials.json"
		opts = append(opts,
			loaded.clientOption(rawJSON),
			option.WithScopes(scopes...),
		)

	case e.cfg.Credentials.File != "":
		credOpt, data, resolvedUniverse, err := credentialsFileOptionAndData(
			ctx, e.cfg.Credentials.File, scopes,
			e.cfg.Credentials.UniverseDomain, e.cfg.Credentials.STSAudience,
		)
		if err != nil {
			return nil, err
		}
		rawJSON = data
		effectiveUniverse = resolvedUniverse
		policySource = "credentials.file"
		// The scopes are repeated as a client option so the client library
		// sees the same explicit scope list on every authentication path.
		opts = append(opts,
			credOpt,
			option.WithScopes(scopes...),
		)

	case e.cfg.Credentials.ImpersonateServiceAccount != "":
		if e.lifetimeCancel != nil {
			// Leave DetectOptions.UniverseDomain empty so the source credentials
			// keep their declared universe_domain. The IAM Credentials client
			// below then fails closed, before it sends a token, when that
			// universe differs from the configured one.
			creds, closeAuth, err := credsFn(credentials.DetectOptions{
				Scopes: []string{bigqueryapi.CloudPlatformScope}, UseSelfSignedJWT: true,
				STSAudience: e.cfg.Credentials.STSAudience,
			}, nil, policy(), checkedUniverse())
			if err != nil {
				return nil, err
			}
			e.authCleanup = append(e.authCleanup, closeAuth)
			sourceOpts := []option.ClientOption{option.WithAuthCredentials(creds)}
			if effectiveUniverse != "" {
				sourceOpts = append(sourceOpts, option.WithUniverseDomain(effectiveUniverse))
			}
			if e.hasExplicitEndpointClientCert() {
				sourceOpts = append(sourceOpts, googlehttp.WithoutAmbientClientCert())
			}
			client, base, err := newImpersonationHTTPClient(ctx, sourceOpts...)
			if err != nil {
				return nil, err
			}
			e.authCleanup = append(e.authCleanup, base.CloseIdleConnections)
			lifetime := e.lifetimeCtx
			if lifetime == nil {
				lifetime = ctx
			}
			lifetime, cancel := context.WithCancel(lifetime)
			e.authCleanup = append(e.authCleanup, cancel)
			opts = append(opts, option.WithAuthCredentials(googlehttp.ImpersonatedCredentials(
				lifetime, creds, client, e.cfg.Credentials.ImpersonateServiceAccount,
				e.cfg.Credentials.ImpersonateDelegates, scopes)))
			break
		}
		var impOpts []option.ClientOption
		if effectiveUniverse != "" {
			impOpts = append(impOpts, option.WithUniverseDomain(effectiveUniverse))
		}
		ts, err := newImpersonatedTokenSource(ctx, impersonate.CredentialsConfig{
			TargetPrincipal: e.cfg.Credentials.ImpersonateServiceAccount,
			Delegates:       e.cfg.Credentials.ImpersonateDelegates,
			Scopes:          scopes,
		}, impOpts...)
		if err != nil {
			return nil, fmt.Errorf("configuring impersonation of %s: %w",
				e.cfg.Credentials.ImpersonateServiceAccount, err)
		}
		opts = append(opts, option.WithTokenSource(ts))

	default:
		opts = append(opts, option.WithScopes(scopes...))
	}
	// A running exporter owns the token pools too. Keep option inspection
	// outside Start free of credential discovery and transport allocation.
	if e.lifetimeCancel != nil && e.cfg.Credentials.ImpersonateServiceAccount == "" {
		// Leave DetectOptions.UniverseDomain empty so every credential keeps
		// its declared universe_domain, including a credentials.file or
		// credentials.json key that omits it and so belongs to googleapis.com.
		// A credential from another universe then fails closed before it
		// sends a token.
		detect := credentials.DetectOptions{
			Scopes: scopes, UseSelfSignedJWT: true,
			STSAudience: e.cfg.Credentials.STSAudience,
		}
		creds, closeAuth, err := credsFn(detect, rawJSON, policy(), checkedUniverse())
		if err != nil {
			return nil, err
		}
		e.authCleanup = append(e.authCleanup, closeAuth)
		opts = []option.ClientOption{option.WithAuthCredentials(creds), option.WithScopes(scopes...)}
	}

	if e.cfg.Credentials.QuotaProject != "" {
		opts = append(opts, option.WithQuotaProject(e.cfg.Credentials.QuotaProject))
	}
	if effectiveUniverse != "" {
		opts = append(opts, option.WithUniverseDomain(effectiveUniverse))
	}

	return opts, nil
}

// credentialFileTypes lists the credential formats accepted by credentials.file
// and credentials.json. The declared type is checked explicitly so an
// unexpected credential kind is rejected with a clear error instead of being
// interpreted implicitly.
var credentialFileTypes = []google.CredentialsType{
	google.ServiceAccount,
	google.AuthorizedUser,
	google.ExternalAccount,
	google.ExternalAccountAuthorizedUser,
	google.ImpersonatedServiceAccount,
	google.GDCHServiceAccount,
}

// credentialsFileOption loads the credentials file named by credentials.file,
// validates it at startup so malformed files fail fast, and returns a client
// option that uses the auth library's credentials path with the already-read
// bytes.
//
// option.WithAuthCredentialsJSON is used instead of option.WithCredentials
// for three reasons:
//
//  1. Per-call context cancellation: WithCredentials wraps an oauth2.TokenSource
//     whose Token() method takes no context, binding token refresh to the
//     exporter's lifetimeCtx. WithAuthCredentialsJSON uses cloud.google.com/go/auth,
//     whose Credentials.Token(ctx) honors the per-RPC stream context that
//     Writer.Close() cancels, so shutdown completes promptly even when a
//     token endpoint stalls.
//
//  2. mTLS transport preservation: WithCredentials sets DialSettings.Credentials,
//     which bypasses GetOAuth2Configuration on the REST metadata client path,
//     dropping the oauth2.mtls.googleapis.com/token endpoint and the TLS client
//     certificate callback. WithAuthCredentialsJSON sets
//     DialSettings.AuthCredentialsJSON, which goes through
//     GetOAuth2Configuration and preserves mTLS.
//
//  3. Local JWT signing for service_account keys: WithAuthCredentialsJSON
//     passes the validated bytes through cloud.google.com/go/auth, which
//     signs JWTs locally for service_account keys (0 token_uri calls) instead
//     of exchanging a refresh token over the network. It also avoids a
//     second disk read (no TOCTOU).
func credentialsFileOption(
	ctx context.Context, path string, scopes []string,
) (option.ClientOption, error) {
	opt, _, _, err := credentialsFileOptionAndData(ctx, path, scopes, "", "")
	return opt, err
}

func credentialsFileOptionAndData(
	ctx context.Context, path string, scopes []string, universeDomain, stsAudience string,
) (option.ClientOption, []byte, string, error) {
	data, err := readBoundedRegularFile(path, maxCredentialsFileBytes)
	if err != nil {
		return nil, nil, "", fmt.Errorf("reading credentials file: %w", err)
	}

	source := fmt.Sprintf("credentials file %q", path)
	loaded, err := validateAndLoadCredentialsJSON(ctx, source, data, scopes, universeDomain, stsAudience)
	if err != nil {
		if strings.HasPrefix(err.Error(), "parsing "+source) || strings.HasPrefix(err.Error(), source+" has unsupported type") {
			return nil, nil, "", err
		}
		return nil, nil, "", fmt.Errorf("loading %s: %w", source, err)
	}

	return loaded.clientOption(data), data, loaded.universeDomain, nil
}

func (e *signalExporter) clientAgent() string {
	if v := clientinfo.ModuleVersion(); v != "" {
		return clientinfo.AgentWithUserAgent(writeAPITraceID, v, e.cfg.UserAgent)
	}
	return clientinfo.AgentWithUserAgent(writeAPITraceID, e.buildVersion, e.cfg.UserAgent)
}

// endpointTLSConfig returns the loaded *tls.Config when endpoint.tls sets
// explicit TLS options, or (nil, nil) when endpoint.tls is unset or insecure.
// The config is loaded once and cached across metadata, Storage Write, and
// GCS offload clients, with MinVersion floored at TLS 1.2.
func (e *signalExporter) endpointTLSConfig(ctx context.Context) (*tls.Config, error) {
	if errs := validateEndpointTLS(e.cfg.Endpoint, e.cfg.Offload.Enabled); len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if e.cfg.Endpoint.Insecure || e.cfg.Endpoint.TLS.Insecure || !hasExplicitTLSSettings(e.cfg.Endpoint.TLS) {
		return nil, nil
	}
	e.tlsMu.RLock()
	cached := e.tlsConfig
	e.tlsMu.RUnlock()
	if cached != nil {
		return cached, nil
	}
	e.tlsMu.Lock()
	defer e.tlsMu.Unlock()
	if e.tlsConfig != nil {
		return e.tlsConfig, nil
	}
	tlsCfg, err := e.cfg.Endpoint.TLS.LoadTLSConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading endpoint.tls config: %w", err)
	}
	if tlsCfg != nil {
		tlsCfg = googlehttp.CloneTLSConfigWithFloor(tlsCfg)
	}
	e.tlsConfig = tlsCfg
	return e.tlsConfig, nil
}

func (e *signalExporter) hasExplicitEndpointClientCert() bool {
	if e.cfg.Endpoint.Insecure || e.cfg.Endpoint.TLS.Insecure {
		return false
	}
	if tlsCfg, _ := e.cachedTLSConfig(); tlsCfg != nil {
		return googlehttp.ExplicitClientCertSourceFromTLS(tlsCfg) != nil
	}
	return e.cfg.Endpoint.TLS.CertFile != "" || e.cfg.Endpoint.TLS.CertPem != ""
}

func (e *signalExporter) cachedTLSConfig() (*tls.Config, func(*tls.CertificateRequestInfo) (*tls.Certificate, error)) {
	e.tlsMu.RLock()
	defer e.tlsMu.RUnlock()
	return e.tlsConfig, e.grpcClientCert
}

func (e *signalExporter) metadataClientOptions(ctx context.Context) ([]option.ClientOption, error) {
	var opts []option.ClientOption
	if e.cfg.Endpoint.WithoutAuthentication {
		effectiveUniverse, _, err := resolveCredentialsUniverseDomain(e.cfg.Credentials.UniverseDomain, "")
		if err != nil {
			return nil, err
		}
		opts = append(opts, option.WithoutAuthentication())
		if effectiveUniverse != "" {
			opts = append(opts, option.WithUniverseDomain(effectiveUniverse))
		}
	} else {
		var err error
		opts, err = e.authenticationOptions(ctx, e.metadataScopes())
		if err != nil {
			return nil, err
		}
	}
	tlsCfg, err := e.endpointTLSConfig(ctx)
	if err != nil {
		return nil, err
	}
	if tlsCfg != nil {
		opts = append(opts, googlehttp.WithTLSConfig(tlsCfg))
	}
	if e.cfg.Endpoint.AdminURL != "" {
		opts = append(opts, option.WithEndpoint(e.cfg.Endpoint.AdminURL))
	}
	opts = append(opts, option.WithUserAgent(e.clientAgent()))
	return opts, nil
}

func (e *signalExporter) metadataScopes() []string {
	if e.cfg.AutoCreate.Dataset || e.cfg.AutoCreate.Tables || e.cfg.AutoCreate.SearchIndexes || e.cfg.AutoCreate.CompanionTVFs {
		return []string{bigqueryapi.BigqueryScope}
	}
	return []string{scopeRead}
}

// normalizeEndpointURL strips a leading http:// or https:// scheme and any
// trailing slash (when no resolver scheme such as dns:/// or passthrough:///
// remains) so endpoint.url values accepted by Config.Validate dial cleanly
// over gRPC.
func normalizeEndpointURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "https://"):
		trimmed = trimmed[len("https://"):]
	case strings.HasPrefix(lower, "http://"):
		trimmed = trimmed[len("http://"):]
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = strings.TrimRight(trimmed, "/")
	}
	return strings.TrimSpace(trimmed)
}

// normalizeStorageEndpointURL canonicalizes an endpoint.storage_url value into
// the origin-plus-prefix base URL expected by NewGCSBlobStore. Operators may
// supply either a bare host URL (https://storage.<universe>) or a GCS JSON API
// root ending in /storage/v1 or /upload/storage/v1; stripping that suffix here
// avoids doubling the API path when NewGCSBlobStore appends
// /upload/storage/v1/b/... and /storage/v1/b/.... Only the scheme, host, and
// path are kept: validation rejects user info, queries, and fragments, and
// none of them may reach the offload client.
func normalizeStorageEndpointURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return strings.TrimRight(trimmed, "/")
	}
	// Compare escaped paths so an escaped slash (%2F) stays inside its
	// segment and never matches an API root boundary.
	path := strings.TrimRight(u.EscapedPath(), "/")
	for _, root := range []string{"/upload/storage/v1", "/storage/v1"} {
		if prefix, ok := strings.CutSuffix(path, root); ok {
			path = strings.TrimRight(prefix, "/")
			break
		}
	}
	origin := url.URL{Scheme: u.Scheme, Host: u.Host}
	return origin.String() + path
}

// writerConnection renders the Storage Write endpoint target and identity.
// Start renders them once so the primary and quarantine clients share one
// credential and token pool.
func (e *signalExporter) writerConnection(ctx context.Context) (string, []option.ClientOption, error) {
	var target string
	if rawURL := e.cfg.Endpoint.URL; rawURL != "" {
		target = normalizeEndpointURL(rawURL)
		if target == "" {
			return "", nil, errors.New("endpoint.url must specify a non-empty target")
		}
	}
	tlsCfg, err := e.endpointTLSConfig(ctx)
	if err != nil {
		return "", nil, err
	}
	if e.cfg.Endpoint.WithoutAuthentication {
		effectiveUniverse, _, err := resolveCredentialsUniverseDomain(e.cfg.Credentials.UniverseDomain, "")
		if err != nil {
			return "", nil, err
		}
		var authOpts []option.ClientOption
		if effectiveUniverse != "" {
			authOpts = append(authOpts, option.WithUniverseDomain(effectiveUniverse))
		}
		return target, authOpts, nil
	}
	authOpts, err := e.authenticationOptions(ctx, []string{bigqueryapi.BigqueryInsertdataScope})
	if err != nil {
		return "", nil, err
	}
	if tlsCfg != nil && tlsCfg.GetClientCertificate == nil && len(tlsCfg.Certificates) == 0 {
		resolveOpts := slices.Clone(authOpts)
		if target != "" {
			resolveOpts = append(resolveOpts, option.WithEndpoint(target))
		}
		provider, certErr := googlehttp.ResolveClientCertProvider(resolveOpts)
		if certErr != nil {
			return "", nil, fmt.Errorf("resolving ambient client certificate for Storage Write: %w", certErr)
		}
		e.tlsMu.Lock()
		e.grpcClientCert = provider
		e.tlsMu.Unlock()
	}
	return target, authOpts, nil
}

func (e *signalExporter) writerClientOptions(ctx context.Context) ([]option.ClientOption, error) {
	target, authOpts, err := e.writerConnection(ctx)
	if err != nil {
		return nil, err
	}
	return e.primaryWriterOptions(target, authOpts), nil
}

// primaryEnableMultiplexing reports whether the primary Storage Write client
// enables managedwriter connection multiplexing. Multiplexing is disabled when
// StreamPoolSize > 1 (where multiple slots would collapse onto one shared
// multiConn) and when dynamic routing is enabled (where multiple destinations
// sharing one managedwriter.Client in the same BigQuery location would
// collapse onto one multiConn, allowing one tenant's stall to block sibling
// tenants and preventing single-destination retirement from resetting the
// shared connection).
func (e *signalExporter) primaryEnableMultiplexing() bool {
	if e.routingEnabled() {
		return false
	}
	return e.cfg.Write.EnableMultiplexing && e.cfg.Write.StreamPoolSize <= 1
}

func (e *signalExporter) primaryWriterOptions(target string, authOpts []option.ClientOption) []option.ClientOption {
	// Each signalExporter creates its own managedwriter.Client for one table.
	// Passing WithMultiplexing() when StreamPoolSize > 1 attaches all N
	// default-stream slots onto a single shared multiConn (1 AppendRows stream),
	// defeating stream-pool concurrency, and in dynamic routing mode shares one
	// multiConn across destinations in the same location. Only enable
	// multiplexing for a static single-slot stream; when StreamPoolSize > 1,
	// use dedicated per-stream connections and size the gRPC connection pool to
	// at least StreamPoolSize.
	connPool := e.cfg.Write.ConnectionPoolSize
	if e.cfg.Write.StreamPoolSize > 1 && e.cfg.Write.StreamPoolSize > connPool {
		connPool = e.cfg.Write.StreamPoolSize
	}
	return e.writerOptions(target, authOpts, connPool, e.primaryEnableMultiplexing())
}

func (e *signalExporter) routedWriterOptions(target string, authOpts []option.ClientOption) []option.ClientOption {
	// Router dials a dedicated managedwriter.Client for every stream slot of a
	// routed destination, so neither one cold destination's stalled
	// GetWriteStream RPC nor one slot's blocked send can hold a client shared
	// with another. Each client carries one simplex stream and therefore needs
	// one gRPC connection, which keeps a destination at write.stream_pool_size
	// connections (default 1) instead of multiplying
	// write.connection_pool_size across up to max_destinations destinations.
	return e.writerOptions(target, authOpts, 1, false)
}

func (e *signalExporter) quarantineWriterOptions(target string, authOpts []option.ClientOption) []option.ClientOption {
	// The quarantine writer opens strictly one stream slot, so right-size its
	// gRPC connection pool to 1 and honor write.enable_multiplexing directly.
	return e.writerOptions(target, authOpts, 1, e.cfg.Write.EnableMultiplexing)
}

func (e *signalExporter) writerOptions(
	target string, authOpts []option.ClientOption, connPool int, enableMultiplexing bool,
) []option.ClientOption {
	// Copy the shared identity so the primary and quarantine option lists
	// never share a backing array.
	opts := slices.Clone(authOpts)
	if target != "" {
		opts = append(opts, option.WithEndpoint(target))
		if e.cfg.Endpoint.Insecure || e.cfg.Endpoint.TLS.Insecure {
			// Validation has already confirmed this is a loopback endpoint.
			opts = append(opts, option.WithGRPCDialOption(
				grpc.WithTransportCredentials(insecure.NewCredentials())))
		}
	}
	if e.cfg.Endpoint.WithoutAuthentication {
		opts = append(opts, option.WithoutAuthentication())
	}
	if !e.cfg.Endpoint.Insecure && !e.cfg.Endpoint.TLS.Insecure {
		if tlsCfg, ambientCert := e.cachedTLSConfig(); tlsCfg != nil {
			cloned := googlehttp.CloneTLSConfigWithFloor(tlsCfg)
			if certSrc := googlehttp.ExplicitClientCertSourceFromTLS(cloned); certSrc != nil {
				if !googlehttp.HasCredentialDetectOption(opts) {
					opts = append(opts, option.WithClientCertSource(certSrc), internaloption.SkipDialSettingsValidation())
				}
				if target == "" {
					universe := googlehttp.ConfiguredUniverseDomain(opts)
					if universe == "" {
						universe = "googleapis.com"
					}
					defaultTarget := "bigquerystorage." + universe + ":443"
					if universe == "googleapis.com" && googlehttp.IsMTLSAlwaysMode() {
						defaultTarget = "bigquerystorage.mtls.googleapis.com:443"
					}
					opts = append(opts, option.WithEndpoint(defaultTarget))
				}
			} else if ambientCert != nil {
				cloned.GetClientCertificate = ambientCert
			}
			opts = append(opts, option.WithGRPCDialOption(
				grpc.WithTransportCredentials(grpccreds.NewTLS(cloned))))
		}
	}
	if enableMultiplexing {
		opts = append(opts, managedwriter.WithMultiplexing())
	}
	opts = append(opts,
		managedwriter.WithDefaultInflightRequests(e.cfg.Write.MaxInflightRequests),
		managedwriter.WithDefaultInflightBytes(e.cfg.Write.MaxInflightBytes),
	)
	if connPool > 0 {
		opts = append(opts, option.WithGRPCConnectionPool(connPool))
	}
	if ka := e.cfg.Write.Keepalive; ka.Time > 0 || ka.Timeout > 0 || ka.PermitWithoutStream {
		opts = append(opts, option.WithGRPCDialOption(grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                ka.Time,
			Timeout:             ka.Timeout,
			PermitWithoutStream: ka.PermitWithoutStream,
		})))
	}
	if e.cfg.Write.Compression == "gzip" {
		opts = append(opts, option.WithGRPCDialOption(
			grpc.WithDefaultCallOptions(grpc.UseCompressor(gzip.Name))))
	}
	return append(opts, option.WithUserAgent(e.clientAgent()))
}

func (e *signalExporter) offloadClientOptions(ctx context.Context) ([]option.ClientOption, error) {
	var opts []option.ClientOption
	if e.cfg.Endpoint.WithoutAuthentication {
		effectiveUniverse, _, err := resolveCredentialsUniverseDomain(e.cfg.Credentials.UniverseDomain, "")
		if err != nil {
			return nil, err
		}
		opts = append(opts, option.WithoutAuthentication())
		if effectiveUniverse != "" {
			opts = append(opts, option.WithUniverseDomain(effectiveUniverse))
		}
	} else {
		var err error
		opts, err = e.authenticationOptions(ctx, []string{scopeStorageReadWrite})
		if err != nil {
			return nil, err
		}
	}
	tlsCfg, err := e.endpointTLSConfig(ctx)
	if err != nil {
		return nil, err
	}
	if tlsCfg != nil {
		opts = append(opts, googlehttp.WithTLSConfig(tlsCfg))
	}
	if e.cfg.Endpoint.StorageURL != "" {
		opts = append(opts, option.WithEndpoint(normalizeStorageEndpointURL(e.cfg.Endpoint.StorageURL)))
	}
	return append(opts, option.WithUserAgent(e.clientAgent())), nil
}

func (e *signalExporter) start(ctx context.Context, host component.Host) (err error) {
	e.host = host
	componentstatus.ReportStatus(e.host, componentstatus.NewEvent(componentstatus.StatusStarting))
	if e.startErr != nil {
		componentstatus.ReportStatus(e.host, componentstatus.NewPermanentErrorEvent(e.startErr))
		return e.startErr
	}

	// Start's context is scoped to component startup. managedwriter retains
	// both its client and stream constructor contexts for background work, so
	// give them an exporter-owned lifetime that ends only during cleanup.
	lifetimeCtx, lifetimeCancel := context.WithCancel(context.Background())
	e.lifetimeCtx = lifetimeCtx
	e.lifetimeCancel = lifetimeCancel
	defer func() {
		if err != nil {
			componentstatus.ReportStatus(e.host, componentstatus.NewPermanentErrorEvent(err))
			rollbackCtx, rollbackCancel := context.WithTimeout(context.Background(), e.internalTeardownTimeout())
			defer rollbackCancel()
			err = errors.Join(err, e.shutdownStatus(rollbackCtx, false))
		}
	}()

	if _, err = e.endpointTLSConfig(ctx); err != nil {
		return err
	}
	if e.cfg.Endpoint.TLS.InsecureSkipVerify {
		e.logger.Warn("endpoint.tls.insecure_skip_verify is enabled; TLS server certificate verification is disabled for loopback endpoints",
			zap.String("endpoint", e.cfg.Endpoint.URL))
	}

	if !e.cfg.Endpoint.WithoutAuthentication && (!e.routingEnabled() || e.cfg.Quarantine.Enabled) {
		clientCtx, clientCancel := context.WithTimeout(ctx, e.cfg.TimeoutSettings.Timeout)
		defer clientCancel()

		cleanupMark := len(e.authCleanup)
		metadataOpts, metadataErr := e.metadataClientOptions(clientCtx)
		if metadataErr != nil {
			return metadataErr
		}
		admin, adminErr := newDestinationAdmin(
			clientCtx, e.cfg.Project, e.cfg.Dataset, metadataOpts...)
		if adminErr != nil {
			for i := len(e.authCleanup) - 1; i >= cleanupMark; i-- {
				e.authCleanup[i]()
			}
			e.authCleanup = e.authCleanup[:cleanupMark]
			return fmt.Errorf("creating BigQuery metadata client: %w", adminErr)
		}
		setDestinationFallbackLocation(admin, e.cfg.Location)
		timedAdmin := withPerCallTimeout(admin, e.cfg.TimeoutSettings.Timeout)
		var prepareErr error
		if e.routingEnabled() {
			if err := e.ensureDataset(ctx, timedAdmin); err != nil {
				prepareErr = err
			} else {
				prepareErr = e.prepareQuarantineTable(ctx, timedAdmin)
			}
		} else {
			prepareErr = e.prepareDestination(ctx, timedAdmin)
		}
		closeErr := admin.Close()
		for i := len(e.authCleanup) - 1; i >= cleanupMark; i-- {
			e.authCleanup[i]()
		}
		e.authCleanup = e.authCleanup[:cleanupMark]
		if closeErr != nil {
			closeErr = fmt.Errorf("closing BigQuery metadata client: %w", closeErr)
			defer func() {
				if err != nil {
					err = errors.Join(err, closeErr)
					return
				}
				e.logger.Warn("closing BigQuery metadata client failed", zap.Error(closeErr))
			}()
		}
		if prepareErr != nil {
			return prepareErr
		}
	}

	writerTarget, writerAuth, err := e.writerConnection(lifetimeCtx)
	if err != nil {
		return err
	}
	var client *managedwriter.Client
	if !e.routingEnabled() {
		client, err = newManagedWriterClient(lifetimeCtx, e.cfg.Project, e.primaryWriterOptions(writerTarget, writerAuth)...)
		if err != nil {
			return fmt.Errorf("creating BigQuery Storage Write client: %w", err)
		}
		if client != nil {
			e.client = client
		}
	}

	enc, err := protoenc.New(e.schema)
	if err != nil {
		return err
	}
	e.enc = enc

	signal := e.signalName()
	routeMode := e.routeMode()
	telTable := e.telemetryTable()
	var bp *bqi.BackpressureController
	if e.cfg.Write.Backpressure.Enabled {
		bp = bqi.NewBackpressureController(bqi.BackpressureOptions{
			MinRequestBytes:     e.cfg.Write.Backpressure.MinRequestBytes,
			MaxRequestBytes:     e.cfg.Write.MaxRequestBytes,
			MinInflightRequests: e.cfg.Write.Backpressure.MinInflightRequests,
			MaxInflightRequests: e.cfg.Write.MaxInflightRequests,
			DecreaseFactor:      e.cfg.Write.Backpressure.DecreaseFactor,
			RecoveryInterval:    e.cfg.Write.Backpressure.RecoveryInterval,
			LatencyThreshold:    e.cfg.Write.Backpressure.LatencyThreshold,
		})
		e.tel.RecordBackpressureLevel(lifetimeCtx, signal, telTable, bp.Level(), routeMode)
		e.tel.RecordEffectiveRequestBytes(lifetimeCtx, signal, telTable, int64(bp.EffectiveRequestBytes()), routeMode)
	}

	multiplexed := e.primaryEnableMultiplexing()
	// Without quarantine a batch keeps its whole retry budget through a
	// stream outage, because failing it permanently would only drop it
	// sooner. For the same reason only a quarantining writer fails stream
	// outages permanently when retries are disabled: without quarantine a
	// permanent error would only tell whatever sent the batch not to retry
	// it. The writer still paces stream recreation either way.
	var retryHorizon time.Duration
	if e.cfg.Quarantine.Enabled {
		retryHorizon = writerRetryHorizon(e.cfg.BackOffConfig, e.cfg.TimeoutSettings.Timeout)
	}
	baseWriterOpts := bqi.WriterOptions{
		Project:             e.cfg.Project,
		Dataset:             e.cfg.Dataset,
		Table:               e.table,
		Signal:              signal,
		Descriptor:          enc.Descriptor(),
		MaxRequestBytes:     e.cfg.Write.MaxRequestBytes,
		MaxInflightRequests: e.cfg.Write.MaxInflightRequests,
		MaxInflightBytes:    e.cfg.Write.MaxInflightBytes,
		StreamPoolSize:      e.cfg.Write.StreamPoolSize,
		TraceID:             e.clientAgent(),
		Observer:            newRoutedWriterObserver(e.tel, signal, metadata.StreamRolePrimary, routeMode, ""),
		Backpressure:        bp,
		Multiplexed:         &multiplexed,
		Logger:              e.logger,
		RetryHorizon:        retryHorizon,
		RetryDisabled:       !e.cfg.BackOffConfig.Enabled && e.cfg.Quarantine.Enabled,
		QuarantineEnabled:   e.cfg.Quarantine.Enabled,
		Now:                 e.writerNow,
	}
	if e.routingEnabled() {
		baseWriterOpts.Observer = newRoutedWriterObserver(
			e.tel, signal, metadata.StreamRolePrimary, metadata.RouteModeDynamic, metadata.RoutedTableSentinel)
		allowedDests := make([]bqi.DestinationKey, 0, len(e.routeTable))
		for _, dest := range e.routeTable {
			allowedDests = append(allowedDests, dest)
		}
		clientFactory := newManagedWriterClient
		routedPool := bqi.NewRouter(lifetimeCtx, nil, bqi.RouterOptions{
			Base:                baseWriterOpts,
			MaxDestinations:     e.cfg.Routing.MaxDestinations,
			IdleTTL:             e.cfg.Routing.IdleTTL,
			AllowedDestinations: allowedDests,
			Now:                 e.writerNow,
			NewClient: func(wCtx context.Context, dest bqi.DestinationKey) (*managedwriter.Client, error) {
				project := dest.Project
				if project == "" {
					project = e.cfg.Project
				}
				c, cErr := clientFactory(wCtx, project, e.routedWriterOptions(writerTarget, writerAuth)...)
				if cErr != nil {
					return nil, fmt.Errorf("creating BigQuery Storage Write client: %w", cErr)
				}
				return c, nil
			},
		})
		e.writerMu.Lock()
		e.router = routedPool
		e.writerMu.Unlock()
	} else {
		primaryWriter := bqi.NewWriter(lifetimeCtx, client, baseWriterOpts)
		e.writerMu.Lock()
		e.writer = primaryWriter
		e.writerMu.Unlock()
	}

	destLabel := e.tableID()
	if e.routingEnabled() {
		destLabel = metadata.RoutedTableSentinel
	}
	startedFields := []zap.Field{
		zap.String("destination", destLabel),
		zap.String("route_mode", routeMode),
		zap.String("delivery", "at-least-once (default stream) — appends may duplicate data"),
		zap.String("schema_version", schema.ContractForSchema(e.schema).String()),
	}
	if e.cfg.Quarantine.Enabled {
		qenc, qerr := protoenc.New(schema.QuarantineTableSchemaForContract(schema.ContractForSchema(e.schema)))
		if qerr != nil {
			return qerr
		}
		e.quarantineEnc = qenc
		// The quarantine table gets a client and stream of its own, so a
		// quarantine append that fails or stalls can never fail a signal
		// append, and an idle quarantine stream never holds open a shared
		// multiplexed connection when the signal writer retires its stream.
		// It shares the signal client's credentials and token pool, and owns
		// an independently cancellable transport context so a stalled send can
		// be interrupted and lazily reconnected without affecting primary
		// writers or the exporter lifetime context.
		qClientFactory := newManagedWriterClient
		qTarget := writerTarget
		qAuth := slices.Clone(writerAuth)
		qMultiplexed := e.cfg.Write.EnableMultiplexing
		qReconnectCtx, qReconnectCancel := context.WithCancel(lifetimeCtx)
		qFactory := func(dialCtx context.Context) (*quarantineHandle, error) {
			qClientCtx, qClientCancel := context.WithCancel(lifetimeCtx)
			var stopDial func() bool
			if dialCtx != nil && dialCtx.Done() != nil {
				stopDial = context.AfterFunc(dialCtx, qClientCancel)
			}
			stopShut := context.AfterFunc(qReconnectCtx, qClientCancel)
			qClient, qClientErr := qClientFactory(
				qClientCtx, e.cfg.Project, e.quarantineWriterOptions(qTarget, qAuth)...)
			dialFired := stopDial != nil && !stopDial()
			shutFired := !stopShut()
			if qClientErr == nil && (dialFired || shutFired) {
				switch {
				case dialFired && dialCtx.Err() != nil:
					qClientErr = dialCtx.Err()
				case shutFired && qReconnectCtx.Err() != nil:
					qClientErr = qReconnectCtx.Err()
				default:
					qClientErr = context.Canceled
				}
			}
			if qClientErr != nil {
				qClientCancel()
				if qClient != nil {
					_ = qClient.Close()
				}
				return nil, fmt.Errorf("creating BigQuery quarantine Storage Write client: %w", qClientErr)
			}
			qh := &quarantineHandle{
				clientCancel: qClientCancel,
			}
			if qClient != nil {
				qh.client = qClient
			}
			qh.writer = bqi.NewWriter(qClientCtx, qClient, bqi.WriterOptions{
				Project:             e.cfg.Project,
				Dataset:             e.cfg.Dataset,
				Table:               e.cfg.Quarantine.Table,
				Signal:              signal,
				Descriptor:          qenc.Descriptor(),
				MaxRequestBytes:     e.cfg.Write.MaxRequestBytes,
				MaxInflightRequests: e.cfg.Write.MaxInflightRequests,
				MaxInflightBytes:    e.cfg.Write.MaxInflightBytes,
				TraceID:             e.clientAgent(),
				Observer:            newWriterObserver(e.tel, signal, metadata.StreamRoleQuarantine),
				Multiplexed:         &qMultiplexed,
				// Quarantine appends are never retried, so they need no retry
				// horizon. The recreation cooldown still paces their streams.
				Logger:               e.logger,
				Now:                  e.writerNow,
				OnTransportInterrupt: func() { e.interruptQuarantine(qh) },
			})
			return qh, nil
		}
		e.writerMu.Lock()
		prevReconnectCancel := e.quarantineReconnectCancel
		e.quarantineClosed = false
		e.quarantineReconnectCtx = qReconnectCtx
		e.quarantineReconnectCancel = qReconnectCancel
		e.quarantineFactory = qFactory
		e.writerMu.Unlock()
		if prevReconnectCancel != nil {
			prevReconnectCancel()
		}

		qh, qClientErr := qFactory(ctx)
		if qClientErr != nil {
			return qClientErr
		}
		e.writerMu.Lock()
		e.quarantineHandle = qh
		e.quarantine = qh.writer
		e.quarantineClient = qh.client
		e.writerMu.Unlock()
		startedFields = append(startedFields, zap.String("quarantine", e.quarantineTableID()))
	}
	if e.cfg.Offload.Enabled && e.offloader != nil {
		if e.offloader.Store() == nil {
			offloadOpts, oerr := e.offloadClientOptions(lifetimeCtx)
			if oerr != nil {
				return oerr
			}
			store, serr := newBlobStore(lifetimeCtx, offloadOpts...)
			if serr != nil {
				return fmt.Errorf("creating GCS payload offloader: %w", serr)
			}
			if e.cfg.Offload.KMSKeyName != "" {
				setter, ok := store.(offload.KMSKeySetter)
				if !ok {
					if closer, ok := store.(io.Closer); ok {
						_ = closer.Close()
					}
					return fmt.Errorf("offload.kms_key_name is configured, but offload blob store %T does not support CMEK", store)
				}
				setter.SetKMSKeyName(e.cfg.Offload.KMSKeyName)
			}
			e.offloader.SetStore(store)
		}
		startedFields = append(startedFields, zap.String("offload_bucket", e.cfg.Offload.Bucket))
	}

	if !e.cfg.BackOffConfig.Enabled {
		e.logger.Warn("retry_on_failure is disabled; stream recreation, single-slot generation retirement, and partial valid-sibling subset resends will drop telemetry instead of retrying",
			zap.String("destination", destLabel))
	}
	e.logger.Info("BigQuery exporter started", startedFields...)
	componentstatus.ReportStatus(e.host, componentstatus.NewEvent(componentstatus.StatusOK))
	return nil
}

func (e *signalExporter) tableID() string {
	if e.cachedTableID != "" {
		return e.cachedTableID
	}
	return e.cfg.Project + "." + e.cfg.Dataset + "." + e.table
}

func (e *signalExporter) quarantineTableID() string {
	return fmt.Sprintf("%s.%s.%s", e.cfg.Project, e.cfg.Dataset, e.cfg.Quarantine.Table)
}

func (e *signalExporter) activeWriter() rowAppender {
	e.writerMu.RLock()
	w := e.writer
	e.writerMu.RUnlock()
	return w
}

func (e *signalExporter) activeQuarantine() rowAppender {
	e.writerMu.RLock()
	q := e.quarantine
	e.writerMu.RUnlock()
	return q
}

// quarantineManagedLocked reports whether quarantine uses a managed handle or
// exporter lifecycle context rather than an unmanaged direct writer injection.
func (e *signalExporter) quarantineManagedLocked() bool {
	return e.quarantineHandle != nil ||
		e.quarantineFactory != nil ||
		e.quarantineReconnectCtx != nil ||
		e.lifetimeCtx != nil
}

func (e *signalExporter) ensureQuarantineReconnectCtxLocked() (context.Context, bool) {
	if e.quarantineClosed {
		return nil, false
	}
	if e.quarantineReconnectCtx == nil {
		parent := e.lifetimeCtx
		if parent == nil {
			parent = context.Background()
		}
		e.quarantineReconnectCtx, e.quarantineReconnectCancel = context.WithCancel(parent)
	}
	return e.quarantineReconnectCtx, true
}

func (e *signalExporter) linkQuarantineShutdownContext(ctx context.Context) (context.Context, context.CancelFunc) {
	e.writerMu.Lock()
	var (
		lifeCtx context.Context
		open    = true
	)
	if e.quarantineManagedLocked() {
		lifeCtx, open = e.ensureQuarantineReconnectCtxLocked()
	}
	e.writerMu.Unlock()
	c, cancel := context.WithCancel(ctx)
	if !open {
		cancel()
		return c, cancel
	}
	if lifeCtx == nil {
		return c, cancel
	}
	stop := context.AfterFunc(lifeCtx, cancel)
	return c, func() {
		stop()
		cancel()
	}
}

func (e *signalExporter) acquireQuarantine(ctx context.Context) (rowAppender, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		e.writerMu.Lock()
		if e.quarantine != nil {
			if e.quarantineHandle != nil && e.quarantine == e.quarantineHandle.writer {
				qh := e.quarantineHandle
				qh.inFlight++
				e.quarantineActiveWG.Add(1)
				e.writerMu.Unlock()
				var once sync.Once
				return qh.writer, func() { once.Do(func() { e.releaseQuarantine(qh) }) }, nil
			}
			q := e.quarantine
			e.writerMu.Unlock()
			return q, func() {}, nil
		}
		if e.quarantineClosed || e.quarantineFactory == nil {
			e.writerMu.Unlock()
			return nil, nil, nil
		}
		if waitCh := e.quarantineDialing; waitCh != nil {
			e.writerMu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		if err := ctx.Err(); err != nil {
			e.writerMu.Unlock()
			return nil, nil, err
		}
		lifeCtx, _ := e.ensureQuarantineReconnectCtxLocked()
		dialCh := make(chan struct{})
		e.quarantineDialing = dialCh
		e.quarantineActiveWG.Add(1)
		factory := e.quarantineFactory
		e.writerMu.Unlock()

		dialCtx, dialCancel := context.WithCancel(ctx)
		stopDial := context.AfterFunc(lifeCtx, dialCancel)
		qh, dialErr := factory(dialCtx)
		stopDial()
		dialCancel()

		e.writerMu.Lock()
		e.quarantineDialing = nil
		close(dialCh)
		if dialErr != nil {
			e.writerMu.Unlock()
			e.quarantineActiveWG.Done()
			return nil, nil, dialErr
		}
		if e.quarantineClosed {
			qh.interrupted = true
			qh.closed = true
			e.writerMu.Unlock()
			e.closeQuarantineHandleBounded(qh)
			e.quarantineActiveWG.Done()
			return nil, nil, nil
		}
		if e.quarantine != nil {
			qh.interrupted = true
			qh.closed = true
			e.writerMu.Unlock()
			e.closeQuarantineHandleBounded(qh)
			e.quarantineActiveWG.Done()
			continue
		}
		qh.inFlight = 1
		e.quarantineHandle = qh
		e.quarantine = qh.writer
		e.quarantineClient = qh.client
		e.writerMu.Unlock()
		// Ownership of the quarantineActiveWG count transfers from the dial to
		// the returned release callback with no zero-pending gap.
		var once sync.Once
		return qh.writer, func() { once.Do(func() { e.releaseQuarantine(qh) }) }, nil
	}
}

func (e *signalExporter) releaseQuarantine(qh *quarantineHandle) {
	if qh == nil {
		return
	}
	var closeNow bool
	e.writerMu.Lock()
	qh.inFlight--
	if qh.inFlight == 0 && qh.interrupted && !qh.closed {
		qh.closed = true
		closeNow = true
	}
	e.writerMu.Unlock()
	if closeNow {
		go e.closeQuarantineHandle(qh)
	}
	e.quarantineActiveWG.Done()
}

func (e *signalExporter) interruptQuarantine(qh *quarantineHandle) {
	if qh == nil {
		return
	}
	var closeNow bool
	e.writerMu.Lock()
	if e.quarantineHandle == qh {
		e.quarantineHandle = nil
		if e.quarantine == qh.writer {
			e.quarantine = nil
		}
		if e.quarantineClient == qh.client {
			e.quarantineClient = nil
		}
	}
	if !qh.closed {
		if !qh.interrupted {
			qh.interrupted = true
			if !e.quarantineClosed {
				qh.teardownTracked = true
				e.quarantineCloseWG.Add(1)
			}
		}
		if qh.inFlight == 0 {
			qh.closed = true
			closeNow = true
		}
	}
	e.writerMu.Unlock()

	if qh.clientCancel != nil {
		qh.clientCancel()
	}
	if closeNow {
		go e.closeQuarantineHandle(qh)
	}
}

func (e *signalExporter) internalTeardownTimeout() time.Duration {
	if e != nil && e.teardownTimeout > 0 {
		return e.teardownTimeout
	}
	return quarantineInterruptTeardownTimeout
}

func (e *signalExporter) closeQuarantineHandle(qh *quarantineHandle) {
	if qh != nil && qh.teardownTracked {
		defer e.quarantineCloseWG.Done()
	}
	e.closeQuarantineHandleBounded(qh)
}

func (e *signalExporter) closeQuarantineHandleBounded(qh *quarantineHandle) {
	closeCtx, cancel := context.WithTimeout(context.Background(), e.internalTeardownTimeout())
	defer cancel()
	_ = closeQuarantineHandleSync(closeCtx, qh)
}

func closeQuarantineHandleSync(ctx context.Context, qh *quarantineHandle) error {
	if qh == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if qh.interrupted && qh.clientCancel != nil {
		qh.clientCancel()
	}
	var stopCancel func() bool
	if qh.clientCancel != nil && ctx.Done() != nil {
		stopCancel = context.AfterFunc(ctx, qh.clientCancel)
	}
	var errs []error
	if qh.writer != nil {
		if err := qh.writer.CloseContext(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if stopCancel != nil {
		stopCancel()
	}
	if qh.clientCancel != nil {
		qh.clientCancel()
	}
	if qh.client != nil {
		if err := qh.client.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (e *signalExporter) quarantineEnabled() bool {
	return e.cfg != nil && e.cfg.Quarantine.Enabled
}

func (e *signalExporter) shutdown(ctx context.Context) error {
	return e.shutdownStatus(ctx, true)
}

func (e *signalExporter) shutdownStatus(ctx context.Context, report bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if report {
		componentstatus.ReportStatus(e.host, componentstatus.NewEvent(componentstatus.StatusStopping))
	}
	// In-flight appends drain against the caller's context deadline; whatever
	// has not been acknowledged fails back to the persistent queue and is
	// replayed after restart. Detach writer references under writerMu before
	// waiting so concurrent pushes observe a consistent non-nil reference or a
	// clean retryable shutdown error instead of racing on nil fields, then
	// close primary and quarantine concurrently under the same ctx so a stalled
	// primary does not exhaust quarantine's flush budget.
	var errs []error
	e.writerMu.Lock()
	w := e.writer
	r := e.router
	q := e.quarantine
	qh := e.quarantineHandle
	qClient := e.quarantineClient
	qReconnectCancel := e.quarantineReconnectCancel
	e.quarantineClosed = true
	e.writer = nil
	e.router = nil
	e.quarantine = nil
	e.quarantineHandle = nil
	e.quarantineClient = nil
	e.quarantineReconnectCancel = nil
	e.quarantineReconnectCtx = nil
	e.quarantineFactory = nil
	var detachedQHandle *quarantineHandle
	if qh != nil {
		if qClient == nil {
			// Respect tests that clear e.quarantineClient to avoid closing a
			// zero-value stub *managedwriter.Client.
			qh.client = nil
		}
		if q == qh.writer {
			q = nil
			qClient = nil
		} else if qClient == qh.client {
			qClient = nil
		}
		if !qh.closed {
			qh.closed = true
			detachedQHandle = qh
		}
	}
	e.writerMu.Unlock()

	if qReconnectCancel != nil {
		qReconnectCancel()
	}

	drainActiveQuarantine := func(c context.Context) error {
		if err := e.quarantineActiveWG.WaitContext(c); err != nil {
			return fmt.Errorf("waiting for active quarantine operations to stop: %w", err)
		}
		return nil
	}

	var quarantineCloseFn func(context.Context) error
	switch {
	case q != nil && detachedQHandle != nil:
		quarantineCloseFn = func(c context.Context) error {
			drainErr := drainActiveQuarantine(c)
			closeErr := errors.Join(q.CloseContext(c), closeQuarantineHandleSync(c, detachedQHandle))
			if drainErr != nil {
				return errors.Join(drainErr, closeErr)
			}
			return closeErr
		}
	case detachedQHandle != nil:
		quarantineCloseFn = func(c context.Context) error {
			drainErr := drainActiveQuarantine(c)
			closeErr := closeQuarantineHandleSync(c, detachedQHandle)
			if drainErr != nil {
				return errors.Join(drainErr, closeErr)
			}
			return closeErr
		}
	case q != nil:
		quarantineCloseFn = func(c context.Context) error {
			drainErr := drainActiveQuarantine(c)
			closeErr := q.CloseContext(c)
			if drainErr != nil {
				return errors.Join(drainErr, closeErr)
			}
			return closeErr
		}
	case e.quarantineActiveWG.pending.Load() > 0:
		quarantineCloseFn = drainActiveQuarantine
	}

	var primaryCloser interface{ CloseContext(context.Context) error }
	if r != nil {
		primaryCloser = r
	} else if w != nil {
		primaryCloser = w
	}
	switch {
	case primaryCloser != nil && quarantineCloseFn != nil:
		var (
			wErr, qErr error
			wg         sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			wErr = primaryCloser.CloseContext(ctx)
		}()
		go func() {
			defer wg.Done()
			qErr = quarantineCloseFn(ctx)
		}()
		wg.Wait()
		if wErr != nil {
			errs = append(errs, wErr)
		}
		if qErr != nil {
			errs = append(errs, qErr)
		}
	case primaryCloser != nil:
		if err := primaryCloser.CloseContext(ctx); err != nil {
			errs = append(errs, err)
		}
	case quarantineCloseFn != nil:
		if err := quarantineCloseFn(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	// Mark lazy destination preparation closed before canceling the exporter
	// lifetime context so no new probes can start after Wait begins, then drain
	// tracked probes bounded by the shutdown context deadline.
	e.destReadyMu.Lock()
	e.destClosed = true
	e.destReadyMu.Unlock()
	if e.lifetimeCancel != nil {
		e.lifetimeCancel()
		e.lifetimeCancel = nil
	}
	if err := e.destPrepareWG.WaitContext(ctx); err != nil {
		errs = append(errs, fmt.Errorf("waiting for routed destination preparation probes to stop: %w", err))
	}
	if quarantineCloseFn == nil {
		if err := drainActiveQuarantine(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if err := e.quarantineCloseWG.WaitContext(ctx); err != nil {
		errs = append(errs, fmt.Errorf("waiting for interrupted quarantine transports to close: %w", err))
	}
	if qClient != nil {
		if err := qClient.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if e.offloader != nil {
		if err := e.offloader.Close(); err != nil {
			errs = append(errs, err)
		}
		e.offloader.SetStore(nil)
	}
	if e.client != nil {
		if err := e.client.Close(); err != nil {
			errs = append(errs, err)
		}
		e.client = nil
	}
	for i := len(e.authCleanup) - 1; i >= 0; i-- {
		e.authCleanup[i]()
	}
	e.authCleanup = nil
	e.tlsMu.Lock()
	e.tlsConfig = nil
	e.grpcClientCert = nil
	e.tlsMu.Unlock()
	if report {
		componentstatus.ReportStatus(e.host, componentstatus.NewEvent(componentstatus.StatusStopped))
	}
	return errors.Join(errs...)
}

// encodeRows serializes rows, dropping any that cannot be encoded or that
// exceed the per-row byte limit.
//
// Both are permanent, row-scoped failures: retrying them produces the same
// result. They are counted and dropped rather than failing the batch, because
// one pathological row must not block the telemetry around it. drops
// describes each dropped row for the quarantine table, indexed by row
// position.
func (e *signalExporter) encodeRows(
	ctx context.Context, destID string, rows []transform.Row, opID string,
) (encoded [][]byte, keptIndex []int, drops []transform.QuarantineEntry) {
	encoded = make([][]byte, 0, len(rows))
	keptIndex = make([]int, 0, len(rows))
	signal := e.signalName()
	routeMode := e.routeMode()

	for i, row := range rows {
		b, err := e.enc.Encode(row)
		if err != nil {
			e.tel.RecordRejected(ctx, signal, string(transform.ReasonSerialization), 1, routeMode)
			e.logger.Debug("dropping row that failed serialization",
				diag.Rejection(destID, opID, i, string(transform.ReasonSerialization), "unknown", 0, 0)...)
			drops = append(drops, transform.QuarantineEntry{
				Rejection: transform.Rejection{Index: i, Reason: transform.ReasonSerialization},
				Detail:    err.Error(),
			})
			continue
		}
		if len(b) > e.cfg.Write.MaxRowBytes {
			e.tel.RecordRejected(ctx, signal, string(transform.ReasonRowBytes), 1, routeMode)
			e.logger.Debug("dropping oversized row",
				diag.Rejection(destID, opID, i, string(transform.ReasonRowBytes), "unknown",
					e.cfg.Write.MaxRowBytes, len(b))...)
			drops = append(drops, transform.QuarantineEntry{
				Rejection: transform.Rejection{
					Index: i, Reason: transform.ReasonRowBytes,
					Limit: e.cfg.Write.MaxRowBytes, Actual: len(b),
				},
			})
			continue
		}
		encoded = append(encoded, b)
		keptIndex = append(keptIndex, i)
	}
	return encoded, keptIndex, drops
}

// recordRejections counts and logs records the transform stage dropped for
// violating the table contract or breaching a structural limit.
func (e *signalExporter) recordRejections(ctx context.Context, destID string, rejects []transform.Rejection, opID string) {
	signal := e.signalName()
	routeMode := e.routeMode()
	for _, r := range rejects {
		e.tel.RecordRejected(ctx, signal, string(r.Reason), 1, routeMode)
		e.logger.Debug("dropping record that violated the table contract or breached a structural limit",
			diag.Rejection(destID, opID, r.Index, string(r.Reason), r.FieldPath, r.Limit, r.Actual)...)
	}
}

// recordEncodeDrops counts and logs rows the streaming encoder dropped for
// failing serialization or exceeding Write.MaxRowBytes.
func (e *signalExporter) recordEncodeDrops(ctx context.Context, destID string, drops []transform.QuarantineEntry, opID string) {
	signal := e.signalName()
	routeMode := e.routeMode()
	for _, d := range drops {
		e.tel.RecordRejected(ctx, signal, string(d.Reason), 1, routeMode)
		if d.Reason == transform.ReasonRowBytes {
			e.logger.Debug("dropping oversized row",
				diag.Rejection(destID, opID, d.Index, string(transform.ReasonRowBytes), "unknown",
					d.Limit, d.Actual)...)
			continue
		}
		e.logger.Debug("dropping row that failed serialization",
			diag.Rejection(destID, opID, d.Index, string(d.Reason), "unknown", 0, 0)...)
	}
}

// appendResult describes what the caller should do after an append.
type appendDecision struct {
	// retryableIndices lists positions in the original row slice whose
	// telemetry was neither acknowledged nor permanently rejected.
	retryableIndices []int
	// err is a transport-level failure to surface, if any.
	err error
	// permanent reports whether err is permanent.
	permanent bool
	// noRows reports that the batch had no encoded rows, so the writer was
	// never called.
	noRows bool
	// rowErrors describes each record the service rejected, once per record
	// and indexed like retryableIndices, for the quarantine table.
	rowErrors []transform.QuarantineEntry
}

// appendEncoded sends encoded rows and interprets the outcome.
//
// The rule that shapes this: when AppendRows reports row errors, no rows in
// that request were appended. So a row error is not just "that row failed" —
// every row that shared the request needs re-sending, minus the invalid ones.
func (e *signalExporter) appendEncoded(
	ctx context.Context, encoded [][]byte, keptIndex []int, opID string,
) appendDecision {
	return e.appendEncodedWith(ctx, e.activeWriter(), e.tableID(), "", encoded, keptIndex, opID)
}

func (e *signalExporter) appendEncodedWith(
	ctx context.Context, w rowAppender, destID, intendedDest string, encoded [][]byte, keptIndex []int, opID string,
) appendDecision {
	if len(encoded) == 0 {
		return appendDecision{noRows: true}
	}

	signal := e.signalName()
	routeMode := e.routeMode()
	var totalBytes int64
	for _, b := range encoded {
		totalBytes += int64(len(b))
	}
	e.tel.RecordAppendBytes(ctx, signal, totalBytes)

	var out bqi.AppendOutcome
	if w == nil {
		out = bqi.AppendOutcome{
			Err:     errWriterClosed,
			Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelShutdown},
		}
	} else {
		out = w.Append(ctx, encoded)
	}
	e.tel.RecordAcknowledged(ctx, signal, out.AcknowledgedRows, routeMode)

	invalid := make(map[int]bool, len(out.RowErrors))
	var rowErrors []transform.QuarantineEntry
	for _, re := range out.RowErrors {
		pos := int(re.Index)
		if pos < 0 || pos >= len(keptIndex) {
			continue
		}
		if invalid[pos] {
			continue
		}
		invalid[pos] = true
		rowErrors = append(rowErrors, transform.QuarantineEntry{
			Rejection: transform.Rejection{Index: keptIndex[pos], Reason: transform.ReasonRowError},
			Detail:    rowErrorDetail(re),
		})
		e.tel.RecordRejected(ctx, signal, string(transform.ReasonRowError), 1, routeMode)
		e.logger.Debug("service rejected a row",
			diag.RowError(destID, opID, re.Index, re.Code, re.Message)...)
	}

	retryable := make([]int, 0, len(keptIndex)-len(invalid))
	for pos, origIdx := range keptIndex {
		if !invalid[pos] && !out.IsAcked(pos) {
			retryable = append(retryable, origIdx)
		}
	}

	if out.Err != nil {
		v := out.Verdict
		permanentDrop := v.Class == bqi.Permanent && !v.StreamRecreate && len(out.RowErrors) == 0
		switch {
		case v.Class == bqi.Uncertain:
			// The append may have been applied. Replaying can duplicate,
			// which the at-least-once contract permits and the dedup SQL
			// resolves.
			e.tel.RecordUncertainAckReplay(ctx, signal)
			e.tel.RecordRetry(ctx, signal, v.Label, routeMode)
			componentstatus.ReportStatus(e.host, componentstatus.NewRecoverableErrorEvent(out.Err))
		case v.Class == bqi.Retryable || v.StreamRecreate:
			e.tel.RecordRetry(ctx, signal, v.Label, routeMode)
			componentstatus.ReportStatus(e.host, componentstatus.NewRecoverableErrorEvent(out.Err))
		case permanentDrop:
			if e.routingEnabled() {
				// A permanent error on one routed destination (e.g. tenant IAM
				// denial or missing table) must not latch the shared
				// multi-destination exporter into StatusPermanentError while
				// sibling destinations remain healthy.
				componentstatus.ReportStatus(e.host, componentstatus.NewRecoverableErrorEvent(out.Err))
			} else {
				componentstatus.ReportStatus(e.host, componentstatus.NewPermanentErrorEvent(out.Err))
			}
		case v.Class == bqi.Permanent:
			// Multi-subrequest Append returned both row errors and a permanent
			// error; keep telemetry consistent with the non-permanent decision
			// below so retried valid rows are counted and static status is not
			// latched to StatusPermanentError.
			if len(retryable) > 0 {
				e.tel.RecordRetry(ctx, signal, v.Label, routeMode)
			}
			componentstatus.ReportStatus(e.host, componentstatus.NewRecoverableErrorEvent(out.Err))
		}

		if v.Label == bqi.LabelPermission {
			e.logger.Error(bqi.PermissionHint(destID),
				append(diag.Fields(destID, opID), zap.String("error_code", v.Label))...)
		} else {
			e.logger.Warn("append failed",
				append(diag.Fields(destID, opID),
					zap.String("error_code", v.Label),
					zap.String("class", v.Class.String()),
					zap.String("owner", v.Owner.String()),
					zap.Int("rows", len(encoded)),
				)...)
		}

		// A permanent verdict that does not trigger stream recreation means
		// every request that failed outright was rejected permanently. A
		// request refused for row errors appended none of its rows, though,
		// and still owes its valid ones, so only a batch without row errors
		// is dropped. When StreamRecreate is true, Writer.Append has already
		// retired the dead stream, so exporterhelper retries the
		// unacknowledged rows on a freshly opened stream.
		if permanentDrop {
			if len(retryable) > 0 {
				e.tel.RecordRejected(ctx, signal, string(transform.ReasonRequestPermanent), len(retryable), routeMode)
				detail := v.Label + ": " + out.Err.Error()
				if e.routingEnabled() || intendedDest != "" {
					// Never copy raw out.Err.Error() into quarantine error_message on
					// routed destinations: stream-open and append errors embed the raw
					// project.dataset.table path, which can leak a blocked or
					// pseudonymized routing attribute. Use the bounded error label and
					// the already-sanitized intendedDest instead.
					errLabel := v.Label
					if errLabel == "" {
						errLabel = bqi.LabelUnknown
					}
					detail = "permanent write failure (" + errLabel + ")"
					if intendedDest != "" {
						detail += ": " + intendedDest
					}
				}
				for _, origIdx := range retryable {
					rowErrors = append(rowErrors, transform.QuarantineEntry{
						Rejection: transform.Rejection{Index: origIdx, Reason: transform.ReasonRequestPermanent},
						Detail:    detail,
					})
				}
			}
			return appendDecision{err: out.Err, permanent: true, rowErrors: rowErrors}
		}
		if len(retryable) == 0 {
			return appendDecision{rowErrors: rowErrors}
		}
		// Rows in already-acknowledged sub-requests are excluded via
		// out.IsAcked; retry every remaining row not permanently rejected.
		return appendDecision{retryableIndices: retryable, err: out.Err, rowErrors: rowErrors}
	}

	if len(out.RowErrors) > 0 {
		if len(retryable) == 0 {
			return appendDecision{rowErrors: rowErrors}
		}
		// The whole request was refused, so the valid rows that travelled with
		// the invalid ones still need delivering. Permanently invalid rows are
		// dropped here and never routed back through consumererror.
		return appendDecision{
			retryableIndices: retryable,
			err:              fmt.Errorf("%d row(s) rejected by the service; re-sending the valid subset", len(invalid)),
			rowErrors:        rowErrors,
		}
	}

	if out.AcknowledgedRows > 0 {
		componentstatus.ReportStatus(e.host, componentstatus.NewEvent(componentstatus.StatusOK))
	}
	return appendDecision{}
}

// rowErrorDetail renders a service row error for the quarantine table.
func rowErrorDetail(re bqi.RowError) string {
	if re.Message == "" {
		return re.Code
	}
	return re.Code + ": " + re.Message
}

type offloadFailure struct {
	index int
	err   error
}

// offloadRetryErr returns the error that sends a batch back after the uploads
// in errs failed: the first of them. When no row went to the writer and the end
// of the attempt cut any upload short, the error also reports
// bqi.ErrAttemptEndedBeforeSend, so routing ranks the batch as unsent.
func offloadRetryErr(ctx context.Context, errs []error, noRows bool) error {
	first := errs[0]
	if !noRows {
		return first
	}
	for i, err := range errs {
		marked := bqi.MarkEndedBeforeSend(ctx, err)
		if !errors.Is(marked, bqi.ErrAttemptEndedBeforeSend) {
			continue
		}
		if i == 0 {
			return marked
		}
		return errors.Join(marked, first)
	}
	return first
}

// mergeOutcomeWithOffloadFailures partitions records whose payload offload
// failed into permanent failures (routed to quarantine/rejected_rows) and
// retryable failures (returned to exporterhelper for retry).
func (e *signalExporter) mergeOutcomeWithOffloadFailures(
	ctx context.Context, destID string, decision appendDecision, failures []offloadFailure, opID string,
) (appendDecision, []int) {
	if len(failures) == 0 {
		return decision, nil
	}

	signal := e.signalName()
	routeMode := e.routeMode()
	var retryableIndices []int
	var retryableErrs []error
	for _, f := range failures {
		if errCode, permanent, errOp := offload.ClassifyOffloadFailure(f.err); permanent {
			e.tel.RecordRejected(ctx, signal, string(transform.ReasonOffloadPermanent), 1, routeMode)
			e.logger.Warn("dropping record due to permanent payload offload error",
				append(diag.Fields(destID, opID),
					zap.Int("index", f.index),
					zap.String("error_code", errCode),
				)...)
			decision.rowErrors = append(decision.rowErrors, transform.QuarantineEntry{
				Rejection:         transform.Rejection{Index: f.index, Reason: transform.ReasonOffloadPermanent},
				Detail:            errCode + ": " + f.err.Error(),
				OffloadErrorClass: errCode,
				OffloadErrorOp:    string(errOp),
			})
			continue
		}
		retryableIndices = append(retryableIndices, f.index)
		retryableErrs = append(retryableErrs, f.err)
	}

	if len(retryableIndices) == 0 {
		return decision, nil
	}
	slices.Sort(retryableIndices)
	retryableIndices = slices.Compact(retryableIndices)
	retryableErr := offloadRetryErr(ctx, retryableErrs, decision.noRows)

	e.logger.Warn("payload offload failed; returning affected records for retry",
		append(diag.Fields(destID, opID), zap.Int("records", len(retryableIndices)))...)
	if decision.permanent {
		return appendDecision{
			retryableIndices: slices.Clone(retryableIndices),
			err:              errors.Join(retryableErr, decision.err),
			rowErrors:        decision.rowErrors,
		}, retryableIndices
	}
	combinedErr := retryableErr
	if decision.err != nil {
		combinedErr = errors.Join(decision.err, retryableErr)
	}
	return appendDecision{
		retryableIndices: mergeSortedIndices(decision.retryableIndices, retryableIndices),
		err:              combinedErr,
		rowErrors:        decision.rowErrors,
	}, retryableIndices
}

// quarantineEntries lists every record a push drops permanently, indexed by
// record position: the transform stage's rejections, the rows encodeRows
// dropped, mapped from row positions through rowToRecord, and the rows the
// service rejected.
func quarantineEntries(
	rejects []transform.Rejection,
	drops []transform.QuarantineEntry,
	rowToRecord []int,
	rowErrors []transform.QuarantineEntry,
) []transform.QuarantineEntry {
	entries := make([]transform.QuarantineEntry, 0, len(rejects)+len(drops)+len(rowErrors))
	for _, r := range rejects {
		entries = append(entries, transform.QuarantineEntry{Rejection: r})
	}
	for _, d := range drops {
		if rowToRecord != nil {
			d.Index = rowToRecord[d.Index]
		}
		entries = append(entries, d)
	}
	return append(entries, rowErrors...)
}

// quarantineContext derives a single bounded, detached context shared across
// quarantine payload offloading and the BigQuery quarantine stream append. It
// ignores caller cancellation so a canceled primary push can still best-effort
// quarantine rejected rows, while still canceling immediately on shutdown.
func (e *signalExporter) quarantineContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := e.cfg.Quarantine.Timeout
	if timeout <= 0 {
		timeout = defaultQuarantineTimeout
	}
	e.writerMu.Lock()
	var (
		lifeCtx context.Context
		open    = true
	)
	if e.quarantineManagedLocked() {
		lifeCtx, open = e.ensureQuarantineReconnectCtxLocked()
	}
	e.writerMu.Unlock()

	qCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	if !open {
		cancel()
		return qCtx, cancel
	}
	if lifeCtx == nil {
		return qCtx, cancel
	}
	stop := context.AfterFunc(lifeCtx, cancel)
	return qCtx, func() {
		stop()
		cancel()
	}
}

// quarantineBudgetSpent reports whether the quarantine budget ctx is spent:
// canceled, or past its deadline even though its timer has not fired yet, which
// on a loaded machine can lag the deadline by milliseconds. The row builders
// stop on the same test, so the rows they built as the budget ran out are
// dropped here rather than appended.
func quarantineBudgetSpent(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	dl, ok := ctx.Deadline()
	return ok && time.Until(dl) <= 0
}

func quarantineRowReason(row transform.Row) string {
	code, _ := row["error_code"].(string)
	switch code {
	case "INVALID_TRACE_ID", "INVALID_SPAN_ID", "INVALID_ID":
		return string(transform.ReasonInvalidID)
	case "MISSING_START_TIME", "MISSING_END_TIME", "MISSING_TIMESTAMP":
		return string(transform.ReasonMissingTimestamp)
	case "OVERSIZE_ROW", "ROW_BYTES":
		return string(transform.ReasonRowBytes)
	case "ATTRIBUTE_COUNT":
		return string(transform.ReasonAttributeCount)
	case "ATTRIBUTE_KEY_SIZE":
		return string(transform.ReasonAttributeKeySize)
	case "EVENT_COUNT":
		return string(transform.ReasonEventCount)
	case "LINK_COUNT":
		return string(transform.ReasonLinkCount)
	case "NESTING_DEPTH":
		return string(transform.ReasonNestingDepth)
	case "COLLECTION_SIZE":
		return string(transform.ReasonCollectionSize)
	case "VALUE_SIZE":
		return string(transform.ReasonValueSize)
	case "SERIALIZATION":
		return string(transform.ReasonSerialization)
	case "ROW_ERROR":
		return string(transform.ReasonRowError)
	case "REQUEST_PERMANENT":
		return string(transform.ReasonRequestPermanent)
	case "OFFLOAD_PERMANENT":
		return string(transform.ReasonOffloadPermanent)
	case "UNMATCHED_ROUTE":
		return string(transform.ReasonUnmatchedRoute)
	case "TIMESTAMP_OVERFLOW":
		return string(transform.ReasonTimestampOverflow)
	default:
		return "other"
	}
}

// writeQuarantine writes the rows built for entries to the quarantine table
// under ctx, the quarantine budget.
//
// The row builders produce one row per entry, but stop early once ctx
// expires. The entries left without a row are counted as quarantine failures
// here, reason by reason, and quarantineRows counts the built rows it cannot
// write, so quarantine_failed_rows covers everything targeted for quarantine
// that never reached the table.
func (e *signalExporter) writeQuarantine(
	ctx context.Context, q rowAppender, entries []transform.QuarantineEntry, rows []transform.Row, opID string,
) {
	if unbuilt := len(entries) - len(rows); unbuilt > 0 {
		signal := e.signalName()
		missing := make(map[string]int, len(entries))
		for _, entry := range entries {
			missing[quarantineReasonLabel(entry.Reason)]++
		}
		for _, row := range rows {
			missing[quarantineRowReason(row)]--
		}
		for _, reason := range slices.Sorted(maps.Keys(missing)) {
			e.tel.RecordQuarantineFailed(ctx, signal, reason, missing[reason])
		}
		e.logger.Warn("quarantine budget exhausted; unwritten quarantine rows are dropped",
			append(diag.Fields(e.quarantineTableID(), opID), zap.Int("rows", unbuilt))...)
	}
	e.quarantineRowsWith(ctx, q, rows, opID)
}

// quarantineOrRecordDetached writes rejected, dropped, and service-errored
// records when a quarantine writer is active, or accounts for them as dropped
// without building payloads when opt-in quarantine was enabled and detached.
func (e *signalExporter) quarantineOrRecordDetached(
	ctx context.Context,
	rejects []transform.Rejection,
	drops []transform.QuarantineEntry,
	rowToRecord []int,
	rowErrors []transform.QuarantineEntry,
	intendedDest string,
	opID string,
	buildRows func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row,
) {
	if len(rejects) == 0 && len(drops) == 0 && len(rowErrors) == 0 {
		return
	}
	qCtx, cancel := e.quarantineContext(ctx)
	defer cancel()
	q, release, qErr := e.acquireQuarantine(qCtx)
	if release != nil {
		defer release()
	}
	if q == nil {
		if e.quarantineEnabled() {
			entries := quarantineEntries(rejects, drops, rowToRecord, rowErrors)
			if qErr != nil {
				e.recordFailedQuarantineEntries(ctx, entries, opID, qErr)
			} else {
				e.recordDetachedQuarantineEntries(ctx, entries, opID)
			}
		}
		return
	}
	entries := quarantineEntries(rejects, drops, rowToRecord, rowErrors)
	if intendedDest != "" {
		for i := range entries {
			if !entries[i].HasIntendedDestination && entries[i].IntendedDestination == "" {
				entries[i].IntendedDestination = intendedDest
				entries[i].HasIntendedDestination = true
				entries[i].IntendedDestinationSafeForMetadataOnly = true
			}
		}
	}
	qOpts := e.opts
	qOpts.Context = qCtx
	e.writeQuarantine(qCtx, q, entries, buildRows(entries, qOpts), opID)
}

func (e *signalExporter) recordFailedQuarantineEntries(ctx context.Context, entries []transform.QuarantineEntry, opID string, err error) {
	if len(entries) == 0 {
		return
	}
	v := bqi.ClassifyClientError(err)
	signal := e.signalName()
	counts := make(map[string]int, len(entries))
	for _, entry := range entries {
		counts[quarantineReasonLabel(entry.Reason)]++
	}
	reasons := slices.Sorted(maps.Keys(counts))
	for _, reason := range reasons {
		e.tel.RecordQuarantineFailed(ctx, signal, reason, counts[reason])
	}
	e.logger.Warn("quarantine append failed; unacknowledged quarantine rows are dropped",
		append(diag.Fields(e.quarantineTableID(), opID),
			zap.Int("rows", len(entries)),
			zap.Int("acknowledged", 0),
			zap.Int("row_errors", 0),
			zap.String("error_code", v.Label),
			zap.String("class", v.Class.String()),
			zap.Strings("reasons", reasons),
		)...)
}

// recordDetachedQuarantineEntries accounts for quarantine entries that cannot
// be written because opt-in quarantine was enabled but its writer has already
// been detached during shutdown. It increments quarantine_failed_rows and logs
// a warning without building or offloading quarantine payloads.
func (e *signalExporter) recordDetachedQuarantineEntries(ctx context.Context, entries []transform.QuarantineEntry, opID string) {
	if len(entries) == 0 {
		return
	}
	signal := e.signalName()
	counts := make(map[string]int, len(entries))
	for _, entry := range entries {
		counts[quarantineReasonLabel(entry.Reason)]++
	}
	reasons := slices.Sorted(maps.Keys(counts))
	for _, reason := range reasons {
		e.tel.RecordQuarantineFailed(ctx, signal, reason, counts[reason])
	}
	e.logger.Warn("quarantine append failed; unacknowledged quarantine rows are dropped",
		append(diag.Fields(e.quarantineTableID(), opID),
			zap.Int("rows", len(entries)),
			zap.Int("acknowledged", 0),
			zap.Int("row_errors", 0),
			zap.String("error_code", bqi.LabelShutdown),
			zap.String("class", bqi.Retryable.String()),
			zap.Strings("reasons", reasons),
		)...)
}

// quarantineReasonLabel is the reason label quarantineRowReason gives the
// quarantine row built for a rejection with reason r.
func quarantineReasonLabel(r transform.Reason) string {
	return quarantineRowReason(transform.Row{"error_code": strings.ToUpper(string(r))})
}

// quarantineRowsDropped counts rows given up on because the quarantine budget
// ran out before they were written.
func (e *signalExporter) quarantineRowsDropped(ctx context.Context, rows []transform.Row, opID string) {
	if len(rows) == 0 {
		return
	}
	signal := e.signalName()
	for _, row := range rows {
		e.tel.RecordQuarantineFailed(ctx, signal, quarantineRowReason(row), 1)
	}
	e.logger.Warn("quarantine budget exhausted; unwritten quarantine rows are dropped",
		append(diag.Fields(e.quarantineTableID(), opID), zap.Int("rows", len(rows)))...)
}

// quarantineRows appends rows to the quarantine table on its dedicated stream.
//
// Quarantine is best effort and never changes the outcome of the push that
// produced the rows. They are appended once and never retried; when the
// append fails, the failure is logged without any row content and the rows
// are dropped, exactly as they would be with quarantine disabled.
func (e *signalExporter) quarantineRows(ctx context.Context, rows []transform.Row, opID string) {
	if len(rows) == 0 {
		return
	}
	if quarantineBudgetSpent(ctx) {
		e.quarantineRowsDropped(ctx, rows, opID)
		return
	}
	qCtx := ctx
	if _, hasDeadline := qCtx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		qCtx, cancel = e.quarantineContext(ctx)
		defer cancel()
	} else {
		var cancel context.CancelFunc
		qCtx, cancel = e.linkQuarantineShutdownContext(ctx)
		defer cancel()
	}
	q, release, qErr := e.acquireQuarantine(qCtx)
	if release != nil {
		defer release()
	}
	if q == nil && qErr != nil {
		signal := e.signalName()
		v := bqi.ClassifyClientError(qErr)
		for _, row := range rows {
			e.tel.RecordQuarantineFailed(ctx, signal, quarantineRowReason(row), 1)
		}
		e.logger.Warn("quarantine append failed; unacknowledged quarantine rows are dropped",
			append(diag.Fields(e.quarantineTableID(), opID),
				zap.Int("rows", len(rows)),
				zap.Int("acknowledged", 0),
				zap.Int("row_errors", 0),
				zap.String("error_code", v.Label),
				zap.String("class", v.Class.String()),
			)...)
		return
	}
	e.quarantineRowsWith(qCtx, q, rows, opID)
}

func (e *signalExporter) quarantineRowsWith(ctx context.Context, q rowAppender, rows []transform.Row, opID string) {
	if len(rows) == 0 {
		return
	}
	signal := e.signalName()
	qid := e.quarantineTableID()
	if q == nil || e.quarantineEnc == nil {
		for _, row := range rows {
			e.tel.RecordQuarantineFailed(ctx, signal, quarantineRowReason(row), 1)
		}
		e.logger.Warn("quarantine append failed; unacknowledged quarantine rows are dropped",
			append(diag.Fields(qid, opID),
				zap.Int("rows", len(rows)),
				zap.Int("acknowledged", 0),
				zap.Int("row_errors", 0),
				zap.String("error_code", bqi.LabelShutdown),
				zap.String("class", bqi.Retryable.String()),
			)...)
		return
	}
	if quarantineBudgetSpent(ctx) {
		e.quarantineRowsDropped(ctx, rows, opID)
		return
	}
	encoded := make([][]byte, 0, len(rows))
	encodedReasons := make([]string, 0, len(rows))
	var encodedRows []transform.Row
	for i, row := range rows {
		if quarantineBudgetSpent(ctx) {
			e.quarantineRowsDropped(ctx, append(encodedRows, rows[i:]...), opID)
			return
		}
		b, err := e.quarantineEnc.Encode(row)
		if err != nil {
			e.tel.RecordQuarantineFailed(ctx, signal, string(transform.ReasonSerialization), 1)
			e.logger.Debug("dropping quarantine row that failed serialization",
				diag.Rejection(qid, opID, i, string(transform.ReasonSerialization), "unknown", 0, 0)...)
			continue
		}
		if len(b) > e.cfg.Write.MaxRowBytes {
			e.tel.RecordQuarantineFailed(ctx, signal, string(transform.ReasonRowBytes), 1)
			e.logger.Debug("dropping oversized quarantine row",
				diag.Rejection(qid, opID, i, string(transform.ReasonRowBytes), "unknown",
					e.cfg.Write.MaxRowBytes, len(b))...)
			continue
		}
		encoded = append(encoded, b)
		encodedReasons = append(encodedReasons, quarantineRowReason(row))
		encodedRows = append(encodedRows, row)
	}
	if len(encoded) == 0 {
		return
	}
	if quarantineBudgetSpent(ctx) {
		e.quarantineRowsDropped(ctx, encodedRows, opID)
		return
	}

	qCtx := ctx
	if _, hasDeadline := qCtx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		qCtx, cancel = e.quarantineContext(ctx)
		defer cancel()
	} else {
		var cancel context.CancelFunc
		qCtx, cancel = e.linkQuarantineShutdownContext(ctx)
		defer cancel()
	}

	out := q.Append(qCtx, encoded)
	invalid := make(map[int]bool, len(out.RowErrors))
	for _, re := range out.RowErrors {
		if pos := int(re.Index); pos >= 0 && pos < len(encodedReasons) {
			invalid[pos] = true
		}
	}
	for pos, reason := range encodedReasons {
		acked := !invalid[pos] && (out.IsAcked(pos) || (len(out.AckedRanges) == 0 && out.Err == nil && len(out.RowErrors) == 0 && out.AcknowledgedRows == len(encodedReasons)))
		if acked {
			e.tel.RecordQuarantined(ctx, signal, reason, 1)
		} else {
			e.tel.RecordQuarantineFailed(ctx, signal, reason, 1)
		}
	}
	if out.Err == nil && len(out.RowErrors) == 0 {
		return
	}
	for _, re := range out.RowErrors {
		e.logger.Debug("service rejected a quarantine row",
			diag.RowError(qid, opID, re.Index, re.Code, re.Message)...)
	}
	fields := append(diag.Fields(qid, opID),
		zap.Int("rows", len(encoded)),
		zap.Int("acknowledged", out.AcknowledgedRows),
		zap.Int("row_errors", len(out.RowErrors)),
	)
	if out.Err != nil {
		fields = append(fields,
			zap.String("error_code", out.Verdict.Label),
			zap.String("class", out.Verdict.Class.String()),
		)
	}
	e.logger.Warn("quarantine append failed; unacknowledged quarantine rows are dropped", fields...)
}
