// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package validate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"

	bq "cloud.google.com/go/bigquery"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
)

// OAuth scopes used by the opt-in IAM probes.
const (
	StorageScope               = "https://www.googleapis.com/auth/devstorage.read_only"
	CloudKMSScope              = "https://www.googleapis.com/auth/cloudkms"
	CloudPlatformReadOnlyScope = "https://www.googleapis.com/auth/cloud-platform.read-only"
)

const (
	permStorageObjectsCreate = "storage.objects.create"
	permStorageObjectsGet    = "storage.objects.get"

	permDatasetsCreate    = "bigquery.datasets.create"
	permTablesCreate      = "bigquery.tables.create"
	permTablesUpdate      = "bigquery.tables.update"
	permTablesCreateIndex = "bigquery.tables.createIndex"
	permRoutinesCreate    = "bigquery.routines.create"
	permRoutinesGet       = "bigquery.routines.get"
	permRoutinesUpdate    = "bigquery.routines.update"

	roleKMSEncrypterDecrypter = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
	roleKMSCryptoOperator     = "roles/cloudkms.cryptoOperator"
	roleKMSEncrypter          = "roles/cloudkms.cryptoKeyEncrypter"
	roleKMSDecrypter          = "roles/cloudkms.cryptoKeyDecrypter"
	roleOwner                 = "roles/owner"

	maxProbeResponseBytes = 64 << 10
)

var (
	defaultOffloadPermissions = []string{permStorageObjectsCreate, permStorageObjectsGet}

	gcsBucketPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$`)
	kmsKeyPartsPattern    = regexp.MustCompile(`^projects/([^/\s]+)/locations/([^/\s]+)/keyRings/([^/\s]+)/cryptoKeys/([^/\s]+)$`)
	iamPermissionPattern  = regexp.MustCompile(`^[a-z0-9]+\.[a-zA-Z0-9]+\.[a-zA-Z0-9]+$`)
	universeDomainPattern = regexp.MustCompile(`^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$`)
)

// DefaultCategories returns the categories executed when -checks is omitted and
// no opt-in probe is requested.
func DefaultCategories() []Category {
	return slices.Clone(defaultCategories)
}

// ParseKMSKeys parses a comma-separated list of Cloud KMS crypto key resource
// names (projects/{p}/locations/{l}/keyRings/{r}/cryptoKeys/{k}), deduplicating
// while preserving order.
func ParseKMSKeys(s string) ([]string, error) {
	var out []string
	for _, part := range strings.Split(s, ",") {
		key := strings.TrimSpace(part)
		if key == "" {
			continue
		}
		if err := validateKMSKey(key); err != nil {
			return nil, err
		}
		if !slices.Contains(out, key) {
			out = append(out, key)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no KMS key given")
	}
	return out, nil
}

func validateGCSBucket(bucket string) error {
	if strings.HasPrefix(bucket, "gs://") || strings.Contains(bucket, "/") {
		return fmt.Errorf("invalid GCS bucket %q: must be a bare bucket name without gs:// or slashes", bucket)
	}
	if strings.Contains(bucket, "..") || !gcsBucketPattern.MatchString(bucket) {
		return fmt.Errorf("invalid GCS bucket %q", bucket)
	}
	return nil
}

func validateKMSKey(key string) error {
	_, err := escapeKMSKeyPath(key)
	return err
}

func escapeKMSKeyPath(key string) (string, error) {
	parts := kmsKeyPartsPattern.FindStringSubmatch(key)
	if parts == nil {
		return "", fmt.Errorf("invalid KMS key %q: want projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{cryptoKey}", key)
	}
	for _, seg := range parts[1:] {
		if seg == "." || seg == ".." || strings.ContainsAny(seg, "?#%\\") || hasControlChar(seg) {
			return "", fmt.Errorf("invalid KMS key %q: want projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{cryptoKey}", key)
		}
	}
	return fmt.Sprintf("projects/%s/locations/%s/keyRings/%s/cryptoKeys/%s",
		url.PathEscape(parts[1]),
		url.PathEscape(parts[2]),
		url.PathEscape(parts[3]),
		url.PathEscape(parts[4]),
	), nil
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// extractUniverseDomain resolves the effective Google Cloud universe domain
// from explicit client options, falling back to GOOGLE_CLOUD_UNIVERSE_DOMAIN
// when no explicit option was provided. Malformed values fail closed.
func extractUniverseDomain(opts []option.ClientOption) (string, error) {
	var (
		universe string
		found    bool
	)
	for _, opt := range opts {
		if rt := reflect.TypeOf(opt); rt != nil && rt.Name() == "withUniverseDomain" && rt.Kind() == reflect.String {
			universe = strings.TrimSpace(reflect.ValueOf(opt).String())
			found = true
		}
	}
	if !found {
		universe = strings.TrimSpace(os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN"))
	}
	if universe != "" && !universeDomainPattern.MatchString(universe) {
		return "", fmt.Errorf("invalid Google Cloud universe domain %q", universe)
	}
	return strings.ToLower(universe), nil
}

func normalizeAPIBase(endpoint, defaultHost, versionSuffix, universe string) string {
	base := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if base == "" {
		domain := strings.TrimSpace(universe)
		if domain == "" {
			domain = "googleapis.com"
		}
		base = "https://" + defaultHost + "." + strings.ToLower(domain)
	}
	base = strings.TrimSuffix(base, versionSuffix)
	return strings.TrimRight(base, "/")
}

func normalizeBigQueryRESTBase(endpoint, universe string) string {
	base := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if base == "" {
		domain := strings.TrimSpace(universe)
		if domain == "" {
			domain = "googleapis.com"
		}
		return "https://bigquery." + strings.ToLower(domain) + "/bigquery/v2"
	}
	if u, err := url.Parse(base); err == nil && (u.Path == "" || u.Path == "/") {
		return base + "/bigquery/v2"
	}
	return base
}

func newValidatorBQClient(ctx context.Context, project string, clientOpts []option.ClientOption) (*bq.Client, func(), error) {
	if _, err := extractUniverseDomain(clientOpts); err != nil {
		return nil, nil, err
	}
	ua := clientinfo.Agent(clientinfo.ValidateToken, "")
	httpOpts := make([]option.ClientOption, 0, len(clientOpts)+1)
	httpOpts = append(httpOpts, option.WithUserAgent(ua))
	httpOpts = append(httpOpts, clientOpts...)
	hc, endpoint, cleanup, err := googlehttp.NewClient(ctx, []string{bigqueryapi.BigqueryScope}, httpOpts...)
	if err != nil {
		return nil, nil, fmt.Errorf("creating BigQuery HTTP client: %w", err)
	}
	opts := []option.ClientOption{option.WithHTTPClient(hc)}
	if endpoint != "" {
		opts = append(opts, option.WithEndpoint(endpoint))
	}
	for _, opt := range httpOpts {
		if rt := reflect.TypeOf(opt); rt != nil && rt.Name() == "withUniverseDomain" {
			opts = append(opts, opt)
		}
	}
	client, err := newBigQueryClient(ctx, project, opts...)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("creating BigQuery client: %w", err)
	}
	return client, func() {
		_ = client.Close()
		cleanup()
	}, nil
}

type probeHTTPError struct {
	code    int
	message string
}

func (e *probeHTTPError) Error() string {
	if e.message != "" {
		return e.message
	}
	return fmt.Sprintf("HTTP %d", e.code)
}

func doBoundedJSONRequest(ctx context.Context, hc *http.Client, method, reqURL string, reqBody any, dst any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		payload, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeResponseBytes))
		_ = resp.Body.Close()
	}()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeResponseBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxProbeResponseBytes {
		return fmt.Errorf("response body exceeded %d bytes", maxProbeResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := parseGoogleAPIErrorMessage(raw)
		if msg == "" {
			msg = resp.Status
		}
		return &probeHTTPError{code: resp.StatusCode, message: msg}
	}

	if dst != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("decoding API response: %w", err)
		}
	}
	return nil
}

func doIAMTestPermissions(
	ctx context.Context,
	hc *http.Client,
	method string,
	reqURL string,
	wantPerms []string,
) ([]string, error) {
	var body any
	if method == http.MethodPost {
		body = struct {
			Permissions []string `json:"permissions"`
		}{Permissions: wantPerms}
	}
	var parsed struct {
		Permissions []string `json:"permissions"`
	}
	if err := doBoundedJSONRequest(ctx, hc, method, reqURL, body, &parsed); err != nil {
		return nil, err
	}
	return parsed.Permissions, nil
}

func parseGoogleAPIErrorMessage(raw []byte) string {
	var env struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err == nil {
		if msg := strings.TrimSpace(env.Error.Message); msg != "" {
			return msg
		}
	}
	return ""
}

func missingPermissions(want, granted []string) []string {
	var missing []string
	for _, p := range want {
		if !slices.Contains(granted, p) {
			missing = append(missing, p)
		}
	}
	return missing
}

func newProbeHTTPClient(
	ctx context.Context,
	scopes []string,
	clientOpts []option.ClientOption,
	defaultHost string,
	versionSuffix string,
) (hc *http.Client, baseURL string, cleanup func(), err error) {
	universe, err := extractUniverseDomain(clientOpts)
	if err != nil {
		return nil, "", nil, err
	}
	ua := clientinfo.Agent(clientinfo.ValidateToken, "")
	httpOpts := make([]option.ClientOption, 0, len(clientOpts)+1)
	httpOpts = append(httpOpts, option.WithUserAgent(ua))
	httpOpts = append(httpOpts, clientOpts...)
	hc, endpoint, cleanup, err := googlehttp.NewClient(ctx, scopes, httpOpts...)
	if err != nil {
		return nil, "", nil, err
	}
	if defaultHost == "bigquery" {
		baseURL = normalizeBigQueryRESTBase(endpoint, universe)
	} else {
		baseURL = normalizeAPIBase(endpoint, defaultHost, versionSuffix, universe)
	}
	return hc, baseURL, cleanup, nil
}

func describeProbeError(err error) apiError {
	var pe *probeHTTPError
	if errors.As(err, &pe) {
		return apiError{code: pe.code, message: pe.Error()}
	}
	return describe(err)
}

func (v *validator) checkOffload(ctx context.Context) {
	if ctx.Err() != nil {
		v.interrupted = true
		return
	}
	bucket := v.cfg.OffloadBucket
	res := "gs://" + bucket
	add := func(status Status, detail, remediation string) {
		v.add(Check{
			Category:    CategoryOffload,
			Name:        "bucket permissions",
			Resource:    res,
			Status:      status,
			Detail:      detail,
			Remediation: remediation,
		})
	}
	hc, baseURL, cleanup, err := newProbeHTTPClient(ctx, []string{StorageScope}, v.cfg.StorageClientOptions, "storage", "/storage/v1")
	if err != nil {
		if isCtxInterrupted(ctx, err) {
			v.interrupted = true
			return
		}
		add(StatusFail, "could not create Cloud Storage HTTP client: "+err.Error(),
			"Verify Cloud Storage credentials, universe domain, and -storage-endpoint configuration.")
		return
	}
	defer cleanup()

	q := url.Values{}
	for _, perm := range defaultOffloadPermissions {
		q.Add("permissions", perm)
	}
	reqURL := fmt.Sprintf("%s/storage/v1/b/%s/iam/testPermissions?%s", baseURL, url.PathEscape(bucket), q.Encode())
	granted, err := doIAMTestPermissions(ctx, hc, http.MethodGet, reqURL, defaultOffloadPermissions)
	if err != nil {
		if isCtxInterrupted(ctx, err) {
			v.interrupted = true
			return
		}
		e := describeProbeError(err)
		switch e.code {
		case http.StatusNotFound:
			add(StatusFail, "bucket not found: "+e.message,
				fmt.Sprintf("Create GCS bucket %s before enabling offload, or pass the bucket name configured in offload.bucket.", res))
		case http.StatusUnauthorized:
			add(StatusFail, "credentials were rejected: "+e.message, unauthenticatedRemediation)
		case http.StatusForbidden:
			add(StatusFail, "permission denied testing bucket permissions: "+e.message,
				v.offloadRemediation(defaultOffloadPermissions))
		default:
			add(StatusFail, "could not check bucket permissions: "+e.message,
				fmt.Sprintf("Verify network egress to Cloud Storage and bucket %s.", res))
		}
		return
	}
	if missing := missingPermissions(defaultOffloadPermissions, granted); len(missing) > 0 {
		add(StatusFail, "missing "+strings.Join(missing, ", "), v.offloadRemediation(missing))
		return
	}
	add(StatusPass, strings.Join(defaultOffloadPermissions, " and ")+" granted", "")
}

func (v *validator) offloadRemediation(missing []string) string {
	return fmt.Sprintf("Grant the collector's identity %s on bucket gs://%s: grant roles/storage.objectCreator "+
		"and roles/storage.objectViewer on the bucket (as deploy/terraform does), or a custom role with %s and %s. "+
		"Permissions are probed for the identity running this command, so run it as the collector's identity.",
		strings.Join(missing, " and "), v.cfg.OffloadBucket, permStorageObjectsCreate, permStorageObjectsGet)
}

type iamPolicyResponse struct {
	Bindings []iamPolicyBinding `json:"bindings"`
}

type iamPolicyBinding struct {
	Role      string              `json:"role"`
	Members   []string            `json:"members"`
	Condition *iamPolicyCondition `json:"condition,omitempty"`
}

type iamPolicyCondition struct {
	Expression string `json:"expression"`
}

func hasKMSCryptoRole(policy *iamPolicyResponse, member string) (matchedRole string, conditionalOnly bool) {
	if policy == nil {
		return "", false
	}
	var (
		hasUncondEncrypter bool
		hasUncondDecrypter bool
		hasCondSingle      bool
		hasCondEncrypter   bool
		hasCondDecrypter   bool
	)
	for _, b := range policy.Bindings {
		if !slices.Contains(b.Members, member) {
			continue
		}
		isConditional := b.Condition != nil && strings.TrimSpace(b.Condition.Expression) != ""
		switch b.Role {
		case roleKMSEncrypterDecrypter, roleKMSCryptoOperator, roleOwner:
			if !isConditional {
				return b.Role, false
			}
			hasCondSingle = true
		case roleKMSEncrypter:
			if isConditional {
				hasCondEncrypter = true
			} else {
				hasUncondEncrypter = true
			}
		case roleKMSDecrypter:
			if isConditional {
				hasCondDecrypter = true
			} else {
				hasUncondDecrypter = true
			}
		}
	}
	if hasUncondEncrypter && hasUncondDecrypter {
		return roleKMSEncrypter + " and " + roleKMSDecrypter, false
	}
	if hasCondSingle || ((hasUncondEncrypter || hasCondEncrypter) && (hasUncondDecrypter || hasCondDecrypter)) {
		return "", true
	}
	return "", false
}

func (v *validator) fetchBigQueryServiceAccount(ctx context.Context) (string, error) {
	hc, baseURL, cleanup, err := newProbeHTTPClient(ctx, []string{bigqueryapi.BigqueryScope}, v.cfg.ClientOptions, "bigquery", "/bigquery/v2")
	if err != nil {
		return "", err
	}
	defer cleanup()

	reqURL := fmt.Sprintf("%s/projects/%s/serviceAccount", baseURL, url.PathEscape(v.cfg.Project))
	var resp struct {
		Email string `json:"email"`
	}
	if err := doBoundedJSONRequest(ctx, hc, http.MethodGet, reqURL, nil, &resp); err != nil {
		return "", err
	}
	email := strings.TrimSpace(resp.Email)
	if email == "" {
		return "", errors.New("BigQuery projects.getServiceAccount returned an empty email")
	}
	return email, nil
}

type cmekSACacheEntry struct {
	email string
	err   error
}

func (v *validator) checkCMEK(ctx context.Context) {
	if ctx.Err() != nil {
		v.interrupted = true
		return
	}
	addKey := func(key string, status Status, detail, remediation string) {
		v.add(Check{
			Category:    CategoryCMEK,
			Name:        "kms key permissions",
			Resource:    key,
			Status:      status,
			Detail:      detail,
			Remediation: remediation,
		})
	}

	var (
		bqServiceAccount string
		err              error
	)
	if v.cmekSACache != nil {
		if entry := v.cmekSACache[v.cfg.Project]; entry != nil {
			bqServiceAccount, err = entry.email, entry.err
		} else {
			bqServiceAccount, err = v.fetchBigQueryServiceAccount(ctx)
			if !isCtxInterrupted(ctx, err) {
				v.cmekSACache[v.cfg.Project] = &cmekSACacheEntry{email: bqServiceAccount, err: err}
			}
		}
	} else {
		bqServiceAccount, err = v.fetchBigQueryServiceAccount(ctx)
	}
	if err != nil {
		if isCtxInterrupted(ctx, err) {
			v.interrupted = true
			return
		}
		e := describeProbeError(err)
		for _, key := range v.cfg.KMSKeys {
			switch e.code {
			case http.StatusForbidden:
				addKey(key, StatusWarn,
					"cannot look up BigQuery encryption service agent (permission denied): "+e.message,
					fmt.Sprintf("bigquery.projects.getServiceAccount requires bigquery.jobs.create on project %s. "+
						"Verify that the BigQuery encryption service agent (bq-<PROJECT_NUMBER>@bigquery-encryption.iam.gserviceaccount.com) "+
						"holds %s on %s with: %s",
						v.cfg.Project, roleKMSEncrypterDecrypter, key, kmsGetPolicyCommand(key)))
			case http.StatusUnauthorized:
				addKey(key, StatusFail, "credentials were rejected: "+e.message, unauthenticatedRemediation)
			default:
				addKey(key, StatusFail, "could not look up BigQuery encryption service agent: "+e.message,
					fmt.Sprintf("Verify BigQuery API connectivity and credentials for project %s.", v.cfg.Project))
			}
		}
		return
	}

	if ctx.Err() != nil {
		v.interrupted = true
		return
	}
	hc, baseURL, cleanup, err := newProbeHTTPClient(ctx, []string{CloudKMSScope}, v.cfg.KMSClientOptions, "cloudkms", "/v1")
	if err != nil {
		if isCtxInterrupted(ctx, err) {
			v.interrupted = true
			return
		}
		for _, key := range v.cfg.KMSKeys {
			addKey(key, StatusFail, "could not create Cloud KMS HTTP client: "+err.Error(),
				"Verify Cloud KMS credentials, universe domain, and network configuration.")
		}
		return
	}
	defer cleanup()

	member := "serviceAccount:" + bqServiceAccount
	for _, key := range v.cfg.KMSKeys {
		if ctx.Err() != nil {
			v.interrupted = true
			return
		}
		escapedKey, err := escapeKMSKeyPath(key)
		if err != nil {
			addKey(key, StatusFail, err.Error(),
				"Pass a full Cloud KMS key resource name: projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{cryptoKey}.")
			continue
		}
		reqURL := fmt.Sprintf("%s/v1/%s:getIamPolicy?options.requestedPolicyVersion=3", baseURL, escapedKey)
		var policy iamPolicyResponse
		if err := doBoundedJSONRequest(ctx, hc, http.MethodGet, reqURL, nil, &policy); err != nil {
			if isCtxInterrupted(ctx, err) {
				v.interrupted = true
				return
			}
			e := describeProbeError(err)
			switch e.code {
			case http.StatusNotFound:
				addKey(key, StatusFail, "KMS key not found: "+e.message,
					fmt.Sprintf("Create Cloud KMS key %s or fix -kms-key / kms_key_name to reference an existing crypto key.", key))
			case http.StatusUnauthorized:
				addKey(key, StatusFail, "credentials were rejected: "+e.message, unauthenticatedRemediation)
			case http.StatusForbidden:
				addKey(key, StatusWarn,
					fmt.Sprintf("cannot read KMS IAM policy for %s (permission denied): %s", member, e.message),
					fmt.Sprintf("A least-privilege collector identity normally lacks cloudkms.cryptoKeys.getIamPolicy. "+
						"Verify with an auditor or deployer identity that %s holds %s: %s",
						member, roleKMSEncrypterDecrypter, kmsGetPolicyCommand(key)))
			default:
				addKey(key, StatusFail, "could not read KMS IAM policy: "+e.message,
					fmt.Sprintf("Verify network egress to Cloud KMS and key resource name %s.", key))
			}
			continue
		}
		matchedRole, conditionalOnly := hasKMSCryptoRole(&policy, member)
		switch {
		case matchedRole != "":
			addKey(key, StatusPass, fmt.Sprintf("%s holds %s", member, matchedRole), "")
		case conditionalOnly:
			addKey(key, StatusWarn,
				fmt.Sprintf("%s only holds a conditional KMS binding on %s", member, key),
				fmt.Sprintf("Confirm the IAM condition permits BigQuery encryption/decryption, or add an unconditional binding: %s",
					kmsAddBindingCommand(key, member)))
		default:
			addKey(key, StatusWarn,
				fmt.Sprintf("no direct key-level encrypt/decrypt binding found for %s on %s (inherited key-ring, project, or custom-role bindings are not inspected)", member, key),
				fmt.Sprintf("If %s does not inherit %s from the key ring, project, or a custom role, grant it directly on the key: %s",
					member, roleKMSEncrypterDecrypter, kmsAddBindingCommand(key, member)))
		}
	}
}

func kmsGetPolicyCommand(key string) string {
	parts := kmsKeyPartsPattern.FindStringSubmatch(key)
	if parts == nil {
		return fmt.Sprintf("gcloud kms keys get-iam-policy %s", key)
	}
	return fmt.Sprintf("gcloud kms keys get-iam-policy %s --keyring=%s --location=%s --project=%s",
		parts[4], parts[3], parts[2], parts[1])
}

func kmsAddBindingCommand(key, member string) string {
	parts := kmsKeyPartsPattern.FindStringSubmatch(key)
	if parts == nil {
		return fmt.Sprintf("gcloud kms keys add-iam-policy-binding %s --member=%s --role=%s",
			key, member, roleKMSEncrypterDecrypter)
	}
	return fmt.Sprintf("gcloud kms keys add-iam-policy-binding %s --keyring=%s --location=%s --project=%s --member=%s --role=%s",
		parts[4], parts[3], parts[2], parts[1], member, roleKMSEncrypterDecrypter)
}

func isTableAutoCreatePerm(p string) bool {
	return p == permTablesUpdate || p == permTablesCreateIndex
}

func isDatasetCreateAutoCreatePerm(p string) bool {
	return p == permTablesCreate || p == permRoutinesCreate || p == permRoutinesGet || p == permRoutinesUpdate
}

func autoCreateWantPerms(cfgPerms []string, datasetNotFound, quarantineOnly, dedupViewsOnly bool) []string {
	if len(cfgPerms) > 0 {
		if !quarantineOnly {
			return cfgPerms
		}
		var filtered []string
		for _, p := range cfgPerms {
			if p == permDatasetsCreate || p == permTablesCreate || p == permTablesUpdate {
				filtered = append(filtered, p)
			}
		}
		return filtered
	}
	// Generic -auto-create / -checks=auto-create: only require
	// bigquery.datasets.create when datasets.get specifically returned 404.
	var want []string
	if datasetNotFound {
		want = append(want, permDatasetsCreate)
	}
	if quarantineOnly {
		want = append(want, permTablesCreate, permTablesUpdate)
		return want
	}
	want = append(want,
		permJobsCreate,
		permTablesCreate,
		permTablesUpdate,
		permTablesCreateIndex,
	)
	if !dedupViewsOnly {
		want = append(want,
			permRoutinesCreate,
			permRoutinesGet,
			permRoutinesUpdate,
		)
	}
	return want
}

func hasAutoCreateWork(cfgPerms []string, quarantineOnly, dedupViewsOnly bool) bool {
	return len(autoCreateWantPerms(cfgPerms, true, quarantineOnly, dedupViewsOnly)) > 0
}

type autoCreateTableCandidate struct {
	spec      *tableSpec
	metaErr   error
	probeOnly bool
}

func classifyAutoCreateTable(t *tableSpec, md *bq.TableMetadata, err error) (autoCreateTableCandidate, bool) {
	if err == nil && md != nil {
		return autoCreateTableCandidate{spec: t}, true
	}
	if err == nil {
		return autoCreateTableCandidate{}, false
	}
	switch describe(err).code {
	case http.StatusNotFound:
		return autoCreateTableCandidate{}, false
	case http.StatusForbidden:
		return autoCreateTableCandidate{spec: t, probeOnly: true}, true
	default:
		return autoCreateTableCandidate{spec: t, metaErr: err}, true
	}
}

func tableAutoCreatePerms(t *tableSpec, tablePerms []string) []string {
	if t.signal != "" {
		return tablePerms
	}
	if slices.Contains(tablePerms, permTablesUpdate) {
		return []string{permTablesUpdate}
	}
	return nil
}

type autoCreateMetadataResolution struct {
	datasetNotFound bool
	datasetErr      error
	tableCandidates []autoCreateTableCandidate
	clientErr       error
}

func (v *validator) resolveDatasetAndTablesForAutoCreate(ctx context.Context) (res autoCreateMetadataResolution, cleanup func()) {
	cleanup = func() {}
	if v.datasetChecked {
		if !v.datasetNotFound {
			for _, t := range v.tables {
				if cand, ok := classifyAutoCreateTable(t, t.md, t.err); ok {
					res.tableCandidates = append(res.tableCandidates, cand)
				}
			}
			return res, cleanup
		}
		res.datasetNotFound = true
		return res, cleanup
	}
	if ctx.Err() != nil {
		v.interrupted = true
		return res, cleanup
	}
	client := v.client
	if client == nil {
		c, closeFn, err := newValidatorBQClient(ctx, v.cfg.Project, v.cfg.ClientOptions)
		if err != nil {
			if isCtxInterrupted(ctx, err) {
				v.interrupted = true
				return res, cleanup
			}
			res.clientErr = err
			return res, cleanup
		}
		client = c
		v.client = c
		cleanup = func() {
			v.client = nil
			closeFn()
		}
	}
	if ctx.Err() != nil {
		v.interrupted = true
		return res, cleanup
	}
	if _, err := client.Dataset(v.cfg.Dataset).Metadata(ctx); err != nil {
		if isCtxInterrupted(ctx, err) {
			v.interrupted = true
			return res, cleanup
		}
		v.datasetChecked = true
		code := describe(err).code
		if code == http.StatusNotFound {
			v.datasetNotFound = true
			res.datasetNotFound = true
			return res, cleanup
		}
		if code != http.StatusForbidden {
			res.datasetErr = err
		}
	} else {
		v.datasetChecked = true
		v.datasetExists = true
	}
	for _, t := range v.tables {
		if ctx.Err() != nil {
			v.interrupted = true
			return res, cleanup
		}
		md, err := client.Dataset(v.cfg.Dataset).Table(t.id).Metadata(ctx)
		if isCtxInterrupted(ctx, err) {
			v.interrupted = true
			return res, cleanup
		}
		if err == nil && md != nil {
			t.md = md
		} else if err != nil {
			t.err = err
		}
		if cand, ok := classifyAutoCreateTable(t, md, err); ok {
			res.tableCandidates = append(res.tableCandidates, cand)
		}
	}
	return res, cleanup
}

type crmProbeCacheEntry struct {
	ran          bool
	granted      []string
	err          error
	projectWant  []string
	emittedPerms map[string]bool
	emittedErr   bool
}

func (v *validator) checkAutoCreate(ctx context.Context) {
	if !hasAutoCreateWork(v.cfg.AutoCreatePermissions, v.quarantineOnly, v.dedupViewsOnly) {
		return
	}
	resolved, closeBQ := v.resolveDatasetAndTablesForAutoCreate(ctx)
	defer closeBQ()
	if resolved.clientErr != nil && !isCtxInterrupted(ctx, resolved.clientErr) {
		v.add(Check{
			Category:    CategoryAutoCreate,
			Name:        "auto-create metadata",
			Resource:    v.cfg.Project + "." + v.cfg.Dataset,
			Status:      StatusFail,
			Detail:      "could not create BigQuery client for auto-create checks: " + resolved.clientErr.Error(),
			Remediation: "Verify BigQuery credentials, universe domain, and -bigquery-endpoint configuration.",
		})
		return
	}
	if resolved.datasetErr != nil && !isCtxInterrupted(ctx, resolved.datasetErr) {
		e := describe(resolved.datasetErr)
		detail := "could not inspect dataset for auto-create permissions: " + e.message
		remediation := ""
		if e.code == http.StatusUnauthorized {
			detail = "credentials were rejected: " + e.message
			remediation = unauthenticatedRemediation
		}
		v.add(Check{
			Category:    CategoryAutoCreate,
			Name:        "dataset auto-create metadata",
			Resource:    v.cfg.Project + "." + v.cfg.Dataset,
			Status:      StatusFail,
			Detail:      detail,
			Remediation: remediation,
		})
	}
	datasetNotFound := resolved.datasetNotFound
	tableCandidates := resolved.tableCandidates

	wantPerms := autoCreateWantPerms(v.cfg.AutoCreatePermissions, datasetNotFound, v.quarantineOnly, v.dedupViewsOnly)

	var projectPerms, tablePerms, datasetCreatePerms []string
	for _, p := range wantPerms {
		switch {
		case isTableAutoCreatePerm(p):
			tablePerms = append(tablePerms, p)
		case isDatasetCreateAutoCreatePerm(p):
			datasetCreatePerms = append(datasetCreatePerms, p)
		default:
			projectPerms = append(projectPerms, p)
		}
	}

	emittedMetaErr := make([]bool, len(tableCandidates))
	emitTableMetaErr := func(idx int) bool {
		if emittedMetaErr[idx] {
			return false
		}
		cand := tableCandidates[idx]
		if cand.metaErr == nil || isCtxInterrupted(ctx, cand.metaErr) {
			return false
		}
		emittedMetaErr[idx] = true
		e := describe(cand.metaErr)
		detail := "could not inspect table for auto-create permissions: " + e.message
		remediation := ""
		if e.code == http.StatusUnauthorized {
			detail = "credentials were rejected: " + e.message
			remediation = unauthenticatedRemediation
		}
		v.add(Check{
			Category:    CategoryAutoCreate,
			Name:        "table auto-create permissions",
			Resource:    v.qualify(cand.spec.id),
			Status:      StatusFail,
			Detail:      detail,
			Remediation: remediation,
		})
		return true
	}
	emitPendingTableMetaErrors := func() {
		if len(tablePerms) == 0 {
			return
		}
		for idx, cand := range tableCandidates {
			if len(tableAutoCreatePerms(cand.spec, tablePerms)) == 0 {
				continue
			}
			emitTableMetaErr(idx)
		}
	}
	if v.interrupted {
		emitPendingTableMetaErrors()
		return
	}

	isPrimaryTable := func(t *tableSpec) bool {
		return v.quarantineOnly || t.signal != ""
	}
	hasConfirmedPrimaryTableCandidate := false
	for _, cand := range tableCandidates {
		if !isPrimaryTable(cand.spec) || len(tableAutoCreatePerms(cand.spec, tablePerms)) == 0 {
			continue
		}
		if cand.metaErr != nil || (!cand.probeOnly && v.client != nil) {
			hasConfirmedPrimaryTableCandidate = true
			break
		}
	}

	// Build the CRM projects.testIamPermissions request list. When sharing
	// per-project CRM results across routed targets, request the precomputed
	// project-wide union (including bigquery.datasets.create and signal/table
	// permissions) up front so later targets in the same project receive
	// complete project-level answers from the single CRM call.
	var targetCRMWant []string
	targetCRMWant = append(targetCRMWant, projectPerms...)
	targetCRMWant = append(targetCRMWant, datasetCreatePerms...)
	if !hasConfirmedPrimaryTableCandidate {
		targetCRMWant = append(targetCRMWant, tablePerms...)
	}

	var (
		crmGranted []string
		crmErr     error
		crmRan     bool
		cacheEntry *crmProbeCacheEntry
	)
	if len(targetCRMWant) > 0 {
		if v.autoCreateCRMCache != nil {
			cacheEntry = v.autoCreateCRMCache[v.cfg.Project]
			if cacheEntry == nil {
				cacheEntry = &crmProbeCacheEntry{emittedPerms: map[string]bool{}}
				v.autoCreateCRMCache[v.cfg.Project] = cacheEntry
			}
			if cacheEntry.emittedPerms == nil {
				cacheEntry.emittedPerms = map[string]bool{}
			}
			if cacheEntry.ran {
				crmRan = true
				crmGranted = cacheEntry.granted
				crmErr = cacheEntry.err
			}
		}
		if !crmRan {
			if ctx.Err() != nil {
				v.interrupted = true
				emitPendingTableMetaErrors()
				return
			}
			crmRan = true
			reqPerms := targetCRMWant
			if cacheEntry != nil && len(cacheEntry.projectWant) > 0 {
				reqPerms = cacheEntry.projectWant
			}
			hc, baseURL, cleanup, err := newProbeHTTPClient(ctx, []string{CloudPlatformReadOnlyScope}, v.cfg.ResourceManagerClientOptions, "cloudresourcemanager", "/v1")
			if err != nil {
				if isCtxInterrupted(ctx, err) {
					v.interrupted = true
					emitPendingTableMetaErrors()
					return
				}
				crmErr = err
			} else {
				defer cleanup()
				reqURL := fmt.Sprintf("%s/v1/projects/%s:testIamPermissions", baseURL, url.PathEscape(v.cfg.Project))
				crmGranted, crmErr = doIAMTestPermissions(ctx, hc, http.MethodPost, reqURL, reqPerms)
				if isCtxInterrupted(ctx, crmErr) {
					v.interrupted = true
					emitPendingTableMetaErrors()
					return
				}
			}
			if cacheEntry != nil {
				cacheEntry.ran = true
				cacheEntry.granted = crmGranted
				cacheEntry.err = crmErr
			}
		}
	}

	// 1. Project-scoped required permissions (bigquery.datasets.create, bigquery.jobs.create).
	toEmitProjectPerms := projectPerms
	if len(toEmitProjectPerms) > 0 && cacheEntry != nil {
		if crmErr != nil {
			if cacheEntry.emittedErr {
				toEmitProjectPerms = nil
			} else {
				cacheEntry.emittedErr = true
				for _, p := range toEmitProjectPerms {
					cacheEntry.emittedPerms[p] = true
				}
			}
		} else {
			var pending []string
			for _, p := range toEmitProjectPerms {
				if !cacheEntry.emittedPerms[p] {
					cacheEntry.emittedPerms[p] = true
					pending = append(pending, p)
				}
			}
			toEmitProjectPerms = pending
		}
	}
	if len(toEmitProjectPerms) > 0 {
		addProj := func(status Status, detail, remediation string) {
			v.add(Check{
				Category:    CategoryAutoCreate,
				Name:        "project auto-create permissions",
				Resource:    v.cfg.Project,
				Status:      status,
				Detail:      detail,
				Remediation: remediation,
			})
		}
		if crmErr != nil {
			e := describeProbeError(crmErr)
			switch e.code {
			case http.StatusNotFound:
				addProj(StatusFail, "project not found: "+e.message,
					fmt.Sprintf("Verify -project %s exists and Cloud Resource Manager API is enabled.", v.cfg.Project))
			case http.StatusUnauthorized:
				addProj(StatusFail, "credentials were rejected: "+e.message, unauthenticatedRemediation)
			case http.StatusForbidden:
				addProj(StatusFail, "permission denied testing project permissions: "+e.message,
					fmt.Sprintf("Ensure Cloud Resource Manager API is enabled and the identity running this command can access project %s.", v.cfg.Project))
			default:
				addProj(StatusFail, "could not check project auto-create permissions: "+e.message,
					fmt.Sprintf("Verify network egress, universe domain, and credentials for Cloud Resource Manager on project %s.", v.cfg.Project))
			}
		} else if missing := missingPermissions(toEmitProjectPerms, crmGranted); len(missing) > 0 {
			addProj(StatusFail, "missing "+strings.Join(missing, ", "), v.projectAutoCreateRemediation(missing))
		} else {
			addProj(StatusPass, strings.Join(toEmitProjectPerms, ", ")+" granted", "")
		}
	}

	// 3. Dataset-scoped creation permissions (bigquery.tables.create, bigquery.routines.*).
	// Deferred once CRM completes so a completed CRM result (such as a 503) is
	// still emitted if a subsequent table IAM probe is interrupted, while
	// preserving project -> table -> dataset check ordering on normal exits.
	if len(datasetCreatePerms) > 0 {
		defer v.reportDatasetScopedAutoCreate("dataset auto-create permissions", datasetCreatePerms, crmRan, crmGranted, crmErr,
			"via projects.testIamPermissions")
	}

	// 2. Table-scoped permissions (bigquery.tables.update, bigquery.tables.createIndex).
	if len(tablePerms) > 0 {
		emittedPrimaryTableCheck := false
		remainingPrimaryCandidates := 0
		for _, cand := range tableCandidates {
			if len(tableAutoCreatePerms(cand.spec, tablePerms)) == 0 {
				continue
			}
			if isPrimaryTable(cand.spec) {
				remainingPrimaryCandidates++
			}
		}
		ctxPhrase := "before a signal table exists"
		if v.quarantineOnly {
			ctxPhrase = "before a table exists"
		}
		// Deferred after dataset-scoped creation permissions so LIFO runs
		// table before dataset (preserving project -> table -> dataset order)
		// while still surfacing completed CRM results when a non-primary table
		// IAM probe (such as quarantine) is interrupted.
		defer func() {
			if !emittedPrimaryTableCheck && remainingPrimaryCandidates == 0 {
				v.reportDatasetScopedAutoCreate("table auto-create permissions", tablePerms, crmRan, crmGranted, crmErr,
					ctxPhrase)
			}
		}()
		for idx, cand := range tableCandidates {
			perms := tableAutoCreatePerms(cand.spec, tablePerms)
			if len(perms) == 0 {
				continue
			}
			primary := isPrimaryTable(cand.spec)
			res := v.qualify(cand.spec.id)
			addTbl := func(status Status, detail, remediation string) {
				if primary {
					emittedPrimaryTableCheck = true
				}
				v.add(Check{
					Category:    CategoryAutoCreate,
					Name:        "table auto-create permissions",
					Resource:    res,
					Status:      status,
					Detail:      detail,
					Remediation: remediation,
				})
			}
			if cand.metaErr != nil {
				if emitTableMetaErr(idx) && primary {
					emittedPrimaryTableCheck = true
				}
				if primary {
					remainingPrimaryCandidates--
				}
				continue
			}
			if v.client == nil {
				if primary {
					remainingPrimaryCandidates--
				}
				continue
			}
			if ctx.Err() != nil {
				v.interrupted = true
				emitPendingTableMetaErrors()
				return
			}
			granted, err := v.client.Dataset(v.cfg.Dataset).Table(cand.spec.id).IAM().TestPermissions(ctx, perms)
			if err != nil {
				if isCtxInterrupted(ctx, err) {
					v.interrupted = true
					emitPendingTableMetaErrors()
					return
				}
				e := describe(err)
				if e.code == http.StatusNotFound {
					if primary {
						remainingPrimaryCandidates--
					}
					continue
				}
				switch e.code {
				case http.StatusUnauthorized:
					addTbl(StatusFail, "credentials were rejected: "+e.message, unauthenticatedRemediation)
				case http.StatusForbidden:
					addTbl(StatusFail, "permission denied testing table permissions: "+e.message, v.datasetAutoCreateRemediation(perms))
				default:
					addTbl(StatusFail, "could not check table auto-create permissions: "+e.message, "")
				}
			} else if missing := missingPermissions(perms, granted); len(missing) > 0 {
				addTbl(StatusFail, "missing "+strings.Join(missing, ", "), v.datasetAutoCreateRemediation(missing))
			} else {
				addTbl(StatusPass, strings.Join(perms, ", ")+" granted", "")
			}
			if primary {
				remainingPrimaryCandidates--
			}
		}
	}
}

func (v *validator) reportDatasetScopedAutoCreate(
	name string,
	perms []string,
	crmRan bool,
	crmGranted []string,
	crmErr error,
	contextPhrase string,
) {
	res := v.cfg.Project + "." + v.cfg.Dataset
	add := func(status Status, detail, remediation string) {
		v.add(Check{
			Category:    CategoryAutoCreate,
			Name:        name,
			Resource:    res,
			Status:      status,
			Detail:      detail,
			Remediation: remediation,
		})
	}
	if crmErr != nil {
		e := describeProbeError(crmErr)
		switch e.code {
		case http.StatusForbidden:
			add(StatusWarn,
				fmt.Sprintf("cannot check project-level %s (Cloud Resource Manager permission denied: %s)", strings.Join(perms, ", "), e.message),
				v.datasetAutoCreateUnverifiableRemediation(perms))
		case http.StatusUnauthorized:
			add(StatusFail, "credentials were rejected: "+e.message, unauthenticatedRemediation)
		case http.StatusNotFound:
			add(StatusFail, "project not found: "+e.message,
				fmt.Sprintf("Verify -project %s exists and Cloud Resource Manager API is enabled.", v.cfg.Project))
		default:
			add(StatusFail, fmt.Sprintf("could not check %s: %s", name, e.message),
				fmt.Sprintf("Verify network egress, universe domain, and credentials for Cloud Resource Manager on project %s.", v.cfg.Project))
		}
		return
	}
	if crmRan {
		missing := missingPermissions(perms, crmGranted)
		if len(missing) == 0 {
			add(StatusPass, strings.Join(perms, ", ")+" granted at project level", "")
			return
		}
		add(StatusWarn,
			fmt.Sprintf("cannot verify dataset-level %s %s (not granted at project level)", strings.Join(missing, ", "), contextPhrase),
			v.datasetAutoCreateUnverifiableRemediation(missing))
		return
	}
	add(StatusWarn,
		fmt.Sprintf("cannot verify dataset-level %s %s", strings.Join(perms, ", "), contextPhrase),
		v.datasetAutoCreateUnverifiableRemediation(perms))
}

func (v *validator) projectAutoCreateRemediation(missing []string) string {
	return fmt.Sprintf("Grant the collector's identity %s on project %s (for example roles/bigquery.jobUser "+
		"or deploy/terraform's otelCollectorJobs custom role for bigquery.jobs.create, and roles/bigquery.user or "+
		"roles/bigquery.admin for bigquery.datasets.create). Permissions are probed for the identity running "+
		"this command, so run it as the collector's identity.",
		strings.Join(missing, " and "), v.cfg.Project)
}

func (v *validator) datasetAutoCreateRemediation(missing []string) string {
	return fmt.Sprintf("Grant the collector's identity %s on dataset %s.%s (for example deploy/terraform's "+
		"otelCollectorProvisioner custom role or roles/bigquery.dataOwner on the dataset). Permissions are probed "+
		"for the identity running this command, so run it as the collector's identity.",
		strings.Join(missing, " and "), v.cfg.Project, v.cfg.Dataset)
}

func (v *validator) datasetAutoCreateUnverifiableRemediation(perms []string) string {
	return fmt.Sprintf("BigQuery does not expose a dataset-level testIamPermissions API, so dataset-scoped "+
		"bindings (such as deploy/terraform's otelCollectorProvisioner role on %s.%s) cannot be verified via "+
		"projects.testIamPermissions. Verify the collector's dataset IAM bindings for %s with: "+
		"bq show --format=prettyjson %s:%s",
		v.cfg.Project, v.cfg.Dataset, strings.Join(perms, ", "), v.cfg.Project, v.cfg.Dataset)
}
