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
	"reflect"
	"regexp"
	"slices"
	"strings"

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

	permKMSEncrypt = "cloudkms.cryptoKeyVersions.useToEncrypt"
	permKMSDecrypt = "cloudkms.cryptoKeyVersions.useToDecrypt"

	permDatasetsCreate = "bigquery.datasets.create"
	permTablesCreate   = "bigquery.tables.create"
	permRoutinesCreate = "bigquery.routines.create"

	maxProbeResponseBytes = 64 << 10
)

var (
	defaultOffloadPermissions    = []string{permStorageObjectsCreate, permStorageObjectsGet}
	defaultCMEKPermissions       = []string{permKMSEncrypt, permKMSDecrypt}
	defaultAutoCreatePermissions = []string{permDatasetsCreate, permTablesCreate, permRoutinesCreate}

	gcsBucketPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$`)
	kmsKeyPartsPattern   = regexp.MustCompile(`^projects/([^/\s]+)/locations/([^/\s]+)/keyRings/([^/\s]+)/cryptoKeys/([^/\s]+)$`)
	iamPermissionPattern = regexp.MustCompile(`^[a-z0-9]+\.[a-zA-Z0-9]+\.[a-zA-Z0-9]+$`)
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

func extractUniverseDomain(opts []option.ClientOption) string {
	var universe string
	for _, opt := range opts {
		if rt := reflect.TypeOf(opt); rt != nil && rt.Name() == "withUniverseDomain" && rt.Kind() == reflect.String {
			universe = reflect.ValueOf(opt).String()
		}
	}
	return strings.TrimSpace(universe)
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

func doIAMTestPermissions(
	ctx context.Context,
	hc *http.Client,
	method string,
	reqURL string,
	wantPerms []string,
) (granted []string, err error) {
	var bodyReader io.Reader
	if method == http.MethodPost {
		payload, mErr := json.Marshal(struct {
			Permissions []string `json:"permissions"`
		}{Permissions: wantPerms})
		if mErr != nil {
			return nil, mErr
		}
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeResponseBytes))
		_ = resp.Body.Close()
	}()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxProbeResponseBytes {
		return nil, fmt.Errorf("response body exceeded %d bytes", maxProbeResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := parseGoogleAPIErrorMessage(raw)
		if msg == "" {
			msg = resp.Status
		}
		return nil, &probeHTTPError{code: resp.StatusCode, message: msg}
	}

	var parsed struct {
		Permissions []string `json:"permissions"`
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("decoding IAM response: %w", err)
		}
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
	ua := clientinfo.Agent(clientinfo.ValidateToken, "")
	httpOpts := make([]option.ClientOption, 0, len(clientOpts)+1)
	httpOpts = append(httpOpts, option.WithUserAgent(ua))
	httpOpts = append(httpOpts, clientOpts...)
	hc, endpoint, cleanup, err := googlehttp.NewClient(ctx, scopes, httpOpts...)
	if err != nil {
		return nil, "", nil, err
	}
	baseURL = normalizeAPIBase(endpoint, defaultHost, versionSuffix, extractUniverseDomain(httpOpts))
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
		add(StatusFail, "could not create Cloud Storage HTTP client: "+err.Error(),
			"Verify Cloud Storage credentials and -storage-endpoint configuration.")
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
	return fmt.Sprintf("Grant the collector's identity %s on bucket gs://%s (for example roles/storage.objectUser, "+
		"or a custom role with %s and %s; roles/storage.objectCreator covers writes only). Permissions are probed "+
		"for the identity running this command, so run it as the collector's identity.",
		strings.Join(missing, " and "), v.cfg.OffloadBucket, permStorageObjectsCreate, permStorageObjectsGet)
}

func (v *validator) checkCMEK(ctx context.Context) {
	hc, baseURL, cleanup, err := newProbeHTTPClient(ctx, []string{CloudKMSScope}, v.cfg.KMSClientOptions, "cloudkms", "/v1")
	if err != nil {
		for _, key := range v.cfg.KMSKeys {
			v.add(Check{
				Category:    CategoryCMEK,
				Name:        "kms key permissions",
				Resource:    key,
				Status:      StatusFail,
				Detail:      "could not create Cloud KMS HTTP client: " + err.Error(),
				Remediation: "Verify Cloud KMS credentials and network configuration.",
			})
		}
		return
	}
	defer cleanup()

	for _, key := range v.cfg.KMSKeys {
		add := func(status Status, detail, remediation string) {
			v.add(Check{
				Category:    CategoryCMEK,
				Name:        "kms key permissions",
				Resource:    key,
				Status:      status,
				Detail:      detail,
				Remediation: remediation,
			})
		}
		escapedKey, err := escapeKMSKeyPath(key)
		if err != nil {
			add(StatusFail, err.Error(), "Pass a full Cloud KMS key resource name: projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{cryptoKey}.")
			continue
		}
		reqURL := fmt.Sprintf("%s/v1/%s:testIamPermissions", baseURL, escapedKey)
		granted, err := doIAMTestPermissions(ctx, hc, http.MethodPost, reqURL, defaultCMEKPermissions)
		if err != nil {
			e := describeProbeError(err)
			switch e.code {
			case http.StatusNotFound:
				add(StatusFail, "KMS key not found: "+e.message,
					fmt.Sprintf("Create Cloud KMS key %s or fix -kms-key / kms_key_name to reference an existing crypto key.", key))
			case http.StatusUnauthorized:
				add(StatusFail, "credentials were rejected: "+e.message, unauthenticatedRemediation)
			case http.StatusForbidden:
				add(StatusFail, "permission denied testing KMS key permissions: "+e.message,
					cmekRemediation(key, defaultCMEKPermissions))
			default:
				add(StatusFail, "could not check KMS key permissions: "+e.message,
					fmt.Sprintf("Verify network egress to Cloud KMS and key resource name %s.", key))
			}
			continue
		}
		if missing := missingPermissions(defaultCMEKPermissions, granted); len(missing) > 0 {
			add(StatusFail, "missing "+strings.Join(missing, ", "), cmekRemediation(key, missing))
			continue
		}
		add(StatusPass, strings.Join(defaultCMEKPermissions, " and ")+" granted", "")
	}
}

func cmekRemediation(key string, missing []string) string {
	return fmt.Sprintf("Grant roles/cloudkms.cryptoKeyEncrypterDecrypter (%s) on KMS key %s. "+
		"For BigQuery CMEK tables and datasets, grant this role to the BigQuery encryption service agent "+
		"(bq-<PROJECT_NUMBER>@bigquery-encryption.iam.gserviceaccount.com); for GCS CMEK offload objects, "+
		"grant it to the Cloud Storage service agent. This probe checks the identity running bq-otel-validate, "+
		"so run it as the target identity or verify the service agent binding.",
		strings.Join(missing, " and "), key)
}

func (v *validator) checkAutoCreate(ctx context.Context) {
	wantPerms := v.cfg.AutoCreatePermissions
	if len(wantPerms) == 0 {
		wantPerms = defaultAutoCreatePermissions
	}
	add := func(status Status, detail, remediation string) {
		v.add(Check{
			Category:    CategoryAutoCreate,
			Name:        "auto-create permissions",
			Resource:    v.cfg.Project,
			Status:      status,
			Detail:      detail,
			Remediation: remediation,
		})
	}
	hc, baseURL, cleanup, err := newProbeHTTPClient(ctx, []string{CloudPlatformReadOnlyScope}, v.cfg.ResourceManagerClientOptions, "cloudresourcemanager", "/v1")
	if err != nil {
		add(StatusFail, "could not create Cloud Resource Manager HTTP client: "+err.Error(),
			"Verify Google Cloud credentials and network configuration.")
		return
	}
	defer cleanup()

	reqURL := fmt.Sprintf("%s/v1/projects/%s:testIamPermissions", baseURL, url.PathEscape(v.cfg.Project))
	granted, err := doIAMTestPermissions(ctx, hc, http.MethodPost, reqURL, wantPerms)
	if err != nil {
		e := describeProbeError(err)
		switch e.code {
		case http.StatusNotFound:
			add(StatusFail, "project not found: "+e.message,
				fmt.Sprintf("Verify -project %s exists and Cloud Resource Manager API is enabled.", v.cfg.Project))
		case http.StatusUnauthorized:
			add(StatusFail, "credentials were rejected: "+e.message, unauthenticatedRemediation)
		case http.StatusForbidden:
			add(StatusFail, "permission denied testing project permissions: "+e.message,
				fmt.Sprintf("Ensure Cloud Resource Manager API is enabled and the identity running this command can access project %s.", v.cfg.Project))
		default:
			add(StatusFail, "could not check auto-create permissions: "+e.message,
				fmt.Sprintf("Verify network egress to Cloud Resource Manager for project %s.", v.cfg.Project))
		}
		return
	}
	if missing := missingPermissions(wantPerms, granted); len(missing) > 0 {
		add(StatusFail, "missing "+strings.Join(missing, ", "), v.autoCreateRemediation(missing))
		return
	}
	add(StatusPass, strings.Join(wantPerms, ", ")+" granted", "")
}

func (v *validator) autoCreateRemediation(missing []string) string {
	return fmt.Sprintf("Grant the collector's identity %s on project %s (for example roles/bigquery.dataOwner "+
		"on dataset %s.%s for tables and routines, roles/bigquery.user or roles/bigquery.admin on the project "+
		"for dataset creation, or a custom role with the required create permissions). Permissions are probed "+
		"for the identity running this command, so run it as the collector's identity.",
		strings.Join(missing, " and "), v.cfg.Project, v.cfg.Project, v.cfg.Dataset)
}
