// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package bigqueryexporter

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdhttp "net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth/credentials"
	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"cloud.google.com/go/bigquery/storage/managedwriter/adapt"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func requireSpikeLiveBQConfig(t *testing.T) (project, location string) {
	t.Helper()
	project = os.Getenv("BQ_PROJECT")
	if project == "" {
		if os.Getenv("REQUIRE_LIVE_BQ") == "1" {
			t.Fatal("REQUIRE_LIVE_BQ=1 is set but BQ_PROJECT is empty")
		}
		t.Skip("BQ_PROJECT is unset; skipping live BigQuery v1 spike test")
	}
	location = os.Getenv("BQ_LOCATION")
	if location == "" {
		location = "US"
	}
	return project, location
}

func newSpikeClients(
	ctx context.Context, t *testing.T, project string, scopes []string,
) (*bq.Client, *bigqueryapi.Service, *stdhttp.Client) {
	t.Helper()
	httpClient, _, closeHTTP, err := googlehttp.NewClient(ctx, scopes)
	if err != nil {
		t.Fatalf("create HTTP client: %v", err)
	}
	admin, err := bq.NewClient(ctx, project, option.WithHTTPClient(httpClient))
	if err != nil {
		closeHTTP()
		t.Fatalf("create BigQuery client: %v", err)
	}
	rawSvc, err := bigqueryapi.NewService(ctx, option.WithHTTPClient(httpClient))
	if err != nil {
		_ = admin.Close()
		closeHTTP()
		t.Fatalf("create BigQuery v2 service: %v", err)
	}
	t.Cleanup(func() {
		if err := admin.Close(); err != nil {
			t.Errorf("close BigQuery client: %v", err)
		}
		closeHTTP()
	})
	return admin, rawSvc, httpClient
}

func newSpikeManagedWriterClient(ctx context.Context, t *testing.T, project string) *managedwriter.Client {
	t.Helper()
	creds, closeAuth, err := googlehttp.Credentials(credentials.DetectOptions{
		Scopes:           []string{bigqueryapi.BigqueryInsertdataScope},
		UseSelfSignedJWT: true,
	}, nil)
	if err != nil {
		t.Fatalf("googlehttp.Credentials: %v", err)
	}
	t.Cleanup(closeAuth)
	mwClient, err := managedwriter.NewClient(
		ctx, project,
		option.WithAuthCredentials(creds),
		option.WithScopes(bigqueryapi.BigqueryInsertdataScope),
	)
	if err != nil {
		t.Fatalf("managedwriter.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = mwClient.Close() })
	return mwClient
}

func randomHexSuffix(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func createEphemeralGCSBucket(
	ctx context.Context, t *testing.T, httpClient *stdhttp.Client, project, location string,
) (string, error) {
	t.Helper()
	bucket := fmt.Sprintf("bq-otel-v1-spike-%d-%s", time.Now().UnixMilli(), randomHexSuffix(4))
	body, err := json.Marshal(map[string]any{
		"name":     bucket,
		"location": location,
		"iamConfiguration": map[string]any{
			"uniformBucketLevelAccess": map[string]any{"enabled": true},
		},
	})
	if err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("https://storage.googleapis.com/storage/v1/b?project=%s", url.QueryEscape(project))
	req, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != stdhttp.StatusOK && resp.StatusCode != stdhttp.StatusCreated {
		return "", fmt.Errorf("create GCS bucket %q returned HTTP %d: %s", bucket, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		deleteEndpoint := fmt.Sprintf("https://storage.googleapis.com/storage/v1/b/%s", url.PathEscape(bucket))
		dreq, derr := stdhttp.NewRequestWithContext(cleanCtx, stdhttp.MethodDelete, deleteEndpoint, nil)
		if derr != nil {
			t.Errorf("build delete bucket request for %q: %v", bucket, derr)
			return
		}
		dresp, derr := httpClient.Do(dreq)
		if derr != nil {
			t.Errorf("delete ephemeral GCS bucket %q: %v", bucket, derr)
			return
		}
		defer func() { _ = dresp.Body.Close() }()
		if dresp.StatusCode != stdhttp.StatusNoContent && dresp.StatusCode != stdhttp.StatusOK && dresp.StatusCode != stdhttp.StatusNotFound {
			msg, _ := io.ReadAll(dresp.Body)
			t.Errorf("delete ephemeral GCS bucket %q returned HTTP %d: %s", bucket, dresp.StatusCode, strings.TrimSpace(string(msg)))
		}
	})
	return bucket, nil
}

type gcsUploadedObject struct {
	URI         string
	Generation  string
	MD5Hash     string
	Size        string
	ContentType string
	Updated     string
}

func uploadSpikeGCSObject(
	ctx context.Context, t *testing.T, httpClient *stdhttp.Client, bucket, object, contentType string, data []byte,
) (gcsUploadedObject, error) {
	t.Helper()
	endpoint := fmt.Sprintf(
		"https://storage.googleapis.com/upload/storage/v1/b/%s/o?uploadType=media&name=%s",
		url.PathEscape(bucket), url.QueryEscape(object),
	)
	req, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return gcsUploadedObject{}, err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := httpClient.Do(req)
	if err != nil {
		return gcsUploadedObject{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != stdhttp.StatusOK && resp.StatusCode != stdhttp.StatusCreated {
		return gcsUploadedObject{}, fmt.Errorf("upload gs://%s/%s returned HTTP %d: %s", bucket, object, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var obj struct {
		Generation  string `json:"generation"`
		MD5Hash     string `json:"md5Hash"`
		Size        string `json:"size"`
		ContentType string `json:"contentType"`
		Updated     string `json:"updated"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return gcsUploadedObject{}, fmt.Errorf("decode GCS upload response: %w", err)
	}
	uri := "gs://" + bucket + "/" + object
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		deleteGCSObject(cleanCtx, t, httpClient, uri)
	})
	return gcsUploadedObject{
		URI:         uri,
		Generation:  obj.Generation,
		MD5Hash:     obj.MD5Hash,
		Size:        obj.Size,
		ContentType: obj.ContentType,
		Updated:     obj.Updated,
	}, nil
}

type bqCloudResourceConn struct {
	Name             string
	ServiceAccountID string
}

func discoverOrCreateCloudResourceConnection(
	ctx context.Context, t *testing.T, httpClient *stdhttp.Client, project, location string,
) (bqCloudResourceConn, error) {
	t.Helper()
	locLower := strings.ToLower(location)
	listURL := fmt.Sprintf(
		"https://bigqueryconnection.googleapis.com/v1/projects/%s/locations/%s/connections",
		url.PathEscape(project), url.PathEscape(locLower),
	)
	req, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodGet, listURL, nil)
	if err != nil {
		return bqCloudResourceConn{}, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return bqCloudResourceConn{}, err
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode == stdhttp.StatusOK {
		var listResp struct {
			Connections []struct {
				Name          string `json:"name"`
				CloudResource *struct {
					ServiceAccountID string `json:"serviceAccountId"`
				} `json:"cloudResource"`
			} `json:"connections"`
		}
		if err := json.Unmarshal(raw, &listResp); err == nil {
			for _, c := range listResp.Connections {
				if c.CloudResource != nil && c.CloudResource.ServiceAccountID != "" {
					return bqCloudResourceConn{
						Name:             c.Name,
						ServiceAccountID: c.CloudResource.ServiceAccountID,
					}, nil
				}
			}
		}
	}

	connID := fmt.Sprintf("v1_spike_conn_%d_%s", time.Now().UnixMilli(), randomHexSuffix(3))
	createURL := fmt.Sprintf("%s?connectionId=%s", listURL, url.QueryEscape(connID))
	payload := []byte(`{"cloudResource":{}}`)
	creq, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodPost, createURL, bytes.NewReader(payload))
	if err != nil {
		return bqCloudResourceConn{}, err
	}
	creq.Header.Set("Content-Type", "application/json")
	cresp, err := httpClient.Do(creq)
	if err != nil {
		return bqCloudResourceConn{}, err
	}
	craw, _ := io.ReadAll(cresp.Body)
	_ = cresp.Body.Close()
	if cresp.StatusCode != stdhttp.StatusOK && cresp.StatusCode != stdhttp.StatusCreated {
		return bqCloudResourceConn{}, fmt.Errorf("create connection HTTP %d: %s", cresp.StatusCode, strings.TrimSpace(string(craw)))
	}
	var created struct {
		Name          string `json:"name"`
		CloudResource *struct {
			ServiceAccountID string `json:"serviceAccountId"`
		} `json:"cloudResource"`
	}
	if err := json.Unmarshal(craw, &created); err != nil {
		return bqCloudResourceConn{}, err
	}
	if created.CloudResource == nil || created.CloudResource.ServiceAccountID == "" {
		return bqCloudResourceConn{}, fmt.Errorf("created connection %q missing cloudResource.serviceAccountId", created.Name)
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		delURL := fmt.Sprintf("https://bigqueryconnection.googleapis.com/v1/%s", created.Name)
		dreq, derr := stdhttp.NewRequestWithContext(cleanCtx, stdhttp.MethodDelete, delURL, nil)
		if derr != nil {
			t.Errorf("build delete connection request: %v", derr)
			return
		}
		dresp, derr := httpClient.Do(dreq)
		if derr != nil {
			t.Errorf("delete ephemeral connection %q: %v", created.Name, derr)
			return
		}
		defer func() { _ = dresp.Body.Close() }()
		if dresp.StatusCode != stdhttp.StatusOK && dresp.StatusCode != stdhttp.StatusNoContent && dresp.StatusCode != stdhttp.StatusNotFound {
			msg, _ := io.ReadAll(dresp.Body)
			t.Errorf("delete ephemeral connection %q returned HTTP %d: %s", created.Name, dresp.StatusCode, strings.TrimSpace(string(msg)))
		}
	})
	return bqCloudResourceConn{
		Name:             created.Name,
		ServiceAccountID: created.CloudResource.ServiceAccountID,
	}, nil
}

func grantBucketObjectViewer(
	ctx context.Context, httpClient *stdhttp.Client, bucket, serviceAccountEmail string,
) error {
	iamURL := fmt.Sprintf("https://storage.googleapis.com/storage/v1/b/%s/iam", url.PathEscape(bucket))
	req, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodGet, iamURL, nil)
	if err != nil {
		return err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != stdhttp.StatusOK {
		return fmt.Errorf("get bucket IAM HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var policy map[string]any
	if err := json.Unmarshal(raw, &policy); err != nil {
		return err
	}
	member := "serviceAccount:" + serviceAccountEmail
	bindings, _ := policy["bindings"].([]any)
	bindings = append(bindings, map[string]any{
		"role":    "roles/storage.objectViewer",
		"members": []string{member},
	})
	policy["bindings"] = bindings
	updated, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	putReq, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodPut, iamURL, bytes.NewReader(updated))
	if err != nil {
		return err
	}
	putReq.Header.Set("Content-Type", "application/json")
	putResp, err := httpClient.Do(putReq)
	if err != nil {
		return err
	}
	putRaw, _ := io.ReadAll(putResp.Body)
	_ = putResp.Body.Close()
	if putResp.StatusCode != stdhttp.StatusOK {
		return fmt.Errorf("set bucket IAM HTTP %d: %s", putResp.StatusCode, strings.TrimSpace(string(putRaw)))
	}
	return nil
}

// TestLiveObjectRefDetailsCompatibility probes NV-01 and NV-09 against live BigQuery
// and GCS: OBJ.MAKE_REF, OBJ.FETCH_METADATA, OBJ.GET_ACCESS_URL, md5_hash encoding,
// and whether pre-populated details / sibling details.otel survive OBJ.FETCH_METADATA.
func TestLiveObjectRefDetailsCompatibility(t *testing.T) {
	project, location := requireSpikeLiveBQConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)

	admin, _, httpClient := newSpikeClients(ctx, t, project, []string{bigqueryapi.CloudPlatformScope})
	dataset := testsupport.UniqueEphemeralDatasetID("otel_v1_spike_objref")
	if err := testsupport.CreateOwnedEphemeralDataset(ctx, admin, dataset, location, t.Cleanup, func(err error) {
		t.Errorf("%v", err)
	}); err != nil {
		t.Fatalf("create dataset %s.%s: %v", project, dataset, err)
	}

	callerBucket := os.Getenv("BQ_OFFLOAD_TEST_BUCKET")
	if callerBucket == "" {
		callerBucket = os.Getenv("BQ_OFFLOAD_BUCKET")
	}
	bucket := callerBucket
	ownedBucket := false
	if bucket == "" {
		createdBucket, err := createEphemeralGCSBucket(ctx, t, httpClient, project, location)
		if err != nil {
			if os.Getenv("REQUIRE_LIVE_GCS") == "1" {
				t.Fatalf("create ephemeral GCS bucket (BQ_OFFLOAD_TEST_BUCKET unset): %v", err)
			}
			t.Skipf("create ephemeral GCS bucket failed and BQ_OFFLOAD_TEST_BUCKET is unset: %v", err)
		}
		bucket = createdBucket
		ownedBucket = true
	}

	objectKey := fmt.Sprintf("v1-spike-%d-%s/sample.txt", time.Now().UnixMilli(), randomHexSuffix(3))
	uploaded, err := uploadSpikeGCSObject(ctx, t, httpClient, bucket, objectKey, "text/plain", []byte("hello objectref v1 spike\n"))
	if err != nil {
		t.Fatalf("upload GCS object: %v", err)
	}
	t.Logf("uploaded GCS object: uri=%s generation=%s md5Hash=%s size=%s updated=%s",
		uploaded.URI, uploaded.Generation, uploaded.MD5Hash, uploaded.Size, uploaded.Updated)

	requireObjectRef := os.Getenv("REQUIRE_LIVE_BQ") == "1" || os.Getenv("REQUIRE_LIVE_GCS") == "1"

	conn, err := discoverOrCreateCloudResourceConnection(ctx, t, httpClient, project, location)
	if err != nil {
		if requireObjectRef {
			t.Fatalf("BigQuery Cloud Resource connection unavailable/blocked: %v", err)
		}
		t.Skipf("skipping OBJ.FETCH_METADATA probe; BigQuery Cloud Resource connection unavailable/blocked: %v", err)
	}
	t.Logf("using Cloud Resource connection: name=%s serviceAccountId=%s", conn.Name, conn.ServiceAccountID)

	if ownedBucket {
		if err := grantBucketObjectViewer(ctx, httpClient, bucket, conn.ServiceAccountID); err != nil {
			if requireObjectRef {
				t.Fatalf("cannot grant storage.objectViewer on ephemeral bucket: %v", err)
			}
			t.Skipf("skipping OBJ.FETCH_METADATA probe; cannot grant storage.objectViewer on ephemeral bucket: %v", err)
		}
	}

	// Ensure BigQuery object table/functions recognize the connection format.
	// Connection resource format: projects/<project>/locations/<loc>/connections/<id>
	tblDDL := fmt.Sprintf(
		"CREATE TABLE `%s.%s.objref_probe` (row_id STRING NOT NULL, ref STRUCT<uri STRING, version STRING, authorizer STRING, details JSON>)",
		project, dataset,
	)
	if _, _, err := runSpikeQuery(ctx, admin, tblDDL); err != nil {
		t.Fatalf("create objref_probe table: %v", err)
	}

	insertSQL := fmt.Sprintf(`
INSERT INTO `+"`%s.%s.objref_probe`"+` (row_id, ref) VALUES
  ('case_a_make_ref', OBJ.MAKE_REF(@uri, @auth)),
  ('case_b_empty_details_pinned', STRUCT(@uri AS uri, @gen AS version, @auth AS authorizer, JSON '{}' AS details)),
  ('case_c_gcs_metadata_null_gen', STRUCT(@uri AS uri, CAST(NULL AS STRING) AS version, @auth AS authorizer, JSON '{"gcs_metadata":{"content_type":"text/plain"}}' AS details)),
  ('case_d_gcs_metadata_plus_otel_pinned', STRUCT(@uri AS uri, @gen AS version, @auth AS authorizer, JSON '{"gcs_metadata":{"content_type":"text/plain"},"otel":{"attribute_path":"body","part_index":0,"storage_mode":"gcs"}}' AS details)),
  ('case_e_otel_only_pinned', STRUCT(@uri AS uri, @gen AS version, @auth AS authorizer, JSON '{"otel":{"attribute_path":"body","part_index":0}}' AS details))
`, project, dataset)
	qIns := admin.Query(insertSQL)
	qIns.Parameters = []bq.QueryParameter{
		{Name: "uri", Value: uploaded.URI},
		{Name: "auth", Value: conn.Name},
		{Name: "gen", Value: uploaded.Generation},
	}
	insJob, err := qIns.Run(ctx)
	if err != nil {
		t.Fatalf("start insert objref_probe: %v", err)
	}
	insStatus, err := insJob.Wait(ctx)
	if err != nil {
		t.Fatalf("wait insert objref_probe: %v", err)
	}
	if err := insStatus.Err(); err != nil {
		t.Fatalf("insert objref_probe failed: %v", err)
	}

	cases := []string{
		"case_a_make_ref",
		"case_b_empty_details_pinned",
		"case_c_gcs_metadata_null_gen",
		"case_d_gcs_metadata_plus_otel_pinned",
		"case_e_otel_only_pinned",
	}

	// Retry OBJ.FETCH_METADATA briefly in case bucket IAM propagation takes a few seconds.
	// Note: BigQuery returns GCS permission errors inside the row's details.errors field
	// rather than failing the SQL query itself, so inspect the returned JSON payload.
	var iamPropagated bool
	var lastProbeErr error
	probeSQL := fmt.Sprintf(
		"SELECT TO_JSON_STRING(OBJ.FETCH_METADATA(ref)) AS fetched_ref FROM `%s.%s.objref_probe` WHERE row_id = 'case_a_make_ref'",
		project, dataset,
	)
	const maxIAMAttempts = 8
	for attempt := range maxIAMAttempts {
		pq := admin.Query(probeSQL)
		pq.DisableQueryCache = true
		pJob, perr := pq.Run(ctx)
		if perr == nil {
			var pit *bq.RowIterator
			pit, perr = pJob.Read(ctx)
			if perr == nil {
				var prow struct {
					FetchedRef string `bigquery:"fetched_ref"`
				}
				perr = pit.Next(&prow)
				if perr == nil {
					var fetched struct {
						Details map[string]any `json:"details"`
					}
					if uerr := json.Unmarshal([]byte(prow.FetchedRef), &fetched); uerr != nil {
						perr = fmt.Errorf("unmarshal OBJ.FETCH_METADATA probe response: %w", uerr)
					} else {
						errsVal, hasErrs := fetched.Details["errors"]
						gcsMeta, hasGCSMeta := fetched.Details["gcs_metadata"].(map[string]any)
						if !hasErrs && hasGCSMeta && len(gcsMeta) > 0 {
							iamPropagated = true
							break
						}
						perr = fmt.Errorf("OBJ.FETCH_METADATA incomplete metadata (errors=%v, details=%s)", errsVal, prow.FetchedRef)
					}
				}
			}
		}
		lastProbeErr = perr
		if attempt < maxIAMAttempts-1 {
			backoff := time.Duration(attempt+1) * 2 * time.Second
			if backoff > 10*time.Second {
				backoff = 10 * time.Second
			}
			t.Logf("IAM readiness attempt %d/%d waiting %s: %v", attempt+1, maxIAMAttempts, backoff, perr)
			backoffTimer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				backoffTimer.Stop()
				t.Fatalf("context canceled waiting for OBJ.FETCH_METADATA IAM propagation: %v (last probe: %v)", ctx.Err(), lastProbeErr)
			case <-backoffTimer.C:
			}
		}
	}
	if !iamPropagated {
		if !ownedBucket && !requireObjectRef {
			t.Skipf("skipping OBJ.FETCH_METADATA assertions; connection %s lacks read access on caller bucket %s: %v", conn.Name, bucket, lastProbeErr)
		}
		t.Fatalf("OBJ.FETCH_METADATA IAM readiness failed for connection %s on bucket %s after %d attempts: %v", conn.Name, bucket, maxIAMAttempts, lastProbeErr)
	}

	for _, c := range cases {
		fetchSQL := fmt.Sprintf(`
SELECT
  row_id,
  TO_JSON_STRING(ref) AS raw_ref,
  TO_JSON_STRING(OBJ.FETCH_METADATA(ref)) AS fetched_ref,
  STRING(OBJ.GET_ACCESS_URL(ref, 'r').access_urls.read_url) AS read_url
FROM `+"`%s.%s.objref_probe`"+`
WHERE row_id = @row_id
`, project, dataset)
		q := admin.Query(fetchSQL)
		q.Parameters = []bq.QueryParameter{{Name: "row_id", Value: c}}
		job, err := q.Run(ctx)
		if err != nil {
			t.Fatalf("[%s] query start error: %v", c, err)
		}
		it, err := job.Read(ctx)
		if err != nil {
			t.Fatalf("[%s] OBJ.FETCH_METADATA / OBJ.GET_ACCESS_URL error: %v", c, err)
		}
		var row struct {
			RowID      string        `bigquery:"row_id"`
			RawRef     string        `bigquery:"raw_ref"`
			FetchedRef string        `bigquery:"fetched_ref"`
			ReadURL    bq.NullString `bigquery:"read_url"`
		}
		if err := it.Next(&row); err != nil {
			t.Fatalf("[%s] read row error: %v", c, err)
		}
		t.Logf("[%s] raw_ref=%s", c, row.RawRef)
		t.Logf("[%s] fetched_ref=%s", c, row.FetchedRef)
		t.Logf("[%s] read_url_present=%v", c, row.ReadURL.Valid && row.ReadURL.StringVal != "")

		var fetchedObj struct {
			Version string         `json:"version"`
			Details map[string]any `json:"details"`
		}
		if err := json.Unmarshal([]byte(row.FetchedRef), &fetchedObj); err != nil {
			t.Fatalf("[%s] unmarshal fetched_ref: %v", c, err)
		}
		switch c {
		case "case_d_gcs_metadata_plus_otel_pinned", "case_e_otel_only_pinned":
			_, hasOtel := fetchedObj.Details["otel"]
			_, hasErrs := fetchedObj.Details["errors"]
			t.Logf("[%s] details.otel preserved=%v details.errors_present=%v", c, hasOtel, hasErrs)
			if hasOtel || !hasErrs {
				t.Fatalf("[%s] expected BigQuery OBJ.FETCH_METADATA to reject details.otel with details.errors, got: %s", c, row.FetchedRef)
			}
		default:
			gcsMeta, ok := fetchedObj.Details["gcs_metadata"].(map[string]any)
			if !ok {
				t.Fatalf("[%s] expected gcs_metadata in OBJ.FETCH_METADATA output, got: %s", c, row.FetchedRef)
			}
			wantMD5Bytes, decErr := base64.StdEncoding.DecodeString(uploaded.MD5Hash)
			if decErr != nil {
				t.Fatalf("decode uploaded md5Hash %q: %v", uploaded.MD5Hash, decErr)
			}
			wantMD5Hex := hex.EncodeToString(wantMD5Bytes)
			if gotMD5, _ := gcsMeta["md5_hash"].(string); gotMD5 != wantMD5Hex {
				t.Fatalf("[%s] OBJ.FETCH_METADATA md5_hash = %q, want lowercase hex %q (base64 %q)", c, gotMD5, wantMD5Hex, uploaded.MD5Hash)
			}
			if !row.ReadURL.Valid || row.ReadURL.StringVal == "" {
				t.Fatalf("[%s] expected non-empty OBJ.GET_ACCESS_URL read_url", c)
			}
			uReq, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodGet, row.ReadURL.StringVal, nil)
			if err != nil {
				t.Fatalf("[%s] build read_url GET: %v", c, err)
			}
			tr := &stdhttp.Transport{}
			defer tr.CloseIdleConnections()
			plainClient := &stdhttp.Client{Transport: tr}
			uResp, err := plainClient.Do(uReq)
			if err != nil {
				t.Fatalf("[%s] GET read_url: %v", c, err)
			}
			body, _ := io.ReadAll(uResp.Body)
			_ = uResp.Body.Close()
			t.Logf("[%s] GET read_url HTTP=%d body=%q", c, uResp.StatusCode, string(body))
			if uResp.StatusCode != stdhttp.StatusOK || string(body) != "hello objectref v1 spike\n" {
				t.Fatalf("[%s] unexpected read_url response: HTTP=%d body=%q", c, uResp.StatusCode, string(body))
			}
		}
	}
}

// TestLiveDedupViewPartitionPruningAndSlotCost probes NV-02 against live BigQuery:
// compares dry-run TotalBytesProcessed and executed TotalSlotMs between
// QUALIFY insert_id IS NULL OR ROW_NUMBER() ... = 1 and two-branch UNION ALL.
func TestLiveDedupViewPartitionPruningAndSlotCost(t *testing.T) {
	project, location := requireSpikeLiveBQConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)

	admin, rawSvc, _ := newSpikeClients(ctx, t, project, []string{bigqueryapi.BigqueryScope})
	dataset := testsupport.UniqueEphemeralDatasetID("otel_v1_spike_dedup")
	if err := testsupport.CreateOwnedEphemeralDataset(ctx, admin, dataset, location, t.Cleanup, func(err error) {
		t.Errorf("%v", err)
	}); err != nil {
		t.Fatalf("create dataset %s.%s: %v", project, dataset, err)
	}

	const tableName = "otel_logs_v1_spike"
	md := &bq.TableMetadata{
		TimePartitioning: &bq.TimePartitioning{
			Type:  bq.DayPartitioningType,
			Field: "timestamp",
		},
		RequirePartitionFilter: true,
		Clustering: &bq.Clustering{
			Fields: []string{"service_name", "trace_id", "severity_number"},
		},
		Schema: bq.Schema{
			{Name: "timestamp", Type: bq.TimestampFieldType, Required: true},
			{Name: "time_unix_nano", Type: bq.IntegerFieldType, Required: true},
			{Name: "receive_time", Type: bq.TimestampFieldType, Required: true},
			{Name: "receive_time_unix_nano", Type: bq.IntegerFieldType, Required: true},
			{Name: "service_name", Type: bq.StringFieldType, Required: true},
			{Name: "trace_id", Type: bq.StringFieldType},
			{Name: "span_id", Type: bq.StringFieldType},
			{Name: "severity_number", Type: bq.IntegerFieldType, Required: true},
			{Name: "log_name", Type: bq.StringFieldType, Required: true},
			{Name: "insert_id", Type: bq.StringFieldType}, // NULLABLE per v1 ADR-07
			{Name: "body", Type: bq.JSONFieldType},
		},
	}
	if err := admin.Dataset(dataset).Table(tableName).Create(ctx, md); err != nil {
		t.Fatalf("create %s: %v", tableName, err)
	}

	nowUTC := time.Now().UTC().Truncate(24 * time.Hour)
	day0 := nowUTC.Add(-48 * time.Hour)
	day1 := nowUTC.Add(-24 * time.Hour)
	day2 := nowUTC

	// Populate 3 daily partitions with duplicate non-null insert_id rows and distinct NULL insert_id rows.
	// Use substantial body strings (~10 KB per row via REPEAT) so BigQuery reports distinct partition sizes cleanly.
	insertSQL := fmt.Sprintf(`
INSERT INTO `+"`%s.%s.%s`"+` (
  timestamp, time_unix_nano, receive_time, receive_time_unix_nano,
  service_name, trace_id, span_id, severity_number, log_name, insert_id, body
)
SELECT
  TIMESTAMP_ADD(day_ts, INTERVAL MOD(seq, 10) MINUTE) AS timestamp,
  UNIX_MICROS(TIMESTAMP_ADD(day_ts, INTERVAL MOD(seq, 10) MINUTE)) * 1000 AS time_unix_nano,
  TIMESTAMP_ADD(day_ts, INTERVAL copy_num SECOND) AS receive_time,
  UNIX_MICROS(TIMESTAMP_ADD(day_ts, INTERVAL copy_num SECOND)) * 1000 AS receive_time_unix_nano,
  'edge-proxy' AS service_name,
  CAST(NULL AS STRING) AS trace_id,
  CAST(NULL AS STRING) AS span_id,
  9 AS severity_number,
  'access' AS log_name,
  IF(MOD(seq, 2) = 0, CONCAT('id1:', CAST(day_idx AS STRING), '-', CAST(seq AS STRING)), CAST(NULL AS STRING)) AS insert_id,
  PARSE_JSON(CONCAT('{"msg":"', REPEAT('x', 2048), '","seq":', CAST(seq AS STRING), ',"copy":', CAST(copy_num AS STRING), '}')) AS body
FROM UNNEST([
  STRUCT(0 AS day_idx, @day0 AS day_ts),
  STRUCT(1 AS day_idx, @day1 AS day_ts),
  STRUCT(2 AS day_idx, @day2 AS day_ts)
]),
UNNEST(GENERATE_ARRAY(1, 20)) AS seq,
UNNEST([1, 2]) AS copy_num
`, project, dataset, tableName)
	qIns := admin.Query(insertSQL)
	qIns.Parameters = []bq.QueryParameter{
		{Name: "day0", Value: day0},
		{Name: "day1", Value: day1},
		{Name: "day2", Value: day2},
	}
	job, err := qIns.Run(ctx)
	if err != nil {
		t.Fatalf("run insert across 3 partitions: %v", err)
	}
	st, err := job.Wait(ctx)
	if err != nil {
		t.Fatalf("wait insert: %v", err)
	}
	if err := st.Err(); err != nil {
		t.Fatalf("insert failed: %v", err)
	}

	qualifyOrView := fmt.Sprintf("`%s.%s.v_dedup_qualify_or`", project, dataset)
	unionAllView := fmt.Sprintf("`%s.%s.v_dedup_union_all`", project, dataset)
	baseTable := fmt.Sprintf("`%s.%s.%s`", project, dataset, tableName)

	qualifyOrDDL := fmt.Sprintf(`
CREATE OR REPLACE VIEW %s AS
SELECT *
FROM %s
QUALIFY insert_id IS NULL OR ROW_NUMBER() OVER (
  PARTITION BY
    timestamp,
    time_unix_nano,
    service_name,
    trace_id,
    span_id,
    severity_number,
    log_name,
    insert_id
  ORDER BY
    receive_time_unix_nano DESC
) = 1
`, qualifyOrView, baseTable)
	if _, _, err := runSpikeQuery(ctx, admin, qualifyOrDDL); err != nil {
		t.Fatalf("create %s: %v", qualifyOrView, err)
	}

	unionAllDDL := fmt.Sprintf(`
CREATE OR REPLACE VIEW %s AS
SELECT *
FROM %s
WHERE insert_id IS NULL
UNION ALL
SELECT *
FROM %s
WHERE insert_id IS NOT NULL
QUALIFY ROW_NUMBER() OVER (
  PARTITION BY
    timestamp,
    time_unix_nano,
    service_name,
    trace_id,
    span_id,
    severity_number,
    log_name,
    insert_id
  ORDER BY
    receive_time_unix_nano DESC
) = 1
`, unionAllView, baseTable, baseTable)
	if _, _, err := runSpikeQuery(ctx, admin, unionAllDDL); err != nil {
		t.Fatalf("create %s: %v", unionAllView, err)
	}

	type queryStats struct {
		dryRunBytes int64
		execBytes   int64
		slotMs      int64
		partitions  int64
		rowCount    int64
	}
	measure := func(label, target string, startTS, endTS time.Time) queryStats {
		sql := fmt.Sprintf(`
SELECT
  COUNT(*) AS cnt,
  COUNTIF(insert_id IS NULL) AS null_cnt,
  COUNTIF(insert_id IS NOT NULL) AS non_null_cnt
FROM %s
WHERE timestamp >= @start_ts AND timestamp < @end_ts
`, target)
		params := []bq.QueryParameter{
			{Name: "start_ts", Value: startTS},
			{Name: "end_ts", Value: endTS},
		}
		qd := admin.Query(sql)
		qd.DryRun = true
		qd.Parameters = params
		dJob, err := qd.Run(ctx)
		if err != nil {
			t.Fatalf("%s dry-run: %v", label, err)
		}
		dStats := dJob.LastStatus().Statistics

		qe := admin.Query(sql)
		qe.DisableQueryCache = true
		qe.Parameters = params
		eJob, err := qe.Run(ctx)
		if err != nil {
			t.Fatalf("%s exec: %v", label, err)
		}
		it, err := eJob.Read(ctx)
		if err != nil {
			t.Fatalf("%s read: %v", label, err)
		}
		var res struct {
			Cnt        int64 `bigquery:"cnt"`
			NullCnt    int64 `bigquery:"null_cnt"`
			NonNullCnt int64 `bigquery:"non_null_cnt"`
		}
		if err := it.Next(&res); err != nil {
			t.Fatalf("%s next: %v", label, err)
		}
		eStats := eJob.LastStatus().Statistics
		var slotMs, parts int64
		if qDetails, ok := eStats.Details.(*bq.QueryStatistics); ok {
			slotMs = qDetails.SlotMillis
		}
		rawJob, gerr := rawSvc.Jobs.Get(project, eJob.ID()).Location(eJob.Location()).Context(ctx).Do()
		if gerr != nil {
			t.Fatalf("%s Jobs.Get(%s): %v", label, eJob.ID(), gerr)
		}
		if rawJob.Statistics == nil || rawJob.Statistics.Query == nil {
			t.Fatalf("%s Jobs.Get(%s) missing query statistics", label, eJob.ID())
		}
		parts = rawJob.Statistics.Query.TotalPartitionsProcessed
		if slotMs == 0 {
			slotMs = rawJob.Statistics.Query.TotalSlotMs
		}
		t.Logf("[%s] dryRunBytes=%d execBytes=%d slotMs=%d partitionsProcessed=%d totalRows=%d (null=%d nonNull=%d)",
			label, dStats.TotalBytesProcessed, eStats.TotalBytesProcessed, slotMs, parts, res.Cnt, res.NullCnt, res.NonNullCnt)
		return queryStats{
			dryRunBytes: dStats.TotalBytesProcessed,
			execBytes:   eStats.TotalBytesProcessed,
			slotMs:      slotMs,
			partitions:  parts,
			rowCount:    res.Cnt,
		}
	}

	raw1d := measure("raw_1day", baseTable, day1, day2)
	raw3d := measure("raw_3day", baseTable, day0, day2.Add(24*time.Hour))
	q1d := measure("qualify_or_1day", qualifyOrView, day1, day2)
	q3d := measure("qualify_or_3day", qualifyOrView, day0, day2.Add(24*time.Hour))
	u1d := measure("union_all_1day", unionAllView, day1, day2)
	u3d := measure("union_all_3day", unionAllView, day0, day2.Add(24*time.Hour))

	if raw1d.partitions != 1 || raw3d.partitions != 3 {
		t.Fatalf("unexpected raw partitions processed: 1-day=%d (want 1), 3-day=%d (want 3)", raw1d.partitions, raw3d.partitions)
	}
	if q1d.partitions != 1 || q3d.partitions != 3 {
		t.Fatalf("QUALIFY OR unexpected partitions processed: 1-day=%d (want 1), 3-day=%d (want 3)", q1d.partitions, q3d.partitions)
	}
	if u1d.partitions != 1 || u3d.partitions != 3 {
		t.Fatalf("UNION ALL unexpected partitions processed: 1-day=%d (want 1), 3-day=%d (want 3)", u1d.partitions, u3d.partitions)
	}
	if raw1d.dryRunBytes >= raw3d.dryRunBytes || raw1d.execBytes >= raw3d.execBytes {
		t.Fatalf("expected raw 1-day bytes (dry=%d exec=%d) < 3-day bytes (dry=%d exec=%d)",
			raw1d.dryRunBytes, raw1d.execBytes, raw3d.dryRunBytes, raw3d.execBytes)
	}
	if q1d.dryRunBytes >= q3d.dryRunBytes || q1d.execBytes >= q3d.execBytes {
		t.Fatalf("QUALIFY OR lost partition pruning: 1-day bytes (dry=%d exec=%d) >= 3-day bytes (dry=%d exec=%d)",
			q1d.dryRunBytes, q1d.execBytes, q3d.dryRunBytes, q3d.execBytes)
	}
	if u1d.dryRunBytes >= u3d.dryRunBytes || u1d.execBytes >= u3d.execBytes {
		t.Fatalf("UNION ALL lost partition pruning: 1-day bytes (dry=%d exec=%d) >= 3-day bytes (dry=%d exec=%d)",
			u1d.dryRunBytes, u1d.execBytes, u3d.dryRunBytes, u3d.execBytes)
	}
	// Each day has 10 odd seq * 2 copies = 20 NULL insert_id rows + 10 even seq * 1 deduped copy = 10 non-null rows = 30 rows.
	if q1d.rowCount != 30 || u1d.rowCount != 30 || q1d.rowCount != u1d.rowCount {
		t.Fatalf("unexpected 1-day deduped row counts: qualify_or=%d union_all=%d (want 30)", q1d.rowCount, u1d.rowCount)
	}
	if q3d.rowCount != 90 || u3d.rowCount != 90 || q3d.rowCount != u3d.rowCount {
		t.Fatalf("unexpected 3-day deduped row counts: qualify_or=%d union_all=%d (want 90)", q3d.rowCount, u3d.rowCount)
	}
}

// TestLiveJSONInt64AndToJSONString probes NV-04 and NV-05 against live BigQuery:
// Storage Write API ingestion of +-9223372036854775807 (string and JSON number),
// LAX_INT64 round-trip precision, and TO_JSON_STRING normalization behavior.
func TestLiveJSONInt64AndToJSONString(t *testing.T) {
	project, location := requireSpikeLiveBQConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	admin, _, _ := newSpikeClients(ctx, t, project, []string{bigqueryapi.BigqueryScope})
	dataset := testsupport.UniqueEphemeralDatasetID("otel_v1_spike_json")
	if err := testsupport.CreateOwnedEphemeralDataset(ctx, admin, dataset, location, t.Cleanup, func(err error) {
		t.Errorf("%v", err)
	}); err != nil {
		t.Fatalf("create dataset %s.%s: %v", project, dataset, err)
	}

	const tableName = "json_probe"
	if err := admin.Dataset(dataset).Table(tableName).Create(ctx, &bq.TableMetadata{
		Schema: bq.Schema{
			{Name: "row_id", Type: bq.StringFieldType, Required: true},
			{Name: "attrs", Type: bq.JSONFieldType},
		},
	}); err != nil {
		t.Fatalf("create %s: %v", tableName, err)
	}

	ts := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "row_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "attrs", Type: storagepb.TableFieldSchema_JSON, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}
	md, err := adapt.StorageSchemaToProto2Descriptor(ts, "root")
	if err != nil {
		t.Fatalf("StorageSchemaToProto2Descriptor: %v", err)
	}
	msgDesc := md.(protoreflect.MessageDescriptor)
	normDesc, err := adapt.NormalizeDescriptor(msgDesc)
	if err != nil {
		t.Fatalf("NormalizeDescriptor: %v", err)
	}

	mwClient := newSpikeManagedWriterClient(ctx, t, project)

	ms, err := mwClient.NewManagedStream(
		ctx,
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithDestinationTable(managedwriter.TableParentFromParts(project, dataset, tableName)),
		managedwriter.WithSchemaDescriptor(normDesc),
	)
	if err != nil {
		t.Fatalf("NewManagedStream: %v", err)
	}
	t.Cleanup(func() { _ = ms.Close() })

	marshalRow := func(rowID, attrsJSON string) []byte {
		msg := dynamicpb.NewMessage(msgDesc)
		msg.Set(msgDesc.Fields().ByName("row_id"), protoreflect.ValueOfString(rowID))
		msg.Set(msgDesc.Fields().ByName("attrs"), protoreflect.ValueOfString(attrsJSON))
		b, merr := proto.Marshal(msg)
		if merr != nil {
			t.Fatalf("marshal row %s: %v", rowID, merr)
		}
		return b
	}

	rows := [][]byte{
		marshalRow("write_api_strings", `{"z":1,"a":"<tag>&val","i64_max":"9223372036854775807","i64_min":"-9223372036854775808","p53":"9007199254740993"}`),
		marshalRow("write_api_numbers", `{"i64_max":9223372036854775807,"i64_min":-9223372036854775808,"p53":9007199254740993,"u64_max":18446744073709551615}`),
	}
	res, err := ms.AppendRows(ctx, rows)
	if err != nil {
		t.Fatalf("AppendRows: %v", err)
	}
	if _, err := res.GetResult(ctx); err != nil {
		t.Fatalf("AppendRows GetResult: %v", err)
	}

	sql := fmt.Sprintf(`
SELECT
  row_id,
  LAX_INT64(attrs.i64_max) AS lax_max,
  LAX_INT64(attrs.i64_min) AS lax_min,
  LAX_INT64(attrs.p53) AS lax_p53,
  LAX_INT64(attrs.u64_max) AS lax_u64,
  JSON_TYPE(attrs.i64_max) AS type_max,
  JSON_TYPE(attrs.u64_max) AS type_u64,
  TO_JSON_STRING(attrs) AS to_json_str
FROM `+"`%s.%s.%s`"+`
ORDER BY row_id
`, project, dataset, tableName)
	q := admin.Query(sql)
	it, err := q.Read(ctx)
	if err != nil {
		t.Fatalf("read json_probe: %v", err)
	}
	seenRows := make(map[string]int, 2)
	for {
		var r struct {
			RowID     string        `bigquery:"row_id"`
			LaxMax    bq.NullInt64  `bigquery:"lax_max"`
			LaxMin    bq.NullInt64  `bigquery:"lax_min"`
			LaxP53    bq.NullInt64  `bigquery:"lax_p53"`
			LaxU64    bq.NullInt64  `bigquery:"lax_u64"`
			TypeMax   bq.NullString `bigquery:"type_max"`
			TypeU64   bq.NullString `bigquery:"type_u64"`
			ToJSONStr string        `bigquery:"to_json_str"`
		}
		err := it.Next(&r)
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			t.Fatalf("iterate json_probe: %v", err)
		}
		seenRows[r.RowID]++
		t.Logf("[%s] lax_max=%v(%d) lax_min=%v(%d) lax_p53=%v(%d) lax_u64=%v(%d) type_max=%s type_u64=%v to_json_str=%s",
			r.RowID, r.LaxMax.Valid, r.LaxMax.Int64, r.LaxMin.Valid, r.LaxMin.Int64,
			r.LaxP53.Valid, r.LaxP53.Int64, r.LaxU64.Valid, r.LaxU64.Int64,
			r.TypeMax.StringVal, r.TypeU64.StringVal, r.ToJSONStr)
		if !r.LaxMax.Valid || r.LaxMax.Int64 != 9223372036854775807 {
			t.Fatalf("[%s] LAX_INT64(i64_max) = %v (%d), want 9223372036854775807", r.RowID, r.LaxMax.Valid, r.LaxMax.Int64)
		}
		if !r.LaxMin.Valid || r.LaxMin.Int64 != -9223372036854775808 {
			t.Fatalf("[%s] LAX_INT64(i64_min) = %v (%d), want -9223372036854775808", r.RowID, r.LaxMin.Valid, r.LaxMin.Int64)
		}
		if !r.LaxP53.Valid || r.LaxP53.Int64 != 9007199254740993 {
			t.Fatalf("[%s] LAX_INT64(p53) = %v (%d), want 9007199254740993", r.RowID, r.LaxP53.Valid, r.LaxP53.Int64)
		}
		switch r.RowID {
		case "write_api_strings":
			const wantStringsJSON = `{"a":"<tag>&val","i64_max":"9223372036854775807","i64_min":"-9223372036854775808","p53":"9007199254740993","z":1}`
			if r.ToJSONStr != wantStringsJSON {
				t.Fatalf("[%s] TO_JSON_STRING(attrs) = %q, want %q", r.RowID, r.ToJSONStr, wantStringsJSON)
			}
			if !r.TypeMax.Valid || r.TypeMax.StringVal != "string" {
				t.Fatalf("[%s] JSON_TYPE(i64_max) = %v (%q), want \"string\"", r.RowID, r.TypeMax.Valid, r.TypeMax.StringVal)
			}
			if r.LaxU64.Valid {
				t.Fatalf("[%s] LAX_INT64(u64_max) = %d, want NULL", r.RowID, r.LaxU64.Int64)
			}
		case "write_api_numbers":
			const wantNumbersJSON = `{"i64_max":9223372036854775807,"i64_min":-9223372036854775808,"p53":9007199254740993,"u64_max":18446744073709551615}`
			if r.ToJSONStr != wantNumbersJSON {
				t.Fatalf("[%s] TO_JSON_STRING(attrs) = %q, want %q", r.RowID, r.ToJSONStr, wantNumbersJSON)
			}
			if !r.TypeMax.Valid || r.TypeMax.StringVal != "number" {
				t.Fatalf("[%s] JSON_TYPE(i64_max) = %v (%q), want \"number\"", r.RowID, r.TypeMax.Valid, r.TypeMax.StringVal)
			}
			if !r.TypeU64.Valid || r.TypeU64.StringVal != "number" {
				t.Fatalf("[%s] JSON_TYPE(u64_max) = %v (%q), want \"number\"", r.RowID, r.TypeU64.Valid, r.TypeU64.StringVal)
			}
			if !strings.Contains(r.ToJSONStr, "18446744073709551615") {
				t.Fatalf("[%s] TO_JSON_STRING missing u64_max 18446744073709551615: %q", r.RowID, r.ToJSONStr)
			}
			if r.LaxU64.Valid {
				t.Fatalf("[%s] LAX_INT64(u64_max) = %d, want NULL (exceeds signed INT64 max)", r.RowID, r.LaxU64.Int64)
			}
		default:
			t.Fatalf("unexpected row_id %q in json_probe", r.RowID)
		}
	}
	if seenRows["write_api_strings"] != 1 || seenRows["write_api_numbers"] != 1 || len(seenRows) != 2 {
		t.Fatalf("unexpected json_probe row counts: %v (want exactly 1 each for write_api_strings and write_api_numbers)", seenRows)
	}
}

// TestLiveWriteAPIBillingBasisAndRequestLimit probes NV-12 and NV-20 against live BigQuery:
// tests an AppendRows request > 10 MB (~11.5 MiB) vs < 10 MB (~4 MiB) on the _default stream,
// and compares encoded ProtoRows bytes against reported table storage / streaming buffer bytes.
func TestLiveWriteAPIBillingBasisAndRequestLimit(t *testing.T) {
	project, location := requireSpikeLiveBQConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	admin, _, _ := newSpikeClients(ctx, t, project, []string{bigqueryapi.BigqueryScope})
	dataset := testsupport.UniqueEphemeralDatasetID("otel_v1_spike_writeapi")
	if err := testsupport.CreateOwnedEphemeralDataset(ctx, admin, dataset, location, t.Cleanup, func(err error) {
		t.Errorf("%v", err)
	}); err != nil {
		t.Fatalf("create dataset %s.%s: %v", project, dataset, err)
	}

	const tableName = "otel_logs"
	md, _, err := schema.DestinationMetadata(schema.LogsTableSchema(), project, dataset, tableName)
	if err != nil {
		t.Fatalf("DestinationMetadata: %v", err)
	}
	if err := admin.Dataset(dataset).Table(tableName).Create(ctx, md); err != nil {
		t.Fatalf("create %s: %v", tableName, err)
	}

	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New: %v", err)
	}

	mwClient := newSpikeManagedWriterClient(ctx, t, project)

	ms, err := mwClient.NewManagedStream(
		ctx,
		managedwriter.WithType(managedwriter.DefaultStream),
		managedwriter.WithDestinationTable(managedwriter.TableParentFromParts(project, dataset, tableName)),
		managedwriter.WithSchemaDescriptor(enc.Descriptor()),
	)
	if err != nil {
		t.Fatalf("NewManagedStream: %v", err)
	}
	t.Cleanup(func() { _ = ms.Close() })

	now := time.Now().UTC()
	nowNano := now.UnixNano()
	payloadStr := strings.Repeat("a", 64*1024)
	buildBatch := func(nRows int, tag string) ([][]byte, int64) {
		rows := make([][]byte, 0, nRows)
		var totalBytes int64
		for i := range nRows {
			row := transform.Row{
				"timestamp":                now.UnixMicro(),
				"observed_timestamp":       now.UnixMicro(),
				"receive_time":             now.UnixMicro(),
				"time_unix_nano":           nowNano,
				"observed_time_unix_nano":  nowNano,
				"receive_time_unix_nano":   nowNano,
				"timestamp_source":         "event",
				"service_name":             "v1-spike",
				"trace_id":                 "",
				"span_id":                  "",
				"flags":                    int64(0),
				"severity_number":          int64(9),
				"severity_text":            "INFO",
				"log_name":                 "access",
				"insert_id":                fmt.Sprintf("id1:%s-%d", tag, i),
				"body":                     fmt.Sprintf(`{"msg":%q}`, payloadStr),
				"attributes":               `{"http.request.method":"GET"}`,
				"dropped_attributes_count": int64(0),
				"resource": map[string]any{
					"attributes":               `{"service.name":"v1-spike"}`,
					"dropped_attributes_count": int64(0),
				},
				"instrumentation_scope": map[string]any{
					"name":                     "spike",
					"version":                  "0.1.0",
					"attributes":               `{}`,
					"dropped_attributes_count": int64(0),
				},
				"scope_schema_url": "",
			}
			b, eerr := enc.Encode(row)
			if eerr != nil {
				t.Fatalf("enc.Encode: %v", eerr)
			}
			rows = append(rows, b)
			totalBytes += int64(len(b))
		}
		return rows, totalBytes
	}

	// 1. Sub-10 MB request (~2 MiB) must succeed.
	smallRows, smallBytes := buildBatch(32, "small")
	resSmall, err := ms.AppendRows(ctx, smallRows)
	if err != nil {
		t.Fatalf("small AppendRows (%d bytes): %v", smallBytes, err)
	}
	if _, err := resSmall.GetResult(ctx); err != nil {
		t.Fatalf("small AppendRows GetResult (%d bytes): %v", smallBytes, err)
	}
	t.Logf("small AppendRows succeeded: rows=%d encodedProtoRowsBytes=%d", len(smallRows), smallBytes)

	// 2. >10 MB request (~11.3 MiB) and >20 MB request (~20.1 MiB) probe the per-request ceiling.
	largeRows, largeBytes := buildBatch(180, "large11")
	t.Logf("probing 11.3 MiB AppendRows: rows=%d encodedProtoRowsBytes=%d (%.2f MiB)",
		len(largeRows), largeBytes, float64(largeBytes)/(1024*1024))
	resLarge, err := ms.AppendRows(ctx, largeRows)
	if err != nil {
		t.Fatalf("11.3 MiB AppendRows immediate error: %v", err)
	}
	if _, rerr := resLarge.GetResult(ctx); rerr != nil {
		t.Fatalf("11.3 MiB AppendRows GetResult failed (want success): %v", rerr)
	}
	t.Logf("11.3 MiB AppendRows SUCCEEDED at %d bytes (%.2f MiB)", largeBytes, float64(largeBytes)/(1024*1024))

	over20Rows, over20Bytes := buildBatch(320, "over20")
	t.Logf("probing >20 MB AppendRows: rows=%d encodedProtoRowsBytes=%d (%.2f MiB)",
		len(over20Rows), over20Bytes, float64(over20Bytes)/(1024*1024))
	resOver20, over20Err := ms.AppendRows(ctx, over20Rows)
	if over20Err == nil {
		_, over20Err = resOver20.GetResult(ctx)
	}
	if over20Err == nil {
		t.Fatalf(">20 MB AppendRows unexpectedly SUCCEEDED at %d bytes (want %s)", over20Bytes, codes.InvalidArgument)
	}
	if gotCode := status.Code(over20Err); gotCode != codes.InvalidArgument {
		t.Fatalf(">20 MB AppendRows error code = %s (%v), want %s", gotCode, over20Err, codes.InvalidArgument)
	}
	t.Logf(">20 MB AppendRows rejected as expected with %s: %v", status.Code(over20Err), over20Err)

	cntSQL := fmt.Sprintf("SELECT COUNT(*) AS cnt FROM `%s.%s.%s`", project, dataset, tableName)
	cntIt, err := admin.Query(cntSQL).Read(ctx)
	if err != nil {
		t.Fatalf("count appended rows: %v", err)
	}
	var cntRow struct {
		Cnt int64 `bigquery:"cnt"`
	}
	if err := cntIt.Next(&cntRow); err != nil {
		t.Fatalf("read count row: %v", err)
	}
	wantRows := int64(len(smallRows) + len(largeRows))
	t.Logf("live SELECT COUNT(*) after AppendRows = %d (want %d)", cntRow.Cnt, wantRows)
	if cntRow.Cnt != wantRows {
		t.Fatalf("unexpected row count %d, want %d", cntRow.Cnt, wantRows)
	}

	// 3. Record table metadata and INFORMATION_SCHEMA.TABLE_STORAGE snapshot.
	tmd, err := admin.Dataset(dataset).Table(tableName).Metadata(ctx)
	if err != nil {
		t.Fatalf("get table metadata: %v", err)
	}
	var sbBytes, sbRows uint64
	if tmd.StreamingBuffer != nil {
		sbBytes = tmd.StreamingBuffer.EstimatedBytes
		sbRows = tmd.StreamingBuffer.EstimatedRows
	}
	t.Logf("table.Metadata: numBytes=%d numRows=%d streamingBufferBytes=%d streamingBufferRows=%d",
		tmd.NumBytes, tmd.NumRows, sbBytes, sbRows)

	storageSQL := fmt.Sprintf(`
SELECT
  total_rows,
  total_logical_bytes,
  active_logical_bytes,
  total_physical_bytes,
  active_physical_bytes,
  time_travel_physical_bytes,
  fail_safe_physical_bytes
FROM `+"`%s.region-%s.INFORMATION_SCHEMA.TABLE_STORAGE`"+`
WHERE table_schema = @dataset AND table_name = @table
`, project, strings.ToLower(location))
	qs := admin.Query(storageSQL)
	qs.Parameters = []bq.QueryParameter{
		{Name: "dataset", Value: dataset},
		{Name: "table", Value: tableName},
	}
	it, err := qs.Read(ctx)
	if err != nil {
		t.Logf("INFORMATION_SCHEMA.TABLE_STORAGE query error: %v", err)
		return
	}
	var tsRow struct {
		TotalRows               int64 `bigquery:"total_rows"`
		TotalLogicalBytes       int64 `bigquery:"total_logical_bytes"`
		ActiveLogicalBytes      int64 `bigquery:"active_logical_bytes"`
		TotalPhysicalBytes      int64 `bigquery:"total_physical_bytes"`
		ActivePhysicalBytes     int64 `bigquery:"active_physical_bytes"`
		TimeTravelPhysicalBytes int64 `bigquery:"time_travel_physical_bytes"`
		FailSafePhysicalBytes   int64 `bigquery:"fail_safe_physical_bytes"`
	}
	if err := it.Next(&tsRow); err == nil {
		t.Logf("INFORMATION_SCHEMA.TABLE_STORAGE: total_rows=%d total_logical=%d active_logical=%d total_physical=%d active_physical=%d time_travel_physical=%d fail_safe_physical=%d",
			tsRow.TotalRows, tsRow.TotalLogicalBytes, tsRow.ActiveLogicalBytes, tsRow.TotalPhysicalBytes, tsRow.ActivePhysicalBytes, tsRow.TimeTravelPhysicalBytes, tsRow.FailSafePhysicalBytes)
	} else {
		t.Logf("INFORMATION_SCHEMA.TABLE_STORAGE row read: %v", err)
	}
}

// TestLiveSearchIndexPredicatesAndDuplicateError probes NV-14 and NV-19 against live BigQuery:
// captures the exact BigQuery error when creating a second differently-named search index,
// queries INFORMATION_SCHEMA.SEARCH_INDEXES, and checks SearchStatistics for SEARCH vs JSON_VALUE.
func TestLiveSearchIndexPredicatesAndDuplicateError(t *testing.T) {
	project, location := requireSpikeLiveBQConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)

	admin, rawSvc, _ := newSpikeClients(ctx, t, project, []string{bigqueryapi.BigqueryScope})
	dataset := testsupport.UniqueEphemeralDatasetID("otel_v1_spike_idx")
	if err := testsupport.CreateOwnedEphemeralDataset(ctx, admin, dataset, location, t.Cleanup, func(err error) {
		t.Errorf("%v", err)
	}); err != nil {
		t.Fatalf("create dataset %s.%s: %v", project, dataset, err)
	}

	const tableName = "otel_logs_idx_probe"
	md, _, err := schema.DestinationMetadata(schema.LogsTableSchema(), project, dataset, tableName)
	if err != nil {
		t.Fatalf("DestinationMetadata: %v", err)
	}
	if err := admin.Dataset(dataset).Table(tableName).Create(ctx, md); err != nil {
		t.Fatalf("create %s: %v", tableName, err)
	}

	// 1. Create custom index first, then attempt creating otel_logs_search_idx (NV-19).
	ddl1 := fmt.Sprintf(
		"CREATE SEARCH INDEX IF NOT EXISTS idx_custom_a ON `%s.%s.%s`(body) OPTIONS (analyzer = 'LOG_ANALYZER')",
		project, dataset, tableName,
	)
	if _, _, err := runSpikeQuery(ctx, admin, ddl1); err != nil {
		t.Fatalf("create idx_custom_a: %v", err)
	}

	ddl2 := fmt.Sprintf(
		"CREATE SEARCH INDEX IF NOT EXISTS otel_logs_search_idx ON `%s.%s.%s`(trace_id, span_id) OPTIONS (analyzer = 'NO_OP_ANALYZER')",
		project, dataset, tableName,
	)
	_, _, dupErr := runSpikeQuery(ctx, admin, ddl2)
	if dupErr == nil {
		t.Fatal("expected error creating second search index on same table, got nil")
	}
	var gErr *googleapi.Error
	if errors.As(dupErr, &gErr) {
		t.Logf("NV-19 exact duplicate search index error: httpCode=%d message=%q full=%v", gErr.Code, gErr.Message, dupErr)
	} else {
		t.Logf("NV-19 exact duplicate search index error: %T: %q", dupErr, dupErr.Error())
	}
	if !isSearchIndexAlreadyExists(dupErr) {
		t.Fatalf("NV-19 destination.go isSearchIndexAlreadyExists(%v) = false, want true", dupErr)
	}

	// 2. Query INFORMATION_SCHEMA.SEARCH_INDEXES.
	idxMetaSQL := fmt.Sprintf(`
SELECT
  index_name,
  index_status,
  coverage_percentage,
  total_logical_bytes,
  total_storage_bytes,
  ddl
FROM `+"`%s.%s.INFORMATION_SCHEMA.SEARCH_INDEXES`"+`
WHERE table_name = @table
`, project, dataset)
	qi := admin.Query(idxMetaSQL)
	qi.Parameters = []bq.QueryParameter{
		{Name: "table", Value: tableName},
	}
	it, err := qi.Read(ctx)
	if err != nil {
		t.Fatalf("query INFORMATION_SCHEMA.SEARCH_INDEXES: %v", err)
	}
	for {
		var r struct {
			IndexName          string       `bigquery:"index_name"`
			IndexStatus        string       `bigquery:"index_status"`
			CoveragePercentage bq.NullInt64 `bigquery:"coverage_percentage"`
			TotalLogicalBytes  bq.NullInt64 `bigquery:"total_logical_bytes"`
			TotalStorageBytes  bq.NullInt64 `bigquery:"total_storage_bytes"`
			DDL                string       `bigquery:"ddl"`
		}
		err := it.Next(&r)
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			t.Fatalf("read SEARCH_INDEXES: %v", err)
		}
		t.Logf("SEARCH_INDEXES: name=%s status=%s coverage=%v(%d%%) logicalBytes=%v(%d) storageBytes=%v(%d) ddl=%s",
			r.IndexName, r.IndexStatus, r.CoveragePercentage.Valid, r.CoveragePercentage.Int64,
			r.TotalLogicalBytes.Valid, r.TotalLogicalBytes.Int64, r.TotalStorageBytes.Valid, r.TotalStorageBytes.Int64, r.DDL)
	}

	// 3. NV-14: Probe SearchStatistics for SEARCH vs JSON_VALUE vs STRING() on an indexed JSON column.
	const jsonIdxTable = "otel_logs_json_idx_probe"
	if err := admin.Dataset(dataset).Table(jsonIdxTable).Create(ctx, &bq.TableMetadata{
		TimePartitioning: &bq.TimePartitioning{Type: bq.DayPartitioningType, Field: "timestamp"},
		Schema: bq.Schema{
			{Name: "timestamp", Type: bq.TimestampFieldType, Required: true},
			{Name: "body", Type: bq.JSONFieldType},
			{Name: "attributes", Type: bq.JSONFieldType},
		},
	}); err != nil {
		t.Fatalf("create %s: %v", jsonIdxTable, err)
	}
	if _, _, err := runSpikeQuery(ctx, admin, fmt.Sprintf(
		"CREATE SEARCH INDEX IF NOT EXISTS idx_attrs ON `%s.%s.%s`(body, attributes) OPTIONS (analyzer = 'LOG_ANALYZER')",
		project, dataset, jsonIdxTable,
	)); err != nil {
		t.Fatalf("create idx_attrs: %v", err)
	}
	if _, _, err := runSpikeQuery(ctx, admin, fmt.Sprintf(
		`INSERT INTO `+"`%s.%s.%s`"+` (timestamp, body, attributes) VALUES (CURRENT_TIMESTAMP(), JSON '{"msg":"ok"}', JSON '{"http.request.method":"GET","http.response.status_code":"200"}')`,
		project, dataset, jsonIdxTable,
	)); err != nil {
		t.Fatalf("insert sample json idx row: %v", err)
	}

	predicates := []struct {
		name string
		sql  string
	}{
		{"SEARCH_attributes", fmt.Sprintf("SELECT COUNT(*) FROM `%s.%s.%s` WHERE SEARCH(attributes, 'GET')", project, dataset, jsonIdxTable)},
		{"JSON_VALUE_attributes", fmt.Sprintf("SELECT COUNT(*) FROM `%s.%s.%s` WHERE JSON_VALUE(attributes, '$.\"http.request.method\"') = 'GET'", project, dataset, jsonIdxTable)},
		{"STRING_subscript_attributes", fmt.Sprintf("SELECT COUNT(*) FROM `%s.%s.%s` WHERE STRING(attributes['http.request.method']) = 'GET'", project, dataset, jsonIdxTable)},
	}
	for _, p := range predicates {
		q := admin.Query(p.sql)
		q.DisableQueryCache = true
		job, err := q.Run(ctx)
		if err != nil {
			t.Fatalf("%s run: %v", p.name, err)
		}
		st, err := job.Wait(ctx)
		if err != nil {
			t.Fatalf("%s wait: %v", p.name, err)
		}
		if err := st.Err(); err != nil {
			t.Fatalf("%s failed: %v", p.name, err)
		}
		var mode string
		var reasons []string
		rawJob, gerr := rawSvc.Jobs.Get(project, job.ID()).Location(job.Location()).Context(ctx).Do()
		if gerr != nil {
			t.Fatalf("%s Jobs.Get: %v", p.name, gerr)
		}
		if rawJob.Statistics != nil && rawJob.Statistics.Query != nil && rawJob.Statistics.Query.SearchStatistics != nil {
			ss := rawJob.Statistics.Query.SearchStatistics
			mode = ss.IndexUsageMode
			for _, ur := range ss.IndexUnusedReasons {
				baseTbl := ""
				if ur.BaseTable != nil {
					baseTbl = ur.BaseTable.TableId
				}
				reasons = append(reasons, fmt.Sprintf("%s(%s): %s", ur.Code, baseTbl, ur.Message))
			}
		}
		t.Logf("[%s] IndexUsageMode=%q IndexUnusedReasons=%v", p.name, mode, reasons)
	}
}

func newSpikeLogsExporterConfig(
	t *testing.T, project, dataset, location, table string,
) *Config {
	t.Helper()
	rawCfg := CreateDefaultConfig()
	cfg, ok := rawCfg.(*Config)
	if !ok {
		t.Fatalf("CreateDefaultConfig() returned %T, want *Config", rawCfg)
	}
	cfg.Project = project
	cfg.Dataset = dataset
	cfg.Location = location
	cfg.Logs.Table = table
	cfg.Logs.SynthesizeInsertID = true
	cfg.AutoCreate.Dataset = false
	// AutoCreate.Tables = true unconditionally provisions <table_name>_dedup (destination.go);
	// CompanionViews gates only the v_gen_ai_* semantic views.
	cfg.AutoCreate.Tables = true
	cfg.AutoCreate.CompanionViews = false
	cfg.AutoCreate.SearchIndexes = false
	cfg.Write.StreamPoolSize = 4
	cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()
	return cfg
}

func startSpikeLogsExporter(
	ctx context.Context, t *testing.T, cfg *Config,
) (exporter.Logs, func(context.Context) error) {
	t.Helper()
	exp, err := CreateLogsExporter(ctx, exportertest.NewNopSettings(NewFactory().Type()), cfg)
	if err != nil {
		t.Fatalf("CreateLogsExporter(%s): %v", cfg.Logs.Table, err)
	}
	if startErr := exp.Start(ctx, componenttest.NewNopHost()); startErr != nil {
		t.Fatalf("Start exporter(%s): %v", cfg.Logs.Table, startErr)
	}
	var once sync.Once
	shutdownFn := func(sctx context.Context) error {
		var serr error
		once.Do(func() {
			serr = exp.Shutdown(sctx)
		})
		return serr
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if closeErr := shutdownFn(cleanCtx); closeErr != nil {
			t.Errorf("Shutdown exporter(%s): %v", cfg.Logs.Table, closeErr)
		}
	})
	return exp, shutdownFn
}

func buildSpikeAccessLogBatch(batchIdx, recordsPerBatch int, baseTS time.Time, trimmed bool) plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	resAttrs := rl.Resource().Attributes()
	resAttrs.PutStr("service.name", "edge-envoy-proxy")
	resAttrs.PutStr("service.namespace", "ingress-prod")
	resAttrs.PutStr("cloud.region", "us-central1")
	if !trimmed {
		resAttrs.PutStr("cloud.provider", "gcp")
		resAttrs.PutStr("cloud.platform", "gcp_kubernetes_engine")
		resAttrs.PutStr("k8s.cluster.name", "prod-us-central1-edge-01")
		resAttrs.PutStr("k8s.namespace.name", "ingress-prod")
		resAttrs.PutStr("k8s.pod.name", "edge-envoy-proxy-7f9d8c6b4-x9k2m")
		resAttrs.PutStr("k8s.pod.uid", "f47ac10b-58cc-4372-a567-0e02b2c3d479")
		resAttrs.PutStr("host.name", "gke-prod-edge-pool-a1b2c3d4-zw9q")
		resAttrs.PutStr("process.executable.path", "/usr/local/bin/envoy")
		resAttrs.PutStr("process.command_line", "/usr/local/bin/envoy -c /etc/envoy/envoy.yaml --concurrency 4 --log-level info")
	}

	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("envoy.access_log")
	sl.Scope().SetVersion("1.31.0")
	records := sl.LogRecords()
	records.EnsureCapacity(recordsPerBatch)

	paths := [...]string{
		"/api/v1/agents/sessions/turn",
		"/api/v1/agents/tools/invoke",
		"/api/v1/healthz",
		"/api/v1/models/stream",
	}
	methods := [...]string{"POST", "POST", "GET", "POST"}
	statuses := [...]int64{200, 200, 200, 201}

	for i := range recordsPerBatch {
		seq := batchIdx*recordsPerBatch + i
		recTS := baseTS.Add(time.Duration(seq) * time.Millisecond)
		lr := records.AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(recTS))
		lr.SetObservedTimestamp(pcommon.NewTimestampFromTime(recTS.Add(200 * time.Microsecond)))
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.SetSeverityText("INFO")
		lr.Body().SetStr(spikeAccessLogBody128B)

		attrs := lr.Attributes()
		idx := seq % len(paths)
		attrs.PutStr("http.request.method", methods[idx])
		attrs.PutStr("url.path", paths[idx])
		attrs.PutInt("http.response.status_code", statuses[idx])
		attrs.PutInt("http.response.body.size", int64(512+(seq%2048)))
		attrs.PutStr("network.protocol.version", "2")
		attrs.PutStr("client.address", fmt.Sprintf("10.128.%d.%d", (seq/256)%256, seq%256))
	}
	return ld
}

// awaitSpikeWorkers waits for wg to finish while respecting ctx cancellation.
// If ctx cancels first, it invokes cancel and waits up to grace for workers to
// unwind; it returns true only when wg has reached zero so callers know whether
// it is safe to close worker error channels.
func awaitSpikeWorkers(
	ctx context.Context, t *testing.T, wg *sync.WaitGroup, cancel context.CancelFunc, grace time.Duration, what string,
) bool {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		cancel()
		graceTimer := time.NewTimer(grace)
		defer graceTimer.Stop()
		select {
		case <-done:
			return true
		case <-graceTimer.C:
			t.Errorf("timed out waiting %s for %s to stop after context cancellation: %v", grace, what, ctx.Err())
			return false
		}
	}
}

func ingestSpikeAccessLogCorpus(
	ctx context.Context, t *testing.T, exp exporter.Logs, batches, recordsPerBatch int, baseTS time.Time, trimmed bool,
) {
	t.Helper()
	const workers = 4
	workerCtx, cancelWorkers := context.WithCancel(ctx)
	defer cancelWorkers()
	errCh := make(chan error, max(batches, workers))
	batchCh := make(chan int, batches)
	for b := range batches {
		batchCh <- b
	}
	close(batchCh)

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for b := range batchCh {
				if workerCtx.Err() != nil {
					return
				}
				batch := buildSpikeAccessLogBatch(b, recordsPerBatch, baseTS, trimmed)
				if consumeErr := exp.ConsumeLogs(workerCtx, batch); consumeErr != nil {
					errCh <- fmt.Errorf("batch %d: %w", b, consumeErr)
					return
				}
			}
		})
	}
	if !awaitSpikeWorkers(ctx, t, &wg, cancelWorkers, 10*time.Second, fmt.Sprintf("access-log ingest workers (trimmed=%v)", trimmed)) {
		select {
		case ingestErr := <-errCh:
			t.Fatalf("ConsumeLogs(trimmed=%v): %v", trimmed, ingestErr)
		default:
			t.FailNow()
		}
	}
	close(errCh)
	for ingestErr := range errCh {
		t.Fatalf("ConsumeLogs(trimmed=%v): %v", trimmed, ingestErr)
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("access-log ingest (trimmed=%v) context expired: %v", trimmed, err)
	}
}

func isValidSpikeBQLocation(location string) bool {
	if location == "" {
		return false
	}
	for i := 0; i < len(location); i++ {
		c := location[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

// isValidSpikeBQDatasetID reports whether id matches BigQuery dataset ID character rules.
func isValidSpikeBQDatasetID(id string) bool {
	if len(id) == 0 || len(id) > 1024 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// TestLiveAccessLogsPhysicalStorageCompression verifies NV-13 against live BigQuery:
// ingests 100,000 trace-less HTTP access-log records into untrimmed (12 resource attrs)
// and trimmed (3 resource attrs) tables, materializes partitioned/clustered CTAS tables
// from their _dedup companion views, and verifies synchronous logical byte reduction
// alongside Capacitor physical compression via table-level tables.get metadata.
func TestLiveAccessLogsPhysicalStorageCompression(t *testing.T) {
	if len(spikeAccessLogBody128B) != 128 {
		t.Fatalf("spikeAccessLogBody128B length = %d, want 128", len(spikeAccessLogBody128B))
	}
	project, location := requireSpikeLiveBQConfig(t)
	if !isValidSpikeBQLocation(location) {
		t.Fatalf("invalid BigQuery location %q: must match ^[A-Za-z0-9-]+$", location)
	}
	pollTimeout := 10 * time.Second
	if raw := strings.TrimSpace(os.Getenv("BQ_NV13_POLL_TIMEOUT")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < 0 {
			t.Fatalf("invalid BQ_NV13_POLL_TIMEOUT %q: %v", raw, err)
		}
		pollTimeout = d
	}
	pollInterval := 2 * time.Second
	if raw := strings.TrimSpace(os.Getenv("BQ_NV13_POLL_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			t.Fatalf("invalid BQ_NV13_POLL_INTERVAL %q: %v", raw, err)
		}
		pollInterval = d
	}
	ctx, cancel := context.WithTimeout(context.Background(), pollTimeout+8*time.Minute)
	t.Cleanup(cancel)

	const (
		untrimmedTable = "otel_logs_untrimmed"
		trimmedTable   = "otel_logs_trimmed"
		untrimmedDedup = "otel_logs_untrimmed_dedup"
		trimmedDedup   = "otel_logs_trimmed_dedup"
		untrimmedPhys  = "otel_logs_untrimmed_phys"
		trimmedPhys    = "otel_logs_trimmed_phys"
		batches        = 100
		batchSize      = 1000
		wantRows       = int64(batches * batchSize)
	)

	admin, rawSvc, _ := newSpikeClients(ctx, t, project, []string{bigqueryapi.BigqueryScope})
	admin.Location = location

	persistedDataset := strings.TrimSpace(os.Getenv("BQ_NV13_DATASET"))
	keepDataset := strings.TrimSpace(os.Getenv("BQ_NV13_KEEP_DATASET")) == "1"
	var (
		dataset       string
		reuseExisting bool
	)
	if persistedDataset != "" {
		if !isValidSpikeBQDatasetID(persistedDataset) {
			t.Fatalf("invalid BQ_NV13_DATASET %q: must match ^[A-Za-z0-9_]{1,1024}$", persistedDataset)
		}
		dataset = persistedDataset
		reuseExisting = true
		if keepDataset {
			t.Logf("BQ_NV13_DATASET=%s specified: enforcing strictly read-only mode (BQ_NV13_KEEP_DATASET=1 ignored; no dataset/table creation, writes, DDL, or cleanup)", dataset)
		} else {
			t.Logf("BQ_NV13_DATASET=%s specified: enforcing strictly read-only mode (tables.get only)", dataset)
		}
	} else {
		dataset = testsupport.UniqueEphemeralDatasetID("otel_nv13")
		registerCleanup := t.Cleanup
		if keepDataset {
			registerCleanup = func(_ func()) {
				t.Cleanup(func() {
					t.Logf("BQ_NV13_KEEP_DATASET=1: retaining dataset %s.%s (re-run with BQ_NV13_DATASET=%s BQ_NV13_REQUIRE_PHYSICAL_BYTES=1 once BigQuery finishes background physical byte calculation)", project, dataset, dataset)
				})
			}
		}
		if dsErr := testsupport.CreateOwnedEphemeralDataset(ctx, admin, dataset, location, registerCleanup, func(err error) {
			t.Errorf("%v", err)
		}); dsErr != nil {
			t.Fatalf("create dataset %s.%s: %v", project, dataset, dsErr)
		}
	}

	if !reuseExisting {
		alterSQL := fmt.Sprintf("ALTER SCHEMA `%s.%s` SET OPTIONS(storage_billing_model = 'PHYSICAL')", project, dataset)
		if _, _, alterErr := runSpikeQuery(ctx, admin, alterSQL); alterErr != nil {
			if strings.Contains(alterErr.Error(), "flat-rate commitments") {
				t.Logf("skipping PHYSICAL storage_billing_model option on %s.%s (regional flat-rate commitments present): %v", project, dataset, alterErr)
			} else {
				t.Fatalf("set PHYSICAL storage billing model on %s.%s: %v", project, dataset, alterErr)
			}
		}

		untrimmedCfg := newSpikeLogsExporterConfig(t, project, dataset, location, untrimmedTable)
		trimmedCfg := newSpikeLogsExporterConfig(t, project, dataset, location, trimmedTable)
		untrimmedExp, shutdownUntrimmed := startSpikeLogsExporter(ctx, t, untrimmedCfg)
		trimmedExp, shutdownTrimmed := startSpikeLogsExporter(ctx, t, trimmedCfg)

		baseTS := time.Now().UTC().Add(-15 * time.Minute).Truncate(time.Second)
		ingestSpikeAccessLogCorpus(ctx, t, untrimmedExp, batches, batchSize, baseTS, false)
		ingestSpikeAccessLogCorpus(ctx, t, trimmedExp, batches, batchSize, baseTS, true)

		if stopErr := shutdownUntrimmed(ctx); stopErr != nil {
			t.Fatalf("shutdown %s exporter: %v", untrimmedTable, stopErr)
		}
		if stopErr := shutdownTrimmed(ctx); stopErr != nil {
			t.Fatalf("shutdown %s exporter: %v", trimmedTable, stopErr)
		}

		for _, pair := range [...]struct{ src, dst string }{
			{src: untrimmedDedup, dst: untrimmedPhys},
			{src: trimmedDedup, dst: trimmedPhys},
		} {
			ctasSQL := fmt.Sprintf(
				"CREATE OR REPLACE TABLE `%s.%s.%s` PARTITION BY DATE(timestamp) CLUSTER BY service_name, trace_id, severity_number AS SELECT * FROM `%s.%s.%s`",
				project, dataset, pair.dst, project, dataset, pair.src,
			)
			if _, _, ctasErr := runSpikeQuery(ctx, admin, ctasSQL); ctasErr != nil {
				t.Fatalf("materialize %s from %s: %v", pair.dst, pair.src, ctasErr)
			}
		}
	}

	var (
		untrimmedStats spikeTableStorageStats
		trimmedStats   spikeTableStorageStats
		statsErr       error
	)
	if reuseExisting {
		untrimmedStats, trimmedStats, statsErr = readExistingNV13PhysicalStorageStats(
			ctx, rawSvc, project, dataset, untrimmedPhys, trimmedPhys, wantRows, pollTimeout, pollInterval,
		)
	} else {
		untrimmedStats, trimmedStats, statsErr = pollTablesGetStorageStats(
			ctx, rawSvc, project, dataset, untrimmedPhys, trimmedPhys, wantRows, pollTimeout, pollInterval,
		)
	}
	if statsErr != nil {
		t.Fatalf("poll tables.get storage stats: %v", statsErr)
	}
	if untrimmedStats.TotalRows != wantRows {
		t.Fatalf("%s total_rows = %d, want %d", untrimmedPhys, untrimmedStats.TotalRows, wantRows)
	}
	if trimmedStats.TotalRows != wantRows {
		t.Fatalf("%s total_rows = %d, want %d", trimmedPhys, trimmedStats.TotalRows, wantRows)
	}
	if untrimmedStats.TotalLogicalBytes <= 0 {
		t.Fatalf("%s invalid logical storage bytes: logical=%d", untrimmedPhys, untrimmedStats.TotalLogicalBytes)
	}
	if trimmedStats.TotalLogicalBytes <= 0 {
		t.Fatalf("%s invalid logical storage bytes: logical=%d", trimmedPhys, trimmedStats.TotalLogicalBytes)
	}
	if trimmedStats.TotalLogicalBytes >= untrimmedStats.TotalLogicalBytes {
		t.Fatalf("expected trimmed logical bytes (%d) < untrimmed logical bytes (%d)", trimmedStats.TotalLogicalBytes, untrimmedStats.TotalLogicalBytes)
	}

	requirePhysical := os.Getenv("BQ_NV13_REQUIRE_PHYSICAL_BYTES") == "1"
	untrimmedRatio, trimmedRatio, physicalSavingsPct, measured, physErr := checkNV13PhysicalCompression(
		untrimmedStats, trimmedStats, requirePhysical,
	)
	if physErr != nil {
		t.Fatalf("NV-13 physical compression check (%s vs %s in %s.%s): %v", untrimmedPhys, trimmedPhys, project, dataset, physErr)
	}

	logicalSavingsPct := (1.0 - float64(trimmedStats.TotalLogicalBytes)/float64(untrimmedStats.TotalLogicalBytes)) * 100.0
	if measured {
		t.Logf(
			"NV-13 %s: rows=%d logical=%d B (%.2f B/row) current_physical=%d B (%.2f B/row) active_physical=%d B total_physical=%d B compression=%.2f:1",
			untrimmedPhys, untrimmedStats.TotalRows,
			untrimmedStats.TotalLogicalBytes, float64(untrimmedStats.TotalLogicalBytes)/float64(wantRows),
			untrimmedStats.CurrentPhysicalBytes, float64(untrimmedStats.CurrentPhysicalBytes)/float64(wantRows),
			untrimmedStats.ActivePhysicalBytes, untrimmedStats.TotalPhysicalBytes,
			untrimmedRatio,
		)
		t.Logf(
			"NV-13 %s: rows=%d logical=%d B (%.2f B/row) current_physical=%d B (%.2f B/row) active_physical=%d B total_physical=%d B compression=%.2f:1 (logical_savings=%.2f%% physical_savings=%.2f%%)",
			trimmedPhys, trimmedStats.TotalRows,
			trimmedStats.TotalLogicalBytes, float64(trimmedStats.TotalLogicalBytes)/float64(wantRows),
			trimmedStats.CurrentPhysicalBytes, float64(trimmedStats.CurrentPhysicalBytes)/float64(wantRows),
			trimmedStats.ActivePhysicalBytes, trimmedStats.TotalPhysicalBytes,
			trimmedRatio, logicalSavingsPct, physicalSavingsPct,
		)
	} else {
		t.Logf(
			"NV-13 %s: rows=%d logical=%d B (%.2f B/row) current_physical=%d B active_physical=%d B (logical byte reduction synchronously verified via tables.get; Capacitor physical compression pending async BigQuery physical byte calculation)",
			untrimmedPhys, untrimmedStats.TotalRows,
			untrimmedStats.TotalLogicalBytes, float64(untrimmedStats.TotalLogicalBytes)/float64(wantRows),
			untrimmedStats.CurrentPhysicalBytes, untrimmedStats.ActivePhysicalBytes,
		)
		t.Logf(
			"NV-13 %s: rows=%d logical=%d B (%.2f B/row) logical_savings=%.2f%% current_physical=%d B active_physical=%d B (logical byte reduction synchronously verified via tables.get; Capacitor physical compression pending async BigQuery physical byte calculation)",
			trimmedPhys, trimmedStats.TotalRows,
			trimmedStats.TotalLogicalBytes, float64(trimmedStats.TotalLogicalBytes)/float64(wantRows),
			logicalSavingsPct, trimmedStats.CurrentPhysicalBytes, trimmedStats.ActivePhysicalBytes,
		)
	}
}

func querySpikeTableRowCount(ctx context.Context, t *testing.T, admin *bq.Client, fqTable string) int64 {
	t.Helper()
	sql := fmt.Sprintf("SELECT COUNT(*) AS cnt FROM `%s`", fqTable)
	job, _, runErr := runSpikeQuery(ctx, admin, sql)
	if runErr != nil {
		t.Fatalf("count query on %s: %v", fqTable, runErr)
	}
	it, readErr := job.Read(ctx)
	if readErr != nil {
		t.Fatalf("read count on %s: %v", fqTable, readErr)
	}
	var row struct {
		Cnt int64 `bigquery:"cnt"`
	}
	if nextErr := it.Next(&row); nextErr != nil {
		if errors.Is(nextErr, iterator.Done) {
			t.Fatalf("count query on %s returned no rows", fqTable)
		}
		t.Fatalf("next count row on %s: %v", fqTable, nextErr)
	}
	return row.Cnt
}

// TestLiveDefaultStreamSteadyStateAndReconnectDedup verifies NV-15 against live BigQuery:
// streams trace-less ID-less logs continuously on _default streams for >= 60s (overridable
// via BQ_NV15_SOAK_DURATION), injects a post-ack gRPC stream disconnect to force stream
// replacement and retry, replays one retained deterministic batch, and verifies exact
// deduplication via otel_logs_dedup.
func TestLiveDefaultStreamSteadyStateAndReconnectDedup(t *testing.T) {
	project, location := requireSpikeLiveBQConfig(t)
	soakDuration := 60 * time.Second
	if rawDur := os.Getenv("BQ_NV15_SOAK_DURATION"); rawDur != "" {
		parsedDur, parseErr := time.ParseDuration(rawDur)
		if parseErr != nil {
			t.Fatalf("invalid BQ_NV15_SOAK_DURATION %q: %v", rawDur, parseErr)
		}
		soakDuration = parsedDur
	}
	if err := validateNV15SoakDuration(soakDuration); err != nil {
		t.Fatalf("BQ_NV15_SOAK_DURATION: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), soakDuration+4*time.Minute)
	t.Cleanup(cancel)

	admin, _, _ := newSpikeClients(ctx, t, project, []string{bigqueryapi.BigqueryScope})
	admin.Location = location
	dataset := testsupport.UniqueEphemeralDatasetID("otel_nv15")
	if dsErr := testsupport.CreateOwnedEphemeralDataset(ctx, admin, dataset, location, t.Cleanup, func(err error) {
		t.Errorf("%v", err)
	}); dsErr != nil {
		t.Fatalf("create dataset %s.%s: %v", project, dataset, dsErr)
	}

	const (
		tableName       = "otel_logs"
		dedupViewName   = "otel_logs_dedup"
		replayBatchRows = 100
		workers         = 4
	)

	ic := &nv15LostAckInterceptor{}
	origNewMWClient := newManagedWriterClient
	t.Cleanup(func() { newManagedWriterClient = origNewMWClient })
	newManagedWriterClient = func(cCtx context.Context, projectID string, opts ...option.ClientOption) (*managedwriter.Client, error) {
		wrapped := append(append([]option.ClientOption(nil), opts...),
			option.WithGRPCDialOption(grpc.WithChainStreamInterceptor(ic.StreamClientInterceptor())),
		)
		return origNewMWClient(cCtx, projectID, wrapped...)
	}

	cfg := newSpikeLogsExporterConfig(t, project, dataset, location, tableName)
	cfg.BackOffConfig.Enabled = true
	cfg.BackOffConfig.InitialInterval = 100 * time.Millisecond
	cfg.BackOffConfig.MaxInterval = 2 * time.Second
	exp, shutdownExp := startSpikeLogsExporter(ctx, t, cfg)
	if _, mdErr := admin.Dataset(dataset).Table(dedupViewName).Metadata(ctx); mdErr != nil {
		t.Fatalf("verify %s view exists before soak: %v", dedupViewName, mdErr)
	}

	baseTS := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	firstBatch := buildNV15LogsBatch(0, replayBatchRows, baseTS)
	retainedBatch := plog.NewLogs()
	firstBatch.CopyTo(retainedBatch)
	retainedSeqs := extractNV15BatchRecordSeqs(retainedBatch)
	if len(retainedSeqs) != replayBatchRows {
		t.Fatalf("len(retainedSeqs) = %d, want %d", len(retainedSeqs), replayBatchRows)
	}
	if firstErr := exp.ConsumeLogs(ctx, firstBatch); firstErr != nil {
		t.Fatalf("initial ConsumeLogs: %v", firstErr)
	}

	var (
		uniqueSent         atomic.Int64
		nextSeq            atomic.Int64
		steadyStateBatches atomic.Int64
		postFaultBatches   atomic.Int64
	)
	uniqueSent.Store(replayBatchRows)
	nextSeq.Store(1)

	soakDeadline := time.Now().Add(soakDuration)
	workerCtx, cancelWorkers := context.WithCancel(ctx)
	defer cancelWorkers()
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for time.Now().Before(soakDeadline) {
				if workerCtx.Err() != nil {
					return
				}
				seq := int(nextSeq.Add(1) - 1)
				batch := buildNV15LogsBatch(seq, replayBatchRows, baseTS)
				if consumeErr := exp.ConsumeLogs(workerCtx, batch); consumeErr != nil {
					errCh <- fmt.Errorf("batch %d: %w", seq, consumeErr)
					return
				}
				uniqueSent.Add(replayBatchRows)
				if ic.Injected.Load() {
					postFaultBatches.Add(1)
				} else if steadyStateBatches.Add(1) >= 8 {
					ic.Armed.Store(true)
				}
				if !time.Now().Before(soakDeadline) {
					return
				}
				paceTimer := time.NewTimer(25 * time.Millisecond)
				select {
				case <-workerCtx.Done():
					paceTimer.Stop()
					if ctx.Err() != nil {
						errCh <- ctx.Err()
					}
					return
				case <-paceTimer.C:
				}
			}
		})
	}
	if !awaitSpikeWorkers(ctx, t, &wg, cancelWorkers, 10*time.Second, "NV-15 soak workers") {
		select {
		case workerErr := <-errCh:
			t.Fatalf("steady-state ConsumeLogs failed: %v", workerErr)
		default:
			t.FailNow()
		}
	}
	close(errCh)
	for workerErr := range errCh {
		t.Fatalf("steady-state ConsumeLogs failed: %v", workerErr)
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("steady-state soak context expired: %v", err)
	}

	if replayErr := exp.ConsumeLogs(ctx, retainedBatch); replayErr != nil {
		t.Fatalf("replay ConsumeLogs failed: %v", replayErr)
	}
	if stopErr := shutdownExp(ctx); stopErr != nil {
		t.Fatalf("shutdown exporter: %v", stopErr)
	}

	if steadyStateBatches.Load() <= 0 {
		t.Fatalf("steadyStateBatches = %d, want > 0", steadyStateBatches.Load())
	}
	if !ic.Injected.Load() {
		t.Fatal("expected nv15LostAckInterceptor to inject a post-ack stream disconnect")
	}
	injectedRows := ic.InjectedBatchRows.Load()
	if injectedRows <= 0 {
		t.Fatalf("injectedBatchRows = %d, want > 0", injectedRows)
	}
	wantMinStreams := int64(cfg.Write.StreamPoolSize) + 1
	if ic.StreamsOpened.Load() < wantMinStreams {
		t.Fatalf("streamsOpened = %d, want >= %d", ic.StreamsOpened.Load(), wantMinStreams)
	}
	if postFaultBatches.Load() <= 0 {
		t.Fatalf("postFaultBatches = %d, want > 0", postFaultBatches.Load())
	}

	sent := uniqueSent.Load()
	rawCount := querySpikeTableRowCount(ctx, t, admin, fmt.Sprintf("%s.%s.%s", project, dataset, tableName))
	dedupStats := queryNV15DedupCounts(ctx, t, admin, fmt.Sprintf("%s.%s.%s", project, dataset, dedupViewName), sent)
	minExpectedRaw := sent + injectedRows + replayBatchRows
	if rawCount < minExpectedRaw {
		t.Fatalf(
			"%s rawCount = %d, want >= %d (uniqueSent=%d + injectedBatchRows=%d + replayBatchRows=%d)",
			tableName, rawCount, minExpectedRaw, sent, injectedRows, replayBatchRows,
		)
	}
	if rangeErr := verifyNV15DedupSeqRange(dedupStats, sent); rangeErr != nil {
		t.Fatalf("%s dedup sequence range check failed (rawCount=%d): %v", dedupViewName, rawCount, rangeErr)
	}
	injectedSeqs, parseErr := ic.InjectedRecordSeqsSlice()
	if parseErr != nil {
		t.Fatalf("InjectedRecordSeqsSlice: %v", parseErr)
	}
	if int64(len(injectedSeqs)) != injectedRows {
		t.Fatalf("len(injectedRecordSeqs)=%d != injectedRows=%d", len(injectedSeqs), injectedRows)
	}
	targetSeqs := mergeNV15Seqs(injectedSeqs, retainedSeqs)
	rawCounts := queryNV15RawRecordSeqCounts(ctx, t, admin, fmt.Sprintf("%s.%s.%s", project, dataset, tableName), targetSeqs)
	if mErr := verifyNV15RecordSeqMultiplicities(rawCounts, injectedSeqs, retainedSeqs); mErr != nil {
		t.Fatalf("%s interrupted/replayed record_seq multiplicity failed: %v", tableName, mErr)
	}
	t.Logf(
		"NV-15 soak=%s streamsOpened=%d steadyBatches=%d postFaultBatches=%d uniqueSent=%d injectedBatchRows=%d replayBatchRows=%d rawCount=%d dedupCount=%d dedupDistinctSeqs=%d verifiedTargetSeqs=%d naturalExtraDuplicates=%d",
		soakDuration, ic.StreamsOpened.Load(), steadyStateBatches.Load(), postFaultBatches.Load(),
		sent, injectedRows, replayBatchRows, rawCount, dedupStats.RowCount, dedupStats.DistinctSeqs, len(targetSeqs), rawCount-minExpectedRaw,
	)
}

func extractNV15BatchRecordSeqs(ld plog.Logs) []int64 {
	seqs := make([]int64, 0, ld.LogRecordCount())
	rls := ld.ResourceLogs()
	for i := 0; i < rls.Len(); i++ {
		sls := rls.At(i).ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			lrs := sls.At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				if v, ok := lrs.At(k).Attributes().Get("soak.record_seq"); ok {
					seqs = append(seqs, v.Int())
				}
			}
		}
	}
	return seqs
}

func mergeNV15Seqs(a, b []int64) []int64 {
	seen := make(map[int64]struct{}, len(a)+len(b))
	out := make([]int64, 0, len(a)+len(b))
	for _, s := range a {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range b {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func queryNV15DedupCounts(ctx context.Context, t *testing.T, admin *bq.Client, fqView string, sent int64) nv15DedupStats {
	t.Helper()
	sql := fmt.Sprintf(`
WITH seqs AS (
  SELECT SAFE_CAST(JSON_VALUE(attributes, '$."soak.record_seq"') AS INT64) AS seq
  FROM `+"`%s`"+`
)
SELECT
  COUNT(*) AS row_count,
  COUNT(DISTINCT seq) AS distinct_seqs,
  COUNTIF(seq IS NULL) AS null_seq_rows,
  COUNTIF(seq IS NOT NULL AND (seq < 0 OR seq >= @sent)) AS out_of_range_seq_rows,
  MIN(seq) AS min_seq,
  MAX(seq) AS max_seq
FROM seqs
`, fqView)
	q := admin.Query(sql)
	q.Parameters = []bq.QueryParameter{
		{Name: "sent", Value: sent},
	}
	job, runErr := q.Run(ctx)
	if runErr != nil {
		t.Fatalf("dedup count query on %s: %v", fqView, runErr)
	}
	st, waitErr := job.Wait(ctx)
	if waitErr != nil {
		t.Fatalf("wait dedup count query on %s: %v", fqView, waitErr)
	}
	if stErr := st.Err(); stErr != nil {
		t.Fatalf("dedup count job status on %s: %v", fqView, stErr)
	}
	it, readErr := job.Read(ctx)
	if readErr != nil {
		t.Fatalf("read dedup counts on %s: %v", fqView, readErr)
	}
	var row struct {
		RowCount          int64        `bigquery:"row_count"`
		DistinctSeqs      int64        `bigquery:"distinct_seqs"`
		NullSeqRows       int64        `bigquery:"null_seq_rows"`
		OutOfRangeSeqRows int64        `bigquery:"out_of_range_seq_rows"`
		MinSeq            bq.NullInt64 `bigquery:"min_seq"`
		MaxSeq            bq.NullInt64 `bigquery:"max_seq"`
	}
	if nextErr := it.Next(&row); nextErr != nil {
		t.Fatalf("next dedup count row on %s: %v", fqView, nextErr)
	}
	return nv15DedupStats{
		RowCount:          row.RowCount,
		DistinctSeqs:      row.DistinctSeqs,
		NullSeqRows:       row.NullSeqRows,
		OutOfRangeSeqRows: row.OutOfRangeSeqRows,
		HasMinMax:         row.MinSeq.Valid && row.MaxSeq.Valid,
		MinSeq:            row.MinSeq.Int64,
		MaxSeq:            row.MaxSeq.Int64,
	}
}

func queryNV15RawRecordSeqCounts(ctx context.Context, t *testing.T, admin *bq.Client, fqTable string, seqs []int64) map[int64]int64 {
	t.Helper()
	sql := fmt.Sprintf(`
SELECT seq, COUNT(*) AS cnt
FROM (
  SELECT SAFE_CAST(JSON_VALUE(attributes, '$."soak.record_seq"') AS INT64) AS seq
  FROM `+"`%s`"+`
)
WHERE seq IN UNNEST(@seqs)
GROUP BY seq
`, fqTable)
	q := admin.Query(sql)
	q.Parameters = []bq.QueryParameter{
		{Name: "seqs", Value: seqs},
	}
	job, runErr := q.Run(ctx)
	if runErr != nil {
		t.Fatalf("raw seq count query on %s: %v", fqTable, runErr)
	}
	st, waitErr := job.Wait(ctx)
	if waitErr != nil {
		t.Fatalf("wait raw seq count query on %s: %v", fqTable, waitErr)
	}
	if stErr := st.Err(); stErr != nil {
		t.Fatalf("raw seq count job status on %s: %v", fqTable, stErr)
	}
	it, readErr := job.Read(ctx)
	if readErr != nil {
		t.Fatalf("read raw seq counts on %s: %v", fqTable, readErr)
	}
	out := make(map[int64]int64, len(seqs))
	for {
		var row struct {
			Seq int64 `bigquery:"seq"`
			Cnt int64 `bigquery:"cnt"`
		}
		err := it.Next(&row)
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			t.Fatalf("iterate raw seq counts on %s: %v", fqTable, err)
		}
		out[row.Seq] = row.Cnt
	}
	return out
}

// TestLivePartitionAndClusterConstraints probes NV-18 against live BigQuery:
// captures exact errors for in-place partition granularity change (DAY -> HOUR)
// and creating a table with CLUSTER BY on a JSON column.
func TestLivePartitionAndClusterConstraints(t *testing.T) {
	project, location := requireSpikeLiveBQConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	admin, _, _ := newSpikeClients(ctx, t, project, []string{bigqueryapi.BigqueryScope})
	dataset := testsupport.UniqueEphemeralDatasetID("otel_v1_spike_ddl")
	if err := testsupport.CreateOwnedEphemeralDataset(ctx, admin, dataset, location, t.Cleanup, func(err error) {
		t.Errorf("%v", err)
	}); err != nil {
		t.Fatalf("create dataset %s.%s: %v", project, dataset, err)
	}

	const dayTable = "day_partitioned_tbl"
	if err := admin.Dataset(dataset).Table(dayTable).Create(ctx, &bq.TableMetadata{
		TimePartitioning: &bq.TimePartitioning{
			Type:  bq.DayPartitioningType,
			Field: "timestamp",
		},
		Clustering: &bq.Clustering{
			Fields: []string{"service_name"},
		},
		Schema: bq.Schema{
			{Name: "timestamp", Type: bq.TimestampFieldType, Required: true},
			{Name: "service_name", Type: bq.StringFieldType, Required: true},
			{Name: "attributes", Type: bq.JSONFieldType},
		},
	}); err != nil {
		t.Fatalf("create %s: %v", dayTable, err)
	}

	// 1. Attempt in-place DAY -> HOUR partition granularity change via Tables.Patch/Update.
	md, err := admin.Dataset(dataset).Table(dayTable).Metadata(ctx)
	if err != nil {
		t.Fatalf("get metadata: %v", err)
	}
	_, updateErr := admin.Dataset(dataset).Table(dayTable).Update(ctx, bq.TableMetadataToUpdate{
		TimePartitioning: &bq.TimePartitioning{
			Type:  bq.HourPartitioningType,
			Field: "timestamp",
		},
	}, md.ETag)
	if updateErr == nil {
		t.Fatal("expected error altering partition granularity DAY -> HOUR in place, got nil")
	}
	t.Logf("NV-18a in-place DAY->HOUR Update error: %v", updateErr)

	// 2. Attempt CREATE TABLE ... CLUSTER BY attributes (JSON column).
	clusterJSONSQL := fmt.Sprintf(`
CREATE TABLE `+"`%s.%s.json_cluster_tbl`"+` (
  timestamp TIMESTAMP NOT NULL,
  attributes JSON
)
PARTITION BY DATE(timestamp)
CLUSTER BY attributes
`, project, dataset)
	_, _, clusterErr := runSpikeQuery(ctx, admin, clusterJSONSQL)
	if clusterErr == nil {
		t.Fatal("expected error clustering on JSON column, got nil")
	}
	t.Logf("NV-18b CLUSTER BY JSON column error: %v", clusterErr)
}

func runSpikeQuery(ctx context.Context, admin *bq.Client, sql string) (*bq.Job, *bq.JobStatus, error) {
	q := admin.Query(sql)
	job, err := q.Run(ctx)
	if err != nil {
		return nil, nil, err
	}
	st, err := job.Wait(ctx)
	if err != nil {
		return job, st, err
	}
	if err := st.Err(); err != nil {
		return job, st, err
	}
	return job, st, nil
}
