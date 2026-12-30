// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdhttp "net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

func jsonResponse(statusCode int, body string) *stdhttp.Response {
	return &stdhttp.Response{
		StatusCode: statusCode,
		Header:     stdhttp.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func accessDeniedJSONResponse() *stdhttp.Response {
	return jsonResponse(
		stdhttp.StatusForbidden,
		`{"error":{"code":403,"message":"Access Denied","errors":[{"reason":"accessDenied","domain":"global","message":"Access Denied"}]}}`,
	)
}

func notFoundJSONResponse() *stdhttp.Response {
	return jsonResponse(
		stdhttp.StatusNotFound,
		`{"error":{"code":404,"message":"Not found","errors":[{"reason":"notFound","domain":"global","message":"Not found"}]}}`,
	)
}

func alreadyExistsJSONResponse() *stdhttp.Response {
	return jsonResponse(
		stdhttp.StatusConflict,
		`{"error":{"code":409,"message":"Already Exists","errors":[{"reason":"duplicate","domain":"global","message":"Already Exists"}]}}`,
	)
}

func serviceUnavailableJSONResponse() *stdhttp.Response {
	return jsonResponse(
		stdhttp.StatusServiceUnavailable,
		`{"error":{"code":503,"message":"Backend Error","errors":[{"reason":"backendError","domain":"global","message":"Backend Error"}]}}`,
	)
}

func decodeJobLocation(body io.Reader) (string, error) {
	var payload struct {
		JobReference struct {
			Location string `json:"location"`
		} `json:"jobReference"`
	}
	if err := json.NewDecoder(body).Decode(&payload); err != nil {
		return "", err
	}
	return payload.JobReference.Location, nil
}

func doneJobResponse(project, location string) *stdhttp.Response {
	return jsonResponse(
		stdhttp.StatusOK,
		fmt.Sprintf(
			`{"jobReference":{"projectId":%q,"jobId":"job-1","location":%q},"status":{"state":"DONE"}}`,
			project, location,
		),
	)
}

func testAuthorizedUserCredentialsJSON() configopaque.String {
	return configopaque.String(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok"}`)
}

func TestDestinationLeastPrivilegeRunDDLLocationFromTableMetadataWhenDatasetDenied(t *testing.T) {
	t.Run("caches table metadata location and skips repeat dataset GET after 403", func(t *testing.T) {
		var mu sync.Mutex
		var datasetGets int
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel"):
						mu.Lock()
						datasetGets++
						mu.Unlock()
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel/tables/otel_spans"):
						return jsonResponse(
							stdhttp.StatusOK,
							`{"tableReference":{"projectId":"my-project","datasetId":"otel","tableId":"otel_spans"},"location":"europe-west1"}`,
						), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
						loc, err := decodeJobLocation(req.Body)
						if err != nil {
							return nil, err
						}
						mu.Lock()
						jobLocations = append(jobLocations, loc)
						mu.Unlock()
						return doneJobResponse("my-project", loc), nil
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
						if got := req.URL.Query().Get("location"); got != "europe-west1" {
							return nil, fmt.Errorf("GET job location query = %q, want europe-west1", got)
						}
						return doneJobResponse("my-project", "europe-west1"), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		admin, err := newDestinationAdmin(context.Background(), "my-project", "otel", option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newDestinationAdmin() error = %v", err)
		}
		defer func() { _ = admin.Close() }()

		if _, err := admin.DatasetMetadata(context.Background()); err == nil || !isPermissionDeniedRead(err) {
			t.Fatalf("DatasetMetadata() error = %v, want 403 permission denied", err)
		}
		md, err := admin.TableMetadata(context.Background(), "otel_spans")
		if err != nil {
			t.Fatalf("TableMetadata() error = %v", err)
		}
		if md.Location != "europe-west1" {
			t.Fatalf("TableMetadata().Location = %q, want europe-west1", md.Location)
		}

		for i := range 2 {
			if err := admin.RunDDL(context.Background(), "CREATE SEARCH INDEX idx ON otel.otel_spans(ALL COLUMNS)"); err != nil {
				t.Fatalf("RunDDL() call %d error = %v", i+1, err)
			}
		}

		mu.Lock()
		defer mu.Unlock()
		if datasetGets != 1 {
			t.Errorf("dataset GET count = %d, want 1 (no redundant probe in RunDDL)", datasetGets)
		}
		if !slices.Equal(jobLocations, []string{"europe-west1", "europe-west1"}) {
			t.Errorf("jobs.insert jobReference.location = %v, want [europe-west1 europe-west1]", jobLocations)
		}
	})

	t.Run("suppresses repeat dataset GET when RunDDL observes 403 and uses fallback", func(t *testing.T) {
		var mu sync.Mutex
		var datasetGets int
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel"):
						mu.Lock()
						datasetGets++
						mu.Unlock()
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
						loc, err := decodeJobLocation(req.Body)
						if err != nil {
							return nil, err
						}
						mu.Lock()
						jobLocations = append(jobLocations, loc)
						mu.Unlock()
						return doneJobResponse("my-project", loc), nil
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
						return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		admin, err := newDestinationAdmin(context.Background(), "my-project", "otel", option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newDestinationAdmin() error = %v", err)
		}
		defer func() { _ = admin.Close() }()

		wrapped := withPerCallTimeout(admin, time.Second)
		setDestinationFallbackLocation(wrapped, "europe-west1")

		for i := range 2 {
			if err := wrapped.RunDDL(context.Background(), "CREATE OR REPLACE TABLE FUNCTION otel.f() AS (SELECT 1)"); err != nil {
				t.Fatalf("RunDDL() call %d error = %v", i+1, err)
			}
		}

		mu.Lock()
		defer mu.Unlock()
		if datasetGets != 1 {
			t.Errorf("dataset GET count = %d, want 1 (RunDDL should latch 403)", datasetGets)
		}
		if !slices.Equal(jobLocations, []string{"europe-west1", "europe-west1"}) {
			t.Errorf("jobs.insert jobReference.location = %v, want [europe-west1 europe-west1]", jobLocations)
		}
	})

	t.Run("transient 503 on DatasetMetadata does not latch denial and later 200 OK caches location", func(t *testing.T) {
		var mu sync.Mutex
		var datasetGets int
		var jobLocations []string
		firstCtx, cancelFirst := context.WithCancel(context.Background())
		defer cancelFirst()

		origHTTP := newBigQueryHTTPClient
		t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel"):
						mu.Lock()
						datasetGets++
						call := datasetGets
						mu.Unlock()
						if call == 1 {
							// Cancel the first DatasetMetadata context so the BigQuery
							// client surfaces the 503 instead of retrying internally
							// inside the same call.
							cancelFirst()
							return serviceUnavailableJSONResponse(), nil
						}
						return jsonResponse(
							stdhttp.StatusOK,
							`{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"europe-west1"}`,
						), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
						loc, err := decodeJobLocation(req.Body)
						if err != nil {
							return nil, err
						}
						mu.Lock()
						jobLocations = append(jobLocations, loc)
						mu.Unlock()
						return doneJobResponse("my-project", loc), nil
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
						return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		admin, err := newDestinationAdmin(context.Background(), "my-project", "otel", option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newDestinationAdmin() error = %v", err)
		}
		defer func() { _ = admin.Close() }()

		wrapped := withPerCallTimeout(admin, time.Second)
		// Configure a distinct fallback to prove RunDDL re-probes DatasetMetadata
		// after a transient 503 instead of latching denial and using the fallback.
		setDestinationFallbackLocation(wrapped, "US")

		_, err = wrapped.DatasetMetadata(firstCtx)
		var gErr *googleapi.Error
		if !errors.As(err, &gErr) || gErr.Code != stdhttp.StatusServiceUnavailable {
			t.Fatalf("DatasetMetadata() error = %v, want wrapped 503 Service Unavailable", err)
		}
		if isPermissionDeniedRead(err) {
			t.Fatalf("isPermissionDeniedRead(%v) = true, want false for 503", err)
		}
		for i := range 2 {
			if err := wrapped.RunDDL(context.Background(), "CREATE SEARCH INDEX idx ON otel.otel_spans(ALL COLUMNS)"); err != nil {
				t.Fatalf("RunDDL() call %d error = %v", i+1, err)
			}
		}

		mu.Lock()
		defer mu.Unlock()
		if datasetGets != 2 {
			t.Errorf("dataset GET count = %d, want 2 (503 retry + cached 200 OK)", datasetGets)
		}
		if !slices.Equal(jobLocations, []string{"europe-west1", "europe-west1"}) {
			t.Errorf("jobs.insert jobReference.location = %v, want [europe-west1 europe-west1]", jobLocations)
		}
	})
}

func TestDestinationLeastPrivilegeRunDDLFallbackLocationScoping(t *testing.T) {
	t.Run("static start applies configured location fallback on first boot with 403 dataset GET", func(t *testing.T) {
		var mu sync.Mutex
		var datasetGets int
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		origWriter := newManagedWriterClient
		t.Cleanup(func() {
			newBigQueryHTTPClient = origHTTP
			newManagedWriterClient = origWriter
		})

		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel"):
						mu.Lock()
						datasetGets++
						mu.Unlock()
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel/tables/otel_spans"):
						return notFoundJSONResponse(), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel/tables"):
						return jsonResponse(stdhttp.StatusOK, `{"tableReference":{"projectId":"my-project","datasetId":"otel","tableId":"ok"}}`), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
						loc, err := decodeJobLocation(req.Body)
						if err != nil {
							return nil, err
						}
						mu.Lock()
						jobLocations = append(jobLocations, loc)
						mu.Unlock()
						return doneJobResponse("my-project", loc), nil
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
						return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		stopAfterPrepare := errors.New("stop after prepare")
		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return nil, stopAfterPrepare
		}

		cfg := validConfig()
		cfg.Location = "europe-west1"
		cfg.Credentials.JSON = testAuthorizedUserCredentialsJSON()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.SearchIndexes = true
		cfg.AutoCreate.CompanionViews = false
		cfg.AutoCreate.CompanionTVFs = false

		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		err := e.start(context.Background(), nil)
		if !errors.Is(err, stopAfterPrepare) {
			t.Fatalf("start() error = %v, want stopAfterPrepare sentinel", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if datasetGets != 1 {
			t.Errorf("dataset GET count = %d, want 1", datasetGets)
		}
		if !slices.Equal(jobLocations, []string{"europe-west1"}) {
			t.Errorf("jobs.insert jobReference.location = %v, want [europe-west1]", jobLocations)
		}
	})

	t.Run("routed preparation uses fallback only for static dataset and never foreign datasets", func(t *testing.T) {
		type routedCase struct {
			name          string
			dest          bqi.DestinationKey
			tableExists   bool
			tableLocation string
			wantLocation  string
		}
		cases := []routedCase{
			{
				name:         "routed target matching static dataset inherits configured fallback",
				dest:         bqi.DestinationKey{Project: "my-project", Dataset: "otel", Table: "spans_a"},
				tableExists:  false,
				wantLocation: "europe-west1",
			},
			{
				name:         "foreign dataset does not inherit static location fallback",
				dest:         bqi.DestinationKey{Project: "my-project", Dataset: "tenant_eu", Table: "spans_a"},
				tableExists:  false,
				wantLocation: "",
			},
			{
				name:         "cross-project same dataset name does not inherit static location fallback",
				dest:         bqi.DestinationKey{Project: "other-project", Dataset: "otel", Table: "spans_a"},
				tableExists:  false,
				wantLocation: "",
			},
			{
				name:         "case-differing dataset name does not inherit static location fallback",
				dest:         bqi.DestinationKey{Project: "my-project", Dataset: "OTEL", Table: "spans_a"},
				tableExists:  false,
				wantLocation: "",
			},
			{
				name:          "foreign dataset uses its own table metadata location when readable",
				dest:          bqi.DestinationKey{Project: "my-project", Dataset: "tenant_jp", Table: "spans_a"},
				tableExists:   true,
				tableLocation: "asia-northeast1",
				wantLocation:  "asia-northeast1",
			},
		}

		spansBQSchema, err := schema.ToBigQuery(schema.SpansTableSchema())
		if err != nil {
			t.Fatalf("schema.ToBigQuery() error = %v", err)
		}
		spansFieldsJSON, err := spansBQSchema.ToJSONFields()
		if err != nil {
			t.Fatalf("ToJSONFields() error = %v", err)
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var mu sync.Mutex
				var datasetGets int
				var jobLocations []string

				origHTTP := newBigQueryHTTPClient
				t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
				newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
					client := &stdhttp.Client{
						Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
							dsPath := fmt.Sprintf("/projects/%s/datasets/%s", tc.dest.Project, tc.dest.Dataset)
							tablePath := fmt.Sprintf("%s/tables/%s", dsPath, tc.dest.Table)
							switch {
							case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, dsPath):
								mu.Lock()
								datasetGets++
								mu.Unlock()
								return accessDeniedJSONResponse(), nil
							case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, tablePath):
								if !tc.tableExists {
									return notFoundJSONResponse(), nil
								}
								body := fmt.Sprintf(
									`{"tableReference":{"projectId":%q,"datasetId":%q,"tableId":%q},"location":%q,"schema":{"fields":%s}}`,
									tc.dest.Project, tc.dest.Dataset, tc.dest.Table, tc.tableLocation, string(spansFieldsJSON),
								)
								return jsonResponse(stdhttp.StatusOK, body), nil
							case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, dsPath+"/tables"):
								body := fmt.Sprintf(
									`{"tableReference":{"projectId":%q,"datasetId":%q,"tableId":%q}}`,
									tc.dest.Project, tc.dest.Dataset, tc.dest.Table,
								)
								return jsonResponse(stdhttp.StatusOK, body), nil
							case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, fmt.Sprintf("/projects/%s/jobs", tc.dest.Project)):
								loc, err := decodeJobLocation(req.Body)
								if err != nil {
									return nil, err
								}
								mu.Lock()
								jobLocations = append(jobLocations, loc)
								mu.Unlock()
								return doneJobResponse(tc.dest.Project, loc), nil
							case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, fmt.Sprintf("/projects/%s/jobs/", tc.dest.Project)):
								return doneJobResponse(tc.dest.Project, req.URL.Query().Get("location")), nil
							default:
								return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
							}
						}),
					}
					return client, &stdhttp.Transport{}, nil
				}

				cfg := validConfig()
				cfg.Project = "my-project"
				cfg.Dataset = "otel"
				cfg.Location = "europe-west1"
				cfg.Credentials.JSON = testAuthorizedUserCredentialsJSON()
				cfg.AutoCreate.Tables = true
				cfg.AutoCreate.SearchIndexes = true

				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				validated, deferred, err := e.prepareRoutedDestination(context.Background(), tc.dest)
				if err != nil {
					t.Fatalf("prepareRoutedDestination() error = %v", err)
				}
				if !validated || deferred {
					t.Fatalf("prepareRoutedDestination() = (validated=%v, deferred=%v), want (true, false)", validated, deferred)
				}

				mu.Lock()
				defer mu.Unlock()
				if datasetGets != 1 {
					t.Errorf("dataset GET count = %d, want 1", datasetGets)
				}
				if !slices.Equal(jobLocations, []string{tc.wantLocation}) {
					t.Errorf("jobs.insert jobReference.location = %v, want [%q]", jobLocations, tc.wantLocation)
				}
			})
		}
	})
}

func TestDestinationLeastPrivilegeCreateDatasetLocationCaching(t *testing.T) {
	t.Run("caches location on CreateDataset success without extra dataset GET", func(t *testing.T) {
		var mu sync.Mutex
		var datasetGets int
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets"):
						return jsonResponse(stdhttp.StatusOK, `{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"asia-northeast1"}`), nil
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel"):
						mu.Lock()
						datasetGets++
						mu.Unlock()
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
						loc, err := decodeJobLocation(req.Body)
						if err != nil {
							return nil, err
						}
						mu.Lock()
						jobLocations = append(jobLocations, loc)
						mu.Unlock()
						return doneJobResponse("my-project", loc), nil
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
						return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		admin, err := newDestinationAdmin(context.Background(), "my-project", "otel", option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newDestinationAdmin() error = %v", err)
		}
		defer func() { _ = admin.Close() }()

		if err := admin.CreateDataset(context.Background(), &bq.DatasetMetadata{Location: "asia-northeast1"}); err != nil {
			t.Fatalf("CreateDataset() error = %v", err)
		}
		if err := admin.RunDDL(context.Background(), "CREATE SEARCH INDEX idx ON otel.otel_spans(ALL COLUMNS)"); err != nil {
			t.Fatalf("RunDDL() error = %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if datasetGets != 0 {
			t.Errorf("dataset GET count = %d, want 0", datasetGets)
		}
		if !slices.Equal(jobLocations, []string{"asia-northeast1"}) {
			t.Errorf("jobs.insert jobReference.location = %v, want [asia-northeast1]", jobLocations)
		}
	})

	t.Run("CreateDataset 409 prefers readable winner location and falls back only when GET is denied", func(t *testing.T) {
		for _, denyGET := range []bool{false, true} {
			name := "readable_winner_wins"
			wantLoc := "EU"
			if denyGET {
				name = "denied_get_uses_fallback"
				wantLoc = "US"
			}
			t.Run(name, func(t *testing.T) {
				var mu sync.Mutex
				var datasetGets int
				var jobLocations []string

				origHTTP := newBigQueryHTTPClient
				t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
				newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
					client := &stdhttp.Client{
						Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
							switch {
							case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets"):
								return alreadyExistsJSONResponse(), nil
							case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel"):
								mu.Lock()
								datasetGets++
								mu.Unlock()
								if denyGET {
									return accessDeniedJSONResponse(), nil
								}
								return jsonResponse(stdhttp.StatusOK, `{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"EU"}`), nil
							case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
								loc, err := decodeJobLocation(req.Body)
								if err != nil {
									return nil, err
								}
								mu.Lock()
								jobLocations = append(jobLocations, loc)
								mu.Unlock()
								return doneJobResponse("my-project", loc), nil
							case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
								return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
							default:
								return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
							}
						}),
					}
					return client, &stdhttp.Transport{}, nil
				}

				admin, err := newDestinationAdmin(context.Background(), "my-project", "otel", option.WithoutAuthentication())
				if err != nil {
					t.Fatalf("newDestinationAdmin() error = %v", err)
				}
				defer func() { _ = admin.Close() }()

				if err := admin.CreateDataset(context.Background(), &bq.DatasetMetadata{Location: "US"}); !isAlreadyExists(err) {
					t.Fatalf("CreateDataset() error = %v, want 409 alreadyExists", err)
				}
				for i := range 2 {
					if err := admin.RunDDL(context.Background(), "CREATE SEARCH INDEX idx ON otel.otel_spans(ALL COLUMNS)"); err != nil {
						t.Fatalf("RunDDL() call %d error = %v", i+1, err)
					}
				}

				mu.Lock()
				defer mu.Unlock()
				if datasetGets != 1 {
					t.Errorf("dataset GET count = %d, want 1", datasetGets)
				}
				if !slices.Equal(jobLocations, []string{wantLoc, wantLoc}) {
					t.Errorf("jobs.insert jobReference.location = %v, want [%s %s]", jobLocations, wantLoc, wantLoc)
				}
			})
		}
	})

	t.Run("TableMetadata authoritative location overrides CreateDataset location", func(t *testing.T) {
		var mu sync.Mutex
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets"):
						return jsonResponse(stdhttp.StatusOK, `{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`), nil
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel/tables/otel_spans"):
						return jsonResponse(stdhttp.StatusOK, `{"tableReference":{"projectId":"my-project","datasetId":"otel","tableId":"otel_spans"},"location":"europe-west1"}`), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
						loc, err := decodeJobLocation(req.Body)
						if err != nil {
							return nil, err
						}
						mu.Lock()
						jobLocations = append(jobLocations, loc)
						mu.Unlock()
						return doneJobResponse("my-project", loc), nil
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
						return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		admin, err := newDestinationAdmin(context.Background(), "my-project", "otel", option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newDestinationAdmin() error = %v", err)
		}
		defer func() { _ = admin.Close() }()

		if err := admin.CreateDataset(context.Background(), &bq.DatasetMetadata{Location: "US"}); err != nil {
			t.Fatalf("CreateDataset() error = %v", err)
		}
		if _, err := admin.TableMetadata(context.Background(), "otel_spans"); err != nil {
			t.Fatalf("TableMetadata() error = %v", err)
		}
		if err := admin.RunDDL(context.Background(), "CREATE SEARCH INDEX idx ON otel.otel_spans(ALL COLUMNS)"); err != nil {
			t.Fatalf("RunDDL() error = %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(jobLocations, []string{"europe-west1"}) {
			t.Errorf("jobs.insert jobReference.location = %v, want [europe-west1]", jobLocations)
		}
	})
}

func TestDestinationLeastPrivilegeConcurrentLocationAccess(t *testing.T) {
	origHTTP := newBigQueryHTTPClient
	t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })

	var datasetCalls atomic.Int32
	newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
		client := &stdhttp.Client{
			Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
				switch {
				case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel"):
					if datasetCalls.Add(1)%2 == 1 {
						return accessDeniedJSONResponse(), nil
					}
					return jsonResponse(stdhttp.StatusOK, `{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"europe-west1"}`), nil
				case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets"):
					return alreadyExistsJSONResponse(), nil
				case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel/tables/otel_spans"):
					return jsonResponse(stdhttp.StatusOK, `{"tableReference":{"projectId":"my-project","datasetId":"otel","tableId":"otel_spans"},"location":"europe-west1"}`), nil
				case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
					loc, err := decodeJobLocation(req.Body)
					if err != nil {
						return nil, err
					}
					return doneJobResponse("my-project", loc), nil
				case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
					return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
				default:
					return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
				}
			}),
		}
		return client, &stdhttp.Transport{}, nil
	}

	admin, err := newDestinationAdmin(context.Background(), "my-project", "otel", option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("newDestinationAdmin() error = %v", err)
	}
	defer func() { _ = admin.Close() }()

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for range 4 {
		wg.Add(4)
		go func() {
			defer wg.Done()
			setDestinationFallbackLocation(admin, "europe-west1")
		}()
		go func() {
			defer wg.Done()
			_, _ = admin.DatasetMetadata(context.Background())
		}()
		go func() {
			defer wg.Done()
			if _, err := admin.TableMetadata(context.Background(), "otel_spans"); err != nil {
				errCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			_ = admin.CreateDataset(context.Background(), &bq.DatasetMetadata{Location: "US"})
			if err := admin.RunDDL(context.Background(), "CREATE SEARCH INDEX idx ON otel.otel_spans(ALL COLUMNS)"); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("concurrent admin operation failed: %v", err)
	}
}

func TestDestinationLeastPrivilegeQuarantine409UnreadableMetadata(t *testing.T) {
	t.Run("defers when initial probe and post-409 re-read are both 403", func(t *testing.T) {
		core, logs := observer.New(zap.WarnLevel)
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.Quarantine.Enabled = true
		cfg.Quarantine.Table = "otel_quarantine"

		admin := &fakeDestinationAdmin{
			tableSequenceByID: map[string][]fakeTableMetadataResponse{
				"otel_quarantine": {
					{err: forbidden()},
					{err: forbidden()},
				},
			},
			createErrByID: map[string]error{
				"otel_quarantine": alreadyExists(),
			},
		}

		e := newSignalExporter(component.TelemetrySettings{Logger: zap.New(core)}, cfg, cfg.Traces.Table, schema.SpansTableSchema())
		if err := e.prepareQuarantineTable(context.Background(), admin); err != nil {
			t.Fatalf("prepareQuarantineTable() error = %v, want nil deferral", err)
		}

		foundWarn := false
		for _, entry := range logs.All() {
			if strings.Contains(entry.Message, "quarantine table already exists and metadata remains unreadable") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Errorf("expected deferral warning log, got %v", logs.All())
		}
	})

	t.Run("fails when post-409 re-read returns context canceled", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.Quarantine.Enabled = true
		cfg.Quarantine.Table = "otel_quarantine"

		admin := &fakeDestinationAdmin{
			tableSequenceByID: map[string][]fakeTableMetadataResponse{
				"otel_quarantine": {
					{err: forbidden()},
					{err: context.Canceled},
				},
			},
			createErrByID: map[string]error{
				"otel_quarantine": alreadyExists(),
			},
		}

		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		err := e.prepareQuarantineTable(context.Background(), admin)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("prepareQuarantineTable() error = %v, want context.Canceled", err)
		}
		if !strings.Contains(err.Error(), "validating concurrently created quarantine table") {
			t.Fatalf("prepareQuarantineTable() error = %q, want concurrent validation wrapper", err)
		}
	})

	t.Run("fails strictly when initial probe was 404 NotFound and post-409 re-read is 403", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.Quarantine.Enabled = true
		cfg.Quarantine.Table = "otel_quarantine"

		admin := &fakeDestinationAdmin{
			tableSequenceByID: map[string][]fakeTableMetadataResponse{
				"otel_quarantine": {
					{err: notFound()},
					{err: forbidden()},
				},
			},
			createErrByID: map[string]error{
				"otel_quarantine": alreadyExists(),
			},
		}

		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		err := e.prepareQuarantineTable(context.Background(), admin)
		if err == nil || !strings.Contains(err.Error(), "validating concurrently created quarantine table") {
			t.Fatalf("prepareQuarantineTable() error = %v, want strict post-404 concurrent validation failure", err)
		}
	})

	t.Run("fails with 404 when table vanishes between 409 and follow-up TableMetadata read", func(t *testing.T) {
		core, logs := observer.New(zap.WarnLevel)
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.Quarantine.Enabled = true
		cfg.Quarantine.Table = "otel_quarantine"

		admin := &fakeDestinationAdmin{
			tableSequenceByID: map[string][]fakeTableMetadataResponse{
				"otel_quarantine": {
					{err: forbidden()},
					{err: notFound()},
				},
			},
			createErrByID: map[string]error{
				"otel_quarantine": alreadyExists(),
			},
		}

		e := newSignalExporter(component.TelemetrySettings{Logger: zap.New(core)}, cfg, cfg.Traces.Table, schema.SpansTableSchema())
		err := e.prepareQuarantineTable(context.Background(), admin)
		if err == nil || !isNotFound(err) {
			t.Fatalf("prepareQuarantineTable() error = %v, want wrapped 404 NotFound", err)
		}
		if !strings.Contains(err.Error(), "validating concurrently created quarantine table") {
			t.Fatalf("prepareQuarantineTable() error = %q, want concurrent validation wrapper", err)
		}
		for _, entry := range logs.All() {
			if strings.Contains(entry.Message, "quarantine table already exists and metadata remains unreadable") {
				t.Errorf("unexpected deferral warning log for vanished 404 quarantine table: %v", entry.Message)
			}
		}
	})
}

func TestDestinationLeastPrivilegeSignalTable409UnreadableMetadata(t *testing.T) {
	newSpansAdmin := func(secondReadErr error) *fakeDestinationAdmin {
		return &fakeDestinationAdmin{
			datasetMetadataErr: forbidden(),
			tableSequenceByID: map[string][]fakeTableMetadataResponse{
				"otel_spans": {
					{err: forbidden()},
					{err: secondReadErr},
				},
			},
			tableMetadataByID: map[string]fakeTableMetadataResponse{
				"otel_logs_dedup":    {metadata: &bq.TableMetadata{ViewQuery: "SELECT 1"}},
				"otel_metrics_dedup": {metadata: &bq.TableMetadata{ViewQuery: "SELECT 1"}},
			},
			createErrByID: map[string]error{
				"otel_spans": alreadyExists(),
			},
		}
	}

	t.Run("defers on 403-409-403 and skips unprunable views unless AllowUnprunableViews is true", func(t *testing.T) {
		unprunableViews := []string{
			schema.GenAIAgentTrajectoryViewName,
			schema.GenAILogsViewName,
			schema.GenAIMetricExemplarsViewName,
		}

		for _, allowUnprunable := range []bool{false, true} {
			name := "skip_unprunable_views"
			if allowUnprunable {
				name = "allow_unprunable_views"
			}
			t.Run(name, func(t *testing.T) {
				core, logs := observer.New(zap.WarnLevel)
				cfg := validConfig()
				cfg.AutoCreate.Tables = true
				cfg.AutoCreate.CompanionViews = true
				cfg.AutoCreate.AllowUnprunableViews = allowUnprunable
				// Explicitly false to prove skipping is driven by unreadable
				// span metadata rather than traces.require_partition_filter.
				cfg.Traces.RequirePartitionFilter = false

				admin := newSpansAdmin(forbidden())
				e := newSignalExporter(component.TelemetrySettings{Logger: zap.New(core)}, cfg, cfg.Traces.Table, schema.SpansTableSchema())

				validated, deferred, err := e.prepareSignalDestinationWithOutcome(context.Background(), admin, false)
				if err != nil {
					t.Fatalf("prepareSignalDestinationWithOutcome() error = %v", err)
				}
				if validated || !deferred {
					t.Fatalf("outcome = (validated=%v, deferred=%v), want (false, true)", validated, deferred)
				}

				if _, ok := admin.createdTables[schema.GenAISpansViewName]; !ok {
					t.Errorf("expected prunable view %s to be created", schema.GenAISpansViewName)
				}
				if _, ok := admin.createdTables[schema.GenAIMetricsViewName]; !ok {
					t.Errorf("expected peer metric view %s to be created", schema.GenAIMetricsViewName)
				}

				for _, view := range unprunableViews {
					_, created := admin.createdTables[view]
					if allowUnprunable && !created {
						t.Errorf("expected unprunable view %s to be created when allow_unprunable_views=true", view)
					}
					if !allowUnprunable && created {
						t.Errorf("unprunable view %s must be skipped when span metadata is unreadable", view)
					}
				}

				var sawDeferWarn, sawSkipViewWarn bool
				for _, entry := range logs.All() {
					if strings.Contains(entry.Message, "destination table already exists and metadata remains unreadable") {
						sawDeferWarn = true
					}
					if strings.Contains(entry.Message, "span table metadata is unreadable; skipping companion view") {
						sawSkipViewWarn = true
					}
				}
				if !sawDeferWarn {
					t.Errorf("expected post-409 deferral warning log, got %v", logs.All())
				}
				if !allowUnprunable && !sawSkipViewWarn {
					t.Errorf("expected unreadable span view skip warning log, got %v", logs.All())
				}
				if allowUnprunable && sawSkipViewWarn {
					t.Errorf("unexpected unreadable span view skip warning when allow_unprunable_views=true")
				}
			})
		}
	})

	t.Run("strict routed mode defers on 403 and fails on transient 503 after 409", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.CompanionViews = false

		admin403 := newSpansAdmin(forbidden())
		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		validated, deferred, err := e.prepareSignalDestinationWithOutcome(context.Background(), admin403, true)
		if err != nil {
			t.Fatalf("strict mode 403-409-403 error = %v, want nil deferral", err)
		}
		if validated || !deferred {
			t.Fatalf("strict mode 403-409-403 outcome = (validated=%v, deferred=%v), want (false, true)", validated, deferred)
		}

		transient503 := &googleapi.Error{Code: stdhttp.StatusServiceUnavailable, Message: "backend unavailable"}
		admin503 := newSpansAdmin(transient503)
		validated, deferred, err = e.prepareSignalDestinationWithOutcome(context.Background(), admin503, true)
		if err == nil || !strings.Contains(err.Error(), "validating concurrently created destination table") {
			t.Fatalf("strict mode 403-409-503 error = %v, want concurrent validation error", err)
		}
		if validated || deferred {
			t.Fatalf("strict mode 403-409-503 outcome = (validated=%v, deferred=%v), want (false, false)", validated, deferred)
		}
	})

	t.Run("context deadline exceeded on post-409 re-read fails promptly", func(t *testing.T) {
		for _, strict := range []bool{false, true} {
			cfg := validConfig()
			cfg.AutoCreate.Tables = true
			admin := newSpansAdmin(context.DeadlineExceeded)
			e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
			validated, deferred, err := e.prepareSignalDestinationWithOutcome(context.Background(), admin, strict)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("strict=%v error = %v, want context.DeadlineExceeded", strict, err)
			}
			if validated || deferred {
				t.Fatalf("strict=%v outcome = (validated=%v, deferred=%v), want (false, false)", strict, validated, deferred)
			}
		}
	})

	t.Run("initial 404 NotFound followed by 409 and 403 still fails strictly", func(t *testing.T) {
		cfg := validConfig()
		cfg.AutoCreate.Tables = true
		admin := &fakeDestinationAdmin{
			datasetMetadata: &bq.DatasetMetadata{},
			tableSequenceByID: map[string][]fakeTableMetadataResponse{
				"otel_spans": {
					{err: notFound()},
					{err: forbidden()},
				},
			},
			createErrByID: map[string]error{
				"otel_spans": alreadyExists(),
			},
		}
		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		validated, deferred, err := e.prepareSignalDestinationWithOutcome(context.Background(), admin, false)
		if err == nil || !strings.Contains(err.Error(), "validating concurrently created destination table") {
			t.Fatalf("404-409-403 error = %v, want strict concurrent validation failure", err)
		}
		if validated || deferred {
			t.Fatalf("404-409-403 outcome = (validated=%v, deferred=%v), want (false, false)", validated, deferred)
		}
	})

	t.Run("fails with retryable 404 when table vanishes between 409 and follow-up TableMetadata read", func(t *testing.T) {
		for _, initial := range []struct {
			name string
			err  error
		}{
			{name: "initial_403", err: forbidden()},
			{name: "initial_404", err: notFound()},
		} {
			for _, strict := range []bool{false, true} {
				for _, dsDenied := range []bool{false, true} {
					name := fmt.Sprintf("%s_strict=%v_dsDenied=%v", initial.name, strict, dsDenied)
					t.Run(name, func(t *testing.T) {
						core, logs := observer.New(zap.WarnLevel)
						cfg := validConfig()
						cfg.AutoCreate.Tables = true
						admin := &fakeDestinationAdmin{
							tableSequenceByID: map[string][]fakeTableMetadataResponse{
								"otel_spans": {
									{err: initial.err},
									{err: notFound()},
								},
							},
							createErrByID: map[string]error{
								"otel_spans": alreadyExists(),
							},
						}
						if dsDenied {
							admin.datasetMetadataErr = forbidden()
						} else {
							admin.datasetMetadata = &bq.DatasetMetadata{}
						}
						e := newSignalExporter(component.TelemetrySettings{Logger: zap.New(core)}, cfg, cfg.Traces.Table, schema.SpansTableSchema())
						validated, deferred, err := e.prepareSignalDestinationWithOutcome(context.Background(), admin, strict)
						if err == nil || !isNotFound(err) {
							t.Fatalf("prepareSignalDestinationWithOutcome() error = %v, want wrapped 404 NotFound", err)
						}
						if !strings.Contains(err.Error(), "validating concurrently created destination table") {
							t.Fatalf("prepareSignalDestinationWithOutcome() error = %q, want concurrent validation wrapper", err)
						}
						if validated || deferred {
							t.Fatalf("outcome = (validated=%v, deferred=%v), want (false, false)", validated, deferred)
						}
						perm, label := classifyDestinationPrepareError(err)
						if perm || label != bqi.LabelUnavailable {
							t.Fatalf("classifyDestinationPrepareError(err) = (permanent=%v, label=%q), want (false, %q)", perm, label, bqi.LabelUnavailable)
						}
						for _, entry := range logs.All() {
							if strings.Contains(entry.Message, "destination table already exists and metadata remains unreadable") {
								t.Errorf("unexpected deferral warning log for vanished 404 destination table: %v", entry.Message)
							}
						}
					})
				}
			}
		}
	})

	t.Run("routed retry recreates table without poisoning destNegCache when post-409 table vanishes with readable dataset", func(t *testing.T) {
		for _, initial := range []struct {
			name string
			err  error
		}{
			{name: "initial_403", err: forbidden()},
			{name: "initial_404", err: notFound()},
		} {
			t.Run(initial.name, func(t *testing.T) {
				origAdmin := newDestinationAdmin
				t.Cleanup(func() { newDestinationAdmin = origAdmin })

				var tblMetaCalls, createCalls atomic.Int32
				newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
					return &routingFakeAdmin{
						key: project + "." + dataset,
						onTableMetadata: func(id string) (*bq.TableMetadata, error) {
							if id != "spans_a" {
								return nil, notFound()
							}
							switch tblMetaCalls.Add(1) {
							case 1:
								return nil, initial.err
							case 2:
								return nil, notFound()
							default:
								return nil, initial.err
							}
						},
						onCreateTable: func(id string, _ *bq.TableMetadata) error {
							if id == "spans_a" && createCalls.Add(1) == 1 {
								return alreadyExists()
							}
							return nil
						},
					}, nil
				}

				cfg := routingTestConfig(false, true)
				cfg.AutoCreate.Dataset = false
				cfg.AutoCreate.Tables = true
				if err := cfg.Validate(); err != nil {
					t.Fatalf("cfg.Validate(): %v", err)
				}

				exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
				if err != nil {
					t.Fatalf("newTracesExporter(): %v", err)
				}
				enc, err := protoenc.New(exp.schema)
				if err != nil {
					t.Fatalf("protoenc.New(): %v", err)
				}
				exp.enc = enc
				fr := newFakeSignalRouter()
				exp.router = fr
				exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
				t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

				destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

				err1 := exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
				if err1 == nil {
					t.Fatal("attempt 1 pushTraceData() = nil, want retryable post-409 404 error")
				}
				if !isNotFound(err1) {
					t.Fatalf("attempt 1 error = %v, want wrapped 404 NotFound", err1)
				}
				if consumererror.IsPermanent(err1) {
					t.Fatalf("attempt 1 error = %v must be retryable, not permanent", err1)
				}
				if gotRows := fr.rowCount(destA); gotRows != 0 {
					t.Fatalf("attempt 1 rowCount = %d, want 0", gotRows)
				}

				exp.destReadyMu.Lock()
				_, negCached := exp.destNegCache[destA]
				exp.destReadyMu.Unlock()
				if negCached {
					t.Fatal("post-409 vanished 404 with readable dataset must not poison destNegCache")
				}

				if err2 := exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)); err2 != nil {
					t.Fatalf("attempt 2 pushTraceData() = %v, want nil after recreating table", err2)
				}
				if gotCreates := createCalls.Load(); gotCreates != 2 {
					t.Fatalf("createCalls = %d, want 2 (initial 409 + retry recreate)", gotCreates)
				}
				if gotMeta := tblMetaCalls.Load(); gotMeta != 3 {
					t.Fatalf("tblMetaCalls = %d, want 3 (initial + post-409 + retry initial)", gotMeta)
				}
				if gotRows := fr.rowCount(destA); gotRows != 1 {
					t.Fatalf("attempt 2 rowCount = %d, want 1", gotRows)
				}
			})
		}
	})
}

func TestDestinationFirstBootRegionalLocationAndRoutingCache(t *testing.T) {
	regionalJobHandler := func(
		project, wantLoc string,
		mu *sync.Mutex,
		jobLocations *[]string,
	) func(req *stdhttp.Request) (*stdhttp.Response, error) {
		return func(req *stdhttp.Request) (*stdhttp.Response, error) {
			loc, err := decodeJobLocation(req.Body)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			*jobLocations = append(*jobLocations, loc)
			mu.Unlock()
			if loc != wantLoc {
				return jsonResponse(
					stdhttp.StatusNotFound,
					fmt.Sprintf(
						`{"error":{"code":404,"message":"Not found: Dataset %s was not found in location %s","errors":[{"reason":"notFound","domain":"global","message":"Not found"}]}}`,
						project, loc,
					),
				), nil
			}
			return doneJobResponse(project, loc), nil
		}
	}

	t.Run("routed foreign regional tenant first boot discovers location from CreateTable without poisoning destNegCache", func(t *testing.T) {
		var mu sync.Mutex
		var datasetGets, tableGets int
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
		handleJob := regionalJobHandler("tenant-a-proj", "europe-west1", &mu, &jobLocations)

		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/tenant-a-proj/datasets/otel_a"):
						mu.Lock()
						datasetGets++
						mu.Unlock()
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/tenant-a-proj/datasets/otel_a/tables/spans_a"):
						mu.Lock()
						tableGets++
						mu.Unlock()
						return notFoundJSONResponse(), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/tenant-a-proj/datasets/otel_a/tables"):
						return jsonResponse(
							stdhttp.StatusOK,
							`{"tableReference":{"projectId":"tenant-a-proj","datasetId":"otel_a","tableId":"spans_a"},"location":"europe-west1"}`,
						), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/tenant-a-proj/jobs"):
						return handleJob(req)
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/tenant-a-proj/jobs/"):
						return doneJobResponse("tenant-a-proj", req.URL.Query().Get("location")), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		cfg := routingTestConfig(false, true)
		cfg.Location = "US"
		cfg.Credentials.JSON = testAuthorizedUserCredentialsJSON()
		cfg.AutoCreate.Dataset = false
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.SearchIndexes = true
		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate(): %v", err)
		}

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		if err != nil {
			t.Fatalf("newTracesExporter(): %v", err)
		}
		enc, err := protoenc.New(exp.schema)
		if err != nil {
			t.Fatalf("protoenc.New(): %v", err)
		}
		exp.enc = enc
		fr := newFakeSignalRouter()
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
		if err := exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1)); err != nil {
			t.Fatalf("pushTraceData() error = %v, want nil", err)
		}

		exp.destReadyMu.Lock()
		ready := exp.destReady[destA]
		_, negCached := exp.destNegCache[destA]
		exp.destReadyMu.Unlock()
		if !ready {
			t.Fatal("expected destReady[destA] = true after first-boot regional prepare")
		}
		if negCached {
			t.Fatal("destNegCache[destA] must not be populated")
		}
		if got := fr.rowCount(destA); got != 1 {
			t.Fatalf("rowCount(destA) = %d, want 1", got)
		}

		mu.Lock()
		defer mu.Unlock()
		if datasetGets != 1 {
			t.Errorf("dataset GET count = %d, want 1", datasetGets)
		}
		if tableGets != 1 {
			t.Errorf("table GET count = %d, want 1 (CreateTable response already supplied location)", tableGets)
		}
		if !slices.Equal(jobLocations, []string{"europe-west1"}) {
			t.Errorf("jobs.insert locations = %v, want [europe-west1]", jobLocations)
		}
	})

	t.Run("static start empty Location with 403 dataset GET discovers CreateTable location for search index", func(t *testing.T) {
		var mu sync.Mutex
		var datasetGets, tableGets int
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		origWriter := newManagedWriterClient
		t.Cleanup(func() {
			newBigQueryHTTPClient = origHTTP
			newManagedWriterClient = origWriter
		})
		handleJob := regionalJobHandler("my-project", "europe-west1", &mu, &jobLocations)

		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel"):
						mu.Lock()
						datasetGets++
						mu.Unlock()
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel/tables/otel_spans"):
						mu.Lock()
						tableGets++
						mu.Unlock()
						return notFoundJSONResponse(), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel/tables"):
						return jsonResponse(
							stdhttp.StatusOK,
							`{"tableReference":{"projectId":"my-project","datasetId":"otel","tableId":"ok"},"location":"europe-west1"}`,
						), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
						return handleJob(req)
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
						return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		stopAfterPrepare := errors.New("stop after prepare")
		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return nil, stopAfterPrepare
		}

		cfg := validConfig()
		cfg.Location = ""
		cfg.Credentials.JSON = testAuthorizedUserCredentialsJSON()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.SearchIndexes = true
		cfg.AutoCreate.CompanionViews = false
		cfg.AutoCreate.CompanionTVFs = false

		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		if err := e.start(context.Background(), nil); !errors.Is(err, stopAfterPrepare) {
			t.Fatalf("start() error = %v, want stopAfterPrepare sentinel", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if datasetGets != 1 {
			t.Errorf("dataset GET count = %d, want 1", datasetGets)
		}
		if tableGets != 1 {
			t.Errorf("table GET count = %d, want 1", tableGets)
		}
		if !slices.Equal(jobLocations, []string{"europe-west1"}) {
			t.Errorf("jobs.insert locations = %v, want [europe-west1]", jobLocations)
		}
	})

	t.Run("static start empty Location with 403 dataset GET discovers CreateTable location for companion TVFs", func(t *testing.T) {
		var mu sync.Mutex
		var datasetGets int
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		origWriter := newManagedWriterClient
		t.Cleanup(func() {
			newBigQueryHTTPClient = origHTTP
			newManagedWriterClient = origWriter
		})
		handleJob := regionalJobHandler("my-project", "europe-west1", &mu, &jobLocations)

		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel"):
						mu.Lock()
						datasetGets++
						mu.Unlock()
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/datasets/otel/tables/"):
						return notFoundJSONResponse(), nil
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/datasets/otel/routines/"):
						return notFoundJSONResponse(), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel/tables"):
						return jsonResponse(
							stdhttp.StatusOK,
							`{"tableReference":{"projectId":"my-project","datasetId":"otel","tableId":"ok"},"location":"europe-west1"}`,
						), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
						return handleJob(req)
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
						return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		stopAfterPrepare := errors.New("stop after prepare")
		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return nil, stopAfterPrepare
		}

		cfg := validConfig()
		cfg.Location = ""
		cfg.Credentials.JSON = testAuthorizedUserCredentialsJSON()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.SearchIndexes = false
		cfg.AutoCreate.CompanionViews = true
		cfg.AutoCreate.CompanionTVFs = true

		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		if err := e.start(context.Background(), nil); !errors.Is(err, stopAfterPrepare) {
			t.Fatalf("start() error = %v, want stopAfterPrepare sentinel", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if datasetGets != 1 {
			t.Errorf("dataset GET count = %d, want 1", datasetGets)
		}
		if len(jobLocations) == 0 {
			t.Fatal("expected at least one companion TVF DDL job")
		}
		for i, loc := range jobLocations {
			if loc != "europe-west1" {
				t.Errorf("jobs.insert[%d] location = %q, want europe-west1", i, loc)
			}
		}
	})

	t.Run("write-only IAM (403 datasets.get and 403 tables.get) captures CreateTable location on first boot", func(t *testing.T) {
		var mu sync.Mutex
		var tableGets int
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
		handleJob := regionalJobHandler("my-project", "asia-northeast1", &mu, &jobLocations)

		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/tenant_jp"):
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/tenant_jp/tables/spans_a"):
						mu.Lock()
						tableGets++
						mu.Unlock()
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/tenant_jp/tables"):
						return jsonResponse(
							stdhttp.StatusOK,
							`{"tableReference":{"projectId":"my-project","datasetId":"tenant_jp","tableId":"spans_a"},"location":"asia-northeast1"}`,
						), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
						return handleJob(req)
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
						return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		cfg := validConfig()
		cfg.Location = "US"
		cfg.Credentials.JSON = testAuthorizedUserCredentialsJSON()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.SearchIndexes = true

		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		dest := bqi.DestinationKey{Project: "my-project", Dataset: "tenant_jp", Table: "spans_a"}
		validated, deferred, err := e.prepareRoutedDestination(context.Background(), dest)
		if err != nil {
			t.Fatalf("prepareRoutedDestination() error = %v", err)
		}
		if !validated || deferred {
			t.Fatalf("outcome = (validated=%v, deferred=%v), want (true, false)", validated, deferred)
		}

		mu.Lock()
		defer mu.Unlock()
		if tableGets != 1 {
			t.Errorf("table GET count = %d, want 1 (no redundant post-create GET)", tableGets)
		}
		if !slices.Equal(jobLocations, []string{"asia-northeast1"}) {
			t.Errorf("jobs.insert locations = %v, want [asia-northeast1]", jobLocations)
		}
	})

	t.Run("fallback TableMetadata probe populates location when CreateTable response omits location", func(t *testing.T) {
		var mu sync.Mutex
		var tableCreated bool
		var tableGets int
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
		handleJob := regionalJobHandler("my-project", "europe-west1", &mu, &jobLocations)

		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/tenant_eu"):
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/tenant_eu/tables/spans_a"):
						mu.Lock()
						tableGets++
						created := tableCreated
						mu.Unlock()
						if !created {
							return notFoundJSONResponse(), nil
						}
						return jsonResponse(
							stdhttp.StatusOK,
							`{"tableReference":{"projectId":"my-project","datasetId":"tenant_eu","tableId":"spans_a"},"location":"europe-west1"}`,
						), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/tenant_eu/tables"):
						mu.Lock()
						tableCreated = true
						mu.Unlock()
						// Omit "location" to exercise the best-effort TableMetadata fallback probe.
						return jsonResponse(
							stdhttp.StatusOK,
							`{"tableReference":{"projectId":"my-project","datasetId":"tenant_eu","tableId":"spans_a"}}`,
						), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
						return handleJob(req)
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
						return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		cfg := validConfig()
		cfg.Location = "US"
		cfg.Credentials.JSON = testAuthorizedUserCredentialsJSON()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.SearchIndexes = true

		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		dest := bqi.DestinationKey{Project: "my-project", Dataset: "tenant_eu", Table: "spans_a"}
		validated, deferred, err := e.prepareRoutedDestination(context.Background(), dest)
		if err != nil {
			t.Fatalf("prepareRoutedDestination() error = %v", err)
		}
		if !validated || deferred {
			t.Fatalf("outcome = (validated=%v, deferred=%v), want (true, false)", validated, deferred)
		}

		mu.Lock()
		defer mu.Unlock()
		if tableGets != 2 {
			t.Errorf("table GET count = %d, want 2 (initial 404 + post-create metadata probe)", tableGets)
		}
		if !slices.Equal(jobLocations, []string{"europe-west1"}) {
			t.Errorf("jobs.insert locations = %v, want [europe-west1]", jobLocations)
		}
	})

	t.Run("write-only IAM 403-409-403 on existing regional routed table skips 404 search index without poisoning destNegCache", func(t *testing.T) {
		var mu sync.Mutex
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		t.Cleanup(func() { newBigQueryHTTPClient = origHTTP })
		handleJob := regionalJobHandler("tenant-a-proj", "europe-west1", &mu, &jobLocations)

		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/tenant-a-proj/datasets/otel_a"):
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/tenant-a-proj/datasets/otel_a/tables/"):
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/tenant-a-proj/datasets/otel_a/tables"):
						return alreadyExistsJSONResponse(), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/tenant-a-proj/jobs"):
						return handleJob(req)
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		core, logs := observer.New(zap.WarnLevel)
		cfg := routingTestConfig(false, true)
		cfg.Location = "US"
		cfg.Credentials.JSON = testAuthorizedUserCredentialsJSON()
		cfg.AutoCreate.Dataset = false
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.SearchIndexes = true
		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate(): %v", err)
		}

		exp, err := newTracesExporter(component.TelemetrySettings{Logger: zap.New(core)}, cfg)
		if err != nil {
			t.Fatalf("newTracesExporter(): %v", err)
		}
		enc, err := protoenc.New(exp.schema)
		if err != nil {
			t.Fatalf("protoenc.New(): %v", err)
		}
		exp.enc = enc
		fr := newFakeSignalRouter()
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
		if err := exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1)); err != nil {
			t.Fatalf("pushTraceData() error = %v, want nil deferral", err)
		}

		exp.destReadyMu.Lock()
		deferred := exp.destDeferred[destA]
		_, negCached := exp.destNegCache[destA]
		exp.destReadyMu.Unlock()
		if !deferred {
			t.Fatal("expected destDeferred[destA] = true under write-only 403-409-403")
		}
		if negCached {
			t.Fatal("destNegCache[destA] must not be poisoned")
		}
		if got := fr.rowCount(destA); got != 1 {
			t.Fatalf("rowCount(destA) = %d, want 1", got)
		}

		sawSkipWarn := false
		for _, entry := range logs.All() {
			if strings.Contains(entry.Message, "skipping search index creation because dataset location is unreadable") {
				sawSkipWarn = true
				break
			}
		}
		if !sawSkipWarn {
			t.Errorf("expected search index skip warning log, got %v", logs.All())
		}
	})

	t.Run("write-only IAM 403-409-403 on static dataset still uses configured Location fallback", func(t *testing.T) {
		var mu sync.Mutex
		var jobLocations []string

		origHTTP := newBigQueryHTTPClient
		origWriter := newManagedWriterClient
		t.Cleanup(func() {
			newBigQueryHTTPClient = origHTTP
			newManagedWriterClient = origWriter
		})
		handleJob := regionalJobHandler("my-project", "europe-west1", &mu, &jobLocations)

		newBigQueryHTTPClient = func(context.Context, ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
			client := &stdhttp.Client{
				Transport: roundTripFunc(func(req *stdhttp.Request) (*stdhttp.Response, error) {
					switch {
					case req.Method == stdhttp.MethodGet && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel"):
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/datasets/otel/tables/"):
						return accessDeniedJSONResponse(), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/datasets/otel/tables"):
						return alreadyExistsJSONResponse(), nil
					case req.Method == stdhttp.MethodPost && strings.HasSuffix(req.URL.Path, "/projects/my-project/jobs"):
						return handleJob(req)
					case req.Method == stdhttp.MethodGet && strings.Contains(req.URL.Path, "/projects/my-project/jobs/"):
						return doneJobResponse("my-project", req.URL.Query().Get("location")), nil
					default:
						return nil, fmt.Errorf("unexpected HTTP request %s %s", req.Method, req.URL.Path)
					}
				}),
			}
			return client, &stdhttp.Transport{}, nil
		}

		stopAfterPrepare := errors.New("stop after prepare")
		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return nil, stopAfterPrepare
		}

		cfg := validConfig()
		cfg.Location = "europe-west1"
		cfg.Credentials.JSON = testAuthorizedUserCredentialsJSON()
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.SearchIndexes = true
		cfg.AutoCreate.CompanionViews = false
		cfg.AutoCreate.CompanionTVFs = false

		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		if err := e.start(context.Background(), nil); !errors.Is(err, stopAfterPrepare) {
			t.Fatalf("start() error = %v, want stopAfterPrepare sentinel", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(jobLocations, []string{"europe-west1"}) {
			t.Errorf("jobs.insert locations = %v, want [europe-west1]", jobLocations)
		}
	})

	t.Run("transient 404 on search index right after CreateTable stays retryable and does not poison destNegCache", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		var tblMetaCalls, ddlCalls atomic.Int32
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onTableMetadata: func(id string) (*bq.TableMetadata, error) {
					if id != "spans_a" {
						return nil, notFound()
					}
					if tblMetaCalls.Add(1) == 1 {
						return nil, notFound()
					}
					return validTableMetadataForTable(t, schema.ContractV1Candidate, id), nil
				},
				onCreateTable: func(string, *bq.TableMetadata) error {
					return nil
				},
				onRunDDL: func(context.Context, string) error {
					if ddlCalls.Add(1) == 1 {
						return notFound()
					}
					return nil
				},
			}, nil
		}

		cfg := routingTestConfig(false, true)
		cfg.AutoCreate.Dataset = false
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.SearchIndexes = true
		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate(): %v", err)
		}

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		if err != nil {
			t.Fatalf("newTracesExporter(): %v", err)
		}
		enc, err := protoenc.New(exp.schema)
		if err != nil {
			t.Fatalf("protoenc.New(): %v", err)
		}
		exp.enc = enc
		fr := newFakeSignalRouter()
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

		err1 := exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
		if err1 == nil {
			t.Fatal("attempt 1 pushTraceData() = nil, want transient 404 error")
		}
		if consumererror.IsPermanent(err1) {
			t.Fatalf("attempt 1 error = %v must be retryable, not permanent", err1)
		}
		exp.destReadyMu.Lock()
		_, negCached := exp.destNegCache[destA]
		exp.destReadyMu.Unlock()
		if negCached {
			t.Fatal("transient post-CreateTable 404 on search index must not poison destNegCache")
		}

		if err2 := exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)); err2 != nil {
			t.Fatalf("attempt 2 pushTraceData() = %v, want nil", err2)
		}
		if got := fr.rowCount(destA); got != 1 {
			t.Fatalf("attempt 2 rowCount(destA) = %d, want 1", got)
		}
	})
}

func TestTableCreateLocationTransportEdgeCases(t *testing.T) {
	t.Run("oversize response body passes through intact without capturing", func(t *testing.T) {
		largeBody := bytes.Repeat([]byte("a"), maxTableCreateLocationCaptureBytes+128)
		var captured string
		tr := &tableCreateLocationTransport{
			base: roundTripFunc(func(*stdhttp.Request) (*stdhttp.Response, error) {
				return &stdhttp.Response{
					StatusCode: stdhttp.StatusOK,
					Header:     stdhttp.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(bytes.NewReader(largeBody)),
				}, nil
			}),
			tablesPath: "/projects/p/datasets/d/tables",
			onLocation: func(loc string) { captured = loc },
		}
		req, err := stdhttp.NewRequestWithContext(context.Background(), stdhttp.MethodPost, "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d/tables", nil)
		if err != nil {
			t.Fatalf("NewRequestWithContext: %v", err)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if !bytes.Equal(got, largeBody) {
			t.Fatalf("body len = %d, want %d exact bytes preserved", len(got), len(largeBody))
		}
		if captured != "" {
			t.Fatalf("captured = %q, want empty for oversize body", captured)
		}
	})

	t.Run("non-POST or non-matching dataset path does not trigger capture", func(t *testing.T) {
		var captured string
		tr := &tableCreateLocationTransport{
			base: roundTripFunc(func(*stdhttp.Request) (*stdhttp.Response, error) {
				return jsonResponse(stdhttp.StatusOK, `{"location":"europe-west1"}`), nil
			}),
			tablesPath: "/projects/p/datasets/d/tables",
			onLocation: func(loc string) { captured = loc },
		}
		for _, tc := range []struct {
			method string
			url    string
		}{
			{stdhttp.MethodGet, "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d/tables"},
			{stdhttp.MethodPost, "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/other/tables"},
			{stdhttp.MethodPost, "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d/tables/t1"},
		} {
			req, err := stdhttp.NewRequestWithContext(context.Background(), tc.method, tc.url, nil)
			if err != nil {
				t.Fatalf("NewRequestWithContext: %v", err)
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip(%s %s): %v", tc.method, tc.url, err)
			}
			_ = resp.Body.Close()
		}
		if captured != "" {
			t.Fatalf("captured = %q, want empty for non-matching requests", captured)
		}
	})
}
