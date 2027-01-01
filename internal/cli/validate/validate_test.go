// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package validate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

const (
	testProject = "test-project"
	testDataset = "telemetry"
)

// apiFailure is how the fake fails a call.
type apiFailure struct {
	// code is the HTTP status. Zero fails a dry run as a finished job with
	// an error result rather than as a failed call.
	code    int
	reason  string
	message string
}

func notFound(id string) apiFailure {
	return apiFailure{code: http.StatusNotFound, reason: "notFound",
		message: fmt.Sprintf("Not found: Table %s:%s.%s", testProject, testDataset, id)}
}

// partitionFilterFailure is BigQuery's answer to a query that reads the spans
// table without a filter it can use to skip partitions.
func partitionFilterFailure() apiFailure {
	return apiFailure{code: http.StatusBadRequest, reason: "invalidQuery",
		message: "Cannot query over table 'test-project.telemetry.otel_spans' without a filter over column(s) " +
			"'start_time' that can be used for partition elimination"}
}

// fakeBigQuery serves the REST calls Run makes: datasets.get, tables.get,
// tables.testIamPermissions, and jobs.insert for dry-run queries. It never
// answers with a 5xx status, which the client retries until its context
// ends, and it fails the test on any job that is not a dry run. Its bqfake
// server answers the Storage Write API probe.
type fakeBigQuery struct {
	t     *testing.T
	srv   *httptest.Server
	write *bqfake.Server

	mu sync.Mutex
	// datasetFailure, when set, fails datasets.get.
	datasetFailure *apiFailure
	// datasetLocation overrides the fake dataset's metadata.Location ("US" when empty).
	datasetLocation string
	// objects holds the tables and views of the dataset by ID.
	objects map[string]*bigqueryapi.Table
	// routines holds optional Table-Valued Functions of the dataset by ID.
	routines map[string]*bigqueryapi.Routine
	// getFailures fail tables.get by ID.
	getFailures map[string]apiFailure
	// granted answers testIamPermissions by table ID. A table without an
	// entry has every permission asked for.
	granted map[string][]string
	// iamFailures fail testIamPermissions by table ID.
	iamFailures map[string]apiFailure
	// probeFailure, when set, fails the dry run that probes
	// bigquery.jobs.create.
	probeFailure *apiFailure
	// dryRunFailures fail the dry run of a view by view ID.
	dryRunFailures map[string]apiFailure
	// requests records "METHOD path" for every call.
	requests []string
	// queries records the SQL of every job.
	queries []string
	// jobLocations records jobReference.location for every job (aligned with queries).
	jobLocations []string
}

// newFake returns a fake whose dataset conforms: the four tables with the
// current schemas and the 15 companion views.
func newFake(t *testing.T) *fakeBigQuery {
	t.Helper()
	f := &fakeBigQuery{
		t:              t,
		write:          bqfake.NewServer(t),
		objects:        map[string]*bigqueryapi.Table{},
		routines:       map[string]*bigqueryapi.Routine{},
		getFailures:    map[string]apiFailure{},
		granted:        map[string][]string{},
		iamFailures:    map[string]apiFailure{},
		dryRunFailures: map[string]apiFailure{},
	}
	f.addTable(DefaultTracesTable, schema.SpansTableSchema())
	f.addTable(DefaultLogsTable, schema.LogsTableSchema())
	f.addTable(DefaultMetricsTable, schema.MetricsTableSchema())
	f.addTable(DefaultQuarantineTable, schema.QuarantineTableSchema())
	for _, dv := range []string{DefaultTracesTable + "_dedup", DefaultLogsTable + "_dedup", DefaultMetricsTable + "_dedup"} {
		f.addView(dv)
	}
	for _, cv := range companionViews {
		f.addView(cv.name)
	}
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

// addTable adds a table with the given schema, converted to its REST form by
// bqfake the way the exporter's tests seed tables, and sets its expected time
// partitioning and clustering from internal/schema.
func (f *fakeBigQuery) addTable(id string, ts *storagepb.TableSchema) {
	f.t.Helper()
	if err := f.write.SeedTable(testProject, testDataset, id, ts); err != nil {
		f.t.Fatalf("SeedTable(%s): %v", id, err)
	}
	tbl, ok := f.write.Table(testProject, testDataset, id)
	if !ok {
		f.t.Fatalf("bqfake has no table %s", id)
	}
	applyTableLayout(f.t, tbl, ts)
	f.edit(func() { f.objects[id] = tbl })
}

func applyTableLayout(t *testing.T, tbl *bigqueryapi.Table, ts *storagepb.TableSchema) {
	t.Helper()
	var (
		md  *bq.TableMetadata
		err error
	)
	switch ts {
	case nil:
		return
	default:
		switch {
		case len(ts.GetFields()) > 0 && ts.GetFields()[0].GetName() == "ingest_time":
			md, err = quarantineDestinationMetadataForContract(schema.DefaultContract)
		case len(ts.GetFields()) > 0 && ts.GetFields()[0].GetName() == "trace_id":
			md, err = destinationMetadataForContract(ts, testProject, testDataset, DefaultTracesTable, schema.ContractForSchema(ts))
		case len(ts.GetFields()) > 1 && ts.GetFields()[1].GetName() == "metric_name":
			md, err = destinationMetadataForContract(ts, testProject, testDataset, DefaultMetricsTable, schema.ContractForSchema(ts))
		default:
			md, err = destinationMetadataForContract(ts, testProject, testDataset, DefaultLogsTable, schema.ContractForSchema(ts))
		}
	}
	if err != nil {
		t.Fatalf("applyTableLayout metadata: %v", err)
	}
	if md.TimePartitioning != nil {
		tbl.TimePartitioning = &bigqueryapi.TimePartitioning{
			Type:  string(md.TimePartitioning.Type),
			Field: md.TimePartitioning.Field,
		}
	}
	if md.Clustering != nil {
		tbl.Clustering = &bigqueryapi.Clustering{
			Fields: slices.Clone(md.Clustering.Fields),
		}
	}
	if len(md.Labels) > 0 {
		tbl.Labels = maps.Clone(md.Labels)
	}
}

func (f *fakeBigQuery) addView(id string) {
	f.edit(func() {
		f.objects[id] = &bigqueryapi.Table{
			TableReference: &bigqueryapi.TableReference{ProjectId: testProject, DatasetId: testDataset, TableId: id},
			Type:           "VIEW",
			View:           &bigqueryapi.ViewDefinition{Query: "SELECT 1"},
		}
	})
}

func (f *fakeBigQuery) addRoutine(id string) {
	f.edit(func() {
		f.routines[id] = &bigqueryapi.Routine{
			RoutineReference: &bigqueryapi.RoutineReference{ProjectId: testProject, DatasetId: testDataset, RoutineId: id},
			RoutineType:      "TABLE_VALUED_FUNCTION",
		}
	})
}

// edit changes the fake under its lock.
func (f *fakeBigQuery) edit(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// recorded returns the calls and the SQL the fake received.
func (f *fakeBigQuery) recorded() (requests, queries []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests), slices.Clone(f.queries)
}

// config returns a Config that reaches the fake.
func (f *fakeBigQuery) config() Config {
	return Config{
		Project: testProject,
		Dataset: testDataset,
		ClientOptions: []option.ClientOption{
			option.WithEndpoint(f.srv.URL + "/bigquery/v2/"),
			option.WithoutAuthentication(),
		},
		WriteClientOptions: f.write.WriteClientOptions(),
	}
}

func (f *fakeBigQuery) run(cfg Config) *Report {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	report, err := Run(ctx, cfg)
	if err != nil {
		f.t.Fatalf("Run() error = %v", err)
	}
	return report
}

const (
	datasetPath  = "/bigquery/v2/projects/" + testProject + "/datasets/" + testDataset
	tablesPath   = datasetPath + "/tables/"
	routinesPath = datasetPath + "/routines/"
	jobsPath     = "/bigquery/v2/projects/" + testProject + "/jobs"
)

func (f *fakeBigQuery) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	path := r.URL.Path
	switch {
	case r.Method == http.MethodPost && path == jobsPath:
		f.insertJob(w, r)
	case r.Method == http.MethodGet && path == datasetPath:
		if f.datasetFailure != nil {
			writeFailure(w, *f.datasetFailure)
			return
		}
		loc := f.datasetLocation
		if loc == "" {
			loc = "US"
		}
		writeJSON(w, &bigqueryapi.Dataset{
			DatasetReference: &bigqueryapi.DatasetReference{ProjectId: testProject, DatasetId: testDataset},
			Location:         loc,
		})
	case r.Method == http.MethodPost && strings.HasPrefix(path, tablesPath) && strings.HasSuffix(path, ":testIamPermissions"):
		f.testPermissions(w, r, strings.TrimSuffix(strings.TrimPrefix(path, tablesPath), ":testIamPermissions"))
	case r.Method == http.MethodGet && strings.HasPrefix(path, tablesPath):
		id := strings.TrimPrefix(path, tablesPath)
		if failure, ok := f.getFailures[id]; ok {
			writeFailure(w, failure)
			return
		}
		tbl, ok := f.objects[id]
		if !ok {
			writeFailure(w, notFound(id))
			return
		}
		writeJSON(w, tbl)
	case r.Method == http.MethodGet && strings.HasPrefix(path, routinesPath):
		id := strings.TrimPrefix(path, routinesPath)
		if failure, ok := f.getFailures[id]; ok {
			writeFailure(w, failure)
			return
		}
		rt, ok := f.routines[id]
		if !ok {
			writeFailure(w, notFound(id))
			return
		}
		writeJSON(w, rt)
	default:
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL)
		writeFailure(w, apiFailure{code: http.StatusBadRequest, reason: "invalid", message: "unexpected request"})
	}
}

// viewInQuery finds the view a dry run reads.
var viewInQuery = regexp.MustCompile("FROM `" + regexp.QuoteMeta(testProject+"."+testDataset+".") + "([^`]+)`")

func (f *fakeBigQuery) insertJob(w http.ResponseWriter, r *http.Request) {
	var job bigqueryapi.Job
	if err := json.NewDecoder(r.Body).Decode(&job); err != nil || job.Configuration == nil || job.Configuration.Query == nil {
		f.t.Errorf("jobs.insert body is not a query job (decoding error: %v)", err)
		writeFailure(w, apiFailure{code: http.StatusBadRequest, reason: "invalid", message: "not a query job"})
		return
	}
	sql := job.Configuration.Query.Query
	f.queries = append(f.queries, sql)
	loc := ""
	if job.JobReference != nil {
		loc = job.JobReference.Location
	}
	f.jobLocations = append(f.jobLocations, loc)
	if !job.Configuration.DryRun {
		f.t.Errorf("job is not a dry run: %s", sql)
		writeFailure(w, apiFailure{code: http.StatusBadRequest, reason: "invalid", message: "not a dry run"})
		return
	}
	if legacy := job.Configuration.Query.UseLegacySql; legacy == nil || *legacy {
		f.t.Errorf("dry run does not ask for GoogleSQL: %s", sql)
	}
	failure := f.probeFailure
	if m := viewInQuery.FindStringSubmatch(sql); m != nil {
		failure = nil
		if df, ok := f.dryRunFailures[m[1]]; ok {
			failure = &df
		}
	}
	if failure != nil && failure.code != 0 {
		writeFailure(w, *failure)
		return
	}
	job.Status = &bigqueryapi.JobStatus{State: "DONE"}
	if failure != nil {
		job.Status.ErrorResult = &bigqueryapi.ErrorProto{Reason: failure.reason, Message: failure.message}
	} else {
		job.Statistics = &bigqueryapi.JobStatistics{TotalBytesProcessed: 2048}
	}
	writeJSON(w, &job)
}

func (f *fakeBigQuery) testPermissions(w http.ResponseWriter, r *http.Request, id string) {
	var req bigqueryapi.TestIamPermissionsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.t.Errorf("decoding testIamPermissions body: %v", err)
	}
	if failure, ok := f.iamFailures[id]; ok {
		writeFailure(w, failure)
		return
	}
	if _, ok := f.objects[id]; !ok {
		writeFailure(w, notFound(id))
		return
	}
	held, limited := f.granted[id]
	var granted []string
	for _, p := range req.Permissions {
		if !limited || slices.Contains(held, p) {
			granted = append(granted, p)
		}
	}
	writeJSON(w, &bigqueryapi.TestIamPermissionsResponse{Permissions: granted})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeFailure(w http.ResponseWriter, failure apiFailure) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(failure.code)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
		"code":    failure.code,
		"message": failure.message,
		"errors":  []map[string]string{{"domain": "global", "reason": failure.reason, "message": failure.message}},
	}})
}

// writeServer is a Storage Write API server whose GetWriteStream answers
// with err, or with a stream when err is nil.
type writeServer struct {
	storagepb.UnimplementedBigQueryWriteServer
	err error

	mu    sync.Mutex
	names []string
}

func (s *writeServer) GetWriteStream(_ context.Context, req *storagepb.GetWriteStreamRequest) (*storagepb.WriteStream, error) {
	s.mu.Lock()
	s.names = append(s.names, req.GetName())
	s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return &storagepb.WriteStream{Name: req.GetName(), Type: storagepb.WriteStream_COMMITTED, Location: "EU"}, nil
}

func (s *writeServer) requested() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.names)
}

func startWriteServer(t *testing.T, err error) (*writeServer, []option.ClientOption) {
	t.Helper()
	lis, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatal(lerr)
	}
	ws := &writeServer{err: err}
	gs := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(gs, ws)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = gs.Serve(lis)
	}()
	t.Cleanup(func() {
		gs.Stop()
		<-served
	})
	return ws, insecureWriteOptions(lis.Addr().String())
}

func insecureWriteOptions(addr string) []option.ClientOption {
	return []option.ClientOption{
		option.WithEndpoint(addr),
		option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
		option.WithoutAuthentication(),
	}
}

// findCheck returns the check of a category with the given name.
func findCheck(t *testing.T, r *Report, cat Category, name string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.Category == cat && c.Name == name {
			return c
		}
	}
	t.Fatalf("report has no %s check %q; checks:%s", cat, name, listChecks(r))
	return Check{}
}

// expectCheck asserts a check's status, and that its detail and remediation
// together contain each of the given strings.
func expectCheck(t *testing.T, r *Report, cat Category, name string, want Status, contains ...string) Check {
	t.Helper()
	c := findCheck(t, r, cat, name)
	if c.Status != want {
		t.Errorf("%s check %q status = %s, want %s (detail %q)", cat, name, c.Status, want, c.Detail)
	}
	text := c.Detail + "\n" + c.Remediation
	for _, s := range contains {
		if !strings.Contains(text, s) {
			t.Errorf("%s check %q:\n detail %q\n remediation %q\nwant it to contain %q", cat, name, c.Detail, c.Remediation, s)
		}
	}
	return c
}

func hasCheck(r *Report, cat Category, name string) bool {
	return slices.ContainsFunc(r.Checks, func(c Check) bool { return c.Category == cat && c.Name == name })
}

func listChecks(r *Report) string {
	var b strings.Builder
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "\n  %s %s %q: %s", c.Status, c.Category, c.Name, c.Detail)
	}
	return b.String()
}

func viewByName(t *testing.T, name string) companionView {
	t.Helper()
	for _, cv := range companionViews {
		if cv.name == name {
			return cv
		}
	}
	t.Fatalf("no companion view %q", name)
	return companionView{}
}

var unprunableViews = []string{
	schema.GenAIAgentTrajectoryViewName,
	schema.GenAILogsViewName,
	schema.GenAIMetricExemplarsViewName,
}

var tableLabels = []string{"traces table", "logs table", "metrics table", "quarantine table"}

func TestRunConformantDataset(t *testing.T) {
	f := newFake(t)
	r := f.run(f.config())
	// 5 schema checks (dataset and 4 tables), 18 views (3 dedup + 15 companion),
	// 6 iam checks (datasets.get, jobs.create, and 4 tables), and the write probe.
	if !r.Conforms || r.Summary != (Summary{Pass: 30}) {
		t.Fatalf("Conforms = %v, Summary = %+v, want a conformant report of 30 passing checks:%s",
			r.Conforms, r.Summary, listChecks(r))
	}
	if r.Project != testProject || r.Dataset != testDataset || r.SchemaVersion != schema.Version {
		t.Errorf("report is for %s.%s at %s, want %s.%s at %s",
			r.Project, r.Dataset, r.SchemaVersion, testProject, testDataset, schema.Version)
	}
	var order []Category
	for _, c := range r.Checks {
		if len(order) == 0 || order[len(order)-1] != c.Category {
			order = append(order, c.Category)
		}
	}
	if !slices.Equal(order, defaultCategories) {
		t.Errorf("categories appear in order %v, want %v", order, defaultCategories)
	}
	expectCheck(t, r, CategorySchema, "dataset", StatusPass, "dataset exists")
	expectCheck(t, r, CategoryIAM, "bigquery.datasets.get", StatusPass)
	expectCheck(t, r, CategoryIAM, "bigquery.jobs.create", StatusPass)
	for _, label := range tableLabels {
		c := expectCheck(t, r, CategorySchema, label, StatusPass, "matches schema "+schema.Version)
		if strings.Contains(c.Detail, "require_partition_filter") {
			t.Errorf("%s detail = %q, but the table does not require a partition filter", label, c.Detail)
		}
		expectCheck(t, r, CategoryIAM, label+" permissions", StatusPass, "has bigquery.tables.get and bigquery.tables.updateData")
	}
	expectCheck(t, r, CategoryStorageWrite, "default stream", StatusPass,
		"GetWriteStream answered for projects/test-project/datasets/telemetry/tables/otel_spans/streams/_default (type COMMITTED, location US)")

	requests, queries := f.recorded()
	wantQueries := []string{jobsCreateProbeSQL}
	allViews := append([]companionView{
		{name: DefaultTracesTable + "_dedup", filterColumn: "start_time"},
		{name: DefaultLogsTable + "_dedup", filterColumn: "timestamp"},
		{name: DefaultMetricsTable + "_dedup", filterColumn: "timestamp"},
	}, companionViews...)
	for _, cv := range allViews {
		wantQueries = append(wantQueries, dryRunSQL(testProject, testDataset, cv))
		c := expectCheck(t, r, CategoryViews, cv.name, StatusPass,
			fmt.Sprintf("dry run with a filter on %s compiles (estimated 2048 bytes)", cv.filterColumn))
		if c.Resource != testProject+"."+testDataset+"."+cv.name {
			t.Errorf("view %s resource = %q", cv.name, c.Resource)
		}
	}
	if !slices.Equal(queries, wantQueries) {
		t.Errorf("queries = %q, want %q", queries, wantQueries)
	}
	// No check writes: every call reads metadata, tests permissions, or is
	// a dry run, which the fake insists on.
	for _, req := range requests {
		if !strings.HasPrefix(req, "GET ") && req != "POST "+jobsPath && !strings.HasSuffix(req, ":testIamPermissions") {
			t.Errorf("unexpected call %s", req)
		}
	}
}

func TestDryRunSQL(t *testing.T) {
	for _, tc := range []struct {
		view string
		want string
	}{
		{schema.GenAISpansViewName,
			"SELECT * FROM `p.d.v_gen_ai_spans` WHERE `start_time` >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)"},
		{schema.GenAIModelCostsViewName,
			"SELECT * FROM `p.d.v_gen_ai_model_costs` WHERE `usage_hour` >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)"},
		{schema.GenAISessionsViewName,
			"SELECT * FROM `p.d.v_gen_ai_sessions` WHERE `session_start_date` >= DATE_SUB(CURRENT_DATE(), INTERVAL 1 DAY)"},
		{schema.GenAIMetricExemplarsViewName,
			"SELECT * FROM `p.d.v_gen_ai_metric_exemplars` WHERE `metric_timestamp` >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)"},
	} {
		if got := dryRunSQL("p", "d", viewByName(t, tc.view)); got != tc.want {
			t.Errorf("dryRunSQL(%s) = %q, want %q", tc.view, got, tc.want)
		}
	}
}

// TestCompanionViewsMatchSchema keeps the views Run dry-runs in step with
// the views the exporter creates.
func TestCompanionViewsMatchSchema(t *testing.T) {
	queries := map[string]string{}
	for _, views := range []map[string]*bq.TableMetadata{
		schema.CompanionViewsMetadata(testProject, testDataset, DefaultTracesTable, DefaultLogsTable, true),
		schema.CompanionViewsMetadata(testProject, testDataset, DefaultTracesTable, DefaultLogsTable, false),
		schema.MetricsCompanionViewsMetadata(testProject, testDataset, DefaultMetricsTable),
		{schema.GenAIMetricExemplarsViewName: schema.MetricExemplarsCompanionViewMetadata(testProject, testDataset, DefaultTracesTable)},
	} {
		for name, md := range views {
			queries[name] = md.ViewQuery
		}
	}
	var names []string
	for _, cv := range companionViews {
		names = append(names, cv.name)
	}
	if got, want := slices.Sorted(slices.Values(names)), slices.Sorted(maps.Keys(queries)); !slices.Equal(got, want) {
		t.Fatalf("companion views = %v, want the exporter's %v", got, want)
	}
	if !slices.Equal(names[:len(schema.SpanCompanionViewOrder)], schema.SpanCompanionViewOrder) {
		t.Errorf("span views are listed as %v, want the exporter's order %v", names[:len(schema.SpanCompanionViewOrder)], schema.SpanCompanionViewOrder)
	}
	for _, cv := range companionViews {
		query := queries[cv.name]
		var sqlLines []string
		for _, line := range strings.Split(query, "\n") {
			if body, _, _ := strings.Cut(line, "--"); strings.TrimSpace(body) != "" {
				sqlLines = append(sqlLines, body)
			}
		}
		sqlNoComments := strings.Join(sqlLines, "\n")
		if !regexp.MustCompile(`\b` + regexp.QuoteMeta(cv.filterColumn) + `\b`).MatchString(sqlNoComments) {
			t.Errorf("view %s does not mention its filter column %s", cv.name, cv.filterColumn)
		}
		readsSpans := strings.Contains(sqlNoComments, DefaultTracesTable) ||
			strings.Contains(sqlNoComments, schema.GenAISpansViewName) || strings.Contains(sqlNoComments, schema.MCPSpansViewName)
		readsLogs := strings.Contains(sqlNoComments, DefaultLogsTable)
		readsMetrics := strings.Contains(sqlNoComments, DefaultMetricsTable) || strings.Contains(sqlNoComments, schema.GenAIMetricsViewName)
		for _, s := range []struct {
			signal Signal
			reads  bool
		}{{SignalTraces, readsSpans}, {SignalLogs, readsLogs}, {SignalMetrics, readsMetrics}} {
			if slices.Contains(cv.signals, s.signal) != s.reads {
				t.Errorf("view %s: lists signals %v, but reads the %s tables = %v", cv.name, cv.signals, s.signal, s.reads)
			}
		}
		if cv.unprunable != slices.Contains(unprunableViews, cv.name) {
			t.Errorf("view %s: unprunable = %v, want %v", cv.name, cv.unprunable, !cv.unprunable)
		}
	}
}

func TestRunLogsOnlyDatasetWithoutTraces(t *testing.T) {
	f := newFake(t)
	cfg := f.config()
	cfg.Signals = []Signal{SignalLogs}
	cfg.SkipQuarantine = true
	r := f.run(cfg)
	// dataset + logs table (2 schema) + otel_logs_dedup + otel_logs_as_alllogs (2 views)
	// + datasets.get + jobs.create + logs table IAM (3 iam) + write stream probe (1) = 8 passing, 16 skipped.
	if !r.Conforms || r.Summary != (Summary{Pass: 8, Skip: 16}) {
		t.Fatalf("Conforms = %v, Summary = %+v, want Pass: 8, Skip: 16 for logs-only dataset:%s",
			r.Conforms, r.Summary, listChecks(r))
	}
	expectCheck(t, r, CategoryViews, schema.LogsAsAllLogsViewName, StatusPass,
		"dry run with a filter on timestamp compiles")
}

func TestRunMissingDataset(t *testing.T) {
	f := newFake(t)
	f.edit(func() {
		f.datasetFailure = &apiFailure{code: http.StatusNotFound, reason: "notFound", message: "Not found: Dataset test-project:telemetry"}
	})
	r := f.run(f.config())
	if r.Conforms || len(r.Checks) != 2 {
		t.Fatalf("Conforms = %v with %d checks, want a failing report of the dataset and write probe checks:%s",
			r.Conforms, len(r.Checks), listChecks(r))
	}
	expectCheck(t, r, CategorySchema, "dataset", StatusFail, "dataset not found: Not found: Dataset test-project:telemetry",
		"bq --location=LOCATION mk --dataset test-project:telemetry", "auto_create.dataset: true", "deploy/terraform")
	expectCheck(t, r, CategoryStorageWrite, "default stream", StatusPass, "otel_spans/streams/_default")
	if requests, _ := f.recorded(); len(requests) != 1 {
		t.Errorf("calls = %q, want only datasets.get", requests)
	}
}

func TestRunDatasetUnreadable(t *testing.T) {
	denied := apiFailure{code: http.StatusForbidden, reason: "accessDenied",
		message: "Access Denied: Dataset test-project:telemetry: Permission bigquery.datasets.get denied"}
	for _, tc := range []struct {
		name     string
		failure  apiFailure
		checks   []Category
		cat      Category
		check    string
		contains []string
	}{
		{"denied", denied, nil, CategoryIAM, "bigquery.datasets.get",
			[]string{"permission denied reading dataset metadata: Access Denied", "otelCollectorWriter", "roles/bigquery.dataEditor"}},
		{"denied without the iam checks", denied, []Category{CategorySchema}, CategorySchema, "dataset",
			[]string{"permission denied reading dataset metadata", "bigquery.datasets.get on dataset test-project.telemetry"}},
		{"other error", apiFailure{code: http.StatusBadRequest, reason: "invalid", message: "Invalid dataset ID"},
			nil, CategorySchema, "dataset", []string{"could not read dataset metadata: Invalid dataset ID"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			f.edit(func() { f.datasetFailure = &tc.failure })
			cfg := f.config()
			cfg.Checks = tc.checks
			r := f.run(cfg)
			expectCheck(t, r, tc.cat, tc.check, StatusFail, tc.contains...)
			if r.Conforms || r.Summary.Fail != 1 {
				t.Errorf("Conforms = %v, Summary = %+v, want exactly one failure:%s", r.Conforms, r.Summary, listChecks(r))
			}
			// Table-level grants can still allow the table checks.
			expectCheck(t, r, CategorySchema, "traces table", StatusPass)
		})
	}
}

func TestRunMissingTable(t *testing.T) {
	f := newFake(t)
	f.edit(func() {
		delete(f.objects, DefaultLogsTable)
		f.dryRunFailures[schema.GenAILogsViewName] = notFound(DefaultLogsTable + "_dedup")
	})
	r := f.run(f.config())
	expectCheck(t, r, CategorySchema, "logs table", StatusFail, "table not found",
		"LogsDDL and LogsDedupViewDDL", "auto_create.tables: true", "--signals")
	expectCheck(t, r, CategoryIAM, "logs table permissions", StatusSkip, "not checked: table not found")
	expectCheck(t, r, CategoryViews, schema.GenAILogsViewName, StatusFail,
		"the view reads a table or view that does not exist: Not found: Table test-project:telemetry.otel_logs_dedup")
	if r.Conforms || r.Summary.Fail != 2 || r.Summary.Skip != 1 {
		t.Errorf("Conforms = %v, Summary = %+v, want 2 failures and 1 skip:%s", r.Conforms, r.Summary, listChecks(r))
	}
}

func TestRunSchemaMismatch(t *testing.T) {
	t.Run("a few differences", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			tbl := f.objects[DefaultTracesTable]
			var fields []*bigqueryapi.TableFieldSchema
			for _, field := range tbl.Schema.Fields {
				switch field.Name {
				case "end_time":
					continue
				case "duration_nano":
					field.Type = "STRING"
				case "parent_span_id":
					field.Mode = "REQUIRED"
				}
				fields = append(fields, field)
			}
			tbl.Schema.Fields = fields
		})
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "traces table", StatusFail, "does not match schema "+schema.Version,
			"end_time is missing", "duration_nano has type STRING, want INT64", "parent_span_id has mode REQUIRED, want NULLABLE",
			"ALTER TABLE ... ADD COLUMN", "SpansDDL and SpansDedupViewDDL")
	})
	t.Run("REQUIRED to NULLABLE relaxation is accepted", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			tbl := f.objects[DefaultTracesTable]
			for _, field := range tbl.Schema.Fields {
				if field.Name == "trace_id" {
					field.Mode = "NULLABLE"
				}
			}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "traces table", StatusPass, "matches schema "+schema.Version)
	})
	t.Run("many differences", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.objects[DefaultQuarantineTable].Schema.Fields = []*bigqueryapi.TableFieldSchema{{Name: "unrelated", Type: "STRING"}}
		})
		r := f.run(f.config())
		c := expectCheck(t, r, CategorySchema, "quarantine table", StatusFail, "QuarantineDDL")
		if !regexp.MustCompile(`; and \d+ more$`).MatchString(c.Detail) || strings.Count(c.Detail, " is missing") != 10 {
			t.Errorf("detail = %q, want the first 10 differences and a count of the rest", c.Detail)
		}
	})
	t.Run("unreadable schema", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() { f.objects[DefaultMetricsTable].Schema = nil })
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "metrics table", StatusFail, "unreadable table schema: destination table reports no columns")
	})
	t.Run("missing partitioning and clustering", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			tbl := f.objects[DefaultTracesTable]
			tbl.TimePartitioning = nil
			tbl.Clustering = nil
		})
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "traces table", StatusFail,
			"time partitioning is missing, want HOUR partitioning on start_time",
			"clustering is missing, want (service_name, trace_id, name)",
			"SpansDDL and SpansDedupViewDDL")
		if r.Conforms {
			t.Error("Conforms = true, want false when partitioning and clustering are missing")
		}
	})
	t.Run("wrong partitioning and clustering", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			tbl := f.objects[DefaultTracesTable]
			tbl.TimePartitioning = &bigqueryapi.TimePartitioning{Type: "DAY", Field: "receive_time"}
			tbl.Clustering = &bigqueryapi.Clustering{Fields: []string{"span_id"}}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "traces table", StatusFail,
			"time partitioning has type DAY, want HOUR",
			"time partitioning is on receive_time, want start_time",
			"clustering is (span_id), want (service_name, trace_id, name)")
		if r.Conforms {
			t.Error("Conforms = true, want false when partitioning and clustering are wrong")
		}
	})
	t.Run("custom HOUR partitioning and custom clustering on logs warns but conforms", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			tbl := f.objects[DefaultLogsTable]
			tbl.TimePartitioning = &bigqueryapi.TimePartitioning{Type: "HOUR", Field: "timestamp"}
			tbl.Clustering = &bigqueryapi.Clustering{Fields: []string{"log_name", "service_name"}}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "logs table", StatusWarn,
			"matches schema "+schema.Version+" with custom table layout",
			"time partitioning has type HOUR, want DAY",
			"clustering is (log_name, service_name), want (service_name, trace_id, severity_number)")
		if !r.Conforms || r.Summary.Warn != 1 || r.Summary.Fail != 0 {
			t.Errorf("Conforms = %v, Summary = %+v, want conforming with 1 warning and 0 failures:%s",
				r.Conforms, r.Summary, listChecks(r))
		}
	})
	t.Run("missing clustering on canonical partitioning warns but conforms", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			tbl := f.objects[DefaultLogsTable]
			tbl.Clustering = nil
		})
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "logs table", StatusWarn,
			"matches schema "+schema.Version+" with custom table layout",
			"clustering is missing, want (service_name, trace_id, severity_number)")
		if !r.Conforms || r.Summary.Warn != 1 || r.Summary.Fail != 0 {
			t.Errorf("Conforms = %v, Summary = %+v, want conforming with 1 warning and 0 failures:%s",
				r.Conforms, r.Summary, listChecks(r))
		}
	})
	t.Run("missing partitioning on logs fails even with custom clustering", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			tbl := f.objects[DefaultLogsTable]
			tbl.TimePartitioning = nil
			tbl.Clustering = &bigqueryapi.Clustering{Fields: []string{"log_name", "service_name"}}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "logs table", StatusFail,
			"time partitioning is missing, want DAY partitioning on timestamp")
		if r.Conforms {
			t.Error("Conforms = true, want false when time partitioning is missing")
		}
	})
	t.Run("wrong partition column on logs fails", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			tbl := f.objects[DefaultLogsTable]
			tbl.TimePartitioning = &bigqueryapi.TimePartitioning{Type: "HOUR", Field: "receive_time"}
			tbl.Clustering = &bigqueryapi.Clustering{Fields: []string{"log_name", "service_name"}}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "logs table", StatusFail,
			"time partitioning is on receive_time, want timestamp")
		if r.Conforms {
			t.Error("Conforms = true, want false when partition column is wrong")
		}
	})
	t.Run("unsupported partition granularity MONTH fails", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			tbl := f.objects[DefaultLogsTable]
			tbl.TimePartitioning = &bigqueryapi.TimePartitioning{Type: "MONTH", Field: "timestamp"}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "logs table", StatusFail,
			"time partitioning has type MONTH, want DAY")
		if r.Conforms {
			t.Error("Conforms = true, want false when partition granularity is MONTH")
		}
	})
}

func TestRunTableProblems(t *testing.T) {
	t.Run("not a table", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() { f.objects[DefaultMetricsTable].Type = "VIEW" })
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "metrics table", StatusFail,
			"test-project.telemetry.otel_metrics is a VIEW, not a table", "MetricsDDL and MetricsDedupViewDDL")
	})
	t.Run("metadata denied", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.getFailures[DefaultTracesTable] = apiFailure{code: http.StatusForbidden, reason: "accessDenied",
				message: "Access Denied: Table test-project:telemetry.otel_spans"}
			f.granted[DefaultTracesTable] = []string{permTablesUpdateData}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "traces table", StatusFail,
			"permission denied reading table metadata: Access Denied", "Grant the collector's identity bigquery.tables.get")
		// The permission check still runs, and names what is missing.
		expectCheck(t, r, CategoryIAM, "traces table permissions", StatusFail, "missing bigquery.tables.get")
	})
	t.Run("metadata unreadable", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.getFailures[DefaultQuarantineTable] = apiFailure{code: http.StatusBadRequest, reason: "invalid", message: "Invalid table ID"}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategorySchema, "quarantine table", StatusFail, "could not read table metadata: Invalid table ID")
	})
}

func TestRunRequirePartitionFilter(t *testing.T) {
	for _, tc := range []struct {
		name    string
		require func(*bigqueryapi.Table)
	}{
		{"on the table", func(tbl *bigqueryapi.Table) { tbl.RequirePartitionFilter = true }},
		{"on its time partitioning", func(tbl *bigqueryapi.Table) {
			tbl.TimePartitioning = &bigqueryapi.TimePartitioning{Type: "HOUR", Field: "start_time", RequirePartitionFilter: true}
		}},
	} {
		t.Run(tc.name+", unprunable views skipped", func(t *testing.T) {
			f := newFake(t)
			f.edit(func() {
				tc.require(f.objects[DefaultTracesTable])
				for _, v := range unprunableViews {
					delete(f.objects, v)
				}
			})
			r := f.run(f.config())
			if !r.Conforms || r.Summary.Warn != len(unprunableViews) {
				t.Errorf("Conforms = %v, Summary = %+v, want a conformant report with %d warnings:%s",
					r.Conforms, r.Summary, len(unprunableViews), listChecks(r))
			}
			expectCheck(t, r, CategorySchema, "traces table", StatusPass,
				"queries must filter on its partitioning column (require_partition_filter)")
			for _, v := range unprunableViews {
				expectCheck(t, r, CategoryViews, v, StatusWarn,
					"not created, as expected while test-project.telemetry.otel_spans requires a partition filter",
					"auto_create.allow_unprunable_views", "require_partition_filter = false")
			}
			// Views that do not exist are not dry-run.
			if _, queries := f.recorded(); len(queries) != 1+3+len(companionViews)-len(unprunableViews) {
				t.Errorf("queries = %q, want the probe and one dry run per existing view", queries)
			}
		})
	}
	t.Run("unprunable views present", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.objects[DefaultTracesTable].RequirePartitionFilter = true
			for _, v := range unprunableViews {
				f.dryRunFailures[v] = partitionFilterFailure()
			}
		})
		r := f.run(f.config())
		if r.Conforms || r.Summary.Fail != len(unprunableViews) {
			t.Errorf("Conforms = %v, Summary = %+v, want %d failures:%s", r.Conforms, r.Summary, len(unprunableViews), listChecks(r))
		}
		for _, v := range unprunableViews {
			expectCheck(t, r, CategoryViews, v, StatusFail,
				"require_partition_filter conflict: Cannot query over table 'test-project.telemetry.otel_spans'",
				"ALTER TABLE `test-project.telemetry.otel_spans` SET OPTIONS (require_partition_filter = false)",
				"DROP VIEW `test-project.telemetry."+v+"`", "auto_create.allow_unprunable_views off", "auto_create.companion_tvfs")
		}
	})
	t.Run("unprunable view missing without the filter", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() { delete(f.objects, schema.GenAILogsViewName) })
		r := f.run(f.config())
		expectCheck(t, r, CategoryViews, schema.GenAILogsViewName, StatusFail, "view not found", "auto_create.companion_views")
	})
}

func TestRunCustomTableNames(t *testing.T) {
	f := newFake(t)
	for _, tbl := range []struct {
		old, renamed string
		ts           *storagepb.TableSchema
	}{
		{DefaultTracesTable, "spans_v2", schema.SpansTableSchema()},
		{DefaultLogsTable, "logs_v2", schema.LogsTableSchema()},
		{DefaultMetricsTable, "metrics_v2", schema.MetricsTableSchema()},
		{DefaultQuarantineTable, "dead_letter", schema.QuarantineTableSchema()},
	} {
		f.edit(func() { delete(f.objects, tbl.old) })
		f.addTable(tbl.renamed, tbl.ts)
	}
	f.edit(func() {
		f.objects["spans_v2"].RequirePartitionFilter = true
		delete(f.objects, schema.GenAIAgentTrajectoryViewName)
	})
	cfg := f.config()
	cfg.TracesTable, cfg.LogsTable, cfg.MetricsTable, cfg.QuarantineTable = "spans_v2", "logs_v2", "metrics_v2", "dead_letter"
	r := f.run(cfg)
	for label, id := range map[string]string{
		"traces table": "spans_v2", "logs table": "logs_v2", "metrics table": "metrics_v2", "quarantine table": "dead_letter",
	} {
		if c := expectCheck(t, r, CategorySchema, label, StatusPass); c.Resource != testProject+"."+testDataset+"."+id {
			t.Errorf("%s resource = %q, want %s", label, c.Resource, id)
		}
	}
	expectCheck(t, r, CategoryViews, schema.GenAIAgentTrajectoryViewName, StatusWarn,
		"test-project.telemetry.spans_v2 requires a partition filter", "auto_create.companion_tvfs", "start_time-bounded spans_v2_dedup subquery")
	expectCheck(t, r, CategoryStorageWrite, "default stream", StatusPass, "tables/spans_v2/streams/_default")
}

func TestRunViewDryRunFailures(t *testing.T) {
	for _, tc := range []struct {
		name     string
		view     string
		failure  apiFailure
		contains []string
	}{
		{"filter does not reach the partitioned table", schema.GenAIModelCostsViewName, partitionFilterFailure(),
			[]string{"require_partition_filter conflict: a filter on usage_hour does not reach the partitioned table", "auto_create.companion_views"}},
		{"does not compile", schema.GenAISpansViewName,
			apiFailure{code: http.StatusBadRequest, reason: "invalidQuery", message: "Unrecognized name: gen_ai_system at [3:5]"},
			[]string{"the view does not compile: Unrecognized name: gen_ai_system", "Recreate the view"}},
		{"reads a missing table", schema.MCPSpansViewName, notFound(DefaultTracesTable + "_dedup"),
			[]string{"the view reads a table or view that does not exist", "otel_spans_dedup"}},
		{"denied", schema.GenAIMetricsViewName,
			apiFailure{code: http.StatusForbidden, reason: "accessDenied", message: "Access Denied: Table test-project:telemetry.otel_metrics"},
			[]string{"dry run denied: Access Denied", "bigquery.tables.getData", "roles/bigquery.dataViewer"}},
		{"job error: invalid query", schema.GenAIToolUsageViewName,
			apiFailure{reason: "invalidQuery", message: "Syntax error: Unexpected keyword"},
			[]string{"the view does not compile: Syntax error: Unexpected keyword"}},
		{"job error: not found", schema.MCPToolUsageViewName,
			apiFailure{reason: "notFound", message: "Not found: Table test-project:telemetry.v_mcp_spans"},
			[]string{"the view reads a table or view that does not exist"}},
		{"job error: access denied", schema.SpansAsAllSpansViewName,
			apiFailure{reason: "accessDenied", message: "Access Denied: Table test-project:telemetry.otel_spans_dedup"},
			[]string{"dry run denied", "bigquery.tables.getData"}},
		{"job error: partition filter", schema.GenAIMetricExemplarsViewName,
			apiFailure{reason: "invalidQuery", message: partitionFilterFailure().message},
			[]string{"require_partition_filter conflict", "DROP VIEW `test-project.telemetry.v_gen_ai_metric_exemplars`"}},
		{"other failure", schema.GenAISessionsViewName,
			apiFailure{reason: "resourcesExceeded", message: "Resources exceeded during query execution"},
			[]string{"dry run failed: Resources exceeded during query execution"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			f.edit(func() { f.dryRunFailures[tc.view] = tc.failure })
			r := f.run(f.config())
			expectCheck(t, r, CategoryViews, tc.view, StatusFail, tc.contains...)
			if r.Conforms || r.Summary.Fail != 1 {
				t.Errorf("Conforms = %v, Summary = %+v, want exactly one failure:%s", r.Conforms, r.Summary, listChecks(r))
			}
		})
	}
}

func TestRunViewMetadataProblems(t *testing.T) {
	t.Run("view missing", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() { delete(f.objects, schema.MCPSpansViewName) })
		r := f.run(f.config())
		expectCheck(t, r, CategoryViews, schema.MCPSpansViewName, StatusFail, "view not found",
			"auto_create.companion_views set to true", "--checks=schema,iam,storage-write")
	})
	t.Run("not a view", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() { f.objects[schema.GenAISpansViewName].Type = "TABLE" })
		r := f.run(f.config())
		expectCheck(t, r, CategoryViews, schema.GenAISpansViewName, StatusFail,
			"test-project.telemetry.v_gen_ai_spans is a TABLE, not a view", "Drop it")
	})
	t.Run("metadata unreadable", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.getFailures[schema.GenAISpansViewName] = apiFailure{code: http.StatusBadRequest, reason: "invalid", message: "Invalid table ID"}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategoryViews, schema.GenAISpansViewName, StatusFail, "could not read view metadata: Invalid table ID")
	})
	t.Run("metadata denied, dry run allowed", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.getFailures[schema.GenAISpansViewName] = apiFailure{code: http.StatusForbidden, reason: "accessDenied", message: "Access Denied"}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategoryViews, schema.GenAISpansViewName, StatusPass, "dry run with a filter on start_time compiles")
	})
}

func TestRunJobsCreateProbe(t *testing.T) {
	t.Run("denied", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.probeFailure = &apiFailure{code: http.StatusForbidden, reason: "accessDenied",
				message: "Access Denied: Project test-project: User does not have bigquery.jobs.create permission in project test-project."}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategoryIAM, "bigquery.jobs.create", StatusFail, "dry-run query jobs are denied: Access Denied",
			"roles/bigquery.jobUser", "auto_create.search_indexes", "auto_create.companion_tvfs", "--checks=schema,iam,storage-write")
		for _, cv := range companionViews {
			expectCheck(t, r, CategoryViews, cv.name, StatusSkip, "not checked: dry runs need bigquery.jobs.create")
		}
		if _, queries := f.recorded(); !slices.Equal(queries, []string{jobsCreateProbeSQL}) {
			t.Errorf("queries = %q, want only the probe", queries)
		}
		if r.Summary.Fail != 1 || r.Summary.Skip != len(companionViews)+3 {
			t.Errorf("Summary = %+v, want 1 failure and %d skips", r.Summary, len(companionViews)+3)
		}
	})
	t.Run("other failure", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.probeFailure = &apiFailure{code: http.StatusBadRequest, reason: "invalid", message: "Invalid project ID"}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategoryIAM, "bigquery.jobs.create", StatusFail, "could not run a dry-run query job: Invalid project ID")
		// The view dry runs still report what they find.
		expectCheck(t, r, CategoryViews, schema.GenAISpansViewName, StatusPass)
	})
}

func TestRunTablePermissions(t *testing.T) {
	t.Run("missing updateData", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() { f.granted[DefaultTracesTable] = []string{permTablesGet} })
		r := f.run(f.config())
		expectCheck(t, r, CategoryIAM, "traces table permissions", StatusFail, "missing bigquery.tables.updateData",
			"Grant the collector's identity bigquery.tables.updateData on dataset test-project.telemetry",
			"gcloud iam roles create otelCollectorWriter --project=test-project "+
				"--permissions=bigquery.datasets.get,bigquery.tables.get,bigquery.tables.updateData",
			"roles/bigquery.dataEditor", "run it as the collector's identity")
		if r.Conforms || r.Summary.Fail != 1 {
			t.Errorf("Conforms = %v, Summary = %+v, want exactly one failure", r.Conforms, r.Summary)
		}
	})
	t.Run("missing both", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() { f.granted[DefaultLogsTable] = nil })
		r := f.run(f.config())
		expectCheck(t, r, CategoryIAM, "logs table permissions", StatusFail,
			"missing bigquery.tables.get and bigquery.tables.updateData")
	})
	t.Run("test fails", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.iamFailures[DefaultMetricsTable] = apiFailure{code: http.StatusBadRequest, reason: "invalid", message: "Invalid permission"}
		})
		r := f.run(f.config())
		expectCheck(t, r, CategoryIAM, "metrics table permissions", StatusFail, "could not test permissions: Invalid permission")
	})
	t.Run("table gone", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() { f.iamFailures[DefaultMetricsTable] = notFound(DefaultMetricsTable) })
		r := f.run(f.config())
		expectCheck(t, r, CategoryIAM, "metrics table permissions", StatusFail, "cannot test permissions: table not found")
		if r.Conforms {
			t.Error("Conforms = true when testIamPermissions returned 404")
		}
	})
	t.Run("iam-only with missing tables fails", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			for _, id := range []string{DefaultTracesTable, DefaultLogsTable, DefaultMetricsTable, DefaultQuarantineTable} {
				delete(f.objects, id)
			}
		})
		cfg := f.config()
		cfg.Checks = []Category{CategoryIAM}
		r := f.run(cfg)
		if r.Conforms || r.Summary.Fail != 4 || r.Summary.Skip != 0 {
			t.Errorf("Conforms = %v, Summary = %+v, want 4 failures and 0 skips:%s", r.Conforms, r.Summary, listChecks(r))
		}
		expectCheck(t, r, CategoryIAM, "traces table permissions", StatusFail, "cannot test permissions: table not found")
	})
	t.Run("iam-only with testIamPermissions 404 fails", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() { f.iamFailures[DefaultTracesTable] = notFound(DefaultTracesTable) })
		cfg := f.config()
		cfg.Checks = []Category{CategoryIAM}
		r := f.run(cfg)
		if r.Conforms || r.Summary.Fail != 1 {
			t.Errorf("Conforms = %v, Summary = %+v, want 1 failure:%s", r.Conforms, r.Summary, listChecks(r))
		}
		expectCheck(t, r, CategoryIAM, "traces table permissions", StatusFail, "cannot test permissions: table not found")
	})
}

func TestRunStorageWriteProbe(t *testing.T) {
	const stream = "projects/test-project/datasets/telemetry/tables/otel_spans/streams/_default"
	for _, tc := range []struct {
		name     string
		err      error
		want     Status
		contains []string
	}{
		{"answers", nil, StatusPass,
			[]string{"GetWriteStream answered for " + stream + " (type COMMITTED, location EU)"}},
		{"table not found", status.Error(codes.NotFound, "Requested entity was not found."), StatusPass,
			[]string{"endpoint reachable; the table does not exist yet (see the schema checks): Requested entity was not found."}},
		{"permission denied", status.Error(codes.PermissionDenied, "Permission 'TABLES_UPDATE_DATA' denied on resource"), StatusFail,
			[]string{"endpoint reachable, but GetWriteStream was denied: Permission 'TABLES_UPDATE_DATA'",
				"Grant the collector's identity bigquery.tables.updateData", "otelCollectorWriter"}},
		{"unauthenticated", status.Error(codes.Unauthenticated, "Request had invalid authentication credentials."), StatusFail,
			[]string{"credentials were rejected: Request had invalid authentication credentials.",
				"gcloud auth application-default login", "GOOGLE_APPLICATION_CREDENTIALS"}},
		{"other error", status.Error(codes.FailedPrecondition, "precondition failed"), StatusFail,
			[]string{"Storage Write API endpoint unreachable", "precondition failed", "bigquerystorage.googleapis.com:443"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			ws, opts := startWriteServer(t, tc.err)
			cfg := f.config()
			cfg.WriteClientOptions = opts
			r := f.run(cfg)
			c := expectCheck(t, r, CategoryStorageWrite, "default stream", tc.want, tc.contains...)
			if c.Resource != "test-project.telemetry.otel_spans" {
				t.Errorf("resource = %q, want the traces table", c.Resource)
			}
			if got := ws.requested(); !slices.Equal(got, []string{stream}) {
				t.Errorf("GetWriteStream calls = %q, want one for %s", got, stream)
			}
		})
	}
	t.Run("probes the first table that exists", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() { delete(f.objects, DefaultTracesTable) })
		ws, opts := startWriteServer(t, nil)
		cfg := f.config()
		cfg.WriteClientOptions = opts
		f.run(cfg)
		want := []string{"projects/test-project/datasets/telemetry/tables/otel_logs/streams/_default"}
		if got := ws.requested(); !slices.Equal(got, want) {
			t.Errorf("GetWriteStream calls = %q, want %q", got, want)
		}
	})
	t.Run("unreachable", func(t *testing.T) {
		f := newFake(t)
		var dialAttempts atomic.Int32
		cfg := f.config()
		cfg.WriteClientOptions = append(
			insecureWriteOptions("passthrough:///unreachable.invalid:443"),
			option.WithGRPCDialOption(grpc.WithNoProxy()),
			option.WithGRPCDialOption(grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
				dialAttempts.Add(1)
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
			})),
		)
		cfg.ProbeTimeout = 300 * time.Millisecond
		start := time.Now()
		r := f.run(cfg)
		if elapsed := time.Since(start); elapsed > 20*time.Second {
			t.Errorf("Run took %v; the probe timeout should bound it", elapsed)
		}
		if dialAttempts.Load() == 0 {
			t.Error("expected injected gRPC dialer to be invoked at least once")
		}
		expectCheck(t, r, CategoryStorageWrite, "default stream", StatusFail, "Storage Write API endpoint unreachable",
			"bigquerystorage.googleapis.com:443", "Private Google Access", "VPC Service Controls perimeter around project test-project")
	})
}

func TestRunSignalSubsets(t *testing.T) {
	t.Run("logs only", func(t *testing.T) {
		f := newFake(t)
		ws, opts := startWriteServer(t, nil)
		cfg := f.config()
		cfg.Signals = []Signal{SignalLogs}
		cfg.WriteClientOptions = opts
		r := f.run(cfg)
		for _, label := range []string{"traces table", "metrics table"} {
			if hasCheck(r, CategorySchema, label) {
				t.Errorf("logs-only run checked the %s", label)
			}
		}
		expectCheck(t, r, CategorySchema, "logs table", StatusPass)
		expectCheck(t, r, CategorySchema, "quarantine table", StatusPass)
		expectCheck(t, r, CategoryViews, schema.GenAILogsViewName, StatusSkip,
			"not checked: the view reads the logs and traces tables, and this run leaves out traces")
		expectCheck(t, r, CategoryViews, schema.GenAIMetricExemplarsViewName, StatusSkip, "this run leaves out metrics and traces")
		expectCheck(t, r, CategoryViews, "otel_logs_dedup", StatusPass)
		expectCheck(t, r, CategoryViews, schema.LogsAsAllLogsViewName, StatusPass)
		if r.Summary.Skip != len(companionViews)+1 || !hasCheck(r, CategoryIAM, "bigquery.jobs.create") {
			t.Errorf("Summary = %+v, want 13 views skipped and jobs.create present:%s", r.Summary, listChecks(r))
		}
		if _, queries := f.recorded(); len(queries) != 3 {
			t.Errorf("queries = %q, want jobs.create probe + otel_logs_dedup + otel_logs_as_alllogs dry runs", queries)
		}
		want := []string{"projects/test-project/datasets/telemetry/tables/otel_logs/streams/_default"}
		if got := ws.requested(); !slices.Equal(got, want) {
			t.Errorf("GetWriteStream calls = %q, want %q", got, want)
		}
	})
	t.Run("traces and metrics without quarantine", func(t *testing.T) {
		f := newFake(t)
		cfg := f.config()
		cfg.Signals = []Signal{SignalTraces, SignalMetrics}
		cfg.SkipQuarantine = true
		r := f.run(cfg)
		for _, label := range []string{"logs table", "quarantine table"} {
			if hasCheck(r, CategorySchema, label) || hasCheck(r, CategoryIAM, label+" permissions") {
				t.Errorf("run checked the %s", label)
			}
		}
		expectCheck(t, r, CategoryViews, schema.GenAILogsViewName, StatusSkip, "this run leaves out logs")
		expectCheck(t, r, CategoryViews, schema.GenAIMetricExemplarsViewName, StatusPass)
		if r.Summary != (Summary{Pass: 23, Skip: 3}) {
			t.Errorf("Summary = %+v, want 23 passes and 3 skips:%s", r.Summary, listChecks(r))
		}
	})
}

func TestRunCheckSubsets(t *testing.T) {
	t.Run("storage write only", func(t *testing.T) {
		f := newFake(t)
		cfg := f.config()
		cfg.Checks = []Category{CategoryStorageWrite}
		r := f.run(cfg)
		if len(r.Checks) != 1 || r.Checks[0].Category != CategoryStorageWrite || !r.Conforms {
			t.Errorf("checks:%s\nwant only a passing write probe", listChecks(r))
		}
		if requests, _ := f.recorded(); len(requests) != 0 {
			t.Errorf("calls = %q, want zero REST calls", requests)
		}
	})
	t.Run("views only, dataset missing", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.datasetFailure = &apiFailure{code: http.StatusNotFound, reason: "notFound", message: "Not found"}
		})
		cfg := f.config()
		cfg.Checks = []Category{CategoryViews}
		r := f.run(cfg)
		// A missing dataset fails the report when REST check categories run.
		expectCheck(t, r, CategorySchema, "dataset", StatusFail, "dataset not found")
		if r.Conforms || len(r.Checks) != 1 {
			t.Errorf("Conforms = %v, checks:%s\nwant only the dataset failure", r.Conforms, listChecks(r))
		}
	})
	t.Run("schema only", func(t *testing.T) {
		f := newFake(t)
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		r := f.run(cfg)
		if r.Summary != (Summary{Pass: 5}) {
			t.Errorf("Summary = %+v, want the 5 schema checks:%s", r.Summary, listChecks(r))
		}
		requests, queries := f.recorded()
		if len(queries) != 0 || slices.ContainsFunc(requests, func(req string) bool { return strings.HasPrefix(req, "POST ") }) {
			t.Errorf("schema-only run made calls %q", requests)
		}
	})
	t.Run("views only", func(t *testing.T) {
		f := newFake(t)
		cfg := f.config()
		cfg.Checks = []Category{CategoryViews}
		r := f.run(cfg)
		// The jobs.create probe the dry runs depend on is reported too.
		if r.Summary != (Summary{Pass: len(companionViews) + 4}) || !hasCheck(r, CategoryIAM, "bigquery.jobs.create") {
			t.Errorf("Summary = %+v, want the view checks and the jobs.create probe:%s", r.Summary, listChecks(r))
		}
	})
}

func TestRunReturnsPartialReportWhenContextEnds(t *testing.T) {
	f := newFake(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, err := Run(ctx, f.config())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
	reqs, _ := f.recorded()
	if len(reqs) != 0 {
		t.Errorf("recorded %d REST requests on pre-canceled context, want 0: %v", len(reqs), reqs)
	}
	if r == nil || r.Conforms || !r.Incomplete || len(r.Checks) != 1 || r.Checks[0].Name != "validation incomplete" {
		t.Fatalf("Run() report = %+v, want incomplete report with single validation incomplete check", r)
	}
}

func TestReportJSONOmitsIncompleteWhenComplete(t *testing.T) {
	f := newFake(t)
	r := f.run(f.config())
	if !r.Conforms || r.Incomplete {
		t.Fatalf("expected conformant complete report, got conforms=%v incomplete=%v", r.Conforms, r.Incomplete)
	}
	var raw bytes.Buffer
	if err := r.WriteJSON(&raw); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if strings.Contains(raw.String(), `"incomplete"`) {
		t.Fatalf("passing JSON report must omit incomplete key:\n%s", raw.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw.Bytes(), &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if _, exists := decoded["incomplete"]; exists {
		t.Fatalf("decoded JSON unexpectedly contains incomplete key: %v", decoded["incomplete"])
	}
}

func TestRunSingleDestinationMidTableMetadataCanceled(t *testing.T) {
	t.Run("mid_table_stops_remaining_and_skips_schema", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var tableMetaCalls int
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case datasetPath:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
			case tablesPath + DefaultTracesTable:
				tableMetaCalls++
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tableReference": map[string]any{"projectId": testProject, "datasetId": testDataset, "tableId": DefaultTracesTable},
					"type":           "TABLE",
				})
			default:
				tableMetaCalls++
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(bqSrv.Close)

		bqClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base:   bqSrv.Client().Transport,
				should: func(r *http.Request) bool { return r.URL.Path == tablesPath+DefaultTracesTable },
				cancel: cancel,
			},
		}

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces, SignalLogs},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema},
			ClientOptions:  []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if tableMetaCalls != 1 {
			t.Errorf("tableMetaCalls = %d, want 1", tableMetaCalls)
		}
		if r == nil || r.Conforms || !r.Incomplete {
			t.Fatalf("report = (conforms=%v incomplete=%v fail=%d), want (false, true); checks=%+v",
				r.Conforms, r.Incomplete, r.Summary.Fail, r.Checks)
		}
		var sawTracesSchemaCheck, sawLogsCheck, sawIncomplete bool
		for _, c := range r.Checks {
			if strings.Contains(c.Detail, "could not read table metadata") {
				t.Errorf("unexpected spurious table metadata failure: %+v", c)
			}
			if c.Category == CategorySchema && c.Name == "traces table" {
				sawTracesSchemaCheck = true
			}
			if strings.Contains(c.Resource, DefaultLogsTable) {
				sawLogsCheck = true
			}
			if c.Name == "validation incomplete" && c.Status == StatusFail {
				sawIncomplete = true
			}
		}
		if !sawTracesSchemaCheck {
			t.Errorf("expected completed table 1 schema check to be preserved; checks=%+v", r.Checks)
		}
		if sawLogsCheck {
			t.Errorf("unexpected check emitted for unfetched table 2; checks=%+v", r.Checks)
		}
		if !sawIncomplete {
			t.Errorf("missing validation incomplete check; checks=%+v", r.Checks)
		}
	})

	t.Run("final_table_aborted_no_spurious_fail", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == datasetPath {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]any{"projectId": testProject, "datasetId": testDataset},
					"location":         "US",
				})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)

		bqClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == tablesPath+DefaultTracesTable {
					cancel()
					return nil, context.Canceled
				}
				return bqSrv.Client().Transport.RoundTrip(r)
			}),
		}

		r, err := Run(ctx, Config{
			Project:        testProject,
			Dataset:        testDataset,
			Signals:        []Signal{SignalTraces},
			SkipQuarantine: true,
			Checks:         []Category{CategorySchema},
			ClientOptions:  []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithHTTPClient(bqClient), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if r == nil || r.Conforms || !r.Incomplete || r.Summary.Fail != 1 {
			t.Fatalf("report = (conforms=%v incomplete=%v fail=%d), want (false, true, 1); checks=%+v",
				r.Conforms, r.Incomplete, r.Summary.Fail, r.Checks)
		}
		for _, c := range r.Checks {
			if c.Status == StatusFail && c.Name != "validation incomplete" {
				t.Errorf("unexpected spurious fail check: %+v", c)
			}
		}
	})
}

func TestRunSingleDestinationOffloadSkippedParity(t *testing.T) {
	t.Run("canceled_after_cmek_before_offload", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var gcsCalls int
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/serviceAccount") {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"email": testBQServiceAcct})
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(bqSrv.Close)

		kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bindings": []map[string]any{{
					"role":    roleKMSEncrypterDecrypter,
					"members": []string{testBQServiceMember},
				}},
			})
		}))
		t.Cleanup(kmsSrv.Close)

		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gcsCalls++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": defaultOffloadPermissions})
		}))
		t.Cleanup(gcsSrv.Close)

		kmsClient := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base:   kmsSrv.Client().Transport,
				should: func(*http.Request) bool { return true },
				cancel: cancel,
			},
		}

		r, err := Run(ctx, Config{
			Project:              testProject,
			Dataset:              testDataset,
			Signals:              []Signal{SignalLogs},
			SkipQuarantine:       true,
			Checks:               []Category{CategoryCMEK, CategoryOffload},
			KMSKeys:              []string{testKMSKey1},
			OffloadBucket:        "my-offload-bucket",
			ClientOptions:        []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
			KMSClientOptions:     []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
			StorageClientOptions: []option.ClientOption{option.WithEndpoint(gcsSrv.URL), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if gcsCalls != 0 {
			t.Errorf("gcsCalls = %d, want 0", gcsCalls)
		}
		if r == nil || r.Conforms || !r.Incomplete || r.Summary.Fail != 1 {
			t.Fatalf("report = (conforms=%v incomplete=%v fail=%d), want (false, true, 1); checks=%+v",
				r.Conforms, r.Incomplete, r.Summary.Fail, r.Checks)
		}
		var found bool
		for _, c := range r.Checks {
			if c.Category == CategoryOffload && c.Name == "validation incomplete" &&
				c.Status == StatusFail && c.Resource == "my-offload-bucket" &&
				strings.Contains(c.Detail, "offload check skipped") {
				found = true
			}
		}
		if !found {
			t.Errorf("missing offload-attributed validation incomplete check: %+v", r.Checks)
		}
	})

	t.Run("pre_canceled_offload_only", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		var gcsCalls int
		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			gcsCalls++
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(gcsSrv.Close)

		r, err := Run(ctx, Config{
			Project:              testProject,
			Dataset:              testDataset,
			Checks:               []Category{CategoryOffload},
			OffloadBucket:        "my-offload-bucket",
			StorageClientOptions: []option.ClientOption{option.WithEndpoint(gcsSrv.URL), option.WithoutAuthentication()},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if gcsCalls != 0 {
			t.Errorf("gcsCalls = %d, want 0", gcsCalls)
		}
		if r == nil || r.Conforms || !r.Incomplete || r.Summary.Fail != 1 || len(r.Checks) != 1 {
			t.Fatalf("report = %+v, want single incomplete offload failure", r)
		}
		chk := r.Checks[0]
		if chk.Category != CategoryOffload || chk.Resource != "my-offload-bucket" || !strings.Contains(chk.Detail, "offload check skipped") {
			t.Errorf("check = %+v, want CategoryOffload on my-offload-bucket with offload check skipped", chk)
		}
	})
}

func TestRunViewsCanceledShortCircuits(t *testing.T) {
	t.Run("canceled_during_jobs_create_probe", func(t *testing.T) {
		f := newFake(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var viewOrRoutineCalls int
		hc := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == jobsPath {
					cancel()
					return nil, context.Canceled
				}
				if strings.HasPrefix(r.URL.Path, tablesPath) {
					tbl := strings.TrimPrefix(r.URL.Path, tablesPath)
					if tbl != DefaultTracesTable && tbl != DefaultLogsTable && tbl != DefaultMetricsTable && tbl != DefaultQuarantineTable {
						viewOrRoutineCalls++
					}
				}
				if strings.HasPrefix(r.URL.Path, routinesPath) {
					viewOrRoutineCalls++
				}
				return f.srv.Client().Transport.RoundTrip(r)
			}),
		}

		cfg := f.config()
		cfg.Checks = []Category{CategoryViews}
		cfg.ClientOptions = []option.ClientOption{
			option.WithEndpoint(f.srv.URL + "/bigquery/v2/"),
			option.WithHTTPClient(hc),
			option.WithoutAuthentication(),
		}
		r, err := Run(ctx, cfg)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if viewOrRoutineCalls != 0 {
			t.Errorf("viewOrRoutineCalls = %d, want 0 after jobs.create cancel", viewOrRoutineCalls)
		}
		if r == nil || r.Conforms || !r.Incomplete || r.Summary.Fail != 1 || r.Summary.Skip != 0 {
			t.Fatalf("report = (conforms=%v incomplete=%v fail=%d skip=%d), want (false, true, 1, 0); checks=%+v",
				r.Conforms, r.Incomplete, r.Summary.Fail, r.Summary.Skip, r.Checks)
		}
		for _, c := range r.Checks {
			if c.Status == StatusFail && c.Name != "validation incomplete" {
				t.Errorf("unexpected spurious fail check: %+v", c)
			}
		}
	})

	t.Run("canceled_mid_views_loop", func(t *testing.T) {
		f := newFake(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var (
			viewGetCalls int
			jobCalls     int
		)
		hc := &http.Client{
			Transport: &cancelAfterCloseTransport{
				base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if strings.HasPrefix(r.URL.Path, tablesPath) {
						tbl := strings.TrimPrefix(r.URL.Path, tablesPath)
						if tbl != DefaultTracesTable && tbl != DefaultLogsTable && tbl != DefaultMetricsTable && tbl != DefaultQuarantineTable {
							viewGetCalls++
						}
					}
					if r.URL.Path == jobsPath {
						jobCalls++
					}
					return f.srv.Client().Transport.RoundTrip(r)
				}),
				should: func(r *http.Request) bool {
					// jobCalls==1 is jobs.create probe; jobCalls==2 is the first view dry-run.
					return r.URL.Path == jobsPath && jobCalls == 2
				},
				cancel: cancel,
			},
		}

		cfg := f.config()
		cfg.Checks = []Category{CategoryViews}
		cfg.ClientOptions = []option.ClientOption{
			option.WithEndpoint(f.srv.URL + "/bigquery/v2/"),
			option.WithHTTPClient(hc),
			option.WithoutAuthentication(),
		}
		r, err := Run(ctx, cfg)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if viewGetCalls != 1 {
			t.Errorf("viewGetCalls = %d, want 1 (must stop probing remaining views after cancel)", viewGetCalls)
		}
		if r == nil || r.Conforms || !r.Incomplete || r.Summary.Fail != 1 {
			t.Fatalf("report = (conforms=%v incomplete=%v fail=%d), want (false, true, 1); checks=%+v",
				r.Conforms, r.Incomplete, r.Summary.Fail, r.Checks)
		}
	})
}

func TestRunDeadlineExceededAndTextOutput(t *testing.T) {
	f := newFake(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	r, err := Run(ctx, f.config())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
	}
	if r == nil || r.Conforms || !r.Incomplete || r.Summary.Fail != 1 {
		t.Fatalf("report = %+v, want incomplete report with 1 failure", r)
	}
	if !strings.Contains(r.Checks[0].Detail, "context deadline exceeded") {
		t.Errorf("detail = %q, want context deadline exceeded", r.Checks[0].Detail)
	}
	var text bytes.Buffer
	if err := r.WriteText(&text); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	out := text.String()
	for _, want := range []string{"NOT CONFORMANT", "FAIL", "validation incomplete", "context deadline exceeded"} {
		if !strings.Contains(out, want) {
			t.Errorf("WriteText output missing %q:\n%s", want, out)
		}
	}
}

func TestRunSingleDestinationCanceledAfterPassingChecksMarksIncomplete(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var kmsCalls int
	bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/serviceAccount") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "bq-123@bigquery-encryption.iam.gserviceaccount.com"})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(bqSrv.Close)

	kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		kmsCalls++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"bindings": []map[string]any{{
				"role":    roleKMSEncrypterDecrypter,
				"members": []string{"serviceAccount:bq-123@bigquery-encryption.iam.gserviceaccount.com"},
			}},
		})
	}))
	t.Cleanup(kmsSrv.Close)

	kmsClient := &http.Client{
		Transport: &cancelAfterCloseTransport{
			base:   kmsSrv.Client().Transport,
			should: func(*http.Request) bool { return true },
			cancel: cancel,
		},
	}

	r, err := Run(ctx, Config{
		Project:          testProject,
		Dataset:          testDataset,
		Signals:          []Signal{SignalLogs},
		SkipQuarantine:   true,
		Checks:           []Category{CategoryCMEK},
		KMSKeys:          []string{testKMSKey1},
		ClientOptions:    []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
		KMSClientOptions: []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithHTTPClient(kmsClient), option.WithoutAuthentication()},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
	if kmsCalls != 1 {
		t.Fatalf("kmsCalls = %d, want 1", kmsCalls)
	}
	if r == nil || r.Conforms || r.Summary.Fail == 0 {
		t.Fatalf("Run() report = %+v, want non-conformant with fail >= 1", r)
	}
	var raw bytes.Buffer
	if err := r.WriteJSON(&raw); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var wire struct {
		Conforms   bool    `json:"conforms"`
		Incomplete bool    `json:"incomplete"`
		Summary    Summary `json:"summary"`
	}
	if err := json.Unmarshal(raw.Bytes(), &wire); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if wire.Conforms || !wire.Incomplete || wire.Summary.Fail == 0 {
		t.Fatalf("JSON = (conforms=%v incomplete=%v fail=%d), want (false, true, >=1)\n%s",
			wire.Conforms, wire.Incomplete, wire.Summary.Fail, raw.String())
	}
}

func TestRunRejectsInvalidConfig(t *testing.T) {
	f := newFake(t)
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"project", func(c *Config) { c.Project = "Bad Project" }, `invalid BigQuery project ID "Bad Project"`},
		{"empty project", func(c *Config) { c.Project = "" }, `invalid BigQuery project ID ""`},
		{"dot-prefixed domain project", func(c *Config) { c.Project = ".example.com:my-proj" }, `invalid BigQuery project ID ".example.com:my-proj"`},
		{"dash-prefixed domain project", func(c *Config) { c.Project = "-example.com:my-proj" }, `invalid BigQuery project ID "-example.com:my-proj"`},
		{"oversize 129-char project", func(c *Config) { c.Project = strings.Repeat("a", 129) }, "invalid BigQuery project ID"},
		{"oversize 129-char domain project", func(c *Config) { c.Project = strings.Repeat("a", 117) + ".com:my-proj" }, "invalid BigQuery project ID"},
		{"dataset", func(c *Config) { c.Dataset = "my-dataset" }, `invalid BigQuery dataset ID "my-dataset"`},
		{"table", func(c *Config) { c.LogsTable = "logs.v2" }, `invalid BigQuery table ID "logs.v2"`},
		{"whitespace-only table", func(c *Config) { c.TracesTable = "   " }, `invalid BigQuery table ID "   "`},
		{"unicode whitespace-only table", func(c *Config) { c.LogsTable = "\u00a0\u3000" }, `invalid BigQuery table ID "\u00a0\u3000"`},
		{"two whitespace-only tables fail as invalid ID not collision", func(c *Config) { c.TracesTable, c.LogsTable = "   ", "   " }, `invalid BigQuery table ID "   "`},
		{"signal", func(c *Config) { c.Signals = []Signal{"profiles"} }, `unknown signal "profiles"`},
		{"category", func(c *Config) { c.Checks = []Category{"quota"} }, `unknown check category "quota"`},
		{"probe timeout", func(c *Config) { c.ProbeTimeout = -time.Second }, "probe timeout must not be negative"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := f.config()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate() = %v, want an error containing %q", err, tc.want)
			}
			r, err := Run(context.Background(), cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) || r != nil {
				t.Errorf("Run() = %v, %v; want no report and an error containing %q", r, err, tc.want)
			}
		})
	}
	if reqs, queries := f.recorded(); len(reqs) != 0 || len(queries) != 0 {
		t.Errorf("unexpected fake traffic for invalid configs: requests=%q queries=%q", reqs, queries)
	}
}

func TestProjectIDValidationBoundaryAndNoPanic(t *testing.T) {
	validProjects := []struct {
		name    string
		project string
	}{
		{"plain_short", "p"},
		{"numeric_project_number", "123456789012"},
		{"domain_scoped", "example.com:my-project"},
		{"max_128_plain", strings.Repeat("a", maxProjectIDLength)},
		{"max_128_domain", strings.Repeat("a", 116) + ".com:my-proj"},
	}
	for _, tc := range validProjects {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if len(tc.project) > maxProjectIDLength {
				t.Fatalf("test setup error: len(%q) = %d > %d", tc.project, len(tc.project), maxProjectIDLength)
			}
			cfg := Config{Project: tc.project, Dataset: testDataset}
			if err := cfg.normalize(); err != nil {
				t.Fatalf("normalize(%q) = %v, want nil", tc.project, err)
			}
			v := &validator{cfg: cfg}
			specs, err := v.tableSpecs()
			if err != nil {
				t.Fatalf("tableSpecs(%q) = %v, want nil", tc.project, err)
			}
			if len(specs) != 4 {
				t.Fatalf("len(tableSpecs(%q)) = %d, want 4", tc.project, len(specs))
			}
		})
	}

	invalidProjects := []struct {
		name    string
		project string
	}{
		{"dot_prefixed_domain", ".example.com:my-proj"},
		{"dash_prefixed_domain", "-example.com:my-proj"},
		{"bare_dot_domain", ".:my-proj"},
		{"bare_dash_domain", "-:my-proj"},
		{"over_128_plain", strings.Repeat("a", maxProjectIDLength+1)},
		{"over_128_domain", strings.Repeat("a", 117) + ".com:my-proj"},
	}
	for _, tc := range invalidProjects {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			cfg := Config{
				Project:       tc.project,
				Dataset:       testDataset,
				ClientOptions: []option.ClientOption{option.WithoutAuthentication()},
			}
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "invalid BigQuery project ID") {
				t.Errorf("Validate(%q) = %v, want invalid BigQuery project ID", tc.project, err)
			}
			r, err := Run(context.Background(), cfg)
			if err == nil || !strings.Contains(err.Error(), "invalid BigQuery project ID") || r != nil {
				t.Errorf("Run(%q) = (%v, %v), want nil report and invalid BigQuery project ID", tc.project, r, err)
			}
		})
	}

	for _, sig := range allSignals {
		t.Run("tableSpecs_returns_error_without_panic/"+string(sig), func(t *testing.T) {
			v := &validator{
				cfg: Config{
					Project:        ".example.com:my-proj",
					Dataset:        testDataset,
					Signals:        []Signal{sig},
					SkipQuarantine: true,
				},
			}
			specs, err := v.tableSpecs()
			if err == nil || !strings.Contains(err.Error(), "invalid BigQuery project identifier") {
				t.Fatalf("tableSpecs(%s) = (%v, %v), want invalid BigQuery project identifier error", sig, specs, err)
			}
		})
	}
}

func TestConfigValidateLeavesConfigUnchanged(t *testing.T) {
	cfg := Config{Project: testProject, Dataset: testDataset}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
	if !reflect.DeepEqual(cfg, Config{Project: testProject, Dataset: testDataset}) {
		t.Errorf("Validate() changed the config to %+v", cfg)
	}
}

func TestConfigValidateTableNameDistinctness(t *testing.T) {
	t.Run("checked_tables_must_differ_case_insensitively", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(*Config)
			want   string
		}{
			{
				name:   "traces_and_logs_exact",
				mutate: func(c *Config) { c.LogsTable = DefaultTracesTable },
				want:   `traces table "otel_spans" and logs table "otel_spans" must differ case-insensitively`,
			},
			{
				name:   "traces_and_metrics_mixed_case",
				mutate: func(c *Config) { c.MetricsTable = "OTEL_SPANS" },
				want:   `traces table "otel_spans" and metrics table "OTEL_SPANS" must differ case-insensitively`,
			},
			{
				name:   "logs_and_metrics_mixed_case",
				mutate: func(c *Config) { c.MetricsTable = "Otel_Logs" },
				want:   `logs table "otel_logs" and metrics table "Otel_Logs" must differ case-insensitively`,
			},
			{
				name:   "quarantine_and_traces_exact",
				mutate: func(c *Config) { c.QuarantineTable = DefaultTracesTable },
				want:   `traces table "otel_spans" and quarantine table "otel_spans" must differ case-insensitively`,
			},
			{
				name:   "quarantine_and_logs_mixed_case",
				mutate: func(c *Config) { c.QuarantineTable = "OTEL_LOGS" },
				want:   `logs table "otel_logs" and quarantine table "OTEL_LOGS" must differ case-insensitively`,
			},
			{
				name:   "quarantine_and_metrics_mixed_case",
				mutate: func(c *Config) { c.QuarantineTable = "Otel_Metrics" },
				want:   `metrics table "otel_metrics" and quarantine table "Otel_Metrics" must differ case-insensitively`,
			},
			{
				name:   "custom_names_mixed_case",
				mutate: func(c *Config) { c.TracesTable, c.LogsTable = "Spans_V2", "spans_v2" },
				want:   `traces table "Spans_V2" and logs table "spans_v2" must differ case-insensitively`,
			},
			{
				name:   "names_with_spaces_mixed_case",
				mutate: func(c *Config) { c.TracesTable, c.MetricsTable = "my spans", "My Spans" },
				want:   `traces table "my spans" and metrics table "My Spans" must differ case-insensitively`,
			},
			{
				// Pairs are reported in traces, logs, metrics, quarantine
				// order, whatever the order of Signals.
				name: "checked_signal_subset",
				mutate: func(c *Config) {
					c.Signals = []Signal{SignalMetrics, SignalLogs}
					c.MetricsTable = "OTEL_LOGS"
				},
				want: `logs table "otel_logs" and metrics table "OTEL_LOGS" must differ case-insensitively`,
			},
			{
				name: "checked_signal_subset_and_quarantine",
				mutate: func(c *Config) {
					c.Signals = []Signal{SignalLogs}
					c.QuarantineTable = DefaultLogsTable
				},
				want: `logs table "otel_logs" and quarantine table "otel_logs" must differ case-insensitively`,
			},
			{
				name: "every_table_same_name",
				mutate: func(c *Config) {
					c.TracesTable, c.LogsTable, c.MetricsTable, c.QuarantineTable = "shared", "SHARED", "Shared", "sHaReD"
				},
				want: `traces table "shared" and logs table "SHARED" must differ case-insensitively; ` +
					`traces table "shared" and metrics table "Shared" must differ case-insensitively; ` +
					`traces table "shared" and quarantine table "sHaReD" must differ case-insensitively; ` +
					`logs table "SHARED" and metrics table "Shared" must differ case-insensitively; ` +
					`logs table "SHARED" and quarantine table "sHaReD" must differ case-insensitively; ` +
					`metrics table "Shared" and quarantine table "sHaReD" must differ case-insensitively`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := Config{Project: testProject, Dataset: testDataset}
				tc.mutate(&cfg)
				err := cfg.Validate()
				if err == nil || err.Error() != tc.want {
					t.Errorf("Validate() = %v, want %q", err, tc.want)
				}
				if err == nil {
					// Run would go on to contact BigQuery with this config.
					return
				}
				r, err := Run(context.Background(), cfg)
				if err == nil || err.Error() != tc.want || r != nil {
					t.Errorf("Run() = %v, %v; want no report and error %q", r, err, tc.want)
				}
			})
		}
	})

	// Only the tables a run checks are compared, matching the exporter, which
	// compares quarantine.table with the signal tables only when quarantine
	// is enabled. A table left out of the run may carry a default name that
	// says nothing about the deployment, so it must not fail validation.
	t.Run("tables_left_out_of_the_run_are_not_compared", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(*Config)
		}{
			{
				name: "distinct_mixed_case_custom_names",
				mutate: func(c *Config) {
					c.TracesTable, c.LogsTable, c.MetricsTable, c.QuarantineTable = "Spans_V2", "Logs_V2", "Metrics_V2", "Dead_Letter"
				},
			},
			{
				name:   "space_and_underscore_differ",
				mutate: func(c *Config) { c.TracesTable, c.LogsTable = "my spans", "my_spans" },
			},
			{
				name: "unchecked_signal_default_matches_checked_signal",
				mutate: func(c *Config) {
					c.Signals = []Signal{SignalLogs}
					c.LogsTable = DefaultTracesTable
				},
			},
			{
				name: "unchecked_signals_match_each_other",
				mutate: func(c *Config) {
					c.Signals = []Signal{SignalTraces}
					c.LogsTable, c.MetricsTable = "x_tbl", "X_TBL"
				},
			},
			{
				name: "unchecked_signal_matches_quarantine",
				mutate: func(c *Config) {
					c.Signals = []Signal{SignalTraces, SignalMetrics}
					c.LogsTable = "OTEL_QUARANTINE"
				},
			},
			{
				name: "skipped_quarantine_matches_checked_signal",
				mutate: func(c *Config) {
					c.SkipQuarantine = true
					c.QuarantineTable = "OTEL_SPANS"
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := Config{Project: testProject, Dataset: testDataset}
				tc.mutate(&cfg)
				if err := cfg.Validate(); err != nil {
					t.Errorf("Validate() = %v, want nil", err)
				}
			})
		}
	})
}

func TestConfigDefaults(t *testing.T) {
	cfg := Config{Project: "example.com:my-project", Dataset: testDataset}
	if err := cfg.normalize(); err != nil {
		t.Fatalf("normalize() = %v", err)
	}
	want := Config{
		Project:         "example.com:my-project",
		Dataset:         testDataset,
		Signals:         []Signal{SignalTraces, SignalLogs, SignalMetrics},
		TracesTable:     "otel_spans",
		LogsTable:       "otel_logs",
		MetricsTable:    "otel_metrics",
		QuarantineTable: "otel_quarantine",
		Checks:          []Category{CategorySchema, CategoryViews, CategoryIAM, CategoryStorageWrite},
		ProbeTimeout:    DefaultProbeTimeout,
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("normalized config = %+v, want %+v", cfg, want)
	}
}

func TestParseSignals(t *testing.T) {
	got, err := ParseSignals(" logs, traces,logs ,")
	if want := []Signal{SignalLogs, SignalTraces}; err != nil || !slices.Equal(got, want) {
		t.Errorf("ParseSignals() = %v, %v; want %v", got, err, want)
	}
	for _, bad := range []string{"", " , ", "traces,profiles"} {
		if got, err := ParseSignals(bad); err == nil {
			t.Errorf("ParseSignals(%q) = %v, want an error", bad, got)
		}
	}
}

func TestParseCategories(t *testing.T) {
	got, err := ParseCategories("storage-write, schema,storage_write,views")
	if want := []Category{CategoryStorageWrite, CategorySchema, CategoryViews}; err != nil || !slices.Equal(got, want) {
		t.Errorf("ParseCategories() = %v, %v; want %v", got, err, want)
	}
	for _, bad := range []string{"", ",", "quota", "iam,quota"} {
		if got, err := ParseCategories(bad); err == nil {
			t.Errorf("ParseCategories(%q) = %v, want an error", bad, got)
		}
	}
}

func TestReportWriters(t *testing.T) {
	r := &Report{
		Project:       "p",
		Dataset:       "d",
		SchemaVersion: schema.Version,
		Summary:       Summary{Pass: 1, Warn: 1, Fail: 1, Skip: 1},
		Checks: []Check{
			{Category: CategorySchema, Name: "dataset", Resource: "p.d", Status: StatusPass, Detail: "dataset exists"},
			{Category: CategoryViews, Name: "v_gen_ai_logs", Resource: "p.d.v_gen_ai_logs", Status: StatusWarn,
				Detail: "not created", Remediation: "restart"},
			{Category: CategoryIAM, Name: "traces table permissions", Resource: "p.d.otel_spans", Status: StatusFail,
				Detail: "missing bigquery.tables.updateData", Remediation: "grant <role> & more"},
			{Category: CategoryStorageWrite, Name: "default stream", Resource: "p.d.otel_spans", Status: StatusSkip, Detail: "skipped"},
		},
	}
	var text bytes.Buffer
	if err := r.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	want := "bq-otel-validate: project p, dataset d, schema " + schema.Version + "\n" +
		"Permissions are those of the identity running this command; run it as the collector's identity.\n\n" +
		"PASS  schema" + strings.Repeat(" ", 9) + "dataset (p.d): dataset exists\n" +
		"WARN  views" + strings.Repeat(" ", 10) + "v_gen_ai_logs (p.d.v_gen_ai_logs): not created\n" +
		"      fix: restart\n" +
		"FAIL  iam" + strings.Repeat(" ", 12) + "traces table permissions (p.d.otel_spans): missing bigquery.tables.updateData\n" +
		"      fix: grant <role> & more\n" +
		"SKIP  storage_write  default stream (p.d.otel_spans): skipped\n" +
		"\nNOT CONFORMANT: 1 passed, 1 warnings, 1 failed, 1 skipped\n"
	if text.String() != want {
		t.Errorf("WriteText() =\n%s\nwant\n%s", text.String(), want)
	}

	var raw bytes.Buffer
	if err := r.WriteJSON(&raw); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"conforms": false`, `"remediation": "grant <role> & more"`, `"storage_write"`} {
		if !strings.Contains(raw.String(), s) {
			t.Errorf("WriteJSON() = %s, want it to contain %s", raw.String(), s)
		}
	}
	var decoded struct {
		Report
		Checks []map[string]any `json:"checks"`
	}
	if err := json.Unmarshal(raw.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded.Checks[0]["remediation"]; ok {
		t.Errorf("a check without a remediation has a remediation key: %v", decoded.Checks[0])
	}
	var back Report
	if err := json.Unmarshal(raw.Bytes(), &back); err != nil || !reflect.DeepEqual(&back, r) {
		t.Errorf("WriteJSON() does not round-trip: %+v, %v", back, err)
	}

	r.Conforms = true
	text.Reset()
	if err := r.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(text.String(), "\nCONFORMANT: 1 passed, 1 warnings, 1 failed, 1 skipped\n") {
		t.Errorf("WriteText() of a conformant report ends %q", text.String()[strings.LastIndex(text.String(), "\n\n"):])
	}
}

func TestRunChecksDedupViewsAndOptionalTVFs(t *testing.T) {
	t.Run("missing dedup view fails with dedup remediation", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			delete(f.objects, DefaultLogsTable+"_dedup")
		})
		r := f.run(f.config())
		if r.Conforms || r.Summary.Fail != 1 {
			t.Fatalf("Conforms = %v, Summary = %+v, want 1 failure", r.Conforms, r.Summary)
		}
		expectCheck(t, r, CategoryViews, DefaultLogsTable+"_dedup", StatusFail,
			"view not found", "auto_create.tables", "LogsDedupViewDDL")
	})

	t.Run("optional companion TVFs are dry-run when deployed", func(t *testing.T) {
		f := newFake(t)
		for _, tvf := range companionTVFs {
			f.addRoutine(tvf.name)
		}
		r := f.run(f.config())
		if !r.Conforms || r.Summary != (Summary{Pass: 33}) {
			t.Fatalf("Conforms = %v, Summary = %+v, want Pass: 33:%s", r.Conforms, r.Summary, listChecks(r))
		}
		for _, tvf := range companionTVFs {
			expectCheck(t, r, CategoryViews, tvf.name, StatusPass, "dry run compiles (estimated 2048 bytes)")
		}
	})

	t.Run("broken companion TVF fails with TVF remediation", func(t *testing.T) {
		f := newFake(t)
		f.addRoutine(schema.GenAILogsTVFName)
		f.edit(func() {
			f.dryRunFailures[schema.GenAILogsTVFName] = apiFailure{
				code:    http.StatusBadRequest,
				reason:  "invalidQuery",
				message: "Unrecognized name: bad_col",
			}
		})
		r := f.run(f.config())
		if r.Conforms || r.Summary.Fail != 1 {
			t.Fatalf("Conforms = %v, Summary = %+v, want 1 failure", r.Conforms, r.Summary)
		}
		expectCheck(t, r, CategoryViews, schema.GenAILogsTVFName, StatusFail,
			"does not compile", "auto_create.companion_tvfs", "bigquery.jobs.create", "bigquery.routines.create", "bigquery.routines.update", "CompanionTVFDDLs")
	})

	t.Run("deployed companion TVF skips missing signals", func(t *testing.T) {
		f := newFake(t)
		f.addRoutine(schema.GenAILogsTVFName)
		cfg := f.config()
		cfg.Signals = []Signal{SignalLogs}
		r := f.run(cfg)
		if !r.Conforms {
			t.Fatalf("Conforms = false:%s", listChecks(r))
		}
		expectCheck(t, r, CategoryViews, schema.GenAILogsTVFName, StatusSkip,
			"the table function reads the logs and traces tables, and this run leaves out traces")
	})

	t.Run("broken existing dedup view reports auto_create.tables remediation", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.dryRunFailures[DefaultLogsTable+"_dedup"] = apiFailure{
				code:    http.StatusBadRequest,
				reason:  "invalidQuery",
				message: "Unrecognized name: bad_col",
			}
		})
		r := f.run(f.config())
		if r.Conforms || r.Summary.Fail != 1 {
			t.Fatalf("Conforms = %v, Summary = %+v, want 1 failure", r.Conforms, r.Summary)
		}
		check := expectCheck(t, r, CategoryViews, DefaultLogsTable+"_dedup", StatusFail,
			"does not compile", "auto_create.tables", "LogsDedupViewDDL")
		if strings.Contains(check.Remediation, "auto_create.companion_views") {
			t.Fatalf("unexpected companion_views remediation on _dedup view: %q", check.Remediation)
		}
	})

	t.Run("optional companion TVF skips on 403 metadata and 403 dry-run", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			for _, tvf := range companionTVFs {
				denied := apiFailure{
					code:    http.StatusForbidden,
					reason:  "accessDenied",
					message: "Access Denied: routine metadata",
				}
				f.getFailures[tvf.name] = denied
				f.dryRunFailures[tvf.name] = denied
			}
		})
		r := f.run(f.config())
		if !r.Conforms || r.Summary != (Summary{Pass: 30, Skip: len(companionTVFs)}) {
			t.Fatalf("Conforms = %v, Summary = %+v, want Pass: 30, Skip: %d:%s",
				r.Conforms, r.Summary, len(companionTVFs), listChecks(r))
		}
		for _, tvf := range companionTVFs {
			expectCheck(t, r, CategoryViews, tvf.name, StatusSkip, "bigquery.routines.get")
		}
	})

	t.Run("present companion TVF still fails on 403 dry-run", func(t *testing.T) {
		f := newFake(t)
		f.addRoutine(schema.GenAILogsTVFName)
		f.edit(func() {
			f.dryRunFailures[schema.GenAILogsTVFName] = apiFailure{
				code:    http.StatusForbidden,
				reason:  "accessDenied",
				message: "Access Denied: table data",
			}
		})
		r := f.run(f.config())
		if r.Conforms || r.Summary.Fail != 1 {
			t.Fatalf("Conforms = %v, Summary = %+v, want 1 failure", r.Conforms, r.Summary)
		}
		expectCheck(t, r, CategoryViews, schema.GenAILogsTVFName, StatusFail,
			"dry run denied", "bigquery.tables.getData")
	})
}

func TestDryRunLocationPropagation(t *testing.T) {
	assertAllJobsInLocation := func(t *testing.T, f *fakeBigQuery, wantLoc string, wantTVF bool) {
		t.Helper()
		f.mu.Lock()
		queries := slices.Clone(f.queries)
		locs := slices.Clone(f.jobLocations)
		f.mu.Unlock()

		if len(queries) < 2 || len(queries) != len(locs) {
			t.Fatalf("recorded %d queries / %d locations, want >= 2 aligned entries", len(queries), len(locs))
		}
		var sawProbe, sawView, sawTVF bool
		for i, q := range queries {
			if locs[i] != wantLoc {
				t.Errorf("job[%d] (%q) jobReference.location = %q, want %q", i, q, locs[i], wantLoc)
			}
			switch {
			case q == jobsCreateProbeSQL:
				sawProbe = true
			case strings.Contains(q, schema.GenAILogsTVFName):
				sawTVF = true
			case strings.Contains(q, "FROM `"+testProject+"."+testDataset+"."):
				sawView = true
			}
		}
		if !sawProbe || !sawView || (wantTVF && !sawTVF) {
			t.Errorf("query coverage probe=%v view=%v tvf=%v (wantTVF=%v), queries=%v",
				sawProbe, sawView, sawTVF, wantTVF, queries)
		}
	}

	t.Run("auto-detects dataset location for probe, views, and TVFs", func(t *testing.T) {
		f := newFake(t)
		f.datasetLocation = "EU"
		f.addRoutine(schema.GenAILogsTVFName)
		r := f.run(f.config())
		if !r.Conforms {
			t.Fatalf("Conforms = false, Summary = %+v:\n%s", r.Summary, listChecks(r))
		}
		assertAllJobsInLocation(t, f, "EU", true)
	})

	t.Run("explicit Location overrides dataset metadata location", func(t *testing.T) {
		f := newFake(t)
		f.datasetLocation = "EU"
		f.addRoutine(schema.GenAILogsTVFName)
		cfg := f.config()
		cfg.Location = "  europe-west1  "
		r := f.run(cfg)
		if !r.Conforms {
			t.Fatalf("Conforms = false, Summary = %+v:\n%s", r.Summary, listChecks(r))
		}
		assertAllJobsInLocation(t, f, "europe-west1", true)
	})

	t.Run("explicit Location applies even when dataset metadata returns 403", func(t *testing.T) {
		f := newFake(t)
		f.datasetFailure = &apiFailure{
			code:    http.StatusForbidden,
			reason:  "accessDenied",
			message: "Access Denied: datasets.get",
		}
		cfg := f.config()
		cfg.Location = "EU"
		cfg.Checks = []Category{CategoryViews}
		_ = f.run(cfg)
		assertAllJobsInLocation(t, f, "EU", false)
	})
}

func TestRunContractV1CandidateLabels(t *testing.T) {
	newV1Fake := func(t *testing.T) *fakeBigQuery {
		t.Helper()
		f := newFake(t)
		f.addTable(DefaultTracesTable, schema.SpansTableSchema())
		f.addTable(DefaultLogsTable, schema.LogsTableSchema())
		f.addTable(DefaultMetricsTable, schema.MetricsTableSchema())
		f.addTable(DefaultQuarantineTable, schema.QuarantineTableSchema())
		v1Labels := schema.ContractLabels(schema.ContractV1)
		f.edit(func() {
			for _, id := range []string{DefaultTracesTable, DefaultLogsTable, DefaultMetricsTable, DefaultQuarantineTable} {
				f.objects[id].Labels = maps.Clone(v1Labels)
			}
		})
		return f
	}

	v1Cfg := func(f *fakeBigQuery) Config {
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		cfg.Contract = schema.ContractV1
		return cfg
	}

	t.Run("1.0.0 labels pass cleanly", func(t *testing.T) {
		f := newV1Fake(t)
		r := f.run(v1Cfg(f))
		if !r.Conforms || r.Summary.Warn != 0 {
			t.Fatalf("Conforms=%v Summary=%+v:\n%s", r.Conforms, r.Summary, listChecks(r))
		}
		if r.SchemaVersion != schema.Version {
			t.Fatalf("SchemaVersion = %q, want %q", r.SchemaVersion, schema.Version)
		}
	})

	t.Run("0.3.0 candidate labels warn with bq update promotion command", func(t *testing.T) {
		f := newV1Fake(t)
		f.edit(func() {
			f.objects[DefaultLogsTable].Labels = maps.Clone(schema.ContractLabels(schema.ContractV0Alpha3Candidate))
		})
		r := f.run(v1Cfg(f))
		if !r.Conforms || r.Summary.Warn != 1 {
			t.Fatalf("Conforms=%v Summary=%+v:\n%s", r.Conforms, r.Summary, listChecks(r))
		}
		expectCheck(t, r, CategorySchema, "logs table", StatusWarn, "bq update --set_label otel_schema_major:1")
	})

	t.Run("missing otel_schema_* labels with matching v1 structure warns", func(t *testing.T) {
		f := newV1Fake(t)
		f.edit(func() {
			f.objects[DefaultLogsTable].Labels = nil
		})
		r := f.run(v1Cfg(f))
		if !r.Conforms {
			t.Fatalf("Conforms=false Summary=%+v:\n%s", r.Summary, listChecks(r))
		}
		expectCheck(t, r, CategorySchema, "logs table", StatusWarn, "missing otel_schema_* labels")
	})

	t.Run("2.0.0 major mismatch fails even with matching structure", func(t *testing.T) {
		f := newV1Fake(t)
		f.edit(func() {
			f.objects[DefaultLogsTable].Labels = map[string]string{
				schema.LabelSchemaMajor:   "2",
				schema.LabelSchemaMinor:   "0",
				schema.LabelSchemaPatch:   "0",
				schema.LabelSchemaVariant: schema.SchemaVariantDefault,
			}
		})
		r := f.run(v1Cfg(f))
		if r.Conforms {
			t.Fatalf("expected Conforms=false for 2.0.0 major mismatch")
		}
		expectCheck(t, r, CategorySchema, "logs table", StatusFail, "incompatible with writer "+schema.Version)
	})

	t.Run("layoutFatal and labelErr surface together without overwriting", func(t *testing.T) {
		f := newV1Fake(t)
		f.edit(func() {
			tbl := f.objects[DefaultLogsTable]
			tbl.TimePartitioning = nil
			tbl.Labels = map[string]string{
				schema.LabelSchemaMajor:   "2",
				schema.LabelSchemaMinor:   "0",
				schema.LabelSchemaPatch:   "0",
				schema.LabelSchemaVariant: schema.SchemaVariantDefault,
			}
		})
		r := f.run(v1Cfg(f))
		if r.Conforms {
			t.Fatalf("expected Conforms=false when both layout and labels fail")
		}
		expectCheck(t, r, CategorySchema, "logs table", StatusFail,
			"time partitioning is missing",
			"incompatible with writer "+schema.Version)
	})

	t.Run("structural diff appears once in Check.Detail without duplication", func(t *testing.T) {
		f := newV1Fake(t)
		f.edit(func() {
			tbl := f.objects[DefaultLogsTable]
			tbl.Schema.Fields = slices.DeleteFunc(tbl.Schema.Fields, func(fld *bigqueryapi.TableFieldSchema) bool {
				return fld.Name == "body"
			})
		})
		r := f.run(v1Cfg(f))
		if r.Conforms {
			t.Fatalf("expected Conforms=false for missing column")
		}
		c := expectCheck(t, r, CategorySchema, "logs table", StatusFail, "body is missing")
		if got := strings.Count(c.Detail, "body is missing"); got != 1 {
			t.Fatalf("Detail = %q, want 'body is missing' once, got %d times", c.Detail, got)
		}
	})

	t.Run("combined label and layout warnings include both remediation sentences", func(t *testing.T) {
		f := newV1Fake(t)
		f.edit(func() {
			tbl := f.objects[DefaultLogsTable]
			tbl.Labels = nil
			tbl.Clustering = nil
		})
		r := f.run(v1Cfg(f))
		if !r.Conforms {
			t.Fatalf("Conforms=false Summary=%+v:\n%s", r.Summary, listChecks(r))
		}
		expectCheck(t, r, CategorySchema, "logs table", StatusWarn,
			"missing otel_schema_* labels",
			"clustering is missing",
			"Custom partitioning granularity or clustering is compatible with the exporter",
			"Ensure otel_schema_* table labels match the target schema contract.")
	})
}

// v0alpha2GoldenFields reads the four tables of
// internal/schema/testdata/v0alpha2_golden.json in their REST form, with
// schema_version relaxed to NULLABLE the way an operator might relax it.
func v0alpha2GoldenFields(t *testing.T) map[string][]*bigqueryapi.TableFieldSchema {
	t.Helper()
	const path = "../../schema/testdata/v0alpha2_golden.json"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	type field struct {
		Name   string  `json:"name"`
		Type   string  `json:"type"`
		Mode   string  `json:"mode"`
		Fields []field `json:"fields"`
	}
	var snap struct {
		Tables []struct {
			Name   string  `json:"name"`
			Fields []field `json:"fields"`
		} `json:"tables"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshaling %s: %v", path, err)
	}
	restTypes := map[string]string{"INT64": "INTEGER", "FLOAT64": "FLOAT", "BOOL": "BOOLEAN", "STRUCT": "RECORD"}
	var convert func([]field) []*bigqueryapi.TableFieldSchema
	convert = func(in []field) []*bigqueryapi.TableFieldSchema {
		var out []*bigqueryapi.TableFieldSchema
		for _, f := range in {
			typ, mode := f.Type, f.Mode
			if rest, ok := restTypes[typ]; ok {
				typ = rest
			}
			if f.Name == "schema_version" {
				mode = "NULLABLE"
			}
			out = append(out, &bigqueryapi.TableFieldSchema{Name: f.Name, Type: typ, Mode: mode, Fields: convert(f.Fields)})
		}
		return out
	}
	tables := make(map[string][]*bigqueryapi.TableFieldSchema, len(snap.Tables))
	for _, tbl := range snap.Tables {
		tables[tbl.Name] = convert(tbl.Fields)
	}
	return tables
}

// The preflight fails exactly the tables the exporter refuses. A v0alpha2
// metrics or quarantine table whose schema_version was relaxed to NULLABLE
// has every v1.0.0 column, so without the shared legacy check it passed with
// 1.0.0 labels and warned without them.
func TestRunFailsLegacyV0Alpha2Tables(t *testing.T) {
	legacy := v0alpha2GoldenFields(t)
	for _, tc := range []struct {
		table, check, wantCol string
	}{
		{DefaultMetricsTable, "metrics table", "attributes_schema"},
		{DefaultQuarantineTable, "quarantine table", "schema_version"},
	} {
		for _, labelled := range []bool{true, false} {
			name := tc.table + "/unlabeled"
			if labelled {
				name = tc.table + "/1.0.0 labels"
			}
			t.Run(name, func(t *testing.T) {
				f := newFake(t)
				f.edit(func() {
					tbl := f.objects[tc.table]
					tbl.Schema = &bigqueryapi.TableSchema{Fields: legacy[tc.table]}
					tbl.Labels = nil
					if labelled {
						tbl.Labels = maps.Clone(schema.ContractLabels(schema.ContractV1))
					}
				})
				cfg := f.config()
				cfg.Checks = []Category{CategorySchema}
				r := f.run(cfg)
				expectCheck(t, r, CategorySchema, tc.check, StatusFail,
					"older v0alpha2 schema", "legacy v0alpha2 column "+tc.wantCol+" is present",
					"docs/migration.md", schema.MigrationGuideURL)
				if r.Conforms {
					t.Errorf("Conforms = true for a v0alpha2 table the exporter refuses:%s", listChecks(r))
				}
			})
		}
	}

	t.Run("labelled v1.0.0 table with customer columns resembling v0alpha2 ones passes", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			tbl := f.objects[DefaultLogsTable]
			tbl.Labels = maps.Clone(schema.ContractLabels(schema.ContractV1))
			for _, fld := range tbl.Schema.Fields {
				if fld.Name == "resource" {
					fld.Fields = append(fld.Fields, &bigqueryapi.TableFieldSchema{Name: "k8s_schema", Type: "JSON", Mode: "NULLABLE"})
				}
			}
			tbl.Schema.Fields = append(tbl.Schema.Fields,
				&bigqueryapi.TableFieldSchema{Name: "tenant_schema", Type: "STRING", Mode: "NULLABLE"},
				&bigqueryapi.TableFieldSchema{Name: "custom_struct", Type: "RECORD", Mode: "NULLABLE", Fields: []*bigqueryapi.TableFieldSchema{
					{Name: "schema_version", Type: "STRING", Mode: "NULLABLE"},
					{Name: "payload_refs", Type: "STRING", Mode: "REPEATED"},
					{Name: "record_fingerprint", Type: "STRING", Mode: "NULLABLE"},
				}},
			)
		})
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		r := f.run(cfg)
		expectCheck(t, r, CategorySchema, "logs table", StatusPass, "matches schema "+schema.Version)
		if !r.Conforms {
			t.Errorf("Conforms = false:%s", listChecks(r))
		}
	})
}

func TestRunForwardsUniverseDomainOverEnv(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	for _, tc := range []struct {
		name     string
		mtlsMode string
		wantHost string
	}{
		{
			name:     "standard endpoint uses googleapis.com despite sovereign env",
			mtlsMode: "never",
			wantHost: "bigquery.googleapis.com:443",
		},
		{
			name:     "mTLS endpoint uses googleapis.com despite sovereign env",
			mtlsMode: "always",
			wantHost: "bigquery.mtls.googleapis.com:443",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", tc.mtlsMode)

			origDefault := http.DefaultTransport
			base, ok := origDefault.(*http.Transport)
			if !ok {
				t.Fatalf("http.DefaultTransport is %T, want *http.Transport", origDefault)
			}
			var (
				dialMu    sync.Mutex
				dialAddrs []string
			)
			sentinel := errors.New("captured dial address")
			cloned := base.Clone()
			cloned.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
				dialMu.Lock()
				dialAddrs = append(dialAddrs, addr)
				dialMu.Unlock()
				return nil, sentinel
			}
			cloned.DialTLSContext = func(_ context.Context, _, addr string) (net.Conn, error) {
				dialMu.Lock()
				dialAddrs = append(dialAddrs, addr)
				dialMu.Unlock()
				return nil, sentinel
			}
			http.DefaultTransport = cloned
			t.Cleanup(func() { http.DefaultTransport = origDefault })

			cfg := Config{
				Project:        testProject,
				Dataset:        testDataset,
				Signals:        []Signal{SignalTraces},
				SkipQuarantine: true,
				Checks:         []Category{CategorySchema},
				Location:       "US",
				ClientOptions: []option.ClientOption{
					option.WithUniverseDomain("googleapis.com"),
					option.WithoutAuthentication(),
				},
			}
			_, err := Run(context.Background(), cfg)
			if err != nil && strings.Contains(err.Error(), "mTLS is not supported") {
				t.Fatalf("bq.NewClient ignored option.WithUniverseDomain(\"googleapis.com\"): %v", err)
			}
			dialMu.Lock()
			gotAddrs := slices.Clone(dialAddrs)
			dialMu.Unlock()
			if len(gotAddrs) == 0 {
				t.Fatalf("no dial attempted; err = %v", err)
			}
			for _, addr := range gotAddrs {
				if addr != tc.wantHost {
					t.Errorf("dialed %q, want %q (must not leak to sovereign.example)", addr, tc.wantHost)
				}
			}
		})
	}
}

func TestRunStorageWriteOnlyAgainstWriteOnlyFake(t *testing.T) {
	write := bqfake.NewServer(t)
	if err := write.SeedTable(testProject, testDataset, DefaultTracesTable, schema.SpansTableSchema()); err != nil {
		t.Fatalf("SeedTable: %v", err)
	}

	t.Run("rejects REST endpoint untouched and passes via Storage Write gRPC", func(t *testing.T) {
		var restHits int
		rejectREST := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			restHits++
			http.Error(w, "Storage Write PSC host does not serve BigQuery REST: "+r.URL.Path, http.StatusNotFound)
		}))
		defer rejectREST.Close()

		cfg := Config{
			Project: testProject,
			Dataset: testDataset,
			Checks:  []Category{CategoryStorageWrite},
			ClientOptions: []option.ClientOption{
				option.WithEndpoint(rejectREST.URL + "/bigquery/v2/"),
				option.WithoutAuthentication(),
			},
			WriteClientOptions: write.WriteClientOptions(),
		}
		report, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if restHits != 0 {
			t.Errorf("REST endpoint received %d requests, want 0", restHits)
		}
		if !report.Conforms {
			t.Errorf("report.Conforms = false, want true; checks:%s", listChecks(report))
		}
		if len(report.Checks) != 1 {
			t.Fatalf("len(report.Checks) = %d, want 1; checks:%s", len(report.Checks), listChecks(report))
		}
		expectCheck(t, report, CategoryStorageWrite, "default stream", StatusPass, "GetWriteStream answered")
	})

	t.Run("skips REST client creation entirely when ClientOptions is nil", func(t *testing.T) {
		// Point ADC at a nonexistent file so any REST client creation would fail.
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", t.TempDir()+"/missing-adc.json")

		cfg := Config{
			Project:            testProject,
			Dataset:            testDataset,
			Checks:             []Category{CategoryStorageWrite},
			WriteClientOptions: write.WriteClientOptions(),
		}
		report, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if !report.Conforms || len(report.Checks) != 1 {
			t.Fatalf("Conforms = %v, checks:%s; want single passing storage_write check", report.Conforms, listChecks(report))
		}
		expectCheck(t, report, CategoryStorageWrite, "default stream", StatusPass, "GetWriteStream answered")
	})
}

func TestRunForwardsUniverseDomainWithExplicitEndpoint(t *testing.T) {
	f := newFake(t)

	origNewClient := newBigQueryClient
	var (
		mu       sync.Mutex
		seenOpts []option.ClientOption
	)
	newBigQueryClient = func(ctx context.Context, projectID string, opts ...option.ClientOption) (*bq.Client, error) {
		mu.Lock()
		seenOpts = slices.Clone(opts)
		mu.Unlock()
		return origNewClient(ctx, projectID, opts...)
	}
	t.Cleanup(func() { newBigQueryClient = origNewClient })

	wantEndpoint := f.srv.URL + "/bigquery/v2/"
	const wantUniverse = "sovereign.example"

	cfg := Config{
		Project:        testProject,
		Dataset:        testDataset,
		Signals:        []Signal{SignalTraces},
		SkipQuarantine: true,
		Checks:         []Category{CategorySchema},
		ClientOptions: []option.ClientOption{
			option.WithEndpoint(wantEndpoint),
			option.WithUniverseDomain(wantUniverse),
			option.WithoutAuthentication(),
		},
	}
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if !report.Conforms {
		t.Fatalf("report.Conforms = false, checks:%s", listChecks(report))
	}

	mu.Lock()
	gotOpts := slices.Clone(seenOpts)
	mu.Unlock()

	var gotEndpoint, gotUniverse string
	for _, opt := range gotOpts {
		if opt == nil {
			continue
		}
		switch reflect.TypeOf(opt).Name() {
		case "withEndpoint":
			gotEndpoint = reflect.ValueOf(opt).String()
		case "withUniverseDomain":
			gotUniverse = reflect.ValueOf(opt).String()
		}
	}
	if gotEndpoint != wantEndpoint {
		t.Errorf("forwarded withEndpoint = %q, want %q", gotEndpoint, wantEndpoint)
	}
	if gotUniverse != wantUniverse {
		t.Errorf("forwarded withUniverseDomain = %q, want %q", gotUniverse, wantUniverse)
	}
}

func TestRunContractV1_1Validation(t *testing.T) {
	wantV11URL := schema.MigrationGuideURL + "#v100--v110"

	t.Run("fails on unmigrated v1.0.0 tables missing is_truncated", func(t *testing.T) {
		f := newFake(t)
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		cfg.Contract = schema.ContractV1_1
		r := f.run(cfg)
		if r.Conforms {
			t.Fatalf("expected Conforms=false on v1.0.0 tables under ContractV1_1:\n%s", listChecks(r))
		}
		if r.SchemaVersion != schema.VersionV1_1 {
			t.Errorf("SchemaVersion = %q, want %q", r.SchemaVersion, schema.VersionV1_1)
		}
		for _, label := range []string{"traces table", "logs table", "metrics table"} {
			chk := expectCheck(t, r, CategorySchema, label, StatusFail, "is_truncated")
			inPlace, _, found := strings.Cut(chk.Remediation, "Type, mode, and REQUIRED-column")
			if !found {
				t.Fatalf("%s remediation = %q, want Type, mode, and REQUIRED-column clause", label, chk.Remediation)
			}
			if !strings.Contains(inPlace, wantV11URL) {
				t.Errorf("%s in-place ADD COLUMN remediation = %q, want %s", label, inPlace, wantV11URL)
			}
			if got := strings.Count(chk.Remediation, wantV11URL); got != 1 {
				t.Errorf("%s remediation = %q, count(%q) = %d, want 1", label, chk.Remediation, wantV11URL, got)
			}
			if got := strings.Count(chk.Remediation, "v100--v110"); got != 1 {
				t.Errorf("%s remediation = %q, count(v100--v110) = %d, want 1", label, chk.Remediation, got)
			}
		}
	})

	t.Run("warns with v1.1 migration link only for promotable behind labels", func(t *testing.T) {
		f := newFake(t)
		f.addTable(DefaultTracesTable, schema.SpansTableSchemaForContract(schema.ContractV1_1))
		f.addTable(DefaultLogsTable, schema.LogsTableSchemaForContract(schema.ContractV1_1))
		f.addTable(DefaultMetricsTable, schema.MetricsTableSchemaForContract(schema.ContractV1_1))
		f.addTable(DefaultQuarantineTable, schema.QuarantineTableSchemaForContract(schema.ContractV1_1))
		v1Labels := schema.ContractLabels(schema.ContractV1)
		v11Labels := schema.ContractLabels(schema.ContractV1_1)
		f.edit(func() {
			f.objects[DefaultTracesTable].Labels = maps.Clone(v1Labels)
			f.objects[DefaultLogsTable].Labels = nil
			f.objects[DefaultMetricsTable].Labels = maps.Clone(v11Labels)
			f.objects[DefaultQuarantineTable].Labels = maps.Clone(v1Labels)
		})
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		cfg.Contract = schema.ContractV1_1
		r := f.run(cfg)
		if !r.Conforms || r.Summary.Warn != 3 {
			t.Fatalf("expected Conforms=true Warn=3, got Conforms=%v Summary=%+v:\n%s", r.Conforms, r.Summary, listChecks(r))
		}
		for _, tc := range []struct {
			label    string
			detail   string
			wantLink bool
		}{
			{"traces table", "behind writer " + schema.VersionV1_1, true},
			{"logs table", "missing otel_schema_* labels", false},
			{"quarantine table", "behind writer " + schema.VersionV1_1, true},
		} {
			chk := expectCheck(t, r, CategorySchema, tc.label, StatusWarn,
				tc.detail,
				"Ensure otel_schema_* table labels match the target schema contract.")
			hasLink := strings.Contains(chk.Remediation, wantV11URL)
			if hasLink != tc.wantLink {
				t.Errorf("%s remediation = %q, contains %s = %v, want %v",
					tc.label, chk.Remediation, wantV11URL, hasLink, tc.wantLink)
			}
			if !tc.wantLink && strings.Contains(chk.Remediation, "v100--v110") {
				t.Errorf("%s remediation = %q, must not cite v100--v110", tc.label, chk.Remediation)
			}
		}
		expectCheck(t, r, CategorySchema, "metrics table", StatusPass, "matches schema "+schema.VersionV1_1)
	})

	t.Run("ahead-of-writer 1.2.0 labels warn without v1.1 migration link", func(t *testing.T) {
		f := newFake(t)
		f.addTable(DefaultTracesTable, schema.SpansTableSchemaForContract(schema.ContractV1_1))
		f.edit(func() {
			f.objects[DefaultTracesTable].Labels = map[string]string{
				schema.LabelSchemaMajor:   "1",
				schema.LabelSchemaMinor:   "2",
				schema.LabelSchemaPatch:   "0",
				schema.LabelSchemaVariant: schema.SchemaVariantDefault,
			}
		})
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		cfg.Signals = []Signal{SignalTraces}
		cfg.SkipQuarantine = true
		cfg.Contract = schema.ContractV1_1
		r := f.run(cfg)
		if !r.Conforms || r.Summary.Warn != 1 {
			t.Fatalf("expected Conforms=true Warn=1, got Conforms=%v Summary=%+v:\n%s", r.Conforms, r.Summary, listChecks(r))
		}
		chk := expectCheck(t, r, CategorySchema, "traces table", StatusWarn,
			"ahead of writer "+schema.VersionV1_1,
			"Ensure otel_schema_* table labels match the target schema contract.")
		if strings.Contains(chk.Remediation, "v100--v110") {
			t.Errorf("ahead-of-writer 1.2.0 remediation = %q, must not cite v100--v110", chk.Remediation)
		}
	})

	t.Run("ContractV1 label warning and migrate remediation omit v1.1 migration link", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			f.objects[DefaultLogsTable].Labels = nil
			f.objects[DefaultTracesTable].Schema.Fields = slices.DeleteFunc(
				f.objects[DefaultTracesTable].Schema.Fields,
				func(fld *bigqueryapi.TableFieldSchema) bool { return fld.Name == "attributes" },
			)
		})
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		cfg.Contract = schema.ContractV1
		r := f.run(cfg)

		warnChk := expectCheck(t, r, CategorySchema, "logs table", StatusWarn,
			"missing otel_schema_* labels",
			"Ensure otel_schema_* table labels match the target schema contract.")
		if strings.Contains(warnChk.Remediation, "v100--v110") {
			t.Errorf("ContractV1 logs warning remediation = %q, must not cite v100--v110", warnChk.Remediation)
		}

		failChk := expectCheck(t, r, CategorySchema, "traces table", StatusFail,
			"attributes is missing",
			"ALTER TABLE ... ADD COLUMN")
		if strings.Contains(failChk.Remediation, "v100--v110") {
			t.Errorf("ContractV1 traces migrate remediation = %q, must not cite v100--v110", failChk.Remediation)
		}
	})

	t.Run("rejects unpromoted 0.3.x labels under ContractV1_1", func(t *testing.T) {
		f := newFake(t)
		f.addTable(DefaultTracesTable, schema.SpansTableSchemaForContract(schema.ContractV1_1))
		f.addTable(DefaultLogsTable, schema.LogsTableSchemaForContract(schema.ContractV0Alpha3Candidate))
		f.addTable(DefaultMetricsTable, schema.MetricsTableSchemaForContract(schema.ContractV1_1))
		v03Labels := schema.ContractLabels(schema.ContractV0Alpha3Candidate)
		f.edit(func() {
			f.objects[DefaultTracesTable].Labels = maps.Clone(v03Labels)
			f.objects[DefaultLogsTable].Labels = maps.Clone(v03Labels)
		})
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		cfg.Signals = []Signal{SignalTraces, SignalLogs}
		cfg.SkipQuarantine = true
		cfg.Contract = schema.ContractV1_1
		r := f.run(cfg)
		if r.Conforms {
			t.Fatalf("expected Conforms=false on 0.3.x tables under ContractV1_1:\n%s", listChecks(r))
		}
		for _, tc := range []struct {
			label   string
			details []string
		}{
			{"traces table", []string{"0.3.0"}},
			{"logs table", []string{"is_truncated is missing", "0.3.0"}},
		} {
			chk := expectCheck(t, r, CategorySchema, tc.label, StatusFail, tc.details...)
			if strings.Contains(chk.Remediation, "v100--v110") {
				t.Errorf("%s 0.3.x label failure remediation = %q, must not cite v100--v110", tc.label, chk.Remediation)
			}
		}
	})

	t.Run("missing is_truncated gates v1.1 migration link on valid labels", func(t *testing.T) {
		f := newFake(t)
		f.edit(func() {
			// Traces: unlabeled v1.0.0 schema missing is_truncated -> labelErr == nil -> link once.
			f.objects[DefaultTracesTable].Labels = nil
			// Logs: custom-variant v1.0.0 schema missing is_truncated -> labelErr != nil -> omit link.
			f.objects[DefaultLogsTable].Labels = maps.Clone(schema.ContractLabels(schema.ContractV1))
			f.objects[DefaultLogsTable].Labels[schema.LabelSchemaVariant] = "custom"
			// Metrics: 2.0.0 major-mismatch v1.0.0 schema missing is_truncated -> labelErr != nil -> omit link.
			f.objects[DefaultMetricsTable].Labels = map[string]string{
				schema.LabelSchemaMajor:   "2",
				schema.LabelSchemaMinor:   "0",
				schema.LabelSchemaPatch:   "0",
				schema.LabelSchemaVariant: schema.SchemaVariantDefault,
			}
		})
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		cfg.SkipQuarantine = true
		cfg.Contract = schema.ContractV1_1
		r := f.run(cfg)
		if r.Conforms {
			t.Fatalf("expected Conforms=false on tables missing is_truncated:\n%s", listChecks(r))
		}

		unlabeledChk := expectCheck(t, r, CategorySchema, "traces table", StatusFail, "is_truncated is missing")
		inPlace, _, found := strings.Cut(unlabeledChk.Remediation, "Type, mode, and REQUIRED-column")
		if !found {
			t.Fatalf("unlabeled traces remediation = %q, want Type, mode, and REQUIRED-column clause", unlabeledChk.Remediation)
		}
		if !strings.Contains(inPlace, wantV11URL) {
			t.Errorf("unlabeled traces in-place remediation = %q, want %s", inPlace, wantV11URL)
		}
		if got := strings.Count(unlabeledChk.Remediation, wantV11URL); got != 1 {
			t.Errorf("unlabeled traces remediation = %q, count(%q) = %d, want 1", unlabeledChk.Remediation, wantV11URL, got)
		}
		if got := strings.Count(unlabeledChk.Remediation, "v100--v110"); got != 1 {
			t.Errorf("unlabeled traces remediation = %q, count(v100--v110) = %d, want 1", unlabeledChk.Remediation, got)
		}

		for _, tc := range []struct {
			label  string
			detail string
		}{
			{"logs table", "otel_schema_variant"},
			{"metrics table", "2.0.0"},
		} {
			chk := expectCheck(t, r, CategorySchema, tc.label, StatusFail, "is_truncated is missing", tc.detail)
			if strings.Contains(chk.Remediation, "v100--v110") {
				t.Errorf("%s remediation = %q, must not cite v100--v110 when labelErr != nil", tc.label, chk.Remediation)
			}
		}
	})

	t.Run("non-is_truncated ContractV1_1 failures omit v1.1 migration link", func(t *testing.T) {
		f := newFake(t)
		f.addTable(DefaultTracesTable, schema.SpansTableSchemaForContract(schema.ContractV1_1))
		f.addTable(DefaultLogsTable, schema.LogsTableSchemaForContract(schema.ContractV1_1))
		f.addTable(DefaultMetricsTable, schema.MetricsTableSchemaForContract(schema.ContractV1_1))
		f.addTable(DefaultQuarantineTable, schema.QuarantineTableSchemaForContract(schema.ContractV1_1))
		v11Labels := schema.ContractLabels(schema.ContractV1_1)
		f.edit(func() {
			for _, id := range []string{DefaultTracesTable, DefaultLogsTable, DefaultMetricsTable, DefaultQuarantineTable} {
				f.objects[id].Labels = maps.Clone(v11Labels)
			}
			// Traces: type mismatch on is_truncated (present, not missing).
			for _, fld := range f.objects[DefaultTracesTable].Schema.Fields {
				if fld.Name == "is_truncated" {
					fld.Type = "STRING"
				}
			}
			// Logs: unsupported schema variant label error.
			f.objects[DefaultLogsTable].Labels[schema.LabelSchemaVariant] = "custom"
			// Metrics: unreadable schema (no columns).
			f.objects[DefaultMetricsTable].Schema = nil
			// Quarantine: missing payload_ref (quarantine never carries is_truncated).
			f.objects[DefaultQuarantineTable].Schema.Fields = slices.DeleteFunc(
				f.objects[DefaultQuarantineTable].Schema.Fields,
				func(fld *bigqueryapi.TableFieldSchema) bool { return fld.Name == "payload_ref" },
			)
		})
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		cfg.Contract = schema.ContractV1_1
		r := f.run(cfg)
		if r.Conforms {
			t.Fatalf("expected Conforms=false for non-is_truncated failures:\n%s", listChecks(r))
		}
		for _, tc := range []struct {
			label  string
			detail string
		}{
			{"traces table", "is_truncated has type STRING, want BOOL"},
			{"logs table", "otel_schema_variant"},
			{"metrics table", "unreadable table schema"},
			{"quarantine table", "payload_ref is missing"},
		} {
			chk := expectCheck(t, r, CategorySchema, tc.label, StatusFail, tc.detail)
			if strings.Contains(chk.Remediation, "v100--v110") {
				t.Errorf("%s remediation = %q, must not cite v100--v110", tc.label, chk.Remediation)
			}
		}
	})

	t.Run("passes on migrated v1.1.0 tables", func(t *testing.T) {
		f := newFake(t)
		f.addTable(DefaultTracesTable, schema.SpansTableSchemaForContract(schema.ContractV1_1))
		f.addTable(DefaultLogsTable, schema.LogsTableSchemaForContract(schema.ContractV1_1))
		f.addTable(DefaultMetricsTable, schema.MetricsTableSchemaForContract(schema.ContractV1_1))
		f.addTable(DefaultQuarantineTable, schema.QuarantineTableSchemaForContract(schema.ContractV1_1))
		v11Labels := schema.ContractLabels(schema.ContractV1_1)
		f.edit(func() {
			for _, id := range []string{DefaultTracesTable, DefaultLogsTable, DefaultMetricsTable, DefaultQuarantineTable} {
				f.objects[id].Labels = maps.Clone(v11Labels)
			}
		})
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		cfg.Contract = schema.ContractV1_1
		r := f.run(cfg)
		if !r.Conforms || r.Summary.Warn != 0 {
			t.Fatalf("expected Conforms=true Warn=0 on v1.1.0 tables, got Conforms=%v Summary=%+v:\n%s", r.Conforms, r.Summary, listChecks(r))
		}
		if r.SchemaVersion != schema.VersionV1_1 {
			t.Errorf("SchemaVersion = %q, want %q", r.SchemaVersion, schema.VersionV1_1)
		}
	})

	t.Run("rejects unknown programmatic contract without panicking", func(t *testing.T) {
		f := newFake(t)
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema}
		cfg.Contract = schema.Contract(99)
		_, err := Run(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "unknown schema contract") {
			t.Fatalf("Run(Contract(99)) err = %v, want error mentioning unknown schema contract", err)
		}
	})

	t.Run("remediation messages cite configured contract version", func(t *testing.T) {
		f := newFake(t)
		tvfName := companionTVFs[0].name
		f.addRoutine(tvfName)
		f.edit(func() {
			delete(f.objects, DefaultLogsTable+"_dedup")
			f.dryRunFailures[DefaultTracesTable+"_dedup"] = apiFailure{code: 400, message: "Table not found"}
			f.dryRunFailures[schema.GenAISpansViewName] = apiFailure{code: 400, message: "Table not found"}
			f.dryRunFailures[tvfName] = apiFailure{code: 400, message: "Routine failed to compile"}
			f.objects[DefaultTracesTable].Schema.Fields = []*bigqueryapi.TableFieldSchema{{Name: "unrelated", Type: "STRING"}}
			delete(f.objects, DefaultQuarantineTable)
		})
		cfg := f.config()
		cfg.Checks = []Category{CategorySchema, CategoryViews}
		cfg.Signals = []Signal{SignalTraces, SignalLogs}
		cfg.Contract = schema.ContractV1_1
		r := f.run(cfg)

		for _, target := range []string{DefaultTracesTable + "_dedup", schema.GenAISpansViewName, tvfName} {
			chk := expectCheck(t, r, CategoryViews, target, StatusFail, "")
			if !strings.Contains(chk.Remediation, schema.VersionV1_1) {
				t.Errorf("%s remediation = %q, want %q", target, chk.Remediation, schema.VersionV1_1)
			}
			if strings.Contains(chk.Remediation, schema.Version) {
				t.Errorf("%s remediation = %q, must not hardcode %q", target, chk.Remediation, schema.Version)
			}
		}

		// Under ContractV1_1, _dedup view create/recreate and table schema
		// remediations must reference the v1.1 DDL constants, not the v1.0 ones.
		for _, target := range []string{DefaultLogsTable + "_dedup", DefaultTracesTable + "_dedup"} {
			chk := expectCheck(t, r, CategoryViews, target, StatusFail,
				"SpansDedupViewDDLV1_1", "LogsDedupViewDDLV1_1", "MetricsDedupViewDDLV1_1")
			for _, v1DDL := range []string{"SpansDedupViewDDL,", "LogsDedupViewDDL,", "MetricsDedupViewDDL."} {
				if strings.Contains(chk.Remediation, v1DDL) {
					t.Errorf("%s remediation = %q, must not cite v1.0 %q", target, chk.Remediation, v1DDL)
				}
			}
		}
		tracesChk := expectCheck(t, r, CategorySchema, "traces table", StatusFail,
			"SpansDDL plus ALTER TABLE ... ADD COLUMN IF NOT EXISTS is_truncated BOOL, SpansDedupViewDDLV1_1, and otel_schema_minor label promotion",
			wantV11URL)
		if got := strings.Count(tracesChk.Remediation, "v100--v110"); got != 1 {
			t.Errorf("traces table remediation = %q, count(v100--v110) = %d, want 1", tracesChk.Remediation, got)
		}
		quarChk := expectCheck(t, r, CategorySchema, "quarantine table", StatusFail,
			"QuarantineDDL plus otel_schema_minor label promotion",
			wantV11URL)
		if got := strings.Count(quarChk.Remediation, wantV11URL); got != 1 {
			t.Errorf("quarantine table create remediation = %q, count(%q) = %d, want 1", quarChk.Remediation, wantV11URL, got)
		}
		if got := strings.Count(quarChk.Remediation, "v100--v110"); got != 1 {
			t.Errorf("quarantine table create remediation = %q, count(v100--v110) = %d, want 1", quarChk.Remediation, got)
		}
	})

	t.Run("table-not-found remediation links v1.1 migration guide only under ContractV1_1", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			contract    schema.Contract
			checks      []Category
			wantTraces  string
			wantQuar    string
			wantV11Link bool
		}{
			{
				name:        "ContractV1_1_schema",
				contract:    schema.ContractV1_1,
				checks:      []Category{CategorySchema},
				wantTraces:  "SpansDDL plus ALTER TABLE ... ADD COLUMN IF NOT EXISTS is_truncated BOOL, SpansDedupViewDDLV1_1, and otel_schema_minor label promotion",
				wantQuar:    "QuarantineDDL plus otel_schema_minor label promotion",
				wantV11Link: true,
			},
			{
				name:        "ContractV1_1_iam_only",
				contract:    schema.ContractV1_1,
				checks:      []Category{CategoryIAM},
				wantTraces:  "SpansDDL plus ALTER TABLE ... ADD COLUMN IF NOT EXISTS is_truncated BOOL, SpansDedupViewDDLV1_1, and otel_schema_minor label promotion",
				wantQuar:    "QuarantineDDL plus otel_schema_minor label promotion",
				wantV11Link: true,
			},
			{
				name:        "ContractV1_schema",
				contract:    schema.ContractV1,
				checks:      []Category{CategorySchema},
				wantTraces:  "SpansDDL and SpansDedupViewDDL",
				wantQuar:    "QuarantineDDL",
				wantV11Link: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newFake(t)
				f.edit(func() {
					delete(f.objects, DefaultTracesTable)
					delete(f.objects, DefaultQuarantineTable)
				})
				cfg := f.config()
				cfg.Checks = tc.checks
				cfg.Signals = []Signal{SignalTraces}
				cfg.Contract = tc.contract
				r := f.run(cfg)

				cat := tc.checks[0]
				tracesLabel, quarLabel := "traces table", "quarantine table"
				if cat == CategoryIAM {
					tracesLabel, quarLabel = "traces table permissions", "quarantine table permissions"
				}
				for _, tbl := range []struct {
					label   string
					wantDDL string
				}{
					{tracesLabel, tc.wantTraces},
					{quarLabel, tc.wantQuar},
				} {
					chk := expectCheck(t, r, cat, tbl.label, StatusFail, "table not found", tbl.wantDDL)
					wantCount := 0
					if tc.wantV11Link {
						wantCount = 1
					}
					if got := strings.Count(chk.Remediation, wantV11URL); got != wantCount {
						t.Errorf("%s remediation = %q, count(%q) = %d, want %d", tbl.label, chk.Remediation, wantV11URL, got, wantCount)
					}
					if got := strings.Count(chk.Remediation, "v100--v110"); got != wantCount {
						t.Errorf("%s remediation = %q, count(v100--v110) = %d, want %d", tbl.label, chk.Remediation, got, wantCount)
					}
					if !tc.wantV11Link && strings.Contains(chk.Remediation, "otel_schema_minor") {
						t.Errorf("%s remediation = %q, must not mention otel_schema_minor under ContractV1", tbl.label, chk.Remediation)
					}
				}
			})
		}
	})
}
