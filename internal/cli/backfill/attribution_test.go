// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package backfill

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
)

type captureBackfillWriteServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	mu         sync.Mutex
	userAgents []string
	traceIDs   []string
}

func (s *captureBackfillWriteServer) GetWriteStream(
	ctx context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if vals := md.Get("user-agent"); len(vals) > 0 {
			s.mu.Lock()
			s.userAgents = append(s.userAgents, strings.Join(vals, " "))
			s.mu.Unlock()
		}
	}
	return &storagepb.WriteStream{
		Name:     req.GetName(),
		Type:     storagepb.WriteStream_COMMITTED,
		Location: "US",
	}, nil
}

func (s *captureBackfillWriteServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	var ua string
	if md, ok := metadata.FromIncomingContext(srv.Context()); ok {
		if vals := md.Get("user-agent"); len(vals) > 0 {
			ua = strings.Join(vals, " ")
		}
	}
	for {
		req, err := srv.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.userAgents = append(s.userAgents, ua)
		if req.GetTraceId() != "" {
			s.traceIDs = append(s.traceIDs, req.GetTraceId())
		}
		s.mu.Unlock()
		if err := srv.Send(&storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
		}); err != nil {
			return err
		}
	}
}

func TestBackfillAttribution_GCSAndStorageWriteWireHeaders(t *testing.T) {
	var (
		mu    sync.Mutex
		gotUA string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotUA = r.Header.Get("User-Agent")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	t.Cleanup(srv.Close)

	store, err := newGCSStore(
		context.Background(),
		Config{MaxAttempts: 1},
		option.WithoutAuthentication(),
		option.WithEndpoint(srv.URL),
	)
	if err != nil {
		t.Fatalf("newGCSStore: %v", err)
	}
	t.Cleanup(store.close)

	if err := store.List(context.Background(), "bkt", "pfx/", func(Object) error { return nil }); err != nil {
		t.Fatalf("List: %v", err)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	grpcSrv := grpc.NewServer()
	capture := &captureBackfillWriteServer{}
	storagepb.RegisterBigQueryWriteServer(grpcSrv, capture)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = grpcSrv.Serve(lis)
	}()
	t.Cleanup(func() {
		grpcSrv.Stop()
		<-done
	})

	cfg := Config{
		Source:  "gs://bkt/pfx/",
		Project: "proj",
		Dataset: "otel",
		Signal:  SignalTraces,
		WriteClientOptions: []option.ClientOption{
			option.WithoutAuthentication(),
			option.WithEndpoint(lis.Addr().String()),
			option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
		},
	}
	if err := cfg.normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	sinks, closeAll, err := openSinks(cfg)
	if err != nil {
		t.Fatalf("openSinks: %v", err)
	}
	t.Cleanup(closeAll)

	out := sinks[SignalTraces].writer.Append(context.Background(), [][]byte{{0x08, 0x01}})
	if out.Err != nil {
		t.Fatalf("Append: %v", out.Err)
	}

	wantUA := backfillClientAgent()
	mu.Lock()
	if !slices.Contains(strings.Fields(gotUA), wantUA) {
		t.Errorf("GCS User-Agent = %q, want exact token %q", gotUA, wantUA)
	}
	mu.Unlock()
	if !strings.HasPrefix(wantUA, clientinfo.BackfillToken) {
		t.Errorf("backfillClientAgent() = %q, want prefix %q", wantUA, clientinfo.BackfillToken)
	}

	capture.mu.Lock()
	defer capture.mu.Unlock()
	if len(capture.userAgents) == 0 {
		t.Fatal("expected Storage Write API calls from backfill")
	}
	for i, ua := range capture.userAgents {
		if !slices.Contains(strings.Fields(ua), wantUA) {
			t.Errorf("gRPC call[%d] user-agent = %q, want exact token %q", i, ua, wantUA)
		}
	}
	if len(capture.traceIDs) == 0 {
		t.Fatal("expected non-empty AppendRowsRequest.trace_id from backfill")
	}
	wantTraceID := expectedBackfillManagedWriterTraceID(t, wantUA)
	for i, got := range capture.traceIDs {
		if got != wantTraceID {
			t.Errorf("AppendRowsRequest[%d].trace_id = %q, want exact %q", i, got, wantTraceID)
		}
	}
}

func expectedBackfillManagedWriterTraceID(t *testing.T, agent string) string {
	t.Helper()
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("debug.ReadBuildInfo unavailable")
	}
	for _, dep := range info.Deps {
		if dep == nil || dep.Path != "cloud.google.com/go/bigquery" {
			continue
		}
		v := dep.Version
		if dep.Replace != nil && dep.Replace.Version != "" {
			v = dep.Replace.Version
		}
		if v = strings.TrimPrefix(v, "v"); v != "" {
			return "go-managedwriter:" + v + " " + agent
		}
	}
	t.Fatal("cloud.google.com/go/bigquery dependency not found in build info")
	return ""
}
