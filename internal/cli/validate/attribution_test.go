// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package validate

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
)

type captureValidateWriteServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	mu         sync.Mutex
	userAgents []string
}

func (s *captureValidateWriteServer) GetWriteStream(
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

func TestValidateAttribution_UserAgentAndDryRunJobLabels(t *testing.T) {
	var (
		mu             sync.Mutex
		httpUserAgents []string
		jobLabels      map[string]string
		sawJobInsert   bool
	)

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		httpUserAgents = append(httpUserAgents, r.Header.Get("User-Agent"))
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/jobs"):
			body, _ := io.ReadAll(r.Body)
			var payload struct {
				Configuration struct {
					Labels map[string]string `json:"labels"`
				} `json:"configuration"`
			}
			_ = json.Unmarshal(body, &payload)
			mu.Lock()
			sawJobInsert = true
			jobLabels = payload.Configuration.Labels
			mu.Unlock()
			_, _ = w.Write([]byte(`{"jobReference":{"projectId":"proj","jobId":"dry-1","location":"US"},"status":{"state":"DONE"},"statistics":{"totalBytesProcessed":"0"}}`))
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/otel") && !strings.Contains(r.URL.Path, "/tables/"):
			_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"proj","datasetId":"otel"},"location":"US"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"not found"}}`))
		}
	}))
	t.Cleanup(httpSrv.Close)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	grpcSrv := grpc.NewServer()
	captureWrite := &captureValidateWriteServer{}
	storagepb.RegisterBigQueryWriteServer(grpcSrv, captureWrite)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = grpcSrv.Serve(lis)
	}()
	t.Cleanup(func() {
		grpcSrv.Stop()
		<-done
	})

	_, err = Run(context.Background(), Config{
		Project:      "proj",
		Dataset:      "otel",
		Checks:       []Category{CategoryIAM, CategoryViews, CategoryStorageWrite},
		ProbeTimeout: 5 * time.Second,
		ClientOptions: []option.ClientOption{
			option.WithoutAuthentication(),
			option.WithEndpoint(httpSrv.URL),
		},
		WriteClientOptions: []option.ClientOption{
			option.WithoutAuthentication(),
			option.WithEndpoint(lis.Addr().String()),
			option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	wantUA := clientinfo.ValidateToken
	if modVer := clientinfo.ModuleVersion(); modVer != "" {
		wantUA = clientinfo.ValidateToken + "/" + modVer
	}
	mu.Lock()
	if !sawJobInsert {
		mu.Unlock()
		t.Fatal("expected dry-run job insert request")
	}
	for i, ua := range httpUserAgents {
		if !slices.Contains(strings.Fields(ua), wantUA) {
			t.Errorf("HTTP request[%d] User-Agent = %q, want exact token %q", i, ua, wantUA)
		}
	}
	if got := jobLabels[clientinfo.JobLabelKey]; got != clientinfo.JobLabelValidate {
		t.Errorf("dry-run job label %q = %q (all labels: %v), want %q",
			clientinfo.JobLabelKey, got, jobLabels, clientinfo.JobLabelValidate)
	}
	mu.Unlock()

	captureWrite.mu.Lock()
	defer captureWrite.mu.Unlock()
	if len(captureWrite.userAgents) == 0 {
		t.Fatal("expected Storage Write GetWriteStream probe")
	}
	if !slices.Contains(strings.Fields(captureWrite.userAgents[0]), wantUA) {
		t.Errorf("gRPC GetWriteStream user-agent = %q, want exact token %q", captureWrite.userAgents[0], wantUA)
	}
}
