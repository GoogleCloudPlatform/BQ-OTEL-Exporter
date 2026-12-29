// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/pmetric/pmetricotlp"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	_ "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
)

type grpcScriptedStep struct {
	err            error
	rejectedItems  int64
	partialMessage string
	simulatedDelay time.Duration
}

type capturedGRPCFrame struct {
	compression string
	length      int
	wireLength  int
}

type hermeticOTLPGRPCServer struct {
	ptraceotlp.UnimplementedGRPCServer

	mu         sync.Mutex
	calls      map[string]int
	items      []string
	mdReceived []metadata.MD
	frames     []capturedGRPCFrame
	scripts    map[string][]grpcScriptedStep
	delay      time.Duration

	// onTraces, when non-nil, overrides scripted handling for ExportTraces.
	onTraces func(context.Context, ptrace.Traces) (ptraceotlp.ExportResponse, error)
}

func newHermeticOTLPGRPCServer(scripts map[string][]grpcScriptedStep) *hermeticOTLPGRPCServer {
	return &hermeticOTLPGRPCServer{
		calls:   make(map[string]int),
		scripts: scripts,
	}
}

type frameCtxKey struct{}

type frameRecord struct {
	mu          sync.Mutex
	compression string
	length      int
	wireLength  int
}

func (s *hermeticOTLPGRPCServer) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return context.WithValue(ctx, frameCtxKey{}, &frameRecord{})
}

func (s *hermeticOTLPGRPCServer) HandleRPC(ctx context.Context, rs stats.RPCStats) {
	rec, ok := ctx.Value(frameCtxKey{}).(*frameRecord)
	if !ok {
		return
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	switch v := rs.(type) {
	case *stats.InHeader:
		rec.compression = v.Compression
	case *stats.InPayload:
		rec.length = v.Length
		rec.wireLength = v.WireLength
		snap := capturedGRPCFrame{
			compression: rec.compression,
			length:      rec.length,
			wireLength:  rec.wireLength,
		}
		s.mu.Lock()
		s.frames = append(s.frames, snap)
		s.mu.Unlock()
	}
}

func (s *hermeticOTLPGRPCServer) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}

func (s *hermeticOTLPGRPCServer) HandleConn(context.Context, stats.ConnStats) {}

func (s *hermeticOTLPGRPCServer) recordAndStep(ctx context.Context, signal string, extracted []string) (grpcScriptedStep, bool) {
	md, _ := metadata.FromIncomingContext(ctx)
	s.mu.Lock()
	idx := s.calls[signal]
	s.calls[signal] = idx + 1
	s.items = append(s.items, extracted...)
	s.mdReceived = append(s.mdReceived, md.Copy())
	var step grpcScriptedStep
	var hasStep bool
	if seq := s.scripts[signal]; len(seq) > 0 {
		hasStep = true
		if idx < len(seq) {
			step = seq[idx]
		} else {
			step = seq[len(seq)-1]
		}
	}
	baseDelay := s.delay
	s.mu.Unlock()

	wait := baseDelay + step.simulatedDelay
	if wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return step, hasStep
}

func (s *hermeticOTLPGRPCServer) Export(ctx context.Context, req ptraceotlp.ExportRequest) (ptraceotlp.ExportResponse, error) {
	names := extractSpanNames(req.Traces())
	step, hasStep := s.recordAndStep(ctx, "traces", names)
	if s.onTraces != nil {
		return s.onTraces(ctx, req.Traces())
	}
	resp := ptraceotlp.NewExportResponse()
	if !hasStep {
		return resp, nil
	}
	if step.err != nil {
		return resp, step.err
	}
	if step.rejectedItems != 0 || step.partialMessage != "" {
		resp.PartialSuccess().SetRejectedSpans(step.rejectedItems)
		resp.PartialSuccess().SetErrorMessage(step.partialMessage)
	}
	return resp, nil
}

type logsGRPCAdapter struct {
	plogotlp.UnimplementedGRPCServer
	srv *hermeticOTLPGRPCServer
}

func (a logsGRPCAdapter) Export(ctx context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	bodies := extractLogBodies(req.Logs())
	step, hasStep := a.srv.recordAndStep(ctx, "logs", bodies)
	resp := plogotlp.NewExportResponse()
	if !hasStep {
		return resp, nil
	}
	if step.err != nil {
		return resp, step.err
	}
	if step.rejectedItems != 0 || step.partialMessage != "" {
		resp.PartialSuccess().SetRejectedLogRecords(step.rejectedItems)
		resp.PartialSuccess().SetErrorMessage(step.partialMessage)
	}
	return resp, nil
}

type metricsGRPCAdapter struct {
	pmetricotlp.UnimplementedGRPCServer
	srv *hermeticOTLPGRPCServer
}

func (a metricsGRPCAdapter) Export(ctx context.Context, req pmetricotlp.ExportRequest) (pmetricotlp.ExportResponse, error) {
	names := extractMetricNames(req.Metrics())
	step, hasStep := a.srv.recordAndStep(ctx, "metrics", names)
	resp := pmetricotlp.NewExportResponse()
	if !hasStep {
		return resp, nil
	}
	if step.err != nil {
		return resp, step.err
	}
	if step.rejectedItems != 0 || step.partialMessage != "" {
		resp.PartialSuccess().SetRejectedDataPoints(step.rejectedItems)
		resp.PartialSuccess().SetErrorMessage(step.partialMessage)
	}
	return resp, nil
}

func extractSpanNames(td ptrace.Traces) []string {
	var out []string
	rss := td.ResourceSpans()
	for i := range rss.Len() {
		sss := rss.At(i).ScopeSpans()
		for j := range sss.Len() {
			spans := sss.At(j).Spans()
			for k := range spans.Len() {
				out = append(out, spans.At(k).Name())
			}
		}
	}
	return out
}

func extractLogBodies(ld plog.Logs) []string {
	var out []string
	rls := ld.ResourceLogs()
	for i := range rls.Len() {
		sls := rls.At(i).ScopeLogs()
		for j := range sls.Len() {
			lrs := sls.At(j).LogRecords()
			for k := range lrs.Len() {
				out = append(out, lrs.At(k).Body().AsString())
			}
		}
	}
	return out
}

func extractMetricNames(md pmetric.Metrics) []string {
	var out []string
	rms := md.ResourceMetrics()
	for i := range rms.Len() {
		sms := rms.At(i).ScopeMetrics()
		for j := range sms.Len() {
			ms := sms.At(j).Metrics()
			for k := range ms.Len() {
				out = append(out, ms.At(k).Name())
			}
		}
	}
	return out
}

func newHermeticGRPCServer(svc *hermeticOTLPGRPCServer, extraOpts ...grpc.ServerOption) *grpc.Server {
	opts := append([]grpc.ServerOption{grpc.StatsHandler(svc)}, extraOpts...)
	gs := grpc.NewServer(opts...)
	ptraceotlp.RegisterGRPCServer(gs, svc)
	plogotlp.RegisterGRPCServer(gs, &logsGRPCAdapter{srv: svc})
	pmetricotlp.RegisterGRPCServer(gs, &metricsGRPCAdapter{srv: svc})
	return gs
}

func startHermeticOTLPGRPCServer(t *testing.T, svc *hermeticOTLPGRPCServer, extraOpts ...grpc.ServerOption) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	gs := newHermeticGRPCServer(svc, extraOpts...)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = gs.Serve(lis)
	}()
	t.Cleanup(func() {
		gs.Stop()
		_ = lis.Close()
		<-done
	})
	return lis.Addr().String()
}

func newGRPCTLSServerCert(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return tlsCert, certPEM
}

func TestOTLPGRPCSinkExportsAllSignals(t *testing.T) {
	svc := newHermeticOTLPGRPCServer(nil)
	addr := startHermeticOTLPGRPCServer(t, svc)

	sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewOTLPGRPCSink: %v", err)
	}
	defer sink.Close()

	td := ptrace.NewTraces()
	td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().SetName("grpc-span-1")
	ld := testLogs("grpc-log-1")
	md := pmetric.NewMetrics()
	m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	m.SetName("grpc-metric-1")
	m.SetEmptyGauge().DataPoints().AppendEmpty().SetIntValue(7)

	ctx := context.Background()
	if err := sink.ExportTraces(ctx, td); err != nil {
		t.Fatalf("ExportTraces: %v", err)
	}
	if err := sink.ExportLogs(ctx, ld); err != nil {
		t.Fatalf("ExportLogs: %v", err)
	}
	if err := sink.ExportMetrics(ctx, md); err != nil {
		t.Fatalf("ExportMetrics: %v", err)
	}

	svc.mu.Lock()
	defer svc.mu.Unlock()
	if svc.calls["traces"] != 1 || svc.calls["logs"] != 1 || svc.calls["metrics"] != 1 {
		t.Errorf("calls = %v, want 1 per signal", svc.calls)
	}
	if want := []string{"grpc-span-1", "grpc-log-1", "grpc-metric-1"}; !slices.Equal(svc.items, want) {
		t.Errorf("items = %v, want %v", svc.items, want)
	}
}

func TestOTLPGRPCSinkTargetParsingAndValidation(t *testing.T) {
	for _, endpoint := range []string{
		"http://127.0.0.1:4317",
		"http://localhost:4317",
		"http://localhost",
		"http://[::1]:4317",
		"https://collector.example.com:4317",
		"https://collector.example.com",
		"https://collector.example.com:4317/",
		"collector.example.com:4317",
		"collector.example.com",
		"127.0.0.1:4317",
		"[::1]:4317",
		"[2001:db8::1]:4317",
		"[2001:db8::1]",
		"https://unix:4317",
		"https://dns:4317",
		"https://passthrough:4317",
	} {
		t.Run("accepts "+endpoint, func(t *testing.T) {
			sink, err := NewOTLPGRPCSink(endpoint, OTLPGRPCSinkOptions{})
			if err != nil {
				t.Fatalf("NewOTLPGRPCSink(%q): %v", endpoint, err)
			}
			sink.Close()
		})
	}

	for _, tc := range []struct {
		endpoint   string
		opts       OTLPGRPCSinkOptions
		wantTarget string
	}{
		{"https://collector.example.com:4317", OTLPGRPCSinkOptions{}, "dns:///collector.example.com:4317"},
		{"https://127.0.0.1:4317", OTLPGRPCSinkOptions{}, "dns:///127.0.0.1:4317"},
		{"https://[::1]:4317", OTLPGRPCSinkOptions{}, "dns:///[::1]:4317"},
		{"https://unix:4317", OTLPGRPCSinkOptions{}, "dns:///unix:4317"},
		{"https://dns:4317", OTLPGRPCSinkOptions{}, "dns:///dns:4317"},
		{"https://passthrough:4317", OTLPGRPCSinkOptions{}, "dns:///passthrough:4317"},
		{"unix:4317", OTLPGRPCSinkOptions{}, "dns:///unix:4317"},
		{"http://127.0.0.1:4317", OTLPGRPCSinkOptions{}, "passthrough:///127.0.0.1:4317"},
		{"https://127.0.0.1:4317", OTLPGRPCSinkOptions{InsecureSkipVerify: true}, "passthrough:///127.0.0.1:4317"},
	} {
		t.Run("client target "+tc.endpoint+" -> "+tc.wantTarget, func(t *testing.T) {
			sink, err := NewOTLPGRPCSink(tc.endpoint, tc.opts)
			if err != nil {
				t.Fatalf("NewOTLPGRPCSink(%q): %v", tc.endpoint, err)
			}
			defer sink.Close()
			if got := sink.conn.Target(); got != tc.wantTarget {
				t.Fatalf("conn.Target() = %q, want %q", got, tc.wantTarget)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		endpoint string
		opts     OTLPGRPCSinkOptions
		wantText string
	}{
		{"empty", "", OTLPGRPCSinkOptions{}, "invalid OTLP"},
		{"whitespace", "   ", OTLPGRPCSinkOptions{}, "invalid OTLP"},
		{"unsupported scheme grpc", "grpc://collector.example.com:4317", OTLPGRPCSinkOptions{}, "scheme"},
		{"unsupported scheme ftp", "ftp://collector.example.com:4317", OTLPGRPCSinkOptions{}, "scheme"},
		{"empty host in url", "https://", OTLPGRPCSinkOptions{}, "no host"},
		{"url path not permitted", "https://collector.example.com:4317/v1/traces", OTLPGRPCSinkOptions{}, "path"},
		{"bare host with path", "collector.example.com:4317/v1/traces", OTLPGRPCSinkOptions{}, "path"},
		{"query not permitted", "https://collector.example.com:4317?token=" + testSecret, OTLPGRPCSinkOptions{}, "query"},
		{"fragment not permitted", "https://collector.example.com:4317#" + testSecret, OTLPGRPCSinkOptions{}, "fragment"},
		{"bare query not permitted", "collector.example.com:4317?token=" + testSecret, OTLPGRPCSinkOptions{}, "query"},
		{"userinfo in https url", "https://operator:" + testSecret + "@collector.example.com:4317", OTLPGRPCSinkOptions{}, "user information"},
		{"userinfo in bare target", "operator:" + testSecret + "@collector.example.com:4317", OTLPGRPCSinkOptions{}, "user information"},
		{"non-loopback http name", "http://collector.example.com:4317", OTLPGRPCSinkOptions{}, "loopback"},
		{"non-loopback http ipv4", "http://192.0.2.10:4317", OTLPGRPCSinkOptions{}, "loopback"},
		{"non-loopback http 0.0.0.0", "http://0.0.0.0:4317", OTLPGRPCSinkOptions{}, "loopback"},
		{"non-loopback http lookalike", "http://localhost.example.com:4317", OTLPGRPCSinkOptions{}, "loopback"},
		{"port zero", "collector.example.com:0", OTLPGRPCSinkOptions{}, "port"},
		{"port overflow", "collector.example.com:70000", OTLPGRPCSinkOptions{}, "port"},
		{"port non-numeric", "collector.example.com:notaport", OTLPGRPCSinkOptions{}, "port"},
		{"unclosed ipv6 bracket", "[::1:4317", OTLPGRPCSinkOptions{}, "invalid OTLP"},
		{"negative timeout", "https://collector.example.com:4317", OTLPGRPCSinkOptions{Timeout: -time.Second}, "timeout"},
		{"negative max attempts", "https://collector.example.com:4317", OTLPGRPCSinkOptions{MaxAttempts: -1}, "max attempts"},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			sink, err := NewOTLPGRPCSink(tc.endpoint, tc.opts)
			if err == nil {
				sink.Close()
				t.Fatalf("NewOTLPGRPCSink(%q) succeeded, want error containing %q", tc.endpoint, tc.wantText)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantText)) {
				t.Errorf("error = %q, want substring %q", err, tc.wantText)
			}
			if strings.Contains(err.Error(), testSecret) || strings.Contains(err.Error(), "operator") {
				t.Errorf("error %q leaked sensitive userinfo or query data", err)
			}
		})
	}
}

func TestOTLPGRPCSinkTLSAndLoopbackGuards(t *testing.T) {
	tlsCert, certPEM := newGRPCTLSServerCert(t)
	svc := newHermeticOTLPGRPCServer(nil)
	addr := startHermeticOTLPGRPCServer(t, svc, grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{tlsCert},
	})))

	caPool, err := LoadOTLPCAFile(writeTestFile(t, "grpc-ca.pem", certPEM))
	if err != nil {
		t.Fatalf("LoadOTLPCAFile: %v", err)
	}
	otherPool, err := LoadOTLPCAFile(writeTestFile(t, "other-ca.pem", newTestCertPEM(t)))
	if err != nil {
		t.Fatalf("LoadOTLPCAFile: %v", err)
	}

	export := func(t *testing.T, endpoint string, opts OTLPGRPCSinkOptions, body string) error {
		t.Helper()
		opts.MaxAttempts = 1
		opts.Timeout = 3 * time.Second
		sink, err := NewOTLPGRPCSink(endpoint, opts)
		if err != nil {
			t.Fatalf("NewOTLPGRPCSink(%q): %v", endpoint, err)
		}
		defer sink.Close()
		return sink.ExportLogs(context.Background(), testLogs(body))
	}

	for _, endpoint := range []string{"https://" + addr, addr} {
		t.Run("system roots reject self-signed cert on "+endpoint, func(t *testing.T) {
			if err := export(t, endpoint, OTLPGRPCSinkOptions{}, "untrusted"); err == nil {
				t.Fatal("ExportLogs succeeded with untrusted cert, want TLS error")
			}
		})
		t.Run("unrelated CA rejects cert on "+endpoint, func(t *testing.T) {
			if err := export(t, endpoint, OTLPGRPCSinkOptions{RootCAs: otherPool}, "wrong-ca"); err == nil {
				t.Fatal("ExportLogs succeeded with unrelated CA, want TLS error")
			}
		})
		t.Run("custom CA verifies receiver on "+endpoint, func(t *testing.T) {
			tag := "custom-ca-" + endpoint
			if err := export(t, endpoint, OTLPGRPCSinkOptions{RootCAs: caPool}, tag); err != nil {
				t.Fatalf("ExportLogs(%q): %v", endpoint, err)
			}
			svc.mu.Lock()
			got := slices.Contains(svc.items, tag)
			svc.mu.Unlock()
			if !got {
				t.Fatalf("receiver did not get %q", tag)
			}
		})
		t.Run("loopback InsecureSkipVerify succeeds on "+endpoint, func(t *testing.T) {
			tag := "insecure-" + endpoint
			if err := export(t, endpoint, OTLPGRPCSinkOptions{InsecureSkipVerify: true}, tag); err != nil {
				t.Fatalf("ExportLogs(%q): %v", endpoint, err)
			}
			svc.mu.Lock()
			got := slices.Contains(svc.items, tag)
			svc.mu.Unlock()
			if !got {
				t.Fatalf("receiver did not get %q", tag)
			}
		})
	}

	t.Run("verified TLS dials IPv4 IPv6 and hostname via dns scheme", func(t *testing.T) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		for _, ep := range []string{"https://127.0.0.1:" + port, "https://localhost:" + port} {
			tag := "dns-tls-" + ep
			if err := export(t, ep, OTLPGRPCSinkOptions{RootCAs: caPool}, tag); err != nil {
				t.Fatalf("ExportLogs(%q): %v", ep, err)
			}
		}

		t.Run("IPv6 loopback", func(t *testing.T) {
			v6Lis, v6Err := net.Listen("tcp6", "[::1]:0")
			if v6Err != nil {
				t.Skipf("IPv6 loopback unavailable: %v", v6Err)
			}
			v6Svc := newHermeticOTLPGRPCServer(nil)
			v6GS := newHermeticGRPCServer(v6Svc, grpc.Creds(credentials.NewTLS(&tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{tlsCert},
			})))
			v6Done := make(chan struct{})
			go func() {
				defer close(v6Done)
				_ = v6GS.Serve(v6Lis)
			}()
			t.Cleanup(func() {
				v6GS.Stop()
				_ = v6Lis.Close()
				<-v6Done
			})
			v6Endpoint := "https://" + v6Lis.Addr().String()
			if err := export(t, v6Endpoint, OTLPGRPCSinkOptions{RootCAs: caPool}, "dns-tls-ipv6"); err != nil {
				t.Fatalf("ExportLogs(%q): %v", v6Endpoint, err)
			}
		})
	})

	t.Run("loopback dialer refuses non-loopback address", func(t *testing.T) {
		sink, err := NewOTLPGRPCSink("https://"+addr, OTLPGRPCSinkOptions{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Close()
		if sink.dial == nil {
			t.Fatal("sink.dial is nil, want loopback-restricted dialer")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := sink.dial(ctx, "192.0.2.10:4317")
		if err == nil {
			_ = conn.Close()
			t.Fatal("dial connected to non-loopback address")
		}
		if !strings.Contains(err.Error(), "not a loopback address") {
			t.Fatalf("dial error = %v, want loopback refusal", err)
		}
	})

	pool := x509.NewCertPool()
	for _, tc := range []struct {
		name     string
		endpoint string
		opts     OTLPGRPCSinkOptions
		wantText string
	}{
		{"insecure with CA bundle", "https://127.0.0.1:4317", OTLPGRPCSinkOptions{InsecureSkipVerify: true, RootCAs: pool}, "cannot be combined"},
		{"CA bundle with plaintext http", "http://127.0.0.1:4317", OTLPGRPCSinkOptions{RootCAs: pool}, "https"},
		{"insecure with plaintext http", "http://127.0.0.1:4317", OTLPGRPCSinkOptions{InsecureSkipVerify: true}, "https"},
		{"insecure with remote https", "https://collector.example.com:4317", OTLPGRPCSinkOptions{InsecureSkipVerify: true}, "loopback"},
		{"insecure with remote bare host:port", "collector.example.com:4317", OTLPGRPCSinkOptions{InsecureSkipVerify: true}, "loopback"},
		{"insecure with remote IPv4", "192.0.2.10:4317", OTLPGRPCSinkOptions{InsecureSkipVerify: true}, "loopback"},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			sink, err := NewOTLPGRPCSink(tc.endpoint, tc.opts)
			if err == nil {
				sink.Close()
				t.Fatalf("NewOTLPGRPCSink accepted %s, want error", tc.name)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantText)) {
				t.Errorf("error = %q, want substring %q", err, tc.wantText)
			}
		})
	}
}

const grpcProxyChildEnv = "QUARANTINEREPLAY_TEST_GRPC_PROXY_CHILD"

func TestOTLPGRPCSinkLoopbackOnlyIgnoresProxyEnv(t *testing.T) {
	if os.Getenv(grpcProxyChildEnv) != "" {
		runGRPCProxyEnvChild(t)
		return
	}
	var (
		mu      sync.Mutex
		proxied []string
	)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		proxied = append(proxied, r.Method+" "+r.Host)
		mu.Unlock()
		http.Error(w, "proxy must not be used", http.StatusBadGateway)
	}))
	defer proxy.Close()

	cmd := exec.Command(os.Args[0], "-test.run=^TestOTLPGRPCSinkLoopbackOnlyIgnoresProxyEnv$", "-test.count=1")
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(name) {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "GRPC_PROXY":
		default:
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, grpcProxyChildEnv+"=1", "HTTP_PROXY="+proxy.URL, "HTTPS_PROXY="+proxy.URL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child process failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "grpc-proxy-child: ok") {
		t.Fatalf("child output missing completion marker:\n%s", out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(proxied) != 0 {
		t.Fatalf("proxy saw requests %q, want zero", proxied)
	}
}

func runGRPCProxyEnvChild(t *testing.T) {
	plainSvc := newHermeticOTLPGRPCServer(nil)
	plainAddr := startHermeticOTLPGRPCServer(t, plainSvc)
	_, port, _ := net.SplitHostPort(plainAddr)
	plainSink, err := NewOTLPGRPCSink("http://LOCALHOST:"+port, OTLPGRPCSinkOptions{
		Headers:     []OTLPHeader{{Name: "Authorization", Value: "Bearer " + testSecret}},
		MaxAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer plainSink.Close()
	if err := plainSink.ExportLogs(context.Background(), testLogs("grpc-direct-http")); err != nil {
		t.Fatalf("ExportLogs over loopback http: %v", err)
	}

	tlsCert, _ := newGRPCTLSServerCert(t)
	tlsSvc := newHermeticOTLPGRPCServer(nil)
	tlsAddr := startHermeticOTLPGRPCServer(t, tlsSvc, grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{tlsCert},
	})))
	_, tlsPort, _ := net.SplitHostPort(tlsAddr)
	tlsSink, err := NewOTLPGRPCSink("https://LOCALHOST:"+tlsPort, OTLPGRPCSinkOptions{
		InsecureSkipVerify: true,
		MaxAttempts:        1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsSink.Close()
	if err := tlsSink.ExportLogs(context.Background(), testLogs("grpc-direct-tls")); err != nil {
		t.Fatalf("ExportLogs over loopback unverified tls: %v", err)
	}
	fmt.Println("grpc-proxy-child: ok")
}

func TestOTLPGRPCSinkHeadersAndSecretRedaction(t *testing.T) {
	svc := newHermeticOTLPGRPCServer(map[string][]grpcScriptedStep{
		"logs": {{err: status.Error(codes.InvalidArgument, "bad payload")}, {}},
	})
	addr := startHermeticOTLPGRPCServer(t, svc)

	sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{
		Headers: []OTLPHeader{
			{Name: "Authorization", Value: "Bearer " + testSecret},
			{Name: "X-Scope-OrgID", Value: "tenant-alpha"},
		},
		MaxAttempts: 1,
	})
	if err != nil {
		t.Fatalf("NewOTLPGRPCSink: %v", err)
	}
	defer sink.Close()

	for _, formatted := range []string{
		sink.String(),
		fmt.Sprintf("%v", sink),
		fmt.Sprintf("%+v", sink),
		fmt.Sprintf("%#v", sink),
	} {
		if strings.Contains(formatted, testSecret) {
			t.Errorf("formatted sink %q leaked secret", formatted)
		}
	}

	err = sink.ExportLogs(context.Background(), testLogs("first"))
	if err == nil {
		t.Fatal("want InvalidArgument error on first call")
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Errorf("RPC error %q leaked header secret", err)
	}
	if err := sink.ExportLogs(context.Background(), testLogs("second")); err != nil {
		t.Fatalf("second ExportLogs: %v", err)
	}

	// Keys using all permitted gRPC metadata characters ([0-9a-zA-Z_.-]) succeed.
	validKeySink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{
		Headers: []OTLPHeader{
			{Name: "X-Custom_Key.v1", Value: "ok-val"},
		},
		MaxAttempts: 1,
	})
	if err != nil {
		t.Fatalf("NewOTLPGRPCSink with [0-9a-zA-Z_.-] key: %v", err)
	}
	defer validKeySink.Close()

	svc.mu.Lock()
	mds := slices.Clone(svc.mdReceived)
	svc.mu.Unlock()
	if len(mds) != 2 {
		t.Fatalf("received %d metadata sets, want 2", len(mds))
	}
	for i, md := range mds {
		if got := md.Get("authorization"); !slices.Equal(got, []string{"Bearer " + testSecret}) {
			t.Errorf("call %d authorization = %q, want Bearer [REDACTED]", i, got)
		}
		if got := md.Get("x-scope-orgid"); !slices.Equal(got, []string{"tenant-alpha"}) {
			t.Errorf("call %d x-scope-orgid = %q, want [tenant-alpha]", i, got)
		}
	}

	for _, bad := range [][]OTLPHeader{
		{{Name: "Content-Type", Value: testSecret}},
		{{Name: "Connection", Value: testSecret}},
		{{Name: "Transfer-Encoding", Value: testSecret}},
		{{Name: "Keep-Alive", Value: testSecret}},
		{{Name: "keep-alive", Value: testSecret}},
		{{Name: "Proxy-Connection", Value: testSecret}},
		{{Name: "Upgrade", Value: testSecret}},
		{{Name: "TE", Value: testSecret}},
		{{Name: "grpc-timeout", Value: testSecret}},
		{{Name: "Grpc-Encoding", Value: testSecret}},
		{{Name: "X-Key", Value: "a"}, {Name: "x-key", Value: testSecret}},
		{{Name: "Authorization", Value: "Bearer " + testSecret + "\r\n"}},
		{{Name: "x!a", Value: testSecret}},
		{{Name: "x#key", Value: testSecret}},
		{{Name: "x~key", Value: testSecret}},
		{{Name: "x!" + testSecret, Value: "val"}},
		{{Name: "x a", Value: testSecret}},
		{{Name: "x:a", Value: testSecret}},
		{{Name: ":authority", Value: testSecret}},
		{{Name: "x-payload-bin", Value: testSecret}},
		{{Name: "x-tenant", Value: "café-" + testSecret}},
		{{Name: "x-raw", Value: "tok\x80" + testSecret}},
	} {
		s, err := NewOTLPGRPCSink("http://127.0.0.1:4317", OTLPGRPCSinkOptions{Headers: bad})
		if err == nil {
			s.Close()
			t.Errorf("NewOTLPGRPCSink accepted bad headers %v", bad)
			continue
		}
		if strings.Contains(err.Error(), testSecret) {
			t.Errorf("header validation error %q leaked secret", err)
		}
	}
}

func TestOTLPGRPCSinkGzipCompression(t *testing.T) {
	repetitive := strings.Repeat("quarantined-otel-payload-", 300)

	t.Run("gzip compresses traces logs and metrics including retries", func(t *testing.T) {
		svc := newHermeticOTLPGRPCServer(map[string][]grpcScriptedStep{
			"logs": {{err: status.Error(codes.Unavailable, "temporary")}, {}},
		})
		addr := startHermeticOTLPGRPCServer(t, svc)
		sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{Compression: OTLPCompressionGzip})
		if err != nil {
			t.Fatalf("NewOTLPGRPCSink: %v", err)
		}
		defer sink.Close()
		sink.sleep = noSleep

		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().SetName(repetitive)
		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName(repetitive)
		m.SetEmptyGauge().DataPoints().AppendEmpty().SetIntValue(1)

		ctx := context.Background()
		if err := sink.ExportLogs(ctx, testLogs(repetitive)); err != nil {
			t.Fatalf("ExportLogs: %v", err)
		}
		if err := sink.ExportTraces(ctx, td); err != nil {
			t.Fatalf("ExportTraces: %v", err)
		}
		if err := sink.ExportMetrics(ctx, md); err != nil {
			t.Fatalf("ExportMetrics: %v", err)
		}

		svc.mu.Lock()
		frames := slices.Clone(svc.frames)
		svc.mu.Unlock()
		if len(frames) != 4 {
			t.Fatalf("captured %d frames, want 4 (2 logs attempts + 1 traces + 1 metrics)", len(frames))
		}
		for i, fr := range frames {
			if fr.compression != "gzip" {
				t.Errorf("frame %d compression = %q, want gzip", i, fr.compression)
			}
			if fr.wireLength >= fr.length {
				t.Errorf("frame %d wireLength = %d, want < uncompressed length %d", i, fr.wireLength, fr.length)
			}
		}
	})

	for _, comp := range []string{"", OTLPCompressionNone} {
		t.Run(fmt.Sprintf("compression %q sends uncompressed", comp), func(t *testing.T) {
			svc := newHermeticOTLPGRPCServer(nil)
			addr := startHermeticOTLPGRPCServer(t, svc)
			sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{Compression: comp})
			if err != nil {
				t.Fatalf("NewOTLPGRPCSink: %v", err)
			}
			defer sink.Close()
			if err := sink.ExportLogs(context.Background(), testLogs(repetitive)); err != nil {
				t.Fatalf("ExportLogs: %v", err)
			}
			svc.mu.Lock()
			frames := slices.Clone(svc.frames)
			svc.mu.Unlock()
			if len(frames) != 1 || frames[0].compression != "" {
				t.Fatalf("frames = %+v, want 1 uncompressed frame", frames)
			}
		})
	}

	for _, bad := range []string{"zstd", "deflate", "GZIP", "None"} {
		if sink, err := NewOTLPGRPCSink("http://127.0.0.1:4317", OTLPGRPCSinkOptions{Compression: bad}); err == nil {
			sink.Close()
			t.Errorf("NewOTLPGRPCSink accepted unsupported compression %q", bad)
		}
	}
}

func TestOTLPGRPCSinkStatusCodesAndRetries(t *testing.T) {
	stWithRetryInfo, err := status.New(codes.ResourceExhausted, "rate limited").WithDetails(&errdetails.RetryInfo{
		RetryDelay: durationpb.New(3 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}

	stQuotaMsgSizeWithRetry, err := status.New(codes.ResourceExhausted, "Quota exceeded for quota metric 'Ingested message size per minute'").WithDetails(&errdetails.RetryInfo{
		RetryDelay: durationpb.New(2 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	stLargerThanMaxWithQuotaFailure, err := status.New(codes.ResourceExhausted, "received message larger than max quota").WithDetails(&errdetails.QuotaFailure{
		Violations: []*errdetails.QuotaFailure_Violation{{Subject: "project:demo", Description: "quota"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name          string
		signal        string
		steps         []grpcScriptedStep
		maxAttempts   int
		wantErr       []string
		wantPermanent bool
		wantCalls     int
		wantDelays    []time.Duration
	}{
		{
			name:       "Unavailable retries with backoff then succeeds",
			signal:     "traces",
			steps:      []grpcScriptedStep{{err: status.Error(codes.Unavailable, "connection draining")}, {}},
			wantCalls:  2,
			wantDelays: []time.Duration{500 * time.Millisecond},
		},
		{
			name:       "ResourceExhausted honors RetryInfo then succeeds",
			signal:     "logs",
			steps:      []grpcScriptedStep{{err: stWithRetryInfo.Err()}, {}},
			wantCalls:  2,
			wantDelays: []time.Duration{3 * time.Second},
		},
		{
			name:        "DeadlineExceeded from server retries until MaxAttempts",
			signal:      "metrics",
			steps:       []grpcScriptedStep{{err: status.Error(codes.DeadlineExceeded, "upstream timeout")}},
			maxAttempts: 3,
			wantErr:     []string{"DeadlineExceeded", "upstream timeout", "gave up after 3 attempts"},
			wantCalls:   3,
			wantDelays:  []time.Duration{500 * time.Millisecond, time.Second},
		},
		{
			name:       "Internal and Aborted retry then succeed",
			signal:     "traces",
			steps:      []grpcScriptedStep{{err: status.Error(codes.Internal, "h2 rst")}, {err: status.Error(codes.Aborted, "conflict")}, {}},
			wantCalls:  3,
			wantDelays: []time.Duration{500 * time.Millisecond, time.Second},
		},
		{
			name:          "InvalidArgument is permanent without retry",
			signal:        "traces",
			steps:         []grpcScriptedStep{{err: status.Error(codes.InvalidArgument, "malformed trace_id")}},
			wantErr:       []string{"InvalidArgument", "malformed trace_id"},
			wantPermanent: true,
			wantCalls:     1,
		},
		{
			name:          "FailedPrecondition is permanent without retry",
			signal:        "logs",
			steps:         []grpcScriptedStep{{err: status.Error(codes.FailedPrecondition, "schema constraint")}},
			wantErr:       []string{"FailedPrecondition", "schema constraint"},
			wantPermanent: true,
			wantCalls:     1,
		},
		{
			name:          "partial_success rejected_spans is permanent without retry",
			signal:        "traces",
			steps:         []grpcScriptedStep{{rejectedItems: 2, partialMessage: "bad span"}},
			wantErr:       []string{"rejected 2 spans", "bad span"},
			wantPermanent: true,
			wantCalls:     1,
		},
		{
			name:          "partial_success rejected_log_records is permanent without retry",
			signal:        "logs",
			steps:         []grpcScriptedStep{{rejectedItems: 1, partialMessage: "bad log"}},
			wantErr:       []string{"rejected 1 log records", "bad log"},
			wantPermanent: true,
			wantCalls:     1,
		},
		{
			name:          "partial_success rejected_data_points is permanent without retry",
			signal:        "metrics",
			steps:         []grpcScriptedStep{{rejectedItems: 4, partialMessage: "bad point"}},
			wantErr:       []string{"rejected 4 data points", "bad point"},
			wantPermanent: true,
			wantCalls:     1,
		},
		{
			name:      "partial_success warning with zero rejected succeeds",
			signal:    "logs",
			steps:     []grpcScriptedStep{{rejectedItems: 0, partialMessage: "dropped extra attribute"}},
			wantCalls: 1,
		},
		{
			name:          "Unauthenticated stops without retry and is not PermanentError",
			signal:        "traces",
			steps:         []grpcScriptedStep{{err: status.Error(codes.Unauthenticated, "missing token")}},
			wantErr:       []string{"Unauthenticated", "missing token"},
			wantPermanent: false,
			wantCalls:     1,
		},
		{
			name:          "PermissionDenied stops without retry and is not PermanentError",
			signal:        "metrics",
			steps:         []grpcScriptedStep{{err: status.Error(codes.PermissionDenied, "denied")}},
			wantErr:       []string{"PermissionDenied", "denied"},
			wantPermanent: false,
			wantCalls:     1,
		},
		{
			name:          "Unimplemented stops without retry and is not PermanentError",
			signal:        "logs",
			steps:         []grpcScriptedStep{{err: status.Error(codes.Unimplemented, "unknown service")}},
			wantErr:       []string{"Unimplemented", "unknown service"},
			wantPermanent: false,
			wantCalls:     1,
		},
		{
			name:          "ResourceExhausted received message larger than max fails fast without retry and is not PermanentError",
			signal:        "traces",
			steps:         []grpcScriptedStep{{err: status.Error(codes.ResourceExhausted, "grpc: received message larger than max (5242880 vs. 4194304)")}},
			wantErr:       []string{"ResourceExhausted", "larger than max"},
			wantPermanent: false,
			wantCalls:     1,
		},
		{
			name:          "ResourceExhausted send message larger than max fails fast without retry and is not PermanentError",
			signal:        "logs",
			steps:         []grpcScriptedStep{{err: status.Error(codes.ResourceExhausted, "trying to send message larger than max (5242880 vs. 4194304)")}},
			wantErr:       []string{"ResourceExhausted", "larger than max"},
			wantPermanent: false,
			wantCalls:     1,
		},
		{
			name:          "Unknown with HTTP 413 from L7 proxy fails fast without retry and is splittable non-permanent",
			signal:        "traces",
			steps:         []grpcScriptedStep{{err: status.Error(codes.Unknown, "unexpected HTTP status code received from server: 413 (Request Entity Too Large); transport: received unexpected content-type \"text/plain\"")}},
			wantErr:       []string{"Unknown", "unexpected HTTP status code received from server: 413"},
			wantPermanent: false,
			wantCalls:     1,
		},
		{
			name:        "Unknown with HTTP 502 from L7 proxy retries until MaxAttempts",
			signal:      "traces",
			steps:       []grpcScriptedStep{{err: status.Error(codes.Unknown, "unexpected HTTP status code received from server: 502 (Bad Gateway)")}},
			maxAttempts: 3,
			wantErr:     []string{"Unknown", "502", "gave up after 3 attempts"},
			wantCalls:   3,
			wantDelays:  []time.Duration{500 * time.Millisecond, time.Second},
		},
		{
			name:        "ResourceExhausted quota metric mentioning message size with RetryInfo retries transiently",
			signal:      "traces",
			steps:       []grpcScriptedStep{{err: stQuotaMsgSizeWithRetry.Err()}},
			maxAttempts: 3,
			wantErr:     []string{"ResourceExhausted", "Ingested message size per minute", "gave up after 3 attempts"},
			wantCalls:   3,
			wantDelays:  []time.Duration{2 * time.Second, 2 * time.Second},
		},
		{
			name:        "ResourceExhausted carrying QuotaFailure detail retries transiently even if text says larger than max",
			signal:      "logs",
			steps:       []grpcScriptedStep{{err: stLargerThanMaxWithQuotaFailure.Err()}},
			maxAttempts: 3,
			wantErr:     []string{"ResourceExhausted", "larger than max quota", "gave up after 3 attempts"},
			wantCalls:   3,
			wantDelays:  []time.Duration{500 * time.Millisecond, time.Second},
		},
		{
			name:        "ResourceExhausted quota exceeded retries until MaxAttempts",
			signal:      "traces",
			steps:       []grpcScriptedStep{{err: status.Error(codes.ResourceExhausted, "quota exceeded for metric")}},
			maxAttempts: 3,
			wantErr:     []string{"ResourceExhausted", "quota exceeded", "gave up after 3 attempts"},
			wantCalls:   3,
			wantDelays:  []time.Duration{500 * time.Millisecond, time.Second},
		},
	}

	td := ptrace.NewTraces()
	td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().SetName("s")
	ld := testLogs("l")
	md := pmetric.NewMetrics()
	md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty().SetName("m")

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := newHermeticOTLPGRPCServer(map[string][]grpcScriptedStep{tc.signal: tc.steps})
			addr := startHermeticOTLPGRPCServer(t, svc)
			sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{MaxAttempts: tc.maxAttempts})
			if err != nil {
				t.Fatalf("NewOTLPGRPCSink: %v", err)
			}
			defer sink.Close()

			var delays []time.Duration
			sink.backoff = otlpBackoffBase
			sink.sleep = func(_ context.Context, d time.Duration) error {
				delays = append(delays, d)
				return nil
			}

			ctx := context.Background()
			switch tc.signal {
			case "traces":
				err = sink.ExportTraces(ctx, td)
			case "logs":
				err = sink.ExportLogs(ctx, ld)
			case "metrics":
				err = sink.ExportMetrics(ctx, md)
			}
			if len(tc.wantErr) == 0 {
				if err != nil {
					t.Fatalf("Export = %v, want nil", err)
				}
			} else {
				if err == nil {
					t.Fatalf("Export = nil, want error containing %v", tc.wantErr)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err, sub)
					}
				}
				if got := isPermanent(err); got != tc.wantPermanent {
					t.Errorf("isPermanent(%v) = %v, want %v", err, got, tc.wantPermanent)
				}
			}
			svc.mu.Lock()
			gotCalls := svc.calls[tc.signal]
			svc.mu.Unlock()
			if gotCalls != tc.wantCalls {
				t.Errorf("calls = %d, want %d", gotCalls, tc.wantCalls)
			}
			if !slices.Equal(delays, tc.wantDelays) {
				t.Errorf("delays = %v, want %v", delays, tc.wantDelays)
			}
		})
	}

	t.Run("canceled caller context returns context.Canceled", func(t *testing.T) {
		svc := newHermeticOTLPGRPCServer(nil)
		addr := startHermeticOTLPGRPCServer(t, svc)
		sink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{})
		if err != nil {
			t.Fatalf("NewOTLPGRPCSink: %v", err)
		}
		defer sink.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := sink.ExportTraces(ctx, td); !errors.Is(err, context.Canceled) {
			t.Fatalf("ExportTraces(canceled) = %v, want context.Canceled", err)
		}
	})

	t.Run("checkpoint output_target distinguishes grpc from http", func(t *testing.T) {
		svc := newHermeticOTLPGRPCServer(nil)
		addr := startHermeticOTLPGRPCServer(t, svc)
		grpcSink, err := NewOTLPGRPCSink("http://"+addr, OTLPGRPCSinkOptions{})
		if err != nil {
			t.Fatalf("NewOTLPGRPCSink: %v", err)
		}
		defer grpcSink.Close()

		httpSink, err := NewOTLPHTTPSink("http://"+addr, OTLPHTTPSinkOptions{})
		if err != nil {
			t.Fatalf("NewOTLPHTTPSink: %v", err)
		}
		defer httpSink.Close()

		ckpt := filepath.Join(t.TempDir(), "replay.ckpt")
		input := spanRecordsJSONL(t, "OVERSIZE_ROW")
		if _, err := Replay(context.Background(), strings.NewReader(input), grpcSink, Options{
			Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
		}); err != nil {
			t.Fatalf("Replay with gRPC sink: %v", err)
		}
		if _, err := Replay(context.Background(), strings.NewReader(input), httpSink, Options{
			Checkpoint: &CheckpointConfig{Path: ckpt, Source: "file:test"},
		}); err == nil || !strings.Contains(err.Error(), "was written for output") {
			t.Fatalf("Replay switching gRPC -> HTTP checkpoint = %v, want output target mismatch error", err)
		}
	})
}
