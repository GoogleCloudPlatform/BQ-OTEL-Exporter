// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/config/configtls"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/goleak"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

type endpointTLSPKI struct {
	caPool        *x509.CertPool
	caPEM         []byte
	serverCert    tls.Certificate
	clientCert    tls.Certificate
	clientCertPEM []byte
	clientKeyPEM  []byte
	caFile        string
	clientCertF   string
	clientKeyF    string
	clientCN      string
}

func newEndpointTLSPKI(t *testing.T) endpointTLSPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "bq-otel-endpoint-tls-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(serial int64, cn string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    caTmpl.NotBefore,
			NotAfter:     caTmpl.NotAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			DNSNames:     []string{"localhost"},
		}
		der, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return cert, certPEM, keyPEM
	}

	const clientCN = "bq-otel-mtls-client"
	serverCert, _, _ := makeLeaf(2, "localhost", x509.ExtKeyUsageServerAuth)
	clientCert, clientCertPEM, clientKeyPEM := makeLeaf(3, clientCN, x509.ExtKeyUsageClientAuth)

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	clientCertF := filepath.Join(dir, "client.pem")
	clientKeyF := filepath.Join(dir, "client.key")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientCertF, clientCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientKeyF, clientKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	return endpointTLSPKI{
		caPool:        caPool,
		caPEM:         caPEM,
		serverCert:    serverCert,
		clientCert:    clientCert,
		clientCertPEM: clientCertPEM,
		clientKeyPEM:  clientKeyPEM,
		caFile:        caFile,
		clientCertF:   clientCertF,
		clientKeyF:    clientKeyF,
		clientCN:      clientCN,
	}
}

type tlsRecordingWriteServer struct {
	storagepb.UnimplementedBigQueryWriteServer
	mu          sync.Mutex
	appendCount int
	peerCNs     []string
	authHeaders []string
	streamNames []string
}

func (s *tlsRecordingWriteServer) GetWriteStream(_ context.Context, req *storagepb.GetWriteStreamRequest) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{
		Name: req.GetName(),
		Type: storagepb.WriteStream_COMMITTED,
	}, nil
}

func (s *tlsRecordingWriteServer) AppendRows(stream storagepb.BigQueryWrite_AppendRowsServer) error {
	var peerCN string
	if p, ok := peer.FromContext(stream.Context()); ok {
		if info, ok := p.AuthInfo.(grpccreds.TLSInfo); ok && len(info.State.PeerCertificates) > 0 {
			peerCN = info.State.PeerCertificates[0].Subject.CommonName
		}
	}
	var authHeader string
	if md, ok := metadata.FromIncomingContext(stream.Context()); ok {
		if vals := md.Get("authorization"); len(vals) > 0 {
			authHeader = vals[0]
		}
	}
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.appendCount++
		s.peerCNs = append(s.peerCNs, peerCN)
		s.authHeaders = append(s.authHeaders, authHeader)
		if req.GetWriteStream() != "" {
			s.streamNames = append(s.streamNames, req.GetWriteStream())
		}
		s.mu.Unlock()
		if err := stream.Send(&storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
		}); err != nil {
			return err
		}
	}
}

func assertTLSFailure(t *testing.T, contextLabel string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s unexpectedly succeeded against untrusted self-signed mTLS server", contextLabel)
	}
	var (
		unknownAuth x509.UnknownAuthorityError
		certInvalid x509.CertificateInvalidError
		hostErr     x509.HostnameError
		alertErr    tls.AlertError
	)
	lower := strings.ToLower(err.Error())
	if errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) || errors.As(err, &hostErr) || errors.As(err, &alertErr) ||
		strings.Contains(lower, "x509:") || strings.Contains(lower, "certificate") || strings.Contains(lower, "tls:") {
		return
	}
	t.Fatalf("%s error = %v, want TLS/x509 verification failure", contextLabel, err)
}

func startTLSWriteGRPCServer(t *testing.T, tlsCfg *tls.Config) (string, *tlsRecordingWriteServer) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var srvOpts []grpc.ServerOption
	if tlsCfg != nil {
		srvOpts = append(srvOpts, grpc.Creds(grpccreds.NewTLS(tlsCfg)))
	}
	gs := grpc.NewServer(srvOpts...)
	rec := &tlsRecordingWriteServer{}
	storagepb.RegisterBigQueryWriteServer(gs, rec)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.GracefulStop()
		_ = lis.Close()
	})
	return lis.Addr().String(), rec
}

func TestEndpointTLS_GRPCStorageWriteCustomCAAndMTLS(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	pki := newEndpointTLSPKI(t)
	addr, rec := startTLSWriteGRPCServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	})

	// 1. Without endpoint.tls, dialing the self-signed mTLS gRPC server fails.
	t.Run("fails_without_endpoint_tls", func(t *testing.T) {
		cfg := validConfig()
		cfg.Endpoint.URL = addr
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Write.ConnectionPoolSize = 1
		cfg.Write.EnableMultiplexing = false

		e, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.start(context.Background(), nil); err != nil {
			t.Fatalf("start() error = %v", err)
		}
		defer func() { _ = e.shutdown(context.Background()) }()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		assertTLSFailure(t, "gRPC pushTraceData() without endpoint.tls", e.pushTraceData(ctx, newTestTraces(1)))
	})

	// 2. With endpoint.tls custom CA + mTLS cert/key (file + PEM), AppendRows succeeds.
	for _, mode := range []string{"files", "inline_pem"} {
		t.Run("succeeds_with_mtls_"+mode, func(t *testing.T) {
			rec.mu.Lock()
			rec.appendCount = 0
			rec.peerCNs = nil
			rec.mu.Unlock()

			cfg := validConfig()
			cfg.Endpoint.URL = addr
			cfg.Endpoint.WithoutAuthentication = true
			cfg.Write.ConnectionPoolSize = 1
			cfg.Write.EnableMultiplexing = false
			if mode == "files" {
				cfg.Endpoint.TLS = configtls.ClientConfig{
					Config: configtls.Config{
						CAFile:   pki.caFile,
						CertFile: pki.clientCertF,
						KeyFile:  pki.clientKeyF,
					},
				}
			} else {
				cfg.Endpoint.TLS = configtls.ClientConfig{
					Config: configtls.Config{
						CAPem:   configopaque.String(pki.caPEM),
						CertPem: configopaque.String(pki.clientCertPEM),
						KeyPem:  configopaque.String(pki.clientKeyPEM),
					},
				}
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("cfg.Validate() error = %v", err)
			}

			e, err := newTracesExporter(
				component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
				cfg,
			)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.start(context.Background(), nil); err != nil {
				t.Fatalf("start() error = %v", err)
			}
			defer func() { _ = e.shutdown(context.Background()) }()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := e.pushTraceData(ctx, newTestTraces(1)); err != nil {
				t.Fatalf("pushTraceData() with mTLS endpoint.tls error = %v", err)
			}

			rec.mu.Lock()
			gotCount := rec.appendCount
			gotCNs := append([]string(nil), rec.peerCNs...)
			rec.mu.Unlock()
			if gotCount != 1 {
				t.Fatalf("AppendRows count = %d, want 1", gotCount)
			}
			if len(gotCNs) != 1 || gotCNs[0] != pki.clientCN {
				t.Fatalf("gRPC server observed peer CNs = %v, want [%q]", gotCNs, pki.clientCN)
			}
		})
	}

	// 3. Authenticated gRPC mTLS (service account JWT + client cert) and quarantine writer inheritance.
	t.Run("authenticated_mtls_and_quarantine_writer_inherit_endpoint_tls", func(t *testing.T) {
		rec.mu.Lock()
		rec.appendCount = 0
		rec.peerCNs = nil
		rec.authHeaders = nil
		rec.streamNames = nil
		rec.mu.Unlock()

		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		keyFile := writeAmbientServiceAccountKey(t, rsaKey, "")
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })
		newDestinationAdmin = func(context.Context, string, string, ...option.ClientOption) (destinationAdmin, error) {
			return &fakeDestinationAdmin{
				tableMetadataByID: map[string]fakeTableMetadataResponse{
					"otel_spans":      {metadata: &bq.TableMetadata{Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema())}},
					"otel_quarantine": {metadata: &bq.TableMetadata{Schema: testsupport.MustBigQuerySchema(t, schema.QuarantineTableSchema())}},
				},
			}, nil
		}

		cfg := validConfig()
		cfg.Endpoint.URL = addr
		cfg.Credentials.File = keyFile
		cfg.Quarantine.Enabled = true
		cfg.Write.ConnectionPoolSize = 1
		cfg.Write.EnableMultiplexing = false
		cfg.Limits.MaxValueBytes = 32
		cfg.Endpoint.TLS = configtls.ClientConfig{
			Config: configtls.Config{
				CAFile:   pki.caFile,
				CertFile: pki.clientCertF,
				KeyFile:  pki.clientKeyF,
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate() error = %v", err)
		}

		e, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.start(context.Background(), nil); err != nil {
			t.Fatalf("start() error = %v", err)
		}
		defer func() { _ = e.shutdown(context.Background()) }()

		// Send one valid span (primary stream) and one oversized-value span (quarantine stream).
		td := newTestTraces(2)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(1).Attributes().PutStr("too.big", strings.Repeat("x", 128))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := e.pushTraceData(ctx, td); err != nil {
			t.Fatalf("pushTraceData() authenticated mTLS error = %v", err)
		}

		rec.mu.Lock()
		gotCount := rec.appendCount
		gotCNs := append([]string(nil), rec.peerCNs...)
		gotAuths := append([]string(nil), rec.authHeaders...)
		gotStreams := append([]string(nil), rec.streamNames...)
		rec.mu.Unlock()
		if gotCount != 2 {
			t.Fatalf("AppendRows count = %d, want 2 (primary + quarantine)", gotCount)
		}
		for i := range gotCount {
			if gotCNs[i] != pki.clientCN {
				t.Errorf("append[%d] peer CN = %q, want %q", i, gotCNs[i], pki.clientCN)
			}
			if !strings.HasPrefix(gotAuths[i], "Bearer ") {
				t.Errorf("append[%d] authorization = %q, want Bearer JWT", i, gotAuths[i])
			}
		}
		var sawPrimary, sawQuarantine bool
		for _, name := range gotStreams {
			if strings.Contains(name, "/tables/otel_spans/") {
				sawPrimary = true
			}
			if strings.Contains(name, "/tables/otel_quarantine/") {
				sawQuarantine = true
			}
		}
		if !sawPrimary || !sawQuarantine {
			t.Fatalf("streamNames = %v, want both otel_spans and otel_quarantine", gotStreams)
		}
	})

	// 4. endpoint.tls.insecure: true dials a plaintext loopback gRPC server.
	t.Run("tls_insecure_dials_plaintext_loopback_grpc", func(t *testing.T) {
		plainAddr, plainRec := startTLSWriteGRPCServer(t, nil)
		cfg := validConfig()
		cfg.Endpoint.URL = plainAddr
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Endpoint.TLS.Insecure = true
		cfg.Write.ConnectionPoolSize = 1
		cfg.Write.EnableMultiplexing = false
		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate() error = %v", err)
		}

		e, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.start(context.Background(), nil); err != nil {
			t.Fatalf("start() error = %v", err)
		}
		defer func() { _ = e.shutdown(context.Background()) }()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := e.pushTraceData(ctx, newTestTraces(1)); err != nil {
			t.Fatalf("pushTraceData() over plaintext loopback with endpoint.tls.insecure error = %v", err)
		}

		plainRec.mu.Lock()
		gotCount := plainRec.appendCount
		plainRec.mu.Unlock()
		if gotCount != 1 {
			t.Fatalf("plaintext AppendRows count = %d, want 1", gotCount)
		}
	})
}

func TestEndpointTLS_BigQueryRESTMetadataCustomCAAndMTLS(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	pki := newEndpointTLSPKI(t)
	var (
		hits   atomic.Int32
		peerCN atomic.Value
		closed = make(chan struct{})
		once   sync.Once
	)
	adminSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			peerCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`)
	}))
	adminSrv.EnableHTTP2 = true
	adminSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	adminSrv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			once.Do(func() { close(closed) })
		}
	}
	adminSrv.StartTLS()
	t.Cleanup(adminSrv.Close)

	// 1. Without endpoint.tls, DatasetMetadata fails TLS verification.
	plainAdmin, err := newDestinationAdmin(
		context.Background(), "my-project", "otel",
		option.WithoutAuthentication(),
		option.WithEndpoint(adminSrv.URL),
	)
	if err != nil {
		t.Fatalf("newDestinationAdmin(plain) error = %v", err)
	}
	_, plainErr := plainAdmin.DatasetMetadata(context.Background())
	_ = plainAdmin.Close()
	assertTLSFailure(t, "BigQuery REST DatasetMetadata() without endpoint.tls", plainErr)

	// 2. With endpoint.tls CA + mTLS client cert, DatasetMetadata succeeds and Close() cleans up idle conns.
	baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
	cfg := validConfig()
	cfg.Endpoint.AdminURL = adminSrv.URL
	cfg.Endpoint.TLS = configtls.ClientConfig{
		Config: configtls.Config{
			CAFile:   pki.caFile,
			CertFile: pki.clientCertF,
			KeyFile:  pki.clientKeyF,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate() error = %v", err)
	}

	e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
	metaOpts, err := e.metadataClientOptions(context.Background())
	if err != nil {
		t.Fatalf("metadataClientOptions() error = %v", err)
	}
	// Replace ambient auth with WithoutAuthentication for hermetic metadata server call
	// while keeping WithEndpoint, WithUserAgent, and googlehttp.WithTLSConfig intact.
	metaOpts = append(metaOpts, option.WithoutAuthentication())

	admin, err := newDestinationAdmin(context.Background(), cfg.Project, cfg.Dataset, metaOpts...)
	if err != nil {
		t.Fatalf("newDestinationAdmin(with endpoint.tls) error = %v", err)
	}
	md, err := admin.DatasetMetadata(context.Background())
	if err != nil {
		_ = admin.Close()
		t.Fatalf("DatasetMetadata() with endpoint.tls error = %v", err)
	}
	if md == nil || md.Location != "US" {
		_ = admin.Close()
		t.Fatalf("DatasetMetadata() = %+v, want Location US", md)
	}
	if err := admin.Close(); err != nil {
		t.Fatalf("admin.Close() error = %v", err)
	}
	if gotCN, _ := peerCN.Load().(string); gotCN != pki.clientCN {
		t.Fatalf("BigQuery REST server observed client CN = %q, want %q", gotCN, pki.clientCN)
	}
	if hits.Load() != 1 {
		t.Fatalf("BigQuery REST server hits = %d, want 1", hits.Load())
	}
	waitForPoolClose(t, closed)
	goleak.VerifyNone(t, baseline...)
}

func TestEndpointTLS_HTTPSGCSOffloadCustomCAAndMTLS(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	pki := newEndpointTLSPKI(t)
	var (
		hits   atomic.Int32
		peerCN atomic.Value
		closed = make(chan struct{})
		once   sync.Once
	)
	gcsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/upload/storage/v1/b/tls-offload-bucket/o" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			peerCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"generation":"77","updated":"2026-12-18T00:00:00Z"}`)
	}))
	gcsSrv.EnableHTTP2 = true
	gcsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	gcsSrv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			once.Do(func() { close(closed) })
		}
	}
	gcsSrv.StartTLS()
	t.Cleanup(gcsSrv.Close)

	origWriter := newManagedWriterClient
	t.Cleanup(func() { newManagedWriterClient = origWriter })
	newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
		return &managedwriter.Client{}, nil
	}

	// 1. Without endpoint.tls, HTTPS GCS offload upload fails against self-signed mTLS server.
	t.Run("fails_without_endpoint_tls", func(t *testing.T) {
		cfg := validConfig()
		cfg.Endpoint.URL = "127.0.0.1:19050"
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Endpoint.StorageURL = gcsSrv.URL
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "tls-offload-bucket"
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxObjectBytes = 1024 * 1024

		e, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.start(context.Background(), nil); err != nil {
			t.Fatalf("start() error = %v", err)
		}
		e.client = nil
		defer func() { _ = e.shutdown(context.Background()) }()

		e.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("x", 256))
		assertTLSFailure(t, "HTTPS GCS offload pushTraceData() without endpoint.tls", e.pushTraceData(context.Background(), td))
	})

	// 2. With endpoint.tls CA + mTLS cert/key, HTTPS GCS offload succeeds and shutdown closes idle conns.
	t.Run("succeeds_with_mtls_and_cleans_up", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		cfg := validConfig()
		cfg.Endpoint.URL = "127.0.0.1:19050"
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Endpoint.StorageURL = gcsSrv.URL
		cfg.Endpoint.TLS = configtls.ClientConfig{
			Config: configtls.Config{
				CAPem:   configopaque.String(pki.caPEM),
				CertPem: configopaque.String(pki.clientCertPEM),
				KeyPem:  configopaque.String(pki.clientKeyPEM),
			},
		}
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "tls-offload-bucket"
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxObjectBytes = 1024 * 1024
		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate() error = %v", err)
		}

		e, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.start(context.Background(), nil); err != nil {
			t.Fatalf("start() error = %v", err)
		}
		e.client = nil
		e.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}

		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("z", 256))
		if err := e.pushTraceData(context.Background(), td); err != nil {
			_ = e.shutdown(context.Background())
			t.Fatalf("pushTraceData() with mTLS offload error = %v", err)
		}
		if err := e.shutdown(context.Background()); err != nil {
			t.Fatalf("shutdown() error = %v", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("GCS mTLS server hits = %d, want 1", hits.Load())
		}
		if gotCN, _ := peerCN.Load().(string); gotCN != pki.clientCN {
			t.Fatalf("GCS mTLS server observed client CN = %q, want %q", gotCN, pki.clientCN)
		}
		waitForPoolClose(t, closed)
		goleak.VerifyNone(t, baseline...)
	})
}

func TestEndpointTLS_StartFailsFastOnInvalidCAFileEvenWithoutAuth(t *testing.T) {
	cfg := validConfig()
	cfg.Endpoint.URL = "127.0.0.1:19050"
	cfg.Endpoint.WithoutAuthentication = true
	cfg.Endpoint.TLS.CAFile = filepath.Join(t.TempDir(), "does-not-exist.pem")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate() error = %v", err)
	}

	e, err := newTracesExporter(
		component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
		cfg,
	)
	if err != nil {
		t.Fatal(err)
	}
	err = e.start(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "endpoint.tls") {
		t.Fatalf("start() error = %v, want endpoint.tls load failure", err)
	}
}

func TestEndpointTLS_RuntimeGuardWithoutValidate(t *testing.T) {
	t.Run("rejects_insecure_and_non_loopback_bypassing_validate", func(t *testing.T) {
		cases := []struct {
			name    string
			mutate  func(*Config)
			wantErr string
		}{
			{
				name: "endpoint_insecure_plus_explicit_tls",
				mutate: func(c *Config) {
					c.Endpoint.URL = "127.0.0.1:9050"
					c.Endpoint.Insecure = true
					c.Endpoint.TLS.CAFile = "/etc/ssl/ca.pem"
				},
				wantErr: "insecure transport cannot be combined with explicit endpoint.tls settings",
			},
			{
				name: "tls_insecure_plus_explicit_tls",
				mutate: func(c *Config) {
					c.Endpoint.URL = "127.0.0.1:9050"
					c.Endpoint.TLS.Insecure = true
					c.Endpoint.TLS.CAFile = "/etc/ssl/ca.pem"
				},
				wantErr: "insecure transport cannot be combined with explicit endpoint.tls settings",
			},
			{
				name: "tls_insecure_non_loopback_url",
				mutate: func(c *Config) {
					c.Endpoint.URL = "bigquerystorage.example.com:443"
					c.Endpoint.TLS.Insecure = true
				},
				wantErr: "endpoint.tls.insecure is only allowed for a loopback endpoint",
			},
			{
				name: "tls_insecure_empty_url",
				mutate: func(c *Config) {
					c.Endpoint.TLS.Insecure = true
				},
				wantErr: "endpoint.tls.insecure is only allowed for a loopback endpoint",
			},
			{
				name: "insecure_skip_verify_non_loopback_url",
				mutate: func(c *Config) {
					c.Endpoint.URL = "bigquerystorage.example.com:443"
					c.Endpoint.TLS.InsecureSkipVerify = true
				},
				wantErr: "endpoint.tls.insecure_skip_verify is only allowed for a loopback endpoint",
			},
			{
				name: "insecure_skip_verify_empty_url",
				mutate: func(c *Config) {
					c.Endpoint.TLS.InsecureSkipVerify = true
				},
				wantErr: "endpoint.tls.insecure_skip_verify is only allowed for a loopback endpoint",
			},
			{
				name: "insecure_skip_verify_with_ca_file",
				mutate: func(c *Config) {
					c.Endpoint.URL = "127.0.0.1:9050"
					c.Endpoint.TLS.InsecureSkipVerify = true
					c.Endpoint.TLS.CAFile = "/etc/ssl/ca.pem"
				},
				wantErr: "endpoint.tls.insecure_skip_verify cannot be combined with endpoint.tls.ca_file or endpoint.tls.ca_pem",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := validConfig()
				tc.mutate(cfg)
				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				_, err := e.endpointTLSConfig(context.Background())
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("endpointTLSConfig() error = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("warns_on_start_when_insecure_skip_verify_enabled_on_loopback", func(t *testing.T) {
		origWriter := newManagedWriterClient
		t.Cleanup(func() { newManagedWriterClient = origWriter })
		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return &managedwriter.Client{}, nil
		}

		core, logs := observer.New(zap.WarnLevel)
		cfg := validConfig()
		cfg.Endpoint.URL = "127.0.0.1:19050"
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Endpoint.TLS.InsecureSkipVerify = true
		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate() error = %v", err)
		}

		e, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.New(core), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.start(context.Background(), nil); err != nil {
			t.Fatalf("start() error = %v", err)
		}
		e.client = nil
		defer func() { _ = e.shutdown(context.Background()) }()

		var foundWarn bool
		for _, entry := range logs.All() {
			if entry.Level == zap.WarnLevel && strings.Contains(entry.Message, "endpoint.tls.insecure_skip_verify") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("expected WARN log mentioning endpoint.tls.insecure_skip_verify; got %+v", logs.All())
		}
	})
}

// TestEndpointTLS_AmbientClientCertPreserved verifies that CA-only endpoint.tls
// preserves ambient GOOGLE_API_USE_CLIENT_CERTIFICATE / GOOGLE_API_CERTIFICATE_CONFIG
// client certificates across BOTH BigQuery REST metadata and Storage Write gRPC.
// Runs in a subprocess because the auth library caches the default certificate
// provider in a process singleton.
func TestEndpointTLS_AmbientClientCertPreserved(t *testing.T) {
	if os.Getenv("BQ_TEST_ENDPOINT_TLS_AMBIENT_CERT") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestEndpointTLS_AmbientClientCertPreserved$", "-test.v")
		cmd.Env = append(os.Environ(), "BQ_TEST_ENDPOINT_TLS_AMBIENT_CERT=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ambient cert subprocess failed: %v\n%s", err, output)
		}
		return
	}

	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")

	pki := newEndpointTLSPKI(t)
	certCfgPath := filepath.Join(t.TempDir(), "certificate_config.json")
	certCfgJSON := fmt.Sprintf(
		`{"cert_configs":{"workload":{"cert_path":%q,"key_path":%q}}}`,
		pki.clientCertF, pki.clientKeyF,
	)
	if err := os.WriteFile(certCfgPath, []byte(certCfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
	t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", certCfgPath)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeAmbientServiceAccountKey(t, rsaKey, "")

	// 1. BigQuery REST metadata server requiring mTLS client cert.
	var (
		restHits   atomic.Int32
		restPeerCN atomic.Value
	)
	adminSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		restHits.Add(1)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			restPeerCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`)
	}))
	adminSrv.EnableHTTP2 = true
	adminSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	adminSrv.StartTLS()
	t.Cleanup(adminSrv.Close)

	// 2. Storage Write gRPC server requiring mTLS client cert.
	grpcAddr, grpcRec := startTLSWriteGRPCServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	})

	// Configure CA-only endpoint.tls (NO cert_file/key_file).
	cfg := validConfig()
	cfg.Credentials.File = keyFile
	cfg.Endpoint.URL = grpcAddr
	cfg.Endpoint.AdminURL = adminSrv.URL
	cfg.Write.ConnectionPoolSize = 1
	cfg.Write.EnableMultiplexing = false
	cfg.Endpoint.TLS = configtls.ClientConfig{
		Config: configtls.Config{
			CAFile: pki.caFile,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate() error = %v", err)
	}

	e, err := newTracesExporter(
		component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
		cfg,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Verify BigQuery REST metadata preserves ambient client cert with CA-only endpoint.tls.
	// Use a running-exporter lifetime context so authenticationOptions enables
	// UseSelfSignedJWT on the service account key (matching start()).
	restCtx, restCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer restCancel()
	e.lifetimeCtx, e.lifetimeCancel = restCtx, restCancel
	metaOpts, err := e.metadataClientOptions(restCtx)
	if err != nil {
		t.Fatalf("metadataClientOptions() error = %v", err)
	}
	admin, err := newDestinationAdmin(restCtx, cfg.Project, cfg.Dataset, metaOpts...)
	if err != nil {
		t.Fatalf("newDestinationAdmin() error = %v", err)
	}
	if _, err := admin.DatasetMetadata(restCtx); err != nil {
		_ = admin.Close()
		t.Fatalf("DatasetMetadata() with CA-only endpoint.tls + ambient cert error = %v", err)
	}
	if err := admin.Close(); err != nil {
		t.Fatalf("admin.Close() error = %v", err)
	}
	_ = e.shutdownStatus(context.Background(), false)
	if restHits.Load() != 1 {
		t.Fatalf("BigQuery REST hits = %d, want 1", restHits.Load())
	}
	if gotCN, _ := restPeerCN.Load().(string); gotCN != pki.clientCN {
		t.Fatalf("BigQuery REST observed peer CN = %q, want %q", gotCN, pki.clientCN)
	}

	// Verify Storage Write gRPC preserves ambient client cert with CA-only endpoint.tls.
	origAdmin := newDestinationAdmin
	t.Cleanup(func() { newDestinationAdmin = origAdmin })
	newDestinationAdmin = func(context.Context, string, string, ...option.ClientOption) (destinationAdmin, error) {
		return &fakeDestinationAdmin{
			tableMetadata: &bq.TableMetadata{Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema())},
		}, nil
	}
	if err := e.start(context.Background(), nil); err != nil {
		t.Fatalf("start() with CA-only endpoint.tls + ambient cert error = %v", err)
	}
	defer func() { _ = e.shutdown(context.Background()) }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.pushTraceData(ctx, newTestTraces(1)); err != nil {
		t.Fatalf("pushTraceData() with CA-only endpoint.tls + ambient cert error = %v", err)
	}
	grpcRec.mu.Lock()
	gotCount := grpcRec.appendCount
	gotCNs := append([]string(nil), grpcRec.peerCNs...)
	grpcRec.mu.Unlock()
	if gotCount != 1 {
		t.Fatalf("gRPC AppendRows count = %d, want 1", gotCount)
	}
	if len(gotCNs) != 1 || gotCNs[0] != pki.clientCN {
		t.Fatalf("gRPC observed peer CNs = %v, want [%q]", gotCNs, pki.clientCN)
	}
}
