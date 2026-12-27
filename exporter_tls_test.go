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
	"encoding/json"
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
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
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
	"google.golang.org/grpc/resolver"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const tlsTestWaitTimeout = 5 * time.Second

func tlsTestShutdownChecked(t *testing.T, exp interface{ shutdown(context.Context) error }, requireNoErr bool) {
	t.Helper()
	err := authTestShutdownWithTimeout(exp.shutdown)
	if requireNoErr {
		if err != nil {
			t.Fatalf("exporter shutdown failed: %v", err)
		}
	} else if errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("exporter shutdown timed out after %v: %v", exporterTestWaitTimeout, err)
	}
}

func tlsTestShutdownStatusChecked(t *testing.T, exp interface {
	shutdownStatus(context.Context, bool) error
}, report bool) {
	t.Helper()
	err := authTestShutdownWithTimeout(func(ctx context.Context) error {
		return exp.shutdownStatus(ctx, report)
	})
	if errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("exporter shutdownStatus timed out after %v: %v", exporterTestWaitTimeout, err)
	}
}

func tlsTestWaitUntil(maxWait, interval time.Duration, cond func() bool) bool {
	if cond() {
		return true
	}
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if cond() {
				return true
			}
		case <-timer.C:
			return cond()
		}
	}
}

func tlsTestStopGRPCServer(t *testing.T, gs *grpc.Server) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		gs.GracefulStop()
	}()
	timer := time.NewTimer(tlsTestWaitTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		stopDone := make(chan struct{})
		go func() {
			defer close(stopDone)
			gs.Stop()
		}()
		forceTimer := time.NewTimer(tlsTestWaitTimeout)
		defer forceTimer.Stop()
		select {
		case <-done:
			select {
			case <-stopDone:
			case <-forceTimer.C:
				t.Errorf("gRPC server GracefulStop timed out after %v and Stop goroutine remained wedged for %v", tlsTestWaitTimeout, tlsTestWaitTimeout)
				return
			}
			t.Errorf("gRPC server GracefulStop timed out after %v; forced Stop succeeded", tlsTestWaitTimeout)
		case <-forceTimer.C:
			t.Errorf("gRPC server GracefulStop timed out after %v and remained wedged for %v after forced Stop", tlsTestWaitTimeout, tlsTestWaitTimeout)
		}
	}
}

// hermeticGRPCResolverRecorder intercepts gRPC's dns:/// and passthrough:///
// resolvers for client-construction tests targeting non-loopback hostnames so
// DialPool never spawns background net.(*Resolver).lookupIPAddr /
// net.dnsPacketRoundTrip goroutines that can outlive ClientConn.Close and
// flake goleak in CI.
type hermeticGRPCResolverRecorder struct {
	mu        sync.Mutex
	endpoints []string
}

func (r *hermeticGRPCResolverRecorder) builder(scheme string) resolver.Builder {
	return captureNoDNSResolverBuilder{scheme: scheme, recorder: r}
}

func (r *hermeticGRPCResolverRecorder) Endpoints() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.endpoints)
}

type captureNoDNSResolverBuilder struct {
	scheme   string
	recorder *hermeticGRPCResolverRecorder
}

func (b captureNoDNSResolverBuilder) Build(target resolver.Target, _ resolver.ClientConn, _ resolver.BuildOptions) (resolver.Resolver, error) {
	b.recorder.mu.Lock()
	b.recorder.endpoints = append(b.recorder.endpoints, target.Endpoint())
	b.recorder.mu.Unlock()
	return noOpGRPCResolver{}, nil
}

func (b captureNoDNSResolverBuilder) Scheme() string { return b.scheme }

type noOpGRPCResolver struct{}

func (noOpGRPCResolver) ResolveNow(resolver.ResolveNowOptions) {}
func (noOpGRPCResolver) Close()                                {}

// appendHermeticNoDNSDialOpts appends per-ClientConn gRPC dial options that
// prevent background UDP DNS lookups and outbound network dials while keeping
// the caller's writerClientOptions (endpoint, TLS, credentials, cert source)
// intact.
func appendHermeticNoDNSDialOpts(opts []option.ClientOption) ([]option.ClientOption, *hermeticGRPCResolverRecorder) {
	rec := &hermeticGRPCResolverRecorder{}
	hermetic := append(slices.Clone(opts),
		option.WithGRPCDialOption(grpc.WithResolvers(rec.builder("dns"), rec.builder("passthrough"))),
		option.WithGRPCDialOption(grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return nil, errors.New("unexpected network dial in client-construction test")
		})),
	)
	return hermetic, rec
}

type endpointTLSPKI struct {
	caCert        *x509.Certificate
	caKey         *ecdsa.PrivateKey
	caPool        *x509.CertPool
	caPEM         []byte
	serverCert    tls.Certificate
	sniServerCert tls.Certificate
	sniHost       string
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

	makeLeaf := func(serial int64, cn string, usage x509.ExtKeyUsage, ips []net.IP, dnsNames []string) (tls.Certificate, []byte, []byte) {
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
			IPAddresses:  ips,
			DNSNames:     dnsNames,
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

	const (
		clientCN = "bq-otel-mtls-client"
		sniHost  = "custom-sni.internal"
	)
	loopbackIPs := []net.IP{net.ParseIP("127.0.0.1")}
	serverCert, _, _ := makeLeaf(2, "localhost", x509.ExtKeyUsageServerAuth, loopbackIPs, []string{"localhost"})
	clientCert, clientCertPEM, clientKeyPEM := makeLeaf(3, clientCN, x509.ExtKeyUsageClientAuth, loopbackIPs, []string{"localhost"})
	sniServerCert, _, _ := makeLeaf(4, sniHost, x509.ExtKeyUsageServerAuth, nil, []string{sniHost})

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
		caCert:        caCert,
		caKey:         caKey,
		caPool:        caPool,
		caPEM:         caPEM,
		serverCert:    serverCert,
		sniServerCert: sniServerCert,
		sniHost:       sniHost,
		clientCert:    clientCert,
		clientCertPEM: clientCertPEM,
		clientKeyPEM:  clientKeyPEM,
		caFile:        caFile,
		clientCertF:   clientCertF,
		clientKeyF:    clientKeyF,
		clientCN:      clientCN,
	}
}

func (p endpointTLSPKI) issueClientCertPEM(t *testing.T, serial int64, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    p.caCert.NotBefore,
		NotAfter:     p.caCert.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, p.caCert, &leafKey.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

type tlsRecordingWriteServer struct {
	storagepb.UnimplementedBigQueryWriteServer
	handshakeErrs   atomic.Int64
	remoteAlertErrs atomic.Int64
	mu              sync.Mutex
	appendCount     int
	peerCNs         []string
	authHeaders     []string
	userAgents      []string
	streamNames     []string
	tlsVersions     []uint16
}

func (s *tlsRecordingWriteServer) GetWriteStream(_ context.Context, req *storagepb.GetWriteStreamRequest) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{
		Name: req.GetName(),
		Type: storagepb.WriteStream_COMMITTED,
	}, nil
}

func (s *tlsRecordingWriteServer) AppendRows(stream storagepb.BigQueryWrite_AppendRowsServer) error {
	var (
		peerCN     string
		tlsVersion uint16
	)
	if p, ok := peer.FromContext(stream.Context()); ok {
		if info, ok := p.AuthInfo.(grpccreds.TLSInfo); ok {
			tlsVersion = info.State.Version
			if len(info.State.PeerCertificates) > 0 {
				peerCN = info.State.PeerCertificates[0].Subject.CommonName
			}
		}
	}
	var authHeader, userAgent string
	if md, ok := metadata.FromIncomingContext(stream.Context()); ok {
		if vals := md.Get("authorization"); len(vals) > 0 {
			authHeader = vals[0]
		}
		if vals := md.Get("user-agent"); len(vals) > 0 {
			userAgent = vals[0]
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
		if userAgent != "" {
			s.userAgents = append(s.userAgents, userAgent)
		}
		s.tlsVersions = append(s.tlsVersions, tlsVersion)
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
		certVerifyErr *tls.CertificateVerificationError
		unknownAuth   x509.UnknownAuthorityError
		certInvalid   x509.CertificateInvalidError
		hostErr       x509.HostnameError
		alertErr      tls.AlertError
	)
	if errors.As(err, &certVerifyErr) || errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) || errors.As(err, &alertErr) || errorTreeMatchesTLS(err) {
		return
	}
	t.Fatalf("%s error = %v, want TLS/x509 verification failure", contextLabel, err)
}

func errorTreeMatchesTLS(err error) bool {
	if err == nil {
		return false
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, child := range multi.Unwrap() {
			if errorTreeMatchesTLS(child) {
				return true
			}
		}
		return false
	}
	if child := errors.Unwrap(err); child != nil {
		if errorTreeMatchesTLS(child) {
			return true
		}
	}
	lower := strings.ToLower(err.Error())
	for _, marker := range []string{
		"x509:",
		"remote error: tls:",
		"tls: failed to verify certificate",
		"tls: server selected unsupported protocol version",
		"tls: protocol version",
		"tls: client didn't provide a certificate",
		"tls: bad certificate",
		"tls: handshake",
		"tls: unrecognized name",
		"tls: first record does not look like a tls handshake",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

type countingServerCreds struct {
	grpccreds.TransportCredentials
	handshakeErrs   *atomic.Int64
	remoteAlertErrs *atomic.Int64
}

func isRemoteTLSAlertErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "remote error: tls:")
}

func (c *countingServerCreds) ServerHandshake(rawConn net.Conn) (net.Conn, grpccreds.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ServerHandshake(rawConn)
	if err != nil {
		c.handshakeErrs.Add(1)
		if c.remoteAlertErrs != nil && isRemoteTLSAlertErr(err) {
			c.remoteAlertErrs.Add(1)
		}
	}
	return conn, info, err
}

func (c *countingServerCreds) Clone() grpccreds.TransportCredentials {
	return &countingServerCreds{
		TransportCredentials: c.TransportCredentials.Clone(),
		handshakeErrs:        c.handshakeErrs,
		remoteAlertErrs:      c.remoteAlertErrs,
	}
}

func waitForHandshakeErr(rec *tlsRecordingWriteServer, maxWait time.Duration) bool {
	return tlsTestWaitUntil(maxWait, 5*time.Millisecond, func() bool {
		return rec.handshakeErrs.Load() > 0
	})
}

func waitForRemoteTLSAlert(rec *tlsRecordingWriteServer, maxWait time.Duration) bool {
	return tlsTestWaitUntil(maxWait, 5*time.Millisecond, func() bool {
		return rec.remoteAlertErrs.Load() > 0
	})
}

func startTLSWriteGRPCServer(t *testing.T, tlsCfg *tls.Config) (string, *tlsRecordingWriteServer) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rec := &tlsRecordingWriteServer{}
	// Keep ConnectionTimeout strictly greater than tlsTestWaitTimeout so an
	// unfinished TLS handshake at teardown is surfaced by tlsTestStopGRPCServer
	// instead of silently expiring at the exact GracefulStop deadline.
	srvOpts := []grpc.ServerOption{grpc.ConnectionTimeout(2 * tlsTestWaitTimeout)}
	if tlsCfg != nil {
		srvOpts = append(srvOpts, grpc.Creds(&countingServerCreds{
			TransportCredentials: grpccreds.NewTLS(tlsCfg),
			handshakeErrs:        &rec.handshakeErrs,
			remoteAlertErrs:      &rec.remoteAlertErrs,
		}))
	}
	gs := grpc.NewServer(srvOpts...)
	storagepb.RegisterBigQueryWriteServer(gs, rec)
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = gs.Serve(lis)
	}()
	t.Cleanup(func() {
		tlsTestStopGRPCServer(t, gs)
		_ = lis.Close()
		timer := time.NewTimer(tlsTestWaitTimeout)
		defer timer.Stop()
		select {
		case <-serveDone:
		case <-timer.C:
			t.Errorf("gRPC server Serve goroutine did not exit within %v after stop", tlsTestWaitTimeout)
		}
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
		rec.handshakeErrs.Store(0)
		rec.remoteAlertErrs.Store(0)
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

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		pushErr := e.pushTraceData(ctx, newTestTraces(1))
		cancel()
		tlsTestShutdownChecked(t, e, false)

		if pushErr == nil {
			t.Fatal("gRPC pushTraceData() without endpoint.tls unexpectedly succeeded")
		}
		// On macOS/Windows, managedwriter retries the OS trust verifier rejection
		// until ctx expires with context.DeadlineExceeded. Accept DeadlineExceeded
		// only when the server observed a client TLS alert ("remote error: tls:"),
		// so missing-client-cert (InsecureSkipVerify), plaintext gRPC, or unrelated
		// timeouts cannot satisfy this check.
		if !errors.Is(pushErr, context.DeadlineExceeded) || !waitForRemoteTLSAlert(rec, 250*time.Millisecond) {
			assertTLSFailure(t, "gRPC pushTraceData() without endpoint.tls", pushErr)
		}
		rec.mu.Lock()
		gotCount := rec.appendCount
		rec.mu.Unlock()
		if gotCount != 0 {
			t.Fatalf("gRPC negative AppendRows count = %d, want 0", gotCount)
		}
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
			defer func() { tlsTestShutdownChecked(t, e, false) }()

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
		cfg.Endpoint.AdminURL = "https://127.0.0.1:19051"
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
		defer func() { tlsTestShutdownChecked(t, e, false) }()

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
		defer func() { tlsTestShutdownChecked(t, e, false) }()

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

	// 5. server_name_override validates a server cert whose SAN only matches the override name
	// across both BigQuery REST metadata (deterministic x509 hostname error) and Storage Write gRPC.
	t.Run("server_name_override_matches_custom_san", func(t *testing.T) {
		sniAddr, sniRec := startTLSWriteGRPCServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.sniServerCert},
			MinVersion:   tls.VersionTLS12,
		})
		sniRESTSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`)
		}))
		sniRESTSrv.EnableHTTP2 = true
		sniRESTSrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pki.sniServerCert},
			MinVersion:   tls.VersionTLS12,
		}
		sniRESTSrv.StartTLS()
		t.Cleanup(sniRESTSrv.Close)

		// Without server_name_override, dialing 127.0.0.1 fails hostname verification on REST and gRPC.
		badCfg := validConfig()
		badCfg.Endpoint.URL = sniAddr
		badCfg.Endpoint.AdminURL = sniRESTSrv.URL
		badCfg.Endpoint.WithoutAuthentication = true
		badCfg.Write.ConnectionPoolSize = 1
		badCfg.Write.EnableMultiplexing = false
		badCfg.Endpoint.TLS = configtls.ClientConfig{
			Config: configtls.Config{CAFile: pki.caFile},
		}
		if err := badCfg.Validate(); err != nil {
			t.Fatalf("badCfg.Validate() error = %v", err)
		}
		badMetaExp := newTestSignalExporter(badCfg, badCfg.Traces.Table, schema.SpansTableSchema())
		badMetaOpts, err := badMetaExp.metadataClientOptions(context.Background())
		if err != nil {
			t.Fatalf("metadataClientOptions(no SNI) error = %v", err)
		}
		badAdmin, err := newDestinationAdmin(context.Background(), badCfg.Project, badCfg.Dataset, badMetaOpts...)
		if err != nil {
			t.Fatalf("newDestinationAdmin(no SNI) error = %v", err)
		}
		_, badRESTErr := badAdmin.DatasetMetadata(context.Background())
		_ = badAdmin.Close()
		assertTLSFailure(t, "DatasetMetadata() without server_name_override", badRESTErr)

		badExp, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			badCfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := badExp.start(context.Background(), nil); err != nil {
			t.Fatalf("start(no SNI) error = %v", err)
		}
		badCtx, badCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		badErr := badExp.pushTraceData(badCtx, newTestTraces(1))
		badCancel()
		tlsTestShutdownChecked(t, badExp, false)
		if badErr == nil {
			t.Fatal("pushTraceData() without server_name_override unexpectedly succeeded")
		}
		if !errors.Is(badErr, context.DeadlineExceeded) || !waitForRemoteTLSAlert(sniRec, 250*time.Millisecond) {
			assertTLSFailure(t, "pushTraceData() without server_name_override", badErr)
		}
		sniRec.mu.Lock()
		badCount := sniRec.appendCount
		sniRec.mu.Unlock()
		if badCount != 0 {
			t.Fatalf("SNI negative AppendRows count = %d, want 0", badCount)
		}

		// With server_name_override matching the cert SAN, both REST metadata and gRPC AppendRows succeed.
		okCfg := validConfig()
		okCfg.Endpoint.URL = sniAddr
		okCfg.Endpoint.AdminURL = sniRESTSrv.URL
		okCfg.Endpoint.WithoutAuthentication = true
		okCfg.Write.ConnectionPoolSize = 1
		okCfg.Write.EnableMultiplexing = false
		okCfg.Endpoint.TLS = configtls.ClientConfig{
			Config:     configtls.Config{CAFile: pki.caFile},
			ServerName: pki.sniHost,
		}
		if err := okCfg.Validate(); err != nil {
			t.Fatalf("okCfg.Validate() error = %v", err)
		}
		okMetaExp := newTestSignalExporter(okCfg, okCfg.Traces.Table, schema.SpansTableSchema())
		okMetaOpts, err := okMetaExp.metadataClientOptions(context.Background())
		if err != nil {
			t.Fatalf("metadataClientOptions(with SNI) error = %v", err)
		}
		okAdmin, err := newDestinationAdmin(context.Background(), okCfg.Project, okCfg.Dataset, okMetaOpts...)
		if err != nil {
			t.Fatalf("newDestinationAdmin(with SNI) error = %v", err)
		}
		md, err := okAdmin.DatasetMetadata(context.Background())
		_ = okAdmin.Close()
		if err != nil || md == nil || md.Location != "US" {
			t.Fatalf("DatasetMetadata(with server_name_override) = (%+v, %v), want Location US", md, err)
		}

		okExp, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			okCfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := okExp.start(context.Background(), nil); err != nil {
			t.Fatalf("start(with SNI) error = %v", err)
		}
		defer func() { tlsTestShutdownChecked(t, okExp, false) }()
		okCtx, okCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer okCancel()
		if err := okExp.pushTraceData(okCtx, newTestTraces(1)); err != nil {
			t.Fatalf("pushTraceData() with server_name_override error = %v", err)
		}
		sniRec.mu.Lock()
		gotCount := sniRec.appendCount
		sniRec.mu.Unlock()
		if gotCount != 1 {
			t.Fatalf("SNI AppendRows count = %d, want 1", gotCount)
		}
	})

	// 6. min_version: "1.3" rejects a TLS 1.2-only server (REST + gRPC) and negotiates TLS 1.3 with a capable server.
	t.Run("min_version_1_3_enforced", func(t *testing.T) {
		tls12OnlyAddr, tls12Rec := startTLSWriteGRPCServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		})
		tls12RESTSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`)
		}))
		tls12RESTSrv.EnableHTTP2 = true
		tls12RESTSrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		}
		tls12RESTSrv.StartTLS()
		t.Cleanup(tls12RESTSrv.Close)

		tls13Addr, tls13Rec := startTLSWriteGRPCServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS13,
		})

		badCfg := validConfig()
		badCfg.Endpoint.URL = tls12OnlyAddr
		badCfg.Endpoint.AdminURL = tls12RESTSrv.URL
		badCfg.Endpoint.WithoutAuthentication = true
		badCfg.Write.ConnectionPoolSize = 1
		badCfg.Write.EnableMultiplexing = false
		badCfg.Endpoint.TLS = configtls.ClientConfig{
			Config: configtls.Config{
				CAFile:     pki.caFile,
				MinVersion: "1.3",
			},
		}
		if err := badCfg.Validate(); err != nil {
			t.Fatalf("badCfg.Validate() error = %v", err)
		}
		badMetaExp := newTestSignalExporter(badCfg, badCfg.Traces.Table, schema.SpansTableSchema())
		badMetaOpts, err := badMetaExp.metadataClientOptions(context.Background())
		if err != nil {
			t.Fatalf("metadataClientOptions(TLS 1.2 server) error = %v", err)
		}
		badAdmin, err := newDestinationAdmin(context.Background(), badCfg.Project, badCfg.Dataset, badMetaOpts...)
		if err != nil {
			t.Fatalf("newDestinationAdmin(TLS 1.2 server) error = %v", err)
		}
		_, badRESTErr := badAdmin.DatasetMetadata(context.Background())
		_ = badAdmin.Close()
		assertTLSFailure(t, "DatasetMetadata() against TLS 1.2-only server with min_version 1.3", badRESTErr)

		badExp, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			badCfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := badExp.start(context.Background(), nil); err != nil {
			t.Fatalf("start(TLS 1.2 server) error = %v", err)
		}
		badCtx, badCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		badErr := badExp.pushTraceData(badCtx, newTestTraces(1))
		badCancel()
		tlsTestShutdownChecked(t, badExp, false)
		if badErr == nil {
			t.Fatal("pushTraceData() against TLS 1.2-only server with min_version 1.3 unexpectedly succeeded")
		}
		if !errors.Is(badErr, context.DeadlineExceeded) || !waitForHandshakeErr(tls12Rec, 250*time.Millisecond) {
			assertTLSFailure(t, "pushTraceData() against TLS 1.2-only server with min_version 1.3", badErr)
		}
		tls12Rec.mu.Lock()
		tls12Count := tls12Rec.appendCount
		tls12Rec.mu.Unlock()
		if tls12Count != 0 {
			t.Fatalf("TLS 1.2-only AppendRows count = %d, want 0", tls12Count)
		}

		okCfg := validConfig()
		okCfg.Endpoint.URL = tls13Addr
		okCfg.Endpoint.WithoutAuthentication = true
		okCfg.Write.ConnectionPoolSize = 1
		okCfg.Write.EnableMultiplexing = false
		okCfg.Endpoint.TLS = configtls.ClientConfig{
			Config: configtls.Config{
				CAFile:     pki.caFile,
				MinVersion: "1.3",
			},
		}
		if err := okCfg.Validate(); err != nil {
			t.Fatalf("okCfg.Validate() error = %v", err)
		}
		okExp, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			okCfg,
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := okExp.start(context.Background(), nil); err != nil {
			t.Fatalf("start(TLS 1.3 server) error = %v", err)
		}
		defer func() { tlsTestShutdownChecked(t, okExp, false) }()
		okCtx, okCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer okCancel()
		if err := okExp.pushTraceData(okCtx, newTestTraces(1)); err != nil {
			t.Fatalf("pushTraceData() with min_version 1.3 error = %v", err)
		}
		tls13Rec.mu.Lock()
		gotCount := tls13Rec.appendCount
		gotVersions := append([]uint16(nil), tls13Rec.tlsVersions...)
		tls13Rec.mu.Unlock()
		if gotCount != 1 {
			t.Fatalf("TLS 1.3 AppendRows count = %d, want 1", gotCount)
		}
		if len(gotVersions) != 1 || gotVersions[0] != tls.VersionTLS13 {
			t.Fatalf("negotiated TLS versions = %v, want [%#x]", gotVersions, tls.VersionTLS13)
		}
	})

	// 7. loopback insecure_skip_verify: true succeeds against an untrusted self-signed server and logs WARN.
	t.Run("loopback_insecure_skip_verify_succeeds", func(t *testing.T) {
		selfSignedAddr, selfSignedRec := startTLSWriteGRPCServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			MinVersion:   tls.VersionTLS12,
		})
		core, logs := observer.New(zap.WarnLevel)
		cfg := validConfig()
		cfg.Endpoint.URL = selfSignedAddr
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Write.ConnectionPoolSize = 1
		cfg.Write.EnableMultiplexing = false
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
		defer func() { tlsTestShutdownChecked(t, e, false) }()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := e.pushTraceData(ctx, newTestTraces(1)); err != nil {
			t.Fatalf("pushTraceData() with loopback insecure_skip_verify error = %v", err)
		}
		selfSignedRec.mu.Lock()
		gotCount := selfSignedRec.appendCount
		selfSignedRec.mu.Unlock()
		if gotCount != 1 {
			t.Fatalf("insecure_skip_verify AppendRows count = %d, want 1", gotCount)
		}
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

// trackActiveConnClose signals the returned channel only when a connection that
// completed TLS and reached http.StateActive later transitions to
// http.StateClosed. Failed TLS handshakes transition StateNew -> StateClosed
// without ever reaching StateActive, so they cannot vacuously satisfy
// waitForPoolClose.
func trackActiveConnClose(srv *httptest.Server) <-chan struct{} {
	var (
		mu     sync.Mutex
		active = make(map[net.Conn]struct{})
		closed = make(chan struct{})
		once   sync.Once
	)
	srv.Config.ConnState = func(c net.Conn, state http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		switch state {
		case http.StateActive:
			active[c] = struct{}{}
		case http.StateClosed:
			if _, ok := active[c]; ok {
				delete(active, c)
				once.Do(func() { close(closed) })
			}
		}
	}
	return closed
}

func TestEndpointTLS_BigQueryRESTMetadataCustomCAAndMTLS(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	pki := newEndpointTLSPKI(t)
	var (
		hits   atomic.Int32
		peerCN atomic.Value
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
	closed := trackActiveConnClose(adminSrv)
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
	cfg.Endpoint.URL = "127.0.0.1:19050"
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
	select {
	case <-closed:
		t.Fatal("pooled REST TLS connection closed before admin.Close()")
	default:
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
	closed := trackActiveConnClose(gcsSrv)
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
		defer func() { tlsTestShutdownChecked(t, e, false) }()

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
			tlsTestShutdownChecked(t, e, false)
			t.Fatalf("pushTraceData() with mTLS offload error = %v", err)
		}
		select {
		case <-closed:
			t.Fatal("pooled GCS TLS connection closed before e.shutdown()")
		default:
		}
		tlsTestShutdownChecked(t, e, true)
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
				wantErr: "endpoint.insecure cannot be combined with endpoint.tls settings",
			},
			{
				name: "tls_insecure_plus_explicit_tls",
				mutate: func(c *Config) {
					c.Endpoint.URL = "127.0.0.1:9050"
					c.Endpoint.TLS.Insecure = true
					c.Endpoint.TLS.CAFile = "/etc/ssl/ca.pem"
				},
				wantErr: "endpoint.tls.insecure cannot be combined with other endpoint.tls settings",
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
				wantErr: "endpoint.tls.insecure requires endpoint.url",
			},
			{
				name: "insecure_skip_verify_non_loopback_url",
				mutate: func(c *Config) {
					c.Endpoint.URL = "bigquerystorage.example.com:443"
					c.Endpoint.WithoutAuthentication = true
					c.Endpoint.TLS.InsecureSkipVerify = true
				},
				wantErr: "endpoint.tls.insecure_skip_verify is only allowed for a loopback endpoint",
			},
			{
				name: "insecure_skip_verify_empty_url",
				mutate: func(c *Config) {
					c.Endpoint.WithoutAuthentication = true
					c.Endpoint.TLS.InsecureSkipVerify = true
				},
				wantErr: "endpoint.tls.insecure_skip_verify requires endpoint.url",
			},
			{
				name: "insecure_skip_verify_non_loopback_admin_url",
				mutate: func(c *Config) {
					c.Endpoint.URL = "127.0.0.1:9050"
					c.Endpoint.AdminURL = "https://bigquery.example.com"
					c.Endpoint.TLS.InsecureSkipVerify = true
				},
				wantErr: "endpoint.tls.insecure_skip_verify is only allowed when endpoint.admin_url is a loopback address",
			},
			{
				name: "insecure_skip_verify_missing_admin_url_when_authenticated",
				mutate: func(c *Config) {
					c.Endpoint.URL = "127.0.0.1:9050"
					c.Endpoint.TLS.InsecureSkipVerify = true
				},
				wantErr: "endpoint.tls.insecure_skip_verify requires a loopback endpoint.admin_url or endpoint.without_authentication",
			},
			{
				name: "insecure_skip_verify_non_loopback_storage_url",
				mutate: func(c *Config) {
					c.Endpoint.URL = "127.0.0.1:9050"
					c.Endpoint.WithoutAuthentication = true
					c.Endpoint.StorageURL = "https://storage.example.com"
					c.Endpoint.TLS.InsecureSkipVerify = true
				},
				wantErr: "endpoint.tls.insecure_skip_verify is only allowed when endpoint.storage_url is a loopback address",
			},
			{
				name: "insecure_skip_verify_missing_storage_url_when_offload_enabled",
				mutate: func(c *Config) {
					c.Endpoint.URL = "127.0.0.1:9050"
					c.Endpoint.WithoutAuthentication = true
					c.Offload.Enabled = true
					c.Offload.Bucket = "my-bucket"
					c.Endpoint.TLS.InsecureSkipVerify = true
				},
				wantErr: "endpoint.tls.insecure_skip_verify requires a loopback endpoint.storage_url when offload.enabled is set",
			},
			{
				name: "insecure_skip_verify_with_ca_file",
				mutate: func(c *Config) {
					c.Endpoint.URL = "127.0.0.1:9050"
					c.Endpoint.WithoutAuthentication = true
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
		defer func() { tlsTestShutdownChecked(t, e, false) }()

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
// client certificates across BigQuery REST metadata, Storage Write gRPC, and
// HTTPS GCS offload. Runs in a subprocess because the auth library caches the
// default certificate provider in a process singleton.
func TestEndpointTLS_AmbientClientCertPreserved(t *testing.T) {
	if os.Getenv("BQ_TEST_ENDPOINT_TLS_AMBIENT_CERT") == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestEndpointTLS_AmbientClientCertPreserved$", "-test.v", "-test.timeout=25s")
		cmd.Env = append(os.Environ(), "BQ_TEST_ENDPOINT_TLS_AMBIENT_CERT=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ambient cert subprocess failed: %v\n%s", err, output)
		}
		if !strings.Contains(string(output), "--- PASS: TestEndpointTLS_AmbientClientCertPreserved") {
			t.Fatalf("ambient cert subprocess did not execute test:\n%s", output)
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

	// 3. HTTPS GCS offload server requiring mTLS client cert.
	var (
		gcsHits       atomic.Int32
		gcsPeerCN     atomic.Value
		gcsAuthHeader atomic.Value
	)
	gcsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/upload/storage/v1/b/ambient-tls-offload-bucket/o" {
			http.NotFound(w, r)
			return
		}
		gcsHits.Add(1)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			gcsPeerCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
		}
		gcsAuthHeader.Store(r.Header.Get("Authorization"))
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"generation":"88","updated":"2026-12-19T00:00:00Z"}`)
	}))
	gcsSrv.EnableHTTP2 = true
	gcsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	gcsSrv.StartTLS()
	t.Cleanup(gcsSrv.Close)

	// Configure CA-only endpoint.tls (NO cert_file/key_file) across all 3 planes.
	cfg := validConfig()
	cfg.Credentials.File = keyFile
	cfg.Endpoint.URL = grpcAddr
	cfg.Endpoint.AdminURL = adminSrv.URL
	cfg.Endpoint.StorageURL = gcsSrv.URL
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "ambient-tls-offload-bucket"
	cfg.Offload.MinBytes = 64
	cfg.Offload.MaxObjectBytes = 1024 * 1024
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
	tlsTestShutdownStatusChecked(t, e, false)
	if restHits.Load() != 1 {
		t.Fatalf("BigQuery REST hits = %d, want 1", restHits.Load())
	}
	if gotCN, _ := restPeerCN.Load().(string); gotCN != pki.clientCN {
		t.Fatalf("BigQuery REST observed peer CN = %q, want %q", gotCN, pki.clientCN)
	}

	// Verify Storage Write gRPC and HTTPS GCS offload preserve ambient client cert with CA-only endpoint.tls.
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
	defer func() { tlsTestShutdownChecked(t, e, false) }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	td := newTestTraces(1)
	td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("a", 256))
	if err := e.pushTraceData(ctx, td); err != nil {
		t.Fatalf("pushTraceData() with CA-only endpoint.tls + ambient cert error = %v", err)
	}
	if gcsHits.Load() != 1 {
		t.Fatalf("HTTPS GCS offload hits = %d, want 1", gcsHits.Load())
	}
	if gotCN, _ := gcsPeerCN.Load().(string); gotCN != pki.clientCN {
		t.Fatalf("HTTPS GCS offload observed peer CN = %q, want %q", gotCN, pki.clientCN)
	}
	if gotAuth, _ := gcsAuthHeader.Load().(string); !strings.HasPrefix(gotAuth, "Bearer ") {
		t.Fatalf("HTTPS GCS offload Authorization = %q, want Bearer JWT", gotAuth)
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

type wrappedMsgError struct {
	msg   string
	cause error
}

func (e *wrappedMsgError) Error() string { return e.msg }
func (e *wrappedMsgError) Unwrap() error { return e.cause }

// TestEndpointTLS_SanitizedCertificateVerificationError simulates macOS/Windows
// OS trust verifiers returning an untyped x509 error wrapped in
// *tls.CertificateVerificationError through GCSBlobStore's sanitizeTransportCause
// and verifies assertTLSFailure detects it while keeping secret URLs redacted.
func TestEndpointTLS_SanitizedCertificateVerificationError(t *testing.T) {
	const secretEndpoint = "https://secret-user:secret-pass@storage.internal.test"
	untypedOSErr := errors.New("OS trust verifier rejected self-signed cert")
	certErr := &tls.CertificateVerificationError{Err: untypedOSErr}

	httpClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return nil, certErr
		}),
	}
	store, err := offload.NewGCSBlobStore(
		context.Background(),
		option.WithEndpoint(secretEndpoint),
		option.WithHTTPClient(httpClient),
	)
	if err != nil {
		t.Fatalf("NewGCSBlobStore() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	_, uploadErr := store.WriteObjectWithMetadata(context.Background(), "my-bucket", "my-obj", "text/plain", []byte("payload"))
	assertTLSFailure(t, "GCS upload with untyped OS CertificateVerificationError", uploadErr)

	var gotCertErr *tls.CertificateVerificationError
	if !errors.As(uploadErr, &gotCertErr) || gotCertErr != certErr {
		t.Fatalf("errors.As(uploadErr, *tls.CertificateVerificationError) = (%v, %v), want %v", gotCertErr != nil, gotCertErr, certErr)
	}
	for _, secret := range []string{"secret-user", "secret-pass", "storage.internal.test", "my-bucket", "my-obj"} {
		if strings.Contains(uploadErr.Error(), secret) {
			t.Fatalf("uploadErr %q leaked %q", uploadErr.Error(), secret)
		}
	}

	// Also verify assertTLSFailure walks errors.Unwrap chains when the outer
	// message is generic ("HTTP request failed") and the leaf carries x509 text.
	wrappedX509 := &wrappedMsgError{
		msg:   "HTTP request failed",
		cause: errors.New("x509: certificate is not trusted"),
	}
	assertTLSFailure(t, "wrapped untyped x509 error", wrappedX509)

	if errorTreeMatchesTLS(&wrappedMsgError{msg: "HTTP request failed", cause: errors.New("connection refused")}) {
		t.Fatal("errorTreeMatchesTLS() matched unrelated non-TLS error")
	}
	for _, nonTLS := range []error{
		errors.New("invalid client certificate file path"),
		errors.New("permission denied reading certificate"),
		errors.New("tls: invalid configuration flag"),
		&wrappedMsgError{msg: "HTTP request failed", cause: errors.New("certificate path missing")},
	} {
		if errorTreeMatchesTLS(nonTLS) {
			t.Fatalf("errorTreeMatchesTLS(%v) = true, want false for non-TLS error", nonTLS)
		}
	}
}

type stubErrServerCreds struct {
	grpccreds.TransportCredentials
	err error
}

func (s *stubErrServerCreds) ServerHandshake(net.Conn) (net.Conn, grpccreds.AuthInfo, error) {
	return nil, nil, s.err
}

func (s *stubErrServerCreds) Clone() grpccreds.TransportCredentials {
	return &stubErrServerCreds{err: s.err}
}

// TestEndpointTLS_CountingServerCredsRemoteAlerts verifies that
// countingServerCreds distinguishes client-sent TLS alerts ("remote error: tls:")
// from server-side missing-client-cert and plaintext handshake failures.
func TestEndpointTLS_CountingServerCredsRemoteAlerts(t *testing.T) {
	var rec tlsRecordingWriteServer
	runHandshake := func(err error) {
		creds := (&countingServerCreds{
			TransportCredentials: &stubErrServerCreds{err: err},
			handshakeErrs:        &rec.handshakeErrs,
			remoteAlertErrs:      &rec.remoteAlertErrs,
		}).Clone()
		_, _, _ = creds.ServerHandshake(nil)
	}

	runHandshake(errors.New("tls: client didn't provide a certificate"))
	if gotH, gotR := rec.handshakeErrs.Load(), rec.remoteAlertErrs.Load(); gotH != 1 || gotR != 0 {
		t.Fatalf("missing-client-cert counts = (handshake=%d, remoteAlert=%d), want (1, 0)", gotH, gotR)
	}

	runHandshake(errors.New("tls: first record does not look like a TLS handshake"))
	if gotH, gotR := rec.handshakeErrs.Load(), rec.remoteAlertErrs.Load(); gotH != 2 || gotR != 0 {
		t.Fatalf("plaintext counts = (handshake=%d, remoteAlert=%d), want (2, 0)", gotH, gotR)
	}

	runHandshake(errors.New("remote error: tls: bad certificate"))
	if gotH, gotR := rec.handshakeErrs.Load(), rec.remoteAlertErrs.Load(); gotH != 3 || gotR != 1 {
		t.Fatalf("remote-alert counts = (handshake=%d, remoteAlert=%d), want (3, 1)", gotH, gotR)
	}
}

func stripADCForTest(t *testing.T) *atomic.Int32 {
	t.Helper()
	var mdsHits atomic.Int32
	fakeMDS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mdsHits.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(fakeMDS.Close)

	emptyHome := t.TempDir()
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("HOME", emptyHome)
	t.Setenv("XDG_CONFIG_HOME", emptyHome)
	t.Setenv("APPDATA", emptyHome)
	t.Setenv("USERPROFILE", emptyHome)
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(fakeMDS.URL, "http://"))
	return &mdsHits
}

// TestEndpointTLS_ClientCertReloadInterval verifies that endpoint.tls
// reload_interval lazily reloads rotated client cert/key files on subsequent
// TLS handshakes while reusing the exporter's cached *tls.Config.
func TestEndpointTLS_ClientCertReloadInterval(t *testing.T) {
	mdsHits := stripADCForTest(t)
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	pki := newEndpointTLSPKI(t)
	const (
		cnV1 = "bq-otel-mtls-client-v1"
		cnV2 = "bq-otel-mtls-client-v2"
	)
	certV1, keyV1 := pki.issueClientCertPEM(t, 10, cnV1)
	certV2, keyV2 := pki.issueClientCertPEM(t, 11, cnV2)

	dir := t.TempDir()
	certPath := filepath.Join(dir, "rot-client.pem")
	keyPath := filepath.Join(dir, "rot-client.key")
	if err := os.WriteFile(certPath, certV1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyV1, 0o600); err != nil {
		t.Fatal(err)
	}

	var peerCN atomic.Value
	adminSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	adminSrv.StartTLS()
	t.Cleanup(adminSrv.Close)

	grpcAddr, rec := startTLSWriteGRPCServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	})

	cfg := validConfig()
	cfg.Endpoint.URL = grpcAddr
	cfg.Endpoint.AdminURL = adminSrv.URL
	cfg.Endpoint.WithoutAuthentication = true
	cfg.Write.ConnectionPoolSize = 1
	cfg.Write.EnableMultiplexing = false
	cfg.Endpoint.TLS = configtls.ClientConfig{
		Config: configtls.Config{
			CAFile:         pki.caFile,
			CertFile:       certPath,
			KeyFile:        keyPath,
			ReloadInterval: 100 * time.Millisecond,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate() error = %v", err)
	}

	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New() error = %v", err)
	}
	e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
	callMetadata := func(t *testing.T) string {
		t.Helper()
		rpcCtx, rpcCancel := context.WithTimeout(context.Background(), tlsTestWaitTimeout)
		defer rpcCancel()
		metaOpts, err := e.metadataClientOptions(rpcCtx)
		if err != nil {
			t.Fatalf("metadataClientOptions() error = %v", err)
		}
		admin, err := newDestinationAdmin(rpcCtx, cfg.Project, cfg.Dataset, metaOpts...)
		if err != nil {
			t.Fatalf("newDestinationAdmin() error = %v", err)
		}
		defer func() { _ = admin.Close() }()
		if _, err := admin.DatasetMetadata(rpcCtx); err != nil {
			t.Fatalf("DatasetMetadata() error = %v", err)
		}
		got, _ := peerCN.Load().(string)
		return got
	}
	callGRPCWrite := func(t *testing.T) string {
		t.Helper()
		rpcCtx, rpcCancel := context.WithTimeout(context.Background(), tlsTestWaitTimeout)
		defer rpcCancel()
		rec.mu.Lock()
		rec.peerCNs = nil
		rec.mu.Unlock()
		opts, err := e.writerClientOptions(rpcCtx)
		if err != nil {
			t.Fatalf("writerClientOptions() error = %v", err)
		}
		client, err := managedwriter.NewClient(rpcCtx, cfg.Project, opts...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient() error = %v", err)
		}
		defer func() { _ = client.Close() }()
		stream, err := client.NewManagedStream(
			rpcCtx,
			managedwriter.WithDestinationTable(managedwriter.TableParentFromParts(cfg.Project, cfg.Dataset, cfg.Traces.Table)),
			managedwriter.WithSchemaDescriptor(enc.Descriptor()),
		)
		if err != nil {
			t.Fatalf("NewManagedStream() error = %v", err)
		}
		defer func() { _ = stream.Close() }()
		res, err := stream.AppendRows(rpcCtx, [][]byte{{}})
		if err != nil {
			t.Fatalf("AppendRows() error = %v", err)
		}
		if _, err := res.GetResult(rpcCtx); err != nil {
			t.Fatalf("AppendRows GetResult() error = %v", err)
		}
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if len(rec.peerCNs) == 0 {
			return ""
		}
		return rec.peerCNs[len(rec.peerCNs)-1]
	}

	if got := callMetadata(t); got != cnV1 {
		t.Fatalf("initial REST handshake peer CN = %q, want %q", got, cnV1)
	}
	if got := callGRPCWrite(t); got != cnV1 {
		t.Fatalf("initial gRPC handshake peer CN = %q, want %q", got, cnV1)
	}

	// Rotate client certificate and key on disk and wait past reload_interval.
	if err := os.WriteFile(certPath, certV2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyV2, 0o600); err != nil {
		t.Fatal(err)
	}

	var gotRESTV2, gotGRPCV2 string
	tlsTestWaitUntil(2*time.Second, 50*time.Millisecond, func() bool {
		if gotRESTV2 != cnV2 {
			gotRESTV2 = callMetadata(t)
		}
		if gotGRPCV2 != cnV2 {
			gotGRPCV2 = callGRPCWrite(t)
		}
		return gotRESTV2 == cnV2 && gotGRPCV2 == cnV2
	})
	if gotRESTV2 != cnV2 {
		t.Fatalf("post-rotation REST handshake peer CN = %q, want %q after reload_interval", gotRESTV2, cnV2)
	}
	if gotGRPCV2 != cnV2 {
		t.Fatalf("post-rotation gRPC handshake peer CN = %q, want %q after reload_interval", gotGRPCV2, cnV2)
	}
	if hits := mdsHits.Load(); hits != 0 {
		t.Fatalf("ADC metadata server hits = %d, want 0 when endpoint.without_authentication is true", hits)
	}
}

func TestEndpointTLS_NewBigQueryHTTPClientExplicitCertIgnoresBrokenAmbientConfig(t *testing.T) {
	if os.Getenv("BQ_TEST_BQ_HTTP_CLIENT_EXPLICIT_MTLS") == "" {
		badCfg := filepath.Join(t.TempDir(), "broken-cert-config.json")
		if err := os.WriteFile(badCfg, []byte("{not-valid-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(
			t.Context(),
			os.Args[0],
			"-test.run=^TestEndpointTLS_NewBigQueryHTTPClientExplicitCertIgnoresBrokenAmbientConfig$",
			"-test.v",
			"-test.timeout=25s",
		)
		cmd.Env = append(os.Environ(),
			"BQ_TEST_BQ_HTTP_CLIENT_EXPLICIT_MTLS=1",
			"BQ_TEST_BAD_CERT_CONFIG="+badCfg,
		)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("subprocess failed: %v\n%s", err, output)
		}
		if !strings.Contains(string(output), "--- PASS: TestEndpointTLS_NewBigQueryHTTPClientExplicitCertIgnoresBrokenAmbientConfig") {
			t.Fatalf("subprocess did not execute test:\n%s", output)
		}
		return
	}
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
	t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", os.Getenv("BQ_TEST_BAD_CERT_CONFIG"))
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	pki := newEndpointTLSPKI(t)
	var peerCN atomic.Value
	adminSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	adminSrv.StartTLS()
	t.Cleanup(adminSrv.Close)

	httpClient, httpBase, err := newBigQueryHTTPClient(
		context.Background(),
		option.WithoutAuthentication(),
		option.WithEndpoint(adminSrv.URL),
		googlehttp.WithTLSConfig(&tls.Config{
			RootCAs:      pki.caPool,
			Certificates: []tls.Certificate{pki.clientCert},
			MinVersion:   tls.VersionTLS12,
		}),
	)
	if err != nil {
		t.Fatalf("newBigQueryHTTPClient() error = %v", err)
	}
	defer httpBase.CloseIdleConnections()

	resp, err := httpClient.Get(adminSrv.URL)
	if err != nil {
		t.Fatalf("GET() error = %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if gotCN, _ := peerCN.Load().(string); gotCN != pki.clientCN {
		t.Fatalf("server observed peer CN = %q, want %q", gotCN, pki.clientCN)
	}

	var authHdr atomic.Value
	adminSrvWithAuth := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			peerCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
		}
		authHdr.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`)
	}))
	adminSrvWithAuth.EnableHTTP2 = true
	adminSrvWithAuth.TLS = adminSrv.TLS.Clone()
	adminSrvWithAuth.StartTLS()
	t.Cleanup(adminSrvWithAuth.Close)

	peerCN.Store("")
	creds := auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider: tlsTokenProviderFunc(func(context.Context) (*auth.Token, error) {
			return &auth.Token{Value: "test-explicit-mtls-token", Type: "Bearer", Expiry: time.Now().Add(time.Hour)}, nil
		}),
	})
	authClient, authBase, err := newBigQueryHTTPClient(
		context.Background(),
		option.WithAuthCredentials(creds),
		option.WithEndpoint(adminSrvWithAuth.URL),
		googlehttp.WithTLSConfig(&tls.Config{
			RootCAs:      pki.caPool,
			Certificates: []tls.Certificate{pki.clientCert},
			MinVersion:   tls.VersionTLS12,
		}),
	)
	if err != nil {
		t.Fatalf("newBigQueryHTTPClient(WithAuthCredentials) error = %v", err)
	}
	defer authBase.CloseIdleConnections()

	authResp, err := authClient.Get(adminSrvWithAuth.URL)
	if err != nil {
		t.Fatalf("authenticated GET() error = %v", err)
	}
	_, _ = io.Copy(io.Discard, authResp.Body)
	_ = authResp.Body.Close()
	if gotCN, _ := peerCN.Load().(string); gotCN != pki.clientCN {
		t.Fatalf("authenticated server observed peer CN = %q, want %q", gotCN, pki.clientCN)
	}
	if gotAuth, _ := authHdr.Load().(string); gotAuth != "Bearer test-explicit-mtls-token" {
		t.Fatalf("authenticated server observed Authorization = %q, want %q", gotAuth, "Bearer test-explicit-mtls-token")
	}

	peerCN.Store("")
	authHdr.Store("")
	admin, err := newDestinationAdmin(
		context.Background(),
		"my-project",
		"otel",
		option.WithAuthCredentials(creds),
		option.WithEndpoint(adminSrvWithAuth.URL),
		googlehttp.WithTLSConfig(&tls.Config{
			RootCAs:      pki.caPool,
			Certificates: []tls.Certificate{pki.clientCert},
			MinVersion:   tls.VersionTLS12,
		}),
	)
	if err != nil {
		t.Fatalf("newDestinationAdmin(WithAuthCredentials) error = %v", err)
	}
	defer func() { _ = admin.Close() }()
	if _, err := admin.DatasetMetadata(context.Background()); err != nil {
		t.Fatalf("admin.DatasetMetadata() error = %v", err)
	}
	if gotCN, _ := peerCN.Load().(string); gotCN != pki.clientCN {
		t.Fatalf("admin server observed peer CN = %q, want %q", gotCN, pki.clientCN)
	}
	if gotAuth, _ := authHdr.Load().(string); gotAuth != "Bearer test-explicit-mtls-token" {
		t.Fatalf("admin server observed Authorization = %q, want %q", gotAuth, "Bearer test-explicit-mtls-token")
	}
}

type tlsTokenProviderFunc func(context.Context) (*auth.Token, error)

func (f tlsTokenProviderFunc) Token(ctx context.Context) (*auth.Token, error) {
	return f(ctx)
}

func envWithoutKeys(keys ...string) []string {
	drop := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		drop[k] = struct{}{}
	}
	out := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		name, _, ok := strings.Cut(kv, "=")
		if ok {
			if _, skip := drop[name]; skip {
				continue
			}
		}
		out = append(out, kv)
	}
	return out
}

func TestEndpointTLS_ExporterStartExplicitCertIgnoresBrokenAmbientConfig(t *testing.T) {
	mode := os.Getenv("BQ_TEST_EXPORTER_START_EXPLICIT_MTLS_MODE")
	if mode == "" {
		badCfg := filepath.Join(t.TempDir(), "broken-cert-config.json")
		if err := os.WriteFile(badCfg, []byte("{not-valid-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name string
			mode string
		}{
			{name: "E1_use_client_cert_true", mode: "E1"},
			{name: "E2_use_client_cert_unset", mode: "E2"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cmd := exec.CommandContext(
					t.Context(),
					os.Args[0],
					"-test.run=^TestEndpointTLS_ExporterStartExplicitCertIgnoresBrokenAmbientConfig$",
					"-test.v",
					"-test.timeout=30s",
				)
				env := envWithoutKeys("GOOGLE_API_USE_CLIENT_CERTIFICATE", "GOOGLE_API_CERTIFICATE_CONFIG", "GOOGLE_CLOUD_UNIVERSE_DOMAIN")
				env = append(env,
					"BQ_TEST_EXPORTER_START_EXPLICIT_MTLS_MODE="+tc.mode,
					"BQ_TEST_BAD_CERT_CONFIG="+badCfg,
				)
				if tc.mode == "E1" {
					env = append(env, "GOOGLE_API_USE_CLIENT_CERTIFICATE=true")
				}
				cmd.Env = env
				output, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("subprocess %s failed: %v\n%s", tc.mode, err, output)
				}
				if !strings.Contains(string(output), "--- PASS: TestEndpointTLS_ExporterStartExplicitCertIgnoresBrokenAmbientConfig") {
					t.Fatalf("subprocess %s did not execute test:\n%s", tc.mode, output)
				}
			})
		}
		return
	}

	t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", os.Getenv("BQ_TEST_BAD_CERT_CONFIG"))
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	if mode == "E1" {
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
	} else {
		if origVal, ok := os.LookupEnv("GOOGLE_API_USE_CLIENT_CERTIFICATE"); ok {
			if err := os.Unsetenv("GOOGLE_API_USE_CLIENT_CERTIFICATE"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", origVal) })
		}
	}

	pki := newEndpointTLSPKI(t)
	rawFields, err := testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()).ToJSONFields()
	if err != nil {
		t.Fatalf("encoding spans schema fields: %v", err)
	}
	tablePayload, err := json.Marshal(map[string]any{
		"tableReference": map[string]string{
			"projectId": "my-project",
			"datasetId": "otel",
			"tableId":   "otel_spans",
		},
		"schema": map[string]any{
			"fields": json.RawMessage(rawFields),
		},
		"labels": schema.ContractLabels(schema.ContractV1),
	})
	if err != nil {
		t.Fatalf("marshaling table payload: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := writeAmbientServiceAccountKey(t, rsaKey, "")

	startServers := func(t *testing.T, bucket string) (
		adminURL string, restHits *atomic.Int32, restCN, restAuth *atomic.Value,
		grpcAddr string, grpcRec *tlsRecordingWriteServer,
		gcsURL string, gcsHits *atomic.Int32, gcsCN, gcsAuth *atomic.Value,
	) {
		t.Helper()
		restHits = &atomic.Int32{}
		restCN = &atomic.Value{}
		restAuth = &atomic.Value{}
		adminSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			restHits.Add(1)
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				restCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
			}
			restAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			switch strings.TrimPrefix(r.URL.Path, "/bigquery/v2") {
			case "/projects/my-project/datasets/otel":
				_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`))
			case "/projects/my-project/datasets/otel/tables/otel_spans":
				_, _ = w.Write(tablePayload)
			default:
				http.NotFound(w, r)
			}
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

		grpcAddr, grpcRec = startTLSWriteGRPCServer(t, &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			MinVersion:   tls.VersionTLS12,
		})

		gcsHits = &atomic.Int32{}
		gcsCN = &atomic.Value{}
		gcsAuth = &atomic.Value{}
		gcsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/upload/storage/v1/b/"+bucket+"/o" {
				http.NotFound(w, r)
				return
			}
			gcsHits.Add(1)
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				gcsCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
			}
			gcsAuth.Store(r.Header.Get("Authorization"))
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"generation":"91","updated":"2026-12-20T00:00:00Z"}`)
		}))
		gcsSrv.EnableHTTP2 = true
		gcsSrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			MinVersion:   tls.VersionTLS12,
		}
		gcsSrv.StartTLS()
		t.Cleanup(gcsSrv.Close)

		return adminSrv.URL, restHits, restCN, restAuth, grpcAddr, grpcRec, gcsSrv.URL, gcsHits, gcsCN, gcsAuth
	}

	t.Run("authenticated_real_credentials_start_and_consume", func(t *testing.T) {
		const bucket = "explicit-mtls-auth-bucket"
		adminURL, restHits, restCN, restAuth, grpcAddr, grpcRec, gcsURL, gcsHits, gcsCN, gcsAuth := startServers(t, bucket)

		cfg := validConfig()
		cfg.Credentials.File = keyFile
		cfg.Endpoint.URL = grpcAddr
		cfg.Endpoint.AdminURL = adminURL
		cfg.Endpoint.StorageURL = gcsURL
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = bucket
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxObjectBytes = 1024 * 1024
		cfg.Write.ConnectionPoolSize = 1
		cfg.Write.EnableMultiplexing = false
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
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := e.start(ctx, nil); err != nil {
			t.Fatalf("e.start() failed under %s: %v", mode, err)
		}
		defer func() { tlsTestShutdownChecked(t, e, false) }()

		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("a", 256))
		if err := e.pushTraceData(ctx, td); err != nil {
			t.Fatalf("e.pushTraceData() failed under %s: %v", mode, err)
		}

		if restHits.Load() < 2 {
			t.Fatalf("REST metadata hits = %d, want >= 2 (dataset + table)", restHits.Load())
		}
		if gotCN, _ := restCN.Load().(string); gotCN != pki.clientCN {
			t.Fatalf("REST mTLS peer CN = %q, want %q", gotCN, pki.clientCN)
		}
		if gotAuth, _ := restAuth.Load().(string); !strings.HasPrefix(gotAuth, "Bearer ") || len(gotAuth) <= len("Bearer ") {
			t.Fatalf("REST Authorization = %q, want non-empty Bearer token", gotAuth)
		}
		if gcsHits.Load() != 1 {
			t.Fatalf("GCS offload hits = %d, want 1", gcsHits.Load())
		}
		if gotCN, _ := gcsCN.Load().(string); gotCN != pki.clientCN {
			t.Fatalf("GCS offload mTLS peer CN = %q, want %q", gotCN, pki.clientCN)
		}
		if gotAuth, _ := gcsAuth.Load().(string); !strings.HasPrefix(gotAuth, "Bearer ") || len(gotAuth) <= len("Bearer ") {
			t.Fatalf("GCS offload Authorization = %q, want non-empty Bearer token", gotAuth)
		}
		grpcRec.mu.Lock()
		gotCount := grpcRec.appendCount
		gotCNs := append([]string(nil), grpcRec.peerCNs...)
		gotAuths := append([]string(nil), grpcRec.authHeaders...)
		grpcRec.mu.Unlock()
		if gotCount != 1 {
			t.Fatalf("gRPC AppendRows count = %d, want 1", gotCount)
		}
		if len(gotCNs) != 1 || gotCNs[0] != pki.clientCN {
			t.Fatalf("gRPC mTLS peer CNs = %v, want [%q]", gotCNs, pki.clientCN)
		}
		if len(gotAuths) != 1 || !strings.HasPrefix(gotAuths[0], "Bearer ") || len(gotAuths[0]) <= len("Bearer ") {
			t.Fatalf("gRPC Authorization headers = %v, want single non-empty Bearer token", gotAuths)
		}
	})

	t.Run("without_authentication_start_and_consume", func(t *testing.T) {
		const bucket = "explicit-mtls-unauth-bucket"
		_, _, _, _, grpcAddr, grpcRec, gcsURL, gcsHits, gcsCN, _ := startServers(t, bucket)

		cfg := validConfig()
		cfg.Endpoint.URL = grpcAddr
		cfg.Endpoint.StorageURL = gcsURL
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = bucket
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxObjectBytes = 1024 * 1024
		cfg.Write.ConnectionPoolSize = 1
		cfg.Write.EnableMultiplexing = false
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
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := e.start(ctx, nil); err != nil {
			t.Fatalf("e.start() without auth failed under %s: %v", mode, err)
		}
		defer func() { tlsTestShutdownChecked(t, e, false) }()

		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("b", 256))
		if err := e.pushTraceData(ctx, td); err != nil {
			t.Fatalf("e.pushTraceData() without auth failed under %s: %v", mode, err)
		}

		if gcsHits.Load() != 1 {
			t.Fatalf("GCS offload hits = %d, want 1", gcsHits.Load())
		}
		if gotCN, _ := gcsCN.Load().(string); gotCN != pki.clientCN {
			t.Fatalf("GCS offload mTLS peer CN = %q, want %q", gotCN, pki.clientCN)
		}
		grpcRec.mu.Lock()
		gotCount := grpcRec.appendCount
		gotCNs := append([]string(nil), grpcRec.peerCNs...)
		grpcRec.mu.Unlock()
		if gotCount != 1 {
			t.Fatalf("gRPC AppendRows count = %d, want 1", gotCount)
		}
		if len(gotCNs) != 1 || gotCNs[0] != pki.clientCN {
			t.Fatalf("gRPC mTLS peer CNs = %v, want [%q]", gotCNs, pki.clientCN)
		}
	})

	t.Run("non_gdu_universe_empty_endpoints_client_construction", func(t *testing.T) {
		const partnerUniverse = "partner.example"
		partnerKeyFile := writeAmbientServiceAccountKey(t, rsaKey, partnerUniverse)

		cfg := validConfig()
		cfg.Credentials.File = partnerKeyFile
		cfg.Credentials.UniverseDomain = partnerUniverse
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "partner-bucket"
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
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		e.lifetimeCtx, e.lifetimeCancel = ctx, cancel
		defer func() { tlsTestShutdownStatusChecked(t, e, false) }()

		metaOpts, err := e.metadataClientOptions(ctx)
		if err != nil {
			t.Fatalf("metadataClientOptions() error = %v", err)
		}
		admin, err := newDestinationAdmin(ctx, cfg.Project, cfg.Dataset, metaOpts...)
		if err != nil {
			t.Fatalf("newDestinationAdmin(non-GDU, empty AdminURL, explicit mTLS) error = %v", err)
		}
		_ = admin.Close()

		writerOpts, err := e.writerClientOptions(ctx)
		if err != nil {
			t.Fatalf("writerClientOptions() error = %v", err)
		}
		hermeticWriterOpts, noDNS := appendHermeticNoDNSDialOpts(writerOpts)
		mwClient, err := managedwriter.NewClient(ctx, cfg.Project, hermeticWriterOpts...)
		if err != nil {
			t.Fatalf("managedwriter.NewClient(non-GDU, empty URL, explicit mTLS) error = %v", err)
		}
		_ = mwClient.Close()
		eps := noDNS.Endpoints()
		if len(eps) == 0 {
			t.Fatal("expected hermetic gRPC resolver to intercept non-GDU endpoint")
		}
		for _, ep := range eps {
			if ep != "bigquerystorage.partner.example:443" {
				t.Fatalf("gRPC resolved endpoint = %q, want %q", ep, "bigquerystorage.partner.example:443")
			}
		}

		offOpts, err := e.offloadClientOptions(ctx)
		if err != nil {
			t.Fatalf("offloadClientOptions() error = %v", err)
		}
		store, err := offload.NewGCSBlobStore(ctx, offOpts...)
		if err != nil {
			t.Fatalf("offload.NewGCSBlobStore(non-GDU, empty StorageURL, explicit mTLS) error = %v", err)
		}
		_ = store.Close()
	})

	t.Run("adc_real_credentials_start_and_consume", func(t *testing.T) {
		const bucket = "explicit-mtls-adc-bucket"
		adminURL, restHits, restCN, restAuth, grpcAddr, grpcRec, gcsURL, gcsHits, gcsCN, gcsAuth := startServers(t, bucket)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", keyFile)

		cfg := validConfig()
		cfg.Endpoint.URL = grpcAddr
		cfg.Endpoint.AdminURL = adminURL
		cfg.Endpoint.StorageURL = gcsURL
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = bucket
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxObjectBytes = 1024 * 1024
		cfg.Write.ConnectionPoolSize = 1
		cfg.Write.EnableMultiplexing = false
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
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := e.start(ctx, nil); err != nil {
			t.Fatalf("e.start() with ADC failed under %s: %v", mode, err)
		}
		defer func() { tlsTestShutdownChecked(t, e, false) }()

		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("c", 256))
		if err := e.pushTraceData(ctx, td); err != nil {
			t.Fatalf("e.pushTraceData() with ADC failed under %s: %v", mode, err)
		}

		if restHits.Load() < 2 {
			t.Fatalf("ADC REST metadata hits = %d, want >= 2", restHits.Load())
		}
		if gotCN, _ := restCN.Load().(string); gotCN != pki.clientCN {
			t.Fatalf("ADC REST mTLS peer CN = %q, want %q", gotCN, pki.clientCN)
		}
		if gotAuth, _ := restAuth.Load().(string); !strings.HasPrefix(gotAuth, "Bearer ") || len(gotAuth) <= len("Bearer ") {
			t.Fatalf("ADC REST Authorization = %q, want non-empty Bearer token", gotAuth)
		}
		if gcsHits.Load() != 1 {
			t.Fatalf("ADC GCS offload hits = %d, want 1", gcsHits.Load())
		}
		if gotCN, _ := gcsCN.Load().(string); gotCN != pki.clientCN {
			t.Fatalf("ADC GCS offload mTLS peer CN = %q, want %q", gotCN, pki.clientCN)
		}
		if gotAuth, _ := gcsAuth.Load().(string); !strings.HasPrefix(gotAuth, "Bearer ") || len(gotAuth) <= len("Bearer ") {
			t.Fatalf("ADC GCS offload Authorization = %q, want non-empty Bearer token", gotAuth)
		}
		grpcRec.mu.Lock()
		gotCount := grpcRec.appendCount
		gotCNs := append([]string(nil), grpcRec.peerCNs...)
		gotAuths := append([]string(nil), grpcRec.authHeaders...)
		grpcRec.mu.Unlock()
		if gotCount != 1 || len(gotCNs) != 1 || gotCNs[0] != pki.clientCN {
			t.Fatalf("ADC gRPC count=%d cns=%v, want 1 and [%q]", gotCount, gotCNs, pki.clientCN)
		}
		if len(gotAuths) != 1 || !strings.HasPrefix(gotAuths[0], "Bearer ") || len(gotAuths[0]) <= len("Bearer ") {
			t.Fatalf("ADC gRPC Authorization headers = %v, want single non-empty Bearer token", gotAuths)
		}
	})

	t.Run("impersonation_real_credentials_ignores_broken_ambient_config", func(t *testing.T) {
		const bucket = "explicit-mtls-impersonate-bucket"
		adminURL, _, _, _, grpcAddr, _, gcsURL, _, _, _ := startServers(t, bucket)
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", keyFile)

		cfg := validConfig()
		cfg.Credentials.ImpersonateServiceAccount = "target@my-project.iam.gserviceaccount.com"
		cfg.Endpoint.URL = grpcAddr
		cfg.Endpoint.AdminURL = adminURL
		cfg.Endpoint.StorageURL = gcsURL
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = bucket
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
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		e.lifetimeCtx, e.lifetimeCancel = ctx, cancel
		defer func() { tlsTestShutdownStatusChecked(t, e, false) }()

		metaOpts, err := e.metadataClientOptions(ctx)
		if err != nil {
			t.Fatalf("impersonation metadataClientOptions() error = %v", err)
		}
		admin, err := newDestinationAdmin(ctx, cfg.Project, cfg.Dataset, metaOpts...)
		if err != nil {
			t.Fatalf("impersonation newDestinationAdmin() error = %v", err)
		}
		_ = admin.Close()

		writerOpts, err := e.writerClientOptions(ctx)
		if err != nil {
			t.Fatalf("impersonation writerClientOptions() error = %v", err)
		}
		mwClient, err := managedwriter.NewClient(ctx, cfg.Project, writerOpts...)
		if err != nil {
			t.Fatalf("impersonation managedwriter.NewClient() error = %v", err)
		}
		_ = mwClient.Close()

		offOpts, err := e.offloadClientOptions(ctx)
		if err != nil {
			t.Fatalf("impersonation offloadClientOptions() error = %v", err)
		}
		store, err := offload.NewGCSBlobStore(ctx, offOpts...)
		if err != nil {
			t.Fatalf("impersonation offload.NewGCSBlobStore() error = %v", err)
		}
		_ = store.Close()
	})
}

func TestEndpointTLS_ExplicitCertPinnedDefaultEndpoints(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	pki := newEndpointTLSPKI(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	lastEndpointOpt := func(opts []option.ClientOption) string {
		endpoint := ""
		for _, opt := range opts {
			if rt := reflect.TypeOf(opt); rt != nil && rt.Name() == "withEndpoint" {
				if rv := reflect.ValueOf(opt); rv.Kind() == reflect.String {
					endpoint = rv.String()
				}
			}
		}
		return endpoint
	}

	for _, tc := range []struct {
		name         string
		universe     string
		mtlsEnv      string
		wantRESTHost string
		wantGRPCAddr string
	}{
		{
			name:         "gdu_always_mtls",
			universe:     "",
			mtlsEnv:      "always",
			wantRESTHost: "bigquery.mtls.googleapis.com",
			wantGRPCAddr: "bigquerystorage.mtls.googleapis.com:443",
		},
		{
			name:         "gdu_auto_mtls",
			universe:     "",
			mtlsEnv:      "auto",
			wantRESTHost: "bigquery.googleapis.com",
			wantGRPCAddr: "bigquerystorage.googleapis.com:443",
		},
		{
			name:         "non_gdu_always_mtls_keeps_partner_endpoint",
			universe:     "partner.example",
			mtlsEnv:      "always",
			wantRESTHost: "bigquery.partner.example",
			wantGRPCAddr: "bigquerystorage.partner.example:443",
		},
		{
			name:         "non_gdu_auto_mtls_keeps_partner_endpoint",
			universe:     "partner.example",
			mtlsEnv:      "auto",
			wantRESTHost: "bigquery.partner.example",
			wantGRPCAddr: "bigquerystorage.partner.example:443",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", tc.mtlsEnv)
			keyFile := writeAmbientServiceAccountKey(t, rsaKey, tc.universe)

			var gotRESTHost atomic.Value
			origHTTPClient := newBigQueryHTTPClient
			t.Cleanup(func() { newBigQueryHTTPClient = origHTTPClient })
			newBigQueryHTTPClient = func(ctx context.Context, opts ...option.ClientOption) (*http.Client, *http.Transport, error) {
				client, base, err := origHTTPClient(ctx, opts...)
				if err != nil {
					return nil, nil, err
				}
				client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
					gotRESTHost.Store(req.URL.Host)
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`)),
					}, nil
				})
				return client, base, nil
			}

			cfg := validConfig()
			cfg.Credentials.File = keyFile
			cfg.Credentials.UniverseDomain = tc.universe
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
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			e.lifetimeCtx, e.lifetimeCancel = ctx, cancel
			defer func() { tlsTestShutdownStatusChecked(t, e, false) }()

			metaOpts, err := e.metadataClientOptions(ctx)
			if err != nil {
				t.Fatalf("metadataClientOptions() error = %v", err)
			}
			admin, err := newDestinationAdmin(ctx, cfg.Project, cfg.Dataset, metaOpts...)
			if err != nil {
				t.Fatalf("newDestinationAdmin() error = %v", err)
			}
			defer func() { _ = admin.Close() }()
			if _, err := admin.DatasetMetadata(ctx); err != nil {
				t.Fatalf("DatasetMetadata() error = %v", err)
			}
			if host, _ := gotRESTHost.Load().(string); host != tc.wantRESTHost {
				t.Fatalf("REST pinned host = %q, want %q", host, tc.wantRESTHost)
			}

			writerOpts, err := e.writerClientOptions(ctx)
			if err != nil {
				t.Fatalf("writerClientOptions() error = %v", err)
			}
			if gotGRPC := lastEndpointOpt(writerOpts); gotGRPC != tc.wantGRPCAddr {
				t.Fatalf("gRPC pinned endpoint = %q, want %q", gotGRPC, tc.wantGRPCAddr)
			}
			hermeticWriterOpts, noDNS := appendHermeticNoDNSDialOpts(writerOpts)
			mwClient, err := managedwriter.NewClient(ctx, cfg.Project, hermeticWriterOpts...)
			if err != nil {
				t.Fatalf("managedwriter.NewClient() error = %v", err)
			}
			_ = mwClient.Close()
			eps := noDNS.Endpoints()
			if len(eps) == 0 {
				t.Fatal("expected hermetic gRPC resolver to intercept pinned endpoint")
			}
			for _, ep := range eps {
				if ep != tc.wantGRPCAddr {
					t.Fatalf("gRPC resolved endpoint = %q, want %q", ep, tc.wantGRPCAddr)
				}
			}
		})
	}
}

func TestEndpointTLS_WithoutAuthenticationIgnoresADCAndBrokenAmbientConfig(t *testing.T) {
	mode := os.Getenv("BQ_TEST_WITHOUT_AUTH_STRIPPED_ADC_MODE")
	if mode == "" {
		badCfg := filepath.Join(t.TempDir(), "broken-cert-config.json")
		if err := os.WriteFile(badCfg, []byte("{not-valid-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name string
			mode string
		}{
			{name: "ci_no_adc_default_env", mode: "default"},
			{name: "e1_no_adc_broken_ambient_cert", mode: "E1"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				emptyHome := t.TempDir()
				cmd := exec.CommandContext(
					t.Context(),
					os.Args[0],
					"-test.run=^TestEndpointTLS_WithoutAuthenticationIgnoresADCAndBrokenAmbientConfig$",
					"-test.v",
					"-test.timeout=30s",
				)
				env := envWithoutKeys(
					"GOOGLE_APPLICATION_CREDENTIALS",
					"HOME",
					"XDG_CONFIG_HOME",
					"APPDATA",
					"USERPROFILE",
					"GCE_METADATA_HOST",
					"GOOGLE_API_USE_CLIENT_CERTIFICATE",
					"GOOGLE_API_CERTIFICATE_CONFIG",
					"GOOGLE_CLOUD_UNIVERSE_DOMAIN",
				)
				env = append(env,
					"BQ_TEST_WITHOUT_AUTH_STRIPPED_ADC_MODE="+tc.mode,
					"BQ_TEST_BAD_CERT_CONFIG="+badCfg,
					"HOME="+emptyHome,
					"XDG_CONFIG_HOME="+emptyHome,
					"APPDATA="+emptyHome,
					"USERPROFILE="+emptyHome,
				)
				if tc.mode == "E1" {
					env = append(env, "GOOGLE_API_USE_CLIENT_CERTIFICATE=true")
				}
				cmd.Env = env
				output, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("subprocess %s failed: %v\n%s", tc.mode, err, output)
				}
				if !strings.Contains(string(output), "--- PASS: TestEndpointTLS_WithoutAuthenticationIgnoresADCAndBrokenAmbientConfig") {
					t.Fatalf("subprocess %s did not execute test:\n%s", tc.mode, output)
				}
			})
		}
		return
	}

	mdsHits := stripADCForTest(t)
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "auto")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	if mode == "E1" {
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true")
		t.Setenv("GOOGLE_API_CERTIFICATE_CONFIG", os.Getenv("BQ_TEST_BAD_CERT_CONFIG"))
	}

	pki := newEndpointTLSPKI(t)
	const wantUA = "no-auth-platform/1.0"

	var (
		restHits atomic.Int32
		restCN   atomic.Value
		restAuth atomic.Value
		restUA   atomic.Value
	)
	adminSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		restHits.Add(1)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			restCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
		}
		restAuth.Store(r.Header.Get("Authorization"))
		restUA.Store(r.Header.Get("User-Agent"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"my-project","datasetId":"otel"},"location":"US"}`))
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

	grpcAddr, grpcRec := startTLSWriteGRPCServer(t, &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	})

	var (
		gcsHits atomic.Int32
		gcsCN   atomic.Value
		gcsAuth atomic.Value
		gcsUA   atomic.Value
	)
	gcsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/upload/storage/v1/b/unauth-adc-stripped/o" {
			http.NotFound(w, r)
			return
		}
		gcsHits.Add(1)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			gcsCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
		}
		gcsAuth.Store(r.Header.Get("Authorization"))
		gcsUA.Store(r.Header.Get("User-Agent"))
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"generation":"77","updated":"2026-12-20T00:00:00Z"}`)
	}))
	gcsSrv.EnableHTTP2 = true
	gcsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	gcsSrv.StartTLS()
	t.Cleanup(gcsSrv.Close)

	cfg := validConfig()
	cfg.UserAgent = wantUA
	cfg.Endpoint.URL = grpcAddr
	cfg.Endpoint.AdminURL = adminSrv.URL
	cfg.Endpoint.StorageURL = gcsSrv.URL
	cfg.Endpoint.WithoutAuthentication = true
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "unauth-adc-stripped"
	cfg.Offload.MinBytes = 64
	cfg.Offload.MaxObjectBytes = 1024 * 1024
	cfg.Write.ConnectionPoolSize = 1
	cfg.Write.EnableMultiplexing = false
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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	metaOpts, err := e.metadataClientOptions(ctx)
	if err != nil {
		t.Fatalf("metadataClientOptions() error = %v", err)
	}
	admin, err := newDestinationAdmin(ctx, cfg.Project, cfg.Dataset, metaOpts...)
	if err != nil {
		t.Fatalf("newDestinationAdmin() error = %v", err)
	}
	if _, err := admin.DatasetMetadata(ctx); err != nil {
		_ = admin.Close()
		t.Fatalf("DatasetMetadata() error = %v", err)
	}
	_ = admin.Close()

	if restHits.Load() != 1 {
		t.Fatalf("REST hits = %d, want 1", restHits.Load())
	}
	if gotCN, _ := restCN.Load().(string); gotCN != pki.clientCN {
		t.Fatalf("REST mTLS peer CN = %q, want %q", gotCN, pki.clientCN)
	}
	if gotAuth, _ := restAuth.Load().(string); gotAuth != "" {
		t.Fatalf("REST Authorization = %q, want empty", gotAuth)
	}
	if gotUA, _ := restUA.Load().(string); !strings.Contains(gotUA, wantUA) {
		t.Fatalf("REST User-Agent = %q, want substring %q", gotUA, wantUA)
	}

	if err := e.start(ctx, nil); err != nil {
		t.Fatalf("e.start() error = %v", err)
	}
	defer func() { tlsTestShutdownChecked(t, e, false) }()
	td := newTestTraces(1)
	td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("d", 256))
	if err := e.pushTraceData(ctx, td); err != nil {
		t.Fatalf("e.pushTraceData() error = %v", err)
	}

	if gcsHits.Load() != 1 {
		t.Fatalf("GCS offload hits = %d, want 1", gcsHits.Load())
	}
	if gotCN, _ := gcsCN.Load().(string); gotCN != pki.clientCN {
		t.Fatalf("GCS offload mTLS peer CN = %q, want %q", gotCN, pki.clientCN)
	}
	if gotAuth, _ := gcsAuth.Load().(string); gotAuth != "" {
		t.Fatalf("GCS offload Authorization = %q, want empty", gotAuth)
	}
	if gotUA, _ := gcsUA.Load().(string); !strings.Contains(gotUA, wantUA) {
		t.Fatalf("GCS offload User-Agent = %q, want substring %q", gotUA, wantUA)
	}

	grpcRec.mu.Lock()
	gotCount := grpcRec.appendCount
	gotCNs := append([]string(nil), grpcRec.peerCNs...)
	gotAuths := append([]string(nil), grpcRec.authHeaders...)
	gotUAs := append([]string(nil), grpcRec.userAgents...)
	grpcRec.mu.Unlock()
	if gotCount != 1 || len(gotCNs) != 1 || gotCNs[0] != pki.clientCN {
		t.Fatalf("gRPC count=%d cns=%v, want 1 and [%q]", gotCount, gotCNs, pki.clientCN)
	}
	for _, authHdr := range gotAuths {
		if authHdr != "" {
			t.Fatalf("gRPC Authorization headers = %v, want empty", gotAuths)
		}
	}
	if len(gotUAs) == 0 || !strings.Contains(gotUAs[0], wantUA) {
		t.Fatalf("gRPC User-Agents = %v, want substring %q", gotUAs, wantUA)
	}

	// Verify non-GDU universe_domain with empty endpoints and WithoutAuthentication
	// also constructs REST, Storage Write, and GCS clients without touching ADC.
	partnerCfg := validConfig()
	partnerCfg.Credentials.UniverseDomain = "partner.example"
	partnerCfg.Endpoint.WithoutAuthentication = true
	partnerCfg.Offload.Enabled = true
	partnerCfg.Offload.Bucket = "partner-unauth-bucket"
	partnerCfg.Endpoint.TLS = cfg.Endpoint.TLS
	pe := newTestSignalExporter(partnerCfg, partnerCfg.Traces.Table, schema.SpansTableSchema())
	pMetaOpts, err := pe.metadataClientOptions(ctx)
	if err != nil {
		t.Fatalf("partner metadataClientOptions() error = %v", err)
	}
	pAdmin, err := newDestinationAdmin(ctx, partnerCfg.Project, partnerCfg.Dataset, pMetaOpts...)
	if err != nil {
		t.Fatalf("partner newDestinationAdmin() error = %v", err)
	}
	_ = pAdmin.Close()
	pWriterOpts, err := pe.writerClientOptions(ctx)
	if err != nil {
		t.Fatalf("partner writerClientOptions() error = %v", err)
	}
	hermeticPartnerOpts, partnerNoDNS := appendHermeticNoDNSDialOpts(pWriterOpts)
	pWriter, err := managedwriter.NewClient(ctx, partnerCfg.Project, hermeticPartnerOpts...)
	if err != nil {
		t.Fatalf("partner managedwriter.NewClient() error = %v", err)
	}
	_ = pWriter.Close()
	partnerEps := partnerNoDNS.Endpoints()
	if len(partnerEps) == 0 {
		t.Fatal("expected hermetic gRPC resolver to intercept partner endpoint")
	}
	for _, ep := range partnerEps {
		if ep != "bigquerystorage.partner.example:443" {
			t.Fatalf("partner gRPC resolved endpoint = %q, want %q", ep, "bigquerystorage.partner.example:443")
		}
	}
	pOffOpts, err := pe.offloadClientOptions(ctx)
	if err != nil {
		t.Fatalf("partner offloadClientOptions() error = %v", err)
	}
	pStore, err := offload.NewGCSBlobStore(ctx, pOffOpts...)
	if err != nil {
		t.Fatalf("partner offload.NewGCSBlobStore() error = %v", err)
	}
	_ = pStore.Close()

	if hits := mdsHits.Load(); hits != 0 {
		t.Fatalf("ADC metadata server hits = %d, want 0", hits)
	}
}
