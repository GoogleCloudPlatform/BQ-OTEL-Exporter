// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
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
)

// testSecret marks header values in these tests. No error or formatted
// header may contain it.
const testSecret = "s3cr3t"

// capturedRequest is one request a captureReceiver saw, body as sent.
type capturedRequest struct {
	path          string
	header        http.Header
	body          []byte
	contentLength int64
}

// captureReceiver records requests and answers them with statuses in turn,
// then with 200.
type captureReceiver struct {
	mu       sync.Mutex
	statuses []int
	requests []capturedRequest
}

func (rc *captureReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rc.mu.Lock()
	n := len(rc.requests)
	rc.requests = append(rc.requests, capturedRequest{
		path: r.URL.Path, header: r.Header.Clone(), body: body, contentLength: r.ContentLength,
	})
	status := http.StatusOK
	if n < len(rc.statuses) {
		status = rc.statuses[n]
	}
	rc.mu.Unlock()
	w.WriteHeader(status)
}

func (rc *captureReceiver) snapshot() []capturedRequest {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return slices.Clone(rc.requests)
}

func testLogs(body string) plog.Logs {
	ld := plog.NewLogs()
	ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr(body)
	return ld
}

func noSleep(context.Context, time.Duration) error { return nil }

func gunzipBody(t *testing.T, body []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("request body is not gzip: %v", err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("reading the gzip request body: %v", err)
	}
	if err := zr.Close(); err != nil {
		t.Fatalf("closing the gzip request body: %v", err)
	}
	return raw
}

func logBodies(t *testing.T, raw []byte) []string {
	t.Helper()
	req := plogotlp.NewExportRequest()
	if err := req.UnmarshalProto(raw); err != nil {
		t.Fatalf("request body is not an OTLP logs request: %v", err)
	}
	var bodies []string
	rls := req.Logs().ResourceLogs()
	for i := range rls.Len() {
		sls := rls.At(i).ScopeLogs()
		for j := range sls.Len() {
			lrs := sls.At(j).LogRecords()
			for k := range lrs.Len() {
				bodies = append(bodies, lrs.At(k).Body().AsString())
			}
		}
	}
	return bodies
}

// newTestCertPEM returns a new self-signed certificate that no test server
// uses.
func newTestCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "unrelated test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func serverCertPEM(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func writeTestFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOTLPHTTPSinkSendsHeadersOnEveryAttempt(t *testing.T) {
	rc := &captureReceiver{statuses: []int{http.StatusServiceUnavailable}}
	srv := httptest.NewServer(rc)
	defer srv.Close()
	sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{Headers: []OTLPHeader{
		{Name: "Authorization", Value: "Bearer " + testSecret},
		{Name: "x-api-key", Value: "key-123"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	sink.sleep = noSleep

	if err := sink.ExportLogs(context.Background(), testLogs("hello")); err != nil {
		t.Fatalf("ExportLogs: %v", err)
	}
	reqs := rc.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("receiver saw %d requests, want 2 (a 503 and its retry)", len(reqs))
	}
	for i, req := range reqs {
		if got := req.header.Get("Authorization"); got != "Bearer "+testSecret {
			t.Errorf("request %d: Authorization = %q, want the configured value", i, got)
		}
		if got := req.header.Get("X-Api-Key"); got != "key-123" {
			t.Errorf("request %d: X-Api-Key = %q, want key-123", i, got)
		}
		if got := req.header.Get("Content-Type"); got != otlpProtobufContentType {
			t.Errorf("request %d: Content-Type = %q, want %q", i, got, otlpProtobufContentType)
		}
		if got, ok := req.header["Content-Encoding"]; ok {
			t.Errorf("request %d: Content-Encoding = %q, want none without compression", i, got)
		}
		if got := logBodies(t, req.body); !slices.Equal(got, []string{"hello"}) {
			t.Errorf("request %d: log bodies = %q, want [hello]", i, got)
		}
	}
}

func TestOTLPHTTPSinkWithoutOptionsSendsNoExtraHeaders(t *testing.T) {
	rc := &captureReceiver{}
	srv := httptest.NewServer(rc)
	defer srv.Close()
	sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	if err := sink.ExportLogs(context.Background(), testLogs("plain")); err != nil {
		t.Fatalf("ExportLogs: %v", err)
	}
	reqs := rc.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("receiver saw %d requests, want 1", len(reqs))
	}
	for _, name := range []string{"Authorization", "X-Api-Key", "Content-Encoding"} {
		if got, ok := reqs[0].header[name]; ok {
			t.Errorf("%s = %q, want the header absent", name, got)
		}
	}
}

func TestNewOTLPHTTPSinkRejectsInvalidHeaders(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers []OTLPHeader
	}{
		{"CRLF injection in value", []OTLPHeader{{Name: "Authorization", Value: testSecret + "\r\nX-Injected: 1"}}},
		{"LF in value", []OTLPHeader{{Name: "Authorization", Value: testSecret + "\nX-Injected: 1"}}},
		{"CR in value", []OTLPHeader{{Name: "Authorization", Value: testSecret + "\rmore"}}},
		{"NUL in value", []OTLPHeader{{Name: "Authorization", Value: testSecret + "\x00"}}},
		{"DEL in value", []OTLPHeader{{Name: "Authorization", Value: testSecret + "\x7f"}}},
		{"tab in value", []OTLPHeader{{Name: "Authorization", Value: testSecret + "\tmore"}}},
		{"empty value", []OTLPHeader{{Name: "Authorization", Value: ""}}},
		{"space-only value", []OTLPHeader{{Name: "Authorization", Value: "   "}}},
		{"space and tab value", []OTLPHeader{{Name: "Authorization", Value: " \t "}}},
		{"empty name", []OTLPHeader{{Name: "", Value: testSecret}}},
		{"space in name", []OTLPHeader{{Name: "X Key", Value: testSecret}}},
		{"colon in name", []OTLPHeader{{Name: "X-Key:", Value: testSecret}}},
		{"CRLF in name", []OTLPHeader{{Name: "X-Key\r\nX-Injected", Value: testSecret}}},
		{"non-ASCII name", []OTLPHeader{{Name: "X-Ké", Value: testSecret}}},
		{"reserved Content-Type", []OTLPHeader{{Name: "content-type", Value: testSecret}}},
		{"reserved Content-Encoding", []OTLPHeader{{Name: "Content-Encoding", Value: testSecret}}},
		{"reserved Content-Length", []OTLPHeader{{Name: "CONTENT-LENGTH", Value: testSecret}}},
		{"reserved Transfer-Encoding", []OTLPHeader{{Name: "Transfer-Encoding", Value: testSecret}}},
		{"reserved Host", []OTLPHeader{{Name: "Host", Value: testSecret}}},
		{"reserved Connection", []OTLPHeader{{Name: "Connection", Value: testSecret}}},
		{"reserved Accept-Encoding", []OTLPHeader{{Name: "accept-encoding", Value: testSecret}}},
		{"duplicate differing in case", []OTLPHeader{{Name: "X-Api-Key", Value: "a"}, {Name: "x-api-key", Value: testSecret}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink, err := NewOTLPHTTPSink("http://127.0.0.1:4318", OTLPHTTPSinkOptions{Headers: tc.headers})
			if err == nil {
				sink.Close()
				t.Fatal("NewOTLPHTTPSink accepted the headers, want an error")
			}
			if strings.Contains(err.Error(), testSecret) {
				t.Fatalf("error %q quotes a header value", err)
			}
		})
	}
}

func TestParseOTLPHeaders(t *testing.T) {
	env := map[string]string{
		"API_KEY":    "key-from-env",
		"TOKEN":      "tok",
		"_UNDER1":    "u1",
		"NESTED":     "${TOKEN}",
		"EMPTY":      "",
		"WITH_BREAK": testSecret + "\n",
	}
	lookup := func(name string) (string, bool) {
		v, ok := env[name]
		return v, ok
	}

	t.Run("valid", func(t *testing.T) {
		got, err := ParseOTLPHeaders([]string{
			"Authorization=Bearer abc=def==",
			"X-Scope-OrgID= \ttenant-1 ",
			"x-api-key=${env:API_KEY}",
			"X-Mixed=pre-${TOKEN}-${_UNDER1}-post",
			"X-Not-Rescanned=${NESTED}",
			"X-Dollar=cost$5 and $TOKEN",
		}, lookup)
		if err != nil {
			t.Fatalf("ParseOTLPHeaders: %v", err)
		}
		want := []OTLPHeader{
			{Name: "Authorization", Value: "Bearer abc=def=="},
			{Name: "X-Scope-OrgID", Value: "tenant-1"},
			{Name: "x-api-key", Value: "key-from-env"},
			{Name: "X-Mixed", Value: "pre-tok-u1-post"},
			{Name: "X-Not-Rescanned", Value: "${TOKEN}"},
			{Name: "X-Dollar", Value: "cost$5 and $TOKEN"},
		}
		if !slices.Equal(got, want) {
			// OTLPHeader redacts its value when formatted, so compare by field.
			for i := range min(len(got), len(want)) {
				if got[i] != want[i] {
					t.Errorf("header %d = %s:%q, want %s:%q", i, got[i].Name, got[i].Value, want[i].Name, want[i].Value)
				}
			}
			t.Fatalf("got %d headers, want %d", len(got), len(want))
		}
	})

	t.Run("no headers", func(t *testing.T) {
		got, err := ParseOTLPHeaders(nil, lookup)
		if err != nil || len(got) != 0 {
			t.Fatalf("ParseOTLPHeaders(nil) = %v, %v, want no headers and no error", got, err)
		}
	})

	for _, tc := range []struct {
		name     string
		specs    []string
		wantText string
	}{
		{"no equals sign", []string{"Authorization: Bearer " + testSecret}, "want Name=Value"},
		{"empty name", []string{"=" + testSecret}, "not a valid HTTP header name"},
		{"space in name", []string{"Bad Name=" + testSecret}, "not a valid HTTP header name"},
		{"colon form with equals in value", []string{"Authorization: Bearer " + testSecret + "="}, "not a valid HTTP header name"},
		{"empty value", []string{"Authorization="}, "the value is empty"},
		{"blank value", []string{"Authorization= \t "}, "the value is empty"},
		{"CRLF injection", []string{"Authorization=Bearer " + testSecret + "\r\nX-Injected: 1"}, "control character"},
		{"LF injection", []string{"Authorization=Bearer " + testSecret + "\nX-Injected: 1"}, "control character"},
		{"line break from the environment", []string{"Authorization=Bearer ${WITH_BREAK}"}, "control character"},
		{"unset variable", []string{"Authorization=Bearer " + testSecret + "${UNSET_VARIABLE}"}, "environment variable UNSET_VARIABLE is not set or is empty"},
		{"empty variable", []string{"Authorization=Bearer " + testSecret + "${env:EMPTY}"}, "environment variable EMPTY is not set or is empty"},
		{"unterminated reference", []string{"Authorization=" + testSecret + "${TOKEN"}, "unterminated"},
		{"empty reference", []string{"Authorization=" + testSecret + "${}"}, "malformed"},
		{"empty env reference", []string{"Authorization=" + testSecret + "${env:}"}, "malformed"},
		{"reference starting with a digit", []string{"Authorization=" + testSecret + "${1TOKEN}"}, "malformed"},
		{"reference with a default", []string{"Authorization=" + testSecret + "${TOKEN:-fallback}"}, "malformed"},
		{"reference with another scheme", []string{"Authorization=" + testSecret + "${file:/etc/passwd}"}, "malformed"},
		{"reserved header", []string{"Content-Type=" + testSecret}, "the sink sets this header itself"},
		{"duplicate header", []string{"X-Api-Key=a", "x-api-key=" + testSecret}, "given more than once"},
		{"second header invalid", []string{"X-Api-Key=a", "no-equals-" + testSecret}, "header 2: want Name=Value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseOTLPHeaders(tc.specs, lookup)
			if err == nil {
				t.Fatalf("ParseOTLPHeaders accepted %d header(s), want an error", len(got))
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error %q, want it to contain %q", err, tc.wantText)
			}
			if strings.Contains(err.Error(), testSecret) {
				t.Errorf("error %q quotes a header value", err)
			}
		})
	}

	t.Run("nil lookup rejects a reference", func(t *testing.T) {
		if _, err := ParseOTLPHeaders([]string{"Authorization=${TOKEN}"}, nil); err == nil {
			t.Fatal("ParseOTLPHeaders expanded a reference without a lookup function")
		}
		got, err := ParseOTLPHeaders([]string{"Authorization=literal"}, nil)
		if err != nil || len(got) != 1 || got[0].Value != "literal" {
			t.Fatalf("ParseOTLPHeaders without references and lookup failed: %v", err)
		}
	})
}

func TestOTLPHeaderFormattingRedactsValue(t *testing.T) {
	h := OTLPHeader{Name: "Authorization", Value: "Bearer " + testSecret}
	const want = "Authorization=[REDACTED]"
	if got := h.String(); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	hexSecret := hex.EncodeToString([]byte(testSecret))
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%T %[1]v"} {
		for name, arg := range map[string]any{
			"value":   h,
			"pointer": &h,
			"slice":   []OTLPHeader{h},
			"struct":  struct{ H OTLPHeader }{h},
			"options": OTLPHTTPSinkOptions{Headers: []OTLPHeader{h}},
		} {
			got := fmt.Sprintf(verb, arg)
			if strings.Contains(got, testSecret) || strings.Contains(strings.ToLower(got), hexSecret) {
				t.Errorf("Sprintf(%q, %s) = %q, want the value redacted", verb, name, got)
			}
		}
	}
	if got := fmt.Errorf("sending %v: %w", h, errors.New("boom")).Error(); strings.Contains(got, testSecret) || !strings.Contains(got, want) {
		t.Errorf("error text %q, want it to hold %q and no value", got, want)
	}
	encoded, err := json.Marshal([]OTLPHeader{h})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), testSecret) {
		t.Errorf("JSON %s holds the header value", encoded)
	}
}

func TestOTLPHTTPSinkFormattingRedactsHeaders(t *testing.T) {
	sink, err := NewOTLPHTTPSink("https://collector.example.com:4318", OTLPHTTPSinkOptions{
		Headers: []OTLPHeader{{Name: "Authorization", Value: "Bearer " + testSecret}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	hexSecret := hex.EncodeToString([]byte(testSecret))
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%T %[1]v"} {
		got := fmt.Sprintf(verb, sink)
		if strings.Contains(got, testSecret) || strings.Contains(strings.ToLower(got), hexSecret) {
			t.Errorf("Sprintf(%q, sink) = %q, want header value redacted", verb, got)
		}
	}
	if got := sink.String(); !strings.Contains(got, "Authorization=[REDACTED]") || strings.Contains(got, testSecret) {
		t.Errorf("sink.String() = %q, want redacted header summary", got)
	}
	if got := (*OTLPHTTPSink)(nil).String(); got != "<nil>" {
		t.Errorf("(*OTLPHTTPSink)(nil).String() = %q, want <nil>", got)
	}
}

func TestOTLPTLSConfigPinsTLS12Floor(t *testing.T) {
	pool := x509.NewCertPool()
	otherPool := x509.NewCertPool()
	for _, tc := range []struct {
		name string
		base *tls.Config
		want uint16
	}{
		{"no base config", nil, tls.VersionTLS12},
		{"base without a floor", &tls.Config{}, tls.VersionTLS12},
		{"base with a lower floor", &tls.Config{MinVersion: tls.VersionTLS10}, tls.VersionTLS12},
		{"base with a TLS 1.1 floor", &tls.Config{MinVersion: tls.VersionTLS11}, tls.VersionTLS12},
		{"base with the same floor", &tls.Config{MinVersion: tls.VersionTLS12}, tls.VersionTLS12},
		{"base with a higher floor", &tls.Config{MinVersion: tls.VersionTLS13}, tls.VersionTLS13},
		{"base with insecure and RootCAs overridden by opts", &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, RootCAs: otherPool}, tls.VersionTLS12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var baseFloor uint16
			if tc.base != nil {
				baseFloor = tc.base.MinVersion
			}
			for _, opts := range []OTLPHTTPSinkOptions{{}, {RootCAs: pool}, {InsecureSkipVerify: true}} {
				cfg := otlpTLSConfig(tc.base, opts)
				if cfg.MinVersion != tc.want {
					t.Errorf("MinVersion = %#x, want %#x (opts %+v)", cfg.MinVersion, tc.want, opts)
				}
				if cfg.InsecureSkipVerify != opts.InsecureSkipVerify {
					t.Errorf("InsecureSkipVerify = %v, want %v", cfg.InsecureSkipVerify, opts.InsecureSkipVerify)
				}
				if opts.RootCAs != nil && cfg.RootCAs != pool {
					t.Error("RootCAs is not the configured pool")
				}
				if opts.RootCAs == nil && cfg.RootCAs != nil {
					t.Error("RootCAs is set, want the system roots")
				}
				if cfg == tc.base {
					t.Error("otlpTLSConfig returned the base config itself, want a copy")
				}
			}
			if tc.base != nil && tc.base.MinVersion != baseFloor {
				t.Errorf("base MinVersion changed from %#x to %#x", baseFloor, tc.base.MinVersion)
			}
		})
	}
}

func TestNewOTLPHTTPSinkSetsExplicitTLS12Floor(t *testing.T) {
	pool := x509.NewCertPool()
	for _, tc := range []struct {
		name     string
		endpoint string
		opts     OTLPHTTPSinkOptions
	}{
		{"http endpoint", "http://127.0.0.1:4318", OTLPHTTPSinkOptions{}},
		{"https endpoint", "https://collector.example.com:4318", OTLPHTTPSinkOptions{}},
		{"custom CA", "https://collector.example.com:4318", OTLPHTTPSinkOptions{RootCAs: pool}},
		{"loopback without verification", "https://127.0.0.1:4318", OTLPHTTPSinkOptions{InsecureSkipVerify: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink, err := NewOTLPHTTPSink(tc.endpoint, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			cfg := sink.transport.TLSClientConfig
			if cfg == nil {
				t.Fatal("TLSClientConfig = nil, want an explicit TLS 1.2 floor")
			}
			if cfg.MinVersion != tls.VersionTLS12 {
				t.Errorf("MinVersion = %#x, want %#x (TLS 1.2)", cfg.MinVersion, tls.VersionTLS12)
			}
			if cfg.InsecureSkipVerify != tc.opts.InsecureSkipVerify {
				t.Errorf("InsecureSkipVerify = %v, want %v", cfg.InsecureSkipVerify, tc.opts.InsecureSkipVerify)
			}
			if (cfg.RootCAs != nil) != (tc.opts.RootCAs != nil) {
				t.Errorf("RootCAs set = %v, want %v", cfg.RootCAs != nil, tc.opts.RootCAs != nil)
			}
			if sink.client.Transport != sink.transport {
				t.Error("the sink's client does not use the configured transport")
			}
		})
	}
}

func TestNewOTLPHTTPSinkTLSOptionGuards(t *testing.T) {
	pool := x509.NewCertPool()
	authHeaders := []OTLPHeader{{Name: "Authorization", Value: "Bearer " + testSecret}}
	for _, tc := range []struct {
		name     string
		endpoint string
		opts     OTLPHTTPSinkOptions
		wantText string
	}{
		{"skip verification with a CA bundle", "https://127.0.0.1:4318", OTLPHTTPSinkOptions{InsecureSkipVerify: true, RootCAs: pool}, "cannot be combined"},
		{"CA bundle with http", "http://127.0.0.1:4318", OTLPHTTPSinkOptions{RootCAs: pool}, "needs an https endpoint"},
		{"skip verification with http", "http://127.0.0.1:4318", OTLPHTTPSinkOptions{InsecureSkipVerify: true}, "needs an https endpoint"},
		{"skip verification for a remote name", "https://collector.example.com:4318", OTLPHTTPSinkOptions{InsecureSkipVerify: true}, "loopback"},
		{"skip verification for a remote IPv4", "https://192.0.2.10:4318", OTLPHTTPSinkOptions{InsecureSkipVerify: true}, "loopback"},
		{"skip verification for a remote IPv6", "https://[2001:db8::1]:4318", OTLPHTTPSinkOptions{InsecureSkipVerify: true}, "loopback"},
		{"skip verification for the unspecified address", "https://0.0.0.0:4318", OTLPHTTPSinkOptions{InsecureSkipVerify: true}, "loopback"},
		{"skip verification for a localhost look-alike suffix", "https://localhost.example.com", OTLPHTTPSinkOptions{InsecureSkipVerify: true}, "loopback"},
		{"skip verification for a localhost look-alike prefix", "https://127.0.0.1.example.com", OTLPHTTPSinkOptions{InsecureSkipVerify: true}, "loopback"},
		{"skip verification with loopback only in userinfo", "https://localhost@collector.example.com", OTLPHTTPSinkOptions{InsecureSkipVerify: true}, "user information is not permitted"},
		{"headers over plain http to a remote name", "http://collector.example.com:4318", OTLPHTTPSinkOptions{Headers: authHeaders}, "need an https endpoint or a loopback host"},
		{"headers over plain http to a remote IPv4", "http://192.0.2.10:4318", OTLPHTTPSinkOptions{Headers: authHeaders}, "need an https endpoint or a loopback host"},
		{"headers over plain http to a remote IPv6", "http://[2001:db8::1]:4318", OTLPHTTPSinkOptions{Headers: authHeaders}, "need an https endpoint or a loopback host"},
		{"headers over plain http to the unspecified address", "http://0.0.0.0:4318", OTLPHTTPSinkOptions{Headers: authHeaders}, "need an https endpoint or a loopback host"},
		{"headers over plain http to a localhost look-alike", "http://localhost.example.com:4318", OTLPHTTPSinkOptions{Headers: authHeaders}, "need an https endpoint or a loopback host"},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			sink, err := NewOTLPHTTPSink(tc.endpoint, tc.opts)
			if err == nil {
				sink.Close()
				t.Fatal("NewOTLPHTTPSink accepted the options, want an error")
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error %q, want it to contain %q", err, tc.wantText)
			}
			if strings.Contains(err.Error(), testSecret) {
				t.Errorf("error %q quotes a header value", err)
			}
		})
	}
	for _, endpoint := range []string{
		"https://localhost:4318", "https://LOCALHOST", "https://127.0.0.1:4318",
		"https://127.8.9.10", "https://[::1]:4318", "https://[::ffff:127.0.0.1]:4318",
	} {
		t.Run("accepts "+endpoint, func(t *testing.T) {
			sink, err := NewOTLPHTTPSink(endpoint, OTLPHTTPSinkOptions{InsecureSkipVerify: true})
			if err != nil {
				t.Fatalf("NewOTLPHTTPSink: %v", err)
			}
			sink.Close()
		})
	}
}

func TestLoopbackOnlyControl(t *testing.T) {
	for _, address := range []string{"127.0.0.1:443", "127.200.3.4:8443", "[::1]:443", "[::ffff:127.0.0.1]:443"} {
		if err := loopbackOnlyControl("tcp", address, nil); err != nil {
			t.Errorf("loopbackOnlyControl(%q) = %v, want nil", address, err)
		}
	}
	for _, address := range []string{
		"192.0.2.10:443", "10.0.0.1:443", "0.0.0.0:443", "[2001:db8::1]:443", "[::]:443",
		"[::ffff:192.0.2.10]:443", "localhost:443", "127.0.0.1", "",
	} {
		if err := loopbackOnlyControl("tcp", address, nil); err == nil {
			t.Errorf("loopbackOnlyControl(%q) = nil, want an error", address)
		}
	}
}

func TestOTLPHTTPSinkTLS(t *testing.T) {
	rc := &captureReceiver{}
	srv := httptest.NewUnstartedServer(rc)
	// The server discards the handshake errors the failing subtests cause.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	caPool, err := LoadOTLPCAFile(writeTestFile(t, "ca.pem", serverCertPEM(srv)))
	if err != nil {
		t.Fatalf("LoadOTLPCAFile: %v", err)
	}
	otherPool, err := LoadOTLPCAFile(writeTestFile(t, "other.pem", newTestCertPEM(t)))
	if err != nil {
		t.Fatalf("LoadOTLPCAFile: %v", err)
	}

	export := func(t *testing.T, opts OTLPHTTPSinkOptions, body string) error {
		t.Helper()
		opts.MaxAttempts = 1
		sink, err := NewOTLPHTTPSink(srv.URL, opts)
		if err != nil {
			t.Fatalf("NewOTLPHTTPSink: %v", err)
		}
		defer sink.Close()
		return sink.ExportLogs(context.Background(), testLogs(body))
	}
	sawBody := func(body string) bool {
		for _, req := range rc.snapshot() {
			if slices.Contains(logBodies(t, req.body), body) {
				return true
			}
		}
		return false
	}

	t.Run("system roots reject the test certificate", func(t *testing.T) {
		err := export(t, OTLPHTTPSinkOptions{}, "system-roots")
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) {
			t.Fatalf("ExportLogs = %v, want an unknown-authority error", err)
		}
		if sawBody("system-roots") {
			t.Fatal("the receiver got a batch over an unverified connection")
		}
	})
	t.Run("an unrelated CA rejects the test certificate", func(t *testing.T) {
		err := export(t, OTLPHTTPSinkOptions{RootCAs: otherPool}, "other-ca")
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) {
			t.Fatalf("ExportLogs = %v, want an unknown-authority error", err)
		}
		if sawBody("other-ca") {
			t.Fatal("the receiver got a batch over an unverified connection")
		}
	})
	t.Run("the custom CA verifies the receiver", func(t *testing.T) {
		if err := export(t, OTLPHTTPSinkOptions{RootCAs: caPool}, "custom-ca"); err != nil {
			t.Fatalf("ExportLogs: %v", err)
		}
		if !sawBody("custom-ca") {
			t.Fatal("the receiver did not get the batch")
		}
	})
	t.Run("loopback without verification", func(t *testing.T) {
		if err := export(t, OTLPHTTPSinkOptions{InsecureSkipVerify: true}, "insecure-loopback"); err != nil {
			t.Fatalf("ExportLogs: %v", err)
		}
		if !sawBody("insecure-loopback") {
			t.Fatal("the receiver did not get the batch")
		}
	})
	t.Run("a sink without verification dials loopback only", func(t *testing.T) {
		sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Close()
		// The control function refuses the address before any packet is
		// sent, so this never reaches the documentation-only network. The
		// deadline only bounds a run in which the guard is missing.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := sink.transport.DialContext(ctx, "tcp", "192.0.2.10:443")
		if err == nil {
			_ = conn.Close()
			t.Fatal("DialContext connected to a non-loopback address")
		}
		if !strings.Contains(err.Error(), "not a loopback address") {
			t.Fatalf("DialContext error = %v, want the loopback guard's refusal", err)
		}
	})
}

func TestNewOTLPHTTPSinkRejectsUserInfo(t *testing.T) {
	for _, endpoint := range []string{
		"http://operator:" + testSecret + "@127.0.0.1:4318",
		"https://operator:" + testSecret + "@collector.example.com:4318",
		"https://" + testSecret + "@collector.example.com",
		"https://:" + testSecret + "@collector.example.com",
		"https://@collector.example.com",
		"ftp://operator:" + testSecret + "@collector.example.com",
		"https://operator:" + testSecret + "@collector.example.com/?query=1",
		"alice:" + testSecret + "@otel.example.com:4318",
		"https:alice:" + testSecret + "@otel.example.com:4318",
		"alice@" + testSecret + ".otel.example.com",
		"https://otel.example.com:4318/alice:" + testSecret + "@path",
	} {
		sink, err := NewOTLPHTTPSink(endpoint, OTLPHTTPSinkOptions{})
		if err == nil {
			sink.Close()
			t.Errorf("NewOTLPHTTPSink(%q) succeeded, want user information rejected", endpoint)
			continue
		}
		if !strings.Contains(err.Error(), "user information is not permitted") {
			t.Errorf("NewOTLPHTTPSink(%q) error = %q, want the user-information error", endpoint, err)
		}
		if strings.Contains(err.Error(), testSecret) || strings.Contains(err.Error(), "operator") || strings.Contains(err.Error(), "alice") {
			t.Errorf("error %q quotes the URL's user information", err)
		}
	}

	for _, endpoint := range []string{
		"https://otel.example.com:4318/v1/logs?token=" + testSecret + "#frag",
		"https://otel.example.com:4318/v1/logs?" + testSecret,
		"https://otel.example.com:4318/v1/logs#" + testSecret,
		"ftp://" + testSecret + ".example.com:4318",
		"https:///v1/" + testSecret,
	} {
		sink, err := NewOTLPHTTPSink(endpoint, OTLPHTTPSinkOptions{})
		if err == nil {
			sink.Close()
			t.Errorf("NewOTLPHTTPSink(%q) succeeded, want an error", endpoint)
			continue
		}
		if strings.Contains(err.Error(), testSecret) {
			t.Errorf("error %q quotes part of the untrusted URL", err)
		}
	}

	// A URL that does not parse may hold a password too, so its error must
	// not quote it either.
	for _, endpoint := range []string{
		"https://operator:" + testSecret + "@collector.example.com:port",
		"https://operator:" + testSecret + "@[::1",
		"https://operator:" + testSecret + "@collector example.com",
		"http://operator:" + testSecret + "%zz@127.0.0.1:4318",
		"alice@" + testSecret + ".otel.example.com:4318",
	} {
		sink, err := NewOTLPHTTPSink(endpoint, OTLPHTTPSinkOptions{})
		if err == nil {
			sink.Close()
			t.Errorf("NewOTLPHTTPSink(%q) succeeded, want an error", endpoint)
			continue
		}
		if strings.Contains(err.Error(), testSecret) || strings.Contains(err.Error(), "operator") {
			t.Errorf("error %q quotes the URL's user information", err)
		}
	}
}

func TestOTLPLoopbackOnlyPolicy(t *testing.T) {
	headers := []OTLPHeader{{Name: "Authorization", Value: "Bearer " + testSecret}}
	for _, tc := range []struct {
		name     string
		endpoint string
		opts     OTLPHTTPSinkOptions
		want     bool
	}{
		{"plain http without headers", "http://collector.example.com:4318", OTLPHTTPSinkOptions{}, false},
		{"loopback http without headers", "http://127.0.0.1:4318", OTLPHTTPSinkOptions{}, false},
		{"https without headers", "https://collector.example.com:4318", OTLPHTTPSinkOptions{}, false},
		{"https with headers", "https://collector.example.com:4318", OTLPHTTPSinkOptions{Headers: headers}, false},
		{"loopback https with headers", "https://localhost:4318", OTLPHTTPSinkOptions{Headers: headers}, false},
		{"https with a custom CA and headers", "https://collector.example.com:4318", OTLPHTTPSinkOptions{Headers: headers, RootCAs: x509.NewCertPool()}, false},
		{"loopback http with headers", "http://localhost:4318", OTLPHTTPSinkOptions{Headers: headers}, true},
		{"loopback IPv4 http with headers", "http://127.0.0.1:4318", OTLPHTTPSinkOptions{Headers: headers}, true},
		{"loopback IPv6 http with headers", "http://[::1]:4318", OTLPHTTPSinkOptions{Headers: headers}, true},
		{"upper-case loopback http with headers", "http://LOCALHOST:4318", OTLPHTTPSinkOptions{Headers: headers}, true},
		{"loopback https without verification", "https://localhost:4318", OTLPHTTPSinkOptions{InsecureSkipVerify: true}, true},
		{"upper-case loopback https without verification", "https://LOCALHOST:4318", OTLPHTTPSinkOptions{InsecureSkipVerify: true}, true},
		{"loopback https without verification and with headers", "https://127.0.0.1:4318", OTLPHTTPSinkOptions{InsecureSkipVerify: true, Headers: headers}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheme, _, _ := strings.Cut(tc.endpoint, "://")
			if got := otlpLoopbackOnly(scheme, tc.opts); got != tc.want {
				t.Errorf("otlpLoopbackOnly = %v, want %v", got, tc.want)
			}
			sink, err := NewOTLPHTTPSink(tc.endpoint, tc.opts)
			if err != nil {
				t.Fatalf("NewOTLPHTTPSink: %v", err)
			}
			defer sink.Close()
			if tc.want != (sink.transport.Proxy == nil) {
				t.Errorf("transport has no proxy function = %v, want %v", sink.transport.Proxy == nil, tc.want)
			}
			if !tc.want {
				return
			}
			// The control function refuses the address before any packet is
			// sent. The deadline only bounds a run in which the guard is
			// missing.
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			conn, err := sink.transport.DialContext(ctx, "tcp", "192.0.2.10:443")
			if err == nil {
				_ = conn.Close()
				t.Fatal("DialContext connected to a non-loopback address")
			}
			if !strings.Contains(err.Error(), "not a loopback address") {
				t.Fatalf("DialContext error = %v, want the loopback guard's refusal", err)
			}
		})
	}
}

// proxyChildEnv marks the child process of
// TestOTLPHTTPSinkLoopbackOnlyIgnoresProxyEnv.
const proxyChildEnv = "QUARANTINEREPLAY_TEST_PROXY_CHILD"

// TestOTLPHTTPSinkLoopbackOnlyIgnoresProxyEnv checks that a loopback-only
// sink reaches its receiver directly although HTTPS_PROXY and HTTP_PROXY
// name a proxy. net/http reads those variables once per process, so the
// sinks run in a child process that starts with them set. The endpoints
// spell the host "LOCALHOST", which the environment's proxy rules do not
// exempt the way they exempt "localhost".
func TestOTLPHTTPSinkLoopbackOnlyIgnoresProxyEnv(t *testing.T) {
	if os.Getenv(proxyChildEnv) != "" {
		runProxyEnvChild(t)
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
		http.Error(w, "the proxy must not be used", http.StatusBadGateway)
	}))
	defer proxy.Close()

	cmd := exec.Command(os.Args[0], "-test.run=^TestOTLPHTTPSinkLoopbackOnlyIgnoresProxyEnv$", "-test.count=1")
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(name) {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "REQUEST_METHOD":
		default:
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, proxyChildEnv+"=1", "HTTP_PROXY="+proxy.URL, "HTTPS_PROXY="+proxy.URL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child process failed: %v\n%s", err, out)
	}
	for _, marker := range []string{"proxy-child: environment proxy in effect", "proxy-child: unverified https direct", "proxy-child: http with headers direct"} {
		if !strings.Contains(string(out), marker) {
			t.Errorf("child output lacks %q, so that check did not run:\n%s", marker, out)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(proxied) != 0 {
		t.Fatalf("the proxy saw requests %q, want a loopback-only sink to bypass it", proxied)
	}
}

func runProxyEnvChild(t *testing.T) {
	// Without this, a child whose environment was not picked up would pass
	// without testing anything.
	for _, target := range []string{"https://LOCALHOST:4318/v1/logs", "http://LOCALHOST:4318/v1/logs"} {
		req, err := http.NewRequest(http.MethodPost, target, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		proxyURL, err := http.ProxyFromEnvironment(req)
		if err != nil || proxyURL == nil {
			t.Fatalf("ProxyFromEnvironment(%s) = %v, %v, want the environment's proxy", target, proxyURL, err)
		}
	}
	fmt.Println("proxy-child: environment proxy in effect")

	upperHost := func(serverURL string) string {
		return strings.Replace(serverURL, "127.0.0.1", "LOCALHOST", 1)
	}

	tlsReceiver := &captureReceiver{}
	tlsSrv := httptest.NewTLSServer(tlsReceiver)
	defer tlsSrv.Close()
	insecure, err := NewOTLPHTTPSink(upperHost(tlsSrv.URL), OTLPHTTPSinkOptions{InsecureSkipVerify: true, MaxAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer insecure.Close()
	if err := insecure.ExportLogs(context.Background(), testLogs("direct-https")); err != nil {
		t.Fatalf("ExportLogs over unverified https: %v", err)
	}
	if reqs := tlsReceiver.snapshot(); len(reqs) != 1 || !slices.Equal(logBodies(t, reqs[0].body), []string{"direct-https"}) {
		t.Fatalf("the https receiver saw %d requests, want the batch", len(reqs))
	}
	fmt.Println("proxy-child: unverified https direct")

	plainReceiver := &captureReceiver{}
	plainSrv := httptest.NewServer(plainReceiver)
	defer plainSrv.Close()
	withHeaders, err := NewOTLPHTTPSink(upperHost(plainSrv.URL), OTLPHTTPSinkOptions{
		Headers:     []OTLPHeader{{Name: "Authorization", Value: "Bearer " + testSecret}},
		MaxAttempts: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer withHeaders.Close()
	if err := withHeaders.ExportLogs(context.Background(), testLogs("direct-http")); err != nil {
		t.Fatalf("ExportLogs over http with headers: %v", err)
	}
	reqs := plainReceiver.snapshot()
	if len(reqs) != 1 || reqs[0].header.Get("Authorization") != "Bearer "+testSecret {
		t.Fatalf("the http receiver saw %d requests, want the batch with its header", len(reqs))
	}
	fmt.Println("proxy-child: http with headers direct")
}

func TestLoadOTLPCAFile(t *testing.T) {
	certA := newTestCertPEM(t)
	certB := newTestCertPEM(t)
	certC := newTestCertPEM(t)
	// damagedB keeps certB's boundary lines but holds a character that is
	// not base64, so its block cannot be decoded.
	damagedB := bytes.Replace(certB, []byte("\n"), []byte("\n!!!!"), 1)
	beginLine, afterBegin, _ := bytes.Cut(certB, []byte("\n"))
	endLine := []byte("-----END CERTIFICATE-----\n")
	if !bytes.HasPrefix(beginLine, []byte("-----BEGIN CERTIFICATE-----")) || !bytes.HasSuffix(certB, endLine) {
		t.Fatalf("unexpected PEM layout: %q", certB)
	}
	missingBeginB := afterBegin
	missingEndB := bytes.TrimSuffix(certB, endLine)
	parse := func(t *testing.T, certPEM []byte) *x509.Certificate {
		t.Helper()
		block, _ := pem.Decode(certPEM)
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a real key")})
	badDER := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")})

	t.Run("bundle with comments", func(t *testing.T) {
		bundle := slices.Concat([]byte("# first CA\n"), certA, []byte("\n# second CA\n"), certB, []byte("\n# end of bundle\n"))
		got, err := LoadOTLPCAFile(writeTestFile(t, "bundle.pem", bundle))
		if err != nil {
			t.Fatalf("LoadOTLPCAFile: %v", err)
		}
		want := x509.NewCertPool()
		want.AddCert(parse(t, certA))
		want.AddCert(parse(t, certB))
		if !got.Equal(want) {
			t.Fatal("the loaded pool does not hold exactly the two bundle certificates")
		}
	})

	for _, tc := range []struct {
		name     string
		data     []byte
		wantText string
	}{
		{"empty file", nil, "no PEM certificates found"},
		{"whitespace only", []byte(" \n\t\n"), "no PEM certificates found"},
		{"not PEM", []byte("this is not a certificate\n"), "no PEM certificates found"},
		{"DER instead of PEM", parse(t, certA).Raw, "no PEM certificates found"},
		{"private key only", key, `"PRIVATE KEY", want CERTIFICATE`},
		{"certificate then private key", slices.Concat(certA, key), `PEM block 2 is "PRIVATE KEY"`},
		{"certificate block that is not DER", badDER, "certificate 1"},
		{"valid certificate then a broken one", slices.Concat(certA, badDER), "certificate 2"},
		{"valid certificate then a truncated block", slices.Concat(certA, certB[:len(certB)-40]), "malformed PEM block after certificate 1"},
		{"truncated block only", certA[:len(certA)-40], "malformed PEM block"},
		{"undecodable block between two certificates", slices.Concat(certA, damagedB, certC), "malformed PEM block"},
		{"undecodable block before a certificate", slices.Concat(damagedB, certC), "malformed PEM block"},
		{"undecodable block after a certificate", slices.Concat(certA, damagedB), "malformed PEM block"},
		{"block without its begin line between two certificates", slices.Concat(certA, missingBeginB, certC), "malformed PEM block"},
		{"block without its end line between two certificates", slices.Concat(certA, missingEndB, certC), "malformed PEM block"},
		{"block without its begin line after a certificate", slices.Concat(certA, missingBeginB), "malformed PEM block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, err := LoadOTLPCAFile(writeTestFile(t, "ca.pem", tc.data))
			if err == nil || pool != nil {
				t.Fatalf("LoadOTLPCAFile = %v, %v, want no pool and an error", pool, err)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error %q, want it to contain %q", err, tc.wantText)
			}
		})
	}

	t.Run("missing file", func(t *testing.T) {
		pool, err := LoadOTLPCAFile(filepath.Join(t.TempDir(), "absent.pem"))
		if !errors.Is(err, os.ErrNotExist) || pool != nil {
			t.Fatalf("LoadOTLPCAFile = %v, %v, want no pool and a not-exist error", pool, err)
		}
	})

	t.Run("directory rejected", func(t *testing.T) {
		pool, err := LoadOTLPCAFile(t.TempDir())
		if err == nil || pool != nil || !strings.Contains(err.Error(), "is a directory") {
			t.Fatalf("LoadOTLPCAFile(dir) = %v, %v, want directory error", pool, err)
		}
	})

	t.Run("non-regular file rejected", func(t *testing.T) {
		info, err := os.Stat(os.DevNull)
		if err != nil || info.Mode().IsRegular() {
			t.Skip("os.DevNull unavailable as non-regular device")
		}
		pool, err := LoadOTLPCAFile(os.DevNull)
		if err == nil || pool != nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("LoadOTLPCAFile(%s) = %v, %v, want non-regular file error", os.DevNull, pool, err)
		}
	})

	t.Run("oversized CA file rejected", func(t *testing.T) {
		huge := slices.Concat(bytes.Repeat([]byte("# comment\n"), (1<<20)/10+10), certA)
		pool, err := LoadOTLPCAFile(writeTestFile(t, "huge.pem", huge))
		if err == nil || pool != nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("LoadOTLPCAFile(huge) = %v, %v, want exceeds maximum size error", pool, err)
		}
	})
}

func TestOTLPHTTPSinkGzipCompression(t *testing.T) {
	// A repetitive payload, so that the compressed body is clearly smaller.
	logBody := strings.Repeat("quarantined log line ", 200)

	t.Run("gzip compresses every attempt", func(t *testing.T) {
		rc := &captureReceiver{statuses: []int{http.StatusServiceUnavailable}}
		srv := httptest.NewServer(rc)
		defer srv.Close()
		sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{Compression: OTLPCompressionGzip})
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Close()
		sink.sleep = noSleep
		if err := sink.ExportLogs(context.Background(), testLogs(logBody)); err != nil {
			t.Fatalf("ExportLogs: %v", err)
		}
		plain, err := plogotlp.NewExportRequestFromLogs(testLogs(logBody)).MarshalProto()
		if err != nil {
			t.Fatal(err)
		}
		reqs := rc.snapshot()
		if len(reqs) != 2 {
			t.Fatalf("receiver saw %d requests, want 2 (a 503 and its retry)", len(reqs))
		}
		for i, req := range reqs {
			if got := req.header.Values("Content-Encoding"); !slices.Equal(got, []string{"gzip"}) {
				t.Errorf("request %d: Content-Encoding = %q, want [gzip]", i, got)
			}
			if got := req.header.Get("Content-Type"); got != otlpProtobufContentType {
				t.Errorf("request %d: Content-Type = %q, want %q", i, got, otlpProtobufContentType)
			}
			if len(req.body) < 2 || req.body[0] != 0x1f || req.body[1] != 0x8b {
				t.Fatalf("request %d: body does not start with the gzip magic bytes", i)
			}
			if req.contentLength != int64(len(req.body)) {
				t.Errorf("request %d: Content-Length = %d, want the compressed size %d", i, req.contentLength, len(req.body))
			}
			if len(req.body) >= len(plain) {
				t.Errorf("request %d: compressed body is %d bytes, want fewer than the %d uncompressed", i, len(req.body), len(plain))
			}
			if got := gunzipBody(t, req.body); !bytes.Equal(got, plain) {
				t.Errorf("request %d: the decompressed body is not the OTLP request", i)
			}
		}
		if !bytes.Equal(reqs[0].body, reqs[1].body) {
			t.Error("the retry sent a different body than the first attempt")
		}
	})

	t.Run("gzip applies to every signal", func(t *testing.T) {
		rc := &captureReceiver{}
		srv := httptest.NewServer(rc)
		defer srv.Close()
		sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{Compression: OTLPCompressionGzip})
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Close()

		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().SetName("gzip-span")
		md := pmetric.NewMetrics()
		md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty().SetName("gzip-metric")
		if err := sink.ExportTraces(context.Background(), td); err != nil {
			t.Fatalf("ExportTraces: %v", err)
		}
		if err := sink.ExportMetrics(context.Background(), md); err != nil {
			t.Fatalf("ExportMetrics: %v", err)
		}
		reqs := rc.snapshot()
		if len(reqs) != 2 {
			t.Fatalf("receiver saw %d requests, want 2", len(reqs))
		}
		for i, req := range reqs {
			if got := req.header.Get("Content-Encoding"); got != "gzip" {
				t.Errorf("request %d (%s): Content-Encoding = %q, want gzip", i, req.path, got)
			}
		}
		traces := ptraceotlp.NewExportRequest()
		if err := traces.UnmarshalProto(gunzipBody(t, reqs[0].body)); err != nil || reqs[0].path != "/v1/traces" {
			t.Fatalf("request 0 (%s) is not a gzip OTLP traces request: %v", reqs[0].path, err)
		}
		if got := spanNames(traces.Traces()); !slices.Equal(got, []string{"gzip-span"}) {
			t.Errorf("span names = %q, want [gzip-span]", got)
		}
		metrics := pmetricotlp.NewExportRequest()
		if err := metrics.UnmarshalProto(gunzipBody(t, reqs[1].body)); err != nil || reqs[1].path != "/v1/metrics" {
			t.Fatalf("request 1 (%s) is not a gzip OTLP metrics request: %v", reqs[1].path, err)
		}
		if got := metrics.Metrics().ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Name(); got != "gzip-metric" {
			t.Errorf("metric name = %q, want gzip-metric", got)
		}
	})

	for _, compression := range []string{"", OTLPCompressionNone} {
		t.Run(fmt.Sprintf("compression %q sends the body as it is", compression), func(t *testing.T) {
			rc := &captureReceiver{}
			srv := httptest.NewServer(rc)
			defer srv.Close()
			sink, err := NewOTLPHTTPSink(srv.URL, OTLPHTTPSinkOptions{Compression: compression})
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			if err := sink.ExportLogs(context.Background(), testLogs(logBody)); err != nil {
				t.Fatalf("ExportLogs: %v", err)
			}
			reqs := rc.snapshot()
			if len(reqs) != 1 {
				t.Fatalf("receiver saw %d requests, want 1", len(reqs))
			}
			if got, ok := reqs[0].header["Content-Encoding"]; ok {
				t.Errorf("Content-Encoding = %q, want the header absent", got)
			}
			if got := logBodies(t, reqs[0].body); !slices.Equal(got, []string{logBody}) {
				t.Error("the uncompressed body is not the OTLP request")
			}
		})
	}

	for _, compression := range []string{"deflate", "zstd", "GZIP", " gzip", "gzip ", "None", "identity"} {
		t.Run(fmt.Sprintf("rejects compression %q", compression), func(t *testing.T) {
			sink, err := NewOTLPHTTPSink("http://127.0.0.1:4318", OTLPHTTPSinkOptions{Compression: compression})
			if err == nil {
				sink.Close()
				t.Fatal("NewOTLPHTTPSink accepted the compression, want an error")
			}
			if !strings.Contains(err.Error(), "unsupported OTLP compression") {
				t.Errorf("error %q, want it to name the unsupported compression", err)
			}
		})
	}
}
