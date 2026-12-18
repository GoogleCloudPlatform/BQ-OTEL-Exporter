// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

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
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	_ "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/quarantinereplay"
)

// cliSecret marks header values in these tests. Nothing the command prints
// may contain it.
const cliSecret = "s3cr3t"

// otlpCapture is an OTLP/HTTP trace receiver that records each request's
// headers and span names, decompressing gzip bodies. With wantAuth set it
// answers 401 to a request whose Authorization header differs; with status
// set it answers that status to every request.
type otlpCapture struct {
	wantAuth string
	status   int

	mu      sync.Mutex
	headers []http.Header
	names   []string
	gzipped []bool
}

func (rc *otlpCapture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil || r.URL.Path != "/v1/traces" {
		http.Error(w, "unexpected request", http.StatusBadRequest)
		return
	}
	if rc.wantAuth != "" && r.Header.Get("Authorization") != rc.wantAuth {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	isGzip := r.Header.Get("Content-Encoding") == "gzip"
	if isGzip {
		zr, zerr := gzip.NewReader(bytes.NewReader(body))
		if zerr != nil {
			http.Error(w, "body is not gzip", http.StatusBadRequest)
			return
		}
		if body, err = io.ReadAll(zr); err != nil {
			http.Error(w, "body is not gzip", http.StatusBadRequest)
			return
		}
	}
	req := ptraceotlp.NewExportRequest()
	if err := req.UnmarshalProto(body); err != nil {
		http.Error(w, "body is not an OTLP traces request", http.StatusBadRequest)
		return
	}
	rc.mu.Lock()
	rc.headers = append(rc.headers, r.Header.Clone())
	rc.gzipped = append(rc.gzipped, isGzip)
	rss := req.Traces().ResourceSpans()
	for i := range rss.Len() {
		sss := rss.At(i).ScopeSpans()
		for j := range sss.Len() {
			spans := sss.At(j).Spans()
			for k := range spans.Len() {
				rc.names = append(rc.names, spans.At(k).Name())
			}
		}
	}
	rc.mu.Unlock()
	if rc.status != 0 {
		w.WriteHeader(rc.status)
	}
}

func (rc *otlpCapture) snapshot() (headers []http.Header, names []string, gzipped []bool) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return slices.Clone(rc.headers), slices.Clone(rc.names), slices.Clone(rc.gzipped)
}

// runReplay runs the command with one quarantined span named spanName on
// stdin.
func runReplay(t *testing.T, spanName string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, strings.NewReader(quarantineLine(t, spanName)), &out, &errOut)
	return code, out.String(), errOut.String()
}

func assertNoSecret(t *testing.T, stdout, stderr string) {
	t.Helper()
	if strings.Contains(stdout, cliSecret) || strings.Contains(stderr, cliSecret) {
		t.Errorf("the command printed a header value: stdout=%q stderr=%q", stdout, stderr)
	}
}

func writeCAFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCLIOTLPHeadersAuthenticateReplay(t *testing.T) {
	t.Setenv("REPLAY_TEST_OTLP_TOKEN", cliSecret+"-env-token")
	rc := &otlpCapture{wantAuth: "Bearer " + cliSecret + "-env-token"}
	srv := httptest.NewServer(rc)
	defer srv.Close()

	t.Run("without the header the receiver refuses the batch", func(t *testing.T) {
		code, stdout, stderr := runReplay(t, "unauthenticated", "-otlp-endpoint", srv.URL)
		if code != 1 || !strings.Contains(stderr, "401") {
			t.Fatalf("code=%d stderr=%q, want exit 1 reporting the 401", code, stderr)
		}
		if _, names, _ := rc.snapshot(); len(names) != 0 {
			t.Fatalf("receiver accepted spans %q without credentials", names)
		}
		assertNoSecret(t, stdout, stderr)
	})

	t.Run("repeated headers reach the receiver", func(t *testing.T) {
		code, stdout, stderr := runReplay(t, "authenticated",
			"-otlp-endpoint", srv.URL,
			"-otlp-header", "Authorization=Bearer ${env:REPLAY_TEST_OTLP_TOKEN}",
			"-otlp-header=X-Scope-OrgID=tenant-7",
			"-otlp-header", "x-api-key=${REPLAY_TEST_OTLP_TOKEN}",
		)
		if code != 0 {
			t.Fatalf("code=%d stderr=%q, want exit 0", code, stderr)
		}
		headers, names, _ := rc.snapshot()
		if !slices.Equal(names, []string{"authenticated"}) || len(headers) != 1 {
			t.Fatalf("receiver got spans %q in %d requests, want [authenticated] in 1", names, len(headers))
		}
		if got := headers[0].Get("Authorization"); got != "Bearer "+cliSecret+"-env-token" {
			t.Errorf("Authorization = %q, want the token expanded from the environment", got)
		}
		if got := headers[0].Get("X-Scope-OrgID"); got != "tenant-7" {
			t.Errorf("X-Scope-OrgID = %q, want tenant-7", got)
		}
		if got := headers[0].Get("X-Api-Key"); got != cliSecret+"-env-token" {
			t.Errorf("X-Api-Key = %q, want the token expanded from the environment", got)
		}
		if !strings.Contains(stderr, "replayed_spans=1") || !strings.Contains(stderr, "failed_export=0") {
			t.Errorf("stderr=%q, want a summary with replayed_spans=1 failed_export=0", stderr)
		}
		assertNoSecret(t, stdout, stderr)
	})
}

func TestCLIOTLPHeaderErrorsNeverPrintValues(t *testing.T) {
	t.Setenv("REPLAY_TEST_EMPTY_TOKEN", "")
	t.Setenv("REPLAY_TEST_BREAK_TOKEN", cliSecret+"\n")
	const endpoint = "http://127.0.0.1:4318"
	for _, tc := range []struct {
		name     string
		args     []string
		wantText string
	}{
		{"colon form", []string{"-otlp-header", "Authorization: Bearer " + cliSecret}, "want Name=Value"},
		{"empty name", []string{"-otlp-header", "=" + cliSecret}, "not a valid HTTP header name"},
		{"CRLF injection", []string{"-otlp-header", "Authorization=Bearer " + cliSecret + "\r\nX-Injected: 1"}, "control character"},
		{"LF injection", []string{"-otlp-header", "Authorization=Bearer " + cliSecret + "\nX-Injected: 1"}, "control character"},
		{"line break from the environment", []string{"-otlp-header", "Authorization=Bearer ${REPLAY_TEST_BREAK_TOKEN}"}, "control character"},
		{"empty environment variable", []string{"-otlp-header", "Authorization=Bearer " + cliSecret + "${REPLAY_TEST_EMPTY_TOKEN}"}, "REPLAY_TEST_EMPTY_TOKEN is not set or is empty"},
		{"malformed reference", []string{"-otlp-header", "Authorization=Bearer " + cliSecret + "${REPLAY_TEST"}, "unterminated"},
		{"empty value", []string{"-otlp-header", "Authorization="}, "the value is empty"},
		{"reserved header", []string{"-otlp-header", "Content-Type=" + cliSecret}, "the sink sets this header itself"},
		{"duplicate header", []string{"-otlp-header", "X-Api-Key=a", "-otlp-header", "x-api-key=" + cliSecret}, "given more than once"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runReplay(t, "never-sent", append([]string{"-otlp-endpoint", endpoint}, tc.args...)...)
			if code != 2 {
				t.Fatalf("code=%d stderr=%q, want exit 2", code, stderr)
			}
			if !strings.Contains(stderr, "invalid -otlp-header") || !strings.Contains(stderr, tc.wantText) {
				t.Errorf("stderr=%q, want an -otlp-header error containing %q", stderr, tc.wantText)
			}
			assertNoSecret(t, stdout, stderr)
		})
	}

	t.Run("another flag's parse error does not print header values", func(t *testing.T) {
		code, stdout, stderr := runReplay(t, "never-sent",
			"-otlp-endpoint", endpoint, "-otlp-header", "Authorization=Bearer "+cliSecret, "-rate-limit", "fast")
		if code != 2 || !strings.Contains(stderr, "-otlp-header") {
			t.Fatalf("code=%d stderr=%q, want exit 2 with usage text", code, stderr)
		}
		assertNoSecret(t, stdout, stderr)
	})

	t.Run("flag value formats without header values", func(t *testing.T) {
		var f otlpHeaderFlag
		if got := f.String(); got != "" {
			t.Errorf("empty flag String() = %q, want empty", got)
		}
		if got := (*otlpHeaderFlag)(nil).String(); got != "" {
			t.Errorf("nil flag String() = %q, want empty", got)
		}
		for _, v := range []string{"Authorization=Bearer " + cliSecret, "malformed " + cliSecret + "\r\n"} {
			if err := f.Set(v); err != nil {
				t.Fatalf("Set = %v, want nil so that the flag package never quotes a value", err)
			}
		}
		if got := f.String(); strings.Contains(got, cliSecret) || !strings.Contains(got, "2 header(s)") {
			t.Errorf("String() = %q, want a count and no values", got)
		}
	})
}

func TestCLIOTLPOptionFlagsNeedEndpoint(t *testing.T) {
	for _, args := range [][]string{
		{"-otlp-header", "Authorization=Bearer " + cliSecret},
		{"-otlp-ca-file", "ca.pem"},
		{"-otlp-insecure"},
		{"-otlp-insecure=false"},
		{"-otlp-compression", "gzip"},
		{"-otlp-compression", ""},
	} {
		code, stdout, stderr := runReplay(t, "never-sent", append([]string{"-dry-run"}, args...)...)
		want := args[0]
		if i := strings.IndexByte(want, '='); i >= 0 {
			want = want[:i]
		}
		if code != 2 || !strings.Contains(stderr, want+" needs -otlp-endpoint") {
			t.Errorf("run(%q): code=%d stderr=%q, want exit 2 saying %s needs -otlp-endpoint", args, code, stderr, want)
		}
		assertNoSecret(t, stdout, stderr)
	}
}

func TestCLIOTLPTLSFlags(t *testing.T) {
	rc := &otlpCapture{}
	srv := httptest.NewTLSServer(rc)
	defer srv.Close()
	caPath := writeCAFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))

	t.Run("custom CA file verifies the receiver", func(t *testing.T) {
		code, _, stderr := runReplay(t, "custom-ca", "-otlp-endpoint", srv.URL, "-otlp-ca-file", caPath)
		if code != 0 {
			t.Fatalf("code=%d stderr=%q, want exit 0", code, stderr)
		}
		if _, names, _ := rc.snapshot(); !slices.Contains(names, "custom-ca") {
			t.Fatalf("receiver got spans %q, want custom-ca", names)
		}
	})

	t.Run("loopback endpoint without verification", func(t *testing.T) {
		code, _, stderr := runReplay(t, "insecure-loopback", "-otlp-endpoint", srv.URL, "-otlp-insecure")
		if code != 0 {
			t.Fatalf("code=%d stderr=%q, want exit 0", code, stderr)
		}
		if _, names, _ := rc.snapshot(); !slices.Contains(names, "insecure-loopback") {
			t.Fatalf("receiver got spans %q, want insecure-loopback", names)
		}
	})

	emptyPath := writeCAFile(t, "empty.pem", nil)
	garbagePath := writeCAFile(t, "garbage.pem", []byte("not a certificate\n"))
	keyPath := writeCAFile(t, "key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a real key")}))
	for _, tc := range []struct {
		name     string
		args     []string
		wantText string
	}{
		{"-otlp-insecure with a remote host", []string{"-otlp-endpoint", "https://collector.example.com:4318", "-otlp-insecure"}, "loopback"},
		{"-otlp-insecure with a remote address", []string{"-otlp-endpoint", "https://192.0.2.10:4318", "-otlp-insecure"}, "loopback"},
		{"-otlp-insecure with plain http", []string{"-otlp-endpoint", "http://127.0.0.1:4318", "-otlp-insecure"}, "needs an https endpoint"},
		{"-otlp-insecure with -otlp-ca-file", []string{"-otlp-endpoint", srv.URL, "-otlp-insecure", "-otlp-ca-file", caPath}, "-otlp-insecure cannot be combined with -otlp-ca-file"},
		{"-otlp-ca-file with plain http", []string{"-otlp-endpoint", "http://127.0.0.1:4318", "-otlp-ca-file", caPath}, "needs an https endpoint"},
		{"empty -otlp-ca-file path", []string{"-otlp-endpoint", srv.URL, "-otlp-ca-file", ""}, "invalid -otlp-ca-file: the path is empty"},
		{"missing CA file", []string{"-otlp-endpoint", srv.URL, "-otlp-ca-file", filepath.Join(t.TempDir(), "absent.pem")}, "invalid -otlp-ca-file"},
		{"empty CA file", []string{"-otlp-endpoint", srv.URL, "-otlp-ca-file", emptyPath}, "no PEM certificates found"},
		{"CA file that is not PEM", []string{"-otlp-endpoint", srv.URL, "-otlp-ca-file", garbagePath}, "no PEM certificates found"},
		{"CA file holding a private key", []string{"-otlp-endpoint", srv.URL, "-otlp-ca-file", keyPath}, "want CERTIFICATE"},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			before, _, _ := rc.snapshot()
			code, _, stderr := runReplay(t, "never-sent", tc.args...)
			if code != 2 || !strings.Contains(stderr, tc.wantText) {
				t.Fatalf("code=%d stderr=%q, want exit 2 containing %q", code, stderr, tc.wantText)
			}
			if after, _, _ := rc.snapshot(); len(after) != len(before) {
				t.Fatal("the receiver got a request from a rejected invocation")
			}
		})
	}
}

func TestCLIOTLPCompressionFlag(t *testing.T) {
	rc := &otlpCapture{}
	srv := httptest.NewServer(rc)
	defer srv.Close()

	for _, tc := range []struct {
		span     string
		args     []string
		wantGzip bool
	}{
		{"compressed", []string{"-otlp-compression", "gzip"}, true},
		{"explicit-none", []string{"-otlp-compression", "none"}, false},
		{"explicit-empty", []string{"-otlp-compression", ""}, false},
		{"default", nil, false},
	} {
		t.Run(tc.span, func(t *testing.T) {
			code, _, stderr := runReplay(t, tc.span, append([]string{"-otlp-endpoint", srv.URL}, tc.args...)...)
			if code != 0 {
				t.Fatalf("code=%d stderr=%q, want exit 0", code, stderr)
			}
			headers, names, gzipped := rc.snapshot()
			last := len(names) - 1
			if last < 0 || names[last] != tc.span {
				t.Fatalf("receiver got spans %q, want the last to be %q", names, tc.span)
			}
			if gzipped[last] != tc.wantGzip {
				t.Errorf("gzip request body = %v, want %v", gzipped[last], tc.wantGzip)
			}
			if _, ok := headers[last]["Content-Encoding"]; ok != tc.wantGzip {
				t.Errorf("Content-Encoding present = %v, want %v", ok, tc.wantGzip)
			}
		})
	}

	for _, value := range []string{"brotli", "GZIP", "deflate", "zstd"} {
		t.Run("rejects "+value, func(t *testing.T) {
			before, _, _ := rc.snapshot()
			code, _, stderr := runReplay(t, "never-sent", "-otlp-endpoint", srv.URL, "-otlp-compression", value)
			if code != 2 || !strings.Contains(stderr, "invalid -otlp-compression") {
				t.Fatalf("code=%d stderr=%q, want exit 2 naming -otlp-compression", code, stderr)
			}
			if after, _, _ := rc.snapshot(); len(after) != len(before) {
				t.Fatal("the receiver got a request from a rejected invocation")
			}
		})
	}
}

// decodeSummary checks that stdout is one line holding one JSON object and
// returns it.
func decodeSummary(t *testing.T, stdout string) map[string]any {
	t.Helper()
	if !strings.HasSuffix(stdout, "\n") || strings.Count(stdout, "\n") != 1 {
		t.Fatalf("stdout=%q, want exactly one line", stdout)
	}
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.UseNumber()
	var got map[string]any
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("stdout=%q is not a JSON object: %v", stdout, err)
	}
	return got
}

func summaryCounters(overrides map[string]string) map[string]any {
	want := map[string]any{}
	for _, key := range []string{
		"total_read", "matched", "replayed_spans", "replayed_logs", "replayed_metrics",
		"skipped_filtered", "skipped_no_payload", "failed_unmarshal", "failed_export", "skipped_checkpointed",
	} {
		want[key] = json.Number("0")
	}
	for key, value := range overrides {
		want[key] = json.Number(value)
	}
	return want
}

func assertSummary(t *testing.T, got, want map[string]any) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("summary has keys %v, want %d keys", got, len(want))
	}
	for key, value := range want {
		if got[key] != value {
			t.Errorf("summary[%q] = %v, want %v", key, got[key], value)
		}
	}
}

func TestCLIFormatJSON(t *testing.T) {
	t.Run("dry run prints one JSON object on stdout", func(t *testing.T) {
		input := quarantineLine(t, "json-span") +
			`{"ingest_time":"2026-10-11T10:00:00Z","signal":"logs","error_code":"ROW_ERROR","raw_payload":"{}"}` + "\n"
		var stdout, stderr bytes.Buffer
		code := run([]string{"-format=json", "-dry-run", "-signal", "spans"}, strings.NewReader(input), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("code=%d stderr=%q, want exit 0", code, stderr.String())
		}
		assertSummary(t, decodeSummary(t, stdout.String()), summaryCounters(map[string]string{
			"total_read": "2", "matched": "1", "replayed_spans": "1", "skipped_filtered": "1",
		}))
		if strings.Contains(stderr.String(), "quarantine replay summary:") {
			t.Errorf("stderr=%q, want no text summary with -format=json", stderr.String())
		}
	})

	t.Run("output file keeps the records and stdout the summary", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "replayed.jsonl")
		code, stdout, stderr := runReplay(t, "json-to-file", "-format", "json", "-output", outPath)
		if code != 0 {
			t.Fatalf("code=%d stderr=%q, want exit 0", code, stderr)
		}
		assertSummary(t, decodeSummary(t, stdout), summaryCounters(map[string]string{
			"total_read": "1", "matched": "1", "replayed_spans": "1",
		}))
		records, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(records), "json-to-file") {
			t.Errorf("output file = %q, want the replayed span", records)
		}
	})

	t.Run("failed run reports the error in the object and exits 1", func(t *testing.T) {
		rc := &otlpCapture{status: http.StatusBadRequest}
		srv := httptest.NewServer(rc)
		defer srv.Close()
		code, stdout, stderr := runReplay(t, "json-rejected", "-format=json", "-otlp-endpoint", srv.URL)
		if code != 1 {
			t.Fatalf("code=%d stderr=%q, want exit 1", code, stderr)
		}
		got := decodeSummary(t, stdout)
		message, _ := got["error"].(string)
		if !strings.Contains(message, "400") {
			t.Errorf("summary error = %q, want it to report the 400", message)
		}
		want := summaryCounters(map[string]string{"total_read": "1", "matched": "1", "failed_export": "1"})
		want["error"] = message
		assertSummary(t, got, want)
		if !strings.Contains(stderr, "quarantine replay completed with errors") {
			t.Errorf("stderr=%q, want the error line kept on stderr", stderr)
		}
	})

	t.Run("text is the default and stays on stderr", func(t *testing.T) {
		for _, args := range [][]string{{"-dry-run"}, {"-dry-run", "-format=text"}} {
			code, stdout, stderr := runReplay(t, "text-span", args...)
			if code != 0 || stdout != "" || !strings.Contains(stderr, "quarantine replay summary: total_read=1 matched=1 replayed_spans=1 ") {
				t.Errorf("run(%q): code=%d stdout=%q stderr=%q, want exit 0 with the text summary on stderr only", args, code, stdout, stderr)
			}
		}
	})

	t.Run("unknown formats exit 2", func(t *testing.T) {
		for _, value := range []string{"xml", "JSON", "yaml", "", "json "} {
			code, stdout, stderr := runReplay(t, "never-replayed", "-dry-run", "-format", value)
			if code != 2 || stdout != "" || !strings.Contains(stderr, "invalid -format") {
				t.Errorf("-format %q: code=%d stdout=%q stderr=%q, want exit 2 naming -format", value, code, stdout, stderr)
			}
		}
	})

	t.Run("json refuses to share stdout with replayed records", func(t *testing.T) {
		for _, args := range [][]string{{"-format=json"}, {"-format=json", "-output", "-"}, {"-format=json", "-output", ""}} {
			code, stdout, stderr := runReplay(t, "never-replayed", args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, "-format=json prints the summary on stdout") {
				t.Errorf("run(%q): code=%d stdout=%q stderr=%q, want exit 2 and nothing on stdout", args, code, stdout, stderr)
			}
		}
	})
}

func TestCLIOTLPEndpointCredentialGuards(t *testing.T) {
	for _, tc := range []struct {
		name     string
		args     []string
		wantText string
	}{
		{
			"header over plain http to a remote host",
			[]string{"-otlp-endpoint", "http://collector.example.com:4318", "-otlp-header", "Authorization=Bearer " + cliSecret},
			"need an https endpoint or a loopback host",
		},
		{
			"header over plain http to a remote address",
			[]string{"-otlp-endpoint", "http://192.0.2.10:4318", "-otlp-header", "X-Api-Key=" + cliSecret},
			"need an https endpoint or a loopback host",
		},
		{
			"user information in the URL",
			[]string{"-otlp-endpoint", "https://operator:" + cliSecret + "@collector.example.com:4318"},
			"user information is not permitted",
		},
		{
			"user information in a loopback URL",
			[]string{"-otlp-endpoint", "http://operator:" + cliSecret + "@127.0.0.1:4318"},
			"user information is not permitted",
		},
		{
			"malformed URL holding a password",
			[]string{"-otlp-endpoint", "https://operator:" + cliSecret + "@collector.example.com:port"},
			"malformed URL",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runReplay(t, "never-sent", tc.args...)
			if code != 2 || !strings.Contains(stderr, tc.wantText) {
				t.Fatalf("code=%d stderr=%q, want exit 2 containing %q", code, stderr, tc.wantText)
			}
			if strings.Contains(stderr, "operator") {
				t.Errorf("stderr=%q quotes the URL's user name", stderr)
			}
			assertNoSecret(t, stdout, stderr)
		})
	}
}

type failingCloser struct {
	err   error
	calls int
}

func (c *failingCloser) Close() error {
	c.calls++
	return c.err
}

func TestFinishOutput(t *testing.T) {
	t.Run("truncate failure closes the file and is returned", func(t *testing.T) {
		f := &fakeOutputFile{name: "out.jsonl", buf: []byte("old\n"), truncateErr: errors.New("truncate denied")}
		out := newDeferredTruncateFile(f)
		err := finishOutput(out, out, "out.jsonl", nil)
		if err == nil || !strings.Contains(err.Error(), "truncating output") || !strings.Contains(err.Error(), "truncate denied") {
			t.Fatalf("finishOutput = %v, want the truncate error", err)
		}
		if f.closeCalls != 1 {
			t.Errorf("file closed %d times, want 1", f.closeCalls)
		}
	})
	t.Run("close failure is returned", func(t *testing.T) {
		c := &failingCloser{err: errors.New("disk full")}
		err := finishOutput(nil, c, "out.jsonl", nil)
		if err == nil || err.Error() != `closing output "out.jsonl": disk full` {
			t.Fatalf("finishOutput = %v, want the close error", err)
		}
	})
	t.Run("a replay error skips the truncation and hides a close failure", func(t *testing.T) {
		f := &fakeOutputFile{name: "out.jsonl", buf: []byte("old\n"), truncateErr: errors.New("truncate denied"), closeErr: errors.New("disk full")}
		out := newDeferredTruncateFile(f)
		if err := finishOutput(out, out, "out.jsonl", errors.New("replay failed")); err != nil {
			t.Fatalf("finishOutput = %v, want nil when the replay already failed", err)
		}
		if f.truncateCalls != 0 || f.closeCalls != 1 {
			t.Errorf("truncate calls = %d, close calls = %d, want 0 and 1", f.truncateCalls, f.closeCalls)
		}
	})
	t.Run("clean finish", func(t *testing.T) {
		f := &fakeOutputFile{name: "out.jsonl", buf: []byte("old\n")}
		out := newDeferredTruncateFile(f)
		if err := finishOutput(out, out, "out.jsonl", nil); err != nil {
			t.Fatalf("finishOutput = %v, want nil", err)
		}
		if len(f.buf) != 0 || f.closeCalls != 1 {
			t.Errorf("file holds %q after %d closes, want it truncated and closed once", f.buf, f.closeCalls)
		}
		if err := finishOutput(nil, nil, "", nil); err != nil {
			t.Fatalf("finishOutput without an output file = %v, want nil", err)
		}
	})
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("stdout closed") }

func TestReportRun(t *testing.T) {
	sum := quarantinereplay.Summary{TotalRead: 3, Matched: 2, ReplayedSpans: 2, SkippedFiltered: 1}
	counters := map[string]string{"total_read": "3", "matched": "2", "replayed_spans": "2", "skipped_filtered": "1"}
	const textSummary = "quarantine replay summary: total_read=3 matched=2 replayed_spans=2 replayed_logs=0 replayed_metrics=0 skipped_filtered=1 skipped_no_payload=0 failed_unmarshal=0 failed_export=0 skipped_checkpointed=0\n"
	outErr := errors.New(`closing output "out.jsonl": disk full`)
	runErr := errors.New("1 record failed")

	for _, tc := range []struct {
		name           string
		format         string
		runErr, outErr error
		wantCode       int
		wantError      string // the JSON summary's error; empty for none
		wantStderr     string
	}{
		{"json clean", "json", nil, nil, 0, "", ""},
		{"json replay error", "json", runErr, nil, 1, runErr.Error(), "quarantine replay completed with errors: 1 record failed\n"},
		{"json output finish error", "json", nil, outErr, 1, outErr.Error(), outErr.Error() + "\n"},
		{"text clean", "text", nil, nil, 0, "", textSummary},
		{"text replay error", "text", runErr, nil, 1, "", textSummary + "quarantine replay completed with errors: 1 record failed\n"},
		{"text output finish error", "text", nil, outErr, 1, "", outErr.Error() + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := reportRun(tc.format, &stdout, &stderr, sum, tc.runErr, tc.outErr); code != tc.wantCode {
				t.Errorf("reportRun = %d, want %d", code, tc.wantCode)
			}
			if got := stderr.String(); got != tc.wantStderr {
				t.Errorf("stderr = %q, want %q", got, tc.wantStderr)
			}
			if tc.format != "json" {
				if stdout.Len() != 0 {
					t.Errorf("stdout = %q, want nothing in text format", stdout.String())
				}
				return
			}
			want := summaryCounters(counters)
			if tc.wantError != "" {
				want["error"] = tc.wantError
			}
			assertSummary(t, decodeSummary(t, stdout.String()), want)
		})
	}

	t.Run("json summary that cannot be written exits 1", func(t *testing.T) {
		var stderr bytes.Buffer
		if code := reportRun("json", failingWriter{}, &stderr, sum, nil, nil); code != 1 {
			t.Errorf("reportRun = %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "writing the summary: stdout closed") {
			t.Errorf("stderr = %q, want the write error", stderr.String())
		}
	})
}

func TestCLIFormatJSONReportsOutputFinishFailure(t *testing.T) {
	prev := finishReplayOutput
	finishReplayOutput = func(out *deferredTruncateFile, closer io.Closer, path string, runErr error) error {
		if err := prev(out, closer, path, runErr); err != nil {
			return err
		}
		return fmt.Errorf("closing output %q: %w", path, errors.New("disk full"))
	}
	t.Cleanup(func() { finishReplayOutput = prev })

	t.Run("json prints the summary with the error", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "replayed.jsonl")
		code, stdout, stderr := runReplay(t, "json-close-failure", "-format=json", "-output", outPath)
		if code != 1 {
			t.Fatalf("code=%d stderr=%q, want exit 1", code, stderr)
		}
		want := summaryCounters(map[string]string{"total_read": "1", "matched": "1", "replayed_spans": "1"})
		want["error"] = fmt.Sprintf("closing output %q: disk full", outPath)
		assertSummary(t, decodeSummary(t, stdout), want)
		if !strings.Contains(stderr, "closing output") || !strings.Contains(stderr, "disk full") {
			t.Errorf("stderr=%q, want the close error", stderr)
		}
	})

	t.Run("text prints the error without a summary", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "replayed.jsonl")
		code, stdout, stderr := runReplay(t, "text-close-failure", "-output", outPath)
		if code != 1 || stdout != "" {
			t.Fatalf("code=%d stdout=%q stderr=%q, want exit 1 and nothing on stdout", code, stdout, stderr)
		}
		if want := fmt.Sprintf("closing output %q: disk full\n", outPath); stderr != want {
			t.Errorf("stderr=%q, want %q", stderr, want)
		}
	})
}

func TestCLIHelpListsOTLPAndFormatFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-h"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("code=%d, want exit 0", code)
	}
	for _, name := range []string{"-otlp-protocol", "-otlp-header", "-otlp-ca-file", "-otlp-insecure", "-otlp-compression", "-batch-size", "-format"} {
		if !strings.Contains(stderr.String(), "  "+name+" ") && !strings.Contains(stderr.String(), "  "+name+"\n") {
			t.Errorf("usage text does not list %s", name)
		}
	}
}

func TestCLIOTLPProtocolAndBatchSizeFlags(t *testing.T) {
	t.Run("rejects invalid protocol and batch-size values with exit 2 and no secret leak", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			args     []string
			wantText string
		}{
			{"invalid protocol", []string{"-otlp-endpoint=http://127.0.0.1:4317", "-otlp-protocol=ws", "-otlp-header=Authorization=Bearer " + cliSecret}, "invalid -otlp-protocol"},
			{"uppercase protocol", []string{"-otlp-endpoint=http://127.0.0.1:4317", "-otlp-protocol=GRPC", "-otlp-header=Authorization=Bearer " + cliSecret}, "invalid -otlp-protocol"},
			{"explicit empty protocol equals", []string{"-otlp-endpoint=http://127.0.0.1:4318", "-otlp-protocol=", "-otlp-header=Authorization=Bearer " + cliSecret}, "invalid -otlp-protocol"},
			{"explicit empty protocol arg", []string{"-otlp-endpoint=http://127.0.0.1:4318", "-otlp-protocol", "", "-otlp-header=Authorization=Bearer " + cliSecret}, "invalid -otlp-protocol"},
			{"protocol without endpoint", []string{"-dry-run", "-otlp-protocol=grpc"}, "-otlp-protocol needs -otlp-endpoint"},
			{"empty protocol without endpoint", []string{"-dry-run", "-otlp-protocol="}, "-otlp-protocol needs -otlp-endpoint"},
			{"grpc header invalid tchar x!a", []string{"-otlp-endpoint=http://127.0.0.1:4317", "-otlp-protocol=grpc", "-otlp-header=x!a=" + cliSecret}, "invalid -otlp-header"},
			{"grpc header space in key", []string{"-otlp-endpoint=http://127.0.0.1:4317", "-otlp-protocol=grpc", "-otlp-header=x a=" + cliSecret}, "invalid -otlp-header"},
			{"grpc header colon in key", []string{"-otlp-endpoint=http://127.0.0.1:4317", "-otlp-protocol=grpc", "-otlp-header=x:a=" + cliSecret}, "invalid -otlp-header"},
			{"grpc header binary suffix", []string{"-otlp-endpoint=http://127.0.0.1:4317", "-otlp-protocol=grpc", "-otlp-header=x-trace-bin=" + cliSecret}, "invalid -otlp-header"},
			{"grpc header keep-alive", []string{"-otlp-endpoint=http://127.0.0.1:4317", "-otlp-protocol=grpc", "-otlp-header=Keep-Alive=" + cliSecret}, "invalid -otlp-header"},
			{"grpc header proxy-connection", []string{"-otlp-endpoint=http://127.0.0.1:4317", "-otlp-protocol=grpc", "-otlp-header=Proxy-Connection=" + cliSecret}, "invalid -otlp-header"},
			{"grpc header upgrade", []string{"-otlp-endpoint=http://127.0.0.1:4317", "-otlp-protocol=grpc", "-otlp-header=Upgrade=" + cliSecret}, "invalid -otlp-header"},
			{"grpc header non-ASCII value", []string{"-otlp-endpoint=http://127.0.0.1:4317", "-otlp-protocol=grpc", "-otlp-header=x-tenant=café-" + cliSecret}, "invalid -otlp-header"},
			{"batch-size zero", []string{"-dry-run", "-batch-size=0"}, "invalid -batch-size"},
			{"batch-size negative", []string{"-dry-run", "-batch-size=-3"}, "invalid -batch-size"},
			{"batch-size above max", []string{"-dry-run", "-batch-size=10001"}, "invalid -batch-size"},
			{"batch-size invalid with secret header", []string{"-otlp-endpoint=http://127.0.0.1:4318", "-otlp-header=Authorization=Bearer " + cliSecret, "-batch-size=0"}, "invalid -batch-size"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				code, stdout, stderr := runReplay(t, "never-sent", tc.args...)
				if code != 2 {
					t.Fatalf("code=%d stderr=%q, want exit 2", code, stderr)
				}
				if !strings.Contains(stderr, tc.wantText) {
					t.Errorf("stderr=%q, want substring %q", stderr, tc.wantText)
				}
				assertNoSecret(t, stdout, stderr)
			})
		}
	})

	t.Run("batch-size coalesces over OTLP HTTP with poison-pill bisection and JSON summary", func(t *testing.T) {
		var (
			mu        sync.Mutex
			batchLens []int
			delivered []string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			req := ptraceotlp.NewExportRequest()
			if err := req.UnmarshalProto(body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var spanNames []string
			rss := req.Traces().ResourceSpans()
			for i := range rss.Len() {
				sss := rss.At(i).ScopeSpans()
				for j := range sss.Len() {
					spans := sss.At(j).Spans()
					for k := range spans.Len() {
						spanNames = append(spanNames, spans.At(k).Name())
					}
				}
			}
			mu.Lock()
			batchLens = append(batchLens, len(spanNames))
			mu.Unlock()
			if slices.Contains(spanNames, "poison") {
				http.Error(w, "poison span", http.StatusBadRequest)
				return
			}
			mu.Lock()
			delivered = append(delivered, spanNames...)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		var input strings.Builder
		for _, name := range []string{"ok-1", "poison", "ok-2", "ok-3"} {
			input.WriteString(quarantineLine(t, name))
		}
		var stdout, stderr bytes.Buffer
		ckpt := filepath.Join(t.TempDir(), "cli.ckpt")
		code := run([]string{
			"-otlp-endpoint", srv.URL,
			"-otlp-protocol", "http",
			"-batch-size", "4",
			"-format", "json",
			"-checkpoint-file", ckpt,
		}, strings.NewReader(input.String()), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("code=%d stdout=%q stderr=%q, want exit 1 for 1 permanent poison pill", code, stdout.String(), stderr.String())
		}
		got := decodeSummary(t, stdout.String())
		want := summaryCounters(map[string]string{
			"total_read":     "4",
			"matched":        "4",
			"replayed_spans": "3",
			"failed_export":  "1",
		})
		want["error"] = got["error"]
		assertSummary(t, got, want)
		mu.Lock()
		firstLen := 0
		if len(batchLens) > 0 {
			firstLen = batchLens[0]
		}
		gotDelivered := slices.Clone(delivered)
		mu.Unlock()
		if firstLen != 4 {
			t.Errorf("first batch length = %d, want 4 coalesced spans", firstLen)
		}
		if !slices.Equal(gotDelivered, []string{"ok-1", "ok-2", "ok-3"}) {
			t.Errorf("delivered = %v, want [ok-1 ok-2 ok-3]", gotDelivered)
		}
	})

	t.Run("otlp-protocol=grpc with TLS CA header gzip and poison-pill bisection", func(t *testing.T) {
		t.Setenv("REPLAY_TEST_GRPC_TOKEN", cliSecret+"-grpc-token")

		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(99),
			Subject:               pkix.Name{CommonName: "127.0.0.1"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		privDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		tlsCert, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}))
		if err != nil {
			t.Fatal(err)
		}
		caPath := writeCAFile(t, "grpc-ca.pem", certPEM)

		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		svc := &cliGRPCTraceCapture{wantAuth: "Bearer " + cliSecret + "-grpc-token"}
		gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{tlsCert},
		})))
		ptraceotlp.RegisterGRPCServer(gs, svc)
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

		var input strings.Builder
		for _, name := range []string{"g-1", "g-2", "poison", "g-3"} {
			input.WriteString(quarantineLine(t, name))
		}
		var stdout, stderr bytes.Buffer
		ckpt := filepath.Join(t.TempDir(), "grpc-cli.ckpt")
		code := run([]string{
			"-otlp-endpoint", lis.Addr().String(),
			"-otlp-protocol", "grpc",
			"-otlp-ca-file", caPath,
			"-otlp-header", "Authorization=Bearer ${env:REPLAY_TEST_GRPC_TOKEN}",
			"-otlp-compression", "gzip",
			"-batch-size", "4",
			"-format", "json",
			"-checkpoint-file", ckpt,
		}, strings.NewReader(input.String()), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("code=%d stdout=%q stderr=%q, want exit 1 for isolated poison pill", code, stdout.String(), stderr.String())
		}
		assertNoSecret(t, stdout.String(), stderr.String())
		got := decodeSummary(t, stdout.String())
		want := summaryCounters(map[string]string{
			"total_read":     "4",
			"matched":        "4",
			"replayed_spans": "3",
			"failed_export":  "1",
		})
		want["error"] = got["error"]
		assertSummary(t, got, want)

		svc.mu.Lock()
		gotDelivered := slices.Clone(svc.delivered)
		firstLen := 0
		if len(svc.batchLens) > 0 {
			firstLen = svc.batchLens[0]
		}
		svc.mu.Unlock()
		if firstLen != 4 {
			t.Errorf("first gRPC batch length = %d, want 4", firstLen)
		}
		if !slices.Equal(gotDelivered, []string{"g-1", "g-2", "g-3"}) {
			t.Errorf("gRPC delivered = %v, want [g-1 g-2 g-3]", gotDelivered)
		}
	})

	t.Run("output file writes one JSONL envelope line per coalesced batch", func(t *testing.T) {
		var input strings.Builder
		for _, name := range []string{"b-1", "b-2", "b-3"} {
			input.WriteString(quarantineLine(t, name))
		}
		outPath := filepath.Join(t.TempDir(), "batched.jsonl")
		var stdout, stderr bytes.Buffer
		code := run([]string{"-output", outPath, "-batch-size", "2", "-format", "json"}, strings.NewReader(input.String()), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("code=%d stderr=%q, want exit 0", code, stderr.String())
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 2 {
			t.Fatalf("output has %d JSONL lines, want 2 (batch of 2 + batch of 1)", len(lines))
		}
		if !strings.Contains(lines[0], "b-1") || !strings.Contains(lines[0], "b-2") || strings.Contains(lines[0], "b-3") {
			t.Errorf("line 0 = %s, want b-1 and b-2 coalesced", lines[0])
		}
		if !strings.Contains(lines[1], "b-3") {
			t.Errorf("line 1 = %s, want b-3", lines[1])
		}
	})
}

type cliGRPCTraceCapture struct {
	ptraceotlp.UnimplementedGRPCServer
	wantAuth string

	mu        sync.Mutex
	batchLens []int
	delivered []string
}

func (c *cliGRPCTraceCapture) Export(ctx context.Context, req ptraceotlp.ExportRequest) (ptraceotlp.ExportResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	if c.wantAuth != "" && !slices.Equal(md.Get("authorization"), []string{c.wantAuth}) {
		return ptraceotlp.NewExportResponse(), status.Error(codes.Unauthenticated, "unauthenticated")
	}
	var names []string
	rss := req.Traces().ResourceSpans()
	for i := range rss.Len() {
		sss := rss.At(i).ScopeSpans()
		for j := range sss.Len() {
			spans := sss.At(j).Spans()
			for k := range spans.Len() {
				names = append(names, spans.At(k).Name())
			}
		}
	}
	c.mu.Lock()
	c.batchLens = append(c.batchLens, len(names))
	c.mu.Unlock()
	if slices.Contains(names, "poison") {
		return ptraceotlp.NewExportResponse(), status.Error(codes.InvalidArgument, "poison span")
	}
	c.mu.Lock()
	c.delivered = append(c.delivered, names...)
	c.mu.Unlock()
	return ptraceotlp.NewExportResponse(), nil
}
