// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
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
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbe(t *testing.T) {
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(healthy.Close)

	if err := probe(context.Background(), healthy.URL, time.Second); err != nil {
		t.Fatalf("probe(healthy) = %v, want nil", err)
	}

	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(unhealthy.Close)

	if err := probe(context.Background(), unhealthy.URL, time.Second); err == nil {
		t.Fatal("probe(unhealthy) = nil, want non-nil error")
	}

	redirectTargetHits := 0
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectTargetHits++
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(redirectTarget.Close)

	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
	}))
	t.Cleanup(redirecting.Close)

	if err := probe(context.Background(), redirecting.URL, time.Second); err == nil {
		t.Fatal("probe(redirecting) = nil, want non-nil error refusing redirects")
	}
	if redirectTargetHits != 0 {
		t.Fatalf("redirect target received %d hits, want 0", redirectTargetHits)
	}

	for _, bad := range []string{"file:///etc/passwd", "ftp://127.0.0.1:13133/", "http://", "--help"} {
		if err := probe(context.Background(), bad, time.Second); err == nil {
			t.Errorf("probe(%q) = nil, want URL validation error", bad)
		}
	}

	err := probe(context.Background(), "http://secretuser:secretpass@127.0.0.1:1/", 100*time.Millisecond)
	if err == nil {
		t.Fatal("probe(unreachable) = nil, want error")
	}
	if strings.Contains(err.Error(), "secretpass") {
		t.Errorf("probe error leaked password: %q", err.Error())
	}
}

func mapGetenv(env map[string]string) func(string) string {
	return func(k string) string {
		return env[k]
	}
}

func generateTestCA(t *testing.T, commonName string) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(%s): %v", commonName, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", commonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(%s): %v", commonName, err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})
	return cert, pemBytes
}

type stubResolver struct {
	ips   []net.IPAddr
	err   error
	calls atomic.Int32
}

func (s *stubResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	s.calls.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	return s.ips, nil
}

func writeServerCertPEM(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	cert := srv.Certificate()
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("WriteFile(ca.pem): %v", err)
	}
	return path
}

func TestParseConfigFlagsEnvAndPositionalCompatibility(t *testing.T) {
	t.Run("zero_args_uses_defaults", func(t *testing.T) {
		var stderr bytes.Buffer
		opts, err := parseConfig(nil, mapGetenv(nil), &stderr)
		if err != nil {
			t.Fatalf("parseConfig(nil) error = %v", err)
		}
		if opts.target != defaultTargetURL || opts.timeout != defaultProbeTimeout || opts.caFile != "" || opts.insecure {
			t.Fatalf("parseConfig(nil) = %+v, want default options", opts)
		}
	})

	t.Run("bare_positional_url_compatible", func(t *testing.T) {
		var stderr bytes.Buffer
		opts, err := parseConfig([]string{"http://127.0.0.1:13133/healthz"}, mapGetenv(nil), &stderr)
		if err != nil {
			t.Fatalf("parseConfig(positional) error = %v", err)
		}
		if opts.target != "http://127.0.0.1:13133/healthz" || opts.timeout != defaultProbeTimeout {
			t.Fatalf("parseConfig(positional) = %+v", opts)
		}
	})

	t.Run("empty_positional_url_keeps_default", func(t *testing.T) {
		var stderr bytes.Buffer
		opts, err := parseConfig([]string{""}, mapGetenv(nil), &stderr)
		if err != nil {
			t.Fatalf("parseConfig(empty) error = %v", err)
		}
		if opts.target != defaultTargetURL {
			t.Fatalf("target = %q, want %q", opts.target, defaultTargetURL)
		}
	})

	t.Run("env_fallbacks_ca_file_and_timeout_applied", func(t *testing.T) {
		var stderr bytes.Buffer
		env := map[string]string{
			envTimeout: "5s",
			envCAFile:  "/etc/certs/ca.pem",
		}
		opts, err := parseConfig([]string{"https://127.0.0.1:13133/"}, mapGetenv(env), &stderr)
		if err != nil {
			t.Fatalf("parseConfig(env ca-file) error = %v", err)
		}
		if opts.timeout != 5*time.Second || opts.caFile != "/etc/certs/ca.pem" || opts.insecure {
			t.Fatalf("parseConfig(env ca-file) = %+v, want timeout=5s caFile=/etc/certs/ca.pem insecure=false", opts)
		}
	})

	t.Run("env_fallbacks_insecure_and_timeout_applied", func(t *testing.T) {
		var stderr bytes.Buffer
		env := map[string]string{
			envTimeout:  "5s",
			envInsecure: "true",
		}
		opts, err := parseConfig([]string{"https://127.0.0.1:13133/"}, mapGetenv(env), &stderr)
		if err != nil {
			t.Fatalf("parseConfig(env insecure) error = %v", err)
		}
		if opts.timeout != 5*time.Second || opts.caFile != "" || !opts.insecure {
			t.Fatalf("parseConfig(env insecure) = %+v, want timeout=5s caFile=\"\" insecure=true", opts)
		}
	})

	t.Run("explicit_cli_flags_override_env", func(t *testing.T) {
		var stderr bytes.Buffer
		env := map[string]string{
			envTimeout:  "not-a-duration",
			envCAFile:   "/env/ca.pem",
			envInsecure: "not-a-bool",
		}
		args := []string{"--timeout=1500ms", "--ca-file=/flag/ca.pem", "--insecure=false", "https://127.0.0.1:13133/"}
		opts, err := parseConfig(args, mapGetenv(env), &stderr)
		if err != nil {
			t.Fatalf("parseConfig(override) error = %v", err)
		}
		if opts.timeout != 1500*time.Millisecond || opts.caFile != "/flag/ca.pem" || opts.insecure {
			t.Fatalf("parseConfig(override) = %+v", opts)
		}
	})

	t.Run("explicit_empty_ca_file_flag_overrides_env_for_insecure", func(t *testing.T) {
		var stderr bytes.Buffer
		env := map[string]string{
			envCAFile: "/env/ca.pem",
		}
		opts, err := parseConfig([]string{"--ca-file=", "--insecure", "https://127.0.0.1:13133/"}, mapGetenv(env), &stderr)
		if err != nil {
			t.Fatalf("parseConfig(--ca-file= --insecure) error = %v", err)
		}
		if opts.caFile != "" || !opts.insecure {
			t.Fatalf("parseConfig(--ca-file= --insecure) = %+v, want caFile=\"\" insecure=true", opts)
		}
	})

	t.Run("invalid_args_and_env_rejected", func(t *testing.T) {
		cases := []struct {
			name string
			args []string
			env  map[string]string
		}{
			{name: "extra_positional_args", args: []string{"http://127.0.0.1:13133/", "extra"}},
			{name: "unknown_flag", args: []string{"--unknown-flag"}},
			{name: "zero_timeout_flag", args: []string{"--timeout=0s"}},
			{name: "negative_timeout_flag", args: []string{"--timeout=-1s"}},
			{name: "invalid_timeout_env", env: map[string]string{envTimeout: "bogus"}},
			{name: "non_positive_timeout_env", env: map[string]string{envTimeout: "0s"}},
			{name: "invalid_insecure_env", env: map[string]string{envInsecure: "maybe"}},
			{name: "ca_file_and_insecure_flags", args: []string{"--ca-file=/a.pem", "--insecure"}},
			{name: "ca_file_and_insecure_env", env: map[string]string{envCAFile: "/a.pem", envInsecure: "true"}},
			{name: "ca_file_flag_and_insecure_env", args: []string{"--ca-file=/a.pem"}, env: map[string]string{envInsecure: "true"}},
			{name: "ca_file_env_and_insecure_flag", args: []string{"--insecure"}, env: map[string]string{envCAFile: "/a.pem"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				if _, err := parseConfig(tc.args, mapGetenv(tc.env), &stderr); err == nil {
					t.Fatalf("parseConfig(%v, %v) = nil error, want error", tc.args, tc.env)
				}
			})
		}
	})
}

func TestIsLoopbackHost(t *testing.T) {
	allowed := []string{
		"localhost",
		"LOCALHOST",
		"127.0.0.1",
		"127.0.0.2",
		"127.255.255.254",
		"::1",
		"::ffff:127.0.0.1",
	}
	for _, h := range allowed {
		if !isLoopbackHost(h) {
			t.Errorf("isLoopbackHost(%q) = false, want true", h)
		}
	}

	rejected := []string{
		"",
		"0.0.0.0",
		"::",
		"localhost.evil.com",
		"evil-localhost",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"::1%lo",
		"10.0.0.1",
		"example.com",
	}
	for _, h := range rejected {
		if isLoopbackHost(h) {
			t.Errorf("isLoopbackHost(%q) = true, want false", h)
		}
	}
}

func TestRunTLSAndTimeoutAndSecurityGuards(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(tlsSrv.Close)
	caPath := writeServerCertPEM(t, tlsSrv)

	t.Run("https_without_ca_or_insecure_fails_verification", func(t *testing.T) {
		var stderr bytes.Buffer
		if code := run(context.Background(), []string{tlsSrv.URL}, mapGetenv(nil), &stderr); code != 1 {
			t.Fatalf("run(untrusted https) = %d (stderr=%q), want 1", code, stderr.String())
		}
	})

	t.Run("https_with_ca_file_flag_succeeds", func(t *testing.T) {
		var stderr bytes.Buffer
		args := []string{"--ca-file", caPath, "--timeout", "2s", tlsSrv.URL}
		if code := run(context.Background(), args, mapGetenv(nil), &stderr); code != 0 {
			t.Fatalf("run(--ca-file) = %d (stderr=%q), want 0", code, stderr.String())
		}
	})

	t.Run("https_with_ca_file_env_succeeds", func(t *testing.T) {
		var stderr bytes.Buffer
		env := map[string]string{envCAFile: caPath, envTimeout: "2s"}
		if code := run(context.Background(), []string{tlsSrv.URL}, mapGetenv(env), &stderr); code != 0 {
			t.Fatalf("run(HEALTHCHECK_CA_FILE) = %d (stderr=%q), want 0", code, stderr.String())
		}
	})

	t.Run("https_loopback_with_insecure_flag_and_env_succeeds", func(t *testing.T) {
		var stderr bytes.Buffer
		if code := run(context.Background(), []string{"--insecure", tlsSrv.URL}, mapGetenv(nil), &stderr); code != 0 {
			t.Fatalf("run(--insecure loopback) = %d (stderr=%q), want 0", code, stderr.String())
		}
		stderr.Reset()
		env := map[string]string{envInsecure: "true"}
		if code := run(context.Background(), []string{tlsSrv.URL}, mapGetenv(env), &stderr); code != 0 {
			t.Fatalf("run(HEALTHCHECK_INSECURE loopback) = %d (stderr=%q), want 0", code, stderr.String())
		}
	})

	t.Run("insecure_rejected_on_non_loopback_hosts", func(t *testing.T) {
		for _, target := range []string{
			"https://example.com/",
			"https://0.0.0.0:13133/",
			"https://localhost.evil.com:13133/",
			"https://[::ffff:169.254.169.254]:13133/",
		} {
			var stderr bytes.Buffer
			if code := run(context.Background(), []string{"--insecure", target}, mapGetenv(nil), &stderr); code != 1 {
				t.Fatalf("run(--insecure %s) = %d, want 1", target, code)
			}
			if !strings.Contains(stderr.String(), "loopback") {
				t.Errorf("run(--insecure %s) stderr = %q, want loopback error", target, stderr.String())
			}
		}
	})

	t.Run("ca_file_rejects_missing_dir_invalid_pem_and_oversized", func(t *testing.T) {
		tmp := t.TempDir()
		badPEM := filepath.Join(tmp, "bad.pem")
		if err := os.WriteFile(badPEM, []byte("not a pem cert"), 0o600); err != nil {
			t.Fatal(err)
		}
		oversized := filepath.Join(tmp, "huge.pem")
		if err := os.WriteFile(oversized, bytes.Repeat([]byte("A"), maxCAFileBytes+16), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name    string
			path    string
			wantSub string
		}{
			{name: "missing", path: filepath.Join(tmp, "missing.pem"), wantSub: "opening CA file"},
			{name: "directory", path: tmp, wantSub: "is a directory"},
			{name: "invalid_pem", path: badPEM, wantSub: "no valid PEM certificates"},
			{name: "oversized", path: oversized, wantSub: "exceeds maximum size"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				code := run(context.Background(), []string{"--ca-file", tc.path, tlsSrv.URL}, mapGetenv(nil), &stderr)
				if code != 1 || !strings.Contains(stderr.String(), tc.wantSub) {
					t.Fatalf("run(--ca-file %s) = (%d, %q), want (1, containing %q)", tc.name, code, stderr.String(), tc.wantSub)
				}
			})
		}
	})

	t.Run("timeout_flag_bounds_slow_server", func(t *testing.T) {
		release := make(chan struct{})
		slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(func() {
			close(release)
			slowSrv.Close()
		})

		var stderr bytes.Buffer
		start := time.Now()
		code := run(context.Background(), []string{"--timeout=80ms", slowSrv.URL}, mapGetenv(nil), &stderr)
		elapsed := time.Since(start)
		if code != 1 {
			t.Fatalf("run(slow server) = %d, want 1", code)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("run(--timeout=80ms) took %v, want prompt timeout", elapsed)
		}
	})

	t.Run("usage_error_returns_exit_code_2", func(t *testing.T) {
		var stderr bytes.Buffer
		if code := run(context.Background(), []string{"http://127.0.0.1:13133/", "extra"}, mapGetenv(nil), &stderr); code != 2 {
			t.Fatalf("run(extra args) = %d, want 2", code)
		}
	})

	t.Run("control_char_and_empty_hostname_rejected", func(t *testing.T) {
		for _, bad := range []string{"http://127.0.0.1:13133/\r\nX: y", "http://:13133/"} {
			if _, err := validateTargetURL(bad); err == nil {
				t.Errorf("validateTargetURL(%q) = nil, want error", bad)
			}
		}
	})

	t.Run("https_with_wrong_ca_file_fails", func(t *testing.T) {
		_, wrongCAPEM := generateTestCA(t, "Unrelated Root CA")
		wrongCAPath := filepath.Join(t.TempDir(), "wrong-ca.pem")
		if err := os.WriteFile(wrongCAPath, wrongCAPEM, 0o600); err != nil {
			t.Fatalf("WriteFile(wrong-ca.pem): %v", err)
		}

		var stderr bytes.Buffer
		if code := run(context.Background(), []string{"--ca-file", wrongCAPath, tlsSrv.URL}, mapGetenv(nil), &stderr); code != 1 {
			t.Fatalf("run(wrong --ca-file) = %d (stderr=%q), want 1", code, stderr.String())
		}
	})

	t.Run("ca_file_and_insecure_rejected_with_exit_code_2", func(t *testing.T) {
		cases := []struct {
			name string
			args []string
			env  map[string]string
		}{
			{name: "both_flags", args: []string{"--ca-file", caPath, "--insecure", tlsSrv.URL}},
			{name: "both_env", args: []string{tlsSrv.URL}, env: map[string]string{envCAFile: caPath, envInsecure: "true"}},
			{name: "flag_ca_env_insecure", args: []string{"--ca-file", caPath, tlsSrv.URL}, env: map[string]string{envInsecure: "true"}},
			{name: "env_ca_flag_insecure", args: []string{"--insecure", tlsSrv.URL}, env: map[string]string{envCAFile: caPath}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				code := run(context.Background(), tc.args, mapGetenv(tc.env), &stderr)
				if code != 2 {
					t.Fatalf("run(%s) = %d (stderr=%q), want 2", tc.name, code, stderr.String())
				}
				if !strings.Contains(stderr.String(), "--ca-file") || !strings.Contains(stderr.String(), "--insecure") {
					t.Errorf("run(%s) stderr = %q, want diagnostic naming --ca-file and --insecure", tc.name, stderr.String())
				}
			})
		}

		err := probeWithOptions(context.Background(), probeOptions{
			target:   tlsSrv.URL,
			timeout:  time.Second,
			caFile:   caPath,
			insecure: true,
		})
		if err == nil {
			t.Fatal("probeWithOptions(caFile + insecure) = nil, want error")
		}
		for _, wantSub := range []string{"--ca-file", envCAFile, "--insecure", envInsecure + "=true"} {
			if !strings.Contains(err.Error(), wantSub) {
				t.Errorf("probeWithOptions(caFile + insecure) error = %q, want substring %q", err.Error(), wantSub)
			}
		}
	})

	t.Run("https_localhost_with_insecure_succeeds", func(t *testing.T) {
		u, err := url.Parse(tlsSrv.URL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tlsSrv.URL, err)
		}
		localhostURL := "https://localhost:" + u.Port() + "/"
		var stderr bytes.Buffer
		if code := run(context.Background(), []string{"--insecure", localhostURL}, mapGetenv(nil), &stderr); code != 0 {
			t.Fatalf("run(--insecure %s) = %d (stderr=%q), want 0", localhostURL, code, stderr.String())
		}
	})

	t.Run("https_ipv6_loopback_with_insecure_succeeds", func(t *testing.T) {
		ln, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		ipv6Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		_ = ipv6Srv.Listener.Close()
		ipv6Srv.Listener = ln
		ipv6Srv.StartTLS()
		t.Cleanup(ipv6Srv.Close)

		var stderr bytes.Buffer
		if code := run(context.Background(), []string{"--insecure", ipv6Srv.URL}, mapGetenv(nil), &stderr); code != 0 {
			t.Fatalf("run(--insecure %s) = %d (stderr=%q), want 0", ipv6Srv.URL, code, stderr.String())
		}
	})

	t.Run("flag_parse_error_printed_once", func(t *testing.T) {
		var stderr bytes.Buffer
		code := run(context.Background(), []string{"--unknown-flag"}, mapGetenv(nil), &stderr)
		if code != 2 {
			t.Fatalf("run(--unknown-flag) = %d, want 2", code)
		}
		if got := strings.Count(stderr.String(), "flag provided but not defined"); got != 1 {
			t.Fatalf("flag parse error printed %d times in %q, want 1", got, stderr.String())
		}
	})

	t.Run("help_prints_usage_once_with_system_roots_help_text", func(t *testing.T) {
		var stderr bytes.Buffer
		code := run(context.Background(), []string{"--help"}, mapGetenv(nil), &stderr)
		if code != 2 {
			t.Fatalf("run(--help) = %d, want 2", code)
		}
		out := stderr.String()
		if got := strings.Count(out, "usage: healthcheck"); got != 1 {
			t.Fatalf("usage printed %d times in %q, want 1", got, out)
		}
		if !strings.Contains(out, "appended to system roots") {
			t.Errorf("help text missing system roots append semantics: %q", out)
		}
		if strings.Contains(out, "help requested") {
			t.Errorf("help output unexpectedly printed flag.ErrHelp: %q", out)
		}
	})

	t.Run("slow_response_body_does_not_delay_healthy_probe", func(t *testing.T) {
		release := make(chan struct{})
		slowBodySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(func() {
			close(release)
			slowBodySrv.Close()
		})

		var stderr bytes.Buffer
		start := time.Now()
		code := run(context.Background(), []string{"--timeout=2s", slowBodySrv.URL}, mapGetenv(nil), &stderr)
		elapsed := time.Since(start)
		if code != 0 {
			t.Fatalf("run(slow body) = %d (stderr=%q), want 0", code, stderr.String())
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("run(slow body) took %v, want prompt return without draining body", elapsed)
		}
	})

	t.Run("https_negotiates_http2_for_ca_file_and_insecure", func(t *testing.T) {
		var gotProtoMajor atomic.Int32
		h2Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotProtoMajor.Store(int32(r.ProtoMajor))
			w.WriteHeader(http.StatusOK)
		}))
		h2Srv.EnableHTTP2 = true
		h2Srv.StartTLS()
		t.Cleanup(h2Srv.Close)
		h2CAPath := writeServerCertPEM(t, h2Srv)

		for _, tc := range []struct {
			name string
			args []string
		}{
			{name: "ca_file", args: []string{"--ca-file", h2CAPath, h2Srv.URL}},
			{name: "insecure", args: []string{"--insecure", h2Srv.URL}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				gotProtoMajor.Store(0)
				var stderr bytes.Buffer
				if code := run(context.Background(), tc.args, mapGetenv(nil), &stderr); code != 0 {
					t.Fatalf("run(%s HTTP/2) = %d (stderr=%q), want 0", tc.name, code, stderr.String())
				}
				if got := gotProtoMajor.Load(); got != 2 {
					t.Fatalf("run(%s HTTP/2) negotiated HTTP/%d, want HTTP/2", tc.name, got)
				}
			})
		}
	})
}

func TestLoadCACertPoolAppendAndFallback(t *testing.T) {
	caA, caAPEM := generateTestCA(t, "Test Root CA A")
	caB, caBPEM := generateTestCA(t, "Test Root CA B")
	caC, _ := generateTestCA(t, "Test Root CA C")

	tmp := t.TempDir()
	caBPath := filepath.Join(tmp, "ca-b.pem")
	if err := os.WriteFile(caBPath, caBPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(ca-b.pem): %v", err)
	}

	t.Run("appends_custom_ca_to_base_pool", func(t *testing.T) {
		pool, err := loadCACertPoolWithBase(caBPath, func() (*x509.CertPool, error) {
			base := x509.NewCertPool()
			base.AppendCertsFromPEM(caAPEM)
			return base, nil
		})
		if err != nil {
			t.Fatalf("loadCACertPoolWithBase() error = %v", err)
		}
		if _, err := caA.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
			t.Errorf("base pool CA A failed verification after append: %v", err)
		}
		if _, err := caB.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
			t.Errorf("appended CA B failed verification: %v", err)
		}
		if _, err := caC.Verify(x509.VerifyOptions{Roots: pool}); err == nil {
			t.Errorf("unrelated CA C unexpectedly verified against pool")
		}
	})

	t.Run("fallback_to_empty_pool_on_base_error", func(t *testing.T) {
		pool, err := loadCACertPoolWithBase(caBPath, func() (*x509.CertPool, error) {
			return nil, errors.New("system cert pool unavailable")
		})
		if err != nil {
			t.Fatalf("loadCACertPoolWithBase(err) error = %v", err)
		}
		if _, err := caB.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
			t.Errorf("appended CA B failed verification after fallback: %v", err)
		}
		if _, err := caA.Verify(x509.VerifyOptions{Roots: pool}); err == nil {
			t.Errorf("unrelated CA A unexpectedly verified after fallback")
		}
	})

	t.Run("fallback_to_empty_pool_on_nil_base", func(t *testing.T) {
		pool, err := loadCACertPoolWithBase(caBPath, func() (*x509.CertPool, error) {
			return nil, nil
		})
		if err != nil {
			t.Fatalf("loadCACertPoolWithBase(nil) error = %v", err)
		}
		if _, err := caB.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
			t.Errorf("appended CA B failed verification after nil fallback: %v", err)
		}
	})

	t.Run("default_loader_uses_system_pool_and_appends", func(t *testing.T) {
		pool, err := loadCACertPool(caBPath)
		if err != nil {
			t.Fatalf("loadCACertPool() error = %v", err)
		}
		if _, err := caB.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
			t.Errorf("appended CA B failed verification: %v", err)
		}
		if _, err := caC.Verify(x509.VerifyOptions{Roots: pool}); err == nil {
			t.Errorf("unrelated CA C unexpectedly verified")
		}
		if sysPool, sysErr := x509.SystemCertPool(); sysErr == nil && sysPool != nil && !sysPool.Equal(x509.NewCertPool()) {
			onlyCustom := x509.NewCertPool()
			onlyCustom.AppendCertsFromPEM(caBPEM)
			if pool.Equal(onlyCustom) {
				t.Errorf("loadCACertPool() replaced system roots instead of appending to them")
			}
		}
	})

	t.Run("symlink_to_regular_file_succeeds", func(t *testing.T) {
		linkPath := filepath.Join(tmp, "ca-link.pem")
		if err := os.Symlink(caBPath, linkPath); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		pool, err := loadCACertPoolWithBase(linkPath, func() (*x509.CertPool, error) {
			return x509.NewCertPool(), nil
		})
		if err != nil {
			t.Fatalf("loadCACertPoolWithBase(symlink) error = %v", err)
		}
		if _, err := caB.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
			t.Errorf("CA B via symlink failed verification: %v", err)
		}
	})

	t.Run("non_regular_file_rejected", func(t *testing.T) {
		info, err := os.Stat("/dev/null")
		if err != nil || info.Mode().IsRegular() {
			t.Skip("/dev/null unavailable as non-regular device")
		}
		if _, err := loadCACertPool("/dev/null"); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("loadCACertPool(/dev/null) = %v, want non-regular file error", err)
		}
	})
}

func TestLoopbackDialContextAndInsecureResolution(t *testing.T) {
	t.Run("rejects_non_loopback_and_mixed_and_empty_and_error_resolutions", func(t *testing.T) {
		cases := []struct {
			name    string
			addr    string
			res     *stubResolver
			wantSub string
		}{
			{
				name:    "single_non_loopback",
				addr:    "localhost:8443",
				res:     &stubResolver{ips: []net.IPAddr{{IP: net.ParseIP("198.51.100.10")}}},
				wantSub: "non-loopback",
			},
			{
				name: "mixed_loopback_and_non_loopback",
				addr: "localhost:8443",
				res: &stubResolver{ips: []net.IPAddr{
					{IP: net.ParseIP("127.0.0.1")},
					{IP: net.ParseIP("198.51.100.10")},
				}},
				wantSub: "non-loopback",
			},
			{
				name:    "zoned_loopback",
				addr:    "localhost:8443",
				res:     &stubResolver{ips: []net.IPAddr{{IP: net.ParseIP("::1"), Zone: "lo"}}},
				wantSub: "zoned",
			},
			{
				name:    "empty_resolution",
				addr:    "localhost:8443",
				res:     &stubResolver{ips: nil},
				wantSub: "no addresses",
			},
			{
				name:    "resolution_error",
				addr:    "localhost:8443",
				res:     &stubResolver{err: errors.New("dns failure")},
				wantSub: "dns failure",
			},
			{
				name:    "non_loopback_ip_literal",
				addr:    "198.51.100.10:8443",
				res:     &stubResolver{},
				wantSub: "non-loopback",
			},
			{
				name:    "non_loopback_hostname",
				addr:    "example.com:8443",
				res:     &stubResolver{},
				wantSub: "non-loopback",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var dialCalls atomic.Int32
				dialFn := func(context.Context, string, string) (net.Conn, error) {
					dialCalls.Add(1)
					return nil, errors.New("unexpected dial")
				}
				dc := newLoopbackDialContext(tc.res, dialFn)
				conn, err := dc(context.Background(), "tcp", tc.addr)
				if conn != nil {
					_ = conn.Close()
				}
				if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("DialContext(%s) = %v, want error containing %q", tc.addr, err, tc.wantSub)
				}
				if dialCalls.Load() != 0 {
					t.Fatalf("DialContext(%s) attempted %d dials, want 0", tc.addr, dialCalls.Load())
				}
			})
		}
	})

	t.Run("dials_only_verified_loopback_ips_with_dual_stack_fallback", func(t *testing.T) {
		res := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("::1")},
				{IP: net.ParseIP("127.0.0.1")},
				{IP: net.ParseIP("127.0.0.1")},
			},
		}
		var (
			mu     sync.Mutex
			dialed []string
		)
		dialFn := func(_ context.Context, _, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			if addr == "127.0.0.1:8443" {
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			}
			return nil, errors.New("connection refused")
		}
		dc := newLoopbackDialContext(res, dialFn)
		conn, err := dc(context.Background(), "tcp", "localhost:8443")
		if err != nil {
			t.Fatalf("DialContext(localhost) error = %v", err)
		}
		_ = conn.Close()
		mu.Lock()
		gotDialed := append([]string(nil), dialed...)
		mu.Unlock()
		want := []string{"[::1]:8443", "127.0.0.1:8443"}
		if !reflect.DeepEqual(gotDialed, want) {
			t.Fatalf("dialed addresses = %v, want %v", gotDialed, want)
		}
	})

	t.Run("probeWithOptions_wires_loopback_dial_context_and_blocks_non_loopback_localhost", func(t *testing.T) {
		var hits atomic.Int32
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(tlsSrv.Close)

		u, err := url.Parse(tlsSrv.URL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tlsSrv.URL, err)
		}
		localhostURL := "https://localhost:" + u.Port() + "/"

		poisonedResolver := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("127.0.0.1")},
				{IP: net.ParseIP("203.0.113.5")},
			},
		}
		err = probeWithOptions(context.Background(), probeOptions{
			target:   localhostURL,
			timeout:  time.Second,
			insecure: true,
			resolver: poisonedResolver,
		})
		if err == nil || !strings.Contains(err.Error(), "non-loopback") {
			t.Fatalf("probeWithOptions(poisoned localhost) = %v, want non-loopback error", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("server received %d hits on poisoned localhost, want 0", hits.Load())
		}

		dualStackResolver := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("::1")},
				{IP: net.ParseIP("127.0.0.1")},
			},
		}
		if err := probeWithOptions(context.Background(), probeOptions{
			target:   localhostURL,
			timeout:  time.Second,
			insecure: true,
			resolver: dualStackResolver,
		}); err != nil {
			t.Fatalf("probeWithOptions(dual-stack localhost) = %v, want nil", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("server received %d hits, want 1", hits.Load())
		}
	})
}

const testWaitTimeout = 2 * time.Second

func waitClosedTimeout(t *testing.T, ch <-chan struct{}, timeout time.Duration, desc string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, desc)
	}
}

func waitClosed(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	waitClosedTimeout(t, ch, testWaitTimeout, desc)
}

func drainClosed(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	timer := time.NewTimer(testWaitTimeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Errorf("timed out after %v waiting for %s", testWaitTimeout, desc)
	}
}

func waitRecvTimeout[T any](t *testing.T, ch <-chan T, timeout time.Duration, desc string) T {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatalf("channel closed without value while waiting for %s", desc)
		}
		return v
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, desc)
		var zero T
		return zero
	}
}

func waitRecv[T any](t *testing.T, ch <-chan T, desc string) T {
	t.Helper()
	return waitRecvTimeout(t, ch, testWaitTimeout, desc)
}

type goroutineTracker struct {
	mu     sync.Mutex
	active int
	idle   chan struct{}
}

func (g *goroutineTracker) enter() func() {
	g.mu.Lock()
	if g.active == 0 {
		g.idle = make(chan struct{})
	}
	g.active++
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		g.active--
		if g.active == 0 {
			close(g.idle)
		}
		g.mu.Unlock()
	}
}

func (g *goroutineTracker) wait(t *testing.T, desc string) {
	t.Helper()
	timer := time.NewTimer(testWaitTimeout)
	defer timer.Stop()
	for {
		g.mu.Lock()
		if g.active == 0 {
			g.mu.Unlock()
			return
		}
		idle := g.idle
		g.mu.Unlock()
		select {
		case <-idle:
		case <-timer.C:
			t.Errorf("timed out after %v waiting for %s", testWaitTimeout, desc)
			return
		}
	}
}

type trackingConn struct {
	net.Conn
	closed    atomic.Bool
	closeOnce sync.Once
	closedCh  chan struct{}
}

func newTrackingConn() *trackingConn {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return &trackingConn{
		Conn:     c1,
		closedCh: make(chan struct{}),
	}
}

func (c *trackingConn) Close() error {
	c.closed.Store(true)
	c.closeOnce.Do(func() {
		close(c.closedCh)
	})
	return c.Conn.Close()
}

type boundaryDeadlineContext struct {
	context.Context
	baseCancel context.CancelFunc
	deadline   time.Time
	armed      atomic.Bool
	skipDone   atomic.Int32
	onArmed    func()
	once       sync.Once
	mu         sync.Mutex
	err        error
}

func newBoundaryDeadlineContext(deadline time.Time, onArmed func()) *boundaryDeadlineContext {
	base, cancel := context.WithCancel(context.Background())
	return &boundaryDeadlineContext{
		Context:    base,
		baseCancel: cancel,
		deadline:   deadline,
		onArmed:    onArmed,
	}
}

func (c *boundaryDeadlineContext) Deadline() (time.Time, bool) {
	c.armed.Store(true)
	return c.deadline, true
}

func (c *boundaryDeadlineContext) Done() <-chan struct{} {
	if c.armed.Load() && c.skipDone.Add(-1) < 0 && c.armed.CompareAndSwap(true, false) && c.onArmed != nil {
		c.onArmed()
	}
	return c.Context.Done()
}

func (c *boundaryDeadlineContext) Err() error {
	c.mu.Lock()
	err := c.err
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.Context.Err()
}

func (c *boundaryDeadlineContext) expire(err error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
		c.baseCancel()
	})
}

func TestLoopbackDialContextDualStackStagger(t *testing.T) {
	t.Run("stalled_first_address_fails_over_within_shared_timeout_and_cancels_loser", func(t *testing.T) {
		var hits atomic.Int32
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(tlsSrv.Close)

		u, err := url.Parse(tlsSrv.URL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tlsSrv.URL, err)
		}
		localhostURL := "https://localhost:" + u.Port() + "/"
		ipv6Addr := net.JoinHostPort("::1", u.Port())
		ipv4Addr := net.JoinHostPort("127.0.0.1", u.Port())

		res := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("::1")},
				{IP: net.ParseIP("127.0.0.1")},
			},
		}

		var (
			stalledStarted  atomic.Int32
			stalledCanceled atomic.Bool
			stalledDone     = make(chan struct{})
			realDialer      = &net.Dialer{}
			dials           goroutineTracker
		)
		parent, cancelParent := context.WithCancel(context.Background())
		defer func() {
			cancelParent()
			dials.wait(t, "dial goroutines to exit")
		}()
		dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
			done := dials.enter()
			defer done()
			switch addr {
			case ipv6Addr:
				stalledStarted.Add(1)
				defer close(stalledDone)
				<-ctx.Done()
				stalledCanceled.Store(true)
				return nil, ctx.Err()
			case ipv4Addr:
				return realDialer.DialContext(ctx, network, addr)
			default:
				return nil, errors.New("unexpected dial target: " + addr)
			}
		}

		const probeTimeout = 600 * time.Millisecond
		start := time.Now()
		err = probeWithOptions(parent, probeOptions{
			target:   localhostURL,
			timeout:  probeTimeout,
			insecure: true,
			resolver: res,
			dialFn:   dialFn,
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("probeWithOptions(stalled IPv6, healthy IPv4) = %v, want nil (elapsed=%v)", err, elapsed)
		}
		if hits.Load() != 1 {
			t.Fatalf("server received %d hits, want 1", hits.Load())
		}
		if elapsed >= 450*time.Millisecond {
			t.Fatalf("probeWithOptions took %v, want prompt failover well before %v timeout", elapsed, probeTimeout)
		}
		waitClosedTimeout(t, stalledDone, time.Second, "stalled IPv6 dial goroutine to exit after IPv4 won")
		if stalledStarted.Load() != 1 || !stalledCanceled.Load() {
			t.Fatalf("stalledStarted=%d stalledCanceled=%v, want 1 and true", stalledStarted.Load(), stalledCanceled.Load())
		}
	})

	t.Run("short_timeout_through_http_transport_scales_stagger_and_succeeds", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			useTLS        bool
			stalledIPs    []string
			parentTimeout time.Duration
			probeTimeout  time.Duration
		}{
			{
				name:          "probe_timeout_120ms",
				useTLS:        false,
				stalledIPs:    []string{"::1"},
				parentTimeout: 0,
				probeTimeout:  120 * time.Millisecond,
			},
			{
				name:          "tighter_parent_deadline_120ms",
				useTLS:        false,
				stalledIPs:    []string{"::1"},
				parentTimeout: 120 * time.Millisecond,
				probeTimeout:  2 * time.Second,
			},
			{
				name:          "https_multi_addr_1s",
				useTLS:        true,
				stalledIPs:    []string{"::1", "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7"},
				parentTimeout: 0,
				probeTimeout:  time.Second,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var hits atomic.Int32
				handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					hits.Add(1)
					w.WriteHeader(http.StatusOK)
				})
				var srv *httptest.Server
				scheme := "http"
				if tc.useTLS {
					srv = httptest.NewTLSServer(handler)
					scheme = "https"
				} else {
					srv = httptest.NewServer(handler)
				}
				t.Cleanup(srv.Close)

				u, err := url.Parse(srv.URL)
				if err != nil {
					t.Fatalf("url.Parse(%q): %v", srv.URL, err)
				}
				localhostURL := scheme + "://localhost:" + u.Port() + "/"
				ipv4Addr := net.JoinHostPort("127.0.0.1", u.Port())

				ips := make([]net.IPAddr, 0, len(tc.stalledIPs)+1)
				stalledSet := make(map[string]struct{}, len(tc.stalledIPs))
				for _, ip := range tc.stalledIPs {
					ips = append(ips, net.IPAddr{IP: net.ParseIP(ip)})
					stalledSet[net.JoinHostPort(ip, u.Port())] = struct{}{}
				}
				ips = append(ips, net.IPAddr{IP: net.ParseIP("127.0.0.1")})
				res := &stubResolver{ips: ips}

				var (
					stalledStarted     atomic.Int32
					stalledCanceled    atomic.Int32
					stalledHasDeadline atomic.Int32
					ipv4Dialed         atomic.Int32
					stalledDone        = make(chan struct{}, len(tc.stalledIPs))
					realDialer         = &net.Dialer{}
					dials              goroutineTracker
				)
				dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
					done := dials.enter()
					defer done()
					if _, isStalled := stalledSet[addr]; isStalled {
						stalledStarted.Add(1)
						if _, ok := ctx.Deadline(); ok {
							stalledHasDeadline.Add(1)
						}
						defer func() {
							stalledDone <- struct{}{}
						}()
						<-ctx.Done()
						stalledCanceled.Add(1)
						return nil, ctx.Err()
					}
					if addr == ipv4Addr {
						ipv4Dialed.Add(1)
						return realDialer.DialContext(ctx, network, addr)
					}
					return nil, errors.New("unexpected dial target: " + addr)
				}

				parent := context.Background()
				var cancel context.CancelFunc
				if tc.parentTimeout > 0 {
					parent, cancel = context.WithTimeout(parent, tc.parentTimeout)
				} else {
					parent, cancel = context.WithCancel(parent)
				}
				defer func() {
					cancel()
					dials.wait(t, "dial goroutines to exit")
				}()

				// In every case, unscaled staggering (len(stalledIPs) * 150ms) exceeds
				// the effective deadline, so succeeding through http.Transport requires
				// propagating the probe deadline into transport.DialContext.
				start := time.Now()
				err = probeWithOptions(parent, probeOptions{
					target:   localhostURL,
					timeout:  tc.probeTimeout,
					insecure: true,
					resolver: res,
					dialFn:   dialFn,
				})
				elapsed := time.Since(start)
				if err != nil {
					t.Fatalf("probeWithOptions(%s) = %v, want nil (elapsed=%v)", tc.name, err, elapsed)
				}
				if hits.Load() != 1 {
					t.Fatalf("server received %d hits, want 1", hits.Load())
				}
				if ipv4Dialed.Load() != 1 {
					t.Fatalf("ipv4Dialed = %d, want 1", ipv4Dialed.Load())
				}
				wantStalled := int32(len(tc.stalledIPs))
				for i := range len(tc.stalledIPs) {
					waitRecvTimeout(t, stalledDone, time.Second, fmt.Sprintf("stalled dial goroutine %d to exit after IPv4 won", i))
				}
				if stalledHasDeadline.Load() != wantStalled {
					t.Fatalf("stalledHasDeadline=%d, want %d (deadline propagated from probeWithOptions)", stalledHasDeadline.Load(), wantStalled)
				}
				if stalledStarted.Load() != wantStalled || stalledCanceled.Load() != wantStalled {
					t.Fatalf("stalledStarted=%d stalledCanceled=%d, want %d and %d", stalledStarted.Load(), stalledCanceled.Load(), wantStalled, wantStalled)
				}
			})
		}
	})

	t.Run("withDialDeadline_bounds_without_loosening_existing_deadline", func(t *testing.T) {
		now := time.Now()
		probeDeadline := now.Add(200 * time.Millisecond)
		tighterDeadline := now.Add(50 * time.Millisecond)
		looserDeadline := now.Add(2 * time.Second)

		captureDeadline := func(dialCtx context.Context) (time.Time, bool) {
			var (
				gotDeadline time.Time
				gotOK       bool
			)
			wrapped := withDialDeadline(func(ctx context.Context, _, _ string) (net.Conn, error) {
				gotDeadline, gotOK = ctx.Deadline()
				return nil, errors.New("sentinel")
			}, probeDeadline)
			_, _ = wrapped(dialCtx, "tcp", "127.0.0.1:443")
			return gotDeadline, gotOK
		}

		if got, ok := captureDeadline(context.Background()); !ok || !got.Equal(probeDeadline) {
			t.Fatalf("no existing deadline: got (%v, %v), want (%v, true)", got, ok, probeDeadline)
		}

		looserCtx, cancelLooser := context.WithDeadline(context.Background(), looserDeadline)
		defer cancelLooser()
		if got, ok := captureDeadline(looserCtx); !ok || !got.Equal(probeDeadline) {
			t.Fatalf("looser existing deadline: got (%v, %v), want (%v, true)", got, ok, probeDeadline)
		}

		tighterCtx, cancelTighter := context.WithDeadline(context.Background(), tighterDeadline)
		defer cancelTighter()
		if got, ok := captureDeadline(tighterCtx); !ok || !got.Equal(tighterDeadline) {
			t.Fatalf("tighter existing deadline: got (%v, %v), want (%v, true)", got, ok, tighterDeadline)
		}
	})

	t.Run("parent_cancel_without_deadline_propagates_to_inner_dial", func(t *testing.T) {
		// Pins both sides of withDialDeadline in probeWithOptions: http.Transport
		// strips the request deadline from DialContext, so observing a bounded
		// probe deadline in dialFn proves withDialDeadline is active, while prompt
		// context.Canceled proves it preserves parent cancellation instead of
		// detaching onto context.Background().
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)

		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", srv.URL, err)
		}
		localhostURL := "http://localhost:" + u.Port() + "/"

		res := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("::1")},
				{IP: net.ParseIP("127.0.0.1")},
			},
		}

		type dialDeadlineInfo struct {
			deadline time.Time
			ok       bool
		}
		dialDeadline := make(chan dialDeadlineInfo, 1)
		dialStarted := make(chan struct{}, 1)
		dialDone := make(chan error, 1)
		var dials goroutineTracker
		dialFn := func(ctx context.Context, _, _ string) (net.Conn, error) {
			done := dials.enter()
			defer done()
			d, ok := ctx.Deadline()
			select {
			case dialDeadline <- dialDeadlineInfo{deadline: d, ok: ok}:
			default:
			}
			select {
			case dialStarted <- struct{}{}:
			default:
			}
			<-ctx.Done()
			err := ctx.Err()
			select {
			case dialDone <- err:
			default:
			}
			return nil, err
		}

		parent, cancelParent := context.WithCancel(context.Background())
		defer func() {
			cancelParent()
			dials.wait(t, "dial goroutines to exit")
		}()

		cancelDone := make(chan struct{})
		go func() {
			defer close(cancelDone)
			select {
			case <-dialStarted:
				cancelParent()
			case <-parent.Done():
			}
		}()
		defer func() {
			cancelParent()
			drainClosed(t, cancelDone, "parent cancellation helper")
		}()

		const probeTimeout = 5 * time.Second
		start := time.Now()
		err = probeWithOptions(parent, probeOptions{
			target:   localhostURL,
			timeout:  probeTimeout,
			insecure: true,
			resolver: res,
			dialFn:   dialFn,
		})
		end := time.Now()
		cancelParent()
		waitClosed(t, cancelDone, "parent cancellation helper")
		elapsed := end.Sub(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("probeWithOptions(parent canceled) = %v, want context.Canceled", err)
		}
		if elapsed >= time.Second {
			t.Fatalf("probeWithOptions(parent canceled) took %v, want prompt cancellation", elapsed)
		}
		got := waitRecvTimeout(t, dialDeadline, time.Second, "inner dial deadline")
		if !got.ok {
			t.Fatal("inner dial ctx.Deadline() missing, want probe deadline propagated by withDialDeadline")
		}
		if got.deadline.Before(start.Add(probeTimeout)) || got.deadline.After(end.Add(probeTimeout)) {
			t.Fatalf("inner dial deadline = %v, want within [%v, %v]", got.deadline, start.Add(probeTimeout), end.Add(probeTimeout))
		}
		innerErr := waitRecvTimeout(t, dialDone, time.Second, "inner dial parent cancellation")
		if !errors.Is(innerErr, context.Canceled) {
			t.Fatalf("inner dial ctx.Err() = %v, want context.Canceled", innerErr)
		}
	})

	t.Run("losing_connection_closed_when_both_addresses_succeed", func(t *testing.T) {
		res := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("::1")},
				{IP: net.ParseIP("127.0.0.1")},
			},
		}
		firstConn := newTrackingConn()
		secondConn := newTrackingConn()
		releaseFirst := make(chan struct{})
		firstDone := make(chan struct{})
		unblockFirst := sync.OnceFunc(func() {
			close(releaseFirst)
		})
		var dials goroutineTracker

		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer func() {
			unblockFirst()
			cancel()
			dials.wait(t, "dial goroutines to exit")
			_ = firstConn.Close()
			_ = secondConn.Close()
		}()

		dialFn := func(_ context.Context, _, addr string) (net.Conn, error) {
			done := dials.enter()
			defer done()
			switch addr {
			case "[::1]:8443":
				defer close(firstDone)
				select {
				case <-releaseFirst:
					return firstConn, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			case "127.0.0.1:8443":
				return secondConn, nil
			default:
				return nil, errors.New("unexpected address: " + addr)
			}
		}

		dc := newLoopbackDialContext(res, dialFn)

		conn, err := dc(ctx, "tcp", "localhost:8443")
		if err != nil {
			t.Fatalf("DialContext(localhost) error = %v, want nil", err)
		}
		if conn != secondConn {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatalf("DialContext returned unexpected conn, want secondConn")
		}
		if secondConn.closed.Load() {
			t.Fatal("winning connection was prematurely closed")
		}

		unblockFirst()
		waitClosed(t, firstConn.closedCh, "losing connection to be closed after winner returned")
		waitClosed(t, firstDone, "losing dial to exit")
		if !firstConn.closed.Load() {
			t.Fatal("firstConn.closed = false, want true")
		}
		_ = conn.Close()
	})

	t.Run("short_timeout_scales_stagger_so_failover_still_succeeds", func(t *testing.T) {
		res := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("::1")},
				{IP: net.ParseIP("127.0.0.1")},
			},
		}
		stalledDone := make(chan struct{})
		winConn := newTrackingConn()
		var dials goroutineTracker

		dialFn := func(ctx context.Context, _, addr string) (net.Conn, error) {
			done := dials.enter()
			defer done()
			if addr == "[::1]:8443" {
				defer close(stalledDone)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return winConn, nil
		}

		// Timeout is strictly below defaultDialFallbackDelay (150ms) so failover
		// requires deadline-aware stagger scaling.
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer func() {
			cancel()
			dials.wait(t, "dial goroutines to exit")
			_ = winConn.Close()
		}()

		dc := newLoopbackDialContext(res, dialFn)
		conn, err := dc(ctx, "tcp", "localhost:8443")
		if err != nil {
			t.Fatalf("DialContext(short timeout) error = %v, want nil", err)
		}
		_ = conn.Close()
		waitClosedTimeout(t, stalledDone, time.Second, "stalled dial to exit after short-timeout failover")
	})

	t.Run("all_addresses_stalled_returns_deadline_exceeded_and_cleans_up", func(t *testing.T) {
		res := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("::1")},
				{IP: net.ParseIP("127.0.0.1")},
			},
		}
		var (
			started atomic.Int32
			dials   goroutineTracker
		)
		exited := make(chan struct{}, 2)
		dialFn := func(ctx context.Context, _, _ string) (net.Conn, error) {
			done := dials.enter()
			defer done()
			started.Add(1)
			defer func() {
				exited <- struct{}{}
			}()
			<-ctx.Done()
			return nil, ctx.Err()
		}

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer func() {
			cancel()
			dials.wait(t, "dial goroutines to exit")
		}()

		dc := newLoopbackDialContext(res, dialFn)
		conn, err := dc(ctx, "tcp", "localhost:8443")
		if conn != nil {
			_ = conn.Close()
			t.Fatal("DialContext(all stalled) returned non-nil conn")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DialContext(all stalled) error = %v, want context.DeadlineExceeded", err)
		}
		gotStarted := int(started.Load())
		for i := range gotStarted {
			waitRecvTimeout(t, exited, time.Second, fmt.Sprintf("stalled dial goroutine %d to exit after deadline", i))
		}
		if gotStarted != 2 {
			t.Fatalf("started = %d, want 2 addresses attempted before deadline", gotStarted)
		}
	})

	t.Run("all_addresses_refused_returns_dial_error_promptly", func(t *testing.T) {
		res := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("::1")},
				{IP: net.ParseIP("127.0.0.1")},
			},
		}
		errV6 := errors.New("ipv6 connection refused")
		wantErr := errors.New("ipv4 connection refused")
		dialFn := func(_ context.Context, _, addr string) (net.Conn, error) {
			if addr == "[::1]:8443" {
				return nil, errV6
			}
			return nil, wantErr
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		start := time.Now()
		dc := newLoopbackDialContext(res, dialFn)
		conn, err := dc(ctx, "tcp", "localhost:8443")
		elapsed := time.Since(start)
		if conn != nil {
			_ = conn.Close()
			t.Fatal("DialContext(all refused) returned non-nil conn")
		}
		if !errors.Is(err, wantErr) {
			t.Fatalf("DialContext(all refused) error = %v, want %v", err, wantErr)
		}
		if elapsed >= defaultDialFallbackDelay/2 {
			t.Fatalf("DialContext(all refused) took %v, want prompt failure < %v", elapsed, defaultDialFallbackDelay/2)
		}
	})

	t.Run("three_addresses_fast_advance_on_immediate_error", func(t *testing.T) {
		res := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("::1")},
				{IP: net.ParseIP("127.0.0.2")},
				{IP: net.ParseIP("127.0.0.1")},
			},
		}
		stalledDone := make(chan struct{})
		winConn := newTrackingConn()
		var (
			timeMu         sync.Mutex
			secondFailedAt time.Time
			thirdStartedAt time.Time
			dials          goroutineTracker
		)

		dialFn := func(ctx context.Context, _, addr string) (net.Conn, error) {
			done := dials.enter()
			defer done()
			switch addr {
			case "[::1]:8443":
				defer close(stalledDone)
				<-ctx.Done()
				return nil, ctx.Err()
			case "127.0.0.2:8443":
				timeMu.Lock()
				secondFailedAt = time.Now()
				timeMu.Unlock()
				return nil, errors.New("connection refused")
			case "127.0.0.1:8443":
				timeMu.Lock()
				thirdStartedAt = time.Now()
				timeMu.Unlock()
				return winConn, nil
			default:
				return nil, errors.New("unexpected addr: " + addr)
			}
		}

		// With 2s timeout and 3 addresses, stagger is capped at defaultDialFallbackDelay (150ms),
		// so a 2nd stagger would add another 150ms (~300ms total) if fast-advance were missing.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer func() {
			cancel()
			dials.wait(t, "dial goroutines to exit")
			_ = winConn.Close()
		}()

		start := time.Now()
		dc := newLoopbackDialContext(res, dialFn)
		conn, err := dc(ctx, "tcp", "localhost:8443")
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("DialContext(3 addrs) error = %v, want nil", err)
		}
		_ = conn.Close()

		timeMu.Lock()
		advanceGap := thirdStartedAt.Sub(secondFailedAt)
		timeMu.Unlock()
		if advanceGap >= defaultDialFallbackDelay/2 {
			t.Fatalf("3rd address started %v after 2nd failed, want immediate advance < %v", advanceGap, defaultDialFallbackDelay/2)
		}
		if elapsed >= 260*time.Millisecond {
			t.Fatalf("DialContext(3 addrs) took %v, want single-stagger failover < 260ms", elapsed)
		}
		waitClosedTimeout(t, stalledDone, time.Second, "stalled first dial to exit")
	})

	t.Run("three_addresses_two_stalled_resets_timer_and_reaches_third", func(t *testing.T) {
		res := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("::1")},
				{IP: net.ParseIP("127.0.0.2")},
				{IP: net.ParseIP("127.0.0.1")},
			},
		}
		stalledExited := make(chan struct{}, 2)
		winConn := newTrackingConn()
		var dials goroutineTracker

		dialFn := func(ctx context.Context, _, addr string) (net.Conn, error) {
			done := dials.enter()
			defer done()
			switch addr {
			case "[::1]:8443", "127.0.0.2:8443":
				defer func() {
					stalledExited <- struct{}{}
				}()
				<-ctx.Done()
				return nil, ctx.Err()
			case "127.0.0.1:8443":
				return winConn, nil
			default:
				return nil, errors.New("unexpected addr: " + addr)
			}
		}

		// With 600ms timeout and 3 addresses, stagger is 100ms (2 staggers = 200ms < 600ms).
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer func() {
			cancel()
			dials.wait(t, "dial goroutines to exit")
			_ = winConn.Close()
		}()

		dc := newLoopbackDialContext(res, dialFn)
		conn, err := dc(ctx, "tcp", "localhost:8443")
		if err != nil {
			t.Fatalf("DialContext(2 stalled, 3rd healthy) error = %v, want nil", err)
		}
		if conn != winConn {
			_ = conn.Close()
			t.Fatal("DialContext(2 stalled, 3rd healthy) returned unexpected conn")
		}
		_ = conn.Close()
		for i := range 2 {
			waitRecvTimeout(t, stalledExited, time.Second, fmt.Sprintf("stalled dial %d to exit after 3rd address won", i))
		}
	})

	t.Run("first_refused_second_stalled_resets_timer_and_reaches_third", func(t *testing.T) {
		res := &stubResolver{
			ips: []net.IPAddr{
				{IP: net.ParseIP("::1")},
				{IP: net.ParseIP("127.0.0.2")},
				{IP: net.ParseIP("127.0.0.1")},
			},
		}
		stalledExited := make(chan struct{}, 1)
		winConn := newTrackingConn()

		// Behavioral regression check pinning errCh stagger timer re-arming
		// (resetTimer in dialVerifiedAddrs; removing it fails the gap check
		// below), rather than withDialDeadline or the deadline-boundary guard
		// (which are pinned by short_timeout_through_http_transport_scales_stagger_and_succeeds,
		// parent_cancel_without_deadline_propagates_to_inner_dial, and
		// winner_arriving_as_deadline_expires_is_preserved).
		// With 1.2s timeout and 3 addresses, stagger is capped at
		// defaultDialFallbackDelay (150ms). Delaying the 1st refusal by 90ms
		// (0.6x stagger) distinguishes a re-armed timer (2nd->3rd gap ~150ms)
		// from an un-reset original timer (gap ~60ms).
		const firstRefusalDelay = 90 * time.Millisecond
		var (
			timeMu          sync.Mutex
			secondStartedAt time.Time
			thirdStartedAt  time.Time
			dials           goroutineTracker
		)

		dialFn := func(ctx context.Context, _, addr string) (net.Conn, error) {
			done := dials.enter()
			defer done()
			switch addr {
			case "[::1]:8443":
				timer := time.NewTimer(firstRefusalDelay)
				defer timer.Stop()
				select {
				case <-timer.C:
					return nil, errors.New("ipv6 connection refused")
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			case "127.0.0.2:8443":
				timeMu.Lock()
				secondStartedAt = time.Now()
				timeMu.Unlock()
				defer func() {
					stalledExited <- struct{}{}
				}()
				<-ctx.Done()
				return nil, ctx.Err()
			case "127.0.0.1:8443":
				timeMu.Lock()
				thirdStartedAt = time.Now()
				timeMu.Unlock()
				return winConn, nil
			default:
				return nil, errors.New("unexpected addr: " + addr)
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		defer func() {
			cancel()
			dials.wait(t, "dial goroutines to exit")
			_ = winConn.Close()
		}()

		dc := newLoopbackDialContext(res, dialFn)
		conn, err := dc(ctx, "tcp", "localhost:8443")
		if err != nil {
			t.Fatalf("DialContext(1st refused, 2nd stalled, 3rd healthy) error = %v, want nil", err)
		}
		if conn != winConn {
			_ = conn.Close()
			t.Fatal("DialContext(1st refused, 2nd stalled, 3rd healthy) returned unexpected conn")
		}
		_ = conn.Close()
		waitRecvTimeout(t, stalledExited, time.Second, "stalled 2nd dial to exit after 3rd address won")
		timeMu.Lock()
		rearmGap := thirdStartedAt.Sub(secondStartedAt)
		timeMu.Unlock()
		const minRearmGap = 90 * time.Millisecond // 0.6x stagger (150ms)
		if rearmGap < minRearmGap {
			t.Fatalf("3rd address started %v after 2nd launched, want re-armed stagger >= %v", rearmGap, minRearmGap)
		}
	})

	t.Run("winner_arriving_as_deadline_expires_is_preserved", func(t *testing.T) {
		for iter := range 32 {
			func() {
				gotDialCtx := make(chan context.Context, 1)
				releaseWinner := make(chan struct{})
				unblockWinner := sync.OnceFunc(func() {
					close(releaseWinner)
				})
				var dials goroutineTracker
				winConn := newTrackingConn()

				var ctx *boundaryDeadlineContext
				ctx = newBoundaryDeadlineContext(time.Now().Add(time.Second), func() {
					// Runs right when the main select evaluates <-ctx.Done(), after the
					// non-blocking winCh priority check took default. Release the winning
					// dial, wait until it stores winner and cancels dialCtx, then expire
					// ctx before returning the already-closed Done channel to select.
					dialCtx := waitRecv(t, gotDialCtx, fmt.Sprintf("iter %d: winning dial context", iter))
					unblockWinner()
					waitClosed(t, dialCtx.Done(), fmt.Sprintf("iter %d: dialCtx cancellation after winner", iter))
					ctx.expire(context.DeadlineExceeded)
				})
				defer func() {
					unblockWinner()
					ctx.baseCancel()
					dials.wait(t, fmt.Sprintf("iter %d: dial goroutines to exit", iter))
					_ = winConn.Close()
				}()

				dialFn := func(dialCtx context.Context, _, addr string) (net.Conn, error) {
					done := dials.enter()
					defer done()
					if addr == "[::1]:8443" {
						gotDialCtx <- dialCtx
						select {
						case <-releaseWinner:
							return winConn, nil
						case <-dialCtx.Done():
							return nil, dialCtx.Err()
						}
					}
					<-dialCtx.Done()
					return nil, dialCtx.Err()
				}

				conn, err := dialVerifiedAddrs(ctx, dialFn, "tcp", []string{"::1", "127.0.0.1"}, "8443")
				if err != nil {
					t.Fatalf("iter %d: dialVerifiedAddrs() error = %v, want nil (winner should be preserved on deadline boundary)", iter, err)
				}
				if conn != winConn {
					if conn != nil {
						_ = conn.Close()
					}
					t.Fatalf("iter %d: dialVerifiedAddrs() returned unexpected conn", iter)
				}
				if winConn.closed.Load() {
					t.Fatalf("iter %d: winning connection was unexpectedly closed", iter)
				}
				_ = conn.Close()
			}()
		}
	})

	t.Run("winner_arriving_as_context_canceled_does_not_leak", func(t *testing.T) {
		for iter := range 32 {
			func() {
				gotWinnerCtx := make(chan context.Context, 1)
				releaseWinner := make(chan struct{})
				releaseErr := make(chan struct{})
				errReturning := make(chan struct{})
				firstDone := make(chan struct{})
				unblockWinner := sync.OnceFunc(func() {
					close(releaseWinner)
				})
				unblockErr := sync.OnceFunc(func() {
					close(releaseErr)
				})
				var dials goroutineTracker
				winConn := newTrackingConn()

				var ctx *boundaryDeadlineContext
				ctx = newBoundaryDeadlineContext(time.Now().Add(4*time.Millisecond), func() {
					dialCtx := waitRecv(t, gotWinnerCtx, fmt.Sprintf("iter %d: winning dial context", iter))
					unblockWinner()
					waitClosed(t, dialCtx.Done(), fmt.Sprintf("iter %d: dialCtx cancellation after winner", iter))
					unblockErr()
					waitClosed(t, errReturning, fmt.Sprintf("iter %d: sibling dial error return", iter))
					runtime.Gosched()
					ctx.expire(context.Canceled)
				})
				defer func() {
					unblockWinner()
					unblockErr()
					ctx.baseCancel()
					dials.wait(t, fmt.Sprintf("iter %d: dial goroutines to exit", iter))
					_ = winConn.Close()
				}()
				ctx.skipDone.Store(1)

				dialFn := func(dialCtx context.Context, _, addr string) (net.Conn, error) {
					done := dials.enter()
					defer done()
					if addr == "[::1]:8443" {
						defer close(firstDone)
						<-releaseErr
						close(errReturning)
						return nil, errors.New("sibling failure")
					}
					gotWinnerCtx <- dialCtx
					<-releaseWinner
					return winConn, nil
				}

				conn, err := dialVerifiedAddrs(ctx, dialFn, "tcp", []string{"::1", "127.0.0.1"}, "8443")
				waitClosed(t, firstDone, fmt.Sprintf("iter %d: sibling dial exit", iter))
				if conn != nil {
					_ = conn.Close()
					t.Fatalf("iter %d: returned non-nil conn with err=%v, want nil on context.Canceled", iter, err)
				}
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("iter %d: error = %v, want context.Canceled", iter, err)
				}
				waitClosed(t, winConn.closedCh, fmt.Sprintf("iter %d: winning connection close on parent cancel", iter))
				if !winConn.closed.Load() {
					t.Fatalf("iter %d: winConn.closed = false, want true", iter)
				}
			}()
		}
	})

	t.Run("late_winner_after_parent_cancel_is_closed_and_returns_canceled", func(t *testing.T) {
		// Cancel parent just before the winning dial returns, racing its
		// completion against dialVerifiedAddrs's <-ctx.Done() branch (see
		// TestDialVerifiedAddrsClosesLateWinnerAfterCanceledReturn for
		// deterministic post-return worker-side close coverage inside launch).
		for iter := range 32 {
			func() {
				gotWinnerCtx := make(chan context.Context, 1)
				releaseWinner := make(chan struct{})
				winnerReturning := make(chan struct{})
				unblockWinner := sync.OnceFunc(func() {
					close(releaseWinner)
				})
				var dials goroutineTracker
				winConn := newTrackingConn()

				var ctx *boundaryDeadlineContext
				ctx = newBoundaryDeadlineContext(time.Now().Add(time.Second), func() {
					waitRecv(t, gotWinnerCtx, fmt.Sprintf("iter %d: winning dial context", iter))
					ctx.expire(context.Canceled)
					unblockWinner()
					waitClosed(t, winnerReturning, fmt.Sprintf("iter %d: winning dial return after parent cancel", iter))
				})
				defer func() {
					unblockWinner()
					ctx.baseCancel()
					dials.wait(t, fmt.Sprintf("iter %d: dial goroutines to exit", iter))
					_ = winConn.Close()
				}()

				dialFn := func(dialCtx context.Context, _, addr string) (net.Conn, error) {
					done := dials.enter()
					defer done()
					if addr == "[::1]:8443" {
						gotWinnerCtx <- dialCtx
						<-releaseWinner
						close(winnerReturning)
						return winConn, nil
					}
					<-dialCtx.Done()
					return nil, dialCtx.Err()
				}

				conn, err := dialVerifiedAddrs(ctx, dialFn, "tcp", []string{"::1", "127.0.0.1"}, "8443")
				if conn != nil {
					_ = conn.Close()
					t.Fatalf("iter %d: returned non-nil conn with err=%v, want nil after parent cancel", iter, err)
				}
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("iter %d: error = %v, want context.Canceled", iter, err)
				}
				waitClosed(t, winConn.closedCh, fmt.Sprintf("iter %d: late winning connection close after parent cancel", iter))
				if !winConn.closed.Load() {
					t.Fatalf("iter %d: winConn.closed = false, want true", iter)
				}
			}()
		}
	})

	t.Run("dialVerifiedAddrs_edge_cases", func(t *testing.T) {
		t.Run("empty_verified_returns_error_without_dialing", func(t *testing.T) {
			var calls atomic.Int32
			dialFn := func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				return nil, errors.New("unexpected dial")
			}
			conn, err := dialVerifiedAddrs(context.Background(), dialFn, "tcp", nil, "8443")
			if conn != nil {
				_ = conn.Close()
				t.Fatal("dialVerifiedAddrs(empty) returned non-nil conn")
			}
			if err == nil || !strings.Contains(err.Error(), "no verified loopback addresses") {
				t.Fatalf("dialVerifiedAddrs(empty) error = %v, want no verified loopback addresses", err)
			}
			if calls.Load() != 0 {
				t.Fatalf("dialVerifiedAddrs(empty) made %d calls, want 0", calls.Load())
			}
		})

		t.Run("single_verified_dials_directly", func(t *testing.T) {
			wantConn := newTrackingConn()
			var (
				calls  atomic.Int32
				gotDst string
			)
			dialFn := func(_ context.Context, _, addr string) (net.Conn, error) {
				calls.Add(1)
				gotDst = addr
				return wantConn, nil
			}
			conn, err := dialVerifiedAddrs(context.Background(), dialFn, "tcp", []string{"127.0.0.1"}, "8443")
			if err != nil {
				t.Fatalf("dialVerifiedAddrs(single) error = %v, want nil", err)
			}
			if conn != wantConn {
				_ = conn.Close()
				t.Fatal("dialVerifiedAddrs(single) returned unexpected conn")
			}
			_ = conn.Close()
			if calls.Load() != 1 || gotDst != "127.0.0.1:8443" {
				t.Fatalf("calls=%d dst=%q, want 1 and 127.0.0.1:8443", calls.Load(), gotDst)
			}
		})

		t.Run("pre_expired_context_makes_zero_dial_calls", func(t *testing.T) {
			var calls atomic.Int32
			dialFn := func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				return nil, errors.New("unexpected dial")
			}
			expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			defer cancel()

			for _, addrs := range [][]string{{"127.0.0.1"}, {"::1", "127.0.0.1"}} {
				conn, err := dialVerifiedAddrs(expiredCtx, dialFn, "tcp", addrs, "8443")
				if conn != nil {
					_ = conn.Close()
					t.Fatalf("dialVerifiedAddrs(expired, %v) returned non-nil conn", addrs)
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("dialVerifiedAddrs(expired, %v) error = %v, want DeadlineExceeded", addrs, err)
				}
			}
			if calls.Load() != 0 {
				t.Fatalf("dialVerifiedAddrs(expired) made %d calls, want 0", calls.Load())
			}
		})
	})

	t.Run("dialFallbackDelay_bounds", func(t *testing.T) {
		for _, n := range []int{0, 1, 2, 3} {
			if got := dialFallbackDelay(context.Background(), n); got != defaultDialFallbackDelay {
				t.Errorf("dialFallbackDelay(Background, %d) = %v, want %v", n, got, defaultDialFallbackDelay)
			}
		}

		expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancelExpired()
		if got := dialFallbackDelay(expiredCtx, 2); got != 0 {
			t.Errorf("dialFallbackDelay(expired, 2) = %v, want 0", got)
		}

		shortCtx, cancelShort := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancelShort()
		for _, n := range []int{0, 1} {
			if got := dialFallbackDelay(shortCtx, n); got != defaultDialFallbackDelay {
				t.Errorf("dialFallbackDelay(short, %d) = %v, want %v", n, got, defaultDialFallbackDelay)
			}
		}
		if got := dialFallbackDelay(shortCtx, 2); got <= 0 || got > 30*time.Millisecond {
			t.Errorf("dialFallbackDelay(120ms, 2) = %v, want in (0, 30ms]", got)
		}
		if got := dialFallbackDelay(shortCtx, 3); got <= 0 || got > 20*time.Millisecond {
			t.Errorf("dialFallbackDelay(120ms, 3) = %v, want in (0, 20ms]", got)
		}

		longCtx, cancelLong := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelLong()
		if got := dialFallbackDelay(longCtx, 2); got != defaultDialFallbackDelay {
			t.Errorf("dialFallbackDelay(2s, 2) = %v, want %v", got, defaultDialFallbackDelay)
		}
	})
}

func TestDialVerifiedAddrsClosesLateWinnerAfterCanceledReturn(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())

	started := make(chan struct{})
	release := make(chan struct{})
	unblockRelease := sync.OnceFunc(func() {
		close(release)
	})
	var (
		startedOnce sync.Once
		dials       goroutineTracker
	)
	winConn := newTrackingConn()
	defer func() {
		cancel()
		unblockRelease()
		dials.wait(t, "dial goroutines to exit")
		_ = winConn.Close()
	}()

	dialFn := func(dialCtx context.Context, _, addr string) (net.Conn, error) {
		done := dials.enter()
		defer done()
		switch addr {
		case "[::1]:8443":
			startedOnce.Do(func() {
				close(started)
			})
			<-release
			return winConn, nil
		case "127.0.0.1:8443":
			<-dialCtx.Done()
			return nil, dialCtx.Err()
		default:
			return nil, errors.New("unexpected addr: " + addr)
		}
	}

	cancelDone := make(chan struct{})
	go func() {
		defer close(cancelDone)
		select {
		case <-started:
			cancel()
		case <-ctx.Done():
		}
	}()
	defer func() {
		cancel()
		drainClosed(t, cancelDone, "parent cancellation helper")
	}()

	conn, err := dialVerifiedAddrs(ctx, dialFn, "tcp", []string{"::1", "127.0.0.1"}, "8443")
	cancel()
	waitClosed(t, cancelDone, "parent cancellation helper")
	if conn != nil {
		_ = conn.Close()
		t.Fatalf("dialVerifiedAddrs(...) conn = %v, want nil (err=%v)", conn, err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("dialVerifiedAddrs(...) error = %v, want context.Canceled", err)
	}
	if winConn.closed.Load() {
		t.Fatal("winConn.closed = true before release, want false until late winner returns")
	}

	unblockRelease()

	waitClosedTimeout(t, winConn.closedCh, time.Second, "late winning connection close after canceled return")
	if !winConn.closed.Load() {
		t.Fatal("winConn.closed = false, want true")
	}
}

func TestDefaultTransportTLS12Floor(t *testing.T) {
	t.Run("default_https_transport_sets_tls12_floor_and_http2", func(t *testing.T) {
		tr, err := buildTransport(probeOptions{
			target:  "https://127.0.0.1:13133/",
			timeout: time.Second,
		})
		if err != nil {
			t.Fatalf("buildTransport(default) error = %v", err)
		}
		if tr.TLSClientConfig == nil {
			t.Fatal("default transport TLSClientConfig = nil, want non-nil with MinVersion TLS 1.2")
		}
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Errorf("default transport MinVersion = %#x, want %#x (TLS 1.2)", tr.TLSClientConfig.MinVersion, tls.VersionTLS12)
		}
		if tr.TLSClientConfig.InsecureSkipVerify {
			t.Error("default transport InsecureSkipVerify = true, want false")
		}
		if tr.TLSClientConfig.RootCAs != nil {
			t.Error("default transport RootCAs != nil, want nil (system roots)")
		}
		if !tr.DisableKeepAlives {
			t.Error("default transport DisableKeepAlives = false, want true")
		}
		if !tr.ForceAttemptHTTP2 {
			t.Error("default transport ForceAttemptHTTP2 = false, want true")
		}
	})

	t.Run("tls11_only_server_rejected_across_default_ca_and_insecure_paths", func(t *testing.T) {
		tls11Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		tls11Srv.TLS = &tls.Config{
			MinVersion: tls.VersionTLS10,
			MaxVersion: tls.VersionTLS11,
		}
		tls11Srv.StartTLS()
		t.Cleanup(tls11Srv.Close)
		caPath := writeServerCertPEM(t, tls11Srv)

		for _, tc := range []struct {
			name string
			args []string
		}{
			{name: "default_https", args: []string{tls11Srv.URL}},
			{name: "ca_file", args: []string{"--ca-file", caPath, tls11Srv.URL}},
			{name: "insecure", args: []string{"--insecure", tls11Srv.URL}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				code := run(context.Background(), tc.args, mapGetenv(nil), &stderr)
				if code != 1 {
					t.Fatalf("run(%s against TLS 1.1) = %d (stderr=%q), want 1", tc.name, code, stderr.String())
				}
				if !strings.Contains(stderr.String(), "protocol version") {
					t.Errorf("run(%s against TLS 1.1) stderr = %q, want protocol version error", tc.name, stderr.String())
				}
			})
		}
	})
}

func TestMalformedURLDoesNotLeakCredentials(t *testing.T) {
	cases := []struct {
		name      string
		rawURL    string
		wantSub   string
		forbidden []string
	}{
		{
			name:      "invalid_port_with_userinfo",
			rawURL:    "http://probeuser:probesecret@127.0.0.1:badport/healthz",
			wantSub:   "invalid port",
			forbidden: []string{"badport"},
		},
		{
			name:      "password_with_slash",
			rawURL:    "http://probeuser:probesecret/abc@127.0.0.1:13133/healthz",
			wantSub:   "invalid port",
			forbidden: []string{"/abc"},
		},
		{
			name:      "password_with_question_mark",
			rawURL:    "http://probeuser:probesecret?abc@127.0.0.1:13133/healthz",
			wantSub:   "invalid port",
			forbidden: []string{"?abc"},
		},
		{
			name:      "password_with_fragment",
			rawURL:    "http://probeuser:probesecret#abc@127.0.0.1:13133/healthz",
			wantSub:   "invalid port",
			forbidden: []string{"#abc"},
		},
		{
			name:      "password_with_encoded_at",
			rawURL:    "http://probeuser:probesecret%40127.0.0.1:13133/healthz",
			wantSub:   "invalid port",
			forbidden: []string{"%40"},
		},
		{
			name:    "bracketed_host_with_userinfo",
			rawURL:  "http://[probeuser:probesecret]/healthz",
			wantSub: "invalid host",
		},
		{
			name:      "invalid_host_character_with_userinfo",
			rawURL:    "http://probeuser:probesecret@bad{host/healthz",
			wantSub:   "invalid character in host name",
			forbidden: []string{"{"},
		},
		{
			name:      "invalid_percent_escape_in_path_with_userinfo",
			rawURL:    "http://probeuser:probesecret@127.0.0.1/%zz",
			wantSub:   "invalid URL escape",
			forbidden: []string{"%zz"},
		},
		{
			name:      "invalid_percent_escape_in_password",
			rawURL:    "http://probeuser:probesecret%zz@127.0.0.1/healthz",
			wantSub:   "invalid URL escape",
			forbidden: []string{"%zz"},
		},
		{
			name:    "unclosed_ipv6_bracket_with_userinfo",
			rawURL:  "http://probeuser:probesecret@[::1/healthz",
			wantSub: "missing ']'",
		},
		{
			name:    "missing_scheme_with_userinfo",
			rawURL:  "://probeuser:probesecret@127.0.0.1/healthz",
			wantSub: "missing protocol scheme",
		},
		{
			name:    "control_char_with_userinfo",
			rawURL:  "http://probeuser:probesecret@127.0.0.1/healthz\n",
			wantSub: "control character",
		},
		{
			name:      "numeric_password_prefix_with_slash_and_unparsed_at",
			rawURL:    "http://localhost:12345/remaining@127.0.0.1:13133/healthz",
			wantSub:   "unexpected '@' outside userinfo",
			forbidden: []string{"localhost", "12345", "remaining", "127.0.0.1"},
		},
		{
			name:      "numeric_password_prefix_with_query_and_unparsed_at",
			rawURL:    "http://localhost:12345?remaining@127.0.0.1:13133/healthz",
			wantSub:   "unexpected '@' outside userinfo",
			forbidden: []string{"localhost", "12345", "remaining", "127.0.0.1"},
		},
		{
			name:      "numeric_password_prefix_with_fragment_and_unparsed_at",
			rawURL:    "http://localhost:12345#remaining@127.0.0.1:13133/healthz",
			wantSub:   "unexpected '@' outside userinfo",
			forbidden: []string{"localhost", "12345", "remaining", "127.0.0.1"},
		},
		{
			name:      "userinfo_with_extra_at_in_path",
			rawURL:    "http://probeuser:probesecret@127.0.0.1:13133/extra@other",
			wantSub:   "unexpected '@' outside userinfo",
			forbidden: []string{"extra", "other"},
		},
		{
			name:      "mixed_encoded_and_literal_at_in_path",
			rawURL:    "http://probeuser:probesecret@127.0.0.1:13133/a%40b@c",
			wantSub:   "unexpected '@' outside userinfo",
			forbidden: []string{"a%40b", "@c"},
		},
		{
			name:      "mixed_encoded_and_literal_at_in_query",
			rawURL:    "http://probeuser:probesecret@127.0.0.1:13133/healthz?a=1%402&b=c@d",
			wantSub:   "unexpected '@' outside userinfo",
			forbidden: []string{"1%402", "c@d"},
		},
		{
			name:      "mixed_encoded_and_literal_at_in_fragment",
			rawURL:    "http://probeuser:probesecret@127.0.0.1:13133/healthz#f%401@2",
			wantSub:   "unexpected '@' outside userinfo",
			forbidden: []string{"f%401", "@2"},
		},
		{
			name:      "omitted_scheme_with_username_and_numeric_password",
			rawURL:    "probeuser:12345/remaining@127.0.0.1:13133/healthz",
			wantSub:   "must be http or https",
			forbidden: []string{"12345", "remaining"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			forbidden := append([]string{"probeuser", "probesecret"}, tc.forbidden...)
			if _, err := validateTargetURL(tc.rawURL); err == nil {
				t.Fatalf("validateTargetURL(%q) = nil, want error", tc.rawURL)
			} else {
				msg := err.Error()
				for _, secret := range forbidden {
					if strings.Contains(msg, secret) {
						t.Errorf("validateTargetURL error leaked %q: %q", secret, msg)
					}
				}
				if !strings.Contains(msg, tc.wantSub) {
					t.Errorf("validateTargetURL error = %q, want substring %q", msg, tc.wantSub)
				}
			}

			var stderr bytes.Buffer
			code := run(context.Background(), []string{tc.rawURL}, mapGetenv(nil), &stderr)
			if code != 1 {
				t.Fatalf("run(%q) = %d (stderr=%q), want 1", tc.rawURL, code, stderr.String())
			}
			out := stderr.String()
			for _, secret := range forbidden {
				if strings.Contains(out, secret) {
					t.Errorf("run stderr leaked %q: %q", secret, out)
				}
			}
			if !strings.Contains(out, tc.wantSub) {
				t.Errorf("run stderr = %q, want substring %q", out, tc.wantSub)
			}
		})
	}

	t.Run("sanitizeURLError_unwraps_nested_and_nil_inner_url_errors", func(t *testing.T) {
		if got := sanitizeURLError(nil); got != nil {
			t.Fatalf("sanitizeURLError(nil) = %v, want nil", got)
		}

		sentinel := errors.New("dial failure")
		nested := &url.Error{
			Op:  "Get",
			URL: "http://probeuser:probesecret@127.0.0.1:13133/",
			Err: &url.Error{
				Op:  "parse",
				URL: "http://probeuser:probesecret@127.0.0.1:badport/",
				Err: sentinel,
			},
		}
		got := sanitizeURLError(nested)
		if !errors.Is(got, sentinel) {
			t.Fatalf("sanitizeURLError(nested) = %v, want errors.Is(sentinel)", got)
		}
		for _, secret := range []string{"probeuser", "probesecret"} {
			if strings.Contains(got.Error(), secret) {
				t.Errorf("sanitizeURLError(nested) leaked %q: %q", secret, got.Error())
			}
		}

		nilInner := &url.Error{
			Op:  "parse",
			URL: "http://probeuser:probesecret@127.0.0.1:badport/",
		}
		gotNil := sanitizeURLError(nilInner)
		if gotNil == nil {
			t.Fatal("sanitizeURLError(nil inner) = nil, want non-nil fallback error")
		}
		for _, secret := range []string{"probeuser", "probesecret"} {
			if strings.Contains(gotNil.Error(), secret) {
				t.Errorf("sanitizeURLError(nil inner) leaked %q: %q", secret, gotNil.Error())
			}
		}
	})

	t.Run("sanitizeURLError_unwraps_wrapped_url_error", func(t *testing.T) {
		sentinel := errors.New("dial failure")
		wrapped := fmt.Errorf("wrapped: %w", &url.Error{
			Op:  "Get",
			URL: "http://probeuser:probesecret@127.0.0.1/",
			Err: sentinel,
		})
		got := sanitizeURLError(wrapped)
		if !errors.Is(got, sentinel) {
			t.Fatalf("sanitizeURLError(wrapped) = %v, want errors.Is(sentinel)", got)
		}
		var urlErr *url.Error
		if errors.As(got, &urlErr) {
			t.Errorf("sanitizeURLError(wrapped) retained *url.Error wrapper: %v", got)
		}
		for _, secret := range []string{"probeuser", "probesecret"} {
			if strings.Contains(got.Error(), secret) {
				t.Errorf("sanitizeURLError(wrapped) leaked %q: %q", secret, got.Error())
			}
		}

		multiWrapped := fmt.Errorf("outer: %w", fmt.Errorf("mid: %w", &url.Error{
			Op:  "Get",
			URL: "http://user%40corp:secret%40pw@127.0.0.1:13133/p%401?tok=q%402#f%403",
			Err: sentinel,
		}))
		gotMulti := sanitizeURLError(multiWrapped)
		if !errors.Is(gotMulti, sentinel) {
			t.Fatalf("sanitizeURLError(multiWrapped) = %v, want errors.Is(sentinel)", gotMulti)
		}
		if errors.As(gotMulti, &urlErr) {
			t.Errorf("sanitizeURLError(multiWrapped) retained *url.Error wrapper: %v", gotMulti)
		}
		for _, secret := range []string{"user", "corp", "secret", "pw", "%40", "p%401", "tok", "q%402", "f%403"} {
			if strings.Contains(gotMulti.Error(), secret) {
				t.Errorf("sanitizeURLError(multiWrapped) leaked %q: %q", secret, gotMulti.Error())
			}
		}

		wrappedEcho := fmt.Errorf("outer: %w", &url.Error{
			Op:  "parse",
			URL: "http://user%40corp:secret%40pw@127.0.0.1:badport/p%401",
			Err: fmt.Errorf("invalid port %q after host", ":secret%40pw"),
		})
		gotEcho := sanitizeURLError(wrappedEcho)
		if gotEcho == nil || gotEcho.Error() != "invalid port after host" {
			t.Fatalf("sanitizeURLError(wrappedEcho) = %v, want %q", gotEcho, "invalid port after host")
		}
		for _, secret := range []string{"user", "corp", "secret", "pw", "%40", "badport"} {
			if strings.Contains(gotEcho.Error(), secret) {
				t.Errorf("sanitizeURLError(wrappedEcho) leaked %q: %q", secret, gotEcho.Error())
			}
		}
	})

	t.Run("sanitizeURLError_typed_nil_url_error_does_not_panic", func(t *testing.T) {
		var typedNil *url.Error
		if got := sanitizeURLError(typedNil); got == nil || got.Error() != "invalid URL" {
			t.Fatalf("sanitizeURLError(typedNil) = %v, want invalid URL", got)
		}
		wrappedTypedNil := fmt.Errorf("wrap: %w", typedNil)
		if got := sanitizeURLError(wrappedTypedNil); got == nil || got.Error() != "invalid URL" {
			t.Fatalf("sanitizeURLError(wrappedTypedNil) = %v, want invalid URL", got)
		}
	})

	t.Run("sanitizeURLError_16_hop_boundary_and_overflow", func(t *testing.T) {
		sentinel := errors.New("dial failure")
		wrapN := func(n int) error {
			err := sentinel
			for range n {
				err = &url.Error{
					Op:  "Get",
					URL: "http://probeuser:probesecret@127.0.0.1:13133/",
					Err: err,
				}
			}
			return err
		}

		got16 := sanitizeURLError(wrapN(16))
		if !errors.Is(got16, sentinel) {
			t.Fatalf("sanitizeURLError(16 hops) = %v, want errors.Is(sentinel)", got16)
		}
		for _, secret := range []string{"probeuser", "probesecret"} {
			if strings.Contains(got16.Error(), secret) {
				t.Errorf("sanitizeURLError(16 hops) leaked %q: %q", secret, got16.Error())
			}
		}

		got17 := sanitizeURLError(wrapN(17))
		if got17 == nil || got17.Error() != "invalid URL" {
			t.Fatalf("sanitizeURLError(17 hops) = %v, want invalid URL", got17)
		}
		if errors.Is(got17, sentinel) {
			t.Fatalf("sanitizeURLError(17 hops) unexpectedly unwrapped past depth cap")
		}
		for _, secret := range []string{"probeuser", "probesecret"} {
			if strings.Contains(got17.Error(), secret) {
				t.Errorf("sanitizeURLError(17 hops) leaked %q: %q", secret, got17.Error())
			}
		}
	})

	t.Run("sanitizeURLError_wrapped_inner_echoing_errors", func(t *testing.T) {
		cases := []struct {
			name      string
			err       error
			want      string
			forbidden []string
		}{
			{
				name:      "wrapped_escape_error",
				err:       fmt.Errorf("outer: %w", url.EscapeError("%s1")),
				want:      "invalid URL escape",
				forbidden: []string{"%s1"},
			},
			{
				name:      "wrapped_invalid_host_char",
				err:       fmt.Errorf("outer: %w", url.InvalidHostError("{")),
				want:      "invalid character in host name",
				forbidden: []string{"{"},
			},
			{
				name:      "wrapped_invalid_port_after_host",
				err:       fmt.Errorf("outer: %w", fmt.Errorf("invalid port %q after host", ":secretpw")),
				want:      "invalid port after host",
				forbidden: []string{"secretpw"},
			},
			{
				name:      "wrapped_invalid_host_parse_addr",
				err:       fmt.Errorf("outer: %w", fmt.Errorf("invalid host: ParseAddr(%q): unexpected character", "user:secretpw")),
				want:      "invalid host",
				forbidden: []string{"secretpw", "user:"},
			},
			{
				name:      "wrapped_location_parse_error",
				err:       fmt.Errorf("outer: %w", fmt.Errorf("failed to parse Location header %q: %s", "http://u:secretpw@127.0.0.1:bad/p?q=1#f", "invalid port")),
				want:      "failed to parse Location header",
				forbidden: []string{"secretpw", "127.0.0.1", "q=1", "#f"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := sanitizeURLError(tc.err)
				if got == nil || got.Error() != tc.want {
					t.Fatalf("sanitizeURLError(%s) = %v, want %q", tc.name, got, tc.want)
				}
				for _, secret := range tc.forbidden {
					if strings.Contains(got.Error(), secret) {
						t.Errorf("sanitizeURLError(%s) leaked %q: %q", tc.name, secret, got.Error())
					}
				}
			})
		}
	})
}

func TestProbeWithOptionsSanitizesClientDoAndRedirectErrors(t *testing.T) {
	t.Run("malformed_302_location_header_does_not_leak_credentials", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://rediruser:redirsecret123@127.0.0.1:badport/next?tok=qsec#frag")
			w.WriteHeader(http.StatusFound)
		}))
		t.Cleanup(srv.Close)

		forbidden := []string{"rediruser", "redirsecret123", "badport", "qsec", "frag"}

		err := probeWithOptions(context.Background(), probeOptions{
			target:  srv.URL,
			timeout: time.Second,
		})
		if err == nil {
			t.Fatal("probeWithOptions(302 malformed Location) = nil, want error")
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			t.Errorf("probeWithOptions(302 malformed Location) retained *url.Error wrapper: %v", err)
		}
		if !strings.Contains(err.Error(), "failed to parse Location header") {
			t.Errorf("probeWithOptions error = %q, want substring %q", err.Error(), "failed to parse Location header")
		}
		for _, secret := range forbidden {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("probeWithOptions error leaked %q: %q", secret, err.Error())
			}
		}

		var stderr bytes.Buffer
		code := run(context.Background(), []string{srv.URL}, mapGetenv(nil), &stderr)
		if code != 1 {
			t.Fatalf("run(302 malformed Location) = %d (stderr=%q), want 1", code, stderr.String())
		}
		out := stderr.String()
		if !strings.Contains(out, "failed to parse Location header") {
			t.Errorf("run stderr = %q, want substring %q", out, "failed to parse Location header")
		}
		for _, secret := range forbidden {
			if strings.Contains(out, secret) {
				t.Errorf("run stderr leaked %q: %q", secret, out)
			}
		}
	})

	t.Run("client_do_dial_failure_strips_url_error_wrapper", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		closedAddr := ln.Addr().String()
		_ = ln.Close()

		target := "http://probeuser:probesecret999@" + closedAddr + "/healthz"
		err = probeWithOptions(context.Background(), probeOptions{
			target:  target,
			timeout: time.Second,
		})
		if err == nil {
			t.Fatal("probeWithOptions(closed port) = nil, want error")
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			t.Errorf("probeWithOptions(closed port) retained *url.Error wrapper: %v", err)
		}
		if strings.Contains(err.Error(), "probesecret999") {
			t.Errorf("probeWithOptions(closed port) leaked password: %q", err.Error())
		}
		if strings.Contains(err.Error(), `Get "`) {
			t.Errorf("probeWithOptions(closed port) retained Get URL wrapper: %q", err.Error())
		}
	})

	t.Run("client_do_nested_url_error_from_dialer_sanitized", func(t *testing.T) {
		err := probeWithOptions(context.Background(), probeOptions{
			target:   "https://127.0.0.1:13133/healthz",
			timeout:  time.Second,
			insecure: true,
			dialFn: func(context.Context, string, string) (net.Conn, error) {
				return nil, &url.Error{
					Op:  "dial",
					URL: "https://dialuser:dialsecret999@127.0.0.1:13133/healthz?tok=dialtok#frag",
					Err: errors.New("dial refused"),
				}
			},
		})
		if err == nil {
			t.Fatal("probeWithOptions(dialer url.Error) = nil, want error")
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			t.Errorf("probeWithOptions(dialer url.Error) retained *url.Error wrapper: %v", err)
		}
		if !strings.Contains(err.Error(), "dial refused") {
			t.Errorf("probeWithOptions(dialer url.Error) = %q, want substring %q", err.Error(), "dial refused")
		}
		for _, secret := range []string{"dialuser", "dialsecret999", "dialtok", "frag", `Get "`} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("probeWithOptions(dialer url.Error) leaked %q: %q", secret, err.Error())
			}
		}
	})
}

func TestProbeTargetErrorOmitsUserinfoPathQueryFragment(t *testing.T) {
	forbidden := []string{
		"probeuser",
		"probesecret",
		"secret-path",
		"token",
		"qsecret123",
		"fragsecret456",
		"?",
		"#",
	}

	t.Run("unhealthy_response_omits_userinfo_path_query_and_fragment", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(srv.Close)

		parsed, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", srv.URL, err)
		}
		target := "http://probeuser:probesecret@" + parsed.Host + "/v1/secret-path?token=qsecret123#fragsecret456"
		wantSub := "unhealthy status 503 from http://" + parsed.Host

		err = probeWithOptions(context.Background(), probeOptions{
			target:  target,
			timeout: time.Second,
		})
		if err == nil {
			t.Fatal("probeWithOptions(unhealthy) = nil, want error")
		}
		if err.Error() != wantSub {
			t.Errorf("probeWithOptions(unhealthy) = %q, want %q", err.Error(), wantSub)
		}
		for _, secret := range forbidden {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("probeWithOptions(unhealthy) leaked %q: %q", secret, err.Error())
			}
		}

		var stderr bytes.Buffer
		code := run(context.Background(), []string{target}, mapGetenv(nil), &stderr)
		if code != 1 {
			t.Fatalf("run(unhealthy) = %d (stderr=%q), want 1", code, stderr.String())
		}
		out := stderr.String()
		if !strings.Contains(out, wantSub) {
			t.Errorf("run(unhealthy) stderr = %q, want substring %q", out, wantSub)
		}
		for _, secret := range forbidden {
			if strings.Contains(out, secret) {
				t.Errorf("run(unhealthy) stderr leaked %q: %q", secret, out)
			}
		}
	})

	t.Run("dial_error_omits_userinfo_path_query_and_fragment", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		closedAddr := ln.Addr().String()
		_ = ln.Close()

		target := "http://probeuser:probesecret@" + closedAddr + "/v1/secret-path?token=qsecret123#fragsecret456"
		wantPrefix := "probing http://" + closedAddr + ":"

		err = probeWithOptions(context.Background(), probeOptions{
			target:  target,
			timeout: time.Second,
		})
		if err == nil {
			t.Fatal("probeWithOptions(closed port) = nil, want error")
		}
		if !strings.HasPrefix(err.Error(), wantPrefix) {
			t.Errorf("probeWithOptions(closed port) = %q, want prefix %q", err.Error(), wantPrefix)
		}
		for _, secret := range forbidden {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("probeWithOptions(closed port) leaked %q: %q", secret, err.Error())
			}
		}

		var stderr bytes.Buffer
		code := run(context.Background(), []string{target}, mapGetenv(nil), &stderr)
		if code != 1 {
			t.Fatalf("run(closed port) = %d (stderr=%q), want 1", code, stderr.String())
		}
		out := stderr.String()
		if !strings.HasPrefix(out, wantPrefix) {
			t.Errorf("run(closed port) stderr = %q, want prefix %q", out, wantPrefix)
		}
		for _, secret := range forbidden {
			if strings.Contains(out, secret) {
				t.Errorf("run(closed port) stderr leaked %q: %q", secret, out)
			}
		}
	})

	t.Run("healthy_target_with_query_token_and_userinfo_still_succeeds", func(t *testing.T) {
		var sawPath, sawQuery, sawUser, sawPass string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawPath = r.URL.Path
			sawQuery = r.URL.RawQuery
			sawUser, sawPass, _ = r.BasicAuth()
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)

		parsed, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", srv.URL, err)
		}
		target := "http://probeuser:probesecret@" + parsed.Host + "/v1/healthz?token=qsecret123#fragsecret456"
		if err := probeWithOptions(context.Background(), probeOptions{
			target:  target,
			timeout: time.Second,
		}); err != nil {
			t.Fatalf("probeWithOptions(healthy with query token) = %v, want nil", err)
		}
		if sawPath != "/v1/healthz" || sawQuery != "token=qsecret123" || sawUser != "probeuser" || sawPass != "probesecret" {
			t.Fatalf("server saw path=%q query=%q user=%q pass=%q", sawPath, sawQuery, sawUser, sawPass)
		}
	})

	t.Run("insecure_flag_with_numeric_password_and_unparsed_at_does_not_leak_username", func(t *testing.T) {
		err := probeWithOptions(context.Background(), probeOptions{
			target:   "https://probeuser:12345/remaining@127.0.0.1:13133/healthz",
			timeout:  time.Second,
			insecure: true,
		})
		if err == nil {
			t.Fatal("probeWithOptions(insecure with unparsed @) = nil, want error")
		}
		if !strings.Contains(err.Error(), "unexpected '@' outside userinfo") {
			t.Errorf("error = %q, want unexpected '@' outside userinfo", err.Error())
		}
		for _, secret := range []string{"probeuser", "12345", "remaining", "loopback"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error leaked %q: %q", secret, err.Error())
			}
		}
	})
}

func TestHasUnparsedAtOutsideUserinfo(t *testing.T) {
	mustParse := func(t *testing.T, raw string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		return u
	}

	cases := []struct {
		name string
		u    *url.URL
		want bool
	}{
		{
			name: "nil_url",
			u:    nil,
			want: false,
		},
		{
			name: "percent_encoded_at_in_path",
			u:    mustParse(t, "http://127.0.0.1:13133/health%40v1"),
			want: false,
		},
		{
			name: "percent_encoded_at_in_fragment",
			u:    mustParse(t, "http://127.0.0.1:13133/#frag%401"),
			want: false,
		},
		{
			name: "percent_encoded_at_in_query",
			u:    mustParse(t, "http://127.0.0.1:13133/healthz?email=user%40example.com"),
			want: false,
		},
		{
			name: "percent_encoded_at_in_userinfo_path_query_fragment",
			u:    mustParse(t, "http://user%40corp:pass%40sec@127.0.0.1:13133/health%40v1?email=a%40b#frag%401"),
			want: false,
		},
		{
			name: "double_encoded_at_in_path_and_fragment",
			u:    mustParse(t, "http://127.0.0.1:13133/health%2540v1#frag%25401"),
			want: false,
		},
		{
			name: "percent_encoded_at_with_other_escapes",
			u:    mustParse(t, "http://127.0.0.1:13133/health%40v1%20ok#frag%401%20ok"),
			want: false,
		},
		{
			name: "literal_at_in_path",
			u:    mustParse(t, "http://127.0.0.1:13133/health@v1"),
			want: true,
		},
		{
			name: "literal_at_in_fragment",
			u:    mustParse(t, "http://127.0.0.1:13133/#frag@1"),
			want: true,
		},
		{
			name: "literal_at_in_query",
			u:    mustParse(t, "http://127.0.0.1:13133/healthz?email=user@example.com"),
			want: true,
		},
		{
			name: "mixed_percent_encoded_and_literal_at_in_path",
			u:    mustParse(t, "http://127.0.0.1:13133/a%40b@c"),
			want: true,
		},
		{
			name: "mixed_percent_encoded_and_literal_at_in_fragment",
			u:    mustParse(t, "http://127.0.0.1:13133/#f%401@2"),
			want: true,
		},
		{
			name: "mixed_percent_encoded_and_literal_at_in_query",
			u:    mustParse(t, "http://127.0.0.1:13133/healthz?a=1%402&b=c@d"),
			want: true,
		},
		{
			name: "struct_valid_rawpath_and_rawfragment_with_percent_encoded_at",
			u: &url.URL{
				Scheme:      "http",
				Host:        "127.0.0.1:13133",
				Path:        "/health@v1",
				RawPath:     "/health%40v1",
				Fragment:    "frag@1",
				RawFragment: "frag%401",
			},
			want: false,
		},
		{
			name: "struct_path_literal_at_with_empty_rawpath",
			u: &url.URL{
				Scheme: "http",
				Host:   "127.0.0.1:13133",
				Path:   "/health@v1",
			},
			want: true,
		},
		{
			name: "struct_fragment_literal_at_with_empty_rawfragment",
			u: &url.URL{
				Scheme:   "http",
				Host:     "127.0.0.1:13133",
				Fragment: "frag@1",
			},
			want: true,
		},
		{
			name: "struct_noncanonical_rawpath_with_literal_at",
			u: &url.URL{
				Scheme:  "http",
				Host:    "127.0.0.1:13133",
				Path:    "/clean",
				RawPath: "/noncanon@path",
			},
			want: true,
		},
		{
			name: "struct_noncanonical_rawfragment_with_literal_at",
			u: &url.URL{
				Scheme:      "http",
				Host:        "127.0.0.1:13133",
				Fragment:    "clean",
				RawFragment: "noncanon@frag",
			},
			want: true,
		},
		{
			name: "struct_invalid_rawpath_falls_back_to_escaped_path_with_at",
			u: &url.URL{
				Scheme:  "http",
				Host:    "127.0.0.1:13133",
				Path:    "/health@v1",
				RawPath: "/bad%zz",
			},
			want: true,
		},
		{
			name: "struct_invalid_rawfragment_falls_back_to_escaped_fragment_with_at",
			u: &url.URL{
				Scheme:      "http",
				Host:        "127.0.0.1:13133",
				Fragment:    "frag@1",
				RawFragment: "bad%zz",
			},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasUnparsedAtOutsideUserinfo(tc.u); got != tc.want {
				t.Errorf("hasUnparsedAtOutsideUserinfo(%#v) = %v, want %v", tc.u, got, tc.want)
			}
		})
	}
}

func TestPercentEncodedAtAcceptedAndRedacted(t *testing.T) {
	t.Run("validateTargetURL_accepts_percent_encoded_at", func(t *testing.T) {
		validURLs := []string{
			"http://127.0.0.1:13133/health%40v1",
			"http://127.0.0.1:13133/#frag%401",
			"http://127.0.0.1:13133/healthz?email=user%40example.com",
			"http://user%40corp:pass%40sec@127.0.0.1:13133/health%40v1?email=a%40b#frag%401",
		}
		for _, raw := range validURLs {
			u, err := validateTargetURL(raw)
			if err != nil {
				t.Errorf("validateTargetURL(%q) = %v, want nil", raw, err)
				continue
			}
			if got := formatTargetForError(u); got != "http://127.0.0.1:13133" {
				t.Errorf("formatTargetForError(%q) = %q, want %q", raw, got, "http://127.0.0.1:13133")
			}
		}
	})

	t.Run("healthy_probe_with_percent_encoded_userinfo_path_query_fragment_succeeds", func(t *testing.T) {
		var sawEscapedPath, sawPath, sawQuery, sawUser, sawPass string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawEscapedPath = r.URL.EscapedPath()
			sawPath = r.URL.Path
			sawQuery = r.URL.RawQuery
			sawUser, sawPass, _ = r.BasicAuth()
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)

		parsed, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", srv.URL, err)
		}
		target := "http://user%40corp:pass%40sec@" + parsed.Host + "/health%40v1?email=a%40b#frag%401"
		if err := probeWithOptions(context.Background(), probeOptions{
			target:  target,
			timeout: time.Second,
		}); err != nil {
			t.Fatalf("probeWithOptions(healthy percent-encoded %%40) = %v, want nil", err)
		}
		if sawEscapedPath != "/health%40v1" || sawPath != "/health@v1" || sawQuery != "email=a%40b" || sawUser != "user@corp" || sawPass != "pass@sec" {
			t.Fatalf("server saw escapedPath=%q path=%q query=%q user=%q pass=%q", sawEscapedPath, sawPath, sawQuery, sawUser, sawPass)
		}
	})

	forbidden := []string{
		"user",
		"corp",
		"pass",
		"sec",
		"secretpath",
		"%40",
		"email",
		"a%40b",
		"frag",
		"@",
	}

	t.Run("unhealthy_probe_with_percent_encoded_at_redacts_to_scheme_host", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(srv.Close)

		parsed, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", srv.URL, err)
		}
		target := "http://user%40corp:pass%40sec@" + parsed.Host + "/secretpath%40v1?email=a%40b#frag%401"
		want := "unhealthy status 503 from http://" + parsed.Host

		err = probeWithOptions(context.Background(), probeOptions{
			target:  target,
			timeout: time.Second,
		})
		if err == nil {
			t.Fatal("probeWithOptions(unhealthy percent-encoded %40) = nil, want error")
		}
		if err.Error() != want {
			t.Errorf("probeWithOptions(unhealthy) = %q, want %q", err.Error(), want)
		}
		for _, secret := range forbidden {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("probeWithOptions(unhealthy) leaked %q: %q", secret, err.Error())
			}
		}

		var stderr bytes.Buffer
		code := run(context.Background(), []string{target}, mapGetenv(nil), &stderr)
		if code != 1 {
			t.Fatalf("run(unhealthy) = %d (stderr=%q), want 1", code, stderr.String())
		}
		out := stderr.String()
		if !strings.Contains(out, want) {
			t.Errorf("run(unhealthy) stderr = %q, want substring %q", out, want)
		}
		for _, secret := range forbidden {
			if strings.Contains(out, secret) {
				t.Errorf("run(unhealthy) stderr leaked %q: %q", secret, out)
			}
		}
	})

	t.Run("dial_error_with_percent_encoded_at_redacts_to_scheme_host", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		closedAddr := ln.Addr().String()
		_ = ln.Close()

		target := "http://user%40corp:pass%40sec@" + closedAddr + "/secretpath%40v1?email=a%40b#frag%401"
		wantPrefix := "probing http://" + closedAddr + ":"

		err = probeWithOptions(context.Background(), probeOptions{
			target:  target,
			timeout: time.Second,
		})
		if err == nil {
			t.Fatal("probeWithOptions(closed port percent-encoded %40) = nil, want error")
		}
		if !strings.HasPrefix(err.Error(), wantPrefix) {
			t.Errorf("probeWithOptions(closed port) = %q, want prefix %q", err.Error(), wantPrefix)
		}
		for _, secret := range forbidden {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("probeWithOptions(closed port) leaked %q: %q", secret, err.Error())
			}
		}
	})
}
