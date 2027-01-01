// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Command healthcheck is a minimal, shell-free HTTP readiness/liveness probe
// bundled into distroless container images for Docker healthchecks.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultTargetURL         = "http://127.0.0.1:13133/"
	defaultProbeTimeout      = 3 * time.Second
	defaultDialFallbackDelay = 150 * time.Millisecond
	maxCAFileBytes           = 1 << 20

	envTimeout  = "HEALTHCHECK_TIMEOUT"
	envCAFile   = "HEALTHCHECK_CA_FILE"
	envInsecure = "HEALTHCHECK_INSECURE"
)

var errConflictingTLSOptions = errors.New("cannot combine --ca-file (or HEALTHCHECK_CA_FILE) with --insecure (or HEALTHCHECK_INSECURE=true)")

type ipAddrResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type dialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type probeOptions struct {
	target   string
	timeout  time.Duration
	caFile   string
	insecure bool
	resolver ipAddrResolver
	dialFn   dialContextFunc
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Getenv, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	if stderr == nil {
		stderr = io.Discard
	}
	opts, err := parseConfig(args, getenv, stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprintln(stderr, err)
		}
		return 2
	}
	if err := probeWithOptions(ctx, opts); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func parseConfig(args []string, getenv func(string) string, stderr io.Writer) (probeOptions, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if stderr == nil {
		stderr = io.Discard
	}
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	var (
		timeoutFlag  = defaultProbeTimeout
		caFileFlag   string
		insecureFlag bool
	)
	fs.DurationVar(&timeoutFlag, "timeout", defaultProbeTimeout, "probe timeout duration (env: HEALTHCHECK_TIMEOUT)")
	fs.StringVar(&caFileFlag, "ca-file", "", "PEM CA certificate bundle appended to system roots for HTTPS probes (env: HEALTHCHECK_CA_FILE)")
	fs.BoolVar(&insecureFlag, "insecure", false, "skip TLS verification on loopback targets only (env: HEALTHCHECK_INSECURE)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(stderr)
			_, _ = fmt.Fprintf(stderr, "usage: healthcheck [--timeout duration] [--ca-file path] [--insecure] [url]\n")
			fs.PrintDefaults()
		}
		return probeOptions{}, err
	}
	pos := fs.Args()
	if len(pos) > 1 {
		return probeOptions{}, fmt.Errorf("usage: healthcheck [--timeout duration] [--ca-file path] [--insecure] [url]: unexpected extra arguments (%d)", len(pos))
	}

	setFlags := make(map[string]bool, 3)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	opts := probeOptions{
		target:   defaultTargetURL,
		timeout:  timeoutFlag,
		caFile:   caFileFlag,
		insecure: insecureFlag,
	}
	if len(pos) == 1 && pos[0] != "" {
		opts.target = pos[0]
	}

	if !setFlags["timeout"] {
		if raw := strings.TrimSpace(getenv(envTimeout)); raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil {
				return probeOptions{}, fmt.Errorf("invalid %s %q: %w", envTimeout, raw, err)
			}
			opts.timeout = d
		}
	}
	if opts.timeout <= 0 {
		return probeOptions{}, fmt.Errorf("invalid healthcheck timeout %v: must be positive", opts.timeout)
	}

	if !setFlags["ca-file"] {
		opts.caFile = strings.TrimSpace(getenv(envCAFile))
	}

	if !setFlags["insecure"] {
		if raw := strings.TrimSpace(getenv(envInsecure)); raw != "" {
			v, err := strconv.ParseBool(raw)
			if err != nil {
				return probeOptions{}, fmt.Errorf("invalid %s %q: %w", envInsecure, raw, err)
			}
			opts.insecure = v
		}
	}

	if opts.caFile != "" && opts.insecure {
		return probeOptions{}, errConflictingTLSOptions
	}

	return opts, nil
}

const maxURLErrorUnwrapDepth = 16

// sanitizeURLError strips *url.Error wrappers (up to maxURLErrorUnwrapDepth
// hops) and replaces inner net/url and redirect Location parse diagnostics that
// echo raw URL slices or credentials with static class messages.
func sanitizeURLError(err error) error {
	if err == nil {
		return nil
	}
	for range maxURLErrorUnwrapDepth {
		var urlErr *url.Error
		if !errors.As(err, &urlErr) {
			break
		}
		if urlErr == nil || urlErr.Err == nil {
			return errors.New("invalid URL")
		}
		err = urlErr.Err
	}
	var residual *url.Error
	if errors.As(err, &residual) {
		return errors.New("invalid URL")
	}
	return sanitizeInnerURLError(err)
}

func sanitizeInnerURLError(err error) error {
	var escErr url.EscapeError
	if errors.As(err, &escErr) {
		return errors.New("invalid URL escape")
	}
	var hostErr url.InvalidHostError
	if errors.As(err, &hostErr) {
		return errors.New("invalid character in host name")
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "failed to parse Location header "):
		return errors.New("failed to parse Location header")
	case strings.Contains(msg, "invalid port ") && strings.Contains(msg, " after host"):
		return errors.New("invalid port after host")
	case strings.Contains(msg, "invalid host:"):
		return errors.New("invalid host")
	default:
		return err
	}
}

// formatTargetForError formats a validated probe URL as scheme://host only so
// error messages never echo userinfo, paths, query parameters, or fragments.
func formatTargetForError(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// hasUnparsedAtOutsideUserinfo reports whether u contains a literal '@' outside
// userinfo. Inspecting EscapedPath/EscapedFragment rather than decoded Path and
// Fragment accepts legitimately percent-encoded %40 while still rejecting
// literal '@' (including mixed %40/@ inputs and non-canonical raw fields).
func hasUnparsedAtOutsideUserinfo(u *url.URL) bool {
	if u == nil {
		return false
	}
	return strings.Contains(u.EscapedPath(), "@") ||
		strings.Contains(u.RawPath, "@") ||
		strings.Contains(u.RawQuery, "@") ||
		strings.Contains(u.EscapedFragment(), "@") ||
		strings.Contains(u.RawFragment, "@")
}

func validateTargetURL(raw string) (*url.URL, error) {
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return nil, errors.New("invalid healthcheck URL: contains control character")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parsing healthcheck URL: %w", sanitizeURLError(err))
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return nil, errors.New("invalid healthcheck URL scheme: must be http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("invalid healthcheck URL: missing host")
	}
	if hasUnparsedAtOutsideUserinfo(u) {
		return nil, errors.New("invalid healthcheck URL: unexpected '@' outside userinfo")
	}
	return u, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func loadCACertPool(path string) (*x509.CertPool, error) {
	return loadCACertPoolWithBase(path, x509.SystemCertPool)
}

func loadCACertPoolWithBase(path string, basePoolFn func() (*x509.CertPool, error)) (*x509.CertPool, error) {
	f, err := openCAFile(path)
	if err != nil {
		return nil, fmt.Errorf("opening CA file %q: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat CA file %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("CA file %q is a directory", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("CA file %q is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCAFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading CA file %q: %w", path, err)
	}
	if len(data) > maxCAFileBytes {
		return nil, fmt.Errorf("CA file %q exceeds maximum size of %d bytes", path, maxCAFileBytes)
	}
	var pool *x509.CertPool
	if basePoolFn != nil {
		pool, err = basePoolFn()
		if err != nil {
			pool = nil
		}
	}
	if pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("CA file %q contains no valid PEM certificates", path)
	}
	return pool, nil
}

func newLoopbackDialContext(resolver ipAddrResolver, dialFn dialContextFunc) dialContextFunc {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if dialFn == nil {
		dialFn = (&net.Dialer{}).DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
			if parsed.Zone() != "" || !parsed.Unmap().IsLoopback() {
				return nil, fmt.Errorf("refusing insecure dial to non-loopback address %q", host)
			}
			return dialFn(ctx, network, net.JoinHostPort(parsed.Unmap().String(), port))
		}
		if !isLoopbackHost(host) {
			return nil, fmt.Errorf("refusing insecure dial to non-loopback host %q", host)
		}
		ips, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolving loopback host %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolving loopback host %q returned no addresses", host)
		}
		verified := make([]string, 0, len(ips))
		seen := make(map[string]struct{}, len(ips))
		for _, ipAddr := range ips {
			if ipAddr.Zone != "" {
				return nil, fmt.Errorf("refusing insecure dial: %q resolved to zoned address %q", host, ipAddr.String())
			}
			parsed, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok || !parsed.Unmap().IsLoopback() {
				return nil, fmt.Errorf("refusing insecure dial: %q resolved to non-loopback address %q", host, ipAddr.IP.String())
			}
			ipStr := parsed.Unmap().String()
			if _, dup := seen[ipStr]; !dup {
				seen[ipStr] = struct{}{}
				verified = append(verified, ipStr)
			}
		}
		return dialVerifiedAddrs(ctx, dialFn, network, verified, port)
	}
}

func dialFallbackDelay(ctx context.Context, numAddrs int) time.Duration {
	delay := defaultDialFallbackDelay
	if numAddrs <= 1 {
		return delay
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0
		}
		if scaled := remaining / time.Duration(2*numAddrs); scaled < delay {
			delay = scaled
		}
	}
	return delay
}

// dialVerifiedAddrs dials pre-verified numeric loopback IPs using Happy
// Eyeballs-style staggering within the caller's shared deadline. The first
// successful connection cancels all sibling dial contexts; each losing dial
// closes its own connection (possibly asynchronously after dialVerifiedAddrs
// returns). When multiple addresses are dialed, a connection winning as the
// deadline expires (context.DeadlineExceeded) is returned rather than
// discarded, whereas explicit parent cancellation (context.Canceled) closes
// any pending or arriving winner and returns the cancellation error.
func dialVerifiedAddrs(ctx context.Context, dialFn dialContextFunc, network string, verified []string, port string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(verified) == 0 {
		return nil, errors.New("no verified loopback addresses to dial")
	}
	if len(verified) == 1 {
		return dialFn(ctx, network, net.JoinHostPort(verified[0], port))
	}

	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu     sync.Mutex
		done   bool
		winner net.Conn
	)
	winCh := make(chan struct{}, 1)
	errCh := make(chan error, len(verified))

	launch := func(ipStr string) {
		target := net.JoinHostPort(ipStr, port)
		go func() {
			conn, err := dialFn(dialCtx, network, target)
			if err == nil && conn != nil {
				mu.Lock()
				if !done {
					done = true
					winner = conn
					mu.Unlock()
					cancel()
					select {
					case winCh <- struct{}{}:
					default:
					}
					return
				}
				mu.Unlock()
				_ = conn.Close()
				return
			}
			if conn != nil {
				_ = conn.Close()
			}
			if err == nil {
				err = errors.New("dial returned nil connection")
			}
			errCh <- err
		}()
	}

	stagger := dialFallbackDelay(ctx, len(verified))
	timer := time.NewTimer(stagger)
	defer timer.Stop()
	timerC := timer.C

	launch(verified[0])
	nextIdx := 1
	failed := 0
	var lastErr error

	takeWinner := func() (net.Conn, error) {
		mu.Lock()
		conn := winner
		winner = nil
		mu.Unlock()
		if err := ctx.Err(); errors.Is(err, context.Canceled) {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, err
		}
		return conn, nil
	}

	for {
		select {
		case <-winCh:
			return takeWinner()
		default:
		}

		select {
		case <-winCh:
			return takeWinner()

		case err := <-errCh:
			lastErr = err
			failed++
			if failed == len(verified) {
				mu.Lock()
				done = true
				mu.Unlock()
				return nil, lastErr
			}
			if nextIdx < len(verified) && dialCtx.Err() == nil {
				launch(verified[nextIdx])
				nextIdx++
				if nextIdx < len(verified) {
					resetTimer(timer, stagger)
					timerC = timer.C
				} else {
					stopTimer(timer)
					timerC = nil
				}
			}

		case <-timerC:
			if nextIdx < len(verified) && dialCtx.Err() == nil {
				launch(verified[nextIdx])
				nextIdx++
				if nextIdx < len(verified) {
					resetTimer(timer, stagger)
				} else {
					timerC = nil
				}
			} else {
				timerC = nil
			}

		case <-ctx.Done():
			mu.Lock()
			done = true
			conn := winner
			winner = nil
			mu.Unlock()
			cancel()
			if conn != nil {
				if !errors.Is(ctx.Err(), context.Canceled) {
					return conn, nil
				}
				_ = conn.Close()
			}
			return nil, ctx.Err()
		}
	}
}

func stopTimer(timer *time.Timer) {
	// Non-blocking drain is defensive (Go 1.23+ timers already discard stale
	// ticks on Stop/Reset, so a blocking receive here could deadlock).
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

func resetTimer(timer *time.Timer, d time.Duration) {
	stopTimer(timer)
	timer.Reset(d)
}

func withDialDeadline(dialFn dialContextFunc, deadline time.Time) dialContextFunc {
	return func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		if existing, hasDeadline := dialCtx.Deadline(); !hasDeadline || deadline.Before(existing) {
			var cancel context.CancelFunc
			dialCtx, cancel = context.WithDeadline(dialCtx, deadline)
			defer cancel()
		}
		return dialFn(dialCtx, network, addr)
	}
}

func buildTransport(opts probeOptions) (*http.Transport, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if opts.caFile != "" {
		pool, err := loadCACertPool(opts.caFile)
		if err != nil {
			return nil, err
		}
		tlsCfg.RootCAs = pool
	}
	if opts.insecure {
		tlsCfg.InsecureSkipVerify = true
	}

	transport := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
		TLSClientConfig:   tlsCfg,
	}
	if opts.insecure {
		dialFn := opts.dialFn
		if dialFn == nil {
			dialer := &net.Dialer{Timeout: opts.timeout}
			dialFn = dialer.DialContext
		}
		transport.DialContext = newLoopbackDialContext(opts.resolver, dialFn)
	}
	return transport, nil
}

func probe(parent context.Context, target string, timeout time.Duration) error {
	return probeWithOptions(parent, probeOptions{
		target:  target,
		timeout: timeout,
	})
}

func probeWithOptions(parent context.Context, opts probeOptions) error {
	if opts.timeout <= 0 {
		return fmt.Errorf("invalid healthcheck timeout %v: must be positive", opts.timeout)
	}
	if opts.caFile != "" && opts.insecure {
		return errConflictingTLSOptions
	}
	u, err := validateTargetURL(opts.target)
	if err != nil {
		return err
	}
	if opts.insecure && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("insecure TLS skip-verify is only allowed for loopback hosts, got %q", u.Hostname())
	}

	transport, err := buildTransport(opts)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()

	displayTarget := formatTargetForError(u)

	ctx, cancel := context.WithTimeout(parent, opts.timeout)
	defer cancel()

	if transport.DialContext != nil {
		if deadline, ok := ctx.Deadline(); ok {
			transport.DialContext = withDialDeadline(transport.DialContext, deadline)
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fmt.Errorf("building healthcheck request: %w", sanitizeURLError(err))
	}

	client := &http.Client{
		Timeout:   opts.timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("probing %s: %w", displayTarget, sanitizeURLError(err))
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("unhealthy status %d from %s", resp.StatusCode, displayTarget)
	}
	return nil
}
