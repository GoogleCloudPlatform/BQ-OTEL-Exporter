// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	"google.golang.org/grpc/credentials/insecure"
	grpcgzip "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
)

const (
	// OTLPProtocolHTTP selects the binary-protobuf OTLP/HTTP transport.
	OTLPProtocolHTTP = "http"
	// OTLPProtocolGRPC selects the OTLP/gRPC transport.
	OTLPProtocolGRPC = "grpc"

	defaultOTLPGRPCPort = "4317"
)

// OTLPGRPCSinkOptions configures an OTLPGRPCSink.
type OTLPGRPCSinkOptions struct {
	// Timeout bounds each gRPC export attempt. Zero means 30 seconds.
	Timeout time.Duration
	// MaxAttempts bounds the attempts made for one batch, the first one
	// included. Zero means 5.
	MaxAttempts int
	// Headers are sent as outgoing gRPC metadata with every request. Because a
	// header can carry a credential, headers need a TLS endpoint (https:// or
	// bare host[:port]) or a loopback http:// host.
	Headers []OTLPHeader
	// RootCAs, when set, verifies a TLS receiver's certificate instead of the
	// system roots. LoadOTLPCAFile reads one from a PEM file.
	RootCAs *x509.CertPool
	// InsecureSkipVerify turns off verification of a TLS receiver's
	// certificate. It is accepted only for a loopback endpoint.
	InsecureSkipVerify bool
	// Compression is OTLPCompressionGzip to gzip-compress gRPC requests, or
	// empty or OTLPCompressionNone to send them uncompressed.
	Compression string
}

// OTLPGRPCSink sends replayed batches to an OTLP/gRPC receiver using the
// standard OpenTelemetry Collector TraceService, LogsService, and
// MetricsService gRPC clients.
//
// Statuses are classified to match OTLPHTTPSink:
//   - Unavailable, quota/rate-limit ResourceExhausted, DeadlineExceeded,
//     Internal, Aborted, general Unknown, and server-side Canceled (when the
//     caller context is still active) are retried with exponential backoff
//     starting at 500ms (or the google.rpc.RetryInfo delay, capped at 1 minute)
//     up to MaxAttempts, and remain non-permanent so checkpointed runs leave
//     unacknowledged records for retry.
//   - ResourceExhausted errors whose message reports a gRPC transport
//     message-size overflow (without RetryInfo or QuotaFailure details) and
//     Unknown errors reporting an L7 proxy HTTP 413 status fail without retry
//     and split multi-record batches via binary bisection, while remaining
//     non-permanent for single-record exports.
//   - InvalidArgument, FailedPrecondition, and OK responses whose
//     partial_success rejects items (rejected_* > 0) return *PermanentError,
//     triggering binary-bisect isolation on multi-record batches and advancing
//     past isolated poison-pill records.
//   - Unauthenticated, PermissionDenied, Unimplemented, and other global or
//     endpoint errors fail without retry and without *PermanentError, so
//     checkpointed runs stop without dropping unacknowledged records.
type OTLPGRPCSink struct {
	display       string
	conn          *grpc.ClientConn
	tracesClient  ptraceotlp.GRPCClient
	logsClient    plogotlp.GRPCClient
	metricsClient pmetricotlp.GRPCClient
	timeout       time.Duration
	maxAttempts   int
	headers       []OTLPHeader
	md            metadata.MD
	gzip          bool
	sleep         func(context.Context, time.Duration) error
	backoff       func(int) time.Duration
	dial          func(context.Context, string) (net.Conn, error)
	closeOnce     sync.Once
}

type parsedGRPCTarget struct {
	host     string
	dialAddr string
	display  string
	useTLS   bool
}

func parseOTLPGRPCTarget(raw string) (parsedGRPCTarget, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return parsedGRPCTarget{}, errors.New("invalid OTLP gRPC endpoint: empty target")
	}
	// Check for '@' first and without quoting the input so credentials in
	// user:password@host are never echoed in an error message.
	if strings.Contains(trimmed, "@") {
		return parsedGRPCTarget{}, errors.New("invalid OTLP gRPC endpoint: user information is not permitted in the URL; send credentials in a header")
	}

	var (
		hostPort string
		useTLS   bool
	)
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return parsedGRPCTarget{}, errors.New("invalid OTLP gRPC endpoint: malformed URL")
		}
		switch {
		case u.User != nil:
			return parsedGRPCTarget{}, errors.New("invalid OTLP gRPC endpoint: user information is not permitted in the URL; send credentials in a header")
		case u.Scheme != "http" && u.Scheme != "https":
			return parsedGRPCTarget{}, errors.New("invalid OTLP gRPC endpoint: the scheme must be http or https (or omit the scheme for a TLS host:port target)")
		case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "":
			return parsedGRPCTarget{}, errors.New("invalid OTLP gRPC endpoint: it must not carry a query or fragment")
		case u.Path != "" && u.Path != "/":
			return parsedGRPCTarget{}, errors.New("invalid OTLP gRPC endpoint: it must not carry a URL path")
		case u.Host == "":
			return parsedGRPCTarget{}, errors.New("invalid OTLP gRPC endpoint: it names no host")
		}
		hostPort = u.Host
		useTLS = u.Scheme == "https"
	} else {
		if strings.ContainsAny(trimmed, "?#") {
			return parsedGRPCTarget{}, errors.New("invalid OTLP gRPC endpoint: it must not carry a query or fragment")
		}
		if strings.Contains(trimmed, "/") {
			return parsedGRPCTarget{}, errors.New("invalid OTLP gRPC endpoint: it must not carry a URL path")
		}
		hostPort = trimmed
		useTLS = true
	}

	host, port, err := parseHostOptionalPort(hostPort, defaultOTLPGRPCPort)
	if err != nil {
		return parsedGRPCTarget{}, err
	}
	dialAddr := net.JoinHostPort(host, port)
	scheme := "https"
	if !useTLS {
		scheme = "http"
	}
	return parsedGRPCTarget{
		host:     host,
		dialAddr: dialAddr,
		display:  scheme + "://" + dialAddr,
		useTLS:   useTLS,
	}, nil
}

func parseHostOptionalPort(raw, defaultPort string) (host, port string, err error) {
	if raw == "" {
		return "", "", errors.New("invalid OTLP gRPC endpoint: it names no host")
	}
	if strings.HasPrefix(raw, "[") {
		closeIdx := strings.IndexByte(raw, ']')
		if closeIdx <= 1 {
			return "", "", errors.New("invalid OTLP gRPC endpoint: malformed IPv6 host")
		}
		host = raw[1:closeIdx]
		if _, parseErr := netip.ParseAddr(host); parseErr != nil {
			return "", "", errors.New("invalid OTLP gRPC endpoint: malformed IPv6 address")
		}
		rest := raw[closeIdx+1:]
		switch {
		case rest == "":
			port = defaultPort
		case strings.HasPrefix(rest, ":"):
			port = rest[1:]
		default:
			return "", "", errors.New("invalid OTLP gRPC endpoint: malformed host:port")
		}
	} else {
		if strings.Contains(raw, "]") {
			return "", "", errors.New("invalid OTLP gRPC endpoint: malformed IPv6 host")
		}
		switch strings.Count(raw, ":") {
		case 0:
			host = raw
			port = defaultPort
		case 1:
			host, port, _ = strings.Cut(raw, ":")
			if host == "" {
				return "", "", errors.New("invalid OTLP gRPC endpoint: it names no host")
			}
		default:
			return "", "", errors.New("invalid OTLP gRPC endpoint: IPv6 address must be enclosed in brackets")
		}
	}
	if host == "" || strings.ContainsFunc(host, func(r rune) bool { return r <= 0x20 || r == 0x7f }) {
		return "", "", errors.New("invalid OTLP gRPC endpoint: malformed host")
	}
	p, convErr := strconv.Atoi(port)
	if convErr != nil || p < 1 || p > 65535 {
		return "", "", errors.New("invalid OTLP gRPC endpoint: port must be an integer between 1 and 65535")
	}
	return host, strconv.Itoa(p), nil
}

func validGRPCMetadataKey(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '-' || b == '_' || b == '.' {
			continue
		}
		return false
	}
	return true
}

func hasNonPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return true
		}
	}
	return false
}

// ValidateOTLPGRPCHeaders validates parsed OTLP headers against gRPC metadata
// restrictions without ever quoting header values.
func ValidateOTLPGRPCHeaders(headers []OTLPHeader) error {
	if err := validateOTLPHeaders(headers); err != nil {
		return err
	}
	for i, h := range headers {
		if !validGRPCMetadataKey(h.Name) {
			return fmt.Errorf("header %d: gRPC metadata key may contain only ASCII letters, digits, '-', '_', and '.'", i+1)
		}
		lower := strings.ToLower(h.Name)
		switch {
		case lower == "te" || lower == "user-agent" || strings.HasPrefix(lower, "grpc-"):
			return fmt.Errorf("header %d (%s): the gRPC transport reserves this header", i+1, h.Name)
		case lower == "keep-alive" || lower == "proxy-connection" || lower == "upgrade":
			return fmt.Errorf("header %d (%s): HTTP/2 forbids connection-specific header in gRPC metadata", i+1, h.Name)
		case strings.HasSuffix(lower, "-bin"):
			return fmt.Errorf("header %d (%s): binary gRPC metadata headers (-bin) are not supported", i+1, h.Name)
		case hasNonPrintableASCII(h.Value):
			return fmt.Errorf("header %d (%s): non-ASCII characters are not permitted in ASCII gRPC metadata", i+1, h.Name)
		}
	}
	return nil
}

// NewOTLPGRPCSink returns a sink that sends to endpoint over OTLP/gRPC.
// Accepted endpoint forms are "https://host[:port]" or bare "host[:port]"
// (TLS 1.2+ by default, defaulting port to 4317) and "http://host[:port]"
// (plaintext gRPC, permitted only for loopback hosts).
func NewOTLPGRPCSink(endpoint string, opts OTLPGRPCSinkOptions) (*OTLPGRPCSink, error) {
	target, err := parseOTLPGRPCTarget(endpoint)
	if err != nil {
		return nil, err
	}
	switch {
	case opts.Timeout < 0:
		return nil, fmt.Errorf("OTLP timeout must not be negative, got %v", opts.Timeout)
	case opts.MaxAttempts < 0:
		return nil, fmt.Errorf("OTLP max attempts must not be negative, got %d", opts.MaxAttempts)
	case opts.InsecureSkipVerify && opts.RootCAs != nil:
		return nil, errors.New("skipping TLS verification cannot be combined with a custom CA bundle")
	case !target.useTLS && opts.RootCAs != nil:
		return nil, fmt.Errorf("invalid OTLP endpoint %q: a custom CA bundle needs an https or TLS endpoint", target.display)
	case !target.useTLS && opts.InsecureSkipVerify:
		return nil, fmt.Errorf("invalid OTLP endpoint %q: skipping TLS verification needs an https or TLS endpoint", target.display)
	case !target.useTLS && !isLoopbackHost(target.host):
		return nil, fmt.Errorf("invalid OTLP endpoint %q: plaintext http is permitted only for a loopback host (localhost, 127.0.0.0/8, or ::1)", target.display)
	case opts.InsecureSkipVerify && !isLoopbackHost(target.host):
		return nil, fmt.Errorf("invalid OTLP endpoint %q: TLS verification can be skipped only for a loopback host (localhost, 127.0.0.0/8, or ::1)", target.display)
	}

	gzipBodies, err := parseOTLPCompression(opts.Compression)
	if err != nil {
		return nil, err
	}
	if err := ValidateOTLPGRPCHeaders(opts.Headers); err != nil {
		return nil, fmt.Errorf("invalid OTLP headers: %w", err)
	}

	var md metadata.MD
	if len(opts.Headers) > 0 {
		md = make(metadata.MD, len(opts.Headers))
		for _, h := range opts.Headers {
			md.Set(strings.ToLower(h.Name), h.Value)
		}
	}

	dialTarget := "dns:///" + target.dialAddr
	dialOpts := []grpc.DialOption{
		grpc.WithUserAgent(clientinfo.Agent(clientinfo.ReplayToken, "")),
	}
	if target.useTLS {
		tlsCfg := otlpTLSConfig(nil, OTLPHTTPSinkOptions{
			RootCAs:            opts.RootCAs,
			InsecureSkipVerify: opts.InsecureSkipVerify,
		})
		tlsCfg.ServerName = target.host
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	} else {
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}

	var loopDial func(context.Context, string) (net.Conn, error)
	if !target.useTLS || opts.InsecureSkipVerify {
		dialer := &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   loopbackOnlyControl,
		}
		loopDial = func(ctx context.Context, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", addr)
		}
		dialTarget = "passthrough:///" + target.dialAddr
		dialOpts = append(dialOpts, grpc.WithNoProxy(), grpc.WithContextDialer(loopDial))
	}

	conn, err := grpc.NewClient(dialTarget, dialOpts...)
	if err != nil {
		return nil, fmt.Errorf("creating OTLP gRPC client: %w", err)
	}

	return &OTLPGRPCSink{
		display:       target.display,
		conn:          conn,
		tracesClient:  ptraceotlp.NewGRPCClient(conn),
		logsClient:    plogotlp.NewGRPCClient(conn),
		metricsClient: pmetricotlp.NewGRPCClient(conn),
		timeout:       cmp.Or(opts.Timeout, defaultOTLPTimeout),
		maxAttempts:   cmp.Or(opts.MaxAttempts, defaultOTLPMaxAttempts),
		headers:       slices.Clone(opts.Headers),
		md:            md,
		gzip:          gzipBodies,
		sleep:         sleepContext,
		dial:          loopDial,
	}, nil
}

// String returns a summary of the sink with header values redacted.
func (s *OTLPGRPCSink) String() string {
	if s == nil {
		return "<nil>"
	}
	return fmt.Sprintf("OTLPGRPCSink{endpoint:%q, headers:%v, gzip:%t}", s.display, s.headers, s.gzip)
}

// Format implements fmt.Formatter so header values remain redacted.
func (s *OTLPGRPCSink) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, s.String())
}

func (s *OTLPGRPCSink) outputTarget() (string, bool, error) {
	if s == nil {
		return "", false, nil
	}
	target := strings.TrimSpace(s.display)
	if target == "" {
		return "", false, nil
	}
	return "otlp+grpc:" + target, true, nil
}

// ExportTraces implements Sink.
func (s *OTLPGRPCSink) ExportTraces(ctx context.Context, td ptrace.Traces) error {
	req := ptraceotlp.NewExportRequestFromTraces(td)
	return s.send(ctx, "TraceService/Export", "spans", func(callCtx context.Context, callOpts ...grpc.CallOption) (int64, string, error) {
		resp, err := s.tracesClient.Export(callCtx, req, callOpts...)
		if err != nil {
			return 0, "", err
		}
		return resp.PartialSuccess().RejectedSpans(), resp.PartialSuccess().ErrorMessage(), nil
	})
}

// ExportLogs implements Sink.
func (s *OTLPGRPCSink) ExportLogs(ctx context.Context, ld plog.Logs) error {
	req := plogotlp.NewExportRequestFromLogs(ld)
	return s.send(ctx, "LogsService/Export", "log records", func(callCtx context.Context, callOpts ...grpc.CallOption) (int64, string, error) {
		resp, err := s.logsClient.Export(callCtx, req, callOpts...)
		if err != nil {
			return 0, "", err
		}
		return resp.PartialSuccess().RejectedLogRecords(), resp.PartialSuccess().ErrorMessage(), nil
	})
}

// ExportMetrics implements Sink.
func (s *OTLPGRPCSink) ExportMetrics(ctx context.Context, md pmetric.Metrics) error {
	req := pmetricotlp.NewExportRequestFromMetrics(md)
	return s.send(ctx, "MetricsService/Export", "data points", func(callCtx context.Context, callOpts ...grpc.CallOption) (int64, string, error) {
		resp, err := s.metricsClient.Export(callCtx, req, callOpts...)
		if err != nil {
			return 0, "", err
		}
		return resp.PartialSuccess().RejectedDataPoints(), resp.PartialSuccess().ErrorMessage(), nil
	})
}

// Close releases the sink's gRPC connection.
func (s *OTLPGRPCSink) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		if s.conn != nil {
			_ = s.conn.Close()
		}
	})
}

type grpcExportCall func(ctx context.Context, opts ...grpc.CallOption) (rejected int64, partialMsg string, err error)

func (s *OTLPGRPCSink) send(ctx context.Context, rpcName, unit string, invoke grpcExportCall) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var callOpts []grpc.CallOption
	if s.gzip {
		callOpts = []grpc.CallOption{grpc.UseCompressor(grpcgzip.Name)}
	}
	for attempt := 1; ; attempt++ {
		retry, wait, err := s.callOnce(ctx, rpcName, unit, invoke, callOpts)
		if err == nil {
			return nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if !retry || attempt >= s.maxAttempts {
			if retry {
				return fmt.Errorf("%w (gave up after %d attempts)", err, attempt)
			}
			return err
		}
		if wait <= 0 {
			backoffFn := s.backoff
			if backoffFn == nil {
				backoffFn = otlpBackoff
			}
			wait = backoffFn(attempt)
		}
		if err := s.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func (s *OTLPGRPCSink) callOnce(ctx context.Context, rpcName, unit string, invoke grpcExportCall, callOpts []grpc.CallOption) (retry bool, wait time.Duration, err error) {
	callCtx := ctx
	if len(s.md) > 0 {
		callCtx = metadata.NewOutgoingContext(callCtx, s.md)
	}
	callCtx, cancel := context.WithTimeout(callCtx, s.timeout)
	rejected, partialMsg, rpcErr := invoke(callCtx, callOpts...)
	cancel()

	if rpcErr == nil {
		if rejected > 0 {
			return false, 0, &PermanentError{
				Err: fmt.Errorf("gRPC %s (%s): the receiver rejected %d %s: %s",
					s.display, rpcName, rejected, unit, quoteDetail(partialMsg)),
			}
		}
		return false, 0, nil
	}

	st, _ := status.FromError(rpcErr)
	code := st.Code()
	formatted := fmt.Errorf("gRPC %s (%s): %s: %s", s.display, rpcName, code.String(), quoteDetail(st.Message()))
	switch code {
	case codes.ResourceExhausted:
		if isGRPCMessageSizeOverflow(st) {
			return false, 0, &splittableBatchError{err: formatted}
		}
		return true, grpcRetryDelay(st), formatted
	case codes.Unknown:
		if isGRPCHTTP413Overflow(st) {
			return false, 0, &splittableBatchError{err: formatted}
		}
		return true, grpcRetryDelay(st), formatted
	case codes.Unavailable, codes.DeadlineExceeded, codes.Internal, codes.Aborted, codes.Canceled:
		return true, grpcRetryDelay(st), formatted
	case codes.InvalidArgument, codes.FailedPrecondition:
		return false, 0, &PermanentError{Err: formatted}
	default:
		return false, 0, formatted
	}
}

// splittableBatchError wraps an export error caused by aggregate batch size
// exceeding an OTLP/HTTP 413, gRPC, or L7 HTTP/2 proxy message-size limit.
// Multi-record batches bisect on it without retry backoff, while single-record
// exports remain non-permanent so checkpointed runs do not drop oversized
// single records.
type splittableBatchError struct {
	err error
}

func (e *splittableBatchError) Error() string { return e.err.Error() }

func (e *splittableBatchError) Unwrap() error { return e.err }

func isSplittableBatch(err error) bool {
	var se *splittableBatchError
	return errors.As(err, &se)
}

func hasQuotaOrRetryDetails(st *status.Status) bool {
	for _, detail := range st.Details() {
		switch detail.(type) {
		case *errdetails.RetryInfo, *errdetails.QuotaFailure:
			return true
		}
	}
	return false
}

func isGRPCMessageSizeOverflow(st *status.Status) bool {
	if st == nil || hasQuotaOrRetryDetails(st) {
		return false
	}
	lower := strings.ToLower(st.Message())
	return strings.Contains(lower, "larger than max") ||
		strings.Contains(lower, "message too large") ||
		strings.Contains(lower, "message exceeds maximum") ||
		strings.Contains(lower, "exceeds max message size") ||
		strings.Contains(lower, "max_message_size")
}

func isGRPCHTTP413Overflow(st *status.Status) bool {
	if st == nil || hasQuotaOrRetryDetails(st) {
		return false
	}
	return strings.Contains(strings.ToLower(st.Message()), "unexpected http status code received from server: 413")
}

func grpcRetryDelay(st *status.Status) time.Duration {
	for _, detail := range st.Details() {
		if ri, ok := detail.(*errdetails.RetryInfo); ok && ri.GetRetryDelay() != nil {
			if d := ri.GetRetryDelay().AsDuration(); d > 0 {
				return min(d, otlpMaxRetryDelay)
			}
		}
	}
	return 0
}
