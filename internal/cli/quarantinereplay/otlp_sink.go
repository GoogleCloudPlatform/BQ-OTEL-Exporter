// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/pmetric/pmetricotlp"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	defaultOTLPTimeout     = 30 * time.Second
	defaultOTLPMaxAttempts = 5
	otlpInitialBackoff     = 500 * time.Millisecond
	// otlpMaxRetryDelay caps both the backoff and a Retry-After delay.
	otlpMaxRetryDelay = time.Minute
	// otlpMaxResponseBytes bounds how much of a response body is read.
	otlpMaxResponseBytes = 1 << 20
	// otlpMaxErrorDetail bounds the response text quoted in an error.
	otlpMaxErrorDetail      = 512
	otlpProtobufContentType = "application/x-protobuf"
	// otlpHTTPRequestBodyTooLargeMessage is the Go net/http MaxBytesError
	// message returned by OpenTelemetry Collector's otlphttp receiver
	// (confighttp's http.MaxBytesReader) inside an HTTP 400 Bad Request body
	// when a request exceeds max_request_body_size.
	otlpHTTPRequestBodyTooLargeMessage = "http: request body too large"
)

// OTLPHTTPSinkOptions configures an OTLPHTTPSink.
type OTLPHTTPSinkOptions struct {
	// Timeout bounds each HTTP attempt. Zero means 30 seconds.
	Timeout time.Duration
	// MaxAttempts bounds the attempts made for one batch, the first one
	// included. Zero means 5.
	MaxAttempts int
	// Headers are sent with every request, for example to authenticate.
	// ParseOTLPHeaders describes what makes a header valid. Because a
	// header can carry a credential, headers need an https endpoint or a
	// loopback host.
	Headers []OTLPHeader
	// RootCAs, when set, verifies an https receiver's certificate instead
	// of the system roots. LoadOTLPCAFile reads one from a PEM file.
	RootCAs *x509.CertPool
	// InsecureSkipVerify turns off verification of an https receiver's
	// certificate. It is accepted only for a loopback endpoint.
	InsecureSkipVerify bool
	// Compression is OTLPCompressionGzip to gzip request bodies, or empty
	// or OTLPCompressionNone to send them as they are.
	Compression string
}

// OTLPHTTPSink sends replayed batches to an OTLP/HTTP receiver, such as an
// OpenTelemetry Collector's otlp receiver, as binary protobuf POST requests
// to <endpoint>/v1/traces, <endpoint>/v1/logs, and <endpoint>/v1/metrics.
//
// Responses are handled as the OTLP/HTTP specification describes. A batch
// that gets 429, 502, 503, or 504, or no response at all, is sent again
// after an exponential backoff that starts at 500ms, or after the delay a
// Retry-After header asks for (at most a minute), until MaxAttempts
// attempts were made. 400 means the receiver will never take the batch
// (except OpenTelemetry Collector's otlphttp http.MaxBytesReader overflow,
// whose 400 body reports "http: request body too large"), and a 2xx response
// whose partial_success rejects part of the batch means the rest landed but
// the rejected part never will; both are PermanentErrors, so a checkpointed
// replay moves past the record. 413 (or an otlphttp 400 body reporting
// "http: request body too large") means the batch exceeded a receiver or
// proxy body-size limit: multi-record batches split without retry backoff,
// while a single-record overflow stops a checkpointed replay at the record
// so raising receiver/proxy limits or enabling gzip can recover it without
// data loss. Any other response, redirects included, is an
// ordinary error, which stops a checkpointed replay at the record: such a
// response says nothing about the batch (a wrong URL or missing credentials,
// for example), so the next run retries it.
//
// TLS connections need TLS 1.2 or later.
//
// A sink that skips TLS verification, or that sends headers over plain
// http, is safe only while its endpoint really is on this host. Such a sink
// therefore connects to loopback addresses only, whatever the host name
// resolves to, and never through a proxy.
//
// The sink owns its HTTP transport. Close releases the transport's
// connections.
type OTLPHTTPSink struct {
	endpoint    string
	display     string
	client      *http.Client
	transport   *http.Transport
	maxAttempts int
	headers     []OTLPHeader
	gzip        bool
	sleep       func(context.Context, time.Duration) error
	backoff     func(int) time.Duration
}

// NewOTLPHTTPSink returns a sink that sends to endpoint, the receiver's
// base URL, such as "http://localhost:4318". The signal paths are appended
// to it.
func NewOTLPHTTPSink(endpoint string, opts OTLPHTTPSinkOptions) (*OTLPHTTPSink, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		// The parse error quotes the URL, which may hold a password.
		return nil, errors.New("invalid OTLP endpoint: malformed URL")
	}
	switch {
	case u.User != nil || strings.Contains(u.Host, "@") || strings.Contains(u.Opaque, "@") || strings.Contains(u.Path, "@"):
		// Checked first, and without quoting the URL, so that no later
		// message can show a user name or password.
		return nil, errors.New("invalid OTLP endpoint: user information is not permitted in the URL; send credentials in a header")
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, errors.New("invalid OTLP endpoint: the scheme must be http or https")
	case u.Host == "":
		return nil, errors.New("invalid OTLP endpoint: it names no host")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "":
		return nil, errors.New("invalid OTLP endpoint: it must not carry a query or fragment")
	case opts.Timeout < 0:
		return nil, fmt.Errorf("OTLP timeout must not be negative, got %v", opts.Timeout)
	case opts.MaxAttempts < 0:
		return nil, fmt.Errorf("OTLP max attempts must not be negative, got %d", opts.MaxAttempts)
	case opts.InsecureSkipVerify && opts.RootCAs != nil:
		return nil, errors.New("skipping TLS verification cannot be combined with a custom CA bundle")
	case opts.RootCAs != nil && u.Scheme != "https":
		return nil, fmt.Errorf("invalid OTLP endpoint %q: a custom CA bundle needs an https endpoint", u.Redacted())
	case opts.InsecureSkipVerify && u.Scheme != "https":
		return nil, fmt.Errorf("invalid OTLP endpoint %q: skipping TLS verification needs an https endpoint", u.Redacted())
	case opts.InsecureSkipVerify && !isLoopbackHost(u.Hostname()):
		return nil, fmt.Errorf("invalid OTLP endpoint %q: TLS verification can be skipped only for a loopback host (localhost, 127.0.0.0/8, or ::1)", u.Redacted())
	case len(opts.Headers) > 0 && u.Scheme != "https" && !isLoopbackHost(u.Hostname()):
		return nil, fmt.Errorf("invalid OTLP endpoint %q: headers can carry credentials, so they need an https endpoint or a loopback host (localhost, 127.0.0.0/8, or ::1)", u.Redacted())
	}
	gzipBodies, err := parseOTLPCompression(opts.Compression)
	if err != nil {
		return nil, err
	}
	if err := validateOTLPHeaders(opts.Headers); err != nil {
		return nil, fmt.Errorf("invalid OTLP headers: %w", err)
	}
	var transport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = dt.Clone()
	} else {
		transport = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	transport.TLSClientConfig = otlpTLSConfig(transport.TLSClientConfig, opts)
	if otlpLoopbackOnly(u.Scheme, opts) {
		// A proxy would carry the unverified TLS session or the cleartext
		// headers off this host, and the environment's proxy rules do not
		// exempt every spelling of a loopback host ("LOCALHOST").
		transport.Proxy = nil
		dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: loopbackOnlyControl}
		transport.DialContext = dialer.DialContext
	}
	return &OTLPHTTPSink{
		endpoint: strings.TrimRight(u.String(), "/"),
		display:  strings.TrimRight(u.Redacted(), "/"),
		client: &http.Client{
			Transport: transport,
			Timeout:   cmp.Or(opts.Timeout, defaultOTLPTimeout),
			// A redirect is reported rather than followed, so a batch is
			// never sent to a host the operator did not name.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		transport:   transport,
		maxAttempts: cmp.Or(opts.MaxAttempts, defaultOTLPMaxAttempts),
		headers:     slices.Clone(opts.Headers),
		gzip:        gzipBodies,
		sleep:       sleepContext,
	}, nil
}

// otlpLoopbackOnly reports whether the options are safe only for an
// endpoint on this host: TLS without verification, or headers over plain
// http. NewOTLPHTTPSink accepts them only with a loopback host name; the
// sink's transport then also refuses proxies and non-loopback addresses.
func otlpLoopbackOnly(scheme string, opts OTLPHTTPSinkOptions) bool {
	return opts.InsecureSkipVerify || (scheme == "http" && len(opts.Headers) > 0)
}

// String returns a summary of the sink with header values redacted.
func (s *OTLPHTTPSink) String() string {
	if s == nil {
		return "<nil>"
	}
	return fmt.Sprintf("OTLPHTTPSink{endpoint:%q, headers:%v, gzip:%t}", s.display, s.headers, s.gzip)
}

// Format implements fmt.Formatter so that every verb, %#v and %+v included,
// prints the redacted summary without exposing header values.
func (s *OTLPHTTPSink) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, s.String())
}

// otlpTLSConfig returns the sink's TLS settings: a copy of base, the
// settings of the transport the sink's own was cloned from, with opts
// applied. The TLS 1.2 floor is set explicitly rather than left to the
// crypto/tls default, and a higher floor in base is kept.
func otlpTLSConfig(base *tls.Config, opts OTLPHTTPSinkOptions) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if base != nil {
		cfg = base.Clone()
		cfg.MinVersion = max(cfg.MinVersion, tls.VersionTLS12)
	}
	cfg.RootCAs = opts.RootCAs
	cfg.InsecureSkipVerify = opts.InsecureSkipVerify
	return cfg
}

// ExportTraces implements Sink.
func (s *OTLPHTTPSink) ExportTraces(ctx context.Context, td ptrace.Traces) error {
	body, err := ptraceotlp.NewExportRequestFromTraces(td).MarshalProto()
	if err != nil {
		return &PermanentError{Err: fmt.Errorf("encoding traces: %w", err)}
	}
	return s.send(ctx, "/v1/traces", body, "spans", func(resp []byte, isJSON bool) (int64, string, error) {
		r := ptraceotlp.NewExportResponse()
		if err := unmarshalOTLPResponse(r, resp, isJSON); err != nil {
			return 0, "", err
		}
		return r.PartialSuccess().RejectedSpans(), r.PartialSuccess().ErrorMessage(), nil
	})
}

// ExportLogs implements Sink.
func (s *OTLPHTTPSink) ExportLogs(ctx context.Context, ld plog.Logs) error {
	body, err := plogotlp.NewExportRequestFromLogs(ld).MarshalProto()
	if err != nil {
		return &PermanentError{Err: fmt.Errorf("encoding logs: %w", err)}
	}
	return s.send(ctx, "/v1/logs", body, "log records", func(resp []byte, isJSON bool) (int64, string, error) {
		r := plogotlp.NewExportResponse()
		if err := unmarshalOTLPResponse(r, resp, isJSON); err != nil {
			return 0, "", err
		}
		return r.PartialSuccess().RejectedLogRecords(), r.PartialSuccess().ErrorMessage(), nil
	})
}

// ExportMetrics implements Sink.
func (s *OTLPHTTPSink) ExportMetrics(ctx context.Context, md pmetric.Metrics) error {
	body, err := pmetricotlp.NewExportRequestFromMetrics(md).MarshalProto()
	if err != nil {
		return &PermanentError{Err: fmt.Errorf("encoding metrics: %w", err)}
	}
	return s.send(ctx, "/v1/metrics", body, "data points", func(resp []byte, isJSON bool) (int64, string, error) {
		r := pmetricotlp.NewExportResponse()
		if err := unmarshalOTLPResponse(r, resp, isJSON); err != nil {
			return 0, "", err
		}
		return r.PartialSuccess().RejectedDataPoints(), r.PartialSuccess().ErrorMessage(), nil
	})
}

// Close releases the sink's connections. The sink must not be used
// afterwards.
func (s *OTLPHTTPSink) Close() {
	s.transport.CloseIdleConnections()
}

// partialSuccessFunc decodes an export response body and returns how many
// items the receiver rejected and its explanation.
type partialSuccessFunc func(body []byte, isJSON bool) (rejected int64, message string, err error)

type otlpResponse interface {
	UnmarshalProto(data []byte) error
	UnmarshalJSON(data []byte) error
}

func unmarshalOTLPResponse(r otlpResponse, body []byte, isJSON bool) error {
	if !isJSON {
		return r.UnmarshalProto(body)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return errors.New("JSON response must be a single JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil {
		return err
	}
	if obj == nil {
		return errors.New("JSON response must be a non-null JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("JSON response contains trailing data after object")
		}
		return err
	}
	return r.UnmarshalJSON(trimmed)
}

// send posts body to path, retrying as the type comment describes. unit
// names the items partial success counts.
func (s *OTLPHTTPSink) send(ctx context.Context, path string, body []byte, unit string, partial partialSuccessFunc) error {
	if s.gzip {
		compressed, err := gzipOTLPBody(body)
		if err != nil {
			return fmt.Errorf("compressing the OTLP request: %w", err)
		}
		body = compressed
	}
	for attempt := 1; ; attempt++ {
		retry, wait, err := s.post(ctx, path, body, unit, partial)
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

// post makes one attempt. retry reports a failure that another attempt may
// not hit; wait is the delay the receiver asked for, if any.
func (s *OTLPHTTPSink) post(ctx context.Context, path string, body []byte, unit string, partial partialSuccessFunc) (retry bool, wait time.Duration, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint+path, bytes.NewReader(body))
	if err != nil {
		return false, 0, &PermanentError{Err: fmt.Errorf("building the OTLP request: %w", err)}
	}
	for _, h := range s.headers {
		req.Header.Set(h.Name, h.Value)
	}
	req.Header.Set("Content-Type", otlpProtobufContentType)
	if s.gzip {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return true, 0, fmt.Errorf("POST %s%s: %w", s.display, path, err)
	}
	defer func() {
		// Drain what is left so the connection can be reused.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, otlpMaxResponseBytes))
		_ = resp.Body.Close()
	}()
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, otlpMaxResponseBytes+1))
	rawContentType := strings.TrimSpace(resp.Header.Get("Content-Type"))
	var (
		mediaType string
		ctErr     error
	)
	if rawContentType != "" {
		mediaType, _, ctErr = mime.ParseMediaType(rawContentType)
	}
	isJSON := ctErr == nil && mediaType == "application/json"

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if resp.StatusCode != http.StatusOK && (resp.StatusCode != http.StatusNoContent || len(respBody) > 0) {
			return false, 0, fmt.Errorf("POST %s%s: unexpected status %s%s", s.display, path, resp.Status, errorDetail(respBody, mediaType))
		}
		if readErr != nil {
			return false, 0, fmt.Errorf("POST %s%s: reading %s response body: %w", s.display, path, resp.Status, readErr)
		}
		if len(respBody) > otlpMaxResponseBytes {
			return false, 0, fmt.Errorf("POST %s%s: %s response body exceeds %d bytes", s.display, path, resp.Status, otlpMaxResponseBytes)
		}
		if ctErr != nil {
			return false, 0, fmt.Errorf("POST %s%s: %s: unexpected Content-Type %q: %w", s.display, path, resp.Status, resp.Header.Get("Content-Type"), ctErr)
		}
		if len(respBody) == 0 {
			if mediaType != "" && mediaType != otlpProtobufContentType && !isJSON {
				return false, 0, fmt.Errorf("POST %s%s: %s: unexpected Content-Type %q", s.display, path, resp.Status, resp.Header.Get("Content-Type"))
			}
			return false, 0, nil
		}
		if mediaType != otlpProtobufContentType && !isJSON {
			return false, 0, fmt.Errorf("POST %s%s: %s: unexpected Content-Type %q%s", s.display, path, resp.Status, resp.Header.Get("Content-Type"), errorDetail(respBody, mediaType))
		}
		rejected, message, perr := partial(respBody, isJSON)
		if perr != nil {
			return false, 0, fmt.Errorf("POST %s%s: decoding %s response: %w", s.display, path, resp.Status, perr)
		}
		if rejected > 0 {
			return false, 0, &PermanentError{Err: fmt.Errorf("POST %s%s: the receiver rejected %d %s: %s",
				s.display, path, rejected, unit, quoteDetail(message))}
		}
		return false, 0, nil
	}

	err = fmt.Errorf("POST %s%s: %s%s", s.display, path, resp.Status, errorDetail(respBody, mediaType))
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true, parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()), err
	case http.StatusRequestEntityTooLarge:
		return false, 0, &splittableBatchError{err: err}
	case http.StatusBadRequest:
		if readErr != nil {
			return false, 0, fmt.Errorf("POST %s%s: reading %s response body: %w", s.display, path, resp.Status, readErr)
		}
		if len(respBody) > otlpMaxResponseBytes {
			return false, 0, fmt.Errorf("POST %s%s: %s response body exceeds %d bytes", s.display, path, resp.Status, otlpMaxResponseBytes)
		}
		if isOTLPHTTPBodyTooLarge(respBody, mediaType) {
			return false, 0, &splittableBatchError{err: err}
		}
		return false, 0, &PermanentError{Err: err}
	default:
		return false, 0, err
	}
}

// otlpBackoffBase returns the unjittered delay before attempt+1: 500ms doubled
// per attempt, at most otlpMaxRetryDelay.
func otlpBackoffBase(attempt int) time.Duration {
	d := otlpInitialBackoff
	for i := 1; i < attempt && d < otlpMaxRetryDelay; i++ {
		d *= 2
	}
	return min(d, otlpMaxRetryDelay)
}

// otlpJitter applies ±20% jitter in [0.8*d, 1.2*d], capped at otlpMaxRetryDelay,
// to spread synchronized retries across workers.
func otlpJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	factor := 0.8 + 0.4*rand.Float64()
	return min(time.Duration(float64(d)*factor), otlpMaxRetryDelay)
}

// otlpBackoff returns the jittered delay before attempt+1.
func otlpBackoff(attempt int) time.Duration {
	return otlpJitter(otlpBackoffBase(attempt))
}

// parseRetryAfter reads a Retry-After header, either delay seconds or an
// HTTP date, capped at otlpMaxRetryDelay. It returns 0 for a missing,
// malformed, or past value.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		if secs >= int64(otlpMaxRetryDelay/time.Second) {
			return otlpMaxRetryDelay
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return min(d, otlpMaxRetryDelay)
		}
	}
	return 0
}

// isOTLPHTTPBodyTooLarge reports whether an HTTP 400 response body indicates
// an OpenTelemetry Collector otlphttp http.MaxBytesReader request-body
// overflow. It dispatches structurally by parsed media type before
// errorDetail's 512-byte display truncation: protobuf google.rpc.Status
// inspects only st.GetMessage() (ignoring st.Details), JSON and *+json
// inspect only authoritative message fields (message, error, error.message,
// and RFC 7807 detail when message is absent on application/problem+json)
// without scanning details or echoed payload fields, and plain text or
// unrecognized formats inspect the raw body text.
func isOTLPHTTPBodyTooLarge(body []byte, mediaType string) bool {
	if len(body) == 0 {
		return false
	}
	switch {
	case mediaType == otlpProtobufContentType:
		var st statuspb.Status
		if err := proto.Unmarshal(body, &st); err == nil && (len(st.ProtoReflect().GetUnknown()) == 0 || st.GetMessage() != "") {
			return containsRequestBodyTooLarge(st.GetMessage())
		}
		return containsRequestBodyTooLarge(string(body))
	case isJSONMediaType(mediaType):
		return isJSONBodyTooLarge(body, mediaType)
	default:
		return containsRequestBodyTooLarge(string(body))
	}
}

func isJSONMediaType(mediaType string) bool {
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func isJSONBodyTooLarge(body []byte, mediaType string) bool {
	var topStr string
	if err := json.Unmarshal(body, &topStr); err == nil {
		return containsRequestBodyTooLarge(topStr)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err == nil {
		var (
			hasMessage bool
			detailRaw  json.RawMessage
		)
		for k, raw := range fields {
			switch {
			case strings.EqualFold(k, "message"):
				var msg string
				if err := json.Unmarshal(raw, &msg); err == nil {
					if msg != "" {
						hasMessage = true
					}
					if containsRequestBodyTooLarge(msg) {
						return true
					}
				}
			case strings.EqualFold(k, "error"):
				matched, hasErrMsg := jsonErrorFieldBodyTooLarge(raw)
				if matched {
					return true
				}
				if hasErrMsg {
					hasMessage = true
				}
			case mediaType == "application/problem+json" && strings.EqualFold(k, "detail"):
				detailRaw = raw
			}
		}
		if !hasMessage && len(detailRaw) > 0 {
			var detail string
			if err := json.Unmarshal(detailRaw, &detail); err == nil && containsRequestBodyTooLarge(detail) {
				return true
			}
		}
		return false
	}
	// Valid non-object, non-string JSON (array, number, boolean, null) carries
	// no authoritative message field; do not fall back to raw byte scanning.
	if json.Valid(body) {
		return false
	}
	return containsRequestBodyTooLarge(string(body))
}

func jsonErrorFieldBodyTooLarge(raw json.RawMessage) (matched bool, hasMessage bool) {
	var errStr string
	if err := json.Unmarshal(raw, &errStr); err == nil {
		return containsRequestBodyTooLarge(errStr), errStr != ""
	}
	var errFields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &errFields); err == nil {
		for k, v := range errFields {
			if strings.EqualFold(k, "message") {
				var msg string
				if err := json.Unmarshal(v, &msg); err == nil {
					if msg != "" {
						hasMessage = true
					}
					if containsRequestBodyTooLarge(msg) {
						return true, true
					}
				}
			}
		}
	}
	return false, hasMessage
}

func containsRequestBodyTooLarge(s string) bool {
	return strings.Contains(strings.ToLower(s), otlpHTTPRequestBodyTooLargeMessage)
}

// otlpErrorMessage extracts the untruncated error text from an OTLP/HTTP
// response body: the google.rpc.Status message for protobuf responses, or the
// raw body text otherwise.
func otlpErrorMessage(body []byte, mediaType string) string {
	if mediaType == otlpProtobufContentType {
		var st statuspb.Status
		if err := proto.Unmarshal(body, &st); err == nil && st.GetMessage() != "" {
			return st.GetMessage()
		}
	}
	return string(body)
}

// errorDetail extracts the message of the google.rpc.Status an OTLP/HTTP
// receiver returns with an error, or quotes the start of any other body.
func errorDetail(body []byte, mediaType string) string {
	if len(body) == 0 {
		return ""
	}
	return ": " + quoteDetail(otlpErrorMessage(body, mediaType))
}

func quoteDetail(s string) string {
	if len(s) > otlpMaxErrorDetail {
		s = s[:otlpMaxErrorDetail] + "..."
	}
	return strconv.Quote(s)
}
