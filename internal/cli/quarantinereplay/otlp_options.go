// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package quarantinereplay

import (
	"bytes"
	"compress/gzip"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
)

const (
	// OTLPCompressionNone sends request bodies as they are. The empty string
	// means the same.
	OTLPCompressionNone = "none"
	// OTLPCompressionGzip gzip-compresses request bodies and labels them
	// with Content-Encoding: gzip.
	OTLPCompressionGzip = "gzip"

	maxOTLPCAFileBytes = 1 << 20
	otlpRedacted       = "[REDACTED]"
)

// pemBeginMarker and pemEndMarker start the boundary lines of a PEM block.
var (
	pemBeginMarker = []byte("-----BEGIN")
	pemEndMarker   = []byte("-----END")
)

// otlpReservedHeaders are the headers the sink or its transport sets. An
// extra header must not replace them.
var otlpReservedHeaders = map[string]bool{
	"Accept-Encoding":   true,
	"Connection":        true,
	"Content-Encoding":  true,
	"Content-Length":    true,
	"Content-Type":      true,
	"Host":              true,
	"Transfer-Encoding": true,
}

// OTLPHeader is one extra HTTP header that an OTLPHTTPSink sends with every
// request. The value is usually a credential, so OTLPHeader never formats
// or JSON-encodes it.
type OTLPHeader struct {
	Name  string
	Value string `json:"-"`
}

// String returns the header with its value redacted.
func (h OTLPHeader) String() string {
	return h.Name + "=" + otlpRedacted
}

// Format implements fmt.Formatter so that every verb, %#v and %d included,
// prints the redacted form.
func (h OTLPHeader) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, h.String())
}

// ParseOTLPHeaders parses header specifications of the form "Name=Value",
// split at the first '='. In the value, ${NAME} and ${env:NAME} are replaced
// with what lookupEnv returns for NAME, so a credential can stay out of the
// command line; a reference to an unset or empty variable is an error.
// Spaces and tabs around the value are dropped.
//
// A header that is malformed, reserved by the sink, or repeated is an
// error, as is a value that is blank or holds a control character such as
// CR or LF.
// Errors name a header by its position and, once the name is known to be
// valid, by its name. They never quote a value.
func ParseOTLPHeaders(specs []string, lookupEnv func(string) (string, bool)) ([]OTLPHeader, error) {
	headers := make([]OTLPHeader, 0, len(specs))
	for i, spec := range specs {
		name, value, ok := strings.Cut(spec, "=")
		if !ok {
			return nil, fmt.Errorf("header %d: want Name=Value", i+1)
		}
		if !validOTLPHeaderName(name) {
			return nil, fmt.Errorf("header %d: the text before '=' is not a valid HTTP header name", i+1)
		}
		expanded, err := expandOTLPHeaderEnv(value, lookupEnv)
		if err != nil {
			return nil, fmt.Errorf("header %d (%s): %w", i+1, name, err)
		}
		headers = append(headers, OTLPHeader{Name: name, Value: strings.Trim(expanded, " \t")})
	}
	if err := validateOTLPHeaders(headers); err != nil {
		return nil, err
	}
	return headers, nil
}

// validateOTLPHeaders checks the headers as ParseOTLPHeaders describes.
func validateOTLPHeaders(headers []OTLPHeader) error {
	seen := make(map[string]bool, len(headers))
	for i, h := range headers {
		if !validOTLPHeaderName(h.Name) {
			return fmt.Errorf("header %d: the name is not a valid HTTP header name", i+1)
		}
		canonical := http.CanonicalHeaderKey(h.Name)
		switch {
		case otlpReservedHeaders[canonical]:
			return fmt.Errorf("header %d (%s): the sink sets this header itself", i+1, h.Name)
		case seen[canonical]:
			return fmt.Errorf("header %d (%s): the header is given more than once", i+1, h.Name)
		case strings.Trim(h.Value, " \t") == "":
			return fmt.Errorf("header %d (%s): the value is empty", i+1, h.Name)
		case strings.ContainsFunc(h.Value, isOTLPHeaderControl):
			return fmt.Errorf("header %d (%s): the value holds a control character, such as a line break", i+1, h.Name)
		}
		seen[canonical] = true
	}
	return nil
}

// validOTLPHeaderName reports whether name is an HTTP token (RFC 9110,
// section 5.6.2).
func validOTLPHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		c := name[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func isOTLPHeaderControl(r rune) bool {
	return r < 0x20 || r == 0x7f
}

// expandOTLPHeaderEnv replaces each ${NAME} and ${env:NAME} in s. A
// replacement is not scanned again.
func expandOTLPHeaderEnv(s string, lookupEnv func(string) (string, bool)) (string, error) {
	var b strings.Builder
	for {
		start := strings.Index(s, "${")
		if start < 0 {
			b.WriteString(s)
			return b.String(), nil
		}
		b.WriteString(s[:start])
		rest := s[start+2:]
		end := strings.IndexByte(rest, '}')
		if end < 0 {
			return "", errors.New("unterminated ${...} environment reference")
		}
		name := strings.TrimPrefix(rest[:end], "env:")
		if !validEnvName(name) {
			return "", errors.New("malformed ${...} environment reference: want ${NAME} or ${env:NAME}")
		}
		var (
			value string
			ok    bool
		)
		if lookupEnv != nil {
			value, ok = lookupEnv(name)
		}
		if !ok || value == "" {
			return "", fmt.Errorf("environment variable %s is not set or is empty", name)
		}
		b.WriteString(value)
		s = rest[end+1:]
	}
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		c := name[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', c == '_':
		case '0' <= c && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func readOTLPCAFile(path string) ([]byte, error) {
	f, err := openOTLPCAFile(path)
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
	data, err := io.ReadAll(io.LimitReader(f, maxOTLPCAFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading CA file %q: %w", path, err)
	}
	if len(data) > maxOTLPCAFileBytes {
		return nil, fmt.Errorf("CA file %q exceeds maximum size of %d bytes", path, maxOTLPCAFileBytes)
	}
	return data, nil
}

// LoadOTLPCAFile reads a PEM bundle of CA certificates for
// OTLPHTTPSinkOptions.RootCAs. A file that holds no certificate, a block
// that is not a certificate, a certificate that does not parse, or a
// damaged block anywhere in the file is an error, so a damaged bundle is
// never trusted in part. Text between blocks, such as comments, is allowed.
func LoadOTLPCAFile(path string) (*x509.CertPool, error) {
	data, err := readOTLPCAFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	count := 0
	rest := data
	for {
		before := rest
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		// pem.Decode skips a block it cannot decode and returns the next
		// good one. The skipped block shows as a second boundary marker in
		// what this call consumed.
		consumed := before[:len(before)-len(rest)]
		if bytes.Count(consumed, pemBeginMarker) != 1 || bytes.Count(consumed, pemEndMarker) != 1 {
			return nil, fmt.Errorf("%s: malformed PEM block before PEM block %d", path, count+1)
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%s: PEM block %d is %q, want CERTIFICATE", path, count+1, block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: certificate %d: %w", path, count+1, err)
		}
		pool.AddCert(cert)
		count++
	}
	if bytes.Contains(rest, pemBeginMarker) || bytes.Contains(rest, pemEndMarker) {
		return nil, fmt.Errorf("%s: malformed PEM block after certificate %d", path, count)
	}
	if count == 0 {
		return nil, fmt.Errorf("%s: no PEM certificates found", path)
	}
	return pool, nil
}

// parseOTLPCompression reports whether name asks for gzip.
func parseOTLPCompression(name string) (bool, error) {
	switch name {
	case "", OTLPCompressionNone:
		return false, nil
	case OTLPCompressionGzip:
		return true, nil
	default:
		return false, fmt.Errorf("unsupported OTLP compression %q: want %q or %q", name, OTLPCompressionGzip, OTLPCompressionNone)
	}
}

func gzipOTLPBody(body []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(body); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// isLoopbackHost reports whether host, a URL's host name without port or
// brackets, is "localhost" or a loopback IP address.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

// loopbackOnlyControl is the net.Dialer.Control of a sink whose options
// are safe only for an endpoint on this host (see otlpLoopbackOnly). It
// sees the address a connection is about to be made to, after name
// resolution, and refuses any that is not loopback, so "localhost"
// resolving elsewhere cannot send a batch, or its headers, to a remote
// host.
func loopbackOnlyControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !ap.Addr().Unmap().IsLoopback() {
		return fmt.Errorf("refusing to connect to %s: it is not a loopback address, and this sink's options are safe only on this host", address)
	}
	return nil
}
