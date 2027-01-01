// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package transform maps pdata onto the relational table contract: structural
// limit enforcement (FR8), row construction and the log record fingerprint.
// docs/schema-rationale.md describes the contract and defines the FR labels used
// in code comments.
package transform // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"

import (
	"fmt"
	"unicode/utf8"

	"go.opentelemetry.io/collector/pdata/pcommon"
)

// OnOversize policy values controlling how Limits handles string and bytes
// values exceeding MaxValueBytes.
const (
	// OnOversizeReject drops records with values exceeding MaxValueBytes.
	OnOversizeReject = "reject"
	// OnOversizeTruncate truncates eligible values at UTF-8 rune boundaries
	// (after any GCS offload) and marks the row is_truncated=true.
	OnOversizeTruncate = "truncate"
)

// Limits are the FR8 structural bounds, enforced before serialization.
//
// These are about shape, not encoded size: a payload can be structurally
// pathological (a deeply self-nested attribute, a million events) while still
// serializing small enough to pass the FR7 byte checks. Encoded-size
// enforcement belongs to FR7 and runs after serialization.
type Limits struct {
	// MaxAttributeCount bounds attributes on any single bag.
	MaxAttributeCount int
	// MaxEventCount bounds events on one span.
	MaxEventCount int
	// MaxLinkCount bounds links on one span.
	MaxLinkCount int
	// MaxNestingDepth bounds AnyValue nesting. Depth 1 is a scalar.
	MaxNestingDepth int
	// MaxCollectionSize bounds elements in a single array or kvlist value, as
	// well as repeated metric histogram bucket, explicit bound, and summary
	// quantile slices. Because a well-formed explicit histogram carries one
	// more bucket than bound, the largest accepted explicit_bounds slice is
	// MaxCollectionSize - 1.
	MaxCollectionSize int
	// MaxAttributeKeyBytes bounds one attribute or nested map key, measured in
	// UTF-8 bytes before encoding (including post-U+FFFD sanitization).
	MaxAttributeKeyBytes int
	// MaxValueBytes bounds one string or bytes value (including top-level span
	// names, span status messages, span event names, log event names, inline
	// derived columns such as service_name, log_name, and insert_id, and metric
	// names, descriptions, and units), measured before encoding. When a
	// PayloadOffloader is configured, attribute and log body bounds are
	// enforced after eligible large values have been offloaded, while inline
	// top-level columns that are never replaced by offload placeholders remain
	// subject to MaxValueBytes.
	MaxValueBytes int
	// OnOversize controls what happens when a string or bytes value exceeds
	// MaxValueBytes: "" or "reject" rejects the record; "truncate" truncates
	// eligible values at UTF-8 rune boundaries after offload and sets
	// is_truncated=true on the row.
	OnOversize string
}

// DefaultLimits are deliberately generous: they exist to stop pathological
// payloads from becoming unqueryable rows or from consuming unbounded memory
// during serialization, not to shape ordinary telemetry.
func DefaultLimits() Limits {
	return Limits{
		MaxAttributeCount:    1024,
		MaxEventCount:        1024,
		MaxLinkCount:         1024,
		MaxNestingDepth:      16,
		MaxCollectionSize:    4096,
		MaxAttributeKeyBytes: 1024,
		MaxValueBytes:        256 * 1024,
		OnOversize:           OnOversizeReject,
	}
}

func (l Limits) truncateOversize() bool {
	return l.OnOversize == OnOversizeTruncate
}

// Validate rejects non-positive bounds; limits are strict, so a zero bound
// rejects every non-empty value it covers.
func (l Limits) Validate() error {
	fields := map[string]int{
		"max_attribute_count":     l.MaxAttributeCount,
		"max_event_count":         l.MaxEventCount,
		"max_link_count":          l.MaxLinkCount,
		"max_nesting_depth":       l.MaxNestingDepth,
		"max_collection_size":     l.MaxCollectionSize,
		"max_attribute_key_bytes": l.MaxAttributeKeyBytes,
		"max_value_bytes":         l.MaxValueBytes,
	}
	for name, v := range fields {
		if v <= 0 {
			return fmt.Errorf("limits.%s must be positive, got %d", name, v)
		}
	}
	switch l.OnOversize {
	case "", OnOversizeReject, OnOversizeTruncate:
	default:
		return fmt.Errorf("limits.on_oversize must be %q or %q, got %q", OnOversizeReject, OnOversizeTruncate, l.OnOversize)
	}
	return nil
}

// Reason identifies why a record was permanently rejected. These values are
// the bounded label set on the rejected_rows counter, so the set must stay
// small and must never include anything derived from telemetry content.
type Reason string

// The rejection reasons. Each value is one label on the rejected_rows counter.
const (
	ReasonAttributeCount   Reason = "attribute_count"
	ReasonAttributeKeySize Reason = "attribute_key_size"
	ReasonEventCount       Reason = "event_count"
	ReasonLinkCount        Reason = "link_count"
	ReasonNestingDepth     Reason = "nesting_depth"
	ReasonCollectionSize   Reason = "collection_size"
	ReasonValueSize        Reason = "value_size"
	ReasonSerialization    Reason = "serialization"
	ReasonRowBytes         Reason = "row_bytes"
	ReasonRowError         Reason = "row_error"
	ReasonRequestPermanent Reason = "request_permanent"
	ReasonOffloadPermanent Reason = "offload_permanent"
	ReasonUnmatchedRoute   Reason = "unmatched_route"

	// Contract violations. A record that cannot fill a NOT NULL column, or
	// whose value does not fit the column type, has no valid row at all.
	ReasonInvalidID         Reason = "invalid_id"
	ReasonMissingTimestamp  Reason = "missing_timestamp"
	ReasonTimestampOverflow Reason = "timestamp_overflow"
)

// Violation describes a structural limit breach or a contract violation.
//
// FieldPath is a sanitized location such as "attributes" or
// "events[3].attributes" — the shape of the path only. It never carries an
// attribute key or value, because FR13 prohibits telemetry content in logs and
// diagnostics flow into logs.
type Violation struct {
	Reason    Reason
	FieldPath string
	// Limit and Actual are counts or byte sizes, which are metadata rather
	// than content and are safe to log. Both are zero for a contract
	// violation, which breaches no configured limit.
	Limit  int
	Actual int
}

func (v Violation) Error() string {
	if v.Limit == 0 && v.Actual == 0 {
		return fmt.Sprintf("%s: %s", v.Reason, v.FieldPath)
	}
	return fmt.Sprintf("%s: %s exceeds limit (%d > %d)", v.Reason, v.FieldPath, v.Actual, v.Limit)
}

// sanitizedUTF8Len returns len(strings.ToValidUTF8(s, "\uFFFD")) without
// allocating. Valid UTF-8 strings return len(s) via utf8.ValidString.
func sanitizedUTF8Len(s string) int {
	if utf8.ValidString(s) {
		return len(s)
	}
	n := 0
	invalid := false
	for i := 0; i < len(s); {
		if s[i] < utf8.RuneSelf {
			n++
			i++
			invalid = false
			continue
		}
		_, wid := utf8.DecodeRuneInString(s[i:])
		if wid == 1 {
			i++
			if !invalid {
				invalid = true
				n += len("\uFFFD")
			}
			continue
		}
		invalid = false
		n += wid
		i += wid
	}
	return n
}

// exceedsStringLimit reports whether s exceeds maxBytes either as raw bytes
// or after invalid UTF-8 replacement with U+FFFD (which expands each invalid
// byte run to 3 bytes). Strings with len(s) <= maxBytes/3 cannot exceed
// maxBytes even in the worst-case 3x expansion and skip UTF-8 scanning.
func exceedsStringLimit(s string, maxBytes int) (int, bool) {
	if maxBytes > 0 && len(s) <= maxBytes/3 {
		return len(s), false
	}
	n := max(len(s), sanitizedUTF8Len(s))
	return n, n > maxBytes
}

// effectiveResolveLimits returns l with any unset (<= 0) numeric limit fields
// populated from DefaultLimits(), preserving configured bounds and OnOversize.
func effectiveResolveLimits(l Limits) Limits {
	def := DefaultLimits()
	if l.MaxAttributeCount <= 0 {
		l.MaxAttributeCount = def.MaxAttributeCount
	}
	if l.MaxEventCount <= 0 {
		l.MaxEventCount = def.MaxEventCount
	}
	if l.MaxLinkCount <= 0 {
		l.MaxLinkCount = def.MaxLinkCount
	}
	if l.MaxNestingDepth <= 0 {
		l.MaxNestingDepth = def.MaxNestingDepth
	}
	if l.MaxCollectionSize <= 0 {
		l.MaxCollectionSize = def.MaxCollectionSize
	}
	if l.MaxAttributeKeyBytes <= 0 {
		l.MaxAttributeKeyBytes = def.MaxAttributeKeyBytes
	}
	if l.MaxValueBytes <= 0 {
		l.MaxValueBytes = def.MaxValueBytes
	}
	return l
}

// checkStringBytes enforces MaxValueBytes on a string column against both raw
// bytes and post-U+FFFD sanitized UTF-8 byte length. When OnOversize is
// "truncate", value-size breaches are deferred to post-offload UTF-8
// rune-boundary truncation.
func (l Limits) checkStringBytes(s, path string) *Violation {
	if l.truncateOversize() {
		return nil
	}
	if n, over := exceedsStringLimit(s, l.MaxValueBytes); over {
		return &Violation{ReasonValueSize, path, l.MaxValueBytes, n}
	}
	return nil
}

// checkCollectionLen enforces MaxCollectionSize on a repeated collection
// length.
func (l Limits) checkCollectionLen(n int, path string) *Violation {
	if n > l.MaxCollectionSize {
		return &Violation{ReasonCollectionSize, path, l.MaxCollectionSize, n}
	}
	return nil
}

// exceedsMaxDepthMap reports whether any value in m nests deeper than
// l.MaxNestingDepth without recursing past MaxNestingDepth+1. Callers use it
// to guard shared resource, scope, and metric-metadata bags before eager
// encoding or hashing when redaction is disabled.
func (l Limits) exceedsMaxDepthMap(m pcommon.Map) bool {
	for _, v := range m.All() {
		if l.exceedsMaxDepthValue(v, 1) {
			return true
		}
	}
	return false
}

func (l Limits) exceedsMaxDepthValue(v pcommon.Value, depth int) bool {
	if depth > l.MaxNestingDepth {
		return true
	}
	switch v.Type() {
	case pcommon.ValueTypeSlice:
		s := v.Slice()
		for i := 0; i < s.Len(); i++ {
			if l.exceedsMaxDepthValue(s.At(i), depth+1) {
				return true
			}
		}
	case pcommon.ValueTypeMap:
		for _, iv := range v.Map().All() {
			if l.exceedsMaxDepthValue(iv, depth+1) {
				return true
			}
		}
	}
	return false
}

// checkMap validates one attribute bag, including string/bytes value sizes.
func (l Limits) checkMap(m pcommon.Map, path string) *Violation {
	return l.checkMapMode(m, path, true)
}

func (l Limits) checkMapMode(m pcommon.Map, path string, checkValueBytes bool) *Violation {
	if m.Len() > l.MaxAttributeCount {
		return &Violation{ReasonAttributeCount, path, l.MaxAttributeCount, m.Len()}
	}
	var found *Violation
	m.Range(func(k string, v pcommon.Value) bool {
		// The key is deliberately dropped from the path: it is telemetry
		// content. The bag name alone tells an operator where to look.
		if n, over := exceedsStringLimit(k, l.MaxAttributeKeyBytes); over {
			found = &Violation{ReasonAttributeKeySize, path, l.MaxAttributeKeyBytes, n}
			return false
		}
		if found = l.checkValueMode(v, path, 1, checkValueBytes); found != nil {
			return false
		}
		return true
	})
	return found
}

func (l Limits) checkValueMode(v pcommon.Value, path string, depth int, checkValueBytes bool) *Violation {
	if depth > l.MaxNestingDepth {
		return &Violation{ReasonNestingDepth, path, l.MaxNestingDepth, depth}
	}

	switch v.Type() {
	case pcommon.ValueTypeStr:
		if checkValueBytes && !l.truncateOversize() {
			if bad := l.checkStringBytes(v.Str(), path); bad != nil {
				return bad
			}
		}
	case pcommon.ValueTypeBytes:
		if checkValueBytes && !l.truncateOversize() {
			if n := v.Bytes().Len(); n > l.MaxValueBytes {
				return &Violation{ReasonValueSize, path, l.MaxValueBytes, n}
			}
		}
	case pcommon.ValueTypeSlice:
		s := v.Slice()
		if bad := l.checkCollectionLen(s.Len(), path); bad != nil {
			return bad
		}
		for i := 0; i < s.Len(); i++ {
			if bad := l.checkValueMode(s.At(i), path, depth+1, checkValueBytes); bad != nil {
				return bad
			}
		}
	case pcommon.ValueTypeMap:
		inner := v.Map()
		if bad := l.checkCollectionLen(inner.Len(), path); bad != nil {
			return bad
		}
		var found *Violation
		inner.Range(func(k string, iv pcommon.Value) bool {
			if n, over := exceedsStringLimit(k, l.MaxAttributeKeyBytes); over {
				found = &Violation{ReasonAttributeKeySize, path, l.MaxAttributeKeyBytes, n}
				return false
			}
			if found = l.checkValueMode(iv, path, depth+1, checkValueBytes); found != nil {
				return false
			}
			return true
		})
		if found != nil {
			return found
		}
	}
	return nil
}

// checkMapPredicted validates an attribute bag assuming each eligible scalar
// leaf will be replaced by a placeholder of the length predicted by pred for
// signal. Structural limits (attribute count, key size, collection size,
// nesting depth) are enforced verbatim, while value-size checks apply
// MaxValueBytes to the predicted placeholder length for offloaded leaves and
// to the inline value length for non-offloaded leaves.
func (l Limits) checkMapPredicted(m pcommon.Map, path, signal string, pred PostOffloadValueSizePredictor) *Violation {
	if m.Len() > l.MaxAttributeCount {
		return &Violation{ReasonAttributeCount, path, l.MaxAttributeCount, m.Len()}
	}
	var found *Violation
	m.Range(func(k string, v pcommon.Value) bool {
		if n, over := exceedsStringLimit(k, l.MaxAttributeKeyBytes); over {
			found = &Violation{ReasonAttributeKeySize, path, l.MaxAttributeKeyBytes, n}
			return false
		}
		if found = l.checkValuePredicted(v, path, 1, signal, pred); found != nil {
			return false
		}
		return true
	})
	return found
}

func (l Limits) checkValuePredicted(v pcommon.Value, path string, depth int, signal string, pred PostOffloadValueSizePredictor) *Violation {
	if depth > l.MaxNestingDepth {
		return &Violation{ReasonNestingDepth, path, l.MaxNestingDepth, depth}
	}

	switch v.Type() {
	case pcommon.ValueTypeStr:
		if !l.truncateOversize() {
			if predLen, offloaded := pred.PredictOffloadedValueLen(signal, v); offloaded {
				if predLen > l.MaxValueBytes {
					return &Violation{ReasonValueSize, path, l.MaxValueBytes, predLen}
				}
			} else if bad := l.checkStringBytes(v.Str(), path); bad != nil {
				return bad
			}
		}
	case pcommon.ValueTypeBytes:
		if !l.truncateOversize() {
			if predLen, offloaded := pred.PredictOffloadedValueLen(signal, v); offloaded {
				if predLen > l.MaxValueBytes {
					return &Violation{ReasonValueSize, path, l.MaxValueBytes, predLen}
				}
			} else if n := v.Bytes().Len(); n > l.MaxValueBytes {
				return &Violation{ReasonValueSize, path, l.MaxValueBytes, n}
			}
		}
	case pcommon.ValueTypeSlice:
		s := v.Slice()
		if bad := l.checkCollectionLen(s.Len(), path); bad != nil {
			return bad
		}
		for i := 0; i < s.Len(); i++ {
			if bad := l.checkValuePredicted(s.At(i), path, depth+1, signal, pred); bad != nil {
				return bad
			}
		}
	case pcommon.ValueTypeMap:
		inner := v.Map()
		if bad := l.checkCollectionLen(inner.Len(), path); bad != nil {
			return bad
		}
		var found *Violation
		inner.Range(func(k string, iv pcommon.Value) bool {
			if n, over := exceedsStringLimit(k, l.MaxAttributeKeyBytes); over {
				found = &Violation{ReasonAttributeKeySize, path, l.MaxAttributeKeyBytes, n}
				return false
			}
			if found = l.checkValuePredicted(iv, path, depth+1, signal, pred); found != nil {
				return false
			}
			return true
		})
		if found != nil {
			return found
		}
	}
	return nil
}
