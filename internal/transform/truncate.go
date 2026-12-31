// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"

import (
	"unicode/utf8"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

// truncateStringUTF8 caps s to at most maxBytes UTF-8 bytes without splitting
// multi-byte runes. When truncation occurs, the returned string is guaranteed
// to be valid UTF-8 with len(out) <= maxBytes.
func truncateStringUTF8(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes && utf8.ValidString(s) {
		return s, false
	}
	if !utf8.ValidString(s) {
		sanitized := sanitize(s)
		if len(sanitized) <= maxBytes {
			return s, false
		}
		s = sanitized
	}
	if maxBytes <= 0 {
		return "", true
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

func hasOversizeString(s string, maxBytes int) bool {
	if len(s) > maxBytes {
		return true
	}
	if maxBytes > 0 && len(s) <= maxBytes/3 {
		return false
	}
	return sanitizedUTF8Len(s) > maxBytes
}

// truncateBytes returns a freshly copied slice capped to maxBytes when raw
// exceeds maxBytes.
func truncateBytes(raw []byte, maxBytes int) ([]byte, bool) {
	if len(raw) <= maxBytes {
		return raw, false
	}
	if maxBytes <= 0 {
		return nil, true
	}
	out := make([]byte, maxBytes)
	copy(out, raw[:maxBytes])
	return out, true
}

func truncateResolvedString(s string, l Limits) (string, bool) {
	if !l.truncateOversize() {
		return s, false
	}
	return truncateStringUTF8(s, l.MaxValueBytes)
}

// TruncateString sanitizes s to valid UTF-8 and, when l.OnOversize is
// OnOversizeTruncate, truncates it at a UTF-8 rune boundary to at most
// l.MaxValueBytes bytes.
func (l Limits) TruncateString(s string) string {
	out, _ := truncateResolvedString(sanitize(s), l)
	return out
}

func resolveExplicitInsertID(attrs pcommon.Map, configuredAttr string, l Limits) (string, bool) {
	raw := firstStringAttr(attrs, configuredAttr, insertIDAttrs)
	if raw == "" {
		return "", false
	}
	return truncateResolvedString(raw, l)
}

func hasOversizeValue(v pcommon.Value, maxBytes int) bool {
	switch v.Type() {
	case pcommon.ValueTypeStr:
		return hasOversizeString(v.Str(), maxBytes)
	case pcommon.ValueTypeBytes:
		return v.Bytes().Len() > maxBytes
	case pcommon.ValueTypeSlice:
		s := v.Slice()
		for i := 0; i < s.Len(); i++ {
			if hasOversizeValue(s.At(i), maxBytes) {
				return true
			}
		}
	case pcommon.ValueTypeMap:
		return hasOversizeMap(v.Map(), maxBytes)
	}
	return false
}

func hasOversizeMap(m pcommon.Map, maxBytes int) bool {
	found := false
	m.Range(func(_ string, v pcommon.Value) bool {
		if hasOversizeValue(v, maxBytes) {
			found = true
			return false
		}
		return true
	})
	return found
}

func hasOversizeSpan(span ptrace.Span, maxBytes int) bool {
	if hasOversizeString(span.Name(), maxBytes) || hasOversizeString(span.Status().Message(), maxBytes) {
		return true
	}
	if hasOversizeMap(span.Attributes(), maxBytes) {
		return true
	}
	for i := 0; i < span.Events().Len(); i++ {
		ev := span.Events().At(i)
		if hasOversizeString(ev.Name(), maxBytes) || hasOversizeMap(ev.Attributes(), maxBytes) {
			return true
		}
	}
	for i := 0; i < span.Links().Len(); i++ {
		if hasOversizeMap(span.Links().At(i).Attributes(), maxBytes) {
			return true
		}
	}
	return false
}

func hasOversizeLog(lr plog.LogRecord, maxBytes int) bool {
	if hasOversizeString(lr.EventName(), maxBytes) {
		return true
	}
	if hasOversizeValue(lr.Body(), maxBytes) {
		return true
	}
	return hasOversizeMap(lr.Attributes(), maxBytes)
}

func hasOversizeExemplars(ex pmetric.ExemplarSlice, maxBytes int) bool {
	for i := 0; i < ex.Len(); i++ {
		if hasOversizeMap(ex.At(i).FilteredAttributes(), maxBytes) {
			return true
		}
	}
	return false
}

func truncateValueInPlace(v pcommon.Value, maxBytes int) bool {
	switch v.Type() {
	case pcommon.ValueTypeStr:
		if trimmed, cut := truncateStringUTF8(v.Str(), maxBytes); cut {
			v.SetStr(trimmed)
			return true
		}
	case pcommon.ValueTypeBytes:
		if trimmed, cut := truncateBytes(v.Bytes().AsRaw(), maxBytes); cut {
			v.SetEmptyBytes().FromRaw(trimmed)
			return true
		}
	case pcommon.ValueTypeSlice:
		s := v.Slice()
		cut := false
		for i := 0; i < s.Len(); i++ {
			if truncateValueInPlace(s.At(i), maxBytes) {
				cut = true
			}
		}
		return cut
	case pcommon.ValueTypeMap:
		return truncateMapInPlace(v.Map(), maxBytes)
	}
	return false
}

func truncateMapInPlace(m pcommon.Map, maxBytes int) bool {
	cut := false
	m.Range(func(_ string, v pcommon.Value) bool {
		if truncateValueInPlace(v, maxBytes) {
			cut = true
		}
		return true
	})
	return cut
}

func truncateSpanInPlace(span ptrace.Span, maxBytes int) bool {
	cut := false
	if trimmed, ok := truncateStringUTF8(span.Name(), maxBytes); ok {
		span.SetName(trimmed)
		cut = true
	}
	if trimmed, ok := truncateStringUTF8(span.Status().Message(), maxBytes); ok {
		span.Status().SetMessage(trimmed)
		cut = true
	}
	if truncateMapInPlace(span.Attributes(), maxBytes) {
		cut = true
	}
	for i := 0; i < span.Events().Len(); i++ {
		ev := span.Events().At(i)
		if trimmed, ok := truncateStringUTF8(ev.Name(), maxBytes); ok {
			ev.SetName(trimmed)
			cut = true
		}
		if truncateMapInPlace(ev.Attributes(), maxBytes) {
			cut = true
		}
	}
	for i := 0; i < span.Links().Len(); i++ {
		if truncateMapInPlace(span.Links().At(i).Attributes(), maxBytes) {
			cut = true
		}
	}
	return cut
}

func truncateLogInPlace(lr plog.LogRecord, maxBytes int) bool {
	cut := false
	if trimmed, ok := truncateStringUTF8(lr.EventName(), maxBytes); ok {
		lr.SetEventName(trimmed)
		cut = true
	}
	if truncateValueInPlace(lr.Body(), maxBytes) {
		cut = true
	}
	if truncateMapInPlace(lr.Attributes(), maxBytes) {
		cut = true
	}
	return cut
}

func truncateResource(res pcommon.Resource, l Limits, owned bool) (pcommon.Resource, bool) {
	if !l.truncateOversize() || !hasOversizeMap(res.Attributes(), l.MaxValueBytes) {
		return res, false
	}
	work := res
	if !owned {
		work = cloneResourceForOffload(res)
	}
	return work, truncateMapInPlace(work.Attributes(), l.MaxValueBytes)
}

func truncateScope(scope pcommon.InstrumentationScope, l Limits, owned bool) (pcommon.InstrumentationScope, bool) {
	if !l.truncateOversize() || !hasOversizeMap(scope.Attributes(), l.MaxValueBytes) {
		return scope, false
	}
	work := scope
	if !owned {
		work = cloneScopeForOffload(scope)
	}
	return work, truncateMapInPlace(work.Attributes(), l.MaxValueBytes)
}

func truncateSpan(span ptrace.Span, l Limits, owned bool) (ptrace.Span, bool) {
	if !l.truncateOversize() || !hasOversizeSpan(span, l.MaxValueBytes) {
		return span, false
	}
	work := span
	if !owned {
		work = cloneSpanForOffload(span)
	}
	return work, truncateSpanInPlace(work, l.MaxValueBytes)
}

func truncateLogRecord(lr plog.LogRecord, l Limits, owned bool) (plog.LogRecord, bool) {
	if !l.truncateOversize() || !hasOversizeLog(lr, l.MaxValueBytes) {
		return lr, false
	}
	work := lr
	if !owned {
		work = cloneLogRecordForOffload(lr)
	}
	return work, truncateLogInPlace(work, l.MaxValueBytes)
}

func truncateMap(m pcommon.Map, l Limits) (pcommon.Map, bool) {
	if !l.truncateOversize() || !hasOversizeMap(m, l.MaxValueBytes) {
		return m, false
	}
	work := pcommon.NewMap()
	m.CopyTo(work)
	detachMapBytes(work)
	return work, truncateMapInPlace(work, l.MaxValueBytes)
}

func truncateExemplars(ex pmetric.ExemplarSlice, l Limits) (pmetric.ExemplarSlice, bool) {
	if !l.truncateOversize() || !hasOversizeExemplars(ex, l.MaxValueBytes) {
		return ex, false
	}
	work := pmetric.NewExemplarSlice()
	ex.CopyTo(work)
	cut := false
	for i := 0; i < work.Len(); i++ {
		attrs := work.At(i).FilteredAttributes()
		detachMapBytes(attrs)
		if truncateMapInPlace(attrs, l.MaxValueBytes) {
			cut = true
		}
	}
	return work, cut
}
