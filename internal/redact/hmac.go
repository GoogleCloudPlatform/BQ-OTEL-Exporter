// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"go.opentelemetry.io/collector/pdata/pcommon"
)

// MinHMACKeyBytes is the shortest HMACKey that New accepts. A pseudonym is
// only as hard to reverse as its key is to guess, and identifiers such as
// user IDs and email addresses are easy to enumerate, so the key must carry
// at least 128 bits.
const MinHMACKeyBytes = 16

// maxHMACKeyIDLen bounds HMACKeyID, which every pseudonym carries.
const maxHMACKeyIDLen = 32

// pseudonymScheme starts every pseudonym.
const pseudonymScheme = "hmac-sha256:"

// ValidHMACKeyID reports whether id can label pseudonyms: 1 to 32 ASCII
// letters, digits, '_', or '-'. The label sits between colons in the
// pseudonym, so it must not contain one.
func ValidHMACKeyID(id string) bool {
	if id == "" || len(id) > maxHMACKeyIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		switch c := id[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// KeyOverlap reports the first pseudonymize entry that names a key the
// blocked list also names, together with that blocked entry as written. Two
// entries overlap when they are the same name or glob once normalized, when
// a blocked glob matches a pseudonymize name, or when a pseudonymize glob
// matches a blocked name. Two globs that merely could match one key, such as
// "user.*" and "*secret*", do not overlap: the blocked list wins for such a
// key at runtime, so it is masked. Empty entries are skipped.
func KeyOverlap(blocked, pseudonymize []string) (pseudonymizeIndex int, blockedKey string, found bool) {
	normalized := make([]string, len(blocked))
	for i, b := range blocked {
		normalized[i] = normalizeKey(b)
	}
	for i, p := range pseudonymize {
		p = normalizeKey(p)
		if p == "" {
			continue
		}
		for j, b := range normalized {
			if b == "" {
				continue
			}
			if p == b ||
				(!strings.Contains(p, "*") && wildcardMatch(b, p)) ||
				(!strings.Contains(b, "*") && wildcardMatch(p, b)) {
				return i, blocked[j], true
			}
		}
	}
	return 0, "", false
}

// checkPseudonymization validates the pseudonymization fields of cfg. Its
// errors never include the key.
func checkPseudonymization(cfg Config) error {
	if cfg.HMACKeyID != "" && !ValidHMACKeyID(cfg.HMACKeyID) {
		return errors.New("hmac_key_id must be 1 to 32 ASCII letters, digits, '_', or '-'")
	}
	switch {
	case len(cfg.PseudonymizeKeys) > 0 && len(cfg.HMACKey) < MinHMACKeyBytes:
		return fmt.Errorf("hmac_key must be at least %d bytes when pseudonymize_keys is set", MinHMACKeyBytes)
	case cfg.HMACKey != "" && len(cfg.HMACKey) < MinHMACKeyBytes:
		return fmt.Errorf("hmac_key must be at least %d bytes", MinHMACKeyBytes)
	}
	if i, b, ok := KeyOverlap(cfg.BlockedKeys, cfg.PseudonymizeKeys); ok {
		return fmt.Errorf("pseudonymize_keys[%d] %q overlaps blocked key %q; a key is either masked or pseudonymized, not both",
			i, cfg.PseudonymizeKeys[i], b)
	}
	return nil
}

// KeyPseudonymized reports whether an attribute key would have its value
// replaced by a pseudonym. It is false for every key that KeyBlocked
// reports: a key that both lists match is masked, so a secret never feeds a
// digest.
func (r *Redactor) KeyPseudonymized(key string) bool {
	return r.actionFor(key) == pseudonymizeKey
}

// pseudonym returns the text that replaces v, the value of a pseudonymized
// key at depth: the keyed digest of v, or the mask when v nests beyond
// MaxNestingDepth, the same limit that bounds every other traversal.
//
// Each call builds its own HMAC state, so one Redactor can pseudonymize from
// many goroutines at once.
func (r *Redactor) pseudonym(v pcommon.Value, depth int) string {
	if !r.valueWithinDepth(v, depth, r.maxDepth()) {
		return r.maskText()
	}
	input, err := r.digestInput(v)
	if err != nil {
		return r.maskText()
	}
	mac := hmac.New(sha256.New, r.hmacKey)
	mac.Write(input)
	var sum [sha256.Size]byte
	out := make([]byte, 0, len(r.pseudonymPrefix)+hex.EncodedLen(sha256.Size))
	out = append(out, r.pseudonymPrefix...)
	out = hex.AppendEncode(out, mac.Sum(sum[:0]))
	return string(out)
}

// digestInput returns the bytes a pseudonym digests for v.
//
// A string digests its bytes as they are and a bytes value its raw bytes, so
// their pseudonym is the plain HMAC-SHA256 of the value. Other scalars digest
// their text: an int its decimal form, a double the number encoding/json
// writes for it ("NaN", "+Inf", or "-Inf" when there is none), a bool "true"
// or "false", and an empty value the empty string. An int 42, a double 42,
// and a string "42" therefore share a pseudonym.
//
// A map or slice digests its compact JSON: map keys sorted, the first of
// duplicate keys kept, bytes as base64 strings (empty bytes as ""), NaN and
// the infinities as strings, empty values as null, and the mask in place of
// the value of every nested key that the blocked list matches.
func (r *Redactor) digestInput(v pcommon.Value) ([]byte, error) {
	switch v.Type() {
	case pcommon.ValueTypeStr:
		return []byte(v.Str()), nil
	case pcommon.ValueTypeInt:
		return strconv.AppendInt(nil, v.Int(), 10), nil
	case pcommon.ValueTypeDouble:
		return appendNumber(nil, v.Double()), nil
	case pcommon.ValueTypeBool:
		return strconv.AppendBool(nil, v.Bool()), nil
	case pcommon.ValueTypeBytes:
		return v.Bytes().AsRaw(), nil
	case pcommon.ValueTypeMap, pcommon.ValueTypeSlice:
		return json.Marshal(r.digestTree(v))
	}
	return nil, nil
}

// digestTree converts v into the tree whose JSON a map or slice pseudonym
// digests. The caller has checked that v is within MaxNestingDepth.
func (r *Redactor) digestTree(v pcommon.Value) any {
	switch v.Type() {
	case pcommon.ValueTypeStr:
		return v.Str()
	case pcommon.ValueTypeInt:
		return v.Int()
	case pcommon.ValueTypeDouble:
		f := v.Double()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return string(appendNumber(nil, f))
		}
		return f
	case pcommon.ValueTypeBool:
		return v.Bool()
	case pcommon.ValueTypeBytes:
		// Encoded here, not by encoding/json, which writes empty bytes as
		// null, the encoding of an empty value.
		return base64.StdEncoding.EncodeToString(v.Bytes().AsRaw())
	case pcommon.ValueTypeMap:
		m := v.Map()
		out := make(map[string]any, m.Len())
		for k, el := range m.All() {
			if _, dup := out[k]; dup {
				continue
			}
			if r.KeyBlocked(k) {
				out[k] = r.maskText()
				continue
			}
			out[k] = r.digestTree(el)
		}
		return out
	case pcommon.ValueTypeSlice:
		s := v.Slice()
		out := make([]any, 0, s.Len())
		for _, el := range s.All() {
			out = append(out, r.digestTree(el))
		}
		return out
	}
	return nil
}

// appendNumber appends f the way encoding/json writes a float64: the
// shortest decimal that reads back as f, in exponent form only below 1e-6 or
// from 1e21 up. NaN and the infinities, which JSON cannot write, come out as
// "NaN", "+Inf", and "-Inf".
func appendNumber(b []byte, f float64) []byte {
	format := byte('f')
	if abs := math.Abs(f); abs != 0 && (abs < 1e-6 || abs >= 1e21) {
		format = 'e'
	}
	b = strconv.AppendFloat(b, f, format, -1, 64)
	if format == 'e' {
		// Shorten a two-digit negative exponent, e-07 to e-7, as encoding/json
		// does.
		if n := len(b); n >= 4 && b[n-4] == 'e' && b[n-3] == '-' && b[n-2] == '0' {
			b[n-2] = b[n-1]
			b = b[:n-1]
		}
	}
	return b
}
