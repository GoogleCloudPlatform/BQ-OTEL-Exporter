// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Minimal GoogleSQL parser and evaluator for OpenInferenceGenAISpansViewQuery.
//
// Evaluates the actual SQL string returned by OpenInferenceGenAISpansViewQuery
// directly so fixture tests verify the shipped SQL expressions, COALESCE arm
// orders, CASE mappings, NULLIF(TO_JSON_STRING(...), 'null') guards, and WHERE
// disjuncts rather than an independent hand-written oracle.
// ---------------------------------------------------------------------------

type oiTokKind int

const (
	oiTokEOF oiTokKind = iota
	oiTokWord
	oiTokString
	oiTokNumber
	oiTokBacktick
	oiTokPunct
)

type oiTok struct {
	kind oiTokKind
	text string
	up   string
	pos  int
}

func oiTokenize(src string) ([]oiTok, error) {
	var toks []oiTok
	for i := 0; i < len(src); {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		if c == '-' && i+1 < len(src) && src[i+1] == '-' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '\'' {
			start := i
			i++
			var sb strings.Builder
			closed := false
			for i < len(src) {
				if src[i] == '\'' {
					if i+1 < len(src) && src[i+1] == '\'' {
						sb.WriteByte('\'')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				sb.WriteByte(src[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string literal at byte %d", start)
			}
			toks = append(toks, oiTok{kind: oiTokString, text: sb.String(), pos: start})
			continue
		}
		if c == '`' {
			start := i
			i++
			end := strings.IndexByte(src[i:], '`')
			if end < 0 {
				return nil, fmt.Errorf("unterminated backtick identifier at byte %d", start)
			}
			toks = append(toks, oiTok{kind: oiTokBacktick, text: src[i : i+end], pos: start})
			i += end + 1
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
			start := i
			for i < len(src) && ((src[i] >= 'a' && src[i] <= 'z') || (src[i] >= 'A' && src[i] <= 'Z') || (src[i] >= '0' && src[i] <= '9') || src[i] == '_') {
				i++
			}
			word := src[start:i]
			toks = append(toks, oiTok{kind: oiTokWord, text: word, up: strings.ToUpper(word), pos: start})
			continue
		}
		if c >= '0' && c <= '9' {
			start := i
			for i < len(src) && ((src[i] >= '0' && src[i] <= '9') || src[i] == '.' || src[i] == 'e' || src[i] == 'E') {
				if (src[i] == 'e' || src[i] == 'E') && i+1 < len(src) && (src[i+1] == '+' || src[i+1] == '-') {
					i += 2
					continue
				}
				i++
			}
			toks = append(toks, oiTok{kind: oiTokNumber, text: src[start:i], pos: start})
			continue
		}
		if strings.ContainsRune("()[],.+-*/", rune(c)) {
			toks = append(toks, oiTok{kind: oiTokPunct, text: string(c), pos: i})
			i++
			continue
		}
		return nil, fmt.Errorf("unexpected character %q at byte %d", c, i)
	}
	toks = append(toks, oiTok{kind: oiTokEOF, pos: len(src)})
	return toks, nil
}

type oiValKind int

const (
	oiKindNull oiValKind = iota
	oiKindString
	oiKindInt64
	oiKindFloat64
	oiKindBool
	oiKindJSON
)

// oiVal models BigQuery GoogleSQL values, keeping SQL NULL (oiKindNull)
// distinct from empty string "" (oiKindString{str:""}) and JSON 'null'
// (oiKindJSON{jsonVal:nil}).
type oiVal struct {
	kind    oiValKind
	str     string
	i64     int64
	f64     float64
	b       bool
	jsonVal any
}

func oiNull() oiVal           { return oiVal{kind: oiKindNull} }
func oiStr(s string) oiVal    { return oiVal{kind: oiKindString, str: s} }
func oiInt(n int64) oiVal     { return oiVal{kind: oiKindInt64, i64: n} }
func oiFloat(f float64) oiVal { return oiVal{kind: oiKindFloat64, f64: f} }
func oiBool(b bool) oiVal     { return oiVal{kind: oiKindBool, b: b} }
func oiJSON(v any) oiVal      { return oiVal{kind: oiKindJSON, jsonVal: v} }
func (v oiVal) isNull() bool  { return v.kind == oiKindNull }
func (v oiVal) equal(o oiVal) bool {
	if v.kind != o.kind {
		return false
	}
	switch v.kind {
	case oiKindString:
		return v.str == o.str
	case oiKindInt64:
		return v.i64 == o.i64
	case oiKindFloat64:
		return v.f64 == o.f64
	case oiKindBool:
		return v.b == o.b
	default:
		return false
	}
}

type oiSpanInput struct {
	ServiceName  string
	SpanName     string
	SpanKind     string
	StatusCode   string
	DurationNano int64
	Attributes   map[string]any
}

type oiExpr interface {
	eval(in oiSpanInput) (oiVal, error)
}

type oiLitExpr struct{ val oiVal }

func (e oiLitExpr) eval(oiSpanInput) (oiVal, error) { return e.val, nil }

type oiColExpr struct {
	col   string
	field string
}

func (e oiColExpr) eval(in oiSpanInput) (oiVal, error) {
	switch e.col {
	case "service_name":
		return oiStr(in.ServiceName), nil
	case "name":
		return oiStr(in.SpanName), nil
	case "kind":
		return oiStr(in.SpanKind), nil
	case "duration_nano":
		return oiInt(in.DurationNano), nil
	case "status":
		if e.field == "code" {
			return oiStr(in.StatusCode), nil
		}
		return oiNull(), fmt.Errorf("unexpected status subfield %q", e.field)
	case "attributes":
		return oiJSON(in.Attributes), nil
	case "start_time", "end_time", "trace_id", "span_id", "parent_span_id":
		return oiStr(e.col), nil
	default:
		return oiNull(), fmt.Errorf("unknown column %q", e.col)
	}
}

type oiAttrSubscriptExpr struct {
	col string
	key string
}

func (e oiAttrSubscriptExpr) eval(in oiSpanInput) (oiVal, error) {
	if e.col != "attributes" {
		return oiNull(), fmt.Errorf("subscript only supported on attributes, got %q", e.col)
	}
	v, ok := in.Attributes[e.key]
	if !ok {
		return oiNull(), nil // missing JSON member -> SQL NULL
	}
	return oiJSON(v), nil // present (including nil -> JSON 'null')
}

type oiNullCheckExpr struct {
	inner  oiExpr
	notNil bool
}

func (e oiNullCheckExpr) eval(in oiSpanInput) (oiVal, error) {
	v, err := e.inner.eval(in)
	if err != nil {
		return oiNull(), err
	}
	if e.notNil {
		return oiBool(!v.isNull()), nil
	}
	return oiBool(v.isNull()), nil
}

type oiBinaryExpr struct {
	op          string
	left, right oiExpr
}

func (e oiBinaryExpr) eval(in oiSpanInput) (oiVal, error) {
	lv, err := e.left.eval(in)
	if err != nil {
		return oiNull(), err
	}
	rv, err := e.right.eval(in)
	if err != nil {
		return oiNull(), err
	}
	switch e.op {
	case "OR":
		if lv.kind == oiKindBool && lv.b {
			return oiBool(true), nil
		}
		if rv.kind == oiKindBool && rv.b {
			return oiBool(true), nil
		}
		if lv.isNull() || rv.isNull() {
			return oiNull(), nil
		}
		return oiBool(false), nil
	case "AND":
		if lv.kind == oiKindBool && !lv.b {
			return oiBool(false), nil
		}
		if rv.kind == oiKindBool && !rv.b {
			return oiBool(false), nil
		}
		if lv.isNull() || rv.isNull() {
			return oiNull(), nil
		}
		return oiBool(true), nil
	case "+":
		if lv.isNull() || rv.isNull() {
			return oiNull(), nil
		}
		if lv.kind == oiKindInt64 && rv.kind == oiKindInt64 {
			return oiInt(lv.i64 + rv.i64), nil
		}
		return oiNull(), fmt.Errorf("unsupported + operands: %+v, %+v", lv, rv)
	case "/":
		if lv.isNull() || rv.isNull() {
			return oiNull(), nil
		}
		toF := func(v oiVal) (float64, bool) {
			switch v.kind {
			case oiKindInt64:
				return float64(v.i64), true
			case oiKindFloat64:
				return v.f64, true
			default:
				return 0, false
			}
		}
		lf, ok1 := toF(lv)
		rf, ok2 := toF(rv)
		if !ok1 || !ok2 || rf == 0 {
			return oiNull(), fmt.Errorf("unsupported / operands: %+v, %+v", lv, rv)
		}
		return oiFloat(lf / rf), nil
	default:
		return oiNull(), fmt.Errorf("unsupported binary op %q", e.op)
	}
}

type oiWhenBranch struct {
	when oiExpr
	then oiExpr
}

type oiCaseExpr struct {
	target   oiExpr
	branches []oiWhenBranch
	elseExpr oiExpr
}

func (e oiCaseExpr) eval(in oiSpanInput) (oiVal, error) {
	tv, err := e.target.eval(in)
	if err != nil {
		return oiNull(), err
	}
	if !tv.isNull() {
		for _, br := range e.branches {
			wv, err := br.when.eval(in)
			if err != nil {
				return oiNull(), err
			}
			if !wv.isNull() && tv.equal(wv) {
				return br.then.eval(in)
			}
		}
	}
	if e.elseExpr != nil {
		return e.elseExpr.eval(in)
	}
	return oiNull(), nil
}

type oiFuncExpr struct {
	name string
	args []oiExpr
}

func evalBigQueryJSONValue(attrs map[string]any, path string) (oiVal, error) {
	if !strings.HasPrefix(path, `$."`) || !strings.HasSuffix(path, `"`) {
		return oiNull(), fmt.Errorf("unsupported JSON_VALUE path %q", path)
	}
	key := path[3 : len(path)-1]
	v, ok := attrs[key]
	if !ok || v == nil {
		return oiNull(), nil
	}
	switch x := v.(type) {
	case string:
		return oiStr(x), nil // empty string "" is non-NULL in BigQuery JSON_VALUE
	case int64:
		return oiStr(strconv.FormatInt(x, 10)), nil
	case int:
		return oiStr(strconv.Itoa(x)), nil
	case float64:
		return oiStr(strconv.FormatFloat(x, 'g', -1, 64)), nil
	case bool:
		return oiStr(strconv.FormatBool(x)), nil
	default:
		// BigQuery JSON_VALUE returns SQL NULL for JSON objects and arrays.
		return oiNull(), nil
	}
}

var oiDecimalStringRE = regexp.MustCompile(`^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$`)

// evalBigQueryLaxInt64String parses a JSON string under BigQuery GoogleSQL
// LAX_INT64 semantics: decimal strings (including fractional and scientific
// notation) are parsed as BIGNUMERIC and rounded half away from zero to INT64;
// non-numeric or out-of-range strings return SQL NULL.
func evalBigQueryLaxInt64String(raw string) oiVal {
	s := strings.TrimSpace(raw)
	if !oiDecimalStringRE.MatchString(s) {
		return oiNull()
	}
	mantissa, expStr, hasExp := strings.Cut(s, "e")
	if !hasExp {
		mantissa, expStr, hasExp = strings.Cut(s, "E")
	}
	unsigned := strings.TrimLeft(mantissa, "+-")
	intPart, fracPart, _ := strings.Cut(unsigned, ".")
	digits := intPart + fracPart
	firstNZ := strings.IndexFunc(digits, func(r rune) bool { return r != '0' })
	if firstNZ < 0 {
		return oiInt(0)
	}
	var exp int64
	if hasExp {
		parsedExp, err := strconv.ParseInt(expStr, 10, 64)
		if err != nil {
			if strings.HasPrefix(expStr, "-") {
				return oiInt(0)
			}
			return oiNull()
		}
		exp = parsedExp
	}
	// Guard against huge exponents before calling big.Rat.SetString:
	// |val| >= 10^20 cannot fit in INT64; |val| < 0.1 always rounds to 0.
	sigOffset := int64(len(intPart) - 1 - firstNZ)
	if exp > 100 || (exp > 0 && sigOffset > math.MaxInt64-exp) || sigOffset+exp > 19 {
		return oiNull()
	}
	if exp < -100 || (exp < 0 && sigOffset < math.MinInt64-exp) || sigOffset+exp < -1 {
		return oiInt(0)
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return oiNull()
	}
	neg := r.Sign() < 0
	absR := new(big.Rat).Abs(r)
	q, rem := new(big.Int).QuoRem(absR.Num(), absR.Denom(), new(big.Int))
	if new(big.Int).Lsh(rem, 1).Cmp(absR.Denom()) >= 0 {
		q.Add(q, big.NewInt(1))
	}
	if neg {
		q.Neg(q)
	}
	if !q.IsInt64() {
		return oiNull()
	}
	return oiInt(q.Int64())
}

// evalBigQueryLaxInt64 models BigQuery GoogleSQL LAX_INT64(json_expr):
//   - JSON null / SQL NULL -> SQL NULL
//   - JSON integer / float -> rounded half away from zero to INT64 (NaN/Inf/out-of-range -> NULL)
//   - JSON boolean -> true=1, false=0
//   - JSON string -> decimal strings parse via BIGNUMERIC and round half away from zero to INT64 (non-numeric / out-of-range -> NULL)
//   - JSON object / array -> SQL NULL
func evalBigQueryLaxInt64(v oiVal) oiVal {
	if v.isNull() || v.kind != oiKindJSON || v.jsonVal == nil {
		return oiNull()
	}
	switch x := v.jsonVal.(type) {
	case int64:
		return oiInt(x)
	case int:
		return oiInt(int64(x))
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return oiNull()
		}
		rounded := math.Round(x)
		if rounded < float64(math.MinInt64) || rounded >= float64(math.MaxInt64) {
			return oiNull()
		}
		return oiInt(int64(rounded))
	case bool:
		if x {
			return oiInt(1)
		}
		return oiInt(0)
	case string:
		return evalBigQueryLaxInt64String(x)
	default:
		return oiNull()
	}
}

func evalBigQueryLaxFloat64(v oiVal) oiVal {
	if v.isNull() || v.kind != oiKindJSON || v.jsonVal == nil {
		return oiNull()
	}
	switch x := v.jsonVal.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return oiNull()
		}
		return oiFloat(x)
	case int64:
		return oiFloat(float64(x))
	case int:
		return oiFloat(float64(x))
	case bool:
		if x {
			return oiFloat(1)
		}
		return oiFloat(0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return oiNull()
		}
		return oiFloat(f)
	default:
		return oiNull()
	}
}

func (e oiFuncExpr) eval(in oiSpanInput) (oiVal, error) {
	switch e.name {
	case "COALESCE":
		for _, a := range e.args {
			v, err := a.eval(in)
			if err != nil {
				return oiNull(), err
			}
			if !v.isNull() {
				return v, nil
			}
		}
		return oiNull(), nil
	case "JSON_VALUE":
		if len(e.args) != 2 {
			return oiNull(), fmt.Errorf("JSON_VALUE expects 2 args, got %d", len(e.args))
		}
		colVal, err := e.args[0].eval(in)
		if err != nil {
			return oiNull(), err
		}
		pathVal, err := e.args[1].eval(in)
		if err != nil {
			return oiNull(), err
		}
		attrs, ok := colVal.jsonVal.(map[string]any)
		if !ok || pathVal.kind != oiKindString {
			return oiNull(), fmt.Errorf("JSON_VALUE invalid args: %+v, %+v", colVal, pathVal)
		}
		return evalBigQueryJSONValue(attrs, pathVal.str)
	case "TO_JSON_STRING":
		if len(e.args) != 1 {
			return oiNull(), fmt.Errorf("TO_JSON_STRING expects 1 arg, got %d", len(e.args))
		}
		v, err := e.args[0].eval(in)
		if err != nil {
			return oiNull(), err
		}
		if v.isNull() {
			// BigQuery TO_JSON_STRING(NULL) returns the string "null" (not SQL NULL);
			// NULLIF(..., 'null') converts it back to SQL NULL.
			return oiStr("null"), nil
		}
		if v.kind != oiKindJSON {
			return oiNull(), fmt.Errorf("TO_JSON_STRING expected JSON value, got %+v", v)
		}
		raw, err := json.Marshal(v.jsonVal) // nil -> "null"
		if err != nil {
			return oiNull(), err
		}
		return oiStr(string(raw)), nil
	case "NULLIF":
		if len(e.args) != 2 {
			return oiNull(), fmt.Errorf("NULLIF expects 2 args, got %d", len(e.args))
		}
		a, err := e.args[0].eval(in)
		if err != nil {
			return oiNull(), err
		}
		b, err := e.args[1].eval(in)
		if err != nil {
			return oiNull(), err
		}
		if a.isNull() || (!b.isNull() && a.equal(b)) {
			return oiNull(), nil
		}
		return a, nil
	case "LAX_INT64":
		if len(e.args) != 1 {
			return oiNull(), fmt.Errorf("LAX_INT64 expects 1 arg, got %d", len(e.args))
		}
		v, err := e.args[0].eval(in)
		if err != nil {
			return oiNull(), err
		}
		return evalBigQueryLaxInt64(v), nil
	case "LAX_FLOAT64":
		if len(e.args) != 1 {
			return oiNull(), fmt.Errorf("LAX_FLOAT64 expects 1 arg, got %d", len(e.args))
		}
		v, err := e.args[0].eval(in)
		if err != nil {
			return oiNull(), err
		}
		return evalBigQueryLaxFloat64(v), nil
	case "UPPER", "LOWER", "TRIM":
		if len(e.args) != 1 {
			return oiNull(), fmt.Errorf("%s expects 1 arg, got %d", e.name, len(e.args))
		}
		v, err := e.args[0].eval(in)
		if err != nil {
			return oiNull(), err
		}
		if v.isNull() {
			return oiNull(), nil
		}
		switch e.name {
		case "UPPER":
			return oiStr(strings.ToUpper(v.str)), nil
		case "LOWER":
			return oiStr(strings.ToLower(v.str)), nil
		default:
			return oiStr(strings.TrimSpace(v.str)), nil
		}
	case "IF":
		if len(e.args) != 3 {
			return oiNull(), fmt.Errorf("IF expects 3 args, got %d", len(e.args))
		}
		cond, err := e.args[0].eval(in)
		if err != nil {
			return oiNull(), err
		}
		if cond.kind == oiKindBool && cond.b {
			return e.args[1].eval(in)
		}
		return e.args[2].eval(in)
	case "ROUND":
		if len(e.args) != 2 {
			return oiNull(), fmt.Errorf("ROUND expects 2 args, got %d", len(e.args))
		}
		x, err := e.args[0].eval(in)
		if err != nil {
			return oiNull(), err
		}
		n, err := e.args[1].eval(in)
		if err != nil {
			return oiNull(), err
		}
		if x.isNull() || n.isNull() {
			return oiNull(), nil
		}
		var xf float64
		switch x.kind {
		case oiKindFloat64:
			xf = x.f64
		case oiKindInt64:
			xf = float64(x.i64)
		default:
			return oiNull(), fmt.Errorf("ROUND expected numeric first arg, got %+v", x)
		}
		pow := math.Pow(10, float64(n.i64))
		return oiFloat(math.Round(xf*pow) / pow), nil
	default:
		return oiNull(), fmt.Errorf("unsupported SQL function %q", e.name)
	}
}

type oiParser struct {
	toks []oiTok
	pos  int
}

func (p *oiParser) cur() oiTok { return p.toks[p.pos] }
func (p *oiParser) next() oiTok {
	t := p.toks[p.pos]
	if p.pos < len(p.toks)-1 {
		p.pos++
	}
	return t
}

func (p *oiParser) expectWord(up string) error {
	t := p.next()
	if t.kind != oiTokWord || t.up != up {
		return fmt.Errorf("expected %s, got %q at byte %d", up, t.text, t.pos)
	}
	return nil
}

func (p *oiParser) expectPunct(ch string) error {
	t := p.next()
	if t.kind != oiTokPunct || t.text != ch {
		return fmt.Errorf("expected %q, got %q at byte %d", ch, t.text, t.pos)
	}
	return nil
}

func (p *oiParser) parseOr() (oiExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == oiTokWord && p.cur().up == "OR" {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = oiBinaryExpr{op: "OR", left: left, right: right}
	}
	return left, nil
}

func (p *oiParser) parseAnd() (oiExpr, error) {
	left, err := p.parseNullCheck()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == oiTokWord && p.cur().up == "AND" {
		p.next()
		right, err := p.parseNullCheck()
		if err != nil {
			return nil, err
		}
		left = oiBinaryExpr{op: "AND", left: left, right: right}
	}
	return left, nil
}

func (p *oiParser) parseNullCheck() (oiExpr, error) {
	expr, err := p.parseAdd()
	if err != nil {
		return nil, err
	}
	if p.cur().kind == oiTokWord && p.cur().up == "IS" {
		p.next()
		notNil := false
		if p.cur().kind == oiTokWord && p.cur().up == "NOT" {
			notNil = true
			p.next()
		}
		if err := p.expectWord("NULL"); err != nil {
			return nil, err
		}
		return oiNullCheckExpr{inner: expr, notNil: notNil}, nil
	}
	return expr, nil
}

func (p *oiParser) parseAdd() (oiExpr, error) {
	left, err := p.parseMul()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == oiTokPunct && (p.cur().text == "+" || p.cur().text == "-") {
		op := p.next().text
		right, err := p.parseMul()
		if err != nil {
			return nil, err
		}
		left = oiBinaryExpr{op: op, left: left, right: right}
	}
	return left, nil
}

func (p *oiParser) parseMul() (oiExpr, error) {
	left, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == oiTokPunct && (p.cur().text == "*" || p.cur().text == "/") {
		op := p.next().text
		right, err := p.parsePrimary()
		if err != nil {
			return nil, err
		}
		left = oiBinaryExpr{op: op, left: left, right: right}
	}
	return left, nil
}

func (p *oiParser) parsePrimary() (oiExpr, error) {
	t := p.cur()
	switch t.kind {
	case oiTokPunct:
		if t.text != "(" {
			return nil, fmt.Errorf("unexpected punctuation %q at byte %d", t.text, t.pos)
		}
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if err := p.expectPunct(")"); err != nil {
			return nil, err
		}
		return inner, nil
	case oiTokString:
		p.next()
		return oiLitExpr{val: oiStr(t.text)}, nil
	case oiTokNumber:
		p.next()
		if strings.ContainsAny(t.text, ".eE") {
			f, err := strconv.ParseFloat(t.text, 64)
			if err != nil {
				return nil, err
			}
			return oiLitExpr{val: oiFloat(f)}, nil
		}
		n, err := strconv.ParseInt(t.text, 10, 64)
		if err != nil {
			return nil, err
		}
		return oiLitExpr{val: oiInt(n)}, nil
	case oiTokWord:
		p.next()
		if t.up == "NULL" {
			return oiLitExpr{val: oiNull()}, nil
		}
		if t.up == "CASE" {
			target, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			var branches []oiWhenBranch
			for p.cur().kind == oiTokWord && p.cur().up == "WHEN" {
				p.next()
				w, err := p.parseOr()
				if err != nil {
					return nil, err
				}
				if err := p.expectWord("THEN"); err != nil {
					return nil, err
				}
				th, err := p.parseOr()
				if err != nil {
					return nil, err
				}
				branches = append(branches, oiWhenBranch{when: w, then: th})
			}
			var elseExpr oiExpr
			if p.cur().kind == oiTokWord && p.cur().up == "ELSE" {
				p.next()
				elseExpr, err = p.parseOr()
				if err != nil {
					return nil, err
				}
			}
			if err := p.expectWord("END"); err != nil {
				return nil, err
			}
			return oiCaseExpr{target: target, branches: branches, elseExpr: elseExpr}, nil
		}
		if p.cur().kind == oiTokPunct && p.cur().text == "(" {
			p.next()
			var args []oiExpr
			if p.cur().kind != oiTokPunct || p.cur().text != ")" {
				for {
					arg, err := p.parseOr()
					if err != nil {
						return nil, err
					}
					args = append(args, arg)
					if p.cur().kind == oiTokPunct && p.cur().text == "," {
						p.next()
						continue
					}
					break
				}
			}
			if err := p.expectPunct(")"); err != nil {
				return nil, err
			}
			return oiFuncExpr{name: t.up, args: args}, nil
		}
		if p.cur().kind == oiTokPunct && p.cur().text == "[" {
			p.next()
			keyTok := p.next()
			if keyTok.kind != oiTokString {
				return nil, fmt.Errorf("expected string key in subscript, got %q", keyTok.text)
			}
			if err := p.expectPunct("]"); err != nil {
				return nil, err
			}
			return oiAttrSubscriptExpr{col: t.text, key: keyTok.text}, nil
		}
		if p.cur().kind == oiTokPunct && p.cur().text == "." {
			p.next()
			fieldTok := p.next()
			if fieldTok.kind != oiTokWord {
				return nil, fmt.Errorf("expected field name after '.', got %q", fieldTok.text)
			}
			return oiColExpr{col: t.text, field: fieldTok.text}, nil
		}
		return oiColExpr{col: t.text}, nil
	default:
		return nil, fmt.Errorf("unexpected token %q at byte %d", t.text, t.pos)
	}
}

type oiParsedView struct {
	columns   map[string]oiExpr
	colOrder  []string
	fromTable string
	whereExpr oiExpr
}

func parseOpenInferenceSQL(sql string) (*oiParsedView, error) {
	toks, err := oiTokenize(sql)
	if err != nil {
		return nil, err
	}
	p := &oiParser{toks: toks}
	if err := p.expectWord("SELECT"); err != nil {
		return nil, err
	}
	view := &oiParsedView{columns: make(map[string]oiExpr)}
	for {
		expr, err := p.parseOr()
		if err != nil {
			return nil, fmt.Errorf("select item %d: %w", len(view.colOrder)+1, err)
		}
		var alias string
		if p.cur().kind == oiTokWord && p.cur().up == "AS" {
			p.next()
			aTok := p.next()
			if aTok.kind != oiTokWord {
				return nil, fmt.Errorf("expected column alias after AS, got %q", aTok.text)
			}
			alias = aTok.text
		} else if col, ok := expr.(oiColExpr); ok {
			if col.field != "" {
				alias = col.field
			} else {
				alias = col.col
			}
		} else {
			return nil, fmt.Errorf("select item %d requires AS alias", len(view.colOrder)+1)
		}
		view.columns[alias] = expr
		view.colOrder = append(view.colOrder, alias)
		if p.cur().kind == oiTokPunct && p.cur().text == "," {
			p.next()
			continue
		}
		break
	}
	if err := p.expectWord("FROM"); err != nil {
		return nil, err
	}
	fromTok := p.next()
	if fromTok.kind != oiTokBacktick {
		return nil, fmt.Errorf("expected backtick FROM table, got %q", fromTok.text)
	}
	view.fromTable = fromTok.text
	if err := p.expectWord("WHERE"); err != nil {
		return nil, err
	}
	whereExpr, err := p.parseOr()
	if err != nil {
		return nil, fmt.Errorf("WHERE: %w", err)
	}
	view.whereExpr = whereExpr
	if p.cur().kind != oiTokEOF {
		return nil, fmt.Errorf("unexpected trailing token %q at byte %d", p.cur().text, p.cur().pos)
	}
	return view, nil
}

func (v *oiParsedView) evalRow(in oiSpanInput) (map[string]oiVal, bool, error) {
	if in.Attributes == nil {
		in.Attributes = map[string]any{}
	}
	matched, err := v.whereExpr.eval(in)
	if err != nil {
		return nil, false, fmt.Errorf("WHERE eval: %w", err)
	}
	if matched.kind != oiKindBool || !matched.b {
		return nil, false, nil
	}
	row := make(map[string]oiVal, len(v.colOrder))
	for _, col := range v.colOrder {
		val, err := v.columns[col].eval(in)
		if err != nil {
			return nil, false, fmt.Errorf("column %s eval: %w", col, err)
		}
		row[col] = val
	}
	return row, true, nil
}

// validateOpenInferenceSQL runs the complete behavioral fixture suite directly
// against the parsed SQL string of OpenInferenceGenAISpansViewQuery, returning
// all assertion failures. Running this helper against mutated SQL proves that
// semantic SQL regressions cannot silently survive.
func validateOpenInferenceSQL(sql string) []string {
	view, err := parseOpenInferenceSQL(sql)
	if err != nil {
		return []string{fmt.Sprintf("parse SQL: %v", err)}
	}
	var errs []string
	expectStr := func(ctx string, row map[string]oiVal, col, want string) {
		got, ok := row[col]
		if !ok {
			errs = append(errs, fmt.Sprintf("%s: missing column %s", ctx, col))
			return
		}
		if got.kind != oiKindString || got.str != want {
			errs = append(errs, fmt.Sprintf("%s: %s = %+v, want string %q", ctx, col, got, want))
		}
	}
	expectNull := func(ctx string, row map[string]oiVal, col string) {
		got, ok := row[col]
		if !ok {
			errs = append(errs, fmt.Sprintf("%s: missing column %s", ctx, col))
			return
		}
		if !got.isNull() {
			errs = append(errs, fmt.Sprintf("%s: %s = %+v, want SQL NULL", ctx, col, got))
		}
	}
	expectInt := func(ctx string, row map[string]oiVal, col string, want int64) {
		got, ok := row[col]
		if !ok {
			errs = append(errs, fmt.Sprintf("%s: missing column %s", ctx, col))
			return
		}
		if got.kind != oiKindInt64 || got.i64 != want {
			errs = append(errs, fmt.Sprintf("%s: %s = %+v, want int64(%d)", ctx, col, got, want))
		}
	}

	// 1. OTel gen_ai.* precedence over OpenInference fallbacks (kills M1 & M3).
	row, ok, err := view.evalRow(oiSpanInput{
		ServiceName: "svc",
		Attributes: map[string]any{
			"gen_ai.operation.name":      "chat",
			"openinference.span.kind":    "TOOL",
			"gen_ai.provider.name":       "gcp.vertex_ai",
			"gen_ai.request.model":       "gemini-2.5-pro",
			"gen_ai.response.model":      "gemini-2.5-pro-001",
			"llm.model_name":             "fallback-model",
			"gen_ai.usage.input_tokens":  int64(120),
			"gen_ai.usage.output_tokens": int64(30),
			"llm.token_count.prompt":     int64(999),
			"llm.token_count.completion": int64(888),
			"llm.token_count.total":      int64(1887),
			"gen_ai.tool.name":           "otel_tool",
			"tool.name":                  "oi_tool",
			"gen_ai.conversation.id":     "conv-otel",
			"session.id":                 "sess-oi",
			"user.id":                    "user-1",
			"gen_ai.user.id":             "user-2",
			"gen_ai.input.messages":      `[{"role":"user","content":"hi"}]`,
			"input.value":                "oi input",
			"gen_ai.output.messages":     `[{"role":"assistant","content":"hello"}]`,
			"output.value":               "oi output",
			"llm.invocation_parameters":  map[string]any{"temperature": 0.2},
		},
	})
	if err != nil || !ok {
		errs = append(errs, fmt.Sprintf("otel_precedence: matched=%v err=%v", ok, err))
	} else {
		expectStr("otel_precedence", row, "gen_ai_operation_name", "chat")
		expectStr("otel_precedence", row, "gen_ai_request_model", "gemini-2.5-pro")
		expectStr("otel_precedence", row, "gen_ai_response_model", "gemini-2.5-pro-001")
		expectInt("otel_precedence", row, "gen_ai_usage_input_tokens", 120)
		expectInt("otel_precedence", row, "gen_ai_usage_output_tokens", 30)
		expectInt("otel_precedence", row, "gen_ai_usage_total_tokens", 150) // kills M1
		expectStr("otel_precedence", row, "gen_ai_tool_name", "otel_tool")
		expectStr("otel_precedence", row, "gen_ai_conversation_id", "conv-otel")
		expectStr("otel_precedence", row, "adk_session_id", "conv-otel")
		expectStr("otel_precedence", row, "adk_user_id", "user-1") // kills M3
		expectStr("otel_precedence", row, "input_value", `[{"role":"user","content":"hi"}]`)
		expectStr("otel_precedence", row, "output_value", `[{"role":"assistant","content":"hello"}]`)
		expectStr("otel_precedence", row, "llm_invocation_parameters", `{"temperature":0.2}`)
	}

	// 1b. adk_session_id mirrors v_gen_ai_spans (gcp.vertex.agent.session_id before gen_ai.conversation.id),
	// while gen_ai_conversation_id prefers gen_ai.conversation.id first (kills M21).
	sessRow, sessOK, sessErr := view.evalRow(oiSpanInput{
		ServiceName: "svc",
		Attributes: map[string]any{
			"gen_ai.operation.name":       "invoke_agent",
			"gcp.vertex.agent.session_id": "vertex-sess-1",
			"gen_ai.conversation.id":      "conv-otel-2",
			"session.id":                  "oi-sess-3",
		},
	})
	if sessErr != nil || !sessOK {
		errs = append(errs, fmt.Sprintf("adk_session_id_precedence: matched=%v err=%v", sessOK, sessErr))
	} else {
		expectStr("adk_session_id_precedence", sessRow, "gen_ai_conversation_id", "conv-otel-2")
		expectStr("adk_session_id_precedence", sessRow, "adk_session_id", "vertex-sess-1")
	}

	// 2. Pure OpenInference fallback + all span-kind CASE mappings (kills M7).
	kindCases := []struct {
		raw  string
		want string
	}{
		{"LLM", "chat"},
		{"  llm  ", "chat"},
		{"TOOL", "execute_tool"},
		{"AGENT", "invoke_agent"},
		{"EMBEDDING", "embeddings"},
		{"CHAIN", "chain"},
	}
	for _, kc := range kindCases {
		kRow, kOK, kErr := view.evalRow(oiSpanInput{
			ServiceName: "oi-svc",
			Attributes: map[string]any{
				"openinference.span.kind": kc.raw,
			},
		})
		if kErr != nil || !kOK {
			errs = append(errs, fmt.Sprintf("span_kind(%q): matched=%v err=%v", kc.raw, kOK, kErr))
			continue
		}
		expectStr("span_kind("+kc.raw+")", kRow, "gen_ai_operation_name", kc.want)
	}
	// Whitespace-only openinference.span.kind collapses to NULL via NULLIF(LOWER(TRIM(...)), '').
	wsRow, wsOK, wsErr := view.evalRow(oiSpanInput{
		ServiceName: "oi-svc",
		Attributes: map[string]any{
			"openinference.span.kind": "   ",
		},
	})
	if wsErr != nil || !wsOK {
		errs = append(errs, fmt.Sprintf("span_kind_whitespace: matched=%v err=%v", wsOK, wsErr))
	} else {
		expectNull("span_kind_whitespace", wsRow, "gen_ai_operation_name")
	}

	oiRow, oiOK, oiErr := view.evalRow(oiSpanInput{
		ServiceName: "oi-svc",
		Attributes: map[string]any{
			"openinference.span.kind":    "LLM",
			"llm.model_name":             "gpt-4o-mini",
			"llm.token_count.prompt":     "250",
			"llm.token_count.completion": "75",
			"llm.token_count.total":      int64(330),
			"llm.invocation_parameters":  `{"temperature":0.1,"max_tokens":512}`,
			"tool.name":                  "search_docs",
			"session.id":                 "oi-session-42",
			"user.id":                    "oi-user-7",
			"input.value":                "summarize quarterly report",
			"output.value":               map[string]any{"summary": "growth +12%"},
		},
	})
	if oiErr != nil || !oiOK {
		errs = append(errs, fmt.Sprintf("pure_openinference: matched=%v err=%v", oiOK, oiErr))
	} else {
		expectStr("pure_openinference", oiRow, "gen_ai_operation_name", "chat")
		expectStr("pure_openinference", oiRow, "openinference_span_kind", "LLM")
		expectStr("pure_openinference", oiRow, "gen_ai_request_model", "gpt-4o-mini")
		expectStr("pure_openinference", oiRow, "gen_ai_response_model", "gpt-4o-mini")
		expectInt("pure_openinference", oiRow, "gen_ai_usage_input_tokens", 250)
		expectInt("pure_openinference", oiRow, "gen_ai_usage_output_tokens", 75)
		expectInt("pure_openinference", oiRow, "gen_ai_usage_total_tokens", 330)
		expectStr("pure_openinference", oiRow, "gen_ai_tool_name", "search_docs")
		expectStr("pure_openinference", oiRow, "gen_ai_conversation_id", "oi-session-42")
		expectStr("pure_openinference", oiRow, "adk_session_id", "oi-session-42")
		expectStr("pure_openinference", oiRow, "adk_user_id", "oi-user-7")
		expectStr("pure_openinference", oiRow, "input_value", "summarize quarterly report")
		expectStr("pure_openinference", oiRow, "output_value", `{"summary":"growth +12%"}`)
		expectStr("pure_openinference", oiRow, "llm_invocation_parameters", `{"temperature":0.1,"max_tokens":512}`)
	}

	// 3. JSON 'null' vs NULLIF(TO_JSON_STRING(...), 'null') guard (kills M2).
	// A non-GenAI span whose only attribute is JSON null for input.value / output.value / llm.invocation_parameters
	// MUST NOT match WHERE (without NULLIF, TO_JSON_STRING(JSON 'null') returns 'null' IS NOT NULL).
	for _, nullKey := range []string{"llm.invocation_parameters", "input.value", "output.value"} {
		_, nullOK, nullErr := view.evalRow(oiSpanInput{
			ServiceName: "svc",
			Attributes:  map[string]any{nullKey: nil},
		})
		if nullErr != nil || nullOK {
			errs = append(errs, fmt.Sprintf("json_null_where(%s): matched=%v err=%v, want false", nullKey, nullOK, nullErr))
		}
	}
	// Inside SELECT: JSON 'null' on gen_ai.input.messages / gen_ai.output.messages must fall through to OpenInference,
	// and JSON 'null' on llm.invocation_parameters must evaluate to SQL NULL (not literal "null").
	nullRow, nullOK, nullErr := view.evalRow(oiSpanInput{
		ServiceName: "svc",
		Attributes: map[string]any{
			"openinference.span.kind":   "LLM",
			"gen_ai.input.messages":     nil,
			"input.value":               "oi-input-after-null",
			"gen_ai.output.messages":    nil,
			"output.value":              "oi-output-after-null",
			"llm.invocation_parameters": nil,
		},
	})
	if nullErr != nil || !nullOK {
		errs = append(errs, fmt.Sprintf("json_null_select: matched=%v err=%v", nullOK, nullErr))
	} else {
		expectStr("json_null_select", nullRow, "input_value", "oi-input-after-null")
		expectStr("json_null_select", nullRow, "output_value", "oi-output-after-null")
		expectNull("json_null_select", nullRow, "llm_invocation_parameters")
	}
	// Inside SELECT: JSON 'null' on OpenInference input.value / output.value (with no OTel message)
	// must also evaluate to SQL NULL rather than literal "null".
	oiNullRow, oiNullOK, oiNullErr := view.evalRow(oiSpanInput{
		ServiceName: "svc",
		Attributes: map[string]any{
			"openinference.span.kind": "LLM",
			"input.value":             nil,
			"output.value":            nil,
		},
	})
	if oiNullErr != nil || !oiNullOK {
		errs = append(errs, fmt.Sprintf("json_null_select_openinference: matched=%v err=%v", oiNullOK, oiNullErr))
	} else {
		expectNull("json_null_select_openinference", oiNullRow, "input_value")
		expectNull("json_null_select_openinference", oiNullRow, "output_value")
	}

	// 4. BigQuery GoogleSQL semantics: empty JSON string "" is non-NULL, and LAX_INT64 rounding/bool/string rules.
	emptyRow, emptyOK, emptyErr := view.evalRow(oiSpanInput{
		ServiceName: "svc",
		Attributes: map[string]any{
			"gen_ai.operation.name":      "", // non-NULL empty string in BigQuery JSON_VALUE
			"gen_ai.request.model":       "",
			"llm.model_name":             "fallback-model",
			"gen_ai.usage.input_tokens":  12.7,   // LAX_INT64 rounds half away from zero -> 13
			"gen_ai.usage.output_tokens": true,   // LAX_INT64(JSON 'true') -> 1
			"llm.token_count.prompt":     "12.0", // decimal string -> LAX_INT64 parses via BIGNUMERIC -> 12 (not used since OTel input_tokens is non-NULL)
		},
	})
	if emptyErr != nil || !emptyOK {
		errs = append(errs, fmt.Sprintf("googlesql_empty_and_lax_int64: matched=%v err=%v", emptyOK, emptyErr))
	} else {
		expectStr("googlesql_empty_and_lax_int64", emptyRow, "gen_ai_operation_name", "")
		expectStr("googlesql_empty_and_lax_int64", emptyRow, "gen_ai_request_model", "")
		expectInt("googlesql_empty_and_lax_int64", emptyRow, "gen_ai_usage_input_tokens", 13)
		expectInt("googlesql_empty_and_lax_int64", emptyRow, "gen_ai_usage_output_tokens", 1)
		expectInt("googlesql_empty_and_lax_int64", emptyRow, "gen_ai_usage_total_tokens", 14)
	}
	// Decimal string "12.0" on gen_ai.usage.input_tokens parses to 12 via BIGNUMERIC under
	// BigQuery LAX_INT64 (so COALESCE keeps 12 rather than falling back to 42), while bool false -> 0.
	floatStrRow, floatStrOK, floatStrErr := view.evalRow(oiSpanInput{
		ServiceName: "svc",
		Attributes: map[string]any{
			"openinference.span.kind":    "LLM",
			"gen_ai.usage.input_tokens":  "12.0",
			"llm.token_count.prompt":     int64(42),
			"llm.token_count.completion": false, // LAX_INT64(JSON 'false') -> 0
		},
	})
	if floatStrErr != nil || !floatStrOK {
		errs = append(errs, fmt.Sprintf("lax_int64_float_string_and_bool: matched=%v err=%v", floatStrOK, floatStrErr))
	} else {
		expectInt("lax_int64_float_string_and_bool", floatStrRow, "gen_ai_usage_input_tokens", 12)
		expectInt("lax_int64_float_string_and_bool", floatStrRow, "gen_ai_usage_output_tokens", 0)
		expectInt("lax_int64_float_string_and_bool", floatStrRow, "gen_ai_usage_total_tokens", 12)
	}
	// Signed decimal string "+1.5" rounds half away from zero to 2; genuinely non-numeric string
	// "abc" returns SQL NULL under LAX_INT64 and falls back via COALESCE to 42.
	nonNumRow, nonNumOK, nonNumErr := view.evalRow(oiSpanInput{
		ServiceName: "svc",
		Attributes: map[string]any{
			"openinference.span.kind":    "LLM",
			"gen_ai.usage.input_tokens":  "+1.5",
			"gen_ai.usage.output_tokens": "abc",
			"llm.token_count.completion": int64(42),
		},
	})
	if nonNumErr != nil || !nonNumOK {
		errs = append(errs, fmt.Sprintf("lax_int64_rounding_and_non_numeric: matched=%v err=%v", nonNumOK, nonNumErr))
	} else {
		expectInt("lax_int64_rounding_and_non_numeric", nonNumRow, "gen_ai_usage_input_tokens", 2)
		expectInt("lax_int64_rounding_and_non_numeric", nonNumRow, "gen_ai_usage_output_tokens", 42)
		expectInt("lax_int64_rounding_and_non_numeric", nonNumRow, "gen_ai_usage_total_tokens", 44)
	}
	// Out-of-range scientific notation string "1e100" returns SQL NULL under LAX_INT64,
	// so a span carrying only llm.token_count.total="1e100" does not match WHERE.
	if _, ovOK, ovErr := view.evalRow(oiSpanInput{
		ServiceName: "svc",
		Attributes:  map[string]any{"llm.token_count.total": "1e100"},
	}); ovErr != nil || ovOK {
		errs = append(errs, fmt.Sprintf("lax_int64_overflow_string: matched=%v err=%v, want false", ovOK, ovErr))
	}

	// 5. Every single WHERE disjunct independently admits a span (kills all 15 M8 variants),
	// while a non-GenAI span is excluded.
	whereFixtures := []struct {
		key string
		val any
	}{
		{"gen_ai.operation.name", "chat"},
		{"gen_ai.system", "vertex_ai"},
		{"gen_ai.provider.name", "gcp.vertex_ai"},
		{"gcp.vertex.agent.invocation_id", "inv-1"},
		{"gen_ai.main_agent.name", "planner"},
		{"gen_ai.main_agent.id", "agent-1"},
		{"openinference.span.kind", "CHAIN"},
		{"llm.model_name", "gemini-2.5-flash"},
		{"llm.token_count.prompt", int64(10)},
		{"llm.token_count.completion", int64(5)},
		{"llm.token_count.total", int64(15)},
		{"llm.invocation_parameters", map[string]any{"top_p": 0.9}},
		{"tool.name", "bq_query"},
		{"input.value", "hello"},
		{"output.value", "world"},
	}
	for _, wf := range whereFixtures {
		_, wOK, wErr := view.evalRow(oiSpanInput{
			ServiceName: "svc",
			Attributes:  map[string]any{wf.key: wf.val},
		})
		if wErr != nil || !wOK {
			errs = append(errs, fmt.Sprintf("where_disjunct(%s): matched=%v err=%v, want true", wf.key, wOK, wErr))
		}
	}
	if _, nonOK, nonErr := view.evalRow(oiSpanInput{
		ServiceName: "svc",
		Attributes:  map[string]any{"http.request.method": "GET"},
	}); nonErr != nil || nonOK {
		errs = append(errs, fmt.Sprintf("non_genai_http_span: matched=%v err=%v, want false", nonOK, nonErr))
	}

	// 6. Mixed OTel + OpenInference trace produces unified projections across spans.
	trace := []map[string]any{
		{
			"gen_ai.operation.name":      "invoke_agent",
			"gen_ai.agent.name":          "planner",
			"gen_ai.conversation.id":     "sess-shared",
			"gen_ai.usage.input_tokens":  int64(100),
			"gen_ai.usage.output_tokens": int64(20),
		},
		{
			"openinference.span.kind":    "TOOL",
			"tool.name":                  "bq_query",
			"session.id":                 "sess-shared",
			"user.id":                    "alice",
			"llm.token_count.prompt":     int64(40),
			"llm.token_count.completion": int64(10),
		},
		{
			"http.request.method": "GET",
		},
	}
	var traceRows []map[string]oiVal
	for _, attrs := range trace {
		if r, matched, evalErr := view.evalRow(oiSpanInput{ServiceName: "mixed-svc", Attributes: attrs}); evalErr != nil {
			errs = append(errs, fmt.Sprintf("mixed_trace eval: %v", evalErr))
		} else if matched {
			traceRows = append(traceRows, r)
		}
	}
	if len(traceRows) != 2 {
		errs = append(errs, fmt.Sprintf("mixed_trace: matched %d spans, want 2", len(traceRows)))
	} else {
		expectStr("mixed_trace[0]", traceRows[0], "gen_ai_conversation_id", "sess-shared")
		expectStr("mixed_trace[1]", traceRows[1], "gen_ai_conversation_id", "sess-shared")
		expectStr("mixed_trace[1]", traceRows[1], "gen_ai_operation_name", "execute_tool")
		expectStr("mixed_trace[1]", traceRows[1], "gen_ai_tool_name", "bq_query")
		expectInt("mixed_trace[1]", traceRows[1], "gen_ai_usage_total_tokens", 50)
	}

	return errs
}

func TestOpenInferenceViewQueryAndDDL(t *testing.T) {
	if OpenInferenceGenAISpansViewName != "v_openinference_gen_ai_spans" {
		t.Fatalf("OpenInferenceGenAISpansViewName = %q, want v_openinference_gen_ai_spans", OpenInferenceGenAISpansViewName)
	}

	query, err := OpenInferenceGenAISpansViewQuery("my-proj", "otel_ds", "otel_spans")
	if err != nil {
		t.Fatalf("OpenInferenceGenAISpansViewQuery returned error: %v", err)
	}
	ddl, err := OpenInferenceGenAISpansViewDDL("my-proj", "otel_ds", "otel_spans")
	if err != nil {
		t.Fatalf("OpenInferenceGenAISpansViewDDL returned error: %v", err)
	}

	wantDDLHeader := "CREATE OR REPLACE VIEW `my-proj.otel_ds.v_openinference_gen_ai_spans` AS"
	if !strings.Contains(ddl, wantDDLHeader) {
		t.Errorf("DDL missing header %q:\n%s", wantDDLHeader, ddl)
	}
	if !strings.Contains(ddl, strings.TrimSpace(query)) {
		t.Errorf("DDL does not embed OpenInferenceGenAISpansViewQuery body")
	}

	// Partition-filter pushdown: reads otel_spans_dedup and passes start_time through directly.
	if !strings.Contains(query, "FROM `my-proj.otel_ds.otel_spans_dedup`") {
		t.Errorf("query must read from otel_spans_dedup:\n%s", query)
	}
	if !strings.Contains(query, "\n  start_time,\n") {
		t.Errorf("query must pass start_time through directly for partition-filter pushdown:\n%s", query)
	}
	if strings.Contains(strings.ToUpper(query), "GROUP BY") || strings.Contains(strings.ToUpper(query), "JOIN") {
		t.Errorf("opt-in normalization view must stay single-table and partition-prunable (no JOIN/GROUP BY):\n%s", query)
	}

	// CLS safety: never project or touch policy-tagged status.message / status_message or raw bags.
	for _, forbidden := range []string{
		"status.message",
		"status_message",
		"span_status_message",
		"\n  object_refs,",
		"\n  attributes,",
		"\n  resource,",
		"\n  instrumentation_scope,",
		"\n  events,",
		"\n  links,",
	} {
		if strings.Contains(query, forbidden) {
			t.Errorf("query must not reference or project CLS/raw column %q", forbidden)
		}
	}

	// Every TO_JSON_STRING(...) call must be wrapped in NULLIF(..., 'null') so JSON null never becomes literal "null".
	if gotToJSON, gotNullifToJSON := strings.Count(query, "TO_JSON_STRING("), strings.Count(query, "NULLIF(TO_JSON_STRING("); gotToJSON == 0 || gotToJSON != gotNullifToJSON {
		t.Errorf("every TO_JSON_STRING call must be wrapped in NULLIF(..., 'null'): got %d TO_JSON_STRING vs %d NULLIF(TO_JSON_STRING(", gotToJSON, gotNullifToJSON)
	}

	// Required OpenInference attributes must all appear in the normalization query.
	requiredKeys := []string{
		"llm.model_name",
		"llm.token_count.prompt",
		"llm.token_count.completion",
		"llm.token_count.total",
		"llm.invocation_parameters",
		"tool.name",
		"input.value",
		"output.value",
		"openinference.span.kind",
		"session.id",
		"user.id",
	}
	for _, key := range requiredKeys {
		if !strings.Contains(query, key) {
			t.Errorf("query missing required OpenInference attribute %q", key)
		}
	}
}

func TestOpenInferenceViewIdentifierValidation(t *testing.T) {
	validProjects := []string{"my-project", "example.com:my-proj_1", "p1"}
	for _, proj := range validProjects {
		q, err := OpenInferenceGenAISpansViewQuery(proj, "otel_ds", "otel_spans")
		if err != nil {
			t.Errorf("project %q unexpectedly rejected: %v", proj, err)
			continue
		}
		if !strings.Contains(q, "`"+proj+".otel_ds.otel_spans_dedup`") {
			t.Errorf("query did not quote project %q cleanly", proj)
		}
	}

	badCases := []struct {
		name               string
		project, ds, table string
	}{
		{"empty_project", "", "otel_ds", "otel_spans"},
		{"project_backtick_injection", "proj`; DROP TABLE x; --", "otel_ds", "otel_spans"},
		{"project_leading_dash", "-badproj", "otel_ds", "otel_spans"},
		{"empty_dataset", "my-proj", "", "otel_spans"},
		{"dataset_hyphen", "my-proj", "otel-ds", "otel_spans"},
		{"dataset_backtick", "my-proj", "otel`ds", "otel_spans"},
		{"empty_table", "my-proj", "otel_ds", ""},
		{"table_dot_injection", "my-proj", "otel_ds", "a.b"},
		{"table_space", "my-proj", "otel_ds", "otel spans"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := OpenInferenceGenAISpansViewQuery(tc.project, tc.ds, tc.table); err == nil {
				t.Errorf("OpenInferenceGenAISpansViewQuery(%q, %q, %q) succeeded, want error", tc.project, tc.ds, tc.table)
			}
			if _, err := OpenInferenceGenAISpansViewDDL(tc.project, tc.ds, tc.table); err == nil {
				t.Errorf("OpenInferenceGenAISpansViewDDL(%q, %q, %q) succeeded, want error", tc.project, tc.ds, tc.table)
			}
		})
	}
}

func TestOpenInferenceViewIsStrictlyOptIn(t *testing.T) {
	if slices.Contains(SpanCompanionViewOrder, OpenInferenceGenAISpansViewName) {
		t.Fatalf("SpanCompanionViewOrder must not auto-include opt-in view %q", OpenInferenceGenAISpansViewName)
	}
	views := CompanionViewsMetadataForContract(
		DefaultContract,
		"my-proj",
		"otel_ds",
		"otel_spans",
		"otel_logs",
		true,
	)
	if _, exists := views[OpenInferenceGenAISpansViewName]; exists {
		t.Fatalf("CompanionViewsMetadataForContract must not auto-create opt-in view %q", OpenInferenceGenAISpansViewName)
	}
	logViews := CompanionViewsMetadataForContract(
		DefaultContract,
		"my-proj",
		"otel_ds",
		"otel_spans",
		"otel_logs",
		false,
	)
	if _, exists := logViews[OpenInferenceGenAISpansViewName]; exists {
		t.Fatalf("CompanionViewsMetadataForContract (logs) must not auto-create opt-in view %q", OpenInferenceGenAISpansViewName)
	}
}

func TestOpenInferenceNormalizationFixtures(t *testing.T) {
	query, err := OpenInferenceGenAISpansViewQuery("my-proj", "otel_ds", "otel_spans")
	if err != nil {
		t.Fatalf("OpenInferenceGenAISpansViewQuery: %v", err)
	}
	if errs := validateOpenInferenceSQL(query); len(errs) != 0 {
		t.Fatalf("shipped OpenInferenceGenAISpansViewQuery failed fixture evaluation:\n  %s", strings.Join(errs, "\n  "))
	}
}

func TestOpenInferenceSQLMutantsKilled(t *testing.T) {
	base, err := OpenInferenceGenAISpansViewQuery("my-proj", "otel_ds", "otel_spans")
	if err != nil {
		t.Fatalf("OpenInferenceGenAISpansViewQuery: %v", err)
	}
	mustReplace := func(t *testing.T, src, oldStr, newStr string) string {
		t.Helper()
		if !strings.Contains(src, oldStr) {
			t.Fatalf("mutant setup failed: %q not found in query", oldStr)
		}
		return strings.Replace(src, oldStr, newStr, 1)
	}

	mutants := []struct {
		name      string
		mutate    func(t *testing.T, q string) string
		wantError string
	}{
		{
			name: "M1_total_tokens_openinference_before_otel_sum",
			mutate: func(t *testing.T, q string) string {
				oldBlock := "  COALESCE(\n    IF(\n      LAX_INT64(attributes['gen_ai.usage.input_tokens']) IS NOT NULL"
				newBlock := "  COALESCE(\n    LAX_INT64(attributes['llm.token_count.total']),\n    IF(\n      LAX_INT64(attributes['gen_ai.usage.input_tokens']) IS NOT NULL"
				return mustReplace(t, q, oldBlock, newBlock)
			},
			wantError: "gen_ai_usage_total_tokens",
		},
		{
			name: "M2_drop_nullif_on_to_json_string_select",
			mutate: func(t *testing.T, q string) string {
				return mustReplace(
					t,
					q,
					"NULLIF(TO_JSON_STRING(attributes['input.value']), 'null')",
					"TO_JSON_STRING(attributes['input.value'])",
				)
			},
			wantError: "json_null_select_openinference",
		},
		{
			name: "M2_drop_nullif_on_to_json_string_where",
			mutate: func(t *testing.T, q string) string {
				target := "NULLIF(TO_JSON_STRING(attributes['input.value']), 'null')"
				idx := strings.LastIndex(q, target)
				if idx < 0 {
					t.Fatalf("mutant setup failed: %q not found in WHERE clause", target)
				}
				return q[:idx] + "TO_JSON_STRING(attributes['input.value'])" + q[idx+len(target):]
			},
			wantError: "json_null_where(input.value)",
		},
		{
			name: "M3_swap_adk_user_id_coalesce_order",
			mutate: func(t *testing.T, q string) string {
				return mustReplace(
					t,
					q,
					"  COALESCE(\n    JSON_VALUE(attributes, '$.\"user.id\"'),\n    JSON_VALUE(attributes, '$.\"gen_ai.user.id\"')\n  ) AS adk_user_id,",
					"  COALESCE(\n    JSON_VALUE(attributes, '$.\"gen_ai.user.id\"'),\n    JSON_VALUE(attributes, '$.\"user.id\"')\n  ) AS adk_user_id,",
				)
			},
			wantError: "adk_user_id",
		},
		{
			name: "M7_mutate_llm_span_kind_case_literal",
			mutate: func(t *testing.T, q string) string {
				return mustReplace(t, q, "WHEN 'LLM' THEN 'chat'", "WHEN 'LLM' THEN 'text_completion'")
			},
			wantError: "gen_ai_operation_name",
		},
		{
			name: "M8_drop_where_disjunct_tool_name",
			mutate: func(t *testing.T, q string) string {
				return mustReplace(t, q, "   OR JSON_VALUE(attributes, '$.\"tool.name\"') IS NOT NULL\n", "")
			},
			wantError: "where_disjunct(tool.name)",
		},
		{
			name: "M21_swap_adk_session_id_coalesce_order",
			mutate: func(t *testing.T, q string) string {
				return mustReplace(
					t,
					q,
					"  COALESCE(\n    JSON_VALUE(attributes, '$.\"gcp.vertex.agent.session_id\"'),\n    JSON_VALUE(attributes, '$.\"gen_ai.conversation.id\"'),\n    JSON_VALUE(attributes, '$.\"session.id\"')\n  ) AS adk_session_id,",
					"  COALESCE(\n    JSON_VALUE(attributes, '$.\"gen_ai.conversation.id\"'),\n    JSON_VALUE(attributes, '$.\"gcp.vertex.agent.session_id\"'),\n    JSON_VALUE(attributes, '$.\"session.id\"')\n  ) AS adk_session_id,",
				)
			},
			wantError: "adk_session_id_precedence",
		},
	}

	for _, tc := range mutants {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mutate(t, base)
			errs := validateOpenInferenceSQL(mutated)
			joined := strings.Join(errs, "\n")
			if len(errs) == 0 || !strings.Contains(joined, tc.wantError) {
				t.Fatalf("mutant %s was not killed with %q; got errs:\n%s", tc.name, tc.wantError, joined)
			}
		})
	}
}
