// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"bytes"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/xpdata/entity"
)

const secret = "sk-live-0123456789abcdef"

func mustNew(t *testing.T, cfg Config) *Redactor {
	t.Helper()
	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

const redactTestWaitTimeout = 5 * time.Second

func redactTestWaitGroupWithTimeout(wg *sync.WaitGroup, timeout time.Duration) (bool, <-chan struct{}) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true, done
	case <-timer.C:
		return false, done
	}
}

func redactTestWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	if ok, _ := redactTestWaitGroupWithTimeout(wg, timeout); !ok {
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func defaultRedactor(t *testing.T, patterns ...string) *Redactor {
	t.Helper()
	return mustNew(t, Config{
		BlockedKeys:          DefaultBlockedKeys(),
		BlockedValuePatterns: patterns,
		RedactLogBody:        true,
	})
}

func TestNewRejectsInvalidInputs(t *testing.T) {
	cases := map[string]Config{
		"bad regex":     {BlockedKeys: []string{"a"}, BlockedValuePatterns: []string{"("}},
		"empty pattern": {BlockedKeys: []string{"a"}, BlockedValuePatterns: []string{"  "}},
		"empty key":     {BlockedKeys: []string{"ok", " "}},
		"nothing":       {},
	}
	for name, cfg := range cases {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestCompilePatternsNamesTheOffendingEntry(t *testing.T) {
	_, err := CompilePatterns([]string{"ok", "(unclosed"})
	if err == nil || !strings.Contains(err.Error(), "blocked_value_patterns[1]") {
		t.Fatalf("error = %v, want position of the invalid pattern", err)
	}
}

func TestKeyBlockedExactAndGlobCaseInsensitive(t *testing.T) {
	r := mustNew(t, Config{BlockedKeys: []string{"Authorization", "*Token*", "x-*-key", "*_secret"}})
	yes := []string{"authorization", "AUTHORIZATION", " authorization ", "access_token", "TOKEN", "refresh-token-v2", "x-api-key", "x--key", "client_secret"}
	no := []string{"author", "authorization_header", "x-key", "secret_client", "toke", "", "service.name"}
	for _, k := range yes {
		if !r.KeyBlocked(k) {
			t.Errorf("KeyBlocked(%q) = false, want true", k)
		}
	}
	for _, k := range no {
		if r.KeyBlocked(k) {
			t.Errorf("KeyBlocked(%q) = true, want false", k)
		}
	}
	var nilR *Redactor
	if nilR.KeyBlocked("authorization") {
		t.Error("nil Redactor must block nothing")
	}
}

func TestWildcardMatch(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"*", "", true},
		{"*", "anything", true},
		{"**", "x", true},
		{"a*", "abc", true},
		{"a*", "ba", false},
		{"*c", "abc", true},
		{"*c", "abcd", false},
		{"a*c", "ac", true},
		{"a*c", "abbbc", true},
		{"a*c", "abbbd", false},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "aXcYb", false},
		{"abc", "abc", true},
		{"abc", "abd", false},
		{"", "", true},
		{"", "a", false},
	}
	for _, tc := range cases {
		if got := wildcardMatch(tc.pattern, tc.s); got != tc.want {
			t.Errorf("wildcardMatch(%q, %q) = %v, want %v", tc.pattern, tc.s, got, tc.want)
		}
	}
}

func TestNormalizeKeyCollapsesConsecutiveStars(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"  User.ID  ", "user.id"},
		{"**token", "*token"},
		{"x-***", "x-*"},
		{"**secret***key**", "*secret*key*"},
		{"****", "*"},
	}
	for _, tc := range cases {
		if got := normalizeKey(tc.in); got != tc.want {
			t.Errorf("normalizeKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	m, err := newKeyMatcher("blocked_keys", []string{"**token", "x-***", "**secret**"})
	if err != nil {
		t.Fatalf("newKeyMatcher: %v", err)
	}
	if len(m.suffixes) != 1 || m.suffixes[0] != "token" {
		t.Errorf("suffixes = %v, want [token]", m.suffixes)
	}
	if len(m.prefixes) != 1 || m.prefixes[0] != "x-" {
		t.Errorf("prefixes = %v, want [x-]", m.prefixes)
	}
	if len(m.globs) != 1 || m.globs[0] != "*secret*" {
		t.Errorf("globs = %v, want [*secret*]", m.globs)
	}
}

func TestRedactMapKeysValuesAndNesting(t *testing.T) {
	r := defaultRedactor(t, `sk-live-[0-9a-f]+`, `(?i)bearer\s+\S+`)
	m := pcommon.NewMap()
	m.PutStr("service.name", "checkout")
	m.PutStr("Authorization", "Bearer abc.def")
	m.PutInt("api_key", 42) // non-string value under a blocked key is replaced too
	m.PutStr("note", "token is "+secret+" ok")
	nested := m.PutEmptyMap("http")
	nested.PutStr("cookie", "session=1")
	nested.PutStr("header", "Bearer zzz")
	deep := nested.PutEmptyMap("client_secret")
	deep.PutStr("inner", "should vanish with the parent")
	sl := m.PutEmptySlice("list")
	sl.AppendEmpty().SetStr("plain")
	sl.AppendEmpty().SetStr(secret)
	sl.AppendEmpty().SetInt(7)
	m.PutDouble("price", 1.5)
	m.PutBool("ok", true)
	m.PutEmptyBytes("blob").FromRaw([]byte(secret))

	keys, values := r.RedactMap(m)
	if keys != 4 {
		t.Errorf("keys = %d, want 4 (Authorization, api_key, http.cookie, http.client_secret)", keys)
	}
	if values != 3 {
		t.Errorf("values = %d, want 3 (note, http.header, list[1])", values)
	}

	get := func(path ...string) pcommon.Value {
		t.Helper()
		cur := m
		for i, p := range path {
			v, ok := cur.Get(p)
			if !ok {
				t.Fatalf("missing %v", path[:i+1])
			}
			if i == len(path)-1 {
				return v
			}
			cur = v.Map()
		}
		return pcommon.NewValueEmpty()
	}
	if got := get("service.name").Str(); got != "checkout" {
		t.Errorf("service.name = %q, must be untouched", got)
	}
	if got := get("Authorization").Str(); got != DefaultMaskReplacement {
		t.Errorf("Authorization = %q", got)
	}
	if v := get("api_key"); v.Type() != pcommon.ValueTypeStr || v.Str() != DefaultMaskReplacement {
		t.Errorf("api_key = %v (%s), want masked string", v.AsString(), v.Type())
	}
	if got := get("note").Str(); got != "token is "+DefaultMaskReplacement+" ok" {
		t.Errorf("note = %q", got)
	}
	if got := get("http", "cookie").Str(); got != DefaultMaskReplacement {
		t.Errorf("http.cookie = %q", got)
	}
	if got := get("http", "header").Str(); got != DefaultMaskReplacement {
		t.Errorf("http.header = %q", got)
	}
	if v := get("http", "client_secret"); v.Type() != pcommon.ValueTypeStr || v.Str() != DefaultMaskReplacement {
		t.Errorf("http.client_secret = %v, want the whole nested map replaced", v.AsString())
	}
	list := get("list").Slice()
	if list.At(0).Str() != "plain" || list.At(1).Str() != DefaultMaskReplacement || list.At(2).Int() != 7 {
		t.Errorf("list = %v", list.AsRaw())
	}
	if !bytes.Equal(get("blob").Bytes().AsRaw(), []byte(secret)) {
		t.Error("bytes values must not be scanned or modified")
	}
	if get("price").Double() != 1.5 || !get("ok").Bool() {
		t.Error("scalar non-string values must be untouched")
	}
}

func TestMaskReplacementIsLiteralNotTemplate(t *testing.T) {
	r := mustNew(t, Config{BlockedValuePatterns: []string{`(sk-\w+)`}, MaskReplacement: "$1<hidden>"})
	m := pcommon.NewMap()
	m.PutStr("k", "x sk-abc y")
	r.RedactMap(m)
	v, _ := m.Get("k")
	if v.Str() != "x $1<hidden> y" {
		t.Fatalf("got %q, want the mask inserted literally", v.Str())
	}
}

func TestEmptyMaskFallsBackToDefault(t *testing.T) {
	r := mustNew(t, Config{BlockedKeys: []string{"password"}})
	m := pcommon.NewMap()
	m.PutStr("password", "hunter2")
	r.RedactMap(m)
	v, _ := m.Get("password")
	if v.Str() != DefaultMaskReplacement {
		t.Fatalf("got %q", v.Str())
	}
}

func buildTraces(withSecret bool) ptrace.Traces {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "svc")
	if withSecret {
		rs.Resource().Attributes().PutStr("cloud.account.password", "p")
	}
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("scope")
	ss.Scope().Attributes().PutStr("scope.note", "k")
	for i := 0; i < 3; i++ {
		sp := ss.Spans().AppendEmpty()
		sp.SetName("span")
		sp.SetTraceID(pcommon.TraceID([16]byte{byte(i + 1)}))
		sp.SetSpanID(pcommon.SpanID([8]byte{byte(i + 1)}))
		sp.Attributes().PutStr("gen_ai.prompt", "hello")
		if withSecret {
			sp.Attributes().PutStr("gen_ai.prompt.session_token", "x")
			sp.Events().AppendEmpty().Attributes().PutStr("value", "Bearer "+secret)
			sp.Links().AppendEmpty().Attributes().PutStr("authorization", "x")
		}
	}
	return td
}

func marshalTraces(t *testing.T, td ptrace.Traces) []byte {
	t.Helper()
	b, err := (&ptrace.JSONMarshaler{}).MarshalTraces(td)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTracesCopyOnWriteNeverMutatesInputAndReturnsSameWhenClean(t *testing.T) {
	var gotKeys, gotValues int
	r := mustNew(t, Config{
		BlockedKeys:          DefaultBlockedKeys(),
		BlockedValuePatterns: []string{`(?i)bearer\s+\S+`},
		OnRedact: func(mt string, n int) {
			switch mt {
			case MatchKey:
				gotKeys += n
			case MatchValue:
				gotValues += n
			default:
				t.Errorf("unexpected match type %q", mt)
			}
		},
	})

	// Clean batch: the same pdata object comes back, no clone, no callback.
	clean := buildTraces(false)
	cleanBefore := marshalTraces(t, clean)
	out := r.Traces(clean)
	if out != clean {
		t.Error("clean batch must be returned as-is (no clone)")
	}
	if gotKeys+gotValues != 0 {
		t.Errorf("OnRedact fired on a clean batch: keys=%d values=%d", gotKeys, gotValues)
	}
	if after := marshalTraces(t, clean); !bytes.Equal(cleanBefore, after) {
		t.Fatal("clean input was mutated")
	}

	in := buildTraces(true)
	before := marshalTraces(t, in)
	gotKeys, gotValues = 0, 0
	out = r.Traces(in)
	if out == in {
		t.Fatal("matching batch must be cloned, not returned as-is")
	}
	if after := marshalTraces(t, in); !bytes.Equal(before, after) {
		t.Fatal("input traces were mutated")
	}
	js := string(marshalTraces(t, out))
	for _, leak := range []string{secret, `"p"`, `"x"`} {
		if strings.Contains(js, leak) {
			t.Errorf("redacted output still contains %q:\n%s", leak, js)
		}
	}
	if !strings.Contains(js, "hello") {
		t.Error("non-sensitive attribute was dropped")
	}
	// resource password (1) + per span: session_token key + link authorization key (2*3) = 7 keys
	if gotKeys != 7 {
		t.Errorf("OnRedact keys = %d, want 7", gotKeys)
	}
	// per span: one event value containing a bearer token = 3 values
	if gotValues != 3 {
		t.Errorf("OnRedact values = %d, want 3", gotValues)
	}
}

func TestTracesScanCoversScopeOnly(t *testing.T) {
	r := mustNew(t, Config{BlockedKeys: []string{"scope.note"}})
	in := buildTraces(false)
	out := r.Traces(in)
	if out == in {
		t.Fatal("a scope-level match must trigger the clone")
	}
	v, _ := out.ResourceSpans().At(0).ScopeSpans().At(0).Scope().Attributes().Get("scope.note")
	if v.Str() != DefaultMaskReplacement {
		t.Fatalf("scope attribute = %q", v.Str())
	}
	orig, _ := in.ResourceSpans().At(0).ScopeSpans().At(0).Scope().Attributes().Get("scope.note")
	if orig.Str() != "k" {
		t.Fatal("input scope attribute was mutated")
	}
}

func TestLogsRedactBodyOnlyWhenEnabled(t *testing.T) {
	build := func() plog.Logs {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.Attributes().PutStr("user", "u1")
		body := lr.Body().SetEmptyMap()
		body.PutStr("message", "token "+secret)
		body.PutStr("password", "pw")
		return ld
	}
	marshal := func(ld plog.Logs) string {
		b, err := (&plog.JSONMarshaler{}).MarshalLogs(ld)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	withBody := mustNew(t, Config{BlockedKeys: DefaultBlockedKeys(), BlockedValuePatterns: []string{`sk-live-\w+`}, RedactLogBody: true})
	in := build()
	before := marshal(in)
	out := withBody.Logs(in)
	if out == in {
		t.Fatal("body match must clone")
	}
	if marshal(in) != before {
		t.Fatal("input logs mutated")
	}
	js := marshal(out)
	if strings.Contains(js, secret) || strings.Contains(js, `"pw"`) {
		t.Fatalf("body not redacted: %s", js)
	}

	withoutBody := mustNew(t, Config{BlockedKeys: DefaultBlockedKeys(), BlockedValuePatterns: []string{`sk-live-\w+`}, RedactLogBody: false})
	in2 := build()
	if out2 := withoutBody.Logs(in2); out2 != in2 {
		t.Fatal("with redact_log_body off and clean attributes, the batch must be returned as-is")
	}
}

func buildMetrics() pmetric.Metrics {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "svc")
	sm := rm.ScopeMetrics().AppendEmpty()
	g := sm.Metrics().AppendEmpty()
	g.SetName("gauge")
	g.Metadata().PutStr("x-api-key", "meta")
	dp := g.SetEmptyGauge().DataPoints().AppendEmpty()
	dp.SetIntValue(1)
	dp.Attributes().PutStr("access_token", "t")
	ex := dp.Exemplars().AppendEmpty()
	ex.FilteredAttributes().PutStr("note", "Bearer "+secret)
	h := sm.Metrics().AppendEmpty()
	h.SetName("hist")
	hp := h.SetEmptyHistogram().DataPoints().AppendEmpty()
	hp.Attributes().PutStr("client_secret", "c")
	hp.Exemplars().AppendEmpty().FilteredAttributes().PutStr("password", "p")
	e := sm.Metrics().AppendEmpty()
	e.SetName("exp")
	ep := e.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
	ep.Attributes().PutStr("id_token", "i")
	s := sm.Metrics().AppendEmpty()
	s.SetName("sum")
	s.SetEmptySum().DataPoints().AppendEmpty().Attributes().PutStr("refresh_token", "r")
	su := sm.Metrics().AppendEmpty()
	su.SetName("summary")
	su.SetEmptySummary().DataPoints().AppendEmpty().Attributes().PutStr("private_key", "k")
	return md
}

func TestMetricsRedactMetadataPointsAndExemplarsAcrossAllTypes(t *testing.T) {
	r := mustNew(t, Config{BlockedKeys: DefaultBlockedKeys(), BlockedValuePatterns: []string{`(?i)bearer\s+\S+`}})
	in := buildMetrics()
	marshal := func(md pmetric.Metrics) string {
		b, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(md)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	before := marshal(in)
	out := r.Metrics(in)
	if out == in {
		t.Fatal("expected clone")
	}
	if marshal(in) != before {
		t.Fatal("input metrics mutated")
	}
	js := marshal(out)
	for _, leak := range []string{secret, `"meta"`, `"t"`, `"c"`, `"p"`, `"i"`, `"r"`, `"k"`} {
		if strings.Contains(js, leak) {
			t.Errorf("leak %q in %s", leak, js)
		}
	}
	keys, values := r.RedactMetrics(in) // in-place variant on the original now
	if keys != 7 || values != 1 {
		t.Errorf("RedactMetrics = (%d keys, %d values), want (7, 1)", keys, values)
	}
	if marshal(in) != js {
		t.Error("in-place redaction must produce the same result as the copy-on-write path")
	}
}

func TestNilRedactorIsANoOp(t *testing.T) {
	var r *Redactor
	td := buildTraces(true)
	if r.Traces(td) != td {
		t.Error("nil.Traces must return input")
	}
	ld := plog.NewLogs()
	if r.Logs(ld) != ld {
		t.Error("nil.Logs must return input")
	}
	md := buildMetrics()
	if r.Metrics(md) != md {
		t.Error("nil.Metrics must return input")
	}
	if k, v := r.RedactTraces(td); k != 0 || v != 0 {
		t.Error("nil.RedactTraces must count nothing")
	}
	if k, v := r.RedactLogs(ld); k != 0 || v != 0 {
		t.Error("nil.RedactLogs must count nothing")
	}
	if k, v := r.RedactMap(pcommon.NewMap()); k != 0 || v != 0 {
		t.Error("nil.RedactMap must count nothing")
	}
	if got := r.MaxNestingDepth(); got != 0 {
		t.Errorf("nil.MaxNestingDepth() = %d, want 0", got)
	}
}

func TestOnRedactNeverFiresFromInPlaceVariants(t *testing.T) {
	fired := 0
	r := mustNew(t, Config{BlockedKeys: DefaultBlockedKeys(), OnRedact: func(string, int) { fired++ }})
	r.RedactTraces(buildTraces(true))
	r.RedactLogs(plog.NewLogs())
	r.RedactMetrics(buildMetrics())
	m := pcommon.NewMap()
	m.PutStr("password", "x")
	r.RedactMap(m)
	if fired != 0 {
		t.Fatalf("OnRedact fired %d times from in-place variants; want 0", fired)
	}
	r.Traces(buildTraces(true))
	if fired == 0 {
		t.Fatal("OnRedact must fire from the copy-on-write path")
	}
}

// TestDefaultBlockedKeysSpareGenAISemconv pins the boundary of the default
// list: credential-shaped keys are masked, including camelCase and mid-key
// forms of secret, password, and private_key, while the GenAI usage counters
// and enums that the GenAI views read are not.
func TestDefaultBlockedKeysSpareGenAISemconv(t *testing.T) {
	r := mustNew(t, Config{BlockedKeys: DefaultBlockedKeys()})
	blocked := []string{
		"authorization", "Proxy-Authorization", "http.request.header.authorization",
		"cookie", "set-cookie", "http.response.header.set-cookie",
		"x-api-key", "http.request.header.x-api-key", "api_key", "apikey", "openai_api_key", "OPENAI_APIKEY", "llm.api_key",
		"secret", "client_secret", "webhook-secret", "app.secret", "secret_key", "aws_secret_access_key", "secret_question",
		"db.secret.value", "oauthClientSecret", "secrets_manager.version",
		"access_token", "refresh_token", "id_token", "token", "session_token", "x-auth-token", "auth.token", "csrf_token",
		"accessToken", "authToken", "k8s.serviceaccount.token",
		"password", "passwd", "db.password", "smtp_password", "password_hash", "ldap_passwd", "db.passwd", "userPassword", "passwordless",
		"private_key", "ssh.private_key", "tls_private_key", "private_key_pem", "my_private_key_id", "credentials",
	}
	spared := []string{
		"gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens", "gen_ai.usage.cache_read.input_tokens",
		"gen_ai.usage.cache_creation_input_tokens", "gen_ai.usage.reasoning_tokens", "gen_ai.usage.prompt_tokens",
		"gen_ai.token.type", "llm.token_count.prompt", "llm.token_count.completion", "llm.usage.total_tokens",
		"gen_ai.request.max_tokens", "tokenizer", "token_endpoint", "tokens_per_second",
		"service.name", "gen_ai.system", "gen_ai.request.model", "gen_ai.conversation.id", "session.id", "user.id",
		"author", "authorization_scope", "cookies_enabled",
	}
	for _, k := range blocked {
		if !r.KeyBlocked(k) {
			t.Errorf("default list must block %q", k)
		}
	}
	for _, k := range spared {
		if r.KeyBlocked(k) {
			t.Errorf("default list must not block %q", k)
		}
	}
}

// TestBroadTokenGlobIsOptIn documents the one place the default list is
// narrower than a plain "*token*": a key with the word in the middle or a
// plural is left alone by default, and an operator who wants the broader form
// adds it to blocked_keys, accepting that the GenAI usage counters go with it.
func TestBroadTokenGlobIsOptIn(t *testing.T) {
	def := mustNew(t, Config{BlockedKeys: DefaultBlockedKeys()})
	broad := mustNew(t, Config{BlockedKeys: append(DefaultBlockedKeys(), "*token*")})
	for _, k := range []string{"auth.tokens", "token_value", "gen_ai.usage.input_tokens"} {
		if def.KeyBlocked(k) {
			t.Errorf("default list must not block %q", k)
		}
		if !broad.KeyBlocked(k) {
			t.Errorf("adding *token* to blocked_keys must block %q", k)
		}
	}
}

func buildNestedValue(dst pcommon.Value, depth int, shape string, leaf string) {
	cur := dst
	for level := 1; level < depth; level++ {
		useSlice := shape == "slice" || (shape == "mixed" && level%2 == 0)
		if useSlice {
			cur = cur.SetEmptySlice().AppendEmpty()
		} else {
			cur = cur.SetEmptyMap().PutEmpty("k")
		}
	}
	cur.SetStr(leaf)
}

func maxNestedDepth(v pcommon.Value) int {
	switch v.Type() {
	case pcommon.ValueTypeMap:
		best := 1
		for _, child := range v.Map().All() {
			if d := 1 + maxNestedDepth(child); d > best {
				best = d
			}
		}
		return best
	case pcommon.ValueTypeSlice:
		best := 1
		for _, child := range v.Slice().All() {
			if d := 1 + maxNestedDepth(child); d > best {
				best = d
			}
		}
		return best
	default:
		return 1
	}
}

func TestRedactorMaxNestingDepthFailClosed(t *testing.T) {
	const deepSecret = "sk-live-deep-secret-token-999999"

	t.Run("default and explicit MaxNestingDepth", func(t *testing.T) {
		def := mustNew(t, Config{BlockedKeys: []string{"password"}})
		if got := def.MaxNestingDepth(); got != DefaultMaxNestingDepth {
			t.Fatalf("default MaxNestingDepth() = %d, want %d", got, DefaultMaxNestingDepth)
		}
		neg := mustNew(t, Config{BlockedKeys: []string{"password"}, MaxNestingDepth: -5})
		if got := neg.MaxNestingDepth(); got != DefaultMaxNestingDepth {
			t.Fatalf("negative MaxNestingDepth() = %d, want %d", got, DefaultMaxNestingDepth)
		}
		custom := mustNew(t, Config{BlockedKeys: []string{"password"}, MaxNestingDepth: 4})
		if got := custom.MaxNestingDepth(); got != 4 {
			t.Fatalf("custom MaxNestingDepth() = %d, want 4", got)
		}
	})

	t.Run("zero-value Redactor stays no-op", func(t *testing.T) {
		var zero Redactor
		if got := zero.MaxNestingDepth(); got != 0 {
			t.Fatalf("zero.MaxNestingDepth() = %d, want 0", got)
		}
		m := pcommon.NewMap()
		buildNestedValue(m.PutEmpty("deep"), 20, "map", deepSecret)
		if k, v := zero.RedactMap(m); k != 0 || v != 0 {
			t.Fatalf("zero-value Redactor modified map: keys=%d values=%d", k, v)
		}
	})

	t.Run("exact boundary depth is scanned cleanly without false positive", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`sk-live-[a-z0-9-]+`},
			RedactLogBody:        true,
			MaxNestingDepth:      4,
		})
		for _, shape := range []string{"map", "slice", "mixed"} {
			t.Run(shape+"/clean", func(t *testing.T) {
				td := ptrace.NewTraces()
				sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
				buildNestedValue(sp.Attributes().PutEmpty("ok"), 4, shape, "benign")
				if out := r.Traces(td); out != td {
					t.Fatalf("clean depth==MaxNestingDepth (%s) should return input uncloned", shape)
				}
			})
			t.Run(shape+"/secret_at_exact_boundary", func(t *testing.T) {
				m := pcommon.NewMap()
				buildNestedValue(m.PutEmpty("edge"), 4, shape, "tok="+deepSecret)
				_, values := r.RedactMap(m)
				if values != 1 {
					t.Fatalf("values = %d, want 1", values)
				}
				v, _ := m.Get("edge")
				if got := maxNestedDepth(v); got != 4 {
					t.Fatalf("depth = %d, want 4", got)
				}
			})
		}
	})

	t.Run("adversarial depth 2000 fails closed across shapes and signals", func(t *testing.T) {
		const (
			capDepth  = 16
			deepDepth = 2000
		)
		r := mustNew(t, Config{
			BlockedKeys:          DefaultBlockedKeys(),
			BlockedValuePatterns: []string{`sk-live-[a-z0-9-]+`},
			RedactLogBody:        true,
			MaxNestingDepth:      capDepth,
		})

		for _, shape := range []string{"map", "slice", "mixed"} {
			t.Run("traces/"+shape, func(t *testing.T) {
				td := ptrace.NewTraces()
				sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
				sp.Attributes().PutStr("sibling_secret", deepSecret)
				buildNestedValue(sp.Attributes().PutEmpty("payload"), deepDepth, shape, deepSecret)

				out := r.Traces(td)
				if out == td {
					t.Fatal("over-depth traces must be cloned and redacted")
				}
				js := string(marshalTraces(t, out))
				if strings.Contains(js, deepSecret) {
					t.Fatalf("redacted traces leaked deep secret (shape=%s)", shape)
				}
				v, ok := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("payload")
				if !ok {
					t.Fatal("missing payload attribute")
				}
				if got := maxNestedDepth(v); got != capDepth+1 {
					t.Fatalf("redacted depth = %d, want %d (must stay > MaxNestingDepth for Limits)", got, capDepth+1)
				}
				sib, _ := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("sibling_secret")
				if sib.Str() != DefaultMaskReplacement {
					t.Fatalf("sibling_secret = %q, want %q", sib.Str(), DefaultMaskReplacement)
				}
				// Input must remain untouched.
				orig, _ := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("payload")
				if got := maxNestedDepth(orig); got != deepDepth {
					t.Fatalf("input depth mutated to %d, want %d", got, deepDepth)
				}
			})

			t.Run("logs_body/"+shape, func(t *testing.T) {
				ld := plog.NewLogs()
				lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
				buildNestedValue(lr.Body(), deepDepth, shape, deepSecret)

				out := r.Logs(ld)
				if out == ld {
					t.Fatal("over-depth log body must be cloned and redacted")
				}
				b, err := (&plog.JSONMarshaler{}).MarshalLogs(out)
				if err != nil {
					t.Fatalf("MarshalLogs: %v", err)
				}
				if strings.Contains(string(b), deepSecret) {
					t.Fatalf("redacted logs leaked deep secret (shape=%s)", shape)
				}
				outBody := out.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body()
				if got := maxNestedDepth(outBody); got != capDepth+1 {
					t.Fatalf("redacted body depth = %d, want %d", got, capDepth+1)
				}
			})

			t.Run("metrics/"+shape, func(t *testing.T) {
				md := pmetric.NewMetrics()
				m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
				m.SetName("deep_metric")
				dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
				buildNestedValue(dp.Attributes().PutEmpty("payload"), deepDepth, shape, deepSecret)

				out := r.Metrics(md)
				if out == md {
					t.Fatal("over-depth metrics must be cloned and redacted")
				}
				b, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(out)
				if err != nil {
					t.Fatalf("MarshalMetrics: %v", err)
				}
				if strings.Contains(string(b), deepSecret) {
					t.Fatalf("redacted metrics leaked deep secret (shape=%s)", shape)
				}
				outAttr, _ := out.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints().At(0).Attributes().Get("payload")
				if got := maxNestedDepth(outAttr); got != capDepth+1 {
					t.Fatalf("redacted metric attr depth = %d, want %d", got, capDepth+1)
				}
			})
		}
	})

	t.Run("depth_only_config_is_not_noop", func(t *testing.T) {
		r := mustNew(t, Config{MaxNestingDepth: 4})
		if r.isNoOp() {
			t.Fatal("Redactor with explicit MaxNestingDepth must not be a no-op")
		}
		if got := r.MaxNestingDepth(); got != 4 {
			t.Fatalf("depth-only MaxNestingDepth() = %d, want 4", got)
		}
		const plainLeaf = "unpatterned-depth-only-leaf"

		// Clean depth == 4 must stay uncloned.
		clean := ptrace.NewTraces()
		buildNestedValue(clean.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutEmpty("ok"), 4, "map", plainLeaf)
		if out := r.Traces(clean); out != clean {
			t.Fatal("clean depth==4 traces should return input uncloned")
		}

		// Depth 20 must be scrubbed fail-closed to depth 5 without keys or patterns.
		deep := ptrace.NewTraces()
		buildNestedValue(deep.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutEmpty("deep"), 20, "mixed", plainLeaf)
		out := r.Traces(deep)
		if out == deep {
			t.Fatal("over-depth traces must be cloned and redacted by depth-only redactor")
		}
		js := string(marshalTraces(t, out))
		if strings.Contains(js, plainLeaf) {
			t.Fatalf("depth-only redactor leaked deep leaf: %s", js)
		}
		if !strings.Contains(js, DefaultMaskReplacement) {
			t.Fatalf("depth-only redactor missing mask replacement: %s", js)
		}
		v, _ := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("deep")
		if got := maxNestedDepth(v); got != 5 {
			t.Fatalf("redacted depth = %d, want 5", got)
		}
	})

	t.Run("log_body_depth_capped_even_when_redact_log_body_is_false", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`sk-live-[a-z0-9-]+`},
			RedactLogBody:        false,
			MaxNestingDepth:      4,
		})

		// Normal depth log body with secret must stay untouched when RedactLogBody is false.
		clean := plog.NewLogs()
		cleanBody := clean.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetEmptyMap()
		cleanBody.PutStr("password", "keep-when-disabled")
		cleanBody.PutStr("note", deepSecret)
		if out := r.Logs(clean); out != clean {
			t.Fatal("normal-depth log body must not trigger cloning when RedactLogBody is false")
		}

		// Over-depth log body must still be depth-capped to Max+1 without leaking deep leaf,
		// while preserving shallow body fields because RedactLogBody is false.
		const plainLeaf = "unpatterned-deep-body-leaf"
		deep := plog.NewLogs()
		lr := deep.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		bodyMap := lr.Body().SetEmptyMap()
		bodyMap.PutStr("password", "shallow-kept")
		buildNestedValue(bodyMap.PutEmpty("deep"), 200, "mixed", plainLeaf)

		out := r.Logs(deep)
		if out == deep {
			t.Fatal("over-depth log body must be cloned and depth-capped even when RedactLogBody is false")
		}
		b, err := (&plog.JSONMarshaler{}).MarshalLogs(out)
		if err != nil {
			t.Fatalf("MarshalLogs: %v", err)
		}
		if strings.Contains(string(b), plainLeaf) {
			t.Fatalf("over-depth log body leaked deep leaf: %s", string(b))
		}
		outBody := out.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body()
		if got := maxNestedDepth(outBody); got != 5 {
			t.Fatalf("redacted body depth = %d, want 5", got)
		}
		if pw, ok := outBody.Map().Get("password"); !ok || pw.Str() != "shallow-kept" {
			t.Fatalf("shallow body password = %q (ok=%v), want %q when RedactLogBody is false", pw.Str(), ok, "shallow-kept")
		}
	})
}

func TestBoundedCopyMatchesCopyToParity(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:          []string{"password"},
		BlockedValuePatterns: []string{`sk-live-[a-z0-9-]+`},
		RedactLogBody:        true,
		MaxNestingDepth:      16,
	})

	t.Run("traces", func(t *testing.T) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.SetSchemaUrl("https://opentelemetry.io/schemas/1.24.0")
		rs.Resource().SetDroppedAttributesCount(2)
		rs.Resource().Attributes().PutStr("service.name", "checkout")
		rs.Resource().Attributes().PutStr("password", "res-secret")
		eref := entity.ResourceEntityRefs(rs.Resource()).AppendEmpty()
		eref.SetSchemaUrl("https://opentelemetry.io/schemas/1.24.0")
		eref.SetType("service")
		eref.IdKeys().FromRaw([]string{"service.name"})
		eref.DescriptionKeys().FromRaw([]string{"service.version"})
		ss := rs.ScopeSpans().AppendEmpty()
		ss.SetSchemaUrl("https://opentelemetry.io/schemas/scope")
		ss.Scope().SetName("my-scope")
		ss.Scope().SetVersion("1.2.3")
		ss.Scope().SetDroppedAttributesCount(1)
		ss.Scope().Attributes().PutStr("scope.note", "tok="+secret)
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4}))
		sp.SetSpanID(pcommon.SpanID([8]byte{5, 6, 7, 8}))
		sp.SetParentSpanID(pcommon.SpanID([8]byte{9, 10}))
		sp.TraceState().FromRaw("vendor=opaque")
		sp.SetFlags(1)
		sp.SetName("GET /checkout/" + secret)
		sp.SetKind(ptrace.SpanKindServer)
		sp.SetStartTimestamp(100)
		sp.SetEndTimestamp(200)
		sp.SetDroppedAttributesCount(3)
		sp.SetDroppedEventsCount(4)
		sp.SetDroppedLinksCount(5)
		sp.Status().SetCode(ptrace.StatusCodeError)
		sp.Status().SetMessage("boom " + secret)
		sp.Attributes().PutInt("i", 7)
		sp.Attributes().PutDouble("d", 1.5)
		sp.Attributes().PutBool("b", true)
		sp.Attributes().PutEmptyBytes("raw").FromRaw([]byte{1, 2, 3})
		sp.Attributes().PutEmpty("empty")
		sp.Attributes().PutStr("password", "span-secret")
		ev := sp.Events().AppendEmpty()
		ev.SetTimestamp(150)
		ev.SetName("exception " + secret)
		ev.SetDroppedAttributesCount(1)
		ev.Attributes().PutStr("msg", secret)
		evClean := sp.Events().AppendEmpty()
		evClean.SetTimestamp(175)
		evClean.SetName("clean-event")
		ln := sp.Links().AppendEmpty()
		ln.SetTraceID(pcommon.TraceID([16]byte{11}))
		ln.SetSpanID(pcommon.SpanID([8]byte{12}))
		ln.TraceState().FromRaw("link=1")
		ln.SetFlags(2)
		ln.SetDroppedAttributesCount(1)
		ln.Attributes().PutStr("password", "link-secret")

		got := r.Traces(td)
		want := ptrace.NewTraces()
		td.CopyTo(want)
		r.RedactTraces(want)

		if !bytes.Equal(marshalTraces(t, got), marshalTraces(t, want)) {
			t.Fatalf("Traces bounded copy mismatch:\ngot:  %s\nwant: %s", marshalTraces(t, got), marshalTraces(t, want))
		}
	})

	t.Run("logs", func(t *testing.T) {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.SetSchemaUrl("https://opentelemetry.io/schemas/1.24.0")
		rl.Resource().SetDroppedAttributesCount(1)
		rl.Resource().Attributes().PutStr("service.name", "auth")
		sl := rl.ScopeLogs().AppendEmpty()
		sl.SetSchemaUrl("https://opentelemetry.io/schemas/scope")
		sl.Scope().SetName("log-scope")
		sl.Scope().SetVersion("0.9")
		sl.Scope().SetDroppedAttributesCount(2)
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(1000)
		lr.SetObservedTimestamp(1005)
		lr.SetSeverityNumber(plog.SeverityNumberWarn)
		lr.SetSeverityText("WARN")
		lr.SetFlags(plog.DefaultLogRecordFlags.WithIsSampled(true))
		lr.SetTraceID(pcommon.TraceID([16]byte{3}))
		lr.SetSpanID(pcommon.SpanID([8]byte{4}))
		lr.SetEventName("user.login")
		lr.SetDroppedAttributesCount(2)
		lr.Attributes().PutStr("password", "pw")
		bm := lr.Body().SetEmptyMap()
		bm.PutStr("detail", "bearer "+secret)
		slVal := bm.PutEmptySlice("items")
		slVal.AppendEmpty().SetInt(9)
		slVal.AppendEmpty().SetStr(secret)

		got := r.Logs(ld)
		want := plog.NewLogs()
		ld.CopyTo(want)
		r.RedactLogs(want)

		m := &plog.JSONMarshaler{}
		gotB, err := m.MarshalLogs(got)
		if err != nil {
			t.Fatal(err)
		}
		wantB, err := m.MarshalLogs(want)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotB, wantB) {
			t.Fatalf("Logs bounded copy mismatch:\ngot:  %s\nwant: %s", gotB, wantB)
		}
	})

	t.Run("metrics", func(t *testing.T) {
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.SetSchemaUrl("https://opentelemetry.io/schemas/1.24.0")
		rm.Resource().Attributes().PutStr("service.name", "billing")
		sm := rm.ScopeMetrics().AppendEmpty()
		sm.Scope().SetName("m-scope")
		sm.Scope().SetVersion("2.0")

		g := sm.Metrics().AppendEmpty()
		g.SetName("g")
		g.SetDescription("gauge")
		g.SetUnit("1")
		g.Metadata().PutStr("password", "meta-secret")
		gdp := g.SetEmptyGauge().DataPoints().AppendEmpty()
		gdp.SetStartTimestamp(1)
		gdp.SetTimestamp(2)
		gdp.SetIntValue(42)
		gdp.SetFlags(pmetric.DefaultDataPointFlags.WithNoRecordedValue(false))
		gdp.Attributes().PutStr("k", secret)
		ex := gdp.Exemplars().AppendEmpty()
		ex.SetTimestamp(2)
		ex.SetDoubleValue(3.14)
		ex.SetTraceID(pcommon.TraceID([16]byte{7}))
		ex.SetSpanID(pcommon.SpanID([8]byte{8}))
		ex.FilteredAttributes().PutStr("password", "ex-secret")

		s := sm.Metrics().AppendEmpty()
		s.SetName("s")
		sum := s.SetEmptySum()
		sum.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
		sum.SetIsMonotonic(true)
		sdp := sum.DataPoints().AppendEmpty()
		sdp.SetDoubleValue(9.5)
		sdp.Attributes().PutStr("password", "sum-secret")

		h := sm.Metrics().AppendEmpty()
		h.SetName("h")
		hist := h.SetEmptyHistogram()
		hist.SetAggregationTemporality(pmetric.AggregationTemporalityDelta)
		hdp := hist.DataPoints().AppendEmpty()
		hdp.SetCount(3)
		hdp.SetSum(6.0)
		hdp.SetMin(1.0)
		hdp.SetMax(3.0)
		hdp.BucketCounts().FromRaw([]uint64{1, 2})
		hdp.ExplicitBounds().FromRaw([]float64{2.0})
		hdp.Attributes().PutStr("note", secret)

		eh := sm.Metrics().AppendEmpty()
		eh.SetName("eh")
		ehist := eh.SetEmptyExponentialHistogram()
		ehist.SetAggregationTemporality(pmetric.AggregationTemporalityDelta)
		ehdp := ehist.DataPoints().AppendEmpty()
		ehdp.SetCount(4)
		ehdp.SetSum(8.0)
		ehdp.SetMin(1.0)
		ehdp.SetMax(4.0)
		ehdp.SetScale(1)
		ehdp.SetZeroCount(1)
		ehdp.SetZeroThreshold(0.01)
		ehdp.Positive().SetOffset(0)
		ehdp.Positive().BucketCounts().FromRaw([]uint64{1, 2})
		ehdp.Negative().SetOffset(1)
		ehdp.Negative().BucketCounts().FromRaw([]uint64{1})
		ehdp.Attributes().PutStr("password", "eh-secret")

		smry := sm.Metrics().AppendEmpty()
		smry.SetName("summary")
		smryDP := smry.SetEmptySummary().DataPoints().AppendEmpty()
		smryDP.SetCount(2)
		smryDP.SetSum(5.0)
		qv := smryDP.QuantileValues().AppendEmpty()
		qv.SetQuantile(0.5)
		qv.SetValue(2.5)
		smryDP.Attributes().PutStr("password", "summary-secret")

		got := r.Metrics(md)
		want := pmetric.NewMetrics()
		md.CopyTo(want)
		r.RedactMetrics(want)

		m := &pmetric.JSONMarshaler{}
		gotB, err := m.MarshalMetrics(got)
		if err != nil {
			t.Fatal(err)
		}
		wantB, err := m.MarshalMetrics(want)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotB, wantB) {
			t.Fatalf("Metrics bounded copy mismatch:\ngot:  %s\nwant: %s", gotB, wantB)
		}
	})
}

// TestBoundedCopyDepth5000UnderSmallStack proves Traces, Logs, Metrics,
// CloneLogs, CloneMetrics, and single-record Copy* helpers never recurse into
// pdata's unbounded CopyTo on depth-5000 inputs. Under a 512 KiB stack cap,
// pdata.CopyTo overflows inside CopyKeyValueSlice, whereas depth-bounded
// copy-and-redact finishes cleanly and caps output at MaxNestingDepth+1.
func TestBoundedCopyDepth5000UnderSmallStack(t *testing.T) {
	const (
		capDepth   = 16
		deepDepth  = 5000
		plainLeaf  = "unpatterned-depth-5000-sentinel"
		stackLimit = 512 * 1024
	)
	r := mustNew(t, Config{
		BlockedKeys:     DefaultBlockedKeys(),
		RedactLogBody:   false,
		MaxNestingDepth: capDepth,
	})

	// Build depth-5000 fixtures iteratively before lowering the stack limit.
	td := ptrace.NewTraces()
	sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	buildNestedValue(sp.Attributes().PutEmpty("deep"), deepDepth, "mixed", plainLeaf)

	ld := plog.NewLogs()
	lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	buildNestedValue(lr.Attributes().PutEmpty("deep_attr"), deepDepth, "map", plainLeaf)
	buildNestedValue(lr.Body(), deepDepth, "slice", plainLeaf)

	md := pmetric.NewMetrics()
	dp := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty().SetEmptyGauge().DataPoints().AppendEmpty()
	buildNestedValue(dp.Attributes().PutEmpty("deep"), deepDepth, "mixed", plainLeaf)

	type smallStackResult struct {
		outT     ptrace.Traces
		outL     plog.Logs
		clonedL  plog.Logs
		outM     pmetric.Metrics
		clonedM  pmetric.Metrics
		singleSp ptrace.Span
		singleLR plog.LogRecord
		singleDP pmetric.NumberDataPoint
	}

	prev := debug.SetMaxStack(stackLimit)
	defer debug.SetMaxStack(prev)

	resCh := make(chan smallStackResult, 1)
	go func() {
		singleSpan := ptrace.NewSpan()
		r.CopySpan(singleSpan, sp)

		singleLR := plog.NewLogRecord()
		r.CopyLogRecord(singleLR, lr)

		singleDP := pmetric.NewNumberDataPoint()
		r.CopyNumberDataPoint(singleDP, dp)

		resCh <- smallStackResult{
			outT:     r.Traces(td),
			outL:     r.Logs(ld),
			clonedL:  r.CloneLogs(ld),
			outM:     r.Metrics(md),
			clonedM:  r.CloneMetrics(md),
			singleSp: singleSpan,
			singleLR: singleLR,
			singleDP: singleDP,
		}
	}()
	res := <-resCh
	debug.SetMaxStack(prev)

	vT, _ := res.outT.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("deep")
	if got := maxNestedDepth(vT); got != capDepth+1 {
		t.Errorf("Traces depth = %d, want %d", got, capDepth+1)
	}
	if strings.Contains(string(marshalTraces(t, res.outT)), plainLeaf) {
		t.Error("Traces leaked depth-5000 leaf")
	}

	outLR := res.outL.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	vLA, _ := outLR.Attributes().Get("deep_attr")
	if got := maxNestedDepth(vLA); got != capDepth+1 {
		t.Errorf("Logs attr depth = %d, want %d", got, capDepth+1)
	}
	if got := maxNestedDepth(outLR.Body()); got != capDepth+1 {
		t.Errorf("Logs body depth = %d, want %d", got, capDepth+1)
	}

	if res.clonedL == ld {
		t.Error("CloneLogs should return a depth-capped clone")
	}

	vM, _ := res.outM.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints().At(0).Attributes().Get("deep")
	if got := maxNestedDepth(vM); got != capDepth+1 {
		t.Errorf("Metrics depth = %d, want %d", got, capDepth+1)
	}
	if res.clonedM == md {
		t.Error("CloneMetrics should return a depth-capped clone")
	}

	vSS, _ := res.singleSp.Attributes().Get("deep")
	if got := maxNestedDepth(vSS); got != capDepth+1 {
		t.Errorf("CopySpan depth = %d, want %d", got, capDepth+1)
	}

	if got := maxNestedDepth(res.singleLR.Body()); got != capDepth+1 {
		t.Errorf("CopyLogRecord body depth = %d, want %d", got, capDepth+1)
	}

	vDP, _ := res.singleDP.Attributes().Get("deep")
	if got := maxNestedDepth(vDP); got != capDepth+1 {
		t.Errorf("CopyNumberDataPoint depth = %d, want %d", got, capDepth+1)
	}
}

func TestCopyNumberDataPointResetsStaleValueWhenSrcIsEmpty(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:          []string{"password"},
		BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`},
	})

	for _, tc := range []struct {
		name     string
		seedDst  func(dp pmetric.NumberDataPoint)
		seedSrc  func(dp pmetric.NumberDataPoint)
		wantType pmetric.NumberDataPointValueType
	}{
		{
			name: "empty src clears stale int dst",
			seedDst: func(dp pmetric.NumberDataPoint) {
				dp.SetIntValue(99)
				dp.SetStartTimestamp(11)
				dp.SetTimestamp(22)
				dp.Attributes().PutStr("stale", "old")
				dp.Exemplars().AppendEmpty().SetIntValue(5)
			},
			seedSrc: func(dp pmetric.NumberDataPoint) {
				dp.SetStartTimestamp(100)
				dp.SetTimestamp(200)
				dp.SetFlags(pmetric.DefaultDataPointFlags.WithNoRecordedValue(true))
				dp.Attributes().PutStr("password", "pw")
				dp.Attributes().PutStr("ok", "keep")
				ex := dp.Exemplars().AppendEmpty()
				ex.SetTimestamp(200)
				ex.SetIntValue(7)
				ex.FilteredAttributes().PutStr("password", "ex-pw")
			},
			wantType: pmetric.NumberDataPointValueTypeEmpty,
		},
		{
			name: "empty src clears stale double dst",
			seedDst: func(dp pmetric.NumberDataPoint) {
				dp.SetDoubleValue(3.14)
				dp.Attributes().PutStr("stale", "old")
			},
			seedSrc: func(dp pmetric.NumberDataPoint) {
				dp.SetTimestamp(300)
				dp.SetFlags(pmetric.DefaultDataPointFlags.WithNoRecordedValue(true))
				dp.Attributes().PutStr("note", secret)
			},
			wantType: pmetric.NumberDataPointValueTypeEmpty,
		},
		{
			name: "double src overwrites stale int dst",
			seedDst: func(dp pmetric.NumberDataPoint) {
				dp.SetIntValue(42)
			},
			seedSrc: func(dp pmetric.NumberDataPoint) {
				dp.SetDoubleValue(2.5)
			},
			wantType: pmetric.NumberDataPointValueTypeDouble,
		},
		{
			name: "int src overwrites stale double dst",
			seedDst: func(dp pmetric.NumberDataPoint) {
				dp.SetDoubleValue(2.5)
			},
			seedSrc: func(dp pmetric.NumberDataPoint) {
				dp.SetIntValue(42)
			},
			wantType: pmetric.NumberDataPointValueTypeInt,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srcMD := pmetric.NewMetrics()
			srcDP := srcMD.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty().SetEmptyGauge().DataPoints().AppendEmpty()
			tc.seedSrc(srcDP)

			gotMD := pmetric.NewMetrics()
			gotDP := gotMD.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty().SetEmptyGauge().DataPoints().AppendEmpty()
			tc.seedDst(gotDP)
			r.CopyNumberDataPoint(gotDP, srcDP)

			wantMD := pmetric.NewMetrics()
			wantDP := wantMD.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty().SetEmptyGauge().DataPoints().AppendEmpty()
			tc.seedDst(wantDP)
			srcDP.CopyTo(wantDP)
			r.RedactMetrics(wantMD)

			if gotDP.ValueType() != tc.wantType {
				t.Fatalf("ValueType = %v, want %v", gotDP.ValueType(), tc.wantType)
			}
			if tc.wantType == pmetric.NumberDataPointValueTypeEmpty && (gotDP.IntValue() != 0 || gotDP.DoubleValue() != 0) {
				t.Fatalf("stale numeric value survived on empty point: int=%d double=%v", gotDP.IntValue(), gotDP.DoubleValue())
			}

			m := &pmetric.JSONMarshaler{}
			gotJSON, err := m.MarshalMetrics(gotMD)
			if err != nil {
				t.Fatal(err)
			}
			wantJSON, err := m.MarshalMetrics(wantMD)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotJSON, wantJSON) {
				t.Fatalf("CopyNumberDataPoint mismatch:\ngot:  %s\nwant: %s", gotJSON, wantJSON)
			}
		})
	}
}

func TestCopyHelpersHandleSelfAliasing(t *testing.T) {
	fired := 0
	r := mustNew(t, Config{
		BlockedKeys:          []string{"password"},
		BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`},
		RedactLogBody:        true,
		MaxNestingDepth:      4,
		OnRedact:             func(string, int) { fired++ },
	})

	t.Run("CopyMap", func(t *testing.T) {
		m := pcommon.NewMap()
		m.PutStr("keep", "ok")
		m.PutStr("password", "pw")
		m.PutStr("note", "tok="+secret)
		buildNestedValue(m.PutEmpty("deep"), 10, "map", "deep-leaf")

		r.CopyMap(m, m)

		if v, ok := m.Get("keep"); !ok || v.Str() != "ok" {
			t.Fatalf("keep = %q (ok=%v), want ok", v.Str(), ok)
		}
		if v, ok := m.Get("password"); !ok || v.Str() != DefaultMaskReplacement {
			t.Fatalf("password = %q (ok=%v), want mask", v.Str(), ok)
		}
		if v, ok := m.Get("note"); !ok || v.Str() != "tok="+DefaultMaskReplacement {
			t.Fatalf("note = %q (ok=%v), want redacted", v.Str(), ok)
		}
		if v, ok := m.Get("deep"); !ok || maxNestedDepth(v) != 5 {
			t.Fatalf("deep depth = %d (ok=%v), want 5", maxNestedDepth(v), ok)
		}

		var nilR *Redactor
		nilR.CopyMap(m, m)
		if v, ok := m.Get("keep"); !ok || v.Str() != "ok" {
			t.Fatalf("nil CopyMap self-alias lost keep: %q (ok=%v)", v.Str(), ok)
		}
	})

	t.Run("CopyResource_and_CopyScope", func(t *testing.T) {
		res := pcommon.NewResource()
		res.Attributes().PutStr("service.name", "checkout")
		res.Attributes().PutStr("password", "pw")
		r.CopyResource(res, res)
		if v, ok := res.Attributes().Get("service.name"); !ok || v.Str() != "checkout" {
			t.Fatalf("resource service.name = %q (ok=%v)", v.Str(), ok)
		}
		if v, ok := res.Attributes().Get("password"); !ok || v.Str() != DefaultMaskReplacement {
			t.Fatalf("resource password = %q (ok=%v)", v.Str(), ok)
		}

		sc := pcommon.NewInstrumentationScope()
		sc.SetName("my-scope")
		sc.Attributes().PutStr("keep", "1")
		sc.Attributes().PutStr("password", "pw")
		r.CopyScope(sc, sc)
		if sc.Name() != "my-scope" {
			t.Fatalf("scope name = %q", sc.Name())
		}
		if v, ok := sc.Attributes().Get("keep"); !ok || v.Str() != "1" {
			t.Fatalf("scope keep = %q (ok=%v)", v.Str(), ok)
		}
		if v, ok := sc.Attributes().Get("password"); !ok || v.Str() != DefaultMaskReplacement {
			t.Fatalf("scope password = %q (ok=%v)", v.Str(), ok)
		}
	})

	t.Run("CopySpan", func(t *testing.T) {
		sp := ptrace.NewSpan()
		sp.SetName("op " + secret)
		sp.Status().SetMessage("msg " + secret)
		sp.Attributes().PutStr("keep", "v")
		sp.Attributes().PutStr("password", "pw")
		ev := sp.Events().AppendEmpty()
		ev.SetName("ev " + secret)
		ev.Attributes().PutStr("password", "ev-pw")
		ln := sp.Links().AppendEmpty()
		ln.Attributes().PutStr("password", "ln-pw")

		r.CopySpan(sp, sp)
		if sp.Name() != "op "+DefaultMaskReplacement || sp.Status().Message() != "msg "+DefaultMaskReplacement {
			t.Fatalf("span text = (%q, %q)", sp.Name(), sp.Status().Message())
		}
		if v, ok := sp.Attributes().Get("keep"); !ok || v.Str() != "v" {
			t.Fatalf("span keep = %q (ok=%v)", v.Str(), ok)
		}
		if v, ok := sp.Attributes().Get("password"); !ok || v.Str() != DefaultMaskReplacement {
			t.Fatalf("span password = %q (ok=%v)", v.Str(), ok)
		}
		if sp.Events().Len() != 1 || sp.Events().At(0).Name() != "ev "+DefaultMaskReplacement {
			t.Fatalf("span events corrupted: len=%d", sp.Events().Len())
		}
		if v, _ := sp.Events().At(0).Attributes().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("event password = %q", v.Str())
		}
		if sp.Links().Len() != 1 {
			t.Fatalf("span links len = %d, want 1", sp.Links().Len())
		}
		if v, _ := sp.Links().At(0).Attributes().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("link password = %q", v.Str())
		}
	})

	t.Run("CopyLogRecord", func(t *testing.T) {
		lr := plog.NewLogRecord()
		lr.Attributes().PutStr("keep", "v")
		lr.Attributes().PutStr("password", "pw")
		lr.Body().SetStr("body " + secret)

		r.CopyLogRecord(lr, lr)
		if v, ok := lr.Attributes().Get("keep"); !ok || v.Str() != "v" {
			t.Fatalf("log keep = %q (ok=%v)", v.Str(), ok)
		}
		if v, ok := lr.Attributes().Get("password"); !ok || v.Str() != DefaultMaskReplacement {
			t.Fatalf("log password = %q (ok=%v)", v.Str(), ok)
		}
		if lr.Body().Str() != "body "+DefaultMaskReplacement {
			t.Fatalf("log body = %q", lr.Body().Str())
		}
	})

	t.Run("CopyDataPoints", func(t *testing.T) {
		ndp := pmetric.NewNumberDataPoint()
		ndp.SetIntValue(12)
		ndp.Attributes().PutStr("keep", "v")
		ndp.Attributes().PutStr("password", "pw")
		ndp.Exemplars().AppendEmpty().FilteredAttributes().PutStr("password", "epw")
		r.CopyNumberDataPoint(ndp, ndp)
		if ndp.IntValue() != 12 {
			t.Fatalf("ndp int = %d, want 12", ndp.IntValue())
		}
		if v, ok := ndp.Attributes().Get("keep"); !ok || v.Str() != "v" {
			t.Fatalf("ndp keep = %q (ok=%v)", v.Str(), ok)
		}
		if v, _ := ndp.Attributes().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("ndp password = %q", v.Str())
		}
		if ndp.Exemplars().Len() != 1 {
			t.Fatalf("ndp exemplars len = %d, want 1", ndp.Exemplars().Len())
		}
		if v, _ := ndp.Exemplars().At(0).FilteredAttributes().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("ndp exemplar password = %q", v.Str())
		}

		hdp := pmetric.NewHistogramDataPoint()
		hdp.SetCount(3)
		hdp.Attributes().PutStr("keep", "v")
		hdp.Attributes().PutStr("password", "pw")
		hdp.Exemplars().AppendEmpty().FilteredAttributes().PutStr("password", "epw")
		r.CopyHistogramDataPoint(hdp, hdp)
		if hdp.Count() != 3 || hdp.Exemplars().Len() != 1 {
			t.Fatalf("hdp corrupted: count=%d exemplars=%d", hdp.Count(), hdp.Exemplars().Len())
		}
		if v, ok := hdp.Attributes().Get("keep"); !ok || v.Str() != "v" {
			t.Fatalf("hdp keep = %q (ok=%v)", v.Str(), ok)
		}
		if v, _ := hdp.Attributes().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("hdp password = %q", v.Str())
		}
		if v, _ := hdp.Exemplars().At(0).FilteredAttributes().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("hdp exemplar password = %q", v.Str())
		}

		ehdp := pmetric.NewExponentialHistogramDataPoint()
		ehdp.SetCount(4)
		ehdp.Attributes().PutStr("keep", "v")
		ehdp.Attributes().PutStr("password", "pw")
		ehdp.Exemplars().AppendEmpty().FilteredAttributes().PutStr("password", "epw")
		r.CopyExponentialHistogramDataPoint(ehdp, ehdp)
		if ehdp.Count() != 4 || ehdp.Exemplars().Len() != 1 {
			t.Fatalf("ehdp corrupted: count=%d exemplars=%d", ehdp.Count(), ehdp.Exemplars().Len())
		}
		if v, ok := ehdp.Attributes().Get("keep"); !ok || v.Str() != "v" {
			t.Fatalf("ehdp keep = %q (ok=%v)", v.Str(), ok)
		}
		if v, _ := ehdp.Attributes().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("ehdp password = %q", v.Str())
		}
		if v, _ := ehdp.Exemplars().At(0).FilteredAttributes().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("ehdp exemplar password = %q", v.Str())
		}

		sdp := pmetric.NewSummaryDataPoint()
		sdp.SetCount(5)
		sdp.Attributes().PutStr("keep", "v")
		sdp.Attributes().PutStr("password", "pw")
		r.CopySummaryDataPoint(sdp, sdp)
		if sdp.Count() != 5 {
			t.Fatalf("sdp count = %d, want 5", sdp.Count())
		}
		if v, ok := sdp.Attributes().Get("keep"); !ok || v.Str() != "v" {
			t.Fatalf("sdp keep = %q (ok=%v)", v.Str(), ok)
		}
		if v, _ := sdp.Attributes().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("sdp password = %q", v.Str())
		}
	})

	if fired != 0 {
		t.Fatalf("OnRedact fired %d times on self-aliased Copy* helpers, want 0", fired)
	}
}

func TestDefaultBlockedKeysSemconvHeaderVariants(t *testing.T) {
	r := mustNew(t, Config{BlockedKeys: DefaultBlockedKeys()})
	for _, k := range []string{
		"http.request.header.api-key",
		"proxy_authorization",
		"http.request.header.proxy_authorization",
	} {
		if !r.KeyBlocked(k) {
			t.Errorf("DefaultBlockedKeys must block %q", k)
		}
	}
}

func TestCompilePatternsRejectsEmptyMatchingRegex(t *testing.T) {
	for _, bad := range []string{"sk-[0-9]+|", "(?:secret)?", ".*"} {
		if _, err := CompilePatterns([]string{bad}); err == nil {
			t.Errorf("CompilePatterns(%q) = nil, want error rejecting empty-string match", bad)
		}
	}
}

func TestDefaultBlockedKeysCoversAdditionalCredentialShapes(t *testing.T) {
	r := mustNew(t, Config{BlockedKeys: DefaultBlockedKeys()})
	for _, k := range []string{
		"private-key",
		"tls-private-key-id",
		"private.key",
		"tls.private.key",
		"privatekey",
		"ssh.privatekey.pem",
		"passphrase",
		"ssh_passphrase",
		"credential",
		"gcp.credential",
		"api.key",
		"service.api.key",
		"service.api-key",
		"custom_authorization",
	} {
		if !r.KeyBlocked(k) {
			t.Errorf("DefaultBlockedKeys must block %q", k)
		}
	}
	seen := make(map[string]bool)
	for _, k := range DefaultBlockedKeys() {
		if k == "" {
			t.Fatal("DefaultBlockedKeys contains empty entry")
		}
		if seen[k] {
			t.Errorf("DefaultBlockedKeys contains duplicate entry %q", k)
		}
		seen[k] = true
	}
}

func TestTracesScrubSpanNameStatusMessageAndEventName(t *testing.T) {
	newBatch := func(spanName, statusMsg, ev1Name, ev2Name string) ptrace.Traces {
		td := ptrace.NewTraces()
		sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID([16]byte{1}))
		sp.SetSpanID(pcommon.SpanID([8]byte{1}))
		sp.SetName(spanName)
		sp.Status().SetCode(ptrace.StatusCodeError)
		sp.Status().SetMessage(statusMsg)
		sp.Events().AppendEmpty().SetName(ev1Name)
		sp.Events().AppendEmpty().SetName(ev2Name)
		return td
	}

	t.Run("copy-on-write and in-place scrub all three fields and count matches", func(t *testing.T) {
		var gotKeys, gotValues int
		r := mustNew(t, Config{
			BlockedKeys:          DefaultBlockedKeys(),
			BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`, `(?i)bearer\s+\S+`},
			OnRedact: func(mt string, n int) {
				switch mt {
				case MatchKey:
					gotKeys += n
				case MatchValue:
					gotValues += n
				}
			},
		})

		in := newBatch(
			"GET /callback?key="+secret,
			"upstream rejected Bearer "+secret+" token",
			"retry Bearer "+secret,
			"clean-event",
		)
		before := marshalTraces(t, in)
		out := r.Traces(in)
		if out == in {
			t.Fatal("expected matching span fields to trigger clone")
		}
		if after := marshalTraces(t, in); !bytes.Equal(before, after) {
			t.Fatal("input traces were mutated")
		}
		if gotKeys != 0 {
			t.Errorf("OnRedact keys = %d, want 0", gotKeys)
		}
		if gotValues != 3 {
			t.Errorf("OnRedact values = %d, want 3 (span name, status message, event[0] name)", gotValues)
		}

		sp := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
		if got := sp.Name(); got != "GET /callback?key="+DefaultMaskReplacement {
			t.Errorf("span.Name = %q", got)
		}
		if got := sp.Status().Message(); got != "upstream rejected "+DefaultMaskReplacement+" token" {
			t.Errorf("span.Status.Message = %q", got)
		}
		if got := sp.Events().At(0).Name(); got != "retry "+DefaultMaskReplacement {
			t.Errorf("event[0].Name = %q", got)
		}
		if got := sp.Events().At(1).Name(); got != "clean-event" {
			t.Errorf("event[1].Name = %q, want clean-event", got)
		}

		// Single-span CopySpan must also scrub all three fields without firing OnRedact.
		copiedSpan := ptrace.NewSpan()
		r.CopySpan(copiedSpan, in.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0))
		if gotKeys != 0 || gotValues != 3 {
			t.Errorf("CopySpan fired OnRedact: keys=%d values=%d, want (0, 3)", gotKeys, gotValues)
		}
		if got := copiedSpan.Name(); got != "GET /callback?key="+DefaultMaskReplacement {
			t.Errorf("CopySpan Name = %q", got)
		}
		if got := copiedSpan.Status().Message(); got != "upstream rejected "+DefaultMaskReplacement+" token" {
			t.Errorf("CopySpan Status.Message = %q", got)
		}
		if got := copiedSpan.Events().At(0).Name(); got != "retry "+DefaultMaskReplacement {
			t.Errorf("CopySpan event[0].Name = %q", got)
		}
		if got := copiedSpan.Events().At(1).Name(); got != "clean-event" {
			t.Errorf("CopySpan event[1].Name = %q, want clean-event", got)
		}

		// In-place RedactTraces must match copy-on-write output and counts.
		k, v := r.RedactTraces(in)
		if k != 0 || v != 3 {
			t.Errorf("RedactTraces = (%d, %d), want (0, 3)", k, v)
		}
		if !bytes.Equal(marshalTraces(t, in), marshalTraces(t, out)) {
			t.Error("in-place RedactTraces disagrees with copy-on-write Traces")
		}
	})

	t.Run("each span text field independently triggers clone", func(t *testing.T) {
		r := mustNew(t, Config{BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`}})
		cases := []struct {
			name      string
			in        ptrace.Traces
			checkSpan func(t *testing.T, sp ptrace.Span)
		}{
			{
				name: "span.Name only",
				in:   newBatch("op "+secret, "ok", "ev", "ev2"),
				checkSpan: func(t *testing.T, sp ptrace.Span) {
					if sp.Name() != "op "+DefaultMaskReplacement {
						t.Fatalf("span.Name = %q", sp.Name())
					}
				},
			},
			{
				name: "span.Status.Message only",
				in:   newBatch("op", "err "+secret, "ev", "ev2"),
				checkSpan: func(t *testing.T, sp ptrace.Span) {
					if sp.Status().Message() != "err "+DefaultMaskReplacement {
						t.Fatalf("span.Status.Message = %q", sp.Status().Message())
					}
				},
			},
			{
				name: "event.Name only",
				in:   newBatch("op", "ok", "ev", "boom "+secret),
				checkSpan: func(t *testing.T, sp ptrace.Span) {
					if sp.Events().At(1).Name() != "boom "+DefaultMaskReplacement {
						t.Fatalf("event[1].Name = %q", sp.Events().At(1).Name())
					}
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				out := r.Traces(tc.in)
				if out == tc.in {
					t.Fatal("expected clone when span text field matches")
				}
				tc.checkSpan(t, out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0))
			})
		}
	})

	t.Run("literal mask expansion is prevented and keys-only leaves span text untouched", func(t *testing.T) {
		lit := mustNew(t, Config{
			BlockedValuePatterns: []string{`(sk-\w+)`},
			MaskReplacement:      "$1<hidden>",
		})
		in := newBatch("sk-abc", "failed sk-abc", "ev sk-abc", "")
		out := lit.Traces(in)
		sp := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
		if sp.Name() != "$1<hidden>" || sp.Status().Message() != "failed $1<hidden>" || sp.Events().At(0).Name() != "ev $1<hidden>" {
			t.Fatalf("unexpected literal mask output: name=%q msg=%q ev=%q", sp.Name(), sp.Status().Message(), sp.Events().At(0).Name())
		}

		keysOnly := mustNew(t, Config{BlockedKeys: DefaultBlockedKeys()})
		clean := newBatch("password", "authorization", "api_key", "")
		if got := keysOnly.Traces(clean); got != clean {
			t.Fatal("keys-only redactor must not alter or clone span/status/event names")
		}
	})

	t.Run("empty span text strings fast-path with zero allocations", func(t *testing.T) {
		r := mustNew(t, Config{BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`}})
		clean := ptrace.NewTraces()
		sp := clean.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID([16]byte{1}))
		sp.SetSpanID(pcommon.SpanID([8]byte{1}))
		sp.Events().AppendEmpty() // empty event name

		if out := r.Traces(clean); out != clean {
			t.Fatal("clean batch with empty span strings must not clone")
		}
		allocs := testing.AllocsPerRun(100, func() {
			if out := r.Traces(clean); out != clean {
				t.Fatal("unexpected clone")
			}
		})
		if allocs != 0 {
			t.Fatalf("allocs = %v, want 0", allocs)
		}

		var c counts
		if allocs := testing.AllocsPerRun(100, func() {
			if out, ok := r.scrubString("", true, &c); ok || out != "" {
				t.Fatalf("scrubString(\"\") = (%q, %v), want (\"\", false)", out, ok)
			}
		}); allocs != 0 {
			t.Fatalf("empty scrubString apply allocs = %v, want 0", allocs)
		}
	})

	t.Run("non-empty clean span text dry-run and unmatched apply scrubString have zero allocations", func(t *testing.T) {
		r := mustNew(t, Config{BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`}})
		clean := newBatch("GET /v1/healthz", "upstream ok", "cache.hit", "span.finished")

		if out := r.Traces(clean); out != clean {
			t.Fatal("clean batch with non-empty span strings must not clone")
		}
		// regexp.MatchString uses sync.Pool, which drops items under
		// -race.
		if !raceEnabled {
			if allocs := testing.AllocsPerRun(100, func() {
				if out := r.Traces(clean); out != clean {
					t.Fatal("unexpected clone")
				}
			}); allocs != 0 {
				t.Fatalf("non-empty clean Traces dry-run allocs = %v, want 0", allocs)
			}
		}

		var c counts
		if out, ok := r.scrubString("GET /v1/healthz upstream ok", true, &c); ok || out != "" {
			t.Fatalf("unmatched scrubString = (%q, %v), want (\"\", false)", out, ok)
		}
		if !raceEnabled {
			if allocs := testing.AllocsPerRun(100, func() {
				if out, ok := r.scrubString("GET /v1/healthz upstream ok", true, &c); ok || out != "" {
					t.Fatalf("unmatched scrubString = (%q, %v), want (\"\", false)", out, ok)
				}
			}); allocs != 0 {
				t.Fatalf("unmatched non-empty scrubString apply allocs = %v, want 0", allocs)
			}
		}
		if c.values != 0 {
			t.Fatalf("unmatched scrubString incremented values count to %d", c.values)
		}
	})
}

func TestLogsScrubEventNameAndSeverityText(t *testing.T) {
	const secret = "sk-live-deadbeef1234"

	newBatch := func(eventName, severityText string) plog.Logs {
		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetEventName(eventName)
		lr.SetSeverityText(severityText)
		lr.Body().SetStr("plain body")
		return ld
	}
	marshalLogs := func(t *testing.T, ld plog.Logs) []byte {
		t.Helper()
		b, err := (&plog.JSONMarshaler{}).MarshalLogs(ld)
		if err != nil {
			t.Fatalf("MarshalLogs: %v", err)
		}
		return b
	}

	t.Run("copy-on-write, CloneLogs, CopyLogRecord, and in-place scrub both fields even with RedactLogBody false", func(t *testing.T) {
		var gotKeys, gotValues int
		r := mustNew(t, Config{
			BlockedKeys:          DefaultBlockedKeys(),
			BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`, `(?i)bearer\s+\S+`},
			RedactLogBody:        false,
			OnRedact: func(mt string, n int) {
				switch mt {
				case MatchKey:
					gotKeys += n
				case MatchValue:
					gotValues += n
				}
			},
		})

		in := newBatch("auth.fail?key="+secret, "WARN Bearer "+secret+" rejected")
		before := marshalLogs(t, in)

		out := r.Logs(in)
		if out == in {
			t.Fatal("expected matching log text fields to trigger clone")
		}
		if after := marshalLogs(t, in); !bytes.Equal(before, after) {
			t.Fatal("input logs were mutated")
		}
		if gotKeys != 0 || gotValues != 2 {
			t.Fatalf("OnRedact = (keys=%d, values=%d), want (0, 2)", gotKeys, gotValues)
		}
		lr := out.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
		if got := lr.EventName(); got != "auth.fail?key="+DefaultMaskReplacement {
			t.Errorf("EventName = %q", got)
		}
		if got := lr.SeverityText(); got != "WARN "+DefaultMaskReplacement+" rejected" {
			t.Errorf("SeverityText = %q", got)
		}

		cloned := r.CloneLogs(in)
		if cloned == in || gotValues != 2 {
			t.Fatalf("CloneLogs cloned=%v gotValues=%d, want true and 2", cloned != in, gotValues)
		}
		if !bytes.Equal(marshalLogs(t, cloned), marshalLogs(t, out)) {
			t.Error("CloneLogs output disagrees with Logs")
		}

		copied := plog.NewLogRecord()
		srcLR := in.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
		r.CopyLogRecord(copied, srcLR)
		if gotValues != 2 {
			t.Fatalf("CopyLogRecord fired OnRedact: gotValues=%d, want 2", gotValues)
		}
		if copied.EventName() != lr.EventName() || copied.SeverityText() != lr.SeverityText() {
			t.Fatalf("CopyLogRecord got (%q, %q), want (%q, %q)",
				copied.EventName(), copied.SeverityText(), lr.EventName(), lr.SeverityText())
		}

		// Aliasing CopyLogRecord(dst, dst) must scrub in place too.
		aliased := plog.NewLogRecord()
		srcLR.CopyTo(aliased)
		r.CopyLogRecord(aliased, aliased)
		if aliased.EventName() != lr.EventName() || aliased.SeverityText() != lr.SeverityText() {
			t.Fatalf("in-place CopyLogRecord got (%q, %q), want (%q, %q)",
				aliased.EventName(), aliased.SeverityText(), lr.EventName(), lr.SeverityText())
		}

		k, v := r.RedactLogs(in)
		if k != 0 || v != 2 {
			t.Errorf("RedactLogs = (%d, %d), want (0, 2)", k, v)
		}
		if !bytes.Equal(marshalLogs(t, in), marshalLogs(t, out)) {
			t.Error("in-place RedactLogs disagrees with copy-on-write Logs")
		}
	})

	t.Run("each log text field independently triggers clone", func(t *testing.T) {
		r := mustNew(t, Config{BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`}})
		cases := []struct {
			name    string
			in      plog.Logs
			checkLR func(t *testing.T, lr plog.LogRecord)
		}{
			{
				name: "EventName only",
				in:   newBatch("ev "+secret, "INFO"),
				checkLR: func(t *testing.T, lr plog.LogRecord) {
					if lr.EventName() != "ev "+DefaultMaskReplacement {
						t.Fatalf("EventName = %q", lr.EventName())
					}
				},
			},
			{
				name: "SeverityText only",
				in:   newBatch("user.login", "ERR "+secret),
				checkLR: func(t *testing.T, lr plog.LogRecord) {
					if lr.SeverityText() != "ERR "+DefaultMaskReplacement {
						t.Fatalf("SeverityText = %q", lr.SeverityText())
					}
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				out := r.Logs(tc.in)
				if out == tc.in {
					t.Fatal("expected clone when log text field matches")
				}
				tc.checkLR(t, out.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0))
			})
		}
	})

	t.Run("literal mask expansion is prevented, keys-only leaves log text untouched, and clean dry-run has zero allocs", func(t *testing.T) {
		lit := mustNew(t, Config{
			BlockedValuePatterns: []string{`(sk-\w+)`},
			MaskReplacement:      "$1<hidden>",
		})
		in := newBatch("sk-abc", "failed sk-abc")
		out := lit.Logs(in)
		lr := out.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
		if lr.EventName() != "$1<hidden>" || lr.SeverityText() != "failed $1<hidden>" {
			t.Fatalf("unexpected literal mask output: event=%q sev=%q", lr.EventName(), lr.SeverityText())
		}

		keysOnly := mustNew(t, Config{BlockedKeys: DefaultBlockedKeys()})
		cleanKeys := newBatch("password", "authorization")
		if got := keysOnly.Logs(cleanKeys); got != cleanKeys {
			t.Fatal("keys-only redactor must not alter or clone log event_name/severity_text")
		}

		pat := mustNew(t, Config{BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`}})
		clean := newBatch("user.login", "INFO")
		if got := pat.Logs(clean); got != clean {
			t.Fatal("unexpected clone")
		}
		if !raceEnabled {
			if allocs := testing.AllocsPerRun(100, func() {
				if got := pat.Logs(clean); got != clean {
					t.Fatal("unexpected clone")
				}
			}); allocs != 0 {
				t.Fatalf("clean Logs dry-run allocs = %v, want 0", allocs)
			}
		}
	})
}

func TestCopyMapPreservesFirstDuplicateKeyAndBoundedFastPath(t *testing.T) {
	unmarshalDupLog := func(t *testing.T, raw string) plog.Logs {
		t.Helper()
		ld, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs([]byte(raw))
		if err != nil {
			t.Fatalf("UnmarshalLogs: %v", err)
		}
		return ld
	}

	const dupPayload = `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"attributes":[` +
		`{"key":"k","value":{"stringValue":"first"}},` +
		`{"key":"k","value":{"stringValue":"second"}},` +
		`{"key":"nested","value":{"kvlistValue":{"values":[` +
		`{"key":"nk","value":{"stringValue":"n-first"}},` +
		`{"key":"nk","value":{"stringValue":"n-second"}}` +
		`]}}},` +
		`{"key":"list","value":{"arrayValue":{"values":[` +
		`{"kvlistValue":{"values":[` +
		`{"key":"sk","value":{"stringValue":"s-first"}},` +
		`{"key":"sk","value":{"stringValue":"s-second"}}` +
		`]}}` +
		`]}}}` +
		`]}]}]}]}`

	assertFirstValues := func(t *testing.T, m pcommon.Map) {
		t.Helper()
		if v, ok := m.Get("k"); !ok || v.Str() != "first" {
			t.Fatalf("k = %q (ok=%v), want %q", v.Str(), ok, "first")
		}
		nested, ok := m.Get("nested")
		if !ok || nested.Type() != pcommon.ValueTypeMap {
			t.Fatalf("missing nested map")
		}
		if v, ok := nested.Map().Get("nk"); !ok || v.Str() != "n-first" {
			t.Fatalf("nested.nk = %q (ok=%v), want %q", v.Str(), ok, "n-first")
		}
		list, ok := m.Get("list")
		if !ok || list.Type() != pcommon.ValueTypeSlice || list.Slice().Len() < 1 {
			t.Fatalf("missing list slice")
		}
		if v, ok := list.Slice().At(0).Map().Get("sk"); !ok || v.Str() != "s-first" {
			t.Fatalf("list[0].sk = %q (ok=%v), want %q", v.Str(), ok, "s-first")
		}
	}

	t.Run("depth_only_within_depth_preserves_first_values", func(t *testing.T) {
		r := mustNew(t, Config{MaxNestingDepth: 16})
		ld := unmarshalDupLog(t, dupPayload)
		src := ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)

		dst := plog.NewLogRecord()
		dst.Attributes().PutStr("stale", "drop-me")
		r.CopyLogRecord(dst, src)

		if _, ok := dst.Attributes().Get("stale"); ok {
			t.Fatal("stale destination key survived CopyLogRecord")
		}
		assertFirstValues(t, dst.Attributes())

		// Empty source clears pre-populated destination map.
		nonEmpty := pcommon.NewMap()
		nonEmpty.PutStr("stale", "drop-me")
		r.CopyMap(nonEmpty, pcommon.NewMap())
		if nonEmpty.Len() != 0 {
			t.Fatalf("CopyMap with empty src left %d keys, want 0", nonEmpty.Len())
		}
	})

	t.Run("depth_only_over_depth_fallback_keeps_first_values_and_caps_deep_nodes", func(t *testing.T) {
		const maxDepth = 6
		r := mustNew(t, Config{MaxNestingDepth: maxDepth})
		ld := unmarshalDupLog(t, dupPayload)
		src := ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
		// Force fallback rebuild at top-level map, nested map, and slice element.
		buildNestedValue(src.Attributes().PutEmpty("deep_top"), 40, "mixed", "top-leaf")
		nested, _ := src.Attributes().Get("nested")
		buildNestedValue(nested.Map().PutEmpty("deep_nested"), 40, "map", "nested-leaf")
		list, _ := src.Attributes().Get("list")
		buildNestedValue(list.Slice().At(0).Map().PutEmpty("deep_slice_map"), 40, "slice", "slice-leaf")

		dst := plog.NewLogRecord()
		r.CopyLogRecord(dst, src)

		assertFirstValues(t, dst.Attributes())
		for _, path := range []struct {
			name string
			val  func() pcommon.Value
			want int
		}{
			{"deep_top", func() pcommon.Value { v, _ := dst.Attributes().Get("deep_top"); return v }, maxDepth + 1},
			{"deep_nested", func() pcommon.Value {
				n, _ := dst.Attributes().Get("nested")
				v, _ := n.Map().Get("deep_nested")
				return v
			}, maxDepth},
			{"deep_slice_map", func() pcommon.Value {
				l, _ := dst.Attributes().Get("list")
				v, _ := l.Slice().At(0).Map().Get("deep_slice_map")
				return v
			}, maxDepth - 1},
		} {
			if got := maxNestedDepth(path.val()); got != path.want {
				t.Errorf("%s depth = %d, want %d", path.name, got, path.want)
			}
		}
		outLD := plog.NewLogs()
		dst.CopyTo(outLD.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty())
		b, err := (&plog.JSONMarshaler{}).MarshalLogs(outLD)
		if err != nil {
			t.Fatal(err)
		}
		for _, leaf := range []string{"top-leaf", "nested-leaf", "slice-leaf"} {
			if strings.Contains(string(b), leaf) {
				t.Errorf("fallback copy leaked %q", leaf)
			}
		}
	})

	t.Run("content_redactor_scrubs_secret_in_duplicate_entries_within_and_over_depth", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`},
			MaxNestingDepth:      5,
		})
		raw := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"attributes":[` +
			`{"key":"k","value":{"stringValue":"first"}},` +
			`{"key":"k","value":{"stringValue":"dup-secret ` + secret + `"}}` +
			`]}]}]}]}`

		for _, withDeep := range []bool{false, true} {
			name := "within_depth"
			if withDeep {
				name = "over_depth_fallback"
			}
			t.Run(name, func(t *testing.T) {
				ld := unmarshalDupLog(t, raw)
				lr := ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
				if withDeep {
					buildNestedValue(lr.Attributes().PutEmpty("deep"), 30, "mixed", "deep-secret-"+secret)
				}
				out := r.Logs(ld)
				b, err := (&plog.JSONMarshaler{}).MarshalLogs(out)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(b), secret) {
					t.Fatalf("redacted output leaked secret from duplicate key: %s", b)
				}
				gotLR := out.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
				if v, ok := gotLR.Attributes().Get("k"); !ok || v.Str() != "first" {
					t.Fatalf("k = %q (ok=%v), want %q", v.Str(), ok, "first")
				}
			})
		}
	})
}

func TestCopyValueRedactedBoundedSliceScrubsSecrets(t *testing.T) {
	t.Run("bounded_slice_sibling_of_over_depth_attr", func(t *testing.T) {
		var gotKeys, gotValues int
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`},
			MaxNestingDepth:      5,
			OnRedact: func(mt string, n int) {
				switch mt {
				case MatchKey:
					gotKeys += n
				case MatchValue:
					gotValues += n
				}
			},
		})

		td := ptrace.NewTraces()
		sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		// Over-depth sibling forces copyMapRedacted onto the fallback path, which
		// calls copyValueRedacted on the depth-bounded slice sibling.
		buildNestedValue(sp.Attributes().PutEmpty("deep"), 30, "mixed", "deep-leaf")
		items := sp.Attributes().PutEmptySlice("items")
		items.AppendEmpty().SetStr("tok=" + secret)
		elMap := items.AppendEmpty().SetEmptyMap()
		elMap.PutStr("password", "slice-pw")
		elMap.PutStr("note", "nested "+secret)

		out := r.Traces(td)
		js := string(marshalTraces(t, out))
		for _, leak := range []string{secret, "slice-pw", "deep-leaf"} {
			if strings.Contains(js, leak) {
				t.Fatalf("Traces leaked %q through bounded slice fast path: %s", leak, js)
			}
		}
		gotItems, ok := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("items")
		if !ok || gotItems.Type() != pcommon.ValueTypeSlice || gotItems.Slice().Len() != 2 {
			t.Fatalf("unexpected items slice: ok=%v type=%v", ok, gotItems.Type())
		}
		if got := gotItems.Slice().At(0).Str(); got != "tok="+DefaultMaskReplacement {
			t.Fatalf("items[0] = %q, want %q", got, "tok="+DefaultMaskReplacement)
		}
		gotMap := gotItems.Slice().At(1).Map()
		if v, _ := gotMap.Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("items[1].password = %q, want %q", v.Str(), DefaultMaskReplacement)
		}
		if v, _ := gotMap.Get("note"); v.Str() != "nested "+DefaultMaskReplacement {
			t.Fatalf("items[1].note = %q, want %q", v.Str(), "nested "+DefaultMaskReplacement)
		}
		// 1 blocked key (items[1].password) + 3 value replacements (items[0], items[1].note, deep cap).
		if gotKeys != 1 || gotValues != 3 {
			t.Fatalf("OnRedact counts = (keys=%d, values=%d), want (1, 3)", gotKeys, gotValues)
		}

		// Also cover CopyMap directly.
		dstMap := pcommon.NewMap()
		r.CopyMap(dstMap, sp.Attributes())
		dstItems, _ := dstMap.Get("items")
		if dstItems.Slice().At(0).Str() != "tok="+DefaultMaskReplacement {
			t.Fatalf("CopyMap items[0] = %q, want redacted", dstItems.Slice().At(0).Str())
		}
		if v, _ := dstItems.Slice().At(1).Map().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("CopyMap items[1].password = %q, want redacted", v.Str())
		}
	})

	t.Run("bounded_slice_log_body_with_redact_log_body_true", func(t *testing.T) {
		var gotKeys, gotValues int
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`},
			RedactLogBody:        true,
			MaxNestingDepth:      5,
			OnRedact: func(mt string, n int) {
				switch mt {
				case MatchKey:
					gotKeys += n
				case MatchValue:
					gotValues += n
				}
			},
		})

		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		body := lr.Body().SetEmptySlice()
		body.AppendEmpty().SetStr("body " + secret)
		m := body.AppendEmpty().SetEmptyMap()
		m.PutStr("password", "body-pw")

		out := r.Logs(ld)
		b, err := (&plog.JSONMarshaler{}).MarshalLogs(out)
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{secret, "body-pw"} {
			if strings.Contains(string(b), leak) {
				t.Fatalf("Logs leaked %q through bounded slice body fast path: %s", leak, b)
			}
		}
		outBody := out.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().Slice()
		if outBody.At(0).Str() != "body "+DefaultMaskReplacement {
			t.Fatalf("body[0] = %q, want %q", outBody.At(0).Str(), "body "+DefaultMaskReplacement)
		}
		if v, _ := outBody.At(1).Map().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("body[1].password = %q, want %q", v.Str(), DefaultMaskReplacement)
		}
		if gotKeys != 1 || gotValues != 1 {
			t.Fatalf("OnRedact counts = (keys=%d, values=%d), want (1, 1)", gotKeys, gotValues)
		}

		dstLR := plog.NewLogRecord()
		r.CopyLogRecord(dstLR, lr)
		if dstLR.Body().Slice().At(0).Str() != "body "+DefaultMaskReplacement {
			t.Fatalf("CopyLogRecord body[0] = %q, want redacted", dstLR.Body().Slice().At(0).Str())
		}
		if v, _ := dstLR.Body().Slice().At(1).Map().Get("password"); v.Str() != DefaultMaskReplacement {
			t.Fatalf("CopyLogRecord body[1].password = %q, want redacted", v.Str())
		}
	})
}

// redactCounts adds up what a Redactor reports through OnRedact.
type redactCounts struct {
	keys, values int
}

// countingRedactor returns a Redactor with the default blocked keys and two
// value patterns that reports into counts.
func countingRedactor(t *testing.T, counts *redactCounts) *Redactor {
	t.Helper()
	return mustNew(t, Config{
		BlockedKeys:          DefaultBlockedKeys(),
		BlockedValuePatterns: []string{`(?i)bearer\s+\S+`, `sk-live-[0-9a-f]+`},
		OnRedact: func(matchType string, n int) {
			switch matchType {
			case MatchKey:
				counts.keys += n
			case MatchValue:
				counts.values += n
			default:
				t.Errorf("unexpected match type %q", matchType)
			}
		},
	})
}

// cloneTestLogs builds a batch with one blocked key in the resource and one
// blocked value in the scope and in the first of two records. user tells
// batches apart and is not a secret.
func cloneTestLogs(user string) plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "svc")
	rl.Resource().Attributes().PutStr("api_key", "resource-key")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().Attributes().PutStr("note", "scope "+secret)
	lr := sl.LogRecords().AppendEmpty()
	lr.Attributes().PutStr("user", user)
	lr.Attributes().PutStr("note", "record "+secret)
	sl.LogRecords().AppendEmpty().Attributes().PutStr("user", user)
	return ld
}

// cloneTestLogsUserAndNote returns the two attributes of the first record.
func cloneTestLogsUserAndNote(ld plog.Logs) (user, note string) {
	attrs := ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes()
	u, _ := attrs.Get("user")
	n, _ := attrs.Get("note")
	return u.Str(), n.Str()
}

// cloneTestMetrics is buildMetrics with a gauge value that tells batches
// apart.
func cloneTestMetrics(value int64) pmetric.Metrics {
	md := buildMetrics()
	md.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints().At(0).SetIntValue(value)
	return md
}

func logsJSON(t *testing.T, ld plog.Logs) string {
	t.Helper()
	b, err := (&plog.JSONMarshaler{}).MarshalLogs(ld)
	if err != nil {
		t.Fatalf("MarshalLogs: %v", err)
	}
	return string(b)
}

func metricsJSON(t *testing.T, md pmetric.Metrics) string {
	t.Helper()
	b, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(md)
	if err != nil {
		t.Fatalf("MarshalMetrics: %v", err)
	}
	return string(b)
}

// TestCloneLogsReturnsTheBatchLogsRedacted checks what a remembering Redactor
// adds: once Logs has redacted a batch, CloneLogs returns that same redacted
// batch. It does not scan the input, copy it, or report to OnRedact again.
func TestCloneLogsReturnsTheBatchLogsRedacted(t *testing.T) {
	var counts redactCounts
	r := countingRedactor(t, &counts).Remembering()

	in := cloneTestLogs("u1")
	before := logsJSON(t, in)
	out := r.Logs(in)
	if out == in {
		t.Fatal("Logs returned a batch that holds secrets as it was")
	}
	if want := (redactCounts{keys: 1, values: 2}); counts != want {
		t.Fatalf("Logs reported %+v, want %+v", counts, want)
	}

	clone := r.CloneLogs(in)
	if clone != out {
		t.Fatal("CloneLogs built a batch of its own; want the batch Logs returned for the same input")
	}
	if want := (redactCounts{keys: 1, values: 2}); counts != want {
		t.Fatalf("after CloneLogs the counts are %+v, want them unchanged at %+v", counts, want)
	}
	if after := logsJSON(t, in); after != before {
		t.Fatal("the input batch was changed")
	}
	if !raceEnabled {
		if allocs := testing.AllocsPerRun(100, func() { r.CloneLogs(in) }); allocs != 0 {
			t.Fatalf("CloneLogs of a remembered batch allocates %v times, want 0", allocs)
		}
	}

	t.Run("a batch without a match", func(t *testing.T) {
		clean := plog.NewLogs()
		attrs := clean.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Attributes()
		attrs.PutStr("user", "u1")
		if got := r.Logs(clean); got != clean {
			t.Fatal("Logs copied a batch without a match")
		}
		// A second scan would find the key added here and return a redacted
		// copy. Changing a batch between Logs and CloneLogs is outside the
		// contract; the test does it only to make a second scan visible.
		attrs.PutStr("password", "added after Logs")
		if got := r.CloneLogs(clean); got != clean {
			t.Fatal("CloneLogs scanned a batch that Logs had already found clean")
		}
	})
}

// TestCloneMetricsReturnsTheBatchMetricsRedacted is
// TestCloneLogsReturnsTheBatchLogsRedacted for metrics.
func TestCloneMetricsReturnsTheBatchMetricsRedacted(t *testing.T) {
	var counts redactCounts
	r := countingRedactor(t, &counts).Remembering()

	in := cloneTestMetrics(1)
	before := metricsJSON(t, in)
	out := r.Metrics(in)
	if out == in {
		t.Fatal("Metrics returned a batch that holds secrets as it was")
	}
	if want := (redactCounts{keys: 7, values: 1}); counts != want {
		t.Fatalf("Metrics reported %+v, want %+v", counts, want)
	}

	clone := r.CloneMetrics(in)
	if clone != out {
		t.Fatal("CloneMetrics built a batch of its own; want the batch Metrics returned for the same input")
	}
	if want := (redactCounts{keys: 7, values: 1}); counts != want {
		t.Fatalf("after CloneMetrics the counts are %+v, want them unchanged at %+v", counts, want)
	}
	if after := metricsJSON(t, in); after != before {
		t.Fatal("the input batch was changed")
	}
	if !raceEnabled {
		if allocs := testing.AllocsPerRun(100, func() { r.CloneMetrics(in) }); allocs != 0 {
			t.Fatalf("CloneMetrics of a remembered batch allocates %v times, want 0", allocs)
		}
	}

	t.Run("a batch without a match", func(t *testing.T) {
		clean := pmetric.NewMetrics()
		m := clean.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		attrs := m.SetEmptyGauge().DataPoints().AppendEmpty().Attributes()
		attrs.PutStr("user", "u1")
		if got := r.Metrics(clean); got != clean {
			t.Fatal("Metrics copied a batch without a match")
		}
		// See TestCloneLogsReturnsTheBatchLogsRedacted for why the batch is
		// changed here.
		attrs.PutStr("password", "added after Metrics")
		if got := r.CloneMetrics(clean); got != clean {
			t.Fatal("CloneMetrics scanned a batch that Metrics had already found clean")
		}
	})
}

// TestCloneRemembersOneBatchPerSignal checks the limits of what is
// remembered: the latest batch of each signal and nothing older, with any
// other batch redacted from scratch.
func TestCloneRemembersOneBatchPerSignal(t *testing.T) {
	var counts redactCounts
	plain := countingRedactor(t, &counts)
	r := plain.Remembering()

	logsA, logsB := cloneTestLogs("a"), cloneTestLogs("b")
	metricsA, metricsB := cloneTestMetrics(1), cloneTestMetrics(2)
	outLogsA, outMetricsA := r.Logs(logsA), r.Metrics(metricsA)
	reported := counts

	// Logs and metrics are remembered side by side.
	if r.CloneLogs(logsA) != outLogsA || r.CloneMetrics(metricsA) != outMetricsA {
		t.Fatal("redacting a metrics batch made the Redactor forget the logs batch, or the reverse")
	}

	// A batch that never went through Logs or Metrics is redacted on the spot.
	cloneLogsB, cloneMetricsB := r.CloneLogs(logsB), r.CloneMetrics(metricsB)
	if cloneLogsB == logsB || cloneLogsB == outLogsA {
		t.Fatal("CloneLogs of an unknown batch did not build a redacted copy of it")
	}
	if got, want := logsJSON(t, cloneLogsB), logsJSON(t, plain.CloneLogs(logsB)); got != want {
		t.Fatalf("CloneLogs of an unknown batch:\n got %s\nwant %s", got, want)
	}
	if cloneMetricsB == metricsB || cloneMetricsB == outMetricsA {
		t.Fatal("CloneMetrics of an unknown batch did not build a redacted copy of it")
	}
	if got, want := metricsJSON(t, cloneMetricsB), metricsJSON(t, plain.CloneMetrics(metricsB)); got != want {
		t.Fatalf("CloneMetrics of an unknown batch:\n got %s\nwant %s", got, want)
	}
	if counts != reported {
		t.Fatalf("CloneLogs and CloneMetrics reported to OnRedact: %+v, want %+v", counts, reported)
	}

	// Redacting the next batch replaces the previous one.
	outLogsB, outMetricsB := r.Logs(logsB), r.Metrics(metricsB)
	if r.CloneLogs(logsB) != outLogsB || r.CloneMetrics(metricsB) != outMetricsB {
		t.Fatal("the latest batch is not the one remembered")
	}
	if again := r.CloneLogs(logsA); again == outLogsA {
		t.Fatal("the Redactor still holds the logs batch it redacted before the latest one")
	} else if got, want := logsJSON(t, again), logsJSON(t, outLogsA); got != want {
		t.Fatalf("CloneLogs of a forgotten batch:\n got %s\nwant %s", got, want)
	}
	if again := r.CloneMetrics(metricsA); again == outMetricsA {
		t.Fatal("the Redactor still holds the metrics batch it redacted before the latest one")
	} else if got, want := metricsJSON(t, again), metricsJSON(t, outMetricsA); got != want {
		t.Fatalf("CloneMetrics of a forgotten batch:\n got %s\nwant %s", got, want)
	}
}

// TestCloneWithoutRememberingKeepsNoBatch checks the Redactor that New
// returns, which an exporter shares between all its pushes: it holds on to no
// batch, so every CloneLogs and CloneMetrics builds a copy. It also checks
// that Remembering changes nothing else about a Redactor.
func TestCloneWithoutRememberingKeepsNoBatch(t *testing.T) {
	var counts redactCounts
	plain := countingRedactor(t, &counts)

	logs, metrics := cloneTestLogs("u1"), cloneTestMetrics(1)
	outLogs, outMetrics := plain.Logs(logs), plain.Metrics(metrics)
	cloneLogs, cloneMetrics := plain.CloneLogs(logs), plain.CloneMetrics(metrics)
	if cloneLogs == outLogs || cloneLogs == logs {
		t.Fatal("CloneLogs on a Redactor that does not remember must build its own redacted copy")
	}
	if cloneMetrics == outMetrics || cloneMetrics == metrics {
		t.Fatal("CloneMetrics on a Redactor that does not remember must build its own redacted copy")
	}
	if logsJSON(t, cloneLogs) != logsJSON(t, outLogs) || metricsJSON(t, cloneMetrics) != metricsJSON(t, outMetrics) {
		t.Fatal("a clone disagrees with the batch Logs or Metrics returned")
	}

	remembering := plain.Remembering()
	if remembering == plain {
		t.Fatal("Remembering returned the Redactor it was called on, which would make that one remember too")
	}
	if got, want := logsJSON(t, remembering.Logs(logs)), logsJSON(t, outLogs); got != want {
		t.Fatalf("a remembering Redactor redacts differently:\n got %s\nwant %s", got, want)
	}
	if got, want := remembering.MaxNestingDepth(), plain.MaxNestingDepth(); got != want {
		t.Fatalf("MaxNestingDepth of a remembering Redactor = %d, want %d", got, want)
	}
	if !remembering.KeyBlocked("api_key") || remembering.KeyBlocked("user") {
		t.Fatal("a remembering Redactor blocks different keys")
	}
	if again := plain.CloneLogs(logs); again == outLogs {
		t.Fatal("a remembering Redactor made the Redactor it came from remember")
	}

	var none *Redactor
	if got := none.Remembering(); got != nil {
		t.Fatalf("Remembering on a nil Redactor = %v, want nil", got)
	}
	noOp := &Redactor{}
	if got := noOp.Remembering().CloneLogs(logs); got != logs {
		t.Fatal("a Redactor without rules must return the batch it is given, remembering or not")
	}
}

// TestCloneFromOneRememberingRedactorInParallel runs Logs and CloneLogs, and
// their metrics counterparts, from several goroutines on one remembering
// Redactor. Each goroutine may find that another has replaced the remembered
// batch in between, so it accepts a fresh copy as well, but never the
// redaction of a batch other than its own.
func TestCloneFromOneRememberingRedactorInParallel(t *testing.T) {
	r := defaultRedactor(t, `sk-live-[0-9a-f]+`).Remembering()
	wantNote := "record " + DefaultMaskReplacement

	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := range 100 {
				user := fmt.Sprintf("worker-%d-%d", worker, i)
				logs := cloneTestLogs(user)
				r.Logs(logs)
				if gotUser, gotNote := cloneTestLogsUserAndNote(r.CloneLogs(logs)); gotUser != user || gotNote != wantNote {
					t.Errorf("CloneLogs for %s returned a batch of user %q with note %q", user, gotUser, gotNote)
					return
				}

				value := int64(worker*1000 + i)
				metrics := cloneTestMetrics(value)
				r.Metrics(metrics)
				point := r.CloneMetrics(metrics).ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints().At(0)
				if token, _ := point.Attributes().Get("access_token"); point.IntValue() != value || token.Str() != DefaultMaskReplacement {
					t.Errorf("CloneMetrics for %d returned a batch of value %d with access_token %q", value, point.IntValue(), token.Str())
					return
				}
			}
		})
	}
	redactTestWaitGroup(t, &wg, redactTestWaitTimeout, "concurrent remembering redactor workers")
}

func TestRedactTestWaitGroupBounded(t *testing.T) {
	t.Run("returns true when WaitGroup completes", func(t *testing.T) {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { wg.Done() }()
		if ok, _ := redactTestWaitGroupWithTimeout(&wg, time.Second); !ok {
			t.Fatal("redactTestWaitGroupWithTimeout = false, want true")
		}
	})

	t.Run("returns false when WaitGroup exceeds timeout", func(t *testing.T) {
		var wg sync.WaitGroup
		wg.Add(1)
		ok, done := redactTestWaitGroupWithTimeout(&wg, 20*time.Millisecond)
		wg.Done()
		drainTimer := time.NewTimer(time.Second)
		defer drainTimer.Stop()
		select {
		case <-done:
		case <-drainTimer.C:
			t.Fatal("waiter goroutine did not exit after wg.Done()")
		}
		if ok {
			t.Fatal("redactTestWaitGroupWithTimeout = true, want false on timeout")
		}
	})
}
