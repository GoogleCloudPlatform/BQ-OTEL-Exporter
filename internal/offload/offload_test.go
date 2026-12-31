// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package offload

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

var fixedOffloadTime = time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)

const offloadTestWaitTimeout = 5 * time.Second

func awaitOffloadSignal(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func awaitOffloadValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) T {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatalf("%s channel closed before delivering a value", what)
		}
		return v
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
		var zero T
		return zero
	}
}

func drainOffloadSignal(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Errorf("cleanup: timed out after %v draining %s", timeout, what)
	}
}

func drainOffloadValue[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case _, ok := <-ch:
		if !ok {
			t.Errorf("cleanup: %s channel closed before delivering a value", what)
		}
	case <-timer.C:
		t.Errorf("cleanup: timed out after %v draining %s", timeout, what)
	}
}

func drainOffloadWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		t.Errorf("cleanup: timed out after %v waiting for %s", timeout, what)
	}
}

func TestNewValidation(t *testing.T) {
	store := NewMemoryBlobStore()
	if _, err := New(store, Options{MinBytes: 10, MaxObjectBytes: 20}); err == nil {
		t.Fatal("expected error for empty bucket")
	}
	if _, err := New(store, Options{Bucket: "b", MinBytes: 0, MaxObjectBytes: 20}); err == nil {
		t.Fatal("expected error for non-positive min_bytes")
	}
	if _, err := New(store, Options{Bucket: "b", MinBytes: 30, MaxObjectBytes: 20}); err == nil {
		t.Fatal("expected error when max_object_bytes < min_bytes")
	}
}

func TestOffloadSpanAndLog(t *testing.T) {
	store := NewMemoryBlobStore()
	off, err := New(store, Options{
		Bucket:         "my-telemetry-bucket",
		Prefix:         "custom-prefix",
		Authorizer:     "projects/p/locations/us/connections/bq-gcs",
		MinBytes:       32,
		MaxObjectBytes: 1024,
		Timeout:        time.Second,
		Now:            func() time.Time { return fixedOffloadTime },
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	largePrompt := strings.Repeat("A", 64)
	sum := sha256.Sum256([]byte(largePrompt))
	wantSHA := hex.EncodeToString(sum[:])
	wantObj := "custom-prefix/spans/2026-10-11/" + wantSHA
	wantURI := "gs://my-telemetry-bucket/" + wantObj

	span := ptrace.NewSpan()
	span.Attributes().PutStr("gen_ai.prompt", largePrompt)
	span.Attributes().PutStr("small", "keep-inline")
	span.Attributes().PutStr("too_huge", strings.Repeat("Z", 2048))
	ev := span.Events().AppendEmpty()
	ev.Attributes().PutEmptyBytes("raw_chunk").FromRaw([]byte(strings.Repeat("B", 48)))

	res := pcommon.NewResource()
	scope := pcommon.NewInstrumentationScope()

	refs, err := off.OffloadSpan(context.Background(), span, res, scope)
	if err != nil {
		t.Fatalf("OffloadSpan() error = %v", err)
	}
	if len(refs) != 2 {
		t.Fatalf("OffloadSpan returned %d refs, want 2: %+v", len(refs), refs)
	}
	if refs[0].AttributePath != "attributes.gen_ai.prompt" || refs[0].ObjectRef.URI != wantURI {
		t.Errorf("refs[0] = %+v, want path attributes.gen_ai.prompt and URI %s", refs[0], wantURI)
	}
	if refs[0].ObjectRef.Authorizer != "projects/p/locations/us/connections/bq-gcs" {
		t.Errorf("refs[0].ObjectRef.Authorizer = %q", refs[0].ObjectRef.Authorizer)
	}
	if refs[0].StorageMode != "gcs_object_ref" || refs[0].ByteSize != 64 || refs[0].SHA256 != wantSHA {
		t.Errorf("refs[0] metadata mismatch: %+v", refs[0])
	}
	if got, _ := span.Attributes().Get("gen_ai.prompt"); got.Str() != "<offloaded:"+wantURI+">" {
		t.Errorf("span attribute gen_ai.prompt = %q, want offloaded placeholder", got.Str())
	}
	if got, _ := span.Attributes().Get("small"); got.Str() != "keep-inline" {
		t.Errorf("small attribute mutated to %q", got.Str())
	}
	if got, _ := span.Attributes().Get("too_huge"); len(got.Str()) != 2048 {
		t.Errorf("value exceeding MaxObjectBytes should remain untouched, got len %d", len(got.Str()))
	}
	if obj, ok := store.Get("my-telemetry-bucket", wantObj); !ok || string(obj.Data) != largePrompt {
		t.Errorf("stored object = %+v (ok=%v), want %q", obj, ok, largePrompt)
	}

	// Test OffloadLog with nested map/slice and body
	lr := plog.NewLogRecord()
	largeBody := strings.Repeat("L", 80)
	lr.Body().SetStr(largeBody)
	nested := lr.Attributes().PutEmptyMap("ctx")
	sl := nested.PutEmptySlice("items")
	sl.AppendEmpty().SetStr(strings.Repeat("I", 40))

	logRefs, err := off.OffloadLog(context.Background(), lr, res, scope)
	if err != nil {
		t.Fatalf("OffloadLog() error = %v", err)
	}
	if len(logRefs) != 2 {
		t.Fatalf("OffloadLog returned %d refs, want 2: %+v", len(logRefs), logRefs)
	}
	if logRefs[0].AttributePath != "body" || logRefs[1].AttributePath != "attributes.ctx.items[0]" {
		t.Errorf("logRefs paths = [%q, %q], want [body, attributes.ctx.items[0]]",
			logRefs[0].AttributePath, logRefs[1].AttributePath)
	}
	if !strings.HasPrefix(lr.Body().Str(), "<offloaded:gs://my-telemetry-bucket/custom-prefix/logs/2026-10-11/") {
		t.Errorf("offloaded log body = %q", lr.Body().Str())
	}
}

func TestOffloadQuarantineAndUploadErrors(t *testing.T) {
	store := NewMemoryBlobStore()
	off, err := New(store, Options{
		Bucket:         "quarantine-bucket",
		MinBytes:       16,
		MaxObjectBytes: 512,
		Now:            func() time.Time { return fixedOffloadTime },
	})
	if err != nil {
		t.Fatal(err)
	}

	if got := off.OffloadQuarantine(context.Background(), "spans", []byte("short")); got.URI != "" {
		t.Errorf("below MinBytes should return empty ObjectRef, got %+v", got)
	}

	payload := []byte(strings.Repeat("Q", 64))
	ref := off.OffloadQuarantine(context.Background(), "spans", payload)
	if !strings.HasPrefix(ref.URI, "gs://quarantine-bucket/otel-offload/quarantine/spans/2026-10-11/") || !strings.HasSuffix(ref.URI, ".json") {
		t.Errorf("OffloadQuarantine URI = %q", ref.URI)
	}

	// Quarantine upload failure stays best-effort (returns empty ObjectRef),
	// whereas signal OffloadSpan/OffloadLog propagate the upload error so the
	// caller can return the record as retryable.
	outage := errors.New("simulated GCS outage")
	store.SetError(outage)
	if got := off.OffloadQuarantine(context.Background(), "spans", payload); got.URI != "" {
		t.Errorf("expected empty ObjectRef on quarantine upload failure, got %+v", got)
	}
	span := ptrace.NewSpan()
	span.Attributes().PutStr("prompt", strings.Repeat("P", 64))
	if refs, sErr := off.OffloadSpan(context.Background(), span, pcommon.NewResource(), pcommon.NewInstrumentationScope()); !errors.Is(sErr, outage) || len(refs) != 0 {
		t.Errorf("OffloadSpan() = (%+v, %v), want (nil, %v)", refs, sErr, outage)
	}
	if got, _ := span.Attributes().Get("prompt"); got.Str() != strings.Repeat("P", 64) {
		t.Errorf("failed upload should leave attribute untouched, got %q", got.Str())
	}

	lr := plog.NewLogRecord()
	lr.Body().SetStr(strings.Repeat("B", 64))
	if refs, lErr := off.OffloadLog(context.Background(), lr, pcommon.NewResource(), pcommon.NewInstrumentationScope()); !errors.Is(lErr, outage) || len(refs) != 0 {
		t.Errorf("OffloadLog() = (%+v, %v), want (nil, %v)", refs, lErr, outage)
	}
}

func TestRepeatedContentAddressedUploadsPreserveGeneration(t *testing.T) {
	store := NewMemoryBlobStore()
	off, err := New(store, Options{
		Bucket:         "dedup-bucket",
		MinBytes:       16,
		MaxObjectBytes: 512,
		Now:            func() time.Time { return fixedOffloadTime },
	})
	if err != nil {
		t.Fatal(err)
	}

	payload := strings.Repeat("D", 64)
	sp1 := ptrace.NewSpan()
	sp1.Attributes().PutStr("prompt", payload)
	refs1, err := off.OffloadSpan(context.Background(), sp1, pcommon.NewResource(), pcommon.NewInstrumentationScope())
	if err != nil || len(refs1) != 1 {
		t.Fatalf("first OffloadSpan() = (%+v, %v)", refs1, err)
	}

	sp2 := ptrace.NewSpan()
	sp2.Attributes().PutStr("prompt", payload)
	refs2, err := off.OffloadSpan(context.Background(), sp2, pcommon.NewResource(), pcommon.NewInstrumentationScope())
	if err != nil || len(refs2) != 1 {
		t.Fatalf("second OffloadSpan() = (%+v, %v)", refs2, err)
	}

	if refs1[0].ObjectRef.Version == "" || refs1[0].ObjectRef.Version != refs2[0].ObjectRef.Version {
		t.Errorf("generations = (%q, %q), want identical non-empty generation", refs1[0].ObjectRef.Version, refs2[0].ObjectRef.Version)
	}
	if store.Count() != 1 {
		t.Errorf("store.Count() = %d, want 1", store.Count())
	}
}

func TestOffloadRespectsCallerContextDeadline(t *testing.T) {
	store := NewMemoryBlobStore()
	off, err := New(store, Options{
		Bucket:         "ctx-bucket",
		MinBytes:       16,
		MaxObjectBytes: 512,
		Timeout:        10 * time.Second,
		Now:            func() time.Time { return fixedOffloadTime },
	})
	if err != nil {
		t.Fatal(err)
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if ref := off.OffloadQuarantine(cancelledCtx, "spans", []byte(strings.Repeat("Q", 64))); ref.URI != "" {
		t.Errorf("OffloadQuarantine with cancelled ctx returned %+v, want empty ObjectRef", ref)
	}
	sp := ptrace.NewSpan()
	sp.Attributes().PutStr("prompt", strings.Repeat("P", 64))
	if _, err := off.OffloadSpan(cancelledCtx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope()); !errors.Is(err, context.Canceled) {
		t.Errorf("OffloadSpan with cancelled ctx error = %v, want context.Canceled", err)
	}
}

func TestGCSBlobStoreUploadAndPreconditionPreservesGeneration(t *testing.T) {
	var mu sync.Mutex
	var uploadCalls, metaCalls int
	var gotPath, gotQuery, gotContentType string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/test-bucket/o":
			bodyBytes, _ := io.ReadAll(r.Body)
			mu.Lock()
			uploadCalls++
			calls := uploadCalls
			gotPath = r.URL.Path
			gotQuery = r.URL.RawQuery
			gotContentType = r.Header.Get("Content-Type")
			gotBody = bodyBytes
			mu.Unlock()
			if calls > 1 {
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = w.Write([]byte(`{"error":{"code":412,"message":"Precondition Failed"}}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"generation":"987654321"}`))

		case r.Method == http.MethodGet && r.URL.Path == "/storage/v1/b/test-bucket/o/otel-offload/spans/2026-10-11/abc":
			mu.Lock()
			metaCalls++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"generation":"987654321","size":"9"}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	store, err := NewGCSBlobStore(
		context.Background(),
		option.WithEndpoint(srv.URL),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("NewGCSBlobStore() error = %v", err)
	}
	defer func() { _ = store.Close() }()

	ver, err := store.WriteObject(context.Background(), "test-bucket", "otel-offload/spans/2026-10-11/abc", "text/plain", []byte("hello-gcs"))
	if err != nil {
		t.Fatalf("first WriteObject() error = %v", err)
	}
	if ver != "987654321" {
		t.Errorf("first version = %q, want 987654321", ver)
	}
	mu.Lock()
	snapPath := gotPath
	snapQuery := gotQuery
	snapContentType := gotContentType
	snapBody := append([]byte(nil), gotBody...)
	mu.Unlock()
	if snapPath != "/upload/storage/v1/b/test-bucket/o" {
		t.Errorf("request path = %q, want /upload/storage/v1/b/test-bucket/o", snapPath)
	}
	if !strings.Contains(snapQuery, "uploadType=media") || !strings.Contains(snapQuery, "ifGenerationMatch=0") || !strings.Contains(snapQuery, "name=otel-offload%2Fspans%2F2026-10-11%2Fabc") {
		t.Errorf("request query = %q, want uploadType=media, ifGenerationMatch=0, and escaped name", snapQuery)
	}
	if snapContentType != "text/plain" || string(snapBody) != "hello-gcs" {
		t.Errorf("content-type=%q body=%q", snapContentType, string(snapBody))
	}

	// Second upload of identical object receives 412 and fetches existing generation.
	ver2, err := store.WriteObject(context.Background(), "test-bucket", "otel-offload/spans/2026-10-11/abc", "text/plain", []byte("hello-gcs"))
	if err != nil {
		t.Fatalf("second WriteObject() error = %v", err)
	}
	mu.Lock()
	gotMetaCalls := metaCalls
	mu.Unlock()
	if ver2 != "987654321" || gotMetaCalls != 1 {
		t.Errorf("second version = %q (metaCalls=%d), want 987654321 and metaCalls=1", ver2, gotMetaCalls)
	}

	// Size mismatch on existing object returns error.
	if _, err := store.WriteObject(context.Background(), "test-bucket", "otel-offload/spans/2026-10-11/abc", "text/plain", []byte("different-length")); err == nil {
		t.Error("expected error when existing object size does not match upload size")
	}
}

type countingStore struct {
	mu      sync.Mutex
	calls   int
	objects map[string]string
	seq     int
	writeFn func(ctx context.Context, bucket, object, contentType string, data []byte) (string, error)
}

func (s *countingStore) WriteObject(ctx context.Context, bucket, object, contentType string, data []byte) (string, error) {
	if s.writeFn != nil {
		return s.writeFn(ctx, bucket, object, contentType, data)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.objects == nil {
		s.objects = make(map[string]string)
	}
	key := bucket + "/" + object
	if ver, ok := s.objects[key]; ok {
		return ver, nil
	}
	s.seq++
	ver := "gen-" + string(rune('0'+s.seq))
	s.objects[key] = ver
	return ver, nil
}

func TestOffloadIntraBatchAndCrossBatchDedupMetricsAndLRU(t *testing.T) {
	store := &countingStore{}
	var offloadPayloads atomic.Int64
	var offloadBytes atomic.Int64
	var dedupHits atomic.Int64

	off, err := New(store, Options{
		Bucket:         "dedup-bucket",
		MinBytes:       16,
		MaxObjectBytes: 8192,
		CacheSize:      2,
		Now:            func() time.Time { return fixedOffloadTime },
		OnOffload: func(payloads int, bytes int64, errClass string) {
			if errClass == "" {
				offloadPayloads.Add(int64(payloads))
				offloadBytes.Add(bytes)
			}
		},
		OnDedupHit: func() {
			dedupHits.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	payloadA := strings.Repeat("A", 1024)
	batchCtx := transform.WithBatchUploadCache(context.Background())
	for range 3 {
		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", payloadA)
		refs, err := off.OffloadSpan(batchCtx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil || len(refs) != 1 {
			t.Fatalf("OffloadSpan() = (%d, %v), want 1 ref", len(refs), err)
		}
	}

	if store.calls != 1 {
		t.Fatalf("intra-batch WriteObject calls = %d, want 1", store.calls)
	}
	if got := offloadPayloads.Load(); got != 1 {
		t.Fatalf("intra-batch OnOffload payloads = %d, want 1", got)
	}
	if got := offloadBytes.Load(); got != 1024 {
		t.Fatalf("intra-batch OnOffload bytes = %d, want 1024", got)
	}
	if got := dedupHits.Load(); got != 2 {
		t.Fatalf("intra-batch OnDedupHit = %d, want 2", got)
	}

	// Cross-batch cache hit with a fresh context.
	sp2 := ptrace.NewSpan()
	sp2.Attributes().PutStr("prompt", payloadA)
	if _, err := off.OffloadSpan(context.Background(), sp2, pcommon.NewResource(), pcommon.NewInstrumentationScope()); err != nil {
		t.Fatalf("cross-batch OffloadSpan() error = %v", err)
	}
	if store.calls != 1 {
		t.Fatalf("cross-batch WriteObject calls = %d, want 1 (served from LRU cache)", store.calls)
	}
	if got := offloadPayloads.Load(); got != 1 {
		t.Fatalf("cross-batch OnOffload payloads = %d, want 1", got)
	}
	if got := dedupHits.Load(); got != 3 {
		t.Fatalf("cross-batch OnDedupHit = %d, want 3", got)
	}

	// LRU eviction when CacheSize (2) is exceeded: insert B and C, evicting A.
	for _, ch := range []string{"B", "C"} {
		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", strings.Repeat(ch, 1024))
		if _, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope()); err != nil {
			t.Fatalf("OffloadSpan(%s) error = %v", ch, err)
		}
	}
	if store.calls != 3 {
		t.Fatalf("after inserting B and C, WriteObject calls = %d, want 3", store.calls)
	}

	// B is still cached; A was evicted and must re-upload.
	spB := ptrace.NewSpan()
	spB.Attributes().PutStr("prompt", strings.Repeat("B", 1024))
	if _, err := off.OffloadSpan(context.Background(), spB, pcommon.NewResource(), pcommon.NewInstrumentationScope()); err != nil {
		t.Fatalf("OffloadSpan(B again) error = %v", err)
	}
	if store.calls != 3 {
		t.Fatalf("WriteObject calls after cached B = %d, want 3", store.calls)
	}

	spA := ptrace.NewSpan()
	spA.Attributes().PutStr("prompt", payloadA)
	if _, err := off.OffloadSpan(context.Background(), spA, pcommon.NewResource(), pcommon.NewInstrumentationScope()); err != nil {
		t.Fatalf("OffloadSpan(evicted A) error = %v", err)
	}
	if store.calls != 4 {
		t.Fatalf("WriteObject calls after evicted A = %d, want 4", store.calls)
	}
}

func TestBatchUploadCacheWaiterCancellationDoesNotFailFollowers(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	startedOnce := sync.OnceFunc(func() { close(started) })
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var writeCalls atomic.Int32
	store := &countingStore{
		writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (string, error) {
			writeCalls.Add(1)
			startedOnce()
			select {
			case <-release:
				return "gen-shared", nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		},
	}

	off, err := New(store, Options{
		Bucket:         "shared-bucket",
		MinBytes:       16,
		MaxObjectBytes: 8192,
		Now:            func() time.Time { return fixedOffloadTime },
	})
	if err != nil {
		t.Fatal(err)
	}

	sharedCtx := transform.WithBatchUploadCache(context.Background())
	waiter1Ctx, cancel1 := context.WithCancel(sharedCtx)
	defer cancel1()
	waiter2Ctx := sharedCtx

	payload := strings.Repeat("Z", 128)
	errCh1 := make(chan error, 1)
	waiter1Drained := false
	go func() {
		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("k", payload)
		_, err := off.OffloadSpan(waiter1Ctx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		errCh1 <- err
	}()
	defer func() {
		cancel1()
		unblock()
		if !waiter1Drained {
			drainOffloadValue(t, errCh1, offloadTestWaitTimeout, "waiter1 OffloadSpan")
		}
	}()

	awaitOffloadSignal(t, started, offloadTestWaitTimeout, "leader upload start")

	waiter2Started := make(chan struct{})
	errCh2 := make(chan error, 1)
	waiter2Drained := false
	go func() {
		close(waiter2Started)
		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("k", payload)
		_, err := off.OffloadSpan(waiter2Ctx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		errCh2 <- err
	}()
	defer func() {
		unblock()
		if !waiter2Drained {
			drainOffloadValue(t, errCh2, offloadTestWaitTimeout, "waiter2 OffloadSpan")
		}
	}()

	awaitOffloadSignal(t, waiter2Started, offloadTestWaitTimeout, "waiter2 launch")
	// Yield once before canceling waiter1 while the leader upload is still in
	// flight; asserting writeCalls == 1 below catches a canceled leader even if
	// waiter2 arrives after cancel1.
	runtime.Gosched()
	cancel1()

	err1 := awaitOffloadValue(t, errCh1, offloadTestWaitTimeout, "waiter1 cancellation result")
	waiter1Drained = true
	if !errors.Is(err1, context.Canceled) {
		t.Fatalf("waiter1 error = %v, want context.Canceled", err1)
	}

	unblock()
	err2 := awaitOffloadValue(t, errCh2, offloadTestWaitTimeout, "waiter2 shared upload result")
	waiter2Drained = true
	if err2 != nil {
		t.Fatalf("waiter2 error = %v, want nil (detached leader context must finish)", err2)
	}
	if got := writeCalls.Load(); got != 1 {
		t.Fatalf("writeFn calls = %d, want 1 (shared leader upload must not restart after waiter1 cancels)", got)
	}
}

type blockingMetaStore struct {
	uploads atomic.Int32
	writeFn func(ctx context.Context, bucket, object, contentType string, data []byte) (ObjectMetadata, error)
}

func (s *blockingMetaStore) WriteObject(ctx context.Context, bucket, object, contentType string, data []byte) (string, error) {
	meta, err := s.WriteObjectWithMetadata(ctx, bucket, object, contentType, data)
	return meta.Version, err
}

func (s *blockingMetaStore) WriteObjectWithMetadata(ctx context.Context, bucket, object, contentType string, data []byte) (ObjectMetadata, error) {
	s.uploads.Add(1)
	return s.writeFn(ctx, bucket, object, contentType, data)
}

func TestBatchUploadCacheWaiterTightDeadlineDoesNotFailFollowers(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	startedOnce := sync.OnceFunc(func() { close(started) })
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var leaderDeadline atomic.Value
	store := &blockingMetaStore{
		writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (ObjectMetadata, error) {
			if dl, ok := ctx.Deadline(); ok {
				leaderDeadline.Store(dl)
			}
			startedOnce()
			select {
			case <-release:
				return ObjectMetadata{
					Version:       "gen-meta-42",
					UpdatedMicros: 1700000000123456,
				}, nil
			case <-ctx.Done():
				return ObjectMetadata{}, ctx.Err()
			}
		},
	}

	off, err := New(store, Options{
		Bucket:         "shared-bucket",
		MinBytes:       16,
		MaxObjectBytes: 8192,
		Timeout:        2 * time.Second,
		Now:            func() time.Time { return fixedOffloadTime },
	})
	if err != nil {
		t.Fatal(err)
	}

	sharedCtx := transform.WithBatchUploadCache(context.Background())
	waiter1Ctx, cancel1 := context.WithTimeout(sharedCtx, 100*time.Millisecond)
	defer cancel1()
	waiter1DL, _ := waiter1Ctx.Deadline()

	waiter2Ctx, cancel2 := context.WithTimeout(sharedCtx, 2*time.Second)
	defer cancel2()

	payload := strings.Repeat("Q", 128)
	errCh1 := make(chan error, 1)
	waiter1Drained := false
	go func() {
		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("k", payload)
		_, err := off.OffloadSpan(waiter1Ctx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		errCh1 <- err
	}()
	defer func() {
		cancel1()
		unblock()
		if !waiter1Drained {
			drainOffloadValue(t, errCh1, offloadTestWaitTimeout, "waiter1 OffloadSpan")
		}
	}()

	awaitOffloadSignal(t, started, 2*time.Second, "leader upload start")

	type waiter2Res struct {
		refs []transform.PayloadRef
		err  error
	}
	resCh2 := make(chan waiter2Res, 1)
	waiter2Drained := false
	go func() {
		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("k", payload)
		refs, err := off.OffloadSpan(waiter2Ctx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		resCh2 <- waiter2Res{refs: refs, err: err}
	}()
	defer func() {
		cancel2()
		unblock()
		if !waiter2Drained {
			drainOffloadValue(t, resCh2, offloadTestWaitTimeout, "waiter2 OffloadSpan")
		}
	}()

	// Wait for waiter 1's tight 100ms deadline to expire while the shared upload
	// is still blocked in flight.
	err1 := awaitOffloadValue(t, errCh1, 2*time.Second, "waiter1 100ms deadline expiry")
	waiter1Drained = true
	if !errors.Is(err1, context.DeadlineExceeded) {
		t.Fatalf("waiter1 error = %v, want context.DeadlineExceeded", err1)
	}

	gotDL, ok := leaderDeadline.Load().(time.Time)
	if !ok || !gotDL.After(waiter1DL.Add(500*time.Millisecond)) {
		t.Fatalf("leader upload deadline = %v (ok=%v), want decoupled from waiter1 deadline %v", gotDL, ok, waiter1DL)
	}

	// Simulate an upload completing after waiter 1 has already timed out.
	unblock()

	res2 := awaitOffloadValue(t, resCh2, 2*time.Second, "waiter2 completed upload result")
	waiter2Drained = true
	if res2.err != nil {
		t.Fatalf("waiter2 error = %v, want nil", res2.err)
	}
	if len(res2.refs) != 1 {
		t.Fatalf("waiter2 refs len = %d, want 1", len(res2.refs))
	}
	if res2.refs[0].ObjectRef.Version != "gen-meta-42" || !strings.Contains(res2.refs[0].ObjectRef.Details, `"updated":1700000000123456`) {
		t.Fatalf("waiter2 ref = %+v, want Version=gen-meta-42 and updated=1700000000123456 in Details", res2.refs[0])
	}

	if got := store.uploads.Load(); got != 1 {
		t.Fatalf("store uploads = %d, want 1", got)
	}
}

func TestOffloaderUploadDeadlineBounds(t *testing.T) {
	t.Run("shared_leader_still_bounded_by_offloader_timeout", func(t *testing.T) {
		store := &blockingMetaStore{
			writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (ObjectMetadata, error) {
				<-ctx.Done()
				return ObjectMetadata{}, ctx.Err()
			},
		}
		off, err := New(store, Options{
			Bucket:         "shared-bucket",
			MinBytes:       16,
			MaxObjectBytes: 8192,
			Timeout:        50 * time.Millisecond,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatal(err)
		}
		sharedCtx := transform.WithBatchUploadCache(context.Background())
		ctx, cancel := context.WithTimeout(sharedCtx, 2*time.Second)
		defer cancel()

		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("k", strings.Repeat("T", 128))
		start := time.Now()
		_, err = off.OffloadSpan(ctx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("OffloadSpan() = %v, want context.DeadlineExceeded from o.timeout", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("OffloadSpan() took %v, expected prompt o.timeout expiry", elapsed)
		}
	})

	t.Run("unshared_upload_still_respects_caller_tighter_deadline", func(t *testing.T) {
		store := &blockingMetaStore{
			writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (ObjectMetadata, error) {
				<-ctx.Done()
				return ObjectMetadata{}, ctx.Err()
			},
		}
		off, err := New(store, Options{
			Bucket:         "shared-bucket",
			MinBytes:       16,
			MaxObjectBytes: 8192,
			Timeout:        2 * time.Second,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatal(err)
		}
		// Direct upload without BatchUploadCache passes caller ctx as leaderCtx.
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err = off.upload(ctx, "spans", "text/plain", []byte(strings.Repeat("U", 128)), "k", "")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("upload() = %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("upload() took %v, expected prompt 50ms caller deadline", elapsed)
		}
		if got := store.uploads.Load(); got != 1 {
			t.Fatalf("store uploads = %d, want 1 (caller deadline should abort inside WriteObjectWithMetadata)", got)
		}
	})

	t.Run("zero_timeout_struct_falls_back_to_defaultTimeout", func(t *testing.T) {
		var sawDeadline time.Time
		store := &blockingMetaStore{
			writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (ObjectMetadata, error) {
				sawDeadline, _ = ctx.Deadline()
				return ObjectMetadata{Version: "v1"}, nil
			},
		}
		off := &Offloader{
			store:          store,
			bucket:         "shared-bucket",
			minBytes:       16,
			maxObjectBytes: 8192,
			maxConcurrency: 1,
			cache:          newGenerationCache(16),
			timeout:        0,
			now:            func() time.Time { return fixedOffloadTime },
		}
		ctx := transform.WithBatchUploadCache(context.Background())
		if _, err := off.upload(ctx, "spans", "text/plain", []byte(strings.Repeat("D", 128)), "k", ""); err != nil {
			t.Fatalf("upload() with zero timeout failed: %v", err)
		}
		remaining := time.Until(sawDeadline)
		if remaining < defaultTimeout-2*time.Second || remaining > defaultTimeout+time.Second {
			t.Fatalf("leader deadline remaining = %v, want near defaultTimeout (%v)", remaining, defaultTimeout)
		}
	})

	t.Run("exported_apis_honor_caller_deadline_and_release_semaphore", func(t *testing.T) {
		type apiCase struct {
			name string
			run  func(ctx context.Context, off *Offloader) error
		}
		cases := []apiCase{
			{
				name: "OffloadSpan_single_candidate",
				run: func(ctx context.Context, off *Offloader) error {
					sp := ptrace.NewSpan()
					sp.Attributes().PutStr("k", strings.Repeat("A", 128))
					_, err := off.OffloadSpan(ctx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					return err
				},
			},
			{
				name: "OffloadSpan_multi_candidate",
				run: func(ctx context.Context, off *Offloader) error {
					sp := ptrace.NewSpan()
					sp.Attributes().PutStr("k1", strings.Repeat("B", 128))
					sp.Attributes().PutStr("k2", strings.Repeat("C", 128))
					_, err := off.OffloadSpan(ctx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					return err
				},
			},
			{
				name: "OffloadLog_single_candidate",
				run: func(ctx context.Context, off *Offloader) error {
					lr := plog.NewLogRecord()
					lr.Body().SetStr(strings.Repeat("D", 128))
					_, err := off.OffloadLog(ctx, lr, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					return err
				},
			},
			{
				name: "OffloadLog_multi_candidate",
				run: func(ctx context.Context, off *Offloader) error {
					lr := plog.NewLogRecord()
					lr.Body().SetStr(strings.Repeat("E", 128))
					lr.Attributes().PutStr("extra", strings.Repeat("F", 128))
					_, err := off.OffloadLog(ctx, lr, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					return err
				},
			},
			{
				name: "OffloadQuarantine",
				run: func(ctx context.Context, off *Offloader) error {
					ref := off.OffloadQuarantine(ctx, "spans", []byte(strings.Repeat("G", 128)))
					if ref.URI != "" {
						return fmt.Errorf("unexpected quarantine URI %q", ref.URI)
					}
					return context.DeadlineExceeded
				},
			},
			{
				name: "per_batch_WithBatchUploadCache",
				run: func(ctx context.Context, off *Offloader) error {
					batchCtx := transform.WithBatchUploadCache(ctx)
					sp := ptrace.NewSpan()
					sp.Attributes().PutStr("k", strings.Repeat("H", 128))
					_, err := off.OffloadSpan(batchCtx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					return err
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var blockFirst atomic.Bool
				blockFirst.Store(true)
				storeAborted := make(chan error, 4)

				store := &blockingMetaStore{
					writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (ObjectMetadata, error) {
						if blockFirst.Load() {
							<-ctx.Done()
							storeAborted <- ctx.Err()
							return ObjectMetadata{}, ctx.Err()
						}
						return ObjectMetadata{Version: "recovered-gen"}, nil
					},
				}
				off, err := New(store, Options{
					Bucket:         "shared-bucket",
					MinBytes:       16,
					MaxObjectBytes: 8192,
					MaxConcurrency: 1, // Single semaphore slot: proves zero starvation on follow-up!
					Timeout:        10 * time.Second,
					Now:            func() time.Time { return fixedOffloadTime },
				})
				if err != nil {
					t.Fatal(err)
				}

				tightCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				defer cancel()

				start := time.Now()
				err = tc.run(tightCtx, off)
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("%s error = %v, want context.DeadlineExceeded", tc.name, err)
				}
				if elapsed := time.Since(start); elapsed > time.Second {
					t.Fatalf("%s took %v, expected prompt ~50ms expiry", tc.name, elapsed)
				}

				// The underlying store upload must abort promptly at the caller's ~50ms
				// deadline rather than running for the full 10s offload timeout.
				storeErr := awaitOffloadValue(t, storeAborted, time.Second, fmt.Sprintf("%s store upload abort at caller 50ms deadline (semaphore starvation)", tc.name))
				if !errors.Is(storeErr, context.DeadlineExceeded) {
					t.Fatalf("store ctx err = %v, want context.DeadlineExceeded", storeErr)
				}

				// Immediately run a follow-up upload on the single-slot semaphore.
				// If the timed-out leader had held o.sem for 10s, this would time out.
				blockFirst.Store(false)
				followCtx, followCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				defer followCancel()
				sp2 := ptrace.NewSpan()
				sp2.Attributes().PutStr("next", strings.Repeat("Z", 128))
				refs, err := off.OffloadSpan(followCtx, sp2, pcommon.NewResource(), pcommon.NewInstrumentationScope())
				if err != nil || len(refs) != 1 || refs[0].ObjectRef.Version != "recovered-gen" {
					t.Fatalf("follow-up OffloadSpan after timed-out %s = (%+v, %v), want immediate recovery", tc.name, refs, err)
				}
			})
		}
	})

	t.Run("content_type_fallback_respects_caller_deadline_before_second_upload", func(t *testing.T) {
		store := &blockingMetaStore{
			writeFn: func(uploadCtx context.Context, _, _, _ string, _ []byte) (ObjectMetadata, error) {
				// Wait for the caller's deadline to expire before returning
				// errObjectContentTypeMismatch, which would trigger a second
				// (.txt) upload if the loop did not re-check ctx.
				<-uploadCtx.Done()
				return ObjectMetadata{}, errObjectContentTypeMismatch
			},
		}
		off, err := New(store, Options{
			Bucket:         "shared-bucket",
			MinBytes:       16,
			MaxObjectBytes: 8192,
			Timeout:        2 * time.Second,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()

		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("k", strings.Repeat("F", 128))
		_, err = off.OffloadSpan(ctx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("OffloadSpan() error = %v, want context.DeadlineExceeded", err)
		}
		if got := store.uploads.Load(); got != 1 {
			t.Fatalf("store uploads = %d, want 1 (must not start .txt fallback after caller deadline expired)", got)
		}
	})

	t.Run("exported_apis_honor_explicit_cancel_and_release_semaphore", func(t *testing.T) {
		type apiCase struct {
			name string
			run  func(ctx context.Context, off *Offloader) error
		}
		cases := []apiCase{
			{
				name: "OffloadSpan_single_candidate",
				run: func(ctx context.Context, off *Offloader) error {
					sp := ptrace.NewSpan()
					sp.Attributes().PutStr("k", strings.Repeat("A", 128))
					_, err := off.OffloadSpan(ctx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					return err
				},
			},
			{
				name: "OffloadSpan_multi_candidate",
				run: func(ctx context.Context, off *Offloader) error {
					sp := ptrace.NewSpan()
					sp.Attributes().PutStr("k1", strings.Repeat("B", 128))
					sp.Attributes().PutStr("k2", strings.Repeat("C", 128))
					_, err := off.OffloadSpan(ctx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					return err
				},
			},
			{
				name: "OffloadLog_single_candidate",
				run: func(ctx context.Context, off *Offloader) error {
					lr := plog.NewLogRecord()
					lr.Body().SetStr(strings.Repeat("D", 128))
					_, err := off.OffloadLog(ctx, lr, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					return err
				},
			},
			{
				name: "OffloadLog_multi_candidate",
				run: func(ctx context.Context, off *Offloader) error {
					lr := plog.NewLogRecord()
					lr.Body().SetStr(strings.Repeat("E", 128))
					lr.Attributes().PutStr("extra", strings.Repeat("F", 128))
					_, err := off.OffloadLog(ctx, lr, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					return err
				},
			},
			{
				name: "OffloadQuarantine",
				run: func(ctx context.Context, off *Offloader) error {
					ref := off.OffloadQuarantine(ctx, "spans", []byte(strings.Repeat("G", 128)))
					if ref.URI != "" {
						return fmt.Errorf("unexpected quarantine URI %q", ref.URI)
					}
					return context.Canceled
				},
			},
			{
				name: "per_batch_WithBatchUploadCache",
				run: func(ctx context.Context, off *Offloader) error {
					batchCtx := transform.WithBatchUploadCache(ctx)
					sp := ptrace.NewSpan()
					sp.Attributes().PutStr("k", strings.Repeat("H", 128))
					_, err := off.OffloadSpan(batchCtx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					return err
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var blockFirst atomic.Bool
				blockFirst.Store(true)
				entered := make(chan struct{})
				var enteredOnce sync.Once
				storeAborted := make(chan error, 4)

				store := &blockingMetaStore{
					writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (ObjectMetadata, error) {
						if blockFirst.Load() {
							enteredOnce.Do(func() { close(entered) })
							<-ctx.Done()
							storeAborted <- ctx.Err()
							return ObjectMetadata{}, ctx.Err()
						}
						return ObjectMetadata{Version: "recovered-after-cancel"}, nil
					},
				}
				off, err := New(store, Options{
					Bucket:         "shared-bucket",
					MinBytes:       16,
					MaxObjectBytes: 8192,
					MaxConcurrency: 1,
					Timeout:        10 * time.Second,
					Now:            func() time.Time { return fixedOffloadTime },
				})
				if err != nil {
					t.Fatal(err)
				}

				cancelCtx, cancel := context.WithCancel(context.Background())
				defer cancel()

				done := make(chan error, 1)
				doneDrained := false
				go func() {
					done <- tc.run(cancelCtx, off)
				}()
				defer func() {
					cancel()
					if !doneDrained {
						drainOffloadValue(t, done, offloadTestWaitTimeout, fmt.Sprintf("%s canceled run", tc.name))
					}
				}()

				awaitOffloadSignal(t, entered, time.Second, fmt.Sprintf("%s store upload entry", tc.name))
				cancel()

				err = awaitOffloadValue(t, done, time.Second, fmt.Sprintf("%s return after explicit cancel", tc.name))
				doneDrained = true
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("%s error = %v, want context.Canceled", tc.name, err)
				}

				storeErr := awaitOffloadValue(t, storeAborted, time.Second, fmt.Sprintf("%s store upload abort after explicit cancel", tc.name))
				if !errors.Is(storeErr, context.Canceled) {
					t.Fatalf("store ctx err = %v, want context.Canceled", storeErr)
				}

				blockFirst.Store(false)
				followCtx, followCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				defer followCancel()
				sp2 := ptrace.NewSpan()
				sp2.Attributes().PutStr("next", strings.Repeat("Z", 128))
				refs, err := off.OffloadSpan(followCtx, sp2, pcommon.NewResource(), pcommon.NewInstrumentationScope())
				if err != nil || len(refs) != 1 || refs[0].ObjectRef.Version != "recovered-after-cancel" {
					t.Fatalf("follow-up OffloadSpan after canceled %s = (%+v, %v), want immediate recovery", tc.name, refs, err)
				}
			})
		}
	})

	t.Run("expired_deadline_skips_now_and_upload_work", func(t *testing.T) {
		var nowCalls atomic.Int32
		store := &blockingMetaStore{
			writeFn: func(context.Context, string, string, string, []byte) (ObjectMetadata, error) {
				return ObjectMetadata{Version: "unexpected"}, nil
			},
		}
		off, err := New(store, Options{
			Bucket:         "shared-bucket",
			MinBytes:       16,
			MaxObjectBytes: 8192,
			Now: func() time.Time {
				nowCalls.Add(1)
				return fixedOffloadTime
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		// Past-deadline context whose Err() is still nil simulates timer lag.
		expiredCtx := pastDeadlineNilErrContext{Context: context.Background()}
		_, err = off.upload(expiredCtx, "spans", "text/plain", []byte(strings.Repeat("E", 128)), "k", "")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("upload() error = %v, want context.DeadlineExceeded", err)
		}
		if got := nowCalls.Load(); got != 0 {
			t.Fatalf("Now() calls = %d, want 0 (expired deadline must exit before hashing/Now)", got)
		}
		if got := store.uploads.Load(); got != 0 {
			t.Fatalf("store uploads = %d, want 0", got)
		}
	})
}

type pastDeadlineNilErrContext struct {
	context.Context
}

func (pastDeadlineNilErrContext) Deadline() (time.Time, bool) {
	return time.Now().Add(-time.Second), true
}

func (pastDeadlineNilErrContext) Err() error { return nil }

func TestGCSHTTPErrorAndClassifyOffloadError(t *testing.T) {
	cases := []struct {
		err      error
		wantCode string
		wantPerm bool
		wantOp   ErrorOperation
	}{
		{&GCSHTTPError{StatusCode: 299, Status: "299 Non-Redirect"}, "unknown", false, OpUnknown},
		{&GCSHTTPError{StatusCode: http.StatusMultipleChoices, Status: "300 Multiple Choices"}, "invalid_argument", true, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusMovedPermanently, Status: "301 Moved Permanently", Operation: OpUpload}, "invalid_argument", true, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusFound, Status: "302 Found", Operation: OpMetadataGet}, "invalid_argument", true, OpMetadataGet},
		{&GCSHTTPError{StatusCode: http.StatusSeeOther, Status: "303 See Other"}, "invalid_argument", true, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusTemporaryRedirect, Status: "307 Temporary Redirect", Operation: OpUpload}, "invalid_argument", true, OpUpload},
		{fmt.Errorf("GCS metadata lookup after HTTP 412: %w", &GCSHTTPError{StatusCode: http.StatusTemporaryRedirect, Status: "307 Temporary Redirect", Operation: OpMetadataGet}), "invalid_argument", true, OpMetadataGet},
		{&GCSHTTPError{StatusCode: http.StatusPermanentRedirect, Status: "308 Permanent Redirect", Operation: OpMetadataGet}, "invalid_argument", true, OpMetadataGet},
		{&GCSHTTPError{StatusCode: 399, Status: "399 Redirect"}, "invalid_argument", true, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusBadRequest, Status: "400 Bad Request"}, "http_400", true, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusUnauthorized, Status: "401 Unauthorized"}, "http_401", false, OpUpload},
		{fmt.Errorf("GCS metadata lookup after HTTP 412: %w", &GCSHTTPError{StatusCode: http.StatusUnauthorized, Status: "401 Unauthorized", Operation: OpMetadataGet}), "http_401", false, OpMetadataGet},
		{fmt.Errorf("GCS metadata lookup after HTTP 412: %w", &GCSHTTPError{StatusCode: http.StatusForbidden, Status: "403 Forbidden", Operation: OpMetadataGet}), "http_403", true, OpMetadataGet},
		{(*GCSHTTPError)(nil), "unknown", false, OpUnknown},
		{&GCSHTTPError{StatusCode: http.StatusForbidden, Status: "403 Forbidden", Body: "access denied"}, "http_403", true, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusNotFound, Status: "404 Not Found"}, "http_404", true, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusNotFound, Status: "404 Not Found", Operation: OpUpload}, "http_404", true, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusNotFound, Status: "404 Not Found", Operation: OpMetadataGet}, "http_404", true, OpMetadataGet},
		{fmt.Errorf("GCS metadata lookup after HTTP 412: %w", &GCSHTTPError{StatusCode: http.StatusNotFound, Status: "404 Not Found", Operation: OpMetadataGet}), "http_404", true, OpMetadataGet},
		{&GCSHTTPError{StatusCode: http.StatusRequestTimeout, Status: "408 Request Timeout"}, "http_408", false, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusPreconditionFailed, Status: "412 Precondition Failed", Operation: OpUpload}, "http_4xx", true, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusTooManyRequests, Status: "429 Too Many Requests"}, "http_429", false, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusUnprocessableEntity, Status: "422 Unprocessable"}, "http_4xx", true, OpUpload},
		{&GCSHTTPError{StatusCode: http.StatusServiceUnavailable, Status: "503 Service Unavailable"}, "http_5xx", false, OpUpload},
		{errObjectContentTypeMismatch, "content_type_mismatch", true, OpMetadataGet},
		{fmt.Errorf("wrapped: %w", errObjectContentTypeMismatch), "content_type_mismatch", true, OpMetadataGet},
		{&ObjectMD5MismatchError{Object: "otel-offload/spans/2026-10-11/abc", StoreMD5: "1111", LocalMD5: "2222"}, "md5_mismatch", true, OpUpload},
		{fmt.Errorf("wrapped: %w", &ObjectMD5MismatchError{Object: "otel-offload/spans/2026-10-11/abc", StoreMD5: "1111", LocalMD5: "2222"}), "md5_mismatch", true, OpUpload},
		{&ObjectMD5MismatchError{Object: "otel-offload/spans/2026-10-11/abc", StoreMD5: "1111", LocalMD5: "2222", Operation: OpMetadataGet}, "md5_mismatch", true, OpMetadataGet},
		{fmt.Errorf("wrapped: %w", &ObjectMD5MismatchError{Object: "otel-offload/spans/2026-10-11/abc", StoreMD5: "1111", LocalMD5: "2222", Operation: OpMetadataGet}), "md5_mismatch", true, OpMetadataGet},
		{(*ObjectMD5MismatchError)(nil), "unknown", false, OpUnknown},
		{errObjectMD5Mismatch, "md5_mismatch", true, OpUpload},
		{&ObjectSizeMismatchError{Object: "otel-offload/spans/2026-10-11/abc", StoreSize: 128, LocalSize: 64}, "size_mismatch", true, OpMetadataGet},
		{fmt.Errorf("wrapped: %w", &ObjectSizeMismatchError{Object: "otel-offload/spans/2026-10-11/abc", StoreSize: 128, LocalSize: 64}), "size_mismatch", true, OpMetadataGet},
		{(*ObjectSizeMismatchError)(nil), "unknown", false, OpUnknown},
		{errObjectSizeMismatch, "size_mismatch", true, OpMetadataGet},
		{context.Canceled, "request_canceled", false, OpUnknown},
		{context.DeadlineExceeded, "request_canceled", false, OpUnknown},
		{errors.New("socket reset"), "unknown", false, OpUnknown},
	}

	for _, tc := range cases {
		gotCode, gotPerm := ClassifyOffloadError(tc.err)
		if gotCode != tc.wantCode || gotPerm != tc.wantPerm {
			t.Errorf("ClassifyOffloadError(%v) = (%q, %v), want (%q, %v)",
				tc.err, gotCode, gotPerm, tc.wantCode, tc.wantPerm)
		}
		gotFailCode, gotFailPerm, gotOp := ClassifyOffloadFailure(tc.err)
		if gotFailCode != tc.wantCode || gotFailPerm != tc.wantPerm || gotOp != tc.wantOp {
			t.Errorf("ClassifyOffloadFailure(%v) = (%q, %v, %q), want (%q, %v, %q)",
				tc.err, gotFailCode, gotFailPerm, gotOp, tc.wantCode, tc.wantPerm, tc.wantOp)
		}
		if IsPermanentOffloadError(tc.err) != tc.wantPerm {
			t.Errorf("IsPermanentOffloadError(%v) = %v, want %v", tc.err, !tc.wantPerm, tc.wantPerm)
		}
	}
	if msg := (*GCSHTTPError)(nil).Error(); msg == "" {
		t.Error("(*GCSHTTPError)(nil).Error() returned empty string")
	}
}

func TestGCSBlobStoreRefused3xxRedirectClassifiedPermanent(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	t.Run("upload_307_redirect", func(t *testing.T) {
		var targetHits atomic.Int32
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"generation":"99"}`)
		}))
		defer targetSrv.Close()

		redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusTemporaryRedirect)
		}))
		defer redirectSrv.Close()

		store, err := NewGCSBlobStore(
			t.Context(),
			option.WithEndpoint(redirectSrv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		_, err = store.WriteObjectWithMetadata(t.Context(), "test-bucket", "otel-offload/obj", "text/plain", []byte("payload"))
		if err == nil {
			t.Fatal("WriteObjectWithMetadata() error = nil, want refused 307 error")
		}
		if hits := targetHits.Load(); hits != 0 {
			t.Fatalf("redirect target received %d request(s), want 0", hits)
		}
		var httpErr *GCSHTTPError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusTemporaryRedirect || httpErr.Operation != OpUpload {
			t.Fatalf("WriteObjectWithMetadata() err = %v, want *GCSHTTPError{StatusCode:307, Operation:upload}", err)
		}
		if code, perm, op := ClassifyOffloadFailure(err); code != "invalid_argument" || !perm || op != OpUpload {
			t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), want (\"invalid_argument\", true, %q)", err, code, perm, op, OpUpload)
		}
		if code, perm := ClassifyOffloadError(err); code != "invalid_argument" || !perm {
			t.Fatalf("ClassifyOffloadError(%v) = (%q, %v), want (\"invalid_argument\", true)", err, code, perm)
		}
		if !IsPermanentOffloadError(err) {
			t.Fatalf("IsPermanentOffloadError(%v) = false, want true", err)
		}
	})

	t.Run("metadata_get_after_412_307_redirect", func(t *testing.T) {
		var targetHits atomic.Int32
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"generation":"99"}`)
		}))
		defer targetSrv.Close()

		redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = io.WriteString(w, `{"error":{"code":412}}`)
				return
			}
			http.Redirect(w, r, targetSrv.URL+"/steal-meta", http.StatusTemporaryRedirect)
		}))
		defer redirectSrv.Close()

		store, err := NewGCSBlobStore(
			t.Context(),
			option.WithEndpoint(redirectSrv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		_, err = store.WriteObjectWithMetadata(t.Context(), "test-bucket", "otel-offload/obj", "text/plain", []byte("payload"))
		if err == nil {
			t.Fatal("WriteObjectWithMetadata() error = nil, want refused 307 metadata lookup error")
		}
		if hits := targetHits.Load(); hits != 0 {
			t.Fatalf("redirect target received %d request(s), want 0", hits)
		}
		var httpErr *GCSHTTPError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusTemporaryRedirect || httpErr.Operation != OpMetadataGet {
			t.Fatalf("WriteObjectWithMetadata() err = %v, want *GCSHTTPError{StatusCode:307, Operation:metadata_get}", err)
		}
		if code, perm, op := ClassifyOffloadFailure(err); code != "invalid_argument" || !perm || op != OpMetadataGet {
			t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), want (\"invalid_argument\", true, %q)", err, code, perm, op, OpMetadataGet)
		}
		if code, perm := ClassifyOffloadError(err); code != "invalid_argument" || !perm {
			t.Fatalf("ClassifyOffloadError(%v) = (%q, %v), want (\"invalid_argument\", true)", err, code, perm)
		}
		if !IsPermanentOffloadError(err) {
			t.Fatalf("IsPermanentOffloadError(%v) = false, want true", err)
		}
	})
}

func TestSequentialOffloadDoesNotMutateRecordOnSubsequentFailure(t *testing.T) {
	var calls int
	store := &countingStore{
		writeFn: func(_ context.Context, _, _, _ string, _ []byte) (string, error) {
			calls++
			if calls == 2 {
				return "", &GCSHTTPError{StatusCode: http.StatusServiceUnavailable, Status: "503 Service Unavailable"}
			}
			return "gen-1", nil
		},
	}

	off, err := New(store, Options{
		Bucket:         "seq-bucket",
		MinBytes:       16,
		MaxObjectBytes: 8192,
		MaxConcurrency: 1,
		Now:            func() time.Time { return fixedOffloadTime },
	})
	if err != nil {
		t.Fatal(err)
	}

	sp := ptrace.NewSpan()
	sp.Attributes().PutStr("a.first", strings.Repeat("A", 64))
	sp.Attributes().PutStr("b.second", strings.Repeat("B", 64))

	if _, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope()); err == nil {
		t.Fatal("expected OffloadSpan error when second sequential upload fails")
	}
	v0, ok0 := sp.Attributes().Get("a.first")
	if !ok0 || v0.Str() != strings.Repeat("A", 64) {
		t.Fatalf("first candidate mutated despite second upload failing: got %q", v0.Str())
	}
	v1, ok1 := sp.Attributes().Get("b.second")
	if !ok1 || v1.Str() != strings.Repeat("B", 64) {
		t.Fatalf("second candidate mutated on failed upload: got %q", v1.Str())
	}
}

func TestOffloadStringAndBytesWithIdenticalPayloadPreserveDistinctContentTypes(t *testing.T) {
	const bucket = "ct-bucket"
	payloadStr := strings.Repeat("A", 64)
	payloadBytes := []byte(payloadStr)

	assertRefsMatchStore := func(t *testing.T, store *MemoryBlobStore, refs []transform.PayloadRef) {
		t.Helper()
		const prefix = "gs://" + bucket + "/"
		for _, ref := range refs {
			key, ok := strings.CutPrefix(ref.ObjectRef.URI, prefix)
			if !ok {
				t.Fatalf("ref URI %q missing prefix %q", ref.ObjectRef.URI, prefix)
			}
			obj, found := store.Get(bucket, key)
			if !found {
				t.Fatalf("store missing object %q for %s", key, ref.AttributePath)
			}
			if obj.ContentType != ref.MIMEType {
				t.Errorf("%s: stored ContentType = %q, want ref.MIMEType %q", ref.AttributePath, obj.ContentType, ref.MIMEType)
			}
			var details struct {
				GCSMetadata struct {
					ContentType string `json:"content_type"`
				} `json:"gcs_metadata"`
			}
			if err := json.Unmarshal([]byte(ref.ObjectRef.Details), &details); err != nil {
				t.Fatalf("%s: unmarshal Details %q: %v", ref.AttributePath, ref.ObjectRef.Details, err)
			}
			if details.GCSMetadata.ContentType != ref.MIMEType || details.GCSMetadata.ContentType != obj.ContentType {
				t.Errorf("%s: gcs_metadata.content_type = %q, ref.MIMEType = %q, stored = %q",
					ref.AttributePath, details.GCSMetadata.ContentType, ref.MIMEType, obj.ContentType)
			}
		}
	}

	for _, tc := range []struct {
		name           string
		firstBytes     bool
		maxConcurrency int
	}{
		{name: "sequential string then bytes", firstBytes: false, maxConcurrency: 1},
		{name: "sequential bytes then string", firstBytes: true, maxConcurrency: 1},
		{name: "concurrent string and bytes", firstBytes: false, maxConcurrency: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMemoryBlobStore()
			off, err := New(store, Options{
				Bucket:         bucket,
				MinBytes:       16,
				MaxObjectBytes: 512,
				MaxConcurrency: tc.maxConcurrency,
				CacheSize:      16,
				Now:            func() time.Time { return fixedOffloadTime },
			})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			sp := ptrace.NewSpan()
			if tc.firstBytes {
				sp.Attributes().PutEmptyBytes("a_bytes").FromRaw(payloadBytes)
				sp.Attributes().PutStr("z_str", payloadStr)
			} else {
				sp.Attributes().PutStr("a_str", payloadStr)
				sp.Attributes().PutEmptyBytes("z_bytes").FromRaw(payloadBytes)
			}
			refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
			if err != nil {
				t.Fatalf("OffloadSpan() error = %v", err)
			}
			if len(refs) != 2 {
				t.Fatalf("OffloadSpan() returned %d refs, want 2: %+v", len(refs), refs)
			}
			if refs[0].ObjectRef.URI == refs[1].ObjectRef.URI {
				t.Fatalf("string and bytes attributes collided on URI %q", refs[0].ObjectRef.URI)
			}
			if store.Count() != 2 {
				t.Fatalf("store.Count() = %d, want 2 distinct objects", store.Count())
			}
			assertRefsMatchStore(t, store, refs)

			// Verify across separate spans too (exercising LRU cache hits in reverse order).
			spFirst := ptrace.NewSpan()
			spSecond := ptrace.NewSpan()
			if tc.firstBytes {
				spFirst.Attributes().PutEmptyBytes("bytes_attr").FromRaw(payloadBytes)
				spSecond.Attributes().PutStr("str_attr", payloadStr)
			} else {
				spFirst.Attributes().PutStr("str_attr", payloadStr)
				spSecond.Attributes().PutEmptyBytes("bytes_attr").FromRaw(payloadBytes)
			}
			refs1, err := off.OffloadSpan(context.Background(), spFirst, pcommon.NewResource(), pcommon.NewInstrumentationScope())
			if err != nil {
				t.Fatalf("spFirst OffloadSpan() error = %v", err)
			}
			refs2, err := off.OffloadSpan(context.Background(), spSecond, pcommon.NewResource(), pcommon.NewInstrumentationScope())
			if err != nil {
				t.Fatalf("spSecond OffloadSpan() error = %v", err)
			}
			assertRefsMatchStore(t, store, refs1)
			assertRefsMatchStore(t, store, refs2)

			// Verify log body string vs bytes attribute with identical payload.
			lr := plog.NewLogRecord()
			lr.Body().SetStr(payloadStr)
			lr.Attributes().PutEmptyBytes("bytes_attr").FromRaw(payloadBytes)
			logRefs, err := off.OffloadLog(context.Background(), lr, pcommon.NewResource(), pcommon.NewInstrumentationScope())
			if err != nil {
				t.Fatalf("OffloadLog() error = %v", err)
			}
			if len(logRefs) != 2 || logRefs[0].ObjectRef.URI == logRefs[1].ObjectRef.URI {
				t.Fatalf("OffloadLog() refs = %+v, want 2 distinct URIs", logRefs)
			}
			assertRefsMatchStore(t, store, logRefs)
		})
	}
}

func TestContentTypesCompatible(t *testing.T) {
	for _, tc := range []struct {
		name      string
		existing  string
		requested string
		want      bool
	}{
		{name: "empty existing", existing: "", requested: "text/plain; charset=utf-8", want: true},
		{name: "whitespace existing", existing: "   ", requested: "text/plain; charset=utf-8", want: true},
		{name: "empty requested", existing: "application/octet-stream", requested: "", want: true},
		{name: "exact match", existing: "text/plain; charset=utf-8", requested: "text/plain; charset=utf-8", want: true},
		{name: "case insensitive media and charset", existing: "TEXT/PLAIN; charset=UTF-8", requested: "text/plain; charset=utf-8", want: true},
		{name: "missing charset on existing", existing: "text/plain", requested: "text/plain; charset=utf-8", want: true},
		{name: "missing charset on requested", existing: "text/plain; charset=utf-8", requested: "text/plain", want: true},
		{name: "charset mismatch", existing: "text/plain; charset=iso-8859-1", requested: "text/plain; charset=utf-8", want: false},
		{name: "media type mismatch", existing: "application/octet-stream", requested: "text/plain; charset=utf-8", want: false},
		{name: "json vs plain", existing: "application/json", requested: "text/plain; charset=utf-8", want: false},
		{name: "malformed equal", existing: "not/valid/type", requested: "NOT/VALID/TYPE", want: true},
		{name: "malformed distinct", existing: "not/valid/a", requested: "not/valid/b", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := contentTypesCompatible(tc.existing, tc.requested); got != tc.want {
				t.Errorf("contentTypesCompatible(%q, %q) = %v, want %v", tc.existing, tc.requested, got, tc.want)
			}
		})
	}
}

func TestMemoryBlobStoreContentTypeCompatibility(t *testing.T) {
	ctx := context.Background()
	payload := []byte("hello-payload")

	t.Run("mismatch returns errObjectContentTypeMismatch", func(t *testing.T) {
		store := NewMemoryBlobStore()
		if _, err := store.WriteObject(ctx, "b", "obj", "application/octet-stream", payload); err != nil {
			t.Fatalf("first WriteObject: %v", err)
		}
		if _, err := store.WriteObject(ctx, "b", "obj", "text/plain; charset=utf-8", payload); !errors.Is(err, errObjectContentTypeMismatch) {
			t.Fatalf("second WriteObject err = %v, want errObjectContentTypeMismatch", err)
		}
	})

	t.Run("empty stored content type stays compatible", func(t *testing.T) {
		store := NewMemoryBlobStore()
		ver1, err := store.WriteObject(ctx, "b", "obj", "", payload)
		if err != nil {
			t.Fatalf("first WriteObject: %v", err)
		}
		ver2, err := store.WriteObject(ctx, "b", "obj", "text/plain; charset=utf-8", payload)
		if err != nil {
			t.Fatalf("second WriteObject: %v", err)
		}
		if ver2 != ver1 {
			t.Errorf("version = %q, want %q", ver2, ver1)
		}
	})

	t.Run("case and charset compatible reuse generation", func(t *testing.T) {
		store := NewMemoryBlobStore()
		ver1, err := store.WriteObject(ctx, "b", "obj", "TEXT/PLAIN; charset=UTF-8", payload)
		if err != nil {
			t.Fatalf("first WriteObject: %v", err)
		}
		ver2, err := store.WriteObject(ctx, "b", "obj", "text/plain; charset=utf-8", payload)
		if err != nil {
			t.Fatalf("second WriteObject: %v", err)
		}
		if ver2 != ver1 {
			t.Errorf("version = %q, want %q", ver2, ver1)
		}
	})
}

func TestGCSBlobStorePreconditionContentTypeCheck(t *testing.T) {
	const objectPath = "otel-offload/spans/2026-10-11/abc"
	var mu sync.Mutex
	var existingContentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/test-bucket/o":
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = w.Write([]byte(`{"error":{"code":412,"message":"Precondition Failed"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/storage/v1/b/test-bucket/o/"+objectPath:
			mu.Lock()
			ct := existingContentType
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"generation":  "424242",
				"size":        "9",
				"contentType": ct,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	store, err := NewGCSBlobStore(
		context.Background(),
		option.WithEndpoint(srv.URL),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("NewGCSBlobStore() error = %v", err)
	}
	defer func() { _ = store.Close() }()

	mu.Lock()
	existingContentType = "application/octet-stream"
	mu.Unlock()
	if _, err := store.WriteObject(context.Background(), "test-bucket", objectPath, "text/plain; charset=utf-8", []byte("hello-gcs")); !errors.Is(err, errObjectContentTypeMismatch) {
		t.Fatalf("412 with mismatched contentType: err = %v, want errObjectContentTypeMismatch", err)
	}

	mu.Lock()
	existingContentType = "TEXT/PLAIN; charset=UTF-8"
	mu.Unlock()
	ver, err := store.WriteObject(context.Background(), "test-bucket", objectPath, "text/plain; charset=utf-8", []byte("hello-gcs"))
	if err != nil {
		t.Fatalf("412 with compatible contentType: err = %v", err)
	}
	if ver != "424242" {
		t.Errorf("generation = %q, want 424242", ver)
	}
}

func TestOffloadUnsuffixedCollisionFallsBackToTxtWithoutRecordingError(t *testing.T) {
	const bucket = "fallback-bucket"
	payloadStr := strings.Repeat("S", 64)
	sum := sha256.Sum256([]byte(payloadStr))
	wantSHA := hex.EncodeToString(sum[:])
	unsuffixedSpanObj := "otel-offload/spans/2026-10-11/" + wantSHA
	txtSpanObj := unsuffixedSpanObj + ".txt"
	unsuffixedLogObj := "otel-offload/logs/2026-10-11/" + wantSHA
	txtLogObj := unsuffixedLogObj + ".txt"

	t.Run("memory store string fallback and clean metrics", func(t *testing.T) {
		store := NewMemoryBlobStore()
		legacyVer, err := store.WriteObject(context.Background(), bucket, unsuffixedSpanObj, "application/octet-stream", []byte(payloadStr))
		if err != nil {
			t.Fatalf("seed legacy span object: %v", err)
		}
		if _, err := store.WriteObject(context.Background(), bucket, unsuffixedLogObj, "application/octet-stream", []byte(payloadStr)); err != nil {
			t.Fatalf("seed legacy log object: %v", err)
		}

		var errorClasses []string
		var successPayloads atomic.Int64
		var successBytes atomic.Int64
		var dedupHits atomic.Int64
		off, err := New(store, Options{
			Bucket:         bucket,
			MinBytes:       16,
			MaxObjectBytes: 512,
			CacheSize:      8,
			Now:            func() time.Time { return fixedOffloadTime },
			OnOffload: func(payloads int, bytes int64, errClass string) {
				if errClass != "" {
					errorClasses = append(errorClasses, errClass)
					return
				}
				successPayloads.Add(int64(payloads))
				successBytes.Add(bytes)
			},
			OnDedupHit: func() {
				dedupHits.Add(1)
			},
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", payloadStr)
		refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil {
			t.Fatalf("OffloadSpan() error = %v", err)
		}
		if len(refs) != 1 {
			t.Fatalf("OffloadSpan returned %d refs, want 1", len(refs))
		}
		wantTxtURI := "gs://" + bucket + "/" + txtSpanObj
		if refs[0].ObjectRef.URI != wantTxtURI {
			t.Errorf("URI = %q, want %q", refs[0].ObjectRef.URI, wantTxtURI)
		}
		if refs[0].ObjectRef.Version == "" || refs[0].ObjectRef.Version == legacyVer {
			t.Errorf("fallback Version = %q, want distinct version from legacy %q", refs[0].ObjectRef.Version, legacyVer)
		}
		if refs[0].MIMEType != "text/plain; charset=utf-8" {
			t.Errorf("MIMEType = %q, want text/plain; charset=utf-8", refs[0].MIMEType)
		}
		if got, _ := sp.Attributes().Get("prompt"); got.Str() != "<offloaded:"+wantTxtURI+">" {
			t.Errorf("span attribute = %q, want <offloaded:%s>", got.Str(), wantTxtURI)
		}
		legacyObj, ok := store.Get(bucket, unsuffixedSpanObj)
		if !ok || legacyObj.ContentType != "application/octet-stream" {
			t.Errorf("legacy object = %+v (ok=%v), want preserved application/octet-stream", legacyObj, ok)
		}
		txtObj, ok := store.Get(bucket, txtSpanObj)
		if !ok || txtObj.ContentType != "text/plain; charset=utf-8" || string(txtObj.Data) != payloadStr {
			t.Errorf("txt object = %+v (ok=%v), want text/plain; charset=utf-8", txtObj, ok)
		}

		// Repeat span upload hits LRU cache on .txt fallback with zero recorded errors.
		sp2 := ptrace.NewSpan()
		sp2.Attributes().PutStr("prompt", payloadStr)
		refs2, err := off.OffloadSpan(context.Background(), sp2, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil {
			t.Fatalf("second OffloadSpan() error = %v", err)
		}
		if refs2[0].ObjectRef.URI != wantTxtURI || refs2[0].ObjectRef.Version != refs[0].ObjectRef.Version {
			t.Errorf("second OffloadSpan ref = %+v, want %+v", refs2[0], refs[0])
		}
		if dedupHits.Load() != 1 {
			t.Errorf("dedupHits = %d, want 1", dedupHits.Load())
		}

		// OffloadLog also falls back from unsuffixed collision to .txt.
		lr := plog.NewLogRecord()
		lr.Body().SetStr(payloadStr)
		logRefs, err := off.OffloadLog(context.Background(), lr, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil {
			t.Fatalf("OffloadLog() error = %v", err)
		}
		wantLogTxtURI := "gs://" + bucket + "/" + txtLogObj
		if len(logRefs) != 1 || logRefs[0].ObjectRef.URI != wantLogTxtURI {
			t.Errorf("logRefs = %+v, want URI %q", logRefs, wantLogTxtURI)
		}

		if len(errorClasses) != 0 {
			t.Errorf("recorded internal collision errors %v, want 0", errorClasses)
		}
		if successPayloads.Load() != 2 || successBytes.Load() != int64(2*len(payloadStr)) {
			t.Errorf("success metrics = (%d, %d), want (2, %d)", successPayloads.Load(), successBytes.Load(), 2*len(payloadStr))
		}
	})

	t.Run("gcs 412 fallback end to end", func(t *testing.T) {
		var mu sync.Mutex
		objects := map[string]struct {
			gen         string
			size        string
			contentType string
			data        []byte
		}{
			unsuffixedSpanObj: {
				gen:         "100",
				size:        "64",
				contentType: "application/octet-stream",
				data:        []byte(payloadStr),
			},
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o":
				name := r.URL.Query().Get("name")
				if _, exists := objects[name]; exists {
					w.WriteHeader(http.StatusPreconditionFailed)
					_, _ = w.Write([]byte(`{"error":{"code":412,"message":"Precondition Failed"}}`))
					return
				}
				body, _ := io.ReadAll(r.Body)
				objects[name] = struct {
					gen         string
					size        string
					contentType string
					data        []byte
				}{
					gen:         "200",
					size:        "64",
					contentType: r.Header.Get("Content-Type"),
					data:        body,
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"generation":"200"}`))

			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/"+bucket+"/o/"):
				name := strings.TrimPrefix(r.URL.Path, "/storage/v1/b/"+bucket+"/o/")
				obj, ok := objects[name]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation":  obj.gen,
					"size":        obj.size,
					"contentType": obj.contentType,
				})

			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			context.Background(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		defer func() { _ = store.Close() }()

		var errorClasses []string
		off, err := New(store, Options{
			Bucket:         bucket,
			MinBytes:       16,
			MaxObjectBytes: 512,
			Now:            func() time.Time { return fixedOffloadTime },
			OnOffload: func(_ int, _ int64, errClass string) {
				if errClass != "" {
					errorClasses = append(errorClasses, errClass)
				}
			},
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", payloadStr)
		refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil {
			t.Fatalf("OffloadSpan() error = %v", err)
		}
		wantTxtURI := "gs://" + bucket + "/" + txtSpanObj
		if len(refs) != 1 || refs[0].ObjectRef.URI != wantTxtURI || refs[0].ObjectRef.Version != "200" {
			t.Fatalf("refs = %+v, want URI %q and version 200", refs, wantTxtURI)
		}
		if len(errorClasses) != 0 {
			t.Errorf("recorded internal collision errors %v, want 0", errorClasses)
		}
	})

	t.Run("txt retry mismatch still fails and records error", func(t *testing.T) {
		store := NewMemoryBlobStore()
		if _, err := store.WriteObject(context.Background(), bucket, unsuffixedSpanObj, "application/octet-stream", []byte(payloadStr)); err != nil {
			t.Fatal(err)
		}
		if _, err := store.WriteObject(context.Background(), bucket, txtSpanObj, "image/png", []byte(payloadStr)); err != nil {
			t.Fatal(err)
		}

		var errorClasses []string
		off, err := New(store, Options{
			Bucket:         bucket,
			MinBytes:       16,
			MaxObjectBytes: 512,
			Now:            func() time.Time { return fixedOffloadTime },
			OnOffload: func(_ int, _ int64, errClass string) {
				if errClass != "" {
					errorClasses = append(errorClasses, errClass)
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", payloadStr)
		_, err = off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if !errors.Is(err, errObjectContentTypeMismatch) {
			t.Fatalf("OffloadSpan() err = %v, want errObjectContentTypeMismatch", err)
		}
		if code, perm := ClassifyOffloadError(err); code != "content_type_mismatch" || !perm || !IsPermanentOffloadError(err) {
			t.Fatalf("ClassifyOffloadError(%v) = (%q, %v), IsPermanent=%v; want (\"content_type_mismatch\", true, true)",
				err, code, perm, IsPermanentOffloadError(err))
		}
		if len(errorClasses) != 1 || errorClasses[0] != "content_type_mismatch" {
			t.Errorf("errorClasses = %v, want [content_type_mismatch]", errorClasses)
		}
		if got, _ := sp.Attributes().Get("prompt"); got.Str() != payloadStr {
			t.Errorf("failed upload mutated attribute to %q", got.Str())
		}
	})

	t.Run("suffixed uploads do not fall back to txt", func(t *testing.T) {
		store := NewMemoryBlobStore()
		binObj := unsuffixedSpanObj + ".bin"
		if _, err := store.WriteObject(context.Background(), bucket, binObj, "text/plain", []byte(payloadStr)); err != nil {
			t.Fatal(err)
		}
		quarantineObj := "otel-offload/quarantine/spans/2026-10-11/" + wantSHA + ".json"
		if _, err := store.WriteObject(context.Background(), bucket, quarantineObj, "text/plain", []byte(payloadStr)); err != nil {
			t.Fatal(err)
		}

		var errorClasses []string
		off, err := New(store, Options{
			Bucket:         bucket,
			MinBytes:       16,
			MaxObjectBytes: 512,
			Now:            func() time.Time { return fixedOffloadTime },
			OnOffload: func(_ int, _ int64, errClass string) {
				if errClass != "" {
					errorClasses = append(errorClasses, errClass)
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		sp := ptrace.NewSpan()
		sp.Attributes().PutEmptyBytes("raw").FromRaw([]byte(payloadStr))
		_, err = off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if !errors.Is(err, errObjectContentTypeMismatch) {
			t.Fatalf("OffloadSpan(bytes) err = %v, want errObjectContentTypeMismatch", err)
		}
		if code, perm := ClassifyOffloadError(err); code != "content_type_mismatch" || !perm || !IsPermanentOffloadError(err) {
			t.Fatalf("ClassifyOffloadError(%v) = (%q, %v), IsPermanent=%v; want (\"content_type_mismatch\", true, true)",
				err, code, perm, IsPermanentOffloadError(err))
		}
		if ref := off.OffloadQuarantine(context.Background(), "spans", []byte(payloadStr)); ref.URI != "" {
			t.Errorf("OffloadQuarantine on .json mismatch returned %+v, want empty ObjectRef", ref)
		}
		if len(errorClasses) != 2 || errorClasses[0] != "content_type_mismatch" || errorClasses[1] != "content_type_mismatch" {
			t.Errorf("errorClasses = %v, want [content_type_mismatch content_type_mismatch]", errorClasses)
		}
	})
}

func TestOffloadHonestObjectRefDetailsAndUpdatedPreservation(t *testing.T) {
	payload := strings.Repeat("O", 48)
	md5Sum := md5.Sum([]byte(payload))
	wantMD5Hex := hex.EncodeToString(md5Sum[:])
	wantMD5B64 := base64.StdEncoding.EncodeToString(md5Sum[:])
	const wantUpdatedRFC3339 = "2026-11-13T05:00:00.123456Z"
	wantUpdatedTS, err := time.Parse(time.RFC3339Nano, wantUpdatedRFC3339)
	if err != nil {
		t.Fatal(err)
	}
	wantUpdatedMicros := wantUpdatedTS.UnixMicro()

	t.Run("plain BlobStore omits updated and emits real md5_hash and size", func(t *testing.T) {
		store := NewMemoryBlobStore()
		off, err := New(store, Options{
			Bucket:         "plain-bucket",
			MinBytes:       16,
			MaxObjectBytes: 512,
			CacheSize:      8,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatal(err)
		}
		lr := plog.NewLogRecord()
		lr.Body().SetStr(payload)
		refs, err := off.OffloadLog(context.Background(), lr, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil || len(refs) != 1 {
			t.Fatalf("OffloadLog = (%d refs, %v), want 1 ref", len(refs), err)
		}
		var top map[string]any
		if err := json.Unmarshal([]byte(refs[0].ObjectRef.Details), &top); err != nil {
			t.Fatalf("unmarshal details: %v", err)
		}
		if len(top) != 1 {
			t.Fatalf("details top-level keys = %v, want only gcs_metadata", top)
		}
		gm, ok := top["gcs_metadata"].(map[string]any)
		if !ok {
			t.Fatalf("details missing gcs_metadata: %#v", top)
		}
		if _, hasSHA := gm["sha256"]; hasSHA {
			t.Errorf("details.gcs_metadata unexpectedly contains sha256: %#v", gm)
		}
		if _, hasUpdated := gm["updated"]; hasUpdated {
			t.Errorf("plain BlobStore must omit updated rather than inventing time.Now(): %#v", gm)
		}
		if gm["md5_hash"] != wantMD5Hex {
			t.Errorf("md5_hash = %v, want %q", gm["md5_hash"], wantMD5Hex)
		}
		if gm["size"] != float64(len(payload)) {
			t.Errorf("size = %v, want %d", gm["size"], len(payload))
		}
		if gm["content_type"] != "text/plain; charset=utf-8" {
			t.Errorf("content_type = %v, want text/plain; charset=utf-8", gm["content_type"])
		}
	})

	t.Run("GCSBlobStore preserves real updated across upload and LRU cache hit", func(t *testing.T) {
		var postCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/gcs-bucket/o" {
				postCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation": "777",
					"updated":    wantUpdatedRFC3339,
					"md5Hash":    wantMD5B64,
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			context.Background(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = store.Close() }()

		off, err := New(store, Options{
			Bucket:         "gcs-bucket",
			MinBytes:       16,
			MaxObjectBytes: 512,
			CacheSize:      8,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatal(err)
		}

		// First upload hits GCS and receives real updated timestamp.
		lr1 := plog.NewLogRecord()
		lr1.Body().SetStr(payload)
		refs1, err := off.OffloadLog(context.Background(), lr1, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil || len(refs1) != 1 {
			t.Fatalf("first OffloadLog = (%d, %v)", len(refs1), err)
		}

		// Second upload hits LRU cache: must make 0 HTTP calls and return the exact cached updated.
		lr2 := plog.NewLogRecord()
		lr2.Body().SetStr(payload)
		refs2, err := off.OffloadLog(context.Background(), lr2, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil || len(refs2) != 1 {
			t.Fatalf("second OffloadLog = (%d, %v)", len(refs2), err)
		}
		if got := postCalls.Load(); got != 1 {
			t.Fatalf("HTTP upload count = %d, want 1 (LRU hit on second)", got)
		}
		if refs1[0].ObjectRef.Details != refs2[0].ObjectRef.Details {
			t.Errorf("LRU hit changed details:\n  first:  %s\n  second: %s", refs1[0].ObjectRef.Details, refs2[0].ObjectRef.Details)
		}

		var parsed struct {
			GCSMetadata struct {
				ContentType string `json:"content_type"`
				Size        int64  `json:"size"`
				MD5Hash     string `json:"md5_hash"`
				Updated     int64  `json:"updated"`
			} `json:"gcs_metadata"`
		}
		if err := json.Unmarshal([]byte(refs2[0].ObjectRef.Details), &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.GCSMetadata.MD5Hash != wantMD5Hex || parsed.GCSMetadata.Size != int64(len(payload)) || parsed.GCSMetadata.Updated != wantUpdatedMicros {
			t.Errorf("parsed gcs_metadata = %+v, want md5=%s size=%d updated=%d",
				parsed.GCSMetadata, wantMD5Hex, len(payload), wantUpdatedMicros)
		}
	})
}

func TestExistingObjectMD5MismatchIsPermanent(t *testing.T) {
	const bucket = "md5-mismatch-bucket"
	payload := strings.Repeat("M", 64)
	localMD5 := md5.Sum([]byte(payload))
	wantLocalMD5Hex := hex.EncodeToString(localMD5[:])

	corruptMD5 := md5.Sum([]byte(strings.Repeat("X", 64)))
	wantStoreMD5Hex := hex.EncodeToString(corruptMD5[:])
	corruptMD5B64 := base64.StdEncoding.EncodeToString(corruptMD5[:])

	t.Run("412 existing object MD5 mismatch returns typed permanent error", func(t *testing.T) {
		var uploadCalls, metaCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o":
				uploadCalls.Add(1)
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = w.Write([]byte(`{"error":{"code":412,"message":"Precondition Failed"}}`))
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/"+bucket+"/o/"):
				metaCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation":  "909",
					"size":        fmt.Sprintf("%d", len(payload)),
					"contentType": "text/plain; charset=utf-8",
					"md5Hash":     corruptMD5B64,
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			context.Background(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		defer func() { _ = store.Close() }()

		var errorClasses []string
		off, err := New(store, Options{
			Bucket:         bucket,
			MinBytes:       16,
			MaxObjectBytes: 512,
			CacheSize:      8,
			Now:            func() time.Time { return fixedOffloadTime },
			OnOffload: func(_ int, _ int64, errClass string) {
				if errClass != "" {
					errorClasses = append(errorClasses, errClass)
				}
			},
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", payload)
		refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err == nil || len(refs) != 0 {
			t.Fatalf("OffloadSpan() = (%+v, %v), want (nil, permanent MD5 mismatch error)", refs, err)
		}

		var md5Err *ObjectMD5MismatchError
		if !errors.As(err, &md5Err) {
			t.Fatalf("OffloadSpan() error = %T (%v), want *ObjectMD5MismatchError", err, err)
		}
		if !errors.Is(err, errObjectMD5Mismatch) {
			t.Errorf("errors.Is(err, errObjectMD5Mismatch) = false, want true")
		}
		if md5Err.Object == "" || md5Err.StoreMD5 != wantStoreMD5Hex || md5Err.LocalMD5 != wantLocalMD5Hex || md5Err.Operation != OpMetadataGet {
			t.Errorf("ObjectMD5MismatchError = %+v, want non-empty Object, StoreMD5=%s, LocalMD5=%s, Operation=%q", md5Err, wantStoreMD5Hex, wantLocalMD5Hex, OpMetadataGet)
		}
		payloadSum := sha256.Sum256([]byte(payload))
		payloadSHA := hex.EncodeToString(payloadSum[:])
		if err.Error() != errObjectMD5Mismatch.Error() {
			t.Errorf("ObjectMD5MismatchError.Error() = %q, want content-free %q", err.Error(), errObjectMD5Mismatch.Error())
		}
		for _, forbidden := range []string{md5Err.Object, payloadSHA, wantStoreMD5Hex, wantLocalMD5Hex} {
			if strings.Contains(err.Error(), forbidden) {
				t.Errorf("ObjectMD5MismatchError.Error() = %q leaked %q", err.Error(), forbidden)
			}
		}
		if code, perm, op := ClassifyOffloadFailure(err); code != "md5_mismatch" || !perm || op != OpMetadataGet || !IsPermanentOffloadError(err) {
			t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), IsPermanent=%v; want (\"md5_mismatch\", true, %q, true)",
				err, code, perm, op, IsPermanentOffloadError(err), OpMetadataGet)
		}
		if uploadCalls.Load() != 1 || metaCalls.Load() != 1 {
			t.Errorf("HTTP calls = (upload=%d, meta=%d), want (1, 1) without .txt fallback", uploadCalls.Load(), metaCalls.Load())
		}
		if len(errorClasses) != 1 || errorClasses[0] != "md5_mismatch" {
			t.Errorf("recorded errorClasses = %v, want [md5_mismatch]", errorClasses)
		}
		if got, _ := sp.Attributes().Get("prompt"); got.Str() != payload {
			t.Errorf("failed upload mutated span attribute to %q", got.Str())
		}

		// Direct GCSBlobStore.WriteObject on 412 also surfaces the typed MD5 mismatch error.
		if _, werr := store.WriteObject(context.Background(), bucket, "direct-key", "text/plain; charset=utf-8", []byte(payload)); werr == nil {
			t.Fatal("WriteObject() on 412 MD5 mismatch succeeded, want *ObjectMD5MismatchError")
		} else if code, perm, op := ClassifyOffloadFailure(werr); code != "md5_mismatch" || !perm || op != OpMetadataGet {
			t.Errorf("ClassifyOffloadFailure(WriteObject err %v) = (%q, %v, %q), want (\"md5_mismatch\", true, %q)", werr, code, perm, op, OpMetadataGet)
		}
	})

	t.Run("200 upload response MD5 mismatch also returns typed permanent error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation": "910",
					"md5Hash":    corruptMD5B64,
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			context.Background(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		defer func() { _ = store.Close() }()

		var errorClasses []string
		off, err := New(store, Options{
			Bucket:         bucket,
			MinBytes:       16,
			MaxObjectBytes: 512,
			CacheSize:      8,
			Now:            func() time.Time { return fixedOffloadTime },
			OnOffload: func(_ int, _ int64, errClass string) {
				if errClass != "" {
					errorClasses = append(errorClasses, errClass)
				}
			},
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		lr := plog.NewLogRecord()
		lr.Body().SetStr(payload)
		refs, err := off.OffloadLog(context.Background(), lr, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err == nil || len(refs) != 0 {
			t.Fatalf("OffloadLog() = (%+v, %v), want (nil, permanent MD5 mismatch error)", refs, err)
		}
		var md5Err *ObjectMD5MismatchError
		if !errors.As(err, &md5Err) {
			t.Fatalf("OffloadLog() error = %T (%v), want *ObjectMD5MismatchError", err, err)
		}
		if md5Err.Operation != OpUpload {
			t.Errorf("ObjectMD5MismatchError.Operation = %q, want %q", md5Err.Operation, OpUpload)
		}
		if code, perm, op := ClassifyOffloadFailure(err); code != "md5_mismatch" || !perm || op != OpUpload || !IsPermanentOffloadError(err) {
			t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), IsPermanent=%v; want (\"md5_mismatch\", true, %q, true)",
				err, code, perm, op, IsPermanentOffloadError(err), OpUpload)
		}
		if len(errorClasses) != 1 || errorClasses[0] != "md5_mismatch" {
			t.Errorf("recorded errorClasses = %v, want [md5_mismatch]", errorClasses)
		}
	})
}

func TestExistingObjectSizeMismatchIsPermanent(t *testing.T) {
	const bucket = "size-mismatch-bucket"
	payload := strings.Repeat("S", 64)
	payloadSum := sha256.Sum256([]byte(payload))
	payloadSHA := hex.EncodeToString(payloadSum[:])
	const wrongStoreSize = int64(128)

	t.Run("412 existing object size mismatch returns typed content-free permanent error", func(t *testing.T) {
		var uploadCalls, metaCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o":
				uploadCalls.Add(1)
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = w.Write([]byte(`{"error":{"code":412,"message":"Precondition Failed"}}`))
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/"+bucket+"/o/"):
				metaCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation":  "911",
					"size":        fmt.Sprintf("%d", wrongStoreSize),
					"contentType": "text/plain; charset=utf-8",
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			context.Background(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		defer func() { _ = store.Close() }()

		var errorClasses []string
		off, err := New(store, Options{
			Bucket:         bucket,
			MinBytes:       16,
			MaxObjectBytes: 512,
			CacheSize:      8,
			Now:            func() time.Time { return fixedOffloadTime },
			OnOffload: func(_ int, _ int64, errClass string) {
				if errClass != "" {
					errorClasses = append(errorClasses, errClass)
				}
			},
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", payload)
		refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err == nil || len(refs) != 0 {
			t.Fatalf("OffloadSpan() = (%+v, %v), want (nil, permanent size mismatch error)", refs, err)
		}

		var sizeErr *ObjectSizeMismatchError
		if !errors.As(err, &sizeErr) {
			t.Fatalf("OffloadSpan() error = %T (%v), want *ObjectSizeMismatchError", err, err)
		}
		if !errors.Is(err, errObjectSizeMismatch) {
			t.Errorf("errors.Is(err, errObjectSizeMismatch) = false, want true")
		}
		if sizeErr.Object == "" || sizeErr.StoreSize != wrongStoreSize || sizeErr.LocalSize != int64(len(payload)) {
			t.Errorf("ObjectSizeMismatchError = %+v, want non-empty Object, StoreSize=%d, LocalSize=%d",
				sizeErr, wrongStoreSize, len(payload))
		}
		if err.Error() != errObjectSizeMismatch.Error() {
			t.Errorf("ObjectSizeMismatchError.Error() = %q, want content-free %q", err.Error(), errObjectSizeMismatch.Error())
		}
		for _, forbidden := range []string{sizeErr.Object, payloadSHA, fmt.Sprintf("%d", wrongStoreSize), fmt.Sprintf("%d", len(payload))} {
			if strings.Contains(err.Error(), forbidden) {
				t.Errorf("ObjectSizeMismatchError.Error() = %q leaked %q", err.Error(), forbidden)
			}
		}
		if code, perm := ClassifyOffloadError(err); code != "size_mismatch" || !perm || !IsPermanentOffloadError(err) {
			t.Fatalf("ClassifyOffloadError(%v) = (%q, %v), IsPermanent=%v; want (\"size_mismatch\", true, true)",
				err, code, perm, IsPermanentOffloadError(err))
		}
		if uploadCalls.Load() != 1 || metaCalls.Load() != 1 {
			t.Errorf("HTTP calls = (upload=%d, meta=%d), want (1, 1) without .txt fallback", uploadCalls.Load(), metaCalls.Load())
		}
		if len(errorClasses) != 1 || errorClasses[0] != "size_mismatch" {
			t.Errorf("recorded errorClasses = %v, want [size_mismatch]", errorClasses)
		}
		if got, _ := sp.Attributes().Get("prompt"); got.Str() != payload {
			t.Errorf("failed upload mutated span attribute to %q", got.Str())
		}

		// Direct GCSBlobStore.WriteObject on 412 also surfaces the typed size mismatch error.
		if _, werr := store.WriteObject(context.Background(), bucket, "direct-key", "text/plain; charset=utf-8", []byte(payload)); werr == nil {
			t.Fatal("WriteObject() on 412 size mismatch succeeded, want *ObjectSizeMismatchError")
		} else if code, perm := ClassifyOffloadError(werr); code != "size_mismatch" || !perm {
			t.Errorf("ClassifyOffloadError(WriteObject err %v) = (%q, %v), want (\"size_mismatch\", true)", werr, code, perm)
		}
	})
}

func TestOffloadTrackedMutatedFlagsAndEligibility(t *testing.T) {
	store := NewMemoryBlobStore()
	off, err := New(store, Options{
		Bucket:         "test-bucket",
		MinBytes:       32,
		MaxObjectBytes: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Un-offloaded log: HasEligibleLog=false, OffloadLogTracked Mutated=false.
	lrSmall := plog.NewLogRecord()
	lrSmall.Body().SetStr("small body")
	resSmall := pcommon.NewResource()
	resSmall.Attributes().PutStr("service.name", "edge")
	scopeSmall := pcommon.NewInstrumentationScope()
	scopeSmall.SetName("access")

	if off.HasEligibleLog(lrSmall, resSmall, scopeSmall) {
		t.Fatal("HasEligibleLog = true on small record, want false")
	}
	rep, err := off.OffloadLogTracked(context.Background(), lrSmall, resSmall, scopeSmall)
	if err != nil {
		t.Fatalf("OffloadLogTracked(small): %v", err)
	}
	if rep.Mutated || rep.ResourceMutated || rep.ScopeMutated || len(rep.Refs) != 0 {
		t.Fatalf("OffloadLogTracked(small) = %+v, want all false and 0 refs", rep)
	}

	// 2. Body offloaded only: Mutated=true, ResourceMutated=false, ScopeMutated=false.
	lrBig := plog.NewLogRecord()
	lrBig.Body().SetStr(strings.Repeat("a", 64))
	if !off.HasEligibleLog(lrBig, resSmall, scopeSmall) {
		t.Fatal("HasEligibleLog = false on oversized body, want true")
	}
	rep, err = off.OffloadLogTracked(context.Background(), lrBig, resSmall, scopeSmall)
	if err != nil {
		t.Fatalf("OffloadLogTracked(body): %v", err)
	}
	if !rep.Mutated || rep.ResourceMutated || rep.ScopeMutated || len(rep.Refs) != 1 {
		t.Fatalf("OffloadLogTracked(body) = %+v, want Mutated=true ResourceMutated=false ScopeMutated=false", rep)
	}

	// 3. Resource and Scope offloaded: ResourceMutated=true, ScopeMutated=true.
	resBig := pcommon.NewResource()
	resBig.Attributes().PutStr("big.res", strings.Repeat("r", 64))
	scopeBig := pcommon.NewInstrumentationScope()
	scopeBig.Attributes().PutStr("big.scope", strings.Repeat("s", 64))
	spSmall := ptrace.NewSpan()
	if !off.HasEligibleSpan(spSmall, resBig, scopeBig) {
		t.Fatal("HasEligibleSpan = false on oversized resource/scope, want true")
	}
	srep, err := off.OffloadSpanTracked(context.Background(), spSmall, resBig, scopeBig)
	if err != nil {
		t.Fatalf("OffloadSpanTracked(res+scope): %v", err)
	}
	if !srep.Mutated || !srep.ResourceMutated || !srep.ScopeMutated || len(srep.Refs) != 2 {
		t.Fatalf("OffloadSpanTracked(res+scope) = %+v, want all true and 2 refs", srep)
	}
}

func buildLargeCMEKGCSObjectJSON(generation, updated, md5B64, contentType string, size int, padBytes int) string {
	// Place large CMEK, ACL, and custom metadata fields ahead of generation,
	// updated, md5Hash, size, and contentType so those fields sit well past
	// 8 KiB (and the historical 4,096-byte truncation boundary).
	padding := strings.Repeat("k", padBytes)
	return fmt.Sprintf(
		`{"kind":"storage#object","kmsKeyName":"projects/p/locations/us/keyRings/kr/cryptoKeys/ck/cryptoKeyVersions/1","metadata":{"cmek_audit_blob":%q},"size":"%d","contentType":%q,"generation":%q,"updated":%q,"md5Hash":%q}`,
		padding, size, contentType, generation, updated, md5B64,
	)
}

func TestGCSBlobStoreLargeCMEKResponsesAndFieldsProjection(t *testing.T) {
	const (
		bucket             = "cmek-bucket"
		objectPath         = "otel-offload/spans/2026-10-11/abc/def"
		wantGeneration     = "1733915400123456"
		wantUpdatedRFC3339 = "2026-12-11T10:30:00.654321Z"
		wantFields         = "generation,updated,md5Hash,size,contentType"
	)
	wantUpdatedTS, err := time.Parse(time.RFC3339Nano, wantUpdatedRFC3339)
	if err != nil {
		t.Fatal(err)
	}
	wantUpdatedMicros := wantUpdatedTS.UnixMicro()

	payload := []byte(strings.Repeat("C", 96))
	md5Sum := md5.Sum(payload)
	wantMD5Hex := hex.EncodeToString(md5Sum[:])
	wantMD5B64 := base64.StdEncoding.EncodeToString(md5Sum[:])

	largeBody := buildLargeCMEKGCSObjectJSON(
		wantGeneration, wantUpdatedRFC3339, wantMD5B64,
		"text/plain; charset=utf-8", len(payload), 10*1024,
	)
	if len(largeBody) <= 8*1024 {
		t.Fatalf("largeBody len = %d, want > 8192", len(largeBody))
	}

	t.Run("200 upload >8KiB CMEK JSON preserves metadata and sends fields query", func(t *testing.T) {
		var mu sync.Mutex
		var gotFields, gotBaseParam, gotEscapedPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/proxy/upload/storage/v1/b/"+bucket+"/o" {
				mu.Lock()
				gotFields = r.URL.Query().Get("fields")
				gotBaseParam = r.URL.Query().Get("trace")
				gotEscapedPath = r.URL.EscapedPath()
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, largeBody)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			context.Background(),
			option.WithEndpoint(srv.URL+"/proxy?trace=1"),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		defer func() { _ = store.Close() }()

		meta, err := store.WriteObjectWithMetadata(context.Background(), bucket, objectPath, "text/plain; charset=utf-8", payload)
		if err != nil {
			t.Fatalf("WriteObjectWithMetadata() error = %v", err)
		}
		mu.Lock()
		snapFields := gotFields
		snapBaseParam := gotBaseParam
		snapEscapedPath := gotEscapedPath
		mu.Unlock()
		if snapFields != wantFields {
			t.Errorf("upload query fields = %q, want %q", snapFields, wantFields)
		}
		if snapBaseParam != "1" {
			t.Errorf("preserved base query param trace = %q, want 1", snapBaseParam)
		}
		if snapEscapedPath != "/proxy/upload/storage/v1/b/"+bucket+"/o" {
			t.Errorf("escaped upload path = %q", snapEscapedPath)
		}
		if meta.Version != wantGeneration || meta.UpdatedMicros != wantUpdatedMicros || meta.MD5Hex != wantMD5Hex {
			t.Errorf("meta = %+v, want Version=%q UpdatedMicros=%d MD5Hex=%q",
				meta, wantGeneration, wantUpdatedMicros, wantMD5Hex)
		}

		// End-to-end Offloader check: ObjectRef.Version and gcs_metadata.updated
		// must survive >8 KiB CMEK upload responses.
		off, err := New(store, Options{
			Bucket:         bucket,
			MinBytes:       16,
			MaxObjectBytes: 512,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", string(payload))
		refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil || len(refs) != 1 {
			t.Fatalf("OffloadSpan() = (%+v, %v), want 1 ref", refs, err)
		}
		if refs[0].ObjectRef.Version != wantGeneration {
			t.Errorf("ObjectRef.Version = %q, want %q", refs[0].ObjectRef.Version, wantGeneration)
		}
		var details struct {
			GCSMetadata struct {
				Updated int64 `json:"updated"`
			} `json:"gcs_metadata"`
		}
		if err := json.Unmarshal([]byte(refs[0].ObjectRef.Details), &details); err != nil {
			t.Fatalf("unmarshal ObjectRef.Details %q: %v", refs[0].ObjectRef.Details, err)
		}
		if details.GCSMetadata.Updated != wantUpdatedMicros {
			t.Errorf("gcs_metadata.updated = %d, want %d", details.GCSMetadata.Updated, wantUpdatedMicros)
		}
	})

	t.Run("200 upload >8KiB CMEK JSON catches corrupt md5Hash past 4KiB boundary", func(t *testing.T) {
		badSum := md5.Sum([]byte("corrupted-bytes"))
		badMD5B64 := base64.StdEncoding.EncodeToString(badSum[:])
		corruptLargeBody := buildLargeCMEKGCSObjectJSON(
			wantGeneration, wantUpdatedRFC3339, badMD5B64,
			"text/plain; charset=utf-8", len(payload), 10*1024,
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, corruptLargeBody)
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			context.Background(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		defer func() { _ = store.Close() }()

		off, err := New(store, Options{
			Bucket:         bucket,
			MinBytes:       16,
			MaxObjectBytes: 512,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", string(payload))
		_, err = off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		var md5Err *ObjectMD5MismatchError
		if !errors.As(err, &md5Err) {
			t.Fatalf("OffloadSpan() error = %v, want *ObjectMD5MismatchError for >8KiB corrupt MD5", err)
		}
	})

	t.Run("412 dedup >8KiB CMEK metadata GET preserves metadata and sends fields query", func(t *testing.T) {
		var mu sync.Mutex
		var gotUploadFields, gotMetaFields, gotMetaEscapedPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o":
				mu.Lock()
				gotUploadFields = r.URL.Query().Get("fields")
				mu.Unlock()
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = io.WriteString(w, `{"error":{"code":412,"message":"Precondition Failed"}}`)
			case r.Method == http.MethodGet && r.URL.Path == "/storage/v1/b/"+bucket+"/o/"+objectPath:
				mu.Lock()
				gotMetaFields = r.URL.Query().Get("fields")
				gotMetaEscapedPath = r.URL.EscapedPath()
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, largeBody)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			context.Background(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		defer func() { _ = store.Close() }()

		meta, err := store.WriteObjectWithMetadata(context.Background(), bucket, objectPath, "text/plain; charset=utf-8", payload)
		if err != nil {
			t.Fatalf("WriteObjectWithMetadata() on 412 error = %v", err)
		}
		mu.Lock()
		snapUploadFields := gotUploadFields
		snapMetaFields := gotMetaFields
		snapMetaEscapedPath := gotMetaEscapedPath
		mu.Unlock()
		if snapUploadFields != wantFields {
			t.Errorf("upload query fields = %q, want %q", snapUploadFields, wantFields)
		}
		if snapMetaFields != wantFields {
			t.Errorf("metadata GET query fields = %q, want %q", snapMetaFields, wantFields)
		}
		wantEscaped := "/storage/v1/b/" + bucket + "/o/otel-offload%2Fspans%2F2026-10-11%2Fabc%2Fdef"
		if snapMetaEscapedPath != wantEscaped {
			t.Errorf("metadata GET EscapedPath = %q, want %q", snapMetaEscapedPath, wantEscaped)
		}
		if meta.Version != wantGeneration || meta.UpdatedMicros != wantUpdatedMicros || meta.MD5Hex != wantMD5Hex {
			t.Errorf("412 meta = %+v, want Version=%q UpdatedMicros=%d MD5Hex=%q",
				meta, wantGeneration, wantUpdatedMicros, wantMD5Hex)
		}
	})
}

func TestGCSBlobStoreMalformedAndOversized2xxResponsesReturnErrors(t *testing.T) {
	const bucket = "malformed-bucket"
	payload := []byte(strings.Repeat("E", 64))
	md5Sum := md5.Sum(payload)
	md5B64 := base64.StdEncoding.EncodeToString(md5Sum[:])

	oversizedJSON := buildLargeCMEKGCSObjectJSON("111", "2026-12-11T00:00:00Z", md5B64, "text/plain", len(payload), 70*1024)
	trailingOversizedJSON := `{"generation":"111"}` + strings.Repeat(" ", 70*1024)

	for _, tc := range []struct {
		name       string
		statusCode int
		uploadBody string
		metaBody   string
		wantSubstr string
	}{
		{
			name:       "malformed 200 JSON object",
			statusCode: http.StatusOK,
			uploadBody: `{"generation":"123"`,
			wantSubstr: "decoding GCS upload response",
		},
		{
			name:       "empty 200 body",
			statusCode: http.StatusOK,
			uploadBody: "",
			wantSubstr: "decoding GCS upload response",
		},
		{
			name:       "upload_200_empty_json_object",
			statusCode: http.StatusOK,
			uploadBody: `{}`,
			wantSubstr: "missing generation",
		},
		{
			name:       "upload_200_null_generation",
			statusCode: http.StatusOK,
			uploadBody: `{"generation":null}`,
			wantSubstr: "missing generation",
		},
		{
			name:       "upload_200_whitespace_generation",
			statusCode: http.StatusOK,
			uploadBody: `{"generation":"   "}`,
			wantSubstr: "missing generation",
		},
		{
			name:       "200 JSON exceeding 64KiB cap",
			statusCode: http.StatusOK,
			uploadBody: oversizedJSON,
			wantSubstr: "65536",
		},
		{
			name:       "200 valid prefix with trailing whitespace exceeding 64KiB cap",
			statusCode: http.StatusOK,
			uploadBody: trailingOversizedJSON,
			wantSubstr: "65536",
		},
		{
			name:       "412 metadata GET exceeding 64KiB cap",
			statusCode: http.StatusPreconditionFailed,
			uploadBody: `{"error":{"code":412}}`,
			metaBody:   oversizedJSON,
			wantSubstr: "65536",
		},
		{
			name:       "meta_412_get_empty_json_object",
			statusCode: http.StatusPreconditionFailed,
			uploadBody: `{"error":{"code":412}}`,
			metaBody:   `{}`,
			wantSubstr: "missing generation",
		},
		{
			name:       "meta_412_get_null_generation",
			statusCode: http.StatusPreconditionFailed,
			uploadBody: `{"error":{"code":412}}`,
			metaBody:   `{"generation":null}`,
			wantSubstr: "missing generation",
		},
		{
			name:       "meta_412_get_whitespace_generation",
			statusCode: http.StatusPreconditionFailed,
			uploadBody: `{"error":{"code":412}}`,
			metaBody:   `{"generation":"   "}`,
			wantSubstr: "missing generation",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPost:
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.statusCode)
					_, _ = io.WriteString(w, tc.uploadBody)
				case http.MethodGet:
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, tc.metaBody)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			store, err := NewGCSBlobStore(
				context.Background(),
				option.WithEndpoint(srv.URL),
				option.WithoutAuthentication(),
			)
			if err != nil {
				t.Fatalf("NewGCSBlobStore() error = %v", err)
			}
			defer func() { _ = store.Close() }()

			meta, err := store.WriteObjectWithMetadata(context.Background(), bucket, "obj", "text/plain", payload)
			if err == nil {
				t.Fatalf("WriteObjectWithMetadata() succeeded with meta=%+v, want error containing %q", meta, tc.wantSubstr)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantSubstr)
			}
			if code, perm := ClassifyOffloadError(err); code != "unknown" || perm {
				t.Errorf("ClassifyOffloadError(%v) = (%q, %v), want (\"unknown\", false)", err, code, perm)
			}
		})
	}
}

func TestGCSBlobStoreKeepAliveConnectionReuse(t *testing.T) {
	const bucket = "keepalive-bucket"
	payload := []byte(strings.Repeat("K", 64))
	md5Sum := md5.Sum(payload)
	wantMD5Hex := hex.EncodeToString(md5Sum[:])
	wantMD5B64 := base64.StdEncoding.EncodeToString(md5Sum[:])
	const wantUpdated = "2026-12-11T11:00:00.500000Z"

	largeValidWithTrailing := buildLargeCMEKGCSObjectJSON(
		"555", wantUpdated, wantMD5B64, "text/plain", len(payload), 10*1024,
	) + "\n" + strings.Repeat(" ", 4096) + "\n"

	var (
		newConns    atomic.Int32
		reqCount    atomic.Int32
		mu          sync.Mutex
		remoteAddrs = map[string]struct{}{}
	)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		remoteAddrs[r.RemoteAddr] = struct{}{}
		mu.Unlock()

		n := reqCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// 1. 200 OK >8 KiB CMEK JSON with trailing whitespace/newlines.
			_, _ = io.WriteString(w, largeValidWithTrailing)
		case 2:
			// 2. 412 Precondition Failed with >64 KiB body (70 KiB) requiring residual drain before GET.
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = io.WriteString(w, `{"error":"precondition`+strings.Repeat("x", 70*1024)+`"}`)
		case 3:
			// 3. Follow-up metadata GET after 412 with >8 KiB CMEK JSON + trailing whitespace.
			_, _ = io.WriteString(w, largeValidWithTrailing)
		case 4:
			// 4. Non-2xx 503 error response with 8 KiB body.
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":"unavailable`+strings.Repeat("u", 8*1024)+`"}`)
		case 5:
			// 5. >64 KiB (70 KiB) 200 OK response (rejected cleanly while draining residual 6 KiB).
			_, _ = io.WriteString(w, buildLargeCMEKGCSObjectJSON("999", wantUpdated, wantMD5B64, "text/plain", len(payload), 70*1024))
		case 6:
			// 6. Subsequent valid 200 OK upload reusing the exact same TCP connection.
			_, _ = io.WriteString(w, largeValidWithTrailing)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	store, err := NewGCSBlobStore(
		context.Background(),
		option.WithEndpoint(srv.URL),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("NewGCSBlobStore() error = %v", err)
	}
	defer func() { _ = store.Close() }()

	// Call 1: 200 OK with >8 KiB JSON + trailing bytes.
	meta1, err := store.WriteObjectWithMetadata(context.Background(), bucket, "obj-1", "text/plain", payload)
	if err != nil {
		t.Fatalf("upload 1 error = %v", err)
	}
	if meta1.Version != "555" || meta1.MD5Hex != wantMD5Hex {
		t.Fatalf("upload 1 meta = %+v, want Version=555 MD5Hex=%s", meta1, wantMD5Hex)
	}

	// Call 2 (requests 2 & 3): 412 with 70 KiB error body -> GET 200 with >8 KiB JSON + trailing bytes.
	meta2, err := store.WriteObjectWithMetadata(context.Background(), bucket, "obj-1", "text/plain", payload)
	if err != nil {
		t.Fatalf("upload 2 (412 dedup) error = %v", err)
	}
	if meta2.Version != "555" || meta2.MD5Hex != wantMD5Hex {
		t.Fatalf("upload 2 meta = %+v, want Version=555 MD5Hex=%s", meta2, wantMD5Hex)
	}

	// Call 3 (request 4): 503 error response.
	if _, err := store.WriteObjectWithMetadata(context.Background(), bucket, "obj-3", "text/plain", payload); err == nil {
		t.Fatal("upload 3 (503) succeeded, want *GCSHTTPError")
	}

	// Call 4 (request 5): >64 KiB 200 OK response returns explicit error while draining residual bytes.
	if _, err := store.WriteObjectWithMetadata(context.Background(), bucket, "obj-4", "text/plain", payload); err == nil {
		t.Fatal("upload 4 (>64 KiB 200) succeeded, want oversize error")
	}

	// Call 5 (request 6): valid 200 OK upload succeeds on the reused connection.
	meta5, err := store.WriteObjectWithMetadata(context.Background(), bucket, "obj-5", "text/plain", payload)
	if err != nil {
		t.Fatalf("upload 5 error = %v", err)
	}
	if meta5.Version != "555" || meta5.MD5Hex != wantMD5Hex {
		t.Fatalf("upload 5 meta = %+v, want Version=555 MD5Hex=%s", meta5, wantMD5Hex)
	}

	if got := reqCount.Load(); got != 6 {
		t.Errorf("total HTTP requests = %d, want 6", got)
	}
	if got := newConns.Load(); got != 1 {
		t.Errorf("TCP StateNew connections = %d, want 1 (HTTP keep-alive reuse broken)", got)
	}
	mu.Lock()
	numAddrs := len(remoteAddrs)
	mu.Unlock()
	if numAddrs != 1 {
		t.Errorf("distinct client RemoteAddrs = %d, want 1", numAddrs)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGCSBlobStoreGDUStaysOnNonMTLSEndpointWhenMTLSAlways(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "always")

	const (
		wantBase = "https://storage.googleapis.com"
		wantHost = "storage.googleapis.com"
	)

	realStore, err := NewGCSBlobStore(context.Background(), option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("NewGCSBlobStore(real transport, MTLS=always) error = %v", err)
	}
	t.Cleanup(func() { _ = realStore.Close() })
	if realStore.baseURL != wantBase {
		t.Fatalf("realStore.baseURL = %q, want %q (must stay on non-mTLS GCS host on GDU)", realStore.baseURL, wantBase)
	}

	var gotHost string
	captureClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotHost = req.URL.Host
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"generation":"9"}`)),
			}, nil
		}),
	}
	store, err := NewGCSBlobStore(context.Background(), option.WithHTTPClient(captureClient))
	if err != nil {
		t.Fatalf("NewGCSBlobStore(capture, MTLS=always) error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if _, err := store.WriteObject(context.Background(), "gdu-bucket", "spans/obj", "application/octet-stream", []byte("payload")); err != nil {
		t.Fatalf("WriteObject() error = %v", err)
	}
	if gotHost != wantHost {
		t.Errorf("WriteObject host = %q, want %q under GOOGLE_API_USE_MTLS_ENDPOINT=always on GDU", gotHost, wantHost)
	}
}

func TestGCSBlobStoreUniverseDomainEndpointRouting(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

	cases := []struct {
		name     string
		opts     []option.ClientOption
		wantBase string
		wantHost string
	}{
		{
			name:     "default universe resolves to storage.googleapis.com",
			opts:     nil,
			wantBase: "https://storage.googleapis.com",
			wantHost: "storage.googleapis.com",
		},
		{
			name:     "custom universe_domain routes to storage.<universe_domain>",
			opts:     []option.ClientOption{option.WithUniverseDomain("apis-tpclp.goog")},
			wantBase: "https://storage.apis-tpclp.goog",
			wantHost: "storage.apis-tpclp.goog",
		},
		{
			name: "explicit endpoint overrides universe_domain template",
			opts: []option.ClientOption{
				option.WithUniverseDomain("apis-tpclp.goog"),
				option.WithEndpoint("https://custom-gcs.example.test"),
			},
			wantBase: "https://custom-gcs.example.test",
			wantHost: "custom-gcs.example.test",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Verify real googlehttp.NewClient endpoint resolution without WithHTTPClient.
			noAuthOpts := append([]option.ClientOption{option.WithoutAuthentication()}, tc.opts...)
			realStore, err := NewGCSBlobStore(context.Background(), noAuthOpts...)
			if err != nil {
				t.Fatalf("NewGCSBlobStore(real transport) error = %v", err)
			}
			t.Cleanup(func() { _ = realStore.Close() })
			if realStore.baseURL != tc.wantBase {
				t.Fatalf("realStore.baseURL = %q, want %q", realStore.baseURL, tc.wantBase)
			}

			// Verify WriteObject actually targets the resolved host.
			var gotHost, gotPath string
			captureClient := &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					gotHost = req.URL.Host
					gotPath = req.URL.Path
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"generation":"7"}`)),
					}, nil
				}),
			}
			captureOpts := append([]option.ClientOption{option.WithHTTPClient(captureClient)}, tc.opts...)
			store, err := NewGCSBlobStore(context.Background(), captureOpts...)
			if err != nil {
				t.Fatalf("NewGCSBlobStore(capture) error = %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })

			gen, err := store.WriteObject(context.Background(), "sovereign-bucket", "spans/obj", "application/octet-stream", []byte("payload"))
			if err != nil {
				t.Fatalf("WriteObject() error = %v", err)
			}
			if gen != "7" {
				t.Errorf("generation = %q, want 7", gen)
			}
			if gotHost != tc.wantHost {
				t.Errorf("WriteObject host = %q, want %q", gotHost, tc.wantHost)
			}
			if gotPath != "/upload/storage/v1/b/sovereign-bucket/o" {
				t.Errorf("WriteObject path = %q, want /upload/storage/v1/b/sovereign-bucket/o", gotPath)
			}
		})
	}

	t.Run("412 precondition failed follow-up metadata GET targets storage.<universe_domain>", func(t *testing.T) {
		const (
			wantHost = "storage.apis-tpclp.goog"
			bucket   = "sovereign-bucket"
			object   = "spans/2026-10-11/existing-obj"
			payload  = "sovereign-existing-payload"
		)
		sum := md5.Sum([]byte(payload))
		md5B64 := base64.StdEncoding.EncodeToString(sum[:])
		wantMD5Hex := hex.EncodeToString(sum[:])

		var postHost, getHost, getPath string
		captureClient := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch {
				case req.Method == http.MethodPost && req.URL.Path == "/upload/storage/v1/b/"+bucket+"/o":
					postHost = req.URL.Host
					return &http.Response{
						StatusCode: http.StatusPreconditionFailed,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"error":{"code":412,"message":"Precondition Failed"}}`)),
					}, nil
				case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/storage/v1/b/"+bucket+"/o/"):
					getHost = req.URL.Host
					getPath = req.URL.Path
					body := fmt.Sprintf(`{"generation":"55","size":"%d","contentType":"application/octet-stream","md5Hash":%q,"updated":"2026-10-11T12:00:00.123456Z"}`, len(payload), md5B64)
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(body)),
					}, nil
				default:
					return &http.Response{
						StatusCode: http.StatusNotFound,
						Header:     http.Header{},
						Body:       io.NopCloser(strings.NewReader("")),
					}, nil
				}
			}),
		}

		store, err := NewGCSBlobStore(
			context.Background(),
			option.WithUniverseDomain("apis-tpclp.goog"),
			option.WithHTTPClient(captureClient),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		meta, err := store.WriteObjectWithMetadata(context.Background(), bucket, object, "application/octet-stream", []byte(payload))
		if err != nil {
			t.Fatalf("WriteObjectWithMetadata() error = %v", err)
		}
		if postHost != wantHost {
			t.Errorf("412 POST host = %q, want %q", postHost, wantHost)
		}
		if getHost != wantHost {
			t.Errorf("412 follow-up GET host = %q, want %q", getHost, wantHost)
		}
		if getHost == "storage.googleapis.com" {
			t.Error("412 follow-up metadata GET leaked to storage.googleapis.com")
		}
		if getPath != "/storage/v1/b/"+bucket+"/o/"+object {
			t.Errorf("412 follow-up GET path = %q, want /storage/v1/b/%s/o/%s", getPath, bucket, object)
		}
		if meta.Version != "55" || meta.MD5Hex != wantMD5Hex || meta.UpdatedMicros == 0 {
			t.Errorf("412 parsed metadata = %+v, want Version=55 MD5Hex=%s UpdatedMicros>0", meta, wantMD5Hex)
		}
	})
}

func TestOffloaderQuarantineOffloadBoundsAndConcurrentPool(t *testing.T) {
	const (
		minOffload = 256 * 1024
		maxObject  = 4 * 1024 * 1024
		poolLimit  = 3
		numSpans   = 6
	)
	var (
		inFlight      atomic.Int32
		maxInFlight   atomic.Int32
		secondEntered = make(chan struct{})
		barrierOnce   sync.Once
	)
	store := &countingStore{
		writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (string, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)
			if cur >= 2 {
				barrierOnce.Do(func() { close(secondEntered) })
			} else {
				waitTimer := time.NewTimer(2 * time.Second)
				defer waitTimer.Stop()
				select {
				case <-secondEntered:
				case <-ctx.Done():
					return "", ctx.Err()
				case <-waitTimer.C:
					return "", errors.New("expected concurrent quarantine offload across worker pool")
				}
			}
			return "gen-1", nil
		},
	}

	off, err := New(store, Options{
		Bucket:         "q-bucket",
		MinBytes:       minOffload,
		MaxObjectBytes: maxObject,
		MaxConcurrency: poolLimit,
		Now:            func() time.Time { return fixedOffloadTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	gotMin, gotMax := off.QuarantineOffloadBounds()
	if gotMin != minOffload || gotMax != maxObject {
		t.Fatalf("QuarantineOffloadBounds() = (%d, %d), want (%d, %d)", gotMin, gotMax, minOffload, maxObject)
	}
	if nilMin, nilMax := (*Offloader)(nil).QuarantineOffloadBounds(); nilMin != 0 || nilMax != 0 {
		t.Fatalf("(*Offloader)(nil).QuarantineOffloadBounds() = (%d, %d), want (0, 0)", nilMin, nilMax)
	}

	td := ptrace.NewTraces()
	ss := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
	entries := make([]transform.QuarantineEntry, numSpans)
	for i := range numSpans {
		sp := ss.Spans().AppendEmpty()
		sp.SetName(fmt.Sprintf("span-%d", i))
		sp.Attributes().PutStr("payload", fmt.Sprintf("span-%d-", i)+strings.Repeat("x", 300*1024))
		entries[i] = transform.QuarantineEntry{Rejection: transform.Rejection{Index: i, Reason: transform.ReasonMissingTimestamp}}
	}

	opts := transform.Options{
		Limits:                     transform.DefaultLimits(),
		MaxQuarantinePayloadBytes:  1024 * 1024,
		PayloadOffloader:           off,
		QuarantinePayloadOffloader: off.OffloadQuarantine,
		Now:                        func() time.Time { return fixedOffloadTime },
	}
	rows := transform.SpanQuarantineRows(td, entries, opts)
	if len(rows) != numSpans {
		t.Fatalf("SpanQuarantineRows len = %d, want %d", len(rows), numSpans)
	}
	if got := maxInFlight.Load(); got < 2 || got > poolLimit {
		t.Fatalf("maxInFlight = %d, want in [2, %d]", got, poolLimit)
	}
	for i, r := range rows {
		if _, ok := r["payload_ref"].(transform.Row); !ok {
			t.Fatalf("row[%d] missing payload_ref: %#v", i, r)
		}
	}

	t.Run("concurrent_duplicate_quarantine_payloads_coalesce_via_DoMeta_with_metadata", func(t *testing.T) {
		// Pin one upload per duplicate payload in a batch with overlapping
		// callers: the 2s wait fails if callers never overlap, while in-flight
		// join semantics are pinned directly by
		// TestBatchUploadCacheWaiterTightDeadlineDoesNotFailFollowers.
		var dedupHits atomic.Int32
		var enteredOffload atomic.Int32
		secondArrived := make(chan struct{})
		secondArrivedOnce := sync.OnceFunc(func() { close(secondArrived) })
		metaStore := &blockingMetaStore{
			writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (ObjectMetadata, error) {
				waitTimer := time.NewTimer(2 * time.Second)
				defer waitTimer.Stop()
				select {
				case <-secondArrived:
				case <-ctx.Done():
					return ObjectMetadata{}, ctx.Err()
				case <-waitTimer.C:
					return ObjectMetadata{}, errors.New("expected concurrent duplicate quarantine offload arrival")
				}
				return ObjectMetadata{
					Version:       "gen-q-coalesced",
					UpdatedMicros: 1700000000654321,
				}, nil
			},
		}
		dupOff, err := New(metaStore, Options{
			Bucket:         "q-bucket",
			MinBytes:       minOffload,
			MaxObjectBytes: maxObject,
			MaxConcurrency: poolLimit,
			CacheSize:      0,
			Now:            func() time.Time { return fixedOffloadTime },
			OnDedupHit:     func() { dedupHits.Add(1) },
		})
		if err != nil {
			t.Fatal(err)
		}

		dupTD := ptrace.NewTraces()
		dupSS := dupTD.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
		dupEntries := make([]transform.QuarantineEntry, numSpans)
		sharedPayload := strings.Repeat("d", 300*1024)
		for i := range numSpans {
			sp := dupSS.Spans().AppendEmpty()
			sp.SetName("identical-span")
			sp.Attributes().PutStr("payload", sharedPayload)
			dupEntries[i] = transform.QuarantineEntry{Rejection: transform.Rejection{Index: i, Reason: transform.ReasonMissingTimestamp}}
		}

		dupRows := transform.SpanQuarantineRows(dupTD, dupEntries, transform.Options{
			Limits:                    transform.DefaultLimits(),
			MaxQuarantinePayloadBytes: 1024 * 1024,
			PayloadOffloader:          dupOff,
			QuarantinePayloadOffloader: func(ctx context.Context, signal string, payload []byte) transform.ObjectRef {
				if enteredOffload.Add(1) >= 2 {
					secondArrivedOnce()
				}
				return dupOff.OffloadQuarantine(ctx, signal, payload)
			},
			Now: func() time.Time { return fixedOffloadTime },
		})
		if len(dupRows) != numSpans {
			t.Fatalf("dupRows len = %d, want %d", len(dupRows), numSpans)
		}
		if got := metaStore.uploads.Load(); got != 1 {
			t.Fatalf("duplicate concurrent quarantine uploads = %d, want 1", got)
		}
		if got := dedupHits.Load(); got != numSpans-1 {
			t.Fatalf("dedupHits = %d, want %d", got, numSpans-1)
		}
		for i, r := range dupRows {
			refRow, ok := r["payload_ref"].(transform.Row)
			if !ok {
				t.Fatalf("dupRows[%d] missing payload_ref: %#v", i, r)
			}
			if refRow["version"] != "gen-q-coalesced" {
				t.Fatalf("dupRows[%d] version = %v, want gen-q-coalesced", i, refRow["version"])
			}
			details, _ := refRow["details"].(string)
			if !strings.Contains(details, `"updated":1700000000654321`) {
				t.Fatalf("dupRows[%d] details = %q, want updated=1700000000654321", i, details)
			}
		}
	})

	t.Run("quarantine_pool_deadline_and_single_upload_cancel_release_semaphore", func(t *testing.T) {
		const subMinOffload = 1024
		t.Run("concurrent_pool_respects_quarantine_deadline_and_releases_semaphore", func(t *testing.T) {
			var blockUploads atomic.Bool
			blockUploads.Store(true)
			entered := make(chan struct{})
			var enteredOnce sync.Once
			aborted := make(chan error, 4)
			var followArrivals atomic.Int32
			bothFollowIn := make(chan struct{})
			var bothFollowOnce sync.Once
			deadlineStore := &blockingMetaStore{
				writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (ObjectMetadata, error) {
					if blockUploads.Load() {
						enteredOnce.Do(func() { close(entered) })
						<-ctx.Done()
						aborted <- ctx.Err()
						return ObjectMetadata{}, ctx.Err()
					}
					if followArrivals.Add(1) == 2 {
						bothFollowOnce.Do(func() { close(bothFollowIn) })
					}
					select {
					case <-bothFollowIn:
						return ObjectMetadata{Version: "recovered-after-q-deadline"}, nil
					case <-ctx.Done():
						return ObjectMetadata{}, ctx.Err()
					}
				},
			}
			qOff, err := New(deadlineStore, Options{
				Bucket:         "q-bucket",
				MinBytes:       subMinOffload,
				MaxObjectBytes: maxObject,
				MaxConcurrency: 2,
				Timeout:        10 * time.Second,
				Now:            func() time.Time { return fixedOffloadTime },
			})
			if err != nil {
				t.Fatal(err)
			}

			subTD := ptrace.NewTraces()
			subSS := subTD.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
			subEntries := make([]transform.QuarantineEntry, 3)
			for i := range 3 {
				sp := subSS.Spans().AppendEmpty()
				sp.SetName(fmt.Sprintf("q-span-%d", i))
				sp.Attributes().PutStr("payload", fmt.Sprintf("q-%d-", i)+strings.Repeat("Q", 2*subMinOffload))
				subEntries[i] = transform.QuarantineEntry{Rejection: transform.Rejection{Index: i, Reason: transform.ReasonMissingTimestamp}}
			}

			qCtx, qCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer qCancel()
			start := time.Now()
			gotRows := transform.SpanQuarantineRows(subTD, subEntries, transform.Options{
				Context:                    qCtx,
				Limits:                     transform.DefaultLimits(),
				MaxQuarantinePayloadBytes:  1024 * 1024,
				PayloadOffloader:           qOff,
				QuarantinePayloadOffloader: qOff.OffloadQuarantine,
				Now:                        func() time.Time { return fixedOffloadTime },
			})
			if len(gotRows) != 0 {
				t.Fatalf("SpanQuarantineRows after budget expiry = %d rows, want 0", len(gotRows))
			}
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("SpanQuarantineRows took %v, want prompt ~200ms expiry", elapsed)
			}
			select {
			case <-entered:
			default:
				t.Fatal("concurrent quarantine worker never entered store upload before deadline")
			}
			abortErr := awaitOffloadValue(t, aborted, time.Second, "concurrent quarantine worker store upload abort at deadline")
			if !errors.Is(abortErr, context.DeadlineExceeded) {
				t.Fatalf("store abort err = %v, want context.DeadlineExceeded", abortErr)
			}

			blockUploads.Store(false)
			// Launch both follow-up uploads concurrently and hold them in the
			// fake store until both have entered simultaneously so leaking 1 of
			// the 2 semaphore permits fails reliably.
			type followOutcome struct {
				slot int
				refs []transform.PayloadRef
				err  error
			}
			followParentCtx, followParentCancel := context.WithCancel(context.Background())
			defer followParentCancel()
			followDone := make(chan followOutcome, 2)
			followDrained := 0
			for slot := range 2 {
				go func(slot int) {
					followCtx, followCancel := context.WithTimeout(followParentCtx, time.Second)
					defer followCancel()
					sp := ptrace.NewSpan()
					sp.Attributes().PutStr("k", fmt.Sprintf("slot-%d-", slot)+strings.Repeat("R", subMinOffload))
					refs, ferr := qOff.OffloadSpan(followCtx, sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					followDone <- followOutcome{slot: slot, refs: refs, err: ferr}
				}(slot)
			}
			defer func() {
				followParentCancel()
				for followDrained < 2 {
					drainOffloadValue(t, followDone, offloadTestWaitTimeout, "concurrent follow-up OffloadSpan")
					followDrained++
				}
			}()
			followErrs := make([]error, 2)
			followRefs := make([][]transform.PayloadRef, 2)
			for range 2 {
				out := awaitOffloadValue(t, followDone, offloadTestWaitTimeout, "concurrent follow-up OffloadSpan")
				followDrained++
				followRefs[out.slot] = out.refs
				followErrs[out.slot] = out.err
			}
			for slot := range 2 {
				if followErrs[slot] != nil || len(followRefs[slot]) != 1 || followRefs[slot][0].ObjectRef.Version != "recovered-after-q-deadline" {
					t.Fatalf("concurrent follow-up OffloadSpan[%d] = (%+v, %v), want immediate recovery of both semaphore permits", slot, followRefs[slot], followErrs[slot])
				}
			}
		})

		t.Run("single_eligible_quarantine_upload_honors_explicit_cancel", func(t *testing.T) {
			started := make(chan struct{})
			var startedOnce sync.Once
			aborted := make(chan error, 2)
			cancelStore := &blockingMetaStore{
				writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (ObjectMetadata, error) {
					startedOnce.Do(func() { close(started) })
					<-ctx.Done()
					aborted <- ctx.Err()
					return ObjectMetadata{}, ctx.Err()
				},
			}
			cOff, err := New(cancelStore, Options{
				Bucket:         "q-bucket",
				MinBytes:       subMinOffload,
				MaxObjectBytes: maxObject,
				MaxConcurrency: 2,
				Timeout:        10 * time.Second,
				Now:            func() time.Time { return fixedOffloadTime },
			})
			if err != nil {
				t.Fatal(err)
			}

			mixedTD := ptrace.NewTraces()
			mixedSS := mixedTD.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
			smallSpan := mixedSS.Spans().AppendEmpty()
			smallSpan.SetName("small-inline")
			smallSpan.Attributes().PutStr("k", "tiny")
			bigSpan := mixedSS.Spans().AppendEmpty()
			bigSpan.SetName("single-deferred")
			bigSpan.Attributes().PutStr("payload", strings.Repeat("C", 2*subMinOffload))
			mixedEntries := []transform.QuarantineEntry{
				{Rejection: transform.Rejection{Index: 0, Reason: transform.ReasonMissingTimestamp}},
				{Rejection: transform.Rejection{Index: 1, Reason: transform.ReasonMissingTimestamp}},
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan []transform.Row, 1)
			doneDrained := false
			go func() {
				done <- transform.SpanQuarantineRows(mixedTD, mixedEntries, transform.Options{
					Context:                    ctx,
					Limits:                     transform.DefaultLimits(),
					MaxQuarantinePayloadBytes:  1024 * 1024,
					PayloadOffloader:           cOff,
					QuarantinePayloadOffloader: cOff.OffloadQuarantine,
					Now:                        func() time.Time { return fixedOffloadTime },
				})
			}()
			defer func() {
				cancel()
				if !doneDrained {
					drainOffloadValue(t, done, offloadTestWaitTimeout, "SpanQuarantineRows after cancel")
				}
			}()

			awaitOffloadSignal(t, started, 2*time.Second, "single eligible quarantine upload start")
			cancel()

			abortErr := awaitOffloadValue(t, aborted, time.Second, "single eligible quarantine upload abort after cancel")
			if !errors.Is(abortErr, context.Canceled) {
				t.Fatalf("store abort err = %v, want context.Canceled", abortErr)
			}
			_ = awaitOffloadValue(t, done, time.Second, "SpanQuarantineRows return after cancel")
			doneDrained = true
		})
	})
}

func TestOffloadDeduplicatesDuplicateMapKeysWhileKeepingDistinctKeys(t *testing.T) {
	store := NewMemoryBlobStore()
	off, err := New(store, Options{
		Bucket:         "dup-key-bucket",
		Prefix:         "otel",
		MinBytes:       32,
		MaxObjectBytes: 4096,
		Now:            func() time.Time { return fixedOffloadTime },
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	firstPrompt := strings.Repeat("P", 64)
	secondPrompt := strings.Repeat("Q", 64)

	t.Run("log_duplicate_prompt_keys_emit_single_ref", func(t *testing.T) {
		raw := fmt.Sprintf(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","body":{"kvlistValue":{"values":[`+
			`{"key":"body_dup","value":{"stringValue":%q}},`+
			`{"key":"body_dup","value":{"stringValue":%q}}`+
			`]}},"attributes":[`+
			`{"key":"prompt","value":{"stringValue":%q}},`+
			`{"key":"prompt","value":{"stringValue":%q}},`+
			`{"key":"nested","value":{"kvlistValue":{"values":[`+
			`{"key":"dup","value":{"stringValue":%q}},`+
			`{"key":"dup","value":{"stringValue":%q}}`+
			`]}}}`+
			`]}]}]}]}`, firstPrompt, secondPrompt, firstPrompt, secondPrompt, firstPrompt, secondPrompt)
		ld, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs([]byte(raw))
		if err != nil {
			t.Fatalf("UnmarshalLogs: %v", err)
		}
		rl := ld.ResourceLogs().At(0)
		sl := rl.ScopeLogs().At(0)
		lr := sl.LogRecords().At(0)

		refs, err := off.OffloadLog(t.Context(), lr, rl.Resource(), sl.Scope())
		if err != nil {
			t.Fatalf("OffloadLog: %v", err)
		}
		if len(refs) != 3 {
			t.Fatalf("OffloadLog refs len = %d, want 3 (body.body_dup, attributes.nested.dup, attributes.prompt): %+v", len(refs), refs)
		}
		if refs[0].AttributePath != "body.body_dup" || refs[1].AttributePath != "attributes.nested.dup" || refs[2].AttributePath != "attributes.prompt" {
			t.Fatalf("refs paths = [%q, %q, %q], want [body.body_dup, attributes.nested.dup, attributes.prompt]", refs[0].AttributePath, refs[1].AttributePath, refs[2].AttributePath)
		}
		sum := sha256.Sum256([]byte(firstPrompt))
		wantSHA := hex.EncodeToString(sum[:])
		if refs[0].SHA256 != wantSHA || refs[1].SHA256 != wantSHA || refs[2].SHA256 != wantSHA {
			t.Fatalf("refs SHAs = [%q, %q, %q], want first-entry SHA %q", refs[0].SHA256, refs[1].SHA256, refs[2].SHA256, wantSHA)
		}
	})

	t.Run("span_duplicate_prompt_keys_emit_single_ref", func(t *testing.T) {
		raw := fmt.Sprintf(`{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000","attributes":[`+
			`{"key":"prompt","value":{"stringValue":%q}},`+
			`{"key":"prompt","value":{"stringValue":%q}}`+
			`],"events":[{"timeUnixNano":"1700000000500000000","name":"ev","attributes":[`+
			`{"key":"ev_payload","value":{"stringValue":%q}},`+
			`{"key":"ev_payload","value":{"stringValue":%q}}`+
			`]}],"links":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060709","attributes":[`+
			`{"key":"link_payload","value":{"stringValue":%q}},`+
			`{"key":"link_payload","value":{"stringValue":%q}}`+
			`]}]}]}]}]}`, firstPrompt, secondPrompt, firstPrompt, secondPrompt, firstPrompt, secondPrompt)
		td, err := (&ptrace.JSONUnmarshaler{}).UnmarshalTraces([]byte(raw))
		if err != nil {
			t.Fatalf("UnmarshalTraces: %v", err)
		}
		rs := td.ResourceSpans().At(0)
		ss := rs.ScopeSpans().At(0)
		sp := ss.Spans().At(0)

		refs, err := off.OffloadSpan(t.Context(), sp, rs.Resource(), ss.Scope())
		if err != nil {
			t.Fatalf("OffloadSpan: %v", err)
		}
		if len(refs) != 3 {
			t.Fatalf("OffloadSpan refs len = %d, want 3 (attributes.prompt, events[0].attributes.ev_payload, links[0].attributes.link_payload): %+v", len(refs), refs)
		}
		if refs[0].AttributePath != "attributes.prompt" || refs[1].AttributePath != "events[0].attributes.ev_payload" || refs[2].AttributePath != "links[0].attributes.link_payload" {
			t.Fatalf("refs paths = [%q, %q, %q], want [attributes.prompt, events[0].attributes.ev_payload, links[0].attributes.link_payload]", refs[0].AttributePath, refs[1].AttributePath, refs[2].AttributePath)
		}
		sum := sha256.Sum256([]byte(firstPrompt))
		wantSHA := hex.EncodeToString(sum[:])
		if refs[0].SHA256 != wantSHA || refs[1].SHA256 != wantSHA || refs[2].SHA256 != wantSHA {
			t.Fatalf("refs SHAs = [%q, %q, %q], want first-entry SHA %q", refs[0].SHA256, refs[1].SHA256, refs[2].SHA256, wantSHA)
		}
	})

	t.Run("distinct_keys_with_identical_content_emit_two_refs", func(t *testing.T) {
		lr := plog.NewLogRecord()
		lr.Attributes().PutStr("prompt_a", firstPrompt)
		lr.Attributes().PutStr("prompt_b", firstPrompt)

		refs, err := off.OffloadLog(t.Context(), lr, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil {
			t.Fatalf("OffloadLog: %v", err)
		}
		if len(refs) != 2 {
			t.Fatalf("OffloadLog distinct-key identical-content refs len = %d, want 2: %+v", len(refs), refs)
		}
		if refs[0].AttributePath != "attributes.prompt_a" || refs[1].AttributePath != "attributes.prompt_b" {
			t.Fatalf("refs paths = [%q, %q], want [attributes.prompt_a, attributes.prompt_b]", refs[0].AttributePath, refs[1].AttributePath)
		}
		if refs[0].ObjectRef.URI != refs[1].ObjectRef.URI {
			t.Fatalf("URIs = (%q, %q), want identical content-addressed URI", refs[0].ObjectRef.URI, refs[1].ObjectRef.URI)
		}
	})
}

type countingReadCloser struct {
	reader           io.Reader
	readBytes        int
	readBytesAtClose int
	closed           bool
	closeCalls       int
	closeErr         error
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := c.reader.Read(p)
	c.readBytes += n
	return n, err
}

func (c *countingReadCloser) Close() error {
	c.closeCalls++
	if !c.closed {
		c.closed = true
		c.readBytesAtClose = c.readBytes
	}
	return c.closeErr
}

type endlessByteReader byte

func (b endlessByteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}

type errAfterReader struct {
	prefix []byte
	err    error
	offset int
}

func (r *errAfterReader) Read(p []byte) (int, error) {
	if r.offset < len(r.prefix) {
		n := copy(p, r.prefix[r.offset:])
		r.offset += n
		if r.offset == len(r.prefix) {
			return n, r.err
		}
		return n, nil
	}
	return 0, r.err
}

func TestReadAndCloseGCSResponseBody(t *testing.T) {
	t.Run("nil_body", func(t *testing.T) {
		got, truncated, err := readAndCloseGCSResponseBody(nil)
		if err != nil || truncated || got != nil {
			t.Fatalf("readAndCloseGCSResponseBody(nil) = (%v, %v, %v), want (nil, false, nil)",
				got, truncated, err)
		}
	})

	t.Run("within_cap", func(t *testing.T) {
		payload := strings.Repeat("a", 512)
		rc := &countingReadCloser{reader: strings.NewReader(payload)}
		got, truncated, err := readAndCloseGCSResponseBody(rc)
		if err != nil || truncated || string(got) != payload {
			t.Fatalf("readAndCloseGCSResponseBody(within_cap) = (len=%d, truncated=%v, err=%v), want len=%d truncated=false err=nil",
				len(got), truncated, err, len(payload))
		}
		if rc.readBytes != len(payload) || rc.readBytesAtClose != len(payload) || rc.closeCalls != 1 {
			t.Fatalf("readAndCloseGCSResponseBody(within_cap): readBytes=%d readBytesAtClose=%d closeCalls=%d, want (%d, %d, 1)",
				rc.readBytes, rc.readBytesAtClose, rc.closeCalls, len(payload), len(payload))
		}
	})

	t.Run("exact_cap_boundary", func(t *testing.T) {
		payload := strings.Repeat("b", maxGCSResponseBytes)
		rc := &countingReadCloser{reader: strings.NewReader(payload)}
		got, truncated, err := readAndCloseGCSResponseBody(rc)
		if err != nil || truncated || len(got) != maxGCSResponseBytes {
			t.Fatalf("readAndCloseGCSResponseBody(exact_cap) = (len=%d, truncated=%v, err=%v), want len=%d truncated=false err=nil",
				len(got), truncated, err, maxGCSResponseBytes)
		}
		if rc.readBytes != maxGCSResponseBytes || rc.readBytesAtClose != maxGCSResponseBytes || rc.closeCalls != 1 {
			t.Fatalf("readAndCloseGCSResponseBody(exact_cap): readBytes=%d readBytesAtClose=%d closeCalls=%d, want (%d, %d, 1)",
				rc.readBytes, rc.readBytesAtClose, rc.closeCalls, maxGCSResponseBytes, maxGCSResponseBytes)
		}
	})

	t.Run("exceeds_cap_bounded_drain_finite", func(t *testing.T) {
		const extra = 1024
		total := maxGCSResponseBytes + extra
		payload := strings.Repeat("c", total)
		rc := &countingReadCloser{reader: strings.NewReader(payload)}
		got, truncated, err := readAndCloseGCSResponseBody(rc)
		if err != nil || !truncated || len(got) != maxGCSResponseBytes {
			t.Fatalf("readAndCloseGCSResponseBody(finite_over_cap) = (len=%d, truncated=%v, err=%v), want len=%d truncated=true err=nil",
				len(got), truncated, err, maxGCSResponseBytes)
		}
		if rc.readBytes != total || rc.closeCalls != 1 {
			t.Fatalf("readAndCloseGCSResponseBody(finite_over_cap): readBytes=%d closeCalls=%d, want (%d, 1)",
				rc.readBytes, rc.closeCalls, total)
		}
		if rc.readBytesAtClose != total {
			t.Fatalf("readAndCloseGCSResponseBody(finite_over_cap): readBytesAtClose=%d, want %d (drain must finish before Close)",
				rc.readBytesAtClose, total)
		}
	})

	t.Run("exceeds_cap_bounded_drain_on_endless_body", func(t *testing.T) {
		rc := &countingReadCloser{reader: endlessByteReader('x')}
		got, truncated, err := readAndCloseGCSResponseBody(rc)
		if err != nil || !truncated || len(got) != maxGCSResponseBytes {
			t.Fatalf("readAndCloseGCSResponseBody(endless) = (len=%d, truncated=%v, err=%v), want len=%d truncated=true err=nil",
				len(got), truncated, err, maxGCSResponseBytes)
		}
		const wantMaxRead = maxGCSResponseBytes + 1 + maxGCSDrainBytes
		if rc.readBytes != wantMaxRead || rc.closeCalls != 1 {
			t.Fatalf("readAndCloseGCSResponseBody(endless): readBytes=%d closeCalls=%d, want (%d, 1)",
				rc.readBytes, rc.closeCalls, wantMaxRead)
		}
		if rc.readBytesAtClose != wantMaxRead {
			t.Fatalf("readAndCloseGCSResponseBody(endless): readBytesAtClose=%d, want %d (drain must finish before Close)",
				rc.readBytesAtClose, wantMaxRead)
		}
	})

	t.Run("read_error_returns_error_and_closes_once", func(t *testing.T) {
		readBoom := errors.New("stream reset")
		rc := &countingReadCloser{
			reader: &errAfterReader{prefix: []byte(`{"gen`), err: readBoom},
		}
		got, truncated, err := readAndCloseGCSResponseBody(rc)
		if !errors.Is(err, readBoom) || truncated || string(got) != `{"gen` {
			t.Fatalf("readAndCloseGCSResponseBody(read_error) = (%q, %v, %v), want (%q, false, %v)",
				got, truncated, err, `{"gen`, readBoom)
		}
		if rc.readBytes != len(`{"gen`) || rc.readBytesAtClose != len(`{"gen`) || rc.closeCalls != 1 {
			t.Fatalf("readAndCloseGCSResponseBody(read_error): readBytes=%d readBytesAtClose=%d closeCalls=%d, want (%d, %d, 1)",
				rc.readBytes, rc.readBytesAtClose, rc.closeCalls, len(`{"gen`), len(`{"gen`))
		}
	})
}

func TestBuildGCSURLs(t *testing.T) {
	const (
		bucket = "my-bucket"
		object = "otel-offload/spans/2026-10-11/abc/def"
	)

	t.Run("preserves_base_path_and_reencodes_query_params", func(t *testing.T) {
		base := "https://gcs-proxy.test/prefix/?trace=1&msg=a%20b"

		uploadStr, err := buildGCSUploadURL(base, bucket, object, "")
		if err != nil {
			t.Fatalf("buildGCSUploadURL() error = %v", err)
		}
		uploadURL, err := url.Parse(uploadStr)
		if err != nil {
			t.Fatalf("url.Parse(upload) error = %v", err)
		}
		if uploadURL.EscapedPath() != "/prefix/upload/storage/v1/b/"+bucket+"/o" {
			t.Errorf("upload EscapedPath = %q", uploadURL.EscapedPath())
		}
		if uploadURL.Query().Get("trace") != "1" || uploadURL.Query().Get("msg") != "a b" {
			t.Errorf("upload query = %q, want trace=1 and msg='a b'", uploadURL.RawQuery)
		}
		if !strings.Contains(uploadURL.RawQuery, "msg=a+b") {
			t.Errorf("upload RawQuery = %q, expected url.Values re-encoding msg=a+b", uploadURL.RawQuery)
		}
		if uploadURL.Query().Get("fields") != gcsObjectMetadataFields || uploadURL.Query().Get("name") != object {
			t.Errorf("upload query missing GCS params: %q", uploadURL.RawQuery)
		}

		metaStr, err := buildGCSMetadataURL(base, bucket, object)
		if err != nil {
			t.Fatalf("buildGCSMetadataURL() error = %v", err)
		}
		metaURL, err := url.Parse(metaStr)
		if err != nil {
			t.Fatalf("url.Parse(meta) error = %v", err)
		}
		wantMetaEscaped := "/prefix/storage/v1/b/" + bucket + "/o/otel-offload%2Fspans%2F2026-10-11%2Fabc%2Fdef"
		if metaURL.EscapedPath() != wantMetaEscaped {
			t.Errorf("meta EscapedPath = %q, want %q", metaURL.EscapedPath(), wantMetaEscaped)
		}
		if metaURL.Query().Get("trace") != "1" || !strings.Contains(metaURL.RawQuery, "msg=a+b") {
			t.Errorf("meta RawQuery = %q, want trace=1 and msg=a+b", metaURL.RawQuery)
		}
		if metaURL.Query().Get("fields") != gcsObjectMetadataFields {
			t.Errorf("meta query missing fields: %q", metaURL.RawQuery)
		}
	})

	t.Run("preserves_trailing_encoded_slash_without_desync", func(t *testing.T) {
		for _, base := range []string{
			"https://gcs-proxy.test/proxy%2F",
			"https://gcs-proxy.test/proxy%2F/",
		} {
			uploadStr, err := buildGCSUploadURL(base, bucket, object, "")
			if err != nil {
				t.Fatalf("buildGCSUploadURL(%q) error = %v", base, err)
			}
			uploadURL, err := url.Parse(uploadStr)
			if err != nil {
				t.Fatalf("url.Parse(upload %q) error = %v", uploadStr, err)
			}
			wantUploadEscaped := "/proxy%2F/upload/storage/v1/b/" + bucket + "/o"
			if uploadURL.EscapedPath() != wantUploadEscaped {
				t.Errorf("base=%q upload EscapedPath = %q, want %q", base, uploadURL.EscapedPath(), wantUploadEscaped)
			}

			metaStr, err := buildGCSMetadataURL(base, bucket, object)
			if err != nil {
				t.Fatalf("buildGCSMetadataURL(%q) error = %v", base, err)
			}
			metaURL, err := url.Parse(metaStr)
			if err != nil {
				t.Fatalf("url.Parse(meta %q) error = %v", metaStr, err)
			}
			wantMetaEscaped := "/proxy%2F/storage/v1/b/" + bucket + "/o/otel-offload%2Fspans%2F2026-10-11%2Fabc%2Fdef"
			if metaURL.EscapedPath() != wantMetaEscaped {
				t.Errorf("base=%q meta EscapedPath = %q, want %q", base, metaURL.EscapedPath(), wantMetaEscaped)
			}
			if metaURL.RawPath != wantMetaEscaped {
				t.Errorf("base=%q meta RawPath = %q, want %q", base, metaURL.RawPath, wantMetaEscaped)
			}
		}
	})

	t.Run("trims_repeated_trailing_slashes_before_query", func(t *testing.T) {
		for base, wantPrefix := range map[string]string{
			"https://gcs-proxy.test/proxy//?trace=1":    "/proxy",
			"https://gcs-proxy.test/proxy%2F//?trace=1": "/proxy%2F",
		} {
			uploadStr, err := buildGCSUploadURL(base, bucket, object, "")
			if err != nil {
				t.Fatalf("buildGCSUploadURL(%q) error = %v", base, err)
			}
			uploadURL, err := url.Parse(uploadStr)
			if err != nil {
				t.Fatalf("url.Parse(upload %q) error = %v", uploadStr, err)
			}
			if got, want := uploadURL.EscapedPath(), wantPrefix+"/upload/storage/v1/b/"+bucket+"/o"; got != want {
				t.Errorf("base=%q upload EscapedPath = %q, want %q", base, got, want)
			}
			metaStr, err := buildGCSMetadataURL(base, bucket, object)
			if err != nil {
				t.Fatalf("buildGCSMetadataURL(%q) error = %v", base, err)
			}
			metaURL, err := url.Parse(metaStr)
			if err != nil {
				t.Fatalf("url.Parse(meta %q) error = %v", metaStr, err)
			}
			if got, want := metaURL.EscapedPath(), wantPrefix+"/storage/v1/b/"+bucket+"/o/otel-offload%2Fspans%2F2026-10-11%2Fabc%2Fdef"; got != want {
				t.Errorf("base=%q meta EscapedPath = %q, want %q", base, got, want)
			}
		}
	})

	t.Run("gcs_params_override_base_query_collisions", func(t *testing.T) {
		base := "https://gcs-proxy.test/p?fields=name&name=wrong&uploadType=resumable"
		uploadStr, err := buildGCSUploadURL(base, bucket, object, "")
		if err != nil {
			t.Fatal(err)
		}
		uploadURL, err := url.Parse(uploadStr)
		if err != nil {
			t.Fatal(err)
		}
		if got := uploadURL.Query().Get("fields"); got != gcsObjectMetadataFields {
			t.Errorf("upload fields = %q, want %q", got, gcsObjectMetadataFields)
		}
		if got := uploadURL.Query().Get("name"); got != object {
			t.Errorf("upload name = %q, want %q", got, object)
		}
		if got := uploadURL.Query().Get("uploadType"); got != "media" {
			t.Errorf("upload uploadType = %q, want media", got)
		}
	})

	t.Run("preserves_trailing_slash_in_query_value", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		store, err := NewGCSBlobStore(
			t.Context(),
			option.WithEndpoint("https://gcs-proxy.test/proxy//?trace=tenant/"),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		uploadStr, err := buildGCSUploadURL(store.baseURL, bucket, object, "")
		if err != nil {
			t.Fatalf("buildGCSUploadURL(%q) error = %v", store.baseURL, err)
		}
		uploadURL, err := url.Parse(uploadStr)
		if err != nil {
			t.Fatalf("url.Parse(upload %q) error = %v", uploadStr, err)
		}
		if got, want := uploadURL.EscapedPath(), "/proxy/upload/storage/v1/b/"+bucket+"/o"; got != want {
			t.Errorf("upload EscapedPath = %q, want %q", got, want)
		}
		if got := uploadURL.Query().Get("trace"); got != "tenant/" {
			t.Errorf("upload trace = %q, want %q", got, "tenant/")
		}

		metaStr, err := buildGCSMetadataURL(store.baseURL, bucket, object)
		if err != nil {
			t.Fatalf("buildGCSMetadataURL(%q) error = %v", store.baseURL, err)
		}
		metaURL, err := url.Parse(metaStr)
		if err != nil {
			t.Fatalf("url.Parse(meta %q) error = %v", metaStr, err)
		}
		wantMetaEscaped := "/proxy/storage/v1/b/" + bucket + "/o/otel-offload%2Fspans%2F2026-10-11%2Fabc%2Fdef"
		if metaURL.EscapedPath() != wantMetaEscaped {
			t.Errorf("meta EscapedPath = %q, want %q", metaURL.EscapedPath(), wantMetaEscaped)
		}
		if got := metaURL.Query().Get("trace"); got != "tenant/" {
			t.Errorf("meta trace = %q, want %q", got, "tenant/")
		}
	})
}

func TestGCSBlobStoreResponseHandlingEdgeCases(t *testing.T) {
	const (
		bucket     = "edge-bucket"
		objectPath = "otel-offload/spans/2026-10-11/abc/def"
	)
	payload := []byte(strings.Repeat("R", 64))
	md5Sum := md5.Sum(payload)
	wantMD5Hex := hex.EncodeToString(md5Sum[:])
	wantMD5B64 := base64.StdEncoding.EncodeToString(md5Sum[:])

	t.Run("412_metadata_get_preserves_endpoint_prefix_and_query", func(t *testing.T) {
		var mu sync.Mutex
		var gotUploadPath, gotUploadTrace, gotUploadFields string
		var gotMetaPath, gotMetaEscapedPath, gotMetaTrace, gotMetaFields string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/proxy/upload/storage/v1/b/"+bucket+"/o":
				mu.Lock()
				gotUploadPath = r.URL.Path
				gotUploadTrace = r.URL.Query().Get("trace")
				gotUploadFields = r.URL.Query().Get("fields")
				mu.Unlock()
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = io.WriteString(w, `{"error":{"code":412}}`)
			case r.Method == http.MethodGet && r.URL.Path == "/proxy/storage/v1/b/"+bucket+"/o/"+objectPath:
				mu.Lock()
				gotMetaPath = r.URL.Path
				gotMetaEscapedPath = r.URL.EscapedPath()
				gotMetaTrace = r.URL.Query().Get("trace")
				gotMetaFields = r.URL.Query().Get("fields")
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation":  "888",
					"size":        fmt.Sprintf("%d", len(payload)),
					"contentType": "text/plain; charset=utf-8",
					"md5Hash":     wantMD5B64,
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			t.Context(),
			option.WithEndpoint(srv.URL+"/proxy//?trace=tenant/"),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		meta, err := store.WriteObjectWithMetadata(t.Context(), bucket, objectPath, "text/plain; charset=utf-8", payload)
		if err != nil {
			t.Fatalf("WriteObjectWithMetadata() error = %v", err)
		}
		mu.Lock()
		snapUploadPath := gotUploadPath
		snapUploadTrace := gotUploadTrace
		snapUploadFields := gotUploadFields
		snapMetaPath := gotMetaPath
		snapMetaEscapedPath := gotMetaEscapedPath
		snapMetaTrace := gotMetaTrace
		snapMetaFields := gotMetaFields
		mu.Unlock()

		if snapUploadPath != "/proxy/upload/storage/v1/b/"+bucket+"/o" || snapUploadTrace != "tenant/" || snapUploadFields != gcsObjectMetadataFields {
			t.Errorf("upload request = (%q, trace=%q, fields=%q)", snapUploadPath, snapUploadTrace, snapUploadFields)
		}
		wantEscaped := "/proxy/storage/v1/b/" + bucket + "/o/otel-offload%2Fspans%2F2026-10-11%2Fabc%2Fdef"
		if snapMetaPath != "/proxy/storage/v1/b/"+bucket+"/o/"+objectPath || snapMetaEscapedPath != wantEscaped || snapMetaTrace != "tenant/" || snapMetaFields != gcsObjectMetadataFields {
			t.Errorf("meta GET = (path=%q, escaped=%q, trace=%q, fields=%q)", snapMetaPath, snapMetaEscapedPath, snapMetaTrace, snapMetaFields)
		}
		if meta.Version != "888" || meta.MD5Hex != wantMD5Hex {
			t.Errorf("meta = %+v, want Version=888 MD5Hex=%s", meta, wantMD5Hex)
		}
	})

	t.Run("upload_2xx_read_error_closes_body", func(t *testing.T) {
		readBoom := errors.New("upload body read reset")
		rc := &countingReadCloser{
			reader: &errAfterReader{prefix: []byte(`{"generation":"1"`), err: readBoom},
		}
		client := &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       rc,
				}, nil
			}),
		}
		store, err := NewGCSBlobStore(t.Context(), option.WithHTTPClient(client))
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		_, err = store.WriteObjectWithMetadata(t.Context(), bucket, objectPath, "text/plain", payload)
		if !errors.Is(err, readBoom) || !strings.Contains(err.Error(), "reading GCS upload response") {
			t.Fatalf("WriteObjectWithMetadata() err = %v, want wrapped %v with reading GCS upload response", err, readBoom)
		}
		if rc.closeCalls != 1 {
			t.Errorf("upload resp.Body.Close() calls = %d, want 1", rc.closeCalls)
		}
		if code, perm := ClassifyOffloadError(err); code != "unknown" || perm {
			t.Errorf("ClassifyOffloadError = (%q, %v), want (unknown, false)", code, perm)
		}
	})

	t.Run("metadata_get_read_error_closes_both_bodies", func(t *testing.T) {
		readBoom := errors.New("metadata body read reset")
		uploadRC := &countingReadCloser{reader: strings.NewReader(`{"error":{"code":412}}`)}
		metaRC := &countingReadCloser{
			reader: &errAfterReader{prefix: []byte(`{"generation":"1"`), err: readBoom},
		}
		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodPost {
					return &http.Response{
						StatusCode: http.StatusPreconditionFailed,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       uploadRC,
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       metaRC,
				}, nil
			}),
		}
		store, err := NewGCSBlobStore(t.Context(), option.WithHTTPClient(client))
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		_, err = store.WriteObjectWithMetadata(t.Context(), bucket, objectPath, "text/plain", payload)
		if !errors.Is(err, readBoom) || !strings.Contains(err.Error(), "reading existing GCS object metadata") {
			t.Fatalf("WriteObjectWithMetadata() err = %v, want wrapped %v with reading existing GCS object metadata", err, readBoom)
		}
		if uploadRC.closeCalls != 1 || metaRC.closeCalls != 1 {
			t.Errorf("closeCalls = (upload=%d, meta=%d), want (1, 1)", uploadRC.closeCalls, metaRC.closeCalls)
		}
		if code, perm := ClassifyOffloadError(err); code != "unknown" || perm {
			t.Errorf("ClassifyOffloadError = (%q, %v), want (unknown, false)", code, perm)
		}
	})

	t.Run("non_2xx_response_closes_body", func(t *testing.T) {
		rc := &countingReadCloser{reader: strings.NewReader(`{"error":{"code":503}}`)}
		client := &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Status:     "503 Service Unavailable",
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       rc,
				}, nil
			}),
		}
		store, err := NewGCSBlobStore(t.Context(), option.WithHTTPClient(client))
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		_, err = store.WriteObjectWithMetadata(t.Context(), bucket, objectPath, "text/plain", payload)
		var httpErr *GCSHTTPError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("WriteObjectWithMetadata() err = %v, want *GCSHTTPError 503", err)
		}
		if rc.closeCalls != 1 {
			t.Errorf("non-2xx resp.Body.Close() calls = %d, want 1", rc.closeCalls)
		}
	})

	t.Run("canceled_context_before_412_metadata_get_skips_get", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var getCalls atomic.Int32
		rc := &countingReadCloser{reader: strings.NewReader(`{"error":{"code":412}}`)}
		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodPost {
					cancel()
					return &http.Response{
						StatusCode: http.StatusPreconditionFailed,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       rc,
					}, nil
				}
				getCalls.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"generation":"1"}`)),
				}, nil
			}),
		}
		store, err := NewGCSBlobStore(t.Context(), option.WithHTTPClient(client))
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		_, err = store.WriteObjectWithMetadata(ctx, bucket, objectPath, "text/plain", payload)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("WriteObjectWithMetadata() err = %v, want context.Canceled", err)
		}
		if getCalls.Load() != 0 {
			t.Errorf("follow-up metadata GET calls = %d, want 0 when context already canceled", getCalls.Load())
		}
		if rc.closeCalls != 1 {
			t.Errorf("412 resp.Body.Close() calls = %d, want 1", rc.closeCalls)
		}
	})

	t.Run("missing_generation_is_retryable_and_recovers_on_retry", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if attempts.Add(1) == 1 {
				_, _ = io.WriteString(w, `{}`)
				return
			}
			_, _ = io.WriteString(w, `{"generation":"789","md5Hash":"`+wantMD5B64+`"}`)
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			t.Context(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		off, err := New(store, Options{
			Bucket:         bucket,
			MinBytes:       16,
			MaxObjectBytes: 512,
			CacheSize:      8,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", string(payload))
		refs, err := off.OffloadSpan(t.Context(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err == nil || len(refs) != 0 {
			t.Fatalf("first OffloadSpan() = (%+v, %v), want retryable error", refs, err)
		}
		if IsPermanentOffloadError(err) {
			t.Fatalf("missing generation error classified as permanent (%v), want retryable", err)
		}
		if got, _ := sp.Attributes().Get("prompt"); got.Str() != string(payload) {
			t.Fatalf("failed upload mutated prompt attribute to %q", got.Str())
		}

		// Retry must not hit a poisoned LRU entry and must succeed.
		refs2, err := off.OffloadSpan(t.Context(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil || len(refs2) != 1 || refs2[0].ObjectRef.Version != "789" {
			t.Fatalf("retry OffloadSpan() = (%+v, %v), want 1 ref with Version=789", refs2, err)
		}
		if attempts.Load() != 2 {
			t.Errorf("upload attempts = %d, want 2", attempts.Load())
		}
	})

	t.Run("upload_200_padded_generation", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"generation":" 123 ","md5Hash":"`+wantMD5B64+`"}`)
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			t.Context(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		meta, err := store.WriteObjectWithMetadata(t.Context(), bucket, objectPath, "text/plain", payload)
		if err != nil {
			t.Fatalf("WriteObjectWithMetadata() error = %v", err)
		}
		if meta.Version != "123" || meta.MD5Hex != wantMD5Hex {
			t.Errorf("meta = %+v, want Version=%q MD5Hex=%s", meta, "123", wantMD5Hex)
		}
	})

	t.Run("meta_412_get_padded_generation", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost:
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = io.WriteString(w, `{"error":{"code":412}}`)
			case http.MethodGet:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation":  " 123 ",
					"size":        fmt.Sprintf("%d", len(payload)),
					"contentType": "text/plain",
					"md5Hash":     wantMD5B64,
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(
			t.Context(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		meta, err := store.WriteObjectWithMetadata(t.Context(), bucket, objectPath, "text/plain", payload)
		if err != nil {
			t.Fatalf("WriteObjectWithMetadata() error = %v", err)
		}
		if meta.Version != "123" || meta.MD5Hex != wantMD5Hex {
			t.Errorf("meta = %+v, want Version=%q MD5Hex=%s", meta, "123", wantMD5Hex)
		}
	})

	t.Run("rejects_hostless_endpoints_and_cleans_up", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		cases := []struct {
			name       string
			endpoint   string
			wantScheme string
		}{
			{name: "single_slash", endpoint: "/", wantScheme: "https"},
			{name: "triple_slash", endpoint: "///", wantScheme: "https"},
			{name: "https_scheme_only", endpoint: "https://", wantScheme: "https"},
			{name: "http_scheme_only", endpoint: "http://", wantScheme: "http"},
			{name: "uppercase_https_scheme_only", endpoint: "HTTPS://", wantScheme: "https"},
			{name: "uppercase_http_scheme_only", endpoint: "HTTP://", wantScheme: "http"},
			{name: "https_port_only", endpoint: "https://:443", wantScheme: "https"},
			{name: "uppercase_http_port_only", endpoint: "HTTP://:443", wantScheme: "http"},
			{name: "mixed_case_https_port_only", endpoint: "HttpS://:443", wantScheme: "https"},
			{name: "port_only", endpoint: ":443", wantScheme: "https"},
			{name: "userinfo_only", endpoint: "https://user@", wantScheme: "https"},
			{
				name:       "schemeless_path_with_nested_url",
				endpoint:   "/gcs?upstream=https://storage.googleapis.com",
				wantScheme: "https",
			},
			{
				name:       "port_only_with_nested_url",
				endpoint:   ":443?upstream=https://storage.googleapis.com",
				wantScheme: "https",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				origNewClient := newGoogleHTTPClient
				var cleanupCalls atomic.Int32
				newGoogleHTTPClient = func(ctx context.Context, scopes []string, opts ...option.ClientOption) (*http.Client, string, func(), error) {
					client, ep, cleanup, err := origNewClient(ctx, scopes, opts...)
					if err != nil {
						return client, ep, cleanup, err
					}
					return client, ep, func() {
						cleanupCalls.Add(1)
						cleanup()
					}, nil
				}
				t.Cleanup(func() { newGoogleHTTPClient = origNewClient })

				store, err := NewGCSBlobStore(
					t.Context(),
					option.WithEndpoint(tc.endpoint),
					option.WithoutAuthentication(),
				)
				if err == nil {
					_ = store.Close()
					t.Fatalf("NewGCSBlobStore(%q) error = nil, want empty host error", tc.endpoint)
				}
				if store != nil {
					_ = store.Close()
					t.Fatalf("NewGCSBlobStore(%q) returned non-nil store on error", tc.endpoint)
				}
				if !strings.Contains(err.Error(), "empty host") {
					t.Errorf("NewGCSBlobStore(%q) error = %q, want substring %q", tc.endpoint, err.Error(), "empty host")
				}
				wantSchemeSub := fmt.Sprintf("scheme %q", tc.wantScheme)
				if !strings.Contains(err.Error(), wantSchemeSub) {
					t.Errorf("NewGCSBlobStore(%q) error = %q, want substring %q", tc.endpoint, err.Error(), wantSchemeSub)
				}
				for _, secret := range []string{tc.endpoint, "user", "storage.googleapis.com", "upstream"} {
					if strings.Contains(err.Error(), secret) {
						t.Errorf("NewGCSBlobStore(%q) error = %q leaked %q", tc.endpoint, err.Error(), secret)
					}
				}
				if got := cleanupCalls.Load(); got != 1 {
					t.Errorf("NewGCSBlobStore(%q) cleanup calls = %d, want 1", tc.endpoint, got)
				}
			})
		}
	})

	t.Run("rejects_non_http_schemes_and_cleans_up", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		cases := []struct {
			name       string
			endpoint   string
			wantScheme string
		}{
			{name: "ftp_scheme", endpoint: "ftp://proxy.test", wantScheme: "ftp"},
			{name: "uppercase_ftp_scheme", endpoint: "FTP://proxy.test", wantScheme: "ftp"},
			{name: "gs_scheme", endpoint: "gs://my-bucket", wantScheme: "gs"},
			{
				name:       "ftp_with_secret_and_token",
				endpoint:   "ftp://user:s3cr3t@proxy.test?token=tok123",
				wantScheme: "ftp",
			},
			{
				name:       "uppercase_ftp_with_nested_url",
				endpoint:   "FTP://user:s3cr3t@proxy.test:443/gcs?upstream=https://storage.googleapis.com&token=tok123",
				wantScheme: "ftp",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				origNewClient := newGoogleHTTPClient
				var cleanupCalls atomic.Int32
				newGoogleHTTPClient = func(ctx context.Context, scopes []string, opts ...option.ClientOption) (*http.Client, string, func(), error) {
					client, ep, cleanup, err := origNewClient(ctx, scopes, opts...)
					if err != nil {
						return client, ep, cleanup, err
					}
					return client, ep, func() {
						cleanupCalls.Add(1)
						cleanup()
					}, nil
				}
				t.Cleanup(func() { newGoogleHTTPClient = origNewClient })

				store, err := NewGCSBlobStore(
					t.Context(),
					option.WithEndpoint(tc.endpoint),
					option.WithoutAuthentication(),
				)
				if err == nil {
					_ = store.Close()
					t.Fatalf("NewGCSBlobStore(%q) error = nil, want scheme error", tc.endpoint)
				}
				if store != nil {
					_ = store.Close()
					t.Fatalf("NewGCSBlobStore(%q) returned non-nil store on error", tc.endpoint)
				}
				if !strings.Contains(err.Error(), "scheme must be http:// or https://") {
					t.Errorf("NewGCSBlobStore(%q) error = %q, want scheme error", tc.endpoint, err.Error())
				}
				wantSchemeSub := fmt.Sprintf("scheme %q", tc.wantScheme)
				if !strings.Contains(err.Error(), wantSchemeSub) {
					t.Errorf("NewGCSBlobStore(%q) error = %q, want substring %q", tc.endpoint, err.Error(), wantSchemeSub)
				}
				for _, secret := range []string{
					"s3cr3t", "tok123", "user", "proxy.test", "my-bucket",
					"storage.googleapis.com", "upstream", "FTP", tc.endpoint,
				} {
					if strings.Contains(err.Error(), secret) {
						t.Errorf("NewGCSBlobStore(%q) error = %q leaked %q", tc.endpoint, err.Error(), secret)
					}
				}
				if got := cleanupCalls.Load(); got != 1 {
					t.Errorf("NewGCSBlobStore(%q) cleanup calls = %d, want 1", tc.endpoint, got)
				}
			})
		}

		falseSchemeCases := []struct {
			name    string
			ep      string
			leakers []string
		}{
			{
				name:    "userinfo_colon_before_https",
				ep:      "user:pass@https://host",
				leakers: []string{"user", "pass", "host", "https://host"},
			},
			{
				name:    "token_userinfo_colon_before_https",
				ep:      "key-AbC123:x@https://host",
				leakers: []string{"key-abc123", "key-AbC123", "host", "https://host"},
			},
			{
				name:    "userinfo_with_scheme_delimiter_before_at",
				ep:      "alice:s3cr3t://x@host:443",
				leakers: []string{"alice", "s3cr3t", "host"},
			},
			{
				name:    "dotted_hostname_in_scheme_position",
				ep:      "proxy.test://x",
				leakers: []string{"proxy.test"},
			},
			{
				name:    "long_token_in_scheme_position",
				ep:      "secret-token-12345://proxy.test",
				leakers: []string{"secret-token-12345", "proxy.test"},
			},
			{
				name:    "mistyped_single_slash_ftp_with_nested_url",
				ep:      "ftp:/gateway.example.test/gcs?target=https://origin.test",
				leakers: []string{"gateway.example.test", "origin.test"},
			},
			{
				name:    "mistyped_single_slash_ftp",
				ep:      "ftp:/gateway.example.test/gcs",
				leakers: []string{"gateway.example.test"},
			},
		}
		for _, tc := range falseSchemeCases {
			t.Run("omits_false_scheme_"+tc.name, func(t *testing.T) {
				store, err := NewGCSBlobStore(
					t.Context(),
					option.WithEndpoint(tc.ep),
					option.WithoutAuthentication(),
				)
				if err == nil {
					_ = store.Close()
					t.Fatalf("NewGCSBlobStore(%q) error = nil, want scheme error", tc.ep)
				}
				if store != nil {
					_ = store.Close()
					t.Fatalf("NewGCSBlobStore(%q) returned non-nil store on error", tc.ep)
				}
				if !strings.Contains(err.Error(), "scheme must be http:// or https://") {
					t.Errorf("NewGCSBlobStore(%q) error = %q, want scheme error", tc.ep, err.Error())
				}
				if strings.Contains(err.Error(), "unsupported scheme") {
					t.Errorf("NewGCSBlobStore(%q) error = %q unexpectedly echoed false scheme", tc.ep, err.Error())
				}
				for _, leak := range tc.leakers {
					if strings.Contains(err.Error(), leak) {
						t.Errorf("NewGCSBlobStore(%q) error = %q leaked %q", tc.ep, err.Error(), leak)
					}
				}
			})
		}
	})

	t.Run("redacts_endpoint_credentials_and_tokens_on_error", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		cases := []struct {
			name       string
			endpoint   string
			wantSub    string
			wantScheme string
		}{
			{
				name:       "empty_host_with_userinfo_and_token",
				endpoint:   "https://user:s3cr3t@/?token=tok123",
				wantSub:    "empty host",
				wantScheme: "https",
			},
			{
				name:       "uppercase_empty_host_with_userinfo_and_token",
				endpoint:   "HTTPS://user:s3cr3t@:443?token=tok123",
				wantSub:    "empty host",
				wantScheme: "https",
			},
			{
				name:     "malformed_port_with_userinfo_and_token",
				endpoint: "https://user:s3cr3t@:bad?token=tok123",
				wantSub:  "parsing GCS endpoint",
			},
			{
				name:     "control_char_with_userinfo_and_token",
				endpoint: "https://user:s3cr3t@bad\x7fhost?token=tok123",
				wantSub:  "parsing GCS endpoint",
			},
			{
				name:     "missing_scheme_separator_with_userinfo_and_token",
				endpoint: "://user:s3cr3t@proxy.test?token=tok123",
				wantSub:  "parsing GCS endpoint",
			},
			{
				name:     "mistyped_single_slash_https_with_nested_url",
				endpoint: "https:/gateway.example.test/gcs?target=https://origin.test&token=tok123",
				wantSub:  "empty host",
			},
			{
				name:     "mistyped_single_slash_https",
				endpoint: "https:/gateway.example.test/gcs?token=tok123",
				wantSub:  "empty host",
			},
			{
				name:     "mistyped_single_slash_http",
				endpoint: "http:/127.0.0.1:4443/gcs?token=tok123",
				wantSub:  "empty host",
			},
			{
				name:     "bare_https_colon_with_query",
				endpoint: "https:?token=tok123",
				wantSub:  "empty host",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				origNewClient := newGoogleHTTPClient
				var cleanupCalls atomic.Int32
				newGoogleHTTPClient = func(ctx context.Context, scopes []string, opts ...option.ClientOption) (*http.Client, string, func(), error) {
					client, ep, cleanup, err := origNewClient(ctx, scopes, opts...)
					if err != nil {
						return client, ep, cleanup, err
					}
					return client, ep, func() {
						cleanupCalls.Add(1)
						cleanup()
					}, nil
				}
				t.Cleanup(func() { newGoogleHTTPClient = origNewClient })

				store, err := NewGCSBlobStore(
					t.Context(),
					option.WithEndpoint(tc.endpoint),
					option.WithoutAuthentication(),
				)
				if err == nil {
					_ = store.Close()
					t.Fatalf("NewGCSBlobStore(%q) error = nil, want %q", tc.endpoint, tc.wantSub)
				}
				if store != nil {
					_ = store.Close()
					t.Fatalf("NewGCSBlobStore(%q) returned non-nil store on error", tc.endpoint)
				}
				if got := err.Error(); !strings.Contains(got, tc.wantSub) {
					t.Errorf("NewGCSBlobStore(%q) error = %q, want substring %q", tc.endpoint, got, tc.wantSub)
				}
				if tc.wantScheme != "" {
					wantSchemeSub := fmt.Sprintf("scheme %q", tc.wantScheme)
					if got := err.Error(); !strings.Contains(got, wantSchemeSub) {
						t.Errorf("NewGCSBlobStore(%q) error = %q, want substring %q", tc.endpoint, got, wantSchemeSub)
					}
				}
				for _, secret := range []string{"s3cr3t", "tok123", "user", "proxy.test", "HTTPS", tc.endpoint} {
					if got := err.Error(); strings.Contains(got, secret) {
						t.Errorf("NewGCSBlobStore(%q) error = %q leaked %q", tc.endpoint, got, secret)
					}
				}
				if got := cleanupCalls.Load(); got != 1 {
					t.Errorf("NewGCSBlobStore(%q) cleanup calls = %d, want 1", tc.endpoint, got)
				}
			})
		}
	})

	t.Run("rejects_unparseable_endpoint_and_cleans_up", func(t *testing.T) {
		origNewClient := newGoogleHTTPClient
		var cleanupCalls atomic.Int32
		newGoogleHTTPClient = func(_ context.Context, _ []string, _ ...option.ClientOption) (*http.Client, string, func(), error) {
			return &http.Client{}, "https://user:s3cr3t@[::1?token=tok123", func() {
				cleanupCalls.Add(1)
			}, nil
		}
		t.Cleanup(func() { newGoogleHTTPClient = origNewClient })

		store, err := NewGCSBlobStore(t.Context(), option.WithoutAuthentication())
		if err == nil {
			_ = store.Close()
			t.Fatal("NewGCSBlobStore() error = nil, want parse error")
		}
		if store != nil {
			_ = store.Close()
			t.Fatal("NewGCSBlobStore() returned non-nil store on error")
		}
		if !strings.Contains(err.Error(), "parsing GCS endpoint") {
			t.Errorf("NewGCSBlobStore() error = %q, want substring %q", err.Error(), "parsing GCS endpoint")
		}
		for _, secret := range []string{"s3cr3t", "tok123", "user", "[::1"} {
			if got := err.Error(); strings.Contains(got, secret) {
				t.Errorf("NewGCSBlobStore() error = %q leaked %q", got, secret)
			}
		}
		if got := cleanupCalls.Load(); got != 1 {
			t.Errorf("cleanup calls = %d, want 1", got)
		}
	})

	t.Run("normalizes_case_insensitive_http_and_https_schemes", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		cases := []struct {
			name     string
			endpoint string
			wantBase string
		}{
			{
				name:     "uppercase_https",
				endpoint: "HTTPS://proxy.test",
				wantBase: "https://proxy.test",
			},
			{
				name:     "uppercase_http",
				endpoint: "HTTP://127.0.0.1:4443",
				wantBase: "http://127.0.0.1:4443",
			},
			{
				name:     "mixed_case_https_with_encoded_slash_and_query",
				endpoint: "HttpS://gcs-proxy.test/proxy%2F/?trace=tenant/",
				wantBase: "https://gcs-proxy.test/proxy%2F/?trace=tenant/",
			},
			{
				name:     "mixed_case_http_with_path",
				endpoint: "Http://localhost:4443/prefix",
				wantBase: "http://localhost:4443/prefix",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				store, err := NewGCSBlobStore(
					t.Context(),
					option.WithEndpoint(tc.endpoint),
					option.WithoutAuthentication(),
				)
				if err != nil {
					t.Fatalf("NewGCSBlobStore(%q) error = %v", tc.endpoint, err)
				}
				t.Cleanup(func() { _ = store.Close() })
				if got := store.baseURL; got != tc.wantBase {
					t.Errorf("NewGCSBlobStore(%q) baseURL = %q, want %q", tc.endpoint, got, tc.wantBase)
				}
			})
		}

		t.Run("uppercase_http_endpoint_routes_upload", func(t *testing.T) {
			var gotHost string
			var gotPath string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotHost = r.Host
				gotPath = r.URL.Path
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"generation":"42","md5Hash":"`+wantMD5B64+`"}`)
			}))
			defer srv.Close()

			upperEndpoint := "HTTP://" + strings.TrimPrefix(srv.URL, "http://")
			store, err := NewGCSBlobStore(
				t.Context(),
				option.WithEndpoint(upperEndpoint),
				option.WithoutAuthentication(),
			)
			if err != nil {
				t.Fatalf("NewGCSBlobStore(%q) error = %v", upperEndpoint, err)
			}
			t.Cleanup(func() { _ = store.Close() })
			if got := store.baseURL; got != srv.URL {
				t.Fatalf("store.baseURL = %q, want %q", got, srv.URL)
			}

			meta, err := store.WriteObjectWithMetadata(t.Context(), bucket, objectPath, "text/plain", payload)
			if err != nil {
				t.Fatalf("WriteObjectWithMetadata() error = %v", err)
			}
			if got := meta.Version; got != "42" {
				t.Errorf("meta.Version = %q, want 42", got)
			}
			if wantHost := strings.TrimPrefix(srv.URL, "http://"); gotHost != wantHost {
				t.Errorf("request Host = %q, want %q", gotHost, wantHost)
			}
			if wantPath := "/upload/storage/v1/b/" + bucket + "/o"; gotPath != wantPath {
				t.Errorf("request Path = %q, want %q", gotPath, wantPath)
			}
		})
	})

	t.Run("accepts_schemeless_host_port_endpoints", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		cases := []struct {
			name     string
			endpoint string
			wantBase string
		}{
			{
				name:     "storage_host_port",
				endpoint: "storage.googleapis.com:443",
				wantBase: "https://storage.googleapis.com:443",
			},
			{
				name:     "loopback_ipv4_port",
				endpoint: "127.0.0.1:4443",
				wantBase: "https://127.0.0.1:4443",
			},
			{
				name:     "loopback_ipv6_port",
				endpoint: "[::1]:4443",
				wantBase: "https://[::1]:4443",
			},
			{
				name:     "nested_url_in_query",
				endpoint: "proxy.test:443/gcs?upstream=https://storage.googleapis.com",
				wantBase: "https://proxy.test:443/gcs?upstream=https://storage.googleapis.com",
			},
			{
				name:     "ipv4_nested_url_in_query",
				endpoint: "127.0.0.1:4443/gcs?upstream=https://storage.googleapis.com",
				wantBase: "https://127.0.0.1:4443/gcs?upstream=https://storage.googleapis.com",
			},
			{
				name:     "ipv6_path_nested_url_in_query",
				endpoint: "[::1]:4443/gcs?upstream=https://storage.googleapis.com",
				wantBase: "https://[::1]:4443/gcs?upstream=https://storage.googleapis.com",
			},
			{
				name:     "ipv6_nested_url_in_query",
				endpoint: "[::1]:4443?upstream=https://storage.googleapis.com",
				wantBase: "https://[::1]:4443?upstream=https://storage.googleapis.com",
			},
			{
				name:     "nested_url_in_path",
				endpoint: "proxy.test:443/prefix/https://nested",
				wantBase: "https://proxy.test:443/prefix/https://nested",
			},
			{
				name:     "nested_url_in_fragment",
				endpoint: "proxy.test:443#https://nested",
				wantBase: "https://proxy.test:443#https://nested",
			},
			{
				name:     "userinfo_with_nested_url_in_query",
				endpoint: "user:s3cr3t@proxy.test:443/gcs?upstream=https://storage.googleapis.com",
				wantBase: "https://user:s3cr3t@proxy.test:443/gcs?upstream=https://storage.googleapis.com",
			},
			{
				name:     "userinfo_ipv6_with_nested_url_in_query",
				endpoint: "user:s3cr3t@[::1]:4443?upstream=https://storage.googleapis.com",
				wantBase: "https://user:s3cr3t@[::1]:4443?upstream=https://storage.googleapis.com",
			},
			{
				name:     "userinfo_empty_password_host_port",
				endpoint: "user:@proxy.test:443/gcs",
				wantBase: "https://user:@proxy.test:443/gcs",
			},
			{
				name:     "bracketed_ipv6_without_port",
				endpoint: "[::1]/gcs",
				wantBase: "https://[::1]/gcs",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				store, err := NewGCSBlobStore(
					t.Context(),
					option.WithEndpoint(tc.endpoint),
					option.WithoutAuthentication(),
				)
				if err != nil {
					t.Fatalf("NewGCSBlobStore(%q) error = %v", tc.endpoint, err)
				}
				t.Cleanup(func() { _ = store.Close() })
				if got := store.baseURL; got != tc.wantBase {
					t.Errorf("NewGCSBlobStore(%q) baseURL = %q, want %q", tc.endpoint, got, tc.wantBase)
				}
			})
		}

		t.Run("raw_schemeless_client_endpoint", func(t *testing.T) {
			origNewClient := newGoogleHTTPClient
			newGoogleHTTPClient = func(_ context.Context, _ []string, _ ...option.ClientOption) (*http.Client, string, func(), error) {
				return &http.Client{}, "storage.googleapis.com:443", func() {}, nil
			}
			t.Cleanup(func() { newGoogleHTTPClient = origNewClient })

			store, err := NewGCSBlobStore(t.Context(), option.WithoutAuthentication())
			if err != nil {
				t.Fatalf("NewGCSBlobStore() error = %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			const wantBase = "https://storage.googleapis.com:443"
			if store.baseURL != wantBase {
				t.Errorf("baseURL = %q, want %q", store.baseURL, wantBase)
			}
		})

		t.Run("raw_schemeless_client_endpoint_nested_url", func(t *testing.T) {
			origNewClient := newGoogleHTTPClient
			newGoogleHTTPClient = func(_ context.Context, _ []string, _ ...option.ClientOption) (*http.Client, string, func(), error) {
				return &http.Client{}, "proxy.test:443/gcs?upstream=https://storage.googleapis.com", func() {}, nil
			}
			t.Cleanup(func() { newGoogleHTTPClient = origNewClient })

			store, err := NewGCSBlobStore(t.Context(), option.WithoutAuthentication())
			if err != nil {
				t.Fatalf("NewGCSBlobStore() error = %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			const wantBase = "https://proxy.test:443/gcs?upstream=https://storage.googleapis.com"
			if store.baseURL != wantBase {
				t.Errorf("baseURL = %q, want %q", store.baseURL, wantBase)
			}
		})
	})

	t.Run("redacts_request_url_on_transport_errors", func(t *testing.T) {
		const (
			userMarker   = "usr-marker-9a1"
			passMarker   = "pwd-marker-8b2"
			hostMarker   = "host-marker-7c3.example.test"
			pathMarker   = "path-marker-6d4"
			qKeyMarker   = "qkey_marker_5e5"
			qValMarker   = "qval-marker-4f6"
			bucketMarker = "bucket-marker-3a7"
			objectMarker = "object-marker-2b8/payload"
			nestedUser   = "nested-usr-1c9"
			nestedPass   = "nested-pwd-2d0"
			nestedHost   = "nested-host-3e1.example.test"
			nestedPath   = "nested-path-4f2"
			nestedQKey   = "nested_qkey_5a3"
			nestedQVal   = "nested-qval-6b4"
		)
		endpoint := fmt.Sprintf(
			"https://%s:%s@%s:8443/%s?%s=%s",
			userMarker, passMarker, hostMarker, pathMarker, qKeyMarker, qValMarker,
		)
		nestedURL := fmt.Sprintf(
			"https://%s:%s@%s/%s?%s=%s",
			nestedUser, nestedPass, nestedHost, nestedPath, nestedQKey, nestedQVal,
		)
		forbiddenSubstrings := []string{
			userMarker, passMarker, "xxxxx", hostMarker, pathMarker,
			qKeyMarker, qValMarker, bucketMarker, objectMarker,
			url.PathEscape(objectMarker),
			nestedUser, nestedPass, nestedHost, nestedPath, nestedQKey, nestedQVal,
			"http://", "https://",
		}
		assertNoURLMarkers := func(t *testing.T, err error) {
			t.Helper()
			if err == nil {
				t.Fatal("expected non-nil error")
			}
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				t.Errorf("error still contains *url.Error wrapper: %v", err)
			}
			msg := err.Error()
			for _, m := range forbiddenSubstrings {
				if strings.Contains(msg, m) {
					t.Errorf("error %q leaked marker %q", msg, m)
				}
			}
		}

		sentinelErr := errors.New("joined-sentinel-cause")
		opErrSample := &net.OpError{
			Op:   "dial",
			Net:  "tcp",
			Addr: &net.TCPAddr{IP: net.ParseIP("198.51.100.7"), Port: 8443},
			Err:  errors.New("connection refused to " + hostMarker + ":8443"),
		}
		netErrSample := &fakeOffloadNetError{
			msg:       "transient transport timeout to " + hostMarker + ":8443",
			timeout:   true,
			temporary: true,
		}

		causeCases := []struct {
			name      string
			returnErr error
			wantCode  string
			wantPerm  bool
			verifyErr func(t *testing.T, err error)
		}{
			{
				name:      "context_canceled",
				returnErr: context.Canceled,
				wantCode:  "request_canceled",
				wantPerm:  false,
				verifyErr: func(t *testing.T, err error) {
					t.Helper()
					if !errors.Is(err, context.Canceled) {
						t.Errorf("errors.Is(err, context.Canceled) = false for %v", err)
					}
				},
			},
			{
				name:      "context_deadline_exceeded",
				returnErr: context.DeadlineExceeded,
				wantCode:  "request_canceled",
				wantPerm:  false,
				verifyErr: func(t *testing.T, err error) {
					t.Helper()
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("errors.Is(err, context.DeadlineExceeded) = false for %v", err)
					}
				},
			},
			{
				name:      "net_error",
				returnErr: netErrSample,
				wantCode:  "unknown",
				wantPerm:  false,
				verifyErr: func(t *testing.T, err error) {
					t.Helper()
					var netErr net.Error
					if !errors.As(err, &netErr) {
						t.Fatalf("errors.As(err, &netErr) = false for %v", err)
					}
					if !netErr.Timeout() {
						t.Errorf("netErr.Timeout() = false, want true")
					}
					if !errors.Is(err, netErrSample) {
						t.Errorf("errors.Is(err, netErrSample) = false for %v", err)
					}
					if !strings.Contains(err.Error(), "HTTP transport timeout") {
						t.Errorf("err = %q, want safe timeout description", err.Error())
					}
					for _, leak := range []string{"transient transport timeout", "8443"} {
						if strings.Contains(err.Error(), leak) {
							t.Errorf("err %q leaked net.Error detail %q", err.Error(), leak)
						}
					}
				},
			},
			{
				name:      "net_op_error",
				returnErr: opErrSample,
				wantCode:  "unknown",
				wantPerm:  false,
				verifyErr: func(t *testing.T, err error) {
					t.Helper()
					var opErr *net.OpError
					if !errors.As(err, &opErr) {
						t.Fatalf("errors.As(err, &opErr) = false for %v", err)
					}
					var netErr net.Error
					if !errors.As(err, &netErr) {
						t.Fatalf("errors.As(err, &netErr) = false for %v", err)
					}
					if netErr.Timeout() {
						t.Errorf("netErr.Timeout() = true, want false")
					}
					if !strings.Contains(err.Error(), "HTTP transport error") {
						t.Errorf("err = %q, want safe transport error description", err.Error())
					}
					for _, leak := range []string{"198.51.100.7", "8443", "connection refused", "dial tcp"} {
						if strings.Contains(err.Error(), leak) {
							t.Errorf("err %q leaked net.OpError detail %q", err.Error(), leak)
						}
					}
				},
			},
			{
				name: "nested_wrapped_url_error",
				returnErr: fmt.Errorf("proxy hop: %w", &url.Error{
					Op:  "Post",
					URL: nestedURL,
					Err: context.DeadlineExceeded,
				}),
				wantCode: "request_canceled",
				wantPerm: false,
				verifyErr: func(t *testing.T, err error) {
					t.Helper()
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("errors.Is(err, context.DeadlineExceeded) = false for %v", err)
					}
				},
			},
			{
				name: "joined_url_error",
				returnErr: errors.Join(sentinelErr, &url.Error{
					Op:  "Get",
					URL: nestedURL,
					Err: context.Canceled,
				}),
				wantCode: "request_canceled",
				wantPerm: false,
				verifyErr: func(t *testing.T, err error) {
					t.Helper()
					if !errors.Is(err, sentinelErr) {
						t.Errorf("errors.Is(err, sentinelErr) = false for %v", err)
					}
					if !errors.Is(err, context.Canceled) {
						t.Errorf("errors.Is(err, context.Canceled) = false for %v", err)
					}
				},
			},
		}

		for _, tc := range causeCases {
			t.Run("post_"+tc.name, func(t *testing.T) {
				client := &http.Client{
					Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.Method != http.MethodPost {
							t.Fatalf("unexpected method %s", req.Method)
						}
						return nil, tc.returnErr
					}),
				}
				store, err := NewGCSBlobStore(
					t.Context(),
					option.WithEndpoint(endpoint),
					option.WithHTTPClient(client),
				)
				if err != nil {
					t.Fatalf("NewGCSBlobStore() error = %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
				assertNoURLMarkers(t, err)
				tc.verifyErr(t, err)
				gotCode, gotPerm := ClassifyOffloadError(err)
				if gotCode != tc.wantCode || gotPerm != tc.wantPerm {
					t.Errorf("ClassifyOffloadError() = (%q, %v), want (%q, %v)", gotCode, gotPerm, tc.wantCode, tc.wantPerm)
				}
				if IsPermanentOffloadError(err) != tc.wantPerm {
					t.Errorf("IsPermanentOffloadError() = %v, want %v", !tc.wantPerm, tc.wantPerm)
				}
			})

			t.Run("metadata_get_"+tc.name, func(t *testing.T) {
				var sawPost, sawGet bool
				client := &http.Client{
					Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
						switch req.Method {
						case http.MethodPost:
							sawPost = true
							return &http.Response{
								StatusCode: http.StatusPreconditionFailed,
								Status:     "412 Precondition Failed",
								Header:     http.Header{"Content-Type": []string{"application/json"}},
								Body:       io.NopCloser(strings.NewReader(`{"error":{"code":412}}`)),
							}, nil
						case http.MethodGet:
							sawGet = true
							return nil, tc.returnErr
						default:
							t.Fatalf("unexpected method %s", req.Method)
							return nil, nil
						}
					}),
				}
				store, err := NewGCSBlobStore(
					t.Context(),
					option.WithEndpoint(endpoint),
					option.WithHTTPClient(client),
				)
				if err != nil {
					t.Fatalf("NewGCSBlobStore() error = %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
				if !sawPost || !sawGet {
					t.Fatalf("sawPost=%v sawGet=%v, want true/true", sawPost, sawGet)
				}
				assertNoURLMarkers(t, err)
				tc.verifyErr(t, err)
				gotCode, gotPerm := ClassifyOffloadError(err)
				if gotCode != tc.wantCode || gotPerm != tc.wantPerm {
					t.Errorf("ClassifyOffloadError() = (%q, %v), want (%q, %v)", gotCode, gotPerm, tc.wantCode, tc.wantPerm)
				}
				if IsPermanentOffloadError(err) != tc.wantPerm {
					t.Errorf("IsPermanentOffloadError() = %v, want %v", !tc.wantPerm, tc.wantPerm)
				}
			})
		}

		t.Run("malformed_base_url_redacts_url_error", func(t *testing.T) {
			store := &GCSBlobStore{
				client:  &http.Client{},
				baseURL: fmt.Sprintf("https://%s:%s@%s\x7f/%s?%s=%s", userMarker, passMarker, hostMarker, pathMarker, qKeyMarker, qValMarker),
			}
			_, postErr := store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
			assertNoURLMarkers(t, postErr)

			_, getErr := store.fetchExistingMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", int64(len(payload)), wantMD5Hex)
			assertNoURLMarkers(t, getErr)
		})

		t.Run("new_google_http_client_url_error_redacted", func(t *testing.T) {
			origNewClient := newGoogleHTTPClient
			newGoogleHTTPClient = func(_ context.Context, _ []string, _ ...option.ClientOption) (*http.Client, string, func(), error) {
				rawURL := fmt.Sprintf("https://%s:%s@%s/%s?%s=%s", userMarker, passMarker, hostMarker, pathMarker, qKeyMarker, qValMarker)
				return nil, "", nil, fmt.Errorf("client cert init: %w", &url.Error{
					Op:  "Get",
					URL: rawURL,
					Err: context.DeadlineExceeded,
				})
			}
			t.Cleanup(func() { newGoogleHTTPClient = origNewClient })

			store, err := NewGCSBlobStore(t.Context(), option.WithoutAuthentication())
			if store != nil {
				_ = store.Close()
				t.Fatal("NewGCSBlobStore() returned non-nil store on error")
			}
			assertNoURLMarkers(t, err)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("errors.Is(err, context.DeadlineExceeded) = false for %v", err)
			}
		})

		t.Run("post_response_body_read_url_error_redacted", func(t *testing.T) {
			rawURL := fmt.Sprintf("https://%s:%s@%s/%s?%s=%s", userMarker, passMarker, hostMarker, pathMarker, qKeyMarker, qValMarker)
			client := &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.Method != http.MethodPost {
						t.Fatalf("unexpected method %s", req.Method)
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Status:     "200 OK",
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body: &errReadCloser{readErr: &url.Error{
							Op:  "Post",
							URL: rawURL,
							Err: context.Canceled,
						}},
					}, nil
				}),
			}
			store, err := NewGCSBlobStore(
				t.Context(),
				option.WithEndpoint(endpoint),
				option.WithHTTPClient(client),
			)
			if err != nil {
				t.Fatalf("NewGCSBlobStore() error = %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })

			_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
			assertNoURLMarkers(t, err)
			if !strings.Contains(err.Error(), "reading GCS upload response") {
				t.Errorf("err = %q, want substring %q", err.Error(), "reading GCS upload response")
			}
			if !errors.Is(err, context.Canceled) {
				t.Errorf("errors.Is(err, context.Canceled) = false for %v", err)
			}
			if code, perm := ClassifyOffloadError(err); code != "request_canceled" || perm {
				t.Errorf("ClassifyOffloadError() = (%q, %v), want (\"request_canceled\", false)", code, perm)
			}
		})

		t.Run("metadata_get_response_body_read_url_error_redacted", func(t *testing.T) {
			rawURL := fmt.Sprintf("https://%s:%s@%s/%s?%s=%s", userMarker, passMarker, hostMarker, pathMarker, qKeyMarker, qValMarker)
			client := &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					switch req.Method {
					case http.MethodPost:
						return &http.Response{
							StatusCode: http.StatusPreconditionFailed,
							Status:     "412 Precondition Failed",
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"error":{"code":412}}`)),
						}, nil
					case http.MethodGet:
						return &http.Response{
							StatusCode: http.StatusOK,
							Status:     "200 OK",
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body: &errReadCloser{readErr: &url.Error{
								Op:  "Get",
								URL: rawURL,
								Err: context.DeadlineExceeded,
							}},
						}, nil
					default:
						t.Fatalf("unexpected method %s", req.Method)
						return nil, nil
					}
				}),
			}
			store, err := NewGCSBlobStore(
				t.Context(),
				option.WithEndpoint(endpoint),
				option.WithHTTPClient(client),
			)
			if err != nil {
				t.Fatalf("NewGCSBlobStore() error = %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })

			_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
			assertNoURLMarkers(t, err)
			if !strings.Contains(err.Error(), "reading existing GCS object metadata") {
				t.Errorf("err = %q, want substring %q", err.Error(), "reading existing GCS object metadata")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("errors.Is(err, context.DeadlineExceeded) = false for %v", err)
			}
			if code, perm := ClassifyOffloadError(err); code != "request_canceled" || perm {
				t.Errorf("ClassifyOffloadError() = (%q, %v), want (\"request_canceled\", false)", code, perm)
			}
		})

		t.Run("offloader_preserves_retry_classification_without_leaking_url", func(t *testing.T) {
			client := &http.Client{
				Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					return nil, context.DeadlineExceeded
				}),
			}
			store, err := NewGCSBlobStore(
				t.Context(),
				option.WithEndpoint(endpoint),
				option.WithHTTPClient(client),
			)
			if err != nil {
				t.Fatalf("NewGCSBlobStore() error = %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })

			offloader, err := New(store, Options{
				Bucket:         bucketMarker,
				MinBytes:       4,
				MaxObjectBytes: 1024,
			})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			span := ptrace.NewSpan()
			span.Attributes().PutStr("large", "payload-exceeding-min-bytes")
			_, err = offloader.OffloadSpan(t.Context(), span, pcommon.NewResource(), pcommon.NewInstrumentationScope())
			assertNoURLMarkers(t, err)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("errors.Is(err, context.DeadlineExceeded) = false for %v", err)
			}
			if code, perm := ClassifyOffloadError(err); code != "request_canceled" || perm {
				t.Errorf("ClassifyOffloadError() = (%q, %v), want (\"request_canceled\", false)", code, perm)
			}
		})

		t.Run("redacts_server_reflected_uri_on_post_404_get_after_412_and_307_redirect", func(t *testing.T) {
			t.Run("post_404_echoing_request_uri_and_status", func(t *testing.T) {
				client := &http.Client{
					Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
						reflected := req.URL.String()
						return &http.Response{
							StatusCode: http.StatusNotFound,
							Status:     "404 Not Found " + reflected,
							Header:     http.Header{"Content-Type": []string{"text/plain"}},
							Body:       io.NopCloser(strings.NewReader("missing resource at " + reflected)),
						}, nil
					}),
				}
				store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(endpoint), option.WithHTTPClient(client))
				if err != nil {
					t.Fatalf("NewGCSBlobStore() error = %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
				assertNoURLMarkers(t, err)
				if !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "upload") {
					t.Errorf("err = %q, want safe status 404 and upload description", err.Error())
				}
				if code, perm, op := ClassifyOffloadFailure(err); code != "http_404" || !perm || op != OpUpload {
					t.Errorf("ClassifyOffloadFailure() = (%q, %v, %q), want (http_404, true, upload)", code, perm, op)
				}
			})

			t.Run("metadata_get_after_412_echoing_request_uri", func(t *testing.T) {
				client := &http.Client{
					Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.Method == http.MethodPost {
							return &http.Response{
								StatusCode: http.StatusPreconditionFailed,
								Status:     "412 Precondition Failed",
								Header:     http.Header{"Content-Type": []string{"application/json"}},
								Body:       io.NopCloser(strings.NewReader(`{"error":{"code":412}}`)),
							}, nil
						}
						reflected := req.URL.String()
						return &http.Response{
							StatusCode: http.StatusForbidden,
							Status:     "403 Forbidden " + reflected,
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"denied for ` + reflected + `"}}`)),
						}, nil
					}),
				}
				store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(endpoint), option.WithHTTPClient(client))
				if err != nil {
					t.Fatalf("NewGCSBlobStore() error = %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
				assertNoURLMarkers(t, err)
				if !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "metadata lookup") {
					t.Errorf("err = %q, want safe status 403 and metadata lookup description", err.Error())
				}
				if code, perm, op := ClassifyOffloadFailure(err); code != "http_403" || !perm || op != OpMetadataGet {
					t.Errorf("ClassifyOffloadFailure() = (%q, %v, %q), want (http_403, true, metadata_get)", code, perm, op)
				}
			})

			t.Run("post_307_redirect_with_malformed_location_echoing_uri", func(t *testing.T) {
				client := &http.Client{
					Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
						badLoc := req.URL.String() + "\x7f"
						return &http.Response{
							StatusCode: http.StatusTemporaryRedirect,
							Status:     "307 Temporary Redirect",
							Header:     http.Header{"Location": []string{badLoc}},
							Body:       io.NopCloser(strings.NewReader("")),
						}, nil
					}),
				}
				store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(endpoint), option.WithHTTPClient(client))
				if err != nil {
					t.Fatalf("NewGCSBlobStore() error = %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
				assertNoURLMarkers(t, err)
				if !strings.Contains(err.Error(), "malformed HTTP redirect Location header") {
					t.Errorf("err = %q, want safe malformed redirect description", err.Error())
				}
			})

			t.Run("metadata_get_307_redirect_with_malformed_location_echoing_uri", func(t *testing.T) {
				client := &http.Client{
					Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.Method == http.MethodPost {
							return &http.Response{
								StatusCode: http.StatusPreconditionFailed,
								Status:     "412 Precondition Failed",
								Header:     http.Header{"Content-Type": []string{"application/json"}},
								Body:       io.NopCloser(strings.NewReader(`{"error":{"code":412}}`)),
							}, nil
						}
						badLoc := "://" + nestedHost + "/" + nestedPath + "?" + nestedQKey + "=" + nestedQVal
						return &http.Response{
							StatusCode: http.StatusTemporaryRedirect,
							Status:     "307 Temporary Redirect",
							Header:     http.Header{"Location": []string{badLoc}},
							Body:       io.NopCloser(strings.NewReader("")),
						}, nil
					}),
				}
				store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(endpoint), option.WithHTTPClient(client))
				if err != nil {
					t.Fatalf("NewGCSBlobStore() error = %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
				assertNoURLMarkers(t, err)
				if !strings.Contains(err.Error(), "malformed HTTP redirect Location header") {
					t.Errorf("err = %q, want safe malformed redirect description", err.Error())
				}
			})

			t.Run("raw_tcp_real_transport_wire_protocol_and_header_errors", func(t *testing.T) {
				startRawTCPServer := func(t *testing.T, respond func(reqLine string, conn net.Conn)) (string, func() []string) {
					t.Helper()
					ln, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatalf("net.Listen: %v", err)
					}
					var (
						wg      sync.WaitGroup
						mu      sync.Mutex
						closed  bool
						conns   = make(map[net.Conn]struct{})
						methods []string
					)
					t.Cleanup(func() {
						_ = ln.Close()
						mu.Lock()
						closed = true
						for c := range conns {
							_ = c.Close()
						}
						mu.Unlock()
						drainOffloadWaitGroup(t, &wg, offloadTestWaitTimeout, "raw TCP server goroutines")
					})
					wg.Add(1)
					go func() {
						defer wg.Done()
						for {
							conn, err := ln.Accept()
							if err != nil {
								return
							}
							mu.Lock()
							if closed {
								mu.Unlock()
								_ = conn.Close()
								return
							}
							conns[conn] = struct{}{}
							wg.Add(1)
							mu.Unlock()
							go func(c net.Conn) {
								defer wg.Done()
								defer func() {
									mu.Lock()
									delete(conns, c)
									mu.Unlock()
									_ = c.Close()
								}()
								_ = c.SetDeadline(time.Now().Add(5 * time.Second))
								br := bufio.NewReader(c)
								reqLine, rerr := br.ReadString('\n')
								if rerr != nil {
									return
								}
								var contentLen int
								for {
									line, lerr := br.ReadString('\n')
									if lerr != nil || line == "\r\n" || line == "\n" {
										break
									}
									if strings.HasPrefix(strings.ToLower(line), "content-length:") {
										_, _ = fmt.Sscanf(strings.TrimSpace(line[len("content-length:"):]), "%d", &contentLen)
									}
								}
								if contentLen > 0 {
									_, _ = io.CopyN(io.Discard, br, int64(contentLen))
								}
								trimmed := strings.TrimSpace(reqLine)
								if fields := strings.Fields(trimmed); len(fields) > 0 {
									mu.Lock()
									methods = append(methods, fields[0])
									mu.Unlock()
								}
								respond(trimmed, c)
							}(conn)
						}
					}()
					getMethods := func() []string {
						mu.Lock()
						defer mu.Unlock()
						return append([]string(nil), methods...)
					}
					return fmt.Sprintf("http://%s/%s?%s=%s", ln.Addr().String(), pathMarker, qKeyMarker, qValMarker), getMethods
				}

				reqTarget := func(reqLine string) string {
					fields := strings.Fields(reqLine)
					if len(fields) < 2 {
						return "/" + pathMarker + "?" + qKeyMarker + "=" + qValMarker
					}
					return fields[1]
				}

				rawCases := []struct {
					name        string
					respond     func(reqLine string, conn net.Conn)
					wantMethods []string
					wantSubstr  string
				}{
					{
						name: "post_307_location_with_0x7f",
						respond: func(reqLine string, conn net.Conn) {
							_, _ = fmt.Fprintf(conn, "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://%s/%s?%s=%s&req=%s\x7f\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
								hostMarker, pathMarker, qKeyMarker, qValMarker, reqLine)
						},
						wantMethods: []string{http.MethodPost},
						wantSubstr:  "uploading object to GCS: HTTP protocol error",
					},
					{
						name: "post_307_location_with_0x01",
						respond: func(reqLine string, conn net.Conn) {
							_, _ = fmt.Fprintf(conn, "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://%s/%s?%s=%s&req=%s\x01\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
								hostMarker, pathMarker, qKeyMarker, qValMarker, reqLine)
						},
						wantMethods: []string{http.MethodPost},
						wantSubstr:  "uploading object to GCS: HTTP protocol error",
					},
					{
						name: "post_404_control_char_in_other_header",
						respond: func(reqLine string, conn net.Conn) {
							_, _ = fmt.Fprintf(conn, "HTTP/1.1 404 Not Found\r\nX-Reflected: %s/%s?%s=%s\x01\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
								reqLine, pathMarker, qKeyMarker, qValMarker)
						},
						wantMethods: []string{http.MethodPost},
						wantSubstr:  "uploading object to GCS: HTTP protocol error",
					},
					{
						name: "post_malformed_status_line",
						respond: func(reqLine string, conn net.Conn) {
							_, _ = fmt.Fprintf(conn, "HTTP/1.1 %s\r\n\r\n", reqTarget(reqLine))
						},
						wantMethods: []string{http.MethodPost},
						wantSubstr:  "uploading object to GCS: HTTP protocol error",
					},
					{
						name: "metadata_get_after_412_307_location_with_0x7f",
						respond: func(reqLine string, conn net.Conn) {
							if strings.HasPrefix(reqLine, "POST ") {
								body := `{"error":{"code":412}}`
								_, _ = fmt.Fprintf(conn, "HTTP/1.1 412 Precondition Failed\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
								return
							}
							_, _ = fmt.Fprintf(conn, "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://%s/%s?%s=%s&req=%s\x7f\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
								hostMarker, pathMarker, qKeyMarker, qValMarker, reqLine)
						},
						wantMethods: []string{http.MethodPost, http.MethodGet},
						wantSubstr:  "fetching existing GCS object metadata: HTTP protocol error",
					},
					{
						name: "metadata_get_after_412_malformed_status_line",
						respond: func(reqLine string, conn net.Conn) {
							if strings.HasPrefix(reqLine, "POST ") {
								body := `{"error":{"code":412}}`
								_, _ = fmt.Fprintf(conn, "HTTP/1.1 412 Precondition Failed\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
								return
							}
							_, _ = fmt.Fprintf(conn, "HTTP/1.1 %s\r\n\r\n", reqTarget(reqLine))
						},
						wantMethods: []string{http.MethodPost, http.MethodGet},
						wantSubstr:  "fetching existing GCS object metadata: HTTP protocol error",
					},
					{
						name: "post_unsupported_transfer_encoding_echoing_uri",
						respond: func(reqLine string, conn net.Conn) {
							_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: bogus-%s-%s=%s-%s\r\nConnection: close\r\n\r\n",
								pathMarker, qKeyMarker, qValMarker, reqLine)
						},
						wantMethods: []string{http.MethodPost},
						wantSubstr:  "uploading object to GCS: HTTP request failed",
					},
				}

				for _, tc := range rawCases {
					t.Run(tc.name, func(t *testing.T) {
						ep, getMethods := startRawTCPServer(t, tc.respond)
						tr := &http.Transport{DisableKeepAlives: true}
						t.Cleanup(tr.CloseIdleConnections)
						client := &http.Client{Transport: tr}
						store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(ep), option.WithHTTPClient(client))
						if err != nil {
							t.Fatalf("NewGCSBlobStore() error = %v", err)
						}
						t.Cleanup(func() { _ = store.Close() })

						_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
						assertNoURLMarkers(t, err)
						if !strings.Contains(err.Error(), tc.wantSubstr) {
							t.Errorf("err = %q, want substring %q", err.Error(), tc.wantSubstr)
						}
						if gotMethods := getMethods(); !slices.Equal(gotMethods, tc.wantMethods) {
							t.Errorf("server saw methods %v, want %v", gotMethods, tc.wantMethods)
						}
						for _, wireLeak := range []string{"Location:", "X-Reflected:", "malformed HTTP status code", "bogus-"} {
							if strings.Contains(err.Error(), wireLeak) {
								t.Errorf("err %q leaked wire fragment %q", err.Error(), wireLeak)
							}
						}
					})
				}
			})

			t.Run("redacts_net_error_messages_on_post_metadata_get_and_body_read", func(t *testing.T) {
				assertRedactedNetErr := func(t *testing.T, err error, wantMsg string, wantTimeout bool, forbidden []string) {
					t.Helper()
					assertNoURLMarkers(t, err)
					if err.Error() != wantMsg {
						t.Errorf("err.Error() = %q, want %q", err.Error(), wantMsg)
					}
					for _, leak := range forbidden {
						if leak != "" && strings.Contains(err.Error(), leak) {
							t.Errorf("err %q leaked net.Error detail %q", err.Error(), leak)
						}
					}
					var netErr net.Error
					if !errors.As(err, &netErr) {
						t.Fatalf("errors.As(err, &netErr) = false for %v", err)
					}
					if netErr.Timeout() != wantTimeout {
						t.Errorf("netErr.Timeout() = %v, want %v", netErr.Timeout(), wantTimeout)
					}
					var opErr *net.OpError
					if !errors.As(err, &opErr) {
						t.Fatalf("errors.As(err, &opErr) = false for %v", err)
					}
				}

				refusedDialErr := func(network string, addr net.Addr) error {
					return &net.OpError{
						Op:   "dial",
						Net:  network,
						Addr: addr,
						Err:  errors.New("connect: connection refused"),
					}
				}

				t.Run("closed_listener_post", func(t *testing.T) {
					tcpAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43123}
					addr := tcpAddr.String()
					host, port, err := net.SplitHostPort(addr)
					if err != nil {
						t.Fatalf("net.SplitHostPort(%q): %v", addr, err)
					}

					var dialRefusals atomic.Int32
					tr := &http.Transport{
						DisableKeepAlives: true,
						DialContext: func(_ context.Context, network, _ string) (net.Conn, error) {
							dialRefusals.Add(1)
							return nil, refusedDialErr(network, tcpAddr)
						},
					}
					t.Cleanup(tr.CloseIdleConnections)
					ep := fmt.Sprintf("http://%s/%s?%s=%s", addr, pathMarker, qKeyMarker, qValMarker)
					store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(ep), option.WithHTTPClient(&http.Client{Transport: tr}))
					if err != nil {
						t.Fatalf("NewGCSBlobStore() error = %v", err)
					}
					t.Cleanup(func() { _ = store.Close() })

					_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
					if dialRefusals.Load() == 0 {
						t.Fatal("expected injected DialContext refusal to be invoked")
					}
					assertRedactedNetErr(t, err, "uploading object to GCS: HTTP transport error", false,
						[]string{addr, host, port, "dial tcp", "connection refused"})
				})

				t.Run("closed_listener_metadata_get_after_412", func(t *testing.T) {
					ln, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatalf("net.Listen: %v", err)
					}
					tcpAddr := ln.Addr()
					addr := tcpAddr.String()
					host, port, err := net.SplitHostPort(addr)
					if err != nil {
						t.Fatalf("net.SplitHostPort(%q): %v", addr, err)
					}
					var (
						mu         sync.Mutex
						closed     bool
						activeConn net.Conn
						sawPost    atomic.Bool
					)
					serverDone := make(chan struct{})
					t.Cleanup(func() {
						_ = ln.Close()
						mu.Lock()
						closed = true
						c := activeConn
						mu.Unlock()
						if c != nil {
							_ = c.Close()
						}
						drainOffloadSignal(t, serverDone, offloadTestWaitTimeout, "412 metadata server goroutine")
					})
					go func() {
						defer close(serverDone)
						conn, aerr := ln.Accept()
						if aerr != nil {
							return
						}
						mu.Lock()
						if closed {
							mu.Unlock()
							_ = conn.Close()
							return
						}
						activeConn = conn
						mu.Unlock()
						defer func() {
							mu.Lock()
							activeConn = nil
							mu.Unlock()
							_ = conn.Close()
						}()
						_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
						br := bufio.NewReader(conn)
						reqLine, rerr := br.ReadString('\n')
						if rerr != nil {
							return
						}
						var contentLen int
						for {
							line, lerr := br.ReadString('\n')
							if lerr != nil || line == "\r\n" || line == "\n" {
								break
							}
							if strings.HasPrefix(strings.ToLower(line), "content-length:") {
								_, _ = fmt.Sscanf(strings.TrimSpace(line[len("content-length:"):]), "%d", &contentLen)
							}
						}
						if contentLen > 0 {
							_, _ = io.CopyN(io.Discard, br, int64(contentLen))
						}
						if strings.HasPrefix(strings.TrimSpace(reqLine), http.MethodPost+" ") {
							sawPost.Store(true)
						}
						// Keep ln bound until t.Cleanup; DialContext deterministically
						// refuses the follow-up metadata GET without freeing the port.
						body := `{"error":{"code":412}}`
						_, _ = fmt.Fprintf(conn, "HTTP/1.1 412 Precondition Failed\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
					}()

					var (
						dialCount    atomic.Int32
						dialRefusals atomic.Int32
					)
					dialer := &net.Dialer{Timeout: 5 * time.Second}
					tr := &http.Transport{
						DisableKeepAlives: true,
						DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
							if dialCount.Add(1) > 1 {
								dialRefusals.Add(1)
								return nil, refusedDialErr(network, tcpAddr)
							}
							return dialer.DialContext(ctx, network, address)
						},
					}
					t.Cleanup(tr.CloseIdleConnections)
					ep := fmt.Sprintf("http://%s/%s?%s=%s", addr, pathMarker, qKeyMarker, qValMarker)
					store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(ep), option.WithHTTPClient(&http.Client{Transport: tr}))
					if err != nil {
						t.Fatalf("NewGCSBlobStore() error = %v", err)
					}
					t.Cleanup(func() { _ = store.Close() })

					_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
					if !sawPost.Load() {
						t.Fatal("server never observed initial POST request")
					}
					if dialRefusals.Load() == 0 {
						t.Fatal("expected injected DialContext refusal on metadata GET")
					}
					assertRedactedNetErr(t, err, "fetching existing GCS object metadata: HTTP transport error", false,
						[]string{addr, host, port, "dial tcp", "connection refused"})
				})

				bodyTimeoutCases := []struct {
					name        string
					armOnDial   int32
					wantMethods []string
					wantMsg     string
				}{
					{
						name:        "real_tcp_post_body_read_timeout",
						armOnDial:   1,
						wantMethods: []string{http.MethodPost},
						wantMsg:     "reading GCS upload response: HTTP transport timeout",
					},
					{
						name:        "real_tcp_metadata_get_body_read_timeout",
						armOnDial:   2,
						wantMethods: []string{http.MethodPost, http.MethodGet},
						wantMsg:     "reading existing GCS object metadata: HTTP transport timeout",
					},
				}

				for _, tc := range bodyTimeoutCases {
					t.Run(tc.name, func(t *testing.T) {
						ln, err := net.Listen("tcp", "127.0.0.1:0")
						if err != nil {
							t.Fatalf("net.Listen: %v", err)
						}
						addr := ln.Addr().String()
						host, port, err := net.SplitHostPort(addr)
						if err != nil {
							t.Fatalf("net.SplitHostPort(%q): %v", addr, err)
						}
						release := make(chan struct{})
						releaseOnce := sync.OnceFunc(func() { close(release) })
						defer releaseOnce()
						var (
							wg      sync.WaitGroup
							mu      sync.Mutex
							closed  bool
							conns   = make(map[net.Conn]struct{})
							methods []string
						)
						t.Cleanup(func() {
							releaseOnce()
							_ = ln.Close()
							mu.Lock()
							closed = true
							for c := range conns {
								_ = c.Close()
							}
							mu.Unlock()
							drainOffloadWaitGroup(t, &wg, offloadTestWaitTimeout, "raw TCP timeout server goroutines")
						})
						wg.Add(1)
						go func() {
							defer wg.Done()
							for {
								conn, aerr := ln.Accept()
								if aerr != nil {
									return
								}
								mu.Lock()
								if closed {
									mu.Unlock()
									_ = conn.Close()
									return
								}
								conns[conn] = struct{}{}
								wg.Add(1)
								mu.Unlock()
								go func(c net.Conn) {
									defer wg.Done()
									defer func() {
										mu.Lock()
										delete(conns, c)
										mu.Unlock()
										_ = c.Close()
									}()
									_ = c.SetDeadline(time.Now().Add(5 * time.Second))
									br := bufio.NewReader(c)
									reqLine, rerr := br.ReadString('\n')
									if rerr != nil {
										return
									}
									var contentLen int
									for {
										line, lerr := br.ReadString('\n')
										if lerr != nil || line == "\r\n" || line == "\n" {
											break
										}
										if strings.HasPrefix(strings.ToLower(line), "content-length:") {
											_, _ = fmt.Sscanf(strings.TrimSpace(line[len("content-length:"):]), "%d", &contentLen)
										}
									}
									if contentLen > 0 {
										_, _ = io.CopyN(io.Discard, br, int64(contentLen))
									}
									trimmed := strings.TrimSpace(reqLine)
									fields := strings.Fields(trimmed)
									if len(fields) == 0 {
										return
									}
									mu.Lock()
									methods = append(methods, fields[0])
									mu.Unlock()
									if tc.armOnDial == 2 && fields[0] == http.MethodPost {
										body := `{"error":{"code":412}}`
										_, _ = fmt.Fprintf(c, "HTTP/1.1 412 Precondition Failed\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
										return
									}
									// Write only the 200 OK headers with a non-zero Content-Length
									// and hold the socket open so the client body read hits the
									// read deadline armed right after headers complete.
									_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n")
									holdTimer := time.NewTimer(offloadTestWaitTimeout)
									defer holdTimer.Stop()
									select {
									case <-release:
									case <-holdTimer.C:
									}
								}(conn)
							}
						}()

						var dialCount atomic.Int32
						dialer := &net.Dialer{Timeout: 5 * time.Second}
						tr := &http.Transport{
							DisableKeepAlives: true,
							DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
								conn, derr := dialer.DialContext(ctx, network, address)
								if derr != nil {
									return nil, derr
								}
								if dialCount.Add(1) == tc.armOnDial {
									return &deadlineAfterHeadersConn{Conn: conn}, nil
								}
								return conn, nil
							},
						}
						t.Cleanup(tr.CloseIdleConnections)
						ep := fmt.Sprintf("http://%s/%s?%s=%s", addr, pathMarker, qKeyMarker, qValMarker)
						store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(ep), option.WithHTTPClient(&http.Client{Transport: tr}))
						if err != nil {
							t.Fatalf("NewGCSBlobStore() error = %v", err)
						}
						t.Cleanup(func() { _ = store.Close() })

						_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
						mu.Lock()
						gotMethods := append([]string(nil), methods...)
						mu.Unlock()
						if !slices.Equal(gotMethods, tc.wantMethods) {
							t.Errorf("server saw methods %v, want %v", gotMethods, tc.wantMethods)
						}
						assertRedactedNetErr(t, err, tc.wantMsg, true,
							[]string{addr, host, port, "read tcp", "i/o timeout"})
					})
				}

				t.Run("post_body_read_non_timeout_net_op_error", func(t *testing.T) {
					readOpErr := &net.OpError{
						Op:   "read",
						Net:  "tcp",
						Addr: &net.TCPAddr{IP: net.ParseIP("198.51.100.8"), Port: 9443},
						Err:  errors.New("connection reset by " + hostMarker),
					}
					client := &http.Client{
						Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
							if req.Method != http.MethodPost {
								t.Fatalf("unexpected method %s", req.Method)
							}
							return &http.Response{
								StatusCode: http.StatusOK,
								Status:     "200 OK",
								Header:     http.Header{"Content-Type": []string{"application/json"}},
								Body:       &errReadCloser{readErr: readOpErr},
							}, nil
						}),
					}
					store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(endpoint), option.WithHTTPClient(client))
					if err != nil {
						t.Fatalf("NewGCSBlobStore() error = %v", err)
					}
					t.Cleanup(func() { _ = store.Close() })

					_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
					assertRedactedNetErr(t, err, "reading GCS upload response: HTTP transport error", false,
						[]string{"198.51.100.8", "9443", "connection reset", "read tcp"})
				})

				t.Run("metadata_get_body_read_non_timeout_net_op_error", func(t *testing.T) {
					readOpErr := &net.OpError{
						Op:   "read",
						Net:  "tcp",
						Addr: &net.TCPAddr{IP: net.ParseIP("198.51.100.8"), Port: 9443},
						Err:  errors.New("connection reset by " + hostMarker),
					}
					var sawPost, sawGet bool
					client := &http.Client{
						Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
							switch req.Method {
							case http.MethodPost:
								sawPost = true
								return &http.Response{
									StatusCode: http.StatusPreconditionFailed,
									Status:     "412 Precondition Failed",
									Header:     http.Header{"Content-Type": []string{"application/json"}},
									Body:       io.NopCloser(strings.NewReader(`{"error":{"code":412}}`)),
								}, nil
							case http.MethodGet:
								sawGet = true
								return &http.Response{
									StatusCode: http.StatusOK,
									Status:     "200 OK",
									Header:     http.Header{"Content-Type": []string{"application/json"}},
									Body:       &errReadCloser{readErr: readOpErr},
								}, nil
							default:
								t.Fatalf("unexpected method %s", req.Method)
								return nil, nil
							}
						}),
					}
					store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(endpoint), option.WithHTTPClient(client))
					if err != nil {
						t.Fatalf("NewGCSBlobStore() error = %v", err)
					}
					t.Cleanup(func() { _ = store.Close() })

					_, err = store.WriteObjectWithMetadata(t.Context(), bucketMarker, objectMarker, "text/plain", payload)
					if !sawPost || !sawGet {
						t.Fatalf("sawPost=%v sawGet=%v, want true/true", sawPost, sawGet)
					}
					assertRedactedNetErr(t, err, "reading existing GCS object metadata: HTTP transport error", false,
						[]string{"198.51.100.8", "9443", "connection reset", "read tcp"})
				})
			})
		})
	})
}

func TestRedactURLErrorEdgeCases(t *testing.T) {
	const secretURL = "https://usr-edge:pwd-edge@host-edge.example.test/path-edge?tok=val-edge"
	assertRedacted := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("expected non-nil error")
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			t.Errorf("result still contains *url.Error: %v", err)
		}
		for _, m := range []string{"usr-edge", "pwd-edge", "host-edge", "path-edge", "val-edge", "https://"} {
			if strings.Contains(err.Error(), m) {
				t.Errorf("error %q leaked marker %q", err.Error(), m)
			}
		}
	}

	t.Run("url_error_with_nil_cause", func(t *testing.T) {
		res := redactURLError(&url.Error{Op: "Post", URL: secretURL, Err: nil})
		assertRedacted(t, res)
		if res.Error() != "HTTP request failed" {
			t.Errorf("res.Error() = %q, want %q", res.Error(), "HTTP request failed")
		}
	})

	t.Run("typed_nil_url_error", func(t *testing.T) {
		var typedNil *url.Error
		res := redactURLError(typedNil)
		assertRedacted(t, res)
		if res.Error() != "HTTP request failed" {
			t.Errorf("res.Error() = %q, want %q", res.Error(), "HTTP request failed")
		}
	})

	t.Run("joined_typed_nil_url_error_only", func(t *testing.T) {
		var typedNil *url.Error
		res := redactURLError(errors.Join(typedNil))
		assertRedacted(t, res)
		if res.Error() != "HTTP request failed" {
			t.Errorf("res.Error() = %q, want %q", res.Error(), "HTTP request failed")
		}
	})

	t.Run("joined_typed_nil_url_error_preserves_sibling", func(t *testing.T) {
		var typedNil *url.Error
		res := redactURLError(errors.Join(typedNil, context.Canceled))
		assertRedacted(t, res)
		if !errors.Is(res, context.Canceled) {
			t.Errorf("errors.Is(res, context.Canceled) = false for %v", res)
		}
	})

	t.Run("wrapped_join_with_typed_nil_url_error_preserves_cancellation", func(t *testing.T) {
		var typedNil *url.Error
		for _, sentinel := range []error{context.Canceled, context.DeadlineExceeded} {
			wrapped := fmt.Errorf("proxy: %w", errors.Join(sentinel, typedNil))
			res := redactURLError(wrapped)
			assertRedacted(t, res)
			if !errors.Is(res, sentinel) {
				t.Errorf("errors.Is(res, %v) = false for %v", sentinel, res)
			}
			if code, perm := ClassifyOffloadError(res); code != "request_canceled" || perm {
				t.Errorf("ClassifyOffloadError(%v) = (%q, %v), want (request_canceled, false)", res, code, perm)
			}
		}
	})

	t.Run("malformed_redirect_location_error_redacted_and_preserves_siblings", func(t *testing.T) {
		locErr := fmt.Errorf("failed to parse Location header %q: invalid control character", secretURL)
		res := redactURLError(locErr)
		assertRedacted(t, res)
		if res.Error() != "malformed HTTP redirect Location header" {
			t.Errorf("res.Error() = %q, want safe redirect error", res.Error())
		}

		joined := errors.Join(context.Canceled, locErr)
		resJoined := redactURLError(joined)
		assertRedacted(t, resJoined)
		if !errors.Is(resJoined, context.Canceled) {
			t.Errorf("errors.Is(resJoined, context.Canceled) = false for %v", resJoined)
		}

		for _, sentinel := range []error{context.Canceled, context.DeadlineExceeded} {
			wrappedJoined := fmt.Errorf("proxy: %w", errors.Join(sentinel, locErr))
			resWrapped := redactURLError(wrappedJoined)
			assertRedacted(t, resWrapped)
			if !errors.Is(resWrapped, sentinel) {
				t.Errorf("errors.Is(resWrapped, %v) = false for %v", sentinel, resWrapped)
			}
			if code, perm := ClassifyOffloadError(resWrapped); code != "request_canceled" || perm {
				t.Errorf("ClassifyOffloadError(%v) = (%q, %v), want (request_canceled, false)", resWrapped, code, perm)
			}
		}
	})

	t.Run("textproto_and_malformed_http_wire_errors_redacted_and_preserve_cancellation", func(t *testing.T) {
		wireErrs := []error{
			textproto.ProtocolError(fmt.Sprintf("malformed MIME header line: %q", "Location: "+secretURL+"\x7f")),
			fmt.Errorf("malformed HTTP response %q", secretURL),
		}
		for _, we := range wireErrs {
			res := redactURLError(we)
			assertRedacted(t, res)
			if res.Error() != "HTTP protocol error" {
				t.Errorf("redactURLError(%T) = %q, want %q", we, res.Error(), "HTTP protocol error")
			}
			wrappedJoined := fmt.Errorf("hop: %w", errors.Join(context.Canceled, we))
			resJoined := redactURLError(wrappedJoined)
			assertRedacted(t, resJoined)
			if !errors.Is(resJoined, context.Canceled) {
				t.Errorf("errors.Is(resJoined, context.Canceled) = false for %v", resJoined)
			}
		}
	})

	t.Run("custom_as_wrapper_without_unwrap", func(t *testing.T) {
		inner := errors.New("inner-as-cause")
		w := &urlErrorAsWrapper{
			msg: "outer-msg-with-" + secretURL,
			target: &url.Error{
				Op:  "Get",
				URL: secretURL,
				Err: inner,
			},
		}
		res := redactURLError(w)
		assertRedacted(t, res)
		if !errors.Is(res, inner) {
			t.Errorf("errors.Is(res, inner) = false for %v", res)
		}
	})

	t.Run("tls_certificate_verification_error_preserved_with_redacted_message", func(t *testing.T) {
		// Simulate macOS/Windows OS trust verifier returning an untyped error
		// wrapped in *tls.CertificateVerificationError inside *url.Error.
		untypedOS := errors.New("OS verifier rejected cert for " + secretURL)
		certErr := &tls.CertificateVerificationError{Err: untypedOS}
		wrapped := &url.Error{Op: "Post", URL: secretURL, Err: certErr}

		res := redactTransportError(wrapped)
		assertRedacted(t, res)
		if res.Error() != "TLS certificate verification failed" {
			t.Errorf("res.Error() = %q, want %q", res.Error(), "TLS certificate verification failed")
		}
		var gotCertErr *tls.CertificateVerificationError
		if !errors.As(res, &gotCertErr) || gotCertErr != certErr {
			t.Errorf("errors.As(res, *tls.CertificateVerificationError) = (%v, %v), want %v", gotCertErr != nil, gotCertErr, certErr)
		}
		if !errors.Is(res, untypedOS) {
			t.Errorf("errors.Is(res, untypedOS) = false for %v", res)
		}
		if code, perm := ClassifyOffloadError(res); code != "unknown" || perm {
			t.Errorf("ClassifyOffloadError(certErr) = (%q, %v), want (unknown, false)", code, perm)
		}

		// Typed-nil *tls.CertificateVerificationError must not panic and must redact safely.
		var typedNilCert *tls.CertificateVerificationError
		resNil := redactTransportError(typedNilCert)
		assertRedacted(t, resNil)
		if resNil.Error() != "TLS certificate verification failed" {
			t.Errorf("resNil.Error() = %q, want %q", resNil.Error(), "TLS certificate verification failed")
		}

		// Nested *url.Error inside *tls.CertificateVerificationError must still be stripped.
		nested := &tls.CertificateVerificationError{
			Err: &url.Error{Op: "Get", URL: secretURL, Err: context.DeadlineExceeded},
		}
		resNested := redactTransportError(nested)
		assertRedacted(t, resNested)
		if !errors.Is(resNested, context.DeadlineExceeded) {
			t.Errorf("errors.Is(resNested, context.DeadlineExceeded) = false for %v", resNested)
		}
	})

	t.Run("preserves_non_url_multi_errors_verbatim", func(t *testing.T) {
		e1 := errors.New("e1")
		e2 := errors.New("e2")
		fmtMulti := fmt.Errorf("auth exchange failed (%w; %w)", e1, e2)
		res := redactURLError(fmtMulti)
		if !errors.Is(res, fmtMulti) || !errors.Is(res, e1) || !errors.Is(res, e2) {
			t.Fatalf("redactURLError(fmtMulti) = %v, want verbatim %v", res, fmtMulti)
		}
		if res.Error() != "auth exchange failed (e1; e2)" {
			t.Errorf("res.Error() = %q", res.Error())
		}

		concreteMulti := &customMultiError{
			msg:  "concrete multi wrapper",
			errs: []error{e1, e2},
		}
		resConcrete := redactURLError(concreteMulti)
		var gotConcrete *customMultiError
		if !errors.As(resConcrete, &gotConcrete) || gotConcrete != concreteMulti {
			t.Errorf("errors.As(resConcrete, &gotConcrete) failed: got %v", resConcrete)
		}
		if resConcrete.Error() != "concrete multi wrapper" {
			t.Errorf("resConcrete.Error() = %q, want %q", resConcrete.Error(), "concrete multi wrapper")
		}

		zeroChild := &customMultiError{msg: "summary with 0 children"}
		resZero := redactURLError(zeroChild)
		var gotZero *customMultiError
		if !errors.As(resZero, &gotZero) || gotZero != zeroChild {
			t.Fatalf("errors.As(resZero, &gotZero) failed: got %v", resZero)
		}
		if resZero.Error() != "summary with 0 children" {
			t.Errorf("resZero.Error() = %q, want %q", resZero.Error(), "summary with 0 children")
		}
	})
}

type errReadCloser struct {
	readErr error
}

func (e *errReadCloser) Read([]byte) (int, error) { return 0, e.readErr }
func (e *errReadCloser) Close() error             { return nil }

type urlErrorAsWrapper struct {
	msg    string
	target *url.Error
}

func (w *urlErrorAsWrapper) Error() string { return w.msg }
func (w *urlErrorAsWrapper) As(target any) bool {
	if ptr, ok := target.(**url.Error); ok {
		*ptr = w.target
		return true
	}
	return false
}

type customMultiError struct {
	msg  string
	errs []error
}

func (e *customMultiError) Error() string   { return e.msg }
func (e *customMultiError) Unwrap() []error { return e.errs }

type fakeOffloadNetError struct {
	msg       string
	timeout   bool
	temporary bool
}

func (e *fakeOffloadNetError) Error() string   { return e.msg }
func (e *fakeOffloadNetError) Timeout() bool   { return e.timeout }
func (e *fakeOffloadNetError) Temporary() bool { return e.temporary }

// deadlineAfterHeadersConn arms an immediate read deadline on the underlying
// connection once the HTTP response header terminator has been read, so the
// subsequent response-body read produces a real net.OpError timeout.
type deadlineAfterHeadersConn struct {
	net.Conn
	buf   []byte
	armed bool
}

func (c *deadlineAfterHeadersConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.armed {
		c.buf = append(c.buf, p[:n]...)
		if bytes.Contains(c.buf, []byte("\r\n\r\n")) {
			c.armed = true
			c.buf = nil
			_ = c.SetReadDeadline(time.Now().Add(-time.Second))
		}
	}
	return n, err
}

func TestEnvelopePayloadOffloaderSignalRoutingAndBodyRefCount(t *testing.T) {
	store := NewMemoryBlobStore()
	var offloadedPayloads, dedupHits atomic.Int64

	off, err := New(store, Options{
		Bucket:         "env-bucket",
		Prefix:         "otel-prefix",
		MinBytes:       32,
		MaxObjectBytes: 4096,
		Now:            func() time.Time { return fixedOffloadTime },
		OnOffload: func(payloads int, _ int64, errClass string) {
			if errClass == "" {
				offloadedPayloads.Add(int64(payloads))
			}
		},
		OnDedupHit: func() {
			dedupHits.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var envOff transform.EnvelopePayloadOffloader = off

	// 1. Eligibility split between envelope and child records.
	resSmall := pcommon.NewResource()
	resSmall.Attributes().PutStr("service.name", "svc")
	resBig := pcommon.NewResource()
	resBig.Attributes().PutStr("res.dup_a", strings.Repeat("R", 64))
	resBig.Attributes().PutStr("res.dup_b", strings.Repeat("R", 64))

	scopeSmall := pcommon.NewInstrumentationScope()
	scopeSmall.SetName("scope")
	scopeBig := pcommon.NewInstrumentationScope()
	scopeBig.Attributes().PutStr("scope.blob", strings.Repeat("S", 64))

	if envOff.HasEligibleResource(resSmall) {
		t.Fatal("HasEligibleResource(resSmall) = true, want false")
	}
	if !envOff.HasEligibleResource(resBig) {
		t.Fatal("HasEligibleResource(resBig) = false, want true")
	}
	if envOff.HasEligibleScope(scopeSmall) {
		t.Fatal("HasEligibleScope(scopeSmall) = true, want false")
	}
	if !envOff.HasEligibleScope(scopeBig) {
		t.Fatal("HasEligibleScope(scopeBig) = false, want true")
	}

	spSmall := ptrace.NewSpan()
	spSmall.Attributes().PutStr("k", "small")
	if envOff.HasEligibleSpanRecord(spSmall) {
		t.Fatal("HasEligibleSpanRecord(spSmall) = true, want false")
	}
	spEventBig := ptrace.NewSpan()
	spEventBig.Events().AppendEmpty().Attributes().PutStr("ev", strings.Repeat("E", 64))
	if !envOff.HasEligibleSpanRecord(spEventBig) {
		t.Fatal("HasEligibleSpanRecord(spEventBig) = false, want true")
	}
	spLinkBig := ptrace.NewSpan()
	spLinkBig.Links().AppendEmpty().Attributes().PutStr("lk", strings.Repeat("L", 64))
	if !envOff.HasEligibleSpanRecord(spLinkBig) {
		t.Fatal("HasEligibleSpanRecord(spLinkBig) = false, want true")
	}

	lrSmall := plog.NewLogRecord()
	lrSmall.Body().SetStr("small")
	if envOff.HasEligibleLogRecord(lrSmall) {
		t.Fatal("HasEligibleLogRecord(lrSmall) = true, want false")
	}
	lrAttrBig := plog.NewLogRecord()
	lrAttrBig.Attributes().PutStr("attr.big", strings.Repeat("A", 64))
	if !envOff.HasEligibleLogRecord(lrAttrBig) {
		t.Fatal("HasEligibleLogRecord(lrAttrBig) = false, want true")
	}

	// 2. OffloadResource & OffloadScope route GCS object keys and callbacks by signal.
	smallRefs, smallMut, err := envOff.OffloadResource(context.Background(), schema.SignalSpans, resSmall)
	if err != nil || smallMut || len(smallRefs) != 0 {
		t.Fatalf("OffloadResource(resSmall) = (%v, %v, %v), want (nil, false, nil)", smallRefs, smallMut, err)
	}

	workResSpans := pcommon.NewResource()
	resBig.CopyTo(workResSpans)
	spanResRefs, spanResMut, err := envOff.OffloadResource(context.Background(), schema.SignalSpans, workResSpans)
	if err != nil || !spanResMut || len(spanResRefs) != 2 {
		t.Fatalf("OffloadResource(spans) = (len=%d, mut=%v, err=%v), want (2, true, nil)", len(spanResRefs), spanResMut, err)
	}
	for _, ref := range spanResRefs {
		if !strings.HasPrefix(ref.ObjectRef.URI, "gs://env-bucket/otel-prefix/spans/") {
			t.Fatalf("OffloadResource(spans) URI = %q, want gs://env-bucket/otel-prefix/spans/... prefix", ref.ObjectRef.URI)
		}
	}

	workScopeLogs := pcommon.NewInstrumentationScope()
	scopeBig.CopyTo(workScopeLogs)
	logScopeRefs, logScopeMut, err := envOff.OffloadScope(context.Background(), schema.SignalLogs, workScopeLogs)
	if err != nil || !logScopeMut || len(logScopeRefs) != 1 {
		t.Fatalf("OffloadScope(logs) = (len=%d, mut=%v, err=%v), want (1, true, nil)", len(logScopeRefs), logScopeMut, err)
	}
	if !strings.HasPrefix(logScopeRefs[0].ObjectRef.URI, "gs://env-bucket/otel-prefix/logs/") {
		t.Fatalf("OffloadScope(logs) URI = %q, want gs://env-bucket/otel-prefix/logs/... prefix", logScopeRefs[0].ObjectRef.URI)
	}
	if logScopeRefs[0].AttributePath != "instrumentation_scope.attributes.scope.blob" {
		t.Fatalf("OffloadScope(logs) AttributePath = %q, want instrumentation_scope.attributes.scope.blob", logScopeRefs[0].AttributePath)
	}

	if offloadedPayloads.Load() != 2 {
		t.Fatalf("offloadedPayloads = %d, want 2 (1 unique span resource upload + 1 log scope upload)", offloadedPayloads.Load())
	}
	if dedupHits.Load() != 1 {
		t.Fatalf("dedupHits = %d, want 1 (duplicate span resource payload)", dedupHits.Load())
	}

	// 3. OffloadLogRecordTracked & OffloadLogTracked populate BodyRefCount.
	lrMulti := plog.NewLogRecord()
	bodyMap := lrMulti.Body().SetEmptyMap()
	bodyMap.PutStr("b1", strings.Repeat("1", 64))
	bodyMap.PutStr("b2", strings.Repeat("2", 64))
	lrMulti.Attributes().PutStr("a1", strings.Repeat("3", 64))

	lrCopy := plog.NewLogRecord()
	lrMulti.CopyTo(lrCopy)
	recRep, err := envOff.OffloadLogRecordTracked(context.Background(), lrCopy)
	if err != nil {
		t.Fatalf("OffloadLogRecordTracked: %v", err)
	}
	if !recRep.Mutated || recRep.BodyRefCount != 2 || len(recRep.Refs) != 3 {
		t.Fatalf("OffloadLogRecordTracked = %+v, want Mutated=true BodyRefCount=2 len(Refs)=3", recRep)
	}
	if !strings.HasPrefix(recRep.Refs[0].AttributePath, "body.") || !strings.HasPrefix(recRep.Refs[1].AttributePath, "body.") || recRep.Refs[2].AttributePath != "attributes.a1" {
		t.Fatalf("OffloadLogRecordTracked refs paths = [%s, %s, %s], want two body.* then attributes.a1",
			recRep.Refs[0].AttributePath, recRep.Refs[1].AttributePath, recRep.Refs[2].AttributePath)
	}

	fullRes := pcommon.NewResource()
	resBig.CopyTo(fullRes)
	fullScope := pcommon.NewInstrumentationScope()
	scopeBig.CopyTo(fullScope)
	fullRep, err := off.OffloadLogTracked(context.Background(), lrMulti, fullRes, fullScope)
	if err != nil {
		t.Fatalf("OffloadLogTracked: %v", err)
	}
	if fullRep.BodyRefCount != 2 {
		t.Fatalf("OffloadLogTracked BodyRefCount = %d, want 2", fullRep.BodyRefCount)
	}

	// 4. HasEligibleLog matches HasEligibleResource || HasEligibleScope || HasEligibleLogRecord.
	if off.HasEligibleLog(lrSmall, resSmall, scopeSmall) {
		t.Fatal("HasEligibleLog(all small) = true, want false")
	}
	if !off.HasEligibleLog(lrSmall, resBig, scopeSmall) {
		t.Fatal("HasEligibleLog(resBig) = false, want true")
	}
	if !off.HasEligibleLog(lrSmall, resSmall, scopeBig) {
		t.Fatal("HasEligibleLog(scopeBig) = false, want true")
	}
	if !off.HasEligibleLog(lrAttrBig, resSmall, scopeSmall) {
		t.Fatal("HasEligibleLog(lrAttrBig) = false, want true")
	}

	// 5. OffloadSpanRecordTracked skips empty-attribute events/links and offloads non-empty ones.
	spMixed := ptrace.NewSpan()
	spMixed.Events().AppendEmpty().SetName("empty-event")
	spMixed.Events().AppendEmpty().Attributes().PutStr("ev.big", strings.Repeat("E", 64))
	spMixed.Links().AppendEmpty()
	spMixed.Links().AppendEmpty().Attributes().PutStr("lk.big", strings.Repeat("L", 64))
	spRep, err := envOff.OffloadSpanRecordTracked(context.Background(), spMixed)
	if err != nil || !spRep.Mutated || len(spRep.Refs) != 2 {
		t.Fatalf("OffloadSpanRecordTracked(mixed) = (%+v, %v), want Mutated=true len(Refs)=2", spRep, err)
	}
	if spRep.Refs[0].AttributePath != "events[1].attributes.ev.big" || spRep.Refs[1].AttributePath != "links[1].attributes.lk.big" {
		t.Fatalf("OffloadSpanRecordTracked paths = [%s, %s], want events[1].attributes.ev.big and links[1].attributes.lk.big",
			spRep.Refs[0].AttributePath, spRep.Refs[1].AttributePath)
	}
}

func TestGCSBlobStoreKMSKeyName(t *testing.T) {
	const (
		bucket  = "my-bucket"
		object  = "otel-offload/spans/2026-12-17/abc/def"
		wantKey = "projects/my-project/locations/us-central1/keyRings/otel/cryptoKeys/offload"
	)

	t.Run("buildGCSUploadURL_appends_and_escapes_kmsKeyName", func(t *testing.T) {
		got, err := buildGCSUploadURL("https://storage.googleapis.com", bucket, object, wantKey)
		if err != nil {
			t.Fatalf("buildGCSUploadURL() error = %v", err)
		}
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("url.Parse() error = %v", err)
		}
		if gotKey := u.Query().Get("kmsKeyName"); gotKey != wantKey {
			t.Fatalf("kmsKeyName = %q, want %q", gotKey, wantKey)
		}
		wantEscaped := "kmsKeyName=" + url.QueryEscape(wantKey)
		if !strings.Contains(u.RawQuery, wantEscaped) {
			t.Fatalf("RawQuery = %q, want substring %q", u.RawQuery, wantEscaped)
		}

		// Overrides any colliding kmsKeyName on baseURL.
		colliding, err := buildGCSUploadURL("https://gcs-proxy.test/p?kmsKeyName=wrong", bucket, object, wantKey)
		if err != nil {
			t.Fatalf("buildGCSUploadURL(colliding) error = %v", err)
		}
		cu, err := url.Parse(colliding)
		if err != nil {
			t.Fatalf("url.Parse(colliding) error = %v", err)
		}
		if gotKey := cu.Query().Get("kmsKeyName"); gotKey != wantKey {
			t.Fatalf("colliding kmsKeyName = %q, want %q", gotKey, wantKey)
		}
	})

	t.Run("buildGCSUploadURL_omits_kmsKeyName_when_empty", func(t *testing.T) {
		got, err := buildGCSUploadURL("https://storage.googleapis.com", bucket, object, "")
		if err != nil {
			t.Fatalf("buildGCSUploadURL() error = %v", err)
		}
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("url.Parse() error = %v", err)
		}
		if u.Query().Has("kmsKeyName") {
			t.Fatalf("RawQuery = %q, want no kmsKeyName parameter when empty", u.RawQuery)
		}

		// Also strips any colliding kmsKeyName carried in baseURL when unset.
		stripped, err := buildGCSUploadURL("https://gcs-proxy.test/p?kmsKeyName=stale&trace=1", bucket, object, "")
		if err != nil {
			t.Fatalf("buildGCSUploadURL(stripped) error = %v", err)
		}
		su, err := url.Parse(stripped)
		if err != nil {
			t.Fatalf("url.Parse(stripped) error = %v", err)
		}
		if su.Query().Has("kmsKeyName") {
			t.Fatalf("RawQuery = %q, want colliding kmsKeyName removed when unset", su.RawQuery)
		}
		if su.Query().Get("trace") != "1" {
			t.Fatalf("RawQuery = %q, want trace=1 preserved", su.RawQuery)
		}
	})

	t.Run("httptest_upload_with_kms_key_and_412_metadata_lookup", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		payload := []byte("cmek-protected-payload")
		md5Sum := md5.Sum(payload)
		md5B64 := base64.StdEncoding.EncodeToString(md5Sum[:])

		var (
			mu           sync.Mutex
			uploadRawQs  []string
			uploadKeys   []string
			metaHasKMS   bool
			attemptCount int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch r.Method {
			case http.MethodPost:
				attemptCount++
				uploadRawQs = append(uploadRawQs, r.URL.RawQuery)
				uploadKeys = append(uploadKeys, r.URL.Query().Get("kmsKeyName"))
				w.Header().Set("Content-Type", "application/json")
				if attemptCount == 2 {
					w.WriteHeader(http.StatusPreconditionFailed)
					_, _ = io.WriteString(w, `{"error":{"code":412,"message":"precondition failed"}}`)
					return
				}
				_, _ = fmt.Fprintf(w, `{"generation":"101","updated":"2026-12-17T00:00:00Z","md5Hash":%q}`, md5B64)
			case http.MethodGet:
				metaHasKMS = r.URL.Query().Has("kmsKeyName")
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"generation":"101","size":"%d","contentType":"text/plain","updated":"2026-12-17T00:00:00Z","md5Hash":%q}`, len(payload), md5B64)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		store, err := NewGCSBlobStoreWithConfig(
			t.Context(),
			GCSBlobStoreConfig{KMSKeyName: wantKey},
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStoreWithConfig() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		if store.KMSKeyName() != wantKey {
			t.Fatalf("store.KMSKeyName() = %q, want %q", store.KMSKeyName(), wantKey)
		}

		// First upload succeeds (200) and carries kmsKeyName.
		gen, err := store.WriteObject(t.Context(), bucket, object, "text/plain", payload)
		if err != nil {
			t.Fatalf("WriteObject(1) error = %v", err)
		}
		if gen != "101" {
			t.Fatalf("WriteObject(1) gen = %q, want 101", gen)
		}

		// Second upload hits 412 -> metadata GET must NOT carry kmsKeyName.
		gen2, err := store.WriteObject(t.Context(), bucket, object, "text/plain", payload)
		if err != nil {
			t.Fatalf("WriteObject(2) error = %v", err)
		}
		if gen2 != "101" {
			t.Fatalf("WriteObject(2) gen = %q, want 101", gen2)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(uploadKeys) != 2 {
			t.Fatalf("upload count = %d, want 2", len(uploadKeys))
		}
		wantEscaped := "kmsKeyName=" + url.QueryEscape(wantKey)
		for i, k := range uploadKeys {
			if k != wantKey {
				t.Errorf("upload[%d] kmsKeyName = %q, want %q", i, k, wantKey)
			}
			if !strings.Contains(uploadRawQs[i], wantEscaped) {
				t.Errorf("upload[%d] RawQuery = %q, want %q", i, uploadRawQs[i], wantEscaped)
			}
		}
		if metaHasKMS {
			t.Error("metadata GET after HTTP 412 unexpectedly included kmsKeyName query param")
		}
	})

	t.Run("httptest_upload_without_kms_key_omits_param", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		var gotHasKMS atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotHasKMS.Store(r.URL.Query().Has("kmsKeyName"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"generation":"7","updated":"2026-12-17T00:00:00Z"}`)
		}))
		t.Cleanup(srv.Close)

		store, err := NewGCSBlobStore(
			t.Context(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		if _, err := store.WriteObject(t.Context(), bucket, object, "text/plain", []byte("plain")); err != nil {
			t.Fatalf("WriteObject() error = %v", err)
		}
		if gotHasKMS.Load() {
			t.Fatal("upload unexpectedly carried kmsKeyName when unset")
		}
	})

	t.Run("concurrent_set_kms_key_name_and_write_object_race_free", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		const keyA = "projects/my-project/locations/us-central1/keyRings/otel/cryptoKeys/offload-a"
		const keyB = "projects/my-project/locations/us-central1/keyRings/otel/cryptoKeys/offload-b"

		var badKey atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			k := r.URL.Query().Get("kmsKeyName")
			if k != "" && k != keyA && k != keyB {
				badKey.Store(k)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"generation":"9","updated":"2026-12-17T00:00:00Z"}`)
		}))
		t.Cleanup(srv.Close)

		store, err := NewGCSBlobStoreWithConfig(
			t.Context(),
			GCSBlobStoreConfig{KMSKeyName: keyA},
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStoreWithConfig() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		runCtx, cancelRun := context.WithCancel(t.Context())
		defer cancelRun()

		const numWorkers = 4
		workerDone := make(chan error, numWorkers)
		workersDrained := 0
		keys := []string{"", keyA, keyB}
		for g := range numWorkers {
			go func(id int) {
				for i := range 12 {
					store.SetKMSKeyName(keys[(id+i)%len(keys)])
					_ = store.KMSKeyName()
					if _, werr := store.WriteObject(runCtx, bucket, fmt.Sprintf("%s-%d-%d", object, id, i), "text/plain", []byte("race-check")); werr != nil {
						workerDone <- werr
						return
					}
				}
				workerDone <- nil
			}(g)
		}
		defer func() {
			cancelRun()
			for workersDrained < numWorkers {
				drainOffloadValue(t, workerDone, offloadTestWaitTimeout, "concurrent KMS WriteObject worker")
				workersDrained++
			}
		}()
		for range numWorkers {
			werr := awaitOffloadValue(t, workerDone, offloadTestWaitTimeout, "concurrent KMS WriteObject worker")
			workersDrained++
			if werr != nil {
				t.Fatalf("concurrent WriteObject() error = %v", werr)
			}
		}
		if got, ok := badKey.Load().(string); ok {
			t.Fatalf("observed unexpected kmsKeyName = %q", got)
		}
	})

	t.Run("set_kms_key_name_clear_to_empty_omits_param", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		var (
			mu        sync.Mutex
			seenKeys  []string
			seenFlags []bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seenFlags = append(seenFlags, r.URL.Query().Has("kmsKeyName"))
			seenKeys = append(seenKeys, r.URL.Query().Get("kmsKeyName"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"generation":"8","updated":"2026-12-17T00:00:00Z"}`)
		}))
		t.Cleanup(srv.Close)

		store, err := NewGCSBlobStoreWithConfig(
			t.Context(),
			GCSBlobStoreConfig{KMSKeyName: wantKey},
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStoreWithConfig() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		if _, err := store.WriteObject(t.Context(), bucket, object+"-1", "text/plain", []byte("one")); err != nil {
			t.Fatalf("WriteObject(1) error = %v", err)
		}
		store.SetKMSKeyName("")
		if store.KMSKeyName() != "" {
			t.Fatalf("store.KMSKeyName() after clear = %q, want empty", store.KMSKeyName())
		}
		if _, err := store.WriteObject(t.Context(), bucket, object+"-2", "text/plain", []byte("two")); err != nil {
			t.Fatalf("WriteObject(2) error = %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(seenFlags) != 2 {
			t.Fatalf("upload count = %d, want 2", len(seenFlags))
		}
		if !seenFlags[0] || seenKeys[0] != wantKey {
			t.Fatalf("first upload = (has=%v, key=%q), want (true, %q)", seenFlags[0], seenKeys[0], wantKey)
		}
		if seenFlags[1] {
			t.Fatalf("second upload unexpectedly carried kmsKeyName=%q after SetKMSKeyName(\"\")", seenKeys[1])
		}
	})

	t.Run("upload_error_does_not_leak_kms_key_name", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":{"message":"denied for `+wantKey+`"}}`)
		}))
		t.Cleanup(srv.Close)

		store, err := NewGCSBlobStoreWithConfig(
			t.Context(),
			GCSBlobStoreConfig{KMSKeyName: wantKey},
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStoreWithConfig() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		_, err = store.WriteObject(t.Context(), bucket, object, "text/plain", []byte("data"))
		if err == nil {
			t.Fatal("WriteObject() = nil, want HTTP 403 error")
		}
		if strings.Contains(err.Error(), wantKey) || strings.Contains(err.Error(), "kmsKeyName") {
			t.Fatalf("WriteObject() error leaked KMS key: %v", err)
		}
	})

	t.Run("memory_blob_store_records_kms_key_name", func(t *testing.T) {
		mem := NewMemoryBlobStore()
		var setter KMSKeySetter = mem
		setter.SetKMSKeyName(wantKey)
		if mem.KMSKeyName() != wantKey {
			t.Fatalf("mem.KMSKeyName() = %q, want %q", mem.KMSKeyName(), wantKey)
		}
		if _, err := mem.WriteObject(t.Context(), bucket, object, "text/plain", []byte("hello")); err != nil {
			t.Fatalf("WriteObject() error = %v", err)
		}
		obj, ok := mem.Get(bucket, object)
		if !ok {
			t.Fatalf("Get(%q, %q) not found", bucket, object)
		}
		if obj.KMSKeyName != wantKey {
			t.Fatalf("MemoryObject.KMSKeyName = %q, want %q", obj.KMSKeyName, wantKey)
		}
		mem.SetKMSKeyName("")
		if _, err := mem.WriteObject(t.Context(), bucket, object+"-plain", "text/plain", []byte("world")); err != nil {
			t.Fatalf("WriteObject(plain) error = %v", err)
		}
		plainObj, ok := mem.Get(bucket, object+"-plain")
		if !ok {
			t.Fatalf("Get(plain) not found")
		}
		if plainObj.KMSKeyName != "" {
			t.Fatalf("MemoryObject(plain).KMSKeyName = %q, want empty", plainObj.KMSKeyName)
		}
	})
}

type callbackBlobStore func(ctx context.Context, bucket, object, contentType string, data []byte) (string, error)

func (f callbackBlobStore) WriteObject(ctx context.Context, bucket, object, contentType string, data []byte) (string, error) {
	return f(ctx, bucket, object, contentType, data)
}

func TestOffloaderUploadCandidatesPreservesDeadlineError(t *testing.T) {
	t.Run("later_deadline_preserved_alongside_earlier_transient_error", func(t *testing.T) {
		payloadA := strings.Repeat("a", 256)
		payloadB := strings.Repeat("b", 256)
		transientErr := &GCSHTTPError{StatusCode: http.StatusServiceUnavailable, Operation: OpUpload}

		store := callbackBlobStore(func(_ context.Context, _, _ string, _ string, data []byte) (string, error) {
			if len(data) > 0 && data[0] == 'a' {
				return "", transientErr
			}
			return "", context.DeadlineExceeded
		})
		off, err := New(store, Options{
			Bucket:         "deadline-bucket",
			MinBytes:       64,
			MaxObjectBytes: 4096,
			MaxConcurrency: 2,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		span := ptrace.NewSpan()
		span.Attributes().PutStr("attr_a", payloadA)
		span.Attributes().PutStr("attr_b", payloadB)

		_, offErr := off.OffloadSpan(context.Background(), span, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if offErr == nil {
			t.Fatal("OffloadSpan() = nil, want error")
		}
		if !errors.Is(offErr, context.DeadlineExceeded) {
			t.Fatalf("OffloadSpan() err = %v, want errors.Is(err, context.DeadlineExceeded)", offErr)
		}
		if !errors.Is(offErr, transientErr) {
			t.Fatalf("OffloadSpan() err = %v, want earlier transient error preserved", offErr)
		}
		if _, perm := ClassifyOffloadError(offErr); perm {
			t.Fatalf("ClassifyOffloadError(%v) permanent = true, want false", offErr)
		}
	})

	t.Run("earlier_permanent_error_not_downgraded_by_later_deadline", func(t *testing.T) {
		payloadA := strings.Repeat("a", 256)
		payloadB := strings.Repeat("b", 256)
		permErr := &GCSHTTPError{StatusCode: http.StatusForbidden, Operation: OpUpload}

		store := callbackBlobStore(func(_ context.Context, _, _ string, _ string, data []byte) (string, error) {
			if len(data) > 0 && data[0] == 'a' {
				return "", permErr
			}
			return "", context.DeadlineExceeded
		})
		off, err := New(store, Options{
			Bucket:         "deadline-bucket",
			MinBytes:       64,
			MaxObjectBytes: 4096,
			MaxConcurrency: 2,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		span := ptrace.NewSpan()
		span.Attributes().PutStr("attr_a", payloadA)
		span.Attributes().PutStr("attr_b", payloadB)

		_, offErr := off.OffloadSpan(context.Background(), span, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if offErr == nil {
			t.Fatal("OffloadSpan() = nil, want error")
		}
		if !errors.Is(offErr, permErr) {
			t.Fatalf("OffloadSpan() err = %v, want errors.Is(err, permErr)", offErr)
		}
		code, perm := ClassifyOffloadError(offErr)
		if !perm || code != "http_403" {
			t.Fatalf("ClassifyOffloadError(%v) = (%q, %v), want (http_403, true)", offErr, code, perm)
		}
	})

	t.Run("later_deadline_preferred_over_earlier_canceled_and_transient", func(t *testing.T) {
		payloadA := strings.Repeat("a", 256)
		payloadB := strings.Repeat("b", 256)
		payloadC := strings.Repeat("c", 256)
		transientErr := &GCSHTTPError{StatusCode: http.StatusServiceUnavailable, Operation: OpUpload}

		store := callbackBlobStore(func(_ context.Context, _, _ string, _ string, data []byte) (string, error) {
			switch data[0] {
			case 'a':
				return "", transientErr
			case 'b':
				return "", context.Canceled
			default:
				return "", context.DeadlineExceeded
			}
		})
		off, err := New(store, Options{
			Bucket:         "deadline-bucket",
			MinBytes:       64,
			MaxObjectBytes: 4096,
			MaxConcurrency: 3,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		span := ptrace.NewSpan()
		span.Attributes().PutStr("attr_a", payloadA)
		span.Attributes().PutStr("attr_b", payloadB)
		span.Attributes().PutStr("attr_c", payloadC)

		_, offErr := off.OffloadSpan(context.Background(), span, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if offErr == nil {
			t.Fatal("OffloadSpan() = nil, want error")
		}
		if !errors.Is(offErr, transientErr) || !errors.Is(offErr, context.DeadlineExceeded) {
			t.Fatalf("OffloadSpan() err = %v, want both transientErr and context.DeadlineExceeded", offErr)
		}
	})

	t.Run("later_canceled_preserved_alongside_earlier_transient_error", func(t *testing.T) {
		payloadA := strings.Repeat("a", 256)
		payloadB := strings.Repeat("b", 256)
		transientErr := &GCSHTTPError{StatusCode: http.StatusServiceUnavailable, Operation: OpUpload}
		canceledErr := fmt.Errorf("upload aborted: %w", context.Canceled)

		store := callbackBlobStore(func(_ context.Context, _, _ string, _ string, data []byte) (string, error) {
			if len(data) > 0 && data[0] == 'a' {
				return "", transientErr
			}
			return "", canceledErr
		})
		off, err := New(store, Options{
			Bucket:         "deadline-bucket",
			MinBytes:       64,
			MaxObjectBytes: 4096,
			MaxConcurrency: 2,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		span := ptrace.NewSpan()
		span.Attributes().PutStr("attr_a", payloadA)
		span.Attributes().PutStr("attr_b", payloadB)

		_, offErr := off.OffloadSpan(context.Background(), span, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if offErr == nil {
			t.Fatal("OffloadSpan() = nil, want error")
		}
		if !errors.Is(offErr, transientErr) {
			t.Fatalf("OffloadSpan() err = %v, want earlier transient error preserved", offErr)
		}
		if !errors.Is(offErr, context.Canceled) {
			t.Fatalf("OffloadSpan() err = %v, want errors.Is(err, context.Canceled)", offErr)
		}
		if errors.Is(offErr, context.DeadlineExceeded) {
			t.Fatalf("OffloadSpan() err = %v, must not match context.DeadlineExceeded", offErr)
		}
		if _, perm := ClassifyOffloadError(offErr); perm {
			t.Fatalf("ClassifyOffloadError(%v) permanent = true, want false", offErr)
		}
	})

	t.Run("later_permanent_error_beats_earlier_deadline_and_transient", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			firstErr error
		}{
			{
				name:     "earlier_deadline_later_permanent",
				firstErr: context.DeadlineExceeded,
			},
			{
				name:     "earlier_transient_later_permanent",
				firstErr: &GCSHTTPError{StatusCode: http.StatusServiceUnavailable, Operation: OpUpload},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				payloadA := strings.Repeat("a", 256)
				payloadB := strings.Repeat("b", 256)
				permErr := &GCSHTTPError{StatusCode: http.StatusForbidden, Operation: OpUpload}

				store := callbackBlobStore(func(_ context.Context, _, _ string, _ string, data []byte) (string, error) {
					if len(data) > 0 && data[0] == 'a' {
						return "", tc.firstErr
					}
					return "", permErr
				})
				off, err := New(store, Options{
					Bucket:         "deadline-bucket",
					MinBytes:       64,
					MaxObjectBytes: 4096,
					MaxConcurrency: 2,
				})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				span := ptrace.NewSpan()
				span.Attributes().PutStr("attr_a", payloadA)
				span.Attributes().PutStr("attr_b", payloadB)

				_, offErr := off.OffloadSpan(context.Background(), span, pcommon.NewResource(), pcommon.NewInstrumentationScope())
				if offErr == nil {
					t.Fatal("OffloadSpan() = nil, want error")
				}
				if !errors.Is(offErr, permErr) {
					t.Fatalf("OffloadSpan() err = %v, want errors.Is(err, permErr)", offErr)
				}
				if !IsPermanentOffloadError(offErr) {
					t.Fatalf("IsPermanentOffloadError(%v) = false, want true", offErr)
				}
				code, perm := ClassifyOffloadError(offErr)
				if !perm || code != "http_403" {
					t.Fatalf("ClassifyOffloadError(%v) = (%q, %v), want (http_403, true)", offErr, code, perm)
				}
			})
		}
	})
}

func TestPost412MetadataGet404RetryableAndRecovery(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	payload := []byte(strings.Repeat("payload-", 32))
	conditionNotMetBody := `{"error":{"code":412,"message":"Precondition Failed","errors":[{"domain":"global","reason":"conditionNotMet","message":"At least one of the pre-conditions you specified did not hold."}]}}`

	type recordedPost struct {
		body              []byte
		contentType       string
		ifGenerationMatch string
	}
	assertPostsMatch := func(t *testing.T, posts []recordedPost, wantCount int, wantContentType string, wantBody []byte) {
		t.Helper()
		if len(posts) != wantCount {
			t.Fatalf("recorded POSTs = %d, want %d", len(posts), wantCount)
		}
		for i, p := range posts {
			if !bytes.Equal(p.body, wantBody) {
				t.Fatalf("POST[%d] body len=%d (%q), want len=%d (%q)", i, len(p.body), string(p.body), len(wantBody), string(wantBody))
			}
			if p.contentType != wantContentType {
				t.Fatalf("POST[%d] Content-Type = %q, want %q", i, p.contentType, wantContentType)
			}
			if p.ifGenerationMatch != "0" {
				t.Fatalf("POST[%d] ifGenerationMatch = %q, want \"0\"", i, p.ifGenerationMatch)
			}
		}
	}

	t.Run("explicit_permanent_412_reasons_fail_immediately_without_get_or_retry", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			errBody string
		}{
			{
				name:    "cmek_required_by_org_policy_condition_not_met",
				errBody: `{"error":{"code":412,"message":"A customer-managed encryption key (CMEK) is required by an org policy in effect.","errors":[{"domain":"global","reason":"conditionNotMet","message":"A customer-managed encryption key (CMEK) is required by an org policy in effect."}]}}`,
			},
			{
				name:    "generic_org_policy_violates_constraint_condition_not_met",
				errBody: `{"error":{"code":412,"message":"Request violates constraint 'constraints/storage.uniformBucketLevelAccess'.","errors":[{"domain":"global","reason":"conditionNotMet","message":"Request violates constraint 'constraints/storage.uniformBucketLevelAccess'."}]}}`,
			},
			{
				name:    "bucket_encryption_enforcement_condition_not_met",
				errBody: `{"error":{"code":412,"message":"Object of encryption type \"GMEK\" is not compliant with bucket's encryption enforcement configuration.","errors":[{"domain":"global","reason":"conditionNotMet","message":"Object of encryption type \"GMEK\" is not compliant with bucket's encryption enforcement configuration."}]}}`,
			},
			{
				name:    "cloud_kms_rejection_condition_not_met",
				errBody: `{"error":{"code":412,"message":"Cloud KMS key is disabled.","errors":[{"domain":"global","reason":"conditionNotMet","message":"Cloud KMS key is disabled."}]}}`,
			},
			{
				name:    "explicit_non_condition_not_met_reason",
				errBody: `{"error":{"code":412,"message":"policy rejected","errors":[{"domain":"global","reason":"orgPolicyConstraintFailed","message":"policy rejected"}]}}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var postCalls, getCalls atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.Method {
					case http.MethodPost:
						postCalls.Add(1)
						_, _ = io.ReadAll(r.Body)
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusPreconditionFailed)
						_, _ = io.WriteString(w, tc.errBody)
					case http.MethodGet:
						getCalls.Add(1)
						w.WriteHeader(http.StatusNotFound)
						_, _ = io.WriteString(w, `{"error":{"code":404}}`)
					default:
						w.WriteHeader(http.StatusMethodNotAllowed)
					}
				}))
				defer srv.Close()

				store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
				if err != nil {
					t.Fatalf("NewGCSBlobStore: %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				_, err = store.WriteObjectWithMetadata(t.Context(), "test-bucket", "otel-offload/obj", "text/plain", payload)
				if err == nil {
					t.Fatal("WriteObjectWithMetadata() error = nil, want permanent OpUpload 412")
				}
				var httpErr *GCSHTTPError
				if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusPreconditionFailed || httpErr.Operation != OpUpload {
					t.Fatalf("WriteObjectWithMetadata() err = %v, want *GCSHTTPError{412, OpUpload}", err)
				}
				if code, perm, op := ClassifyOffloadFailure(err); code != "http_4xx" || !perm || op != OpUpload {
					t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), want (http_4xx, true, upload)", err, code, perm, op)
				}
				if !IsPermanentOffloadError(err) {
					t.Fatalf("IsPermanentOffloadError(%v) = false, want true", err)
				}
				if postCalls.Load() != 1 || getCalls.Load() != 0 {
					t.Fatalf("calls = (POST=%d, GET=%d), want (1, 0)", postCalls.Load(), getCalls.Load())
				}

				var errClasses []string
				var mu sync.Mutex
				off, err := New(store, Options{
					Bucket:         "test-bucket",
					MinBytes:       64,
					MaxObjectBytes: 4096,
					OnOffload: func(_ int, _ int64, errClass string) {
						mu.Lock()
						defer mu.Unlock()
						if errClass != "" {
							errClasses = append(errClasses, errClass)
						}
					},
				})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				sp := ptrace.NewSpan()
				sp.Attributes().PutStr("prompt", strings.Repeat("telemetry-", 20))
				_, err = off.OffloadSpanTracked(t.Context(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
				if err == nil || !IsPermanentOffloadError(err) {
					t.Fatalf("OffloadSpanTracked() err = %v, want permanent OpUpload 412", err)
				}
				if postCalls.Load() != 2 || getCalls.Load() != 0 {
					t.Fatalf("calls after OffloadSpanTracked = (POST=%d, GET=%d), want (2, 0)", postCalls.Load(), getCalls.Load())
				}
				mu.Lock()
				gotClasses := append([]string(nil), errClasses...)
				mu.Unlock()
				if len(gotClasses) != 1 || gotClasses[0] != "http_4xx" {
					t.Fatalf("OnOffload error classes = %v, want [http_4xx]", gotClasses)
				}
			})
		}
	})

	t.Run("mixed_case_condition_not_met_and_truncated_412_fall_through_to_retry", func(t *testing.T) {
		truncatedPolicyBody := `{"error":{"code":412,"message":"Request violates constraint 'constraints/storage.uniformBucketLevelAccess'.","errors":[{"domain":"global","reason":"conditionNotMet","message":"Request violates constraint."}]}}` +
			strings.Repeat(" ", maxGCSResponseBytes+1024)
		for _, tc := range []struct {
			name    string
			body412 string
		}{
			{
				name:    "mixed_case_ConditionNotMet",
				body412: `{"error":{"code":412,"message":"Precondition Failed","errors":[{"domain":"global","reason":"ConditionNotMet","message":"Precondition Failed"}]}}`,
			},
			{
				name:    "truncated_over_64kib_json",
				body412: truncatedPolicyBody,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var (
					mu       sync.Mutex
					posts    []recordedPost
					getCalls atomic.Int32
					newConns atomic.Int32
				)
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.Method {
					case http.MethodPost:
						body, _ := io.ReadAll(r.Body)
						mu.Lock()
						posts = append(posts, recordedPost{
							body:              body,
							contentType:       r.Header.Get("Content-Type"),
							ifGenerationMatch: r.URL.Query().Get("ifGenerationMatch"),
						})
						callNum := len(posts)
						mu.Unlock()
						if callNum == 1 {
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(http.StatusPreconditionFailed)
							_, _ = io.WriteString(w, tc.body412)
							return
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusOK)
						_, _ = io.WriteString(w, `{"generation":"42"}`)
					case http.MethodGet:
						getCalls.Add(1)
						w.WriteHeader(http.StatusNotFound)
						_, _ = io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
					default:
						w.WriteHeader(http.StatusMethodNotAllowed)
					}
				}))
				srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
					if state == http.StateNew {
						newConns.Add(1)
					}
				}
				srv.Start()
				defer srv.Close()

				store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
				if err != nil {
					t.Fatalf("NewGCSBlobStore: %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				meta, err := store.WriteObjectWithMetadata(t.Context(), "test-bucket", "otel-offload/obj", "text/plain", payload)
				if err != nil {
					t.Fatalf("WriteObjectWithMetadata() error = %v, want fallthrough + in-flight recovery", err)
				}
				if meta.Version != "42" {
					t.Fatalf("Version = %q, want %q", meta.Version, "42")
				}
				mu.Lock()
				gotPosts := append([]recordedPost(nil), posts...)
				mu.Unlock()
				assertPostsMatch(t, gotPosts, 2, "text/plain", payload)
				if got := getCalls.Load(); got != 1 {
					t.Fatalf("GET calls = %d, want 1", got)
				}
				if got := newConns.Load(); got != 1 {
					t.Fatalf("TCP connections = %d, want 1 (HTTP/1.1 keep-alive reuse)", got)
				}
			})
		}
	})

	t.Run("transient_412_condition_not_met_then_404_recovers_in_flight_on_retry_post", func(t *testing.T) {
		var (
			mu       sync.Mutex
			posts    []recordedPost
			getCalls atomic.Int32
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost:
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				posts = append(posts, recordedPost{
					body:              body,
					contentType:       r.Header.Get("Content-Type"),
					ifGenerationMatch: r.URL.Query().Get("ifGenerationMatch"),
				})
				callNum := len(posts)
				mu.Unlock()
				if callNum == 1 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusPreconditionFailed)
					_, _ = io.WriteString(w, conditionNotMetBody)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"generation":"42"}`)
			case http.MethodGet:
				getCalls.Add(1)
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("NewGCSBlobStore: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		meta, err := store.WriteObjectWithMetadata(t.Context(), "test-bucket", "otel-offload/obj", "text/plain", payload)
		if err != nil {
			t.Fatalf("WriteObjectWithMetadata() error = %v, want in-flight recovery", err)
		}
		if meta.Version != "42" {
			t.Fatalf("Version = %q, want %q", meta.Version, "42")
		}
		mu.Lock()
		gotPosts := append([]recordedPost(nil), posts...)
		mu.Unlock()
		assertPostsMatch(t, gotPosts, 2, "text/plain", payload)
		if got := getCalls.Load(); got != 1 {
			t.Fatalf("GET calls = %d, want 1", got)
		}
	})

	t.Run("concurrent_replica_recreation_412_404_412_200_succeeds_with_zero_error_callbacks", func(t *testing.T) {
		big := strings.Repeat("telemetry-", 20)
		wantPayload := []byte(big)
		sum := md5.Sum(wantPayload)
		wantMD5B64 := base64.StdEncoding.EncodeToString(sum[:])

		var (
			mu       sync.Mutex
			posts    []recordedPost
			getCalls atomic.Int32
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost:
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				posts = append(posts, recordedPost{
					body:              body,
					contentType:       r.Header.Get("Content-Type"),
					ifGenerationMatch: r.URL.Query().Get("ifGenerationMatch"),
				})
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = io.WriteString(w, conditionNotMetBody)
			case http.MethodGet:
				if getCalls.Add(1) == 1 {
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, `{"generation":"88","size":"%d","contentType":"text/plain; charset=utf-8","md5Hash":%q}`, len(wantPayload), wantMD5B64)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}))
		defer srv.Close()

		store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("NewGCSBlobStore: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		var (
			cbMu         sync.Mutex
			okCallbacks  int
			errCallbacks []string
		)
		off, err := New(store, Options{
			Bucket:         "test-bucket",
			MinBytes:       64,
			MaxObjectBytes: 4096,
			OnOffload: func(payloads int, _ int64, errClass string) {
				cbMu.Lock()
				defer cbMu.Unlock()
				if errClass != "" {
					errCallbacks = append(errCallbacks, errClass)
				} else {
					okCallbacks += payloads
				}
			},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", big)
		rep, err := off.OffloadSpanTracked(t.Context(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil {
			t.Fatalf("OffloadSpanTracked() error = %v, want recovery via second metadata GET", err)
		}
		if !rep.Mutated || len(rep.Refs) != 1 || rep.Refs[0].ObjectRef.Version != "88" {
			t.Fatalf("report = %+v, want Mutated=true with 1 ref Version=88", rep)
		}
		mu.Lock()
		gotPosts := append([]recordedPost(nil), posts...)
		mu.Unlock()
		assertPostsMatch(t, gotPosts, 2, "text/plain; charset=utf-8", wantPayload)
		if got := getCalls.Load(); got != 2 {
			t.Fatalf("GET calls = %d, want 2", got)
		}
		cbMu.Lock()
		gotErrs := append([]string(nil), errCallbacks...)
		gotOK := okCallbacks
		cbMu.Unlock()
		if len(gotErrs) != 0 || gotOK != 1 {
			t.Fatalf("OnOffload callbacks = (ok=%d, errs=%v), want (ok=1, errs=[])", gotOK, gotErrs)
		}
	})

	t.Run("repeated_412_then_404_returns_permanent_metadata_get_404", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			body412 string
		}{
			{name: "condition_not_met_json", body412: conditionNotMetBody},
			{name: "unparseable_non_json_body", body412: "plain-text precondition failed"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var (
					mu       sync.Mutex
					posts    []recordedPost
					getCalls atomic.Int32
				)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.Method {
					case http.MethodPost:
						body, _ := io.ReadAll(r.Body)
						mu.Lock()
						posts = append(posts, recordedPost{
							body:              body,
							contentType:       r.Header.Get("Content-Type"),
							ifGenerationMatch: r.URL.Query().Get("ifGenerationMatch"),
						})
						mu.Unlock()
						w.WriteHeader(http.StatusPreconditionFailed)
						_, _ = io.WriteString(w, tc.body412)
					case http.MethodGet:
						getCalls.Add(1)
						w.WriteHeader(http.StatusNotFound)
						_, _ = io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
					default:
						w.WriteHeader(http.StatusMethodNotAllowed)
					}
				}))
				defer srv.Close()

				store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
				if err != nil {
					t.Fatalf("NewGCSBlobStore: %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				_, err = store.WriteObjectWithMetadata(t.Context(), "test-bucket", "otel-offload/obj", "text/plain", payload)
				if err == nil {
					t.Fatal("WriteObjectWithMetadata() error = nil, want permanent OpMetadataGet 404 after bounded retry")
				}
				var httpErr *GCSHTTPError
				if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusNotFound || httpErr.Operation != OpMetadataGet {
					t.Fatalf("WriteObjectWithMetadata() err = %v, want *GCSHTTPError{404, OpMetadataGet}", err)
				}
				if code, perm, op := ClassifyOffloadFailure(err); code != "http_404" || !perm || op != OpMetadataGet {
					t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), want (http_404, true, metadata_get)", err, code, perm, op)
				}
				if code, perm := ClassifyOffloadError(err); code != "http_404" || !perm {
					t.Fatalf("ClassifyOffloadError(%v) = (%q, %v), want (http_404, true)", err, code, perm)
				}
				if !IsPermanentOffloadError(err) {
					t.Fatalf("IsPermanentOffloadError(%v) = false, want true", err)
				}
				mu.Lock()
				gotPosts := append([]recordedPost(nil), posts...)
				mu.Unlock()
				assertPostsMatch(t, gotPosts, 2, "text/plain", payload)
				if got := getCalls.Load(); got != 2 {
					t.Fatalf("GET calls after bounded retry = %d, want 2", got)
				}
			})
		}
	})

	t.Run("non_404_metadata_get_errors_do_not_retry_post", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			status   int
			wantCode string
			wantPerm bool
		}{
			{name: "get_403_forbidden", status: http.StatusForbidden, wantCode: "http_403", wantPerm: true},
			{name: "get_500_internal", status: http.StatusInternalServerError, wantCode: "http_5xx", wantPerm: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var postCalls, getCalls atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.Method {
					case http.MethodPost:
						postCalls.Add(1)
						_, _ = io.ReadAll(r.Body)
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusPreconditionFailed)
						_, _ = io.WriteString(w, conditionNotMetBody)
					case http.MethodGet:
						getCalls.Add(1)
						w.WriteHeader(tc.status)
						_, _ = fmt.Fprintf(w, `{"error":{"code":%d}}`, tc.status)
					default:
						w.WriteHeader(http.StatusMethodNotAllowed)
					}
				}))
				defer srv.Close()

				store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
				if err != nil {
					t.Fatalf("NewGCSBlobStore: %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				_, err = store.WriteObjectWithMetadata(t.Context(), "test-bucket", "otel-offload/obj", "text/plain", payload)
				if err == nil {
					t.Fatalf("WriteObjectWithMetadata() error = nil, want HTTP %d", tc.status)
				}
				if code, perm, op := ClassifyOffloadFailure(err); code != tc.wantCode || perm != tc.wantPerm || op != OpMetadataGet {
					t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), want (%q, %v, metadata_get)",
						err, code, perm, op, tc.wantCode, tc.wantPerm)
				}
				if postCalls.Load() != 1 || getCalls.Load() != 1 {
					t.Fatalf("calls = (POST=%d, GET=%d), want (1, 1)", postCalls.Load(), getCalls.Load())
				}
			})
		}
	})

	t.Run("missing_bucket_post_404_direct_and_on_retry_stays_permanent", func(t *testing.T) {
		t.Run("direct_post_404", func(t *testing.T) {
			var postCalls, getCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					postCalls.Add(1)
					_, _ = io.ReadAll(r.Body)
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"error":{"code":404,"message":"bucket not found"}}`)
					return
				}
				getCalls.Add(1)
				w.WriteHeader(http.StatusMethodNotAllowed)
			}))
			defer srv.Close()

			store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
			if err != nil {
				t.Fatalf("NewGCSBlobStore: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })

			_, err = store.WriteObjectWithMetadata(t.Context(), "missing-bucket", "otel-offload/obj", "text/plain", payload)
			if err == nil {
				t.Fatal("WriteObjectWithMetadata() error = nil, want permanent OpUpload 404")
			}
			if code, perm, op := ClassifyOffloadFailure(err); code != "http_404" || !perm || op != OpUpload {
				t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), want (http_404, true, upload)", err, code, perm, op)
			}
			if postCalls.Load() != 1 || getCalls.Load() != 0 {
				t.Fatalf("calls = (POST=%d, GET=%d), want (1, 0)", postCalls.Load(), getCalls.Load())
			}
		})

		t.Run("bucket_deleted_on_retry_post_404", func(t *testing.T) {
			var (
				mu       sync.Mutex
				posts    []recordedPost
				getCalls atomic.Int32
			)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPost:
					body, _ := io.ReadAll(r.Body)
					mu.Lock()
					posts = append(posts, recordedPost{
						body:              body,
						contentType:       r.Header.Get("Content-Type"),
						ifGenerationMatch: r.URL.Query().Get("ifGenerationMatch"),
					})
					callNum := len(posts)
					mu.Unlock()
					if callNum == 1 {
						w.WriteHeader(http.StatusPreconditionFailed)
						_, _ = io.WriteString(w, conditionNotMetBody)
						return
					}
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"error":{"code":404,"message":"bucket not found"}}`)
				case http.MethodGet:
					getCalls.Add(1)
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"error":{"code":404}}`)
				default:
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer srv.Close()

			store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
			if err != nil {
				t.Fatalf("NewGCSBlobStore: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })

			_, err = store.WriteObjectWithMetadata(t.Context(), "missing-bucket", "otel-offload/obj", "text/plain", payload)
			if err == nil {
				t.Fatal("WriteObjectWithMetadata() error = nil, want permanent OpUpload 404")
			}
			if code, perm, op := ClassifyOffloadFailure(err); code != "http_404" || !perm || op != OpUpload {
				t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), want (http_404, true, upload)", err, code, perm, op)
			}
			if !IsPermanentOffloadError(err) {
				t.Fatalf("IsPermanentOffloadError(%v) = false, want true", err)
			}
			mu.Lock()
			gotPosts := append([]recordedPost(nil), posts...)
			mu.Unlock()
			assertPostsMatch(t, gotPosts, 2, "text/plain", payload)
			if getCalls.Load() != 1 {
				t.Fatalf("GET calls = %d, want 1", getCalls.Load())
			}
		})
	})

	t.Run("canceled_context_after_412_metadata_404_skips_retry_post", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var postCalls, getCalls atomic.Int32
		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodPost {
					postCalls.Add(1)
					return &http.Response{
						StatusCode: http.StatusPreconditionFailed,
						Status:     "412 Precondition Failed",
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(conditionNotMetBody)),
					}, nil
				}
				getCalls.Add(1)
				cancel()
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Status:     "404 Not Found",
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"error":{"code":404}}`)),
				}, nil
			}),
		}

		store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint("https://storage.googleapis.com"), option.WithHTTPClient(client))
		if err != nil {
			t.Fatalf("NewGCSBlobStore: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		_, err = store.WriteObjectWithMetadata(ctx, "test-bucket", "otel-offload/obj", "text/plain", payload)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("WriteObjectWithMetadata() err = %v, want context.Canceled", err)
		}
		if postCalls.Load() != 1 || getCalls.Load() != 1 {
			t.Fatalf("calls = (POST=%d, GET=%d), want (1, 1)", postCalls.Load(), getCalls.Load())
		}
	})

	t.Run("offload_span_and_log_tracked_in_flight_recovery_and_repeated_404_permanence", func(t *testing.T) {
		for _, mode := range []struct {
			name          string
			failPostCount int32
			wantFirstErr  bool
		}{
			{
				name:          "single_race_recovers_in_flight_with_zero_error_callbacks",
				failPostCount: 1,
				wantFirstErr:  false,
			},
			{
				name:          "repeated_race_returns_permanent_metadata_get_404",
				failPostCount: 2,
				wantFirstErr:  true,
			},
		} {
			t.Run(mode.name, func(t *testing.T) {
				runSignal := func(t *testing.T, isLog bool) {
					t.Helper()
					big := strings.Repeat("telemetry-", 20)
					wantPayload := []byte(big)
					var (
						mu    sync.Mutex
						posts []recordedPost
					)
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						switch r.Method {
						case http.MethodPost:
							body, _ := io.ReadAll(r.Body)
							mu.Lock()
							posts = append(posts, recordedPost{
								body:              body,
								contentType:       r.Header.Get("Content-Type"),
								ifGenerationMatch: r.URL.Query().Get("ifGenerationMatch"),
							})
							callNum := int32(len(posts))
							mu.Unlock()
							if callNum <= mode.failPostCount {
								w.Header().Set("Content-Type", "application/json")
								w.WriteHeader(http.StatusPreconditionFailed)
								_, _ = io.WriteString(w, conditionNotMetBody)
								return
							}
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(http.StatusOK)
							_, _ = io.WriteString(w, `{"generation":"77"}`)
						case http.MethodGet:
							w.WriteHeader(http.StatusNotFound)
							_, _ = io.WriteString(w, `{"error":{"code":404}}`)
						default:
							w.WriteHeader(http.StatusMethodNotAllowed)
						}
					}))
					defer srv.Close()

					store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
					if err != nil {
						t.Fatalf("NewGCSBlobStore: %v", err)
					}
					t.Cleanup(func() { _ = store.Close() })

					var (
						cbMu         sync.Mutex
						okCallbacks  int
						errCallbacks []string
					)
					off, err := New(store, Options{
						Bucket:         "test-bucket",
						MinBytes:       64,
						MaxObjectBytes: 4096,
						OnOffload: func(payloads int, _ int64, errClass string) {
							cbMu.Lock()
							defer cbMu.Unlock()
							if errClass != "" {
								errCallbacks = append(errCallbacks, errClass)
							} else {
								okCallbacks += payloads
							}
						},
					})
					if err != nil {
						t.Fatalf("New: %v", err)
					}

					callOnce := func() (transform.OffloadReport, error) {
						if isLog {
							lr := plog.NewLogRecord()
							lr.Body().SetStr(big)
							return off.OffloadLogTracked(t.Context(), lr, pcommon.NewResource(), pcommon.NewInstrumentationScope())
						}
						sp := ptrace.NewSpan()
						sp.Attributes().PutStr("prompt", big)
						return off.OffloadSpanTracked(t.Context(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					}

					rep, err := callOnce()
					mu.Lock()
					gotPosts := append([]recordedPost(nil), posts...)
					mu.Unlock()
					assertPostsMatch(t, gotPosts, 2, "text/plain; charset=utf-8", wantPayload)

					cbMu.Lock()
					gotErrs := append([]string(nil), errCallbacks...)
					gotOK := okCallbacks
					cbMu.Unlock()

					if mode.wantFirstErr {
						if err == nil {
							t.Fatal("first offload error = nil, want permanent OpMetadataGet 404")
						}
						if !IsPermanentOffloadError(err) {
							t.Fatalf("IsPermanentOffloadError(%v) = false, want true", err)
						}
						if code, perm, op := ClassifyOffloadFailure(err); code != "http_404" || !perm || op != OpMetadataGet {
							t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), want (http_404, true, metadata_get)", err, code, perm, op)
						}
						if len(gotErrs) != 1 || gotErrs[0] != "http_404" || gotOK != 0 {
							t.Fatalf("OnOffload callbacks = (ok=%d, errs=%v), want (ok=0, errs=[http_404])", gotOK, gotErrs)
						}
						return
					}
					if err != nil {
						t.Fatalf("first offload error = %v, want in-flight recovery", err)
					}
					if len(gotErrs) != 0 || gotOK != 1 {
						t.Fatalf("OnOffload callbacks = (ok=%d, errs=%v), want (ok=1, errs=[])", gotOK, gotErrs)
					}
					if !rep.Mutated || len(rep.Refs) != 1 || rep.Refs[0].ObjectRef.Version != "77" {
						t.Fatalf("report = %+v, want Mutated=true with 1 ref Version=77", rep)
					}
				}

				t.Run("span", func(t *testing.T) { runSignal(t, false) })
				t.Run("log", func(t *testing.T) { runSignal(t, true) })
			})
		}
	})
}
