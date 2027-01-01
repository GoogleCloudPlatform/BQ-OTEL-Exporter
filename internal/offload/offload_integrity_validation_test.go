// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package offload

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func TestGCSUploadResponseIntegrityValidation(t *testing.T) {
	const bucket = "integrity-upload-bucket"
	payload := strings.Repeat("A", 64)
	sum := md5.Sum([]byte(payload))
	wantMD5Hex := hex.EncodeToString(sum[:])
	wantMD5B64 := base64.StdEncoding.EncodeToString(sum[:])
	shortMD5B64 := base64.StdEncoding.EncodeToString(sum[:15])
	longMD5B64 := base64.StdEncoding.EncodeToString(append(append([]byte(nil), sum[:]...), 0x42))

	t.Run("2xx_malformed_md5_rejected_and_not_cached", func(t *testing.T) {
		cases := []struct {
			name    string
			md5Hash string
		}{
			{name: "invalid_base64", md5Hash: "not-valid-base64!!!"},
			{name: "whitespace_only", md5Hash: "   "},
			{name: "embedded_newline", md5Hash: wantMD5B64[:12] + "\n" + wantMD5B64[12:]},
			{name: "truncated_15_bytes", md5Hash: shortMD5B64},
			{name: "oversized_17_bytes", md5Hash: longMD5B64},
			{name: "unpadded_base64", md5Hash: strings.TrimRight(wantMD5B64, "=")},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var uploadCalls atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o" {
						uploadCalls.Add(1)
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]string{
							"generation":  "1001",
							"size":        fmt.Sprintf("%d", len(payload)),
							"contentType": "text/plain; charset=utf-8",
							"md5Hash":     tc.md5Hash,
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

				for attempt := 1; attempt <= 2; attempt++ {
					sp := ptrace.NewSpan()
					sp.Attributes().PutStr("prompt", payload)
					refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
					if err == nil || len(refs) != 0 {
						t.Fatalf("attempt %d: OffloadSpan() = (%+v, %v), want permanent md5 error", attempt, refs, err)
					}
					var md5Err *ObjectMD5MismatchError
					if !errors.As(err, &md5Err) {
						t.Fatalf("attempt %d: error = %T (%v), want *ObjectMD5MismatchError", attempt, err, err)
					}
					if md5Err.Operation != OpUpload || md5Err.LocalMD5 != wantMD5Hex || md5Err.StoreMD5 != "" {
						t.Errorf("attempt %d: ObjectMD5MismatchError = %+v, want Operation=%q LocalMD5=%q StoreMD5=\"\"",
							attempt, md5Err, OpUpload, wantMD5Hex)
					}
					if code, perm, op := ClassifyOffloadFailure(err); code != "md5_mismatch" || !perm || op != OpUpload {
						t.Errorf("attempt %d: ClassifyOffloadFailure() = (%q, %v, %q), want (md5_mismatch, true, %q)",
							attempt, code, perm, op, OpUpload)
					}
					if strings.Contains(err.Error(), tc.md5Hash) {
						t.Errorf("attempt %d: error string %q leaked raw md5Hash %q", attempt, err.Error(), tc.md5Hash)
					}
					if got, _ := sp.Attributes().Get("prompt"); got.Str() != payload {
						t.Errorf("attempt %d: span attribute mutated to %q on failed upload", attempt, got.Str())
					}
				}
				if got := uploadCalls.Load(); got != 2 {
					t.Errorf("uploadCalls = %d, want 2 (failed malformed md5 must not populate LRU cache)", got)
				}
			})
		}
	})

	t.Run("412_malformed_md5_rejected_as_metadata_get_permanent_error", func(t *testing.T) {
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
					"generation":  "1002",
					"size":        fmt.Sprintf("%d", len(payload)),
					"contentType": "text/plain; charset=utf-8",
					"md5Hash":     shortMD5B64,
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
		sp.Attributes().PutStr("prompt", payload)
		refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err == nil || len(refs) != 0 {
			t.Fatalf("OffloadSpan() = (%+v, %v), want permanent md5 error on 412 metadata GET", refs, err)
		}
		var md5Err *ObjectMD5MismatchError
		if !errors.As(err, &md5Err) {
			t.Fatalf("error = %T (%v), want *ObjectMD5MismatchError", err, err)
		}
		if md5Err.Object == "" || !strings.HasPrefix(md5Err.Object, "otel-offload/spans/2026-10-11/") {
			t.Errorf("md5Err.Object = %q, want prefix otel-offload/spans/2026-10-11/", md5Err.Object)
		}
		if md5Err.StoreMD5 != "" || md5Err.LocalMD5 != wantMD5Hex || md5Err.Operation != OpMetadataGet {
			t.Errorf("ObjectMD5MismatchError = %+v, want StoreMD5=%q LocalMD5=%q Operation=%q",
				md5Err, "", wantMD5Hex, OpMetadataGet)
		}
		if code, perm, op := ClassifyOffloadFailure(err); code != "md5_mismatch" || !perm || op != OpMetadataGet {
			t.Errorf("ClassifyOffloadFailure() = (%q, %v, %q), want (md5_mismatch, true, %q)", code, perm, op, OpMetadataGet)
		}
		if uploadCalls.Load() != 1 || metaCalls.Load() != 1 {
			t.Errorf("calls = (upload=%d, meta=%d), want (1, 1)", uploadCalls.Load(), metaCalls.Load())
		}
	})

	t.Run("2xx_size_mismatch_rejected_even_when_md5_omitted", func(t *testing.T) {
		var uploadCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o" {
				uploadCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation":  "2001",
					"size":        fmt.Sprintf("%d", len(payload)-10),
					"contentType": "text/plain; charset=utf-8",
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

		for attempt := 1; attempt <= 2; attempt++ {
			sp := ptrace.NewSpan()
			sp.Attributes().PutStr("prompt", payload)
			refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
			if err == nil || len(refs) != 0 {
				t.Fatalf("attempt %d: OffloadSpan() = (%+v, %v), want *ObjectSizeMismatchError", attempt, refs, err)
			}
			var sizeErr *ObjectSizeMismatchError
			if !errors.As(err, &sizeErr) {
				t.Fatalf("attempt %d: error = %T (%v), want *ObjectSizeMismatchError", attempt, err, err)
			}
			if sizeErr.StoreSize != int64(len(payload)-10) || sizeErr.LocalSize != int64(len(payload)) {
				t.Errorf("attempt %d: ObjectSizeMismatchError = %+v", attempt, sizeErr)
			}
			if code, perm, op := ClassifyOffloadFailure(err); code != "size_mismatch" || !perm || op != OpUpload {
				t.Errorf("attempt %d: ClassifyOffloadFailure() = (%q, %v, %q), want (size_mismatch, true, %q)",
					attempt, code, perm, op, OpUpload)
			}
		}
		if got := uploadCalls.Load(); got != 2 {
			t.Errorf("uploadCalls = %d, want 2 (failed size check must not populate cache)", got)
		}
	})

	t.Run("2xx_non_integer_and_overflow_size_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			size string
		}{
			{name: "non_integer", size: "not-a-number"},
			{name: "int64_overflow", size: "99999999999999999999999999"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var uploadCalls atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o" {
						uploadCalls.Add(1)
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]string{
							"generation":  "2002",
							"size":        tc.size,
							"contentType": "text/plain; charset=utf-8",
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

				_, err = store.WriteObjectWithMetadata(context.Background(), bucket, "obj/key", "text/plain; charset=utf-8", []byte(payload))
				if err == nil {
					t.Fatalf("WriteObjectWithMetadata(size=%q) succeeded, want error", tc.size)
				}
				if got := uploadCalls.Load(); got != 1 {
					t.Errorf("uploadCalls = %d, want 1", got)
				}
				if !strings.Contains(err.Error(), "parsing GCS upload response size: invalid integer") {
					t.Errorf("error = %q, want substring %q", err.Error(), "parsing GCS upload response size: invalid integer")
				}
				var sizeErr *ObjectSizeMismatchError
				if errors.As(err, &sizeErr) {
					t.Errorf("error = %T (%v), must not unwrap as *ObjectSizeMismatchError", err, err)
				}
				if code, perm, op := ClassifyOffloadFailure(err); code != "unknown" || perm || op != OpUnknown {
					t.Errorf("ClassifyOffloadFailure() = (%q, %v, %q), want (unknown, false, %q)", code, perm, op, OpUnknown)
				}
			})
		}
	})

	t.Run("2xx_content_type_mismatch_rejected_without_txt_retry", func(t *testing.T) {
		var uploadCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o" {
				uploadCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation":  "3001",
					"size":        fmt.Sprintf("%d", len(payload)),
					"contentType": "application/octet-stream",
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

		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", payload)
		refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err == nil || len(refs) != 0 {
			t.Fatalf("OffloadSpan() = (%+v, %v), want content type mismatch error", refs, err)
		}
		if !errors.Is(err, errObjectContentTypeMismatch) {
			t.Errorf("errors.Is(err, errObjectContentTypeMismatch) = false, want true (%v)", err)
		}
		if code, perm, op := ClassifyOffloadFailure(err); code != "content_type_mismatch" || !perm || op != OpUpload {
			t.Errorf("ClassifyOffloadFailure() = (%q, %v, %q), want (content_type_mismatch, true, %q)", code, perm, op, OpUpload)
		}
		if got := uploadCalls.Load(); got != 1 {
			t.Errorf("uploadCalls = %d, want 1 (2xx content type mismatch must not retry with .txt)", got)
		}
		if len(errorClasses) != 1 || errorClasses[0] != "content_type_mismatch" {
			t.Errorf("errorClasses = %v, want [content_type_mismatch]", errorClasses)
		}
	})

	t.Run("2xx_direct_write_object_catches_valid_but_mismatched_md5", func(t *testing.T) {
		wrongSum := md5.Sum([]byte(strings.Repeat("B", 64)))
		wrongMD5B64 := base64.StdEncoding.EncodeToString(wrongSum[:])
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation":  "3002",
					"size":        fmt.Sprintf("%d", len(payload)),
					"contentType": "text/plain; charset=utf-8",
					"md5Hash":     wrongMD5B64,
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

		if _, err := store.WriteObject(context.Background(), bucket, "direct/key", "text/plain; charset=utf-8", []byte(payload)); err == nil {
			t.Fatal("WriteObject() succeeded on mismatched 2xx md5Hash, want *ObjectMD5MismatchError")
		} else if code, perm, op := ClassifyOffloadFailure(err); code != "md5_mismatch" || !perm || op != OpUpload {
			t.Errorf("ClassifyOffloadFailure() = (%q, %v, %q), want (md5_mismatch, true, %q)", code, perm, op, OpUpload)
		}
	})
	t.Run("2xx_matching_size_content_type_and_md5_or_omitted_md5_succeeds", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			md5Hash string
		}{
			{name: "with_valid_md5", md5Hash: wantMD5B64},
			{name: "with_omitted_md5", md5Hash: ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o" {
						w.Header().Set("Content-Type", "application/json")
						resp := map[string]string{
							"generation":  "4001",
							"size":        fmt.Sprintf("%d", len(payload)),
							"contentType": "text/plain",
						}
						if tc.md5Hash != "" {
							resp["md5Hash"] = tc.md5Hash
						}
						_ = json.NewEncoder(w).Encode(resp)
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

				meta, err := store.WriteObjectWithMetadata(context.Background(), bucket, "ok/key", "text/plain; charset=utf-8", []byte(payload))
				if err != nil {
					t.Fatalf("WriteObjectWithMetadata() error = %v", err)
				}
				if meta.Version != "4001" {
					t.Errorf("Version = %q, want 4001", meta.Version)
				}
				if tc.md5Hash != "" && meta.MD5Hex != wantMD5Hex {
					t.Errorf("MD5Hex = %q, want %q", meta.MD5Hex, wantMD5Hex)
				}
			})
		}
	})

	t.Run("412_content_type_mismatch_still_falls_back_to_txt", func(t *testing.T) {
		var uploadPaths []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o":
				name := r.URL.Query().Get("name")
				uploadPaths = append(uploadPaths, name)
				if !strings.HasSuffix(name, ".txt") {
					w.WriteHeader(http.StatusPreconditionFailed)
					_, _ = w.Write([]byte(`{"error":{"code":412,"message":"Precondition Failed"}}`))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation":  "4002",
					"size":        fmt.Sprintf("%d", len(payload)),
					"contentType": "text/plain; charset=utf-8",
					"md5Hash":     wantMD5B64,
				})
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/"+bucket+"/o/"):
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"generation":  "4001",
					"size":        fmt.Sprintf("%d", len(payload)),
					"contentType": "application/octet-stream",
					"md5Hash":     wantMD5B64,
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
		sp.Attributes().PutStr("prompt", payload)
		refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil || len(refs) != 1 {
			t.Fatalf("OffloadSpan() = (%+v, %v), want 1 ref via .txt fallback", refs, err)
		}
		if len(uploadPaths) != 2 || !strings.HasSuffix(uploadPaths[1], ".txt") {
			t.Errorf("uploadPaths = %v, want 2 uploads ending in .txt", uploadPaths)
		}
	})
}

func TestParseGCSObjectMetadataStrictMD5(t *testing.T) {
	sum := md5.Sum([]byte("strict-md5-payload"))
	validB64 := base64.StdEncoding.EncodeToString(sum[:])
	wantHex := hex.EncodeToString(sum[:])

	got, err := parseGCSObjectMetadata(" 42 ", "2026-10-11T12:00:00Z", validB64)
	if err != nil {
		t.Fatalf("parseGCSObjectMetadata(valid) error = %v", err)
	}
	if got.Version != "42" || got.MD5Hex != wantHex || got.UpdatedMicros <= 0 {
		t.Errorf("parseGCSObjectMetadata(valid) = %+v", got)
	}

	gotEmpty, err := parseGCSObjectMetadata("42", "", "")
	if err != nil || gotEmpty.MD5Hex != "" {
		t.Fatalf("parseGCSObjectMetadata(empty md5) = (%+v, %v), want empty MD5Hex, nil", gotEmpty, err)
	}

	// Non-zero unused trailing padding bits (strict base64 rejects this).
	nonZeroPad := validB64[:21] + "B=="
	if nonZeroPad == validB64 {
		nonZeroPad = validB64[:21] + "C=="
	}

	for _, bad := range []string{
		"not-base64!!!",
		"   ",
		validB64 + "\n",
		validB64 + "\r",
		strings.TrimRight(validB64, "="),
		base64.StdEncoding.EncodeToString(sum[:15]),
		base64.StdEncoding.EncodeToString(append(append([]byte(nil), sum[:]...), 1)),
		nonZeroPad,
	} {
		if _, err := parseGCSObjectMetadata("42", "", bad); !errors.Is(err, errInvalidObjectMD5) {
			t.Errorf("parseGCSObjectMetadata(md5=%q) err = %v, want errInvalidObjectMD5", bad, err)
		}
	}
}

func TestClassifyOffloadFailureTypedOperations(t *testing.T) {
	cases := []struct {
		err      error
		wantCode string
		wantPerm bool
		wantOp   ErrorOperation
	}{
		{&ObjectSizeMismatchError{Object: "k", StoreSize: 1, LocalSize: 2, Operation: OpUpload}, "size_mismatch", true, OpUpload},
		{&ObjectSizeMismatchError{Object: "k", StoreSize: 1, LocalSize: 2, Operation: OpMetadataGet}, "size_mismatch", true, OpMetadataGet},
		{&ObjectContentTypeMismatchError{Object: "k", Operation: OpUpload}, "content_type_mismatch", true, OpUpload},
		{&ObjectContentTypeMismatchError{Object: "k", Operation: OpMetadataGet}, "content_type_mismatch", true, OpMetadataGet},
		{&ObjectContentTypeMismatchError{Object: "k"}, "content_type_mismatch", true, OpMetadataGet},
		{(*ObjectContentTypeMismatchError)(nil), "unknown", false, OpUnknown},
		{ValidateBucket("bad/bucket"), "invalid_argument", true, OpUpload},
		{(*invalidArgumentError)(nil), "unknown", false, OpUnknown},
	}
	for _, tc := range cases {
		code, perm, op := ClassifyOffloadFailure(tc.err)
		if code != tc.wantCode || perm != tc.wantPerm || op != tc.wantOp {
			t.Errorf("ClassifyOffloadFailure(%T %v) = (%q, %v, %q), want (%q, %v, %q)",
				tc.err, tc.err, code, perm, op, tc.wantCode, tc.wantPerm, tc.wantOp)
		}
	}
	_, metaErr := buildGCSMetadataURL(defaultGCSEndpoint, "bad/bucket", "obj")
	if code, perm, op := ClassifyOffloadFailure(metaErr); code != "invalid_argument" || !perm || op != OpMetadataGet {
		t.Errorf("ClassifyOffloadFailure(buildGCSMetadataURL bad bucket) = (%q, %v, %q), want (invalid_argument, true, %q)",
			code, perm, op, OpMetadataGet)
	}
}

func TestValidateBucketAndPrefixAndAuthorizer(t *testing.T) {
	validBuckets := []string{
		"abc",
		"test-bucket",
		"my_bucket-123",
		"my.domain.bucket",
		"1.2.3.4.example.com",
		strings.Repeat("a", 63),
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 30),
	}
	for _, b := range validBuckets {
		if err := ValidateBucket(b); err != nil {
			t.Errorf("ValidateBucket(%q) = %v, want nil", b, err)
		}
	}

	// Ensure ValidateBucket error text stays static and never echoes untrusted input.
	secretBad := "bad/bucket?token=SECRET_VALUE#frag\r\nX-Injected: 1"
	if err := ValidateBucket(secretBad); err == nil {
		t.Fatal("ValidateBucket(secretBad) = nil, want error")
	} else if strings.Contains(err.Error(), "SECRET_VALUE") || strings.Contains(err.Error(), "\n") {
		t.Errorf("ValidateBucket error leaked raw input: %q", err.Error())
	}

	validPrefixes := []string{
		"",
		"/",
		"otel-offload",
		"custom-prefix",
		"a/b/c",
		"/trimmed/prefix/",
		"a//",
		"//a/b",
		"a/b//",
		"Team A/logs",
		"/Team A/logs/",
		"prefix space",
	}
	memStore := NewMemoryBlobStore()
	for _, p := range validPrefixes {
		if err := ValidatePrefix(p); err != nil {
			t.Errorf("ValidatePrefix(%q) = %v, want nil", p, err)
		}
		if _, err := New(memStore, Options{
			Bucket:         "valid-bucket",
			Prefix:         p,
			MinBytes:       16,
			MaxObjectBytes: 64,
		}); err != nil {
			t.Errorf("New(Prefix=%q) = %v, want nil", p, err)
		}
	}

	invalidPrefixes := []string{
		".",
		"..",
		"a/../b",
		"a/./b",
		"a//b",
		"//",
		"///",
		"   ",
		" / ",
		"a/   /b",
		"gs://bucket/prefix",
		"prefix?x=1",
		"prefix#frag",
		"prefix%2fsub",
		"prefix\\sub",
		"prefix\ttab",
		"prefix\rline",
		"prefix\nline",
		"prefix\x00null",
		"prefix\x7fdel",
		"prefix\u0080ctrl",
		"prefix\u0085nel",
		"prefix\u00a0nbsp",
	}
	for _, p := range invalidPrefixes {
		if err := ValidatePrefix(p); err == nil {
			t.Errorf("ValidatePrefix(%q) = nil, want error", p)
		}
		if _, err := New(memStore, Options{
			Bucket:         "valid-bucket",
			Prefix:         p,
			MinBytes:       16,
			MaxObjectBytes: 64,
		}); err == nil {
			t.Errorf("New(Prefix=%q) succeeded, want error", p)
		}
	}

	for _, badAuth := range []string{
		"projects/p/locations/us/connections/c\ninjected",
		"projects/p/locations/us/connections/c\x00injected",
		"projects/p/locations/us/connections/c\tinjected",
		"projects/p/locations/us/connections/c\x7finjected",
	} {
		if err := ValidateAuthorizer(badAuth); err == nil {
			t.Errorf("ValidateAuthorizer(%q) = nil, want error", badAuth)
		}
		if _, err := New(memStore, Options{
			Bucket:         "valid-bucket",
			Authorizer:     badAuth,
			MinBytes:       16,
			MaxObjectBytes: 64,
		}); err == nil {
			t.Errorf("New(Authorizer=%q) succeeded, want error", badAuth)
		}
	}
	if err := ValidateAuthorizer(""); err != nil {
		t.Errorf("ValidateAuthorizer(%q) = %v, want nil", "", err)
	}
	if err := ValidateAuthorizer("projects/p/locations/us/connections/c"); err != nil {
		t.Errorf("ValidateAuthorizer(valid) = %v, want nil", err)
	}

	var nilOff *Offloader
	nilOff.SetStore(memStore)
	if nilOff.Store() != nil {
		t.Error("(*Offloader)(nil).Store() != nil")
	}
	if err := nilOff.Close(); err != nil {
		t.Errorf("(*Offloader)(nil).Close() = %v, want nil", err)
	}
}

func TestOffloadBucketAndURLValidation(t *testing.T) {
	invalidBuckets := []string{
		"",
		"   ",
		"a",
		"ab",
		".",
		"..",
		"my..bucket",
		"gs://my-bucket",
		"my-bucket/prefix",
		"my-bucket\\prefix",
		"my-bucket?kmsKeyName=evil#frag",
		"my-bucket#frag",
		"my bucket",
		"my-bucket\nctrl",
		"my-bucket\x00",
		"My-Bucket",
		"-bad-bucket",
		"bad-bucket-",
		".bad-bucket",
		"bad-bucket.",
		"_bad-bucket",
		"bad-bucket_",
		"192.168.5.4",
		"192.168.005.004",
		strings.Repeat("a", 64),
		strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a.", 111) + "a",
	}

	memStore := NewMemoryBlobStore()
	for _, bucket := range invalidBuckets {
		if err := ValidateBucket(bucket); !errors.Is(err, errInvalidOffloadBucket) {
			t.Errorf("ValidateBucket(%q) = %v, want errInvalidOffloadBucket", bucket, err)
		}
		if _, err := New(memStore, Options{
			Bucket:         bucket,
			MinBytes:       16,
			MaxObjectBytes: 64,
		}); !errors.Is(err, errInvalidOffloadBucket) {
			t.Errorf("New(Bucket=%q) error = %v, want errInvalidOffloadBucket", bucket, err)
		}
		if _, err := buildGCSUploadURL(defaultGCSEndpoint, bucket, "otel-offload/spans/2026-10-11/abc", ""); !errors.Is(err, errInvalidOffloadBucket) {
			t.Errorf("buildGCSUploadURL(bucket=%q) error = %v, want errInvalidOffloadBucket", bucket, err)
		}
		if _, err := buildGCSMetadataURL(defaultGCSEndpoint, bucket, "otel-offload/spans/2026-10-11/abc"); !errors.Is(err, errInvalidOffloadBucket) {
			t.Errorf("buildGCSMetadataURL(bucket=%q) error = %v, want errInvalidOffloadBucket", bucket, err)
		}
	}

	// ValidateBucket and raw GCS URL builders stay strict on untrimmed whitespace,
	// whereas New trims surrounding whitespace before validation.
	for _, rawBucket := range []string{" my-bucket ", "my-bucket\n", "\tmy-bucket\r\n"} {
		if err := ValidateBucket(rawBucket); !errors.Is(err, errInvalidOffloadBucket) {
			t.Errorf("ValidateBucket(%q) = %v, want errInvalidOffloadBucket", rawBucket, err)
		}
		if _, err := buildGCSUploadURL(defaultGCSEndpoint, rawBucket, "otel-offload/spans/2026-10-11/abc", ""); !errors.Is(err, errInvalidOffloadBucket) {
			t.Errorf("buildGCSUploadURL(bucket=%q) error = %v, want errInvalidOffloadBucket", rawBucket, err)
		}
		if _, err := buildGCSMetadataURL(defaultGCSEndpoint, rawBucket, "otel-offload/spans/2026-10-11/abc"); !errors.Is(err, errInvalidOffloadBucket) {
			t.Errorf("buildGCSMetadataURL(bucket=%q) error = %v, want errInvalidOffloadBucket", rawBucket, err)
		}
		off, err := New(memStore, Options{
			Bucket:         rawBucket,
			MinBytes:       16,
			MaxObjectBytes: 64,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Errorf("New(Bucket=%q) = %v, want trimmed bucket to succeed", rawBucket, err)
			continue
		}
		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", strings.Repeat("Z", 32))
		refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil || len(refs) != 1 {
			t.Fatalf("OffloadSpan(Bucket=%q) = (%+v, %v), want 1 ref", rawBucket, refs, err)
		}
		if !strings.HasPrefix(refs[0].ObjectRef.URI, "gs://my-bucket/otel-offload/spans/") {
			t.Errorf("OffloadSpan(Bucket=%q) URI = %q, want prefix gs://my-bucket/otel-offload/spans/", rawBucket, refs[0].ObjectRef.URI)
		}
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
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

	_, err = store.WriteObjectWithMetadata(context.Background(), "my-bucket?kmsKeyName=evil#frag", "obj", "text/plain", []byte("hello"))
	if !errors.Is(err, errInvalidOffloadBucket) {
		t.Fatalf("WriteObjectWithMetadata() error = %v, want errInvalidOffloadBucket", err)
	}
	if hits.Load() != 0 {
		t.Errorf("HTTP server received %d requests for invalid bucket, want 0", hits.Load())
	}
	if code, perm, op := ClassifyOffloadFailure(err); code != "invalid_argument" || !perm || op != OpUpload {
		t.Errorf("ClassifyOffloadFailure(invalid bucket) = (%q, %v, %q), want (invalid_argument, true, %q)", code, perm, op, OpUpload)
	}
}

type trackingCloserBlobStore struct {
	writeCalls atomic.Int32
	closeCalls atomic.Int32
	closeErr   error
}

func (s *trackingCloserBlobStore) WriteObject(_ context.Context, _, _, _ string, _ []byte) (string, error) {
	if s.closeCalls.Load() > 0 {
		return "", errors.New("write on closed store")
	}
	n := s.writeCalls.Add(1)
	return fmt.Sprintf("%d", n), nil
}

func (s *trackingCloserBlobStore) Close() error {
	s.closeCalls.Add(1)
	return s.closeErr
}

type uncomparableFuncCloserStore struct {
	fn         func()
	closeCalls *atomic.Int32
}

func (s uncomparableFuncCloserStore) WriteObject(_ context.Context, _, _, _ string, _ []byte) (string, error) {
	return "1", nil
}

func (s uncomparableFuncCloserStore) Close() error {
	if s.closeCalls != nil {
		s.closeCalls.Add(1)
	}
	return nil
}

type decoratedValueBlobStore struct {
	inner      BlobStore
	closeCalls *atomic.Int32
}

func (s decoratedValueBlobStore) WriteObject(ctx context.Context, bucket, object, contentType string, data []byte) (string, error) {
	return s.inner.WriteObject(ctx, bucket, object, contentType, data)
}

func (s decoratedValueBlobStore) Close() error {
	if s.closeCalls != nil {
		s.closeCalls.Add(1)
	}
	return nil
}

type nilSafeSliceBlobStore []string

func (s nilSafeSliceBlobStore) WriteObject(_ context.Context, _, _, _ string, _ []byte) (string, error) {
	return "1", nil
}

func TestOffloaderSetStoreAndCloseLifecycle(t *testing.T) {
	t.Run("SetStore_replaces_without_closing_wrapped_or_replaced_store", func(t *testing.T) {
		first := &trackingCloserBlobStore{}
		second := &trackingCloserBlobStore{}
		off, err := New(first, Options{
			Bucket:         "lifecycle-bucket",
			MinBytes:       16,
			MaxObjectBytes: 64,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		// Wrapping the live store in place via SetStore(&wrapper{inner: off.Store()})
		// must NOT close the inner store.
		var wrapperCloses atomic.Int32
		off.SetStore(decoratedValueBlobStore{inner: off.Store(), closeCalls: &wrapperCloses})
		if got := first.closeCalls.Load(); got != 0 {
			t.Fatalf("after wrapping Store(), first.closeCalls = %d, want 0", got)
		}
		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", strings.Repeat("W", 32))
		if refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope()); err != nil || len(refs) != 1 {
			t.Fatalf("OffloadSpan() through wrapped store = (%+v, %v), want 1 ref", refs, err)
		}
		if got := first.writeCalls.Load(); got != 1 {
			t.Fatalf("first.writeCalls through wrapper = %d, want 1", got)
		}

		// Replacing with a new store detaches the previous store without closing it.
		off.SetStore(second)
		if got := wrapperCloses.Load(); got != 0 {
			t.Fatalf("after SetStore(second), wrapperCloses = %d, want 0", got)
		}
		if got := first.closeCalls.Load(); got != 0 {
			t.Fatalf("after SetStore(second), first.closeCalls = %d, want 0", got)
		}

		// Close detaches and closes the currently active store exactly once.
		if err := off.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		if off.Store() != nil {
			t.Fatalf("after Close(), Store() = %T(%v), want nil", off.Store(), off.Store())
		}
		if got := second.closeCalls.Load(); got != 1 {
			t.Fatalf("after Close(), second.closeCalls = %d, want 1", got)
		}
		off.SetStore(nil)
		if err := off.Close(); err != nil {
			t.Fatalf("second Close() error = %v", err)
		}
		if got := second.closeCalls.Load(); got != 1 {
			t.Fatalf("after SetStore(nil) + second Close(), second.closeCalls = %d, want 1", got)
		}
	})

	t.Run("SetStore_handles_uncomparable_store_without_panic_or_close", func(t *testing.T) {
		var c1, c2 atomic.Int32
		s1 := uncomparableFuncCloserStore{fn: func() {}, closeCalls: &c1}
		s2 := uncomparableFuncCloserStore{fn: func() {}, closeCalls: &c2}
		off, err := New(s1, Options{
			Bucket:         "lifecycle-bucket",
			MinBytes:       16,
			MaxObjectBytes: 64,
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		// Re-installing the same uncomparable store must neither panic nor close it.
		off.SetStore(off.Store())
		if got := c1.Load(); got != 0 {
			t.Fatalf("after SetStore(off.Store()), c1 = %d, want 0", got)
		}
		off.SetStore(s2)
		if got := c1.Load(); got != 0 {
			t.Fatalf("after SetStore(s2), c1 = %d, want 0", got)
		}
		if err := off.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		if got := c2.Load(); got != 1 {
			t.Fatalf("after Close(), c2 = %d, want 1", got)
		}
	})

	t.Run("New_and_SetStore_normalize_typed_nil_pointer_store_only", func(t *testing.T) {
		var typedNil *trackingCloserBlobStore
		off, err := New(typedNil, Options{
			Bucket:         "lifecycle-bucket",
			MinBytes:       16,
			MaxObjectBytes: 64,
		})
		if err != nil {
			t.Fatalf("New(typedNil) error = %v", err)
		}
		if got := off.Store(); got != nil {
			t.Fatalf("New(typedNil).Store() = %T(%v), want nil", got, got)
		}
		if err := off.Close(); err != nil {
			t.Fatalf("Close() on typed-nil store error = %v", err)
		}

		realStore := &trackingCloserBlobStore{}
		off.SetStore(realStore)
		off.SetStore(typedNil)
		if got := off.Store(); got != nil {
			t.Fatalf("SetStore(typedNil).Store() = %T(%v), want nil", got, got)
		}
		if got := realStore.closeCalls.Load(); got != 0 {
			t.Fatalf("realStore.closeCalls after SetStore(typedNil) = %d, want 0", got)
		}
		if err := off.Close(); err != nil {
			t.Fatalf("Close() after SetStore(typedNil) error = %v", err)
		}

		// Non-pointer nil-slice BlobStore with a valid value receiver must be preserved.
		var nilSliceStore nilSafeSliceBlobStore
		off.SetStore(nilSliceStore)
		if got := off.Store(); got == nil {
			t.Fatal("SetStore(nilSafeSliceBlobStore(nil)).Store() = nil, want non-nil value-receiver store")
		}
	})

	t.Run("Close_invalidates_cache_so_reupload_runs_after_SetStore", func(t *testing.T) {
		first := &trackingCloserBlobStore{}
		second := &trackingCloserBlobStore{}
		off, err := New(first, Options{
			Bucket:         "lifecycle-bucket",
			MinBytes:       16,
			MaxObjectBytes: 64,
			CacheSize:      8,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		payload := strings.Repeat("C", 32)

		// First upload populates the generation cache; second upload hits cache.
		var cacheKey string
		for i := 0; i < 2; i++ {
			sp := ptrace.NewSpan()
			sp.Attributes().PutStr("prompt", payload)
			refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
			if err != nil || len(refs) != 1 {
				t.Fatalf("attempt %d: OffloadSpan() = (%+v, %v), want 1 ref", i+1, refs, err)
			}
			cacheKey = strings.TrimPrefix(refs[0].ObjectRef.URI, "gs://")
		}
		if got := first.writeCalls.Load(); got != 1 {
			t.Fatalf("first.writeCalls = %d, want 1 (second upload must hit LRU cache)", got)
		}
		if _, _, ok := off.cache.get(cacheKey); !ok {
			t.Fatalf("generation cache missing %q before Close", cacheKey)
		}

		// Close closes first and immediately clears cached generations (prior to SetStore).
		if err := off.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		if got := first.closeCalls.Load(); got != 1 {
			t.Fatalf("first.closeCalls = %d, want 1", got)
		}
		if _, _, ok := off.cache.get(cacheKey); ok {
			t.Fatalf("generation cache still contains %q after Close", cacheKey)
		}

		// After installing a new store, uploading the same payload must write to second.
		off.SetStore(second)
		sp := ptrace.NewSpan()
		sp.Attributes().PutStr("prompt", payload)
		if refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope()); err != nil || len(refs) != 1 {
			t.Fatalf("OffloadSpan() after Close+SetStore = (%+v, %v), want 1 ref", refs, err)
		}
		if got := second.writeCalls.Load(); got != 1 {
			t.Fatalf("second.writeCalls = %d, want 1 (cache must be invalidated on Close)", got)
		}
	})

	t.Run("Close_propagates_error_and_detaches_store", func(t *testing.T) {
		wantErr := errors.New("close boom")
		failing := &trackingCloserBlobStore{closeErr: wantErr}
		off, err := New(failing, Options{
			Bucket:         "lifecycle-bucket",
			MinBytes:       16,
			MaxObjectBytes: 64,
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		if err := off.Close(); !errors.Is(err, wantErr) {
			t.Fatalf("first Close() error = %v, want %v", err, wantErr)
		}
		if got := failing.closeCalls.Load(); got != 1 {
			t.Fatalf("failing.closeCalls after first Close() = %d, want 1", got)
		}
		if got := off.Store(); got != nil {
			t.Fatalf("Store() after failed Close() = %T(%v), want nil", got, got)
		}
		if err := off.Close(); err != nil {
			t.Fatalf("second Close() error = %v, want nil after detach", err)
		}
		if got := failing.closeCalls.Load(); got != 1 {
			t.Fatalf("failing.closeCalls after second Close() = %d, want 1", got)
		}
	})

	t.Run("concurrent_SetStore_Store_and_Close_race_safe", func(t *testing.T) {
		off, err := New(&trackingCloserBlobStore{}, Options{
			Bucket:         "lifecycle-bucket",
			MinBytes:       16,
			MaxObjectBytes: 64,
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 50; i++ {
					off.SetStore(&trackingCloserBlobStore{})
					_ = off.Store()
					_ = off.Close()
				}
			}()
		}
		wg.Wait()
		if err := off.Close(); err != nil {
			t.Fatalf("final Close() error = %v", err)
		}
	})

	t.Run("SetStore_during_inflight_upload_prevents_old_store_cache_poisoning", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		oldStore := &blockingVersionBlobStore{
			version: "old-gen-1",
			started: started,
			release: release,
		}
		newStore := &blockingVersionBlobStore{
			version: "new-gen-1",
		}
		off, err := New(oldStore, Options{
			Bucket:         "lifecycle-bucket",
			MinBytes:       16,
			MaxObjectBytes: 512,
			CacheSize:      8,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		payload := strings.Repeat("Z", 48)
		done := make(chan error, 1)
		var firstRefs []transform.PayloadRef
		go func() {
			sp := ptrace.NewSpan()
			sp.Attributes().PutStr("prompt", payload)
			var uerr error
			firstRefs, uerr = off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
			done <- uerr
		}()

		<-started
		off.SetStore(newStore)
		close(release)

		if err := <-done; err != nil {
			t.Fatalf("in-flight OffloadSpan() error = %v", err)
		}
		if len(firstRefs) != 1 || firstRefs[0].ObjectRef.Version != "old-gen-1" {
			t.Fatalf("firstRefs = %+v, want version old-gen-1", firstRefs)
		}

		sp2 := ptrace.NewSpan()
		sp2.Attributes().PutStr("prompt", payload)
		secondRefs, err := off.OffloadSpan(context.Background(), sp2, pcommon.NewResource(), pcommon.NewInstrumentationScope())
		if err != nil {
			t.Fatalf("second OffloadSpan() error = %v", err)
		}
		if len(secondRefs) != 1 || secondRefs[0].ObjectRef.Version != "new-gen-1" {
			t.Fatalf("secondRefs = %+v, want version new-gen-1 (must not reuse stale cache from oldStore)", secondRefs)
		}
		if got := newStore.calls.Load(); got != 1 {
			t.Fatalf("newStore.calls = %d, want 1", got)
		}
	})

	t.Run("Close_during_inflight_upload_prevents_cache_poisoning", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		oldStore := &blockingVersionBlobStore{
			version: "old-gen-1",
			started: started,
			release: release,
		}
		off, err := New(oldStore, Options{
			Bucket:         "lifecycle-bucket",
			MinBytes:       16,
			MaxObjectBytes: 512,
			CacheSize:      8,
			Now:            func() time.Time { return fixedOffloadTime },
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		payload := strings.Repeat("Q", 48)
		done := make(chan error, 1)
		var firstRefs []transform.PayloadRef
		go func() {
			sp := ptrace.NewSpan()
			sp.Attributes().PutStr("prompt", payload)
			var uerr error
			firstRefs, uerr = off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
			done <- uerr
		}()

		<-started
		if err := off.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		close(release)

		if err := <-done; err != nil {
			t.Fatalf("in-flight OffloadSpan() error = %v", err)
		}
		if len(firstRefs) != 1 {
			t.Fatalf("firstRefs = %+v, want 1 ref", firstRefs)
		}
		cacheKey := strings.TrimPrefix(firstRefs[0].ObjectRef.URI, "gs://")
		if gen, _, ok := off.cache.get(cacheKey); ok {
			t.Fatalf("off.cache.get(%q) = (%q, true) after Close(), want cache miss", cacheKey, gen)
		}
	})
}

type blockingVersionBlobStore struct {
	version string
	started chan struct{}
	release chan struct{}
	once    sync.Once
	calls   atomic.Int32
}

func (b *blockingVersionBlobStore) WriteObject(
	_ context.Context, _, _, _ string, _ []byte,
) (string, error) {
	b.calls.Add(1)
	if b.started != nil {
		b.once.Do(func() { close(b.started) })
	}
	if b.release != nil {
		<-b.release
	}
	return b.version, nil
}

func TestGCSBlobStoreCloseLifecycle(t *testing.T) {
	t.Run("post_close_writes_fail_closed", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"generation":"1","size":"4","contentType":"text/plain"}`))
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
		if err := store.Close(); err != nil {
			t.Fatalf("first Close() error = %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatalf("second Close() error = %v", err)
		}
		if _, err := store.WriteObject(context.Background(), "valid-bucket", "spans/obj", "text/plain", []byte("data")); !errors.Is(err, errGCSBlobStoreClosed) {
			t.Fatalf("WriteObject after Close() error = %v, want errGCSBlobStoreClosed", err)
		}
		if _, err := store.WriteObjectWithMetadata(context.Background(), "valid-bucket", "spans/obj", "text/plain", []byte("data")); !errors.Is(err, errGCSBlobStoreClosed) {
			t.Fatalf("WriteObjectWithMetadata after Close() error = %v, want errGCSBlobStoreClosed", err)
		}
		if got := hits.Load(); got != 0 {
			t.Fatalf("server hits after Close() = %d, want 0", got)
		}
	})

	t.Run("concurrent_Close_during_inflight_write_closes_keepalive_connections", func(t *testing.T) {
		inHandler := make(chan struct{})
		releaseHandler := make(chan struct{})
		var hits atomic.Int32

		var connMu sync.Mutex
		activeConns := make(map[net.Conn]struct{})
		allClosed := make(chan struct{}, 1)

		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n := hits.Add(1)
			if n == 1 {
				close(inHandler)
				<-releaseHandler
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"generation":"777","size":"4","contentType":"text/plain"}`))
		}))
		srv.Config.ConnState = func(c net.Conn, st http.ConnState) {
			connMu.Lock()
			defer connMu.Unlock()
			switch st {
			case http.StateNew:
				activeConns[c] = struct{}{}
			case http.StateClosed, http.StateHijacked:
				delete(activeConns, c)
				if len(activeConns) == 0 {
					select {
					case allClosed <- struct{}{}:
					default:
					}
				}
			}
		}
		srv.Start()
		defer srv.Close()
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseHandler) }) }
		defer release()

		store, err := NewGCSBlobStore(
			context.Background(),
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}

		writeDone := make(chan error, 1)
		var gotGen string
		go func() {
			var werr error
			gotGen, werr = store.WriteObject(context.Background(), "valid-bucket", "spans/inflight", "text/plain", []byte("data"))
			writeDone <- werr
		}()

		<-inHandler

		closeDone := make(chan error, 1)
		go func() {
			closeDone <- store.Close()
		}()
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("Close() during in-flight write error = %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Close() blocked waiting on in-flight write")
		}

		if _, err := store.WriteObject(context.Background(), "valid-bucket", "spans/after-close", "text/plain", []byte("data")); !errors.Is(err, errGCSBlobStoreClosed) {
			t.Fatalf("WriteObject while closing error = %v, want errGCSBlobStoreClosed", err)
		}

		release()
		if err := <-writeDone; err != nil {
			t.Fatalf("in-flight WriteObject error = %v", err)
		}
		if gotGen != "777" {
			t.Fatalf("in-flight WriteObject generation = %q, want 777", gotGen)
		}

		deadline := time.NewTimer(2 * time.Second)
		defer deadline.Stop()
		for {
			connMu.Lock()
			remaining := len(activeConns)
			connMu.Unlock()
			if remaining == 0 {
				break
			}
			select {
			case <-allClosed:
			case <-deadline.C:
				t.Fatalf("timed out waiting for keep-alive connections to close after in-flight write finished; open=%d", remaining)
			}
		}

		if got := hits.Load(); got != 1 {
			t.Fatalf("server hits = %d, want 1", got)
		}
	})
}

func TestValidateGCSObjectMetadataRejectsSignedAndNegativeSizes(t *testing.T) {
	for _, op := range []ErrorOperation{OpUpload, OpMetadataGet} {
		for _, tc := range []struct {
			name     string
			sizeStr  string
			wantSize int64
		}{
			{"plus_sign_matching_size", "+64", 64},
			{"minus_zero", "-0", 0},
			{"plus_zero", "+0", 0},
			{"negative_size", "-5", 64},
		} {
			t.Run(string(op)+"_"+tc.name, func(t *testing.T) {
				_, err := validateGCSObjectMetadata(
					gcsObjectMetadataResponse{
						Generation:  "9001",
						Size:        tc.sizeStr,
						ContentType: "text/plain; charset=utf-8",
					},
					"spans/2026-10-11/obj",
					"text/plain; charset=utf-8",
					tc.wantSize,
					"",
					op,
				)
				if err == nil {
					t.Fatalf("validateGCSObjectMetadata(size=%q) = nil, want invalid integer error", tc.sizeStr)
				}
				var sizeErr *ObjectSizeMismatchError
				if errors.As(err, &sizeErr) {
					t.Fatalf("validateGCSObjectMetadata(size=%q) returned permanent %T (%v), want non-permanent parse error", tc.sizeStr, sizeErr, err)
				}
				code, perm, _ := ClassifyOffloadFailure(err)
				if perm || code != "unknown" {
					t.Fatalf("ClassifyOffloadFailure(%v) = (%q, permanent=%v), want (unknown, false)", err, code, perm)
				}
				if !strings.Contains(err.Error(), "invalid integer") {
					t.Fatalf("error = %q, want 'invalid integer'", err.Error())
				}
			})
		}
	}
}

func TestGCSURLBuildersRejectInvalidObjectNames(t *testing.T) {
	for _, obj := range []string{"", ".", "..", "bad\nobj", "bad\robj", "bad\x00obj"} {
		t.Run(fmt.Sprintf("object_%q", obj), func(t *testing.T) {
			if u, err := buildGCSUploadURL(defaultGCSEndpoint, "valid-bucket", obj, ""); err == nil {
				t.Fatalf("buildGCSUploadURL(object=%q) = %q, want invalid_argument error", obj, u)
			} else {
				code, perm, op := ClassifyOffloadFailure(err)
				if !perm || code != "invalid_argument" || op != OpUpload {
					t.Fatalf("upload ClassifyOffloadFailure(%v) = (%q, %v, %q), want (invalid_argument, true, upload)", err, code, perm, op)
				}
			}
			if u, err := buildGCSMetadataURL(defaultGCSEndpoint, "valid-bucket", obj); err == nil {
				t.Fatalf("buildGCSMetadataURL(object=%q) = %q, want invalid_argument error", obj, u)
			} else {
				code, perm, op := ClassifyOffloadFailure(err)
				if !perm || code != "invalid_argument" || op != OpMetadataGet {
					t.Fatalf("metadata ClassifyOffloadFailure(%v) = (%q, %v, %q), want (invalid_argument, true, metadata_get)", err, code, perm, op)
				}
			}
		})
	}
}

func TestPrefixObjectKeysAndGCSURLEscaping(t *testing.T) {
	payload := strings.Repeat("S", 48)
	sum := md5.Sum([]byte(payload))
	wantMD5B64 := base64.StdEncoding.EncodeToString(sum[:])

	for _, tc := range []struct {
		name           string
		bucket         string
		wantBucket     string
		prefix         string
		wantKeyPrefix  string
		wantURIEscaped string
	}{
		{
			name:          "empty_prefix_uses_default_otel_offload",
			bucket:        "my-bucket",
			wantBucket:    "my-bucket",
			prefix:        "",
			wantKeyPrefix: "otel-offload/spans/2026-10-11/",
		},
		{
			name:          "single_slash_writes_at_bucket_root",
			bucket:        "my-bucket",
			wantBucket:    "my-bucket",
			prefix:        "/",
			wantKeyPrefix: "spans/2026-10-11/",
		},
		{
			name:           "interior_space_preserved_and_url_encoded",
			bucket:         "my-bucket\n",
			wantBucket:     "my-bucket",
			prefix:         "Team A/logs",
			wantKeyPrefix:  "Team A/logs/spans/2026-10-11/",
			wantURIEscaped: "Team%20A%2Flogs%2Fspans%2F2026-10-11%2F",
		},
		{
			name:          "trailing_double_slash_trimmed",
			bucket:        "my-bucket",
			wantBucket:    "my-bucket",
			prefix:        "a//",
			wantKeyPrefix: "a/spans/2026-10-11/",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotUploadName, gotMetaRawPath string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+tc.wantBucket+"/o":
					gotUploadName = r.URL.Query().Get("name")
					w.WriteHeader(http.StatusPreconditionFailed)
					_, _ = w.Write([]byte(`{"error":{"code":412,"message":"Precondition Failed"}}`))
				case r.Method == http.MethodGet && strings.HasPrefix(r.URL.EscapedPath(), "/storage/v1/b/"+tc.wantBucket+"/o/"):
					gotMetaRawPath = r.URL.EscapedPath()
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]string{
						"generation":  "4242",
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
				context.Background(),
				option.WithEndpoint(srv.URL),
				option.WithoutAuthentication(),
			)
			if err != nil {
				t.Fatalf("NewGCSBlobStore() error = %v", err)
			}
			defer func() { _ = store.Close() }()

			off, err := New(store, Options{
				Bucket:         tc.bucket,
				Prefix:         tc.prefix,
				MinBytes:       16,
				MaxObjectBytes: 512,
				CacheSize:      8,
				Now:            func() time.Time { return fixedOffloadTime },
			})
			if err != nil {
				t.Fatalf("New(Bucket=%q, Prefix=%q) error = %v", tc.bucket, tc.prefix, err)
			}

			sp := ptrace.NewSpan()
			sp.Attributes().PutStr("prompt", payload)
			refs, err := off.OffloadSpan(context.Background(), sp, pcommon.NewResource(), pcommon.NewInstrumentationScope())
			if err != nil || len(refs) != 1 {
				t.Fatalf("OffloadSpan() = (%+v, %v), want 1 ref", refs, err)
			}
			wantURIPrefix := "gs://" + tc.wantBucket + "/" + tc.wantKeyPrefix
			if !strings.HasPrefix(refs[0].ObjectRef.URI, wantURIPrefix) {
				t.Errorf("URI = %q, want prefix %q", refs[0].ObjectRef.URI, wantURIPrefix)
			}
			if !strings.HasPrefix(gotUploadName, tc.wantKeyPrefix) {
				t.Errorf("upload query name = %q, want prefix %q", gotUploadName, tc.wantKeyPrefix)
			}
			if tc.prefix == "/" && strings.HasPrefix(gotUploadName, defaultPrefix+"/") {
				t.Errorf("single slash prefix fell back to default prefix: %q", gotUploadName)
			}
			if tc.wantURIEscaped != "" && !strings.Contains(gotMetaRawPath, tc.wantURIEscaped) {
				t.Errorf("metadata EscapedPath = %q, want substring %q", gotMetaRawPath, tc.wantURIEscaped)
			}
		})
	}
}
