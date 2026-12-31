// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package offload

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

type failingBodyReader struct {
	prefix []byte
	offset int
	err    error
}

func (r *failingBodyReader) Read(p []byte) (int, error) {
	if r.offset < len(r.prefix) {
		n := copy(p, r.prefix[r.offset:])
		r.offset += n
		return n, nil
	}
	return 0, r.err
}

func (r *failingBodyReader) Close() error { return nil }

func TestPost412MetadataGet404InFlightRecoveryAndPolicyFastFail(t *testing.T) {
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
				name:    "error_message_only_cmek_org_policy_condition_not_met",
				errBody: `{"error":{"code":412,"message":"A customer-managed encryption key (CMEK) is required by an org policy in effect.","errors":[{"domain":"global","reason":"conditionNotMet","message":"Precondition Failed"}]}}`,
			},
			{
				name:    "errors_item_message_only_violates_constraint_condition_not_met",
				errBody: `{"error":{"code":412,"message":"Precondition Failed","errors":[{"domain":"global","reason":"conditionNotMet","message":"Request violates constraint 'constraints/storage.uniformBucketLevelAccess'."}]}}`,
			},
			{
				name:    "multi_constraint_custom_org_policy_message_only",
				errBody: `{"error":{"code":412,"message":"The following constraints were violated: constraints/custom.requireLabel.","errors":[{"domain":"global","reason":"conditionNotMet","message":"Precondition Failed"}]}}`,
			},
			{
				name:    "multi_constraint_custom_org_policy_details_subject_only",
				errBody: `{"error":{"code":412,"message":"Precondition check failed","errors":[{"domain":"global","reason":"conditionNotMet","message":"Precondition check failed"}],"details":[{"@type":"type.googleapis.com/google.rpc.PreconditionFailure","violations":[{"type":"ORG_POLICY","subject":"orgpolicy:constraints/custom.myConstraint","description":"Custom policy rejected upload"}]}]}}`,
			},
			{
				name:    "details_precondition_failure_description_only",
				errBody: `{"error":{"code":412,"message":"Precondition check failed","errors":[{"domain":"global","reason":"conditionNotMet","message":"Precondition check failed"}],"details":[{"@type":"type.googleapis.com/google.rpc.PreconditionFailure","violations":[{"type":"ENCRYPTION","subject":"bucket/test-bucket","description":"Object is not compliant with encryption enforcement."}]}]}}`,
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

	t.Run("non_permanent_412_edge_cases_fall_through_to_retry", func(t *testing.T) {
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
			{
				name:    "empty_412_body",
				body412: "",
			},
			{
				name:    "whitespace_only_reason",
				body412: `{"error":{"code":412,"message":"Precondition Failed","errors":[{"domain":"global","reason":"   ","message":"Precondition Failed"}]}}`,
			},
			{
				name:    "unrelated_details_precondition_failure",
				body412: `{"error":{"code":412,"message":"Precondition Failed","errors":[{"domain":"global","reason":"conditionNotMet","message":"Precondition Failed"}],"details":[{"@type":"type.googleapis.com/google.rpc.PreconditionFailure","violations":[{"type":"CONDITION","subject":"ifGenerationMatch","description":"At least one precondition failed"}]}]}}`,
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

		t.Run("read_error_on_412_body_falls_through_to_retry", func(t *testing.T) {
			var (
				mu       sync.Mutex
				posts    []recordedPost
				getCalls atomic.Int32
			)
			policyJSON := `{"error":{"code":412,"message":"Request violates constraint 'constraints/storage.uniformBucketLevelAccess'.","errors":[{"domain":"global","reason":"conditionNotMet","message":"Request violates constraint."}]}}`
			client := &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					switch req.Method {
					case http.MethodPost:
						body, _ := io.ReadAll(req.Body)
						mu.Lock()
						posts = append(posts, recordedPost{
							body:              body,
							contentType:       req.Header.Get("Content-Type"),
							ifGenerationMatch: req.URL.Query().Get("ifGenerationMatch"),
						})
						callNum := len(posts)
						mu.Unlock()
						if callNum == 1 {
							return &http.Response{
								StatusCode: http.StatusPreconditionFailed,
								Status:     "412 Precondition Failed",
								Header:     http.Header{"Content-Type": []string{"application/json"}},
								Body: &failingBodyReader{
									prefix: []byte(policyJSON),
									err:    io.ErrUnexpectedEOF,
								},
							}, nil
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Status:     "200 OK",
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"generation":"42"}`)),
						}, nil
					case http.MethodGet:
						getCalls.Add(1)
						return &http.Response{
							StatusCode: http.StatusNotFound,
							Status:     "404 Not Found",
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"error":{"code":404,"message":"not found"}}`)),
						}, nil
					default:
						return &http.Response{
							StatusCode: http.StatusMethodNotAllowed,
							Status:     "405 Method Not Allowed",
							Body:       io.NopCloser(strings.NewReader("")),
						}, nil
					}
				}),
			}

			store, err := NewGCSBlobStore(t.Context(), option.WithEndpoint("https://storage.googleapis.com"), option.WithHTTPClient(client))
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
		})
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

	t.Run("repeated_412_then_404_returns_permanent_upload_412", func(t *testing.T) {
		truncatedBody := conditionNotMetBody + strings.Repeat(" ", maxGCSResponseBytes+1024)
		for _, tc := range []struct {
			name    string
			body412 string
		}{
			{name: "condition_not_met_json", body412: conditionNotMetBody},
			{name: "unparseable_non_json_body", body412: "plain-text precondition failed"},
			{name: "truncated_over_64kib_json", body412: truncatedBody},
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
					t.Fatal("WriteObjectWithMetadata() error = nil, want permanent OpUpload 412 after bounded retry")
				}
				var httpErr *GCSHTTPError
				if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusPreconditionFailed || httpErr.Operation != OpUpload {
					t.Fatalf("WriteObjectWithMetadata() err = %v, want *GCSHTTPError{412, OpUpload}", err)
				}
				if code, perm, op := ClassifyOffloadFailure(err); code != "http_4xx" || !perm || op != OpUpload {
					t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), want (http_4xx, true, upload)", err, code, perm, op)
				}
				if code, perm := ClassifyOffloadError(err); code != "http_4xx" || !perm {
					t.Fatalf("ClassifyOffloadError(%v) = (%q, %v), want (http_4xx, true)", err, code, perm)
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

	t.Run("offload_span_and_log_tracked_in_flight_recovery_and_repeated_412_permanence", func(t *testing.T) {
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
				name:          "repeated_race_returns_permanent_upload_412",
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
							t.Fatal("first offload error = nil, want permanent OpUpload 412")
						}
						if !IsPermanentOffloadError(err) {
							t.Fatalf("IsPermanentOffloadError(%v) = false, want true", err)
						}
						if code, perm, op := ClassifyOffloadFailure(err); code != "http_4xx" || !perm || op != OpUpload {
							t.Fatalf("ClassifyOffloadFailure(%v) = (%q, %v, %q), want (http_4xx, true, upload)", err, code, perm, op)
						}
						if len(gotErrs) != 1 || gotErrs[0] != "http_4xx" || gotOK != 0 {
							t.Fatalf("OnOffload callbacks = (ok=%d, errs=%v), want (ok=0, errs=[http_4xx])", gotOK, gotErrs)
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
