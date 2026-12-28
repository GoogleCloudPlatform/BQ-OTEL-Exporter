// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const (
	liveIntegrationShutdownTimeout = 30 * time.Second
	liveIssuesCountPollTimeout     = 2 * time.Minute
	liveAnalyticsCountPollTimeout  = 2 * time.Minute
)

func waitLiveIntegrationPoll(ctx context.Context, interval time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if interval <= 0 {
		return nil
	}
	timer := time.NewTimer(interval)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func waitLiveIntegrationPollUntil(ctx context.Context, interval time.Duration, deadline time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return context.DeadlineExceeded
	}
	if interval > remaining {
		interval = remaining
	}
	return waitLiveIntegrationPoll(ctx, interval)
}

func shutdownLiveIntegrationWithTimeout(timeout time.Duration, shutdown func(context.Context) error) error {
	if shutdown == nil {
		return nil
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := shutdown(shutCtx)
	if ctxErr := shutCtx.Err(); ctxErr != nil {
		if err == nil {
			return ctxErr
		}
		if !errors.Is(err, ctxErr) {
			return fmt.Errorf("%w: %w", ctxErr, err)
		}
	}
	return err
}

// pollLiveIntegrationCountWithMode polls query until it satisfies want (exact
// equality when exact is true, or >= want when exact is false), failing
// immediately on query error, exact-mode overshoot, or context/budget expiry.
// A child context capped to maxWait bounds every query attempt and every wait
// between attempts, and pollCtx.Err() is rechecked before accepting a result
// so a query finishing right at cancellation does not count as success.
func pollLiveIntegrationCountWithMode(
	ctx context.Context,
	maxWait, interval time.Duration,
	want int64,
	exact bool,
	query func(context.Context) (int64, error),
) (int64, bool, error) {
	pollCtx, cancel := context.WithTimeout(ctx, maxWait)
	defer cancel()
	deadline, _ := pollCtx.Deadline()
	var (
		got      int64
		observed bool
	)
	for {
		if err := pollCtx.Err(); err != nil {
			return got, observed, fmt.Errorf("after waiting (%w)", err)
		}
		n, err := query(pollCtx)
		if err != nil {
			return got, observed, err
		}
		got = n
		observed = true
		if err := pollCtx.Err(); err != nil {
			return got, observed, fmt.Errorf("after waiting (%w)", err)
		}
		if got == want || (!exact && got > want) {
			return got, observed, nil
		}
		if exact && got > want {
			return got, observed, fmt.Errorf("got %d, want %d", got, want)
		}
		if err := waitLiveIntegrationPollUntil(pollCtx, interval, deadline); err != nil {
			return got, observed, fmt.Errorf("after waiting (%w)", err)
		}
	}
}

// pollLiveIntegrationCount polls query until it returns want exactly, failing
// immediately on query error, overshoot, or context/budget expiration.
func pollLiveIntegrationCount(
	ctx context.Context,
	maxWait, interval time.Duration,
	want int64,
	query func(context.Context) (int64, error),
) (int64, bool, error) {
	return pollLiveIntegrationCountWithMode(ctx, maxWait, interval, want, true, query)
}

// pollLiveIntegrationMinCount polls query until it returns at least want,
// failing immediately on query error or context/budget expiration.
func pollLiveIntegrationMinCount(
	ctx context.Context,
	maxWait, interval time.Duration,
	want int64,
	query func(context.Context) (int64, error),
) (int64, bool, error) {
	return pollLiveIntegrationCountWithMode(ctx, maxWait, interval, want, false, query)
}

func formatLiveCountPollError(label string, want int64, exact bool, got int64, observed bool, err error) string {
	wantDesc := fmt.Sprintf("want >= %d", want)
	if exact {
		wantDesc = fmt.Sprintf("want %d", want)
	}
	if !observed {
		return fmt.Sprintf("%s (%s, no count observed): %v", label, wantDesc, err)
	}
	return fmt.Sprintf("%s = %d (%s): %v", label, got, wantDesc, err)
}

func isErrNonNilCond(expr ast.Expr, name string) bool {
	if name == "" || name == "_" || name == "nil" {
		return false
	}
	bin, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return false
	}
	lhsID, lhsOK := ast.Unparen(bin.X).(*ast.Ident)
	rhsID, rhsOK := ast.Unparen(bin.Y).(*ast.Ident)
	if !lhsOK || !rhsOK {
		return false
	}
	return (lhsID.Name == name && rhsID.Name == "nil") ||
		(lhsID.Name == "nil" && rhsID.Name == name)
}

func checkIntegrationOffloadLiveShutdownsSource(src string) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "integration_offload_live_test.go", src, parser.AllErrors)
	if err != nil {
		return fmt.Errorf("parse integration_offload_live_test.go: %w", err)
	}

	var (
		problems               []string
		deferredBoundedTargets = make(map[string]bool)
		isUnboundedCtxExpr     = func(expr ast.Expr) bool {
			call, ok := expr.(*ast.CallExpr)
			if !ok {
				return false
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return false
			}
			pkg, ok := sel.X.(*ast.Ident)
			return ok && pkg.Name == "context" && (sel.Sel.Name == "Background" || sel.Sel.Name == "TODO")
		}
		isShutdownMethodCall = func(expr ast.Expr) (string, bool) {
			call, ok := expr.(*ast.CallExpr)
			if !ok {
				return "", false
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return "", false
			}
			if sel.Sel.Name == "shutdown" || sel.Sel.Name == "Shutdown" {
				return sel.Sel.Name, true
			}
			return "", false
		}
		extractBoundedShutdownAssign = func(assign *ast.AssignStmt) (string, string, bool) {
			for i, rhs := range assign.Rhs {
				call, ok := rhs.(*ast.CallExpr)
				if !ok {
					continue
				}
				id, idOK := call.Fun.(*ast.Ident)
				if !idOK || id.Name != "shutdownLiveIntegrationWithTimeout" || len(call.Args) != 2 {
					continue
				}
				sel, ok := call.Args[1].(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "shutdown" {
					continue
				}
				recv, ok := sel.X.(*ast.Ident)
				if !ok || recv.Name == "" || i >= len(assign.Lhs) {
					continue
				}
				lhsID, ok := assign.Lhs[i].(*ast.Ident)
				if !ok || lhsID.Name == "_" {
					continue
				}
				return recv.Name, lhsID.Name, true
			}
			return "", "", false
		}
		blockReportsShutdownErr = func(body *ast.BlockStmt, errName string) (reported, discarded bool) {
			if body == nil || errName == "" {
				return false, false
			}
			ast.Inspect(body, func(bn ast.Node) bool {
				switch b := bn.(type) {
				case *ast.AssignStmt:
					for i, rhs := range b.Rhs {
						if i < len(b.Lhs) {
							if lhsID, ok := b.Lhs[i].(*ast.Ident); ok && lhsID.Name == "_" {
								if rhsID, ok := rhs.(*ast.Ident); ok && rhsID.Name == errName {
									discarded = true
								}
							}
						}
					}
				case *ast.CallExpr:
					if sel, ok := b.Fun.(*ast.SelectorExpr); ok {
						if recv, ok := sel.X.(*ast.Ident); ok && (recv.Name == "t" || recv.Name == "tb") {
							switch sel.Sel.Name {
							case "Errorf", "Error", "Fatalf", "Fatal":
								for _, arg := range b.Args {
									if id, ok := arg.(*ast.Ident); ok && id.Name == errName {
										reported = true
									}
								}
							}
						}
					}
				}
				return true
			})
			return reported, discarded
		}
	)

	hasTargetFunc := false
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		isTargetFunc := fn.Name.Name == "testLiveGCSAndBigQueryOffloadRoundTrip"
		if isTargetFunc {
			hasTargetFunc = true
		}

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.ExprStmt:
				if name, ok := isShutdownMethodCall(node.X); ok {
					problems = append(problems, fmt.Sprintf(
						"unhandled %s return error at %s", name, fset.Position(node.Pos()),
					))
				}
				if call, ok := node.X.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "shutdownLiveIntegrationWithTimeout" {
						problems = append(problems, fmt.Sprintf(
							"unhandled shutdownLiveIntegrationWithTimeout error at %s",
							fset.Position(node.Pos()),
						))
					}
				}
			case *ast.AssignStmt:
				for i, rhs := range node.Rhs {
					if i < len(node.Lhs) {
						if lhsID, ok := node.Lhs[i].(*ast.Ident); ok && lhsID.Name == "_" {
							if name, ok := isShutdownMethodCall(rhs); ok {
								problems = append(problems, fmt.Sprintf(
									"discarded %s return error at %s", name, fset.Position(node.Pos()),
								))
							}
							if call, ok := rhs.(*ast.CallExpr); ok {
								if id, ok := call.Fun.(*ast.Ident); ok &&
									id.Name == "shutdownLiveIntegrationWithTimeout" {
									problems = append(problems, fmt.Sprintf(
										"discarded shutdownLiveIntegrationWithTimeout error at %s",
										fset.Position(node.Pos()),
									))
								}
							}
						}
					}
				}
			case *ast.CallExpr:
				if name, ok := isShutdownMethodCall(node); ok &&
					len(node.Args) > 0 && isUnboundedCtxExpr(node.Args[0]) {
					problems = append(problems, fmt.Sprintf(
						"unbounded %s(context.Background/TODO) call at %s",
						name, fset.Position(node.Pos()),
					))
				}
			case *ast.DeferStmt:
				if node.Call != nil {
					if name, ok := isShutdownMethodCall(node.Call); ok {
						problems = append(problems, fmt.Sprintf(
							"deferred %s discards return error at %s", name, fset.Position(node.Pos()),
						))
					}
					if id, ok := node.Call.Fun.(*ast.Ident); ok &&
						id.Name == "shutdownLiveIntegrationWithTimeout" {
						problems = append(problems, fmt.Sprintf(
							"deferred shutdownLiveIntegrationWithTimeout discards return error at %s",
							fset.Position(node.Pos()),
						))
					}
				}
				if !isTargetFunc || node.Call == nil {
					return true
				}
				var (
					targetName   string
					errAssigned  string
					errDiscarded bool
				)
				ast.Inspect(node.Call, func(dn ast.Node) bool {
					switch d := dn.(type) {
					case *ast.IfStmt:
						if assign, ok := d.Init.(*ast.AssignStmt); ok {
							if target, errName, ok := extractBoundedShutdownAssign(assign); ok {
								if !isErrNonNilCond(d.Cond, errName) {
									problems = append(problems, fmt.Sprintf(
										"invalid %s.shutdown error condition at %s",
										target, fset.Position(d.Pos()),
									))
									return false
								}
								reported, discarded := blockReportsShutdownErr(d.Body, errName)
								if reported && !discarded {
									deferredBoundedTargets[target] = true
								}
								return false
							}
							if errAssigned != "" {
								shadowsErr := false
								for _, lhs := range assign.Lhs {
									if lhsID, ok := lhs.(*ast.Ident); ok && lhsID.Name == errAssigned {
										shadowsErr = true
										break
									}
								}
								if shadowsErr {
									if assign.Tok == token.ASSIGN {
										targetName = ""
										errAssigned = ""
										errDiscarded = false
									}
									return false
								}
							}
						}
						if targetName != "" && errAssigned != "" {
							reported, discarded := blockReportsShutdownErr(d.Body, errAssigned)
							if !isErrNonNilCond(d.Cond, errAssigned) {
								if reported {
									problems = append(problems, fmt.Sprintf(
										"invalid %s.shutdown error condition at %s",
										targetName, fset.Position(d.Pos()),
									))
									return false
								}
								return true
							}
							if reported && !discarded && !errDiscarded {
								deferredBoundedTargets[targetName] = true
								targetName = ""
								errAssigned = ""
								errDiscarded = false
							}
							return false
						}
					case *ast.AssignStmt:
						if target, errName, ok := extractBoundedShutdownAssign(d); ok {
							targetName = target
							errAssigned = errName
							errDiscarded = false
						}
						for i, rhs := range d.Rhs {
							if i < len(d.Lhs) {
								if lhsID, ok := d.Lhs[i].(*ast.Ident); ok &&
									lhsID.Name == "_" && errAssigned != "" {
									if rhsID, ok := rhs.(*ast.Ident); ok && rhsID.Name == errAssigned {
										errDiscarded = true
									}
								}
							}
						}
					}
					return true
				})
			}
			return true
		})
	}
	if !hasTargetFunc {
		return errors.New("missing testLiveGCSAndBigQueryOffloadRoundTrip function")
	}

	for _, want := range []string{"traces", "logs"} {
		if !deferredBoundedTargets[want] {
			problems = append(problems, fmt.Sprintf(
				"expected deferred bounded shutdown reporting errors for %s.shutdown", want,
			))
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func TestLiveIntegrationBoundedWaitAndShutdownHelpers(t *testing.T) {
	t.Run("default live timeout budgets are strictly bounded", func(t *testing.T) {
		if liveIntegrationShutdownTimeout <= 0 || liveIntegrationShutdownTimeout > time.Minute {
			t.Fatalf(
				"liveIntegrationShutdownTimeout = %v, want in (0, 1m]",
				liveIntegrationShutdownTimeout,
			)
		}
		if liveIssuesCountPollTimeout <= 0 || liveIssuesCountPollTimeout > 5*time.Minute {
			t.Fatalf(
				"liveIssuesCountPollTimeout = %v, want in (0, 5m]",
				liveIssuesCountPollTimeout,
			)
		}
		if liveAnalyticsCountPollTimeout <= 0 || liveAnalyticsCountPollTimeout > 5*time.Minute {
			t.Fatalf(
				"liveAnalyticsCountPollTimeout = %v, want in (0, 5m]",
				liveAnalyticsCountPollTimeout,
			)
		}
	})

	t.Run("pre-canceled context aborts poll wait immediately", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		start := time.Now()
		err := waitLiveIntegrationPoll(ctx, 5*time.Second)
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waitLiveIntegrationPoll error = %v, want context.Canceled", err)
		}
		if elapsed >= 200*time.Millisecond {
			t.Fatalf("waitLiveIntegrationPoll took %v on canceled context, want < 200ms", elapsed)
		}
	})

	t.Run("mid-wait cancellation aborts poll wait promptly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			timer := time.NewTimer(15 * time.Millisecond)
			defer timer.Stop()
			<-timer.C
			cancel()
		}()
		defer func() {
			cancel()
			<-done
		}()

		start := time.Now()
		err := waitLiveIntegrationPoll(ctx, 5*time.Second)
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waitLiveIntegrationPoll error = %v, want context.Canceled", err)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("waitLiveIntegrationPoll took %v after cancel, want < 500ms", elapsed)
		}
	})

	t.Run("remaining deadline clamps poll wait interval", func(t *testing.T) {
		start := time.Now()
		err := waitLiveIntegrationPollUntil(context.Background(), 5*time.Second, start.Add(25*time.Millisecond))
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("waitLiveIntegrationPollUntil error = %v, want nil", err)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("waitLiveIntegrationPollUntil took %v with 25ms deadline, want < 500ms", elapsed)
		}
	})

	t.Run("expired deadline returns immediately", func(t *testing.T) {
		start := time.Now()
		err := waitLiveIntegrationPollUntil(context.Background(), 5*time.Second, start.Add(-time.Millisecond))
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waitLiveIntegrationPollUntil error = %v, want context.DeadlineExceeded", err)
		}
		if elapsed >= 200*time.Millisecond {
			t.Fatalf("waitLiveIntegrationPollUntil took %v past deadline, want < 200ms", elapsed)
		}
	})

	t.Run("bounded shutdown applies timeout to blocked callback", func(t *testing.T) {
		var hasDeadline bool
		start := time.Now()
		err := shutdownLiveIntegrationWithTimeout(25*time.Millisecond, func(shutCtx context.Context) error {
			_, hasDeadline = shutCtx.Deadline()
			if !hasDeadline {
				return errors.New("missing deadline")
			}
			<-shutCtx.Done()
			return shutCtx.Err()
		})
		elapsed := time.Since(start)
		if !hasDeadline {
			t.Fatal("shutdownLiveIntegrationWithTimeout passed context without deadline")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdownLiveIntegrationWithTimeout error = %v, want context.DeadlineExceeded", err)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("shutdownLiveIntegrationWithTimeout took %v with 25ms timeout, want < 500ms", elapsed)
		}
	})

	t.Run("bounded shutdown catches expired context when callback returns nil", func(t *testing.T) {
		start := time.Now()
		err := shutdownLiveIntegrationWithTimeout(25*time.Millisecond, func(shutCtx context.Context) error {
			<-shutCtx.Done()
			return nil
		})
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdownLiveIntegrationWithTimeout error = %v, want context.DeadlineExceeded", err)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("shutdownLiveIntegrationWithTimeout took %v with 25ms timeout, want < 500ms", elapsed)
		}
	})

	t.Run("bounded shutdown preserves both deadline and callback error", func(t *testing.T) {
		wantErr := errors.New("cleanup failed")
		err := shutdownLiveIntegrationWithTimeout(25*time.Millisecond, func(shutCtx context.Context) error {
			<-shutCtx.Done()
			return wantErr
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdownLiveIntegrationWithTimeout error = %v, want context.DeadlineExceeded", err)
		}
		if !errors.Is(err, wantErr) {
			t.Fatalf("shutdownLiveIntegrationWithTimeout error = %v, want %v", err, wantErr)
		}
	})

	t.Run("bounded shutdown does not double wrap deadline error", func(t *testing.T) {
		err := shutdownLiveIntegrationWithTimeout(25*time.Millisecond, func(shutCtx context.Context) error {
			<-shutCtx.Done()
			return fmt.Errorf("wrapped: %w", shutCtx.Err())
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdownLiveIntegrationWithTimeout error = %v, want context.DeadlineExceeded", err)
		}
		if got, want := err.Error(), "wrapped: context deadline exceeded"; got != want {
			t.Fatalf("err.Error() = %q, want %q", got, want)
		}
	})

	t.Run("bounded shutdown propagates callback error", func(t *testing.T) {
		wantErr := errors.New("flush failed")
		err := shutdownLiveIntegrationWithTimeout(time.Second, func(context.Context) error {
			return wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("shutdownLiveIntegrationWithTimeout error = %v, want %v", err, wantErr)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdownLiveIntegrationWithTimeout error = %v, did not expect context.DeadlineExceeded", err)
		}
	})

	t.Run("bounded shutdown returns nil for fast success", func(t *testing.T) {
		if err := shutdownLiveIntegrationWithTimeout(time.Second, func(context.Context) error {
			return nil
		}); err != nil {
			t.Fatalf("shutdownLiveIntegrationWithTimeout fast nil = %v, want nil", err)
		}
	})

	t.Run("bounded shutdown ignores nil callback", func(t *testing.T) {
		if err := shutdownLiveIntegrationWithTimeout(25*time.Millisecond, nil); err != nil {
			t.Fatalf("shutdownLiveIntegrationWithTimeout(nil) = %v, want nil", err)
		}
	})
}

func TestPollLiveIntegrationCountCapsContextDeadline(t *testing.T) {
	t.Run("caps query context deadline to polling budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer outerCancel()
			outerDeadline, _ := outerCtx.Deadline()

			const pollBudget = 120 * time.Millisecond
			start := time.Now()
			attempts := 0
			var observedDeadline time.Time
			got, observed, err := pollLiveIntegrationCount(
				outerCtx, pollBudget, 5*time.Millisecond, 3,
				func(qCtx context.Context) (int64, error) {
					attempts++
					dl, ok := qCtx.Deadline()
					if !ok {
						return 0, errors.New("query context missing deadline")
					}
					observedDeadline = dl
					if attempts == 1 {
						return 1, nil
					}
					return 3, nil
				},
			)
			if err != nil {
				t.Fatalf("pollLiveIntegrationCount error = %v, want nil", err)
			}
			if got != 3 || !observed || attempts != 2 {
				t.Fatalf("got=%d observed=%v attempts=%d, want got=3 observed=true attempts=2",
					got, observed, attempts)
			}
			if !observedDeadline.Before(outerDeadline) {
				t.Fatalf("observed deadline %v not capped before outer deadline %v", observedDeadline, outerDeadline)
			}
			if wantDeadline := start.Add(pollBudget); !observedDeadline.Equal(wantDeadline) {
				t.Fatalf("observed deadline %v != %v (capped to %v budget)", observedDeadline, wantDeadline, pollBudget)
			}
		})
	})

	t.Run("in-flight query at budget boundary aborts when polling budget elapses", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), time.Second)
			defer outerCancel()

			const pollBudget = 40 * time.Millisecond
			attempts := 0
			start := time.Now()
			got, observed, err := pollLiveIntegrationCount(
				outerCtx, pollBudget, 5*time.Millisecond, 3,
				func(qCtx context.Context) (int64, error) {
					attempts++
					if attempts == 1 {
						return 1, nil
					}
					<-qCtx.Done()
					return 0, qCtx.Err()
				},
			)
			elapsed := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("pollLiveIntegrationCount error = %v, want context.DeadlineExceeded", err)
			}
			if got != 1 || !observed || attempts != 2 {
				t.Fatalf("got=%d observed=%v attempts=%d, want got=1 observed=true attempts=2",
					got, observed, attempts)
			}
			if elapsed != pollBudget {
				t.Fatalf("pollLiveIntegrationCount took %v, want %v budget", elapsed, pollBudget)
			}
			if outerCtx.Err() != nil {
				t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
			}
		})
	})

	t.Run("wait expires when query returns below-want count at deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), time.Second)
			defer outerCancel()

			const pollBudget = 40 * time.Millisecond
			attempts := 0
			start := time.Now()
			got, observed, err := pollLiveIntegrationCount(
				outerCtx, pollBudget, 5*time.Millisecond, 3,
				func(qCtx context.Context) (int64, error) {
					attempts++
					<-qCtx.Done()
					return 1, nil
				},
			)
			elapsed := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("pollLiveIntegrationCount error = %v, want context.DeadlineExceeded", err)
			}
			if got != 1 || !observed || attempts != 1 {
				t.Fatalf("got=%d observed=%v attempts=%d, want got=1 observed=true attempts=1",
					got, observed, attempts)
			}
			if elapsed != pollBudget {
				t.Fatalf("pollLiveIntegrationCount took %v, want %v budget", elapsed, pollBudget)
			}
			if outerCtx.Err() != nil {
				t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
			}
		})
	})

	t.Run("matching count after context cancellation is rejected", func(t *testing.T) {
		outerCtx, outerCancel := context.WithCancel(context.Background())
		defer outerCancel()

		attempts := 0
		got, observed, err := pollLiveIntegrationCount(
			outerCtx, time.Minute, 5*time.Millisecond, 3,
			func(context.Context) (int64, error) {
				attempts++
				outerCancel()
				return 3, nil
			},
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("pollLiveIntegrationCount error = %v, want context.Canceled", err)
		}
		if got != 3 || !observed || attempts != 1 {
			t.Fatalf("got=%d observed=%v attempts=%d, want got=3 observed=true attempts=1",
				got, observed, attempts)
		}
	})

	t.Run("matching count after deadline expiry is rejected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), time.Second)
			defer outerCancel()

			const pollBudget = 25 * time.Millisecond
			attempts := 0
			start := time.Now()
			got, observed, err := pollLiveIntegrationCount(
				outerCtx, pollBudget, 5*time.Millisecond, 3,
				func(qCtx context.Context) (int64, error) {
					attempts++
					<-qCtx.Done()
					return 3, nil
				},
			)
			elapsed := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("pollLiveIntegrationCount error = %v, want context.DeadlineExceeded", err)
			}
			if got != 3 || !observed || attempts != 1 {
				t.Fatalf("got=%d observed=%v attempts=%d, want got=3 observed=true attempts=1",
					got, observed, attempts)
			}
			if elapsed != pollBudget {
				t.Fatalf("pollLiveIntegrationCount took %v, want %v budget", elapsed, pollBudget)
			}
		})
	})

	t.Run("parent context canceled while waiting aborts poll", func(t *testing.T) {
		outerCtx, outerCancel := context.WithCancel(context.Background())
		defer outerCancel()

		attempts := 0
		start := time.Now()
		got, observed, err := pollLiveIntegrationCount(
			outerCtx, time.Minute, 5*time.Second, 3,
			func(context.Context) (int64, error) {
				attempts++
				outerCancel()
				return 1, nil
			},
		)
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("pollLiveIntegrationCount error = %v, want context.Canceled", err)
		}
		if got != 1 || !observed || attempts != 1 {
			t.Fatalf("got=%d observed=%v attempts=%d, want got=1 observed=true attempts=1",
				got, observed, attempts)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("pollLiveIntegrationCount took %v after cancel, want < 500ms", elapsed)
		}
	})

	t.Run("preserves shorter outer context deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const outerBudget = 25 * time.Millisecond
			outerCtx, outerCancel := context.WithTimeout(context.Background(), outerBudget)
			defer outerCancel()
			outerDeadline, _ := outerCtx.Deadline()

			var observedDeadline time.Time
			start := time.Now()
			got, observed, err := pollLiveIntegrationCount(
				outerCtx, 2*time.Minute, 5*time.Second, 3,
				func(qCtx context.Context) (int64, error) {
					dl, ok := qCtx.Deadline()
					if !ok {
						return 0, errors.New("query context missing deadline")
					}
					observedDeadline = dl
					<-qCtx.Done()
					return 0, qCtx.Err()
				},
			)
			elapsed := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("pollLiveIntegrationCount error = %v, want context.DeadlineExceeded", err)
			}
			if got != 0 || observed {
				t.Fatalf("got=%d observed=%v, want got=0 observed=false", got, observed)
			}
			if !observedDeadline.Equal(outerDeadline) {
				t.Fatalf("observed deadline = %v, want outer deadline %v", observedDeadline, outerDeadline)
			}
			if elapsed != outerBudget {
				t.Fatalf("pollLiveIntegrationCount took %v, want %v outer deadline", elapsed, outerBudget)
			}
		})
	})

	t.Run("fails immediately on overshoot", func(t *testing.T) {
		attempts := 0
		got, observed, err := pollLiveIntegrationCount(
			context.Background(), time.Second, time.Second, 2,
			func(context.Context) (int64, error) {
				attempts++
				return 3, nil
			},
		)
		if err == nil || got != 3 || !observed || attempts != 1 {
			t.Fatalf("got=%d observed=%v attempts=%d err=%v, want got=3 observed=true attempts=1 non-nil err",
				got, observed, attempts, err)
		}
	})

	t.Run("propagates first query error with observed false and no misleading zero", func(t *testing.T) {
		sentinel := errors.New("query failed")
		attempts := 0
		got, observed, err := pollLiveIntegrationCount(
			context.Background(), time.Second, time.Second, 2,
			func(context.Context) (int64, error) {
				attempts++
				return 0, sentinel
			},
		)
		if !errors.Is(err, sentinel) || got != 0 || observed || attempts != 1 {
			t.Fatalf("got=%d observed=%v attempts=%d err=%v, want got=0 observed=false attempts=1 sentinel",
				got, observed, attempts, err)
		}
		msg := formatLiveCountPollError("otel_spans rows", 2, true, got, observed, err)
		if strings.Contains(msg, "= 0") {
			t.Fatalf("first-query failure message %q should not print misleading '= 0'", msg)
		}
		if !strings.Contains(msg, "no count observed") || !strings.Contains(msg, sentinel.Error()) {
			t.Fatalf("first-query failure message = %q, want 'no count observed' and sentinel", msg)
		}
	})

	t.Run("formats observed zero count accurately", func(t *testing.T) {
		msg := formatLiveCountPollError("otel_spans rows", 2, true, 0, true, context.DeadlineExceeded)
		if !strings.Contains(msg, "= 0 (want 2)") {
			t.Fatalf("observed-zero message = %q, want '= 0 (want 2)'", msg)
		}
	})

	t.Run("non-positive poll intervals do not block and honor cancel and deadline", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			interval time.Duration
		}{
			{name: "zero", interval: 0},
			{name: "negative", interval: -10 * time.Millisecond},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					start := time.Now()
					if err := waitLiveIntegrationPollUntil(
						context.Background(), tc.interval, start.Add(time.Minute),
					); err != nil {
						t.Fatalf("waitLiveIntegrationPollUntil(%v) = %v, want nil", tc.interval, err)
					}
					if elapsed := time.Since(start); elapsed != 0 {
						t.Fatalf("waitLiveIntegrationPollUntil(%v) took %v, want 0", tc.interval, elapsed)
					}

					canceledCtx, cancel := context.WithCancel(context.Background())
					cancel()
					if err := waitLiveIntegrationPollUntil(
						canceledCtx, tc.interval, start.Add(time.Minute),
					); !errors.Is(err, context.Canceled) {
						t.Fatalf(
							"waitLiveIntegrationPollUntil(canceled, %v) = %v, want context.Canceled",
							tc.interval, err,
						)
					}

					if err := waitLiveIntegrationPollUntil(
						context.Background(), tc.interval, start.Add(-time.Millisecond),
					); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf(
							"waitLiveIntegrationPollUntil(expired, %v) = %v, want context.DeadlineExceeded",
							tc.interval, err,
						)
					}

					attempts := 0
					got, observed, err := pollLiveIntegrationCount(
						context.Background(), time.Minute, tc.interval, 3,
						func(context.Context) (int64, error) {
							attempts++
							if attempts == 1 {
								return 1, nil
							}
							if attempts > 2 {
								return 0, fmt.Errorf("unexpected poll attempt %d", attempts)
							}
							return 3, nil
						},
					)
					if err != nil || got != 3 || !observed || attempts != 2 {
						t.Fatalf(
							"pollLiveIntegrationCount(%v) = (%d, %v, %v) attempts=%d, want (3, true, nil) attempts=2",
							tc.interval, got, observed, err, attempts,
						)
					}
					if elapsed := time.Since(start); elapsed != 0 {
						t.Fatalf("pollLiveIntegrationCount(%v) took %v, want 0", tc.interval, elapsed)
					}

					const pollBudget = 25 * time.Millisecond
					budgetStart := time.Now()
					budgetAttempts := 0
					got, observed, err = pollLiveIntegrationCount(
						context.Background(), pollBudget, tc.interval, 3,
						func(qCtx context.Context) (int64, error) {
							budgetAttempts++
							if budgetAttempts == 1 {
								return 1, nil
							}
							<-qCtx.Done()
							return 0, qCtx.Err()
						},
					)
					if !errors.Is(err, context.DeadlineExceeded) || got != 1 || !observed || budgetAttempts != 2 {
						t.Fatalf(
							"budget poll(%v) = (%d, %v, %v) attempts=%d, want (1, true, DeadlineExceeded) attempts=2",
							tc.interval, got, observed, err, budgetAttempts,
						)
					}
					if elapsed := time.Since(budgetStart); elapsed != pollBudget {
						t.Fatalf("budget poll(%v) took %v, want %v", tc.interval, elapsed, pollBudget)
					}
				})
			})
		}
	})
}

func TestPollLiveIntegrationMinCountCapsContextDeadline(t *testing.T) {
	t.Run("caps query context deadline and accepts count above want", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer outerCancel()
			outerDeadline, _ := outerCtx.Deadline()

			const pollBudget = 120 * time.Millisecond
			start := time.Now()
			attempts := 0
			var observedDeadline time.Time
			got, observed, err := pollLiveIntegrationMinCount(
				outerCtx, pollBudget, 5*time.Millisecond, 1,
				func(qCtx context.Context) (int64, error) {
					attempts++
					dl, ok := qCtx.Deadline()
					if !ok {
						return 0, errors.New("query context missing deadline")
					}
					observedDeadline = dl
					if attempts == 1 {
						return 0, nil
					}
					return 4, nil
				},
			)
			if err != nil {
				t.Fatalf("pollLiveIntegrationMinCount error = %v, want nil", err)
			}
			if got != 4 || !observed || attempts != 2 {
				t.Fatalf("got=%d observed=%v attempts=%d, want got=4 observed=true attempts=2",
					got, observed, attempts)
			}
			if !observedDeadline.Before(outerDeadline) {
				t.Fatalf("observed deadline %v not capped before outer deadline %v", observedDeadline, outerDeadline)
			}
			if wantDeadline := start.Add(pollBudget); !observedDeadline.Equal(wantDeadline) {
				t.Fatalf("observed deadline %v != %v (capped to %v budget)", observedDeadline, wantDeadline, pollBudget)
			}
		})
	})

	t.Run("aborts in-flight query when polling budget expires", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			outerCtx, outerCancel := context.WithTimeout(context.Background(), time.Second)
			defer outerCancel()

			const pollBudget = 40 * time.Millisecond
			attempts := 0
			start := time.Now()
			got, observed, err := pollLiveIntegrationMinCount(
				outerCtx, pollBudget, 5*time.Millisecond, 2,
				func(qCtx context.Context) (int64, error) {
					attempts++
					if attempts == 1 {
						return 1, nil
					}
					<-qCtx.Done()
					return 0, qCtx.Err()
				},
			)
			elapsed := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("pollLiveIntegrationMinCount error = %v, want context.DeadlineExceeded", err)
			}
			if got != 1 || !observed || attempts != 2 {
				t.Fatalf("got=%d observed=%v attempts=%d, want got=1 observed=true attempts=2",
					got, observed, attempts)
			}
			if elapsed != pollBudget {
				t.Fatalf("pollLiveIntegrationMinCount took %v, want %v budget", elapsed, pollBudget)
			}
			msg := formatLiveCountPollError("otel_spans count", 2, false, got, observed, err)
			if !strings.Contains(msg, "= 1 (want >= 2)") {
				t.Fatalf("message = %q, want '= 1 (want >= 2)'", msg)
			}
		})
	})

	t.Run("matching count returned after cancellation is rejected", func(t *testing.T) {
		outerCtx, outerCancel := context.WithCancel(context.Background())
		defer outerCancel()

		got, observed, err := pollLiveIntegrationMinCount(
			outerCtx, time.Minute, 5*time.Millisecond, 1,
			func(context.Context) (int64, error) {
				outerCancel()
				return 5, nil
			},
		)
		if !errors.Is(err, context.Canceled) || got != 5 || !observed {
			t.Fatalf("got=%d observed=%v err=%v, want got=5 observed=true context.Canceled",
				got, observed, err)
		}
	})

	t.Run("first query error formats without misleading zero", func(t *testing.T) {
		sentinel := errors.New("backend unavailable")
		got, observed, err := pollLiveIntegrationMinCount(
			context.Background(), time.Second, 5*time.Millisecond, 1,
			func(context.Context) (int64, error) {
				return 0, sentinel
			},
		)
		if !errors.Is(err, sentinel) || got != 0 || observed {
			t.Fatalf("got=%d observed=%v err=%v, want got=0 observed=false sentinel", got, observed, err)
		}
		msg := formatLiveCountPollError("otel_spans count", 1, false, got, observed, err)
		if strings.Contains(msg, "= 0") || !strings.Contains(msg, "no count observed") {
			t.Fatalf("message = %q, want 'no count observed' without '= 0'", msg)
		}
	})
}

func TestIntegrationOffloadLiveShutdownsBounded(t *testing.T) {
	raw, err := os.ReadFile("integration_offload_live_test.go")
	if err != nil {
		t.Fatalf("read integration_offload_live_test.go: %v", err)
	}
	src := string(raw)
	if err := checkIntegrationOffloadLiveShutdownsSource(src); err != nil {
		t.Fatalf("checkIntegrationOffloadLiveShutdownsSource failed: %v", err)
	}

	tracesDeferBody := "if err := shutdownLiveIntegrationWithTimeout(" +
		"liveIntegrationShutdownTimeout, traces.shutdown); err != nil {\n" +
		"\t\t\tt.Errorf(\"traces.shutdown: %v\", err)\n\t\t}"
	logsDeferBody := "if err := shutdownLiveIntegrationWithTimeout(" +
		"liveIntegrationShutdownTimeout, logs.shutdown); err != nil {\n" +
		"\t\t\tt.Errorf(\"logs.shutdown: %v\", err)\n\t\t}"

	cases := []struct {
		name      string
		old       string
		new       string
		appendSrc string
		wantErr   string
	}{
		{
			name:    "rejects unbounded traces.shutdown(context.Background())",
			old:     tracesDeferBody,
			new:     "_ = traces.shutdown(context.Background())",
			wantErr: "unbounded shutdown",
		},
		{
			name:    "rejects unbounded logs.shutdown(context.TODO())",
			old:     logsDeferBody,
			new:     "_ = logs.shutdown(context.TODO())",
			wantErr: "unbounded shutdown",
		},
		{
			name:    "rejects discarded shutdownLiveIntegrationWithTimeout error",
			old:     tracesDeferBody,
			new:     "_ = shutdownLiveIntegrationWithTimeout(liveIntegrationShutdownTimeout, traces.shutdown)",
			wantErr: "discarded shutdownLiveIntegrationWithTimeout error",
		},
		{
			name:    "rejects suppressed error inside deferred bounded shutdown",
			old:     "t.Errorf(\"logs.shutdown: %v\", err)",
			new:     "_ = err",
			wantErr: "expected deferred bounded shutdown reporting errors for logs.shutdown",
		},
		{
			name:    "rejects non-testing logger.Error instead of t.Errorf",
			old:     "t.Errorf(\"logs.shutdown: %v\", err)",
			new:     "logger.Error(\"logs.shutdown\", err)",
			wantErr: "expected deferred bounded shutdown reporting errors for logs.shutdown",
		},
		{
			name: "rejects unbounded shutdown in helper function",
			appendSrc: "\nfunc helperCleanup(traces interface{ shutdown(context.Context) error }) {\n" +
				"\t_ = traces.shutdown(context.Background())\n}\n",
			wantErr: "unbounded shutdown",
		},
		{
			name: "rejects deferred Shutdown call dropping return error",
			appendSrc: "\nfunc helperDeferredShutdown(" +
				"ctx context.Context, x interface{ Shutdown(context.Context) error }) {\n" +
				"\tdefer x.Shutdown(ctx)\n}\n",
			wantErr: "deferred Shutdown discards return error",
		},
		{
			name: "rejects deferred shutdown call dropping return error",
			appendSrc: "\nfunc helperDeferredLowerShutdown(" +
				"ctx context.Context, x interface{ shutdown(context.Context) error }) {\n" +
				"\tdefer x.shutdown(ctx)\n}\n",
			wantErr: "deferred shutdown discards return error",
		},
		{
			name: "rejects deferred shutdownLiveIntegrationWithTimeout dropping return error",
			appendSrc: "\nfunc helperDeferredBounded(x interface{ shutdown(context.Context) error }) {\n" +
				"\tdefer shutdownLiveIntegrationWithTimeout(liveIntegrationShutdownTimeout, x.shutdown)\n}\n",
			wantErr: "deferred shutdownLiveIntegrationWithTimeout discards return error",
		},
		{
			name: "rejects inverted shutdown error condition",
			old: "if err := shutdownLiveIntegrationWithTimeout(" +
				"liveIntegrationShutdownTimeout, traces.shutdown); err != nil",
			new: "if err := shutdownLiveIntegrationWithTimeout(" +
				"liveIntegrationShutdownTimeout, traces.shutdown); err == nil",
			wantErr: "invalid traces.shutdown error condition",
		},
		{
			name: "rejects wrong-variable shutdown error condition",
			old: "if err := shutdownLiveIntegrationWithTimeout(" +
				"liveIntegrationShutdownTimeout, traces.shutdown); err != nil",
			new: "if err := shutdownLiveIntegrationWithTimeout(" +
				"liveIntegrationShutdownTimeout, traces.shutdown); otherErr != nil",
			wantErr: "invalid traces.shutdown error condition",
		},
		{
			name: "rejects non-nil RHS shutdown error condition",
			old: "if err := shutdownLiveIntegrationWithTimeout(" +
				"liveIntegrationShutdownTimeout, traces.shutdown); err != nil",
			new: "if err := shutdownLiveIntegrationWithTimeout(" +
				"liveIntegrationShutdownTimeout, traces.shutdown); err != otherErr",
			wantErr: "invalid traces.shutdown error condition",
		},
		{
			name: "rejects separate-assignment inverted shutdown error condition",
			old:  tracesDeferBody,
			new: "err := shutdownLiveIntegrationWithTimeout(" +
				"liveIntegrationShutdownTimeout, traces.shutdown)\n" +
				"\t\tif err == nil {\n\t\t\tt.Errorf(\"traces.shutdown: %v\", err)\n\t\t}",
			wantErr: "invalid traces.shutdown error condition",
		},
		{
			name: "rejects separate-assignment discarded error before check",
			old:  tracesDeferBody,
			new: "err := shutdownLiveIntegrationWithTimeout(" +
				"liveIntegrationShutdownTimeout, traces.shutdown)\n" +
				"\t\t_ = err\n" +
				"\t\tif err != nil {\n\t\t\tt.Errorf(\"traces.shutdown: %v\", err)\n\t\t}",
			wantErr: "expected deferred bounded shutdown reporting errors for traces.shutdown",
		},
		{
			name: "rejects init-form discarded error alongside reporting",
			old:  tracesDeferBody,
			new: "if err := shutdownLiveIntegrationWithTimeout(" +
				"liveIntegrationShutdownTimeout, traces.shutdown); err != nil {\n" +
				"\t\t\t_ = err\n\t\t\tt.Errorf(\"traces.shutdown: %v\", err)\n\t\t}",
			wantErr: "expected deferred bounded shutdown reporting errors for traces.shutdown",
		},
		{
			name: "rejects separate-assignment overwritten by if-init assign before check",
			old:  tracesDeferBody,
			new: "err := shutdownLiveIntegrationWithTimeout(" +
				"liveIntegrationShutdownTimeout, traces.shutdown)\n" +
				"\t\tif err = otherOp(); err == nil {\n" +
				"\t\t\tt.Errorf(\"otherOp: %v\", err)\n\t\t}\n" +
				"\t\tif err != nil {\n\t\t\tt.Errorf(\"traces.shutdown: %v\", err)\n\t\t}",
			wantErr: "expected deferred bounded shutdown reporting errors for traces.shutdown",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mutated string
			if tc.appendSrc != "" {
				mutated = src + tc.appendSrc
			} else {
				if !strings.Contains(src, tc.old) {
					t.Fatalf("source missing expected snippet %q", tc.old)
				}
				mutated = strings.Replace(src, tc.old, tc.new, 1)
			}
			err := checkIntegrationOffloadLiveShutdownsSource(mutated)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}

	t.Run("accepts parenthesized reversed and operand-parenthesized error conditions", func(t *testing.T) {
		oldTraces := "if err := shutdownLiveIntegrationWithTimeout(" +
			"liveIntegrationShutdownTimeout, traces.shutdown); err != nil"
		replTraces := "if err := shutdownLiveIntegrationWithTimeout(" +
			"liveIntegrationShutdownTimeout, traces.shutdown); (nil) != (err)"
		oldLogs := "if err := shutdownLiveIntegrationWithTimeout(" +
			"liveIntegrationShutdownTimeout, logs.shutdown); err != nil"
		replLogs := "if err := shutdownLiveIntegrationWithTimeout(" +
			"liveIntegrationShutdownTimeout, logs.shutdown); ((err)) != (nil)"
		if !strings.Contains(src, oldTraces) || !strings.Contains(src, oldLogs) {
			t.Fatalf("source missing expected shutdown snippets")
		}
		mutated := strings.Replace(src, oldTraces, replTraces, 1)
		mutated = strings.Replace(mutated, oldLogs, replLogs, 1)
		if err := checkIntegrationOffloadLiveShutdownsSource(mutated); err != nil {
			t.Fatalf("checkIntegrationOffloadLiveShutdownsSource failed on parenthesized conds: %v", err)
		}
	})

	t.Run("accepts separate-assignment followed by unrelated err checks", func(t *testing.T) {
		if !strings.Contains(src, tracesDeferBody) {
			t.Fatalf("source missing expected snippet %q", tracesDeferBody)
		}
		repl := "err := shutdownLiveIntegrationWithTimeout(" +
			"liveIntegrationShutdownTimeout, traces.shutdown)\n" +
			"\t\tif err := otherOp(); err == nil {\n" +
			"\t\t\tt.Errorf(\"otherOp before: %v\", err)\n\t\t}\n" +
			"\t\tif err != nil {\n\t\t\tt.Errorf(\"traces.shutdown: %v\", err)\n\t\t}\n" +
			"\t\tif err := otherOp(); err == nil {\n" +
			"\t\t\tt.Errorf(\"otherOp after: %v\", err)\n\t\t}\n" +
			"\t\tif err == nil {\n\t\t\tt.Errorf(\"reused err after: %v\", err)\n\t\t}"
		mutated := strings.Replace(src, tracesDeferBody, repl, 1)
		if err := checkIntegrationOffloadLiveShutdownsSource(mutated); err != nil {
			t.Fatalf("checkIntegrationOffloadLiveShutdownsSource failed on separate-assignment: %v", err)
		}
	})

	t.Run("isErrNonNilCond operand unwrapping and defensive name guards", func(t *testing.T) {
		condCases := []struct {
			name  string
			expr  string
			ident string
			want  bool
		}{
			{name: "parenthesized_operands_reversed", expr: "(nil) != (shutErr)", ident: "shutErr", want: true},
			{name: "double_parenthesized_lhs", expr: "((err)) != (nil)", ident: "err", want: true},
			{name: "empty_name_guard", expr: "err != nil", ident: "", want: false},
			{name: "blank_ident_guard_lhs", expr: "_ != nil", ident: "_", want: false},
			{name: "blank_ident_guard_rhs", expr: "nil != _", ident: "_", want: false},
			{name: "nil_name_guard", expr: "nil != nil", ident: "nil", want: false},
			{name: "inverted_eq_rejected", expr: "err == nil", ident: "err", want: false},
		}
		for _, tc := range condCases {
			t.Run(tc.name, func(t *testing.T) {
				expr, parseErr := parser.ParseExpr(tc.expr)
				if parseErr != nil {
					t.Fatalf("parser.ParseExpr(%q): %v", tc.expr, parseErr)
				}
				if got := isErrNonNilCond(expr, tc.ident); got != tc.want {
					t.Fatalf("isErrNonNilCond(%q, %q) = %v, want %v", tc.expr, tc.ident, got, tc.want)
				}
			})
		}
	})
}

func checkIntegrationSchemaGoldenLiveShutdownsSource(src string) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "integration_schema_golden_live_test.go", src, parser.AllErrors)
	if err != nil {
		return fmt.Errorf("parse integration_schema_golden_live_test.go: %w", err)
	}

	var (
		problems        []string
		checkedShutdown = make(map[string]int)
		isUnboundedCtx  = func(expr ast.Expr) bool {
			call, ok := expr.(*ast.CallExpr)
			if !ok {
				return false
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return false
			}
			pkg, ok := sel.X.(*ast.Ident)
			return ok && pkg.Name == "context" && (sel.Sel.Name == "Background" || sel.Sel.Name == "TODO")
		}
		shutdownCallReceiver = func(call *ast.CallExpr) (string, string, bool) {
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "shutdown" && sel.Sel.Name != "Shutdown") {
				return "", "", false
			}
			recv := ""
			if id, ok := sel.X.(*ast.Ident); ok {
				recv = id.Name
			}
			return recv, sel.Sel.Name, true
		}
	)

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				if _, name, ok := shutdownCallReceiver(node); ok && len(node.Args) > 0 && isUnboundedCtx(node.Args[0]) {
					problems = append(problems, fmt.Sprintf(
						"unbounded %s context at %s", name, fset.Position(node.Pos()),
					))
				}
			case *ast.AssignStmt:
				for i, rhs := range node.Rhs {
					call, ok := rhs.(*ast.CallExpr)
					if !ok {
						continue
					}
					if _, name, ok := shutdownCallReceiver(call); ok {
						if i < len(node.Lhs) {
							if lhs, ok := node.Lhs[i].(*ast.Ident); ok && lhs.Name == "_" {
								problems = append(problems, fmt.Sprintf(
									"discarded %s error at %s", name, fset.Position(node.Pos()),
								))
							}
						}
					}
				}
			case *ast.ExprStmt:
				if call, ok := node.X.(*ast.CallExpr); ok {
					if _, name, ok := shutdownCallReceiver(call); ok {
						problems = append(problems, fmt.Sprintf(
							"ignored %s error at %s", name, fset.Position(node.Pos()),
						))
					}
				}
			case *ast.DeferStmt:
				if node.Call != nil {
					if _, name, ok := shutdownCallReceiver(node.Call); ok {
						problems = append(problems, fmt.Sprintf(
							"deferred %s discards return error at %s", name, fset.Position(node.Pos()),
						))
					}
				}
			case *ast.IfStmt:
				assign, ok := node.Init.(*ast.AssignStmt)
				if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
					return true
				}
				lhs, ok := assign.Lhs[0].(*ast.Ident)
				if !ok || lhs.Name == "_" {
					return true
				}
				call, ok := assign.Rhs[0].(*ast.CallExpr)
				if !ok {
					return true
				}
				recv, _, ok := shutdownCallReceiver(call)
				if !ok || recv == "" {
					return true
				}
				if !isErrNonNilCond(node.Cond, lhs.Name) {
					problems = append(problems, fmt.Sprintf(
						"invalid %s.shutdown error condition at %s", recv, fset.Position(node.Pos()),
					))
					return true
				}
				errReported := false
				ast.Inspect(node.Body, func(bn ast.Node) bool {
					c, ok := bn.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := c.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					tRecv, ok := sel.X.(*ast.Ident)
					if !ok || (tRecv.Name != "t" && tRecv.Name != "tb") {
						return true
					}
					switch sel.Sel.Name {
					case "Errorf", "Error", "Fatalf", "Fatal":
						for _, arg := range c.Args {
							if id, ok := arg.(*ast.Ident); ok && id.Name == lhs.Name {
								errReported = true
							}
						}
					}
					return true
				})
				if errReported {
					checkedShutdown[recv]++
				} else {
					problems = append(problems, fmt.Sprintf(
						"unchecked %s.shutdown error at %s", recv, fset.Position(node.Pos()),
					))
				}
			}
			return true
		})
	}

	for _, want := range []string{"traces", "logs", "metrics"} {
		if checkedShutdown[want] < 2 {
			problems = append(problems, fmt.Sprintf(
				"expected >= 2 error-reporting %s.shutdown checks, got %d", want, checkedShutdown[want],
			))
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func TestIntegrationSchemaGoldenLiveShutdownsChecked(t *testing.T) {
	raw, err := os.ReadFile("integration_schema_golden_live_test.go")
	if err != nil {
		t.Fatalf("read integration_schema_golden_live_test.go: %v", err)
	}
	src := string(raw)
	if err := checkIntegrationSchemaGoldenLiveShutdownsSource(src); err != nil {
		t.Fatalf("checkIntegrationSchemaGoldenLiveShutdownsSource failed: %v", err)
	}

	cases := []struct {
		name    string
		old     string
		new     string
		wantErr string
	}{
		{
			name: "rejects discarded traces.shutdown error",
			old: "if shutErr := traces.shutdown(shutCtx); shutErr != nil {\n" +
				"\t\t\t\tt.Errorf(\"traces shutdown: %v\", shutErr)\n\t\t\t}",
			new:     "_ = traces.shutdown(shutCtx)",
			wantErr: "discarded shutdown error",
		},
		{
			name: "rejects discarded logs.shutdown error",
			old: "if shutErr := logs.shutdown(shutCtx); shutErr != nil {\n" +
				"\t\t\tt.Errorf(\"logs shutdown: %v\", shutErr)\n\t\t}",
			new:     "_ = logs.shutdown(shutCtx)",
			wantErr: "discarded shutdown error",
		},
		{
			name: "rejects discarded metrics.shutdown error",
			old: "if shutErr := metrics.shutdown(shutCtx); shutErr != nil {\n" +
				"\t\t\tt.Errorf(\"metrics shutdown: %v\", shutErr)\n\t\t}",
			new:     "_ = metrics.shutdown(shutCtx)",
			wantErr: "discarded shutdown error",
		},
		{
			name: "rejects bare metrics.shutdown expression statement",
			old: "if shutErr := metrics.shutdown(shutCtx); shutErr != nil {\n" +
				"\t\t\tt.Errorf(\"metrics shutdown: %v\", shutErr)\n\t\t}",
			new:     "metrics.shutdown(shutCtx)",
			wantErr: "ignored shutdown error",
		},
		{
			name: "rejects deferred logs.shutdown discarding error",
			old: "if shutErr := logs.shutdown(shutCtx); shutErr != nil {\n" +
				"\t\t\tt.Errorf(\"logs shutdown: %v\", shutErr)\n\t\t}",
			new:     "defer logs.shutdown(shutCtx)",
			wantErr: "deferred shutdown discards return error",
		},
		{
			name:    "rejects non-reporting shutdown check body",
			old:     "t.Errorf(\"traces shutdown: %v\", shutErr)",
			new:     "_ = shutErr",
			wantErr: "unchecked traces.shutdown error",
		},
		{
			name:    "rejects inverted shutdown error condition",
			old:     "if shutErr := traces.shutdown(shutCtx); shutErr != nil",
			new:     "if shutErr := traces.shutdown(shutCtx); shutErr == nil",
			wantErr: "invalid traces.shutdown error condition",
		},
		{
			name:    "rejects wrong-variable shutdown error condition",
			old:     "if shutErr := traces.shutdown(shutCtx); shutErr != nil",
			new:     "if shutErr := traces.shutdown(shutCtx); runErr != nil",
			wantErr: "invalid traces.shutdown error condition",
		},
		{
			name:    "rejects non-nil RHS shutdown error condition",
			old:     "if shutErr := traces.shutdown(shutCtx); shutErr != nil",
			new:     "if shutErr := traces.shutdown(shutCtx); shutErr != runErr",
			wantErr: "invalid traces.shutdown error condition",
		},
		{
			name:    "rejects unbounded context.Background shutdown",
			old:     "traces.shutdown(shutCtx)",
			new:     "traces.shutdown(context.Background())",
			wantErr: "unbounded shutdown context",
		},
		{
			name:    "rejects unbounded context.TODO shutdown",
			old:     "logs.shutdown(shutCtx)",
			new:     "logs.shutdown(context.TODO())",
			wantErr: "unbounded shutdown context",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(src, tc.old) {
				t.Fatalf("source missing expected snippet %q", tc.old)
			}
			mutated := strings.Replace(src, tc.old, tc.new, 1)
			err := checkIntegrationSchemaGoldenLiveShutdownsSource(mutated)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}

	t.Run("accepts parenthesized reversed shutdown error condition", func(t *testing.T) {
		old := "if shutErr := traces.shutdown(shutCtx); shutErr != nil"
		repl := "if shutErr := traces.shutdown(shutCtx); (nil != shutErr)"
		if !strings.Contains(src, old) {
			t.Fatalf("source missing expected snippet %q", old)
		}
		mutated := strings.Replace(src, old, repl, 1)
		if err := checkIntegrationSchemaGoldenLiveShutdownsSource(mutated); err != nil {
			t.Fatalf("checkIntegrationSchemaGoldenLiveShutdownsSource failed on parenthesized reversed cond: %v", err)
		}
	})
}
