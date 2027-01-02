// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"errors"
	"io/fs"
	"net"
	"net/url"
	"os"
	"reflect"
	"strings"

	"cloud.google.com/go/auth"
	"github.com/googleapis/gax-go/v2/apierror"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"google.golang.org/api/googleapi"
	"google.golang.org/grpc/status"
)

var (
	errSplitTruncated = errors.New("error unwrap tree truncated")
	errTypedNilLeaf   = errors.New("")
)

func isNilError(err error) bool {
	if err == nil {
		return true
	}
	rv := reflect.ValueOf(err)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

func safeErrorString(err error) (msg string, ok bool) {
	if isNilError(err) {
		return "", false
	}
	defer func() {
		if recover() != nil {
			msg = ""
			ok = false
		}
	}()
	return err.Error(), true
}

func safeUnwrapSingle(u interface{ Unwrap() error }) (ok bool, child error) {
	defer func() {
		if recover() != nil {
			ok = false
			child = nil
		}
	}()
	return true, u.Unwrap()
}

func safeUnwrapMulti(u interface{ Unwrap() []error }) (ok bool, children []error) {
	defer func() {
		if recover() != nil {
			ok = false
			children = nil
		}
	}()
	return true, u.Unwrap()
}

func safeNetTimeout(ne net.Error) (timeout bool) {
	defer func() {
		if recover() != nil {
			timeout = false
		}
	}()
	return ne.Timeout()
}

func safeTemporary(t interface{ Temporary() bool }) (temp bool) {
	defer func() {
		if recover() != nil {
			temp = false
		}
	}()
	return t.Temporary()
}

func walkSafeErrorTree(err error, visit func(error) bool) bool {
	const (
		maxDepth = 32
		maxNodes = 256
	)
	visited := 0
	var walk func(cur error, depth int) bool
	walk = func(cur error, depth int) bool {
		if isNilError(cur) || depth >= maxDepth || visited >= maxNodes {
			return false
		}
		visited++
		if visit(cur) {
			return true
		}
		if multi, ok := cur.(interface{ Unwrap() []error }); ok {
			if unwrapOK, children := safeUnwrapMulti(multi); unwrapOK {
				for _, child := range children {
					if walk(child, depth+1) {
						return true
					}
				}
			}
		}
		if single, ok := cur.(interface{ Unwrap() error }); ok {
			if unwrapOK, child := safeUnwrapSingle(single); unwrapOK {
				if walk(child, depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(err, 0)
}

func tryErrorsAs[T error](err error, target *T) (matched, panicked bool) {
	defer func() {
		if recover() != nil {
			matched = false
			panicked = true
		}
	}()
	return errors.As(err, target), false
}

func safeErrorsAs[T error](err error, target *T) bool {
	if isNilError(err) {
		return false
	}
	matched, panicked := tryErrorsAs(err, target)
	if !panicked {
		return matched
	}
	for _, branch := range SplitJoinedErrors(err) {
		if ok, _ := tryErrorsAs(branch, target); ok {
			return true
		}
	}
	return walkSafeErrorTree(err, func(node error) bool {
		ok, _ := tryErrorsAs(node, target)
		return ok
	})
}

func tryErrorsIs(err, target error) (matched, panicked bool) {
	defer func() {
		if recover() != nil {
			matched = false
			panicked = true
		}
	}()
	return errors.Is(err, target), false
}

func safeErrorsIs(err, target error) bool {
	if isNilError(err) {
		return false
	}
	matched, panicked := tryErrorsIs(err, target)
	if !panicked {
		return matched
	}
	for _, branch := range SplitJoinedErrors(err) {
		if ok, _ := tryErrorsIs(branch, target); ok {
			return true
		}
	}
	return walkSafeErrorTree(err, func(node error) bool {
		ok, _ := tryErrorsIs(node, target)
		return ok
	})
}

func tryStatusFromError(err error) (st *status.Status, ok, panicked bool) {
	defer func() {
		if recover() != nil {
			st = nil
			ok = false
			panicked = true
		}
	}()
	st, ok = status.FromError(err)
	if !ok || st == nil {
		return nil, false, false
	}
	return st, true, false
}

func safeStatusFromError(err error) (*status.Status, bool) {
	if isNilError(err) {
		return nil, false
	}
	st, ok, panicked := tryStatusFromError(err)
	if !panicked {
		return st, ok
	}
	for _, branch := range SplitJoinedErrors(err) {
		if bst, bok, _ := tryStatusFromError(branch); bok {
			return bst, true
		}
	}
	var found *status.Status
	if walkSafeErrorTree(err, func(node error) bool {
		if bst, bok, _ := tryStatusFromError(node); bok {
			found = bst
			return true
		}
		return false
	}) {
		return found, true
	}
	return nil, false
}

func tryAPIErrorFromError(err error) (apiErr *apierror.APIError, ok, panicked bool) {
	defer func() {
		if recover() != nil {
			apiErr = nil
			ok = false
			panicked = true
		}
	}()
	apiErr, ok = apierror.FromError(err)
	if !ok || apiErr == nil {
		return nil, false, false
	}
	return apiErr, true, false
}

func safeAPIErrorFromError(err error) (*apierror.APIError, bool) {
	if isNilError(err) {
		return nil, false
	}
	apiErr, ok, panicked := tryAPIErrorFromError(err)
	if !panicked {
		return apiErr, ok
	}
	for _, branch := range SplitJoinedErrors(err) {
		if bErr, bok, _ := tryAPIErrorFromError(branch); bok {
			return bErr, true
		}
	}
	var found *apierror.APIError
	if walkSafeErrorTree(err, func(node error) bool {
		if bErr, bok, _ := tryAPIErrorFromError(node); bok {
			found = bErr
			return true
		}
		return false
	}) {
		return found, true
	}
	return nil, false
}

func safeGRPCStatus(w interface{ GRPCStatus() *status.Status }) (st *status.Status) {
	defer func() {
		if recover() != nil {
			st = nil
		}
	}()
	return w.GRPCStatus()
}

type isolatedPlainLeafError struct {
	msg string
}

func (e isolatedPlainLeafError) Error() string {
	return e.msg
}

type isolatedGRPCLeafError struct {
	msg string
	st  *status.Status
}

func (e isolatedGRPCLeafError) Error() string {
	return e.msg
}

func (e isolatedGRPCLeafError) GRPCStatus() *status.Status {
	return e.st
}

func isolateUnwrapPanickingError(cur error) error {
	msg, _ := safeErrorString(cur)
	if gw, ok := cur.(interface{ GRPCStatus() *status.Status }); ok {
		if st := safeGRPCStatus(gw); st != nil {
			return isolatedGRPCLeafError{msg: msg, st: st}
		}
	}
	return isolatedPlainLeafError{msg: msg}
}

type safeErrorWrapper struct {
	err error
}

func (w *safeErrorWrapper) Error() string {
	if msg, ok := safeErrorString(w.err); ok {
		return msg
	}
	return ""
}

func (w *safeErrorWrapper) Unwrap() error {
	return w.err
}

func sanitizeSplitBranch(err error) (bool, error) {
	if _, ok := safeErrorString(err); ok {
		return false, err
	}
	return true, &safeErrorWrapper{err: err}
}

type splitBranchRewrapper interface {
	RewrapSplitBranch(error) error
}

type splitBranchWrapper struct {
	prefix string
	suffix string
	err    error
}

func (w *splitBranchWrapper) Error() string {
	if msg, ok := safeErrorString(w.err); ok {
		return w.prefix + msg + w.suffix
	}
	return w.prefix + w.suffix
}

func (w *splitBranchWrapper) Unwrap() error {
	return w.err
}

type grpcSplitBranchWrapper struct {
	splitBranchWrapper
	st *status.Status
}

func (w *grpcSplitBranchWrapper) GRPCStatus() *status.Status {
	return w.st
}

type apiSplitBranchWrapper struct {
	splitBranchWrapper
	apiErr *apierror.APIError
}

func (w *apiSplitBranchWrapper) GRPCStatus() *status.Status {
	return w.apiErr.GRPCStatus()
}

func (w *apiSplitBranchWrapper) As(target any) bool {
	if dst, ok := target.(**apierror.APIError); ok && dst != nil {
		*dst = w.apiErr
		return true
	}
	return false
}

func splitWrapperAffixes(cur, child error) (prefix, suffix string) {
	full, ok := safeErrorString(cur)
	if !ok {
		return "", ""
	}
	childMsg, ok := safeErrorString(child)
	if !ok || childMsg == "" {
		return full, ""
	}
	if idx := strings.LastIndex(full, childMsg); idx >= 0 {
		return full[:idx], full[idx+len(childMsg):]
	}
	return full, ""
}

func multiWrapperPrefix(cur error, children []error, hasBranches bool) string {
	full, ok := safeErrorString(cur)
	if !ok || full == "" {
		return ""
	}
	remaining := full
	cursor := len(remaining)
	minIdx := len(remaining)
	matchedAny := false
	for i := len(children) - 1; i >= 0; i-- {
		childMsg, childOK := safeErrorString(children[i])
		if !childOK || childMsg == "" {
			continue
		}
		idx := strings.LastIndex(remaining[:cursor], childMsg)
		if idx >= 0 {
			remaining = remaining[:idx] + " " + remaining[idx+len(childMsg):]
			cursor = idx
			if idx < minIdx {
				minIdx = idx
			}
			matchedAny = true
			continue
		}
		if idx = strings.LastIndex(remaining, childMsg); idx >= 0 {
			remaining = remaining[:idx] + " " + remaining[idx+len(childMsg):]
			if idx < cursor {
				cursor = idx
			}
			if idx < minIdx {
				minIdx = idx
			}
			matchedAny = true
		}
	}
	if matchedAny && minIdx > 0 &&
		strings.Trim(remaining[:minIdx], ";:,|-/ \t\r\n") != "" &&
		strings.Trim(remaining[minIdx:], ";:,|-/ \t\r\n") == "" {
		return remaining[:minIdx]
	}
	trimmed := strings.TrimSpace(remaining)
	if strings.Trim(trimmed, ";:,|-/ \t\r\n") == "" {
		return ""
	}
	if strings.HasSuffix(trimmed, ":") {
		return trimmed + " "
	}
	if strings.TrimRight(full, " \t\r\n") != full {
		return trimmed + " "
	}
	if hasBranches {
		return trimmed + ": "
	}
	return trimmed
}

func safeRewrapSplitBranch(wrapper, child, branch error) (out error) {
	defer func() {
		if recover() != nil {
			out = branch
		}
	}()
	return rewrapSplitBranch(wrapper, child, branch)
}

func rewrapSplitBranch(wrapper, child, branch error) error {
	//nolint:errorlint // Direct node check preserves the exact outer single-child wrapper type when splitting an errors.Join subtree.
	switch w := wrapper.(type) {
	case splitBranchRewrapper:
		return w.RewrapSplitBranch(branch)
	case *url.Error:
		cp := *w
		cp.Err = branch
		return &cp
	case *fs.PathError:
		cp := *w
		cp.Err = branch
		return &cp
	case *os.SyscallError:
		cp := *w
		cp.Err = branch
		return &cp
	case *net.OpError:
		cp := *w
		cp.Err = branch
		return &cp
	case *auth.Error:
		cp := *w
		cp.Err = branch
		return &cp
	case *googleapi.Error:
		cp := *w
		cp.Wrap(branch)
		return &cp
	case *apierror.APIError:
		prefix, suffix := splitWrapperAffixes(wrapper, child)
		return &apiSplitBranchWrapper{
			splitBranchWrapper: splitBranchWrapper{
				prefix: prefix,
				suffix: suffix,
				err:    branch,
			},
			apiErr: w,
		}
	case interface{ GRPCStatus() *status.Status }:
		if st := safeGRPCStatus(w); st != nil {
			prefix, suffix := splitWrapperAffixes(wrapper, child)
			return &grpcSplitBranchWrapper{
				splitBranchWrapper: splitBranchWrapper{
					prefix: prefix,
					suffix: suffix,
					err:    branch,
				},
				st: st,
			}
		}
	}
	if rt := reflect.TypeOf(wrapper); rt != nil &&
		rt.PkgPath() == "go.opentelemetry.io/collector/consumer/consumererror" &&
		rt.Name() == "permanent" {
		return consumererror.NewPermanent(branch)
	}
	prefix, suffix := splitWrapperAffixes(wrapper, child)
	if prefix == "" && suffix == "" {
		return branch
	}
	return &splitBranchWrapper{
		prefix: prefix,
		suffix: suffix,
		err:    branch,
	}
}

// SplitJoinedErrors flattens errors.Join / Unwrap() []error trees into
// individual non-nil branches while preserving single-child outer wrappers
// (*url.Error, *fs.PathError, *os.SyscallError, *net.OpError, *auth.Error, and
// fmt.Errorf message prefixes) and multi-error outer wrapper messages. Typed-nil
// error pointers inside joins or wrapper tails are stripped or replaced so
// downstream errors.Is, errors.As, and Error calls never dereference them.
// Cyclic or oversized trees append a retryable sentinel branch so callers using
// transient-dominant classification fail open.
func SplitJoinedErrors(err error) []error {
	if isNilError(err) {
		return nil
	}
	const (
		maxDepth    = 32
		maxBranches = 64
		maxNodes    = 256
	)
	visited := 0
	leafCount := 0
	truncated := false

	var walk func(cur error, depth int) (branches []error, split bool)
	walk = func(cur error, depth int) ([]error, bool) {
		if isNilError(cur) {
			return nil, false
		}
		if depth >= maxDepth || visited >= maxNodes {
			truncated = true
			return nil, false
		}
		visited++

		if multi, ok := cur.(interface{ Unwrap() []error }); ok {
			unwrapOK, children := safeUnwrapMulti(multi)
			if !unwrapOK {
				if leafCount >= maxBranches {
					truncated = true
					return nil, false
				}
				leafCount++
				return []error{isolateUnwrapPanickingError(cur)}, true
			}
			if len(children) == 0 {
				if leafCount >= maxBranches {
					truncated = true
					return nil, false
				}
				leafCount++
				if changed, sanitized := sanitizeSplitBranch(cur); changed {
					return []error{sanitized}, true
				}
				return []error{cur}, false
			}
			var out []error
			for _, child := range children {
				if isNilError(child) {
					continue
				}
				if leafCount >= maxBranches {
					truncated = true
					break
				}
				sub, _ := walk(child, depth+1)
				out = append(out, sub...)
			}
			prefix := multiWrapperPrefix(cur, children, len(out) > 0)
			if len(out) == 0 {
				if prefix != "" {
					if leafCount >= maxBranches {
						truncated = true
						return nil, false
					}
					leafCount++
					return []error{&splitBranchWrapper{
						prefix: prefix,
						err:    errTypedNilLeaf,
					}}, true
				}
				return nil, true
			}
			if prefix != "" {
				wrapped := make([]error, 0, len(out))
				for _, branch := range out {
					wrapped = append(wrapped, &splitBranchWrapper{
						prefix: prefix,
						err:    branch,
					})
				}
				return wrapped, true
			}
			return out, true
		}

		if single, ok := cur.(interface{ Unwrap() error }); ok {
			unwrapOK, child := safeUnwrapSingle(single)
			if !unwrapOK {
				if leafCount >= maxBranches {
					truncated = true
					return nil, false
				}
				leafCount++
				return []error{isolateUnwrapPanickingError(cur)}, true
			}
			if isNilError(child) {
				needRewrap := child != nil
				if !needRewrap {
					_, ok := safeErrorString(cur)
					needRewrap = !ok
				}
				if needRewrap {
					if leafCount >= maxBranches {
						truncated = true
						return nil, false
					}
					leafCount++
					_, sanitized := sanitizeSplitBranch(safeRewrapSplitBranch(cur, child, errTypedNilLeaf))
					return []error{sanitized}, true
				}
			} else {
				sub, childSplit := walk(child, depth+1)
				if childSplit {
					if len(sub) == 0 {
						if leafCount >= maxBranches {
							truncated = true
							return nil, false
						}
						leafCount++
						_, sanitized := sanitizeSplitBranch(safeRewrapSplitBranch(cur, child, errTypedNilLeaf))
						return []error{sanitized}, true
					}
					wrapped := make([]error, 0, len(sub))
					for _, branch := range sub {
						_, sanitized := sanitizeSplitBranch(safeRewrapSplitBranch(cur, child, branch))
						wrapped = append(wrapped, sanitized)
					}
					return wrapped, true
				}
				if truncated {
					return nil, false
				}
				if changed, sanitized := sanitizeSplitBranch(cur); changed {
					return []error{sanitized}, true
				}
				return []error{cur}, false
			}
		}

		if leafCount >= maxBranches {
			truncated = true
			return nil, false
		}
		leafCount++
		if changed, sanitized := sanitizeSplitBranch(cur); changed {
			return []error{sanitized}, true
		}
		return []error{cur}, false
	}

	branches, split := walk(err, 0)
	if truncated {
		branches = append(branches, errSplitTruncated)
	}
	if len(branches) == 0 {
		if split {
			return nil
		}
		return []error{err}
	}
	return branches
}
