// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package cliauth

func isTransientSocketErrno(error) bool {
	return false
}
