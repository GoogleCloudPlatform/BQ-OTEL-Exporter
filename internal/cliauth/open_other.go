// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package cliauth

import "os"

// openRegularFile uses standard os.Open on non-Unix platforms because
// O_NONBLOCK FIFO open semantics are Unix-only. Callers still validate that
// the opened descriptor is a regular file via f.Stat() prior to reading.
var openRegularFile = openRegularFileOS

func openRegularFileOS(path string) (*os.File, error) {
	return os.Open(path)
}

func inspectProcessSubstitutionPipe(string) (pipeFDIdentity, bool) {
	return pipeFDIdentity{}, false
}

func fileMatchesPipeIdentity(*os.File, pipeFDIdentity) bool {
	return false
}
