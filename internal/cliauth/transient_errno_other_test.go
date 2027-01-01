// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package cliauth

import "io"

func testTransientConnRefusedErrno() error { return io.ErrUnexpectedEOF }
func testTransientConnResetErrno() error   { return io.ErrUnexpectedEOF }
