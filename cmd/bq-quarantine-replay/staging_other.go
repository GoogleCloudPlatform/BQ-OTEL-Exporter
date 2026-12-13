// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package main

import "os"

func hasMultipleHardLinks(os.FileInfo) bool {
	return false
}

func chownStagingFile(outputFile, os.FileInfo) {}
