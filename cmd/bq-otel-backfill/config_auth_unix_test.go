// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadBoundedCredentialsFileSymlinkToRegular(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "key.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink("key.json", link); err != nil {
		t.Fatal(err)
	}
	if got, err := readBoundedCredentialsFile(link); err != nil || string(got) != "{}" {
		t.Fatalf("readBoundedCredentialsFile(symlink) = %q, %v; want {}", got, err)
	}
}
