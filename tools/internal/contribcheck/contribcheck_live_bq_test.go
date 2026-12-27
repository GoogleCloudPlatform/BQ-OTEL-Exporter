// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package contribcheck

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/bigquery"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

func liveBQProjectOrSkip(t *testing.T, project, requireLive string) string {
	t.Helper()
	resolved, shouldSkip, err := resolveLiveBQProjectPolicy(project, requireLive)
	if err != nil {
		t.Fatal(err)
	}
	if shouldSkip {
		t.Skip("BQ_PROJECT is unset; skipping live BigQuery staged contrib wrapper integration test")
	}
	return resolved
}

func randomDatasetSuffix(t *testing.T) string {
	t.Helper()
	var b [4]byte
	_, err := rand.Read(b[:])
	require.NoError(t, err)
	return hex.EncodeToString(b[:])
}

func TestStagedContribWrapperLiveBigQuery(t *testing.T) {
	project := liveBQProjectOrSkip(t, os.Getenv("BQ_PROJECT"), os.Getenv("REQUIRE_LIVE_BQ"))

	dataset := fmt.Sprintf("otel_contrib_wrap_it_%d_%s", time.Now().UTC().Unix(), randomDatasetSuffix(t))
	require.True(t, strings.HasPrefix(dataset, "otel_contrib_wrap_it_"))

	var innerSucceeded bool

	// Outer safety net: ensure the ephemeral dataset is deleted even if the
	// child `go test` process fails or times out before running its own cleanup.
	t.Cleanup(func() {
		defer http.DefaultClient.CloseIdleConnections()
		if innerSucceeded || !strings.HasPrefix(dataset, "otel_contrib_wrap_it_") {
			return
		}
		cleanCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		bqClient, err := bigquery.NewClient(cleanCtx, project, option.WithQuotaProject(project))
		if err != nil {
			t.Errorf("outer cleanup failed to create BigQuery client for dataset %s: %v", dataset, err)
			return
		}
		defer func() { _ = bqClient.Close() }()
		delErr := bqClient.Dataset(dataset).DeleteWithContents(cleanCtx)
		var gErr *googleapi.Error
		if delErr != nil && (!errors.As(delErr, &gErr) || gErr.Code != http.StatusNotFound) {
			t.Errorf("outer cleanup failed to delete ephemeral dataset %s: %v", dataset, delErr)
		}
	})

	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	require.NoError(t, err)

	stagingPath := filepath.Join(repoRoot, "docs", "upstream", "contrib-pr-staging.md")
	rawDoc, err := os.ReadFile(stagingPath)
	require.NoError(t, err)

	files, err := Extract(rawDoc)
	require.NoError(t, err)

	pr2, err := Tree(files, 2)
	require.NoError(t, err)

	tmpRoot := t.TempDir()
	compDir := filepath.Join(tmpRoot, filepath.FromSlash(ComponentDir))
	require.NoError(t, WriteTree(compDir, pr2))

	metaDir := filepath.Join(compDir, "internal", "metadata")
	require.NoError(t, os.MkdirAll(metaDir, 0o755))
	require.NoError(t, os.WriteFile(
		filepath.Join(metaDir, "generated_status.go"),
		[]byte(stagedMetadataGeneratedStatusGo),
		0o600,
	))
	require.NoError(t, os.WriteFile(
		filepath.Join(compDir, "live_bq_wrapper_test.go"),
		[]byte(stagedLiveBQHarnessTestGo),
		0o600,
	))

	rootGoSum, err := os.ReadFile(filepath.Join(repoRoot, "go.sum"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(compDir, "go.sum"), rootGoSum, 0o600))

	baseEnv := append(os.Environ(),
		"GOMAXPROCS=2",
		"GOOGLE_API_USE_CLIENT_CERTIFICATE=false",
		"GOOGLE_CLOUD_QUOTA_PROJECT="+project,
		"BQ_PROJECT="+project,
		"BQ_EPHEMERAL_DATASET="+dataset,
	)

	replaceCmd := exec.Command("go", "mod", "edit", "-replace="+LibraryPath+"="+repoRoot)
	replaceCmd.Dir = compDir
	replaceCmd.Env = baseEnv
	replaceOut, err := replaceCmd.CombinedOutput()
	require.NoErrorf(t, err, "go mod edit -replace in staged PR 2 wrapper failed:\n%s", string(replaceOut))

	tidyCmd := exec.Command("go", "mod", "tidy")
	tidyCmd.Dir = compDir
	tidyCmd.Env = baseEnv
	tidyOut, err := tidyCmd.CombinedOutput()
	require.NoErrorf(t, err, "go mod tidy in staged PR 2 wrapper failed:\n%s", string(tidyOut))

	expectedTests := []string{
		"TestLoadConfig",
		"TestDefaultConfigRequiresDestination",
		"TestCreateDefaultConfig",
		"TestCreateExporters",
		"TestWrapperLiveBigQueryE2E",
	}
	testCmd := exec.Command("go", "test", "-p", "2", "-race", "-v", "-count=1", "-timeout", "5m",
		"-run", "^("+strings.Join(expectedTests, "|")+")$",
		".",
	)
	testCmd.Dir = compDir
	testCmd.Env = baseEnv
	testOut, err := testCmd.CombinedOutput()
	t.Logf("staged exporter/bigqueryexporter live BigQuery output:\n%s", string(testOut))
	require.NoErrorf(t, err, "staged exporter/bigqueryexporter live BigQuery test failed:\n%s", string(testOut))
	require.NoError(t, verifyStagedWrapperTestsPassed(string(testOut), expectedTests))
	innerSucceeded = true
}
