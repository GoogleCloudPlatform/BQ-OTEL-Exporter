// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	schemaValidationBackfillDocRelPath = "docs/operator-guides/schema-validation-and-backfill.md"
	helmDeploymentTemplateRelPath      = "deploy/helm/bigquery-otel-collector/templates/deployment.yaml"
)

var (
	opDocSingleQuotedRedactPatternRE = regexp.MustCompile(`--?redact-value-pattern='([^']*)'`)
	opDocHelmAsDaemonSetClaimRE      = regexp.MustCompile("(?i)`?deploy/helm/bigquery-otel-collector/?`?[^.\n]*\\bas\\s+a\\s+`?DaemonSet`?")
	opDocSpanFieldsOversizeQualRE    = regexp.MustCompile("(?i)span names,\\s*status messages,?\\s+and\\s+span\\s+event names\\s+are\\s+size-rejected before offload[^;]*`limits\\.on_oversize`[^;]*`\"reject\"`[^;]*truncated in place[^;]*utf-8 rune boundaries[^;]*`is_truncated = true`[^;]*`\"truncate\"`")
)

type opDocRedactPatternMatch struct {
	docRelPath string
	line       int
	pattern    string
}

func extractSingleQuotedRedactPatterns(docRelPath, markdown string) []opDocRedactPatternMatch {
	blocks, _ := tsExtractCodeBlocks(markdown)
	var matches []opDocRedactPatternMatch
	for _, blk := range blocks {
		switch blk.lang {
		case "bash", "sh", "shell", "zsh", "":
		default:
			continue
		}
		for i, line := range strings.Split(docsNormalizeEOL(blk.body), "\n") {
			for _, sub := range opDocSingleQuotedRedactPatternRE.FindAllStringSubmatch(line, -1) {
				matches = append(matches, opDocRedactPatternMatch{
					docRelPath: docRelPath,
					line:       blk.line + i,
					pattern:    sub[1],
				})
			}
		}
	}
	return matches
}

func checkOperatorDocsRedactPatterns(docs map[string]string) []string {
	var probs []string
	var relPaths []string
	for rel := range docs {
		relPaths = append(relPaths, rel)
	}
	slices.Sort(relPaths)

	backfillPatterns := 0
	for _, rel := range relPaths {
		found := extractSingleQuotedRedactPatterns(rel, docs[rel])
		for _, m := range found {
			where := fmt.Sprintf("%s:%d", m.docRelPath, m.line)
			if strings.Contains(m.pattern, `\\b`) || strings.Contains(m.pattern, `\\d`) || strings.Contains(m.pattern, `\\w`) || strings.Contains(m.pattern, `\\s`) {
				probs = append(probs, fmt.Sprintf("%s: single-quoted -redact-value-pattern=%q double-escapes RE2 metacharacters inside bash single quotes", where, m.pattern))
			}
			compiled, err := redact.CompilePatterns([]string{m.pattern})
			if err != nil {
				probs = append(probs, fmt.Sprintf("%s: -redact-value-pattern=%q failed redact.CompilePatterns: %v", where, m.pattern, err))
				continue
			}
			if _, err := redact.New(redact.Config{
				BlockedValuePatterns: []string{m.pattern},
				RedactLogBody:        true,
			}); err != nil {
				probs = append(probs, fmt.Sprintf("%s: -redact-value-pattern=%q rejected by redact.New: %v", where, m.pattern, err))
				continue
			}
			if m.docRelPath == schemaValidationBackfillDocRelPath {
				backfillPatterns++
				re := compiled[0]
				if !re.MatchString("4111111111111111") {
					probs = append(probs, fmt.Sprintf("%s: -redact-value-pattern=%q does not match a 16-digit PAN (4111111111111111)", where, m.pattern))
				}
				if got := re.ReplaceAllString("card=4111111111111111 ok", "[REDACTED]"); got != "card=[REDACTED] ok" {
					probs = append(probs, fmt.Sprintf("%s: -redact-value-pattern=%q redaction produced %q, want %q", where, m.pattern, got, "card=[REDACTED] ok"))
				}
				for _, nonPAN := range []string{"order-12345", "411111111111111", "41111111111111119", `\b\dddd\dddd\dddd\dddd\b`} {
					if re.MatchString(nonPAN) {
						probs = append(probs, fmt.Sprintf("%s: -redact-value-pattern=%q unexpectedly matched non-PAN input %q", where, m.pattern, nonPAN))
					}
				}
			}
		}
	}
	if backfillPatterns == 0 {
		probs = append(probs, fmt.Sprintf("%s: expected at least one single-quoted -redact-value-pattern='...' example", schemaValidationBackfillDocRelPath))
	}
	return probs
}

func checkTroubleshootingDocAccuracy(markdown string) []string {
	var probs []string
	var foundIAMRow, foundValueSizeRow bool
	section := ""
	for lineIdx, line := range strings.Split(docsNormalizeEOL(markdown), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			section = trimmed
			continue
		}
		if !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(trimmed, "|"), "|")
		if len(cells) < 3 {
			continue
		}
		col1 := strings.TrimSpace(cells[0])
		col3 := strings.TrimSpace(cells[2])
		where := fmt.Sprintf("%s:%d", troubleshootingDocRelPath, lineIdx+1)

		if strings.Contains(section, "Startup 403, 404, IAM") && strings.Contains(col1, "403 PermissionDenied") {
			foundIAMRow = true
			for _, want := range []string{
				"`auto_create.companion_tvfs`",
				"`bigquery.routines.create`",
				"`bigquery.routines.get`",
				"`bigquery.routines.update`",
			} {
				if !strings.Contains(col3, want) {
					probs = append(probs, fmt.Sprintf("%s: 403 IAM remediation missing %s", where, want))
				}
			}
		}

		if strings.Contains(section, "GCS Offload") && strings.Contains(col1, `reason="value_size"`) {
			foundValueSizeRow = true
			lower := strings.ToLower(col3)
			if strings.Contains(lower, "strictly rejects signal rows") {
				probs = append(probs, fmt.Sprintf("%s: reason=\"value_size\" row contradicts limits.on_oversize: \"truncate\" with \"strictly rejects signal rows\"", where))
			}
			if strings.Contains(lower, "truncation applies only to `raw_payload`") {
				probs = append(probs, fmt.Sprintf("%s: reason=\"value_size\" row contradicts limits.on_oversize: \"truncate\" with \"truncation applies only to `raw_payload`\"", where))
			}
			if !opDocSpanFieldsOversizeQualRE.MatchString(col3) {
				probs = append(probs, fmt.Sprintf("%s: reason=\"value_size\" row must qualify span names, status messages, and span event names under both limits.on_oversize \"reject\" and \"truncate\" (UTF-8 rune-boundary truncation with is_truncated = true)", where))
			}
			for _, want := range []string{
				"`limits.on_oversize`",
				"`\"reject\"`",
				"`\"truncate\"`",
				"`ContractV1_1`",
				"`schema_version = \"1.1.0\"`",
				"`is_truncated = true`",
			} {
				if !strings.Contains(col3, want) {
					probs = append(probs, fmt.Sprintf("%s: reason=\"value_size\" row missing %s", where, want))
				}
			}
		}
	}
	if !foundIAMRow {
		probs = append(probs, fmt.Sprintf("%s: missing 403 PermissionDenied IAM table row", troubleshootingDocRelPath))
	}
	if !foundValueSizeRow {
		probs = append(probs, fmt.Sprintf("%s: missing reason=\"value_size\" table row", troubleshootingDocRelPath))
	}
	return probs
}

func checkDeploymentModelsHelmWorkloadAccuracy(markdown, helmTemplate string) []string {
	var probs []string
	if strings.Contains(helmTemplate, "DaemonSet") {
		probs = append(probs, fmt.Sprintf("%s: unexpected DaemonSet kind in Helm template; update deployment-models test expectations", helmDeploymentTemplateRelPath))
	}
	lines := strings.Split(docsNormalizeEOL(markdown), "\n")
	currentModel := ""
	templates := map[string]*strings.Builder{
		"Model A": {},
		"Model B": {},
	}
	collectingModel := ""
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			collectingModel = ""
			switch {
			case strings.HasPrefix(trimmed, "## Model A:"):
				currentModel = "Model A"
			case strings.HasPrefix(trimmed, "## Model B:"):
				currentModel = "Model B"
			default:
				currentModel = ""
			}
			continue
		}
		if opDocHelmAsDaemonSetClaimRE.MatchString(line) {
			probs = append(probs, fmt.Sprintf("%s:%d: claims deploy/helm/bigquery-otel-collector/ can be deployed as a DaemonSet", deploymentModelsDocRelPath, i+1))
		}
		if currentModel == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "**Template:**") {
			collectingModel = currentModel
		}
		if collectingModel != "" {
			if trimmed == "" {
				collectingModel = ""
				continue
			}
			b := templates[collectingModel]
			if b.Len() > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(trimmed)
		}
	}
	for _, model := range []string{"Model A", "Model B"} {
		tmpl := templates[model].String()
		if tmpl == "" {
			probs = append(probs, fmt.Sprintf("%s: missing **Template:** paragraph under %s", deploymentModelsDocRelPath, model))
			continue
		}
		if opDocHelmAsDaemonSetClaimRE.MatchString(tmpl) {
			probs = append(probs, fmt.Sprintf("%s: %s **Template:** paragraph claims deploy/helm/bigquery-otel-collector/ can be deployed as a DaemonSet", deploymentModelsDocRelPath, model))
		}
		for _, want := range []string{
			"`deploy/helm/bigquery-otel-collector/`",
			"`Deployment`",
			"`StatefulSet`",
			"`persistentQueue.enabled: true`",
			"`DaemonSet`",
			"`opentelemetry-collector`",
			"`otelcol-bq`",
		} {
			if !strings.Contains(tmpl, want) {
				probs = append(probs, fmt.Sprintf("%s: %s **Template:** paragraph missing %s", deploymentModelsDocRelPath, model, want))
			}
		}
	}
	return probs
}

func TestOperatorDocsRedactValuePatterns(t *testing.T) {
	t.Parallel()
	repoRoot := testsupport.RepoRoot(t)
	docsRoot := filepath.Join(repoRoot, "docs")
	docs := map[string]string{}
	err := filepath.WalkDir(docsRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		docs[filepath.ToSlash(rel)] = string(raw)
		return nil
	})
	if err != nil {
		t.Fatalf("walk docs/: %v", err)
	}

	if probs := checkOperatorDocsRedactPatterns(docs); len(probs) > 0 {
		t.Fatalf("operator docs redact-value-pattern checks failed:\n%s", strings.Join(probs, "\n"))
	}

	t.Run("double_escaped_pan_regex_fails", func(t *testing.T) {
		t.Parallel()
		mutated := map[string]string{
			schemaValidationBackfillDocRelPath: strings.Replace(
				docs[schemaValidationBackfillDocRelPath],
				`-redact-value-pattern='\b\d{4}\d{4}\d{4}\d{4}\b'`,
				`-redact-value-pattern='\\b\\d{4}\\d{4}\\d{4}\\d{4}\\b'`,
				1,
			),
		}
		probs := checkOperatorDocsRedactPatterns(mutated)
		if len(probs) == 0 {
			t.Fatal("expected double-escaped PAN regex inside single quotes to fail, got 0 problems")
		}
		joined := strings.Join(probs, "\n")
		if !strings.Contains(joined, "does not match a 16-digit PAN") {
			t.Fatalf("expected 16-digit PAN mismatch error, got:\n%s", joined)
		}
	})
}

func TestTroubleshootingDocOversizeAndCompanionTVFIAM(t *testing.T) {
	t.Parallel()
	repoRoot := testsupport.RepoRoot(t)
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(troubleshootingDocRelPath)))
	if err != nil {
		t.Fatalf("read %s: %v", troubleshootingDocRelPath, err)
	}
	md := string(raw)
	if probs := checkTroubleshootingDocAccuracy(md); len(probs) > 0 {
		t.Fatalf("troubleshooting doc accuracy checks failed:\n%s", strings.Join(probs, "\n"))
	}

	cases := []struct {
		name     string
		oldText  string
		newText  string
		wantSubs string
	}{
		{
			name:     "omits_companion_tvfs",
			oldText:  "`auto_create.companion_tvfs`",
			newText:  "`auto_create.companion_views`",
			wantSubs: "missing `auto_create.companion_tvfs`",
		},
		{
			name:     "omits_routines_update",
			oldText:  "`bigquery.routines.update`",
			newText:  "`bigquery.tables.update`",
			wantSubs: "missing `bigquery.routines.update`",
		},
		{
			name:     "omits_truncate_policy",
			oldText:  "`\"truncate\"`",
			newText:  "`\"reject\"`",
			wantSubs: "missing `\"truncate\"`",
		},
		{
			name:     "restores_strictly_rejects_claim",
			oldText:  "subject to `limits.on_oversize`",
			newText:  "strictly rejects signal rows instead of using `limits.on_oversize`",
			wantSubs: "contradicts limits.on_oversize",
		},
		{
			name:     "unqualified_span_fields_before_offload",
			oldText:  "span names, status messages, and span event names are size-rejected before offload under the default `limits.on_oversize` `\"reject\"` (or truncated in place at UTF-8 rune boundaries with `is_truncated = true` under `\"truncate\"`)",
			newText:  "span names, status messages, and span event names are size-rejected before offload",
			wantSubs: "must qualify span names, status messages, and span event names under both limits.on_oversize",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mutated := strings.ReplaceAll(md, tc.oldText, tc.newText)
			if mutated == md {
				t.Fatalf("mutation %q did not match %s", tc.oldText, troubleshootingDocRelPath)
			}
			probs := checkTroubleshootingDocAccuracy(mutated)
			if !strings.Contains(strings.Join(probs, "\n"), tc.wantSubs) {
				t.Fatalf("mutation %s problems = %v, want substring %q", tc.name, probs, tc.wantSubs)
			}
		})
	}
}

func TestDeploymentModelsHelmChartWorkloadKinds(t *testing.T) {
	t.Parallel()
	repoRoot := testsupport.RepoRoot(t)
	mdBytes, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(deploymentModelsDocRelPath)))
	if err != nil {
		t.Fatalf("read %s: %v", deploymentModelsDocRelPath, err)
	}
	tmplBytes, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(helmDeploymentTemplateRelPath)))
	if err != nil {
		t.Fatalf("read %s: %v", helmDeploymentTemplateRelPath, err)
	}
	md := string(mdBytes)
	tmpl := string(tmplBytes)
	if probs := checkDeploymentModelsHelmWorkloadAccuracy(md, tmpl); len(probs) > 0 {
		t.Fatalf("deployment-models Helm workload checks failed:\n%s", strings.Join(probs, "\n"))
	}

	t.Run("rejects_helm_daemonset_claim", func(t *testing.T) {
		t.Parallel()
		mutated := strings.Replace(
			md,
			"**Template:** `deploy/helm/bigquery-otel-collector/`",
			"**Template:** `deploy/helm/bigquery-otel-collector/` with `replicaCount: 1` or as a DaemonSet. Note: `deploy/helm/bigquery-otel-collector/`",
			1,
		)
		probs := checkDeploymentModelsHelmWorkloadAccuracy(mutated, tmpl)
		if !strings.Contains(strings.Join(probs, "\n"), "deployed as a DaemonSet") {
			t.Fatalf("expected DaemonSet claim failure, got %v", probs)
		}
	})

	t.Run("rejects_model_b_unqualified_helm_template", func(t *testing.T) {
		t.Parallel()
		mutated := strings.Replace(
			md,
			"**Template:** `deploy/helm/bigquery-otel-collector/` deploys the gateway as a\n`Deployment` (default, with `replicaCount: N`) or a `StatefulSet` (when\n`persistentQueue.enabled: true`). Running a node-local `DaemonSet` requires a\ncustom manifest or the upstream `opentelemetry-collector` chart wrapping the\n`otelcol-bq` image.",
			"**Template:** `deploy/helm/bigquery-otel-collector/` with `replicaCount: N`.",
			1,
		)
		if mutated == md {
			t.Fatalf("Model B mutation did not match %s", deploymentModelsDocRelPath)
		}
		probs := checkDeploymentModelsHelmWorkloadAccuracy(mutated, tmpl)
		if !strings.Contains(strings.Join(probs, "\n"), "Model B **Template:** paragraph missing `DaemonSet`") {
			t.Fatalf("expected Model B DaemonSet guidance failure, got %v", probs)
		}
	})
}
