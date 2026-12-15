// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func TestTerraformGitHubWIFOIDCClaimMappingAndCondition(t *testing.T) {
	tf := testsupport.ReadRepoText(t, "deploy/terraform/ci_wif.tf")

	assertProviderOIDC := func(t *testing.T, resourceName, workflowRefVar, allowedEventsVar, workflowPath, otherWorkflowPath string) {
		t.Helper()
		providerBlock := testsupport.TerraformBlock(tf, `resource "google_iam_workload_identity_pool_provider" "`+resourceName+`"`)
		if providerBlock == "" {
			t.Fatalf("deploy/terraform/ci_wif.tf missing google_iam_workload_identity_pool_provider.%s block", resourceName)
		}

		mapBlockRe := regexp.MustCompile(`(?s)attribute_mapping\s*=\s*\{(.*?)\n\s*\}`)
		mm := mapBlockRe.FindStringSubmatch(providerBlock)
		if mm == nil {
			t.Fatalf("google_iam_workload_identity_pool_provider.%s missing attribute_mapping block", resourceName)
		}
		entryRe := regexp.MustCompile(`"([^"]+)"\s*=\s*"([^"]+)"`)
		mapping := make(map[string]string)
		for _, m := range entryRe.FindAllStringSubmatch(mm[1], -1) {
			mapping[m[1]] = m[2]
		}

		// attribute.workflow_ref MUST map from assertion.workflow_ref (always present
		// on schedule and workflow_dispatch), never assertion.job_workflow_ref.
		if got := mapping["attribute.workflow_ref"]; got != "assertion.workflow_ref" {
			t.Fatalf("%s attribute_mapping[\"attribute.workflow_ref\"] = %q, want \"assertion.workflow_ref\"", resourceName, got)
		}

		condBlockRe := regexp.MustCompile(`(?s)attribute_condition\s*=\s*join\(" && ",\s*\[(.*?)\n\s*\]\)`)
		cm := condBlockRe.FindStringSubmatch(providerBlock)
		if cm == nil {
			t.Fatalf("google_iam_workload_identity_pool_provider.%s missing attribute_condition join block", resourceName)
		}
		condText := cm[1]
		for _, wantClause := range []string{
			`attribute.repository_owner_id == \"${var.github_repository_owner_id}\"`,
			`attribute.repository_id == \"${var.github_repository_id}\"`,
			`attribute.repository == \"${var.github_repository}\"`,
			`attribute.ref == \"refs/heads/main\"`,
			`attribute.workflow_ref == \"${var.github_repository}/${var.` + workflowRefVar + `}@refs/heads/main\"`,
			`attribute.event_name in [${join(", ", formatlist("%q", var.` + allowedEventsVar + `))}]`,
		} {
			if !strings.Contains(condText, wantClause) {
				t.Fatalf("%s attribute_condition missing clause %q in:\n%s", resourceName, wantClause, condText)
			}
		}

		const (
			cfgRepo    = "GoogleCloudPlatform/BQ-OTEL-Exporter"
			cfgRepoID  = "123456789"
			cfgOwnerID = "987654321"
		)
		allowedEvents := []string{"schedule", "workflow_dispatch"}

		// evaluateWIF simulates GCP Workload Identity Pool Provider attribute_mapping +
		// attribute_condition against a raw GitHub Actions OIDC JWT assertion payload.
		evaluateWIF := func(assertion map[string]string) bool {
			attrs := make(map[string]string, len(mapping))
			for attrKey, expr := range mapping {
				claimName := strings.TrimPrefix(expr, "assertion.")
				attrs[attrKey] = assertion[claimName]
			}
			return attrs["attribute.repository_owner_id"] == cfgOwnerID &&
				attrs["attribute.repository_id"] == cfgRepoID &&
				attrs["attribute.repository"] == cfgRepo &&
				attrs["attribute.ref"] == "refs/heads/main" &&
				attrs["attribute.workflow_ref"] == cfgRepo+"/"+workflowPath+"@refs/heads/main" &&
				slices.Contains(allowedEvents, attrs["attribute.event_name"])
		}

		validBase := func() map[string]string {
			return map[string]string{
				"sub":                 "repo:GoogleCloudPlatform/BQ-OTEL-Exporter:ref:refs/heads/main",
				"actor":               "github-actions[bot]",
				"repository":          cfgRepo,
				"repository_id":       cfgRepoID,
				"repository_owner_id": cfgOwnerID,
				"ref":                 "refs/heads/main",
				// Top-level GitHub Actions schedule/workflow_dispatch OIDC tokens emit
				// workflow_ref (and do NOT need job_workflow_ref).
				"workflow_ref": cfgRepo + "/" + workflowPath + "@refs/heads/main",
				"event_name":   "schedule",
			}
		}

		cases := []struct {
			name   string
			mutate func(m map[string]string)
			want   bool
		}{
			{
				name:   "1. positive: scheduled run on refs/heads/main",
				mutate: func(m map[string]string) { m["event_name"] = "schedule" },
				want:   true,
			},
			{
				name:   "2. positive: manual workflow_dispatch on refs/heads/main",
				mutate: func(m map[string]string) { m["event_name"] = "workflow_dispatch" },
				want:   true,
			},
			{
				name: "3. negative: fork pull_request",
				mutate: func(m map[string]string) {
					m["event_name"] = "pull_request"
					m["ref"] = "refs/pull/70/merge"
				},
				want: false,
			},
			{
				name: "4. negative: pull_request_target on refs/heads/main",
				mutate: func(m map[string]string) {
					m["event_name"] = "pull_request_target"
				},
				want: false,
			},
			{
				name: "5. negative: other workflow file on refs/heads/main",
				mutate: func(m map[string]string) {
					m["workflow_ref"] = cfgRepo + "/" + otherWorkflowPath + "@refs/heads/main"
				},
				want: false,
			},
			{
				name: "6. negative: tag ref",
				mutate: func(m map[string]string) {
					m["ref"] = "refs/tags/v0.1.0"
					m["workflow_ref"] = cfgRepo + "/" + workflowPath + "@refs/tags/v0.1.0"
				},
				want: false,
			},
			{
				name: "7. negative: wrong repository_owner_id",
				mutate: func(m map[string]string) {
					m["repository_owner_id"] = "111111111"
				},
				want: false,
			},
		}

		for _, tc := range cases {
			claims := validBase()
			tc.mutate(claims)
			if got := evaluateWIF(claims); got != tc.want {
				t.Errorf("%s/%s: evaluateWIF = %v, want %v (claims=%v)", resourceName, tc.name, got, tc.want, claims)
			}
		}
	}

	t.Run("github_ci_live_integration", func(t *testing.T) {
		assertProviderOIDC(
			t,
			"github_ci",
			"github_workflow_ref",
			"github_allowed_events",
			".github/workflows/live-integration.yml",
			".github/workflows/collector-soak.yml",
		)
	})

	t.Run("github_soak_collector_soak", func(t *testing.T) {
		assertProviderOIDC(
			t,
			"github_soak",
			"github_soak_workflow_ref",
			"github_soak_allowed_events",
			soakWorkflowRelPath,
			".github/workflows/live-integration.yml",
		)
	})
}

func TestCollectorSoakWorkflowWIFAlignment(t *testing.T) {
	tf := testsupport.ReadRepoText(t, "deploy/terraform/ci_wif.tf")
	rawWorkflow := testsupport.ReadRepoText(t, soakWorkflowRelPath)

	var wf struct {
		On map[string]any `yaml:"on"`
	}
	if err := yaml.Unmarshal([]byte(rawWorkflow), &wf); err != nil {
		t.Fatalf("unmarshaling %s: %v", soakWorkflowRelPath, err)
	}

	enableBlock := testsupport.TerraformBlock(tf, `variable "enable_github_soak_wif"`)
	if got := testsupport.TerraformAttribute(enableBlock, "default"); got != "false" {
		t.Errorf("ci_wif.tf enable_github_soak_wif default = %q, want \"false\" (opt-in)", got)
	}

	refBlock := testsupport.TerraformBlock(tf, `variable "github_soak_workflow_ref"`)
	if got := strings.Trim(testsupport.TerraformAttribute(refBlock, "default"), `"`); got != soakWorkflowRelPath {
		t.Errorf("ci_wif.tf github_soak_workflow_ref default = %q, want %q", got, soakWorkflowRelPath)
	}

	eventsBlock := testsupport.TerraformBlock(tf, `variable "github_soak_allowed_events"`)
	allowedRaw := testsupport.TerraformAttribute(eventsBlock, "default")
	for trigger := range wf.On {
		if !strings.Contains(allowedRaw, `"`+trigger+`"`) {
			t.Errorf("%s trigger %q is not permitted in ci_wif.tf github_soak_allowed_events (%s)", soakWorkflowRelPath, trigger, allowedRaw)
		}
	}

	ciPoolDefault := strings.Trim(testsupport.TerraformAttribute(testsupport.TerraformBlock(tf, `variable "ci_workload_identity_pool_id"`), "default"), `"`)
	soakPoolDefault := strings.Trim(testsupport.TerraformAttribute(testsupport.TerraformBlock(tf, `variable "ci_soak_workload_identity_pool_id"`), "default"), `"`)
	if soakPoolDefault == "" || soakPoolDefault == ciPoolDefault {
		t.Errorf("ci_soak_workload_identity_pool_id default = %q, want non-empty ID distinct from %q", soakPoolDefault, ciPoolDefault)
	}
	ciSADefault := strings.Trim(testsupport.TerraformAttribute(testsupport.TerraformBlock(tf, `variable "ci_service_account_id"`), "default"), `"`)
	soakSADefault := strings.Trim(testsupport.TerraformAttribute(testsupport.TerraformBlock(tf, `variable "ci_soak_service_account_id"`), "default"), `"`)
	if soakSADefault == "" || soakSADefault == ciSADefault {
		t.Errorf("ci_soak_service_account_id default = %q, want non-empty ID distinct from %q", soakSADefault, ciSADefault)
	}

	soakPoolBlock := testsupport.TerraformBlock(tf, `resource "google_iam_workload_identity_pool" "github_soak"`)
	if !strings.Contains(soakPoolBlock, "ci_soak_workload_identity_pool_id == var.ci_workload_identity_pool_id") {
		t.Errorf("google_iam_workload_identity_pool.github_soak missing precondition guarding pool ID collision:\n%s", soakPoolBlock)
	}

	soakSABlock := testsupport.TerraformBlock(tf, `resource "google_service_account" "github_soak"`)
	if !strings.Contains(soakSABlock, "ci_soak_service_account_id == var.ci_service_account_id") {
		t.Errorf("google_service_account.github_soak missing precondition guarding service account ID collision:\n%s", soakSABlock)
	}

	soakWIFMember := testsupport.TerraformBlock(tf, `resource "google_service_account_iam_member" "github_soak_wif_user"`)
	if got := testsupport.TerraformAttribute(soakWIFMember, "service_account_id"); got != "google_service_account.github_soak[0].name" {
		t.Errorf("github_soak_wif_user service_account_id = %q, want google_service_account.github_soak[0].name", got)
	}
	if !strings.Contains(soakWIFMember, "google_iam_workload_identity_pool.github_soak[0].name") {
		t.Errorf("github_soak_wif_user must bind exclusively to google_iam_workload_identity_pool.github_soak[0].name:\n%s", soakWIFMember)
	}

	soakBQMember := testsupport.TerraformBlock(tf, `resource "google_project_iam_member" "github_soak_bigquery_user"`)
	if got := strings.Trim(testsupport.TerraformAttribute(soakBQMember, "role"), `"`); got != "roles/bigquery.user" {
		t.Errorf("github_soak_bigquery_user role = %q, want roles/bigquery.user", got)
	}
	if got := testsupport.TerraformAttribute(soakBQMember, "member"); got != `"serviceAccount:${google_service_account.github_soak[0].email}"` {
		t.Errorf(`github_soak_bigquery_user member = %q, want "serviceAccount:${google_service_account.github_soak[0].email}"`, got)
	}
	if strings.Contains(tf, "google_storage_bucket_iam_member\" \"github_soak") {
		t.Error("github_soak must not receive GCS offload bucket IAM bindings")
	}

	for _, outSpec := range []struct {
		name    string
		wantRef string
		wantVar string
	}{
		{
			name:    "ci_soak_workload_identity_provider",
			wantRef: "google_iam_workload_identity_pool_provider.github_soak[0].name",
			wantVar: "GCP_SOAK_WORKLOAD_IDENTITY_PROVIDER",
		},
		{
			name:    "ci_soak_service_account_email",
			wantRef: "google_service_account.github_soak[0].email",
			wantVar: "GCP_SOAK_SERVICE_ACCOUNT",
		},
	} {
		outBlock := testsupport.TerraformBlock(tf, `output "`+outSpec.name+`"`)
		if outBlock == "" {
			t.Errorf("ci_wif.tf missing output %q", outSpec.name)
			continue
		}
		if !strings.Contains(outBlock, outSpec.wantRef) || !strings.Contains(outBlock, "var.enable_github_soak_wif") {
			t.Errorf("output %q must expose %s gated on var.enable_github_soak_wif:\n%s", outSpec.name, outSpec.wantRef, outBlock)
		}
		if !strings.Contains(outBlock, outSpec.wantVar) {
			t.Errorf("output %q description must reference %s:\n%s", outSpec.name, outSpec.wantVar, outBlock)
		}
	}
}
