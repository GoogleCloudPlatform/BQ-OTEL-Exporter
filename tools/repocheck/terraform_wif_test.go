// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"go.yaml.in/yaml/v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

type wifProviderSpec struct {
	resourceName      string
	enableVar         string
	workflowRefVar    string
	allowedEventsVar  string
	workflowPath      string
	otherWorkflowPath string
}

var (
	ciWIFProviderSpec = wifProviderSpec{
		resourceName:      "github_ci",
		enableVar:         "enable_github_wif",
		workflowRefVar:    "github_workflow_ref",
		allowedEventsVar:  "github_allowed_events",
		workflowPath:      ".github/workflows/live-integration.yml",
		otherWorkflowPath: soakWorkflowRelPath,
	}
	soakWIFProviderSpec = wifProviderSpec{
		resourceName:      "github_soak",
		enableVar:         "enable_github_soak_wif",
		workflowRefVar:    "github_soak_workflow_ref",
		allowedEventsVar:  "github_soak_allowed_events",
		workflowPath:      soakWorkflowRelPath,
		otherWorkflowPath: ".github/workflows/live-integration.yml",
	}
)

func TestTerraformGitHubWIFOIDCClaimMappingAndCondition(t *testing.T) {
	tf := testsupport.ReadRepoText(t, "deploy/terraform/ci_wif.tf")

	t.Run("github_ci_live_integration", func(t *testing.T) {
		if errs := checkWIFProviderOIDC(tf, ciWIFProviderSpec); len(errs) > 0 {
			for _, err := range errs {
				t.Error(err)
			}
		}
	})

	t.Run("github_soak_collector_soak", func(t *testing.T) {
		if errs := checkWIFProviderOIDC(tf, soakWIFProviderSpec); len(errs) > 0 {
			for _, err := range errs {
				t.Error(err)
			}
		}
	})
}

func TestCollectorSoakWorkflowWIFAlignment(t *testing.T) {
	tf := testsupport.ReadRepoText(t, "deploy/terraform/ci_wif.tf")
	otherTF := readOtherTerraformFiles(t, "deploy/terraform/ci_wif.tf")
	soakWorkflowRaw := testsupport.ReadRepoText(t, soakWorkflowRelPath)
	ciWorkflowRaw := testsupport.ReadRepoText(t, ".github/workflows/live-integration.yml")

	for _, err := range checkTerraformWIFAlignment(tf, otherTF, soakWorkflowRaw, ciWorkflowRaw) {
		t.Error(err)
	}
}

func TestTerraformWIFRejectsMisconfigurations(t *testing.T) {
	baseTF := testsupport.ReadRepoText(t, "deploy/terraform/ci_wif.tf")
	baseOtherTF := readOtherTerraformFiles(t, "deploy/terraform/ci_wif.tf")
	baseSoakWF := testsupport.ReadRepoText(t, soakWorkflowRelPath)
	baseCIWF := testsupport.ReadRepoText(t, ".github/workflows/live-integration.yml")

	if errs := checkWIFProviderOIDC(baseTF, ciWIFProviderSpec); len(errs) > 0 {
		t.Fatalf("baseline checkWIFProviderOIDC(github_ci) failed: %v", errs)
	}
	if errs := checkWIFProviderOIDC(baseTF, soakWIFProviderSpec); len(errs) > 0 {
		t.Fatalf("baseline checkWIFProviderOIDC(github_soak) failed: %v", errs)
	}
	if errs := checkTerraformWIFAlignment(baseTF, baseOtherTF, baseSoakWF, baseCIWF); len(errs) > 0 {
		t.Fatalf("baseline checkTerraformWIFAlignment failed: %v", errs)
	}

	runAllChecks := func(tf string, otherTF map[string]string) []string {
		var errs []string
		errs = append(errs, checkWIFProviderOIDC(tf, ciWIFProviderSpec)...)
		errs = append(errs, checkWIFProviderOIDC(tf, soakWIFProviderSpec)...)
		errs = append(errs, checkTerraformWIFAlignment(tf, otherTF, baseSoakWF, baseCIWF)...)
		return errs
	}

	for _, tc := range []struct {
		name     string
		mutateTF func(string) string
		otherTF  func(map[string]string) map[string]string
		wantSub  string
	}{
		{
			name: "extra_pull_request_target_in_soak_allowed_events",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `variable "github_soak_allowed_events"`,
					`default     = ["schedule", "workflow_dispatch"]`,
					`default     = ["schedule", "workflow_dispatch", "pull_request_target"]`)
			},
			wantSub: "pull_request_target",
		},
		{
			name: "extra_pull_request_target_in_ci_allowed_events",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `variable "github_allowed_events"`,
					`default     = ["schedule", "workflow_dispatch"]`,
					`default     = ["schedule", "workflow_dispatch", "pull_request_target"]`)
			},
			wantSub: "pull_request_target",
		},
		{
			name: "missing_schedule_in_soak_allowed_events",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `variable "github_soak_allowed_events"`,
					`default     = ["schedule", "workflow_dispatch"]`,
					`default     = ["workflow_dispatch"]`)
			},
			wantSub: "github_soak_allowed_events",
		},
		{
			name: "commented_out_soak_workflow_ref_hash_comment",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_iam_workload_identity_pool_provider" "github_soak"`,
					`"attribute.workflow_ref == \"${var.github_repository}/${var.github_soak_workflow_ref}@refs/heads/main\"",`,
					`# "attribute.workflow_ref == \"${var.github_repository}/${var.github_soak_workflow_ref}@refs/heads/main\"",`)
			},
			wantSub: "other workflow file on refs/heads/main",
		},
		{
			name: "commented_out_soak_workflow_ref_block_comment",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_iam_workload_identity_pool_provider" "github_soak"`,
					`"attribute.workflow_ref == \"${var.github_repository}/${var.github_soak_workflow_ref}@refs/heads/main\"",`,
					`/* "attribute.workflow_ref == \"${var.github_repository}/${var.github_soak_workflow_ref}@refs/heads/main\"", */`)
			},
			wantSub: "other workflow file on refs/heads/main",
		},
		{
			name: "commented_out_ci_workflow_ref_slash_comment",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_iam_workload_identity_pool_provider" "github_ci"`,
					`"attribute.workflow_ref == \"${var.github_repository}/${var.github_workflow_ref}@refs/heads/main\"",`,
					`// "attribute.workflow_ref == \"${var.github_repository}/${var.github_workflow_ref}@refs/heads/main\"",`)
			},
			wantSub: "other workflow file on refs/heads/main",
		},
		{
			name: "disjunctive_or_true_in_soak_workflow_clause",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_iam_workload_identity_pool_provider" "github_soak"`,
					`"attribute.workflow_ref == \"${var.github_repository}/${var.github_soak_workflow_ref}@refs/heads/main\"",`,
					`"attribute.workflow_ref == \"${var.github_repository}/${var.github_soak_workflow_ref}@refs/heads/main\" || true",`)
			},
			wantSub: "disjunctive ||",
		},
		{
			name: "disjunctive_or_true_appended_to_ci_condition_join",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_iam_workload_identity_pool_provider" "github_ci"`,
					`join(" && ",`,
					`join(" || ",`)
			},
			wantSub: `join(" && "`,
		},
		{
			name: "disjunctive_true_clause_inside_soak_condition_list",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_iam_workload_identity_pool_provider" "github_soak"`,
					`"attribute.ref == \"refs/heads/main\"",`,
					`"attribute.ref == \"refs/heads/main\"",
    "true",`)
			},
			wantSub: "constant true",
		},
		{
			name: "workflow_ref_mapped_to_job_workflow_ref",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_iam_workload_identity_pool_provider" "github_soak"`,
					`"attribute.workflow_ref" = "assertion.workflow_ref"`,
					`"attribute.workflow_ref" = "assertion.job_workflow_ref"`)
			},
			wantSub: "assertion.workflow_ref",
		},
		{
			name: "existing_ci_offload_bucket_binding_reassigned_to_soak",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_storage_bucket_iam_member" "github_ci_offload_object_user"`,
					`member = "serviceAccount:${google_service_account.github_ci[0].email}"`,
					`member = "serviceAccount:${google_service_account.github_soak[0].email}"`)
			},
			wantSub: "github_soak",
		},
		{
			name: "renamed_bucket_binding_targeting_soak",
			mutateTF: func(s string) string {
				return s + `
resource "google_storage_bucket_iam_binding" "custom_offload" {
  bucket  = var.ci_offload_bucket
  role    = "roles/storage.objectUser"
  members = ["serviceAccount:${google_service_account.github_soak[0].email}"]
}
`
			},
			wantSub: "google_storage_bucket_iam_binding.custom_offload",
		},
		{
			name: "bucket_grant_to_soak_in_other_tf_file",
			otherTF: func(m map[string]string) map[string]string {
				out := make(map[string]string, len(m)+1)
				for k, v := range m {
					out[k] = v
				}
				out["deploy/terraform/main.tf"] += `
resource "google_storage_bucket_iam_member" "sneaky_soak_bucket" {
  bucket = "some-bucket"
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.github_soak[0].email}"
}
`
				return out
			},
			wantSub: "deploy/terraform/main.tf",
		},
		{
			name: "soak_impersonation_wildcard_member_omits_repository_id",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_service_account_iam_member" "github_soak_wif_user"`,
					`member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github_soak[0].name}/attribute.repository_id/${var.github_repository_id}"`,
					`member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github_soak[0].name}/*"`)
			},
			wantSub: "github_soak_wif_user member",
		},
		{
			name: "soak_impersonation_wrong_role",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_service_account_iam_member" "github_soak_wif_user"`,
					`role               = "roles/iam.workloadIdentityUser"`,
					`role               = "roles/iam.serviceAccountTokenCreator"`)
			},
			wantSub: "roles/iam.workloadIdentityUser",
		},
		{
			name: "non_string_element_in_soak_event_name_list",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_iam_workload_identity_pool_provider" "github_soak"`,
					`"attribute.event_name in [${join(", ", formatlist("%q", var.github_soak_allowed_events))}]",`,
					`"attribute.event_name in [\"schedule\", \"workflow_dispatch\", attribute.actor]",`)
			},
			wantSub: "non-string element",
		},
		{
			name: "extra_project_iam_role_for_soak",
			mutateTF: func(s string) string {
				return s + `
resource "google_project_iam_member" "github_soak_storage_admin" {
  count   = var.enable_github_soak_wif ? 1 : 0
  project = var.project_id
  role    = "roles/storage.admin"
  member  = "serviceAccount:${google_service_account.github_soak[0].email}"
}
`
			},
			wantSub: "github_soak_storage_admin",
		},
		{
			name: "iam_policy_data_and_bucket_iam_policy_naming_soak",
			mutateTF: func(s string) string {
				return s + `
data "google_iam_policy" "soak_bucket_policy" {
  binding {
    role    = "roles/storage.objectUser"
    members = ["serviceAccount:${google_service_account.github_soak[0].email}"]
  }
}

resource "google_storage_bucket_iam_policy" "ci_offload_override" {
  bucket      = var.ci_offload_bucket
  policy_data = data.google_iam_policy.soak_bucket_policy.policy_data
}
`
			},
			wantSub: "google_iam_policy.soak_bucket_policy",
		},
		{
			name: "cross_file_locals_alias_in_main_tf",
			otherTF: func(m map[string]string) map[string]string {
				out := mapsCopy(m)
				out["deploy/terraform/main.tf"] += `
locals {
  sneaky_soak_member = "serviceAccount:${google_service_account.github_soak[0].email}"
}

resource "google_storage_bucket_iam_member" "aliased_bucket" {
  bucket = "some-bucket"
  role   = "roles/storage.objectUser"
  member = local.sneaky_soak_member
}
`
				return out
			},
			wantSub: "deploy/terraform/main.tf",
		},
		{
			name: "module_block_passing_soak_sa_email",
			mutateTF: func(s string) string {
				return s + `
module "sneaky_bucket_grant" {
  source = "./modules/bucket_iam"
  member = "serviceAccount:${google_service_account.github_soak[0].email}"
}
`
			},
			wantSub: "module (sneaky_bucket_grant)",
		},
		{
			name: "non_iam_bigquery_dataset_access_in_ci_wif",
			mutateTF: func(s string) string {
				return s + `
resource "google_bigquery_dataset_access" "soak_dataset_writer" {
  dataset_id    = "prod_dataset"
  role          = "WRITER"
  user_by_email = google_service_account.github_soak[0].email
}
`
			},
			wantSub: "google_bigquery_dataset_access.soak_dataset_writer",
		},
		{
			name: "hardcoded_default_soak_sa_email_in_bucket_iam",
			mutateTF: func(s string) string {
				return s + `
resource "google_storage_bucket_iam_member" "hardcoded_soak_sa" {
  bucket = var.ci_offload_bucket
  role   = "roles/storage.objectUser"
  member = "serviceAccount:bq-otel-exporter-soak@my-project.iam.gserviceaccount.com"
}
`
			},
			wantSub: "google_storage_bucket_iam_member.hardcoded_soak_sa",
		},
		{
			name: "soak_resource_gated_on_offload_bucket",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_service_account" "github_soak"`,
					`count        = var.enable_github_soak_wif ? 1 : 0`,
					`count        = var.enable_github_soak_wif && var.ci_offload_bucket != "" ? 1 : 0`)
			},
			wantSub: "[soak_only_no_bucket] google_service_account.github_soak",
		},
		{
			name: "heredoc_with_unbalanced_braces_still_catches_subsequent_soak_resource",
			otherTF: func(m map[string]string) map[string]string {
				out := mapsCopy(m)
				out["deploy/terraform/main.tf"] += `
resource "google_bigquery_routine" "heredoc_brace_regression" {
  definition_body = <<-EOT
    SELECT '{' AS open_brace
    }
  EOT
}

resource "google_storage_bucket_iam_member" "after_heredoc_soak_grant" {
  bucket = "some-bucket"
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.github_soak[0].email}"
}
`
				return out
			},
			wantSub: "google_storage_bucket_iam_member.after_heredoc_soak_grant",
		},
		{
			name: "pool_collision_precondition_negation_removed",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_iam_workload_identity_pool" "github_soak"`,
					`condition     = !(var.enable_github_wif && var.ci_soak_workload_identity_pool_id == var.ci_workload_identity_pool_id)`,
					`condition     = (var.enable_github_wif && var.ci_soak_workload_identity_pool_id == var.ci_workload_identity_pool_id)`)
			},
			wantSub: "google_iam_workload_identity_pool.github_soak precondition",
		},
		{
			name: "sa_collision_precondition_negation_removed",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_service_account" "github_soak"`,
					`condition     = !(var.enable_github_wif && var.ci_soak_service_account_id == var.ci_service_account_id)`,
					`condition     = (var.enable_github_wif && var.ci_soak_service_account_id == var.ci_service_account_id)`)
			},
			wantSub: "google_service_account.github_soak precondition",
		},
		{
			name: "pool_collision_precondition_uses_wrong_flag",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_iam_workload_identity_pool" "github_soak"`,
					`condition     = !(var.enable_github_wif && var.ci_soak_workload_identity_pool_id == var.ci_workload_identity_pool_id)`,
					`condition     = !(var.enable_github_soak_wif && var.ci_soak_workload_identity_pool_id == var.ci_workload_identity_pool_id)`)
			},
			wantSub: "google_iam_workload_identity_pool.github_soak precondition",
		},
		{
			name: "ci_flag_copied_onto_soak_provider",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `resource "google_iam_workload_identity_pool_provider" "github_soak"`,
					`count                              = var.enable_github_soak_wif ? 1 : 0`,
					`count                              = var.enable_github_wif ? 1 : 0`)
			},
			wantSub: "google_iam_workload_identity_pool_provider.github_soak",
		},
		{
			name: "soak_output_ternary_polarity_inverted",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `output "ci_soak_workload_identity_provider"`,
					`value       = var.enable_github_soak_wif ? google_iam_workload_identity_pool_provider.github_soak[0].name : null`,
					`value       = var.enable_github_soak_wif ? null : google_iam_workload_identity_pool_provider.github_soak[0].name`)
			},
			wantSub: "ci_soak_workload_identity_provider",
		},
		{
			name: "soak_output_checks_wrong_flag",
			mutateTF: func(s string) string {
				return testsupport.ReplaceTerraformBlock(s, `output "ci_soak_service_account_email"`,
					`value       = var.enable_github_soak_wif ? google_service_account.github_soak[0].email : null`,
					`value       = var.enable_github_wif ? google_service_account.github_soak[0].email : null`)
			},
			wantSub: "ci_soak_service_account_email",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tf := baseTF
			if tc.mutateTF != nil {
				tf = tc.mutateTF(baseTF)
				if tf == baseTF {
					t.Fatalf("mutation %s did not change ci_wif.tf", tc.name)
				}
			}
			otherTF := baseOtherTF
			if tc.otherTF != nil {
				otherTF = tc.otherTF(baseOtherTF)
			}
			errs := runAllChecks(tf, otherTF)
			if !slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, tc.wantSub) }) {
				t.Fatalf("expected failure containing %q, got %v", tc.wantSub, errs)
			}
		})
	}
}

func TestTerraformWIFHCLScannerSkipsHeredocBraces(t *testing.T) {
	baseTF := testsupport.ReadRepoText(t, "deploy/terraform/ci_wif.tf")
	baseOtherTF := readOtherTerraformFiles(t, "deploy/terraform/ci_wif.tf")
	baseSoakWF := testsupport.ReadRepoText(t, soakWorkflowRelPath)
	baseCIWF := testsupport.ReadRepoText(t, ".github/workflows/live-integration.yml")

	otherTF := mapsCopy(baseOtherTF)
	otherTF["deploy/terraform/main.tf"] += `
resource "google_bigquery_routine" "heredoc_with_braces" {
  definition_body = <<-EOT
    SELECT '{' AS open_brace
    }
  EOT
  query_plain = <<SQL
    SELECT '{' AS open_brace
    }
  SQL
}
`
	if errs := checkTerraformWIFAlignment(baseTF, otherTF, baseSoakWF, baseCIWF); len(errs) > 0 {
		t.Fatalf("expected heredoc braces in <<-EOT and <<SQL to parse cleanly, got %v", errs)
	}
}

func mapsCopy(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func readOtherTerraformFiles(t *testing.T, excludeRelPath string) map[string]string {
	t.Helper()
	repoRoot := testsupport.RepoRoot(t)
	tfDir := filepath.Join(repoRoot, "deploy", "terraform")
	entries, err := os.ReadDir(tfDir)
	if err != nil {
		t.Fatalf("reading %s: %v", tfDir, err)
	}
	out := make(map[string]string)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tf") {
			continue
		}
		rel := filepath.ToSlash(filepath.Join("deploy/terraform", entry.Name()))
		if rel == excludeRelPath {
			continue
		}
		out[rel] = testsupport.ReadRepoText(t, rel)
	}
	return out
}

func checkWIFProviderOIDC(tf string, spec wifProviderSpec) []string {
	var errs []string
	cleanTF := stripHCLComments(tf)
	blocks, err := parseTopLevelHCLBlocks(cleanTF)
	if err != nil {
		return []string{fmt.Sprintf("parsing ci_wif.tf: %v", err)}
	}

	workflowRefDefault, err := parseStringVarDefault(blocks, spec.workflowRefVar)
	if err != nil {
		errs = append(errs, err.Error())
	}
	allowedEventsDefault, err := parseStringListVarDefault(blocks, spec.allowedEventsVar)
	if err != nil {
		errs = append(errs, err.Error())
	}

	providerBlock, ok := findTFBlock(blocks, "resource", "google_iam_workload_identity_pool_provider", spec.resourceName)
	if !ok {
		return append(errs, fmt.Sprintf("deploy/terraform/ci_wif.tf missing resource \"google_iam_workload_identity_pool_provider\" %q block", spec.resourceName))
	}

	body, err := parseHCLBody(providerBlock.body)
	if err != nil {
		return append(errs, fmt.Sprintf("parsing %s provider body: %v", spec.resourceName, err))
	}

	if gotPool, ok := body.attrs["workload_identity_pool_id"]; !ok || gotPool != "google_iam_workload_identity_pool."+spec.resourceName+"[0].workload_identity_pool_id" {
		errs = append(errs, fmt.Sprintf("%s workload_identity_pool_id = %q, want google_iam_workload_identity_pool.%s[0].workload_identity_pool_id", spec.resourceName, gotPool, spec.resourceName))
	}

	oidcBlocks := body.nested["oidc"]
	if len(oidcBlocks) != 1 {
		errs = append(errs, fmt.Sprintf("%s has %d oidc blocks, want 1", spec.resourceName, len(oidcBlocks)))
	} else {
		oidcBody, oidcErr := parseHCLBody(oidcBlocks[0].body)
		if oidcErr != nil {
			errs = append(errs, fmt.Sprintf("%s oidc block parse error: %v", spec.resourceName, oidcErr))
		} else {
			issuer, litErr := parseHCLStringLiteral(oidcBody.attrs["issuer_uri"])
			if litErr != nil || issuer != "https://token.actions.githubusercontent.com" {
				errs = append(errs, fmt.Sprintf("%s oidc.issuer_uri = %q (err=%v), want \"https://token.actions.githubusercontent.com\"", spec.resourceName, oidcBody.attrs["issuer_uri"], litErr))
			}
		}
	}

	lifecycleBlocks := body.nested["lifecycle"]
	if len(lifecycleBlocks) != 1 {
		errs = append(errs, fmt.Sprintf("%s missing lifecycle precondition requiring numeric GitHub IDs", spec.resourceName))
	} else {
		lcBody, lcErr := parseHCLBody(lifecycleBlocks[0].body)
		switch {
		case lcErr != nil:
			errs = append(errs, fmt.Sprintf("%s lifecycle parse error: %v", spec.resourceName, lcErr))
		case len(lcBody.nested["precondition"]) != 1:
			errs = append(errs, fmt.Sprintf("%s lifecycle has %d preconditions, want 1", spec.resourceName, len(lcBody.nested["precondition"])))
		default:
			preBody, preErr := parseHCLBody(lcBody.nested["precondition"][0].body)
			if preErr != nil {
				errs = append(errs, fmt.Sprintf("%s precondition parse error: %v", spec.resourceName, preErr))
			} else {
				condExpr := preBody.attrs["condition"]
				for _, idCase := range []struct {
					label  string
					repoID string
					owner  string
					want   bool
				}{
					{"valid_numeric_ids", "123456789", "987654321", true},
					{"empty_repo_id", "", "987654321", false},
					{"empty_owner_id", "123456789", "", false},
					{"non_numeric_repo_id", "abc", "987654321", false},
					{"zero_owner_id", "123456789", "0", false},
				} {
					v, evalErr := evalHCLExpr(condExpr, map[string]hclVal{
						"var.github_repository_id":       hclString(idCase.repoID),
						"var.github_repository_owner_id": hclString(idCase.owner),
					})
					if evalErr != nil || v.kind != hclKindBool || v.b != idCase.want {
						errs = append(errs, fmt.Sprintf("%s precondition(%s) = (%v, %v), want %v", spec.resourceName, idCase.label, v, evalErr, idCase.want))
					}
				}
			}
		}
	}

	mapExpr, hasMapping := body.attrs["attribute_mapping"]
	if !hasMapping {
		return append(errs, fmt.Sprintf("%s missing attribute_mapping", spec.resourceName))
	}
	mapping, mapErr := parseHCLStringMap(mapExpr)
	if mapErr != nil {
		return append(errs, fmt.Sprintf("%s attribute_mapping parse error: %v", spec.resourceName, mapErr))
	}

	// attribute.workflow_ref MUST map from assertion.workflow_ref (always present
	// on schedule and workflow_dispatch), never assertion.job_workflow_ref.
	for attrKey, wantClaim := range map[string]string{
		"google.subject":                "assertion.sub",
		"attribute.actor":               "assertion.actor",
		"attribute.repository":          "assertion.repository",
		"attribute.repository_id":       "assertion.repository_id",
		"attribute.repository_owner_id": "assertion.repository_owner_id",
		"attribute.ref":                 "assertion.ref",
		"attribute.workflow_ref":        "assertion.workflow_ref",
		"attribute.event_name":          "assertion.event_name",
	} {
		if got := mapping[attrKey]; got != wantClaim {
			errs = append(errs, fmt.Sprintf("%s attribute_mapping[%q] = %q, want %q", spec.resourceName, attrKey, got, wantClaim))
		}
	}

	condRaw, hasCond := body.attrs["attribute_condition"]
	if !hasCond {
		return append(errs, fmt.Sprintf("%s missing attribute_condition", spec.resourceName))
	}
	if !strings.HasPrefix(strings.TrimSpace(condRaw), `join(" && "`) {
		errs = append(errs, fmt.Sprintf("%s attribute_condition must use join(\" && \", [...]), got %s", spec.resourceName, condRaw))
	}

	const (
		cfgRepo    = "GoogleCloudPlatform/BQ-OTEL-Exporter"
		cfgRepoID  = "123456789"
		cfgOwnerID = "987654321"
	)
	if len(errs) > 0 {
		return errs
	}

	renderedVal, evalErr := evalHCLExpr(condRaw, map[string]hclVal{
		"var.github_repository":          hclString(cfgRepo),
		"var.github_repository_id":       hclString(cfgRepoID),
		"var.github_repository_owner_id": hclString(cfgOwnerID),
		"var." + spec.workflowRefVar:     hclString(workflowRefDefault),
		"var." + spec.allowedEventsVar:   hclList(allowedEventsDefault),
	})
	if evalErr != nil || renderedVal.kind != hclKindStr {
		return append(errs, fmt.Sprintf("%s attribute_condition evaluation error: %v (val=%v)", spec.resourceName, evalErr, renderedVal))
	}
	renderedCEL := renderedVal.s

	celAST, celErr := parseCEL(renderedCEL)
	if celErr != nil {
		return append(errs, fmt.Sprintf("%s rendered attribute_condition %q CEL parse error: %v", spec.resourceName, renderedCEL, celErr))
	}

	if astErr := verifyCELConjunctionStructure(celAST, cfgRepo, cfgRepoID, cfgOwnerID, workflowRefDefault, allowedEventsDefault); astErr != nil {
		errs = append(errs, fmt.Sprintf("%s attribute_condition structure violation: %v\nrendered CEL: %s", spec.resourceName, astErr, renderedCEL))
	}

	// evaluateWIF simulates GCP Workload Identity Pool Provider attribute_mapping +
	// parsed active attribute_condition against a raw GitHub Actions OIDC JWT assertion payload.
	evaluateWIF := func(assertion map[string]string) (bool, error) {
		attrs := make(map[string]string, len(mapping))
		for attrKey, expr := range mapping {
			claimName := strings.TrimPrefix(expr, "assertion.")
			attrs[attrKey] = assertion[claimName]
		}
		return evalCEL(celAST, attrs)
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
			"workflow_ref": cfgRepo + "/" + spec.workflowPath + "@refs/heads/main",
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
				m["workflow_ref"] = cfgRepo + "/" + spec.otherWorkflowPath + "@refs/heads/main"
			},
			want: false,
		},
		{
			name: "6. negative: tag ref",
			mutate: func(m map[string]string) {
				m["ref"] = "refs/tags/v0.1.0"
				m["workflow_ref"] = cfgRepo + "/" + spec.workflowPath + "@refs/tags/v0.1.0"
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
		{
			name: "8. negative: wrong repository_id",
			mutate: func(m map[string]string) {
				m["repository_id"] = "999999999"
			},
			want: false,
		},
		{
			name: "9. negative: wrong repository",
			mutate: func(m map[string]string) {
				m["repository"] = "evil-org/BQ-OTEL-Exporter"
			},
			want: false,
		},
		{
			name: "10. negative: non-main branch ref",
			mutate: func(m map[string]string) {
				m["ref"] = "refs/heads/feature"
				m["workflow_ref"] = cfgRepo + "/" + spec.workflowPath + "@refs/heads/feature"
			},
			want: false,
		},
		{
			name: "11. negative: missing workflow_ref with only job_workflow_ref",
			mutate: func(m map[string]string) {
				m["job_workflow_ref"] = m["workflow_ref"]
				delete(m, "workflow_ref")
			},
			want: false,
		},
		{
			name: "12. negative: empty event_name",
			mutate: func(m map[string]string) {
				m["event_name"] = ""
			},
			want: false,
		},
	}

	for _, tc := range cases {
		claims := validBase()
		tc.mutate(claims)
		got, simErr := evaluateWIF(claims)
		if simErr != nil {
			errs = append(errs, fmt.Sprintf("%s/%s: evaluateWIF error: %v", spec.resourceName, tc.name, simErr))
			continue
		}
		if got != tc.want {
			errs = append(errs, fmt.Sprintf("%s/%s: evaluateWIF = %v, want %v (claims=%v, cel=%s)", spec.resourceName, tc.name, got, tc.want, claims, renderedCEL))
		}
	}
	return errs
}

func checkTerraformWIFAlignment(tf string, otherTF map[string]string, soakWorkflowRaw, ciWorkflowRaw string) []string {
	var errs []string
	cleanTF := stripHCLComments(tf)
	blocks, err := parseTopLevelHCLBlocks(cleanTF)
	if err != nil {
		return []string{fmt.Sprintf("parsing ci_wif.tf: %v", err)}
	}

	// 1. Variable defaults and exact trigger set alignment for both workflows.
	for _, flagVar := range []string{"enable_github_wif", "enable_github_soak_wif"} {
		blk, ok := findTFBlock(blocks, "variable", flagVar, "")
		if !ok {
			errs = append(errs, fmt.Sprintf("ci_wif.tf missing variable %q", flagVar))
			continue
		}
		body, bodyErr := parseHCLBody(blk.body)
		if bodyErr != nil || body.attrs["default"] != "false" {
			errs = append(errs, fmt.Sprintf("ci_wif.tf %s default = %q (err=%v), want \"false\" (opt-in)", flagVar, body.attrs["default"], bodyErr))
		}
	}

	if got, vErr := parseStringVarDefault(blocks, "github_workflow_ref"); vErr != nil || got != ciWIFProviderSpec.workflowPath {
		errs = append(errs, fmt.Sprintf("ci_wif.tf github_workflow_ref default = %q (err=%v), want %q", got, vErr, ciWIFProviderSpec.workflowPath))
	}
	if got, vErr := parseStringVarDefault(blocks, "github_soak_workflow_ref"); vErr != nil || got != soakWorkflowRelPath {
		errs = append(errs, fmt.Sprintf("ci_wif.tf github_soak_workflow_ref default = %q (err=%v), want %q", got, vErr, soakWorkflowRelPath))
	}

	errs = append(errs, checkExactTriggerSet(blocks, "github_soak_allowed_events", soakWorkflowRelPath, soakWorkflowRaw)...)
	errs = append(errs, checkExactTriggerSet(blocks, "github_allowed_events", ".github/workflows/live-integration.yml", ciWorkflowRaw)...)

	ciPoolDefault, err := parseStringVarDefault(blocks, "ci_workload_identity_pool_id")
	if err != nil {
		errs = append(errs, err.Error())
	}
	soakPoolDefault, err := parseStringVarDefault(blocks, "ci_soak_workload_identity_pool_id")
	if err != nil {
		errs = append(errs, err.Error())
	}
	if soakPoolDefault == "" || soakPoolDefault == ciPoolDefault {
		errs = append(errs, fmt.Sprintf("ci_soak_workload_identity_pool_id default = %q, want non-empty ID distinct from %q", soakPoolDefault, ciPoolDefault))
	}

	ciSADefault, err := parseStringVarDefault(blocks, "ci_service_account_id")
	if err != nil {
		errs = append(errs, err.Error())
	}
	soakSADefault, err := parseStringVarDefault(blocks, "ci_soak_service_account_id")
	if err != nil {
		errs = append(errs, err.Error())
	}
	if soakSADefault == "" || soakSADefault == ciSADefault {
		errs = append(errs, fmt.Sprintf("ci_soak_service_account_id default = %q, want non-empty ID distinct from %q", soakSADefault, ciSADefault))
	}

	// 2. Collision precondition polarity checks for soak pool and soak service account.
	errs = append(errs, checkCollisionPrecondition(
		blocks,
		"google_iam_workload_identity_pool",
		"github_soak",
		"var.ci_soak_workload_identity_pool_id",
		"var.ci_workload_identity_pool_id",
	)...)
	errs = append(errs, checkCollisionPrecondition(
		blocks,
		"google_service_account",
		"github_soak",
		"var.ci_soak_service_account_id",
		"var.ci_service_account_id",
	)...)

	// 3. Exact impersonation member + role for both CI and Soak WIF bindings.
	errs = append(errs, checkWIFImpersonationBinding(blocks, "github_ci_wif_user", "github_ci")...)
	errs = append(errs, checkWIFImpersonationBinding(blocks, "github_soak_wif_user", "github_soak")...)

	// 4. Least-privilege BigQuery role on soak SA and CI SA.
	errs = append(errs, checkProjectBigQueryMember(blocks, "github_soak_bigquery_user", "github_soak")...)
	errs = append(errs, checkProjectBigQueryMember(blocks, "github_ci_bigquery_user", "github_ci")...)

	// 5. Strict positive allowlist for ALL soak references across ALL deploy/terraform/*.tf
	//    block kinds (resource, data, locals, module, output, etc.).
	var extraSoakTokens []string
	if soakPoolDefault != "" && soakPoolDefault != ciPoolDefault && len(soakPoolDefault) >= 6 {
		extraSoakTokens = append(extraSoakTokens, soakPoolDefault)
	}
	if soakSADefault != "" && soakSADefault != ciSADefault && len(soakSADefault) >= 6 {
		extraSoakTokens = append(extraSoakTokens, soakSADefault)
	}
	errs = append(errs, checkNoUnexpectedSoakGrants(blocks, "deploy/terraform/ci_wif.tf", true, extraSoakTokens)...)
	for relPath, raw := range otherTF {
		otherClean := stripHCLComments(raw)
		otherBlocks, parseErr := parseTopLevelHCLBlocks(otherClean)
		if parseErr != nil {
			errs = append(errs, fmt.Sprintf("parsing %s: %v", relPath, parseErr))
			continue
		}
		errs = append(errs, checkNoUnexpectedSoakGrants(otherBlocks, relPath, false, extraSoakTokens)...)
	}

	// 6. 2x2 flag-gating matrix over neither / CI-only / Soak-only / both flags enabled,
	//    validating resource counts and output values + matching resource existence.
	errs = append(errs, checkFlagGatingMatrix(blocks)...)

	return errs
}

func checkExactTriggerSet(blocks []tfBlock, varName, wfPath, wfRaw string) []string {
	tfEvents, err := parseStringListVarDefault(blocks, varName)
	if err != nil {
		return []string{err.Error()}
	}
	var wf struct {
		On map[string]any `yaml:"on"`
	}
	if err := yaml.Unmarshal([]byte(wfRaw), &wf); err != nil {
		return []string{fmt.Sprintf("unmarshaling %s: %v", wfPath, err)}
	}
	wfEvents := make([]string, 0, len(wf.On))
	for trig := range wf.On {
		wfEvents = append(wfEvents, trig)
	}
	sort.Strings(wfEvents)

	tfSorted := slices.Clone(tfEvents)
	sort.Strings(tfSorted)
	if !slices.Equal(tfSorted, wfEvents) {
		return []string{fmt.Sprintf("ci_wif.tf %s default %q must match %s on triggers %q as an exact set", varName, tfSorted, wfPath, wfEvents)}
	}
	return nil
}

func checkCollisionPrecondition(blocks []tfBlock, resType, resName, soakIDVar, ciIDVar string) []string {
	blk, ok := findTFBlock(blocks, "resource", resType, resName)
	if !ok {
		return []string{fmt.Sprintf("ci_wif.tf missing resource %s.%s", resType, resName)}
	}
	body, err := parseHCLBody(blk.body)
	if err != nil {
		return []string{fmt.Sprintf("%s.%s parse error: %v", resType, resName, err)}
	}
	lcs := body.nested["lifecycle"]
	if len(lcs) != 1 {
		return []string{fmt.Sprintf("%s.%s missing lifecycle precondition guarding ID collision", resType, resName)}
	}
	lcBody, err := parseHCLBody(lcs[0].body)
	if err != nil {
		return []string{fmt.Sprintf("%s.%s lifecycle parse error: %v", resType, resName, err)}
	}
	pres := lcBody.nested["precondition"]
	if len(pres) != 1 {
		return []string{fmt.Sprintf("%s.%s lifecycle has %d preconditions, want 1", resType, resName, len(pres))}
	}
	preBody, err := parseHCLBody(pres[0].body)
	if err != nil {
		return []string{fmt.Sprintf("%s.%s precondition parse error: %v", resType, resName, err)}
	}
	condExpr, ok := preBody.attrs["condition"]
	if !ok {
		return []string{fmt.Sprintf("%s.%s precondition missing condition", resType, resName)}
	}

	var errs []string
	// Resource exists only when enable_github_soak_wif is true; test the full
	// (enable_github_wif x enable_github_soak_wif x sameID) matrix.
	for _, tc := range []struct {
		enableCI   bool
		enableSoak bool
		sameID     bool
		want       bool
	}{
		{enableCI: false, enableSoak: true, sameID: false, want: true},
		{enableCI: false, enableSoak: true, sameID: true, want: true},
		{enableCI: true, enableSoak: true, sameID: false, want: true},
		{enableCI: true, enableSoak: true, sameID: true, want: false},
	} {
		soakID := "soak-id"
		ciID := "ci-id"
		if tc.sameID {
			soakID = "shared-id"
			ciID = "shared-id"
		}
		v, evalErr := evalHCLExpr(condExpr, map[string]hclVal{
			"var.enable_github_wif":      hclBool(tc.enableCI),
			"var.enable_github_soak_wif": hclBool(tc.enableSoak),
			soakIDVar:                    hclString(soakID),
			ciIDVar:                      hclString(ciID),
		})
		if evalErr != nil || v.kind != hclKindBool || v.b != tc.want {
			errs = append(errs, fmt.Sprintf("%s.%s precondition(enable_github_wif=%v, enable_github_soak_wif=%v, sameID=%v) = (%v, %v), want %v",
				resType, resName, tc.enableCI, tc.enableSoak, tc.sameID, v, evalErr, tc.want))
		}
	}
	return errs
}

func checkWIFImpersonationBinding(blocks []tfBlock, bindingName, targetPrefix string) []string {
	blk, ok := findTFBlock(blocks, "resource", "google_service_account_iam_member", bindingName)
	if !ok {
		return []string{fmt.Sprintf("ci_wif.tf missing resource google_service_account_iam_member.%s", bindingName)}
	}
	body, err := parseHCLBody(blk.body)
	if err != nil {
		return []string{fmt.Sprintf("%s parse error: %v", bindingName, err)}
	}

	var errs []string
	wantSA := "google_service_account." + targetPrefix + "[0].name"
	if got := body.attrs["service_account_id"]; got != wantSA {
		errs = append(errs, fmt.Sprintf("%s service_account_id = %q, want %q", bindingName, got, wantSA))
	}
	role, roleErr := parseHCLStringLiteral(body.attrs["role"])
	if roleErr != nil || role != "roles/iam.workloadIdentityUser" {
		errs = append(errs, fmt.Sprintf("%s role = %q (err=%v), want \"roles/iam.workloadIdentityUser\"", bindingName, body.attrs["role"], roleErr))
	}

	const (
		sentinelPool = "projects/123456/locations/global/workloadIdentityPools/test-pool"
		sentinelRepo = "123456789"
	)
	memberVal, memberErr := evalHCLExpr(body.attrs["member"], map[string]hclVal{
		"google_iam_workload_identity_pool." + targetPrefix + "[0].name": hclString(sentinelPool),
		"var.github_repository_id":                                       hclString(sentinelRepo),
	})
	wantMember := "principalSet://iam.googleapis.com/" + sentinelPool + "/attribute.repository_id/" + sentinelRepo
	if memberErr != nil || memberVal.kind != hclKindStr || memberVal.s != wantMember {
		errs = append(errs, fmt.Sprintf("%s member resolves to %v (err=%v), want exact principalSet %q", bindingName, memberVal, memberErr, wantMember))
	}
	return errs
}

func checkProjectBigQueryMember(blocks []tfBlock, bindingName, targetPrefix string) []string {
	blk, ok := findTFBlock(blocks, "resource", "google_project_iam_member", bindingName)
	if !ok {
		return []string{fmt.Sprintf("ci_wif.tf missing resource google_project_iam_member.%s", bindingName)}
	}
	body, err := parseHCLBody(blk.body)
	if err != nil {
		return []string{fmt.Sprintf("%s parse error: %v", bindingName, err)}
	}

	var errs []string
	if got := body.attrs["project"]; got != "var.project_id" {
		errs = append(errs, fmt.Sprintf("%s project = %q, want var.project_id", bindingName, got))
	}
	role, roleErr := parseHCLStringLiteral(body.attrs["role"])
	if roleErr != nil || role != "roles/bigquery.user" {
		errs = append(errs, fmt.Sprintf("%s role = %q (err=%v), want \"roles/bigquery.user\"", bindingName, body.attrs["role"], roleErr))
	}
	const sentinelEmail = "runner@test-proj.iam.gserviceaccount.com"
	memberVal, memberErr := evalHCLExpr(body.attrs["member"], map[string]hclVal{
		"google_service_account." + targetPrefix + "[0].email": hclString(sentinelEmail),
	})
	wantMember := "serviceAccount:" + sentinelEmail
	if memberErr != nil || memberVal.kind != hclKindStr || memberVal.s != wantMember {
		errs = append(errs, fmt.Sprintf("%s member resolves to %v (err=%v), want %q", bindingName, memberVal, memberErr, wantMember))
	}
	return errs
}

func soakTokens(extra []string) []string {
	tokens := []string{
		"github_soak",
		"ci_soak_",
		"bq-otel-exporter-soak",
	}
	for _, tok := range extra {
		if tok != "" && !slices.Contains(tokens, tok) {
			tokens = append(tokens, tok)
		}
	}
	return tokens
}

func blockContainsSoakToken(blk tfBlock, tokens []string) (string, bool) {
	fields := []string{blk.kind, blk.resType, blk.resName, blk.body}
	for _, tok := range tokens {
		for _, field := range fields {
			if strings.Contains(field, tok) {
				return tok, true
			}
		}
	}
	return "", false
}

func formatBlockLabel(blk tfBlock) string {
	switch {
	case blk.resType != "" && blk.resName != "":
		return fmt.Sprintf("%s (%s.%s)", blk.kind, blk.resType, blk.resName)
	case blk.resType != "":
		return fmt.Sprintf("%s (%s)", blk.kind, blk.resType)
	default:
		return blk.kind
	}
}

func isAllowedCIWIFSoakBlock(blk tfBlock) bool {
	switch blk.kind {
	case "variable":
		return true
	case "resource":
		switch blk.resType + "." + blk.resName {
		case "google_iam_workload_identity_pool.github_soak",
			"google_iam_workload_identity_pool_provider.github_soak",
			"google_service_account.github_soak",
			"google_service_account_iam_member.github_soak_wif_user",
			"google_project_iam_member.github_soak_bigquery_user":
			return true
		default:
			return false
		}
	case "output":
		return blk.resType == "ci_soak_workload_identity_provider" ||
			blk.resType == "ci_soak_service_account_email"
	default:
		return false
	}
}

func checkNoUnexpectedSoakGrants(blocks []tfBlock, filePath string, isCIWIFFile bool, extraSoakTokens []string) []string {
	tokens := soakTokens(extraSoakTokens)
	var errs []string
	for _, blk := range blocks {
		if isCIWIFFile && blk.kind == "locals" {
			errs = append(errs, fmt.Sprintf("%s must not define locals blocks that could alias soak IAM bindings", filePath))
			continue
		}
		tok, hasSoak := blockContainsSoakToken(blk, tokens)
		if !hasSoak {
			continue
		}
		if !isCIWIFFile {
			errs = append(errs, fmt.Sprintf("%s unexpected %s referencing soak token %q", filePath, formatBlockLabel(blk), tok))
			continue
		}
		if !isAllowedCIWIFSoakBlock(blk) {
			errs = append(errs, fmt.Sprintf("%s unexpected %s referencing soak token %q", filePath, formatBlockLabel(blk), tok))
		}
	}

	if isCIWIFFile {
		offloadBlk, ok := findTFBlock(blocks, "resource", "google_storage_bucket_iam_member", "github_ci_offload_object_user")
		if !ok {
			errs = append(errs, "ci_wif.tf missing resource google_storage_bucket_iam_member.github_ci_offload_object_user")
		} else {
			body, err := parseHCLBody(offloadBlk.body)
			if err != nil {
				errs = append(errs, fmt.Sprintf("github_ci_offload_object_user parse error: %v", err))
			} else {
				const sentinelCIEmail = "ci@test-proj.iam.gserviceaccount.com"
				memberVal, memberErr := evalHCLExpr(body.attrs["member"], map[string]hclVal{
					"google_service_account.github_ci[0].email": hclString(sentinelCIEmail),
				})
				if memberErr != nil || memberVal.kind != hclKindStr || memberVal.s != "serviceAccount:"+sentinelCIEmail {
					errs = append(errs, fmt.Sprintf("github_ci_offload_object_user member resolves to %v (err=%v), want serviceAccount:%s", memberVal, memberErr, sentinelCIEmail))
				}
			}
		}
	}
	return errs
}

func checkFlagGatingMatrix(blocks []tfBlock) []string {
	type resSpec struct {
		resType       string
		resName       string
		wantCountFunc func(ciOn, soakOn, hasBucket bool) int
	}
	resources := []resSpec{
		{"google_iam_workload_identity_pool", "github_ci", func(ciOn, _, _ bool) int { return boolToInt(ciOn) }},
		{"google_iam_workload_identity_pool_provider", "github_ci", func(ciOn, _, _ bool) int { return boolToInt(ciOn) }},
		{"google_service_account", "github_ci", func(ciOn, _, _ bool) int { return boolToInt(ciOn) }},
		{"google_service_account_iam_member", "github_ci_wif_user", func(ciOn, _, _ bool) int { return boolToInt(ciOn) }},
		{"google_project_iam_member", "github_ci_bigquery_user", func(ciOn, _, _ bool) int { return boolToInt(ciOn) }},
		{"google_storage_bucket_iam_member", "github_ci_offload_object_user", func(ciOn, _, hasBucket bool) int { return boolToInt(ciOn && hasBucket) }},
		{"google_iam_workload_identity_pool", "github_soak", func(_, soakOn, _ bool) int { return boolToInt(soakOn) }},
		{"google_iam_workload_identity_pool_provider", "github_soak", func(_, soakOn, _ bool) int { return boolToInt(soakOn) }},
		{"google_service_account", "github_soak", func(_, soakOn, _ bool) int { return boolToInt(soakOn) }},
		{"google_service_account_iam_member", "github_soak_wif_user", func(_, soakOn, _ bool) int { return boolToInt(soakOn) }},
		{"google_project_iam_member", "github_soak_bigquery_user", func(_, soakOn, _ bool) int { return boolToInt(soakOn) }},
	}

	countExprs := make(map[string]string, len(resources))
	var errs []string
	for _, r := range resources {
		key := r.resType + "." + r.resName
		blk, ok := findTFBlock(blocks, "resource", r.resType, r.resName)
		if !ok {
			errs = append(errs, fmt.Sprintf("ci_wif.tf missing resource %s", key))
			continue
		}
		body, err := parseHCLBody(blk.body)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s parse error: %v", key, err))
			continue
		}
		cExpr, hasCount := body.attrs["count"]
		if !hasCount {
			errs = append(errs, fmt.Sprintf("%s missing count attribute", key))
			continue
		}
		countExprs[key] = cExpr
	}

	type outSpec struct {
		name     string
		wantRes  string
		wantRef  string
		wantVar  string
		soakOnly bool
	}
	outputs := []outSpec{
		{
			name:     "ci_workload_identity_provider",
			wantRes:  "google_iam_workload_identity_pool_provider.github_ci",
			wantRef:  "google_iam_workload_identity_pool_provider.github_ci[0].name",
			wantVar:  "GCP_WORKLOAD_IDENTITY_PROVIDER",
			soakOnly: false,
		},
		{
			name:     "ci_service_account_email",
			wantRes:  "google_service_account.github_ci",
			wantRef:  "google_service_account.github_ci[0].email",
			wantVar:  "GCP_SERVICE_ACCOUNT",
			soakOnly: false,
		},
		{
			name:     "ci_soak_workload_identity_provider",
			wantRes:  "google_iam_workload_identity_pool_provider.github_soak",
			wantRef:  "google_iam_workload_identity_pool_provider.github_soak[0].name",
			wantVar:  "GCP_SOAK_WORKLOAD_IDENTITY_PROVIDER",
			soakOnly: true,
		},
		{
			name:     "ci_soak_service_account_email",
			wantRes:  "google_service_account.github_soak",
			wantRef:  "google_service_account.github_soak[0].email",
			wantVar:  "GCP_SOAK_SERVICE_ACCOUNT",
			soakOnly: true,
		},
	}

	outputValueExprs := make(map[string]string, len(outputs))
	for _, out := range outputs {
		blk, ok := findTFBlock(blocks, "output", out.name, "")
		if !ok {
			errs = append(errs, fmt.Sprintf("ci_wif.tf missing output %q", out.name))
			continue
		}
		body, err := parseHCLBody(blk.body)
		if err != nil {
			errs = append(errs, fmt.Sprintf("output %q parse error: %v", out.name, err))
			continue
		}
		desc, descErr := parseHCLStringLiteral(body.attrs["description"])
		if descErr != nil || !strings.Contains(desc, out.wantVar) {
			errs = append(errs, fmt.Sprintf("output %q description = %q (err=%v), want reference to %s", out.name, body.attrs["description"], descErr, out.wantVar))
		}
		valExpr, hasVal := body.attrs["value"]
		if !hasVal {
			errs = append(errs, fmt.Sprintf("output %q missing value", out.name))
			continue
		}
		outputValueExprs[out.name] = valExpr
	}

	if len(errs) > 0 {
		return errs
	}

	// Evaluate the full 2x2 flag matrix (neither, CI-only, Soak-only, both) plus offload bucket toggle.
	for _, flags := range []struct {
		label     string
		ciOn      bool
		soakOn    bool
		hasBucket bool
	}{
		{"neither", false, false, false},
		{"ci_only_no_bucket", true, false, false},
		{"ci_only_with_bucket", true, false, true},
		{"soak_only_no_bucket", false, true, false},
		{"soak_only_with_bucket", false, true, true},
		{"both", true, true, true},
	} {
		bucket := ""
		if flags.hasBucket {
			bucket = "ci-offload-bucket"
		}
		env := map[string]hclVal{
			"var.enable_github_wif":      hclBool(flags.ciOn),
			"var.enable_github_soak_wif": hclBool(flags.soakOn),
			"var.ci_offload_bucket":      hclString(bucket),
		}
		counts := make(map[string]int, len(resources))
		for _, r := range resources {
			key := r.resType + "." + r.resName
			val, err := evalHCLExpr(countExprs[key], env)
			if err != nil || val.kind != hclKindInt {
				errs = append(errs, fmt.Sprintf("[%s] %s count eval error: (%v, %v)", flags.label, key, val, err))
				continue
			}
			wantCount := r.wantCountFunc(flags.ciOn, flags.soakOn, flags.hasBucket)
			if val.i != wantCount {
				errs = append(errs, fmt.Sprintf("[%s] %s count = %d, want %d (expr=%s)", flags.label, key, val.i, wantCount, countExprs[key]))
			}
			counts[key] = val.i
		}

		for _, out := range outputs {
			val, err := evalHCLExpr(outputValueExprs[out.name], env)
			if err != nil {
				errs = append(errs, fmt.Sprintf("[%s] output %q value eval error: %v", flags.label, out.name, err))
				continue
			}
			wantActive := flags.ciOn
			if out.soakOnly {
				wantActive = flags.soakOn
			}
			if !wantActive {
				if val.kind != hclKindNull {
					errs = append(errs, fmt.Sprintf("[%s] output %q = %v, want null", flags.label, out.name, val))
				}
				continue
			}
			if val.kind != hclKindRef || val.s != out.wantRef {
				errs = append(errs, fmt.Sprintf("[%s] output %q = %v, want ref %q", flags.label, out.name, val, out.wantRef))
				continue
			}
			if counts[out.wantRes] < 1 {
				errs = append(errs, fmt.Sprintf("[%s] output %q references %s while that resource has count=%d", flags.label, out.name, out.wantRef, counts[out.wantRes]))
			}
		}
	}

	return errs
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --- HCL comment stripping, block parsing, and expression evaluation ---

// stripHCLComments removes #, //, and /* ... */ comments outside HCL string
// literals, template interpolations, and heredocs while preserving newlines.
func stripHCLComments(src string) string {
	type frameKind int
	const (
		frameString frameKind = iota
		frameInterp
	)
	type frame struct {
		kind       frameKind
		braceDepth int
	}

	var out strings.Builder
	out.Grow(len(src))
	var stack []frame
	i := 0
	for i < len(src) {
		inString := len(stack) > 0 && stack[len(stack)-1].kind == frameString
		if inString {
			ch := src[i]
			if ch == '\\' {
				out.WriteByte(ch)
				i++
				if i < len(src) {
					out.WriteByte(src[i])
					i++
				}
				continue
			}
			if (ch == '$' || ch == '%') && i+1 < len(src) && src[i+1] == ch {
				out.WriteByte(ch)
				out.WriteByte(ch)
				i += 2
				continue
			}
			if (ch == '$' || ch == '%') && i+1 < len(src) && src[i+1] == '{' {
				out.WriteByte(ch)
				out.WriteByte('{')
				stack = append(stack, frame{kind: frameInterp, braceDepth: 1})
				i += 2
				continue
			}
			if ch == '"' {
				out.WriteByte(ch)
				stack = stack[:len(stack)-1]
				i++
				continue
			}
			out.WriteByte(ch)
			i++
			continue
		}

		// Code mode (top-level or inside ${...} / %{...}).
		ch := src[i]
		if ch == '#' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '/' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '*' {
			out.WriteByte(' ')
			i += 2
			for i < len(src) {
				if src[i] == '*' && i+1 < len(src) && src[i+1] == '/' {
					i += 2
					break
				}
				if src[i] == '\n' {
					out.WriteByte('\n')
				}
				i++
			}
			continue
		}
		if ch == '<' && i+1 < len(src) && src[i+1] == '<' {
			if endIdx, _, ok := skipHeredoc(src, i); ok {
				out.WriteString(src[i:endIdx])
				i = endIdx
				continue
			}
		}
		if ch == '"' {
			out.WriteByte(ch)
			stack = append(stack, frame{kind: frameString})
			i++
			continue
		}
		if len(stack) > 0 && stack[len(stack)-1].kind == frameInterp {
			switch ch {
			case '{':
				stack[len(stack)-1].braceDepth++
			case '}':
				stack[len(stack)-1].braceDepth--
				if stack[len(stack)-1].braceDepth == 0 {
					stack = stack[:len(stack)-1]
				}
			}
		}
		out.WriteByte(ch)
		i++
	}
	return out.String()
}

func matchHeredocOpener(src string, idx int) (marker string, afterNewline int, ok bool) {
	if idx+2 >= len(src) || src[idx] != '<' || src[idx+1] != '<' {
		return "", 0, false
	}
	p := idx + 2
	if src[p] == '-' {
		p++
	}
	start := p
	for p < len(src) {
		c := src[p]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && (p == start || !isDigit) {
			break
		}
		p++
	}
	if p == start {
		return "", 0, false
	}
	marker = src[start:p]
	for p < len(src) && (src[p] == ' ' || src[p] == '\t' || src[p] == '\r') {
		p++
	}
	if p >= len(src) || src[p] != '\n' {
		return "", 0, false
	}
	return marker, p + 1, true
}

func skipHeredoc(src string, idx int) (endIdx int, closed, ok bool) {
	marker, i, ok := matchHeredocOpener(src, idx)
	if !ok {
		return idx, false, false
	}
	for i < len(src) {
		nextNL := strings.IndexByte(src[i:], '\n')
		var line string
		if nextNL < 0 {
			line = src[i:]
			i = len(src)
		} else {
			line = src[i : i+nextNL+1]
			i += nextNL + 1
		}
		// HCL2 permits leading horizontal whitespace on the closing delimiter
		// for both <<MARKER and <<-MARKER (the hyphen only strips body indent).
		trimmed := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if strings.TrimLeft(trimmed, " \t") == marker {
			return i, true, true
		}
	}
	return len(src), false, true
}

type tfBlock struct {
	kind    string
	resType string
	resName string
	body    string
}

func findTFBlock(blocks []tfBlock, kind, resType, resName string) (tfBlock, bool) {
	for _, b := range blocks {
		if b.kind == kind && b.resType == resType && b.resName == resName {
			return b, true
		}
	}
	return tfBlock{}, false
}

func parseTopLevelHCLBlocks(cleanTF string) ([]tfBlock, error) {
	var blocks []tfBlock
	i := 0
	for i < len(cleanTF) {
		for i < len(cleanTF) && unicode.IsSpace(rune(cleanTF[i])) {
			i++
		}
		if i >= len(cleanTF) {
			break
		}
		headerStart := i
		openBrace := findNextBraceAtZero(cleanTF, i)
		if openBrace < 0 {
			return nil, fmt.Errorf("unexpected trailing HCL content near %q", strings.TrimSpace(cleanTF[headerStart:]))
		}
		header := strings.TrimSpace(cleanTF[headerStart:openBrace])
		closeBrace, err := findMatchingDelimiter(cleanTF, openBrace, '{', '}')
		if err != nil {
			return nil, fmt.Errorf("block %q: %w", header, err)
		}
		blk, err := parseBlockHeader(header, cleanTF[openBrace+1:closeBrace])
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, blk)
		i = closeBrace + 1
	}
	return blocks, nil
}

func parseBlockHeader(header, body string) (tfBlock, error) {
	tokens, err := scanHeaderTokens(header)
	if err != nil || len(tokens) == 0 {
		return tfBlock{}, fmt.Errorf("invalid HCL block header %q: %w", header, err)
	}
	blk := tfBlock{kind: tokens[0], body: body}
	switch blk.kind {
	case "resource", "data":
		if len(tokens) != 3 {
			return tfBlock{}, fmt.Errorf("expected 2 labels on %q, got %d", header, len(tokens)-1)
		}
		blk.resType = tokens[1]
		blk.resName = tokens[2]
	case "variable", "output", "module":
		if len(tokens) != 2 {
			return tfBlock{}, fmt.Errorf("expected 1 label on %q, got %d", header, len(tokens)-1)
		}
		blk.resType = tokens[1]
	}
	return blk, nil
}

func scanHeaderTokens(header string) ([]string, error) {
	var tokens []string
	i := 0
	for i < len(header) {
		for i < len(header) && unicode.IsSpace(rune(header[i])) {
			i++
		}
		if i >= len(header) {
			break
		}
		if header[i] == '"' {
			lit, nextIdx, err := readQuotedRaw(header, i)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, lit[1:len(lit)-1])
			i = nextIdx
			continue
		}
		start := i
		for i < len(header) && !unicode.IsSpace(rune(header[i])) && header[i] != '"' {
			i++
		}
		tokens = append(tokens, header[start:i])
	}
	return tokens, nil
}

type hclBody struct {
	attrs  map[string]string
	nested map[string][]tfBlock
}

func parseHCLBody(body string) (hclBody, error) {
	res := hclBody{
		attrs:  make(map[string]string),
		nested: make(map[string][]tfBlock),
	}
	i := 0
	for i < len(body) {
		for i < len(body) && unicode.IsSpace(rune(body[i])) {
			i++
		}
		if i >= len(body) {
			break
		}
		stmtStart := i
		// Read first identifier.
		if !isTFWIFIdentStart(body[i]) {
			return res, fmt.Errorf("expected HCL attribute or nested block near %q", preview(body[i:]))
		}
		i++
		for i < len(body) && isTFWIFIdentCont(body[i]) {
			i++
		}
		ident := body[stmtStart:i]
		for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
			i++
		}
		if i < len(body) && body[i] == '=' && (i+1 >= len(body) || (body[i+1] != '=' && body[i+1] != '>')) {
			i++
			for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
				i++
			}
			exprEnd, err := findHCLExprEnd(body, i)
			if err != nil {
				return res, fmt.Errorf("attribute %s: %w", ident, err)
			}
			if _, dup := res.attrs[ident]; dup {
				return res, fmt.Errorf("duplicate attribute %s", ident)
			}
			res.attrs[ident] = strings.TrimSpace(body[i:exprEnd])
			i = exprEnd
			continue
		}

		// Nested block.
		openBrace := findNextBraceAtZero(body, stmtStart)
		if openBrace < 0 {
			return res, fmt.Errorf("unclosed nested block %q", ident)
		}
		closeBrace, err := findMatchingDelimiter(body, openBrace, '{', '}')
		if err != nil {
			return res, fmt.Errorf("nested block %s: %w", ident, err)
		}
		res.nested[ident] = append(res.nested[ident], tfBlock{
			kind: ident,
			body: body[openBrace+1 : closeBrace],
		})
		i = closeBrace + 1
	}
	return res, nil
}

func findNextBraceAtZero(s string, start int) int {
	for i := start; i < len(s); {
		if s[i] == '"' {
			_, nextIdx, err := readQuotedRaw(s, i)
			if err != nil {
				return -1
			}
			i = nextIdx
			continue
		}
		if s[i] == '<' && i+1 < len(s) && s[i+1] == '<' {
			if endIdx, closed, ok := skipHeredoc(s, i); ok {
				if !closed {
					return -1
				}
				i = endIdx
				continue
			}
		}
		if s[i] == '{' {
			return i
		}
		i++
	}
	return -1
}

func findMatchingDelimiter(s string, openIdx int, openCh, closeCh byte) (int, error) {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != openCh {
		return -1, fmt.Errorf("expected %c at %d", openCh, openIdx)
	}
	depth := 1
	i := openIdx + 1
	for i < len(s) {
		if s[i] == '"' {
			_, nextIdx, err := readQuotedRaw(s, i)
			if err != nil {
				return -1, err
			}
			i = nextIdx
			continue
		}
		if s[i] == '<' && i+1 < len(s) && s[i+1] == '<' {
			if endIdx, closed, ok := skipHeredoc(s, i); ok {
				if !closed {
					return -1, fmt.Errorf("unterminated heredoc")
				}
				i = endIdx
				continue
			}
		}
		switch s[i] {
		case openCh:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return i, nil
			}
		}
		i++
	}
	return -1, fmt.Errorf("unclosed %c", openCh)
}

func findHCLExprEnd(s string, start int) (int, error) {
	depth := 0
	i := start
	for i < len(s) {
		ch := s[i]
		if ch == '"' {
			_, nextIdx, err := readQuotedRaw(s, i)
			if err != nil {
				return -1, err
			}
			i = nextIdx
			continue
		}
		if ch == '<' && i+1 < len(s) && s[i+1] == '<' {
			if endIdx, closed, ok := skipHeredoc(s, i); ok {
				if !closed {
					return -1, fmt.Errorf("unterminated heredoc")
				}
				if depth == 0 {
					return endIdx, nil
				}
				i = endIdx
				continue
			}
		}
		switch ch {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i, nil
			}
			depth--
		case '\n':
			if depth == 0 {
				return i, nil
			}
		}
		i++
	}
	if depth != 0 {
		return -1, fmt.Errorf("unterminated HCL expression")
	}
	return i, nil
}

// readQuotedRaw reads an HCL "..." literal including nested ${...} / %{...} interpolations.
func readQuotedRaw(s string, start int) (string, int, error) {
	if start >= len(s) || s[start] != '"' {
		return "", start, fmt.Errorf("expected opening quote")
	}
	i := start + 1
	for i < len(s) {
		ch := s[i]
		if ch == '\\' {
			i += 2
			continue
		}
		if (ch == '$' || ch == '%') && i+1 < len(s) && s[i+1] == ch {
			i += 2
			continue
		}
		if (ch == '$' || ch == '%') && i+1 < len(s) && s[i+1] == '{' {
			closeIdx, err := findMatchingDelimiter(s, i+1, '{', '}')
			if err != nil {
				return "", start, err
			}
			i = closeIdx + 1
			continue
		}
		if ch == '"' {
			return s[start : i+1], i + 1, nil
		}
		i++
	}
	return "", start, fmt.Errorf("unterminated HCL string literal")
}

func parseStringVarDefault(blocks []tfBlock, varName string) (string, error) {
	blk, ok := findTFBlock(blocks, "variable", varName, "")
	if !ok {
		return "", fmt.Errorf("ci_wif.tf missing variable %q", varName)
	}
	body, err := parseHCLBody(blk.body)
	if err != nil {
		return "", fmt.Errorf("variable %q parse error: %w", varName, err)
	}
	defExpr, ok := body.attrs["default"]
	if !ok {
		return "", fmt.Errorf("variable %q missing default", varName)
	}
	val, err := parseHCLStringLiteral(defExpr)
	if err != nil {
		return "", fmt.Errorf("variable %q default %q: %w", varName, defExpr, err)
	}
	return val, nil
}

func parseStringListVarDefault(blocks []tfBlock, varName string) ([]string, error) {
	blk, ok := findTFBlock(blocks, "variable", varName, "")
	if !ok {
		return nil, fmt.Errorf("ci_wif.tf missing variable %q", varName)
	}
	body, err := parseHCLBody(blk.body)
	if err != nil {
		return nil, fmt.Errorf("variable %q parse error: %w", varName, err)
	}
	defExpr, ok := body.attrs["default"]
	if !ok {
		return nil, fmt.Errorf("variable %q missing default", varName)
	}
	listVal, err := evalHCLExpr(defExpr, nil)
	if err != nil {
		return nil, fmt.Errorf("variable %q default %q: %w", varName, defExpr, err)
	}
	if listVal.kind != hclKindList {
		return nil, fmt.Errorf("variable %q default %q is not a list", varName, defExpr)
	}
	seen := make(map[string]struct{}, len(listVal.list))
	for _, item := range listVal.list {
		if item == "" {
			return nil, fmt.Errorf("variable %q default contains empty event string", varName)
		}
		if _, dup := seen[item]; dup {
			return nil, fmt.Errorf("variable %q default contains duplicate event %q", varName, item)
		}
		seen[item] = struct{}{}
	}
	if len(listVal.list) == 0 {
		return nil, fmt.Errorf("variable %q default must not be empty", varName)
	}
	return listVal.list, nil
}

func parseHCLStringLiteral(expr string) (string, error) {
	v, err := evalHCLExpr(expr, nil)
	if err != nil {
		return "", err
	}
	if v.kind != hclKindStr {
		return "", fmt.Errorf("expected string literal, got %v", v)
	}
	return v.s, nil
}

func parseHCLStringMap(expr string) (map[string]string, error) {
	trimmed := strings.TrimSpace(expr)
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return nil, fmt.Errorf("expected { ... } map, got %q", expr)
	}
	inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	out := make(map[string]string)
	i := 0
	for i < len(inner) {
		for i < len(inner) && (unicode.IsSpace(rune(inner[i])) || inner[i] == ',') {
			i++
		}
		if i >= len(inner) {
			break
		}
		keyRaw, nextIdx, err := readQuotedRaw(inner, i)
		if err != nil {
			return nil, fmt.Errorf("map key near %q: %w", preview(inner[i:]), err)
		}
		key, err := parseHCLStringLiteral(keyRaw)
		if err != nil {
			return nil, err
		}
		i = nextIdx
		for i < len(inner) && unicode.IsSpace(rune(inner[i])) {
			i++
		}
		if i >= len(inner) || inner[i] != '=' {
			return nil, fmt.Errorf("expected '=' after map key %q", key)
		}
		i++
		for i < len(inner) && (inner[i] == ' ' || inner[i] == '\t') {
			i++
		}
		valRaw, valNext, err := readQuotedRaw(inner, i)
		if err != nil {
			return nil, fmt.Errorf("map value for %q: %w", key, err)
		}
		val, err := parseHCLStringLiteral(valRaw)
		if err != nil {
			return nil, err
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("duplicate attribute_mapping key %q", key)
		}
		out[key] = val
		i = valNext
	}
	return out, nil
}

// --- Minimal HCL Expression Evaluator ---

type hclKind int

const (
	hclKindNull hclKind = iota
	hclKindBool
	hclKindInt
	hclKindStr
	hclKindList
	hclKindRef
)

type hclVal struct {
	kind hclKind
	b    bool
	i    int
	s    string
	list []string
}

func hclBool(b bool) hclVal     { return hclVal{kind: hclKindBool, b: b} }
func hclString(s string) hclVal { return hclVal{kind: hclKindStr, s: s} }
func hclList(l []string) hclVal { return hclVal{kind: hclKindList, list: l} }

type hclParser struct {
	src string
	pos int
	env map[string]hclVal
}

func evalHCLExpr(expr string, env map[string]hclVal) (hclVal, error) {
	p := &hclParser{src: strings.TrimSpace(expr), env: env}
	if p.src == "" {
		return hclVal{}, fmt.Errorf("empty HCL expression")
	}
	v, err := p.parseTernary()
	if err != nil {
		return hclVal{}, err
	}
	p.skipWS()
	if p.pos < len(p.src) {
		return hclVal{}, fmt.Errorf("unexpected trailing HCL token near %q", preview(p.src[p.pos:]))
	}
	return v, nil
}

func (p *hclParser) skipWS() {
	for p.pos < len(p.src) && unicode.IsSpace(rune(p.src[p.pos])) {
		p.pos++
	}
}

func (p *hclParser) parseTernary() (hclVal, error) {
	cond, err := p.parseOr()
	if err != nil {
		return hclVal{}, err
	}
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '?' {
		p.pos++
		trueExprStart := p.pos
		trueVal, err := p.parseTernary()
		if err != nil {
			return hclVal{}, err
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return hclVal{}, fmt.Errorf("expected ':' in ternary near %q", preview(p.src[trueExprStart:]))
		}
		p.pos++
		falseVal, err := p.parseTernary()
		if err != nil {
			return hclVal{}, err
		}
		if cond.kind != hclKindBool {
			return hclVal{}, fmt.Errorf("ternary condition must be bool, got %v", cond)
		}
		if cond.b {
			return trueVal, nil
		}
		return falseVal, nil
	}
	return cond, nil
}

func (p *hclParser) parseOr() (hclVal, error) {
	left, err := p.parseAnd()
	if err != nil {
		return hclVal{}, err
	}
	for {
		p.skipWS()
		if strings.HasPrefix(p.src[p.pos:], "||") {
			p.pos += 2
			right, err := p.parseAnd()
			if err != nil {
				return hclVal{}, err
			}
			if left.kind != hclKindBool || right.kind != hclKindBool {
				return hclVal{}, fmt.Errorf("|| requires bool operands")
			}
			left = hclBool(left.b || right.b)
			continue
		}
		break
	}
	return left, nil
}

func (p *hclParser) parseAnd() (hclVal, error) {
	left, err := p.parseEquality()
	if err != nil {
		return hclVal{}, err
	}
	for {
		p.skipWS()
		if strings.HasPrefix(p.src[p.pos:], "&&") {
			p.pos += 2
			right, err := p.parseEquality()
			if err != nil {
				return hclVal{}, err
			}
			if left.kind != hclKindBool || right.kind != hclKindBool {
				return hclVal{}, fmt.Errorf("&& requires bool operands")
			}
			left = hclBool(left.b && right.b)
			continue
		}
		break
	}
	return left, nil
}

func (p *hclParser) parseEquality() (hclVal, error) {
	left, err := p.parseUnary()
	if err != nil {
		return hclVal{}, err
	}
	p.skipWS()
	for strings.HasPrefix(p.src[p.pos:], "==") || strings.HasPrefix(p.src[p.pos:], "!=") {
		op := p.src[p.pos : p.pos+2]
		p.pos += 2
		right, err := p.parseUnary()
		if err != nil {
			return hclVal{}, err
		}
		eq := hclEqual(left, right)
		if op == "!=" {
			eq = !eq
		}
		left = hclBool(eq)
		p.skipWS()
	}
	return left, nil
}

func hclEqual(a, b hclVal) bool {
	if a.kind != b.kind {
		return false
	}
	switch a.kind {
	case hclKindNull:
		return true
	case hclKindBool:
		return a.b == b.b
	case hclKindInt:
		return a.i == b.i
	case hclKindStr, hclKindRef:
		return a.s == b.s
	case hclKindList:
		return slices.Equal(a.list, b.list)
	default:
		return false
	}
}

func (p *hclParser) parseUnary() (hclVal, error) {
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '!' {
		p.pos++
		v, err := p.parseUnary()
		if err != nil {
			return hclVal{}, err
		}
		if v.kind != hclKindBool {
			return hclVal{}, fmt.Errorf("! requires bool operand, got %v", v)
		}
		return hclBool(!v.b), nil
	}
	return p.parsePrimary()
}

func (p *hclParser) parsePrimary() (hclVal, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return hclVal{}, fmt.Errorf("unexpected end of HCL expression")
	}
	ch := p.src[p.pos]
	if ch == '(' {
		p.pos++
		v, err := p.parseTernary()
		if err != nil {
			return hclVal{}, err
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ')' {
			return hclVal{}, fmt.Errorf("expected ')' near %q", preview(p.src[p.pos:]))
		}
		p.pos++
		return v, nil
	}
	if ch == '[' {
		return p.parseList()
	}
	if ch == '"' {
		return p.parseStringTemplate()
	}
	if ch >= '0' && ch <= '9' {
		start := p.pos
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
		n, err := strconv.Atoi(p.src[start:p.pos])
		if err != nil {
			return hclVal{}, err
		}
		return hclVal{kind: hclKindInt, i: n}, nil
	}
	if !isTFWIFIdentStart(ch) {
		return hclVal{}, fmt.Errorf("unexpected token near %q", preview(p.src[p.pos:]))
	}
	ident := p.readAttrPath()
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '(' {
		return p.parseCall(ident)
	}
	switch ident {
	case "true":
		return hclBool(true), nil
	case "false":
		return hclBool(false), nil
	case "null":
		return hclVal{kind: hclKindNull}, nil
	}
	if val, ok := p.env[ident]; ok {
		return val, nil
	}
	if strings.HasPrefix(ident, "google_") || strings.HasPrefix(ident, "data.") {
		return hclVal{kind: hclKindRef, s: ident}, nil
	}
	return hclVal{}, fmt.Errorf("unresolved HCL reference %q", ident)
}

func (p *hclParser) readAttrPath() string {
	start := p.pos
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if isTFWIFIdentCont(c) || c == '.' {
			p.pos++
			continue
		}
		if c == '[' {
			closeIdx := strings.IndexByte(p.src[p.pos:], ']')
			if closeIdx < 0 {
				break
			}
			p.pos += closeIdx + 1
			continue
		}
		break
	}
	return p.src[start:p.pos]
}

func (p *hclParser) parseList() (hclVal, error) {
	p.pos++ // skip '['
	var items []string
	for {
		p.skipWS()
		if p.pos >= len(p.src) {
			return hclVal{}, fmt.Errorf("unterminated HCL list")
		}
		if p.src[p.pos] == ']' {
			p.pos++
			return hclList(items), nil
		}
		v, err := p.parseTernary()
		if err != nil {
			return hclVal{}, err
		}
		if v.kind != hclKindStr {
			return hclVal{}, fmt.Errorf("expected string element in list, got %v", v)
		}
		items = append(items, v.s)
		p.skipWS()
		if p.pos < len(p.src) && p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.pos < len(p.src) && p.src[p.pos] == ']' {
			p.pos++
			return hclList(items), nil
		}
		return hclVal{}, fmt.Errorf("expected ',' or ']' in HCL list near %q", preview(p.src[p.pos:]))
	}
}

func (p *hclParser) parseStringTemplate() (hclVal, error) {
	p.pos++ // skip opening '"'
	var b strings.Builder
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if ch == '"' {
			p.pos++
			return hclString(b.String()), nil
		}
		if ch == '\\' {
			p.pos++
			if p.pos >= len(p.src) {
				return hclVal{}, fmt.Errorf("dangling escape in HCL string")
			}
			esc := p.src[p.pos]
			p.pos++
			switch esc {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\\', '"':
				b.WriteByte(esc)
			default:
				return hclVal{}, fmt.Errorf("unsupported HCL string escape \\%c", esc)
			}
			continue
		}
		if (ch == '$' || ch == '%') && p.pos+1 < len(p.src) && p.src[p.pos+1] == ch {
			b.WriteByte(ch)
			p.pos += 2
			continue
		}
		if ch == '$' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '{' {
			p.pos += 2
			v, err := p.parseTernary()
			if err != nil {
				return hclVal{}, err
			}
			p.skipWS()
			if p.pos >= len(p.src) || p.src[p.pos] != '}' {
				return hclVal{}, fmt.Errorf("expected '}' closing interpolation near %q", preview(p.src[p.pos:]))
			}
			p.pos++
			if v.kind != hclKindStr {
				return hclVal{}, fmt.Errorf("string interpolation must resolve to string, got %v", v)
			}
			b.WriteString(v.s)
			continue
		}
		b.WriteByte(ch)
		p.pos++
	}
	return hclVal{}, fmt.Errorf("unterminated HCL string")
}

func (p *hclParser) parseCall(fnName string) (hclVal, error) {
	p.pos++ // skip '('
	if fnName == "can" {
		// In HCL, can(expr) catches evaluation errors and returns false.
		val, err := p.parseTernary()
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ')' {
			return hclVal{}, fmt.Errorf("expected ')' closing can()")
		}
		p.pos++
		if err != nil {
			return hclBool(false), nil
		}
		_ = val
		return hclBool(true), nil
	}

	var args []hclVal
	for {
		p.skipWS()
		if p.pos < len(p.src) && p.src[p.pos] == ')' {
			p.pos++
			break
		}
		v, err := p.parseTernary()
		if err != nil {
			return hclVal{}, err
		}
		args = append(args, v)
		p.skipWS()
		if p.pos < len(p.src) && p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.pos < len(p.src) && p.src[p.pos] == ')' {
			p.pos++
			break
		}
		return hclVal{}, fmt.Errorf("expected ',' or ')' in %s(...) near %q", fnName, preview(p.src[p.pos:]))
	}

	switch fnName {
	case "join":
		if len(args) != 2 || args[0].kind != hclKindStr || args[1].kind != hclKindList {
			return hclVal{}, fmt.Errorf("join expects (string, list(string)), got %v", args)
		}
		return hclString(strings.Join(args[1].list, args[0].s)), nil
	case "formatlist":
		if len(args) != 2 || args[0].kind != hclKindStr || args[1].kind != hclKindList {
			return hclVal{}, fmt.Errorf("formatlist expects (string, list(string)), got %v", args)
		}
		out := make([]string, len(args[1].list))
		switch args[0].s {
		case "%q":
			for idx, item := range args[1].list {
				out[idx] = strconv.Quote(item)
			}
		case "%s":
			copy(out, args[1].list)
		default:
			return hclVal{}, fmt.Errorf("unsupported formatlist spec %q", args[0].s)
		}
		return hclList(out), nil
	case "regex":
		if len(args) != 2 || args[0].kind != hclKindStr || args[1].kind != hclKindStr {
			return hclVal{}, fmt.Errorf("regex expects (string, string), got %v", args)
		}
		re, err := regexp.Compile(args[0].s)
		if err != nil {
			return hclVal{}, err
		}
		m := re.FindString(args[1].s)
		if m == "" && !re.MatchString(args[1].s) {
			return hclVal{}, fmt.Errorf("regex %q did not match %q", args[0].s, args[1].s)
		}
		return hclString(m), nil
	default:
		return hclVal{}, fmt.Errorf("unsupported HCL function %q", fnName)
	}
}

// --- CEL Expression Parser & Evaluator for GCP WIF attribute_condition ---

type celNodeKind int

const (
	celOr celNodeKind = iota
	celAnd
	celNot
	celEq
	celNeq
	celIn
	celBoolLit
	celStrLit
	celIdent
	celListLit
	celMethodCall
)

type celNode struct {
	kind   celNodeKind
	left   *celNode
	right  *celNode
	b      bool
	s      string
	list   []*celNode
	method string
}

type celParser struct {
	src string
	pos int
}

func parseCEL(expr string) (*celNode, error) {
	p := &celParser{src: strings.TrimSpace(expr)}
	if p.src == "" {
		return nil, fmt.Errorf("empty CEL expression")
	}
	n, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos < len(p.src) {
		return nil, fmt.Errorf("unexpected trailing CEL token near %q", preview(p.src[p.pos:]))
	}
	return n, nil
}

func (p *celParser) skipWS() {
	for p.pos < len(p.src) && unicode.IsSpace(rune(p.src[p.pos])) {
		p.pos++
	}
}

func (p *celParser) parseOr() (*celNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		p.skipWS()
		if strings.HasPrefix(p.src[p.pos:], "||") {
			p.pos += 2
			right, err := p.parseAnd()
			if err != nil {
				return nil, err
			}
			left = &celNode{kind: celOr, left: left, right: right}
			continue
		}
		break
	}
	return left, nil
}

func (p *celParser) parseAnd() (*celNode, error) {
	left, err := p.parseRel()
	if err != nil {
		return nil, err
	}
	for {
		p.skipWS()
		if strings.HasPrefix(p.src[p.pos:], "&&") {
			p.pos += 2
			right, err := p.parseRel()
			if err != nil {
				return nil, err
			}
			left = &celNode{kind: celAnd, left: left, right: right}
			continue
		}
		break
	}
	return left, nil
}

func (p *celParser) parseRel() (*celNode, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	switch {
	case strings.HasPrefix(p.src[p.pos:], "=="):
		p.pos += 2
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &celNode{kind: celEq, left: left, right: right}, nil
	case strings.HasPrefix(p.src[p.pos:], "!="):
		p.pos += 2
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &celNode{kind: celNeq, left: left, right: right}, nil
	case strings.HasPrefix(p.src[p.pos:], "in") && (p.pos+2 == len(p.src) || !isTFWIFIdentCont(p.src[p.pos+2])):
		p.pos += 2
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &celNode{kind: celIn, left: left, right: right}, nil
	default:
		return left, nil
	}
}

func (p *celParser) parseUnary() (*celNode, error) {
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '!' {
		p.pos++
		child, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &celNode{kind: celNot, left: child}, nil
	}
	return p.parsePrimary()
}

func (p *celParser) parsePrimary() (*celNode, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, fmt.Errorf("unexpected end of CEL expression")
	}
	ch := p.src[p.pos]
	if ch == '(' {
		p.pos++
		n, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ')' {
			return nil, fmt.Errorf("expected ')' in CEL near %q", preview(p.src[p.pos:]))
		}
		p.pos++
		return n, nil
	}
	if ch == '[' {
		p.pos++
		var items []*celNode
		for {
			p.skipWS()
			if p.pos < len(p.src) && p.src[p.pos] == ']' {
				p.pos++
				return &celNode{kind: celListLit, list: items}, nil
			}
			item, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			items = append(items, item)
			p.skipWS()
			if p.pos < len(p.src) && p.src[p.pos] == ',' {
				p.pos++
				continue
			}
			if p.pos < len(p.src) && p.src[p.pos] == ']' {
				p.pos++
				return &celNode{kind: celListLit, list: items}, nil
			}
			return nil, fmt.Errorf("expected ',' or ']' in CEL list near %q", preview(p.src[p.pos:]))
		}
	}
	if ch == '"' {
		s, err := p.readString()
		if err != nil {
			return nil, err
		}
		return &celNode{kind: celStrLit, s: s}, nil
	}
	if !isTFWIFIdentStart(ch) {
		return nil, fmt.Errorf("unexpected CEL token near %q", preview(p.src[p.pos:]))
	}
	start := p.pos
	for p.pos < len(p.src) && (isTFWIFIdentCont(p.src[p.pos]) || p.src[p.pos] == '.') {
		p.pos++
	}
	ident := p.src[start:p.pos]
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '(' {
		lastDot := strings.LastIndexByte(ident, '.')
		if lastDot < 0 {
			return nil, fmt.Errorf("unsupported CEL function call %q", ident)
		}
		receiver := ident[:lastDot]
		method := ident[lastDot+1:]
		p.pos++
		arg, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ')' {
			return nil, fmt.Errorf("expected ')' closing %s()", ident)
		}
		p.pos++
		return &celNode{kind: celMethodCall, left: &celNode{kind: celIdent, s: receiver}, method: method, right: arg}, nil
	}
	switch ident {
	case "true":
		return &celNode{kind: celBoolLit, b: true}, nil
	case "false":
		return &celNode{kind: celBoolLit, b: false}, nil
	}
	return &celNode{kind: celIdent, s: ident}, nil
}

func (p *celParser) readString() (string, error) {
	p.pos++ // skip '"'
	var b strings.Builder
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if ch == '"' {
			p.pos++
			return b.String(), nil
		}
		if ch == '\\' {
			p.pos++
			if p.pos >= len(p.src) {
				return "", fmt.Errorf("dangling escape in CEL string")
			}
			esc := p.src[p.pos]
			p.pos++
			switch esc {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\\', '"':
				b.WriteByte(esc)
			default:
				return "", fmt.Errorf("unsupported CEL escape \\%c", esc)
			}
			continue
		}
		b.WriteByte(ch)
		p.pos++
	}
	return "", fmt.Errorf("unterminated CEL string")
}

func verifyCELConjunctionStructure(root *celNode, cfgRepo, cfgRepoID, cfgOwnerID, workflowPath string, allowedEvents []string) error {
	if hasDisjunctionOrTrueLiteral(root) {
		return fmt.Errorf("disjunctive || or constant true literal is forbidden in WIF attribute_condition")
	}
	conjuncts := flattenCELAnd(root)
	wantEq := map[string]string{
		"attribute.repository_owner_id": cfgOwnerID,
		"attribute.repository_id":       cfgRepoID,
		"attribute.repository":          cfgRepo,
		"attribute.ref":                 "refs/heads/main",
		"attribute.workflow_ref":        cfgRepo + "/" + workflowPath + "@refs/heads/main",
	}
	seenEq := make(map[string]bool, len(wantEq))
	seenEventIn := false

	for _, c := range conjuncts {
		switch c.kind {
		case celEq:
			if c.left.kind == celIdent && c.right.kind == celStrLit {
				if wantVal, ok := wantEq[c.left.s]; ok && c.right.s == wantVal {
					seenEq[c.left.s] = true
				}
			}
		case celIn:
			if c.left.kind == celIdent && c.left.s == "attribute.event_name" && c.right.kind == celListLit {
				gotEvents := make([]string, 0, len(c.right.list))
				for _, item := range c.right.list {
					if item.kind != celStrLit {
						return fmt.Errorf("attribute.event_name in [...] contains non-string element (kind=%d)", item.kind)
					}
					gotEvents = append(gotEvents, item.s)
				}
				if slices.Equal(gotEvents, allowedEvents) {
					seenEventIn = true
				}
			}
		}
	}

	for attr, want := range wantEq {
		if !seenEq[attr] {
			return fmt.Errorf("missing active conjunction clause %s == %q", attr, want)
		}
	}
	if !seenEventIn {
		return fmt.Errorf("missing active conjunction clause attribute.event_name in %q", allowedEvents)
	}
	return nil
}

func hasDisjunctionOrTrueLiteral(n *celNode) bool {
	if n == nil {
		return false
	}
	if n.kind == celOr || (n.kind == celBoolLit && n.b) {
		return true
	}
	if hasDisjunctionOrTrueLiteral(n.left) || hasDisjunctionOrTrueLiteral(n.right) {
		return true
	}
	for _, item := range n.list {
		if hasDisjunctionOrTrueLiteral(item) {
			return true
		}
	}
	return false
}

func flattenCELAnd(n *celNode) []*celNode {
	if n == nil {
		return nil
	}
	if n.kind == celAnd {
		return append(flattenCELAnd(n.left), flattenCELAnd(n.right)...)
	}
	return []*celNode{n}
}

func evalCEL(n *celNode, attrs map[string]string) (bool, error) {
	switch n.kind {
	case celBoolLit:
		return n.b, nil
	case celNot:
		v, err := evalCEL(n.left, attrs)
		return !v, err
	case celAnd:
		l, err := evalCEL(n.left, attrs)
		if err != nil || !l {
			return false, err
		}
		return evalCEL(n.right, attrs)
	case celOr:
		l, err := evalCEL(n.left, attrs)
		if err != nil {
			return false, err
		}
		if l {
			return true, nil
		}
		return evalCEL(n.right, attrs)
	case celEq:
		ls, err := evalCELStr(n.left, attrs)
		if err != nil {
			return false, err
		}
		rs, err := evalCELStr(n.right, attrs)
		if err != nil {
			return false, err
		}
		return ls == rs, nil
	case celNeq:
		ls, err := evalCELStr(n.left, attrs)
		if err != nil {
			return false, err
		}
		rs, err := evalCELStr(n.right, attrs)
		if err != nil {
			return false, err
		}
		return ls != rs, nil
	case celIn:
		ls, err := evalCELStr(n.left, attrs)
		if err != nil {
			return false, err
		}
		if n.right.kind != celListLit {
			return false, fmt.Errorf("in RHS must be list literal")
		}
		for _, item := range n.right.list {
			rs, err := evalCELStr(item, attrs)
			if err != nil {
				return false, err
			}
			if ls == rs {
				return true, nil
			}
		}
		return false, nil
	case celMethodCall:
		ls, err := evalCELStr(n.left, attrs)
		if err != nil {
			return false, err
		}
		rs, err := evalCELStr(n.right, attrs)
		if err != nil {
			return false, err
		}
		switch n.method {
		case "startsWith":
			return strings.HasPrefix(ls, rs), nil
		case "endsWith":
			return strings.HasSuffix(ls, rs), nil
		case "contains":
			return strings.Contains(ls, rs), nil
		default:
			return false, fmt.Errorf("unsupported CEL method %q", n.method)
		}
	default:
		return false, fmt.Errorf("cannot evaluate CEL node kind %d as bool", n.kind)
	}
}

func evalCELStr(n *celNode, attrs map[string]string) (string, error) {
	switch n.kind {
	case celStrLit:
		return n.s, nil
	case celIdent:
		return attrs[n.s], nil
	default:
		return "", fmt.Errorf("cannot evaluate CEL node kind %d as string", n.kind)
	}
}

func isTFWIFIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isTFWIFIdentCont(c byte) bool {
	return isTFWIFIdentStart(c) || (c >= '0' && c <= '9') || c == '-'
}

func preview(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 48 {
		return s[:48] + "..."
	}
	return s
}
