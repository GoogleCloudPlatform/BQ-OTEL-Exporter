# Opt-in managed GCS offload bucket provisioning for large-payload offloading.
#
# Off by default (create_offload_bucket = false), creating zero resources, zero
# data sources, and zero offload resource changes on existing deployments. When
# create_offload_bucket = true, provisions a hardened bucket with Uniform
# Bucket-Level Access (UBLA), enforced Public Access Prevention, optional CMEK
# with automatic GCS service-agent KMS IAM ordering, and partition-aligned
# object lifecycle deletion.

locals {
  # Resolves to the managed bucket resource when create_offload_bucket = true
  # (creating an implicit dependency so bucket IAM waits on bucket creation)
  # and to var.offload_bucket unchanged when create_offload_bucket = false
  # (producing zero offload resource changes on existing deployments).
  offload_bucket_name = var.create_offload_bucket ? google_storage_bucket.offload[0].name : var.offload_bucket

  effective_offload_location     = var.offload_bucket_location != "" ? var.offload_bucket_location : var.location
  effective_offload_kms_key_name = var.offload_bucket_kms_key_name != "" ? var.offload_bucket_kms_key_name : var.kms_key_name
  # Derive lifecycle deletion strictly from offload-referencing tables (spans,
  # logs, quarantine; metrics never offload). Any 0 ("never expire") disables
  # automatic deletion; otherwise add a + 1 day margin because BigQuery expires
  # DAY/HOUR partitions from their upper UTC boundary while GCS counts age from
  # object creation and the collector reuses content-addressed objects within
  # the same UTC upload day.
  effective_offload_retention_days = (
    var.offload_bucket_retention_days > 0
    ? var.offload_bucket_retention_days
    : (
      min(
        var.spans_partition_expiration_days,
        var.logs_partition_expiration_days,
        var.quarantine_partition_expiration_days,
      ) == 0
      ? 0
      : max(
        var.spans_partition_expiration_days,
        var.logs_partition_expiration_days,
        var.quarantine_partition_expiration_days,
      ) + 1
    )
  )
}

# Resolve the project's Google-managed Cloud Storage service agent only when
# provisioning a managed offload bucket with CMEK enabled, so default-off and
# non-CMEK deployments issue zero extra GCP API calls.
data "google_storage_project_service_account" "gcs_account" {
  count = var.create_offload_bucket && local.effective_offload_kms_key_name != "" ? 1 : 0

  project = var.project_id
}

resource "google_kms_crypto_key_iam_member" "offload_gcs_cmek" {
  count = var.create_offload_bucket && local.effective_offload_kms_key_name != "" ? 1 : 0

  crypto_key_id = local.effective_offload_kms_key_name
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${data.google_storage_project_service_account.gcs_account[0].email_address}"
}

resource "google_storage_bucket" "offload" {
  count = var.create_offload_bucket ? 1 : 0

  project                     = var.project_id
  name                        = var.offload_bucket
  location                    = local.effective_offload_location
  force_destroy               = var.offload_bucket_force_destroy
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  labels                      = var.labels

  dynamic "encryption" {
    for_each = local.effective_offload_kms_key_name == "" ? [] : [1]
    content {
      default_kms_key_name = local.effective_offload_kms_key_name
    }
  }

  dynamic "lifecycle_rule" {
    for_each = local.effective_offload_retention_days > 0 ? [1] : []
    content {
      condition {
        age = local.effective_offload_retention_days
      }
      action {
        type = "Delete"
      }
    }
  }

  lifecycle {
    precondition {
      condition     = var.offload_bucket != ""
      error_message = "offload_bucket must be set to a globally unique GCS bucket name when create_offload_bucket is true."
    }
    precondition {
      condition     = local.effective_offload_kms_key_name == "" || !can(regex("(?i)^projects/[^/\\s]+/locations/global/keyRings/", local.effective_offload_kms_key_name))
      error_message = "The effective Cloud KMS key for the managed offload bucket cannot use locations/global (Cloud Storage CMEK requires a key in the bucket's location)."
    }
  }

  # With CMEK, Cloud Storage must be allowed to use the key before it creates an
  # encrypted bucket, so a first apply grants it first. Without CMEK the grant
  # has no instances and this orders nothing.
  depends_on = [google_kms_crypto_key_iam_member.offload_gcs_cmek]
}

resource "google_storage_bucket_iam_member" "offload_object_reader" {
  for_each = toset(var.offload_object_reader_members)

  bucket = local.offload_bucket_name
  role   = "roles/storage.objectViewer"
  member = each.value

  lifecycle {
    precondition {
      condition     = var.offload_bucket != ""
      error_message = "offload_bucket must be set when offload_object_reader_members is non-empty."
    }
  }
}
