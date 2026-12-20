# Plans and applies opt-in hardened managed GCS offload bucket provisioning
# (create_offload_bucket, offload_bucket_location, offload_bucket_kms_key_name,
# offload_bucket_retention_days, offload_bucket_force_destroy,
# offload_object_reader_members) with a mocked google provider, so it needs no
# credentials and makes no API calls. Plan-only runs come before apply runs so
# plan checks evaluate cleanly against an empty state.

mock_provider "google" {
  mock_data "google_project" {
    defaults = {
      number = "123456789012"
    }
  }

  mock_data "google_bigquery_default_service_account" {
    defaults = {
      email = "bq-123456789012@bigquery-encryption.iam.gserviceaccount.com"
    }
  }

  mock_data "google_storage_project_service_account" {
    defaults = {
      email_address = "service-123456789012@gs-project-accounts.iam.gserviceaccount.com"
    }
  }

  mock_resource "google_service_account" {
    defaults = {
      email = "otel-collector@test-project.iam.gserviceaccount.com"
    }
  }
}

variables {
  project_id                      = "test-project"
  spans_partition_expiration_days = 90
}

run "default_creates_no_offload_bucket_or_iam" {
  command = plan

  assert {
    condition = (
      length(google_storage_bucket.offload) == 0 &&
      length(data.google_storage_project_service_account.gcs_account) == 0 &&
      length(google_kms_crypto_key_iam_member.offload_gcs_cmek) == 0 &&
      length(google_storage_bucket_iam_member.otel_collector_offload_creator) == 0 &&
      length(google_storage_bucket_iam_member.otel_collector_offload_viewer) == 0 &&
      length(google_storage_bucket_iam_member.offload_object_reader) == 0 &&
      output.offload_bucket_iam == false &&
      output.offload_bucket_name == null &&
      output.offload_bucket_url == null
    )
    error_message = "With default create_offload_bucket = false and offload_bucket = \"\", zero offload bucket, data source, KMS IAM, or bucket IAM resources may be planned and name/url outputs must be null."
  }
}

run "existing_bucket_zero_bucket_creation_and_iam_preserved" {
  command = plan

  variables {
    offload_bucket = "existing-otel-offload-bucket"
    offload_object_reader_members = [
      "group:otel-analysts@example.com",
    ]
  }

  assert {
    condition = (
      length(google_storage_bucket.offload) == 0 &&
      length(data.google_storage_project_service_account.gcs_account) == 0 &&
      length(google_kms_crypto_key_iam_member.offload_gcs_cmek) == 0 &&
      length(google_storage_bucket_iam_member.otel_collector_offload_creator) == 1 &&
      length(google_storage_bucket_iam_member.otel_collector_offload_viewer) == 1 &&
      google_storage_bucket_iam_member.otel_collector_offload_creator[0].bucket == "existing-otel-offload-bucket" &&
      google_storage_bucket_iam_member.otel_collector_offload_creator[0].role == "roles/storage.objectCreator" &&
      google_storage_bucket_iam_member.otel_collector_offload_viewer[0].bucket == "existing-otel-offload-bucket" &&
      google_storage_bucket_iam_member.otel_collector_offload_viewer[0].role == "roles/storage.objectViewer" &&
      length(google_storage_bucket_iam_member.offload_object_reader) == 1 &&
      google_storage_bucket_iam_member.offload_object_reader["group:otel-analysts@example.com"].bucket == "existing-otel-offload-bucket" &&
      google_storage_bucket_iam_member.offload_object_reader["group:otel-analysts@example.com"].role == "roles/storage.objectViewer" &&
      output.offload_bucket_iam == true &&
      output.offload_bucket_name == "existing-otel-offload-bucket" &&
      output.offload_bucket_url == null
    )
    error_message = "With create_offload_bucket = false and offload_bucket set, zero buckets or GCS data sources may be created, collector IAM must target the existing bucket unchanged, and offload_bucket_url must remain null."
  }
}

run "create_offload_bucket_with_empty_name_rejected" {
  command = plan

  variables {
    create_offload_bucket = true
    offload_bucket        = ""
  }

  expect_failures = [google_storage_bucket.offload]
}

run "invalid_offload_bucket_gs_prefix_rejected" {
  command = plan

  variables {
    offload_bucket = "gs://my-otel-offload-bucket"
  }

  expect_failures = [var.offload_bucket]
}

run "invalid_offload_bucket_uppercase_rejected" {
  command = plan

  variables {
    offload_bucket = "My-Otel-Offload-Bucket"
  }

  expect_failures = [var.offload_bucket]
}

run "invalid_offload_bucket_consecutive_dots_rejected" {
  command = plan

  variables {
    offload_bucket = "my..otel-offload-bucket"
  }

  expect_failures = [var.offload_bucket]
}

run "invalid_offload_bucket_location_rejected" {
  command = plan

  variables {
    create_offload_bucket   = true
    offload_bucket          = "my-otel-offload-bucket"
    offload_bucket_location = "us/central1"
  }

  expect_failures = [var.offload_bucket_location]
}

run "invalid_offload_bucket_kms_key_format_rejected" {
  command = plan

  variables {
    create_offload_bucket       = true
    offload_bucket              = "my-otel-offload-bucket"
    offload_bucket_kms_key_name = "projects/test-project/locations/us-central1/keyRings/otel"
  }

  expect_failures = [var.offload_bucket_kms_key_name]
}

run "global_offload_bucket_kms_key_rejected" {
  command = plan

  variables {
    create_offload_bucket       = true
    offload_bucket              = "my-otel-offload-bucket"
    offload_bucket_kms_key_name = "projects/test-project/locations/global/keyRings/otel/cryptoKeys/offload"
  }

  expect_failures = [var.offload_bucket_kms_key_name]
}

run "inherited_global_kms_key_rejected_on_managed_bucket" {
  command = plan

  variables {
    create_offload_bucket = true
    offload_bucket        = "my-otel-offload-bucket"
    kms_key_name          = "projects/test-project/locations/GLOBAL/keyRings/otel/cryptoKeys/bq"
  }

  expect_failures = [google_storage_bucket.offload]
}

run "negative_offload_bucket_retention_days_rejected" {
  command = plan

  variables {
    create_offload_bucket         = true
    offload_bucket                = "my-otel-offload-bucket"
    offload_bucket_retention_days = -1
  }

  expect_failures = [var.offload_bucket_retention_days]
}

run "fractional_offload_bucket_retention_days_rejected" {
  command = plan

  variables {
    create_offload_bucket         = true
    offload_bucket                = "my-otel-offload-bucket"
    offload_bucket_retention_days = 7.5
  }

  expect_failures = [var.offload_bucket_retention_days]
}

run "public_all_users_reader_rejected" {
  command = plan

  variables {
    offload_bucket                = "my-otel-offload-bucket"
    offload_object_reader_members = ["allUsers"]
  }

  expect_failures = [var.offload_object_reader_members]
}

run "public_all_authenticated_users_reader_rejected" {
  command = plan

  variables {
    offload_bucket                = "my-otel-offload-bucket"
    offload_object_reader_members = ["allAuthenticatedUsers"]
  }

  expect_failures = [var.offload_object_reader_members]
}

run "public_principal_set_reader_rejected" {
  command = plan

  variables {
    offload_bucket                = "my-otel-offload-bucket"
    offload_object_reader_members = ["principalSet://goog/public:all"]
  }

  expect_failures = [var.offload_object_reader_members]
}

run "duplicate_reader_members_rejected" {
  command = plan

  variables {
    offload_bucket = "my-otel-offload-bucket"
    offload_object_reader_members = [
      "group:otel-analysts@example.com",
      "group:otel-analysts@example.com",
    ]
  }

  expect_failures = [var.offload_object_reader_members]
}

run "readers_without_offload_bucket_rejected" {
  command = plan

  variables {
    offload_bucket                = ""
    offload_object_reader_members = ["group:otel-analysts@example.com"]
  }

  expect_failures = [google_storage_bucket_iam_member.offload_object_reader]
}

run "managed_bucket_google_managed_encryption_and_all_bounded_retention" {
  command = plan

  variables {
    create_offload_bucket                = true
    offload_bucket                       = "my-otel-offload-bucket"
    spans_partition_expiration_days      = 90
    logs_partition_expiration_days       = 60
    metrics_partition_expiration_days    = 365
    quarantine_partition_expiration_days = 30
    labels = {
      environment = "production"
    }
  }

  assert {
    condition = (
      length(google_storage_bucket.offload) == 1 &&
      length(data.google_storage_project_service_account.gcs_account) == 0 &&
      length(google_kms_crypto_key_iam_member.offload_gcs_cmek) == 0 &&
      google_storage_bucket.offload[0].project == "test-project" &&
      google_storage_bucket.offload[0].name == "my-otel-offload-bucket" &&
      upper(google_storage_bucket.offload[0].location) == "US" &&
      google_storage_bucket.offload[0].force_destroy == false &&
      google_storage_bucket.offload[0].uniform_bucket_level_access == true &&
      google_storage_bucket.offload[0].public_access_prevention == "enforced" &&
      google_storage_bucket.offload[0].labels["environment"] == "production" &&
      length(google_storage_bucket.offload[0].encryption) == 0 &&
      length(google_storage_bucket.offload[0].lifecycle_rule) == 1 &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].condition).age == 91 &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].action).type == "Delete" &&
      length(google_storage_bucket_iam_member.otel_collector_offload_creator) == 1 &&
      length(google_storage_bucket_iam_member.otel_collector_offload_viewer) == 1 &&
      output.offload_bucket_iam == true &&
      output.offload_bucket_name == "my-otel-offload-bucket"
    )
    error_message = "Managed offload bucket without CMEK must enforce UBLA and PAP, create zero GCS KMS data sources/IAM, inherit var.location, and align lifecycle Delete age to max(spans=90, logs=60, quarantine=30) + 1 == 91 while excluding metrics=365."
  }
}

run "managed_bucket_derived_retention_logs_largest" {
  command = plan

  variables {
    create_offload_bucket                = true
    offload_bucket                       = "my-otel-offload-logs-max"
    spans_partition_expiration_days      = 30
    logs_partition_expiration_days       = 120
    metrics_partition_expiration_days    = 365
    quarantine_partition_expiration_days = 45
  }

  assert {
    condition = (
      length(google_storage_bucket.offload) == 1 &&
      length(google_storage_bucket.offload[0].lifecycle_rule) == 1 &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].condition).age == 121 &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].action).type == "Delete"
    )
    error_message = "Managed offload bucket derived retention must align lifecycle Delete age to max(spans=30, logs=120, quarantine=45) + 1 == 121 while excluding metrics=365."
  }
}

run "managed_bucket_derived_retention_quarantine_largest" {
  command = plan

  variables {
    create_offload_bucket                = true
    offload_bucket                       = "my-otel-offload-quarantine-max"
    spans_partition_expiration_days      = 30
    logs_partition_expiration_days       = 60
    metrics_partition_expiration_days    = 365
    quarantine_partition_expiration_days = 180
  }

  assert {
    condition = (
      length(google_storage_bucket.offload) == 1 &&
      length(google_storage_bucket.offload[0].lifecycle_rule) == 1 &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].condition).age == 181 &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].action).type == "Delete"
    )
    error_message = "Managed offload bucket derived retention must align lifecycle Delete age to max(spans=30, logs=60, quarantine=180) + 1 == 181 while excluding metrics=365."
  }
}

run "managed_bucket_no_lifecycle_rule_under_defaults_non_expiring_tables" {
  command = plan

  variables {
    create_offload_bucket                = true
    offload_bucket                       = "my-otel-offload-defaults"
    spans_partition_type                 = "DAY"
    spans_partition_expiration_days      = 0
    logs_partition_expiration_days       = 0
    metrics_partition_expiration_days    = 0
    quarantine_partition_expiration_days = 30
    offload_bucket_retention_days        = 0
  }

  assert {
    condition = (
      length(google_storage_bucket.offload) == 1 &&
      length(google_storage_bucket.offload[0].lifecycle_rule) == 0
    )
    error_message = "Under module defaults (spans=0, logs=0, quarantine=30) with offload_bucket_retention_days = 0, zero lifecycle_rule blocks must be created so objects referenced by non-expiring spans/logs are never deleted."
  }
}

run "managed_bucket_no_lifecycle_rule_when_mixed_non_expiring_logs" {
  command = plan

  variables {
    create_offload_bucket                = true
    offload_bucket                       = "my-otel-offload-mixed"
    spans_partition_expiration_days      = 90
    logs_partition_expiration_days       = 0
    quarantine_partition_expiration_days = 30
    offload_bucket_retention_days        = 0
  }

  assert {
    condition = (
      length(google_storage_bucket.offload) == 1 &&
      length(google_storage_bucket.offload[0].lifecycle_rule) == 0
    )
    error_message = "When any offload-referencing table (spans, logs, quarantine) has expiration 0 (never expire), zero lifecycle_rule blocks must be created."
  }
}

run "managed_bucket_dual_region_locations_accepted" {
  command = plan

  variables {
    create_offload_bucket                = true
    offload_bucket                       = "my-otel-offload-nam4"
    offload_bucket_location              = "NAM4"
    spans_partition_type                 = "DAY"
    spans_partition_expiration_days      = 0
    logs_partition_expiration_days       = 0
    quarantine_partition_expiration_days = 30
    offload_bucket_retention_days        = 45
  }

  assert {
    condition = (
      length(google_storage_bucket.offload) == 1 &&
      upper(google_storage_bucket.offload[0].location) == "NAM4" &&
      length(google_storage_bucket.offload[0].lifecycle_rule) == 1 &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].condition).age == 45 &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].action).type == "Delete"
    )
    error_message = "Managed offload bucket must accept GCS dual-region locations like NAM4 and honor explicit offload_bucket_retention_days = 45 even when table expirations default to 0."
  }
}

run "managed_bucket_eur4_dual_region_accepted" {
  command = plan

  variables {
    create_offload_bucket   = true
    offload_bucket          = "my-otel-offload-eur4"
    offload_bucket_location = "EUR4"
  }

  assert {
    condition = (
      length(google_storage_bucket.offload) == 1 &&
      upper(google_storage_bucket.offload[0].location) == "EUR4"
    )
    error_message = "Managed offload bucket must accept GCS dual-region location EUR4."
  }
}

run "managed_bucket_inherits_kms_key_name_and_grants_gcs_agent" {
  command = plan

  variables {
    location                      = "us-central1"
    kms_key_name                  = "projects/test-project/locations/us-central1/keyRings/otel/cryptoKeys/bq"
    create_offload_bucket         = true
    offload_bucket                = "my-otel-offload-cmek-inherited"
    offload_bucket_retention_days = 45
  }

  assert {
    condition = (
      length(data.google_storage_project_service_account.gcs_account) == 1 &&
      length(google_kms_crypto_key_iam_member.offload_gcs_cmek) == 1 &&
      google_kms_crypto_key_iam_member.offload_gcs_cmek[0].crypto_key_id == "projects/test-project/locations/us-central1/keyRings/otel/cryptoKeys/bq" &&
      google_kms_crypto_key_iam_member.offload_gcs_cmek[0].role == "roles/cloudkms.cryptoKeyEncrypterDecrypter" &&
      google_kms_crypto_key_iam_member.offload_gcs_cmek[0].member == "serviceAccount:service-123456789012@gs-project-accounts.iam.gserviceaccount.com" &&
      length(google_storage_bucket.offload[0].encryption) == 1 &&
      google_storage_bucket.offload[0].encryption[0].default_kms_key_name == "projects/test-project/locations/us-central1/keyRings/otel/cryptoKeys/bq" &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].condition).age == 45 &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].action).type == "Delete"
    )
    error_message = "Managed offload bucket with var.kms_key_name must inherit CMEK, grant the GCS project service agent cryptoKeyEncrypterDecrypter, and honor explicit offload_bucket_retention_days = 45."
  }
}

run "managed_bucket_explicit_overrides_and_apply_outputs" {
  variables {
    location                      = "us-central1"
    kms_key_name                  = "projects/test-project/locations/us-central1/keyRings/otel/cryptoKeys/bq"
    create_offload_bucket         = true
    offload_bucket                = "my-otel-offload-cmek-override"
    offload_bucket_location       = "us-east1"
    offload_bucket_kms_key_name   = "projects/test-project/locations/us-east1/keyRings/otel/cryptoKeys/offload"
    offload_bucket_retention_days = 14
    offload_bucket_force_destroy  = true
    offload_object_reader_members = [
      "group:otel-analysts@example.com",
      "serviceAccount:bq-connection@test-project.iam.gserviceaccount.com",
    ]
  }

  assert {
    condition = (
      length(google_storage_bucket.offload) == 1 &&
      upper(google_storage_bucket.offload[0].location) == "US-EAST1" &&
      google_storage_bucket.offload[0].force_destroy == true &&
      google_storage_bucket.offload[0].uniform_bucket_level_access == true &&
      google_storage_bucket.offload[0].public_access_prevention == "enforced" &&
      google_storage_bucket.offload[0].encryption[0].default_kms_key_name == "projects/test-project/locations/us-east1/keyRings/otel/cryptoKeys/offload" &&
      google_kms_crypto_key_iam_member.offload_gcs_cmek[0].crypto_key_id == "projects/test-project/locations/us-east1/keyRings/otel/cryptoKeys/offload" &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].condition).age == 14 &&
      one(google_storage_bucket.offload[0].lifecycle_rule[0].action).type == "Delete" &&
      google_storage_bucket_iam_member.otel_collector_offload_creator[0].bucket == "my-otel-offload-cmek-override" &&
      google_storage_bucket_iam_member.otel_collector_offload_viewer[0].bucket == "my-otel-offload-cmek-override" &&
      length(google_storage_bucket_iam_member.offload_object_reader) == 2 &&
      google_storage_bucket_iam_member.offload_object_reader["group:otel-analysts@example.com"].bucket == "my-otel-offload-cmek-override" &&
      google_storage_bucket_iam_member.offload_object_reader["group:otel-analysts@example.com"].role == "roles/storage.objectViewer" &&
      google_storage_bucket_iam_member.offload_object_reader["serviceAccount:bq-connection@test-project.iam.gserviceaccount.com"].role == "roles/storage.objectViewer" &&
      output.offload_bucket_iam == true &&
      output.offload_bucket_name == "my-otel-offload-cmek-override" &&
      output.offload_bucket_url != null &&
      output.offload_bucket_url == google_storage_bucket.offload[0].url
    )
    error_message = "Managed offload bucket with explicit overrides must wire location, CMEK key, retention, force_destroy, collector and reader IAM bindings, and export offload_bucket_name and offload_bucket_url."
  }
}
