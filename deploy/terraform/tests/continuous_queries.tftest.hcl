# Plans and applies the Continuous Queries alerting resources with a mocked
# google provider, so it needs no credentials and makes no API calls. Covers
# both enable_continuous_queries = false and true, plus optional dead-letter
# routing on otel_alerts_bq.

mock_provider "google" {
  mock_data "google_project" {
    defaults = {
      number = "123456789012"
    }
  }

  mock_resource "google_service_account" {
    defaults = {
      email = "otel-collector-cq@test-project.iam.gserviceaccount.com"
    }
  }
}

variables {
  project_id                      = "test-project"
  spans_partition_expiration_days = 90
}

run "disabled_creates_no_continuous_query_resources" {
  command = plan

  variables {
    enable_continuous_queries = false
  }

  assert {
    condition = (
      length(google_bigquery_table.otel_alerts) == 0 &&
      length(google_pubsub_topic.otel_alerts) == 0 &&
      length(google_pubsub_topic.otel_alerts_dlq) == 0 &&
      length(google_pubsub_subscription.otel_alerts_dlq) == 0 &&
      length(data.google_project.continuous_queries) == 0 &&
      length(google_bigquery_table_iam_member.pubsub_alerts_writer) == 0 &&
      length(google_bigquery_table_iam_member.pubsub_alerts_metadata_viewer) == 0 &&
      length(google_pubsub_topic_iam_member.pubsub_alerts_dlq_publisher) == 0 &&
      length(google_pubsub_subscription.otel_alerts_bq) == 0 &&
      length(google_pubsub_subscription_iam_member.pubsub_alerts_dlq_subscriber) == 0 &&
      length(google_service_account.continuous_queries) == 0 &&
      length(google_bigquery_dataset_iam_member.continuous_queries_viewer) == 0 &&
      length(google_bigquery_table_iam_member.continuous_queries_alerts_writer) == 0 &&
      length(google_pubsub_topic_iam_member.continuous_queries_publisher) == 0 &&
      length(google_pubsub_topic_iam_member.continuous_queries_pubsub_viewer) == 0 &&
      length(google_project_iam_member.continuous_queries_jobs) == 0 &&
      length(google_bigquery_reservation.continuous_queries) == 0 &&
      length(google_bigquery_reservation_assignment.continuous_queries) == 0 &&
      output.otel_alerts_table_id == null &&
      output.otel_alerts_pubsub_topic_id == null &&
      output.otel_alerts_pubsub_subscription_id == null &&
      output.otel_alerts_dead_letter_pubsub_topic_id == null &&
      output.otel_alerts_dead_letter_pubsub_subscription_id == null &&
      output.continuous_queries_service_account_email == null &&
      output.continuous_queries_rendered_sql == null &&
      output.continuous_queries_bq_cli_commands == null
    )
    error_message = "With enable_continuous_queries off, no Continuous Query resources or outputs may exist."
  }
}

run "enabled_plan_without_dlq" {
  command = plan

  variables {
    enable_continuous_queries       = true
    enable_alerts_dead_letter_topic = false
  }

  assert {
    condition = (
      length(google_bigquery_table.otel_alerts) == 1 &&
      length(google_pubsub_topic.otel_alerts) == 1 &&
      length(google_pubsub_topic.otel_alerts_dlq) == 0 &&
      length(google_pubsub_subscription.otel_alerts_dlq) == 0 &&
      length(data.google_project.continuous_queries) == 1 &&
      length(google_bigquery_table_iam_member.pubsub_alerts_writer) == 1 &&
      length(google_bigquery_table_iam_member.pubsub_alerts_metadata_viewer) == 1 &&
      length(google_pubsub_topic_iam_member.pubsub_alerts_dlq_publisher) == 0 &&
      length(google_pubsub_subscription.otel_alerts_bq) == 1 &&
      length(google_pubsub_subscription_iam_member.pubsub_alerts_dlq_subscriber) == 0 &&
      length(google_service_account.continuous_queries) == 1 &&
      length(google_bigquery_dataset_iam_member.continuous_queries_viewer) == 1 &&
      length(google_bigquery_table_iam_member.continuous_queries_alerts_writer) == 1 &&
      length(google_pubsub_topic_iam_member.continuous_queries_publisher) == 1 &&
      length(google_pubsub_topic_iam_member.continuous_queries_pubsub_viewer) == 1 &&
      length(google_project_iam_member.continuous_queries_jobs) == 1 &&
      length(google_bigquery_reservation.continuous_queries) == 1 &&
      length(google_bigquery_reservation_assignment.continuous_queries) == 1 &&
      output.otel_alerts_dead_letter_pubsub_topic_id == null &&
      output.otel_alerts_dead_letter_pubsub_subscription_id == null
    )
    error_message = "With enable_continuous_queries on and DLQ off, all 14 base Continuous Query resources and 0 DLQ resources must be planned."
  }

  assert {
    condition = (
      google_pubsub_subscription.otel_alerts_bq[0].project == "test-project" &&
      google_pubsub_subscription.otel_alerts_bq[0].name == "otel-alerts-bq-otel" &&
      google_pubsub_subscription.otel_alerts_bq[0].bigquery_config[0].table == "test-project.otel.otel_alerts" &&
      google_pubsub_subscription.otel_alerts_bq[0].bigquery_config[0].use_table_schema == true &&
      google_pubsub_subscription.otel_alerts_bq[0].bigquery_config[0].drop_unknown_fields == false &&
      google_pubsub_subscription.otel_alerts_bq[0].retry_policy[0].minimum_backoff == "10s" &&
      google_pubsub_subscription.otel_alerts_bq[0].retry_policy[0].maximum_backoff == "600s" &&
      length(google_pubsub_subscription.otel_alerts_bq[0].dead_letter_policy) == 0 &&
      google_bigquery_table_iam_member.pubsub_alerts_writer[0].member == "serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com" &&
      google_bigquery_table_iam_member.pubsub_alerts_metadata_viewer[0].member == "serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com" &&
      length(keys(output.continuous_queries_rendered_sql)) == 3
    )
    error_message = "otel_alerts_bq must bind project, target otel_alerts with retry_policy and no dead_letter_policy, and grant the Pub/Sub service agent IAM roles."
  }
}

run "enabled_apply_with_dlq" {
  variables {
    enable_continuous_queries                = true
    enable_alerts_dead_letter_topic          = true
    alerts_dead_letter_max_delivery_attempts = 7
  }

  assert {
    condition = (
      length(google_pubsub_topic.otel_alerts_dlq) == 1 &&
      length(google_pubsub_subscription.otel_alerts_dlq) == 1 &&
      length(google_pubsub_topic_iam_member.pubsub_alerts_dlq_publisher) == 1 &&
      length(google_pubsub_subscription_iam_member.pubsub_alerts_dlq_subscriber) == 1 &&
      google_pubsub_topic.otel_alerts_dlq[0].project == "test-project" &&
      google_pubsub_topic.otel_alerts_dlq[0].name == "otel-alerts-dlq-otel" &&
      google_pubsub_topic.otel_alerts_dlq[0].message_retention_duration == "604800s" &&
      google_pubsub_subscription.otel_alerts_dlq[0].project == "test-project" &&
      google_pubsub_subscription.otel_alerts_dlq[0].name == "otel-alerts-dlq-sub-otel" &&
      google_pubsub_subscription.otel_alerts_dlq[0].topic == google_pubsub_topic.otel_alerts_dlq[0].id &&
      google_pubsub_subscription.otel_alerts_dlq[0].message_retention_duration == "604800s" &&
      google_pubsub_subscription.otel_alerts_dlq[0].expiration_policy[0].ttl == "" &&
      google_pubsub_subscription.otel_alerts_bq[0].topic == google_pubsub_topic.otel_alerts[0].id &&
      length(google_pubsub_subscription.otel_alerts_bq[0].dead_letter_policy) == 1 &&
      google_pubsub_subscription.otel_alerts_bq[0].dead_letter_policy[0].dead_letter_topic == google_pubsub_topic.otel_alerts_dlq[0].id &&
      google_pubsub_subscription.otel_alerts_bq[0].dead_letter_policy[0].max_delivery_attempts == 7 &&
      google_pubsub_topic_iam_member.pubsub_alerts_dlq_publisher[0].project == "test-project" &&
      google_pubsub_topic_iam_member.pubsub_alerts_dlq_publisher[0].topic == google_pubsub_topic.otel_alerts_dlq[0].name &&
      google_pubsub_topic_iam_member.pubsub_alerts_dlq_publisher[0].role == "roles/pubsub.publisher" &&
      google_pubsub_topic_iam_member.pubsub_alerts_dlq_publisher[0].member == "serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com" &&
      google_pubsub_subscription_iam_member.pubsub_alerts_dlq_subscriber[0].project == "test-project" &&
      google_pubsub_subscription_iam_member.pubsub_alerts_dlq_subscriber[0].subscription == google_pubsub_subscription.otel_alerts_bq[0].name &&
      google_pubsub_subscription_iam_member.pubsub_alerts_dlq_subscriber[0].role == "roles/pubsub.subscriber" &&
      google_pubsub_subscription_iam_member.pubsub_alerts_dlq_subscriber[0].member == "serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com" &&
      output.otel_alerts_table_id == google_bigquery_table.otel_alerts[0].id &&
      output.otel_alerts_pubsub_topic_id == google_pubsub_topic.otel_alerts[0].id &&
      output.otel_alerts_pubsub_subscription_id == google_pubsub_subscription.otel_alerts_bq[0].id &&
      output.otel_alerts_dead_letter_pubsub_topic_id == google_pubsub_topic.otel_alerts_dlq[0].id &&
      output.otel_alerts_dead_letter_pubsub_subscription_id == google_pubsub_subscription.otel_alerts_dlq[0].id &&
      output.continuous_queries_service_account_email == google_service_account.continuous_queries[0].email &&
      length(keys(output.continuous_queries_bq_cli_commands)) == 3
    )
    error_message = "With DLQ enabled, otel_alerts_bq must wire dead_letter_policy, default DLQ pull subscription, Pub/Sub service agent publisher/subscriber IAM, and DLQ outputs."
  }
}

run "dlq_attempts_below_min_rejected" {
  command = plan

  variables {
    enable_continuous_queries                = true
    enable_alerts_dead_letter_topic          = true
    alerts_dead_letter_max_delivery_attempts = 4
  }

  expect_failures = [var.alerts_dead_letter_max_delivery_attempts]
}

run "dlq_attempts_above_max_rejected" {
  command = plan

  variables {
    enable_continuous_queries                = true
    enable_alerts_dead_letter_topic          = true
    alerts_dead_letter_max_delivery_attempts = 101
  }

  expect_failures = [var.alerts_dead_letter_max_delivery_attempts]
}

run "cls_conflict_rejected" {
  command = plan

  variables {
    enable_continuous_queries    = true
    enable_column_level_security = true
  }

  expect_failures = [google_bigquery_reservation.continuous_queries]
}
