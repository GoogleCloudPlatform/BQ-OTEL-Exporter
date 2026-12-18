# Plans and applies opt-in Cloud Monitoring alert policies and dashboard
# (enable_cloud_monitoring_alerts, enable_cloud_monitoring_dashboard,
# monitoring_notification_channels) with a mocked google provider, so it needs
# no credentials and makes no API calls. Plan-only runs come before apply runs
# so plan checks evaluate cleanly against an empty state.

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

run "default_creates_no_cloud_monitoring_resources" {
  command = plan

  assert {
    condition = (
      length(google_monitoring_alert_policy.exporter) == 0 &&
      length(google_monitoring_dashboard.exporter) == 0 &&
      output.cloud_monitoring_alert_policy_ids == null &&
      output.cloud_monitoring_dashboard_id == null
    )
    error_message = "With default enable_cloud_monitoring_alerts = false and enable_cloud_monitoring_dashboard = false, no Cloud Monitoring resources may be planned and both outputs must be null."
  }
}

run "invalid_empty_notification_channel_rejected" {
  command = plan

  variables {
    enable_cloud_monitoring_alerts   = true
    monitoring_notification_channels = [""]
  }

  expect_failures = [var.monitoring_notification_channels]
}

run "invalid_whitespace_notification_channel_rejected" {
  command = plan

  variables {
    enable_cloud_monitoring_alerts   = true
    monitoring_notification_channels = [" projects/test-project/notificationChannels/12345"]
  }

  expect_failures = [var.monitoring_notification_channels]
}

run "invalid_path_notification_channel_rejected" {
  command = plan

  variables {
    enable_cloud_monitoring_alerts   = true
    monitoring_notification_channels = ["notificationChannels/12345"]
  }

  expect_failures = [var.monitoring_notification_channels]
}

run "invalid_extra_segment_notification_channel_rejected" {
  command = plan

  variables {
    enable_cloud_monitoring_alerts   = true
    monitoring_notification_channels = ["projects/test-project/notificationChannels/12345/extra"]
  }

  expect_failures = [var.monitoring_notification_channels]
}

run "duplicate_notification_channels_rejected" {
  command = plan

  variables {
    enable_cloud_monitoring_alerts = true
    monitoring_notification_channels = [
      "projects/test-project/notificationChannels/12345",
      "projects/test-project/notificationChannels/12345",
    ]
  }

  expect_failures = [var.monitoring_notification_channels]
}

run "alerts_only_plans_five_policies_and_no_dashboard" {
  command = plan

  variables {
    dataset_id                     = "otel_prod"
    enable_cloud_monitoring_alerts = true
    monitoring_notification_channels = [
      "projects/test-project/notificationChannels/111111111",
      "projects/test-project/notificationChannels/222222222",
    ]
  }

  assert {
    condition = (
      length(google_monitoring_alert_policy.exporter) == 5 &&
      length(google_monitoring_dashboard.exporter) == 0 &&
      output.cloud_monitoring_dashboard_id == null &&
      contains(keys(google_monitoring_alert_policy.exporter), "sending_queue_saturation") &&
      contains(keys(google_monitoring_alert_policy.exporter), "unquarantined_row_rejections") &&
      contains(keys(google_monitoring_alert_policy.exporter), "quarantine_write_failures") &&
      contains(keys(google_monitoring_alert_policy.exporter), "stream_retirement_churn") &&
      contains(keys(google_monitoring_alert_policy.exporter), "quota_exhausted_retries") &&
      alltrue([
        for policy in values(google_monitoring_alert_policy.exporter) :
        policy.project == "test-project" &&
        policy.combiner == "OR" &&
        policy.enabled == true &&
        strcontains(policy.display_name, "(otel_prod)") &&
        length(policy.notification_channels) == 2 &&
        length(policy.conditions) == 1 &&
        length(policy.conditions[0].condition_prometheus_query_language) == 1 &&
        policy.conditions[0].condition_prometheus_query_language[0].disable_metric_validation == true &&
        length(trimspace(policy.conditions[0].condition_prometheus_query_language[0].query)) > 0 &&
        !strcontains(policy.conditions[0].condition_prometheus_query_language[0].query, "__name__=~") &&
        !strcontains(policy.conditions[0].condition_prometheus_query_language[0].query, "__name__!~")
      ]) &&
      strcontains(google_monitoring_alert_policy.exporter["sending_queue_saturation"].conditions[0].condition_prometheus_query_language[0].query, "otelcol_exporter_queue_size") &&
      strcontains(google_monitoring_alert_policy.exporter["unquarantined_row_rejections"].conditions[0].condition_prometheus_query_language[0].query, "otelcol_exporter_bigquery_rejected_rows") &&
      strcontains(google_monitoring_alert_policy.exporter["quarantine_write_failures"].conditions[0].condition_prometheus_query_language[0].query, "otelcol_exporter_bigquery_quarantine_failed_rows") &&
      strcontains(google_monitoring_alert_policy.exporter["stream_retirement_churn"].conditions[0].condition_prometheus_query_language[0].query, "otelcol_exporter_bigquery_stream_retirements") &&
      strcontains(google_monitoring_alert_policy.exporter["quota_exhausted_retries"].conditions[0].condition_prometheus_query_language[0].query, "class=\"quota_exhausted\"")
    )
    error_message = "Enabling alerts alone must plan all 5 PromQL alert policies with notification channels, dataset-scoped display names, and disable_metric_validation = true, while planning 0 dashboards."
  }
}

run "dashboard_only_plans_valid_dashboard_and_no_alerts" {
  command = plan

  variables {
    dataset_id                        = "otel_prod"
    enable_cloud_monitoring_dashboard = true
  }

  assert {
    condition = (
      length(google_monitoring_alert_policy.exporter) == 0 &&
      length(google_monitoring_dashboard.exporter) == 1 &&
      output.cloud_monitoring_alert_policy_ids == null &&
      google_monitoring_dashboard.exporter[0].project == "test-project" &&
      can(jsondecode(google_monitoring_dashboard.exporter[0].dashboard_json)) &&
      jsondecode(google_monitoring_dashboard.exporter[0].dashboard_json).displayName == "BigQuery OTel Exporter (otel_prod)" &&
      jsondecode(google_monitoring_dashboard.exporter[0].dashboard_json).mosaicLayout.columns == 12 &&
      length(jsondecode(google_monitoring_dashboard.exporter[0].dashboard_json).mosaicLayout.tiles) == 8 &&
      alltrue([
        for tile in jsondecode(google_monitoring_dashboard.exporter[0].dashboard_json).mosaicLayout.tiles :
        try(tile.xPos, 0) >= 0 &&
        try(tile.yPos, 0) >= 0 &&
        (!contains(keys(tile), "xPos") || tile.xPos > 0) &&
        (!contains(keys(tile), "yPos") || tile.yPos > 0) &&
        tile.width >= 1 &&
        tile.height >= 1 &&
        try(tile.xPos, 0) + tile.width <= 12 &&
        length(tile.widget.xyChart.dataSets) > 0 &&
        alltrue([
          for ds in tile.widget.xyChart.dataSets :
          length(trimspace(ds.timeSeriesQuery.prometheusQuery)) > 0 &&
          !strcontains(ds.timeSeriesQuery.prometheusQuery, "__name__=~") &&
          !strcontains(ds.timeSeriesQuery.prometheusQuery, "__name__!~") &&
          strcontains(ds.legendTemplate, "$${labels.") &&
          !strcontains(ds.legendTemplate, "$${metric.labels.")
        ])
      ]) &&
      strcontains(jsondecode(google_monitoring_dashboard.exporter[0].dashboard_json).mosaicLayout.tiles[2].widget.xyChart.dataSets[0].legendTemplate, "$${labels.instance}")
    )
    error_message = "Enabling the dashboard alone must plan 1 Cloud Monitoring dashboard with valid 12-column mosaicLayout JSON (omitting proto3 zero xPos/yPos), exact-metric PromQL datasets, and $${labels.*} legends, while planning 0 alert policies."
  }
}

run "alerts_and_dashboard_apply_together" {
  variables {
    dataset_id                        = "otel_prod"
    enable_cloud_monitoring_alerts    = true
    enable_cloud_monitoring_dashboard = true
    monitoring_notification_channels = [
      "projects/test-project/notificationChannels/111111111",
    ]
  }

  assert {
    condition = (
      length(google_monitoring_alert_policy.exporter) == 5 &&
      length(google_monitoring_dashboard.exporter) == 1 &&
      output.cloud_monitoring_alert_policy_ids != null &&
      length(output.cloud_monitoring_alert_policy_ids) == 5 &&
      alltrue([
        for k, policy in google_monitoring_alert_policy.exporter :
        output.cloud_monitoring_alert_policy_ids[k] == policy.id
      ]) &&
      output.cloud_monitoring_dashboard_id != null &&
      output.cloud_monitoring_dashboard_id == google_monitoring_dashboard.exporter[0].id
    )
    error_message = "Enabling both Cloud Monitoring alerts and dashboard must create all 5 alert policies and 1 dashboard and export their resource IDs."
  }
}
