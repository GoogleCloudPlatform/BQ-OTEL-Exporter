# Opt-in Google Cloud Monitoring alert policies and dashboard for BigQuery
# OpenTelemetry Collector exporter self-telemetry scraped by Managed Service
# for Prometheus (GMP).
#
# Both features are off by default (enable_cloud_monitoring_alerts = false and
# enable_cloud_monitoring_dashboard = false), creating zero resources and zero
# Terraform plan diff on existing deployments. PromQL queries match
# deploy/alerts/prometheus-rules.yaml and
# dashboards/grafana/collector-self-telemetry.json, supporting both
# OpenTelemetry-to-Prometheus suffix modes (with and without _total / _ratio /
# _seconds).

locals {
  cloud_monitoring_alert_policies = {
    sending_queue_saturation = {
      alert_rule             = "BigQueryExporterSendingQueueHighUtilization"
      rule_group             = "bigqueryexporter.queue"
      display_name           = "BigQuery OTel Exporter: Sending Queue Saturation"
      condition_display_name = "Sending queue utilization > 80% for 5m"
      severity               = "WARNING"
      duration               = "300s"
      query                  = "(max by (job, instance, exporter, data_type) ({__name__=~\"otelcol_exporter_queue_size\", exporter=~\"bigquery(/.*)?\"}) / (max by (job, instance, exporter, data_type) ({__name__=~\"otelcol_exporter_queue_capacity\", exporter=~\"bigquery(/.*)?\"}) > 0)) > 0.80"
      documentation          = "Collector `sending_queue` utilization for the BigQuery exporter has exceeded 80% for 5 minutes. Verify Storage Write API quota headroom, downstream append latency, and HPA replica capacity before the queue fills. Do not scale down StatefulSet replicas while `queue_size` is non-zero."
      runbook_url            = "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/deploy/README.md#safe-autoscaling-hpa-persistent-queue-scale-down-and-metrics-adapter-rules"
    }

    unquarantined_row_rejections = {
      alert_rule             = "BigQueryExporterUnquarantinedRowRejections"
      rule_group             = "bigqueryexporter.data_loss_and_quarantine"
      display_name           = "BigQuery OTel Exporter: Unquarantined Row Rejections"
      condition_display_name = "Rejected rows > 0 without quarantine acknowledgements for 5m"
      severity               = "CRITICAL"
      duration               = "300s"
      query                  = "(sum by (job, instance, reason) (rate({__name__=~\"otelcol_exporter_bigquery_rejected_rows(_total)?\"}[5m])) > 0) unless (sum by (job, instance, reason) (rate({__name__=~\"otelcol_exporter_bigquery_quarantined_rows(_total)?\"}[5m])) > 0)"
      documentation          = "Collector has been permanently rejecting BigQuery rows for 5 minutes while acknowledging zero rows in `otel_quarantine` (for example, `quarantine.enabled` is false or quarantine writes are stalled). Enable `quarantine.enabled` or remediate the structural, size, or schema issue causing the rejections."
      runbook_url            = "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/docs/operator-guides/quarantine-replay-and-dlq.md#error-triage"
    }

    quarantine_write_failures = {
      alert_rule             = "BigQueryExporterQuarantineWriteFailures"
      rule_group             = "bigqueryexporter.data_loss_and_quarantine"
      display_name           = "BigQuery OTel Exporter: Quarantine Write Failures"
      condition_display_name = "Quarantine table write failures > 0 for 1m"
      severity               = "CRITICAL"
      duration               = "60s"
      query                  = "sum by (job, instance, reason) (rate({__name__=~\"otelcol_exporter_bigquery_quarantine_failed_rows(_total)?\"}[5m])) > 0"
      documentation          = "Collector failed to persist rejected rows to `otel_quarantine`, resulting in permanent dead-letter data loss. Check `otel_quarantine` table existence, dataset IAM permissions, and `quarantine.timeout` / GCS offload settings."
      runbook_url            = "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/docs/operator-guides/quarantine-replay-and-dlq.md#error-triage"
    }

    stream_retirement_churn = {
      alert_rule             = "BigQueryExporterStreamRetirementChurn"
      rule_group             = "bigqueryexporter.stream_lifecycle"
      display_name           = "BigQuery OTel Exporter: Stream Retirement Churn"
      condition_display_name = "Storage Write stream retirement rate > 0.05/s for 5m"
      severity               = "WARNING"
      duration               = "300s"
      query                  = "sum by (job, instance) (rate({__name__=~\"otelcol_exporter_bigquery_stream_retirements(_total)?\"}[5m])) > 0.05"
      documentation          = "Collector has retired BigQuery Storage Write API stream generations at more than 0.05/s (>3/min) for 5 minutes. Inspect `timeouts_after_dispatch`, gRPC transport stability, and per-attempt `exporterhelper` timeout settings."
      runbook_url            = "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/README.md#stream-recovery"
    }

    quota_exhausted_retries = {
      alert_rule             = "BigQueryExporterQuotaExhaustedRetries"
      rule_group             = "bigqueryexporter.backpressure_and_quota"
      display_name           = "BigQuery OTel Exporter: Quota Exhausted Retries"
      condition_display_name = "Storage Write API quota_exhausted retry rate > 0 for 5m"
      severity               = "WARNING"
      duration               = "300s"
      query                  = "sum by (job, instance, class) (rate({__name__=~\"otelcol_exporter_bigquery_retries(_total)?\", class=\"quota_exhausted\"}[5m])) > 0"
      documentation          = "Collector has retried `AppendRows` due to `class=\"quota_exhausted\"` continuously for 5 minutes. Check destination-project Storage Write API throughput quota and client-project connection concurrency quota; do not scale out additional Collector writers against an exhausted project quota."
      runbook_url            = "https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/main/docs/operator-guides/load-testbench-and-sizing.md#high-volume-rate--storage-write-api-quota-reference"
    }
  }
}

resource "google_monitoring_alert_policy" "exporter" {
  for_each = var.enable_cloud_monitoring_alerts ? local.cloud_monitoring_alert_policies : {}

  project               = var.project_id
  display_name          = "${each.value.display_name} (${var.dataset_id})"
  combiner              = "OR"
  enabled               = true
  severity              = each.value.severity
  notification_channels = var.monitoring_notification_channels

  user_labels = {
    component  = "bigquery-otel-exporter"
    managed_by = "terraform"
    alert      = each.key
  }

  conditions {
    display_name = each.value.condition_display_name

    condition_prometheus_query_language {
      query                     = each.value.query
      duration                  = each.value.duration
      evaluation_interval       = "30s"
      alert_rule                = each.value.alert_rule
      rule_group                = each.value.rule_group
      disable_metric_validation = true

      labels = {
        severity = lower(each.value.severity)
      }
    }
  }

  alert_strategy {
    auto_close = "1800s"
  }

  documentation {
    mime_type = "text/markdown"
    subject   = "${each.value.display_name} (${var.dataset_id})"
    content   = each.value.documentation

    links {
      display_name = "Runbook"
      url          = each.value.runbook_url
    }
  }
}

resource "google_monitoring_dashboard" "exporter" {
  count = var.enable_cloud_monitoring_dashboard ? 1 : 0

  project = var.project_id
  dashboard_json = jsonencode({
    displayName = "BigQuery OTel Exporter (${var.dataset_id})"
    mosaicLayout = {
      columns = 12
      tiles = [
        {
          xPos   = 0
          yPos   = 0
          width  = 6
          height = 4
          widget = {
            title = "Acknowledged rows/s by signal"
            xyChart = {
              chartOptions = {
                mode = "COLOR"
              }
              dataSets = [
                {
                  legendTemplate = "$${metric.labels.signal}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (signal) (rate({__name__=~\"otelcol_exporter_bigquery_acknowledged_rows(_total)?\"}[5m]))"
                  }
                }
              ]
              yAxis = {
                label = "rows/s"
                scale = "LINEAR"
              }
            }
          }
        },
        {
          xPos   = 6
          yPos   = 0
          width  = 6
          height = 4
          widget = {
            title = "Rejected and quarantined rows/s"
            xyChart = {
              chartOptions = {
                mode = "COLOR"
              }
              dataSets = [
                {
                  legendTemplate = "rejected $${metric.labels.reason}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (reason) (rate({__name__=~\"otelcol_exporter_bigquery_rejected_rows(_total)?\"}[5m]))"
                  }
                },
                {
                  legendTemplate = "quarantined $${metric.labels.reason}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (reason) (rate({__name__=~\"otelcol_exporter_bigquery_quarantined_rows(_total)?\"}[5m]))"
                  }
                },
                {
                  legendTemplate = "quarantine failed $${metric.labels.reason}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (reason) (rate({__name__=~\"otelcol_exporter_bigquery_quarantine_failed_rows(_total)?\"}[5m]))"
                  }
                }
              ]
              yAxis = {
                label = "rows/s"
                scale = "LINEAR"
              }
            }
          }
        },
        {
          xPos   = 0
          yPos   = 4
          width  = 6
          height = 4
          widget = {
            title = "Sending queue utilization"
            xyChart = {
              chartOptions = {
                mode = "COLOR"
              }
              dataSets = [
                {
                  legendTemplate = "$${metric.labels.exporter} ($${metric.labels.data_type})"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "max by (job, instance, exporter, data_type) ({__name__=~\"otelcol_exporter_queue_size\", exporter=~\"bigquery(/.*)?\"}) / (max by (job, instance, exporter, data_type) ({__name__=~\"otelcol_exporter_queue_capacity\", exporter=~\"bigquery(/.*)?\"}) > 0)"
                  }
                }
              ]
              yAxis = {
                label = "ratio"
                scale = "LINEAR"
              }
            }
          }
        },
        {
          xPos   = 6
          yPos   = 4
          width  = 6
          height = 4
          widget = {
            title = "Sending queue enqueue failures/s"
            xyChart = {
              chartOptions = {
                mode = "COLOR"
              }
              dataSets = [
                {
                  legendTemplate = "spans $${metric.labels.exporter}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (exporter) (rate({__name__=~\"otelcol_exporter_enqueue_failed_spans(_total)?\", exporter=~\"bigquery(/.*)?\"}[5m]))"
                  }
                },
                {
                  legendTemplate = "logs $${metric.labels.exporter}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (exporter) (rate({__name__=~\"otelcol_exporter_enqueue_failed_log_records(_total)?\", exporter=~\"bigquery(/.*)?\"}[5m]))"
                  }
                },
                {
                  legendTemplate = "metrics $${metric.labels.exporter}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (exporter) (rate({__name__=~\"otelcol_exporter_enqueue_failed_metric_points(_total)?\", exporter=~\"bigquery(/.*)?\"}[5m]))"
                  }
                }
              ]
              yAxis = {
                label = "items/s"
                scale = "LINEAR"
              }
            }
          }
        },
        {
          xPos   = 0
          yPos   = 8
          width  = 6
          height = 4
          widget = {
            title = "Append result wait latency (p50 / p95 / p99)"
            xyChart = {
              chartOptions = {
                mode = "COLOR"
              }
              dataSets = [
                {
                  legendTemplate = "p50 $${metric.labels.stream_role}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "histogram_quantile(0.50, sum by (le, stream_role) (rate({__name__=~\"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket\"}[5m])))"
                  }
                },
                {
                  legendTemplate = "p95 $${metric.labels.stream_role}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "histogram_quantile(0.95, sum by (le, stream_role) (rate({__name__=~\"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket\"}[5m])))"
                  }
                },
                {
                  legendTemplate = "p99 $${metric.labels.stream_role}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "histogram_quantile(0.99, sum by (le, stream_role) (rate({__name__=~\"otelcol_exporter_bigquery_append_result_wait(_seconds)?_bucket\"}[5m])))"
                  }
                }
              ]
              yAxis = {
                label = "seconds"
                scale = "LINEAR"
              }
            }
          }
        },
        {
          xPos   = 6
          yPos   = 8
          width  = 6
          height = 4
          widget = {
            title = "In-flight requests and unresolved results"
            xyChart = {
              chartOptions = {
                mode = "COLOR"
              }
              dataSets = [
                {
                  legendTemplate = "in-flight $${metric.labels.signal} $${metric.labels.stream_role}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (signal, stream_role) ({__name__=~\"otelcol_exporter_bigquery_inflight_requests\"})"
                  }
                },
                {
                  legendTemplate = "unresolved $${metric.labels.signal} $${metric.labels.stream_role}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (signal, stream_role) ({__name__=~\"otelcol_exporter_bigquery_unresolved_results\"})"
                  }
                }
              ]
              yAxis = {
                label = "requests"
                scale = "LINEAR"
              }
            }
          }
        },
        {
          xPos   = 0
          yPos   = 12
          width  = 6
          height = 4
          widget = {
            title = "Retries/s by class"
            xyChart = {
              chartOptions = {
                mode = "COLOR"
              }
              dataSets = [
                {
                  legendTemplate = "$${metric.labels.signal} $${metric.labels.class}"
                  plotType       = "STACKED_AREA"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (signal, class) (rate({__name__=~\"otelcol_exporter_bigquery_retries(_total)?\"}[5m]))"
                  }
                }
              ]
              yAxis = {
                label = "retries/s"
                scale = "LINEAR"
              }
            }
          }
        },
        {
          xPos   = 6
          yPos   = 12
          width  = 6
          height = 4
          widget = {
            title = "Stream retirements and post-dispatch timeouts/s"
            xyChart = {
              chartOptions = {
                mode = "COLOR"
              }
              dataSets = [
                {
                  legendTemplate = "retirements $${metric.labels.signal} $${metric.labels.stream_role}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (signal, stream_role) (rate({__name__=~\"otelcol_exporter_bigquery_stream_retirements(_total)?\"}[5m]))"
                  }
                },
                {
                  legendTemplate = "timeouts $${metric.labels.signal} $${metric.labels.stream_role}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (signal, stream_role) (rate({__name__=~\"otelcol_exporter_bigquery_timeouts_after_dispatch(_total)?\"}[5m]))"
                  }
                },
                {
                  legendTemplate = "uncertain ack replays $${metric.labels.signal}"
                  plotType       = "LINE"
                  targetAxis     = "Y1"
                  timeSeriesQuery = {
                    prometheusQuery = "sum by (signal) (rate({__name__=~\"otelcol_exporter_bigquery_uncertain_ack_replays(_total)?\"}[5m]))"
                  }
                }
              ]
              yAxis = {
                label = "events/s"
                scale = "LINEAR"
              }
            }
          }
        }
      ]
    }
  })
}
