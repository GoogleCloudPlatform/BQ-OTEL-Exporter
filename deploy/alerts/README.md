# Collector Prometheus Alerting Rules

[`prometheus-rules.yaml`](prometheus-rules.yaml) ships a Kubernetes Prometheus
Operator `PrometheusRule` (`monitoring.coreos.com/v1`) covering the BigQuery
exporter's delivery-critical self-telemetry ([`metadata.yaml`](../../metadata.yaml))
and OpenTelemetry Collector `exporterhelper` sending-queue health.

## Rule Groups

| Group | Alerts | Failure modes covered |
|:---|:---|:---|
| `bigqueryexporter.queue` | `BigQueryExporterSendingQueueHighUtilization`, `BigQueryExporterSendingQueueNearCapacity`, `BigQueryExporterEnqueueFailures` | Per-signal (`data_type`) sending-queue saturation (>80% warning, >95% critical) and queue-admission drops across spans, logs, and metrics (`exporter=~"bigquery(/.*)?"`) |
| `bigqueryexporter.backpressure_and_quota` | `BigQueryExporterSustainedBackpressure`, `BigQueryExporterQuotaExhaustedRetries` | Sustained AIMD backpressure (`backpressure_level >= 0.80`; requires `write.backpressure.enabled: true`, which is off by default) and BigQuery Storage Write API `quota_exhausted` retry loops |
| `bigqueryexporter.data_loss_and_quarantine` | `BigQueryExporterUnquarantinedRowRejections`, `BigQueryExporterQuarantineWriteFailures`, `BigQueryExporterPermanentRequestRejections`, `BigQueryExporterOffloadErrors` | Permanent row rejections with zero acknowledged `otel_quarantine` rows (`for: 5m`), partial/full `otel_quarantine` write failures (`BigQueryExporterQuarantineWriteFailures`), permanent request/offload rejections, and GCS payload offload errors |
| `bigqueryexporter.stream_lifecycle` | `BigQueryExporterStreamRetirementChurn`, `BigQueryExporterSustainedUnresolvedResults`, `BigQueryExporterTimeoutsAfterDispatch` | Storage Write stream generation retirement churn, stuck lifecycle-drainer `unresolved_results`, and post-dispatch attempt timeouts |

## Deployment

### Kubernetes (Prometheus Operator / `kube-prometheus-stack`)

If your `Prometheus` custom resource selects rules by label (for example
`release: kube-prometheus-stack`), add that label under `metadata.labels` before
applying:

```bash
kubectl apply -n monitoring -f deploy/alerts/prometheus-rules.yaml
```

### Helm chart

The Helm chart in [`../helm/bigquery-otel-collector`](../helm/bigquery-otel-collector/)
can render the same `PrometheusRule` via
[`templates/prometheusrule.yaml`](../helm/bigquery-otel-collector/templates/prometheusrule.yaml).
It is disabled by default (`prometheusRule.enabled: false` in
[`values.yaml`](../helm/bigquery-otel-collector/values.yaml)) so clusters without
the Prometheus Operator CRD can install the chart unchanged.

```bash
helm upgrade --install bq-otel deploy/helm/bigquery-otel-collector \
  --set prometheusRule.enabled=true \
  --set prometheusRule.labels.release=kube-prometheus-stack
```

- `prometheusRule.enabled`: set to `true` to render the `PrometheusRule`
  manifest (default `false`).
- `prometheusRule.labels`: optional map of extra `metadata.labels` (for example
  `release: kube-prometheus-stack` to match a Prometheus Operator `ruleSelector`,
  or `role` to override the default `role: alert-rules`). Reserved chart identity
  labels (`app.kubernetes.io/name`, `app.kubernetes.io/instance`,
  `app.kubernetes.io/component`) cannot be overridden.
- `prometheusRule.interval`: optional positive Prometheus duration (for example
  `"1m"`) overriding the `30s` evaluation interval on every rule group.

### Standalone Prometheus

Extract `spec.groups` into a standalone Prometheus rules file referenced under
`rule_files:` in `prometheus.yml`, and validate with `promtool`:

```bash
yq '.spec' deploy/alerts/prometheus-rules.yaml > bigquery-otel-rules.yml
promtool check rules bigquery-otel-rules.yml
```

## Metric Naming & Autoscaling Guardrails

- **Prometheus suffix compatibility**: Selectors match both OpenTelemetry
  Prometheus translation modes (`with` and `without` `_total` / `_ratio`
  suffixes), matching [`dashboards/grafana/collector-self-telemetry.json`](../../dashboards/grafana/collector-self-telemetry.json).
- **Never autoscale on backpressure or quota alerts**: Wire
  `BigQueryExporterSustainedBackpressure` and
  `BigQueryExporterQuotaExhaustedRetries` strictly to operator alerting, never
  to HPA/KEDA scale-out triggers. Scaling Collector writers out against an
  already throttled or quota-exhausted BigQuery destination amplifies retry
  contention (see [`deploy/README.md`](../README.md#safe-autoscaling-hpa-persistent-queue-scale-down-and-metrics-adapter-rules)).
