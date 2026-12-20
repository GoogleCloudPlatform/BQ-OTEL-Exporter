# Deployment Templates

This directory contains reference deployment templates for the BigQuery OTel
Exporter custom Collector. Each subdirectory targets a different deployment
model.

## Structure

```
deploy/
  alerts/                          Prometheus Operator alerting rules for Collector health
  helm/bigquery-otel-collector/   Helm chart for Kubernetes / GKE
  cloudrun/service.yaml            Cloud Run v2 service manifest
  terraform/                       Terraform module for BigQuery provisioning
  continuous-queries/              Continuous Query SQL templates for real-time alerting
```

## Deployment Models

See [docs/deployment-models.md](../docs/deployment-models.md) for a detailed
comparison of the four deployment models:

| Model | Template | Best for |
|:---|:---|:---|
| **A. Sidecar** | Helm chart (1 replica, DaemonSet) | Single-node K8s, pod-local collector |
| **B. Collector Gateway** | Helm chart (N replicas) | Multi-node K8s, central ingestion |
| **C. Cloud Run** | `deploy/cloudrun/` | Serverless, auto-scaling, no K8s |
| **D. Docker Compose** | `example/docker-compose.yml` | Development, single-host |

## Quick Start

For a 1-page end-to-end provisioning, deployment, smoke-test, and sizing
walkthrough, see [`docs/quickstart.md`](../docs/quickstart.md).

Both `deploy/terraform/` and the release-aligned deployment manifests
(`deploy/helm/bigquery-otel-collector/Chart.yaml` `appVersion: "0.2.0"`,
`values.yaml` `image.tag: "0.2.0"`, and `deploy/cloudrun/service.yaml`
`:0.2.0`) target the **`v1.0.0`** BigQuery table contract (`otel_schema_*`
labels `1.0.0/default`) by default (`schema_version = "1.0.0"` in Terraform;
set `-var="schema_version=1.1.0"` to opt into the additive `v1.1.0` contract
appending nullable `is_truncated BOOL` to `otel_spans`, `otel_logs`, and
`otel_metrics`, advancing `otel_schema_minor = "1"` on all four base tables,
and updating the three `*_dedup` views (`otel_spans_dedup`, `otel_logs_dedup`,
and `otel_metrics_dedup`) in place per
[`docs/migration.md#v100--v110`](../docs/migration.md#v100--v110)). If
upgrading from a historical `0.1.0` (`v0alpha2`)
deployment, follow [`docs/migration.md#v0alpha2--v100`](../docs/migration.md#v0alpha2--v100)
before pointing collectors at `v1.0.0` tables.

### Kubernetes / GKE with Helm

Requires Helm v3.4+ (`>= 3.4.0`).

The chart defaults to `appVersion: "0.2.0"` / `image.tag: "0.2.0"` matching
`deploy/terraform/` (`v1.0.0`), or you can override `image.repository` and
`image.tag` to deploy a custom image built from source.

```bash
# Provision BigQuery tables first (v1.0.0)
terraform -chdir=deploy/terraform init
terraform -chdir=deploy/terraform apply -var="project_id=my-project"

# Install the collector using the release image (or override image.repository / image.tag)
helm install otel-collector deploy/helm/bigquery-otel-collector \
  --set bigquery.project=my-project \
  --set bigquery.dataset=otel
```

Helm chart defaults (`deploy/helm/bigquery-otel-collector/values.yaml` and `templates/deployment.yaml`):

- `goMemLimit: "400MiB"` injects `GOMEMLIMIT` below the default `512Mi` container memory limit (`resources.limits.memory`).
- `startupProbe` (active when `healthCheck.enabled: true`) polls `httpGet` `/` on port `health` (`healthCheck.port`, default `13133`) with `initialDelaySeconds: 5`, `periodSeconds: 5`, and `failureThreshold: 12`, giving startup `auto_create` DDL up to 60s after the initial delay before liveness/readiness probes fail the pod.
- `telemetry.metrics` (`enabled: true`, `port: 8888` by default) binds the Collector's internal Prometheus self-telemetry listener to `0.0.0.0:8888` inside the pod (overriding Collector `v0.167.0`'s `localhost:8888` default) and publishes port `8888` (`metrics`) on the Kubernetes `Service`.
- Pod template annotation `checksum/config` hashes `configmap.yaml` so ConfigMap updates roll pods automatically.
- `podSecurityContext.seccompProfile.type: RuntimeDefault` pairs with container `securityContext` (`runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`).

#### Optional Exporter Parity and Kubernetes HA Values

All optional exporter overrides and Kubernetes HA templates default off (or empty) so fresh installs stay compatible with `Chart.yaml` `appVersion: "0.2.0"` until opted in:

- **Credentials & Sovereign Cloud (`credentials.*`)**: Mount an existing Kubernetes Secret read-only via `credentials.secretName` (`credentials.secretKey`, `credentials.mountPath`, default `/var/run/secrets/gcp`), reference an existing container path via `credentials.file`, or configure `credentials.impersonateServiceAccount` (with optional `credentials.impersonateDelegates`); those three credential sources are mutually exclusive, and inline credential JSON is intentionally omitted from ConfigMap rendering. Optional `credentials.quotaProject`, `credentials.universeDomain`, and `credentials.stsAudience` (`v0.3.0+`) support cross-project billing and Sovereign Cloud / GDCH deployments.
- **PSC / Private Endpoints & Custom TLS / mTLS (`endpoint.*`)**: Override Storage Write gRPC (`endpoint.url`), BigQuery REST metadata (`endpoint.adminURL`), and GCS offload (`endpoint.storageURL`, `v0.3.0+`), and configure `endpoint.tls.*` (`caSecretName`/`caFile`, `includeSystemCACertsPool`, `clientSecretName`/`certFile`/`keyFile`, `minVersion`, `maxVersion`, `cipherSuites`, `reloadInterval`, `serverNameOverride`). Render-time guards enforce exporter multi-plane scoping (`serverNameOverride` and private-only CA bundles combined with any custom endpoint override require `endpoint.url`, `endpoint.adminURL`, and—when `offload.enabled: true`—`endpoint.storageURL`, unless `includeSystemCACertsPool: true` is set for CA-only overrides) and reject unnormalized or overlapping mount paths.
- **Exporter Tuning & Companion TVFs (`bigquery.*`, `offload.kmsKeyName`, `limits.*`, `write.*`)**: Configure `bigquery.timeout`, `bigquery.userAgent`, `bigquery.autoCreateCompanionTVFs` (requires `bigquery.autoCreateTables: true`), `offload.kmsKeyName`, structural `limits.*`, and Storage Write `write.*` (`maxRequestBytes`, `maxRowBytes`, `maxInflightRequests`, `maxInflightBytes`, `streamPoolSize`, `enableMultiplexing`, `connectionPoolSize`, `compression`, `keepalive.*`, `backpressure.*`).
- **Signal Pipelines & Access-Log Trimming (`pipelines.*`, `trimAccessLogs.enabled`)**: Enable or disable `pipelines.traces.enabled`, `pipelines.logs.enabled`, and `pipelines.metrics.enabled` independently (at least one must stay true) and opt into `trimAccessLogs.enabled: true` (requires `pipelines.logs.enabled: true`) to wire the `resource/attributes/transform` access-log trimming preset into the logs pipeline.
- **High Availability & Network Isolation (`podDisruptionBudget`, `networkPolicy`, `topologySpreadConstraints`)**:
  - `podDisruptionBudget.enabled: true` renders a `policy/v1` `PodDisruptionBudget` requiring exactly one of `minAvailable` or `maxUnavailable` (integer or percentage string).
  - `topologySpreadConstraints` renders into both `Deployment` and `StatefulSet` pod specs.
  - `networkPolicy.enabled: true` renders a `networking.k8s.io/v1` `NetworkPolicy` allowing Ingress on the configured OTLP gRPC/HTTP, metrics, and healthCheck ports (with optional `ingressFrom`, `metricsIngressFrom`, and `additionalIngress`) and Egress for DNS (UDP/TCP `53`), HTTPS/gRPC (TCP `443`), optional `additionalEgress`, and—when `networkPolicy.allowMetadataServer` is true (default)—the GKE Workload Identity metadata server endpoints (`169.254.169.254/32` TCP `80`/`8080` and `169.254.169.252/32` TCP `988`/`987`).

### Cloud Run

Copy the `0.2.0` release image into Artifact Registry (see the `gcrane cp`
command in `deploy/cloudrun/service.yaml`) or update
`spec.template.spec.containers[0].image` to your custom image matching
`deploy/terraform/` (`v1.0.0`).

```bash
# Provision BigQuery and IAM (v1.0.0)
terraform -chdir=deploy/terraform init
terraform -chdir=deploy/terraform apply -var="project_id=my-project"

# Deploy the collector (after copying or pushing the 0.2.0 image to Artifact Registry)
gcloud run services replace deploy/cloudrun/service.yaml
```

`deploy/cloudrun/service.yaml` sets `GOMEMLIMIT=400MiB` against `resources.limits.memory: 512Mi` (`cpu: "1"`) and configures `startupProbe` on `httpGet` `/` port `13133` with `initialDelaySeconds: 5`, `periodSeconds: 10`, and `failureThreshold: 23` so cold-start `auto_create` DDL stays inside Cloud Run's startup probe window.

### Terraform Managed Views, Alerting CMEK, and Looker Studio Template

- **View lifecycle**: Terraform-managed BigQuery views in `deploy/terraform/main.tf` and `deploy/terraform/governance.tf` set `deletion_protection = false` so view replacement (such as toggling `allow_unprunable_views`) and `terraform destroy` succeed without manual overrides.
- **Alerting table CMEK**: When `enable_continuous_queries` is enabled alongside `kms_key_name`, the `otel_alerts` table includes `encryption_configuration` referencing `var.kms_key_name` and waits on `google_kms_crypto_key_iam_member.bq_encryptor`.
- **Looker Studio Linking API**: Set `looker_studio_template_report_id`, `looker_studio_template_project_id`, and `looker_studio_template_dataset_id` (all `default = ""`) to emit `looker_studio_create_url`; `looker_studio_template_project_id` and `looker_studio_template_dataset_id` are required whenever `looker_studio_template_report_id` is non-empty (see [dashboards/looker_studio/README.md](../dashboards/looker_studio/README.md)).

### Authentication

All deployment models use Google Cloud authentication:

- **Application Default Credentials (ADC)**: Default. The collector discovers
  credentials from the environment (metadata server, env var, or well-known
  file).
- **Workload Identity Federation (GKE)**: Annotate the Kubernetes ServiceAccount
  with the GCP service account email (see `values.yaml`).
- **Service Account Key (anywhere)**: Set `GOOGLE_APPLICATION_CREDENTIALS` to
  the key file path.
- **Impersonation**: Set `credentials.impersonate_service_account` in the
  collector config.

## IAM Permissions

Terraform creates the dataset and every table and view, so by default it
grants the collector's service account (`var.service_account_id`, default
`otel-collector`) one custom role (`var.writer_role_id`, default
`otelCollectorWriter`) on that dataset only:

| Permission | Purpose |
|:---|:---|
| `bigquery.datasets.get` | Startup dataset metadata validation |
| `bigquery.tables.get` | Startup table schema validation |
| `bigquery.tables.updateData` | Append rows via Storage Write API |

Run the collector with `auto_create` off on this path. The Cloud Run manifest
turns off the image's default `auto_create` with `--set` flags, and the Helm
chart leaves it off unless you set `bigquery.autoCreate*`.

A collector that creates or reconciles its own tables, views, or search
indexes needs more. Set `-var="grant_auto_create=true"` to grant it the custom
roles configured by `var.provisioner_role_id` (default
`otelCollectorProvisioner`) and `var.jobs_role_id` (default
`otelCollectorJobs`):

| Permission | Scope | Purpose |
|:---|:---|:---|
| `bigquery.tables.create` | Dataset | `auto_create.tables` / `companion_views`: create missing tables and views |
| `bigquery.tables.update` | Dataset | `auto_create.tables` / `companion_views`: reconcile additive columns and stale view definitions |
| `bigquery.tables.createIndex` | Dataset | `auto_create.search_indexes` |
| `bigquery.jobs.create` | Project | `auto_create.search_indexes`: run the `CREATE SEARCH INDEX` job |

`auto_create.dataset` is never needed here, because Terraform creates the dataset.

### Side-by-Side Workspaces in One GCP Project

Custom IAM roles, service accounts, Workload Identity Pools, policy tag
taxonomies, and BigQuery slot reservation assignments are scoped to the GCP
project (or project and location) rather than a single dataset. When deploying a
second Terraform workspace side by side in the same GCP project—for example
during a schema cutover while the legacy `otel` deployment remains active—pass
distinct identifiers so the second `terraform apply` does not collide with the
legacy install's project-scoped roles, service accounts, or pools and retiring
the legacy workspace after the soak window never deletes them:

- `dataset_id` (for example `otel_v1`)
- `service_account_id` (for example `otel-collector-v1`; keep at most 27 chars if enabling Continuous Queries)
- `writer_role_id` (for example `otelCollectorWriterV1`)
- `provisioner_role_id` (for example `otelCollectorProvisionerV1`) and `jobs_role_id` (for example `otelCollectorJobsV1`) when `grant_auto_create = true`
- `policy_taxonomy_display_name` when `enable_column_level_security = true`
- Keep `enable_background_reservation = false` if the legacy workspace already owns the project's single `BACKGROUND` reservation assignment (BigQuery permits only one `BACKGROUND` assignment per project and location; the same applies to `CONTINUOUS` assignments under `enable_continuous_queries`).
- Keep `enable_github_wif = false` while the legacy workspace owns the project's shared CI Workload Identity Pool and CI service account, or override both `ci_workload_identity_pool_id` (for example `bq-otel-exporter-ci-v1`) and `ci_service_account_id` (for example `bq-otel-exporter-ci-v1`) when `enable_github_wif = true` (GCP retains deleted Workload Identity Pool IDs for 30 days, so destroying a colliding pool blocks reuse).
- When `enable_cloud_monitoring_alerts = true` or `enable_cloud_monitoring_dashboard = true`, display names are automatically scoped with `(${var.dataset_id})`, though PromQL queries evaluate project-wide GMP Collector metrics (no `dataset_id` metric label), so enable them in only one workspace per project or metrics scope unless you intend duplicate alerts.

**CMEK (`kms_key_name` / `offload_bucket_kms_key_name`) collision & single-owner handoff**: Those identifier overrides alone do **not** isolate CMEK access when both workspaces set the same KMS key. Because `google_kms_crypto_key_iam_member.bq_encryptor[0]` (keyed on the GCP project's single BigQuery encryption service agent `bq-<project-number>@bigquery-encryption.iam.gserviceaccount.com`) and, when `create_offload_bucket = true`, `google_kms_crypto_key_iam_member.offload_gcs_cmek[0]` (keyed on the project's single Cloud Storage service agent) are each keyed solely by `(crypto_key_id, role, member)`, both workspaces manage the same Cloud KMS IAM bindings and `terraform destroy` on the legacy workspace can revoke decrypt/encrypt access needed by the new `v1` dataset or offload bucket. Use one of two safe patterns:

1. **Separate KMS keys (recommended)**: Pass a distinct Cloud KMS key for the new workspace (in the dataset/bucket location) so each workspace owns independent `google_kms_crypto_key_iam_member.bq_encryptor[0]` and `google_kms_crypto_key_iam_member.offload_gcs_cmek[0]` grants and legacy teardown never touches the `v1` key's IAM.
2. **Shared KMS key (single-owner handoff)**: If both workspaces intentionally share one KMS key, treat `google_kms_crypto_key_iam_member.bq_encryptor[0]` (and `google_kms_crypto_key_iam_member.offload_gcs_cmek[0]` when `create_offload_bucket = true`) as single-owner: before running `terraform destroy` on the legacy workspace, detach the grants from legacy state and confirm (or import) ownership in the `v1` workspace (or manage the KMS IAM bindings outside both workspaces):

```bash
# After selecting the legacy workspace (for example: terraform -chdir=deploy/terraform workspace select <legacy-workspace>):
terraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'
# Also if the legacy workspace enabled create_offload_bucket = true with the shared KMS key:
terraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.offload_gcs_cmek[0]'
```

## Persistent Queue

For crash-replay durability, enable the `file_storage` extension:

- **Helm (multi-replica / HPA `StatefulSet`)**: Set `persistentQueue.enabled: true`. Fresh installs render a `StatefulSet` paired with a dedicated headless Service `<release>-headless` (`clusterIP: None`, labeled `app.kubernetes.io/component: headless`) as `spec.serviceName`, with per-pod `volumeClaimTemplates` (`ReadWriteOnce` per pod ordinal) so replicas never contend on a shared claim or bbolt lock.
  - **Upgrading existing StatefulSet releases (`spec.serviceName` is immutable)**:
    1. *In-place upgrade*: Live `helm upgrade` (including Flux `HelmRelease` (`helm-controller`), which performs live Helm upgrades so pinning `persistentQueue.serviceName` is optional) preserves an existing StatefulSet's `spec.serviceName` (for example `<release>` from `v0.1.0`/`v0.2.0`, or `<release>-headless` from unreleased builds) automatically via `lookup`, omitting the duplicate headless Service when `serviceName` equals `<release>`.
       - **Important for offline `helm template` pipelines (standard Argo CD, Kustomize)**: `helm template` does not query the cluster, so `lookup` returns empty and an unpinned upgrade renders `spec.serviceName: <release>-headless`, which Kubernetes rejects on the existing StatefulSet's immutable `spec.serviceName`. Only when the existing `StatefulSet.spec.serviceName` already equals `<release>` (such as `v0.1.0`/`v0.2.0` installs), pin `persistentQueue.serviceName: "<release>"` explicitly in your values file (or pass `--set-string persistentQueue.serviceName=<release>` so numeric or scientific-notation release names such as `123` or `1e3` remain strings):

         ```yaml
         persistentQueue:
           enabled: true
           serviceName: "<release>" # only when existing StatefulSet.spec.serviceName already equals "<release>"
         ```

         If an existing digit-leading release (such as `1-prod`) was installed from an unreleased build whose `StatefulSet.spec.serviceName` is already `<release>-headless`, do **not** pin `persistentQueue.serviceName: "<release>"` (that would try to mutate the immutable `spec.serviceName`), and note that offline `helm template` rejects `1-prod-headless` as non-DNS-1035; upgrade with a live `helm upgrade` (where `lookup` preserves the existing `spec.serviceName`) or run the `--cascade=orphan` cutover below with an explicit DNS-1035 `serviceName` (or re-create the release with a DNS-1035 release name).
       - **Release-name and DNS-1035 Service requirements**: Explicit `persistentQueue.serviceName` values distinct from `<release>` create a dedicated headless Service and are validated as DNS-1035 labels (starting with a lowercase letter). Leaving `persistentQueue.serviceName` empty on a digit-leading release (such as `1-prod`) or a release whose `<release>-headless` exceeds 63 characters fails fresh installs and offline `helm template` renders because `<release>-headless` is not a valid DNS-1035 Service name (1-63 characters starting with a lowercase letter), while live `helm upgrade` still preserves an existing StatefulSet's `spec.serviceName` via `lookup`: for offline upgrades of an existing digit-leading DNS-1123 release whose `StatefulSet.spec.serviceName` already equals `<release>`, pin `persistentQueue.serviceName: "<release>"` without creating a new headless Service. Because `templates/service.yaml` still names the primary ClusterIP `Service` `<release>`, overriding `persistentQueue.serviceName` alone cannot make a digit-leading release such as `1-prod` valid on clusters that require a leading letter on `Service` names. For fresh installs or a new dedicated headless Service, use a lowercase-letter-starting DNS-1035 release name of at most 52 characters and, if needed, set an explicit DNS-1035 `persistentQueue.serviceName`. Helm's 53-character release-name limit keeps `<release>-headless` within 63 characters, but it is one character too long for a StatefulSet: the StatefulSet controller labels each pod `controller-revision-hash: <release>-<hash>` with a hash of up to 10 characters, and Kubernetes rejects label values longer than 63 characters, so the pods of a 53-character release can fail to be created.

    2. *Optional one-time cutover to `<release>-headless` (or an explicit DNS-1035 `serviceName`)*: This sequence is for Helm-managed releases only: an Argo CD `Application` renders the chart with `helm template` and has no Helm release for `helm history` or `helm get values` to read. Set `release`, `namespace`, and (only for an explicit name) `service_name` in the block below and run it as one unit; it needs `jq`. Because it runs in a `set -euo pipefail` subshell, it stops at the first failing step, so a failed export or pre-render never reaches `kubectl delete --cascade=orphan` or `helm upgrade`:
       - *Export and pending-operation check*: `helm get values` reads the latest revision, even a failed one, so after a failed upgrade attempt it would export that attempt's values; an attempt that passed only `--set persistentQueue.serviceName=...` leaves `replicaCount`, `persistentQueue.size`, and `bigquery.project` at chart defaults. The block first stops if the latest revision in `helm history` has a `pending-*` status (`pending-install`, `pending-upgrade`, or `pending-rollback`), because Helm refuses `helm upgrade` while another operation is pending and reaching `kubectl delete --cascade=orphan` first would strand the pods. It then exports the last `deployed` revision that `helm history` lists, and stops when there is none or when the export is empty.
       - *Pre-render*: The block renders the intended post-orphan manifests offline with `helm template` **before** deleting anything (do **not** use `helm upgrade --dry-run=server` here: while the existing StatefulSet is still in the cluster, server dry-run takes the live `lookup` branch and masks failures in the post-orphan fallback path).
       - *Orphan and upgrade*: The block deletes only the StatefulSet controller object, without stopping pods or deleting PVCs, and upgrades with the same `cutover_args` it pre-rendered, because passing `--set` without `-f` drops prior values such as `bigquery.project` and `replicaCount` and would delete StatefulSet pods `>= 1` right after orphan-deleting the StatefulSet.

       On a digit-leading release (such as `1-prod`), an empty `service_name` fails the pre-render, because `<release>-headless` is not a DNS-1035 name, so set one explicit DNS-1035 `service_name` (for example `collector-h`); if your cluster requires a leading letter on the primary ClusterIP `Service` `<release>`, migrate to a DNS-1035 release name instead.

       ```bash
       (
         set -euo pipefail
         release="<release>"
         namespace="<namespace>"
         service_name="" # digit-leading releases: one explicit DNS-1035 name, for example collector-h

         # 1. Stop if the latest revision has a pending Helm operation, then export the
         #    values of the last deployed revision (not of a later failed attempt).
         history="$(helm history "$release" -n "$namespace" -o json)"
         latest_status="$(printf '%s' "$history" | jq -r '(max_by(.revision) // {}) | .status // empty')"
         case "$latest_status" in
           pending-*) echo "latest revision of $release is $latest_status; finish or roll back before cutover" >&2; exit 1 ;;
         esac
         revision="$(printf '%s' "$history" | jq -r '[.[] | select(.status == "deployed") | .revision] | max // empty')"
         [ -n "$revision" ] || { echo "no deployed revision of $release to export" >&2; exit 1; }
         helm get values "$release" -n "$namespace" --revision "$revision" -o yaml > current-values.yaml
         [ -s current-values.yaml ] || { echo "current-values.yaml is empty" >&2; exit 1; }

         # 2. Pre-render the post-orphan state offline with the arguments the upgrade reuses.
         cutover_args=(
           -f current-values.yaml
           --set persistentQueue.enabled=true
           --set persistentQueue.serviceName="$service_name"
         )
         helm template "$release" deploy/helm/bigquery-otel-collector -n "$namespace" "${cutover_args[@]}" > /dev/null

         # 3. Orphan the StatefulSet (pods and PVCs keep running), then recreate it.
         kubectl delete statefulset "$release" --cascade=orphan -n "$namespace"
         helm upgrade "$release" deploy/helm/bigquery-otel-collector -n "$namespace" "${cutover_args[@]}"
       )
       ```

       The recreated StatefulSet adopts the running pods and their `file-storage-<release>-<n>` PVCs, but avoiding scale-down deletion requires rendering at least as many replicas as are running, and avoiding pod restarts also requires `spec.template` (including the `checksum/config` annotation hashed from `configmap.yaml`) to remain unchanged:
       - With `autoscaling.enabled: false`, the chart renders `spec.replicas` from the exported `replicaCount`, so no ordinal is scaled down as long as `replicaCount` is not lower than the number of running pods. Adopted pods stay running without restarting only when `spec.template` and `configmap.yaml` (`checksum/config`) are unchanged (for example, changing only `persistentQueue.serviceName` on the same chart version); if the cutover also upgrades the chart or values in a way that changes `configmap.yaml` or `spec.template` (such as migrating from `v0.2.0`), the StatefulSet's default `RollingUpdate` strategy still replaces the adopted pods one by one from the highest ordinal down.
       - With `autoscaling.enabled: true`, the chart omits `spec.replicas` so that the HPA owns the replica count. The recreated StatefulSet therefore starts at the Kubernetes default of one replica, and the StatefulSet controller deletes pods from the highest ordinal down until the HPA scales it back out. The PVCs of deleted pods are retained and re-attached when their ordinals return, but batches queued on them wait until then. Adding `--set autoscaling.minReplicas=<current-replicas>` to `cutover_args` (read the count before the cutover with `kubectl get statefulset <release> -n <namespace> -o jsonpath='{.spec.replicas}'`) limits only how long the HPA waits before requesting scale-out—one HPA sync period (15 seconds by default)—and you can return to your usual `minReplicas` in a later upgrade (with `persistentQueue.enabled: true` the HPA never scales down on its own). Total recovery of removed ordinals takes longer than one HPA sync period because `podManagementPolicy` defaults to `OrderedReady`, so each recreated ordinal waits for its predecessor to become ready—and for any still-terminating pod to finish terminating and detach/reattach its `ReadWriteOnce` PVC—before starting and becoming ready in turn. To avoid that temporary scale-down to one replica, skip this optional cutover and keep the in-place upgrade (note that an in-place upgrade still triggers a rolling restart whenever `configmap.yaml` / `checksum/config` or another `spec.template` field changes).

       If `helm upgrade` fails after the delete, check whether the StatefulSet was already recreated before assuming the pods are orphaned (`kubectl get statefulset <release> -n <namespace>`): Helm applies resources sequentially and may have recreated the StatefulSet (which then adopts the pods and may already be reconciling) before failing on a later resource such as an HPA patch. If the StatefulSet does not exist, the pods are still running without a controller (a deleted or evicted pod will not be replaced). Fix the reported error, resolve any `pending-*` revision in `helm history` if Helm was interrupted mid-upgrade, and run the block again without its `kubectl delete` line.
  - **Metrics scraping (`ServiceMonitor` vs. `PodMonitoring`)**:
    - *Service-based discovery (`ServiceMonitor` / Prometheus Service endpoints)*: The StatefulSet headless Service (`app.kubernetes.io/component: headless`) intentionally omits the `metrics` port so a `ServiceMonitor` selecting by Service port name (`spec.endpoints[].port: metrics`) matches only the primary ClusterIP Service (`app.kubernetes.io/component: collector`). However, both Services share the same pod selector (`app.kubernetes.io/name` and `app.kubernetes.io/instance`) and pods still expose containerPort `metrics`, so selecting by `targetPort: metrics` (or numeric port `8888`, or raw `role: endpoints` jobs filtering on container ports) still discovers pods through **both** Services when `persistentQueue.enabled: true` unless filtered by `app.kubernetes.io/component: collector`. Set `app.kubernetes.io/component: collector` in the `ServiceMonitor` selector and select `port: metrics`:

      ```yaml
      apiVersion: monitoring.coreos.com/v1
      kind: ServiceMonitor
      metadata:
        name: "<release>"
      spec:
        selector:
          matchLabels:
            app.kubernetes.io/name: bigquery-otel-collector
            app.kubernetes.io/instance: "<release>"
            app.kubernetes.io/component: collector
        endpoints:
          - port: metrics
      ```

    - *Pod-based discovery (GKE `PodMonitoring`)*: `PodMonitoring` selects **pods** directly, so it is unaffected by the headless Service. Select pods with `app.kubernetes.io/name: bigquery-otel-collector` and `app.kubernetes.io/instance: <release>`—do **not** add `app.kubernetes.io/component: collector` to a `PodMonitoring` selector, because pod template labels intentionally omit `app.kubernetes.io/component` to keep workload selectors upgrade-safe (filtering pods by it would scrape 0 pods).
- **Helm (single-replica `Deployment`)**: Set `persistence.enabled: true` (`templates/pvc.yaml`). Renders `strategy.type: Recreate` on the `Deployment` so config/image updates release the `ReadWriteOnce` claim and bbolt lock before starting the replacement pod. Mutually exclusive with `persistentQueue.enabled: true`, `autoscaling.enabled: true`, and `replicaCount > 1` (enforced by Helm `fail` guards).
- **Cloud Run**: Not supported (stateless).
- **Docker Compose**: Uncomment the `file_storage` extension in the example
  config and mount a volume.

See [docs/deployment-models.md](../docs/deployment-models.md) for more details.

## Safe Autoscaling (HPA), Persistent Queue Scale-Down, and Metrics Adapter Rules

When enabling `autoscaling.enabled: true` (`deploy/helm/bigquery-otel-collector/templates/hpa.yaml` and `values-high-volume-logs.yaml`):

1. **Scale only on workload demand, never destination backpressure**:
   - Supported `v0.165.0` HPA metrics are pod CPU utilization (`targetCPUUtilizationPercentage`), admitted input rate (`admittedRateMetric`), and `sending_queue` depth (`queueDepthMetric` over `otelcol_exporter_queue_size`, or utilization against `otelcol_exporter_queue_capacity`), bounded by a hard `maxReplicas` cap. Note that `exporterhelper` `v0.165.0` does **not** emit a queue oldest-item age metric.
   - `otelcol_exporter_queue_size` and `otelcol_exporter_queue_capacity` report in the unit of `sendingQueue.sizer` (`requests` by default and in `values-high-volume-logs.yaml`, where `queueSize: 10000` requests holds ~667–1,000s of pod traffic across the 900s retry horizon at 10–15 requests/s/pod, any single oversized batch occupies `1` slot, and `queueDepthMetric.targetAverageValue: "500"` targets 500 queued/in-flight requests per pod). If you override `sendingQueue.sizer` to `items` or `bytes`, size `sendingQueue.queueSize` for the full 900s retry horizon and re-express `queueDepthMetric.targetAverageValue` in that same unit.
   - **Never** scale on `otelcol_exporter_bigquery_backpressure_level` (`templates/hpa.yaml` fails template rendering if any metric name contains `backpressure_level`): adaptive backpressure rises on BigQuery congestion or quota exhaustion, where adding writers worsens throttling. Wire `backpressure_level` and quota exhaustion strictly as alerts.
2. **Apply `rate()` in your metrics adapter for `otelcol_receiver_accepted_log_records`**:
   - OpenTelemetry Collector receivers expose `otelcol_receiver_accepted_log_records` (exported to Prometheus as `otelcol_receiver_accepted_log_records_total` when type suffixes are enabled, or `otelcol_receiver_accepted_log_records` without suffixes) as a **monotonic cumulative counter**.
   - Before setting `autoscaling.admittedRateMetric.enabled: true`, configure your Kubernetes `custom.metrics.k8s.io` adapter (`prometheus-adapter` or Google Cloud Managed Service for Prometheus `custom-metrics-stackdriver-adapter`) to expose per-pod admitted records/sec via `rate()`:

   ```yaml
   # prometheus-adapter rules.custom example:
   rules:
     custom:
       - seriesQuery: '{__name__=~"otelcol_receiver_accepted_log_records(_total)?",namespace!="",pod!=""}'
         resources:
           overrides:
             namespace: { resource: namespace }
             pod: { resource: pod }
         name:
           matches: "^otelcol_receiver_accepted_log_records(_total)?$"
           as: "otelcol_receiver_accepted_log_records"
         metricsQuery: 'sum(rate(<<.Series>>{<<.LabelMatchers>>}[2m])) by (<<.GroupBy>>)'
   ```

3. **Disable automatic HPA scale-down over persistent queues (`selectPolicy: Disabled`) and understand stateless scale-in**:
   - In `exporterhelper` `v0.165.0`, `persistentQueue.Shutdown` stops reading immediately (`pq.stopped` is checked before `ReadIndex != WriteIndex`) rather than draining queued items during `terminationGracePeriodSeconds` (unlike the in-memory queue, which drains on shutdown). During a BigQuery slowdown, pod CPU can drop while the on-disk queue grows; scaling down a `StatefulSet` ordinal strands unread batches on that ordinal's PVC until the ordinal scales up again.
   - `templates/hpa.yaml` automatically sets `spec.behavior.scaleDown.selectPolicy: Disabled` whenever `persistentQueue.enabled: true` (and rejects any non-`Disabled` override). Perform `StatefulSet` scale-downs manually only after confirming `otelcol_exporter_queue_size == 0` on the highest ordinals. Note that lowering `autoscaling.maxReplicas` below the active replica count (or setting `autoscaling.enabled: false` while scaled out) bypasses `behavior.scaleDown.selectPolicy: Disabled` and scales pods down immediately, stranding unshipped PVC queue data unless those replicas are drained first.
   - When `persistentQueue.enabled: false` (stateless `Deployment` HPA), automatic scale-in remains enabled by default (`stabilizationWindowSeconds: 300`). Collector shutdown cancels retry backoff immediately (`exporterhelper` `v0.165.0` closes the retry sender's stop channel on `Shutdown`), so while `memoryQueue.Shutdown` drains, a queued request whose export fails is dropped instead of retried: during a destination outage the in-memory queue is lost as soon as the pod starts terminating, not when the grace period expires. `terminationGracePeriodSeconds` is an upper bound on how long termination may take, not a drain guarantee. Operators who require zero-drop scale-in protection during destination outages should either set `autoscaling.behavior.scaleDown.selectPolicy: Disabled` (honored by `templates/hpa.yaml` in stateless mode as well) or enable `persistentQueue.enabled: true`.
4. **Keep `sendingQueue.batch.maxSize: 0` when synthesizing log `insert_id` (and explicit `minSize: 0` default)**:
   - Pre-transform `sending_queue.batch.max_size` splits a single OTLP log batch before `transform.LogRows`, resetting intra-batch `insert_id` ordinals across split boundaries and collapsing identical ID-less records in `otel_logs_dedup`. Leave `sendingQueue.batch.maxSize: 0` (the exporter's post-transform `write.max_request_bytes` splitter still bounds every `AppendRows` RPC), or set `bigquery.logs.synthesizeInsertID: false` only when records carry explicit unique upstream insert IDs (`templates/configmap.yaml` fails render if `maxSize > 0` while `synthesizeInsertID` is enabled).
   - `templates/configmap.yaml` explicitly renders `min_size` (defaulting `sendingQueue.batch.minSize` to `0` rather than `exporterhelper`'s `8192` default, and failing render if `maxSize > 0 && minSize > maxSize`) so setting a smaller `maxSize` (such as `4000`) when `bigquery.logs.synthesizeInsertID: false` passes Collector startup validation.
   - With `minSize: 0` (the default here and in `values-high-volume-logs.yaml`), `sending_queue.batch` sends each request as soon as it is dequeued and does not coalesce small requests; raise `minSize` (for example `1000`) to merge requests smaller than that within `flushTimeout`.
5. **Size the persistent queue volume for the request count**: `values-high-volume-logs.yaml` gives each pod a `20Gi` `persistentQueue.size` volume and `sendingQueue.queueSize: 10000` requests, which is about 2 MiB per queued request on average (`20Gi / 10,000`). The volume, not the slot count, bounds the queue when requests are larger: once the bbolt file fills the volume, new requests fail to enqueue although slots remain. Raise `persistentQueue.size` (or lower `queueSize`) so that `queueSize` times your largest typical request still fits.

## Storage Write API Stream Pool

Set `write.streamPoolSize` (Helm) or `exporters.bigquery.write.stream_pool_size`
(collector config / Cloud Run `--set`) between `1` and `16` to open multiple
default-stream `ManagedStream` slots per destination table. When
`stream_pool_size > 1`, each table's writer pool automatically uses `N`
dedicated per-stream `AppendRows` connections and sizes its gRPC connection pool
to `max(connection_pool_size, stream_pool_size)`.

## Enterprise Governance

When Terraform provisions the tables, Terraform governs their partitioning
granularity, clustering, retention, partition filter requirement, CMEK key,
labels, max staleness, create-only search indexes, and optional `BACKGROUND`
reservation through the variables below. The collector's table options
(`partition_granularity`, `clustering`, `partition_expiration_days`,
`require_partition_filter`, `kms_key_name`, `labels`, `max_staleness`,
`search_index.columns`, and `search_index.analyzer` for each signal and for
quarantine, and the top-level `kms_key_name` and `labels`) apply only to a
dataset, table, or search index that the collector creates itself with
`auto_create.dataset`, `auto_create.tables`, `auto_create.companion_views`, or
`auto_create.search_indexes`. The collector never changes them on one that
already exists, so on tables Terraform created, the same options in the
collector config, the Helm values, or the Cloud Run overrides have no effect.
Set them here instead. BigQuery cannot change the time partitioning of an
existing table, so a new partitioning granularity needs a new table. It can
change a table's clustering columns in place, which Terraform does when
`spans_clustering` or `logs_clustering` changes, and it clusters the data
written after the change by the new columns. A table keeps its single search
index until the index is dropped; see [Search Index Jobs](#search-index-jobs).

### CMEK Encryption

Set `kms_key_name` in the Terraform module to encrypt the BigQuery dataset and
all tables with a Cloud KMS key. The key must be in the dataset's location: a
dataset in the `US` multi-region needs a key in `locations/us`, one in the `EU`
multi-region a key in `locations/europe`, and one in a region such as
`us-central1` a key in that same region, `locations/us-central1`. The module
creates the dataset in `US` unless you set `location`, so a regional key needs
the matching `location`:

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var="location=us-central1" \
  -var="kms_key_name=projects/my-project/locations/us-central1/keyRings/otel/cryptoKeys/bq"
```

Terraform also grants the BigQuery encryption service agent
`roles/cloudkms.cryptoKeyEncrypterDecrypter` on the key automatically (`google_kms_crypto_key_iam_member.bq_encryptor[0]`). When running two workspaces side by side in the same project, either pass a distinct `kms_key_name` for the new workspace or hand off ownership cleanly (`terraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.bq_encryptor[0]'` on legacy state before `terraform destroy`; see [Side-by-Side Workspaces in One GCP Project](#side-by-side-workspaces-in-one-gcp-project)). When `kms_key_name` is empty (the default), the dataset uses Google-managed encryption.

### Max Staleness

Set `max_staleness` in the Terraform module to set BigQuery's `max_staleness`
option on the tables: the maximum staleness of the data a query over a table
may return. Within that window, BigQuery can answer a query from the changes it
has already applied instead of applying pending changes, such as change data
capture upserts and deletes, at query time. The option bounds how stale results
may be; it does not exclude recent partitions from queries.

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var="max_staleness=15m"
```

The value is either a Go duration, as the collector's `max_staleness` options
take it, in whole seconds from `1s` to `168h` (for example `30s`, `15m`, or
`1h30m`), or a BigQuery SQL interval string (for example `0-0 0 0:15:0`).
Terraform converts a duration to the interval the collector writes for it, so
`15m` is sent as `0-0 0 0:15:0`, and rejects a duration outside that range or
one that is not a whole number of seconds. An interval string is passed to
BigQuery as given; only its format is checked. The option is applied to all
four signal and quarantine tables, never to views.

### Partition Retention and Partition Filters

Set these variables in the Terraform module to expire old partitions and to
require a partition filter on queries:

| Variable | Default | Applies to |
|:---|:---|:---|
| `storage_billing_model` | `null` | `otel` dataset storage billing (`LOGICAL` or opt-in `PHYSICAL` compressed bytes; `null` leaves existing out-of-band settings untouched and uses BigQuery's `LOGICAL` default on new datasets) |
| `max_time_travel_hours` | `null` | `otel` dataset time-travel retention window in whole 24-hour increments (`48, 72, 96, 120, 144, 168`; `null` leaves existing out-of-band settings untouched and uses BigQuery's `168`h default on new datasets) |
| `spans_partition_type` | `"HOUR"` | `otel_spans` creation-time partitioning granularity (`HOUR` or `DAY`; pair `DAY` with collector `traces.partition_granularity: DAY`; modifying in place fails at `terraform apply` (BigQuery rejects the in-place change)—changing an existing table requires migrating data to a new table or a two-step replace when `table_deletion_protection = true`: first apply `table_deletion_protection = false` on its own, which unprotects all four base tables, then apply the partition change with `terraform -chdir=deploy/terraform apply -replace=google_bigquery_table.otel_spans`, which drops existing data, then restore `table_deletion_protection = true`) |
| `spans_partition_expiration_days` | `0` | `otel_spans` (hourly or daily partitions on `start_time` via `spans_partition_type`, default `HOUR`) |
| `logs_partition_expiration_days` | `0` | `otel_logs` (daily or hourly partitions on `timestamp` via `logs_partition_type`, default `DAY`) |
| `metrics_partition_expiration_days` | `0` | `otel_metrics` (daily partitions on `timestamp`) |
| `quarantine_partition_expiration_days` | `30` | `otel_quarantine` (daily partitions on `ingest_time`) |
| `require_partition_filter` | `false` | All four tables (and `otel_alerts` when `enable_continuous_queries` is `true`) |
| `allow_unprunable_views` | `false` | `v_gen_ai_logs`, `v_gen_ai_metric_exemplars`, and `v_gen_ai_agent_trajectory`: create them even with `require_partition_filter=true` |
| `logs_partition_type` | `"DAY"` | `otel_logs` creation-time partitioning granularity (`DAY` or `HOUR`; modifying in place fails at `terraform apply` (BigQuery rejects the in-place change)—changing an existing table requires migrating data to a new table or a two-step replace when `table_deletion_protection = true`: first apply `table_deletion_protection = false` on its own, which unprotects all four base tables, then apply the partition change with `terraform -chdir=deploy/terraform apply -replace=google_bigquery_table.otel_logs`, which drops existing data, then restore `table_deletion_protection = true`) |
| `table_deletion_protection` | `true` | Deletion protection on base tables (`otel_spans`, `otel_logs`, `otel_metrics`, `otel_quarantine`); while `table_deletion_protection = true`, Terraform refuses destroy and `-replace` operations |
| `spans_clustering` | `["service_name", "trace_id", "name"]` | `otel_spans` clustering (1–4 columns from `otel_spans_dedup` window) |
| `logs_clustering` | `["service_name", "trace_id", "severity_number"]` | `otel_logs` clustering (1–4 columns from `otel_logs_dedup` window) |
| `enable_search_indexes` | `false` | Master switch for create-only `CREATE SEARCH INDEX IF NOT EXISTS` jobs (`enable_spans_search_index`, `enable_logs_search_index`, `enable_metrics_search_index`) |
| `enable_spans_search_index` | `true` | Create the `otel_spans` search index when `enable_search_indexes=true` (`spans_search_index_columns`, `spans_search_index_analyzer`) |
| `enable_logs_search_index` | `true` | Create the `otel_logs` search index when `enable_search_indexes=true` (`logs_search_index_columns`, `logs_search_index_analyzer`) |
| `enable_metrics_search_index` | `false` | Opt-in search index on `otel_metrics` when `enable_search_indexes=true` (`metrics_search_index_columns`, `metrics_search_index_analyzer`) |
| `search_index_job_wait_timeout_seconds` | `300` | Seconds `terraform apply` waits for each search index job to finish (`0` does not wait); see [Search Index Jobs](#search-index-jobs) |
| `enable_background_reservation` | `false` | Enterprise/Enterprise Plus `BACKGROUND` reservation (`background_reservation_slots`, default `50`, or `0` with `background_reservation_autoscale_max_slots > 0`) for search index maintenance |
| `background_reservation_autoscale_max_slots` | `0` | Optional autoscaling ceiling (multiple of 50) added on top of `background_reservation_slots` for the `BACKGROUND` reservation |

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var="spans_partition_expiration_days=365" \
  -var="logs_partition_expiration_days=90" \
  -var="metrics_partition_expiration_days=90"
```

An expiration is a whole number of days, and `0` leaves partitions without
expiration. This matches the collector's `partition_expiration_days` options
for both the signal tables and the quarantine table (when explicitly configured
to `0`; leaving `quarantine.partition_expiration_days` unset in the collector
defaults to 30 days). BigQuery allows at most 10,000 partitions per table, which is
about 416 days of hourly partitions. The module partitions `otel_spans` by hour
by default (`spans_partition_type = "HOUR"`, or `"DAY"` at creation time—pair
`spans_partition_type = "DAY"` with collector `traces.partition_granularity: DAY`
so startup validation does not emit a layout-drift warning; partition
granularity is creation-time only and modifying it in place fails at
`terraform apply` (BigQuery rejects the in-place change), so changing an
existing table requires either migrating data to a new table or a destructive
replace: because `hashicorp/google` checks `deletion_protection` from prior
state on delete, when `table_deletion_protection = true` first apply
`table_deletion_protection = false` on its own (unprotecting all four base
tables), then apply the partition change with
`terraform -chdir=deploy/terraform apply -replace=google_bigquery_table.otel_spans`
(which drops existing data), then restore `table_deletion_protection = true`), and
`otel_logs` too with `logs_partition_type = "HOUR"`, so with the default `0`
such a table eventually reaches that limit; `check "hourly_partition_limit"`
warns on plan/apply whenever an hourly-partitioned table has expiration `0` or
`> 416` days. Set `spans_partition_expiration_days` (and, for hourly logs,
`logs_partition_expiration_days`) to 416 or less—or switch to `"DAY"`
partitioning—to stay under the ceiling. The module always partitions
`otel_metrics` by day, but a table the collector creates with hourly partitions
(the default for `otel_spans`, or `logs.partition_granularity: HOUR` /
`metrics.partition_granularity: HOUR`) needs the same bound on that table's
`partition_expiration_days`.

With `require_partition_filter=true`, BigQuery rejects a query over these
tables, over `otel_alerts` (partitioned daily on `event_time`, when
`enable_continuous_queries=true`), or over the views built on them, that has no
filter BigQuery can use to skip partitions. See "Filtering the GenAI views by
time" under
[Operating v1.0.0 tables](../README.md#operating-v100-tables) for the
columns the views take. Queries over `v_gen_ai_logs`,
`v_gen_ai_metric_exemplars`, and `v_gen_ai_agent_trajectory` are rejected even
with a filter, because each joins `otel_spans` on a time window that depends on
each row, and no such filter reaches all of their scans of `otel_spans`. The
module therefore does not create those three views while
`require_partition_filter=true` unless `allow_unprunable_views=true`, and a
`v_gen_ai_logs` that an earlier apply created is destroyed on the next apply.
Leave `require_partition_filter` off for a deployment that queries those views.
The collector does the same: a collector started with
`auto_create.companion_views: true` against an `otel_spans` table that requires
a partition filter skips those three views with a warning, creates the other
companion views, and starts; set `auto_create.allow_unprunable_views: true`
(Helm: `bigquery.autoCreateAllowUnprunableViews: true`) to create the three
views anyway. The collector reads the table's metadata to decide, and its own
`traces.require_partition_filter` counts only while `otel_spans` does not exist
yet, because that option applies only when the collector creates the table.
`v_mcp_spans` and `v_mcp_tool_usage` read `otel_spans_dedup` once without
row-dependent window joins, so both remain queryable with a `start_time` or
`usage_hour` filter when `require_partition_filter=true`. `v_mcp_tool_usage`
aggregates at the per-span observation grain (`span_kind` separates `CLIENT`
and `SERVER` spans into distinct rows, and session-only or resource-only MCP
spans without `mcp.method.name` group under `mcp_method_name IS NULL`).

### Search Index Jobs

With `enable_search_indexes=true`, the module runs one BigQuery job per enabled
signal table (`enable_spans_search_index` default `true`,
`enable_logs_search_index` default `true`, and `enable_metrics_search_index`
default `false`, since metric queries typically filter on clustered
`(service_name, metric_name, metric_type)` rather than full-text search). Each
job runs a script that creates the table's search index only when
`INFORMATION_SCHEMA.SEARCH_INDEXES` lists no index on the table. BigQuery
allows a table one search index, so a table that already has one, under any
name, keeps it, and the job succeeds without changing it. If the `CREATE SEARCH
INDEX` statement fails because another creator, such as a collector with
`auto_create.search_indexes`, indexed the table first, the job succeeds as well;
any other error fails the job.

- **Upgrading existing `enable_search_indexes = true` deployments.**
  Because `enable_metrics_search_index` defaults to `false`, upgrading an
  existing `enable_search_indexes = true` deployment without overriding it
  removes `google_bigquery_job.otel_metrics_search_index[0]` from Terraform
  state and omits the `metrics` key from `search_index_ddl` and
  `search_index_job_ids`, without dropping the underlying search index in
  BigQuery (search index jobs are create-only). To keep existing state and
  outputs unchanged, set `enable_metrics_search_index = true`. If you want to
  turn off metrics search indexing and stop index storage and refresh billing
  on `otel_metrics`, leave `enable_metrics_search_index = false` and manually
  run `DROP SEARCH INDEX` on `otel_metrics` in BigQuery.
- **The apply waits for each job.** The provider records a job as soon as
  BigQuery accepts it, so the module then waits, for up to
  `search_index_job_wait_timeout_seconds` (default `300`), until BigQuery
  reports the job done. `terraform apply` fails with BigQuery's reason and
  message when the job ends with an error (for example `accessDenied`, a
  quota, or a table that does not support search indexes), and fails when the
  job is not done in time. After a timeout, run `terraform -chdir=deploy/terraform apply` again: it
  waits for the same job and submits no new one.
- **A failed job keeps failing Terraform.** Once a job has ended with an
  error, every later `terraform plan` and `terraform apply` fails with that
  error until the job is retried.
- **Retry with `-replace`.** After fixing the cause, run
  `terraform -chdir=deploy/terraform apply -replace='google_bigquery_job.otel_logs_search_index[0]'`
  (or the spans or metrics job). Every job, including a retry, gets a fresh
  job ID, because BigQuery keeps job IDs in its job history; the
  `search_index_job_ids` output shows the current ones.
- **The job follows its table.** Terraform replaces a table's job, which
  indexes the new table, whenever BigQuery has created the table anew: when
  `spans_table`, `logs_table`, or `metrics_table` changes, when the table is
  replaced for any other reason, and when the table was deleted outside
  Terraform, whether Terraform creates it again or finds it already created
  again. The module tells by the table's creation time, so updating a table
  in place (clustering, labels, partition expiration) leaves its job alone.
- **A changed index definition is reported, not applied.** Changing
  `spans_search_index_columns`/`spans_search_index_analyzer`,
  `logs_search_index_columns`/`logs_search_index_analyzer`, or
  `metrics_search_index_columns`/`metrics_search_index_analyzer` after a job
  has run plans no job change and leaves the existing index as it is.
  Every plan and apply then warns, through the `search_index_definitions`
  check, that the job ran with a different definition. To rebuild the index,
  drop it with `DROP SEARCH INDEX` first, then retry that signal's job with
  `-replace`. Replacing the job without dropping the index only ends the
  warning, because the job leaves an existing index alone. To keep the index,
  set the variables back.

The wait runs `scripts/wait_for_bigquery_job.py` on the machine that runs
Terraform, which therefore needs `python3` on its `PATH`. The script polls
BigQuery's `jobs.get` with an access token for the provider's own credentials
(the `google_client_config` data source) and, like the provider, sends its
requests to `GOOGLE_BIG_QUERY_CUSTOM_ENDPOINT` when that is set. Terraform
records the token in its state, marked sensitive, as it records every data
source result, and also in every saved plan file (`terraform plan -out`).
Sensitive marking only hides it from the human-readable plan and apply output:
`terraform show -json` prints it in plain text, whether it reads the state or
a saved plan, so treat plan files and that JSON like the state itself. The
token expires within an hour, which is why the wait is at most 3600 seconds.

Where `python3` is not available, the script cannot reach BigQuery the way the
provider does (for example through client-certificate access), or the state
must not hold an access token, set `search_index_job_wait_timeout_seconds=0`.
Terraform then reads no token and nothing waits for the jobs: an apply can end
while a job is still running, in which case the `search_index_jobs_finished`
check warns, and a job that fails afterwards fails the next `terraform plan`
instead of the apply that created it.

### Labels

Set `labels` in the Terraform module to apply labels to the dataset, all
tables, and all views for cost allocation and governance:

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var='labels={environment="production",team="observability"}'
```

### GCS Offload IAM

Set `offload_bucket` in the Terraform module to grant the collector service
account least-privilege `roles/storage.objectCreator` and
`roles/storage.objectViewer` on the bucket so the collector can upload large
payloads and verify them. By default (`create_offload_bucket = false`),
Terraform references an existing bucket with zero resource changes on upgrade.
Set `create_offload_bucket = true` to have this module provision and harden the
bucket in `deploy/terraform/offload_bucket.tf`:

| Variable | Default | Purpose |
|:---|:---|:---|
| `offload_bucket` | `""` | Bare GCS bucket name (no `gs://` or `/`) for large-payload offloading; required when `create_offload_bucket = true` or `offload_object_reader_members` is non-empty |
| `create_offload_bucket` | `false` | Provision and harden `google_storage_bucket.offload` (`uniform_bucket_level_access = true`, `public_access_prevention = "enforced"`) instead of referencing an existing bucket |
| `offload_bucket_location` | `""` | GCS location for the managed bucket (multi-regions such as `US`/`EU`, dual-regions such as `NAM4`/`EUR4`/`ASIA1`, or regions such as `us-central1`; defaults to `var.location` so objects stay co-located with the BigQuery dataset) |
| `offload_bucket_kms_key_name` | `""` | Cloud KMS key for managed bucket CMEK (defaults to `var.kms_key_name`, or Google-managed encryption when both are empty; `locations/global` is rejected) |
| `offload_bucket_retention_days` | `0` | Managed bucket lifecycle `Delete` age in whole days (`0` derives retention safely from offload-referencing tables `spans`, `logs`, and `quarantine`—excluding `metrics`: no lifecycle rule is created if any of those three is `0`/indefinite; otherwise `max(spans, logs, quarantine) + 1`; any positive value overrides derived retention and requires operators to keep it `>=` every offload-referencing table's expiration) |
| `offload_bucket_force_destroy` | `false` | Allow `terraform destroy` to delete non-empty managed buckets (keep `false` in production; set `true` only in ephemeral environments) |
| `offload_object_reader_members` | `[]` | Non-public IAM principals granted `roles/storage.objectViewer` on the offload bucket (for BigQuery `ObjectRef` / BigLake object-table readers; `allUsers`, `allAuthenticatedUsers`, and `principalSet://goog/public:all` are rejected) |

Existing bucket (IAM only, zero bucket creation):

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var="offload_bucket=my-otel-offload-bucket"
```

Managed hardened bucket with CMEK and reader bindings:

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var="location=us-central1" \
  -var="offload_bucket=my-otel-offload-bucket" \
  -var="create_offload_bucket=true" \
  -var="kms_key_name=projects/my-project/locations/us-central1/keyRings/otel/cryptoKeys/bq" \
  -var='offload_object_reader_members=["group:otel-analysts@example.com"]'
```

Outputs:

- `offload_bucket_iam`: `true` when `offload_bucket` is non-empty (`roles/storage.objectCreator` + `roles/storage.objectViewer` granted to the collector service account).
- `offload_bucket_name`: effective offload bucket name (managed or existing), or `null` when `offload_bucket` is empty.
- `offload_bucket_url`: `gs://<bucket>` URL of the Terraform-managed bucket, or `null` unless `create_offload_bucket = true`.

Operational notes:

- **Default-off zero-resource-change upgrades (and opting back out safely).** Keeping `create_offload_bucket = false` creates zero buckets, zero `google_storage_project_service_account` data sources, and zero resource changes on existing `offload_bucket` deployments (`otel_collector_offload_creator` and `otel_collector_offload_viewer` keep their state addresses unchanged). If you later switch an already-managed bucket back to out-of-band management (`create_offload_bucket = false`), detach the bucket from Terraform state first (`terraform -chdir=deploy/terraform state rm 'google_storage_bucket.offload[0]'`) so Terraform does not plan bucket deletion. If CMEK was enabled on that managed bucket, also detach its KMS IAM binding (`terraform -chdir=deploy/terraform state rm 'google_kms_crypto_key_iam_member.offload_gcs_cmek[0]'`) so Terraform does not revoke `roles/cloudkms.cryptoKeyEncrypterDecrypter` from the Cloud Storage service agent and break reads/writes of encrypted objects; verify `terraform -chdir=deploy/terraform plan` shows zero unexpected destroys before applying.
- **Hardening & CMEK.** Managed buckets always set `uniform_bucket_level_access = true` and `public_access_prevention = "enforced"`. When an effective CMEK key (`offload_bucket_kms_key_name` or inherited `kms_key_name`) is set, Terraform resolves `data.google_storage_project_service_account.gcs_account` and grants the GCS service agent `roles/cloudkms.cryptoKeyEncrypterDecrypter` (`google_kms_crypto_key_iam_member.offload_gcs_cmek`) before bucket creation. Cloud Storage CMEK rejects `locations/global`; use a key in the bucket's location—if `offload_bucket_location` differs from the BigQuery dataset's `kms_key_name` location, override `offload_bucket_kms_key_name` to a key in the bucket's location. Prefer Cloud KMS key version rotation on the same key rather than switching `offload_bucket_kms_key_name` to a different key resource: changing the key resource replaces `google_kms_crypto_key_iam_member.offload_gcs_cmek`, which can revoke decrypt access to existing objects encrypted under the old key.
- **Partition-aligned lifecycle retention.** When `offload_bucket_retention_days = 0`, Terraform derives bucket deletion strictly from the offload-referencing tables (`spans_partition_expiration_days`, `logs_partition_expiration_days`, `quarantine_partition_expiration_days`; `metrics_partition_expiration_days` is excluded because metrics never offload). If **any** of those three tables is `0` (indefinite retention, including module defaults where spans and logs are `0` while `quarantine_partition_expiration_days` is `30`), Terraform creates **no** lifecycle `Delete` rule so live BigQuery rows never lose referenced GCS objects; when all three have positive expirations, the `Delete` rule age equals `max(spans, logs, quarantine) + 1`. The `+ 1` day margin accounts for BigQuery computing `DAY`/`HOUR` partition expiration from the partition's upper UTC boundary while Cloud Storage measures `age` from object creation and the collector reuses one content-addressed object per UTC upload day (future-dated/clock-skewed telemetry timestamps or cross-midnight quarantine retries can still exceed a fixed `+ 1` day margin, so raise `offload_bucket_retention_days` explicitly if your workload needs extra headroom). Warning: setting a positive `offload_bucket_retention_days` shorter than any offload-referencing table's expiration (or on a non-expiring table) deletes GCS objects while BigQuery rows still reference them (dangling `ObjectRef`s). Note also that `soft_delete_policy` is left unset (using Cloud Storage's default 7-day soft-delete retention), so deleted objects remain retained and billed during the soft-delete window unless `soft_delete_policy` is configured out of band.
- **Adopting an existing bucket (dedicated buckets only).** To keep managing an existing bucket out of band (IAM-only), leave `create_offload_bucket = false`. To bring an existing bucket under Terraform management without recreating it, set `create_offload_bucket = true`, run `terraform -chdir=deploy/terraform import 'google_storage_bucket.offload[0]' <bucket-name>`, and carefully review `terraform -chdir=deploy/terraform plan` before applying:
  1. **Dedicated bucket only:** the managed `Delete` lifecycle rule has no `matches_prefix` filter and applies bucket-wide; importing a shared bucket will delete unrelated objects older than `age` days.
  2. **Overwritten lifecycle rules and non-authoritative labels:** Terraform replaces existing bucket lifecycle rules with the module's configuration; `labels` on `google_storage_bucket` is non-authoritative in `hashicorp/google >= 6.36.0`, so Terraform overwrites only keys declared in `var.labels` and leaves unrelated out-of-band labels intact.
  3. **Project or location mismatch forces replacement (`ForceNew`):** if the imported bucket's `project` or `location` does not match `var.project_id` or `offload_bucket_location` (or inherited `location`), Terraform plans bucket replacement (destroy and recreate).
  4. **UBLA and PAP enforcement:** enabling `uniform_bucket_level_access = true` and `public_access_prevention = "enforced"` can break existing legacy-ACL or public readers, and Uniform Bucket-Level Access becomes irreversible after 90 days.
- **API & IAM prerequisites.** Enable `storage.googleapis.com` (and `cloudkms.googleapis.com` for CMEK) in the target project; the Terraform execution identity needs `roles/storage.admin` on the project (or bucket creation + IAM admin) and `roles/cloudkms.admin` on the KMS key when CMEK is enabled.

### Metrics Pipeline

All deployment templates wire the `metrics` pipeline by default, writing to
`otel_metrics`. Disable it by removing the `metrics:` entry from
`service.pipelines` in the collector config.

### Quarantine and Replay

Enable the quarantine dead-letter table by setting `quarantine.enabled: true`
in the collector config. Use `cmd/bq-quarantine-replay` to replay quarantined
records after fixing the underlying issue.

### Redaction

Enable client-side PII and secret redaction by setting `redaction.enabled: true`
in the collector config. Redaction runs at Step 0, before offload,
fingerprinting, and quarantine.

### Column-Level Security and Data Masking

Some STRING columns carry text from the telemetry as it was sent, which can
include prompts, responses, or error details: `otel_spans.status.message`,
`otel_logs.severity_text`, and `otel_quarantine.raw_payload` and
`error_message`. Set `enable_column_level_security=true` in the Terraform
module to put them behind a policy tag and a data masking policy:

| Variable | Default | Purpose |
|:---|:---|:---|
| `enable_column_level_security` | `false` | Create the taxonomy, policy tag, data masking policy, reader bindings, and redacted views, and attach the tag to the columns above |
| `policy_taxonomy_display_name` | `otel_telemetry_sensitivity` | Display name of the taxonomy, which must be unique among the taxonomies of the project and location |
| `masking_rule` | `SHA256` | What a Masked Reader reads in place of a value: `SHA256` (its SHA-256 hash), `ALWAYS_NULL`, or `DEFAULT_MASKING_VALUE` (an empty string) |
| `fine_grained_reader_members` | `[]` | Principals granted the Fine-Grained Reader role on the policy tag |
| `masked_reader_members` | `[]` | Principals granted the Masked Reader role on the data masking policy |

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var="enable_column_level_security=true" \
  -var='fine_grained_reader_members=["group:otel-admins@example.com"]' \
  -var='masked_reader_members=["group:otel-analysts@example.com"]'
```

Enable the Data Catalog API (`datacatalog.googleapis.com`) and the BigQuery
Data Policy API (`bigquerydatapolicy.googleapis.com`) in the project first.
The identity that runs Terraform also needs to create taxonomies and data
policies and set their IAM policies, and `bigquery.tables.setCategory` on the
tables to attach the tag. The `policy_tag_id` and `data_policy_id` outputs
name the policy tag and the data masking policy, and are `null` while the
option is off. Try the option on a scratch project before you turn it on for
an existing deployment.

Three layers keep this text from readers who should not see it:

1. **Collector redaction.** With `redaction.enabled: true` in the collector
   config, the collector scrubs PII and secrets before it writes a row (see
   [Redaction](#redaction)).
2. **Policy tag and data masking.** BigQuery returns a tagged column to a
   reader as the table below shows.
3. **Redacted views.** `v_otel_spans_redacted` and `v_otel_logs_redacted` read
   `otel_spans_dedup` and `otel_logs_dedup` but return `NULL` for every tagged
   column and every JSON column, including those inside records, and leave out
   `events`, `links`, and `object_refs`.

| Reader | Tagged columns |
|:---|:---|
| Fine-Grained Reader, with or without Masked Reader | Read as stored |
| Masked Reader only | Read masked by `masking_rule` |
| Neither role | A query that reads one fails with an access denied error |

Each binding is authoritative for its role: Terraform removes any other member
of that role on the policy tag or the data masking policy. The roles decide
only what a reader gets from the tagged columns; a reader still needs read
access to the tables, as without this option. Views do not lift these rules:
the `_dedup` views (`otel_spans_dedup`, `otel_logs_dedup`) and the companion
views, TVFs, and marts that reference `status.message` or `severity_text` read
the tagged columns too:

- **`otel_spans.status.message`:** `otel_spans_as_allspans` (`status.message`),
  `v_gen_ai_spans`, `v_gen_ai_agent_trajectory`, `tvf_gen_ai_agent_trajectory`,
  and `v_mcp_spans` (`status_message`), and `v_gen_ai_metric_exemplars` and
  `tvf_gen_ai_metric_exemplars` (`span_status_message`).
- **`otel_logs.severity_text`:** `otel_logs_as_alllogs` (`otel_severity_text`,
  plus `severity` and `severity_number` via the `severity_text` fallback when
  `severity_number` is `0`, `NULL`, or outside `1..24`), `v_gen_ai_logs` and
  `tvf_gen_ai_logs` (`severity_text`), and the opt-in Dataform log rollup
  `m_otel_log_volume_rollup` (`otel_log_marts`, whose refresh query reads
  `otel_logs.severity_text` for the same fallback while storing only canonical
  `severity` and `severity_number`; grant the Dataform identity Fine-Grained
  Reader so fallback resolution sees unmasked text, as Masked Reader masks
  `severity_text` before the `CASE` expression runs and maps unset-number rows
  to `DEFAULT`).

Exporting quarantined rows for `cmd/bq-quarantine-replay` reads `raw_payload`,
so only a Fine-Grained Reader exports the original payloads.

No JSON column is tagged, including `attributes`, `body`, and
`otel_quarantine.raw_attributes`, so a reader who can read a table reads its
JSON columns. The redacted views are ordinary views in the same dataset:
BigQuery checks a query over one against the reader's own access to the
tables it reads. They keep the JSON columns out of a query's results, but do
not stop a reader who can read the tables from reading those columns there.
To keep a reader off the tables, give the reader views like these in a
separate dataset, authorized on this one.

Terraform grants the collector neither role, because it only appends rows.
The collector's role does not include `bigquery.tables.setCategory`, which
changing a column's policy tags takes, and the collector never changes them: a
collector that runs with `auto_create.tables` (see
[IAM Permissions](#iam-permissions)) sends each column's policy tags back as
they are in the schema update that adds missing columns, and a restart against
a table that already has every column sends no update.

### Row-Level Security (Multi-Tenant Isolation)

Set `row_access_policies` in the Terraform module to provision opt-in BigQuery
row-level access policies on any of the four managed base tables
(`otel_spans`, `otel_logs`, `otel_metrics`, `otel_quarantine`):

| Variable | Default | Purpose |
|:---|:---|:---|
| `row_access_policies` | `{}` | Map of BigQuery row access policies (`table`, `policy_id`, `filter_predicate`, `grantees`) for multi-tenant isolation on `otel_spans`, `otel_logs`, `otel_metrics`, and `otel_quarantine` |

Each entry takes:

- `table`: logical base table name (`otel_spans`, `otel_logs`, `otel_metrics`,
  or `otel_quarantine`; automatically resolves custom `spans_table`,
  `logs_table`, `metrics_table`, and `quarantine_table` overrides).
- `policy_id`: BigQuery row access policy ID (starts with a letter; letters,
  digits, and underscores only; 1–256 characters; unique per `table`).
- `filter_predicate`: non-empty BigQuery SQL boolean predicate (typically on
  scalar columns such as `service_name`, since BigQuery row access policy
  predicates cannot directly reference `JSON`-typed columns).
- `grantees`: non-empty list of BigQuery IAM grantees (`user:...`, `group:...`,
  `serviceAccount:...`, `domain:...`, `principal://...`, `principalSet://...`,
  `allAuthenticatedUsers`, or `allUsers`).

Requires `hashicorp/google >= 6.36.0` (where `google_bigquery_row_access_policy`
was introduced). When upgrading an existing deployment with a pinned
`.terraform.lock.hcl`, run `terraform -chdir=deploy/terraform init -upgrade`
first.

Put your tenant definitions in a `.tfvars` file (for example `rls.tfvars`):

```hcl
row_access_policies = {
  spans_tenant_a = {
    table            = "otel_spans"
    policy_id        = "tenant_a_spans"
    filter_predicate = "service_name = 'tenant-a-agent'"
    grantees         = ["group:tenant-a@example.com"]
  }
  spans_admins = {
    table            = "otel_spans"
    policy_id        = "admins_all_spans"
    filter_predicate = "TRUE"
    grantees         = ["group:otel-admins@example.com"]
  }
}
```

Apply with:

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var-file="rls.tfvars"
```

The `row_access_policy_ids` output maps each configured key to its BigQuery row
access policy resource ID, and is `null` when `row_access_policies` is empty.

Key operational and compatibility behavior:

- **Default-off zero-resource-change upgrades.** Leaving
  `row_access_policies = {}` (the default) creates zero row access policy or
  helper resources and introduces zero resource changes on existing deployments
  (only the new `row_access_policy_ids = null` output is recorded on the first
  apply).
- **Terraform execution IAM permissions.** The identity running
  `terraform -chdir=deploy/terraform apply` needs BigQuery row-level security
  management permissions on the dataset or tables
  (`bigquery.rowAccessPolicies.create`,
  `bigquery.rowAccessPolicies.update`, `bigquery.rowAccessPolicies.delete`,
  `bigquery.rowAccessPolicies.getIamPolicy`,
  `bigquery.rowAccessPolicies.setIamPolicy`,
  `bigquery.rowAccessPolicies.list`, and `bigquery.tables.getData`, granted by
  `roles/bigquery.admin` or `roles/bigquery.dataOwner`).
- **Implicit deny, admin anchor, and teardown/rename widening safety.** Once a
  table has at least one row access policy, BigQuery returns zero rows to any
  reader not covered by a policy on that table. Include a permanent admin
  anchor policy with `filter_predicate = "TRUE"` for platform administrators,
  Dataform refresh identities, or `cmd/bq-quarantine-replay` operators that
  need unfiltered reads. Collector ingestion via the Storage Write API appends
  rows normally and does not require a row access policy grant. Note that the
  Terraform provider deletes row access policies with `force=true`, so removing
  or renaming a table's last policy silently drops row-level security and
  widens access to all table readers: keep a permanent `TRUE` admin anchor
  policy on each protected table, use Terraform `moved {}` blocks for **both**
  `google_bigquery_row_access_policy.tenant["<old>"]` and
  `terraform_data.row_access_policy_table["<old>"]` when renaming
  `row_access_policies` map keys (omitting the tracker triggers policy
  replacement), and revoke table read access before deleting the last policy.
- **Input-only `grantees` (no out-of-band drift detection).** BigQuery's
  `google_bigquery_row_access_policy` resource treats `grantees` as input-only
  (`ignore_read`), so out-of-band `GRANT TO` edits made directly in BigQuery
  are not detected by `terraform -chdir=deploy/terraform plan` drift checks;
  manage policy membership exclusively through Terraform.
- **Automatic re-application and `table_deletion_protection` ordering.**
  `terraform_data.row_access_policy_table` records each protected table's
  `creation_time` so replacing or recreating a base table automatically
  re-applies its configured row access policies. Note that while
  `table_deletion_protection = true` (the default), attempting to replace or
  destroy a base table fails on the protected table **only after** Terraform
  deletes its dependent row access policies with `force=true`. Follow the
  two-step unprotect procedure before replacing a protected table, or revert the
  change and re-run `terraform -chdir=deploy/terraform apply` immediately if a
  protected apply aborts so row access policies are restored.
- **Time-travel and `APPENDS` window after drop.** BigQuery restricts
  time-travel queries and `APPENDS` for the table's time-travel retention
  window even after row access policies are dropped.
- **Interaction with `_dedup` and companion views.** BigQuery enforces
  base-table row access policies transparently when readers query ordinary
  views such as `otel_spans_dedup`, `otel_logs_dedup`, `v_gen_ai_*`, `v_mcp_*`,
  and `v_otel_*_redacted`. Readers still need read access to the underlying
  tables unless views are published as authorized views in a separate dataset.
- **Interaction with search indexes.** BigQuery continues to enforce each
  caller's row access policies on query results (including `SEARCH()` queries);
  keep predicates on scalar columns such as `service_name` and check BigQuery's
  current search-index and row-level security compatibility limits before
  combining both on the same table.
- **Incompatibility with Continuous Queries (`enable_continuous_queries`).**
  BigQuery Continuous Queries do not support tables with row-level access
  policies. Terraform enforces a `lifecycle` precondition that rejects
  `enable_continuous_queries = true` when any `row_access_policies` entry
  targets `otel_spans` or `otel_logs` (policies on `otel_metrics` and
  `otel_quarantine` remain allowed). This precondition guards module-managed
  `enable_continuous_queries` only—out-of-band Continuous Query jobs are
  outside Terraform's visibility, and `otel_logs` is blocked fail-closed
  alongside `otel_spans` to guard custom log Continuous Queries.
- **Compatibility with Column-Level Security.** Row-level security can be
  combined with `enable_column_level_security = true` on the same deployment.

### Real-Time Alerting (Continuous Queries)

[`deploy/continuous-queries/`](continuous-queries/README.md) ships three
stateless per-span BigQuery Continuous Query templates
(`tool_error_rate_alert.sql`, `token_budget_burn.sql`, and
`agent_latency_p95.sql`) that evaluate new rows on `otel_spans` via
`APPENDS(TABLE ...)` and export alerts to Cloud Pub/Sub (with `INSERT INTO` and
Preview `TUMBLE` window variants in the directory README). Because BigQuery
`APPENDS` reads base tables and views using `QUALIFY` or window functions are
ineligible, the templates read `otel_spans` directly rather than
`otel_spans_dedup` or `v_gen_ai_*`.

Each template includes an `AND start_time >= TIMESTAMP('1970-01-01 00:00:00+00')`
filter so queries satisfy BigQuery's `require_partition_filter = true`
requirement without dropping late-arriving, backfilled, or quarantine-replayed
spans (this constant epoch bound satisfies the static filter requirement rather
than pruning historical partitions; `APPENDS` itself bounds scan volume by
commit timestamp `_CHANGE_TIMESTAMP`, whereas `start_time` is the OTLP event
timestamp preserved across late arrivals and `cmd/bq-quarantine-replay`, with a
30-day default retention on `otel_quarantine`). BigQuery Continuous Queries do
not support tables with column-level security policy tags or row-level access
policies, so Terraform enforces preconditions that `enable_column_level_security`
is `false` and no `row_access_policies` entry targets `otel_spans` or
`otel_logs` when `enable_continuous_queries` is `true`.

Set `enable_continuous_queries=true` in the Terraform module (with
`service_account_id` at most 27 characters so `<service_account_id>-cq` fits
Google Cloud's 30-character limit) to provision the
`otel_alerts` table, Pub/Sub topic, Pub/Sub BigQuery subscription into
`otel_alerts`, dedicated service account (`<service_account_id>-cq`), IAM
bindings, and Enterprise `CONTINUOUS` reservation assignment:

| Variable | Default | Purpose |
|:---|:---|:---|
| `enable_continuous_queries` | `false` | Create `otel_alerts`, the Pub/Sub alert topic and BigQuery subscription, the Continuous Queries service account and IAM bindings, and the `CONTINUOUS` reservation assignment |
| `continuous_query_slot_capacity` | `100` | Baseline slot capacity for the `CONTINUOUS` reservation (whole multiple of 50 from 0 to 500; 0 allowed when `continuous_query_autoscale_max_slots > 0`) |
| `continuous_query_autoscale_max_slots` | `0` | Optional autoscaling ceiling (multiple of 50 up to 500; baseline + autoscale max_slots <= 500) added on top of `continuous_query_slot_capacity` |
| `continuous_query_edition` | `ENTERPRISE` | BigQuery edition for the `CONTINUOUS` reservation: `ENTERPRISE` or `ENTERPRISE_PLUS` |
| `continuous_query_max_turn_input_tokens` | `100000` | Stateless per-span input token threshold rendered into `token_budget_burn.sql` |
| `continuous_query_max_turn_output_tokens` | `32000` | Stateless per-span output token threshold rendered into `token_budget_burn.sql` |
| `continuous_query_max_turn_duration_ms` | `30000` | Stateless per-span duration threshold in milliseconds rendered into `agent_latency_p95.sql` |
| `alerts_deletion_protection` | `false` | Deletion protection on the `otel_alerts` table |
| `alerts_partition_expiration_days` | `0` | Partition expiration in days for `otel_alerts` (`0` means no expiration) |

Run from the repository root (or omit `-chdir=deploy/terraform` if already
inside `deploy/terraform`):

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var="enable_continuous_queries=true"
```

Enable `bigquery.googleapis.com`, `bigqueryreservation.googleapis.com`,
`pubsub.googleapis.com`, `iam.googleapis.com`, and
`cloudresourcemanager.googleapis.com` first (in a brand-new project where the
Pub/Sub service agent has not yet been provisioned, run
`gcloud beta services identity create --service=pubsub.googleapis.com --project=<project_id>`
before `terraform apply`). Provisioning
`continuous_query_slot_capacity = 100` creates 100 always-on baseline
Enterprise slots; to use `0`-baseline autoscaling instead, set
`continuous_query_slot_capacity = 0` and `continuous_query_autoscale_max_slots`
to a positive multiple of 50 (at most `500`), noting that a running Continuous
Query still uses ~1 active slot continuously when idle, which triggers BigQuery
Enterprise autoscaling's 50-slot minimum billing increment (a 50-slot billing
floor while the job is running, rather than scaling to zero billed slots). Terraform attaches a Pub/Sub
BigQuery subscription (`otel_alerts_pubsub_subscription_id`) on
`otel-alerts-<dataset_id>` (or the sanitized topic in
`otel_alerts_pubsub_topic_id`) to populate `otel_alerts` automatically, and you
can add extra pull/push subscriptions for external alert consumers. Terraform
renders the SQL templates into `continuous_queries_rendered_sql` and prints
ready-to-run stdin-piped `bq query --continuous=true` commands in
`continuous_queries_bq_cli_commands`. See
[`deploy/continuous-queries/README.md`](continuous-queries/README.md) for IAM
roles, replay/watermark/150-day runtime limits, and downstream deduplication on
`alert_id`.

### Cloud Monitoring Alerts and Dashboard

Set `enable_cloud_monitoring_alerts = true` and/or
`enable_cloud_monitoring_dashboard = true` in the Terraform module to provision
opt-in Google Cloud Monitoring PromQL alert policies and a self-telemetry
dashboard for the BigQuery exporter:

| Variable | Default | Purpose |
|:---|:---|:---|
| `enable_cloud_monitoring_alerts` | `false` | Provision 5 PromQL `google_monitoring_alert_policy` resources covering queue saturation, unquarantined row rejections, quarantine write failures, stream retirement churn, and `quota_exhausted` retries |
| `enable_cloud_monitoring_dashboard` | `false` | Provision a `google_monitoring_dashboard` visualizing Collector delivery, quarantine, sending queue, append latency, retries, and stream lifecycle metrics |
| `monitoring_notification_channels` | `[]` | Notification channel resource names (`projects/<project>/notificationChannels/<channel_id>`) attached to the alert policies when `enable_cloud_monitoring_alerts = true` |

Apply with:

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var="enable_cloud_monitoring_alerts=true" \
  -var="enable_cloud_monitoring_dashboard=true" \
  -var='monitoring_notification_channels=["projects/my-project/notificationChannels/1234567890"]'
```

Outputs:

- `cloud_monitoring_alert_policy_ids`: map of policy keys
  (`sending_queue_saturation`, `unquarantined_row_rejections`,
  `quarantine_write_failures`, `stream_retirement_churn`,
  `quota_exhausted_retries`) to their Cloud Monitoring alert policy resource
  IDs, or `null` when `enable_cloud_monitoring_alerts = false`.
- `cloud_monitoring_dashboard_id`: Cloud Monitoring dashboard resource ID, or
  `null` when `enable_cloud_monitoring_dashboard = false`.

Alert policies provisioned when `enable_cloud_monitoring_alerts = true` (aligned
with [`deploy/alerts/prometheus-rules.yaml`](alerts/prometheus-rules.yaml)):

| Policy key | Alert rule | Condition |
|:---|:---|:---|
| `sending_queue_saturation` | `BigQueryExporterSendingQueueHighUtilization` | `sending_queue` utilization (`otelcol_exporter_queue_size / otelcol_exporter_queue_capacity`) > 80% for 5m (`WARNING`) |
| `unquarantined_row_rejections` | `BigQueryExporterUnquarantinedRowRejections` | `otelcol_exporter_bigquery_rejected_rows` rate > 0 with zero `otelcol_exporter_bigquery_quarantined_rows` rate for 5m (`CRITICAL`) |
| `quarantine_write_failures` | `BigQueryExporterQuarantineWriteFailures` | `otelcol_exporter_bigquery_quarantine_failed_rows` rate > 0 for 1m (`CRITICAL`) |
| `stream_retirement_churn` | `BigQueryExporterStreamRetirementChurn` | `otelcol_exporter_bigquery_stream_retirements` rate > 0.05/s for 5m (`WARNING`) |
| `quota_exhausted_retries` | `BigQueryExporterQuotaExhaustedRetries` | `otelcol_exporter_bigquery_retries{class="quota_exhausted"}` rate > 0 for 5m (`WARNING`) |

Prerequisites and operational notes:

- **Default-off zero-resource-change upgrades.** Leaving both flags at their
  default `false` creates zero Cloud Monitoring resources and introduces zero resource changes
  on existing deployments (only the new `null` outputs are recorded on the first
  apply). Existing deployments with `enable_cloud_monitoring_alerts = true` see
  an in-place `documentation.content` update appending the `Runbook:` URL so
  notification channels that omit `documentation.links` still show the runbook.
- **API and Terraform execution IAM permissions.** Enable
  `monitoring.googleapis.com` in the target project. The identity running
  `terraform -chdir=deploy/terraform apply` needs
  `roles/monitoring.alertPolicyEditor` (when
  `enable_cloud_monitoring_alerts = true`) and
  `roles/monitoring.dashboardEditor` (when
  `enable_cloud_monitoring_dashboard = true`), or `roles/monitoring.editor`.
- **Managed Service for Prometheus (GMP) scraping prerequisite.** Both the
  PromQL alert policies and dashboard query Collector Prometheus metrics
  scraped into Cloud Monitoring via Google Cloud Managed Service for Prometheus
  (for example GKE `PodMonitoring` scraping the Collector's `:8888/metrics`
  endpoint). Queries use exact metric names with `or`-unions for
  OpenTelemetry-to-Prometheus counter/histogram suffix compatibility (`_total`
  and `_seconds_bucket` alongside bare names) because Cloud Monitoring PromQL
  rejects regex metric-name selectors. Alert conditions set
  `disable_metric_validation = true` so
  `terraform -chdir=deploy/terraform apply` succeeds before the first Collector
  scrape lands.
- **Side-by-side workspace scoping.** Display names include `(${var.dataset_id})`
  so side-by-side Terraform workspaces in the same GCP project produce distinct
  alert policy and dashboard titles. Because Collector self-telemetry metrics do
  not carry a `dataset_id` label, PromQL queries evaluate project-wide GMP
  Collector metrics; enable alerts and dashboard in only one workspace per GCP
  project or metrics scope unless you intentionally want duplicate policies.

### Agent Trajectory Property Graph (GQL)

Set `enable_property_graph_ddl = true` in the Terraform module to render
BigQuery Property Graph DDL (`CREATE OR REPLACE PROPERTY GRAPH ... otel_agent_trajectory_graph`)
and sample multi-hop `GRAPH_TABLE(...)` GQL query templates targeting the
Dataform marts dataset (where `deploy/dataform/definitions/graph/` defines
`v_graph_agent_nodes`, `v_graph_invocation_edges`, and
`otel_agent_trajectory_graph` under `--tags otel_graph --vars=enable_property_graph=true`):

| Variable | Default | Purpose |
|:---|:---|:---|
| `enable_property_graph_ddl` | `false` | Render `property_graph_ddl` and `property_graph_sample_queries` outputs; creates zero Terraform resources and produces zero plan diff when `false` |
| `property_graph_marts_dataset_id` | `otel_marts` | BigQuery dataset ID hosting the Dataform marts and opt-in graph views (`v_graph_agent_nodes`, `v_graph_invocation_edges`) |

Apply and inspect the rendered DDL or sample queries:

```bash
terraform -chdir=deploy/terraform apply \
  -var="project_id=my-project" \
  -var="enable_property_graph_ddl=true"

terraform -chdir=deploy/terraform output -raw property_graph_ddl | \
  bq query --project_id=my-project --location=<LOCATION> --use_legacy_sql=false

terraform -chdir=deploy/terraform output -json property_graph_sample_queries | \
  jq -r '.multi_hop_agent_delegation_paths'
```

Outputs:

- `property_graph_ddl`: rendered `CREATE OR REPLACE PROPERTY GRAPH` DDL for
  `otel_agent_trajectory_graph` with explicit CLS-safe `PROPERTIES (...)` lists
  over trace-scoped `v_graph_agent_nodes` (`TrajectoryNode`, including
  `trace_id`) and `v_graph_invocation_edges` (`InvocationEdge`), or `null` when
  `enable_property_graph_ddl = false`.
- `property_graph_sample_queries`: map of ready-to-run `GRAPH_TABLE(...)` GQL
  queries (`multi_hop_agent_delegation_paths`, `agent_to_failing_tool_paths`,
  and `top_agent_tool_fanout`), or `null` when
  `enable_property_graph_ddl = false`. Multi-hop templates use `MATCH TRAIL`
  over trace-scoped `TrajectoryNode` vertices to prevent cross-trace path
  fabrication and edge-repeat loops, and include 7-day `first_seen_time` /
  `start_time` predicates to narrow the `GRAPH_TABLE` traversal working set and
  result rows (note: these outer predicates do not push down below `GROUP BY` /
  `QUALIFY` to prune `DATE(start_time)` partitions on
  `m_gen_ai_agent_trajectory`, so bytes scanned grow with
  mart retention unless you bound mart partition expiration or apply an
  identical `start_time` lookback predicate inside `normalized_spans` in both
  `v_graph_agent_nodes.sqlx` and `v_graph_invocation_edges.sqlx` (so edges
  never reference filtered-out nodes)).
