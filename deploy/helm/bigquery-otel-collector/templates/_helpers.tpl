{{- /*
Shared template helpers for the BigQuery OTel Collector Helm chart.
Bind every optional values block once with `default dict` and avoid untyped
`nil` comparisons so Helm v3.4.1 (which evaluates every argument of `and`/`or`
and rejects `eq`/`ne` against untyped nil) renders cleanly across fresh
installs, `--set <block>=null`, and `helm upgrade --reuse-values`.
*/ -}}

{{- /*
Resolve whether Collector self-telemetry metrics are enabled.
Defaults to "true" when telemetry / telemetry.metrics / enabled is unset or
null (preserving `--reuse-values` compatibility); accepts boolean true/false
and case-insensitive "true"/"false" strings; fails closed on invalid values.
*/ -}}
{{- define "bigquery-otel-collector.metricsEnabled" -}}
{{- $telemetry := .Values.telemetry | default dict -}}
{{- $telemetryMetrics := $telemetry.metrics | default dict -}}
{{- if hasKey $telemetryMetrics "enabled" -}}
{{- $raw := trim (lower (printf "%v" $telemetryMetrics.enabled)) -}}
{{- if or (eq $raw "") (eq $raw "<nil>") (eq $raw "true") -}}
true
{{- else if eq $raw "false" -}}
false
{{- else -}}
{{- fail (printf "telemetry.metrics.enabled (%q) must be a boolean (true or false)" (printf "%v" $telemetryMetrics.enabled)) -}}
{{- end -}}
{{- else -}}
true
{{- end -}}
{{- end -}}

{{- /*
Resolve whether the Collector health_check extension and probes are enabled.
Defaults to "false" when healthCheck / healthCheck.enabled is unset, null, or
empty; accepts boolean true/false and case-insensitive "true"/"false" strings;
fails closed on invalid values.
*/ -}}
{{- define "bigquery-otel-collector.healthCheckEnabled" -}}
{{- $healthCheck := .Values.healthCheck | default dict -}}
{{- if hasKey $healthCheck "enabled" -}}
{{- $raw := trim (lower (printf "%v" $healthCheck.enabled)) -}}
{{- if or (eq $raw "") (eq $raw "<nil>") (eq $raw "false") -}}
false
{{- else if eq $raw "true" -}}
true
{{- else -}}
{{- fail (printf "healthCheck.enabled (%q) must be a boolean (true or false)" (printf "%v" $healthCheck.enabled)) -}}
{{- end -}}
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- /*
Resolve and validate the Collector self-telemetry Prometheus TCP port (default
8888). When metrics are enabled, enforces 1..65535 integer bounds and rejects
collisions with OTLP gRPC, OTLP HTTP, and effective healthCheck ports.
*/ -}}
{{- define "bigquery-otel-collector.metricsPort" -}}
{{- $metricsEnabled := eq (include "bigquery-otel-collector.metricsEnabled" .) "true" -}}
{{- $telemetry := .Values.telemetry | default dict -}}
{{- $telemetryMetrics := $telemetry.metrics | default dict -}}
{{- $metricsPort := 8888 -}}
{{- if hasKey $telemetryMetrics "port" -}}
{{- $rawPort := trim (printf "%v" $telemetryMetrics.port) -}}
{{- if and (ne $rawPort "<nil>") (ne $rawPort "") -}}
{{- if not (regexMatch "^-?(0|[1-9][0-9]*)$" $rawPort) -}}
{{- if $metricsEnabled -}}
{{- fail (printf "telemetry.metrics.port (%q) must be a base-10 integer TCP port between 1 and 65535 without leading zeros" $rawPort) -}}
{{- end -}}
{{- else -}}
{{- $metricsPort = int $rawPort -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $metricsEnabled -}}
{{- if or (le $metricsPort 0) (gt $metricsPort 65535) -}}
{{- fail (printf "telemetry.metrics.port (%d) must be a valid TCP port between 1 and 65535" $metricsPort) -}}
{{- end -}}
{{- $receivers := .Values.receivers | default dict -}}
{{- $grpc := $receivers.grpc | default dict -}}
{{- $grpcPort := 4317 -}}
{{- if hasKey $grpc "port" -}}
{{- $rawGrpc := trim (printf "%v" $grpc.port) -}}
{{- if and (ne $rawGrpc "<nil>") (ne $rawGrpc "") -}}
{{- $grpcPort = int $rawGrpc -}}
{{- end -}}
{{- end -}}
{{- if eq $metricsPort $grpcPort -}}
{{- fail (printf "telemetry.metrics.port (%d) must not collide with receivers.grpc.port (%d)" $metricsPort $grpcPort) -}}
{{- end -}}
{{- $http := $receivers.http | default dict -}}
{{- $httpPort := 4318 -}}
{{- if hasKey $http "port" -}}
{{- $rawHttp := trim (printf "%v" $http.port) -}}
{{- if and (ne $rawHttp "<nil>") (ne $rawHttp "") -}}
{{- $httpPort = int $rawHttp -}}
{{- end -}}
{{- end -}}
{{- if eq $metricsPort $httpPort -}}
{{- fail (printf "telemetry.metrics.port (%d) must not collide with receivers.http.port (%d)" $metricsPort $httpPort) -}}
{{- end -}}
{{- $healthCheck := .Values.healthCheck | default dict -}}
{{- $healthEnabled := eq (include "bigquery-otel-collector.healthCheckEnabled" .) "true" -}}
{{- if $healthEnabled -}}
{{- $healthPort := 13133 -}}
{{- if hasKey $healthCheck "port" -}}
{{- $rawHealth := trim (printf "%v" $healthCheck.port) -}}
{{- if and (ne $rawHealth "<nil>") (ne $rawHealth "") -}}
{{- $healthPort = int $rawHealth -}}
{{- end -}}
{{- end -}}
{{- if eq $metricsPort $healthPort -}}
{{- fail (printf "telemetry.metrics.port (%d) must not collide with healthCheck.port (%d)" $metricsPort $healthPort) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- printf "%d" $metricsPort -}}
{{- end -}}

{{- /*
Resolve the StatefulSet spec.serviceName when persistentQueue.enabled is true:
  1. Explicit non-empty persistentQueue.serviceName (validated as a DNS-1035
     label) wins verbatim.
  2. During live `helm upgrade`, preserves the existing StatefulSet's immutable
     spec.serviceName via `lookup` (for example `<release>` from v0.1.0/v0.2.0
     installs) so upgrades succeed in place.
  3. On fresh installs or offline `helm template` renders (where `lookup`
     returns an empty map), defaults to `<release>-headless`.
*/ -}}
{{- define "bigquery-otel-collector.statefulSetServiceName" -}}
{{- $persistentQueue := .Values.persistentQueue | default dict -}}
{{- $explicit := "" -}}
{{- if hasKey $persistentQueue "serviceName" -}}
{{- $rawSvc := trim (printf "%v" $persistentQueue.serviceName) -}}
{{- if ne $rawSvc "<nil>" -}}
{{- $explicit = $rawSvc -}}
{{- end -}}
{{- end -}}
{{- if ne $explicit "" -}}
{{- if not (regexMatch "^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$" $explicit) -}}
{{- fail (printf "persistentQueue.serviceName (%q) must be a valid DNS-1035 label (1-63 lowercase alphanumeric characters or '-', starting with a lowercase letter and ending with an alphanumeric character)" $explicit) -}}
{{- end -}}
{{- $explicit -}}
{{- else -}}
{{- $existing := lookup "apps/v1" "StatefulSet" .Release.Namespace .Release.Name | default dict -}}
{{- $existingSpec := $existing.spec | default dict -}}
{{- $existingSvc := "" -}}
{{- if hasKey $existingSpec "serviceName" -}}
{{- $rawExisting := trim (printf "%v" $existingSpec.serviceName) -}}
{{- if ne $rawExisting "<nil>" -}}
{{- $existingSvc = $rawExisting -}}
{{- end -}}
{{- end -}}
{{- if ne $existingSvc "" -}}
{{- $existingSvc -}}
{{- else -}}
{{- printf "%s-headless" .Release.Name -}}
{{- end -}}
{{- end -}}
{{- end -}}
