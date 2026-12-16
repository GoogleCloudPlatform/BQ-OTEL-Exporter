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
{{- if eq (printf "%T" $telemetryMetrics.enabled) "<nil>" -}}
true
{{- else -}}
{{- $raw := trim (lower (printf "%v" $telemetryMetrics.enabled)) -}}
{{- if or (eq $raw "") (eq $raw "true") -}}
true
{{- else if eq $raw "false" -}}
false
{{- else -}}
{{- fail (printf "telemetry.metrics.enabled (%q) must be a boolean (true or false)" (printf "%v" $telemetryMetrics.enabled)) -}}
{{- end -}}
{{- end -}}
{{- else -}}
true
{{- end -}}
{{- end -}}

{{- /*
Resolve whether the Collector health_check extension and probes are enabled.
Defaults to "false" when healthCheck / healthCheck.enabled is unset, null, or
empty; accepts boolean true/false and case-insensitive "true"/"false" strings;
fails closed on invalid values (including literal "<nil>" strings).
*/ -}}
{{- define "bigquery-otel-collector.healthCheckEnabled" -}}
{{- $healthCheck := .Values.healthCheck | default dict -}}
{{- if hasKey $healthCheck "enabled" -}}
{{- if eq (printf "%T" $healthCheck.enabled) "<nil>" -}}
false
{{- else -}}
{{- $raw := trim (lower (printf "%v" $healthCheck.enabled)) -}}
{{- if or (eq $raw "") (eq $raw "false") -}}
false
{{- else if eq $raw "true" -}}
true
{{- else -}}
{{- fail (printf "healthCheck.enabled (%q) must be a boolean (true or false)" (printf "%v" $healthCheck.enabled)) -}}
{{- end -}}
{{- end -}}
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- /*
Parse and validate a base-10 TCP port from a values block (rejecting leading
zeros so Sprig's base-0 `int` never treats values as octal or parses invalid
octal digits to 0). When `enabled` is true, enforces 1..65535 integer bounds
and fails closed on malformed values including literal "<nil>" strings.
*/ -}}
{{- define "bigquery-otel-collector.parseTCPPort" -}}
{{- $name := .name -}}
{{- $block := .block | default dict -}}
{{- $port := int .default -}}
{{- $enabled := .enabled -}}
{{- if hasKey $block "port" -}}
{{- if ne (printf "%T" $block.port) "<nil>" -}}
{{- $raw := trim (printf "%v" $block.port) -}}
{{- if ne $raw "" -}}
{{- if regexMatch "^-?0[0-9]+$" $raw -}}
{{- if $enabled -}}
{{- fail (printf "%s (%q) must be a base-10 integer TCP port between 1 and 65535 without leading zeros" $name $raw) -}}
{{- end -}}
{{- else if not (regexMatch "^-?(0|[1-9][0-9]*)$" $raw) -}}
{{- if $enabled -}}
{{- fail (printf "%s (%q) is not a base-10 integer TCP port between 1 and 65535" $name $raw) -}}
{{- end -}}
{{- else -}}
{{- $port = int $raw -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $enabled -}}
{{- if or (le $port 0) (gt $port 65535) -}}
{{- fail (printf "%s (%d) must be a valid TCP port between 1 and 65535" $name $port) -}}
{{- end -}}
{{- end -}}
{{- printf "%d" $port -}}
{{- end -}}

{{- /*
Resolve and validate an OTLP receiver port (`receivers.<protocol>.port`).
Missing or null `receivers` / `receivers.<protocol>` fall back to the default
port, while explicit non-map values (such as `receivers.grpc=false`) fail
closed instead of silently falling back via `default dict`.
*/ -}}
{{- define "bigquery-otel-collector.receiverPort" -}}
{{- $root := .root -}}
{{- $protocol := .protocol -}}
{{- $defaultPort := .default -}}
{{- $receivers := dict -}}
{{- $rawReceivers := $root.Values.receivers -}}
{{- if ne (printf "%T" $rawReceivers) "<nil>" -}}
{{- if not (kindIs "map" $rawReceivers) -}}
{{- fail (printf "receivers must be a mapping when set (got %T)" $rawReceivers) -}}
{{- end -}}
{{- $receivers = $rawReceivers -}}
{{- end -}}
{{- $block := dict -}}
{{- if hasKey $receivers $protocol -}}
{{- $rawBlock := index $receivers $protocol -}}
{{- if ne (printf "%T" $rawBlock) "<nil>" -}}
{{- if not (kindIs "map" $rawBlock) -}}
{{- fail (printf "receivers.%s must be a mapping when set (got %T)" $protocol $rawBlock) -}}
{{- end -}}
{{- $block = $rawBlock -}}
{{- end -}}
{{- end -}}
{{- include "bigquery-otel-collector.parseTCPPort" (dict "name" (printf "receivers.%s.port" $protocol) "block" $block "default" $defaultPort "enabled" true) -}}
{{- end -}}

{{- /*
Resolve and validate the OTLP gRPC receiver TCP port (default 4317).
*/ -}}
{{- define "bigquery-otel-collector.grpcPort" -}}
{{- include "bigquery-otel-collector.receiverPort" (dict "root" . "protocol" "grpc" "default" 4317) -}}
{{- end -}}

{{- /*
Resolve and validate the OTLP HTTP receiver TCP port (default 4318).
*/ -}}
{{- define "bigquery-otel-collector.httpPort" -}}
{{- include "bigquery-otel-collector.receiverPort" (dict "root" . "protocol" "http" "default" 4318) -}}
{{- end -}}

{{- /*
Resolve and validate the health_check extension TCP port (default 13133).
*/ -}}
{{- define "bigquery-otel-collector.healthCheckPort" -}}
{{- $healthCheck := .Values.healthCheck | default dict -}}
{{- $healthEnabled := eq (include "bigquery-otel-collector.healthCheckEnabled" .) "true" -}}
{{- include "bigquery-otel-collector.parseTCPPort" (dict "name" "healthCheck.port" "block" $healthCheck "default" 13133 "enabled" $healthEnabled) -}}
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
{{- $metricsPort := int (include "bigquery-otel-collector.parseTCPPort" (dict "name" "telemetry.metrics.port" "block" $telemetryMetrics "default" 8888 "enabled" $metricsEnabled)) -}}
{{- if $metricsEnabled -}}
{{- $grpcPort := int (include "bigquery-otel-collector.grpcPort" .) -}}
{{- if eq $metricsPort $grpcPort -}}
{{- fail (printf "telemetry.metrics.port (%d) must not collide with receivers.grpc.port (%d)" $metricsPort $grpcPort) -}}
{{- end -}}
{{- $httpPort := int (include "bigquery-otel-collector.httpPort" .) -}}
{{- if eq $metricsPort $httpPort -}}
{{- fail (printf "telemetry.metrics.port (%d) must not collide with receivers.http.port (%d)" $metricsPort $httpPort) -}}
{{- end -}}
{{- $healthEnabled := eq (include "bigquery-otel-collector.healthCheckEnabled" .) "true" -}}
{{- if $healthEnabled -}}
{{- $healthPort := int (include "bigquery-otel-collector.healthCheckPort" .) -}}
{{- if eq $metricsPort $healthPort -}}
{{- fail (printf "telemetry.metrics.port (%d) must not collide with healthCheck.port (%d)" $metricsPort $healthPort) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- printf "%d" $metricsPort -}}
{{- end -}}

{{- /*
Resolve the StatefulSet spec.serviceName when persistentQueue.enabled is true:
  1. Explicit non-empty persistentQueue.serviceName wins verbatim. When it
     equals .Release.Name, templates/service.yaml creates no new headless
     Service, so any valid DNS-1123 label (including legacy digit-leading
     release names such as "1-prod") is accepted to keep upgrades unblocked.
     All other values create a dedicated headless Service and must be valid
     DNS-1035 labels (starting with a lowercase letter).
  2. During live `helm upgrade`, preserves the existing StatefulSet's immutable
     spec.serviceName via `lookup` (for example `<release>` from v0.1.0/v0.2.0
     installs, or `<release>-headless` from unreleased builds) so upgrades
     succeed in place.
  3. On fresh installs or offline `helm template` renders (where `lookup`
     returns an empty map), defaults to `<release>-headless`, which must be
     a valid DNS-1035 label (1-63 chars starting with a lowercase letter; the
     helper boundary is 54 chars before "-headless" exceeds 63, while Helm
     caps release names at 53 characters and templates/service.yaml names the
     primary Service `<release>`). The failure message recommends at most 52
     characters, because the StatefulSet controller labels each pod
     controller-revision-hash `<release>-<hash>` with a hash of up to 10
     characters and a label value holds at most 63 characters.
*/ -}}
{{- define "bigquery-otel-collector.statefulSetServiceName" -}}
{{- $persistentQueue := .Values.persistentQueue | default dict -}}
{{- $explicit := "" -}}
{{- if hasKey $persistentQueue "serviceName" -}}
{{- if ne (printf "%T" $persistentQueue.serviceName) "<nil>" -}}
{{- $explicit = trim (printf "%v" $persistentQueue.serviceName) -}}
{{- end -}}
{{- end -}}
{{- if ne $explicit "" -}}
{{- if eq $explicit .Release.Name -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" $explicit) -}}
{{- fail (printf "persistentQueue.serviceName (%q) must be a valid DNS-1123 label (1-63 lowercase alphanumeric characters or '-', starting and ending with an alphanumeric character) when matching .Release.Name" $explicit) -}}
{{- end -}}
{{- else if not (regexMatch "^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$" $explicit) -}}
{{- fail (printf "persistentQueue.serviceName (%q) must be a valid DNS-1035 label (1-63 lowercase alphanumeric characters or '-', starting with a lowercase letter and ending with an alphanumeric character; DNS-1123 digit-leading names are only permitted when matching .Release.Name)" $explicit) -}}
{{- end -}}
{{- $explicit -}}
{{- else -}}
{{- $existing := lookup "apps/v1" "StatefulSet" .Release.Namespace .Release.Name | default dict -}}
{{- $existingSpec := $existing.spec | default dict -}}
{{- $existingSvc := "" -}}
{{- if hasKey $existingSpec "serviceName" -}}
{{- if ne (printf "%T" $existingSpec.serviceName) "<nil>" -}}
{{- $existingSvc = trim (printf "%v" $existingSpec.serviceName) -}}
{{- end -}}
{{- end -}}
{{- if ne $existingSvc "" -}}
{{- $existingSvc -}}
{{- else -}}
{{- $defaultSvc := printf "%s-headless" .Release.Name -}}
{{- if not (regexMatch "^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$" $defaultSvc) -}}
{{- fail (printf "default headless Service name %q derived from release name %q is not a valid DNS-1035 label (1-63 lowercase alphanumeric characters or '-', starting with a lowercase letter and ending with an alphanumeric character): for an offline upgrade of an existing StatefulSet whose spec.serviceName already equals %q (such as v0.1.0/v0.2.0), pin persistentQueue.serviceName=%q (if spec.serviceName is already %q from an unreleased build, use a live helm upgrade or --cascade=orphan cutover to a valid DNS-1035 label instead); for a fresh install or a new dedicated headless Service, set persistentQueue.serviceName to a valid DNS-1035 label (and use a lowercase-letter-starting DNS-1035 release name of at most 52 characters: templates/service.yaml names the primary Service after the release, and the StatefulSet controller-revision-hash pod label, which is the release name plus a hyphen and a hash of up to 10 characters, must fit in 63 characters)" $defaultSvc .Release.Name .Release.Name .Release.Name $defaultSvc) -}}
{{- end -}}
{{- $defaultSvc -}}
{{- end -}}
{{- end -}}
{{- end -}}
