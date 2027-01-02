{{- /*
Shared template helpers for the BigQuery OTel Collector Helm chart.
Bind every optional values block once with `default dict` and avoid untyped
`nil` comparisons so Helm v3.4.1 (which evaluates every argument of `and`/`or`
and rejects `eq`/`ne` against untyped nil) renders cleanly across fresh
installs, `--set <block>=null`, and `helm upgrade --reuse-values`.
*/ -}}

{{- /*
Fail closed if `.value` is neither missing/nil nor a map. Call before binding
any optional mapping block with `| default dict` so non-map overrides (such as
`--set telemetry=false`, `--set offload=true`, or `--set-string write=false`)
never crash `hasKey` with a reflection error or silently fall back to `{}` and
leave default-true features enabled.
*/ -}}
{{- define "bigquery-otel-collector.assertMapOrNil" -}}
{{- $name := .name -}}
{{- $val := .value -}}
{{- if ne (printf "%T" $val) "<nil>" -}}
{{- if not (kindIs "map" $val) -}}
{{- fail (printf "%s must be a mapping when set (got %T)" $name $val) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
Resolve whether Collector self-telemetry metrics are enabled.
Defaults to "true" when telemetry / telemetry.metrics / enabled is unset or
null (preserving `--reuse-values` compatibility); accepts boolean true/false
and case-insensitive "true"/"false" strings; fails closed on invalid values.
*/ -}}
{{- define "bigquery-otel-collector.metricsEnabled" -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "telemetry" "value" .Values.telemetry) -}}
{{- $telemetry := .Values.telemetry | default dict -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "telemetry.metrics" "value" $telemetry.metrics) -}}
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
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "healthCheck" "value" .Values.healthCheck) -}}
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
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" (printf "%s parent block" $name) "value" .block) -}}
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
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "healthCheck" "value" .Values.healthCheck) -}}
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
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "telemetry" "value" .Values.telemetry) -}}
{{- $telemetry := .Values.telemetry | default dict -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "telemetry.metrics" "value" $telemetry.metrics) -}}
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
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "persistentQueue" "value" .Values.persistentQueue) -}}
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

{{- /*
Parse a boolean flag from a mapping with an explicit default ("true" or "false")
when the key is missing, null, or empty. Accepts booleans and case-insensitive
"true"/"false" strings; fails closed on invalid values including "<nil>".
*/ -}}
{{- define "bigquery-otel-collector.boolFlag" -}}
{{- $name := .name -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" (printf "%s parent block" $name) "value" .block) -}}
{{- $block := .block | default dict -}}
{{- $key := .key -}}
{{- $def := "false" -}}
{{- if .default -}}
{{- $def = "true" -}}
{{- end -}}
{{- if hasKey $block $key -}}
{{- $val := index $block $key -}}
{{- if eq (printf "%T" $val) "<nil>" -}}
{{- $def -}}
{{- else -}}
{{- $raw := trim (lower (printf "%v" $val)) -}}
{{- if eq $raw "" -}}
{{- $def -}}
{{- else if eq $raw "true" -}}
true
{{- else if eq $raw "false" -}}
false
{{- else -}}
{{- fail (printf "%s (%q) must be a boolean (true or false)" $name (printf "%v" $val)) -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- $def -}}
{{- end -}}
{{- end -}}

{{- /*
Resolve whether a Collector signal pipeline (`pipelines.<signal>.enabled`) is
enabled. Missing or null `pipelines` / `pipelines.<signal>` default to "true";
non-map blocks or non-boolean enabled values fail closed.
*/ -}}
{{- define "bigquery-otel-collector.pipelineEnabled" -}}
{{- $root := .root -}}
{{- $signal := .signal -}}
{{- $pipelines := dict -}}
{{- $rawPipelines := $root.Values.pipelines -}}
{{- if ne (printf "%T" $rawPipelines) "<nil>" -}}
{{- if not (kindIs "map" $rawPipelines) -}}
{{- fail (printf "pipelines must be a mapping when set (got %T)" $rawPipelines) -}}
{{- end -}}
{{- $pipelines = $rawPipelines -}}
{{- end -}}
{{- $sigBlock := dict -}}
{{- if hasKey $pipelines $signal -}}
{{- $rawSig := index $pipelines $signal -}}
{{- if ne (printf "%T" $rawSig) "<nil>" -}}
{{- if not (kindIs "map" $rawSig) -}}
{{- fail (printf "pipelines.%s must be a mapping when set (got %T)" $signal $rawSig) -}}
{{- end -}}
{{- $sigBlock = $rawSig -}}
{{- end -}}
{{- end -}}
{{- include "bigquery-otel-collector.boolFlag" (dict "name" (printf "pipelines.%s.enabled" $signal) "block" $sigBlock "key" "enabled" "default" true) -}}
{{- end -}}

{{- /*
Resolve whether the high-volume access-log trimming processor preset is enabled.
Defaults to "false" when `trimAccessLogs` / `enabled` is missing, null, or empty.
*/ -}}
{{- define "bigquery-otel-collector.trimAccessLogsEnabled" -}}
{{- $trimBlock := dict -}}
{{- $rawTrim := .Values.trimAccessLogs -}}
{{- if ne (printf "%T" $rawTrim) "<nil>" -}}
{{- if not (kindIs "map" $rawTrim) -}}
{{- fail (printf "trimAccessLogs must be a mapping when set (got %T)" $rawTrim) -}}
{{- end -}}
{{- $trimBlock = $rawTrim -}}
{{- end -}}
{{- include "bigquery-otel-collector.boolFlag" (dict "name" "trimAccessLogs.enabled" "block" $trimBlock "key" "enabled" "default" false) -}}
{{- end -}}

{{- /*
Report "true" when two absolute mount paths are identical or one is an ancestor
directory of the other. Trailing slashes are normalized (preserving "/" without
collapsing it to "") and a newline prefix anchor is used with `contains` so
regex metacharacters in path names never alter the match.
*/ -}}
{{- define "bigquery-otel-collector.pathsOverlap" -}}
{{- $a := .a -}}
{{- $b := .b -}}
{{- if ne $a "" -}}
{{- if regexMatch "^/+$" $a -}}
{{- $a = "/" -}}
{{- else -}}
{{- $a = regexReplaceAll "/+$" $a "" -}}
{{- end -}}
{{- end -}}
{{- if ne $b "" -}}
{{- if regexMatch "^/+$" $b -}}
{{- $b = "/" -}}
{{- else -}}
{{- $b = regexReplaceAll "/+$" $b "" -}}
{{- end -}}
{{- end -}}
{{- if or (eq $a "") (eq $b "") -}}
false
{{- else if or (eq $a "/") (eq $b "/") (eq $a $b) -}}
true
{{- else if or (contains (printf "\n%s/" $a) (printf "\n%s" $b)) (contains (printf "\n%s/" $b) (printf "\n%s" $a)) -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- /*
Validate a Secret key filename (non-empty, single path segment without '/' or '..')
and a Secret mountPath (normalized absolute directory path without trailing '/',
repeated slashes, or '.'/'..' segments, not colliding with, nesting under, or
masking /etc/otel where the read-only ConfigMap is mounted).
*/ -}}
{{- define "bigquery-otel-collector.validateSecretMount" -}}
{{- $keyField := .keyField -}}
{{- $keyVal := .keyVal -}}
{{- $mountField := .mountField -}}
{{- $mountVal := .mountVal -}}
{{- if or (eq $keyVal "") (contains "/" $keyVal) (eq $keyVal ".") (eq $keyVal "..") -}}
{{- fail (printf "%s (%q) must be a non-empty single filename without path separators" $keyField $keyVal) -}}
{{- end -}}
{{- if not (regexMatch "^/[^/]+(/[^/]+)*$" $mountVal) -}}
{{- fail (printf "%s (%q) must be an absolute directory path without repeated or trailing slashes" $mountField $mountVal) -}}
{{- end -}}
{{- if regexMatch "(^|/)\\.{1,2}($|/)" $mountVal -}}
{{- fail (printf "%s (%q) must be a normalized path without '.' or '..' segments" $mountField $mountVal) -}}
{{- end -}}
{{- if eq (include "bigquery-otel-collector.pathsOverlap" (dict "a" $mountVal "b" "/etc/otel")) "true" -}}
{{- fail (printf "%s (%q) must not collide with, nest under, or mask /etc/otel (the read-only ConfigMap mount)" $mountField $mountVal) -}}
{{- end -}}
{{- end -}}

{{- /*
Validate persistentQueue.mountPath when persistence.enabled or
persistentQueue.enabled is true: must be non-empty, an absolute normalized
directory path (an optional single trailing '/' is permitted for backwards
compatibility; repeated slashes and '.'/'..' segments are rejected), and must
not collide with, nest under, or mask /etc/otel.
*/ -}}
{{- define "bigquery-otel-collector.validatePersistentQueueMountPath" -}}
{{- $pqMountPath := "" -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "persistentQueue" "value" .Values.persistentQueue) -}}
{{- $persistentQueue := .Values.persistentQueue | default dict -}}
{{- if hasKey $persistentQueue "mountPath" -}}
{{- if ne (printf "%T" $persistentQueue.mountPath) "<nil>" -}}
{{- $pqMountPath = trim (printf "%v" $persistentQueue.mountPath) -}}
{{- end -}}
{{- end -}}
{{- if eq $pqMountPath "" -}}
{{- fail "persistentQueue.mountPath must be set when persistentQueue.enabled or persistence.enabled is true: the file_storage extension keeps the queue in that directory" -}}
{{- end -}}
{{- if not (regexMatch "^/[^/]+(/[^/]+)*/?$" $pqMountPath) -}}
{{- fail (printf "persistentQueue.mountPath (%q) must be an absolute directory path without repeated slashes" $pqMountPath) -}}
{{- end -}}
{{- if regexMatch "(^|/)\\.{1,2}($|/)" $pqMountPath -}}
{{- fail (printf "persistentQueue.mountPath (%q) must be a normalized path without '.' or '..' segments" $pqMountPath) -}}
{{- end -}}
{{- if eq (include "bigquery-otel-collector.pathsOverlap" (dict "a" $pqMountPath "b" "/etc/otel")) "true" -}}
{{- fail (printf "persistentQueue.mountPath (%q) must not collide with, nest under, or mask /etc/otel (the read-only ConfigMap mount)" $pqMountPath) -}}
{{- end -}}
{{- $pqMountPath -}}
{{- end -}}

{{- /*
Resolve and validate `credentials.file` (either derived from `credentials.secretName`
or passed explicitly as `credentials.file`), reject whitespace-only
`impersonateServiceAccount`, enforce `impersonateDelegates` requires
`impersonateServiceAccount`, and enforce mutual exclusion with
`credentials.impersonateServiceAccount`. Returns the resolved file path or "".
*/ -}}
{{- define "bigquery-otel-collector.credentialsFile" -}}
{{- $creds := dict -}}
{{- $rawCreds := .Values.credentials -}}
{{- if ne (printf "%T" $rawCreds) "<nil>" -}}
{{- if not (kindIs "map" $rawCreds) -}}
{{- fail (printf "credentials must be a mapping when set (got %T)" $rawCreds) -}}
{{- end -}}
{{- $creds = $rawCreds -}}
{{- end -}}
{{- $secretName := "" -}}
{{- if hasKey $creds "secretName" -}}
{{- if ne (printf "%T" $creds.secretName) "<nil>" -}}
{{- $secretName = trim (printf "%v" $creds.secretName) -}}
{{- end -}}
{{- end -}}
{{- $explicitFile := "" -}}
{{- if hasKey $creds "file" -}}
{{- if ne (printf "%T" $creds.file) "<nil>" -}}
{{- $explicitFile = trim (printf "%v" $creds.file) -}}
{{- end -}}
{{- end -}}
{{- $impersonateRaw := "" -}}
{{- $impersonate := "" -}}
{{- if hasKey $creds "impersonateServiceAccount" -}}
{{- if ne (printf "%T" $creds.impersonateServiceAccount) "<nil>" -}}
{{- $impersonateRaw = printf "%v" $creds.impersonateServiceAccount -}}
{{- $impersonate = trim $impersonateRaw -}}
{{- if and (ne $impersonateRaw "") (eq $impersonate "") -}}
{{- fail "credentials.impersonateServiceAccount must not be whitespace-only" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if hasKey $creds "impersonateDelegates" -}}
{{- if ne (printf "%T" $creds.impersonateDelegates) "<nil>" -}}
{{- if not (kindIs "slice" $creds.impersonateDelegates) -}}
{{- fail (printf "credentials.impersonateDelegates must be a list when set (got %T)" $creds.impersonateDelegates) -}}
{{- end -}}
{{- if and (gt (len $creds.impersonateDelegates) 0) (eq $impersonate "") -}}
{{- fail "credentials.impersonateDelegates requires credentials.impersonateServiceAccount" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and (ne $secretName "") (ne $explicitFile "") -}}
{{- fail "credentials.secretName and credentials.file are mutually exclusive; set only one" -}}
{{- end -}}
{{- $resolved := $explicitFile -}}
{{- if ne $secretName "" -}}
{{- $secretKey := "credentials.json" -}}
{{- if hasKey $creds "secretKey" -}}
{{- if ne (printf "%T" $creds.secretKey) "<nil>" -}}
{{- $secretKey = trim (printf "%v" $creds.secretKey) -}}
{{- end -}}
{{- end -}}
{{- $mountPath := "/var/run/secrets/gcp" -}}
{{- if hasKey $creds "mountPath" -}}
{{- if ne (printf "%T" $creds.mountPath) "<nil>" -}}
{{- $mountPath = trim (printf "%v" $creds.mountPath) -}}
{{- end -}}
{{- end -}}
{{- include "bigquery-otel-collector.validateSecretMount" (dict "keyField" "credentials.secretKey" "keyVal" $secretKey "mountField" "credentials.mountPath" "mountVal" $mountPath) -}}
{{- $resolved = printf "%s/%s" $mountPath $secretKey -}}
{{- end -}}
{{- if and (ne $resolved "") (ne $impersonate "") -}}
{{- fail "credentials.file (or credentials.secretName) and credentials.impersonateServiceAccount are mutually exclusive" -}}
{{- end -}}
{{- $resolved -}}
{{- end -}}

{{- /*
Resolve and validate `endpoint.tls.ca_file` (from `caSecretName` or `caFile`).
Returns the resolved CA file path or "".
*/ -}}
{{- define "bigquery-otel-collector.tlsCAFile" -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "endpoint" "value" .Values.endpoint) -}}
{{- $endpoint := .Values.endpoint | default dict -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "endpoint.tls" "value" $endpoint.tls) -}}
{{- $tls := $endpoint.tls | default dict -}}
{{- $secretName := "" -}}
{{- if hasKey $tls "caSecretName" -}}
{{- if ne (printf "%T" $tls.caSecretName) "<nil>" -}}
{{- $secretName = trim (printf "%v" $tls.caSecretName) -}}
{{- end -}}
{{- end -}}
{{- $explicitFile := "" -}}
{{- if hasKey $tls "caFile" -}}
{{- if ne (printf "%T" $tls.caFile) "<nil>" -}}
{{- $explicitFile = trim (printf "%v" $tls.caFile) -}}
{{- end -}}
{{- end -}}
{{- if and (ne $secretName "") (ne $explicitFile "") -}}
{{- fail "endpoint.tls.caSecretName and endpoint.tls.caFile are mutually exclusive; set only one" -}}
{{- end -}}
{{- if ne $secretName "" -}}
{{- $secretKey := "ca.crt" -}}
{{- if hasKey $tls "caSecretKey" -}}
{{- if ne (printf "%T" $tls.caSecretKey) "<nil>" -}}
{{- $secretKey = trim (printf "%v" $tls.caSecretKey) -}}
{{- end -}}
{{- end -}}
{{- $mountPath := "/etc/otel-tls/ca" -}}
{{- if hasKey $tls "caMountPath" -}}
{{- if ne (printf "%T" $tls.caMountPath) "<nil>" -}}
{{- $mountPath = trim (printf "%v" $tls.caMountPath) -}}
{{- end -}}
{{- end -}}
{{- include "bigquery-otel-collector.validateSecretMount" (dict "keyField" "endpoint.tls.caSecretKey" "keyVal" $secretKey "mountField" "endpoint.tls.caMountPath" "mountVal" $mountPath) -}}
{{- printf "%s/%s" $mountPath $secretKey -}}
{{- else -}}
{{- $explicitFile -}}
{{- end -}}
{{- end -}}

{{- /*
Resolve and validate `endpoint.tls.cert_file` (from `clientSecretName` or
`certFile`) and enforce paired `certFile`/`keyFile` rules. Returns path or "".
*/ -}}
{{- define "bigquery-otel-collector.tlsClientCertFile" -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "endpoint" "value" .Values.endpoint) -}}
{{- $endpoint := .Values.endpoint | default dict -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "endpoint.tls" "value" $endpoint.tls) -}}
{{- $tls := $endpoint.tls | default dict -}}
{{- $secretName := "" -}}
{{- if hasKey $tls "clientSecretName" -}}
{{- if ne (printf "%T" $tls.clientSecretName) "<nil>" -}}
{{- $secretName = trim (printf "%v" $tls.clientSecretName) -}}
{{- end -}}
{{- end -}}
{{- $certFile := "" -}}
{{- if hasKey $tls "certFile" -}}
{{- if ne (printf "%T" $tls.certFile) "<nil>" -}}
{{- $certFile = trim (printf "%v" $tls.certFile) -}}
{{- end -}}
{{- end -}}
{{- $keyFile := "" -}}
{{- if hasKey $tls "keyFile" -}}
{{- if ne (printf "%T" $tls.keyFile) "<nil>" -}}
{{- $keyFile = trim (printf "%v" $tls.keyFile) -}}
{{- end -}}
{{- end -}}
{{- if and (ne $secretName "") (or (ne $certFile "") (ne $keyFile "")) -}}
{{- fail "endpoint.tls.clientSecretName cannot be combined with endpoint.tls.certFile or endpoint.tls.keyFile" -}}
{{- end -}}
{{- if ne $secretName "" -}}
{{- $certKey := "tls.crt" -}}
{{- if hasKey $tls "clientCertKey" -}}
{{- if ne (printf "%T" $tls.clientCertKey) "<nil>" -}}
{{- $certKey = trim (printf "%v" $tls.clientCertKey) -}}
{{- end -}}
{{- end -}}
{{- $keyKey := "tls.key" -}}
{{- if hasKey $tls "clientKeyKey" -}}
{{- if ne (printf "%T" $tls.clientKeyKey) "<nil>" -}}
{{- $keyKey = trim (printf "%v" $tls.clientKeyKey) -}}
{{- end -}}
{{- end -}}
{{- $mountPath := "/etc/otel-tls/client" -}}
{{- if hasKey $tls "clientMountPath" -}}
{{- if ne (printf "%T" $tls.clientMountPath) "<nil>" -}}
{{- $mountPath = trim (printf "%v" $tls.clientMountPath) -}}
{{- end -}}
{{- end -}}
{{- include "bigquery-otel-collector.validateSecretMount" (dict "keyField" "endpoint.tls.clientCertKey" "keyVal" $certKey "mountField" "endpoint.tls.clientMountPath" "mountVal" $mountPath) -}}
{{- include "bigquery-otel-collector.validateSecretMount" (dict "keyField" "endpoint.tls.clientKeyKey" "keyVal" $keyKey "mountField" "endpoint.tls.clientMountPath" "mountVal" $mountPath) -}}
{{- if eq $certKey $keyKey -}}
{{- fail (printf "endpoint.tls.clientCertKey and endpoint.tls.clientKeyKey must be distinct (both are %q)" $certKey) -}}
{{- end -}}
{{- printf "%s/%s" $mountPath $certKey -}}
{{- else -}}
{{- if or (and (ne $certFile "") (eq $keyFile "")) (and (eq $certFile "") (ne $keyFile "")) -}}
{{- fail "endpoint.tls.certFile and endpoint.tls.keyFile must be set together" -}}
{{- end -}}
{{- $certFile -}}
{{- end -}}
{{- end -}}

{{- /*
Resolve and validate `endpoint.tls.key_file` (from `clientSecretName` or `keyFile`).
Returns path or "".
*/ -}}
{{- define "bigquery-otel-collector.tlsClientKeyFile" -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "endpoint" "value" .Values.endpoint) -}}
{{- $endpoint := .Values.endpoint | default dict -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" "endpoint.tls" "value" $endpoint.tls) -}}
{{- $tls := $endpoint.tls | default dict -}}
{{- $secretName := "" -}}
{{- if hasKey $tls "clientSecretName" -}}
{{- if ne (printf "%T" $tls.clientSecretName) "<nil>" -}}
{{- $secretName = trim (printf "%v" $tls.clientSecretName) -}}
{{- end -}}
{{- end -}}
{{- $keyFile := "" -}}
{{- if hasKey $tls "keyFile" -}}
{{- if ne (printf "%T" $tls.keyFile) "<nil>" -}}
{{- $keyFile = trim (printf "%v" $tls.keyFile) -}}
{{- end -}}
{{- end -}}
{{- if ne $secretName "" -}}
{{- $keyKey := "tls.key" -}}
{{- if hasKey $tls "clientKeyKey" -}}
{{- if ne (printf "%T" $tls.clientKeyKey) "<nil>" -}}
{{- $keyKey = trim (printf "%v" $tls.clientKeyKey) -}}
{{- end -}}
{{- end -}}
{{- $mountPath := "/etc/otel-tls/client" -}}
{{- if hasKey $tls "clientMountPath" -}}
{{- if ne (printf "%T" $tls.clientMountPath) "<nil>" -}}
{{- $mountPath = trim (printf "%v" $tls.clientMountPath) -}}
{{- end -}}
{{- end -}}
{{- printf "%s/%s" $mountPath $keyKey -}}
{{- else -}}
{{- $keyFile -}}
{{- end -}}
{{- end -}}

{{- /*
Parse and format an integer value as canonical base-10 decimal text without
scientific notation. Accepts native signed/unsigned integers, finite whole-
valued float32/float64 numbers, and whole-valued decimal or scientific-notation
strings (such as Helm `--set` / `--set-string` values "1e7", "30.0", "0", or
"-5"). Fails closed with an error naming `.name` on nil, booleans, maps/slices,
whitespace-only or malformed strings (such as "30d"), octal-ambiguous leading-
zero integer mantissas (such as "09" or "030"), non-finite or fractional values
(such as 30.5 or "1e-1"), and values outside signed 64-bit integer range.
*/ -}}
{{- define "bigquery-otel-collector.intValue" -}}
{{- $name := .name -}}
{{- $val := .value -}}
{{- $res := "" -}}
{{- if eq (printf "%T" $val) "<nil>" -}}
{{- fail (printf "%s must be an integer (got <nil>)" $name) -}}
{{- else if or (kindIs "int" $val) (kindIs "int8" $val) (kindIs "int16" $val) (kindIs "int32" $val) (kindIs "int64" $val) -}}
{{- $res = printf "%d" $val -}}
{{- else if or (kindIs "uint" $val) (kindIs "uint8" $val) (kindIs "uint16" $val) (kindIs "uint32" $val) (kindIs "uint64" $val) -}}
{{- $digits := printf "%d" $val -}}
{{- if gt (len $digits) 19 -}}
{{- fail (printf "%s (%s) is out of 64-bit integer range" $name $digits) -}}
{{- else if eq (len $digits) 19 -}}
{{- if gt $digits "9223372036854775807" -}}
{{- fail (printf "%s (%s) is out of 64-bit integer range" $name $digits) -}}
{{- end -}}
{{- end -}}
{{- $res = $digits -}}
{{- else if or (kindIs "float32" $val) (kindIs "float64" $val) -}}
{{- $rawF := printf "%v" $val -}}
{{- if regexMatch "(?i)nan|inf" $rawF -}}
{{- fail (printf "%s (%s) must be a finite integer" $name $rawF) -}}
{{- end -}}
{{- $fu := regexReplaceAll "^[+-]" $rawF "" -}}
{{- $fMant := regexReplaceAll "[eE].*$" $fu "" -}}
{{- $fFrac := "" -}}
{{- if contains "." $fMant -}}
{{- $fFrac = regexReplaceAll "0+$" (regexReplaceAll "^[^.]*\\." $fMant "") "" -}}
{{- end -}}
{{- if regexMatch "[eE]" $fu -}}
{{- $fExpStr := regexReplaceAll "^.*[eE]" $fu "" -}}
{{- $fExpNeg := regexMatch "^-" $fExpStr -}}
{{- $fExpMag := regexReplaceAll "^[+-]?0*" $fExpStr "" -}}
{{- if $fExpNeg -}}
{{- if ne $fExpMag "" -}}
{{- fail (printf "%s (%s) must be a whole integer without a fractional part" $name $rawF) -}}
{{- end -}}
{{- else if ne $fExpMag "" -}}
{{- if lt (int $fExpMag) (len $fFrac) -}}
{{- fail (printf "%s (%s) must be a whole integer without a fractional part" $name $rawF) -}}
{{- end -}}
{{- else if ne $fFrac "" -}}
{{- fail (printf "%s (%s) must be a whole integer without a fractional part" $name $rawF) -}}
{{- end -}}
{{- else if ne $fFrac "" -}}
{{- fail (printf "%s (%s) must be a whole integer without a fractional part" $name $rawF) -}}
{{- end -}}
{{- $exact := printf "%.0f" $val -}}
{{- if eq $exact "-0" -}}
{{- $exact = "0" -}}
{{- end -}}
{{- $fNeg := regexMatch "^-" $exact -}}
{{- $fDigits := regexReplaceAll "^-" $exact "" -}}
{{- if gt (len $fDigits) 19 -}}
{{- fail (printf "%s (%s) is out of 64-bit integer range" $name $rawF) -}}
{{- else if eq (len $fDigits) 19 -}}
{{- $maxMag := "9223372036854775807" -}}
{{- if $fNeg -}}
{{- $maxMag = "9223372036854775808" -}}
{{- end -}}
{{- if gt $fDigits $maxMag -}}
{{- fail (printf "%s (%s) is out of 64-bit integer range" $name $rawF) -}}
{{- end -}}
{{- end -}}
{{- $res = $exact -}}
{{- else if kindIs "string" $val -}}
{{- $raw := trim $val -}}
{{- if eq $raw "" -}}
{{- fail (printf "%s (%q) must be an integer" $name $val) -}}
{{- end -}}
{{- if not (regexMatch "\\A[+-]?([0-9]+(\\.[0-9]*)?|\\.[0-9]+)([eE][+-]?[0-9]+)?\\z" $raw) -}}
{{- fail (printf "%s (%q) must be an integer" $name $val) -}}
{{- end -}}
{{- $neg := regexMatch "^-" $raw -}}
{{- $u := regexReplaceAll "^[+-]" $raw "" -}}
{{- $mant := regexReplaceAll "[eE].*$" $u "" -}}
{{- $expStr := "" -}}
{{- if regexMatch "[eE]" $u -}}
{{- $expStr = regexReplaceAll "^.*[eE]" $u "" -}}
{{- end -}}
{{- $intPart := $mant -}}
{{- $fracPart := "" -}}
{{- if contains "." $mant -}}
{{- $intPart = regexReplaceAll "\\..*$" $mant "" -}}
{{- $fracPart = regexReplaceAll "^[^.]*\\." $mant "" -}}
{{- end -}}
{{- if regexMatch "^0[0-9]+$" $intPart -}}
{{- fail (printf "%s (%q) must be a base-10 integer without leading zeros" $name $val) -}}
{{- end -}}
{{- $fracPart = regexReplaceAll "0+$" $fracPart "" -}}
{{- $intPart = regexReplaceAll "^0+" $intPart "" -}}
{{- if and (eq $intPart "") (eq $fracPart "") -}}
{{- $res = "0" -}}
{{- else -}}
{{- $expNeg := regexMatch "^-" $expStr -}}
{{- $expMag := regexReplaceAll "^[+-]?0*" $expStr "" -}}
{{- $digits := "" -}}
{{- if eq $expMag "" -}}
{{- if ne $fracPart "" -}}
{{- fail (printf "%s (%q) must be a whole integer without a fractional part" $name $val) -}}
{{- end -}}
{{- $digits = $intPart -}}
{{- else if $expNeg -}}
{{- if ne $fracPart "" -}}
{{- fail (printf "%s (%q) must be a whole integer without a fractional part" $name $val) -}}
{{- end -}}
{{- if gt (len $expMag) 6 -}}
{{- fail (printf "%s (%q) must be a whole integer without a fractional part" $name $val) -}}
{{- end -}}
{{- $expAbs := int $expMag -}}
{{- if ge $expAbs (len $intPart) -}}
{{- fail (printf "%s (%q) must be a whole integer without a fractional part" $name $val) -}}
{{- end -}}
{{- $zSuffix := printf "%0*d" $expAbs 0 -}}
{{- if not (regexMatch (printf "%s$" $zSuffix) $intPart) -}}
{{- fail (printf "%s (%q) must be a whole integer without a fractional part" $name $val) -}}
{{- end -}}
{{- $digits = regexReplaceAll (printf "%s$" $zSuffix) $intPart "" -}}
{{- else -}}
{{- if gt (len $expMag) 6 -}}
{{- fail (printf "%s (%q) is out of 64-bit integer range" $name $val) -}}
{{- end -}}
{{- $exp := int $expMag -}}
{{- if lt $exp (len $fracPart) -}}
{{- fail (printf "%s (%q) must be a whole integer without a fractional part" $name $val) -}}
{{- end -}}
{{- if eq $exp (len $fracPart) -}}
{{- $digits = regexReplaceAll "^0+" (printf "%s%s" $intPart $fracPart) "" -}}
{{- else -}}
{{- $boundStr := printf "%s%s" $fracPart "000000000000000000" -}}
{{- if gt $exp (len $boundStr) -}}
{{- fail (printf "%s (%q) is out of 64-bit integer range" $name $val) -}}
{{- end -}}
{{- $zeros := printf "%0*d" $exp 0 -}}
{{- $digits = regexReplaceAll "^0+" (printf "%s%s%s" $intPart $fracPart (substr (len $fracPart) (len $zeros) $zeros)) "" -}}
{{- end -}}
{{- end -}}
{{- if gt (len $digits) 19 -}}
{{- fail (printf "%s (%q) is out of 64-bit integer range" $name $val) -}}
{{- else if eq (len $digits) 19 -}}
{{- $maxMag := "9223372036854775807" -}}
{{- if $neg -}}
{{- $maxMag = "9223372036854775808" -}}
{{- end -}}
{{- if gt $digits $maxMag -}}
{{- fail (printf "%s (%q) is out of 64-bit integer range" $name $val) -}}
{{- end -}}
{{- end -}}
{{- if $neg -}}
{{- $res = printf "-%s" $digits -}}
{{- else -}}
{{- $res = $digits -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- fail (printf "%s (%v) must be an integer (got %T)" $name $val $val) -}}
{{- end -}}
{{- if hasKey . "min" -}}
{{- if ne (printf "%T" .min) "<nil>" -}}
{{- $minVal := int .min -}}
{{- if and (ge $minVal 0) (regexMatch "^-" $res) -}}
{{- fail (printf "%s (%s) must be >= %d" $name $res $minVal) -}}
{{- else if lt (int $res) $minVal -}}
{{- fail (printf "%s (%s) must be >= %d" $name $res $minVal) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $res -}}
{{- end -}}

{{- /*
Resolves an optional integer key from a map block (`.block` / `.key`), failing
closed with `.name` on non-map parent blocks, invalid types, malformed numeric
strings, or values below optional `.min`.
- Missing key, nil value, or exact empty string "" returns "" (omitted).
- Any other value (including booleans such as false, maps, slices, whitespace-
  only strings, or fractional/leading-zero strings) is validated via
  `bigquery-otel-collector.intValue`.
- When `.omitZero` is true and the canonical integer equals "0" (whether passed
  as 0, 0.0, "0", "0.0", "-0", or "0e0"), returns "" so numeric 0 and
  `--set-string` "0"/"0.0" produce identical manifests.
*/ -}}
{{- define "bigquery-otel-collector.optionalIntValue" -}}
{{- $name := .name -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" (printf "%s parent block" $name) "value" .block) -}}
{{- $block := .block | default dict -}}
{{- $key := .key -}}
{{- $omitZero := false -}}
{{- if hasKey . "omitZero" -}}
{{- $omitZero = .omitZero -}}
{{- end -}}
{{- if hasKey $block $key -}}
{{- $val := index $block $key -}}
{{- if ne (printf "%T" $val) "<nil>" -}}
{{- $isEmptyStr := false -}}
{{- if kindIs "string" $val -}}
{{- if eq $val "" -}}
{{- $isEmptyStr = true -}}
{{- end -}}
{{- end -}}
{{- if not $isEmptyStr -}}
{{- $parsed := "" -}}
{{- if hasKey . "min" -}}
{{- $parsed = include "bigquery-otel-collector.intValue" (dict "name" $name "value" $val "min" .min) -}}
{{- else -}}
{{- $parsed = include "bigquery-otel-collector.intValue" (dict "name" $name "value" $val) -}}
{{- end -}}
{{- if not (and $omitZero (eq $parsed "0")) -}}
{{- $parsed -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
Resolves an optional finite floating-point key from a map block (`.block` /
`.key`), failing closed with `.name` on non-map parent blocks, invalid types
(booleans, maps, slices), NaN/Inf, whitespace-only, octal-like leading-zero, or
multiline/malformed numeric strings.
- Missing key, nil value, or exact empty string "" returns "" (omitted).
- When `.omitZero` is true and the value equals zero (0, 0.0, -0.0, "0", "0.0",
  "-0", "0e0"), returns "" so numeric 0 and `--set-string` "0" render alike.
- When `.openUnitInterval` is true, enforces strictly 0 < float64(v) < 1
  (rejecting <= 0, >= 1, float64 underflow to 0, and values rounding to 1).
*/ -}}
{{- define "bigquery-otel-collector.optionalFloatValue" -}}
{{- $name := .name -}}
{{- $_ := include "bigquery-otel-collector.assertMapOrNil" (dict "name" (printf "%s parent block" $name) "value" .block) -}}
{{- $block := .block | default dict -}}
{{- $key := .key -}}
{{- $omitZero := false -}}
{{- if hasKey . "omitZero" -}}
{{- $omitZero = .omitZero -}}
{{- end -}}
{{- $openUnit := false -}}
{{- if hasKey . "openUnitInterval" -}}
{{- $openUnit = .openUnitInterval -}}
{{- end -}}
{{- if hasKey $block $key -}}
{{- $val := index $block $key -}}
{{- if ne (printf "%T" $val) "<nil>" -}}
{{- $isEmptyStr := false -}}
{{- if kindIs "string" $val -}}
{{- if eq $val "" -}}
{{- $isEmptyStr = true -}}
{{- end -}}
{{- end -}}
{{- if not $isEmptyStr -}}
{{- $raw := "" -}}
{{- if or (kindIs "int" $val) (kindIs "int8" $val) (kindIs "int16" $val) (kindIs "int32" $val) (kindIs "int64" $val) (kindIs "uint" $val) (kindIs "uint8" $val) (kindIs "uint16" $val) (kindIs "uint32" $val) (kindIs "uint64" $val) -}}
{{- $raw = printf "%d" $val -}}
{{- else if or (kindIs "float32" $val) (kindIs "float64" $val) -}}
{{- $raw = printf "%v" $val -}}
{{- if regexMatch "(?i)nan|inf" $raw -}}
{{- fail (printf "%s (%s) must be a finite number" $name $raw) -}}
{{- end -}}
{{- else if kindIs "string" $val -}}
{{- $raw = trim $val -}}
{{- if eq $raw "" -}}
{{- fail (printf "%s (%q) must be a finite number" $name $val) -}}
{{- end -}}
{{- else -}}
{{- fail (printf "%s (%v) must be a finite number (got %T)" $name $val $val) -}}
{{- end -}}
{{- if not (regexMatch "\\A[+-]?([0-9]+(\\.[0-9]*)?|\\.[0-9]+)([eE][+-]?[0-9]+)?\\z" $raw) -}}
{{- fail (printf "%s (%q) must be a finite number" $name $raw) -}}
{{- end -}}
{{- $neg := regexMatch "^-" $raw -}}
{{- $u := regexReplaceAll "^[+-]" $raw "" -}}
{{- $mant := regexReplaceAll "[eE].*$" $u "" -}}
{{- $expStr := "" -}}
{{- if regexMatch "[eE]" $u -}}
{{- $expStr = regexReplaceAll "^.*[eE]" $u "" -}}
{{- end -}}
{{- $intPart := $mant -}}
{{- $fracPart := "" -}}
{{- if contains "." $mant -}}
{{- $intPart = regexReplaceAll "\\..*$" $mant "" -}}
{{- $fracPart = regexReplaceAll "^[^.]*\\." $mant "" -}}
{{- end -}}
{{- if regexMatch "^0[0-9]+$" $intPart -}}
{{- fail (printf "%s (%q) must be a base-10 number without leading zeros" $name $raw) -}}
{{- end -}}
{{- $fracSig := regexReplaceAll "0+$" $fracPart "" -}}
{{- $intSig := regexReplaceAll "^0+" $intPart "" -}}
{{- if and (eq $intSig "") (eq $fracSig "") -}}
{{- if not $omitZero -}}
{{- if $openUnit -}}
{{- fail (printf "%s (%q) must be strictly between 0 and 1" $name $raw) -}}
{{- end -}}
0
{{- end -}}
{{- else -}}
{{- $expNeg := regexMatch "^-" $expStr -}}
{{- $expMag := regexReplaceAll "^[+-]?0*" $expStr "" -}}
{{- $exp := 0 -}}
{{- if ne $expMag "" -}}
{{- if gt (len $expMag) 4 -}}
{{- if $expNeg -}}
{{- fail (printf "%s (%q) underflows float64 range" $name $raw) -}}
{{- else -}}
{{- fail (printf "%s (%q) overflows float64 range" $name $raw) -}}
{{- end -}}
{{- end -}}
{{- $exp = int $expMag -}}
{{- if $expNeg -}}
{{- $exp = sub 0 $exp -}}
{{- end -}}
{{- end -}}
{{- $mag := 0 -}}
{{- if ne $intSig "" -}}
{{- $mag = add (sub (len $intSig) 1) $exp -}}
{{- else -}}
{{- $leadZeros := sub (len $fracSig) (len (regexReplaceAll "^0+" $fracSig "")) -}}
{{- $mag = sub $exp (add $leadZeros 1) -}}
{{- end -}}
{{- if lt $mag -300 -}}
{{- fail (printf "%s (%q) underflows float64 range" $name $raw) -}}
{{- end -}}
{{- if gt $mag 300 -}}
{{- fail (printf "%s (%q) overflows float64 range" $name $raw) -}}
{{- end -}}
{{- if $openUnit -}}
{{- if or $neg (ge $mag 0) -}}
{{- fail (printf "%s (%q) must be strictly between 0 and 1" $name $raw) -}}
{{- end -}}
{{- if eq $mag -1 -}}
{{- $sigDigits := regexReplaceAll "^0+" (printf "%s%s" $intSig $fracSig) "" -}}
{{- if ge (len $sigDigits) 17 -}}
{{- if ge (substr 0 17 $sigDigits) "99999999999999995" -}}
{{- fail (printf "%s (%q) rounds to 1 and must be strictly between 0 and 1" $name $raw) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $out := regexReplaceAll "^\\+" $raw "" -}}
{{- if regexMatch "^-?\\." $out -}}
{{- $out = regexReplaceAll "^(-?)\\." $out "${1}0." -}}
{{- end -}}
{{- if regexMatch "\\.([eE]|$)" $out -}}
{{- $out = regexReplaceAll "\\.([eE]|$)" $out "$1" -}}
{{- end -}}
{{- $out -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
Returns "true" when a live Helm upgrade (.Release.IsUpgrade == true) detects an
existing cluster resource owned by this exact Helm release
(app.kubernetes.io/managed-by == "Helm",
meta.helm.sh/release-name == .Release.Name, and
meta.helm.sh/release-namespace == .Release.Namespace) that is NOT exempted by
exact case-sensitive, untrimmed annotation helm.sh/resource-policy == "keep"
and is NOT labelled as a different chart/app (non-empty app.kubernetes.io/name
other than "bigquery-otel-collector"; unlabelled resources remain guarded).
Returns "false" on fresh installs, offline renders (`helm template` / client
dry-run where `lookup` returns {}), non-owned resources, sibling-chart
resources, resources belonging to another release/namespace, or resources
carrying exact `keep`.
Uses nested if/hasKey/kindIs checks so Helm v3.4.1 (Go 1.14 eager and/or) never
evaluates nil map lookups. Helm v3 passes .Release as map[string]interface{},
while the kindIs "struct" branch supports Go struct test harnesses.
*/ -}}
{{- define "bigquery-otel-collector.releaseOwnedUnkeptResource" -}}
{{- $matched := false -}}
{{- $root := .root -}}
{{- $apiVersion := "" -}}
{{- if hasKey . "apiVersion" -}}
{{- if kindIs "string" .apiVersion -}}
{{- $apiVersion = .apiVersion -}}
{{- end -}}
{{- end -}}
{{- $kind := "" -}}
{{- if hasKey . "kind" -}}
{{- if kindIs "string" .kind -}}
{{- $kind = .kind -}}
{{- end -}}
{{- end -}}
{{- $name := "" -}}
{{- if hasKey . "name" -}}
{{- if kindIs "string" .name -}}
{{- $name = .name -}}
{{- end -}}
{{- end -}}
{{- $isUpgrade := false -}}
{{- $relName := "" -}}
{{- $relNS := "" -}}
{{- if kindIs "map" $root -}}
{{- if hasKey $root "Release" -}}
{{- with (index $root "Release") -}}
{{- if or (kindIs "map" .) (kindIs "struct" .) -}}
{{- if kindIs "bool" .IsUpgrade -}}
{{- if .IsUpgrade -}}
{{- $isUpgrade = true -}}
{{- end -}}
{{- end -}}
{{- if kindIs "string" .Name -}}
{{- $relName = .Name -}}
{{- end -}}
{{- if kindIs "string" .Namespace -}}
{{- $relNS = .Namespace -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and $isUpgrade (ne $apiVersion "") (ne $kind "") (ne $relName "") (ne $relNS "") (ne $name "") -}}
{{- $existing := lookup $apiVersion $kind $relNS $name -}}
{{- if kindIs "map" $existing -}}
{{- if gt (len $existing) 0 -}}
{{- if hasKey $existing "metadata" -}}
{{- $meta := index $existing "metadata" -}}
{{- if kindIs "map" $meta -}}
{{- $isHelmManaged := false -}}
{{- $isForeignApp := false -}}
{{- if hasKey $meta "labels" -}}
{{- $labels := index $meta "labels" -}}
{{- if kindIs "map" $labels -}}
{{- if hasKey $labels "app.kubernetes.io/managed-by" -}}
{{- $managedBy := index $labels "app.kubernetes.io/managed-by" -}}
{{- if kindIs "string" $managedBy -}}
{{- if eq $managedBy "Helm" -}}
{{- $isHelmManaged = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if hasKey $labels "app.kubernetes.io/name" -}}
{{- $appName := index $labels "app.kubernetes.io/name" -}}
{{- if kindIs "string" $appName -}}
{{- if and (ne $appName "") (ne $appName "bigquery-otel-collector") -}}
{{- $isForeignApp = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $sameReleaseName := false -}}
{{- $sameReleaseNS := false -}}
{{- $hasKeepPolicy := false -}}
{{- if hasKey $meta "annotations" -}}
{{- $annotations := index $meta "annotations" -}}
{{- if kindIs "map" $annotations -}}
{{- if hasKey $annotations "meta.helm.sh/release-name" -}}
{{- $annoRelName := index $annotations "meta.helm.sh/release-name" -}}
{{- if kindIs "string" $annoRelName -}}
{{- if eq $annoRelName $relName -}}
{{- $sameReleaseName = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if hasKey $annotations "meta.helm.sh/release-namespace" -}}
{{- $annoRelNS := index $annotations "meta.helm.sh/release-namespace" -}}
{{- if kindIs "string" $annoRelNS -}}
{{- if eq $annoRelNS $relNS -}}
{{- $sameReleaseNS = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if hasKey $annotations "helm.sh/resource-policy" -}}
{{- $keepPolicy := index $annotations "helm.sh/resource-policy" -}}
{{- if kindIs "string" $keepPolicy -}}
{{- if eq $keepPolicy "keep" -}}
{{- $hasKeepPolicy = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and $isHelmManaged (not $isForeignApp) $sameReleaseName $sameReleaseNS (not $hasKeepPolicy) -}}
{{- $matched = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $matched -}}true{{- else -}}false{{- end -}}
{{- end -}}
