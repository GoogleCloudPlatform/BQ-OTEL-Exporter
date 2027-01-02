// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/confmap"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
)

// maxCollectorConfigBytes bounds collector YAML configuration file reads to
// 4 MiB, matching cmd/bq-otel-backfill and internal/cli/validate. Unlike those
// single-read CLIs, collector mode reads the config more than once (preflight
// validation and per-signal launch), so readCollectorConfigFile also requires a
// regular file and rejects pipes/FIFOs that cannot be re-read.
const maxCollectorConfigBytes = 4 << 20

var collectorTableIDPattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

func checkCollectorConfigFileInfo(info fs.FileInfo) error {
	if info.IsDir() {
		return errors.New("path is a directory")
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("path is not a regular file (mode %s)", info.Mode().Type())
	}
	if info.Size() > maxCollectorConfigBytes {
		return fmt.Errorf("file size %d exceeds maximum size of %d bytes", info.Size(), maxCollectorConfigBytes)
	}
	return nil
}

func readCollectorConfigFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if err := checkCollectorConfigFileInfo(info); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return readBoundedCollectorConfig(f, fInfo)
}

func readBoundedCollectorConfig(r io.Reader, info fs.FileInfo) ([]byte, error) {
	if err := checkCollectorConfigFileInfo(info); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(r, maxCollectorConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxCollectorConfigBytes {
		return nil, fmt.Errorf("content exceeds maximum size of %d bytes", maxCollectorConfigBytes)
	}
	return data, nil
}

func rewriteBigQueryExporterMapWithLookup(bq map[string]any, exporterID, signal string, cfg RunnerConfig, ep collectorEndpointOverride, meta *collectorRewriteMeta, lookupEnv func(string) (string, bool)) error {
	if lookupEnv == nil {
		lookupEnv = collectorEnvLookup(cfg.MaxProcs)
	}
	exporterPath := "exporters." + exporterID
	routingMap, err := optionalInlineYAMLSubmap(bq, "routing", exporterPath+".routing")
	if err != nil {
		return err
	}
	if routingMap != nil {
		resolvedRoutingAny, resErr := resolveCollectorEnvYAMLValueWithOptions(routingMap, exporterPath+".routing", lookupEnv, true)
		if resErr != nil {
			return resErr
		}
		resolvedRoutingRaw, normErr := normalizeNestedMapsToStringKeys(resolvedRoutingAny)
		if normErr != nil {
			return normErr
		}
		if resolvedRoutingMap, ok := resolvedRoutingRaw.(map[string]any); ok && resolvedRoutingMap != nil {
			var routingCfg bigqueryexporter.RoutingConfig
			if err := confmap.NewFromStringMap(resolvedRoutingMap).Unmarshal(&routingCfg); err != nil {
				return fmt.Errorf("decoding collector exporter %q routing config: %w", exporterID, scrubInterpolatedErrorWithScopeAndForceLookup([]string{"routing"}, routingMap, resolvedRoutingMap, err, meta.activeExporterBodyEnvSourced, lookupEnv))
			}
			if strings.TrimSpace(routingCfg.FromResourceAttribute) != "" || len(routingCfg.AllowedDestinations) > 0 {
				return fmt.Errorf("collector exporter %q configures dynamic routing (routing.from_resource_attribute / routing.allowed_destinations), which testbench collector mode does not support because it only rewrites static project/dataset destinations", exporterID)
			}
		}
	}
	bq["project"] = cfg.ProjectID
	bq["dataset"] = cfg.DatasetID
	if cfg.Location != "" {
		bq["location"] = cfg.Location
		meta.effectiveLocation = strings.TrimSpace(cfg.Location)
	} else if rawLoc, exists := bq["location"]; exists && rawLoc != nil {
		resolvedLocAny, resErr := resolveCollectorEnvYAMLValueWithOptions(rawLoc, exporterPath+".location", lookupEnv, true)
		if resErr != nil {
			return resErr
		}
		if locStr, ok := resolvedLocAny.(string); ok {
			meta.effectiveLocation = strings.TrimSpace(locStr)
		}
	}

	sigMap, err := ensureInlineYAMLSubmap(bq, signal, exporterPath+"."+signal)
	if err != nil {
		return err
	}
	var (
		effectiveTable   string
		hasExplicitTable bool
	)
	if rawTable, exists := sigMap["table"]; exists {
		// Match exporter Config.Validate() strictly: explicit blank or null table under
		// the active signal is a hard error instead of falling back to the default table.
		if rawTable == nil {
			return fmt.Errorf("collector exporter %s.table must not be empty", signal)
		}
		rawStr, ok := rawTable.(string)
		if !ok {
			return fmt.Errorf("collector exporter %s.table must be a string, got %T", signal, rawTable)
		}
		hasExplicitTable = true
		hasInterpolatedTable := meta.activeExporterBodyEnvSourced || hasUnescapedConfmapInterpolation(rawStr)
		resolvedTable, resErr := resolveCollectorEnvStringWithOptions(rawStr, lookupEnv, hasInterpolatedTable)
		if resErr != nil {
			return fmt.Errorf("resolving collector exporter %s.table: %w", signal, resErr)
		}
		effectiveTable = strings.TrimSpace(resolvedTable)
		if effectiveTable == "" {
			if hasInterpolatedTable {
				return fmt.Errorf("collector exporter %s.table resolved to an empty table name", signal)
			}
			return fmt.Errorf("collector exporter %s.table %q resolved to an empty table name", signal, rawStr)
		}
		if !collectorTableIDPattern.MatchString(effectiveTable) {
			if hasInterpolatedTable {
				return fmt.Errorf("collector exporter %s.table must contain only letters, numbers and underscores", signal)
			}
			return fmt.Errorf("collector exporter %s.table %q (%q) must contain only letters, numbers and underscores", signal, effectiveTable, rawStr)
		}
	}
	if !hasExplicitTable {
		effectiveTable = collectorTargetTable(signal)
		sigMap["table"] = effectiveTable
	}
	meta.effectiveTable = effectiveTable

	writeCfg, err := ensureInlineYAMLSubmap(bq, "write", exporterPath+".write")
	if err != nil {
		return err
	}
	if cfg.StreamPoolSize > 0 {
		writeCfg["stream_pool_size"] = cfg.StreamPoolSize
	}
	if cfg.ConnectionPoolSize > 0 {
		writeCfg["connection_pool_size"] = cfg.ConnectionPoolSize
	}
	if cfg.MaxInflightRequests > 0 {
		writeCfg["max_inflight_requests"] = cfg.MaxInflightRequests
	}
	if cfg.MaxRequestBytes > 0 {
		writeCfg["max_request_bytes"] = cfg.MaxRequestBytes
	}
	if cfg.Compression != "" {
		writeCfg["compression"] = cfg.Compression
	}

	bpMap, err := optionalInlineYAMLSubmap(writeCfg, "backpressure", exporterPath+".write.backpressure")
	if err != nil {
		return err
	}
	var yamlBackpressure bool
	if bpMap != nil {
		yamlBackpressure, err = resolveCollectorYAMLBoolWithLookupWithOptions(bpMap["enabled"], exporterPath+".write.backpressure.enabled", lookupEnv, meta.activeExporterBodyEnvSourced)
		if err != nil {
			return err
		}
	}
	if cfg.Backpressure {
		bp, bpErr := ensureInlineYAMLSubmap(writeCfg, "backpressure", exporterPath+".write.backpressure")
		if bpErr != nil {
			return bpErr
		}
		bp["enabled"] = true
		if cfg.SimulateAckDelay > 0 {
			lt := max(time.Millisecond, cfg.SimulateAckDelay/2)
			bp["latency_threshold"] = lt.String()
		}
	}
	meta.effectiveBackpressure = cfg.Backpressure || yamlBackpressure

	writeMask := inspectCollectorWriteInterpMaskWithForce(writeCfg, meta.activeExporterBodyEnvSourced)
	resolvedWriteAny, err := resolveCollectorEnvYAMLValueWithOptions(writeCfg, exporterPath+".write", lookupEnv, true)
	if err != nil {
		return err
	}
	resolvedWriteRaw, err := normalizeNestedMapsToStringKeys(resolvedWriteAny)
	if err != nil {
		return err
	}
	resolvedWriteMap, _ := resolvedWriteRaw.(map[string]any)
	defaultExpCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
	if !ok {
		return errors.New("unexpected exporter config type")
	}
	if resolvedWriteMap != nil {
		if err := confmap.NewFromStringMap(resolvedWriteMap).Unmarshal(&defaultExpCfg.Write); err != nil {
			return fmt.Errorf("decoding collector exporter %q write config: %w", exporterID, scrubInterpolatedErrorWithScopeAndForceLookup([]string{"write"}, writeCfg, resolvedWriteMap, err, meta.activeExporterBodyEnvSourced, lookupEnv))
		}
	}
	if err := validateCollectorWriteLimits(defaultExpCfg.Write, writeMask); err != nil {
		return fmt.Errorf("validating collector exporter %q write config: %w", exporterID, err)
	}
	meta.effectiveStreamPoolSize = defaultExpCfg.Write.StreamPoolSize
	meta.effectiveConnectionPoolSize = defaultExpCfg.Write.ConnectionPoolSize
	meta.effectiveMaxInflightRequests = defaultExpCfg.Write.MaxInflightRequests
	meta.effectiveMaxRequestBytes = defaultExpCfg.Write.MaxRequestBytes

	if _, err := optionalInlineYAMLSubmap(bq, "retry_on_failure", exporterPath+".retry_on_failure"); err != nil {
		return err
	}
	if ep.useBQFake && (cfg.SimulateThrottleEvery > 0 || cfg.SimulateAckDelay > 0 || strings.TrimSpace(cfg.FaultSchedule) != "") {
		retryCfg, rErr := ensureInlineYAMLSubmap(bq, "retry_on_failure", exporterPath+".retry_on_failure")
		if rErr != nil {
			return rErr
		}
		retryCfg["enabled"] = true
		retryCfg["initial_interval"] = "10ms"
		retryCfg["max_interval"] = "50ms"
	}

	redMap, err := optionalInlineYAMLSubmap(bq, "redaction", exporterPath+".redaction")
	if err != nil {
		return err
	}
	var (
		yamlRedaction    bool
		existingPatterns []string
		hasUserPatterns  bool
	)
	if redMap != nil {
		yamlRedaction, err = resolveCollectorYAMLBoolWithLookupWithOptions(redMap["enabled"], exporterPath+".redaction.enabled", lookupEnv, meta.activeExporterBodyEnvSourced)
		if err != nil {
			return err
		}
		if rawPatterns, hasPatterns := redMap["blocked_value_patterns"]; hasPatterns && rawPatterns != nil {
			parsed, pErr := resolveAndValidateCollectorBlockedValuePatterns(rawPatterns, exporterPath, lookupEnv)
			if pErr != nil {
				return pErr
			}
			existingPatterns = parsed
			hasUserPatterns = true
		}
	}
	if cfg.Redaction {
		red, redErr := ensureInlineYAMLSubmap(bq, "redaction", exporterPath+".redaction")
		if redErr != nil {
			return redErr
		}
		red["enabled"] = true
		red["redact_log_body"] = true
		seen := make(map[string]struct{}, len(existingPatterns)+len(blockedSecretPatterns))
		mergedRaw := make([]string, 0, len(existingPatterns)+len(blockedSecretPatterns))
		mergedYAML := make([]any, 0, len(existingPatterns)+len(blockedSecretPatterns))
		appendPattern := func(p string) {
			if _, dup := seen[p]; dup {
				return
			}
			seen[p] = struct{}{}
			mergedRaw = append(mergedRaw, p)
			mergedYAML = append(mergedYAML, escapeCollectorConfmapDollars(p))
		}
		for _, p := range existingPatterns {
			appendPattern(p)
		}
		for _, p := range blockedSecretPatterns {
			appendPattern(p)
		}
		if err := validateRedactedValuePatternCombination(mergedRaw, exporterPath); err != nil {
			return err
		}
		red["blocked_value_patterns"] = mergedYAML
	} else if hasUserPatterns {
		escaped := make([]any, len(existingPatterns))
		for i, p := range existingPatterns {
			escaped[i] = escapeCollectorConfmapDollars(p)
		}
		redMap["blocked_value_patterns"] = escaped
	}
	meta.effectiveRedaction = cfg.Redaction || yamlRedaction
	if rawRed, hasRed := bq["redaction"].(map[string]any); hasRed && rawRed != nil {
		// A Collector that echoes its configuration in diagnostics must not
		// leak redaction.hmac_key, as written or as resolved, so it is
		// scrubbed like the credentials.
		collectHMACKey := func(m map[string]any) {
			if s, ok := m["hmac_key"].(string); ok && s != "" {
				meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, s)
			}
		}
		collectHMACKey(rawRed)
		if resolvedRedAny, resErr := resolveCollectorEnvYAMLValueWithOptions(rawRed, exporterPath+".redaction", lookupEnv, true); resErr == nil {
			if resolvedRedMap, isMap := resolvedRedAny.(map[string]any); isMap && resolvedRedMap != nil {
				collectHMACKey(resolvedRedMap)
				if err := confmap.NewFromStringMap(resolvedRedMap).Unmarshal(&defaultExpCfg.Redaction); err == nil {
					meta.effectiveRedactionConfig = defaultExpCfg.Redaction
					meta.effectiveRedaction = defaultExpCfg.Redaction.Enabled
				}
			}
		}
	}

	if cfg.OffloadGCSBucket != "" {
		off, offErr := ensureInlineYAMLSubmap(bq, "offload", exporterPath+".offload")
		if offErr != nil {
			return offErr
		}
		off["enabled"] = true
		off["bucket"] = cfg.OffloadGCSBucket
		off["min_bytes"] = cfg.OffloadThresholdBytes
	}
	offMap, err := optionalInlineYAMLSubmap(bq, "offload", exporterPath+".offload")
	if err != nil {
		return err
	}
	if offMap != nil {
		offEnabled, offBoolErr := resolveCollectorYAMLBoolWithLookupWithOptions(offMap["enabled"], exporterPath+".offload.enabled", lookupEnv, meta.activeExporterBodyEnvSourced)
		if offBoolErr != nil {
			return offBoolErr
		}
		if ep.useBQFake && offEnabled {
			return errors.New("collector offload.enabled requires --collector-allow-live (payload offload writes to live Cloud Storage)")
		}
	}
	if ep.useBQFake {
		bq["offload"] = map[string]any{"enabled": false}
	}

	meta.effectiveLimits = defaultExpCfg.Limits
	if rawLimits, hasLimits := bq["limits"]; hasLimits && rawLimits != nil {
		resolvedLimitsAny, resLimErr := resolveCollectorEnvYAMLValueWithOptions(rawLimits, exporterPath+".limits", lookupEnv, true)
		if resLimErr != nil {
			return resLimErr
		}
		resolvedLimitsRaw, normLimErr := normalizeNestedMapsToStringKeys(resolvedLimitsAny)
		if normLimErr != nil {
			return normLimErr
		}
		if resolvedLimitsMap, isMap := resolvedLimitsRaw.(map[string]any); isMap && resolvedLimitsMap != nil {
			if err := confmap.NewFromStringMap(resolvedLimitsMap).Unmarshal(&defaultExpCfg.Limits); err != nil {
				return fmt.Errorf("decoding collector exporter %q limits config: %w", exporterID, scrubInterpolatedErrorWithScopeAndForceLookup([]string{"limits"}, rawLimits, resolvedLimitsMap, err, meta.activeExporterBodyEnvSourced, lookupEnv))
			}
			meta.effectiveLimits = defaultExpCfg.Limits
		}
	}

	meta.effectiveOffloadConfig = defaultExpCfg.Offload
	if rawOff, hasOff := bq["offload"]; hasOff && rawOff != nil {
		resolvedOffAny, resOffErr := resolveCollectorEnvYAMLValueWithOptions(rawOff, exporterPath+".offload", lookupEnv, true)
		if resOffErr != nil {
			return resOffErr
		}
		resolvedOffRaw, normOffErr := normalizeNestedMapsToStringKeys(resolvedOffAny)
		if normOffErr != nil {
			return normOffErr
		}
		if resolvedOffMap, isMap := resolvedOffRaw.(map[string]any); isMap && resolvedOffMap != nil {
			if err := confmap.NewFromStringMap(resolvedOffMap).Unmarshal(&defaultExpCfg.Offload); err != nil {
				return fmt.Errorf("decoding collector exporter %q offload config: %w", exporterID, scrubInterpolatedErrorWithScopeAndForceLookup([]string{"offload"}, rawOff, resolvedOffMap, err, meta.activeExporterBodyEnvSourced, lookupEnv))
			}
			meta.effectiveOffloadConfig = defaultExpCfg.Offload
		}
	}

	quarantineMap, err := optionalInlineYAMLSubmap(bq, "quarantine", exporterPath+".quarantine")
	if err != nil {
		return err
	}
	if quarantineMap != nil {
		if _, err := resolveCollectorYAMLBoolWithLookupWithOptions(quarantineMap["enabled"], exporterPath+".quarantine.enabled", lookupEnv, meta.activeExporterBodyEnvSourced); err != nil {
			return err
		}
	}

	if ep.useBQFake {
		bq["endpoint"] = map[string]any{
			"url":                    ep.fakeGRPCURL,
			"admin_url":              ep.fakeRESTURL,
			"insecure":               true,
			"without_authentication": true,
		}
		meta.effectiveEndpoint = bigqueryexporter.EndpointConfig{
			URL:                   ep.fakeGRPCURL,
			AdminURL:              ep.fakeRESTURL,
			Insecure:              true,
			WithoutAuthentication: true,
		}
		delete(bq, "credentials")
		bq["auto_create"] = map[string]any{
			"dataset":         false,
			"tables":          false,
			"companion_views": false,
			"search_indexes":  false,
		}
	} else {
		epMap, epErr := optionalInlineYAMLSubmap(bq, "endpoint", exporterPath+".endpoint")
		if epErr != nil {
			return epErr
		}
		if epMap != nil {
			var rawEP bigqueryexporter.EndpointConfig
			if s, ok := epMap["url"].(string); ok {
				rawEP.URL = s
			}
			if s, ok := epMap["admin_url"].(string); ok {
				rawEP.AdminURL = s
			}
			if s, ok := epMap["storage_url"].(string); ok {
				rawEP.StorageURL = s
			}
			meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, diagredact.CollectEndpointURLSecrets(rawEP)...)
			collectEndpointTLSSecrets := func(rawTLS any) {
				normTLS, normErr := normalizeNestedMapsToStringKeys(rawTLS)
				if normErr != nil {
					return
				}
				tlsMap, ok := normTLS.(map[string]any)
				if !ok || tlsMap == nil {
					return
				}
				for _, k := range []string{"key_pem", "key_file"} {
					if s, ok := tlsMap[k].(string); ok && s != "" {
						meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, s)
					}
				}
				if rawTPM, hasTPM := tlsMap["tpm"]; hasTPM && rawTPM != nil {
					if tpmMap, ok := rawTPM.(map[string]any); ok && tpmMap != nil {
						for _, k := range []string{"auth", "owner_auth"} {
							if s, ok := tpmMap[k].(string); ok && s != "" {
								meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, s)
							}
						}
					}
				}
			}
			collectEndpointTLSSecrets(epMap["tls"])
			resolvedEPAny, resErr := resolveCollectorEnvYAMLValueWithOptions(epMap, exporterPath+".endpoint", lookupEnv, true)
			if resErr != nil {
				return resErr
			}
			resolvedEPMap, _ := resolvedEPAny.(map[string]any)
			if resolvedEPMap != nil {
				collectEndpointTLSSecrets(resolvedEPMap["tls"])
				if err := decodeCollectorEndpointMap(exporterID, exporterPath, epMap, resolvedEPMap, &defaultExpCfg.Endpoint, meta.activeExporterBodyEnvSourced); err != nil {
					return err
				}
			}
			meta.effectiveEndpoint = defaultExpCfg.Endpoint
		}
		credMap, credErr := optionalInlineYAMLSubmap(bq, "credentials", exporterPath+".credentials")
		if credErr != nil {
			return credErr
		}
		if credMap != nil {
			resolvedCredAny, resCredErr := resolveCollectorEnvYAMLValueWithOptions(credMap, exporterPath+".credentials", lookupEnv, true)
			if resCredErr != nil {
				return resCredErr
			}
			resolvedCredMap, _ := resolvedCredAny.(map[string]any)
			if resolvedCredMap != nil {
				if err := decodeCollectorCredentialsMap(exporterID, exporterPath, resolvedCredMap, &defaultExpCfg.Credentials, meta.activeExporterBodyEnvSourced); err != nil {
					return err
				}
			}
			meta.effectiveCredentials = defaultExpCfg.Credentials
		}
		parentProvisionsTables := cfg.EphemeralDataset && meta.effectiveEndpoint.WithoutAuthentication
		bq["auto_create"] = map[string]any{
			"dataset":         false,
			"tables":          cfg.EphemeralDataset && !parentProvisionsTables,
			"companion_views": cfg.EphemeralDataset && !parentProvisionsTables,
			"search_indexes":  false,
		}
		if cfg.EphemeralDataset {
			quarantine, qErr := ensureInlineYAMLSubmap(bq, "quarantine", exporterPath+".quarantine")
			if qErr != nil {
				return qErr
			}
			quarantine["enabled"] = true
		}

		collectCredentialMapSecrets := func(m map[string]any) {
			for _, k := range []string{"file", "json", "impersonate_service_account", "quota_project"} {
				if s, ok := m[k].(string); ok && s != "" {
					meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, s)
				}
			}
			if dels, err := extractYAMLStringSlice(m["impersonate_delegates"]); err == nil {
				for _, d := range dels {
					if d != "" {
						meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, d)
					}
				}
			}
		}
		if rawCredMap, ok := bq["credentials"].(map[string]any); ok && rawCredMap != nil {
			collectCredentialMapSecrets(rawCredMap)
			if resolvedAny, resErr := resolveCollectorEnvYAMLValueWithOptions(rawCredMap, exporterPath+".credentials", lookupEnv, true); resErr == nil {
				if resolvedMap, isMap := resolvedAny.(map[string]any); isMap && resolvedMap != nil {
					collectCredentialMapSecrets(resolvedMap)
				}
			}
		}
		// The collector inherits this environment, so it loads application
		// default credentials from GOOGLE_APPLICATION_CREDENTIALS or, when that
		// is unset, from the gcloud well-known file. Diagnostics redaction reads
		// those files whatever their name.
		adcPath, _ := lookupEnv("GOOGLE_APPLICATION_CREDENTIALS")
		hasADCPath := false
		for _, p := range []string{adcPath, os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")} {
			if strings.TrimSpace(p) == "" {
				continue
			}
			hasADCPath = true
			meta.rawCredentialSecrets = append(meta.rawCredentialSecrets, p)
			if !slices.Contains(meta.adcCredentialPaths, p) {
				meta.adcCredentialPaths = append(meta.adcCredentialPaths, p)
			}
		}
		if !hasADCPath {
			if wellKnown := googlehttp.WellKnownCredentialsFile(); wellKnown != "" {
				meta.adcCredentialPaths = append(meta.adcCredentialPaths, wellKnown)
			}
		}
	}
	meta.effectiveQuarantineEnabled = defaultExpCfg.Quarantine.Enabled
	meta.effectiveQuarantineTable = strings.TrimSpace(defaultExpCfg.Quarantine.Table)
	if rawQ, ok := bq["quarantine"].(map[string]any); ok && rawQ != nil {
		if rawEnabled, hasEnabled := rawQ["enabled"]; hasEnabled {
			resolvedEnabled, qBoolErr := resolveCollectorYAMLBoolWithLookupWithOptions(
				rawEnabled,
				exporterPath+".quarantine.enabled",
				lookupEnv,
				meta.activeExporterBodyEnvSourced,
			)
			if qBoolErr != nil {
				return qBoolErr
			}
			meta.effectiveQuarantineEnabled = resolvedEnabled
		}
		if rawTbl, hasTbl := rawQ["table"]; hasTbl {
			resolvedTblAny, qTblErr := resolveCollectorEnvYAMLValueWithOptions(
				rawTbl,
				exporterPath+".quarantine.table",
				lookupEnv,
				meta.activeExporterBodyEnvSourced,
			)
			if qTblErr != nil {
				return qTblErr
			}
			if tbl, ok := resolvedTblAny.(string); ok && strings.TrimSpace(tbl) != "" {
				meta.effectiveQuarantineTable = strings.TrimSpace(tbl)
			}
		}
	}
	if meta.effectiveQuarantineTable == "" {
		meta.effectiveQuarantineTable = "otel_quarantine"
	}
	return nil
}

func isExporterRedactionSubtree(parts []string) bool {
	return len(parts) == 3 &&
		strings.EqualFold(parts[0], "exporters") &&
		strings.EqualFold(parts[2], "redaction")
}

func isExporterBlockedValuePatternsSubtree(parts []string) bool {
	return len(parts) == 4 &&
		strings.EqualFold(parts[0], "exporters") &&
		strings.EqualFold(parts[2], "redaction") &&
		strings.EqualFold(parts[3], "blocked_value_patterns")
}

func safeExporterIDLabel(rawID string) string {
	if canonical, ok := canonicalComponentID(rawID); ok {
		return canonical
	}
	return diagredact.InvalidExporterIDPlaceholder
}

func safeExporterRedactionPath(parts []string) string {
	return "exporters." + safeExporterIDLabel(parts[1]) + ".redaction"
}

func safeExporterBlockedValuePatternsPath(parts []string) string {
	return safeExporterRedactionPath(parts) + ".blocked_value_patterns"
}

func appendNonEmptyConfmapSegments(parts []string, key string) []string {
	flat := make([]string, 0, len(parts)+4)
	flat = append(flat, parts...)
	for _, seg := range strings.Split(key, "::") {
		if seg != "" {
			flat = append(flat, seg)
		}
	}
	return flat
}

func rejectDelimiterKeyWithOptions(parts []string, key, redactionErrPrefix string, redactKeys bool) error {
	if !strings.Contains(key, "::") {
		return nil
	}
	// Check whether splitting non-empty confmap "::" segments lands inside or on an
	// exporter's blocked_value_patterns subtree (case-insensitively, including an empty
	// exporter ID such as "exporters::::redaction::blocked_value_patterns::SECRET")
	// and redact any key names.
	flat := appendNonEmptyConfmapSegments(parts, key)
	if len(flat) >= 4 && isExporterBlockedValuePatternsSubtree(flat[:4]) {
		blockedPath := safeExporterBlockedValuePatternsPath(flat[:4])
		if redactionErrPrefix != "" {
			blockedPath = redactionErrPrefix + ".blocked_value_patterns"
		}
		return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", blockedPath)
	}
	if len(flat) >= 3 &&
		strings.EqualFold(flat[0], "exporters") &&
		strings.EqualFold(flat[1], "redaction") &&
		strings.EqualFold(flat[2], "blocked_value_patterns") {
		return fmt.Errorf("collector config at exporters.%s.redaction.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", diagredact.InvalidExporterIDPlaceholder)
	}
	if redactKeys {
		if redactionErrPrefix != "" {
			return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", redactionErrPrefix)
		}
		return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", strings.Join(parts, "."))
	}
	if redactionErrPrefix != "" {
		return fmt.Errorf("collector config key %q (at %s.%s) contains unsupported confmap path delimiter \"::\"", key, redactionErrPrefix, key)
	}
	childParts := appendConfigPathComponent(parts, key)
	return fmt.Errorf("collector config key %q (at %s) contains unsupported confmap path delimiter \"::\"", key, strings.Join(childParts, "."))
}

type yamlMapEntry struct {
	key string
	val any
}

func sortedYAMLMapEntries(node any) ([]yamlMapEntry, bool) {
	switch m := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		entries := make([]yamlMapEntry, len(keys))
		for i, k := range keys {
			entries[i] = yamlMapEntry{key: k, val: m[k]}
		}
		return entries, true
	case map[any]any:
		items, _ := sortedAnyYAMLMapEntries(m)
		entries := make([]yamlMapEntry, len(items))
		for i, item := range items {
			entries[i] = yamlMapEntry{key: item.strKey, val: item.val}
		}
		return entries, true
	default:
		return nil, false
	}
}

func rejectBlockedValuePatternsConfmapDelimiterKeys(node any, safePath string) error {
	if entries, isMap := sortedYAMLMapEntries(node); isMap {
		for _, e := range entries {
			if strings.Contains(e.key, "::") {
				return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", safePath)
			}
			if err := rejectBlockedValuePatternsConfmapDelimiterKeys(e.val, safePath); err != nil {
				return err
			}
		}
		return nil
	}
	if seq, isSeq := node.([]any); isSeq {
		for i, elem := range seq {
			if err := rejectBlockedValuePatternsConfmapDelimiterKeys(elem, fmt.Sprintf("%s[%d]", safePath, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func rejectExporterBlockedPatternsNodeDelimiterKeys(node any, exporterID, safePath string) error {
	if exporterID == "" || !isBigQueryComponentID(exporterID) {
		// Preserve non-BigQuery exporter shape relaxation while never echoing
		// map keys from blocked_value_patterns subtrees in delimiter errors.
		return rejectBlockedValuePatternsConfmapDelimiterKeys(node, safePath)
	}
	switch m := node.(type) {
	case map[string]any, map[any]any:
		return fmt.Errorf("reading %s: expected YAML sequence of strings, got map", safePath)
	case []any:
		for i, elem := range m {
			if _, ok := elem.(string); !ok {
				return fmt.Errorf("%s[%d]: expected string, got %s", safePath, i, describeYAMLValueKind(elem))
			}
		}
		return nil
	default:
		return nil
	}
}

func rejectRedactionNodeDelimiterKeysWithOptions(node any, rawExporterID, safeRedactionPath string, partsFallback []string, allowExporterNamedRedaction, redactKeys bool) error {
	if entries, isMap := sortedYAMLMapEntries(node); isMap {
		for _, e := range entries {
			if strings.Contains(e.key, "::") {
				segs := appendNonEmptyConfmapSegments(nil, e.key)
				if len(segs) >= 1 && strings.EqualFold(segs[0], "blocked_value_patterns") {
					return fmt.Errorf("collector config at %s.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", safeRedactionPath)
				}
				if allowExporterNamedRedaction && len(segs) >= 2 && strings.EqualFold(segs[0], "redaction") && strings.EqualFold(segs[1], "blocked_value_patterns") {
					return fmt.Errorf("collector config at %s.redaction.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", safeRedactionPath)
				}
				if redactKeys {
					return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", safeRedactionPath)
				}
				return fmt.Errorf("collector config key %q (at %s.%s) contains unsupported confmap path delimiter \"::\"", e.key, safeRedactionPath, e.key)
			}
			nextParts := partsFallback
			nextRedactionPath := safeRedactionPath
			if !redactKeys {
				nextParts = appendConfigPathComponent(partsFallback, e.key)
				nextRedactionPath = safeRedactionPath + "." + e.key
			}
			if strings.EqualFold(e.key, "blocked_value_patterns") {
				if err := rejectExporterBlockedPatternsNodeDelimiterKeys(e.val, rawExporterID, safeRedactionPath+".blocked_value_patterns"); err != nil {
					return err
				}
				continue
			}
			if allowExporterNamedRedaction && strings.EqualFold(e.key, "redaction") {
				if err := rejectRedactionNodeDelimiterKeysWithOptions(e.val, "redaction", safeRedactionPath+".redaction", appendConfigPathComponent(partsFallback, "redaction"), false, redactKeys); err != nil {
					return err
				}
				continue
			}
			if redactKeys {
				nextRedactionPath = safeRedactionPath
			}
			_ = nextRedactionPath
			if err := rejectConfmapDelimiterKeysWithOptions(e.val, nextParts, redactKeys); err != nil {
				return err
			}
		}
		return nil
	}
	if seq, isSeq := node.([]any); isSeq {
		for i, elem := range seq {
			nextFallback := slices.Clone(partsFallback)
			if len(nextFallback) > 0 && !redactKeys {
				nextFallback[len(nextFallback)-1] = fmt.Sprintf("%s[%d]", nextFallback[len(nextFallback)-1], i)
			}
			nextPath := safeRedactionPath
			if !redactKeys {
				nextPath = fmt.Sprintf("%s[%d]", safeRedactionPath, i)
			}
			if err := rejectRedactionNodeDelimiterKeysWithOptions(elem, rawExporterID, nextPath, nextFallback, allowExporterNamedRedaction, redactKeys); err != nil {
				return err
			}
		}
	}
	return nil
}

func rejectExporterBodyDelimiterKeys(node any, rawExporterID, safeExporterPath string, partsPrefix []string) error {
	return rejectExporterBodyDelimiterKeysWithOptions(node, rawExporterID, safeExporterPath, partsPrefix, false)
}

func rejectExporterBodyDelimiterKeysWithOptions(node any, rawExporterID, safeExporterPath string, partsPrefix []string, redactKeys bool) error {
	if entries, isMap := sortedYAMLMapEntries(node); isMap {
		for _, e := range entries {
			if strings.Contains(e.key, "::") {
				segs := appendNonEmptyConfmapSegments(nil, e.key)
				if len(segs) >= 2 && strings.EqualFold(segs[0], "redaction") && strings.EqualFold(segs[1], "blocked_value_patterns") {
					return fmt.Errorf("collector config at %s.redaction.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", safeExporterPath)
				}
				if redactKeys {
					return fmt.Errorf("collector config at %s contains unsupported confmap path delimiter \"::\"", safeExporterPath)
				}
				return fmt.Errorf("collector config key %q (at %s.%s) contains unsupported confmap path delimiter \"::\"", e.key, safeExporterPath, e.key)
			}
			if strings.EqualFold(e.key, "redaction") {
				if err := rejectRedactionNodeDelimiterKeysWithOptions(e.val, rawExporterID, safeExporterPath+".redaction", appendConfigPathComponent(partsPrefix, "redaction"), false, redactKeys); err != nil {
					return err
				}
				continue
			}
			nextParts := partsPrefix
			if !redactKeys {
				nextParts = appendConfigPathComponent(partsPrefix, e.key)
			}
			if err := rejectConfmapDelimiterKeysWithOptions(e.val, nextParts, redactKeys); err != nil {
				return err
			}
		}
		return nil
	}
	if seq, isSeq := node.([]any); isSeq {
		for i, elem := range seq {
			nextParts := slices.Clone(partsPrefix)
			if len(nextParts) > 0 && !redactKeys {
				nextParts[len(nextParts)-1] = fmt.Sprintf("%s[%d]", nextParts[len(nextParts)-1], i)
			}
			nextPath := safeExporterPath
			if !redactKeys {
				nextPath = fmt.Sprintf("%s[%d]", safeExporterPath, i)
			}
			if err := rejectExporterBodyDelimiterKeysWithOptions(elem, rawExporterID, nextPath, nextParts, redactKeys); err != nil {
				return err
			}
		}
	}
	return nil
}

func rejectExportersListDelimiterKeys(node any, pathPrefix string) error {
	if entries, isMap := sortedYAMLMapEntries(node); isMap {
		for _, e := range entries {
			if strings.Contains(e.key, "::") {
				segs := appendNonEmptyConfmapSegments(nil, e.key)
				switch {
				case len(segs) >= 2 && strings.EqualFold(segs[0], "redaction") && strings.EqualFold(segs[1], "blocked_value_patterns"):
					return fmt.Errorf("collector config at %s.redaction.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", pathPrefix)
				case len(segs) >= 3 && strings.EqualFold(segs[1], "redaction") && strings.EqualFold(segs[2], "blocked_value_patterns"):
					return fmt.Errorf("collector config at %s.%s.redaction.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", pathPrefix, safeExporterIDLabel(segs[0]))
				case len(segs) >= 1 && strings.EqualFold(segs[0], "blocked_value_patterns"):
					return fmt.Errorf("collector config at %s.blocked_value_patterns contains unsupported confmap path delimiter \"::\"", pathPrefix)
				default:
					return fmt.Errorf("collector config key %q (at %s.%s) contains unsupported confmap path delimiter \"::\"", e.key, pathPrefix, e.key)
				}
			}
			switch {
			case strings.EqualFold(e.key, "redaction"):
				expLabel := safeExporterIDLabel(e.key)
				if err := rejectRedactionNodeDelimiterKeysWithOptions(e.val, "", pathPrefix+"."+expLabel, []string{pathPrefix, expLabel}, true, false); err != nil {
					return err
				}
			case strings.EqualFold(e.key, "blocked_value_patterns"):
				if err := rejectBlockedValuePatternsConfmapDelimiterKeys(e.val, pathPrefix+".blocked_value_patterns"); err != nil {
					return err
				}
			default:
				expLabel := safeExporterIDLabel(e.key)
				if err := rejectExporterBodyDelimiterKeys(e.val, e.key, pathPrefix+"."+expLabel, []string{pathPrefix, expLabel}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if seq, isSeq := node.([]any); isSeq {
		for i, elem := range seq {
			if err := rejectExportersListDelimiterKeys(elem, fmt.Sprintf("%s[%d]", pathPrefix, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func appendConfigPathComponent(parts []string, component string) []string {
	next := make([]string, len(parts)+1)
	copy(next, parts)
	next[len(parts)] = component
	return next
}

func rejectConfmapDelimiterKeys(node any, parts []string) error {
	return rejectConfmapDelimiterKeysWithOptions(node, parts, false)
}

func rejectConfmapDelimiterKeysWithOptions(node any, parts []string, redactKeys bool) error {
	if isExporterBlockedValuePatternsSubtree(parts) {
		return rejectExporterBlockedPatternsNodeDelimiterKeys(node, parts[1], safeExporterBlockedValuePatternsPath(parts))
	}
	if entries, isMap := sortedYAMLMapEntries(node); isMap {
		for _, e := range entries {
			if err := rejectDelimiterKeyWithOptions(parts, e.key, "", redactKeys); err != nil {
				return err
			}
			nextParts := parts
			if !redactKeys {
				nextParts = appendConfigPathComponent(parts, e.key)
			}
			if err := rejectConfmapDelimiterKeysWithOptions(e.val, nextParts, redactKeys); err != nil {
				return err
			}
		}
		return nil
	}
	if seq, isSeq := node.([]any); isSeq {
		if len(parts) == 1 && strings.EqualFold(parts[0], "exporters") {
			return rejectExportersListDelimiterKeys(seq, "exporters")
		}
		if isExporterRedactionSubtree(parts) {
			safeRedactionBase := safeExporterRedactionPath(parts)
			for i, elem := range seq {
				elemParts := slices.Clone(parts)
				if len(elemParts) > 0 && !redactKeys {
					elemParts[len(elemParts)-1] = fmt.Sprintf("%s[%d]", parts[len(parts)-1], i)
				}
				nextPath := safeRedactionBase
				if !redactKeys {
					nextPath = fmt.Sprintf("%s[%d]", safeRedactionBase, i)
				}
				if err := rejectRedactionNodeDelimiterKeysWithOptions(elem, parts[1], nextPath, elemParts, false, redactKeys); err != nil {
					return err
				}
			}
			return nil
		}
		for i, elem := range seq {
			elemParts := slices.Clone(parts)
			if !redactKeys {
				if len(elemParts) == 0 {
					elemParts = []string{fmt.Sprintf("[%d]", i)}
				} else {
					elemParts[len(elemParts)-1] = fmt.Sprintf("%s[%d]", elemParts[len(elemParts)-1], i)
				}
			}
			if err := rejectConfmapDelimiterKeysWithOptions(elem, elemParts, redactKeys); err != nil {
				return err
			}
		}
	}
	return nil
}

func rewriteCollectorLoopbackConfig(rawYAML []byte, cfg RunnerConfig, signal string, ep collectorEndpointOverride) ([]byte, collectorRewriteMeta, error) {
	var meta collectorRewriteMeta
	lookupEnv := collectorEnvLookup(cfg.MaxProcs)
	var rawDoc any
	if err := yaml.Unmarshal(rawYAML, &rawDoc); err != nil {
		return nil, meta, fmt.Errorf("parsing collector YAML config: %w", sanitizeCollectorYAMLParseError(err))
	}
	if err := rejectCollidingYAMLMapKeys(rawDoc, "collector YAML config", false); err != nil {
		return nil, meta, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		return nil, meta, fmt.Errorf("parsing collector YAML config: %w", sanitizeCollectorYAMLParseError(err))
	}
	if len(doc) == 0 {
		return nil, meta, errors.New("collector YAML config is empty")
	}
	if err := rejectConfmapDelimiterKeys(doc, nil); err != nil {
		return nil, meta, err
	}
	if signal == "" {
		signal = "logs"
	}

	svc, err := ensureInlineYAMLSubmap(doc, "service", "service")
	if err != nil {
		return nil, meta, err
	}
	pipelines, err := ensureInlineYAMLSubmap(svc, "pipelines", "service.pipelines")
	if err != nil {
		return nil, meta, err
	}
	procMap, err := optionalInlineYAMLSubmap(doc, "processors", "processors")
	if err != nil {
		return nil, meta, err
	}

	var matched []string
	for k := range pipelines {
		if k == signal || strings.HasPrefix(k, signal+"/") {
			matched = append(matched, k)
		}
	}
	slices.Sort(matched)

	switch len(matched) {
	case 0:
		if len(pipelines) > 0 {
			found := make([]string, 0, len(pipelines))
			for k := range pipelines {
				found = append(found, k)
			}
			slices.Sort(found)
			return nil, meta, fmt.Errorf("collector config defines no %q pipeline (found %v)", signal, found)
		}
		return nil, meta, fmt.Errorf("collector config defines no %q pipeline (service.pipelines is empty)", signal)
	case 1:
		meta.activePipelineKey = matched[0]
		for k := range pipelines {
			if k != meta.activePipelineKey {
				delete(pipelines, k)
			}
		}
	default:
		return nil, meta, fmt.Errorf("collector config defines multiple %q pipelines (%v); keep a single pipeline for the benchmarked signal", signal, matched)
	}

	activePipe, err := ensureInlineYAMLSubmap(pipelines, meta.activePipelineKey, "service.pipelines."+meta.activePipelineKey)
	if err != nil {
		return nil, meta, err
	}
	procIDs, err := extractYAMLStringSlice(activePipe["processors"])
	if err != nil {
		return nil, meta, fmt.Errorf("reading processors for collector pipeline %q: %w", meta.activePipelineKey, err)
	}
	if len(procIDs) > 0 {
		if procMap == nil {
			return nil, meta, fmt.Errorf("collector pipeline %q references undefined processor %q (processors section is missing)", meta.activePipelineKey, procIDs[0])
		}
		for _, id := range procIDs {
			if _, exists := procMap[id]; !exists {
				defined := make([]string, 0, len(procMap))
				for k := range procMap {
					defined = append(defined, k)
				}
				slices.Sort(defined)
				return nil, meta, fmt.Errorf("collector pipeline %q references undefined processor %q (defined processors: %v)", meta.activePipelineKey, id, defined)
			}
		}
	}
	sawBatch := false
	for _, id := range procIDs {
		if id != "batch" && !strings.HasPrefix(id, "batch/") {
			continue
		}
		procTimeout := 200 * time.Millisecond
		procSendSize := 8192
		if rawProcCfg, hasProcCfg := procMap[id]; hasProcCfg && rawProcCfg != nil {
			procCfg, ok := rawProcCfg.(map[string]any)
			if !ok {
				return nil, meta, fmt.Errorf("collector processor %q must be an inline YAML map, got %T", id, rawProcCfg)
			}
			if rawT, hasT := procCfg["timeout"]; hasT && rawT != nil {
				tStr, isStr := rawT.(string)
				if !isStr {
					return nil, meta, fmt.Errorf("collector processor %q timeout must be a duration string, got %T", id, rawT)
				}
				hasInterpolatedT := hasUnescapedConfmapInterpolation(tStr)
				if strings.Contains(tStr, "$") {
					resolvedT, rErr := resolveCollectorEnvStringWithOptions(tStr, lookupEnv, hasInterpolatedT)
					if rErr != nil {
						return nil, meta, fmt.Errorf("resolving collector processor %q timeout: %w", id, rErr)
					}
					tStr = resolvedT
				}
				parsedT, pErr := time.ParseDuration(strings.TrimSpace(tStr))
				if pErr != nil {
					if hasInterpolatedT {
						return nil, meta, fmt.Errorf("parsing collector processor %q timeout: invalid duration", id)
					}
					return nil, meta, fmt.Errorf("parsing collector processor %q timeout %q: %w", id, tStr, pErr)
				}
				if parsedT < 0 {
					if hasInterpolatedT {
						return nil, meta, fmt.Errorf("collector processor %q timeout must be >= 0", id)
					}
					return nil, meta, fmt.Errorf("collector processor %q timeout %q must be >= 0", id, tStr)
				}
				procTimeout = parsedT
			}
			if rawS, hasS := procCfg["send_batch_size"]; hasS && rawS != nil {
				if sStr, isStr := rawS.(string); isStr && hasUnescapedConfmapInterpolation(sStr) {
					resolvedS, rErr := resolveCollectorEnvStringWithOptions(sStr, lookupEnv, true)
					if rErr != nil {
						return nil, meta, fmt.Errorf("resolving collector processor %q send_batch_size: %w", id, rErr)
					}
					n, sErr := strconv.Atoi(strings.TrimSpace(resolvedS))
					if sErr != nil || n < 0 {
						return nil, meta, fmt.Errorf("parsing collector processor %q send_batch_size: expected non-negative integer", id)
					}
					procSendSize = n
				} else {
					parsedS, sErr := parseYAMLNonNegativeInt(rawS)
					if sErr != nil {
						return nil, meta, fmt.Errorf("parsing collector processor %q send_batch_size: %w", id, sErr)
					}
					procSendSize = parsedS
				}
			}
		}
		meta.batchProcessorTimeout = max(meta.batchProcessorTimeout, procTimeout)
		if !sawBatch {
			meta.batchProcessorSendSize = procSendSize
			sawBatch = true
		} else if procSendSize > meta.batchProcessorSendSize {
			meta.batchProcessorSendSize = procSendSize
		}
	}

	if procMap != nil {
		activeProcs := make(map[string]struct{}, len(procIDs))
		for _, id := range procIDs {
			activeProcs[id] = struct{}{}
		}
		for k := range procMap {
			if _, used := activeProcs[k]; !used {
				delete(procMap, k)
			}
		}
		if len(procMap) == 0 {
			delete(doc, "processors")
		}
	}

	var (
		exporterIDs                 []string
		hasListInterpolatedExporter bool
	)
	if rawExpStr, isStr := activePipe["exporters"].(string); isStr && hasUnescapedConfmapInterpolation(rawExpStr) {
		hasListInterpolatedExporter = true
		exporterIDs, err = resolveCollectorStringSliceWithConfmap(rawExpStr, lookupEnv)
		if err != nil {
			return nil, meta, fmt.Errorf("reading exporters for collector pipeline %q: %w", meta.activePipelineKey, err)
		}
	} else {
		exporterIDs, err = extractYAMLStringSlice(activePipe["exporters"])
		if err != nil {
			return nil, meta, fmt.Errorf("reading exporters for collector pipeline %q: %w", meta.activePipelineKey, err)
		}
	}
	if len(exporterIDs) != 1 {
		safeIDs := make([]string, len(exporterIDs))
		for i, id := range exporterIDs {
			if hasListInterpolatedExporter || hasUnescapedConfmapInterpolation(id) {
				safeIDs[i] = diagredact.InterpolatedExporterPlaceholder
			} else {
				safeIDs[i] = id
			}
		}
		return nil, meta, fmt.Errorf("collector pipeline %q must configure exactly 1 bigquery exporter for single-sink accounting, got %d (%v)", meta.activePipelineKey, len(exporterIDs), safeIDs)
	}
	rawExporterID := exporterIDs[0]
	hasInterpolatedExporter := hasListInterpolatedExporter || hasUnescapedConfmapInterpolation(rawExporterID)
	resolvedExporterID := rawExporterID
	if !hasListInterpolatedExporter && (hasInterpolatedExporter || strings.Contains(rawExporterID, "$$")) {
		var rErr error
		resolvedExporterID, rErr = resolveCollectorScalarWithConfmap(rawExporterID, lookupEnv)
		if rErr != nil {
			return nil, meta, fmt.Errorf("resolving exporter for collector pipeline %q: %w", meta.activePipelineKey, rErr)
		}
	}
	activeExpID, validExpID := parseComponentID(resolvedExporterID)
	if !validExpID || activeExpID.Type().String() != "bigquery" {
		if hasInterpolatedExporter {
			return nil, meta, fmt.Errorf("collector pipeline %q references unsupported or invalid bigquery exporter", meta.activePipelineKey)
		}
		return nil, meta, fmt.Errorf("collector pipeline %q references unsupported non-bigquery exporter %q", meta.activePipelineKey, resolvedExporterID)
	}
	meta.activeExporterID = activeExpID.String()
	diagExporterID := meta.activeExporterID
	if hasInterpolatedExporter {
		diagExporterID = diagredact.InterpolatedExporterPlaceholder
	}
	meta.activeExporterDiagnosticID = diagExporterID

	exportersMap, err := optionalInlineYAMLSubmap(doc, "exporters", "exporters")
	if err != nil {
		return nil, meta, err
	}
	if exportersMap == nil {
		if hasInterpolatedExporter {
			return nil, meta, fmt.Errorf("collector pipeline %q references undefined exporter %s (exporters section is missing)", meta.activePipelineKey, diagredact.InterpolatedExporterPlaceholder)
		}
		return nil, meta, fmt.Errorf("collector pipeline %q references undefined exporter %q (exporters section is missing)", meta.activePipelineKey, meta.activeExporterID)
	}
	exporterDiagLabel := func(rawKey string) string {
		if hasInterpolatedExporter && sameComponentID(rawKey, meta.activeExporterID) {
			return diagredact.InterpolatedExporterPlaceholder
		}
		return rawKey
	}
	seenExporterIDs := make(map[component.ID]string, len(exportersMap))
	envSourcedExporters := make(map[string]bool)
	envSourcedConfs := make(map[string]*confmap.Conf)
	envSQNullSizers := make(map[string]collectorSQConfmapNullSizers)
	expandedExporters := make(map[string]any, len(exportersMap))
	exporterKeys := make([]string, 0, len(exportersMap))
	for k := range exportersMap {
		exporterKeys = append(exporterKeys, k)
	}
	slices.Sort(exporterKeys)
	for _, k := range exporterKeys {
		diagKey := exporterDiagLabel(k)
		expID, valid := parseComponentID(k)
		if !valid {
			return nil, meta, fmt.Errorf("collector exporter %q has invalid component ID", diagKey)
		}
		canonical := expID.String()
		diagCanonical := exporterDiagLabel(canonical)
		if prev, dup := seenExporterIDs[expID]; dup {
			return nil, meta, fmt.Errorf("collector config defines duplicate exporters (%q and %q) normalizing to %q", exporterDiagLabel(prev), diagKey, diagCanonical)
		}
		seenExporterIDs[expID] = k
		rawExp := exportersMap[k]
		bodyFromEnv := false
		if rawStr, isStr := rawExp.(string); isStr && hasUnescapedConfmapInterpolation(rawStr) {
			resolvedConf, confErr := resolveInlineConfmap("exporter", rawStr, lookupEnv)
			if confErr != nil {
				return nil, meta, fmt.Errorf("resolving collector exporter %q: %w", diagKey, confErr)
			}
			var (
				subConf   *confmap.Conf
				nullSizer collectorSQConfmapNullSizers
			)
			subConf, rawExp, nullSizer = extractSanitizedConfmapExporter(resolvedConf, "exporter", "exporters."+diagKey)
			if strVal, isResStr := rawExp.(string); isResStr && strings.Contains(strVal, "${") {
				preExpanded, preErr := expandBlockedPatternsPreservingEscapedDollars(rawStr, lookupEnv)
				if preErr != nil {
					return nil, meta, fmt.Errorf("resolving collector exporter %q: %w", diagKey, sanitizeCollectorConfmapError(preErr))
				}
				if preStr, preOK := preEscapeElementAsString(preExpanded); !preOK || hasUnclosedUnescapedConfmapInterpolation(preStr) {
					return nil, meta, fmt.Errorf("resolving collector exporter %q: unclosed ${...} reference", diagKey)
				}
			}
			envSourcedConfs[k] = subConf
			envSQNullSizers[k] = nullSizer
			bodyFromEnv = true
		}
		if rawExp != nil {
			switch rawExp.(type) {
			case map[string]any, map[any]any:
			default:
				return nil, meta, fmt.Errorf("collector exporter %q must be a YAML map or null, got %s", diagKey, describeYAMLValueKind(rawExp))
			}
		}
		envSourcedExporters[k] = bodyFromEnv
		expandedExporters[k] = rawExp
	}
	for _, k := range exporterKeys {
		expID, _ := parseComponentID(k)
		canonical := expID.String()
		// Collector decodes exporters into map[component.ID]map[string]any and looks up
		// each entry via conf.Sub(id.String()), so any key under exporters: differing
		// from id.String() yields an empty component config. Canonical unused keys (such
		// as "custom/a": {}) pass and are pruned below; non-canonical unfamiliar types
		// (such as "custom /a": {}) fail closed, while empty-default types ("debug /a",
		// "nop /a") are permitted and pruned.
		if k != canonical && exporterRequiresNonEmptyConfig(expID) {
			return nil, meta, fmt.Errorf("collector exporter %q must use canonical component ID %q", exporterDiagLabel(k), exporterDiagLabel(canonical))
		}
		// Validate canonical bundled stock exporters (debug, file) before pruning so
		// invalid or env-expanded configurations fail preflight identically to otelcol-bq.
		if k == canonical && !sameComponentID(k, meta.activeExporterID) {
			if vErr := validateBundledInactiveExporterConfig(expID, exporterDiagLabel(k), expandedExporters[k], envSourcedExporters[k], envSourcedConfs[k], envSQNullSizers[k], lookupEnv); vErr != nil {
				return nil, meta, vErr
			}
		}
	}
	if _, exists := exportersMap[meta.activeExporterID]; !exists {
		defined := make([]string, 0, len(exportersMap))
		for k := range exportersMap {
			defined = append(defined, k)
		}
		slices.Sort(defined)
		if hasInterpolatedExporter {
			return nil, meta, fmt.Errorf("collector pipeline %q references undefined exporter %s (defined exporters: %v)", meta.activePipelineKey, diagredact.InterpolatedExporterPlaceholder, defined)
		}
		return nil, meta, fmt.Errorf("collector pipeline %q references undefined exporter %q (defined exporters: %v)", meta.activePipelineKey, meta.activeExporterID, defined)
	}
	if hasListInterpolatedExporter || rawExporterID != meta.activeExporterID {
		activePipe["exporters"] = []string{meta.activeExporterID}
	}
	if envSourcedExporters[meta.activeExporterID] {
		meta.activeExporterBodyEnvSourced = true
		meta.sqConfmapNullSizers = envSQNullSizers[meta.activeExporterID]
		activeExpRaw := expandedExporters[meta.activeExporterID]
		var expandedMap map[string]any
		if activeExpRaw == nil {
			expandedMap = map[string]any{}
		} else {
			normAny, normErr := normalizeNestedMapsToStringKeys(activeExpRaw)
			if normErr != nil {
				return nil, meta, normErr
			}
			var isMap bool
			expandedMap, isMap = normAny.(map[string]any)
			if !isMap || expandedMap == nil {
				return nil, meta, fmt.Errorf("collector exporter %q must be a YAML map or null", diagExporterID)
			}
		}
		if err := rejectExporterBodyDelimiterKeysWithOptions(expandedMap, diagExporterID, "exporters."+diagExporterID, []string{"exporters", diagExporterID}, true); err != nil {
			return nil, meta, err
		}
		exportersMap[meta.activeExporterID] = escapeConfmapDollarsInYAMLValue(expandedMap)
	}
	bq, err := ensureInlineYAMLSubmap(exportersMap, meta.activeExporterID, "exporters."+diagExporterID)
	if err != nil {
		return nil, meta, err
	}
	if err := rewriteBigQueryExporterMapWithLookup(bq, diagExporterID, signal, cfg, ep, &meta, lookupEnv); err != nil {
		return nil, meta, err
	}
	meta.effectiveLogsSynthesizeInsertID = true
	if defaultCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config); ok {
		meta.effectiveLogsSynthesizeInsertID = defaultCfg.Logs.SynthesizeInsertID
		if rawLogs, hasLogs := bq["logs"]; hasLogs && rawLogs != nil {
			logsMap, isMap := rawLogs.(map[string]any)
			if !isMap {
				return nil, meta, fmt.Errorf("collector exporter %q logs must be an inline YAML map, got %T", diagExporterID, rawLogs)
			}
			resolvedLogsAny, resLogsErr := resolveCollectorEnvYAMLValueWithOptions(logsMap, "exporters."+diagExporterID+".logs", lookupEnv, true)
			if resLogsErr != nil {
				return nil, meta, resLogsErr
			}
			resolvedLogsRaw, normErr := normalizeNestedMapsToStringKeys(resolvedLogsAny)
			if normErr != nil {
				return nil, meta, normErr
			}
			if resolvedLogsMap, ok := resolvedLogsRaw.(map[string]any); ok && resolvedLogsMap != nil {
				if err := confmap.NewFromStringMap(resolvedLogsMap).Unmarshal(&defaultCfg.Logs); err != nil {
					return nil, meta, fmt.Errorf("decoding collector exporter %q logs config: %w", diagExporterID, scrubInterpolatedErrorWithScopeAndForceLookup([]string{"logs"}, logsMap, resolvedLogsMap, err, meta.activeExporterBodyEnvSourced, lookupEnv))
				}
				meta.effectiveLogsLogNameAttr = defaultCfg.Logs.LogNameAttribute
				meta.effectiveLogsInsertIDAttr = defaultCfg.Logs.InsertIDAttribute
				meta.effectiveLogsSynthesizeInsertID = defaultCfg.Logs.SynthesizeInsertID
			}
		}
	}
	impact := collectorPipelineIdentityEffectWithLookup(
		signal, procIDs, procMap, meta.effectiveLogsLogNameAttr, meta.effectiveLogsInsertIDAttr, lookupEnv,
	)
	meta.pipelineAltersIdentityKeys = impact.altersIdentityKeys
	meta.pipelineModifiesNonIdentityAttrs = impact.modifiesNonIdentityAttrs
	meta.canSimulateNonIdentityAttrs = impact.canSimulate
	meta.nonIdentityAttrOps = impact.ops

	for k := range exportersMap {
		if k != meta.activeExporterID {
			delete(exportersMap, k)
		}
	}

	activeExts, err := extractYAMLStringSlice(svc["extensions"])
	if err != nil {
		return nil, meta, fmt.Errorf("reading collector service.extensions: %w", err)
	}
	activeExtSet := make(map[string]struct{}, len(activeExts))
	dedupExts := make([]string, 0, len(activeExts))
	for _, extID := range activeExts {
		if _, seen := activeExtSet[extID]; !seen {
			activeExtSet[extID] = struct{}{}
			dedupExts = append(dedupExts, extID)
		}
	}

	sqMap, err := optionalInlineYAMLSubmap(bq, "sending_queue", "exporters."+diagExporterID+".sending_queue")
	if err != nil {
		return nil, meta, err
	}
	if sqMap != nil {
		if _, err := optionalInlineYAMLSubmap(sqMap, "batch", "exporters."+diagExporterID+".sending_queue.batch"); err != nil {
			return nil, meta, err
		}
		sqNilPaths := make(map[string]struct{})
		resolvedSQAny, resSQErr := resolveCollectorEnvYAMLValueTracked(sqMap, "exporters."+diagExporterID+".sending_queue", lookupEnv, true, sqNilPaths)
		if resSQErr != nil {
			return nil, meta, resSQErr
		}
		meta.sqConfmapNullSizers = meta.sqConfmapNullSizers.merge(extractSQNullSizers(sqNilPaths, "exporters."+diagExporterID+"."))
		resolvedSQNormalized, normErr := normalizeNestedMapsToStringKeys(resolvedSQAny)
		if normErr != nil {
			return nil, meta, normErr
		}
		storageInterpolated, stErr := normalizeSendingQueueStorageWithConfmap(sqMap, resolvedSQNormalized, diagExporterID, meta.activeExporterBodyEnvSourced, lookupEnv)
		if stErr != nil {
			return nil, meta, stErr
		}
		hasInterpolatedStorage := meta.activeExporterBodyEnvSourced || storageInterpolated
		sqExpCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
		if !ok {
			return nil, meta, errors.New("unexpected exporter config type")
		}
		if err := confmap.NewFromStringMap(map[string]any{"sending_queue": resolvedSQNormalized}).Unmarshal(sqExpCfg); err != nil {
			return nil, meta, fmt.Errorf("decoding collector exporter %q sending_queue config: %w", diagExporterID, scrubInterpolatedErrorWithScopeAndForceLookup([]string{"sending_queue"}, sqMap, resolvedSQNormalized, err, meta.activeExporterBodyEnvSourced, lookupEnv))
		}
		applyConfmapNullSizersToQueue(&sqExpCfg.QueueSettings, resolvedSQNormalized, meta.sqConfmapNullSizers)
		if q := sqExpCfg.QueueSettings.Get(); q != nil && q.StorageID.HasValue() {
			if st := q.StorageID.Get(); st != nil {
				stID := strings.TrimSpace(st.ComponentID().String())
				if !isFileStorageComponentID(stID) {
					if hasInterpolatedStorage {
						return nil, meta, fmt.Errorf("collector exporter %q sending_queue.storage is unsupported; only file_storage* extensions are supported", diagExporterID)
					}
					return nil, meta, fmt.Errorf("collector exporter %q sending_queue.storage %q is unsupported; only file_storage* extensions are supported", diagExporterID, stID)
				}
				if _, isActive := activeExtSet[stID]; !isActive {
					if hasInterpolatedStorage {
						return nil, meta, fmt.Errorf("collector exporter %q sending_queue.storage is not enabled in service.extensions", diagExporterID)
					}
					return nil, meta, fmt.Errorf("collector exporter %q sending_queue.storage %q is not enabled in service.extensions", diagExporterID, stID)
				}
				meta.hasPersistentSendingQueueStorage = true
			}
		}
		if sqExpCfg.QueueSettings.HasValue() {
			q := sqExpCfg.QueueSettings.Get()
			if q != nil && q.Batch.HasValue() {
				qb := q.Batch.Get()
				if qb != nil && qb.MinSize > 0 && qb.FlushTimeout > 0 {
					meta.queueBatchFlushTimeout = qb.FlushTimeout
					effectiveSizer := qb.Sizer
					if strings.TrimSpace(effectiveSizer.String()) == "" {
						effectiveSizer = q.Sizer
					}
					if s := strings.ToLower(strings.TrimSpace(effectiveSizer.String())); s == "" || s == "items" {
						meta.queueBatchMinItems = int(min(qb.MinSize, int64(math.MaxInt)))
					} else {
						meta.queueBatchMinItems = 0
					}
				}
			}
		}
	}

	extMap, extErr := optionalInlineYAMLSubmap(doc, "extensions", "extensions")
	if extErr != nil {
		return nil, meta, extErr
	}
	if len(dedupExts) > 0 {
		if extMap == nil {
			return nil, meta, fmt.Errorf("collector service.extensions references undefined extension %q (extensions section is missing)", dedupExts[0])
		}
		healthCheckCount := 0
		usedStorageDirs := make(map[string]string)
		for _, extID := range dedupExts {
			if _, exists := extMap[extID]; !exists {
				defined := make([]string, 0, len(extMap))
				for k := range extMap {
					defined = append(defined, k)
				}
				slices.Sort(defined)
				return nil, meta, fmt.Errorf("collector service.extensions references undefined extension %q (defined extensions: %v)", extID, defined)
			}
			switch {
			case isHealthCheckComponentID(extID):
				healthCheckCount++
				if healthCheckCount > 1 {
					return nil, meta, fmt.Errorf("collector service.extensions enables multiple health_check extensions (%v); at most one is supported", dedupExts)
				}
				hc, hcErr := ensureInlineYAMLSubmap(extMap, extID, "extensions."+extID)
				if hcErr != nil {
					return nil, meta, hcErr
				}
				if err := rejectCollectorHealthCheckTLS(hc, extID, lookupEnv); err != nil {
					return nil, meta, err
				}
				hc["endpoint"] = ep.healthAddr
				var rawPath string
				if rawVal, hasPath := hc["path"]; hasPath && rawVal != nil {
					pStr, ok := rawVal.(string)
					if !ok {
						return nil, meta, fmt.Errorf("collector config extensions.%s.path must be a string, got %T", extID, rawVal)
					}
					if strings.Contains(pStr, "$") {
						resolvedPath, rErr := resolveCollectorEnvStringWithOptions(pStr, lookupEnv, hasUnescapedConfmapInterpolation(pStr))
						if rErr != nil {
							return nil, meta, fmt.Errorf("resolving collector config extensions.%s.path: %w", extID, rErr)
						}
						pStr = resolvedPath
					}
					rawPath = pStr
				}
				meta.hasHealthCheck = true
				meta.healthCheckPath = normalizeHealthCheckPath(rawPath)
			case isFileStorageComponentID(extID):
				if strings.TrimSpace(ep.storageRoot) == "" {
					return nil, meta, fmt.Errorf("collector extension %q requires an isolated storageRoot directory", extID)
				}
				safeExtName := sanitizeExtensionDirName(extID)
				storageKey := strings.ToLower(safeExtName)
				if prevExt, collided := usedStorageDirs[storageKey]; collided {
					return nil, meta, fmt.Errorf("collector file_storage extensions %q and %q map to the same storage directory %q", prevExt, extID, safeExtName)
				}
				usedStorageDirs[storageKey] = extID
				queueDir := filepath.Join(ep.storageRoot, safeExtName, "queue")
				compactionDir := filepath.Join(ep.storageRoot, safeExtName, "compaction")
				if !ep.dryRun {
					if mkErr := os.MkdirAll(queueDir, 0o700); mkErr != nil {
						return nil, meta, fmt.Errorf("creating isolated file_storage queue directory for %q: %w", extID, mkErr)
					}
					if mkErr := os.MkdirAll(compactionDir, 0o700); mkErr != nil {
						return nil, meta, fmt.Errorf("creating isolated file_storage compaction directory for %q: %w", extID, mkErr)
					}
				}
				fsCfg, fsErr := ensureInlineYAMLSubmap(extMap, extID, "extensions."+extID)
				if fsErr != nil {
					return nil, meta, fsErr
				}
				fsCfg["directory"] = queueDir
				compactionCfg, compErr := ensureInlineYAMLSubmap(fsCfg, "compaction", "extensions."+extID+".compaction")
				if compErr != nil {
					return nil, meta, compErr
				}
				compactionCfg["directory"] = compactionDir
			default:
				return nil, meta, fmt.Errorf("collector service.extensions references unsupported active extension %q", extID)
			}
		}
		for k := range extMap {
			if _, used := activeExtSet[k]; !used {
				delete(extMap, k)
			}
		}
		if len(extMap) == 0 {
			delete(doc, "extensions")
		}
	} else {
		delete(doc, "extensions")
	}

	receiverIDs, err := extractYAMLStringSlice(activePipe["receivers"])
	if err != nil {
		return nil, meta, fmt.Errorf("reading receivers for collector pipeline %q: %w", meta.activePipelineKey, err)
	}
	if len(receiverIDs) == 0 {
		return nil, meta, fmt.Errorf("collector pipeline %q must configure at least 1 otlp receiver", meta.activePipelineKey)
	}
	activeReceivers := make(map[string]struct{}, len(receiverIDs))
	dedupReceivers := make([]string, 0, len(receiverIDs))
	for _, recvID := range receiverIDs {
		if !isOTLPComponentID(recvID) {
			return nil, meta, fmt.Errorf("collector pipeline %q references unsupported non-otlp receiver %q", meta.activePipelineKey, recvID)
		}
		if _, seen := activeReceivers[recvID]; !seen {
			activeReceivers[recvID] = struct{}{}
			dedupReceivers = append(dedupReceivers, recvID)
		}
	}

	receiversMap, err := optionalInlineYAMLSubmap(doc, "receivers", "receivers")
	if err != nil {
		return nil, meta, err
	}
	if receiversMap == nil {
		return nil, meta, fmt.Errorf("collector pipeline %q references undefined receiver %q (receivers section is missing)", meta.activePipelineKey, dedupReceivers[0])
	}
	for _, recvID := range dedupReceivers {
		if _, exists := receiversMap[recvID]; !exists {
			defined := make([]string, 0, len(receiversMap))
			for k := range receiversMap {
				defined = append(defined, k)
			}
			slices.Sort(defined)
			return nil, meta, fmt.Errorf("collector pipeline %q references undefined receiver %q (defined receivers: %v)", meta.activePipelineKey, recvID, defined)
		}
	}
	usedAddrs := make(map[string]struct{}, len(dedupReceivers))
	if ep.otlpAddr != "" {
		usedAddrs[ep.otlpAddr] = struct{}{}
	}
	for i, recvID := range dedupReceivers {
		otlpRecv, rErr := ensureInlineYAMLSubmap(receiversMap, recvID, "receivers."+recvID)
		if rErr != nil {
			return nil, meta, rErr
		}
		protocols, pErr := ensureInlineYAMLSubmap(otlpRecv, "protocols", "receivers."+recvID+".protocols")
		if pErr != nil {
			return nil, meta, pErr
		}
		delete(protocols, "http")
		grpcCfg, gErr := ensureInlineYAMLSubmap(protocols, "grpc", "receivers."+recvID+".protocols.grpc")
		if gErr != nil {
			return nil, meta, gErr
		}
		if rawTLS, hasTLS := grpcCfg["tls"]; hasTLS && rawTLS != nil {
			return nil, meta, fmt.Errorf("collector receiver %q configures protocols.grpc.tls, which is not supported by loopback plaintext mode", recvID)
		}
		if i == 0 {
			grpcCfg["endpoint"] = ep.otlpAddr
			continue
		}
		addr := "127.0.0.1:0"
		if i-1 < len(ep.extraOTLPAddrs) && strings.TrimSpace(ep.extraOTLPAddrs[i-1]) != "" {
			candidate := strings.TrimSpace(ep.extraOTLPAddrs[i-1])
			if candidate != "127.0.0.1:0" {
				if _, dup := usedAddrs[candidate]; dup {
					return nil, meta, fmt.Errorf("duplicate OTLP receiver endpoint %q assigned to receiver %q", candidate, recvID)
				}
				usedAddrs[candidate] = struct{}{}
			}
			addr = candidate
		}
		grpcCfg["endpoint"] = addr
		meta.extraOTLPAddrs = append(meta.extraOTLPAddrs, addr)
	}
	for k := range receiversMap {
		if _, used := activeReceivers[k]; !used {
			delete(receiversMap, k)
		}
	}

	existingTelem, err := optionalInlineYAMLSubmap(svc, "telemetry", "service.telemetry")
	if err != nil {
		return nil, meta, err
	}
	var (
		existingMetrics map[string]any
		existingLogs    map[string]any
	)
	if existingTelem != nil {
		if existingMetrics, err = optionalInlineYAMLSubmap(existingTelem, "metrics", "service.telemetry.metrics"); err != nil {
			return nil, meta, err
		}
		if existingLogs, err = optionalInlineYAMLSubmap(existingTelem, "logs", "service.telemetry.logs"); err != nil {
			return nil, meta, err
		}
		if _, err = optionalInlineYAMLSubmap(existingTelem, "traces", "service.telemetry.traces"); err != nil {
			return nil, meta, err
		}
	}
	if ep.useBQFake {
		telem, tErr := ensureInlineYAMLSubmap(svc, "telemetry", "service.telemetry")
		if tErr != nil {
			return nil, meta, tErr
		}
		delete(telem, "traces")
		sanitizedLogs := map[string]any{
			"output_paths":       []any{"stderr"},
			"error_output_paths": []any{"stderr"},
		}
		if existingLogs != nil {
			for _, scalarKey := range []string{"level", "encoding"} {
				if rawVal, ok := existingLogs[scalarKey]; ok && rawVal != nil {
					s, ok := rawVal.(string)
					if !ok {
						return nil, meta, fmt.Errorf("collector service.telemetry.logs.%s must be a string, got %T", scalarKey, rawVal)
					}
					if _, rErr := resolveCollectorEnvStringWithOptions(s, lookupEnv, true); rErr != nil {
						return nil, meta, fmt.Errorf("resolving collector service.telemetry.logs.%s: %w", scalarKey, rErr)
					}
					sanitizedLogs[scalarKey] = s
				}
			}
		}
		telem["logs"] = sanitizedLogs
		if existingMetrics != nil {
			delete(existingMetrics, "readers")
			delete(existingMetrics, "address")
		}
	}
	if ep.metricsHost != "" && ep.metricsPort > 0 {
		telem, tErr := ensureInlineYAMLSubmap(svc, "telemetry", "service.telemetry")
		if tErr != nil {
			return nil, meta, tErr
		}
		metricsCfg, mErr := ensureInlineYAMLSubmap(telem, "metrics", "service.telemetry.metrics")
		if mErr != nil {
			return nil, meta, mErr
		}
		metricsCfg["level"] = "detailed"
		metricsCfg["readers"] = []any{
			map[string]any{
				"pull": map[string]any{
					"exporter": map[string]any{
						"prometheus": map[string]any{
							"host":                ep.metricsHost,
							"port":                ep.metricsPort,
							"without_scope_info":  true,
							"without_type_suffix": true,
							"without_units":       true,
						},
					},
				},
			},
		}
	}

	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, meta, fmt.Errorf("marshaling rewritten collector YAML: %w", err)
	}
	return out, meta, nil
}

var (
	ottlDeleteMatchingKeysStmtPattern = regexp.MustCompile(`^\s*delete_matching_keys\(\s*attributes\s*,\s*("(?:[^"\\]|\\.)*")\s*\)\s*$`)
	ottlDeleteKeyStmtPattern          = regexp.MustCompile(`^\s*delete_key\(\s*attributes\s*,\s*("(?:[^"\\]|\\.)*")\s*\)\s*$`)
	ottlSetAttrStmtPattern            = regexp.MustCompile(`^\s*set\(\s*attributes\[\s*("(?:[^"\\]|\\.)*")\s*\]\s*,\s*(.+)\)\s*$`)
)

type collectorPipelineIdentityImpact struct {
	altersIdentityKeys       bool
	modifiesNonIdentityAttrs bool
	canSimulate              bool
	ops                      []collectorAttrOp
}

func isScalarAttrLiteral(val any) bool {
	switch val.(type) {
	case string, bool, int, int64, uint64, float64:
		return true
	default:
		return false
	}
}

func parseOTTLAttrLiteral(rhs string) (any, bool) {
	s := strings.TrimSpace(rhs)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u, true
		}
		return nil, false
	}
	if s == "true" {
		return true, true
	}
	if s == "false" {
		return false, true
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i, true
	}
	if !strings.ContainsAny(s, "nNiI") {
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f, true
		}
	}
	return nil, false
}

func isSingleStandaloneConfmapExpr(raw string) bool {
	if !strings.HasPrefix(raw, "${") || !strings.HasSuffix(raw, "}") {
		return false
	}
	return findMatchingConfmapCloseBrace(raw, 2) == len(raw)-1
}

// resolveCollectorConfmapString resolves OTel Collector confmap string expressions
// (`$$` escaping, bare `${VAR}`, and `${env:VAR}` / `${env:VAR:-default}` including
// nested fallbacks) against lookupEnv using the same rules as preflight validation,
// failing closed (ok=false) on unsupported schemes (e.g. file:, http:, yaml:),
// empty/malformed references, unclosed `${`, or cycle/depth overflow.
func resolveCollectorConfmapString(raw string, lookupEnv func(string) (string, bool)) (string, bool) {
	resolved, err := resolveCollectorEnvStringWithOptions(raw, lookupEnv, true)
	if err != nil {
		return "", false
	}
	return resolved, true
}

func resolveCollectorConfmapActionValue(raw any, lookupEnv func(string) (string, bool)) (any, bool) {
	v, isStr := raw.(string)
	if !isStr {
		return raw, true
	}
	resolved, ok := resolveCollectorConfmapString(v, lookupEnv)
	if !ok {
		return nil, false
	}
	if !isSingleStandaloneConfmapExpr(v) {
		return resolved, true
	}
	if resolved == "" {
		// Standalone unset or empty ${env:...} unmarshals as nil YAML; fail closed.
		return nil, false
	}
	var parsed any
	if err := yaml.Unmarshal([]byte(resolved), &parsed); err != nil {
		return nil, false
	}
	if parsed == nil || !isScalarAttrLiteral(parsed) {
		return nil, false
	}
	if strParsed, okStr := parsed.(string); okStr && strParsed != resolved {
		// Fail closed if YAML unmarshaling alters string content (e.g. quoted YAML scalars),
		// since confmap preserves raw yamlBytes verbatim when rawConf is string.
		return nil, false
	}
	return parsed, true
}

// collectorPipelineIdentityEffect classifies active pipeline processors for
// identity-key mutation, non-identity attribute modification, and deterministic
// pre-exporter attribute simulation using process environment lookups.
func collectorPipelineIdentityEffect(
	signal string,
	procIDs []string,
	procMap map[string]any,
	logNameAttr, insertIDAttr string,
) collectorPipelineIdentityImpact {
	return collectorPipelineIdentityEffectWithLookup(signal, procIDs, procMap, logNameAttr, insertIDAttr, os.LookupEnv)
}

func collectorPipelineIdentityEffectWithLookup(
	signal string,
	procIDs []string,
	procMap map[string]any,
	logNameAttr, insertIDAttr string,
	lookupEnv func(string) (string, bool),
) collectorPipelineIdentityImpact {
	if len(procIDs) == 0 {
		return collectorPipelineIdentityImpact{canSimulate: true}
	}
	recordIdentityAttrs := make([]string, 0, 1+len(benchLogNameAttrs)+len(benchInsertIDAttrs)+2)
	recordIdentityAttrs = append(recordIdentityAttrs, "service.name")
	recordIdentityAttrs = append(recordIdentityAttrs, benchLogNameAttrs...)
	recordIdentityAttrs = append(recordIdentityAttrs, benchInsertIDAttrs...)
	if logNameAttr != "" {
		recordIdentityAttrs = append(recordIdentityAttrs, logNameAttr)
	}
	if insertIDAttr != "" {
		recordIdentityAttrs = append(recordIdentityAttrs, insertIDAttr)
	}

	inspectAndCompileAction := func(scope string, action map[string]any, identityAttrs []string) (ops []collectorAttrOp, simOK bool, altersID bool) {
		rawActStr, ok := action["action"].(string)
		if !ok {
			return nil, false, true
		}
		actStr, ok := resolveCollectorConfmapString(rawActStr, lookupEnv)
		if !ok {
			return nil, false, true
		}
		act := strings.ToLower(strings.TrimSpace(actStr))
		switch act {
		case "delete", "insert", "update", "upsert", "hash", "convert":
		default:
			return nil, false, true
		}
		for k := range action {
			switch k {
			case "action", "key", "pattern", "value", "from_attribute", "from_context", "converted_type":
			default:
				return nil, false, true
			}
		}
		var (
			keyStr   string
			patStr   string
			compiled *regexp.Regexp
		)
		hasTarget := false
		if rawKey, hasKey := action["key"]; hasKey && rawKey != nil {
			k, ok := rawKey.(string)
			if !ok {
				return nil, false, true
			}
			resolvedKey, ok := resolveCollectorConfmapString(k, lookupEnv)
			if !ok {
				return nil, false, true
			}
			keyStr = resolvedKey
			if keyStr != "" {
				hasTarget = true
			}
			if slices.Contains(identityAttrs, keyStr) {
				return nil, false, true
			}
		}
		if rawPat, hasPat := action["pattern"]; hasPat && rawPat != nil {
			p, ok := rawPat.(string)
			if !ok {
				return nil, false, true
			}
			resolvedPat, ok := resolveCollectorConfmapString(p, lookupEnv)
			if !ok {
				return nil, false, true
			}
			re, err := regexp.Compile(resolvedPat)
			if err != nil {
				return nil, false, true
			}
			patStr = resolvedPat
			compiled = re
			if patStr != "" {
				hasTarget = true
			}
			for _, idKey := range identityAttrs {
				if re.MatchString(idKey) {
					return nil, false, true
				}
			}
		}
		if !hasTarget {
			return nil, false, true
		}

		hasFromAttr := action["from_attribute"] != nil
		hasFromCtx := action["from_context"] != nil
		hasConvType := action["converted_type"] != nil
		val, hasVal := action["value"]

		switch act {
		case "delete":
			if hasFromAttr || hasFromCtx || hasConvType || (hasVal && val != nil) {
				return nil, false, false
			}
			if keyStr != "" {
				ops = append(ops, collectorAttrOp{scope: scope, kind: "delete_key", key: keyStr})
			}
			if compiled != nil {
				ops = append(ops, collectorAttrOp{scope: scope, kind: "delete_pattern", pattern: compiled})
			}
			return ops, true, false
		case "insert", "update", "upsert":
			if keyStr == "" || compiled != nil || hasFromAttr || hasFromCtx || hasConvType || !hasVal {
				return nil, false, false
			}
			resolvedVal, valOK := resolveCollectorConfmapActionValue(val, lookupEnv)
			if !valOK || !isScalarAttrLiteral(resolvedVal) {
				return nil, false, false
			}
			return []collectorAttrOp{{
				scope: scope,
				kind:  act + "_literal",
				key:   keyStr,
				value: resolvedVal,
			}}, true, false
		default: // hash, convert
			return nil, false, false
		}
	}

	impact := collectorPipelineIdentityImpact{canSimulate: true}
	failClosed := collectorPipelineIdentityImpact{
		altersIdentityKeys:       true,
		modifiesNonIdentityAttrs: true,
		canSimulate:              false,
	}

	for _, id := range procIDs {
		switch {
		case id == "memory_limiter" || strings.HasPrefix(id, "memory_limiter/"):
			continue
		case id == "batch" || strings.HasPrefix(id, "batch/"):
			continue
		case id == "resource" || strings.HasPrefix(id, "resource/"):
			rawProcCfg, hasProcCfg := procMap[id]
			if !hasProcCfg || rawProcCfg == nil {
				continue
			}
			cfgMap, ok := rawProcCfg.(map[string]any)
			if !ok {
				return failClosed
			}
			hasFilter := false
			for k, v := range cfgMap {
				switch k {
				case "attributes":
				case "include", "exclude":
					if v != nil {
						hasFilter = true
					}
				default:
					return failClosed
				}
			}
			if hasFilter {
				impact.canSimulate = false
			}
			rawActions, hasActions := cfgMap["attributes"]
			if hasActions && rawActions != nil {
				actions, ok := rawActions.([]any)
				if !ok {
					return failClosed
				}
				if len(actions) > 0 {
					impact.modifiesNonIdentityAttrs = true
				}
				for _, item := range actions {
					actMap, ok := item.(map[string]any)
					if !ok {
						return failClosed
					}
					actOps, simOK, altersID := inspectAndCompileAction("resource", actMap, []string{"service.name"})
					if altersID {
						return failClosed
					}
					if !simOK {
						impact.canSimulate = false
					} else if impact.canSimulate {
						impact.ops = append(impact.ops, actOps...)
					}
				}
			}
		case id == "attributes" || strings.HasPrefix(id, "attributes/"):
			rawProcCfg, hasProcCfg := procMap[id]
			if !hasProcCfg || rawProcCfg == nil {
				continue
			}
			cfgMap, ok := rawProcCfg.(map[string]any)
			if !ok {
				return failClosed
			}
			hasFilter := false
			for k, v := range cfgMap {
				switch k {
				case "actions":
				case "include", "exclude":
					if v != nil {
						hasFilter = true
					}
				default:
					return failClosed
				}
			}
			if hasFilter {
				impact.canSimulate = false
			}
			rawActions, hasActions := cfgMap["actions"]
			if hasActions && rawActions != nil {
				actions, ok := rawActions.([]any)
				if !ok {
					return failClosed
				}
				if len(actions) > 0 {
					impact.modifiesNonIdentityAttrs = true
				}
				for _, item := range actions {
					actMap, ok := item.(map[string]any)
					if !ok {
						return failClosed
					}
					actOps, simOK, altersID := inspectAndCompileAction("record", actMap, recordIdentityAttrs)
					if altersID {
						return failClosed
					}
					if !simOK {
						impact.canSimulate = false
					} else if impact.canSimulate {
						impact.ops = append(impact.ops, actOps...)
					}
				}
			}
		case id == "transform" || strings.HasPrefix(id, "transform/"):
			if signal != "logs" {
				return failClosed
			}
			rawProcCfg, hasProcCfg := procMap[id]
			if !hasProcCfg || rawProcCfg == nil {
				continue
			}
			cfgMap, ok := rawProcCfg.(map[string]any)
			if !ok {
				return failClosed
			}
			for k := range cfgMap {
				if k != "error_mode" && k != "log_statements" {
					return failClosed
				}
			}
			rawGroups, hasGroups := cfgMap["log_statements"]
			if hasGroups && rawGroups != nil {
				groups, ok := rawGroups.([]any)
				if !ok {
					return failClosed
				}
				for _, g := range groups {
					gMap, ok := g.(map[string]any)
					if !ok {
						return failClosed
					}
					rawCtxStr, ok := gMap["context"].(string)
					if !ok {
						return failClosed
					}
					ctxStr, ok := resolveCollectorConfmapString(rawCtxStr, lookupEnv)
					if !ok {
						return failClosed
					}
					var (
						opScope       string
						scopeIdentity []string
					)
					switch strings.TrimSpace(ctxStr) {
					case "resource":
						opScope = "resource"
						scopeIdentity = []string{"service.name"}
					case "log":
						opScope = "record"
						scopeIdentity = recordIdentityAttrs
					default:
						return failClosed
					}
					for gk := range gMap {
						if gk != "context" && gk != "statements" && gk != "conditions" && gk != "error_mode" {
							return failClosed
						}
					}
					if rawConds, hasConds := gMap["conditions"]; hasConds && rawConds != nil {
						if condSlice, ok := rawConds.([]any); !ok || len(condSlice) > 0 {
							return failClosed
						}
					}
					var rawStmts []any
					if rawStmtsVal, hasStmts := gMap["statements"]; hasStmts && rawStmtsVal != nil {
						var stmtsOK bool
						rawStmts, stmtsOK = rawStmtsVal.([]any)
						if !stmtsOK {
							return failClosed
						}
					}
					if len(rawStmts) > 0 {
						impact.modifiesNonIdentityAttrs = true
					}
					for _, s := range rawStmts {
						rawStmtStr, ok := s.(string)
						if !ok {
							return failClosed
						}
						stmtStr, ok := resolveCollectorConfmapString(rawStmtStr, lookupEnv)
						if !ok {
							return failClosed
						}
						switch {
						case ottlDeleteMatchingKeysStmtPattern.MatchString(stmtStr):
							m := ottlDeleteMatchingKeysStmtPattern.FindStringSubmatch(stmtStr)
							pat, err := strconv.Unquote(m[1])
							if err != nil {
								return failClosed
							}
							re, err := regexp.Compile(pat)
							if err != nil {
								return failClosed
							}
							for _, idKey := range scopeIdentity {
								if re.MatchString(idKey) {
									return failClosed
								}
							}
							if impact.canSimulate {
								impact.ops = append(impact.ops, collectorAttrOp{
									scope:   opScope,
									kind:    "delete_pattern",
									pattern: re,
								})
							}
						case ottlDeleteKeyStmtPattern.MatchString(stmtStr):
							m := ottlDeleteKeyStmtPattern.FindStringSubmatch(stmtStr)
							key, err := strconv.Unquote(m[1])
							if err != nil || slices.Contains(scopeIdentity, key) {
								return failClosed
							}
							if impact.canSimulate {
								impact.ops = append(impact.ops, collectorAttrOp{
									scope: opScope,
									kind:  "delete_key",
									key:   key,
								})
							}
						case ottlSetAttrStmtPattern.MatchString(stmtStr):
							m := ottlSetAttrStmtPattern.FindStringSubmatch(stmtStr)
							key, err := strconv.Unquote(m[1])
							if err != nil || slices.Contains(scopeIdentity, key) {
								return failClosed
							}
							rhs := m[2]
							if strings.Contains(rhs, "set(") || strings.Contains(rhs, "delete_") || strings.Contains(rhs, "keep_") || strings.Contains(rhs, "replace_") || strings.Contains(rhs, ";") {
								return failClosed
							}
							scalar, litOK := parseOTTLAttrLiteral(rhs)
							if !litOK {
								impact.canSimulate = false
							} else if impact.canSimulate {
								impact.ops = append(impact.ops, collectorAttrOp{
									scope: opScope,
									kind:  "upsert_literal",
									key:   key,
									value: scalar,
								})
							}
						default:
							return failClosed
						}
					}
				}
			}
		default:
			return failClosed
		}
	}
	if !impact.canSimulate {
		impact.ops = nil
	}
	return impact
}

func validateCollectorPreflightConfig(cfg RunnerConfig, signal string) error {
	_, err := validateCollectorPreflightConfigWithMeta(cfg, signal)
	return err
}

func validateCollectorPreflightConfigWithMeta(cfg RunnerConfig, signal string) (collectorRewriteMeta, error) {
	var emptyMeta collectorRewriteMeta
	if strings.TrimSpace(cfg.CollectorBin) != "" {
		if _, err := resolveCollectorBinaryPath(cfg.CollectorBin); err != nil {
			return emptyMeta, err
		}
	}
	resolvedCfgPath := resolveCollectorConfigPath(cfg.CollectorConfig)
	rawYAML, err := readCollectorConfigFile(resolvedCfgPath)
	if err != nil {
		return emptyMeta, fmt.Errorf("reading collector config %q: %w", cfg.CollectorConfig, err)
	}
	rewrittenYAML, meta, err := rewriteCollectorLoopbackConfig(rawYAML, cfg, signal, collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: "preflight",
		useBQFake:   !cfg.CollectorAllowLive,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
		dryRun:      true,
	})
	if err != nil {
		return emptyMeta, err
	}

	var rawDoc any
	if err := yaml.Unmarshal(rewrittenYAML, &rawDoc); err != nil {
		return emptyMeta, fmt.Errorf("parsing rewritten collector YAML config: %w", err)
	}
	if err := rejectCollidingYAMLMapKeys(rawDoc, "rewritten collector YAML config", false); err != nil {
		return emptyMeta, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(rewrittenYAML, &doc); err != nil {
		return emptyMeta, fmt.Errorf("parsing rewritten collector YAML config: %w", err)
	}
	exportersMap, ok := doc["exporters"].(map[string]any)
	if !ok {
		return emptyMeta, errors.New("rewritten collector config missing exporters map")
	}
	diagExporterID := meta.exporterDiagnosticID()
	bqMap, ok := exportersMap[meta.activeExporterID].(map[string]any)
	if !ok {
		return emptyMeta, fmt.Errorf("rewritten collector exporter %q is not a map", diagExporterID)
	}

	bqForDecode := make(map[string]any, len(bqMap))
	for k, v := range bqMap {
		// Credentials are validated and stored into meta.effectiveCredentials by
		// rewriteBigQueryExporterMapWithLookup; excluding them (and live endpoints,
		// which are already unmarshaled into meta.effectiveEndpoint) guarantees
		// secret paths, inline JSON, and admin_url userinfo/queries never appear
		// in confmap decode errors.
		if k == "credentials" || (cfg.CollectorAllowLive && k == "endpoint") {
			continue
		}
		bqForDecode[k] = v
	}

	lookupEnv := collectorEnvLookup(cfg.MaxProcs)
	bqNilPaths := make(map[string]struct{})
	resolvedBQAny, resErr := resolveCollectorEnvYAMLValueTracked(bqForDecode, "exporters."+diagExporterID, lookupEnv, true, bqNilPaths)
	if resErr != nil {
		return emptyMeta, resErr
	}
	sqNullSizers := meta.sqConfmapNullSizers.merge(extractSQNullSizers(bqNilPaths, "exporters."+diagExporterID+"."))
	resolvedBQRaw, normErr := normalizeNestedMapsToStringKeys(resolvedBQAny)
	if normErr != nil {
		return emptyMeta, normErr
	}
	resolvedBQMap, ok := resolvedBQRaw.(map[string]any)
	if !ok || resolvedBQMap == nil {
		return emptyMeta, fmt.Errorf("resolved collector exporter %q is not a map", diagExporterID)
	}
	if _, stErr := normalizeSendingQueueStorageWithConfmap(bqForDecode["sending_queue"], resolvedBQMap["sending_queue"], diagExporterID, meta.activeExporterBodyEnvSourced, lookupEnv); stErr != nil {
		return emptyMeta, stErr
	}

	expCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
	if !ok {
		return emptyMeta, errors.New("unexpected exporter config type")
	}
	if err := confmap.NewFromStringMap(resolvedBQMap).Unmarshal(expCfg); err != nil {
		return emptyMeta, fmt.Errorf("decoding collector exporter %q config: %w", diagExporterID, scrubInterpolatedErrorWithScopeAndForceLookup(nil, bqForDecode, resolvedBQMap, err, meta.activeExporterBodyEnvSourced, lookupEnv))
	}
	if strings.TrimSpace(expCfg.Routing.FromResourceAttribute) != "" || len(expCfg.Routing.AllowedDestinations) > 0 {
		return emptyMeta, fmt.Errorf("collector exporter %q configures dynamic routing (routing.from_resource_attribute / routing.allowed_destinations), which testbench collector mode does not support because it only rewrites static project/dataset destinations", diagExporterID)
	}
	applyConfmapNullSizersToQueue(&expCfg.QueueSettings, resolvedBQMap["sending_queue"], sqNullSizers)
	rawWriteMap, _ := bqForDecode["write"].(map[string]any)
	if err := validateCollectorWriteLimits(expCfg.Write, inspectCollectorWriteInterpMaskWithForce(rawWriteMap, meta.activeExporterBodyEnvSourced)); err != nil {
		return emptyMeta, fmt.Errorf("validating collector exporter %q write config: %w", diagExporterID, err)
	}

	// Preserve all rewritten YAML fields (QueueSettings, merged Redaction.BlockedValuePatterns,
	// Offload, AutoCreate, Quarantine, Write, TimeoutSettings, BackOffConfig) so preflight
	// validates the exact effective config loaded by the Collector child process.
	if cfg.OffloadDir != "" && (signal == "traces" || signal == "logs") {
		expCfg.Redaction.Enabled = false
	}
	if !cfg.CollectorAllowLive {
		expCfg.Credentials = bigqueryexporter.CredentialsConfig{}
		if expCfg.TimeoutSettings.Timeout > 0 {
			expCfg.TimeoutSettings.Timeout = 10 * time.Second
		}
	} else {
		expCfg.Endpoint = meta.effectiveEndpoint
		expCfg.Credentials = meta.effectiveCredentials
		if expCfg.TimeoutSettings.Timeout > 0 {
			expCfg.TimeoutSettings.Timeout = 30 * time.Second
		}
	}
	if cfg.CallTimeout > 0 && expCfg.TimeoutSettings.Timeout > 0 {
		expCfg.TimeoutSettings.Timeout = cfg.CallTimeout
	}
	if err := confmap.Validate(expCfg); err != nil {
		rawForValidateScrub := bqForDecode
		resolvedForValidateScrub := resolvedBQMap
		if cfg.CollectorAllowLive {
			if rawEndpoint, hasEndpoint := bqMap["endpoint"]; hasEndpoint && rawEndpoint != nil {
				if resolvedEPAny, epResErr := resolveCollectorEnvYAMLValueWithOptions(rawEndpoint, "exporters."+diagExporterID+".endpoint", lookupEnv, true); epResErr == nil {
					if normEP, epNormErr := normalizeNestedMapsToStringKeys(resolvedEPAny); epNormErr == nil {
						rawForValidateScrub = maps.Clone(bqForDecode)
						rawForValidateScrub["endpoint"] = rawEndpoint
						resolvedForValidateScrub = maps.Clone(resolvedBQMap)
						resolvedForValidateScrub["endpoint"] = normEP
					}
				}
			}
		}
		return emptyMeta, fmt.Errorf("validating exporter config: %w", scrubInterpolatedErrorWithScopeAndForceLookup(nil, rawForValidateScrub, resolvedForValidateScrub, err, meta.activeExporterBodyEnvSourced, lookupEnv))
	}
	meta.effectiveLocation = strings.TrimSpace(expCfg.Location)
	meta.effectiveKMSKeyName = strings.TrimSpace(expCfg.KMSKeyName)
	meta.effectiveLabels = maps.Clone(expCfg.Labels)
	meta.effectiveLimits = expCfg.Limits
	meta.effectiveOffloadConfig = expCfg.Offload
	meta.effectiveQuarantineEnabled = expCfg.Quarantine.Enabled
	meta.effectiveQuarantineTable = strings.TrimSpace(expCfg.Quarantine.Table)
	if meta.effectiveQuarantineTable == "" {
		meta.effectiveQuarantineTable = "otel_quarantine"
	}
	if strings.TrimSpace(cfg.FaultSchedule) != "" {
		sched, sErr := ParseFaultSchedule(cfg.FaultSchedule)
		if sErr != nil {
			return emptyMeta, fmt.Errorf("invalid fault_schedule %q: %w", cfg.FaultSchedule, sErr)
		}
		if sched.HasKind(FaultKindCollectorRestart) && !meta.hasPersistentSendingQueueStorage {
			return emptyMeta, fmt.Errorf(
				"fault_schedule includes collector_restart, which requires persistent sending_queue.storage (file_storage*) enabled on collector exporter %q and in service.extensions",
				diagExporterID,
			)
		}
	}
	provisionsDedupView := (cfg.CollectorAllowLive && cfg.EphemeralDataset) || expCfg.AutoCreate.Tables || expCfg.AutoCreate.CompanionViews
	meta.destinationTables = buildCollectorEphemeralTableSpecs(signal, diagExporterID, provisionsDedupView, expCfg)
	if cfg.EphemeralDataset && cfg.CollectorAllowLive && meta.effectiveEndpoint.WithoutAuthentication {
		meta.ephemeralTables = meta.destinationTables
	}
	return meta, nil
}

func parseCollectorDurationOrZero(raw string) time.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0
	}
	return d
}

func mergeCollectorLabels(base, override map[string]string) map[string]string {
	if len(base) == 0 && len(override) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(override))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range override {
		out[k] = v
	}
	return out
}

func collectorEffectiveKMSKey(expCfg *bigqueryexporter.Config, override string) string {
	if override != "" {
		return override
	}
	return expCfg.KMSKeyName
}
