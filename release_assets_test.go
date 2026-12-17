// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/confmap"
	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func TestMetadataYAMLDeclaresGoleakIgnoreMatchingGeneratedPackageTest(t *testing.T) {
	var meta struct {
		Tests struct {
			SkipLifecycle bool `yaml:"skip_lifecycle"`
			Goleak        struct {
				Ignore struct {
					Top []string `yaml:"top"`
					Any []string `yaml:"any"`
				} `yaml:"ignore"`
			} `yaml:"goleak"`
		} `yaml:"tests"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, "metadata.yaml")), &meta); err != nil {
		t.Fatalf("unmarshaling metadata.yaml: %v", err)
	}
	if meta.Tests.SkipLifecycle {
		t.Error("metadata.yaml sets tests.skip_lifecycle: true; want false so mdatagen generates TestComponentLifecycle")
	}
	const wantOpenCensusTop = "go.opencensus.io/stats/view.(*worker).start"
	if !slices.Contains(meta.Tests.Goleak.Ignore.Top, wantOpenCensusTop) {
		t.Errorf("metadata.yaml tests.goleak.ignore.top = %v, want %q", meta.Tests.Goleak.Ignore.Top, wantOpenCensusTop)
	}
	const wantManagedWriterAny = "cloud.google.com/go/bigquery/storage/managedwriter.(*connection).getStream.func1"
	if !slices.Contains(meta.Tests.Goleak.Ignore.Any, wantManagedWriterAny) {
		t.Errorf("metadata.yaml tests.goleak.ignore.any = %v, want %q", meta.Tests.Goleak.Ignore.Any, wantManagedWriterAny)
	}

	genTest := testsupport.ReadRepoText(t, "generated_package_test.go")
	if !strings.Contains(genTest, `goleak.IgnoreTopFunction("`+wantOpenCensusTop+`")`) {
		t.Errorf("generated_package_test.go missing IgnoreTopFunction(%q)", wantOpenCensusTop)
	}
	if !strings.Contains(genTest, "integrationGoleakOptions()...") {
		t.Error("generated_package_test.go must chain integrationGoleakOptions() for build-tag-isolated unit and live integration runs")
	}

	wantIgnoreAnyCall := `goleak.IgnoreAnyFunction("` + wantManagedWriterAny + `")`
	for _, path := range []string{"goleak_options_unit_test.go", "goleak_options_integration_test.go"} {
		src := testsupport.ReadRepoText(t, path)
		if !strings.Contains(src, "func integrationGoleakOptions()") {
			t.Errorf("%s missing func integrationGoleakOptions()", path)
		}
		if !strings.Contains(src, wantIgnoreAnyCall) {
			t.Errorf("%s missing %s (must stay in sync with metadata.yaml)", path, wantIgnoreAnyCall)
		}
	}

	genComp := testsupport.ReadRepoText(t, "generated_component_test.go")
	if !strings.Contains(genComp, "func TestComponentLifecycle(") {
		t.Error("generated_component_test.go missing func TestComponentLifecycle(")
	}
}

func TestMetadataYAMLDeclaresOfflineLifecycleConfig(t *testing.T) {
	var meta struct {
		Tests struct {
			Config map[string]any `yaml:"config"`
		} `yaml:"tests"`
	}
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, "metadata.yaml")), &meta); err != nil {
		t.Fatalf("unmarshaling metadata.yaml: %v", err)
	}
	if len(meta.Tests.Config) == 0 {
		t.Fatal("metadata.yaml tests.config is empty")
	}
	raw := NewFactory().CreateDefaultConfig()
	if err := confmap.NewFromStringMap(meta.Tests.Config).Unmarshal(raw); err != nil {
		t.Fatalf("unmarshaling metadata.yaml tests.config: %v", err)
	}
	if err := confmap.Validate(raw); err != nil {
		t.Fatalf("validating metadata.yaml tests.config: %v", err)
	}
	cfg, ok := raw.(*Config)
	if !ok {
		t.Fatalf("unexpected config type %T", raw)
	}
	if cfg.Endpoint.URL == "" || !isLoopback(cfg.Endpoint.URL) {
		t.Errorf("metadata.yaml tests.config.endpoint.url = %q; want non-empty loopback address", cfg.Endpoint.URL)
	}
	if !cfg.Endpoint.Insecure {
		t.Error("metadata.yaml tests.config.endpoint.insecure = false; want true for offline lifecycle test")
	}
	if !cfg.Endpoint.WithoutAuthentication {
		t.Error("metadata.yaml tests.config.endpoint.without_authentication = false; want true for offline lifecycle test")
	}
	if cfg.BackOffConfig.Enabled {
		t.Error("metadata.yaml tests.config.retry_on_failure.enabled = true; want false so offline lifecycle test fails fast")
	}
	timeoutStr, _ := meta.Tests.Config["timeout"].(string)
	if timeoutStr == "" {
		t.Error("metadata.yaml tests.config.timeout is not explicitly declared; want duration in (0, 5s]")
	}
	if cfg.TimeoutSettings.Timeout <= 0 || cfg.TimeoutSettings.Timeout > 5*time.Second {
		t.Errorf("metadata.yaml tests.config.timeout = %v; want duration in (0, 5s]", cfg.TimeoutSettings.Timeout)
	}
}
