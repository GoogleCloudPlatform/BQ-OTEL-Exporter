# Contrib donation: staged pull requests 1 and 2

Status: draft. Nothing on this page has been filed upstream. Filing, finding a
sponsor, and presenting to the Collector SIG are human steps, tracked in
[outreach-and-governance.md](outreach-and-governance.md).

This page stages the first two pull requests that donate this exporter to
[opentelemetry-collector-contrib](https://github.com/open-telemetry/opentelemetry-collector-contrib)
as `exporter/bigqueryexporter`. The split follows the donation steps in
contrib's `docs/new-components.md` (lines 187-225):

| Pull request | Content | Stability | Staged in |
| --- | --- | --- | --- |
| 1 | Structure: README, configuration, factory, and metadata. Creating an exporter returns an error. | development | this page |
| 2 | Implementation: the create functions delegate to this library at `v0.2.0`. | development | this page |
| 3 | Alpha promotion, `contrib` in `status.distributions`, and the `cmd/otelcontribcol` builder config. | alpha | [contrib-alpha-and-releases.md](contrib-alpha-and-releases.md) |

The donation issue must be accepted before pull request 1 is opened. It is
drafted in [new-component-issue-draft.md](new-component-issue-draft.md).

## Pinned references

The contrib files cited in `docs/upstream` are at commit
[`12e6ffebc669eb1ff62351328dc39b0fd1816791`](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/12e6ffebc669eb1ff62351328dc39b0fd1816791),
unless a citation says otherwise. `Makefile:681` is line 681 of the root
`Makefile` at that commit. Line numbers and generated lists drift, so re-pin
before filing.

## Before pull request 1 is opened

1. The library tag `v0.2.0` exists. Every staged `go.mod` requires
   `github.com/GoogleCloudPlatform/BQ-OTEL-Exporter v0.2.0`, so no contrib gate
   can resolve the module until the tag is pushed.
2. The [go directive decision](#the-go-directive-decision) is made before
   that tag.
3. The donation issue is accepted and has a sponsor. Its number replaces
   `<donation-issue>` in the changelog entries; `chloggen validate` rejects
   the placeholder.
4. A confirmed GitHub handle replaces `<sponsor>` in `metadata.yaml`
   (`haiyuan-eng-google` and `schan1031` are already confirmed).
   `contribcheck.PendingCodeowners` lists the placeholders that remain.
5. The collector module versions in the staged `go.mod` files are aligned with
   the checkout (see [Risks](#risks)).
6. Before opening pull request 2, re-pin the staged wrapper `go.mod` to the
   `v0.4.0`+ library release tag so the wrapped module emits every instrument
   declared in the synced `telemetry:` block below (including
   `exporter_bigquery_transform_duration`, added after `v0.2.0`).

## Design of the wrapper

- **The configuration is a type alias.** `type Config = bqotel.Config` keeps
  every key, default, and validation rule in one place, the library. In an
  author-reported scratch run (2026-10-25, outside CI), a local struct that
  embedded the library configuration with `mapstructure:",squash"` failed the
  test that mdatagen v0.164.0 generates, with
  `exporter default config must define sending_queue`.
- **metadata.yaml declares the sending queue default.**
  `sending_queue.support: has_overrides` with `num_consumers: 8` and batching
  off matches the library default: `createDefaultConfig` in this repository's
  `factory.go` assigns `metadata.NewDefaultSendingQueueConfig()`, keeping
  `num_consumers: 8` aligned with `defaultMaxInflightRequests` and batching
  off. The wrapper's `createDefaultConfig` also assigns
  `metadata.NewDefaultSendingQueueConfig()`. In an author-reported scratch run
  (2026-10-25, outside CI), the generated `TestComponentDefaultQueueBatchSender`
  failed with the queue-batch feature gate enabled until it did.
- **Pull request 1 refuses to create exporters.** Every create function
  returns `errNotImplemented`, so a pipeline that names the exporter fails at
  startup instead of accepting telemetry and dropping it.
  `tests.skip_shutdown: true` keeps mdatagen from generating
  `TestComponentLifecycle`, whose subtests create each exporter and require no
  error. Pull request 2 removes the setting.
- **Pull request 2 enables the generated lifecycle test offline.** Pull request
  1 sets `tests.skip_lifecycle: true` alongside `tests.skip_shutdown: true`
  because its create functions return `errNotImplemented`. Pull request 2
  removes both settings and points `tests.config` at an offline loopback
  endpoint (`127.0.0.1:1`, `insecure: true`, `without_authentication: true`,
  `retry_on_failure.enabled: false`, `timeout: 500ms`) so
  `TestComponentLifecycle` exercises `Start`, export, and `Shutdown` without
  Google Cloud credentials or network access.
- **goleak ignores the opencensus stats worker and managedwriter's 20 s close grace timer.**
  Every staged PR ignores `go.opencensus.io/stats/view.(*worker).start` under
  `tests.goleak.ignore.top`, matching `exporter/googlecloudexporter` (an
  author-reported scratch run on 2026-10-25 outside CI failed goleak without
  it). Starting in pull request 2, when `TestComponentLifecycle` opens a
  `managedwriter` connection against the loopback endpoint, `tests.goleak.ignore.any`
  also ignores `cloud.google.com/go/bigquery/storage/managedwriter.(*connection).getStream.func1`,
  which cancels the connection's prior context after a fixed 20 s grace period
  even on first open and exits on its own.
- **`//go:generate make mdatagen` is in `doc.go`**, as in the `doc.go` example
  in `docs/new-components.md` (lines 174-183). `check-stability-mod`
  (Makefile.Common:310) looks for that string in a component's Go files, and
  the `mdatagen` target runs `$(MDATAGEN) $(MDATAGEN_METADATA_YAML)`
  (Makefile.Common:294-295, with `MDATAGEN_METADATA_YAML?= metadata.yaml` at
  line 291).

## The go directive decision

The staged `go.mod` files declare `go 1.26.0`. That is the go directive of the
contrib root `go.mod` and of `exporter/googlecloudexporter/go.mod`. The gotidy
recipe passes the root directive to `go mod tidy -compat` (Makefile:181, with
`GO_COMPAT_VERSION` at Makefile.Common:20).

This library's `go.mod` declares `go 1.26.0`, matching the contrib root go
directive, so `go mod tidy -compat=1.26.0` leaves the staged `go.mod` unchanged.
The `toolchain go1.27.5` line stays in the library's `go.mod` so that local
builds and CI use the patched Go release that `example/Dockerfile` and the
release workflow pin; contrib's `gotidy` recipe runs `go get toolchain@none`,
which removes the line from the staged `go.mod`. Before this change, the library
declared `go 1.26.5` with `toolchain go1.27.3`; lowering the go directive to
1.26.0 kept every direct requirement, and `go mod tidy` and `go build ./...`
both passed (Go 1.26.8).

## How the staged files are checked

[`tools/internal/contribcheck`](../../tools/internal/contribcheck) reads the staged files
from this page and from
[contrib-alpha-and-releases.md](contrib-alpha-and-releases.md). A staged file
is a marker line directly followed by a fenced block that holds the whole
file. A README, which contains fenced blocks itself, is staged in a
four-backtick fence. The marker looks like this:

```text
<!-- contribcheck:file pr=1 path=exporter/bigqueryexporter/doc.go -->
```

`go test ./tools/internal/contribcheck/` rebuilds the component directory that each
pull request leaves behind, where a later pull request replaces files of an
earlier one, and checks that:

- the ten files of pull request 1 exist, and each pull request stages exactly
  the files listed on these pages;
- each Go file that is not generated starts with the two-line OpenTelemetry
  license header and a blank line, and each one that is not a test has an
  import comment;
- the package root exports one function, `NewFactory() exporter.Factory`, and
  `doc.go` holds the only `//go:generate` directive;
- `go.mod` declares the contrib module path and `go 1.26.0`, requires the
  library at `v0.2.0`, and has no `toolchain` or `replace` line;
- the Makefile is `include ../../Makefile.Common` and the README starts with
  the mdatagen status section;
- `metadata.yaml` has the expected stability and distributions, three or more
  codeowners, the sending queue overrides, and the test settings above;
- pull request 3 changes `metadata.yaml` only in `status.stability` and
  `status.distributions`;
- every `exporters.bigquery` example in the staged READMEs decodes into this
  library's configuration and passes `confmap.Validate`;
- the gate table below matches `contribcheck.Gates`.

With `CONTRIBCHECK_MDATAGEN` set to an mdatagen binary, the test also runs it
on each tree. It checks that mdatagen leaves each staged README unchanged,
writes the expected stability levels, and that the checks above still pass on
the generated files.

These checks are preconditions of the contrib gates. A precondition that holds
here is not a gate that passed: the gates run only in a contrib checkout.

### Files the pull requests carry but this page does not stage

In an author-reported scratch run (2026-10-25, outside CI), mdatagen v0.164.0
wrote `documentation.md`, `generated_component_test.go`,
`generated_package_test.go`, `internal/metadata/generated_status.go`, and the
README status section. The gotidy recipe deletes and rewrites `go.sum`. Commit
what the tools write in the checkout instead of copying generated files from
here.

## Pull request 1: component structure

Suggested title: `[exporter/bigquery] Add the BigQuery exporter skeleton`

Description draft:

> Adds the structure of the BigQuery exporter, accepted in
> #&lt;donation-issue&gt;: the configuration, the factory, and the metadata at
> `development` stability. The configuration is the configuration of the
> [BQ-OTEL-Exporter](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter)
> library, which holds the implementation. In this pull request, creating an
> exporter returns an error, so a pipeline that names it fails at startup.
> The next pull request adds the export path.

### Files

<!-- contribcheck:file pr=1 path=exporter/bigqueryexporter/doc.go -->
```go
// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:generate make mdatagen

// Package bigqueryexporter exports OTLP traces, logs, and metrics to BigQuery
// tables through the BigQuery Storage Write API.
package bigqueryexporter // import "github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter"
```

<!-- contribcheck:file pr=1 path=exporter/bigqueryexporter/metadata.yaml -->
```yaml
type: bigquery
display_name: BigQuery Exporter

status:
  class: exporter
  stability:
    development: [traces, logs, metrics]
  distributions: []
  codeowners:
    active: [haiyuan-eng-google, <sponsor>, schan1031]

sending_queue:
  support: has_overrides
  rationale: >-
    Consumer concurrency matches the in-flight request window of the BigQuery
    Storage Write API client; more consumers only add export attempts that
    wait on that window. Batching stays off, which is also the wrapped
    library's default while the pkg.exporterhelper.queueBatchEnabled feature
    gate is disabled.
  overrides:
    enabled: true
    num_consumers: 8
    batch:
      enabled: false

tests:
  config:
    project: my-project
    dataset: otel
  # Every create function returns errNotImplemented until the export path lands
  # in pull request 2, so lifecycle tests are skipped here and enabled offline there.
  skip_lifecycle: true
  # The export path is not part of this component version, so every create
  # function returns an error on purpose.
  skip_shutdown: true
  goleak:
    ignore:
      top:
        # The BigQuery Storage Write API client links opencensus, whose stats
        # view worker starts at package init and runs for the process lifetime.
        - "go.opencensus.io/stats/view.(*worker).start"
```

<!-- contribcheck:file pr=1 path=exporter/bigqueryexporter/Makefile -->
```makefile
include ../../Makefile.Common
```

<!-- contribcheck:file pr=1 path=exporter/bigqueryexporter/go.mod -->
```text
module github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter

go 1.26.0

require (
	github.com/GoogleCloudPlatform/BQ-OTEL-Exporter v0.2.0
	github.com/stretchr/testify v1.12.1
	go.opentelemetry.io/collector/component v1.73.0
	go.opentelemetry.io/collector/component/componenttest v0.167.0
	go.opentelemetry.io/collector/config/configoptional v1.73.0
	go.opentelemetry.io/collector/confmap v1.73.0
	go.opentelemetry.io/collector/exporter v1.73.0
	go.opentelemetry.io/collector/exporter/exporterhelper v0.167.0
	go.opentelemetry.io/collector/exporter/exportertest v0.167.0
	go.opentelemetry.io/collector/featuregate v1.73.0
	go.uber.org/goleak v1.3.0
)
```

<!-- contribcheck:file pr=1 path=exporter/bigqueryexporter/config.go -->
```go
// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter // import "github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter"

import (
	bqotel "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

// Config defines the configuration of the BigQuery exporter.
//
// It is the configuration type of the library this component wraps, so every
// key, default, and validation rule is defined once, in that library. That
// includes the standard exporterhelper settings: timeout, sending_queue, and
// retry_on_failure.
type Config = bqotel.Config
```

<!-- contribcheck:file pr=1 path=exporter/bigqueryexporter/config_test.go -->
```go
// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/confmap/confmaptest"

	"github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter/internal/metadata"
)

func TestLoadConfig(t *testing.T) {
	cm, err := confmaptest.LoadConf(filepath.Join("testdata", "config.yaml"))
	require.NoError(t, err)

	tests := []struct {
		id          component.ID
		expected    component.Config
		errContains string
	}{
		{
			id: component.NewID(metadata.Type),
			expected: func() component.Config {
				cfg := createDefaultConfig().(*Config)
				cfg.Project = "my-project"
				cfg.Dataset = "otel"
				return cfg
			}(),
		},
		{
			id: component.NewIDWithName(metadata.Type, "customname"),
			expected: func() component.Config {
				cfg := createDefaultConfig().(*Config)
				cfg.Project = "my-project"
				cfg.Dataset = "otel_custom"
				cfg.TimeoutSettings.Timeout = 20 * time.Second
				cfg.Traces.Table = "spans"
				cfg.Logs.Table = "logs"
				cfg.Metrics.Table = "metrics"
				return cfg
			}(),
		},
		{
			id:          component.NewIDWithName(metadata.Type, "missing_dataset"),
			errContains: "dataset must be specified",
		},
	}

	for _, tt := range tests {
		t.Run(tt.id.String(), func(t *testing.T) {
			cfg := createDefaultConfig()
			sub, err := cm.Sub(tt.id.String())
			require.NoError(t, err)
			require.NoError(t, sub.Unmarshal(cfg))

			if tt.errContains != "" {
				assert.ErrorContains(t, confmap.Validate(cfg), tt.errContains)
				return
			}
			require.NoError(t, confmap.Validate(cfg))
			assert.Equal(t, tt.expected, cfg)
		})
	}
}

// Project and dataset have no safe default, so the default configuration must
// fail validation instead of guessing a destination.
func TestDefaultConfigRequiresDestination(t *testing.T) {
	err := confmap.Validate(createDefaultConfig())
	assert.ErrorContains(t, err, "project must be specified")
	assert.ErrorContains(t, err, "dataset must be specified")
}
```

<!-- contribcheck:file pr=1 path=exporter/bigqueryexporter/factory.go -->
```go
// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter // import "github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter"

import (
	"context"
	"errors"

	bqotel "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/exporter"

	"github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter/internal/metadata"
)

// errNotImplemented is what every create function returns until the export
// path is added. Refusing to build an exporter is deliberate: a skeleton that
// accepted telemetry and discarded it would lose data without telling anyone.
var errNotImplemented = errors.New("the bigquery exporter cannot export yet: this component version has no export path")

// NewFactory creates a factory for the BigQuery exporter.
func NewFactory() exporter.Factory {
	return exporter.NewFactory(
		metadata.Type,
		createDefaultConfig,
		exporter.WithTraces(createTracesExporter, metadata.TracesStability),
		exporter.WithLogs(createLogsExporter, metadata.LogsStability),
		exporter.WithMetrics(createMetricsExporter, metadata.MetricsStability),
	)
}

// createDefaultConfig returns the wrapped library's defaults with the sending
// queue default that metadata.yaml declares.
func createDefaultConfig() component.Config {
	cfg := bqotel.NewFactory().CreateDefaultConfig().(*Config)
	cfg.QueueSettings = metadata.NewDefaultSendingQueueConfig()
	return cfg
}

func createTracesExporter(context.Context, exporter.Settings, component.Config) (exporter.Traces, error) {
	return nil, errNotImplemented
}

func createLogsExporter(context.Context, exporter.Settings, component.Config) (exporter.Logs, error) {
	return nil, errNotImplemented
}

func createMetricsExporter(context.Context, exporter.Settings, component.Config) (exporter.Metrics, error) {
	return nil, errNotImplemented
}
```

<!-- contribcheck:file pr=1 path=exporter/bigqueryexporter/factory_test.go -->
```go
// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/exporter/exportertest"

	"github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter/internal/metadata"
)

func TestCreateDefaultConfig(t *testing.T) {
	cfg := NewFactory().CreateDefaultConfig()
	require.NotNil(t, cfg)
	assert.NoError(t, componenttest.CheckConfigStruct(cfg))
	assert.Equal(t, metadata.NewDefaultSendingQueueConfig(), cfg.(*Config).QueueSettings)
}

func TestCreateExportersIsRefused(t *testing.T) {
	factory := NewFactory()
	cfg := factory.CreateDefaultConfig().(*Config)
	cfg.Project = "my-project"
	cfg.Dataset = "otel"
	set := exportertest.NewNopSettings(metadata.Type)

	_, err := factory.CreateTraces(t.Context(), set, cfg)
	assert.ErrorIs(t, err, errNotImplemented)
	_, err = factory.CreateLogs(t.Context(), set, cfg)
	assert.ErrorIs(t, err, errNotImplemented)
	_, err = factory.CreateMetrics(t.Context(), set, cfg)
	assert.ErrorIs(t, err, errNotImplemented)
}
```

<!-- contribcheck:file pr=1 path=exporter/bigqueryexporter/README.md -->
````markdown
<!-- status autogenerated section -->
# BigQuery Exporter
| Status        |           |
| ------------- |-----------|
| Stability     | [development]: traces, logs, metrics   |
| Distributions | [] |
| Issues        | [![Open issues](https://img.shields.io/github/issues-search/open-telemetry/opentelemetry-collector-contrib?query=is%3Aissue%20is%3Aopen%20label%3Aexporter%2Fbigquery%20&label=open&color=orange&logo=opentelemetry)](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues?q=is%3Aopen+is%3Aissue+label%3Aexporter%2Fbigquery) [![Closed issues](https://img.shields.io/github/issues-search/open-telemetry/opentelemetry-collector-contrib?query=is%3Aissue%20is%3Aclosed%20label%3Aexporter%2Fbigquery%20&label=closed&color=blue&logo=opentelemetry)](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues?q=is%3Aclosed+is%3Aissue+label%3Aexporter%2Fbigquery) |
| Code coverage | [![codecov](https://codecov.io/github/open-telemetry/opentelemetry-collector-contrib/graph/main/badge.svg?component=exporter_bigquery)](https://app.codecov.io/gh/open-telemetry/opentelemetry-collector-contrib/tree/main/?components%5B0%5D=exporter_bigquery&displayType=list) |
| [Code Owners](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/CONTRIBUTING.md#becoming-a-code-owner)    | [@haiyuan-eng-google](https://www.github.com/haiyuan-eng-google), [@<sponsor>](https://www.github.com/<sponsor>), [@schan1031](https://www.github.com/schan1031) |

[development]: https://github.com/open-telemetry/opentelemetry-collector/blob/main/docs/component-stability.md#development
<!-- end autogenerated section -->

The BigQuery exporter writes OTLP traces, logs, and metrics to BigQuery tables
through the [BigQuery Storage Write API](https://cloud.google.com/bigquery/docs/write-api).
Each signal goes to its own table with a documented, versioned schema, so the
data can be queried with SQL without a Cloud Logging sink, a Pub/Sub and
Dataflow pipeline, or batch file loads in between.

This component wraps the
[github.com/GoogleCloudPlatform/BQ-OTEL-Exporter](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter)
library, which holds the implementation, the table schema contract, and their
tests. The configuration is the library's configuration.

> This version of the component registers the factory and the configuration
> only. Creating an exporter returns an error, so a pipeline that uses it fails
> at startup instead of discarding telemetry.

## Configuration

`project` and `dataset` are required; there is no default destination.

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
```

Each signal has its own table. The names default to `otel_spans`, `otel_logs`,
and `otel_metrics`:

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    traces:
      table: otel_spans
    logs:
      table: otel_logs
    metrics:
      table: otel_metrics
```

The exporter also accepts the standard `timeout`, `sending_queue`, and
`retry_on_failure` settings. The sending queue defaults to 8 consumers, the
in-flight request window of the Storage Write API client, with batching off.

### Common Google Cloud setups

**Application Default Credentials (ADC) or GKE Workload Identity** (omit `credentials`):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
```

**Service account impersonation** (`credentials.impersonate_service_account`):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    credentials:
      impersonate_service_account: otel-writer@my-project.iam.gserviceaccount.com
```

**Automatic dataset, table, and view creation** (`location` is required when `auto_create.dataset` is `true`; pre-create tables and leave `auto_create` off in production):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    location: US
    auto_create:
      dataset: true
      tables: true
      companion_views: true
```

**Quarantine table for permanently rejected rows** (`quarantine`):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    quarantine:
      enabled: true
      table: otel_quarantine
      partition_expiration_days: 30
```

**Cloud Storage payload offload** (`offload.bucket` is the bare bucket name without `gs://` or path separators):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    offload:
      enabled: true
      bucket: my-otel-payloads
      prefix: bigquery-offload
```

The full option reference covers credentials, dataset and table creation,
write tuning, structural limits, quarantine, payload offload to Cloud Storage,
and redaction. See the
[library README](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.2.0/README.md#configuration),
the [configuration inventory](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.2.0/docs/config-inventory.md)
(stability levels and defaults), and the
[migration guide](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.2.0/docs/migration.md)
(deprecation rules and schema versions).

## Delivery semantics

Delivery is at least once. The exporter appends to the Storage Write API
default stream, so a retried append can store the same record twice. The
library documents the read-time deduplication views for that case.

## Known limitations and misuse

- **At-least-once delivery and `_dedup` views.** Appends go through Storage Write API default streams (`AppendRows`), so retried appends or uncertain acknowledgements can leave duplicate rows in `otel_spans`, `otel_logs`, or `otel_metrics`. Read the companion `_dedup` views (`otel_spans_dedup`, `otel_logs_dedup`, `otel_metrics_dedup`) whenever query correctness requires deduplicated rows, rather than scanning the raw base tables directly.
- **Persistent-queue crash replays.** When `sending_queue.storage` replays unacknowledged batches after a Collector crash or unclean shutdown, duplicates can exceed the in-process uncertain-ack duplicate bound because batches already committed on BigQuery may be re-read before the queue cursor advances.
- **Structural rejections drop rows unless quarantine is enabled.** Rows rejected by `limits.*` bounds or server row validation are dropped and counted via `rejected_rows` unless `quarantine.enabled: true` is set to write permanent failures to `quarantine.table` (best-effort within `quarantine.timeout`).
- **Storage Write API quotas and `write.stream_pool_size`.** `write.stream_pool_size` (`1..16`, default `1`) opens `N` default-stream writers per destination signal table (`otel_spans`, `otel_logs`, `otel_metrics`), plus a separate client and stream for `quarantine.table` when quarantine is enabled. Higher stream pool counts and multi-signal pipelines multiply concurrent `AppendRows` streams and connections against BigQuery Storage Write API project quotas. When `write.enable_multiplexing` is `false` and `write.stream_pool_size > 1`, `write.connection_pool_size` must be at least `write.stream_pool_size`.
- **Row and append request size limits.** Storage Write API enforces a `10 MB` (`10,000,000`-byte) `AppendRows` request limit. Validation requires `write.max_request_bytes` (default `8388608` / `8 MiB`) to remain below `10 MB`, `write.max_row_bytes <= write.max_request_bytes`, and `write.max_inflight_bytes >= write.max_request_bytes`. Individual serialized rows exceeding `write.max_row_bytes` are rejected; enable `offload.enabled: true` for large prompt or log payloads.
- **Control-plane IAM for `auto_create` vs. steady-state least privilege.** Steady-state exporting with `auto_create.*` disabled needs only read metadata (`bigquery.datasets.get`, `bigquery.tables.get`, read scope) and `bigquery.tables.updateData`. Enabling `auto_create.dataset`, `auto_create.tables`, `auto_create.companion_views`, or `auto_create.search_indexes` upgrades the metadata scope to full BigQuery and requires creation/update/index/job IAM (`bigquery.datasets.create`, `bigquery.tables.create`, `bigquery.tables.update`, `bigquery.tables.createIndex`, `bigquery.jobs.create`).
- **Loopback guard on `endpoint.insecure` and `endpoint.without_authentication`.** Validation rejects `endpoint.insecure: true` and `endpoint.without_authentication: true` unless `endpoint.url` is set and resolves to a loopback address, and rejects combining `endpoint.without_authentication: true` with `auto_create.dataset`, `auto_create.tables`, or `auto_create.search_indexes`.
- **Cost drivers.** Primary cost drivers are Storage Write API ingestion bytes, BigQuery table and search-index storage, Cloud Storage operations/storage when `offload.enabled` is on, and unpruned scans missing partition filters (`start_time` on `otel_spans`, `timestamp` on `otel_logs` and `otel_metrics`, `ingest_time` on `otel_quarantine`). See the [cost estimation guide](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.2.0/docs/cost-estimation.md).
- **Redaction is off by default.** Client-side PII/secret redaction (`redaction.enabled`) defaults to `false`; enable `redaction.enabled: true` before exporting unscreened prompts, secrets, or sensitive attributes.

## Feature gates

This component registers no component-specific feature gates.

Queue batching and persistent-queue behavior are governed by OpenTelemetry Collector core (`pkg.exporterhelper.queueBatchEnabled`) rather than an exporter-owned feature gate: `metadata.NewDefaultSendingQueueConfig()` defaults `sending_queue.num_consumers` to `8` (the Storage Write API default-stream in-flight window) and sets `sending_queue.batch` to `configoptional.Default(...)`, keeping batching disabled by default even when `pkg.exporterhelper.queueBatchEnabled` is enabled unless `sending_queue.batch` is explicitly configured.
````

<!-- contribcheck:file pr=1 path=exporter/bigqueryexporter/testdata/config.yaml -->
```yaml
bigquery:
  project: my-project
  dataset: otel
bigquery/customname:
  project: my-project
  dataset: otel_custom
  timeout: 20s
  traces:
    table: spans
  logs:
    table: logs
  metrics:
    table: metrics
bigquery/missing_dataset:
  project: my-project
```

### Repository files outside the component

`docs/new-components.md` line 144 says to add the component to
`versions.yaml`. It belongs in the `contrib-base` module set
(versions.yaml:12), between lines 49 and 50:

```diff
       - github.com/open-telemetry/opentelemetry-collector-contrib/exporter/azuremonitorexporter
+      - github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter
       - github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bmchelixexporter
```

The generator gates in the table below write other repository files, such as
`.github/component_labels.txt` (Makefile:139) and the CODEOWNERS and issue
template lists in `.github` (Makefile:456). Commit what they write.

### Changelog entry

`make chlog-new` (Makefile:492-493) creates `.chloggen/<branch>.yaml` from the
template. The entry, without the template comments:

```yaml
change_type: new_component
component: exporter/bigquery
note: Add the skeleton of the BigQuery exporter, which will write traces, logs, and metrics to BigQuery through the Storage Write API.
issues: [<donation-issue>]
subtext: |
  This version registers the factory and the configuration only. Creating an
  exporter returns an error, so a pipeline that uses it fails at startup.
change_logs: [user]
```

In an author-reported scratch run (2026-10-25, outside CI), chloggen v0.30.0
`validate` rejected this entry with the pinned `.chloggen/config.yaml`:
`exporter/bigquery is not a valid 'component'`. It passed once
`exporter/bigquery` was added to the `components` list of that file and
`<donation-issue>` was replaced by a number. The list is regenerated by
`make generate-chloggen-components` (Makefile:487-488:
`$(GITHUBGEN) $(GITHUBGEN_ARGS) chloggen-components`). Whether `make gengithub`
also refreshes it was not checked.

### Gates

`docs/new-components.md` (lines 195-211) lists the commands to run from the
repository root before submitting the first pull request. The first fifteen
rows are the gates that the donation milestone issue names; the last row is in
the contrib list but not in the issue. "Static precondition verified locally"
means `contribcheck` checks a static precondition of the gate on the staged
trees during `go test ./tools/internal/contribcheck/`. It does not mean the upstream
tool or gate ran in CI (where `CONTRIBCHECK_MDATAGEN` and upstream tools are
unset). Any "In an author-reported scratch run (2026-10-25, not run in CI)"
note in the last column records a historical pre-`v0.1.0` workstation check
outside this repository and is not re-verified by `go test ./...`. Those
2026-10-25 scratch checks did not run in a full contrib checkout; final `v0.2.0`
post-tag verification before opening PR 1 awaits Step 7 in
[outreach-and-governance.md](outreach-and-governance.md) and repeatable CI runs
in `.github/workflows/contrib-verify.yml`
([#36](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/36)).

> **Note (historical pre-`v0.1.0` dry-run record):** Subsequent author-reported
> pre-`v0.1.0` dry-runs in live `opentelemetry-collector-contrib` checkouts
> (`v0.0.2` at `77dcaea05770` and `v0.0.3` at `96567c08`, outside CI) are
> recorded under
> [Historical 20-Gate Pre-Release Dry-Run Table](#historical-20-gate-pre-release-dry-run-table)
> below.

| Gate | Recipe source | Recipe excerpt | Status | Local coverage, or why it needs a checkout |
| --- | --- | --- | --- | --- |
| `make checkdoc` | `Makefile:681` | `$(CHECKFILE) --project-path $(CURDIR) --component-rel-path $(COMP_REL_PATH) --module-name $(MOD_NAME) --file-name "README.md"` | static precondition verified locally | `README.md` exists and starts with the status section. `COMP_REL_PATH` is `cmd/otelcontribcol/components.go` (Makefile:12), and the comment above the target (Makefile:678) says it checks the READMEs of the default components of that collector. The component joins it in pull request 3. In an author-reported scratch run (2026-10-25, not run in CI), checkfile v0.30.0 exited 0 on all three trees with a hand-written `components.go` that imports the component, and panicked when `README.md` was deleted from the pull request 3 tree. |
| `make checkmetadata` | `Makefile:686` | `$(CHECKFILE) --project-path $(CURDIR) --component-rel-path $(COMP_REL_PATH) --module-name $(MOD_NAME) --file-name "metadata.yaml"` | static precondition verified locally | `metadata.yaml` exists and decodes strictly into the keys `contribcheck` models, with the checks listed above. Same `components.go` caveat as checkdoc (comment at Makefile:683). In an author-reported scratch run (2026-10-25, not run in CI), checkfile v0.30.0 exited 0 on all three trees and mdatagen v0.164.0 accepted each `metadata.yaml`. |
| `make checkapi` | `Makefile:690` | `$(CHECKAPI) -folder . -config .checkapi.yaml` | static precondition verified locally | The package root exports only `NewFactory() exporter.Factory`, the exporter entry of `.checkapi.yaml:61-64`. In an author-reported scratch run (2026-10-25, not run in CI), checkapi v0.30.0 exited 0 on all three trees; on the pull request 3 tree it reported an added exported function and a `NewFactory` that returns `any`. With `component_api_strict: true` it failed (see Risks). |
| `make goporto` | `Makefile:273` | `$(PORTO) -w --include-internal --skip-dirs "^cmd$$" ./` | static precondition verified locally | Each non-test Go file that is not generated has `package <name> // import "<module path>"`. In an author-reported scratch run (2026-10-25, not run in CI), porto v0.7.0 changed nothing on all three trees under a root `go.mod`, as in a checkout, and `porto -l` listed a file of the pull request 3 tree whose import comment was removed. |
| `make crosslink` | `Makefile:784` | `$(CROSSLINK) --root=$(shell pwd) --prune` | requires upstream checkout | It runs on the repository root. `docs/new-components.md` line 143 says it adds a `replace` directive to the `go.mod` of every intra-repository dependant. The staged `go.mod` files carry no `replace`; commit what crosslink writes. |
| `make tidylist` | `Makefile:169` | `$(CROSSLINK) tidylist` | requires upstream checkout | It runs in `internal/tidylist` with `--validate`, `--allow-circular allow-circular.txt`, two `--skip` flags, and `tidylist.txt` (Makefile:167-174). Both files are outside the component. |
| `make gotidy` | `Makefile:181` | `$(GOCMD) mod tidy -compat=$(GO_COMPAT_VERSION)` | static precondition verified locally | `go.mod` declares the module path and `go 1.26.0`, requires the library at `v0.2.0`, and has no `replace` and no `toolchain` line; the recipe runs `go get toolchain@none` (Makefile:182). In an author-reported scratch run (2026-10-25, not run in CI), `go mod tidy` with a local `replace` kept every direct requirement and raised the go line to 1.26.5 before this library's go.mod was lowered to 1.26.0 (with go 1.26.0 in the library, go mod tidy -compat=1.26.0 leaves the staged go line at 1.26.0; see the go directive decision). The recipe loops over `internal/tidylist/tidylist.txt`, so the module must be listed there first. |
| `make genotelcontribcol` | `Makefile:514` | `$(BUILDER) --skip-compilation --config cmd/otelcontribcol/builder-config-replaced.yaml` | requires upstream checkout | It runs `./internal/buildscripts/ocb-add-replaces.sh otelcontribcol` first (Makefile:512) and reads the builder config of `cmd/otelcontribcol`. The component enters that config in pull request 3 (`docs/new-components.md` line 219). |
| `make generate` | `Makefile.Common:320` | `$(MAKE) for-all CMD="$(GOCMD) generate ./..."` | static precondition verified locally | `doc.go` holds the only `//go:generate make mdatagen`. In a component directory the target runs `go generate ./...`, `fmt`, and `gci` (Makefile.Common:327-329). In an author-reported scratch run (2026-10-25, not run in CI), `mdatagen metadata.yaml` (v0.164.0) exited 0 on all three trees and left each staged README unchanged; `go vet` and `go test -race` then passed with 100% statement coverage of the component package. |
| `make multimod-verify` | `Makefile:768` | `$(MULTIMOD) verify` | requires upstream checkout | It runs on the repository root, whose `versions.yaml` pull request 1 changes (diff above). |
| `make generate-gh-issue-templates` | `Makefile:807` | `$(GITHUBGEN) issue-templates` | requires upstream checkout | `docs/new-components.md` line 167 says it adds the component to the dropdown list in the issue templates, which are in `.github`. |
| `make gengithub` | `Makefile:459` | `$(GITHUBGEN) $(GITHUBGEN_ARGS)` | requires upstream checkout | `GITHUBGEN_ARGS ?= -skipgithub` (Makefile:454). The comment above the target (Makefile:456) says it updates CODEOWNERS and the issue template component lists in `.github`. |
| `make genlabels` | `Makefile:139` | `@echo "# This file is auto-generated. Do not edit manually." > .github/component_labels.txt` | requires upstream checkout | It writes `.github/component_labels.txt`. |
| `make gencodecov` | `Makefile:468` | `cd $(SRC_ROOT)/cmd/codecovgen && go run . --base-prefix github.com/open-telemetry/opentelemetry-collector-contrib` | requires upstream checkout | It runs `cmd/codecovgen` with `--dir $(SRC_ROOT)`, the repository root. |
| `make addlicense` | `Makefile.Common:124` | `ADDLICENSE_CMD := $(ADDLICENSE) -s=only -y "" -c "The OpenTelemetry Authors"` | static precondition verified locally | Each Go file that is not generated starts with `// Copyright The OpenTelemetry Authors`, `// SPDX-License-Identifier: Apache-2.0`, and a blank line. The target (Makefile.Common:244-254) applies `ADDLICENSE_CMD` to the `*.go` and `*.sh` files that `ALL_SRC_AND_SHELL_CMD` lists (Makefile.Common:127). In an author-reported scratch run (2026-10-25, not run in CI), addlicense v1.2.0 changed nothing on all three trees, `-check` passed, and it rewrote the `config.go` of the pull request 3 tree after its header was removed. |
| `make genoteltestbedcol` | `Makefile:532` | `$(BUILDER) --skip-compilation --config cmd/oteltestbedcol/builder-config-replaced.yaml` | requires upstream checkout | It reads the builder config of `cmd/oteltestbedcol`. Not in the milestone issue; `docs/new-components.md` line 204 lists it. |

## Pull request 2: implementation

Suggested title: `[exporter/bigquery] Export through the BQ-OTEL-Exporter library`

Description draft:

> Adds the export path of the BigQuery exporter (#&lt;donation-issue&gt;). The
> create functions delegate to the factory of the
> [BQ-OTEL-Exporter](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter)
> library at `v0.2.0`, which owns the Storage Write API client, the table
> schemas, and the timeout, queue, and retry settings, following the pattern
> of `exporter/googlecloudexporter`. Creating an exporter needs no
> credentials, and `tests.config` points at an offline loopback endpoint
> (`127.0.0.1:1`, `insecure: true`, `without_authentication: true`,
> `retry_on_failure.enabled: false`, `timeout: 500ms`) so the generated
> `TestComponentLifecycle` exercises `Start`, export, and `Shutdown` offline
> without credentials or network access.

Pull request 2 replaces five files and keeps the other five of pull request 1.

### Files

<!-- contribcheck:file pr=2 path=exporter/bigqueryexporter/factory.go -->
```go
// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter // import "github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter"

import (
	"context"

	bqotel "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/exporter"

	"github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter/internal/metadata"
)

// NewFactory creates a factory for the BigQuery exporter.
func NewFactory() exporter.Factory {
	return exporter.NewFactory(
		metadata.Type,
		createDefaultConfig,
		exporter.WithTraces(createTracesExporter, metadata.TracesStability),
		exporter.WithLogs(createLogsExporter, metadata.LogsStability),
		exporter.WithMetrics(createMetricsExporter, metadata.MetricsStability),
	)
}

// createDefaultConfig returns the wrapped library's defaults with the sending
// queue default that metadata.yaml declares.
func createDefaultConfig() component.Config {
	cfg := bqotel.NewFactory().CreateDefaultConfig().(*Config)
	cfg.QueueSettings = metadata.NewDefaultSendingQueueConfig()
	return cfg
}

// The create functions delegate to the wrapped library's factory, which owns
// the export path: the Storage Write API client, the table schema, and the
// exporterhelper timeout, queue, and retry settings carried by cfg. Both
// factories use the component type "bigquery", so the settings pass the
// library factory's component type check unchanged.

func createTracesExporter(ctx context.Context, set exporter.Settings, cfg component.Config) (exporter.Traces, error) {
	return bqotel.NewFactory().CreateTraces(ctx, set, cfg)
}

func createLogsExporter(ctx context.Context, set exporter.Settings, cfg component.Config) (exporter.Logs, error) {
	return bqotel.NewFactory().CreateLogs(ctx, set, cfg)
}

func createMetricsExporter(ctx context.Context, set exporter.Settings, cfg component.Config) (exporter.Metrics, error) {
	return bqotel.NewFactory().CreateMetrics(ctx, set, cfg)
}
```

<!-- contribcheck:file pr=2 path=exporter/bigqueryexporter/factory_test.go -->
```go
// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/exporter/exportertest"

	"github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter/internal/metadata"
)

func TestCreateDefaultConfig(t *testing.T) {
	cfg := NewFactory().CreateDefaultConfig()
	require.NotNil(t, cfg)
	assert.NoError(t, componenttest.CheckConfigStruct(cfg))
	assert.Equal(t, metadata.NewDefaultSendingQueueConfig(), cfg.(*Config).QueueSettings)
}

// Creating an exporter needs neither credentials nor the network, and an
// exporter that was created but never started shuts down cleanly.
func TestCreateExporters(t *testing.T) {
	factory := NewFactory()
	cfg := factory.CreateDefaultConfig().(*Config)
	cfg.Project = "my-project"
	cfg.Dataset = "otel"
	set := exportertest.NewNopSettings(metadata.Type)

	traces, err := factory.CreateTraces(t.Context(), set, cfg)
	require.NoError(t, err)
	assert.NoError(t, traces.Shutdown(t.Context()))

	logs, err := factory.CreateLogs(t.Context(), set, cfg)
	require.NoError(t, err)
	assert.NoError(t, logs.Shutdown(t.Context()))

	metrics, err := factory.CreateMetrics(t.Context(), set, cfg)
	require.NoError(t, err)
	assert.NoError(t, metrics.Shutdown(t.Context()))
}
```

`tests.skip_shutdown` and `tests.skip_lifecycle` are removed, and `tests.config`
points at an offline loopback endpoint with authentication and retries disabled,
so mdatagen generates the full `TestComponentLifecycle` test. Before filing pull
request 2, re-pin the wrapper `go.mod` to the `v0.4.0`+ library release tag so
runtime metric emission matches the synced `telemetry:` block below:

<!-- contribcheck:file pr=2 path=exporter/bigqueryexporter/metadata.yaml -->
```yaml
type: bigquery
display_name: BigQuery Exporter

status:
  class: exporter
  stability:
    development: [traces, logs, metrics]
  distributions: []
  codeowners:
    active: [haiyuan-eng-google, <sponsor>, schan1031]

sending_queue:
  support: has_overrides
  rationale: >-
    Consumer concurrency matches the in-flight request window of the BigQuery
    Storage Write API client; more consumers only add export attempts that
    wait on that window. Batching stays off, which is also the wrapped
    library's default while the pkg.exporterhelper.queueBatchEnabled feature
    gate is disabled.
  overrides:
    enabled: true
    num_consumers: 8
    batch:
      enabled: false

tests:
  config:
    project: my-project
    dataset: otel
    timeout: 500ms
    endpoint:
      url: 127.0.0.1:1
      insecure: true
      without_authentication: true
    retry_on_failure:
      enabled: false
  goleak:
    ignore:
      top:
        # The BigQuery Storage Write API client links opencensus, whose stats
        # view worker starts at package init and runs for the process lifetime.
        - "go.opencensus.io/stats/view.(*worker).start"
      any:
        # managedwriter cancels a connection's previous context after a fixed
        # 20 s grace period, including on first open; the goroutine exits on its own.
        - "cloud.google.com/go/bigquery/storage/managedwriter.(*connection).getStream.func1"

telemetry:
  metrics:
    exporter_bigquery_acknowledged_rows:
      enabled: true
      stability: stable
      description: >-
        Rows acknowledged by the BigQuery Storage Write API. Incremented only
        after acknowledgement, never at enqueue time, so it can be compared
        against what the producer sent.
      unit: "{row}"
      sum:
        value_type: int
        monotonic: true
      attributes: [route_mode, signal]

    exporter_bigquery_append_bytes:
      enabled: true
      stability: stable
      description: >-
        Serialized protobuf wire bytes dispatched to the BigQuery Storage Write API.
      unit: By
      sum:
        value_type: int
        monotonic: true
      attributes: [signal]

    exporter_bigquery_append_result_wait:
      enabled: true
      stability: stable
      description: Time from append dispatch until its result owner finishes.
      unit: s
      histogram:
        value_type: double
        bucket_boundaries: [0.001, 0.01, 0.1, 1, 5, 30, 70, 120]
      attributes: [signal, stream_role]

    exporter_bigquery_backpressure_events:
      enabled: true
      stability: development
      description: >-
        Count of adaptive AIMD backpressure step-down and recovery transitions,
        by signal, destination table, and trigger.
      unit: "{event}"
      sum:
        value_type: int
        monotonic: true
      attributes: [route_mode, signal, table, trigger]

    exporter_bigquery_backpressure_level:
      enabled: true
      stability: development
      description: >-
        Current adaptive AIMD backpressure level in [0.0, 1.0], where 0 means
        the writer is at its configured ceiling and 1 means effective request
        bytes or in-flight concurrency is at its configured floor.
      unit: "1"
      gauge:
        value_type: double
      attributes: [route_mode, signal, table]

    exporter_bigquery_effective_request_bytes:
      enabled: true
      stability: development
      description: >-
        Current effective per-request byte split threshold controlled by
        adaptive AIMD backpressure.
      unit: By
      gauge:
        value_type: int
      attributes: [route_mode, signal, table]

    exporter_bigquery_inflight_requests:
      enabled: true
      stability: stable
      description: >-
        Dispatched append results that have not reached an exporter-owned
        terminal state.
      unit: "{request}"
      sum:
        value_type: int
        monotonic: false
      attributes: [signal, stream_role]

    exporter_bigquery_offload_dedup_hits:
      enabled: true
      stability: development
      description: >-
        Payload offload requests satisfied from the intra-batch coalescing
        cache or cross-batch generation LRU cache without a GCS upload, by
        signal.
      unit: "{hit}"
      sum:
        value_type: int
        monotonic: true
      attributes: [signal]

    exporter_bigquery_offload_errors:
      enabled: true
      stability: stable
      description: >-
        Payload offload attempts to external object storage that failed, by
        signal and error class.
      unit: "{error}"
      sum:
        value_type: int
        monotonic: true
      attributes: [class, signal]

    exporter_bigquery_offloaded_bytes:
      enabled: true
      stability: stable
      description: >-
        Payload bytes offloaded to external object storage.
      unit: By
      sum:
        value_type: int
        monotonic: true
      attributes: [signal]

    exporter_bigquery_offloaded_payloads:
      enabled: true
      stability: stable
      description: >-
        Multimodal or oversized payloads offloaded to external object storage.
      unit: "{payload}"
      sum:
        value_type: int
        monotonic: true
      attributes: [signal]

    exporter_bigquery_quarantine_failed_rows:
      enabled: true
      stability: stable
      description: >-
        Rows targeted for quarantine that could not be written due to
        serialization, size limit, or quarantine stream append failures.
      unit: "{row}"
      sum:
        value_type: int
        monotonic: true
      attributes: [reason, signal]

    exporter_bigquery_quarantined_rows:
      enabled: true
      stability: stable
      description: >-
        Rows acknowledged by the BigQuery quarantine table stream, by signal and
        reason.
      unit: "{row}"
      sum:
        value_type: int
        monotonic: true
      attributes: [reason, signal]

    exporter_bigquery_redacted_values:
      enabled: true
      stability: stable
      description: >-
        Attribute keys and string values masked by the redaction step before
        the batch is offloaded, size-checked, fingerprinted, or quarantined,
        by signal and match type. Key names and values are never recorded.
      unit: "{value}"
      sum:
        value_type: int
        monotonic: true
      attributes: [match_type, signal]

    exporter_bigquery_rejected_rows:
      enabled: true
      stability: stable
      description: >-
        Rows permanently rejected and dropped from the signal tables, by signal
        and reason. Counted whether or not quarantine is enabled. With
        quarantine disabled, the default, this counter is the only record that
        the data existed; with quarantine.enabled the rejected record is also
        written to the otel_quarantine table.
      unit: "{row}"
      sum:
        value_type: int
        monotonic: true
      attributes: [reason, route_mode, signal]

    exporter_bigquery_retries:
      enabled: true
      stability: stable
      description: Retryable append failures, by signal and error class.
      unit: "{failure}"
      sum:
        value_type: int
        monotonic: true
      attributes: [class, route_mode, signal]

    exporter_bigquery_stream_retirements:
      enabled: true
      stability: stable
      description: >-
        Managed stream generations retired after an unsafe append outcome.
      unit: "{retirement}"
      sum:
        value_type: int
        monotonic: true
      attributes: [signal, stream_role]

    exporter_bigquery_timeouts_after_dispatch:
      enabled: true
      stability: stable
      description: Append attempts whose context ended after dispatch began.
      unit: "{timeout}"
      sum:
        value_type: int
        monotonic: true
      attributes: [signal, stream_role]

    exporter_bigquery_transform_duration:
      enabled: true
      stability: development
      description: >-
        Time spent transforming, redacting, offloading, and encoding rows before
        AppendRows dispatch.
      unit: s
      histogram:
        value_type: double
        bucket_boundaries: [0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 30, 70, 120]
      attributes: [signal]

    exporter_bigquery_uncertain_ack_replays:
      enabled: true
      stability: stable
      description: >-
        Append replays triggered by an uncertain acknowledgement. This is the
        observable side of the duplicate bound: N replays permit at most N+1
        physical copies of a logical record. Crash replays from the persistent
        queue are explicitly out of scope and are not counted here.
      unit: "{replay}"
      sum:
        value_type: int
        monotonic: true
      attributes: [signal]

    exporter_bigquery_unresolved_results:
      enabled: true
      stability: stable
      description: >-
        Append results retained by lifecycle drainers after their original
        exporterhelper attempt ended.
      unit: "{result}"
      sum:
        value_type: int
        monotonic: false
      attributes: [signal, stream_role]

attributes:
  class:
    description: >-
      The error class of a retryable append or offload failure. Bounded by
      construction; this enumeration is the whole domain.
    type: string
    enum:
      - quota_exhausted
      - oversize_request
      - unavailable
      - internal
      - permission_denied
      - credential
      - invalid_stream
      - schema_mismatch
      - invalid_argument
      - uncertain_ack
      - connection
      - request_canceled
      - shutdown_timeout
      - http_400
      - http_401
      - http_403
      - http_404
      - http_408
      - http_429
      - http_4xx
      - http_5xx
      - content_type_mismatch
      - md5_mismatch
      - size_mismatch
      - unknown

  match_type:
    description: >-
      Whether a redaction matched an attribute key (counting both blocked_keys
      masks and pseudonymize_keys HMAC-SHA256 pseudonymizations as key) or a
      value (counting both blocked_value_patterns matches inside string values
      and values masked for exceeding limits.max_nesting_depth as value). When
      redaction.parse_json_strings replaces a JSON string, or a string nested
      inside it, with the mask because the scrub output-size or allocation
      budget is exceeded, the replacement counts once: as key if only key
      rules matched inside it, otherwise as value, even when no rule matched.
      Bounded by construction; this enumeration is the whole domain.
    type: string
    enum:
      - key
      - value

  reason:
    description: >-
      Why a row was permanently rejected or quarantined. Bounded by construction;
      this enumeration is the whole domain.
    type: string
    enum:
      - attribute_count
      - attribute_key_size
      - event_count
      - link_count
      - nesting_depth
      - collection_size
      - value_size
      - serialization
      - offload_permanent
      - request_permanent
      - row_bytes
      - row_error
      - invalid_id
      - missing_timestamp
      - timestamp_overflow
      - unmatched_route
      - other

  route_mode:
    description: >-
      Whether the exporter writes to a single static destination table or
      dynamically routes across allowlisted destinations. Bounded by
      construction; this enumeration is the whole domain.
    type: string
    enum:
      - static
      - dynamic

  signal:
    description: >-
      The pipeline signal the exporter instance serves. Bounded by
      construction; this enumeration is the whole domain.
    type: string
    enum:
      - logs
      - metrics
      - spans

  stream_role:
    description: >-
      Whether a Storage Write API writer serves the primary signal destination
      table or the quarantine table. Bounded by construction; this enumeration
      is the whole domain.
    type: string
    enum:
      - primary
      - quarantine

  table:
    description: >-
      The configured destination BigQuery table ID for the signal writer in
      static mode, or the fixed closed sentinel "<routed>" when dynamic
      multi-destination routing is enabled so metric cardinality stays bounded.
    type: string

  trigger:
    description: >-
      What caused an adaptive AIMD backpressure transition. Bounded by
      construction; this enumeration is the whole domain.
    type: string
    enum:
      - latency
      - recovery
      - throttle
```

The README replaces the note that creating an exporter fails:

<!-- contribcheck:file pr=2 path=exporter/bigqueryexporter/README.md -->
````markdown
<!-- status autogenerated section -->
# BigQuery Exporter
| Status        |           |
| ------------- |-----------|
| Stability     | [development]: traces, logs, metrics   |
| Distributions | [] |
| Issues        | [![Open issues](https://img.shields.io/github/issues-search/open-telemetry/opentelemetry-collector-contrib?query=is%3Aissue%20is%3Aopen%20label%3Aexporter%2Fbigquery%20&label=open&color=orange&logo=opentelemetry)](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues?q=is%3Aopen+is%3Aissue+label%3Aexporter%2Fbigquery) [![Closed issues](https://img.shields.io/github/issues-search/open-telemetry/opentelemetry-collector-contrib?query=is%3Aissue%20is%3Aclosed%20label%3Aexporter%2Fbigquery%20&label=closed&color=blue&logo=opentelemetry)](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues?q=is%3Aclosed+is%3Aissue+label%3Aexporter%2Fbigquery) |
| Code coverage | [![codecov](https://codecov.io/github/open-telemetry/opentelemetry-collector-contrib/graph/main/badge.svg?component=exporter_bigquery)](https://app.codecov.io/gh/open-telemetry/opentelemetry-collector-contrib/tree/main/?components%5B0%5D=exporter_bigquery&displayType=list) |
| [Code Owners](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/CONTRIBUTING.md#becoming-a-code-owner)    | [@haiyuan-eng-google](https://www.github.com/haiyuan-eng-google), [@<sponsor>](https://www.github.com/<sponsor>), [@schan1031](https://www.github.com/schan1031) |

[development]: https://github.com/open-telemetry/opentelemetry-collector/blob/main/docs/component-stability.md#development
<!-- end autogenerated section -->

The BigQuery exporter writes OTLP traces, logs, and metrics to BigQuery tables
through the [BigQuery Storage Write API](https://cloud.google.com/bigquery/docs/write-api).
Each signal goes to its own table with a documented, versioned schema, so the
data can be queried with SQL without a Cloud Logging sink, a Pub/Sub and
Dataflow pipeline, or batch file loads in between.

This component wraps the
[github.com/GoogleCloudPlatform/BQ-OTEL-Exporter](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter)
library, which holds the implementation, the table schema contract, and their
tests. The configuration is the library's configuration.

> This component is in development and is not part of any collector
> distribution yet. To try it, build a collector that includes it with the
> [OpenTelemetry Collector Builder](https://opentelemetry.io/docs/collector/custom-collector/).

## Configuration

`project` and `dataset` are required; there is no default destination.

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
```

Each signal has its own table. The names default to `otel_spans`, `otel_logs`,
and `otel_metrics`:

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    traces:
      table: otel_spans
    logs:
      table: otel_logs
    metrics:
      table: otel_metrics
```

The exporter also accepts the standard `timeout`, `sending_queue`, and
`retry_on_failure` settings. The sending queue defaults to 8 consumers, the
in-flight request window of the Storage Write API client, with batching off.

### Common Google Cloud setups

**Application Default Credentials (ADC) or GKE Workload Identity** (omit `credentials`):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
```

**Service account impersonation** (`credentials.impersonate_service_account`):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    credentials:
      impersonate_service_account: otel-writer@my-project.iam.gserviceaccount.com
```

**Automatic dataset, table, and view creation** (`location` is required when `auto_create.dataset` is `true`; pre-create tables and leave `auto_create` off in production):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    location: US
    auto_create:
      dataset: true
      tables: true
      companion_views: true
```

**Quarantine table for permanently rejected rows** (`quarantine`):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    quarantine:
      enabled: true
      table: otel_quarantine
      partition_expiration_days: 30
```

**Cloud Storage payload offload** (`offload.bucket` is the bare bucket name without `gs://` or path separators):

```yaml
exporters:
  bigquery:
    project: my-project
    dataset: otel
    offload:
      enabled: true
      bucket: my-otel-payloads
      prefix: bigquery-offload
```

The full option reference covers credentials, dataset and table creation,
write tuning, structural limits, quarantine, payload offload to Cloud Storage,
and redaction. See the
[library README](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.2.0/README.md#configuration),
the [configuration inventory](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.2.0/docs/config-inventory.md)
(stability levels and defaults), and the
[migration guide](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.2.0/docs/migration.md)
(deprecation rules and schema versions).

## Delivery semantics

Delivery is at least once. The exporter appends to the Storage Write API
default stream, so a retried append can store the same record twice. The
library documents the read-time deduplication views for that case.

## Known limitations and misuse

- **At-least-once delivery and `_dedup` views.** Appends go through Storage Write API default streams (`AppendRows`), so retried appends or uncertain acknowledgements can leave duplicate rows in `otel_spans`, `otel_logs`, or `otel_metrics`. Read the companion `_dedup` views (`otel_spans_dedup`, `otel_logs_dedup`, `otel_metrics_dedup`) whenever query correctness requires deduplicated rows, rather than scanning the raw base tables directly.
- **Persistent-queue crash replays.** When `sending_queue.storage` replays unacknowledged batches after a Collector crash or unclean shutdown, duplicates can exceed the in-process uncertain-ack duplicate bound because batches already committed on BigQuery may be re-read before the queue cursor advances.
- **Structural rejections drop rows unless quarantine is enabled.** Rows rejected by `limits.*` bounds or server row validation are dropped and counted via `rejected_rows` unless `quarantine.enabled: true` is set to write permanent failures to `quarantine.table` (best-effort within `quarantine.timeout`).
- **Storage Write API quotas and `write.stream_pool_size`.** `write.stream_pool_size` (`1..16`, default `1`) opens `N` default-stream writers per destination signal table (`otel_spans`, `otel_logs`, `otel_metrics`), plus a separate client and stream for `quarantine.table` when quarantine is enabled. Higher stream pool counts and multi-signal pipelines multiply concurrent `AppendRows` streams and connections against BigQuery Storage Write API project quotas. When `write.enable_multiplexing` is `false` and `write.stream_pool_size > 1`, `write.connection_pool_size` must be at least `write.stream_pool_size`.
- **Row and append request size limits.** Storage Write API enforces a `10 MB` (`10,000,000`-byte) `AppendRows` request limit. Validation requires `write.max_request_bytes` (default `8388608` / `8 MiB`) to remain below `10 MB`, `write.max_row_bytes <= write.max_request_bytes`, and `write.max_inflight_bytes >= write.max_request_bytes`. Individual serialized rows exceeding `write.max_row_bytes` are rejected; enable `offload.enabled: true` for large prompt or log payloads.
- **Control-plane IAM for `auto_create` vs. steady-state least privilege.** Steady-state exporting with `auto_create.*` disabled needs only read metadata (`bigquery.datasets.get`, `bigquery.tables.get`, read scope) and `bigquery.tables.updateData`. Enabling `auto_create.dataset`, `auto_create.tables`, `auto_create.companion_views`, or `auto_create.search_indexes` upgrades the metadata scope to full BigQuery and requires creation/update/index/job IAM (`bigquery.datasets.create`, `bigquery.tables.create`, `bigquery.tables.update`, `bigquery.tables.createIndex`, `bigquery.jobs.create`).
- **Loopback guard on `endpoint.insecure` and `endpoint.without_authentication`.** Validation rejects `endpoint.insecure: true` and `endpoint.without_authentication: true` unless `endpoint.url` is set and resolves to a loopback address, and rejects combining `endpoint.without_authentication: true` with `auto_create.dataset`, `auto_create.tables`, or `auto_create.search_indexes`.
- **Cost drivers.** Primary cost drivers are Storage Write API ingestion bytes, BigQuery table and search-index storage, Cloud Storage operations/storage when `offload.enabled` is on, and unpruned scans missing partition filters (`start_time` on `otel_spans`, `timestamp` on `otel_logs` and `otel_metrics`, `ingest_time` on `otel_quarantine`). See the [cost estimation guide](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/blob/v0.2.0/docs/cost-estimation.md).
- **Redaction is off by default.** Client-side PII/secret redaction (`redaction.enabled`) defaults to `false`; enable `redaction.enabled: true` before exporting unscreened prompts, secrets, or sensitive attributes.

## Feature gates

This component registers no component-specific feature gates.

Queue batching and persistent-queue behavior are governed by OpenTelemetry Collector core (`pkg.exporterhelper.queueBatchEnabled`) rather than an exporter-owned feature gate: `metadata.NewDefaultSendingQueueConfig()` defaults `sending_queue.num_consumers` to `8` (the Storage Write API default-stream in-flight window) and sets `sending_queue.batch` to `configoptional.Default(...)`, keeping batching disabled by default even when `pkg.exporterhelper.queueBatchEnabled` is enabled unless `sending_queue.batch` is explicitly configured.
````

`go.opentelemetry.io/collector/pdata` is added because the generated
`TestComponentLifecycle` imports it:

<!-- contribcheck:file pr=2 path=exporter/bigqueryexporter/go.mod -->
```text
module github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter

go 1.26.0

require (
	github.com/GoogleCloudPlatform/BQ-OTEL-Exporter v0.2.0
	github.com/stretchr/testify v1.12.1
	go.opentelemetry.io/collector/component v1.73.0
	go.opentelemetry.io/collector/component/componenttest v0.167.0
	go.opentelemetry.io/collector/config/configoptional v1.73.0
	go.opentelemetry.io/collector/confmap v1.73.0
	go.opentelemetry.io/collector/exporter v1.73.0
	go.opentelemetry.io/collector/exporter/exporterhelper v0.167.0
	go.opentelemetry.io/collector/exporter/exportertest v0.167.0
	go.opentelemetry.io/collector/featuregate v1.73.0
	go.opentelemetry.io/collector/pdata v1.73.0
	go.uber.org/goleak v1.3.0
)
```

### Changelog entry

```yaml
change_type: enhancement
component: exporter/bigquery
note: Export traces, logs, and metrics to BigQuery through the Storage Write API.
issues: [<donation-issue>]
subtext: |
  The exporter wraps the github.com/GoogleCloudPlatform/BQ-OTEL-Exporter v0.2.0
  library, which defines the configuration, the table schemas, and the export path.
change_logs: [user]
```

### Gates

The same twenty gates apply (the Makefile targets in [Gates](#gates) above plus
`generate-chloggen-components`, `gendistributions`, `lint`, and `go test -race`
in [Historical 20-Gate Pre-Release Dry-Run Table](#historical-20-gate-pre-release-dry-run-table)
below), with the same status. Rerun all of them: pull request 2 changes `go.mod`
and the generated tests.

## Risks

- **checkapi strategy and maintainer alignment (alias vs local `Config` struct).**
  At the pinned commit (`12e6ffebc669eb1ff62351328dc39b0fd1816791`),
  `.checkapi.yaml` sets `component_api: true` (line 97) without
  `component_api_strict: true`. Because the staged wrapper currently defines
  `type Config = bqotel.Config`, `make checkapi` passes in the
  [historical pre-`v0.1.0` contrib dry-runs](#historical-20-gate-pre-release-dry-run-table)
  recorded below, while manually enabling `component_api_strict: true` on
  `checkapi` v0.30.0 (author-reported 2026-10-25 scratch run, outside CI)
  failed with `cannot find the config struct` because a type alias is not a
  struct declared directly in the contrib package.
  - **Proposed strategy for upstream maintainer review:** Keep
    `type Config = bqotel.Config` as the default so upstream Collector
    `TimeoutSettings` (`exporterhelper.TimeoutConfig`), `QueueSettings`
    (`configoptional.Optional[exporterhelper.QueueBatchConfig]`), and
    `BackOffConfig` (`configretry.BackOffConfig`) pass straight through without
    duplicating validation, defaults, or `mapstructure` tags. Ask contrib
    maintainers explicitly during PR 1 review whether an explicit
    `component_api_strict: true` exemption or a thin wrapper struct is
    preferred. Do **not** blindly wrap `bqotel.Config` in a local struct with
    `mapstructure:",squash"`: as recorded in [Design of the wrapper](#design-of-the-wrapper),
    embedding with `mapstructure:",squash"` broke mdatagen's generated
    `sending_queue` default check (`exporter default config must define sending_queue`).
    If reviewers require a local struct declaration in contrib, define an
    explicit non-squashed struct (noting that nesting fields under a subkey
    changes the component YAML configuration shape) or explicit
    `confmap.Unmarshaler` delegation paired with explicit `sending_queue` wiring.
- **Collector module versions.** The staged `go.mod` files require the
  collector modules at the versions this library uses (v1.73.0 and v0.167.0).
  At the pinned `v0.167.0` release commit (`12e6ffebc`), contrib modules
  require the matching released versions, for example
  `go.opentelemetry.io/collector/exporter v1.73.0`
  (`exporter/googlecloudexporter/go.mod` line 14). Between releases, contrib
  `main` requires pseudo-versions; align with the checkout at filing time. The
  library then builds against versions that this repository does not test.
- **Generator version.** Only mdatagen v0.164.0 was run (author-reported
  workstation observation on 2026-10-25, outside CI). At the pinned commit
  (`12e6ffebc`), contrib's tools module pins
  `go.opentelemetry.io/collector/cmd/mdatagen v0.167.0`
  (`internal/tools/go.mod` line 292), verified against live contrib tools by `scripts/verify_contrib_gates.sh`.
- **Linter version.** `gci` and `gofumpt` in the 2026-10-25 workstation scratch
  check ran with `golangci-lint` v2.14.0 (this repository's local/CI version,
  outside contrib's tools module). Contrib's `internal/tools/go.mod` pins
  `golangci-lint/v2` v2.15.1-0.20261201212535-e1e768633145 at pinned commit `12e6ffebc` (line 134).
- **Self-telemetry scope.** The library records its own metrics under its own
  instrumentation scope (`ScopeName` in this repository's
  `internal/metadata/generated_status.go`), not under the scope of the contrib
  component.
- **Library defaults.** `metadata.yaml` fixes 8 consumers and batching off. If
  a later library version changes its defaults, the wrapper keeps these values
  until `metadata.yaml` changes too.
- **Breaking changes.** `docs/new-components.md` (lines 114-117) says
  codeowners must update or review the component when unstable Collector
  interfaces change, or the component is excluded from the default builds.
  Each such change can need a library release followed by a contrib update.

## How this staging was verified

In a standalone checkout of this repository, `go test ./tools/internal/contribcheck/...`
verifies the markdown structure, fenced-file layout, `metadata.yaml` schema, and
upstream checklist invariants; `TestMdatagen` skips unless `CONTRIBCHECK_MDATAGEN`
points to an `mdatagen` binary, and the fenced wrapper files in this document are
staged templates rather than Go packages compiled by the root module.

To run `TestMdatagen` locally, build `mdatagen` from the pinned Collector release
and set the environment variable:

```sh
CONTRIBCHECK_MDATAGEN=/path/to/mdatagen go test -v -race ./tools/internal/contribcheck/...
```

The additional checks below are **author-reported** observations from a one-off
scratch directory outside the repository on 2026-10-25 (not reproduced by a
standalone `go test ./...` run in this repository and not results of the
upstream contrib CI gates):

- **Trees.** For each pull request, the staged files were overlaid in order,
  then `mdatagen metadata.yaml` (v0.164.0) ran, a `replace` pointed the
  library at this repository, and `go mod tidy`, `go vet ./...`, and
  `go test -race -cover ./...` ran with Go 1.27.3. Every step passed for all
  three trees. Statement coverage of the component package was 100%; mdatagen
  left every staged README unchanged.
- **Tests that ran.** Pull request 1: `TestLoadConfig`,
  `TestDefaultConfigRequiresDestination`, `TestCreateDefaultConfig`,
  `TestCreateExportersIsRefused`, and the generated factory, config, and
  queue tests. Pull requests 2 and 3: `TestCreateExporters` instead of
  `TestCreateExportersIsRefused`, plus the generated `TestComponentLifecycle`
  shutdown subtests for logs, metrics, and traces.
- **Upstream tools.** On a contrib-like root that held one tree, a root
  `go.mod`, and the pinned `.checkapi.yaml` and `.golangci.yml`: checkapi
  v0.30.0, porto v0.7.0, addlicense v1.2.0 (both modes), checkfile v0.30.0
  with a hand-written `cmd/otelcontribcol/components.go`, and golangci-lint
  v2.14.0 `fmt --diff` and `run` exited 0 or changed nothing on all three
  trees. The tools ran on the generated tree, whose `go.mod` had the
  `replace` and the tidied go line.
- **Negative probes.** On the pull request 3 tree, each mutation made its
  tool report a problem: an added exported function and a `NewFactory` that
  returns `any` (checkapi), a removed import comment (`porto -l`), a removed
  license header (addlicense rewrote the file), a deleted README (checkfile
  panicked), and merged import groups (`golangci-lint fmt --diff`).
- **Not run:** crosslink, tidylist, multimod, githubgen, the collector
  builder, codecovgen, and every make target in a contrib checkout.

---

## Historical Pre-Donation `opentelemetry-collector-contrib` Checkout Dry-Run (`v0.0.2`, Author-Reported, Unverified in CI)

> **Note (historical pre-`v0.1.0` dry-run record):** This `v0.0.2`
> (`77dcaea05770`) run is an **author-reported workstation dry-run with no
> retained CI log artifacts (unverified in CI)**; repeatable CI verification and
> retained logs for `v0.2.0` are tracked by `.github/workflows/contrib-verify.yml`
> ([#36](https://github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/issues/36)).
> Staged line citations and `contribcheck.PinnedCommit` are anchored at
> `12e6ffebc669eb1ff62351328dc39b0fd1816791`, and staged `go.mod` files keep
> `contribcheck.LibraryVersion` (`v0.2.0`) until final Step 7 post-tag
> verification. (Historical `CHANGELOG.md` `[0.0.3]` summarizes `19` gates prior
> to counting `genoteltestbedcol` separately as the 16th Makefile gate alongside
> `generate-chloggen-components`, `gendistributions`, `lint`, and `-race` tests
> = 20 rows below.)

All three staged pull requests (PR 1 skeleton, PR 2 functional, PR 3 alpha)
were materialized in an author-reported workstation dry-run against a live clone
of `open-telemetry/opentelemetry-collector-contrib` (`main`, commit
`77dcaea05770`) wired to `github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
v0.0.2` from `proxy.golang.org`.

### Historical 20-Gate Pre-Release Dry-Run Table

| Gate | Tool | Result |
|------|------|--------|
| `checkdoc` | Makefile | Pass |
| `checkmetadata` | Makefile | Pass |
| `checkapi` | checkapi v0.30.0 | Pass |
| `goporto` | porto v0.7.0 | Pass |
| `crosslink` | Makefile | Pass |
| `tidylist` | Makefile | Pass |
| `gotidy` | Makefile | Pass |
| `genotelcontribcol` | Makefile | Pass |
| `generate` | mdatagen + gci + gofumpt | Pass |
| `multimod-verify` | Makefile | Pass |
| `generate-gh-issue-templates` | Makefile | Pass |
| `gengithub` | Makefile | Pass |
| `genlabels` | Makefile | Pass |
| `gencodecov` | Makefile | Pass |
| `addlicense` | addlicense v1.2.0 | Pass |
| `genoteltestbedcol` | Makefile | Pass |
| `generate-chloggen-components` | Makefile | Pass |
| `gendistributions` | Makefile | Pass |
| `lint` | `golangci-lint` v2.14.0 (local; contrib `internal/tools/go.mod` pins v2.13.2) | Pass |
| `-race` tests | `go test -race -coverpkg=./...` | 100.0% statement coverage, 0 goleak leaks |

### Empirical Workflow Notes for PR Authors

1. **Sequence `generate` and `tidy toolchain` differently on PR 1 vs. PR 2/3:**
   - **On PR 1 (new component skeleton, before `internal/metadata` exists on
     disk):** `config_test.go` and `factory.go` import
     `github.com/open-telemetry/opentelemetry-collector-contrib/exporter/bigqueryexporter/internal/metadata`,
     which is created by `mdatagen`. Running `make -C exporter/bigqueryexporter
     tidy` before `make -C exporter/bigqueryexporter generate` fails (`EXIT 2`)
     because `internal/metadata` does not exist yet. Run `generate` **first**,
     then `tidy toolchain`:
     ```bash
     make -C exporter/bigqueryexporter generate && \
     make -C exporter/bigqueryexporter tidy toolchain
     ```
   - **On PR 2 and PR 3 (where `internal/metadata` already exists and `go.mod`
     is edited):** `mdatagen` runs `gci` with
     `-s "prefix(github.com/open-telemetry/opentelemetry-collector-contrib)"`
     to split local imports in `generated_component_test.go`. When `go.mod`
     changes, run `tidy toolchain` **before** and **after** `generate`:
     ```bash
     make -C exporter/bigqueryexporter tidy toolchain && \
     make -C exporter/bigqueryexporter generate && \
     make -C exporter/bigqueryexporter tidy toolchain
     ```

2. **When `opentelemetry-collector-contrib` `main` pins unreleased Collector
   pseudo-versions** (for example `v0.164.1-0.<timestamp>-<sha>` and
   `v1.70.1-0.<timestamp>-<sha>` between Collector releases), keep the staged
   `go.mod` blocks in this document at the latest released tags (`v1.70.0` /
   `v0.164.0`), and in the live `contrib` working tree align
   `go.opentelemetry.io/collector/internal/telemetry` to the checkout's
   pseudo-version before running `make tidy`:
   ```bash
   go get go.opentelemetry.io/collector/internal/telemetry@<pseudo-version>
   ```
   `exporterhelper`'s upstream `go.mod` declares the released `v0.164.0` while
   importing `queuebatch` from the pseudo-version; the one-line `go get` above
   resolves the transitive mismatch.

### Historical Interim Pre-`v0.1.0` `contrib` `96567c08` Re-Verification (`v0.0.3`, 2026-11-06)

> **Note (historical/interim pre-`v0.1.0` record):** Like the `v0.0.2`
> (`77dcaea05770`) dry-run above, this `96567c08` (`v0.0.3`) dry-run is an
> interim pre-`v0.1.0` check. Document line citations and
> `contribcheck.PinnedCommit` are anchored at
> `12e6ffebc669eb1ff62351328dc39b0fd1816791`, and staged `go.mod` files keep
> `contribcheck.LibraryVersion` (`v0.2.0`) until final Step 7 post-tag
> verification.

A fresh interim pre-`v0.1.0` dry-run against `open-telemetry/opentelemetry-collector-contrib` `main`
at commit `96567c08` (with `BQ-OTEL-Exporter` at `v0.0.3` / `5ae51db`) verified
the following live upstream state and gates:

- **`versions.yaml` & Collector pins at `96567c08`:** `contrib-base: v0.164.1`,
  `stable-base: v1.3.1`, and `main` component `go.mod` files pin unreleased
  Collector pseudo-versions `v1.70.1-0.20261105184035-79bf8a49d2e4` (stable)
  and `v0.164.1-0.20261105184035-79bf8a49d2e4` (beta). Running
  `go get go.opentelemetry.io/collector/internal/telemetry@v0.164.1-0.20261105184035-79bf8a49d2e4`
  in `exporter/bigqueryexporter` before `make tidy` resolved all module graphs
  cleanly.
- **`cmd/otelcontribcol/builder-config.yaml` neighbor version:** At commit
  `96567c08`, neighbor exporters in `cmd/otelcontribcol/builder-config.yaml` use
  `v0.159.0` (match the neighbor version in `cmd/otelcontribcol/builder-config.yaml`
  when opening PR 3, then run `make genotelcontribcol`).
- **`internal/tools/go.mod` tool pins at `96567c08`:**
  `golangci-lint/v2 v2.13.2`, `go.opentelemetry.io/build-tools v0.30.0`
  (`checkapi`, `checkfile`, `chloggen`, `crosslink`, `githubgen`, `multimod`),
  and `mvdan.cc/gofumpt v0.12.0`.
- **Staged `testbed` harness (`docs/upstream/contrib-testbed-staging.md`):**
  With `exporter/bigqueryexporter` wired in `cmd/oteltestbedcol/builder-config.yaml`,
  `make genoteltestbedcol`, `make crosslink`, `make goporto`,
  `make -C testbed checklicense lint` (which runs `checklicense`, `misspell`, and
  `golangci-lint`), and `cd testbed && GOTOOLCHAIN=local go test -race -c ./tests`
  all exited `0`.
- **Codeowner CI gate (`.github/workflows/check-codeowners.yaml`):** Every
  GitHub handle in `metadata.yaml` `codeowners.active` must be both a member of
  the `open-telemetry` GitHub organization and a member of the
  `@open-telemetry/collector-contrib-contributors` team.
