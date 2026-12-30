# Contributing

## Contributor License Agreement

Contributions to this project must be accompanied by a Contributor License
Agreement (CLA). You, or your employer, keep the copyright to your
contribution; the CLA gives Google permission to use and redistribute your
contributions as part of the project. Sign the Google Individual CLA, or ask
your employer to sign the Google Corporate CLA, at
<https://cla.developers.google.com/>, where you can also see the agreements you
already have on file.

You generally sign a CLA only once, so if you have already signed one for
another Google project, you probably do not need to sign it again. The
`cla/google` check on every pull request confirms that each commit author is
covered, and a pull request cannot merge until it passes.

## Provenance

This component is an **independent implementation**. It is not a fork or
adaptation of any existing OTLP-to-BigQuery exporter.

Contributors must not copy code from third-party exporters into this repository.
If a third-party implementation is consulted for behavioral reference, say so in
the pull request description, name the source, and describe what was observed
rather than what was copied. Reuse of Apache-2.0 licensed code is possible but
must be raised in the PR first so attribution and license headers are handled
correctly.

## Layout

The tree below shows the target layout of this repository. It keeps its Go
module path and places the `bigqueryexporter` component at the module root,
modeled on OpenTelemetry Collector contrib's `exporter/clickhouseexporter`.
Because [`docs/upstream/`](docs/upstream/) stages a thin
`exporter/bigqueryexporter` wrapper that delegates to this library rather than
moving every root file verbatim, the module path, public import paths, and
self-telemetry scope stay stable while component code is separated from
repository-only tooling:

```text
github.com/GoogleCloudPlatform/BQ-OTEL-Exporter

# Component: package bigqueryexporter (contrib component shape)
README.md                     status table, configuration, schema, and operations
metadata.yaml                 component metadata consumed by mdatagen
documentation.md              mdatagen-generated internal telemetry documentation
doc.go                        //go:generate make mdatagen
config.go                     exporter configuration and validation
config_deprecation.go         deprecated configuration key registry
factory.go                    component factory, defaults, queue, retry, and timeout
exporter.go                   shared signal exporter (clients, lifecycle, append, quarantine)
exporter_logs.go              logs pipeline
exporter_metrics.go           metrics pipeline
exporter_routing.go           resource-attribute multi-destination routing, lazy preparation, retries
exporter_traces.go            traces pipeline
destination.go                control-plane dataset, table, view, and search-index provisioning
indexmap.go                   row-position to original batch record-index mapping for retries
telemetry_views.go            self-telemetry SDK metric views filtered by configtelemetry.Level
writer_observer.go            telemetry recording hooks passed to internal/bigquery
*_test.go                     component unit tests and exporter-to-CLI round trips
generated_component_test.go   mdatagen-generated component lifecycle and factory tests
generated_package_test.go     hand-maintained exception (unit/integration goleak options)
integration_*_test.go         live BigQuery/GCS integration tests (//go:build integration)
internal/
  # Component packages
  bigquery/                   Storage Write API managedwriter wrapper, sizing, error classification
  clientinfo/                 User-Agent headers, Storage Write trace IDs, and BigQuery job labels
  diag/                       content-free diagnostic log fields and error-message sanitizer
  googlehttp/                 credentials and retained HTTP client/connection-pool helpers
  metadata/                   generated component status and hand-written self-telemetry
  offload/                    content-addressed cloud object storage payload offloading
  otlpjson/                   OTLP AnyValue and attribute bag encoding for BigQuery JSON
  protoenc/                   dynamic BigQuery-schema protobuf row encoder
  redact/                     step-0 attribute key and string value redaction
  schema/                     versioned table DDLs, companion views, dedup SQL, migration SQL
  transform/                  pdata-to-row transforms, structural limits, and log fingerprints
  # Shared packages
  testfakes/bqfake/           in-process Storage Write API and REST v2 test fake
  testsupport/                test helpers in a non-test package (must not import the root package)
  # Repo-only packages (kept under root internal/ for CLI and root round-trip reuse)
  cli/
    backfill/                 appends historical OTLP JSON archives from GCS into BigQuery
    quarantinereplay/         otel_quarantine extraction and OTLP replay
    testbench/                synthetic GenAI/MCP workload generator and benchmark runner
    validate/                 dataset preflight checks (schema, views, IAM, Storage Write)
  cliauth/                    shared Google Cloud auth and endpoint flags for operator CLIs
testdata/
  config.yaml                 configuration fixtures keyed by component ID
  otlp/                       synthetic OTLP SDK fixtures for component tests

# Shared directory with explicit subsets
docs/
  # Component reference
  config-inventory.md         configuration keys, defaults, and stability classes
  migration.md                configuration deprecation and schema migration guide
  cost-estimation.md          ingestion, storage, and query cost model
  schema-rationale.md         schema and write-path design rationale
  agent-frameworks.md         GenAI and MCP framework compatibility notes
  troubleshooting.md          symptom-to-remediation playbooks, config recipes, known limitations
  # Repo-only
  adr/                        architecture decision records
  architecture/               repository-level architecture notes
  operator-guides/            runbooks for repo-shipped CLIs and collector migrations
  quickstart.md               end-to-end setup, deployment, and verification walkthrough
  deployment-models.md        deployment topology comparisons
  ci-setup.md                 GitHub Actions and Workload Identity Federation setup
  benchmarks/                 recorded performance envelopes
  provenance.md               maintainer authorship and licensing declarations
  otel-registry-entry.yaml    OpenTelemetry ecosystem registry entry
  upstream/                   staged thin-wrapper PRs (contrib-pr-staging.md) and testbed files for contrib

# Repo-only: not part of the component
cmd/
  bq-otel-backfill/           GCS OTLP JSON archive backfill CLI
  bq-otel-testbench/          synthetic GenAI/MCP load benchmark CLI
  bq-otel-validate/           dataset preflight validation CLI (schema, views, IAM, Write)
  bq-quarantine-replay/       quarantine extraction and OTLP replay CLI
  healthcheck/                distroless container HTTP readiness/liveness probe
example/                      OCB manifests, Dockerfile, Compose, and collector configs
tools/
  repocheck/                  repository-wide conformance, deploy, dashboard, release checks
    testdata/registry/        vendored OpenTelemetry registry JSON schema
  internal/
    benchgate/                benchstat CSV timing and allocation regression gate CLI
    boundedfile/              bounded regular-file reader for repository CLI tools
    contribcheck/             staged upstream contrib wrapper verification (incl. stage/)
    covercheck/               core-package statement coverage floor enforcer
deploy/                       alerts, Cloud Run, continuous queries, Dataform, Helm, soak, Terraform
dashboards/                   Grafana and Looker Studio dashboards
scripts/
  check_apidiff.sh            root-package exported Go API compatibility check (apidiff)
  check_soak_thresholds.sh    soak benchmark JSON report threshold verifier
  run_collector_soak.sh       Collector soak benchmark runner (bqfake or live BigQuery)
  verify_contrib_gates.sh     staged opentelemetry-collector-contrib CI/donation gate runner
  release/                    release workflow scripts (preflight, container, exit-gate, promote)
.github/                      CI, release, soak, bench/fuzz, contrib, live-integration, and testbench-parity workflows, plus templates
```

Boundary and module conventions:

- **Go `internal/` visibility and import boundaries.** `internal/cli/` stays
  under root `internal/` rather than `cmd/internal/` because Go restricts
  `x/internal/y` imports to only code in the tree rooted at `x`, and
  exporter-to-CLI round-trip tests in the root package use those CLI packages
  alongside unexported exporter internals. Component production code must not
  import `internal/cli/` or `internal/cliauth/`, and `internal/testsupport/`
  must not import the root package to avoid an import cycle with root
  in-package tests.
- **`tools/` and `docs/` split.** `tools/repocheck/` holds repository-wide
  checks of `deploy/`, `dashboards/`, workflows, docs, and release assets,
  whereas `tools/internal/` holds helper packages and CI gates (`benchgate`,
  `boundedfile`, `contribcheck` for the staged upstream wrapper drafts in
  `docs/upstream/`, and `covercheck`). In `docs/`, component reference pages
  (configuration inventory, schema rationale, migration, cost estimation,
  agent frameworks, and troubleshooting; three of which the staged contrib
  README in `docs/upstream/contrib-pr-staging.md` links) are separate from
  repository-only pages (ADRs, architecture, benchmarks, CI setup, deployment
  models, operator guides, quickstart, provenance, registry metadata, and
  upstream donation staging).
- **Single Go module.** The repository remains one Go module (`go.mod` at the
  root alongside repo-only build, release, and governance files such as
  `Makefile`, `.goreleaser.yaml`, `Dockerfile.goreleaser`, `CODEOWNERS`,
  `SECURITY.md`, and `CHANGELOG.md`).
- **Intentional mdatagen exception.** `generated_package_test.go` is
  hand-maintained despite its standard `DO NOT EDIT` header because it chains
  unit-only and integration-only `goleak` options that `mdatagen` cannot
  express. `make mdatagen` writes `internal/metadata/generated_status.go`,
  `generated_component_test.go`, and `documentation.md`, while generated
  telemetry code remains hand-maintained in `internal/metadata/telemetry.go`.

All paths in this repository adhere to the component, shared, and repo-only
layout conventions documented above.

## Development

You need the Go toolchain named in `go.mod` and two tools that CI also runs:

- [golangci-lint](https://golangci-lint.run/welcome/install/) v2, configured by
  `.golangci.yml`;
- [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck), installed
  with `go install golang.org/x/vuln/cmd/govulncheck@latest`.

```bash
make fmt vet lint test   # the standard loop
make vuln                # govulncheck: known vulnerabilities reachable from this code
make tidy                # go mod tidy; CI fails if go.mod or go.sum would change
make bench               # every benchmark once, with allocation counts
make bench-compare       # benchstat: BASE_REF (default HEAD~1) vs the working tree
make fuzz                # every Fuzz target for FUZZTIME (default 30s) each
make integration-test    # live BigQuery; needs BQ_PROJECT and ADC
make mdatagen            # regenerate the files derived from metadata.yaml
```

CI runs gofmt, build, vet (with and without the `integration` build tag, plus
cross-OS `GOOS=freebsd` and `GOOS=solaris` `GOARCH=amd64` `CGO_ENABLED=0`
checks), `go mod tidy -diff`, `make mdatagen` followed by a clean-diff and
untracked-file check on the generated files
(`internal/metadata/generated_status.go`, `generated_component_test.go`, and
`documentation.md`), golangci-lint, govulncheck and the unit tests on every
pull request. The unit
tests run under `-race` in parallel jobs: `build (core)`, `build (testbench)`
and `build (repocheck)` share the packages between them, and
`build (client certificate)` runs the packages that build Google clients or
credentials again with `GOOGLE_API_USE_CLIENT_CERTIFICATE=true` to prove that
they do not depend on the credential and mTLS environment of the machine they
run on. `build (core)` also fails when any of the 11 core library packages
covers less than 80% of its statements; see
[Core library test coverage for contrib review](docs/upstream/outreach-and-governance.md#core-library-test-coverage-for-contrib-review).
The `build` check that pull requests need passes only when `build (checks)`
and every test job succeed.

No pull request CI job runs the live-BigQuery integration tests, because they
need real credentials and create billable resources
(`.github/workflows/live-integration.yml` runs them only on its daily schedule
and manual `workflow_dispatch` when the repository's GCP/BigQuery variables are
configured). If a change touches the write path or the auto-create logic, run
`make integration-test` against a scratch project and say so in the pull
request.

`make mdatagen` builds the `mdatagen` release that matches the Collector version
pinned in the Makefile, validates `metadata.yaml` against its schema, and copies
back three generated files: `internal/metadata/generated_status.go` and
`generated_component_test.go` (under the repository's license header) and
`documentation.md` (derived from the `telemetry` section, committed as written).
Only the Go telemetry code derived from `telemetry` is validated and then
discarded, because `internal/metadata/telemetry.go` is hand-written.
`generated_package_test.go` is not regenerated either: it carries goleak options
that mdatagen cannot express. CI runs the target and fails on any resulting diff
or uncommitted file, so keep the `telemetry` metrics (without the `otelcol_`
prefix) and attributes in ASCII order and give every metric a `stability`.

New Go files start with the same two-line header as the rest of the repository:

```go
// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0
```

## Compatibility

The exporter has two compatibility surfaces, and both follow the Collector's
[beta-tier component stability rules](https://github.com/open-telemetry/opentelemetry-collector/blob/main/docs/component-stability.md#beta)
as a pre-`v1.0.0` component:
breaking changes are rare, each one ships with a
migration path inside this repository, and
[`docs/migration.md`](docs/migration.md) is that path. Because the contrib
`Config` is a type alias of this library's `Config`, every change below is a
contrib change as well.

### Configuration changes

[`docs/config-inventory.md`](docs/config-inventory.md) lists every key with
its type, default, first release and stability class (`stable` or
`experimental`). `config_inventory_test.go` compares that table, the golden
map in the test, and the deprecation registry with the `Config` struct on
every run, so the rules below are enforced rather than remembered.

- **Adding a key.** It needs a default that leaves existing deployments
  unchanged (a new *required* option is not allowed; give it a sensible
  default instead). Add it to `configInventoryGolden` and to the table in
  `docs/config-inventory.md` in the same pull request; the test fails until
  both are there. At `v1.0.0`, only the 17 settled keys in
  `docs/config-inventory.md` (6 `write.backpressure.*` AIMD keys plus 11
  `v0.5.0` opt-in keys) remain `experimental`; new additive keys introduced
  after `v1.0.0` (`Since > v1.0.0`) may start as `experimental` if their
  default, bounds, or output format may still move. While `v1.0.0` is untagged
  in `CHANGELOG.md`, `tools/repocheck` cross-checks the `v1.0.0` GA freeze
  counts in `docs/migration.md` against `Since <= v1.0.0` rows in
  `docs/config-inventory.md`; once `## [1.0.0] - YYYY-MM-DD` is tagged, those
  historical `v1.0.0` freeze counts stay pinned (122 total, 105 `stable`, 17
  `experimental`) as post-`v1.0.0` keys are added or `experimental` keys
  graduate to `stable`.
- **Retuning an `experimental` key.** Changing its default, bounds, or output
  format is allowed in any release with a `CHANGELOG.md` entry. A `stable`
  key's meaning and default do not change within the `v1.x` line (breaking Go
  struct-field removals wait for `v2.0.0`).
- **Renaming or removing a key.** Never delete the field outright. In release
  N: add the replacement (if any), register the old key in
  `deprecatedConfigKeys` (`config_deprecation.go`) with `DeprecatedIn`,
  `RemovalEarliest` and the anchor of a new section in `docs/migration.md`,
  and add the row to the deprecated-keys table in `docs/config-inventory.md`.
  The old key keeps working, its value is applied to the replacement, and the
  exporter logs one `WARN` at startup linking to the migration section. The
  key stays accepted in N+1 and is removed no earlier than N+2 **and** six
  months after N. Setting both the old and the new key is a startup error.
  The test refuses a key that leaves `Config` without a registry entry, a
  registry entry whose anchor has no heading, and a removal release closer
  than two releases to the deprecation release. Within `v1.x`, keep the retired
  exported Go struct field on `Config` (or its nested config struct) until
  `v2.0.0` so `./scripts/check_apidiff.sh` stays compatible, switch its tag to
  `mapstructure:"-"` so YAML decoding routes through `deprecatedConfigKeys`,
  and add a `// Deprecated:` doc comment: from `N` until YAML removal,
  `config_deprecation_test.go` matches exported field names case-insensitively
  against the underscore-stripped YAML leaf under the same parent prefix (or
  via an explicit `retiredGoFields` `"StructType.FieldName"` selector when the
  Go field name differs from the YAML leaf, such as `Config.QueueSettings` for
  `sending_queue`); once YAML removal ships (no earlier than `N+2` and six
  months after `N`), delete the key from `configInventoryGolden`,
  `deprecatedConfigKeys`, and the deprecated-keys table in
  `docs/config-inventory.md` (so YAML rejects it at startup) and keep the
  retained `mapstructure:"-"` Go field authorized in `retiredGoFields` (with
  `RemovedIn` set to that removal release) until `v2.0.0`. Do not rename a
  released key by only changing its `mapstructure` tag in place: doing so
  leaves no `mapstructure:"-"` field for `retiredGoFields` to match after YAML
  removal (the inventory gate refuses any inventoried key that leaves `Config`
  without a `deprecatedConfigKeys` entry while its `configInventoryGolden` row
  is still present, and once that golden row is deleted, only the 24 settled
  keys—the 7 graduated transport keys plus the 17 `v1.0.0` `experimental`
  keys—still require a retirement record when no `mapstructure:"-"` field
  remains).
  Instead, add a new exported Go field for the replacement key, switch the old
  field to `mapstructure:"-"` with a `// Deprecated:` comment, and track the
  old field in `retiredGoFields` (with `RemovedIn` set to the actual removal
  release—no earlier than `N+2` and six months after `N`) until `v2.0.0`.
- **Release numbering.** N counts tagged releases of this repository until a
  thin wrapper ships in `opentelemetry-collector-contrib`, and contrib `v0.X.0`
  releases once it ships there. In `deprecatedConfigKeys` and
  `retiredGoFields`, `DeprecatedIn`, `RemovalEarliest`, and `RemovedIn` always
  record this module's post-`v1.0.0` tagged release (for example `v1.1.0` /
  `v1.3.0`) so `> v1.0.0` audit checks stay monotonic, while the corresponding
  contrib `v0.X.0` release is noted in `docs/migration.md`.

### Schema changes

The BigQuery table layout is a **versioned contract** that downstream queries
and dbt models pin against. Its version is `internal/schema.Version`, stamped
onto every BigQuery table via the four `otel_schema_*` table metadata labels
(`otel_schema_major`, `otel_schema_minor`, `otel_schema_patch`,
`otel_schema_variant`); it is independent of the Go module version and of the
contrib release version.

- Adding a nullable column, a companion view or a search index is an
  additive change and stays within the current schema version. It still gets
  a `CHANGELOG.md` entry.
- Renaming, retyping, removing or changing the mode of a column is a breaking
  change: it needs a new `internal/schema.Version`, a section in
  [`docs/migration.md`](docs/migration.md) with the migration steps, and
  migration tooling where feasible (`cmd/bq-otel-backfill` is the starting
  point). The exporter never alters an existing table in place.
- Every schema change updates `internal/schema` and the README table together,
  and the schema version history in `docs/migration.md` records the first
  release that writes each version.
- A change to the reasoning behind the layout, deduplication or delivery
  semantics is recorded in [`docs/schema-rationale.md`](docs/schema-rationale.md).
  Code comments point to that page, not to any document outside the repository.

### Go module API and 0.x Collector embeds

The `apidiff` job in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs
[`./scripts/check_apidiff.sh`](scripts/check_apidiff.sh) on every push to
`main` and every pull request. Once a canonical stable `v1.MINOR.PATCH` SemVer
tag exists (excluding prereleases such as `-rc.*` and build metadata via
`versionsort.suffix=-` plus exact `v1.MINOR.PATCH` filtering), the `apidiff`
job in `.github/workflows/ci.yml` fails on any incompatible change
(`apidiff -incompatible`) to exported symbols in the root package
(`package bigqueryexporter`) relative to the latest stable `v1.MINOR.PATCH` tag;
while the module is still pre-`v1.0.0`, CI runs `--baseline HEAD` so the
pinned tool build and invocation stay continuously verified without blocking
planned `0.x` API stabilization. At the `v1.0.0` release cut, add `apidiff` as
a required status check in the `main` branch ruleset so incompatible changes are
blocked from merging. Subpackages (`internal/...`, `cmd/...`, `tools/...`) are
excluded from this compatibility check.

#### Root-package exported symbol audit

The root package exports strictly the factory/wiring functions, configuration
structs, exported methods, and self-telemetry view helper below (zero exported
constants or package variables):

- **Functions (6):** `NewFactory`, `CreateDefaultConfig`,
  `CreateTracesExporter`, `CreateLogsExporter`, `CreateMetricsExporter`, and
  `TelemetryViews` (`(level configtelemetry.Level) []sdkmetric.View`).
- **Types (16):** `Config` (with methods `Config.Unmarshal`, `Config.Validate`,
  and `Config.ValidateForContract`), `AutoCreateConfig`, `BackpressureConfig`,
  `CredentialsConfig`, `EndpointConfig` (with method
  `EndpointConfig.HasTLSConfig`), `KeepaliveConfig`, `LimitsConfig`, `LogsConfig`,
  `OffloadConfig`, `QuarantineConfig`, `RedactionConfig`, `RoutingConfig`,
  `RoutingDestination` (with methods `RoutingDestination.MatchKey` and
  `RoutingDestination.TableForSignal`), `SearchIndexConfig`, `SignalConfig`, and
  `WriteConfig`.
  `(*Config).ValidateForContract` accepts an `internal/schema.Contract`
  parameter whose underlying type is `int`, so external callers could pass
  untyped integer constants; `(*Config).ValidateForContract` itself (along with
  internal `internal/schema` contract values) is outside `v1.x` compatibility
  guarantees and may be unexported prior to `v1.0.0`.

#### Upstream Collector pass-through boundary

Starting in `v1.x`, this library establishes an explicit pass-through boundary
for configuration and telemetry-filter types imported from OpenTelemetry
Collector `0.x` modules and `1.x` modules:

- **OpenTelemetry Collector `0.x` modules (unstable upstream APIs passed through):**
  - **`Config.TimeoutSettings` (`exporterhelper.TimeoutConfig`)**:
    Re-exported directly from `go.opentelemetry.io/collector/exporter/exporterhelper`
    (`0.x`) with `mapstructure:",squash"` so top-level `timeout` YAML
    configuration and `exporterhelper` wiring stay zero-translation.
  - **`Config.QueueSettings` (`configoptional.Optional[exporterhelper.QueueBatchConfig]`)**:
    Wraps `exporterhelper.QueueBatchConfig` (`0.x`) inside `configoptional.Optional`
    (`1.x`) for native Collector `sending_queue` and persistent storage semantics.
  - **`TelemetryViews(level configtelemetry.Level)` (`configtelemetry.Level`)**:
    Passes `go.opentelemetry.io/collector/config/configtelemetry.Level` through
    from `configtelemetry` (`0.x`) to filter OpenTelemetry Go SDK self-telemetry
    views (`[]sdkmetric.View`).
- **OpenTelemetry Collector `1.x` modules (stable upstream APIs passed through):**
  - **`Config.BackOffConfig` (`configretry.BackOffConfig`)**:
    Re-exported from `go.opentelemetry.io/collector/config/configretry` (`1.x`)
    for native Collector `retry_on_failure` configuration.
  - **`EndpointConfig.TLS` (`configtls.ClientConfig`)**:
    Re-exported from `go.opentelemetry.io/collector/config/configtls` (`1.x`) for
    custom root CAs, mTLS client certificates, server name overrides, and TLS
    version/cipher configuration (`endpoint.tls`).
  - **`CredentialsConfig.JSON` (`configopaque.String`)** and
    **`RedactionConfig.HMACKey` (`configopaque.String`)**:
    Use `go.opentelemetry.io/collector/config/configopaque` (`1.x`) for redacted
    inline credential JSON (`credentials.json`) and pseudonymization HMAC secret
    (`redaction.hmac_key`) formatting.

Google-authored exported symbols and field signatures remain backward-compatible
across `v1.x` minor releases under `./scripts/check_apidiff.sh`. Because
`apidiff` treats imported named types as opaque, internal field additions or
changes inside upstream `0.x` Collector pass-through types
(`exporterhelper.TimeoutConfig`, `exporterhelper.QueueBatchConfig`,
`configtelemetry.Level`) will not fail `./scripts/check_apidiff.sh` and should
be called out explicitly in release notes, whereas an upstream type rename or
module relocation alters root-package signatures and fails `apidiff`. Breaking
changes inside upstream `0.x` Collector pass-through types occur only on
explicit, coordinated dependency upgrades rather than breaking-wrapper churn
inside this module. For downstream `opentelemetry-collector-contrib` alignment,
the wrapper aliases `type Config = bqotel.Config` and documents a proposed
`checkapi` strategy for upstream maintainer review in
[`docs/upstream/contrib-pr-staging.md`](docs/upstream/contrib-pr-staging.md).

## Security and conduct

Report suspected vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md). Everyone taking part in the project is expected to
follow the [Code of Conduct](CODE_OF_CONDUCT.md).
