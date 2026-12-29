# Event Schema Breaking-Change Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) that blocks breaking event schema changes and wire-compatibility regressions across **Kafka, Apache Avro (`.avsc`), Protocol Buffers (`.proto`), AsyncAPI 2.x/3.x (`.yaml`/`.yml`/`.json`), and JSON Event Schema** before merge.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero external binaries** — no `buf`, `avro-tools`, `protoc`, or JVM required
- **Zero API keys, zero network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **14 deterministic rules (`EVT-001`..`EVT-014`)** shared across the DataDock Labs suite
- **Full Schema Registry compatibility modes**: `BACKWARD`, `FORWARD`, and `FULL`
- **Deterministic outputs**: SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (with CWE-1236 formula neutralization)
- **Safe git diff**: `execFileSync` without shell invocation and strict ref validation (option-injection resistant)

## GitHub Action Usage (`node24`)

### PR Git-Diff Mode (Auto-detected)

```yaml
name: Event Schema Gate

on:
  pull_request:

jobs:
  schema-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: datadock-labs/event-schema-breaking-gate@v1
        with:
          compatibility: BACKWARD
          fail-on: error
          sarif-file: event-schema.sarif
          csv-file: event-schema.csv
          json-file: event-schema.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: event-schema.sarif
```

### Directory-Diff Mode (No Git History Needed)

```yaml
- uses: datadock-labs/event-schema-breaking-gate@v1
  with:
    base-dir: schemas/v1
    path: schemas/v2
    compatibility: FULL
    strict: "true"
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan relative to workspace root (or absolute path). |
| `base-dir` | `""` | Base schema directory for directory diff mode (mutually exclusive with `base-ref`). |
| `base-ref` | `""` | Base git ref/SHA for PR diff mode. Auto-detected on `pull_request` events when empty. |
| `head-ref` | `""` | Head git ref/SHA for PR diff mode. Defaults to `HEAD`. |
| `compatibility` | `BACKWARD` | Compatibility mode for diff checks: `BACKWARD`, `FORWARD`, or `FULL`. |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `EVT-011,EVT-013`). |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV report. |
| `json-file` | `""` | Output path for deterministic SHA-256 JSON report envelope. |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `breaking-changes` | Count of breaking-change evolution diff findings (`EVT-004`, `EVT-005`, `EVT-009`, `EVT-010`, `EVT-012`). |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `total` | Total findings across all severities. |
| `sarif-file` | Written SARIF report path, if requested. |

## Standalone CLI Usage

```bash
# Static governance scan across Avro, Protobuf, AsyncAPI, and JSON Event Schemas
node bin/cli.mjs scan ./schemas

# Git PR diff mode
node bin/cli.mjs diff --base origin/main --head HEAD --compatibility FULL --sarif results.sarif

# Directory diff mode
node bin/cli.mjs diff --base-dir ./schemas-v1 ./schemas-v2 --compatibility BACKWARD --csv results.csv

# Direct file-to-file diff mode
node bin/cli.mjs diff order.v1.avsc order.v2.avsc --compatibility FULL --json

# Machine-readable JSON with SHA-256 integrity envelope
node bin/cli.mjs scan ./schemas --json

# List all 14 deterministic rules
node bin/cli.mjs rules --json
```

Exit codes: `0` pass · `1` policy violation exceeded threshold · `2` usage/config/git/runtime error.

## Rules (`EVT-001`..`EVT-014`)

| Rule ID | Family | Severity | Description |
| --- | --- | --- | --- |
| `EVT-001` | `avro` | `warning` | Avro missing namespace or invalid identifier naming. |
| `EVT-002` | `avro` | `warning` / `error` | Avro field missing default or invalid nullable union order (`null` must be first when `default: null`). |
| `EVT-003` | `avro` | `warning` / `error` | Avro enum missing fallback default symbol or default absent from `symbols`. |
| `EVT-004` | `avro-diff` | `error` | Avro breaking field removal, rename without `aliases`, or incompatible type change. |
| `EVT-005` | `avro-diff` | `error` | Avro breaking new field without default or enum symbol removal/addition without fallback default. |
| `EVT-006` | `protobuf` | `warning` / `error` | Protobuf missing `syntax`/`edition` or invalid/missing `package` declaration. |
| `EVT-007` | `protobuf` | `error` | Protobuf enum missing zero value (`= 0`) or duplicate/reserved tag or name collision. |
| `EVT-008` | `protobuf` | `warning` / `error` | Protobuf deprecated `required` field or `float`/`double` financial/money field. |
| `EVT-009` | `protobuf-diff` | `error` | Protobuf deleted field without `reserved` tag/name, reused tag, or incompatible wire-type change. |
| `EVT-010` | `protobuf-diff` | `error` | Protobuf removed enum value without `reserved`, renamed package/message/enum, or cardinality/`oneof` change. |
| `EVT-011` | `asyncapi` | `warning` / `error` | AsyncAPI / JSON Event Schema missing `defaultContentType`, version (`info.version`/`$id`), or `additionalProperties`. |
| `EVT-012` | `asyncapi-diff` | `error` | AsyncAPI / JSON Event Schema removed channel/message/property, newly required field without default, or incompatible type/enum change. |
| `EVT-013` | `common` | `warning` | Unbounded array/map/bytes/string payload without limit or direct recursive nesting. |
| `EVT-014` | `common` | `error` | Unannotated PII/sensitive field (`ssn`, `password`, `iban`, `credit_card`, `secret`, `token`, etc.). |

## Configuration (`.datadock-policy.json`)

```json
{
  "compatibilityMode": "BACKWARD",
  "failOn": "error",
  "strict": false,
  "enforceAvroDefaults": true,
  "enforceAdditionalProperties": true,
  "enforcePayloadBounds": true,
  "enforcePiiAnnotations": true,
  "disableRules": [],
  "ruleSeverities": {
    "EVT-013": "error"
  },
  "ignorePaths": ["examples/legacy"]
}
```

## Privacy & Security

This action runs 100% locally inside your GitHub Actions runner with zero outbound network requests, zero API keys, and zero telemetry. Read the full privacy policy at [https://datadock-labs.github.io/privacy/github-event-schema-gate.html](https://datadock-labs.github.io/privacy/github-event-schema-gate.html).

## DataDock Labs Suite

This action shares the exact 14-rule deterministic engine with:

- **VS Code & Open VSX (M35):** [Event Schema Evolution Guard](https://github.com/datadock-labs/event-schema-evolution-guard) — live diagnostics, Quick Fixes, SARIF 2.1.0 & stdio MCP server.
- **JetBrains Marketplace (M38, `#37933`):** Event Schema Evolution Guard for IntelliJ IDEA, PyCharm, GoLand, WebStorm & Rider.
- **Azure DevOps Pipelines (M43):** DataDock API & Event Schema Breaking-Change Gate (`datadock-labs.api-event-schema-gate`).
- **GitHub Actions (Sibling):** [API Contract Diff & IaC Blast-Radius Gate](https://github.com/datadock-labs/api-iac-blast-gate).

## License

MIT — Copyright (c) 2026 DataDock Labs.
