# Changelog

All notable changes to `@datadock-labs/event-schema-breaking-gate` will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Zero-dependency pure-JS event schema engine (`src/core/`) implementing all 14 deterministic DataDock rules (`EVT-001`..`EVT-014`) across Apache Avro (`.avsc`), Protocol Buffers (`.proto`), AsyncAPI 2.x/3.x (`.yaml`/`.yml`/`.json`), and JSON Event Schema (`.schema.json`).
- `BACKWARD`, `FORWARD`, and `FULL` wire-compatibility diff engine (`diffSchemas(base, head, mode)`) covering Avro union ordering/defaults/aliases/promotions, Protobuf reserved tags/names/wire-type changes/single-line blocks/enum zero/cardinality/oneof, AsyncAPI channel/message/schema evolution, and deleted schema detection.
- Static governance checks for unbounded payloads/self-recursion (`EVT-013`), unannotated PII/sensitive fields (`EVT-014`), and Protobuf float/double money fields (`EVT-008`).
- Safe directory, directory-diff (`base-dir`), and git-diff (`base-ref`/`head-ref`) scanner (`src/core/scanner.js`) using `execFileSync` with option-injection protection and monorepo subdirectory support.
- Policy configuration loader (`.datadock-policy.json`) and evaluation engine (`src/core/config.js`, `src/core/engine.js`).
- Deterministic reporters: SARIF 2.1.0, RFC 4180 CRLF CSV (with CWE-1236 formula neutralization), SHA-256 JSON integrity envelope, and GitHub Step Summary Markdown table with SHA-256 digest.
- GitHub Marketplace Action `node24` entry point (`bin/action-entry.mjs`, `action.yml`) with PR ref auto-detection, workflow command annotations (`::error`/`::warning`), `GITHUB_STEP_SUMMARY`, and `GITHUB_OUTPUT`.
- Standalone CLI (`bin/cli.mjs`) supporting `scan`, `diff` (git ref, directory, or file pair), and `rules`.
- Cross-platform `node:test` test suite covering static rules, `BACKWARD`/`FORWARD`/`FULL` diffs, real git repo diffs, directory diffs, reporters, Action E2E, CLI E2E, and UTF-8 LF no-BOM / zero-egress hygiene.
