# Operations Runbook (`OPS.md`)

## Architecture & Guarantees
- **Package:** `@datadock-labs/event-schema-breaking-gate` (Node ESM, `>=18`, GitHub Action `runs: using: "node24"`).
- **Dependencies:** Zero runtime and zero dev dependencies (`dependencies: {}`, `devDependencies: {}`).
- **External Binaries:** None required (`buf`, `avro-tools`, `protoc`, Java/JVM are not needed).
- **Network / Data:** Zero outbound network egress (`externalEgress: false`), zero API keys, zero telemetry, zero PII collection (`piiCollected: false`).
- **Privacy Policy:** `https://datadock-labs.github.io/privacy/github-event-schema-gate.html`
- **Git Execution Safety:** Uses `execFileSync('git', [...])` without shell invocation; all refs are rejected if empty, starting with `-`, or containing whitespace/NUL.

## Verification
```bash
npm test
node bin/cli.mjs rules --json
node bin/cli.mjs scan . --json
```

## Release Checklist
1. Confirm `action.yml` specifies `using: "node24"`, `main: "bin/action-entry.mjs"`, `branding` (`git-pull-request` / `purple`), and `description` is `<= 125` characters.
2. Confirm `package.json` has `dependencies: {}` and `devDependencies: {}`.
3. Confirm all repository files are UTF-8 (no BOM) with LF line endings.
4. Run `npm test` — all tests must pass with zero failures across Node 20/24 on Linux and Windows.
5. Tag release (`v1.0.0` and moving major tag `v1`) only after user/orchestrator approval.
