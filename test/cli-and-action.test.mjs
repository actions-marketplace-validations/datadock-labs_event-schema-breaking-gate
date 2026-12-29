import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'cli.mjs');
const ACTION_PATH = path.join(REPO_ROOT, 'bin', 'action-entry.mjs');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeRel(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

function runNode(scriptPath, args = [], env = {}) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: REPO_ROOT,
    env: { ...process.env, ...env },
    encoding: 'utf8',
  });
}

function git(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function parseGitHubOutput(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    if (!line) continue;
    const eq = line.indexOf('=');
    if (eq > 0) out[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return out;
}

describe('CLI & GitHub Action E2E', () => {
  it('CLI: --help, --version, and rules --json expose all 14 EVT rules', () => {
    const help = runNode(CLI_PATH, ['--help']);
    assert.equal(help.status, 0);
    assert.ok(help.stdout.includes('Event Schema Breaking-Change Gate'));

    const ver = runNode(CLI_PATH, ['--version']);
    assert.equal(ver.status, 0);
    assert.equal(ver.stdout.trim(), '1.0.0');

    const rules = runNode(CLI_PATH, ['rules', '--json']);
    assert.equal(rules.status, 0);
    const list = JSON.parse(rules.stdout);
    assert.equal(list.length, 14);
    assert.equal(list[0].id, 'EVT-001');
    assert.equal(list[13].id, 'EVT-014');

    const avroRules = runNode(CLI_PATH, ['rules', '--family', 'avro', '--json']);
    assert.equal(avroRules.status, 0);
    assert.equal(JSON.parse(avroRules.stdout).length, 3);
  });

  it('CLI: scan passes on clean schema (0), fails on error (1), and supports --strict & --fail-on none', () => {
    const tmp = makeTempDir('evt-cli-scan-');
    try {
      writeRel(tmp, 'clean.avsc', JSON.stringify({
        type: 'record',
        name: 'Clean',
        namespace: 'com.datadock',
        fields: [{ name: 'id', type: 'string', default: '' }],
      }));
      assert.equal(runNode(CLI_PATH, ['scan', tmp]).status, 0);

      writeRel(tmp, 'warn.avsc', JSON.stringify({
        type: 'record',
        name: 'Warn',
        fields: [{ name: 'id', type: 'string', default: '' }],
      }));
      assert.equal(runNode(CLI_PATH, ['scan', tmp]).status, 0);
      assert.equal(runNode(CLI_PATH, ['scan', tmp, '--strict']).status, 1);

      writeRel(tmp, 'err.avsc', JSON.stringify({
        type: 'record',
        name: 'Err',
        namespace: 'com.datadock',
        fields: [{ name: 'ssn', type: 'string', default: '' }],
      }));
      assert.equal(runNode(CLI_PATH, ['scan', tmp]).status, 1);
      assert.equal(runNode(CLI_PATH, ['scan', tmp, '--fail-on', 'none']).status, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI: direct file-to-file diff writes SARIF, CSV, and JSON integrity envelope', () => {
    const tmp = makeTempDir('evt-cli-fdiff-');
    try {
      const f1 = writeRel(tmp, 'v1.proto', 'syntax = "proto3";\npackage p;\nmessage M { string id = 1; int32 n = 2; }\n');
      const f2 = writeRel(tmp, 'v2.proto', 'syntax = "proto3";\npackage p;\nmessage M { string id = 1; string n = 2; }\n');
      const sarif = path.join(tmp, 'out.sarif');
      const csv = path.join(tmp, 'out.csv');
      const jsonFile = path.join(tmp, 'out.json');

      const res = runNode(CLI_PATH, ['diff', f1, f2, '--compatibility', 'FULL', '--sarif', sarif, '--csv', csv, '--json-file', jsonFile, '--markdown']);
      assert.equal(res.status, 1);
      assert.ok(res.stdout.includes('FAIL'));
      assert.ok(fs.existsSync(sarif));
      assert.ok(fs.existsSync(csv));
      assert.ok(fs.existsSync(jsonFile));
      assert.equal(JSON.parse(fs.readFileSync(sarif, 'utf8')).version, '2.1.0');
      assert.equal(JSON.parse(fs.readFileSync(jsonFile, 'utf8')).integrity.algorithm, 'SHA-256');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI: invalid command/flags return exit code 2', () => {
    assert.equal(runNode(CLI_PATH, ['unknown']).status, 2);
    assert.equal(runNode(CLI_PATH, ['diff']).status, 2);
    assert.equal(runNode(CLI_PATH, ['diff', '--base', '-bad']).status, 2);
    assert.equal(runNode(CLI_PATH, ['diff', '--base', 'main', '--base-dir', '.']).status, 2);
  });

  it('Action: directory diff mode writes outputs, annotations, step summary, and reports', () => {
    const tmp = makeTempDir('evt-act-dir-');
    try {
      writeRel(tmp, 'v1/order.avsc', JSON.stringify({
        type: 'record', name: 'Order', namespace: 'com.x', fields: [{ name: 'id', type: 'string', default: '' }],
      }));
      writeRel(tmp, 'v2/order.avsc', JSON.stringify({
        type: 'record', name: 'Order', namespace: 'com.x', fields: [{ name: 'id', type: 'string', default: '' }, { name: 'tier', type: 'string' }],
      }));
      const outputPath = path.join(tmp, 'gh-output.txt');
      const summaryPath = path.join(tmp, 'gh-summary.md');

      const res = runNode(ACTION_PATH, [], {
        GITHUB_WORKSPACE: tmp,
        INPUT_BASE_DIR: 'v1',
        INPUT_PATH: 'v2',
        INPUT_COMPATIBILITY: 'BACKWARD',
        INPUT_SARIF_FILE: 'reports/out.sarif',
        INPUT_CSV_FILE: 'reports/out.csv',
        INPUT_JSON_FILE: 'reports/out.json',
        INPUT_WRITE_SUMMARY: 'true',
        GITHUB_OUTPUT: outputPath,
        GITHUB_STEP_SUMMARY: summaryPath,
      });

      assert.equal(res.status, 1);
      assert.ok(res.stdout.includes('::error file=order.avsc'));
      const outputs = parseGitHubOutput(fs.readFileSync(outputPath, 'utf8'));
      assert.equal(outputs.status, 'fail');
      assert.ok(Number(outputs['breaking-changes']) >= 1);
      assert.ok(Number(outputs.errors) >= 1);
      assert.ok(Number(outputs.total) >= 1);
      assert.equal(outputs['sarif-file'], 'reports/out.sarif');
      assert.ok(fs.readFileSync(summaryPath, 'utf8').includes('SHA-256 Digest'));
      assert.ok(fs.existsSync(path.join(tmp, 'reports/out.sarif')));
      assert.ok(fs.existsSync(path.join(tmp, 'reports/out.csv')));
      assert.ok(fs.existsSync(path.join(tmp, 'reports/out.json')));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('Action: auto-detects pull_request base/head SHAs from GITHUB_EVENT_PATH', () => {
    const repo = makeTempDir('evt-act-pr-');
    try {
      git(repo, ['init', '-b', 'main']);
      git(repo, ['config', 'user.email', 'test@datadock.local']);
      git(repo, ['config', 'user.name', 'DataDock Test']);
      writeRel(repo, 'event.proto', 'syntax = "proto3";\npackage p;\nmessage E { string id = 1; string tag = 2; }\n');
      git(repo, ['add', '.']);
      git(repo, ['commit', '-m', 'base']);
      const baseSha = git(repo, ['rev-parse', 'HEAD']).trim();

      writeRel(repo, 'event.proto', 'syntax = "proto3";\npackage p;\nmessage E { string id = 1; }\n');
      git(repo, ['add', '.']);
      git(repo, ['commit', '-m', 'head']);
      const headSha = git(repo, ['rev-parse', 'HEAD']).trim();

      const eventPath = writeRel(repo, '.event.json', JSON.stringify({
        pull_request: { base: { sha: baseSha }, head: { sha: headSha } },
      }));
      const outputPath = path.join(repo, '.gh-output.txt');

      const res = runNode(ACTION_PATH, [], {
        GITHUB_WORKSPACE: repo,
        GITHUB_EVENT_NAME: 'pull_request',
        GITHUB_EVENT_PATH: eventPath,
        GITHUB_OUTPUT: outputPath,
        INPUT_PATH: '.',
        INPUT_COMPATIBILITY: 'FULL',
        INPUT_DISABLE_RULES: 'EVT-006',
      });

      assert.equal(res.status, 1);
      const outputs = parseGitHubOutput(fs.readFileSync(outputPath, 'utf8'));
      assert.equal(outputs.status, 'fail');
      assert.equal(outputs['breaking-changes'], '2');
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('Action: rejects mutually exclusive base-dir and base-ref with exit code 2', () => {
    const tmp = makeTempDir('evt-act-err-');
    try {
      const res = runNode(ACTION_PATH, [], {
        GITHUB_WORKSPACE: tmp,
        INPUT_BASE_DIR: 'v1',
        INPUT_BASE_REF: 'main',
      });
      assert.equal(res.status, 2);
      assert.ok(res.stdout.includes('mutually exclusive'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
