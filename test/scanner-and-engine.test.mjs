import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ConfigError,
  GitDiffError,
  classifyFile,
  resolveConfig,
  runPolicyGate,
  scanDirectory,
  scanDirectoryDiff,
  scanGitDiff,
  validateGitRef,
} from '../src/index.js';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeRel(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

function git(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

describe('Scanner, Policy Config, Directory Diff & Real Git Diff', () => {
  it('classifyFile accurately distinguishes schema files and ignores non-schema files', () => {
    assert.equal(classifyFile('events/order.avsc', '{}'), 'avro');
    assert.equal(classifyFile('proto/order.proto', ''), 'protobuf');
    assert.equal(classifyFile('api/asyncapi.yaml', 'asyncapi: "2.6.0"'), 'asyncapi');
    assert.equal(classifyFile('schemas/order.yaml', 'info:\n  title: x'), 'asyncapi');
    assert.equal(classifyFile('schemas/openapi.yaml', 'openapi: "3.0.3"'), 'ignore');
    assert.equal(classifyFile('schemas/docker-compose.yml', 'services:\n  web:'), 'ignore');
    assert.equal(classifyFile('events/order.schema.json', '{"type":"object"}'), 'json-schema');
    assert.equal(classifyFile('package.json', '{"type":"record"}'), 'ignore');
    assert.equal(classifyFile('action.yml', 'name: x'), 'ignore');
    assert.equal(classifyFile('README.md', '# Hi'), 'ignore');
  });

  it('resolveConfig loads .datadock-policy.json, merges overrides, and rejects invalid values', () => {
    const tmp = makeTempDir('evt-cfg-');
    try {
      writeRel(tmp, '.datadock-policy.json', JSON.stringify({
        compatibilityMode: 'FULL',
        failOn: 'warning',
        disableRules: ['EVT-001'],
        ruleSeverities: { 'EVT-013': 'off' },
        ignorePaths: ['legacy'],
      }));
      const cfg = resolveConfig({ rootDir: tmp, overrides: { disableRules: 'EVT-006' } });
      assert.equal(cfg.compatibilityMode, 'FULL');
      assert.equal(cfg.failOn, 'warning');
      assert.deepEqual(cfg.disableRules, ['EVT-001', 'EVT-006']);
      assert.equal(cfg.ruleSeverities['EVT-013'], 'off');
      assert.ok(cfg.ignorePaths.includes('legacy'));

      assert.throws(() => resolveConfig({ rootDir: tmp, configPath: 'missing.json' }), ConfigError);
      assert.throws(() => resolveConfig({ rootDir: tmp, overrides: { compatibilityMode: 'BOGUS' } }), ConfigError);
      assert.throws(() => resolveConfig({ rootDir: tmp, overrides: { failOn: 'maybe' } }), ConfigError);
      assert.throws(() => resolveConfig({ rootDir: tmp, overrides: { ruleSeverities: { 'EVT-001': 'fatal' } } }), ConfigError);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('scanDirectory ignores node_modules/custom paths and applies disableRules/ruleSeverities off', () => {
    const tmp = makeTempDir('evt-scan-');
    try {
      writeRel(tmp, 'schemas/bad.avsc', JSON.stringify({
        type: 'record',
        name: 'Bad',
        fields: [{ name: 'ssn', type: 'string' }],
      }));
      writeRel(tmp, 'ignored/skip.avsc', '{ bad');
      const cfg = resolveConfig({
        rootDir: tmp,
        overrides: { ignorePaths: ['ignored'], disableRules: ['EVT-001'], ruleSeverities: { 'EVT-014': 'off' } },
      });
      const scan = scanDirectory(tmp, cfg);
      const report = runPolicyGate(scan, cfg);
      assert.equal(report.counts.schemasScanned, 1);
      assert.equal(report.findings.some((f) => f.ruleId === 'EVT-001'), false);
      assert.equal(report.findings.some((f) => f.ruleId === 'EVT-014'), false);
      assert.equal(report.findings.some((f) => f.ruleId === 'EVT-002'), true);
      assert.equal(report.status, 'pass');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('scanDirectoryDiff detects modified breaking changes and deleted schemas', () => {
    const base = makeTempDir('evt-d-base-');
    const head = makeTempDir('evt-d-head-');
    try {
      writeRel(base, 'order.proto', 'syntax = "proto3";\npackage p;\nmessage Order { string id = 1; string old = 2; }\n');
      writeRel(base, 'deleted.avsc', JSON.stringify({ type: 'record', name: 'Del', namespace: 'com.x', fields: [] }));
      writeRel(head, 'order.proto', 'syntax = "proto3";\npackage p;\nmessage Order { string id = 1; }\n');

      const cfg = resolveConfig({ rootDir: head, overrides: { compatibilityMode: 'BACKWARD' } });
      const scan = scanDirectoryDiff(base, head, cfg);
      const report = runPolicyGate(scan, cfg);
      assert.equal(report.mode, 'dir-diff');
      assert.equal(report.status, 'fail');
      assert.equal(report.counts.schemasDiffed, 2);
      assert.ok(report.counts.breakingChanges >= 2);
      assert.ok(report.findings.some((f) => f.ruleId === 'EVT-009'));
      assert.ok(report.findings.some((f) => f.ruleId === 'EVT-004' && f.file === 'deleted.avsc'));
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
      fs.rmSync(head, { recursive: true, force: true });
    }
  });

  it('validateGitRef rejects empty, option-injection, whitespace, and NUL refs', () => {
    assert.equal(validateGitRef('origin/main', 'base-ref'), 'origin/main');
    assert.throws(() => validateGitRef('', 'base-ref'), GitDiffError);
    assert.throws(() => validateGitRef('--exec=sh', 'base-ref'), GitDiffError);
    assert.throws(() => validateGitRef('-p', 'base-ref'), GitDiffError);
    assert.throws(() => validateGitRef('main feature', 'base-ref'), GitDiffError);
    assert.throws(() => validateGitRef('main\0bad', 'base-ref'), GitDiffError);
  });

  it('scanGitDiff detects breaking changes, deletions, and works from monorepo subdirectory', () => {
    const repo = makeTempDir('evt-git-');
    try {
      git(repo, ['init', '-b', 'main']);
      git(repo, ['config', 'user.email', 'test@datadock.local']);
      git(repo, ['config', 'user.name', 'DataDock Test']);

      writeRel(repo, 'services/events/order.avsc', JSON.stringify({
        type: 'record',
        name: 'Order',
        namespace: 'com.datadock.orders',
        fields: [{ name: 'id', type: 'string', default: '' }],
      }, null, 2));
      writeRel(repo, 'services/events/removed.proto', 'syntax = "proto3";\npackage p;\nmessage Gone { string id = 1; }\n');
      git(repo, ['add', '.']);
      git(repo, ['commit', '-m', 'base schemas']);
      const baseSha = git(repo, ['rev-parse', 'HEAD']).trim();

      writeRel(repo, 'services/events/order.avsc', JSON.stringify({
        type: 'record',
        name: 'Order',
        namespace: 'com.datadock.orders',
        fields: [
          { name: 'id', type: 'string', default: '' },
          { name: 'amount', type: 'int' },
        ],
      }, null, 2));
      fs.rmSync(path.join(repo, 'services/events/removed.proto'));
      git(repo, ['add', '-A']);
      git(repo, ['commit', '-m', 'breaking change']);
      const headSha = git(repo, ['rev-parse', 'HEAD']).trim();

      const cfg = resolveConfig({ rootDir: path.join(repo, 'services/events'), overrides: { compatibilityMode: 'BACKWARD' } });
      const scan = scanGitDiff(path.join(repo, 'services/events'), { baseRef: baseSha, headRef: headSha }, cfg);
      const report = runPolicyGate(scan, cfg);

      assert.equal(report.mode, 'diff');
      assert.equal(report.status, 'fail');
      assert.equal(report.counts.schemasDiffed, 2);
      assert.ok(report.findings.some((f) => f.ruleId === 'EVT-005' && f.file === 'order.avsc'));
      assert.ok(report.findings.some((f) => f.ruleId === 'EVT-010' && f.file === 'removed.proto'));
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });
});
