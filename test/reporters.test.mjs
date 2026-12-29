import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  runPolicyGate,
} from '../src/index.js';
import { sha256Hex } from '../src/core/utils.js';

function sampleReport(findingsOverride = null) {
  const defaultFindings = [
    {
      ruleId: 'EVT-014',
      family: 'common',
      title: 'PII',
      severity: 'error',
      file: 'events\\user.avsc',
      line: 5,
      message: '=SUM(A1:A2) unannotated ssn',
      evidence: 'ssn',
      recommendation: 'Encrypt, tokenize, or redact',
    },
    {
      ruleId: 'EVT-002',
      family: 'avro',
      title: 'Default',
      severity: 'warning',
      file: 'events/order.avsc',
      line: 10,
      message: 'Missing default on | field',
      evidence: 'id',
      recommendation: 'Add default',
    },
  ];
  return {
    tool: {
      name: 'event-schema-breaking-gate',
      version: '1.0.0',
      informationUri: 'https://github.com/datadock-labs/event-schema-breaking-gate',
    },
    status: 'fail',
    failed: true,
    mode: 'diff',
    compatibility: 'FULL',
    baseRef: 'main',
    headRef: 'HEAD',
    failOn: 'error',
    strict: false,
    externalEgress: false,
    piiCollected: false,
    rulesEvaluated: ['EVT-002', 'EVT-014'],
    counts: {
      filesScanned: 2,
      schemasScanned: 2,
      schemasDiffed: 1,
      breakingChanges: 0,
      errors: 1,
      warnings: 1,
      notes: 0,
      total: (findingsOverride || defaultFindings).length,
    },
    summarySha256: 'abc123def456',
    durationMs: 7,
    findings: findingsOverride || defaultFindings,
  };
}

describe('Reporters (SARIF 2.1.0, CSV, JSON, Markdown)', () => {
  it('formatSarif produces valid SARIF 2.1.0 with POSIX URIs, ruleIndex, and offline properties', () => {
    const sarif = JSON.parse(formatSarif(sampleReport()));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    const run = sarif.runs[0];
    assert.equal(run.tool.driver.name, 'event-schema-breaking-gate');
    assert.equal(run.tool.driver.rules.length, 2);
    assert.equal(run.properties.externalEgress, false);
    assert.equal(run.properties.piiCollected, false);
    assert.equal(run.properties.compatibilityMode, 'FULL');
    assert.equal(run.properties.summarySha256, 'abc123def456');
    assert.equal(run.results.length, 2);
    assert.equal(run.results[0].locations[0].physicalLocation.artifactLocation.uri, 'events/user.avsc');
    assert.equal(run.results[0].locations[0].physicalLocation.artifactLocation.uriBaseId, '%SRCROOT%');
    assert.equal(run.results[0].ruleIndex, 1);
  });

  it('formatCsv emits RFC 4180 CRLF lines and neutralizes formula injection (CWE-1236)', () => {
    const csv = formatCsv(sampleReport());
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.endsWith('\r\n'));
    const lines = csv.trimEnd().split('\r\n');
    assert.equal(lines.length, 3);
    assert.equal(lines[0], 'severity,ruleId,family,file,line,message,recommendation');
    assert.ok(lines[1].includes("'=SUM(A1:A2) unannotated ssn"), `Expected neutralized formula in: ${lines[1]}`);
    assert.ok(lines[1].includes('"Encrypt, tokenize, or redact"'));
  });

  it('formatJson wraps report with verifiable SHA-256 integrity envelope', () => {
    const parsed = JSON.parse(formatJson(sampleReport()));
    assert.equal(parsed.externalEgress, false);
    assert.equal(parsed.piiCollected, false);
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    assert.match(parsed.integrity.sha256, /^[0-9a-f]{64}$/);

    const body = { ...parsed };
    delete body.integrity;
    assert.equal(sha256Hex(JSON.stringify(body)), parsed.integrity.sha256);
  });

  it('formatMarkdown escapes table pipes, includes SHA-256 digest, and caps rows at 50', () => {
    const md = formatMarkdown(sampleReport());
    assert.ok(md.includes('Event Schema Breaking-Change Gate'));
    assert.ok(md.includes('`FULL`'));
    assert.ok(md.includes('`abc123def456`'));
    assert.ok(md.includes('Missing default on \\| field'));

    const many = Array.from({ length: 65 }, (_, i) => ({
      ruleId: 'EVT-013',
      family: 'common',
      severity: 'warning',
      file: `s${i}.avsc`,
      line: 1,
      message: `Unbounded ${i}`,
      recommendation: 'Bound it',
    }));
    const capped = formatMarkdown(sampleReport(many));
    assert.ok(capped.includes('Showing first 50 of 65 findings'));
  });

  it('runPolicyGate summarySha256 is deterministic across repeated runs', () => {
    const scan = {
      mode: 'scan',
      files: [{
        path: 'a.avsc',
        kind: 'avro',
        isBinary: false,
        content: JSON.stringify({ type: 'record', name: 'A', namespace: 'com.x', fields: [{ name: 'id', type: 'string' }] }),
      }],
      diffPairs: [],
    };
    const r1 = runPolicyGate(scan, { compatibilityMode: 'BACKWARD' });
    const r2 = runPolicyGate(scan, { compatibilityMode: 'BACKWARD' });
    assert.equal(r1.summarySha256, r2.summarySha256);
    assert.match(r1.summarySha256, /^[0-9a-f]{64}$/);
  });
});
