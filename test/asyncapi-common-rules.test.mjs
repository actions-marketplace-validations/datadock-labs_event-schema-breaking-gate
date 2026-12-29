import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseYaml, scanAsyncApiOrJsonSchema } from '../src/index.js';

describe('AsyncAPI, JSON Event Schema & YAML Parser (EVT-011, EVT-013, EVT-014)', () => {
  it('passes a well-governed AsyncAPI 2.x YAML document with zero findings', () => {
    const doc = `
asyncapi: "2.6.0"
info:
  title: Orders Events
  version: "1.2.0"
defaultContentType: application/json
channels:
  orders.created:
    publish:
      message:
        payload:
          type: object
          additionalProperties: false
          properties:
            order_id:
              type: string
              format: uuid
            items:
              type: array
              maxItems: 50
            ssn:
              type: string
              maxLength: 64
              description: Encrypted PII ciphertext
`;
    const findings = scanAsyncApiOrJsonSchema('events/asyncapi.yaml', doc);
    assert.equal(findings.length, 0, JSON.stringify(findings, null, 2));
  });

  it('passes a well-governed AsyncAPI 3.x YAML document with channel messages map', () => {
    const doc = `
asyncapi: "3.0.0"
info:
  title: Billing Events
  version: "1.0.0"
defaultContentType: application/json
channels:
  invoices:
    messages:
      InvoiceIssued:
        payload:
          type: object
          additionalProperties: false
          properties:
            invoice_id:
              type: string
              maxLength: 64
`;
    const findings = scanAsyncApiOrJsonSchema('asyncapi-v3.yaml', doc);
    assert.equal(findings.length, 0, JSON.stringify(findings, null, 2));
  });

  it('EVT-011: warns when AsyncAPI omits defaultContentType, info.version, and additionalProperties', () => {
    const doc = `
asyncapi: "2.6.0"
info:
  title: Bare Events
channels:
  users.updated:
    subscribe:
      message:
        payload:
          type: object
          properties:
            status:
              type: string
              enum: [ACTIVE, INACTIVE]
`;
    const evt011 = scanAsyncApiOrJsonSchema('bare.yaml', doc).filter((f) => f.ruleId === 'EVT-011');
    assert.equal(evt011.length, 3);
  });

  it('EVT-011: warns when standalone JSON Event Schema lacks version identifier', () => {
    const schema = JSON.stringify({
      type: 'object',
      additionalProperties: false,
      properties: {
        id: { type: 'string', format: 'uuid' },
      },
    });
    const findings = scanAsyncApiOrJsonSchema('order.schema.json', schema);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'EVT-011');
  });

  it('EVT-011: reports malformed JSON/YAML as error', () => {
    const findings = scanAsyncApiOrJsonSchema('bad.schema.json', '{ "broken": ');
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'EVT-011');
    assert.equal(findings[0].severity, 'error');
  });

  it('EVT-013: flags unbounded array, unbounded string, and self-recursive $defs ref', () => {
    const schema = JSON.stringify({
      $id: 'https://example.com/node.schema.json',
      type: 'object',
      additionalProperties: false,
      properties: {
        bio: { type: 'string' },
        events: { type: 'array' },
      },
      $defs: {
        TreeNode: {
          type: 'object',
          additionalProperties: false,
          properties: {
            next: { $ref: '#/$defs/TreeNode' },
          },
        },
      },
    });
    const evt013 = scanAsyncApiOrJsonSchema('node.schema.json', schema).filter((f) => f.ruleId === 'EVT-013');
    assert.equal(evt013.length, 3);
  });

  it('EVT-014: flags unannotated PII in JSON Schema and respects x-redacted flag', () => {
    const schema = JSON.stringify({
      $id: 'urn:example:user:1',
      type: 'object',
      additionalProperties: false,
      properties: {
        credit_card: { type: 'string', maxLength: 32 },
        password: { type: 'string', maxLength: 128, 'x-redacted': true },
      },
    });
    const evt014 = scanAsyncApiOrJsonSchema('user.schema.json', schema).filter((f) => f.ruleId === 'EVT-014');
    assert.equal(evt014.length, 1);
    assert.ok(evt014[0].message.includes('credit_card'));
  });

  it('parseYaml parses comments, block scalars, flow arrays/objects, and sequences of mappings', () => {
    const yaml = `
# top comment
title: "Hello: World"
enabled: true
count: 42
ratio: 3.14
tags: [a, b, c] # inline comment
meta: { owner: platform, tier: 1 }
notes: |
  line one
  line two
items:
  - name: first
    value: 1
  - name: second
    value: 2
`;
    const parsed = parseYaml(yaml);
    assert.equal(parsed.title, 'Hello: World');
    assert.equal(parsed.enabled, true);
    assert.equal(parsed.count, 42);
    assert.equal(parsed.ratio, 3.14);
    assert.deepEqual(parsed.tags, ['a', 'b', 'c']);
    assert.deepEqual(parsed.meta, { owner: 'platform', tier: 1 });
    assert.equal(parsed.notes, 'line one\nline two');
    assert.deepEqual(parsed.items, [
      { name: 'first', value: 1 },
      { name: 'second', value: 2 },
    ]);
  });
});
