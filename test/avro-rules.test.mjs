import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanAvroSchema } from '../src/index.js';

describe('Avro Static Rules (EVT-001, EVT-002, EVT-003, EVT-013, EVT-014)', () => {
  it('passes a clean, evolution-safe Avro record schema with zero findings', () => {
    const clean = JSON.stringify({
      type: 'record',
      name: 'OrderCreated',
      namespace: 'com.datadock.orders',
      fields: [
        { name: 'order_id', type: 'string', default: '' },
        { name: 'status', type: { type: 'enum', name: 'OrderStatus', symbols: ['UNKNOWN', 'CREATED', 'PAID'], default: 'UNKNOWN' }, default: 'UNKNOWN' },
        { name: 'note', type: ['null', 'string'], default: null },
        { name: 'tags', type: { type: 'array', items: 'string' }, doc: 'Max 20 items', default: [] },
        { name: 'customer_token', type: 'string', doc: 'tokenized reference', default: '' },
      ],
    }, null, 2);
    const findings = scanAvroSchema('orders/order-created.avsc', clean);
    assert.equal(findings.length, 0, JSON.stringify(findings, null, 2));
  });

  it('EVT-001: reports invalid Avro JSON syntax as error', () => {
    const findings = scanAvroSchema('broken.avsc', '{ bad json');
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'EVT-001');
    assert.equal(findings[0].severity, 'error');
  });

  it('EVT-001: warns on missing root namespace', () => {
    const schema = JSON.stringify({
      type: 'record',
      name: 'UserEvent',
      fields: [{ name: 'id', type: 'string', default: '' }],
    });
    const findings = scanAvroSchema('user.avsc', schema);
    assert.ok(findings.some((f) => f.ruleId === 'EVT-001' && f.severity === 'warning' && f.message.includes('namespace')));
  });

  it('EVT-001: errors on invalid record, field, and namespace identifiers', () => {
    const schema = JSON.stringify({
      type: 'record',
      name: '123-bad',
      namespace: 'com.bad-ns',
      fields: [{ name: 'bad-field', type: 'string', default: '' }],
    });
    const findings = scanAvroSchema('bad-id.avsc', schema);
    const evt001 = findings.filter((f) => f.ruleId === 'EVT-001' && f.severity === 'error');
    assert.equal(evt001.length, 3);
  });

  it('EVT-002: errors when nullable union with default: null does not put "null" first', () => {
    const schema = JSON.stringify({
      type: 'record',
      name: 'Order',
      namespace: 'com.example',
      fields: [{ name: 'memo', type: ['string', 'null'], default: null }],
    });
    const findings = scanAvroSchema('order.avsc', schema);
    const hit = findings.find((f) => f.ruleId === 'EVT-002');
    assert.ok(hit);
    assert.equal(hit.severity, 'error');
    assert.ok(hit.message.includes('first union branch'));
  });

  it('EVT-002: errors when default value does not match first union branch type', () => {
    const schema = JSON.stringify({
      type: 'record',
      name: 'Order',
      namespace: 'com.example',
      fields: [{ name: 'count', type: ['string', 'int'], default: 42 }],
    });
    const findings = scanAvroSchema('order.avsc', schema);
    assert.ok(findings.some((f) => f.ruleId === 'EVT-002' && f.severity === 'error' && f.message.includes('does not match')));
  });

  it('EVT-002: warns when field omits default value and respects enforceAvroDefaults=false', () => {
    const schema = JSON.stringify({
      type: 'record',
      name: 'Order',
      namespace: 'com.example',
      fields: [{ name: 'id', type: 'string' }],
    });
    assert.ok(scanAvroSchema('order.avsc', schema).some((f) => f.ruleId === 'EVT-002' && f.severity === 'warning'));
    assert.equal(scanAvroSchema('order.avsc', schema, { enforceAvroDefaults: false }).length, 0);
  });

  it('EVT-003: warns on enum missing default and errors when default absent from symbols', () => {
    const missingDef = JSON.stringify({
      type: 'enum',
      name: 'Status',
      namespace: 'com.example',
      symbols: ['OPEN', 'CLOSED'],
    });
    const badDef = JSON.stringify({
      type: 'enum',
      name: 'Status',
      namespace: 'com.example',
      symbols: ['OPEN', 'CLOSED'],
      default: 'UNKNOWN',
    });
    assert.ok(scanAvroSchema('s1.avsc', missingDef).some((f) => f.ruleId === 'EVT-003' && f.severity === 'warning'));
    assert.ok(scanAvroSchema('s2.avsc', badDef).some((f) => f.ruleId === 'EVT-003' && f.severity === 'error'));
  });

  it('EVT-013: detects unbounded array/map/bytes and direct self-recursion', () => {
    const schema = JSON.stringify({
      type: 'record',
      name: 'Node',
      namespace: 'com.example',
      fields: [
        { name: 'items', type: { type: 'array', items: 'string' }, default: [] },
        { name: 'attrs', type: { type: 'map', values: 'string' }, default: {} },
        { name: 'blob', type: 'bytes', default: '' },
        { name: 'parent', type: ['null', 'Node'], default: null },
      ],
    });
    const evt013 = scanAvroSchema('node.avsc', schema).filter((f) => f.ruleId === 'EVT-013');
    assert.equal(evt013.length, 4);
  });

  it('EVT-014: flags unannotated PII fields and allows annotated/encrypted ones', () => {
    const schema = JSON.stringify({
      type: 'record',
      name: 'Customer',
      namespace: 'com.example',
      fields: [
        { name: 'ssn', type: 'string', default: '' },
        { name: 'iban', type: 'string', 'x-encrypted': true, default: '' },
        { name: 'api_key', type: 'string', classification: 'vault-secret', default: '' },
      ],
    });
    const evt014 = scanAvroSchema('customer.avsc', schema).filter((f) => f.ruleId === 'EVT-014');
    assert.equal(evt014.length, 1);
    assert.ok(evt014[0].message.includes('ssn'));
  });
});
