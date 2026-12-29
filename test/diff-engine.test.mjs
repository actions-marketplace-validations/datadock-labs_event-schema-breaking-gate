import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { diffSchemas } from '../src/index.js';

describe('Schema Compatibility Diff Engine (BACKWARD, FORWARD, FULL)', () => {
  it('Avro BACKWARD: rejects new field without default (EVT-005), allows new field with default', () => {
    const base = JSON.stringify({
      type: 'record',
      name: 'Order',
      namespace: 'com.example',
      fields: [{ name: 'id', type: 'string' }],
    });
    const badHead = JSON.stringify({
      type: 'record',
      name: 'Order',
      namespace: 'com.example',
      fields: [
        { name: 'id', type: 'string' },
        { name: 'region', type: 'string' },
      ],
    });
    const goodHead = JSON.stringify({
      type: 'record',
      name: 'Order',
      namespace: 'com.example',
      fields: [
        { name: 'id', type: 'string' },
        { name: 'region', type: ['null', 'string'], default: null },
      ],
    });

    const bad = diffSchemas(base, badHead, { mode: 'BACKWARD', headFile: 'order.avsc' });
    assert.equal(bad.summary.status, 'FAIL');
    assert.ok(bad.findings.some((f) => f.ruleId === 'EVT-005'));

    const good = diffSchemas(base, goodHead, { mode: 'BACKWARD', headFile: 'order.avsc' });
    assert.equal(good.summary.status, 'PASS');
  });

  it('Avro FORWARD & FULL: flags removed field lacking default in base schema (EVT-004)', () => {
    const base = JSON.stringify({
      type: 'record',
      name: 'Order',
      namespace: 'com.example',
      fields: [
        { name: 'id', type: 'string' },
        { name: 'legacy', type: 'string' },
      ],
    });
    const head = JSON.stringify({
      type: 'record',
      name: 'Order',
      namespace: 'com.example',
      fields: [{ name: 'id', type: 'string' }],
    });
    assert.equal(diffSchemas(base, head, { mode: 'BACKWARD', headFile: 'order.avsc' }).summary.status, 'PASS');
    const fwd = diffSchemas(base, head, { mode: 'FORWARD', headFile: 'order.avsc' });
    assert.equal(fwd.summary.status, 'FAIL');
    assert.ok(fwd.findings.some((f) => f.ruleId === 'EVT-004'));
    assert.equal(diffSchemas(base, head, { mode: 'FULL', headFile: 'order.avsc' }).summary.status, 'FAIL');
  });

  it('Avro: allows rename when aliases declares old field name, flags rename without aliases', () => {
    const base = JSON.stringify({
      type: 'record',
      name: 'User',
      namespace: 'com.example',
      fields: [{ name: 'full_name', type: 'string' }],
    });
    const aliased = JSON.stringify({
      type: 'record',
      name: 'User',
      namespace: 'com.example',
      fields: [{ name: 'display_name', type: 'string', aliases: ['full_name'] }],
    });
    const unaliased = JSON.stringify({
      type: 'record',
      name: 'User',
      namespace: 'com.example',
      fields: [{ name: 'display_name', type: 'string' }],
    });
    assert.equal(diffSchemas(base, aliased, { mode: 'FULL', headFile: 'user.avsc' }).summary.status, 'PASS');
    const fail = diffSchemas(base, unaliased, { mode: 'FULL', headFile: 'user.avsc' });
    assert.equal(fail.summary.status, 'FAIL');
    assert.ok(fail.findings.some((f) => f.ruleId === 'EVT-004' && f.message.includes('aliases')));
  });

  it('Avro: allows int->long promotion in BACKWARD, rejects it in FORWARD/FULL, rejects int->string', () => {
    const base = JSON.stringify({
      type: 'record',
      name: 'Metric',
      namespace: 'com.example',
      fields: [{ name: 'count', type: 'int' }],
    });
    const widened = JSON.stringify({
      type: 'record',
      name: 'Metric',
      namespace: 'com.example',
      fields: [{ name: 'count', type: 'long' }],
    });
    const incompatible = JSON.stringify({
      type: 'record',
      name: 'Metric',
      namespace: 'com.example',
      fields: [{ name: 'count', type: 'string' }],
    });
    assert.equal(diffSchemas(base, widened, { mode: 'BACKWARD', headFile: 'm.avsc' }).summary.status, 'PASS');
    assert.equal(diffSchemas(base, widened, { mode: 'FORWARD', headFile: 'm.avsc' }).summary.status, 'FAIL');
    assert.equal(diffSchemas(base, incompatible, { mode: 'BACKWARD', headFile: 'm.avsc' }).summary.status, 'FAIL');
  });

  it('Avro enum: flags removed symbol without fallback default, passes when fallback default exists', () => {
    const base = JSON.stringify({
      type: 'enum',
      name: 'Color',
      namespace: 'com.example',
      symbols: ['RED', 'GREEN', 'BLUE'],
    });
    const noFallback = JSON.stringify({
      type: 'enum',
      name: 'Color',
      namespace: 'com.example',
      symbols: ['RED', 'GREEN'],
    });
    const withFallback = JSON.stringify({
      type: 'enum',
      name: 'Color',
      namespace: 'com.example',
      symbols: ['RED', 'GREEN', 'UNKNOWN'],
      default: 'UNKNOWN',
    });
    assert.ok(diffSchemas(base, noFallback, { mode: 'BACKWARD', headFile: 'c.avsc' }).findings.some((f) => f.ruleId === 'EVT-005'));
    assert.equal(diffSchemas(base, withFallback, { mode: 'BACKWARD', headFile: 'c.avsc' }).summary.status, 'PASS');
  });

  it('Protobuf: rejects unreserved deleted field, passes properly reserved deletion (EVT-009)', () => {
    const base = `
syntax = "proto3";
package com.example.v1;
message Order {
  string id = 1;
  string legacy = 2;
}
`;
    const unreserved = `
syntax = "proto3";
package com.example.v1;
message Order {
  string id = 1;
}
`;
    const reserved = `
syntax = "proto3";
package com.example.v1;
message Order {
  reserved 2;
  reserved "legacy";
  string id = 1;
}
`;
    const fail = diffSchemas(base, unreserved, { mode: 'BACKWARD', headFile: 'order.proto' });
    assert.equal(fail.summary.status, 'FAIL');
    assert.equal(fail.findings.filter((f) => f.ruleId === 'EVT-009').length, 2);

    const pass = diffSchemas(base, reserved, { mode: 'FULL', headFile: 'order.proto' });
    assert.equal(pass.summary.status, 'PASS');
  });

  it('Protobuf: detects reused tag number and wire-type incompatibility including int32<->sint32 (EVT-009)', () => {
    const base = `
syntax = "proto3";
package com.example.v1;
message Event {
  int32 count = 1;
  string name = 2;
}
`;
    const head = `
syntax = "proto3";
package com.example.v1;
message Event {
  sint32 count = 1;
  string label = 2;
}
`;
    const report = diffSchemas(base, head, { mode: 'BACKWARD', headFile: 'event.proto' });
    assert.equal(report.summary.status, 'FAIL');
    assert.ok(report.findings.some((f) => f.ruleId === 'EVT-009' && f.message.includes('wire type')));
    assert.ok(report.findings.some((f) => f.ruleId === 'EVT-009' && f.message.includes('reused')));
  });

  it('Protobuf: handles int32->int64 BACKWARD compatibility and rejects in FULL', () => {
    const base = 'syntax = "proto3";\npackage p;\nmessage M { int32 n = 1; }\n';
    const head = 'syntax = "proto3";\npackage p;\nmessage M { int64 n = 1; }\n';
    assert.equal(diffSchemas(base, head, { mode: 'BACKWARD', headFile: 'm.proto' }).summary.status, 'PASS');
    assert.equal(diffSchemas(base, head, { mode: 'FULL', headFile: 'm.proto' }).summary.status, 'FAIL');
  });

  it('Protobuf: detects package rename, cardinality flip, oneof move, and unreserved enum removal (EVT-010)', () => {
    const base = `
syntax = "proto3";
package com.example.v1;
enum Status { STATUS_UNSPECIFIED = 0; STATUS_OLD = 1; }
message Payload {
  string tag = 1;
  string choice_a = 2;
}
`;
    const head = `
syntax = "proto3";
package com.example.v2;
enum Status { STATUS_UNSPECIFIED = 0; }
message Payload {
  repeated string tag = 1;
  oneof kind { string choice_a = 2; }
}
`;
    const report = diffSchemas(base, head, { mode: 'FULL', headFile: 'p.proto' });
    const evt010 = report.findings.filter((f) => f.ruleId === 'EVT-010');
    assert.equal(evt010.length, 4);
  });

  it('AsyncAPI 2.x/3.x: detects removed channel, removed message, new required field, and enum change (EVT-012)', () => {
    const base = `
asyncapi: "2.6.0"
info: { title: Orders, version: "1.0.0" }
defaultContentType: application/json
channels:
  orders.created:
    publish:
      message:
        payload:
          type: object
          additionalProperties: true
          required: [id]
          properties:
            id: { type: string }
            status: { type: string, enum: [NEW, PAID] }
  orders.cancelled:
    publish:
      message:
        payload:
          type: object
          properties:
            id: { type: string }
`;
    const head = `
asyncapi: "2.6.0"
info: { title: Orders, version: "2.0.0" }
defaultContentType: application/json
channels:
  orders.created:
    publish:
      message:
        payload:
          type: object
          additionalProperties: false
          required: [id, tenant_id]
          properties:
            id: { type: string }
            tenant_id: { type: string }
            status: { type: string, enum: [NEW, REFUNDED] }
`;
    const report = diffSchemas(base, head, { mode: 'FULL', headFile: 'asyncapi.yaml' });
    assert.equal(report.summary.status, 'FAIL');
    const msgs = report.findings.map((f) => f.message);
    assert.ok(msgs.some((m) => m.includes("channel 'orders.cancelled' was removed")));
    assert.ok(msgs.some((m) => m.includes("required property 'tenant_id'")));
    assert.ok(msgs.some((m) => m.includes('removed enum value "PAID"')));
    assert.ok(msgs.some((m) => m.includes('added enum value "REFUNDED"')));
    assert.ok(msgs.some((m) => m.includes('additionalProperties from true to false')));
  });

  it('deleted schema emits format-appropriate breaking-change rule ID', () => {
    const avroDel = diffSchemas('{"type":"record","name":"A","fields":[]}', '', {
      deleted: true,
      headFile: 'a.avsc',
      mode: 'BACKWARD',
    });
    assert.equal(avroDel.findings[0].ruleId, 'EVT-004');

    const protoDel = diffSchemas('syntax = "proto3"; message M {}', '', {
      deleted: true,
      headFile: 'm.proto',
      mode: 'BACKWARD',
    });
    assert.equal(protoDel.findings[0].ruleId, 'EVT-010');

    const asyncDel = diffSchemas('asyncapi: "2.6.0"\n', '', {
      deleted: true,
      headFile: 'asyncapi.yaml',
      mode: 'BACKWARD',
    });
    assert.equal(asyncDel.findings[0].ruleId, 'EVT-012');
  });

  it('rejects invalid compatibility mode', () => {
    assert.throws(() => diffSchemas('{}', '{}', { mode: 'SIDEWAYS' }), /Invalid compatibility mode/);
  });
});
