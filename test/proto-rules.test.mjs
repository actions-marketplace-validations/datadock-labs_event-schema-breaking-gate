import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { isTagReserved, parseProtoSchema, scanProtoSchema } from '../src/index.js';

describe('Protobuf Static Rules (EVT-006, EVT-007, EVT-008, EVT-013, EVT-014)', () => {
  it('passes a clean proto3 schema with zero findings', () => {
    const clean = `
syntax = "proto3";
package com.datadock.orders.v1;

enum OrderStatus {
  ORDER_STATUS_UNSPECIFIED = 0;
  ORDER_STATUS_CREATED = 1;
}

message OrderCreated {
  string order_id = 1;
  int64 amount_cents = 2;
  // max 50 items
  repeated string tags = 3;
  // encrypted ciphertext via KMS
  string ssn = 4;
}
`;
    const findings = scanProtoSchema('orders/order.proto', clean);
    assert.equal(findings.length, 0, JSON.stringify(findings, null, 2));
  });

  it('supports edition = "2023" without EVT-006 syntax warning', () => {
    const proto = `
edition = "2023";
package com.example.v1;
message Ping { string id = 1; }
`;
    const findings = scanProtoSchema('ping.proto', proto);
    assert.equal(findings.length, 0);
  });

  it('parses single-line message, enum, and oneof blocks accurately', () => {
    const proto = `
syntax = "proto3";
package com.example.v1;
enum Mode { MODE_UNSPECIFIED = 0; MODE_FAST = 1; }
message Compact { int32 id = 1; oneof choice { string code = 2; int64 num = 3; } reserved 4, 10 to max; reserved "old_name"; }
`;
    const ast = parseProtoSchema(proto);
    assert.equal(ast.enums.length, 1);
    assert.equal(ast.enums[0].values.length, 2);
    assert.equal(ast.messages.length, 1);
    assert.equal(ast.messages[0].fields.length, 3);
    assert.equal(ast.messages[0].fields[1].oneof, 'choice');
    assert.ok(isTagReserved(4, ast.messages[0].reservedRanges));
    assert.ok(isTagReserved(500, ast.messages[0].reservedRanges));
    assert.ok(ast.messages[0].reservedNames.includes('old_name'));
  });

  it('EVT-006: warns on missing syntax and package, errors on invalid package', () => {
    const noHeader = 'message Bare { string id = 1; }\n';
    const f1 = scanProtoSchema('bare.proto', noHeader);
    assert.equal(f1.filter((f) => f.ruleId === 'EVT-006').length, 2);

    const badPkg = 'syntax = "proto3";\npackage bad-pkg;\nmessage M { string id = 1; }\n';
    const f2 = scanProtoSchema('bad.proto', badPkg);
    assert.ok(f2.some((f) => f.ruleId === 'EVT-006' && f.severity === 'error'));
  });

  it('EVT-007: detects missing enum zero value, duplicate tags, and reserved collisions', () => {
    const proto = `
syntax = "proto3";
package com.example.v1;

enum State {
  ACTIVE = 1;
  DONE = 1;
}

message Item {
  reserved 2, 5 to 10;
  reserved "legacy";
  string id = 1;
  string dup = 1;
  string collides_num = 7;
  string legacy = 3;
}
`;
    const evt007 = scanProtoSchema('item.proto', proto).filter((f) => f.ruleId === 'EVT-007');
    assert.ok(evt007.some((f) => f.message.includes('zero value')));
    assert.ok(evt007.some((f) => f.message.includes('duplicate tag number 1')));
    assert.ok(evt007.some((f) => f.message.includes('duplicate field number 1')));
    assert.ok(evt007.some((f) => f.message.includes('reserved tag range')));
    assert.ok(evt007.some((f) => f.message.includes('reserved name')));
  });

  it('EVT-007: permits duplicate enum numbers when option allow_alias = true;', () => {
    const proto = `
syntax = "proto3";
package com.example.v1;
enum AliasEnum {
  option allow_alias = true;
  UNKNOWN = 0;
  STARTED = 1;
  RUNNING = 1;
}
`;
    assert.equal(scanProtoSchema('alias.proto', proto).length, 0);
  });

  it('EVT-008: flags deprecated required modifier and float/double money fields', () => {
    const proto = `
syntax = "proto2";
package com.example.billing;
message Invoice {
  required string invoice_id = 1;
  double total_price = 2;
  float refund_amount = 3;
  double latitude = 4;
}
`;
    const evt008 = scanProtoSchema('invoice.proto', proto).filter((f) => f.ruleId === 'EVT-008');
    assert.equal(evt008.length, 3);
    assert.equal(evt008.filter((f) => f.severity === 'error').length, 1);
    assert.equal(evt008.filter((f) => f.severity === 'warning').length, 2);
  });

  it('EVT-013: detects unbounded repeated/map/bytes and recursion; honors buf.validate option', () => {
    const proto = `
syntax = "proto3";
package com.example.v1;
message TreeNode {
  repeated string unbounded_list = 1;
  map<string, string> labels = 2;
  bytes raw_payload = 3;
  TreeNode child = 4;
  repeated string bounded_list = 5 [(buf.validate.field).repeated.max_items = 10];
}
`;
    const evt013 = scanProtoSchema('tree.proto', proto).filter((f) => f.ruleId === 'EVT-013');
    assert.equal(evt013.length, 4);
  });

  it('EVT-014: detects unannotated PII fields and ignores redacted/tokenized comments', () => {
    const proto = `
syntax = "proto3";
package com.example.v1;
message Auth {
  string password = 1;
  string credit_card_number = 2;
  // tokenized via vault
  string access_token = 3;
}
`;
    const evt014 = scanProtoSchema('auth.proto', proto).filter((f) => f.ruleId === 'EVT-014');
    assert.equal(evt014.length, 2);
  });
});
