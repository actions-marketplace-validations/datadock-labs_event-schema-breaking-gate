export const EVT_RULES = Object.freeze([
  {
    id: 'EVT-001',
    family: 'avro',
    title: 'Avro missing namespace or invalid identifier naming',
    defaultSeverity: 'warning',
    description:
      'Avro root record/enum/fixed schema omits a namespace or uses an identifier/namespace that violates the Avro naming specification ([A-Za-z_][A-Za-z0-9_]*).',
    recommendation:
      'Declare a dot-separated namespace (e.g. "com.example.events") and use valid Avro identifiers matching ^[A-Za-z_][A-Za-z0-9_]*$.',
  },
  {
    id: 'EVT-002',
    family: 'avro',
    title: 'Avro field missing default or invalid nullable union order',
    defaultSeverity: 'warning',
    description:
      'Avro record field omits a default value (breaking BACKWARD evolution on future edits) or places "null" after another type in a union with default: null (invalid per Avro spec).',
    recommendation:
      'Provide a compatible default value and order nullable unions with "null" first (["null", "string"] with "default": null).',
  },
  {
    id: 'EVT-003',
    family: 'avro',
    title: 'Avro enum missing default fallback symbol',
    defaultSeverity: 'warning',
    description:
      'Avro enum omits a fallback default symbol (e.g. UNKNOWN / UNSPECIFIED) or specifies a default not listed in symbols, risking reader deserialization crashes.',
    recommendation:
      'Include a catch-all fallback symbol such as "UNKNOWN" in symbols and set "default": "UNKNOWN".',
  },
  {
    id: 'EVT-004',
    family: 'avro-diff',
    title: 'Avro breaking field removal, rename, or incompatible type change',
    defaultSeverity: 'error',
    description:
      'Schema diff detected an Avro field removed without a default, renamed without aliases, or changed to an incompatible/narrowed type (e.g. int->string, long->int).',
    recommendation:
      'Keep removed fields with defaults, declare "aliases" for renames, and apply only safe Avro promotions permitted by the target compatibility mode.',
  },
  {
    id: 'EVT-005',
    family: 'avro-diff',
    title: 'Avro breaking new required field or removed enum symbol',
    defaultSeverity: 'error',
    description:
      'Schema diff detected a newly added Avro field without a default value (breaks BACKWARD/FULL) or an enum symbol removed/added without fallback default coverage.',
    recommendation:
      'Add a compatible "default" on every new Avro field and retain existing enum symbols (or ensure reader enum defines a fallback "default").',
  },
  {
    id: 'EVT-006',
    family: 'protobuf',
    title: 'Protobuf missing syntax/edition or package declaration',
    defaultSeverity: 'warning',
    description:
      'Protobuf schema omits an explicit syntax = "proto3"; / edition declaration or omits a package declaration, causing cross-language namespace collisions.',
    recommendation:
      'Add syntax = "proto3"; (or edition = "2023";) and a versioned package declaration (e.g. package com.example.orders.v1;).',
  },
  {
    id: 'EVT-007',
    family: 'protobuf',
    title: 'Protobuf enum missing zero value or tag/reserved collision',
    defaultSeverity: 'error',
    description:
      'Protobuf enum lacks a zero value (= 0 UNSPECIFIED), or a message/enum contains duplicate field numbers or collides with a reserved tag/name range.',
    recommendation:
      'Start every enum with an UNSPECIFIED = 0; entry and keep field numbers unique and outside all reserved ranges.',
  },
  {
    id: 'EVT-008',
    family: 'protobuf',
    title: 'Protobuf required field or float/double money field',
    defaultSeverity: 'warning',
    description:
      'Protobuf uses deprecated proto2 "required" field semantics (breaks evolution permanently) or floating-point float/double for financial/money fields.',
    recommendation:
      'Replace "required" with "optional" and represent currency/monetary amounts with google.type.Money, scaled int64 minor units, or decimal strings.',
  },
  {
    id: 'EVT-009',
    family: 'protobuf-diff',
    title: 'Protobuf breaking deleted/reused tag or wire-type change',
    defaultSeverity: 'error',
    description:
      'Schema diff detected a deleted Protobuf field without reserved tag number/name, a reused field number, or an incompatible wire-type change (e.g. int32<->string, int32<->sint32).',
    recommendation:
      'Add both the deleted field number and name to reserved statements, never reuse tags, and introduce a new field tag for incompatible type changes.',
  },
  {
    id: 'EVT-010',
    family: 'protobuf-diff',
    title: 'Protobuf breaking enum removal, rename, or cardinality/oneof change',
    defaultSeverity: 'error',
    description:
      'Schema diff detected a removed enum value without reserved, a renamed package/message/enum, a repeated<->scalar cardinality flip, or a oneof membership change.',
    recommendation:
      'Reserve removed enum numbers/names, preserve package/message names, and introduce a new field instead of changing repeated or oneof membership.',
  },
  {
    id: 'EVT-011',
    family: 'asyncapi',
    title: 'AsyncAPI / JSON event schema missing contentType, version, or additionalProperties',
    defaultSeverity: 'warning',
    description:
      'AsyncAPI spec or JSON Event Schema omits defaultContentType/contentType, schema version ($id/version/info.version), or explicit additionalProperties discipline on object payloads.',
    recommendation:
      'Set defaultContentType (e.g. application/json), declare info.version or $id/version, and set explicit additionalProperties: false (or true intentionally).',
  },
  {
    id: 'EVT-012',
    family: 'asyncapi-diff',
    title: 'AsyncAPI / JSON event schema breaking evolution diff',
    defaultSeverity: 'error',
    description:
      'Schema diff detected a removed event channel/message, removed property, newly required property without default, or incompatible JSON Schema type/enum change.',
    recommendation:
      'Preserve existing channels/messages/properties, supply defaults for newly required fields, and version breaking event contracts under a new channel/topic.',
  },
  {
    id: 'EVT-013',
    family: 'common',
    title: 'Unbounded event payload or recursive nesting risk',
    defaultSeverity: 'warning',
    description:
      'Event schema defines unbounded arrays/bytes/maps/strings without size constraints or documentation limits, or contains direct recursive message/record nesting.',
    recommendation:
      'Specify maxItems/maxLength (or documented size limits in doc/comments/validate rules) and avoid unbounded self-recursive event payloads.',
  },
  {
    id: 'EVT-014',
    family: 'common',
    title: 'Unannotated PII or sensitive field in event schema',
    defaultSeverity: 'error',
    description:
      'Sensitive/PII field (e.g. ssn, password, iban, credit_card, secret, token) is emitted in an event payload without explicit redaction, encryption, or classification annotation.',
    recommendation:
      'Remove raw PII/secrets from event topics, or annotate the field as encrypted/tokenized/redacted with explicit classification metadata.',
  },
]);

export const BREAKING_CHANGE_RULE_IDS = new Set([
  'EVT-004',
  'EVT-005',
  'EVT-009',
  'EVT-010',
  'EVT-012',
]);

export const ALL_RULES = EVT_RULES;
export const RULE_MAP = new Map(ALL_RULES.map((rule) => [rule.id, rule]));
