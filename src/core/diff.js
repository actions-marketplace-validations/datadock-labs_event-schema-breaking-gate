import { resolveConfig } from './config.js';
import { RULE_MAP } from './rules/catalog.js';
import { isTagReserved, parseProtoSchema } from './rules/protoRules.js';
import {
  canonicalStringify,
  createFinding,
  findJsonLine,
  isPlainObject,
  normalizeLineEndings,
  sha256Hex,
  sortFindings,
  toPosixPath,
} from './utils.js';
import { parseStructuredText } from './yaml.js';

const TOOL_NAME = 'event-schema-breaking-gate';
const TOOL_VERSION = '1.0.0';
const VALID_MODES = new Set(['BACKWARD', 'FORWARD', 'FULL']);

export function detectSchemaFormat(filePath = '', content = '') {
  const lower = String(filePath || '').toLowerCase();
  if (lower.endsWith('.avsc')) return 'avro';
  if (lower.endsWith('.proto')) return 'protobuf';

  const trimmed = String(content || '').trim();
  if (/^\s*(?:syntax\s*=|edition\s*=|package\s+[A-Za-z_]|message\s+[A-Za-z_]|enum\s+[A-Za-z_])/m.test(trimmed)) {
    return 'protobuf';
  }
  if (/^\s*asyncapi\s*:/m.test(trimmed) || /"asyncapi"\s*:/.test(trimmed)) {
    return 'asyncapi';
  }
  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed);
      if (isPlainObject(obj)) {
        if (Object.prototype.hasOwnProperty.call(obj, 'asyncapi')) return 'asyncapi';
        if (
          obj.type === 'record' ||
          obj.type === 'enum' ||
          obj.type === 'fixed' ||
          obj.type === 'error' ||
          Array.isArray(obj.fields)
        ) {
          return 'avro';
        }
        if (
          Object.prototype.hasOwnProperty.call(obj, '$schema') ||
          isPlainObject(obj.properties) ||
          obj.type === 'object'
        ) {
          return 'json-schema';
        }
      }
    } catch {
      // fall through
    }
  }
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) {
    return 'asyncapi';
  }
  return 'json-schema';
}

function avroTypeKey(typeSpec) {
  if (typeof typeSpec === 'string') return typeSpec;
  if (Array.isArray(typeSpec)) return `[${typeSpec.map(avroTypeKey).join('|')}]`;
  if (isPlainObject(typeSpec)) {
    if (typeSpec.type === 'array') return `array<${avroTypeKey(typeSpec.items)}>`;
    if (typeSpec.type === 'map') return `map<${avroTypeKey(typeSpec.values)}>`;
    if (typeSpec.type === 'record') return `record:${typeSpec.name || 'anon'}`;
    if (typeSpec.type === 'enum') return `enum:${typeSpec.name || 'anon'}`;
    if (typeSpec.type === 'fixed') return `fixed:${typeSpec.name || 'anon'}:${typeSpec.size || 0}`;
    if (typeof typeSpec.type === 'string') return typeSpec.type;
  }
  return String(typeSpec);
}

function avroPrimitiveCanRead(writer, reader) {
  if (writer === reader) return true;
  if (writer === 'int' && (reader === 'long' || reader === 'float' || reader === 'double')) return true;
  if (writer === 'long' && (reader === 'float' || reader === 'double')) return true;
  if (writer === 'float' && reader === 'double') return true;
  if ((writer === 'string' && reader === 'bytes') || (writer === 'bytes' && reader === 'string')) return true;
  return false;
}

function avroCanRead(writer, reader) {
  if (typeof writer === 'string' && typeof reader === 'string') {
    return avroPrimitiveCanRead(writer, reader);
  }
  if (Array.isArray(writer)) {
    return writer.every((wBranch) => avroCanRead(wBranch, reader));
  }
  if (Array.isArray(reader)) {
    return reader.some((rBranch) => avroCanRead(writer, rBranch));
  }
  if (isPlainObject(writer) && isPlainObject(reader)) {
    if (writer.type === 'array' && reader.type === 'array') {
      return avroCanRead(writer.items, reader.items);
    }
    if (writer.type === 'map' && reader.type === 'map') {
      return avroCanRead(writer.values, reader.values);
    }
    if (writer.type === 'fixed' && reader.type === 'fixed') {
      return writer.size === reader.size;
    }
    if (writer.type === 'enum' && reader.type === 'enum') {
      const rSymbols = Array.isArray(reader.symbols) ? reader.symbols : [];
      const wSymbols = Array.isArray(writer.symbols) ? writer.symbols : [];
      const hasFallback = Object.prototype.hasOwnProperty.call(reader, 'default');
      return hasFallback || wSymbols.every((s) => rSymbols.includes(s));
    }
    if (writer.type === 'record' && reader.type === 'record') {
      return true;
    }
    if (typeof writer.type === 'string' && typeof reader.type === 'string') {
      return avroPrimitiveCanRead(writer.type, reader.type);
    }
  }
  return false;
}

function matchAvroFieldByNameOrAlias(field, candidateMap) {
  if (candidateMap.has(field.name)) return candidateMap.get(field.name);
  if (Array.isArray(field.aliases)) {
    for (const alias of field.aliases) {
      if (candidateMap.has(alias)) return candidateMap.get(alias);
    }
  }
  return null;
}

function diffAvroSchemas(baseText, headText, mode, headFile) {
  const findings = [];
  const rule004 = RULE_MAP.get('EVT-004');
  const rule005 = RULE_MAP.get('EVT-005');

  let base;
  let head;
  try {
    base = JSON.parse(baseText);
  } catch (err) {
    findings.push(
      createFinding(rule004, {
        file: headFile,
        line: 1,
        message: `Invalid base Avro JSON schema: ${err.message}`,
      }),
    );
    return findings;
  }
  try {
    head = JSON.parse(headText);
  } catch (err) {
    findings.push(
      createFinding(rule004, {
        file: headFile,
        line: 1,
        message: `Invalid head Avro JSON schema: ${err.message}`,
      }),
    );
    return findings;
  }

  const checkBackward = mode === 'BACKWARD' || mode === 'FULL';
  const checkForward = mode === 'FORWARD' || mode === 'FULL';

  function compareEnum(wEnum, rEnum, direction, label) {
    const wSymbols = Array.isArray(wEnum.symbols) ? wEnum.symbols : [];
    const rSymbols = Array.isArray(rEnum.symbols) ? rEnum.symbols : [];
    const rSet = new Set(rSymbols);
    const hasReaderDefault = Object.prototype.hasOwnProperty.call(rEnum, 'default');
    if (!hasReaderDefault) {
      for (const sym of wSymbols) {
        if (!rSet.has(sym)) {
          const action = direction === 'BACKWARD' ? 'removed' : 'added';
          findings.push(
            createFinding(rule005, {
              file: headFile,
              line: findJsonLine(headText, sym, 1),
              message: `[${direction}] Avro enum '${label}' symbol '${sym}' was ${action} without reader fallback 'default'.`,
              evidence: `enum ${label}: ${sym}`,
            }),
          );
        }
      }
    }
  }

  function compareRecord(baseRec, headRec, prefix = '') {
    const label = prefix || headRec.name || baseRec.name || 'root';
    const baseFields = Array.isArray(baseRec.fields) ? baseRec.fields : [];
    const headFields = Array.isArray(headRec.fields) ? headRec.fields : [];
    const baseMap = new Map(baseFields.map((f) => [f.name, f]));
    const headMap = new Map(headFields.map((f) => [f.name, f]));

    const removedBaseFields = [];
    const addedHeadFields = [];

    for (const bf of baseFields) {
      let hf = headMap.get(bf.name) || null;
      if (!hf) {
        hf = headFields.find((cand) => Array.isArray(cand.aliases) && cand.aliases.includes(bf.name)) || null;
      }

      if (!hf) {
        removedBaseFields.push(bf);
        const baseHasDefault = Object.prototype.hasOwnProperty.call(bf, 'default');
        if (checkForward && !baseHasDefault) {
          findings.push(
            createFinding(rule004, {
              file: headFile,
              line: 1,
              message: `[FORWARD] Avro field '${label}.${bf.name}' was removed without a default value in base schema.`,
              evidence: `removed: ${bf.name}`,
            }),
          );
        }
        continue;
      }

      if (isPlainObject(bf.type) && isPlainObject(hf.type) && bf.type.type === 'record' && hf.type.type === 'record') {
        compareRecord(bf.type, hf.type, `${label}.${hf.name}`);
      } else if (isPlainObject(bf.type) && isPlainObject(hf.type) && bf.type.type === 'enum' && hf.type.type === 'enum') {
        if (checkBackward) compareEnum(bf.type, hf.type, 'BACKWARD', `${label}.${hf.name}`);
        if (checkForward) compareEnum(hf.type, bf.type, 'FORWARD', `${label}.${hf.name}`);
      } else {
        const backwardOk = avroCanRead(bf.type, hf.type);
        const forwardOk = avroCanRead(hf.type, bf.type);
        const baseKey = avroTypeKey(bf.type);
        const headKey = avroTypeKey(hf.type);
        const fieldLine = findJsonLine(headText, hf.name, 1);

        if (checkBackward && !backwardOk) {
          findings.push(
            createFinding(rule004, {
              file: headFile,
              line: fieldLine,
              message: `[BACKWARD] Avro field '${label}.${hf.name}' changed type incompatibly from '${baseKey}' to '${headKey}'.`,
              evidence: `${baseKey} -> ${headKey}`,
            }),
          );
        } else if (checkForward && !forwardOk) {
          findings.push(
            createFinding(rule004, {
              file: headFile,
              line: fieldLine,
              message: `[FORWARD] Avro field '${label}.${hf.name}' widened/changed type incompatibly from '${baseKey}' to '${headKey}'.`,
              evidence: `${baseKey} -> ${headKey}`,
            }),
          );
        }
      }
    }

    for (const hf of headFields) {
      const matched = matchAvroFieldByNameOrAlias(hf, baseMap);
      if (matched) continue;
      addedHeadFields.push(hf);

      const headHasDefault = Object.prototype.hasOwnProperty.call(hf, 'default');
      if (checkBackward && !headHasDefault) {
        findings.push(
          createFinding(rule005, {
            file: headFile,
            line: findJsonLine(headText, hf.name, 1),
            message: `[BACKWARD] Newly added Avro field '${label}.${hf.name}' is missing a 'default' value.`,
            evidence: `added: ${hf.name}`,
          }),
        );
      }
    }

    for (const bf of removedBaseFields) {
      const bKey = avroTypeKey(bf.type);
      const possibleRename = addedHeadFields.find(
        (hf) => avroTypeKey(hf.type) === bKey && (!Array.isArray(hf.aliases) || !hf.aliases.includes(bf.name)),
      );
      if (possibleRename && (checkForward || !Object.prototype.hasOwnProperty.call(possibleRename, 'default'))) {
        findings.push(
          createFinding(rule004, {
            file: headFile,
            line: findJsonLine(headText, possibleRename.name, 1),
            message: `[${mode}] Avro field '${label}.${bf.name}' appears renamed to '${possibleRename.name}' without 'aliases: ["${bf.name}"]'.`,
            evidence: `${bf.name} -> ${possibleRename.name}`,
          }),
        );
      }
    }
  }

  if (base.type === 'record' && head.type === 'record') {
    compareRecord(base, head, head.name || 'root');
  } else if (base.type === 'enum' && head.type === 'enum') {
    if (checkBackward) compareEnum(base, head, 'BACKWARD', head.name || 'enum');
    if (checkForward) compareEnum(head, base, 'FORWARD', head.name || 'enum');
  } else if (avroTypeKey(base) !== avroTypeKey(head)) {
    findings.push(
      createFinding(rule004, {
        file: headFile,
        line: 1,
        message: `[${mode}] Avro root schema type changed incompatibly from '${base.type}' to '${head.type}'.`,
        evidence: `${base.type} -> ${head.type}`,
      }),
    );
  }

  return findings;
}

const PROTO_WIRE_GROUP = Object.freeze({
  int32: 'varint-std',
  uint32: 'varint-uint',
  int64: 'varint-std64',
  uint64: 'varint-uint64',
  bool: 'varint-bool',
  sint32: 'zigzag32',
  sint64: 'zigzag64',
  fixed32: 'fixed32',
  sfixed32: 'sfixed32',
  float: 'float',
  fixed64: 'fixed64',
  sfixed64: 'sfixed64',
  double: 'double',
  string: 'string',
  bytes: 'bytes',
});

function protoTypesCompatible(baseType, headType, mode) {
  if (baseType === headType) return true;
  if (baseType === 'int32' && headType === 'int64') {
    return mode === 'BACKWARD';
  }
  if (baseType === 'int64' && headType === 'int32') {
    return mode === 'FORWARD';
  }
  const gBase = PROTO_WIRE_GROUP[baseType] || baseType;
  const gHead = PROTO_WIRE_GROUP[headType] || headType;
  return gBase === gHead;
}

function diffProtoSchemas(baseText, headText, mode, headFile) {
  const findings = [];
  const rule009 = RULE_MAP.get('EVT-009');
  const rule010 = RULE_MAP.get('EVT-010');

  const base = parseProtoSchema(baseText);
  const head = parseProtoSchema(headText);

  if (base.package && base.package !== head.package) {
    findings.push(
      createFinding(rule010, {
        file: headFile,
        line: head.packageLine || 1,
        message: `[${mode}] Protobuf package changed from '${base.package}' to '${head.package || '<none>'}'.`,
        evidence: `package ${head.package || '<none>'};`,
      }),
    );
  }

  const headMsgs = new Map(head.messages.map((m) => [m.fullName, m]));
  for (const bm of base.messages) {
    const hm = headMsgs.get(bm.fullName);
    if (!hm) {
      findings.push(
        createFinding(rule010, {
          file: headFile,
          line: 1,
          message: `[${mode}] Protobuf message '${bm.fullName}' was removed or renamed.`,
          evidence: `message ${bm.fullName}`,
        }),
      );
      continue;
    }

    const headByNum = new Map(hm.fields.map((f) => [f.number, f]));

    for (const bf of bm.fields) {
      const hf = headByNum.get(bf.number);
      if (!hf) {
        const numReserved = isTagReserved(bf.number, hm.reservedRanges);
        const nameReserved = hm.reservedNames.includes(bf.name);
        if (!numReserved) {
          findings.push(
            createFinding(rule009, {
              file: headFile,
              line: hm.line,
              message: `[${mode}] Protobuf field '${bm.fullName}.${bf.name} = ${bf.number}' was deleted without adding tag ${bf.number} to 'reserved'.`,
              evidence: `deleted tag ${bf.number}`,
            }),
          );
        }
        if (!nameReserved) {
          findings.push(
            createFinding(rule009, {
              file: headFile,
              line: hm.line,
              message: `[${mode}] Protobuf field '${bm.fullName}.${bf.name} = ${bf.number}' was deleted without adding name "${bf.name}" to 'reserved'.`,
              evidence: `deleted name "${bf.name}"`,
            }),
          );
        }
        continue;
      }

      if (hf.name !== bf.name) {
        findings.push(
          createFinding(rule009, {
            file: headFile,
            line: hf.line,
            message: `[${mode}] Protobuf tag number ${bf.number} in '${bm.fullName}' was reused for '${hf.name}' (previously '${bf.name}').`,
            evidence: `${bf.name}=${bf.number} -> ${hf.name}=${hf.number}`,
          }),
        );
      }

      if (!protoTypesCompatible(bf.type, hf.type, mode)) {
        findings.push(
          createFinding(rule009, {
            file: headFile,
            line: hf.line,
            message: `[${mode}] Protobuf field '${bm.fullName}.${hf.name} = ${hf.number}' changed wire type/encoding incompatibly from '${bf.type}' to '${hf.type}'.`,
            evidence: `${bf.type} -> ${hf.type}`,
          }),
        );
      }

      const bRepeated = bf.label === 'repeated';
      const hRepeated = hf.label === 'repeated';
      const bMap = bf.label === 'map';
      const hMap = hf.label === 'map';
      if (bRepeated !== hRepeated || bMap !== hMap) {
        findings.push(
          createFinding(rule010, {
            file: headFile,
            line: hf.line,
            message: `[${mode}] Protobuf field '${bm.fullName}.${hf.name} = ${hf.number}' changed cardinality from '${bf.label}' to '${hf.label}'.`,
            evidence: `${bf.label} -> ${hf.label}`,
          }),
        );
      }

      if ((bf.oneof || null) !== (hf.oneof || null)) {
        findings.push(
          createFinding(rule010, {
            file: headFile,
            line: hf.line,
            message: `[${mode}] Protobuf field '${bm.fullName}.${hf.name} = ${hf.number}' changed oneof membership from '${bf.oneof || '<none>'}' to '${hf.oneof || '<none>'}'.`,
            evidence: `oneof: ${bf.oneof || '<none>'} -> ${hf.oneof || '<none>'}`,
          }),
        );
      }
    }
  }

  const headEnums = new Map(head.enums.map((e) => [e.fullName, e]));
  for (const be of base.enums) {
    const he = headEnums.get(be.fullName);
    if (!he) {
      findings.push(
        createFinding(rule010, {
          file: headFile,
          line: 1,
          message: `[${mode}] Protobuf enum '${be.fullName}' was removed or renamed.`,
          evidence: `enum ${be.fullName}`,
        }),
      );
      continue;
    }

    const headValByNum = new Map(he.values.map((v) => [v.number, v]));
    for (const bv of be.values) {
      const hv = headValByNum.get(bv.number);
      if (!hv) {
        const numReserved = isTagReserved(bv.number, he.reservedRanges);
        const nameReserved = he.reservedNames.includes(bv.name);
        if (!numReserved || !nameReserved) {
          findings.push(
            createFinding(rule010, {
              file: headFile,
              line: he.line,
              message: `[${mode}] Protobuf enum '${be.fullName}' value '${bv.name} = ${bv.number}' was removed without reserving its number and name.`,
              evidence: `removed enum ${bv.name} = ${bv.number}`,
            }),
          );
        }
      }
    }
  }

  return findings;
}

function jsonSchemaTypeCompatible(baseType, headType, mode) {
  if (!baseType || !headType) return true;
  if (baseType === headType) return true;
  if (baseType === 'integer' && headType === 'number') {
    return mode === 'BACKWARD';
  }
  if (baseType === 'number' && headType === 'integer') {
    return mode === 'FORWARD';
  }
  return false;
}

function diffJsonSchemaObject(baseSchema, headSchema, headText, mode, headFile, contextLabel, findings) {
  const rule012 = RULE_MAP.get('EVT-012');
  const checkBackward = mode === 'BACKWARD' || mode === 'FULL';
  const checkForward = mode === 'FORWARD' || mode === 'FULL';

  const baseProps = isPlainObject(baseSchema.properties) ? baseSchema.properties : {};
  const headProps = isPlainObject(headSchema.properties) ? headSchema.properties : {};
  const baseReq = new Set(Array.isArray(baseSchema.required) ? baseSchema.required : []);
  const headReq = new Set(Array.isArray(headSchema.required) ? headSchema.required : []);

  for (const [propName, baseProp] of Object.entries(baseProps)) {
    const headProp = headProps[propName];
    if (!headProp) {
      if (checkForward || baseReq.has(propName)) {
        findings.push(
          createFinding(rule012, {
            file: headFile,
            line: 1,
            message: `[${mode}] Event schema '${contextLabel}' removed property '${propName}'.`,
            evidence: `removed property: ${propName}`,
          }),
        );
      }
      continue;
    }

    if (isPlainObject(baseProp) && isPlainObject(headProp)) {
      const propLine = findJsonLine(headText, propName, 1);
      if (baseProp.type && headProp.type && !jsonSchemaTypeCompatible(baseProp.type, headProp.type, mode)) {
        findings.push(
          createFinding(rule012, {
            file: headFile,
            line: propLine,
            message: `[${mode}] Event schema '${contextLabel}.${propName}' changed type incompatibly from '${baseProp.type}' to '${headProp.type}'.`,
            evidence: `${baseProp.type} -> ${headProp.type}`,
          }),
        );
      }

      if (Array.isArray(baseProp.enum) && Array.isArray(headProp.enum)) {
        const bSet = new Set(baseProp.enum);
        const hSet = new Set(headProp.enum);
        if (checkBackward) {
          for (const val of baseProp.enum) {
            if (!hSet.has(val)) {
              findings.push(
                createFinding(rule012, {
                  file: headFile,
                  line: propLine,
                  message: `[BACKWARD] Event schema '${contextLabel}.${propName}' removed enum value ${JSON.stringify(val)}.`,
                  evidence: `removed enum: ${JSON.stringify(val)}`,
                }),
              );
            }
          }
        }
        if (checkForward) {
          for (const val of headProp.enum) {
            if (!bSet.has(val)) {
              findings.push(
                createFinding(rule012, {
                  file: headFile,
                  line: propLine,
                  message: `[FORWARD] Event schema '${contextLabel}.${propName}' added enum value ${JSON.stringify(val)}.`,
                  evidence: `added enum: ${JSON.stringify(val)}`,
                }),
              );
            }
          }
        }
      }

      if (isPlainObject(baseProp.properties) || isPlainObject(headProp.properties)) {
        diffJsonSchemaObject(baseProp, headProp, headText, mode, headFile, `${contextLabel}.${propName}`, findings);
      }
    }
  }

  if (checkBackward) {
    for (const reqName of headReq) {
      if (!baseReq.has(reqName)) {
        const propSchema = isPlainObject(headProps[reqName]) ? headProps[reqName] : {};
        const hasDefault = Object.prototype.hasOwnProperty.call(propSchema, 'default');
        if (!hasDefault) {
          findings.push(
            createFinding(rule012, {
              file: headFile,
              line: findJsonLine(headText, reqName, 1),
              message: `[BACKWARD] Event schema '${contextLabel}' added required property '${reqName}' without a default value.`,
              evidence: `required: ${reqName}`,
            }),
          );
        }
      }
    }
  }

  if (checkBackward && baseSchema.additionalProperties === true && headSchema.additionalProperties === false) {
    findings.push(
      createFinding(rule012, {
        file: headFile,
        line: findJsonLine(headText, 'additionalProperties', 1),
        message: `[BACKWARD] Event schema '${contextLabel}' tightened additionalProperties from true to false.`,
        evidence: 'additionalProperties: true -> false',
      }),
    );
  }
}

function diffAsyncApiOrJsonSchemas(baseText, headText, mode, headFile) {
  const findings = [];
  const rule012 = RULE_MAP.get('EVT-012');

  const baseParsed = parseStructuredText(baseText);
  const headParsed = parseStructuredText(headText);
  if (baseParsed.error || !isPlainObject(baseParsed.data)) {
    findings.push(
      createFinding(rule012, {
        file: headFile,
        line: 1,
        message: `Failed to parse base schema: ${baseParsed.error || 'root must be an object'}`,
      }),
    );
    return findings;
  }
  if (headParsed.error || !isPlainObject(headParsed.data)) {
    findings.push(
      createFinding(rule012, {
        file: headFile,
        line: 1,
        message: `Failed to parse head schema: ${headParsed.error || 'root must be an object'}`,
      }),
    );
    return findings;
  }

  const base = baseParsed.data;
  const head = headParsed.data;

  const isAsyncApi =
    Object.prototype.hasOwnProperty.call(base, 'asyncapi') ||
    Object.prototype.hasOwnProperty.call(head, 'asyncapi');

  if (isAsyncApi) {
    const baseChannels = isPlainObject(base.channels) ? base.channels : {};
    const headChannels = isPlainObject(head.channels) ? head.channels : {};
    for (const [chName, bCh] of Object.entries(baseChannels)) {
      const hCh = headChannels[chName];
      if (!isPlainObject(hCh)) {
        findings.push(
          createFinding(rule012, {
            file: headFile,
            line: 1,
            message: `[${mode}] AsyncAPI channel '${chName}' was removed.`,
            evidence: `removed channel: ${chName}`,
          }),
        );
        continue;
      }

      for (const opKey of ['publish', 'subscribe']) {
        const bMsg = bCh?.[opKey]?.message;
        const hMsg = hCh?.[opKey]?.message;
        if (isPlainObject(bMsg) && !isPlainObject(hMsg)) {
          findings.push(
            createFinding(rule012, {
              file: headFile,
              line: findJsonLine(headText, chName, 1),
              message: `[${mode}] AsyncAPI message '${chName}.${opKey}' was removed.`,
              evidence: `removed message: ${chName}.${opKey}`,
            }),
          );
        } else if (isPlainObject(bMsg?.payload) && isPlainObject(hMsg?.payload)) {
          diffJsonSchemaObject(
            bMsg.payload,
            hMsg.payload,
            headText,
            mode,
            headFile,
            `${chName}.${opKey}.payload`,
            findings,
          );
        }
      }

      if (isPlainObject(bCh.messages)) {
        const hMessages = isPlainObject(hCh.messages) ? hCh.messages : {};
        for (const [mName, bMsg] of Object.entries(bCh.messages)) {
          const hMsg = hMessages[mName];
          if (!isPlainObject(hMsg)) {
            findings.push(
              createFinding(rule012, {
                file: headFile,
                line: findJsonLine(headText, chName, 1),
                message: `[${mode}] AsyncAPI message '${chName}.${mName}' was removed.`,
                evidence: `removed message: ${chName}.${mName}`,
              }),
            );
          } else if (isPlainObject(bMsg?.payload) && isPlainObject(hMsg?.payload)) {
            diffJsonSchemaObject(
              bMsg.payload,
              hMsg.payload,
              headText,
              mode,
              headFile,
              `${chName}.${mName}.payload`,
              findings,
            );
          }
        }
      }
    }

    const bMsgs = isPlainObject(base.components?.messages) ? base.components.messages : {};
    const hMsgs = isPlainObject(head.components?.messages) ? head.components.messages : {};
    for (const [mName, bMsg] of Object.entries(bMsgs)) {
      const hMsg = hMsgs[mName];
      if (!isPlainObject(hMsg)) {
        findings.push(
          createFinding(rule012, {
            file: headFile,
            line: 1,
            message: `[${mode}] AsyncAPI component message '${mName}' was removed.`,
            evidence: `removed message: ${mName}`,
          }),
        );
      } else if (isPlainObject(bMsg?.payload) && isPlainObject(hMsg?.payload)) {
        diffJsonSchemaObject(
          bMsg.payload,
          hMsg.payload,
          headText,
          mode,
          headFile,
          `components.messages.${mName}.payload`,
          findings,
        );
      }
    }

    const bSchemas = isPlainObject(base.components?.schemas) ? base.components.schemas : {};
    const hSchemas = isPlainObject(head.components?.schemas) ? head.components.schemas : {};
    for (const [sName, bSch] of Object.entries(bSchemas)) {
      const hSch = hSchemas[sName];
      if (!isPlainObject(hSch)) {
        findings.push(
          createFinding(rule012, {
            file: headFile,
            line: 1,
            message: `[${mode}] AsyncAPI component schema '${sName}' was removed.`,
            evidence: `removed schema: ${sName}`,
          }),
        );
      } else {
        diffJsonSchemaObject(bSch, hSch, headText, mode, headFile, `components.schemas.${sName}`, findings);
      }
    }

    return findings;
  }

  diffJsonSchemaObject(base, head, headText, mode, headFile, head.title || base.title || 'root', findings);
  return findings;
}

export function diffDeletedSchema(filePath, format, mode = 'BACKWARD') {
  const posix = toPosixPath(filePath);
  const ruleId = format === 'avro' ? 'EVT-004' : format === 'protobuf' || format === 'proto' ? 'EVT-010' : 'EVT-012';
  const rule = RULE_MAP.get(ruleId);
  return [
    createFinding(rule, {
      file: posix,
      line: 1,
      message: `[${mode}] Schema file '${posix}' was deleted.`,
      evidence: `deleted schema: ${posix}`,
    }),
  ];
}

export function diffSchemas(baseContent, headContent, options = {}) {
  const {
    mode: rawMode = 'BACKWARD',
    format: rawFormat = 'auto',
    baseFile = 'base',
    headFile = 'head',
    rootDir = process.cwd(),
    configPath = '',
    overrides = {},
    deleted = false,
  } = options;

  const mode = String(rawMode || 'BACKWARD').trim().toUpperCase();
  if (!VALID_MODES.has(mode)) {
    throw new Error(`Invalid compatibility mode '${rawMode}'. Expected: BACKWARD, FORWARD, or FULL.`);
  }

  const config = resolveConfig({ rootDir, configPath, overrides });
  const baseNorm = normalizeLineEndings(baseContent);
  const headNorm = normalizeLineEndings(headContent);
  const effectiveFormat =
    rawFormat && rawFormat !== 'auto'
      ? String(rawFormat).toLowerCase()
      : detectSchemaFormat(headFile || baseFile, baseNorm || headNorm);

  let rawFindings;
  if (deleted) {
    rawFindings = diffDeletedSchema(headFile || baseFile, effectiveFormat, mode);
  } else if (effectiveFormat === 'avro') {
    rawFindings = diffAvroSchemas(baseNorm, headNorm, mode, toPosixPath(headFile));
  } else if (effectiveFormat === 'protobuf' || effectiveFormat === 'proto') {
    rawFindings = diffProtoSchemas(baseNorm, headNorm, mode, toPosixPath(headFile));
  } else {
    rawFindings = diffAsyncApiOrJsonSchemas(baseNorm, headNorm, mode, toPosixPath(headFile));
  }

  const disabled = new Set(config.disableRules || []);
  const sevOverrides = config.ruleSeverities || {};
  const findings = sortFindings(
    rawFindings
      .filter((f) => !disabled.has(f.ruleId) && sevOverrides[f.ruleId] !== 'off')
      .map((f) => ({ ...f, severity: sevOverrides[f.ruleId] || f.severity })),
  );

  let errors = 0;
  let warnings = 0;
  let notes = 0;
  for (const f of findings) {
    if (f.severity === 'error') errors += 1;
    else if (f.severity === 'warning') warnings += 1;
    else notes += 1;
  }

  const failed = errors > 0;
  const summary = {
    status: failed ? 'FAIL' : 'PASS',
    compatible: !failed,
    failed,
    mode,
    format: effectiveFormat,
    errors,
    warnings,
    notes,
    totalFindings: findings.length,
    baseFile: toPosixPath(baseFile),
    headFile: toPosixPath(headFile),
  };

  const digest = sha256Hex(
    canonicalStringify({
      tool: TOOL_NAME,
      version: TOOL_VERSION,
      summary,
      findings: findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        line: f.line,
        message: f.message,
      })),
    }),
  );

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    externalEgress: false,
    piiCollected: false,
    mode,
    format: effectiveFormat,
    digest,
    summary,
    findings,
  };
}
