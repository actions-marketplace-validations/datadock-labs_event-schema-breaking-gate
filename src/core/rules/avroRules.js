import { createFinding, findJsonLine, findKeyValueLine, isPlainObject } from '../utils.js';
import { RULE_MAP } from './catalog.js';
import { hasBoundHintText, hasPiiAnnotationObject, matchPiiFieldName } from './commonRules.js';

const AVRO_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const AVRO_NS_RE = /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$/;
const AVRO_PRIMITIVES = new Set(['null', 'boolean', 'int', 'long', 'float', 'double', 'bytes', 'string']);
const FALLBACK_ENUM_RE = /^(?:UNKNOWN|UNSPECIFIED|OTHER|NONE|DEFAULT|INVALID|FALLBACK)$/i;

function avroValueMatchesType(value, typeSpec, namedTypes = new Map()) {
  if (typeof typeSpec === 'string') {
    switch (typeSpec) {
      case 'null':
        return value === null;
      case 'boolean':
        return typeof value === 'boolean';
      case 'int':
      case 'long':
        return typeof value === 'number' && Number.isInteger(value);
      case 'float':
      case 'double':
        return typeof value === 'number' && Number.isFinite(value);
      case 'string':
      case 'bytes':
        return typeof value === 'string';
      default: {
        const resolved = namedTypes.get(typeSpec);
        if (resolved) return avroValueMatchesType(value, resolved, namedTypes);
        return true;
      }
    }
  }
  if (Array.isArray(typeSpec)) {
    if (typeSpec.length === 0) return false;
    return avroValueMatchesType(value, typeSpec[0], namedTypes);
  }
  if (isPlainObject(typeSpec)) {
    if (typeSpec.type === 'array') return Array.isArray(value);
    if (typeSpec.type === 'map') return isPlainObject(value);
    if (typeSpec.type === 'enum') {
      return typeof value === 'string' && Array.isArray(typeSpec.symbols) && typeSpec.symbols.includes(value);
    }
    if (typeSpec.type === 'record') return isPlainObject(value);
    if (typeSpec.type === 'fixed') return typeof value === 'string';
    if (typeof typeSpec.type === 'string' && AVRO_PRIMITIVES.has(typeSpec.type)) {
      return avroValueMatchesType(value, typeSpec.type, namedTypes);
    }
  }
  return true;
}

function referencesTypeName(typeSpec, targetFullName, targetShortName) {
  if (typeof typeSpec === 'string') {
    return typeSpec === targetFullName || typeSpec === targetShortName;
  }
  if (Array.isArray(typeSpec)) {
    return typeSpec.some((branch) => referencesTypeName(branch, targetFullName, targetShortName));
  }
  if (isPlainObject(typeSpec)) {
    if (typeSpec.type === 'array') {
      return referencesTypeName(typeSpec.items, targetFullName, targetShortName);
    }
    if (typeSpec.type === 'map') {
      return referencesTypeName(typeSpec.values, targetFullName, targetShortName);
    }
    if (typeSpec.type === 'record' && Array.isArray(typeSpec.fields)) {
      return typeSpec.fields.some((f) => referencesTypeName(f.type, targetFullName, targetShortName));
    }
    if (typeof typeSpec.type === 'string') {
      return referencesTypeName(typeSpec.type, targetFullName, targetShortName);
    }
  }
  return false;
}

function isUnboundedAvroType(typeSpec) {
  if (typeSpec === 'bytes') return 'bytes';
  if (Array.isArray(typeSpec)) {
    for (const branch of typeSpec) {
      const hit = isUnboundedAvroType(branch);
      if (hit) return hit;
    }
    return null;
  }
  if (isPlainObject(typeSpec)) {
    if (typeSpec.type === 'array') return 'array';
    if (typeSpec.type === 'map') return 'map';
    if (typeSpec.type === 'bytes' && !typeSpec.logicalType) return 'bytes';
  }
  return null;
}

function hasAvroBoundMetadata(field, typeSpec) {
  if (typeof field.doc === 'string' && hasBoundHintText(field.doc)) return true;
  for (const key of ['maxItems', 'maxLength', 'maxSize', 'size', 'limit', 'x-max-items', 'x-max-length']) {
    if (typeof field[key] === 'number' || (isPlainObject(typeSpec) && typeof typeSpec[key] === 'number')) {
      return true;
    }
  }
  if (isPlainObject(typeSpec) && typeof typeSpec.logicalType === 'string' && typeSpec.logicalType === 'decimal') {
    return true;
  }
  return false;
}

export function scanAvroSchema(filePath, content, options = {}) {
  const {
    enforceAvroDefaults = true,
    enforcePayloadBounds = true,
    enforcePiiAnnotations = true,
  } = options;

  const findings = [];
  let schema;
  try {
    schema = JSON.parse(content);
  } catch (err) {
    findings.push(
      createFinding(RULE_MAP.get('EVT-001'), {
        severity: 'error',
        file: filePath,
        line: 1,
        message: `Invalid Avro JSON syntax: ${err.message}`,
        evidence: err.message,
      }),
    );
    return findings;
  }

  if (!isPlainObject(schema)) {
    return findings;
  }

  const rule001 = RULE_MAP.get('EVT-001');
  const rule002 = RULE_MAP.get('EVT-002');
  const rule003 = RULE_MAP.get('EVT-003');
  const rule013 = RULE_MAP.get('EVT-013');
  const rule014 = RULE_MAP.get('EVT-014');

  const namedTypes = new Map();

  function walkSchema(node, inheritedNs = '', isRoot = false) {
    if (!isPlainObject(node)) return;

    const schemaType = node.type;
    if (schemaType === 'record' || schemaType === 'enum' || schemaType === 'fixed' || schemaType === 'error') {
      const name = typeof node.name === 'string' ? node.name : '';
      const hasExplicitNs = Object.prototype.hasOwnProperty.call(node, 'namespace');
      const ns = hasExplicitNs ? String(node.namespace ?? '') : inheritedNs;
      const fullName = ns && name ? `${ns}.${name}` : name;

      if (name) {
        namedTypes.set(name, node);
        if (fullName) namedTypes.set(fullName, node);
      }

      if (isRoot && (!ns || !ns.trim())) {
        findings.push(
          createFinding(rule001, {
            file: filePath,
            line: findJsonLine(content, 'name', 1),
            message: `Avro ${schemaType} '${name || '<unnamed>'}' is missing a 'namespace' declaration.`,
            evidence: `"name": "${name}"`,
          }),
        );
      }

      if (!name || !AVRO_IDENT_RE.test(name)) {
        findings.push(
          createFinding(rule001, {
            severity: 'error',
            file: filePath,
            line: findKeyValueLine(content, 'name', name, 1),
            message: `Avro ${schemaType} name '${name}' is not a valid identifier (must match ^[A-Za-z_][A-Za-z0-9_]*$).`,
            evidence: `"name": "${name}"`,
          }),
        );
      }

      if (hasExplicitNs && ns.trim() && !AVRO_NS_RE.test(ns.trim())) {
        findings.push(
          createFinding(rule001, {
            severity: 'error',
            file: filePath,
            line: findKeyValueLine(content, 'namespace', ns, 1),
            message: `Avro namespace '${ns}' is invalid (must be dot-separated identifiers).`,
            evidence: `"namespace": "${ns}"`,
          }),
        );
      }

      if (schemaType === 'enum') {
        const symbols = Array.isArray(node.symbols) ? node.symbols : [];
        const hasDefault = Object.prototype.hasOwnProperty.call(node, 'default');
        const enumLine = findKeyValueLine(content, 'name', name, 1);

        if (!hasDefault) {
          const hasFallback = symbols.some((s) => FALLBACK_ENUM_RE.test(String(s)));
          findings.push(
            createFinding(rule003, {
              file: filePath,
              line: enumLine,
              message: `Avro enum '${name || '<unnamed>'}' is missing a 'default' fallback symbol${hasFallback ? '' : ' (e.g. "UNKNOWN")'}.`,
              evidence: `"symbols": ${JSON.stringify(symbols)}`,
            }),
          );
        } else if (!symbols.includes(node.default)) {
          findings.push(
            createFinding(rule003, {
              severity: 'error',
              file: filePath,
              line: findKeyValueLine(content, 'default', node.default, enumLine),
              message: `Avro enum '${name || '<unnamed>'}' default '${node.default}' is not present in symbols.`,
              evidence: `"default": ${JSON.stringify(node.default)}`,
            }),
          );
        }
        return;
      }

      if (schemaType === 'record' || schemaType === 'error') {
        const fields = Array.isArray(node.fields) ? node.fields : [];
        for (const field of fields) {
          if (!isPlainObject(field)) continue;
          const fieldName = typeof field.name === 'string' ? field.name : '';
          const fieldLine = findKeyValueLine(content, 'name', fieldName, 1);
          const hasDefault = Object.prototype.hasOwnProperty.call(field, 'default');

          // EVT-001: invalid field identifier
          if (!fieldName || !AVRO_IDENT_RE.test(fieldName)) {
            findings.push(
              createFinding(rule001, {
                severity: 'error',
                file: filePath,
                line: fieldLine,
                message: `Avro field name '${fieldName}' in '${name}' is not a valid identifier.`,
                evidence: `"name": "${fieldName}"`,
              }),
            );
          }

          // EVT-002: nullable union ordering & default checks
          if (Array.isArray(field.type)) {
            const nullIdx = field.type.indexOf('null');
            if (nullIdx > 0 && hasDefault && field.default === null) {
              findings.push(
                createFinding(rule002, {
                  severity: 'error',
                  file: filePath,
                  line: fieldLine,
                  message: `Avro field '${fieldName}' has nullable union ${JSON.stringify(field.type)} with default: null, but "null" must be the first union branch.`,
                  evidence: JSON.stringify(field.type),
                  recommendation: `Reorder the union to ${JSON.stringify(['null', ...field.type.filter((t) => t !== 'null')])} so default: null matches the first type.`,
                  metadata: { fieldName, union: field.type, fixType: 'reorder-union' },
                }),
              );
            } else if (hasDefault && !avroValueMatchesType(field.default, field.type, namedTypes)) {
              findings.push(
                createFinding(rule002, {
                  severity: 'error',
                  file: filePath,
                  line: fieldLine,
                  message: `Avro field '${fieldName}' default value (${JSON.stringify(field.default)}) does not match the first branch of union ${JSON.stringify(field.type)}.`,
                  evidence: `"default": ${JSON.stringify(field.default)}`,
                }),
              );
            } else if (!hasDefault && enforceAvroDefaults) {
              findings.push(
                createFinding(rule002, {
                  file: filePath,
                  line: fieldLine,
                  message: `Avro field '${fieldName}' in '${name}' is missing a 'default' value (breaks BACKWARD evolution).`,
                  evidence: `"name": "${fieldName}"`,
                }),
              );
            }
          } else if (!hasDefault && enforceAvroDefaults) {
            findings.push(
              createFinding(rule002, {
                file: filePath,
                line: fieldLine,
                message: `Avro field '${fieldName}' in '${name}' is missing a 'default' value (breaks BACKWARD evolution).`,
                evidence: `"name": "${fieldName}"`,
              }),
            );
          }

          // EVT-013: unbounded payload or self-recursion
          if (enforcePayloadBounds) {
            const unboundedKind = isUnboundedAvroType(field.type);
            if (unboundedKind && !hasAvroBoundMetadata(field, field.type)) {
              findings.push(
                createFinding(rule013, {
                  file: filePath,
                  line: fieldLine,
                  message: `Avro field '${fieldName}' uses unbounded '${unboundedKind}' without maxItems/maxLength or documented size limit.`,
                  evidence: `"${fieldName}": ${unboundedKind}`,
                }),
              );
            }
            if (name && referencesTypeName(field.type, fullName, name)) {
              findings.push(
                createFinding(rule013, {
                  file: filePath,
                  line: fieldLine,
                  message: `Avro record '${name}' field '${fieldName}' introduces direct recursive nesting referencing '${name}'.`,
                  evidence: `"${fieldName}" -> ${name}`,
                }),
              );
            }
          }

          // EVT-014: unannotated PII / sensitive fields
          if (enforcePiiAnnotations) {
            const piiHit = matchPiiFieldName(fieldName);
            if (piiHit && !hasPiiAnnotationObject(field)) {
              findings.push(
                createFinding(rule014, {
                  file: filePath,
                  line: fieldLine,
                  message: `Avro field '${fieldName}' appears to carry sensitive/PII data ('${piiHit}') without encryption, redaction, or classification annotation.`,
                  evidence: `"name": "${fieldName}"`,
                }),
              );
            }
          }

          // Recurse into nested schema definitions
          if (Array.isArray(field.type)) {
            for (const branch of field.type) {
              if (isPlainObject(branch)) walkSchema(branch, ns, false);
            }
          } else if (isPlainObject(field.type)) {
            walkSchema(field.type, ns, false);
          }
        }
      }
      return;
    }

    if (schemaType === 'array' && isPlainObject(node.items)) {
      walkSchema(node.items, inheritedNs, false);
    } else if (schemaType === 'map' && isPlainObject(node.values)) {
      walkSchema(node.values, inheritedNs, false);
    }
  }

  walkSchema(schema, '', true);
  return findings;
}
