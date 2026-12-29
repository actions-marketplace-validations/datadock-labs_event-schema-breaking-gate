import { createFinding, findJsonLine, isPlainObject } from '../utils.js';
import { parseStructuredText } from '../yaml.js';
import { RULE_MAP } from './catalog.js';
import { hasBoundHintText, hasPiiAnnotationObject, matchPiiFieldName } from './commonRules.js';

function hasJsonSelfRef(node, defName) {
  if (!defName || !node || typeof node !== 'object') return false;
  if (Array.isArray(node)) return node.some((item) => hasJsonSelfRef(item, defName));
  if (typeof node.$ref === 'string') {
    const tail = node.$ref.split('/').pop();
    if (tail === defName) return true;
  }
  for (const val of Object.values(node)) {
    if (val && typeof val === 'object' && hasJsonSelfRef(val, defName)) return true;
  }
  return false;
}

export function scanJsonSchemaObject(filePath, content, schema, label, options = {}) {
  const {
    enforceAdditionalProperties = true,
    enforcePayloadBounds = true,
    enforcePiiAnnotations = true,
  } = options;

  const findings = [];
  if (!isPlainObject(schema)) return findings;

  const rule011 = RULE_MAP.get('EVT-011');
  const rule013 = RULE_MAP.get('EVT-013');
  const rule014 = RULE_MAP.get('EVT-014');

  function inspectObject(node, contextLabel, depth = 0) {
    if (!isPlainObject(node) || depth > 12) return;

    const line = findJsonLine(content, contextLabel, 1);

    if (
      enforceAdditionalProperties &&
      (node.type === 'object' || isPlainObject(node.properties)) &&
      !Object.prototype.hasOwnProperty.call(node, 'additionalProperties') &&
      !Object.prototype.hasOwnProperty.call(node, 'unevaluatedProperties')
    ) {
      findings.push(
        createFinding(rule011, {
          file: filePath,
          line,
          message: `Event schema object '${contextLabel}' omits explicit 'additionalProperties' (set false or an explicit schema for evolution discipline).`,
          evidence: contextLabel,
        }),
      );
    }

    if (isPlainObject(node.properties)) {
      for (const [propName, propSchema] of Object.entries(node.properties)) {
        if (!isPlainObject(propSchema)) continue;
        const propLine = findJsonLine(content, propName, line);

        if (enforcePayloadBounds) {
          const propType = propSchema.type;
          const descOk = typeof propSchema.description === 'string' && hasBoundHintText(propSchema.description);
          const hasEnumOrConst = Array.isArray(propSchema.enum) || Object.prototype.hasOwnProperty.call(propSchema, 'const');
          if (propType === 'array' && propSchema.maxItems === undefined && !descOk) {
            findings.push(
              createFinding(rule013, {
                file: filePath,
                line: propLine,
                message: `Event schema array property '${propName}' has no 'maxItems' constraint or documented size limit.`,
                evidence: `"${propName}": { "type": "array" }`,
              }),
            );
          } else if (
            propType === 'string' &&
            propSchema.maxLength === undefined &&
            !propSchema.format &&
            !hasEnumOrConst &&
            !descOk
          ) {
            findings.push(
              createFinding(rule013, {
                file: filePath,
                line: propLine,
                message: `Event schema string property '${propName}' has no 'maxLength', format, enum, or documented size limit.`,
                evidence: `"${propName}": { "type": "string" }`,
              }),
            );
          }
        }

        if (enforcePiiAnnotations) {
          const piiHit = matchPiiFieldName(propName);
          if (piiHit && !hasPiiAnnotationObject(propSchema)) {
            findings.push(
              createFinding(rule014, {
                file: filePath,
                line: propLine,
                message: `Event schema property '${propName}' appears to carry sensitive/PII data ('${piiHit}') without encryption, redaction, or classification annotation.`,
                evidence: propName,
              }),
            );
          }
        }

        if (propSchema.type === 'object' || isPlainObject(propSchema.properties)) {
          inspectObject(propSchema, propName, depth + 1);
        } else if (propSchema.type === 'array' && isPlainObject(propSchema.items)) {
          inspectObject(propSchema.items, `${propName}[]`, depth + 1);
        }
      }
    }

    for (const defsKey of ['$defs', 'definitions']) {
      if (isPlainObject(node[defsKey])) {
        for (const [defName, defSchema] of Object.entries(node[defsKey])) {
          if (!isPlainObject(defSchema)) continue;
          if (enforcePayloadBounds && hasJsonSelfRef(defSchema, defName)) {
            findings.push(
              createFinding(rule013, {
                file: filePath,
                line: findJsonLine(content, defName, 1),
                message: `Event schema definition '${defName}' contains self-recursive '$ref' nesting.`,
                evidence: `$ref -> ${defName}`,
              }),
            );
          }
          inspectObject(defSchema, defName, depth + 1);
        }
      }
    }
  }

  inspectObject(schema, label, 0);
  return findings;
}

export function scanAsyncApiOrJsonSchema(filePath, content, options = {}) {
  const findings = [];
  const parsed = parseStructuredText(content);
  if (parsed.error || !isPlainObject(parsed.data)) {
    findings.push(
      createFinding(RULE_MAP.get('EVT-011'), {
        severity: 'error',
        file: filePath,
        line: 1,
        message: `Failed to parse AsyncAPI / JSON Event Schema: ${parsed.error || 'root must be an object'}`,
        evidence: parsed.error || '',
      }),
    );
    return findings;
  }

  const doc = parsed.data;
  const rule011 = RULE_MAP.get('EVT-011');
  const rule013 = RULE_MAP.get('EVT-013');
  const isAsyncApi = Object.prototype.hasOwnProperty.call(doc, 'asyncapi');

  if (isAsyncApi) {
    const hasDefaultContentType = typeof doc.defaultContentType === 'string' && doc.defaultContentType.trim().length > 0;
    const version = doc.info?.version;
    if (!version || String(version).trim() === '') {
      findings.push(
        createFinding(rule011, {
          file: filePath,
          line: findJsonLine(content, 'info', 1),
          message: "AsyncAPI document is missing 'info.version'.",
          evidence: 'missing info.version',
        }),
      );
    }

    const checkMessage = (msgName, msgObj) => {
      if (!isPlainObject(msgObj)) return;
      if (isPlainObject(msgObj.payload)) {
        findings.push(...scanJsonSchemaObject(filePath, content, msgObj.payload, `${msgName}.payload`, options));
      }
    };

    if (!hasDefaultContentType) {
      findings.push(
        createFinding(rule011, {
          file: filePath,
          line: 1,
          message: "AsyncAPI document is missing 'defaultContentType' (e.g. 'application/json' or 'application/avro').",
          evidence: 'missing defaultContentType',
        }),
      );
    }

    if (isPlainObject(doc.channels)) {
      for (const [chName, chObj] of Object.entries(doc.channels)) {
        if (!isPlainObject(chObj)) continue;
        for (const opKey of ['publish', 'subscribe']) {
          const op = chObj[opKey];
          if (isPlainObject(op) && isPlainObject(op.message)) {
            checkMessage(`${chName}.${opKey}`, op.message);
          }
        }
        if (isPlainObject(chObj.messages)) {
          for (const [mName, mObj] of Object.entries(chObj.messages)) {
            checkMessage(`${chName}.${mName}`, mObj);
          }
        }
      }
    }

    if (isPlainObject(doc.components?.messages)) {
      for (const [mName, mObj] of Object.entries(doc.components.messages)) {
        checkMessage(`components.messages.${mName}`, mObj);
      }
    }

    if (isPlainObject(doc.components?.schemas)) {
      for (const [sName, sObj] of Object.entries(doc.components.schemas)) {
        if (!isPlainObject(sObj)) continue;
        if (options.enforcePayloadBounds !== false && hasJsonSelfRef(sObj, sName)) {
          findings.push(
            createFinding(rule013, {
              file: filePath,
              line: findJsonLine(content, sName, 1),
              message: `AsyncAPI component schema '${sName}' contains self-recursive '$ref' nesting.`,
              evidence: `$ref -> ${sName}`,
            }),
          );
        }
        findings.push(...scanJsonSchemaObject(filePath, content, sObj, sName, options));
      }
    }

    return findings;
  }

  // Standalone JSON Event Schema
  const hasVersion =
    (typeof doc.$id === 'string' && doc.$id.trim().length > 0) ||
    (typeof doc.version === 'string' && doc.version.trim().length > 0) ||
    (typeof doc.schemaVersion === 'string' && doc.schemaVersion.trim().length > 0);
  if (!hasVersion) {
    findings.push(
      createFinding(rule011, {
        file: filePath,
        line: 1,
        message: "JSON Event Schema is missing a version identifier ('$id', 'version', or 'schemaVersion').",
        evidence: 'missing schema version',
      }),
    );
  }
  findings.push(...scanJsonSchemaObject(filePath, content, doc, doc.title || 'root', options));
  return findings;
}
