import { shouldFailGate, resolveConfig } from './config.js';
import { detectSchemaFormat, diffSchemas } from './diff.js';
import {
  ALL_RULES,
  BREAKING_CHANGE_RULE_IDS,
  scanAsyncApiOrJsonSchema,
  scanAvroSchema,
  scanProtoSchema,
} from './rules/index.js';
import { classifyFile } from './scanner.js';
import {
  canonicalStringify,
  normalizeLineEndings,
  sha256Hex,
  sortFindings,
  toPosixPath,
} from './utils.js';

export const TOOL_NAME = 'event-schema-breaking-gate';
export const TOOL_DISPLAY_NAME = 'Event Schema Breaking-Change Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/event-schema-breaking-gate';
export const PRIVACY_URI = 'https://datadock-labs.github.io/privacy/github-event-schema-gate.html';

export { ALL_RULES, BREAKING_CHANGE_RULE_IDS };

function runStaticRules(kind, relPath, content, config) {
  const opts = {
    enforceAvroDefaults: config.enforceAvroDefaults,
    enforceAdditionalProperties: config.enforceAdditionalProperties,
    enforcePayloadBounds: config.enforcePayloadBounds,
    enforcePiiAnnotations: config.enforcePiiAnnotations,
  };
  switch (kind) {
    case 'avro':
      return scanAvroSchema(relPath, content, opts);
    case 'protobuf':
    case 'proto':
      return scanProtoSchema(relPath, content, opts);
    case 'asyncapi':
    case 'json-schema':
      return scanAsyncApiOrJsonSchema(relPath, content, opts);
    default:
      return [];
  }
}

function applyPolicy(findings, config) {
  const disabled = new Set((config.disableRules || []).map((r) => String(r).toUpperCase()));
  const sevOverrides = config.ruleSeverities || {};
  const out = [];
  for (const f of findings) {
    if (disabled.has(f.ruleId)) continue;
    const override = sevOverrides[f.ruleId];
    if (override === 'off') continue;
    out.push({ ...f, severity: override || f.severity });
  }
  return sortFindings(out);
}

export function runPolicyGate(scanResult, config = {}) {
  const start = Date.now();
  const resolvedConfig = {
    compatibilityMode: config.compatibilityMode || 'BACKWARD',
    failOn: config.failOn || 'error',
    strict: Boolean(config.strict),
    enforceAvroDefaults: config.enforceAvroDefaults !== false,
    enforceAdditionalProperties: config.enforceAdditionalProperties !== false,
    enforcePayloadBounds: config.enforcePayloadBounds !== false,
    enforcePiiAnnotations: config.enforcePiiAnnotations !== false,
    disableRules: config.disableRules || [],
    ruleSeverities: config.ruleSeverities || {},
  };

  const disabled = new Set(resolvedConfig.disableRules.map((r) => String(r).toUpperCase()));
  const rulesEvaluated = ALL_RULES
    .filter((r) => !disabled.has(r.id) && resolvedConfig.ruleSeverities[r.id] !== 'off')
    .map((r) => r.id);

  const rawFindings = [];
  let schemasScanned = 0;
  let schemasDiffed = 0;

  for (const file of scanResult.files || []) {
    if (file.isBinary || file.skippedLarge || !file.kind || file.kind === 'ignore') continue;
    schemasScanned += 1;
    rawFindings.push(...runStaticRules(file.kind, file.path, file.content, resolvedConfig));
  }

  for (const pair of scanResult.diffPairs || []) {
    schemasDiffed += 1;
    const diffReport = diffSchemas(pair.baseContent, pair.headContent, {
      mode: resolvedConfig.compatibilityMode,
      format: pair.kind,
      baseFile: pair.basePath || pair.path,
      headFile: pair.path,
      deleted: Boolean(pair.deleted),
      overrides: {
        disableRules: resolvedConfig.disableRules,
        ruleSeverities: resolvedConfig.ruleSeverities,
      },
    });
    rawFindings.push(...diffReport.findings);
  }

  const findings = applyPolicy(rawFindings, resolvedConfig);

  let errors = 0;
  let warnings = 0;
  let notes = 0;
  let breakingChanges = 0;
  let avroFindings = 0;
  let protoFindings = 0;
  let asyncapiFindings = 0;
  let commonFindings = 0;

  for (const f of findings) {
    if (f.severity === 'error') errors += 1;
    else if (f.severity === 'warning') warnings += 1;
    else notes += 1;

    if (BREAKING_CHANGE_RULE_IDS.has(f.ruleId)) breakingChanges += 1;

    if (String(f.family).startsWith('avro')) avroFindings += 1;
    else if (String(f.family).startsWith('protobuf')) protoFindings += 1;
    else if (String(f.family).startsWith('asyncapi')) asyncapiFindings += 1;
    else commonFindings += 1;
  }

  const failed = shouldFailGate({
    errors,
    warnings,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
  });

  const counts = {
    filesScanned: (scanResult.files || []).length,
    schemasScanned,
    schemasDiffed,
    breakingChanges,
    avroFindings,
    protoFindings,
    asyncapiFindings,
    commonFindings,
    errors,
    warnings,
    notes,
    total: findings.length,
  };

  const summarySha256 = sha256Hex(
    canonicalStringify({
      tool: TOOL_NAME,
      version: TOOL_VERSION,
      mode: scanResult.mode || 'scan',
      compatibility: resolvedConfig.compatibilityMode,
      status: failed ? 'fail' : 'pass',
      counts,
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
    tool: {
      name: TOOL_NAME,
      displayName: TOOL_DISPLAY_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
      privacyUri: PRIVACY_URI,
    },
    status: failed ? 'fail' : 'pass',
    failed,
    mode: scanResult.mode || 'scan',
    compatibility: resolvedConfig.compatibilityMode,
    baseRef: scanResult.baseRef || '',
    headRef: scanResult.headRef || '',
    baseDir: scanResult.baseDir ? toPosixPath(scanResult.baseDir) : '',
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
    externalEgress: false,
    piiCollected: false,
    rulesEvaluated,
    counts,
    summarySha256,
    durationMs: Date.now() - start,
    findings,
  };
}

export function scanSchemaContent(
  relPath,
  content,
  { format = 'auto', rootDir = process.cwd(), configPath = '', overrides = {} } = {},
) {
  const config = resolveConfig({ rootDir, configPath, overrides });
  const posixRel = toPosixPath(relPath || 'schema.avsc');
  const normalized = normalizeLineEndings(content);
  const kind =
    format && format !== 'auto'
      ? String(format).toLowerCase()
      : detectSchemaFormat(posixRel, normalized);

  return runPolicyGate(
    {
      mode: 'scan',
      rootDir,
      files: [{ path: posixRel, content: normalized, kind, isBinary: false, skippedLarge: false }],
      diffPairs: [],
    },
    config,
  );
}

export function scanFileContent(
  relPath,
  content,
  { rootDir = process.cwd(), configPath = '', overrides = {} } = {},
) {
  const config = resolveConfig({ rootDir, configPath, overrides });
  const posixRel = toPosixPath(relPath);
  const normalized = normalizeLineEndings(content);
  const kind = classifyFile(posixRel, normalized);

  return runPolicyGate(
    {
      mode: 'scan',
      rootDir,
      files: [{ path: posixRel, content: normalized, kind, isBinary: false, skippedLarge: false }],
      diffPairs: [],
    },
    config,
  );
}

export function listRules({ family = '' } = {}) {
  const filter = String(family || '').trim().toLowerCase();
  const rules = filter ? ALL_RULES.filter((r) => r.family === filter) : ALL_RULES;
  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    externalEgress: false,
    total: rules.length,
    rules: rules.map((r) => ({ ...r })),
  };
}
