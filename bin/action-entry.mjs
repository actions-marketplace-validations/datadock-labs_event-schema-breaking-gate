import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  resolveConfig,
  runPolicyGate,
  scanDirectory,
  scanDirectoryDiff,
  scanGitDiff,
} from '../src/index.js';
import {
  escapeGitHubAnnotationProperty,
  escapeGitHubAnnotationValue,
} from '../src/core/utils.js';

function getInput(name, env = process.env) {
  const upper = name.toUpperCase();
  const underscored = upper.replace(/-/g, '_');
  const val = env[`INPUT_${upper}`] ?? env[`INPUT_${underscored}`] ?? '';
  return String(val).trim();
}

function parseBool(value, defaultValue = false) {
  if (value === '' || value === undefined || value === null) return defaultValue;
  const normalized = String(value).trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') return true;
  if (normalized === 'false' || normalized === '0' || normalized === 'no') return false;
  return defaultValue;
}

function appendOutput(outputFile, outputs) {
  if (!outputFile) return;
  fs.mkdirSync(path.dirname(path.resolve(outputFile)), { recursive: true });
  const lines = [];
  for (const [key, rawValue] of Object.entries(outputs)) {
    const value = String(rawValue ?? '');
    if (value.includes('\n') || value.includes('\r')) {
      const delimiter = `EOF_${key.replace(/[^a-zA-Z0-9]/g, '_')}`;
      lines.push(`${key}<<${delimiter}`);
      lines.push(value);
      lines.push(delimiter);
    } else {
      lines.push(`${key}=${value}`);
    }
  }
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function emitAnnotations(findings) {
  for (const f of findings) {
    const level = f.severity === 'error' ? 'error' : f.severity === 'note' ? 'notice' : 'warning';
    const file = escapeGitHubAnnotationProperty(f.file);
    const title = escapeGitHubAnnotationProperty(f.ruleId);
    const msg = escapeGitHubAnnotationValue(`[${f.ruleId}] ${f.message}`);
    const linePart = f.line > 0 ? `,line=${f.line}` : '';
    process.stdout.write(`::${level} file=${file}${linePart},title=${title}::${msg}\n`);
  }
}

function detectPullRequestRefs(env) {
  const eventPath = env.GITHUB_EVENT_PATH;
  if (!eventPath || !fs.existsSync(eventPath)) return null;
  try {
    const payload = JSON.parse(fs.readFileSync(eventPath, 'utf8'));
    const baseSha = payload?.pull_request?.base?.sha;
    const headSha = payload?.pull_request?.head?.sha;
    if (baseSha && headSha) {
      return { baseRef: String(baseSha), headRef: String(headSha) };
    }
  } catch {
    return null;
  }
  return null;
}

export function runAction(env = process.env) {
  const workspace = env.GITHUB_WORKSPACE || process.cwd();
  const inputPath = getInput('path', env) || '.';
  const targetDir = path.isAbsolute(inputPath)
    ? inputPath
    : path.resolve(workspace, inputPath);

  const baseDirInput = getInput('base-dir', env);
  let baseRef = getInput('base-ref', env);
  let headRef = getInput('head-ref', env);
  const compatibility = getInput('compatibility', env) || 'BACKWARD';
  const failOn = getInput('fail-on', env) || 'error';
  const strict = parseBool(getInput('strict', env), false);
  const configPath = getInput('config', env);
  const disableRules = getInput('disable-rules', env);
  const sarifFileInput = getInput('sarif-file', env);
  const csvFileInput = getInput('csv-file', env);
  const jsonFileInput = getInput('json-file', env);
  const writeSummary = parseBool(getInput('write-summary', env), true);

  if (baseDirInput && baseRef) {
    throw new Error("Inputs 'base-dir' and 'base-ref' are mutually exclusive. Set only one.");
  }

  if (
    !baseDirInput &&
    !baseRef &&
    (env.GITHUB_EVENT_NAME === 'pull_request' || env.GITHUB_EVENT_NAME === 'pull_request_target')
  ) {
    const prRefs = detectPullRequestRefs(env);
    if (prRefs) {
      baseRef = prRefs.baseRef;
      headRef = headRef || prRefs.headRef;
    }
  }

  const config = resolveConfig({
    rootDir: targetDir,
    configPath,
    overrides: {
      compatibilityMode: compatibility,
      failOn,
      strict,
      disableRules: disableRules || undefined,
    },
  });

  let scanResult;
  if (baseDirInput) {
    const resolvedBaseDir = path.isAbsolute(baseDirInput)
      ? baseDirInput
      : path.resolve(workspace, baseDirInput);
    scanResult = scanDirectoryDiff(resolvedBaseDir, targetDir, config);
  } else if (baseRef) {
    scanResult = scanGitDiff(targetDir, { baseRef, headRef: headRef || 'HEAD' }, config);
  } else {
    scanResult = scanDirectory(targetDir, config);
  }

  const report = runPolicyGate(scanResult, config);

  let writtenSarifPath = '';
  if (sarifFileInput) {
    writtenSarifPath = path.isAbsolute(sarifFileInput)
      ? sarifFileInput
      : path.resolve(workspace, sarifFileInput);
    fs.mkdirSync(path.dirname(writtenSarifPath), { recursive: true });
    fs.writeFileSync(writtenSarifPath, formatSarif(report), 'utf8');
  }

  if (csvFileInput) {
    const writtenCsvPath = path.isAbsolute(csvFileInput)
      ? csvFileInput
      : path.resolve(workspace, csvFileInput);
    fs.mkdirSync(path.dirname(writtenCsvPath), { recursive: true });
    fs.writeFileSync(writtenCsvPath, formatCsv(report), 'utf8');
  }

  if (jsonFileInput) {
    const writtenJsonPath = path.isAbsolute(jsonFileInput)
      ? jsonFileInput
      : path.resolve(workspace, jsonFileInput);
    fs.mkdirSync(path.dirname(writtenJsonPath), { recursive: true });
    fs.writeFileSync(writtenJsonPath, formatJson(report), 'utf8');
  }

  const markdown = formatMarkdown(report);
  if (writeSummary && env.GITHUB_STEP_SUMMARY) {
    fs.mkdirSync(path.dirname(path.resolve(env.GITHUB_STEP_SUMMARY)), { recursive: true });
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `${markdown}\n`, 'utf8');
  }

  appendOutput(env.GITHUB_OUTPUT, {
    status: report.status,
    'breaking-changes': report.counts.breakingChanges,
    errors: report.counts.errors,
    warnings: report.counts.warnings,
    total: report.counts.total,
    'sarif-file': writtenSarifPath ? path.relative(workspace, writtenSarifPath).replace(/\\/g, '/') : '',
  });

  emitAnnotations(report.findings);
  process.stdout.write(
    `Event Schema Gate ${report.status.toUpperCase()}: mode=${report.mode}, compat=${report.compatibility}, breaking=${report.counts.breakingChanges}, ${report.counts.errors} error(s), ${report.counts.warnings} warning(s), ${report.counts.total} total.\n`,
  );

  return report;
}

const isMainModule =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  try {
    const report = runAction(process.env);
    process.exitCode = report.failed ? 1 : 0;
  } catch (err) {
    process.stdout.write(`::error::Event Schema Breaking-Change Gate failed: ${escapeGitHubAnnotationValue(err.message)}\n`);
    process.exitCode = 2;
  }
}
