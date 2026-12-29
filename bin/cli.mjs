#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  ConfigError,
  GitDiffError,
  TOOL_DISPLAY_NAME,
  TOOL_VERSION,
  detectSchemaFormat,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  listRules,
  resolveConfig,
  runPolicyGate,
  scanDirectory,
  scanDirectoryDiff,
  scanGitDiff,
} from '../src/index.js';
import { normalizeLineEndings, toPosixPath } from '../src/core/utils.js';

const USAGE = `${TOOL_DISPLAY_NAME} v${TOOL_VERSION}

Usage:
  event-schema-gate scan [dir] [options]
  event-schema-gate diff --base <ref> [--head <ref>] [dir] [options]
  event-schema-gate diff --base-dir <dir> [headDir] [options]
  event-schema-gate diff <baseFile> <headFile> [options]
  event-schema-gate rules [--family <family>] [--json]

Options:
  --base <ref>             Base git ref or commit SHA (git diff mode)
  --head <ref>             Head git ref or commit SHA (default: HEAD)
  --base-dir <dir>         Base schema directory (directory diff mode)
  --compatibility <mode>   BACKWARD | FORWARD | FULL (default: BACKWARD)
  --config <file>          Path to .datadock-policy.json config file
  --sarif <file>           Write SARIF 2.1.0 report to file
  --csv <file>             Write RFC 4180 CSV report to file
  --json-file <file>       Write deterministic SHA-256 JSON report to file
  --json                   Output deterministic JSON report to stdout
  --markdown               Output Markdown summary report to stdout
  --fail-on <level>        Failure threshold: error | warning | none (default: error)
  --strict                 Fail on warnings as well as errors
  --disable <r1,r2>        Comma-separated list of rule IDs to disable
  --family <family>        Filter rules list by family (avro, protobuf, asyncapi, common, ...)
  -h, --help               Show help
  -v, --version            Show version

Exit codes:
  0  Policy gate passed
  1  Policy violation exceeded failure threshold
  2  Usage, configuration, git, or runtime error
`;

class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
  }
}

function readFlagValue(argv, index, flagName) {
  const value = argv[index + 1];
  if (value === undefined || value.startsWith('--')) {
    throw new UsageError(`Missing value for option '${flagName}'.`);
  }
  return value;
}

function parseArgs(argv) {
  const opts = {
    command: null,
    positionals: [],
    baseRef: '',
    headRef: 'HEAD',
    baseDir: '',
    compatibility: undefined,
    configPath: '',
    sarifFile: '',
    csvFile: '',
    jsonFile: '',
    format: 'text',
    failOn: undefined,
    strict: undefined,
    disableRules: undefined,
    family: '',
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--json') {
      opts.format = 'json';
    } else if (arg === '--markdown') {
      opts.format = 'markdown';
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--base') {
      opts.baseRef = readFlagValue(argv, i, '--base');
      i += 1;
    } else if (arg.startsWith('--base=')) {
      opts.baseRef = arg.slice('--base='.length);
    } else if (arg === '--head') {
      opts.headRef = readFlagValue(argv, i, '--head');
      i += 1;
    } else if (arg.startsWith('--head=')) {
      opts.headRef = arg.slice('--head='.length);
    } else if (arg === '--base-dir') {
      opts.baseDir = readFlagValue(argv, i, '--base-dir');
      i += 1;
    } else if (arg.startsWith('--base-dir=')) {
      opts.baseDir = arg.slice('--base-dir='.length);
    } else if (arg === '--compatibility' || arg === '--mode') {
      opts.compatibility = readFlagValue(argv, i, arg);
      i += 1;
    } else if (arg.startsWith('--compatibility=')) {
      opts.compatibility = arg.slice('--compatibility='.length);
    } else if (arg.startsWith('--mode=')) {
      opts.compatibility = arg.slice('--mode='.length);
    } else if (arg === '--config') {
      opts.configPath = readFlagValue(argv, i, '--config');
      i += 1;
    } else if (arg.startsWith('--config=')) {
      opts.configPath = arg.slice('--config='.length);
    } else if (arg === '--sarif') {
      opts.sarifFile = readFlagValue(argv, i, '--sarif');
      i += 1;
    } else if (arg.startsWith('--sarif=')) {
      opts.sarifFile = arg.slice('--sarif='.length);
    } else if (arg === '--csv') {
      opts.csvFile = readFlagValue(argv, i, '--csv');
      i += 1;
    } else if (arg.startsWith('--csv=')) {
      opts.csvFile = arg.slice('--csv='.length);
    } else if (arg === '--json-file') {
      opts.jsonFile = readFlagValue(argv, i, '--json-file');
      i += 1;
    } else if (arg.startsWith('--json-file=')) {
      opts.jsonFile = arg.slice('--json-file='.length);
    } else if (arg === '--fail-on') {
      opts.failOn = readFlagValue(argv, i, '--fail-on');
      i += 1;
    } else if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length);
    } else if (arg === '--disable') {
      opts.disableRules = readFlagValue(argv, i, '--disable');
      i += 1;
    } else if (arg.startsWith('--disable=')) {
      opts.disableRules = arg.slice('--disable='.length);
    } else if (arg === '--family') {
      opts.family = readFlagValue(argv, i, '--family');
      i += 1;
    } else if (arg.startsWith('--family=')) {
      opts.family = arg.slice('--family='.length);
    } else if (arg.startsWith('-')) {
      throw new UsageError(`Unknown option: '${arg}'. Run with --help for usage.`);
    } else {
      opts.positionals.push(arg);
    }
  }

  if (opts.positionals.length > 0) {
    const first = opts.positionals[0];
    if (first === 'scan' || first === 'diff' || first === 'rules') {
      opts.command = first;
      opts.positionals = opts.positionals.slice(1);
    } else {
      throw new UsageError(`Unknown command: '${first}'. Expected scan, diff, or rules.`);
    }
  }

  return opts;
}

function writeFileEnsuringDir(filePath, content) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, 'utf8');
  return resolved;
}

function formatTextReport(report) {
  const lines = [];
  const counts = report.counts;
  lines.push(
    `Event Schema Gate ${report.status.toUpperCase()} | mode=${report.mode} | compat=${report.compatibility} | breaking=${counts.breakingChanges} | errors=${counts.errors} | warnings=${counts.warnings} | total=${counts.total} | ${report.durationMs}ms`,
  );

  if (report.findings.length === 0) {
    lines.push('No event schema breaking-change or governance violations found.');
    return `${lines.join('\n')}\n`;
  }

  lines.push('');
  for (const f of report.findings) {
    const tag = f.severity === 'error' ? 'ERROR' : f.severity === 'note' ? 'NOTE ' : 'WARN ';
    lines.push(`[${tag}] ${f.ruleId} ${f.file}:${f.line} — ${f.message}`);
    if (f.recommendation) {
      lines.push(`        fix: ${f.recommendation}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    process.stdout.write(USAGE);
    process.exitCode = 0;
    return;
  }

  if (opts.version) {
    process.stdout.write(`${TOOL_VERSION}\n`);
    process.exitCode = 0;
    return;
  }

  const command = opts.command || (opts.baseRef || opts.baseDir ? 'diff' : 'scan');

  if (command === 'rules') {
    const payload = listRules({ family: opts.family });
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(payload.rules, null, 2)}\n`);
    } else {
      for (const r of payload.rules) {
        process.stdout.write(
          `${r.id} (${r.defaultSeverity}, ${r.family}) — ${r.title}\n  ${r.description}\n`,
        );
      }
    }
    process.exitCode = 0;
    return;
  }

  if (opts.baseDir && opts.baseRef) {
    throw new UsageError("Options '--base-dir' and '--base' are mutually exclusive.");
  }

  let scanResult;
  let config;

  if (command === 'diff') {
    if (opts.baseDir) {
      const headDir = path.resolve(opts.positionals[0] || '.');
      if (opts.positionals.length > 1) {
        throw new UsageError(`Unexpected extra argument: '${opts.positionals[1]}'.`);
      }
      config = resolveConfig({
        rootDir: headDir,
        configPath: opts.configPath,
        overrides: {
          compatibilityMode: opts.compatibility,
          failOn: opts.failOn,
          strict: opts.strict,
          disableRules: opts.disableRules,
        },
      });
      scanResult = scanDirectoryDiff(path.resolve(opts.baseDir), headDir, config);
    } else if (opts.baseRef) {
      const rootDir = path.resolve(opts.positionals[0] || '.');
      if (opts.positionals.length > 1) {
        throw new UsageError(`Unexpected extra argument: '${opts.positionals[1]}'.`);
      }
      config = resolveConfig({
        rootDir,
        configPath: opts.configPath,
        overrides: {
          compatibilityMode: opts.compatibility,
          failOn: opts.failOn,
          strict: opts.strict,
          disableRules: opts.disableRules,
        },
      });
      scanResult = scanGitDiff(rootDir, { baseRef: opts.baseRef, headRef: opts.headRef }, config);
    } else if (opts.positionals.length === 2) {
      const baseFile = path.resolve(opts.positionals[0]);
      const headFile = path.resolve(opts.positionals[1]);
      if (!fs.existsSync(baseFile)) throw new UsageError(`Base file not found: '${baseFile}'.`);
      if (!fs.existsSync(headFile)) throw new UsageError(`Head file not found: '${headFile}'.`);
      const baseContent = normalizeLineEndings(fs.readFileSync(baseFile, 'utf8'));
      const headContent = normalizeLineEndings(fs.readFileSync(headFile, 'utf8'));
      const relHead = toPosixPath(path.relative(process.cwd(), headFile) || path.basename(headFile));
      const relBase = toPosixPath(path.relative(process.cwd(), baseFile) || path.basename(baseFile));
      const kind = detectSchemaFormat(relHead, headContent || baseContent);
      config = resolveConfig({
        rootDir: path.dirname(headFile),
        configPath: opts.configPath,
        overrides: {
          compatibilityMode: opts.compatibility,
          failOn: opts.failOn,
          strict: opts.strict,
          disableRules: opts.disableRules,
        },
      });
      scanResult = {
        mode: 'file-diff',
        rootDir: path.dirname(headFile),
        files: [{ path: relHead, content: headContent, kind, isBinary: false, skippedLarge: false }],
        diffPairs: [{ path: relHead, basePath: relBase, kind, baseContent, headContent, deleted: false }],
        changedFiles: [relHead],
      };
    } else {
      throw new UsageError(
        "The 'diff' command requires '--base <ref>', '--base-dir <dir>', or two file paths '<baseFile> <headFile>'.",
      );
    }
  } else {
    if (opts.positionals.length > 1) {
      throw new UsageError(`Unexpected extra argument: '${opts.positionals[1]}'.`);
    }
    const rootDir = path.resolve(opts.positionals[0] || '.');
    config = resolveConfig({
      rootDir,
      configPath: opts.configPath,
      overrides: {
        compatibilityMode: opts.compatibility,
        failOn: opts.failOn,
        strict: opts.strict,
        disableRules: opts.disableRules,
      },
    });
    scanResult = scanDirectory(rootDir, config);
  }

  const report = runPolicyGate(scanResult, config);

  if (opts.sarifFile) {
    writeFileEnsuringDir(opts.sarifFile, formatSarif(report));
  }
  if (opts.csvFile) {
    writeFileEnsuringDir(opts.csvFile, formatCsv(report));
  }
  if (opts.jsonFile) {
    writeFileEnsuringDir(opts.jsonFile, formatJson(report));
  }

  if (opts.format === 'json') {
    process.stdout.write(formatJson(report));
  } else if (opts.format === 'markdown') {
    process.stdout.write(formatMarkdown(report));
  } else {
    process.stdout.write(formatTextReport(report));
  }

  process.exitCode = report.failed ? 1 : 0;
}

try {
  main();
} catch (err) {
  if (err instanceof UsageError || err instanceof ConfigError || err instanceof GitDiffError) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 2;
  } else {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 2;
  }
}
