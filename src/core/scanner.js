import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  getBasename,
  getExtension,
  hasUtf8BomBuffer,
  isBinaryBuffer,
  isIgnoredPath,
  normalizeLineEndings,
  toPosixPath,
} from './utils.js';

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const GIT_MAX_BUFFER = 64 * 1024 * 1024;

export class GitDiffError extends Error {
  constructor(message) {
    super(message);
    this.name = 'GitDiffError';
  }
}

export function classifyFile(relPath, content = '') {
  const posix = toPosixPath(relPath).toLowerCase();
  const base = getBasename(posix);
  const ext = getExtension(posix);

  if (
    base === '.datadock-policy.json' ||
    base === 'package.json' ||
    base === 'package-lock.json' ||
    base === 'tsconfig.json' ||
    base === 'action.yml' ||
    base === 'action.yaml'
  ) {
    return 'ignore';
  }

  if (ext === '.avsc') return 'avro';
  if (ext === '.proto') return 'protobuf';

  if (ext === '.yaml' || ext === '.yml') {
    if (base.includes('asyncapi') || /^\s*asyncapi\s*:/m.test(content)) {
      return 'asyncapi';
    }
    if (
      (posix.includes('/events/') || posix.includes('/schemas/') || posix.startsWith('events/') || posix.startsWith('schemas/')) &&
      !/^\s*(?:openapi|swagger|services)\s*:/m.test(content)
    ) {
      return 'asyncapi';
    }
    return 'ignore';
  }

  if (ext === '.json') {
    if (base.includes('asyncapi') || /"asyncapi"\s*:/.test(content)) {
      return 'asyncapi';
    }
    if (
      base.endsWith('.schema.json') ||
      (base.includes('event') && (/"\$schema"/.test(content) || /"properties"/.test(content)))
    ) {
      return 'json-schema';
    }
    if (
      /"type"\s*:\s*"(?:record|enum|fixed|error)"/.test(content) &&
      (/"fields"\s*:/.test(content) || /"symbols"\s*:/.test(content) || /"size"\s*:/.test(content))
    ) {
      return 'avro';
    }
  }

  return 'ignore';
}

function readFileEntry(absPath, relPath) {
  let stat;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return null;
  }
  if (!stat.isFile()) return null;

  if (stat.size > MAX_FILE_BYTES) {
    return {
      path: toPosixPath(relPath),
      content: '',
      baseContent: null,
      kind: 'ignore',
      isBinary: true,
      hasBom: false,
      size: stat.size,
      skippedLarge: true,
    };
  }

  const buffer = fs.readFileSync(absPath);
  const isBinary = isBinaryBuffer(buffer);
  const hasBom = !isBinary && hasUtf8BomBuffer(buffer);
  const content = isBinary ? '' : normalizeLineEndings(buffer.toString('utf8'));
  return {
    path: toPosixPath(relPath),
    content,
    baseContent: null,
    kind: isBinary ? 'ignore' : classifyFile(relPath, content),
    isBinary,
    hasBom,
    size: buffer.length,
    skippedLarge: false,
  };
}

function walkDirectory(rootDir, currentDir, ignorePaths, files) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const absPath = path.join(currentDir, entry.name);
    const relPath = toPosixPath(path.relative(rootDir, absPath));
    if (!relPath || isIgnoredPath(relPath, ignorePaths)) continue;

    if (entry.isDirectory()) {
      walkDirectory(rootDir, absPath, ignorePaths, files);
    } else if (entry.isFile()) {
      const fileEntry = readFileEntry(absPath, relPath);
      if (fileEntry) files.push(fileEntry);
    }
  }
}

export function scanDirectory(rootDir, config = {}) {
  const resolvedRoot = path.resolve(rootDir);
  if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
    throw new Error(`Scan path does not exist or is not a directory: ${resolvedRoot}`);
  }

  const ignorePaths = config.ignorePaths || [];
  const files = [];
  walkDirectory(resolvedRoot, resolvedRoot, ignorePaths, files);

  return {
    mode: 'scan',
    rootDir: resolvedRoot,
    files,
    diffPairs: [],
    changedFiles: null,
  };
}

export function scanDirectoryDiff(baseDir, headDir, config = {}) {
  const resolvedBase = path.resolve(baseDir);
  const resolvedHead = path.resolve(headDir);
  if (!fs.existsSync(resolvedBase) || !fs.statSync(resolvedBase).isDirectory()) {
    throw new Error(`Base schema directory does not exist or is not a directory: ${resolvedBase}`);
  }
  if (!fs.existsSync(resolvedHead) || !fs.statSync(resolvedHead).isDirectory()) {
    throw new Error(`Head schema directory does not exist or is not a directory: ${resolvedHead}`);
  }

  const ignorePaths = config.ignorePaths || [];
  const baseFiles = [];
  const headFiles = [];
  walkDirectory(resolvedBase, resolvedBase, ignorePaths, baseFiles);
  walkDirectory(resolvedHead, resolvedHead, ignorePaths, headFiles);

  const baseSchemaMap = new Map(
    baseFiles.filter((f) => f.kind !== 'ignore').map((f) => [f.path, f]),
  );
  const headSchemaMap = new Map(
    headFiles.filter((f) => f.kind !== 'ignore').map((f) => [f.path, f]),
  );

  const diffPairs = [];
  for (const [relPath, headEntry] of headSchemaMap.entries()) {
    const baseEntry = baseSchemaMap.get(relPath);
    if (baseEntry) {
      diffPairs.push({
        path: relPath,
        basePath: relPath,
        kind: headEntry.kind !== 'ignore' ? headEntry.kind : baseEntry.kind,
        baseContent: baseEntry.content,
        headContent: headEntry.content,
        deleted: false,
      });
    }
  }

  for (const [relPath, baseEntry] of baseSchemaMap.entries()) {
    if (!headSchemaMap.has(relPath)) {
      diffPairs.push({
        path: relPath,
        basePath: relPath,
        kind: baseEntry.kind,
        baseContent: baseEntry.content,
        headContent: '',
        deleted: true,
      });
    }
  }

  return {
    mode: 'dir-diff',
    rootDir: resolvedHead,
    baseDir: resolvedBase,
    files: headFiles,
    diffPairs,
    changedFiles: [...headSchemaMap.keys()],
  };
}

export function validateGitRef(ref, label) {
  const value = String(ref || '').trim();
  if (!value) {
    throw new GitDiffError(`Missing required git ref '${label}'.`);
  }
  if (value.startsWith('-') || /[\s\0]/.test(value)) {
    throw new GitDiffError(`Invalid git ref '${label}': '${value}'.`);
  }
  return value;
}

function runGit(rootDir, args) {
  try {
    return execFileSync('git', args, {
      cwd: rootDir,
      encoding: 'buffer',
      maxBuffer: GIT_MAX_BUFFER,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    const stderr = err.stderr ? err.stderr.toString('utf8').trim() : err.message;
    throw new GitDiffError(`git ${args.slice(0, 2).join(' ')} failed: ${stderr}`);
  }
}

function resolveGitCommit(rootDir, ref) {
  try {
    return runGit(rootDir, ['rev-parse', '--verify', `${ref}^{commit}`])
      .toString('utf8')
      .trim();
  } catch {
    return null;
  }
}

function resolveGitPrefix(rootDir) {
  try {
    return toPosixPath(runGit(rootDir, ['rev-parse', '--show-prefix']).toString('utf8').trim());
  } catch {
    return '';
  }
}

function readGitObjectContent(rootDir, ref, repoRelPath) {
  try {
    const buffer = runGit(rootDir, ['show', `${ref}:${toPosixPath(repoRelPath)}`]);
    if (buffer.length > MAX_FILE_BYTES || isBinaryBuffer(buffer)) {
      return null;
    }
    return normalizeLineEndings(buffer.toString('utf8'));
  } catch {
    return null;
  }
}

function parseNameStatusZ(buffer) {
  const parts = buffer.toString('utf8').split('\0').filter((s) => s.length > 0);
  const entries = [];
  for (let i = 0; i < parts.length; i += 1) {
    const status = parts[i];
    const code = status[0];
    if (code === 'R' || code === 'C') {
      const oldPath = parts[i + 1];
      const newPath = parts[i + 2];
      if (newPath) {
        entries.push({
          status: code,
          oldPath: oldPath ? toPosixPath(oldPath) : null,
          path: toPosixPath(newPath),
        });
      }
      i += 2;
    } else {
      const filePath = parts[i + 1];
      if (filePath) {
        entries.push({
          status: code,
          oldPath: code === 'M' || code === 'D' ? toPosixPath(filePath) : null,
          path: toPosixPath(filePath),
        });
      }
      i += 1;
    }
  }
  return entries;
}

export function scanGitDiff(rootDir, { baseRef, headRef = 'HEAD' } = {}, config = {}) {
  const resolvedRoot = path.resolve(rootDir);
  if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
    throw new GitDiffError(`Scan path does not exist or is not a directory: ${resolvedRoot}`);
  }

  const safeBase = validateGitRef(baseRef, 'base-ref');
  const safeHead = validateGitRef(headRef || 'HEAD', 'head-ref');
  const ignorePaths = config.ignorePaths || [];
  const prefix = resolveGitPrefix(resolvedRoot);

  const ranges = [`${safeBase}...${safeHead}`, `${safeBase}..${safeHead}`];
  let nameStatusBuf = null;
  let lastError = null;

  for (const range of ranges) {
    try {
      const diffArgs = ['diff', '--name-status', '--diff-filter=ACDMRT', '-z', range];
      if (prefix) diffArgs.push('--', '.');
      nameStatusBuf = runGit(resolvedRoot, diffArgs);
      lastError = null;
      break;
    } catch (err) {
      lastError = err;
    }
  }

  if (lastError) {
    throw lastError;
  }

  const toLocalRel = (repoPath) => {
    if (!prefix) return repoPath;
    return repoPath.startsWith(prefix) ? repoPath.slice(prefix.length) : repoPath;
  };

  const repoTop = (() => {
    try {
      return runGit(resolvedRoot, ['rev-parse', '--show-toplevel']).toString('utf8').trim();
    } catch {
      return resolvedRoot;
    }
  })();

  const rawEntries = parseNameStatusZ(nameStatusBuf)
    .filter((entry) => !isIgnoredPath(toLocalRel(entry.path), ignorePaths));

  const headCommit = resolveGitCommit(resolvedRoot, 'HEAD');
  const targetCommit = resolveGitCommit(resolvedRoot, safeHead);
  const preferGitShow = Boolean(headCommit && targetCommit && headCommit !== targetCommit);

  const files = [];
  const diffPairs = [];
  const changedFiles = [];

  for (const entry of rawEntries) {
    const localPath = toLocalRel(entry.path);
    changedFiles.push(localPath);

    if (entry.status === 'D') {
      const baseContent = readGitObjectContent(repoTop, safeBase, entry.path);
      if (baseContent !== null) {
        const baseKind = classifyFile(localPath, baseContent);
        if (baseKind !== 'ignore') {
          diffPairs.push({
            path: localPath,
            basePath: localPath,
            kind: baseKind,
            baseContent,
            headContent: '',
            deleted: true,
          });
        }
      }
      continue;
    }

    let headContent = null;
    if (preferGitShow) {
      headContent = readGitObjectContent(repoTop, safeHead, entry.path);
    } else {
      const diskEntry = readFileEntry(path.join(repoTop, entry.path), localPath);
      if (diskEntry && !diskEntry.isBinary) {
        headContent = diskEntry.content;
      } else {
        headContent = readGitObjectContent(repoTop, safeHead, entry.path);
      }
    }

    if (headContent === null) continue;
    const kind = classifyFile(localPath, headContent);
    const baseContent = entry.oldPath
      ? readGitObjectContent(repoTop, safeBase, entry.oldPath)
      : null;

    files.push({
      path: localPath,
      content: headContent,
      baseContent,
      kind,
      isBinary: false,
      hasBom: false,
      size: Buffer.byteLength(headContent, 'utf8'),
      skippedLarge: false,
    });

    if (baseContent !== null && kind !== 'ignore') {
      diffPairs.push({
        path: localPath,
        basePath: entry.oldPath ? toLocalRel(entry.oldPath) : localPath,
        kind,
        baseContent,
        headContent,
        deleted: false,
      });
    }
  }

  return {
    mode: 'diff',
    rootDir: resolvedRoot,
    baseRef: safeBase,
    headRef: safeHead,
    files,
    diffPairs,
    changedFiles,
  };
}
