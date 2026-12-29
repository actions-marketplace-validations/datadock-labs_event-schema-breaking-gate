import crypto from 'node:crypto';
import path from 'node:path';

export const SEVERITY_RANK = Object.freeze({
  error: 0,
  warning: 1,
  note: 2,
});

export function toPosixPath(filePath) {
  return String(filePath || '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+/g, '/');
}

export function getBasename(filePath) {
  return path.posix.basename(toPosixPath(filePath));
}

export function getExtension(filePath) {
  const base = getBasename(filePath);
  const dot = base.lastIndexOf('.');
  if (dot <= 0) return '';
  return base.slice(dot).toLowerCase();
}

export function normalizeLineEndings(text) {
  return String(text ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

export function stripQuotes(value) {
  const s = String(value ?? '').trim();
  if (s.length >= 2) {
    if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
      return s.slice(1, -1);
    }
  }
  return s;
}

export function truncate(str, maxLen = 160) {
  const s = String(str ?? '');
  return s.length <= maxLen ? s : `${s.slice(0, maxLen - 3)}...`;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
}

export function hasUtf8BomBuffer(buffer) {
  return (
    Boolean(buffer) &&
    buffer.length >= 3 &&
    buffer[0] === 0xef &&
    buffer[1] === 0xbb &&
    buffer[2] === 0xbf
  );
}

export function isBinaryBuffer(buffer) {
  if (!buffer || buffer.length === 0) return false;
  const checkLen = Math.min(buffer.length, 8192);
  for (let i = 0; i < checkLen; i += 1) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

export function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = String(a.file || '').localeCompare(String(b.file || ''));
    if (fileDiff !== 0) return fileDiff;
    const lineDiff = (a.line || 0) - (b.line || 0);
    if (lineDiff !== 0) return lineDiff;
    const ruleDiff = String(a.ruleId || '').localeCompare(String(b.ruleId || ''));
    if (ruleDiff !== 0) return ruleDiff;
    return String(a.message || '').localeCompare(String(b.message || ''));
  });
}

function globToRegExp(glob) {
  let out = '^';
  const normalized = toPosixPath(glob);
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += '$';
  return new RegExp(out);
}

export function matchesIgnorePattern(relPath, pattern) {
  const normalizedPath = toPosixPath(relPath).replace(/\/+$/, '');
  const normalizedPattern = toPosixPath(pattern).replace(/\/+$/, '');
  if (!normalizedPattern) return false;
  if (/[*?]/.test(normalizedPattern)) {
    return globToRegExp(normalizedPattern).test(normalizedPath);
  }
  if (!normalizedPattern.includes('/')) {
    return normalizedPath.split('/').includes(normalizedPattern);
  }
  return (
    normalizedPath === normalizedPattern ||
    normalizedPath.startsWith(`${normalizedPattern}/`)
  );
}

export function isIgnoredPath(relPath, ignorePaths = []) {
  const normalized = toPosixPath(relPath);
  return ignorePaths.some((pattern) => matchesIgnorePattern(normalized, pattern));
}

export function findJsonLine(text, key, fallback = 1) {
  const needle = JSON.stringify(String(key));
  const lines = String(text || '').split('\n');
  for (let i = Math.max(0, fallback - 1); i < lines.length; i += 1) {
    if (lines[i].includes(needle)) return i + 1;
  }
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return Math.max(1, fallback);
}

export function findKeyValueLine(text, key, value, fallback = 1) {
  const lines = String(text || '').split('\n');
  const kJson = JSON.stringify(String(key));
  const vJson = value !== undefined ? JSON.stringify(String(value)) : '';
  const kYaml = `${key}:`;
  for (let i = Math.max(0, fallback - 1); i < lines.length; i += 1) {
    const line = lines[i];
    if (vJson && line.includes(kJson) && line.includes(vJson)) return i + 1;
    if (value !== undefined && line.includes(kYaml) && line.includes(String(value))) return i + 1;
  }
  return findJsonLine(text, key, fallback);
}

export function createFinding(rule, overrides = {}) {
  return {
    ruleId: rule.id,
    family: rule.family,
    title: rule.title,
    severity: overrides.severity || rule.defaultSeverity,
    file: toPosixPath(overrides.file || ''),
    line: Math.max(1, Number(overrides.line) || 1),
    column: Math.max(1, Number(overrides.column) || 1),
    message: overrides.message || rule.description,
    evidence: truncate(overrides.evidence || '', 160),
    recommendation: overrides.recommendation || rule.recommendation,
    metadata: overrides.metadata || {},
  };
}

export function escapeCsvCell(value) {
  let str = String(value ?? '').replace(/\r\n/g, ' ').replace(/[\r\n]/g, ' ');
  // Formula injection neutralization (CWE-1236)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function escapeGitHubAnnotationValue(value) {
  return String(value || '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeGitHubAnnotationProperty(value) {
  return escapeGitHubAnnotationValue(value)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

export function escapeMarkdownCell(value) {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}
