import { createFinding, stripQuotes } from '../utils.js';
import { RULE_MAP } from './catalog.js';
import { hasBoundHintText, hasPiiAnnotationText, isMoneyFieldName, matchPiiFieldName } from './commonRules.js';

const PROTO_PKG_RE = /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$/;

function parseReservedRanges(expr) {
  const ranges = [];
  const names = [];
  const parts = expr.split(',');
  for (const raw of parts) {
    const part = raw.trim();
    if (!part) continue;
    if ((part.startsWith('"') && part.endsWith('"')) || (part.startsWith("'") && part.endsWith("'"))) {
      names.push(stripQuotes(part));
      continue;
    }
    const rangeMatch = part.match(/^(\d+)\s+to\s+(max|\d+)$/i);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = rangeMatch[2].toLowerCase() === 'max' ? 536870911 : Number(rangeMatch[2]);
      ranges.push([start, end]);
      continue;
    }
    const numMatch = part.match(/^(-?\d+)$/);
    if (numMatch) {
      const n = Number(numMatch[1]);
      ranges.push([n, n]);
    }
  }
  return { ranges, names };
}

export function isTagReserved(tag, reservedRanges = []) {
  return reservedRanges.some(([start, end]) => tag >= start && tag <= end);
}

function stripLineCommentKeepingText(rawLine) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < rawLine.length; i += 1) {
    const ch = rawLine[i];
    if (ch === '\\' && (inSingle || inDouble)) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === '/' && rawLine[i + 1] === '/' && !inSingle && !inDouble) {
      return {
        code: rawLine.slice(0, i),
        comment: rawLine.slice(i + 2).trim(),
      };
    }
  }
  return { code: rawLine, comment: '' };
}

export function parseProtoSchema(content) {
  const lineEntries = String(content ?? '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((text, idx) => ({ text, lineNo: idx + 1 }));
  const ast = {
    syntax: null,
    edition: null,
    package: null,
    packageLine: 1,
    messages: [],
    enums: [],
  };

  let inBlockComment = false;
  const stack = [];
  let pendingComment = '';

  const currentMessage = () => {
    for (let i = stack.length - 1; i >= 0; i -= 1) {
      if (stack[i].kind === 'message') return stack[i].obj;
    }
    return null;
  };
  const currentOneof = () => {
    const top = stack[stack.length - 1];
    return top && top.kind === 'oneof' ? top.name : null;
  };
  const fullTypePrefix = () =>
    stack
      .filter((s) => s.kind === 'message')
      .map((s) => s.name)
      .join('.');

  for (let i = 0; i < lineEntries.length; i += 1) {
    const lineNo = lineEntries[i].lineNo;
    let line = lineEntries[i].text;

    let blockText = '';
    while (line.length > 0) {
      if (inBlockComment) {
        const endIdx = line.indexOf('*/');
        if (endIdx < 0) {
          blockText += ` ${line.trim()}`;
          line = '';
          break;
        }
        blockText += ` ${line.slice(0, endIdx).trim()}`;
        line = line.slice(endIdx + 2);
        inBlockComment = false;
      } else {
        const startIdx = line.indexOf('/*');
        if (startIdx < 0) break;
        const endIdx = line.indexOf('*/', startIdx + 2);
        if (endIdx >= 0) {
          blockText += ` ${line.slice(startIdx + 2, endIdx).trim()}`;
          line = `${line.slice(0, startIdx)} ${line.slice(endIdx + 2)}`;
        } else {
          blockText += ` ${line.slice(startIdx + 2).trim()}`;
          line = line.slice(0, startIdx);
          inBlockComment = true;
        }
      }
    }

    const { code, comment } = stripLineCommentKeepingText(line);
    const trimmed = code.trim();
    const lineComment = `${blockText} ${comment}`.trim();

    if (!trimmed) {
      if (lineComment) {
        pendingComment = pendingComment ? `${pendingComment} ${lineComment}` : lineComment;
      }
      continue;
    }

    const combinedComment = `${pendingComment} ${lineComment}`.trim();

    const syntaxMatch = trimmed.match(/^syntax\s*=\s*["']([^"']+)["']\s*;/);
    if (syntaxMatch) {
      ast.syntax = syntaxMatch[1];
      pendingComment = '';
      continue;
    }
    const editionMatch = trimmed.match(/^edition\s*=\s*["']([^"']+)["']\s*;/);
    if (editionMatch) {
      ast.edition = editionMatch[1];
      pendingComment = '';
      continue;
    }
    const pkgMatch = trimmed.match(/^package\s+([^;\s]+)\s*;/);
    if (pkgMatch) {
      ast.package = pkgMatch[1];
      ast.packageLine = lineNo;
      pendingComment = '';
      continue;
    }

    // Expand single-line blocks (including nested message/enum/oneof blocks) safely.
    const shouldExpandInline =
      /^(?:message|enum|oneof)\s+[A-Za-z_][A-Za-z0-9_]*\s*\{/.test(trimmed) &&
      trimmed.includes('}');
    if (shouldExpandInline) {
      const expanded = [];
      let buf = '';
      let inSingle = false;
      let inDouble = false;
      let bracketDepth = 0;
      for (let c = 0; c < trimmed.length; c += 1) {
        const ch = trimmed[c];
        if (ch === '\\' && (inSingle || inDouble)) {
          buf += ch + (trimmed[c + 1] || '');
          c += 1;
          continue;
        }
        if (ch === "'" && !inDouble) {
          inSingle = !inSingle;
          buf += ch;
          continue;
        }
        if (ch === '"' && !inSingle) {
          inDouble = !inDouble;
          buf += ch;
          continue;
        }
        if (!inSingle && !inDouble) {
          if (ch === '[') bracketDepth += 1;
          else if (ch === ']' && bracketDepth > 0) bracketDepth -= 1;
          if (bracketDepth === 0) {
            if (ch === '{') {
              expanded.push(`${buf.trim()} {`.trim());
              buf = '';
              continue;
            }
            if (ch === ';') {
              const stmt = buf.trim();
              if (stmt) expanded.push(`${stmt};`);
              buf = '';
              continue;
            }
            if (ch === '}') {
              const stmt = buf.trim();
              if (stmt) expanded.push(stmt);
              expanded.push('}');
              buf = '';
              continue;
            }
          }
        }
        buf += ch;
      }
      if (buf.trim()) expanded.push(buf.trim());
      if (expanded.length > 1) {
        lineEntries.splice(
          i + 1,
          0,
          ...expanded.map((text, idx) => ({
            text: idx === 0 && lineComment ? `${text} // ${lineComment}` : text,
            lineNo,
          })),
        );
        continue;
      }
    }

    if (trimmed === '}') {
      stack.pop();
      pendingComment = '';
      continue;
    }

    const msgMatch = trimmed.match(/^message\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*)$/);
    if (msgMatch) {
      const prefix = fullTypePrefix();
      const name = msgMatch[1];
      const msg = {
        name,
        fullName: prefix ? `${prefix}.${name}` : name,
        line: lineNo,
        fields: [],
        reservedRanges: [],
        reservedNames: [],
        oneofs: [],
      };
      ast.messages.push(msg);
      if (!msgMatch[2].includes('}')) {
        stack.push({ kind: 'message', name, obj: msg });
      }
      pendingComment = '';
      continue;
    }

    const enumMatch = trimmed.match(/^enum\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*)$/);
    if (enumMatch) {
      const prefix = fullTypePrefix();
      const name = enumMatch[1];
      const en = {
        name,
        fullName: prefix ? `${prefix}.${name}` : name,
        line: lineNo,
        allowAlias: false,
        values: [],
        reservedRanges: [],
        reservedNames: [],
      };
      ast.enums.push(en);
      if (!enumMatch[2].includes('}')) {
        stack.push({ kind: 'enum', name, obj: en });
      }
      pendingComment = '';
      continue;
    }

    const oneofMatch = trimmed.match(/^oneof\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*)$/);
    if (oneofMatch) {
      const msg = currentMessage();
      if (msg) msg.oneofs.push(oneofMatch[1]);
      if (!oneofMatch[2].includes('}')) {
        stack.push({ kind: 'oneof', name: oneofMatch[1], obj: msg });
      }
      pendingComment = '';
      continue;
    }

    const top = stack[stack.length - 1];

    if (top && top.kind === 'enum') {
      if (/^option\s+allow_alias\s*=\s*true\s*;/.test(trimmed)) {
        top.obj.allowAlias = true;
        pendingComment = '';
        continue;
      }
      const resMatch = trimmed.match(/^reserved\s+(.+?)\s*;/);
      if (resMatch) {
        const { ranges, names } = parseReservedRanges(resMatch[1]);
        top.obj.reservedRanges.push(...ranges);
        top.obj.reservedNames.push(...names);
        pendingComment = '';
        continue;
      }
      const evMatch = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+)(?:\s*\[[^\]]*\])?\s*;/);
      if (evMatch) {
        top.obj.values.push({
          name: evMatch[1],
          number: Number(evMatch[2]),
          line: lineNo,
          comment: combinedComment,
        });
      }
      if (trimmed.endsWith('}')) stack.pop();
      pendingComment = '';
      continue;
    }

    const msg = currentMessage();
    if (msg) {
      const resMatch = trimmed.match(/^reserved\s+(.+?)\s*;/);
      if (resMatch) {
        const { ranges, names } = parseReservedRanges(resMatch[1]);
        msg.reservedRanges.push(...ranges);
        msg.reservedNames.push(...names);
        pendingComment = '';
        continue;
      }

      const mapMatch = trimmed.match(
        /^(map\s*<[^>]+>)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)(?:\s*(\[[^\]]*\]))?\s*;/,
      );
      if (mapMatch) {
        msg.fields.push({
          label: 'map',
          type: mapMatch[1].replace(/\s+/g, ''),
          name: mapMatch[2],
          number: Number(mapMatch[3]),
          options: mapMatch[4] || '',
          oneof: currentOneof(),
          line: lineNo,
          comment: combinedComment,
          raw: trimmed,
        });
        pendingComment = '';
        continue;
      }

      const fieldMatch = trimmed.match(
        /^(?:(repeated|optional|required)\s+)?([.A-Za-z_][.A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)(?:\s*(\[[^\]]*\]))?\s*;/,
      );
      if (fieldMatch && !trimmed.startsWith('option ')) {
        msg.fields.push({
          label: fieldMatch[1] || 'singular',
          type: fieldMatch[2],
          name: fieldMatch[3],
          number: Number(fieldMatch[4]),
          options: fieldMatch[5] || '',
          oneof: currentOneof(),
          line: lineNo,
          comment: combinedComment,
          raw: trimmed,
        });
      }
    }

    if (trimmed.endsWith('}')) {
      stack.pop();
    }
    pendingComment = '';
  }

  return ast;
}

export function scanProtoSchema(filePath, content, options = {}) {
  const {
    enforcePayloadBounds = true,
    enforcePiiAnnotations = true,
  } = options;

  const ast = parseProtoSchema(content);
  const findings = [];

  const rule006 = RULE_MAP.get('EVT-006');
  const rule007 = RULE_MAP.get('EVT-007');
  const rule008 = RULE_MAP.get('EVT-008');
  const rule013 = RULE_MAP.get('EVT-013');
  const rule014 = RULE_MAP.get('EVT-014');

  // EVT-006: syntax/edition & package
  if (!ast.syntax && !ast.edition) {
    findings.push(
      createFinding(rule006, {
        file: filePath,
        line: 1,
        message: 'Protobuf file is missing a syntax = "proto3"; or edition declaration.',
        evidence: 'missing syntax/edition',
        metadata: { fixType: 'insert-syntax' },
      }),
    );
  }
  if (!ast.package) {
    findings.push(
      createFinding(rule006, {
        file: filePath,
        line: ast.syntax || ast.edition ? 2 : 1,
        message: 'Protobuf file is missing a package declaration (causes namespace collisions across event topics).',
        evidence: 'missing package',
      }),
    );
  } else if (!PROTO_PKG_RE.test(ast.package)) {
    findings.push(
      createFinding(rule006, {
        severity: 'error',
        file: filePath,
        line: ast.packageLine,
        message: `Protobuf package '${ast.package}' is not a valid dot-separated identifier.`,
        evidence: `package ${ast.package};`,
      }),
    );
  }

  // Enums: EVT-007
  for (const en of ast.enums) {
    const hasZero = en.values.some((v) => v.number === 0);
    if (!hasZero) {
      findings.push(
        createFinding(rule007, {
          severity: ast.syntax === 'proto3' ? 'error' : 'warning',
          file: filePath,
          line: en.line,
          message: `Protobuf enum '${en.fullName}' is missing a zero value (e.g. UNSPECIFIED = 0;).`,
          evidence: `enum ${en.name}`,
          metadata: { fixType: 'insert-enum-zero', enumName: en.name },
        }),
      );
    }

    const seenNumbers = new Map();
    for (const ev of en.values) {
      if (isTagReserved(ev.number, en.reservedRanges)) {
        findings.push(
          createFinding(rule007, {
            severity: 'error',
            file: filePath,
            line: ev.line,
            message: `Protobuf enum '${en.fullName}' value '${ev.name} = ${ev.number}' collides with a reserved number.`,
            evidence: `${ev.name} = ${ev.number};`,
          }),
        );
      }
      if (en.reservedNames.includes(ev.name)) {
        findings.push(
          createFinding(rule007, {
            severity: 'error',
            file: filePath,
            line: ev.line,
            message: `Protobuf enum '${en.fullName}' value '${ev.name}' collides with a reserved name.`,
            evidence: `${ev.name} = ${ev.number};`,
          }),
        );
      }
      if (seenNumbers.has(ev.number) && !en.allowAlias) {
        findings.push(
          createFinding(rule007, {
            severity: 'error',
            file: filePath,
            line: ev.line,
            message: `Protobuf enum '${en.fullName}' has duplicate tag number ${ev.number} ('${seenNumbers.get(ev.number)}' and '${ev.name}') without option allow_alias = true;.`,
            evidence: `${ev.name} = ${ev.number};`,
          }),
        );
      } else {
        seenNumbers.set(ev.number, ev.name);
      }
    }
  }

  // Messages: EVT-007, EVT-008, EVT-013, EVT-014
  for (const msg of ast.messages) {
    const seenTags = new Map();
    for (const field of msg.fields) {
      if (isTagReserved(field.number, msg.reservedRanges)) {
        findings.push(
          createFinding(rule007, {
            severity: 'error',
            file: filePath,
            line: field.line,
            message: `Protobuf message '${msg.fullName}' field '${field.name} = ${field.number}' collides with a reserved tag range.`,
            evidence: field.raw,
          }),
        );
      }
      if (msg.reservedNames.includes(field.name)) {
        findings.push(
          createFinding(rule007, {
            severity: 'error',
            file: filePath,
            line: field.line,
            message: `Protobuf message '${msg.fullName}' field '${field.name}' collides with a reserved name.`,
            evidence: field.raw,
          }),
        );
      }
      if (seenTags.has(field.number)) {
        findings.push(
          createFinding(rule007, {
            severity: 'error',
            file: filePath,
            line: field.line,
            message: `Protobuf message '${msg.fullName}' has duplicate field number ${field.number} ('${seenTags.get(field.number)}' and '${field.name}').`,
            evidence: field.raw,
          }),
        );
      } else {
        seenTags.set(field.number, field.name);
      }

      if (field.label === 'required') {
        findings.push(
          createFinding(rule008, {
            severity: 'error',
            file: filePath,
            line: field.line,
            message: `Protobuf message '${msg.fullName}' uses deprecated 'required' modifier on field '${field.name}' (breaks schema evolution).`,
            evidence: field.raw,
          }),
        );
      }
      if ((field.type === 'float' || field.type === 'double') && isMoneyFieldName(field.name)) {
        findings.push(
          createFinding(rule008, {
            severity: 'warning',
            file: filePath,
            line: field.line,
            message: `Protobuf financial/money field '${field.name}' in '${msg.fullName}' uses floating-point '${field.type}' (rounding loss risk).`,
            evidence: field.raw,
          }),
        );
      }

      if (enforcePayloadBounds) {
        const hasValidationOption = /(?:validate\.rules|buf\.validate\.field)/.test(field.options);
        const hasLimit = hasValidationOption || hasBoundHintText(field.comment);
        if ((field.label === 'repeated' || field.label === 'map' || field.type === 'bytes') && !hasLimit) {
          const kind = field.label === 'repeated' ? 'repeated' : field.label === 'map' ? 'map' : 'bytes';
          findings.push(
            createFinding(rule013, {
              file: filePath,
              line: field.line,
              message: `Protobuf field '${field.name}' in '${msg.fullName}' uses unbounded '${kind}' without validation rule or documented size limit.`,
              evidence: field.raw,
            }),
          );
        }
        const shortRef = field.type.replace(/^\./, '').split('.').pop();
        if (shortRef === msg.name || field.type.replace(/^\./, '') === msg.fullName) {
          findings.push(
            createFinding(rule013, {
              file: filePath,
              line: field.line,
              message: `Protobuf message '${msg.fullName}' field '${field.name}' introduces direct recursive nesting referencing '${msg.name}'.`,
              evidence: field.raw,
            }),
          );
        }
      }

      if (enforcePiiAnnotations) {
        const piiHit = matchPiiFieldName(field.name);
        if (piiHit && !hasPiiAnnotationText(`${field.comment} ${field.options}`)) {
          findings.push(
            createFinding(rule014, {
              file: filePath,
              line: field.line,
              message: `Protobuf field '${field.name}' in '${msg.fullName}' appears to carry sensitive/PII data ('${piiHit}') without encryption, redaction, or classification annotation.`,
              evidence: field.raw,
            }),
          );
        }
      }
    }
  }

  return findings;
}
