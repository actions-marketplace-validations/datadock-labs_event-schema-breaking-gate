// Zero-dependency deterministic YAML subset parser for AsyncAPI & JSON Schema event specs.

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '\\' && inDouble) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && line[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t') {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

function countIndent(line) {
  let n = 0;
  for (let i = 0; i < line.length; i += 1) {
    if (line[i] === ' ') n += 1;
    else if (line[i] === '\t') n += 2;
    else break;
  }
  return n;
}

function splitTopLevel(str, delim = ',') {
  const parts = [];
  let cur = '';
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === '\\' && inDouble) {
      cur += ch + (str[i + 1] || '');
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      cur += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === '[' || ch === '{') depth += 1;
      else if (ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
      else if (ch === delim && depth === 0) {
        parts.push(cur.trim());
        cur = '';
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

function findMappingColon(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\\' && inDouble) {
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
    if (!inSingle && !inDouble && ch === ':') {
      if (i === text.length - 1 || text[i + 1] === ' ' || text[i + 1] === '\t') {
        return i;
      }
    }
  }
  return -1;
}

function unquoteKey(rawKey) {
  const k = rawKey.trim();
  if ((k.startsWith('"') && k.endsWith('"')) || (k.startsWith("'") && k.endsWith("'"))) {
    return k.slice(1, -1);
  }
  return k;
}

function parseScalar(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return '';
  if (s === 'null' || s === '~') return null;
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s.startsWith('"') && s.endsWith('"')) {
    try {
      return JSON.parse(s);
    } catch {
      return s.slice(1, -1);
    }
  }
  if (s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(s)) {
    const num = Number(s);
    if (Number.isFinite(num)) return num;
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevel(inner, ',').map((item) => parseScalar(item));
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return {};
    const obj = {};
    for (const part of splitTopLevel(inner, ',')) {
      const idx = findMappingColon(part);
      if (idx > 0) {
        const key = unquoteKey(part.slice(0, idx));
        const val = part.slice(idx + 1).trim();
        obj[key] = parseScalar(val);
      }
    }
    return obj;
  }
  return s;
}

export function parseStructuredText(text) {
  const trimmed = String(text ?? '').trim();
  if (!trimmed) {
    return { data: null, format: 'empty', error: 'Document is empty.' };
  }
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return { data: JSON.parse(trimmed), format: 'json', error: null };
    } catch (err) {
      return { data: null, format: 'json', error: `Invalid JSON: ${err.message}` };
    }
  }
  try {
    return { data: parseYaml(trimmed), format: 'yaml', error: null };
  } catch (err) {
    return { data: null, format: 'yaml', error: `Invalid YAML: ${err.message}` };
  }
}

export function parseYaml(text) {
  const rawLines = String(text ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const lines = [];
  for (let i = 0; i < rawLines.length; i += 1) {
    const noComment = stripComment(rawLines[i]).replace(/\s+$/, '');
    if (!noComment.trim()) continue;
    const trimmed = noComment.trim();
    if (trimmed === '---' || trimmed === '...') continue;
    lines.push({ indent: countIndent(noComment), text: trimmed, lineNo: i + 1 });
  }
  if (lines.length === 0) return {};

  let pos = 0;

  function collectBlockScalar(parentIndent) {
    const chunks = [];
    while (pos < lines.length && lines[pos].indent > parentIndent) {
      chunks.push(lines[pos].text);
      pos += 1;
    }
    return chunks.join('\n');
  }

  function parseNode(expectedIndent) {
    if (pos >= lines.length) return null;
    if (lines[pos].text === '-' || lines[pos].text.startsWith('- ')) {
      return parseSequence(lines[pos].indent);
    }
    return parseMapping(expectedIndent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (pos < lines.length) {
      const cur = lines[pos];
      if (cur.indent < seqIndent) break;
      if (cur.indent > seqIndent) break;
      if (!(cur.text === '-' || cur.text.startsWith('- '))) break;

      const rest = cur.text === '-' ? '' : cur.text.slice(2).trim();
      pos += 1;

      if (!rest) {
        if (pos < lines.length && lines[pos].indent > seqIndent) {
          arr.push(parseNode(lines[pos].indent));
        } else {
          arr.push(null);
        }
        continue;
      }

      if (rest === '|' || rest === '>') {
        arr.push(collectBlockScalar(seqIndent));
        continue;
      }

      const colonIdx = findMappingColon(rest);
      if (colonIdx > 0 && !rest.startsWith('{') && !rest.startsWith('[')) {
        const key = unquoteKey(rest.slice(0, colonIdx));
        const valRaw = rest.slice(colonIdx + 1).trim();
        const obj = {};
        if (!valRaw) {
          if (pos < lines.length && lines[pos].indent > seqIndent + 1) {
            obj[key] = parseNode(lines[pos].indent);
          } else {
            obj[key] = null;
          }
        } else if (valRaw === '|' || valRaw === '>') {
          obj[key] = collectBlockScalar(seqIndent);
        } else {
          obj[key] = parseScalar(valRaw);
        }
        while (pos < lines.length && lines[pos].indent > seqIndent) {
          const sub = lines[pos];
          if (sub.text === '-' || sub.text.startsWith('- ')) break;
          const subColon = findMappingColon(sub.text);
          if (subColon < 0) {
            pos += 1;
            continue;
          }
          const subKey = unquoteKey(sub.text.slice(0, subColon));
          const subVal = sub.text.slice(subColon + 1).trim();
          const subIndent = sub.indent;
          pos += 1;
          if (!subVal) {
            if (pos < lines.length && lines[pos].indent > subIndent) {
              obj[subKey] = parseNode(lines[pos].indent);
            } else {
              obj[subKey] = null;
            }
          } else if (subVal === '|' || subVal === '>') {
            obj[subKey] = collectBlockScalar(subIndent);
          } else {
            obj[subKey] = parseScalar(subVal);
          }
        }
        arr.push(obj);
      } else {
        arr.push(parseScalar(rest));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (pos < lines.length) {
      const cur = lines[pos];
      if (cur.indent < mapIndent) break;
      if (cur.indent > mapIndent) {
        pos += 1;
        continue;
      }
      if (cur.text === '-' || cur.text.startsWith('- ')) break;

      const colonIdx = findMappingColon(cur.text);
      if (colonIdx < 0) {
        pos += 1;
        continue;
      }
      const key = unquoteKey(cur.text.slice(0, colonIdx));
      const valRaw = cur.text.slice(colonIdx + 1).trim();
      pos += 1;

      if (!valRaw) {
        if (pos < lines.length && lines[pos].indent > mapIndent) {
          obj[key] = parseNode(lines[pos].indent);
        } else {
          obj[key] = null;
        }
      } else if (valRaw === '|' || valRaw === '>' || valRaw === '|-' || valRaw === '>-') {
        obj[key] = collectBlockScalar(mapIndent);
      } else {
        obj[key] = parseScalar(valRaw);
      }
    }
    return obj;
  }

  return parseNode(lines[0].indent);
}
