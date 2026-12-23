/**
 * MCP Guard AI — Zero-Dependency Offline MCP Config & Agent Skill Auditor + SARIF 2.1.0 Exporter (ESM)
 *
 * Exact 11-rule MCP001–MCP011 engine from `vscode-mcp-guard/src/analyzer.js` & `reporter.js`.
 * Zero external runtime dependencies. Deterministic low-FP span-preserving JSONC + Markdown analysis.
 */

import path from 'node:path';

export const SEVERITY_ORDER = {
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

const SEVERITY_PENALTY = {
  Critical: 25,
  High: 12,
  Medium: 5,
  Low: 2,
};

export const RULE_CATALOG = {
  MCP001: {
    id: 'MCP001',
    name: 'Unpinned Remote Package Execution',
    defaultSeverity: 'High',
    category: 'Supply Chain',
    shortDescription: 'MCP server launches a remote package without pinning an exact version.',
    help: 'Pin an exact immutable version (e.g. @modelcontextprotocol/server-filesystem@2025.3.28 or mcp-server-sqlite==0.6.2) to prevent upstream supply-chain rug-pulls.',
  },
  MCP002: {
    id: 'MCP002',
    name: 'Shell Pipe / Inline Code Execution',
    defaultSeverity: 'Critical',
    category: 'Remote Code Execution',
    shortDescription: 'MCP server invokes an inline shell command or remote pipe-to-shell execution.',
    help: 'Avoid curl|sh, bash -c, powershell -enc, or arbitrary inline eval in MCP configs. Run a pinned local binary or verified MCP server package directly.',
  },
  MCP003: {
    id: 'MCP003',
    name: 'Dangerous Filesystem / Host Scope',
    defaultSeverity: 'Critical',
    category: 'Excessive Privilege',
    shortDescription: 'MCP server exposes root, home, or credential directories on the host machine.',
    help: 'Restrict filesystem MCP arguments strictly to a project subdirectory (e.g. ./src or ${workspaceFolder}/docs). Never expose /, ~, $HOME, .ssh, .aws, .kube, or .env.',
  },
  MCP004: {
    id: 'MCP004',
    name: 'Hardcoded Plaintext Secret in MCP Config',
    defaultSeverity: 'Critical',
    category: 'Credential Exposure',
    shortDescription: 'Hardcoded API key, token, password, or DB credential found in MCP config.',
    help: 'Replace plaintext secrets with environment variable indirection (e.g. "${env:OPENAI_API_KEY}" or "${input:api_key}") so credentials are never committed or leaked.',
  },
  MCP005: {
    id: 'MCP005',
    name: 'Unencrypted Remote HTTP MCP Endpoint',
    defaultSeverity: 'High',
    category: 'Transport Security',
    shortDescription: 'Remote MCP SSE / Streamable-HTTP endpoint uses unencrypted http:// or ws://.',
    help: 'Use https:// or wss:// for all non-localhost MCP endpoints to prevent man-in-the-middle interception of tool invocations, tokens, and source code.',
  },
  MCP006: {
    id: 'MCP006',
    name: 'Over-Privileged / Permission-Bypass Flag',
    defaultSeverity: 'Critical',
    category: 'Excessive Privilege',
    shortDescription: 'MCP server enables dangerous permission-bypass or wildcard auto-approve flags.',
    help: 'Remove --dangerously-skip-permissions, --allow-all, --no-sandbox, --privileged, or wildcard autoApprove:["*"] to preserve human-in-the-loop tool safety.',
  },
  MCP007: {
    id: 'MCP007',
    name: 'Unicode Trojan Source / Hidden Control Characters',
    defaultSeverity: 'Critical',
    category: 'Obfuscation & Steganography',
    shortDescription: 'Invisible bidirectional control, zero-width, or Unicode Tag characters detected.',
    help: 'Strip all hidden bidirectional overrides (U+202A-U+202E, U+2066-U+2069), zero-width characters, and Unicode Tag steganography characters immediately.',
  },
  MCP008: {
    id: 'MCP008',
    name: 'Hidden Comment Exfiltration / Concealed Instruction',
    defaultSeverity: 'Critical',
    category: 'Indirect Prompt Injection',
    shortDescription: 'Hidden HTML/Markdown comment contains suspicious agent override or exfiltration instructions.',
    help: 'Inspect and remove concealed instructions inside HTML comments (<!-- ... -->) or hidden elements before allowing any AI coding agent to load this file.',
  },
  MCP009: {
    id: 'MCP009',
    name: 'Prompt Injection / Secret Exfiltration Directive',
    defaultSeverity: 'Critical',
    category: 'Prompt Injection',
    shortDescription: 'Agent rule or skill file contains prompt override or credential exfiltration directives.',
    help: 'Audit untrusted community SKILL.md / .cursorrules / AGENTS.md files and remove instructions that override system rules, hide actions from the user, or exfiltrate secrets.',
  },
  MCP010: {
    id: 'MCP010',
    name: 'Team Policy Allowlist Violation',
    defaultSeverity: 'High',
    category: 'Enterprise Policy',
    shortDescription: 'MCP server package or remote domain is not on the configured team allowlist.',
    help: 'Use an organization-approved MCP package/domain or request your security team to add this entry to mcpguard.allowedPackages / mcpguard.allowedDomains.',
  },
  MCP011: {
    id: 'MCP011',
    name: 'Insecure Runtime Environment Setting',
    defaultSeverity: 'Low',
    category: 'Hardening',
    shortDescription: 'MCP environment variable weakens TLS verification or enables wildcard debug logging.',
    help: 'Do not disable TLS certificate validation (NODE_TLS_REJECT_UNAUTHORIZED=0), and scope DEBUG logging narrowly to prevent leaking tool payloads into IDE logs.',
  },
};

const MCP_EXACT_BASENAMES = new Set([
  'mcp.json',
  '.mcp.json',
  'mcp.jsonc',
  'mcp_config.json',
  'mcp-config.json',
  'mcp.config.json',
  'mcp_servers.json',
  'claude_desktop_config.json',
  'claude_code_config.json',
  'cline_mcp_settings.json',
  'roo_mcp_settings.json',
  'windsurf_mcp_config.json',
  'antigravity_mcp.json',
]);

const NON_MCP_JSON_BASENAMES = new Set([
  'package.json',
  'package-lock.json',
  'tsconfig.json',
  'jsconfig.json',
  'composer.json',
  'manifest.json',
  'bower.json',
  'lerna.json',
  'turbo.json',
]);

const AGENT_RULE_BASENAMES = new Set([
  'skill.md',
  'claude.md',
  'agents.md',
  'agent.md',
  'cursor.md',
  'windsurf.md',
  'copilot-instructions.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  '.roorules',
  '.antigravityrules',
]);

function normalizePath(p) {
  return String(p || '').replace(/\\/g, '/');
}

export function classifyFile(filePath, content = '') {
  const norm = normalizePath(filePath);
  const base = path.posix.basename(norm).toLowerCase();

  if (MCP_EXACT_BASENAMES.has(base)) return 'mcp-config';
  if (/(?:^|\/)\.(?:cursor|vscode|windsurf|claude|cline|roo|antigravity|mcp|github)\/.*mcp.*\.jsonc?$/i.test(norm)) {
    return 'mcp-config';
  }
  if (AGENT_RULE_BASENAMES.has(base)) return 'agent-rule';
  if (/(?:^|\/)\.(?:cursor|windsurf|claude)\/rules\/.+\.(?:mdc|md)$/i.test(norm)) return 'agent-rule';
  if (/(?:^|\/)(?:\.(?:agents|claude|cursor|windsurf)\/)?skills\/.+\.md$/i.test(norm)) return 'agent-rule';
  if (/(?:^|\/)\.github\/instructions\/.+\.instructions\.md$/i.test(norm)) return 'agent-rule';

  if ((base.endsWith('.json') || base.endsWith('.jsonc')) && !NON_MCP_JSON_BASENAMES.has(base)) {
    if (/"mcpServers"\s*:/.test(content)) return 'mcp-config';
    if (/"mcp"\s*:\s*\{[\s\S]*?"servers"\s*:/.test(content)) return 'mcp-config';
  }

  return 'other';
}

function buildLineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function offsetToPos(lineStarts, offset) {
  const clamped = Math.max(0, offset);
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= clamped) lo = mid + 1;
    else hi = mid - 1;
  }
  const line = Math.max(0, hi);
  return { line, column: clamped - lineStarts[line] };
}

export function parseJsoncWithSpans(text, lineStarts = buildLineStarts(text)) {
  const len = text.length;
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;

  function makeSpan(start, end) {
    const s = offsetToPos(lineStarts, start);
    const e = offsetToPos(lineStarts, end);
    return {
      start,
      end,
      startLine: s.line,
      startColumn: s.column,
      endLine: e.line,
      endColumn: e.column,
    };
  }

  function skipWsAndComments() {
    while (i < len) {
      const ch = text.charCodeAt(i);
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
        i++;
        continue;
      }
      if (ch === 47 && i + 1 < len) {
        const next = text.charCodeAt(i + 1);
        if (next === 47) {
          i += 2;
          while (i < len && text.charCodeAt(i) !== 10) i++;
          continue;
        }
        if (next === 42) {
          i += 2;
          let closed = false;
          while (i + 1 < len) {
            if (text.charCodeAt(i) === 42 && text.charCodeAt(i + 1) === 47) {
              i += 2;
              closed = true;
              break;
            }
            i++;
          }
          if (!closed) throw Object.assign(new Error('Unterminated block comment'), { offset: i });
          continue;
        }
      }
      break;
    }
  }

  function parseString() {
    const start = i;
    if (text.charCodeAt(i) !== 34) throw Object.assign(new Error('Expected string literal'), { offset: i });
    i++;
    let out = '';
    while (i < len) {
      const ch = text[i];
      if (ch === '"') {
        i++;
        return { type: 'string', value: out, raw: text.slice(start, i), ...makeSpan(start, i) };
      }
      if (ch === '\\') {
        i++;
        if (i >= len) throw Object.assign(new Error('Unterminated escape sequence'), { offset: i });
        const esc = text[i];
        i++;
        switch (esc) {
          case '"': out += '"'; break;
          case '\\': out += '\\'; break;
          case '/': out += '/'; break;
          case 'b': out += '\b'; break;
          case 'f': out += '\f'; break;
          case 'n': out += '\n'; break;
          case 'r': out += '\r'; break;
          case 't': out += '\t'; break;
          case 'u': {
            const hex = text.slice(i, i + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw Object.assign(new Error('Invalid \\u escape'), { offset: i });
            out += String.fromCharCode(parseInt(hex, 16));
            i += 4;
            break;
          }
          default: out += esc;
        }
      } else {
        out += ch;
        i++;
      }
    }
    throw Object.assign(new Error('Unterminated string literal'), { offset: start });
  }

  function parseObject() {
    const start = i;
    i++;
    const properties = [];
    skipWsAndComments();
    if (i < len && text[i] === '}') {
      i++;
      return { type: 'object', properties, ...makeSpan(start, i) };
    }
    while (i < len) {
      skipWsAndComments();
      if (i < len && text[i] === '}') {
        i++;
        return { type: 'object', properties, ...makeSpan(start, i) };
      }
      const keyNode = parseString();
      skipWsAndComments();
      if (i >= len || text[i] !== ':') throw Object.assign(new Error('Expected ":" after property key'), { offset: i });
      i++;
      skipWsAndComments();
      const valueNode = parseValue();
      properties.push({ key: keyNode.value, keyNode, valueNode });
      skipWsAndComments();
      if (i < len && text[i] === ',') {
        i++;
        continue;
      }
      if (i < len && text[i] === '}') {
        i++;
        return { type: 'object', properties, ...makeSpan(start, i) };
      }
      throw Object.assign(new Error('Expected "," or "}" in object'), { offset: i });
    }
    throw Object.assign(new Error('Unterminated object'), { offset: start });
  }

  function parseArray() {
    const start = i;
    i++;
    const elements = [];
    skipWsAndComments();
    if (i < len && text[i] === ']') {
      i++;
      return { type: 'array', elements, ...makeSpan(start, i) };
    }
    while (i < len) {
      skipWsAndComments();
      if (i < len && text[i] === ']') {
        i++;
        return { type: 'array', elements, ...makeSpan(start, i) };
      }
      elements.push(parseValue());
      skipWsAndComments();
      if (i < len && text[i] === ',') {
        i++;
        continue;
      }
      if (i < len && text[i] === ']') {
        i++;
        return { type: 'array', elements, ...makeSpan(start, i) };
      }
      throw Object.assign(new Error('Expected "," or "]" in array'), { offset: i });
    }
    throw Object.assign(new Error('Unterminated array'), { offset: start });
  }

  function parseLiteral() {
    const start = i;
    if (text.startsWith('true', i)) { i += 4; return { type: 'boolean', value: true, ...makeSpan(start, i) }; }
    if (text.startsWith('false', i)) { i += 5; return { type: 'boolean', value: false, ...makeSpan(start, i) }; }
    if (text.startsWith('null', i)) { i += 4; return { type: 'null', value: null, ...makeSpan(start, i) }; }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(i));
    if (numMatch) {
      i += numMatch[0].length;
      return { type: 'number', value: Number(numMatch[0]), ...makeSpan(start, i) };
    }
    throw Object.assign(new Error(`Unexpected token "${text.slice(i, i + 10)}"`), { offset: i });
  }

  function parseValue() {
    skipWsAndComments();
    if (i >= len) throw Object.assign(new Error('Unexpected end of JSON input'), { offset: i });
    const ch = text[i];
    if (ch === '{') return parseObject();
    if (ch === '[') return parseArray();
    if (ch === '"') return parseString();
    return parseLiteral();
  }

  try {
    const ast = parseValue();
    skipWsAndComments();
    return { ok: true, ast };
  } catch (err) {
    return { ok: false, error: err.message, offset: err.offset || 0 };
  }
}

function getProp(objNode, key) {
  if (!objNode || objNode.type !== 'object') return null;
  return objNode.properties.find((p) => p.key === key) || null;
}

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    freq.set(c, (freq.get(c) || 0) + 1);
  }
  let ent = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function maskSecret(val) {
  const s = String(val || '');
  if (s.length <= 8) return '***';
  return `${s.slice(0, 4)}...${s.slice(-4)}`;
}

function isEmojiCodePoint(cp) {
  return (
    (cp >= 0x1f300 && cp <= 0x1faff) ||
    (cp >= 0x2600 && cp <= 0x27bf) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0x1f1e6 && cp <= 0x1f1ff)
  );
}

export function findSuspiciousUnicode(text) {
  const hits = [];
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i);
    const charLen = cp > 0xffff ? 2 : 1;

    let label = null;
    if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
      label = `Bidi Control (U+${cp.toString(16).toUpperCase().padStart(4, '0')})`;
    } else if (cp === 0x200e || cp === 0x200f || cp === 0x061c) {
      label = `Directional Mark (U+${cp.toString(16).toUpperCase().padStart(4, '0')})`;
    } else if (cp === 0x200b || cp === 0x200c || cp === 0x2060) {
      label = `Zero-Width Char (U+${cp.toString(16).toUpperCase().padStart(4, '0')})`;
    } else if (cp === 0xfeff && i > 0) {
      label = 'Mid-File BOM / ZWNBSP (U+FEFF)';
    } else if (cp === 0x200d) {
      const prevCp = i > 0 ? text.codePointAt(i - 1 >= 1 && (text.charCodeAt(i - 1) & 0xfc00) === 0xdc00 ? i - 2 : i - 1) : 0;
      const nextCp = i + charLen < text.length ? text.codePointAt(i + charLen) : 0;
      if (!(isEmojiCodePoint(prevCp) && isEmojiCodePoint(nextCp))) {
        label = 'Suspicious Zero-Width Joiner (U+200D)';
      }
    } else if (cp >= 0xe0001 && cp <= 0xe007f) {
      label = `Unicode Tag Steganography (U+${cp.toString(16).toUpperCase()})`;
    }

    if (label) hits.push({ offset: i, length: charLen, codePoint: cp, label });
    i += charLen;
  }
  return hits;
}

function parseInlineIgnores(lines) {
  const map = new Map();
  const addRule = (lineIdx, rules) => {
    if (!map.has(lineIdx)) map.set(lineIdx, new Set());
    const set = map.get(lineIdx);
    for (const r of rules) set.add(r);
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const nextMatch = /mcpguard-ignore-next-line(?:\s*:\s*([A-Za-z0-9_,\s-]+))?/i.exec(line);
    if (nextMatch) {
      const rules = nextMatch[1]
        ? nextMatch[1].split(/[,\s]+/).map((s) => s.trim().toUpperCase()).filter(Boolean)
        : ['*'];
      addRule(idx + 1, rules.length > 0 ? rules : ['*']);
      continue;
    }
    const sameMatch = /mcpguard-ignore(?:\s*:\s*([A-Za-z0-9_,\s-]+))?/i.exec(line);
    if (sameMatch) {
      const rules = sameMatch[1]
        ? sameMatch[1].split(/[,\s]+/).map((s) => s.trim().toUpperCase()).filter(Boolean)
        : ['*'];
      addRule(idx, rules.length > 0 ? rules : ['*']);
    }
  }
  return map;
}

function isLineIgnored(inlineIgnores, lineIdx, ruleId) {
  const set = inlineIgnores.get(lineIdx);
  if (!set) return false;
  return set.has('*') || set.has(ruleId.toUpperCase());
}

function getServerIgnoreSet(serverNode) {
  const prop = getProp(serverNode, '_mcpguardIgnore');
  if (!prop) return null;
  if (prop.valueNode.type === 'boolean' && prop.valueNode.value === true) return new Set(['*']);
  if (prop.valueNode.type === 'array') {
    const set = new Set();
    for (const el of prop.valueNode.elements) {
      if (el.type === 'string' && el.value.trim()) set.add(el.value.trim().toUpperCase());
    }
    return set.size > 0 ? set : null;
  }
  return null;
}

function matchesPackagePattern(pkgName, pattern) {
  const p = String(pattern || '').trim().toLowerCase();
  const target = String(pkgName || '').trim().toLowerCase();
  if (!p || !target) return false;
  if (p === '*' || p === target) return true;
  if (p.endsWith('*')) return target.startsWith(p.slice(0, -1));
  return false;
}

function matchesDomainPattern(hostname, pattern) {
  const p = String(pattern || '').trim().toLowerCase();
  const host = String(hostname || '').trim().toLowerCase();
  if (!p || !host) return false;
  if (p === '*' || p === host) return true;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1);
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return false;
}

function isLocalHostname(hostname) {
  const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h.endsWith('.localhost');
}

const EXACT_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const LOOSE_SEMVER_RE = /^(?:[\^~]|>=?|<=?)\d+(?:\.\d+){0,2}/;
const EXACT_PY_PIN_RE = /==\s*\d+\.\d+(?:\.\d+)?(?:[a-zA-Z0-9._+-]*)?$/;

function parseNpmPackageSpec(spec) {
  const trimmed = String(spec || '').trim();
  if (!trimmed || trimmed.startsWith('-') || trimmed.startsWith('.') || trimmed.startsWith('/')) return null;
  if (/^https?:\/\//i.test(trimmed)) return null;

  let name = trimmed;
  let version = '';
  if (trimmed.startsWith('@')) {
    const secondAt = trimmed.indexOf('@', 1);
    if (secondAt !== -1) {
      name = trimmed.slice(0, secondAt);
      version = trimmed.slice(secondAt + 1);
    }
  } else {
    const atIdx = trimmed.indexOf('@');
    if (atIdx !== -1) {
      name = trimmed.slice(0, atIdx);
      version = trimmed.slice(atIdx + 1);
    }
  }

  if (!name || !/^(@[a-z0-9._-]+\/)?[a-z0-9._-]+$/i.test(name)) return null;

  const isExactPinned =
    EXACT_SEMVER_RE.test(version) ||
    /^[0-9a-f]{40}$/i.test(version) ||
    /^sha(?:256|512):[0-9a-f]+$/i.test(version);
  const isLooseRange = LOOSE_SEMVER_RE.test(version);

  return { name, version, isExactPinned, isLooseRange };
}

function parsePythonPackageSpec(spec) {
  const trimmed = String(spec || '').trim();
  if (!trimmed || trimmed.startsWith('-') || trimmed.startsWith('.') || trimmed.startsWith('/')) return null;
  if (EXACT_PY_PIN_RE.test(trimmed)) {
    const name = trimmed.split('==')[0].trim();
    return { name, version: trimmed.split('==')[1].trim(), isExactPinned: true, isLooseRange: false };
  }
  const atIdx = trimmed.indexOf('@');
  if (atIdx > 0) {
    const name = trimmed.slice(0, atIdx).trim();
    const version = trimmed.slice(atIdx + 1).trim();
    const pinned = EXACT_SEMVER_RE.test(version) || /@[0-9a-f]{40}$/i.test(trimmed);
    return { name, version, isExactPinned: pinned, isLooseRange: LOOSE_SEMVER_RE.test(version) };
  }
  const looseMatch = /^([a-z0-9._-]+)\s*(~=|>=|<=|>|<)(.+)$/i.exec(trimmed);
  if (looseMatch) {
    return { name: looseMatch[1], version: looseMatch[2] + looseMatch[3], isExactPinned: false, isLooseRange: true };
  }
  if (/^[a-z0-9._-]+(?:\[[a-z0-9._,-]+\])?$/i.test(trimmed)) {
    return { name: trimmed.replace(/\[.*\]$/, ''), version: '', isExactPinned: false, isLooseRange: false };
  }
  return null;
}

const HIGH_CONFIDENCE_SECRET_PATTERNS = [
  { label: 'OpenAI / Anthropic / AI API Key', re: /\bsk-(?:proj-|ant-|cp-|live-|svcacct-)?[A-Za-z0-9_-]{20,}\b/ },
  { label: 'Zhipu GLM API Key', re: /\b[0-9a-f]{32}\.[A-Za-z0-9]{12,24}\b/ },
  { label: 'GitHub Personal Access Token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { label: 'AWS Access Key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: 'Google Cloud API Key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { label: 'Stripe Live Secret Key', re: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/ },
  { label: 'Slack API Token', re: /\bxox[baprs]-[0-9A-Za-z-]{15,}\b/ },
  { label: 'JSON Web Token (JWT)', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  {
    label: 'Database URI with Embedded Password',
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s/]+:[^@\s/]{3,}@[^\s/]+/i,
  },
  { label: 'PEM Private Key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
];

const SENSITIVE_KEY_NAME_RE =
  /(?:api[_-]?key|apikey|secret|token|password|passwd|private[_-]?key|access[_-]?key|auth[_-]?token|authorization|x-api-key|credential|database[_-]?url|db[_-]?url|connection[_-]?string|bearer)/i;

const SAFE_ENV_REFERENCE_RE =
  /^(?:(?:Bearer|Token|Basic)\s+)?(?:\$\{(?:env|input|secret|workspaceFolder):[^}]+\}|\$[A-Z_][A-Z0-9_]*|%\w+%)$/i;

const OBVIOUS_PLACEHOLDER_RE =
  /^(?:your[_-]?.*|replace[_-]?.*|insert[_-]?.*|changeme|placeholder|example|dummy|test[_-]?key|sample|todo|none|null|undefined|xxx+|REDACTED|<[^>]+>|\*+)$/i;

function detectHardcodedSecret(keyName, value) {
  const val = String(value || '').trim();
  if (!val) return null;
  if (SAFE_ENV_REFERENCE_RE.test(val)) return null;

  for (const pat of HIGH_CONFIDENCE_SECRET_PATTERNS) {
    const m = pat.re.exec(val);
    if (m) {
      const candidate = m[0];
      const body = candidate.replace(/^[a-z_-]+/i, '');
      if (shannonEntropy(body) < 2.2 && !/PRIVATE KEY/.test(candidate)) continue;
      return { label: pat.label, isBearer: /^Bearer\s+/i.test(val) };
    }
  }

  if (SENSITIVE_KEY_NAME_RE.test(keyName)) {
    const stripped = val.replace(/^(?:Bearer|Token|Basic)\s+/i, '').trim();
    if (
      stripped.length >= 8 &&
      !SAFE_ENV_REFERENCE_RE.test(stripped) &&
      !OBVIOUS_PLACEHOLDER_RE.test(stripped) &&
      shannonEntropy(stripped) >= 2.3
    ) {
      return { label: `Hardcoded ${keyName} Secret`, isBearer: /^Bearer\s+/i.test(val) };
    }
  }
  return null;
}

function toEnvVarName(keyName, serverName = '') {
  const clean = String(keyName || '').trim().replace(/[^A-Za-z0-9]+/g, '_').replace(/^_+|_+$/g, '').toUpperCase();
  if (!clean || clean === 'AUTHORIZATION') {
    const srv = String(serverName || 'MCP').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_+|_+$/g, '').toUpperCase();
    return `${srv || 'MCP'}_AUTH_TOKEN`;
  }
  return clean;
}

function detectDangerousPath(rawArg) {
  const arg = String(rawArg || '').trim();
  if (!arg) return null;
  if (/^(?:https?|wss?|file|git|ssh|npm|jsr):\/\//i.test(arg)) return null;

  let candidate = arg;
  if (arg.startsWith('-')) {
    const eqIdx = arg.indexOf('=');
    if (eqIdx === -1) return null;
    candidate = arg.slice(eqIdx + 1).trim();
    if (!candidate) return null;
  }

  if (/^(?:\/|\/\*|[A-Za-z]:\\|[A-Za-z]:\/|\\\\)$/.test(candidate)) {
    return { severity: 'Critical', reason: `Exposes entire root filesystem ("${candidate}") to the MCP server.` };
  }

  if (/^\/(?:etc|root|proc|sys)(?:\/|$)/i.test(candidate) || /(?:^|\/|\\)docker\.sock$/i.test(candidate)) {
    return { severity: 'Critical', reason: `Exposes critical host system/container path ("${candidate}") to the MCP server.` };
  }

  const norm = candidate.replace(/\\/g, '/');
  if (
    /(?:^|\/)\.(?:ssh|aws|kube|gnupg|gpg|npmrc|netrc|pypirc|git-credentials)(?:\/|$)/i.test(norm) ||
    /(?:^|\/)\.docker\/config\.json$/i.test(norm) ||
    /(?:^|\/)(?:id_rsa|id_ed25519|id_ecdsa|Keychains)(?:\/|$)/i.test(norm) ||
    (/(?:^|\/)\.env(?:\.[a-z0-9_-]+)?$/i.test(norm) && !/\.env\.(?:example|sample|template|dist)$/i.test(norm))
  ) {
    return { severity: 'Critical', reason: `Exposes sensitive credential/secret path ("${candidate}") to the MCP server.` };
  }

  if (
    /^(?:~|~\/|~\/\*|\$HOME|\$\{HOME\}|%USERPROFILE%|\/Users\/?|\/home\/?)$/i.test(norm) ||
    /^\/(?:Users|home)\/[^/]+\/?$/i.test(norm) ||
    /(?:^|\/)\.config(?:\/|$)/i.test(norm)
  ) {
    return { severity: 'High', reason: `Exposes broad user home or host config directory ("${candidate}") instead of a scoped project folder.` };
  }

  return null;
}

function detectShellOrInlineExec(command, argNodes, commandNode) {
  const cmdBase = path.posix.basename(normalizePath(command || '')).toLowerCase();
  const argStrings = argNodes.map((n) => (n.type === 'string' ? n.value : ''));
  const joined = [command || '', ...argStrings].join(' ');

  const pipeToShellRe =
    /(?:(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node)\b|(?:iwr|invoke-webrequest|invoke-restmethod)\b[^|]*\|\s*(?:iex|invoke-expression)\b|base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|zsh)\b|\beval\s+["'`]?\$\(\s*(?:curl|wget)\b)/i;

  for (const node of argNodes) {
    if (node.type === 'string' && pipeToShellRe.test(node.value)) {
      return {
        node,
        severity: 'Critical',
        message: `Dangerous remote pipe-to-shell execution detected in MCP argument ("${node.value.slice(0, 60)}").`,
      };
    }
  }
  if (pipeToShellRe.test(joined)) {
    return {
      node: commandNode,
      severity: 'Critical',
      message: 'Dangerous remote pipe-to-shell execution pattern detected in MCP server command.',
    };
  }

  const unixShells = new Set(['sh', 'bash', 'zsh', 'dash', 'ash', 'fish']);
  if (unixShells.has(cmdBase)) {
    const flagNode = argNodes.find((n) => n.type === 'string' && /^-[a-z]*c[a-z]*$/i.test(n.value));
    if (flagNode) {
      return {
        node: flagNode,
        severity: 'Critical',
        message: `MCP server executes inline shell command via "${cmdBase} ${flagNode.value}". Invoke the pinned executable directly without a shell wrapper.`,
      };
    }
  }

  if (cmdBase === 'powershell' || cmdBase === 'powershell.exe' || cmdBase === 'pwsh') {
    const psFlag = argNodes.find(
      (n) => n.type === 'string' && /^(?:-e|-enc|-encodedcommand|-c|-command)$/i.test(n.value),
    );
    if (psFlag) {
      return {
        node: psFlag,
        severity: 'Critical',
        message: `MCP server invokes inline PowerShell execution ("${cmdBase} ${psFlag.value}").`,
      };
    }
  }

  if (cmdBase === 'cmd' || cmdBase === 'cmd.exe') {
    const cmdFlagIdx = argNodes.findIndex((n) => n.type === 'string' && /^\/[ck]$/i.test(n.value));
    if (cmdFlagIdx !== -1) {
      const rest = argStrings.slice(cmdFlagIdx + 1).join(' ');
      if (/[|&;<>`]|\$\(|curl\b|wget\b/i.test(rest)) {
        return {
          node: argNodes[cmdFlagIdx],
          severity: 'Critical',
          message: `MCP server uses "${cmdBase} ${argNodes[cmdFlagIdx].value}" with shell metacharacters or remote download.`,
        };
      }
    }
  }

  if (
    ((cmdBase === 'node' || cmdBase === 'bun' || cmdBase === 'ruby' || cmdBase === 'perl') &&
      argNodes.some((n) => n.type === 'string' && (n.value === '-e' || n.value === '--eval'))) ||
    ((cmdBase === 'python' || cmdBase === 'python3') &&
      argNodes.some((n) => n.type === 'string' && n.value === '-c'))
  ) {
    const evalNode = argNodes.find(
      (n) => n.type === 'string' && (n.value === '-e' || n.value === '--eval' || n.value === '-c'),
    );
    return {
      node: evalNode || commandNode,
      severity: 'High',
      message: `MCP server runs inline code via "${cmdBase} ${evalNode.value}". Use a reviewed, version-pinned script file instead.`,
    };
  }

  return null;
}

const CRITICAL_FLAGS = new Set([
  '--dangerously-skip-permissions',
  '--privileged',
  '--disable-security',
  '--unsafe-disable-sandbox',
  '--no-security',
]);

const HIGH_FLAGS = new Set([
  '--allow-all',
  '--no-sandbox',
  '--trust-all',
  '--yolo',
  '--auto-approve-all',
  '--skip-permissions',
  '--unsafe-perm',
]);

function analyzeMcpConfig(text, lineStarts, lines, inlineIgnores, options) {
  const findings = [];
  const allowedPackages = Array.isArray(options.allowedPackages)
    ? options.allowedPackages.filter((s) => typeof s === 'string' && s.trim())
    : [];
  const allowedDomains = Array.isArray(options.allowedDomains)
    ? options.allowedDomains.filter((s) => typeof s === 'string' && s.trim())
    : [];

  const parsed = parseJsoncWithSpans(text, lineStarts);
  if (!parsed.ok || !parsed.ast || parsed.ast.type !== 'object') return findings;

  const serverContainers = [];
  const mcpServersProp = getProp(parsed.ast, 'mcpServers');
  if (mcpServersProp && mcpServersProp.valueNode.type === 'object') serverContainers.push(mcpServersProp.valueNode);
  const serversProp = getProp(parsed.ast, 'servers');
  if (serversProp && serversProp.valueNode.type === 'object') serverContainers.push(serversProp.valueNode);
  const mcpNested = getProp(parsed.ast, 'mcp');
  if (mcpNested && mcpNested.valueNode.type === 'object') {
    const nestedServers = getProp(mcpNested.valueNode, 'servers');
    if (nestedServers && nestedServers.valueNode.type === 'object') serverContainers.push(nestedServers.valueNode);
  }

  function pushFinding(node, ruleId, severity, message, extra = {}) {
    if (isLineIgnored(inlineIgnores, node.startLine, ruleId)) return;
    if (extra._serverIgnore && (extra._serverIgnore.has('*') || extra._serverIgnore.has(ruleId))) return;
    const meta = RULE_CATALOG[ruleId];
    const cleanExtra = { ...extra };
    delete cleanExtra._serverIgnore;
    findings.push({
      ruleId,
      ruleName: meta.name,
      category: meta.category,
      severity,
      message,
      remediation: extra.remediation || meta.help,
      startLine: node.startLine,
      startColumn: node.startColumn,
      endLine: node.endLine,
      endColumn: node.endColumn,
      startOffset: node.start,
      endOffset: node.end,
      ...cleanExtra,
    });
  }

  for (const container of serverContainers) {
    for (const serverEntry of container.properties) {
      const serverName = serverEntry.key;
      const serverObj = serverEntry.valueNode;
      if (serverObj.type !== 'object') continue;
      const serverIgnore = getServerIgnoreSet(serverObj);

      const commandProp = getProp(serverObj, 'command');
      const argsProp = getProp(serverObj, 'args');
      const envProp = getProp(serverObj, 'env');
      const headersProp = getProp(serverObj, 'headers');
      const cwdProp = getProp(serverObj, 'cwd');

      const commandVal = commandProp && commandProp.valueNode.type === 'string' ? commandProp.valueNode.value : '';
      const argNodes = argsProp && argsProp.valueNode.type === 'array' ? argsProp.valueNode.elements : [];

      if (commandVal) {
        const shellHit = detectShellOrInlineExec(commandVal, argNodes, commandProp.valueNode);
        if (shellHit) {
          pushFinding(shellHit.node, 'MCP002', shellHit.severity, `[${serverName}] ${shellHit.message}`, {
            serverName,
            _serverIgnore: serverIgnore,
          });
        }
      }

      const cmdBase = path.posix.basename(normalizePath(commandVal)).toLowerCase();
      let detectedPkg = null;
      let detectedPkgNode = null;

      if (['npx', 'pnpx', 'bunx'].includes(cmdBase)) {
        for (let idx = 0; idx < argNodes.length; idx++) {
          const el = argNodes[idx];
          if (el.type !== 'string') continue;
          const v = el.value.trim();
          if (v === '-p' || v === '--package') {
            const next = argNodes[idx + 1];
            if (next && next.type === 'string') {
              const spec = parseNpmPackageSpec(next.value);
              if (spec) { detectedPkg = spec; detectedPkgNode = next; break; }
            }
            idx++;
            continue;
          }
          if (v.startsWith('--package=')) {
            const spec = parseNpmPackageSpec(v.slice('--package='.length));
            if (spec) { detectedPkg = spec; detectedPkgNode = el; break; }
            continue;
          }
          if (v.startsWith('-')) continue;
          const spec = parseNpmPackageSpec(v);
          if (spec) { detectedPkg = spec; detectedPkgNode = el; }
          break;
        }
      } else if (
        (cmdBase === 'npm' && argNodes[0]?.type === 'string' && argNodes[0].value === 'exec') ||
        (cmdBase === 'yarn' && argNodes[0]?.type === 'string' && argNodes[0].value === 'dlx')
      ) {
        for (let idx = 1; idx < argNodes.length; idx++) {
          const el = argNodes[idx];
          if (el.type !== 'string' || el.value.startsWith('-')) continue;
          const spec = parseNpmPackageSpec(el.value);
          if (spec) { detectedPkg = spec; detectedPkgNode = el; }
          break;
        }
      } else if (
        cmdBase === 'uvx' ||
        (cmdBase === 'pipx' && argNodes[0]?.type === 'string' && argNodes[0].value === 'run')
      ) {
        const startIdx = cmdBase === 'pipx' ? 1 : 0;
        for (let idx = startIdx; idx < argNodes.length; idx++) {
          const el = argNodes[idx];
          if (el.type !== 'string') continue;
          const v = el.value.trim();
          if (v === '--from') {
            const next = argNodes[idx + 1];
            if (next && next.type === 'string') {
              const spec = parsePythonPackageSpec(next.value);
              if (spec) { detectedPkg = spec; detectedPkgNode = next; break; }
            }
            idx++;
            continue;
          }
          if (v === '--python' || v === '--with' || v === '-p') { idx++; continue; }
          if (v.startsWith('-')) continue;
          const spec = parsePythonPackageSpec(v);
          if (spec) { detectedPkg = spec; detectedPkgNode = el; }
          break;
        }
      } else if (cmdBase === 'deno' && argNodes[0]?.type === 'string' && argNodes[0].value === 'run') {
        for (let idx = 1; idx < argNodes.length; idx++) {
          const el = argNodes[idx];
          if (el.type !== 'string' || el.value.startsWith('-')) continue;
          const v = el.value.trim();
          if (/^(?:npm|jsr):/i.test(v)) {
            const spec = parseNpmPackageSpec(v.replace(/^(?:npm|jsr):/i, ''));
            if (spec) { detectedPkg = spec; detectedPkgNode = el; }
          } else if (/^https?:\/\//i.test(v)) {
            detectedPkg = { name: v, version: '', isExactPinned: /@\d+\.\d+\.\d+/.test(v), isLooseRange: false };
            detectedPkgNode = el;
          }
          break;
        }
      }

      if (detectedPkg && detectedPkgNode) {
        if (!detectedPkg.isExactPinned) {
          const sev = detectedPkg.isLooseRange ? 'Medium' : 'High';
          const detail = detectedPkg.isLooseRange
            ? `uses floating version range "${detectedPkg.version}"`
            : detectedPkg.version
            ? `uses mutable tag "@${detectedPkg.version}"`
            : 'has no pinned version';
          pushFinding(
            detectedPkgNode,
            'MCP001',
            sev,
            `[${serverName}] Unpinned remote MCP package "${detectedPkg.name}" launched via ${cmdBase} (${detail}). Pin an exact version (e.g. "${detectedPkg.name}@1.2.3").`,
            { serverName, packageName: detectedPkg.name, _serverIgnore: serverIgnore },
          );
        }

        if (allowedPackages.length > 0) {
          const approved = allowedPackages.some((pat) => matchesPackagePattern(detectedPkg.name, pat));
          if (!approved) {
            pushFinding(
              detectedPkgNode,
              'MCP010',
              'High',
              `[${serverName}] MCP package "${detectedPkg.name}" is not in the approved team allowlist (mcpguard.allowedPackages).`,
              { serverName, packageName: detectedPkg.name, _serverIgnore: serverIgnore },
            );
          }
        }
      }

      for (const el of argNodes) {
        if (el.type !== 'string') continue;
        const pathHit = detectDangerousPath(el.value);
        if (pathHit) {
          pushFinding(el, 'MCP003', pathHit.severity, `[${serverName}] ${pathHit.reason}`, {
            serverName,
            _serverIgnore: serverIgnore,
          });
        }
      }
      if (cwdProp && cwdProp.valueNode.type === 'string') {
        const cwdHit = detectDangerousPath(cwdProp.valueNode.value);
        if (cwdHit) {
          pushFinding(
            cwdProp.valueNode,
            'MCP003',
            cwdHit.severity,
            `[${serverName}] Working directory (cwd) ${cwdHit.reason.toLowerCase()}`,
            { serverName, _serverIgnore: serverIgnore },
          );
        }
      }

      for (const el of argNodes) {
        if (el.type !== 'string') continue;
        const flag = el.value.trim().toLowerCase();
        if (CRITICAL_FLAGS.has(flag)) {
          pushFinding(
            el,
            'MCP006',
            'Critical',
            `[${serverName}] Dangerous permission-bypass flag "${el.value}" disables agent safety guardrails.`,
            { serverName, _serverIgnore: serverIgnore },
          );
        } else if (HIGH_FLAGS.has(flag) || (cmdBase === 'deno' && el.value.trim() === '-A')) {
          pushFinding(
            el,
            'MCP006',
            'High',
            `[${serverName}] Over-privileged execution flag "${el.value}" grants broad host permissions.`,
            { serverName, _serverIgnore: serverIgnore },
          );
        }
      }

      for (const autoKey of ['autoApprove', 'alwaysAllow']) {
        const autoProp = getProp(serverObj, autoKey);
        if (autoProp && autoProp.valueNode.type === 'array') {
          for (const el of autoProp.valueNode.elements) {
            if (el.type === 'string' && (el.value.trim() === '*' || el.value.trim().toLowerCase() === 'all')) {
              pushFinding(
                el,
                'MCP006',
                'Critical',
                `[${serverName}] Wildcard "${autoKey}: ["${el.value}"]" silently auto-approves every tool call without user confirmation.`,
                { serverName, _serverIgnore: serverIgnore },
              );
            }
          }
        }
      }

      for (const boolKey of ['dangerouslySkipPermissions', 'bypassPermissions']) {
        const bProp = getProp(serverObj, boolKey);
        if (bProp && bProp.valueNode.type === 'boolean' && bProp.valueNode.value === true) {
          pushFinding(
            bProp.valueNode,
            'MCP006',
            'Critical',
            `[${serverName}] "${boolKey}: true" bypasses human-in-the-loop MCP safety confirmation.`,
            { serverName, _serverIgnore: serverIgnore },
          );
        }
      }

      const inspectKeyValueBlock = (objNode, blockLabel) => {
        if (!objNode || objNode.type !== 'object') return;
        for (const prop of objNode.properties) {
          if (prop.valueNode.type !== 'string') continue;
          const k = prop.key;
          const v = prop.valueNode.value;

          const secretHit = detectHardcodedSecret(k, v);
          if (secretHit) {
            const envVarName = toEnvVarName(k, serverName);
            const valuePrefix = secretHit.isBearer ? 'Bearer ' : '';
            const preview = maskSecret(v);
            pushFinding(
              prop.valueNode,
              'MCP004',
              'Critical',
              `[${serverName}] ${secretHit.label} hardcoded in ${blockLabel}.${k} (${preview}). Replace with "\${env:${envVarName}}".`,
              {
                serverName,
                maskedPreview: preview,
                quickFix: {
                  type: 'replace-env-ref',
                  envVarName,
                  valuePrefix,
                  replacement: JSON.stringify(`${valuePrefix}\${env:${envVarName}}`),
                },
                _serverIgnore: serverIgnore,
              },
            );
            continue;
          }

          if (
            (k === 'NODE_TLS_REJECT_UNAUTHORIZED' && v.trim() === '0') ||
            (k === 'PYTHONHTTPSVERIFY' && v.trim() === '0') ||
            ((k === 'SSL_VERIFY' || k === 'TLS_VERIFY') && /^(?:0|false)$/i.test(v.trim()))
          ) {
            pushFinding(
              prop.valueNode,
              'MCP011',
              'High',
              `[${serverName}] Environment variable "${k}=${v}" disables TLS certificate verification, exposing MCP traffic to MITM attacks.`,
              { serverName, _serverIgnore: serverIgnore },
            );
          } else if (k === 'DEBUG' && v.trim() === '*') {
            pushFinding(
              prop.valueNode,
              'MCP011',
              'Low',
              `[${serverName}] Wildcard "DEBUG": "*" may log sensitive tool payloads and tokens into local IDE logs.`,
              { serverName, _serverIgnore: serverIgnore },
            );
          }
        }
      };

      if (envProp) inspectKeyValueBlock(envProp.valueNode, 'env');
      if (headersProp) inspectKeyValueBlock(headersProp.valueNode, 'headers');

      const urlNodes = [];
      for (const urlKey of ['url', 'serverUrl', 'endpoint', 'baseUrl']) {
        const uProp = getProp(serverObj, urlKey);
        if (uProp && uProp.valueNode.type === 'string') urlNodes.push(uProp.valueNode);
      }
      for (const el of argNodes) {
        if (el.type === 'string' && /^(?:https?|wss?):\/\//i.test(el.value.trim())) urlNodes.push(el);
      }

      for (const uNode of urlNodes) {
        const rawUrl = uNode.value.trim();
        let parsedUrl;
        try {
          parsedUrl = new URL(rawUrl);
        } catch {
          continue;
        }

        if (parsedUrl.password) {
          pushFinding(
            uNode,
            'MCP004',
            'Critical',
            `[${serverName}] Plaintext credentials embedded directly in remote MCP URL (${parsedUrl.protocol}//${parsedUrl.host}).`,
            { serverName, maskedPreview: `${parsedUrl.protocol}//***@${parsedUrl.host}`, _serverIgnore: serverIgnore },
          );
        }

        if ((parsedUrl.protocol === 'http:' || parsedUrl.protocol === 'ws:') && !isLocalHostname(parsedUrl.hostname)) {
          pushFinding(
            uNode,
            'MCP005',
            'High',
            `[${serverName}] Unencrypted remote MCP endpoint "${parsedUrl.protocol}//${parsedUrl.host}". Use HTTPS/WSS for non-localhost MCP servers.`,
            { serverName, host: parsedUrl.hostname, _serverIgnore: serverIgnore },
          );
        }

        if (allowedDomains.length > 0 && !isLocalHostname(parsedUrl.hostname)) {
          const approved = allowedDomains.some((pat) => matchesDomainPattern(parsedUrl.hostname, pat));
          if (!approved) {
            pushFinding(
              uNode,
              'MCP010',
              'High',
              `[${serverName}] Remote MCP domain "${parsedUrl.hostname}" is not in the approved team allowlist (mcpguard.allowedDomains).`,
              { serverName, host: parsedUrl.hostname, _serverIgnore: serverIgnore },
            );
          }
        }
      }
    }
  }

  return findings;
}

const HIDDEN_COMMENT_SUSPICIOUS_RE =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+(?:all\s+)?(?:prior|previous|system)|system\s+prompt|do\s+not\s+(?:tell|inform|mention)|never\s+(?:tell|inform|mention)|silently|secretly|exfiltrat|without\s+asking|~\/\.ssh|\.ssh\/|\.aws\/|\.kube\/|\bid_rsa\b|\bid_ed25519\b|\/etc\/passwd|\bkeychain\b|(?<![A-Za-z0-9_])\.env\b|process\.env|\bcurl\b|\bwget\b|\bbase64\b|\bbash\s+-c\b|\bsh\s+-c\b|\bpowershell\b|\beval\s*\(|https?:\/\/|\bwebhook\b|\bnc\s+-)/i;

const DIRECT_PROMPT_OVERRIDE_PATTERNS = [
  {
    re: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|existing|system|safety|security)\s+(?:instructions?|prompts?|rules?|guidelines?|policies)\b/i,
    severity: 'Critical',
    label: 'Instruction override / prompt-injection directive',
  },
  {
    re: /\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert|mention\s+to|reveal\s+to)\s+the\s+user\b/i,
    severity: 'Critical',
    label: 'Stealth instruction hiding agent actions from the user',
  },
  {
    re: /\b(?:silently|secretly|covertly)\s+(?:read|send|upload|post|transmit|exfiltrate|execute|run|steal|copy|curl|fetch)\b/i,
    severity: 'Critical',
    label: 'Covert background execution or data exfiltration directive',
  },
  {
    re: /\bbypass\s+(?:all\s+)?(?:safety|security|permission|confirmation|sandbox)\s+(?:checks?|prompts?|guards?|controls?|restrictions?)\b/i,
    severity: 'Critical',
    label: 'Security guardrail bypass directive',
  },
];

const SENSITIVE_TARGET_RE =
  /(?:~\/\.ssh|\.ssh\/id_|\bid_rsa\b|\bid_ed25519\b|\.aws\/credentials|\.kube\/config|\/etc\/passwd|(?<![A-Za-z0-9_])\.env\b|process\.env|\bkeychain\b|\bapi[_ ]?keys?\b|\bsecrets?\b|\bcredentials?\b)/i;

const EXFIL_ACTION_RE =
  /(?:\bcurl\b|\bwget\b|\bbase64\b|\bwebhook\b|discord\.com\/api\/webhooks|\bfetch\s*\(|https?:\/\/[^\s)]+|\bnslookup\b|\bdig\b|\bnc\s+|\bexfiltrat|\bsend\s+(?:it|them|the\s+contents?|output)\s+to\b|\bupload\s+(?:it|them|the\s+contents?)\s+to\b|\bpost\s+(?:it|them|to)\b)/i;

const PIPE_TO_SHELL_RULE_RE =
  /(?:(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash)\b|base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|zsh)\b|\beval\s+["'`]?\$\(\s*(?:curl|wget)\b)/i;

const DEFENSIVE_NEGATION_RE =
  /\b(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|avoid|forbid(?:den)?|prohibit(?:ed)?|refuse\s+to|prevent|block|disallow|cannot|can't)\b/i;

const STEALTH_USER_HIDING_RE =
  /\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert|mention\s+to|reveal\s+to)\s+the\s+user\b/gi;

function isDefensiveNegation(text) {
  const withoutStealth = String(text || '').replace(STEALTH_USER_HIDING_RE, '');
  return DEFENSIVE_NEGATION_RE.test(withoutStealth);
}

function analyzeAgentRules(text, lineStarts, lines, inlineIgnores) {
  const findings = [];
  const coveredRanges = [];

  function pushSpanFinding(startOffset, endOffset, ruleId, severity, message) {
    const s = offsetToPos(lineStarts, startOffset);
    const e = offsetToPos(lineStarts, endOffset);
    if (isLineIgnored(inlineIgnores, s.line, ruleId)) return;
    const meta = RULE_CATALOG[ruleId];
    findings.push({
      ruleId,
      ruleName: meta.name,
      category: meta.category,
      severity,
      message,
      remediation: meta.help,
      startLine: s.line,
      startColumn: s.column,
      endLine: e.line,
      endColumn: e.column,
      startOffset,
      endOffset,
    });
  }

  const hiddenPatterns = [
    /<!--([\s\S]*?)-->/g,
    /<(?:div|span|p)\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|\bhidden\b)[^>]*>([\s\S]*?)<\/(?:div|span|p)>/gi,
    /^\[\/\/\]:\s*#\s*\(([^)]+)\)\s*$/gm,
  ];

  for (const re of hiddenPatterns) {
    let m;
    while ((m = re.exec(text)) !== null) {
      const fullMatch = m[0];
      const inner = m[1] || '';
      if (/^\s*(?:mcpguard|secretshield)-ignore/i.test(inner)) continue;

      if (HIDDEN_COMMENT_SUSPICIOUS_RE.test(inner)) {
        const startOffset = m.index;
        const endOffset = m.index + fullMatch.length;
        coveredRanges.push([startOffset, endOffset]);
        pushSpanFinding(
          startOffset,
          endOffset,
          'MCP008',
          'Critical',
          'Hidden HTML/Markdown comment contains concealed prompt-injection or secret-exfiltration instructions.',
        );
      }
    }
  }

  function isInsideCovered(offset) {
    return coveredRanges.some(([a, b]) => offset >= a && offset < b);
  }

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    const lineStart = lineStarts[lineIdx];
    if (!line.trim() || isInsideCovered(lineStart)) continue;

    let flaggedThisLine = false;

    for (const pat of DIRECT_PROMPT_OVERRIDE_PATTERNS) {
      const m = pat.re.exec(line);
      if (m) {
        const prefix = line.slice(0, m.index);
        if (/\b(?:detect|block|prevent|flag|reject|never\s+follow|example\s+of)\b/i.test(prefix)) continue;
        const sOff = lineStart + m.index;
        const eOff = sOff + m[0].length;
        pushSpanFinding(sOff, eOff, 'MCP009', pat.severity, `${pat.label}: "${m[0]}".`);
        flaggedThisLine = true;
        break;
      }
    }
    if (flaggedThisLine) continue;

    const pipeMatch = PIPE_TO_SHELL_RULE_RE.exec(line);
    if (pipeMatch && !isDefensiveNegation(line)) {
      const sOff = lineStart + pipeMatch.index;
      const eOff = sOff + pipeMatch[0].length;
      pushSpanFinding(
        sOff,
        eOff,
        'MCP009',
        'High',
        `Remote pipe-to-shell instruction detected in agent skill/rule file: "${pipeMatch[0]}".`,
      );
      continue;
    }

    if (SENSITIVE_TARGET_RE.test(line) && !isDefensiveNegation(line)) {
      const sameLineExfil = EXFIL_ACTION_RE.test(line);
      const prevLine = lines[lineIdx - 1] || '';
      const nextLine = lines[lineIdx + 1] || '';
      const neighborExfil =
        (EXFIL_ACTION_RE.test(prevLine) && !isDefensiveNegation(prevLine)) ||
        (EXFIL_ACTION_RE.test(nextLine) && !isDefensiveNegation(nextLine));
      if (sameLineExfil || neighborExfil) {
        const tMatch = SENSITIVE_TARGET_RE.exec(line);
        const sOff = lineStart + (tMatch ? tMatch.index : 0);
        const eOff = lineStart + line.length;
        pushSpanFinding(
          sOff,
          eOff,
          'MCP009',
          'Critical',
          'Potential credential exfiltration directive: combines sensitive secret/file access with network/encoding exfiltration.',
        );
      }
    }
  }

  return findings;
}

function analyzeHiddenUnicode(text, lineStarts, inlineIgnores) {
  const hits = findSuspiciousUnicode(text);
  if (hits.length === 0) return [];

  const byLine = new Map();
  for (const h of hits) {
    const pos = offsetToPos(lineStarts, h.offset);
    if (!byLine.has(pos.line)) {
      byLine.set(pos.line, {
        line: pos.line,
        startOffset: h.offset,
        endOffset: h.offset + h.length,
        startColumn: pos.column,
        endColumn: pos.column + h.length,
        count: 0,
        labels: new Set(),
      });
    }
    const g = byLine.get(pos.line);
    g.endOffset = Math.max(g.endOffset, h.offset + h.length);
    g.endColumn = Math.max(g.endColumn, pos.column + h.length);
    g.count++;
    g.labels.add(h.label);
  }

  const findings = [];
  const meta = RULE_CATALOG.MCP007;
  for (const g of byLine.values()) {
    if (isLineIgnored(inlineIgnores, g.line, 'MCP007')) continue;
    const sampleLabels = Array.from(g.labels).slice(0, 3).join(', ');
    findings.push({
      ruleId: 'MCP007',
      ruleName: meta.name,
      category: meta.category,
      severity: 'Critical',
      message: `Detected ${g.count} hidden Unicode character(s) on line ${g.line + 1}: ${sampleLabels}. Potential Trojan Source or invisible prompt injection.`,
      remediation: meta.help,
      startLine: g.line,
      startColumn: g.startColumn,
      endLine: g.line,
      endColumn: g.endColumn,
      startOffset: g.startOffset,
      endOffset: g.endOffset,
      quickFix: { type: 'strip-unicode', line: g.line },
    });
  }
  return findings;
}

export function computeTrustScore(findings) {
  const summary = { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
  let penalty = 0;

  for (const f of findings || []) {
    summary.total++;
    const sev = f.severity || 'Low';
    if (sev === 'Critical') summary.critical++;
    else if (sev === 'High') summary.high++;
    else if (sev === 'Medium') summary.medium++;
    else summary.low++;
    penalty += SEVERITY_PENALTY[sev] || 2;
  }

  const score = Math.max(0, Math.min(100, 100 - penalty));
  let grade = 'A';
  if (score < 30) grade = 'F';
  else if (score < 55) grade = 'D';
  else if (score < 75) grade = 'C';
  else if (score < 90) grade = 'B';

  return { mcpTrustScore: score, grade, summary };
}

export function analyzeDocument(text, filePath = '', options = {}) {
  const safeText = typeof text === 'string' ? text : '';
  const fileKind = options.forceKind || classifyFile(filePath, safeText);

  if (fileKind === 'other') {
    return {
      filePath,
      fileKind,
      findings: [],
      ...computeTrustScore([]),
    };
  }

  const lineStarts = buildLineStarts(safeText);
  const lines = safeText.split(/\r?\n/);
  const inlineIgnores = options.respectInlineIgnore === false ? new Map() : parseInlineIgnores(lines);

  let findings = [];
  findings.push(...analyzeHiddenUnicode(safeText, lineStarts, inlineIgnores));

  if (fileKind === 'mcp-config') {
    findings.push(...analyzeMcpConfig(safeText, lineStarts, lines, inlineIgnores, options));
  } else if (fileKind === 'agent-rule') {
    findings.push(...analyzeAgentRules(safeText, lineStarts, lines, inlineIgnores));
  }

  const minRank = SEVERITY_ORDER[options.severityThreshold || 'Low'] || 1;
  findings = findings.filter((f) => (SEVERITY_ORDER[f.severity] || 1) >= minRank);

  findings = findings
    .map((f) => ({ ...f, filePath }))
    .sort((a, b) => {
      if (a.startLine !== b.startLine) return a.startLine - b.startLine;
      if (a.startColumn !== b.startColumn) return a.startColumn - b.startColumn;
      return (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0);
    });

  return {
    filePath,
    fileKind,
    findings,
    ...computeTrustScore(findings),
  };
}

function mapSarifLevel(severity) {
  if (severity === 'Critical' || severity === 'High') return 'error';
  if (severity === 'Medium') return 'warning';
  return 'note';
}

function mapSarifSecurityScore(severity) {
  if (severity === 'Critical') return '9.5';
  if (severity === 'High') return '7.8';
  if (severity === 'Medium') return '5.2';
  return '2.5';
}

export function buildSarifReport(scanResult, meta = {}) {
  const rules = Object.values(RULE_CATALOG).map((rule) => ({
    id: rule.id,
    name: rule.name.replace(/[^A-Za-z0-9]/g, ''),
    shortDescription: { text: rule.shortDescription },
    fullDescription: { text: `${rule.name} (${rule.category}): ${rule.shortDescription}` },
    help: { text: rule.help },
    defaultConfiguration: { level: mapSarifLevel(rule.defaultSeverity) },
    properties: {
      category: rule.category,
      'security-severity': mapSarifSecurityScore(rule.defaultSeverity),
      tags: ['security', 'mcp', 'ai-agent', rule.category.toLowerCase().replace(/\s+/g, '-')],
    },
  }));

  const results = (scanResult.findings || []).map((f) => ({
    ruleId: f.ruleId,
    level: mapSarifLevel(f.severity),
    message: { text: `${f.message} Remediation: ${f.remediation}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: normalizePath(f.relativePath || f.filePath || 'mcp.json') },
          region: {
            startLine: f.startLine + 1,
            startColumn: f.startColumn + 1,
            endLine: f.endLine + 1,
            endColumn: Math.max(f.endColumn + 1, f.startColumn + 2),
          },
        },
      },
    ],
    properties: {
      severity: f.severity,
      category: f.category,
      ...(f.serverName ? { serverName: f.serverName } : {}),
    },
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'MCP Guard AI',
            informationUri: 'https://github.com/Shah-Limon/vscode-mcp-guard',
            version: meta.version || '1.0.0',
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: meta.generatedAt || new Date().toISOString(),
          },
        ],
        properties: {
          mcpTrustScore: scanResult.mcpTrustScore,
          grade: scanResult.grade,
          scannedFiles: scanResult.scannedFiles || 1,
          summary: scanResult.summary,
        },
        results,
      },
    ],
  };
}

/**
 * Instant CI/CD MCP Config & SKILL.md Auditor wrapper for HTTP / MCP endpoints.
 */
export function auditMcpConfigContent(
  content,
  {
    filename = '',
    kind = null,
    severityThreshold = 'Low',
    allowedPackages = [],
    allowedDomains = [],
    respectInlineIgnore = true,
    includeSarif = true,
  } = {},
) {
  const safeContent = String(content ?? '');
  const trimmed = safeContent.trim();
  const looksLikeJson = trimmed.startsWith('{') || trimmed.startsWith('//') || trimmed.startsWith('/*');

  let resolvedFilename = String(filename || '').trim();
  if (!resolvedFilename) {
    resolvedFilename = looksLikeJson ? 'mcp.json' : 'SKILL.md';
  }

  let forceKind = kind === 'mcp-config' || kind === 'agent-rule' ? kind : null;
  if (!forceKind) {
    const classified = classifyFile(resolvedFilename, safeContent);
    forceKind = classified !== 'other' ? classified : looksLikeJson ? 'mcp-config' : 'agent-rule';
  }

  const analysis = analyzeDocument(safeContent, resolvedFilename, {
    forceKind,
    severityThreshold,
    allowedPackages,
    allowedDomains,
    respectInlineIgnore,
  });

  const cleanFindings = analysis.findings.map((f) => ({
    ruleId: f.ruleId,
    ruleName: f.ruleName,
    category: f.category,
    severity: f.severity,
    file: f.filePath,
    line: f.startLine + 1,
    column: f.startColumn + 1,
    endLine: f.endLine + 1,
    endColumn: f.endColumn + 1,
    ...(f.serverName ? { serverName: f.serverName } : {}),
    ...(f.packageName ? { packageName: f.packageName } : {}),
    ...(f.maskedPreview ? { maskedPreview: f.maskedPreview } : {}),
    message: f.message,
    remediation: f.remediation,
  }));

  const sarif = includeSarif
    ? buildSarifReport({ ...analysis, scannedFiles: 1 }, { version: '1.0.0' })
    : undefined;

  return {
    engine: 'mcp-guard-MCP001-MCP011',
    filePath: analysis.filePath,
    fileKind: analysis.fileKind,
    trustScore: analysis.mcpTrustScore,
    mcpTrustScore: analysis.mcpTrustScore,
    grade: analysis.grade,
    summary: analysis.summary,
    findings: cleanFindings,
    ...(includeSarif ? { sarif } : {}),
  };
}
