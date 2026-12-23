export const TRACKED_AI_BOTS = [
  'GPTBot',
  'ClaudeBot',
  'Google-Extended',
  'PerplexityBot',
  'OAI-SearchBot',
];

export const PRIORITY_JSONLD_TYPES = new Set([
  'SoftwareApplication',
  'WebApplication',
  'Organization',
  'WebAPI',
  'APIReference',
  'Service',
  'SoftwareSourceCode',
]);

const DEFAULT_MAX_BYTES = 512 * 1024;

/**
 * Safe bounded HTTP GET probe with timeout and byte cap.
 */
export async function fetchProbe(
  url,
  {
    timeoutMs = 10_000,
    userAgent = 'AgenticWebMCPAuditor/1.0 (+https://apify.com)',
    accept = 'application/json, text/plain, text/markdown, text/html;q=0.9, */*;q=0.8',
    maxBytes = DEFAULT_MAX_BYTES,
  } = {},
) {
  const startedAt = Date.now();
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        'user-agent': userAgent,
        accept,
      },
    });

    const headers = {};
    res.headers.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });

    const body = await readBodyLimited(res, maxBytes);
    const latencyMs = Date.now() - startedAt;

    return {
      ok: res.status >= 200 && res.status < 300,
      url,
      finalUrl: res.url || url,
      status: res.status,
      contentType: (headers['content-type'] || '').toLowerCase(),
      headers,
      body,
      byteLength: Buffer.byteLength(body, 'utf8'),
      latencyMs,
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      url,
      finalUrl: url,
      status: 0,
      contentType: '',
      headers: {},
      body: '',
      byteLength: 0,
      latencyMs: Date.now() - startedAt,
      error: err?.name === 'TimeoutError' ? `Timeout after ${timeoutMs}ms` : String(err?.message || err),
    };
  }
}

async function readBodyLimited(res, maxBytes) {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = Buffer.from(value);
      if (total + chunk.length > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(chunk);
      total += chunk.length;
    }
  } catch {
    // Return partial body if stream aborts mid-read.
  }
  return Buffer.concat(chunks).toString('utf8');
}

export function looksLikeHtml(body, contentType = '') {
  if (contentType.includes('text/html') || contentType.includes('application/xhtml')) {
    return true;
  }
  const sample = (body || '').trimStart().slice(0, 256).toLowerCase();
  return sample.startsWith('<!doctype html') || sample.startsWith('<html') || sample.includes('<head>');
}

export function parseJsonArtifact(probe) {
  if (!probe || !probe.ok) return { found: false, url: probe?.url || null, status: probe?.status || 0 };
  if (looksLikeHtml(probe.body, probe.contentType)) {
    return { found: false, url: probe.finalUrl, status: probe.status, soft404Html: true };
  }
  try {
    const data = JSON.parse(probe.body);
    if (!data || typeof data !== 'object') {
      return { found: false, url: probe.finalUrl, status: probe.status, invalidJson: true };
    }
    return {
      found: true,
      url: probe.finalUrl,
      status: probe.status,
      byteLength: probe.byteLength,
      latencyMs: probe.latencyMs,
      data,
    };
  } catch {
    return { found: false, url: probe.finalUrl, status: probe.status, invalidJson: true };
  }
}

export function parseLlmsText(probe) {
  if (!probe || !probe.ok) {
    return { found: false, url: probe?.url || null, status: probe?.status || 0 };
  }
  if (looksLikeHtml(probe.body, probe.contentType)) {
    return { found: false, url: probe.finalUrl, status: probe.status, soft404Html: true };
  }
  const trimmed = (probe.body || '').trim();
  if (trimmed.length < 10) {
    return { found: false, url: probe.finalUrl, status: probe.status, empty: true };
  }
  const titleMatch = trimmed.match(/^#\s+(.+)$/m);
  const linkMatches = trimmed.match(/\[[^\]]+\]\(https?:\/\/[^)]+\)/g) || [];
  return {
    found: true,
    url: probe.finalUrl,
    status: probe.status,
    byteLength: probe.byteLength,
    title: titleMatch ? titleMatch[1].trim() : null,
    linkCount: linkMatches.length,
    lineCount: trimmed.split(/\r?\n/).length,
  };
}

/**
 * RFC 9309 robots.txt parser focused on major AI crawlers.
 */
export function parseRobotsTxt(probe) {
  if (!probe || !probe.ok || looksLikeHtml(probe.body, probe.contentType)) {
    return {
      found: false,
      url: probe?.url || null,
      status: probe?.status || 0,
      sitemaps: [],
      mentionsLlmsTxt: false,
      mentionsMcp: false,
      wildcardPolicy: 'unspecified',
      aiBots: Object.fromEntries(TRACKED_AI_BOTS.map((bot) => [bot, 'unspecified'])),
      explicitAiRulesCount: 0,
    };
  }

  const lines = probe.body.split(/\r?\n/);
  const groups = [];
  let currentGroup = null;
  let lastDirectiveWasUA = false;
  const sitemaps = [];

  for (const rawLine of lines) {
    const noComment = rawLine.replace(/#.*$/, '').trim();
    if (!noComment) {
      lastDirectiveWasUA = false;
      continue;
    }
    const colonIdx = noComment.indexOf(':');
    if (colonIdx === -1) continue;
    const directive = noComment.slice(0, colonIdx).trim().toLowerCase();
    const value = noComment.slice(colonIdx + 1).trim();

    if (directive === 'sitemap' && value) {
      sitemaps.push(value);
      continue;
    }

    if (directive === 'user-agent') {
      if (!currentGroup || !lastDirectiveWasUA) {
        currentGroup = { agents: [], rules: [] };
        groups.push(currentGroup);
      }
      if (value) currentGroup.agents.push(value.toLowerCase());
      lastDirectiveWasUA = true;
      continue;
    }

    lastDirectiveWasUA = false;
    if (!currentGroup) continue;
    if (directive === 'allow' || directive === 'disallow') {
      currentGroup.rules.push({ type: directive, path: value });
    }
  }

  const evaluateRules = (rules) => {
    if (!rules || rules.length === 0) return 'unspecified';
    let bestRootMatch = null;
    let hasSubpathDisallow = false;

    for (const rule of rules) {
      if (rule.type === 'disallow' && rule.path === '') {
        // Empty Disallow explicitly allows everything per RFC 9309.
        if (!bestRootMatch || bestRootMatch.len <= 0) {
          bestRootMatch = { type: 'allow', len: 0 };
        }
        continue;
      }
      if (rule.path === '/') {
        // On equal length (/), Allow wins over Disallow per RFC 9309.
        if (!bestRootMatch || bestRootMatch.len < 1 || (bestRootMatch.len === 1 && rule.type === 'allow')) {
          bestRootMatch = { type: rule.type, len: 1 };
        }
      } else if (rule.type === 'disallow' && rule.path.startsWith('/')) {
        hasSubpathDisallow = true;
      }
    }

    if (bestRootMatch) {
      if (bestRootMatch.type === 'disallow') return 'disallowed';
      return hasSubpathDisallow ? 'partial' : 'allowed';
    }
    return hasSubpathDisallow ? 'partial' : 'allowed';
  };

  const getGroupRules = (agentName) => {
    const needle = agentName.toLowerCase();
    const matched = [];
    for (const g of groups) {
      if (g.agents.includes(needle)) {
        matched.push(...g.rules);
      }
    }
    return matched;
  };

  const wildcardRules = getGroupRules('*');
  const wildcardPolicy = evaluateRules(wildcardRules);

  const aiBots = {};
  let explicitAiRulesCount = 0;
  for (const bot of TRACKED_AI_BOTS) {
    const exactRules = getGroupRules(bot);
    if (exactRules.length > 0) {
      explicitAiRulesCount += 1;
      aiBots[bot] = evaluateRules(exactRules);
    } else if (wildcardRules.length > 0) {
      aiBots[bot] = wildcardPolicy;
    } else {
      aiBots[bot] = 'allowed';
    }
  }

  return {
    found: true,
    url: probe.finalUrl,
    status: probe.status,
    sitemaps,
    mentionsLlmsTxt: /llms(?:-full)?\.txt/i.test(probe.body),
    mentionsMcp: /mcp\.json|\/mcp\b/i.test(probe.body),
    wildcardPolicy,
    aiBots,
    explicitAiRulesCount,
  };
}

/**
 * Extract JSON-LD structured data blocks from an HTML document.
 */
export function extractJsonLd(html) {
  if (!html || typeof html !== 'string') {
    return { found: false, count: 0, types: [], hasPrioritySchema: false };
  }
  const regex = /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  const types = new Set();
  let count = 0;

  const collectTypes = (node) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) collectTypes(item);
      return;
    }
    if (node['@type']) {
      const list = Array.isArray(node['@type']) ? node['@type'] : [node['@type']];
      for (const t of list) {
        if (typeof t === 'string' && t.trim()) types.add(t.trim());
      }
    }
    if (Array.isArray(node['@graph'])) {
      for (const item of node['@graph']) collectTypes(item);
    }
  };

  let match;
  while ((match = regex.exec(html)) !== null) {
    const raw = match[1].trim();
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw);
      count += 1;
      collectTypes(parsed);
    } catch {
      // Skip malformed JSON-LD script blocks cleanly.
    }
  }

  const typeList = [...types];
  const hasPrioritySchema = typeList.some((t) => PRIORITY_JSONLD_TYPES.has(t));
  return {
    found: count > 0,
    count,
    types: typeList,
    hasPrioritySchema,
  };
}

/**
 * Extract same-origin agent/OpenAPI/MCP discovery links from HTML <link> elements and RFC 8288 Link header.
 * Strictly enforces same-origin and a small count cap to prevent SSRF or fan-out abuse from untrusted pages.
 */
export function extractDiscoveryLinks(html, linkHeader, baseUrl, { maxPerCategory = 3 } = {}) {
  const discovered = {
    openApiUrls: [],
    agentUrls: [],
  };

  let baseOrigin = null;
  try {
    baseOrigin = new URL(baseUrl).origin;
  } catch {
    return discovered;
  }

  const pushUnique = (arr, href) => {
    if (arr.length >= maxPerCategory) return;
    try {
      const resolved = new URL(href, baseUrl);
      if ((resolved.protocol !== 'http:' && resolved.protocol !== 'https:') || resolved.origin !== baseOrigin) {
        return;
      }
      if (!arr.includes(resolved.href)) arr.push(resolved.href);
    } catch {
      // Ignore malformed relative links.
    }
  };

  if (html && typeof html === 'string') {
    const linkTagRegex = /<link\b([^>]+)>/gi;
    let m;
    while ((m = linkTagRegex.exec(html)) !== null) {
      const attrs = m[1];
      const relMatch = attrs.match(/\brel=["']([^"']+)["']/i);
      const hrefMatch = attrs.match(/\bhref=["']([^"']+)["']/i);
      if (!relMatch || !hrefMatch) continue;
      const rel = relMatch[1].toLowerCase();
      const href = hrefMatch[1].trim();
      if (/openapi|swagger|service-desc|api-catalog/.test(rel) || /openapi|swagger/i.test(href)) {
        pushUnique(discovered.openApiUrls, href);
      } else if (/agent|mcp|llms/.test(rel)) {
        pushUnique(discovered.agentUrls, href);
      }
    }
  }

  if (linkHeader && typeof linkHeader === 'string') {
    const parts = linkHeader.split(',');
    for (const part of parts) {
      const urlMatch = part.match(/<([^>]+)>/);
      const relMatch = part.match(/rel=["']?([^;"'\s]+)["']?/i);
      if (!urlMatch || !relMatch) continue;
      const rel = relMatch[1].toLowerCase();
      if (/service-desc|openapi|api-catalog/.test(rel)) {
        pushUnique(discovered.openApiUrls, urlMatch[1]);
      } else if (/agent|mcp|llms/.test(rel)) {
        pushUnique(discovered.agentUrls, urlMatch[1]);
      }
    }
  }

  return discovered;
}

export function inspectOpenApi(probe) {
  if (!probe || !probe.ok || looksLikeHtml(probe.body, probe.contentType)) {
    return { found: false, url: probe?.url || null, status: probe?.status || 0 };
  }

  try {
    const json = JSON.parse(probe.body);
    if (json && typeof json === 'object' && (json.openapi || json.swagger)) {
      return {
        found: true,
        url: probe.finalUrl,
        format: 'json',
        specVersion: String(json.openapi || json.swagger),
        title: json.info?.title || null,
        pathCount: json.paths && typeof json.paths === 'object' ? Object.keys(json.paths).length : 0,
      };
    }
  } catch {
    // Check YAML OpenAPI/Swagger fallback
    const versionMatch = probe.body.match(/^\s*(?:openapi|swagger)\s*:\s*['"]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)['"]?/m);
    if (versionMatch) {
      const titleMatch = probe.body.match(/^\s*title\s*:\s*['"]?([^\r\n'"]+)['"]?/m);
      return {
        found: true,
        url: probe.finalUrl,
        format: 'yaml',
        specVersion: versionMatch[1],
        title: titleMatch ? titleMatch[1].trim() : null,
        pathCount: null,
      };
    }
  }

  return { found: false, url: probe.finalUrl, status: probe.status };
}

export function inspectCorsAndMcpHeaders(headers = {}) {
  const allowOrigin = headers['access-control-allow-origin'] || null;
  const allowMethods = headers['access-control-allow-methods'] || null;
  const allowHeaders = headers['access-control-allow-headers'] || null;
  const exposeHeaders = headers['access-control-expose-headers'] || null;
  const mcpHeaderHints = [allowHeaders, exposeHeaders]
    .filter(Boolean)
    .join(', ')
    .toLowerCase();

  return {
    enabled: Boolean(allowOrigin),
    allowOrigin,
    wildcardOrigin: allowOrigin === '*',
    allowMethods,
    allowHeaders,
    exposeHeaders,
    exposesMcpHeaders:
      Boolean(headers['mcp-protocol-version']) ||
      Boolean(headers['mcp-session-id']) ||
      mcpHeaderHints.includes('mcp-protocol-version') ||
      mcpHeaderHints.includes('mcp-session-id'),
  };
}

export function detectX402({ targetProbe, wellKnownX402, catalogProbe, allProbes = [] }) {
  const evidence = [];
  let status402Seen = false;
  let paymentRequiredHeader = null;
  let exposedInCors = false;
  let catalogFound = false;
  let protocolVersion = null;

  const inspectOne = (p, label) => {
    if (!p) return;
    if (p.status === 402) {
      status402Seen = true;
      evidence.push(`${label} returned HTTP 402 Payment Required`);
    }
    const pr = p.headers?.['payment-required'] || p.headers?.['x-payment-required'] || null;
    if (pr && !paymentRequiredHeader) {
      paymentRequiredHeader = pr.slice(0, 240);
      evidence.push(`${label} emitted PAYMENT-REQUIRED header`);
    }
    const expose = (p.headers?.['access-control-expose-headers'] || '').toLowerCase();
    if (expose.includes('payment-required')) {
      exposedInCors = true;
      evidence.push(`${label} exposes PAYMENT-REQUIRED via CORS`);
    }
  };

  inspectOne(targetProbe, 'target');
  for (const p of allProbes) {
    if (p && p !== targetProbe) inspectOne(p, p.url);
  }

  const parsedWellKnown = parseJsonArtifact(wellKnownX402);
  if (parsedWellKnown.found) {
    catalogFound = true;
    protocolVersion = parsedWellKnown.data.protocol || parsedWellKnown.data.x402Version || 'x402';
    evidence.push(`Discovered ${parsedWellKnown.url}`);
  }

  const parsedCatalog = parseJsonArtifact(catalogProbe);
  if (parsedCatalog.found) {
    const proto = String(parsedCatalog.data.protocol || parsedCatalog.data.x402Version || '');
    if (/x402/i.test(proto) || parsedCatalog.data.accepts || parsedCatalog.data.endpoints) {
      catalogFound = true;
      protocolVersion = proto || protocolVersion || 'x402';
      evidence.push(`Discovered x402 catalog at ${parsedCatalog.url}`);
    }
  }

  return {
    detected: status402Seen || Boolean(paymentRequiredHeader) || exposedInCors || catalogFound,
    status402Seen,
    paymentRequiredHeader,
    exposedInCors,
    catalogFound,
    protocolVersion,
    evidence: [...new Set(evidence)],
  };
}
