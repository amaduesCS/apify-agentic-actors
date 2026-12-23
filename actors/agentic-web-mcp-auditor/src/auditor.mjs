import {
  detectX402,
  extractDiscoveryLinks,
  extractJsonLd,
  fetchProbe,
  inspectCorsAndMcpHeaders,
  inspectOpenApi,
  looksLikeHtml,
  parseJsonArtifact,
  parseLlmsText,
  parseRobotsTxt,
} from './probes.mjs';
import { scoreAgentReadiness } from './scoring.mjs';

export function normalizeTargetUrl(entry) {
  const raw = typeof entry === 'string' ? entry.trim() : String(entry?.url || '').trim();
  if (!raw) return null;
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.href;
  } catch {
    return null;
  }
}

async function runPool(items, concurrency, worker) {
  const limit = Math.max(1, Math.min(concurrency, items.length || 1));
  let idx = 0;
  let stopped = false;
  const results = new Array(items.length);

  async function next() {
    while (!stopped) {
      const current = idx++;
      if (current >= items.length) return;
      const out = await worker(items[current], current, () => stopped);
      if (out === undefined) continue;
      if (out && out.__stop) {
        stopped = true;
        results[current] = out.value;
        return;
      }
      results[current] = out;
    }
  }

  await Promise.all(Array.from({ length: limit }, () => next()));
  return results.filter((r) => r !== undefined);
}

function buildCandidates(bases, relPaths) {
  const urls = [];
  for (const base of bases) {
    for (const rel of relPaths) {
      const full = `${base.replace(/\/+$/, '')}/${rel.replace(/^\/+/, '')}`;
      if (!urls.includes(full)) urls.push(full);
    }
  }
  return urls;
}

function summarizeCard(parsed) {
  if (!parsed || !parsed.found) {
    return { found: false, url: parsed?.url || null, status: parsed?.status || 0 };
  }
  const d = parsed.data || {};
  return {
    found: true,
    url: parsed.url,
    status: parsed.status,
    byteLength: parsed.byteLength,
    name: d.name || d.title || d.network || d.name_for_human || null,
    version: d.version || d.protocolVersion || d.protocol || d.schema_version || null,
    available: typeof d.available === 'boolean' ? d.available : null,
  };
}

/**
 * Audit a single target URL/domain for AI Agent & MCP Readiness.
 */
export async function auditDomain(
  rawTarget,
  {
    requestTimeoutMs = 10_000,
    checkX402 = true,
    probeSubpath = true,
    userAgent = 'AgenticWebMCPAuditor/1.0 (+https://apify.com)',
  } = {},
) {
  const startedAt = Date.now();
  const inputUrl = normalizeTargetUrl(rawTarget);
  if (!inputUrl) {
    throw new Error(`Invalid target URL: ${JSON.stringify(rawTarget)}`);
  }

  const probeOpts = { timeoutMs: requestTimeoutMs, userAgent };

  // 1. Primary target fetch
  const targetProbe = await fetchProbe(inputUrl, probeOpts);
  const finalParsed = new URL(targetProbe.finalUrl || inputUrl);
  const origin = finalParsed.origin;

  // Detect subpath root (e.g., https://shah-limon.github.io/devcrypto-hub/agentmesh/)
  const bases = [];
  const hasSubpathDir = probeSubpath && finalParsed.pathname !== '/' && finalParsed.pathname.endsWith('/');
  if (hasSubpathDir) {
    bases.push(`${origin}${finalParsed.pathname.replace(/\/+$/, '')}`);
  }
  bases.push(origin);

  // Extract JSON-LD & HTML links if target returned HTML
  const targetIsHtml = targetProbe.ok && looksLikeHtml(targetProbe.body, targetProbe.contentType);
  const jsonLd = targetIsHtml
    ? extractJsonLd(targetProbe.body)
    : { found: false, count: 0, types: [], hasPrioritySchema: false };
  const htmlDiscovery = extractDiscoveryLinks(
    targetIsHtml ? targetProbe.body : '',
    targetProbe.headers?.link || '',
    targetProbe.finalUrl,
  );

  // Check if target URL itself is an MCP JSON endpoint
  const targetJson = parseJsonArtifact(targetProbe);
  const targetLooksLikeMcp =
    targetJson.found &&
    Boolean(
      targetJson.data.protocolVersion ||
        targetJson.data.supportedProtocolVersions ||
        targetJson.data.serverInfo ||
        targetJson.data.endpoints?.mcp ||
        (Array.isArray(targetJson.data.transports) &&
          targetJson.data.transports.some((t) => /mcp|http|sse/i.test(String(t?.type || t?.url || '')))),
    );

  // 2. Build deduplicated probe matrix across subpath (if any) and origin root
  const groups = {
    llmsTxt: buildCandidates(bases, ['llms.txt']),
    llmsFullTxt: buildCandidates(bases, ['llms-full.txt']),
    wellKnownAgent: buildCandidates(bases, ['.well-known/agent.json', '.well-known/agent-card.json']),
    wellKnownNsdeploy: buildCandidates(bases, ['.well-known/nsdeploy.json']),
    wellKnownNsdeployAgent: buildCandidates(bases, ['.well-known/nsdeploy-agent.json']),
    wellKnownAiPlugin: buildCandidates(bases, ['.well-known/ai-plugin.json']),
    wellKnownMcp: buildCandidates(bases, ['.well-known/mcp.json']),
    agentManifest: buildCandidates(bases, ['agent-manifest.json']),
    agentMcp: buildCandidates(bases, ['agent-mcp.json']),
    robotsTxt: [`${origin}/robots.txt`],
    openApi: [
      ...htmlDiscovery.openApiUrls,
      ...buildCandidates(bases, ['openapi.json']),
      `${origin}/swagger.json`,
      `${origin}/api-docs/openapi.json`,
      `${origin}/.well-known/openapi.yaml`,
    ],
    x402WellKnown: checkX402 ? [`${origin}/.well-known/x402.json`] : [],
    x402Catalog:
      checkX402 && /\/mcp\/?$/i.test(finalParsed.pathname)
        ? [`${origin}${finalParsed.pathname.replace(/\/+$/, '')}?x402=catalog`]
        : [],
  };

  // Deduplicate all candidate URLs so each unique URL is fetched at most once
  const uniqueUrls = [...new Set(Object.values(groups).flat())];
  const probeMap = new Map();
  probeMap.set(targetProbe.url, targetProbe);
  probeMap.set(targetProbe.finalUrl, targetProbe);

  const urlsToFetch = uniqueUrls.filter((u) => !probeMap.has(u));
  await runPool(urlsToFetch, 6, async (u) => {
    const res = await fetchProbe(u, probeOpts);
    probeMap.set(u, res);
    return res;
  });

  // If ai-plugin.json declares an api.url OpenAPI spec not yet probed, fetch it too
  const pickFirstMatch = (urls, parser) => {
    let fallback = null;
    for (const u of urls) {
      const p = probeMap.get(u);
      const parsed = parser(p);
      if (parsed.found) return { parsed, probe: p };
      if (!fallback) fallback = { parsed, probe: p };
    }
    return fallback || { parsed: { found: false, url: urls[0] || null, status: 0 }, probe: null };
  };

  const llmsTxtRes = pickFirstMatch(groups.llmsTxt, parseLlmsText);
  const llmsFullTxtRes = pickFirstMatch(groups.llmsFullTxt, parseLlmsText);
  const agentJsonRes = pickFirstMatch(groups.wellKnownAgent, parseJsonArtifact);
  const nsdeployRes = pickFirstMatch(groups.wellKnownNsdeploy, parseJsonArtifact);
  const nsdeployAgentRes = pickFirstMatch(groups.wellKnownNsdeployAgent, parseJsonArtifact);
  const aiPluginRes = pickFirstMatch(groups.wellKnownAiPlugin, parseJsonArtifact);
  const mcpJsonRes = pickFirstMatch(groups.wellKnownMcp, parseJsonArtifact);
  const agentManifestRes = pickFirstMatch(groups.agentManifest, parseJsonArtifact);
  const agentMcpRes = pickFirstMatch(groups.agentMcp, parseJsonArtifact);
  const robotsTxt = parseRobotsTxt(probeMap.get(groups.robotsTxt[0]));

  if (aiPluginRes.parsed.found && aiPluginRes.parsed.data?.api?.url) {
    const pluginApiUrl = normalizeTargetUrl(aiPluginRes.parsed.data.api.url);
    if (pluginApiUrl && new URL(pluginApiUrl).origin === origin && !probeMap.has(pluginApiUrl)) {
      probeMap.set(pluginApiUrl, await fetchProbe(pluginApiUrl, probeOpts));
      groups.openApi.unshift(pluginApiUrl);
    }
  }

  const openApiRes = pickFirstMatch(groups.openApi, inspectOpenApi);
  const x402WellKnownProbe = groups.x402WellKnown[0] ? probeMap.get(groups.x402WellKnown[0]) : null;
  const x402CatalogProbe = groups.x402Catalog[0] ? probeMap.get(groups.x402Catalog[0]) : null;

  // Combine CORS/MCP headers from target and MCP card
  const corsPrimary = inspectCorsAndMcpHeaders(targetProbe.headers);
  const corsMcp = mcpJsonRes.probe ? inspectCorsAndMcpHeaders(mcpJsonRes.probe.headers) : null;
  const cors = {
    enabled: corsPrimary.enabled || Boolean(corsMcp?.enabled),
    allowOrigin: corsPrimary.allowOrigin || corsMcp?.allowOrigin || null,
    wildcardOrigin: corsPrimary.wildcardOrigin || Boolean(corsMcp?.wildcardOrigin),
    allowMethods: corsPrimary.allowMethods || corsMcp?.allowMethods || null,
    allowHeaders: corsPrimary.allowHeaders || corsMcp?.allowHeaders || null,
    exposeHeaders: corsPrimary.exposeHeaders || corsMcp?.exposeHeaders || null,
    exposesMcpHeaders: corsPrimary.exposesMcpHeaders || Boolean(corsMcp?.exposesMcpHeaders),
  };

  const mcpData = (mcpJsonRes.parsed.found ? mcpJsonRes.parsed.data : null) || (targetLooksLikeMcp ? targetJson.data : null);
  const mcpEndpoint = {
    detected: Boolean(mcpData),
    url: mcpJsonRes.parsed.found ? mcpJsonRes.parsed.url : targetLooksLikeMcp ? targetProbe.finalUrl : null,
    name: mcpData?.name || mcpData?.serverInfo?.name || null,
    protocolVersion: mcpData?.protocolVersion || null,
    supportedProtocolVersions: Array.isArray(mcpData?.supportedProtocolVersions)
      ? mcpData.supportedProtocolVersions
      : [],
    transports: Array.isArray(mcpData?.transports) ? mcpData.transports : [],
  };

  const x402 = checkX402
    ? detectX402({
        targetProbe,
        wellKnownX402: x402WellKnownProbe,
        catalogProbe: x402CatalogProbe,
        allProbes: [...probeMap.values()],
      })
    : {
        detected: false,
        status402Seen: false,
        paymentRequiredHeader: null,
        exposedInCors: false,
        catalogFound: false,
        protocolVersion: null,
        evidence: [],
      };

  const rawAudit = {
    inputUrl,
    finalUrl: targetProbe.finalUrl,
    origin,
    subpathProbed: hasSubpathDir ? bases[0] : null,
    targetHttp: {
      status: targetProbe.status,
      ok: targetProbe.ok,
      contentType: targetProbe.contentType,
      latencyMs: targetProbe.latencyMs,
      error: targetProbe.error,
    },
    llmsTxt: llmsTxtRes.parsed,
    llmsFullTxt: llmsFullTxtRes.parsed,
    wellKnown: {
      agentJson: summarizeCard(agentJsonRes.parsed),
      nsdeployJson: summarizeCard(nsdeployRes.parsed),
      nsdeployAgentJson: summarizeCard(nsdeployAgentRes.parsed),
      aiPluginJson: summarizeCard(aiPluginRes.parsed),
      mcpJson: summarizeCard(mcpJsonRes.parsed),
    },
    openAgenticWeb: {
      agentManifest: summarizeCard(agentManifestRes.parsed),
      agentMcp: summarizeCard(agentMcpRes.parsed),
    },
    mcpEndpoint,
    robotsTxt,
    openApi: openApiRes.parsed,
    jsonLd,
    cors,
    x402,
  };

  const scoring = scoreAgentReadiness(rawAudit);

  return {
    ...rawAudit,
    agentReadinessScore: scoring.agentReadinessScore,
    grade: scoring.grade,
    scoreBreakdown: scoring.breakdown,
    recommendations: scoring.recommendations,
    summary: {
      hasLlmsTxt: rawAudit.llmsTxt.found,
      hasLlmsFullTxt: rawAudit.llmsFullTxt.found,
      hasMcp: rawAudit.mcpEndpoint.detected || rawAudit.openAgenticWeb.agentMcp.found,
      hasAgentManifest:
        rawAudit.wellKnown.agentJson.found ||
        rawAudit.wellKnown.nsdeployJson.found ||
        rawAudit.openAgenticWeb.agentManifest.found ||
        rawAudit.wellKnown.aiPluginJson.found,
      hasOpenApi: rawAudit.openApi.found,
      hasJsonLd: rawAudit.jsonLd.found,
      hasCors: rawAudit.cors.enabled,
      hasX402: rawAudit.x402.detected,
      allowedAiBots: scoring.allowedAiBotsCount,
      blockedAiBots: scoring.blockedAiBotsCount,
    },
    probeCount: probeMap.size,
    durationMs: Date.now() - startedAt,
    auditedAt: new Date().toISOString(),
  };
}

/**
 * Batch-audit a list of URLs with bounded concurrency and optional per-item callback (e.g., Apify pushData + PPE charge).
 */
export async function auditBatch(startUrls, options = {}, onItem = null) {
  const { maxConcurrency = 5 } = options;
  const normalized = [];
  const seen = new Set();
  for (const entry of startUrls || []) {
    const u = normalizeTargetUrl(entry);
    if (u && !seen.has(u)) {
      seen.add(u);
      normalized.push(u);
    }
  }

  return runPool(normalized, maxConcurrency, async (url, _index, isStopped) => {
    let record;
    try {
      record = await auditDomain(url, options);
    } catch (err) {
      record = {
        inputUrl: url,
        finalUrl: url,
        origin: null,
        agentReadinessScore: 0,
        grade: 'F',
        error: String(err?.message || err),
        recommendations: [],
        auditedAt: new Date().toISOString(),
      };
    }

    if (isStopped()) return undefined;
    if (onItem) {
      const cbRes = await onItem(record);
      if (cbRes?.stop) {
        return { __stop: true, value: record };
      }
    }
    return record;
  });
}
