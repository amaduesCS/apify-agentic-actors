#!/usr/bin/env node
/**
 * Lightweight CPU-only Node.js 22 ESM Enterprise SaaS / RapidAPI / x402 / Streamable-HTTP MCP Gateway (< 80 MB RAM)
 *
 * Exposes:
 *   GET  /health
 *   GET  / (Try-It Console)
 *   GET  /openapi.json (OpenAPI 3.1.0)
 *   GET  /mcp (MCP Server Discovery Card)
 *   POST /mcp (Streamable-HTTP JSON-RPC 2.0 MCP Server — 8 tools)
 *   POST /v1/audit/agentic-web    (Actor #1)
 *   POST /v1/audit/evm-surface    (Actor #2)
 *   POST /v1/audit/mcp-hygiene    (Actor #3)
 *   POST /v1/redact/secrets       (Zero-log 12-rule SecretShield AI engine)
 *   POST /v1/audit/mcp-config     (11-rule MCP001–MCP011 MCP Guard AI + SARIF 2.1.0)
 *   POST /v1/extract/markdown     (Actor #4: Web-to-Agent Citation JSON & Markdown)
 *   POST /v1/erc8021/codec        (Base ERC-8021 Schema 0x00/0x01 Builder Code codec)
 *   POST /v1/audit/defi-protocol  (Actor #5: DeFi Protocol Risk & TVL Hygiene Monitor)
 *
 * ZERO-LOG GUARANTEE: Request payloads for `/v1/redact/secrets` and `redact_secrets`
 * are NEVER logged, printed, or persisted to disk.
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { auditDomain } from '../actors/agentic-web-mcp-auditor/src/auditor.mjs';
import { auditTarget } from '../actors/ai-repo-mcp-security-scanner/src/scanner.mjs';
import { normalizeProtocolSlug } from '../actors/defi-protocol-risk-monitor/src/defillama.mjs';
import { auditProtocol } from '../actors/defi-protocol-risk-monitor/src/monitor.mjs';
import { scanContract } from '../actors/evm-contract-surface-scanner/src/scanner.mjs';
import { extractPage } from '../actors/web-to-agent-markdown/src/extractor.mjs';
import { validatePublicUrlSyntax } from '../actors/web-to-agent-markdown/src/ssrf.mjs';
import { renderConsoleHtml } from './console-html.mjs';
import { runErc8021Codec } from './engines/erc8021.mjs';
import { auditMcpConfigContent } from './engines/mcp-guard.mjs';
import { redactSecretsZeroLog } from './engines/secret-shield.mjs';
import { buildMcpDiscoveryCard, handleMcpJsonRpcMessage, MCP_TOOLS } from './mcp-handler.mjs';
import { buildOpenApiSpec, PRICING, X402_CONFIG } from './openapi.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ERC20_TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const BASE_RPC = process.env.BASE_RPC_URL || 'https://mainnet.base.org';
const SOLANA_RPC = process.env.SOLANA_RPC_URL || 'https://api.mainnet-beta.solana.com';
const MAX_BODY_BYTES = 128 * 1024;
const VALID_CHAINS = new Set(['ethereum', 'base', 'arbitrum', 'bsc', 'bsc-testnet', 'optimism', 'polygon']);
const VALID_DEFI_EVM_CHAINS = new Set(['ethereum', 'base', 'arbitrum', 'bsc', 'optimism', 'polygon']);

const AVAILABLE_ENDPOINTS = Object.freeze([
  'GET /',
  'GET /health',
  'GET /openapi.json',
  'GET /mcp',
  'POST /mcp',
  'POST /v1/audit/agentic-web',
  'POST /v1/audit/evm-surface',
  'POST /v1/audit/mcp-hygiene',
  'POST /v1/redact/secrets',
  'POST /v1/audit/mcp-config',
  'POST /v1/extract/markdown',
  'POST /v1/erc8021/codec',
  'POST /v1/audit/defi-protocol',
]);

function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error(`Request payload exceeds ${Math.round(maxBytes / 1024)} KB limit`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        resolve(parsed && typeof parsed === 'object' ? parsed : {});
      } catch {
        reject(new Error('Invalid JSON request body'));
      }
    });
    req.on('error', reject);
  });
}

function normalizePublicHttpUrl(raw) {
  const checked = validatePublicUrlSyntax(raw, { allowLoopback: false });
  return checked.ok ? checked.url : null;
}

function getClientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const realIp = String(req.headers['x-real-ip'] || '').trim();
  return xff || realIp || req.socket?.remoteAddress || 'unknown';
}

function createRateLimiter({ limitPerHour = 12 } = {}) {
  const windowMs = 60 * 60 * 1000;
  const buckets = new Map();

  return {
    limitPerHour,
    check(ip) {
      const now = Date.now();
      const hits = (buckets.get(ip) || []).filter((ts) => now - ts < windowMs);
      if (hits.length >= limitPerHour) {
        buckets.set(ip, hits);
        const resetSec = Math.ceil((hits[0] + windowMs - now) / 1000);
        return { allowed: false, remaining: 0, resetSec };
      }
      hits.push(now);
      buckets.set(ip, hits);
      if (buckets.size > 5000) {
        const firstKey = buckets.keys().next().value;
        if (firstKey) buckets.delete(firstKey);
      }
      const resetSec = Math.ceil((hits[0] + windowMs - now) / 1000);
      return { allowed: true, remaining: Math.max(0, limitPerHour - hits.length), resetSec };
    },
  };
}

function createX402Verifier(dataDir) {
  mkdirSync(dataDir, { recursive: true });
  const usedTxFile = path.join(dataDir, 'used_txs.json');
  const revenueLog = path.join(dataDir, 'revenue.jsonl');

  function loadUsed() {
    if (!existsSync(usedTxFile)) return new Set();
    try {
      return new Set(JSON.parse(readFileSync(usedTxFile, 'utf8')));
    } catch {
      return new Set();
    }
  }

  function recordPaid(chain, txId, creditedMicroUsdc, endpoint) {
    const used = loadUsed();
    used.add(`${chain}:${txId.toLowerCase()}`);
    writeFileSync(usedTxFile, `${JSON.stringify([...used].slice(-5000), null, 2)}\n`);
    appendFileSync(
      revenueLog,
      `${JSON.stringify({
        time: new Date().toISOString(),
        endpoint,
        chain,
        txId,
        creditedMicroUsdc: creditedMicroUsdc.toString(),
        usd: Number(creditedMicroUsdc) / 1e6,
      })}\n`,
    );
  }

  async function verifyBase(txHash, requiredMicroUsdc, endpoint) {
    const used = loadUsed();
    if (used.has(`base:${txHash.toLowerCase()}`)) {
      return { ok: false, reason: 'Base tx hash already redeemed (replay rejected)' };
    }
    const rpcRes = await fetch(BASE_RPC, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getTransactionReceipt', params: [txHash] }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!rpcRes.ok) return { ok: false, reason: `Base RPC HTTP ${rpcRes.status}` };
    const receipt = (await rpcRes.json())?.result;
    if (!receipt || receipt.status !== '0x1') {
      return { ok: false, reason: 'Base transaction not found or reverted on-chain' };
    }
    const expectedToTopic = `0x000000000000000000000000${X402_CONFIG.baseRecipient.slice(2).toLowerCase()}`;
    let credited = 0n;
    for (const log of receipt.logs || []) {
      if (
        String(log.address || '').toLowerCase() === X402_CONFIG.baseUsdcContract.toLowerCase() &&
        Array.isArray(log.topics) &&
        String(log.topics[0] || '').toLowerCase() === ERC20_TRANSFER_TOPIC &&
        String(log.topics[2] || '').toLowerCase() === expectedToTopic
      ) {
        credited += BigInt(log.data || '0x0');
      }
    }
    if (credited < BigInt(requiredMicroUsdc)) {
      return { ok: false, reason: `Insufficient Base USDC paid: got ${credited}, need ${requiredMicroUsdc}` };
    }
    recordPaid('base', txHash, credited, endpoint);
    return { ok: true, chain: 'base-mainnet', creditedMicroUsdc: credited.toString() };
  }

  async function verifySolana(signature, requiredMicroUsdc, endpoint) {
    const used = loadUsed();
    if (used.has(`solana:${signature.toLowerCase()}`)) {
      return { ok: false, reason: 'Solana signature already redeemed (replay rejected)' };
    }
    const rpcRes = await fetch(SOLANA_RPC, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'getTransaction',
        params: [signature, { encoding: 'jsonParsed', maxSupportedTransactionVersion: 0, commitment: 'confirmed' }],
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!rpcRes.ok) return { ok: false, reason: `Solana RPC HTTP ${rpcRes.status}` };
    const tx = (await rpcRes.json())?.result;
    if (!tx || tx.meta?.err) {
      return { ok: false, reason: 'Solana transaction not found or failed on-chain' };
    }
    const preMap = new Map();
    for (const b of tx.meta?.preTokenBalances || []) {
      if (b.mint === X402_CONFIG.solanaUsdcMint && b.owner === X402_CONFIG.solanaRecipient) {
        preMap.set(b.accountIndex, BigInt(b.uiTokenAmount?.amount || '0'));
      }
    }
    let credited = 0n;
    for (const b of tx.meta?.postTokenBalances || []) {
      if (b.mint === X402_CONFIG.solanaUsdcMint && b.owner === X402_CONFIG.solanaRecipient) {
        const pre = preMap.get(b.accountIndex) || 0n;
        const post = BigInt(b.uiTokenAmount?.amount || '0');
        if (post > pre) credited += post - pre;
      }
    }
    if (credited < BigInt(requiredMicroUsdc)) {
      return { ok: false, reason: `Insufficient Solana USDC paid: got ${credited}, need ${requiredMicroUsdc}` };
    }
    recordPaid('solana', signature, credited, endpoint);
    return { ok: true, chain: 'solana-mainnet', creditedMicroUsdc: credited.toString() };
  }

  return async function verifyPaymentTx(txSig, requiredMicroUsdc, endpoint) {
    if (/^0x[a-fA-F0-9]{64}$/.test(txSig)) return verifyBase(txSig, requiredMicroUsdc, endpoint);
    if (/^[1-9A-HJ-NP-Za-km-z]{64,96}$/.test(txSig)) return verifySolana(txSig, requiredMicroUsdc, endpoint);
    return {
      ok: false,
      reason: 'Provide a Base Mainnet 0x tx hash (66 chars) or Solana Mainnet tx signature in X-PAYMENT-TX',
    };
  };
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = `${JSON.stringify(payload, null, 2)}\n`;
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function build402Payload(endpoint, pricing, extra = {}) {
  const requirement = {
    x402Version: 2,
    resource: {
      url: `https://ourano.us/mcp?app=auditapi&p=${encodeURIComponent(endpoint)}`,
      description: `Pay-per-call Enterprise Audit API (${endpoint})`,
      mimeType: 'application/json',
    },
    accepts: [
      {
        scheme: 'exact',
        network: 'eip155:8453',
        amount: String(pricing.microUsdc),
        maxAmountRequired: String(pricing.microUsdc),
        asset: X402_CONFIG.baseUsdcContract,
        payTo: X402_CONFIG.baseRecipient,
        maxTimeoutSeconds: 300,
        extra: { name: 'USD Coin', version: '2' },
      },
      {
        scheme: 'exact',
        network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
        amount: String(pricing.microUsdc),
        maxAmountRequired: String(pricing.microUsdc),
        asset: X402_CONFIG.solanaUsdcMint,
        payTo: X402_CONFIG.solanaRecipient,
        maxTimeoutSeconds: 300,
      },
    ],
    priceUsd: pricing.usd,
    instructions: `Pay $${pricing.usd.toFixed(3)} USDC on Base Mainnet to ${X402_CONFIG.baseRecipient} OR Solana Mainnet to ${X402_CONFIG.solanaRecipient}, then retry with header "X-PAYMENT-TX: <tx>", or subscribe via RapidAPI / X-API-Key.`,
    ...extra,
  };
  const encoded = Buffer.from(JSON.stringify(requirement)).toString('base64');
  return { requirement, encoded };
}

function send402(res, endpoint, pricing, extra = {}) {
  const { requirement, encoded } = build402Payload(endpoint, pricing, extra);
  sendJson(
    res,
    402,
    { ok: false, error: 'Payment Required (Free hourly demo quota reached or x402 requested)', ...requirement },
    {
      'PAYMENT-REQUIRED': encoded,
      'X-PAYMENT-REQUIRED': encoded,
      'Access-Control-Expose-Headers':
        'PAYMENT-REQUIRED, X-PAYMENT-REQUIRED, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, MCP-Protocol-Version, Mcp-Session-Id',
    },
  );
}

export function createGatewayServer({
  freeLimitPerHour = Number(process.env.FREE_TIER_LIMIT_PER_HOUR || 12),
  apiKeys = (process.env.AUDIT_API_KEYS || '').split(',').map((s) => s.trim()).filter(Boolean),
  rapidApiProxySecret = process.env.RAPIDAPI_PROXY_SECRET || '',
  publicBaseUrl = process.env.PUBLIC_BASE_URL || 'https://ourano.us',
  publicProxyUrl = process.env.PUBLIC_PROXY_URL || 'https://ourano.us/mcp?app=auditapi',
  dataDir = path.join(__dirname, 'data'),
  auditHandlers = null,
} = {}) {
  const apiKeySet = new Set(apiKeys);
  const limiter = createRateLimiter({ limitPerHour: freeLimitPerHour });
  const verifyPaymentTx = createX402Verifier(dataDir);
  const consoleHtml = renderConsoleHtml({ freeLimitPerHour });

  const handlers = {
    auditDomain: auditHandlers?.auditDomain || auditDomain,
    scanContract: auditHandlers?.scanContract || scanContract,
    auditTarget: auditHandlers?.auditTarget || auditTarget,
    extractPage: auditHandlers?.extractPage || extractPage,
    auditProtocol: auditHandlers?.auditProtocol || auditProtocol,
    redactSecrets: auditHandlers?.redactSecrets || redactSecretsZeroLog,
    auditMcpConfig: auditHandlers?.auditMcpConfig || auditMcpConfigContent,
    erc8021Codec: auditHandlers?.erc8021Codec || runErc8021Codec,
  };

  async function authorizeRequest(req, body, endpoint, pricing) {
    // 1. RapidAPI Hub verified proxy secret
    const rapidSecret = String(req.headers['x-rapidapi-proxy-secret'] || '').trim();
    if (rapidApiProxySecret && rapidSecret && rapidSecret === rapidApiProxySecret) {
      return { ok: true, tier: 'rapidapi', headers: {} };
    }

    // 2. Direct SaaS API key
    const bearer = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
    const apiKey = String(req.headers['x-api-key'] || bearer || '').trim();
    if (apiKey && apiKeySet.has(apiKey)) {
      return { ok: true, tier: 'api-key', headers: {} };
    }

    // 3. Zero-KYC x402 USDC payment proof
    const txSig = String(req.headers['x-payment-tx'] || req.headers['x-payment'] || body?.paymentTx || '').trim();
    if (txSig) {
      const check = await verifyPaymentTx(txSig, pricing.microUsdc, endpoint);
      if (!check.ok) return { ok: false, paymentError: check.reason };
      return { ok: true, tier: 'x402', payment: check, headers: {} };
    }

    // Optional explicit x402 quote probe
    if (String(req.headers['x-prefer-x402'] || '') === '1' || body?.requireX402 === true) {
      return { ok: false, paymentError: 'x402 payment header required by caller' };
    }

    // 4. Rate-limited free evaluation tier
    const ip = getClientIp(req);
    const rate = limiter.check(ip);
    const rateHeaders = {
      'X-RateLimit-Limit': String(limiter.limitPerHour),
      'X-RateLimit-Remaining': String(rate.remaining),
      'X-RateLimit-Reset': String(rate.resetSec),
    };
    if (!rate.allowed) return { ok: false, rateLimited: true, headers: rateHeaders };
    return { ok: true, tier: 'free', headers: rateHeaders };
  }

  // Unified tool executor shared by both REST endpoints and Streamable-HTTP MCP tools/call
  async function executeToolByName(toolName, body = {}) {
    if (toolName === 'audit_agentic_web') {
      const withScheme = normalizePublicHttpUrl(body.url);
      if (!withScheme) throw new Error('Provide a valid public http(s) URL in url');
      const timeoutMs = Math.max(1000, Math.min(20_000, Number(body.requestTimeoutMs || 10_000)));
      return handlers.auditDomain(withScheme, {
        requestTimeoutMs: timeoutMs,
        checkX402: body.checkX402 !== false,
        probeSubpath: body.probeSubpath !== false,
      });
    }

    if (toolName === 'scan_evm_contract') {
      const chain = String(body.chain || 'ethereum').trim().toLowerCase();
      const address = String(body.address || '').trim();
      if (!VALID_CHAINS.has(chain)) {
        throw new Error(`Unsupported chain "${chain}". Valid: ${[...VALID_CHAINS].join(', ')}`);
      }
      if (!/^0x[a-fA-F0-9]{40}$/.test(address)) {
        throw new Error('Provide a valid 42-char 0x EVM address in address');
      }
      const timeoutMs = Math.max(1000, Math.min(20_000, Number(body.requestTimeoutMs || 10_000)));
      return handlers.scanContract(
        { chain, address },
        {
          requestTimeoutMs: timeoutMs,
          scanImplementation: body.scanImplementation !== false,
          probeErc20: body.probeErc20 !== false,
        },
      );
    }

    if (toolName === 'audit_github_mcp_hygiene') {
      const targetInput = String(body.url || body.repo || '').trim();
      const isShorthand = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(targetInput);
      const urlCandidate = isShorthand ? `https://github.com/${targetInput}` : normalizePublicHttpUrl(targetInput);
      if (!urlCandidate) {
        throw new Error('Provide a valid public GitHub repo URL or SKILL.md / mcp.json URL in url');
      }
      const timeoutMs = Math.max(1000, Math.min(20_000, Number(body.requestTimeoutMs || 10_000)));
      const maxFilesPerRepo = Math.max(5, Math.min(40, Number(body.maxFilesPerRepo || 24)));
      return handlers.auditTarget(urlCandidate, {
        maxFilesPerRepo,
        requestTimeoutMs: timeoutMs,
        includePii: Boolean(body.includePii),
      });
    }

    if (toolName === 'redact_secrets') {
      if (typeof body.text !== 'string') {
        throw new Error('Provide a string in text to redact');
      }
      const threshold = ['Medium', 'High', 'Critical'].includes(body.severityThreshold)
        ? body.severityThreshold
        : 'Medium';
      // Zero-log: NEVER print or persist body.text
      return handlers.redactSecrets(body.text, {
        severityThreshold: threshold,
        includePii: body.includePii !== false,
        disabledRules: Array.isArray(body.disabledRules) ? body.disabledRules : [],
        respectInlineIgnore: body.respectInlineIgnore !== false,
      });
    }

    if (toolName === 'audit_mcp_config') {
      const rawContent = typeof body.content === 'string' ? body.content : body.text;
      if (typeof rawContent !== 'string' || rawContent.trim().length === 0) {
        throw new Error('Provide non-empty mcp.json or SKILL.md content in content');
      }
      const threshold = ['Low', 'Medium', 'High', 'Critical'].includes(body.severityThreshold)
        ? body.severityThreshold
        : 'Low';
      return handlers.auditMcpConfig(rawContent, {
        filename: typeof body.filename === 'string' ? body.filename : '',
        kind: body.kind || body.forceKind || null,
        severityThreshold: threshold,
        allowedPackages: Array.isArray(body.allowedPackages) ? body.allowedPackages : [],
        allowedDomains: Array.isArray(body.allowedDomains) ? body.allowedDomains : [],
        respectInlineIgnore: body.respectInlineIgnore !== false,
        includeSarif: body.includeSarif !== false,
      });
    }

    if (toolName === 'extract_agent_markdown') {
      const withScheme = normalizePublicHttpUrl(body.url);
      if (!withScheme) {
        throw new Error('Provide a valid public http(s) URL in url (private/internal IPs are strictly blocked)');
      }
      const timeoutMs = Math.max(1000, Math.min(20_000, Number(body.requestTimeoutMs || 12_000)));
      const maxTokens = body.maxTokens !== undefined ? Math.max(0, Math.min(200_000, Number(body.maxTokens))) : 16_000;
      return handlers.extractPage(withScheme, {
        maxTokens: Number.isFinite(maxTokens) ? maxTokens : 16_000,
        stripBoilerplate: body.stripBoilerplate !== false,
        includeCitations: body.includeCitations !== false,
        includeMetadata: body.includeMetadata !== false,
        includeLinks: body.includeLinks !== false,
        requestTimeoutMs: timeoutMs,
        allowLoopback: false,
      });
    }

    if (toolName === 'erc8021_codec') {
      return handlers.erc8021Codec(body);
    }

    if (toolName === 'audit_defi_protocol') {
      const slug = normalizeProtocolSlug(String(body.slug || body.protocol || ''));
      if (!slug) {
        throw new Error('Provide a valid DeFiLlama protocol slug in slug (e.g. "aave", "uniswap", "lido")');
      }
      const contractAddress = body.contractAddress ? String(body.contractAddress).trim() : null;
      if (contractAddress && !/^0x[a-fA-F0-9]{40}$/.test(contractAddress)) {
        throw new Error('contractAddress must be a valid 42-char 0x EVM address');
      }
      const contractChain = body.contractChain ? String(body.contractChain).trim().toLowerCase() : null;
      if (contractChain && !VALID_DEFI_EVM_CHAINS.has(contractChain)) {
        throw new Error(`Unsupported contractChain "${contractChain}". Valid: ${[...VALID_DEFI_EVM_CHAINS].join(', ')}`);
      }
      const timeoutMs = Math.max(1000, Math.min(20_000, Number(body.requestTimeoutMs || 12_000)));
      return handlers.auditProtocol(
        { slug, contractAddress, contractChain },
        {
          checkOnChainContract: body.checkOnChainContract !== false,
          includeHacksFeed: body.includeHacksFeed !== false,
          enrichParentMetadata: body.enrichParentMetadata !== false,
          requestTimeoutMs: timeoutMs,
        },
      );
    }

    throw new Error(`Unknown tool: ${toolName}`);
  }

  return createServer(async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Content-Type, Authorization, Accept, X-API-Key, X-RapidAPI-Key, X-RapidAPI-Host, X-RapidAPI-Proxy-Secret, X-PAYMENT-TX, X-PAYMENT, X-Prefer-X402, MCP-Protocol-Version, Mcp-Session-Id',
    );
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, POST, OPTIONS');
    res.setHeader(
      'Access-Control-Expose-Headers',
      'PAYMENT-REQUIRED, X-PAYMENT-REQUIRED, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, MCP-Protocol-Version, Mcp-Session-Id',
    );

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = url.pathname;

    if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/health') {
      const mem = process.memoryUsage();
      sendJson(res, 200, {
        status: 'ok',
        service: 'apify-agentic-audit-gateway',
        version: '2.1.0',
        actors: [
          'agentic-web-mcp-auditor',
          'evm-contract-surface-scanner',
          'ai-repo-mcp-security-scanner',
          'web-to-agent-markdown',
          'defi-protocol-risk-monitor',
        ],
        endpoints: AVAILABLE_ENDPOINTS,
        mcpTools: MCP_TOOLS.map((t) => t.name),
        pricing: PRICING,
        freeTierLimitPerHour: freeLimitPerHour,
        publicProxyUrl,
        mcpEndpoint: `${publicProxyUrl}&p=/mcp`,
        uptimeSec: Math.round(process.uptime()),
        memoryMb: Number((mem.rss / (1024 * 1024)).toFixed(1)),
      });
      return;
    }

    if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/openapi.json') {
      const spec = buildOpenApiSpec({ serverUrl: publicBaseUrl, publicProxyUrl });
      sendJson(res, 200, spec, { 'Cache-Control': 'public, max-age=300' });
      return;
    }

    if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/mcp') {
      sendJson(res, 200, buildMcpDiscoveryCard({ publicProxyUrl }), {
        'MCP-Protocol-Version': '2025-06-18',
      });
      return;
    }

    if ((req.method === 'GET' || req.method === 'HEAD') && (pathname === '/' || pathname === '/docs')) {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': Buffer.byteLength(consoleHtml),
        'Cache-Control': 'no-store',
      });
      res.end(req.method === 'HEAD' ? undefined : consoleHtml);
      return;
    }

    // Streamable-HTTP JSON-RPC 2.0 MCP Server
    if (req.method === 'POST' && pathname === '/mcp') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, 400, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: `Parse error: ${err.message}` },
        });
        return;
      }

      const rpcCtx = {
        req,
        authorizeRequest,
        build402Payload,
        executeTool: executeToolByName,
      };

      if (Array.isArray(body)) {
        const responses = [];
        let worstStatus = 200;
        const mergedHeaders = {};
        for (const msg of body) {
          const out = await handleMcpJsonRpcMessage(msg, rpcCtx);
          if (out.status > worstStatus) worstStatus = out.status;
          Object.assign(mergedHeaders, out.headers);
          if (out.payload !== null) responses.push(out.payload);
        }
        if (responses.length === 0) {
          res.writeHead(202, mergedHeaders);
          res.end();
          return;
        }
        sendJson(res, worstStatus, responses, mergedHeaders);
        return;
      }

      const out = await handleMcpJsonRpcMessage(body, rpcCtx);
      if (out.payload === null) {
        res.writeHead(out.status, out.headers);
        res.end();
        return;
      }
      sendJson(res, out.status, out.payload, out.headers);
      return;
    }

    // Helper for the 7 paid POST /v1/* endpoints
    const REST_ROUTE_CONFIG = {
      '/v1/audit/agentic-web': {
        tool: 'audit_agentic_web',
        actor: 'agentic-web-mcp-auditor',
        pricing: PRICING.agenticWeb,
        validate(body) {
          if (!normalizePublicHttpUrl(body.url)) return 'Provide a valid public http(s) URL in body.url';
          return null;
        },
        failPrefix: 'Audit failed',
        noStore: false,
      },
      '/v1/audit/evm-surface': {
        tool: 'scan_evm_contract',
        actor: 'evm-contract-surface-scanner',
        pricing: PRICING.evmSurface,
        validate(body) {
          const chain = String(body.chain || 'ethereum').trim().toLowerCase();
          const address = String(body.address || '').trim();
          if (!VALID_CHAINS.has(chain)) {
            return `Unsupported chain "${chain}". Valid: ${[...VALID_CHAINS].join(', ')}`;
          }
          if (!/^0x[a-fA-F0-9]{40}$/.test(address)) {
            return 'Provide a valid 42-char 0x EVM address in body.address';
          }
          return null;
        },
        failPrefix: 'EVM scan failed',
        noStore: false,
      },
      '/v1/audit/mcp-hygiene': {
        tool: 'audit_github_mcp_hygiene',
        actor: 'ai-repo-mcp-security-scanner',
        pricing: PRICING.mcpHygiene,
        validate(body) {
          const targetInput = String(body.url || body.repo || '').trim();
          const isShorthand = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(targetInput);
          const candidate = isShorthand ? `https://github.com/${targetInput}` : normalizePublicHttpUrl(targetInput);
          if (!candidate) return 'Provide a valid public GitHub repo URL or SKILL.md / mcp.json URL in body.url';
          return null;
        },
        failPrefix: 'Hygiene audit failed',
        noStore: false,
      },
      '/v1/redact/secrets': {
        tool: 'redact_secrets',
        actor: 'secret-shield-redactor',
        pricing: PRICING.redactSecrets,
        validate(body) {
          if (typeof body.text !== 'string') return 'Provide a string in body.text to redact';
          return null;
        },
        failPrefix: 'Redaction failed',
        noStore: true,
      },
      '/v1/audit/mcp-config': {
        tool: 'audit_mcp_config',
        actor: 'mcp-guard-auditor',
        pricing: PRICING.auditMcpConfig,
        validate(body) {
          const raw = typeof body.content === 'string' ? body.content : body.text;
          if (typeof raw !== 'string' || raw.trim().length === 0) {
            return 'Provide non-empty mcp.json or SKILL.md text in body.content';
          }
          return null;
        },
        failPrefix: 'MCP config audit failed',
        noStore: true,
      },
      '/v1/extract/markdown': {
        tool: 'extract_agent_markdown',
        actor: 'web-to-agent-markdown',
        pricing: PRICING.extractMarkdown,
        validate(body) {
          if (!normalizePublicHttpUrl(body.url)) {
            return 'Provide a valid public http(s) URL in body.url (private/internal IPs are strictly blocked)';
          }
          return null;
        },
        failPrefix: 'Markdown extraction failed',
        noStore: false,
      },
      '/v1/erc8021/codec': {
        tool: 'erc8021_codec',
        actor: 'base-erc8021-codec',
        pricing: PRICING.erc8021Codec,
        validate(body) {
          const hasCalldata = typeof (body.calldata ?? body.hex ?? body.data) === 'string' && String(body.calldata ?? body.hex ?? body.data).trim().length > 0;
          const hasCodes =
            (typeof body.codes === 'string' && body.codes.trim().length > 0) ||
            (Array.isArray(body.codes) && body.codes.length > 0);
          if (!hasCalldata && !hasCodes) {
            return 'Provide body.codes (for encode/append) and/or body.calldata (for decode/append/strip)';
          }
          return null;
        },
        failPrefix: 'ERC-8021 codec failed',
        noStore: false,
        clientErrorOnThrow: true,
      },
      '/v1/audit/defi-protocol': {
        tool: 'audit_defi_protocol',
        actor: 'defi-protocol-risk-monitor',
        pricing: PRICING.defiProtocol,
        validate(body) {
          if (!normalizeProtocolSlug(String(body.slug || body.protocol || ''))) {
            return 'Provide a valid DeFiLlama protocol slug in body.slug (e.g. "aave", "uniswap", "lido")';
          }
          if (body.contractAddress && !/^0x[a-fA-F0-9]{40}$/.test(String(body.contractAddress).trim())) {
            return 'Provide a valid 42-char 0x EVM address in body.contractAddress';
          }
          if (body.contractChain && !VALID_DEFI_EVM_CHAINS.has(String(body.contractChain).trim().toLowerCase())) {
            return `Unsupported contractChain "${body.contractChain}". Valid: ${[...VALID_DEFI_EVM_CHAINS].join(', ')}`;
          }
          return null;
        },
        failPrefix: 'DeFi protocol risk audit failed',
        noStore: false,
      },
    };

    if (req.method === 'POST' && Object.prototype.hasOwnProperty.call(REST_ROUTE_CONFIG, pathname)) {
      const cfg = REST_ROUTE_CONFIG[pathname];
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err.message });
        return;
      }

      const validationErr = cfg.validate(body);
      if (validationErr) {
        sendJson(res, 400, { ok: false, error: validationErr });
        return;
      }

      const auth = await authorizeRequest(req, body, pathname, cfg.pricing);
      if (!auth.ok) {
        send402(res, pathname, cfg.pricing, {
          ...(auth.paymentError ? { verificationError: auth.paymentError } : {}),
          ...(auth.rateLimited ? { rateLimited: true } : {}),
        });
        return;
      }

      const respHeaders = {
        ...auth.headers,
        ...(cfg.noStore ? { 'Cache-Control': 'no-store', 'X-Zero-Log': 'true' } : {}),
      };

      try {
        const result = await executeToolByName(cfg.tool, body);
        sendJson(
          res,
          200,
          {
            ok: true,
            actor: cfg.actor,
            tier: auth.tier,
            priceUsd: cfg.pricing.usd,
            result,
          },
          respHeaders,
        );
      } catch (err) {
        const errMsg = String(err?.message || err);
        const status = cfg.clientErrorOnThrow || /SSRF blocked/i.test(errMsg) ? 400 : 502;
        sendJson(res, status, { ok: false, error: `${cfg.failPrefix}: ${errMsg}` }, respHeaders);
      }
      return;
    }

    sendJson(res, 404, {
      ok: false,
      error: `Not found. Available routes: ${AVAILABLE_ENDPOINTS.join(', ')}`,
    });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const HOST = process.env.HOST || '0.0.0.0';
  const PORT = Number(process.env.PORT || 8840);
  const server = createGatewayServer();
  server.listen(PORT, HOST, () => {
    console.log(
      `[${new Date().toISOString()}] Apify Agentic Audit + MCP API Gateway v2.1.0 listening on http://${HOST}:${PORT} (RSS=${(process.memoryUsage().rss / 1048576).toFixed(1)} MB)`,
    );
  });
}
