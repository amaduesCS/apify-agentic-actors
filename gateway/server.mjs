#!/usr/bin/env node
/**
 * Lightweight CPU-only Node.js 22 ESM SaaS / RapidAPI / x402 API Gateway (< 60 MB RAM)
 * Wraps all 3 Apify Actors into instant single-item HTTP endpoints:
 *   GET  /health
 *   GET  /
 *   GET  /openapi.json
 *   POST /v1/audit/agentic-web
 *   POST /v1/audit/evm-surface
 *   POST /v1/audit/mcp-hygiene
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { auditDomain } from '../actors/agentic-web-mcp-auditor/src/auditor.mjs';
import { auditTarget } from '../actors/ai-repo-mcp-security-scanner/src/scanner.mjs';
import { isSafePublicUrl } from '../actors/ai-repo-mcp-security-scanner/src/github.mjs';
import { scanContract } from '../actors/evm-contract-surface-scanner/src/scanner.mjs';
import { renderConsoleHtml } from './console-html.mjs';
import { buildOpenApiSpec, PRICING, X402_CONFIG } from './openapi.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ERC20_TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const BASE_RPC = process.env.BASE_RPC_URL || 'https://mainnet.base.org';
const SOLANA_RPC = process.env.SOLANA_RPC_URL || 'https://api.mainnet-beta.solana.com';
const MAX_BODY_BYTES = 64 * 1024;
const VALID_CHAINS = new Set(['ethereum', 'base', 'arbitrum', 'bsc', 'bsc-testnet', 'optimism', 'polygon']);

function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request payload exceeds 64 KB limit'));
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
  const s = String(raw || '').trim();
  if (!s) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s) && !/^https?:\/\//i.test(s)) return null;
  const candidate = /^https?:\/\//i.test(s) ? s : `https://${s}`;
  return isSafePublicUrl(candidate) ? candidate : null;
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
        // Bound memory cleanly under high cardinality traffic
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
    return { ok: false, reason: 'Provide a Base Mainnet 0x tx hash (66 chars) or Solana Mainnet tx signature in X-PAYMENT-TX' };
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

function send402(res, endpoint, pricing, extra = {}) {
  const requirement = {
    x402Version: 2,
    resource: {
      url: `https://ourano.us/mcp?app=auditapi&p=${encodeURIComponent(endpoint)}`,
      description: `Pay-per-call Audit API (${endpoint})`,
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
  sendJson(
    res,
    402,
    { ok: false, error: 'Payment Required (Free hourly demo quota reached or x402 requested)', ...requirement },
    {
      'PAYMENT-REQUIRED': encoded,
      'X-PAYMENT-REQUIRED': encoded,
      'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, X-PAYMENT-REQUIRED, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset',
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
    const txSig = String(req.headers['x-payment-tx'] || req.headers['x-payment'] || body.paymentTx || '').trim();
    if (txSig) {
      const check = await verifyPaymentTx(txSig, pricing.microUsdc, endpoint);
      if (!check.ok) {
        return { ok: false, paymentError: check.reason };
      }
      return { ok: true, tier: 'x402', payment: check, headers: {} };
    }

    // Optional explicit x402 quote probe
    if (String(req.headers['x-prefer-x402'] || '') === '1' || body.requireX402 === true) {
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
    if (!rate.allowed) {
      return { ok: false, rateLimited: true, headers: rateHeaders };
    }
    return { ok: true, tier: 'free', headers: rateHeaders };
  }

  return createServer(async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Content-Type, Authorization, X-API-Key, X-RapidAPI-Key, X-RapidAPI-Host, X-RapidAPI-Proxy-Secret, X-PAYMENT-TX, X-PAYMENT, X-Prefer-X402',
    );
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader(
      'Access-Control-Expose-Headers',
      'PAYMENT-REQUIRED, X-PAYMENT-REQUIRED, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset',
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
        version: '1.0.0',
        actors: [
          'agentic-web-mcp-auditor',
          'evm-contract-surface-scanner',
          'ai-repo-mcp-security-scanner',
        ],
        pricing: PRICING,
        freeTierLimitPerHour: freeLimitPerHour,
        publicProxyUrl,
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

    if ((req.method === 'GET' || req.method === 'HEAD') && (pathname === '/' || pathname === '/docs')) {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': Buffer.byteLength(consoleHtml),
        'Cache-Control': 'no-store',
      });
      res.end(req.method === 'HEAD' ? undefined : consoleHtml);
      return;
    }

    if (req.method === 'POST' && pathname === '/v1/audit/agentic-web') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err.message });
        return;
      }

      const withScheme = normalizePublicHttpUrl(body.url);
      if (!withScheme) {
        sendJson(res, 400, { ok: false, error: 'Provide a valid public http(s) URL in body.url' });
        return;
      }

      const auth = await authorizeRequest(req, body, pathname, PRICING.agenticWeb);
      if (!auth.ok) {
        send402(res, pathname, PRICING.agenticWeb, {
          ...(auth.paymentError ? { verificationError: auth.paymentError } : {}),
          ...(auth.rateLimited ? { rateLimited: true } : {}),
        });
        return;
      }

      try {
        const timeoutMs = Math.max(1000, Math.min(20_000, Number(body.requestTimeoutMs || 10_000)));
        const result = await handlers.auditDomain(withScheme, {
          requestTimeoutMs: timeoutMs,
          checkX402: body.checkX402 !== false,
          probeSubpath: body.probeSubpath !== false,
        });
        sendJson(
          res,
          200,
          {
            ok: true,
            actor: 'agentic-web-mcp-auditor',
            tier: auth.tier,
            priceUsd: PRICING.agenticWeb.usd,
            result,
          },
          auth.headers,
        );
      } catch (err) {
        sendJson(res, 502, { ok: false, error: `Audit failed: ${err?.message || err}` }, auth.headers);
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/v1/audit/evm-surface') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err.message });
        return;
      }

      const chain = String(body.chain || 'ethereum').trim().toLowerCase();
      const address = String(body.address || '').trim();
      if (!VALID_CHAINS.has(chain)) {
        sendJson(res, 400, {
          ok: false,
          error: `Unsupported chain "${chain}". Valid: ${[...VALID_CHAINS].join(', ')}`,
        });
        return;
      }
      if (!/^0x[a-fA-F0-9]{40}$/.test(address)) {
        sendJson(res, 400, { ok: false, error: 'Provide a valid 42-char 0x EVM address in body.address' });
        return;
      }

      const auth = await authorizeRequest(req, body, pathname, PRICING.evmSurface);
      if (!auth.ok) {
        send402(res, pathname, PRICING.evmSurface, {
          ...(auth.paymentError ? { verificationError: auth.paymentError } : {}),
          ...(auth.rateLimited ? { rateLimited: true } : {}),
        });
        return;
      }

      try {
        const timeoutMs = Math.max(1000, Math.min(20_000, Number(body.requestTimeoutMs || 10_000)));
        const result = await handlers.scanContract(
          { chain, address },
          {
            requestTimeoutMs: timeoutMs,
            scanImplementation: body.scanImplementation !== false,
            probeErc20: body.probeErc20 !== false,
          },
        );
        sendJson(
          res,
          200,
          {
            ok: true,
            actor: 'evm-contract-surface-scanner',
            tier: auth.tier,
            priceUsd: PRICING.evmSurface.usd,
            result,
          },
          auth.headers,
        );
      } catch (err) {
        sendJson(res, 502, { ok: false, error: `EVM scan failed: ${err?.message || err}` }, auth.headers);
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/v1/audit/mcp-hygiene') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err.message });
        return;
      }

      const targetInput = String(body.url || body.repo || '').trim();
      const isShorthand = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(targetInput);
      const urlCandidate = isShorthand
        ? `https://github.com/${targetInput}`
        : normalizePublicHttpUrl(targetInput);

      if (!urlCandidate) {
        sendJson(res, 400, {
          ok: false,
          error: 'Provide a valid public GitHub repo URL or SKILL.md / mcp.json URL in body.url',
        });
        return;
      }

      const auth = await authorizeRequest(req, body, pathname, PRICING.mcpHygiene);
      if (!auth.ok) {
        send402(res, pathname, PRICING.mcpHygiene, {
          ...(auth.paymentError ? { verificationError: auth.paymentError } : {}),
          ...(auth.rateLimited ? { rateLimited: true } : {}),
        });
        return;
      }

      try {
        const timeoutMs = Math.max(1000, Math.min(20_000, Number(body.requestTimeoutMs || 10_000)));
        const maxFilesPerRepo = Math.max(5, Math.min(40, Number(body.maxFilesPerRepo || 24)));
        const result = await handlers.auditTarget(urlCandidate, {
          maxFilesPerRepo,
          requestTimeoutMs: timeoutMs,
          includePii: Boolean(body.includePii),
        });
        sendJson(
          res,
          200,
          {
            ok: true,
            actor: 'ai-repo-mcp-security-scanner',
            tier: auth.tier,
            priceUsd: PRICING.mcpHygiene.usd,
            result,
          },
          auth.headers,
        );
      } catch (err) {
        sendJson(res, 502, { ok: false, error: `Hygiene audit failed: ${err?.message || err}` }, auth.headers);
      }
      return;
    }

    sendJson(res, 404, {
      ok: false,
      error: 'Not found. Available routes: GET /, GET /health, GET /openapi.json, POST /v1/audit/agentic-web, POST /v1/audit/evm-surface, POST /v1/audit/mcp-hygiene',
    });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const HOST = process.env.HOST || '0.0.0.0';
  const PORT = Number(process.env.PORT || 8840);
  const server = createGatewayServer();
  server.listen(PORT, HOST, () => {
    console.log(
      `[${new Date().toISOString()}] Apify Agentic Audit API Gateway listening on http://${HOST}:${PORT} (RSS=${(process.memoryUsage().rss / 1048576).toFixed(1)} MB)`,
    );
  });
}
