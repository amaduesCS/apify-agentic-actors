import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { createGatewayServer } from '../server.mjs';

function startGateway(opts) {
  return new Promise((resolve) => {
    const server = createGatewayServer(opts);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

test('Gateway serves /health, / console HTML, valid OpenAPI 3.1 /openapi.json, auth/rate limits & SSRF protection', async () => {
  const tmpData = await mkdtemp(path.join(os.tmpdir(), 'audit-gateway-test-'));
  const { server, baseUrl } = await startGateway({
    freeLimitPerHour: 2,
    apiKeys: ['demo-valid-key-123'],
    rapidApiProxySecret: 'rapid-secret-xyz',
    dataDir: tmpData,
    auditHandlers: {
      auditDomain: async (url) => ({ inputUrl: url, agentReadinessScore: 88, grade: 'B' }),
      scanContract: async ({ chain, address }) => ({ chain, address, isContract: true, surfaceRiskScore: 22 }),
      auditTarget: async (url) => ({ inputTarget: url, hygieneScore: 96, grade: 'A+', riskLevel: 'low' }),
    },
  });

  try {
    // 1. Health
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.status, 'ok');
    assert.equal(health.actors.length, 3);

    // 2. Web console
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /Agentic Audit API Gateway/);
    assert.match(html, /\/v1\/audit\/mcp-hygiene/);

    // 3. Valid OpenAPI 3.1.0 spec
    const oaRes = await fetch(`${baseUrl}/openapi.json`);
    assert.equal(oaRes.status, 200);
    const oa = await oaRes.json();
    assert.equal(oa.openapi, '3.1.0');
    assert.ok(oa.paths['/health']);
    assert.ok(oa.paths['/v1/audit/agentic-web']?.post);
    assert.ok(oa.paths['/v1/audit/evm-surface']?.post);
    assert.ok(oa.paths['/v1/audit/mcp-hygiene']?.post);
    assert.ok(oa.components.securitySchemes.RapidAPIKey);
    assert.ok(oa.components.securitySchemes.X402PaymentTx);

    // 4. SSRF blocked on agentic-web & mcp-hygiene
    const ssrf1 = await fetch(`${baseUrl}/v1/audit/agentic-web`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/' }),
    });
    assert.equal(ssrf1.status, 400);

    const ssrf2 = await fetch(`${baseUrl}/v1/audit/mcp-hygiene`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1:8840/health' }),
    });
    assert.equal(ssrf2.status, 400);

    // 5. Free tier works up to limit (2 requests), then returns HTTP 402 with x402 headers
    const r1 = await fetch(`${baseUrl}/v1/audit/agentic-web`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://ourano.us/mcp' }),
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get('x-ratelimit-remaining'), '1');
    const j1 = await r1.json();
    assert.equal(j1.tier, 'free');
    assert.equal(j1.result.agentReadinessScore, 88);

    const r2 = await fetch(`${baseUrl}/v1/audit/evm-surface`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chain: 'bsc-testnet', address: '0xbD875FBC6048461f703691793049Da082CeF9e78' }),
    });
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get('x-ratelimit-remaining'), '0');

    // 3rd free call hits HTTP 402 x402 gate
    const r3 = await fetch(`${baseUrl}/v1/audit/mcp-hygiene`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://github.com/Shah-Limon/vscode-secret-shield' }),
    });
    assert.equal(r3.status, 402);
    assert.ok(r3.headers.get('payment-required'));

    // 6. API key & RapidAPI proxy secret bypass rate limit cleanly
    const rApiKey = await fetch(`${baseUrl}/v1/audit/mcp-hygiene`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': 'demo-valid-key-123' },
      body: JSON.stringify({ url: 'https://github.com/Shah-Limon/vscode-secret-shield' }),
    });
    assert.equal(rApiKey.status, 200);
    const jApiKey = await rApiKey.json();
    assert.equal(jApiKey.tier, 'api-key');
    assert.equal(jApiKey.result.hygieneScore, 96);

    const rRapid = await fetch(`${baseUrl}/v1/audit/mcp-hygiene`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-RapidAPI-Proxy-Secret': 'rapid-secret-xyz' },
      body: JSON.stringify({ url: 'https://github.com/Shah-Limon/agentmesh-oaw-studio' }),
    });
    assert.equal(rRapid.status, 200);
    const jRapid = await rRapid.json();
    assert.equal(jRapid.tier, 'rapidapi');
  } finally {
    await new Promise((r) => server.close(r));
    await rm(tmpData, { recursive: true, force: true });
  }
});
