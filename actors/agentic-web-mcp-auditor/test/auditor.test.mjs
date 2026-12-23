import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { auditDomain } from '../src/auditor.mjs';
import { runActor } from '../src/main.mjs';
import { extractDiscoveryLinks, extractJsonLd, parseLlmsText, parseRobotsTxt } from '../src/probes.mjs';

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

test('parseRobotsTxt evaluates explicit AI bot policies and wildcard fallback per RFC 9309', () => {
  const robots = parseRobotsTxt({
    ok: true,
    status: 200,
    finalUrl: 'https://example.test/robots.txt',
    contentType: 'text/plain',
    body: `
# AI policy test
User-agent: *
Allow: /

User-agent: GPTBot
Disallow: /

User-agent: ClaudeBot
Allow: /
Disallow: /private/

User-agent: OAI-SearchBot
Allow: /

Sitemap: https://example.test/sitemap.xml
# llms.txt at https://example.test/llms.txt
`,
  });

  assert.equal(robots.found, true);
  assert.equal(robots.aiBots.GPTBot, 'disallowed');
  assert.equal(robots.aiBots.ClaudeBot, 'partial');
  assert.equal(robots.aiBots['OAI-SearchBot'], 'allowed');
  assert.equal(robots.aiBots.PerplexityBot, 'allowed'); // inherits *
  assert.equal(robots.aiBots['Google-Extended'], 'allowed'); // inherits *
  assert.equal(robots.explicitAiRulesCount, 3);
  assert.equal(robots.mentionsLlmsTxt, true);
  assert.deepEqual(robots.sitemaps, ['https://example.test/sitemap.xml']);
});

test('extractJsonLd handles @graph, arrays, and ignores malformed JSON-LD blocks', () => {
  const html = `
    <html><head>
      <script type="application/ld+json">{bad json</script>
      <script type="application/ld+json">
        {"@context":"https://schema.org","@graph":[{"@type":"Organization","name":"Acme"},{"@type":"SoftwareApplication","name":"Tool"}]}
      </script>
    </head><body></body></html>
  `;
  const res = extractJsonLd(html);
  assert.equal(res.found, true);
  assert.equal(res.count, 1);
  assert.equal(res.hasPrioritySchema, true);
  assert.ok(res.types.includes('Organization'));
  assert.ok(res.types.includes('SoftwareApplication'));
});

test('extractDiscoveryLinks blocks cross-origin SSRF links and enforces cap', () => {
  const html = `
    <link rel="openapi" href="http://169.254.169.254/latest/meta-data/" />
    <link rel="openapi" href="https://evil.example/openapi.json" />
    <link rel="openapi" href="/v1/openapi.json" />
    <link rel="openapi" href="/v2/openapi.json" />
    <link rel="openapi" href="/v3/openapi.json" />
    <link rel="openapi" href="/v4/openapi.json" />
  `;
  const links = extractDiscoveryLinks(html, '', 'https://target.test/');
  assert.deepEqual(links.openApiUrls, [
    'https://target.test/v1/openapi.json',
    'https://target.test/v2/openapi.json',
    'https://target.test/v3/openapi.json',
  ]);
});

test('parseLlmsText rejects SPA soft-404 HTML responses', () => {
  const res = parseLlmsText({
    ok: true,
    status: 200,
    finalUrl: 'https://spa.test/llms.txt',
    contentType: 'text/html; charset=utf-8',
    body: '<!doctype html><html><body>Not found SPA shell</body></html>',
    byteLength: 60,
  });
  assert.equal(res.found, false);
  assert.equal(res.soft404Html, true);
});

test('auditDomain scores an A+ mock agentic/x402 site at 100/100', async () => {
  const { server, baseUrl } = await startMockServer((req, res) => {
    const commonHeaders = {
      'access-control-allow-origin': '*',
      'access-control-expose-headers': 'MCP-Protocol-Version, Mcp-Session-Id, PAYMENT-REQUIRED',
      'mcp-protocol-version': '2025-06-18',
    };

    if (req.url === '/') {
      res.writeHead(200, { ...commonHeaders, 'content-type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><head>
        <script type="application/ld+json">{"@context":"https://schema.org","@type":"SoftwareApplication","name":"MockAgent"}</script>
      </head><body>Hello Agentic Web</body></html>`);
      return;
    }
    if (req.url === '/llms.txt') {
      res.writeHead(200, { ...commonHeaders, 'content-type': 'text/markdown' });
      res.end('# MockAgent\n> Agent-ready API\n- [Docs](https://mock.test/docs)\n');
      return;
    }
    if (req.url === '/llms-full.txt') {
      res.writeHead(200, { ...commonHeaders, 'content-type': 'text/markdown' });
      res.end('# MockAgent Full Documentation\nComplete spec for LLMs and autonomous agents.');
      return;
    }
    if (req.url === '/.well-known/agent.json') {
      res.writeHead(200, { ...commonHeaders, 'content-type': 'application/json' });
      res.end(JSON.stringify({ name: 'MockAgent', version: '1.0.0', skills: ['audit'] }));
      return;
    }
    if (req.url === '/.well-known/mcp.json') {
      res.writeHead(200, { ...commonHeaders, 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          name: 'mock-mcp',
          protocolVersion: '2025-06-18',
          transports: [{ type: 'streamable-http', url: `${baseUrl}/mcp` }],
        }),
      );
      return;
    }
    if (req.url === '/agent-manifest.json') {
      res.writeHead(200, { ...commonHeaders, 'content-type': 'application/json' });
      res.end(JSON.stringify({ protocol: 'oaw/0.3', network: 'mocknet' }));
      return;
    }
    if (req.url === '/robots.txt') {
      res.writeHead(200, { ...commonHeaders, 'content-type': 'text/plain' });
      res.end('User-agent: *\nAllow: /\nUser-agent: GPTBot\nAllow: /\n');
      return;
    }
    if (req.url === '/openapi.json') {
      res.writeHead(200, { ...commonHeaders, 'content-type': 'application/json' });
      res.end(JSON.stringify({ openapi: '3.1.0', info: { title: 'Mock API' }, paths: { '/v1/run': {} } }));
      return;
    }
    if (req.url === '/.well-known/x402.json') {
      res.writeHead(402, {
        ...commonHeaders,
        'content-type': 'application/json',
        'payment-required': 'x402-v2-base-usdc',
      });
      res.end(JSON.stringify({ protocol: 'x402/v2', accepts: ['base:usdc'] }));
      return;
    }
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('Not found');
  });

  try {
    const result = await auditDomain(baseUrl, { requestTimeoutMs: 5000 });
    assert.equal(result.agentReadinessScore, 100);
    assert.equal(result.grade, 'A+');
    assert.equal(result.llmsTxt.found, true);
    assert.equal(result.llmsFullTxt.found, true);
    assert.equal(result.wellKnown.agentJson.found, true);
    assert.equal(result.wellKnown.mcpJson.found, true);
    assert.equal(result.openAgenticWeb.agentManifest.found, true);
    assert.equal(result.openApi.found, true);
    assert.equal(result.openApi.pathCount, 1);
    assert.equal(result.jsonLd.found, true);
    assert.equal(result.x402.detected, true);
    assert.equal(result.x402.status402Seen, true);
    assert.equal(result.x402.paymentRequiredHeader, 'x402-v2-base-usdc');
    assert.equal(result.recommendations.length, 0);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('auditDomain catches soft-404 SPAs and blocked AI crawlers cleanly', async () => {
  const { server, baseUrl } = await startMockServer((req, res) => {
    if (req.url === '/robots.txt') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('User-agent: GPTBot\nDisallow: /\nUser-agent: ClaudeBot\nDisallow: /\nUser-agent: *\nDisallow: /\n');
      return;
    }
    // Classic SPA returning HTTP 200 HTML for every route!
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><head><title>SPA</title></head><body><div id="app"></div></body></html>');
  });

  try {
    const result = await auditDomain(baseUrl, { requestTimeoutMs: 5000 });
    assert.equal(result.llmsTxt.found, false);
    assert.equal(result.wellKnown.mcpJson.found, false);
    assert.equal(result.openApi.found, false);
    assert.equal(result.robotsTxt.aiBots.GPTBot, 'disallowed');
    assert.equal(result.robotsTxt.aiBots.ClaudeBot, 'disallowed');
    assert.ok(result.agentReadinessScore <= 10, `Expected low score, got ${result.agentReadinessScore}`);
    assert.equal(result.grade, 'F');
    assert.ok(result.recommendations.some((r) => r.title.includes('/llms.txt')));
    assert.ok(result.recommendations.some((r) => r.title.includes('blocked AI crawlers')));
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('LIVE integration + Apify Dataset output: audits shah-limon.github.io/devcrypto-hub/agentmesh/ and ourano.us/mcp', async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'apify-auditor-test-'));
  try {
    const out = await runActor([
      '--urls',
      'https://shah-limon.github.io/devcrypto-hub/agentmesh/,https://ourano.us/mcp',
      '--out',
      tmpDir,
      '--concurrency',
      '2',
      '--timeout',
      '12000',
    ]);

    assert.equal(out.results.length, 2);
    assert.equal(out.summary.auditedCount, 2);
    assert.equal(out.summary.ppeBilling.events['domain-audited'].count, 2);
    assert.equal(out.summary.ppeBilling.estimatedTotalUsd, 0.01);

    const byUrl = new Map(out.results.map((r) => [r.inputUrl, r]));
    const agentMesh = byUrl.get('https://shah-limon.github.io/devcrypto-hub/agentmesh/');
    const ourano = byUrl.get('https://ourano.us/mcp');

    assert.ok(agentMesh, 'agentmesh audit record must exist');
    assert.equal(agentMesh.openAgenticWeb.agentManifest.found, true, 'agentmesh should detect /agent-manifest.json');
    assert.equal(agentMesh.openAgenticWeb.agentMcp.found, true, 'agentmesh should detect /agent-mcp.json');
    assert.equal(agentMesh.wellKnown.nsdeployJson.found, true, 'agentmesh should detect /.well-known/nsdeploy.json');
    assert.equal(agentMesh.cors.enabled, true, 'agentmesh should detect CORS');
    assert.ok(agentMesh.agentReadinessScore >= 25, `Unexpected low agentmesh score: ${agentMesh.agentReadinessScore}`);

    assert.ok(ourano, 'ourano.us/mcp audit record must exist');
    assert.equal(ourano.llmsTxt.found, true, 'ourano.us should detect /llms.txt');
    assert.equal(ourano.wellKnown.mcpJson.found, true, 'ourano.us should detect /.well-known/mcp.json');
    assert.equal(ourano.mcpEndpoint.detected, true, 'ourano.us should detect MCP endpoint');
    assert.equal(ourano.robotsTxt.found, true, 'ourano.us should detect /robots.txt');
    assert.equal(ourano.robotsTxt.aiBots.ClaudeBot, 'allowed');
    assert.equal(ourano.cors.enabled, true);
    assert.equal(ourano.x402.detected, true, 'ourano.us/mcp should detect x402 catalog/headers');
    assert.ok(ourano.agentReadinessScore >= 60, `Unexpected low ourano score: ${ourano.agentReadinessScore}`);

    // Verify valid Apify Dataset JSON files exist on disk
    const datasetDir = path.join(tmpDir, 'datasets', 'default');
    const files = (await readdir(datasetDir)).sort();
    assert.deepEqual(files, ['000000001.json', '000000002.json']);
    for (const f of files) {
      const parsed = JSON.parse(await readFile(path.join(datasetDir, f), 'utf8'));
      assert.equal(typeof parsed.inputUrl, 'string');
      assert.equal(typeof parsed.agentReadinessScore, 'number');
      assert.ok(Array.isArray(parsed.recommendations));
    }

    const kvOutput = JSON.parse(
      await readFile(path.join(tmpDir, 'key_value_stores', 'default', 'OUTPUT.json'), 'utf8'),
    );
    assert.equal(kvOutput.auditedCount, 2);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});
