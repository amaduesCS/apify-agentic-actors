import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { buildCitationsAndBudget, canonicalizeOutboundLinks, estimateTokens } from '../src/citations.mjs';
import { extractPage } from '../src/extractor.mjs';
import { runActor } from '../src/main.mjs';
import { htmlToAgentMarkdown } from '../src/markdown.mjs';
import { extractHtmlMetadata } from '../src/metadata.mjs';
import { assertSafePublicUrl, isSafePublicUrl } from '../src/ssrf.mjs';

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

test('SSRF defense strictly blocks private IPs, loopback, link-local metadata, IPv6 private ranges & non-HTTP schemes', async () => {
  const blockedUrls = [
    'http://127.0.0.1/admin',
    'http://localhost:8840/health',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.1/secret',
    'http://172.16.5.10/internal',
    'http://192.168.1.1/router',
    'http://100.64.0.1/tailscale',
    'http://0.0.0.0/',
    'http://[::1]/',
    'http://[fe80::1]/',
    'http://[fc00::1]/',
    'http://[::ffff:127.0.0.1]/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://redis.local:6379/',
    'http://intranet/docs',
    'file:///etc/passwd',
    'ftp://example.com/file.txt',
    'javascript:alert(1)',
    'https://user:pass@example.com/private',
  ];

  for (const bad of blockedUrls) {
    assert.equal(isSafePublicUrl(bad), false, `Expected SSRF block for ${bad}`);
    await assert.rejects(() => assertSafePublicUrl(bad), /SSRF blocked/i, `assertSafePublicUrl must reject ${bad}`);
  }

  assert.equal(isSafePublicUrl('https://shah-limon.github.io/devcrypto-hub/'), true);
  assert.equal(isSafePublicUrl('https://ourano.us/mcp'), true);
});

test('htmlToAgentMarkdown strips boilerplate (<script>, <style>, <nav>, <footer>) and converts semantic HTML accurately', () => {
  const sampleHtml = `<!doctype html>
<html lang="en">
<head>
  <title>Agentic Web Spec</title>
  <style>body { color: red; } .secret-css { display: block; }</style>
  <script>console.log("SHOULD_NOT_APPEAR");</script>
</head>
<body>
  <nav><a href="/nav-login">Login</a><a href="/nav-pricing">Nav Pricing</a></nav>
  <main>
    <h1>Agentic Extraction Engine</h1>
    <p>Converts <strong>HTML</strong> and <em>JSON</em> into <a href="/docs?utm_source=test#top">clean docs</a> with <code>zero-deps</code>.</p>
    <h2>Core Features</h2>
    <ul>
      <li>Strict SSRF filter
        <ul>
          <li>Blocks RFC 1918 &amp; link-local IPs</li>
        </ul>
      </li>
      <li>Exact character-offset citations</li>
    </ul>
    <ol>
      <li>Fetch page</li>
      <li>Strip boilerplate</li>
    </ol>
    <blockquote>
      <p>Deterministic outputs keep RAG citations verifiable.</p>
    </blockquote>
    <pre><code class="language-js">const x = 42;\nconsole.log(x);</code></pre>
    <h3>Pricing Table</h3>
    <table>
      <thead><tr><th>Event</th><th>Price</th></tr></thead>
      <tbody>
        <tr><td>apify-actor-start</td><td>$0.005</td></tr>
        <tr><td>page-extracted</td><td>$0.010</td></tr>
      </tbody>
    </table>
    <div style="display:none">HIDDEN_PROMPT_INJECTION_TEXT</div>
  </main>
  <footer>Copyright 2026 Footer Boilerplate</footer>
</body>
</html>`;

  const { markdown, rawLinks } = htmlToAgentMarkdown(sampleHtml, {
    baseUrl: 'https://docs.example.com/guide/intro',
    stripBoilerplate: true,
  });

  // Boilerplate stripped
  assert.doesNotMatch(markdown, /SHOULD_NOT_APPEAR/);
  assert.doesNotMatch(markdown, /secret-css/);
  assert.doesNotMatch(markdown, /Nav Pricing/);
  assert.doesNotMatch(markdown, /Footer Boilerplate/);
  assert.doesNotMatch(markdown, /HIDDEN_PROMPT_INJECTION_TEXT/);

  // Semantic Markdown preserved
  assert.match(markdown, /^# Agentic Extraction Engine/m);
  assert.match(markdown, /^## Core Features/m);
  assert.match(markdown, /^### Pricing Table/m);
  assert.match(markdown, /\*\*HTML\*\*/);
  assert.match(markdown, /\*JSON\*/);
  assert.match(markdown, /`zero-deps`/);
  assert.match(markdown, /\[clean docs\]\(https:\/\/docs\.example\.com\/docs\?utm_source=test#top\)/);
  assert.match(markdown, /^- Strict SSRF filter/m);
  assert.match(markdown, /^  - Blocks RFC 1918 & link-local IPs/m);
  assert.match(markdown, /^1\. Fetch page/m);
  assert.match(markdown, /^2\. Strip boilerplate/m);
  assert.match(markdown, /^> Deterministic outputs keep RAG citations verifiable\./m);
  assert.match(markdown, /```js\nconst x = 42;\nconsole\.log\(x\);\n```/);
  assert.match(markdown, /\| Event \| Price \|\n\| --- \| --- \|\n\| apify-actor-start \| \$0\.005 \|\n\| page-extracted \| \$0\.010 \|/);

  // Canonical links deduplicate & strip UTM tracking params
  const canonicalLinks = canonicalizeOutboundLinks(rawLinks, 'https://docs.example.com/guide/intro');
  assert.equal(canonicalLinks.length, 1);
  assert.equal(canonicalLinks[0].url, 'https://docs.example.com/docs');
  assert.equal(canonicalLinks[0].internal, true);
});

test('extractHtmlMetadata extracts OpenGraph, Twitter Cards, canonical URL, and JSON-LD blocks', () => {
  const html = `<!doctype html>
<html lang="en">
<head>
  <title>Metadata Demo &amp; Test</title>
  <meta name="description" content="Concise page summary" />
  <meta name="author" content="Shah-Limon" />
  <link rel="canonical" href="https://example.com/canonical-article" />
  <meta property="og:title" content="OG Title" />
  <meta property="og:type" content="article" />
  <meta name="twitter:card" content="summary_large_image" />
  <script type="application/ld+json">
    {"@context":"https://schema.org","@type":"TechArticle","headline":"Metadata Demo"}
  </script>
</head>
<body><p>Body</p></body>
</html>`;

  const meta = extractHtmlMetadata(html, 'https://example.com/raw-article');
  assert.equal(meta.title, 'Metadata Demo & Test');
  assert.equal(meta.description, 'Concise page summary');
  assert.equal(meta.canonicalUrl, 'https://example.com/canonical-article');
  assert.equal(meta.lang, 'en');
  assert.equal(meta.author, 'Shah-Limon');
  assert.equal(meta.openGraph.title, 'OG Title');
  assert.equal(meta.openGraph.type, 'article');
  assert.equal(meta.twitter.card, 'summary_large_image');
  assert.equal(meta.jsonLd.count, 1);
  assert.deepEqual(meta.jsonLd.types, ['TechArticle']);
});

test('buildCitationsAndBudget guarantees exact character-offset invariant and respects maxTokens budget', () => {
  const md = [
    '# Heading One',
    'First paragraph explaining the citation anchor engine with exact character offsets.',
    '## Section Two',
    '```json\n{"key": "value",\n\n"nested": true}\n```',
    'Final paragraph that gets truncated when maxTokens is small.',
  ].join('\n\n');

  const full = buildCitationsAndBudget(md, { sourceUrl: 'https://example.com/doc', maxTokens: 0 });
  assert.equal(full.truncated, false);
  assert.equal(full.citations.length, 5);
  for (const c of full.citations) {
    assert.equal(full.markdown.slice(c.startChar, c.endChar), c.text, `Offset mismatch for ${c.id}`);
    assert.ok(c.tokenEstimate >= 1);
  }
  assert.equal(full.citations[3].blockType, 'code');
  assert.equal(full.citations[3].sectionHeading, 'Section Two');

  // Test budget truncation preserves offset invariant
  const tightBudget = estimateTokens(full.citations[0].text) + estimateTokens(full.citations[1].text) + 1;
  const trimmed = buildCitationsAndBudget(md, { sourceUrl: 'https://example.com/doc', maxTokens: tightBudget });
  assert.equal(trimmed.truncated, true);
  assert.ok(trimmed.citations.length < full.citations.length);
  for (const c of trimmed.citations) {
    assert.equal(trimmed.markdown.slice(c.startChar, c.endChar), c.text, `Truncated offset mismatch for ${c.id}`);
  }
});

test('extractPage handles mock HTTP HTML server cleanly (and blocks unsafe redirects)', async () => {
  const { server, baseUrl } = await startMockServer((req, res) => {
    if (req.url === '/redirect-ssrf') {
      res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><html><head>
      <title>Mock Page</title>
      <meta property="og:title" content="Mock OG" />
      <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebPage","name":"Mock"}</script>
    </head><body>
      <nav>Skip Nav</nav>
      <main>
        <h1>Mock Extraction</h1>
        <p>Clean body text with <a href="https://apify.com/?utm_source=agent">Apify</a>.</p>
      </main>
      <footer>Skip Footer</footer>
    </body></html>`);
  });

  try {
    const res = await extractPage(`${baseUrl}/article`, { allowLoopback: true });
    assert.equal(res.status, 200);
    assert.equal(res.title, 'Mock Page');
    assert.equal(res.metadata.openGraph.title, 'Mock OG');
    assert.equal(res.metadata.jsonLd.count, 1);
    assert.match(res.markdown, /# Mock Extraction/);
    assert.doesNotMatch(res.markdown, /Skip Nav/);
    assert.doesNotMatch(res.markdown, /Skip Footer/);
    assert.equal(res.outboundLinks[0].url, 'https://apify.com/');
    assert.ok(res.citations.length >= 2);
    for (const c of res.citations) {
      assert.equal(res.markdown.slice(c.startChar, c.endChar), c.text);
    }

    // Even if initial host were public, redirecting to 169.254.169.254 must fail when allowLoopback=false
    await assert.rejects(() => extractPage(`${baseUrl}/redirect-ssrf`, { allowLoopback: false }), /SSRF blocked/i);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('LIVE integration + Apify Dataset output: extracts https://shah-limon.github.io/devcrypto-hub/ and https://ourano.us/mcp', async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'apify-web-to-md-test-'));
  try {
    const out = await runActor([
      '--urls',
      'https://shah-limon.github.io/devcrypto-hub/,https://ourano.us/mcp',
      '--out',
      tmpDir,
      '--concurrency',
      '2',
      '--timeout',
      '15000',
    ]);

    assert.equal(out.results.length, 2);
    assert.equal(out.summary.extractedCount, 2);
    assert.equal(out.summary.succeededCount, 2);
    assert.equal(out.summary.failedCount, 0);
    assert.equal(out.summary.ppeBilling.events['page-extracted'].count, 2);
    assert.equal(out.summary.ppeBilling.estimatedTotalUsd, 0.02);

    const byUrl = new Map(out.results.map((r) => [r.inputUrl, r]));
    const devHub = byUrl.get('https://shah-limon.github.io/devcrypto-hub/');
    const ourano = byUrl.get('https://ourano.us/mcp');

    // Verify HTML page extraction
    assert.ok(devHub, 'devcrypto-hub result must exist');
    assert.equal(devHub.status, 200);
    assert.equal(devHub.contentType, 'text/html');
    assert.match(devHub.title || '', /DevCrypto/i);
    assert.ok(devHub.markdown.length > 300, 'Expected substantial clean markdown from devcrypto-hub');
    assert.ok(devHub.tokenEstimate > 50, 'Expected non-zero token estimate');
    assert.ok(devHub.citations.length >= 5, 'Expected multiple citation anchors');
    assert.ok(devHub.metadata.openGraph.title, 'Expected OpenGraph metadata');
    assert.equal(devHub.canonicalUrl, 'https://shah-limon.github.io/devcrypto-hub/');
    assert.ok(devHub.outboundLinks.length >= 3, 'Expected canonical outbound links');
    for (const c of devHub.citations) {
      assert.equal(devHub.markdown.slice(c.startChar, c.endChar), c.text, `devcrypto-hub offset mismatch on ${c.id}`);
    }

    // Verify JSON MCP endpoint extraction
    assert.ok(ourano, 'ourano.us/mcp result must exist');
    assert.equal(ourano.status, 200);
    assert.equal(ourano.contentType, 'application/json');
    assert.ok(ourano.markdown.length > 200, 'Expected rich markdown representation of ourano.us/mcp');
    assert.match(ourano.markdown, /## Tools/);
    assert.ok(ourano.tokenEstimate > 50);
    assert.ok(ourano.citations.length >= 3);
    assert.ok(ourano.outboundLinks.length >= 1);
    for (const c of ourano.citations) {
      assert.equal(ourano.markdown.slice(c.startChar, c.endChar), c.text, `ourano.us/mcp offset mismatch on ${c.id}`);
    }

    // Verify Apify Dataset & KV Store files written cleanly
    const datasetDir = path.join(tmpDir, 'datasets', 'default');
    const files = (await readdir(datasetDir)).sort();
    assert.deepEqual(files, ['000000001.json', '000000002.json']);
    for (const f of files) {
      const parsed = JSON.parse(await readFile(path.join(datasetDir, f), 'utf8'));
      assert.equal(typeof parsed.markdown, 'string');
      assert.ok(Array.isArray(parsed.citations));
      assert.ok(parsed.tokenEstimate > 0);
    }

    const kvOutput = JSON.parse(
      await readFile(path.join(tmpDir, 'key_value_stores', 'default', 'OUTPUT.json'), 'utf8'),
    );
    assert.equal(kvOutput.succeededCount, 2);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});
