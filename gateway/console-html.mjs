import { PRICING, X402_CONFIG } from './openapi.mjs';

export function renderConsoleHtml({ freeLimitPerHour = 12 } = {}) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Agentic Audit API — Try-It Console & OpenAPI 3.1 Gateway</title>
  <style>
    :root {
      --bg: #0b1020;
      --panel: #121a30;
      --panel-alt: #182341;
      --border: #26355d;
      --text: #e6edf7;
      --muted: #93a4c7;
      --accent: #38bdf8;
      --green: #34d399;
      --amber: #fbbf24;
      --red: #f87171;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      background: radial-gradient(circle at top right, #162347 0%, var(--bg) 52%);
      color: var(--text);
      line-height: 1.5;
    }
    .wrap { max-width: 1100px; margin: 0 auto; padding: 28px 20px 60px; }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--border);
    }
    h1 { margin: 0 0 6px; font-size: 1.65rem; letter-spacing: -0.02em; }
    .sub { color: var(--muted); margin: 0; max-width: 680px; font-size: 0.95rem; }
    .links { display: flex; flex-wrap: wrap; gap: 10px; }
    .btn-link {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 8px 13px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--panel); color: var(--text); text-decoration: none;
      font-size: 0.85rem; font-weight: 600;
    }
    .btn-link:hover { border-color: var(--accent); color: var(--accent); }
    .pills { display: flex; flex-wrap: wrap; gap: 10px; margin: 18px 0 22px; }
    .pill {
      padding: 6px 11px; border-radius: 999px; font-size: 0.8rem;
      background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35);
      color: #bae6fd;
    }
    .pill.green {
      background: rgba(52, 211, 153, 0.12); border-color: rgba(52, 211, 153, 0.35); color: #a7f3d0;
    }
    .grid { display: grid; grid-template-columns: 1.05fr 1fr; gap: 20px; }
    @media (max-width: 860px) { .grid { grid-template-columns: 1fr; } }
    .card {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 14px; padding: 18px;
    }
    .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
    .tab {
      flex: 1 1 140px; cursor: pointer; padding: 10px 12px;
      border-radius: 10px; border: 1px solid var(--border);
      background: var(--panel-alt); color: var(--muted); font-weight: 600;
      font-size: 0.84rem; text-align: left;
    }
    .tab.active { border-color: var(--accent); color: var(--text); background: rgba(56, 189, 248, 0.14); }
    .tab small { display: block; font-weight: 400; color: var(--muted); margin-top: 2px; font-family: var(--mono); font-size: 0.72rem; }
    label { display: block; font-size: 0.82rem; color: var(--muted); margin: 12px 0 5px; font-weight: 600; }
    input, select {
      width: 100%; padding: 10px 12px; border-radius: 9px;
      border: 1px solid var(--border); background: #0c1326; color: var(--text);
      font-family: var(--mono); font-size: 0.86rem;
    }
    input:focus, select:focus { outline: none; border-color: var(--accent); }
    .row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .run-btn {
      margin-top: 16px; width: 100%; padding: 11px 16px; border: 0; border-radius: 10px;
      background: linear-gradient(135deg, #0284c7, #2563eb); color: #fff;
      font-weight: 700; font-size: 0.94rem; cursor: pointer;
    }
    .run-btn:disabled { opacity: 0.6; cursor: wait; }
    .kpi-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 12px; }
    .kpi {
      background: #0c1326; border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px;
    }
    .kpi .k { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi .v { font-size: 1.25rem; font-weight: 800; font-family: var(--mono); margin-top: 2px; }
    pre {
      margin: 0; padding: 14px; border-radius: 10px; background: #070b16;
      border: 1px solid var(--border); overflow: auto; max-height: 440px;
      font-family: var(--mono); font-size: 0.78rem; color: #dbeafe;
    }
    .curl-box { margin-top: 14px; }
    .curl-box pre { max-height: 120px; color: #a7f3d0; font-size: 0.75rem; }
    .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; margin-top: 20px; }
    .meta-card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px; font-size: 0.84rem; }
    .meta-card h3 { margin: 0 0 6px; font-size: 0.92rem; color: #bae6fd; }
    code { font-family: var(--mono); font-size: 0.8rem; color: #93c5fd; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Agentic Audit API Gateway</h1>
        <p class="sub">
          Live defensive REST, RapidAPI &amp; x402 USDC gateway wrapping our 3 Apify Pay-Per-Event Actors:
          Agentic Web / MCP Readiness, Multi-Chain EVM Surface Scanner, and GitHub / SKILL.md Hygiene Auditor.
        </p>
      </div>
      <div class="links">
        <a id="link-openapi" class="btn-link" href="/openapi.json" target="_blank" rel="noopener">OpenAPI 3.1 Spec</a>
        <a id="link-health" class="btn-link" href="/health" target="_blank" rel="noopener">Health JSON</a>
        <a class="btn-link" href="https://github.com/Shah-Limon/apify-agentic-actors" target="_blank" rel="noopener">GitHub Repo</a>
      </div>
    </header>

    <div class="pills">
      <span class="pill green">Free Demo Tier: ${freeLimitPerHour} req/hr per IP</span>
      <span class="pill">Agentic Web: $${PRICING.agenticWeb.usd}/call</span>
      <span class="pill">EVM Surface: $${PRICING.evmSurface.usd}/call</span>
      <span class="pill">MCP Hygiene: $${PRICING.mcpHygiene.usd}/call</span>
      <span class="pill">RapidAPI + x402 (Base/Solana USDC)</span>
    </div>

    <div class="grid">
      <div class="card">
        <div class="tabs">
          <button class="tab active" data-tab="mcp-hygiene" type="button">
            3. MCP &amp; Repo Hygiene
            <small>POST /v1/audit/mcp-hygiene</small>
          </button>
          <button class="tab" data-tab="agentic-web" type="button">
            1. Agentic Web &amp; MCP
            <small>POST /v1/audit/agentic-web</small>
          </button>
          <button class="tab" data-tab="evm-surface" type="button">
            2. EVM Contract Surface
            <small>POST /v1/audit/evm-surface</small>
          </button>
        </div>

        <form id="audit-form">
          <div id="fields-mcp-hygiene">
            <label for="mcp-url">Public GitHub Repo or SKILL.md / mcp.json URL</label>
            <input id="mcp-url" type="text" value="https://github.com/Shah-Limon/vscode-secret-shield" />
            <div class="row">
              <div>
                <label for="mcp-maxfiles">Max Files Scanned</label>
                <input id="mcp-maxfiles" type="number" min="5" max="40" value="20" />
              </div>
              <div>
                <label for="mcp-pii">Include PII (Email/Phone/IP)</label>
                <select id="mcp-pii">
                  <option value="false" selected>false (Secrets Only)</option>
                  <option value="true">true (Include PII)</option>
                </select>
              </div>
            </div>
          </div>

          <div id="fields-agentic-web" style="display:none">
            <label for="web-url">Target Website or MCP Endpoint URL</label>
            <input id="web-url" type="text" value="https://ourano.us/mcp" />
            <div class="row">
              <div>
                <label for="web-x402">Check x402 Headers</label>
                <select id="web-x402">
                  <option value="true" selected>true</option>
                  <option value="false">false</option>
                </select>
              </div>
              <div>
                <label for="web-subpath">Probe Subpath Manifests</label>
                <select id="web-subpath">
                  <option value="true" selected>true</option>
                  <option value="false">false</option>
                </select>
              </div>
            </div>
          </div>

          <div id="fields-evm-surface" style="display:none">
            <div class="row">
              <div>
                <label for="evm-chain">EVM Chain</label>
                <select id="evm-chain">
                  <option value="bsc-testnet" selected>bsc-testnet (97)</option>
                  <option value="ethereum">ethereum (1)</option>
                  <option value="base">base (8453)</option>
                  <option value="arbitrum">arbitrum (42161)</option>
                  <option value="bsc">bsc (56)</option>
                  <option value="optimism">optimism (10)</option>
                  <option value="polygon">polygon (137)</option>
                </select>
              </div>
              <div>
                <label for="evm-erc20">Probe ERC-20 &amp; owner()</label>
                <select id="evm-erc20">
                  <option value="true" selected>true</option>
                  <option value="false">false</option>
                </select>
              </div>
            </div>
            <label for="evm-address">Contract Address (0x...)</label>
            <input id="evm-address" type="text" value="0xbD875FBC6048461f703691793049Da082CeF9e78" />
          </div>

          <div class="row">
            <div>
              <label for="opt-apikey">Optional X-API-Key</label>
              <input id="opt-apikey" type="text" placeholder="Leave blank for free demo tier" />
            </div>
            <div>
              <label for="opt-x402tx">Optional X-PAYMENT-TX (x402 USDC)</label>
              <input id="opt-x402tx" type="text" placeholder="Base 0x... or Solana sig" />
            </div>
          </div>

          <button id="run-btn" class="run-btn" type="submit">Run Live Audit</button>
        </form>

        <div class="curl-box">
          <label>Generated cURL Command</label>
          <pre id="curl-preview"></pre>
        </div>
      </div>

      <div class="card">
        <div class="kpi-row">
          <div class="kpi"><div class="k">Score</div><div class="v" id="kpi-score">--</div></div>
          <div class="kpi"><div class="k">Grade / Risk</div><div class="v" id="kpi-grade">--</div></div>
          <div class="kpi"><div class="k">Latency</div><div class="v" id="kpi-ms">--</div></div>
        </div>
        <pre id="result-json">{ "hint": "Click 'Run Live Audit' to test any of the 3 Apify Actor endpoints right now." }</pre>
      </div>
    </div>

    <div class="meta-grid">
      <div class="meta-card">
        <h3>1-Click RapidAPI Import</h3>
        Import <code>/openapi.json</code> into RapidAPI Studio to publish monetized Free / Pro / Ultra SaaS plans with PayPal / Payoneer creator payouts.
      </div>
      <div class="meta-card">
        <h3>Zero-KYC x402 USDC Rails</h3>
        Base Mainnet USDC: <code>${X402_CONFIG.baseRecipient}</code><br />
        Solana Mainnet USDC: <code>${X402_CONFIG.solanaRecipient}</code>
      </div>
      <div class="meta-card">
        <h3>Apify Store Batch Actors</h3>
        Need 10,000+ domains, contracts, or GitHub repos in one batch? Run our Pay-Per-Event Apify Actors directly on Apify Cloud or via Apify MCP Server.
      </div>
    </div>
  </div>

  <script>
    (function () {
      const qs = new URLSearchParams(window.location.search);
      const isOuranoProxy = window.location.pathname === '/mcp' && qs.get('app') === 'auditapi';
      function apiUrl(path) {
        return isOuranoProxy ? '/mcp?app=auditapi&p=' + encodeURIComponent(path) : path;
      }
      document.getElementById('link-openapi').href = apiUrl('/openapi.json');
      document.getElementById('link-health').href = apiUrl('/health');

      let activeTab = 'mcp-hygiene';
      const tabs = document.querySelectorAll('.tab');
      const panels = {
        'mcp-hygiene': document.getElementById('fields-mcp-hygiene'),
        'agentic-web': document.getElementById('fields-agentic-web'),
        'evm-surface': document.getElementById('fields-evm-surface'),
      };

      function getRequestSpec() {
        if (activeTab === 'agentic-web') {
          return {
            path: '/v1/audit/agentic-web',
            body: {
              url: document.getElementById('web-url').value.trim(),
              checkX402: document.getElementById('web-x402').value === 'true',
              probeSubpath: document.getElementById('web-subpath').value === 'true',
            },
          };
        }
        if (activeTab === 'evm-surface') {
          return {
            path: '/v1/audit/evm-surface',
            body: {
              chain: document.getElementById('evm-chain').value,
              address: document.getElementById('evm-address').value.trim(),
              probeErc20: document.getElementById('evm-erc20').value === 'true',
            },
          };
        }
        return {
          path: '/v1/audit/mcp-hygiene',
          body: {
            url: document.getElementById('mcp-url').value.trim(),
            maxFilesPerRepo: Number(document.getElementById('mcp-maxfiles').value) || 20,
            includePii: document.getElementById('mcp-pii').value === 'true',
          },
        };
      }

      function updateCurl() {
        const spec = getRequestSpec();
        const fullUrl = window.location.origin + apiUrl(spec.path);
        const apiKey = document.getElementById('opt-apikey').value.trim();
        const tx = document.getElementById('opt-x402tx').value.trim();
        let hdrs = " -H 'Content-Type: application/json'";
        if (apiKey) hdrs += " -H 'X-API-Key: " + apiKey + "'";
        if (tx) hdrs += " -H 'X-PAYMENT-TX: " + tx + "'";
        document.getElementById('curl-preview').textContent =
          "curl -X POST '" + fullUrl + "'" + hdrs + " -d '" + JSON.stringify(spec.body) + "'";
      }

      tabs.forEach((btn) => {
        btn.addEventListener('click', () => {
          activeTab = btn.dataset.tab;
          tabs.forEach((b) => b.classList.toggle('active', b === btn));
          Object.entries(panels).forEach(([k, el]) => { el.style.display = k === activeTab ? '' : 'none'; });
          updateCurl();
        });
      });

      document.getElementById('audit-form').addEventListener('input', updateCurl);
      updateCurl();

      document.getElementById('audit-form').addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const runBtn = document.getElementById('run-btn');
        const outEl = document.getElementById('result-json');
        const spec = getRequestSpec();
        const headers = { 'Content-Type': 'application/json' };
        const apiKey = document.getElementById('opt-apikey').value.trim();
        const tx = document.getElementById('opt-x402tx').value.trim();
        if (apiKey) headers['X-API-Key'] = apiKey;
        if (tx) headers['X-PAYMENT-TX'] = tx;

        runBtn.disabled = true;
        runBtn.textContent = 'Running live audit...';
        outEl.textContent = '{ "status": "running", "endpoint": "' + spec.path + '" }';
        const t0 = performance.now();
        try {
          const resp = await fetch(apiUrl(spec.path), {
            method: 'POST',
            headers,
            body: JSON.stringify(spec.body),
          });
          const data = await resp.json();
          const dt = Math.round(performance.now() - t0);
          document.getElementById('kpi-ms').textContent = dt + ' ms';
          const r = data.result || {};
          const score = r.hygieneScore ?? r.agentReadinessScore ?? r.surfaceRiskScore;
          const grade = r.grade || r.riskLevel || ('HTTP ' + resp.status);
          document.getElementById('kpi-score').textContent = score !== undefined ? String(score) + '/100' : 'HTTP ' + resp.status;
          document.getElementById('kpi-grade').textContent = String(grade);
          outEl.textContent = JSON.stringify(data, null, 2);
        } catch (err) {
          outEl.textContent = JSON.stringify({ ok: false, error: String(err) }, null, 2);
        } finally {
          runBtn.disabled = false;
          runBtn.textContent = 'Run Live Audit';
        }
      });
    })();
  </script>
</body>
</html>`;
}
