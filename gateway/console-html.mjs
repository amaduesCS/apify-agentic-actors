import { PRICING, X402_CONFIG } from './openapi.mjs';

export function renderConsoleHtml({ freeLimitPerHour = 12 } = {}) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Enterprise Agentic Audit, Extraction, DeFi Risk &amp; MCP Gateway v2.1</title>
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
    .wrap { max-width: 1180px; margin: 0 auto; padding: 26px 20px 60px; }
    header {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
      gap: 16px; padding-bottom: 18px; border-bottom: 1px solid var(--border);
    }
    h1 { margin: 0 0 6px; font-size: 1.6rem; letter-spacing: -0.02em; }
    .sub { color: var(--muted); margin: 0; max-width: 720px; font-size: 0.93rem; }
    .links { display: flex; flex-wrap: wrap; gap: 8px; }
    .btn-link {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 8px 12px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--panel); color: var(--text); text-decoration: none;
      font-size: 0.83rem; font-weight: 600;
    }
    .btn-link:hover { border-color: var(--accent); color: var(--accent); }
    .pills { display: flex; flex-wrap: wrap; gap: 8px; margin: 16px 0 20px; }
    .pill {
      padding: 5px 10px; border-radius: 999px; font-size: 0.78rem;
      background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35); color: #bae6fd;
    }
    .pill.green {
      background: rgba(52, 211, 153, 0.12); border-color: rgba(52, 211, 153, 0.35); color: #a7f3d0;
    }
    .grid { display: grid; grid-template-columns: 1.08fr 1fr; gap: 20px; }
    @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
    .card {
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 18px;
    }
    .tabs { display: grid; grid-template-columns: repeat(3, 1fr); gap: 7px; margin-bottom: 14px; }
    @media (max-width: 720px) { .tabs { grid-template-columns: repeat(2, 1fr); } }
    @media (max-width: 500px) { .tabs { grid-template-columns: 1fr; } }
    .tab {
      cursor: pointer; padding: 9px 11px; border-radius: 9px; border: 1px solid var(--border);
      background: var(--panel-alt); color: var(--muted); font-weight: 600;
      font-size: 0.8rem; text-align: left;
    }
    .tab.active { border-color: var(--accent); color: var(--text); background: rgba(56, 189, 248, 0.15); }
    .tab small { display: block; font-weight: 400; color: var(--muted); margin-top: 2px; font-family: var(--mono); font-size: 0.7rem; }
    label { display: block; font-size: 0.8rem; color: var(--muted); margin: 11px 0 4px; font-weight: 600; }
    input, select, textarea {
      width: 100%; padding: 9px 11px; border-radius: 8px;
      border: 1px solid var(--border); background: #0c1326; color: var(--text);
      font-family: var(--mono); font-size: 0.82rem;
    }
    textarea { min-height: 110px; resize: vertical; }
    input:focus, select:focus, textarea:focus { outline: none; border-color: var(--accent); }
    .row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .run-btn {
      margin-top: 14px; width: 100%; padding: 11px 16px; border: 0; border-radius: 10px;
      background: linear-gradient(135deg, #0284c7, #2563eb); color: #fff;
      font-weight: 700; font-size: 0.92rem; cursor: pointer;
    }
    .run-btn:disabled { opacity: 0.6; cursor: wait; }
    .kpi-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 12px; }
    .kpi { background: #0c1326; border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; }
    .kpi .k { font-size: 0.7rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi .v { font-size: 1.18rem; font-weight: 800; font-family: var(--mono); margin-top: 2px; }
    pre {
      margin: 0; padding: 13px; border-radius: 10px; background: #070b16;
      border: 1px solid var(--border); overflow: auto; max-height: 460px;
      font-family: var(--mono); font-size: 0.76rem; color: #dbeafe;
    }
    .curl-box { margin-top: 12px; }
    .curl-box pre { max-height: 115px; color: #a7f3d0; font-size: 0.73rem; }
    .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; margin-top: 18px; }
    .meta-card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px; font-size: 0.83rem; }
    .meta-card h3 { margin: 0 0 6px; font-size: 0.9rem; color: #bae6fd; }
    code { font-family: var(--mono); font-size: 0.78rem; color: #93c5fd; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Agentic Audit API Gateway v2.1</h1>
        <p class="sub">
          8-Endpoint Enterprise REST API + Streamable-HTTP MCP Server (<code>POST /mcp</code>) wrapping
          5 Apify Pay-Per-Event Actors, DeFi Protocol TVL/Hack Risk Monitoring, Zero-Log SecretShield Redaction,
          MCP001–MCP011 SARIF Auditing, and Base ERC-8021 Builder Code Attribution.
        </p>
      </div>
      <div class="links">
        <a id="link-openapi" class="btn-link" href="/openapi.json" target="_blank" rel="noopener">OpenAPI 3.1</a>
        <a id="link-mcp" class="btn-link" href="/mcp" target="_blank" rel="noopener">MCP Manifest</a>
        <a id="link-health" class="btn-link" href="/health" target="_blank" rel="noopener">Health JSON</a>
        <a class="btn-link" href="https://github.com/Shah-Limon/apify-agentic-actors" target="_blank" rel="noopener">GitHub Repo</a>
      </div>
    </header>

    <div class="pills">
      <span class="pill green">Free Demo: ${freeLimitPerHour} req/hr per IP</span>
      <span class="pill">Markdown: $${PRICING.extractMarkdown.usd}</span>
      <span class="pill">DeFi Risk: $${PRICING.defiProtocol.usd}</span>
      <span class="pill">MCP Hygiene: $${PRICING.mcpHygiene.usd}</span>
      <span class="pill">Agentic Web: $${PRICING.agenticWeb.usd}</span>
      <span class="pill">EVM Surface: $${PRICING.evmSurface.usd}</span>
      <span class="pill">MCP Config SARIF: $${PRICING.auditMcpConfig.usd}</span>
      <span class="pill">Zero-Log Redact: $${PRICING.redactSecrets.usd}</span>
      <span class="pill">ERC-8021: $${PRICING.erc8021Codec.usd}</span>
    </div>

    <div class="grid">
      <div class="card">
        <div class="tabs">
          <button class="tab active" data-tab="defi-protocol" type="button">
            1. DeFi Protocol Risk (Actor #5)
            <small>POST /v1/audit/defi-protocol</small>
          </button>
          <button class="tab" data-tab="extract-markdown" type="button">
            2. Web-to-Agent Markdown (Actor #4)
            <small>POST /v1/extract/markdown</small>
          </button>
          <button class="tab" data-tab="redact-secrets" type="button">
            3. Zero-Log Secret Redactor
            <small>POST /v1/redact/secrets</small>
          </button>
          <button class="tab" data-tab="audit-mcp-config" type="button">
            4. CI/CD MCP Config SARIF
            <small>POST /v1/audit/mcp-config</small>
          </button>
          <button class="tab" data-tab="erc8021-codec" type="button">
            5. Base ERC-8021 Builder Codec
            <small>POST /v1/erc8021/codec</small>
          </button>
          <button class="tab" data-tab="agentic-web" type="button">
            6. Agentic Web Auditor (Actor #1)
            <small>POST /v1/audit/agentic-web</small>
          </button>
          <button class="tab" data-tab="evm-surface" type="button">
            7. EVM Contract Surface (Actor #2)
            <small>POST /v1/audit/evm-surface</small>
          </button>
          <button class="tab" data-tab="mcp-hygiene" type="button">
            8. GitHub / MCP Hygiene (Actor #3)
            <small>POST /v1/audit/mcp-hygiene</small>
          </button>
          <button class="tab" data-tab="mcp-rpc" type="button">
            9. Streamable-HTTP MCP (8 Tools)
            <small>POST /mcp (JSON-RPC 2.0)</small>
          </button>
        </div>

        <form id="audit-form">
          <div id="fields-defi-protocol">
            <div class="row">
              <div>
                <label for="defi-slug">DeFiLlama Protocol Slug</label>
                <input id="defi-slug" type="text" value="aave" placeholder="aave, uniswap, lido, curve-dex" />
              </div>
              <div>
                <label for="defi-evm">On-Chain EVM Proxy/Owner Check</label>
                <select id="defi-evm">
                  <option value="true" selected>true (DeFiLlama + EVM RPC)</option>
                  <option value="false">false (DeFiLlama only)</option>
                </select>
              </div>
            </div>
            <div class="row">
              <div>
                <label for="defi-addr">Optional Override Contract (0x...)</label>
                <input id="defi-addr" type="text" placeholder="Auto-uses protocol token address if empty" />
              </div>
              <div>
                <label for="defi-chain">Optional Override Chain</label>
                <select id="defi-chain">
                  <option value="" selected>auto (from DeFiLlama)</option>
                  <option value="ethereum">ethereum</option>
                  <option value="base">base</option>
                  <option value="arbitrum">arbitrum</option>
                  <option value="bsc">bsc</option>
                  <option value="optimism">optimism</option>
                  <option value="polygon">polygon</option>
                </select>
              </div>
            </div>
          </div>

          <div id="fields-extract-markdown" style="display:none">
            <label for="md-url">Public URL to Convert into LLM Markdown + Citations</label>
            <input id="md-url" type="text" value="https://shah-limon.github.io/devcrypto-hub/" />
            <div class="row">
              <div>
                <label for="md-tokens">Max Tokens (0 = unlimited)</label>
                <input id="md-tokens" type="number" min="0" max="200000" value="8000" />
              </div>
              <div>
                <label for="md-strip">Strip Boilerplate (&lt;nav&gt;/&lt;footer&gt;)</label>
                <select id="md-strip">
                  <option value="true" selected>true</option>
                  <option value="false">false</option>
                </select>
              </div>
            </div>
          </div>

          <div id="fields-redact-secrets" style="display:none">
            <label for="sec-text">Text / Logs to Redact (Zero-Log: Never Stored)</label>
            <textarea id="sec-text">Deploy notice: contact ops@example.com from 10.0.4.22 or call (415) 555-0199</textarea>
            <div class="row">
              <div>
                <label for="sec-sev">Severity Threshold</label>
                <select id="sec-sev">
                  <option value="Medium" selected>Medium (All 12 rules)</option>
                  <option value="High">High + Critical</option>
                  <option value="Critical">Critical Only</option>
                </select>
              </div>
              <div>
                <label for="sec-pii">Include PII (Email/Phone/Private IP)</label>
                <select id="sec-pii">
                  <option value="true" selected>true</option>
                  <option value="false">false</option>
                </select>
              </div>
            </div>
          </div>

          <div id="fields-audit-mcp-config" style="display:none">
            <div class="row">
              <div>
                <label for="cfg-filename">Virtual Filename</label>
                <input id="cfg-filename" type="text" value=".cursor/mcp.json" />
              </div>
              <div>
                <label for="cfg-sarif">Include SARIF 2.1.0</label>
                <select id="cfg-sarif">
                  <option value="true" selected>true</option>
                  <option value="false">false</option>
                </select>
              </div>
            </div>
            <label for="cfg-content">mcp.json or SKILL.md Content</label>
            <textarea id="cfg-content">{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]
    }
  }
}</textarea>
          </div>

          <div id="fields-erc8021-codec" style="display:none">
            <div class="row">
              <div>
                <label for="erc-action">Codec Action</label>
                <select id="erc-action">
                  <option value="encode" selected>encode</option>
                  <option value="decode">decode</option>
                  <option value="append">append</option>
                  <option value="strip">strip</option>
                </select>
              </div>
              <div>
                <label for="erc-codes">Builder Codes (comma-separated)</label>
                <input id="erc-codes" type="text" value="bc_base8021" />
              </div>
            </div>
            <label for="erc-calldata">Optional Calldata Hex (for decode / append / strip)</label>
            <input id="erc-calldata" type="text" placeholder="0x... (optional for encode)" />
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

          <div id="fields-mcp-hygiene" style="display:none">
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

          <div id="fields-mcp-rpc" style="display:none">
            <label for="rpc-method">JSON-RPC 2.0 Method</label>
            <select id="rpc-method">
              <option value="tools/list" selected>tools/list (Free — Lists All 8 MCP Tools)</option>
              <option value="initialize">initialize (Negotiate Protocol 2025-06-18)</option>
              <option value="tools/call">tools/call (Invoke audit_defi_protocol on aave)</option>
            </select>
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

          <button id="run-btn" class="run-btn" type="submit">Run Live Request</button>
        </form>

        <div class="curl-box">
          <label>Generated cURL Command</label>
          <pre id="curl-preview"></pre>
        </div>
      </div>

      <div class="card">
        <div class="kpi-row">
          <div class="kpi"><div class="k">Metric / Score</div><div class="v" id="kpi-score">--</div></div>
          <div class="kpi"><div class="k">Status / Grade</div><div class="v" id="kpi-grade">--</div></div>
          <div class="kpi"><div class="k">Latency</div><div class="v" id="kpi-ms">--</div></div>
        </div>
        <pre id="result-json">{ "hint": "Click 'Run Live Request' to test any of the 8 Enterprise API endpoints or the live 8-tool Streamable-HTTP MCP Server." }</pre>
      </div>
    </div>

    <div class="meta-grid">
      <div class="meta-card">
        <h3>Streamable-HTTP MCP Endpoint</h3>
        Point Claude Desktop, Cursor, or Codex directly to <code>https://ourano.us/mcp?app=auditapi&amp;p=/mcp</code> for instant access to all 8 tools.
      </div>
      <div class="meta-card">
        <h3>Zero-KYC x402 USDC Rails</h3>
        Base Mainnet USDC: <code>${X402_CONFIG.baseRecipient}</code><br />
        Solana Mainnet USDC: <code>${X402_CONFIG.solanaRecipient}</code>
      </div>
      <div class="meta-card">
        <h3>5 Apify PPE Actors + RapidAPI</h3>
        Import <code>/openapi.json</code> into RapidAPI Studio or batch-run all 5 zero-browser Node 22 Actors on Apify Store (PayPal / Wise / SWIFT payouts).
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
      document.getElementById('link-mcp').href = apiUrl('/mcp');
      document.getElementById('link-health').href = apiUrl('/health');

      let activeTab = 'defi-protocol';
      const tabs = document.querySelectorAll('.tab');
      const panels = {
        'defi-protocol': document.getElementById('fields-defi-protocol'),
        'extract-markdown': document.getElementById('fields-extract-markdown'),
        'redact-secrets': document.getElementById('fields-redact-secrets'),
        'audit-mcp-config': document.getElementById('fields-audit-mcp-config'),
        'erc8021-codec': document.getElementById('fields-erc8021-codec'),
        'agentic-web': document.getElementById('fields-agentic-web'),
        'evm-surface': document.getElementById('fields-evm-surface'),
        'mcp-hygiene': document.getElementById('fields-mcp-hygiene'),
        'mcp-rpc': document.getElementById('fields-mcp-rpc'),
      };

      function getRequestSpec() {
        if (activeTab === 'defi-protocol') {
          const body = {
            slug: document.getElementById('defi-slug').value.trim(),
            checkOnChainContract: document.getElementById('defi-evm').value === 'true',
          };
          const addr = document.getElementById('defi-addr').value.trim();
          const chain = document.getElementById('defi-chain').value;
          if (addr) body.contractAddress = addr;
          if (chain) body.contractChain = chain;
          return { path: '/v1/audit/defi-protocol', body };
        }
        if (activeTab === 'extract-markdown') {
          return {
            path: '/v1/extract/markdown',
            body: {
              url: document.getElementById('md-url').value.trim(),
              maxTokens: Number(document.getElementById('md-tokens').value) || 0,
              stripBoilerplate: document.getElementById('md-strip').value === 'true',
            },
          };
        }
        if (activeTab === 'redact-secrets') {
          return {
            path: '/v1/redact/secrets',
            body: {
              text: document.getElementById('sec-text').value,
              severityThreshold: document.getElementById('sec-sev').value,
              includePii: document.getElementById('sec-pii').value === 'true',
            },
          };
        }
        if (activeTab === 'audit-mcp-config') {
          return {
            path: '/v1/audit/mcp-config',
            body: {
              filename: document.getElementById('cfg-filename').value.trim(),
              content: document.getElementById('cfg-content').value,
              includeSarif: document.getElementById('cfg-sarif').value === 'true',
            },
          };
        }
        if (activeTab === 'erc8021-codec') {
          const action = document.getElementById('erc-action').value;
          const codesRaw = document.getElementById('erc-codes').value.trim();
          const calldata = document.getElementById('erc-calldata').value.trim();
          const body = { action };
          if (codesRaw && (action === 'encode' || action === 'append')) {
            body.codes = codesRaw.split(',').map((s) => s.trim()).filter(Boolean);
          }
          if (calldata) body.calldata = calldata;
          return { path: '/v1/erc8021/codec', body };
        }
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
        if (activeTab === 'mcp-rpc') {
          const method = document.getElementById('rpc-method').value;
          if (method === 'initialize') {
            return {
              path: '/mcp',
              body: {
                jsonrpc: '2.0',
                id: 1,
                method: 'initialize',
                params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'console', version: '1.0' } },
              },
            };
          }
          if (method === 'tools/call') {
            return {
              path: '/mcp',
              body: {
                jsonrpc: '2.0',
                id: 2,
                method: 'tools/call',
                params: { name: 'audit_defi_protocol', arguments: { slug: 'aave' } },
              },
            };
          }
          return { path: '/mcp', body: { jsonrpc: '2.0', id: 1, method: 'tools/list' } };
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
        runBtn.textContent = 'Running live request...';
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
          let scoreText = 'HTTP ' + resp.status;
          let gradeText = 'HTTP ' + resp.status;
          if (r.protocolRiskScore !== undefined) { scoreText = r.protocolRiskScore + '/100'; gradeText = r.grade; }
          else if (r.trustScore !== undefined) { scoreText = r.trustScore + '/100'; gradeText = r.grade; }
          else if (r.hygieneScore !== undefined) { scoreText = r.hygieneScore + '/100'; gradeText = r.grade; }
          else if (r.agentReadinessScore !== undefined) { scoreText = r.agentReadinessScore + '/100'; gradeText = r.grade; }
          else if (r.surfaceRiskScore !== undefined) { scoreText = r.surfaceRiskScore + '/100'; gradeText = r.riskLevel; }
          else if (r.tokenEstimate !== undefined) { scoreText = r.tokenEstimate + ' tok'; gradeText = (r.citationCount || 0) + ' cites'; }
          else if (r.findingsCount !== undefined) { scoreText = r.findingsCount + ' redacted'; gradeText = 'ZERO-LOG'; }
          else if (r.suffixHex || r.valid !== undefined) { scoreText = r.schemaHex || (r.valid ? 'VALID' : 'NONE'); gradeText = r.action || 'ERC-8021'; }
          else if (Array.isArray(r.tools)) { scoreText = r.tools.length + ' tools'; gradeText = 'MCP 2.0'; }
          document.getElementById('kpi-score').textContent = scoreText;
          document.getElementById('kpi-grade').textContent = String(gradeText);
          outEl.textContent = JSON.stringify(data, null, 2);
        } catch (err) {
          outEl.textContent = JSON.stringify({ ok: false, error: String(err) }, null, 2);
        } finally {
          runBtn.disabled = false;
          runBtn.textContent = 'Run Live Request';
        }
      });
    })();
  </script>
</body>
</html>`;
}
