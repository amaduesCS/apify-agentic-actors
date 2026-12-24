export const PRICING = Object.freeze({
  agenticWeb: { usd: 0.005, microUsdc: 5000, eventName: 'domain-audited' },
  evmSurface: { usd: 0.004, microUsdc: 4000, eventName: 'contract-scanned' },
  mcpHygiene: { usd: 0.006, microUsdc: 6000, eventName: 'repo-audited' },
  redactSecrets: { usd: 0.002, microUsdc: 2000, eventName: 'text-redacted' },
  auditMcpConfig: { usd: 0.003, microUsdc: 3000, eventName: 'mcp-config-audited' },
  extractMarkdown: { usd: 0.01, microUsdc: 10000, eventName: 'page-extracted' },
  erc8021Codec: { usd: 0.001, microUsdc: 1000, eventName: 'erc8021-coded' },
  defiProtocol: { usd: 0.008, microUsdc: 8000, eventName: 'protocol-audited' },
});

export const X402_CONFIG = Object.freeze({
  baseRecipient: process.env.X402_BASE_RECIPIENT || '0x96c03B0B8525789a1e9aaf01D36aD99f1Fe3c50C',
  baseUsdcContract: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
  solanaRecipient: process.env.X402_SOLANA_RECIPIENT || 'AppuXWMLLywE5sUMuEc9eamrmCdyhrnjMmtDANvTmRJz',
  solanaUsdcMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
});

/**
 * Build a strictly valid OpenAPI 3.1.0 specification ready for 1-click RapidAPI Hub import.
 */
export function buildOpenApiSpec({
  serverUrl = 'https://ourano.us',
  publicProxyUrl = 'https://ourano.us/mcp?app=auditapi',
} = {}) {
  const cleanServerUrl = String(serverUrl || 'https://ourano.us').replace(/\/+$/, '');
  return {
    openapi: '3.1.0',
    info: {
      title: 'Enterprise Agentic Audit, Extraction, MCP Security & DeFi Risk API',
      version: '2.1.0',
      summary:
        '8-endpoint enterprise REST + Streamable-HTTP MCP Server wrapping 5 Apify Pay-Per-Event Actors + Zero-Log Secret Redactor, MCP Config SARIF Auditor & Base ERC-8021 Builder Code Codec.',
      description: [
        'Production zero-bloat REST API & Streamable-HTTP MCP Server (`POST /mcp`) exposing 8 defensive & agent-intelligence tools:',
        '1. **Agentic Web & MCP Readiness Auditor** (`POST /v1/audit/agentic-web`) — audits `/llms.txt`, `/.well-known/mcp.json`, A2A `agent.json`, Open Agentic Web manifests, `robots.txt` AI crawler rules, OpenAPI, JSON-LD, CORS, and x402 headers (`$0.005/call`).',
        '2. **Multi-Chain EVM Contract Surface Scanner** (`POST /v1/audit/evm-surface`) — read-only bytecode & storage scan for EIP-1967/1822/1167 proxies, `DELEGATECALL`/`SELFDESTRUCT` opcodes, ERC-20 metadata, and `owner()` across 7 EVM chains (`$0.004/call`).',
        '3. **GitHub / MCP Tool & Skill Hygiene Auditor** (`POST /v1/audit/mcp-hygiene`) — audits public GitHub repos, `SKILL.md`, `mcp.json`, and `package.json` for secrets, `curl|sh` unpinned scripts, shell/eval risks, permissions, and governance (`$0.006/call`).',
        '4. **Zero-Log Enterprise Secret & PII Redactor** (`POST /v1/redact/secrets`) — 12-rule SecretShield AI engine returning deterministic placeholder redaction without ever logging raw input (`$0.002/call`).',
        '5. **Instant CI/CD MCP Config & SKILL.md Auditor** (`POST /v1/audit/mcp-config`) — 11-rule `MCP001–MCP011` MCP Guard AI engine returning trustScore, grade, findings & SARIF 2.1.0 (`$0.003/call`).',
        '6. **Web-to-Agent Citation JSON & Structured Markdown Extractor** (`POST /v1/extract/markdown`) — Actor #4 zero-browser HTTP extractor converting any public URL into clean LLM-ready Markdown, character-offset Citation Anchors, OpenGraph/JSON-LD, outbound links & token estimates (`$0.010/call`).',
        '7. **Base ERC-8021 Builder Code Codec** (`POST /v1/erc8021/codec`) — Schema `0x00`/`0x01` calldata attribution encoder, backwards decoder, appender & stripper (`$0.001/call`).',
        '8. **DeFi Protocol Risk & TVL Hygiene Monitor** (`POST /v1/audit/defi-protocol`) — Actor #5 institutional DeFiLlama TVL/7d/30d/HHI/hacks/audits analyzer + optional live EVM RPC proxy/owner verification returning explainable `protocolRiskScore` (`0–100`, grade `A+`–`F`) (`$0.008/call`).',
        '9. **Streamable-HTTP MCP Server** (`POST /mcp`) — JSON-RPC 2.0 `initialize`, `tools/list`, `tools/call` exposing all 8 tools natively to Claude, Cursor, Codex & autonomous agents.',
        '',
        `Public HTTPS Try-It Console & Proxy: ${publicProxyUrl}`,
        `Public Streamable-HTTP MCP Endpoint: ${publicProxyUrl}&p=/mcp`,
        'Supports RapidAPI subscriptions (`X-RapidAPI-Key`), direct API keys (`X-API-Key`), zero-KYC x402 v2 dual-chain USDC micro-payments (`X-PAYMENT-TX` on Base Mainnet or Solana Mainnet), and a rate-limited free evaluation tier.',
      ].join('\n'),
      contact: {
        name: 'Shah-Limon Apify Agentic Suite',
        url: 'https://github.com/Shah-Limon/apify-agentic-actors',
      },
      license: {
        name: 'MIT',
        identifier: 'MIT',
      },
    },
    servers: [
      {
        url: cleanServerUrl,
        description:
          'Direct REST & MCP API Gateway (or via ourano.us proxy at https://ourano.us/mcp?app=auditapi&p=<path>)',
      },
    ],
    tags: [
      { name: 'System', description: 'Gateway health & OpenAPI discovery' },
      { name: 'MCP Server', description: 'Streamable-HTTP JSON-RPC 2.0 MCP Server (all 8 tools)' },
      { name: 'Agentic Web', description: 'AI Agent, llms.txt, MCP, Markdown extraction & x402 intelligence' },
      { name: 'AI Security', description: 'Zero-log secret redaction, MCP001–MCP011 config SARIF & repo supply-chain auditing' },
      { name: 'Web3 Security', description: 'Multi-chain EVM contract surface scanning, DeFi protocol TVL/hack risk monitoring & Base ERC-8021 codec' },
    ],
    components: {
      securitySchemes: {
        RapidAPIKey: {
          type: 'apiKey',
          in: 'header',
          name: 'X-RapidAPI-Key',
          description: 'RapidAPI subscription key (sent automatically by RapidAPI Hub).',
        },
        ApiKeyAuth: {
          type: 'apiKey',
          in: 'header',
          name: 'X-API-Key',
          description: 'Direct SaaS API key.',
        },
        X402PaymentTx: {
          type: 'apiKey',
          in: 'header',
          name: 'X-PAYMENT-TX',
          description: `Zero-KYC x402 USDC payment proof: Base Mainnet 0x tx hash to ${X402_CONFIG.baseRecipient} OR Solana Mainnet tx signature to ${X402_CONFIG.solanaRecipient}.`,
        },
      },
      schemas: {
        HealthResponse: {
          type: 'object',
          properties: {
            status: { type: 'string', example: 'ok' },
            service: { type: 'string', example: 'apify-agentic-audit-gateway' },
            version: { type: 'string', example: '2.1.0' },
            actors: { type: 'array', items: { type: 'string' } },
            endpoints: { type: 'array', items: { type: 'string' } },
            mcpTools: { type: 'array', items: { type: 'string' } },
            uptimeSec: { type: 'integer' },
            memoryMb: { type: 'number' },
          },
        },
        AgenticWebRequest: {
          type: 'object',
          required: ['url'],
          properties: {
            url: { type: 'string', format: 'uri', example: 'https://ourano.us/mcp' },
            checkX402: { type: 'boolean', default: true },
            probeSubpath: { type: 'boolean', default: true },
            requestTimeoutMs: { type: 'integer', minimum: 1000, maximum: 20000, default: 10000 },
          },
        },
        EvmSurfaceRequest: {
          type: 'object',
          required: ['address'],
          properties: {
            chain: {
              type: 'string',
              enum: ['ethereum', 'base', 'arbitrum', 'bsc', 'bsc-testnet', 'optimism', 'polygon'],
              default: 'ethereum',
              example: 'bsc-testnet',
            },
            address: {
              type: 'string',
              pattern: '^0x[a-fA-F0-9]{40}$',
              example: '0xbD875FBC6048461f703691793049Da082CeF9e78',
            },
            scanImplementation: { type: 'boolean', default: true },
            probeErc20: { type: 'boolean', default: true },
            requestTimeoutMs: { type: 'integer', minimum: 1000, maximum: 20000, default: 10000 },
          },
        },
        McpHygieneRequest: {
          type: 'object',
          required: ['url'],
          properties: {
            url: {
              type: 'string',
              example: 'https://github.com/Shah-Limon/vscode-secret-shield',
            },
            maxFilesPerRepo: { type: 'integer', minimum: 5, maximum: 40, default: 24 },
            includePii: { type: 'boolean', default: false },
            requestTimeoutMs: { type: 'integer', minimum: 1000, maximum: 20000, default: 10000 },
          },
        },
        RedactSecretsRequest: {
          type: 'object',
          required: ['text'],
          properties: {
            text: {
              type: 'string',
              description: 'Raw text, code, logs, or prompt to redact (ZERO-LOG: never stored or logged).',
              example: 'Contact ops@corp.example from 10.0.4.22 or call (415) 555-0199',
            },
            severityThreshold: {
              type: 'string',
              enum: ['Medium', 'High', 'Critical'],
              default: 'Medium',
            },
            includePii: {
              type: 'boolean',
              default: true,
              description: 'Include Medium PII rules (email_address, phone_number, private_ipv4).',
            },
            disabledRules: {
              type: 'array',
              items: { type: 'string' },
            },
            respectInlineIgnore: { type: 'boolean', default: true },
          },
        },
        AuditMcpConfigRequest: {
          type: 'object',
          required: ['content'],
          properties: {
            content: {
              type: 'string',
              description: 'Raw mcp.json / claude_desktop_config.json / SKILL.md / .cursorrules content to audit.',
              example:
                '{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}}}',
            },
            filename: {
              type: 'string',
              description: 'Optional virtual filename (e.g. ".cursor/mcp.json" or "SKILL.md"). Auto-detected if omitted.',
              example: 'mcp.json',
            },
            kind: {
              type: 'string',
              enum: ['mcp-config', 'agent-rule'],
              description: 'Optional explicit parser mode override.',
            },
            severityThreshold: {
              type: 'string',
              enum: ['Low', 'Medium', 'High', 'Critical'],
              default: 'Low',
            },
            allowedPackages: { type: 'array', items: { type: 'string' } },
            allowedDomains: { type: 'array', items: { type: 'string' } },
            includeSarif: { type: 'boolean', default: true },
          },
        },
        ExtractMarkdownRequest: {
          type: 'object',
          required: ['url'],
          properties: {
            url: {
              type: 'string',
              format: 'uri',
              description: 'Public HTTP(S) URL to convert into clean LLM-ready Markdown + Citation JSON (SSRF protected).',
              example: 'https://shah-limon.github.io/devcrypto-hub/',
            },
            maxTokens: {
              type: 'integer',
              minimum: 0,
              maximum: 200000,
              default: 16000,
              description: 'Optional token budget cap (0 = unlimited).',
            },
            stripBoilerplate: { type: 'boolean', default: true },
            includeCitations: { type: 'boolean', default: true },
            includeMetadata: { type: 'boolean', default: true },
            includeLinks: { type: 'boolean', default: true },
            requestTimeoutMs: { type: 'integer', minimum: 1000, maximum: 20000, default: 12000 },
          },
        },
        Erc8021CodecRequest: {
          type: 'object',
          properties: {
            action: {
              type: 'string',
              enum: ['encode', 'decode', 'append', 'strip'],
              description: 'Codec operation (auto-inferred if omitted).',
              example: 'encode',
            },
            codes: {
              oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }],
              description: 'Builder code(s) for encode/append (printable ASCII, no commas).',
              example: ['bc_base8021'],
            },
            codeRegistry: {
              type: 'object',
              description: 'Optional Schema 0x01 custom registry descriptor.',
              properties: {
                address: { type: 'string', pattern: '^0x[0-9a-fA-F]{40}$' },
                chainId: { oneOf: [{ type: 'integer' }, { type: 'string' }] },
              },
            },
            calldata: {
              type: 'string',
              description: '0x-prefixed hex calldata or ERC-8021 suffix for decode/append/strip.',
            },
            replaceExisting: { type: 'boolean', default: false },
          },
        },
        DefiProtocolRequest: {
          type: 'object',
          required: ['slug'],
          properties: {
            slug: {
              type: 'string',
              description: 'DeFiLlama protocol slug (e.g. "aave", "uniswap", "lido", "curve-dex") or DeFiLlama protocol URL.',
              example: 'aave',
            },
            contractAddress: {
              type: 'string',
              pattern: '^0x[a-fA-F0-9]{40}$',
              description: 'Optional on-chain EVM contract address to verify for proxy/owner/SELFDESTRUCT opcodes.',
            },
            contractChain: {
              type: 'string',
              enum: ['ethereum', 'base', 'arbitrum', 'bsc', 'optimism', 'polygon'],
              default: 'ethereum',
              description: 'Optional EVM chain for contractAddress.',
            },
            checkOnChainContract: {
              type: 'boolean',
              default: true,
              description: 'Probe either contractAddress or protocol published EVM address via live public RPC.',
            },
            includeHacksFeed: {
              type: 'boolean',
              default: true,
              description: 'Cross-check DeFiLlama historical /hacks feed for exploit count and USD impact.',
            },
            enrichParentMetadata: {
              type: 'boolean',
              default: true,
              description: 'Enrich parent protocols (e.g. aave, uniswap) with flagship child audit & category metadata.',
            },
            requestTimeoutMs: { type: 'integer', minimum: 1000, maximum: 20000, default: 12000 },
          },
        },
        McpJsonRpcRequest: {
          type: 'object',
          required: ['jsonrpc', 'method'],
          properties: {
            jsonrpc: { type: 'string', enum: ['2.0'], example: '2.0' },
            id: { oneOf: [{ type: 'string' }, { type: 'integer' }, { type: 'null' }], example: 1 },
            method: {
              type: 'string',
              enum: ['initialize', 'notifications/initialized', 'ping', 'tools/list', 'tools/call'],
              example: 'tools/list',
            },
            params: { type: 'object', additionalProperties: true },
          },
        },
        AuditEnvelope: {
          type: 'object',
          properties: {
            ok: { type: 'boolean', example: true },
            actor: { type: 'string' },
            tier: { type: 'string', enum: ['free', 'rapidapi', 'api-key', 'x402'] },
            priceUsd: { type: 'number' },
            result: { type: 'object', additionalProperties: true },
          },
        },
        ErrorResponse: {
          type: 'object',
          properties: {
            ok: { type: 'boolean', example: false },
            error: { type: 'string' },
          },
        },
      },
    },
    paths: {
      '/health': {
        get: {
          tags: ['System'],
          operationId: 'getHealth',
          summary: 'Gateway health, actors, endpoints & MCP server telemetry',
          responses: {
            200: {
              description: 'Gateway healthy',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/HealthResponse' } } },
            },
          },
        },
      },
      '/mcp': {
        get: {
          tags: ['MCP Server'],
          operationId: 'getMcpDiscovery',
          summary: 'Streamable-HTTP MCP server discovery metadata & 8-tool manifest',
          responses: {
            200: {
              description: 'MCP server metadata & tool list',
              content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } },
            },
          },
        },
        post: {
          tags: ['MCP Server'],
          operationId: 'invokeMcpJsonRpc',
          summary: 'Streamable-HTTP JSON-RPC 2.0 MCP Server (initialize, tools/list, tools/call for all 8 tools)',
          security: [{ RapidAPIKey: [] }, { ApiKeyAuth: [] }, { X402PaymentTx: [] }, {}],
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/McpJsonRpcRequest' } } },
          },
          responses: {
            200: {
              description: 'JSON-RPC 2.0 MCP response',
              content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } },
            },
            402: {
              description: 'x402 payment required when free tier quota exhausted during tools/call',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
          },
        },
      },
      '/v1/audit/agentic-web': {
        post: {
          tags: ['Agentic Web'],
          operationId: 'auditAgenticWeb',
          summary: 'Audit a URL/domain for AI Agent, llms.txt, MCP & x402 readiness ($0.005)',
          security: [{ RapidAPIKey: [] }, { ApiKeyAuth: [] }, { X402PaymentTx: [] }, {}],
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/AgenticWebRequest' } } },
          },
          responses: {
            200: { description: 'Audit result', content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditEnvelope' } } } },
            400: { description: 'Invalid or unsafe URL', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
            402: { description: 'Payment required (x402)', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
          },
        },
      },
      '/v1/audit/evm-surface': {
        post: {
          tags: ['Web3 Security'],
          operationId: 'auditEvmSurface',
          summary: 'Scan an EVM smart contract surface (proxy, opcodes, ERC-20, owner) ($0.004)',
          security: [{ RapidAPIKey: [] }, { ApiKeyAuth: [] }, { X402PaymentTx: [] }, {}],
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/EvmSurfaceRequest' } } },
          },
          responses: {
            200: { description: 'EVM surface scan result', content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditEnvelope' } } } },
            400: { description: 'Invalid chain or address', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
            402: { description: 'Payment required (x402)', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
          },
        },
      },
      '/v1/audit/mcp-hygiene': {
        post: {
          tags: ['AI Security'],
          operationId: 'auditMcpHygiene',
          summary: 'Audit a public GitHub repo or SKILL.md / mcp.json URL for supply-chain hygiene ($0.006)',
          security: [{ RapidAPIKey: [] }, { ApiKeyAuth: [] }, { X402PaymentTx: [] }, {}],
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/McpHygieneRequest' } } },
          },
          responses: {
            200: { description: 'Supply-chain hygiene report', content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditEnvelope' } } } },
            400: { description: 'Invalid or unsafe URL', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
            402: { description: 'Payment required (x402)', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
          },
        },
      },
      '/v1/redact/secrets': {
        post: {
          tags: ['AI Security'],
          operationId: 'redactSecrets',
          summary: 'Zero-log enterprise 12-rule secret & PII redactor (SecretShield AI engine) ($0.002)',
          security: [{ RapidAPIKey: [] }, { ApiKeyAuth: [] }, { X402PaymentTx: [] }, {}],
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/RedactSecretsRequest' } } },
          },
          responses: {
            200: {
              description: 'Redacted text with deterministic placeholders, severity summary & findingsCount (never logs raw input)',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditEnvelope' } } },
            },
            400: { description: 'Missing text field', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
            402: { description: 'Payment required (x402)', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
          },
        },
      },
      '/v1/audit/mcp-config': {
        post: {
          tags: ['AI Security'],
          operationId: 'auditMcpConfig',
          summary: 'Instant CI/CD mcp.json / SKILL.md security auditor (MCP001–MCP011 + SARIF 2.1.0) ($0.003)',
          security: [{ RapidAPIKey: [] }, { ApiKeyAuth: [] }, { X402PaymentTx: [] }, {}],
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditMcpConfigRequest' } } },
          },
          responses: {
            200: {
              description: 'Trust score (0-100), grade, detailed MCP001–MCP011 findings, and SARIF 2.1.0 document',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditEnvelope' } } },
            },
            400: { description: 'Missing content field', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
            402: { description: 'Payment required (x402)', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
          },
        },
      },
      '/v1/extract/markdown': {
        post: {
          tags: ['Agentic Web'],
          operationId: 'extractAgentMarkdown',
          summary: 'Convert any public URL into LLM-ready Markdown, character-offset Citation Anchors & metadata ($0.010)',
          security: [{ RapidAPIKey: [] }, { ApiKeyAuth: [] }, { X402PaymentTx: [] }, {}],
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/ExtractMarkdownRequest' } } },
          },
          responses: {
            200: {
              description: 'Structured Markdown, verifiable character-offset Citation Anchors, OpenGraph/JSON-LD, outbound links & token estimate',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditEnvelope' } } },
            },
            400: { description: 'Invalid or SSRF-blocked URL', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
            402: { description: 'Payment required (x402)', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
          },
        },
      },
      '/v1/erc8021/codec': {
        post: {
          tags: ['Web3 Security'],
          operationId: 'erc8021Codec',
          summary: 'Encode, backwards-decode, append, or strip Base ERC-8021 Builder Code calldata suffixes (Schema 0x00 & 0x01) ($0.001)',
          security: [{ RapidAPIKey: [] }, { ApiKeyAuth: [] }, { X402PaymentTx: [] }, {}],
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/Erc8021CodecRequest' } } },
          },
          responses: {
            200: {
              description: 'ERC-8021 encoded suffix / decoded attribution segments & Base Builder Code metadata',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditEnvelope' } } },
            },
            400: { description: 'Invalid codes, hex, or registry parameters', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
            402: { description: 'Payment required (x402)', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
          },
        },
      },
      '/v1/audit/defi-protocol': {
        post: {
          tags: ['Web3 Security'],
          operationId: 'auditDefiProtocol',
          summary: 'Institutional DeFi protocol risk & TVL hygiene report via DeFiLlama + optional EVM RPC ($0.008)',
          security: [{ RapidAPIKey: [] }, { ApiKeyAuth: [] }, { X402PaymentTx: [] }, {}],
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/DefiProtocolRequest' } } },
          },
          responses: {
            200: {
              description: 'Institutional DeFi protocol risk report with TVL 7d/30d, multi-chain HHI, historical exploits, audit status, optional EVM proxy/owner scan & protocolRiskScore (0-100, grade A+-F)',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditEnvelope' } } },
            },
            400: { description: 'Invalid protocol slug or contract address', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
            402: { description: 'Payment required (x402)', content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } },
          },
        },
      },
    },
  };
}
