export const PRICING = Object.freeze({
  agenticWeb: { usd: 0.005, microUsdc: 5000, eventName: 'domain-audited' },
  evmSurface: { usd: 0.004, microUsdc: 4000, eventName: 'contract-scanned' },
  mcpHygiene: { usd: 0.006, microUsdc: 6000, eventName: 'repo-audited' },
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
export function buildOpenApiSpec({ serverUrl = 'https://ourano.us', publicProxyUrl = 'https://ourano.us/mcp?app=auditapi' } = {}) {
  const cleanServerUrl = String(serverUrl || 'https://ourano.us').replace(/\/+$/, '');
  return {
    openapi: '3.1.0',
    info: {
      title: 'Agentic Web, EVM & MCP Security Audit API',
      version: '1.0.0',
      summary: '3-in-1 defensive API for AI Agent/MCP web readiness, multi-chain EVM smart contract surface scanning, and GitHub/SKILL.md/mcp.json supply-chain hygiene auditing.',
      description: [
        'Production zero-bloat REST API wrapping our 3 Apify Pay-Per-Event Actors:',
        '1. **Agentic Web & MCP Readiness Auditor** (`POST /v1/audit/agentic-web`) — audits `/llms.txt`, `/.well-known/mcp.json`, A2A `agent.json`, Open Agentic Web manifests, `robots.txt` AI crawler rules, OpenAPI, JSON-LD, CORS, and x402 headers (`$0.005/call`).',
        '2. **Multi-Chain EVM Contract Surface Scanner** (`POST /v1/audit/evm-surface`) — read-only bytecode & storage scan for EIP-1967/1822/1167 proxies, `DELEGATECALL`/`SELFDESTRUCT` opcodes, ERC-20 metadata, and `owner()` across Ethereum, Base, Arbitrum, BSC, Optimism, and Polygon (`$0.004/call`).',
        '3. **GitHub / MCP Tool & Skill Hygiene Auditor** (`POST /v1/audit/mcp-hygiene`) — audits public GitHub repos, `SKILL.md`, `mcp.json`, and `package.json` for exposed secrets, `curl|sh` unpinned scripts, dangerous shell/eval patterns, excessive OAuth/filesystem permissions, and `LICENSE`/`SECURITY.md` governance (`$0.006/call`).',
        '',
        `Public HTTPS Try-It Console & Proxy: ${publicProxyUrl}`,
        'Supports RapidAPI subscriptions (`X-RapidAPI-Key`), direct API keys (`X-API-Key`), zero-KYC x402 dual-chain USDC micro-payments (`X-PAYMENT-TX` on Base Mainnet or Solana Mainnet), and a rate-limited free evaluation tier.',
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
        description: 'Direct REST API Gateway (use your custom domain / Cloudflare Tunnel pointing to :8840 for RapidAPI Hub root-path routing)',
      },
    ],
    tags: [
      { name: 'System', description: 'Gateway health & OpenAPI discovery' },
      { name: 'Agentic Web', description: 'AI Agent, llms.txt, MCP & x402 domain readiness auditing' },
      { name: 'Web3 Security', description: 'Read-only multi-chain EVM smart contract surface scanning' },
      { name: 'MCP Supply Chain', description: 'Defensive GitHub repo, SKILL.md & mcp.json hygiene auditing' },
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
            version: { type: 'string', example: '1.0.0' },
            actors: {
              type: 'array',
              items: { type: 'string' },
            },
            uptimeSec: { type: 'integer' },
            memoryMb: { type: 'number' },
          },
        },
        AgenticWebRequest: {
          type: 'object',
          required: ['url'],
          properties: {
            url: {
              type: 'string',
              format: 'uri',
              description: 'Public HTTP(S) URL or domain to audit.',
              example: 'https://ourano.us/mcp',
            },
            checkX402: {
              type: 'boolean',
              default: true,
              description: 'Detect HTTP 402 / PAYMENT-REQUIRED headers and x402 catalogs.',
            },
            probeSubpath: {
              type: 'boolean',
              default: true,
              description: 'Also probe manifests relative to URL subpath (e.g. GitHub Pages).',
            },
            requestTimeoutMs: {
              type: 'integer',
              minimum: 1000,
              maximum: 20000,
              default: 10000,
            },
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
              description: 'Target EVM network.',
              example: 'bsc-testnet',
            },
            address: {
              type: 'string',
              pattern: '^0x[a-fA-F0-9]{40}$',
              description: '20-byte EVM contract or EOA address.',
              example: '0xbD875FBC6048461f703691793049Da082CeF9e78',
            },
            scanImplementation: {
              type: 'boolean',
              default: true,
              description: 'Recursively inspect proxy implementation bytecode when proxy detected.',
            },
            probeErc20: {
              type: 'boolean',
              default: true,
              description: 'Read ERC-20 metadata (name, symbol, decimals, totalSupply) and owner().',
            },
            requestTimeoutMs: {
              type: 'integer',
              minimum: 1000,
              maximum: 20000,
              default: 10000,
            },
          },
        },
        McpHygieneRequest: {
          type: 'object',
          required: ['url'],
          properties: {
            url: {
              type: 'string',
              description: 'Public GitHub repository URL (e.g. https://github.com/owner/repo) or direct SKILL.md / mcp.json / package.json URL.',
              example: 'https://github.com/Shah-Limon/vscode-secret-shield',
            },
            maxFilesPerRepo: {
              type: 'integer',
              minimum: 5,
              maximum: 40,
              default: 24,
              description: 'Maximum high-signal files downloaded from raw.githubusercontent.com.',
            },
            includePii: {
              type: 'boolean',
              default: false,
              description: 'Include Medium-severity PII patterns (emails, phone numbers, RFC1918 IPs).',
            },
            requestTimeoutMs: {
              type: 'integer',
              minimum: 1000,
              maximum: 20000,
              default: 10000,
            },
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
          summary: 'Gateway health & status',
          responses: {
            200: {
              description: 'Gateway healthy',
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/HealthResponse' },
                },
              },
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
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/AgenticWebRequest' },
              },
            },
          },
          responses: {
            200: {
              description: 'Structured Agentic Web & MCP readiness audit result (0-100 score + recommendations)',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditEnvelope' } } },
            },
            400: {
              description: 'Invalid or unsafe URL',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            402: {
              description: 'Free quota reached or x402 payment required (includes PAYMENT-REQUIRED header)',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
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
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/EvmSurfaceRequest' },
              },
            },
          },
          responses: {
            200: {
              description: 'Structured EVM bytecode, proxy, ERC-20 & risk surface result',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditEnvelope' } } },
            },
            400: {
              description: 'Invalid chain or EVM address',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            402: {
              description: 'Free quota reached or x402 payment required (includes PAYMENT-REQUIRED header)',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
          },
        },
      },
      '/v1/audit/mcp-hygiene': {
        post: {
          tags: ['MCP Supply Chain'],
          operationId: 'auditMcpHygiene',
          summary: 'Audit a public GitHub repo or SKILL.md / mcp.json URL for supply-chain hygiene ($0.006)',
          security: [{ RapidAPIKey: [] }, { ApiKeyAuth: [] }, { X402PaymentTx: [] }, {}],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/McpHygieneRequest' },
              },
            },
          },
          responses: {
            200: {
              description: 'Structured supply-chain hygiene report (0-100 hygieneScore + remediationChecklist)',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/AuditEnvelope' } } },
            },
            400: {
              description: 'Invalid or unsafe repository/file URL',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
            402: {
              description: 'Free quota reached or x402 payment required (includes PAYMENT-REQUIRED header)',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } },
            },
          },
        },
      },
    },
  };
}
