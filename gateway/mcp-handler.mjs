/**
 * Streamable-HTTP JSON-RPC 2.0 MCP Server exposing all 8 Enterprise Audit, Extraction & DeFi Risk tools.
 *
 * Supported methods:
 *   - initialize
 *   - notifications/initialized
 *   - ping
 *   - tools/list
 *   - tools/call
 */

import { PRICING } from './openapi.mjs';

export const MCP_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];

export const MCP_TOOLS = Object.freeze([
  {
    name: 'audit_agentic_web',
    description:
      'Audit any public URL/domain for AI Agent & MCP readiness: /llms.txt, /.well-known/mcp.json, A2A agent.json, Open Agentic Web manifests, robots.txt AI bots, OpenAPI, JSON-LD, CORS, and x402 payment headers ($0.005/call).',
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: { type: 'string', description: 'Public HTTP(S) URL or domain to audit.' },
        checkX402: { type: 'boolean', default: true },
        probeSubpath: { type: 'boolean', default: true },
        requestTimeoutMs: { type: 'integer', minimum: 1000, maximum: 20000, default: 10000 },
      },
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: 'scan_evm_contract',
    description:
      'Read-only multi-chain EVM smart contract surface scanner (EIP-1967/1822/1167 proxies, DELEGATECALL/SELFDESTRUCT opcodes, ERC-20 metadata, owner()) across ethereum, base, arbitrum, bsc, bsc-testnet, optimism, and polygon ($0.004/call).',
    inputSchema: {
      type: 'object',
      required: ['address'],
      properties: {
        chain: {
          type: 'string',
          enum: ['ethereum', 'base', 'arbitrum', 'bsc', 'bsc-testnet', 'optimism', 'polygon'],
          default: 'ethereum',
        },
        address: { type: 'string', pattern: '^0x[a-fA-F0-9]{40}$', description: '42-char 0x EVM address.' },
        scanImplementation: { type: 'boolean', default: true },
        probeErc20: { type: 'boolean', default: true },
        requestTimeoutMs: { type: 'integer', minimum: 1000, maximum: 20000, default: 10000 },
      },
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: 'audit_github_mcp_hygiene',
    description:
      'Defensive supply-chain hygiene auditor for public GitHub repos, SKILL.md, mcp.json, and package.json URLs (exposed secrets, curl|sh unpinned scripts, dangerous shell/eval, permissions, governance) ($0.006/call).',
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: {
          type: 'string',
          description: 'Public GitHub repo URL (or owner/repo shorthand) or direct SKILL.md / mcp.json URL.',
        },
        maxFilesPerRepo: { type: 'integer', minimum: 5, maximum: 40, default: 24 },
        includePii: { type: 'boolean', default: false },
        requestTimeoutMs: { type: 'integer', minimum: 1000, maximum: 20000, default: 10000 },
      },
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: 'redact_secrets',
    description:
      'Zero-log enterprise 12-rule secret & PII redactor (SecretShield AI engine). Detects OpenAI/Anthropic/GLM/GitHub/AWS/GCP/Stripe/Slack/JWT/PEM/DB-URI/EVM-key/Email/Phone/Private-IP and returns deterministic placeholders without ever logging raw input ($0.002/call).',
    inputSchema: {
      type: 'object',
      required: ['text'],
      properties: {
        text: { type: 'string', description: 'Raw text, code, or logs to redact (zero-log).' },
        severityThreshold: { type: 'string', enum: ['Medium', 'High', 'Critical'], default: 'Medium' },
        includePii: { type: 'boolean', default: true },
        disabledRules: { type: 'array', items: { type: 'string' } },
        respectInlineIgnore: { type: 'boolean', default: true },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'audit_mcp_config',
    description:
      'Instant CI/CD mcp.json & SKILL.md security auditor (11-rule MCP001–MCP011 MCP Guard AI engine). Returns trustScore (0–100), grade, exact line/column findings, and SARIF 2.1.0 report ($0.003/call).',
    inputSchema: {
      type: 'object',
      required: ['content'],
      properties: {
        content: { type: 'string', description: 'Raw mcp.json, claude_desktop_config.json, SKILL.md, or .cursorrules content.' },
        filename: { type: 'string', description: 'Optional virtual filename (e.g. "mcp.json" or "SKILL.md").' },
        kind: { type: 'string', enum: ['mcp-config', 'agent-rule'] },
        severityThreshold: { type: 'string', enum: ['Low', 'Medium', 'High', 'Critical'], default: 'Low' },
        allowedPackages: { type: 'array', items: { type: 'string' } },
        allowedDomains: { type: 'array', items: { type: 'string' } },
        includeSarif: { type: 'boolean', default: true },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'extract_agent_markdown',
    description:
      'Zero-browser Web-to-Agent extractor (Apify Actor #4). Fetches any public HTTP(S) URL (strict SSRF defense), strips boilerplate, converts semantic HTML/JSON to clean LLM-ready Markdown with verifiable character-offset Citation Anchors, OpenGraph/JSON-LD, outbound canonical links & token estimate ($0.010/call).',
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: { type: 'string', description: 'Public HTTP(S) URL to extract.' },
        maxTokens: { type: 'integer', minimum: 0, maximum: 200000, default: 16000 },
        stripBoilerplate: { type: 'boolean', default: true },
        includeCitations: { type: 'boolean', default: true },
        includeMetadata: { type: 'boolean', default: true },
        includeLinks: { type: 'boolean', default: true },
        requestTimeoutMs: { type: 'integer', minimum: 1000, maximum: 20000, default: 12000 },
      },
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: 'erc8021_codec',
    description:
      'Base ERC-8021 Transaction Attribution & Builder Codes codec (Schema 0x00 canonical & Schema 0x01 custom registry). Encode builder codes, backwards-decode calldata, append attribution suffixes, or strip suffixes ($0.001/call).',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['encode', 'decode', 'append', 'strip'] },
        codes: {
          oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }],
          description: 'Builder code(s) for encode/append (e.g. ["bc_base8021"]).',
        },
        codeRegistry: {
          type: 'object',
          properties: {
            address: { type: 'string' },
            chainId: { oneOf: [{ type: 'integer' }, { type: 'string' }] },
          },
        },
        calldata: { type: 'string', description: '0x-prefixed hex calldata or ERC-8021 suffix.' },
        replaceExisting: { type: 'boolean', default: false },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'audit_defi_protocol',
    description:
      'Institutional DeFi Protocol Risk & TVL Hygiene Monitor (Apify Actor #5). Queries public DeFiLlama TVL/7d/30d/HHI/hacks/audits plus optional live EVM RPC proxy/owner scan to output explainable protocolRiskScore (0–100, grade A+–F) and risk flags ($0.008/call).',
    inputSchema: {
      type: 'object',
      required: ['slug'],
      properties: {
        slug: {
          type: 'string',
          description: 'DeFiLlama protocol slug (e.g. "aave", "uniswap", "lido", "curve-dex") or DeFiLlama protocol URL.',
        },
        contractAddress: {
          type: 'string',
          pattern: '^0x[a-fA-F0-9]{40}$',
          description: 'Optional on-chain EVM contract address to verify via live RPC.',
        },
        contractChain: {
          type: 'string',
          enum: ['ethereum', 'base', 'arbitrum', 'bsc', 'optimism', 'polygon'],
          default: 'ethereum',
        },
        checkOnChainContract: { type: 'boolean', default: true },
        includeHacksFeed: { type: 'boolean', default: true },
        enrichParentMetadata: { type: 'boolean', default: true },
        requestTimeoutMs: { type: 'integer', minimum: 1000, maximum: 20000, default: 12000 },
      },
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
]);

export const TOOL_PRICING_MAP = Object.freeze({
  audit_agentic_web: { pricing: PRICING.agenticWeb, endpoint: '/v1/audit/agentic-web', actor: 'agentic-web-mcp-auditor' },
  scan_evm_contract: { pricing: PRICING.evmSurface, endpoint: '/v1/audit/evm-surface', actor: 'evm-contract-surface-scanner' },
  audit_github_mcp_hygiene: { pricing: PRICING.mcpHygiene, endpoint: '/v1/audit/mcp-hygiene', actor: 'ai-repo-mcp-security-scanner' },
  redact_secrets: { pricing: PRICING.redactSecrets, endpoint: '/v1/redact/secrets', actor: 'secret-shield-redactor' },
  audit_mcp_config: { pricing: PRICING.auditMcpConfig, endpoint: '/v1/audit/mcp-config', actor: 'mcp-guard-auditor' },
  extract_agent_markdown: { pricing: PRICING.extractMarkdown, endpoint: '/v1/extract/markdown', actor: 'web-to-agent-markdown' },
  erc8021_codec: { pricing: PRICING.erc8021Codec, endpoint: '/v1/erc8021/codec', actor: 'base-erc8021-codec' },
  audit_defi_protocol: { pricing: PRICING.defiProtocol, endpoint: '/v1/audit/defi-protocol', actor: 'defi-protocol-risk-monitor' },
});

export function buildMcpDiscoveryCard({ publicProxyUrl = 'https://ourano.us/mcp?app=auditapi' } = {}) {
  return {
    name: 'apify-agentic-audit-mcp',
    version: '2.1.0',
    title: 'Enterprise Agentic Audit, Extraction, Security & DeFi Risk MCP Server',
    description:
      'Streamable-HTTP MCP Server exposing 8 enterprise AI-agent, security, Web-to-Markdown extraction, Web3 ERC-8021 & DeFi protocol risk tools backed by 5 Apify PPE Actors.',
    status: 'ok',
    protocolVersion: MCP_PROTOCOL_VERSIONS[0],
    supportedProtocolVersions: MCP_PROTOCOL_VERSIONS,
    serverInfo: {
      name: 'apify-agentic-audit-mcp',
      version: '2.1.0',
    },
    endpoints: {
      mcp: `${publicProxyUrl}&p=/mcp`,
      openapi: `${publicProxyUrl}&p=/openapi.json`,
      health: `${publicProxyUrl}&p=/health`,
      console: publicProxyUrl,
    },
    transports: [
      { type: 'streamable-http', url: `${publicProxyUrl}&p=/mcp`, methods: ['POST'] },
    ],
    capabilities: {
      tools: { listChanged: false },
    },
    tools: MCP_TOOLS,
  };
}

/**
 * Execute a single JSON-RPC 2.0 MCP message and return `{ status, payload, headers, paymentRequired? }`.
 */
export async function handleMcpJsonRpcMessage(msg, { req, authorizeRequest, build402Payload, executeTool }) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return {
      status: 400,
      payload: {
        jsonrpc: '2.0',
        id: msg?.id ?? null,
        error: { code: -32600, message: 'Invalid Request: expected JSON-RPC 2.0 object with string method' },
      },
      headers: {},
    };
  }

  const id = msg.id !== undefined ? msg.id : null;
  const method = msg.method;
  const params = msg.params && typeof msg.params === 'object' ? msg.params : {};

  if (method === 'initialize') {
    const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : MCP_PROTOCOL_VERSIONS[0];
    const negotiated = MCP_PROTOCOL_VERSIONS.includes(requested) ? requested : MCP_PROTOCOL_VERSIONS[0];
    return {
      status: 200,
      payload: {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: negotiated,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: 'apify-agentic-audit-mcp',
            version: '2.1.0',
          },
          instructions:
            'Enterprise Agentic Audit, Web-to-Markdown Extraction, Zero-Log Secret Redaction, MCP001-MCP011 Config SARIF Auditing, Base ERC-8021 Codec & DeFi Protocol Risk Monitor MCP Server. Call tools/list to inspect all 8 tools.',
        },
      },
      headers: { 'MCP-Protocol-Version': negotiated },
    };
  }

  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    if (msg.id === undefined) {
      return { status: 202, payload: null, headers: {} };
    }
    return { status: 200, payload: { jsonrpc: '2.0', id, result: {} }, headers: {} };
  }

  if (method === 'ping') {
    return {
      status: 200,
      payload: { jsonrpc: '2.0', id, result: {} },
      headers: {},
    };
  }

  if (method === 'tools/list') {
    return {
      status: 200,
      payload: {
        jsonrpc: '2.0',
        id,
        result: {
          tools: MCP_TOOLS,
        },
      },
      headers: { 'MCP-Protocol-Version': MCP_PROTOCOL_VERSIONS[0] },
    };
  }

  if (method === 'tools/call') {
    const toolName = String(params.name || '').trim();
    const args = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};
    const meta = TOOL_PRICING_MAP[toolName];
    if (!meta) {
      return {
        status: 200,
        payload: {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32602,
            message: `Unknown MCP tool "${toolName}". Available tools: ${Object.keys(TOOL_PRICING_MAP).join(', ')}`,
          },
        },
        headers: {},
      };
    }

    const auth = await authorizeRequest(req, args, meta.endpoint, meta.pricing);
    if (!auth.ok) {
      const { requirement, encoded } = build402Payload(meta.endpoint, meta.pricing, {
        ...(auth.paymentError ? { verificationError: auth.paymentError } : {}),
        ...(auth.rateLimited ? { rateLimited: true } : {}),
      });
      return {
        status: 402,
        payload: {
          jsonrpc: '2.0',
          id,
          error: {
            code: 402,
            message: 'Payment Required (Free hourly demo quota reached or x402 requested)',
            data: requirement,
          },
        },
        headers: {
          'PAYMENT-REQUIRED': encoded,
          'X-PAYMENT-REQUIRED': encoded,
          ...(auth.headers || {}),
        },
      };
    }

    try {
      const result = await executeTool(toolName, args);
      const envelope = {
        ok: true,
        tool: toolName,
        actor: meta.actor,
        tier: auth.tier,
        priceUsd: meta.pricing.usd,
        result,
      };
      return {
        status: 200,
        payload: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(envelope, null, 2) }],
            structuredContent: envelope,
            isError: false,
          },
        },
        headers: {
          'MCP-Protocol-Version': MCP_PROTOCOL_VERSIONS[0],
          ...(auth.headers || {}),
        },
      };
    } catch (err) {
      const errorBody = {
        ok: false,
        tool: toolName,
        error: String(err?.message || err),
      };
      return {
        status: 200,
        payload: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(errorBody, null, 2) }],
            structuredContent: errorBody,
            isError: true,
          },
        },
        headers: {
          'MCP-Protocol-Version': MCP_PROTOCOL_VERSIONS[0],
          ...(auth.headers || {}),
        },
      };
    }
  }

  return {
    status: 200,
    payload: {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    },
    headers: {},
  };
}
