# MCP Directory & Registry Submission Kit (`v2.1.0`)

This repository is 100% ready for listing on the **Official MCP Registry**, **Glama.ai**, **Smithery.ai**, **PulseMCP**, and **`punkpeye/awesome-mcp-servers`** (MIT licensed, zero-bloat Node.js 22 ESM, live Streamable-HTTP MCP server with 8 tools).

## Live Remote Server Coordinates

- **Streamable-HTTP MCP Endpoint (`POST /mcp`)**: `https://ourano.us/mcp?app=auditapi&p=/mcp`
- **MCP Discovery Card (`GET /mcp`)**: `https://ourano.us/mcp?app=auditapi&p=/mcp`
- **Interactive Try-It Console (9 Tabs)**: `https://ourano.us/mcp?app=auditapi`
- **OpenAPI 3.1.0 Spec (`10` paths)**: `https://ourano.us/mcp?app=auditapi&p=/openapi.json`
- **Health Telemetry**: `https://ourano.us/mcp?app=auditapi&p=/health`
- **GitHub Repository**: `https://github.com/Shah-Limon/apify-agentic-actors`
- **License**: `MIT` ([LICENSE](./LICENSE))
- **Manifests Included**: [`server.json`](./server.json), [`glama.json`](./glama.json), [`smithery.yaml`](./smithery.yaml), [`gateway/Dockerfile`](./gateway/Dockerfile)

### Universal Client Configuration (Claude Desktop / Cursor / Windsurf / Codex)

```json
{
  "mcpServers": {
    "apify-agentic-audit": {
      "type": "streamable-http",
      "url": "https://ourano.us/mcp?app=auditapi&p=/mcp"
    }
  }
}
```

---

## 1. Official Model Context Protocol Registry (`registry.modelcontextprotocol.io`)

`server.json` at repo root conforms strictly to `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`.

```bash
# Install official publisher CLI (macOS / Linux)
brew install mcp-publisher

# Authenticate via GitHub OAuth for io.github.shah-limon/* namespace
mcp-publisher login github

# Validate & publish server.json from repository root
mcp-publisher validate server.json
mcp-publisher publish
```

---

## 2. Glama.ai (`https://glama.ai/mcp/servers`)

Repository root includes [`glama.json`](./glama.json) claiming maintainer `Shah-Limon` and [`gateway/Dockerfile`](./gateway/Dockerfile) for automated inspection.

**Submit URL**: `https://glama.ai/mcp/servers/new` (or open Glama MCP directory -> **Add Server**)

| Field | Copy-Paste Value |
| :--- | :--- |
| **GitHub Repository URL** | `https://github.com/Shah-Limon/apify-agentic-actors` |
| **Server Name** | `Agentic Audit, Extraction, MCP Security & DeFi Risk Server` |
| **Transport** | `Streamable HTTP` |
| **Remote Endpoint** | `https://ourano.us/mcp?app=auditapi&p=/mcp` |
| **License** | `MIT` |
| **Categories** | `Security`, `Web Scraping & Extraction`, `Developer Tools`, `Crypto & DeFi` |
| **Description** | `Zero-bloat Streamable-HTTP MCP server exposing 8 enterprise tools: AI Agent/llms.txt/MCP readiness auditing, Web-to-Agent Citation Markdown extraction, zero-log 12-rule secret redaction, MCP001-MCP011 SARIF config auditing, GitHub/SKILL.md hygiene, multi-chain EVM bytecode scanning, Base ERC-8021 codec, and DeFiLlama + EVM DeFi Protocol Risk monitoring.` |

---

## 3. Smithery.ai (`https://smithery.ai`)

Repository root includes [`smithery.yaml`](./smithery.yaml) (`runtime: "container"`, `startCommand.type: "http"`) and [`gateway/Dockerfile`](./gateway/Dockerfile).

**Submit URL**: `https://smithery.ai/new`

| Field | Copy-Paste Value |
| :--- | :--- |
| **Qualified Name** | `@Shah-Limon/apify-agentic-actors` |
| **Repository URL** | `https://github.com/Shah-Limon/apify-agentic-actors` |
| **Hosting Mode** | `Remote URL` (or Smithery Container via `smithery.yaml`) |
| **Remote MCP URL** | `https://ourano.us/mcp?app=auditapi&p=/mcp` |
| **Homepage** | `https://ourano.us/mcp?app=auditapi` |
| **Short Description** | `8-tool Streamable-HTTP MCP Server for AI Agent readiness, Web-to-Markdown extraction, zero-log secret redaction, MCP001-MCP011 SARIF security auditing, EVM contract surface scanning, ERC-8021 attribution & DeFi protocol TVL/hack risk scoring.` |

---

## 4. PulseMCP (`https://www.pulsemcp.com/submit`)

**Submit URL**: `https://www.pulsemcp.com/submit`

| Field | Copy-Paste Value |
| :--- | :--- |
| **Server Name** | `Apify Agentic Audit, Security & DeFi Risk MCP Server` |
| **URL / GitHub** | `https://github.com/Shah-Limon/apify-agentic-actors` |
| **Hosted Remote MCP URL** | `https://ourano.us/mcp?app=auditapi&p=/mcp` |
| **Category** | `Security & Auditing / Web Data / Finance & Web3` |
| **Summary** | `Open-source (MIT) Node.js 22 Streamable-HTTP MCP server with 8 read-only tools: audit_agentic_web, extract_agent_markdown, redact_secrets (zero-log), audit_mcp_config (SARIF 2.1.0), audit_github_mcp_hygiene, scan_evm_contract, erc8021_codec, and audit_defi_protocol (DeFiLlama TVL/HHI/hacks + EVM RPC). Free hourly tier + optional x402 USDC / API key rails.` |

---

## 5. `punkpeye/awesome-mcp-servers` PR Entry (99k+ Stars)

**Target Repo**: `https://github.com/punkpeye/awesome-mcp-servers`  
**Target Section**: `### 🔒 Security` (or `### 🔎 Search & Data Extraction`)  
**PR Title**: `Add Shah-Limon/apify-agentic-actors (8-tool Agentic Audit, MCP Security, Markdown & DeFi Risk MCP Server)`

**Exact Markdown Line to Add (Alphabetical Order)**:

```markdown
- [Shah-Limon/apify-agentic-actors](https://github.com/Shah-Limon/apify-agentic-actors) 📇 ☁️ - Open-source Streamable-HTTP MCP server (`https://ourano.us/mcp?app=auditapi&p=/mcp`) exposing 8 defensive & intelligence tools: AI Agent/`llms.txt`/MCP readiness audits, zero-log secret redaction, `MCP001–MCP011` SARIF config auditing, GitHub/`SKILL.md` hygiene, Web-to-Agent citation Markdown extraction, multi-chain EVM bytecode scanning, Base ERC-8021 codec, and DeFi protocol TVL/hack risk monitoring.
```

**PR Description**:

```markdown
### New MCP Server Submission

- **Repository**: https://github.com/Shah-Limon/apify-agentic-actors
- **License**: MIT (`LICENSE` at root)
- **Protocol**: Streamable HTTP (`POST https://ourano.us/mcp?app=auditapi&p=/mcp`, MCP `2025-06-18` / `2025-03-26` / `2024-11-05`)
- **Registry Manifests**: `server.json`, `glama.json`, `smithery.yaml`, OpenAPI 3.1.0 (`/openapi.json`)
- **8 Read-Only Tools**:
  1. `audit_agentic_web` — `llms.txt`, `/.well-known/mcp.json`, A2A, robots.txt AI bots, OpenAPI, JSON-LD, CORS & x402 audit
  2. `scan_evm_contract` — Multi-chain EVM proxy/opcode/ERC-20/owner scanner (7 chains)
  3. `audit_github_mcp_hygiene` — GitHub repo / `SKILL.md` / `mcp.json` supply-chain auditor
  4. `redact_secrets` — Zero-log 12-rule secret & PII redactor
  5. `audit_mcp_config` — Instant CI/CD `MCP001–MCP011` auditor + SARIF 2.1.0
  6. `extract_agent_markdown` — SSRF-safe Web-to-Agent Markdown + character-offset Citation Anchors
  7. `erc8021_codec` — Base ERC-8021 Schema `0x00`/`0x01` Builder Code codec
  8. `audit_defi_protocol` — Institutional DeFi protocol risk & TVL hygiene report (DeFiLlama TVL/HHI/hacks + optional EVM RPC check)

Verified live with `curl -X POST 'https://ourano.us/mcp?app=auditapi&p=/mcp' -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`.
```
