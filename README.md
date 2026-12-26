# Apify Store Passive-USD Actors & Enterprise Audit + MCP Gateway Suite (`v2.1.0`)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-amaduescs-apify-agentic-actors-7392cd03/badge.svg)](https://www.tensorblock.co/mcp/servers/github-amaduescs-apify-agentic-actors-7392cd03)

Five production-grade, zero-bloat **Node.js 22 ESM** Apify Actors designed for recurring **Pay-Per-Event (PPE)** USD monetization on the Apify Store—plus a live **8-Endpoint Enterprise REST API + Streamable-HTTP MCP Server (`POST /mcp`, 8 tools) + OpenAPI 3.1 (`10` paths) + x402 USDC Gateway**.

## Actors Included (5 Zero-Browser PPE Actors)

| # | Actor Directory | Primary PPE Event | Price / Event | Target B2B / AI / Crypto Buyers |
| :-: | :--- | :--- | :---: | :--- |
| 1 | [actors/agentic-web-mcp-auditor](./actors/agentic-web-mcp-auditor) | `domain-audited` | `$0.005` | SEO/GEO agencies, AI agent directories, SaaS teams auditing AI Agent & MCP readiness (`llms.txt`, `/.well-known/*`, OAW MVP 0.3, `robots.txt` AI bots, OpenAPI, JSON-LD, CORS, `x402`) |
| 2 | [actors/evm-contract-surface-scanner](./actors/evm-contract-surface-scanner) | `contract-scanned` | `$0.004` | Quant desks, wallet security teams, token listing & compliance analysts scanning EVM contracts across Ethereum, Base, Arbitrum, BSC, Optimism, and Polygon |
| 3 | [actors/ai-repo-mcp-security-scanner](./actors/ai-repo-mcp-security-scanner) | `repo-audited` | `$0.006` | AI security teams, MCP registries, DevSecOps & enterprise buyers auditing public GitHub repos, `SKILL.md`, `mcp.json`, and `package.json` for secrets, `curl\|sh`, shell/eval risks, permissions, and governance |
| 4 | [actors/web-to-agent-markdown](./actors/web-to-agent-markdown) | `page-extracted` | `$0.010` (`+$0.005/start`) | RAG pipelines, AI coding agents, research copilots & MCP clients converting public HTML/JSON URLs (strict SSRF defense) into clean LLM-ready Markdown, character-offset Citation Anchors, OpenGraph/JSON-LD metadata, canonical links & token estimates |
| 5 | [actors/defi-protocol-risk-monitor](./actors/defi-protocol-risk-monitor) | `protocol-audited` | `$0.008` (`+$0.0005/start`) | Crypto funds, treasury risk committees, DeFi dashboards & compliance teams auditing live DeFiLlama TVL, 7d/30d outflows, multi-chain HHI concentration, historical exploit USD impact, audits, and live EVM RPC proxy/owner checks |

## Live Enterprise API & Streamable-HTTP MCP Gateway (`gateway/`)

Lightweight CPU-only Node.js 22 HTTP server (`< 95 MB` RAM) live at **`https://ourano.us/mcp?app=auditapi`**:
- **Interactive 9-Tab Try-It Web Console**: `GET /` (`https://ourano.us/mcp?app=auditapi`)
- **Health Telemetry**: `GET /health` (`https://ourano.us/mcp?app=auditapi&p=/health`)
- **1-Click RapidAPI OpenAPI 3.1 Spec (`10` paths)**: `GET /openapi.json` (`https://ourano.us/mcp?app=auditapi&p=/openapi.json`)
- **Streamable-HTTP JSON-RPC 2.0 MCP Server**: `POST /mcp` (`https://ourano.us/mcp?app=auditapi&p=/mcp`) — exposes all 8 tools (`audit_agentic_web`, `scan_evm_contract`, `audit_github_mcp_hygiene`, `redact_secrets`, `audit_mcp_config`, `extract_agent_markdown`, `erc8021_codec`, `audit_defi_protocol`)
- **8 Paid Enterprise REST Endpoints**:
  1. `POST /v1/audit/agentic-web` (`$0.005`) — Actor #1
  2. `POST /v1/audit/evm-surface` (`$0.004`) — Actor #2
  3. `POST /v1/audit/mcp-hygiene` (`$0.006`) — Actor #3
  4. `POST /v1/redact/secrets` (`$0.002`) — Zero-log 12-rule SecretShield AI redactor (NEVER logs raw input)
  5. `POST /v1/audit/mcp-config` (`$0.003`) — Instant CI/CD 11-rule `MCP001–MCP011` auditor + SARIF 2.1.0
  6. `POST /v1/extract/markdown` (`$0.010`) — Actor #4 Web-to-Agent Citation JSON & Markdown Extractor
  7. `POST /v1/erc8021/codec` (`$0.001`) — Base ERC-8021 Schema `0x00`/`0x01` Builder Code encoder & backwards decoder
  8. `POST /v1/audit/defi-protocol` (`$0.008`) — Actor #5 Institutional DeFi Protocol Risk & TVL Hygiene Monitor
- **Monetization Rails**: Rate-limited free evaluation tier -> HTTP `402 PAYMENT-REQUIRED` (`x402` v2 Dual-Chain Base/Solana USDC) + `X-RapidAPI-Proxy-Secret` + Direct `X-API-Key` bypass.

## MCP Registries, Directory Manifests & Launch Guides

- **MIT License**: [LICENSE](./LICENSE)
- **Official MCP Registry Manifest**: [server.json](./server.json) (`streamable-http` remote `https://ourano.us/mcp?app=auditapi&p=/mcp`)
- **Glama & Smithery Manifests**: [glama.json](./glama.json), [smithery.yaml](./smithery.yaml), [gateway/Dockerfile](./gateway/Dockerfile)
- **Copy-Paste Directory Submission Kit**: [MCP_DIRECTORY_SUBMIT.md](./MCP_DIRECTORY_SUBMIT.md) (`Official MCP Registry`, `Glama.ai`, `Smithery.ai`, `PulseMCP`, `punkpeye/awesome-mcp-servers`)
- **Apify Store Launch & Payouts**: [APIFY_LAUNCH_GUIDE.md](./APIFY_LAUNCH_GUIDE.md) (80% creator share, PayPal `$20` / Wise `$20` / SWIFT `$100` — zero Stripe Connect wall)
- **RapidAPI Hub Publish & Payouts**: [RAPIDAPI_PUBLISH_GUIDE.md](./RAPIDAPI_PUBLISH_GUIDE.md) (OpenAPI 3.1 import + Mainland China PayPal/Payoneer payout setup + pricing tiers)

## Quick Verification (Zero Dependencies Needed Locally)

```bash
# Actor #1 unit + mock + live tests
cd actors/agentic-web-mcp-auditor && node --test test/auditor.test.mjs

# Actor #2 unit + mock + live BSC Testnet tests
cd ../evm-contract-surface-scanner && node --test test/scanner.test.mjs

# Actor #3 unit + mock + live GitHub repo tests
cd ../ai-repo-mcp-security-scanner && node --test test/scanner.test.mjs

# Actor #4 unit + mock + live tests (devcrypto-hub + ourano.us/mcp)
cd ../web-to-agent-markdown && node --test test/extractor.test.mjs

# Actor #5 unit + mock + live DeFiLlama tests (aave + uniswap)
cd ../defi-protocol-risk-monitor && node --test test/monitor.test.mjs

# Enterprise API Gateway + Streamable-HTTP MCP Server (8 tools, 10 OpenAPI paths) tests
cd ../../gateway && node --test test/gateway.test.mjs
```
