# Apify Store Passive-USD Actors & RapidAPI/x402 Gateway Suite (2026–2027)

Three production-grade, zero-bloat **Node.js 22 ESM** Apify Actors designed for recurring **Pay-Per-Event (PPE)** USD monetization on the Apify Store—plus a live **RapidAPI / OpenAPI 3.1 / x402 USDC SaaS API Gateway** wrapping all three actors for single-call REST & AI-agent monetization.

## Actors Included

| # | Actor Directory | Primary PPE Event | Price / Event | Target B2B / AI / Crypto Buyers |
| :-: | :--- | :--- | :---: | :--- |
| 1 | [actors/agentic-web-mcp-auditor](./actors/agentic-web-mcp-auditor) | `domain-audited` | `$0.005` | SEO/GEO agencies, AI agent directories, SaaS teams auditing AI Agent & MCP readiness (`llms.txt`, `/.well-known/*`, OAW MVP 0.3, `robots.txt` AI bots, OpenAPI, JSON-LD, CORS, `x402`) |
| 2 | [actors/evm-contract-surface-scanner](./actors/evm-contract-surface-scanner) | `contract-scanned` | `$0.004` | Quant desks, wallet security teams, token listing & compliance analysts scanning EVM contracts across Ethereum, Base, Arbitrum, BSC, Optimism, and Polygon |
| 3 | [actors/ai-repo-mcp-security-scanner](./actors/ai-repo-mcp-security-scanner) | `repo-audited` | `$0.006` | AI security teams, MCP registries, DevSecOps & enterprise buyers auditing public GitHub repos, `SKILL.md`, `mcp.json`, and `package.json` for exposed secrets, `curl\|sh` unpinned scripts, dangerous shell/eval patterns, excessive OAuth/filesystem permissions, and `LICENSE`/`SECURITY.md` hygiene |

## Live Public API Gateway (`gateway/`)

Wraps all 3 actors in a lightweight CPU-only Node.js 22 HTTP server (`< 60 MB` RAM) with:
- Interactive Try-It Web Console: `GET /` (`https://ourano.us/mcp?app=auditapi`)
- Health Check: `GET /health` (`https://ourano.us/mcp?app=auditapi&p=/health`)
- 1-Click RapidAPI OpenAPI 3.1 Spec: `GET /openapi.json` (`https://ourano.us/mcp?app=auditapi&p=/openapi.json`)
- Audit Endpoints: `POST /v1/audit/agentic-web`, `POST /v1/audit/evm-surface`, `POST /v1/audit/mcp-hygiene`
- Monetization Rails: Rate-limited free evaluation tier + RapidAPI Proxy Secret (`X-RapidAPI-Proxy-Secret`) + Direct API Keys (`X-API-Key`) + Zero-KYC **x402 v2 Dual-Chain USDC** (`X-PAYMENT-TX` on Base Mainnet & Solana Mainnet)

## Launch & Mainland China Payout Guides

- **Apify Store Launch & Payouts**: [APIFY_LAUNCH_GUIDE.md](./APIFY_LAUNCH_GUIDE.md) (80% creator share, PayPal `$20` / Wise `$20` / SWIFT `$100` — no Stripe-only wall)
- **RapidAPI Hub Publish & Payouts**: [RAPIDAPI_PUBLISH_GUIDE.md](./RAPIDAPI_PUBLISH_GUIDE.md) (OpenAPI 3.1 import + Mainland China PayPal/Payoneer payout setup + pricing tiers)

## Quick Verification (Zero Dependencies Needed Locally)

```bash
# Actor #1 unit + mock + live tests
cd actors/agentic-web-mcp-auditor && node --test test/auditor.test.mjs

# Actor #2 unit + mock + live BSC Testnet tests
cd ../evm-contract-surface-scanner && node --test test/scanner.test.mjs

# Actor #3 unit + mock + live GitHub repo tests
cd ../ai-repo-mcp-security-scanner && node --test test/scanner.test.mjs

# API Gateway unit + OpenAPI 3.1 + rate-limit + SSRF tests
cd ../../gateway && node --test test/gateway.test.mjs
```
