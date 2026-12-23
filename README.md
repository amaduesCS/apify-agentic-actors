# Apify Store Passive-USD Actors Monorepo (2026–2027)

Two production-grade, zero-bloat **Node.js 22 ESM** Apify Actors designed for recurring **Pay-Per-Event (PPE)** USD monetization on the Apify Store—and equally runnable standalone via CLI without installing heavy frameworks.

## Actors Included

| # | Actor Directory | Primary PPE Event | Price / Event | Target B2B / Crypto Buyers |
| :-: | :--- | :--- | :---: | :--- |
| 1 | [actors/agentic-web-mcp-auditor](./actors/agentic-web-mcp-auditor) | `domain-audited` | `$0.005` | SEO/GEO agencies, AI agent directories, SaaS teams auditing AI Agent & MCP readiness (`llms.txt`, `/.well-known/*`, OAW MVP 0.3, `robots.txt` AI bots, OpenAPI, JSON-LD, CORS, `x402`) |
| 2 | [actors/evm-contract-surface-scanner](./actors/evm-contract-surface-scanner) | `contract-scanned` | `$0.004` | Quant desks, wallet security teams, token listing & compliance analysts scanning EVM contracts across Ethereum, Base, Arbitrum, BSC, Optimism, and Polygon |

## Launch & Payout Guide (Mainland China Verified)

See [APIFY_LAUNCH_GUIDE.md](./APIFY_LAUNCH_GUIDE.md) for:
- Verified Apify Store **80% creator revenue share** (after platform compute/proxy costs) & PPE billing architecture
- Verified **Mainland China individual payout rails** (PayPal `$20` threshold, Wise `$20`, SWIFT International Bank Wire `$100` — **no Stripe-only wall!**)
- Step-by-step `apify login && apify push`, Console PPE event configuration, and Apify Store SEO optimization checklist.

## Quick Verification (Zero Dependencies Needed Locally)

```bash
# Run Actor #1 unit + mock + live tests
cd actors/agentic-web-mcp-auditor && node --test test/auditor.test.mjs

# Run Actor #2 unit + mock + live BSC Testnet tests
cd ../evm-contract-surface-scanner && node --test test/scanner.test.mjs
```
