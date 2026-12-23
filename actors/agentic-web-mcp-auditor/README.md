# Agentic Web & MCP Readiness Auditor

Batch-audit 1 to 10,000+ domains for **2026–2027 AI Agent & Model Context Protocol (MCP) Readiness** in a single run. Designed for SEO/GEO agencies, developer-tools teams, AI directories, and compliance engineers benchmarking how discoverable, callable, and machine-payable websites are for autonomous AI agents.

## What It Probes Per Domain

- **LLM Context Files**: `/llms.txt` & `/llms-full.txt` (with soft-404 HTML filtering, H1 title, and link counts)
- **Well-Known Agent & MCP Cards**: `/.well-known/agent.json` (A2A), `/.well-known/agent-card.json`, `/.well-known/mcp.json`, `/.well-known/nsdeploy.json`, `/.well-known/nsdeploy-agent.json`, `/.well-known/ai-plugin.json`
- **Open Agentic Web (MVP 0.3)**: `/agent-manifest.json` & `/agent-mcp.json` (supports both root domains and subpath deployments like GitHub Pages)
- **AI Crawler Policy (`/robots.txt`)**: Full RFC 9309 rule evaluation for `GPTBot`, `ClaudeBot`, `Google-Extended`, `PerplexityBot`, `OAI-SearchBot`, and wildcard `*`
- **API Specs & Structured Data**: OpenAPI/Swagger (`/openapi.json`, `/swagger.json`, `/api-docs/openapi.json`, `/.well-known/openapi.yaml`, plus `<link>` discovery) and HTML JSON-LD (`SoftwareApplication`, `Organization`, `WebAPI`, etc.)
- **Interoperability & Machine Payments**: CORS headers, MCP protocol header exposure (`MCP-Protocol-Version`, `Mcp-Session-Id`), and **x402 payment readiness** (HTTP `402 Payment Required`, `PAYMENT-REQUIRED` / `X-PAYMENT-REQUIRED`, `/.well-known/x402.json`, and MCP `?x402=catalog`)

## Scoring (`agentReadinessScore`: 0–100)

| Pillar | Max Points | Signals |
| :--- | :---: | :--- |
| LLM Context | 20 | `/llms.txt` (15) + `/llms-full.txt` (5) |
| MCP Discovery | 20 | Live `/.well-known/mcp.json` or `/mcp` endpoint (15) + MCP transport/headers (5) |
| Agent Manifests | 20 | A2A `/.well-known/agent.json` + OAW `/agent-manifest.json` / `nsdeploy.json` + `ai-plugin.json` |
| AI Crawler Policy | 15 | `/robots.txt` presence (3) + allowed AI bots (10) + explicit AI directives (2) |
| Structured Data & API | 15 | JSON-LD schema (8) + OpenAPI/Swagger spec (7) |
| Interoperability & x402 | 10 | Agent-friendly CORS (5) + x402 payment readiness (5) |

Every output record also includes a prioritized **`recommendations`** array with exact `potentialPoints` impact.

## Pay-Per-Event (PPE) Pricing

| Event Key | Price (USD) | Description |
| :--- | :---: | :--- |
| `apify-actor-start` | `$0.0005` | Flat initialization fee per run |
| `domain-audited` *(primary)* | `$0.005` | Per audited domain/URL record pushed to dataset |

## Input Example

```json
{
  "startUrls": [
    { "url": "https://ourano.us/mcp" },
    { "url": "https://shah-limon.github.io/devcrypto-hub/agentmesh/" }
  ],
  "maxConcurrency": 5,
  "requestTimeoutMs": 10000,
  "checkX402": true,
  "probeSubpath": true
}
```

## Standalone CLI Usage (Node.js 22+)

```bash
node src/main.mjs \
  --urls https://ourano.us/mcp,https://shah-limon.github.io/devcrypto-hub/agentmesh/ \
  --out ./storage

# Inspect generated Apify Dataset JSON files:
ls -la ./storage/datasets/default/
```

## Deploy to Apify Store

```bash
apify login
apify push
```
