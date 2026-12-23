# RapidAPI Hub Publish & Mainland China Creator Payout Guide (2026–2027)

This guide covers **1-click OpenAPI 3.1 import** of the **Agentic Web, EVM & MCP Security Audit API** (`gateway/server.mjs`) onto **RapidAPI Hub** plus verified **Mainland China individual creator payout setup (PayPal / Payoneer — zero Stripe-only wall)** and dual-rail **x402 USDC** monetization.

---

## 1. Live Endpoints & OpenAPI 3.1 Import URL

| Surface | URL | Purpose |
| :--- | :--- | :--- |
| **Public Interactive Try-It Console** | `https://ourano.us/mcp?app=auditapi` | Live web tester, cURL generator, and docs |
| **Public Health Check** | `https://ourano.us/mcp?app=auditapi&p=/health` | HTTP 200 JSON uptime, actors, RAM telemetry |
| **OpenAPI 3.1 Specification (JSON)** | `https://ourano.us/mcp?app=auditapi&p=/openapi.json` | Strictly valid OpenAPI 3.1.0 spec for RapidAPI Hub import |
| **Direct Gateway Origin (Tailnet)** | `http://100.94.143.40:8840` (`dgx2`) | Lightweight Node.js 22 CPU-only server (`< 60 MB` RAM) |

### Endpoints Exposed

| Method | Path | Public Proxy Path (`ourano.us`) | Wraps Apify Actor | Direct x402 Price |
| :---: | :--- | :--- | :--- | :---: |
| `GET` | `/health` | `https://ourano.us/mcp?app=auditapi&p=/health` | Gateway telemetry (v2.0.0) | Free |
| `GET` | `/openapi.json` | `https://ourano.us/mcp?app=auditapi&p=/openapi.json` | OpenAPI 3.1 spec | Free |
| `POST` | `/mcp` | `https://ourano.us/mcp?app=auditapi&p=/mcp` | Streamable-HTTP MCP Server (all 7 tools) | Tool price |
| `POST` | `/v1/audit/agentic-web` | `https://ourano.us/mcp?app=auditapi&p=/v1/audit/agentic-web` | Actor #1 (`agentic-web-mcp-auditor`) | `$0.005` |
| `POST` | `/v1/audit/evm-surface` | `https://ourano.us/mcp?app=auditapi&p=/v1/audit/evm-surface` | Actor #2 (`evm-contract-surface-scanner`) | `$0.004` |
| `POST` | `/v1/audit/mcp-hygiene` | `https://ourano.us/mcp?app=auditapi&p=/v1/audit/mcp-hygiene` | Actor #3 (`ai-repo-mcp-security-scanner`) | `$0.006` |
| `POST` | `/v1/redact/secrets` | `https://ourano.us/mcp?app=auditapi&p=/v1/redact/secrets` | Zero-log 12-rule SecretShield AI engine | `$0.002` |
| `POST` | `/v1/audit/mcp-config` | `https://ourano.us/mcp?app=auditapi&p=/v1/audit/mcp-config` | 11-rule MCP001–MCP011 Guard + SARIF 2.1.0 | `$0.003` |
| `POST` | `/v1/extract/markdown` | `https://ourano.us/mcp?app=auditapi&p=/v1/extract/markdown` | Actor #4 (`web-to-agent-markdown`) | `$0.010` |
| `POST` | `/v1/erc8021/codec` | `https://ourano.us/mcp?app=auditapi&p=/v1/erc8021/codec` | Base ERC-8021 Schema `0x00`/`0x01` codec | `$0.001` |

---

## 2. Step-by-Step 1-Click RapidAPI Studio Import

### Important Base URL Note for RapidAPI Hub
RapidAPI Hub appends OpenAPI paths (e.g. `/v1/audit/mcp-hygiene`) directly to your configured **Base URL** and requires a root-path HTTPS origin without query strings in the Base URL.

You have **two clean ways** to connect your live `dgx2:8840` gateway to RapidAPI:
1. **Recommended Production Path (Clean Root-Path HTTPS Subdomain)**:
   - Expose `http://100.94.143.40:8840` on a dedicated subdomain (e.g., `https://auditapi.ourano.us`) via an existing Nginx server block or a 1-line Cloudflare Tunnel ingress rule pointing `auditapi.ourano.us -> http://127.0.0.1:8840`.
   - Set RapidAPI **Base URL** = `https://auditapi.ourano.us`, and click **Import OpenAPI** using `https://ourano.us/mcp?app=auditapi&p=/openapi.json` (or upload the downloaded `openapi.json` file directly).
2. **Zero-Config Query-Param Proxy Path (`ourano.us/mcp`)**:
   - If using `https://ourano.us/mcp` directly without adding a subdomain, set RapidAPI **Base URL** = `https://ourano.us`, and configure each endpoint path as `/mcp` with fixed query parameters `app=auditapi` and `p=/v1/audit/agentic-web` (or `p=/v1/audit/evm-surface`, `p=/v1/audit/mcp-hygiene`).

### RapidAPI Studio Setup Steps
1. Sign in to **RapidAPI Studio** (`https://rapidapi.com/studio`) -> **Add API Project**.
2. Choose **Import OpenAPI / Swagger** and either paste `https://ourano.us/mcp?app=auditapi&p=/openapi.json` or upload the saved `openapi.json`.
3. Under **Hub Listing -> General**:
   - **Name**: `Agentic Web, EVM & MCP Security Audit API`
   - **Category**: `Cybersecurity` (or `Developer Tools` / `Artificial Intelligence`)
   - **Short Description**: `3-in-1 defensive API: AI Agent/llms.txt/MCP web readiness, multi-chain EVM contract proxy/opcode scanner, and GitHub/SKILL.md/mcp.json supply-chain hygiene auditor.`
4. Under **Gateway -> Firewall / Proxy Secret**:
   - Copy the auto-generated `X-RapidAPI-Proxy-Secret` value from RapidAPI Studio.
   - Set `RAPIDAPI_PROXY_SECRET=<secret>` in `/home/cms/apify-audit-gateway/gateway/supervisor.sh` on `dgx2` and restart the gateway. When `X-RapidAPI-Proxy-Secret` matches, the gateway automatically grants unlimited RapidAPI tier throughput (bypassing the 20 req/hr free demo cap).
5. Under **Monetize -> Plans & Pricing**, configure high-converting SaaS tiers:

| Plan | Monthly Price | Quota | Overage | Target Buyer |
| :--- | :---: | :---: | :---: | :--- |
| **BASIC (Free)** | `$0 / mo` | 50 req / mo (Hard Limit) | — | Developers testing endpoints & CI pilots |
| **PRO** | `$9 / mo` | 2,000 req / mo | `$0.005 / req` | Indie builders, AI agent devs, SEO/GEO consultants |
| **ULTRA** | `$29 / mo` | 10,000 req / mo | `$0.0035 / req` | Security teams, MCP registries, Web3 analysts |
| **MEGA** | `$79 / mo` | 40,000 req / mo | `$0.0025 / req` | Automated directories, agencies, CI/CD pipelines |

6. Run one live test call inside RapidAPI Studio's **Test Endpoint** pane so the public listing receives a green **100% Service Level / Latency** badge, then toggle **Make API Public**.

---

## 3. Verified Mainland China Individual Payout Setup (PayPal / Payoneer)

Unlike Stripe-Connect-only SaaS platforms that reject Mainland China personal accounts, **RapidAPI bills global subscribers directly** and disburses net creator payouts (**80% creator share / 20% RapidAPI fee**, after payment-processing adjustments) through **PayPal** or **Payoneer / Direct Local Bank Payouts** (powered by RapidAPI's payout portal):

| Payout Rail | Mainland China Individual Support | Typical Minimum Threshold | Practical Notes & Fees |
| :--- | :---: | :---: | :--- |
| **PayPal (USD)** | **Supported** (fastest onboarding) | **`$20–$50`** | Link your verified Mainland China PayPal email inside **RapidAPI Provider Dashboard -> Finance / Payout Settings**. Withdraw USD from PayPal China to your domestic UnionPay/bank account via PayPal's authorized China settlement partners (counts toward personal `$50,000/yr` FX quota). |
| **Payoneer (USD Receiving Account -> RMB Bank)** | **Supported** (lowest FX spread at scale) | **`$20–$50`** | Connect your Payoneer account (or USD receiving bank details provided by Payoneer) in RapidAPI's payout portal. Withdraw USD to Mainland China domestic bank card in RMB (~`1.2%` FX fee, **no** `$50,000` personal FX quota consumption when settled via Payoneer's compliant trade/service settlement channels). |
| **International Wire (SWIFT)** | **Supported** (for larger balances) | **`$100+`** | Useful once monthly payouts exceed `$1,000+/mo`; intermediary banks typically deduct `$15–$35` per wire. |

### Tax & Compliance Checklist (Mainland China Non-US Individual)
1. **Form W-8BEN**: Complete the digital **W-8BEN** inside RapidAPI's Payout / Tax Settings claiming non-US individual status (China-US tax treaty / non-US-source software service income) to avoid 24%–30% backup withholding.
2. **Exact Name Match**: Ensure your legal English name (Pinyin, matching passport/ID) matches identically across RapidAPI Finance, W-8BEN, and PayPal / Payoneer.
3. **Monthly Payout Cadence**: RapidAPI tallies paid subscriber revenue monthly and disburses net earnings after the billing settlement cycle (typically mid-to-late following month, rolling over automatically if below minimum threshold).

---

## 4. Dual Monetization: Zero-KYC x402 USDC Micro-Payments

The exact same `gateway/server.mjs` also accepts **permissionless x402 v2 USDC** payments for autonomous AI agents that don't hold a RapidAPI credit card:
- **Base Mainnet USDC (`eip155:8453`)**: Pay to `0x96c03B0B8525789a1e9aaf01D36aD99f1Fe3c50C` (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
- **Solana Mainnet USDC**: Pay to `AppuXWMLLywE5sUMuEc9eamrmCdyhrnjMmtDANvTmRJz` (`EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`)
- Pass the on-chain tx hash/signature in header `X-PAYMENT-TX: <tx>` (verified on-chain with persistent replay protection).

---

## 5. Quick Verification Commands

```bash
# Public HTTPS Health
curl -sS "https://ourano.us/mcp?app=auditapi&p=/health"

# Public OpenAPI 3.1 Spec
curl -sS "https://ourano.us/mcp?app=auditapi&p=/openapi.json" | head -n 40

# Live Audit #1 — Agentic Web & MCP Readiness
curl -sS -X POST "https://ourano.us/mcp?app=auditapi&p=/v1/audit/agentic-web" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://ourano.us/mcp"}'

# Live Audit #2 — EVM Contract Surface Scanner
curl -sS -X POST "https://ourano.us/mcp?app=auditapi&p=/v1/audit/evm-surface" \
  -H "Content-Type: application/json" \
  -d '{"chain":"bsc-testnet","address":"0xbD875FBC6048461f703691793049Da082CeF9e78"}'

# Live Audit #3 — GitHub / MCP Skill Hygiene Auditor
curl -sS -X POST "https://ourano.us/mcp?app=auditapi&p=/v1/audit/mcp-hygiene" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://github.com/Shah-Limon/vscode-secret-shield"}'
```
