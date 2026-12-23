# Apify Store Launch & Mainland China Creator Payout Guide (Verified 2026)

This guide documents verified **Apify Store Pay-Per-Event (PPE)** monetization economics, **Mainland China individual payout compatibility (no Stripe-only wall!)**, and exact CLI deployment commands for both Actors in this workspace.

---

## 1. Verified Apify Store Monetization & Payout Rules (2026)

### Revenue Share & Pricing Model
- **Flagship Pricing Model**: **Pay-Per-Event (PPE)** is Apify Store's primary monetization model (legacy rental pricing was retired in 2026). Users pay programmatically per billable event triggered via `Actor.pushData(item, eventName)` or `Actor.charge({ eventName, count })`.
- **Creator Revenue Split**: **80% creator share / 20% Apify commission**, calculated on paid buyer revenue **after underlying platform usage costs** (compute/memory/proxy/storage). Because both Actors here are lightweight, zero-browser Node.js 22 ESM HTTP/JSON-RPC workers (no Playwright/Chrome overhead!), platform compute cost per 1,000 events is tiny—maximizing net creator margin.
- **Budget Cap Protection**: Both Actors inspect `chargeResult?.eventChargeLimitReached` returned by `Actor.pushData(record, eventName)` and halt immediately when a buyer hits their run spending cap.
- **Synthetic vs. Custom Events**:
  - `apify-actor-start` is a **synthetic platform event** billed automatically by Apify when configured in Console—**do NOT call `Actor.charge({ eventName: 'apify-actor-start' })` in code**.
  - `domain-audited` (`$0.005`) and `contract-scanned` (`$0.004`) are **custom primary events** triggered per item via `Actor.pushData(record, '<event-name>')`.

### Verified Payout Rails & Mainland China Compatibility (NO Stripe Connect Wall!)

Unlike Gumroad/Stripe-only marketplaces that block Mainland China individuals via Stripe Connect, **Apify handles billing directly and disburses creator payouts via PayPal, Wise, or international SWIFT bank wire from the Czech Republic**:

| Payout Method | Minimum Threshold | Mainland China Individual Compatibility | Fees & Practical Notes |
| :--- | :---: | :---: | :--- |
| **PayPal** | **`$20`** | **Supported** (recommended starter rail) | Fastest path to first payout at `$20`. Withdraw USD from Mainland China PayPal to domestic bank card via PayPal's official China withdrawal partners (subject to personal annual `$50,000` FX quota). |
| **Wise** | **`$20`** | **Conditional** (depends on residency / existing Wise multi-currency account) | Mid-market FX rates and `$20` minimum if you already hold an eligible Wise account; Mainland China new residents may face local balance restrictions. |
| **Bank Transfer (SWIFT Wire)** | **`$100`** | **Supported** (best once scaling past `$500+/mo`) | Sent via SWIFT from Apify (Czech Republic) using **SHA (shared costs)**; intermediary/receiving banks typically deduct `$10–$50` per wire. Domestic banks (e.g., CMB / BOC / ICBC) may ask for income source declaration (software development / export of technical services) when settling USD to RMB. |
| **Payoneer** | *Not natively listed* | N/A | Use **PayPal** (`$20` threshold) or **SWIFT Bank Wire** (`$100` threshold) instead. |

### Monthly Invoice Schedule & KYC
- **11th of each month**: Apify automatically generates your payout invoice covering paid buyer usage from the previous calendar month.
- **11th–14th**: Creator review window; invoices **auto-approve on the 14th** if no changes are requested.
- **21st–25th**: Payout disbursed to your configured PayPal, Wise, or SWIFT bank account.
- **Rollovers**: Balances below the threshold (`$20` PayPal/Wise or `$100` Bank Wire), or accounts that have not yet finished KYC, automatically **roll over** to the next month (never forfeited).
- **Mandatory KYC (AML Compliance)**: Configure under **Apify Console -> Development -> Insights -> Payouts** (or an Actor's **Publication** tab). Individuals submit full legal name + high-resolution valid ID (passport / national ID / driver's license) matching their billing profile exactly.

---

## 2. Deployed Actors & Recommended PPE Pricing

| Actor | Path | Primary Event Key | Recommended Price | Synthetic Start Event |
| :--- | :--- | :--- | :---: | :---: |
| **Agentic Web & MCP Readiness Auditor** | `actors/agentic-web-mcp-auditor` | `domain-audited` | **`$0.005` / domain** (`$5 / 1,000 domains`) | `apify-actor-start`: `$0.0005` |
| **Multi-Chain EVM Contract & Security Surface Scanner** | `actors/evm-contract-surface-scanner` | `contract-scanned` | **`$0.004` / contract** (`$4 / 1,000 contracts`) | `apify-actor-start`: `$0.0005` |
| **GitHub / MCP Tool & Skill Hygiene Auditor** | `actors/ai-repo-mcp-security-scanner` | `repo-audited` | **`$0.006` / repo or URL** (`$6 / 1,000 targets`) | `apify-actor-start`: `$0.0005` |
| **Web-to-Agent Citation JSON & Structured Markdown Extractor** | `actors/web-to-agent-markdown` | `page-extracted` | **`$0.010` / page** (`$10 / 1,000 pages`) | `apify-actor-start`: `$0.005` |

---

## 3. Exact Deployment Commands (`apify login && apify push`)

### Step A: Install Apify CLI & Authenticate
```bash
npm install -g apify-cli
apify --version

# Authenticate interactively (or pass APIFY_TOKEN env var from Console -> Settings -> Integrations)
apify login
```

### Step B: Push Actor #1 — Agentic Web & MCP Readiness Auditor
```bash
cd /Users/dustinstudio/Downloads/makefun/projects/apify-actors-passive/actors/agentic-web-mcp-auditor

# Verify tests pass before pushing
node --test test/auditor.test.mjs

# Push to Apify Cloud (builds Dockerfile on apify/actor-node:22 & installs apify@^4.0.0)
apify push
```

### Step C: Push Actor #2 — Multi-Chain EVM Contract & Security Surface Scanner
```bash
cd /Users/dustinstudio/Downloads/makefun/projects/apify-actors-passive/actors/evm-contract-surface-scanner

# Verify tests pass before pushing
node --test test/scanner.test.mjs

# Push to Apify Cloud
apify push
```

### Step C2: Push Actor #3 — GitHub / MCP Tool & Skill Hygiene Auditor
```bash
cd /Users/dustinstudio/Downloads/makefun/projects/apify-actors-passive/actors/ai-repo-mcp-security-scanner

# Verify tests pass before pushing
node --test test/scanner.test.mjs

# Push to Apify Cloud
apify push
```

### Step C3: Push Actor #4 — Web-to-Agent Citation JSON & Structured Markdown Extractor
```bash
cd /Users/dustinstudio/Downloads/makefun/projects/apify-actors-passive/actors/web-to-agent-markdown

# Verify tests pass before pushing
node --test test/extractor.test.mjs

# Push to Apify Cloud
apify push
```

### Step D: Enable Pay-Per-Event Monetization in Apify Console
For **each** pushed Actor:
1. Open **Apify Console -> Actors -> `<actor-name>` -> Publication**.
2. Set **Visibility**: `Public` (Apify Store).
3. Under **Monetization**, select **Pay per event** and add exact event keys matching `.actor/pay_per_event.json`:
   - Actor #1:
     - `apify-actor-start` -> `$0.0005` (Synthetic start event)
     - `domain-audited` -> `$0.005` (**Mark as Primary Event**)
   - Actor #2:
     - `apify-actor-start` -> `$0.0005` (Synthetic start event)
     - `contract-scanned` -> `$0.004` (**Mark as Primary Event**)
   - Actor #3:
     - `apify-actor-start` -> `$0.0005` (Synthetic start event)
     - `repo-audited` -> `$0.006` (**Mark as Primary Event**)
   - Actor #4:
     - `apify-actor-start` -> `$0.005` (Synthetic start event)
     - `page-extracted` -> `$0.010` (**Mark as Primary Event**)
4. Run one smoke test on Apify Cloud using the prefilled `input_schema.json` defaults so the Store page automatically gets a live green **"Last run succeeded"** badge and sample dataset preview.
5. Configure **Development -> Insights -> Payouts**: complete KYC and select **PayPal** (`$20` min) or **Bank Transfer (SWIFT)** (`$100` min).

---

## 4. Distribution & Organic Acquisition Tips (Zero Ad Spend)
- **MCP Server Integration**: Apify automatically exposes public Actors with clean `.actor/input_schema.json` + `.actor/output_schema.json` via the official Apify MCP Server (`mcp.apify.com`), allowing Claude/Cursor/OpenAI agents to invoke and pay for your Actors directly.
- **Categories & SEO Keywords**:
  - Actor #1: Category `SEO Tools` / `AI` / `Developer Tools`; keywords: `llms.txt checker`, `MCP server auditor`, `A2A agent.json validator`, `robots.txt AI bots`, `x402 detector`.
  - Actor #2: Category `Finance` / `Web3` / `Security`; keywords: `EVM contract scanner`, `EIP-1967 proxy detector`, `EIP-1167 clone scanner`, `smart contract compliance`, `ERC-20 analyzer`.
