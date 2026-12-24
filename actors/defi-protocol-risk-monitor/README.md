# DeFi Protocol Risk & TVL Hygiene Monitor (Apify Actor #5)

Zero-browser **Node.js 22 ESM** Pay-Per-Event Apify Actor & standalone CLI that queries public **DeFiLlama** endpoints (`https://api.llama.fi/protocol/<slug>` & `https://api.llama.fi/hacks` — zero API key needed) plus optional live **EVM RPC** contract proxy/owner checks to generate an institutional **DeFi Protocol Risk & TVL Hygiene Report**.

## Pay-Per-Event (PPE) Pricing

| Event Key | Type | Price (USD) | Description |
| :--- | :--- | :---: | :--- |
| `apify-actor-start` | Synthetic | `$0.0005` | Flat run initialization fee |
| `protocol-audited` | Primary | `$0.008` | Full DeFi protocol risk report per audited slug |

Creator revenue split: **80%** paid out via PayPal, Wise, or SWIFT wire.

## Institutional Signals Computed

- **TVL Scale & Momentum**: Current TVL (USD), 7-day & 30-day TVL % change, peak historical TVL, drawdown from peak %, protocol age (days), plus separate borrowed / staking / pool2 totals.
- **Multi-Chain Concentration (`HHI`)**: Pure-chain Herfindahl-Hirschman Index (`0–10000`, normalized `0–1`), excluding DeFiLlama derivative keys (`borrowed`, `staking`, `pool2`, `*-borrowed`), with dominant chain share and sorted chain breakdown.
- **Historical Hack & Exploit Impact**: Deterministic matching against DeFiLlama `/hacks` (`defillamaId`, `parentProtocolId`, exact protocol names), tracking incident count, gross USD stolen, returned funds, net unrecovered USD loss, and days since last incident.
- **Security Audit & Governance Transparency**: Audit status (`audited` / `unaudited` / `unknown`), audit count & published audit links (including flagship child-protocol enrichment for parent protocols such as `aave`, `uniswap`, `lido`), category, governance token symbol/address, MCAP/TVL ratio, and GitHub repositories.
- **Optional On-Chain EVM Proxy & Owner Verification**: Read-only `eth_getCode`, EIP-1967/EIP-1822 storage slots, EIP-1167 minimal proxy detection, PUSH-aware `SELFDESTRUCT`/`DELEGATECALL` scanning, and `owner()`/`ERC-20` probes across Ethereum, Base, Arbitrum, BSC, Optimism, and Polygon.
- **Explainable Risk Rating**: `protocolRiskScore` (`0–100`, lower = safer, plus `hygieneScore = 100 - protocolRiskScore`), grade `A+`–`F`, `riskLevel`, `scoreBreakdown` across 5 pillars, structured `riskFlags`, and actionable `recommendations`.

## Example Input

```json
{
  "protocols": [
    "aave",
    "uniswap",
    {
      "slug": "lido",
      "contractAddress": "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84",
      "contractChain": "ethereum"
    }
  ],
  "checkOnChainContract": true,
  "includeHacksFeed": true
}
```

## Standalone CLI Usage (Zero Dependencies Required)

```bash
# Audit Aave & Uniswap live
node src/main.mjs --slugs aave,uniswap --standalone

# Audit a protocol with a specific on-chain EVM pool/vault contract
node src/main.mjs --slugs aave-v3 --contract 0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2 --chain ethereum --standalone

# Run unit + mock + live DeFiLlama tests
node --test test/monitor.test.mjs
```
