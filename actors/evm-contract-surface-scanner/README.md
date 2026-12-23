# Multi-Chain EVM Contract & Security Surface Scanner

Read-only, zero-bloat EVM smart contract compliance & security surface scanner across **Ethereum, Base, Arbitrum, BSC, Optimism, Polygon, and BSC Testnet**. Built for quant desks, wallet security teams, token listing analysts, and on-chain compliance pipelines that need structured JSON risk telemetry across hundreds or thousands of contract addresses.

## Supported Chains (Built-In Public RPC Failover + Custom RPC Override)

- `ethereum` (Chain ID `1`)
- `base` (Chain ID `8453`)
- `arbitrum` (Chain ID `42161`)
- `bsc` (Chain ID `56`)
- `bsc-testnet` (Chain ID `97`)
- `optimism` (Chain ID `10`)
- `polygon` (Chain ID `137`)

## What It Analyzes Per Contract (100% Read-Only JSON-RPC)

1. **Contract vs. EOA Verification**: `eth_getCode`, deployed `bytecodeSize`, Solidity CBOR metadata stripping, and deterministic `codeSha256` fingerprint.
2. **Proxy & Upgradeability Detection**:
   - **EIP-1967** implementation slot (`0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`), admin slot (`0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103`), and beacon slot (`0xa3f0ad74...`)
   - **EIP-1822** UUPS proxiable slot (`0xc5f16f0f...`)
   - **EIP-1167** minimal proxy clone runtime bytecode extraction (standard & compact variants)
   - Automatically fetches and analyzes the resolved **implementation contract bytecode** as well!
3. **PUSH-Safe EVM Opcode Surface Scan**: Walks bytecode instruction-by-instruction (skipping `PUSH1`–`PUSH32` immediate constants and trailing Solidity CBOR metadata) to accurately count executable `DELEGATECALL` (`0xf4`), `SELFDESTRUCT` (`0xff`), `CALLCODE` (`0xf2`), `CREATE` (`0xf0`), `CREATE2` (`0xf5`), and `ORIGIN` (`tx.origin`, `0x32`).
4. **ERC-20 & Ownership Probes**: Read-only `eth_call` probes for `name()`, `symbol()` (supporting both ABI dynamic strings and legacy `bytes32` strings), `decimals()`, `totalSupply()`, and `owner()`.
5. **Objective `surfaceRiskScore` (0–100)**: Explainable compliance scoring (`low` / `medium` / `high` / `critical`) with itemized `riskFactors` and actionable `recommendations`.

## Pay-Per-Event (PPE) Pricing

| Event Key | Price (USD) | Description |
| :--- | :---: | :--- |
| `apify-actor-start` | `$0.0005` | Flat initialization fee per run |
| `contract-scanned` *(primary)* | `$0.004` | Per scanned EVM contract record pushed to dataset |

## Input Example

```json
{
  "targets": [
    {
      "address": "0xbD875FBC6048461f703691793049Da082CeF9e78",
      "chain": "bsc-testnet"
    }
  ],
  "defaultChain": "ethereum",
  "maxConcurrency": 5,
  "scanImplementation": true,
  "probeErc20": true
}
```

## Standalone CLI Usage (Node.js 22+)

```bash
node src/main.mjs \
  --chain bsc-testnet \
  --targets 0xbD875FBC6048461f703691793049Da082CeF9e78 \
  --out ./storage

# Inspect generated Apify Dataset JSON files:
ls -la ./storage/datasets/default/
```

## Deploy to Apify Store

```bash
apify login
apify push
```
