import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  clearHacksCache,
  computeChainConcentration,
  computeTvlMetrics,
  matchProtocolHacks,
  normalizeProtocolSlug,
  parseSlimProtocolStream,
} from '../src/defillama.mjs';
import {
  analyzeEvmBytecode,
  EIP1967_ADMIN_SLOT,
  EIP1967_IMPLEMENTATION_SLOT,
  parseDeFiLlamaEvmAddress,
} from '../src/evm.mjs';
import { runActor } from '../src/main.mjs';
import { auditProtocol } from '../src/monitor.mjs';
import { scoreProtocolRisk } from '../src/scoring.mjs';

test('Slug normalization, DeFiLlama EVM address parser, HHI exclusion of derivative keys & TVL metrics', () => {
  assert.equal(normalizeProtocolSlug('Aave'), 'aave');
  assert.equal(normalizeProtocolSlug('https://defillama.com/protocol/aave-v3'), 'aave-v3');
  assert.equal(normalizeProtocolSlug('https://api.llama.fi/protocol/uniswap'), 'uniswap');
  assert.equal(normalizeProtocolSlug('../etc/passwd'), null);
  assert.equal(normalizeProtocolSlug('http://169.254.169.254/latest'), null);

  assert.deepEqual(parseDeFiLlamaEvmAddress('0x7fc66500c84a76ad7e9c93437bfc5ac33e2ddae9'), {
    chain: 'ethereum',
    address: '0x7fc66500c84a76ad7e9c93437bfc5ac33e2ddae9',
  });
  assert.deepEqual(parseDeFiLlamaEvmAddress('arbitrum:0x912CE59144191C1204E64559FE8253a0e49E6548'), {
    chain: 'arbitrum',
    address: '0x912ce59144191c1204e64559fe8253a0e49e6548',
  });
  assert.equal(parseDeFiLlamaEvmAddress('solana:EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'), null);

  // HHI test: 4 equal chains (25% each -> HHI = 2500), derivative keys MUST be excluded
  const hhiBalanced = computeChainConcentration({
    Ethereum: 100_000_000,
    Arbitrum: 100_000_000,
    Base: 100_000_000,
    Optimism: 100_000_000,
    'Ethereum-borrowed': 900_000_000,
    borrowed: 900_000_000,
    staking: 500_000_000,
    'Arbitrum-pool2': 250_000_000,
  });
  assert.equal(hhiBalanced.activeChainCount, 4);
  assert.equal(hhiBalanced.hhi, 2500);
  assert.equal(hhiBalanced.hhiNormalized, 0.25);
  assert.equal(hhiBalanced.dominantChainSharePct, 25);

  // Single-chain monopoly -> HHI = 10000
  const hhiSingle = computeChainConcentration({ Solana: 50_000_000, staking: 10_000_000 });
  assert.equal(hhiSingle.hhi, 10000);
  assert.equal(hhiSingle.concentrationTier, 'single-chain-dominated');
  assert.equal(hhiSingle.dominantChain, 'Solana');

  // TVL 7d & 30d change % + peak drawdown
  const nowSec = 1_800_000_000;
  const tvl = computeTvlMetrics(
    [
      { date: nowSec - 120 * 86400, totalLiquidityUSD: 200_000_000 },
      { date: nowSec - 30 * 86400, totalLiquidityUSD: 100_000_000 },
      { date: nowSec - 7 * 86400, totalLiquidityUSD: 125_000_000 },
      { date: nowSec, totalLiquidityUSD: 100_000_000 },
    ],
    { Ethereum: 100_000_000, borrowed: 25_000_000 },
  );
  assert.equal(tvl.currentUsd, 100_000_000);
  assert.equal(tvl.change7dPct, -20);
  assert.equal(tvl.change30dPct, 0);
  assert.equal(tvl.peakUsd, 200_000_000);
  assert.equal(tvl.drawdownFromPeakPct, -50);
  assert.equal(tvl.historyDays, 120);
  assert.equal(tvl.borrowedUsd, 25_000_000);
  assert.equal(tvl.utilizationRatio, 0.2);

  // PUSH-aware EVM bytecode analyzer skips immediate 0xff bytes inside PUSH1
  const pushOnlyCode = '0x60ff60f400'; // PUSH1 0xff; PUSH1 0xf4; STOP
  const parsedSafe = analyzeEvmBytecode(pushOnlyCode);
  assert.equal(parsedSafe.hasSelfdestruct, false);
  assert.equal(parsedSafe.hasDelegatecall, false);

  const realSelfdestruct = '0x6001ff'; // PUSH1 0x01; SELFDESTRUCT
  assert.equal(analyzeEvmBytecode(realSelfdestruct).hasSelfdestruct, true);
});

test('parseSlimProtocolStream drops heavy chainTvls/tokens/tokensInUsd across arbitrary chunk boundaries', async () => {
  const sample = JSON.stringify({
    id: 'parent#test',
    name: 'Escaped "Quote" Protocol',
    chainTvls: { Ethereum: { tvl: [{ date: 1, totalLiquidityUSD: 99, note: 'escaped } ] "' }] } },
    tokensInUsd: [{ date: 1, tokens: { ETH: 100 } }],
    tokens: [{ date: 1, tokens: { ETH: 1 } }],
    currentChainTvls: { Ethereum: 500 },
    tvl: [{ date: 1, totalLiquidityUSD: 500 }],
    mcap: 1234.56,
    isParentProtocol: true,
    nullField: null,
  });

  // Split into tiny 7-byte chunks to stress every state boundary
  const encoder = new TextEncoder();
  const bytes = encoder.encode(sample);
  async function* chunked() {
    for (let i = 0; i < bytes.length; i += 7) {
      yield bytes.subarray(i, i + 7);
    }
  }

  const parsed = await parseSlimProtocolStream(chunked());
  assert.equal(parsed.id, 'parent#test');
  assert.equal(parsed.name, 'Escaped "Quote" Protocol');
  assert.equal(parsed.chainTvls, undefined);
  assert.equal(parsed.tokensInUsd, undefined);
  assert.equal(parsed.tokens, undefined);
  assert.deepEqual(parsed.currentChainTvls, { Ethereum: 500 });
  assert.equal(parsed.mcap, 1234.56);
  assert.equal(parsed.isParentProtocol, true);
  assert.equal(parsed.nullField, null);
});

test('Mock DeFiLlama + mock EVM RPC end-to-end: blue-chip vs critical protocol + PPE standalone Actor run', async () => {
  clearHacksCache();
  const nowSec = Math.floor(Date.now() / 1000);

  const mockProtocols = {
    'safe-dex': {
      id: 'parent#safe-dex',
      name: 'Safe DEX',
      symbol: 'SAFE',
      isParentProtocol: true,
      otherProtocols: ['Safe DEX', 'Safe DEX V3'],
      url: 'https://safedex.example',
      twitter: 'safedex',
      github: ['safe-dex'],
      address: '0x1111111111111111111111111111111111111111',
      mcap: 1_200_000_000,
      currentChainTvls: {
        Ethereum: 600_000_000,
        Arbitrum: 500_000_000,
        Base: 500_000_000,
        Optimism: 400_000_000,
      },
      tvl: [
        { date: nowSec - 400 * 86400, totalLiquidityUSD: 1_500_000_000 },
        { date: nowSec - 30 * 86400, totalLiquidityUSD: 1_900_000_000 },
        { date: nowSec - 7 * 86400, totalLiquidityUSD: 1_950_000_000 },
        { date: nowSec, totalLiquidityUSD: 2_000_000_000 },
      ],
      hacks: [],
    },
    'safe-dex-v3': {
      id: '9901',
      name: 'Safe DEX V3',
      category: 'Dexs',
      audits: '3',
      audit_links: ['https://safedex.example/audits'],
    },
    'rug-vault': {
      id: '9999',
      name: 'Rug Vault',
      symbol: 'RUG',
      category: 'Yield',
      audits: '0',
      audit_links: [],
      github: [],
      address: '0x2222222222222222222222222222222222222222',
      currentChainTvls: {
        Fantom: 450_000,
        Ethereum: 20_000,
      },
      tvl: [
        { date: nowSec - 45 * 86400, totalLiquidityUSD: 8_000_000 },
        { date: nowSec - 30 * 86400, totalLiquidityUSD: 2_000_000 },
        { date: nowSec - 7 * 86400, totalLiquidityUSD: 1_000_000 },
        { date: nowSec, totalLiquidityUSD: 470_000 },
      ],
      hacks: [],
    },
  };

  const mockHacks = [
    {
      date: nowSec - 20 * 86400,
      name: 'Rug Vault',
      classification: 'Access Control',
      technique: 'Compromised Admin Key',
      amount: 65_000_000,
      returnedFunds: 0,
      chain: ['Fantom'],
      bridgeHack: false,
      targetType: 'DeFi Protocol',
      defillamaId: '9999',
      description: 'Admin upgraded vault proxy to drain user funds.',
    },
  ];

  // Start mock DeFiLlama HTTP server + mock EVM JSON-RPC server
  const llamaServer = createServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname === '/hacks') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(mockHacks));
      return;
    }
    const m = u.pathname.match(/^\/protocol\/(.+)$/);
    if (m && mockProtocols[m[1]]) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(mockProtocols[m[1]]));
      return;
    }
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ message: 'Not found' }));
  });

  const rpcServer = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const { id, method, params } = body;
      let result = '0x';
      if (method === 'eth_getCode') {
        const addr = String(params[0] || '').toLowerCase();
        if (addr === '0x1111111111111111111111111111111111111111') {
          result = '0x608060405200'; // clean immutable contract
        } else if (addr === '0x2222222222222222222222222222222222222222') {
          result = '0x6080604052f400'; // proxy with DELEGATECALL
        } else if (addr === '0x3333333333333333333333333333333333333333') {
          result = '0x6080604052ff00'; // implementation with SELFDESTRUCT
        }
      } else if (method === 'eth_getStorageAt') {
        const addr = String(params[0] || '').toLowerCase();
        const slot = String(params[1] || '').toLowerCase();
        result = '0x' + '0'.repeat(64);
        if (addr === '0x2222222222222222222222222222222222222222') {
          if (slot === EIP1967_IMPLEMENTATION_SLOT) {
            result = '0x' + '0'.repeat(24) + '3333333333333333333333333333333333333333';
          } else if (slot === EIP1967_ADMIN_SLOT) {
            result = '0x' + '0'.repeat(24) + '4444444444444444444444444444444444444444';
          }
        }
      } else if (method === 'eth_call') {
        result = '0x';
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
    });
  });

  await new Promise((r) => llamaServer.listen(0, '127.0.0.1', r));
  await new Promise((r) => rpcServer.listen(0, '127.0.0.1', r));
  const llamaBase = `http://127.0.0.1:${llamaServer.address().port}`;
  const rpcBase = `http://127.0.0.1:${rpcServer.address().port}`;
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'defi-monitor-test-'));

  try {
    // 1. Safe blue-chip protocol (with child enrichment!)
    const safeReport = await auditProtocol('safe-dex', {
      defiLlamaBaseUrl: llamaBase,
      rpcUrl: rpcBase,
      useHacksCache: false,
    });
    assert.equal(safeReport.name, 'Safe DEX');
    assert.equal(safeReport.category, 'Dexs');
    assert.equal(safeReport.enrichedFromChildSlug, 'safe-dex-v3');
    assert.equal(safeReport.auditStatus, 'audited');
    assert.equal(safeReport.hackCount, 0);
    assert.equal(safeReport.onChainContract.checked, true);
    assert.equal(safeReport.onChainContract.proxyType, 'None');
    assert.equal(safeReport.grade, 'A+');
    assert.ok(safeReport.protocolRiskScore <= 12, `Expected <=12, got ${safeReport.protocolRiskScore}`);
    assert.equal(safeReport.hygieneScore, 100 - safeReport.protocolRiskScore);

    // 2. Critical risky protocol (exploited, unaudited, severe outflow, single-chain, upgradeable SELFDESTRUCT proxy)
    const rugReport = await auditProtocol('rug-vault', {
      defiLlamaBaseUrl: llamaBase,
      rpcUrl: rpcBase,
      useHacksCache: false,
    });
    assert.equal(rugReport.auditStatus, 'unaudited');
    assert.equal(rugReport.hackCount, 1);
    assert.equal(rugReport.totalExploitUsd, 65_000_000);
    assert.equal(rugReport.onChainContract.proxyType, 'EIP-1967');
    assert.equal(rugReport.onChainContract.isUpgradeable, true);
    assert.equal(rugReport.onChainContract.hasSelfdestruct, true);
    assert.equal(rugReport.grade, 'F');
    assert.equal(rugReport.riskLevel, 'critical');
    assert.ok(rugReport.protocolRiskScore >= 80, `Expected >=80, got ${rugReport.protocolRiskScore}`);
    const flagCodes = new Set(rugReport.riskFlags.map((f) => f.code));
    assert.ok(flagCodes.has('LOW_TVL_UNDER_1M'));
    assert.ok(flagCodes.has('SEVERE_7D_TVL_OUTFLOW'));
    assert.ok(flagCodes.has('EXTREME_SINGLE_CHAIN_CONCENTRATION'));
    assert.ok(flagCodes.has('MAJOR_UNRECOVERED_EXPLOIT'));
    assert.ok(flagCodes.has('NO_PUBLISHED_AUDITS'));
    assert.ok(flagCodes.has('ONCHAIN_SELFDESTRUCT_OPCODE'));
    assert.ok(flagCodes.has('ONCHAIN_UPGRADEABLE_PROXY'));

    // 3. Standalone CLI Actor run + Apify PPE billing verification
    const cliOut = await runActor([
      '--slugs',
      'safe-dex,rug-vault',
      '--api-base',
      llamaBase,
      '--no-evm',
      '--out',
      tmpDir,
      '--standalone',
    ]);
    assert.equal(cliOut.summary.auditedCount, 2);
    assert.equal(cliOut.summary.succeededCount, 2);
    assert.equal(cliOut.summary.ppeBilling.events['apify-actor-start'].count, 1);
    assert.equal(cliOut.summary.ppeBilling.events['protocol-audited'].count, 2);
    assert.equal(cliOut.summary.ppeBilling.estimatedTotalUsd, 0.0165); // 0.0005 + 2 * 0.008

    const savedOutput = JSON.parse(
      await readFile(path.join(tmpDir, 'key_value_stores', 'default', 'OUTPUT.json'), 'utf8'),
    );
    assert.equal(savedOutput.actor, 'defi-protocol-risk-monitor');
    assert.equal(savedOutput.auditedCount, 2);
  } finally {
    await new Promise((r) => llamaServer.close(r));
    await new Promise((r) => rpcServer.close(r));
    await rm(tmpDir, { recursive: true, force: true });
    clearHacksCache();
  }
});

test('Live DeFiLlama integration: real Aave & Uniswap protocols produce institutional risk reports', async () => {
  const [aave, uniswap] = await Promise.all([
    auditProtocol('aave', { checkOnChainContract: true, requestTimeoutMs: 15_000 }),
    auditProtocol('uniswap', { checkOnChainContract: true, requestTimeoutMs: 15_000 }),
  ]);

  // Verify Aave live data
  assert.equal(aave.slug, 'aave');
  assert.match(aave.name, /Aave/i);
  assert.equal(aave.category, 'Lending');
  assert.equal(aave.auditStatus, 'audited');
  assert.ok(aave.currentTvlUsd > 1_000_000_000, `Expected Aave TVL > $1B, got ${aave.currentTvlUsd}`);
  assert.equal(typeof aave.tvlChange7dPct, 'number');
  assert.equal(typeof aave.tvlChange30dPct, 'number');
  assert.ok(aave.chainConcentrationHhi >= 100 && aave.chainConcentrationHhi <= 10000);
  assert.ok(aave.chainConcentration.activeChainCount >= 5);
  assert.ok(aave.protocolRiskScore >= 0 && aave.protocolRiskScore <= 100);
  assert.ok(['A+', 'A', 'B', 'C', 'D', 'F'].includes(aave.grade));
  assert.equal(aave.governance.tokenSymbol, 'AAVE');

  // Verify Uniswap live data
  assert.equal(uniswap.slug, 'uniswap');
  assert.match(uniswap.name, /Uniswap/i);
  assert.equal(uniswap.category, 'Dexs');
  assert.equal(uniswap.auditStatus, 'audited');
  assert.ok(uniswap.currentTvlUsd > 500_000_000, `Expected Uniswap TVL > $500M, got ${uniswap.currentTvlUsd}`);
  assert.equal(typeof uniswap.tvlChange7dPct, 'number');
  assert.equal(typeof uniswap.tvlChange30dPct, 'number');
  assert.ok(uniswap.chainConcentrationHhi >= 100 && uniswap.chainConcentrationHhi <= 10000);
  assert.ok(uniswap.protocolRiskScore >= 0 && uniswap.protocolRiskScore <= 100);
  assert.ok(['A+', 'A', 'B', 'C'].includes(uniswap.grade), `Expected blue-chip grade for Uniswap, got ${uniswap.grade}`);
});
