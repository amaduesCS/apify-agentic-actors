#!/usr/bin/env node
import { pathToFileURL } from 'node:url';
import { createActorRuntime } from './apify-runtime.mjs';
import { auditBatch } from './monitor.mjs';

const PPE_EVENT_PRICES_USD = {
  'apify-actor-start': 0.0005,
  'protocol-audited': 0.008,
};

function parseCliArgs(argv) {
  const opts = {
    slugs: [],
    contractAddress: null,
    contractChain: null,
    inputFile: null,
    storageDir: null,
    maxConcurrency: null,
    requestTimeoutMs: null,
    checkOnChainContract: null,
    includeHacksFeed: null,
    enrichParentMetadata: null,
    defiLlamaBaseUrl: null,
    standalone: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--standalone') opts.standalone = true;
    else if (arg === '--no-evm') opts.checkOnChainContract = false;
    else if (arg === '--no-hacks') opts.includeHacksFeed = false;
    else if (arg === '--no-enrich') opts.enrichParentMetadata = false;
    else if ((arg === '--slugs' || arg === '--protocols') && argv[i + 1]) {
      opts.slugs.push(...argv[++i].split(',').map((s) => s.trim()).filter(Boolean));
    } else if (arg === '--contract' && argv[i + 1]) {
      opts.contractAddress = argv[++i].trim();
    } else if (arg === '--chain' && argv[i + 1]) {
      opts.contractChain = argv[++i].trim();
    } else if (arg === '--input' && argv[i + 1]) {
      opts.inputFile = argv[++i];
    } else if (arg === '--out' && argv[i + 1]) {
      opts.storageDir = argv[++i];
      opts.standalone = true;
    } else if (arg === '--concurrency' && argv[i + 1]) {
      opts.maxConcurrency = Number(argv[++i]);
    } else if (arg === '--timeout' && argv[i + 1]) {
      opts.requestTimeoutMs = Number(argv[++i]);
    } else if (arg === '--api-base' && argv[i + 1]) {
      opts.defiLlamaBaseUrl = argv[++i];
    } else if (!arg.startsWith('-')) {
      opts.slugs.push(arg);
    }
  }
  return opts;
}

function printHelp() {
  console.log(`DeFi Protocol Risk & TVL Hygiene Monitor (Apify Actor #5 + Standalone CLI)

Usage:
  node src/main.mjs --slugs aave,uniswap,lido --standalone
  node src/main.mjs --slugs aave-v3 --contract 0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2 --chain ethereum --standalone
  node src/main.mjs --input ./input.json --out ./storage

Options:
  --slugs <list>        Comma-separated DeFiLlama protocol slugs (e.g. aave,uniswap)
  --contract <0x...>    Optional EVM contract address to verify via RPC
  --chain <name>        EVM chain for --contract (ethereum, base, arbitrum, bsc, optimism, polygon)
  --input <file>        Path to Apify-compatible input JSON file
  --out <dir>           Local Apify storage output directory (default: ./storage)
  --no-evm              Skip optional on-chain EVM RPC proxy/owner scan
  --no-hacks            Skip DeFiLlama global /hacks cross-check
  --no-enrich           Skip flagship child-protocol enrichment for parent protocols
  --concurrency <n>     Max protocols audited concurrently (default: 4)
  --timeout <ms>        Per-request timeout in ms (default: 12000)
  --standalone          Force standalone local storage mode (skip Apify SDK)
  -h, --help            Show this help message
`);
}

export async function runActor(argv = process.argv.slice(2)) {
  const cli = parseCliArgs(argv);
  if (cli.help) {
    printHelp();
    return null;
  }

  const cliInput =
    cli.slugs.length > 0
      ? {
          protocols: cli.slugs.map((slug) =>
            cli.contractAddress
              ? { slug, contractAddress: cli.contractAddress, contractChain: cli.contractChain || 'ethereum' }
              : slug,
          ),
          ...(cli.checkOnChainContract !== null ? { checkOnChainContract: cli.checkOnChainContract } : {}),
          ...(cli.includeHacksFeed !== null ? { includeHacksFeed: cli.includeHacksFeed } : {}),
          ...(cli.enrichParentMetadata !== null ? { enrichParentMetadata: cli.enrichParentMetadata } : {}),
          ...(cli.maxConcurrency ? { maxConcurrency: cli.maxConcurrency } : {}),
          ...(cli.requestTimeoutMs ? { requestTimeoutMs: cli.requestTimeoutMs } : {}),
          ...(cli.defiLlamaBaseUrl ? { defiLlamaBaseUrl: cli.defiLlamaBaseUrl } : {}),
        }
      : null;

  const runtime = await createActorRuntime({
    standalone: cli.standalone || Boolean(cliInput) || Boolean(cli.inputFile),
    storageDir: cli.storageDir || undefined,
    inputFile: cli.inputFile,
    cliInput,
    eventPricesUsd: PPE_EVENT_PRICES_USD,
    purgeLocalStorage: true,
  });

  const input = await runtime.getInput();
  const protocols = Array.isArray(input.protocols)
    ? input.protocols
    : input.slug
      ? [input.slug]
      : [];

  if (protocols.length === 0) {
    throw new Error('Input must include a non-empty `protocols` array (or pass --slugs aave,uniswap).');
  }

  // Record synthetic actor-start event in standalone billing summary (Apify Cloud charges automatically)
  if (runtime.mode === 'standalone-local') {
    await runtime.charge('apify-actor-start', 1);
  }

  const checkOnChainContract = cli.checkOnChainContract ?? input.checkOnChainContract ?? true;
  const includeHacksFeed = cli.includeHacksFeed ?? input.includeHacksFeed ?? true;
  const enrichParentMetadata = cli.enrichParentMetadata ?? input.enrichParentMetadata ?? true;
  const maxConcurrency = Number(cli.maxConcurrency ?? input.maxConcurrency ?? 4);
  const requestTimeoutMs = Number(cli.requestTimeoutMs ?? input.requestTimeoutMs ?? 12_000);
  const defiLlamaBaseUrl = cli.defiLlamaBaseUrl || input.defiLlamaBaseUrl || 'https://api.llama.fi';

  let chargeLimitReached = false;
  const results = await auditBatch(
    protocols,
    {
      defiLlamaBaseUrl,
      checkOnChainContract,
      includeHacksFeed,
      enrichParentMetadata,
      maxConcurrency,
      requestTimeoutMs,
    },
    async (record) => {
      const chargeRes = await runtime.pushData(record, 'protocol-audited');
      if (chargeRes?.eventChargeLimitReached) {
        chargeLimitReached = true;
        return { stop: true };
      }
      return { stop: false };
    },
  );

  const succeeded = results.filter((r) => !r.error);
  const avgRiskScore =
    succeeded.length > 0
      ? Number(
          (
            succeeded.reduce((sum, r) => sum + (r.protocolRiskScore || 0), 0) / succeeded.length
          ).toFixed(1),
        )
      : 0;

  const summary = {
    actor: 'defi-protocol-risk-monitor',
    runtimeMode: runtime.mode,
    auditedCount: results.length,
    succeededCount: succeeded.length,
    failedCount: results.length - succeeded.length,
    averageProtocolRiskScore: avgRiskScore,
    chargeLimitReached,
    ppeBilling: runtime.getChargeSummary(),
    resultsOverview: results.map((r) => ({
      slug: r.slug,
      name: r.name,
      category: r.category || null,
      protocolRiskScore: r.protocolRiskScore,
      grade: r.grade,
      riskLevel: r.riskLevel,
      currentTvlUsd: r.currentTvlUsd,
      tvlChange7dPct: r.tvlChange7dPct ?? null,
      tvlChange30dPct: r.tvlChange30dPct ?? null,
      chainConcentrationHhi: r.chainConcentrationHhi,
      hackCount: r.hackCount,
      totalExploitUsd: r.totalExploitUsd,
      auditStatus: r.auditStatus,
      ...(r.error ? { error: r.error } : {}),
    })),
    generatedAt: new Date().toISOString(),
  };

  await runtime.setValue('OUTPUT', summary);
  await runtime.exit();
  return { summary, results, storageDir: runtime.storageDir };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runActor()
    .then((out) => {
      if (out) {
        console.log(JSON.stringify(out.summary, null, 2));
      }
    })
    .catch((err) => {
      console.error(`[defi-protocol-risk-monitor] Error: ${err?.message || err}`);
      process.exitCode = 1;
    });
}
