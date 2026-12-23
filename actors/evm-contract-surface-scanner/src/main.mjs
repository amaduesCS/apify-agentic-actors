#!/usr/bin/env node
import { pathToFileURL } from 'node:url';
import { createActorRuntime } from './apify-runtime.mjs';
import { scanBatch } from './scanner.mjs';

const PPE_EVENT_PRICES_USD = {
  'apify-actor-start': 0.0005,
  'contract-scanned': 0.004,
};

function parseCliArgs(argv) {
  const opts = {
    targets: [],
    defaultChain: null,
    rpcUrl: null,
    inputFile: null,
    storageDir: null,
    maxConcurrency: null,
    requestTimeoutMs: null,
    scanImplementation: null,
    probeErc20: null,
    standalone: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--standalone') opts.standalone = true;
    else if (arg === '--no-impl') opts.scanImplementation = false;
    else if (arg === '--no-erc20') opts.probeErc20 = false;
    else if (arg === '--targets' && argv[i + 1]) {
      opts.targets.push(...argv[++i].split(',').map((s) => s.trim()).filter(Boolean));
    } else if (arg === '--chain' && argv[i + 1]) {
      opts.defaultChain = argv[++i];
    } else if (arg === '--rpc' && argv[i + 1]) {
      opts.rpcUrl = argv[++i];
    } else if (arg === '--input' && argv[i + 1]) {
      opts.inputFile = argv[++i];
    } else if (arg === '--out' && argv[i + 1]) {
      opts.storageDir = argv[++i];
      opts.standalone = true;
    } else if (arg === '--concurrency' && argv[i + 1]) {
      opts.maxConcurrency = Number(argv[++i]);
    } else if (arg === '--timeout' && argv[i + 1]) {
      opts.requestTimeoutMs = Number(argv[++i]);
    } else if (/^0x[0-9a-fA-F]{40}$/.test(arg)) {
      opts.targets.push(arg);
    }
  }
  return opts;
}

function printHelp() {
  console.log(`Multi-Chain EVM Contract & Security Surface Scanner (Apify Actor + Standalone CLI)

Usage:
  node src/main.mjs --chain bsc-testnet --targets 0xbD875FBC6048461f703691793049Da082CeF9e78
  node src/main.mjs --input ./input.json --out ./storage

Options:
  --targets <list>      Comma-separated 0x addresses (or chain:0xAddress entries)
  --chain <name>        Default chain: ethereum, base, arbitrum, bsc, bsc-testnet, optimism, polygon
  --rpc <url>           Optional custom RPC URL override for CLI targets
  --input <file>        Path to Apify-compatible input JSON file
  --out <dir>           Local Apify storage output directory (default: ./storage)
  --concurrency <n>     Max contracts scanned concurrently (default: 5)
  --timeout <ms>        Per-RPC call timeout in ms (default: 10000)
  --no-impl             Skip recursive implementation bytecode analysis
  --no-erc20            Skip ERC-20 metadata & owner() eth_call probes
  --standalone          Force standalone local storage mode
  -h, --help            Show this help message
`);
}

function parseCliTargetToken(token, defaultChain, rpcUrl) {
  if (token.includes(':')) {
    const [chainPart, addrPart] = token.split(':');
    return { chain: chainPart, address: addrPart, ...(rpcUrl ? { rpcUrl } : {}) };
  }
  return { chain: defaultChain || 'ethereum', address: token, ...(rpcUrl ? { rpcUrl } : {}) };
}

export async function runActor(argv = process.argv.slice(2)) {
  const cli = parseCliArgs(argv);
  if (cli.help) {
    printHelp();
    return null;
  }

  const cliInput =
    cli.targets.length > 0
      ? {
          targets: cli.targets.map((t) => parseCliTargetToken(t, cli.defaultChain, cli.rpcUrl)),
          defaultChain: cli.defaultChain || 'ethereum',
          ...(cli.maxConcurrency ? { maxConcurrency: cli.maxConcurrency } : {}),
          ...(cli.requestTimeoutMs ? { requestTimeoutMs: cli.requestTimeoutMs } : {}),
          ...(cli.scanImplementation !== null ? { scanImplementation: cli.scanImplementation } : {}),
          ...(cli.probeErc20 !== null ? { probeErc20: cli.probeErc20 } : {}),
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
  const targets = Array.isArray(input.targets) ? input.targets : [];
  if (targets.length === 0) {
    throw new Error('Input must include a non-empty `targets` array (or pass --targets 0x...).');
  }

  const defaultChain = cli.defaultChain || input.defaultChain || 'ethereum';
  const customRpcUrls = input.customRpcUrls && typeof input.customRpcUrls === 'object' ? input.customRpcUrls : {};
  const maxConcurrency = Number(cli.maxConcurrency ?? input.maxConcurrency ?? 5);
  const requestTimeoutMs = Number(cli.requestTimeoutMs ?? input.requestTimeoutMs ?? 10_000);
  const scanImplementation = cli.scanImplementation ?? input.scanImplementation ?? true;
  const probeErc20 = cli.probeErc20 ?? input.probeErc20 ?? true;

  let chargeLimitReached = false;
  const results = await scanBatch(
    targets,
    { defaultChain, customRpcUrls, maxConcurrency, requestTimeoutMs, scanImplementation, probeErc20 },
    async (record) => {
      const chargeRes = await runtime.pushData(record, 'contract-scanned');
      if (chargeRes?.eventChargeLimitReached) {
        chargeLimitReached = true;
        return { stop: true };
      }
      return { stop: false };
    },
  );

  const summary = {
    actor: 'evm-contract-surface-scanner',
    runtimeMode: runtime.mode,
    scannedCount: results.length,
    contractsFound: results.filter((r) => r.isContract).length,
    proxiesFound: results.filter((r) => r.proxyType && r.proxyType !== 'None').length,
    chargeLimitReached,
    ppeBilling: runtime.getChargeSummary(),
    resultsOverview: results.map((r) => ({
      chain: r.chain,
      address: r.address,
      isContract: r.isContract,
      bytecodeSize: r.bytecodeSize,
      proxyType: r.proxyType,
      implementationAddress: r.implementationAddress,
      hasDelegatecall: r.hasDelegatecall,
      hasSelfdestruct: r.hasSelfdestruct,
      erc20Symbol: r.erc20?.symbol ?? null,
      surfaceRiskScore: r.surfaceRiskScore,
      riskLevel: r.riskLevel,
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
      console.error(`[evm-contract-surface-scanner] Error: ${err?.message || err}`);
      process.exitCode = 1;
    });
}
