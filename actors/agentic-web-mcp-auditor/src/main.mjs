#!/usr/bin/env node
import { pathToFileURL } from 'node:url';
import { createActorRuntime } from './apify-runtime.mjs';
import { auditBatch } from './auditor.mjs';

const PPE_EVENT_PRICES_USD = {
  'apify-actor-start': 0.0005,
  'domain-audited': 0.005,
};

function parseCliArgs(argv) {
  const opts = {
    urls: [],
    inputFile: null,
    storageDir: null,
    maxConcurrency: null,
    requestTimeoutMs: null,
    checkX402: null,
    probeSubpath: null,
    standalone: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--standalone') opts.standalone = true;
    else if (arg === '--no-x402') opts.checkX402 = false;
    else if (arg === '--no-subpath') opts.probeSubpath = false;
    else if (arg === '--urls' && argv[i + 1]) {
      opts.urls.push(...argv[++i].split(',').map((s) => s.trim()).filter(Boolean));
    } else if (arg === '--input' && argv[i + 1]) {
      opts.inputFile = argv[++i];
    } else if (arg === '--out' && argv[i + 1]) {
      opts.storageDir = argv[++i];
      opts.standalone = true;
    } else if (arg === '--concurrency' && argv[i + 1]) {
      opts.maxConcurrency = Number(argv[++i]);
    } else if (arg === '--timeout' && argv[i + 1]) {
      opts.requestTimeoutMs = Number(argv[++i]);
    } else if (/^https?:\/\//i.test(arg)) {
      opts.urls.push(arg);
    }
  }
  return opts;
}

function printHelp() {
  console.log(`Agentic Web & MCP Readiness Auditor (Apify Actor + Standalone CLI)

Usage:
  node src/main.mjs --urls https://ourano.us/mcp,https://shah-limon.github.io/devcrypto-hub/agentmesh/
  node src/main.mjs --input ./input.json --out ./storage

Options:
  --urls <list>         Comma-separated target URLs to audit
  --input <file>        Path to Apify-compatible input JSON file
  --out <dir>           Local Apify storage output directory (default: ./storage)
  --concurrency <n>     Max domains audited concurrently (default: 5)
  --timeout <ms>        Per-probe HTTP timeout in ms (default: 10000)
  --no-x402             Skip x402 payment-header probes
  --no-subpath          Only probe origin root (skip subpath manifests)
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
    cli.urls.length > 0
      ? {
          startUrls: cli.urls.map((url) => ({ url })),
          ...(cli.maxConcurrency ? { maxConcurrency: cli.maxConcurrency } : {}),
          ...(cli.requestTimeoutMs ? { requestTimeoutMs: cli.requestTimeoutMs } : {}),
          ...(cli.checkX402 !== null ? { checkX402: cli.checkX402 } : {}),
          ...(cli.probeSubpath !== null ? { probeSubpath: cli.probeSubpath } : {}),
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
  const startUrls = Array.isArray(input.startUrls) ? input.startUrls : [];
  if (startUrls.length === 0) {
    throw new Error('Input must include a non-empty `startUrls` array (or pass --urls <url1,url2>).');
  }

  const maxConcurrency = Number(cli.maxConcurrency ?? input.maxConcurrency ?? 5);
  const requestTimeoutMs = Number(cli.requestTimeoutMs ?? input.requestTimeoutMs ?? 10_000);
  const checkX402 = cli.checkX402 ?? input.checkX402 ?? true;
  const probeSubpath = cli.probeSubpath ?? input.probeSubpath ?? true;
  const userAgent = String(input.userAgent || 'AgenticWebMCPAuditor/1.0 (+https://apify.com)');

  let chargeLimitReached = false;
  const results = await auditBatch(
    startUrls,
    { maxConcurrency, requestTimeoutMs, checkX402, probeSubpath, userAgent },
    async (record) => {
      const chargeRes = await runtime.pushData(record, 'domain-audited');
      if (chargeRes?.eventChargeLimitReached) {
        chargeLimitReached = true;
        return { stop: true };
      }
      return { stop: false };
    },
  );

  const avgScore =
    results.length > 0
      ? Number((results.reduce((sum, r) => sum + (r.agentReadinessScore || 0), 0) / results.length).toFixed(2))
      : 0;

  const summary = {
    actor: 'agentic-web-mcp-auditor',
    runtimeMode: runtime.mode,
    auditedCount: results.length,
    averageReadinessScore: avgScore,
    chargeLimitReached,
    ppeBilling: runtime.getChargeSummary(),
    resultsOverview: results.map((r) => ({
      inputUrl: r.inputUrl,
      agentReadinessScore: r.agentReadinessScore,
      grade: r.grade,
      hasLlmsTxt: r.summary?.hasLlmsTxt ?? false,
      hasMcp: r.summary?.hasMcp ?? false,
      hasAgentManifest: r.summary?.hasAgentManifest ?? false,
      hasX402: r.summary?.hasX402 ?? false,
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
      console.error(`[agentic-web-mcp-auditor] Error: ${err?.message || err}`);
      process.exitCode = 1;
    });
}
