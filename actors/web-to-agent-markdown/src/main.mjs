#!/usr/bin/env node
import { pathToFileURL } from 'node:url';
import { createActorRuntime } from './apify-runtime.mjs';
import { extractBatch } from './extractor.mjs';

const PPE_EVENT_PRICES_USD = {
  'apify-actor-start': 0.005,
  'page-extracted': 0.01,
};

function parseCliArgs(argv) {
  const opts = {
    urls: [],
    inputFile: null,
    storageDir: null,
    maxTokens: null,
    maxConcurrency: null,
    requestTimeoutMs: null,
    stripBoilerplate: null,
    includeCitations: null,
    includeMetadata: null,
    includeLinks: null,
    standalone: false,
    allowLoopback: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--standalone') opts.standalone = true;
    else if (arg === '--allow-loopback') opts.allowLoopback = true;
    else if (arg === '--no-strip') opts.stripBoilerplate = false;
    else if (arg === '--no-citations') opts.includeCitations = false;
    else if (arg === '--no-metadata') opts.includeMetadata = false;
    else if (arg === '--no-links') opts.includeLinks = false;
    else if (arg === '--urls' && argv[i + 1]) {
      opts.urls.push(...argv[++i].split(',').map((s) => s.trim()).filter(Boolean));
    } else if (arg === '--input' && argv[i + 1]) {
      opts.inputFile = argv[++i];
    } else if (arg === '--out' && argv[i + 1]) {
      opts.storageDir = argv[++i];
      opts.standalone = true;
    } else if (arg === '--max-tokens' && argv[i + 1]) {
      opts.maxTokens = Number(argv[++i]);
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
  console.log(`Web-to-Agent Citation JSON & Structured Markdown Extractor (Apify Actor + Standalone CLI)

Usage:
  node src/main.mjs --urls https://shah-limon.github.io/devcrypto-hub/,https://ourano.us/mcp
  node src/main.mjs --input ./input.json --out ./storage

Options:
  --urls <list>         Comma-separated public target URLs to extract
  --input <file>        Path to Apify-compatible input JSON file
  --out <dir>           Local Apify storage output directory (default: ./storage)
  --max-tokens <n>      Optional token budget cap (0 = unlimited, default: 16000)
  --concurrency <n>     Max URLs extracted concurrently (default: 5)
  --timeout <ms>        Per-URL HTTP timeout in ms (default: 12000)
  --no-strip            Keep <nav>, <footer>, and <aside> elements
  --no-citations        Omit character-offset citation anchors
  --no-metadata         Omit OpenGraph & JSON-LD metadata object
  --no-links            Omit outbound canonical links list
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
          ...(cli.maxTokens !== null ? { maxTokens: cli.maxTokens } : {}),
          ...(cli.maxConcurrency ? { maxConcurrency: cli.maxConcurrency } : {}),
          ...(cli.requestTimeoutMs ? { requestTimeoutMs: cli.requestTimeoutMs } : {}),
          ...(cli.stripBoilerplate !== null ? { stripBoilerplate: cli.stripBoilerplate } : {}),
          ...(cli.includeCitations !== null ? { includeCitations: cli.includeCitations } : {}),
          ...(cli.includeMetadata !== null ? { includeMetadata: cli.includeMetadata } : {}),
          ...(cli.includeLinks !== null ? { includeLinks: cli.includeLinks } : {}),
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

  const maxTokens = Number(cli.maxTokens ?? input.maxTokens ?? 16000);
  const maxConcurrency = Number(cli.maxConcurrency ?? input.maxConcurrency ?? 5);
  const requestTimeoutMs = Number(cli.requestTimeoutMs ?? input.requestTimeoutMs ?? 12_000);
  const stripBoilerplate = cli.stripBoilerplate ?? input.stripBoilerplate ?? true;
  const includeCitations = cli.includeCitations ?? input.includeCitations ?? true;
  const includeMetadata = cli.includeMetadata ?? input.includeMetadata ?? true;
  const includeLinks = cli.includeLinks ?? input.includeLinks ?? true;
  const userAgent = String(input.userAgent || 'WebToAgentMarkdown/1.0 (+https://apify.com)');

  let chargeLimitReached = false;
  const results = await extractBatch(
    startUrls,
    {
      maxTokens,
      maxConcurrency,
      requestTimeoutMs,
      stripBoilerplate,
      includeCitations,
      includeMetadata,
      includeLinks,
      userAgent,
      allowLoopback: cli.allowLoopback,
    },
    async (record) => {
      const chargeRes = await runtime.pushData(record, 'page-extracted');
      if (chargeRes?.eventChargeLimitReached) {
        chargeLimitReached = true;
        return { stop: true };
      }
      return { stop: false };
    },
  );

  const succeededCount = results.filter((r) => !r.error).length;
  const totalTokens = results.reduce((sum, r) => sum + (r.tokenEstimate || 0), 0);
  const totalCitations = results.reduce((sum, r) => sum + (r.citationCount || 0), 0);

  const summary = {
    actor: 'web-to-agent-markdown',
    runtimeMode: runtime.mode,
    extractedCount: results.length,
    succeededCount,
    failedCount: results.length - succeededCount,
    totalTokenEstimate: totalTokens,
    totalCitations,
    chargeLimitReached,
    ppeBilling: runtime.getChargeSummary(),
    resultsOverview: results.map((r) => ({
      inputUrl: r.inputUrl,
      title: r.title,
      contentType: r.contentType,
      tokenEstimate: r.tokenEstimate,
      citationCount: r.citationCount,
      outboundLinkCount: r.outboundLinkCount,
      truncated: r.truncated,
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
      console.error(`[web-to-agent-markdown] Error: ${err?.message || err}`);
      process.exitCode = 1;
    });
}
