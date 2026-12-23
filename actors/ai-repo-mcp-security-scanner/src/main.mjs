#!/usr/bin/env node
import { pathToFileURL } from 'node:url';
import { createActorRuntime } from './apify-runtime.mjs';
import { auditBatch } from './scanner.mjs';

const PPE_EVENT_PRICES_USD = {
  'apify-actor-start': 0.0005,
  'repo-audited': 0.006,
};

function parseCliArgs(argv) {
  const opts = {
    targets: [],
    inputFile: null,
    storageDir: null,
    maxConcurrency: null,
    maxFilesPerRepo: null,
    requestTimeoutMs: null,
    includePii: null,
    standalone: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--standalone') opts.standalone = true;
    else if (arg === '--include-pii') opts.includePii = true;
    else if ((arg === '--targets' || arg === '--urls') && argv[i + 1]) {
      opts.targets.push(...argv[++i].split(',').map((s) => s.trim()).filter(Boolean));
    } else if (arg === '--input' && argv[i + 1]) {
      opts.inputFile = argv[++i];
    } else if (arg === '--out' && argv[i + 1]) {
      opts.storageDir = argv[++i];
      opts.standalone = true;
    } else if (arg === '--concurrency' && argv[i + 1]) {
      opts.maxConcurrency = Number(argv[++i]);
    } else if (arg === '--max-files' && argv[i + 1]) {
      opts.maxFilesPerRepo = Number(argv[++i]);
    } else if (arg === '--timeout' && argv[i + 1]) {
      opts.requestTimeoutMs = Number(argv[++i]);
    } else if (/^https?:\/\//i.test(arg) || /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(arg)) {
      opts.targets.push(arg);
    }
  }
  return opts;
}

function printHelp() {
  console.log(`GitHub / MCP Tool & Skill Hygiene Auditor (Apify Actor + Standalone CLI)

Usage:
  node src/main.mjs --targets https://github.com/Shah-Limon/vscode-secret-shield,https://github.com/Shah-Limon/agentmesh-oaw-studio
  node src/main.mjs --input ./input.json --out ./storage

Options:
  --targets <list>      Comma-separated public GitHub repo URLs or SKILL.md / mcp.json / package.json URLs
  --input <file>        Path to Apify-compatible input JSON file
  --out <dir>           Local Apify storage output directory (default: ./storage)
  --concurrency <n>     Max targets audited concurrently (default: 3)
  --max-files <n>       Max high-signal files scanned per repo (default: 28)
  --timeout <ms>        Per-HTTP request timeout in ms (default: 10000)
  --include-pii         Include Medium PII findings (emails, phones, RFC1918 IPs)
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
    cli.targets.length > 0
      ? {
          targets: cli.targets.map((url) => ({ url })),
          ...(cli.maxConcurrency ? { maxConcurrency: cli.maxConcurrency } : {}),
          ...(cli.maxFilesPerRepo ? { maxFilesPerRepo: cli.maxFilesPerRepo } : {}),
          ...(cli.requestTimeoutMs ? { requestTimeoutMs: cli.requestTimeoutMs } : {}),
          ...(cli.includePii !== null ? { includePii: cli.includePii } : {}),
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
  const targets = Array.isArray(input.targets)
    ? input.targets
    : Array.isArray(input.startUrls)
      ? input.startUrls
      : [];
  if (targets.length === 0) {
    throw new Error('Input must include a non-empty `targets` array (or pass --targets <url1,url2>).');
  }

  const maxConcurrency = Number(cli.maxConcurrency ?? input.maxConcurrency ?? 3);
  const maxFilesPerRepo = Number(cli.maxFilesPerRepo ?? input.maxFilesPerRepo ?? 28);
  const requestTimeoutMs = Number(cli.requestTimeoutMs ?? input.requestTimeoutMs ?? 10_000);
  const includePii = cli.includePii ?? input.includePii ?? false;
  const githubToken = String(input.githubToken || process.env.GITHUB_TOKEN || '');
  const userAgent = String(input.userAgent || 'AIRepoMCPHygieneAuditor/1.0 (+https://apify.com)');

  let chargeLimitReached = false;
  const results = await auditBatch(
    targets,
    { maxConcurrency, maxFilesPerRepo, requestTimeoutMs, includePii, githubToken, userAgent },
    async (record) => {
      const chargeRes = await runtime.pushData(record, 'repo-audited');
      if (chargeRes?.eventChargeLimitReached) {
        chargeLimitReached = true;
        return { stop: true };
      }
      return { stop: false };
    },
  );

  const avgScore =
    results.length > 0
      ? Number((results.reduce((sum, r) => sum + (r.hygieneScore || 0), 0) / results.length).toFixed(2))
      : 0;

  const summary = {
    actor: 'ai-repo-mcp-security-scanner',
    runtimeMode: runtime.mode,
    auditedCount: results.length,
    averageHygieneScore: avgScore,
    chargeLimitReached,
    ppeBilling: runtime.getChargeSummary(),
    resultsOverview: results.map((r) => ({
      inputTarget: r.inputTarget,
      targetType: r.targetType,
      hygieneScore: r.hygieneScore,
      grade: r.grade,
      riskLevel: r.riskLevel,
      secretsCount: r.summary?.secretsCount ?? 0,
      unpinnedScriptsCount: r.summary?.unpinnedScriptsCount ?? 0,
      dangerousExecCount: r.summary?.dangerousExecCount ?? 0,
      excessivePermissionsCount: r.summary?.excessivePermissionsCount ?? 0,
      hasLicense: r.summary?.hasLicense ?? false,
      hasSecurityPolicy: r.summary?.hasSecurityPolicy ?? false,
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
      console.error(`[ai-repo-mcp-security-scanner] Error: ${err?.message || err}`);
      process.exitCode = 1;
    });
}
