import { fetchDirectUrlBundle, fetchGitHubRepoBundle, parseAuditTarget } from './github.mjs';
import { scanFileHygieneRules } from './rules.mjs';
import { scanFileSecrets } from './secrets.mjs';
import { scoreHygiene } from './scoring.mjs';

async function runPool(items, concurrency, worker) {
  const limit = Math.max(1, Math.min(concurrency, items.length || 1));
  let idx = 0;
  let stopped = false;
  const results = new Array(items.length);

  async function next() {
    while (!stopped) {
      const current = idx++;
      if (current >= items.length) return;
      const out = await worker(items[current], current, () => stopped);
      if (out === undefined) continue;
      if (out && out.__stop) {
        stopped = true;
        results[current] = out.value;
        return;
      }
      results[current] = out;
    }
  }

  await Promise.all(Array.from({ length: limit }, () => next()));
  return results.filter((r) => r !== undefined);
}

/**
 * Run a defensive read-only supply-chain hygiene audit on a single public GitHub repo
 * or direct SKILL.md / mcp.json / package.json URL.
 */
export async function auditTarget(
  rawEntry,
  {
    maxFilesPerRepo = 28,
    requestTimeoutMs = 10_000,
    includePii = false,
    githubToken = process.env.GITHUB_TOKEN || '',
    userAgent = 'AIRepoMCPHygieneAuditor/1.0 (+https://apify.com)',
    allowLoopback = false,
    githubApiBase = 'https://api.github.com',
    rawBase = 'https://raw.githubusercontent.com',
  } = {},
) {
  const startedAt = Date.now();
  const target = parseAuditTarget(rawEntry, { allowLoopback });
  if (!target) {
    throw new Error(`Invalid or unsafe audit target URL: ${JSON.stringify(rawEntry)}`);
  }

  const bundle =
    target.kind === 'github_repo'
      ? await fetchGitHubRepoBundle(target, {
          maxFilesPerRepo,
          requestTimeoutMs,
          githubToken,
          userAgent,
          githubApiBase,
          rawBase,
        })
      : await fetchDirectUrlBundle(target, {
          requestTimeoutMs,
          userAgent,
        });

  const secretFindings = [];
  const ruleFindings = [];

  for (const file of bundle.files) {
    const fileSecrets = scanFileSecrets(file.content, file.path, { includePii });
    secretFindings.push(...fileSecrets);

    const fileRules = scanFileHygieneRules(file.content, file.path);
    ruleFindings.push(...fileRules);
  }

  const scoring = scoreHygiene({
    targetType: target.kind,
    secretFindings,
    ruleFindings,
    governance: bundle.governance,
  });

  const realSecretCount = secretFindings.filter((f) => f.category === 'exposed_secret' && !f.inTestOrExamplePath).length;
  const testSecretCount = secretFindings.filter((f) => f.category === 'exposed_secret' && f.inTestOrExamplePath).length;
  const piiCount = secretFindings.filter((f) => f.category === 'pii').length;

  return {
    inputTarget: target.inputTarget,
    targetType: target.kind,
    repository: bundle.repository,
    defaultBranch: bundle.defaultBranch,
    apiRateLimitedFallback: bundle.apiRateLimited,
    repoMetadata: bundle.repoMetadata,
    hygieneScore: scoring.hygieneScore,
    grade: scoring.grade,
    riskLevel: scoring.riskLevel,
    scoreBreakdown: scoring.scoreBreakdown,
    summary: {
      filesScanned: bundle.files.length,
      secretsCount: realSecretCount,
      testFixtureSecretsCount: testSecretCount,
      piiCount,
      unpinnedScriptsCount: ruleFindings.filter((f) => f.category === 'unpinned_script').length,
      dangerousExecCount: ruleFindings.filter((f) => f.category === 'dangerous_exec').length,
      excessivePermissionsCount: ruleFindings.filter((f) => f.category === 'excessive_permissions').length,
      hasLicense: bundle.governance.hasLicense,
      hasSecurityPolicy: bundle.governance.hasSecurityPolicy,
      hasGitignore: bundle.governance.hasGitignore,
      hasLockfile: bundle.governance.hasLockfile,
      committedEnvFilesCount: bundle.governance.committedEnvFiles.length,
      skillFilesDetected: bundle.governance.skillFiles.length,
      mcpConfigFilesDetected: bundle.governance.mcpConfigFiles.length,
    },
    governance: bundle.governance,
    scannedFiles: bundle.files.map((f) => ({ path: f.path, byteLength: f.byteLength })),
    findings: {
      secrets: secretFindings,
      unpinnedScripts: ruleFindings.filter((f) => f.category === 'unpinned_script'),
      dangerousExec: ruleFindings.filter((f) => f.category === 'dangerous_exec'),
      excessivePermissions: ruleFindings.filter((f) => f.category === 'excessive_permissions'),
    },
    remediationChecklist: scoring.remediationChecklist,
    durationMs: Date.now() - startedAt,
    auditedAt: new Date().toISOString(),
  };
}

/**
 * Batch-audit a list of public GitHub repositories or direct URLs with bounded concurrency
 * and optional per-item callback (Apify Actor.pushData + PPE charging).
 */
export async function auditBatch(targets, options = {}, onItem = null) {
  const { maxConcurrency = 3, allowLoopback = false } = options;
  const deduped = [];
  const seen = new Set();

  for (const entry of targets || []) {
    const parsed = parseAuditTarget(entry, { allowLoopback });
    if (!parsed) continue;
    if (!seen.has(parsed.inputTarget)) {
      seen.add(parsed.inputTarget);
      deduped.push(parsed.inputTarget);
    }
  }

  return runPool(deduped, maxConcurrency, async (targetUrl, _index, isStopped) => {
    let record;
    try {
      record = await auditTarget(targetUrl, options);
    } catch (err) {
      record = {
        inputTarget: targetUrl,
        targetType: 'error',
        repository: null,
        hygieneScore: 0,
        grade: 'F',
        riskLevel: 'error',
        error: String(err?.message || err),
        remediationChecklist: [],
        auditedAt: new Date().toISOString(),
      };
    }

    if (isStopped()) return undefined;
    if (onItem) {
      const cbRes = await onItem(record);
      if (cbRes?.stop) {
        return { __stop: true, value: record };
      }
    }
    return record;
  });
}
