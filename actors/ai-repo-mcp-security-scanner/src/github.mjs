const MAX_FILE_BYTES = 160_000;

export function isSafePublicUrl(raw, { allowLoopback = false } = {}) {
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
    const h = u.hostname.toLowerCase();
    if (!allowLoopback) {
      if (['localhost', '127.0.0.1', '0.0.0.0', '::1', '[::1]'].includes(h)) return false;
      if (
        /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.)/.test(h)
      ) {
        return false;
      }
      if (h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.localhost')) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Parse a target input into either a GitHub repo descriptor or a direct file URL.
 */
export function parseAuditTarget(entry, { allowLoopback = false } = {}) {
  const raw = typeof entry === 'string' ? entry.trim() : String(entry?.url || entry?.repo || '').trim();
  if (!raw) return null;

  // Shorthand: owner/repo
  const shorthand = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/.exec(raw);
  if (shorthand) {
    const owner = shorthand[1];
    const repo = shorthand[2].replace(/\.git$/i, '');
    return {
      kind: 'github_repo',
      inputTarget: `https://github.com/${owner}/${repo}`,
      owner,
      repo,
      ref: null,
      subpath: null,
    };
  }

  // Reject non-http(s) explicit URI schemes (e.g., file://, ftp://, javascript:, data:)
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw) && !/^https?:\/\//i.test(raw)) {
    return null;
  }

  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  if (!isSafePublicUrl(withScheme, { allowLoopback })) return null;
  const parsed = new URL(withScheme);

  if (parsed.hostname.toLowerCase() === 'github.com' || parsed.hostname.toLowerCase() === 'www.github.com') {
    const segs = parsed.pathname.split('/').filter(Boolean);
    if (segs.length >= 2) {
      const owner = segs[0];
      const repo = segs[1].replace(/\.git$/i, '');
      if (segs[2] === 'blob' && segs.length >= 5) {
        const ref = segs[3];
        const filePath = segs.slice(4).join('/');
        return {
          kind: 'direct_url',
          inputTarget: parsed.href,
          fetchUrl: `https://raw.githubusercontent.com/${owner}/${repo}/${ref}/${filePath}`,
          fileName: filePath,
          repository: `${owner}/${repo}`,
        };
      }
      const ref = segs[2] === 'tree' && segs[3] ? segs[3] : null;
      const subpath = segs[2] === 'tree' && segs.length > 4 ? segs.slice(4).join('/') : null;
      return {
        kind: 'github_repo',
        inputTarget: `https://github.com/${owner}/${repo}`,
        owner,
        repo,
        ref,
        subpath,
      };
    }
  }

  const pathName = parsed.pathname.replace(/^\/+/, '') || 'index.txt';
  return {
    kind: 'direct_url',
    inputTarget: parsed.href,
    fetchUrl: parsed.href,
    fileName: pathName,
    repository: null,
  };
}

async function fetchTextSafe(url, { timeoutMs = 10_000, headers = {} } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      redirect: 'follow',
      headers,
      signal: controller.signal,
    });
    if (!res.ok) {
      return { ok: false, status: res.status, text: '', contentType: res.headers.get('content-type') || '' };
    }
    const contentType = res.headers.get('content-type') || '';
    const text = (await res.text()).slice(0, MAX_FILE_BYTES);
    return { ok: true, status: res.status, text, contentType };
  } catch (err) {
    return { ok: false, status: 0, text: '', error: String(err?.message || err) };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJsonSafe(url, { timeoutMs = 10_000, headers = {} } = {}) {
  const res = await fetchTextSafe(url, { timeoutMs, headers });
  if (!res.ok) return { ok: false, status: res.status, data: null, error: res.error };
  try {
    return { ok: true, status: res.status, data: JSON.parse(res.text) };
  } catch {
    return { ok: false, status: res.status, data: null, error: 'Invalid JSON response' };
  }
}

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|vendor|dist|build|out|\.next|coverage|\.venv|venv|__pycache__|target|assets|images|img|fonts|media)\/|\.(?:png|jpe?g|gif|svg|webp|ico|bmp|woff2?|ttf|eot|mp3|wav|mp4|webm|pdf|zip|gz|tar|tgz|wasm|pyc|so|dylib|dll|exe|bin|lock|min\.js|min\.css|map)$/i;

function scoreFilePriority(filePath) {
  const lower = filePath.toLowerCase();
  const base = lower.split('/').pop() || '';
  if (base === 'skill.md' || base === 'mcp.json' || base === '.mcp.json' || base === 'agent-mcp.json') return 100;
  if (base === 'claude_desktop_config.json' || base === 'agent-manifest.json' || base === 'server.json') return 95;
  if (lower.includes('.well-known/') && lower.endsWith('.json')) return 92;
  if (base === '.env' || base === '.env.local' || base === '.env.production') return 98;
  if (base === 'package.json' || base === 'dockerfile' || base.endsWith('.dockerfile')) return 90;
  if (lower.includes('.github/workflows/') && (lower.endsWith('.yml') || lower.endsWith('.yaml'))) return 88;
  if (base === 'security.md' || base === 'readme.md' || base === '.gitignore') return 80;
  if (base === 'pyproject.toml' || base === 'requirements.txt' || base === 'install.sh') return 78;
  if (/^(?:src|server|lib|mcp|tools|scripts|bin)\//.test(lower) && /\.(?:mjs|cjs|js|ts|py|sh|json)$/.test(lower)) {
    return 70;
  }
  if (/\.(?:mjs|cjs|js|ts|py|sh|yml|yaml|json|md)$/.test(lower)) return 45;
  return 0;
}

const FALLBACK_RAW_CANDIDATES = [
  'README.md',
  'LICENSE',
  'LICENSE.md',
  'SECURITY.md',
  '.github/SECURITY.md',
  '.gitignore',
  '.env',
  'SKILL.md',
  'mcp.json',
  '.mcp.json',
  'agent-mcp.json',
  'agent-manifest.json',
  'package.json',
  'Dockerfile',
  'pyproject.toml',
  'requirements.txt',
  'src/main.mjs',
  'src/index.mjs',
  'src/index.js',
  'src/server.mjs',
  'src/server.js',
  'index.mjs',
  'index.js',
];

async function runPool(items, concurrency, worker) {
  const limit = Math.max(1, Math.min(concurrency, items.length || 1));
  let idx = 0;
  const results = new Array(items.length);
  async function next() {
    while (idx < items.length) {
      const current = idx++;
      results[current] = await worker(items[current], current);
    }
  }
  await Promise.all(Array.from({ length: limit }, () => next()));
  return results;
}

/**
 * Fetch repository metadata, governance signals, and prioritized file contents
 * via public read-only GitHub API + raw.githubusercontent.com (zero auth needed).
 */
export async function fetchGitHubRepoBundle(
  target,
  {
    maxFilesPerRepo = 28,
    requestTimeoutMs = 10_000,
    githubToken = process.env.GITHUB_TOKEN || '',
    userAgent = 'AIRepoMCPHygieneAuditor/1.0 (+https://apify.com)',
    githubApiBase = 'https://api.github.com',
    rawBase = 'https://raw.githubusercontent.com',
  } = {},
) {
  const apiHeaders = {
    Accept: 'application/vnd.github+json',
    'User-Agent': userAgent,
    ...(githubToken ? { Authorization: `Bearer ${githubToken}` } : {}),
  };
  const rawHeaders = { 'User-Agent': userAgent };

  const repoMetaRes = await fetchJsonSafe(`${githubApiBase}/repos/${target.owner}/${target.repo}`, {
    timeoutMs: requestTimeoutMs,
    headers: apiHeaders,
  });

  if (!repoMetaRes.ok && repoMetaRes.status === 404) {
    throw new Error(`Public GitHub repository not found: ${target.owner}/${target.repo}`);
  }

  let branch = target.ref || repoMetaRes.data?.default_branch || 'main';
  let allPaths = [];
  let apiRateLimited = false;

  if (repoMetaRes.ok) {
    const treeRes = await fetchJsonSafe(
      `${githubApiBase}/repos/${target.owner}/${target.repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
      { timeoutMs: requestTimeoutMs, headers: apiHeaders },
    );
    if (treeRes.ok && Array.isArray(treeRes.data?.tree)) {
      allPaths = treeRes.data.tree
        .filter((item) => item.type === 'blob' && typeof item.path === 'string')
        .map((item) => item.path);
    } else if (treeRes.status === 403 || treeRes.status === 429) {
      apiRateLimited = true;
    }
  } else if (repoMetaRes.status === 403 || repoMetaRes.status === 429) {
    apiRateLimited = true;
    branch = target.ref || 'HEAD';
  }

  // Filter by subpath if user pointed to /tree/<branch>/<subpath>
  if (target.subpath && allPaths.length > 0) {
    const prefix = `${target.subpath.replace(/\/+$/, '')}/`;
    allPaths = allPaths.filter((p) => p.startsWith(prefix) || !p.includes('/'));
  }

  const files = [];
  let candidatePaths = [];

  if (allPaths.length > 0) {
    candidatePaths = allPaths
      .filter((p) => !SKIP_PATH_RE.test(p))
      .map((p) => ({ path: p, priority: scoreFilePriority(p) }))
      .filter((item) => item.priority > 0)
      .sort((a, b) => b.priority - a.priority || a.path.length - b.path.length)
      .slice(0, maxFilesPerRepo)
      .map((item) => item.path);
  } else {
    candidatePaths = FALLBACK_RAW_CANDIDATES.slice(0, maxFilesPerRepo);
  }

  const isCustomRawBase = rawBase !== 'https://raw.githubusercontent.com';
  let rawTimedOutCount = 0;

  const downloaded = await runPool(candidatePaths, 6, async (filePath) => {
    const encodedPath = filePath.split('/').map(encodeURIComponent).join('/');
    const rawUrl = `${rawBase}/${target.owner}/${target.repo}/${encodeURIComponent(branch)}/${encodedPath}`;

    let res;
    if (isCustomRawBase) {
      res = await fetchTextSafe(rawUrl, { timeoutMs: requestTimeoutMs, headers: rawHeaders });
    } else {
      // Prefer fast global jsDelivr CDN when branch is known (avoids raw.githubusercontent.com regional blocks & GitHub API limits)
      const jsDelivrUrl =
        branch && branch !== 'HEAD'
          ? `https://cdn.jsdelivr.net/gh/${target.owner}/${target.repo}@${encodeURIComponent(branch)}/${encodedPath}`
          : null;

      if (jsDelivrUrl) {
        res = await fetchTextSafe(jsDelivrUrl, {
          timeoutMs: Math.min(requestTimeoutMs, 6000),
          headers: rawHeaders,
        });
      }

      // Fallback to raw.githubusercontent.com (skip if repeated network timeouts already observed on this host)
      if ((!res || !res.ok) && rawTimedOutCount < 2) {
        const rawRes = await fetchTextSafe(rawUrl, {
          timeoutMs: Math.min(requestTimeoutMs, 5000),
          headers: rawHeaders,
        });
        if (rawRes.status === 0) rawTimedOutCount += 1;
        if (rawRes.ok) res = rawRes;
      }
    }

    if (!res || !res.ok) return null;
    // Skip accidental HTML error pages
    if (/text\/html/i.test(res.contentType) && !filePath.toLowerCase().endsWith('.html')) return null;
    return { path: filePath, content: res.text, byteLength: Buffer.byteLength(res.text, 'utf8') };
  });

  for (const item of downloaded) {
    if (item) files.push(item);
  }

  if (allPaths.length === 0 && files.length === 0) {
    throw new Error(`Unable to fetch files from ${target.owner}/${target.repo} (HTTP ${repoMetaRes.status || 0})`);
  }

  const knownPaths = allPaths.length > 0 ? allPaths : files.map((f) => f.path);
  const lowerSet = new Set(knownPaths.map((p) => p.toLowerCase()));

  const hasLicenseFile = knownPaths.some((p) => /^(?:license|licence|copying)(?:\.[a-z0-9]+)?$/i.test(p));
  const licenseSpdx = repoMetaRes.data?.license?.spdx_id && repoMetaRes.data.license.spdx_id !== 'NOASSERTION'
    ? repoMetaRes.data.license.spdx_id
    : null;
  const hasSecurityPolicy =
    lowerSet.has('security.md') || lowerSet.has('.github/security.md') || lowerSet.has('docs/security.md');
  const hasReadme = knownPaths.some((p) => /^readme(?:\.[a-z0-9]+)?$/i.test(p));
  const hasGitignore = lowerSet.has('.gitignore');
  const committedEnvFiles = knownPaths.filter((p) => /(?:^|\/)\.env(?:\.(?:local|prod|production|dev|staging))?$/i.test(p));
  const hasLockfile = knownPaths.some((p) =>
    /(?:^|\/)(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|poetry\.lock|uv\.lock|cargo\.lock|go\.sum)$/i.test(p),
  );
  const hasPackageJson = knownPaths.some((p) => /(?:^|\/)package\.json$/i.test(p));
  const skillFiles = knownPaths.filter((p) => /(?:^|\/)skill\.md$/i.test(p));
  const mcpConfigFiles = knownPaths.filter((p) =>
    /(?:^|\/)(?:\.?mcp|agent-mcp|claude_desktop_config|mcp-config)\.json$/i.test(p),
  );

  // Check if .gitignore ignores .env
  const gitignoreFile = files.find((f) => f.path.toLowerCase() === '.gitignore');
  const gitignoreCoversEnv = gitignoreFile ? /(?:^|\n)\s*\.env\b/.test(gitignoreFile.content) : false;

  // Check if package.json declares external dependencies (to determine whether missing lockfile matters)
  let externalDepCount = 0;
  for (const f of files) {
    if (f.path.toLowerCase().endsWith('package.json')) {
      try {
        const pkg = JSON.parse(f.content);
        externalDepCount += Object.keys(pkg.dependencies || {}).length;
      } catch {
        // ignore
      }
    }
  }

  return {
    repository: `${target.owner}/${target.repo}`,
    defaultBranch: branch,
    apiRateLimited,
    repoMetadata: repoMetaRes.ok
      ? {
          description: repoMetaRes.data?.description || null,
          stars: Number(repoMetaRes.data?.stargazers_count || 0),
          language: repoMetaRes.data?.language || null,
          archived: Boolean(repoMetaRes.data?.archived),
          license: licenseSpdx,
          pushedAt: repoMetaRes.data?.pushed_at || null,
          totalTreeFiles: knownPaths.length,
        }
      : {
          description: null,
          stars: null,
          language: null,
          archived: false,
          license: null,
          pushedAt: null,
          totalTreeFiles: knownPaths.length,
        },
    governance: {
      hasLicense: Boolean(hasLicenseFile || licenseSpdx),
      licenseSpdx,
      hasSecurityPolicy,
      hasReadme,
      hasGitignore,
      gitignoreCoversEnv,
      hasLockfile,
      hasPackageJson,
      externalDepCount,
      committedEnvFiles,
      skillFiles,
      mcpConfigFiles,
    },
    files,
  };
}

/**
 * Fetch a single direct URL (SKILL.md, mcp.json, package.json, raw source file).
 */
export async function fetchDirectUrlBundle(
  target,
  { requestTimeoutMs = 10_000, userAgent = 'AIRepoMCPHygieneAuditor/1.0 (+https://apify.com)' } = {},
) {
  const res = await fetchTextSafe(target.fetchUrl, {
    timeoutMs: requestTimeoutMs,
    headers: { 'User-Agent': userAgent },
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch ${target.fetchUrl} (HTTP ${res.status || 0}${res.error ? `: ${res.error}` : ''})`);
  }

  const fileName = target.fileName || 'target.txt';
  let hasLicenseField = false;
  if (fileName.toLowerCase().endsWith('package.json')) {
    try {
      const parsed = JSON.parse(res.text);
      hasLicenseField = Boolean(parsed?.license);
    } catch {
      // ignore
    }
  }

  return {
    repository: target.repository || null,
    defaultBranch: null,
    apiRateLimited: false,
    repoMetadata: null,
    governance: {
      hasLicense: hasLicenseField,
      licenseSpdx: null,
      hasSecurityPolicy: null,
      hasReadme: null,
      hasGitignore: null,
      gitignoreCoversEnv: null,
      hasLockfile: null,
      hasPackageJson: fileName.toLowerCase().endsWith('package.json'),
      externalDepCount: 0,
      committedEnvFiles: [],
      skillFiles: /(?:^|\/)skill\.md$/i.test(fileName) ? [fileName] : [],
      mcpConfigFiles: /(?:^|\/)(?:\.?mcp|agent-mcp|claude_desktop_config)\.json$/i.test(fileName) ? [fileName] : [],
    },
    files: [{ path: fileName, content: res.text, byteLength: Buffer.byteLength(res.text, 'utf8') }],
  };
}
