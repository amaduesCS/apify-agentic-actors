/**
 * Zero-key DeFiLlama public API client & institutional TVL / HHI / Exploit analytics engine.
 *
 * Memory-safe streaming design (< 80 MB RSS):
 *   - `GET /protocol/<slug>` streams response chunks and drops multi-megabyte `chainTvls`,
 *     `tokens`, and `tokensInUsd` subtrees on the fly before `JSON.parse()`.
 *   - Flagship child metadata lookup for parent protocols reads only the first ~24 KB prefix
 *     and cancels the stream immediately (~500ms, ~16 KB vs 30+ MB).
 *   - `GET /hacks` is slimmed and cached for 10 minutes per API base URL.
 */

const DEFAULT_API_BASE = 'https://api.llama.fi';
const HACKS_CACHE_TTL_MS = 10 * 60 * 1000;
const CHILD_META_TTL_MS = 30 * 60 * 1000;
const HEAVY_PROTOCOL_KEYS = new Set(['chainTvls', 'tokens', 'tokensInUsd']);

const DERIVATIVE_TVL_KEYS = new Set([
  'borrowed',
  'staking',
  'pool2',
  'vesting',
  'treasury',
  'offers',
  'doublecounted',
  'liquidstaking',
  'dcandlsoverlap',
]);
const DERIVATIVE_SUFFIX_RE = /-(borrowed|staking|pool2|vesting|treasury|offers|doublecounted|liquidstaking)$/i;

const hacksCache = new Map();
const childMetaCache = new Map();

export function clearHacksCache() {
  hacksCache.clear();
  childMetaCache.clear();
}

/**
 * Zero-allocation Uint8Array streaming JSON top-level object filter.
 * Drops specified heavy top-level properties (chainTvls, tokens, tokensInUsd) at the raw byte level
 * without decoding or buffering skipped subtrees (safe for UTF-8 since all JSON structural bytes < 0x80).
 */
export async function parseSlimProtocolStream(readableBody, skipKeys = HEAVY_PROTOCOL_KEYS) {
  const out = [];
  const keyBytes = [];

  // States:
  // 0 = SEEK_OPEN_BRACE
  // 1 = EXPECT_KEY_OR_CLOSE
  // 2 = READ_KEY
  // 3 = EXPECT_COLON
  // 4 = SEEK_VALUE_START
  // 5 = READ_VALUE_COMPOUND ({...} or [...])
  // 6 = READ_VALUE_STRING ("...")
  // 7 = READ_VALUE_PRIMITIVE (number/true/false/null)
  // 8 = EXPECT_COMMA_OR_CLOSE
  // 9 = DONE
  let state = 0;
  let keyEsc = false;
  let skipCurrent = false;
  let valDepth = 0;
  let inStr = false;
  let esc = false;
  let firstKeptField = true;

  const BUF_OPEN = Buffer.from('{');
  const BUF_CLOSE = Buffer.from('}');
  const BUF_QUOTE = Buffer.from('"');

  function pushSlice(buf, start, end) {
    if (end > start) {
      // Copy small kept slice out of the network buffer so the full chunk can be reclaimed immediately
      out.push(Buffer.from(buf.subarray(start, end)));
    }
  }

  function processChunk(buf) {
    let i = 0;
    const len = buf.length;

    while (i < len && state !== 9) {
      if (state === 5) {
        const keepStart = i;
        while (i < len) {
          const b = buf[i];
          if (inStr) {
            if (esc) esc = false;
            else if (b === 92) esc = true;
            else if (b === 34) inStr = false;
          } else if (b === 34) {
            inStr = true;
          } else if (b === 123 || b === 91) {
            valDepth += 1;
          } else if (b === 125 || b === 93) {
            valDepth -= 1;
            if (valDepth === 0) {
              i += 1;
              if (!skipCurrent) pushSlice(buf, keepStart, i);
              state = 8;
              break;
            }
          }
          i += 1;
        }
        if (state === 5 && !skipCurrent) pushSlice(buf, keepStart, i);
        continue;
      }

      if (state === 6) {
        const keepStart = i;
        while (i < len) {
          const b = buf[i];
          if (esc) esc = false;
          else if (b === 92) esc = true;
          else if (b === 34) {
            i += 1;
            if (!skipCurrent) pushSlice(buf, keepStart, i);
            state = 8;
            break;
          }
          i += 1;
        }
        if (state === 6 && !skipCurrent) pushSlice(buf, keepStart, i);
        continue;
      }

      if (state === 7) {
        const keepStart = i;
        let ended = false;
        while (i < len) {
          const b = buf[i];
          if (b === 44 || b === 125 || b === 32 || b === 9 || b === 10 || b === 13) {
            if (!skipCurrent) pushSlice(buf, keepStart, i);
            state = 8;
            ended = true;
            break;
          }
          i += 1;
        }
        if (!ended && !skipCurrent) pushSlice(buf, keepStart, i);
        continue;
      }

      const b = buf[i];
      const isWs = b === 32 || b === 9 || b === 10 || b === 13;

      if (state === 0) {
        if (!isWs) {
          if (b !== 123) throw new Error('Expected JSON object starting with "{"');
          out.push(BUF_OPEN);
          state = 1;
        }
        i += 1;
        continue;
      }

      if (state === 1) {
        if (isWs) {
          i += 1;
          continue;
        }
        if (b === 125) {
          out.push(BUF_CLOSE);
          state = 9;
          i += 1;
          continue;
        }
        if (b === 34) {
          keyBytes.length = 0;
          keyEsc = false;
          state = 2;
          i += 1;
          continue;
        }
        throw new Error(`Unexpected byte in JSON key position: ${b}`);
      }

      if (state === 2) {
        if (keyEsc) {
          keyBytes.push(b);
          keyEsc = false;
          i += 1;
          continue;
        }
        if (b === 92) {
          keyBytes.push(92);
          keyEsc = true;
          i += 1;
          continue;
        }
        if (b === 34) {
          state = 3;
          i += 1;
          continue;
        }
        keyBytes.push(b);
        i += 1;
        continue;
      }

      if (state === 3) {
        if (isWs) {
          i += 1;
          continue;
        }
        if (b !== 58) throw new Error('Expected ":" after JSON key');
        const rawKey = Buffer.from(keyBytes).toString('utf8');
        const decodedKey = rawKey.includes('\\') ? JSON.parse(`"${rawKey}"`) : rawKey;
        skipCurrent = skipKeys.has(decodedKey);
        if (!skipCurrent) {
          out.push(Buffer.from(`${firstKeptField ? '' : ','}${JSON.stringify(decodedKey)}:`));
          firstKeptField = false;
        }
        state = 4;
        i += 1;
        continue;
      }

      if (state === 4) {
        if (isWs) {
          i += 1;
          continue;
        }
        if (b === 123 || b === 91) {
          if (!skipCurrent) out.push(Buffer.from([b]));
          valDepth = 1;
          inStr = false;
          esc = false;
          state = 5;
          i += 1;
          continue;
        }
        if (b === 34) {
          if (!skipCurrent) out.push(BUF_QUOTE);
          esc = false;
          state = 6;
          i += 1;
          continue;
        }
        state = 7;
        continue;
      }

      if (state === 8) {
        if (isWs) {
          i += 1;
          continue;
        }
        if (b === 44) {
          state = 1;
          i += 1;
          continue;
        }
        if (b === 125) {
          out.push(BUF_CLOSE);
          state = 9;
          i += 1;
          continue;
        }
        throw new Error(`Expected "," or "}" in JSON object, got byte ${b}`);
      }
    }
  }

  for await (const chunk of readableBody) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
    processChunk(buf);
    if (state === 9) break;
  }

  return JSON.parse(Buffer.concat(out).toString('utf8'));
}

/**
 * Extract a small top-level JSON field from a partial JSON object prefix string
 * (used to read `category`, `audits`, `audit_links`, `audit_note` from the first 24 KB of a child protocol).
 */
function extractJsonFieldFromPrefix(prefix, fieldName) {
  const token = `"${fieldName}":`;
  const idx = prefix.indexOf(token);
  if (idx === -1) return undefined;
  let i = idx + token.length;
  while (i < prefix.length && /\s/.test(prefix[i])) i += 1;
  if (i >= prefix.length) return undefined;

  const first = prefix[i];
  if (first === '"') {
    let j = i + 1;
    let esc = false;
    while (j < prefix.length) {
      if (esc) esc = false;
      else if (prefix[j] === '\\') esc = true;
      else if (prefix[j] === '"') {
        try {
          return JSON.parse(prefix.slice(i, j + 1));
        } catch {
          return undefined;
        }
      }
      j += 1;
    }
    return undefined;
  }

  if (first === '[' || first === '{') {
    let depth = 0;
    let inStr = false;
    let esc = false;
    for (let j = i; j < prefix.length; j++) {
      const ch = prefix[j];
      if (inStr) {
        if (esc) esc = false;
        else if (ch === '\\') esc = true;
        else if (ch === '"') inStr = false;
      } else if (ch === '"') {
        inStr = true;
      } else if (ch === '[' || ch === '{') {
        depth += 1;
      } else if (ch === ']' || ch === '}') {
        depth -= 1;
        if (depth === 0) {
          try {
            return JSON.parse(prefix.slice(i, j + 1));
          } catch {
            return undefined;
          }
        }
      }
    }
    return undefined;
  }

  let j = i;
  while (j < prefix.length && !/[,}\s]/.test(prefix[j])) j += 1;
  try {
    return JSON.parse(prefix.slice(i, j));
  } catch {
    return undefined;
  }
}

async function fetchChildAuditMeta(cleanBase, childSlug, timeoutMs) {
  const cacheKey = `${cleanBase}::${childSlug}`;
  const cached = childMetaCache.get(cacheKey);
  if (cached && Date.now() - cached.fetchedAt < CHILD_META_TTL_MS) {
    return cached.meta;
  }

  const res = await fetch(`${cleanBase}/protocol/${encodeURIComponent(childSlug)}`, {
    headers: { Accept: 'application/json', 'User-Agent': 'DeFiProtocolRiskMonitor/1.0' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok || !res.body) return null;

  // Read only the first ~24 KB where DeFiLlama places category, audits, audit_links & audit_note,
  // avoiding multi-megabyte downloads (e.g. aave-v3 is 30+ MB full vs 16 KB prefix!).
  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let prefix = '';
  try {
    while (prefix.length < 24_576) {
      const { done, value } = await reader.read();
      if (done) break;
      prefix += decoder.decode(value, { stream: true });
      if (prefix.includes('"chainTvls":')) break;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  prefix += decoder.decode();

  const meta = {
    category: extractJsonFieldFromPrefix(prefix, 'category') ?? null,
    audits: extractJsonFieldFromPrefix(prefix, 'audits') ?? null,
    audit_links: extractJsonFieldFromPrefix(prefix, 'audit_links') ?? [],
    audit_note: extractJsonFieldFromPrefix(prefix, 'audit_note') ?? null,
  };

  childMetaCache.set(cacheKey, { fetchedAt: Date.now(), meta });
  if (childMetaCache.size > 200) {
    const oldest = childMetaCache.keys().next().value;
    if (oldest) childMetaCache.delete(oldest);
  }
  return meta;
}

/**
 * Normalize & validate a DeFiLlama protocol slug (or defillama.com/protocol/<slug> URL).
 * Strictly rejects path traversal, whitespace, or arbitrary URLs.
 */
export function normalizeProtocolSlug(raw) {
  if (typeof raw !== 'string') return null;
  let candidate = raw.trim();
  if (!candidate) return null;

  const urlMatch = candidate.match(
    /^https?:\/\/(?:www\.)?(?:defillama\.com|api\.llama\.fi)\/protocol\/([^/?#]+)/i,
  );
  if (urlMatch) {
    candidate = decodeURIComponent(urlMatch[1]);
  }

  candidate = candidate.trim().toLowerCase().replace(/\s+/g, '-');
  if (!/^[a-z0-9][a-z0-9._-]{0,79}$/.test(candidate)) return null;
  if (candidate.includes('..')) return null;
  return candidate;
}

export function slugifyProtocolName(name) {
  return String(name || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function normalizeMatchName(name) {
  return String(name || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

export function formatUsdCompact(usd) {
  if (typeof usd !== 'number' || !Number.isFinite(usd)) return null;
  const abs = Math.abs(usd);
  const sign = usd < 0 ? '-' : '';
  if (abs >= 1e9) return `${sign}$${(abs / 1e9).toFixed(2)}B`;
  if (abs >= 1e6) return `${sign}$${(abs / 1e6).toFixed(2)}M`;
  if (abs >= 1e3) return `${sign}$${(abs / 1e3).toFixed(2)}K`;
  return `${sign}$${abs.toFixed(2)}`;
}

function round2(n) {
  return Number.isFinite(n) ? Number(n.toFixed(2)) : null;
}

function round4(n) {
  return Number.isFinite(n) ? Number(n.toFixed(4)) : null;
}

/**
 * Compute institutional TVL scale, 7d / 30d % change, peak drawdown, and derivative totals.
 */
export function computeTvlMetrics(tvlSeries, currentChainTvls = {}) {
  const validPoints = Array.isArray(tvlSeries)
    ? tvlSeries
        .filter((pt) => pt && typeof pt.date === 'number' && typeof pt.totalLiquidityUSD === 'number')
        .sort((a, b) => a.date - b.date)
    : [];

  let chainSumFallback = 0;
  let borrowedUsd = 0;
  let stakingUsd = 0;
  let pool2Usd = 0;

  if (currentChainTvls && typeof currentChainTvls === 'object') {
    const hasTopBorrowed = typeof currentChainTvls.borrowed === 'number';
    const hasTopStaking = typeof currentChainTvls.staking === 'number';
    const hasTopPool2 = typeof currentChainTvls.pool2 === 'number';

    if (hasTopBorrowed) borrowedUsd = Math.max(0, currentChainTvls.borrowed);
    if (hasTopStaking) stakingUsd = Math.max(0, currentChainTvls.staking);
    if (hasTopPool2) pool2Usd = Math.max(0, currentChainTvls.pool2);

    for (const [key, val] of Object.entries(currentChainTvls)) {
      if (typeof val !== 'number' || !Number.isFinite(val) || val <= 0) continue;
      const lower = key.toLowerCase();
      if (DERIVATIVE_TVL_KEYS.has(lower)) continue;
      if (DERIVATIVE_SUFFIX_RE.test(lower)) {
        if (!hasTopBorrowed && lower.endsWith('-borrowed')) borrowedUsd += val;
        if (!hasTopStaking && lower.endsWith('-staking')) stakingUsd += val;
        if (!hasTopPool2 && lower.endsWith('-pool2')) pool2Usd += val;
        continue;
      }
      chainSumFallback += val;
    }
  }

  const latest = validPoints.length > 0 ? validPoints[validPoints.length - 1] : null;
  const earliest = validPoints.length > 0 ? validPoints[0] : null;
  const currentUsd = latest ? Math.max(0, latest.totalLiquidityUSD) : Math.max(0, chainSumFallback);

  function findPointAtOrBefore(targetSec) {
    if (!latest || validPoints.length < 2) return null;
    for (let i = validPoints.length - 2; i >= 0; i--) {
      if (validPoints[i].date <= targetSec) {
        return validPoints[i];
      }
    }
    return null;
  }

  const p7d = latest ? findPointAtOrBefore(latest.date - 7 * 86400) : null;
  const p30d = latest ? findPointAtOrBefore(latest.date - 30 * 86400) : null;

  const tvl7dAgoUsd = p7d ? round2(p7d.totalLiquidityUSD) : null;
  const tvl30dAgoUsd = p30d ? round2(p30d.totalLiquidityUSD) : null;

  const change7dPct =
    p7d && p7d.totalLiquidityUSD > 0
      ? round2(((currentUsd - p7d.totalLiquidityUSD) / p7d.totalLiquidityUSD) * 100)
      : null;
  const change30dPct =
    p30d && p30d.totalLiquidityUSD > 0
      ? round2(((currentUsd - p30d.totalLiquidityUSD) / p30d.totalLiquidityUSD) * 100)
      : null;

  let peakUsd = currentUsd;
  for (const pt of validPoints) {
    if (pt.totalLiquidityUSD > peakUsd) peakUsd = pt.totalLiquidityUSD;
  }
  const drawdownFromPeakPct =
    peakUsd > 0 ? round2(((currentUsd - peakUsd) / peakUsd) * 100) : 0;

  const historyDays =
    latest && earliest ? Math.max(0, Math.round((latest.date - earliest.date) / 86400)) : 0;

  const utilizationRatio =
    borrowedUsd > 0 && currentUsd + borrowedUsd > 0
      ? round4(borrowedUsd / (currentUsd + borrowedUsd))
      : null;

  return {
    currentUsd: round2(currentUsd) ?? 0,
    formatted: formatUsdCompact(currentUsd),
    tvl7dAgoUsd,
    change7dPct,
    tvl30dAgoUsd,
    change30dPct,
    peakUsd: round2(peakUsd) ?? 0,
    drawdownFromPeakPct,
    historyDays,
    borrowedUsd: round2(borrowedUsd) ?? 0,
    stakingUsd: round2(stakingUsd) ?? 0,
    pool2Usd: round2(pool2Usd) ?? 0,
    utilizationRatio,
    latestTimestamp: latest ? new Date(latest.date * 1000).toISOString() : null,
  };
}

/**
 * Compute Multi-Chain TVL Concentration Herfindahl-Hirschman Index (HHI, 0-10000).
 * Strictly excludes DeFiLlama derivative/aggregate keys (*-borrowed, *-staking, *-pool2, etc.).
 */
export function computeChainConcentration(currentChainTvls = {}) {
  const pureChains = [];
  if (currentChainTvls && typeof currentChainTvls === 'object') {
    for (const [chain, val] of Object.entries(currentChainTvls)) {
      if (typeof val !== 'number' || !Number.isFinite(val) || val <= 0) continue;
      const lower = chain.toLowerCase();
      if (DERIVATIVE_TVL_KEYS.has(lower) || DERIVATIVE_SUFFIX_RE.test(lower)) continue;
      pureChains.push({ chain, tvlUsd: val });
    }
  }

  pureChains.sort((a, b) => b.tvlUsd - a.tvlUsd);
  const totalChainTvlUsd = pureChains.reduce((sum, c) => sum + c.tvlUsd, 0);

  if (totalChainTvlUsd <= 0 || pureChains.length === 0) {
    return {
      hhi: 0,
      hhiNormalized: 0,
      concentrationTier: 'no-tvl',
      activeChainCount: 0,
      dominantChain: null,
      dominantChainSharePct: 0,
      totalChainTvlUsd: 0,
      topChains: [],
    };
  }

  let hhiSum = 0;
  const enriched = pureChains.map((c) => {
    const share = c.tvlUsd / totalChainTvlUsd;
    const sharePct = share * 100;
    hhiSum += sharePct * sharePct;
    return {
      chain: c.chain,
      tvlUsd: round2(c.tvlUsd),
      sharePct: round2(sharePct),
    };
  });

  const hhi = Math.min(10000, Math.round(hhiSum));
  const hhiNormalized = round4(hhi / 10000);
  const concentrationTier =
    hhi >= 8000
      ? 'single-chain-dominated'
      : hhi >= 5000
        ? 'highly-concentrated'
        : hhi >= 2500
          ? 'concentrated'
          : hhi >= 1500
            ? 'moderate'
            : 'unconcentrated';

  return {
    hhi,
    hhiNormalized,
    concentrationTier,
    activeChainCount: enriched.length,
    dominantChain: enriched[0].chain,
    dominantChainSharePct: enriched[0].sharePct,
    totalChainTvlUsd: round2(totalChainTvlUsd),
    topChains: enriched.slice(0, 12),
  };
}

function slimHackRecord(h) {
  return {
    date: typeof h.date === 'number' ? h.date : null,
    dateIso: typeof h.date === 'number' ? new Date(h.date * 1000).toISOString() : null,
    name: String(h.name || 'Unknown'),
    amountUsd: typeof h.amount === 'number' && Number.isFinite(h.amount) ? h.amount : 0,
    returnedFundsUsd:
      typeof h.returnedFunds === 'number' && Number.isFinite(h.returnedFunds) ? h.returnedFunds : 0,
    classification: h.classification || null,
    technique: h.technique || null,
    chains: Array.isArray(h.chain) ? h.chain : h.chain ? [String(h.chain)] : [],
    bridgeHack: Boolean(h.bridgeHack),
    targetType: h.targetType || null,
    language: h.language || null,
    defillamaId: h.defillamaId != null ? String(h.defillamaId) : null,
    parentProtocolId: h.parentProtocolId != null ? String(h.parentProtocolId) : null,
    description: typeof h.description === 'string' ? h.description.slice(0, 260) : null,
  };
}

/**
 * Deterministically match historical exploits from both protocol payload & global /hacks feed.
 */
export function matchProtocolHacks(protocolMeta, globalHacks = [], nowMs = Date.now()) {
  const protoId = protocolMeta.defillamaId ? String(protocolMeta.defillamaId) : null;
  const isParent = Boolean(protocolMeta.isParentProtocol);
  const exactNames = new Set();
  if (protocolMeta.name) exactNames.add(normalizeMatchName(protocolMeta.name));
  if (isParent && Array.isArray(protocolMeta.otherProtocols)) {
    for (const childName of protocolMeta.otherProtocols) {
      const n = normalizeMatchName(childName);
      if (n) exactNames.add(n);
    }
  }

  const matched = [];
  const seen = new Set();

  function addIfNew(rawHack) {
    const slim = rawHack.amountUsd !== undefined ? rawHack : slimHackRecord(rawHack);
    const dedupeKey = `${slim.date ?? 'na'}:${normalizeMatchName(slim.name)}:${Math.round(slim.amountUsd)}`;
    if (seen.has(dedupeKey)) return;
    seen.add(dedupeKey);
    matched.push(slim);
  }

  for (const h of protocolMeta.embeddedHacks || []) {
    if (h && typeof h === 'object') addIfNew(h);
  }

  for (const h of globalHacks || []) {
    if (!h || typeof h !== 'object') continue;
    const hId = h.defillamaId != null ? String(h.defillamaId) : null;
    const hParent = h.parentProtocolId != null ? String(h.parentProtocolId) : null;
    const hNormName = normalizeMatchName(h.name);

    const idMatch =
      (protoId && hId && hId === protoId) ||
      (protoId && isParent && hParent && hParent === protoId);
    const nameMatch = Boolean(hNormName && exactNames.has(hNormName));

    if (idMatch || nameMatch) {
      addIfNew(h);
    }
  }

  matched.sort((a, b) => (b.date || 0) - (a.date || 0));

  let totalExploitUsd = 0;
  let totalReturnedUsd = 0;
  let netUnrecoveredUsd = 0;

  for (const inc of matched) {
    totalExploitUsd += inc.amountUsd;
    totalReturnedUsd += inc.returnedFundsUsd;
    netUnrecoveredUsd += Math.max(0, inc.amountUsd - inc.returnedFundsUsd);
  }

  const mostRecent = matched[0] || null;
  const daysSinceLastHack =
    mostRecent && typeof mostRecent.date === 'number'
      ? Math.max(0, Math.floor((nowMs - mostRecent.date * 1000) / (86400 * 1000)))
      : null;

  return {
    count: matched.length,
    totalExploitUsd: round2(totalExploitUsd) ?? 0,
    totalExploitFormatted: formatUsdCompact(totalExploitUsd),
    totalReturnedUsd: round2(totalReturnedUsd) ?? 0,
    netUnrecoveredUsd: round2(netUnrecoveredUsd) ?? 0,
    mostRecentHackDate: mostRecent?.dateIso || null,
    daysSinceLastHack,
    incidents: matched.slice(0, 15).map(({ defillamaId: _d, parentProtocolId: _p, ...rest }) => rest),
  };
}

/**
 * Fetch and slim DeFiLlama's global /hacks feed (cached for 10 min per base URL).
 */
export async function fetchHacksFeed({
  baseUrl = DEFAULT_API_BASE,
  timeoutMs = 12_000,
  useCache = true,
} = {}) {
  const cleanBase = String(baseUrl || DEFAULT_API_BASE).replace(/\/+$/, '');
  const now = Date.now();
  if (useCache) {
    const cached = hacksCache.get(cleanBase);
    if (cached && now - cached.fetchedAt < HACKS_CACHE_TTL_MS) {
      return cached.items;
    }
  }

  const res = await fetch(`${cleanBase}/hacks`, {
    headers: { Accept: 'application/json', 'User-Agent': 'DeFiProtocolRiskMonitor/1.0' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    throw new Error(`DeFiLlama /hacks HTTP ${res.status}`);
  }
  const rawList = await res.json();
  const items = Array.isArray(rawList) ? rawList.map(slimHackRecord) : [];

  if (useCache) {
    hacksCache.set(cleanBase, { fetchedAt: now, items });
    if (hacksCache.size > 4) {
      const oldestKey = hacksCache.keys().next().value;
      if (oldestKey) hacksCache.delete(oldestKey);
    }
  }
  return items;
}

/**
 * Fetch one protocol from DeFiLlama via streaming JSON filter (drops chainTvls/tokens/tokensInUsd on the fly).
 */
export async function fetchProtocolData(
  slug,
  {
    baseUrl = DEFAULT_API_BASE,
    timeoutMs = 12_000,
    enrichParentMetadata = true,
  } = {},
) {
  const cleanBase = String(baseUrl || DEFAULT_API_BASE).replace(/\/+$/, '');
  const res = await fetch(`${cleanBase}/protocol/${encodeURIComponent(slug)}`, {
    headers: { Accept: 'application/json', 'User-Agent': 'DeFiProtocolRiskMonitor/1.0' },
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!res.ok) {
    throw new Error(`DeFiLlama protocol "${slug}" not found or unavailable (HTTP ${res.status})`);
  }

  const raw = res.body ? await parseSlimProtocolStream(res.body) : await res.json();
  if (!raw || typeof raw !== 'object' || (!raw.name && !raw.id)) {
    throw new Error(`DeFiLlama returned empty payload for protocol "${slug}"`);
  }

  let category = raw.category || null;
  let auditsRaw = raw.audits ?? null;
  let auditLinks = Array.isArray(raw.audit_links) ? raw.audit_links.filter(Boolean) : [];
  let auditNote = raw.audit_note || null;
  let enrichedFromChildSlug = null;

  // Parent protocols on DeFiLlama (e.g. "aave", "uniswap", "lido") often omit top-level category & audit_links;
  // stream only the first 24 KB prefix of the flagship child protocol to populate metadata in ~500ms & ~16 KB RAM.
  if (
    enrichParentMetadata &&
    raw.isParentProtocol &&
    (!category || (auditsRaw === null && auditLinks.length === 0)) &&
    Array.isArray(raw.otherProtocols)
  ) {
    const childName = raw.otherProtocols.find((n) => {
      const s = slugifyProtocolName(n);
      return s && s !== slug;
    });
    const childSlug = childName ? slugifyProtocolName(childName) : null;
    if (childSlug) {
      try {
        const child = await fetchChildAuditMeta(cleanBase, childSlug, timeoutMs);
        if (child) {
          if (!category && child.category) category = child.category;
          if (auditsRaw === null && child.audits != null) auditsRaw = child.audits;
          if (auditLinks.length === 0 && Array.isArray(child.audit_links)) {
            auditLinks = child.audit_links.filter(Boolean);
          }
          if (!auditNote && child.audit_note) auditNote = child.audit_note;
          enrichedFromChildSlug = childSlug;
        }
      } catch {
        // Non-fatal child enrichment skip.
      }
    }
  }

  const auditCountNum =
    auditsRaw !== null && auditsRaw !== '' && !Number.isNaN(Number(auditsRaw))
      ? Number(auditsRaw)
      : null;

  const auditStatus =
    (auditCountNum !== null && auditCountNum > 0) || auditLinks.length > 0
      ? 'audited'
      : auditCountNum === 0
        ? 'unaudited'
        : 'unknown';

  const tvl = computeTvlMetrics(raw.tvl, raw.currentChainTvls);
  const chainConcentration = computeChainConcentration(raw.currentChainTvls);

  const raises = Array.isArray(raw.raises) ? raw.raises : [];
  const totalRaisedUsd = raises.reduce(
    (sum, r) => sum + (typeof r?.amount === 'number' && Number.isFinite(r.amount) ? r.amount * 1e6 : 0),
    0,
  );

  const mcapUsd = typeof raw.mcap === 'number' && Number.isFinite(raw.mcap) ? round2(raw.mcap) : null;
  const mcapToTvlRatio =
    mcapUsd !== null && tvl.currentUsd > 0 ? round4(mcapUsd / tvl.currentUsd) : null;

  const githubList = Array.isArray(raw.github)
    ? raw.github.filter(Boolean)
    : typeof raw.github === 'string' && raw.github.trim()
      ? [raw.github.trim()]
      : [];

  return {
    slug,
    defillamaId: raw.id != null ? String(raw.id) : null,
    name: String(raw.name || slug),
    symbol: raw.symbol && raw.symbol !== '-' ? String(raw.symbol) : null,
    category,
    isParentProtocol: Boolean(raw.isParentProtocol),
    parentProtocol: raw.parentProtocol || null,
    otherProtocols: Array.isArray(raw.otherProtocols) ? raw.otherProtocols : [],
    enrichedFromChildSlug,
    url: raw.url || null,
    twitter: raw.twitter || null,
    github: githubList,
    governanceIds: Array.isArray(raw.governanceID) ? raw.governanceID : [],
    rawAddress: typeof raw.address === 'string' && raw.address !== '-' ? raw.address : null,
    geckoId: raw.gecko_id || null,
    mcapUsd,
    mcapToTvlRatio,
    raisesCount: raises.length,
    totalRaisedUsd: round2(totalRaisedUsd) ?? 0,
    audits: {
      status: auditStatus,
      auditCount: auditCountNum,
      auditLinks,
      auditNote,
      source: enrichedFromChildSlug ? `child:${enrichedFromChildSlug}` : 'direct',
    },
    tvl,
    chainConcentration,
    embeddedHacks: Array.isArray(raw.hacks) ? raw.hacks : [],
  };
}
