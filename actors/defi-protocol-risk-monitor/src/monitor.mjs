import {
  fetchHacksFeed,
  fetchProtocolData,
  matchProtocolHacks,
  normalizeProtocolSlug,
} from './defillama.mjs';
import {
  normalizeEvmAddress,
  parseDeFiLlamaEvmAddress,
  probeOnChainContract,
} from './evm.mjs';
import { scoreProtocolRisk } from './scoring.mjs';

export function normalizeProtocolTarget(entry) {
  if (typeof entry === 'string') {
    const slug = normalizeProtocolSlug(entry);
    if (!slug) return null;
    return { slug, contractAddress: null, contractChain: null, rpcUrl: null };
  }
  if (entry && typeof entry === 'object') {
    const slug = normalizeProtocolSlug(entry.slug || entry.protocol || entry.name || '');
    if (!slug) return null;
    return {
      slug,
      contractAddress: entry.contractAddress ? normalizeEvmAddress(entry.contractAddress) : null,
      contractChain: entry.contractChain || entry.chain || null,
      rpcUrl: entry.rpcUrl || null,
    };
  }
  return null;
}

/**
 * Produce an institutional DeFi Protocol Risk & TVL Hygiene Report for one DeFiLlama slug.
 */
export async function auditProtocol(
  targetEntry,
  {
    defiLlamaBaseUrl = 'https://api.llama.fi',
    checkOnChainContract = true,
    includeHacksFeed = true,
    enrichParentMetadata = true,
    requestTimeoutMs = 12_000,
    useHacksCache = true,
    contractAddress = null,
    contractChain = null,
    rpcUrl = null,
  } = {},
) {
  const startedAt = Date.now();
  const normalized = normalizeProtocolTarget(targetEntry);
  if (!normalized) {
    throw new Error(
      'Invalid DeFi protocol slug. Provide a valid DeFiLlama slug (e.g. "aave", "uniswap", "lido", "curve-dex").',
    );
  }

  const effectiveAddress = contractAddress ? normalizeEvmAddress(contractAddress) : normalized.contractAddress;
  const effectiveChain = contractChain || normalized.contractChain || null;
  const effectiveRpcUrl = rpcUrl || normalized.rpcUrl || null;

  // Query DeFiLlama protocol + global hacks feed concurrently
  const [proto, globalHacks] = await Promise.all([
    fetchProtocolData(normalized.slug, {
      baseUrl: defiLlamaBaseUrl,
      timeoutMs: requestTimeoutMs,
      enrichParentMetadata,
    }),
    includeHacksFeed
      ? fetchHacksFeed({
          baseUrl: defiLlamaBaseUrl,
          timeoutMs: requestTimeoutMs,
          useCache: useHacksCache,
        }).catch(() => [])
      : Promise.resolve([]),
  ]);

  const hacks = matchProtocolHacks(proto, globalHacks);
  const parsedProtoEvm = parseDeFiLlamaEvmAddress(proto.rawAddress);

  // Optional live EVM RPC proxy/owner/opcode verification
  let onChainContract = {
    checked: false,
    status: 'disabled',
  };

  if (checkOnChainContract) {
    const targetAddr = effectiveAddress || parsedProtoEvm?.address || null;
    const targetChain = effectiveChain || parsedProtoEvm?.chain || 'ethereum';
    const source = effectiveAddress ? 'caller-specified' : 'defillama-token-address';

    if (targetAddr) {
      try {
        onChainContract = await probeOnChainContract({
          address: targetAddr,
          chain: targetChain,
          source,
          rpcUrl: effectiveRpcUrl,
          timeoutMs: Math.min(requestTimeoutMs, 8000),
        });
      } catch (err) {
        onChainContract = {
          checked: false,
          source,
          status: 'rpc-unavailable',
          chain: targetChain,
          address: targetAddr,
          error: String(err?.message || err),
        };
      }
    } else {
      onChainContract = {
        checked: false,
        status: 'no-evm-address',
      };
    }
  }

  const scoring = scoreProtocolRisk({
    tvl: proto.tvl,
    chainConcentration: proto.chainConcentration,
    hacks,
    audits: proto.audits,
    github: proto.github,
    onChainContract,
  });

  return {
    slug: proto.slug,
    defillamaId: proto.defillamaId,
    name: proto.name,
    symbol: proto.symbol,
    category: proto.category,
    isParentProtocol: proto.isParentProtocol,
    parentProtocol: proto.parentProtocol,
    enrichedFromChildSlug: proto.enrichedFromChildSlug,
    defillamaUrl: `https://defillama.com/protocol/${proto.slug}`,
    website: proto.url,
    twitter: proto.twitter,
    github: proto.github,
    governance: {
      tokenSymbol: proto.symbol,
      tokenAddress: parsedProtoEvm?.address || proto.rawAddress,
      tokenChain: parsedProtoEvm?.chain || null,
      geckoId: proto.geckoId,
      mcapUsd: proto.mcapUsd,
      mcapToTvlRatio: proto.mcapToTvlRatio,
      governanceIds: proto.governanceIds,
      raisesCount: proto.raisesCount,
      totalRaisedUsd: proto.totalRaisedUsd,
    },
    // Top-level convenience scalars + rich nested institutional blocks
    currentTvlUsd: proto.tvl.currentUsd,
    tvlChange7dPct: proto.tvl.change7dPct,
    tvlChange30dPct: proto.tvl.change30dPct,
    chainConcentrationHhi: proto.chainConcentration.hhi,
    dominantChain: proto.chainConcentration.dominantChain,
    hackCount: hacks.count,
    totalExploitUsd: hacks.totalExploitUsd,
    auditStatus: proto.audits.status,
    tvl: proto.tvl,
    chainConcentration: proto.chainConcentration,
    hacks,
    audits: proto.audits,
    onChainContract,
    ...scoring,
    durationMs: Date.now() - startedAt,
    auditedAt: new Date().toISOString(),
  };
}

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
 * Batch-audit a list of DeFiLlama protocol slugs with optional per-item Apify pushData + PPE charge callback.
 */
export async function auditBatch(protocols, options = {}, onItem = null) {
  const { maxConcurrency = 4 } = options;
  const deduped = [];
  const seen = new Set();

  for (const entry of protocols || []) {
    const norm = normalizeProtocolTarget(entry);
    if (!norm) continue;
    const key = `${norm.slug}:${norm.contractAddress || ''}:${norm.contractChain || ''}`;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(norm);
    }
  }

  // Pre-warm hacks feed once before fanning out concurrency
  if (options.includeHacksFeed !== false && deduped.length > 1) {
    await fetchHacksFeed({
      baseUrl: options.defiLlamaBaseUrl,
      timeoutMs: options.requestTimeoutMs || 12_000,
      useCache: options.useHacksCache !== false,
    }).catch(() => {});
  }

  return runPool(deduped, maxConcurrency, async (target, _index, isStopped) => {
    let record;
    try {
      record = await auditProtocol(target, options);
    } catch (err) {
      record = {
        slug: target.slug,
        name: target.slug,
        currentTvlUsd: 0,
        chainConcentrationHhi: 0,
        hackCount: 0,
        totalExploitUsd: 0,
        auditStatus: 'error',
        protocolRiskScore: 0,
        grade: 'N/A',
        riskLevel: 'error',
        error: String(err?.message || err),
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
