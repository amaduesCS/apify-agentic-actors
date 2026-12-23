import {
  analyzeBytecode,
  EIP1822_PROXIABLE_SLOT,
  EIP1967_ADMIN_SLOT,
  EIP1967_BEACON_SLOT,
  EIP1967_IMPLEMENTATION_SLOT,
  extractAddressFromSlot,
  normalizeAddress,
} from './bytecode.mjs';
import { resolveChain } from './chains.mjs';
import {
  decodeAbiAddress,
  decodeAbiString,
  decodeAbiUint,
  EvmRpcClient,
  formatTokenUnits,
  SELECTORS,
} from './rpc.mjs';
import { scoreContractSurface } from './scoring.mjs';

export function normalizeTarget(entry, defaultChain = 'ethereum') {
  if (typeof entry === 'string') {
    const address = normalizeAddress(entry);
    if (!address) return null;
    return { address, chain: resolveChain(defaultChain), rpcUrl: null };
  }
  if (entry && typeof entry === 'object') {
    const address = normalizeAddress(entry.address);
    if (!address) return null;
    const chain = resolveChain(entry.chain || defaultChain);
    return { address, chain, rpcUrl: entry.rpcUrl || null };
  }
  return null;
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
 * Perform a complete read-only security & compliance surface scan of one EVM address.
 */
export async function scanContract(
  targetEntry,
  {
    defaultChain = 'ethereum',
    customRpcUrls = {},
    requestTimeoutMs = 10_000,
    scanImplementation = true,
    probeErc20 = true,
  } = {},
) {
  const startedAt = Date.now();
  const normalized = normalizeTarget(targetEntry, defaultChain);
  if (!normalized) {
    throw new Error(`Invalid EVM target: ${JSON.stringify(targetEntry)}`);
  }

  const { address, chain, rpcUrl } = normalized;
  const customForChain = customRpcUrls?.[chain.name] || null;
  const rpcList = [rpcUrl, customForChain, ...chain.rpcs].filter(Boolean);
  const rpc = new EvmRpcClient(rpcList, { timeoutMs: requestTimeoutMs });

  const bytecode = await rpc.getCode(address);
  const analysis = analyzeBytecode(bytecode);

  if (!analysis.isContract) {
    const baseRecord = {
      address,
      chain: chain.name,
      chainId: chain.chainId,
      explorerUrl: `${chain.explorer}/address/${address}`,
      rpcEndpointUsed: rpc.lastUsedRpc,
      isContract: false,
      bytecodeSize: 0,
      executableBytes: 0,
      codeSha256: null,
      proxyType: 'None',
      implementationAddress: null,
      proxyAdminAddress: null,
      beaconAddress: null,
      hasDelegatecall: false,
      hasSelfdestruct: false,
      hasCallcode: false,
      hasCreate2: false,
      hasTxOrigin: false,
      opcodes: analysis.opcodes,
      implementationAnalysis: null,
      erc20: {
        isLikelyErc20: false,
        name: null,
        symbol: null,
        decimals: null,
        totalSupplyRaw: null,
        totalSupplyFormatted: null,
      },
      ownerAddress: null,
      durationMs: Date.now() - startedAt,
      scannedAt: new Date().toISOString(),
    };
    const scoring = scoreContractSurface(baseRecord);
    return { ...baseRecord, ...scoring };
  }

  // Parallel read-only storage slot probes for proxy standards
  const [slot1967Impl, slot1967Admin, slot1967Beacon, slot1822Impl] = await Promise.all([
    rpc.getStorageAt(address, EIP1967_IMPLEMENTATION_SLOT).catch(() => null),
    rpc.getStorageAt(address, EIP1967_ADMIN_SLOT).catch(() => null),
    rpc.getStorageAt(address, EIP1967_BEACON_SLOT).catch(() => null),
    rpc.getStorageAt(address, EIP1822_PROXIABLE_SLOT).catch(() => null),
  ]);

  const eip1967Impl = extractAddressFromSlot(slot1967Impl);
  const proxyAdminAddress = extractAddressFromSlot(slot1967Admin);
  const beaconAddress = extractAddressFromSlot(slot1967Beacon);
  const eip1822Impl = extractAddressFromSlot(slot1822Impl);

  let proxyType = 'None';
  let implementationAddress = null;

  if (analysis.eip1167.isMinimalProxy) {
    proxyType = analysis.eip1167.variant;
    implementationAddress = analysis.eip1167.implementationAddress;
  } else if (eip1967Impl) {
    proxyType = 'EIP-1967';
    implementationAddress = eip1967Impl;
  } else if (beaconAddress) {
    proxyType = 'EIP-1967-Beacon';
    const beaconImplHex = await rpc.ethCallSafe(beaconAddress, SELECTORS.beaconImplementation);
    implementationAddress = decodeAbiAddress(beaconImplHex);
  } else if (eip1822Impl) {
    proxyType = 'EIP-1822';
    implementationAddress = eip1822Impl;
  }

  // Optionally inspect implementation bytecode when a proxy is detected
  let implementationAnalysis = null;
  if (scanImplementation && implementationAddress) {
    try {
      const implCode = await rpc.getCode(implementationAddress);
      const implParsed = analyzeBytecode(implCode);
      implementationAnalysis = {
        address: implementationAddress,
        isContract: implParsed.isContract,
        bytecodeSize: implParsed.bytecodeSize,
        executableBytes: implParsed.executableBytes,
        codeSha256: implParsed.codeSha256,
        hasDelegatecall: implParsed.hasDelegatecall,
        hasSelfdestruct: implParsed.hasSelfdestruct,
        hasCallcode: implParsed.hasCallcode,
        hasCreate2: implParsed.hasCreate2,
        hasTxOrigin: implParsed.hasTxOrigin,
        opcodes: implParsed.opcodes,
      };
    } catch {
      implementationAnalysis = null;
    }
  }

  // Parallel read-only ERC-20 + owner() eth_call probes
  let erc20 = {
    isLikelyErc20: false,
    name: null,
    symbol: null,
    decimals: null,
    totalSupplyRaw: null,
    totalSupplyFormatted: null,
  };
  let ownerAddress = null;

  if (probeErc20) {
    const [nameHex, symbolHex, decimalsHex, supplyHex, ownerHex] = await Promise.all([
      rpc.ethCallSafe(address, SELECTORS.name),
      rpc.ethCallSafe(address, SELECTORS.symbol),
      rpc.ethCallSafe(address, SELECTORS.decimals),
      rpc.ethCallSafe(address, SELECTORS.totalSupply),
      rpc.ethCallSafe(address, SELECTORS.owner),
    ]);

    const name = decodeAbiString(nameHex);
    const symbol = decodeAbiString(symbolHex);
    const decimalsDecoded = decodeAbiUint(decimalsHex);
    const decimals =
      decimalsDecoded && decimalsDecoded.value <= 36n ? Number(decimalsDecoded.value) : null;
    const supplyDecoded = decodeAbiUint(supplyHex);
    const totalSupplyRaw = supplyDecoded ? supplyDecoded.decimal : null;
    const totalSupplyFormatted =
      supplyDecoded && decimals !== null ? formatTokenUnits(supplyDecoded.value, decimals) : null;
    ownerAddress = decodeAbiAddress(ownerHex);

    const metadataHits = [name, symbol, decimals !== null ? true : null, totalSupplyRaw].filter(
      (x) => x !== null && x !== '',
    ).length;

    erc20 = {
      isLikelyErc20: metadataHits >= 2,
      name,
      symbol,
      decimals,
      totalSupplyRaw,
      totalSupplyFormatted,
    };
  }

  // Aggregate security-relevant opcode presence across proxy + implementation
  const hasDelegatecall = analysis.hasDelegatecall || Boolean(implementationAnalysis?.hasDelegatecall);
  const hasSelfdestruct = analysis.hasSelfdestruct || Boolean(implementationAnalysis?.hasSelfdestruct);
  const hasCallcode = analysis.hasCallcode || Boolean(implementationAnalysis?.hasCallcode);
  const hasCreate2 = analysis.hasCreate2 || Boolean(implementationAnalysis?.hasCreate2);
  const hasTxOrigin = analysis.hasTxOrigin || Boolean(implementationAnalysis?.hasTxOrigin);

  const record = {
    address,
    chain: chain.name,
    chainId: chain.chainId,
    explorerUrl: `${chain.explorer}/address/${address}`,
    rpcEndpointUsed: rpc.lastUsedRpc,
    isContract: true,
    bytecodeSize: analysis.bytecodeSize,
    executableBytes: analysis.executableBytes,
    metadataStripped: analysis.metadataStripped,
    codeSha256: analysis.codeSha256,
    proxyType,
    implementationAddress,
    proxyAdminAddress,
    beaconAddress,
    hasDelegatecall,
    hasSelfdestruct,
    hasCallcode,
    hasCreate2,
    hasTxOrigin,
    opcodes: analysis.opcodes,
    implementationAnalysis,
    erc20,
    ownerAddress,
    durationMs: Date.now() - startedAt,
    scannedAt: new Date().toISOString(),
  };

  const scoring = scoreContractSurface(record);
  return { ...record, ...scoring };
}

/**
 * Batch-scan a list of EVM targets concurrently with optional per-item callback (Apify pushData + PPE charge).
 */
export async function scanBatch(targets, options = {}, onItem = null) {
  const { maxConcurrency = 5, defaultChain = 'ethereum' } = options;
  const deduped = [];
  const seen = new Set();

  for (const entry of targets || []) {
    const norm = normalizeTarget(entry, defaultChain);
    if (!norm) continue;
    const key = `${norm.chain.name}:${norm.address}:${norm.rpcUrl || ''}`;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push({ address: norm.address, chain: norm.chain.name, rpcUrl: norm.rpcUrl });
    }
  }

  return runPool(deduped, maxConcurrency, async (target, _index, isStopped) => {
    let record;
    try {
      record = await scanContract(target, options);
    } catch (err) {
      record = {
        address: target.address,
        chain: target.chain,
        isContract: false,
        bytecodeSize: 0,
        proxyType: 'None',
        implementationAddress: null,
        hasDelegatecall: false,
        hasSelfdestruct: false,
        surfaceRiskScore: 0,
        riskLevel: 'error',
        error: String(err?.message || err),
        scannedAt: new Date().toISOString(),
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
