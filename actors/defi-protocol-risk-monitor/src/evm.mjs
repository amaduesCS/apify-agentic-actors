/**
 * Self-contained read-only EVM bytecode, proxy storage slot & owner() scanner
 * (reused cleanly from Actor #2 `evm-contract-surface-scanner` for zero cross-actor Docker coupling).
 */
import { createHash } from 'node:crypto';

export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';

export const EIP1967_IMPLEMENTATION_SLOT =
  '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
export const EIP1967_ADMIN_SLOT =
  '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103';
export const EIP1967_BEACON_SLOT =
  '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';
export const EIP1822_PROXIABLE_SLOT =
  '0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7';

export const SELECTORS = {
  owner: '0x8da5cb5b',
  beaconImplementation: '0x5c60da1b',
  symbol: '0x95d89b41',
};

export const EVM_CHAINS = {
  ethereum: {
    name: 'ethereum',
    chainId: 1,
    explorer: 'https://etherscan.io',
    rpcs: ['https://ethereum-rpc.publicnode.com', 'https://eth.llamarpc.com', 'https://1rpc.io/eth'],
  },
  base: {
    name: 'base',
    chainId: 8453,
    explorer: 'https://basescan.org',
    rpcs: ['https://mainnet.base.org', 'https://base-rpc.publicnode.com', 'https://1rpc.io/base'],
  },
  arbitrum: {
    name: 'arbitrum',
    chainId: 42161,
    explorer: 'https://arbiscan.io',
    rpcs: ['https://arb1.arbitrum.io/rpc', 'https://arbitrum-one-rpc.publicnode.com', 'https://1rpc.io/arb'],
  },
  bsc: {
    name: 'bsc',
    chainId: 56,
    explorer: 'https://bscscan.com',
    rpcs: ['https://bsc-dataseed.bnbchain.org', 'https://bsc-rpc.publicnode.com', 'https://1rpc.io/bnb'],
  },
  optimism: {
    name: 'optimism',
    chainId: 10,
    explorer: 'https://optimistic.etherscan.io',
    rpcs: ['https://mainnet.optimism.io', 'https://optimism-rpc.publicnode.com', 'https://1rpc.io/op'],
  },
  polygon: {
    name: 'polygon',
    chainId: 137,
    explorer: 'https://polygonscan.com',
    rpcs: ['https://polygon-bor-rpc.publicnode.com', 'https://1rpc.io/matic', 'https://polygon.llamarpc.com'],
  },
};

const CHAIN_ALIASES = {
  eth: 'ethereum',
  mainnet: 'ethereum',
  ethereum: 'ethereum',
  '1': 'ethereum',
  base: 'base',
  '8453': 'base',
  arb: 'arbitrum',
  arb1: 'arbitrum',
  arbitrum: 'arbitrum',
  'arbitrum-one': 'arbitrum',
  '42161': 'arbitrum',
  bsc: 'bsc',
  bnb: 'bsc',
  binance: 'bsc',
  '56': 'bsc',
  op: 'optimism',
  optimism: 'optimism',
  'op-mainnet': 'optimism',
  '10': 'optimism',
  polygon: 'polygon',
  matic: 'polygon',
  pol: 'polygon',
  '137': 'polygon',
};

export function resolveEvmChain(chainInput = 'ethereum') {
  const key = String(chainInput || 'ethereum').trim().toLowerCase();
  const canonical = CHAIN_ALIASES[key] || null;
  return canonical ? EVM_CHAINS[canonical] : null;
}

export function normalizeEvmAddress(addr) {
  if (typeof addr !== 'string') return null;
  const clean = addr.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(clean)) return null;
  return clean.toLowerCase();
}

/**
 * Parse DeFiLlama `protocol.address` formats:
 *   "0x7fc66500..." -> { chain: 'ethereum', address: '0x7fc66500...' }
 *   "arbitrum:0x912c..." -> { chain: 'arbitrum', address: '0x912c...' }
 *   "solana:..." -> null
 */
export function parseDeFiLlamaEvmAddress(rawAddress) {
  if (typeof rawAddress !== 'string') return null;
  const trimmed = rawAddress.trim();
  if (!trimmed || trimmed === '-') return null;

  if (trimmed.includes(':')) {
    const [prefix, addrPart] = trimmed.split(':', 2);
    const chain = resolveEvmChain(prefix);
    const address = normalizeEvmAddress(addrPart);
    if (!chain || !address) return null;
    return { chain: chain.name, address };
  }

  const address = normalizeEvmAddress(trimmed);
  if (!address) return null;
  return { chain: 'ethereum', address };
}

export function extractAddressFromSlot(slotHex) {
  if (typeof slotHex !== 'string' || !/^0x[0-9a-fA-F]+$/.test(slotHex)) return null;
  const padded = slotHex.slice(2).padStart(64, '0').toLowerCase();
  if (padded.length !== 64 || !/^0{24}/.test(padded)) return null;
  const addr = `0x${padded.slice(24)}`;
  return addr === ZERO_ADDRESS ? null : addr;
}

function stripSolidityMetadata(bytes) {
  if (bytes.length < 16) return { codeBytes: bytes, metadataStripped: false };
  const metaLen = (bytes[bytes.length - 2] << 8) | bytes[bytes.length - 1];
  if (metaLen < 8 || metaLen > 256 || metaLen + 2 >= bytes.length) {
    return { codeBytes: bytes, metadataStripped: false };
  }
  const start = bytes.length - 2 - metaLen;
  const firstByte = bytes[start];
  if (firstByte >= 0xa1 && firstByte <= 0xa9) {
    const metaHex = Buffer.from(bytes.subarray(start, bytes.length - 2)).toString('hex');
    if (
      metaHex.includes('646970667358') ||
      metaHex.includes('65627a7a723158') ||
      metaHex.includes('65627a7a723058') ||
      metaHex.includes('64736f6c6343')
    ) {
      return { codeBytes: bytes.subarray(0, start), metadataStripped: true };
    }
  }
  return { codeBytes: bytes, metadataStripped: false };
}

function detectEip1167Clone(hexWithoutPrefix) {
  const hex = hexWithoutPrefix.toLowerCase();
  const standardMatch = hex.match(/^363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/);
  if (standardMatch) {
    return { isMinimalProxy: true, variant: 'EIP-1167', implementationAddress: `0x${standardMatch[1]}` };
  }
  const compactMatch = hex.match(
    /^363d3d373d3d3d363d(6[0-9a-f]|7[0-2])([0-9a-f]{2,38})5af43d82803e903d9160[0-9a-f]{2}57fd5bf3$/,
  );
  if (compactMatch) {
    const pushOp = parseInt(compactMatch[1], 16);
    if (compactMatch[2].length === (pushOp - 0x5f) * 2) {
      return {
        isMinimalProxy: true,
        variant: 'EIP-1167-Compact',
        implementationAddress: `0x${compactMatch[2].padStart(40, '0')}`,
      };
    }
  }
  return { isMinimalProxy: false, variant: null, implementationAddress: null };
}

export function analyzeEvmBytecode(hexCode) {
  if (!hexCode || hexCode === '0x' || hexCode === '0x0') {
    return {
      isContract: false,
      bytecodeSize: 0,
      codeSha256: null,
      eip1167: { isMinimalProxy: false, variant: null, implementationAddress: null },
      hasDelegatecall: false,
      hasSelfdestruct: false,
      hasCallcode: false,
    };
  }

  const cleanHex = hexCode.startsWith('0x') ? hexCode.slice(2).toLowerCase() : hexCode.toLowerCase();
  const fullBytes = Buffer.from(cleanHex, 'hex');
  const codeSha256 = createHash('sha256').update(fullBytes).digest('hex');
  const eip1167 = detectEip1167Clone(cleanHex);
  const { codeBytes } = stripSolidityMetadata(fullBytes);

  let delegatecall = 0;
  let selfdestruct = 0;
  let callcode = 0;

  for (let pc = 0; pc < codeBytes.length; ) {
    const op = codeBytes[pc];
    if (op >= 0x60 && op <= 0x7f) {
      pc += 1 + (op - 0x5f);
      continue;
    }
    if (op === 0xf4) delegatecall += 1;
    else if (op === 0xff) selfdestruct += 1;
    else if (op === 0xf2) callcode += 1;
    pc += 1;
  }

  return {
    isContract: fullBytes.length > 0,
    bytecodeSize: fullBytes.length,
    codeSha256,
    eip1167,
    hasDelegatecall: delegatecall > 0,
    hasSelfdestruct: selfdestruct > 0,
    hasCallcode: callcode > 0,
  };
}

class EvmRpcClient {
  constructor(rpcUrls, { timeoutMs = 8000 } = {}) {
    this.rpcUrls = rpcUrls.filter(Boolean);
    this.timeoutMs = timeoutMs;
    this.reqId = 1;
    this.lastUsedRpc = this.rpcUrls[0] || null;
  }

  async call(method, params = []) {
    const errors = [];
    for (const url of this.rpcUrls) {
      const id = this.reqId++;
      try {
        const res = await fetch(url, {
          method: 'POST',
          signal: AbortSignal.timeout(this.timeoutMs),
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
        });
        if (!res.ok) {
          errors.push(`${url}: HTTP ${res.status}`);
          continue;
        }
        const payload = await res.json();
        if (payload?.error) {
          const msg = String(payload.error.message || JSON.stringify(payload.error));
          if (/revert|invalid opcode|out of gas|execution|vm exception/i.test(msg)) {
            this.lastUsedRpc = url;
            const err = new Error(`EVM_REVERT: ${msg}`);
            err.isRevert = true;
            throw err;
          }
          errors.push(`${url}: ${msg}`);
          continue;
        }
        if (payload && 'result' in payload) {
          this.lastUsedRpc = url;
          return payload.result;
        }
      } catch (err) {
        if (err?.isRevert) throw err;
        errors.push(`${url}: ${err?.name === 'TimeoutError' ? 'timeout' : err?.message || err}`);
      }
    }
    throw new Error(`RPC failed for ${method}: ${errors.join(' | ')}`);
  }

  async ethCallSafe(to, data) {
    try {
      const out = await this.call('eth_call', [{ to, data }, 'latest']);
      return typeof out === 'string' && out.length >= 4 && out !== '0x' ? out : null;
    } catch {
      return null;
    }
  }
}

function decodeAbiAddress(hex) {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(hex)) return null;
  const clean = hex.slice(2).padStart(64, '0').toLowerCase();
  if (!/^0{24}/.test(clean)) return null;
  const addr = `0x${clean.slice(24)}`;
  return addr === ZERO_ADDRESS ? null : addr;
}

/**
 * Perform a lightweight read-only EVM proxy/owner/opcode probe for a protocol contract.
 */
export async function probeOnChainContract({
  address,
  chain = 'ethereum',
  source = 'protocol-address',
  rpcUrl = null,
  timeoutMs = 8000,
}) {
  const normAddr = normalizeEvmAddress(address);
  const chainCfg = resolveEvmChain(chain);
  if (!normAddr || !chainCfg) {
    return {
      checked: false,
      source,
      status: 'skipped-unsupported',
      chain: chain || null,
      address: normAddr || address || null,
    };
  }

  const rpc = new EvmRpcClient([rpcUrl, ...chainCfg.rpcs], { timeoutMs });
  const bytecode = await rpc.call('eth_getCode', [normAddr, 'latest']);
  const parsed = analyzeEvmBytecode(bytecode);

  if (!parsed.isContract) {
    return {
      checked: true,
      source,
      status: 'eoa-no-bytecode',
      chain: chainCfg.name,
      chainId: chainCfg.chainId,
      address: normAddr,
      explorerUrl: `${chainCfg.explorer}/address/${normAddr}`,
      isContract: false,
      bytecodeSize: 0,
      proxyType: 'None',
      isUpgradeable: false,
      implementationAddress: null,
      proxyAdminAddress: null,
      ownerAddress: null,
      hasDelegatecall: false,
      hasSelfdestruct: false,
    };
  }

  const [slot1967Impl, slot1967Admin, slot1967Beacon, slot1822Impl, ownerHex] = await Promise.all([
    rpc.call('eth_getStorageAt', [normAddr, EIP1967_IMPLEMENTATION_SLOT, 'latest']).catch(() => null),
    rpc.call('eth_getStorageAt', [normAddr, EIP1967_ADMIN_SLOT, 'latest']).catch(() => null),
    rpc.call('eth_getStorageAt', [normAddr, EIP1967_BEACON_SLOT, 'latest']).catch(() => null),
    rpc.call('eth_getStorageAt', [normAddr, EIP1822_PROXIABLE_SLOT, 'latest']).catch(() => null),
    rpc.ethCallSafe(normAddr, SELECTORS.owner),
  ]);

  const eip1967Impl = extractAddressFromSlot(slot1967Impl);
  const proxyAdminAddress = extractAddressFromSlot(slot1967Admin);
  const beaconAddress = extractAddressFromSlot(slot1967Beacon);
  const eip1822Impl = extractAddressFromSlot(slot1822Impl);
  const ownerAddress = decodeAbiAddress(ownerHex);

  let proxyType = 'None';
  let implementationAddress = null;
  if (parsed.eip1167.isMinimalProxy) {
    proxyType = parsed.eip1167.variant;
    implementationAddress = parsed.eip1167.implementationAddress;
  } else if (eip1967Impl) {
    proxyType = 'EIP-1967';
    implementationAddress = eip1967Impl;
  } else if (beaconAddress) {
    proxyType = 'EIP-1967-Beacon';
    const bHex = await rpc.ethCallSafe(beaconAddress, SELECTORS.beaconImplementation);
    implementationAddress = decodeAbiAddress(bHex);
  } else if (eip1822Impl) {
    proxyType = 'EIP-1822';
    implementationAddress = eip1822Impl;
  }

  let implParsed = null;
  if (implementationAddress) {
    try {
      const implCode = await rpc.call('eth_getCode', [implementationAddress, 'latest']);
      implParsed = analyzeEvmBytecode(implCode);
    } catch {
      implParsed = null;
    }
  }

  const isUpgradeable =
    proxyType === 'EIP-1967' || proxyType === 'EIP-1822' || proxyType === 'EIP-1967-Beacon';
  const hasDelegatecall = parsed.hasDelegatecall || Boolean(implParsed?.hasDelegatecall);
  const hasSelfdestruct = parsed.hasSelfdestruct || Boolean(implParsed?.hasSelfdestruct);
  const hasNonStandardDelegatecall =
    (proxyType === 'None' && parsed.hasDelegatecall) || Boolean(implParsed?.hasDelegatecall);

  return {
    checked: true,
    source,
    status: 'ok',
    chain: chainCfg.name,
    chainId: chainCfg.chainId,
    address: normAddr,
    explorerUrl: `${chainCfg.explorer}/address/${normAddr}`,
    rpcEndpointUsed: rpc.lastUsedRpc,
    isContract: true,
    bytecodeSize: parsed.bytecodeSize,
    codeSha256: parsed.codeSha256,
    proxyType,
    isUpgradeable,
    implementationAddress,
    proxyAdminAddress,
    beaconAddress,
    ownerAddress,
    hasDelegatecall,
    hasSelfdestruct,
    hasNonStandardDelegatecall,
  };
}
