import { ZERO_ADDRESS } from './bytecode.mjs';

export const SELECTORS = {
  name: '0x06fdde03',
  symbol: '0x95d89b41',
  decimals: '0x313ce567',
  totalSupply: '0x18160ddd',
  owner: '0x8da5cb5b',
  beaconImplementation: '0x5c60da1b',
};

/**
 * Zero-dependency JSON-RPC 2.0 client with multi-endpoint failover and clean revert handling.
 */
export class EvmRpcClient {
  constructor(rpcUrls, { timeoutMs = 10_000 } = {}) {
    this.rpcUrls = Array.isArray(rpcUrls) ? rpcUrls.filter(Boolean) : [rpcUrls].filter(Boolean);
    if (this.rpcUrls.length === 0) {
      throw new Error('EvmRpcClient requires at least one RPC URL.');
    }
    this.timeoutMs = timeoutMs;
    this.reqId = 1;
    this.lastUsedRpc = this.rpcUrls[0];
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
          // Deterministic EVM execution revert (e.g., calling owner() on a contract without owner())
          // should NOT trigger pointless failover across other nodes.
          if (/revert|invalid opcode|out of gas|execution|vm exception/i.test(msg)) {
            this.lastUsedRpc = url;
            const err = new Error(`EVM_REVERT: ${msg}`);
            err.isRevert = true;
            throw err;
          }
          errors.push(`${url}: RPC error ${msg}`);
          continue;
        }

        if (payload && 'result' in payload) {
          this.lastUsedRpc = url;
          return payload.result;
        }
        errors.push(`${url}: missing result field`);
      } catch (err) {
        if (err?.isRevert) throw err;
        errors.push(`${url}: ${err?.name === 'TimeoutError' ? `timeout ${this.timeoutMs}ms` : err?.message || err}`);
      }
    }

    throw new Error(`All RPC endpoints failed for ${method}: ${errors.join(' | ')}`);
  }

  async getCode(address) {
    return this.call('eth_getCode', [address, 'latest']);
  }

  async getStorageAt(address, slot) {
    return this.call('eth_getStorageAt', [address, slot, 'latest']);
  }

  async ethCallSafe(to, data) {
    try {
      const result = await this.call('eth_call', [{ to, data }, 'latest']);
      if (typeof result !== 'string' || result === '0x' || result.length < 4) {
        return null;
      }
      return result;
    } catch {
      return null;
    }
  }
}

/**
 * Decode ABI-encoded `string` OR legacy fixed `bytes32` null-padded ASCII string (e.g. MKR / USDT).
 */
export function decodeAbiString(hex) {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]+$/.test(hex)) return null;
  const clean = hex.slice(2);
  if (clean.length === 0) return null;

  // Legacy bytes32 return (exactly 32 bytes = 64 hex chars)
  if (clean.length === 64) {
    const buf = Buffer.from(clean, 'hex');
    const trimmed = buf.toString('utf8').replace(/\0+$/g, '').trim();
    if (trimmed.length > 0 && /^[\x20-\x7e]+$/.test(trimmed)) {
      return trimmed;
    }
    return null;
  }

  // Standard ABI dynamic string: word 0 = offset, word at offset = byte length, followed by UTF-8 bytes
  if (clean.length >= 128) {
    try {
      const cleanLenBig = BigInt(clean.length);
      const offsetBytesBig = BigInt(`0x${clean.slice(0, 64)}`);
      if (offsetBytesBig > 16_384n) return null;
      const offsetHexBig = offsetBytesBig * 2n;
      if (offsetHexBig + 64n > cleanLenBig) return null;
      const offsetHex = Number(offsetHexBig);
      const strLenBytesBig = BigInt(`0x${clean.slice(offsetHex, offsetHex + 64)}`);
      if (strLenBytesBig === 0n) return '';
      if (strLenBytesBig > 4096n) return null;
      const strLenBytes = Number(strLenBytesBig);
      const dataStart = offsetHex + 64;
      const dataEnd = dataStart + strLenBytes * 2;
      if (dataEnd > clean.length) return null;
      const text = Buffer.from(clean.slice(dataStart, dataEnd), 'hex')
        .toString('utf8')
        .replace(/\0+$/g, '')
        .trim();
      return text;
    } catch {
      return null;
    }
  }

  return null;
}

export function decodeAbiUint(hex) {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(hex)) return null;
  try {
    const value = BigInt(hex);
    return { value, decimal: value.toString(10) };
  } catch {
    return null;
  }
}

export function decodeAbiAddress(hex) {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(hex)) return null;
  const clean = hex.slice(2).padStart(64, '0').toLowerCase();
  if (!/^0{24}/.test(clean)) return null;
  const addr = `0x${clean.slice(24)}`;
  return addr === ZERO_ADDRESS ? null : addr;
}

export function formatTokenUnits(rawBigInt, decimals) {
  if (typeof rawBigInt !== 'bigint' || typeof decimals !== 'number' || decimals < 0 || decimals > 36) {
    return null;
  }
  if (decimals === 0) return rawBigInt.toString(10);
  const str = rawBigInt.toString(10).padStart(decimals + 1, '0');
  const intPart = str.slice(0, -decimals);
  const fracPart = str.slice(-decimals).replace(/0+$/, '');
  return fracPart ? `${intPart}.${fracPart}` : intPart;
}
