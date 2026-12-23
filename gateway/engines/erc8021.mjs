/**
 * @fileoverview Zero-dependency ESM implementation of the official ERC-8021
 * Transaction Attribution / Base Builder Codes calldata suffix codec.
 *
 * Exact codec from `base-erc8021-agent-receipts/sdk/erc8021.mjs`.
 * Supports Schema 0x00 (Canonical Registry / Base Builder Codes) and
 * Schema 0x01 (Custom Registry Attribution) encode, backwards decode, append, and strip.
 */

export const ERC8021_MARKER = '0x80218021802180218021802180218021';
export const ERC8021_MARKER_BYTES = new Uint8Array([
  0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21,
  0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21,
]);

export const SCHEMA_CANONICAL = 0x00;
export const SCHEMA_CUSTOM_REGISTRY = 0x01;

export const ParseStatus = Object.freeze({
  None: 'None',
  Valid: 'Valid',
  InvalidLength: 'InvalidLength',
  UnsupportedSchema: 'UnsupportedSchema',
  EmptyCodes: 'EmptyCodes',
  InvalidCodes: 'InvalidCodes',
  InvalidRegistry: 'InvalidRegistry',
});

const HEX_ALPHABET = '0123456789abcdef';

export function hexToBytes(hex) {
  if (typeof hex !== 'string') throw new TypeError('Expected hex string');
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 2 !== 0) throw new Error(`Invalid hex string length (odd): ${clean.length}`);
  if (!/^[0-9a-fA-F]+$/.test(clean)) throw new Error('Invalid non-hex characters in input');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  let out = '0x';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    out += HEX_ALPHABET[b >>> 4] + HEX_ALPHABET[b & 0x0f];
  }
  return out;
}

export function validateBuilderCode(code) {
  if (typeof code !== 'string' || code.length === 0 || code.length > 255) return false;
  for (let i = 0; i < code.length; i++) {
    const ch = code.charCodeAt(i);
    if (ch < 0x20 || ch > 0x7e || ch === 0x2c) return false;
  }
  return true;
}

function chainIdToMinimalBigEndian(chainId) {
  const val = typeof chainId === 'bigint' ? chainId : BigInt(chainId);
  if (val <= 0n) throw new Error('chainId must be a positive integer');
  let hex = val.toString(16);
  if (hex.length % 2 !== 0) hex = '0' + hex;
  const bytes = hexToBytes(hex);
  if (bytes.length > 32) throw new Error('chainId exceeds 32-byte uint256 limit');
  return bytes;
}

export function encodeERC8021Suffix(codes, options = {}) {
  const codeList = Array.isArray(codes) ? codes : [codes];
  if (codeList.length === 0) throw new Error('ERC-8021 requires at least one builder code');
  for (const code of codeList) {
    if (!validateBuilderCode(code)) {
      throw new Error(`Invalid ERC-8021 builder code: ${JSON.stringify(code)}`);
    }
  }

  const joined = codeList.join(',');
  if (joined.length > 255) {
    throw new Error(`Encoded builder codes exceed 255-byte uint8 length limit (${joined.length} bytes)`);
  }

  const codesBytes = new Uint8Array(joined.length);
  for (let i = 0; i < joined.length; i++) codesBytes[i] = joined.charCodeAt(i);

  if (options && options.codeRegistry) {
    const { address, chainId } = options.codeRegistry;
    if (typeof address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
      throw new Error(`Invalid custom codeRegistry address: ${address}`);
    }
    const addrBytes = hexToBytes(address);
    if (addrBytes.every((b) => b === 0)) throw new Error('codeRegistry address cannot be zero address');
    const chainIdBytes = chainIdToMinimalBigEndian(chainId);

    const out = new Uint8Array(
      20 + chainIdBytes.length + 1 + codesBytes.length + 1 + 1 + ERC8021_MARKER_BYTES.length,
    );
    let offset = 0;
    out.set(addrBytes, offset); offset += 20;
    out.set(chainIdBytes, offset); offset += chainIdBytes.length;
    out[offset++] = chainIdBytes.length;
    out.set(codesBytes, offset); offset += codesBytes.length;
    out[offset++] = codesBytes.length;
    out[offset++] = SCHEMA_CUSTOM_REGISTRY;
    out.set(ERC8021_MARKER_BYTES, offset);
    return bytesToHex(out);
  }

  const out = new Uint8Array(codesBytes.length + 1 + 1 + ERC8021_MARKER_BYTES.length);
  let offset = 0;
  out.set(codesBytes, offset); offset += codesBytes.length;
  out[offset++] = codesBytes.length;
  out[offset++] = SCHEMA_CANONICAL;
  out.set(ERC8021_MARKER_BYTES, offset);
  return bytesToHex(out);
}

export function decodeERC8021Suffix(calldata) {
  const bytes = calldata instanceof Uint8Array ? calldata : hexToBytes(calldata);
  const len = bytes.length;
  const fullHex = bytesToHex(bytes);

  const emptyResult = (status, schemaId = null) => ({
    status,
    valid: false,
    schemaId,
    rawCodes: '',
    codes: [],
    codeRegistry: null,
    chainId: null,
    suffixLength: 0,
    suffixHex: null,
    baseCalldataHex: fullHex,
    segments: len > 0 ? [{ label: 'calldata', hex: fullHex, byteLength: len, startByte: 0, endByte: len }] : [],
  });

  if (len < 16) return emptyResult(ParseStatus.None);

  const markerStart = len - 16;
  for (let i = 0; i < 16; i++) {
    if (bytes[markerStart + i] !== ERC8021_MARKER_BYTES[i]) return emptyResult(ParseStatus.None);
  }

  if (len < 18) return emptyResult(ParseStatus.InvalidLength);

  const schemaIdIndex = markerStart - 1;
  const schemaId = bytes[schemaIdIndex];
  if (schemaId !== SCHEMA_CANONICAL && schemaId !== SCHEMA_CUSTOM_REGISTRY) {
    return emptyResult(ParseStatus.UnsupportedSchema, schemaId);
  }

  const codesLengthIndex = markerStart - 2;
  const codesLength = bytes[codesLengthIndex];
  if (codesLength === 0) return emptyResult(ParseStatus.EmptyCodes, schemaId);
  if (codesLength > codesLengthIndex) return emptyResult(ParseStatus.InvalidLength, schemaId);

  const codesStart = codesLengthIndex - codesLength;
  const codesSlice = bytes.subarray(codesStart, codesLengthIndex);

  let rawCodes = '';
  let segmentLen = 0;
  for (let i = 0; i < codesSlice.length; i++) {
    const ch = codesSlice[i];
    if (ch === 0x2c) {
      if (segmentLen === 0) return emptyResult(ParseStatus.InvalidCodes, schemaId);
      segmentLen = 0;
      rawCodes += ',';
    } else {
      if (ch < 0x20 || ch > 0x7e) return emptyResult(ParseStatus.InvalidCodes, schemaId);
      segmentLen++;
      rawCodes += String.fromCharCode(ch);
    }
  }
  if (segmentLen === 0) return emptyResult(ParseStatus.InvalidCodes, schemaId);

  const codes = rawCodes.split(',');
  let suffixStart = codesStart;
  let codeRegistry = null;
  let chainId = null;
  const registrySegments = [];

  if (schemaId === SCHEMA_CUSTOM_REGISTRY) {
    if (codesStart < 22) return emptyResult(ParseStatus.InvalidRegistry, schemaId);
    const chainIdLenIndex = codesStart - 1;
    const chainIdLen = bytes[chainIdLenIndex];
    if (chainIdLen === 0 || chainIdLen > 32 || chainIdLenIndex < 20 + chainIdLen) {
      return emptyResult(ParseStatus.InvalidRegistry, schemaId);
    }
    const chainIdStart = chainIdLenIndex - chainIdLen;
    const registryAddrStart = chainIdStart - 20;

    let parsedChainId = 0n;
    for (let i = 0; i < chainIdLen; i++) {
      parsedChainId = (parsedChainId << 8n) | BigInt(bytes[chainIdStart + i]);
    }
    if (parsedChainId === 0n) return emptyResult(ParseStatus.InvalidRegistry, schemaId);

    const addrSlice = bytes.subarray(registryAddrStart, chainIdStart);
    if (addrSlice.every((b) => b === 0)) return emptyResult(ParseStatus.InvalidRegistry, schemaId);

    codeRegistry = bytesToHex(addrSlice);
    chainId = parsedChainId;
    suffixStart = registryAddrStart;

    registrySegments.push(
      { label: 'codeRegistryAddress', hex: codeRegistry, byteLength: 20, startByte: registryAddrStart, endByte: chainIdStart },
      { label: 'chainId', hex: bytesToHex(bytes.subarray(chainIdStart, chainIdLenIndex)), byteLength: chainIdLen, startByte: chainIdStart, endByte: chainIdLenIndex },
      { label: 'chainIdLength', hex: bytesToHex(bytes.subarray(chainIdLenIndex, codesStart)), byteLength: 1, startByte: chainIdLenIndex, endByte: codesStart },
    );
  }

  const segments = [];
  if (suffixStart > 0) {
    segments.push({ label: 'baseCalldata', hex: bytesToHex(bytes.subarray(0, suffixStart)), byteLength: suffixStart, startByte: 0, endByte: suffixStart });
  }
  segments.push(
    ...registrySegments,
    { label: 'codes', hex: bytesToHex(codesSlice), byteLength: codesLength, startByte: codesStart, endByte: codesLengthIndex },
    { label: 'codesLength', hex: bytesToHex(bytes.subarray(codesLengthIndex, schemaIdIndex)), byteLength: 1, startByte: codesLengthIndex, endByte: schemaIdIndex },
    { label: 'schemaId', hex: bytesToHex(bytes.subarray(schemaIdIndex, markerStart)), byteLength: 1, startByte: schemaIdIndex, endByte: markerStart },
    { label: 'ercMarker', hex: ERC8021_MARKER, byteLength: 16, startByte: markerStart, endByte: len },
  );

  return {
    status: ParseStatus.Valid,
    valid: true,
    schemaId,
    rawCodes,
    codes,
    codeRegistry,
    chainId,
    suffixLength: len - suffixStart,
    suffixHex: bytesToHex(bytes.subarray(suffixStart)),
    baseCalldataHex: bytesToHex(bytes.subarray(0, suffixStart)),
    segments,
  };
}

export function appendBuilderCode(calldata, codes, options = {}) {
  let baseBytes = hexToBytes(calldata || '0x');
  if (options.replaceExisting) {
    const existing = decodeERC8021Suffix(baseBytes);
    if (existing.valid) baseBytes = hexToBytes(existing.baseCalldataHex);
  }
  const suffixBytes = hexToBytes(encodeERC8021Suffix(codes, options));
  const combined = new Uint8Array(baseBytes.length + suffixBytes.length);
  combined.set(baseBytes, 0);
  combined.set(suffixBytes, baseBytes.length);
  return bytesToHex(combined);
}

export function stripERC8021Suffix(calldata) {
  const decoded = decodeERC8021Suffix(calldata);
  return decoded.valid ? decoded.baseCalldataHex : bytesToHex(hexToBytes(calldata));
}

function serializeDecoded(decoded) {
  return {
    ...decoded,
    schemaHex: decoded.schemaId !== null ? `0x${decoded.schemaId.toString(16).padStart(2, '0')}` : null,
    chainId: decoded.chainId !== null ? decoded.chainId.toString() : null,
    chainIdNumber:
      decoded.chainId !== null && decoded.chainId <= BigInt(Number.MAX_SAFE_INTEGER)
        ? Number(decoded.chainId)
        : null,
  };
}

/**
 * JSON-safe API wrapper for ERC-8021 Schema 0x00 / 0x01 encode, decode, append, and strip.
 */
export function runErc8021Codec(params = {}) {
  const rawCalldata = params.calldata ?? params.hex ?? params.data;
  const hasCalldata = typeof rawCalldata === 'string' && rawCalldata.trim().length > 0;
  const hasCodes =
    (typeof params.codes === 'string' && params.codes.trim().length > 0) ||
    (Array.isArray(params.codes) && params.codes.length > 0);

  let action = String(params.action || params.mode || '').trim().toLowerCase();
  if (!action) {
    if (hasCodes && hasCalldata) action = 'append';
    else if (hasCodes) action = 'encode';
    else if (hasCalldata) action = 'decode';
    else throw new Error('Provide action ("encode" | "decode" | "append" | "strip") with codes and/or calldata');
  }

  const options = {};
  if (params.codeRegistry && typeof params.codeRegistry === 'object') {
    options.codeRegistry = {
      address: params.codeRegistry.address,
      chainId: params.codeRegistry.chainId,
    };
  }
  if (params.replaceExisting === true) options.replaceExisting = true;

  if (action === 'encode') {
    if (!hasCodes) throw new Error('action="encode" requires non-empty body.codes (string or string[])');
    const suffixHex = encodeERC8021Suffix(params.codes, options);
    const decoded = serializeDecoded(decodeERC8021Suffix(suffixHex));
    return {
      standard: 'ERC-8021',
      action: 'encode',
      schemaId: decoded.schemaId,
      schemaHex: decoded.schemaHex,
      suffixHex,
      suffixByteLength: decoded.suffixLength,
      marker: ERC8021_MARKER,
      decoded,
    };
  }

  if (action === 'decode') {
    if (!hasCalldata) throw new Error('action="decode" requires 0x-prefixed hex string in body.calldata');
    const decoded = serializeDecoded(decodeERC8021Suffix(rawCalldata.trim()));
    return {
      standard: 'ERC-8021',
      action: 'decode',
      marker: ERC8021_MARKER,
      ...decoded,
    };
  }

  if (action === 'append') {
    if (!hasCodes) throw new Error('action="append" requires non-empty body.codes');
    const baseCalldata = hasCalldata ? rawCalldata.trim() : '0x';
    const attributedCalldata = appendBuilderCode(baseCalldata, params.codes, options);
    const decoded = serializeDecoded(decodeERC8021Suffix(attributedCalldata));
    return {
      standard: 'ERC-8021',
      action: 'append',
      schemaId: decoded.schemaId,
      schemaHex: decoded.schemaHex,
      attributedCalldata,
      suffixHex: decoded.suffixHex,
      baseCalldataHex: decoded.baseCalldataHex,
      decoded,
    };
  }

  if (action === 'strip') {
    if (!hasCalldata) throw new Error('action="strip" requires 0x-prefixed hex string in body.calldata');
    const before = serializeDecoded(decodeERC8021Suffix(rawCalldata.trim()));
    const strippedCalldata = stripERC8021Suffix(rawCalldata.trim());
    return {
      standard: 'ERC-8021',
      action: 'strip',
      hadValidSuffix: before.valid,
      strippedCalldata,
      removedSuffixHex: before.suffixHex,
      removedCodes: before.codes,
    };
  }

  throw new Error(`Unsupported ERC-8021 action "${action}". Valid: encode, decode, append, strip`);
}
