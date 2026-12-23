import { createHash } from 'node:crypto';

export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';

// Standard EVM Proxy Storage Slots
export const EIP1967_IMPLEMENTATION_SLOT =
  '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
export const EIP1967_ADMIN_SLOT =
  '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103';
export const EIP1967_BEACON_SLOT =
  '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';
export const EIP1822_PROXIABLE_SLOT =
  '0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7';

export function normalizeAddress(addr) {
  if (typeof addr !== 'string') return null;
  const clean = addr.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(clean)) return null;
  return clean.toLowerCase();
}

export function extractAddressFromSlot(slotHex) {
  if (typeof slotHex !== 'string' || !/^0x[0-9a-fA-F]+$/.test(slotHex)) return null;
  const padded = slotHex.slice(2).padStart(64, '0').toLowerCase();
  if (padded.length !== 64) return null;
  // Upper 12 bytes must be zero for a valid EVM address slot.
  if (!/^0{24}/.test(padded)) return null;
  const addr = `0x${padded.slice(24)}`;
  return addr === ZERO_ADDRESS ? null : addr;
}

/**
 * Strip Solidity trailing CBOR metadata (ipfs / bzzr0 / bzzr1 / solc) before walking executable opcodes,
 * preventing false-positive opcode matches inside metadata hash bytes.
 */
export function stripSolidityMetadata(bytes) {
  if (bytes.length < 16) return { codeBytes: bytes, metadataStripped: false, metadataLength: 0 };
  const metaLen = (bytes[bytes.length - 2] << 8) | bytes[bytes.length - 1];
  // Real Solidity CBOR metadata blocks are typically 32-160 bytes; cap at 256 to avoid truncating real code.
  if (metaLen < 8 || metaLen > 256 || metaLen + 2 >= bytes.length) {
    return { codeBytes: bytes, metadataStripped: false, metadataLength: 0 };
  }
  const start = bytes.length - 2 - metaLen;
  const firstByte = bytes[start];
  // Solidity metadata is a CBOR map (major type 5 -> 0xa1..0xa9) containing length-prefixed CBOR keys.
  if (firstByte >= 0xa1 && firstByte <= 0xa9) {
    const metaHex = Buffer.from(bytes.subarray(start, bytes.length - 2)).toString('hex');
    const hasSolidityCborKey =
      metaHex.includes('646970667358') || // 4-byte text "ipfs" + bytes
      metaHex.includes('65627a7a723158') || // 5-byte text "bzzr1" + bytes
      metaHex.includes('65627a7a723058') || // 5-byte text "bzzr0" + bytes
      metaHex.includes('64736f6c6343'); // 4-byte text "solc" + 3-byte version
    if (hasSolidityCborKey) {
      return {
        codeBytes: bytes.subarray(0, start),
        metadataStripped: true,
        metadataLength: metaLen + 2,
      };
    }
  }
  return { codeBytes: bytes, metadataStripped: false, metadataLength: 0 };
}

/**
 * Detect EIP-1167 Minimal Proxy Clone runtime bytecode (standard 45-byte & compact leading-zero variants).
 */
export function detectEip1167Clone(hexWithoutPrefix) {
  const hex = hexWithoutPrefix.toLowerCase();

  // Standard 45-byte EIP-1167:
  // 363d3d373d3d3d363d73 <20-byte-address> 5af43d82803e903d91602b57fd5bf3
  const standardMatch = hex.match(
    /^363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/,
  );
  if (standardMatch) {
    return {
      isMinimalProxy: true,
      variant: 'EIP-1167',
      implementationAddress: `0x${standardMatch[1]}`,
    };
  }

  // Compact EIP-1167 where leading zero bytes of implementation address are shortened via PUSH1..PUSH19 (0x60..0x72)
  const compactMatch = hex.match(
    /^363d3d373d3d3d363d(6[0-9a-f]|7[0-2])([0-9a-f]{2,38})5af43d82803e903d9160[0-9a-f]{2}57fd5bf3$/,
  );
  if (compactMatch) {
    const pushOp = parseInt(compactMatch[1], 16);
    const expectedHexLen = (pushOp - 0x5f) * 2;
    if (compactMatch[2].length === expectedHexLen) {
      return {
        isMinimalProxy: true,
        variant: 'EIP-1167-Compact',
        implementationAddress: `0x${compactMatch[2].padStart(40, '0')}`,
      };
    }
  }

  return {
    isMinimalProxy: false,
    variant: null,
    implementationAddress: null,
  };
}

/**
 * PUSH-aware EVM bytecode analyzer.
 * Correctly skips PUSH1 (0x60) .. PUSH32 (0x7f) immediate operands and strips trailing Solidity CBOR metadata.
 */
export function analyzeBytecode(hexCode) {
  if (!hexCode || hexCode === '0x' || hexCode === '0x0') {
    return {
      isContract: false,
      bytecodeSize: 0,
      executableBytes: 0,
      metadataStripped: false,
      codeSha256: null,
      eip1167: { isMinimalProxy: false, variant: null, implementationAddress: null },
      opcodes: {
        delegatecall: 0,
        selfdestruct: 0,
        callcode: 0,
        create: 0,
        create2: 0,
        origin: 0,
      },
      hasDelegatecall: false,
      hasSelfdestruct: false,
      hasCallcode: false,
      hasCreate2: false,
      hasTxOrigin: false,
      referencesEip1967Slot: false,
      referencesEip1822Slot: false,
    };
  }

  const cleanHex = hexCode.startsWith('0x') ? hexCode.slice(2).toLowerCase() : hexCode.toLowerCase();
  const fullBytes = Buffer.from(cleanHex, 'hex');
  const codeSha256 = createHash('sha256').update(fullBytes).digest('hex');
  const eip1167 = detectEip1167Clone(cleanHex);
  const { codeBytes, metadataStripped } = stripSolidityMetadata(fullBytes);

  const opcodes = {
    delegatecall: 0,
    selfdestruct: 0,
    callcode: 0,
    create: 0,
    create2: 0,
    origin: 0,
  };

  for (let pc = 0; pc < codeBytes.length; ) {
    const op = codeBytes[pc];
    // Skip PUSH1..PUSH32 immediate operands
    if (op >= 0x60 && op <= 0x7f) {
      pc += 1 + (op - 0x5f);
      continue;
    }
    if (op === 0xf4) opcodes.delegatecall += 1;
    else if (op === 0xff) opcodes.selfdestruct += 1;
    else if (op === 0xf2) opcodes.callcode += 1;
    else if (op === 0xf0) opcodes.create += 1;
    else if (op === 0xf5) opcodes.create2 += 1;
    else if (op === 0x32) opcodes.origin += 1;
    pc += 1;
  }

  return {
    isContract: fullBytes.length > 0,
    bytecodeSize: fullBytes.length,
    executableBytes: codeBytes.length,
    metadataStripped,
    codeSha256,
    eip1167,
    opcodes,
    hasDelegatecall: opcodes.delegatecall > 0,
    hasSelfdestruct: opcodes.selfdestruct > 0,
    hasCallcode: opcodes.callcode > 0,
    hasCreate2: opcodes.create2 > 0,
    hasTxOrigin: opcodes.origin > 0,
    referencesEip1967Slot: cleanHex.includes(EIP1967_IMPLEMENTATION_SLOT.slice(2)),
    referencesEip1822Slot: cleanHex.includes(EIP1822_PROXIABLE_SLOT.slice(2)),
  };
}
