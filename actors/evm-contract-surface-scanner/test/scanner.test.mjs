import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  analyzeBytecode,
  EIP1822_PROXIABLE_SLOT,
  EIP1967_ADMIN_SLOT,
  EIP1967_BEACON_SLOT,
  EIP1967_IMPLEMENTATION_SLOT,
  extractAddressFromSlot,
} from '../src/bytecode.mjs';
import { runActor } from '../src/main.mjs';
import { decodeAbiAddress, decodeAbiString, decodeAbiUint, formatTokenUnits, SELECTORS } from '../src/rpc.mjs';
import { scanContract } from '../src/scanner.mjs';

function startMockRpcServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        const rpcReq = JSON.parse(body || '{}');
        const result = handler(rpcReq.method, rpcReq.params || []);
        res.writeHead(200, { 'content-type': 'application/json' });
        if (result && result.__error) {
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcReq.id, error: result.__error }));
        } else {
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpcReq.id, result }));
        }
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, rpcUrl: `http://127.0.0.1:${port}` });
    });
  });
}

function encodeAbiString(str) {
  const bytes = Buffer.from(str, 'utf8');
  const offset = '0'.repeat(62) + '20';
  const len = bytes.length.toString(16).padStart(64, '0');
  const paddedLen = Math.ceil(bytes.length / 32) * 32;
  const data = Buffer.concat([bytes, Buffer.alloc(Math.max(0, paddedLen - bytes.length))]).toString('hex');
  return `0x${offset}${len}${data}`;
}

test('analyzeBytecode skips PUSH immediate operands and Solidity CBOR metadata (zero false positives)', () => {
  // PUSH32 containing 0xf4 and 0xff bytes, followed by STOP (0x00)
  const push32WithFakeOpcodes = '7f' + 'f4ff'.repeat(16) + '00';
  // Append realistic Solidity CBOR metadata containing 0xff and 0xf4 inside ipfs hash
  const cborBody = Buffer.from('a264697066735822' + 'fff4'.repeat(16) + '64736f6c634300081a', 'hex');
  const lenHex = cborBody.length.toString(16).padStart(4, '0');
  const fullHex = `0x${push32WithFakeOpcodes}${cborBody.toString('hex')}${lenHex}`;

  const res = analyzeBytecode(fullHex);
  assert.equal(res.isContract, true);
  assert.equal(res.metadataStripped, true);
  assert.equal(res.hasDelegatecall, false, 'PUSH32/CBOR 0xf4 must NOT trigger DELEGATECALL');
  assert.equal(res.hasSelfdestruct, false, 'PUSH32/CBOR 0xff must NOT trigger SELFDESTRUCT');

  // Now verify real executable opcodes ARE detected
  const dangerous = analyzeBytecode('0x6000f4ff32f500'); // PUSH1 0x00, DELEGATECALL, SELFDESTRUCT, ORIGIN, CREATE2, STOP
  assert.equal(dangerous.hasDelegatecall, true);
  assert.equal(dangerous.hasSelfdestruct, true);
  assert.equal(dangerous.hasTxOrigin, true);
  assert.equal(dangerous.hasCreate2, true);
  assert.equal(dangerous.opcodes.delegatecall, 1);
  assert.equal(dangerous.opcodes.selfdestruct, 1);
});

test('analyzeBytecode detects standard EIP-1167 minimal proxy clone and extracts implementation', () => {
  const impl = '11223344556677889900aabbccddeeff00112233';
  const cloneHex = `0x363d3d373d3d3d363d73${impl}5af43d82803e903d91602b57fd5bf3`;
  const res = analyzeBytecode(cloneHex);
  assert.equal(res.bytecodeSize, 45);
  assert.equal(res.eip1167.isMinimalProxy, true);
  assert.equal(res.eip1167.variant, 'EIP-1167');
  assert.equal(res.eip1167.implementationAddress, `0x${impl}`);
  assert.equal(res.hasDelegatecall, true);
});

test('ABI decoders handle dynamic strings, legacy bytes32 strings, uints, and addresses', () => {
  assert.equal(decodeAbiString(encodeAbiString('Mock USDC')), 'Mock USDC');
  const bytes32Mkr = '0x' + Buffer.from('MKR', 'utf8').toString('hex').padEnd(64, '0');
  assert.equal(decodeAbiString(bytes32Mkr), 'MKR');

  const u = decodeAbiUint('0x00000000000000000000000000000000000000000000000000000000000f4240');
  assert.equal(u.value, 1_000_000n);
  assert.equal(formatTokenUnits(1_234_500n, 6), '1.2345');
  assert.equal(formatTokenUnits(1_000_000n, 6), '1');

  const addrSlot = '0x000000000000000000000000abcdefabcdefabcdefabcdefabcdefabcdefabcd';
  assert.equal(extractAddressFromSlot(addrSlot), '0xabcdefabcdefabcdefabcdefabcdefabcdefabcd');
  assert.equal(decodeAbiAddress(addrSlot), '0xabcdefabcdefabcdefabcdefabcdefabcdefabcd');
  assert.equal(decodeAbiAddress('0xabcdefabcdefabcdefabcdefabcdefabcdefabcd'), '0xabcdefabcdefabcdefabcdefabcdefabcdefabcd');
  assert.equal(extractAddressFromSlot('0x' + '0'.repeat(64)), null);
  // Adversarial huge ABI offset must return null safely without throwing
  assert.equal(decodeAbiString('0x' + 'ff'.repeat(32) + '00'.repeat(32)), null);
});

test('scanContract handles EOA, EIP-1167 + SELFDESTRUCT impl, and EIP-1822 UUPS ERC-20 via mock RPC', async () => {
  const eoaAddr = '0x1000000000000000000000000000000000000001';
  const cloneAddr = '0x2000000000000000000000000000000000000002';
  const destructImplAddr = '0x3000000000000000000000000000000000000003';
  const uupsAddr = '0x4000000000000000000000000000000000000004';
  const uupsImplAddr = '0x5000000000000000000000000000000000000005';
  const ownerAddr = '0x9999999999999999999999999999999999999999';

  const cloneCode = `0x363d3d373d3d3d363d73${destructImplAddr.slice(2)}5af43d82803e903d91602b57fd5bf3`;
  // Implementation with SELFDESTRUCT (0xff) and >100 bytes
  const destructImplCode = '0x' + '600050'.repeat(40) + 'ff00';
  // UUPS proxy with DELEGATECALL
  const uupsCode = '0x' + '600050'.repeat(40) + '5af400';
  const cleanImplCode = '0x' + '600050'.repeat(50) + '00';

  const { server, rpcUrl } = await startMockRpcServer((method, params) => {
    if (method === 'eth_getCode') {
      const a = params[0].toLowerCase();
      if (a === eoaAddr) return '0x';
      if (a === cloneAddr) return cloneCode;
      if (a === destructImplAddr) return destructImplCode;
      if (a === uupsAddr) return uupsCode;
      if (a === uupsImplAddr) return cleanImplCode;
      return '0x';
    }
    if (method === 'eth_getStorageAt') {
      const a = params[0].toLowerCase();
      const slot = params[1].toLowerCase();
      if (a === uupsAddr && slot === EIP1822_PROXIABLE_SLOT) {
        return '0x' + uupsImplAddr.slice(2).padStart(64, '0');
      }
      if (
        slot === EIP1967_IMPLEMENTATION_SLOT ||
        slot === EIP1967_ADMIN_SLOT ||
        slot === EIP1967_BEACON_SLOT ||
        slot === EIP1822_PROXIABLE_SLOT
      ) {
        return '0x' + '0'.repeat(64);
      }
      return '0x' + '0'.repeat(64);
    }
    if (method === 'eth_call') {
      const { to, data } = params[0];
      if (to.toLowerCase() === uupsAddr) {
        if (data === SELECTORS.name) return encodeAbiString('Test USD');
        if (data === SELECTORS.symbol) return encodeAbiString('tUSD');
        if (data === SELECTORS.decimals) return '0x' + (6).toString(16).padStart(64, '0');
        if (data === SELECTORS.totalSupply) return '0x' + (50_000_000n * 1_000_000n).toString(16).padStart(64, '0');
        if (data === SELECTORS.owner) return '0x' + ownerAddr.slice(2).padStart(64, '0');
      }
      return { __error: { code: -32000, message: 'execution reverted' } };
    }
    return '0x';
  });

  try {
    const eoaRes = await scanContract({ address: eoaAddr, chain: 'ethereum', rpcUrl });
    assert.equal(eoaRes.isContract, false);
    assert.equal(eoaRes.surfaceRiskScore, 0);
    assert.equal(eoaRes.riskLevel, 'info');

    const cloneRes = await scanContract({ address: cloneAddr, chain: 'base', rpcUrl });
    assert.equal(cloneRes.isContract, true);
    assert.equal(cloneRes.proxyType, 'EIP-1167');
    assert.equal(cloneRes.implementationAddress, destructImplAddr);
    assert.equal(cloneRes.hasDelegatecall, true);
    assert.equal(cloneRes.hasSelfdestruct, true, 'Must detect SELFDESTRUCT inside implementation');
    assert.ok(cloneRes.surfaceRiskScore >= 40);

    const uupsRes = await scanContract({ address: uupsAddr, chain: 'arbitrum', rpcUrl });
    assert.equal(uupsRes.isContract, true);
    assert.equal(uupsRes.proxyType, 'EIP-1822');
    assert.equal(uupsRes.implementationAddress, uupsImplAddr);
    assert.equal(uupsRes.ownerAddress, ownerAddr);
    assert.equal(uupsRes.erc20.isLikelyErc20, true);
    assert.equal(uupsRes.erc20.name, 'Test USD');
    assert.equal(uupsRes.erc20.symbol, 'tUSD');
    assert.equal(uupsRes.erc20.decimals, 6);
    assert.equal(uupsRes.erc20.totalSupplyFormatted, '50000000');
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('LIVE BSC Testnet integration + Apify Dataset output: scans cUSDCMock (0xbD875FBC6048461f703691793049Da082CeF9e78)', async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'apify-evm-test-'));
  try {
    const targetAddr = '0xbD875FBC6048461f703691793049Da082CeF9e78';
    const out = await runActor([
      '--chain',
      'bsc-testnet',
      '--targets',
      targetAddr,
      '--out',
      tmpDir,
      '--timeout',
      '12000',
    ]);

    assert.equal(out.results.length, 1);
    assert.equal(out.summary.scannedCount, 1);
    assert.equal(out.summary.contractsFound, 1);
    assert.equal(out.summary.ppeBilling.events['contract-scanned'].count, 1);
    assert.equal(out.summary.ppeBilling.estimatedTotalUsd, 0.004);

    const rec = out.results[0];
    assert.equal(rec.address, targetAddr.toLowerCase());
    assert.equal(rec.chain, 'bsc-testnet');
    assert.equal(rec.chainId, 97);
    assert.equal(rec.isContract, true);
    assert.ok(rec.bytecodeSize > 0, 'cUSDCMock must have non-zero bytecode');
    assert.equal(rec.proxyType, 'EIP-1967', 'cUSDCMock on BSC Testnet is an EIP-1967 proxy');
    assert.ok(rec.implementationAddress && /^0x[0-9a-f]{40}$/.test(rec.implementationAddress));
    assert.equal(rec.hasDelegatecall, true);
    assert.equal(rec.implementationAnalysis?.isContract, true);
    assert.ok(rec.surfaceRiskScore >= 20 && rec.surfaceRiskScore <= 100);

    // Validate Apify Dataset JSON files on disk
    const datasetDir = path.join(tmpDir, 'datasets', 'default');
    const files = (await readdir(datasetDir)).sort();
    assert.deepEqual(files, ['000000001.json']);
    const parsed = JSON.parse(await readFile(path.join(datasetDir, '000000001.json'), 'utf8'));
    assert.equal(parsed.address, targetAddr.toLowerCase());
    assert.equal(parsed.proxyType, 'EIP-1967');
    assert.equal(typeof parsed.surfaceRiskScore, 'number');

    const kvOutput = JSON.parse(
      await readFile(path.join(tmpDir, 'key_value_stores', 'default', 'OUTPUT.json'), 'utf8'),
    );
    assert.equal(kvOutput.scannedCount, 1);
    assert.equal(kvOutput.proxiesFound, 1);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});
