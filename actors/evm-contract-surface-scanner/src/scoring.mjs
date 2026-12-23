/**
 * Objective, transparent Defensive Surface Risk Scoring (0-100) for EVM contracts.
 * Higher score = larger upgradeability / privileged-control / destructive opcode surface area requiring due diligence.
 */
export function scoreContractSurface(scan) {
  if (!scan.isContract) {
    return {
      surfaceRiskScore: 0,
      riskLevel: 'info',
      riskFactors: [
        {
          code: 'EOA_NO_BYTECODE',
          severity: 'info',
          points: 0,
          message: 'Address has no deployed bytecode (EOA or self-destructed / undeployed address).',
        },
      ],
      recommendations: [
        'Verify the target address and chain ID if you expected a smart contract at this address.',
      ],
    };
  }

  const riskFactors = [];
  const recommendations = [];
  let score = 0;

  const addFactor = (code, severity, points, message, rec = null) => {
    score += points;
    riskFactors.push({ code, severity, points, message });
    if (rec) recommendations.push(rec);
  };

  // 1. Destructive opcode surface (proxy OR implementation)
  if (scan.hasSelfdestruct) {
    addFactor(
      'SELFDESTRUCT_OPCODE',
      'critical',
      35,
      'Executable SELFDESTRUCT (0xff) opcode detected in contract or implementation bytecode.',
      'Audit access controls guarding SELFDESTRUCT and verify post-EIP-6780 lifecycle impact before custody or integration.',
    );
  }

  if (scan.hasCallcode) {
    addFactor(
      'CALLCODE_OPCODE',
      'high',
      15,
      'Legacy CALLCODE (0xf2) opcode detected in bytecode.',
      'Review legacy external call logic for context-preservation vulnerabilities.',
    );
  }

  // 2. Proxy & upgradeability surface
  if (scan.proxyType === 'EIP-1967' || scan.proxyType === 'EIP-1822' || scan.proxyType === 'EIP-1967-Beacon') {
    addFactor(
      'UPGRADEABLE_PROXY',
      'medium',
      20,
      `Upgradeable proxy pattern (${scan.proxyType}) detected; contract logic can change without changing address.`,
      'Verify that the proxy admin / upgrade authority is a timelocked multisig or immutable governance contract.',
    );
  } else if (scan.proxyType === 'EIP-1167' || scan.proxyType === 'EIP-1167-Compact') {
    addFactor(
      'MINIMAL_PROXY_CLONE',
      'low',
      5,
      `Immutable EIP-1167 minimal proxy clone pointing to ${scan.implementationAddress}.`,
      'Inspect the underlying implementation contract bytecode and source verification.',
    );
  }

  // 3. Privileged admin / owner control surface
  if (scan.proxyAdminAddress) {
    addFactor(
      'ACTIVE_PROXY_ADMIN',
      'medium',
      15,
      `Non-zero EIP-1967 proxy admin detected (${scan.proxyAdminAddress}).`,
      'Confirm whether proxyAdminAddress is a ProxyAdmin owned by a multisig + timelock rather than a single EOA.',
    );
  } else if (scan.ownerAddress) {
    addFactor(
      'ACTIVE_OWNER',
      'medium',
      12,
      `Non-zero owner() detected (${scan.ownerAddress}).`,
      'Inspect privileged onlyOwner functions (mint, pause, blacklist, fee changes, upgradeTo) and confirm multisig ownership.',
    );
  }

  // 4. DELEGATECALL surface
  if (scan.hasDelegatecall) {
    const isExpectedProxyDelegatecall = scan.proxyType !== 'None' && !scan.implementationAnalysis?.hasDelegatecall;
    if (isExpectedProxyDelegatecall) {
      addFactor(
        'PROXY_DELEGATECALL',
        'info',
        5,
        'DELEGATECALL (0xf4) present in recognized proxy forwarding contract.',
      );
    } else {
      addFactor(
        'NON_STANDARD_DELEGATECALL',
        'high',
        20,
        'DELEGATECALL (0xf4) detected outside a standard proxy wrapper or inside the implementation bytecode.',
        'Manually review all delegatecall targets to ensure user-supplied addresses cannot hijack contract storage.',
      );
    }
  }

  // 5. Additional compliance signals
  if (scan.hasTxOrigin) {
    addFactor(
      'TX_ORIGIN_OPCODE',
      'low',
      5,
      'ORIGIN (tx.origin, 0x32) opcode detected in bytecode.',
      'Ensure tx.origin is not used for authorization checks.',
    );
  }

  if (scan.hasCreate2 && scan.hasSelfdestruct) {
    addFactor(
      'METAMORPHIC_SURFACE',
      'high',
      10,
      'Both CREATE2 (0xf5) and SELFDESTRUCT (0xff) detected (potential metamorphic redeploy surface on pre-Cancun or same-tx flows).',
      'Verify deployment factory and initialization invariants.',
    );
  }

  if (scan.bytecodeSize > 0 && scan.bytecodeSize < 100 && !scan.proxyType.startsWith('EIP-1167')) {
    addFactor(
      'MINIMAL_CUSTOM_BYTECODE',
      'low',
      5,
      `Unusually compact contract bytecode (${scan.bytecodeSize} bytes); may be a custom stub or unverified forwarder.`,
    );
  }

  const surfaceRiskScore = Math.max(0, Math.min(100, score));
  const riskLevel =
    surfaceRiskScore >= 75
      ? 'critical'
      : surfaceRiskScore >= 50
        ? 'high'
        : surfaceRiskScore >= 25
          ? 'medium'
          : 'low';

  return {
    surfaceRiskScore,
    riskLevel,
    riskFactors,
    recommendations: [...new Set(recommendations)],
  };
}
