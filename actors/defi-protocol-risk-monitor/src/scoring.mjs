/**
 * Explainable 5-Pillar Institutional DeFi Protocol Risk Scoring Engine (0-100).
 *
 * Scale:
 *   0  (lowest risk  -> Grade A+)
 *   100 (highest risk -> Grade F)
 * Also emits `hygieneScore = 100 - protocolRiskScore` for dashboards expecting higher=safer.
 *
 * Pillars (100 risk points max):
 *   1. TVL Scale, Momentum & Longevity Risk      (max 28 pts)
 *   2. Multi-Chain Concentration Risk (HHI)      (max 15 pts)
 *   3. Historical Exploit & Hack Track Record    (max 30 pts)
 *   4. Security Audits & Governance Transparency (max 15 pts)
 *   5. On-Chain EVM Contract Surface Risk        (max 12 pts)
 */

function clamp(val, min, max) {
  return Math.max(min, Math.min(max, Math.round(val)));
}

export function gradeFromRiskScore(riskScore) {
  if (riskScore <= 12) return 'A+';
  if (riskScore <= 22) return 'A';
  if (riskScore <= 35) return 'B';
  if (riskScore <= 52) return 'C';
  if (riskScore <= 70) return 'D';
  return 'F';
}

export function riskLevelFromScore(riskScore) {
  if (riskScore <= 22) return 'low';
  if (riskScore <= 35) return 'moderate';
  if (riskScore <= 52) return 'elevated';
  if (riskScore <= 70) return 'high';
  return 'critical';
}

export function scoreProtocolRisk({ tvl, chainConcentration, hacks, audits, github = [], onChainContract = null }) {
  const riskFlags = [];
  const recommendations = [];

  const addFlag = (code, severity, points, pillar, message, recommendation = null) => {
    riskFlags.push({ code, severity, points, pillar, message });
    if (recommendation) recommendations.push(recommendation);
  };

  // Pillar 1: TVL Scale, Momentum & Longevity (max 28 pts)
  let tvlRisk = 0;
  const currentUsd = tvl?.currentUsd ?? 0;

  if (currentUsd < 1_000_000) {
    tvlRisk += 18;
    addFlag(
      'LOW_TVL_UNDER_1M',
      'high',
      18,
      'tvl_momentum',
      `Current TVL ($${Math.round(currentUsd).toLocaleString('en-US')}) is below $1M, signaling thin liquidity and elevated exit/depeg risk.`,
      'Apply strict position caps and verify real liquidity depth before allocating capital.',
    );
  } else if (currentUsd < 10_000_000) {
    tvlRisk += 11;
    addFlag(
      'MODEST_TVL_UNDER_10M',
      'medium',
      11,
      'tvl_momentum',
      `Current TVL ($${Math.round(currentUsd).toLocaleString('en-US')}) is under $10M.`,
      'Monitor TVL concentration among top wallets and liquidity providers.',
    );
  } else if (currentUsd < 100_000_000) {
    tvlRisk += 5;
    addFlag(
      'MID_CAP_TVL',
      'low',
      5,
      'tvl_momentum',
      `Current TVL ($${Math.round(currentUsd).toLocaleString('en-US')}) is in the $10M-$100M mid-cap bracket.`,
    );
  }

  if (typeof tvl?.change7dPct === 'number') {
    if (tvl.change7dPct <= -35) {
      tvlRisk += 12;
      addFlag(
        'SEVERE_7D_TVL_OUTFLOW',
        'critical',
        12,
        'tvl_momentum',
        `Severe 7-day TVL outflow of ${tvl.change7dPct}% (potential bank-run, exploit, or incentive cliff).`,
        'Investigate immediate withdrawal drivers, governance alerts, and oracle health before interacting.',
      );
    } else if (tvl.change7dPct <= -15) {
      tvlRisk += 6;
      addFlag(
        'SHARP_7D_TVL_OUTFLOW',
        'medium',
        6,
        'tvl_momentum',
        `Sharp 7-day TVL decline of ${tvl.change7dPct}%.`,
        'Check recent governance votes, yield shifts, or market-wide deleveraging.',
      );
    }
  }

  if (typeof tvl?.change30dPct === 'number') {
    if (tvl.change30dPct <= -50) {
      tvlRisk += 10;
      addFlag(
        'SEVERE_30D_TVL_CONTRACTION',
        'high',
        10,
        'tvl_momentum',
        `Severe 30-day TVL contraction of ${tvl.change30dPct}%.`,
        'Verify protocol solvency and check whether liquidity is migrating to a newer version.',
      );
    } else if (tvl.change30dPct <= -25) {
      tvlRisk += 5;
      addFlag(
        'MODERATE_30D_TVL_CONTRACTION',
        'medium',
        5,
        'tvl_momentum',
        `Notable 30-day TVL decline of ${tvl.change30dPct}%.`,
      );
    }
  }

  if (typeof tvl?.drawdownFromPeakPct === 'number' && tvl.drawdownFromPeakPct <= -85 && currentUsd < 500_000_000) {
    tvlRisk += 4;
    addFlag(
      'DEEP_PEAK_DRAWDOWN',
      'low',
      4,
      'tvl_momentum',
      `TVL is down ${tvl.drawdownFromPeakPct}% from all-time peak (${tvl.peakUsd?.toLocaleString('en-US')} USD).`,
    );
  }

  if (typeof tvl?.historyDays === 'number' && tvl.historyDays > 0 && tvl.historyDays < 90) {
    tvlRisk += 6;
    addFlag(
      'YOUNG_PROTOCOL_UNDER_90D',
      'medium',
      6,
      'tvl_momentum',
      `Limited Lindy track record: only ${tvl.historyDays} days of TVL history on DeFiLlama.`,
      'Treat protocols younger than 90 days as battle-untested and limit treasury exposure.',
    );
  }

  tvlRisk = clamp(tvlRisk, 0, 28);

  // Pillar 2: Multi-Chain Concentration Risk / HHI (max 15 pts)
  let concentrationRisk = 0;
  const hhi = chainConcentration?.hhi ?? 0;
  const dominantChain = chainConcentration?.dominantChain || null;
  const isEthereumDominant = String(dominantChain || '').toLowerCase() === 'ethereum';

  if (hhi >= 8500) {
    const pts = isEthereumDominant ? 8 : 12;
    concentrationRisk += pts;
    addFlag(
      'EXTREME_SINGLE_CHAIN_CONCENTRATION',
      isEthereumDominant ? 'low' : 'medium',
      pts,
      'chain_concentration',
      `Single-chain TVL dominance (HHI ${hhi}/10000; ${chainConcentration.dominantChainSharePct}% on ${dominantChain}).`,
      isEthereumDominant
        ? 'Monitor Ethereum gas congestion and liquidation latency during volatility spikes.'
        : `Evaluate L2 sequencer, bridge, and underlying ${dominantChain} liveness dependencies.`,
    );
  } else if (hhi >= 5000) {
    const pts = isEthereumDominant ? 5 : 7;
    concentrationRisk += pts;
    addFlag(
      'HIGH_CHAIN_CONCENTRATION',
      'low',
      pts,
      'chain_concentration',
      `High multi-chain TVL concentration (HHI ${hhi}/10000; ${chainConcentration.dominantChainSharePct}% on ${dominantChain}).`,
    );
  } else if (hhi >= 2500) {
    concentrationRisk += 3;
    addFlag(
      'MODERATE_CHAIN_CONCENTRATION',
      'info',
      3,
      'chain_concentration',
      `Moderately concentrated multi-chain footprint (HHI ${hhi}/10000 across ${chainConcentration.activeChainCount} chains).`,
    );
  }

  concentrationRisk = clamp(concentrationRisk, 0, 15);

  // Pillar 3: Historical Exploit & Hack Track Record (max 30 pts)
  let hackRisk = 0;
  const hackCount = hacks?.count ?? 0;
  const netUnrecoveredUsd = hacks?.netUnrecoveredUsd ?? 0;
  const daysSinceLastHack = hacks?.daysSinceLastHack ?? null;

  if (hackCount > 0) {
    const basePts = Math.min(12, hackCount * 4);
    hackRisk += basePts;

    if (netUnrecoveredUsd >= 50_000_000) {
      hackRisk += 16;
      addFlag(
        'MAJOR_UNRECOVERED_EXPLOIT',
        'critical',
        basePts + 16,
        'exploit_history',
        `${hackCount} historical exploit(s) with $${Math.round(netUnrecoveredUsd).toLocaleString('en-US')} net unrecovered loss.`,
        'Review post-mortems, bug bounty coverage, and architectural remediation before custody or integration.',
      );
    } else if (netUnrecoveredUsd >= 5_000_000) {
      hackRisk += 10;
      addFlag(
        'SIGNIFICANT_UNRECOVERED_EXPLOIT',
        'high',
        basePts + 10,
        'exploit_history',
        `${hackCount} historical exploit(s) with $${Math.round(netUnrecoveredUsd).toLocaleString('en-US')} net unrecovered loss.`,
        'Verify all vulnerable legacy contracts are deprecated and audited post-incident.',
      );
    } else if (netUnrecoveredUsd >= 500_000) {
      hackRisk += 5;
      addFlag(
        'MODERATE_UNRECOVERED_EXPLOIT',
        'medium',
        basePts + 5,
        'exploit_history',
        `${hackCount} historical incident(s) with $${Math.round(netUnrecoveredUsd).toLocaleString('en-US')} net unrecovered loss.`,
        'Inspect incident post-mortem and verify whether current protocol version was affected.',
      );
    } else {
      hackRisk += 2;
      addFlag(
        'HISTORICAL_INCIDENT_RECOVERED',
        'low',
        basePts + 2,
        'exploit_history',
        `${hackCount} historical incident(s) recorded ($${Math.round(hacks.totalExploitUsd).toLocaleString('en-US')} gross; largely recovered or small legacy impact).`,
      );
    }

    if (daysSinceLastHack !== null && daysSinceLastHack <= 180) {
      hackRisk += 6;
      addFlag(
        'RECENT_EXPLOIT_UNDER_180D',
        'high',
        6,
        'exploit_history',
        `Most recent recorded security incident occurred ${daysSinceLastHack} days ago (${hacks.mostRecentHackDate}).`,
        'Confirm post-incident patch deployment, audit sign-off, and insurance/bad-debt resolution.',
      );
    } else if (daysSinceLastHack !== null && daysSinceLastHack <= 365) {
      hackRisk += 3;
      addFlag(
        'EXPLOIT_WITHIN_1Y',
        'medium',
        3,
        'exploit_history',
        `A recorded security incident occurred within the past year (${daysSinceLastHack} days ago).`,
      );
    }
  }

  hackRisk = clamp(hackRisk, 0, 30);

  // Pillar 4: Security Audits & Governance Transparency (max 15 pts)
  let auditGovernanceRisk = 0;
  if (audits?.status === 'unaudited') {
    auditGovernanceRisk += 12;
    addFlag(
      'NO_PUBLISHED_AUDITS',
      'high',
      12,
      'audits_governance',
      'Protocol is marked unaudited with zero published audit links on DeFiLlama.',
      'Require independent smart-contract security audit reports before approving treasury/institutional use.',
    );
  } else if (audits?.status === 'unknown') {
    auditGovernanceRisk += 5;
    addFlag(
      'AUDIT_METADATA_UNVERIFIED',
      'medium',
      5,
      'audits_governance',
      'Audit metadata could not be confirmed automatically via DeFiLlama.',
      'Manually verify current version security audits and active Immunefi/bug bounty program.',
    );
  }

  if (!Array.isArray(github) || github.length === 0) {
    auditGovernanceRisk += 3;
    addFlag(
      'NO_PUBLIC_GITHUB_LISTED',
      'low',
      3,
      'audits_governance',
      'No public GitHub organization or repository listed in DeFiLlama metadata.',
      'Confirm on-chain bytecode source verification on Etherscan / Sourcify.',
    );
  }

  auditGovernanceRisk = clamp(auditGovernanceRisk, 0, 15);

  // Pillar 5: On-Chain EVM Contract Surface Risk (max 12 pts)
  let onChainRisk = 0;
  if (onChainContract && onChainContract.checked && onChainContract.status === 'ok' && onChainContract.isContract) {
    if (onChainContract.hasSelfdestruct) {
      onChainRisk += 10;
      addFlag(
        'ONCHAIN_SELFDESTRUCT_OPCODE',
        'critical',
        10,
        'onchain_contract',
        `Executable SELFDESTRUCT (0xff) detected in on-chain contract ${onChainContract.address} (${onChainContract.chain}).`,
        'Audit SELFDESTRUCT permissions and verify immutable custody safeguards.',
      );
    }
    if (onChainContract.isUpgradeable) {
      onChainRisk += 4;
      addFlag(
        'ONCHAIN_UPGRADEABLE_PROXY',
        'medium',
        4,
        'onchain_contract',
        `Upgradeable proxy (${onChainContract.proxyType}) detected at ${onChainContract.address} -> impl ${onChainContract.implementationAddress || 'unknown'}.`,
        'Verify proxy admin / upgradeability is governed by a timelocked DAO or multisig.',
      );
    }
    if (onChainContract.proxyAdminAddress || onChainContract.ownerAddress) {
      onChainRisk += 3;
      const authority = onChainContract.proxyAdminAddress || onChainContract.ownerAddress;
      addFlag(
        'ONCHAIN_PRIVILEGED_ADMIN_OR_OWNER',
        'low',
        3,
        'onchain_contract',
        `Active privileged ${onChainContract.proxyAdminAddress ? 'proxyAdmin' : 'owner()'} detected (${authority}) on ${onChainContract.chain}.`,
        'Verify whether admin/owner address is a timelocked multisig rather than a single EOA.',
      );
    }
    if (onChainContract.hasNonStandardDelegatecall) {
      onChainRisk += 5;
      addFlag(
        'ONCHAIN_NONSTANDARD_DELEGATECALL',
        'high',
        5,
        'onchain_contract',
        `Non-standard DELEGATECALL (0xf4) detected in contract/implementation bytecode at ${onChainContract.address}.`,
      );
    }
  }

  onChainRisk = clamp(onChainRisk, 0, 12);

  const protocolRiskScore = clamp(
    tvlRisk + concentrationRisk + hackRisk + auditGovernanceRisk + onChainRisk,
    0,
    100,
  );
  const hygieneScore = 100 - protocolRiskScore;

  const sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  riskFlags.sort((a, b) => (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9) || b.points - a.points);

  return {
    protocolRiskScore,
    hygieneScore,
    scoreScale: '0 (lowest risk, A+) to 100 (highest risk, F)',
    grade: gradeFromRiskScore(protocolRiskScore),
    riskLevel: riskLevelFromScore(protocolRiskScore),
    scoreBreakdown: {
      tvlMomentumRisk: { points: tvlRisk, max: 28 },
      chainConcentrationRisk: { points: concentrationRisk, max: 15 },
      exploitHistoryRisk: { points: hackRisk, max: 30 },
      auditsGovernanceRisk: { points: auditGovernanceRisk, max: 15 },
      onChainContractRisk: { points: onChainRisk, max: 12 },
    },
    riskFlags,
    recommendations: [...new Set(recommendations)],
  };
}
