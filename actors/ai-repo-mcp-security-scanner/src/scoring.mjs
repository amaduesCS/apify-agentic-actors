/**
 * Explainable 0-100 Supply-Chain & MCP Hygiene Scoring Engine.
 *
 * Pillars (100 pts total):
 *  1. Secrets & Credential Hygiene     (30 pts)
 *  2. Supply-Chain & Script Pinning    (25 pts)
 *  3. MCP / Tool Execution Safety      (25 pts)
 *  4. Permission & Scope Least-Priv    (10 pts)
 *  5. Governance & Repo Trust Signals  (10 pts)
 */

function clamp(val, min, max) {
  return Math.max(min, Math.min(max, Math.round(val)));
}

function gradeFromScore(score) {
  if (score >= 95) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

function riskFromScore(score, hasRealCriticalSecret, hasPromptInjection) {
  if (hasRealCriticalSecret || hasPromptInjection || score < 55) return 'critical';
  if (score < 75) return 'high';
  if (score < 90) return 'moderate';
  return 'low';
}

export function scoreHygiene({ targetType, secretFindings, ruleFindings, governance }) {
  const realSecrets = secretFindings.filter((f) => f.category === 'exposed_secret' && !f.inTestOrExamplePath);
  const testSecrets = secretFindings.filter((f) => f.category === 'exposed_secret' && f.inTestOrExamplePath);
  const unpinnedFindings = ruleFindings.filter((f) => f.category === 'unpinned_script');
  const dangerousExecFindings = ruleFindings.filter((f) => f.category === 'dangerous_exec');
  const permissionFindings = ruleFindings.filter((f) => f.category === 'excessive_permissions');

  const checklist = [];

  // 1. Secrets & Credential Hygiene (30 pts)
  let secretsScore = 30;
  for (const s of realSecrets) {
    secretsScore -= s.severity === 'Critical' ? 20 : 12;
  }
  if (testSecrets.length > 0) {
    // Small hygiene nudge when test suites use realistic-looking secret patterns instead of obvious placeholders
    secretsScore -= Math.min(4, testSecrets.length * 2);
  }
  const committedEnv = governance?.committedEnvFiles || [];
  if (committedEnv.length > 0) {
    secretsScore -= 15;
    checklist.push({
      priority: 'critical',
      category: 'secrets',
      title: 'Remove committed .env file(s) and rotate credentials',
      action: `Delete ${committedEnv.join(', ')} from Git history, add .env to .gitignore, and rotate any exposed keys.`,
      files: committedEnv,
      scoreImpact: 15,
    });
  }
  if (realSecrets.length > 0) {
    checklist.push({
      priority: 'critical',
      category: 'secrets',
      title: `Rotate and remove ${realSecrets.length} exposed secret(s) from source files`,
      action: 'Move hardcoded credentials into environment variables / secret managers and scrub Git history.',
      files: [...new Set(realSecrets.map((f) => f.file))].slice(0, 8),
      scoreImpact: Math.min(30, realSecrets.length * 15),
    });
  } else if (testSecrets.length > 0) {
    checklist.push({
      priority: 'low',
      category: 'secrets',
      title: `Use obvious placeholders or inline ignore markers for ${testSecrets.length} synthetic test secret(s)`,
      action: 'Annotate intentional secret-detector unit test fixtures with `// secretshield-ignore` so automated scanners distinguish fixtures cleanly.',
      files: [...new Set(testSecrets.map((f) => f.file))].slice(0, 5),
      scoreImpact: Math.min(4, testSecrets.length * 2),
    });
  }
  secretsScore = clamp(secretsScore, 0, 30);

  // 2. Supply-Chain & Script Pinning (25 pts)
  let supplyChainScore = 25;
  const pipedShell = unpinnedFindings.filter((f) => f.ruleId === 'piped_remote_shell' && !f.inTestOrExamplePath);
  const riskyLifecycle = unpinnedFindings.filter((f) => f.ruleId === 'npm_risky_lifecycle_script');
  const otherUnpinned = unpinnedFindings.filter(
    (f) => f.ruleId !== 'piped_remote_shell' && f.ruleId !== 'npm_risky_lifecycle_script' && !f.inTestOrExamplePath,
  );

  supplyChainScore -= pipedShell.length * 12;
  supplyChainScore -= riskyLifecycle.length * 10;
  supplyChainScore -= Math.min(12, otherUnpinned.length * 4);

  const missingLockfile =
    targetType === 'github_repo' &&
    governance?.hasPackageJson &&
    governance?.externalDepCount > 0 &&
    !governance?.hasLockfile;
  if (missingLockfile) {
    supplyChainScore -= 3;
    checklist.push({
      priority: 'medium',
      category: 'supply_chain',
      title: 'Commit a lockfile (package-lock.json / pnpm-lock.yaml / yarn.lock)',
      action: 'Commit an integrity-verified lockfile so external npm dependencies resolve deterministically.',
      files: ['package.json'],
      scoreImpact: 3,
    });
  }
  if (pipedShell.length > 0) {
    checklist.push({
      priority: 'critical',
      category: 'supply_chain',
      title: 'Eliminate piped remote shell execution (curl/wget | sh)',
      action: 'Replace `curl | sh` installers with checksum-verified, version-pinned package installs.',
      files: [...new Set(pipedShell.map((f) => f.file))].slice(0, 6),
      scoreImpact: Math.min(20, pipedShell.length * 12),
    });
  }
  if (riskyLifecycle.length > 0) {
    checklist.push({
      priority: 'high',
      category: 'supply_chain',
      title: 'Audit npm install lifecycle scripts (preinstall/postinstall)',
      action: 'Remove shell/network commands from package.json install hooks.',
      files: [...new Set(riskyLifecycle.map((f) => f.file))].slice(0, 5),
      scoreImpact: 10,
    });
  }
  if (otherUnpinned.length > 0) {
    checklist.push({
      priority: 'medium',
      category: 'supply_chain',
      title: `Pin ${otherUnpinned.length} unpinned npx/Docker/GitHub Action/dependency reference(s)`,
      action: 'Pin explicit semver versions or commit SHAs across MCP server configs, Dockerfiles, and CI workflows.',
      files: [...new Set(otherUnpinned.map((f) => f.file))].slice(0, 6),
      scoreImpact: Math.min(12, otherUnpinned.length * 4),
    });
  }
  supplyChainScore = clamp(supplyChainScore, 0, 25);

  // 3. MCP / Tool Execution Safety (25 pts)
  let execSafetyScore = 25;
  const prodDangerousExec = dangerousExecFindings.filter((f) => !f.inTestOrExamplePath);
  const promptInjections = prodDangerousExec.filter((f) => f.ruleId === 'skill_prompt_injection_or_exfil');
  const otherDangerous = prodDangerousExec.filter((f) => f.ruleId !== 'skill_prompt_injection_or_exfil');

  execSafetyScore -= promptInjections.length * 18;
  execSafetyScore -= Math.min(20, otherDangerous.length * 8);

  if (promptInjections.length > 0) {
    checklist.push({
      priority: 'critical',
      category: 'execution_safety',
      title: 'Investigate & remove prompt-injection or credential-exfiltration instructions',
      action: 'Audit SKILL.md and MCP tool descriptions for untrusted instruction overrides or external secret exfiltration.',
      files: [...new Set(promptInjections.map((f) => f.file))].slice(0, 5),
      scoreImpact: 18,
    });
  }
  if (otherDangerous.length > 0) {
    checklist.push({
      priority: 'high',
      category: 'execution_safety',
      title: `Harden ${otherDangerous.length} dangerous eval/shell execution pattern(s)`,
      action: 'Avoid eval/new Function/shell:true/execSync; use parameterized execFile/spawn and strict input validation.',
      files: [...new Set(otherDangerous.map((f) => f.file))].slice(0, 6),
      scoreImpact: Math.min(20, otherDangerous.length * 8),
    });
  }
  execSafetyScore = clamp(execSafetyScore, 0, 25);

  // 4. Permission & Scope Least-Privilege (10 pts)
  let permissionsScore = 10;
  const prodPerms = permissionFindings.filter((f) => !f.inTestOrExamplePath);
  for (const p of prodPerms) {
    permissionsScore -= p.severity === 'High' ? 5 : 3;
  }
  if (prodPerms.length > 0) {
    checklist.push({
      priority: 'high',
      category: 'permissions',
      title: `Restrict ${prodPerms.length} excessive filesystem/OAuth/CI permission(s)`,
      action: 'Scope MCP filesystem roots to project directories, remove wildcard auto-approvals, and narrow OAuth/GitHub Actions scopes.',
      files: [...new Set(prodPerms.map((f) => f.file))].slice(0, 6),
      scoreImpact: Math.min(10, prodPerms.length * 4),
    });
  }
  permissionsScore = clamp(permissionsScore, 0, 10);

  // 5. Governance & Repo Trust Signals (10 pts)
  let governanceScore = 10;
  if (targetType === 'github_repo') {
    governanceScore = 0;
    if (governance?.hasLicense) governanceScore += 4;
    else {
      checklist.push({
        priority: 'medium',
        category: 'governance',
        title: 'Add an open-source LICENSE file',
        action: 'Include a standard SPDX LICENSE file (e.g., MIT or Apache-2.0) at repository root.',
        files: [],
        scoreImpact: 4,
      });
    }

    if (governance?.hasSecurityPolicy) governanceScore += 4;
    else {
      checklist.push({
        priority: 'medium',
        category: 'governance',
        title: 'Add a SECURITY.md vulnerability disclosure policy',
        action: 'Add SECURITY.md (or .github/SECURITY.md) specifying supported versions and private vulnerability reporting.',
        files: [],
        scoreImpact: 4,
      });
    }

    if (governance?.hasReadme) governanceScore += 1;
    if (governance?.hasGitignore) governanceScore += 1;
    else {
      checklist.push({
        priority: 'low',
        category: 'governance',
        title: 'Add a .gitignore excluding .env and local secret files',
        action: 'Create a .gitignore entry for .env, *.pem, and local credentials.',
        files: [],
        scoreImpact: 1,
      });
    }
  } else {
    // Direct file URL mode (single SKILL.md / mcp.json / package.json): neutral governance unless package.json lacks license
    governanceScore = 8;
    if (governance?.hasPackageJson && governance?.hasLicense) {
      governanceScore = 10;
    } else if (governance?.hasPackageJson && !governance?.hasLicense) {
      governanceScore = 6;
      checklist.push({
        priority: 'low',
        category: 'governance',
        title: 'Declare an explicit SPDX "license" field in package.json',
        action: 'Set `"license": "MIT"` (or appropriate SPDX identifier) in package.json.',
        files: ['package.json'],
        scoreImpact: 4,
      });
    }
  }
  governanceScore = clamp(governanceScore, 0, 10);

  const hygieneScore = clamp(
    secretsScore + supplyChainScore + execSafetyScore + permissionsScore + governanceScore,
    0,
    100,
  );

  const priorityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
  checklist.sort((a, b) => (priorityOrder[a.priority] ?? 9) - (priorityOrder[b.priority] ?? 9) || b.scoreImpact - a.scoreImpact);

  const hasRealCriticalSecret = realSecrets.some((s) => s.severity === 'Critical') || committedEnv.length > 0;
  const hasPromptInjection = promptInjections.length > 0;

  return {
    hygieneScore,
    grade: gradeFromScore(hygieneScore),
    riskLevel: riskFromScore(hygieneScore, hasRealCriticalSecret, hasPromptInjection),
    scoreBreakdown: {
      secretsHygiene: { score: secretsScore, max: 30 },
      supplyChainPinning: { score: supplyChainScore, max: 25 },
      executionSafety: { score: execSafetyScore, max: 25 },
      leastPrivilege: { score: permissionsScore, max: 10 },
      governanceTrust: { score: governanceScore, max: 10 },
    },
    remediationChecklist: checklist,
  };
}
