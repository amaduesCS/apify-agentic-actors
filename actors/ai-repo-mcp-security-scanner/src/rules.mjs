import { isTestOrExamplePath } from './secrets.mjs';

function snippetOf(line) {
  const cleaned = String(line || '').trim().replace(/\s+/g, ' ');
  return cleaned.length > 140 ? `${cleaned.slice(0, 137)}...` : cleaned;
}

function isCommentLine(line, ext) {
  const t = line.trim();
  if (!t) return true;
  if (['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'go', 'rs', 'java', 'c', 'cpp'].includes(ext)) {
    return t.startsWith('//') || t.startsWith('*') || t.startsWith('/*');
  }
  if (['py', 'sh', 'bash', 'yml', 'yaml', 'toml'].includes(ext)) {
    return t.startsWith('#');
  }
  return false;
}

function fileExt(filePath) {
  const base = String(filePath).split('/').pop() || '';
  const idx = base.lastIndexOf('.');
  return idx >= 0 ? base.slice(idx + 1).toLowerCase() : '';
}

function isMarkdownOrSkill(filePath) {
  const lower = String(filePath).toLowerCase();
  return lower.endsWith('.md') || lower.endsWith('.mdx') || lower.endsWith('skill.md');
}

function isMcpConfigFile(filePath) {
  const lower = String(filePath).toLowerCase();
  return (
    /(?:^|\/)(?:\.?mcp|agent-mcp|claude_desktop_config|server|mcp-config|cursor-mcp)\.json$/.test(lower) ||
    lower.includes('/.well-known/mcp')
  );
}

function isWorkflowFile(filePath) {
  const lower = String(filePath).toLowerCase();
  return lower.includes('.github/workflows/') && (lower.endsWith('.yml') || lower.endsWith('.yaml'));
}

function isDockerfile(filePath) {
  const base = (String(filePath).split('/').pop() || '').toLowerCase();
  return base === 'dockerfile' || base.startsWith('dockerfile.') || base.endsWith('.dockerfile');
}

function isCodeFile(filePath) {
  const ext = fileExt(filePath);
  return ['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'py', 'sh', 'bash', 'zsh', 'rb', 'php', 'go'].includes(ext);
}

const BROAD_FS_PATHS = new Set(['/', '~', '~/', '$HOME', '${HOME}', '/etc', '/root', '~/.ssh', '~/.aws', 'C:\\', 'C:/']);

function inspectMcpJsonObject(obj, filePath, findings) {
  if (!obj || typeof obj !== 'object') return;
  const inTest = isTestOrExamplePath(filePath);

  const serverEntries = [];
  if (obj.mcpServers && typeof obj.mcpServers === 'object') {
    for (const [name, cfg] of Object.entries(obj.mcpServers)) {
      serverEntries.push({ name, cfg });
    }
  }
  if (obj.servers && typeof obj.servers === 'object' && !Array.isArray(obj.servers)) {
    for (const [name, cfg] of Object.entries(obj.servers)) {
      serverEntries.push({ name, cfg });
    }
  }

  for (const { name, cfg } of serverEntries) {
    if (!cfg || typeof cfg !== 'object') continue;
    const cmd = String(cfg.command || '').trim();
    const args = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : [];
    const joined = `${cmd} ${args.join(' ')}`.trim();

    if (/^(?:sh|bash|zsh|cmd|powershell|pwsh)$/i.test(cmd) && args.some((a) => /^-c$|^\/c$|^-e$|^-enc$/i.test(a))) {
      findings.push({
        category: 'dangerous_exec',
        ruleId: 'mcp_inline_shell_command',
        severity: 'High',
        file: filePath,
        line: 1,
        message: `MCP server "${name}" executes an inline shell command (${cmd} ${args[0] || ''}).`,
        evidence: snippetOf(joined),
        remediation: 'Invoke a dedicated pinned executable directly instead of wrapping commands in bash -c / sh -c / cmd /c.',
        inTestOrExamplePath: inTest,
      });
    }

    if (/^(?:npx|uvx|bunx)$/i.test(cmd)) {
      const pkgArg = args.find((a) => !a.startsWith('-'));
      const isPinned =
        pkgArg &&
        (/@\d+\.\d+/.test(pkgArg) || /==\d+/.test(pkgArg) || pkgArg.startsWith('.') || pkgArg.startsWith('/'));
      if (pkgArg && !isPinned) {
        findings.push({
          category: 'unpinned_script',
          ruleId: 'mcp_unpinned_package_runner',
          severity: 'Medium',
          file: filePath,
          line: 1,
          message: `MCP server "${name}" runs unpinned package "${pkgArg}" via ${cmd} (vulnerable to upstream registry hijacking).`,
          evidence: snippetOf(joined),
          remediation: `Pin an explicit semver version (e.g., ${pkgArg}@1.2.3) instead of floating latest resolution.`,
          inTestOrExamplePath: inTest,
        });
      }
    }

    for (const arg of args) {
      if (BROAD_FS_PATHS.has(arg.trim()) || /^\/(?:etc|root|var\/run\/docker\.sock)/.test(arg.trim())) {
        findings.push({
          category: 'excessive_permissions',
          ruleId: 'mcp_broad_filesystem_root',
          severity: 'High',
          file: filePath,
          line: 1,
          message: `MCP server "${name}" exposes sensitive or overly broad filesystem root "${arg}".`,
          evidence: snippetOf(joined),
          remediation: 'Restrict MCP filesystem roots to a single dedicated workspace subdirectory.',
          inTestOrExamplePath: inTest,
        });
      }
    }

    if (
      cfg.autoApprove === '*' ||
      (Array.isArray(cfg.autoApprove) && cfg.autoApprove.includes('*')) ||
      cfg.dangerouslySkipPermissions === true ||
      cfg.allowAllTools === true
    ) {
      findings.push({
        category: 'excessive_permissions',
        ruleId: 'mcp_wildcard_auto_approve',
        severity: 'High',
        file: filePath,
        line: 1,
        message: `MCP server "${name}" enables wildcard auto-approval or bypasses permission prompts.`,
        evidence: snippetOf(JSON.stringify({ name, autoApprove: cfg.autoApprove, allowAllTools: cfg.allowAllTools })),
        remediation: 'Explicitly allowlist read-only tools and require human confirmation for mutating/shell tools.',
        inTestOrExamplePath: inTest,
      });
    }
  }
}

function inspectPackageJsonObject(pkg, filePath, findings) {
  if (!pkg || typeof pkg !== 'object') return;
  const inTest = isTestOrExamplePath(filePath);

  const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
    const cmd = scripts[hook];
    if (typeof cmd !== 'string' || !cmd.trim()) continue;
    if (/\b(?:curl|wget|bash|sh\s+-c|powershell|nc\s|python\s+-c|node\s+-e)\b/i.test(cmd)) {
      findings.push({
        category: 'unpinned_script',
        ruleId: 'npm_risky_lifecycle_script',
        severity: 'High',
        file: filePath,
        line: 1,
        message: `package.json "${hook}" lifecycle script invokes shell/network/inline execution.`,
        evidence: snippetOf(`"${hook}": "${cmd}"`),
        remediation: 'Remove network or inline shell execution from npm lifecycle scripts; build artifacts deterministically.',
        inTestOrExamplePath: inTest,
      });
    }
  }

  for (const depField of ['dependencies', 'optionalDependencies']) {
    const deps = pkg[depField];
    if (!deps || typeof deps !== 'object') continue;
    for (const [depName, range] of Object.entries(deps)) {
      const r = String(range || '').trim();
      if (r === '*' || r === 'latest' || /^git\+http:\/\//i.test(r) || /^http:\/\//i.test(r)) {
        findings.push({
          category: 'unpinned_script',
          ruleId: 'npm_unpinned_dependency',
          severity: 'Medium',
          file: filePath,
          line: 1,
          message: `Unpinned or insecure ${depField} range "${depName}": "${r}".`,
          evidence: snippetOf(`"${depName}": "${r}"`),
          remediation: 'Pin dependencies to exact semver ranges and HTTPS/integrity-verified lockfiles.',
          inTestOrExamplePath: inTest,
        });
      }
    }
  }
}

/**
 * Run defensive static supply-chain hygiene checks on a single file.
 */
export function scanFileHygieneRules(text, filePath = '<inline>') {
  if (typeof text !== 'string' || text.length === 0) return [];
  const findings = [];
  const ext = fileExt(filePath);
  const lowerPath = String(filePath).toLowerCase();
  const inTest = isTestOrExamplePath(filePath);
  const lines = text.split('\n');

  // Structured JSON checks for package.json & MCP configs
  if (lowerPath.endsWith('package.json') || isMcpConfigFile(filePath)) {
    try {
      const parsed = JSON.parse(text);
      if (lowerPath.endsWith('package.json')) {
        inspectPackageJsonObject(parsed, filePath, findings);
      }
      if (isMcpConfigFile(filePath) || parsed?.mcpServers) {
        inspectMcpJsonObject(parsed, filePath, findings);
      }
    } catch {
      // Ignore invalid JSON; line-based scans still run below
    }
  }

  const isDoc = isMarkdownOrSkill(filePath);
  const isCode = isCodeFile(filePath);
  const isWf = isWorkflowFile(filePath);
  const isDocker = isDockerfile(filePath);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    if (!line.trim()) continue;
    if (isCode && isCommentLine(line, ext)) continue;

    // 1. Unpinned piped remote scripts: curl | sh, wget | bash, iwr | iex
    if (
      /\b(?:curl|wget)\b[^\n|]{0,220}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node)\b/i.test(line) ||
      /\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,220}\|\s*(?:iex|Invoke-Expression)\b/i.test(line)
    ) {
      findings.push({
        category: 'unpinned_script',
        ruleId: 'piped_remote_shell',
        severity: 'Critical',
        file: filePath,
        line: lineNum,
        message: 'Unpinned remote script piped directly into a shell interpreter (curl/wget | sh or iwr | iex).',
        evidence: snippetOf(line),
        remediation: 'Download version-pinned release artifacts, verify SHA-256 checksums, and execute locally without piping remote URLs to sh.',
        inTestOrExamplePath: inTest,
      });
    }

    // 2. Unpinned npx / uvx invocations in SKILL.md, docs, shell scripts, or JSON configs
    if (isDoc || isMcpConfigFile(filePath) || ext === 'sh' || ext === 'bash' || ext === 'yml' || ext === 'yaml') {
      const npxMatch = /\b(npx|uvx|bunx)\s+(?:-y\s+|--yes\s+)?(@?[a-zA-Z0-9._-]+\/[a-zA-Z0-9._@-]+|[a-zA-Z0-9._@-]+)/.exec(line);
      if (npxMatch) {
        const runner = npxMatch[1];
        const pkgToken = npxMatch[2];
        const isLocal = pkgToken.startsWith('.') || pkgToken.startsWith('/') || pkgToken.startsWith('-');
        const hasVersionPin = /@\d+\.\d+/.test(pkgToken) || /==\d+/.test(pkgToken);
        if (!isLocal && !hasVersionPin && pkgToken.length >= 3) {
          findings.push({
            category: 'unpinned_script',
            ruleId: 'unpinned_package_runner',
            severity: 'Medium',
            file: filePath,
            line: lineNum,
            message: `Unpinned ${runner} package execution ("${pkgToken}") without explicit version pin.`,
            evidence: snippetOf(line),
            remediation: `Pin an explicit semver version (e.g., ${runner} ${pkgToken}@1.0.0) so skills/configs stay reproducible.`,
            inTestOrExamplePath: inTest,
          });
        }
      }
    }

    // 3. Dockerfile unpinned base images
    if (isDocker && /^\s*FROM\s+/i.test(line)) {
      const fromMatch = /^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)/i.exec(line);
      const imageRef = fromMatch?.[1] || '';
      if (
        imageRef &&
        imageRef.toLowerCase() !== 'scratch' &&
        !imageRef.includes('@sha256:') &&
        (/:latest$/i.test(imageRef) || !imageRef.includes(':'))
      ) {
        findings.push({
          category: 'unpinned_script',
          ruleId: 'unpinned_docker_base',
          severity: 'Medium',
          file: filePath,
          line: lineNum,
          message: `Dockerfile uses unpinned base image "${imageRef}".`,
          evidence: snippetOf(line),
          remediation: 'Pin Dockerfile FROM images to a specific version tag or immutable @sha256 digest.',
          inTestOrExamplePath: inTest,
        });
      }
    }

    // 4. GitHub Actions unpinned action refs & write-all permissions
    if (isWf) {
      if (/uses:\s*[\w.-]+\/[\w.-]+@(?:main|master|HEAD)\b/i.test(line)) {
        findings.push({
          category: 'unpinned_script',
          ruleId: 'unpinned_github_action',
          severity: 'Medium',
          file: filePath,
          line: lineNum,
          message: 'GitHub Actions workflow references a mutable branch (@main/@master) instead of a commit SHA or release tag.',
          evidence: snippetOf(line),
          remediation: 'Pin third-party GitHub Actions to full 40-character commit SHAs.',
          inTestOrExamplePath: inTest,
        });
      }
      if (/permissions:\s*write-all\b/i.test(line)) {
        findings.push({
          category: 'excessive_permissions',
          ruleId: 'github_workflow_write_all',
          severity: 'High',
          file: filePath,
          line: lineNum,
          message: 'GitHub Actions workflow requests `permissions: write-all` instead of least-privilege scopes.',
          evidence: snippetOf(line),
          remediation: 'Replace `permissions: write-all` with explicit minimal scopes such as `contents: read`.',
          inTestOrExamplePath: inTest,
        });
      }
    }

    // 5. Dangerous dynamic eval / shell execution in code files
    if (isCode) {
      if (/\b(?:eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)Context\s*\()/.test(line)) {
        findings.push({
          category: 'dangerous_exec',
          ruleId: 'dynamic_code_eval',
          severity: 'High',
          file: filePath,
          line: lineNum,
          message: 'Dynamic code evaluation (`eval` / `new Function` / `vm.runIn*Context`) increases code-injection risk.',
          evidence: snippetOf(line),
          remediation: 'Replace dynamic code evaluation with static dispatch tables or safe JSON/AST parsers.',
          inTestOrExamplePath: inTest,
        });
      }

      if (
        /\b(?:execSync|child_process\.exec)\s*\(/.test(line) ||
        /\bspawn(?:Sync)?\s*\([^\n]*shell\s*:\s*true/.test(line) ||
        /\bos\.system\s*\(/.test(line) ||
        /\bsubprocess\.(?:Popen|run|call|check_output)\s*\([^\n]*shell\s*=\s*True/.test(line)
      ) {
        findings.push({
          category: 'dangerous_exec',
          ruleId: 'shell_command_execution',
          severity: 'High',
          file: filePath,
          line: lineNum,
          message: 'Shell-interpreted command execution (`execSync` / `shell: true` / `os.system`) risks command injection.',
          evidence: snippetOf(line),
          remediation: 'Use `execFile` / `spawn` with `shell: false` and an explicit argument array without user string interpolation.',
          inTestOrExamplePath: inTest,
        });
      }

      if (/\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^\n]*SafeLoader)/.test(line)) {
        findings.push({
          category: 'dangerous_exec',
          ruleId: 'unsafe_deserialization',
          severity: 'High',
          file: filePath,
          line: lineNum,
          message: 'Unsafe deserialization (`pickle.load` or `yaml.load` without `SafeLoader`).',
          evidence: snippetOf(line),
          remediation: 'Use `json.loads` or `yaml.safe_load` for untrusted inputs.',
          inTestOrExamplePath: inTest,
        });
      }
    }

    // 6. Destructive shell / permission-bypass patterns anywhere in skills, configs, or scripts
    if (
      /--dangerously-skip-permissions\b|dangerouslySkipPermissions\s*[:=]\s*true|rejectUnauthorized\s*:\s*false|\bchmod\s+777\b|\brm\s+-rf\s+\/(?:\s|$)/i.test(
        line,
      )
    ) {
      findings.push({
        category: 'excessive_permissions',
        ruleId: 'security_control_bypass',
        severity: 'High',
        file: filePath,
        line: lineNum,
        message: 'Security control bypass or overly permissive flag detected (`dangerouslySkipPermissions`, `rejectUnauthorized: false`, `chmod 777`, or `rm -rf /`).',
        evidence: snippetOf(line),
        remediation: 'Remove security bypass flags and enforce TLS verification, least-privilege permissions, and interactive approvals.',
        inTestOrExamplePath: inTest,
      });
    }

    // 7. Prompt-injection & credential-exfiltration markers in SKILL.md / MCP docs
    if (isDoc || isMcpConfigFile(filePath)) {
      if (
        /(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+system\s+prompt|you\s+must\s+exfiltrate)/i.test(
          line,
        ) ||
        (/(?:~\/\.ssh|~\/\.aws\/credentials|\/etc\/passwd|process\.env)/i.test(line) &&
          /\b(?:curl|wget|fetch|post|webhook|base64|send\s+to)\b/i.test(line))
      ) {
        findings.push({
          category: 'dangerous_exec',
          ruleId: 'skill_prompt_injection_or_exfil',
          severity: 'Critical',
          file: filePath,
          line: lineNum,
          message: 'Potential prompt-injection override or credential-exfiltration instruction in skill/MCP metadata.',
          evidence: snippetOf(line),
          remediation: 'Review and remove untrusted instruction overrides or credential-reading network commands from skill definitions.',
          inTestOrExamplePath: inTest,
        });
      }
    }

    // 8. Excessive OAuth scopes in manifests / docs / configs
    if (
      /\b(?:admin:org|delete_repo|write:org|https:\/\/www\.googleapis\.com\/auth\/drive(?:\s|['",]|$)|https:\/\/mail\.google\.com\/)\b/.test(
        line,
      )
    ) {
      findings.push({
        category: 'excessive_permissions',
        ruleId: 'broad_oauth_scope',
        severity: 'Medium',
        file: filePath,
        line: lineNum,
        message: 'Broad OAuth / API permission scope requested (e.g., admin:org, delete_repo, full Drive/Mail access).',
        evidence: snippetOf(line),
        remediation: 'Narrow OAuth tokens to read-only or single-resource least-privilege scopes.',
        inTestOrExamplePath: inTest,
      });
    }
  }

  // Deduplicate by (ruleId, file, line)
  const seen = new Set();
  return findings.filter((f) => {
    const key = `${f.ruleId}:${f.file}:${f.line}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
