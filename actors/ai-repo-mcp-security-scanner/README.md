# GitHub / MCP Tool & Skill Hygiene Auditor

Defensive supply-chain hygiene auditor for **public GitHub repositories**, **MCP server configs** (`mcp.json`, `.mcp.json`, `agent-mcp.json`, `claude_desktop_config.json`), and **AI agent skills** (`SKILL.md`, `package.json`). Built with zero-bloat **Node.js 22 ESM** — read-only public GitHub API + `raw.githubusercontent.com` fetching with **zero authentication required**.

## What It Audits Per Repo or URL

- **Exposed Secret & Credential Hygiene (SecretShield AI 12-Rule Engine)**: Detects live OpenAI/Anthropic/MiniMax keys, Zhipu GLM keys, GitHub tokens, AWS/GCP API keys, Stripe/Slack/Webhook secrets, JWTs, PEM private keys, credentialed Database URIs, and context-aware EVM private keys with Shannon entropy + placeholder filtering and masked-only reporting (never leaks raw secrets!).
- **Unpinned Third-Party Scripts & Supply Chain**: Flags `curl | sh`, `wget | bash`, `iwr | iex`, unpinned `npx`/`uvx` invocations in MCP configs or `SKILL.md`, unpinned `Dockerfile` `FROM :latest`, unpinned GitHub Actions `@main`/`@master`, risky npm `preinstall`/`postinstall` hooks, `"*"`/`"latest"` dependencies, and missing lockfiles.
- **Dangerous Shell / Eval / Prompt-Injection Patterns**: Flags `eval()`, `new Function()`, `vm.runInNewContext()`, `execSync()`, `spawn(..., { shell: true })`, `os.system()`, `pickle.loads()`, MCP `bash -c` wrappers, and prompt-injection / credential-exfiltration patterns in `SKILL.md`.
- **Excessive OAuth / Filesystem / CI Permissions**: Flags broad filesystem roots (`/`, `~/`, `~/.ssh`, `~/.aws`), `dangerouslySkipPermissions`, wildcard `autoApprove: "*"`, GitHub Actions `permissions: write-all`, and overly broad OAuth scopes.
- **Governance & Trust Signals**: Verifies `LICENSE`, `SECURITY.md`, `README.md`, `.gitignore`, and committed `.env` files.

## Explainable Scoring (`hygieneScore`: 0–100)

| Pillar | Max Points | Key Signals |
| :--- | :---: | :--- |
| Secrets & Credential Hygiene | 30 | Zero exposed live secrets, no committed `.env` |
| Supply-Chain & Script Pinning | 25 | No `curl\|sh`, pinned `npx`/`uvx`/Docker/Actions/deps, lockfile present |
| MCP / Tool Execution Safety | 25 | No `eval`/`shell:true`/`execSync`, no prompt-injection/exfil patterns |
| Permission & Scope Least-Privilege | 10 | Scoped filesystem roots, no `write-all` / wildcard auto-approve |
| Governance & Repo Trust Signals | 10 | `LICENSE` (+4), `SECURITY.md` (+4), `README.md` (+1), `.gitignore` (+1) |

Every record includes a prioritized **`remediationChecklist`** with exact `priority`, `files`, and `scoreImpact`.

## Pay-Per-Event (PPE) Pricing

| Event Key | Price (USD) | Description |
| :--- | :---: | :--- |
| `apify-actor-start` | `$0.0005` | Flat initialization fee per run |
| `repo-audited` *(primary)* | `$0.006` | Per audited GitHub repository or direct skill/MCP URL |

## Standalone CLI Usage (Node.js 22+)

```bash
node src/main.mjs \
  --targets https://github.com/Shah-Limon/vscode-secret-shield,https://github.com/Shah-Limon/agentmesh-oaw-studio \
  --out ./storage
```

## Deploy to Apify Store

```bash
apify login
apify push
```
