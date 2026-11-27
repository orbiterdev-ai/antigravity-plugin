# Orbiter Dev - Google Antigravity Plugin

One-tap human sign-off on your phone (iOS and Android biometrics) when AI agents take real-world action. Built for engineers, DevOps leads, and business teams running autonomous workflows in Google Antigravity IDE and CLI.

## What Ships in This Plugin

1. **Hosted Remote MCP (`mcp_config.json`)** - Connects Antigravity directly to `https://mcp.orbiterdev.ai/mcp` over Streamable HTTP with OAuth 2.1 (`orbiter_auth_status`, `orbiter_request_approval`, `orbiter_await_approval`, `orbiter_list_pending_approvals`, `orbiter_get_approval_status`).
2. **Enforced Lifecycle Hooks (`hooks.json` + `hooks/orbiter-antigravity-hook.cjs`)** - Self-contained, zero-dependency Node.js (`>=18`) hook runner for `PreToolUse`, `PostToolUse`, and `Stop`:
   - Strict read-only fast-path `allow` (`<5ms`, zero network calls) for verified passive tools (`read_file`, `grep_search`, `find_by_name`, `list_dir`, `view_file`) and strictly allowlisted read-only shell commands (`git status`, `git diff`, `ls`, `cat`, `rg "foo" src/`) on in-workspace non-sensitive files. Effectful options (`rg --pre`, `git -c`, `--ext-diff`, `--textconv`, out-of-workspace targets) are never fast-allowed.
   - Command structure normalization across wrappers (`env`, `sudo`, full binary paths) and CLI global options (`git -C`, `--git-dir`, `--work-tree`; `aws --profile --region`; `kubectl --context -n`; `docker --host`; `terraform -chdir`; `npm --prefix`; `wrangler --env`) ensures equivalent destructive Git, cloud, container, database, deploy, publish, and credential actions always reach the same high/critical approval gate.
   - Default vs. strict profile behavior: under the default `blocking` profile (`ORBITER_MIN_RISK=high`), high/critical commands, sensitive paths, and workspace escapes pause for mobile approval while unclassified `medium` local commands and routine in-workspace file edits are allowed locally. Set `ORBITER_HOOK_PROFILE=strict` (or `ORBITER_MIN_RISK=medium`) to gate every non-passive tool and every unclassified/effectful shell command on mobile. Use `observe` only for non-blocking audit evaluation.
   - Zero Data Mode redaction: strips secrets, bearer tokens, and private keys before approval metadata leaves your machine.
   - Fail-closed security: missing credentials, authentication errors, timeouts, or unreachable API responses deterministically return `decision: "deny"`.
3. **Progressive-Disclosure Skill (`skills/orbiter-mobile-approvals/SKILL.md`)** - Guides Antigravity on when and how to request mobile sign-off and pair devices.
4. **Always-On Guardrail Rule (`rules/AGENTS.md`)** - Keeps agent behavior aligned with approval decisions and secret hygiene.

## Quick Setup

1. Install the **Orbiter Dev** plugin directly from GitHub (`agy plugin install https://github.com/orbiterdev-ai/antigravity-plugin`), from the Google Antigravity Agent Marketplace, or from a local directory (`agy plugin install .`).
2. Pair your iOS or Android phone at **[https://orbiterdev.ai/setup](https://orbiterdev.ai/setup)** to enable push notifications (APNs on iOS, FCM on Android) and biometric confirmation (Face ID and Android biometrics).
3. Authenticate the hosted MCP server via OAuth 2.1 when prompted, and configure local hook credentials via `ORBITER_TOKEN` or `~/.orbiter/credentials.json`.

## Hook Configuration Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `ORBITER_API_URL` | `https://api.orbiterdev.ai` | Orbiter approval backend URL (HTTPS required; `http://127.0.0.1` / `localhost` allowed for local dev) |
| `ORBITER_TOKEN` / `ORBITER_API_KEY` | (reads `~/.orbiter/credentials.json`) | Operator API token for the hook runner (set `ORBITER_DISABLE_CREDENTIAL_FILE=1` to disable local file fallback) |
| `ORBITER_CREDENTIAL_PATH` | `~/.orbiter/credentials.json` | Custom path to JSON credentials file |
| `ORBITER_MIN_RISK` | `high` | Minimum risk tier (`low`, `medium`, `high`, `critical`) requiring mobile approval |
| `ORBITER_HOOK_PROFILE` | `blocking` | Hook profile (`blocking`, `strict`, `observe`) |
| `ORBITER_HOOK_FALLBACK` | `deny` | Behavior on timeout or unreachable API (`deny` or `force_ask`) |
| `ORBITER_TIMEOUT_SECONDS` | `300` | Maximum wait window in seconds for a mobile decision |
| `ORBITER_ZERO_DATA_MODE` | `false` | Set `1` or `true` to withhold tool arguments from approval metadata |

## Pricing

- **Free** - `€0` (50 mobile approvals per week)
- **Pro** - `€19.99/mo` (`€219.99/yr` annual)

## Local Verification and Tests

Requires Node.js 18 or newer (zero npm dependencies):

```bash
node --check hooks/orbiter-antigravity-hook.cjs
node --test tests/e2e_antigravity_plugin.test.js
agy plugin validate . --strict --json
```

## Orbiter Dev Official Plugin Ecosystem

All four official Orbiter Dev agent plugins share the same zero-dependency fail-closed security engine, Hosted OAuth 2.1 MCP endpoint (`https://mcp.orbiterdev.ai/mcp`), SHA-pinned CI and CodeQL v4 verification, and dual-OS mobile biometric sign-off (iOS Face ID and Android biometrics):

| Platform | Official Plugin Repository |
| :--- | :--- |
| **Claude Code** | [orbiterdev-ai/claude-code-plugin](https://github.com/orbiterdev-ai/claude-code-plugin) |
| **Cursor 3** | [orbiterdev-ai/cursor-plugin](https://github.com/orbiterdev-ai/cursor-plugin) |
| **OpenAI Codex & ChatGPT** | [orbiterdev-ai/codex-plugin](https://github.com/orbiterdev-ai/codex-plugin) |
| **Google Antigravity** | [orbiterdev-ai/antigravity-plugin](https://github.com/orbiterdev-ai/antigravity-plugin) |

## Links

- Setup Guide: [https://orbiterdev.ai/setup](https://orbiterdev.ai/setup)
- Documentation: [https://orbiterdev.ai/docs](https://orbiterdev.ai/docs)
- Website: [https://orbiterdev.ai](https://orbiterdev.ai)
- Security Policy: [SECURITY.md](./SECURITY.md)
- License: [MIT](./LICENSE)
