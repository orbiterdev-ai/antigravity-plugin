---
name: orbiter-mobile-approvals
description: >-
  Request and await one-tap mobile sign-off on iOS and Android via Orbiter Dev
  before AI agents execute destructive commands, production deploys, database
  mutations, external writes, or sensitive file changes. Use when gating
  high-risk actions or helping users pair their phone at orbiterdev.ai/setup.
---

# Orbiter Mobile Approvals

Use Orbiter Dev whenever an AI agent is about to take a high-impact or irreversible real-world action that benefits from explicit human sign-off on mobile (iOS and Android with Face ID or Android biometrics).

## Available Remote MCP Tools (`orbiter-dev`)

The bundled `mcp_config.json` connects Antigravity to the hosted OAuth 2.1 Streamable HTTP endpoint at `https://mcp.orbiterdev.ai/mcp`:

1. `orbiter_auth_status` - Verify whether the user is signed in and ready to receive mobile approval prompts.
2. `orbiter_request_approval` - Submit a concise action summary, affected targets, and risk level (`low`, `medium`, `high`, `critical`) to the user's phone via APNs (iOS) or FCM (Android).
3. `orbiter_await_approval` - Pause execution until the user taps Approve or Reject on their phone (biometric confirmation enforced on high-risk actions).
4. `orbiter_list_pending_approvals` - Inspect approvals currently waiting for a decision.
5. `orbiter_get_approval_status` - Check the latest status and operator notes for a specific approval ID.

## Recommended Approval Flow

1. Before running a destructive command, production deploy, database reset or migration, package publish, credential file edit, or external write, call `orbiter_request_approval` with:
   - Clear `action` title describing the exact change.
   - Concise `description` explaining what will change and why it is safe.
   - Accurate `risk_level` (`high` or `critical` for irreversible operations).
   - Never include raw secrets, bearer tokens, private keys, or full `.env` values in approval text.
2. Immediately call `orbiter_await_approval` with the returned approval ID and wait for the decision.
3. Act strictly on the returned result:
   - `approved` - Proceed with the exact approved scope only.
   - `rejected` or `timeout` - Stop immediately, report the rejection notes or timeout clearly, and do not attempt workarounds.

## Bundled PreToolUse Hook (Defense in Depth)

This plugin also ships an enforced `PreToolUse` hook (`hooks.json` + `hooks/orbiter-antigravity-hook.cjs`):

- Safe read-only tools (`read_file`, `grep_search`, `find_by_name`, `list_dir`, `view_file`) on standard workspace files fast-path allow locally in milliseconds with zero network overhead.
- High-risk shell commands (`rm -rf`, `git push --force`, `DROP TABLE`, `terraform destroy`, `curl | sh`, `supabase db reset`), production deploys, and credential file accesses (`.env`, `.ssh`, `.pem`, `.key`) pause automatically for mobile sign-off.
- The hook fails closed (`deny`) if credentials are missing, authentication expires, the backend is unreachable, or the request times out.

## Pairing and Plans

If `orbiter_auth_status` reports the user is not connected, or the hook prompts for setup:

1. Direct the user to `https://orbiterdev.ai/setup`.
2. Install the Orbiter Dev mobile app on iOS or Android and complete device pairing to enable biometric confirmation and push notifications.
3. For the local `PreToolUse` hook, ensure `ORBITER_TOKEN` is set or pairing credentials are saved at `~/.orbiter/credentials.json` (or `~/.orbiter/credentials`).
4. Plans: Free tier (`€0`, 50 approvals/week) and Pro (`€19.99/mo` or `€219.99/yr` annual).
