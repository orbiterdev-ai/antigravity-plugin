# Orbiter Dev Mobile Approval Guardrails

- Request explicit human sign-off via `orbiter_request_approval` and wait via `orbiter_await_approval` before risky actions. This includes destructive commands (`rm -rf`, `git push --force`, `DROP TABLE`, `terraform destroy`, `supabase db reset`, `curl | sh`), production deploys, package publishes, external side effects, and credential files (`.env`, `.ssh/`, `*.pem`, `*.key`).
- Respect the bundled `PreToolUse` approval gate (`hooks.json`). Never disable, edit around, or bypass approval checks to force an unapproved action.
- Treat any mobile `rejected` or `timeout` response as final: stop immediately, summarize what was blocked, and wait for new instructions from the user.
- Never paste raw API keys, passwords, bearer tokens, private keys, or `.env` values into approval descriptions or tool logs. Summarize the target path and operational impact instead.
- If the user has not paired their iOS or Android phone yet, direct them to `https://orbiterdev.ai/setup` to complete biometric mobile pairing.
