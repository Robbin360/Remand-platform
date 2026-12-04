# Reins Platform — Self-Hosted Control Plane for Agent Actions

> Early beta, pre-PMF. Enforcement is opt-in — see Limitations. Looking for 3 design partners.

This is the backend for [Reins](https://github.com/Robbin360/reins-mcp).

**Reins is a policy, approval and audit control plane for AI agent actions that route through it. Every action sent to Reins is evaluated against your policies and blocked, auto-approved, or held for human approval, with an append-only (database-enforced) audit trail.**

**Want to try it without hosting anything?** Use the public dry-run demo in the [reins-mcp README](https://github.com/Robbin360/reins-mcp#try-it-in-30-seconds). Self-host when you need the full human-in-the-loop flow (Telegram approvals) and your own audit data.

## Limitations (read this first)

- **Enforcement is opt-in.** The agent or your integration must call Reins (`request_action` / the REST equivalents). Calls to other MCP servers are **not** intercepted or visible to Reins.
- **No transparent MCP proxy yet** (next roadmap milestone). Until then, route the capabilities you want governed through Reins — do not assume Reins sees every tool call in the client.
- **No SSO/SCIM**, no web dashboard, and no self-serve signup yet. Tenant keys are provisioned manually for early users.
- **No automated test suite / CI** for the product surface yet.
- **Hosted demo** (when used with the public demo key) runs on a free tier: cold starts are possible (~50s after inactivity).
- **Not affiliated** with [reins.sh](https://www.reins.sh) (pegasi-ai/reins) or [Rein Security](https://reinsec.io).

## Architecture

```
AI Agent → MCP (reins-mcp) → Reins API (this repo)
                                  ↓
                          [Policy Engine]
                                  ↓
              Block / Auto-approve / Hold for human (Telegram)
                                  ↓
                  [Append-Only Audit Log (Supabase)]

Actions only enter this path when the agent or your integration
explicitly submits them to Reins. Other MCP servers are out of band.
```

## What's in this repo

- `schema.sql` — full Postgres schema (Supabase): policies, action_requests, append-only audit_log, budget tracking, and seed security policies
- `packages/api` — Express API: policy evaluation, action requests, Telegram webhook, audit trail, hosted `/mcp`

## Self-host setup

### 1. Database (Supabase)

1. Create a project at [supabase.com](https://supabase.com)
2. Open the SQL Editor and run the entire `schema.sql` from this repo
3. Grab your project URL and service key (Settings → API)

> `schema.sql` is idempotent: it does not drop tables or delete existing data, and it can be run again safely.

### 2. Telegram bot (for human approvals)

1. Create a bot with [@BotFather](https://t.me/BotFather) and copy the bot token
2. Get your chat ID (message the bot, then open `https://api.telegram.org/bot<TOKEN>/getUpdates`)
3. Generate a webhook secret (any long random string, e.g. `openssl rand -hex 32`)

### 3. API (Render or any Node host)

Deploy `packages/api` as a Node service:

```bash
cd packages/api
npm install
npm run build
node build/index.js
```

Set these environment variables:

| Variable | Required | Description |
|---|---|---|
| `SUPABASE_URL` | ✅ | Your Supabase project URL |
| `SUPABASE_SERVICE_KEY` | ✅ | Supabase service key (bypasses RLS) |
| `REINS_API_KEY` | ✅ | Admin key — full access (create actions, approve, audit) |
| `REINS_DEMO_KEY` | optional | Public demo key — dry-run only, no side effects |
| `TELEGRAM_BOT_TOKEN` | for approvals | Bot token from BotFather |
| `TELEGRAM_CHAT_ID` | for approvals | Chat that receives approval requests |
| `TELEGRAM_WEBHOOK_SECRET` | for approvals | Secret to validate Telegram webhook calls (fail-closed) |
| `PORT` | optional | Default 3001 |
| `REINS_AUDIT_SIGNING_PRIVATE_KEY` | for hook ingest | Ed25519 private key used to sign local-WAL checkpoints (never exposed by the API) |
| `REINS_AUDIT_CHECKPOINT_KEY_ID` | optional | Checkpoint key ID; default `reins-audit-root-2026-12` |

### Local hook audit ingest

`POST /v1/audit/ingest` accepts batches of up to 100 `reins.audit.v1` records from a tenant key. Historical timestamps are accepted so an offline backlog can be replayed. Deduplication is tenant + `installationId` + `seq`: replaying the same hash is idempotent, while the same key with a different hash returns HTTP 409. The unique index is `idx_audit_hook_installation_seq` in `schema.sql`.

A successful response contains `acceptedSeq` and an Ed25519-signed `reins.audit-checkpoint.v1`. The public verification key is pinned in `reins-mcp`; the signing private key must be configured only on the API host. The public dry-run demo key cannot ingest audit records. The 520-entry deployment verification is `tests/real-api/backlog.mjs` in `reins-mcp`.

### 4. Register the Telegram webhook

After the API is live, register the webhook **with the secret**:

```bash
curl -X POST "https://api.telegram.org/bot<TOKEN>/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://YOUR-API/webhook/telegram", "secret_token": "<YOUR_WEBHOOK_SECRET>"}'
```

The API rejects any webhook call that doesn't carry the matching secret (fail-closed).

### 5. Point your MCP client at Reins

In your MCP config (Claude Desktop, Cursor, Windsurf), use your own URL and admin (or tenant) key:

```json
{
  "mcpServers": {
    "reins": {
      "command": "npx",
      "args": ["-y", "github:Robbin360/reins-mcp"],
      "env": {
        "REINS_API_URL": "https://YOUR-API",
        "REINS_API_KEY": "<YOUR_REINS_API_KEY>"
      }
    }
  }
}
```

## Security model

- **Contextual policies** — same action, different context, different decision (sensitivity, environment, time-of-day, and related fields)
- **Tenant isolation** — enforced in the application layer by scoping every query to the authenticated organization. The API uses the Supabase service key, which bypasses RLS; RLS is not used as the isolation boundary.
- **Human-in-the-loop** — high-risk actions submitted to Reins can pause and route to Telegram with approve/reject buttons
- **Append-only audit log** — Postgres triggers reject UPDATE/DELETE/TRUNCATE on `audit_log`; even the application can't erase it. Only the DB owner can disable the triggers.
- **Webhook authentication** — Telegram callbacks are validated against a shared secret (fail-closed)
- **Demo isolation** — the optional demo key runs in dry-run mode: evaluates policies, creates no rows, sends no notifications
- **Tenant tombstoning** — `DELETE /v1/orgs/:id` (admin only) neutralizes the key and Telegram config and sets `deleted_at`; organization rows are never deleted. The append-only audit log is retained and its triggers are untouched.

Version `0.5.0` is read from `packages/api/package.json` by both `/health` and the hosted MCP server (no hardcoded literals).

## Roadmap

- **Next milestone:** transparent MCP proxy (structural enforcement) — so governed traffic does not rely only on opt-in tool calls. No promised date.
- Self-serve tenant signup + web dashboard
- SSO integration (Okta, Entra ID, Google Workspace)
- Shadow MCP discovery and inventory
- Automated EU AI Act / SOC 2 compliance reports
- Slack/Teams approval workflows

## License

Apache 2.0
