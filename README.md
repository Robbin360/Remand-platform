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
2. Open the SQL Editor and run the entire `schema.sql` from this repo, then every file in `migrations/` in order (`002_agent_approver_roles.sql`, `003_attribution_correction.sql`, `004_hook_installations.sql`, `005_rls.sql`)
3. Grab your project URL and service key (Settings → API)

> `schema.sql` and the migrations are idempotent: they do not drop tables or delete existing data, and they can be run again safely. **Upgrading from 0.5.0:** migration 002 turns every existing tenant key into an *agent* key (it can no longer approve or edit policies). Mint an approver key (below) before you deploy.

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
| `REINS_API_KEY` | ✅ | Operator admin key — provisions tenants and keys. Never give it to an agent. |
| `REINS_DEMO_KEY` | optional | Public demo key — dry-run only, no side effects |
| `TELEGRAM_BOT_TOKEN` | for approvals | Bot token from BotFather |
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

Then bind the chat to the tenant and allowlist the people who may approve. Being in the chat is not enough: only allowlisted Telegram `user_id`s can press Approve/Reject.

```sql
-- once per tenant (the bot token can also stay in TELEGRAM_BOT_TOKEN)
update organizations set telegram_chat_id = '<CHAT_ID>' where slug = '<tenant-slug>';
```

```bash
# allowlist an approver (admin key, or that tenant's approver key)
curl -X POST https://YOUR-API/v1/orgs/<ORG_ID>/telegram-approvers \
  -H "Authorization: Bearer <ADMIN_OR_APPROVER_KEY>" -H "Content-Type: application/json" \
  -d '{"telegram_user_id": 123456789, "label": "alice"}'
```

### Tenant keys and roles

`POST /v1/orgs` (admin) returns two keys, each shown once:

| Key | Role | Can call | Put it in |
|---|---|---|---|
| `api_key` (`reins_live_…`) | **agent** | `check_policy`, `request_action`, `get_audit_trail`, REST evaluate/request, audit ingest | the agent's MCP config |
| `approver_key` (`reins_appr_…`) | **approver** | everything above **plus** `approve_action`, `reject_action`, `list_pending_actions`, `list_policies`, `add_policy`, `update_policy`, `delete_policy`, `/v1/policies` | the human approver's own tooling — **never** the agent's environment |

An agent key calling an approver tool gets **HTTP 403** (JSON-RPC error `-32003`). All ten tools stay listed in `tools/list`; their descriptions say which key they need. Mint or revoke keys with `POST /v1/orgs/:id/keys {"role":"agent"|"approver"}` and `DELETE /v1/orgs/:id/keys/:keyId` (admin).

### 5. Point your MCP client at Reins

In the agent's MCP config (Claude Desktop, Cursor, Windsurf), use your own URL and the tenant's **agent** key (never the admin or approver key):

```json
{
  "mcpServers": {
    "reins": {
      "command": "npx",
      "args": ["-y", "github:Robbin360/reins-mcp"],
      "env": {
        "REINS_API_URL": "https://YOUR-API",
        "REINS_API_KEY": "<TENANT_AGENT_KEY>"
      }
    }
  }
}
```

## Security model

- **Contextual policies** — same action, different context, different decision (sensitivity, environment, time-of-day, and related fields)
- **Tenant isolation** — enforced in the application layer by scoping every query to the authenticated organization. The API uses the Supabase service key, which bypasses RLS; RLS is enabled as defense-in-depth by migration 005, but application-layer scoping remains the isolation boundary.
- **Out-of-band human-in-the-loop** — high-risk actions submitted to Reins pause as `pending`. They can only be decided out of band: by an allowlisted Telegram user (recorded as `actor_role='human'`, `auth='telegram_allowlist'`) or with an approver key (recorded as `actor_role='approver'`, because a key proves who held it, not that a person pressed the button). The agent's own key cannot see the queue, approve, reject, or change policies.
- **Policy authorship** — every tenant policy records `created_by_role`/`updated_by_role` (`approver`, `admin`, `seed`; rows from before roles are `legacy_unverified`). The database refuses a tenant policy without authorship. Legacy rows can still tighten enforcement but can never auto-approve, and only approver/admin/seed rows are eligible for any signed policy snapshot.
- **Attribution corrections** — before role-scoped keys (migration 002), decisions made with the shared tenant key were logged as `human`. Migration 003 appends an `attribution.corrected` event for each of them (the original rows are untouched); `get_audit_trail` and `GET /v1/audit` read `audit_log_attributed`, which shows them as `unverified`.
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
