-- =====================================================
-- REINS — Migration 002: agent / approver key roles
-- =====================================================
-- Run after schema.sql (fresh installs) or on an existing v0.5 database.
-- Idempotent: safe to run more than once.
--
-- Why: until v0.5.0 the tenant API key that the agent uses could also call
-- approve_action / reject_action / add_policy / update_policy / delete_policy /
-- list_policies / list_pending_actions. An agent could approve its own pending
-- actions and author its own auto_approve policies, and the audit log recorded
-- those calls as actor_role='human'. This migration introduces role-scoped keys.
--
-- Roles:
--   agent    → check_policy, request_action, get_audit_trail (+ REST evaluate /
--              purchases/request / audit read / audit ingest / budget read)
--   approver → everything above plus approvals and policy management
-- Telegram approvals additionally require the Telegram user_id to be on the
-- tenant allowlist (telegram_approvers).

-- 1. Role-scoped API keys ------------------------------------------------------
create table if not exists api_keys (
  id uuid primary key default uuid_generate_v4(),
  organization_id uuid not null references organizations(id) on delete cascade,
  key_hash text not null unique,                 -- sha256(raw key); the raw key is shown once
  role text not null check (role in ('agent', 'approver')),
  label text,
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);
create index if not exists idx_api_keys_org on api_keys(organization_id);

-- Every pre-existing tenant key becomes an AGENT key (least privilege).
-- Tenants must mint an approver key (POST /v1/orgs/:id/keys, admin) or use Telegram.
insert into api_keys (organization_id, key_hash, role, label)
select id, api_key_hash, 'agent', 'legacy tenant key (migrated to agent role)'
from organizations
where api_key_hash is not null and deleted_at is null
on conflict (key_hash) do nothing;

-- 2. Telegram approver allowlist ----------------------------------------------
create table if not exists telegram_approvers (
  organization_id uuid not null references organizations(id) on delete cascade,
  telegram_user_id bigint not null,
  label text,
  created_at timestamptz not null default now(),
  revoked_at timestamptz,
  primary key (organization_id, telegram_user_id)
);

-- 3. Policy authorship --------------------------------------------------------
-- created_by_role / updated_by_role never accept 'agent': a policy row cannot
-- claim to be agent-authored-and-trusted. Rows that predate this migration are
-- 'legacy_unverified' and are never eligible for signed snapshots; the hosted
-- evaluator also refuses to let them auto-approve (they may only tighten).
alter table policies add column if not exists created_by_role text;
alter table policies add column if not exists created_by_key_id uuid references api_keys(id) on delete set null;
alter table policies add column if not exists created_by text;
alter table policies add column if not exists updated_by_role text;
alter table policies add column if not exists updated_by_key_id uuid references api_keys(id) on delete set null;
alter table policies add column if not exists updated_by text;

update policies set created_by_role = 'seed', created_by = 'schema.sql'
where organization_id is null and created_by_role is null;
update policies set created_by_role = 'legacy_unverified', created_by = 'pre-002 tenant key (agent or human: unknown)'
where organization_id is not null and created_by_role is null;

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'policies_created_by_role_check') then
    alter table policies add constraint policies_created_by_role_check
      check (created_by_role in ('approver', 'admin', 'seed', 'legacy_unverified'));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'policies_updated_by_role_check') then
    alter table policies add constraint policies_updated_by_role_check
      check (updated_by_role is null or updated_by_role in ('approver', 'admin'));
  end if;
end $$;

do $$
begin
  -- A tenant policy must always say who authored it (the API sets it; NULL is refused).
  if not exists (select 1 from pg_constraint where conname = 'policies_tenant_authorship_check') then
    alter table policies add constraint policies_tenant_authorship_check
      check (organization_id is null or created_by_role is not null);
  end if;
end $$;
-- No default on created_by_role on purpose: a global row inserted without authorship
-- stays NULL and is therefore NOT snapshot-eligible (eligibility requires an explicit role).
