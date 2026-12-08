-- =====================================================
-- REINS — Migration 004: hook installations and ingest integrity state
-- =====================================================
-- Run after 003. Idempotent.
--
-- Why: POST /v1/audit/ingest previously accepted any valid tenant key. The
-- server can now require a separate installation token for the local hook and
-- can enforce contiguous, hash-chained, non-rollback sequences per installation.

create table if not exists hook_installations (
  organization_id uuid not null references organizations(id) on delete cascade,
  installation_id uuid not null,
  token_hash text not null unique,
  label text,
  created_at timestamptz not null default now(),
  revoked_at timestamptz,
  last_sequence bigint not null default 0 check (last_sequence >= 0),
  last_hash text,
  updated_at timestamptz,
  primary key (organization_id, installation_id)
);

create index if not exists idx_hook_installations_org on hook_installations(organization_id);
create index if not exists idx_hook_installations_active on hook_installations(revoked_at);