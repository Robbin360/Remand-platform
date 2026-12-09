-- =====================================================
-- REINS — Migration 005: row-level security for self-host
-- =====================================================
-- Run after 004. Idempotent.
--
-- Why: hosted production was hardened manually with RLS, but a fresh self-host
-- schema.sql/migration chain did not enable it. This migration enables RLS and
-- creates NO policies, so anon/authenticated are denied by default. service_role
-- (the API's Supabase service key) bypasses RLS.
--
-- Legacy external table names are created as empty reserved tables when they do
-- not already exist, so the same 11-table RLS contract works on production and
-- on fresh self-host databases. The application itself writes to the canonical
-- action_requests/audit_log tables.

create table if not exists purchase_requests (
  id uuid primary key default uuid_generate_v4(),
  legacy_reserved text,
  created_at timestamptz not null default now()
);

create table if not exists audit_trail (
  id uuid primary key default uuid_generate_v4(),
  legacy_reserved text,
  created_at timestamptz not null default now()
);

alter table public.action_requests enable row level security;
alter table public.policies enable row level security;
alter table public.organizations enable row level security;
alter table public.audit_log enable row level security;
alter table public.agents enable row level security;
alter table public.audit_trail enable row level security;
alter table public.budget_usage enable row level security;
alter table public.purchase_requests enable row level security;
alter table public.api_keys enable row level security;
alter table public.telegram_approvers enable row level security;
alter table public.hook_installations enable row level security;