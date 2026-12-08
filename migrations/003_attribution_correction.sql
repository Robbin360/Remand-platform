-- =====================================================
-- REINS — Migration 003: append-only correction of historical "human" attribution
-- =====================================================
-- Run after 002. Idempotent. Does NOT update or delete audit_log rows (the
-- append-only triggers would reject that, and they must stay enabled): it APPENDS
-- one 'attribution.corrected' event per affected row and exposes the corrected
-- reading through the audit_log_attributed view.
--
-- Selection criterion (rows whose actor_role='human' was never authenticated as a human):
--   A) tenant_key_unverified — actor 'human:chat' (MCP approve/reject/add/update/delete_policy)
--      or 'human:rest' (REST /v1/policies). These calls were authenticated only by the
--      tenant API key that the agent itself holds, so the actor may have been the agent.
--   B) telegram_not_allowlisted — actor 'telegram_user_<id>' with actor_role='human' and no
--      metadata.auth='telegram_allowlist'. The webhook secret and chat binding were checked,
--      but any member of the chat could press the button (no user_id allowlist before 002).
-- Not selected: 'admin:rest' (global admin key held by the operator, not the agent) and
-- rows written after the fix (the fixed code never emits 'human:chat'/'human:rest', and
-- Telegram decisions carry metadata.auth='telegram_allowlist').

insert into audit_log (event_type, entity_type, entity_id, actor, actor_role, organization_id, metadata)
select
  'attribution.corrected',
  'audit_log',
  a.id,
  'migration:003_attribution_correction',
  'system',
  a.organization_id,
  jsonb_build_object(
    'corrects_audit_id', a.id,
    'original_event_type', a.event_type,
    'original_actor', a.actor,
    'original_actor_role', a.actor_role,
    'original_created_at', a.created_at,
    'corrected_actor_role', 'unverified',
    'category', case when a.actor in ('human:chat', 'human:rest') then 'tenant_key_unverified'
                     else 'telegram_not_allowlisted' end,
    'reason', case when a.actor in ('human:chat', 'human:rest')
      then 'Recorded as human, but authenticated only with the tenant API key that the agent also held (pre-roles). The actor may have been the agent.'
      else 'Recorded as human via Telegram, but the Telegram user_id was not checked against an approver allowlist (pre-roles). Any member of the bound chat could have decided.' end,
    'disclosure', 'https://github.com/Robbin360/reins-platform/security/advisories (agent-role-escalation)'
  )
from audit_log a
where a.actor_role = 'human'
  and (
    a.actor in ('human:chat', 'human:rest')
    or (a.actor like 'telegram\_user\_%' and coalesce(a.metadata->>'auth', '') <> 'telegram_allowlist')
  )
  and not exists (
    select 1 from audit_log c
    where c.event_type = 'attribution.corrected' and c.entity_type = 'audit_log' and c.entity_id = a.id
  );

-- Read model: the original row is untouched; consumers read the corrected attribution.
create or replace view audit_log_attributed as
select
  a.*,
  case when c.id is not null then 'unverified' else a.actor_role end as effective_actor_role,
  case
    when c.id is not null then 'unverified'
    when a.actor_role = 'human' then 'verified'
    else 'not_applicable'
  end as attribution_status,
  c.id as attribution_correction_id
from audit_log a
left join lateral (
  select c.id from audit_log c
  where c.event_type = 'attribution.corrected' and c.entity_type = 'audit_log' and c.entity_id = a.id
  order by c.created_at limit 1
) c on true;

-- create or replace view resets view options, so restore the hardening explicitly.
alter view public.audit_log_attributed set (security_invoker = true);
do $$ begin
  if exists (select 1 from pg_roles where rolname='anon') then
    execute 'revoke all on public.audit_log_attributed from anon';
  end if;
  if exists (select 1 from pg_roles where rolname='authenticated') then
    execute 'revoke all on public.audit_log_attributed from authenticated';
  end if;
end $$;
