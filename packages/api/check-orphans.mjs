import 'dotenv/config';
import { readFileSync, writeFileSync } from 'node:fs';
import { createClient } from '@supabase/supabase-js';

const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY);
const reportPath = 'C:\\Users\\felix tremigual\\AppData\\Local\\Temp\\opencode\\reins-live-e2e-mx2cd99p.json';

const orgPattern = 'slug.like.verify-%,slug.like.tg-verify-%,slug.like.tg-neg-%,slug.like.p0-verify-%,slug.like.p1-verify-%';
const { data: activeOrgs } = await supabase.from('organizations').select('id, slug, deleted_at').or(orgPattern).is('deleted_at', null);
const { data: tombstonedOrgs } = await supabase.from('organizations').select('id, slug, deleted_at').or(orgPattern).not('deleted_at', 'is', null);
const { data: actions } = await supabase
  .from('action_requests')
  .select('id, agent_id, organization_id')
  .or('agent_id.like.verify-%,agent_id.like.tg-e2e-%,agent_id.like.tg-neg-%');
const { data: policies } = await supabase
  .from('policies')
  .select('id, name, organization_id')
  .or('name.like.verify%,action_type.like.verify_action_%');
const { count: auditRows } = await supabase.from('audit_log').select('id', { count: 'exact', head: true });

const result = {
  activeTestOrgs: (activeOrgs ?? []).map((o) => o.slug),
  tombstonedTestOrgs: (tombstonedOrgs ?? []).map((o) => o.slug),
  orphanActions: (actions ?? []).map((a) => ({ id: a.id, agent_id: a.agent_id })),
  orphanPolicies: (policies ?? []).map((p) => ({ id: p.id, name: p.name })),
  auditRowsRetained: auditRows ?? 0,
  clean:
    (activeOrgs ?? []).length === 0 &&
    (actions ?? []).length === 0 &&
    (policies ?? []).length === 0,
};

const report = JSON.parse(readFileSync(reportPath, 'utf8'));
report.leakedNote =
  'El campo "leaked" cuenta las filas que el barrido de seguridad del script Eliminó preventivamente (policies por sufijo de corrida y actions por agent_id de prueba) para cubrir el caso de un deploy sin scoping; NO cuenta filas dejadas atrás.';
report.orphanCheck = result;
writeFileSync(reportPath, JSON.stringify(report, null, 2));

console.log(JSON.stringify(result, null, 2));
