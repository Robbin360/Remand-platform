import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { supabase } from '../lib/supabase.js';
import { logAudit } from '../services/audit.js';
import { APPROVER_REQUIRED_MESSAGE, actorFor, callerOf, canApprove } from '../lib/auth.js';
import { authorshipForInsert, authorshipForUpdate } from '../services/policy-authorship.js';

const router = Router();

// Policy management is approver-only on REST too (same rule as the MCP tools).
router.use((req: Request, res: Response, next) => {
  if (!canApprove(callerOf(req))) {
    res.status(403).json({ error: `Forbidden: policy management — ${APPROVER_REQUIRED_MESSAGE}` });
    return;
  }
  next();
});

const PolicySchema = z.object({
  name: z.string(),
  description: z.string().optional(),
  action_type: z.string().optional(),
  target_resource: z.string().optional(),
  sensitivity_level: z.enum(['public','internal','confidential','restricted']).optional(),
  environment: z.enum(['staging','production']).optional(),
  requires_approval: z.boolean().optional(),
  auto_approve: z.boolean().optional(),
  hard_block: z.boolean().optional(),
  priority: z.number().optional(),
  work_hours_tz: z.string().optional(),
});

router.get('/', async (req: Request, res: Response) => {
  const orgId = (req as any).orgId ?? null;
  let q = supabase.from('policies').select('*').order('priority', { ascending: true });
  if (orgId) q = q.or(`organization_id.is.null,organization_id.eq.${orgId}`);
  const { data, error } = await q;
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

router.post('/', async (req: Request, res: Response) => {
  const parsed = PolicySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });
  const orgId = (req as any).orgId ?? null;
  const isAdmin = Boolean((req as any).isAdmin);
  const organization_id = isAdmin ? (req.body.organization_id ?? null) : orgId;
  if (!isAdmin && organization_id === null) return res.status(403).json({ error: 'Only admin can create global policies' });
  const caller = callerOf(req);
  const { actor, actorRole } = actorFor(caller, 'rest');
  const { data, error } = await supabase.from('policies').insert({ ...parsed.data, organization_id, ...authorshipForInsert(caller, actor) }).select().single();
  if (error) return res.status(500).json({ error: error.message });
  await logAudit('policy.created', 'policy', data.id, actor, actorRole, { name: parsed.data.name, key_id: caller.keyId }, orgId);
  res.status(201).json(data);
});

router.put('/:id', async (req: Request, res: Response) => {
  const orgId = (req as any).orgId ?? null;
  const parsed = PolicySchema.partial().safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });
  const caller = callerOf(req);
  const { actor, actorRole } = actorFor(caller, 'rest');
  let q = supabase.from('policies').update({ ...parsed.data, ...authorshipForUpdate(caller, actor) }).eq('id', req.params.id);
  if (orgId) q = q.eq('organization_id', orgId);
  const { data, error } = await q.select().single();
  if (error || !data) return res.status(404).json({ error: 'Policy not found or not accessible' });
  await logAudit('policy.updated', 'policy', data.id, actor, actorRole, { ...parsed.data, key_id: caller.keyId }, orgId);
  res.json(data);
});

router.delete('/:id', async (req: Request, res: Response) => {
  const orgId = (req as any).orgId ?? null;
  const caller = callerOf(req);
  const { actor, actorRole } = actorFor(caller, 'rest');
  let q = supabase.from('policies').update({ is_active: false, ...authorshipForUpdate(caller, actor) }).eq('id', req.params.id);
  if (orgId) q = q.eq('organization_id', orgId);
  const { data, error } = await q.select().single();
  if (error || !data) return res.status(404).json({ error: 'Policy not found or not accessible' });
  await logAudit('policy.deleted', 'policy', data.id, actor, actorRole, { key_id: caller.keyId }, orgId);
  res.json({ deleted: data.id });
});

export { router as policiesRouter };
