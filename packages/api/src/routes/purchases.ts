import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { supabase } from '../lib/supabase.js';
import { evaluatePolicy } from '../services/policy-engine.js';
import { logAudit } from '../services/audit.js';
import { notifyHuman } from '../services/notify.js';

const router = Router();

const ActionSchema = z.object({
  agent_id: z.string().min(1),
  action_type: z.string().min(1),
  target_resource: z.string().min(1),
  sensitivity_level: z.enum(['public', 'internal', 'confidential', 'restricted']),
  actor_identity: z.string().optional(),
  environment: z.enum(['staging', 'production']).optional(),
  urgency: z.enum(['low', 'normal', 'critical']).optional(),
  reason: z.string().optional(),
  organization_id: z.string().optional(),
});

router.post('/request', async (req: Request, res: Response) => {
  const parse = ActionSchema.safeParse(req.body);
  if (!parse.success) {
    res.status(400).json({ error: 'Invalid input', details: parse.error });
    return;
  }

  const data = parse.data;
  const orgId = (req as any).orgId ?? null;
  const decision = await evaluatePolicy(data, orgId);

  if ((req as any).isDemo) {
    res.json({
      ...decision,
      demo: true,
      note: 'Dry-run mode: policy evaluated, no row created, no notification sent. Self-host to enable Telegram approvals and audit trail.',
    });
    return;
  }

  const { data: row, error } = await supabase
    .from('action_requests')
    .insert({
      organization_id: orgId,
      agent_id: data.agent_id,
      action_type: data.action_type,
      target_resource: data.target_resource,
      sensitivity_level: data.sensitivity_level,
      environment: data.environment ?? 'staging',
      urgency: data.urgency ?? 'normal',
      actor_identity: data.actor_identity ?? null,
      reason: data.reason ?? null,
      status: decision.status,
      decision_by: decision.decision_by,
      decision_reason: decision.reason,
      policy_id: decision.policy_id ?? null,
      expires_at: decision.expires_at ?? null,
    })
    .select()
    .single();

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }

  const notification = decision.status === 'pending' ? await notifyHuman(row) : undefined;

  await logAudit('action.created', 'action_request', row.id, data.agent_id, null, {
    ...data,
    decision,
    ...(notification ? { notification } : {}),
  }, orgId);

  res.json({ ...row, decision });
});

export { router as purchasesRouter };
