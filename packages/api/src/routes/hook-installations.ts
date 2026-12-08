import { Router, Request, Response } from 'express';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { supabase } from '../lib/supabase.js';
import { hashKey } from '../lib/keys.js';
import { callerOf } from '../lib/auth.js';
import { logAudit } from '../services/audit.js';

const router = Router();

/**
 * Register a local hook installation and issue its one-time installation token.
 * The token is distinct from the tenant API key and is required by
 * POST /v1/audit/ingest, so a valid API key alone cannot impersonate the hook.
 */
const RegisterSchema = z.object({
  installationId: z.string().uuid(),
  organizationId: z.string().uuid().optional(),
  label: z.string().max(200).optional(),
});

router.post('/', async (req: Request, res: Response) => {
  const caller = callerOf(req);
  if (caller.role !== 'admin' && caller.role !== 'approver') {
    res.status(403).json({ error: 'Requires the admin key or an approver key of this organization; agent keys receive 403.' });
    return;
  }

  const parsed = RegisterSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid input', details: parsed.error });
    return;
  }

  const organizationId = caller.role === 'admin' ? parsed.data.organizationId : caller.orgId;
  if (!organizationId) {
    res.status(400).json({ error: 'organizationId is required for the admin key' });
    return;
  }

  const rawToken = `reins_inst_${randomBytes(32).toString('base64url')}`;
  const installationId = parsed.data.installationId;

  const { data: existing } = await supabase
    .from('hook_installations')
    .select('id, revoked_at')
    .eq('organization_id', organizationId)
    .eq('installation_id', installationId)
    .maybeSingle();

  if (existing) {
    res.status(409).json({ error: 'installation already registered; rotate its token explicitly' });
    return;
  }

  const { error } = await supabase.from('hook_installations').insert({
    organization_id: organizationId,
    installation_id: installationId,
    token_hash: hashKey(rawToken),
    label: parsed.data.label ?? null,
  });

  if (error) {
    res.status(400).json({ error: error.message });
    return;
  }

  await logAudit(
    'hook_installation.registered',
    'hook_installation',
    null,
    caller.role === 'admin' ? 'admin:rest' : `approver_key:${caller.keyId}`,
    caller.role,
    { installation_id: installationId, label: parsed.data.label ?? null },
    organizationId
  );

  res.status(201).json({
    installationId,
    installationToken: rawToken,
    warning: 'Store this token now. It is shown once and cannot be recovered (only its hash is stored).',
  });
});

export { router as hookInstallationsRouter };