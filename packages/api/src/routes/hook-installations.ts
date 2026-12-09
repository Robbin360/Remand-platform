import { Router, Request, Response } from 'express';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { supabase } from '../lib/supabase.js';
import { hashKey } from '../lib/keys.js';
import { callerOf } from '../lib/auth.js';
import { logAudit } from '../services/audit.js';

const IdSchema = z.object({
  orgId: z.string().uuid(),
  installationId: z.string().uuid(),
});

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
    .select('organization_id, installation_id, revoked_at, last_sequence, last_hash')
    .eq('organization_id', organizationId)
    .eq('installation_id', installationId)
    .maybeSingle();

  if (existing && existing.revoked_at) {
    // Re-registration intentionally preserves the WAL head: a revoked installation
    // must not fork the sequence. Only the token and revoked_at change.
    const rawToken = `reins_inst_${randomBytes(32).toString('base64url')}`;
    const previousSequence = Number(existing.last_sequence ?? 0);
    const previousHash = existing.last_hash ?? null;
    const { data: reactivated, error } = await supabase
      .from('hook_installations')
      .update({
        token_hash: hashKey(rawToken),
        revoked_at: null,
        label: parsed.data.label ?? undefined,
        updated_at: new Date().toISOString(),
      })
      .eq('organization_id', organizationId)
      .eq('installation_id', installationId)
      .select('last_sequence, last_hash');
    if (error) {
      res.status(400).json({ error: error.message });
      return;
    }
    if (!reactivated || reactivated.length !== 1 || Number(reactivated[0].last_sequence ?? 0) !== previousSequence) {
      res.status(409).json({ error: 'installation changed during re-registration' });
      return;
    }

    await logAudit(
      'hook_installation.reregistered',
      'hook_installation',
      null,
      caller.role === 'admin' ? 'admin:rest' : `approver_key:${caller.keyId}`,
      caller.role,
      { installation_id: installationId, label: parsed.data.label ?? null, previous_sequence: previousSequence },
      organizationId
    );

    res.status(200).json({
      installationId,
      installationToken: rawToken,
      lastSequence: previousSequence,
      lastHash: previousHash,
      warning: 'Store this token now. It is shown once and cannot be recovered (only its hash is stored).',
    });
    return;
  }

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

function canManageInstallation(caller: ReturnType<typeof callerOf>, organizationId: string): boolean {
  return caller.role === 'admin' || (caller.role === 'approver' && caller.orgId === organizationId);
}

/**
 * Rotate an installation token. The old token stops working because the stored
 * hash is replaced; the new raw token is returned exactly once.
 */
router.post('/:orgId/:installationId/rotate', async (req: Request, res: Response) => {
  const caller = callerOf(req);
  const parsed = IdSchema.safeParse({ orgId: req.params.orgId, installationId: req.params.installationId });
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid organization or installation id' });
    return;
  }
  if (!canManageInstallation(caller, parsed.data.orgId)) {
    res.status(403).json({ error: 'Requires the admin key or an approver key of this organization; agent keys receive 403.' });
    return;
  }

  const organizationId = parsed.data.orgId;
  const installationId = parsed.data.installationId;
  const { data: installation } = await supabase
    .from('hook_installations')
    .select('organization_id, installation_id, revoked_at')
    .eq('organization_id', organizationId)
    .eq('installation_id', installationId)
    .maybeSingle();

  if (!installation) {
    res.status(404).json({ error: 'Installation not found' });
    return;
  }
  if (installation.revoked_at) {
    res.status(409).json({ error: 'Installation is revoked; register a new installation instead' });
    return;
  }

  const rawToken = `reins_inst_${randomBytes(32).toString('base64url')}`;
  const { error } = await supabase
    .from('hook_installations')
    .update({ token_hash: hashKey(rawToken), updated_at: new Date().toISOString() })
    .eq('organization_id', organizationId)
    .eq('installation_id', installationId);

  if (error) {
    res.status(400).json({ error: error.message });
    return;
  }

  await logAudit(
    'hook_installation.rotated',
    'hook_installation',
    null,
    caller.role === 'admin' ? 'admin:rest' : `approver_key:${caller.keyId}`,
    caller.role,
    { installation_id: installationId },
    organizationId
  );

  res.status(201).json({
    installationId,
    installationToken: rawToken,
    warning: 'Store this token now. It is shown once and cannot be recovered (only its hash is stored).',
  });
});

/** Soft-delete an installation: no token can pass ingest once revoked_at is set. */
router.delete('/:orgId/:installationId/revoke', async (req: Request, res: Response) => {
  const caller = callerOf(req);
  const parsed = IdSchema.safeParse({ orgId: req.params.orgId, installationId: req.params.installationId });
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid organization or installation id' });
    return;
  }
  if (!canManageInstallation(caller, parsed.data.orgId)) {
    res.status(403).json({ error: 'Requires the admin key or an approver key of this organization; agent keys receive 403.' });
    return;
  }

  const organizationId = parsed.data.orgId;
  const installationId = parsed.data.installationId;
  const { data: installation } = await supabase
    .from('hook_installations')
    .select('organization_id, installation_id, revoked_at')
    .eq('organization_id', organizationId)
    .eq('installation_id', installationId)
    .maybeSingle();

  if (!installation) {
    res.status(404).json({ error: 'Installation not found' });
    return;
  }

  const revokedAt = installation.revoked_at ?? new Date().toISOString();
  const { error } = await supabase
    .from('hook_installations')
    .update({ revoked_at: revokedAt, updated_at: new Date().toISOString() })
    .eq('organization_id', organizationId)
    .eq('installation_id', installationId)
    .is('revoked_at', null);

  if (error) {
    res.status(400).json({ error: error.message });
    return;
  }

  await logAudit(
    'hook_installation.revoked',
    'hook_installation',
    null,
    caller.role === 'admin' ? 'admin:rest' : `approver_key:${caller.keyId}`,
    caller.role,
    { installation_id: installationId },
    organizationId
  );

  res.json({ revoked: installationId, revokedAt });
});

export { router as hookInstallationsRouter };