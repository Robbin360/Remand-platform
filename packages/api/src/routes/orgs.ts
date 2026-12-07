import { Router, Request, Response } from 'express';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { supabase } from '../lib/supabase.js';
import { hashKey } from '../lib/keys.js';
import { logAudit } from '../services/audit.js';
import { callerOf } from '../lib/auth.js';

const router = Router();

const CreateOrgSchema = z.object({
  name: z.string().min(1),
  slug: z.string().min(1).regex(/^[a-z0-9-]+$/, 'slug must be lowercase alphanumeric with dashes'),
});

router.post('/', async (req: Request, res: Response) => {
  // Solo la admin global puede provisionar tenants
  if (!(req as any).isAdmin) {
    res.status(403).json({ error: 'Only the global admin key can create organizations' });
    return;
  }

  const parse = CreateOrgSchema.safeParse(req.body);
  if (!parse.success) {
    res.status(400).json({ error: 'Invalid input', details: parse.error });
    return;
  }
  const { name, slug } = parse.data;

  // Tenant keys: shown ONCE in clear (only the hash is kept).
  //  - api_key (role=agent): what the agent/MCP client uses. Cannot approve or edit policies.
  //  - approver_key (role=approver): for the human approver's own tooling. Never give it to an agent.
  const rawKey = `reins_live_${randomBytes(32).toString('base64url')}`;
  const keyHash = hashKey(rawKey);
  const approverKey = `reins_appr_${randomBytes(32).toString('base64url')}`;

  const { data: org, error } = await supabase
    .from('organizations')
    .insert({ name, slug, api_key_hash: keyHash })
    .select('id, name, slug')
    .single();

  if (error) {
    res.status(400).json({ error: error.message });
    return;
  }

  const { error: keyError } = await supabase.from('api_keys').insert([
    { organization_id: org.id, key_hash: keyHash, role: 'agent', label: 'initial agent key' },
    { organization_id: org.id, key_hash: hashKey(approverKey), role: 'approver', label: 'initial approver key' },
  ]);
  if (keyError) {
    res.status(500).json({ error: keyError.message });
    return;
  }

  res.status(201).json({
    organization: org,
    api_key: rawKey,
    api_key_role: 'agent',
    approver_key: approverKey,
    warning: 'Store these keys now. They are shown once and cannot be recovered (only their hashes are kept). Give api_key to the agent; keep approver_key with the human approver — never in the agent\'s environment.',
  });
});

// Tombstone formal: la organización se neutraliza, nunca se borra.
// Las filas (y el audit_log append-only) se retienen.
router.delete('/:id', async (req: Request, res: Response) => {
  if (!(req as any).isAdmin) {
    res.status(403).json({ error: 'Only the global admin key can tombstone organizations' });
    return;
  }

  const parsedId = z.string().uuid().safeParse(req.params.id);
  if (!parsedId.success) {
    res.status(400).json({ error: 'Invalid organization id' });
    return;
  }

  const { data: org, error: findError } = await supabase
    .from('organizations')
    .select('id, name, slug')
    .eq('id', parsedId.data)
    .is('deleted_at', null)
    .maybeSingle();

  if (findError || !org) {
    res.status(404).json({ error: 'Organization not found or already tombstoned' });
    return;
  }

  const deletedAt = new Date().toISOString();
  const { error } = await supabase
    .from('organizations')
    .update({
      api_key_hash: null,
      telegram_chat_id: null,
      telegram_bot_token: null,
      deleted_at: deletedAt,
    })
    .eq('id', org.id);

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }

  await logAudit(
    'org.tombstoned',
    'organization',
    org.id,
    'admin:rest',
    'admin',
    {
      slug: org.slug,
      deleted_at: deletedAt,
      note: 'Organizations are tombstoned; append-only audit log is retained',
    },
    org.id
  );

  res.json({ tombstoned: org.id, deleted_at: deletedAt });
});

// Mint an additional role-scoped key for a tenant (admin only). Raw key returned once.
router.post('/:id/keys', async (req: Request, res: Response) => {
  if (!(req as any).isAdmin) {
    res.status(403).json({ error: 'Only the global admin key can mint tenant keys' });
    return;
  }
  const parsedId = z.string().uuid().safeParse(req.params.id);
  const parsed = z.object({ role: z.enum(['agent', 'approver']), label: z.string().max(200).optional() }).safeParse(req.body);
  if (!parsedId.success || !parsed.success) {
    res.status(400).json({ error: 'Invalid input: { role: "agent" | "approver", label?: string }' });
    return;
  }
  const { data: org } = await supabase.from('organizations').select('id').eq('id', parsedId.data).is('deleted_at', null).maybeSingle();
  if (!org) {
    res.status(404).json({ error: 'Organization not found' });
    return;
  }
  const raw = `${parsed.data.role === 'approver' ? 'reins_appr' : 'reins_live'}_${randomBytes(32).toString('base64url')}`;
  const { data: key, error } = await supabase
    .from('api_keys')
    .insert({ organization_id: org.id, key_hash: hashKey(raw), role: parsed.data.role, label: parsed.data.label ?? null })
    .select('id, role, label, created_at')
    .single();
  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  await logAudit('key.created', 'api_key', key.id, 'admin:rest', 'admin', { role: key.role, label: key.label }, org.id);
  res.status(201).json({ key: raw, ...key, warning: 'Shown once. Only the hash is stored.' });
});

// Revoke a tenant key (admin only).
router.delete('/:id/keys/:keyId', async (req: Request, res: Response) => {
  if (!(req as any).isAdmin) {
    res.status(403).json({ error: 'Only the global admin key can revoke tenant keys' });
    return;
  }
  const { data, error } = await supabase
    .from('api_keys')
    .update({ revoked_at: new Date().toISOString() })
    .eq('id', req.params.keyId)
    .eq('organization_id', req.params.id)
    .select('id, role')
    .single();
  if (error || !data) {
    res.status(404).json({ error: 'Key not found' });
    return;
  }
  await logAudit('key.revoked', 'api_key', data.id, 'admin:rest', 'admin', { role: data.role }, req.params.id);
  res.json({ revoked: data.id });
});

// Telegram approver allowlist. Admin, or an approver key of the same tenant.
router.post('/:id/telegram-approvers', async (req: Request, res: Response) => {
  const caller = callerOf(req);
  const isOwnApprover = caller.role === 'approver' && caller.orgId === req.params.id;
  if (caller.role !== 'admin' && !isOwnApprover) {
    res.status(403).json({ error: 'Requires the admin key or an approver key of this organization; agent keys receive 403.' });
    return;
  }
  const parsed = z.object({ telegram_user_id: z.number().int().positive(), label: z.string().max(200).optional() }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid input: { telegram_user_id: number, label?: string }' });
    return;
  }
  const { data, error } = await supabase
    .from('telegram_approvers')
    .insert({ organization_id: req.params.id, telegram_user_id: parsed.data.telegram_user_id, label: parsed.data.label ?? null })
    .select('organization_id, telegram_user_id, label, created_at')
    .single();
  if (error) {
    res.status(400).json({ error: error.message });
    return;
  }
  const actor = caller.role === 'admin' ? 'admin:rest' : `approver_key:${caller.keyId}`;
  await logAudit('telegram_approver.added', 'organization', req.params.id, actor, caller.role, { telegram_user_id: parsed.data.telegram_user_id }, req.params.id);
  res.status(201).json(data);
});

export { router as orgsRouter };
