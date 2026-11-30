import { Router, Request, Response } from 'express';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { supabase } from '../lib/supabase.js';
import { hashKey } from '../lib/keys.js';
import { logAudit } from '../services/audit.js';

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

  // API key del tenant: la en claro se devuelve UNA sola vez (solo queda el hash)
  const rawKey = `reins_live_${randomBytes(32).toString('base64url')}`;
  const keyHash = hashKey(rawKey);

  const { data: org, error } = await supabase
    .from('organizations')
    .insert({ name, slug, api_key_hash: keyHash })
    .select('id, name, slug')
    .single();

  if (error) {
    res.status(400).json({ error: error.message });
    return;
  }

  res.status(201).json({
    organization: org,
    api_key: rawKey,
    warning: 'Store this key now. It is shown once and cannot be recovered (only its hash is kept).',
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

  let { data: org, error: findError } = await supabase
    .from('organizations')
    .select('id, name, slug')
    .eq('id', parsedId.data)
    .is('deleted_at', null)
    .maybeSingle();

  if (findError?.message?.includes('deleted_at')) {
    ({ data: org, error: findError } = await supabase
      .from('organizations')
      .select('id, name, slug')
      .eq('id', parsedId.data)
      .maybeSingle());
  }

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
    if (error.message.includes('deleted_at')) {
      res.status(503).json({ error: 'Tombstone pending migration: apply organizations.deleted_at from schema.sql' });
      return;
    }
    res.status(500).json({ error: error.message });
    return;
  }

  await logAudit(
    'org.tombstoned',
    'organization',
    org.id,
    'admin:rest',
    'human',
    {
      slug: org.slug,
      deleted_at: deletedAt,
      note: 'Organizations are tombstoned; append-only audit log is retained',
    },
    org.id
  );

  res.json({ tombstoned: org.id, deleted_at: deletedAt });
});

export { router as orgsRouter };
