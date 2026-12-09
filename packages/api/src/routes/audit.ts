import { Router, Request, Response } from 'express';
import { createHash } from 'node:crypto';
import { supabase } from '../lib/supabase.js';
import { logAudit } from '../services/audit.js';
import { hashesEqual } from '../lib/keys.js';
import {
  HOOK_GENESIS_HASH,
  policyMismatchForEntry,
  signCheckpoint,
  validateIngestBatch,
  validateIngestEntries,
  type HookAuditEntry,
} from '../services/checkpoint.js';

const router = Router();

function firstHeaderValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

async function reconcileNoAdvance(
  organizationId: string,
  entry: HookAuditEntry
): Promise<
  | { ok: true; acceptedSeq: number; expectedSeq: number; previousHash: string }
  | { ok: false; status: number; error: string; acceptedSeq: number }
> {
  const currentLookup = await supabase
    .from('hook_installations')
    .select('last_sequence, last_hash')
    .eq('organization_id', organizationId)
    .eq('installation_id', entry.installationId)
    .maybeSingle();
  if (currentLookup.error) {
    return { ok: false, status: 500, error: currentLookup.error.message, acceptedSeq: 0 };
  }
  const currentSeqRaw = Number(currentLookup.data?.last_sequence ?? 0);
  const currentSeq = Number.isSafeInteger(currentSeqRaw) && currentSeqRaw > 0 ? currentSeqRaw : 0;
  const currentHash = currentSeq > 0 && currentLookup.data?.last_hash ? currentLookup.data.last_hash : HOOK_GENESIS_HASH;

  if (currentSeq >= entry.seq && currentHash === entry.hash) {
    return { ok: true, acceptedSeq: entry.seq, expectedSeq: entry.seq, previousHash: entry.hash };
  }
  if (currentSeq < entry.seq) {
    return {
      ok: false,
      status: 409,
      error: `gap detected: expected ${currentSeq + 1}, got ${entry.seq}`,
      acceptedSeq: currentSeq,
    };
  }
  return {
    ok: false,
    status: 409,
    error: `chain mismatch: sequence ${entry.seq} received hash differs from acknowledged sequence ${currentSeq}`,
    acceptedSeq: currentSeq,
  };
}

router.post('/ingest', async (req: Request, res: Response) => {
  const privateKey = process.env.REINS_AUDIT_SIGNING_PRIVATE_KEY;
  const keyId = process.env.REINS_AUDIT_CHECKPOINT_KEY_ID ?? 'reins-audit-root-2026-12';
  if (!privateKey) {
    res.status(503).json({ error: 'audit checkpoint signing is not configured' });
    return;
  }
  if (!(req as any).isTenant || !(req as any).orgId) {
    res.status(403).json({ error: 'audit ingest requires a tenant API key' });
    return;
  }
  const { entries, error } = validateIngestEntries(req.body?.entries);
  if (error) {
    res.status(400).json({ error });
    return;
  }

  const organizationId = (req as any).orgId as string;
  const installationToken = firstHeaderValue(req.headers['x-reins-installation-token']);
  if (!installationToken) {
    res.status(403).json({ error: 'audit ingest requires a hook installation token' });
    return;
  }

  const installationId = entries[0].installationId;
  const installationLookup = await supabase
    .from('hook_installations')
    .select('organization_id, installation_id, token_hash, revoked_at, last_sequence, last_hash')
    .eq('organization_id', organizationId)
    .eq('installation_id', installationId)
    .maybeSingle();

  if (installationLookup.error) {
    res.status(500).json({ error: installationLookup.error.message });
    return;
  }

  const installation = installationLookup.data as {
    token_hash?: string;
    revoked_at?: string | null;
    last_sequence?: number | string | null;
    last_hash?: string | null;
  } | null;
  const tokenHash = createHash('sha256').update(installationToken).digest('hex');
  if (!installation || installation.revoked_at || !hashesEqual(tokenHash, installation.token_hash)) {
    res.status(403).json({ error: 'invalid hook installation token' });
    return;
  }

  const lastSeq = Number(installation.last_sequence ?? 0);
  const state = {
    lastSeq: Number.isSafeInteger(lastSeq) && lastSeq > 0 ? lastSeq : 0,
    lastHash: lastSeq > 0 && installation.last_hash ? installation.last_hash : HOOK_GENESIS_HASH,
  };
  const batchValidation = validateIngestBatch(entries, state);
  if (!batchValidation.ok) {
    res.status(409).json({ error: batchValidation.error, acceptedSeq: state.lastSeq });
    return;
  }

  let acceptedSeq = 0;
  let acknowledged: HookAuditEntry | null = null;
  const policyMismatches: Array<{ seq: number; mismatch: string }> = [];
  let expectedSeq = state.lastSeq;
  let previousHash = state.lastHash;

  for (const entry of entries) {
    if (entry.seq < expectedSeq) {
      res.status(409).json({ error: `rollback detected: last sequence ${expectedSeq}, received ${entry.seq}`, acceptedSeq });
      return;
    }

    if (entry.seq === expectedSeq && entry.hash === previousHash) {
      // Idempotent replay of the exact already-acknowledged head.
      acceptedSeq = entry.seq;
      acknowledged = entry;
      continue;
    }

    const lookup = await supabase
      .from('audit_log')
      .select('id,metadata')
      .eq('event_type', 'hook.wal')
      .eq('entity_type', 'installation')
      .eq('entity_id', entry.installationId)
      .eq('organization_id', organizationId)
      .eq('metadata->>seq', entry.seq)
      .maybeSingle();

    if (lookup.error) {
      res.status(500).json({ error: lookup.error.message, acceptedSeq });
      return;
    }
    if (lookup.data) {
      const existing = lookup.data.metadata as { hash?: string };
      if (existing?.hash !== entry.hash) {
        res.status(409).json({ error: `installationId+seq ${entry.seq} already exists with a different hash`, acceptedSeq });
        return;
      }
      acceptedSeq = entry.seq;
      acknowledged = entry;
      expectedSeq = entry.seq;
      previousHash = entry.hash;
      const { data: advanced, error: advanceError } = await supabase
        .from('hook_installations')
        .update({ last_sequence: entry.seq, last_hash: entry.hash, updated_at: new Date().toISOString() })
        .eq('organization_id', organizationId)
        .eq('installation_id', entry.installationId)
        .lt('last_sequence', entry.seq)
        .select('last_sequence');
      if (advanceError) {
        res.status(500).json({ error: advanceError.message, acceptedSeq });
        return;
      }
      if (!advanced || advanced.length !== 1) {
        const reconciled = await reconcileNoAdvance(organizationId, entry);
        if (!reconciled.ok) {
          res.status(reconciled.status).json({ error: reconciled.error, acceptedSeq: reconciled.acceptedSeq });
          return;
        }
        acceptedSeq = reconciled.acceptedSeq;
        acknowledged = entry;
        expectedSeq = reconciled.expectedSeq;
        previousHash = reconciled.previousHash;
        continue;
      }
      continue;
    }

    const insert = await supabase.from('audit_log').insert({
      event_type: 'hook.wal',
      entity_type: 'installation',
      entity_id: entry.installationId,
      actor: 'reins-hook',
      actor_role: 'hook',
      metadata: entry,
      organization_id: organizationId,
    });
    if (insert.error) {
      // A concurrent replay may have inserted the same key after our lookup.
      if (insert.error.code === '23505') {
        const conflict = await supabase
          .from('audit_log')
          .select('metadata')
          .eq('event_type', 'hook.wal')
          .eq('entity_type', 'installation')
          .eq('entity_id', entry.installationId)
          .eq('organization_id', organizationId)
          .eq('metadata->>seq', entry.seq)
          .maybeSingle();
        if (conflict.error) {
          res.status(500).json({ error: conflict.error.message, acceptedSeq });
          return;
        }
        if ((conflict.data?.metadata as { hash?: string } | null)?.hash !== entry.hash) {
          res.status(409).json({ error: `installationId+seq ${entry.seq} already exists with a different hash`, acceptedSeq });
          return;
        }
        acceptedSeq = entry.seq;
        acknowledged = entry;
        expectedSeq = entry.seq;
        previousHash = entry.hash;
        continue;
      }
      res.status(500).json({ error: insert.error.message, acceptedSeq });
      return;
    }

    const { data: advanced, error: advanceError } = await supabase
      .from('hook_installations')
      .update({ last_sequence: entry.seq, last_hash: entry.hash, updated_at: new Date().toISOString() })
      .eq('organization_id', organizationId)
      .eq('installation_id', entry.installationId)
      .lt('last_sequence', entry.seq)
      .select('last_sequence');
    if (advanceError) {
      res.status(500).json({ error: advanceError.message, acceptedSeq });
      return;
    }
    if (!advanced || advanced.length !== 1) {
      const reconciled = await reconcileNoAdvance(organizationId, entry);
      if (!reconciled.ok) {
        res.status(reconciled.status).json({ error: reconciled.error, acceptedSeq: reconciled.acceptedSeq });
        return;
      }
      acceptedSeq = reconciled.acceptedSeq;
      acknowledged = entry;
      expectedSeq = reconciled.expectedSeq;
      previousHash = reconciled.previousHash;
      continue;
    }

    acceptedSeq = entry.seq;
    acknowledged = entry;
    expectedSeq = entry.seq;
    previousHash = entry.hash;

    const mismatch = policyMismatchForEntry(entry);
    if (mismatch) policyMismatches.push({ seq: entry.seq, mismatch });
  }

  if (!acknowledged) {
    res.status(500).json({ error: 'no entry was acknowledged', acceptedSeq });
    return;
  }

  for (const mismatch of policyMismatches) {
    await logAudit(
      'hook.ingest.policy-mismatch',
      'hook_installation',
      null,
      'reins-ingest',
      'system',
      { installationId, seq: mismatch.seq, mismatch: mismatch.mismatch },
      organizationId
    );
  }

  res.json({
    acceptedSeq,
    policyMismatches,
    checkpoint: signCheckpoint(acknowledged, privateKey, keyId),
  });
});

router.get('/', async (req: Request, res: Response) => {
  const limit = Math.min(parseInt(req.query.limit as string) || 50, 200);
  const orgId = (req as any).orgId ?? null;
  const actor = (req as any).isAdmin ? 'admin:rest' : 'tenant:rest';
  let query = supabase
    .from('audit_log_attributed')
    .select('*')
    .order('created_at', { ascending: false })
    .limit(limit);

  if (orgId) query = query.eq('organization_id', orgId);

  const { data, error } = await query;

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }

  await logAudit('audit.read', 'audit_log', null, actor, null, {
    limit,
    rows: data?.length ?? 0,
  }, orgId);

  res.json(data);
});

router.get('/purchase/:id', async (req: Request, res: Response) => {
  const orgId = (req as any).orgId ?? null;
  let query = supabase
    .from('audit_log_attributed')
    .select('*')
    .eq('entity_type', 'action_request')
    .eq('entity_id', req.params.id)
    .order('created_at', { ascending: true });

  if (orgId) query = query.eq('organization_id', orgId);

  const { data, error } = await query;

  if (error) {
    res.status(500).json({ error: error.message });
    return;
  }
  res.json(data);
});

export { router as auditRouter };
