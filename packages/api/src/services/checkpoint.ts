import { createHash, createPrivateKey, sign } from 'node:crypto';

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortValue);
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      if (record[key] !== undefined) sorted[key] = sortValue(record[key]);
    }
    return sorted;
  }
  return value;
}

/** Same canonical JSON contract as @reins/policy-engine. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

export interface HookAuditEntry {
  schema?: string;
  installationId: string;
  seq: number;
  hash: string;
  prevHash?: string;
  ts: string;
  event?: string;
  effect?: string;
  emittedEffect?: string;
  policyHash?: string;
  policyVersion?: string;
  policySource?: string;
  [key: string]: unknown;
}

export interface AuditCheckpoint {
  schema: 'reins.audit-checkpoint.v1';
  installationId: string;
  seq: number;
  hash: string;
  issuedAt: string;
  keyId: string;
  signature: string;
}

export const HOOK_GENESIS_HASH = 'GENESIS';

export interface InstallationChainState {
  lastSeq: number;
  lastHash: string;
}

/** Recompute the same hash the local hook writes for one WAL record. */
export function expectedAuditRecordHash(entry: HookAuditEntry): string {
  const body: Record<string, unknown> = { ...entry };
  delete body.hash;
  return `sha256:${createHash('sha256').update(`${entry.prevHash}\n${canonicalJson(body)}`).digest('hex')}`;
}

/**
 * Validate sequence continuity and hash chaining against the last state the
 * server has already accepted for this installation. Replaying the exact
 * already-acknowledged head is idempotent; lower sequences are rollback and
 * future non-contiguous sequences are gaps.
 */
export function validateIngestBatch(entries: HookAuditEntry[], state: InstallationChainState): { ok: true } | { ok: false; error: string } {
  if (entries.length === 0) return { ok: false, error: 'entries must contain between 1 and 100 records' };
  let previousSeq = state.lastSeq;
  let previousHash = state.lastHash;

  for (const entry of entries) {
    if (entry.seq < previousSeq) {
      return { ok: false, error: `rollback detected: installation ${entry.installationId} last sequence ${previousSeq}, received ${entry.seq}` };
    }
    if (entry.seq === previousSeq) {
      // Idempotent replay of the exact previously acknowledged head.
      if (entry.hash !== previousHash) {
        return { ok: false, error: `chain mismatch: sequence ${entry.seq} was already acknowledged with a different hash` };
      }
      continue;
    }
    if (entry.seq !== previousSeq + 1) {
      return { ok: false, error: `gap detected: expected ${previousSeq + 1}, got ${entry.seq}` };
    }
    if (typeof entry.prevHash !== 'string' || entry.prevHash === '') {
      return { ok: false, error: `chain mismatch: sequence ${entry.seq} is missing prevHash` };
    }
    if (entry.prevHash !== previousHash) {
      return { ok: false, error: `chain mismatch: sequence ${entry.seq} prevHash does not match sequence ${previousSeq}` };
    }
    const expectedHash = expectedAuditRecordHash(entry);
    if (entry.hash !== expectedHash) {
      return { ok: false, error: `chain mismatch: sequence ${entry.seq} hash does not match prevHash and record body` };
    }
    previousSeq = entry.seq;
    previousHash = entry.hash;
  }
  return { ok: true };
}

/**
 * Best-effort policy coherence for local hook decisions. The server cannot
 * reconstruct the exact local command envelope from the WAL entry, so this is
 * not a policy oracle: it flags obviously incoherent ALLOW metadata without
 * rejecting the ingest.
 */
export function policyMismatchForEntry(entry: HookAuditEntry): string | null {
  if (entry.event !== 'decision') return null;
  const effect = entry.emittedEffect ?? entry.effect;
  if (effect !== 'allow' && effect !== 'deny' && effect !== 'ask') {
    return `invalid-effect:${String(effect ?? 'missing')}`;
  }
  if (effect === 'allow') {
    if (typeof entry.policyHash !== 'string' || entry.policyHash.trim() === '') return 'allow-without-policy-hash';
    if (typeof entry.policyVersion !== 'string' || entry.policyVersion.trim() === '') return 'allow-without-policy-version';
    if (typeof entry.policySource !== 'string' || entry.policySource.trim() === '') return 'allow-without-policy-source';
  }
  return null;
}

export function validateIngestEntries(raw: unknown): { entries: HookAuditEntry[]; error?: string } {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 100) {
    return { entries: [], error: 'entries must contain between 1 and 100 records' };
  }
  const entries = raw as HookAuditEntry[];
  let installationId: string | null = null;
  let previousSeq = 0;
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return { entries: [], error: 'each entry must be an object' };
    }
    if (entry.schema !== 'reins.audit.v1') return { entries: [], error: 'entry schema must be reins.audit.v1' };
    if (typeof entry.installationId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(entry.installationId)) {
      return { entries: [], error: 'installationId must be a valid UUID' };
    }
    if (installationId !== null && entry.installationId !== installationId) {
      return { entries: [], error: 'a batch must contain one installationId' };
    }
    installationId = entry.installationId;
    if (!Number.isSafeInteger(entry.seq) || entry.seq <= previousSeq) {
      return { entries: [], error: 'entry seq values must be strictly increasing' };
    }
    previousSeq = entry.seq;
    if (typeof entry.hash !== 'string' || !/^sha256:[a-f0-9]{64}$/i.test(entry.hash)) {
      return { entries: [], error: 'invalid entry hash' };
    }
    // Historical timestamps are accepted: offline backlog is expected.
    if (typeof entry.ts !== 'string' || Number.isNaN(Date.parse(entry.ts))) {
      return { entries: [], error: 'entry ts must be an ISO timestamp' };
    }
  }
  return { entries };
}

export function signCheckpoint(entry: HookAuditEntry, privateKeyPem: string, keyId: string): AuditCheckpoint {
  const body = {
    schema: 'reins.audit-checkpoint.v1' as const,
    installationId: entry.installationId,
    seq: entry.seq,
    hash: entry.hash,
    issuedAt: new Date().toISOString(),
    keyId,
  };
  const privateKey = createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('checkpoint key must be Ed25519');
  return {
    ...body,
    signature: sign(null, Buffer.from(canonicalJson(body)), privateKey).toString('base64'),
  };
}
