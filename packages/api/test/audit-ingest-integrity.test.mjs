import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import test from 'node:test';
import { canonicalJson } from '../build/services/checkpoint.js';
import { seedTenant, startApp } from './helpers/app.mjs';

const sha = (value) => createHash('sha256').update(value).digest('hex');
let app;

test.before(async () => {
  const keys = generateKeyPairSync('ed25519');
  process.env.REINS_AUDIT_SIGNING_PRIVATE_KEY = keys.privateKey.export({ format: 'pem', type: 'pkcs8' });
  process.env.REINS_AUDIT_CHECKPOINT_KEY_ID = 'audit-integrity-test';
  app = await startApp();
});

test.after(async () => {
  await app.close();
  delete process.env.REINS_AUDIT_SIGNING_PRIVATE_KEY;
  delete process.env.REINS_AUDIT_CHECKPOINT_KEY_ID;
});

async function seedInstallation({ lastSeq = 0, lastHash = null } = {}) {
  const tenant = await seedTenant(app.db);
  const installationId = randomUUID();
  const installationToken = `reins_inst_${randomUUID()}`;
  await app.db.query(
    `insert into hook_installations (organization_id, installation_id, token_hash, last_sequence, last_hash)
     values ($1, $2, $3, $4, $5)`,
    [tenant.orgId, installationId, sha(installationToken), lastSeq, lastHash],
  );
  return { tenant, installationId, installationToken };
}

function makeEntry(installationId, seq, prevHash, overrides = {}) {
  const body = {
    schema: 'reins.audit.v1',
    installationId,
    seq,
    prevHash,
    ts: '2026-12-08T00:00:00.000Z',
    event: 'decision',
    tool: 'Bash',
    toolUseId: `use-${seq}`,
    sessionId: 'audit-integrity',
    agent: 'audit-integrity-agent',
    cwd: '/tmp',
    actionDigest: `sha256:${'a'.repeat(64)}`,
    actionPreview: 'npm test',
    decision: 'ALLOW',
    effect: 'allow',
    engineEffect: 'allow',
    emittedEffect: 'allow',
    ruleId: 'test.allow',
    reason: 'valid integrity test entry',
    policyVersion: 'test-v1',
    policySource: 'local',
    policyHash: `sha256:${'b'.repeat(64)}`,
    latencyMs: 1,
    ...overrides,
  };
  const { hash, ...withoutHash } = body;
  const computed = `sha256:${sha(`${prevHash}\n${canonicalJson(withoutHash)}`)}`;
  return { ...body, hash: computed };
}

function ingest(base, key, entries, token) {
  return fetch(`${base}/v1/audit/ingest`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${key}`,
      'content-type': 'application/json',
      ...(token ? { 'x-reins-installation-token': token } : {}),
    },
    body: JSON.stringify({ entries }),
  }).then(async (response) => ({
    status: response.status,
    body: await response.json().catch(() => ({})),
  }));
}

test('agent key without an installation token calling ingest receives 403', async () => {
  const { tenant, installationId } = await seedInstallation();
  const entry = makeEntry(installationId, 1, 'GENESIS');
  const response = await ingest(app.base, tenant.agentKey, [entry], null);
  assert.equal(response.status, 403);
  assert.match(response.body.error, /installation token/);
});

test('a valid hook batch is accepted, chained, signed, and advances installation state', async () => {
  const { tenant, installationId, installationToken } = await seedInstallation();
  const first = makeEntry(installationId, 1, 'GENESIS');
  const second = makeEntry(installationId, 2, first.hash);
  const response = await ingest(app.base, tenant.agentKey, [first, second], installationToken);
  assert.equal(response.status, 200, JSON.stringify(response.body));
  assert.equal(response.body.acceptedSeq, 2);
  assert.equal(response.body.checkpoint.schema, 'reins.audit-checkpoint.v1');
  assert.deepEqual(response.body.policyMismatches, []);

  const state = (await app.db.query(
    `select last_sequence, last_hash from hook_installations where organization_id=$1 and installation_id=$2`,
    [tenant.orgId, installationId],
  )).rows[0];
  assert.equal(state.last_sequence, 2);
  assert.equal(state.last_hash, second.hash);
});

test('a non-contiguous head is rejected with an explicit gap error and nothing is inserted', async () => {
  const { tenant, installationId, installationToken } = await seedInstallation();
  const first = makeEntry(installationId, 1, 'GENESIS');
  const second = makeEntry(installationId, 2, first.hash);
  const acknowledged = await ingest(app.base, tenant.agentKey, [first, second], installationToken);
  assert.equal(acknowledged.status, 200);

  const third = makeEntry(installationId, 3, second.hash);
  const fifth = makeEntry(installationId, 5, third.hash);
  const response = await ingest(app.base, tenant.agentKey, [third, fifth], installationToken);
  assert.equal(response.status, 409);
  assert.match(response.body.error, /gap detected: expected 4, got 5/);

  const rows = (await app.db.query(
    `select count(*)::int as n from audit_log where organization_id=$1 and entity_id=$2 and metadata->>'seq' in ('3','4','5')`,
    [tenant.orgId, installationId],
  )).rows[0].n;
  assert.equal(rows, 0);
});

test('a broken hash chain is rejected', async () => {
  const { tenant, installationId, installationToken } = await seedInstallation();
  const first = makeEntry(installationId, 1, 'GENESIS');
  const second = makeEntry(installationId, 2, first.hash);
  assert.equal((await ingest(app.base, tenant.agentKey, [first, second], installationToken)).status, 200);

  const third = makeEntry(installationId, 3, second.hash);
  const brokenFourth = makeEntry(installationId, 4, `sha256:${'c'.repeat(64)}`);
  const response = await ingest(app.base, tenant.agentKey, [third, brokenFourth], installationToken);
  assert.equal(response.status, 409);
  assert.match(response.body.error, /chain mismatch: sequence 4 prevHash does not match sequence 3/);
});

test('a sequence below the last signed sequence is rejected as rollback', async () => {
  const { tenant, installationId, installationToken } = await seedInstallation();
  const first = makeEntry(installationId, 1, 'GENESIS');
  const second = makeEntry(installationId, 2, first.hash);
  assert.equal((await ingest(app.base, tenant.agentKey, [first, second], installationToken)).status, 200);

  const rollback = makeEntry(installationId, 1, 'GENESIS');
  const response = await ingest(app.base, tenant.agentKey, [rollback], installationToken);
  assert.equal(response.status, 409);
  assert.match(response.body.error, /rollback detected/);
});

test('a concurrent lower replay after accepted seq 5 never lowers last_sequence', async () => {
  const { tenant, installationId, installationToken } = await seedInstallation();
  const first = makeEntry(installationId, 1, 'GENESIS');
  const second = makeEntry(installationId, 2, first.hash);
  const third = makeEntry(installationId, 3, second.hash);
  const fourth = makeEntry(installationId, 4, third.hash);
  const fifth = makeEntry(installationId, 5, fourth.hash);
  assert.equal((await ingest(app.base, tenant.agentKey, [first, second, third, fourth, fifth], installationToken)).status, 200);

  const replayThird = makeEntry(installationId, 3, second.hash);
  const replayResponse = await ingest(app.base, tenant.agentKey, [replayThird], installationToken);
  assert.equal(replayResponse.status, 409);
  assert.match(replayResponse.body.error, /rollback detected/);

  const stateAfterReplay = (await app.db.query(
    `select last_sequence, last_hash from hook_installations where organization_id=$1 and installation_id=$2`,
    [tenant.orgId, installationId],
  )).rows[0];
  assert.equal(stateAfterReplay.last_sequence, 5);
  assert.equal(stateAfterReplay.last_hash, fifth.hash);

  const sixth = makeEntry(installationId, 6, fifth.hash);
  const nextResponse = await ingest(app.base, tenant.agentKey, [sixth], installationToken);
  assert.equal(nextResponse.status, 200, JSON.stringify(nextResponse.body));
  assert.equal(nextResponse.body.acceptedSeq, 6);
});

test('a legitimate concurrent replay returns idempotent 200 when the conditional update touches zero rows', async (t) => {
  const { tenant, installationId, installationToken } = await seedInstallation();
  const first = makeEntry(installationId, 1, 'GENESIS');
  const second = makeEntry(installationId, 2, first.hash);
  const third = makeEntry(installationId, 3, second.hash);
  const fourth = makeEntry(installationId, 4, third.hash);
  const fifth = makeEntry(installationId, 5, fourth.hash);
  assert.equal((await ingest(app.base, tenant.agentKey, [first, second, third, fourth, fifth], installationToken)).status, 200);

  // Simulate a request that read the stale pre-seq-5 row, while a concurrent
  // request commits seq 5 before this request's conditional update runs.
  await app.db.query(
    `update hook_installations set last_sequence=4, last_hash=$1, updated_at=now() where organization_id=$2 and installation_id=$3`,
    [fourth.hash, tenant.orgId, installationId],
  );

  const fakeSupabase = globalThis.__REINS_FAKE_SUPABASE__;
  const originalFrom = fakeSupabase.from;
  fakeSupabase.from = (table) => {
    const query = originalFrom(table);
    if (table !== 'hook_installations') return query;
    const originalUpdate = query.update.bind(query);
    query.update = (...args) => {
      originalUpdate(...args);
      return {
        eq() { return this; },
        lt() { return this; },
        select() { return this; },
        then(resolve, reject) {
          app.db.query(
            `update hook_installations set last_sequence=$1, last_hash=$2, updated_at=now() where organization_id=$3 and installation_id=$4`,
            [fifth.seq, fifth.hash, tenant.orgId, installationId],
          ).then(() => resolve({ data: [], error: null }), reject);
        },
      };
    };
    return query;
  };

  try {
    const response = await ingest(app.base, tenant.agentKey, [fifth], installationToken);
    assert.equal(response.status, 200, JSON.stringify(response.body));
    assert.equal(response.body.acceptedSeq, 5);
    assert.equal(response.body.checkpoint.seq, 5);
    assert.equal(response.body.checkpoint.hash, fifth.hash);
  } finally {
    fakeSupabase.from = originalFrom;
  }

  const state = (await app.db.query(
    `select last_sequence, last_hash from hook_installations where organization_id=$1 and installation_id=$2`,
    [tenant.orgId, installationId],
  )).rows[0];
  assert.equal(state.last_sequence, 5);
  assert.equal(state.last_hash, fifth.hash);
});

test('a replay with a different hash is rejected as chain mismatch', async () => {
  const { tenant, installationId, installationToken } = await seedInstallation();
  const first = makeEntry(installationId, 1, 'GENESIS');
  const second = makeEntry(installationId, 2, first.hash);
  assert.equal((await ingest(app.base, tenant.agentKey, [first, second], installationToken)).status, 200);

  const conflictingReplay = makeEntry(installationId, 2, first.hash, { reason: 'different hash for same sequence' });
  const response = await ingest(app.base, tenant.agentKey, [conflictingReplay], installationToken);
  assert.equal(response.status, 409);
  assert.match(response.body.error, /chain mismatch/);
});

test('an ALLOW without policy provenance is accepted but annotated as policy-mismatch', async () => {
  const { tenant, installationId, installationToken } = await seedInstallation();
  const entry = makeEntry(installationId, 1, 'GENESIS', { policyHash: undefined });
  const response = await ingest(app.base, tenant.agentKey, [entry], installationToken);
  assert.equal(response.status, 200, JSON.stringify(response.body));
  assert.equal(response.body.acceptedSeq, 1);
  assert.equal(response.body.policyMismatches.length, 1);
  assert.equal(response.body.policyMismatches[0].mismatch, 'allow-without-policy-hash');

  const mismatch = (await app.db.query(
    `select count(*)::int as n from audit_log where organization_id=$1 and event_type='hook.ingest.policy-mismatch' and metadata->>'seq'='1'`,
    [tenant.orgId],
  )).rows[0].n;
  assert.equal(mismatch, 1);
});