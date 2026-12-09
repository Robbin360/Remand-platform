import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import test from 'node:test';
import { canonicalJson } from '../build/services/checkpoint.js';
import { rest, seedTenant, startApp } from './helpers/app.mjs';

const sha = (value) => createHash('sha256').update(value).digest('hex');
let app;

test.before(async () => {
  const keys = generateKeyPairSync('ed25519');
  process.env.REINS_AUDIT_SIGNING_PRIVATE_KEY = keys.privateKey.export({ format: 'pem', type: 'pkcs8' });
  process.env.REINS_AUDIT_CHECKPOINT_KEY_ID = 'hook-installation-test';
  app = await startApp();
});

test.after(async () => {
  await app.close();
  delete process.env.REINS_AUDIT_SIGNING_PRIVATE_KEY;
  delete process.env.REINS_AUDIT_CHECKPOINT_KEY_ID;
});

async function seedInstallation({ revoked = false, lastSeq = 0, lastHash = null } = {}) {
  const tenant = await seedTenant(app.db);
  const installationId = randomUUID();
  const installationToken = `reins_inst_${randomUUID()}`;
  await app.db.query(
    `insert into hook_installations (organization_id, installation_id, token_hash, last_sequence, last_hash, revoked_at)
     values ($1, $2, $3, $4, $5, $6)`,
    [tenant.orgId, installationId, sha(installationToken), lastSeq, lastHash, revoked ? new Date().toISOString() : null],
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
    toolUseId: `install-${seq}`,
    sessionId: 'hook-installation',
    agent: 'agent',
    cwd: '/tmp',
    actionDigest: `sha256:${'a'.repeat(64)}`,
    actionPreview: 'npm test',
    decision: 'ALLOW',
    effect: 'allow',
    engineEffect: 'allow',
    emittedEffect: 'allow',
    ruleId: 'test.allow',
    reason: 'hook installation test',
    policyVersion: 'test-v1',
    policySource: 'local',
    policyHash: `sha256:${'b'.repeat(64)}`,
    latencyMs: 1,
    ...overrides,
  };
  const { hash, ...withoutHash } = body;
  return { ...body, hash: `sha256:${sha(`${prevHash}\n${canonicalJson(withoutHash)}`)}` };
}

async function ingest(tenant, token, entries) {
  const response = await fetch(`${app.base}/v1/audit/ingest`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${tenant.agentKey}`,
      'content-type': 'application/json',
      'x-reins-installation-token': token,
    },
    body: JSON.stringify({ entries }),
  });
  const body = await response.json().catch(() => ({}));
  return { status: response.status, body };
}

test('duplicate installation registration returns 409', async () => {
  const { tenant, installationId } = await seedInstallation();
  const first = await rest(app.base, tenant.approverKey, 'POST', '/v1/hook-installations', { installationId, label: 'duplicate-test' });
  assert.equal(first.status, 409);
  assert.match(first.body.error, /already registered/i);
});

test('rotate invalidates old token and accepts the new one', async () => {
  const { tenant, installationId, installationToken } = await seedInstallation();
  const firstEntry = makeEntry(installationId, 1, 'GENESIS');
  const firstIngest = await ingest(tenant, installationToken, [firstEntry]);
  assert.equal(firstIngest.status, 200);

  const rotate = await rest(app.base, tenant.approverKey, 'POST', `/v1/hook-installations/${tenant.orgId}/${installationId}/rotate`, {});
  assert.equal(rotate.status, 201, JSON.stringify(rotate.body));
  assert.notEqual(rotate.body.installationToken, installationToken);
  const newToken = rotate.body.installationToken;

  const secondEntry = makeEntry(installationId, 2, firstEntry.hash);
  const oldTokenIngest = await ingest(tenant, installationToken, [secondEntry]);
  assert.equal(oldTokenIngest.status, 403);
  assert.match(oldTokenIngest.body.error, /invalid hook installation token/);

  const newTokenIngest = await ingest(tenant, newToken, [secondEntry]);
  assert.equal(newTokenIngest.status, 200, JSON.stringify(newTokenIngest.body));
  assert.equal(newTokenIngest.body.acceptedSeq, 2);
});

test('revoked installation rejects ingest with 403', async () => {
  const { tenant, installationId, installationToken } = await seedInstallation();
  const revoke = await rest(app.base, tenant.approverKey, 'DELETE', `/v1/hook-installations/${tenant.orgId}/${installationId}/revoke`, undefined);
  assert.equal(revoke.status, 200, JSON.stringify(revoke.body));

  const entry = makeEntry(installationId, 1, 'GENESIS');
  const response = await ingest(tenant, installationToken, [entry]);
  assert.equal(response.status, 403);
  assert.match(response.body.error, /invalid hook installation token/);
});

test('revoked installation can be re-registered without breaking the WAL head', async () => {
  const { tenant, installationId } = await seedInstallation({ revoked: true, lastSeq: 5, lastHash: `sha256:${'e'.repeat(64)}` });
  const stateBefore = (await app.db.query(
    `select last_sequence, last_hash from hook_installations where organization_id=$1 and installation_id=$2`,
    [tenant.orgId, installationId],
  )).rows[0];

  const reregister = await rest(app.base, tenant.approverKey, 'POST', '/v1/hook-installations', { installationId, label: 'owner-local-v2' });
  assert.equal(reregister.status, 200, JSON.stringify(reregister.body));
  assert.notEqual(reregister.body.installationToken, undefined);

  const stateAfter = (await app.db.query(
    `select last_sequence, last_hash, revoked_at from hook_installations where organization_id=$1 and installation_id=$2`,
    [tenant.orgId, installationId],
  )).rows[0];
  assert.equal(stateAfter.last_sequence, stateBefore.last_sequence);
  assert.equal(stateAfter.last_hash, stateBefore.last_hash);
  assert.equal(stateAfter.revoked_at, null);

  const next = makeEntry(installationId, 6, `sha256:${'e'.repeat(64)}`);
  const response = await ingest(tenant, reregister.body.installationToken, [next]);
  assert.equal(response.status, 200, JSON.stringify(response.body));
  assert.equal(response.body.acceptedSeq, 6);
});

test('agent key cannot rotate an installation', async () => {
  const { tenant, installationId } = await seedInstallation();
  const rotate = await rest(app.base, tenant.agentKey, 'POST', `/v1/hook-installations/${tenant.orgId}/${installationId}/rotate`, {});
  assert.equal(rotate.status, 403);
  assert.match(rotate.body.error, /agent keys receive 403/);
});