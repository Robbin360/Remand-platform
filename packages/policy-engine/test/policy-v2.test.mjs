import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import {
  createBaselinePolicy,
  hashPolicyV2Document,
  policyV2SigningPayload,
  signCanonicalJson,
  signPolicyV2,
  TrustStore,
  validatePolicy,
  verifyCanonicalJson,
} from '../build/index.js';

const NOW = new Date('2026-06-01T12:00:00.000Z');
const iso = (offsetMs) => new Date(NOW.getTime() + offsetMs).toISOString();
const HOUR = 60 * 60 * 1000;
const MINUTE = 60 * 1000;

function generateKey(keyId) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    keyId,
    privateKey,
    publicKey: publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
  };
}

const primary = generateKey('primary');
const secondary = generateKey('secondary');
const attacker = generateKey('attacker');
const trustStore = new TrustStore([
  { keyId: primary.keyId, publicKey: primary.publicKey },
  { keyId: secondary.keyId, publicKey: secondary.publicKey },
]);
const strictOptions = { strict: true, trustStore };

function unsignedPolicy(overrides = {}) {
  return {
    schema: 'reins.policy.v2',
    policyId: 'policy-main',
    version: '1.0.0',
    tenantId: 'tenant-a',
    sequence: 1,
    issuedAt: iso(-HOUR),
    notBefore: iso(-HOUR),
    expiresAt: iso(11 * HOUR),
    keyId: primary.keyId,
    defaultEffect: 'allow',
    workspace: {
      writeOutside: 'deny',
      protectedPaths: ['secrets'],
    },
    rules: [
      {
        id: 'test.shell',
        description: 'Require approval for shells',
        effect: 'ask',
        severity: 'medium',
        match: { toolKinds: ['shell'] },
      },
    ],
    ...overrides,
  };
}

function signedPolicy(overrides = {}) {
  return signPolicyV2(unsignedPolicy(overrides), primary.privateKey);
}

function previousState(policy) {
  return {
    sequence: policy.sequence,
    hash: policy.hash,
    policyId: policy.policyId,
    tenantId: policy.tenantId,
    keyId: policy.keyId,
  };
}

function invalidIssues(policy, options = strictOptions) {
  const result = validatePolicy(policy, NOW, options);
  assert.equal(result.snapshot, null);
  assert.ok(result.issues.length > 0, 'invalid policy must report an issue');
  return result.issues;
}

test('valid v2 policy verifies with its caller-supplied trusted key', () => {
  const policy = signedPolicy();
  const result = validatePolicy(policy, NOW, strictOptions);
  assert.deepEqual(result.issues, []);
  assert.equal(result.snapshot, policy);
  assert.ok(verifyCanonicalJson(policyV2SigningPayload(policy), policy.signature, primary.publicKey));
  assert.equal(
    hashPolicyV2Document(policy),
    hashPolicyV2Document({ ...policy, hash: 'sha256:' + '0'.repeat(64), signature: 'changed' })
  );
});

test('generic canonical JSON signature helpers ignore object key order and detect edits', () => {
  const value = { z: 1, nested: { b: 2, a: 3 } };
  const reordered = { nested: { a: 3, b: 2 }, z: 1 };
  const signature = signCanonicalJson(value, primary.privateKey);
  assert.ok(verifyCanonicalJson(reordered, signature, primary.publicKey));
  assert.equal(verifyCanonicalJson({ ...reordered, z: 2 }, signature, primary.publicKey), false);
  assert.equal(verifyCanonicalJson(reordered, 'not-base64', primary.publicKey), false);
});

test('v2 rejects a signature made by the wrong key and an unknown keyId', () => {
  const wrongKey = signPolicyV2(unsignedPolicy(), attacker.privateKey);
  assert.match(invalidIssues(wrongKey).join('\n'), /signature does not match/);

  const unknownKey = signPolicyV2(
    unsignedPolicy({ keyId: attacker.keyId }),
    attacker.privateKey
  );
  assert.match(invalidIssues(unknownKey).join('\n'), /unknown policy signing key/);
  assert.match(
    invalidIssues(signedPolicy(), { strict: true }).join('\n'),
    /trustStore is required/
  );
});

test('recomputing SHA256 cannot rescue an invalid or missing signature', () => {
  const tampered = { ...signedPolicy(), defaultEffect: 'deny' };
  tampered.hash = hashPolicyV2Document(tampered);
  const invalidSignature = invalidIssues(tampered);
  assert.ok(!invalidSignature.some((issue) => issue.includes('hash does not match')));
  assert.match(invalidSignature.join('\n'), /signature does not match/);

  const missingSignature = { ...tampered };
  delete missingSignature.signature;
  missingSignature.hash = hashPolicyV2Document(missingSignature);
  const missingIssues = invalidIssues(missingSignature, { strict: false, trustStore });
  assert.ok(!missingIssues.some((issue) => issue.includes('hash does not match')));
  assert.match(missingIssues.join('\n'), /signature must be/);
});

test('expired and stale 2016 v2 snapshots are rejected using expiresAt', () => {
  const stale2016 = signedPolicy({
    issuedAt: '2016-01-01T00:00:00.000Z',
    notBefore: '2016-01-01T00:00:00.000Z',
    expiresAt: '2016-01-01T12:00:00.000Z',
  });
  assert.match(invalidIssues(stale2016).join('\n'), /expired/);

  const recentlyExpired = signedPolicy({
    issuedAt: iso(-2 * HOUR),
    notBefore: iso(-2 * HOUR),
    expiresAt: iso(-HOUR),
  });
  assert.match(invalidIssues(recentlyExpired).join('\n'), /expired/);
});

test('v2 TTL must be positive and no longer than 24 hours', () => {
  const tooLong = signedPolicy({ expiresAt: iso(24 * HOUR) });
  assert.match(invalidIssues(tooLong).join('\n'), /must not exceed 24 hours/);

  const zeroTtl = signedPolicy({
    issuedAt: iso(-HOUR),
    notBefore: iso(-2 * HOUR),
    expiresAt: iso(-HOUR),
  });
  const zeroIssues = invalidIssues(zeroTtl).join('\n');
  assert.match(zeroIssues, /TTL must be greater than zero/);

  const exactly24Hours = signedPolicy({ expiresAt: iso(23 * HOUR) });
  assert.equal(validatePolicy(exactly24Hours, NOW, strictOptions).issues.length, 0);
});

test('v2 rejects future notBefore and issuedAt beyond five-minute skew', () => {
  const futureNotBefore = signedPolicy({ notBefore: iso(5 * MINUTE + 1000) });
  assert.match(invalidIssues(futureNotBefore).join('\n'), /not yet valid/);

  const futureIssuedAt = signedPolicy({ issuedAt: iso(5 * MINUTE + 1000) });
  assert.match(invalidIssues(futureIssuedAt).join('\n'), /issuedAt is more than 5 minutes/);

  const withinSkew = signedPolicy({
    issuedAt: iso(4 * MINUTE),
    notBefore: iso(4 * MINUTE),
    expiresAt: iso(12 * HOUR),
  });
  assert.deepEqual(validatePolicy(withinSkew, NOW, strictOptions).issues, []);
});

test('v2 requires policyId, positive safe sequence, notBefore, expiresAt, and keyId', () => {
  for (const field of ['policyId', 'notBefore', 'expiresAt', 'keyId']) {
    const document = unsignedPolicy();
    delete document[field];
    const policy = signPolicyV2(document, primary.privateKey);
    assert.match(invalidIssues(policy).join('\n'), new RegExp(field));
  }
  for (const sequence of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    assert.match(invalidIssues(signedPolicy({ sequence })).join('\n'), /positive safe integer/);
  }
});

test('sequence rollback is rejected even with a valid signature', () => {
  const previous = signedPolicy({ sequence: 10 });
  const rolledBack = signedPolicy({ sequence: 9, version: 'rolled-back' });
  const issues = invalidIssues(rolledBack, { ...strictOptions, previous: previousState(previous) });
  assert.match(issues.join('\n'), /sequence rollback/);
});

test('same-sequence replay is allowed only for the identical hash', () => {
  const previous = signedPolicy({ sequence: 10 });
  const replay = validatePolicy(previous, NOW, {
    ...strictOptions,
    previous: previousState(previous),
  });
  assert.deepEqual(replay.issues, []);
  assert.equal(replay.snapshot, previous);

  const changed = signedPolicy({ sequence: 10, version: 'changed-contents' });
  const issues = invalidIssues(changed, { ...strictOptions, previous: previousState(previous) });
  assert.match(issues.join('\n'), /same policy sequence cannot reference a different hash/);
});

test('policyId, tenantId, and key rotation require a greater sequence', () => {
  const previous = signedPolicy({ sequence: 10 });
  const rotations = [
    signedPolicy({ policyId: 'policy-other', sequence: 10 }),
    signedPolicy({ tenantId: 'tenant-other', sequence: 10 }),
    signPolicyV2(
      unsignedPolicy({ keyId: secondary.keyId, sequence: 10 }),
      secondary.privateKey
    ),
    signedPolicy({ policyId: 'policy-other', sequence: 9 }),
  ];
  for (const rotated of rotations) {
    const issues = invalidIssues(rotated, { ...strictOptions, previous: previousState(previous) });
    assert.match(issues.join('\n'), /rotation requires a greater sequence/);
  }

  const allowedRotation = signPolicyV2(
    unsignedPolicy({
      policyId: 'policy-other',
      tenantId: 'tenant-other',
      keyId: secondary.keyId,
      sequence: 11,
    }),
    secondary.privateKey
  );
  assert.deepEqual(
    validatePolicy(allowedRotation, NOW, { ...strictOptions, previous: previousState(previous) }).issues,
    []
  );
});

test('strict mode rejects v1 while non-strict retains legacy unsigned behavior', () => {
  const legacy = createBaselinePolicy({ issuedAt: iso(-HOUR), expiresAt: iso(HOUR) });
  assert.equal(legacy.schema, 'reins.policy.v1');
  assert.equal('signature' in legacy, false);
  assert.deepEqual(validatePolicy(legacy, NOW).issues, []);

  const strict = invalidIssues(legacy, { strict: true, trustStore });
  assert.match(strict.join('\n'), /v1 is not allowed in strict mode/);

  const expired = createBaselinePolicy({ issuedAt: iso(-2 * HOUR), expiresAt: iso(-HOUR) });
  assert.match(validatePolicy(expired, NOW).issues.join('\n'), /expired/);

  const legacyFutureIssuedAt = createBaselinePolicy({ issuedAt: iso(HOUR) });
  assert.deepEqual(validatePolicy(legacyFutureIssuedAt, NOW).issues, []);
});
