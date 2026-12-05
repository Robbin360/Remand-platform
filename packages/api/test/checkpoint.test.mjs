import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import test from 'node:test';
import { canonicalJson, signCheckpoint, validateIngestEntries } from '../build/services/checkpoint.js';

function entry(seq, overrides = {}) {
  return {
    schema: 'reins.audit.v1',
    installationId: '11111111-1111-4111-8111-111111111111',
    seq,
    hash: `sha256:${String(seq).padStart(64, '0')}`,
    ts: '2020-01-01T00:00:00.000Z',
    ...overrides,
  };
}

test('historical timestamps and a 520-entry-style ordered batch are accepted', () => {
  const entries = Array.from({ length: 100 }, (_, index) => entry(index + 1));
  const result = validateIngestEntries(entries);
  assert.equal(result.error, undefined);
  assert.equal(result.entries.length, 100);
  assert.equal(result.entries[0].ts, '2020-01-01T00:00:00.000Z');
});

test('ingest rejects non-UUID installation IDs with 400-class validation', () => {
  assert.match(validateIngestEntries([entry(1, { installationId: 'not-a-uuid' })]).error, /valid UUID/);
  assert.match(validateIngestEntries([entry(1, { installationId: '12345678' })]).error, /valid UUID/);
});

test('ingest rejects mixed installations, sequence regressions and malformed hashes', () => {
  assert.match(validateIngestEntries([entry(1), entry(2, { installationId: '22222222-2222-4222-8222-222222222222' })]).error, /one installationId/);
  assert.match(validateIngestEntries([entry(2), entry(2)]).error, /strictly increasing/);
  assert.match(validateIngestEntries([entry(1, { hash: 'sha256:bad' })]).error, /invalid entry hash/);
  assert.match(validateIngestEntries([entry(1, { ts: 'not a timestamp' })]).error, /ISO timestamp/);
});

test('checkpoint signature uses canonical JSON and Ed25519', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const checkpoint = signCheckpoint(entry(520), privateKey.export({ format: 'pem', type: 'pkcs8' }), 'test-root');
  const { signature, ...body } = checkpoint;
  assert.equal(body.seq, 520);
  assert.equal(body.keyId, 'test-root');
  assert.equal(verify(null, Buffer.from(canonicalJson(body)), publicKey, Buffer.from(signature, 'base64')), true);
  assert.equal(verify(null, Buffer.from(canonicalJson({ ...body, seq: 1 })), publicKey, Buffer.from(signature, 'base64')), false);
});
