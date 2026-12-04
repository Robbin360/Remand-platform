# @reins/policy-engine

Deterministic, dependency-free policy evaluation shared by Reins components.

This package is the canonical policy engine used by:

- `reins-platform` services;
- the local `reins-hook` shipped with `@reins/mcp` (vendored copy generated from
  this package).

It has no network access, no database access, and no third-party runtime
dependencies. The engine is synchronous so a hook can evaluate an action and
return a decision without a daemon.

## Contract

```ts
import { evaluateAction, createBaselinePolicy } from '@reins/policy-engine';

const policy = createBaselinePolicy();
const decision = evaluateAction(envelope, {
  snapshot: policy,
  valid: true,
  source: 'snapshot',
}, {
  cwd: process.cwd(),
  homeDir: process.env.HOME ?? process.env.USERPROFILE ?? '',
});
```

`evaluateAction` returns `allow`, `ask`, or `deny`. Precedence is
**deny-overrides**: every matching rule is collected and the strongest effect
wins. A custom `allow` rule can never cancel a built-in `deny`.

Built-in guards are always active, even when the policy snapshot is missing or
invalid. In production or sensitive mode, an invalid snapshot makes the hook
fail closed.

## Reins state and path safety

`EvaluationContext.protectedStatePaths` defines paths that agent actions can
never modify. This guard is independent of `cwd` and the loaded snapshot, and a
custom `allow` cannot override it. The hook uses it for the policy, WAL,
anti-rollback state, cursor, server anchor, installation id, locks, and
temporary files.

Path comparisons expand home/environment variables and resolve the real path of
the destination or its nearest existing ancestor. This covers symlinks,
junctions, Windows 8.3 aliases, and new files below an existing linked
directory. Shell analysis also checks interpreter string literals and link
creation, not only redirections.

`strictAllowlist` changes the default for unmatched actions: known commands
with workspace-scoped arguments can allow, while unknown commands, inline
interpreter code, and outside-workspace arguments ask. This is not an OS
sandbox; allowlisted commands still execute repository code with user
permissions.

## Policy snapshots

Legacy local snapshots use schema `reins.policy.v1` and are accepted only in
non-strict mode. Their `hash` covers canonical JSON excluding `hash` itself.
`createBaselinePolicy()` continues to create this unsigned v1 format.

Production snapshots use `reins.policy.v2`. In addition to the v1 policy
contents, they require `policyId`, a positive safe-integer `sequence`,
`notBefore`, `expiresAt`, `keyId`, and an Ed25519 `signature`. The hash and
signature cover the same canonical JSON payload, excluding both `hash` and
`signature`. V2 snapshots have a maximum 24-hour TTL and support sequence-based
rollback protection.

Verification keys are always supplied explicitly by the caller; the package
never loads keys from the home directory:

```ts
const trustStore = new TrustStore([
  { keyId: 'control-plane-2026', publicKey: spkiDerBase64 },
]);
const result = validatePolicy(rawPolicy, new Date(), {
  strict: true,
  trustStore,
  previous: previousPolicyState,
});
```

`signCanonicalJson()` and `signPolicyV2()` are available to control planes and
tests. `workspace.writeOutside` controls writes outside the hook's `cwd`; the
default is `deny`.

## Development

```bash
npm install
npm test
```

Tests use only Node's built-in test runner.
