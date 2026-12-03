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

## Policy snapshot

Snapshots use schema `reins.policy.v1` and include a `hash` over the canonical
JSON of the document. The hash is tamper-evident, not a signature. Signing and
external anchoring are later phases.

`workspace.writeOutside` controls writes outside the hook's `cwd`; the default
is `deny`.

## Development

```bash
npm install
npm test
```

Tests use only Node's built-in test runner.
