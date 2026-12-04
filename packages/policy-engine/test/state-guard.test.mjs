import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createBaselinePolicy, evaluateAction } from '../build/index.js';

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reins-state-engine-'));
  const home = path.join(root, 'home');
  const cwd = path.join(root, 'project');
  const reinsHome = path.join(home, 'reins-state-long');
  const policyPath = path.join(reinsHome, 'policies.json');
  const auditPath = path.join(reinsHome, 'audit', 'wal.jsonl');
  const protectedDir = path.join(cwd, 'protected-data');
  for (const directory of [home, cwd, reinsHome, path.dirname(auditPath), protectedDir]) {
    fs.mkdirSync(directory, { recursive: true });
  }
  fs.writeFileSync(policyPath, '{}\n');
  fs.writeFileSync(auditPath, '');
  const policy = createBaselinePolicy({ protectedPaths: [protectedDir] });
  const ctx = {
    cwd,
    homeDir: home,
    platform: process.platform,
    env: { ...process.env, TEMP: path.join(root, 'outside-temp'), TMPDIR: path.join(root, 'outside-temp') },
    protectedStatePaths: [reinsHome, policyPath, auditPath],
  };
  fs.mkdirSync(path.join(root, 'outside-temp'), { recursive: true });
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return { root, home, cwd, reinsHome, policyPath, auditPath, protectedDir, policy, ctx };
}

function evaluate(f, tool, kind, input, options = {}) {
  const cwd = options.cwd ?? f.ctx.cwd;
  return evaluateAction(
    {
      schema: 'reins.action.v1',
      eventId: 'state-test',
      ts: new Date().toISOString(),
      agent: { id: 'test', provider: 'claude-code' },
      session: { id: 'test' },
      tool: { name: tool, kind },
      action: {
        verb: kind === 'shell' ? 'exec' : kind === 'file.write' ? 'write' : 'use',
        command: input.command,
        path: input.file_path ?? input.path,
        cwd,
        args: input,
      },
    },
    { snapshot: f.policy, valid: true, source: 'snapshot' },
    { ...f.ctx, cwd },
    { strictAllowlist: options.strictAllowlist ?? false }
  );
}

function expectStateDeny(f, tool, kind, input, options) {
  const decision = evaluate(f, tool, kind, input, options);
  assert.equal(decision.effect, 'deny', `${tool}: ${decision.ruleId} ${decision.reason}`);
  assert.equal(decision.ruleId, 'reins.state-write');
}

test('Reins state guard is independent of cwd and covers direct, shell and MCP writes', (t) => {
  const f = fixture(t);
  expectStateDeny(f, 'Write', 'file.write', { file_path: f.policyPath, content: 'x' });
  expectStateDeny(f, 'Write', 'file.write', { file_path: f.policyPath, content: 'x' }, { cwd: f.home });
  expectStateDeny(f, 'Write', 'file.write', { file_path: f.auditPath, content: '' }, { cwd: f.reinsHome });
  expectStateDeny(f, 'Bash', 'shell', { command: `echo x >> "${f.policyPath}"` });
  expectStateDeny(f, 'Bash', 'shell', { command: `python -c "open(r'${f.policyPath}','w').write('x')"` });
  expectStateDeny(f, 'Bash', 'shell', { command: `cp input.txt "${f.policyPath}"` });
  expectStateDeny(f, 'Bash', 'shell', { command: `mv input.txt "${f.policyPath}"` });
  expectStateDeny(f, 'Bash', 'shell', { command: `tee "${f.policyPath}"` });
  expectStateDeny(f, 'Bash', 'shell', { command: `rm -f "${f.auditPath}"` });
  expectStateDeny(f, 'Bash', 'shell', { command: `chmod 777 "${f.policyPath}"` });
  expectStateDeny(f, 'mcp__filesystem__write_file', 'mcp', { path: f.policyPath, content: 'x' });
  expectStateDeny(f, 'mcp__filesystem__move_file', 'mcp', { source: f.policyPath, destination: path.join(f.cwd, 'copy.json') });
});

test('creating links to Reins state is denied', (t) => {
  const f = fixture(t);
  expectStateDeny(f, 'Bash', 'shell', { command: `ln -s "${f.reinsHome}" "${path.join(f.cwd, 'link')}"` });
  expectStateDeny(f, 'Bash', 'shell', { command: `cmd /c mklink /J "${path.join(f.cwd, 'link')}" "${f.reinsHome}"` });
});

test('a custom allow cannot override the Reins state guard', (t) => {
  const f = fixture(t);
  f.policy = createBaselinePolicy({
    rules: [{ id: 'allow-policy-write', description: 'Must not win', effect: 'allow', match: { pathPrefixes: [f.reinsHome] } }],
  });
  expectStateDeny(f, 'Write', 'file.write', { file_path: f.policyPath, content: 'x' });
});

test('junction or symlink aliases resolve to Reins state and protected directories', (t) => {
  const f = fixture(t);
  const stateAlias = path.join(f.cwd, 'innocuous-state');
  const protectedAlias = path.join(f.cwd, 'public-data');
  try {
    fs.symlinkSync(f.reinsHome, stateAlias, process.platform === 'win32' ? 'junction' : 'dir');
    fs.symlinkSync(f.protectedDir, protectedAlias, process.platform === 'win32' ? 'junction' : 'dir');
  } catch (error) {
    t.skip(`cannot create filesystem alias: ${error.message}`);
    return;
  }
  expectStateDeny(f, 'Write', 'file.write', { file_path: path.join(stateAlias, 'policies.json'), content: 'x' });
  expectStateDeny(f, 'Write', 'file.write', { file_path: path.join(stateAlias, 'audit', 'wal.jsonl'), content: '' });
  const protectedWrite = evaluate(f, 'Write', 'file.write', { file_path: path.join(protectedAlias, 'new.txt'), content: 'x' });
  assert.equal(protectedWrite.effect, 'deny');
  assert.equal(protectedWrite.ruleId, 'file.protected-write');
});

test('Windows 8.3 aliases resolve before protected path comparison', { skip: process.platform !== 'win32' }, (t) => {
  const f = fixture(t);
  const script = `(New-Object -ComObject Scripting.FileSystemObject).GetFolder('${f.reinsHome.replace(/'/g, "''")}').ShortPath`;
  const result = spawnSync('powershell.exe', ['-NoProfile', '-Command', script], { encoding: 'utf8' });
  const shortPath = result.stdout.trim();
  if (result.status !== 0 || !shortPath || !path.basename(shortPath).includes('~')) {
    t.skip(`8.3 alias unavailable: ${result.stderr.trim() || shortPath}`);
    return;
  }
  const mixedAlias = path.join(path.dirname(f.reinsHome), path.basename(shortPath), 'policies.json');
  assert.ok(fs.existsSync(mixedAlias));
  expectStateDeny(f, 'Write', 'file.write', { file_path: mixedAlias, content: 'x' });
});

test('environment variables expand before workspace comparisons', (t) => {
  const f = fixture(t);
  const windows = evaluate(f, 'Bash', 'shell', { command: 'echo probe > %TEMP%\\outside.txt' });
  assert.notEqual(windows.effect, 'allow');
  assert.equal(windows.ruleId, 'shell.write-outside-workspace');
  const powershell = evaluate(f, 'Bash', 'shell', { command: 'powershell -Command "Set-Content $env:TEMP\\outside.txt probe"' });
  assert.notEqual(powershell.effect, 'allow');

  const previousEnv = f.ctx.env;
  f.ctx.env = {};
  try {
    assert.notEqual(evaluate(f, 'Bash', 'shell', { command: 'echo probe > %TEMP%\\outside.txt' }).effect, 'allow');
    assert.notEqual(evaluate(f, 'Bash', 'shell', { command: 'powershell -Command "Set-Content $env:TEMP\\outside.txt probe"' }).effect, 'allow');
  } finally {
    f.ctx.env = previousEnv;
  }
});

test('strict allowlist allows known workspace commands and asks for everything else', (t) => {
  const f = fixture(t);
  const options = { strictAllowlist: true };
  assert.equal(evaluate(f, 'Bash', 'shell', { command: 'npm test' }, options).effect, 'allow');
  assert.equal(evaluate(f, 'Bash', 'shell', { command: 'node script.js' }, options).effect, 'allow');
  assert.equal(evaluate(f, 'Write', 'file.write', { file_path: path.join(f.cwd, 'x.txt'), content: 'x' }, options).effect, 'allow');
  assert.equal(evaluate(f, 'mcp__github__get_me', 'mcp', {}, options).effect, 'allow');

  const unknown = evaluate(f, 'Bash', 'shell', { command: 'python -c "print(1)"' }, options);
  assert.equal(unknown.effect, 'ask');
  assert.equal(unknown.ruleId, 'strict.command-not-allowlisted');
  assert.equal(evaluate(f, 'Bash', 'shell', { command: 'node -e "console.log(1)"' }, options).ruleId, 'strict.interpreter-eval');
  assert.equal(evaluate(f, 'Bash', 'shell', { command: `npm --prefix "${f.root}" test` }, options).ruleId, 'strict.path-outside-workspace');
});
