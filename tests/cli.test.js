import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const cliPath = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const repoRoot = join(dirname(cliPath), '..');

function runCli(args) {
  return spawnSync(process.execPath, [cliPath, ...args], { cwd: repoRoot, encoding: 'utf8', timeout: 180000 });
}

test('run --json produces consistent, parseable output and matching exit code', () => {
  const res = runCli(['run', '--target', 'sanitize-html', '--target', 'dompurify', '--json']);
  assert.equal(res.status, 0, `expected exit 0, stderr: ${res.stderr}`);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.tool, 'nastyhtml');
  assert.ok(parsed.entryCount >= 40);
  assert.ok(parsed.classCount >= 10);
  assert.equal(parsed.targets.length, 2);
  for (const entry of parsed.results) {
    assert.ok(entry.targets['sanitize-html'].verdict, `${entry.id} missing sanitize-html verdict`);
    assert.ok(entry.targets.dompurify.verdict, `${entry.id} missing dompurify verdict`);
    for (const t of ['sanitize-html', 'dompurify']) {
      assert.ok(
        ['blocked', 'mutated', 'passed-through'].includes(entry.targets[t].verdict),
        `${entry.id} bad verdict on ${t}`,
      );
    }
  }
  assert.equal(typeof parsed.summary.differential_rows, 'number');
  assert.equal(parsed.exit_code, res.status, 'reported exit_code must match the process exit code');
});

test('run --class filters the corpus', () => {
  const res = runCli(['run', '--target', 'sanitize-html', '--class', 'scheme-bypass', '--json']);
  assert.equal(res.status, 0);
  const parsed = JSON.parse(res.stdout);
  assert.ok(parsed.entryCount >= 10);
  assert.ok(parsed.results.every((r) => r.class === 'scheme-bypass'));
});

test('list prints the corpus overview', () => {
  const res = runCli(['list']);
  assert.equal(res.status, 0);
  assert.ok(res.stdout.includes('scheme-bypass'));
  assert.ok(res.stdout.includes('comment-break'));
  assert.ok(/total: \d+ entries/.test(res.stdout));
});

test('run without --target exits 2 with usage help', () => {
  const res = runCli(['run']);
  assert.equal(res.status, 2);
  assert.ok(res.stderr.includes('--target'));
});

test('unknown target exits 2', () => {
  const res = runCli(['run', '--target', 'no-such-adapter']);
  assert.equal(res.status, 2);
});

test('version prints the package version', () => {
  const res = runCli(['version']);
  assert.equal(res.status, 0);
  assert.match(res.stdout.trim(), /^nastyhtml v\d+\.\d+\.\d+$/);
});
