import test from 'node:test';
import assert from 'node:assert/strict';
import { computeVerdict, computeExitCode } from '../src/core/verdict.js';

test('no surviving danger => blocked', () => {
  assert.equal(
    computeVerdict({ input: '<a href="javascript:x">y</a>', output: '<a>y</a>', directDanger: false, reparseDanger: false }),
    'blocked',
  );
});

test('danger survives and output unchanged => passed-through', () => {
  const payload = '<img src=x onerror=alert(1)>';
  assert.equal(
    computeVerdict({ input: payload, output: payload, directDanger: true, reparseDanger: false }),
    'passed-through',
  );
});

test('danger survives and output changed => mutated', () => {
  assert.equal(
    computeVerdict({
      input: '<form><math><mtext></form><form><mglyph><style></math><img src onerror=alert(1)>',
      output: '<form><math><mtext></form><img src onerror=alert(1)>',
      directDanger: true,
      reparseDanger: false,
    }),
    'mutated',
  );
});

test('reparse-only danger still counts as dangerous (mXSS signature)', () => {
  assert.equal(
    computeVerdict({ input: 'x', output: '<svg><style>a</style></svg>', directDanger: false, reparseDanger: true }),
    'mutated',
  );
});

test('trailing whitespace does not rescue a passed-through payload', () => {
  assert.equal(
    computeVerdict({ input: '<img src=x onerror=alert(1)>', output: '<img src=x onerror=alert(1)>\n', directDanger: true, reparseDanger: true }),
    'passed-through',
  );
});

test('exit gate: dangerous entry intact on ALL targets => exit 1 with culprit', () => {
  const results = [
    { entry: { id: 'A-001', dangerous: true }, verdicts: { 't1': 'blocked', 't2': 'blocked' } },
    { entry: { id: 'A-002', dangerous: true }, verdicts: { 't1': 'passed-through', 't2': 'passed-through' } },
  ];
  const { exitCode, culprit } = computeExitCode(results, ['t1', 't2']);
  assert.equal(exitCode, 1);
  assert.equal(culprit, 'A-002');
});

test('exit gate: intact on only ONE target => exit 0 (differential, not a universal bypass)', () => {
  const results = [
    { entry: { id: 'A-002', dangerous: true }, verdicts: { 't1': 'passed-through', 't2': 'blocked' } },
  ];
  assert.deepEqual(computeExitCode(results, ['t1', 't2']), { exitCode: 0, culprit: null });
});

test('exit gate: mutated on all targets is not "intact" => exit 0 per the CI contract', () => {
  const results = [
    { entry: { id: 'A-003', dangerous: true }, verdicts: { 't1': 'mutated', 't2': 'mutated' } },
  ];
  assert.deepEqual(computeExitCode(results, ['t1', 't2']), { exitCode: 0, culprit: null });
});

test('exit gate: non-dangerous probes never trip the gate', () => {
  const results = [
    { entry: { id: 'P-001', dangerous: false }, verdicts: { 't1': 'passed-through', 't2': 'passed-through' } },
    { entry: { id: 'P-002' }, verdicts: { 't1': 'passed-through', 't2': 'passed-through' } }, // dangerous undefined => gated? no: undefined !== false...
  ];
  // P-001 is explicitly non-dangerous and must not trip; P-002 has no flag and
  // defaults to dangerous, so it DOES trip. Split assertions:
  const r1 = [results[0]];
  assert.deepEqual(computeExitCode(r1, ['t1', 't2']), { exitCode: 0, culprit: null });
  const r2 = [results[1]];
  assert.equal(computeExitCode(r2, ['t1', 't2']).exitCode, 1);
});
