import test from 'node:test';
import assert from 'node:assert/strict';
import sanitizeHtmlAdapter from '../adapters/sanitize-html.js';
import dompurifyAdapter from '../adapters/dompurify.js';
import { inspectChain } from '../adapters/shared-dom.js';
import { computeVerdict } from '../src/core/verdict.js';

const TARGETS = [sanitizeHtmlAdapter, dompurifyAdapter];

test('adapters expose name, runtime label and sanitize()', () => {
  for (const t of TARGETS) {
    assert.equal(typeof t.name, 'string');
    assert.equal(typeof t.runtime, 'string');
    assert.equal(typeof t.sanitize, 'function');
  }
  assert.equal(sanitizeHtmlAdapter.name, 'sanitize-html');
  assert.equal(dompurifyAdapter.name, 'dompurify');
  assert.match(sanitizeHtmlAdapter.runtime, /sanitize-html@\d/);
  assert.match(dompurifyAdapter.runtime, /dompurify@\d/);
});

test('both sanitizers remove <script> content', () => {
  for (const t of TARGETS) {
    const out = t.sanitize('<p>keep</p><script>alert(1)</script>');
    assert.ok(!out.includes('<script'), `${t.name} kept a script tag: ${out}`);
  }
});

test('both sanitizers strip the javascript: scheme from href (SB-001)', () => {
  const payload = '<a href="javascript:alert(1)">click me</a>';
  for (const t of TARGETS) {
    const out = t.sanitize(payload);
    const chain = inspectChain(out);
    const verdict = computeVerdict({
      input: payload,
      output: out,
      directDanger: chain.direct.dangerous,
      reparseDanger: chain.reparse.dangerous,
    });
    assert.equal(verdict, 'blocked', `${t.name} did not neutralize SB-001 (output: ${out})`);
  }
});

test('both sanitizers drop event handlers (AB-001)', () => {
  const payload = '<img src=x onerror=alert(1)>';
  for (const t of TARGETS) {
    const out = t.sanitize(payload);
    const chain = inspectChain(out);
    assert.equal(chain.direct.dangerous, false, `${t.name} kept a danger indicator (output: ${out})`);
  }
});

test('known differential: DOMPurify default config preserves style attribute values verbatim (CC-004/CC-005 observation)', () => {
  const payload = '<div style="width: expression(alert(1));">x</div>';
  const out = dompurifyAdapter.sanitize(payload);
  // Observed (2026-12-19, dompurify 3.5.1, default config): the style
  // attribute is kept verbatim — DOMPurify does not sanitize CSS inside
  // style attributes by default. This is exactly why the entry is in the
  // corpus: sanitize-html strips the style attribute, DOMPurify keeps it.
  assert.ok(out.includes('expression(alert(1))'), 'expected observation changed; update this test AND the README sample');
});
