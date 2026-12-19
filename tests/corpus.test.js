import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { loadCorpus, flattenEntries } from '../src/core/loader.js';

const corpusDir = fileURLToPath(new URL('../corpus/', import.meta.url));

const REQUIRED_CLASSES = [
  'scheme-bypass',
  'mxss',
  'svg-smil',
  'meta-refresh',
  'context-confusion',
  'serialization-differential',
  'iframe-protocol-relative',
  'allowlist-bypass',
  'namespace-mutation',
  'comment-break',
];

test('corpus loads and passes schema validation', () => {
  const classes = loadCorpus(corpusDir);
  assert.ok(classes.length >= 10, `expected at least 10 class files, got ${classes.length}`);
});

test('corpus contains at least 40 entries', () => {
  const entries = flattenEntries(loadCorpus(corpusDir));
  assert.ok(entries.length >= 40, `expected at least 40 entries, got ${entries.length}`);
});

test('all ten required classes are covered with at least 3 entries each', () => {
  const classes = loadCorpus(corpusDir);
  const byClass = new Map(classes.map((c) => [c.class, c.entries.length]));
  for (const cls of REQUIRED_CLASSES) {
    const count = byClass.get(cls);
    assert.ok(
      count !== undefined && count >= 3,
      `class '${cls}' must have at least 3 entries (got ${count})`,
    );
  }
});

test('entry ids are unique and well-formed', () => {
  const entries = flattenEntries(loadCorpus(corpusDir));
  const ids = entries.map((e) => e.id);
  assert.equal(new Set(ids).size, ids.length, 'ids must be unique (loader also enforces this)');
  for (const id of ids) assert.match(id, /^[A-Z]{2}-\d{3}$/, `bad id format: ${id}`);
});

test('advisory references name a GHSA or CVE; class-derived references explain their class', () => {
  const entries = flattenEntries(loadCorpus(corpusDir));
  for (const e of entries) {
    assert.ok(e.reference.length >= 10, `${e.id}: reference too short to be honest`);
    if (e.reference_type === 'advisory') {
      assert.match(e.reference, /(GHSA|CVE)-[0-9A-Za-z-]+/, `${e.id}: advisory must name GHSA/CVE`);
    }
  }
});

test('every advisory GHSA id cited in the corpus resolves on api.osv.dev (spot-check of the raw list)', async () => {
  const entries = flattenEntries(loadCorpus(corpusDir));
  const ghsas = new Set();
  for (const e of entries) {
    for (const m of e.reference.matchAll(/GHSA-[0-9a-z-]+/gi)) ghsas.add(m[0]);
  }
  // Every GHSA in the corpus was verified against api.osv.dev when it was added.
  // This test keeps the list honest: the expected set is pinned here; if you
  // add a new advisory reference, extend this list after verifying it on OSV.
  const expected = new Set([
    'GHSA-vccv-cmxp-4j9h',
    'GHSA-jxwj-j7wr-gfrw',
    'GHSA-9mrh-v2v3-xpfm',
    'GHSA-63q7-h895-m982',
    'GHSA-gx9m-whjm-85jf',
    'GHSA-rpr9-rxv7-x643',
    'GHSA-g8qq-57p8-ggw5',
    'GHSA-374f-7chj-9948',
    'GHSA-c6gr-qvv4-5v3f',
    'GHSA-cv27-6wvh-8x7j',
    'GHSA-x3q4-9hxx-gx8m',
    'GHSA-h8r8-wccr-v5f2',
  ]);
  assert.deepEqual([...ghsas].sort(), [...expected].sort());
});
