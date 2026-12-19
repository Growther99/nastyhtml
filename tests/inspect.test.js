import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectChain, inspectDocument, parseHtml } from '../adapters/shared-dom.js';

test('benign markup produces no danger indicators', () => {
  const chain = inspectChain('<p>hello <b>world</b> <a href="https://example.com/x?a=1">link</a></p>');
  assert.equal(chain.direct.dangerous, false);
  assert.equal(chain.reparse.dangerous, false);
});

test('script element is flagged', () => {
  const chain = inspectChain('<p>ok</p><script>alert(1)</script>');
  assert.equal(chain.direct.dangerous, true);
});

test('event handler attributes are flagged', () => {
  const chain = inspectChain('<div onclick="alert(1)">x</div>');
  assert.equal(chain.direct.dangerous, true);
});

test('javascript: scheme in href is flagged', () => {
  const chain = inspectChain('<a href="javascript:alert(1)">x</a>');
  assert.equal(chain.direct.dangerous, true);
});

test('entity-encoded javascript: scheme is decoded by the parser and flagged', () => {
  const chain = inspectChain('<a href="&#106;avascript:alert(1)">x</a>');
  assert.equal(chain.direct.dangerous, true, 'the danger exists at the parsed-DOM layer');
});

test('raw control characters inside the scheme are normalized and flagged', () => {
  const chain = inspectChain('<a href="jav\tascript:alert(1)">x</a>');
  assert.equal(chain.direct.dangerous, true);
});

test('case-folded javascript: scheme is flagged', () => {
  const chain = inspectChain('<a href="JaVaScRiPt:alert(1)">x</a>');
  assert.equal(chain.direct.dangerous, true);
});

test('data:text/html is flagged; data:image/png is not', () => {
  assert.equal(inspectChain('<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">x</a>').direct.dangerous, true);
  assert.equal(inspectChain('<img src="data:image/png;base64,iVBORw0KGgo=">').direct.dangerous, false);
});

test('homoglyph scheme (ja<nu>ascript:) is NOT flagged as dangerous', () => {
  const chain = inspectChain('<a href="ja\u03bdascript:alert(1)">x</a>');
  assert.equal(chain.direct.dangerous, false, 'browsers do not execute a homoglyph scheme; probe only');
});

test('meta refresh to javascript:/data: is flagged', () => {
  assert.equal(inspectChain('<meta http-equiv="refresh" content="0;url=javascript:alert(1)">').direct.dangerous, true);
  assert.equal(inspectChain('<meta http-equiv="refresh" content="0;url=data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">').direct.dangerous, true);
  assert.equal(inspectChain('<meta http-equiv="refresh" content="5;url=https://example.com/">').direct.dangerous, false);
});

test('meta refresh with a decoy URL= prefix still flags the second destination', () => {
  assert.equal(inspectChain('<meta http-equiv="refresh" content="0; URL=http://;URL=javascript:alert(1);">').direct.dangerous, true);
});

test('SMIL URI-list values with javascript: are flagged', () => {
  assert.equal(
    inspectChain('<svg><a><animate attributeName="href" values="#safe;javascript:alert(1)"/></a></svg>').direct.dangerous,
    true,
  );
});

test('dangerous CSS in style attribute and <style> is flagged', () => {
  assert.equal(inspectChain('<div style="width: expression(alert(1));">x</div>').direct.dangerous, true);
  assert.equal(inspectChain('<div style="background-image: url(javascript:alert(1))">x</div>').direct.dangerous, true);
  assert.equal(inspectChain('<style>*{color:red}</style>').direct.dangerous, false);
});

test('srcdoc embedding script is flagged', () => {
  assert.equal(inspectChain('<iframe srcdoc="<script>alert(1)</script>"></iframe>').direct.dangerous, true);
});

test('protocol-relative URL is not flagged (policy question, not a script sink)', () => {
  assert.equal(inspectChain('<iframe src="//evil.example/x.html"></iframe>').direct.dangerous, false);
});

test('inspectChain always returns both stages and a serialized form', () => {
  const chain = inspectChain('<p>a</p>');
  assert.ok(chain.direct && typeof chain.direct.dangerous === 'boolean');
  assert.ok(chain.reparse && typeof chain.reparse.dangerous === 'boolean');
  assert.ok(typeof chain.serialized === 'string' && chain.serialized.length > 0);
});

test('serialized reparse of benign markup stays benign (round-trip sanity)', () => {
  const chain = inspectChain('<table><td><template></template></td></table>');
  assert.equal(chain.reparse.dangerous, false);
});

test('inspectDocument works on a pre-parsed document', () => {
  const doc = parseHtml('<img src=x onerror=alert(1)>');
  const result = inspectDocument(doc);
  assert.equal(result.dangerous, true);
  assert.ok(result.hits.some((h) => h.includes('onerror')));
});
