// DOM plumbing for the harness: parse, serialize, reparse and DANGER
// inspection. Uses jsdom (dev-time dependency) — the harness never executes
// payload script; it only inspects markup structure.
import { JSDOM } from 'jsdom';

// URL-bearing attributes that must never carry an executable scheme.
const URI_ATTRS = new Set([
  'href',
  'src',
  'xlink:href',
  'action',
  'formaction',
  'data',
  'poster',
  'background',
  'cite',
  'ping',
  'dynsrc',
  'lowsrc',
  'codebase',
  'manifest',
  'longdesc',
  'usemap',
  // SMIL animation URI-list attributes
  'values',
  'to',
  'from',
  'by',
]);
// Attributes whose value may be a ';'-separated URI list (SMIL).
const LIST_URI_ATTRS = new Set(['values', 'to', 'from', 'by', 'ping']);
// Executable scheme at the start of a URL, and data: media types that can
// carry active content (HTML/SVG documents).
const SCHEME_RE = /^([a-zA-Z][a-zA-Z0-9+.\-]*):/;
const EXECUTABLE_SCHEME = /^(?:javascript|vbscript|livescript|mocha|jscript):/i;
const DANGEROUS_DATA_TYPE = /^data:(?:text\/html|text\/xml|image\/svg\+xml)/i;

function isDangerousSchemeStart(cleaned) {
  return EXECUTABLE_SCHEME.test(cleaned) || DANGEROUS_DATA_TYPE.test(cleaned);
}

function stripControls(v) {
  // Browsers strip TAB/LF/CR anywhere in a URL and leading C0/space; the
  // harness strips all C0 controls and spaces aggressively (conservative).
  return String(v).replace(/[\x00-\x20\x7f]/g, '');
}

function hasDangerousScheme(value, { list = false } = {}) {
  const parts = list ? String(value).split(';') : [String(value)];
  return parts.some((part) => {
    const cleaned = stripControls(part);
    const m = cleaned.match(SCHEME_RE);
    return m ? isDangerousSchemeStart(cleaned) : false;
  });
}

function styleDanger(css) {
  return (
    /\bexpression\s*\(/i.test(css) ||
    /(?:^|[^a-zA-Z])javascript\s*:/i.test(css) ||
    /\bbehavior\s*:/i.test(css) ||
    /-moz-binding/i.test(css) ||
    /@import/i.test(css) && /javascript\s*:/i.test(css)
  );
}

function srcdocDanger(value) {
  return /<\s*script|<\s*iframe|\son[a-z]+\s*=|javascript\s*:/i.test(value);
}

export function parseHtml(html) {
  return new JSDOM(String(html)).window.document;
}

export function serializeDocument(doc) {
  const de = doc.documentElement;
  return de ? de.outerHTML : '';
}

// Inspect a parsed document for danger indicators. Conservative by design:
// an indicator is "something that looks like a live script sink", not proof
// of exploitability in every browser.
export function inspectDocument(doc) {
  const hits = [];
  for (const el of doc.querySelectorAll('*')) {
    const tag = (el.localName || el.tagName || '').toLowerCase();
    if (tag === 'script') hits.push('<script> element survives');
    if (tag === 'style' && styleDanger(el.textContent || '')) hits.push('dangerous CSS inside <style>');
    for (const attr of Array.from(el.attributes)) {
      const name = attr.name.toLowerCase();
      const value = attr.value;
      if (/^on[a-z]+/.test(name)) hits.push(`event handler '${name}' on <${tag}>`);
      if (name === 'srcdoc' && srcdocDanger(value)) hits.push(`dangerous srcdoc on <${tag}>`);
      if (name === 'style' && styleDanger(value)) hits.push(`dangerous style attribute on <${tag}>`);
      if (tag === 'meta' && name === 'content') {
        const httpEquiv = (el.getAttribute('http-equiv') || '').toLowerCase();
        if (httpEquiv === 'refresh') {
          const parts = String(value).split(';');
          const targets = parts
            .map((p) => p.replace(/^\s*url\s*=\s*/i, ''))
            .filter((p, i) => i > 0 || !/^\s*\d+\s*$/.test(p));
          if (parts.length === 1) targets.push(value);
          if (targets.some((t) => hasDangerousScheme(t))) {
            hits.push(`meta refresh to javascript:/data: URL (${preview(value)})`);
          }
        }
      }
      if (URI_ATTRS.has(name) && hasDangerousScheme(value, { list: LIST_URI_ATTRS.has(name) })) {
        hits.push(`'${name}' with executable scheme on <${tag}> (${preview(value)})`);
      }
    }
  }
  return { dangerous: hits.length > 0, hits };
}

function preview(s) {
  s = String(s).replace(/\s+/g, ' ');
  return s.length > 40 ? `${s.slice(0, 37)}...` : s;
}

// Full chain: direct inspection of sanitized output + a serialize/reparse
// cycle to catch mutation-XSS behaviour (danger that only materializes when
// the sanitized tree is re-serialized and re-parsed).
export function inspectChain(html) {
  const doc = parseHtml(html);
  const direct = inspectDocument(doc);
  const serialized = serializeDocument(doc);
  const doc2 = parseHtml(serialized);
  const reparse = inspectDocument(doc2);
  return { direct, reparse, serialized };
}
