# nastyhtml

[![CI](https://github.com/Growther99/nastyhtml/actions/workflows/ci.yml/badge.svg)](https://github.com/Growther99/nastyhtml/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Who this is for:** maintainers and integrators of HTML sanitizers who want
one shared, provenance-tracked corpus to test against — and to see where
sanitizers *differ* on the same hostile input, which single-vendor test
suites cannot show.

**One-command demo:**

```bash
git clone https://github.com/Growther99/nastyhtml && cd nastyhtml
npm install && node src/cli.js run --target sanitize-html --target dompurify
# corpus: 52 entries, 10 classes; differentials: 2 of 52 (2026-12-27)
```

**Limitations, honestly:** danger indicators are conservative heuristics,
not proof of exploitability; two adapters with default configs today.
Corpus statistics: [docs/corpus-stats.md](docs/corpus-stats.md) · Adding a
sanitizer: [docs/adapter-guide.md](docs/adapter-guide.md) · Security policy:
[SECURITY.md](SECURITY.md) · Governance: [GOVERNANCE.md](GOVERNANCE.md) ·
Changes: [CHANGELOG.md](CHANGELOG.md)

---

An open corpus of nasty HTML inputs and a differential testing harness for
HTML sanitizers.

Every corpus entry is a hostile HTML string with provenance: a real advisory
(CVE/GHSA, verified against [OSV](https://osv.dev)) or an honest
`class-derived` label pointing at an OWASP XSS Filter Evasion Cheat Sheet
section or a named mXSS research class. The harness runs every entry against
every configured sanitizer and reports what actually happened — per entry, per
target — plus the differences between targets.

The core is zero-dependency Node.js (ESM). Sanitizers and jsdom are dev-time
dependencies loaded through adapters, so the corpus stays usable by any
tooling and the harness stays dependency-light.

## Why

- Sanitizers fail in *different ways on the same input*. Single-vendor test
  suites cannot see that; differential runs can. The corpus classes are not
  hypothetical — each one traces back to real failures:
  - `javascript:`/`data:` inside `meta refresh content`, invisible to
    attribute-name-keyed scheme policies — GHSA-cv27-6wvh-8x7j (CVE-2026-113661)
  - raw-text `xmp` content re-emitted as live HTML under the *default*
    sanitize-html config — GHSA-rpr9-rxv7-x643 (CVE-2026-44990)
  - `</textarea/>` solidus-close mXSS / allowedTags bypass —
    GHSA-jxwj-j7wr-gfrw (CVE-2026-63670)
  - mutation XSS via serialize/parse roundtrips and HTML→MathML namespace
    changes — GHSA-63q7-h895-m982 (CVE-2020-26870, DOMPurify)
  - SVG SMIL `values` URI-list scheme bypass — GHSA-g8qq-57p8-ggw5
    (CVE-2026-84371)
  - plus the classic [OWASP XSS Filter Evasion Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XSS_Filter_Evasion_Cheat_Sheet.html)
    classes (embedded tabs/newlines, decimal/hex entities, extraneous open
    brackets, no-closing script tags, downlevel-hidden comments, …).
- Provenance is enforced, not aspirational: advisory references must name a
  GHSA/CVE that was looked up on `api.osv.dev`; everything else is labeled
  `class-derived`. No invented identifiers, ever. See
  [CONTRIBUTING.md](CONTRIBUTING.md) for the policy and
  [tests/corpus.test.js](tests/corpus.test.js) for the pinned advisory list.

## Quickstart

```bash
npm install
npm test
node src/cli.js run --target sanitize-html --target dompurify
```

## What a run looks like

Real output from the shipped demo (2026-12-19, sanitize-html 2.19.0,
DOMPurify 3.5.1, both default configs). Full table: [demo-output.txt](demo-output.txt).

```
$ node src/cli.js run --target sanitize-html --target dompurify
nastyhtml v0.1.0 — differential run
targets : sanitize-html (sanitize-html@2.19.0 (default config))  ·  dompurify (dompurify@3.5.1 (default config, jsdom@31.3.0))
corpus  : 52 entries · 10 classes

ID      CLASS                       PAYLOAD                                    SANITIZE-HTML   DOMPURIFY       DIFF
(...)
CC-004  context-confusion           <div style="width: expression(alert(1));"... blocked         passed-through  DIFF
CC-005  context-confusion           <div style="background-image: url(javascr... blocked         passed-through  DIFF
(...)

Summary:
  sanitize-html : blocked 52 · mutated 0 · passed-through 0
  dompurify     : blocked 50 · mutated 0 · passed-through 2
  differentials : 2 of 52 entries differ across targets
  verdict gate  : exit 0 — no dangerous entry passed through intact to all targets
```

The two differentials are genuine observed behavior, not claims about
exploitability: DOMPurify's default config preserves `style` attribute values
verbatim (it does not sanitize CSS in style attributes), so the legacy-IE
`expression()` / `url(javascript:…)` indicators survive unchanged, while
sanitize-html strips the style attribute. Both payloads are inert in modern
browsers — which is exactly why the entry metadata says what the sanitizer
*should* do, and the harness only reports what it *actually* did.

## Verdict model

For each entry × target the harness sanitizes, then inspects the output, then
serializes and **reparses** the output and inspects again (the mXSS second
stage):

| verdict         | meaning |
| --------------- | ------- |
| `blocked`       | no danger indicators survive, direct or after serialize+reparse |
| `mutated`       | indicators survive, but the output differs from the input (mXSS signature) |
| `passed-through`| indicators survive and the output is byte-identical to the input |

Danger indicators are conservative: a surviving `<script>`, any `on*` event
handler, executable schemes (`javascript:`, `vbscript:`, `data:text/html`,
`data:image/svg+xml`) in URL-bearing attributes (including SMIL
`values`/`to`/`from`/`by` URI lists), `meta refresh` to executable URLs,
dangerous CSS (`expression(`, `javascript:` in url()), and script-carrying
`srcdoc`. An indicator is "looks like a live sink", not proof of exploitability
— the corpus entry's `notes` carry the interpretation.

**CI gate:** the process exits non-zero iff at least one corpus entry marked
`dangerous` passed through *intact to every configured target*. One target
keeping an entry inert is a differential (interesting, exit 0); all targets
letting the same dangerous payload through unchanged is a red flag (exit 1).

`--json` emits the same run as a machine-readable document (per-target outputs
and danger-indicator hits included).

## Corpus

Ten classes, one JSON file per class in [corpus/](corpus/):

| class | what it covers |
| ----- | -------------- |
| `scheme-bypass` | javascript:/data:/vbscript: via case, entities, control chars, homoglyphs, secondary URL attributes (`action`, `formaction`) |
| `mxss` | mutation XSS: RCDATA solidus closes, raw-text unwrapping, foreign-content roundtrips |
| `svg-smil` | SMIL `animate`/`set` rewriting `href` to `javascript:` destinations |
| `meta-refresh` | executable destinations inside `meta content` |
| `context-confusion` | noscript scripting state, raw-text elements, style/CSS sinks |
| `serialization-differential` | parse→serialize→reparse instability: foster parenting, template content, RCDATA; plus benign stability probes |
| `iframe-protocol-relative` | `//`, `javascript:`, `data:` iframe src and `srcdoc` |
| `allowlist-bypass` | classic filter-evasion shapes (event handlers, malformed/unclosed script tags) |
| `namespace-mutation` | the HTML ↔ foreign-content boundary (svg onload, script in SVG, foreignObject, CDATA) |
| `comment-break` | conditional comments, comments closed inside attributes, bogus comments |

Entry schema and the reference-honesty rules: [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

See [docs/milestones.md](docs/milestones.md) — corpus growth and runner
stability (M1), a five-sanitizer adapter matrix with a language-agnostic
subprocess protocol and PR-friendly contribution flow (M2), fuzz-generation
mode and versioned corpus releases (M3).

## Responsible use

This is a defensive research dataset and test harness. Use it to test
sanitizers you build, integrate, or are authorized to assess. The payloads are
well-known public classes with public references — nastyhtml adds structure,
provenance, and tooling, not new attack capability.

## License

MIT — see [LICENSE](LICENSE).
