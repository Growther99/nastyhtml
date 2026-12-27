# Changelog

All notable changes to nastyhtml are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-27

First tagged release.

### Added
- Corpus: 52 entries across 10 classes (scheme-bypass, mxss, svg-smil,
  meta-refresh, context-confusion, serialization-differential,
  iframe-protocol-relative, allowlist-bypass, namespace-mutation,
  comment-break). 14 entries trace to verified GHSA/CVE advisories,
  38 are honestly labeled `class-derived`. See
  [docs/corpus-stats.md](docs/corpus-stats.md).
- Differential harness (zero runtime dependencies, Node >= 18): runs every
  entry against every configured sanitizer adapter, inspects output, then
  serializes + reparses and inspects again (mXSS second stage).
- Verdict model: `blocked` / `mutated` / `passed-through`, with a CI gate
  that exits non-zero iff a dangerous entry passes through intact to
  **all** targets.
- Adapters for sanitize-html and DOMPurify (default configs, dev-time
  dependencies), `--json` machine-readable runs, `--class` filtering.
- 44 tests; CI on Node 22/24 including the differential run as a gate.
- SECURITY.md, GOVERNANCE.md, CONTRIBUTING.md with the provenance policy
  (no invented identifiers), issue templates, and an
  [adapter guide](docs/adapter-guide.md).

### Observed at release (2026-12-27, default configs)
- sanitize-html 2.19.0: blocked 52/52.
- DOMPurify 3.5.1 (jsdom 31.3.0): blocked 50/52, 2 passed-through
  (legacy-IE CSS indicators in `style` attributes, inert in modern
  browsers — a differential, not a claimed bypass).
- Differentials: 2 of 52 entries.

### Known limitations
- Danger indicators are conservative heuristics ("looks like a live sink"),
  not proof of exploitability.
- Two adapters, default configs only; no fuzz-generation mode yet.
