# Contributing to nastyhtml

nastyhtml is an open corpus of nasty HTML inputs plus a differential testing
harness for HTML sanitizers. Corpus entries, new sanitizer adapters, and
harness improvements are all welcome.

## Ground rules (read first)

1. **Defensive purpose only.** Every entry must have a plausible defensive
   story: it exists so sanitizer authors and integrators can test their
   allowlists, scheme policies, and serialization paths. Do not submit entries
   whose only purpose is attacking a specific live site or service.
2. **References must be honest.** This is a hard, non-negotiable requirement:
   - If you cite an advisory (CVE/GHSA), **verify the ID against the OSV API**
     first (`https://api.osv.dev/v1/vulns/<GHSA-ID>`) and set
     `reference_type: "advisory"`.
   - If you cannot verify an exact identifier, cite the *class* (an OWASP XSS
     Filter Evasion Cheat Sheet section, a named mXSS research class, a
     parser-differential class) and set `reference_type: "class-derived"`.
   - **Never invent or "reconstruct" advisory IDs.** A wrong CVE number is
     worse than no CVE number.
3. **No zero-day payloads for third-party projects.** If you find a new
   sanitizer bug, report it to that project first. Add the corpus entry once
   the class is public, with the advisory reference filled in.

## Corpus entry format

One JSON file per class in `corpus/`, each entry:

```json
{
  "id": "SB-012",
  "payload": "<a href=\"javascript:alert(1)\">x</a>",
  "class": "scheme-bypass",
  "cwe": "CWE-79",
  "reference": "GHSA-xxxx-xxxx-xxxx / CVE-YYYY-NNNN (project, fixed X.Y) — verified via api.osv.dev",
  "reference_type": "advisory",
  "expected_behavior": "block",
  "dangerous": true,
  "notes": "Why this exists and what a sanitizer must do to be correct."
}
```

Field semantics:

- `id` — `XX-NNN`: two-letter class prefix (`SB` scheme-bypass, `MX` mxss,
  `SM` svg-smil, `MR` meta-refresh, `CC` context-confusion, `SD`
  serialization-differential, `IF` iframe-protocol-relative, `AB`
  allowlist-bypass, `NM` namespace-mutation, `CB` comment-break) + sequence
  number. Unique across the whole corpus.
- `payload` — the exact input string given to every sanitizer adapter.
- `cwe` — `CWE-<number>`, most entries are CWE-79 or CWE-80.
- `reference` / `reference_type` — provenance; see the honesty rules above.
  `advisory` requires a literal GHSA/CVE token in `reference`.
- `expected_behavior` — `block` (the sanitizer must neutralize it) or
  `sanitize` (handling is policy-dependent; e.g. protocol-relative iframes,
  normalization probes). This documents intent; it is not asserted by tests.
- `dangerous` — optional boolean. `false` marks probes that are not direct
  script sinks in modern browsers (homoglyphs, benign structural round-trips,
  framing-only risks). Such entries never trip the CI exit gate. Default
  (omitted) is `true`.
- `notes` — one or two honest sentences: what the input demonstrates and what
  correct sanitizer behavior looks like.

The loader (`src/core/loader.js`) validates all of this at runtime, and
`tests/corpus.test.js` pins the set of cited GHSA identifiers — extend the
pinned list when you add a new advisory reference.

## Development

```bash
npm install          # dev-time deps only: sanitize-html, dompurify, jsdom
npm test             # node --test
node src/cli.js run --target sanitize-html --target dompurify
```

- The core (`src/`) has **zero runtime dependencies**; jsdom and the
  sanitizers are dev-time dependencies loaded through `adapters/`.
- Add a new sanitizer by dropping `adapters/<name>.js` that default-exports
  `{ name, runtime, sanitize(html) }`.
- Keep `demo-output.txt` regenerated (`npm run demo > demo-output.txt`) when
  corpus or adapters change, and update the README sample if the headline
  results change.

## Commits & pull requests

- Corpus additions: one class per PR, entries in class-sequence order,
  advisory references verified (say so in the PR description; paste the OSV
  lookup you did).
- Harness changes: tests must stay green (`npm test`), including the CLI
  integration tests.
- Commit style: imperative subject line, body explains *why*.
