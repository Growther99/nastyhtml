# Adding a sanitizer adapter

Goal: a third sanitizer running against the full corpus in under 30 minutes.

## The contract
An adapter is one ES module in `adapters/` default-exporting:

```js
export default {
  name: 'my-sanitizer',              // CLI target name: /^[a-z0-9-]+$/
  runtime: 'my-sanitizer@1.2.3 (default config)',  // shown in reports
  sanitize: (html) => /* return sanitized HTML string */,
};
```

That is the whole interface. The harness handles corpus loading, verdicts,
serialize+reparse inspection, reporting, and the CI exit gate.

## Steps
1. `npm install --save-dev my-sanitizer` (sanitizers are dev-time
   dependencies; the corpus and core stay zero-dependency).
2. Copy `adapters/sanitize-html.js` to `adapters/my-sanitizer.js` and adapt:
   - `versionOf('my-sanitizer')` from `./shared.js` reads the installed
     version for the `runtime` string — reports must name exact versions.
   - If the sanitizer needs a DOM (like DOMPurify), follow
     `adapters/dompurify.js` + `adapters/shared-dom.js` (jsdom window).
   - Use the **default configuration** unless the adapter name says
     otherwise (e.g. `my-sanitizer-strict`). Differentials are only
     meaningful when configs are named honestly.
3. Run it: `node src/cli.js run --target my-sanitizer --target dompurify`
4. Add a smoke test in `tests/adapters.test.js` (adapter loads, returns a
   string, blocks a plain `<script>` entry).
5. `npm test`, then open a PR. Include the differential summary line from
   your run in the PR description.

## Rules
- No network calls, no filesystem writes inside `sanitize()`.
- Do not special-case corpus entries; adapters that detect the test are
  rejected. The point is measuring the sanitizer, not passing the corpus.
- A `passed-through` verdict is a differential to discuss, not an automatic
  vulnerability claim — check the entry `notes` before filing anything
  upstream, and disclose privately first if it looks real.
