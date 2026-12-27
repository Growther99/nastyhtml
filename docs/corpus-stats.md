# Corpus statistics

Generated 2026-12-27 from the corpus files in this repo. Reproduce with:

```bash
python3 - <<'EOF'
import json, glob, collections
total = 0; rt = collections.Counter()
for f in sorted(glob.glob('corpus/*.json')):
    d = json.load(open(f))
    total += len(d['entries'])
    rt.update(e.get('reference_type') for e in d['entries'])
    print(d['class'], len(d['entries']))
print('total', total, dict(rt))
EOF
node src/cli.js run --target sanitize-html --target dompurify   # verdicts
```

| class | entries | advisory-backed | class-derived | marked dangerous |
| ----- | ------- | --------------- | ------------- | ---------------- |
| `allowlist-bypass` | 5 | 0 | 5 | 5 |
| `comment-break` | 4 | 0 | 4 | 4 |
| `context-confusion` | 5 | 1 | 4 | 4 |
| `iframe-protocol-relative` | 4 | 0 | 4 | 3 |
| `meta-refresh` | 3 | 2 | 1 | 3 |
| `mxss` | 6 | 4 | 2 | 6 |
| `namespace-mutation` | 4 | 0 | 4 | 4 |
| `scheme-bypass` | 11 | 2 | 9 | 10 |
| `serialization-differential` | 5 | 0 | 5 | 3 |
| `svg-smil` | 5 | 5 | 0 | 5 |
| **total** | **52** | **14** | **38** | **47** |

Differential run at generation time (default configs, Node 22):
sanitize-html 2.19.0 blocked 52/52; DOMPurify 3.5.1 (jsdom 31.3.0)
blocked 50/52 with 2 passed-through (legacy-IE CSS indicators in `style`
attributes, inert in modern browsers); 2 of 52 entries differ across
targets; CI gate exit 0. Full table: [../demo-output.txt](../demo-output.txt).
