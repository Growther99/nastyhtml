#!/usr/bin/env node
// nastyhtml — open corpus of nasty HTML inputs + differential testing harness
// for HTML sanitizers. Zero runtime dependencies; sanitizers/jsdom are dev-time
// dependencies loaded through adapters/.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { loadCorpus, flattenEntries } from './core/loader.js';
import { computeVerdict, computeExitCode } from './core/verdict.js';
import { renderTable, renderJson } from './core/report.js';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');
const pkg = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8'));

const USAGE = `nastyhtml v${pkg.version} — differential testing harness for HTML sanitizers

Usage:
  node src/cli.js run   --target <name> [--target <name> ...] [--json] [--class <class> ...] [--corpus <dir>]
  node src/cli.js list  [--corpus <dir>]
  node src/cli.js help
  node src/cli.js version

Targets are adapter modules in adapters/ (sanitize-html, dompurify).
Exit code: 0 = no dangerous corpus entry passed through intact to ALL targets,
           1 = at least one did (CI signal), 2 = usage/adapter error.

Verdicts per entry and target:
  blocked        no danger indicators survive sanitization (direct or reparse)
  mutated        indicators survive, but output differs from input (mXSS signature)
  passed-through indicators survive and output is byte-identical to input`;

function parseArgs(argv) {
  const opts = { command: null, targets: [], cls: [], corpus: 'corpus', json: false };
  const rest = [...argv];
  if (rest.length === 0) {
    opts.command = 'help';
    return { opts, error: 'no command given' };
  }
  opts.command = rest.shift();
  while (rest.length > 0) {
    const a = rest.shift();
    if (a === '--target' && rest.length) opts.targets.push(rest.shift());
    else if (a.startsWith('--target=')) opts.targets.push(a.slice('--target='.length));
    else if (a === '--class' && rest.length) opts.cls.push(rest.shift());
    else if (a.startsWith('--class=')) opts.cls.push(a.slice('--class='.length));
    else if (a === '--corpus' && rest.length) opts.corpus = rest.shift();
    else if (a.startsWith('--corpus=')) opts.corpus = a.slice('--corpus='.length);
    else if (a === '--json') opts.json = true;
    else return { opts, error: `unknown or incomplete option: ${a}` };
  }
  return { opts, error: null };
}

async function loadTarget(name) {
  if (!/^[a-z0-9-]+$/.test(name)) {
    console.error(`invalid target name: '${name}'`);
    process.exit(2);
  }
  try {
    const mod = await import(new URL(`../adapters/${name}.js`, import.meta.url).href);
    const target = mod.default;
    if (typeof target.sanitize !== 'function' || typeof target.name !== 'string' || typeof target.runtime !== 'string') {
      throw new Error('adapter must default-export { name, runtime, sanitize(html) }');
    }
    return target;
  } catch (err) {
    console.error(`failed to load target '${name}': ${err.message}`);
    console.error("hint: run 'npm install' so the dev-time sanitizer dependencies exist");
    process.exit(2);
  }
}

async function loadInspector() {
  const sharedDom = await import(new URL('../adapters/shared-dom.js', import.meta.url).href);
  return sharedDom.inspectChain;
}

async function run(opts) {
  const uniqueTargets = [...new Set(opts.targets)];
  if (uniqueTargets.length === 0) {
    console.error('run requires at least one --target');
    console.error(USAGE);
    process.exit(2);
  }
  const targets = [];
  for (const name of uniqueTargets) targets.push(await loadTarget(name));
  const inspectChain = await loadInspector();

  const classes = loadCorpus(resolve(root, opts.corpus));
  let entries = flattenEntries(classes);
  if (opts.cls.length > 0) {
    const wanted = new Set(opts.cls);
    entries = entries.filter((e) => wanted.has(e.class));
    if (entries.length === 0) {
      console.error(`no corpus entries match --class ${[...wanted].join(',')}`);
      process.exit(2);
    }
  }

  const targetNames = targets.map((t) => t.name);
  const results = [];
  for (const entry of entries) {
    const verdicts = {};
    const outputs = {};
    const details = {};
    for (const target of targets) {
      let output;
      try {
        output = String(target.sanitize(entry.payload));
      } catch (err) {
        output = '';
      }
      const chain = inspectChain(output);
      verdicts[target.name] = computeVerdict({
        input: entry.payload,
        output,
        directDanger: chain.direct.dangerous,
        reparseDanger: chain.reparse.dangerous,
      });
      outputs[target.name] = output;
      details[target.name] = chain;
    }
    results.push({ entry, verdicts, outputs, details });
  }

  const { exitCode, culprit } = computeExitCode(results, targetNames);
  const meta = {
    version: pkg.version,
    culprit,
    exitCode,
    targetLabels: Object.fromEntries(targets.map((t) => [t.name, t.runtime])),
  };
  if (opts.json) {
    console.log(renderJson(meta, results, targetNames, exitCode));
  } else {
    console.log(renderTable(meta, results, targetNames));
  }
  process.exit(exitCode);
}

async function list(opts) {
  const classes = loadCorpus(resolve(root, opts.corpus));
  const lines = [`nastyhtml v${pkg.version} — corpus overview (${classes.length} classes)`];
  for (const c of classes) {
    lines.push(`  ${c.class.padEnd(26)} ${String(c.entries.length).padStart(3)} entries  ${c.description}`);
  }
  const total = classes.reduce((n, c) => n + c.entries.length, 0);
  lines.push(`  total: ${total} entries`);
  console.log(lines.join('\n'));
}

const { opts, error } = parseArgs(process.argv.slice(2));
if (error) {
  console.error(`error: ${error}\n`);
}
switch (opts.command) {
  case 'run':
    await run(opts);
    break;
  case 'list':
    await list(opts);
    break;
  case 'version':
    console.log(`nastyhtml v${pkg.version}`);
    break;
  case 'help':
  default:
    console.log(USAGE);
    process.exit(error ? 2 : 0);
}
