// Corpus loader and schema validation. Zero runtime dependencies.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

export const REFERENCE_TYPES = ['advisory', 'class-derived'];
export const EXPECTED_BEHAVIORS = ['block', 'sanitize'];

const REQUIRED_FIELDS = [
  'id',
  'payload',
  'class',
  'cwe',
  'reference',
  'reference_type',
  'expected_behavior',
  'notes',
];

export function validateEntry(entry, file) {
  const where = `${file}#${entry?.id ?? '<missing-id>'}`;
  if (entry === null || typeof entry !== 'object') {
    throw new Error(`corpus entry ${where}: not an object`);
  }
  for (const field of REQUIRED_FIELDS) {
    if (entry[field] === undefined || entry[field] === null || entry[field] === '') {
      throw new Error(`corpus entry ${where}: missing required field '${field}'`);
    }
  }
  if (typeof entry.payload !== 'string' || entry.payload.length === 0) {
    throw new Error(`corpus entry ${where}: payload must be a non-empty string`);
  }
  if (!/^CWE-\d+$/.test(entry.cwe)) {
    throw new Error(`corpus entry ${where}: cwe must look like 'CWE-79', got '${entry.cwe}'`);
  }
  if (!REFERENCE_TYPES.includes(entry.reference_type)) {
    throw new Error(`corpus entry ${where}: reference_type must be one of ${REFERENCE_TYPES.join(', ')}`);
  }
  if (!EXPECTED_BEHAVIORS.includes(entry.expected_behavior)) {
    throw new Error(`corpus entry ${where}: expected_behavior must be one of ${EXPECTED_BEHAVIORS.join(', ')}`);
  }
  if (typeof entry.notes !== 'string') {
    throw new Error(`corpus entry ${where}: notes must be a string`);
  }
  if (entry.dangerous !== undefined && typeof entry.dangerous !== 'boolean') {
    throw new Error(`corpus entry ${where}: dangerous, when present, must be a boolean`);
  }
  if (entry.reference_type === 'advisory' && !/(GHSA|CVE)/.test(entry.reference)) {
    throw new Error(`corpus entry ${where}: advisory reference must name a GHSA or CVE identifier`);
  }
}

export function loadCorpus(dir) {
  const files = readdirSync(dir)
    .filter((f) => f.endsWith('.json'))
    .sort();
  if (files.length === 0) {
    throw new Error(`no corpus files (*.json) found in ${dir}`);
  }
  const classes = [];
  const seenIds = new Map();
  for (const file of files) {
    const parsed = JSON.parse(readFileSync(join(dir, file), 'utf8'));
    if (typeof parsed.class !== 'string' || !Array.isArray(parsed.entries)) {
      throw new Error(`corpus file ${file}: expected top-level { "class", "entries" }`);
    }
    for (const entry of parsed.entries) {
      validateEntry(entry, file);
      if (entry.class !== parsed.class) {
        throw new Error(`${file}#${entry.id}: entry.class ('${entry.class}') must match file class ('${parsed.class}')`);
      }
      if (seenIds.has(entry.id)) {
        throw new Error(`duplicate corpus id '${entry.id}' in ${file} (already defined in ${seenIds.get(entry.id)})`);
      }
      seenIds.set(entry.id, file);
    }
    classes.push({
      file,
      class: parsed.class,
      description: typeof parsed.description === 'string' ? parsed.description : '',
      entries: parsed.entries,
    });
  }
  return classes;
}

export function flattenEntries(classes) {
  return classes.flatMap((c) => c.entries.map((e) => ({ ...e })));
}
