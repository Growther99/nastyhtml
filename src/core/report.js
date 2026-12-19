// Output rendering: human table + summary, machine JSON.

const PAYLOAD_W = 44;
const VERDICT_W = 15; // 'passed-through*'
const ID_W = 7;
const CLASS_W = 27;
const DIFF_W = 5;

function previewPayload(p) {
  const escaped = String(p)
    .replace(/\\/g, '\\\\')
    .replace(/\t/g, '\\t')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r');
  return escaped.length > PAYLOAD_W ? escaped.slice(0, PAYLOAD_W - 3) + '...' : escaped;
}

function reparseOnly(result, target) {
  return !result.details[target].direct.dangerous && result.details[target].reparse.dangerous;
}

export function renderTable(meta, results, targetNames) {
  const lines = [];
  lines.push(`nastyhtml v${meta.version} — differential run`);
  lines.push(`targets : ${targetNames.map((t) => `${t} (${meta.targetLabels[t]})`).join('  ·  ')}`);
  lines.push(`corpus  : ${results.length} entries · ${new Set(results.map((r) => r.entry.class)).size} classes`);
  lines.push('');
  lines.push(
    [
      'ID'.padEnd(ID_W),
      'CLASS'.padEnd(CLASS_W),
      'PAYLOAD'.padEnd(PAYLOAD_W),
      ...targetNames.map((t) => t.toUpperCase().padEnd(VERDICT_W)),
      'DIFF',
    ].join(' '),
  );
  lines.push('-'.repeat(ID_W + CLASS_W + PAYLOAD_W + VERDICT_W * targetNames.length + DIFF_W + targetNames.length + 4));
  for (const r of results) {
    const row = [
      r.entry.id.padEnd(ID_W),
      r.entry.class.padEnd(CLASS_W),
      previewPayload(r.entry.payload).padEnd(PAYLOAD_W),
    ];
    for (const t of targetNames) {
      let v = r.verdicts[t];
      if (reparseOnly(r, t) && v !== 'blocked') v += '*';
      row.push(String(v).padEnd(VERDICT_W));
    }
    row.push(hasDiff(r, targetNames) ? 'DIFF' : '');
    lines.push(row.join(' '));
  }
  lines.push('');
  lines.push(...renderSummary(meta, results, targetNames));
  lines.push('');
  lines.push('* = danger indicator only appeared after serialize+reparse (mXSS signature)');
  lines.push('verdicts: blocked = neutralized · mutated = indicators survive, output changed · passed-through = indicators survive, output unchanged');
  return lines.join('\n');
}

function hasDiff(r, targetNames) {
  return new Set(targetNames.map((t) => r.verdicts[t])).size > 1;
}

export function renderSummary(meta, results, targetNames) {
  const lines = ['Summary:'];
  for (const t of targetNames) {
    const counts = { blocked: 0, mutated: 0, 'passed-through': 0 };
    for (const r of results) counts[r.verdicts[t]] += 1;
    lines.push(
      `  ${t.padEnd(14)}: blocked ${counts.blocked} · mutated ${counts.mutated} · passed-through ${counts['passed-through']}`,
    );
  }
  const diffs = results.filter((r) => hasDiff(r, targetNames)).length;
  lines.push(`  differentials : ${diffs} of ${results.length} entries differ across targets`);
  const reparseList = [];
  for (const r of results) {
    for (const t of targetNames) {
      if (reparseOnly(r, t)) reparseList.push(`${r.entry.id}[${t}]`);
    }
  }
  if (reparseList.length) {
    lines.push(`  reparse-only  : danger indicators appeared only after serialize+reparse in: ${reparseList.join(', ')}`);
  }
  lines.push(
    `  verdict gate  : exit ${meta.exitCode}${
      meta.culprit
        ? ` — dangerous entry ${meta.culprit} passed through INTACT to ALL targets`
        : ' — no dangerous entry passed through intact to all targets'
    }`,
  );
  return lines;
}

export function renderJson(meta, results, targetNames, exitCode) {
  return JSON.stringify(
    {
      tool: 'nastyhtml',
      version: meta.version,
      targets: targetNames.map((t) => ({ name: t, runtime: meta.targetLabels[t] })),
      entryCount: results.length,
      classCount: new Set(results.map((r) => r.entry.class)).size,
      results: results.map((r) => ({
        id: r.entry.id,
        class: r.entry.class,
        cwe: r.entry.cwe,
        expected: r.entry.expected_behavior,
        dangerous: r.entry.dangerous !== false,
        reference: r.entry.reference,
        reference_type: r.entry.reference_type,
        payload: r.entry.payload,
        targets: Object.fromEntries(
          targetNames.map((t) => [
            t,
            {
              verdict: r.verdicts[t],
              output: r.outputs[t],
              danger_hits: { direct: r.details[t].direct.hits, reparse: r.details[t].reparse.hits },
            },
          ]),
        ),
        differential: hasDiff(r, targetNames),
      })),
      summary: {
        verdict_counts: Object.fromEntries(
          targetNames.map((t) => [
            t,
            (() => {
              const counts = { blocked: 0, mutated: 0, 'passed-through': 0 };
              for (const r of results) counts[r.verdicts[t]] += 1;
              return counts;
            })(),
          ]),
        ),
        differential_rows: results.filter((r) => hasDiff(r, targetNames)).length,
      },
      exit_code: exitCode,
      exit_reason: meta.culprit
        ? `dangerous entry ${meta.culprit} passed through intact to ALL targets`
        : 'no dangerous entry passed through intact to all targets',
    },
    null,
    2,
  );
}
