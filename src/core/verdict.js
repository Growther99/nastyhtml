// Verdict semantics for the differential harness.
//
//   blocked        — after sanitization, no danger indicators remain in the
//                    output, neither directly nor after a serialize/reparse cycle.
//   mutated        — danger indicators remain in the output, but the output
//                    differs from the input (sanitizer transformed the payload
//                    yet an indicator survived — the classic mXSS signature).
//   passed-through — danger indicators remain and the sanitized output is
//                    byte-identical to the input (sanitizer did nothing here).

export const VERDICTS = ['blocked', 'mutated', 'passed-through'];

export function normalize(s) {
  return String(s ?? '').trim();
}

export function computeVerdict({ input, output, directDanger, reparseDanger }) {
  const dangerous = Boolean(directDanger || reparseDanger);
  if (!dangerous) return 'blocked';
  return normalize(output) === normalize(input) ? 'passed-through' : 'mutated';
}

// CI gate: non-zero exit code iff at least one dangerous corpus entry passed
// through INTACT to EVERY configured target.
export function computeExitCode(results, targetNames) {
  for (const result of results) {
    const isDangerous = result.entry.dangerous !== false;
    if (!isDangerous) continue;
    const allIntact = targetNames.every((t) => result.verdicts[t] === 'passed-through');
    if (allIntact) {
      return { exitCode: 1, culprit: result.entry.id };
    }
  }
  return { exitCode: 0, culprit: null };
}

export function hasDifferential(verdicts, targetNames) {
  return new Set(targetNames.map((t) => verdicts[t])).size > 1;
}
