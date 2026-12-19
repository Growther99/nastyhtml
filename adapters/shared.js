// Shared adapter utilities. Dev-time only (adapters depend on devDependencies).
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const require = createRequire(import.meta.url);

// Resolve the installed version of a dev dependency without relying on
// subpath exports being exposed for package.json.
export function versionOf(pkgName) {
  try {
    const p = require.resolve(`${pkgName}/package.json`);
    return JSON.parse(readFileSync(p, 'utf8')).version;
  } catch {
    // walk up from the module's entry file to its package.json
    try {
      const main = require.resolve(pkgName);
      let dir = dirname(main);
      for (let i = 0; i < 10; i++) {
        try {
          const pj = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
          if (pj.name === pkgName) return pj.version;
        } catch {
          /* keep walking */
        }
        const parent = dirname(dir);
        if (parent === dir) break;
        dir = parent;
      }
    } catch {
      /* fall through */
    }
  }
  return 'unknown';
}
