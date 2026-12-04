// Loads every require() build of the package's exports with require(), after a build: fails when one cannot be
// loaded as CommonJS or exports nothing.
import { createRequire } from 'node:module';
import { readFile } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(resolve(root, 'package.json'));
const pkg = JSON.parse(await readFile(resolve(root, 'package.json'), 'utf8'));
let failed = false;
for (const [path, target] of Object.entries(pkg.exports)) {
  const file = typeof target === 'object' ? target.require?.default : undefined;
  if (!file) continue;
  try {
    const names = Object.keys(require(resolve(root, file)));
    if (names.length === 0) throw new Error('no exports');
    console.log(`PASS ${path}: ${names.join(', ')}`);
  } catch (error) {
    failed = true;
    console.error(`FAIL ${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
}
process.exit(failed ? 1 : 0);
