// Removes a build output directory of this package (dist/, build-test/) before a build: the only files this script
// touches are below the package's own directory.
import { rm } from 'node:fs/promises';
import { resolve, relative, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
for (const name of process.argv.slice(2)) {
  const target = resolve(root, name);
  if (relative(root, target).startsWith('..') || target === root) {
    throw new Error(`refusing to remove ${target}: not below ${root}`);
  }
  await rm(target, { recursive: true, force: true });
}
