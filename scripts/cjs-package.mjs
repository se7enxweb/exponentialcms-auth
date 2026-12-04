// Marks dist/cjs as CommonJS, so Node reads the require() build as such inside a "type": "module" package.
import { writeFile } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
await writeFile(resolve(root, 'dist/cjs/package.json'), '{\n  "type": "commonjs"\n}\n');
