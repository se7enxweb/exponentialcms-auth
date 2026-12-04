// Runs the compiled tests of a directory with Node's test runner: every *.test.js below it, by name (Node 20 and
// 22+ read the arguments of --test differently, so the files are listed here).
import { readdir } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { spawn } from 'node:child_process';

async function find(dir) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await find(path)));
    else if (entry.name.endsWith('.test.js')) out.push(path);
  }
  return out;
}

const files = (await find(process.argv[2] ?? 'build-test/test')).sort();
if (files.length === 0) {
  console.error('no test files');
  process.exit(1);
}
const child = spawn(process.execPath, ['--test', ...files.map((f) => relative(process.cwd(), f))], { stdio: 'inherit' });
child.on('exit', (code) => process.exit(code ?? 1));
