// Extracts every fenced code block of the documentation (README.md, docs/**/*.md, examples/**/README.md) and checks
// it: TypeScript blocks are type-checked as modules against the built package (npm run build first), JavaScript
// blocks are parsed, JSON blocks are parsed. Every fence must name its language, so no block slips through
// unclassified. Shell, INI, GraphQL, HTTP and text blocks are counted, not run.
//
//   node scripts/check-doc-blocks.mjs
//
// A TypeScript block sees the ambient names of scripts/doc-globals.d.ts (a `client`, a `request` ...), so a short
// block can use them without repeating its setup. A block that must not compile (a mistake shown on purpose) is
// preceded by the line <!-- doc-check: skip --> and is reported as skipped. A block with the info string
// `ts declaration` is a signature copied from the source by scripts/api-docs.mjs: `docs:api --check` verifies it is
// identical to the compiled source, so it is counted here, not compiled again.
import { readdirSync, readFileSync, writeFileSync, mkdirSync, existsSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import ts from 'typescript';

const root = process.cwd();
const outDir = resolve(root, 'build-docs');

function walk(dir, found = []) {
  if (!existsSync(dir)) return found;
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name.startsWith('.')) continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) walk(path, found);
    else if (name.endsWith('.md')) found.push(path);
  }
  return found;
}

const files = [resolve(root, 'README.md'), ...walk(resolve(root, 'docs')), ...walk(resolve(root, 'examples')).filter((f) => f.endsWith('README.md'))].filter(existsSync);

const TS = new Set(['ts', 'typescript', 'tsx', 'mts']);
const JS = new Set(['js', 'javascript', 'mjs', 'jsx']);
const JSON_LANGS = new Set(['json']);
const COUNTED = new Set(['bash', 'sh', 'shell', 'console', 'ini', 'graphql', 'gql', 'http', 'text', 'txt', 'php', 'yaml', 'yml', 'toml', 'diff', 'html', 'xml', 'dockerfile', 'nginx', 'apache', 'jsonc', 'css', 'powershell', 'cmd']);

const problems = [];
const tsFiles = new Map(); // generated path -> { md, line }
const counts = { ts: 0, js: 0, json: 0, declarations: 0, other: 0, skipped: 0 };
mkdirSync(outDir, { recursive: true });

for (const file of files) {
  const lines = readFileSync(file, 'utf8').split('\n');
  const rel = relative(root, file);
  for (let i = 0; i < lines.length; i++) {
    const open = /^(\s*)(`{3,}|~{3,})(.*)$/.exec(lines[i]);
    if (!open) continue;
    const indent = open[1].length;
    const fence = open[2];
    const info = open[3].trim();
    const lang = info.split(/\s+/)[0].toLowerCase();
    const start = i + 1;
    const body = [];
    let j = i + 1;
    for (; j < lines.length; j++) {
      if (new RegExp(`^\\s*${fence[0]}{${fence.length},}\\s*$`).test(lines[j])) break;
      body.push(lines[j].slice(Math.min(indent, lines[j].length - lines[j].trimStart().length)));
    }
    if (j >= lines.length) {
      problems.push(`${rel}:${start}: a code fence that is never closed`);
      break;
    }
    i = j;
    const skip = start >= 3 && /<!--\s*doc-check:\s*skip\s*-->/.test(lines[start - 2] + lines[start - 3]);
    if (!lang) {
      problems.push(`${rel}:${start}: a code block without a language (write \`\`\`ts, \`\`\`bash, \`\`\`text ...)`);
      continue;
    }
    if (skip) {
      counts.skipped++;
      continue;
    }
    const code = body.join('\n');
    if (TS.has(lang) && /\bdeclaration\b/.test(info)) {
      if (rel !== 'docs/api-reference.md') problems.push(`${rel}:${start}: \`ts declaration\` blocks belong to the generated docs/api-reference.md only`);
      counts.declarations++;
    } else if (TS.has(lang) || JS.has(lang)) {
      const isTs = TS.has(lang);
      if (isTs) counts.ts++;
      else counts.js++;
      const slug = rel.replace(/[^A-Za-z0-9]+/g, '_');
      const ext = isTs ? (lang === 'tsx' ? '.tsx' : '.mts') : '.mjs';
      const path = join(outDir, `${slug}__L${start}${ext}`);
      writeFileSync(path, `${code}\nexport {};\n`);
      tsFiles.set(path, { md: rel, line: start });
    } else if (JSON_LANGS.has(lang)) {
      counts.json++;
      try {
        JSON.parse(code);
      } catch (error) {
        problems.push(`${rel}:${start}: JSON that does not parse: ${error.message}`);
      }
    } else if (COUNTED.has(lang)) {
      counts.other++;
    } else {
      problems.push(`${rel}:${start}: an unknown code block language "${lang}"`);
    }
  }
}

const globals = resolve(root, 'scripts/doc-globals.d.ts');
const options = {
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.NodeNext,
  moduleResolution: ts.ModuleResolutionKind.NodeNext,
  lib: ['lib.es2022.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
  types: ['node'],
  strict: true,
  noEmit: true,
  skipLibCheck: true,
  allowJs: true,
  checkJs: false,
  jsx: ts.JsxEmit.ReactJSX,
  noUnusedLocals: false,
  exactOptionalPropertyTypes: true,
  noUncheckedIndexedAccess: true,
};
const roots = [...tsFiles.keys(), ...(existsSync(globals) ? [globals] : [])];
const program = ts.createProgram(roots, options);
for (const diagnostic of ts.getPreEmitDiagnostics(program)) {
  const message = ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n');
  if (diagnostic.file) {
    const origin = tsFiles.get(resolve(diagnostic.file.fileName));
    const { line } = diagnostic.file.getLineAndCharacterOfPosition(diagnostic.start ?? 0);
    if (origin) problems.push(`${origin.md}:${origin.line + line}: ${message}`);
    else problems.push(`${relative(root, diagnostic.file.fileName)}:${line + 1}: ${message}`);
  } else {
    problems.push(message);
  }
}

const summary = `${files.length} files; ${counts.ts} TypeScript, ${counts.js} JavaScript, ${counts.json} JSON blocks checked; ${counts.declarations} declarations verified against the source by docs:api --check; ${counts.other} shell/INI/GraphQL/text blocks counted; ${counts.skipped} skipped`;
if (problems.length > 0) {
  console.error(problems.join('\n'));
  console.error(`FAIL: ${problems.length} problem(s) in the documentation's code blocks (${summary})`);
  process.exit(1);
}
console.log(`PASS: ${summary}`);
