// Writes docs/api-reference.md from the TSDoc comments of every export of every entry point of the package (the
// "exports" map of package.json: `.` is src/index.ts, `./react` is src/react.ts ...), with the TypeScript compiler
// that is already a development dependency (no generator to install).
//
//   node scripts/api-docs.mjs           write docs/api-reference.md
//   node scripts/api-docs.mjs --check   fail when the checked-in file differs, or when an export has no @example
//
// Conventions: every export has a summary and at least one @example holding a ```ts fenced block (the doc check
// type-checks those blocks like every other block of the docs). @param, @returns, @throws, @defaultValue,
// @deprecated, @see and @since are rendered when present.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { resolve, relative } from 'node:path';
import ts from 'typescript';

const root = process.cwd();
const check = process.argv.includes('--check');
const out = resolve(root, 'docs/api-reference.md');
const pkg = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8'));

/** The entry points: [import specifier, source file], from the types of the "exports" map. */
const entryPoints = [];
for (const [key, value] of Object.entries(pkg.exports ?? { '.': pkg.types })) {
  const types = typeof value === 'string' ? value : value?.import?.types ?? value?.types;
  if (typeof types !== 'string' || !types.endsWith('.d.ts')) continue;
  const src = resolve(root, types.replace(/^\.\/dist\/(esm|cjs)\//, 'src/').replace(/\.d\.ts$/, '.ts'));
  if (!existsSync(src)) throw new Error(`the entry point ${key} has no source file ${relative(root, src)}`);
  entryPoints.push({ specifier: key === '.' ? pkg.name : pkg.name + key.slice(1), file: src });
}

const program = ts.createProgram(entryPoints.map((e) => e.file), {
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.NodeNext,
  moduleResolution: ts.ModuleResolutionKind.NodeNext,
  strict: true,
  skipLibCheck: true,
  lib: ['lib.es2022.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
  types: ['node'],
  jsx: ts.JsxEmit.ReactJSX,
});
const checker = program.getTypeChecker();

const problems = [];

function text(parts) {
  return ts.displayPartsToString(parts ?? []).trim();
}

function tagText(tag) {
  return typeof tag.text === 'string' ? tag.text : text(tag.text);
}

function kindOf(decl) {
  if (ts.isFunctionDeclaration(decl)) return 'function';
  if (ts.isClassDeclaration(decl)) return 'class';
  if (ts.isInterfaceDeclaration(decl)) return 'interface';
  if (ts.isTypeAliasDeclaration(decl)) return 'type';
  if (ts.isEnumDeclaration(decl)) return 'enum';
  if (ts.isVariableDeclaration(decl)) return 'constant';
  return 'export';
}

/** The declaration without its body and without comments. */
function signature(decl, name) {
  const printer = ts.createPrinter({ removeComments: true, newLine: ts.NewLineKind.LineFeed });
  const file = decl.getSourceFile();
  if (ts.isFunctionDeclaration(decl)) {
    const head = file.text.slice(decl.getStart(file), decl.body ? decl.body.getStart(file) : decl.end).trim();
    return head.replace(/^export\s+/, '').replace(/\s*\{?$/, '').replace(/;$/, '') + ';';
  }
  if (ts.isVariableDeclaration(decl)) {
    const type = decl.type ? decl.type.getText(file) : checker.typeToString(checker.getTypeAtLocation(decl), undefined, ts.TypeFormatFlags.NoTruncation);
    return `const ${name}: ${type};`;
  }
  if (ts.isClassDeclaration(decl)) {
    const lines = [];
    const heritage = (decl.heritageClauses ?? []).map((h) => h.getText(file)).join(' ');
    lines.push(`class ${name}${heritage ? ' ' + heritage : ''} {`);
    for (const member of decl.members) {
      const mods = ts.getCombinedModifierFlags(member);
      if (mods & (ts.ModifierFlags.Private | ts.ModifierFlags.Protected)) continue;
      if (member.name && ts.isPrivateIdentifier(member.name)) continue;
      if (ts.isConstructorDeclaration(member)) {
        const params = member.parameters.map((p) => printer.printNode(ts.EmitHint.Unspecified, p, file)).join(', ');
        lines.push(`  constructor(${params});`);
        for (const p of member.parameters) {
          const pm = ts.getCombinedModifierFlags(p);
          if (pm & ts.ModifierFlags.Readonly && !(pm & (ts.ModifierFlags.Private | ts.ModifierFlags.Protected))) {
            lines.push(`  readonly ${p.name.getText(file)}: ${p.type ? p.type.getText(file) : 'unknown'};`);
          }
        }
      } else if (ts.isMethodDeclaration(member) || ts.isGetAccessorDeclaration(member)) {
        const head = file.text.slice(member.getStart(file), member.body ? member.body.getStart(file) : member.end).trim();
        lines.push('  ' + head.replace(/\s*\{?$/, '').replace(/\s+/g, ' ') + ';');
      } else if (ts.isPropertyDeclaration(member)) {
        lines.push('  ' + member.getText(file).replace(/\s+/g, ' ').replace(/;?$/, ';'));
      }
    }
    lines.push('}');
    return lines.join('\n');
  }
  // interfaces, type aliases, enums: the declaration as written, comments left out
  return printer.printNode(ts.EmitHint.Unspecified, decl, file).replace(/^export\s+/, '').replace(/^declare\s+/, '');
}

/** Members of an interface or class with their own TSDoc. */
function memberDocs(decl) {
  if (!ts.isInterfaceDeclaration(decl) && !ts.isClassDeclaration(decl)) return [];
  const rows = [];
  for (const member of decl.members) {
    if (!member.name || ts.isPrivateIdentifier(member.name)) continue;
    const mods = ts.getCombinedModifierFlags(member);
    if (mods & (ts.ModifierFlags.Private | ts.ModifierFlags.Protected)) continue;
    const symbol = checker.getSymbolAtLocation(member.name);
    if (!symbol) continue;
    const doc = text(symbol.getDocumentationComment(checker)).replace(/\s*\n\s*/g, ' ');
    const tags = symbol.getJsDocTags(checker);
    const def = tags.find((t) => t.name === 'defaultValue' || t.name === 'default');
    const optional = 'questionToken' in member && member.questionToken ? '?' : '';
    let type = '';
    if ('type' in member && member.type) type = member.type.getText(decl.getSourceFile()).replace(/\s+/g, ' ');
    else if (ts.isMethodDeclaration(member) || ts.isMethodSignature(member)) type = 'method';
    rows.push({ name: member.name.getText(decl.getSourceFile()) + optional, type, doc, def: def ? tagText(def) : '' });
  }
  return rows;
}

function cell(value) {
  return value.replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

const groups = new Map(); // entry point -> items documented there
const entries = [];
const seen = new Map(); // declaration -> the item that documents it (an entry point re-exporting it links there)
for (const entryPoint of entryPoints) {
  const source = program.getSourceFile(entryPoint.file);
  const moduleSymbol = source && checker.getSymbolAtLocation(source);
  if (!moduleSymbol) throw new Error(`${relative(root, entryPoint.file)} exports nothing`);
  const items = [];
  const reexports = [];
  for (const exported of checker.getExportsOfModule(moduleSymbol)) {
    const symbol = exported.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(exported) : exported;
    const decl = symbol.declarations?.[0];
    if (!decl) continue;
    const name = exported.getName();
    if (seen.has(decl)) {
      reexports.push({ name, item: seen.get(decl) });
      continue;
    }
    const file = relative(root, decl.getSourceFile().fileName);
    const doc = text(symbol.getDocumentationComment(checker));
    const tags = symbol.getJsDocTags(checker);
    const examples = tags.filter((t) => t.name === 'example').map(tagText);
    if (!doc) problems.push(`${name} (${file}): no TSDoc summary`);
    if (examples.length === 0) problems.push(`${name} (${file}): no @example`);
    for (const example of examples) {
      if (!/```(ts|typescript|tsx)\b/.test(example)) problems.push(`${name} (${file}): an @example without a \`\`\`ts block`);
      // an unquoted @word inside an example starts a new tag and cuts the example: its fence is then never closed
      if (((example.match(/```/g) ?? []).length) % 2 !== 0) problems.push(`${name} (${file}): an @example whose code fence is not closed (an unquoted @ in it starts a new TSDoc tag)`);
    }
    const item = { name, file, kind: kindOf(decl), decl, doc, tags, examples, specifier: entryPoint.specifier, anchor: '' };
    seen.set(decl, item);
    entries.push(item);
    items.push(item);
  }
  groups.set(entryPoint.specifier, { items, reexports });
}

// unique anchors, the way GitHub numbers repeated headings
const used = new Map();
for (const item of entries) {
  const base = anchor(item.name);
  const n = used.get(base) ?? 0;
  used.set(base, n + 1);
  item.anchor = n === 0 ? base : `${base}-${n}`;
}

const lines = [];
lines.push(`# API reference: ${pkg.name}`);
lines.push('');
lines.push('> Generated by `npm run docs:api` from the TSDoc comments of `src/`. Do not edit this file by hand: change the');
lines.push('> comment in the source and run the command again. CI fails when this file and the source disagree.');
lines.push('');
lines.push(`Version ${pkg.version}. ${entryPoints.length} entry point${entryPoints.length === 1 ? '' : 's'}, ${entries.length} exports. Every example below is type-checked in CI.`);
lines.push('');
lines.push('## Index');
lines.push('');
for (const [specifier, { items, reexports }] of groups) {
  const own = items.map((i) => `[\`${i.name}\`](#${i.anchor})`);
  const again = reexports.map((r) => `[\`${r.name}\`](#${r.item.anchor})`);
  lines.push(`- \`${specifier}\`: ${own.join(', ') || 'nothing of its own'}${again.length ? `; also re-exports ${again.join(', ')}` : ''}`);
}
lines.push('');

function anchor(name) {
  return name.toLowerCase().replace(/[^a-z0-9_-]/g, '');
}

for (const [specifier, { items }] of groups) {
  if (items.length === 0) continue;
  lines.push(`## \`${specifier}\``);
  lines.push('');
  lines.push(`\`import { ... } from '${specifier}';\``);
  lines.push('');
  for (const item of items) {
    lines.push(`### ${item.name}`);
    lines.push('');
    lines.push(`*${item.kind}*, from \`${item.file}\``);
    lines.push('');
    const deprecated = item.tags.find((t) => t.name === 'deprecated');
    if (deprecated) {
      lines.push(`> **Deprecated.** ${tagText(deprecated) || 'It will be removed in the next major version.'}`);
      lines.push('');
    }
    if (item.doc) {
      lines.push(item.doc);
      lines.push('');
    }
    lines.push('```ts declaration');
    lines.push(signature(item.decl, item.name));
    lines.push('```');
    lines.push('');
    const params = item.tags.filter((t) => t.name === 'param');
    if (params.length > 0) {
      lines.push('| Parameter | Description |');
      lines.push('|---|---|');
      for (const p of params) {
        const raw = tagText(p);
        const m = /^(\S+)\s*(?:-\s*)?([\s\S]*)$/.exec(raw);
        lines.push(`| \`${m ? m[1] : raw}\` | ${cell(m ? m[2] : '')} |`);
      }
      lines.push('');
    }
    for (const t of item.tags.filter((tag) => ['returns', 'throws', 'defaultValue', 'see', 'since', 'remarks'].includes(tag.name))) {
      const label = { returns: 'Returns', throws: 'Throws', defaultValue: 'Default', see: 'See also', since: 'Since', remarks: 'Remarks' }[t.name];
      lines.push(`**${label}:** ${tagText(t)}`);
      lines.push('');
    }
    const members = memberDocs(item.decl);
    if (members.length > 0) {
      lines.push('| Member | Type | Default | Description |');
      lines.push('|---|---|---|---|');
      for (const m of members) {
        lines.push(`| \`${cell(m.name)}\` | ${m.type ? '`' + cell(m.type) + '`' : ''} | ${m.def ? cell(m.def) : ''} | ${cell(m.doc)} |`);
      }
      lines.push('');
    }
    item.examples.forEach((example, i) => {
      lines.push(item.examples.length > 1 ? `**Example ${i + 1}**` : '**Example**');
      lines.push('');
      lines.push(example.trim());
      lines.push('');
    });
  }
}

const result = lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n';

if (problems.length > 0) {
  console.error(`FAIL: ${problems.length} export(s) need TSDoc:\n  ` + problems.join('\n  '));
  process.exit(1);
}
if (check) {
  const current = existsSync(out) ? readFileSync(out, 'utf8') : '';
  if (current !== result) {
    console.error('FAIL: docs/api-reference.md is out of date; run npm run docs:api and commit it');
    process.exit(1);
  }
  console.log(`PASS: docs/api-reference.md matches the source (${entries.length} exports, each with an example)`);
} else {
  writeFileSync(out, result);
  console.log(`PASS: wrote docs/api-reference.md (${entries.length} exports)`);
}
