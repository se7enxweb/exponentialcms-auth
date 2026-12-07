# Contributing to @exponentialcms/auth

Thank you for helping. @exponentialcms/auth is one package of the [Exponential](https://github.com/se7enxweb/exponential)
TypeScript SDK; every package keeps its own repository, and they share one CI
([exponentialcms-ci](https://github.com/se7enxweb/exponentialcms-ci)).

## Report a problem

- **A bug or a missing feature:** open an issue in [this repository](https://github.com/se7enxweb/exponentialcms-auth/issues) with the package version,
  the runtime (Node.js, Bun, Deno, a browser or an edge runtime, and its version) and the smallest code that shows it.
- **A security problem:** do not open a public issue. Use "Report a vulnerability" under the repository's Security tab
  (GitHub private vulnerability reporting), or write to info@se7enx.com.

## Set up

```sh
git clone https://github.com/se7enxweb/exponentialcms-auth.git
cd exponentialcms-auth
npm ci
```

Node.js 20 or later. `npm ci` builds the package too (the `prepare` script).

## Before you open a pull request

Run what CI runs; each script exists when the package has it:

```sh
npm run lint          # ESLint
npm run typecheck     # tsc, strict
npm test              # the unit tests
npm run build         # ESM (and CommonJS where the package ships it) with types
npm run docs:check    # the API reference is current, and every code block of the docs type-checks
npm run examples      # the examples run
```

CI also checks the release gates of every package: the package metadata, the license files, the README sections,
`npm pack` contents, [publint](https://publint.dev/) and [Are the types wrong?](https://arethetypeswrong.github.io/)
(`node scripts/package-gates.mjs --pack` in exponentialcms-ci).

- **Docs are part of the change.** A new or changed export gets a TSDoc summary with an `@example`; run
  `npm run docs:api` to regenerate `docs/api-reference.md` and commit it. Every code block in the docs must compile.
- **Tests are part of the change.** A fix comes with a test that fails without it.
- **CHANGELOG.md:** add a line under `## Unreleased`, starting with `Added:`, `Updated:`, `Removed:` or `Renamed:`.
- **Commit messages** start with the same prefixes (`Added: ...`, `Updated: ...`, `Removed: ...`, `Renamed: ...`)
  and say what changed and why.
- **Style:** American English, and the product name Exponential.

## License of contributions

By contributing you agree that your contribution is available under the same three licenses as the package
(`MIT OR LGPL-2.1-or-later OR GPL-2.0-or-later`, see [LICENSING.md](LICENSING.md)).

## Releases

Maintainers release from a tag `v<version>`: the release workflow checks the package again and publishes it to npm
with provenance. A published version is never changed or replaced; a fix is the next version.
