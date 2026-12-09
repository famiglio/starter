# starter

The generic Famiglio starter: a language-neutral repository template with the
baseline files, the editor settings, the commit and formatting checks, the CI
workflows and the agent files of the
[Famiglio standards](https://github.com/famiglio/rede).

Use it for a project that none of the other starters fits. For a TypeScript
package, a monorepo or a Next.js app, start from the matching starter instead.

## Create a repository from it

```sh
gh repo create <owner>/<name> --template famiglio/starter --private --clone
cd <name>
```

Then replace the name, the description and the license holder in this README
and `LICENSE`, replace the vulnerability-reporting URL in `SECURITY.md` and
`.github/ISSUE_TEMPLATE/config.yml`, and add the tools of your language.

## Prerequisites

- Git and the [GitHub CLI](https://cli.github.com/)
- Node.js, the version in [`.nvmrc`](.nvmrc)
- [pnpm](https://pnpm.io/), the version in the `packageManager` field of
  [`package.json`](package.json)

The Node.js tools check the formatting, the spelling and the commit messages
of the whole repository, whatever language the project is written in.

[Development tools](docs/development-tools.md) explains how to install the
optional local CLIs (CodeRabbit, Renovate and Socket) and lists their scripts.
[GitHub apps](docs/github-apps.md) lists the apps that run on pull requests.

## Set up

```sh
gh repo clone famiglio/starter
cd starter
pnpm install
```

`pnpm install` also installs the Git hooks: they lint, format and
spell-check the staged files, and check the commit message with Commitlint. Run `pnpm commit`
to write a commit message with a prompt.

## Checks

| Command                   | What it does                        |
| ------------------------- | ----------------------------------- |
| `pnpm lint+fmt:check`     | Every check, without changing files |
| `pnpm lint+fmt:fix`       | Fixes what the tools can fix        |
| `pnpm lint:check`         | Lints with ESLint and CSpell        |
| `pnpm lint:fix`           | Fixes what ESLint can fix           |
| `pnpm lint:spelling`      | Checks the spelling with CSpell     |
| `pnpm fmt:check`          | Checks the formatting with Prettier |
| `pnpm fmt:fix`            | Formats the files with Prettier     |
| `pnpm audit:dependencies` | Reports high-severity advisories    |

CI runs the same checks on every pull request and push to `main`, with the
pull request title and the workflows, in [`.github/workflows/`](.github/workflows/).

ESLint lints Markdown, JSON, JSONC, JSON5, CSS, shell scripts, JavaScript and
TypeScript, with the `recommended` configuration of `@famiglio/eslint-plugin`.

The template has no tests: it holds no application code. Add a `test` script
with the tools of your language.

## Repository settings

[`.github/rulesets/protect-default-branch.json`](.github/rulesets/protect-default-branch.json)
protects `main`: pull requests only, squash merges, and the CI checks. An
administrator applies it, with the merge options and the labels, from an
up-to-date `main`:

```sh
pnpm apply:repository-settings --dry-run
pnpm apply:repository-settings
```

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems as
[SECURITY.md](SECURITY.md) says.

## License

[MIT](LICENSE)
