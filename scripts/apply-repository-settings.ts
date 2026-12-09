/**
 * @file Applies the GitHub settings that a repository does not hold in its
 * files: the merge options, private vulnerability reporting, Dependabot
 * alerts, secret scanning with push protection, the CodeQL default setup,
 * the labels, and the ruleset that protects the default branch (the branch-protection standard). Ported from the Bash
 * script of famiglio/drpx, so that it runs on Linux, macOS and Windows.
 *
 * Usage, from the project root: `node apply-repository-settings.ts [--dry-run]`,
 * or `pnpm apply:repository-settings [--dry-run]` in rede. It reads
 * `.github/rulesets/protect-default-branch.json`, and needs the GitHub CLI;
 * applying changes needs admin access to the repository. Self-contained, so
 * the configure-branch-ruleset skill can ship it alone. `--dry-run` shows the
 * changes, including the ruleset, without applying them (BP-8), and warns when
 * the permission or checkout would stop a real run. A real run stops
 * unless the checkout is the default branch, as it is on GitHub, and reads
 * the ruleset from that verified commit so that an old, unmerged or
 * concurrently edited ruleset file is never applied. Secret scanning and CodeQL
 * need GitHub Advanced Security on a private repository, so they are
 * skipped there with a warning.
 */

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';

/**
A ruleset as the GitHub API returns it, with the fields this script reads.
*/
export interface Ruleset {
  id: number;
  name: string;
  source_type?: string;
  target?: string;
  conditions?: {
    ref_name?: { include?: string[]; exclude?: string[] };
  };
}

/**
A label to create or update.
*/
export interface Label {
  name: string;
  color: string;
  description: string;
}

/**
Runs the GitHub CLI with arguments and an optional standard input, and
returns the standard output.
*/
export type Gh = (args: string[], input?: string) => string;

/**
What `applySettings` needs; the defaults call GitHub and print to the console.
*/
export interface SettingsOptions {
  /**
  Only show the changes.
  */
  isDryRun?: boolean;
  /**
  The runner of the GitHub CLI.
  */
  run?: Gh;
  /**
  The runner of Git, for the local checkout.
  */
  git?: Gh;
  /**
  The ruleset file to apply.
  */
  rulesetFile?: string;
  /**
  Prints progress.
  */
  log?: (message: string) => void;
  /**
  Prints a warning.
  */
  warn?: (message: string) => void;
}

/**
The ruleset file, relative to the project root.
*/
export const RULESET_FILE = path.join(
  '.github',
  'rulesets',
  'protect-default-branch.json',
);

/**
The labels that Renovate (`dependencies`) and the issue workflow (`blocked`,
IW-2) use.
*/
export const LABELS: Label[] = [
  {
    name: 'dependencies',
    color: '0366d6',
    description: 'Updates a dependency',
  },
  {
    name: 'blocked',
    color: 'b60205',
    description: 'Waits for a decision or another change',
  },
];

/**
Squash merges only (BP-3), titled with the pull request title, which
Commitlint checks (CM-9). The commit body lists the commit messages: a pull
request description can have lines longer than CM-5 allows.
*/
export const MERGE_OPTIONS = {
  allow_squash_merge: true,
  allow_merge_commit: false,
  allow_rebase_merge: false,
  allow_auto_merge: true,
  delete_branch_on_merge: true,
  squash_merge_commit_title: 'PR_TITLE',
  squash_merge_commit_message: 'COMMIT_MESSAGES',
};

/**
Secret scanning, and push protection, which blocks a push that holds a
secret (SC-1, SC-11). Free on a public repository.
*/
export const SECURITY_AND_ANALYSIS = {
  security_and_analysis: {
    secret_scanning: { status: 'enabled' },
    secret_scanning_push_protection: { status: 'enabled' },
  },
};

/**
The CodeQL default setup, which scans every language that GitHub finds in
the repository (CI-15). Free on a public repository.
*/
export const CODE_SCANNING_DEFAULT_SETUP = {
  state: 'configured',
  query_suite: 'default',
};

/**
 * Runs a program without a shell, so that it works on every system.
 * @param program The program, `gh` or `git`.
 * @param args Its arguments.
 * @param input Text to send on the standard input, such as a JSON body.
 * @returns The standard output.
 */
function runProgram(
  program: 'gh' | 'git',
  args: string[],
  input?: string,
): string {
  const result = spawnSync(program, args, {
    encoding: 'utf8',
    ...(input !== undefined && { input }),
  });
  if (result.error !== undefined) {
    const hint =
      program === 'gh'
        ? 'Install the GitHub CLI from https://cli.github.com.'
        : 'Install Git.';
    throw new Error(`Cannot run ${program}: ${result.error.message}. ${hint}`);
  }
  if (result.status !== 0) {
    throw new Error(
      result.stderr.trim() || `${program} ${args.join(' ')} failed.`,
    );
  }
  return result.stdout.trim();
}

/**
 * Runs the GitHub CLI.
 * @param args The arguments of `gh`.
 * @param input Text to send on the standard input, such as a JSON body.
 * @returns The standard output.
 */
export function gh(args: string[], input?: string): string {
  return runProgram('gh', args, input);
}

/**
 * Runs Git in the current folder.
 * @param args The arguments of `git`.
 * @returns The standard output.
 */
export function git(args: string[]): string {
  return runProgram('git', args);
}

/**
 * Runs the GitHub CLI and parses its JSON output.
 * @param run The runner of the GitHub CLI.
 * @param args The arguments of `gh`.
 * @returns The parsed output.
 */
function ghJson<T>(run: Gh, args: string[]): T {
  return JSON.parse(run(args)) as T;
}

/**
 * Finds the ruleset to update: one that matches the name of the ruleset file
 * or targets the default branch (`~DEFAULT_BRANCH` or `refs/heads/<branch>`),
 * so that the repository keeps a single ruleset (BP-1). Refuses to proceed
 * when multiple rulesets match or when the matched ruleset covers refs outside
 * the default branch.
 * @param run The runner of the GitHub CLI.
 * @param repo The repository, as `owner/name`.
 * @param name The name of the ruleset in the file.
 * @param branch The default branch.
 * @returns The ruleset, or undefined when there is none.
 */
export function findRuleset(
  run: Gh,
  repo: string,
  name: string,
  branch: string,
): Ruleset | undefined {
  const summaries = ghJson<Ruleset[]>(run, [
    'api',
    `repos/${repo}/rulesets?includes_parents=false`,
  ]).filter((ruleset) => ruleset.source_type === 'Repository');
  const rulesets = summaries.map((ruleset) =>
    ghJson<Ruleset>(run, ['api', `repos/${repo}/rulesets/${ruleset.id}`]),
  );
  const defaultBranchRefs = new Set([
    '~DEFAULT_BRANCH',
    `refs/heads/${branch}`,
  ]);
  const matches = rulesets.filter(
    (ruleset) =>
      ruleset.name.toLowerCase() === name.toLowerCase() ||
      (ruleset.target === 'branch' &&
        (ruleset.conditions?.ref_name?.include ?? []).some((ref) =>
          defaultBranchRefs.has(ref),
        )),
  );
  if (matches.length === 0) {
    return undefined;
  }
  if (matches.length > 1) {
    const list = matches
      .map((ruleset) => `${ruleset.id} ("${ruleset.name}")`)
      .join(', ');
    throw new Error(
      `Found multiple matching rulesets on ${repo}: ${list}. Merge or remove the duplicates in GitHub before running this script.`,
    );
  }
  const [match] = matches;
  const include = match.conditions?.ref_name?.include ?? [];
  const exclude = match.conditions?.ref_name?.exclude ?? [];
  const targetsOnlyDefaultBranch =
    match.target === 'branch' &&
    include.length > 0 &&
    include.every((ref) => defaultBranchRefs.has(ref)) &&
    exclude.length === 0;
  if (!targetsOnlyDefaultBranch) {
    throw new Error(
      `Refusing to overwrite ruleset ${match.id} ("${match.name}") because its scope (target: ${match.target ?? 'unknown'}, include: ${include.join(', ') || 'none'}, exclude: ${exclude.join(', ') || 'none'}) extends beyond ${branch}.`,
    );
  }
  return match;
}

/**
 * Inspects the local checkout against the default branch on GitHub and
 * returns the local HEAD commit alongside any checkout problems.
 * @param run The runner of the GitHub CLI.
 * @param runGit The runner of Git.
 * @param repo The repository, as `owner/name`.
 * @param branch The default branch.
 * @param rulesetFile The ruleset file to apply.
 * @returns The local HEAD commit SHA and any checkout problems found.
 */
function inspectCheckout(
  run: Gh,
  runGit: Gh,
  repo: string,
  branch: string,
  rulesetFile: string,
): { commit: string; problems: string[] } {
  const problems: string[] = [];
  const current = runGit(['branch', '--show-current']);
  if (current !== branch) {
    problems.push(
      `The checkout is on ${current === '' ? 'a detached HEAD' : `"${current}"`}, not on ${branch}.`,
    );
  }
  const local = runGit(['rev-parse', 'HEAD']);
  const remote = run([
    'api',
    `repos/${repo}/commits/${branch}`,
    '--jq',
    '.sha',
  ]);
  if (local !== remote) {
    problems.push(
      `The checkout is at ${local.slice(0, 7)}, but ${branch} on GitHub is at ${remote.slice(0, 7)}: switch to ${branch} and run git pull --ff-only.`,
    );
  }
  if (runGit(['status', '--porcelain', '--', rulesetFile]) !== '') {
    problems.push('The ruleset file has uncommitted changes.');
  }
  return { commit: local, problems };
}

/**
 * Checks that the local checkout holds what GitHub has on the default branch,
 * so that an old or unmerged ruleset file is never applied.
 * @param run The runner of the GitHub CLI.
 * @param runGit The runner of Git.
 * @param repo The repository, as `owner/name`.
 * @param branch The default branch.
 * @param rulesetFile The ruleset file to apply.
 * @returns One sentence per problem, or an empty list when the checkout is
 * up to date.
 */
export function checkCheckout(
  run: Gh,
  runGit: Gh,
  repo: string,
  branch: string,
  rulesetFile: string,
): string[] {
  return inspectCheckout(run, runGit, repo, branch, rulesetFile).problems;
}

/**
 * Reads the ruleset file contents directly from the verified Git commit so
 * that working-tree edits made after preflight cannot change what is applied.
 * @param runGit The runner of Git.
 * @param commit The verified commit SHA.
 * @param rulesetFile The ruleset file path.
 * @returns The ruleset file contents at `commit`.
 */
function readRulesetFromCommit(
  runGit: Gh,
  commit: string,
  rulesetFile: string,
): string {
  const repoRoot = runGit(['rev-parse', '--show-toplevel']);
  const relative = path.relative(repoRoot, path.resolve(rulesetFile));
  if (
    relative === '' ||
    relative.startsWith('..') ||
    path.isAbsolute(relative)
  ) {
    throw new Error(
      `Ruleset file "${rulesetFile}" is outside the repository root "${repoRoot}".`,
    );
  }
  const gitPath = relative.split(path.sep).join('/');
  return runGit(['show', `${commit}:${gitPath}`]);
}

/**
 * Applies the settings to the repository of the current folder.
 * @param options What to apply and how; see {@link SettingsOptions}.
 */
export function applySettings(options: SettingsOptions = {}): void {
  const {
    isDryRun = false,
    run = gh,
    git: runGit = git,
    rulesetFile = RULESET_FILE,
    log = console.log,
    warn = console.warn,
  } = options;
  const repo = run([
    'repo',
    'view',
    '--json',
    'nameWithOwner',
    '--jq',
    '.nameWithOwner',
  ]);
  const permission = run([
    'repo',
    'view',
    '--json',
    'viewerPermission',
    '--jq',
    '.viewerPermission',
  ]);
  if (permission !== 'ADMIN') {
    const message = `You need admin access to ${repo}, not ${permission}.`;
    if (!isDryRun) throw new Error(message);
    warn(`${message} A real run stops here.`);
  }
  const branch = run([
    'repo',
    'view',
    '--json',
    'defaultBranchRef',
    '--jq',
    '.defaultBranchRef.name',
  ]);
  const { commit, problems } = inspectCheckout(
    run,
    runGit,
    repo,
    branch,
    rulesetFile,
  );
  if (!isDryRun && problems.length > 0) {
    throw new Error([...problems, 'Nothing was changed.'].join('\n'));
  }
  for (const problem of problems) {
    warn(`${problem} A real run stops here.`);
  }

  // Validate and resolve the ruleset before making any repository changes.
  const rulesetText = isDryRun
    ? readFileSync(rulesetFile, 'utf8')
    : readRulesetFromCommit(runGit, commit, rulesetFile);
  const parsedRuleset = JSON.parse(rulesetText) as { name?: unknown };
  if (
    typeof parsedRuleset.name !== 'string' ||
    parsedRuleset.name.trim() === ''
  ) {
    throw new Error(
      `Ruleset file "${rulesetFile}" must define a non-empty string "name".`,
    );
  }
  const rulesetName = parsedRuleset.name;
  let existing: Ruleset | undefined;
  let shouldSkipRuleset = false;
  try {
    existing = findRuleset(run, repo, rulesetName, branch);
  } catch (error) {
    // GitHub answers 403 to the ruleset API on a private repository of a
    // free plan. Keep the other settings instead of stopping halfway.
    if (
      error instanceof Error &&
      error.message.includes('Upgrade to GitHub Pro')
    ) {
      warn(
        `Skipped the ruleset: the plan of ${repo} does not allow rulesets on a private repository.`,
      );
      shouldSkipRuleset = true;
    } else {
      throw error;
    }
  }

  const prefix = isDryRun ? 'Would apply' : 'Applying';

  log(`${prefix} the merge options to ${repo}`);
  if (!isDryRun) {
    run(
      ['api', '--method', 'PATCH', `repos/${repo}`, '--silent', '--input', '-'],
      JSON.stringify(MERGE_OPTIONS),
    );
  }

  log(`${prefix} private vulnerability reporting (SECURITY.md)`);
  if (!isDryRun) {
    run([
      'api',
      '--method',
      'PUT',
      `repos/${repo}/private-vulnerability-reporting`,
      '--silent',
    ]);
  }

  // Alerts only: Renovate opens the updates (DP-14).
  log(`${prefix} Dependabot alerts`);
  if (!isDryRun) {
    run([
      'api',
      '--method',
      'PUT',
      `repos/${repo}/vulnerability-alerts`,
      '--silent',
    ]);
  }

  const visibility = run([
    'repo',
    'view',
    '--json',
    'visibility',
    '--jq',
    '.visibility',
  ]);
  if (visibility === 'PUBLIC') {
    log(`${prefix} secret scanning and push protection`);
    if (!isDryRun) {
      run(
        [
          'api',
          '--method',
          'PATCH',
          `repos/${repo}`,
          '--silent',
          '--input',
          '-',
        ],
        JSON.stringify(SECURITY_AND_ANALYSIS),
      );
    }
    log(`${prefix} the CodeQL default setup`);
    if (!isDryRun) {
      try {
        run(
          [
            'api',
            '--method',
            'PATCH',
            `repos/${repo}/code-scanning/default-setup`,
            '--silent',
            '--input',
            '-',
          ],
          JSON.stringify(CODE_SCANNING_DEFAULT_SETUP),
        );
      } catch (error) {
        // GitHub refuses the default setup when the repository has no
        // language that CodeQL scans. Keep the other settings.
        warn(`Skipped the CodeQL default setup: ${(error as Error).message}`);
      }
    }
  } else {
    warn(
      `Skipped secret scanning and CodeQL: ${repo} is ${visibility.toLowerCase()}, and they need GitHub Advanced Security there.`,
    );
  }

  for (const label of LABELS) {
    log(`${prefix} the label ${label.name}`);
    if (!isDryRun) {
      run([
        'label',
        'create',
        label.name,
        '--repo',
        repo,
        '--force',
        '--color',
        label.color,
        '--description',
        label.description,
      ]);
    }
  }

  if (shouldSkipRuleset) {
    return;
  }

  log(
    existing === undefined
      ? `${prefix} the ruleset "${rulesetName}":`
      : `${prefix} the ruleset "${rulesetName}" over ${existing.id} ("${existing.name}", target: ${existing.target ?? 'unknown'}, include: ${existing.conditions?.ref_name?.include?.join(', ') ?? 'none'}):`,
  );
  if (isDryRun) {
    log(rulesetText);
    return;
  }
  run(
    existing === undefined
      ? [
          'api',
          '--method',
          'POST',
          `repos/${repo}/rulesets`,
          '--silent',
          '--input',
          '-',
        ]
      : [
          'api',
          '--method',
          'PUT',
          `repos/${repo}/rulesets/${existing.id}`,
          '--silent',
          '--input',
          '-',
        ],
    rulesetText,
  );

  log(`Done. The rules on ${branch}:`);
  try {
    log(
      run([
        'api',
        `repos/${repo}/rules/branches/${branch}`,
        '--jq',
        '.[].type',
      ]),
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    warn(
      `Applied the ruleset, but could not read back the effective rules on ${branch}: ${message}`,
    );
  }
}

/**
 * Runs the script from the command line, in the project root.
 * @param args The command-line arguments: `--dry-run`.
 */
export function main(args: string[] = process.argv.slice(2)): void {
  const { values } = parseArgs({
    args,
    options: { 'dry-run': { type: 'boolean', default: false } },
  });
  try {
    applySettings({ isDryRun: values['dry-run'] });
  } catch (error) {
    console.error((error as Error).message);
    process.exitCode = 1;
  }
}

if (import.meta.main) main();
