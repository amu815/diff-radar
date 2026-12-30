import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import { getDemoUnifiedDiff } from '../demo/fixtures.js';
import type { CollectDiffOptions, CollectedDiff } from '../types.js';

const CONTROL_OR_SPACE_RE = /[\x00-\x20\x7f]/;
const HEX_SHA_RE = /^[0-9a-f]{6,40}$/i;

export function validateGitRef(ref: string): void {
  const trimmed = ref.trim();
  if (trimmed.length === 0) {
    throw new Error('Invalid git ref: ref must not be empty.');
  }
  if (ref.startsWith('-') || trimmed.startsWith('-')) {
    throw new Error(
      `Invalid git ref "${ref}": refs starting with "-" are rejected to prevent git option injection.`
    );
  }
  if (CONTROL_OR_SPACE_RE.test(ref)) {
    throw new Error(
      `Invalid git ref "${ref}": refs must not contain whitespace or control characters.`
    );
  }
  if (ref.includes('..') && ref.split('..').some((part) => part.startsWith('-'))) {
    throw new Error(
      `Invalid git range "${ref}": range endpoints must not start with "-".`
    );
  }
}

function runGit(args: string[], cwd: string): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    shell: false,
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function tryRunGit(args: string[], cwd: string): string | null {
  try {
    return runGit(args, cwd);
  } catch {
    return null;
  }
}

function assertGitRepository(cwd: string): void {
  const inside = tryRunGit(['rev-parse', '--is-inside-work-tree'], cwd);
  if (!inside || inside.trim() !== 'true') {
    throw new Error(
      'Current directory is not a Git repository. Run inside a Git working tree, or pass --demo, --file <patch>, or --stdin.'
    );
  }
}

function refExists(ref: string, cwd: string): boolean {
  return tryRunGit(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], cwd) !== null;
}

function isNamedBranchOrTag(ref: string, cwd: string): boolean {
  return (
    tryRunGit(['show-ref', '--verify', '--quiet', `refs/heads/${ref}`], cwd) !== null ||
    tryRunGit(['show-ref', '--verify', '--quiet', `refs/tags/${ref}`], cwd) !== null ||
    tryRunGit(['show-ref', '--verify', '--quiet', `refs/remotes/${ref}`], cwd) !== null
  );
}

const BASE_DIFF_FLAGS = ['--no-ext-diff', '--no-color', '--unified=3'];

export function collectGitDiff(options: CollectDiffOptions = {}): CollectedDiff {
  if (options.demo) {
    return {
      rawDiff: getDemoUnifiedDiff(),
      sourceLabel: 'demo: AI-generated PR (10 files)',
    };
  }

  if (options.file !== undefined) {
    const resolved = resolve(options.cwd ?? process.cwd(), options.file);
    const rawDiff = readFileSync(resolved, 'utf8');
    return {
      rawDiff,
      sourceLabel: `patch: ${basename(resolved)}`,
      emptyReason: rawDiff.trim().length === 0 ? `Patch file "${basename(resolved)}" is empty.` : undefined,
    };
  }

  if (options.stdin) {
    const rawDiff =
      options.stdinContent !== undefined ? options.stdinContent : readFileSync(0, 'utf8');
    return {
      rawDiff,
      sourceLabel: 'stdin',
      emptyReason: rawDiff.trim().length === 0 ? 'No diff content received on stdin.' : undefined,
    };
  }

  // Validate range BEFORE touching git so flag injection is always deterministically rejected first.
  if (options.range !== undefined) {
    validateGitRef(options.range);
  }

  const cwd = resolve(options.cwd ?? process.cwd());
  assertGitRepository(cwd);

  if (options.staged) {
    const rawDiff = runGit(['diff', '--cached', ...BASE_DIFF_FLAGS, '--'], cwd);
    return {
      rawDiff,
      sourceLabel: 'git diff --staged',
      emptyReason:
        rawDiff.trim().length === 0
          ? 'No staged changes found (stage files with `git add` or omit --staged).'
          : undefined,
    };
  }

  if (options.range !== undefined) {
    const range = options.range;
    if (range.includes('..')) {
      const [left, right] = range.split(/\.{2,3}/);
      if (left) {
        validateGitRef(left);
      }
      if (right) {
        validateGitRef(right);
      }
      const rawDiff = runGit(['diff', ...BASE_DIFF_FLAGS, range, '--'], cwd);
      return {
        rawDiff,
        sourceLabel: `git diff ${range}`,
        emptyReason:
          rawDiff.trim().length === 0 ? `No changes found across range "${range}".` : undefined,
      };
    }

    // Single commit SHA (when not a branch/tag name) -> inspect that commit's patch directly
    if (HEX_SHA_RE.test(range) && !isNamedBranchOrTag(range, cwd)) {
      if (!refExists(range, cwd)) {
        throw new Error(`Unknown git commit "${range}".`);
      }
      const rawDiff = runGit(
        ['show', '--format=', '--patch', ...BASE_DIFF_FLAGS, range, '--'],
        cwd
      );
      return {
        rawDiff,
        sourceLabel: `git commit ${range.slice(0, 12)}`,
        emptyReason:
          rawDiff.trim().length === 0 ? `Commit "${range}" contains no file diffs.` : undefined,
      };
    }

    if (!refExists(range, cwd)) {
      throw new Error(`Unknown git revision "${range}".`);
    }

    const headSha = tryRunGit(['rev-parse', 'HEAD'], cwd)?.trim();
    const targetSha = tryRunGit(['rev-parse', `${range}^{commit}`], cwd)?.trim();
    if (headSha && targetSha && headSha === targetSha) {
      const workingDiff = runGit(['diff', ...BASE_DIFF_FLAGS, 'HEAD', '--'], cwd);
      if (workingDiff.trim().length > 0) {
        return {
          rawDiff: workingDiff,
          sourceLabel: `git diff ${range}`,
        };
      }
      const commitDiff = runGit(
        ['show', '--format=', '--patch', ...BASE_DIFF_FLAGS, range, '--'],
        cwd
      );
      return {
        rawDiff: commitDiff,
        sourceLabel: `git show ${range}`,
        emptyReason:
          commitDiff.trim().length === 0 ? `Revision "${range}" contains no file diffs.` : undefined,
      };
    }

    const rawDiff = runGit(['diff', ...BASE_DIFF_FLAGS, range, '--'], cwd);
    return {
      rawDiff,
      sourceLabel: `git diff ${range}`,
      emptyReason:
        rawDiff.trim().length === 0 ? `No differences against "${range}".` : undefined,
    };
  }

  // Auto-mode: uncommitted working-tree + staged against HEAD, falling back to HEAD~1..HEAD if clean
  if (refExists('HEAD', cwd)) {
    const uncommitted = runGit(['diff', ...BASE_DIFF_FLAGS, 'HEAD', '--'], cwd);
    if (uncommitted.trim().length > 0) {
      return {
        rawDiff: uncommitted,
        sourceLabel: 'uncommitted changes (vs HEAD)',
      };
    }

    if (refExists('HEAD~1', cwd)) {
      const lastCommit = runGit(['diff', ...BASE_DIFF_FLAGS, 'HEAD~1..HEAD', '--'], cwd);
      return {
        rawDiff: lastCommit,
        sourceLabel: 'last commit (HEAD~1..HEAD)',
        emptyReason:
          lastCommit.trim().length === 0
            ? 'Working tree is clean and last commit has no file changes.'
            : undefined,
      };
    }

    return {
      rawDiff: '',
      sourceLabel: 'clean working tree',
      emptyReason: 'No uncommitted changes found and repository has only a single commit.',
    };
  }

  // Unborn HEAD (brand-new repo before initial commit): combine staged + unstaged diffs
  const staged = tryRunGit(['diff', '--cached', ...BASE_DIFF_FLAGS, '--'], cwd) ?? '';
  const unstaged = tryRunGit(['diff', ...BASE_DIFF_FLAGS, '--'], cwd) ?? '';
  const combined = [staged.trimEnd(), unstaged.trimEnd()].filter(Boolean).join('\n');
  return {
    rawDiff: combined,
    sourceLabel: 'uncommitted changes (unborn HEAD)',
    emptyReason:
      combined.trim().length === 0
        ? 'No uncommitted changes found in repository.'
        : undefined,
  };
}
